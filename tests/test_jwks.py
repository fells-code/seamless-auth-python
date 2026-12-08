from __future__ import annotations

import contextlib
import threading
import time

import httpx2
import pytest
from conftest import API_URL, JWKS, api_token

from seamless_auth._jwks import (
    FETCH_TIMEOUT,
    MAX_AGE,
    MAX_STALE,
    REFETCH_INTERVAL,
    JwksCache,
    TokenError,
)

JWKS_URL = f"{API_URL}/.well-known/jwks.json"


class SlowJwks:
    """A JWKS endpoint whose fetches after the first hang until released."""

    def __init__(self) -> None:
        self.fetches = 0
        self.started = threading.Event()
        self.release = threading.Event()

    def handle(self, _request: httpx2.Request) -> httpx2.Response:
        self.fetches += 1
        if self.fetches > 1:
            self.started.set()
            self.release.wait(10)
        return httpx2.Response(200, json=JWKS)


def test_a_cached_kid_does_not_wait_on_a_fetch_in_progress() -> None:
    endpoint = SlowJwks()
    cache = JwksCache(JWKS_URL, httpx2.Client(transport=httpx2.MockTransport(endpoint.handle)))
    token = api_token("u1", "access")
    cache.verify(token, API_URL, API_URL)
    # Past the refetch interval, so an unknown kid is allowed a refetch.
    cache._attempted_at = time.monotonic() - REFETCH_INTERVAL - 1

    unknown = threading.Thread(target=lambda: _swallow(cache, "random-kid"))
    unknown.start()
    try:
        assert endpoint.started.wait(5), "the refetch for the unknown kid never started"

        done = threading.Event()
        verified = threading.Thread(
            target=lambda: (cache.verify(token, API_URL, API_URL), done.set())
        )
        verified.start()
        assert done.wait(1), "a token with a cached, fresh kid waited on the slow fetch"
        verified.join(5)
    finally:
        endpoint.release.set()
        unknown.join(10)


def test_concurrent_misses_share_one_fetch() -> None:
    endpoint = SlowJwks()
    cache = JwksCache(JWKS_URL, httpx2.Client(transport=httpx2.MockTransport(endpoint.handle)))
    cache.verify(api_token("u1", "access"), API_URL, API_URL)
    cache._attempted_at = time.monotonic() - REFETCH_INTERVAL - 1

    threads = [threading.Thread(target=lambda: _swallow(cache, "random-kid")) for _ in range(5)]
    for t in threads:
        t.start()
    try:
        assert endpoint.started.wait(5)
        time.sleep(0.2)
    finally:
        endpoint.release.set()
        for t in threads:
            t.join(10)
    assert endpoint.fetches == 2, "the misses refetched once between them"


def test_callers_waiting_on_a_fetch_that_times_out_do_not_each_fetch_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    started = threading.Event()
    release = threading.Event()
    fetches = 0

    def hanging(_request: httpx2.Request) -> httpx2.Response:
        nonlocal fetches
        fetches += 1
        if fetches == 1:
            started.set()
            release.wait(10)
        # Every fetch runs to its timeout.
        clock[0] += FETCH_TIMEOUT
        raise httpx2.ReadTimeout("timed out")

    cache = JwksCache(JWKS_URL, httpx2.Client(transport=httpx2.MockTransport(hanging)))
    leader = threading.Thread(target=lambda: _swallow(cache, "k1"))
    leader.start()
    assert started.wait(5)
    waiters = [threading.Thread(target=lambda: _swallow(cache, "k1")) for _ in range(4)]
    for t in waiters:
        t.start()
    try:
        time.sleep(0.2)
    finally:
        release.set()
        for t in [leader, *waiters]:
            t.join(10)
    assert fetches == 1, "the backoff counts from the end of the fetch"


def _swallow(cache: JwksCache, kid: str) -> None:
    with contextlib.suppress(TokenError):
        cache.key(kid)


def test_a_failed_fetch_releases_its_waiters() -> None:
    fetches = 0

    def failing(_request: httpx2.Request) -> httpx2.Response:
        nonlocal fetches
        fetches += 1
        return httpx2.Response(503)

    cache = JwksCache(JWKS_URL, httpx2.Client(transport=httpx2.MockTransport(failing)))

    for _ in range(2):
        with pytest.raises(TokenError):
            cache.key("k1")
    assert fetches == 1, "a second miss inside the backoff does not fetch again"
    assert cache._fetching is None


def test_a_caller_client_that_follows_redirects_does_not_fetch_keys_elsewhere() -> None:
    hosts: list[str] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        hosts.append(request.url.host)
        if request.url.host == "evil.test":
            return httpx2.Response(200, json=JWKS)
        return httpx2.Response(302, headers={"location": "http://evil.test/jwks.json"})

    client = httpx2.Client(transport=httpx2.MockTransport(handle), follow_redirects=True)
    cache = JwksCache(JWKS_URL, client)

    with pytest.raises(TokenError):
        cache.verify(api_token("u1", "access"), API_URL, API_URL)
    assert "evil.test" not in hosts


@pytest.mark.parametrize(("member", "value"), [("use", "enc"), ("alg", "RS512")])
def test_a_key_published_for_another_use_does_not_verify(member: str, value: str) -> None:
    jwks = {"keys": [{**JWKS["keys"][0], member: value}]}
    client = httpx2.Client(
        transport=httpx2.MockTransport(lambda _r: httpx2.Response(200, json=jwks))
    )
    cache = JwksCache(JWKS_URL, client)

    with pytest.raises(TokenError):
        cache.verify(api_token("u1", "access"), API_URL, API_URL)


def test_a_stale_key_set_verifies_only_up_to_the_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    up = [True]

    def handle(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json=JWKS) if up[0] else httpx2.Response(503)

    cache = JwksCache(JWKS_URL, httpx2.Client(transport=httpx2.MockTransport(handle)))
    kid = str(JWKS["keys"][0]["kid"])
    cache.key(kid)
    up[0] = False

    # Past the fresh window, a failed refetch keeps the cached set verifying.
    clock[0] += MAX_AGE + 1
    cache.key(kid)
    clock[0] += MAX_STALE - MAX_AGE - 2
    cache.key(kid)

    # Past the ceiling it stops, whether a refetch is due or held off.
    clock[0] += 1
    with pytest.raises(TokenError):
        cache.key(kid)
    with pytest.raises(TokenError):
        cache.key(kid)

    # A fetch that succeeds again restores it.
    up[0] = True
    clock[0] += REFETCH_INTERVAL + 1
    assert cache.key(kid) is not None
