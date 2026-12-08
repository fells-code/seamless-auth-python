from __future__ import annotations

import json
import logging
import threading
from typing import Any

import httpx2
import pytest
from conftest import (
    API_URL,
    TEST_SECRET,
    TEST_SERVICE,
    FakeApi,
    access,
    api_token,
    call,
    pre_auth,
    raw_cookie,
    respond,
    service_claims,
    session,
    signed_cookie,
)

from seamless_auth import Adapter, Delivery, TrustedProxies
from seamless_auth._adapter import (
    DELIVERY_SUBJECT,
    MAX_BODY_BYTES,
    PROXY_SUBJECT,
    _is_json_content_type,
)
from seamless_auth._jwt import sign_hs256, verify_hs256

REFRESH = signed_cookie("seamless-refresh", {"sub": "u1", "refreshToken": "r1"})


def test_login_stores_the_pre_auth_token_and_picks_the_body(api: FakeApi) -> None:
    api.on(
        "POST",
        "/login",
        respond(
            200,
            {
                "message": "Success",
                "identifierType": "email",
                "loginMethods": ["email_otp"],
                "sub": "u1",
                "ttl": 300,
                "token": api_token("u1", "ephemeral"),
            },
        ),
    )

    r = call(api.adapter(), "POST", "/login", body='{"identifier":"a@b.test"}')

    assert r.status == 200
    assert "token" not in r.body and "sub" not in r.body, r.body
    assert r.body["identifierType"] == "email"
    cookie = r.cookies["seamless-ephemeral"]
    assert cookie.max_age == 300
    assert cookie.http_only and cookie.secure and cookie.same_site == "Lax" and cookie.path == "/"
    header = cookie.header()
    for part in ("Path=/", "Max-Age=300", "HttpOnly", "Secure", "SameSite=Lax"):
        assert part in header


def test_a_session_route_sets_cookies_and_strips_tokens(api: FakeApi) -> None:
    api.on("POST", "/totp/verify-login", respond(200, session()))

    r = call(
        api.adapter(), "POST", "/totp/verify-login", body='{"code":"123456"}', cookie=pre_auth()
    )

    assert r.status == 200, r.text
    recorded = api.calls_to("POST", "/totp/verify-login")[0]
    assert recorded.headers["authorization"] == "Bearer pre-auth"
    assert recorded.body == b'{"code":"123456"}'
    assert recorded.headers["content-type"] == "application/json"
    assert "token" not in r.body and "refreshToken" not in r.body
    assert r.cookies["seamless-access"].max_age == 900
    assert r.cookies["seamless-refresh"].max_age == 3600
    claims = verify_hs256(r.cookies["seamless-access"].value, TEST_SECRET)
    assert claims is not None
    assert (claims["sessionId"], claims["sub"], claims["kind"]) == ("s-1", "u1", "access")


def test_a_session_that_does_not_verify_is_refused(api: FakeApi) -> None:
    forged = {**session(), "sub": "someone-else"}
    api.on("POST", "/totp/verify-login", respond(200, forged))

    r = call(api.adapter(), "POST", "/totp/verify-login", body="{}", cookie=pre_auth())

    assert r.status == 502
    assert not r.cookies


def test_a_session_signed_by_another_key_is_refused(api: FakeApi) -> None:
    claims = {"sub": "u1", "typ": "access", "iss": API_URL, "aud": API_URL}
    forged = {**session(), "token": sign_hs256(claims, TEST_SECRET, 60, "k1")}
    api.on("POST", "/totp/verify-login", respond(200, forged))

    r = call(api.adapter(), "POST", "/totp/verify-login", body="{}", cookie=pre_auth())

    assert r.status == 502
    assert not r.cookies


def test_an_issued_session_must_carry_the_expected_token_type(api: FakeApi) -> None:
    wrong = {**session(), "token": api_token("u1", "ephemeral")}
    api.on("POST", "/totp/verify-login", respond(200, wrong))
    r = call(api.adapter(), "POST", "/totp/verify-login", body="{}", cookie=pre_auth())
    assert r.status == 502, "session from an ephemeral token"
    assert not r.cookies

    api.on(
        "POST",
        "/login",
        respond(
            200, {"message": "ok", "sub": "u1", "ttl": 300, "token": api_token("u1", "access")}
        ),
    )
    r = call(api.adapter(), "POST", "/login", body="{}")
    assert r.status == 502, "pre-auth from an access token"
    assert not r.cookies


def test_bearer_transport_returns_the_whole_body_and_no_cookies(api: FakeApi) -> None:
    body = session()
    api.on("POST", "/totp/verify-login", respond(200, body))

    r = call(
        api.adapter(),
        "POST",
        "/totp/verify-login",
        body="{}",
        headers={"x-seamless-auth-transport": "bearer", "authorization": "Bearer client-token"},
    )

    assert r.status == 200
    assert r.body["token"] == body["token"] and r.body["refreshToken"] == "refresh-u1"
    assert not r.cookies
    assert (
        api.calls_to("POST", "/totp/verify-login")[0].headers["authorization"]
        == "Bearer client-token"
    )


def test_a_missing_access_cookie_is_restored_from_the_refresh_cookie_once(api: FakeApi) -> None:
    refreshes = 0
    gate = threading.Event()

    def refresh(_req: httpx2.Request) -> httpx2.Response:
        nonlocal refreshes
        refreshes += 1
        gate.wait(2)
        return httpx2.Response(200, json=session())

    api.on("POST", "/refresh", refresh)
    api.on("GET", "/users/me", respond(200, {"user": {"id": "u1"}}))
    adapter = api.adapter()

    results: list[Any] = [None] * 3

    def run(i: int) -> None:
        results[i] = call(adapter, "GET", "/users/me", cookie=REFRESH)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    gate.set()
    for t in threads:
        t.join()

    for r in results:
        assert r.status == 200, r.text
        assert "seamless-access" in r.cookies and "seamless-refresh" in r.cookies
    assert refreshes == 1

    recorded = api.calls_to("POST", "/refresh")[0]
    assert recorded.headers["authorization"] == "Bearer r1"
    service = service_claims(recorded)
    assert service["sub"] == "u1" and service["refreshToken"] == "r1"
    assert service["aud"] == "seamless-auth" and service["iss"] == "seamless-portal-api"


def test_a_failed_refresh_is_not_shared(api: FakeApi) -> None:
    api.on("POST", "/refresh", respond(401, {"error": "refresh_token_reused"}))
    adapter = api.adapter()

    call(adapter, "GET", "/users/me", cookie=REFRESH)
    call(adapter, "GET", "/users/me", cookie=REFRESH)

    assert len(api.calls_to("POST", "/refresh")) == 2


def test_a_failed_refresh_clears_the_session(api: FakeApi) -> None:
    api.on("POST", "/refresh", respond(401, {"error": "refresh_token_reused"}))

    r = call(api.adapter(), "GET", "/users/me", cookie=REFRESH)

    assert r.status == 401
    assert isinstance(r.body["error"], str)
    assert r.cleared("seamless-access") and r.cleared("seamless-refresh")


def test_an_altered_access_cookie_is_refused_without_refreshing(api: FakeApi) -> None:
    r = call(api.adapter(), "GET", "/users/me", cookie=f"{access()}x; {REFRESH}")

    assert r.status == 401
    assert not api.calls_to("POST", "/refresh")


def test_post_refresh_rotates_both_cookies_and_returns_no_tokens(api: FakeApi) -> None:
    api.on("POST", "/refresh", respond(200, session()))

    r = call(api.adapter(), "POST", "/refresh", cookie=REFRESH)

    assert r.status == 200, r.text
    assert "token" not in r.body and "refreshToken" not in r.body
    assert "seamless-access" in r.cookies and "seamless-refresh" in r.cookies


BEARER_REFRESH = {"x-seamless-auth-transport": "bearer", "authorization": "Bearer r1"}


def _start(n: int, run: Any) -> tuple[list[threading.Thread], list[Any]]:
    results: list[Any] = [None] * n

    def one(i: int) -> None:
        results[i] = run()

    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    return threads, results


def _gated_refresh(api: FakeApi) -> tuple[threading.Event, threading.Event]:
    started = threading.Event()
    gate = threading.Event()

    def refresh(_req: httpx2.Request) -> httpx2.Response:
        started.set()
        gate.wait(2)
        return httpx2.Response(200, json=session())

    api.on("POST", "/refresh", refresh)
    return started, gate


def test_bearer_refresh_in_flight_is_shared_for_one_refresh_token(api: FakeApi) -> None:
    started, gate = _gated_refresh(api)
    adapter = api.adapter()

    first: list[Any] = []
    leader = threading.Thread(
        target=lambda: first.append(call(adapter, "POST", "/refresh", headers=BEARER_REFRESH))
    )
    leader.start()
    assert started.wait(2)
    threads, results = _start(2, lambda: call(adapter, "POST", "/refresh", headers=BEARER_REFRESH))
    gate.set()
    leader.join()
    for t in threads:
        t.join()

    assert first[0].status == 200
    assert first[0].body["refreshToken"] == "refresh-u1"
    for r in results:
        assert r.body == first[0].body
    assert len(api.calls_to("POST", "/refresh")) == 1
    assert not first[0].cookies


def test_a_bearer_replay_after_its_rotation_finished_reaches_the_api(api: FakeApi) -> None:
    api.on("POST", "/refresh", respond(200, session()))
    adapter = api.adapter()

    first = call(adapter, "POST", "/refresh", headers=BEARER_REFRESH)
    api.on("POST", "/refresh", respond(401, {"error": "refresh_token_reused"}))
    replay = call(adapter, "POST", "/refresh", headers=BEARER_REFRESH)

    assert first.status == 200
    assert replay.status == 401
    assert replay.body == {"error": "refresh_token_reused"}
    assert len(api.calls_to("POST", "/refresh")) == 2
    assert not adapter._refreshes._flights


def test_a_cookie_replay_inside_the_window_gets_the_same_rotation(api: FakeApi) -> None:
    api.on("POST", "/refresh", respond(200, session()))
    adapter = api.adapter()

    first = call(adapter, "POST", "/refresh", cookie=REFRESH)
    replay = call(adapter, "POST", "/refresh", cookie=REFRESH)
    restored = call(adapter, "GET", "/users/me", cookie=REFRESH)

    assert first.status == 200 and replay.status == 200
    for name in ("seamless-access", "seamless-refresh"):
        assert replay.cookies[name].value == first.cookies[name].value, name
        assert restored.cookies[name].value == first.cookies[name].value, name
    assert len(api.calls_to("POST", "/refresh")) == 1


def test_a_cookie_replay_after_the_window_reaches_the_api(
    api: FakeApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr("seamless_auth._refresh.time.monotonic", lambda: clock[0])
    api.on("POST", "/refresh", respond(200, session()))
    adapter = api.adapter()

    first = call(adapter, "POST", "/refresh", cookie=REFRESH)
    clock[0] += 5.5
    api.on("POST", "/refresh", respond(401, {"error": "refresh_token_reused"}))
    replay = call(adapter, "POST", "/refresh", cookie=REFRESH)

    assert first.status == 200
    assert replay.status == 401
    assert replay.cleared("seamless-access") and replay.cleared("seamless-refresh")
    assert len(api.calls_to("POST", "/refresh")) == 2
    assert not adapter._refreshes._flights


def test_a_bearer_replay_inside_the_cookie_window_still_reaches_the_api(api: FakeApi) -> None:
    api.on("POST", "/refresh", respond(200, session()))
    adapter = api.adapter()

    cookie = call(adapter, "POST", "/refresh", cookie=REFRESH)
    first = call(adapter, "POST", "/refresh", headers=BEARER_REFRESH)
    replay = call(adapter, "POST", "/refresh", headers=BEARER_REFRESH)

    assert cookie.status == 200 and first.status == 200 and replay.status == 200
    assert len(api.calls_to("POST", "/refresh")) == 3


def test_bearer_refresh_without_a_token_is_401(api: FakeApi) -> None:
    r = call(api.adapter(), "POST", "/refresh", headers={"x-seamless-auth-transport": "bearer"})
    assert r.status == 401


def test_logout_answers_204_and_clears_even_when_the_api_refuses(api: FakeApi) -> None:
    api.on("DELETE", "/logout", respond(500, {"error": "boom"}))
    adapter = api.adapter()

    r = call(adapter, "DELETE", "/logout", cookie=access())
    assert r.status == 500
    for name in ("seamless-access", "seamless-ephemeral", "seamless-refresh"):
        assert r.cleared(name), name

    api.on("DELETE", "/logout", respond(200, {"message": "ok"}))
    r = call(adapter, "DELETE", "/logout", cookie=access())
    assert r.status == 204
    assert r.text == ""


@pytest.mark.parametrize("path", ["/logout", "/logout/", "//logout", "/LOGOUT"])
def test_logout_clears_even_when_the_session_is_unreadable(api: FakeApi, path: str) -> None:
    r = call(api.adapter(), "DELETE", path, cookie=f"{access()}x; {REFRESH}")

    assert r.status == 401
    for name in ("seamless-access", "seamless-ephemeral", "seamless-refresh"):
        assert r.cleared(name), name


def test_logout_clears_a_custom_named_pre_auth_cookie(api: FakeApi) -> None:
    api.on("DELETE", "/logout", respond(200, {"message": "ok"}))
    adapter = api.adapter(pre_auth_cookie_name="app-pre-auth")

    for cookie in (access(), f"{access()}x"):
        r = call(adapter, "DELETE", "/logout", cookie=cookie)
        for name in ("seamless-access", "seamless-ephemeral", "app-pre-auth", "seamless-refresh"):
            assert r.cleared(name), (cookie, name)


def _capture() -> tuple[list[Delivery], Any]:
    got: list[Delivery] = []
    return got, got.append


def test_delivery_routes_hand_the_message_to_the_application(api: FakeApi) -> None:
    api.on(
        "POST",
        "/otp/generate-login-email-otp",
        respond(
            200,
            {
                "message": "success",
                "token": "re-minted",
                "delivery": {"kind": "otp_email", "to": "a@b.test", "token": "123456"},
            },
        ),
    )
    got, deliver = _capture()

    r = call(
        api.adapter(deliver=deliver), "POST", "/otp/generate-login-email-otp", cookie=pre_auth()
    )

    assert r.status == 200
    assert r.body == {"message": "success"}, (
        "the re-minted token and the delivery must not reach the browser"
    )
    assert (got[0].kind, got[0].to, got[0].token) == ("otp_email", "a@b.test", "123456")
    recorded = api.calls_to("POST", "/otp/generate-login-email-otp")[0]
    assert recorded.headers["x-seamless-auth-delivery-mode"] == "external"
    assert service_claims(recorded)["sub"] == DELIVERY_SUBJECT


def test_bearer_transport_strips_the_delivery_payload_too(api: FakeApi) -> None:
    api.on(
        "POST",
        "/otp/generate-login-email-otp",
        respond(
            200,
            {
                "message": "success",
                "token": "re-minted",
                "delivery": {"kind": "otp_email", "to": "a@b.test", "token": 123456},
            },
        ),
    )
    got, deliver = _capture()

    r = call(
        api.adapter(deliver=deliver),
        "POST",
        "/otp/generate-login-email-otp",
        headers={"x-seamless-auth-transport": "bearer", "authorization": "Bearer pre-auth"},
    )

    assert r.status == 200
    assert "delivery" not in r.body
    assert r.body["token"] == "re-minted", "a bearer client keeps the re-minted token"
    assert got[0].token == "123456"


def test_an_async_deliver_callback_is_awaited(api: FakeApi) -> None:
    api.on(
        "POST",
        "/magic-link",
        respond(
            200, {"message": "sent", "delivery": {"kind": "magic_link_email", "to": "a@b.test"}}
        ),
    )
    got: list[Delivery] = []

    async def deliver(delivery: Delivery) -> None:
        got.append(delivery)

    r = call(api.adapter(deliver=deliver), "POST", "/magic-link", cookie=pre_auth())

    assert r.status == 200
    assert got[0].to == "a@b.test"


def test_a_failed_delivery_is_reported(api: FakeApi) -> None:
    api.on(
        "POST",
        "/magic-link",
        respond(
            200,
            {
                "message": "sent",
                "delivery": {
                    "kind": "magic_link_email",
                    "to": "a@b.test",
                    "magicLinkUrl": "https://x",
                },
            },
        ),
    )

    def deliver(_d: Delivery) -> None:
        raise RuntimeError("smtp down")

    r = call(api.adapter(deliver=deliver), "POST", "/magic-link", cookie=pre_auth())

    assert r.status == 502
    assert r.body["error"] == "delivery_failed"


def test_a_failing_async_delivery_is_not_sent_twice(api: FakeApi) -> None:
    api.on(
        "POST",
        "/magic-link",
        respond(
            200, {"message": "sent", "delivery": {"kind": "magic_link_email", "to": "a@b.test"}}
        ),
    )
    attempts = 0

    async def deliver(_d: Delivery) -> None:
        nonlocal attempts
        attempts += 1
        raise RuntimeError("smtp down")

    r = call(api.adapter(deliver=deliver), "POST", "/magic-link", cookie=pre_auth())

    assert r.status == 502
    assert attempts == 1


def test_without_deliver_the_api_sends_the_message(api: FakeApi) -> None:
    api.on("POST", "/magic-link", respond(200, {"message": "sent"}))

    call(api.adapter(), "POST", "/magic-link", cookie=pre_auth())

    recorded = api.calls_to("POST", "/magic-link")[0]
    assert "x-seamless-auth-delivery-mode" not in recorded.headers
    assert service_claims(recorded)["sub"] == PROXY_SUBJECT


def test_upstream_failures_pass_through(api: FakeApi) -> None:
    api.on("POST", "/login", respond(400, {"error": "invalid_request", "details": {"issues": []}}))
    adapter = api.adapter()

    r = call(adapter, "POST", "/login", body="{}")
    assert r.status == 400
    assert r.body["error"] == "invalid_request" and isinstance(r.body["details"], dict)

    api.on("POST", "/login", lambda _r: httpx2.Response(429, text="Too many requests"))
    r = call(adapter, "POST", "/login", body="{}")
    assert r.status == 429
    assert r.body["error"] == "upstream_error"


def test_downloads_stream_unparsed(api: FakeApi) -> None:
    api.on(
        "GET",
        "/admin/auth-events/export",
        lambda _r: httpx2.Response(
            200,
            content=b'{"a":1}\n{"b":2}\n',
            headers={
                "content-type": "application/x-ndjson",
                "content-disposition": 'attachment; filename="events.ndjson"',
            },
        ),
    )

    r = call(api.adapter(), "GET", "/admin/auth-events/export?from=x", cookie=access())

    assert r.status == 200
    assert r.text == '{"a":1}\n{"b":2}\n'
    assert "content-disposition" in r.headers
    assert r.headers["x-content-type-options"] == "nosniff"
    assert api.calls_to("GET", "/admin/auth-events/export")[0].query == "from=x"


@pytest.mark.parametrize(
    "path",
    [
        "/no-such-route",
        "/admin/users/..",
        "/admin/users/%2E%2E",
        "/admin/users/%2e",
        "/admin/users/%zz",
        "/admin/users/%+1",
    ],
)
def test_unknown_routes_and_dot_segments_are_404(api: FakeApi, path: str) -> None:
    r = call(api.adapter(), "GET", path, cookie=access())
    assert r.status == 404
    assert not api.calls_to("GET", "/admin/users")


def test_parameters_are_re_escaped_upstream(api: FakeApi) -> None:
    api.on("GET", "/admin/users/a%2Fb%3Fc", respond(200, {"ok": True}))

    r = call(api.adapter(), "GET", "/admin/users/a%2Fb%3Fc", cookie=access())

    assert r.status == 200, r.text


def test_an_oversized_body_is_413(api: FakeApi) -> None:
    from seamless_auth import AuthRequest, Headers

    res = api.adapter().handle(
        AuthRequest(
            "POST",
            "/login",
            headers=Headers([("content-type", "application/json")]),
            body_too_large=True,
        )
    )

    assert res.status == 413
    assert not api.calls_to("POST", "/login")
    assert MAX_BODY_BYTES == 1 << 20


def test_a_body_that_is_not_json_is_refused_before_anything_is_spent(api: FakeApi) -> None:
    adapter = api.adapter(insecure_cookies=True)
    # What a cross-site form with enctype="text/plain" sends.
    forged = '{"code":"attacker","state":"attacker","x":"="}'

    for content_type, cookie in [
        ("text/plain", None),
        (None, None),
        ("application/x-www-form-urlencoded", None),
        ("text/plain", REFRESH),
    ]:
        path = "/users/credentials" if cookie else "/oauth/mock/callback"
        r = call(adapter, "POST", path, body=forged, content_type=content_type, cookie=cookie)
        assert r.status == 415, (content_type, r.text)
    assert not api.calls_to("POST", "/oauth/mock/callback")
    assert not api.calls_to("POST", "/refresh"), "a refused body must not spend the refresh token"

    api.on("POST", "/oauth/mock/callback", respond(400, {"error": "invalid_request"}))
    r = call(
        adapter,
        "POST",
        "/oauth/mock/callback",
        body="{}",
        content_type="application/json; charset=utf-8",
    )
    assert r.status == 400
    api.on("GET", "/users/me", respond(200, {"user": {}}))
    assert call(adapter, "GET", "/users/me", cookie=access()).status == 200


def test_cross_site_state_changes_are_blocked(api: FakeApi) -> None:
    adapter = api.adapter(allowed_origins=["https://app.example"])

    assert (
        call(adapter, "POST", "/login", body="{}", headers={"sec-fetch-site": "cross-site"}).status
        == 403
    )
    assert (
        call(
            adapter, "POST", "/login", body="{}", headers={"origin": "https://evil.example"}
        ).status
        == 403
    )
    assert call(adapter, "POST", "/login", body="{}", headers={"origin": "null"}).status == 403

    api.on("POST", "/login", respond(400, {"error": "invalid_request"}))
    r = call(adapter, "POST", "/login", body="{}", headers={"origin": "https://APP.example"})
    assert r.status == 400


def test_a_native_bearer_client_passes_the_origin_check(api: FakeApi) -> None:
    api.on("POST", "/login", respond(400, {"error": "invalid_request"}))
    adapter = api.adapter(allowed_origins=["https://app.example"])
    # A native client sends neither fetch metadata nor an Origin.
    r = call(adapter, "POST", "/login", body="{}", headers={"x-seamless-auth-transport": "bearer"})
    assert r.status == 400, r.text
    r = call(
        adapter,
        "POST",
        "/login",
        body="{}",
        headers={"x-seamless-auth-transport": "bearer", "origin": "https://evil.example"},
    )
    assert (r.status, r.body) == (403, {"error": "cross_site_request_blocked"})


@pytest.mark.parametrize("headers", [{"sec-fetch-site": "cross-site"}, {"origin": "null"}])
def test_bearer_transport_gets_the_origin_check(api: FakeApi, headers: dict[str, str]) -> None:
    api.on("POST", "/recovery-codes", respond(200, {"ok": True}))
    adapter = api.adapter()

    r = call(
        adapter,
        "POST",
        "/recovery-codes",
        content_type=None,
        headers={"x-seamless-auth-transport": "bearer", "authorization": "Bearer t", **headers},
    )

    assert (r.status, r.body) == (403, {"error": "cross_site_request_blocked"}), r.text
    assert not r.cookies, "a bearer reply writes no cookies"
    assert not api.calls_to("POST", "/recovery-codes")


APP = "https://app.example"
SIBLING = "https://evil.app.example"
ORIGIN_CASES = [
    # (allowlist, same_site, method, sec-fetch-site, origin, blocked)
    (None, "None", "POST", "cross-site", None, True),
    (None, "None", "POST", "same-origin", None, False),
    # Without an allowlist the Origin must match Host, and these send no Host.
    (None, "None", "POST", "same-site", None, True),
    (None, "None", "POST", "same-site", "https://evil.example", True),
    (None, "None", "POST", "same-site", "null", True),
    (None, "None", "POST", None, None, False),
    (None, "None", "POST", None, "null", True),
    (None, "None", "POST", None, "https://evil.example", True),
    # An unknown fetch metadata value is taken for cross-site.
    (None, "None", "POST", "same-planet", None, True),
    ((APP,), "None", "POST", "same-planet", APP, True),
    (None, "None", "GET", "cross-site", None, False),
    (None, "None", "OPTIONS", "cross-site", None, False),
    # Whatever the SameSite setting.
    (None, "Lax", "POST", "cross-site", None, True),
    (None, "Strict", "POST", "cross-site", None, True),
    (None, "Lax", "POST", None, "null", True),
    ((APP,), "Lax", "POST", "same-site", "https://evil.example", True),
    ((APP,), "Lax", "POST", None, "https://evil.example", True),
    ((APP,), "Strict", "POST", "same-site", APP, False),
    ((APP,), "None", "POST", None, APP, False),
    ((APP,), "None", "POST", None, "https://evil.example", True),
    # Neither header is no browser form, so it passes; the body gate still applies.
    ((APP,), "None", "POST", None, None, False),
    ((APP,), "Lax", "POST", None, None, False),
    # A sibling subdomain is same-site, so the header alone cannot tell it from the app.
    ((APP,), "None", "POST", "same-site", "https://evil.example", True),
    ((APP,), "None", "POST", "same-site", None, True),
    ((APP,), "None", "POST", "same-site", "null", True),
    ((APP,), "None", "POST", "same-site", "https://APP.example", False),
    ((APP,), "None", "POST", "SAME-SITE", APP, False),
    ((APP,), "None", "POST", "same-origin", "https://adapter.example", False),
    ((APP,), "None", "POST", "same-origin", None, False),
    ((APP,), "None", "POST", "none", None, False),
    ((APP,), "None", "POST", "cross-site", APP, True),
    ((APP,), "None", "POST", "Cross-Site", APP, True),
    ((APP,), "None", "GET", "same-site", "https://evil.example", False),
    # A configured empty allowlist is strict: only same-origin requests pass.
    ((), "None", "POST", "same-site", APP, True),
    ((), "Lax", "POST", "same-site", APP, True),
    ((), "None", "POST", None, APP, True),
    ((), "None", "POST", None, None, False),
    ((), "None", "POST", "same-origin", None, False),
    ((), "None", "GET", "same-site", APP, False),
    # Origin: null is refused first, whatever the fetch metadata or allowlist says.
    (None, "None", "POST", "same-origin", "null", True),
    (None, "None", "POST", "none", "null", True),
    ((APP,), "None", "POST", "same-origin", "null", True),
    (None, "Lax", "POST", "same-origin", " NULL ", True),
    (None, "None", "POST", None, "Null", True),
    (None, "None", "POST", "same-site", " null", True),
    (None, "None", "GET", "same-origin", "null", False),
    # Neither normalizes to an origin, so neither can match the other.
    (("not an origin",), "None", "POST", "same-site", "also not one", True),
    (("not an origin",), "None", "POST", None, "also not one", True),
    (("",), "None", "POST", "same-site", "", True),
]


OriginCase = tuple[tuple[str, ...] | None, str, str, str | None, str | None, bool]


@pytest.mark.parametrize("case", ORIGIN_CASES)
def test_the_origin_check(api: FakeApi, case: OriginCase) -> None:
    allowlist, same_site, method, site, origin, blocked = case
    api.on(method, "/login", respond(400, {"error": "invalid_request"}))
    adapter = api.adapter(allowed_origins=allowlist, same_site=same_site)
    headers = {k: v for k, v in (("sec-fetch-site", site), ("origin", origin)) if v is not None}

    r = call(adapter, method, "/login", body="{}" if method == "POST" else None, headers=headers)

    if blocked:
        assert (r.status, r.body) == (403, {"error": "cross_site_request_blocked"})
        assert not api.calls_to(method, "/login")
    else:
        assert r.status != 403, r.text


HOST_CASES = [
    # (host, sec-fetch-site, origin, blocked)
    ("app.example", None, APP, False),
    ("app.example", "same-site", APP, False),
    ("APP.example", "same-site", "https://app.EXAMPLE", False),
    ("app.example:443", "same-site", APP, False),
    ("app.example", None, "https://app.example:443", False),
    ("app.example:8443", None, "https://app.example:8443", False),
    ("localhost:8000", None, "http://localhost:8000", False),
    ("[::1]:8000", None, "http://[::1]:8000", False),
    # A sibling subdomain is same-site, but not the host the request was sent to.
    ("app.example", "same-site", SIBLING, True),
    ("app.example", None, SIBLING, True),
    ("app.example", None, "https://evil.example", True),
    ("app.example", None, "https://app.example:8443", True),
    ("app.example:8443", None, APP, True),
    ("app.example", None, "http://app.example:443", True),
    ("app.example", "same-site", None, True),
    ("app.example", None, "not an origin", True),
    (None, None, APP, True),
    ("", None, APP, True),
    # Fetch metadata that settles it still does, Host or not.
    ("app.example", "cross-site", APP, True),
    ("app.example", "same-origin", SIBLING, False),
    ("app.example", None, None, False),
]


@pytest.mark.parametrize(("host", "site", "origin", "blocked"), HOST_CASES)
def test_without_an_allowlist_the_origin_must_match_the_host(
    api: FakeApi, host: str | None, site: str | None, origin: str | None, blocked: bool
) -> None:
    api.on("POST", "/login", respond(400, {"error": "invalid_request"}))
    adapter = api.adapter()
    headers = {
        k: v
        for k, v in (("host", host), ("sec-fetch-site", site), ("origin", origin))
        if v is not None
    }

    r = call(adapter, "POST", "/login", body="{}", headers=headers)

    if blocked:
        assert (r.status, r.body) == (403, {"error": "cross_site_request_blocked"})
        assert not api.calls_to("POST", "/login")
    else:
        assert r.status != 403, r.text


def test_the_allowlist_replaces_the_host_check(api: FakeApi) -> None:
    api.on("POST", "/login", respond(400, {"error": "invalid_request"}))
    adapter = api.adapter(allowed_origins=["https://web.example"])

    def status(origin: str) -> int:
        headers = {"host": "api.example", "sec-fetch-site": "same-site", "origin": origin}
        return call(adapter, "POST", "/login", body="{}", headers=headers).status

    assert status("https://web.example") != 403
    assert status("https://api.example") == 403


def test_cookies_default_to_same_site_lax(api: FakeApi) -> None:
    api.on(
        "POST",
        "/login",
        respond(200, {"sub": "u1", "ttl": 300, "token": api_token("u1", "ephemeral")}),
    )
    for adapter in (api.adapter(), api.adapter(insecure_cookies=True)):
        r = call(adapter, "POST", "/login", body="{}")
        assert r.cookies["seamless-ephemeral"].same_site == "Lax"
    r = call(api.adapter(same_site="None"), "POST", "/login", body="{}")
    assert r.cookies["seamless-ephemeral"].same_site == "None"


# Cookie-authenticated routes a forged form POST can drive with no body at all.
FORM_POST_TARGETS = ["/recovery-codes", "/totp/enroll/start", "/admin/applications/app-1/secret"]


@pytest.mark.parametrize("path", FORM_POST_TARGETS)
@pytest.mark.parametrize("site", ["same-site", None])
@pytest.mark.parametrize("same_site", ["Lax", "None"])
def test_a_body_less_form_post_does_not_reach_a_cookie_route(
    api: FakeApi, path: str, site: str | None, same_site: str
) -> None:
    api.on("POST", path, respond(200, {"ok": True}))
    adapter = api.adapter(same_site=same_site)
    # What a sibling subdomain's <form method="post"> sends: no body, a form
    # content type, and either same-site fetch metadata or none at all.
    headers = {"content-type": "application/x-www-form-urlencoded", "origin": SIBLING}
    if site is not None:
        headers["sec-fetch-site"] = site

    r = call(adapter, "POST", path, cookie=access(), headers=headers)

    assert r.status in (403, 415), r.text
    assert not api.calls_to("POST", path)


@pytest.mark.parametrize("same_site", ["Lax", "Strict", "None"])
@pytest.mark.parametrize(
    ("method", "path"), [("POST", "/refresh"), ("DELETE", "/logout"), ("DELETE", "/logout/all")]
)
def test_refresh_and_logout_get_the_origin_check_and_keep_the_cookies(
    api: FakeApi, same_site: str, method: str, path: str
) -> None:
    api.on("POST", "/refresh", respond(200, session()))
    api.on("DELETE", "/logout", respond(204, None))
    api.on("DELETE", "/logout/all", respond(204, None))
    adapter = api.adapter(allowed_origins=[APP], same_site=same_site)
    for headers in (
        {"sec-fetch-site": "cross-site"},
        {"sec-fetch-site": "same-site", "origin": SIBLING},
        {"origin": SIBLING},
    ):
        r = call(adapter, method, path, content_type=None, cookie=REFRESH, headers=headers)
        assert (r.status, r.body) == (403, {"error": "cross_site_request_blocked"}), headers
        assert not r.cookies, "a refused request must not clear the session"
    assert not api.calls_to(method, path)

    # Exempt from the content-type gate: the client sends these with no body. With
    # neither fetch metadata nor an Origin it passes the origin check too.
    r = call(adapter, method, path, content_type=None, cookie=REFRESH)
    assert r.status not in (403, 415), r.text


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_the_content_type_gate_answers_before_routing(api: FakeApi, method: str) -> None:
    adapter = api.adapter()

    r = call(adapter, method, "/no-such-route", content_type="text/plain", cookie=access())
    assert (r.status, r.body) == (415, {"error": "unsupported_media_type"})
    r = call(adapter, method, "/no-such-route", cookie=access())
    assert r.status == 404


def test_the_content_type_gate_leaves_refresh_and_logout_alone(api: FakeApi) -> None:
    adapter = api.adapter()

    r = call(adapter, "POST", "/refresh", content_type=None, cookie=REFRESH)
    assert r.status != 415, r.text
    for path in ("/logout", "/logout/all"):
        r = call(adapter, "DELETE", path, content_type="text/plain", cookie=access())
        assert r.status != 415, (path, r.text)


def test_a_state_change_with_no_body_needs_json_or_the_transport_header(api: FakeApi) -> None:
    api.on("POST", "/recovery-codes", respond(200, {"ok": True}))
    api.on("GET", "/recovery-codes", respond(200, {"ok": True}))
    adapter = api.adapter()

    for content_type in (None, "text/plain", "application/x-www-form-urlencoded"):
        r = call(adapter, "POST", "/recovery-codes", content_type=content_type, cookie=access())
        assert (r.status, r.body) == (415, {"error": "unsupported_media_type"}), content_type
    assert not api.calls_to("POST", "/recovery-codes")
    # Passing the origin check with neither header does not skip the body gate.
    strict = api.adapter(allowed_origins=[APP])
    r = call(strict, "POST", "/recovery-codes", content_type=None, cookie=access())
    assert r.status == 415
    assert not api.calls_to("POST", "/recovery-codes")

    assert call(adapter, "POST", "/recovery-codes", cookie=access()).status == 200
    for transport in ("cookie", "bearer"):
        r = call(
            adapter,
            "POST",
            "/recovery-codes",
            content_type=None,
            cookie=access(),
            headers={"x-seamless-auth-transport": transport, "authorization": "Bearer t"},
        )
        assert r.status == 200, (transport, r.text)
    # The header stands in for a content type only when there is no body to read.
    r = call(
        adapter,
        "POST",
        "/recovery-codes",
        body="{}",
        content_type="text/plain",
        cookie=access(),
        headers={"x-seamless-auth-transport": "cookie"},
    )
    assert r.status == 415
    r = call(adapter, "GET", "/recovery-codes", content_type=None, cookie=access())
    assert r.status == 200


@pytest.mark.parametrize("site", ["same-site", None, "cross-site"])
@pytest.mark.parametrize("same_site", ["Lax", "Strict"])
def test_the_allowlist_holds_whatever_the_same_site_setting(
    api: FakeApi, site: str | None, same_site: str
) -> None:
    api.on("POST", "/recovery-codes", respond(200, {"ok": True}))
    adapter = api.adapter(allowed_origins=[APP], same_site=same_site)
    headers = {"origin": SIBLING}
    if site is not None:
        headers["sec-fetch-site"] = site

    r = call(adapter, "POST", "/recovery-codes", body="{}", cookie=access(), headers=headers)

    assert (r.status, r.body) == (403, {"error": "cross_site_request_blocked"})
    assert not api.calls_to("POST", "/recovery-codes")


def test_the_live_manifest_adds_routes(api: FakeApi) -> None:
    api.manifest = {
        "schemaVersion": 1,
        "routes": [{"method": "GET", "path": "/brand-new/{id}", "credential": "access"}],
    }
    api.on("GET", "/brand-new/a%20b", respond(200, {"fresh": True}))
    adapter = api.adapter(disable_manifest_fetch=False)

    for _ in range(2):
        r = call(adapter, "GET", "/brand-new/a%20b", cookie=access())
        assert r.status == 200, r.text
        assert r.body["fresh"] is True
    assert len(api.calls_to("GET", "/.well-known/seamless-adapter.json")) == 1


def test_a_manifest_with_unknown_effects_is_refused_for_the_bundled_one(
    api: FakeApi, caplog: pytest.LogCaptureFixture
) -> None:
    api.manifest = {
        "schemaVersion": 1,
        "routes": [{"method": "GET", "path": "/brand-new", "credential": "superuser"}],
    }
    adapter = api.adapter(disable_manifest_fetch=False)

    with caplog.at_level(logging.WARNING, logger="seamless_auth"):
        assert call(adapter, "GET", "/brand-new", cookie=access()).status == 404
    api.on("GET", "/users/me", respond(200, {"user": {}}))
    assert call(adapter, "GET", "/users/me", cookie=access()).status == 200, (
        "the bundled manifest still serves"
    )


def test_forwards_the_client_address_and_user_agent(api: FakeApi) -> None:
    api.on("POST", "/login", respond(400, {"error": "x"}))
    adapter = api.adapter(resolve_client_ip=TrustedProxies(["192.0.2.1"]))

    call(
        adapter,
        "POST",
        "/login",
        body="{}",
        peer="192.0.2.1",
        headers={"x-forwarded-for": "6.6.6.6, 203.0.113.50", "user-agent": "b" * 600},
    )

    recorded = api.calls_to("POST", "/login")[0]
    assert recorded.headers["x-seamless-client-ip"] == "203.0.113.50"
    assert len(recorded.headers["x-seamless-client-user-agent"]) == 512
    service = service_claims(recorded)
    assert service["sub"] == PROXY_SUBJECT and service["iss"] == "seamless-portal-api"


def test_without_a_resolver_the_peer_is_the_client(api: FakeApi) -> None:
    api.on("POST", "/login", respond(400, {"error": "x"}))

    call(
        api.adapter(),
        "POST",
        "/login",
        body="{}",
        peer="::ffff:198.51.100.7",
        headers={"x-forwarded-for": "6.6.6.6"},
    )

    assert api.calls_to("POST", "/login")[0].headers["x-seamless-client-ip"] == "198.51.100.7"


def test_redirects_from_the_api_are_not_followed() -> None:
    api = FakeApi()
    api.on(
        "POST",
        "/login",
        lambda _r: httpx2.Response(307, headers={"location": f"{API_URL}/elsewhere"}),
    )
    # The default client, not the test one: it is the default that must not follow.
    adapter = Adapter(
        auth_server_url=API_URL,
        cookie_secret=TEST_SECRET,
        service_secret=TEST_SERVICE,
        jwks_kid="test-main",
        disable_manifest_fetch=True,
    )
    adapter._client = httpx2.Client(transport=httpx2.MockTransport(api.handle))
    adapter._jwks._client = adapter._client

    r = call(adapter, "POST", "/login", body="{}")

    assert r.status == 307
    assert not api.calls_to("POST", "/elsewhere")


def test_cookies_only_count_in_their_own_slot(api: FakeApi) -> None:
    api.on("GET", "/users/me", respond(200, {"user": {"id": "u1"}}))
    adapter = api.adapter()

    r = call(
        adapter,
        "GET",
        "/users/me",
        cookie=raw_cookie("seamless-access", "ephemeral", {"sub": "u1", "token": "pre-auth"}),
    )
    assert r.status == 401
    assert not api.calls_to("GET", "/users/me")

    r = call(
        adapter,
        "GET",
        "/users/me",
        cookie=raw_cookie("seamless-refresh", "access", {"sub": "u1", "refreshToken": "r1"}),
    )
    assert r.status == 401
    assert not api.calls_to("POST", "/refresh")

    r = call(
        adapter,
        "POST",
        "/totp/verify-login",
        body="{}",
        cookie=raw_cookie("seamless-ephemeral", "access", {"sub": "u1", "token": "t"}),
    )
    assert r.status == 401
    assert not api.calls_to("POST", "/totp/verify-login")


def test_a_pre_auth_route_never_refreshes(api: FakeApi) -> None:
    r = call(api.adapter(), "POST", "/totp/verify-login", body="{}", cookie=REFRESH)
    assert r.status == 401
    assert not api.calls_to("POST", "/refresh")


@pytest.mark.parametrize("ttl", [0, -5, "soon", 1.5, None, True])
def test_an_unusable_ttl_is_refused(api: FakeApi, ttl: Any) -> None:
    api.on("POST", "/totp/verify-login", respond(200, {**session(), "ttl": ttl}))

    r = call(api.adapter(), "POST", "/totp/verify-login", body="{}", cookie=pre_auth())

    assert r.status == 502
    assert not r.cookies


def test_upstream_errors_are_logged_without_the_url(caplog: pytest.LogCaptureFixture) -> None:
    def refuse(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("connection refused", request=request)

    adapter = FakeApi().adapter(http_client=httpx2.Client(transport=httpx2.MockTransport(refuse)))
    with caplog.at_level(logging.WARNING, logger="seamless_auth"):
        r = call(adapter, "GET", "/magic-link/verify/secret-token?code=abc")

    assert r.status == 502
    assert "secret-token" not in caplog.text and "code=abc" not in caplog.text


@pytest.mark.parametrize(
    "options",
    [
        {"cookie_secret": "short"},
        {"service_secret": "short"},
        {"auth_server_url": ""},
        {"auth_server_url": "ftp://a"},
        {"cookie_domain": "a.example; Secure"},
        {"access_cookie_name": "bad name"},
        {"same_site": "Sometimes"},
    ],
)
def test_construction_refuses_weak_or_missing_configuration(options: dict[str, Any]) -> None:
    settings = {
        "auth_server_url": "https://a",
        "cookie_secret": TEST_SECRET,
        "service_secret": TEST_SERVICE,
        **options,
    }
    with pytest.raises(ValueError, match="seamless-auth"):
        Adapter(**settings)


@pytest.mark.parametrize(
    "url",
    [
        "http://auth.example.com",
        "HTTP://auth.example.com",
        "http://10.0.0.5:5312",
        "http://auth-api:5312",
    ],
)
def test_an_http_auth_server_url_is_refused_outside_local_development(url: str) -> None:
    settings: dict[str, Any] = {
        "auth_server_url": url,
        "cookie_secret": TEST_SECRET,
        "service_secret": TEST_SERVICE,
    }
    with pytest.raises(ValueError, match="auth_server_url must be https"):
        Adapter(**settings)
    Adapter(**settings, insecure_cookies=True)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:5312",
        "http://LOCALHOST",
        "http://127.0.0.1:5312",
        "http://127.10.0.1",
        "http://[::1]:5312",
        "https://auth.example.com",
    ],
)
def test_an_http_auth_server_url_on_a_loopback_host_is_allowed(url: str) -> None:
    Adapter(auth_server_url=url, cookie_secret=TEST_SECRET, service_secret=TEST_SERVICE)


@pytest.mark.parametrize(
    "url",
    ["http://localhost.example.com", "http://127.0.0.1.example.com", "http://[::ffff:10.0.0.1]"],
)
def test_a_loopback_lookalike_is_not_loopback(url: str) -> None:
    with pytest.raises(ValueError, match="auth_server_url must be https"):
        Adapter(auth_server_url=url, cookie_secret=TEST_SECRET, service_secret=TEST_SERVICE)


@pytest.mark.parametrize(
    ("content_type", "want"),
    [
        (None, True),
        ("application/json", True),
        ("application/json; charset=utf-8", True),
        ("Application/JSON", True),
        ("application/problem+json", True),
        ("application/x-ndjson", False),
        ("application/jsonl", False),
        ("text/csv", False),
        ("text/plain", False),
        ("application/json/extra", False),
    ],
)
def test_json_content_types(content_type: str | None, want: bool) -> None:
    assert _is_json_content_type(content_type) is want


def test_repr_redacts_credentials() -> None:
    from seamless_auth import User
    from seamless_auth._delivery import parse_delivery

    delivery = parse_delivery(
        {
            "kind": "otp_email",
            "to": "a@b.test",
            "token": "123456",
            "magicLinkUrl": "https://x/verify/secret",
        }
    )
    assert "123456" not in repr(delivery) and "secret" not in repr(delivery)
    assert "live-access-token" not in repr(User(id="u1", token="live-access-token"))
    assert TEST_SECRET not in repr(FakeApi().adapter())
    assert json.dumps({"ok": True})


def test_a_compressed_download_reaches_the_client_decoded(api: FakeApi) -> None:
    import gzip

    api.on(
        "GET",
        "/admin/auth-events/export",
        lambda _r: httpx2.Response(
            200,
            stream=httpx2.ByteStream(gzip.compress(b"line1\nline2\n")),
            headers={"content-type": "application/x-ndjson", "content-encoding": "gzip"},
        ),
    )

    r = call(api.adapter(), "GET", "/admin/auth-events/export", cookie=access())

    assert r.text == "line1\nline2\n"
    assert "content-encoding" not in r.headers


def test_httpx_request_logs_carry_no_upstream_path_or_query(
    api: FakeApi, caplog: pytest.LogCaptureFixture
) -> None:
    api.on("GET", "/magic-link/verify/SECRETTOKEN", respond(200, {"message": "ok"}))
    adapter = api.adapter()
    with caplog.at_level(logging.INFO, logger="httpx2"):
        call(adapter, "GET", "/magic-link/verify/SECRETTOKEN?code=OAUTHCODE")
        logging.getLogger("httpx2").info(
            "HTTP Request: %s %s", "GET", httpx2.URL("https://other.test/x?y=1")
        )

    assert "SECRETTOKEN" not in caplog.text and "OAUTHCODE" not in caplog.text
    assert f"{API_URL}/[redacted]" in caplog.text
    assert "https://other.test/x?y=1" in caplog.text, "only this adapter's calls are redacted"


def test_header_bytes_that_cannot_be_forwarded_never_fail_a_request(api: FakeApi) -> None:
    api.on("DELETE", "/logout", respond(200, {}))
    adapter = api.adapter()

    r = call(adapter, "DELETE", "/logout", cookie=access(), headers={"user-agent": "café/1"})
    assert r.status == 204
    assert r.cleared("seamless-access")
    assert "x-seamless-client-user-agent" not in api.calls_to("DELETE", "/logout")[0].headers

    r = call(
        adapter,
        "GET",
        "/users/me",
        headers={"x-seamless-auth-transport": "bearer", "authorization": "Bearer té"},
    )
    assert r.status == 401

    r = call(adapter, "GET", "/admin/users?q=\x01" + "x" * 70000, cookie=access())
    assert r.status in (404, 502), r.status


def test_an_unexpected_error_answers_500_without_details(
    api: FakeApi, caplog: pytest.LogCaptureFixture
) -> None:
    adapter = api.adapter()

    def explode() -> None:
        raise RuntimeError("secret detail")

    adapter._manifest.get = explode  # type: ignore[method-assign,assignment]
    with caplog.at_level(logging.ERROR, logger="seamless_auth"):
        r = call(adapter, "GET", "/users/me", cookie=access())

    assert r.status == 500
    assert r.body == {"error": "internal_error"}
    assert "secret detail" not in caplog.text


def test_a_sync_callback_returning_a_coroutine_is_awaited(api: FakeApi) -> None:
    api.on(
        "POST",
        "/magic-link",
        respond(
            200, {"message": "sent", "delivery": {"kind": "magic_link_email", "to": "a@b.test"}}
        ),
    )
    got: list[Delivery] = []

    async def send(delivery: Delivery) -> None:
        got.append(delivery)

    # A sync callable that returns a coroutine, which an iscoroutinefunction check misses.
    returns_coroutine = lambda d: send(d)  # noqa: E731, PLW0108
    r = call(api.adapter(deliver=returns_coroutine), "POST", "/magic-link", cookie=pre_auth())

    assert r.status == 200
    assert got[0].to == "a@b.test"


def test_config_repr_hides_the_secrets(api: FakeApi) -> None:
    text = repr(api.adapter().config)
    assert TEST_SECRET not in text and TEST_SERVICE not in text


def test_a_client_without_a_timeout_gets_one(api: FakeApi) -> None:
    adapter = api.adapter(
        # The point of the test: a client with no timeout.
        http_client=httpx2.Client(transport=httpx2.MockTransport(api.handle), timeout=None)
    )
    assert adapter._timeout == {"timeout": 15.0}
    # The test client keeps httpx2's default timeout, so it is left alone.
    assert api.adapter()._timeout == {}


def test_a_caller_client_that_follows_redirects_does_not_carry_the_service_token_away(
    api: FakeApi,
) -> None:
    hosts: list[str] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        hosts.append(request.url.host)
        return api.handle(request)

    api.on(
        "POST",
        "/login",
        lambda _r: httpx2.Response(307, headers={"location": "http://evil.test/steal"}),
    )
    client = httpx2.Client(transport=httpx2.MockTransport(handle), follow_redirects=True)

    r = call(api.adapter(http_client=client), "POST", "/login", body="{}")

    assert "evil.test" not in hosts
    assert r.status == 307


def test_logout_with_an_unreadable_access_cookie_still_ends_the_session(api: FakeApi) -> None:
    api.on("POST", "/refresh", respond(200, session()))
    api.on("DELETE", "/logout", respond(200, {"message": "Success"}))

    r = call(api.adapter(), "DELETE", "/logout", cookie=f"{access()}x; {REFRESH}")

    assert len(api.calls_to("DELETE", "/logout")) == 1
    assert r.status == 204
    for name in ("seamless-access", "seamless-ephemeral", "seamless-refresh"):
        assert r.cleared(name), name


def test_logout_does_not_leave_its_rotation_for_the_old_refresh_cookie(api: FakeApi) -> None:
    refreshes = [respond(200, session()), respond(401, {"error": "refresh_token_reused"})]

    def refresh(request: httpx2.Request) -> httpx2.Response:
        return refreshes.pop(0)(request)

    api.on("POST", "/refresh", refresh)
    api.on("DELETE", "/logout", respond(200, {"message": "Success"}))
    adapter = api.adapter()

    call(adapter, "DELETE", "/logout", cookie=f"{access()}x; {REFRESH}")
    r = call(adapter, "POST", "/refresh", cookie=REFRESH)

    assert len(api.calls_to("POST", "/refresh")) == 2, "the second refresh went upstream"
    assert r.status == 401
    assert not any(cookie.value for cookie in r.cookies.values()), "no session cookies"
