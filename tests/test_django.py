from __future__ import annotations

from collections.abc import Iterator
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
    hs256_access_token,
    pre_auth,
    respond,
    session,
    signed_cookie,
)
from django.conf import settings

if not settings.configured:
    settings.configure(
        SECRET_KEY="django-tests-only",
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF="test_django_urls",
        MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
        INSTALLED_APPS=[],
    )
    import django

    django.setup()

from django.test import Client, override_settings

from seamless_auth.django import _reset_adapter


@pytest.fixture
def client(api: FakeApi) -> Iterator[Client]:
    options: dict[str, Any] = {
        "auth_server_url": API_URL,
        "cookie_secret": TEST_SECRET,
        "service_secret": TEST_SERVICE,
        "jwks_kid": "test-main",
        "disable_manifest_fetch": True,
        "http_client": api.client(),
    }
    _reset_adapter()
    with override_settings(SEAMLESS_AUTH=options):
        yield Client(enforce_csrf_checks=True)
    _reset_adapter()


def test_a_sign_in_sets_every_cookie_and_skips_csrf(api: FakeApi, client: Client) -> None:
    api.on("POST", "/totp/verify-login", respond(200, session()))
    client.cookies["seamless-ephemeral"] = pre_auth().split("=", 1)[1]

    r = client.post("/auth/totp/verify-login", data='{"code":"1"}', content_type="application/json")

    assert r.status_code == 200, r.content
    assert set(r.cookies) == {"seamless-access", "seamless-refresh"}
    morsel = r.cookies["seamless-access"]
    assert morsel["httponly"] and morsel["secure"] and morsel["samesite"] == "Lax"
    assert morsel["path"] == "/" and morsel["max-age"] == 900
    assert "token" not in r.json()


def test_logout_clears_cookies(api: FakeApi, client: Client) -> None:
    api.on("DELETE", "/logout", respond(200, {}))
    client.cookies["seamless-access"] = access().split("=", 1)[1]

    r = client.delete("/auth/logout")

    assert r.status_code == 204
    for name in ("seamless-access", "seamless-ephemeral", "seamless-refresh"):
        assert r.cookies[name].value == ""
        assert r.cookies[name]["max-age"] == 0


def test_the_raw_path_reaches_the_matcher(api: FakeApi, client: Client) -> None:
    api.on("GET", "/admin/users/a%2Fb", respond(200, {"ok": True}))
    client.cookies["seamless-access"] = access().split("=", 1)[1]

    assert (
        client.get("/auth/admin/users/a%2Fb", REQUEST_URI="/auth/admin/users/a%2Fb").status_code
        == 200
    )
    assert client.get("/auth/admin/users/%2E%2E").status_code == 404


def test_downloads_stream(api: FakeApi, client: Client) -> None:
    api.on(
        "GET",
        "/admin/auth-events/export",
        lambda _r: httpx2.Response(
            200, content=b"line1\nline2\n", headers={"content-type": "application/x-ndjson"}
        ),
    )
    client.cookies["seamless-access"] = access().split("=", 1)[1]

    r = client.get("/auth/admin/auth-events/export")

    assert r.status_code == 200
    assert b"".join(r.streaming_content) == b"line1\nline2\n"  # type: ignore[attr-defined]
    assert r["Content-Type"] == "application/x-ndjson"


def test_a_text_plain_body_is_415(client: Client) -> None:
    r = client.post("/auth/oauth/mock/callback", data='{"code":"x"}', content_type="text/plain")
    assert r.status_code == 415


def test_the_guard(client: Client) -> None:
    assert client.get("/api/me").status_code == 401
    r = client.get("/api/me", HTTP_AUTHORIZATION=f"Bearer {api_token('u1', 'access')}")
    assert r.status_code == 200 and r.json() == {"id": "u1"}

    ephemeral = signed_cookie(
        "seamless-ephemeral", {"sub": "u1", "token": api_token("u1", "ephemeral")}
    )
    assert client.get("/api/me", HTTP_COOKIE=ephemeral).status_code == 401

    session_cookie = signed_cookie(
        "seamless-access", {"sub": "u1", "token": api_token("u1", "access")}
    )
    assert (
        client.post(
            "/api/transfer", HTTP_COOKIE=session_cookie, HTTP_SEC_FETCH_SITE="cross-site"
        ).status_code
        == 403
    )
    r = client.post("/api/transfer", HTTP_COOKIE=session_cookie, HTTP_SEC_FETCH_SITE="same-origin")
    assert r.status_code == 200

    # A valid cookie signature does not make the token inside it the API's.
    forged = signed_cookie("seamless-access", {"sub": "u1", "token": hs256_access_token()})
    assert client.get("/api/me", HTTP_COOKIE=forged).status_code == 401
    other = signed_cookie("seamless-access", {"sub": "u1", "token": api_token("u2", "access")})
    assert client.get("/api/me", HTTP_COOKIE=other).status_code == 401
    assert client.get("/api/me-async", HTTP_COOKIE=other).status_code == 401


def test_the_guard_matches_the_origin_to_the_host(client: Client) -> None:
    session_cookie = signed_cookie(
        "seamless-access", {"sub": "u1", "token": api_token("u1", "access")}
    )

    def post(**meta: str) -> int:
        return client.post("/api/transfer", HTTP_COOKIE=session_cookie, **meta).status_code

    host = {"HTTP_HOST": "app.example"}
    assert post(**host, HTTP_SEC_FETCH_SITE="same-site", HTTP_ORIGIN="https://app.example") == 200
    assert post(**host, HTTP_ORIGIN="https://app.example") == 200
    assert (
        post(**host, HTTP_SEC_FETCH_SITE="same-site", HTTP_ORIGIN="https://evil.app.example") == 403
    )
    assert post(**host, HTTP_ORIGIN="https://evil.app.example") == 403
    assert post(**host, HTTP_SEC_FETCH_SITE="same-site") == 403
    assert post(**host, HTTP_SEC_FETCH_SITE="same-planet", HTTP_ORIGIN="https://app.example") == 403


def test_auth_routes_match_the_origin_to_the_host(api: FakeApi, client: Client) -> None:
    api.on("POST", "/login", respond(400, {"error": "invalid_request"}))

    def login(origin: str) -> Any:
        return client.post(
            "/auth/login",
            data="{}",
            content_type="application/json",
            HTTP_HOST="app.example",
            HTTP_SEC_FETCH_SITE="same-site",
            HTTP_ORIGIN=origin,
        )

    assert login("https://app.example").status_code == 400
    r = login("https://evil.app.example")
    assert (r.status_code, r.json()) == (403, {"error": "cross_site_request_blocked"})


def test_the_guard_refuses_a_recovery_session_unless_allowed(client: Client) -> None:
    recovery = f"Bearer {api_token('u1', 'access', recovery=True)}"

    for view in ("/api/me", "/api/me-async"):
        r = client.get(view, HTTP_AUTHORIZATION=recovery)
        assert (r.status_code, r.json()) == (403, {"error": "enrollment_required"}), view
    r = client.get("/api/enroll", HTTP_AUTHORIZATION=recovery)
    assert (r.status_code, r.json()) == (200, {"id": "u1", "recovery": True})
    assert client.get("/api/enroll-async", HTTP_AUTHORIZATION=recovery).status_code == 200
    assert client.get("/api/enroll").status_code == 401


def test_the_guard_on_an_async_view(client: Client) -> None:
    r = client.get("/api/me-async", HTTP_AUTHORIZATION=f"Bearer {api_token('u1', 'access')}")
    assert r.status_code == 200 and r.json() == {"id": "u1"}
    assert client.get("/api/me-async").status_code == 401


def test_an_async_deliver_does_not_deadlock_under_asgi(api: FakeApi) -> None:
    import asyncio

    from asgiref.sync import sync_to_async
    from django.test import AsyncClient

    from seamless_auth import Delivery

    api.on(
        "POST",
        "/magic-link",
        respond(
            200, {"message": "sent", "delivery": {"kind": "magic_link_email", "to": "a@b.test"}}
        ),
    )
    got: list[str] = []

    async def deliver(delivery: Delivery) -> None:
        # Thread-sensitive work, as the async ORM does: it needs the executor that
        # is running the view.
        await sync_to_async(got.append)(delivery.to)

    options = {
        "auth_server_url": API_URL,
        "cookie_secret": TEST_SECRET,
        "service_secret": TEST_SERVICE,
        "jwks_kid": "test-main",
        "disable_manifest_fetch": True,
        "http_client": api.client(),
        "deliver": deliver,
    }

    async def run() -> int:
        client = AsyncClient()
        client.cookies["seamless-ephemeral"] = pre_auth().split("=", 1)[1]
        r = await client.post("/auth/magic-link", data="{}", content_type="application/json")
        return int(r.status_code)

    _reset_adapter()
    try:
        with override_settings(SEAMLESS_AUTH=options):
            status = asyncio.run(asyncio.wait_for(run(), timeout=10))
    finally:
        _reset_adapter()

    assert status == 200
    assert got == ["a@b.test"]


def test_the_django_console(api: FakeApi, client: Client) -> None:
    api.on(
        "GET",
        "/console",
        lambda _r: httpx2.Response(200, text="<html>", headers={"content-type": "text/html"}),
    )
    api.on("GET", "/console/assets/app.js", lambda _r: httpx2.Response(200, text="js"))

    r = client.get("/console/")
    assert r.status_code == 200
    assert b"".join(r.streaming_content) == b"<html>"  # type: ignore[attr-defined]
    r = client.get("/console/assets/app.js")
    assert b"".join(r.streaming_content) == b"js"  # type: ignore[attr-defined]
    assert client.get("/console/%2e%2e/jwks.json").status_code == 400
    assert client.post("/console/x").status_code == 405


def bearer_auth(**claims: Any) -> str:
    return f"Bearer {api_token('u1', 'access', **claims)}"


def test_the_role_guard(client: Client) -> None:
    for view in ("/api/admin", "/api/admin-async"):
        r = client.get(view)
        assert (r.status_code, r.json()) == (401, {"error": "unauthenticated"}), view
        r = client.get(view, HTTP_AUTHORIZATION=bearer_auth(roles=["user"]))
        assert (r.status_code, r.json()) == (403, {"error": "insufficient_role"}), view
        r = client.get(view, HTTP_AUTHORIZATION=bearer_auth(roles=["admin"], recovery=True))
        assert (r.status_code, r.json()) == (403, {"error": "enrollment_required"}), view
        r = client.get(view, HTTP_AUTHORIZATION=bearer_auth(roles=["admin"]))
        assert r.status_code == 200, view

    for roles in (["billing:*"], ["billing"]):
        r = client.get("/api/admin", HTTP_AUTHORIZATION=bearer_auth(roles=roles, org_id="org-1"))
        assert (r.status_code, r.json()) == (200, {"id": "u1", "org": "org-1"}), roles

    forged_roles = signed_cookie(
        "seamless-access", {"sub": "u1", "token": api_token("u1", "access"), "roles": ["admin"]}
    )
    r = client.get("/api/admin", HTTP_COOKIE=forged_roles)
    assert (r.status_code, r.json()) == (403, {"error": "insufficient_role"})
    admin_cookie = signed_cookie(
        "seamless-access",
        {
            "sub": "u1",
            "token": api_token("u1", "access", roles=["admin"]),
            "organizationId": "org-forged",
        },
    )
    r = client.post("/api/admin", HTTP_COOKIE=admin_cookie, HTTP_SEC_FETCH_SITE="cross-site")
    assert (r.status_code, r.json()) == (403, {"error": "cross_site_request_blocked"})
    r = client.get("/api/admin", HTTP_COOKIE=admin_cookie)
    assert (r.status_code, r.json()) == (200, {"id": "u1", "org": None})


def test_the_role_guard_refuses_no_roles_at_setup() -> None:
    from seamless_auth.django import require_auth

    with pytest.raises(ValueError, match="at least one"):
        require_auth(roles=[])
    with pytest.raises(TypeError):
        require_auth(roles="admin")


def test_user_of_is_exported() -> None:
    import seamless_auth.django as binding

    assert "user_of" in binding.__all__


@pytest.mark.parametrize(
    ("setting", "options", "message"),
    [
        ("SEAMLESS_AUTH", {"cookie_secret": "short"}, "cookie_secret"),
        ("SEAMLESS_AUTH", {"auth_server_url": "http://auth.example.com"}, "https"),
        ("SEAMLESS_AUTH", {"no_such_option": True}, "no_such_option"),
        ("SEAMLESS_AUTH", {"deliver": "no_such_module.deliver"}, "no_such_module"),
        ("SEAMLESS_RESOURCE_SERVER", {"issuer": "", "audience": "a"}, "issuer"),
    ],
)
def test_the_app_config_refuses_bad_settings_at_startup(
    setting: str, options: dict[str, Any], message: str
) -> None:
    from django.core.exceptions import ImproperlyConfigured

    import seamless_auth
    from seamless_auth.apps import SeamlessAuthConfig
    from seamless_auth.django import _reset_resource_server

    if setting == "SEAMLESS_AUTH":
        options = {
            "auth_server_url": API_URL,
            "cookie_secret": TEST_SECRET,
            "service_secret": TEST_SERVICE,
            **options,
        }
    _reset_adapter()
    _reset_resource_server()
    try:
        with (
            override_settings(**{setting: options}),
            pytest.raises(ImproperlyConfigured, match=message),
        ):
            SeamlessAuthConfig("seamless_auth", seamless_auth).ready()
    finally:
        _reset_adapter()
        _reset_resource_server()


def test_the_app_config_builds_the_adapter_at_startup() -> None:
    import seamless_auth
    from seamless_auth.apps import SeamlessAuthConfig
    from seamless_auth.django import get_adapter

    options = {
        "auth_server_url": API_URL,
        "cookie_secret": TEST_SECRET,
        "service_secret": TEST_SERVICE,
    }
    _reset_adapter()
    try:
        with override_settings(SEAMLESS_AUTH=options, SEAMLESS_RESOURCE_SERVER=None):
            SeamlessAuthConfig("seamless_auth", seamless_auth).ready()
            built = seamless_auth.django._adapter
            assert built is not None
            assert built is get_adapter()
            assert built.config.auth_server_url == API_URL
    finally:
        _reset_adapter()
