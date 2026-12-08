"""The adapter: configuration, the request pipeline, and the guard."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
import logging
import re
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx2

from ._client_ip import TrustedProxies, client_user_agent, parse_ip
from ._cookies import (
    KIND_ACCESS,
    KIND_REFRESH,
    CookieWrite,
    clear_cookie,
    cookie_kind,
    ephemeral_cookie,
    raw_cookie,
    read_cookie,
    session_cookies,
    set_cookie,
)
from ._delivery import MESSAGE_KINDS, NOTICE_KINDS, Delivery, parse_delivery
from ._http import AuthRequest, AuthResponse, Headers
from ._jwks import BodyTooLarge, JwksCache, TokenError, read_limited
from ._jwt import Claims, sign_hs256, str_claim, unverified_claims
from ._manifest import ManifestRoute, ManifestSource, RouteMatch
from ._permissions import PermissionRule, permission_names
from ._refresh import Refresher, RefreshOutcome
from ._resource_server import as_names, role_grants_access

if TYPE_CHECKING:
    from ._console import Console

log = logging.getLogger("seamless_auth")

MIN_SECRET_LENGTH = 32
UPSTREAM_TIMEOUT = 15.0
MAX_BODY_BYTES = 1 << 20
TRANSPORT_HEADER = "x-seamless-auth-transport"
DELIVERY_MODE_HEADER = "x-seamless-auth-delivery-mode"
DELIVERY_KINDS_HEADER = "x-seamless-auth-delivery-kinds"

# Example values from the starters and docs. Each is long enough to pass the length
# check, and each is public.
PLACEHOLDER_SECRETS = frozenset(
    {"dev-only-cookie-signing-key-replace-me", "GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV"}
)
PLACEHOLDER_MARKER = "replace-me"

# The auth API validates service tokens against a fixed issuer and audience,
# whatever the adopter's own audience is.
SERVICE_ISSUER = "seamless-portal-api"
SERVICE_AUDIENCE = "seamless-auth"
SERVICE_TTL = 60
PROXY_SUBJECT = "seamless-auth-python-adapter"
DELIVERY_SUBJECT = "seamless-auth-external-delivery"
# Reused for a little less than its lifetime, so a request never signs a fresh
# token and never presents one that expires in flight.
PROXY_REUSE = 45.0

# The auth API consumes a magic link on the device that requested it, which it
# recognises by that flow's pre-auth token. The token is optional: without it the
# API asks for confirmation instead, so its absence is never a 401 here.
_MAGIC_LINK_VERIFY = ("GET", "/magic-link/verify/{token}")
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

# Enrolling a factor from a recovery session lifts the API's restriction on the
# session, but the access token keeps its recovery claim until it is refreshed.
_ENROLLMENT_ROUTES = frozenset(
    {("POST", "/webauthn/register/finish"), ("POST", "/totp/enroll/verify")}
)

_COOKIE_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_COOKIE_DOMAIN = re.compile(r"^[A-Za-z0-9.\-]+$")
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

ClientIpResolver = Callable[[Headers, str | None], str | None]
Deliver = Callable[[Delivery], Any]


@dataclass(frozen=True)
class User:
    """The session a request was authenticated with."""

    id: str
    roles: tuple[str, ...] = ()
    email: str | None = None
    phone: str | None = None
    #: A recovery session: signed in with a recovery code or self-service recovery,
    #: and not yet enrolled in a new passkey or authenticator app.
    recovery: bool = False
    #: The active organization, from the verified access token's ``org_id`` claim.
    organization_id: str | None = None
    #: The auth API access token, for calling the API on the user's behalf.
    token: str = field(default="", repr=False)
    #: Instance permissions, from the verified access token's ``permissions`` claim.
    permissions: tuple[str, ...] = ()
    #: The user's roles in the active organization. They never count as ``roles``.
    organization_roles: tuple[str, ...] = ()
    #: The user's permissions in the active organization.
    organization_permissions: tuple[str, ...] = ()
    #: The token left its permissions out because they would not fit. The three
    #: fields above are then empty, which means unknown, not none. A permission guard
    #: reads the live set from the auth API.
    permissions_omitted: bool = False


class Unauthenticated(Exception):
    """A request carried no valid session."""


class EnrollmentRequired(Unauthenticated):
    """A recovery session, refused by a guard that does not allow one. Answer it
    403 ``enrollment_required``: the user is signed in only to enroll a factor."""


class CrossSiteRequest(Exception):
    """A state-changing request from another site, carrying a session cookie."""


class InsufficientRole(Exception):
    """A session granted none of the roles a guard requires. Answer it 403
    ``insufficient_role``, without naming the roles."""


class InsufficientPermission(Exception):
    """A session that does not meet a guard's permission rule. Answer it 403
    ``insufficient_permission``, without naming the permissions."""


class PermissionsUnavailable(Exception):
    """A token that omits its permissions, and a live read of them that failed. Answer
    it 503 ``permissions_unavailable``: a guard fails closed."""


def required_roles(roles: Iterable[str] | None) -> tuple[str, ...] | None:
    """Validates a guard's ``roles`` at setup: ``None`` means no role check, and an
    empty list is refused because it could only ever deny or be a mistake."""
    return None if roles is None else as_names("roles", roles)


def has_any_role(user: User, roles: Iterable[str]) -> bool:
    """Whether any of the user's roles grants any listed role, by
    :func:`~seamless_auth.role_grants_access`."""
    return any(role_grants_access(g, r) for r in roles for g in user.roles)


@dataclass
class Config:
    auth_server_url: str
    auth_server_issuer: str
    audience: str
    cookie_secret: str = field(repr=False)
    service_secret: str = field(repr=False)
    jwks_kid: str
    cookie_domain: str | None
    secure_cookies: bool
    same_site: str
    allowed_origins: tuple[str, ...] | None
    access_cookie_name: str
    registration_cookie_name: str
    refresh_cookie_name: str
    pre_auth_cookie_name: str

    def cookie_name(self, held: str) -> str:
        """The cookie a held credential lives in."""
        return {
            "access": self.access_cookie_name,
            "registration": self.registration_cookie_name,
            "refresh": self.refresh_cookie_name,
        }.get(held, self.pre_auth_cookie_name)


@dataclass
class _Reply:
    status: int
    body: Any = None
    raw: httpx2.Response | None = None
    set: list[CookieWrite] = field(default_factory=list)
    clear: list[str] = field(default_factory=list)


def _error(status: int, code: str) -> _Reply:
    return _Reply(status, {"error": code})


@dataclass
class _RefreshFailed:
    """A cookie-transport refresh that did not rotate. ``reply`` is what to answer
    while the session stands; None means the session is over: the auth API refused
    the refresh token, or the refresh cookie could not be read."""

    reason: str
    reply: _Reply | None = None


@dataclass
class _Forwarded:
    ip: str | None
    user_agent: str | None


class Adapter:
    """Serves the Seamless Auth routes and guards the application's own.

    Thread-safe: one adapter serves every request in the process.
    """

    def __init__(
        self,
        *,
        auth_server_url: str,
        cookie_secret: str,
        service_secret: str,
        jwks_kid: str | None = None,
        auth_server_issuer: str | None = None,
        audience: str | None = None,
        cookie_domain: str | None = None,
        insecure_cookies: bool = False,
        same_site: str | None = None,
        allowed_origins: Iterable[str] | None = None,
        access_cookie_name: str = "seamless-access",
        refresh_cookie_name: str = "seamless-refresh",
        # Shares the registration cookie on purpose: registration and sign-in never
        # hold an ephemeral cookie at the same time.
        registration_cookie_name: str = "seamless-ephemeral",
        pre_auth_cookie_name: str = "seamless-ephemeral",
        deliver: Deliver | None = None,
        deliver_account_notices: bool = False,
        resolve_client_ip: ClientIpResolver | TrustedProxies | None = None,
        disable_manifest_fetch: bool = False,
        http_client: httpx2.Client | None = None,
    ) -> None:
        url = (auth_server_url or "").strip().rstrip("/")
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("seamless-auth: auth_server_url must be an http or https URL")
        # The service token and every user's tokens travel on this connection, so
        # plain http is for local development only.
        if parsed.scheme == "http" and not insecure_cookies and not _is_loopback(parsed.hostname):
            raise ValueError(
                "seamless-auth: auth_server_url must be https. http is allowed only for a "
                "loopback host or with insecure_cookies, for local development"
            )
        if len((cookie_secret or "").encode()) < MIN_SECRET_LENGTH:
            raise ValueError(
                f"seamless-auth: cookie_secret must be at least {MIN_SECRET_LENGTH} bytes"
            )
        if len((service_secret or "").encode()) < MIN_SECRET_LENGTH:
            raise ValueError(
                f"seamless-auth: service_secret must be at least {MIN_SECRET_LENGTH} bytes"
            )
        if not insecure_cookies:
            for option, secret in (
                ("cookie_secret", cookie_secret),
                ("service_secret", service_secret),
            ):
                if _is_placeholder(secret):
                    raise ValueError(
                        f"seamless-auth: {option} is a placeholder value. Generate a real "
                        "secret (it is allowed only with insecure_cookies, for local development)"
                    )
        if deliver_account_notices and deliver is None:
            raise ValueError("seamless-auth: deliver_account_notices needs a deliver callback")
        for name in (
            access_cookie_name,
            refresh_cookie_name,
            registration_cookie_name,
            pre_auth_cookie_name,
        ):
            if not _COOKIE_NAME.match(name or ""):
                raise ValueError(f"seamless-auth: invalid cookie name {name!r}")
        if cookie_domain is not None and not _COOKIE_DOMAIN.match(cookie_domain):
            raise ValueError(f"seamless-auth: invalid cookie domain {cookie_domain!r}")
        if same_site is None:
            same_site = "Lax"
        if same_site not in ("Strict", "Lax", "None"):
            raise ValueError("seamless-auth: same_site must be Strict, Lax or None")
        if not jwks_kid:
            log.warning(
                '[seamless-auth] jwks_kid is not set and defaults to "dev-main", a '
                "placeholder. Set it to name the service-token key explicitly."
            )
            jwks_kid = "dev-main"

        issuer = auth_server_issuer or url
        self._config = Config(
            auth_server_url=url,
            auth_server_issuer=issuer,
            audience=audience or issuer,
            cookie_secret=cookie_secret,
            service_secret=service_secret,
            jwks_kid=jwks_kid,
            cookie_domain=cookie_domain,
            secure_cookies=not insecure_cookies,
            same_site=same_site,
            allowed_origins=None if allowed_origins is None else tuple(allowed_origins),
            access_cookie_name=access_cookie_name,
            registration_cookie_name=registration_cookie_name,
            refresh_cookie_name=refresh_cookie_name,
            pre_auth_cookie_name=pre_auth_cookie_name,
        )
        # A client that follows redirects would carry the service token to wherever
        # the auth API pointed it, so every request also says not to: a supplied
        # client may have been built to follow them.
        self._client = http_client or httpx2.Client(
            timeout=UPSTREAM_TIMEOUT, follow_redirects=False
        )
        # A supplied client with no timeout at all still gets one: a call that never
        # returns would hold a refresh flight, and every tab waiting on it.
        t = self._client.timeout
        unbounded = all(v is None for v in (t.connect, t.read, t.write, t.pool))
        self._timeout: dict[str, Any] = {"timeout": UPSTREAM_TIMEOUT} if unbounded else {}
        _redact_upstream_urls(url)
        self._deliver = _sync_deliver(deliver) if deliver is not None else None
        self._delivered_kinds = MESSAGE_KINDS | (NOTICE_KINDS if deliver_account_notices else set())
        self._resolve_client_ip = resolve_client_ip
        self._jwks = JwksCache(f"{url}/.well-known/jwks.json", self._client)
        self._manifest = ManifestSource(url, self._client, not disable_manifest_fetch)
        self._refreshes = Refresher()
        self._proxy_token: tuple[str, float] | None = None
        self._console: Console | None = None

    def __repr__(self) -> str:
        return f"Adapter(auth_server_url={self._config.auth_server_url!r})"

    @property
    def config(self) -> Config:
        return self._config

    def console(self, method: str, path: str, query: str = "") -> AuthResponse:
        """Serves the Seamless admin dashboard, proxied from the auth API, so it
        loads from the same origin as the cookie-based auth routes. ``path`` is the
        raw path below /console. GET and HEAD only; nothing is forwarded but the
        method and path, and no path can leave the console. Blocking: run it on a
        worker thread from async code."""
        from ._console import Console  # noqa: PLC0415  (imports this module)

        if self._console is None:
            self._console = Console(self)
        return self._console.handle(method, path, query)

    # The request pipeline.

    def handle(self, request: AuthRequest) -> AuthResponse:
        """Serves one request to the auth routes. Blocking: run it on a worker
        thread from async code."""
        try:
            return self._handle(request)
        except Exception as err:
            # The type only, and no traceback for an error reporter to capture: the
            # frames hold the user's tokens and a service token.
            log.error(
                "[seamless-auth] %s %s failed: %s", request.method, request.path, type(err).__name__
            )
            return _json_response(500, {"error": "internal_error"})

    def _handle(self, request: AuthRequest) -> AuthResponse:
        bearer = (request.headers.get(TRANSPORT_HEADER) or "").lower() == "bearer"
        # Both transports, as the other adapters: a native bearer client sends
        # neither fetch metadata nor an Origin, so it passes.
        blocked = self._check_origin(request.method, request.headers)
        if blocked is not None:
            return self._write(blocked, bearer=bearer)

        forwarded = self._forwarded(request)
        method = request.method.upper()
        # Matched on segments, as manifest routes are, so /logout/ and //logout are
        # still logout and never fall through to a route that clears less.
        special = "/".join(s for s in request.path.split("/") if s).lower()

        # The body goes upstream as JSON, so it has to be JSON. A cross-site form can
        # send a text/plain body shaped like JSON with no CORS preflight; read as
        # JSON, that would be a sign-in the victim never made. A state change with no
        # body needs a JSON content type or the transport header all the same: either
        # one forces a preflight, which a form on a sibling subdomain cannot pass.
        # Checked before routing, as the Go adapter does, so an unknown route answers
        # the same as a known one. Refresh and logout carry no body to forward.
        is_refresh = method == "POST" and special == "refresh"
        is_logout = method == "DELETE" and special in ("logout", "logout/all")
        if method not in _SAFE_METHODS and not (is_refresh or is_logout):
            has_body = bool(request.body and request.body.strip())
            if not (
                _is_explicit_json(request.headers.get("content-type"))
                or (not has_body and request.headers.get(TRANSPORT_HEADER) is not None)
            ):
                return self._write(_error(415, "unsupported_media_type"), bearer)

        if is_refresh:
            reply = self._refresh_route(request.headers, forwarded, bearer)
        elif is_logout:
            reply = self._logout_route(request.headers, forwarded, bearer, f"/{special}")
        else:
            found = self._manifest.get().find(method, request.path)
            if found is None:
                reply = _error(404, "not_found")
            else:
                reply = self._manifest_route(request, forwarded, found, bearer)
        return self._write(reply, bearer)

    def _forwarded(self, request: AuthRequest) -> _Forwarded:
        if self._resolve_client_ip is not None:
            ip = self._resolve_client_ip(request.headers, request.peer)
        else:
            ip = request.peer
        parsed = parse_ip(ip)
        return _Forwarded(str(parsed) if parsed else None, client_user_agent(request.headers))

    def _write(self, reply: _Reply, bearer: bool) -> AuthResponse:
        """Applies a reply. Clears go before sets, because a reply that does both is
        replacing a session rather than ending one. Bearer transport writes no
        cookies at all."""
        headers: list[tuple[str, str]] = []
        cookies = []
        if not bearer:
            cookies = [clear_cookie(self._config, name) for name in dict.fromkeys(reply.clear)]
            for cookie in reply.set:
                try:
                    cookies.append(set_cookie(self._config, cookie))
                except Exception as err:
                    log.error("[seamless-auth] Could not issue cookie %s: %s", cookie.name, err)
                    return _json_response(500, {"error": "internal_error"})

        if reply.raw is not None:
            raw = reply.raw
            for name in ("content-type", "content-disposition", "cache-control"):
                value = raw.headers.get(name)
                if value:
                    headers.append((name, value))
            # The upstream body is passed through as it came, so a browser must not
            # sniff it into something it was not labelled as, such as HTML.
            headers.append(("x-content-type-options", "nosniff"))
            return AuthResponse(reply.status, headers, _stream(raw), raw.close, cookies)
        if reply.body is None:
            return AuthResponse(reply.status, headers, b"", cookies=cookies)
        response = _json_response(reply.status, reply.body)
        response.cookies = cookies
        return response

    # Upstream calls.

    def _call(
        self,
        forwarded: _Forwarded,
        method: str,
        path: str,
        *,
        query: str = "",
        body: bytes | None = None,
        authorization: str | None = None,
        service: str | None = None,
        external_delivery: bool = False,
        delivery_kinds: Iterable[str] = (),
        stream: bool = False,
    ) -> httpx2.Response:
        url = f"{self._config.auth_server_url}{path}"
        if query:
            url = f"{url}?{query}"
        headers = {"accept": "application/json"}
        content = None
        if body is not None and method != "GET":
            headers["content-type"] = "application/json"
            content = body
        if authorization:
            headers["authorization"] = authorization
        if service:
            headers["x-seamless-service-token"] = service
        if forwarded.ip:
            headers["x-seamless-client-ip"] = forwarded.ip
        if forwarded.user_agent:
            headers["x-seamless-client-user-agent"] = forwarded.user_agent
        if external_delivery:
            headers[DELIVERY_MODE_HEADER] = "external"
        kinds = ",".join(delivery_kinds)
        if kinds:
            headers[DELIVERY_KINDS_HEADER] = kinds
        try:
            request = self._client.build_request(
                method, url, headers=headers, content=content, **self._timeout
            )
            return self._client.send(request, stream=stream, follow_redirects=False)
        except (httpx2.HTTPError, httpx2.InvalidURL, UnicodeError, ValueError) as err:
            # The type only: the text of these holds the URL, and a path or query
            # can hold a magic-link token or an OAuth code.
            raise _UpstreamError(type(err).__name__) from None

    def _sign_service(self, subject: str, extra: Claims | None = None) -> str:
        claims = {**(extra or {}), "iss": SERVICE_ISSUER, "aud": SERVICE_AUDIENCE, "sub": subject}
        token = sign_hs256(claims, self._config.service_secret, SERVICE_TTL, self._config.jwks_kid)
        return f"Bearer {token}"

    def _proxy_authorization(self) -> str:
        """Lets the auth API trust the client address and user agent this adapter
        forwards."""
        cached = self._proxy_token
        if cached is not None and time.monotonic() < cached[1]:
            return cached[0]
        token = self._sign_service(PROXY_SUBJECT)
        self._proxy_token = (token, time.monotonic() + PROXY_REUSE)
        return token

    # Credentials and sessions.

    def _credential_for(
        self, headers: Headers, forwarded: _Forwarded, kind: str, bearer: bool
    ) -> tuple[str | None, list[CookieWrite]] | _Reply:
        """Resolves the held token a route names. In cookie transport it reads the
        route's cookie, refreshing a missing access token from the refresh cookie;
        in bearer transport the client holds its own token."""
        if kind == "none":
            return None, []
        if bearer:
            token = _bearer_token(headers)
            if token is None:
                return _error(401, f"{kind} session required")
            return f"Bearer {token}", []

        name = self._config.cookie_name(kind)
        has_cookie = raw_cookie(headers, name) is not None
        payload = read_cookie(self._config, headers, name, cookie_kind(kind))
        token = str_claim(payload, "token")
        if payload is not None and token:
            return f"Bearer {token}", []

        # A refresh only ever yields an access token, so only the access cookie can
        # be restored from it. Spending it for a pre-auth or registration route
        # would store an access token under that route's cookie. A cookie that fails
        # verification is refused rather than refreshed past.
        if kind == "access" and (not has_cookie or payload is not None):
            refreshed = self._silent_refresh(headers, forwarded)
            if isinstance(refreshed, tuple):
                session, cookies = refreshed
                return f"Bearer {str_claim(session, 'token')}", cookies
            if refreshed is not None:
                log.debug("[seamless-auth] Silent refresh failed: %s", refreshed.reason)
                if refreshed.reply is not None:
                    return refreshed.reply
                reply = _error(401, "Refresh failed")
                reply.clear = [
                    self._config.access_cookie_name,
                    self._config.registration_cookie_name,
                    self._config.pre_auth_cookie_name,
                    self._config.refresh_cookie_name,
                ]
                return reply

        if has_cookie:
            return _error(401, f"Invalid or expired {name} cookie")
        return _error(401, f'Missing required cookie "{name}"')

    def _unreadable_access_cookie(self, headers: Headers) -> bool:
        name = self._config.access_cookie_name
        return (
            raw_cookie(headers, name) is not None
            and read_cookie(self._config, headers, name, cookie_kind("access")) is None
        )

    def _optional_pre_auth(self, headers: Headers, bearer: bool) -> str | None:
        if bearer:
            token = _bearer_token(headers)
        else:
            name = self._config.cookie_name("preAuth")
            token = str_claim(
                read_cookie(self._config, headers, name, cookie_kind("preAuth")), "token"
            )
        return f"Bearer {token}" if token else None

    def _verify_session(self, session: Claims, typ: str) -> str:
        """Checks the token in a session response: signed by the auth API, of the
        expected type, and belonging to the subject the body names. Returns the
        session id. A response that fails any of these is one this adapter cannot
        vouch for, so nothing is issued from it."""
        claims = self._jwks.verify(
            str_claim(session, "token"), self._config.auth_server_issuer, self._config.audience
        )
        if str_claim(claims, "typ") != typ:
            raise TokenError("unexpected token type")
        subject = str_claim(claims, "sub")
        if not subject or subject != str_claim(session, "sub"):
            raise TokenError("token subject does not match the response")
        return str_claim(claims, "sid")

    def _manifest_route(
        self, request: AuthRequest, forwarded: _Forwarded, found: RouteMatch, bearer: bool
    ) -> _Reply:
        route = found.route
        if route.credential == "refresh":
            return _error(404, "not_found")
        if request.body_too_large:
            return _error(413, "payload_too_large")
        body = request.body if request.body and request.body.strip() else None

        authorization: str | None
        cookies: list[CookieWrite]
        if (route.method, route.path) == _MAGIC_LINK_VERIFY:
            authorization, cookies = self._optional_pre_auth(request.headers, bearer), []
        else:
            credential = self._credential_for(request.headers, forwarded, route.credential, bearer)
            if isinstance(credential, _Reply):
                return credential
            authorization, cookies = credential

        # The API counts a notice it hands back as the owner being told, so it is
        # asked for one only when the application has said it delivers both kinds.
        # Otherwise the API sends the notice itself.
        notices = route.notices and NOTICE_KINDS.issubset(self._delivered_kinds)
        external = (route.delivery or notices) and self._deliver is not None
        try:
            res = self._call(
                forwarded,
                route.method,
                route.upstream_path(found.params),
                query=request.query,
                body=body,
                authorization=authorization,
                service=(
                    self._sign_service(DELIVERY_SUBJECT)
                    if external
                    else self._proxy_authorization()
                ),
                external_delivery=external,
                delivery_kinds=sorted(NOTICE_KINDS) if notices else (),
                stream=True,
            )
        except _UpstreamError as err:
            log.warning("[seamless-auth] %s %s: %s", route.method, route.path, err)
            return _Reply(502, {"error": "upstream_unavailable"}, set=cookies)

        success = 200 <= res.status_code < 300
        if success and not _is_json_content_type(res.headers.get("content-type")):
            return _Reply(res.status_code, raw=res, set=cookies)

        data, is_json = _read_json(res)
        if not success:
            failed = _failure(res.status_code, data, is_json)
            failed.set = cookies
            return failed

        if (route.delivery or route.notices) and isinstance(data, dict):
            # Messages are the application's to send. They never go back to the
            # caller, in either transport.
            raw_delivery = data.pop("delivery", None)
            raw_deliveries = data.pop("deliveries", None)
            if (
                route.delivery
                and raw_delivery is not None
                and external
                and self._send_deliveries(route, [raw_delivery])[1]
            ):
                return _Reply(502, {"error": "delivery_failed"}, set=cookies)
            if notices and isinstance(raw_deliveries, list) and raw_deliveries:
                delivered, _ = self._send_deliveries(route, raw_deliveries)
                if not delivered:
                    # The API opened the request on the strength of these notices.
                    # Unseen by the owner, it must not be left to complete.
                    self._cancel_recovery(forwarded, raw_deliveries)
                    return _Reply(503, {"error": "recovery_notice_failed"}, set=cookies)

        reply = _Reply(res.status_code, set=cookies)
        reply.clear = [self._config.cookie_name(held) for held in route.clears]

        if route.issues and isinstance(data, dict) and _carries_session(data):
            try:
                session_id = self._verify_session(data, _issued_token_type(route.issues))
                if not bearer:
                    reply.set.extend(self._issued_cookies(route, data, session_id))
            except (TokenError, ValueError) as err:
                log.warning(
                    "[seamless-auth] Refusing an unverifiable session from %s %s: %s",
                    route.method,
                    route.path,
                    err,
                )
                return _error(502, "invalid_upstream_session")

        if (
            not bearer
            and (route.method, route.path) in _ENROLLMENT_ROUTES
            and _is_recovery_token(_strip_bearer(authorization))
        ):
            reply.set = self._refresh_after_enrollment(request.headers, forwarded, reply.set)

        reply.body = data if bearer or data is None else _cookie_transport_body(route.pick, data)
        return reply

    def _send_deliveries(self, route: ManifestRoute, pending: list[Any]) -> tuple[int, bool]:
        """Hands each message to the application, and reports how many were sent and
        whether any failed. Every one is attempted, so one failed transport does not
        keep a notice from the account's other address. A kind this adapter does not
        deliver is logged and skipped."""
        deliver = self._deliver
        if deliver is None:
            return 0, False
        sent = 0
        failed = False
        for raw in pending:
            try:
                delivery = parse_delivery(raw)
            except ValueError as err:
                log.warning(
                    "[seamless-auth] Unusable delivery from %s %s: %s",
                    route.method,
                    route.path,
                    err,
                )
                failed = True
                continue
            if delivery.kind not in self._delivered_kinds:
                log.warning(
                    "[seamless-auth] Skipping delivery kind %r from %s %s",
                    delivery.kind[:64],
                    route.method,
                    route.path,
                )
                continue
            try:
                deliver(delivery)
            except Exception as err:
                # The type only: a message to the owner holds a cancel link, which an
                # error from the transport may echo.
                log.warning(
                    "[seamless-auth] Delivery of %s for %s %s failed: %s",
                    delivery.kind,
                    route.method,
                    route.path,
                    type(err).__name__,
                )
                failed = True
                continue
            sent += 1
        return sent, failed

    def _cancel_recovery(self, forwarded: _Forwarded, notices: list[Any]) -> None:
        """Cancels the recovery request the notices report, with the token in the
        fragment of their cancel link."""
        token = next(filter(None, (_cancel_token(raw) for raw in notices)), None)
        if token is None:
            log.warning("[seamless-auth] Could not cancel an unannounced recovery: no cancel token")
            return
        try:
            res = self._call(
                forwarded,
                "POST",
                "/recovery/cancel",
                body=json.dumps({"cancelToken": token}).encode(),
                service=self._proxy_authorization(),
                stream=True,
            )
        except _UpstreamError as err:
            log.warning("[seamless-auth] Could not cancel an unannounced recovery: %s", err)
            return
        res.close()
        if not 200 <= res.status_code < 300:
            log.warning(
                "[seamless-auth] Could not cancel an unannounced recovery: HTTP %s",
                res.status_code,
            )

    def _refresh_after_enrollment(
        self, headers: Headers, forwarded: _Forwarded, issued: list[CookieWrite]
    ) -> list[CookieWrite]:
        """Rotates the session once a recovery session enrolled a factor, so the
        access cookie loses the recovery claim now rather than at its next expiry.
        Uses the refresh token this request already rotated to, if it did. A failure
        leaves the cookies as they were: the enrollment itself succeeded."""
        refresh = next((c for c in issued if c.name == self._config.refresh_cookie_name), None)
        if refresh is not None:
            sub = str_claim(refresh.value, "sub")
            refresh_token = str_claim(refresh.value, "refreshToken")
            key = f"rotated:{refresh_token}"
        else:
            raw = raw_cookie(headers, self._config.refresh_cookie_name)
            payload = read_cookie(
                self._config, headers, self._config.refresh_cookie_name, KIND_REFRESH
            )
            sub = str_claim(payload, "sub")
            refresh_token = str_claim(payload, "refreshToken")
            key = f"cookie:{raw}"
        if not refresh_token:
            return issued
        service = self._sign_service(sub, {"refreshToken": refresh_token})
        outcome = self._refreshes.share(
            key, lambda: self._rotate(forwarded, refresh_token, service), keep=True
        )
        if outcome.session is None:
            log.debug("[seamless-auth] Refresh after enrollment failed")
            return issued
        try:
            session_id = self._verify_session(outcome.session, "access")
            return session_cookies(self._config, outcome.session, session_id, True)
        except (TokenError, ValueError) as err:
            log.debug("[seamless-auth] Refresh after enrollment refused: %s", err)
            return issued

    def _issued_cookies(
        self, route: ManifestRoute, session: Claims, session_id: str
    ) -> list[CookieWrite]:
        issues = route.issues or ""
        if issues in ("preAuth", "registration"):
            return [ephemeral_cookie(self._config, issues, session)]
        return session_cookies(self._config, session, session_id, issues == "session")

    # Refresh and logout.

    def _rotate(self, forwarded: _Forwarded, refresh_token: str, service: str) -> RefreshOutcome:
        try:
            res = self._call(
                forwarded,
                "POST",
                "/refresh",
                authorization=f"Bearer {refresh_token}",
                service=service,
                stream=True,
            )
        except _UpstreamError as err:
            return RefreshOutcome(error=str(err))
        data, is_json = _read_json(res)
        if res.status_code != 200:
            return RefreshOutcome(status=res.status_code, body=data, is_json=is_json)
        if not isinstance(data, dict) or not _carries_session(data):
            return RefreshOutcome(error="refresh returned no session")
        return RefreshOutcome(session=data, status=200)

    def _silent_refresh(
        self, headers: Headers, forwarded: _Forwarded
    ) -> tuple[Claims, list[CookieWrite]] | _RefreshFailed | None:
        """Rotates the session held in the refresh cookie. None when there is no
        refresh cookie. Only a 401 from the auth API or an unreadable cookie ends
        the session; a failure that may pass (the API unreachable or answering
        otherwise, a rotation that cannot be vouched for) keeps it, so the next
        request can try again."""
        name = self._config.refresh_cookie_name
        raw = raw_cookie(headers, name)
        if not raw:
            return None
        payload = read_cookie(self._config, headers, name, KIND_REFRESH)
        refresh_token = str_claim(payload, "refreshToken")
        if not refresh_token:
            return _RefreshFailed("invalid refresh cookie")
        service = self._sign_service(str_claim(payload, "sub"), {"refreshToken": refresh_token})

        outcome = self._refreshes.share(
            f"cookie:{raw}", lambda: self._rotate(forwarded, refresh_token, service), keep=True
        )
        unavailable = _error(502, "upstream_unavailable")
        if outcome.session is None:
            if outcome.error is not None:
                return _RefreshFailed(outcome.error, unavailable)
            reason = f"refresh answered {outcome.status}"
            if outcome.status == 401:
                return _RefreshFailed(reason)
            if 200 <= outcome.status < 300:
                return _RefreshFailed(reason, unavailable)
            return _RefreshFailed(reason, _failure(outcome.status, outcome.body, outcome.is_json))
        try:
            session_id = self._verify_session(outcome.session, "access")
            cookies = session_cookies(self._config, outcome.session, session_id, True)
        except (TokenError, ValueError) as err:
            return _RefreshFailed(str(err), unavailable)
        return outcome.session, cookies

    def _refresh_route(self, headers: Headers, forwarded: _Forwarded, bearer: bool) -> _Reply:
        if bearer:
            token = _bearer_token(headers)
            if token is None:
                return _error(401, "refresh token required")
            service = self._proxy_authorization()
            outcome = self._refreshes.share(
                f"bearer:{token}", lambda: self._rotate(forwarded, token, service), keep=False
            )
            if outcome.session is None:
                if outcome.error is not None:
                    return _error(502, "upstream_unavailable")
                return _failure(outcome.status, outcome.body, outcome.is_json)
            try:
                self._verify_session(outcome.session, "access")
            except TokenError:
                return _error(502, "invalid_upstream_session")
            return _Reply(200, outcome.session)

        refreshed = self._silent_refresh(headers, forwarded)
        if refreshed is None:
            return _error(401, "refresh token required")
        if isinstance(refreshed, _RefreshFailed):
            log.debug("[seamless-auth] Refresh failed: %s", refreshed.reason)
            if refreshed.reply is not None:
                return refreshed.reply
            reply = _error(401, "invalid_refresh_token")
            reply.clear = [self._config.access_cookie_name, self._config.refresh_cookie_name]
            return reply
        session, cookies = refreshed
        return _Reply(200, _cookie_transport_body(None, session), set=cookies)

    def _logout_route(
        self, headers: Headers, forwarded: _Forwarded, bearer: bool, path: str
    ) -> _Reply:
        """Answers 204 and clears every held cookie, even when the auth API refuses,
        so a browser is never left holding a session it asked to end."""
        clears = [
            self._config.access_cookie_name,
            self._config.registration_cookie_name,
            self._config.pre_auth_cookie_name,
            self._config.refresh_cookie_name,
        ]
        try:
            return self._logout(headers, forwarded, bearer, path, clears)
        finally:
            raw = raw_cookie(headers, self._config.refresh_cookie_name)
            if not bearer and raw:
                self._refreshes.forget(f"cookie:{raw}")

    def _logout(
        self, headers: Headers, forwarded: _Forwarded, bearer: bool, path: str, clears: list[str]
    ) -> _Reply:
        credential = self._credential_for(headers, forwarded, "access", bearer)
        if isinstance(credential, _Reply):
            if not bearer and self._unreadable_access_cookie(headers):
                # Credential resolution never refreshes past an access cookie that
                # fails verification, so nothing told the auth API. Its /logout takes
                # an access token only, so the refresh cookie is spent for one.
                refreshed = self._silent_refresh(headers, forwarded)
                if isinstance(refreshed, tuple):
                    credential = (f"Bearer {str_claim(refreshed[0], 'token')}", [])
            if isinstance(credential, _Reply):
                credential.clear = clears
                return credential
        try:
            res = self._call(
                forwarded,
                "DELETE",
                path,
                authorization=credential[0],
                service=self._proxy_authorization(),
                stream=True,
            )
        except _UpstreamError:
            return _Reply(502, {"error": "upstream_unavailable"}, clear=clears)
        res.close()
        status = 204 if 200 <= res.status_code < 300 else res.status_code
        return _Reply(status, clear=clears)

    # The guard.

    def authenticate(
        self,
        headers: Headers | Iterable[tuple[str, str]],
        *,
        allow_recovery: bool = False,
        roles: Iterable[str] | None = None,
        permissions: PermissionRule | None = None,
        route_params: Mapping[str, Any] | None = None,
    ) -> User:
        """Verifies a request's session: the adapter's access cookie, or an auth API
        access token in ``Authorization: Bearer`` for clients with no cookie jar.
        The cookie wins when present. It does not refresh: silent refresh belongs
        to the auth routes, and a bearer client refreshes through
        ``POST /auth/refresh`` itself. Raises :class:`Unauthenticated`, or its
        subclass :class:`EnrollmentRequired` for a recovery session unless
        ``allow_recovery`` is set. With ``roles``, raises :class:`InsufficientRole`
        unless the session is granted any one of them. With ``permissions``, raises
        :class:`InsufficientPermission` unless the session meets the rule, whose
        ``organization_param`` is looked up in ``route_params``. A token that omits its
        permissions is checked against a live read of them, which is blocking and
        raises :class:`PermissionsUnavailable` if it fails."""
        required = required_roles(roles)
        user = self._authenticate(_as_headers(headers), allow_recovery)[0]
        _check_roles(user, required)
        self._check_permissions(user, permissions, route_params)
        return user

    def authenticate_request(
        self,
        method: str,
        headers: Headers | Iterable[tuple[str, str]],
        *,
        allow_recovery: bool = False,
        roles: Iterable[str] | None = None,
        permissions: PermissionRule | None = None,
        route_params: Mapping[str, Any] | None = None,
    ) -> User:
        """:meth:`authenticate` for a guarded route. A session from the cookie also
        gets the auth routes' cross-site check, or a form on another site could act
        as the user: raises :class:`CrossSiteRequest` for one."""
        required = required_roles(roles)
        headers = _as_headers(headers)
        user, by_cookie = self._authenticate(headers, allow_recovery)
        if by_cookie and self._check_origin(method, headers) is not None:
            raise CrossSiteRequest
        _check_roles(user, required)
        self._check_permissions(user, permissions, route_params)
        return user

    def optional_user(
        self, method: str, headers: Headers | Iterable[tuple[str, str]]
    ) -> User | None:
        """The user exactly when :meth:`authenticate_request` with its defaults would
        return one, otherwise ``None``. A recovery session yields ``None``."""
        try:
            return self.authenticate_request(method, headers)
        except (Unauthenticated, CrossSiteRequest):
            return None

    def _check_permissions(
        self, user: User, rule: PermissionRule | None, route_params: Mapping[str, Any] | None
    ) -> None:
        if rule is None:
            return
        # An empty rule can only deny, so it asks the auth API nothing.
        if not rule.permissions:
            raise InsufficientPermission
        if user.permissions_omitted:
            held = self._live_permissions(user.token)
        else:
            held = (user.permissions, user.organization_permissions, user.organization_id)
        if not rule.allows(*held, route_params):
            raise InsufficientPermission

    def _live_permissions(self, token: str) -> tuple[tuple[str, ...], tuple[str, ...], str | None]:
        """The caller's permissions, organization permissions and active organization,
        read from the auth API. Not cached and not retried, so a change applies here
        before the token catches up."""
        try:
            res = self._call(
                _Forwarded(None, None),
                "GET",
                "/users/me/permissions",
                authorization=f"Bearer {token}",
                stream=True,
            )
        except _UpstreamError as err:
            log.warning("[seamless-auth] The live permissions read failed: %s", err)
            raise PermissionsUnavailable from None
        status = res.status_code
        if status == 401:
            res.close()
            raise Unauthenticated
        if not 200 <= status < 300:
            res.close()
            log.warning("[seamless-auth] The live permissions read answered %s", status)
            raise PermissionsUnavailable
        body, _ = _read_json(res)
        held = _live_permission_set(body)
        if held is None:
            log.warning("[seamless-auth] The live permissions read answered a malformed body")
            raise PermissionsUnavailable
        return held

    def _authenticate(self, headers: Headers, allow_recovery: bool) -> tuple[User, bool]:
        user, by_cookie = self._session_of(headers)
        if user.recovery and not allow_recovery:
            raise EnrollmentRequired
        return user, by_cookie

    def _session_of(self, headers: Headers) -> tuple[User, bool]:
        name = self._config.access_cookie_name
        if raw_cookie(headers, name):
            cookie = read_cookie(self._config, headers, name, KIND_ACCESS)
            subject = str_claim(cookie, "sub")
            token = str_claim(cookie, "token")
            if cookie is None or not subject or not token:
                raise Unauthenticated
            # The cookie secret alone can sign a cookie. Holding the token inside it to
            # the API's key set means a forged cookie cannot carry claims of its own.
            claims = self._verified_access_token(token)
            if str_claim(claims, "sub") != subject:
                raise Unauthenticated
            return (
                User(
                    id=subject,
                    roles=_roles(claims),
                    email=str_claim(cookie, "email") or None,
                    phone=str_claim(cookie, "phone") or None,
                    recovery=claims.get("recovery") is True,
                    organization_id=str_claim(claims, "org_id") or None,
                    token=token,
                    permissions=permission_names(claims.get("permissions")),
                    organization_roles=permission_names(claims.get("org_roles")),
                    organization_permissions=permission_names(claims.get("org_permissions")),
                    permissions_omitted=claims.get("permissions_omitted") is True,
                ),
                True,
            )

        bearer = _bearer_token(headers)
        if bearer is None:
            raise Unauthenticated
        claims = self._verified_access_token(bearer)
        return _user_from(claims, bearer, claims.get("recovery") is True), False

    def _verified_access_token(self, token: str) -> Claims:
        """The claims of an auth API access token, verified against its key set."""
        issuer, audience = self._config.auth_server_issuer, self._config.audience
        if not issuer or not audience:
            raise Unauthenticated
        try:
            claims = self._jwks.verify(token, issuer, audience)
        except TokenError as err:
            raise Unauthenticated from err
        # An ephemeral sign-in token is signed by the same key, so the type is what
        # keeps it from passing for a session.
        if str_claim(claims, "typ") != "access" or not str_claim(claims, "sub"):
            raise Unauthenticated
        return claims

    def _check_origin(self, method: str, headers: Headers) -> _Reply | None:
        """Blocks cross-site state changes, whatever the SameSite setting: a sibling
        subdomain is same-site, so SameSite=Lax or Strict still sends it the cookies."""
        if method.upper() in _SAFE_METHODS:
            return None
        blocked = _error(403, "cross_site_request_blocked")

        # An opaque origin (a sandboxed frame, a data: URL) is refused before
        # anything else, whatever the fetch metadata says.
        origin = headers.get("origin")
        if origin is not None and origin.strip().lower() == "null":
            return blocked
        site = (headers.get("sec-fetch-site") or "").lower()
        if site in ("same-origin", "none"):
            return None
        # An unknown value is a browser this check does not understand, so it is
        # treated as cross-site rather than trusted.
        if site and site != "same-site":
            return blocked
        # same-site also covers a sibling subdomain, and a request with no fetch
        # metadata could come from anywhere, so the Origin is what decides. With
        # neither header it is no browser form, and the body gate still applies.
        if origin is None:
            return None if not site else blocked
        if self._config.allowed_origins is None:
            return None if _origin_matches_host(origin, headers.get("host")) else blocked
        return None if self._is_allowed_origin(origin) else blocked

    def _is_allowed_origin(self, origin: str) -> bool:
        normalized = _normalize_origin(origin)
        # Checked so an unparseable Origin cannot match an unparseable allowlist entry.
        if not normalized:
            return False
        return any(
            _normalize_origin(allowed) == normalized
            for allowed in self._config.allowed_origins or ()
        )


def _check_roles(user: User, required: tuple[str, ...] | None) -> None:
    if required is not None and not has_any_role(user, required):
        raise InsufficientRole


def _as_headers(headers: Headers | Iterable[tuple[str, str]]) -> Headers:
    return headers if isinstance(headers, Headers) else Headers(headers)


def _sync_deliver(deliver: Deliver) -> Callable[[Delivery], None]:
    """The adapter runs on a worker thread, and the callback may be async (an
    ``async def``, or anything that returns an awaitable)."""

    def run(delivery: Delivery) -> None:
        result = deliver(delivery)
        if inspect.isawaitable(result):
            _await_from_thread(result)

    return run


def _await_from_thread(awaitable: Awaitable[Any]) -> None:
    """Awaits on the event loop that owns this thread when there is one: anyio's
    under FastAPI, or Django's through asgiref, whose thread-sensitive executor a
    fresh loop would deadlock against. A fresh loop is the last resort."""
    started = False

    async def wait() -> None:
        nonlocal started
        started = True
        await awaitable

    try:
        from anyio import from_thread  # noqa: PLC0415  (optional: present under Starlette)

        from_thread.run(wait)
        return
    except ImportError:
        pass
    except RuntimeError:
        # Only when the loop could not be reached: a RuntimeError the callback raised
        # itself must not send the message a second time.
        if started:
            raise
    try:
        from asgiref.sync import async_to_sync  # noqa: PLC0415  (optional: present under Django)
    except ImportError:
        asyncio.run(wait())
        return
    async_to_sync(wait)()


class _UpstreamError(Exception):
    """A call to the auth API that could not be made or completed."""


class _RedactUpstreamUrls(logging.Filter):
    """httpx2 logs every request's full URL at INFO. For calls to the auth API that
    URL can hold a magic-link token or an OAuth code, so its path and query go."""

    def __init__(self, base: str) -> None:
        super().__init__()
        self._base = base

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(self._redact(arg) for arg in record.args)
        return True

    def _redact(self, arg: object) -> object:
        text = str(arg) if isinstance(arg, httpx2.URL | str) else None
        if text is not None and text.startswith(self._base):
            return f"{self._base}/[redacted]"
        return arg


_redacted_bases: set[str] = set()
_redaction_lock = threading.Lock()


def _redact_upstream_urls(base: str) -> None:
    with _redaction_lock:
        if base not in _redacted_bases:
            _redacted_bases.add(base)
            logging.getLogger("httpx2").addFilter(_RedactUpstreamUrls(base))


def _bearer_token(headers: Headers) -> str | None:
    header = headers.get("authorization") or ""
    if len(header) > 7 and header[:7].lower() == "bearer ":
        token = header[7:].strip()
        # A token is ASCII. Anything else could not be forwarded in a header anyway.
        if token and token.isascii() and token.isprintable():
            return token
    return None


def _is_recovery_token(token: str) -> bool:
    """Whether an auth API token, verified before it was stored or forwarded, is a
    recovery session's. Only a literal ``true`` counts."""
    return bool(token) and (unverified_claims(token) or {}).get("recovery") is True


def _cancel_token(raw: Any) -> str | None:
    url = raw.get("cancelUrl") if isinstance(raw, dict) else None
    if not isinstance(url, str):
        return None
    _, sep, fragment = url.partition("#")
    return fragment if sep and fragment else None


def _strip_bearer(authorization: str | None) -> str:
    return authorization[7:] if authorization and authorization.startswith("Bearer ") else ""


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    # Literal names only: a subdomain of localhost goes to DNS on some resolvers.
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_placeholder(secret: str) -> bool:
    return secret in PLACEHOLDER_SECRETS or PLACEHOLDER_MARKER in secret.lower()


def _roles(claims: Claims) -> tuple[str, ...]:
    roles = claims.get("roles")
    return tuple(r for r in roles if isinstance(r, str)) if isinstance(roles, list) else ()


def _user_from(claims: Claims, token: str, recovery: bool) -> User:
    return User(
        id=str_claim(claims, "sub"),
        roles=_roles(claims),
        email=str_claim(claims, "email") or None,
        phone=str_claim(claims, "phone") or None,
        recovery=recovery,
        organization_id=str_claim(claims, "org_id") or None,
        token=token,
        permissions=permission_names(claims.get("permissions")),
        organization_roles=permission_names(claims.get("org_roles")),
        organization_permissions=permission_names(claims.get("org_permissions")),
        permissions_omitted=claims.get("permissions_omitted") is True,
    )


def _live_permission_set(body: Any) -> tuple[tuple[str, ...], tuple[str, ...], str | None] | None:
    """The live read's answer, or ``None`` for a malformed one. Stricter than a claim:
    a list that is missing here could otherwise read as holding nothing, when the
    answer to give is that the set is unknown."""
    if not isinstance(body, dict):
        return None
    permissions = body.get("permissions")
    organization_permissions = body.get("organizationPermissions")
    organization_id = body.get("organizationId")
    if not isinstance(permissions, list) or not isinstance(organization_permissions, list):
        return None
    if organization_id is not None and not isinstance(organization_id, str):
        return None
    return (
        permission_names(permissions),
        permission_names(organization_permissions),
        organization_id,
    )


def _issued_token_type(issues: str) -> str:
    """The type of token a route that issues a session must return."""
    return "ephemeral" if issues in ("preAuth", "registration") else "access"


def _carries_session(body: dict[str, Any]) -> bool:
    return bool(str_claim(body, "token")) and bool(str_claim(body, "sub"))


def _cookie_transport_body(pick: tuple[str, ...] | None, body: Any) -> Any:
    """What a browser sees: a pick, or everything but tokens. The cookies carry
    every token, including the ephemeral one the auth API re-mints on an OTP send."""
    if not isinstance(body, dict):
        return body
    out = {k: body[k] for k in pick if k in body} if pick is not None else dict(body)
    out.pop("token", None)
    out.pop("refreshToken", None)
    return out


def _failure(status: int, body: Any, is_json: bool) -> _Reply:
    """Passes an upstream error through. Callers read fields off the auth API's own
    error body, so an object goes out as-is; anything else becomes a code they can
    still branch on."""
    if is_json and isinstance(body, dict):
        return _Reply(status, body)
    return _error(status, "upstream_error")


def _read_json(res: httpx2.Response) -> tuple[Any, bool]:
    """Reads a JSON response body. An empty body is None; a body that is not JSON
    reports False."""
    try:
        data = read_limited(res, MAX_BODY_BYTES)
    except (BodyTooLarge, httpx2.HTTPError):
        return None, False
    finally:
        res.close()
    if not data.strip():
        return None, True
    try:
        return json.loads(data), True
    except ValueError:
        return None, False


def _stream(res: httpx2.Response) -> Iterator[bytes]:
    # Decoded: only the content type and disposition go to the client, so bytes
    # still under the API's Content-Encoding would arrive unreadable.
    try:
        yield from res.iter_bytes()
    finally:
        res.close()


def _json_response(status: int, body: Any) -> AuthResponse:
    return AuthResponse(
        status,
        [("content-type", "application/json; charset=utf-8")],
        json.dumps(body, separators=(",", ":")).encode(),
    )


def _media_type(content_type: str) -> str | None:
    media_type = content_type.split(";", 1)[0].strip().lower()
    kind, sep, subtype = media_type.partition("/")
    if not sep or not _TOKEN.match(kind) or not _TOKEN.match(subtype):
        return None
    return media_type


def _is_json_content_type(content_type: str | None) -> bool:
    """application/json or a +json type. A download such as application/x-ndjson
    is not: parsing it would keep only its first line."""
    if content_type is None or not content_type.strip():
        return True
    media_type = _media_type(content_type)
    return media_type is not None and (
        media_type == "application/json" or media_type.endswith("+json")
    )


def _is_explicit_json(content_type: str | None) -> bool:
    """A request content type that names JSON. Unlike a response, a request with a
    body and no content type is not taken for JSON."""
    return bool(content_type and content_type.strip()) and _is_json_content_type(content_type)


_DEFAULT_PORTS = {"http": "80", "https": "443"}


def _origin_matches_host(origin: str, host: str | None) -> bool:
    """Whether the Origin names the host the request was sent to. Only the host and
    port are compared: a proxy that ends TLS still passes the browser's Host on."""
    normalized = _normalize_origin(origin)
    if not normalized or not host or not host.strip():
        return False
    scheme, _, origin_host = normalized.partition("://")
    default = _DEFAULT_PORTS.get(scheme)

    def bare(value: str) -> str:
        value = value.strip().lower()
        if default is not None and value.endswith(f":{default}"):
            return value[: -len(default) - 1]
        return value

    return bare(origin_host) == bare(host)


def _normalize_origin(origin: str) -> str | None:
    """scheme://host[:port], lowercased, or None for anything that is not one."""
    scheme, sep, rest = origin.strip().partition("://")
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if not sep or not scheme or not host or "@" in host:
        return None
    return f"{scheme}://{host}".lower()
