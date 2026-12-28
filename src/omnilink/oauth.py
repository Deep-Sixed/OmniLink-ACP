"""Remote authentication (4a): OAuth 2.1 for the MCP data plane (4a-1) and the
management API (4a-2).

OmniLink is its own authorization server and the resource server for its MCP
endpoint, on a **separate, opt-in listener** (``--oauth-port``). It follows the
properties of ContextBridge's OAuth front end (the reference design named in the
architecture), implemented against OmniLink's own principal model; no code is
shared. The protocol endpoints are the MCP SDK's (through FastMCP's
``OAuthProvider``): discovery (RFC 8414, RFC 9728), dynamic client registration
(RFC 7591), authorization with PKCE S256 (required), token and revocation
(RFC 7009). This module makes the decisions:

- **Isolated, loopback by default.** The listener binds ``127.0.0.1`` and accepts
  only a loopback ``Host``; the issuer is ``http://127.0.0.1:<port>``. Since 6a it
  is the one listener that may bind elsewhere (``--oauth-bind``), and only with TLS,
  a public host name (``--public-host``, then the issuer and the only other
  ``Host`` accepted) and a database in registry mode; deploying it stays the
  owner's decision. The existing static-token listener is
  unchanged, and neither listener accepts the other's tokens.
- **Registration** is for public clients (``token_endpoint_auth_method: none``;
  PKCE protects the authorization code; the tokens themselves are bearer tokens,
  not sender-constrained) whose redirect URIs are ``https`` on a host the
  operator listed (``--oauth-redirect-host``) or ``http`` on a loopback address
  (RFC 8252). At most 100 clients are kept.
- **Consent** is given by an OmniLink administrator in a browser, with the
  passphrase *and* an authenticator code set offline (``core.logins``), under its
  lockout. The administrator chooses the **principal** the client will act as, in
  two steps: they sign in first, and only then see the enabled principals to pick
  from, so nobody learns their names before signing in. A principal the operator
  maps to the client's verified redirect host (``--oauth-principal-hint``) starts
  selected. The client then has exactly that principal's access, decided by the evaluator as
  for any other call. OAuth scopes limit which plane a token reaches (``mcp``);
  they never widen a principal's grants. Only an administrator whose role holds
  ``oauth.consent`` can consent.
- **Tokens** are opaque, random and stored hashed (``core.oauth``): access tokens
  live ``--oauth-access-seconds`` (600 by default), refresh tokens rotate on every
  use and a retired one presented again revokes the whole grant; a code works once.
- **Audience.** Tokens are bound to this listener's MCP resource
  (``<issuer>/mcp``, RFC 8707). A request naming another resource is refused at
  authorization, and a token for another resource is refused at use.
- **The data plane** is the same front end (``front.CoreProvider``): discovery
  and calls go through the evaluator and dispatcher, fail closed while the
  configuration is not ready, and the send boundary re-checks the access token,
  its grant and the principal immediately before a call reaches an upstream.
- **The management API (4a-2).** With a management port configured, the same
  server issues tokens for it: the admin scopes (``admin:read``, ``admin:write``),
  audience ``http://127.0.0.1:<admin-port>/api/v1``, one plane per request. The
  approving administrator is the subject (they delegate their own access, needing
  only ``read``); scopes their role cannot use are not issued, and at use the
  management API intersects the scopes with the current role. The dashboard is a
  first-party public client whose one redirect is its own callback.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import ipaddress
import logging
import secrets
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import uvicorn
from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken, OAuthProvider
from mcp.server.auth.provider import (AuthorizationCode, AuthorizationParams, AuthorizeError, RefreshToken,
                                      RegistrationError, TokenError, construct_redirect_uri)
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.routes import build_metadata, cors_middleware
from pydantic import AnyHttpUrl, AnyUrl
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from . import client_metadata
from .core.logins import Logins
from .core.admins import scopes_for_role
from .core.oauth import DASHBOARD_CLIENT, OAuthState, OAuthStateError
from .front import CoreProvider, RefusedCalls
from .identifiers import PRINCIPAL_ID

_log = logging.getLogger("omnilink.oauth")

LOOPBACK = "127.0.0.1"
DATA_SCOPES = ("mcp", "a2a", "rest")                   # MCP; the A2A endpoints (4b-2); the REST proxy (4c-2)
ADMIN_SCOPES = ("admin:read", "admin:write")        # the management API (4a-2), see core.admins
SCOPES = DATA_SCOPES + ADMIN_SCOPES
SCOPE_TEXT = {"mcp": "Discover and call the tools the chosen client is granted, through OmniLink's MCP endpoint",
              "a2a": "Send tasks to the A2A agents the chosen client is granted, through OmniLink's A2A endpoints",
              "rest": "Call the REST operations the chosen client is granted, through OmniLink's REST proxy",
              "admin:read": "Read the management API as you: health, registry, grants and audit",
              "admin:write": "Change the registry as you: clients, upstreams, grants, approvals and revocations"}
PENDING_SECONDS = 600
MAX_PENDING = 100
MAX_PENDING_PER_CLIENT = 3
MAX_FORM = 16 << 10
SIGNED_IN_SECONDS = 300            # how long a signed-in administrator has to choose the principal
_METADATA_PATHS = ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration")


@dataclass(frozen=True)
class OAuthSettings:
    port: int
    redirect_hosts: tuple[str, ...] = ()
    # Exact https redirect URIs a client may register, in normal form (``normal_redirect``),
    # for a host not trusted as a whole (``--oauth-redirect-uri``).
    redirect_uris: tuple[str, ...] = ()
    # Hosts whose Client ID Metadata Documents OmniLink fetches, for clients whose
    # client_id is such a document's URL (``--oauth-client-metadata-host``; see
    # client_metadata). None: such clients are unknown, and the metadata says so.
    client_metadata_hosts: tuple[str, ...] = ()
    access_seconds: int = 600
    refresh_seconds: int = 30 * 86400
    code_seconds: int = 60
    admin_port: int | None = None       # set: tokens for the management API on this port (4a-2)
    tls: bool = False                   # the listeners serve TLS (5c-2): every URL is https
    public_host: str | None = None      # 6a: the name remote clients use; then the issuer's host
    # The port remote clients use with public_host (--public-port), when a proxy in front
    # listens on another port than this listener's own; by default the listener's port.
    public_port: int | None = None
    # The principal to preselect for a client whose redirect URI is on this host
    # (``--oauth-principal-hint HOST=PRINCIPAL``); the administrator still confirms it.
    principal_hints: tuple[tuple[str, str], ...] = ()

    def principal_hint(self, redirect_uri: str) -> str | None:
        host = (urlsplit(redirect_uri).hostname or "").lower()
        return next((principal for h, principal in self.principal_hints if h == host), None)

    def principal_hints_for(self, redirect_uri: str) -> list[str]:
        """All principals hinted for ``redirect_uri``'s host, in order without duplicates."""
        host = (urlsplit(redirect_uri).hostname or "").lower()
        return list(dict.fromkeys(principal for h, principal in self.principal_hints if h == host))

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"

    @property
    def issuer(self) -> str:
        if self.public_host:
            port = self.public_port or self.port
            return f"https://{self.public_host}" + ("" if port == 443 else f":{port}")
        return f"{self.scheme}://{LOOPBACK}:{self.port}"

    @property
    def hosts(self) -> list[str]:
        """The ``Host`` values the listener accepts."""
        return [LOOPBACK, "localhost", *([self.public_host] if self.public_host else [])]

    @property
    def resource(self) -> str:
        return self.issuer + "/mcp"

    @property
    def a2a_resource(self) -> str:
        return self.issuer + "/a2a"

    @property
    def rest_resource(self) -> str:
        return self.issuer + "/rest"

    @property
    def admin_resource(self) -> str | None:
        return None if self.admin_port is None else f"{self.scheme}://{LOOPBACK}:{self.admin_port}/api/v1"

    @property
    def dashboard_redirect(self) -> str | None:
        return None if self.admin_port is None else f"{self.scheme}://{LOOPBACK}:{self.admin_port}/dashboard/callback"

    def dashboard_client(self) -> dict | None:
        """The first-party dashboard client's metadata: a public client whose one
        redirect is the dashboard's own callback, for the admin scopes only."""
        if self.admin_port is None:
            return None
        return {"client_id": DASHBOARD_CLIENT, "client_name": "OmniLink dashboard",
                "redirect_uris": [self.dashboard_redirect], "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                "scope": " ".join(ADMIN_SCOPES)}

    @property
    def origins(self) -> frozenset[str]:
        return frozenset({self.issuer, f"{self.scheme}://{LOOPBACK}:{self.port}",
                          f"{self.scheme}://localhost:{self.port}"})


@dataclass
class _Pending:
    client_id: str
    client_name: str
    params: AuthorizationParams
    scopes: list[str]
    form_token: str
    expires_at: float
    redirect_origin: str = field(default="")
    answering: bool = False       # an approval is being checked: no other answer is accepted meanwhile
    admin: bool = False           # the management API: the approving administrator is the subject
    resource: str = ""            # the audience the token will carry
    signed_in: _SignedIn | None = None   # step 2: the administrator who signed in, choosing the principal


@dataclass
class _SignedIn:
    """An administrator who signed in for one request and has not chosen the
    principal yet. The token is the step's proof: single use, short-lived, sent only
    in the page the administrator received."""
    result: Any
    token: str
    expires_at: float
    offered_principals: frozenset[str] | None = None


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normal_redirect(uri: str) -> str:
    """``uri`` as registration sees it: in the normal form a client's metadata gets
    (lower-case scheme and host, a ``/`` path when it has none), so that an exact
    redirect URI compares equal however the operator or the client wrote it."""
    return str(AnyUrl(uri))


def check_redirect(uri: str, allowed_hosts: tuple[str, ...], allowed_uris: tuple[str, ...] = ()) -> None:
    """``https`` on an allowed host or exactly an allowed URI, or ``http`` on loopback;
    no credentials or fragment."""
    parts = urlsplit(uri)
    host = (parts.hostname or "").lower()
    if parts.username or parts.password or parts.fragment:
        raise RegistrationError("invalid_redirect_uri", "redirect URIs must not carry credentials or a fragment")
    if parts.scheme == "http" and _loopback(host):
        return
    if parts.scheme == "https" and (host in allowed_hosts or (allowed_uris and normal_redirect(uri) in allowed_uris)):
        return
    # Name the refused scheme and host (never the path or query) so an operator can tell which
    # of a client's redirect URIs needs --oauth-redirect-host, from the client's error or the log.
    shown = f"{parts.scheme[:16]}://{host[:253] if host else '<missing hostname>'}"
    _log.warning("OAuth registration refused redirect URI %s", shown)
    raise RegistrationError("invalid_redirect_uri",
                            f"redirect URIs must be https on an allowed host or an allowed URI, "
                            f"or http on loopback; refused {shown}")


class OmniLinkOAuth(OAuthProvider):
    def __init__(self, runtime: Any, settings: OAuthSettings):
        super().__init__(
            base_url=settings.issuer,
            client_registration_options=ClientRegistrationOptions(
                enabled=True, valid_scopes=list(DATA_SCOPES + (ADMIN_SCOPES if settings.admin_port else ())),
                default_scopes=["mcp"]),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=["mcp"])
        self.runtime = runtime
        self.settings = settings
        self._documents = client_metadata.DocumentCache()
        # Fetches for clients already kept, and for any other URL on a listed host.
        self._known_fetches, self._new_fetches = client_metadata.FetchBudget(), client_metadata.FetchBudget()
        self._pending: dict[str, _Pending] = {}
        register_evictor = getattr(runtime, "register_pending_evictor", None)
        if callable(register_evictor):
            register_evictor(self.evict_pending_for_principal)

    def evict_pending_for_principal(self, principal_id: str) -> int:
        """Invalidate pending step-2 consent sessions that offered, are asynchronously
        loading, or hinted ``principal_id`` — independent of redirect-host hints (C0-R05)."""
        evicted = 0
        for pending in list(self._pending.values()):
            signed_in = pending.signed_in
            if pending.admin or signed_in is None:
                continue
            offered = signed_in.offered_principals
            if (
                offered is None
                or principal_id in offered
                or principal_id in self.settings.principal_hints_for(str(pending.params.redirect_uri))
            ):
                pending.signed_in = None
                evicted += 1
        return evicted

    @property
    def state(self) -> OAuthState:
        return OAuthState(self.runtime.store, self.runtime.registry.audit)

    @property
    def logins(self) -> Logins:
        return Logins(self.runtime.store, self.runtime.registry.audit)

    async def _audit(self, kind: str, **detail: Any) -> None:
        try:
            await asyncio.to_thread(self.runtime.registry.audit.record, kind, **detail)
        except Exception:      # bookkeeping only: every decision is audited in its own transaction
            _log.error("Could not audit %s", kind)

    # -- registration -----------------------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if client_metadata.is_metadata_url(client_id, self.settings.client_metadata_hosts):
            return await self._document_client(client_id)
        if not isinstance(client_id, str) or len(client_id) > 128:
            return None
        metadata = await asyncio.to_thread(self.state.get_client, client_id)
        return None if metadata is None else OAuthClientInformationFull.model_validate(metadata)

    async def _document_client(self, url: str) -> OAuthClientInformationFull | None:
        """The client a Client ID Metadata Document describes, fetched (or cached) and
        kept as an OAuth client, so its grants and tokens refer to it as to any other."""
        metadata = self._documents.get(url)
        if metadata is None:
            known = await asyncio.to_thread(self.state.get_client, url) is not None
            if not (self._known_fetches if known else self._new_fetches).take():
                return None
            host = urlsplit(url).hostname
            try:
                raw = await client_metadata.fetch_document(url)
                metadata = client_metadata.client_metadata(url, raw, " ".join(DATA_SCOPES))
            except client_metadata.ClientMetadataError as exc:
                _log.warning("OAuth client metadata document on %s refused: %s", host, exc)
                await self._audit("oauth.client_metadata_refused", oauth_client=url, reason=str(exc))
                return None
            self._documents.put(url, metadata)
        # Also on a cached document: registration may have evicted an unused client meanwhile.
        await asyncio.to_thread(self.state.ensure_client, url, metadata, reason="metadata_document")
        return OAuthClientInformationFull.model_validate(metadata)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if client_info.token_endpoint_auth_method != "none" or client_info.client_secret:
            raise RegistrationError("invalid_client_metadata",
                                    "only public clients are supported: token_endpoint_auth_method must be none")
        uris = [str(u) for u in client_info.redirect_uris or []]
        if not uris:
            raise RegistrationError("invalid_redirect_uri", "at least one redirect URI is required")
        for uri in uris:
            check_redirect(uri, self.settings.redirect_hosts, self.settings.redirect_uris)
        metadata = client_info.model_dump(mode="json", exclude_none=True)
        try:
            await asyncio.to_thread(self.state.register_client, client_info.client_id, metadata)
        except OAuthStateError as exc:
            raise RegistrationError("invalid_client_metadata", "too many registered clients") from exc

    # -- authorization ------------------------------------------------------------------------------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        """One plane per request, each with its own audience: MCP (``mcp``,
        ``<issuer>/mcp``), A2A (``a2a``, ``<issuer>/a2a``, 4b-2), REST (``rest``,
        ``<issuer>/rest``, 4c-2) or the management API
        (admin scopes, the management API). The resource indicator, if given, must be
        that plane's."""
        wanted = params.scopes if params.scopes else self._default_scopes(client, params)
        if not wanted or any(s not in SCOPES for s in wanted):
            raise AuthorizeError("invalid_scope", "unsupported scope")
        admin = any(s in ADMIN_SCOPES for s in wanted)
        planes = {"admin" if s in ADMIN_SCOPES else s for s in wanted}
        if len(planes) > 1 or (admin and self.settings.admin_resource is None):
            raise AuthorizeError("invalid_scope", "MCP, A2A, REST and the management API need separate requests")
        resource = (self.settings.admin_resource if admin else
                    self.settings.a2a_resource if "a2a" in planes else
                    self.settings.rest_resource if "rest" in planes else self.settings.resource)
        if params.resource is not None and params.resource.rstrip("/") != resource:
            raise AuthorizeError("invalid_request", "the resource does not match the requested scopes")
        at = time.time()
        self._pending = {k: v for k, v in self._pending.items() if v.expires_at > at}
        self._make_room(client.client_id or "")
        request_id = secrets.token_urlsafe(24)
        redirect = urlsplit(str(params.redirect_uri))
        self._pending[request_id] = _Pending(
            client_id=client.client_id or "", client_name=(client.client_name or "an unnamed client")[:100],
            params=params, scopes=sorted(set(wanted)), form_token=secrets.token_urlsafe(24), admin=admin,
            resource=resource,
            expires_at=at + PENDING_SECONDS, redirect_origin=f"{redirect.scheme}://{redirect.netloc}")
        await self._audit("oauth.authorization_requested", oauth_client=client.client_id)
        return f"{self.settings.issuer}/consent?request={request_id}"

    def _default_scopes(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> list[str]:
        """The scope of a request that names none (6b): the one plane its resource
        indicator names (``mcp`` when it names none), never every scope the client
        registered. A client may register for several planes; each authorization is
        still for one. The management API has two scopes, so it must be asked for by
        name. The scope must be one the client registered, when it registered any."""
        resource = params.resource.rstrip("/") if params.resource is not None else self.settings.resource
        plane = {self.settings.resource: "mcp", self.settings.a2a_resource: "a2a",
                 self.settings.rest_resource: "rest"}.get(resource)
        registered = (client.scope or "").split()
        if plane is None or (registered and plane not in registered):
            return []                                     # refused as invalid_scope
        return [plane]

    def _make_room(self, client_id: str) -> None:
        """Bounded: each client keeps its newest few requests, and when the table is
        full the client holding most gives up its oldest."""
        def oldest(owner: str) -> str:
            return next(k for k, v in self._pending.items() if v.client_id == owner)

        while sum(1 for v in self._pending.values() if v.client_id == client_id) >= MAX_PENDING_PER_CLIENT:
            del self._pending[oldest(client_id)]
        while len(self._pending) >= MAX_PENDING:
            counts: dict[str, int] = {}
            for pending in self._pending.values():
                counts[pending.client_id] = counts.get(pending.client_id, 0) + 1
            del self._pending[oldest(max(counts, key=counts.__getitem__))]

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        return [*self._metadata(super().get_routes(mcp_path)), Route("/consent", self._consent, methods=["GET", "POST"])]

    def get_well_known_routes(self, mcp_path: str | None = None) -> list[Route]:
        return self._metadata(super().get_well_known_routes(mcp_path))

    def _metadata(self, routes: list[Route]) -> list[Route]:
        """The SDK advertises client-secret authentication; this server registers
        public clients only, so its metadata says so (``none``)."""
        metadata = build_metadata(AnyHttpUrl(self.settings.issuer), None, self.client_registration_options,
                                  self.revocation_options)
        metadata.token_endpoint_auth_methods_supported = ["none"]
        if self.settings.client_metadata_hosts:
            metadata.client_id_metadata_document_supported = True
        metadata.revocation_endpoint_auth_methods_supported = ["none"]
        handler = cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"])
        revoke = cors_middleware(self._revoke, ["POST", "OPTIONS"])
        resource = cors_middleware(self._mcp_resource_metadata, ["GET", "OPTIONS"])
        out = []
        for r in routes:
            if isinstance(r, Route) and r.path.startswith("/.well-known/oauth-protected-resource"):
                r = Route(r.path, resource, methods=["GET", "OPTIONS"])
            elif isinstance(r, Route) and r.path.startswith(_METADATA_PATHS):
                r = Route(r.path, handler, methods=["GET", "OPTIONS"])
            elif isinstance(r, Route) and r.path == "/revoke":
                r = Route(r.path, revoke, methods=["POST", "OPTIONS"])
            out.append(r)
        return out

    async def _revoke(self, request: Request) -> Response:
        """RFC 7009 for public clients (the SDK's handler requires a client secret
        field). Either token of a grant revokes the grant; an unknown token, or one
        of another client, is answered 200 and changes nothing."""
        form = await _form_body(request)
        if form is None:
            return _oauth_error("invalid_request", "the request body is too large or malformed", 400)
        client_id, token = form.get("client_id"), form.get("token")
        if not isinstance(client_id, str) or not isinstance(token, str) or not token:
            return _oauth_error("invalid_request", "client_id and token are required", 400)
        if await self.get_client(client_id) is None:
            return _oauth_error("invalid_client", "unknown client", 401)
        await asyncio.to_thread(self.state.revoke_token, token, client_id)
        return Response(status_code=200)

    def _origin_ok(self, request: Request) -> bool:
        origin = request.headers.get("origin")
        return origin is None or origin in self.settings.origins

    async def _consent(self, request: Request) -> Response:
        if request.method == "GET":
            request_id = request.query_params.get("request", "")
            pending = self._pending.get(request_id)
            if pending is None or pending.expires_at <= time.time():
                return _page(_EXPIRED, status=400)
            return _form(request_id, pending)
        if not self._origin_ok(request):
            return _page("<p>This form must be sent from this page.</p>", status=403)
        form = await _form_body(request)
        if form is None:
            return _page("<p>The form is too large or malformed.</p>", status=400)
        request_id = form.get("request", "")
        pending = self._pending.get(request_id)
        if pending is None or pending.expires_at <= time.time():
            return _page(_EXPIRED, status=400)
        if not secrets.compare_digest(form.get("form_token", "").encode(), pending.form_token.encode()):
            return _page("<p>The form could not be verified. Start again from your client.</p>", status=400)
        # One answer at a time: an approval claims the request before its first
        # await, and nothing else (another approval, a denial) is accepted until it
        # has failed (the claim is released) or succeeded (the request is consumed).
        if pending.answering:
            return _page("<p>This request is already being answered.</p>", status=409)
        state = pending.params.state
        if form.get("action") == "deny":
            del self._pending[request_id]
            await self._audit("oauth.consent_denied", oauth_client=pending.client_id)
            return _to_client(construct_redirect_uri(str(pending.params.redirect_uri), error="access_denied",
                                                     state=state), form_action=pending.redirect_origin)
        pending.answering = True
        try:
            if "signed_in" in form and not pending.admin:
                return await self._chosen(request_id, pending, form)
            return await self._approve(request_id, pending, form)
        finally:
            pending.answering = False

    def _current(self, request_id: str, pending: _Pending) -> bool:
        """After an await: the request is still this one (not evicted or replaced) and unexpired."""
        return self._pending.get(request_id) is pending and pending.expires_at > time.time()

    async def _approve(self, request_id: str, pending: _Pending, form: dict[str, str]) -> Response:
        # The data plane needs oauth.consent (binding a client to a principal); the
        # management API needs only read: the administrator delegates their own
        # access, narrowed to the scopes their role can use.
        permission = "read" if pending.admin else "oauth.consent"
        admin_id = form.get("admin", "").strip()
        result = await asyncio.to_thread(self.logins.verify, admin_id, form.get("passphrase", ""),
                                         form.get("totp", ""), permission)
        if not self._current(request_id, pending):
            return _page(_EXPIRED, status=400)
        if result.failure == "locked":
            minutes = max(1, round(((result.locked_until or time.time()) - time.time()) / 60))
            return _form(request_id, pending, status=429,
                         error=f"Too many failed attempts. Sign-in is locked for about {minutes} minutes.")
        if result.failure == "not_permitted":
            return _form(request_id, pending, status=403,
                         error="This administrator cannot give access (role, state or expiry).")
        if result.identity is None:
            return _form(request_id, pending, status=401, error="Wrong administrator, passphrase or code.")

        if pending.admin:
            return await self._issue(request_id, pending, result, permission,
                                     subject={"admin_id": result.identity.id},
                                     scopes=scopes_for_role(result.identity.role, pending.scopes),
                                     resource=self.settings.admin_resource)
        if "principal" in form:
            # One step, for a form that names the principal with the sign-in (scripts).
            return await self._approve_principal(request_id, pending, result, permission, form["principal"])
        # Signed in: now, and only now, the enabled principals are shown to choose from.
        pending.signed_in = _SignedIn(result, secrets.token_urlsafe(24),
                                      min(time.time() + SIGNED_IN_SECONDS, pending.expires_at))
        return await self._choose(request_id, pending)

    async def _choose(self, request_id: str, pending: _Pending, *, error: str = "",
                      status: int = 200) -> Response:
        signed_in = pending.signed_in
        if signed_in is None:
            return _form(request_id, pending, status=401, error="Sign in again to approve this request.")
        principals, names, accounts, grant_counts = await asyncio.to_thread(self._choice_context)
        # Revalidate after async load: retirement may have evicted signed_in while loading (C0-R05).
        if not self._current(request_id, pending) or pending.signed_in is not signed_in:
            pending.signed_in = None
            return _form(request_id, pending, status=401, error="Sign in again to approve this request.")
        signed_in.offered_principals = frozenset(principals)
        redirect_uri = str(pending.params.redirect_uri)
        hinted = [p for p in self.settings.principal_hints_for(redirect_uri) if p in principals]
        ambiguous = False
        hint: str | None = None
        if len(hinted) > 1:
            ambiguous = True
        elif len(hinted) == 1:
            candidate = hinted[0]
            acct = accounts.get(candidate)
            if acct is not None:
                same_provider = [p for p in principals
                                 if accounts.get(p) is not None and accounts[p]["provider"] == acct["provider"]]
                if len(same_provider) > 1:
                    ambiguous = True
                else:
                    hint = candidate
            else:
                hint = candidate
        return _choose_form(request_id, pending, principals, hint, names=names,
                            accounts=accounts, grant_counts=grant_counts,
                            ambiguous=ambiguous, error=error, status=status)

    def _choice_context(self) -> tuple[list[str], dict[str, str], dict[str, dict[str, str]], dict[str, int]]:
        """Post-login principal picker context: active principals (excluding retired
        dedicated connectors), display names, linked provider accounts, and active grant counts."""
        principals = self._active_principals()
        with self.runtime.store.snapshot() as conn:
            names = {r["id"]: r["display_name"] for r in conn.execute(
                "SELECT id, display_name FROM principals WHERE display_name IS NOT NULL")}
            accounts: dict[str, dict[str, str]] = {}
            for r in conn.execute(
                "SELECT ia.principal_id, pa.id AS account_id, pa.provider, pa.display_name "
                "FROM identity_associations ia "
                "JOIN provider_accounts pa ON pa.id = ia.provider_account_id "
                "WHERE ia.state = 'active' AND pa.state = 'active'"
            ):
                accounts[r["principal_id"]] = {
                    "id": r["account_id"], "provider": r["provider"], "display_name": r["display_name"],
                }
            for r in conn.execute(
                "SELECT ci.principal_id, pa.id AS account_id, pa.provider, pa.display_name "
                "FROM connector_instances ci "
                "JOIN provider_accounts pa ON pa.id = ci.provider_account_id "
                "WHERE ci.state NOT IN ('retiring', 'retiring_pending_file_removal', 'retired') "
                "AND pa.state = 'active'"
            ):
                accounts.setdefault(r["principal_id"], {
                    "id": r["account_id"], "provider": r["provider"], "display_name": r["display_name"],
                })
            grant_counts = {
                r["principal_id"]: int(r["n"])
                for r in conn.execute(
                    "SELECT principal_id, COUNT(*) AS n FROM oauth_grants "
                    "WHERE principal_id IS NOT NULL AND state = 'active' GROUP BY principal_id"
                )
            }
        return principals, names, accounts, grant_counts

    def _active_principals(self) -> list[str]:
        registry = self.runtime.registry
        return [p for p in registry.principal_ids() if registry.principal_active(p)]

    async def _chosen(self, request_id: str, pending: _Pending, form: dict[str, str]) -> Response:
        """Step 2: the signed-in administrator's choice of principal."""
        signed_in = pending.signed_in
        if signed_in is None or signed_in.expires_at <= time.time() or not secrets.compare_digest(
                form.get("signed_in", "").encode(), signed_in.token.encode()):
            pending.signed_in = None
            return _form(request_id, pending, status=401, error="Sign in again to approve this request.")
        permission = "oauth.consent"
        return await self._approve_principal(request_id, pending, signed_in.result, permission,
                                             form.get("principal", ""), chosen=True)

    async def _approve_principal(self, request_id: str, pending: _Pending, result, permission: str,
                                 principal: str, *, chosen: bool = False) -> Response:
        principal = principal.strip()
        if not PRINCIPAL_ID.fullmatch(principal) or not await asyncio.to_thread(
                self.runtime.registry.principal_active, principal):
            await self._audit("oauth.consent_refused", admin_id=result.identity.id, oauth_client=pending.client_id,
                              reason="principal")
            if chosen and self._current(request_id, pending):
                return await self._choose(request_id, pending, status=400,
                                          error="That client is no longer available: choose another.")
            return _form(request_id, pending, status=400,
                         error="That client is not available: name an enabled, unexpired OmniLink client.")
        return await self._issue(request_id, pending, result, permission, subject={"principal_id": principal},
                                 scopes=pending.scopes, resource=pending.resource)

    async def _issue(self, request_id: str, pending: _Pending, result, permission: str, *, subject: dict,
                     scopes: list[str], resource: str) -> Response:
        if not scopes:
            return _form(request_id, pending, status=403,
                         error="This administrator's role cannot use any of the requested scopes.")
        if not self._current(request_id, pending):
            return _page(_EXPIRED, status=400)
        # Consumed before issuing: whatever happens next, this request yields at most one code.
        del self._pending[request_id]
        identity, login = result.identity, result.login
        try:
            code = await asyncio.to_thread(
                self.state.issue_code, client_id=pending.client_id, **subject,
                approved_by=identity.id, scopes=scopes, resource=resource,
                redirect_uri=str(pending.params.redirect_uri),
                redirect_uri_explicit=pending.params.redirect_uri_provided_explicitly,
                code_challenge=pending.params.code_challenge, seconds=self.settings.code_seconds,
                approver_current=lambda conn: Logins.still_permitted(conn, identity.id, login, permission),
                not_after=pending.expires_at)
        except OAuthStateError:
            await self._audit("oauth.consent_refused", admin_id=identity.id, oauth_client=pending.client_id,
                              reason="changed")
            return _page("<p>The approval could not be completed: the administrator or the client changed. "
                         "Start again from your client.</p>", status=409)
        return _to_client(construct_redirect_uri(str(pending.params.redirect_uri), code=code,
                                                 state=pending.params.state), form_action=pending.redirect_origin)

    # -- tokens -------------------------------------------------------------------------------------------

    async def load_authorization_code(self, client: OAuthClientInformationFull,
                                      authorization_code: str) -> AuthorizationCode | None:
        if not isinstance(authorization_code, str) or len(authorization_code) > 128:
            return None
        record = await asyncio.to_thread(self.state.get_code, authorization_code)
        if record is None or record["client_id"] != client.client_id:
            return None
        # A used code is returned too: the SDK then checks PKCE, and the exchange
        # detects the second use and revokes the grant the first one produced.
        return AuthorizationCode(code=authorization_code, scopes=record["scopes"], expires_at=record["expires_at"],
                                 client_id=record["client_id"], code_challenge=record["code_challenge"],
                                 redirect_uri=AnyUrl(record["redirect_uri"]),
                                 redirect_uri_provided_explicitly=bool(record["redirect_uri_explicit"]),
                                 resource=record["resource"])

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        try:
            issued = await asyncio.to_thread(
                self.state.exchange_code, authorization_code.code, client.client_id,
                access_seconds=self.settings.access_seconds, refresh_seconds=self.settings.refresh_seconds)
        except OAuthStateError as exc:
            raise TokenError("invalid_grant", "the authorization code is not valid") from exc
        if issued is None:
            raise TokenError("invalid_grant", "the authorization code was already used; its grant is revoked")
        return OAuthToken(access_token=issued.access, expires_in=self.settings.access_seconds,
                          scope=" ".join(issued.scopes), refresh_token=issued.refresh)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        found = await asyncio.to_thread(self.state.find_refresh, refresh_token, client.client_id)
        if found is None:
            return None
        return RefreshToken(token=refresh_token, client_id=found.client_id, scopes=list(found.scopes),
                            expires_at=int(found.expires_at))

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken,
                                     scopes: list[str]) -> OAuthToken:
        try:
            issued = await asyncio.to_thread(
                self.state.rotate, refresh_token.token, client.client_id, scopes or list(refresh_token.scopes),
                access_seconds=self.settings.access_seconds, refresh_seconds=self.settings.refresh_seconds)
        except OAuthStateError as exc:
            raise TokenError("invalid_grant", "the refresh token is no longer valid") from exc
        if issued is None:
            raise TokenError("invalid_grant", "the refresh token was already used; its grant is revoked")
        return OAuthToken(access_token=issued.access, expires_in=self.settings.access_seconds,
                          scope=" ".join(issued.scopes), refresh_token=issued.refresh)

    async def load_access_token(self, token: str) -> AccessToken | None:
        runtime = self.runtime
        if not runtime.state.ready or runtime.store is None:
            return None
        found = await asyncio.to_thread(self.state.find_access, token)
        # The data plane only: a management API token (an administrator subject, the
        # management audience) is never accepted here.
        if found is None or found.principal_id is None or found.resource != self.settings.resource:
            return None
        if not runtime.state.ready:            # re-checked after the lookup's await
            return None
        # The raw token is not kept; its hash is, for the checks made after this one
        # (listing and the send boundary). ``client_id`` is the OAuth client (the MCP
        # SDK binds sessions and revocation to it); the principal is in the claims.
        return AccessToken(token="", client_id=found.client_id, scopes=list(found.scopes),
                           expires_at=int(found.expires_at), resource=found.resource,
                           claims={"credential": "oauth", "principal_id": found.principal_id,
                                   "token_sha256": found.token_sha256, "oauth_grant": found.grant_id})

    async def _plane_caller(self, token: str, scope: str, resource: str):
        from .a2a_front import Caller
        found = await asyncio.to_thread(self.state.find_access, token)
        if found is None or found.principal_id is None or found.resource != resource or scope not in found.scopes:
            return None
        return Caller(found.principal_id, {"credential": "oauth", "principal_id": found.principal_id,
                                           "token_sha256": found.token_sha256, "oauth_grant": found.grant_id})

    async def a2a_caller(self, token: str):
        """An OAuth access token for the A2A endpoints (4b-2): a principal subject, the
        ``<issuer>/a2a`` audience and the ``a2a`` scope. None otherwise."""
        return await self._plane_caller(token, "a2a", self.settings.a2a_resource)

    async def rest_caller(self, token: str):
        """An OAuth access token for the REST proxy (4c-2): a principal subject, the
        ``<issuer>/rest`` audience and the ``rest`` scope. None otherwise."""
        return await self._plane_caller(token, "rest", self.settings.rest_resource)

    async def _mcp_resource_metadata(self, request: Request) -> Response:
        """RFC 9728 for ``/mcp``: only the ``mcp`` scope (6b). The SDK advertised every
        scope a client may register, so MCP clients that request what the resource
        advertises (Claude Code) asked for all five planes at once and were refused.
        Each plane's metadata names its own scope, as A2A's and REST's do."""
        return JSONResponse({"resource": self.settings.resource, "authorization_servers": [self.settings.issuer],
                             "scopes_supported": ["mcp"], "bearer_methods_supported": ["header"]})

    async def delegation_callback(self, request: Request) -> Response:
        """ContextBridge's redirect after the owner approved (or refused) a hosted link
        (``omnilink-admin delegate --via``): complete it and say what happened."""
        from .contextbridge import complete_link
        query = request.query_params
        delegations = getattr(self.runtime, "delegations", None)        # its refresh locks (7a)
        outcome = await complete_link(self.runtime.store, self.runtime.registry.audit, self.runtime.registry,
                                      query.get("state", ""), query.get("code"), query.get("error"),
                                      delegations=delegations)
        return _link_page(outcome)

    async def a2a_resource_metadata(self, request: Request) -> Response:
        return JSONResponse({"resource": self.settings.a2a_resource, "authorization_servers": [self.settings.issuer],
                             "scopes_supported": ["a2a"], "bearer_methods_supported": ["header"]})

    async def rest_resource_metadata(self, request: Request) -> Response:
        return JSONResponse({"resource": self.settings.rest_resource, "authorization_servers": [self.settings.issuer],
                             "scopes_supported": ["rest"], "bearer_methods_supported": ["header"]})

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, RefreshToken):
            await asyncio.to_thread(self.state.revoke_token, token.token, token.client_id)
            return
        grant = (token.claims or {}).get("oauth_grant")
        if isinstance(grant, str):
            await asyncio.to_thread(self.state.revoke_grant, grant, "client")


async def _form_body(request: Request) -> dict[str, str] | None:
    """A URL-encoded form read with a size cap, one value per field; None if it is
    too large, not URL-encoded or not UTF-8. The cap is enforced on the bytes read,
    whether or not a Content-Length was sent (a malformed one is refused by the
    HTTP server before any handler runs)."""
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
        return None
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_FORM:
            return None
    try:
        pairs = parse_qsl(data.decode(), keep_blank_values=True, max_num_fields=16, strict_parsing=False)
    except (UnicodeDecodeError, ValueError):
        return None
    form: dict[str, str] = {}
    for key, value in pairs:
        form.setdefault(key, value)       # the first value of a repeated field
    return form


def _oauth_error(error: str, description: str, status: int) -> Response:
    return JSONResponse({"error": error, "error_description": description}, status_code=status)


# -- the consent page --------------------------------------------------------------------------------

_STYLE = ("body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:2rem auto;padding:0 1rem;"
          "color:#141414;background:#f7f7f5}h1{font-size:1.4rem}fieldset{border:2px solid #141414;margin:1rem 0;"
          "padding:.5rem 1rem}label{display:block;margin:.5rem 0}input[type=text],input[type=password],"
          "input[name=totp]{display:block;width:100%;padding:.4rem;font-size:1rem;box-sizing:border-box}"
          "button{font-size:1rem;padding:.5rem 1.2rem;margin-right:.5rem}.error{color:#b3261e;font-weight:600}"
          ".small{color:#555;font-size:.85rem}code{word-break:break-all}")
_STYLE_HASH = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()
_EXPIRED = "<p>This authorization request has expired or is unknown. Start again from your client.</p>"


def _page(body: str, *, status: int = 200, form_action: str = "", head: str = "") -> HTMLResponse:
    """A page with no script, no framing and no caching; ``body`` and ``head`` are
    trusted HTML built here with every untrusted value escaped."""
    document = ("<!doctype html><html lang=en><head><meta charset=utf-8>"
                '<meta name=viewport content="width=device-width, initial-scale=1">'
                f"<title>OmniLink authorization</title><style>{_STYLE}</style>{head}</head><body>"
                f"<h1>OmniLink</h1>{body}</body></html>")
    # The form posts here. The answer is a page that sends the browser on to the
    # client (``_to_client``), so form-action never has to cover the client's
    # redirect chain; the client's origin stays listed for browsers that apply
    # form-action to a meta refresh as well.
    sources = " ".join(filter(None, ["'self'", form_action]))
    headers = {"Content-Security-Policy": (f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; "
                                           f"base-uri 'none'; frame-ancestors 'none'; form-action {sources}"),
               # Not no-referrer: then browsers send ``Origin: null`` with the form,
               # which the origin check refuses. Cross-origin requests still carry no
               # referrer, so the consent URL is not sent to the client.
               "Referrer-Policy": "same-origin"}
    return HTMLResponse(document, status_code=status, headers=headers)


def _to_client(url: str, *, form_action: str) -> HTMLResponse:
    """Send the browser on to the client's redirect URI from a page, not with a 302
    answering the form. Browsers apply CSP form-action to every redirect that follows
    a form submission, so a client whose redirect URI forwards to another origin
    (Google's oauth-redirect.googleusercontent.com does) would be blocked, leaving
    the consent form on screen with its request already consumed. A navigation from
    a page is not a form submission. No script is used: a meta refresh, and a link
    for a browser that ignores it."""
    target = html.escape(url, quote=True)
    return _page(f'<p>Done. Returning to your client&hellip;</p><p><a href="{target}">Continue</a></p>',
                 form_action=form_action, head=f'<meta http-equiv="refresh" content="0;url={target}">')


def _subject_fieldset(pending: _Pending) -> str:
    if pending.admin:
        return ("<p>This client will act <strong>as you</strong> on the management API, with the scopes "
                "your role can use.</p>")
    return "<p>After you sign in, you choose the OmniLink client (principal) whose grants this client will use.</p>"


def _form(request_id: str, pending: _Pending, *, error: str = "", status: int = 200) -> HTMLResponse:
    e = html.escape
    scopes = "".join(f"<li><code>{e(s)}</code>: {e(SCOPE_TEXT[s])}</li>" for s in pending.scopes)
    redirect_host = urlsplit(str(pending.params.redirect_uri)).netloc
    body = f"""
<p><strong>{e(pending.client_name)}</strong> asks to use OmniLink. Approving sends an authorization
code to <strong>{e(redirect_host)}</strong>. Approve only a request you started yourself.</p>
<ul>{scopes}</ul>
{f'<p class="error" role="alert">{e(error)}</p>' if error else ""}
<form method="post" action="/consent">
<input type="hidden" name="request" value="{e(request_id)}">
<input type="hidden" name="form_token" value="{e(pending.form_token)}">
{_subject_fieldset(pending)}
<fieldset><legend>Confirm it is you</legend>
<label>Administrator <input type="text" name="admin" autocomplete="username" required></label>
<label>Passphrase <input type="password" name="passphrase" autocomplete="current-password" required></label>
<label>Authenticator code <input name="totp" inputmode="numeric" autocomplete="one-time-code" required></label>
</fieldset>
<button name="action" value="approve">{"Approve" if pending.admin else "Sign in"}</button>
<button name="action" value="deny" formnovalidate>Deny</button>
</form>
<p class="small">OAuth client: <code>{e(pending.client_id)}</code></p>"""
    return _page(body, status=status, form_action=pending.redirect_origin)


def _choose_form(request_id: str, pending: _Pending, principals: list[str], hint: str | None, *,
                 names: dict[str, str], accounts: dict[str, dict[str, str]] | None = None,
                 grant_counts: dict[str, int] | None = None, ambiguous: bool = False,
                 error: str = "", status: int = 200) -> HTMLResponse:
    """Step 2, shown only to a signed-in administrator: the enabled principals (grouped by
    provider account when identity records exist, showing display name, id, and active grant
    counts), the unambiguous hinted one (if any) selected; nothing is selected without a hint
    or when multiple accounts match the same provider/host (CD-5)."""
    e = html.escape
    signed_in = pending.signed_in
    redirect_host = urlsplit(str(pending.params.redirect_uri)).netloc
    accounts = accounts or {}
    grant_counts = grant_counts or {}

    def _option(p: str) -> str:
        base = f"{names[p]} ({p})" if p in names else p
        active = grant_counts.get(p, 0)
        if active > 0 and accounts:
            suffix = "1 active grant" if active == 1 else f"{active} active grants"
            label = f"{base} — {suffix}"
        else:
            label = base
        return f'<option value="{e(p)}"{" selected" if p == hint else ""}>{e(label)}</option>'

    has_groups = any(p in accounts for p in principals)
    if has_groups:
        grouped: dict[tuple[str, str, str], list[str]] = {}
        unassigned: list[str] = []
        for p in principals:
            acct = accounts.get(p)
            if acct is None:
                unassigned.append(p)
            else:
                key = (acct["provider"], acct["display_name"], acct["id"])
                grouped.setdefault(key, []).append(p)
        parts: list[str] = []
        for (provider, acct_name, acct_id), members in sorted(grouped.items()):
            group_label = f"{provider}: {acct_name} ({acct_id})"
            parts.append(f'<optgroup label="{e(group_label)}">{"".join(_option(p) for p in members)}</optgroup>')
        if unassigned:
            parts.append(f'<optgroup label="Unassigned clients">{"".join(_option(p) for p in unassigned)}</optgroup>')
        options = "".join(parts)
    else:
        options = "".join(_option(p) for p in principals)

    placeholder = "" if hint else '<option value="" selected disabled>Choose a client</option>'
    chooser = (f'<label>OmniLink client (principal) whose grants this client will use '
               f'<select name="principal" required>{placeholder}{options}</select></label>'
               if principals else "<p>No OmniLink client is enabled. Enable one, then start again.</p>")
    if hint:
        hint_note = "<p class='small'>Preselected for this client's address.</p>"
    elif ambiguous:
        hint_note = "<p class='small'>Multiple accounts match this provider: choose the account explicitly.</p>"
    else:
        hint_note = ""
    body = f"""
<p>Signed in as <strong>{e(signed_in.result.identity.id)}</strong>.
<strong>{e(pending.client_name)}</strong> will receive a code at <strong>{e(redirect_host)}</strong>.</p>
{f'<p class="error" role="alert">{e(error)}</p>' if error else ""}
<form method="post" action="/consent">
<input type="hidden" name="request" value="{e(request_id)}">
<input type="hidden" name="form_token" value="{e(pending.form_token)}">
<input type="hidden" name="signed_in" value="{e(signed_in.token)}">
<fieldset><legend>Act as</legend>{chooser}</fieldset>
{hint_note}
<button name="action" value="approve"{"" if principals else " disabled"}>Approve</button>
<button name="action" value="deny" formnovalidate>Deny</button>
</form>
<p class="small">OAuth client: <code>{e(pending.client_id)}</code></p>"""
    return _page(body, status=status, form_action=pending.redirect_origin)


def _link_page(outcome: dict) -> HTMLResponse:
    """What the owner sees after approving a hosted link in ContextBridge."""
    e = html.escape
    status = outcome.get("status")
    who = e(str(outcome.get("principal") or ""))
    devices = ", ".join(e(str(d)) for d in outcome.get("devices") or [])
    if status == "connected":
        return _page(f"<h2>Connected</h2><p><strong>{who}</strong> is now linked to ContextBridge"
                     f"{f' for <strong>{devices}</strong>' if devices else ''}. Its OmniLink grants decide which "
                     "tools it may call; ContextBridge's approval decides the rest.</p>"
                     "<p>You can close this page.</p>")
    if status == "refused":
        return _page(f"<h2>Not connected</h2><p>The link for <strong>{who}</strong> was not approved in "
                     "ContextBridge. Nothing was granted.</p>", status=400)
    if status == "failed":
        return _page(f"<h2>Not connected</h2><p>The link for <strong>{who}</strong> could not be completed: "
                     f"{e(str(outcome.get('reason') or 'an error'))}. Nothing was granted; start it again.</p>",
                     status=400)
    if status == "superseded":
        return _page(f"<h2>Not connected</h2><p>A newer link request for <strong>{who}</strong> replaced this "
                     "one, so it was not used and nothing was granted. Approve the newest request instead.</p>",
                     status=400)
    return _page("<h2>Not connected</h2><p>This link is unknown, already used or expired. Start it again "
                 "from the dashboard's Delegations page, or with <code>omnilink-admin delegate --via</code>.</p>",
                 status=400)


# -- the listener -------------------------------------------------------------------------------------------

def build_app(runtime: Any, settings: OAuthSettings, sessions: Any = None):
    from .management import NoStore
    provider = OmniLinkOAuth(runtime, settings)
    dashboard = settings.dashboard_client()
    if dashboard is not None:
        OAuthState(runtime.store, runtime.registry.audit).ensure_client(DASHBOARD_CLIENT, dashboard)
    tools = CoreProvider(runtime)
    server = FastMCP("OmniLink", auth=provider, providers=[tools], middleware=[RefusedCalls(tools)])
    # The A2A endpoints (4b-2): OAuth access tokens for <issuer>/a2a with scope a2a.
    from .a2a_front import routes as a2a_routes
    server._additional_http_routes.extend(a2a_routes(
        runtime, provider.a2a_caller,
        challenge=f'Bearer resource_metadata="{settings.issuer}/.well-known/oauth-protected-resource/a2a"'))
    server._additional_http_routes.append(Route("/.well-known/oauth-protected-resource/a2a",
                                                provider.a2a_resource_metadata, methods=["GET"]))
    # The REST proxy (4c-2): OAuth access tokens for <issuer>/rest with scope rest.
    from .rest_front import routes as rest_routes
    server._additional_http_routes.extend(rest_routes(
        runtime, provider.rest_caller,
        challenge=f'Bearer resource_metadata="{settings.issuer}/.well-known/oauth-protected-resource/rest"'))
    server._additional_http_routes.append(Route("/.well-known/oauth-protected-resource/rest",
                                                provider.rest_resource_metadata, methods=["GET"]))
    # Hosted ContextBridge linking (6b): ContextBridge's answer comes back here.
    from .contextbridge import CALLBACK_PATH
    server._additional_http_routes.append(Route(CALLBACK_PATH, provider.delegation_callback, methods=["GET"]))
    app = server.http_app(path="/mcp", transport="http")
    # Stateful MCP sessions, limited per principal and ended when idle.
    from .sessions import SessionLimits, limit_sessions
    limit_sessions(app, sessions if sessions is not None else SessionLimits())
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.hosts)
    return NoStore(app, keep_own=frozenset({b"referrer-policy"})), app, provider


def bind(port: int, host: str = LOOPBACK) -> socket.socket:
    from .management import bind as bind_socket
    return bind_socket(port, host)


async def serve(runtime: Any, settings: OAuthSettings, sock: socket.socket, tls: Any = None,
                guard: Any = None, sessions: Any = None) -> None:
    """Serve the OAuth listener; ``tls`` is the listeners' TLS 1.3 context (5c-2), and
    ``settings.tls`` must say the same, so every URL it issues is https. ``guard`` is
    the process's connection admission (``listeners.ConnectionGuard``)."""
    from .listeners import ConnectionGuard, serve as serve_listener
    from .tls import uvicorn_tls
    if bool(tls) != settings.tls:
        raise ValueError("the OAuth settings and the listener disagree about TLS")
    if settings.public_host and not settings.tls:
        raise ValueError("a public host name needs TLS")
    wrapped, app, _ = build_app(runtime, settings, sessions)
    # No access log: authorization URLs carry request IDs and PKCE challenges.
    guard = guard if guard is not None else ConnectionGuard.for_process()
    config = uvicorn.Config(wrapped, host=LOOPBACK, log_level="warning", lifespan="on", access_log=False,
                            **guard.options(uvicorn_tls(tls)))
    try:
        await serve_listener(config, guard, [sock])
    finally:
        sock.close()
