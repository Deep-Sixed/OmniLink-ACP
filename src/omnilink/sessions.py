"""Per-principal limits on MCP sessions and on sessionless MCP requests.

OmniLink serves two generations of MCP over Streamable HTTP at the same endpoint:

- **Up to 2025-11-25** a client opens a session with ``initialize`` and uses it until it
  ends it, or until it has been idle for ``idle_seconds`` (no request in flight and no
  open GET stream), after which its ID answers 404 and the client initializes again.
- **From 2026-07-28** there is no session: every request stands alone. What such a
  client holds open is its requests in progress, a ``subscriptions/listen`` stream
  included.

What is added here is one bound per principal over both: its open sessions and its
sessionless requests in progress together. While a principal holds ``per_principal`` of
them on a listener, a request that would open another session, or that is sessionless, is
refused with ``503`` ("Too many open sessions"). Requests in the principal's existing
sessions are unaffected. Room frees up as sessions end or expire and requests finish. The
MCP SDK already binds each session to the credential that opened it and caps the sessions
of the whole listener (10 000).

The principal is the one the token verifier put in the token's claims
(``principal_id``): a static client token's principal on the data listener, and the
OAuth access token's principal on the OAuth listener, whichever OAuth client it
was issued to.

**No private SDK state.** The limit is ASGI middleware, placed behind authentication. It
follows sessions by what the protocol shows: the ``Mcp-Session-Id`` a successful answer
carries opens one; a successful DELETE, or ``idle_seconds`` without a request, ends one.
A request is sessionless exactly when the SDK serves it so: its ``MCP-Protocol-Version``
header names a version without the ``initialize`` handshake.
The SDK is given the same idle time through FastMCP's own setting. A session that ends
inside the SDK in any other way keeps its place until it is idle, so the count errs on
the side of refusing.
"""
from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from mcp.types.version import HANDSHAKE_PROTOCOL_VERSIONS

_log = logging.getLogger("omnilink.sessions")

PER_PRINCIPAL = 64
IDLE_SECONDS = 1800.0
MAX_IDLE_SECONDS = 7 * 24 * 3600.0
REFUSAL = b'{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Too many open sessions"}}'


class SessionLimitError(ValueError):
    pass


@dataclass(frozen=True)
class SessionLimits:
    per_principal: int = PER_PRINCIPAL
    idle_seconds: float = IDLE_SECONDS

    def __post_init__(self) -> None:
        if isinstance(self.per_principal, bool) or not isinstance(self.per_principal, int) \
                or not 1 <= self.per_principal <= 10_000:
            raise SessionLimitError("the per-principal session limit must be an integer from 1 to 10000")
        if isinstance(self.idle_seconds, bool) or not isinstance(self.idle_seconds, (int, float)) \
                or not math.isfinite(self.idle_seconds) or not 1 <= self.idle_seconds <= MAX_IDLE_SECONDS:
            raise SessionLimitError("the session idle timeout must be from 1 second to 7 days")


def principal_of(scope: dict) -> str | None:
    """The authenticated principal of an ASGI request, or None."""
    user = scope.get("user")
    token = getattr(user, "access_token", None)
    if token is None:
        return None
    claims = getattr(token, "claims", None) or {}
    principal = claims.get("principal_id")
    return principal if isinstance(principal, str) else getattr(token, "client_id", None)


def _header(headers: Any, name: bytes) -> str | None:
    # The first value, as the SDK reads both headers.
    return next((value.decode("latin-1") for key, value in headers if key.lower() == name), None)


@dataclass
class _Session:
    in_flight: int = 0
    last_used: float = 0.0


@dataclass
class _Held:
    """What one principal holds open on a listener."""
    sessions: dict[str, _Session] = field(default_factory=dict)
    requests: int = 0            # sessionless, or opening a session


class SessionLimiter:
    """ASGI middleware applying ``limits`` to the MCP endpoint at ``path``."""

    def __init__(self, app: Any, limits: SessionLimits, path: str = "/mcp",
                 clock: Callable[[], float] = time.monotonic):
        self.app, self.limits, self.path, self.clock = app, limits, path, clock
        self.held: dict[str, _Held] = {}
        self.refused = 0

    def live(self, principal: str) -> int:
        """How many places the principal holds now; its idle sessions are forgotten."""
        held = self.held.get(principal)
        if held is None:
            return 0
        oldest = self.clock() - self.limits.idle_seconds
        for session_id in [s for s, state in held.sessions.items()
                           if not state.in_flight and state.last_used <= oldest]:
            del held.sessions[session_id]
        self._drop_empty(principal)
        return len(held.sessions) + held.requests

    def _drop_empty(self, principal: str) -> None:
        held = self.held.get(principal)
        if held is not None and not held.sessions and not held.requests:
            del self.held[principal]

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        principal = principal_of(scope) if scope["type"] == "http" and scope["path"] == self.path else None
        if principal is None:             # another route, or refused by the endpoint's own authentication
            await self.app(scope, receive, send)
            return
        version = _header(scope["headers"], b"mcp-protocol-version")
        session_id = _header(scope["headers"], b"mcp-session-id")
        sessionless = version is not None and version not in HANDSHAKE_PROTOCOL_VERSIONS
        if session_id is not None and not sessionless:
            await self._in_session(principal, session_id, scope, receive, send)
        else:
            await self._new(principal, scope, receive, send, sessionless)

    async def _in_session(self, principal: str, session_id: str, scope: dict, receive: Any, send: Any) -> None:
        held = self.held.get(principal)
        session = held.sessions.get(session_id) if held is not None else None
        if held is None or session is None:   # expired or unknown (404), or another principal's (404)
            await self.app(scope, receive, send)
            return
        status = None

        async def watch(message: dict) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        session.in_flight += 1
        try:
            await self.app(scope, receive, watch)
        finally:
            session.in_flight -= 1
            # A 404 is not use, and does not free the place either: the session may be
            # open under another credential of the same principal.
            if status != 404:
                session.last_used = self.clock()
            ended = scope["method"] == "DELETE" and status is not None and status < 300
            if ended and held.sessions.get(session_id) is session:
                del held.sessions[session_id]
                self._drop_empty(principal)

    async def _new(self, principal: str, scope: dict, receive: Any, send: Any, sessionless: bool) -> None:
        # Nothing is awaited between the count and taking the place, so it cannot race.
        if self.live(principal) >= self.limits.per_principal:
            self.refused += 1
            if self.refused == 1 or self.refused % 100 == 0:
                _log.warning("Refused a new MCP session or sessionless request for %s: it holds %d (the limit); "
                             "%d refused so far", principal, self.limits.per_principal, self.refused)
            await send({"type": "http.response.start", "status": 503, "headers": [
                (b"content-type", b"application/json"), (b"content-length", str(len(REFUSAL)).encode())]})
            await send({"type": "http.response.body", "body": REFUSAL})
            return
        held = self.held.setdefault(principal, _Held())
        held.requests += 1
        session: _Session | None = None

        async def watch(message: dict) -> None:
            nonlocal session
            if message["type"] == "http.response.start" and not sessionless and message["status"] < 400:
                opened = _header(message.get("headers", ()), b"mcp-session-id")
                if opened is not None:
                    # Registered before the client can learn the ID, and in use until
                    # this request ends. It takes over this request's place.
                    session = held.sessions[opened] = _Session(1, self.clock())
                    held.requests -= 1
            await send(message)

        try:
            await self.app(scope, receive, watch)
        finally:
            if session is None:
                held.requests -= 1
            else:
                session.in_flight -= 1
                session.last_used = self.clock()
            self._drop_empty(principal)


def limited_app(server: Any, limits: SessionLimits, path: str = "/mcp", **options: Any) -> Any:
    """``server``'s Streamable HTTP application at ``path`` with ``limits`` applied.
    ``app.state.session_limits`` are the limits in force."""
    from starlette.middleware import Middleware
    # FastMCP puts this after its authentication middleware, so the principal is known.
    app = server.http_app(path=path, transport="http", stateless_http=False,
                          session_idle_timeout=float(limits.idle_seconds),
                          middleware=[Middleware(SessionLimiter, limits=limits, path=path)], **options)
    app.state.session_limits = limits
    return app
