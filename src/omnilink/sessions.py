"""Per-principal limits on stateful MCP sessions.

MCP over Streamable HTTP stays stateful: a client opens a session with ``initialize``
and uses it until it ends it, or until it has been idle for ``idle_seconds`` (no
request in flight and no open GET stream), after which its ID answers 404 and the
client initializes again, as the MCP specification describes.

What is added here is a bound per principal: while a principal holds
``per_principal`` open sessions on a listener, a request that would open another is
refused with ``503`` ("Too many open sessions"), and the principal's existing
sessions are unaffected. Room frees up as its sessions end or expire. The pinned MCP
SDK already binds each session to the credential that opened it and caps the
sessions of the whole listener (10 000).

The principal is the one the token verifier put in the token's claims
(``principal_id``): a static client token's principal on the data listener, and the
OAuth access token's principal on the OAuth listener, whichever OAuth client it
was issued to.

**SDK dependency.** The limit wraps three private members of the pinned SDK's
``StreamableHTTPSessionManager`` (``_admit_session``, ``_server_instances`` and
``handle_request``) on the one manager instance each listener creates; nothing is
changed globally. ``tests/test_sessions.py`` checks the members exist, so an upgrade
that removes them fails the suite rather than silently dropping the limit.
"""
from __future__ import annotations

import contextlib
import contextvars
import logging
import math
from dataclasses import dataclass
from typing import Any

_log = logging.getLogger("omnilink.sessions")

PER_PRINCIPAL = 64
IDLE_SECONDS = 1800.0
MAX_IDLE_SECONDS = 7 * 24 * 3600.0

# The principal of the request being admitted (set around handle_request).
_principal: contextvars.ContextVar[str | None] = contextvars.ContextVar("omnilink_session_principal", default=None)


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


def _manager_holder(app: Any) -> Any:
    """The object FastMCP stores the session manager on (its Streamable HTTP
    endpoint), found among the app's routes, unwrapping the auth middleware."""
    for route in getattr(app, "routes", ()):
        candidate = getattr(route, "endpoint", None)
        for _ in range(4):
            if candidate is None:
                break
            if hasattr(candidate, "session_manager"):
                return candidate
            candidate = getattr(candidate, "app", None)
    raise SessionLimitError("no Streamable HTTP endpoint to limit")


class _Limiter:
    def __init__(self, manager: Any, limits: SessionLimits):
        self.manager, self.limits = manager, limits
        self.owners: dict[str, str] = {}          # session ID -> principal
        self.refused = 0
        self._admit = manager._admit_session
        self._handle = manager.handle_request

    def live(self, principal: str) -> int:
        open_sessions = self.manager._server_instances
        for session_id in [s for s in self.owners if s not in open_sessions]:
            del self.owners[session_id]       # ended or expired
        return sum(1 for p in self.owners.values() if p == principal)

    def admit(self, requestor: Any) -> Any:
        """Runs under the SDK's session-creation lock, so the count cannot race."""
        principal = _principal.get()
        if principal is not None and self.live(principal) >= self.limits.per_principal:
            self.refused += 1
            if self.refused == 1 or self.refused % 100 == 0:
                _log.warning("Refused a new MCP session for %s: it holds %d (the limit); %d refused so far",
                             principal, self.limits.per_principal, self.refused)
            return None
        transport = self._admit(requestor)
        if transport is not None and principal is not None:
            self.owners[transport.mcp_session_id] = principal
        return transport

    async def handle(self, scope: dict, receive: Any, send: Any) -> None:
        token = _principal.set(principal_of(scope))
        try:
            await self._handle(scope, receive, send)
        finally:
            _principal.reset(token)


def install(manager: Any, limits: SessionLimits) -> _Limiter:
    """Apply ``limits`` to one session manager instance."""
    for member in ("_admit_session", "_server_instances", "handle_request", "session_idle_timeout"):
        if not hasattr(manager, member):
            raise SessionLimitError(f"the MCP SDK's session manager has no {member}: revalidate the session limit")
    if getattr(manager, "stateless", False):
        raise SessionLimitError("session limits apply to stateful sessions only")
    limiter = _Limiter(manager, limits)
    manager.session_idle_timeout = float(limits.idle_seconds)
    manager._admit_session = limiter.admit
    manager.handle_request = limiter.handle
    return limiter


def limit_sessions(app: Any, limits: SessionLimits) -> Any:
    """Apply ``limits`` to the session manager FastMCP creates when ``app`` starts
    (its lifespan); returns ``app``."""
    holder = _manager_holder(app)
    router = app.router
    original = router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(started: Any):
        async with original(started) as state:
            app.state.session_limiter = install(holder.session_manager, limits)
            yield state

    router.lifespan_context = lifespan
    return app
