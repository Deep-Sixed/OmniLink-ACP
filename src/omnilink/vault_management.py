"""OmniLink Vault, phase 5b: the dashboard's management session
(docs/openbao-phase-5b-plan.md, docs/openbao-secrets-design.md "Identities").

The owner signs in to the backend from the dashboard with the dashboard user's
password and a TOTP code. OmniLink holds the resulting token in memory for that one
dashboard sign-in, renews it while that dashboard is active, and revokes it when the
session ends. The token is checked at sign-in and at every renewal: its effective
policies must be exactly ``default`` and the management policy, so the administrator
identity, a root token or any token with more rights is revoked and refused.

Kept here, whatever the caller does:

- the backend is reached only at the configured address, with the pinned CA and server
  name, no redirects and no environment variable in effect (as the runtime client);
- the password, the TOTP code and the token never leave this module: not in a return
  value, an exception, a log line or an audit record. The browser only ever holds an
  opaque, random session id;
- every failure is a ``ManagementError`` with one fixed outcome; backend bodies,
  request ids, accessors and warnings are dropped.
"""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import httpx

from .vault import _CONTROL, MAX_VALUE, PROJECT, VaultConfig, _context

_log = logging.getLogger("omnilink.vault")

#: The fixed outcomes of a management request.
OUTCOMES = ("denied", "sealed", "unavailable", "invalid", "rate_limited", "not_configured", "ended",
            # 5b.2, the Secrets page
            "no_session", "step_up", "cas_mismatch", "not_found", "multi_field", "read_only", "reveal_off",
            # 5c.4, the Access page: a principal without its backend entity (vault_admin add-principal)
            "no_entity")
#: Why a session ended.
END_REASONS = ("signed_out", "replaced", "expired", "binding", "policy", "renew_failed", "stopped")
#: The backend states the dashboard shows.
STATES = ("unsealed", "sealed", "uninitialized", "unreachable")

SESSION_HEADER = "X-OmniLink-Vault-Session"
_CODE = re.compile(r"[0-9]{6,8}")
_VERSION = re.compile(r"[0-9A-Za-z.+-]{1,40}")
_PATH_SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_PRINCIPAL = re.compile(r"[a-z][a-z0-9-]{1,40}")       # vault_admin's principal-<id> entity names
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z?")
MOUNTS = ("secret", "human")             # the project mount and the human-only mount
MAX_PASSWORD = 1024

Audit = Callable[..., Awaitable[None]]


class ManagementError(Exception):
    """A management request that did not succeed; ``outcome`` is one of OUTCOMES."""

    def __init__(self, outcome: str):
        if outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome {outcome!r}")
        super().__init__(outcome)
        self.outcome = outcome


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


@dataclass(eq=False)
class Session:
    """One management session: one dashboard sign-in of one administrator."""
    id: str
    admin_id: str
    binding: tuple[str, str]            # the administrator credential that opened it
    token: str = field(repr=False)      # in memory only; never returned
    signed_in_at: float                 # wall clock, for display
    started: float                      # monotonic
    expires: float                      # monotonic: the token's current expiry
    active: float                       # monotonic: the dashboard's last activity
    renewer: asyncio.Task | None = field(default=None, repr=False)
    ended: bool = False

    def view(self, now: float, manager: "Manager") -> dict:
        return {"signed_in_at": _iso(self.signed_in_at), "age_seconds": int(now - self.started),
                "fresh": now - self.started < manager.step_up,
                "expires_in": max(0, int(self.expires - now)),
                "ends_in": max(0, int(self.started + manager.lifetime_max - now))}


class Manager:
    """The management sessions of one dashboard (one Management API instance)."""

    # The design's limits; instance attributes so tests can shorten them.
    ttl_max = 900                       # 15-minute tokens
    lifetime_max = 3600                 # never beyond 1 hour from the sign-in
    renew_every = 300.0                 # renew every 5 minutes ...
    active_window = 180.0               # ... while the dashboard was active in the last 3
    step_up = 300.0                     # a fresh login, for writes and Reveal (5b.2)
    failures_max = 5                    # failed sign-ins per administrator and in total ...
    failures_window = 900.0             # ... in 15 minutes, then locked until restart
    status_cache = 2.0                  # the backend's health, cached briefly
    reveal_max = 20                     # Reveals per administrator ...
    reveal_window = 3600.0              # ... per hour
    list_max = 200                      # secrets listed per area
    depth_max = 6                       # path segments below an area

    def __init__(self, config: VaultConfig, audit: Audit, *, transport: httpx.AsyncBaseTransport | None = None,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time):
        self.config = config
        self._audit = audit
        self._clock, self._wall = clock, wall
        self._http = httpx.AsyncClient(
            base_url=config.address,
            verify=_context(config.ca_file) if transport is None else True,
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            timeout=httpx.Timeout(config.timeout_seconds),
            headers={"User-Agent": "OmniLink"})
        self._sessions: dict[str, Session] = {}
        self._by_admin: dict[str, str] = {}
        self._failures: dict[str, deque] = {}
        self._failures_all: deque = deque()
        self._locked: set[str] = set()
        self._locked_all = False
        self._sign_in = asyncio.Lock()
        #: 5c.4: one membership write at a time per g-* group, so two syncs (two
        #: principals sharing a group, or two administrators) never overwrite each other.
        self._group_locks: dict[str, asyncio.Lock] = {}
        self._status: tuple[float, dict] | None = None
        self._reveals: dict[str, deque] = {}
        self._closed = False
        self.loop: asyncio.AbstractEventLoop | None = None

    @property
    def available(self) -> bool:
        return self.config.management is not None

    # -- status ---------------------------------------------------------------------------------------------

    async def status(self) -> dict:
        """The backend's state and version, from the unauthenticated health endpoint."""
        now = self._clock()
        if self._status is not None and now - self._status[0] < self.status_cache:
            return dict(self._status[1])
        state, version = "unreachable", None
        try:
            response = await self._call("GET", "/v1/sys/health?standbyok=true&perfstandbyok=true"
                                               "&sealedcode=200&uninitcode=200")
            data = response.json() if response.status_code == 200 else None
        except (ManagementError, ValueError):
            data = None
        cluster_id = cluster_name = None
        if isinstance(data, dict):
            state = ("uninitialized" if data.get("initialized") is False
                     else "sealed" if data.get("sealed") is True else "unsealed")
            raw = data.get("version")
            version = raw if isinstance(raw, str) and _VERSION.fullmatch(raw) else None
            raw = data.get("cluster_id")
            cluster_id = raw if isinstance(raw, str) and re.fullmatch(r"[0-9a-f-]{8,64}", raw) else None
            raw = data.get("cluster_name")
            cluster_name = raw if isinstance(raw, str) and _PATH_SEGMENT.fullmatch(raw) else None
        result = {"state": state, "version": version, "cluster_id": cluster_id, "cluster_name": cluster_name}
        self._status = (now, result)
        return dict(result)

    # -- sign-in -------------------------------------------------------------------------------------------

    async def sign_in(self, admin_id: str, binding: tuple[str, str], password: object, code: object) -> Session:
        """Log in as the dashboard user with TOTP, check the token, and open a session
        bound to this administrator's credential. Raises ManagementError."""
        management = self.config.management
        if management is None:
            raise ManagementError("not_configured")
        if not isinstance(password, str) or not 0 < len(password) <= MAX_PASSWORD or "\0" in password \
                or not isinstance(code, str) or not _CODE.fullmatch(code):
            raise ManagementError("invalid")
        if self._locked_all or admin_id in self._locked:
            await self._audit("vault.sign_in_refused", admin_id=admin_id, vault_reason="rate_limited")
            raise ManagementError("rate_limited")
        async with self._sign_in:
            try:
                token, ttl = await self._login(management.mount, management.user, password, code)
                ttl = await self._check(token)
            except ManagementError as exc:
                if exc.outcome == "denied":
                    self._failed(admin_id)
                await self._audit("vault.sign_in_refused", admin_id=admin_id, vault_reason=exc.outcome)
                raise
            previous = self._by_admin.get(admin_id)
            if previous is not None and previous in self._sessions:
                await self._end(self._sessions[previous], "replaced")
            now = self._clock()
            session = Session(secrets.token_urlsafe(32), admin_id, binding, token, self._wall(), now,
                              now + min(ttl, self.ttl_max), now)
            self._sessions[session.id] = session
            self._by_admin[admin_id] = session.id
            session.renewer = asyncio.ensure_future(self._renewer(session))
            await self._audit("vault.session_started", admin_id=admin_id)
            return session

    def _failed(self, admin_id: str) -> None:
        now = self._clock()
        mine = self._failures.setdefault(admin_id, deque())
        for queue in (mine, self._failures_all):
            queue.append(now)
            while queue and now - queue[0] > self.failures_window:
                queue.popleft()
        if len(mine) >= self.failures_max:
            self._locked.add(admin_id)
        if len(self._failures_all) >= self.failures_max:
            self._locked_all = True
        if admin_id in self._locked or self._locked_all:
            _log.warning("vault sign-in locked after %d failed attempts; restart OmniLink to clear it",
                         self.failures_max)

    async def _login(self, mount: str, user: str, password: str, code: str) -> tuple[str, int]:
        response = await self._call("POST", f"/v1/auth/{mount}/login/{user}", body={"password": password})
        auth = _auth(response)
        requirement = auth.get("mfa_requirement")
        if not isinstance(requirement, dict):
            token = auth.get("client_token")
            if isinstance(token, str) and token:
                await self._revoke(token)       # a login without TOTP is never accepted
            _log.warning("vault sign-in refused: the dashboard mount does not enforce TOTP")
            raise ManagementError("denied")
        method = _totp_method(requirement)
        request_id = requirement.get("mfa_request_id")
        if method is None or not isinstance(request_id, str):
            _log.warning("vault sign-in refused: no TOTP method in the login's MFA requirement")
            raise ManagementError("denied")
        response = await self._call("POST", "/v1/sys/mfa/validate",
                                    body={"mfa_request_id": request_id, "mfa_payload": {method: [code]}})
        auth = _auth(response)
        token, ttl = auth.get("client_token"), auth.get("lease_duration")
        if not isinstance(token, str) or not token or _CONTROL.search(token) \
                or isinstance(ttl, bool) or not isinstance(ttl, int):
            raise ManagementError("unavailable")
        return token, ttl

    async def _check(self, token: str) -> int:
        """The token's effective policies and limits, or the token is revoked and the
        session refused. Returns its remaining TTL."""
        management = self.config.management
        try:
            response = await self._call("GET", "/v1/auth/token/lookup-self", token=token)
        except ManagementError:
            await self._revoke(token)
            raise
        if response.status_code != 200:
            await self._revoke(token)
            raise ManagementError("sealed" if response.status_code == 503 else "denied")
        try:
            data = response.json()["data"]
        except (ValueError, KeyError, TypeError):
            data = None
        policies = data.get("policies") if isinstance(data, dict) else None
        ttl = data.get("ttl") if isinstance(data, dict) else None
        explicit = data.get("explicit_max_ttl") if isinstance(data, dict) else None
        good = (isinstance(policies, list) and sorted(policies) == sorted(["default", management.policy])
                and not data.get("identity_policies")
                and data.get("path") == f"auth/{management.mount}/login/{management.user}"
                and (data.get("meta") or {}).get("username") == management.user
                and data.get("renewable") is True
                and _int(ttl) and 0 < ttl <= self.ttl_max
                and _int(explicit) and 0 < explicit <= self.lifetime_max)
        if not good:
            await self._revoke(token)
            _log.warning("vault sign-in refused: the token is not the management session's "
                         "(its policies, mount or limits differ)")
            raise ManagementError("denied")
        return ttl

    # -- the session ---------------------------------------------------------------------------------------

    async def current(self, session_id: object, admin_id: str, binding: tuple[str, str], *,
                      touch: bool = True) -> Session | None:
        """The live session with this id, if it belongs to this administrator's
        credential. A session presented with another credential is ended (``ended``)."""
        if not isinstance(session_id, str) or not session_id:
            return None
        session = self._sessions.get(session_id)
        if session is None or session.ended:
            return None
        if session.admin_id != admin_id or session.binding != binding:
            await self._end(session, "binding")
            raise ManagementError("ended")
        now = self._clock()
        if now >= session.expires or now >= session.started + self.lifetime_max:
            await self._end(session, "expired")
            return None
        if touch:
            session.active = now
        return session

    async def sign_out(self, session_id: object, admin_id: str, binding: tuple[str, str]) -> bool:
        session = await self.current(session_id, admin_id, binding, touch=False)
        if session is None:
            return False
        await self._end(session, "signed_out")
        return True

    def view(self, session: Session) -> dict:
        return session.view(self._clock(), self)

    async def _renewer(self, session: Session) -> None:
        """Renew while the dashboard is active; end the session at its expiry."""
        try:
            last_renewal = self._clock()
            while not session.ended:
                now = self._clock()
                end = min(session.expires, session.started + self.lifetime_max)
                await asyncio.sleep(max(0.05, min(self.renew_every - (now - last_renewal), end - now)))
                if session.ended:
                    return
                now = self._clock()
                if now >= min(session.expires, session.started + self.lifetime_max):
                    await self._end(session, "expired")
                    return
                if now - last_renewal < self.renew_every:
                    continue
                last_renewal = now
                if now - session.active > self.active_window:
                    continue                    # the dashboard is not active: let the token run out
                reason = await self._renew(session)
                if reason is not None:
                    await self._end(session, reason)
                    return
        except asyncio.CancelledError:
            pass
        except Exception as exc:                # never a credential in the log
            _log.error("vault management session renewal failed (%s)", type(exc).__name__)
            await self._end(session, "renew_failed")

    async def _renew(self, session: Session) -> str | None:
        """Renew once and check the policies again; the end reason if that fails."""
        try:
            response = await self._call("POST", "/v1/auth/token/renew-self", token=session.token,
                                        body={"increment": f"{self.ttl_max}s"})
        except ManagementError:
            return "renew_failed"
        auth = response.json().get("auth") if response.status_code == 200 else None
        ttl = auth.get("lease_duration") if isinstance(auth, dict) else None
        if not _int(ttl) or ttl <= 0:
            return "renew_failed"
        try:
            await self._check(session.token)    # a policy added to the user's entity or group ends it
        except ManagementError as exc:
            return "policy" if exc.outcome == "denied" else "renew_failed"
        now = self._clock()
        session.expires = min(now + min(ttl, self.ttl_max), session.started + self.lifetime_max)
        return None

    async def _end(self, session: Session, reason: str) -> None:
        if session.ended:
            return
        session.ended = True
        self._sessions.pop(session.id, None)
        if self._by_admin.get(session.admin_id) == session.id:
            del self._by_admin[session.admin_id]
        task = session.renewer
        if task is not None and task is not asyncio.current_task():
            task.cancel()
        token, session.token = session.token, ""
        await self._revoke(token)
        await self._audit("vault.session_ended", admin_id=session.admin_id, vault_reason=reason)

    async def _revoke(self, token: str) -> None:
        if not token:
            return
        try:
            await self._call("POST", "/v1/auth/token/revoke-self", token=token, body={})
        except ManagementError:
            pass                                # the token expires on its own

    # -- secrets (5b.2) --------------------------------------------------------------------------------------

    def location(self, mount: object, project: object, path: object, *, listing: bool = False) -> tuple[str, str]:
        """``(mount, path within the mount)``, confined to the configured projects (or
        the human-only mount) and the path grammar. Refused (``invalid``) before any
        backend call: OmniLink never proxies an arbitrary path."""
        management = self.config.management
        if management is None:
            raise ManagementError("not_configured")
        if mount == "secret":
            if not isinstance(project, str) or project not in management.projects:
                raise ManagementError("invalid")
            prefix = project
        elif mount == "human":
            if project not in (None, ""):
                raise ManagementError("invalid")
            prefix = ""
        else:
            raise ManagementError("invalid")
        if path in (None, "") and listing:
            return mount, prefix
        if not isinstance(path, str) or len(path) > 512:
            raise ManagementError("invalid")
        segments = path.split("/")
        if len(segments) > self.depth_max or not all(
                _PATH_SEGMENT.fullmatch(x) and x not in (".", "..") for x in segments):
            raise ManagementError("invalid")
        return mount, f"{prefix}/{path}" if prefix else path

    def _fresh(self, session: Session) -> None:
        if self._clock() - session.started >= self.step_up:
            raise ManagementError("step_up")

    async def list_secrets(self, session: Session, mount: str, project: object) -> list[dict]:
        """Names, versions and times under one area: metadata only, never a value."""
        mount, root = self.location(mount, project, None, listing=True)
        leaves: list[str] = []
        folders = [root]
        while folders and len(leaves) < self.list_max:
            folder = folders.pop(0)
            response = await self._call("LIST", f"/v1/{mount}/metadata/{folder}/".replace("//", "/"),
                                        token=session.token)
            if response.status_code == 404:
                continue
            self._raise_for(response)
            keys = (response.json().get("data") or {}).get("keys") or []
            for key in keys:
                if not isinstance(key, str):
                    continue
                name = key.rstrip("/")
                if not _PATH_SEGMENT.fullmatch(name) or name in (".", ".."):
                    continue                    # never relayed: not a name this page can address
                full = f"{folder}/{name}" if folder else name
                if key.endswith("/"):
                    if full.count("/") - (root.count("/") + (1 if root else 0)) < self.depth_max:
                        folders.append(full)
                elif len(leaves) < self.list_max:
                    leaves.append(full)
        limit = asyncio.Semaphore(4)

        async def describe(full: str) -> dict | None:
            async with limit:
                response = await self._call("GET", f"/v1/{mount}/metadata/{full}", token=session.token)
            if response.status_code == 404:
                return None
            self._raise_for(response)
            data = response.json().get("data") or {}
            current = data.get("current_version")
            version = (data.get("versions") or {}).get(str(current)) or {}
            return {"path": full[len(root) + 1:] if root else full,
                    "version": current if _int(current) else None,
                    "created": _time(data.get("created_time")), "updated": _time(data.get("updated_time")),
                    "deleted": bool(version.get("deletion_time")) or bool(version.get("destroyed"))}
        found = await asyncio.gather(*(describe(f) for f in sorted(leaves)))
        return [f for f in found if f is not None]

    async def _fields(self, session: Session, mount: str, rel: str) -> tuple[list[str], int | None, dict]:
        """The current version's field names (values read here and discarded, except
        for Reveal, which asks for them)."""
        response = await self._call("GET", f"/v1/{mount}/data/{rel}", token=session.token)
        if response.status_code == 404:
            raise ManagementError("not_found")
        self._raise_for(response)
        body = response.json().get("data") or {}
        data = body.get("data")
        version = (body.get("metadata") or {}).get("version")
        if not isinstance(data, dict):
            raise ManagementError("not_found")      # the current version is deleted
        return list(data), version if _int(version) else None, data

    async def write_secret(self, session: Session, mount: object, project: object, path: object,
                           value: object, cas: object, field: object = None) -> dict:
        """A new version, check-and-set, single field. ``cas`` is the version the
        administrator saw (0: a new secret)."""
        self._fresh(session)
        mount, rel = self.location(mount, project, path)
        if not isinstance(value, str) or not value.strip() or len(value) > MAX_VALUE or _CONTROL.search(value) \
                or not _int(cas) or cas < 0 or (field is not None and (
                    not isinstance(field, str) or not _PATH_SEGMENT.fullmatch(field))):
            raise ManagementError("invalid")
        if cas > 0:
            # A KV v2 write replaces the whole secret: a secret with more than one field
            # (written on the CLI) is never written here, so no field it holds is lost.
            names, _version, _data = await self._fields(session, mount, rel)
            del _data
            if len(names) != 1:
                raise ManagementError("multi_field")
            if field is not None and field != names[0]:
                raise ManagementError("invalid")
            field = names[0]
        response = await self._call("POST", f"/v1/{mount}/data/{rel}", token=session.token,
                                    body={"options": {"cas": cas}, "data": {field or "token": value}})
        if response.status_code == 400 and "check-and-set" in response.text:
            raise ManagementError("cas_mismatch")
        self._raise_for(response)
        version = (response.json().get("data") or {}).get("version")
        return {"version": version if _int(version) else None, "field": field or "token", "mount": mount,
                "full_path": rel}

    async def delete_secret(self, session: Session, mount: object, project: object, path: object) -> dict:
        """Soft delete of the current version (undeleted or rolled back on the CLI)."""
        self._fresh(session)
        mount, rel = self.location(mount, project, path)
        response = await self._call("GET", f"/v1/{mount}/metadata/{rel}", token=session.token)
        if response.status_code == 404:
            raise ManagementError("not_found")
        self._raise_for(response)
        current = (response.json().get("data") or {}).get("current_version")
        response = await self._call("DELETE", f"/v1/{mount}/data/{rel}", token=session.token)
        self._raise_for(response)
        return {"version": current if _int(current) else None, "mount": mount, "full_path": rel}

    async def reveal_secret(self, session: Session, admin_id: str, mount: object, project: object,
                            path: object) -> dict:
        """One value, for a fresh login, at most ``reveal_max`` an hour."""
        if self.config.management is None or not self.config.management.reveal:
            raise ManagementError("reveal_off")
        self._fresh(session)
        mount, rel = self.location(mount, project, path)
        now = self._clock()
        mine = self._reveals.setdefault(admin_id, deque())
        while mine and now - mine[0] > self.reveal_window:
            mine.popleft()
        if len(mine) >= self.reveal_max:
            raise ManagementError("rate_limited")
        names, version, data = await self._fields(session, mount, rel)
        if len(names) != 1:
            raise ManagementError("multi_field")
        value = data[names[0]]
        if not isinstance(value, str):
            raise ManagementError("invalid")
        mine.append(now)
        return {"value": value, "field": names[0], "version": version, "mount": mount, "full_path": rel}

    # -- group membership (5c.4) ------------------------------------------------------------------------

    async def _group(self, session: Session, name: str) -> dict | None:
        response = await self._call("GET", f"/v1/identity/group/name/{name}", token=session.token)
        if response.status_code == 404:
            return None
        self._raise_for(response)
        data = response.json().get("data") or {}
        members = data.get("member_entity_ids") or []
        index = data.get("modify_index")
        return {"id": data.get("id"), "members": [m for m in members if isinstance(m, str)],
                # Both backends count every write to the group, one per write (5c.4 review).
                "index": index if isinstance(index, int) and not isinstance(index, bool) else None}

    async def _entity(self, session: Session, backend_name: str) -> dict:
        """The principal's backend entity, ``principal-<name>`` (vault_admin add-principal)."""
        if not isinstance(backend_name, str) or not _PRINCIPAL.fullmatch(backend_name):
            raise ManagementError("no_entity")
        response = await self._call("GET", f"/v1/identity/entity/name/principal-{backend_name}",
                                    token=session.token)
        if response.status_code == 404:
            raise ManagementError("no_entity")
        self._raise_for(response)
        data = response.json().get("data") or {}
        if not isinstance(data.get("id"), str):
            raise ManagementError("no_entity")
        groups = data.get("direct_group_ids") or data.get("group_ids") or []
        return {"id": data["id"], "groups": [g for g in groups if isinstance(g, str)]}

    async def memberships(self, session: Session, principal: str, backend_name: str, projects: list[str],
                          needed: dict[str, str]) -> dict:
        """The principal's g-* memberships in ``projects`` against the levels its grants
        need, and the drift. Groups outside ``projects`` are counted, never named (the
        management policy cannot read them by id)."""
        entity = await self._entity(session, backend_name)
        out, known = {}, set()
        for project in sorted(set(projects) | set(needed)):
            if not PROJECT.fullmatch(project):
                continue
            levels, missing = [], []
            for level in ("ro", "rw", "rwd"):
                group = await self._group(session, f"g-{project}-{level}")
                if group is None:
                    missing.append(level)
                    continue
                known.add(group["id"])
                if entity["id"] in group["members"]:
                    levels.append(level)
            want = needed.get(project)
            out[project] = {"needed": want, "member_of": levels, "no_group": missing,
                            "drift": levels != ([want] if want else [])}
        unknown = len([g for g in entity["groups"] if g not in known])
        return {"principal": principal, "projects": out, "other_groups": unknown,
                "drift": unknown > 0 or any(p["drift"] for p in out.values())}

    async def sync_memberships(self, session: Session, principal: str, backend_name: str, projects: list[str],
                               needed: dict[str, str]) -> dict:
        """Set the principal's memberships to what its grants need: in g-<p>-<level> for
        each needed project, out of that project's other levels and of every g-* group of
        ``projects`` it no longer needs. Writes only member_entity_ids; never creates a
        group (a missing one is reported).

        The backend replaces a group's whole member list and offers no compare-and-set
        or single-member change (OpenBao 2.7 and Vault 2.2 both ignore a ``cas`` field).
        So OmniLink writes each group under its own lock (its syncs never overwrite one
        another), reads the group just before writing, changes only this principal, and
        reads it back afterwards. The group's ``modify_index`` counts every write, one
        each: unless the read-back shows exactly one write since the read (ours) and
        exactly the list written, another writer touched the group in that window (its
        change may have been overwritten, or may have replaced ours). That group is
        reported in ``conflict``, never passed over, for the owner to check; so is one
        whose writes cannot be counted (docs/openbao-phase-5c-plan.md, "Membership sync")."""
        entity = await self._entity(session, backend_name)
        changed, missing, conflict = [], [], []
        for project in sorted(set(projects) | set(needed)):
            if not PROJECT.fullmatch(project):
                continue
            for level in ("ro", "rw", "rwd"):
                name = f"g-{project}-{level}"
                wanted = needed.get(project) == level
                async with self._group_locks.setdefault(name, asyncio.Lock()):
                    group = await self._group(session, name)
                    if group is None:
                        if wanted:
                            missing.append(name)
                        continue
                    members = group["members"]
                    if wanted and entity["id"] not in members:
                        members = members + [entity["id"]]
                    elif not wanted and entity["id"] in members:
                        members = [m for m in members if m != entity["id"]]
                    else:
                        continue
                    response = await self._call("POST", f"/v1/identity/group/name/{name}", token=session.token,
                                                body={"member_entity_ids": members})
                    self._raise_for(response)
                    changed.append(name)
                    after = await self._group(session, name)
                    if after is None or sorted(after["members"]) != sorted(members) \
                            or group["index"] is None or after["index"] != group["index"] + 1:
                        conflict.append(name)
        return {"principal": principal, "changed": changed, "no_group": missing, "conflict": conflict}

    def _raise_for(self, response: httpx.Response) -> None:
        status = response.status_code
        if status in (200, 204):
            return
        raise ManagementError({403: "denied", 404: "not_found", 503: "sealed", 400: "invalid"}.get(status, "unavailable"))

    async def aclose(self) -> None:
        """End every session (each token revoked) and close the connections."""
        if self._closed:
            return
        self._closed = True
        for session in list(self._sessions.values()):
            await self._end(session, "stopped")
        await self._http.aclose()

    # -- the backend ---------------------------------------------------------------------------------------

    async def _call(self, method: str, path: str, *, token: str | None = None,
                    body: dict | None = None) -> httpx.Response:
        headers = {"X-Vault-Token": token} if token is not None else {}
        try:
            return await self._http.request(method, path, json=body, headers=headers,
                                            extensions={"sni_hostname": self.config.server_name})
        except httpx.HTTPError:
            raise ManagementError("unavailable") from None


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _time(value: Any) -> str | None:
    return value[:40] if isinstance(value, str) and _TIME.fullmatch(value[:40]) else None


def _auth(response: httpx.Response) -> dict:
    """The ``auth`` block of a login answer, or the fixed outcome for a refusal."""
    status = response.status_code
    if status == 503:
        raise ManagementError("sealed")
    if status in (400, 401, 403):
        raise ManagementError("denied")         # a wrong password or code, or a locked user
    if status != 200:
        raise ManagementError("unavailable")
    try:
        auth = response.json()["auth"]
    except (ValueError, KeyError, TypeError):
        raise ManagementError("unavailable") from None
    if not isinstance(auth, dict):
        raise ManagementError("unavailable")
    return auth


def _totp_method(requirement: dict) -> str | None:
    """The TOTP method the login's MFA requirement names (both backends answer with
    ``mfa_constraints: {<enforcement>: {any: [{type, id, uses_passcode}]}}``)."""
    constraints = requirement.get("mfa_constraints")
    if not isinstance(constraints, dict):
        return None
    for constraint in constraints.values():
        for method in (constraint.get("any") if isinstance(constraint, dict) else None) or ():
            if isinstance(method, dict) and method.get("type") == "totp" and isinstance(method.get("id"), str) \
                    and re.fullmatch(r"[0-9a-f-]{1,64}", method["id"]):
                return method["id"]
    return None


# -- Health and Backend (5b.3) --------------------------------------------------------------------------------

MAX_HEALTH_FILE = 64 << 10
_VOLUME = re.compile(r"/[A-Za-z0-9_./-]{1,200}")


def _text(value: Any) -> str | None:
    """A monitor line, as plain text: control characters removed, bounded."""
    if not isinstance(value, str):
        return None
    return _CONTROL.sub(" ", value)[:300]


def read_health(path: str | None, *, now: float | None = None) -> dict:
    """The local monitor's last result (monitor.py, MONITOR_STATUS_FILE), validated
    field by field: anything unexpected is dropped, never shown as it came."""
    if path is None:
        return {"configured": False}
    import json
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_HEALTH_FILE + 1)
        if len(raw) > MAX_HEALTH_FILE:
            raise ValueError("too large")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except (OSError, ValueError):
        return {"configured": True, "readable": False}
    now = time.time() if now is None else now
    checked = data.get("checked_at")
    checked = checked if _int(checked) and 0 < checked <= now + 300 else None
    mode = data.get("mode") if data.get("mode") in ("quick", "full") else None
    checks = data.get("checks") if isinstance(data.get("checks"), dict) else {}
    volumes = checks.get("volumes") if isinstance(checks.get("volumes"), dict) else {}
    snapshot = checks.get("snapshot_age_hours")
    result = {
        "configured": True, "readable": True,
        "checked_at": _iso(checked) if checked else None,
        "age_seconds": int(now - checked) if checked else None,
        # The quick check runs every minute: a result older than 10 minutes means the monitor stopped.
        "stale": checked is None or now - checked > 600,
        "mode": mode, "ok": data.get("ok") is True,
        "problems": [t for t in map(_text, (data.get("problems") or [])[:20]) if t],
        "notes": [t for t in map(_text, (data.get("notes") or [])[:20]) if t],
        "volumes": {k: v for k, v in list(volumes.items())[:10]
                    if isinstance(k, str) and _VOLUME.fullmatch(k) and _int(v) and 0 <= v <= 100},
        "audit_writable": checks.get("audit_writable") if isinstance(checks.get("audit_writable"), bool) else None,
        "certificate_ok_30_days": checks.get("certificate_ok_30_days")
        if isinstance(checks.get("certificate_ok_30_days"), bool) else None,
        "snapshot_age_hours": snapshot if isinstance(snapshot, (int, float)) and not isinstance(snapshot, bool)
        and 0 <= snapshot < 1e6 else None,
    }
    return result


def ca_fingerprints(ca_file: str) -> list[str]:
    """SHA-256 of each certificate in the pinned CA file (DER), as hex."""
    import hashlib
    import ssl
    try:
        text = open(ca_file).read(1 << 20)
    except (OSError, UnicodeDecodeError):
        return []
    found = []
    for block in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.S)[:10]:
        try:
            found.append(hashlib.sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest())
        except ValueError:
            continue
    return found


# -- the dashboards' managers ----------------------------------------------------------------------------------

_live: list[Manager] = []


def register(manager: Manager) -> Manager:
    """Track a manager so that shutdown (``vault.aclose``) ends its sessions."""
    manager.loop = asyncio.get_running_loop()
    _live.append(manager)
    return manager


async def aclose() -> None:
    """End the sessions of every manager on the running loop (at shutdown)."""
    loop = asyncio.get_running_loop()
    mine = [m for m in _live if m.loop is loop]
    for manager in mine:
        _live.remove(manager)
        await manager.aclose()
