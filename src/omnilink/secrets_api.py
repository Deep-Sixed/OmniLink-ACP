"""OmniLink Vault, phase 5c.1: the secrets API for principals.

Agents, scripts, services and CLI users read and write the secrets they are granted
through OmniLink, never the backend directly:

- **Its own listener.** The API is served only on ``--secrets-port`` (loopback, or an
  explicit private address such as a Tailscale IP), never on the data plane's listener,
  so it is never on the public route. It takes principals' static OmniLink tokens only.
- **Granted twice.** OmniLink checks the caller's grant (path prefix and operation,
  default deny) before any backend call. Then it calls the backend as **that
  principal's own backend identity** (an AppRole on ``approle-agents/`` or
  ``approle-services/``, whose login files only OmniLink holds), so the backend's
  project policies bound it again.
- **Names.** A name is a full path (``secret/<project>/<path>#<field>``) or a flat
  ``jarvis-secret``-style name resolved through the owner's name map. An unmapped or
  ungranted name is refused the same way.
- **Limits.** Per-principal hourly limits (defaults 120 reads, 30 writes), counting each
  name of a batch. A per-principal suspension and a global kill switch.
- **Audit.** Every operation, per name: principal, path, version, outcome. Never a
  value; values appear only in the body of a successful ``get``.
- Grants that require approval hold the operation for the owner (5c.4,
  ``vault_approvals``); once approved, the same operation is released once.
"""
from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import json
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, NamedTuple

from . import vault
from .vault import _CONTROL, MAX_VALUE, PROJECT, VaultError

OPERATIONS = ("list", "read", "write", "delete")
INTERFACES = ("api", "cli", "jarvis-secret")
INTERFACE_HEADER = "X-OmniLink-Interface"
_INTERFACE: contextvars.ContextVar[str] = contextvars.ContextVar("vault_interface", default="api")
#: 5c.3: the route a request came by. "public": an OAuth caller (the cloud agents'
#: route), for which only grants the owner enabled for the public route count.
_ROUTE: contextvars.ContextVar[str] = contextvars.ContextVar("vault_route", default="private")
MOUNTS = ("approle-agents", "approle-services")
DEFAULT_READS, DEFAULT_WRITES = 120, 30
MAX_NAMES = 100
_SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_FLAT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_FIELD = re.compile(r"[A-Za-z0-9_.-]{1,128}")

#: Per-name outcomes, besides a value or metadata.
OUTCOMES = ("ok", "missing", "not_allowed", "not_mapped", "invalid", "rate_limited", "suspended", "not_read",
            "approval_required", "cas_mismatch", "sealed", "unavailable")


class SecretsError(Exception):
    """A request-level refusal (the whole request): ``outcome`` is one of OUTCOMES."""

    def __init__(self, outcome: str):
        super().__init__(outcome)
        self.outcome = outcome


@dataclass(frozen=True)
class Location:
    project: str
    path: str                       # below the project
    field: str

    @property
    def full(self) -> str:
        return f"secret/{self.project}/{self.path}"

    @property
    def text(self) -> str:
        return f"{self.full}#{self.field}"


class Prepared(NamedTuple):
    """One name of a request after the grant and approval checks."""
    name: str
    location: Location | None       # None: the name is not mapped, or not a name
    refused: str | None = None      # the outcome that refuses it, or None
    approval: str | None = None     # the approved entry it needs, not yet released

    @property
    def audited(self) -> str | None:
        """What a refusal's audit record names: the secret's checked path. Never the
        name as sent when it is not one, which could be anything, a value included."""
        return self.location.text if self.location is not None else None


def parse_path(value: object, *, field_required: bool = True) -> Location:
    """``secret/<project>/<path>[#<field>]``, checked: the project grammar, segments of
    letters, digits, ``_ . -``, no ``.`` or ``..``, at most 6 below the project."""
    if not isinstance(value, str) or len(value) > 600:
        raise SecretsError("invalid")
    location, _, field = value.partition("#")
    if not field:
        if field_required:
            raise SecretsError("invalid")
        field = "token"
    parts = location.split("/")
    if len(parts) < 3 or parts[0] != "secret" or not PROJECT.fullmatch(parts[1]) or len(parts) > 8 \
            or not all(_SEGMENT.fullmatch(x) and x not in (".", "..") for x in parts[2:]) \
            or not _FIELD.fullmatch(field):
        raise SecretsError("invalid")
    return Location(parts[1], "/".join(parts[2:]), field)


def parse_prefix(value: object) -> str:
    """A grant prefix: ``secret/<project>/`` or deeper, always ending with ``/``."""
    if not isinstance(value, str):
        raise SecretsError("invalid")
    parts = value.rstrip("/").split("/")
    if len(parts) < 2 or parts[0] != "secret" or not PROJECT.fullmatch(parts[1]) or len(parts) > 8 \
            or not all(_SEGMENT.fullmatch(x) and x not in (".", "..") for x in parts[2:]):
        raise SecretsError("invalid")
    return "/".join(parts) + "/"


class Secrets:
    """The secrets API's logic, for one runtime (its store and audit)."""

    def __init__(self, runtime: Any, *, clock=time.monotonic, wall=time.time):
        from .vault_approvals import Approvals
        self.runtime = runtime
        self._clock = clock
        self._wall = wall
        #: 5c.4: operations held for the owner, in the database (they survive a restart).
        self.approvals = Approvals(runtime.store, runtime.registry.audit, wall=wall)
        self._clients: dict[tuple, vault.VaultClient] = {}
        self._reads: dict[str, deque] = {}
        self._writes: dict[str, deque] = {}
        self._limit_lock = threading.Lock()

    # -- the registry ------------------------------------------------------------------------------------------

    def _q1(self, sql: str, params: tuple = ()):
        return self.runtime.store.query_one(sql, params)

    def resolve(self, name: object) -> Location:
        """A full path, or a flat name through the name map (``not_mapped``)."""
        if isinstance(name, str) and name.startswith("secret/"):
            return parse_path(name, field_required=False)
        if not isinstance(name, str) or not _FLAT.fullmatch(name):
            raise SecretsError("invalid")
        row = self._q1("SELECT path, field FROM vault_names WHERE name = ?", (name,))
        if row is None:
            raise SecretsError("not_mapped")
        return parse_path(f"{row['path']}#{row['field']}")

    def grant(self, principal: str, operation: str, location_or_prefix: str):
        """The principal's grant for this path, if it allows this operation, or None. The
        most specific prefix decides alone, so a narrower grant can restrict a broader one.
        On the public route (5c.3) that grant must also be enabled for it."""
        target = location_or_prefix if location_or_prefix.endswith("/") else location_or_prefix + "/"
        best = None
        for row in self.runtime.store.query("SELECT * FROM vault_grants WHERE principal_id = ?", (principal,)):
            if target.startswith(row["prefix"]) and (best is None or len(row["prefix"]) > len(best["prefix"])):
                best = row
        if best is None or operation not in json.loads(best["operations"]):
            return None
        if _ROUTE.get() == "public" and not best["public_route"]:
            return None
        return best

    def offered(self, principal: str) -> bool:
        """Whether the vault tools are listed to this caller (5c.3): it has a backend
        identity, is not suspended, and has a grant usable on its route."""
        try:
            self._admitted(principal)
        except SecretsError:
            return False
        public = " AND public_route = 1" if _ROUTE.get() == "public" else ""
        return self._q1(f"SELECT 1 FROM vault_grants WHERE principal_id = ?{public} AND approval != 'reads'",
                        (principal,)) is not None

    def _admitted(self, principal: str):
        """The principal's backend identity, if it may use the vault at all now."""
        switch = self._q1("SELECT suspended FROM vault_switch WHERE id = 1")
        identity = self._q1("SELECT * FROM vault_identities WHERE principal_id = ?", (principal,))
        if switch is None or switch["suspended"] or identity is None or identity["suspended"]:
            raise SecretsError("suspended")
        return identity

    def _limit(self, principal: str, kind: str, count: int) -> None:
        """Enforce hourly read/write limits atomically across concurrent worker threads in this process."""
        row = self._q1("SELECT reads_per_hour, writes_per_hour FROM vault_limits WHERE principal_id = ?",
                       (principal,))
        maximum = (row["reads_per_hour"] if row else DEFAULT_READS) if kind == "read" else \
            (row["writes_per_hour"] if row else DEFAULT_WRITES)
        with self._limit_lock:
            window = (self._reads if kind == "read" else self._writes).setdefault(principal, deque())
            now = self._clock()
            while window and now - window[0] > 3600:
                window.popleft()
            if len(window) + count > maximum:
                raise SecretsError("rate_limited")
            window.extend([now] * count)

    def usage_counts(self) -> dict[str, dict[str, int]]:
        """Snapshot of each principal's current hourly read/write usage (5c.4 dashboard)."""
        with self._limit_lock:
            now = self._clock()
            principals = set(self._reads) | set(self._writes)
            out: dict[str, dict[str, int]] = {}
            for p in principals:
                r = self._reads.get(p)
                w = self._writes.get(p)
                if r is not None:
                    while r and now - r[0] > 3600:
                        r.popleft()
                if w is not None:
                    while w and now - w[0] > 3600:
                        w.popleft()
                out[p] = {"reads_used": len(r) if r else 0, "writes_used": len(w) if w else 0}
            return out

    def _client(self, identity) -> vault.VaultClient:
        """The principal's own backend client (its AppRole), one per event loop."""
        config = vault.current()
        if config is None:
            raise SecretsError("unavailable")
        key = (identity["principal_id"], identity["mount"], identity["role_id_file"], identity["secret_id_file"],
               id(asyncio.get_running_loop()), id(config))
        client = self._clients.get(key)
        if client is None:
            client = self._clients[key] = vault.VaultClient(dataclasses.replace(
                config, approle_mount=identity["mount"], role_id_file=identity["role_id_file"],
                secret_id_file=identity["secret_id_file"], management=None))
        return client

    async def aclose(self) -> None:
        clients, self._clients = list(self._clients.values()), {}
        for client in clients:
            await client.aclose()

    async def _audit(self, kind: str, principal: str, path: str | None, outcome: str, version=None,
                     approval: str | None = None) -> None:
        detail = {"vault_path": path, "vault_reason": outcome, "vault_version": version,
                  "vault_interface": _INTERFACE.get(), "vault_approval": approval}
        await asyncio.to_thread(self.runtime.registry.audit.record, kind, principal_id=principal,
                                **{k: v for k, v in detail.items() if v is not None})

    # -- approvals (5c.4) --------------------------------------------------------------------------------------

    @staticmethod
    def _needs_approval(grant, operation: str) -> bool:
        """``writes`` holds writes and deletes; ``reads`` holds those and reads, lists, meta."""
        return (grant["approval"] == "reads" and operation in ("read", "list")) or (
            grant["approval"] in ("reads", "writes") and operation in ("write", "delete"))

    def _approval(self, principal: str, operation: str, target: str, *, cas: int | None = None,
                  mac: str | None = None) -> str:
        """The approved entry for exactly this operation, not yet released; or the
        operation is held (once) and refused."""
        found = self.approvals.approved(principal, operation, target, route=_ROUTE.get(), cas=cas, mac=mac)
        if found is not None:
            return found
        self.approvals.hold(principal, operation, target, cas=cas, mac=mac, interface=_INTERFACE.get(),
                            route=_ROUTE.get())
        raise SecretsError("approval_required")

    def _release(self, entries: list[str]) -> None:
        """Release approved entries once, all or none (after every other check passed)."""
        if entries and not self.approvals.release(entries):
            raise SecretsError("approval_required")

    async def _reachable(self, identity) -> None:
        """The backend answers this principal now (it can sign in, and the backend is not
        sealed). Asked just before an approval is released: a release is final, so an
        outage must be found before it, not by the operation after it. Changes nothing."""
        try:
            response = await self._client(identity).call("GET", "/v1/auth/token/lookup-self")
        except VaultError as exc:
            raise SecretsError("sealed" if exc.reason == "sealed" else "unavailable") from None
        if response.status_code != 200:
            raise SecretsError("unavailable")

    async def _spend(self, identity, approval: str | None) -> None:
        """Release the approval this operation needs, if any: the last step before it."""
        if approval is not None:
            await self._reachable(identity)
            await asyncio.to_thread(self._release, [approval])

    # -- the operations ----------------------------------------------------------------------------------------

    async def _prepare(self, principal: str, names: object, operation: str, *, cas: int | None = None,
                       mac: str | None = None) -> list[Prepared]:
        if not isinstance(names, list) or not 0 < len(names) <= MAX_NAMES or len(set(map(str, names))) != len(names):
            raise SecretsError("invalid")
        await asyncio.to_thread(self._admitted, principal)
        prepared: list[Prepared] = []
        for name in names:
            location = None
            try:
                location = await asyncio.to_thread(self.resolve, name)
                grant = await asyncio.to_thread(self.grant, principal, operation, location.full)
                if grant is None:
                    raise SecretsError("not_allowed")
                entry = None
                if self._needs_approval(grant, operation):
                    entry = await asyncio.to_thread(self._approval, principal, operation, location.text,
                                                    cas=cas, mac=mac)
                prepared.append(Prepared(name, location, approval=entry))
            except SecretsError as exc:
                prepared.append(Prepared(name, location, exc.outcome))
        return prepared

    def _filter_list_entries(self, principal: str, prefix: str, keys: list[Any]) -> list[str]:
        """Keep only syntactically valid child entries permitted by the principal's most-specific grant."""
        allowed: list[str] = []
        for k in keys:
            if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}/?", k):
                continue
            if k.rstrip("/") in (".", ".."):
                continue
            child = f"{prefix}{k}"
            grant = self.grant(principal, "list", child)
            if grant is None or grant["approval"] == "reads":
                continue
            allowed.append(child)
        return allowed

    async def whoami(self, principal: str) -> dict:
        """Who the token is, and whether it may use the vault now (``omnilink vault
        login`` checks a token with it). Reads nothing from the backend."""
        try:
            await asyncio.to_thread(self._admitted, principal)
            usable = True
        except SecretsError:
            usable = False
        return {"principal": principal, "usable": usable}

    async def read(self, principal: str, names: object, *, values: bool, strict: bool = False) -> dict:
        """``status`` (values False) or ``get`` (values True), one call for many names.
        Each name counts against the read limit. ``strict`` (all or nothing, as the CLI
        asks): if any name is refused, nothing is read from the backend. For ``status``,
        KV v2 requires reading the secret's data endpoint inside OmniLink to verify
        per-field presence; the value is discarded immediately and never returned,
        logged, or audited. Under a grant that needs approval for reads, ``status`` needs
        a current approval but does not use it up: that is left for the ``get``."""
        prepared = await self._prepare(principal, names, "read")
        if strict and any(p.refused for p in prepared):
            prepared = [p if p.refused else Prepared(p.name, p.location, "not_read") for p in prepared]
        identity = await asyncio.to_thread(self._admitted, principal)
        allowed = [p for p in prepared if not p.refused]
        await asyncio.to_thread(self._limit, principal, "read", len(allowed)) if allowed else None
        entries = [p.approval for p in allowed if p.approval is not None]
        if values and entries:                                         # a presence check releases nothing
            await self._reachable(identity)
            if strict:
                try:
                    await asyncio.to_thread(self._release, entries)    # all the batch's approvals, or none
                except SecretsError:
                    prepared = [Prepared(p.name, p.location, "approval_required" if p.approval else "not_read")
                                for p in prepared]
            else:
                released = []
                for p in prepared:
                    if p.approval is not None and not await asyncio.to_thread(self.approvals.release, [p.approval]):
                        p = Prepared(p.name, p.location, "approval_required")
                    released.append(p)
                prepared = released
        client = self._client(identity)
        result: dict[str, dict] = {}
        for p in prepared:
            name, loc, approval = p.name, p.location, p.approval
            if p.refused:
                result[name] = {"outcome": p.refused}
                await self._audit("vault.secret_read", principal, p.audited, p.refused)
                continue
            try:
                response = await client.call("GET", f"/v1/secret/data/{loc.project}/{loc.path}")
            except VaultError as exc:
                raise SecretsError("sealed" if exc.reason == "sealed" else "unavailable") from None
            outcome, value, version = _value(response, loc.field)
            entry: dict[str, Any] = {"outcome": outcome}
            if outcome == "ok" and values:
                entry["value"] = value
            else:
                value = None
            result[name] = entry
            await self._audit("vault.secret_read" if values else "vault.secret_status", principal, loc.text,
                              outcome, version, approval)
        return result

    async def list(self, principal: str, prefix: object) -> list[str]:
        """Names (paths below ``prefix``) the principal may list."""
        prefix = parse_prefix(prefix)
        identity = await asyncio.to_thread(self._admitted, principal)
        grant = await asyncio.to_thread(self.grant, principal, "list", prefix)
        if grant is None:
            await self._audit("vault.secret_listed", principal, prefix.rstrip("/"), "not_allowed")
            raise SecretsError("not_allowed")
        approval = None
        if self._needs_approval(grant, "list"):
            try:
                approval = await asyncio.to_thread(self._approval, principal, "list", prefix)
            except SecretsError:
                await self._audit("vault.secret_listed", principal, prefix.rstrip("/"), "approval_required")
                raise
        await asyncio.to_thread(self._limit, principal, "read", 1)
        await self._spend(identity, approval)
        project, below = prefix.split("/", 2)[1], prefix.split("/", 2)[2]
        try:
            response = await self._client(identity).call("LIST", f"/v1/secret/metadata/{project}/{below}")
        except VaultError as exc:
            raise SecretsError("sealed" if exc.reason == "sealed" else "unavailable") from None
        if response.status_code == 404:
            keys = []
        elif response.status_code == 200:
            keys = (response.json().get("data") or {}).get("keys") or []
        else:
            raise SecretsError("not_allowed" if response.status_code == 403 else "unavailable")
        allowed = await asyncio.to_thread(self._filter_list_entries, principal, prefix, keys)
        await self._audit("vault.secret_listed", principal, prefix.rstrip("/"), "ok", None, approval)
        return allowed

    async def meta(self, principal: str, name: object) -> dict:
        """Versions and times, never the value (``list`` permission)."""
        (p,) = await self._prepare(principal, [name], "list")
        if p.refused:
            await self._audit("vault.secret_meta", principal, p.audited, p.refused)
            raise SecretsError(p.refused)
        loc, approval = p.location, p.approval
        identity = await asyncio.to_thread(self._admitted, principal)
        await asyncio.to_thread(self._limit, principal, "read", 1)
        await self._spend(identity, approval)
        try:
            response = await self._client(identity).call("GET", f"/v1/secret/metadata/{loc.project}/{loc.path}")
        except VaultError as exc:
            raise SecretsError("sealed" if exc.reason == "sealed" else "unavailable") from None
        if response.status_code == 404:
            raise SecretsError("missing")
        if response.status_code != 200:
            raise SecretsError("not_allowed" if response.status_code == 403 else "unavailable")
        data = response.json().get("data") or {}
        versions = data.get("versions") or {}
        current = data.get("current_version")
        await self._audit("vault.secret_meta", principal, loc.text, "ok", current if isinstance(current, int) else None,
                          approval)
        return {"name": loc.text, "version": current, "created": data.get("created_time"),
                "updated": data.get("updated_time"),
                "versions": sorted(int(v) for v in versions if str(v).isdigit())}

    async def write(self, principal: str, name: object, value: object, cas: object) -> dict:
        """A new version, check-and-set (``cas``: the version the caller saw, 0 to create).
        Single field: an existing secret with another or more fields is not written."""
        if not isinstance(value, str) or not value.strip() or len(value) > MAX_VALUE or _CONTROL.search(value) \
                or isinstance(cas, bool) or not isinstance(cas, int) or cas < 0:
            raise SecretsError("invalid")
        mac = await asyncio.to_thread(self.approvals.mac, value)      # binds a held write to its value
        (p,) = await self._prepare(principal, [name], "write", cas=cas, mac=mac)
        del mac
        if p.refused:
            await self._audit("vault.secret_written", principal, p.audited, p.refused)
            raise SecretsError(p.refused)
        loc, approval = p.location, p.approval
        identity = await asyncio.to_thread(self._admitted, principal)
        await asyncio.to_thread(self._limit, principal, "write", 1)
        client = self._client(identity)
        try:
            if cas > 0:
                current = await client.call("GET", f"/v1/secret/data/{loc.project}/{loc.path}")
                fields = ((current.json().get("data") or {}).get("data") or {}) if current.status_code == 200 else {}
                if current.status_code == 200 and set(fields) != {loc.field}:
                    await self._audit("vault.secret_written", principal, loc.text, "invalid")
                    raise SecretsError("invalid")       # another or more fields: manage on the CLI as owner
                del fields
            await self._spend(identity, approval)
            response = await client.call("POST", f"/v1/secret/data/{loc.project}/{loc.path}",
                                         body={"options": {"cas": cas}, "data": {loc.field: value}})
        except VaultError as exc:
            raise SecretsError("sealed" if exc.reason == "sealed" else "unavailable") from None
        if response.status_code == 400 and "check-and-set" in response.text:
            outcome = "cas_mismatch"
        elif response.status_code == 403:
            outcome = "not_allowed"
        elif response.status_code == 200:
            outcome = "ok"
        else:
            outcome = "unavailable"
        version = (response.json().get("data") or {}).get("version") if outcome == "ok" else None
        await self._audit("vault.secret_written", principal, loc.text, outcome, version, approval)
        if outcome != "ok":
            raise SecretsError(outcome)
        return {"name": loc.text, "version": version}

    async def delete(self, principal: str, name: object) -> dict:
        """Soft delete of the current version (recoverable by the owner)."""
        (p,) = await self._prepare(principal, [name], "delete")
        if p.refused:
            await self._audit("vault.secret_deleted", principal, p.audited, p.refused)
            raise SecretsError(p.refused)
        loc, approval = p.location, p.approval
        identity = await asyncio.to_thread(self._admitted, principal)
        await asyncio.to_thread(self._limit, principal, "write", 1)
        await self._spend(identity, approval)
        try:
            response = await self._client(identity).call("DELETE", f"/v1/secret/data/{loc.project}/{loc.path}")
        except VaultError as exc:
            raise SecretsError("sealed" if exc.reason == "sealed" else "unavailable") from None
        outcome = "ok" if response.status_code in (200, 204) else (
            "not_allowed" if response.status_code == 403 else "missing" if response.status_code == 404 else "unavailable")
        await self._audit("vault.secret_deleted", principal, loc.text, outcome, None, approval)
        if outcome != "ok":
            raise SecretsError(outcome)
        return {"name": loc.text, "deleted": True}


def _value(response, field: str) -> tuple[str, str | None, int | None]:
    status = response.status_code
    if status == 404:
        return "missing", None, None
    if status == 403:
        return "not_allowed", None, None         # the backend's own boundary
    if status != 200:
        return "unavailable", None, None
    body = response.json().get("data") or {}
    data, version = body.get("data"), (body.get("metadata") or {}).get("version")
    if not isinstance(data, dict) or field not in data:
        return "missing", None, version if isinstance(version, int) else None
    value = data[field]
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_VALUE or _CONTROL.search(value):
        return "invalid", None, version if isinstance(version, int) else None
    return "ok", value, version if isinstance(version, int) else None


# -- the listener -------------------------------------------------------------------------------------------------

STATUS = {"invalid": 400, "not_allowed": 403, "not_mapped": 404, "missing": 404, "rate_limited": 429,
          "suspended": 403, "approval_required": 403, "cas_mismatch": 409, "sealed": 503, "unavailable": 503}
MAX_BODY = 1 << 20


def app(runtime: Any, secrets: Secrets):
    """The secrets API: ``POST /api/v1/secrets/{whoami,status,get,list,meta,set,delete}``,
    principals' static tokens only, JSON in and out, never cached."""
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from .front import CoreTokenVerifier
    verifier = CoreTokenVerifier(runtime)

    def reply(body: dict, status: int = 200) -> JSONResponse:
        return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})

    async def endpoint(request: Request) -> JSONResponse:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        found = await verifier.verify_token(token.strip()) if scheme.lower() == "bearer" else None
        if found is None or (found.claims or {}).get("credential") != "static":
            return reply({"error": "unauthorized"}, 401)
        principal = found.claims["principal_id"]
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return reply({"error": "the body must be application/json"}, 415)
        raw = await request.body()
        if len(raw) > MAX_BODY:
            return reply({"error": "request body too large"}, 413)
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return reply({"error": "invalid"}, 400)
        operation = request.path_params["operation"]
        interface = request.headers.get(INTERFACE_HEADER, "api")
        _INTERFACE.set(interface if interface in INTERFACES else "api")
        try:
            if operation == "whoami":
                return reply(await secrets.whoami(principal))
            if operation == "status":
                return reply({"names": await secrets.read(principal, body.get("names"), values=False)})
            if operation == "get":
                return reply({"names": await secrets.read(principal, body.get("names"), values=True,
                                                          strict=body.get("strict") is True)})
            if operation == "list":
                return reply({"names": await secrets.list(principal, body.get("prefix"))})
            if operation == "meta":
                return reply(await secrets.meta(principal, body.get("name")))
            if operation == "set":
                return reply(await secrets.write(principal, body.get("name"), body.get("value"), body.get("cas")))
            if operation == "delete":
                return reply(await secrets.delete(principal, body.get("name")))
        except SecretsError as exc:
            return reply({"error": exc.outcome}, STATUS.get(exc.outcome, 400))
        return reply({"error": "not found"}, 404)

    return Starlette(routes=[Route("/api/v1/secrets/{operation}", endpoint, methods=["POST"])])


_SHARED_LOCK = threading.Lock()


def shared(runtime: Any) -> Secrets:
    """The runtime's one Secrets, so the secrets API and the MCP tools (5c.3) count the
    same hourly limits atomically across concurrent worker threads."""
    with _SHARED_LOCK:
        found = getattr(runtime, "_vault_secrets", None)
        if found is None:
            found = runtime._vault_secrets = Secrets(runtime)
        return found


async def serve(runtime: Any, sock, tls: Any = None, guard: Any = None) -> None:
    """Serve the secrets API on its own socket until cancelled. ``guard`` is the
    process's connection admission (``listeners.ConnectionGuard``)."""
    import uvicorn

    from .listeners import ConnectionGuard, serve as serve_listener
    from .tls import uvicorn_tls
    guard = guard if guard is not None else ConnectionGuard.for_process()
    secrets = shared(runtime)
    config = uvicorn.Config(app(runtime, secrets), log_level="warning", lifespan="off", access_log=False,
                            **guard.options(uvicorn_tls(tls)))
    try:
        await serve_listener(config, guard, [sock])
    finally:
        await secrets.aclose()


# -- administration (omnilink-admin, offline) ---------------------------------------------------------------------

class AccessError(ValueError):
    """An administration request refused; the message says why."""


class Access:
    """Who may use the secrets API and how: backend identities, grants, the name map,
    limits and suspension. Every change is one transaction with its audit event."""

    def __init__(self, store: Any, registry: Any, files: Any = None, *, authorize=None,
                 admin_id: str | None = None):
        """``authorize`` (the management API's re-check of the administrator, 5c.4) runs
        first inside each change's transaction; ``admin_id`` is recorded in its audit."""
        from .principal_credentials import SecretFiles
        self.store, self.registry = store, registry
        self.files = files or SecretFiles(store.path)
        self.authorize, self.admin_id = authorize, admin_id

    def _change(self, principal: str | None, what: str, path: str | None, sql: list[tuple[str, tuple]], *,
                admin_id: str | None = None, authorize=None) -> None:
        authorize = authorize or self.authorize
        admin_id = admin_id or self.admin_id
        with self.store.transaction() as conn:
            if authorize is not None:
                authorize(conn)
            for statement, params in sql:
                conn.execute(statement, params)
            detail = {"vault_reason": what} | ({"vault_path": path} if path else {}) | (
                {"admin_id": admin_id} if admin_id else {})
            self.registry.audit.write(conn, "vault.access_changed", principal_id=principal, **detail)

    def _principal(self, principal: str) -> None:
        if not self.registry.principal_active(principal):
            raise AccessError(f"no active principal {principal!r}")

    def set_identity(self, principal: str, mount: str, role_id: str, secret_id: str, *, set_by: str,
                     backend_name: str | None = None) -> None:
        """The principal's backend AppRole (created with vault_admin add-principal):
        OmniLink keeps its own 0600 copies of the login files."""
        from .core.registry import now
        from .principal_credentials import CredentialError, check_secret
        self._principal(principal)
        if mount not in MOUNTS:
            raise AccessError(f"the mount must be one of {', '.join(MOUNTS)}")
        if backend_name is not None and not re.fullmatch(r"[a-z][a-z0-9-]{1,40}", backend_name):
            raise AccessError("the backend name is vault_admin's principal name: a-z, 0-9 and -, 2 to 41")
        try:
            role_id, secret_id = check_secret(role_id), check_secret(secret_id)
        except CredentialError as exc:
            raise AccessError(f"not a usable AppRole login: {exc}") from None
        import secrets as _secrets
        try:
            role_file = self.files.path_for(_secrets.token_hex(16))
            secret_file = self.files.path_for(_secrets.token_hex(16))
        except CredentialError as exc:
            raise AccessError(str(exc)) from None
        self.files.write(role_file, role_id)
        self.files.write(secret_file, secret_id)
        old = self.store.query_one("SELECT role_id_file, secret_id_file FROM vault_identities WHERE principal_id = ?",
                                   (principal,))
        stamp = now()
        try:
            self._change(principal, f"identity {mount}", None, [(
                "INSERT INTO vault_identities (principal_id, mount, role_id_file, secret_id_file, set_by, created_at,"
                " updated_at, backend_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (principal_id) DO UPDATE SET"
                " mount = excluded.mount, role_id_file = excluded.role_id_file, secret_id_file ="
                " excluded.secret_id_file, set_by = excluded.set_by, updated_at = excluded.updated_at,"
                " backend_name = excluded.backend_name",
                (principal, mount, str(role_file), str(secret_file), set_by, stamp, stamp, backend_name))])
        except BaseException:
            self.files.remove(role_file)
            self.files.remove(secret_file)
            raise
        if old is not None:
            self.files.remove(old["role_id_file"])
            self.files.remove(old["secret_id_file"])

    def remove_identity(self, principal: str) -> None:
        old = self.store.query_one("SELECT role_id_file, secret_id_file FROM vault_identities WHERE principal_id = ?",
                                   (principal,))
        if old is None:
            raise AccessError(f"{principal!r} has no vault identity")
        self._change(principal, "identity removed", None,
                     [("DELETE FROM vault_identities WHERE principal_id = ?", (principal,))])
        self.files.remove(old["role_id_file"])
        self.files.remove(old["secret_id_file"])

    def grant(self, principal: str, prefix: str, operations: list[str], *, approval: str = "none",
              public_route: bool = False, created_by: str) -> None:
        from .core.registry import now
        self._principal(principal)
        try:
            prefix = parse_prefix(prefix)
        except SecretsError:
            raise AccessError("the prefix must be secret/<project>/[<path>/]") from None
        ops = sorted(set(operations))
        if not ops or set(ops) - set(OPERATIONS):
            raise AccessError(f"operations are some of {', '.join(OPERATIONS)}")
        if approval not in ("none", "writes", "reads"):
            raise AccessError("approval is none, writes or reads")
        self._change(principal, f"grant {','.join(ops)} approval={approval}", prefix.rstrip("/"), [(
            "INSERT INTO vault_grants (principal_id, prefix, operations, approval, public_route, created_by,"
            " created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (principal_id, prefix) DO UPDATE SET"
            " operations = excluded.operations, approval = excluded.approval, public_route ="
            " excluded.public_route, created_by = excluded.created_by",
            (principal, prefix, json.dumps(ops), approval, int(public_route), created_by, now()))])

    def revoke(self, principal: str, prefix: str) -> None:
        try:
            prefix = parse_prefix(prefix)
        except SecretsError:
            raise AccessError("the prefix must be secret/<project>/[<path>/]") from None
        if self.store.query_one("SELECT 1 FROM vault_grants WHERE principal_id = ? AND prefix = ?",
                                (principal, prefix)) is None:
            raise AccessError(f"{principal!r} has no grant on {prefix}")
        self._change(principal, "grant revoked", prefix.rstrip("/"),
                     [("DELETE FROM vault_grants WHERE principal_id = ? AND prefix = ?", (principal, prefix))])

    def name(self, name: str, target: str) -> None:
        from .core.registry import now
        if not _FLAT.fullmatch(name):
            raise AccessError("a name is letters, digits and _, starting with a letter or _")
        try:
            location = parse_path(target)
        except SecretsError:
            raise AccessError("the target must be secret/<project>/<path>#<field>") from None
        self._change(None, f"name {name}", location.text, [(
            "INSERT INTO vault_names (name, path, field, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (name)"
            " DO UPDATE SET path = excluded.path, field = excluded.field", (name, location.full, location.field, now()))])

    def unname(self, name: str) -> None:
        if self.store.query_one("SELECT 1 FROM vault_names WHERE name = ?", (name,)) is None:
            raise AccessError(f"no name {name!r}")
        self._change(None, f"name {name} removed", None, [("DELETE FROM vault_names WHERE name = ?", (name,))])

    def limits(self, principal: str, reads: int, writes: int) -> None:
        self._principal(principal)
        if not (0 <= reads <= 100_000 and 0 <= writes <= 100_000):
            raise AccessError("limits are 0 to 100000 an hour")
        self._change(principal, f"limits reads={reads} writes={writes}", None, [(
            "INSERT INTO vault_limits (principal_id, reads_per_hour, writes_per_hour) VALUES (?, ?, ?)"
            " ON CONFLICT (principal_id) DO UPDATE SET reads_per_hour = excluded.reads_per_hour,"
            " writes_per_hour = excluded.writes_per_hour", (principal, reads, writes))])

    def suspend(self, principal: str | None, suspended: bool) -> None:
        """One principal's vault access, or (principal None) everyone's: the kill switch."""
        from .core.registry import now
        word = "suspended" if suspended else "resumed"
        if principal is None:
            if self.store.query_one("SELECT 1 FROM vault_switch WHERE id = 1") is None:
                raise AccessError("vault switch is missing")
            self._change(None, f"all {word}", None,
                         [("UPDATE vault_switch SET suspended = ?, updated_at = ? WHERE id = 1", (int(suspended), now()))])
            return
        if self.store.query_one("SELECT 1 FROM vault_identities WHERE principal_id = ?", (principal,)) is None:
            raise AccessError(f"{principal!r} has no vault identity")
        self._change(principal, word, None, [("UPDATE vault_identities SET suspended = ?, updated_at = ?"
                                              " WHERE principal_id = ?", (int(suspended), now(), principal))])

    def listing(self) -> dict:
        """Everything, never a login file's contents."""
        switch = self.store.query_one("SELECT suspended FROM vault_switch WHERE id = 1")
        limits = {r["principal_id"]: r for r in self.store.query("SELECT * FROM vault_limits")}
        return {
            "suspended": True if switch is None else bool(switch["suspended"]),
            "identities": [{"principal": r["principal_id"], "mount": r["mount"], "suspended": bool(r["suspended"]),
                            "backend_name": r["backend_name"] or r["principal_id"],
                            "reads_per_hour": limits[r["principal_id"]]["reads_per_hour"]
                            if r["principal_id"] in limits else DEFAULT_READS,
                            "writes_per_hour": limits[r["principal_id"]]["writes_per_hour"]
                            if r["principal_id"] in limits else DEFAULT_WRITES}
                           for r in self.store.query("SELECT * FROM vault_identities ORDER BY principal_id")],
            "grants": [{"principal": r["principal_id"], "prefix": r["prefix"], "operations": json.loads(r["operations"]),
                        "approval": r["approval"], "public_route": bool(r["public_route"])}
                       for r in self.store.query("SELECT * FROM vault_grants ORDER BY principal_id, prefix")],
            "names": [{"name": r["name"], "target": f"{r['path']}#{r['field']}"}
                      for r in self.store.query("SELECT * FROM vault_names ORDER BY name")],
        }


# -- group membership (5c.4) --------------------------------------------------------------------------------------

LEVELS = ("ro", "rw", "rwd")


def needed_levels(grants: list[dict]) -> dict[str, str]:
    """The backend level each project needs for these grants: the highest any grant in
    it allows (``delete`` needs rwd, ``write`` rw, ``read`` or ``list`` ro)."""
    out: dict[str, str] = {}
    for g in grants:
        project = g["prefix"].split("/")[1]
        ops = set(g["operations"])
        level = "rwd" if "delete" in ops else "rw" if "write" in ops else "ro"
        out[project] = max(out.get(project, "ro"), level, key=LEVELS.index)
    return out


def access_view(store: Any, secrets: "Secrets | None") -> dict:
    """The Access page (5c.4): per principal its identity, limits and use, grants, last
    use and held operations; the kill switch; the name map. Never a login file or value."""
    from .vault_approvals import Approvals
    listing = Access(store, None).listing()
    usage = secrets.usage_counts() if secrets is not None else {}
    held = Approvals(store, None).pending_counts()
    last = {r["principal_id"]: r["at"] for r in store.query(
        "SELECT principal_id, MAX(at) AS at FROM audit_events WHERE kind LIKE 'vault.secret_%'"
        " AND principal_id IS NOT NULL GROUP BY principal_id")}
    identities = {i["principal"]: i for i in listing["identities"]}
    grants: dict[str, list] = {}
    for g in listing["grants"]:
        grants.setdefault(g["principal"], []).append(g)
    principals = []
    for row in store.query("SELECT id, enabled FROM principals ORDER BY id"):
        p = row["id"]
        if p not in identities and p not in grants:
            continue
        ident = identities.get(p)
        principals.append({
            "principal": p, "enabled": bool(row["enabled"]),
            "identity": {"mount": ident["mount"], "suspended": ident["suspended"],
                         "backend_name": ident["backend_name"]} if ident else None,
            "limits": {"reads_per_hour": ident["reads_per_hour"] if ident else DEFAULT_READS,
                       "writes_per_hour": ident["writes_per_hour"] if ident else DEFAULT_WRITES},
            "use": usage.get(p, {"reads_used": 0, "writes_used": 0}),
            "grants": [{k: v for k, v in g.items() if k != "principal"} for g in grants.get(p, [])],
            "levels": needed_levels(grants.get(p, [])),
            "last_use": last.get(p), "held": held.get(p, 0)})
    return {"suspended": listing["suspended"], "principals": principals, "names": listing["names"]}
