"""Import the operator's JSON configuration into the SQLite registry (3a-3).

Until the management API (3b), the Phase 2b JSON file stays the operator's
interface: ``servers[]`` and ``clients[]`` with their ``allow`` lists. ``sync``
makes the registry match it, and can run again whenever the file changes.

What it does, serialized so that only one sync runs at a time:

1. **Validates the whole file first.** Nothing is written if any part is invalid.
2. **Principals.** Clients are added, have their token hash and expiry updated,
   and are enabled or disabled (``revoked``). Principals missing from the file are
   disabled and their grants revoked.
3. **Upstreams.** New namespaces are registered. A changed destination, credential
   reference or ``allow_private`` is a material change: a new upstream revision,
   which suspends the grants bound to it and retires its catalogue (invariant 1).
   Namespaces missing from the file are deleted.
4. **Catalogues.** Each upstream is discovered through the MCP adapter, outside any
   database transaction, after its mandatory audit intent is recorded (no audit
   record, no discovery: for a STDIO server, discovery starts a program). Its
   catalogue is refreshed against the revision read before discovery. A failed
   discovery is reported and leaves the previous catalogue as it was.
5. **Grants.** Each ``clients[].allow`` entry becomes a capability allow plus the
   upstream-access allow it needs (the core checks both), bound to the catalogue
   as discovered now. Entries removed from the file are revoked, and so is
   upstream access once no capability grant on that upstream remains.

**A2A agents (4b).** ``agents[]`` entries register upstreams with protocol ``a2a``
(``a2a_backend.parse_agent``) and are discovered through the A2A adapter. In
``allow``, an agent ID (``a2a:<namespace>``) becomes upstream access plus the
agent-level grant, bound to the agent's whole current catalogue, reviewed and
revoked like any other entry.

Restrictions first, additions last. The sync commits in two transactions, with
discovery between them outside any transaction:

- **Phase 1 (restrictions only):** disabling clients (``revoked`` or removed),
  clearing a replaced token hash (the old token stops working), applying an
  earlier expiry, revoking grants the file no longer lists, and the upstream
  changes (registering a namespace grants nothing; a changed or removed one
  suspends its grants). New clients are added disabled and without a token.
- **Phase 2 (additions):** the refreshed catalogues, then new token hashes, later
  or removed expiries, enabling clients and creating grants, in one transaction.

So at no point, including during discovery or after a failure, does any client
hold more than both the old and the new file grant it. A failure in either phase
rolls that phase back and is raised; the first phase stays committed. ``SyncState``
records the failure, and the gateway refuses every client until a sync succeeds,
as Phase 2b did for a broken configuration file.

What it never does:

- **re-approve:** a grant suspended because an upstream or capability changed
  stays suspended. Re-approval is an explicit administrative action against the
  reviewed binding (3a-3b provides it); editing or reloading the file does not
  bring a changed capability back. This holds across the file's history, not only
  for the grant that is suspended now: a grant is created from the file only if
  the principal's latest grant for that target (in any state, including revoked)
  was approved against the same authority as the current catalogue, or there is
  none. Removing a client or a capability and adding it back, disabling and
  re-enabling a client, or replacing a namespace therefore never bypasses review;
  when the authority changed in between, such grants are reported as needing approval (an unchanged target is granted again);
- grant a capability that is not in the current catalogue: it is reported as
  pending and granted by a later sync once the capability exists;
- touch deny grants or group grants, which the JSON file cannot express.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .auth import ClientRecord, ConfigError, parse_clients
from .capabilities import CapabilityError, parse_capability
from .core.adapter import Target
from .core.audit import AuditUnavailable
from .core.model import Binding, canonical_json
from .core.registry import Registry, RegistryError
from .a2a_backend import AgentConfigError, parse_agent
from .rest_backend import APIConfigError, parse_api
from .grpc_backend import GRPCConfigError, parse_grpc
from .contextbridge import ContextBridgeConfigError, parse_contextbridge
from .capabilities import agent_id, parse_agent_id
from .mcp_backend import MCPAdapter, ServerConfigError, parse_server
from .upstream import UpstreamError

ACTIVE_OR_SUSPENDED = ("active", "suspended")


@dataclass(frozen=True)
class Server:
    namespace: str
    destination: dict
    credential_ref: str | None
    flags: dict
    protocol: str = "mcp"         # "a2a" for agents[] (4b), "rest" for apis[] (4c), "grpc" for grpc[] (4d)


@dataclass
class SyncReport:
    principals_added: list[str] = field(default_factory=list)
    principals_updated: list[str] = field(default_factory=list)
    principals_disabled: list[str] = field(default_factory=list)
    principals_enabled: list[str] = field(default_factory=list)
    upstreams_registered: list[str] = field(default_factory=list)
    upstreams_changed: list[str] = field(default_factory=list)
    upstreams_deleted: list[str] = field(default_factory=list)
    catalogues_refreshed: list[str] = field(default_factory=list)
    discovery_failed: list[tuple[str, str]] = field(default_factory=list)
    grants_created: list[tuple[str, str]] = field(default_factory=list)
    grants_revoked: list[tuple[str, str]] = field(default_factory=list)
    grants_pending: list[tuple[str, str]] = field(default_factory=list)
    grants_suspended: list[tuple[str, str]] = field(default_factory=list)
    grants_needing_approval: list[tuple[str, str]] = field(default_factory=list)


TOP_LEVEL = frozenset({"servers", "agents", "apis", "grpc", "contextbridge", "clients", "guardrails"})


def parse_config(config: Any) -> tuple[dict[str, Server], dict[str, ClientRecord]]:
    """Validate the whole configuration; nothing is written on any error."""
    if not isinstance(config, dict):
        raise ConfigError("configuration must be a JSON object")
    if "allow_tools" in config:
        raise ConfigError("top-level allow_tools was removed in Phase 2b; use clients[].allow")
    if "vault" in config:
        raise ConfigError("the vault block goes in the operator's --vault file, in both modes, not here")
    unknown = set(config) - TOP_LEVEL
    if unknown:
        # A misspelled section (``server``, ``client``) is refused, never dropped.
        raise ConfigError(f"unknown top-level fields {sorted(map(str, unknown))}; allowed: "
                          + ", ".join(sorted(TOP_LEVEL)))
    servers_cfg = config.get("servers", [])
    if not isinstance(servers_cfg, list):
        raise ConfigError("servers must be a list")
    servers: dict[str, Server] = {}
    for entry in servers_cfg:
        try:
            namespace, destination, credential_ref, flags = parse_server(entry)
        except (ServerConfigError, UpstreamError) as exc:
            raise ConfigError(f"server: {exc}") from exc
        if namespace in servers:
            raise ConfigError(f"duplicate namespace {namespace!r}")
        servers[namespace] = Server(namespace, destination, credential_ref, flags)
    agents_cfg = config.get("agents", [])
    if not isinstance(agents_cfg, list):
        raise ConfigError("agents must be a list")
    for entry in agents_cfg:
        try:
            namespace, destination, credential_ref, flags = parse_agent(entry)
        except AgentConfigError as exc:
            raise ConfigError(f"agent: {exc}") from exc
        if namespace in servers:
            raise ConfigError(f"duplicate namespace {namespace!r}")
        servers[namespace] = Server(namespace, destination, credential_ref, flags, "a2a")
    apis_cfg = config.get("apis", [])
    if not isinstance(apis_cfg, list):
        raise ConfigError("apis must be a list")
    for entry in apis_cfg:
        try:
            namespace, destination, credential_ref, flags = parse_api(entry)
        except APIConfigError as exc:
            raise ConfigError(f"api: {exc}") from exc
        if namespace in servers:
            raise ConfigError(f"duplicate namespace {namespace!r}")
        servers[namespace] = Server(namespace, destination, credential_ref, flags, "rest")
    grpc_cfg = config.get("grpc", [])
    if not isinstance(grpc_cfg, list):
        raise ConfigError("grpc must be a list")
    for entry in grpc_cfg:
        try:
            namespace, destination, credential_ref, flags = parse_grpc(entry)
        except GRPCConfigError as exc:
            raise ConfigError(f"grpc: {exc}") from exc
        if namespace in servers:
            raise ConfigError(f"duplicate namespace {namespace!r}")
        servers[namespace] = Server(namespace, destination, credential_ref, flags, "grpc")
    bridges_cfg = config.get("contextbridge", [])
    if not isinstance(bridges_cfg, list):
        raise ConfigError("contextbridge must be a list")
    for entry in bridges_cfg:
        try:
            namespace, destination, credential_ref, flags = parse_contextbridge(entry)
        except ContextBridgeConfigError as exc:
            raise ConfigError(f"contextbridge: {exc}") from exc
        if namespace in servers:
            raise ConfigError(f"duplicate namespace {namespace!r}")
        # The Computer Engine is an MCP upstream (4e), reached only by delegation.
        servers[namespace] = Server(namespace, destination, credential_ref, flags, "mcp")
    clients = {r.client_id: r for r in parse_clients(config.get("clients", [])).values()}
    file_guardrails(config)          # validated with everything else; applied by the sync (5a-1)
    return servers, clients


def file_guardrails(config: dict) -> list:
    """The file's guardrail policies (5a-1), validated."""
    from .core.guardrails import GuardrailError, parse_policies
    try:
        return parse_policies(config.get("guardrails"))
    except GuardrailError as exc:
        raise ConfigError(f"guardrails: {exc}") from exc


def _target(registry: Registry, upstream_id: str) -> Target:
    return target_of(registry.get_upstream(upstream_id))


def target_of(u) -> Target:
    """The adapter target for exactly this upstream row: the revision a catalogue is
    refreshed against is the revision of the destination that was contacted."""
    return Target(u.id, u.revision, u.protocol, u.namespace, "", canonical_json(u.destination),
                  u.credential_ref, canonical_json(u.flags))


def _principal_grants(registry: Registry, principal_id: str) -> list:
    return [g for g in registry.grants_for([("principal", principal_id)], state="active")
            + registry.grants_for([("principal", principal_id)], state="suspended") if g.effect == "allow"]


def _sync_lock(registry: Registry) -> asyncio.Lock:
    lock = getattr(registry.store, "_omnilink_sync_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        registry.store._omnilink_sync_lock = lock
    return lock


class SyncState:
    """Whether the registry reflects the operator's file, for the serving side.

    ``ready`` is False until a sync has succeeded, and becomes False again whenever
    a sync fails or the file cannot be read or parsed. The gateway refuses every
    client while it is False, as Phase 2b refused every client while its
    configuration file was broken. During a sync in progress, ``ready`` keeps its
    value: the sync's ordering (restrictions first, then additions) already means
    that no client ever holds more than the old or the new file grants.

    Each attempt is numbered when it starts. A success only counts if no later
    attempt has started since, so an older sync can never clear the failure of a
    newer one (syncs are also serialized, and ``sync_file`` reads the file inside
    the same lock). ``file_sha256`` and ``file_stamp`` identify the exact bytes the
    last successful sync applied.

    ``stale`` lists namespaces whose discovery failed in the last successful sync:
    they are served from their previous catalogue, which is not proof that the
    upstream still offers the same tools.
    """

    def __init__(self) -> None:
        self.ready = False
        self.last_error: str | None = None
        self.error_code: str | None = "not_synced"
        self.generation = 0          # successful syncs applied
        self.attempt = 0             # syncs started
        self.file_sha256: str | None = None
        self.file_stamp: tuple | None = None
        self.config: Any = None      # the configuration the last successful sync applied
        self.stale: dict[str, str] = {}

    def begin(self) -> int:
        self.attempt += 1
        return self.attempt

    def failed(self, reason: str, code: str = "sync_failed") -> None:
        """``reason`` is for the local log only and may quote the operator's file;
        ``code`` is the stable, content-free value the management API reports."""
        self.ready = False
        self.last_error = reason
        self.error_code = code

    def succeeded(self, attempt: int, report: "SyncReport", file_sha256: str | None = None,
                  file_stamp: tuple | None = None, config: Any = None) -> bool:
        if attempt != self.attempt:
            return False             # a newer attempt started: its outcome decides
        self.ready = True
        self.last_error = None
        self.error_code = None
        self.generation += 1
        self.file_sha256, self.file_stamp, self.config = file_sha256, file_stamp, config
        self.stale = dict(report.discovery_failed)
        return True


DISCOVERY_TIMEOUT = 30.0


class SyncSuperseded(RuntimeError):
    """The file changed while its sync was discovering; nothing was published."""


class RegistryOwned(RuntimeError):
    """The database is in registry mode: the file is never applied to it again."""


async def sync(registry: Registry, config: Any, adapter: MCPAdapter, *, discover: bool = True,
               state: SyncState | None = None, discovery_timeout: float = DISCOVERY_TIMEOUT) -> SyncReport:
    """Make the registry match ``config``. Restrictions are committed before any
    upstream is contacted; anything that adds authority only after discovery, in
    the same transaction as the grants it relies on."""
    state = state if state is not None else SyncState()
    async with _sync_lock(registry):
        if registry.store.configuration_mode != "file":
            raise RegistryOwned("the configuration is owned by the registry; the file is not applied")
        attempt = state.begin()
        report = await _sync_locked(registry, config, adapter, discover, state, discovery_timeout)
        state.succeeded(attempt, report, config=config)
        return report


def read_config(path: str | os.PathLike) -> tuple[Any, str, tuple]:
    """The parsed file, the SHA-256 of the exact bytes read, and their stamp (from
    the descriptor they were read from, so a replacement cannot be mislabelled)."""
    with open(path, "rb") as handle:
        st = os.fstat(handle.fileno())
        data = handle.read()
    return json.loads(data.decode("utf-8")), hashlib.sha256(data).hexdigest(), \
        (st.st_mtime_ns, st.st_size, st.st_ino, st.st_dev)


def file_stamp(path: str | os.PathLike) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino, st.st_dev)


async def sync_file(registry: Registry, path: str | os.PathLike, adapter: MCPAdapter, state: SyncState, *,
                    discover: bool = True, discovery_timeout: float = DISCOVERY_TIMEOUT) -> SyncReport:
    """Read the operator's file and sync it, reading inside the sync lock so files
    are applied in the order they were read. A file that cannot be read or is not
    valid JSON marks ``state`` not ready, exactly as a failed sync does.

    Before anything that adds authority is published (phase 2), the file is checked
    again: if it was replaced during discovery by different bytes, nothing more is
    published, ``state`` is marked not ready and ``SyncSuperseded`` is raised, so
    the caller syncs the newer file. The restrictions of phase 1 stay committed.

    The configuration mode is checked inside the lock, before the file is read: a
    sync queued behind the migration to registry mode raises ``RegistryOwned`` and
    neither reads the file nor writes anything."""
    async with _sync_lock(registry):
        return await sync_file_locked(registry, path, adapter, state, discover=discover,
                                      discovery_timeout=discovery_timeout)


def file_unchanged(path: str | os.PathLike, stamp: tuple | None, digest: str | None) -> bool:
    """Whether the file still holds exactly the bytes ``digest`` names: the same
    stamp, or (if only the stamp changed) the same content."""
    if stamp is not None and file_stamp(path) == stamp:
        return True
    try:
        _, current, _ = read_config(path)
    except (OSError, UnicodeDecodeError, ValueError):
        return False
    return current == digest


async def sync_file_locked(registry: Registry, path: str | os.PathLike, adapter: MCPAdapter, state: SyncState, *,
                           discover: bool = True, discovery_timeout: float = DISCOVERY_TIMEOUT) -> SyncReport:
    """``sync_file`` for a caller that already holds the sync lock."""
    if registry.store.configuration_mode != "file":
        raise RegistryOwned("the configuration is owned by the registry; the file is not applied")
    attempt = state.begin()
    try:
        config, digest, stamp = read_config(path)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        state.failed(f"configuration unreadable: {type(exc).__name__}", "configuration_unreadable")
        raise ConfigError("the configuration file cannot be read or is not valid JSON") from exc

    def still_current() -> None:
        if not file_unchanged(path, stamp, digest):
            raise SyncSuperseded("the configuration file changed during the sync")

    report = await _sync_locked(registry, config, adapter, discover, state, discovery_timeout,
                                before_publish=still_current)
    state.succeeded(attempt, report, digest, stamp, config)
    return report


async def _sync_locked(registry: Registry, config: Any, adapter: MCPAdapter, discover: bool,
                       state: SyncState, discovery_timeout: float = DISCOVERY_TIMEOUT,
                       before_publish: Any = None) -> SyncReport:
    try:
        servers, clients = parse_config(config)          # every check, before any write
    except Exception as exc:
        state.failed(f"invalid configuration: {exc}", "configuration_invalid")
        raise
    report = SyncReport()
    try:
        guardrails = file_guardrails(config)
        # Phase 1: restrictions only. Commits before any upstream is contacted. New and
        # changed guardrails restrict, so they apply here (5a-1).
        with registry.store.transaction() as conn:
            _restrict_principals(registry, clients, report)
            _sync_upstreams(registry, servers, report)
            _revoke_grants(registry, clients, report)
            _put_guardrails(conn, registry, guardrails)
        discovered: dict[str, tuple[str, int, list]] = {}
        if discover:
            for namespace in servers:
                upstream = registry.active_upstream(namespace)
                if upstream is None:
                    continue
                try:
                    registry.audit.record("upstream.discovery_intent", upstream_id=upstream.id,
                                          namespace=namespace)
                except AuditUnavailable:
                    report.discovery_failed.append((namespace, "audit unavailable"))
                    continue
                try:
                    # Bounded, so one unresponsive upstream cannot hold the sync lock
                    # (and with it every later revocation) indefinitely.
                    descriptors = await asyncio.wait_for(adapter.discover(target_of(upstream)),
                                                         discovery_timeout)
                except Exception as exc:
                    report.discovery_failed.append((namespace, type(exc).__name__))
                    continue
                discovered[namespace] = (upstream.id, upstream.revision, descriptors)
        if before_publish is not None:
            before_publish()
        # Phase 2: catalogues, then everything that adds authority, atomically.
        with registry.store.transaction():
            for namespace, (upstream_id, revision, descriptors) in discovered.items():
                try:
                    registry.refresh_catalogue(upstream_id, descriptors, upstream_revision=revision)
                    report.catalogues_refreshed.append(namespace)
                except RegistryError:
                    report.discovery_failed.append((namespace, "catalogue refused"))
            _admit_principals(registry, clients, report)
            _create_grants(registry, clients, report)
            _remove_guardrails(registry, guardrails)     # removing a guardrail adds authority
    except SyncSuperseded:
        state.failed("superseded by a newer configuration file", "superseded")
        raise
    except BaseException as exc:
        state.failed(f"sync failed: {type(exc).__name__}", "sync_failed")
        raise
    return report


def _put_guardrails(conn, registry: Registry, policies: list) -> None:
    from .core import guardrails
    for policy in policies:
        guardrails.put(conn, registry.audit, policy, "file")


def _remove_guardrails(registry: Registry, policies: list) -> None:
    from .core import guardrails
    wanted = {p.name for p in policies}
    with registry.store.transaction() as conn:
        for name in sorted(set(guardrails.stored(conn, "file")) - wanted):
            guardrails.delete(conn, registry.audit, name, "file")


def _expiry(row) -> datetime | None:
    return datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None


def _restrict_principals(registry: Registry, clients: dict[str, ClientRecord], report: SyncReport) -> None:
    """Phase 1: what removes authority. New clients are added disabled and without a
    token; a replaced token is cleared; an earlier expiry is applied now."""
    for client_id, record in clients.items():
        row = registry.get_principal(client_id)
        if row is None:
            registry.add_principal(client_id)
            registry.set_principal_enabled(client_id, False)
            report.principals_added.append(client_id)
            continue
        if row["token_sha256"] not in (None, record.token_sha256):
            registry.update_principal(client_id, token_sha256=None)        # the old token stops now
        stored = _expiry(row)
        if record.expires_at is not None and (stored is None or record.expires_at < stored):
            registry.update_principal(client_id, expires_at=record.expires_at)
            report.principals_updated.append(client_id)
        if record.revoked and row["enabled"]:
            registry.set_principal_enabled(client_id, False)
            report.principals_disabled.append(client_id)
    for principal_id in registry.principal_ids():
        if principal_id not in clients and registry.get_principal(principal_id)["enabled"]:
            registry.set_principal_enabled(principal_id, False)
            report.principals_disabled.append(principal_id)


def _admit_principals(registry: Registry, clients: dict[str, ClientRecord], report: SyncReport) -> None:
    """Phase 2: what adds authority: a new token, a later or removed expiry, and
    enabling a client."""
    for client_id, record in clients.items():
        row = registry.get_principal(client_id)
        changed = False
        if row["token_sha256"] != record.token_sha256:
            registry.update_principal(client_id, token_sha256=record.token_sha256)
            changed = True
        if _expiry(row) != record.expires_at:
            registry.update_principal(client_id, expires_at=record.expires_at)
            changed = True
        if row["profile"] != record.profile:            # how tools are shown (5b), never authority
            registry.update_principal(client_id, profile=record.profile)
            changed = True
        if changed and client_id not in report.principals_added and client_id not in report.principals_updated:
            report.principals_updated.append(client_id)
        if not record.revoked and not row["enabled"]:
            registry.set_principal_enabled(client_id, True)
            if client_id not in report.principals_added:
                report.principals_enabled.append(client_id)


def _sync_upstreams(registry: Registry, servers: dict[str, Server], report: SyncReport) -> None:
    active = {r[0]: r[1] for r in registry.store.query("SELECT namespace, id FROM upstreams WHERE state = 'active'")}
    for namespace, server in servers.items():
        if namespace not in active:
            registry.register_upstream(namespace, server.protocol, server.destination, server.credential_ref,
                                       server.flags)
            report.upstreams_registered.append(namespace)
            continue
        current = registry.get_upstream(active[namespace])
        if (current.protocol, current.destination, current.credential_ref, current.flags) != \
                (server.protocol, server.destination, server.credential_ref, server.flags):
            registry.update_upstream(current.id, destination=server.destination, credential_ref=server.credential_ref,
                                     protocol=server.protocol, flags=server.flags)
            report.upstreams_changed.append(namespace)
    for namespace, upstream_id in active.items():
        if namespace not in servers:
            registry.delete_upstream(upstream_id)
            report.upstreams_deleted.append(namespace)


def _latest(registry: Registry, principal_id: str, target_kind: str, target: str):
    """The principal's most recent allow for this target, in any state."""
    return registry.store.query_one(
        "SELECT * FROM grants WHERE subject_kind = 'principal' AND subject_id = ? AND effect = 'allow'"
        " AND target_kind = ? AND target = ? ORDER BY id DESC LIMIT 1", (principal_id, target_kind, target))


def _approved_for(row, binding: Binding) -> bool:
    return (row["upstream_id"], row["upstream_revision"], row["capability_revision"],
            row["capability_activation"]) == binding.authority()


def _may_grant(registry: Registry, principal_id: str, target_kind: str, target: str,
               binding: Binding) -> str:
    """'held', 'grant', 'suspended' or 'needs approval' for one target."""
    row = _latest(registry, principal_id, target_kind, target)
    if row is None:
        return "grant"
    if row["state"] == "active":
        return "held"
    if row["state"] == "suspended":
        return "suspended"
    return "grant" if _approved_for(row, binding) else "needs approval"


def _wanted(clients: dict[str, ClientRecord], principal_id: str) -> set[str]:
    record = clients.get(principal_id)
    return set(record.allow) if record is not None and not record.revoked else set()


def _revoke_grants(registry: Registry, clients: dict[str, ClientRecord], report: SyncReport) -> None:
    """Phase 1: revoke what the file no longer grants (kept as history)."""
    for principal_id in registry.principal_ids():
        wanted = _wanted(clients, principal_id)
        for grant in _principal_grants(registry, principal_id):
            if grant.target_kind == "capability" and grant.target not in wanted:
                registry.revoke(grant.id)
                report.grants_revoked.append((principal_id, grant.target))
            elif grant.target_kind == "agent" and agent_id(grant.target) not in wanted:
                registry.revoke(grant.id)
                report.grants_revoked.append((principal_id, agent_id(grant.target)))
        wanted_namespaces = {c.split(":", 1)[1].split("/", 1)[0] for c in wanted if ":" in c and "/" in c}
        wanted_namespaces |= {ns for c in wanted if (ns := parse_agent_id(c)) is not None}
        for grant in _principal_grants(registry, principal_id):
            if grant.target_kind == "upstream" and grant.target not in wanted_namespaces:
                registry.revoke(grant.id)
                report.grants_revoked.append((principal_id, f"upstream:{grant.target}"))


def _create_grants(registry: Registry, clients: dict[str, ClientRecord], report: SyncReport) -> None:
    """Phase 2: grant what the file lists, unless review is needed."""
    for principal_id in registry.principal_ids():
        for capability in sorted(_wanted(clients, principal_id)):
            # A capability needs its capability grant; an agent ID (4b) its agent-level
            # grant. Either also needs upstream access.
            agent = parse_agent_id(capability)
            kind, target = ("agent", agent) if agent is not None else ("capability", capability)
            try:
                namespace = agent if agent is not None else parse_capability(capability)[1]
                binding = registry.binding_for(kind, target)
                upstream_binding = registry.binding_for("upstream", namespace)
            except (CapabilityError, RegistryError):
                report.grants_pending.append((principal_id, capability))
                continue
            upstream_state = _may_grant(registry, principal_id, "upstream", namespace, upstream_binding)
            capability_state = _may_grant(registry, principal_id, kind, target, binding)
            if "suspended" in (upstream_state, capability_state):
                report.grants_suspended.append((principal_id, capability))
                continue
            if "needs approval" in (upstream_state, capability_state):
                report.grants_needing_approval.append((principal_id, capability))
                continue
            if upstream_state == "grant":
                registry.grant("principal", principal_id, "allow", "upstream", namespace, expect=upstream_binding)
            if capability_state == "grant":
                registry.grant("principal", principal_id, "allow", kind, target, expect=binding)
                report.grants_created.append((principal_id, capability))
