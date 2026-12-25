"""Registry mode (3b-2): the registry is the only source of truth.

A database starts in *file mode*: the operator's JSON file is synced into it
(``config_sync``). ``migrate`` moves it to *registry mode*, once and for ever. The
whole migration holds the sync lock, so no other sync, refresh, review or
migration interleaves with it:

1. **Authorization first.** ``precheck`` (the management API's credential and
   permission check) runs before anything is read or written.
2. **The file one last time.** The current file is synced. The migration is refused
   unless that sync succeeded *and* every upstream was discovered: a namespace
   served from a retained (stale) catalogue, or one never discovered at all, is not
   moved into the registry's ownership.
3. **The switch, inside one continuous store exclusion** (``Store.exclusive``: no
   other thread of this process reads or writes the store, the instance lock
   excludes other processes, and no SQLite write transaction is open while the
   backup is taken):

   a. a **verified backup** (``Store.verified_backup``) is written next to the
      database, in ``<database>.backups/``, created exclusively with mode 0600, and
      its every row is checked against the live database;
   b. one transaction: ``check(conn)`` (the API re-authorizes its administrator),
      the file is checked again (the same bytes the sync applied), the mode changes
      and ``config.migrated`` is audited.

   The file check in (b) is the boundary: the file as it was at that instant is the
   last one applied; any later replacement is never read. If (b) is refused or
   fails, the unused backup is removed and nothing in the switch is kept.

**What does not roll back.** Step 2 is an ordinary file-mode sync: what it applies
stays applied even if the switch is then refused (exactly as if the watcher had
synced the file). Only the switch itself is atomic.

Running it again on a database already in registry mode changes nothing and
reports ``migrated: false``. There is no way back to file mode (a database trigger
refuses it) and no silent fallback: the gateway never reads the file for a database
in registry mode (a file sync queued behind the switch finds the mode changed and
stops before reading the file), and changes are made through the management API.

In registry mode the gateway refreshes every upstream's catalogue itself at start
(``refresh``), with the same audited, bounded discovery a sync uses.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .config_sync import (DISCOVERY_TIMEOUT, SyncReport, SyncState, SyncSuperseded, _sync_lock, file_unchanged,
                          sync_file_locked, target_of)
from .core.audit import AuditUnavailable, now
from .core.registry import Registry, RegistryError
from .core.store import Store
from .mcp_backend import MCPAdapter


_log = logging.getLogger("omnilink.registry_mode")


class MigrationError(RuntimeError):
    """Messages are fixed text (no file content, namespace or request value), so
    the management API can return them as they are."""

    def __init__(self, message: str, namespaces: tuple[str, ...] = ()):
        super().__init__(message)
        self.namespaces = namespaces


def backup_directory(database: str | os.PathLike) -> Path:
    path = Path(f"{os.path.realpath(os.fspath(database))}.backups")
    path.mkdir(mode=0o700, exist_ok=True)
    if path.stat().st_mode & 0o077:
        _log.error("%s is accessible to other users; set mode 0700", path)
        raise MigrationError("the backup directory is accessible to other users; set its mode to 0700")
    return path


async def refresh(registry: Registry, adapter: MCPAdapter, namespaces: Iterable[str] | None = None, *,
                  discovery_timeout: float = DISCOVERY_TIMEOUT) -> SyncReport:
    """Discover and refresh the catalogues of active upstreams (all of them, or the
    given namespaces). Each discovery is preceded by its mandatory audit intent and
    bounded; each refresh is bound to the upstream revision read before discovery,
    so an upstream changed meanwhile is never refreshed with stale descriptors."""
    report = SyncReport()
    wanted = None if namespaces is None else set(namespaces)
    # Every protocol the adapters can discover (MCP servers and, since 4b, A2A agents).
    protocols = tuple(getattr(adapter, "by_protocol", {"mcp": adapter}))
    rows = registry.store.query("SELECT namespace FROM upstreams WHERE state = 'active' AND enabled = 1"
                                f" AND protocol IN ({','.join('?' * len(protocols))}) ORDER BY namespace", protocols)
    for row in rows:
        namespace = row["namespace"]
        if wanted is not None and namespace not in wanted:
            continue
        upstream = registry.active_upstream(namespace)
        if upstream is None:
            continue                       # deleted meanwhile: nothing to discover
        try:
            registry.audit.record("upstream.discovery_intent", upstream_id=upstream.id, namespace=namespace)
        except AuditUnavailable:
            report.discovery_failed.append((namespace, "audit unavailable"))
            continue
        try:
            descriptors = await asyncio.wait_for(adapter.discover(target_of(upstream)),
                                                 discovery_timeout)
        except Exception as exc:
            report.discovery_failed.append((namespace, type(exc).__name__))
            continue
        try:
            registry.refresh_catalogue(upstream.id, descriptors, upstream_revision=upstream.revision)
            report.catalogues_refreshed.append(namespace)
        except RegistryError:
            report.discovery_failed.append((namespace, "catalogue refused"))
    return report


async def migrate(store: Store, registry: Registry, adapter: MCPAdapter, state: SyncState,
                  config_path: str | os.PathLike, *, by: str, discovery_timeout: float = DISCOVERY_TIMEOUT,
                  check=None, precheck=None, on_switch=None) -> dict:
    """The one-way move to registry mode. Returns what was done. ``precheck()``, if
    given, runs before anything else and again once the sync lock is held (a
    credential can expire while waiting for it); ``check(conn)`` runs first inside
    the switching transaction (the management API authorizes its administrator in
    all three places). ``on_switch()`` runs right after the switch, still under the
    sync lock."""
    if precheck is not None:
        precheck()
    async with _sync_lock(registry):
        if store.configuration_mode == "registry":
            return {"migrated": False, "configuration_mode": "registry", "backup": None}
        if precheck is not None:
            precheck()
        generation = state.generation
        try:
            report = await sync_file_locked(registry, config_path, adapter, state,
                                            discovery_timeout=discovery_timeout)
        except SyncSuperseded as exc:
            raise MigrationError("the configuration file changed during the migration; run it again") from exc
        except Exception as exc:
            raise MigrationError("the configuration file could not be applied") from exc
        if not state.ready or state.generation != generation + 1:
            raise MigrationError("the configuration file could not be applied")
        failed = tuple(sorted({n for n, _ in report.discovery_failed} | set(state.stale)))
        if failed:
            raise MigrationError("discovery failed for at least one upstream; every upstream must be discovered"
                                 " in the last sync before the migration", failed)
        result = await asyncio.to_thread(_switch, store, registry, config_path, state.file_stamp,
                                         state.file_sha256, by, check)
        state.config = None                   # nothing is read from the file any more
        if result["migrated"] and on_switch is not None:
            on_switch()
        return result


def _switch(store: Store, registry: Registry, config_path, stamp, digest, by: str, check) -> dict:
    """Backup, verification and the switching transaction, in one store exclusion."""
    with store.exclusive():
        if store.configuration_mode == "registry":
            return {"migrated": False, "configuration_mode": "registry", "backup": None}
        when = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = store.verified_backup(backup_directory(store.path) / f"before-registry-mode-{when}.db")
        try:
            with store.transaction() as conn:
                if check is not None:
                    check(conn)
                if not file_unchanged(config_path, stamp, digest):
                    raise MigrationError("the configuration file changed during the migration; run it again")
                if not conn.execute("UPDATE config_state SET mode = 'registry', changed_at = ? WHERE id = 1"
                                    " AND mode = 'file'", (now(),)).rowcount:
                    raise MigrationError("the configuration mode changed during the migration")
                fields = {"config_mode": "registry"}
                if by != "offline":
                    fields["admin_id"] = by
                registry.audit.write(conn, "config.migrated", **fields)
        except BaseException:
            # The switch did not happen: the backup of a database still in file mode is
            # not kept (the database itself is unchanged by the switch).
            with contextlib.suppress(OSError):
                backup.unlink()
            raise
    return {"migrated": True, "configuration_mode": "registry", "backup": backup.name}
