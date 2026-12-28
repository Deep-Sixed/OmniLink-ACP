"""The serving process: one registry, one sync state, one lock (3a-3b).

Start-up, in this order, each step fail-closed:

1. **Instance lock.** The exclusive lock on the database is taken before anything
   else, so reconciliation and serving never run beside another instance.
2. **Store and core.** The registry, evaluator, MCP adapter, dispatcher and task
   ledger, all on this one store.
3. **Budgets.** ``abandon_grace`` must cover the MCP transports' whole bounded
   cleanup after a cancellation: the cancellation notice, the session close, and
   for a STDIO server waiting for the reaped process and closing its pipes, each
   bounded by ``cleanup_timeout`` (4 x ``cleanup_timeout``). Otherwise a correctly
   cancelling upstream would be counted as abandoned. A smaller budget is refused.
4. **First sync.** The configuration file is read and synced, each discovery
   bounded by ``discovery_timeout``. An invalid file, a failed sync, a failed
   discovery of any server, or a tool whose name MCP clients cannot carry refuses
   to start, as Phase 2b refused to start in those cases.
5. **Reconciliation.** Tasks left by an earlier process are reconciled, after the
   sync (so its restrictions apply) and under the lock.

In registry mode (3b-2) step 4 is a catalogue refresh from the upstreams
themselves: the file is never read and the file watcher never runs.

**Start-up failures differ by mode, on purpose.**

- *File mode* keeps the Phase 3a rule: a failed discovery or an unexposable tool
  name refuses to start. The repair is in the file, which the operator edits
  before starting again.
- *Registry mode* has no file to edit: the repair is made through the management
  API. So the gateway starts **degraded**: the data plane is fail-closed
  (``SyncState`` not ready, code ``discovery_failed`` or ``tools_not_exposable``;
  every MCP client is refused, as for a broken file) while the management API
  serves. Reconciliation still runs after the refresh, under the lock, as in a
  normal start. The failed namespaces are retried at the retry interval, and every
  management change to an upstream refreshes it; once every upstream has been
  discovered and every tool can be exposed, the data plane becomes ready. Only
  then does the gateway count as established: later discovery failures mark a
  namespace stale (its reviewed catalogue is kept), as in file mode.
  Anything else that fails at start-up (the store, the lock, the budgets) still
  refuses to start.

``migrate`` moves a serving gateway from file mode to registry mode once and for
ever (``registry_mode.migrate``); the configuration watcher follows the mode on its
next tick, and a file sync queued behind the switch stops before reading the file.

While serving (file mode):

- **Configuration changes.** The file is polled. A changed file is synced; a file
  that fails keeps ``SyncState`` not ready, and the front end refuses every client
  until a sync succeeds. While not ready the sync is retried at a slower interval.
  A file replaced during its own sync publishes nothing more and is synced again
  at once.
- **Stale catalogues.** A later discovery failure is reported and the namespace is
  marked stale in ``SyncState.stale``: its previous catalogue is kept, and calls
  are still authorized against the reviewed bindings of that catalogue (the
  upstream itself is unchanged, or its grants would be suspended). The sync is
  retried at the retry interval until discovery succeeds again.
- **Revocations.** ``enforce_revocations`` runs whenever the policy revision
  changes (a sync, an approval, anything) and periodically, so expiries are
  enforced without a policy change. Sweeps never overlap; the revision is only
  recorded as swept after a sweep succeeds, so a failed sweep is retried. A sweep
  requested by a management change (``request_sweep``) is tracked: ``stop``
  cancels and awaits it before the store closes.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from dataclasses import dataclass
from pathlib import Path

from .config_sync import (DISCOVERY_TIMEOUT, RegistryOwned, SyncReport, SyncState, SyncSuperseded, _sync_lock,
                          file_stamp, sync_file)
from .registry_mode import migrate, refresh
from .core.adapter import Limits
from .core.admins import Admins
from .core.dispatch import Dispatcher
from .core.lock import InstanceLock
from .core.policy import Evaluator
from .core.registry import Registry
from .core.store import Store
from .core.tasks import TaskLedger
from .front import ExposureError, exposure
from .a2a_backend import A2AAdapter, Adapters
from .rest_backend import RESTAdapter
from .grpc_backend import GRPCAdapter
from .mcp_backend import MCPAdapter

_log = logging.getLogger("omnilink.runtime")

CLEANUP_TIMEOUT = 5.0            # the Phase 2b transports' default bound, per cleanup stage


class StartupError(RuntimeError):
    pass


class Stopping(RuntimeError):
    """The gateway is stopping: no new job is admitted."""


@dataclass(frozen=True)
class Intervals:
    reload: float = 1.0           # how often the configuration file is checked
    retry: float = 30.0           # how often a not-ready sync is retried on an unchanged file
    revision: float = 1.0         # how often the policy revision is checked
    sweep: float = 60.0           # revocation sweep even without a policy change
    purge: float = 3600.0         # how often finished tasks past their retention are purged


STOP_CALLS = 10.0       # how long stopping waits for cancelled calls to record their outcomes
CLEANUP_STAGES = 4      # notice, session close, process wait, pipe close


def default_limits(cleanup_timeout: float) -> Limits:
    return Limits(abandon_grace=CLEANUP_STAGES * cleanup_timeout + 1.0)


class Runtime:
    def __init__(self, config_path: str | os.PathLike | None, database: str | os.PathLike, *,
                 cleanup_timeout: float = CLEANUP_TIMEOUT, limits: Limits | None = None,
                 intervals: Intervals = Intervals(), discovery_timeout: float = DISCOVERY_TIMEOUT,
                 a2a_facade: bool = False, plugins: str | os.PathLike | None = None):
        self.discovery_timeout = discovery_timeout
        self.plugins_path = Path(plugins) if plugins is not None else None   # the operator's plugins file (5a-2)
        self.plugins = None
        self.dispatcher: Dispatcher | None = None
        self.a2a_facade = a2a_facade           # the optional MCP-to-A2A facade tools (4b-2)
        self.config_path = Path(config_path) if config_path is not None else None
        self.mode: str | None = None
        self.database = Path(database)
        self.cleanup_timeout = cleanup_timeout
        self.limits = limits if limits is not None else default_limits(cleanup_timeout)
        self.intervals = intervals
        self.state = SyncState()
        self.lock = InstanceLock(self.database)
        self.store: Store | None = None
        self.reconciler = None
        self.connectors = None
        self._evict_pending_callbacks: list = []
        self.last_report: SyncReport | None = None
        self.sweeps = 0
        self._tasks: list[asyncio.Task] = []
        self._stamp: tuple | None = None
        self._sweep_lock = asyncio.Lock()
        self._requested: set[asyncio.Task] = set()      # sweeps: cancelled by ``stop``
        self._jobs: set[asyncio.Task] = set()           # changes and migrations: drained by ``stop``
        self._stopping = False
        self._discovered: dict[str, int] = {}           # upstream ID -> revision discovered by this process
        self.unexposed: list[str] = []
        self.established = False      # registry mode: every upstream discovered and exposable once

    def register_pending_evictor(self, callback) -> None:
        """Register an in-process OAuth pending-consent evictor called after connector retirement."""
        if callback not in self._evict_pending_callbacks:
            self._evict_pending_callbacks.append(callback)

    def _evict_pending(self, principal_id: str) -> None:
        for callback in list(self._evict_pending_callbacks):
            with contextlib.suppress(Exception):
                callback(principal_id)

    # -- start and stop --------------------------------------------------------------------------

    async def start(self) -> None:
        if self.limits.abandon_grace < CLEANUP_STAGES * self.cleanup_timeout:
            raise StartupError(f"abandon_grace must cover the MCP cleanup budget "
                               f"({CLEANUP_STAGES} x cleanup_timeout)")
        self.lock.acquire()                                   # 1: before anything else
        try:
            self.store = Store(self.database)                 # 2
            self.mode = self.store.configuration_mode
            if self.mode == "file" and self.config_path is None:
                raise StartupError("a database in file mode needs its configuration file")
            self.registry = Registry(self.store)
            # 5c-3a: a stored legacy allow_private: true approves only the addresses its
            # host resolves to now (narrowed in place and audited), before anything runs.
            from .upstream import migrate_legacy_allow_private
            await migrate_legacy_allow_private(self.registry)
            from .contextbridge import Contracts, Delegations
            # ContextBridge upstreams (4e) are MCP upstreams reached only by each
            # caller's own delegation: the adapter holds the delegations, the evaluator
            # their contracts.
            self.delegations = Delegations(self.store, self.registry.audit)
            # Principal-mode upstreams: each caller's own credential, the same way.
            from .principal_credentials import PrincipalCredentials
            self.credentials = PrincipalCredentials(self.store, self.registry.audit)
            self.adapter = MCPAdapter(cleanup_timeout=self.cleanup_timeout, delegations=self.delegations,
                                      credentials=self.credentials)
            self.a2a = A2AAdapter()
            self.rest = RESTAdapter()
            self.grpc = GRPCAdapter()
            # Discovery by each upstream's protocol (MCP servers, A2A agents (4b), REST
            # APIs (4c) and gRPC services (4d)).
            adapters = {"mcp": self.adapter, "a2a": self.a2a, "rest": self.rest, "grpc": self.grpc}
            self.discovery = Adapters(adapters)
            self.evaluator = Evaluator(self.registry, delegations=Contracts(self.store))
            self.dispatcher = Dispatcher(self.evaluator, adapters, limits=self.limits)
            # The guardrail policies (5a-1), read again whenever the policy revision moves.
            from .core.guardrails import Guardrails
            self.dispatcher.hooks = Guardrails(self.store, self.dispatcher.hooks)
            if self.plugins_path is not None:
                # Contained plugins (5a-2): nothing loads unless the whole containment is
                # available; then their hooks join the guardrails.
                from .plugins import ContainmentUnavailable, PluginError, PluginHost, load_plugins_file
                try:
                    self.plugins = PluginHost(load_plugins_file(self.plugins_path), self.dispatcher.hooks)
                except (ContainmentUnavailable, PluginError) as exc:
                    raise StartupError(f"plugins cannot be loaded: {exc}") from exc
                self.dispatcher.hooks.static.extend(self.plugins.hooks)
            self.ledger = TaskLedger(self.dispatcher)
            self.admins = Admins(self.store, self.registry.audit)
            from .connectors import Connectors, RetirementReconciler
            self.reconciler = RetirementReconciler(self.store, self.registry, self.delegations, self.credentials)
            self.connectors = Connectors(
                self.store, self.registry, self.reconciler,
                on_evict_pending=self._evict_pending,
                request_sweep=self.request_sweep,
                run_job=self.job,
            )
            if self.mode == "registry":
                # The registry is the only source of truth: the file is never read. A
                # failed discovery starts degraded (data plane fail-closed) so the
                # management API can repair it.
                try:
                    report = await self._refresh_registry()                                     # 4
                except Exception as exc:
                    raise StartupError(f"the catalogues could not be refreshed: {type(exc).__name__}") from exc
                self.last_report = report
                for namespace, reason in report.discovery_failed:
                    _log.error("Discovery of %s failed at start-up (%s); MCP clients are refused until it is "
                               "repaired", namespace, reason)
                for problem in self.unexposed:
                    _log.error("Not exposed: %s; MCP clients are refused until it is repaired", problem)
            else:
                try:
                    self._stamp = file_stamp(self.config_path)
                    report = await self._sync()                                                 # 4
                    self._record(report)
                except Exception as exc:
                    raise StartupError(f"configuration could not be applied: {exc}") from exc
                self.last_report = report
                if report.discovery_failed:
                    failed = ", ".join(n for n, _ in report.discovery_failed)
                    self.state.failed("first discovery failed", "discovery_failed")
                    raise StartupError(f"discovery failed at start-up for: {failed}")
                try:
                    _, problems = exposure(self.registry.all_current_capabilities())
                except ExposureError as exc:
                    problems = [str(exc)]
                if problems:
                    self.state.failed("tools cannot be exposed", "tools_not_exposable")
                    raise StartupError("tools cannot be exposed over MCP: " + "; ".join(problems))
                self.established = True
            await self.ledger.reconcile()                     # 5
            await self.reconciler.reconcile_all()             # 5b: finish/retry connector retirements before serving
            self._revision = None                     # the first sweep runs at once
        except BaseException:
            await self.stop()
            raise
        self._tasks = [asyncio.create_task(self._watch_configuration(), name="omnilink-config"),
                       asyncio.create_task(self._watch_revocations(), name="omnilink-revocations")]

    async def stop_calls(self) -> None:
        """Send nothing more; cancel the calls in flight and record their outcomes."""
        if self.dispatcher is not None:
            await self.dispatcher.stop(STOP_CALLS)

    async def stop(self) -> None:
        """Calls in flight are cancelled and their outcomes recorded (bounded by
        ``STOP_CALLS``); watchers are cancelled; jobs (changes, migrations) are never cancelled but
        drained, so no worker thread commits after the store is closed and no lock
        is released before its holder's commit; then requested sweeps (started by
        those jobs too) are cancelled; then the store closes."""
        self._stopping = True
        await self.stop_calls()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []
        while self._jobs:
            await asyncio.gather(*list(self._jobs), return_exceptions=True)
        for task in list(self._requested):
            task.cancel()
        await asyncio.gather(*list(self._requested), return_exceptions=True)
        self._requested.clear()
        if self.plugins is not None:
            await self.plugins.stop()
        from . import vault
        await vault.aclose()                 # the vault client's connections (phase 5), if any
        if self.store is not None:
            self.store.close()
            self.store = None
        self.lock.release()

    async def __aenter__(self) -> "Runtime":
        await self.start()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.stop()

    # -- while serving -----------------------------------------------------------------------------

    async def _sync(self) -> SyncReport:
        # A file replaced during its own sync is synced again at once (bounded).
        for _ in range(3):
            self._stamp = file_stamp(self.config_path)
            try:
                return await sync_file(self.registry, self.config_path, self.discovery, self.state,
                                       discovery_timeout=self.discovery_timeout)
            except SyncSuperseded:
                continue
        raise SyncSuperseded("the configuration file kept changing during the sync")

    def _track_job(self, coro) -> "asyncio.Future":
        """Track and shield an async job in ``self._jobs`` so ``stop`` drains it before
        closing the store or releasing ``InstanceLock``."""
        if self._stopping:
            coro.close()
            raise Stopping("the gateway is stopping")
        task = asyncio.create_task(coro)
        self._jobs.add(task)
        task.add_done_callback(self._jobs.discard)
        return asyncio.shield(task)

    def job(self, coro) -> "asyncio.Future":
        """Run a change (or a migration) as a tracked job: the caller's cancellation
        never reaches it (it keeps its locks until its worker thread is done), and
        ``stop`` waits for it before closing the store."""
        return self._track_job(coro)

    def _undiscovered(self) -> dict[str, str]:
        """Active, enabled MCP upstreams this process has not discovered at their
        current revision: never ready on their behalf."""
        protocols = tuple(self.discovery.by_protocol)
        rows = self.store.query("SELECT id, namespace, revision FROM upstreams WHERE state = 'active'"
                                f" AND enabled = 1 AND protocol IN ({','.join('?' * len(protocols))})", protocols)
        return {r["namespace"]: "not discovered" for r in rows if self._discovered.get(r["id"]) != r["revision"]}

    async def _refresh_registry(self, namespaces=None, *, locked: bool = False) -> SyncReport:
        if locked:
            return await self._refresh_registry_locked(namespaces)
        async with _sync_lock(self.registry):
            return await self._refresh_registry_locked(namespaces)

    async def _refresh_registry_locked(self, namespaces=None) -> SyncReport:
        """Registry mode: refresh catalogues from the upstreams themselves, then decide
        readiness, all under the sync lock (so a review serialized on the same lock
        never sees a refresh in progress). The caller holds the sync lock.

        Every active, enabled upstream this process has not discovered at its current
        revision counts as stale, whichever refresh is running. Until the gateway is
        established, it is ready only when nothing is stale and every tool can be
        exposed; once established, a failed discovery marks the namespace stale and
        keeps its reviewed catalogue, as in file mode."""
        attempt = self.state.begin()
        try:
            report = await refresh(self.registry, self.discovery, namespaces,
                                   discovery_timeout=self.discovery_timeout)
        except BaseException as exc:
            self.state.failed(f"refresh failed: {type(exc).__name__}", "sync_failed")
            raise
        if namespaces is None:
            stale = dict(report.discovery_failed)
        else:                          # a partial refresh keeps the other namespaces' state
            wanted = set(namespaces)
            stale = {**{n: r for n, r in self.state.stale.items() if n not in wanted},
                     **dict(report.discovery_failed)}
        self._record(report)
        active = {r[0] for r in self.store.query("SELECT namespace FROM upstreams WHERE state = 'active'")}
        stale = {n: r for n, r in stale.items() if n in active}
        stale = {**self._undiscovered(), **stale}
        try:
            _, self.unexposed = exposure(self.registry.all_current_capabilities())
        except ExposureError as exc:
            self.unexposed = [str(exc)]
        if not self.state.succeeded(attempt, report):
            return report
        self.state.stale = stale
        if not self.established:
            if stale:
                self.state.failed("discovery failed", "discovery_failed")
            elif self.unexposed:
                self.state.failed("tools cannot be exposed", "tools_not_exposable")
            else:
                self.established = True
        return report

    async def refresh(self, namespaces=None, *, locked: bool = False) -> SyncReport:
        """Registry mode, while serving: refresh catalogues, then sweep. With
        ``locked`` the caller holds the sync lock (an upstream change publishing its
        own refresh) and requests the sweep itself after releasing it."""
        report = await self._refresh_registry(namespaces, locked=locked)
        self.last_report = report
        if not locked:
            await self.sweep()
        return report

    async def migrate(self, *, by: str, check=None, precheck=None) -> dict:
        """The one-way move to registry mode while serving (``registry_mode.migrate``).
        The migration runs as a job: a request cancelled during it cannot leave the
        runtime half-switched, and ``stop`` waits for it."""
        return await self.job(self._migrate(by, check, precheck))

    async def _migrate(self, by: str, check, precheck) -> dict:
        def switched() -> None:
            # Inside the sync lock, right after the switch: the final sync discovered
            # every upstream at its current revision (the migration requires it).
            self.mode = "registry"         # the watcher follows on its next tick
            self._record_all()

        result = await migrate(self.store, self.registry, self.discovery, self.state, self.config_path, by=by,
                               discovery_timeout=self.discovery_timeout, check=check, precheck=precheck,
                               on_switch=switched)
        if self.store.configuration_mode == "registry":
            self.mode = "registry"
        return result

    def _record(self, report: SyncReport) -> None:
        for namespace in report.catalogues_refreshed:
            upstream = self.registry.active_upstream(namespace)
            if upstream is not None:
                self._discovered[upstream.id] = upstream.revision

    def _record_all(self) -> None:
        for row in self.store.query("SELECT id, revision FROM upstreams WHERE state = 'active'"):
            self._discovered[row["id"]] = row["revision"]

    async def reload(self) -> SyncReport | None:
        """Sync the file now. Failures leave the state not ready and are logged."""
        if self.mode == "registry":
            return None                    # nothing is ever read from the file again
        try:
            report = await self._sync()
        except asyncio.CancelledError:
            raise
        except RegistryOwned:
            self.mode = "registry"         # migrated while this sync waited for the lock
            return None
        except Exception as exc:
            _log.error("Configuration sync failed (%s); refusing all clients", type(exc).__name__)
            await self.sweep()
            return None
        self.last_report = report
        self._record(report)
        for namespace, reason in report.discovery_failed:
            _log.warning("Discovery of %s failed (%s); serving its previous catalogue", namespace, reason)
        try:
            _, self.unexposed = exposure(self.registry.all_current_capabilities())
        except ExposureError as exc:
            self.unexposed = [str(exc)]
        for problem in self.unexposed:
            _log.error("Not exposed: %s", problem)
        await self.sweep()
        await self.reconcile_connectors()
        return report

    async def reconcile_connectors(self) -> list[dict]:
        """Run shared connector retirement reconciliation as a tracked, cancellation-safe
        job so ``stop()`` drains every in-flight SQLite/filesystem operation before
        closing the store and releasing ``InstanceLock`` (C0-R03)."""
        if self.reconciler is None or self._stopping:
            return []
        try:
            return await self._track_job(self.reconciler.reconcile_all())
        except Stopping:
            return []
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _log.error("Connector retirement reconciliation failed (%s); it will be retried", type(exc).__name__)
            return []

    def request_sweep(self) -> None:
        """Schedule a sweep now (after a committed change); tracked until ``stop``."""
        task = asyncio.create_task(self.sweep(), name="omnilink-requested-sweep")
        self._requested.add(task)
        task.add_done_callback(self._requested.discard)

    async def sweep(self) -> list[str]:
        """One revocation sweep; never two at once."""
        async with self._sweep_lock:
            self.sweeps += 1
            revision = await asyncio.to_thread(self.registry.policy_revision)     # off the loop, as below
            try:
                affected = await self.ledger.enforce_revocations()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _log.error("Revocation sweep failed (%s); it will be retried", type(exc).__name__)
                return []
            self._revision = revision         # only a successful sweep covers this revision
            return affected

    async def _watch_configuration(self) -> None:
        """One watcher that follows the configuration mode: the file in file mode;
        in registry mode, retrying discovery while not ready or stale."""
        loop = asyncio.get_running_loop()
        last_attempt = loop.time()
        while not self._stopping:       # also if a library absorbed the cancellation
            await asyncio.sleep(self.intervals.reload)
            due = loop.time() - last_attempt >= self.intervals.retry
            if self.mode == "registry":
                if due and (not self.state.ready or self.state.stale):
                    last_attempt = loop.time()
                    with contextlib.suppress(Exception):
                        await self.refresh(None if not self.state.ready else sorted(self.state.stale))
                continue
            changed = file_stamp(self.config_path) != self._stamp
            retry = (not self.state.ready or bool(self.state.stale)) and due
            if changed or retry:
                last_attempt = loop.time()
                await self.reload()

    async def _watch_revocations(self) -> None:
        loop = asyncio.get_running_loop()
        last_sweep = loop.time()
        last_purge = None
        while not self._stopping:
            await asyncio.sleep(self.intervals.revision)
            if last_purge is None or loop.time() - last_purge >= self.intervals.purge:
                last_purge = loop.time()
                # Task retention (4b): finished tasks' metadata older than 30 days.
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(self.ledger.purge)
            with contextlib.suppress(Exception):
                # Read off the event loop: the store's lock is held for a whole
                # transaction, and a change's transaction must never stall the loop.
                revision = await asyncio.to_thread(self.registry.policy_revision)
                periodic = loop.time() - last_sweep >= self.intervals.sweep
                if revision != self._revision or periodic:
                    last_sweep = loop.time()
                    await self.sweep()
                    if periodic:
                        await self.reconcile_connectors()
