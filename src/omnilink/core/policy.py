"""The single policy evaluator used for discovery and invocation (invariants 2, 3 and 5).

A call is allowed only if all of these hold:

1. the principal exists, is enabled and has not expired;
2. the capability is in the current catalogue of an active, enabled upstream, and
   that catalogue was discovered against the upstream's current revision;
3. no active deny matches the principal or any of its groups, mission profiles or
   individual restrictions, on the capability or on the upstream's namespace (deny
   takes precedence; groups and profiles never escalate);
4. an active allow grants access to the upstream, bound to its current ID and revision;
5. an active allow grants the capability, bound to the current upstream ID and
   revision, the current capability revision and its current activation (an allow
   from a mission profile is bound and checked exactly like a grant);
6. the capability's required scopes are covered by the scopes on those allows;
7. the upstream's delegation contract, if it requires one, permits the call.

Checks 1-6 are local: they are evaluated against one consistent read snapshot and
cached under the policy revision and catalogue snapshot, so any committed change
invalidates them. Check 7 is external (for example ContextBridge device grants) and
can change without any local change, so it is never cached. Contracts are
registered per upstream ID *and revision*: a replacement upstream, or a material
change to the same one, has no contract until one is registered for it, and is
denied. A contract check runs outside the store lock with a time bound, and the
local checks are re-read afterwards, so a change committed while the contract was
being asked is never missed.

``authorize`` is the audited decision: after any delegation check it re-evaluates
the local checks inside one write transaction, optionally requires an expected
binding and runs a caller's additional check (for example task ownership) in that
same transaction, and commits the audit record with it.
"""
from __future__ import annotations

from collections.abc import Mapping

import concurrent.futures
import json
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Callable, Protocol

from ..capabilities import CapabilityError, parse_agent_id, parse_capability
from .model import Binding, Decision, same_authority
from .profiles import policy_rows
from .registry import CURRENT_CAPABILITIES, Registry, agent_catalogue

CACHE_LIMIT = 10_000
DELEGATION_TIMEOUT = 2.0
_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="omnilink-delegation")
MAX_PENDING_DELEGATIONS = 32
CHANGED = "policy changed during authorization"


class Delegation(Protocol):
    """An upstream's delegation contract (for example ContextBridge device grants, 4e).

    Only a literal ``True`` permits. The check is bounded by the evaluator's
    ``delegation_timeout``; a contract that blocks longer is treated as failed. A
    timed-out check that has not started is cancelled; one that has started is left to
    finish (threads cannot be interrupted), and at most ``MAX_PENDING_DELEGATIONS``
    checks may be outstanding at once: beyond that, decisions that need a contract
    are denied. Real contracts (4e) must bound their own calls. The evaluator's
    methods block for up to ``delegation_timeout``; asynchronous callers (the
    dispatcher and the task ledger) run them in a worker thread, never on the event
    loop.
    """
    def permits(self, principal_id: str, capability_id: str) -> bool: ...


def _active_principal(conn, principal_id: str) -> str | None:
    principal = conn.execute("SELECT enabled, expires_at FROM principals WHERE id = ?", (principal_id,)).fetchone()
    if principal is None or not principal["enabled"]:
        return "principal inactive"
    if principal["expires_at"] and datetime.fromisoformat(principal["expires_at"]) <= datetime.now(timezone.utc):
        return "principal expired"
    return None


def _grants(conn, principal_id: str) -> list:
    """Every active grant of the principal and its groups, and the permissions and
    restrictions of its mission profiles in the same shape (``profiles.policy_rows``):
    their allows are bound to reviewed authority and checked here exactly like a grant's,
    and their denies take precedence like any deny."""
    groups = [r["group_id"] for r in conn.execute(
        "SELECT group_id FROM group_members WHERE principal_id = ?", (principal_id,))]
    subjects = [("principal", principal_id)] + [("group", g) for g in groups]
    clause = " OR ".join("(subject_kind = ? AND subject_id = ?)" for _ in subjects)
    params = tuple(v for pair in subjects for v in pair)
    rows = conn.execute(f"SELECT * FROM grants WHERE state = 'active' AND ({clause})", params).fetchall()
    return rows + policy_rows(conn, principal_id)


class Evaluator:
    def __init__(self, registry: Registry, delegations: Mapping[tuple[str, int], Delegation] | None = None,
                 delegation_timeout: float = DELEGATION_TIMEOUT):
        """``delegations`` maps ``(upstream ID, upstream revision)`` to contracts: a
        dict, or a mapping that finds contracts when asked (4e: ContextBridge
        upstreams, whose revisions change), which is kept as given."""
        self.registry = registry
        self.delegations = dict(delegations or {}) if delegations is None or isinstance(delegations, dict) \
            else delegations
        for key in self.delegations:
            if not (isinstance(key, tuple) and len(key) == 2 and isinstance(key[0], str) and isinstance(key[1], int)):
                raise ValueError("delegation contracts are keyed by (upstream ID, upstream revision)")
        self.delegation_timeout = delegation_timeout
        self._cache: dict[tuple, tuple[Decision, bool]] = {}
        self._pending = 0
        self._pending_lock = threading.Lock()

    def _finished(self, future) -> None:
        with self._pending_lock:
            self._pending -= 1

    # -- local checks ------------------------------------------------------------------

    @staticmethod
    def _policy_revision(conn) -> int:
        return conn.execute("SELECT revision FROM policy_state WHERE id = 1").fetchone()[0]

    @staticmethod
    def _upstream(conn, namespace: str):
        return conn.execute("SELECT * FROM upstreams WHERE namespace = ? AND state = 'active'", (namespace,)).fetchone()

    def _local(self, conn, principal_id: str, capability_id: str) -> tuple[Decision, bool]:
        """Cached local decision and whether a delegation check must follow. An agent ID
        (``a2a:<namespace>``, 4b) is decided as an agent-level call, never cached."""
        policy_revision = self._policy_revision(conn)
        agent = parse_agent_id(capability_id)
        if agent is not None:
            return self._evaluate_agent(conn, principal_id, agent, policy_revision)
        try:
            _, namespace, _ = parse_capability(capability_id)
        except CapabilityError:
            return Decision(False, "invalid capability", policy_revision), False
        upstream = self._upstream(conn, namespace)
        key = (principal_id, capability_id, policy_revision,
               upstream["current_snapshot_id"] if upstream else None)
        cached = self._cache.get(key)
        if cached is not None and not self._time_sensitive(conn, principal_id):
            return cached
        result = self._evaluate_local(conn, principal_id, capability_id, namespace, upstream, policy_revision)
        if len(self._cache) >= CACHE_LIMIT:
            self._cache.clear()
        self._cache[key] = result
        return result

    @staticmethod
    def _time_sensitive(conn, principal_id: str) -> bool:
        # Expiry changes without a policy revision; never serve a cached decision for an
        # expiring principal.
        row = conn.execute("SELECT expires_at FROM principals WHERE id = ?", (principal_id,)).fetchone()
        return bool(row and row["expires_at"])

    @staticmethod
    def _evaluate_local(conn, principal_id, capability_id, namespace, upstream,
                        policy_revision) -> tuple[Decision, bool]:
        def deny(reason: str) -> tuple[Decision, bool]:
            return Decision(False, reason, policy_revision), False

        inactive = _active_principal(conn, principal_id)
        if inactive:
            return deny(inactive)
        if upstream is None or not upstream["enabled"]:
            return deny("upstream unavailable")
        capability = conn.execute(CURRENT_CAPABILITIES + " AND u.id = ? AND c.capability_id = ?",
                                  (upstream["id"], capability_id)).fetchone()
        if capability is None:
            return deny("capability not in current catalogue")

        grants = _grants(conn, principal_id)
        for g in grants:
            if g["effect"] == "deny" and (
                    (g["target_kind"] == "capability" and g["target"] == capability_id)
                    or (g["target_kind"] in ("upstream", "agent") and g["target"] == namespace)):
                return deny("explicit deny")

        def bound(g) -> bool:
            return g["upstream_id"] == upstream["id"] and g["upstream_revision"] == upstream["revision"]

        upstream_allows = [g for g in grants if g["effect"] == "allow" and g["target_kind"] == "upstream"
                           and g["target"] == namespace and bound(g)]
        if not upstream_allows:
            return deny("no upstream access")
        capability_allows = [g for g in grants if g["effect"] == "allow" and g["target_kind"] == "capability"
                             and g["target"] == capability_id and bound(g)
                             and g["capability_revision"] == capability["revision"]
                             and g["capability_activation"] == capability["activation"]]
        if not capability_allows:
            return deny("no capability grant")

        required = set(json.loads(capability["required_scopes"]))
        held = set()
        for g in upstream_allows + capability_allows:
            held.update(json.loads(g["scopes"]))
        if not required <= held:
            return deny("missing scopes")

        binding = Binding(upstream["id"], upstream["revision"], capability["snapshot_id"], capability["revision"],
                          capability["activation"])
        needs_delegation = bool(json.loads(upstream["flags"]).get("requires_delegation"))
        return Decision(True, "allowed", policy_revision, capability_id, binding), needs_delegation

    # -- A2A agent-level authority (invariant 5) ------------------------------------------

    @staticmethod
    def _evaluate_agent(conn, principal_id: str, namespace: str, policy_revision: int) -> tuple[Decision, bool]:
        """An agent-level call names no verifiable skill, so it needs an explicit
        agent-level grant bound to the agent's whole current catalogue (never a
        capability grant, and never ``*``). Any deny on the upstream, the agent or any
        of its skills denies it, and the principal must hold every scope any skill
        requires, because the skill that will run cannot be checked."""
        def deny(reason: str) -> tuple[Decision, bool]:
            return Decision(False, reason, policy_revision), False

        inactive = _active_principal(conn, principal_id)
        if inactive:
            return deny(inactive)
        upstream = conn.execute("SELECT * FROM upstreams WHERE namespace = ? AND state = 'active'",
                                (namespace,)).fetchone() if isinstance(namespace, str) else None
        if upstream is None or not upstream["enabled"] or upstream["protocol"] != "a2a":
            return deny("upstream unavailable")
        catalogue = agent_catalogue(conn, upstream["id"])
        if catalogue is None:
            return deny("agent has no current catalogue")
        snapshot_id, catalogue_revision, required = catalogue
        grants = _grants(conn, principal_id)
        prefix = f"a2a:{namespace}/"
        for g in grants:
            if g["effect"] == "deny" and (
                    (g["target_kind"] in ("upstream", "agent") and g["target"] == namespace)
                    or (g["target_kind"] == "capability" and g["target"].startswith(prefix))):
                return deny("explicit deny")

        def bound(g) -> bool:
            return (g["effect"] == "allow" and g["target"] == namespace and g["upstream_id"] == upstream["id"]
                    and g["upstream_revision"] == upstream["revision"])

        upstream_allows = [g for g in grants if bound(g) and g["target_kind"] == "upstream"]
        if not upstream_allows:
            return deny("no upstream access")
        agent_allows = [g for g in grants if bound(g) and g["target_kind"] == "agent"
                        and g["capability_revision"] == catalogue_revision]
        if not agent_allows:
            return deny("no agent-level grant")
        held = set()
        for g in upstream_allows + agent_allows:
            held.update(json.loads(g["scopes"]))
        if not required <= held:
            return deny("missing scopes")
        binding = Binding(upstream["id"], upstream["revision"], snapshot_id, catalogue_revision)
        needs = bool(json.loads(upstream["flags"]).get("requires_delegation"))
        return Decision(True, "allowed", policy_revision, None, binding), needs

    # -- delegation (external, never cached, never under the store lock) ------------------

    def _delegate(self, local: Decision, needs_delegation: bool, principal_id: str, target_id: str) -> Decision:
        if not local.allowed or not needs_delegation:
            return local

        def deny(reason: str) -> Decision:
            return Decision(False, reason, local.policy_revision)

        contract = self.delegations.get((local.binding.upstream_id, local.binding.upstream_revision))
        if contract is None:
            return deny("delegation contract unavailable")
        with self._pending_lock:
            if self._pending >= MAX_PENDING_DELEGATIONS:
                return deny("delegation check failed")
            self._pending += 1
        future = _POOL.submit(contract.permits, principal_id, target_id)
        future.add_done_callback(self._finished)
        try:
            answer = future.result(self.delegation_timeout)
        except Exception:
            future.cancel()
            return deny("delegation check failed")
        if answer is not True:
            return deny("delegation refused")
        return local

    # -- public API ------------------------------------------------------------------------

    def decide(self, principal_id: str, capability_id: str) -> Decision:
        """A point-in-time decision (no audit record). Use ``authorize`` before a call."""
        with self.registry.store.snapshot() as conn:
            local, needs = self._local(conn, principal_id, capability_id)
        checked = self._delegate(local, needs, principal_id, capability_id)
        if not (checked.allowed and needs):
            return checked
        # Re-read the local state after the external check.
        with self.registry.store.snapshot() as conn:
            again, _ = self._local(conn, principal_id, capability_id)
        if not again.allowed or not same_authority(again.binding, checked.binding):
            return Decision(False, CHANGED, again.policy_revision)
        return checked

    def visible(self, principal_id: str) -> list[str]:
        """Discovery: exactly the capabilities the evaluator would allow this principal,
        with every local check read from one consistent snapshot. If policy changes
        while delegation contracts are asked, discovery is retried; if it keeps
        changing, nothing is shown (fail closed)."""
        for _ in range(3):
            with self.registry.store.snapshot() as conn:
                revision = self._policy_revision(conn)
                ids = [r["capability_id"] for r in conn.execute(CURRENT_CAPABILITIES + " ORDER BY c.capability_id")]
                local = [(cap, *self._local(conn, principal_id, cap)) for cap in ids]
            allowed = [cap for cap, decision, needs in local
                       if self._delegate(decision, needs, principal_id, cap).allowed]
            with self.registry.store.snapshot() as conn:
                if self._policy_revision(conn) == revision:
                    return allowed
        return []

    def _audited(self, principal_id: str, checked: Decision, evaluate: Callable, *, request_id, operation,
                 expect: Binding | None, check: Callable | None, **audit_fields) -> Decision:
        try:
            with self.registry.store.transaction() as conn:
                revision = self._policy_revision(conn)
                final, _ = evaluate(conn, revision)
                if not checked.allowed:
                    final = Decision(False, checked.reason, revision)
                elif not final.allowed:
                    final = Decision(False, f"{CHANGED}: {final.reason}", revision)
                elif not same_authority(final.binding, checked.binding):
                    final = Decision(False, CHANGED, revision)
                if final.allowed and expect is not None and not same_authority(final.binding, expect):
                    final = Decision(False, CHANGED, revision)
                if final.allowed and check is not None:
                    try:
                        reason = check(conn)
                    except Exception:
                        reason = "authorization check failed"
                    if reason:
                        final = Decision(False, reason, revision)
                self.registry.audit.write(
                    conn, "invoke.authorize", principal_id=principal_id,
                    upstream_id=final.binding.upstream_id if final.binding else None,
                    outcome="allow" if final.allowed else "deny", policy_revision=revision,
                    reason=final.reason, request_id=request_id, operation=operation,
                    snapshot_id=final.binding.snapshot_id if final.binding else None, **audit_fields)
        except ValueError:
            raise
        except (sqlite3.Error, OSError):
            return Decision(False, "audit unavailable", checked.policy_revision)
        return final

    def authorize(self, principal_id: str, capability_id: str, request_id: str | None = None,
                  operation: str = "invoke", *, expect: Binding | None = None,
                  check: Callable[[sqlite3.Connection], str | None] | None = None) -> Decision:
        """Decide and commit the mandatory audit record atomically, before any upstream call.

        ``expect``: deny unless the decision has the same authority as this binding.
        ``check``: an additional condition evaluated in the same transaction; it
        returns a denial reason or None. If the audit record cannot be written, the
        call is denied.
        """
        with self.registry.store.snapshot() as conn:
            local, needs = self._local(conn, principal_id, capability_id)
        checked = self._delegate(local, needs, principal_id, capability_id)
        agent = parse_agent_id(capability_id)
        if agent is not None:
            # An agent-level call (4b): the same linearization and audit, recorded as
            # the agent target rather than as a capability.
            return self._audited(principal_id, checked,
                                 lambda conn, revision: self._evaluate_agent(conn, principal_id, agent, revision),
                                 request_id=request_id, operation=operation, expect=expect, check=check,
                                 target_kind="agent", target=agent)

        def evaluate(conn, revision):
            try:
                _, namespace, _ = parse_capability(capability_id)
            except CapabilityError:
                return Decision(False, "invalid capability", revision), False
            return self._evaluate_local(conn, principal_id, capability_id, namespace,
                                        self._upstream(conn, namespace), revision)

        # A malformed capability ID is caller input; it is not recorded verbatim.
        recorded = None if checked.reason == "invalid capability" else capability_id
        return self._audited(principal_id, checked, evaluate, request_id=request_id, operation=operation,
                             expect=expect, check=check, capability_id=recorded)

    def authorize_agent(self, principal_id: str, namespace: str, request_id: str | None = None,
                        operation: str = "agent.send", *, expect: Binding | None = None) -> Decision:
        """Authorize an agent-level A2A call, with the same linearization and audit as
        ``authorize``. Delegation contracts receive the agent ID ``a2a:<namespace>``.
        Dispatch (4b) goes through ``authorize`` with that agent ID, which is the same
        decision."""
        with self.registry.store.snapshot() as conn:
            local, needs = self._evaluate_agent(conn, principal_id, namespace, self._policy_revision(conn))
        checked = self._delegate(local, needs, principal_id, f"a2a:{namespace}")
        return self._audited(principal_id, checked,
                             lambda conn, revision: self._evaluate_agent(conn, principal_id, namespace, revision),
                             request_id=request_id, operation=operation, expect=expect, check=None,
                             target_kind="agent", target=namespace if isinstance(namespace, str) else None)
