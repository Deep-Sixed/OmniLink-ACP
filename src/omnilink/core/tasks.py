"""The generic task ledger (invariant 4): durable tasks with owners, a state machine
and an append-only event trail, for any adapter that supports ``Mode.TASK``.

- **Ownership.** Every task and context has an owner principal, taken from the
  authenticated caller. A task created in an existing context must have the same
  owner.
- **Operation-specific authorization, at the execution boundary.** ``send`` is an
  ordinary dispatched invocation. ``get``, ``subscribe``, ``continue`` and
  ``cancel`` are each authorized by one audited decision that checks, in the same
  transaction, that the actor is the owner or an operator granted that operation on
  that task *and* that current policy allows the actor the capability with the same
  authority (upstream ID and revision, capability revision and activation) the task
  was created under. ``continue`` is authorized again at the send boundary, after
  its guardrails. Nothing is returned to a caller (state, artifact or status) until
  a final check *after* the last await: delegation is asked first, then ownership,
  operator grant and local policy are re-read in one consistent snapshot. Unknown
  tasks and tasks the actor may not touch are refused with the same message.
- **One mutation at a time.** Each task has one durable fence (``task_claims``).
  ``continue`` takes it or is refused; ``cancel`` (including revocation cancels)
  may take it over from a continuation, which then never applies its late result.
  A continuation whose outcome is unknown keeps the fence, marked uncertain, so no
  further continuation can be sent until reconciliation resolves it.
- **Exclusive start-up reconciliation.** The first operation on a ledger instance
  runs ``reconcile`` before anything is served: fences left by other (dead)
  instances are cleared, tasks whose owner lost authority are cancelled, and every
  other open or uncertain task is checked with its adapter. The architecture runs
  one OmniLink instance per database.
- **Unique identities.** Every task stores the core-generated, unique request ID of
  its start (``Request.request_id``); a caller's own request ID is only a
  correlation value. Cancellation and recovery use the core ID.
- **References are checked.** An upstream reference is unique per upstream and can
  never change once recorded; an update for another reference, or an invalid state
  transition, is recorded and withheld, never released.
- **Revocation applies to running work.** Subscriptions are re-authorized at every
  update. ``enforce_revocations`` cancels open and uncertain tasks whose owner lost
  authority, recording them as abandoned unless the cancellation is confirmed. 3a-3
  must run it whenever the policy revision changes *and periodically*, because
  principal expiry and delegation change without a local revision.
- **Honest cancellation.** ``cancel_state`` records only what is known: requested,
  sent, unconfirmed, confirmed or unsupported. Only a confirmed cancellation moves a
  task to ``cancelled``.
- **Audit first, with one emergency exception.** Internal upstream actions record
  their intent in the mandatory audit log before contacting an upstream; a
  reconciliation query is never sent without it. The single exception is a
  revocation cancel: it targets an existing task at its original upstream revision,
  starts no new work, and only reduces upstream activity, so it is still attempted
  when the store is unavailable (audit, events and state). Each failed write is
  logged and counted (``persistence_failures``); the task stays open in the ledger,
  so the next sweep or start-up reconciliation retries and records it. It never
  reports a task as stopped without the upstream's confirmation.

The ledger stores metadata only. Arguments, artifacts and results are returned to
the caller and never stored.
"""
from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import uuid
from dataclasses import dataclass
from typing import Any, AsyncIterator, Iterable

from ..capabilities import AGENT_MESSAGE_SCHEMA, parse_agent_id
from ..identifiers import PRINCIPAL_ID
from .adapter import (Adapter, CancelResult, ContractError, Mode, NotSent, ProtocolStatus, Request,
                      Status, TaskState, TaskUpdate, Target, check_deadline, size_of, strict_loads, to_json)
from .audit import AuditLog, AuditUnavailable, now
from .dispatch import Denied, Dispatcher, StreamClosed, correlation, validate_against
from .model import Binding, canonical_json, same_authority

_log = logging.getLogger(__name__)
OPEN = frozenset({TaskState.SUBMITTED, TaskState.WORKING, TaskState.INPUT_REQUIRED})
TERMINAL = frozenset({TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED, TaskState.ABANDONED})
OPERATIONS = frozenset({"get", "subscribe", "continue", "cancel"})
NOT_PERMITTED = "task not found or not permitted"
RETENTION_DAYS = 30            # finished tasks' metadata is kept this long (the owner's decision, 4b)
BUSY = "another operation is in progress on the task"


def transition_allowed(current: TaskState, new: TaskState) -> bool:
    if current == new:
        return True
    if current in TERMINAL:
        return False
    if current in OPEN:
        return new != TaskState.SUBMITTED
    # UNCERTAIN: a later observation may resolve it.
    return new not in (TaskState.SUBMITTED, TaskState.UNCERTAIN)


@dataclass(frozen=True)
class TaskView:
    id: str
    owner_principal_id: str
    context_id: str | None
    capability_id: str
    state: TaskState
    cancel_state: str | None
    artifact_json: str | None = None
    status: ProtocolStatus | None = None


def _binding(row) -> Binding:
    # An agent-level task (4b) is bound to the agent's catalogue revision; it has no
    # single capability activation (stored as 0, which no capability ever has).
    agent = parse_agent_id(row["capability_id"]) is not None
    return Binding(row["upstream_id"], row["upstream_revision"], row["snapshot_id"], row["capability_revision"],
                   None if agent else row["capability_activation"])


class TaskLedger:
    def __init__(self, dispatcher: Dispatcher):
        self.d = dispatcher
        self.registry = dispatcher.registry
        self.store = dispatcher.registry.store
        self.limits = dispatcher.limits
        self.instance_id = uuid.uuid4().hex
        self.persistence_failures = 0
        self._started = False
        self._start_lock = asyncio.Lock()

    async def _ready(self) -> None:
        """Exclusive start-up reconciliation before the first operation is served."""
        if self._started:
            return
        async with self._start_lock:
            if not self._started:
                await self._reconcile()
                self._started = True

    # -- records ---------------------------------------------------------------------------

    @staticmethod
    def _event(conn, task_id: str, kind: str, state: str | None, principal_id: str | None, **detail: Any) -> None:
        conn.execute("INSERT INTO task_events (task_id, at, kind, state, principal_id, detail) VALUES (?,?,?,?,?,?)",
                     (task_id, now(), kind, state, principal_id, AuditLog._detail(detail)))

    @staticmethod
    def _view(row) -> TaskView:
        return TaskView(row["id"], row["owner_principal_id"], row["context_id"], row["capability_id"],
                        TaskState(row["state"]), row["cancel_state"])

    def _row(self, task_id: str):
        return self.store.query_one("SELECT * FROM tasks WHERE id = ?", (task_id,)) if isinstance(task_id, str) else None

    def events(self, task_id: str) -> list:
        return self.store.query("SELECT * FROM task_events WHERE task_id = ? ORDER BY id", (task_id,))

    def _check_update(self, update: Any, protocol: str) -> TaskUpdate:
        if not isinstance(update, TaskUpdate) or not isinstance(update.state, TaskState):
            raise ContractError("adapter returned no task update")
        ref = update.upstream_ref
        if ref is not None and (not isinstance(ref, str) or not 0 < len(ref) <= self.limits.max_ref_length
                                or size_of(ref) is None):
            raise ContractError("invalid upstream task reference")
        artifact = None
        if update.artifact_json is not None:
            artifact = to_json(strict_loads(update.artifact_json), self.limits.max_result_bytes, "artifact")
        status = None
        if update.status is not None:
            if not isinstance(update.status, ProtocolStatus):
                raise ContractError("invalid task status")
            status = update.status.checked(self.limits, protocol)
        return TaskUpdate(update.state, ref, artifact, status)

    def _apply(self, task_id: str, *, state: TaskState | None = None, upstream_ref: str | None = None,
               cancel_state: str | None = None, actor: str | None, kind: str, **detail: Any):
        """Apply a change in one transaction. Returns ``(row, accepted)``; an invalid
        transition or a reference mismatch is recorded, not applied. Store failures
        propagate."""
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            current = TaskState(row["state"])
            if state is not None and not transition_allowed(current, state):
                self._event(conn, task_id, "invalid_transition", str(current), actor, reason=f"{current} -> {state}")
                return row, False
            if upstream_ref is not None and row["upstream_ref"] not in (None, upstream_ref):
                self._event(conn, task_id, "invalid_reference", str(current), actor,
                            reason="the adapter reported another upstream task reference")
                return row, False
            if upstream_ref is not None and row["upstream_ref"] is None and conn.execute(
                    "SELECT 1 FROM tasks WHERE upstream_id = ? AND upstream_ref = ? AND id != ?",
                    (row["upstream_id"], upstream_ref, task_id)).fetchone() is not None:
                self._event(conn, task_id, "invalid_reference", str(current), actor,
                            reason="the upstream task reference belongs to another task")
                return row, False
            new_state = state or current
            conn.execute("UPDATE tasks SET state = ?, upstream_ref = COALESCE(?, upstream_ref),"
                         " cancel_state = COALESCE(?, cancel_state), updated_at = ? WHERE id = ?",
                         (str(new_state), upstream_ref, cancel_state, now(), task_id))
            self._event(conn, task_id, kind, str(new_state), actor, cancel=cancel_state, **detail)
            return conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone(), True

    def _best_effort(self, write, what: str):
        """A store write that must not prevent a safety-only cancellation."""
        try:
            return write()
        except (sqlite3.Error, OSError, AuditUnavailable):
            self.persistence_failures += 1
            _log.error("store unavailable while recording %s; it will be retried", what)
            return None

    # -- routing for existing tasks ----------------------------------------------------------

    def _target(self, row) -> tuple[Adapter, Target, str] | None:
        """The adapter and target a task was created against, or None if that upstream
        revision no longer exists (its destination may have changed): such a target is
        never contacted."""
        agent = parse_agent_id(row["capability_id"]) is not None
        with self.store.snapshot() as conn:
            up = conn.execute("SELECT * FROM upstreams WHERE id = ?", (row["upstream_id"],)).fetchone()
            cap = None if agent else conn.execute(
                "SELECT * FROM capabilities WHERE snapshot_id = ? AND capability_id = ?",
                (row["snapshot_id"], row["capability_id"])).fetchone()
        if up is None or up["state"] != "active" or up["revision"] != row["upstream_revision"]:
            return None
        if agent:
            # An agent-level task (4b) is addressed to the agent itself; its input is
            # one A2A message.
            if up["protocol"] != "a2a":
                return None
            cap = {"name": "", "input_schema": canonical_json(AGENT_MESSAGE_SCHEMA)}
        elif cap is None:
            return None
        adapter = self.d.adapters.get(up["protocol"])
        if adapter is None:
            return None
        target = Target(up["id"], up["revision"], up["protocol"], up["namespace"], cap["name"],
                        up["destination"], up["credential_ref"], up["flags"])
        return adapter, target, cap["input_schema"]

    async def _call(self, make, timeout: float | None = None):
        return await self.d.contained(make, self.limits.task_call_timeout if timeout is None else timeout)

    # -- authorization ---------------------------------------------------------------------------

    @staticmethod
    def _operator_may(conn, task_id: str, principal_id: str, operation: str) -> bool:
        row = conn.execute("SELECT operations FROM task_operators WHERE task_id = ? AND principal_id = ?",
                           (task_id, principal_id)).fetchone()
        return row is not None and operation in json.loads(row["operations"])

    def _permission_check(self, actor: str, task_id: str, operation: str):
        def check(conn) -> str | None:
            row = conn.execute("SELECT owner_principal_id FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if row is None or not (actor == row[0] or self._operator_may(conn, task_id, actor, operation)):
                return NOT_PERMITTED
            return None
        return check

    def _deadline(self) -> float:
        return self.d.clock() + self.limits.task_call_timeout

    async def _authorize(self, actor: str, task_id: str, operation: str, correlation_id: str | None = None,
                         deadline: float | None = None, check=None):
        """One audited decision: ownership or operator grant, and policy with the task's
        authority, checked in the same transaction, within the operation's deadline.
        ``check(conn)``, if given, is a caller's further condition in that transaction
        (a front end's credential re-check, 4b-2)."""
        row = self._row(task_id)
        request_id = uuid.uuid4().hex
        decision = None
        if row is not None and isinstance(actor, str):
            permission = self._permission_check(actor, row["id"], operation)

            def combined(conn):
                return permission(conn) or (check(conn) if check is not None else None)

            decision = await self.d.evaluate(
                self.d.evaluator.authorize, actor, row["capability_id"], request_id, f"task.{operation}",
                expect=_binding(row), check=combined, deadline=deadline or self._deadline())
        if decision is None or not decision.allowed:
            self.d.audit("task.denied", None, actor if isinstance(actor, str) else "?", None, request_id,
                         operation=operation, task_id=task_id if isinstance(task_id, str) else None,
                         correlation=correlation(correlation_id))
            raise Denied(NOT_PERMITTED)
        return row

    async def _permitted_now(self, actor: str, row, operation: str, deadline: float | None = None) -> bool:
        """The final check before anything is released: delegation first (off the event
        loop, within the deadline), then ownership or operator grant and local policy in
        one snapshot, and the deadline itself."""
        deadline = deadline or self._deadline()
        decision = await self.d.evaluate(self.d.evaluator.decide, actor, row["capability_id"], deadline=deadline)
        if decision is None or not decision.allowed or not same_authority(decision.binding, _binding(row)):
            return False
        with self.store.snapshot() as conn:
            if self._permission_check(actor, row["id"], operation)(conn) is not None:
                return False
            local, _ = self.d.evaluator._local(conn, actor, row["capability_id"])
        return local.allowed and same_authority(local.binding, _binding(row)) and self.d.clock() < deadline

    async def _release(self, actor: str, row, operation: str, update: TaskUpdate | None = None,
                       accepted: bool = False, deadline: float | None = None,
                       state: TaskState | None = None) -> TaskView:
        """What the caller may see, on every path (success, failure or uncertainty): the
        ledger state (or ``state`` when the ledger could not record it), plus the update's
        artifact and status if the update was accepted and the post-invoke guardrails
        release them. Released only after a final check that follows every await."""
        view = self._view(row)
        deadline = deadline or self._deadline()
        artifact = status = None
        if update is not None and accepted:
            r = Request(actor, row["capability_id"], _binding(row), None, Mode.TASK, "null", uuid.uuid4().hex,
                        deadline=min(deadline, self.d.clock() + self.limits.hook_timeout))
            if update.artifact_json is not None:
                artifact = await self.d.post_hooks(r, update.artifact_json, None, "artifact",
                                                   self.limits.max_result_bytes)
            if update.status is not None:
                status = await self.d.release_status(r, update.status, "task_status")
        if not await self._permitted_now(actor, row, operation, deadline):
            raise Denied(NOT_PERMITTED)
        return TaskView(view.id, view.owner_principal_id, view.context_id, view.capability_id, state or view.state,
                        view.cancel_state, artifact, status)

    # -- the mutation fence ------------------------------------------------------------------------

    def _claim(self, task_id: str, operation: str, claim_id: str) -> str | None:
        """Take the task's fence. A cancellation may take it over from a continuation,
        from an operation whose outcome is uncertain, or from any fence left by another
        (dead, under the single-instance rule) ledger instance; it returns the superseded
        claim ID. Anything else that finds the fence held is BUSY: a second cancellation
        while one is in progress, and any continuation while the fence is held."""
        with self.store.transaction() as conn:
            held = conn.execute("SELECT * FROM task_claims WHERE task_id = ?", (task_id,)).fetchone()
            if held is None:
                conn.execute("INSERT INTO task_claims (task_id, operation, claim_id, instance_id, state, claimed_at)"
                             " VALUES (?,?,?,?, 'active', ?)", (task_id, operation, claim_id, self.instance_id, now()))
                return None
            if operation == "cancel" and (held["operation"] == "continue" or held["state"] == "uncertain"
                                          or held["instance_id"] != self.instance_id):
                conn.execute("UPDATE task_claims SET operation = 'cancel', claim_id = ?, instance_id = ?,"
                             " state = 'active', claimed_at = ? WHERE task_id = ?",
                             (claim_id, self.instance_id, now(), task_id))
                self._event(conn, task_id, "claim_superseded", None, None, operation=held["operation"])
                return held["claim_id"]
        raise Denied(BUSY)

    def _fence_to_cancel(self, task_id: str, claim_id: str) -> bool:
        """Atomically turn this operation's continuation fence into a cancellation in
        progress. False if the fence was already taken over."""
        with self.store.transaction() as conn:
            return conn.execute("UPDATE task_claims SET operation = 'cancel', claimed_at = ?"
                                " WHERE task_id = ? AND claim_id = ? AND instance_id = ?",
                                (now(), task_id, claim_id, self.instance_id)).rowcount == 1

    def _report_by(self, deadline: float) -> float:
        """The window for reporting an outcome the operation's own deadline did not
        leave time for (an uncertain or failed call): at most ``hook_timeout`` more."""
        return max(deadline, self.d.clock() + self.limits.hook_timeout)

    def _holds(self, task_id: str, claim_id: str) -> bool:
        row = self.store.query_one("SELECT claim_id FROM task_claims WHERE task_id = ?", (task_id,))
        return row is not None and row[0] == claim_id

    def _unclaim(self, task_id: str, claim_id: str, uncertain: bool = False) -> None:
        """Release the fence if this operation still holds it; an operation with an
        unknown outcome keeps it, marked uncertain, until reconciliation."""
        def write():
            with self.store.transaction() as conn:
                if uncertain:
                    conn.execute("UPDATE task_claims SET state = 'uncertain' WHERE task_id = ? AND claim_id = ?",
                                 (task_id, claim_id))
                else:
                    conn.execute("DELETE FROM task_claims WHERE task_id = ? AND claim_id = ?", (task_id, claim_id))
        self._best_effort(write, "a task fence")

    def _intent(self, kind: str, row, reason: str) -> bool:
        """Record the mandatory audit intent of an internal upstream action."""
        try:
            self.registry.audit.record(kind, principal_id=row["owner_principal_id"],
                                       capability_id=row["capability_id"], upstream_id=row["upstream_id"],
                                       task_id=row["id"], reason=reason)
            return True
        except AuditUnavailable:
            self.persistence_failures += 1
            _log.error("audit unavailable before %s", kind)
            return False

    # -- operations ------------------------------------------------------------------------------

    async def send(self, principal_id: str, capability_id: str, arguments: Any, *,
                   context_id: str | None = None, check=None, **options: Any) -> TaskView:
        """Create a task: an ordinary dispatched invocation in ``Mode.TASK``. ``check(conn)``,
        if given, runs inside the final audited authorization at the send boundary (a
        front end's credential re-check)."""
        await self._ready()
        if context_id is not None and (not isinstance(context_id, str) or not 0 < len(context_id) <= 128):
            raise ContractError("invalid context ID")
        prepared = await self.d.prepare(principal_id, capability_id, arguments, mode=Mode.TASK,
                                        operation="task.send", **options)
        r = prepared.request
        task_id = uuid.uuid4().hex
        try:
            self._create(task_id, principal_id, context_id, capability_id, r)
        except Denied as exc:
            self.d.audit("invoke.denied", r.target.upstream_id, principal_id, capability_id, r.request_id,
                         reason=exc.reason, mode=str(Mode.TASK))
            raise
        try:
            await self.d.confirm(prepared, check=check, operation="task.dispatch")
        except Denied:
            self._apply(task_id, state=TaskState.FAILED, actor=principal_id, kind="start_failed", reason="not_sent")
            raise
        return await self._start(prepared, task_id, principal_id)

    def _create(self, task_id, principal_id, context_id, capability_id, r: Request) -> None:
        stamp = now()
        with self.store.transaction() as conn:
            if context_id is not None:
                owner = conn.execute("SELECT owner_principal_id FROM contexts WHERE id = ?", (context_id,)).fetchone()
                if owner is None:
                    conn.execute("INSERT INTO contexts (id, owner_principal_id, created_at) VALUES (?,?,?)",
                                 (context_id, principal_id, stamp))
                elif owner[0] != principal_id:
                    raise Denied("context belongs to another principal")
            b = r.binding
            conn.execute(
                "INSERT INTO tasks (id, owner_principal_id, context_id, capability_id, upstream_id, upstream_revision,"
                " snapshot_id, capability_revision, capability_activation, request_id, state, idempotency_key,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, principal_id, context_id, capability_id, b.upstream_id, b.upstream_revision,
                 b.snapshot_id, b.capability_revision, 0 if b.activation is None else b.activation, r.request_id,
                 str(TaskState.SUBMITTED),
                 r.idempotency_key, stamp, stamp))
            self._event(conn, task_id, "created", str(TaskState.SUBMITTED), principal_id, request_id=r.request_id,
                        correlation=correlation(r.correlation_id))

    async def _start(self, prepared, task_id: str, principal_id: str) -> TaskView:
        r = prepared.request
        protocol = r.target.protocol
        try:
            update = self._check_update(await self._call(lambda: prepared.adapter.start_task(r),
                                                         self.d.remaining(r)), protocol)
        except NotSent:
            row, _ = self._apply(task_id, state=TaskState.FAILED, actor=principal_id, kind="start_failed",
                                 reason="not_sent")
            return await self._release(principal_id, row, "get", deadline=self._report_by(r.deadline))
        except asyncio.CancelledError:
            cancel = await self.d.cancel(prepared)
            self._apply(task_id, state=TaskState.UNCERTAIN, actor=principal_id, kind="start_uncertain",
                        reason=f"caller cancelled; cancellation {cancel}")
            raise
        except Exception as exc:
            cancel = await self.d.cancel(prepared) if isinstance(exc, TimeoutError) else None
            row, _ = self._apply(task_id, state=TaskState.UNCERTAIN, actor=principal_id, kind="start_uncertain",
                                 reason=f"timeout; cancellation {cancel}" if cancel else "adapter error")
            return await self._release(principal_id, row, "get", deadline=self._report_by(r.deadline))
        try:
            row, accepted = self._apply(task_id, state=update.state, upstream_ref=update.upstream_ref,
                                        actor=principal_id, kind="started")
        except Exception:
            # The upstream acted but the ledger could not record it. The task keeps its
            # start request ID, so reconcile can recover it (find_task) or mark it uncertain.
            self.persistence_failures += 1
            _log.error("task start could not be recorded; reconcile will recover it")
            return await self._release(principal_id, self._row(task_id), "get", state=TaskState.UNCERTAIN,
                                       deadline=self._report_by(r.deadline))
        if not accepted:
            self._apply(task_id, state=TaskState.UNCERTAIN, actor=principal_id, kind="start_uncertain",
                        reason="invalid upstream reference")
            row = self._row(task_id)
        return await self._release(principal_id, row, "get", update, accepted, deadline=self._report_by(r.deadline))

    async def get(self, actor: str, task_id: str, refresh: bool = True) -> TaskView:
        """One deadline covers the whole operation: authorization, the status call and
        the release (with the reporting window for an outcome already obtained)."""
        await self._ready()
        deadline = self._deadline()
        row = await self._authorize(actor, task_id, "get", deadline=deadline)
        routed = self._target(row)
        if refresh and TaskState(row["state"]) not in TERMINAL and row["upstream_ref"] is not None and routed:
            adapter, target, _ = routed
            try:
                update = self._check_update(await self._call(lambda: adapter.task_status(target, row["upstream_ref"]),
                                                             deadline - self.d.clock()), target.protocol)
            except asyncio.CancelledError:
                raise
            except Exception:
                update = None   # the ledger state stands; nothing new is known
            if update is not None:
                row, accepted = self._apply(task_id, state=update.state, upstream_ref=update.upstream_ref,
                                            actor=actor, kind="status")
                return await self._release(actor, row, "get", update, accepted, deadline=self._report_by(deadline))
        return await self._release(actor, self._row(task_id), "get", deadline=self._report_by(deadline))

    async def continue_task(self, actor: str, task_id: str, arguments: Any, request_id: str | None = None,
                            deadline: float | None = None, check=None) -> TaskView:
        """Send input to a task waiting for it. ``request_id`` is the caller's
        correlation ID; the continuation's own execution ID is generated. ``check``
        joins the send boundary's authorization (see ``send``)."""
        await self._ready()
        deadline = check_deadline(deadline if deadline is not None else
                                  self.d.clock() + self.limits.task_call_timeout, self.d.clock(), self.limits)
        row = await self._authorize(actor, task_id, "continue", request_id, deadline)
        if TaskState(row["state"]) != TaskState.INPUT_REQUIRED or row["upstream_ref"] is None:
            raise Denied("task is not waiting for input")
        routed = self._target(row)
        if routed is None:
            raise Denied("upstream changed after authorization")
        adapter, target, input_schema = routed
        execution_id = uuid.uuid4().hex
        arguments_json = to_json(arguments, self.limits.max_argument_bytes, "arguments")
        validate_against(input_schema, arguments_json, "arguments")
        self._claim(task_id, "continue", execution_id)
        uncertain = False
        try:
            draft = Request(actor, row["capability_id"], _binding(row), target, Mode.TASK, arguments_json,
                            execution_id, deadline=deadline, correlation_id=request_id)
            arguments_json = await self.d.pre_hooks(draft, arguments_json, input_schema, "arguments",
                                                    self.limits.max_argument_bytes)
            # The send boundary: ownership, operator grant and policy again, after guardrails.
            row = await self._authorize(actor, task_id, "continue", request_id, deadline, check=check)
            if TaskState(row["state"]) != TaskState.INPUT_REQUIRED or not self._holds(task_id, execution_id):
                raise Denied("task is not waiting for input")
            request = Request(actor, row["capability_id"], _binding(row), target, Mode.TASK, arguments_json,
                              execution_id, deadline=deadline, correlation_id=request_id)
            try:
                update = await self._call(lambda: adapter.continue_task(request, row["upstream_ref"]),
                                          deadline - self.d.clock())
                update = self._check_update(update, target.protocol)
            except NotSent:
                return await self._release(actor, self._row(task_id), "continue", deadline=deadline)
            except BaseException as exc:
                if not self._holds(task_id, execution_id):
                    # A cancellation took the fence while this continuation was in flight:
                    # it owns the task now. Record nothing else and send nothing more.
                    self._best_effort(lambda: self._apply(task_id, actor=actor, kind="continue_superseded",
                                                          request_id=execution_id), "a superseded continuation")
                    if isinstance(exc, asyncio.CancelledError):
                        raise
                    return await self._release(actor, self._row(task_id), "continue", deadline=deadline)
                # Unknown outcome: the upstream may have taken the input. The fence becomes
                # a cancellation in progress *before* anything is sent, so a concurrent
                # cancel or revocation is refused (BUSY) instead of sending a second one,
                # and it stays held, uncertain, unless the cancellation is confirmed and
                # recorded.
                uncertain = True
                if not self._fence_to_cancel(task_id, execution_id):
                    if isinstance(exc, asyncio.CancelledError):
                        raise
                    return await self._release(actor, self._row(task_id), "continue", deadline=self._report_by(deadline))
                cancel = await self.d.cancel_at(adapter, target, execution_id, row["upstream_ref"])
                state = TaskState.CANCELLED if cancel == CancelResult.CONFIRMED else TaskState.UNCERTAIN
                reason = "caller cancelled" if isinstance(exc, asyncio.CancelledError) else \
                    "timeout" if isinstance(exc, TimeoutError) else "adapter error"
                current = self._row(task_id)
                if self._holds(task_id, execution_id):
                    recorded = self._best_effort(lambda: self._apply(
                        task_id, state=state, cancel_state=str(cancel), actor=actor, kind="continue_uncertain",
                        reason=reason, request_id=execution_id), "an uncertain continuation")
                    if recorded is not None:
                        current = recorded[0]
                        uncertain = state == TaskState.UNCERTAIN
                if isinstance(exc, asyncio.CancelledError):
                    raise
                return await self._release(actor, current, "continue", deadline=self._report_by(deadline))
            if not self._holds(task_id, execution_id):
                # A cancellation took the fence while this continuation was in flight.
                self._apply(task_id, actor=actor, kind="continue_superseded", request_id=execution_id)
                return await self._release(actor, self._row(task_id), "continue", deadline=deadline)
            row, accepted = self._apply(task_id, state=update.state, upstream_ref=update.upstream_ref, actor=actor,
                                        kind="continued", request_id=execution_id)
            return await self._release(actor, row, "continue", update, accepted, deadline=deadline)
        finally:
            self._unclaim(task_id, execution_id, uncertain=uncertain)

    async def subscribe(self, actor: str, task_id: str) -> AsyncIterator[TaskView]:
        """Authorized before this returns, and again when the first update is
        requested; every update is released only after a final check."""
        await self._ready()
        row = await self._authorize(actor, task_id, "subscribe")
        if row["upstream_ref"] is None:
            raise Denied("task has no upstream reference")
        if self._target(row) is None:
            raise Denied("upstream changed after authorization")
        return self._updates(actor, task_id)

    async def _updates(self, actor: str, task_id: str) -> AsyncIterator[TaskView]:
        deadline = self.d.clock() + self.limits.subscription_timeout
        row = await self._authorize(actor, task_id, "subscribe", deadline=deadline)   # deferred start: never stale
        routed = self._target(row)
        if routed is None:
            raise Denied("upstream changed after authorization")
        adapter, target, _ = routed
        source = None
        count = total = 0
        failure: StreamClosed | None = None
        try:
            try:
                source = adapter.subscribe_task(target, row["upstream_ref"])
            except Exception:
                failure = StreamClosed(Status.UNCERTAIN, "subscription failed")
            while failure is None:
                remaining = deadline - self.d.clock()
                try:
                    more, update = await self._call(lambda: self.d._next(source),
                                                    min(self.limits.task_call_timeout, remaining))
                except asyncio.CancelledError:
                    raise
                except TimeoutError:
                    failure = StreamClosed(Status.UNCERTAIN, "subscription budget exhausted"
                                           if remaining <= self.limits.task_call_timeout else "subscription failed")
                    break
                except Exception:
                    failure = StreamClosed(Status.UNCERTAIN, "subscription failed")
                    break
                if not more:
                    break
                count += 1
                try:
                    update = self._check_update(update, target.protocol)
                except (ContractError, ValueError, TypeError):
                    failure = StreamClosed(Status.UNCERTAIN, "adapter contract violation")
                    break
                if count > self.limits.max_events or \
                        total + (size_of(update.artifact_json or "") or 0) > self.limits.max_stream_bytes:
                    failure = StreamClosed(Status.UNCERTAIN, "subscription limits exceeded")
                    break
                if not await self._permitted_now(actor, row, "subscribe", deadline):
                    failure = StreamClosed(Status.UNCERTAIN, "authorization revoked")
                    self.d.audit("task.subscription_closed", row["upstream_id"], actor, row["capability_id"],
                                 uuid.uuid4().hex, task_id=task_id, reason="authorization revoked")
                    break
                current, accepted = self._apply(task_id, state=update.state, upstream_ref=update.upstream_ref,
                                                actor=actor, kind="update")
                if not accepted:
                    continue          # recorded, never released
                try:
                    view = await self._release(actor, current, "subscribe", update, accepted, deadline=deadline)
                except Denied:
                    failure = StreamClosed(Status.UNCERTAIN, "authorization revoked"
                                           if self.d.clock() < deadline else "subscription budget exhausted")
                    break
                # Count what is actually released (after guardrails), status included.
                # The status counts whole: protocol, code, message and detail.
                total += (size_of(view.artifact_json or "") or 0) + (size_of(
                    view.status.protocol + view.status.code + view.status.message + (view.status.detail_json or ""))
                    or 0 if view.status else 0)
                if total > self.limits.max_stream_bytes:
                    failure = StreamClosed(Status.UNCERTAIN, "subscription limits exceeded")
                    break
                if self.d.clock() >= deadline:
                    failure = StreamClosed(Status.UNCERTAIN, "subscription budget exhausted")
                    break
                yield view
                if TaskState(current["state"]) in TERMINAL:
                    break
        finally:
            if source is not None and getattr(source, "aclose", None) is not None:
                try:
                    await self.d.contained(source.aclose, self.limits.cancel_timeout)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass
        if failure is not None:
            raise failure

    async def cancel(self, actor: str, task_id: str) -> TaskView:
        await self._ready()
        deadline = self._deadline()
        row = await self._authorize(actor, task_id, "cancel", deadline=deadline)
        if TaskState(row["state"]) in TERMINAL:
            return await self._release(actor, row, "cancel", deadline=deadline)
        claim_id = uuid.uuid4().hex
        self._claim(task_id, "cancel", claim_id)
        unresolved = True
        try:
            current = await self._cancel(row, actor, "cancel")
            unresolved = TaskState(current["state"]) != TaskState.CANCELLED and \
                current["cancel_state"] != str(CancelResult.UNSUPPORTED)
        finally:
            # An unconfirmed cancellation keeps the fence, marked uncertain, so no
            # continuation is sent while the upstream may still be stopping.
            self._unclaim(task_id, claim_id, uncertain=unresolved)
        return await self._release(actor, current, "cancel", deadline=self._report_by(deadline))

    async def _cancel(self, row, actor: str | None, kind: str, best_effort: bool = False, **detail: Any):
        """Cancel at the task's own upstream revision only. With ``best_effort`` (the
        revocation emergency path), store failures never prevent the attempt."""
        task_id = row["id"]

        def write(**fields):
            return lambda: self._apply(task_id, actor=actor, **fields)

        if best_effort:
            self._best_effort(write(cancel_state="requested", kind=f"{kind}_requested", **detail), "a cancel request")
        else:
            self._apply(task_id, cancel_state="requested", actor=actor, kind=f"{kind}_requested", **detail)
        routed = self._target(row)
        if routed is None:
            result = CancelResult.UNSUPPORTED
        else:
            adapter, target, _ = routed
            result = await self.d.cancel_at(adapter, target, row["request_id"], row["upstream_ref"])
        state = TaskState.CANCELLED if result == CancelResult.CONFIRMED else None
        fields = dict(state=state, cancel_state=str(result), kind=kind, **detail)
        if best_effort:
            outcome = self._best_effort(write(**fields), "a cancel result")
            return outcome[0] if outcome else None
        current, _ = self._apply(task_id, actor=actor, **fields)
        return current

    # -- administration (trusted, like registry methods; 3b exposes them) ----------------------------

    def grant_operator(self, task_id: str, principal_id: str, operations: Iterable[str]) -> None:
        operations = sorted(set(operations))
        if not operations or not set(operations) <= OPERATIONS:
            raise ValueError("operations must be a non-empty subset of get, subscribe, continue, cancel")
        if not isinstance(principal_id, str) or not PRINCIPAL_ID.fullmatch(principal_id):
            raise ValueError("invalid principal ID")
        with self.store.transaction() as conn:
            if conn.execute("SELECT 1 FROM tasks WHERE id = ?", (task_id,)).fetchone() is None:
                raise ValueError("unknown task")
            if conn.execute("SELECT 1 FROM principals WHERE id = ?", (principal_id,)).fetchone() is None:
                raise ValueError("unknown principal")
            conn.execute("INSERT INTO task_operators (task_id, principal_id, operations, granted_at) VALUES (?,?,?,?)"
                         " ON CONFLICT (task_id, principal_id) DO UPDATE SET operations = excluded.operations,"
                         " granted_at = excluded.granted_at",
                         (task_id, principal_id, json.dumps(operations), now()))
            self._event(conn, task_id, "operator_granted", None, principal_id, operation=",".join(operations))
            self.registry.audit.write(conn, "task.operator_granted", principal_id=principal_id,
                                      task_id=task_id, operation=",".join(operations))

    def revoke_operator(self, task_id: str, principal_id: str) -> None:
        with self.store.transaction() as conn:
            if not conn.execute("DELETE FROM task_operators WHERE task_id = ? AND principal_id = ?",
                                (task_id, principal_id)).rowcount:
                raise ValueError("no such operator grant")
            self._event(conn, task_id, "operator_revoked", None, principal_id)
            self.registry.audit.write(conn, "task.operator_revoked", principal_id=principal_id, task_id=task_id)

    def purge(self, retention_days: int = RETENTION_DAYS) -> int:
        """Delete the ledger metadata of tasks that finished more than
        ``retention_days`` ago (the owner's 30-day decision, 4b): their events,
        operator grants and the task rows, then contexts left without a task. A task
        still holding a fence is kept. The database itself refuses deleting the events
        of any other task (schema 6). Audited with the count; returns it."""
        if not isinstance(retention_days, int) or retention_days < RETENTION_DAYS:
            raise ValueError(f"retention is at least {RETENTION_DAYS} days")
        with self.store.transaction() as conn:
            ids = [r[0] for r in conn.execute(
                "SELECT id FROM tasks WHERE state IN ('completed', 'failed', 'cancelled', 'abandoned')"
                " AND datetime(updated_at) < datetime('now', ?)"
                " AND NOT EXISTS (SELECT 1 FROM task_claims c WHERE c.task_id = tasks.id)",
                (f"-{retention_days} days",))]
            for task_id in ids:
                conn.execute("DELETE FROM task_events WHERE task_id = ?", (task_id,))
                conn.execute("DELETE FROM task_operators WHERE task_id = ?", (task_id,))
                conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
            conn.execute("DELETE FROM contexts WHERE NOT EXISTS (SELECT 1 FROM tasks t WHERE t.context_id = contexts.id)")
            if ids:
                self.registry.audit.write(conn, "task.purged", count=len(ids))
        return len(ids)

    async def enforce_revocations(self) -> list[str]:
        """Cancel open and uncertain tasks whose owner lost authority; record them as
        abandoned where the cancellation is not confirmed. Returns the affected IDs.
        3a-3 must run this on every policy revision change and periodically."""
        await self._ready()
        return await self._enforce()

    async def _enforce(self) -> list[str]:
        affected = []
        # Off the event loop: a periodic sweep must not wait for another thread's
        # transaction (the store's lock) on the loop thread.
        rows = await asyncio.to_thread(
            self.store.query, "SELECT * FROM tasks WHERE state IN ('submitted', 'working', 'input_required', 'uncertain')")
        for row in rows:
            if await self.d.still_authorized(row["owner_principal_id"], row["capability_id"], _binding(row)):
                continue
            if await self._revocation_cancel(row):
                affected.append(row["id"])
        return affected

    async def _revocation_cancel(self, row) -> bool:
        """The emergency path: best effort against store failures, never against
        another live cancellation of the same task."""
        claim_id = uuid.uuid4().hex
        try:
            claimed = self._best_effort(lambda: self._claim(row["id"], "cancel", claim_id) or True, "a task fence")
        except Denied:
            return False      # a cancellation is already in progress
        self._intent("task.cancel_intent", row, "authorization revoked")
        current = await self._cancel(row, None, "revocation_cancel", best_effort=True, reason="authorization revoked")
        if current is not None and TaskState(current["state"]) != TaskState.CANCELLED:
            self._best_effort(lambda: self._apply(row["id"], state=TaskState.ABANDONED, actor=None, kind="abandoned",
                                                  reason="authorization revoked"), "an abandoned task")
        if claimed:
            self._unclaim(row["id"], claim_id)
        return True

    async def reconcile(self) -> list[str]:
        """Start-up reconciliation (runs automatically before the first operation)."""
        async with self._start_lock:
            touched = await self._reconcile()
            self._started = True
            return touched

    def _clear_stale_fence(self, task_id: str, why: str) -> None:
        """Remove a fence left by another instance once its task's outcome is known."""
        with self.store.transaction() as conn:
            held = conn.execute("SELECT operation FROM task_claims WHERE task_id = ? AND instance_id != ?",
                                (task_id, self.instance_id)).fetchone()
            if held is not None:
                conn.execute("DELETE FROM task_claims WHERE task_id = ? AND instance_id != ?",
                             (task_id, self.instance_id))
                self._event(conn, task_id, "claim_cleared", None, None, operation=held["operation"], reason=why)

    async def _reconcile(self) -> list[str]:
        """Fences left by other instances are kept until their task is terminal; a
        cancellation may take them over.
        This relies on the single-instance rule: 3a-3 must hold an exclusive lock on the
        database before serving, so another instance's fences belong to a dead process."""
        touched = list(await self._enforce())
        rows = self.store.query(
            "SELECT * FROM tasks WHERE state IN ('submitted', 'working', 'input_required', 'uncertain')")
        for row in rows:
            if row["id"] in touched:
                continue
            state = TaskState(row["state"])
            routed = self._target(row)
            if routed is None:
                if state in OPEN:
                    self._apply(row["id"], state=TaskState.UNCERTAIN, actor=None, kind="reconciled",
                                reason="target unavailable")
                    touched.append(row["id"])
                continue
            adapter, target, _ = routed
            # Policy may have changed during the sweep: check the owner again first.
            if not await self.d.still_authorized(row["owner_principal_id"], row["capability_id"], _binding(row)):
                if await self._revocation_cancel(row):
                    touched.append(row["id"])
                continue
            if not self._intent("task.reconcile_intent", row, "start-up reconciliation"):
                continue      # never contact an upstream without the mandatory audit record
            try:
                if row["upstream_ref"] is None:
                    found = await self._call(lambda: adapter.find_task(target, row["request_id"]))
                    update = None if found is None else self._check_update(found, target.protocol)
                else:
                    update = self._check_update(await self._call(lambda: adapter.task_status(target, row["upstream_ref"])),
                                                target.protocol)
            except asyncio.CancelledError:
                raise
            except Exception:
                update = None
            if update is None:
                if state in OPEN:
                    self._apply(row["id"], state=TaskState.UNCERTAIN, actor=None, kind="reconciled",
                                reason="status unavailable" if row["upstream_ref"] else "start not confirmed")
                    touched.append(row["id"])
                continue
            current, accepted = self._apply(row["id"], state=update.state, upstream_ref=update.upstream_ref,
                                            actor=None, kind="reconciled")
            # Only a terminal outcome proves an interrupted mutation can no longer act: a
            # non-terminal status may be the state from before it. Otherwise the fence is
            # kept, and the task can only be cancelled (which may take the fence over).
            if accepted and TaskState(current["state"]) in TERMINAL:
                self._clear_stale_fence(row["id"], "task is terminal")
            touched.append(row["id"])
        for stale in self.store.query(
                "SELECT c.task_id FROM task_claims c JOIN tasks t ON t.id = c.task_id"
                " WHERE c.instance_id != ? AND t.state IN ('completed', 'failed', 'cancelled', 'abandoned')",
                (self.instance_id,)):
            self._clear_stale_fence(stale["task_id"], "task is terminal")
        return touched
