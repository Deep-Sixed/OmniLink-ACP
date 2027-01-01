"""The core invocation pipeline: identity -> policy -> guardrails -> routing -> audit.

For every call the dispatcher:

1. validates the caller's input against the contract budgets (arguments, binary
   parts, allowlisted metadata, deadline, idempotency key); every call gets a
   finite deadline (``Limits.default_deadline`` when the caller gives none);
2. authorizes it with ``Evaluator.authorize`` (decision and audit in one
   transaction), so nothing below runs for an unauthorized caller;
3. resolves the target from the decision's **binding** in the *current* catalogue
   (upstream ID and revision, capability revision and activation), never from the
   capability name;
4. validates the arguments against the capability's input schema and runs the
   pre-invoke guardrails; replaced arguments are validated again;
5. **confirms at the send boundary** (``confirm``): a second audited
   authorization that must have the same authority as the first, followed by a
   fresh resolution of the target, with no await between it and the adapter call.
   This is the linearization point: a change committed before it denies the call;
   a change committed after it reaches work already in flight, which streams handle
   at their next event and tasks through revocation sweeps;
6. calls the adapter for the protocol of the bound upstream within the deadline,
   inside a containment that stops waiting for an adapter that ignores cancellation;
7. classifies the outcome (an adapter error, timeout or caller cancellation after
   sending is ``UNCERTAIN``), validates it (types, sizes, the output schema), runs
   the post-invoke guardrails over every caller-visible payload (results, errors,
   stream events of every kind) and records the outcome in the audit log, using
   only the core's own enumerated reasons.

Streams are pulled one event at a time (backpressure), bounded in count, event size
and total size after guardrails, checked for order (nothing after ``END``; only
trailers before it once a trailer was seen), and re-authorized at every event
boundary. A stream is completed exactly when its ``END`` event has been delivered.
Input streams are validated in the same way (kind, JSON, order, size, aggregate,
pre-invoke guardrails); an invalid input stops the call and cancels the upstream.

**A caller that goes away.** A call that reached the send boundary always records its
outcome. Some callers (the MCP server, through an anyio cancel scope) cancel the task
again at every await until it ends, so the bounded cleanup after a cancellation runs in
a shielded scope; a further ``task.cancel()`` can still cut it short, and the outcome is
then recorded with the cancellation unconfirmed. ``stop`` does the same for the calls in
flight when the gateway stops, before the audit log closes.
"""
from __future__ import annotations

import asyncio
import functools
import hashlib
import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, AsyncIterator, Awaitable, Callable, Iterable, Mapping

import anyio
import jsonschema
import referencing
import referencing.exceptions

from .adapter import (ALLOWED_METADATA, INTERNAL_PROTOCOL, Adapter, BinaryPart, CancelResult, ContractError,
                      Event, EventKind, Features, Limits, Mode, NotSent, ProtocolStatus, Request, Result,
                      Status, Target, check_deadline, size_of, strict_loads, to_json)
from .audit import AuditUnavailable
from .hooks import STAGE_ORDER, Action, Hook, HookContext, HookVerdict, Stage
from .model import Binding, canonical_json, same_authority
from .policy import Evaluator
from .registry import CURRENT_CAPABILITIES, agent_catalogue
from ..capabilities import AGENT_MESSAGE_SCHEMA, parse_agent_id

_log = logging.getLogger(__name__)
MAX_REQUEST_ID = 128
MAX_IDEMPOTENCY_KEY = 256
MAX_SCHEMA_BYTES = 64 << 10
ERROR_SCHEMA = canonical_json({"type": "object", "required": ["message"], "additionalProperties": False,
                               "properties": {"protocol": {"type": "string"}, "code": {"type": "string"},
                                              "message": {"type": "string"}, "detail": {}}})
# Modes in which a declared output schema has no defined meaning (a schema describes
# one result, not each stream event or task artifact): such capabilities are refused
# in these modes rather than validated against the wrong thing.
NO_OUTPUT_SCHEMA_MODES = frozenset({Mode.SERVER_STREAM, Mode.BIDI_STREAM, Mode.TASK})


def correlation(value: str | None) -> str | None:
    """Caller-supplied correlation IDs are recorded only as a short hash."""
    return None if value is None else hashlib.sha256(value.encode()).hexdigest()[:16]

__all__ = ["Denied", "Dispatcher", "Prepared", "StreamClosed", "same_authority", "validate_against"]


# The reason of a call refused by bounded admission (5c-1): the gateway is busy,
# not the caller unauthorized, so front ends tell the client to retry.
CAPACITY = "too many calls in flight"


class Denied(Exception):
    """The call was refused before reaching the upstream."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

    @property
    def busy(self) -> bool:
        return self.reason == CAPACITY


class StreamClosed(Exception):
    """A stream ended without a valid ``END`` event."""

    def __init__(self, status: Status, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


class InputRejected(Exception):
    """Raised into an adapter that reads an input stream the core refused."""


def _refuse_retrieval(uri: str):
    # Remote (and any unregistered) $ref is never fetched.
    raise referencing.exceptions.NoSuchResource(ref=uri)


_REGISTRY = referencing.Registry(retrieve=_refuse_retrieval)


@functools.lru_cache(maxsize=1024)
def _validator(schema_json: str):
    if len(schema_json.encode()) > MAX_SCHEMA_BYTES:
        raise jsonschema.SchemaError("schema too large")
    schema = json.loads(schema_json)
    cls = jsonschema.validators.validator_for(schema, default=jsonschema.Draft202012Validator)
    cls.check_schema(schema)
    return cls(schema, registry=_REGISTRY)   # no format checker; no retrieval


def validate_against(schema_json: str | None, payload_json: str, what: str) -> None:
    if schema_json is None:
        return
    try:
        validator = _validator(schema_json)
    except Exception as exc:
        raise Denied("invalid capability schema") from exc
    try:
        error = next(validator.iter_errors(json.loads(payload_json)), None)
    except Exception as exc:  # for example an unresolvable $ref: fail closed
        raise Denied("invalid capability schema") from exc
    if error is not None:
        raise Denied(f"{what} do not match the capability schema")


@dataclass(frozen=True)
class Prepared:
    request: Request
    adapter: Adapter
    features: Features
    input_schema: str
    output_schema: str | None


def _consume(task: asyncio.Task) -> None:
    if not task.cancelled():
        task.exception()


class Dispatcher:
    def __init__(self, evaluator: Evaluator, adapters: Mapping[str, Adapter], hooks: Iterable[Hook] = (),
                 limits: Limits = Limits(), clock: Callable[[], float] = time.monotonic):
        self.evaluator = evaluator
        self.registry = evaluator.registry
        self.adapters = dict(adapters)
        self._in_flight = 0
        self._per_principal: dict[str, int] = {}
        # Calls at or past the send boundary whose outcome is not recorded yet, each with
        # its task (None for a stream, which belongs to its consumer).
        self._open: dict[int, tuple[Prepared, asyncio.Task | None]] = {}
        self._stopping = False
        hooks = list(hooks)
        for hook in hooks:
            Stage(hook.stage)
        self.hooks = hooks
        self.limits = limits
        self.clock = clock
        self.abandoned = 0      # adapter calls that ignored cancellation (observable for tests and 5c)
        self.audit_failures = 0  # outcome records that could not be written (operational signal)

    # -- containment ------------------------------------------------------------------------

    async def contained(self, make: Callable[[], Awaitable[Any]], timeout: float | None) -> Any:
        """Run ``make()`` in its own task and stop waiting after ``timeout``. A call
        that ignores cancellation is abandoned after ``abandon_grace`` (cooperative
        asyncio cannot stop it; hard containment is a separate process, 5a/5c)."""
        if timeout is not None and timeout <= 0:
            raise TimeoutError        # never launch work with no budget left
        task = asyncio.ensure_future(make())
        try:
            done, _ = await asyncio.wait({task}, timeout=None if timeout is None else max(timeout, 0))
        except asyncio.CancelledError:
            await self._stop(task)
            raise
        if task in done:
            return task.result()
        await self._stop(task)
        raise TimeoutError

    async def _stop(self, task: asyncio.Task) -> None:
        task.cancel()
        with anyio.CancelScope(shield=True):
            done, _ = await asyncio.wait({task}, timeout=self.limits.abandon_grace)
        if task in done:
            _consume(task)
        else:
            self.abandoned += 1
            task.add_done_callback(_consume)
            _log.error("an adapter call ignored cancellation and was abandoned")

    def remaining(self, request: Request) -> float:
        return request.deadline - self.clock()

    # -- input validation -------------------------------------------------------------------

    def _metadata(self, metadata: Mapping[str, str] | None) -> tuple[tuple[str, str], ...]:
        items = []
        for key, value in (metadata or {}).items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ContractError("metadata keys and values must be strings")
            key = key.lower()
            if key not in ALLOWED_METADATA:
                continue  # never forwarded: credentials, hop-by-hop headers and anything else
            if len(value) > self.limits.max_metadata_value or any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
                raise ContractError(f"invalid metadata value for {key}")
            items.append((key, value))
        if len(items) > self.limits.max_metadata_entries:
            raise ContractError("too many metadata entries")
        return tuple(sorted(items))

    def _parts(self, parts: Iterable[BinaryPart]) -> tuple[BinaryPart, ...]:
        parts = tuple(parts)
        if len(parts) > self.limits.max_parts:
            raise ContractError("too many binary parts")
        if any(not isinstance(p, BinaryPart) for p in parts):
            raise ContractError("binary parts must be BinaryPart")
        if any(p.size > self.limits.max_part_bytes for p in parts) or \
                sum(p.size for p in parts) > self.limits.max_total_part_bytes:
            raise ContractError("binary parts exceed their budget")
        return parts

    # -- authorization and routing ---------------------------------------------------------------

    def resolve(self, binding: Binding, capability_id: str) -> tuple[Target, str, str | None]:
        """The target of exactly this binding, in the *current* catalogue. For an agent
        ID (4b) the target is the agent itself, bound to its whole current catalogue,
        and its input is one A2A message."""
        agent = parse_agent_id(capability_id)
        if agent is not None:
            return self._resolve_agent(binding, agent)
        with self.registry.store.snapshot() as conn:
            up = conn.execute("SELECT * FROM upstreams WHERE id = ?", (binding.upstream_id,)).fetchone()
            if up is None or up["state"] != "active" or not up["enabled"] or up["revision"] != binding.upstream_revision:
                raise Denied("upstream changed after authorization")
            cap = conn.execute(CURRENT_CAPABILITIES + " AND u.id = ? AND c.capability_id = ?",
                               (up["id"], capability_id)).fetchone()
            if cap is None or (cap["revision"], cap["activation"]) != \
                    (binding.capability_revision, binding.activation):
                raise Denied("capability changed after authorization")
            target = Target(up["id"], up["revision"], up["protocol"], up["namespace"], cap["name"],
                            up["destination"], up["credential_ref"], up["flags"])
            return target, cap["input_schema"], cap["output_schema"]

    def _resolve_agent(self, binding: Binding, namespace: str) -> tuple[Target, str, str | None]:
        with self.registry.store.snapshot() as conn:
            up = conn.execute("SELECT * FROM upstreams WHERE id = ?", (binding.upstream_id,)).fetchone()
            if (up is None or up["state"] != "active" or not up["enabled"] or up["protocol"] != "a2a"
                    or up["namespace"] != namespace or up["revision"] != binding.upstream_revision):
                raise Denied("upstream changed after authorization")
            catalogue = agent_catalogue(conn, up["id"])
            if catalogue is None or catalogue[1] != binding.capability_revision:
                raise Denied("agent changed after authorization")
            target = Target(up["id"], up["revision"], up["protocol"], up["namespace"], "", up["destination"],
                            up["credential_ref"], up["flags"])
            return target, canonical_json(AGENT_MESSAGE_SCHEMA), None

    def audit(self, kind: str, upstream_id: str | None, principal_id: str, capability_id: str | None,
              request_id: str, **detail: Any) -> None:
        try:
            self.registry.audit.record(kind, principal_id=principal_id, capability_id=capability_id,
                                       upstream_id=upstream_id, request_id=request_id, **detail)
        except AuditUnavailable:
            # The call was already authorized and audited before it was sent; a failure to
            # record its outcome must not hide the outcome from the caller. It is surfaced
            # as an operational signal instead.
            self.audit_failures += 1
            _log.error("audit unavailable while recording %s", kind)

    async def prepare(self, principal_id: str, capability_id: str, arguments: Any, *, mode: Mode,
                      parts: Iterable[BinaryPart] = (), metadata: Mapping[str, str] | None = None,
                      deadline: float | None = None, request_id: str | None = None,
                      idempotency_key: str | None = None, operation: str | None = None) -> Prepared:
        """Validate, authorize, resolve and run the pre-invoke guardrails. Nothing is
        sent; call ``confirm`` immediately before sending. Raises ``Denied``.

        ``request_id`` is the caller's correlation ID: it is kept on the request and
        recorded only as a hash. The request ID the core uses for audit, cancellation
        and recovery is always generated here and unique."""
        correlation_id = request_id
        if correlation_id is not None and (not isinstance(correlation_id, str)
                                           or not 0 < len(correlation_id) <= MAX_REQUEST_ID):
            raise ContractError("invalid request ID")
        request_id = uuid.uuid4().hex
        if idempotency_key is not None and (not isinstance(idempotency_key, str)
                                            or not 0 < len(idempotency_key) <= MAX_IDEMPOTENCY_KEY):
            raise ContractError("invalid idempotency key")
        deadline = check_deadline(deadline, self.clock(), self.limits)
        mode = Mode(mode)
        arguments_json = to_json(arguments, self.limits.max_argument_bytes, "arguments")
        meta = self._metadata(metadata)
        parts = self._parts(parts)

        decision = await self.evaluate(self.evaluator.authorize, principal_id, capability_id, request_id,
                                       operation or f"invoke.{mode}", deadline=deadline)
        if decision is None:
            raise Denied("authorization exceeded the deadline")
        if not decision.allowed:
            raise Denied(decision.reason)
        try:
            target, input_schema, output_schema = self.resolve(decision.binding, capability_id)
            if mode in NO_OUTPUT_SCHEMA_MODES and output_schema is not None:
                raise Denied(f"the capability's output schema has no defined meaning for {mode}")
            adapter = self.adapters.get(target.protocol)
            if adapter is None:
                raise Denied("no adapter for the upstream's protocol")
            features = adapter.features(target)
            if not isinstance(features, Features) or mode not in features.modes:
                raise Denied(f"{mode} is not supported for this capability")
            validate_against(input_schema, arguments_json, "arguments")
            request = Request(principal_id, capability_id, decision.binding, target, mode, arguments_json,
                              request_id, parts, meta, deadline, idempotency_key, correlation_id, input_schema)
            arguments_json = await self.pre_hooks(request, arguments_json, input_schema, "arguments",
                                                  self.limits.max_argument_bytes)
        except Denied as exc:
            self.audit("invoke.denied", None, principal_id, capability_id, request_id, reason=exc.reason,
                       mode=str(mode), correlation=correlation(correlation_id))
            raise
        request = Request(principal_id, capability_id, decision.binding, target, mode, arguments_json,
                          request_id, parts, meta, deadline, idempotency_key, correlation_id, input_schema)
        return Prepared(request, adapter, features, input_schema, output_schema)

    async def confirm(self, prepared: Prepared, check: Callable | None = None, operation: str = "dispatch") -> None:
        """The send boundary: re-authorize (audited) with the same authority, then resolve
        the target again. The audited decision is the linearization point. Callers hand
        the call to the adapter with no further await in the core after this returns; the
        adapter task is created then and starts when the event loop next runs it, so work
        already committed to at this point may complete after a later change.

        The decision is made in a thread, which neither a cancellation nor the deadline
        stops. It is told, so that it records no dispatch once the call was given up."""
        r = prepared.request
        abandoned = threading.Event()
        try:
            decision = await self.evaluate(self.evaluator.authorize, r.principal_id, r.capability_id, r.request_id,
                                           operation, expect=r.binding, check=check, abandoned=abandoned.is_set,
                                           deadline=r.deadline)
        except asyncio.CancelledError:
            abandoned.set()
            raise
        if decision is None:
            abandoned.set()
            raise Denied("authorization exceeded the deadline")
        if not decision.allowed:
            raise Denied(decision.reason)
        target, _, _ = self.resolve(decision.binding, r.capability_id)
        if target != r.target:
            raise Denied("upstream changed after authorization")

    async def evaluate(self, fn: Callable, *args: Any, deadline: float | None = None, **kwargs: Any) -> Any:
        """Run an evaluator call off the event loop, within what is left of ``deadline``.
        None if the budget ran out (the caller must then deny); the worker thread is
        not waited for (the evaluator bounds its own delegation checks)."""
        budget = None if deadline is None else deadline - self.clock()
        try:
            return await self.contained(lambda: asyncio.to_thread(fn, *args, **kwargs), budget)
        except TimeoutError:
            return None

    async def still_authorized(self, principal_id: str, capability_id: str, binding: Binding,
                               deadline: float | None = None) -> bool:
        """Re-authorization at a message boundary (local checks cached; delegation and
        local state rechecked), off the event loop and within ``deadline``."""
        decision = await self.evaluate(self.evaluator.decide, principal_id, capability_id, deadline=deadline)
        return decision is not None and decision.allowed and same_authority(decision.binding, binding)

    # -- guardrails ---------------------------------------------------------------------------------

    async def _run_hook(self, hook: Hook, context: HookContext, budget: float) -> HookVerdict | None:
        """The hook's verdict, or None if the hook failed (raised, timed out, returned
        something else, or replaced a payload at a stage that may not)."""
        try:
            verdict = await self.contained(lambda: hook(context), min(self.limits.hook_timeout, budget))
            if not isinstance(verdict, HookVerdict) or not isinstance(verdict.action, Action):
                raise ContractError("hook returned no verdict")
            if verdict.action == Action.REPLACE:
                if context.stage not in (Stage.PRE_INVOKE, Stage.POST_INVOKE):
                    raise ContractError("replacement is not allowed at this stage")
                strict_loads(verdict.replacement_json)
            return verdict
        except asyncio.CancelledError:
            raise
        except Exception:
            self.audit("hook.failed", None, context.principal_id, context.capability_id, context.request_id,
                       hook=str(getattr(hook, "name", "?")), stage=str(context.stage),
                       reason="mandatory" if getattr(hook, "mandatory", True) else "optional")
            return None

    def _context(self, r: Request, stage: Stage, payload_json: str, kind: str) -> HookContext:
        return HookContext(stage, r.principal_id, r.capability_id, r.binding, r.request_id, str(r.mode),
                           payload_json, kind)

    async def pre_hooks(self, r: Request, payload_json: str, schema: str | None, kind: str, limit: int) -> str:
        """Pre-invoke stages in order; raises ``Denied``. Replacements are bounded and
        validated against ``schema``."""
        for stage in STAGE_ORDER:
            for hook in (h for h in self.hooks if h.stage == stage):
                verdict = await self._run_hook(hook, self._context(r, stage, payload_json, kind), self.remaining(r))
                if verdict is None:
                    if getattr(hook, "mandatory", True):
                        raise Denied(f"mandatory guardrail {hook.name} failed")
                    continue
                if verdict.action == Action.DENY:
                    raise Denied(f"denied by guardrail {hook.name}")
                if verdict.action == Action.REPLACE:
                    try:
                        payload_json = to_json(strict_loads(verdict.replacement_json), limit, "replacement")
                    except ContractError as exc:
                        raise Denied(f"guardrail {hook.name} replacement exceeds its budget") from exc
                    validate_against(schema, payload_json, f"replaced {kind}")
        return payload_json

    async def post_hooks(self, r: Request, payload_json: str, schema: str | None, kind: str,
                         limit: int) -> str | None:
        """Post-invoke guardrails over any caller-visible payload; None means withheld.
        A replacement that exceeds the budget or breaks the schema is not applied (a
        mandatory hook then withholds the payload)."""
        for hook in (h for h in self.hooks if h.stage == Stage.POST_INVOKE):
            verdict = await self._run_hook(hook, self._context(r, Stage.POST_INVOKE, payload_json, kind),
                                           self.remaining(r))
            if verdict is None:
                if getattr(hook, "mandatory", True):
                    return None
                continue
            if verdict.action == Action.DENY:
                return None
            if verdict.action == Action.REPLACE:
                try:
                    candidate = to_json(strict_loads(verdict.replacement_json), limit, "replacement")
                    validate_against(schema, candidate, f"replaced {kind}")
                except (ContractError, Denied):
                    if getattr(hook, "mandatory", True):
                        return None
                    continue
                payload_json = candidate
        return payload_json

    # -- outcomes -------------------------------------------------------------------------------------

    async def cancel(self, prepared: Prepared, upstream_ref: str | None = None) -> CancelResult:
        r = prepared.request
        return await self.cancel_at(prepared.adapter, r.target, r.request_id, upstream_ref)

    async def cancel_at(self, adapter: Adapter, target: Target, request_id: str,
                        upstream_ref: str | None = None) -> CancelResult:
        """The one core cancellation operation, bounded by ``Limits.cancel_timeout``.
        Anything but an explicit result from the adapter is ``UNCONFIRMED``."""
        try:
            with anyio.CancelScope(shield=True):
                result = await self.contained(lambda: adapter.cancel(target, request_id, upstream_ref),
                                              self.limits.cancel_timeout)
            return CancelResult(result)
        except asyncio.CancelledError:
            raise
        except Exception:
            return CancelResult.UNCONFIRMED

    def _check_result(self, result: Any, protocol: str) -> Result:
        """A validated copy of an adapter's result. The adapter's own ``reason`` text is
        never kept (it is not trusted for audit or callers)."""
        if not isinstance(result, Result) or not isinstance(result.status, Status) \
                or (result.error is not None and not isinstance(result.error, ProtocolStatus)):
            return Result(Status.UNCERTAIN, reason="adapter contract violation")
        try:
            error = result.error.checked(self.limits, protocol) if result.error is not None else None
        except (ContractError, ValueError, TypeError):
            return Result(Status.UNCERTAIN, reason="adapter contract violation")
        if result.status != Status.COMPLETED or result.value_json is None:
            return Result(result.status, None, error)
        try:
            value_json = canonical_json(strict_loads(result.value_json))
        except (TypeError, ValueError):
            return Result(Status.UNCERTAIN, reason="adapter contract violation")
        if len(value_json.encode()) > self.limits.max_result_bytes:
            return Result(Status.FAILED, None, ProtocolStatus("omnilink", "result_too_large"), "result too large")
        return Result(Status.COMPLETED, value_json, error)

    async def guarded(self, prepared: Prepared, make: Callable[[], Awaitable[Any]]) -> Result:
        """Call the adapter within the deadline and classify the outcome."""
        remaining = self.remaining(prepared.request)
        if remaining <= 0:
            return Result(Status.FAILED, None, ProtocolStatus("omnilink", "deadline_exceeded"), "not_sent")
        try:
            result = await self.contained(make, remaining)
        except NotSent as exc:
            status = exc.status if isinstance(exc.status, ProtocolStatus) else None
            try:
                status = status.checked(self.limits, prepared.request.target.protocol) if status \
                    else ProtocolStatus("omnilink", "not_sent")
            except (ContractError, ValueError, TypeError):
                status = ProtocolStatus("omnilink", "not_sent")
            return Result(Status.FAILED, None, status, "not_sent")
        except TimeoutError:
            return await self._cancelled(prepared, "deadline exceeded")
        except asyncio.CancelledError:
            cancel = CancelResult.UNCONFIRMED
            try:
                cancel = await self.cancel(prepared)
            finally:
                self.record(prepared, Result(Status.UNCERTAIN, reason=f"{self._why()}; cancellation {cancel}"))
            raise
        except Exception:
            return Result(Status.UNCERTAIN, reason="adapter error")
        return self._check_result(result, prepared.request.target.protocol)

    async def _cancelled(self, prepared: Prepared, why: str, confirmed: Status = Status.UNCERTAIN) -> Result:
        """Cancel a call the core gave up on; the outcome, for ``finish`` to record,
        with the status ``confirmed`` if the upstream confirmed it. If the caller goes
        away meanwhile it is recorded here."""
        try:
            cancel = await self.cancel(prepared)
        except asyncio.CancelledError:
            self.record(prepared, Result(Status.UNCERTAIN,
                                         reason=f"{why}; cancellation {CancelResult.UNCONFIRMED}"))
            raise
        return Result(confirmed if cancel == CancelResult.CONFIRMED else Status.UNCERTAIN,
                      reason=f"{why}; cancellation {cancel}")

    def _undelivered(self, prepared: Prepared, result: Result) -> None:
        """Record an outcome whose caller went away before it could be delivered."""
        reason = f"{self._why()} before delivery"
        self.record(prepared, Result(result.status, reason=f"{result.reason}; {reason}" if result.reason else reason))

    async def _send_boundary(self, prepared: Prepared, check: Callable | None) -> None:
        """``confirm``; a caller that goes away during it leaves a record that nothing
        was sent, since the authorization may already be in the audit log."""
        if self._stopping:
            raise Denied("the gateway is stopping")
        task = asyncio.current_task() if prepared.request.mode in (Mode.UNARY, Mode.CLIENT_STREAM) else None
        self._open[id(prepared)] = (prepared, task)
        try:
            await self.confirm(prepared, check=check)
        except asyncio.CancelledError:
            self.record(prepared, Result(Status.CANCELLED, reason=f"{self._why()}; not_sent"))
            raise
        except BaseException:
            self._open.pop(id(prepared), None)
            raise

    def _why(self) -> str:
        return "gateway stopping" if self._stopping else "caller cancelled"

    async def stop(self, timeout: float) -> None:
        """Send nothing more, cancel the calls in flight and wait, at most ``timeout``,
        for their outcomes; then record what is left as uncertain. Called while the
        audit log is still open."""
        self._stopping = True
        calls = {task for _, task in self._open.values() if task not in (None, asyncio.current_task())}
        for task in calls:
            task.cancel()
        if calls:
            await asyncio.wait(calls, timeout=timeout)
        for prepared, _ in list(self._open.values()):
            self.record(prepared, Result(Status.UNCERTAIN,
                                         reason=f"gateway stopping; cancellation {CancelResult.UNCONFIRMED}"))

    def record(self, prepared: Prepared, result: Result) -> None:
        """The outcome of a call that reached the send boundary, once."""
        if self._open.pop(id(prepared), None) is None:
            return                    # already recorded by ``stop``
        r = prepared.request
        self.audit("invoke.result", r.target.upstream_id, r.principal_id, r.capability_id, r.request_id,
                   status=str(result.status), reason=result.reason or None, mode=str(r.mode),
                   snapshot_id=r.binding.snapshot_id)

    async def finish(self, prepared: Prepared, result: Result) -> Result:
        """Output validation and post-invoke guardrails, then the audit record."""
        r = prepared.request
        obtained = result
        try:
            if result.status == Status.COMPLETED and result.value_json is not None:
                try:
                    validate_against(prepared.output_schema, result.value_json, "result")
                    value = await self.post_hooks(r, result.value_json, prepared.output_schema, "result",
                                                  self.limits.max_result_bytes)
                    result = Result(Status.COMPLETED, value, result.error) if value is not None else \
                        Result(Status.FAILED, None, ProtocolStatus("omnilink", "result_withheld"), "result withheld by guardrail")
                except Denied:
                    result = Result(Status.FAILED, None, ProtocolStatus("omnilink", "output_invalid"),
                                    "result does not match the output schema")
            if result.error is not None and result.error.protocol != INTERNAL_PROTOCOL:
                result = Result(result.status, result.value_json, await self.release_status(r, result.error),
                                result.reason)
        except asyncio.CancelledError:
            self._undelivered(prepared, obtained)
            raise
        self.record(prepared, result)
        return result

    async def release_status(self, r: Request, status: ProtocolStatus, kind: str = "error") -> ProtocolStatus:
        """Post-invoke guardrails over a protocol status (message and detail); the
        protocol and code are preserved, never rewritten."""
        payload = canonical_json({"protocol": status.protocol, "code": status.code, "message": status.message,
                                  "detail": strict_loads(status.detail_json) if status.detail_json else None})
        released = await self.post_hooks(r, payload, ERROR_SCHEMA, kind,
                                         self.limits.max_status_detail_bytes + self.limits.max_status_message + 64)
        if released is None:
            return ProtocolStatus("omnilink", "error_withheld")
        value = strict_loads(released)
        if value.get("protocol", status.protocol) != status.protocol or value.get("code", status.code) != status.code:
            return ProtocolStatus("omnilink", "error_withheld")      # protocol and code are never rewritten
        detail = value.get("detail")
        try:
            return ProtocolStatus(status.protocol, status.code, value["message"],
                                  None if detail is None else canonical_json(detail)).checked(self.limits, status.protocol)
        except (ContractError, ValueError, TypeError):
            return ProtocolStatus("omnilink", "error_withheld")

    # -- interaction modes ------------------------------------------------------------------------------

    async def call(self, principal_id: str, capability_id: str, arguments: Any, *, check: Callable | None = None,
                   **options: Any) -> Result:
        """A unary call. Raises ``Denied`` if refused before reaching the upstream.

        ``check(conn)`` is the caller's own condition for the send boundary: it runs
        inside the audited authorization of ``confirm`` and denies by returning a
        reason (a front end binds its serving state and the caller's credential)."""
        prepared = await self.prepare(principal_id, capability_id, arguments, mode=Mode.UNARY, **options)
        self._admit(prepared)
        try:
            await self._send_boundary(prepared, check)
            result = await self.guarded(prepared, lambda: prepared.adapter.unary(prepared.request))
            return await self.finish(prepared, result)
        finally:
            self._release(prepared)

    def _admit(self, prepared: Prepared) -> None:
        """Bounded admission (5c-1): refuse, before anything is sent, a call over the
        in-flight limits (in total or for its principal). Nothing waits in a queue."""
        principal = prepared.request.principal_id
        if self._in_flight >= self.limits.max_in_flight or \
                self._per_principal.get(principal, 0) >= self.limits.max_in_flight_per_principal:
            self.audit("invoke.denied", None, principal, prepared.request.capability_id,
                       prepared.request.request_id, reason=CAPACITY, mode=str(prepared.request.mode))
            raise Denied(CAPACITY)
        self._in_flight += 1
        self._per_principal[principal] = self._per_principal.get(principal, 0) + 1

    def _release(self, prepared: Prepared) -> None:
        principal = prepared.request.principal_id
        self._in_flight -= 1
        left = self._per_principal.get(principal, 1) - 1
        if left > 0:
            self._per_principal[principal] = left
        else:
            self._per_principal.pop(principal, None)

    async def client_stream(self, principal_id: str, capability_id: str, arguments: Any,
                            inputs: AsyncIterator[Event], *, check: Callable | None = None, **options: Any) -> Result:
        prepared = await self.prepare(principal_id, capability_id, arguments, mode=Mode.CLIENT_STREAM, **options)
        state: dict[str, str] = {}
        wrapped = self._inputs(prepared, inputs, state)
        self._admit(prepared)
        result = None
        try:
            await self._send_boundary(prepared, check)
            result = await self.guarded(prepared, lambda: prepared.adapter.client_stream(prepared.request, wrapped))
        finally:
            self._release(prepared)
            try:
                await self._close(wrapped)
            except asyncio.CancelledError:
                if result is not None:
                    self._undelivered(prepared, result)
                raise
        if "error" in state:
            result = await self._cancelled(prepared, state["error"], confirmed=Status.CANCELLED)
        return await self.finish(prepared, result)

    async def stream(self, principal_id: str, capability_id: str, arguments: Any, *,
                     inputs: AsyncIterator[Event] | None = None, check: Callable | None = None,
                     **options: Any) -> AsyncIterator[Event]:
        """Server (or, with ``inputs``, bidirectional) streaming. Authorization and
        guardrails run before this returns; the send boundary is confirmed again when
        the first event is requested, so a stream started later is never stale.
        ``check(conn)`` is the caller's own condition for that send boundary, as for
        ``call``."""
        mode = Mode.SERVER_STREAM if inputs is None else Mode.BIDI_STREAM
        prepared = await self.prepare(principal_id, capability_id, arguments, mode=mode, **options)
        return self._events(prepared, inputs, check)

    async def _inputs(self, prepared: Prepared, inputs: AsyncIterator[Event], state: dict) -> AsyncIterator[Event]:
        """The caller's input stream as the adapter sees it: every event is checked for
        kind (``data`` or ``end``), strict JSON, order and size, run through the
        pre-invoke guardrails, counted against the aggregate budget *after* any
        replacement, and authorized again immediately before it is handed over. A
        refused input raises ``InputRejected`` into the adapter."""
        r, count, total, ended = prepared.request, 0, 0, False
        iterator = aiter(inputs)

        def refuse(reason: str):
            state["error"] = reason
            raise InputRejected(reason)

        try:
            while True:
                try:
                    event = await anext(iterator)
                except StopAsyncIteration:
                    return
                except asyncio.CancelledError:
                    raise
                except Exception:
                    refuse("input stream failed")
                count += 1
                if ended:
                    refuse("input after end")
                if not isinstance(event, Event) or event.kind not in (EventKind.DATA, EventKind.END):
                    refuse("invalid input event")
                size = size_of(event.payload_json)
                try:
                    payload = strict_loads(event.payload_json)
                except ContractError:
                    refuse("invalid input event")
                if event.kind == EventKind.END and payload is not None:
                    refuse("invalid input event")
                if count > self.limits.max_events or size is None or size > self.limits.max_event_bytes:
                    refuse("input stream violated its limits")
                if not await self.still_authorized(r.principal_id, r.capability_id, r.binding, r.deadline):
                    refuse("authorization revoked")
                if event.kind == EventKind.DATA:
                    try:
                        event = Event(EventKind.DATA, await self.pre_hooks(
                            r, event.payload_json, None, "input", self.limits.max_event_bytes))
                    except Denied:
                        refuse("input denied by guardrail")
                total += size_of(event.payload_json)
                if total > self.limits.max_stream_bytes:
                    refuse("input stream violated its limits")
                # The guardrails awaited: authorize again at the hand-over itself, in time.
                if not await self.still_authorized(r.principal_id, r.capability_id, r.binding, r.deadline):
                    refuse("authorization revoked")
                if self.remaining(r) <= 0:
                    refuse("deadline exceeded")
                ended = event.kind == EventKind.END
                yield event
        finally:
            await self._close(iterator)

    def _check_event(self, event: Any, count: int, trailer_seen: bool) -> str | None:
        if not isinstance(event, Event) or not isinstance(event.kind, EventKind):
            return "adapter contract violation"
        size = size_of(event.payload_json)
        try:
            payload = strict_loads(event.payload_json)
        except ContractError:
            return "adapter contract violation"
        if size is None:
            return "adapter contract violation"
        if event.kind == EventKind.END and payload is not None:
            return "adapter contract violation"       # END carries no payload
        if trailer_seen and event.kind not in (EventKind.TRAILER, EventKind.END):
            return "event after trailer"
        if count > self.limits.max_events:
            return "too many events"
        if size > self.limits.max_event_bytes:
            return "stream size limit exceeded"
        return None

    @staticmethod
    async def _next(source: AsyncIterator[Any]) -> tuple[bool, Any]:
        try:
            return True, await anext(source)
        except StopAsyncIteration:
            return False, None

    async def _events(self, prepared: Prepared, inputs: AsyncIterator[Event] | None,
                      check: Callable | None = None) -> AsyncIterator[Event]:
        r = prepared.request
        self._admit(prepared)
        try:
            await self._send_boundary(prepared, check)    # the send boundary, at the first request for an event
        except BaseException:
            self._release(prepared)
            raise
        inner = self._stream_events(prepared, inputs)
        try:
            async for event in inner:
                yield event
        finally:
            # Closed here, at once: the stream's own cleanup (cancellation included)
            # never waits for garbage collection.
            try:
                await inner.aclose()
            finally:
                self._release(prepared)

    async def _stream_events(self, prepared: Prepared, inputs: AsyncIterator[Event] | None) -> AsyncIterator[Event]:
        r = prepared.request
        state: dict[str, str] = {}
        source = wrapped = None
        count = total = 0
        trailer_seen = ended = False
        failure: StreamClosed | None = None
        reason = "closed by caller"
        try:
            if self.remaining(r) <= 0:
                failure = StreamClosed(Status.FAILED, "deadline exceeded before sending")
            else:
                try:
                    if inputs is None:
                        source = prepared.adapter.server_stream(r)
                    else:
                        wrapped = self._inputs(prepared, inputs, state)
                        source = prepared.adapter.bidi_stream(r, wrapped)
                except Exception:
                    reason = "adapter error"
                    failure = StreamClosed(Status.UNCERTAIN, reason)
            while failure is None:
                try:
                    more, event = await self.contained(lambda: self._next(source), self.remaining(r))
                except TimeoutError:
                    reason = "deadline exceeded"
                    break
                except NotSent:
                    if count == 0:
                        failure = StreamClosed(Status.FAILED, "not_sent")
                        break
                    reason = "adapter error"
                    break
                except asyncio.CancelledError:
                    raise
                except Exception:
                    reason = state.get("error", "adapter error")
                    break
                if not more:
                    reason = state.get("error", "stream ended without an end event")
                    break
                if "error" in state:
                    reason = state["error"]
                    break
                problem = self._check_event(event, count + 1, trailer_seen)
                if problem:
                    reason = problem
                    break
                count += 1
                if not await self.still_authorized(r.principal_id, r.capability_id, r.binding, r.deadline):
                    reason = "authorization revoked"
                    break
                payload = await self.post_hooks(r, event.payload_json, None, f"event:{event.kind}",
                                                self.limits.max_event_bytes)
                if payload is None or (event.kind == EventKind.END and payload != "null"):
                    reason = "event withheld by guardrail"
                    break
                total += size_of(payload)
                if total > self.limits.max_stream_bytes:
                    reason = "stream size limit exceeded"
                    break
                # The guardrails awaited: authorize again at the release itself, in time.
                if not await self.still_authorized(r.principal_id, r.capability_id, r.binding, r.deadline):
                    reason = "authorization revoked" if self.remaining(r) > 0 else "deadline exceeded"
                    break
                if self.remaining(r) <= 0:
                    reason = "deadline exceeded"
                    break
                event = Event(event.kind, payload)
                trailer_seen = trailer_seen or event.kind == EventKind.TRAILER
                ended = event.kind == EventKind.END     # completed once END is handed over
                reason = "closed by caller"
                yield event
                if ended:
                    break
            if not ended and failure is None:
                failure = StreamClosed(Status.UNCERTAIN, reason)
        finally:
            not_sent = failure is not None and failure.status == Status.FAILED
            cancel = CancelResult.UNCONFIRMED
            try:
                if source is not None:
                    await self._close(source)
                if wrapped is not None:
                    await self._close(wrapped)
                if not ended and not not_sent:
                    cancel = await self.cancel(prepared)
            finally:
                if ended:
                    self.record(prepared, Result(Status.COMPLETED))
                elif not_sent:
                    self.record(prepared, Result(Status.FAILED, reason=failure.reason))
                else:
                    why = failure.reason if failure else reason
                    status = Status.CANCELLED if cancel == CancelResult.CONFIRMED else Status.UNCERTAIN
                    if failure is not None:
                        failure = StreamClosed(status, f"{why}; cancellation {cancel}")
                    self.record(prepared, Result(status, reason=f"{why}; cancellation {cancel}"))
        if failure is not None:
            raise failure

    async def _close(self, source: Any) -> None:
        aclose = getattr(source, "aclose", None)
        if aclose is None:
            return
        try:
            with anyio.CancelScope(shield=True):
                await self.contained(aclose, self.limits.cancel_timeout)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
