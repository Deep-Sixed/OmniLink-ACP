"""The protocol-neutral adapter contract (architecture: "Adapter contract").

The core never sees SDK types. Each back-end adapter owns its protocol state and
codecs, declares the interaction modes it supports per capability, and talks to
the core only through the immutable types below. JSON payloads cross the boundary
as canonical JSON *text*, so nothing an adapter, hook or caller holds a reference
to can change a request or result after it was validated.

Outcomes follow one rule: if the upstream may have acted but no outcome was
received, the result is ``UNCERTAIN``. An adapter raises ``NotSent`` only when it
is certain the upstream was not contacted. Uncertain outcomes are never retried
automatically (``retry_allowed``).

Cooperative obligations of an adapter (the core enforces what it can around them):

- it reads input streams only through the iterator it is given; when that iterator
  raises (the core refused an input), it stops sending and lets the error propagate;
- it honours asyncio cancellation; a call that does not stop is abandoned by the
  core after ``Limits.abandon_grace`` and counted (process-level containment is 5a/5c);
- it reports protocol statuses under its own protocol name only: the ``omnilink``
  namespace is reserved for statuses the core generates;
- JSON it returns is strict: no NaN or infinities, valid Unicode. An ``END`` event
  carries no payload (``null``).
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, AsyncIterator

from .model import Binding, CapabilityDescriptor, canonical_json


class Mode(StrEnum):
    UNARY = "unary"
    SERVER_STREAM = "server_stream"
    CLIENT_STREAM = "client_stream"
    BIDI_STREAM = "bidi_stream"
    TASK = "task"


class Status(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    UNCERTAIN = "uncertain"


class EventKind(StrEnum):
    DATA = "data"
    PROGRESS = "progress"
    STATUS = "status"
    TRAILER = "trailer"
    END = "end"


class TaskState(StrEnum):
    SUBMITTED = "submitted"
    WORKING = "working"
    INPUT_REQUIRED = "input_required"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    UNCERTAIN = "uncertain"
    ABANDONED = "abandoned"


class CancelResult(StrEnum):
    CONFIRMED = "confirmed"      # the upstream confirmed it stopped
    SENT = "sent"                # a cancellation was delivered; no confirmation that work stopped
    UNCONFIRMED = "unconfirmed"  # delivery itself is not known (timeout or error)
    UNSUPPORTED = "unsupported"  # the protocol cannot cancel this work


@dataclass(frozen=True)
class Features:
    """What an adapter supports for one capability."""
    modes: frozenset[Mode]
    idempotent: bool = False                 # the upstream declares the operation idempotent
    honours_idempotency_key: bool = False    # the upstream is known to deduplicate by key
    cancellable: bool = False                # cancellation propagates to the upstream


@dataclass(frozen=True)
class Limits:
    """Per-call budgets enforced by the core, whatever the adapter does."""
    max_argument_bytes: int = 1 << 20
    max_metadata_entries: int = 16
    max_metadata_value: int = 512
    max_parts: int = 16
    max_part_bytes: int = 8 << 20
    max_total_part_bytes: int = 16 << 20
    max_result_bytes: int = 8 << 20
    max_events: int = 10_000
    max_event_bytes: int = 1 << 20
    max_stream_bytes: int = 64 << 20
    hook_timeout: float = 2.0
    cancel_timeout: float = 5.0
    task_call_timeout: float = 30.0
    # Applies when the caller gives none (an MCP client never does): every call is finite.
    # Five minutes: well past the minute many MCP clients wait, and no longer than an MCP
    # HTTP upstream may stay silent (the transport's 300-second read timeout).
    default_deadline: float = 300.0
    max_deadline: float = 3600.0             # later deadlines are clamped to this
    subscription_timeout: float = 300.0      # total budget of one task subscription
    abandon_grace: float = 0.5               # how long a cancelled adapter call may take to stop
    max_status_message: int = 1024
    max_status_detail_bytes: int = 16 << 10
    max_ref_length: int = 512
    # Admission (5c-1): calls, client streams and streams in flight at once, in total
    # and per principal. A call over either is refused before it is sent; nothing queues.
    max_in_flight: int = 256
    max_in_flight_per_principal: int = 32


# Metadata is an allowlist: credentials and hop-by-hop headers can never be forwarded.
ALLOWED_METADATA = frozenset({"traceparent", "tracestate", "accept-language"})
_PROTOCOL_TOKEN = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_STATUS_CODE = re.compile(r"[A-Za-z0-9_.-]{1,32}")   # a short code; never free text
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Outcomes in which the upstream completed but the core withheld the output: retrying
# would repeat completed work.
COMPLETED_BUT_WITHHELD = frozenset({"result_withheld", "result_too_large", "output_invalid"})
_MEDIA_TYPE = re.compile(r"[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}")


class ContractError(ValueError):
    """A request, result or event violates the adapter contract."""


INTERNAL_PROTOCOL = "omnilink"


def _reject_constant(name: str):
    raise ValueError(f"{name} is not JSON")


def strict_loads(text: str) -> Any:
    """Parse JSON text strictly: NaN and infinities are refused, as is text that is
    not valid Unicode (lone surrogates)."""
    if not isinstance(text, str):
        raise ContractError("JSON must be text")
    try:
        text.encode()
    except UnicodeEncodeError as exc:
        raise ContractError("JSON text is not valid Unicode") from exc
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except ValueError as exc:
        raise ContractError(f"invalid JSON: {exc}") from exc


def size_of(text: str) -> int | None:
    """UTF-8 size of text, or None if it cannot be encoded."""
    try:
        return len(text.encode())
    except (UnicodeEncodeError, AttributeError):
        return None


def to_json(value: Any, limit: int, what: str) -> str:
    try:
        text = canonical_json(value)
    except (TypeError, ValueError) as exc:
        raise ContractError(f"{what} is not JSON: {exc}") from exc
    if len(text.encode()) > limit:
        raise ContractError(f"{what} exceeds {limit} bytes")
    return text


@dataclass(frozen=True)
class BinaryPart:
    media_type: str
    size: int
    data: bytes

    def __post_init__(self):
        if not isinstance(self.media_type, str) or not _MEDIA_TYPE.fullmatch(self.media_type):
            raise ContractError("invalid media type")
        if not isinstance(self.data, bytes) or self.size != len(self.data):
            raise ContractError("binary part size does not match its declared size")


@dataclass(frozen=True)
class Target:
    """Where a bound call goes: resolved by the core from the decision's binding,
    never from the capability name. Adapters must use exactly this."""
    upstream_id: str
    upstream_revision: int
    protocol: str
    namespace: str
    name: str
    destination_json: str
    credential_ref: str | None
    flags_json: str = "{}"          # the upstream's approval flags, for example allow_private

    @property
    def destination(self) -> dict:
        return json.loads(self.destination_json)

    @property
    def flags(self) -> dict:
        return json.loads(self.flags_json)


@dataclass(frozen=True)
class Request:
    principal_id: str
    capability_id: str
    binding: Binding
    target: Target
    mode: Mode
    arguments_json: str
    request_id: str
    parts: tuple[BinaryPart, ...] = ()
    metadata: tuple[tuple[str, str], ...] = ()
    deadline: float | None = None            # time.monotonic() deadline
    idempotency_key: str | None = None
    # The caller's own correlation ID, if any. ``request_id`` is always generated by
    # the core and unique; it is what cancellation and recovery use.
    correlation_id: str | None = None
    # The capability's approved input schema (canonical JSON), as the core validated the
    # arguments against it; None where no schema applies (task follow-ups).
    input_schema: str | None = None

    @property
    def arguments(self) -> Any:
        return json.loads(self.arguments_json)


@dataclass(frozen=True)
class ProtocolStatus:
    """A protocol's own status, preserved: MCP error, HTTP status, gRPC status and
    trailers, A2A task state."""
    protocol: str
    code: str
    message: str = ""
    detail_json: str | None = None

    def checked(self, limits: "Limits", protocol: str | None = None) -> "ProtocolStatus":
        """A validated, bounded copy of an adapter's status; raises ContractError. The
        protocol must be the adapter's own (``protocol``) and never the core's."""
        if not isinstance(self.protocol, str) or not _PROTOCOL_TOKEN.fullmatch(self.protocol) \
                or self.protocol == INTERNAL_PROTOCOL or (protocol is not None and self.protocol != protocol):
            raise ContractError("invalid status protocol")
        if not isinstance(self.code, str) or not _STATUS_CODE.fullmatch(self.code):
            raise ContractError("invalid status code")
        if not isinstance(self.message, str):
            raise ContractError("invalid status message")
        message = _CONTROL.sub(" ", self.message)[:limits.max_status_message]
        detail = None
        if self.detail_json is not None:
            if not isinstance(self.detail_json, str):
                raise ContractError("invalid status detail")
            detail = to_json(strict_loads(self.detail_json), limits.max_status_detail_bytes, "status detail")
        return ProtocolStatus(self.protocol, self.code, message, detail)


@dataclass(frozen=True)
class Result:
    status: Status
    value_json: str | None = None
    error: ProtocolStatus | None = None
    reason: str = ""

    @property
    def value(self) -> Any:
        return None if self.value_json is None else json.loads(self.value_json)

    @classmethod
    def completed(cls, value: Any) -> "Result":
        return cls(Status.COMPLETED, canonical_json(value))

    @classmethod
    def failed(cls, error: ProtocolStatus, reason: str = "") -> "Result":
        return cls(Status.FAILED, None, error, reason)


@dataclass(frozen=True)
class Event:
    kind: EventKind
    payload_json: str = "null"

    @property
    def payload(self) -> Any:
        return json.loads(self.payload_json)

    @classmethod
    def of(cls, kind: EventKind, payload: Any = None) -> "Event":
        return cls(EventKind(kind), canonical_json(payload))


@dataclass(frozen=True)
class TaskUpdate:
    state: TaskState
    upstream_ref: str | None = None
    artifact_json: str | None = None        # returned to the caller, never stored by the ledger
    status: ProtocolStatus | None = None


class NotSent(Exception):
    """Raised by an adapter only when it is certain the upstream was not contacted."""

    def __init__(self, status: ProtocolStatus | None = None):
        super().__init__(status.message if status else "not sent")
        self.status = status


class Unsupported(ContractError):
    pass


class Adapter:
    """Base class for back-end adapters. Override what ``features`` declares."""

    protocol: str = ""

    def features(self, target: Target) -> Features:
        raise NotImplementedError

    async def discover(self, target: Target) -> list[CapabilityDescriptor]:
        raise NotImplementedError

    async def unary(self, request: Request) -> Result:
        raise Unsupported("unary")

    def server_stream(self, request: Request) -> AsyncIterator[Event]:
        raise Unsupported("server_stream")

    async def client_stream(self, request: Request, inputs: AsyncIterator[Event]) -> Result:
        raise Unsupported("client_stream")

    def bidi_stream(self, request: Request, inputs: AsyncIterator[Event]) -> AsyncIterator[Event]:
        raise Unsupported("bidi_stream")

    async def start_task(self, request: Request) -> TaskUpdate:
        raise Unsupported("task")

    async def task_status(self, target: Target, upstream_ref: str) -> TaskUpdate:
        raise Unsupported("task")

    async def continue_task(self, request: Request, upstream_ref: str) -> TaskUpdate:
        raise Unsupported("task")

    def subscribe_task(self, target: Target, upstream_ref: str) -> AsyncIterator[TaskUpdate]:
        raise Unsupported("task")

    async def find_task(self, target: Target, request_id: str) -> TaskUpdate | None:
        """Recover a task whose upstream reference was never recorded, by the request
        ID it was started with. None if the upstream has no such task."""
        raise Unsupported("find_task")

    async def cancel(self, target: Target, request_id: str, upstream_ref: str | None = None) -> CancelResult:
        """Cancel the work started by ``request_id`` (and ``upstream_ref`` for tasks)."""
        return CancelResult.UNSUPPORTED


def check_deadline(deadline: Any, now: float, limits: Limits) -> float:
    """A finite deadline, defaulted when absent and clamped to ``max_deadline``."""
    if deadline is None:
        return now + limits.default_deadline
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)) or not math.isfinite(deadline):
        raise ContractError("deadline must be a finite monotonic time")
    return min(float(deadline), now + limits.max_deadline)


def retry_allowed(features: Features, request: Request, previous: Result) -> bool:
    """Whether an *explicit* retry is safe. Nothing in the core retries automatically.

    A completed call is never retried. A failure the adapter proved was not sent
    may be. Anything else (failed after sending, cancelled, uncertain) only if the
    upstream declares the operation idempotent, or the request carries an
    idempotency key that the upstream is known to honour; a key the upstream
    ignores does not make a retry safe.
    """
    if previous.status == Status.COMPLETED:
        return False
    if previous.error is not None and previous.error.protocol == "omnilink" \
            and previous.error.code in COMPLETED_BUT_WITHHELD:
        return False
    if previous.status == Status.FAILED and previous.reason == "not_sent":
        return True
    return features.idempotent or (bool(request.idempotency_key) and features.honours_idempotency_key)

