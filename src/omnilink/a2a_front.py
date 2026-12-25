"""The native A2A front end (4b-2): clients speak A2A to OmniLink.

Each registered agent is offered at ``/a2a/<namespace>`` on the data-plane
listeners (the static-token listener and, with OAuth, the OAuth listener), as an
A2A 1.0 JSON-RPC endpoint. The wire format (JSON-RPC, SSE streaming, error codes)
is the pinned ``a2a-sdk`` server's; **every decision is OmniLink's**: the request
handler here is backed by the generic task ledger (4b-1), so the ledger is the only
source of truth and the agent behind OmniLink is reached only through the core.

**Authentication and authority.**

- A request carries a bearer credential: a client token on the static listener, an
  OAuth access token for the ``<issuer>/a2a`` audience with the ``a2a`` scope on the
  OAuth listener. Anything else is ``401``.
- The caller must hold the agent's agent-level authority (``a2a:<namespace>``).
  Otherwise the agent does not exist for it (``404``), card included.
- The credential is checked again at every point a decision commits or something
  is released: inside the send boundary of ``SendMessage`` (the ledger's ``check``),
  inside each task operation's audited authorization, and before every response and
  every stream event. A token rotated, a grant revoked or a principal disabled ends
  the request there.

**Tasks.** Task IDs are the ledger's. A task belongs to its owner and to the agent
it was created for:

- a task ID used at another agent's endpoint is ``TaskNotFound``;
- a task of another principal is ``TaskNotFound``, with the same message as an
  unknown task (existence is not disclosed).

**Contexts.** A client's ``contextId`` is scoped to that principal, so two clients
using the same context ID never share one, and one client cannot learn that
another uses it. It is returned to the client as it sent it.

**What is forwarded.** Only text and data parts and the message metadata; file and
URL parts are refused (``InvalidParams``). The client's message ID is not forwarded
(the core's request ID is the upstream message ID), nor any OmniLink state.

**Streams** (``SendStreamingMessage``, ``SubscribeToTask``) relay the ledger's
subscription: the task first, then status and artifact updates. Each update is
re-authorized by the ledger (revocation closes the stream at the next update) and
by the credential check here. Limits: at most ``MAX_STREAMS_PER_PRINCIPAL`` open
streams per principal, ``MAX_STREAM_EVENTS`` events and ``MAX_STREAM_BYTES`` per
stream, and the ledger's subscription budget; a stream over a limit ends with an
error.

**Not offered:** push notifications (deferred past the exposure gate), task
listing and the extended card. Requests are at most ``MAX_BODY`` bytes.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import uuid
from collections import Counter
from dataclasses import dataclass
from typing import Any, AsyncGenerator, Awaitable, Callable

from a2a.server.context import ServerCallContext
from a2a.server.request_handlers.request_handler import RequestHandler
from a2a.server.routes import create_jsonrpc_routes
from a2a.server.routes.common import DefaultServerCallContextBuilder
from a2a.types import a2a_pb2 as pb
from a2a.utils.errors import (ExtendedAgentCardNotConfiguredError, InternalError, InvalidParamsError,
                              PushNotificationNotSupportedError, TaskNotCancelableError, TaskNotFoundError,
                              UnsupportedOperationError)
from google.protobuf import json_format
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .capabilities import NAMESPACE, agent_id
from .core.adapter import ContractError, TaskState
from .core.audit import now
from .core.dispatch import Denied, StreamClosed
from .core.registry import CURRENT_CAPABILITIES
from .front import credential_current

_log = logging.getLogger("omnilink.a2a_front")

PREFIX = "/a2a"
MAX_BODY = 1 << 20
MAX_STREAMS_PER_PRINCIPAL = 4
MAX_STREAM_EVENTS = 1000
MAX_STREAM_BYTES = 16 << 20
MAX_CONTEXT = 64
_CONTEXT = re.compile(rf"[A-Za-z0-9._:-]{{1,{MAX_CONTEXT}}}")

STATES = {
    TaskState.SUBMITTED: pb.TASK_STATE_SUBMITTED, TaskState.WORKING: pb.TASK_STATE_WORKING,
    TaskState.INPUT_REQUIRED: pb.TASK_STATE_INPUT_REQUIRED, TaskState.COMPLETED: pb.TASK_STATE_COMPLETED,
    TaskState.FAILED: pb.TASK_STATE_FAILED, TaskState.CANCELLED: pb.TASK_STATE_CANCELED,
    TaskState.ABANDONED: pb.TASK_STATE_FAILED, TaskState.UNCERTAIN: pb.TASK_STATE_UNSPECIFIED,
}
FINAL = (TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED, TaskState.ABANDONED,
         TaskState.INPUT_REQUIRED, TaskState.UNCERTAIN)
TERMINAL = (TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED, TaskState.ABANDONED)
_REASONS = {TaskState.UNCERTAIN: "OmniLink does not know the outcome: the agent may or may not have acted",
            TaskState.ABANDONED: "OmniLink stopped tracking this task after access to the agent was revoked"}

Authenticate = Callable[[str], Awaitable["Caller | None"]]


@dataclass(frozen=True)
class Caller:
    principal: str
    claims: dict


def _context_key(principal: str, context: str) -> str:
    """The ledger context for a client's context ID: scoped to the principal."""
    return "a2a-" + hashlib.sha256(f"{principal}\0{context}".encode()).hexdigest()[:40]


# -- conversions ------------------------------------------------------------------------------------

def arguments_of(message: pb.Message) -> dict:
    """The core's agent message from a client's A2A message: text and data parts and
    metadata only."""
    parts = []
    for part in message.parts:
        kind = part.WhichOneof("content")
        if kind == "text":
            entry = {"text": part.text}
        elif kind == "data":
            entry = {"data": json_format.MessageToDict(part.data)}
        else:
            raise InvalidParamsError(message="only text and data parts are accepted")
        if part.media_type:
            entry["mediaType"] = part.media_type
        parts.append(entry)
    if not parts:
        raise InvalidParamsError(message="a message needs at least one part")
    out: dict[str, Any] = {"parts": parts}
    if message.metadata.fields:
        out["metadata"] = json_format.MessageToDict(message.metadata)
    return out


def _artifacts(view) -> tuple[list[pb.Artifact], pb.Message | None]:
    if not view.artifact_json:
        return [], None
    try:
        data = json.loads(view.artifact_json)
        artifacts = [json_format.ParseDict(a, pb.Artifact(), ignore_unknown_fields=True)
                     for a in data.get("artifacts", [])]
        if "artifact" in data:
            artifacts.append(json_format.ParseDict(data["artifact"], pb.Artifact(), ignore_unknown_fields=True))
        message = json_format.ParseDict(data["message"], pb.Message(), ignore_unknown_fields=True) \
            if "message" in data else None
    except (ValueError, json_format.ParseError, AttributeError) as exc:
        raise InternalError(message="an update could not be converted") from exc
    return artifacts, message


def _status(view, message: pb.Message | None) -> pb.TaskStatus:
    state = STATES.get(view.state, pb.TASK_STATE_UNSPECIFIED)
    if view.status is not None and view.status.code == "auth_required":
        state = pb.TASK_STATE_AUTH_REQUIRED
    if view.status is not None and view.status.code == "rejected":
        state = pb.TASK_STATE_REJECTED
    status = pb.TaskStatus(state=state)
    text = _REASONS.get(view.state) or (view.status.message if view.status is not None else "")
    if message is not None:
        status.message.CopyFrom(message)
    elif text:
        status.message.CopyFrom(pb.Message(message_id=uuid.uuid4().hex, role=pb.ROLE_AGENT,
                                           parts=[pb.Part(text=text)]))
    return status


def _status_key(status: pb.TaskStatus) -> tuple | None:
    """What identifies a status update: its state and the agent's message ID. None
    when there is no message ID to compare (such updates are always sent)."""
    if not status.HasField("message") or not status.message.message_id:
        return None
    return status.state, status.message.message_id


def task_of(view, context: str) -> pb.Task:
    artifacts, message = _artifacts(view)
    task = pb.Task(id=view.id, context_id=context, status=_status(view, message))
    task.artifacts.extend(artifacts)
    return task


# -- the request handler -----------------------------------------------------------------------------

class LedgerHandler(RequestHandler):
    """A2A requests answered from the task ledger, for the caller and agent in the
    call context (``state['omnilink']``)."""

    def __init__(self, runtime: Any):
        self.runtime = runtime
        self.streams: Counter[str] = Counter()

    # -- helpers ---------------------------------------------------------------------------------

    @staticmethod
    def _caller(context: ServerCallContext) -> tuple[Caller, str]:
        found = context.state.get("omnilink")
        if not found:
            raise InternalError(message="no caller")
        return found

    def _check(self, caller: Caller):
        return lambda conn: None if credential_current(conn, caller.principal, caller.claims) else "credential changed"

    async def _still(self, caller: Caller) -> None:
        def read():
            with self.runtime.store.snapshot() as conn:
                return credential_current(conn, caller.principal, caller.claims)
        if not self.runtime.state.ready or not await asyncio.to_thread(read):
            raise TaskNotFoundError(message="Task not found")

    def _context(self, task_id: str) -> str:
        """The client's context ID for a task, as the client sent it."""
        row = self.runtime.store.query_one(
            "SELECT d.detail FROM task_events d WHERE d.task_id = ? AND d.kind = 'a2a_context'", (task_id,))
        if row is None:
            return ""
        try:
            return json.loads(row["detail"]).get("correlation") or ""
        except ValueError:
            return ""

    async def _get(self, caller: Caller, namespace: str, task_id: str):
        try:
            view = await self.runtime.ledger.get(caller.principal, task_id)
        except Denied as exc:
            raise TaskNotFoundError(message="Task not found") from exc
        if view.capability_id != agent_id(namespace):
            raise TaskNotFoundError(message="Task not found")
        return view

    # -- methods -----------------------------------------------------------------------------------

    async def _send(self, params: pb.SendMessageRequest, context: ServerCallContext):
        caller, namespace = self._caller(context)
        message = params.message
        arguments = arguments_of(message)
        client_context = message.context_id
        if client_context and not _CONTEXT.fullmatch(client_context):
            raise InvalidParamsError(message=f"contextId must be 1-{MAX_CONTEXT} of [A-Za-z0-9._:-]")
        ledger = self.runtime.ledger
        try:
            if message.task_id:
                await self._get(caller, namespace, message.task_id)
                view = await ledger.continue_task(caller.principal, message.task_id, arguments,
                                                  check=self._check(caller))
            else:
                view = await ledger.send(caller.principal, agent_id(namespace), arguments,
                                         context_id=_context_key(caller.principal, client_context)
                                         if client_context else None, check=self._check(caller))
                if client_context:
                    self._remember_context(view.id, client_context)
        except Denied as exc:
            if message.task_id:
                raise TaskNotFoundError(message="Task not found") from exc
            raise InvalidParamsError(message="the message was refused") from exc
        except ContractError as exc:
            raise InvalidParamsError(message="the message does not fit the agent's limits") from exc
        await self._still(caller)
        return caller, namespace, view

    def _remember_context(self, task_id: str, client_context: str) -> None:
        # The client's own context ID, kept with the task so it is returned as sent.
        # The ledger's context is the principal-scoped key.
        with self.runtime.store.transaction() as conn:
            conn.execute("INSERT INTO task_events (task_id, at, kind, state, principal_id, detail)"
                         " VALUES (?, ?, 'a2a_context', NULL, NULL, ?)",
                         (task_id, now(), json.dumps({"correlation": client_context})))

    async def on_message_send(self, params: pb.SendMessageRequest, context: ServerCallContext):
        caller, namespace, view = await self._send(params, context)
        ctx = self._context(view.id)
        if params.configuration.return_immediately or view.state in FINAL:
            return task_of(view, ctx)
        # Blocking: wait for an outcome or a request for input, within the ledger's
        # subscription budget; then answer with the task as it is.
        artifacts: list[pb.Artifact] = []
        last = view
        try:
            async for update in await self.runtime.ledger.subscribe(caller.principal, view.id):
                await self._still(caller)
                found, _ = _artifacts(update)
                artifacts.extend(found)
                last = update
                if update.state in FINAL:
                    break
        except (Denied, StreamClosed):
            # The agent would not stream (for example the task finished meanwhile):
            # the task as the agent reports it now.
            last = await self._get(caller, namespace, view.id)
        await self._still(caller)
        task = task_of(last, ctx)
        if not task.artifacts:
            task.artifacts.extend(artifacts)
        return task

    async def _stream(self, caller: Caller, namespace: str, view, ctx: str) -> AsyncGenerator:
        if self.streams[caller.principal] >= MAX_STREAMS_PER_PRINCIPAL:
            raise UnsupportedOperationError(message="too many open streams for this client")
        self.streams[caller.principal] += 1
        try:
            first = task_of(view, ctx)
            yield first
            if view.state in TERMINAL or view.state == TaskState.INPUT_REQUIRED:
                return
            count, size = 1, first.ByteSize()
            # The agent's own status messages carry IDs. A status already sent (the
            # same state and message) is not sent again: an update that lands while
            # the subscription opens arrives both in its snapshot and as an event.
            sent = {_status_key(first.status)}

            def relay(update):
                nonlocal count, size
                artifacts, message = _artifacts(update)
                events = [pb.TaskArtifactUpdateEvent(task_id=view.id, context_id=ctx, artifact=a) for a in artifacts]
                status = _status(update, message)
                key = _status_key(status)
                if key is None or key not in sent or update.state in FINAL:     # a final update always goes
                    sent.add(key)
                    events.append(pb.TaskStatusUpdateEvent(task_id=view.id, context_id=ctx, status=status))
                for event in events:
                    count += 1
                    size += event.ByteSize()
                    if count > MAX_STREAM_EVENTS or size > MAX_STREAM_BYTES:
                        raise UnsupportedOperationError(message="the stream exceeded its limits")
                return events

            try:
                async for update in await self.runtime.ledger.subscribe(caller.principal, view.id):
                    await self._still(caller)
                    for event in relay(update):
                        yield event
                    if update.state in FINAL:
                        return
            except (Denied, StreamClosed):
                pass
            # The subscription could not open or ended early (the agent would not
            # stream, or the task finished meanwhile): the task as it is now, still
            # authorized, so a revoked caller gets nothing.
            final = await self._get(caller, namespace, view.id)
            await self._still(caller)
            for event in relay(final):
                yield event
        finally:
            self.streams[caller.principal] -= 1
            if self.streams[caller.principal] <= 0:
                del self.streams[caller.principal]

    async def on_message_send_stream(self, params: pb.SendMessageRequest, context: ServerCallContext):
        caller, namespace, view = await self._send(params, context)
        async for event in self._stream(caller, namespace, view, self._context(view.id)):
            yield event

    async def on_subscribe_to_task(self, params: pb.SubscribeToTaskRequest, context: ServerCallContext):
        caller, namespace = self._caller(context)
        view = await self._get(caller, namespace, params.id)
        await self._still(caller)
        async for event in self._stream(caller, namespace, view, self._context(view.id)):
            yield event

    async def on_get_task(self, params: pb.GetTaskRequest, context: ServerCallContext):
        caller, namespace = self._caller(context)
        view = await self._get(caller, namespace, params.id)
        await self._still(caller)
        return task_of(view, self._context(view.id))

    async def on_cancel_task(self, params: pb.CancelTaskRequest, context: ServerCallContext):
        caller, namespace = self._caller(context)
        await self._get(caller, namespace, params.id)
        try:
            view = await self.runtime.ledger.cancel(caller.principal, params.id)
        except Denied as exc:
            raise TaskNotFoundError(message="Task not found") from exc
        await self._still(caller)
        if view.state in TERMINAL and view.state != TaskState.CANCELLED:
            raise TaskNotCancelableError(message="the task has already finished")
        return task_of(view, self._context(view.id))

    async def on_list_tasks(self, params, context):
        raise UnsupportedOperationError(message="task listing is not offered")

    async def on_create_task_push_notification_config(self, params, context):
        raise PushNotificationNotSupportedError()

    async def on_get_task_push_notification_config(self, params, context):
        raise PushNotificationNotSupportedError()

    async def on_list_task_push_notification_configs(self, params, context):
        raise PushNotificationNotSupportedError()

    async def on_delete_task_push_notification_config(self, params, context):
        raise PushNotificationNotSupportedError()

    async def on_get_extended_agent_card(self, params, context):
        raise ExtendedAgentCardNotConfiguredError()


class _ContextBuilder(DefaultServerCallContextBuilder):
    """The SDK's context (headers, which carry the A2A version) plus the caller and
    agent OmniLink admitted. The SDK's user is never used for any decision."""

    def build(self, request: Request) -> ServerCallContext:
        context = super().build(request)
        context.state["omnilink"] = request.state.omnilink
        return context


# -- the routes -----------------------------------------------------------------------------------------

def _bearer(request: Request) -> str | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" and token.strip() else None


def _not_found() -> JSONResponse:
    return JSONResponse({"error": "not found"}, status_code=404)


def agent_card(runtime: Any, namespace: str, url: str) -> pb.AgentCard | None:
    """OmniLink's card for one agent: its skills as the catalogue holds them (untrusted
    upstream text, bounded at discovery), the endpoint on this listener, streaming,
    no push notifications, bearer authentication."""
    rows = runtime.store.query(CURRENT_CAPABILITIES + " AND u.namespace = ? AND u.protocol = 'a2a'"
                               " ORDER BY c.capability_id", (namespace,))
    if not rows:
        return None
    agent = json.loads(rows[0]["annotations"]).get("agent", {})
    card = pb.AgentCard(name=agent.get("name") or namespace, description=agent.get("description", ""),
                        version=agent.get("version", ""),
                        supported_interfaces=[pb.AgentInterface(url=url, protocol_binding="JSONRPC",
                                                                protocol_version="1.0")],
                        capabilities=pb.AgentCapabilities(streaming=True, push_notifications=False),
                        default_input_modes=["text/plain", "application/json"],
                        default_output_modes=agent.get("defaultOutputModes") or ["text/plain"])
    card.security_schemes["bearer"].http_auth_security_scheme.scheme = "Bearer"
    for row in rows:
        meta = json.loads(row["annotations"]).get("skill", {})
        card.skills.append(pb.AgentSkill(id=row["name"], name=meta.get("name") or row["name"],
                                         description=row["description"], tags=meta.get("tags", []),
                                         examples=meta.get("examples", [])))
    return card


def routes(runtime: Any, authenticate: Authenticate, *, challenge: str = "Bearer") -> list[Route]:
    """The A2A routes for one data-plane listener. ``authenticate(token)`` returns
    the caller (principal and credential claims) or None."""
    handler = LedgerHandler(runtime)
    rpc = create_jsonrpc_routes(handler, PREFIX + "/{namespace}", context_builder=_ContextBuilder())[0].endpoint

    async def admitted(request: Request) -> tuple[Caller, str] | Response:
        namespace = request.path_params.get("namespace", "")
        if not NAMESPACE.fullmatch(namespace):
            return _not_found()
        token = _bearer(request)
        caller = await authenticate(token) if token and runtime.state.ready else None
        if caller is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401,
                                headers={"WWW-Authenticate": challenge})
        decision = await asyncio.to_thread(runtime.evaluator.decide, caller.principal, agent_id(namespace))
        if not decision.allowed:
            return _not_found()                    # no authority: the agent does not exist for this caller
        return caller, namespace

    async def endpoint(request: Request) -> Response:
        found = await admitted(request)
        if isinstance(found, Response):
            return found
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > MAX_BODY):
            return JSONResponse({"error": "request too large"}, status_code=413)
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return JSONResponse({"error": "request too large"}, status_code=413)
        request._body = body                       # Starlette reads the cached body from here
        request.state.omnilink = found
        return await rpc(request)

    async def card(request: Request) -> Response:
        found = await admitted(request)
        if isinstance(found, Response):
            return found
        caller, namespace = found
        url = str(request.url_for("a2a_rpc", namespace=namespace))
        built = await asyncio.to_thread(agent_card, runtime, namespace, url)
        if built is None:
            return _not_found()
        return JSONResponse(json_format.MessageToDict(built))

    return [Route(PREFIX + "/{namespace}", endpoint, methods=["POST"], name="a2a_rpc"),
            Route(PREFIX + "/{namespace}/.well-known/agent-card.json", card, methods=["GET"])]
