"""The A2A back-end adapter (4b-1): registered A2A agents behind the neutral contract.

OmniLink brokers A2A; it never runs agents. This adapter talks to an agent over
A2A JSON-RPC (protocol version 1.0) through the pinned ``a2a-sdk`` client
transport, and nothing from the SDK crosses into the core: requests and updates are
converted to and from the contract's types here.

**Registration.** An agent is an upstream with protocol ``a2a``, registered by an
administrator (the configuration file's ``agents[]`` or the management API), never
from discovery. Its destination is:

- ``url``: the agent's JSON-RPC endpoint. **Every call goes there**, whatever the
  Agent Card says: interface URLs in a card are untrusted and never followed;
- ``card_url``: where the Agent Card is read, by default
  ``<origin>/.well-known/agent-card.json``; it must have the endpoint's origin.

A credential (``credential``, read at use time) is sent to both, and the caller's
own credentials are never forwarded. ``allow_private`` approves private addresses
as for MCP. All of these are material: any change is a new upstream revision.

**Every connection** is checked first (``upstream.check_destination``: no
link-local or metadata addresses, private only with ``allow_private``, plain HTTP
only to loopback), with no redirects and no proxy from the environment, and every
response body is capped (the card at 64 KiB, other responses at 8 MiB, a stream at
the core's stream budget).

**The Agent Card is untrusted and bounded** (``validate_card``): at most 64 KiB of
strict JSON; name, description and version bounded; at most 64 skills. Skill IDs
must be ASCII ``[A-Za-z0-9._-]``, 1 to 128 characters (the owner's decision: no
Unicode normalization questions); a skill that does not meet the bounds is not
exposed. Each skill becomes a capability ``a2a:<namespace>/<skill-id>``, and the
card's agent-level fields are folded into every skill's metadata, so **any** change
to the card changes the agent's catalogue revision and suspends agent-level grants
until they are reviewed again (invariant 1).

**Authority.** An A2A message cannot name the skill that will handle it, so calls
are made against the agent (``a2a:<namespace>``) with an agent-level grant; skill
capabilities describe the agent for review and discovery.

**Tasks** (``Mode.TASK``, on the generic ledger):

- *start* sends the caller's message (``message_id`` is the core's request ID) with
  ``return_immediately``; a direct message reply, with no task, is a completed task;
- *status* is ``GetTask``; *continue* sends a message on the task;
- *subscribe* is ``SubscribeToTask``: status and artifact updates are relayed as the
  agent sends them;
- *cancel* is ``CancelTask``, then **verified**: only a task the agent reports as
  canceled, and still reports so when asked again, is ``CONFIRMED``; a delivered
  request without that is ``SENT``; anything unknown is ``UNCONFIRMED``;
- *find* cannot work: A2A has no way to look a task up by the message that started
  it, so a task whose reference was never recorded stays uncertain.

Outcomes: a refused destination, a missing credential or a connection that was
never made is ``NotSent``. An agent's JSON-RPC error is an answer: the task fails
with status ``a2a/<error>``. Anything else after the request may have been sent
(a timeout, a broken connection) is raised and the ledger records it as uncertain;
it is never retried automatically.

Context isolation: only what the caller sent is forwarded. OmniLink attaches no
conversation, memory or context ID of its own.
"""
from __future__ import annotations

import logging
import re
from typing import Any, AsyncIterator
from urllib.parse import urlsplit

import httpx
from a2a.client.errors import A2AClientError
from a2a.utils.errors import A2AError
from a2a.client.transports.jsonrpc import JsonRpcTransport
from a2a.types import a2a_pb2 as pb
from google.protobuf import json_format, struct_pb2

from .capabilities import AGENT_MESSAGE_SCHEMA, NAMESPACE
from .core.adapter import (Adapter, CancelResult, ContractError, Features, Mode, NotSent, ProtocolStatus, Request,
                           TaskState, TaskUpdate, Target, strict_loads)
from .core.model import CapabilityDescriptor, canonical_json
from .upstream import parse_entry_allow_private, private_networks  # noqa: F401
from .upstream import (Credential, CredentialUnavailable, UpstreamError, check_destination, check_url_syntax,
                       credential_headers)

_log = logging.getLogger("omnilink.a2a")

PROTOCOL = "a2a"
PROTOCOL_VERSION = "1.0"
MAX_CARD_BYTES = 64 << 10
MAX_RESPONSE_BYTES = 8 << 20
MAX_STREAM_BYTES = 64 << 20
MAX_SKILLS = 64
SKILL_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
TIMEOUT = httpx.Timeout(30.0, connect=10.0)
LIMITS = {"name": 128, "description": 2048, "version": 64, "tag": 64, "tags": 16, "example": 512, "examples": 8,
          "mode": 128, "modes": 8}

STATES = {
    pb.TASK_STATE_SUBMITTED: TaskState.SUBMITTED,
    pb.TASK_STATE_WORKING: TaskState.WORKING,
    pb.TASK_STATE_INPUT_REQUIRED: TaskState.INPUT_REQUIRED,
    pb.TASK_STATE_AUTH_REQUIRED: TaskState.INPUT_REQUIRED,      # needs the caller; status says why
    pb.TASK_STATE_COMPLETED: TaskState.COMPLETED,
    pb.TASK_STATE_FAILED: TaskState.FAILED,
    pb.TASK_STATE_REJECTED: TaskState.FAILED,
    pb.TASK_STATE_CANCELED: TaskState.CANCELLED,
}


class AgentConfigError(ValueError):
    pass


class CardError(ValueError):
    pass


from .upstream import ResponseTooLarge  # noqa: E402,F401  (the shared, capped transport's error)


# -- registration -------------------------------------------------------------------------------

def default_card_url(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}/.well-known/agent-card.json"


def _origin(url: str) -> tuple[str, str, int]:
    scheme, host, port = check_url_syntax(url)
    return scheme, host.lower(), port


def parse_agent(entry: Any) -> tuple[str, dict, str | None, dict]:
    """One ``agents[]`` entry (or management API body), validated, as
    ``(namespace, destination, credential_ref, flags)``."""
    if not isinstance(entry, dict):
        raise AgentConfigError("each agent must be an object")
    unknown = set(entry) - {"namespace", "url", "card_url", "credential", "allow_private", "tls"}
    if unknown:
        raise AgentConfigError("unknown agent fields; allowed: namespace, url, card_url, credential, allow_private, "
                               "tls")
    namespace = entry.get("namespace")
    if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
        raise AgentConfigError("agent namespace must match [a-z][a-z0-9-]{0,23}")
    url = entry.get("url")
    if not isinstance(url, str):
        raise AgentConfigError("an agent needs a url (its JSON-RPC endpoint)")
    try:
        check_url_syntax(url)
        card_url = entry.get("card_url", default_card_url(url))
        if not isinstance(card_url, str):
            raise AgentConfigError("card_url must be a URL")
        if _origin(card_url) != _origin(url):
            raise AgentConfigError("card_url must have the same origin as url")
    except UpstreamError as exc:
        raise AgentConfigError(str(exc)) from exc
    credential_ref = None
    if "credential" in entry:
        try:
            Credential.parse(entry["credential"]).require_own(namespace)
        except UpstreamError as exc:
            raise AgentConfigError(str(exc)) from exc
        credential_ref = canonical_json(entry["credential"])
    flags: dict = {}
    parse_entry_allow_private(entry, flags, AgentConfigError)
    from .tls import parse_upstream_tls
    parse_upstream_tls(entry, flags, AgentConfigError)
    return namespace, {"transport": "a2a", "url": url, "card_url": card_url}, credential_ref, flags


# -- the Agent Card -------------------------------------------------------------------------------

def _text(value: str, limit: int, what: str) -> str:
    if len(value) > limit:
        raise CardError(f"{what} exceeds {limit} characters")
    return value


def _list(values, item_limit: int, count_limit: int, what: str) -> list[str]:
    values = list(values)
    if len(values) > count_limit:
        raise CardError(f"too many {what}")
    return [_text(v, item_limit, what) for v in values]


def validate_card(body: bytes) -> tuple[list[CapabilityDescriptor], list[str]]:
    """The skills of a bounded, untrusted Agent Card as descriptors, and the skills
    that were not exposed (with the reason). Raises CardError for a card that cannot
    be used at all."""
    if len(body) > MAX_CARD_BYTES:
        raise CardError("the Agent Card is too large")
    try:
        data = strict_loads(body.decode())
    except (UnicodeDecodeError, ContractError) as exc:
        raise CardError("the Agent Card is not JSON") from exc
    if not isinstance(data, dict):
        raise CardError("the Agent Card is not an object")
    try:
        card = json_format.ParseDict(data, pb.AgentCard(), ignore_unknown_fields=True)
    except json_format.ParseError as exc:
        raise CardError("the Agent Card does not match the A2A schema") from exc
    agent = {"name": _text(card.name, LIMITS["name"], "agent name"),
             "description": _text(card.description, LIMITS["description"], "agent description"),
             "version": _text(card.version, LIMITS["version"], "agent version"),
             "streaming": bool(card.capabilities.streaming),
             "defaultInputModes": _list(card.default_input_modes, LIMITS["mode"], LIMITS["modes"], "input modes"),
             "defaultOutputModes": _list(card.default_output_modes, LIMITS["mode"], LIMITS["modes"], "output modes")}
    if len(card.skills) > MAX_SKILLS:
        raise CardError(f"the Agent Card has more than {MAX_SKILLS} skills")
    descriptors, skipped, seen = [], [], set()
    for skill in card.skills:
        if not SKILL_ID.fullmatch(skill.id):
            skipped.append("a skill ID that is not ASCII [A-Za-z0-9._-]{1,128}")
            continue
        if skill.id in seen:
            raise CardError("the Agent Card names a skill twice")
        seen.add(skill.id)
        try:
            meta = {"agent": agent,
                    "skill": {"name": _text(skill.name, LIMITS["name"], "skill name"),
                              "tags": _list(skill.tags, LIMITS["tag"], LIMITS["tags"], "tags"),
                              "examples": _list(skill.examples, LIMITS["example"], LIMITS["examples"], "examples"),
                              "inputModes": _list(skill.input_modes, LIMITS["mode"], LIMITS["modes"], "input modes"),
                              "outputModes": _list(skill.output_modes, LIMITS["mode"], LIMITS["modes"],
                                                   "output modes")}}
            description = _text(skill.description, LIMITS["description"], "skill description")
        except CardError as exc:
            skipped.append(f"{skill.id}: {exc}")
            continue
        descriptors.append(CapabilityDescriptor(skill.id, description, dict(AGENT_MESSAGE_SCHEMA), None, meta))
    return descriptors, skipped


# -- HTTP, bounded -------------------------------------------------------------------------------------

async def _client(target: Target, url: str, limit: int) -> httpx.AsyncClient:
    """A client for one exchange with ``url``: resolved and checked once, then pinned
    to the checked address (5c-1), so DNS cannot redirect it afterwards. Raises
    UpstreamError before any connection."""
    from .tls import UpstreamTLS
    from .upstream import PinnedTransport, check_url_syntax, checked_addresses
    scheme, host, port = check_url_syntax(url)
    addresses = await checked_addresses(url, private_networks(target.flags))
    headers = {"A2A-Version": PROTOCOL_VERSION}
    # Read now, after the destination check and before any connection (phase 5: also
    # from the vault). Raises CredentialUnavailable or UpstreamError.
    headers.update(await credential_headers(target.credential_ref, target.namespace))
    context = UpstreamTLS.from_flags(target.flags).context() if scheme == "https" else None
    transport = PinnedTransport(host.lower(), port, addresses[0], limit, connections=2, keepalive=2,
                                ssl_context=context)
    return httpx.AsyncClient(transport=transport, headers=headers, timeout=TIMEOUT, follow_redirects=False,
                             trust_env=False)


def _status(state: int, message: pb.Message | None) -> ProtocolStatus | None:
    code = pb.TaskState.Name(state).removeprefix("TASK_STATE_").lower() if state in pb.TaskState.values() else "unknown"
    text = " ".join(p.text for p in (message.parts if message is not None else []) if p.text)
    if state in (pb.TASK_STATE_COMPLETED, pb.TASK_STATE_WORKING, pb.TASK_STATE_SUBMITTED) and not text:
        return None
    return ProtocolStatus(PROTOCOL, code, text)


def _dict(message) -> dict:
    return json_format.MessageToDict(message)


def task_update(task: pb.Task) -> TaskUpdate:
    state = STATES.get(task.status.state, TaskState.UNCERTAIN)
    artifact: dict[str, Any] = {}
    if task.artifacts:
        artifact["artifacts"] = [_dict(a) for a in task.artifacts]
    if task.status.HasField("message"):
        artifact["message"] = _dict(task.status.message)
    message = task.status.message if task.status.HasField("message") else None
    return TaskUpdate(state, task.id or None, canonical_json(artifact) if artifact else None,
                      _status(task.status.state, message))


def stream_update(event: pb.StreamResponse, ref: str, last: TaskState) -> TaskUpdate:
    kind = event.WhichOneof("payload")
    if kind == "task":
        update = task_update(event.task)
        if update.upstream_ref != ref:
            raise ContractError("the agent sent an update for another task")
        return update
    if kind == "status_update":
        status = event.status_update
        if status.task_id != ref:
            raise ContractError("the agent sent an update for another task")
        message = status.status.message if status.status.HasField("message") else None
        artifact = canonical_json({"message": _dict(message)}) if message is not None else None
        return TaskUpdate(STATES.get(status.status.state, TaskState.UNCERTAIN), ref, artifact,
                          _status(status.status.state, message))
    if kind == "artifact_update":
        if event.artifact_update.task_id != ref:
            raise ContractError("the agent sent an update for another task")
        return TaskUpdate(last, ref, canonical_json({"artifact": _dict(event.artifact_update.artifact)}))
    if kind == "message":
        return TaskUpdate(last, ref, canonical_json({"message": _dict(event.message)}))
    raise ContractError("an empty stream event")


def message_of(request: Request, task_id: str | None = None) -> pb.Message:
    """The caller's message, as sent: parts and metadata only (nothing added)."""
    arguments = request.arguments
    if not isinstance(arguments, dict) or not isinstance(arguments.get("parts"), list):
        raise ContractError("an A2A call carries a message with parts")
    parts = []
    for part in arguments["parts"]:
        media = part.get("mediaType", "")
        if "text" in part:
            parts.append(pb.Part(text=part["text"], media_type=media))
        else:
            value = struct_pb2.Value()
            json_format.ParseDict(part["data"], value)
            parts.append(pb.Part(data=value, media_type=media))
    message = pb.Message(message_id=request.request_id, role=pb.ROLE_USER, parts=parts)
    if task_id is not None:
        message.task_id = task_id
    if arguments.get("metadata"):
        json_format.ParseDict(arguments["metadata"], message.metadata)
    return message


def _error_code(exc: A2AError) -> str:
    name = type(exc).__name__.removesuffix("Error")
    code = re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower() or "error"
    return code[:32] if re.fullmatch(r"[a-z0-9_]{1,32}", code[:32]) else "error"


class A2AAdapter(Adapter):
    protocol = PROTOCOL

    def features(self, target: Target) -> Features:
        return Features(frozenset({Mode.TASK}), cancellable=True)

    # -- discovery -----------------------------------------------------------------------------

    async def discover(self, target: Target) -> list[CapabilityDescriptor]:
        card_url = target.destination["card_url"]
        async with await _client(target, card_url, MAX_CARD_BYTES) as http:
            response = await http.get(card_url, headers={"Accept": "application/json"})
            body = await response.aread()
        if response.status_code != 200:
            raise CardError(f"the Agent Card answered HTTP {response.status_code}")
        descriptors, skipped = validate_card(body)
        for reason in skipped:
            _log.warning("Agent %s: a skill is not exposed (%s)", target.namespace, reason[:200])
        if not descriptors:
            raise CardError("the Agent Card has no skill that can be exposed")
        return descriptors

    # -- calls -----------------------------------------------------------------------------------

    async def _send(self, request: Request, message: pb.Message) -> TaskUpdate:
        target = request.target
        url = target.destination["url"]
        try:
            http = await _client(target, url, MAX_RESPONSE_BYTES)
        except CredentialUnavailable as exc:
            raise NotSent(ProtocolStatus(PROTOCOL, "credential_unavailable")) from exc
        except UpstreamError as exc:
            raise NotSent(ProtocolStatus(PROTOCOL, "upstream_unavailable")) from exc
        async with http:
            transport = JsonRpcTransport(http, pb.AgentCard(), url)
            send = pb.SendMessageRequest(message=message,
                                         configuration=pb.SendMessageConfiguration(return_immediately=True))
            try:
                response = await transport.send_message(send)
            except A2AError as exc:
                if _never_connected(exc):
                    raise NotSent(ProtocolStatus(PROTOCOL, "upstream_unavailable")) from exc
                if _answered(exc):
                    return TaskUpdate(TaskState.FAILED, message.task_id or None, None,
                                      ProtocolStatus(PROTOCOL, _error_code(exc)))
                raise                          # sent, outcome unknown: the ledger records it as uncertain
        if response.HasField("task"):
            return task_update(response.task)
        if response.HasField("message"):
            return TaskUpdate(TaskState.COMPLETED, message.task_id or None,
                              canonical_json({"message": _dict(response.message)}))
        raise ContractError("the agent answered with neither a task nor a message")

    async def start_task(self, request: Request) -> TaskUpdate:
        return await self._send(request, message_of(request))

    async def continue_task(self, request: Request, upstream_ref: str) -> TaskUpdate:
        return await self._send(request, message_of(request, task_id=upstream_ref))

    async def task_status(self, target: Target, upstream_ref: str) -> TaskUpdate:
        url = target.destination["url"]
        async with await _client(target, url, MAX_RESPONSE_BYTES) as http:
            task = await JsonRpcTransport(http, pb.AgentCard(), url).get_task(
                pb.GetTaskRequest(id=upstream_ref, history_length=0))
        update = task_update(task)
        if update.upstream_ref != upstream_ref:
            raise ContractError("the agent answered for another task")
        return update

    async def subscribe_task(self, target: Target, upstream_ref: str) -> AsyncIterator[TaskUpdate]:
        url = target.destination["url"]
        last = TaskState.WORKING
        async with await _client(target, url, MAX_STREAM_BYTES) as http:
            transport = JsonRpcTransport(http, pb.AgentCard(), url)
            async for event in transport.subscribe(pb.SubscribeToTaskRequest(id=upstream_ref)):
                update = stream_update(event, upstream_ref, last)
                last = update.state
                yield update

    async def find_task(self, target: Target, request_id: str) -> TaskUpdate | None:
        return None          # A2A cannot look a task up by the message that started it

    async def cancel(self, target: Target, request_id: str, upstream_ref: str | None = None) -> CancelResult:
        if not upstream_ref:
            return CancelResult.UNCONFIRMED          # nothing to name: the start's outcome is not known
        url = target.destination["url"]
        try:
            http = await _client(target, url, MAX_RESPONSE_BYTES)
        except UpstreamError:
            return CancelResult.UNCONFIRMED
        try:
            async with http:
                transport = JsonRpcTransport(http, pb.AgentCard(), url)
                answer = await transport.cancel_task(pb.CancelTaskRequest(id=upstream_ref))
                if answer.id != upstream_ref or answer.status.state != pb.TASK_STATE_CANCELED:
                    return CancelResult.SENT
                # Verified: the agent still reports it canceled when asked separately.
                again = await transport.get_task(pb.GetTaskRequest(id=upstream_ref, history_length=0))
                if again.id == upstream_ref and again.status.state == pb.TASK_STATE_CANCELED:
                    return CancelResult.CONFIRMED
                return CancelResult.SENT
        except A2AError as exc:
            return CancelResult.SENT if _answered(exc) else CancelResult.UNCONFIRMED
        except Exception:
            return CancelResult.UNCONFIRMED


def _answered(exc: A2AError) -> bool:
    """The agent answered with an A2A (JSON-RPC) error. The SDK raises those as
    ``A2AError`` subclasses; transport failures (timeouts, broken connections, HTTP
    errors, unparseable bodies) are ``A2AClientError``."""
    return not isinstance(exc, A2AClientError)


def _never_connected(exc: A2AError) -> bool:
    """The connection itself failed, so nothing was sent."""
    return isinstance(exc, A2AClientError) and isinstance(exc.__cause__, httpx.ConnectError)


class Adapters:
    """The back-end adapters by protocol, for discovery (the registry's refresh and
    the configuration sync): each upstream is discovered by its protocol's adapter."""

    def __init__(self, adapters: dict[str, Adapter]):
        self.by_protocol = dict(adapters)

    async def discover(self, target: Target) -> list[CapabilityDescriptor]:
        adapter = self.by_protocol.get(target.protocol)
        if adapter is None:
            raise ContractError(f"no adapter for protocol {target.protocol!r}")
        return await adapter.discover(target)
