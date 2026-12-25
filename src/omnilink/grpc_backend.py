"""The gRPC back-end adapter (4d-1): registered gRPC services behind the neutral contract.

OmniLink proxies gRPC; it never runs services. This adapter calls a registered gRPC
server through the pinned ``grpcio`` (1.85.4, aio), and nothing from grpcio or
protobuf crosses into the core: messages are converted between the core's JSON and
protobuf with the upstream's descriptors at run time, so no generated code ships.

**Registration.** A gRPC upstream has protocol ``grpc`` and is registered by an
administrator (the configuration file's ``grpc[]`` or the management API with
``transport: "grpc"``), never from discovery. Its destination is:

- ``url``: ``https://host:port`` (TLS) or ``http://host:port`` (plaintext, which
  the destination check allows only to loopback, as for every HTTP upstream);
- the descriptors: ``descriptor_set``, an absolute path to a ``FileDescriptorSet``
  (``protoc --include_imports --descriptor_set_out``), so what is reviewed is what
  is called; or ``reflection: true``, server reflection on the same registered
  target, bounded and untrusted.

A credential (``credential``, read at use time) is sent as request metadata to that
target only; ``allow_private`` approves private addresses. All of these are
material: any change is a new upstream revision.

**Channels are pinned** (the owner's decision). Each channel resolves the host once,
checks every address (``upstream.checked_addresses``) and dials the first checked
address as a literal (``ipv4:``/``ipv6:`` target), so gRPC's resolver never looks
the name up and there is no client-side load balancing or re-resolution. With TLS,
the registered host name is the authority and the TLS target name (SNI and
certificate check). Proxies from the environment, retries and service configs from
DNS are disabled; one channel per call.

**Methods.** Each method of each service in the descriptors becomes a capability
``grpc:<namespace>/<package.Service>/<Method>`` (the architecture's rule: the full
method name). Names must be ASCII protobuf identifiers (``[A-Za-z_][A-Za-z0-9_]*``
segments); anything else is not exposed. A method's input schema is JSON Schema
2020-12 generated from its request message (proto3 JSON mapping; message types by
reference in ``$defs``); ``google.protobuf.Any`` is not supported. The whole
descriptor closure of the method (a hash of its files) feeds the capability
revision, and **every call uses exactly the descriptors that revision was computed
from**: a changed descriptor file or reflection answer is never used for a call
approved against the old one.

**Interaction modes**: unary and server streaming (4d-1), client and bidirectional
streaming (4d-2), each declared per method from its descriptor. Input stream
messages pass the core's stream checks (kind, strict JSON, size, count, the
aggregate budget, guardrails, re-authorization before each hand-over) and are then
encoded one by one against the method's descriptor (unknown fields refused); an
input the core refuses or that does not encode ends the call.

**Outcomes.**

- A refused destination, a missing credential, a request that does not encode, or
  a channel that never connected: ``NotSent``.
- A status from the server that means it answered (``INVALID_ARGUMENT``,
  ``NOT_FOUND``, ``PERMISSION_DENIED``, ...): failed with protocol status
  ``grpc/<CODE>``; the status message is not passed on, the trailing metadata is,
  filtered (``trailers``).
- ``DEADLINE_EXCEEDED``, ``CANCELLED``, ``UNAVAILABLE``, ``UNKNOWN``, ``INTERNAL``,
  ``DATA_LOSS``, ``RESOURCE_EXHAUSTED`` (which a client also raises for an oversized
  response) and anything else after the request may have been sent: left to the
  dispatcher, which records it as uncertain; never retried automatically.
- Server streams yield one ``data`` event per message (backpressure: one message is
  read per event requested), then a ``trailer`` event with the status and filtered
  trailers, then ``end``. The dispatcher bounds events, sizes and time.
- Cancellation: before the call started, ``CONFIRMED``; after, gRPC delivers a
  cancellation (RST_STREAM) without confirmation, so ``SENT``.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator

import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory

from .capabilities import NAMESPACE
from .core.adapter import (Adapter, CancelResult, ContractError, Event, EventKind, Features, Mode, NotSent,
                           ProtocolStatus, Request, Result, Target)
from .core.model import CapabilityDescriptor, canonical_json
from .tls import UpstreamTLS, parse_upstream_tls
from .upstream import parse_entry_allow_private, private_networks  # noqa: F401
from .upstream import (Credential, CredentialUnavailable, UpstreamError, check_url_syntax, checked_addresses,
                       credential_headers)

_log = logging.getLogger("omnilink.grpc")

PROTOCOL = "grpc"
MAX_DESCRIPTOR_BYTES = 4 << 20
MAX_FILES = 256
MAX_SERVICES = 64
MAX_METHODS = 512
MAX_MESSAGE_BYTES = 4 << 20
MAX_SCHEMA_BYTES = 64 << 10           # the dispatcher's bound on a capability schema
MAX_ENUM_VALUES = 512
MAX_DEPTH = 32
CONNECT_TIMEOUT = 10.0
DEFAULT_TIMEOUT = 30.0
_IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
SERVICE_NAME = re.compile(rf"{_IDENT}(\.{_IDENT}){{0,15}}")
METHOD_NAME = re.compile(_IDENT)
_TRAILER_KEY = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_PRINTABLE = re.compile(r"[\x20-\x7e]{0,256}")
# Statuses after which the server may have acted without an outcome reaching us.
UNCERTAIN = frozenset({"DEADLINE_EXCEEDED", "CANCELLED", "UNAVAILABLE", "UNKNOWN", "INTERNAL", "DATA_LOSS",
                       "RESOURCE_EXHAUSTED"})
_WRAPPERS = {"google.protobuf.DoubleValue": "number", "google.protobuf.FloatValue": "number",
             "google.protobuf.Int64Value": "int64", "google.protobuf.UInt64Value": "int64",
             "google.protobuf.Int32Value": "integer", "google.protobuf.UInt32Value": "integer",
             "google.protobuf.BoolValue": "boolean", "google.protobuf.StringValue": "string",
             "google.protobuf.BytesValue": "string"}
_STRINGS = {"google.protobuf.Timestamp", "google.protobuf.Duration", "google.protobuf.FieldMask"}
_F = descriptor_pb2.FieldDescriptorProto
_INT32 = {_F.TYPE_INT32, _F.TYPE_SINT32, _F.TYPE_SFIXED32, _F.TYPE_UINT32, _F.TYPE_FIXED32}
_INT64 = {_F.TYPE_INT64, _F.TYPE_SINT64, _F.TYPE_SFIXED64, _F.TYPE_UINT64, _F.TYPE_FIXED64}


class GRPCConfigError(ValueError):
    pass


class DescriptorError(ValueError):
    """The descriptors cannot be used at all."""


class Unavailable(ValueError):
    """One method cannot be exposed."""


# -- registration ----------------------------------------------------------------------------------

def parse_grpc(entry: Any) -> tuple[str, dict, str | None, dict]:
    """One ``grpc[]`` entry (or management API body), validated, as
    ``(namespace, destination, credential_ref, flags)``."""
    if not isinstance(entry, dict):
        raise GRPCConfigError("each gRPC service must be an object")
    allowed = {"namespace", "url", "descriptor_set", "reflection", "credential", "allow_private", "tls"}
    if set(entry) - allowed:
        raise GRPCConfigError("unknown gRPC fields; allowed: " + ", ".join(sorted(allowed)))
    namespace = entry.get("namespace")
    if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
        raise GRPCConfigError("gRPC namespace must match [a-z][a-z0-9-]{0,23}")
    url = entry.get("url")
    if not isinstance(url, str):
        raise GRPCConfigError("a gRPC service needs a url (https://host:port, or http:// to loopback)")
    try:
        scheme, host, port = check_url_syntax(url)
    except UpstreamError as exc:
        raise GRPCConfigError(str(exc)) from exc
    rest = url.split("://", 1)[1]
    if "/" in rest.rstrip("/") or "?" in rest or "#" in rest or ":" not in rest.split("]")[-1]:
        raise GRPCConfigError("a gRPC url is scheme://host:port with an explicit port and no path")
    destination = {"transport": "grpc", "url": f"{scheme}://{rest.rstrip('/')}"}
    file, reflection = entry.get("descriptor_set"), entry.get("reflection", False)
    if not isinstance(reflection, bool):
        raise GRPCConfigError("reflection must be true or false")
    if (file is None) == (not reflection):
        raise GRPCConfigError("a gRPC service needs exactly one of descriptor_set or reflection: true")
    if file is not None:
        if not isinstance(file, str) or not Path(file).is_absolute() or "\0" in file:
            raise GRPCConfigError("descriptor_set must be an absolute path")
        destination["descriptor_set"] = file
    else:
        destination["reflection"] = True
    credential_ref = None
    if "credential" in entry:
        try:
            Credential.parse(entry["credential"]).require_own(namespace)
        except UpstreamError as exc:
            raise GRPCConfigError(str(exc)) from exc
        credential_ref = canonical_json(entry["credential"])
    flags: dict = {}
    parse_entry_allow_private(entry, flags, GRPCConfigError)
    parse_upstream_tls(entry, flags, GRPCConfigError, grpc=True)
    return namespace, destination, credential_ref, flags


# -- descriptors ------------------------------------------------------------------------------------

def load_files(files: list[descriptor_pb2.FileDescriptorProto]) -> descriptor_pool.DescriptorPool:
    """A pool from untrusted file descriptors, added in dependency order (bounded)."""
    if len(files) > MAX_FILES:
        raise DescriptorError("too many descriptor files")
    by_name = {}
    for f in files:
        if f.name in by_name:
            raise DescriptorError("a descriptor file appears twice")
        by_name[f.name] = f
    pool = descriptor_pool.DescriptorPool()
    added: set[str] = set()

    def add(name: str, stack: tuple = ()):
        if name in added:
            return
        if name in stack or len(stack) > MAX_FILES:
            raise DescriptorError("descriptor imports are cyclic")
        f = by_name.get(name)
        if f is None:
            raise DescriptorError(f"a descriptor import is missing: {name[:128]!r}")
        for dependency in f.dependency:
            add(dependency, stack + (name,))
        try:
            pool.Add(f)
        except Exception as exc:          # protobuf raises TypeError or its own errors
            raise DescriptorError("the descriptors are not valid") from exc
        added.add(name)

    for name in sorted(by_name):
        add(name)
    return pool


def parse_descriptor_set(body: bytes) -> list[descriptor_pb2.FileDescriptorProto]:
    if len(body) > MAX_DESCRIPTOR_BYTES:
        raise DescriptorError("the descriptor set is too large")
    try:
        fds = descriptor_pb2.FileDescriptorSet.FromString(body)
    except Exception as exc:
        raise DescriptorError("the descriptor set is not a FileDescriptorSet") from exc
    return list(fds.file)


def _closure(pool, file_desc) -> list[bytes]:
    seen, out = set(), []

    def walk(f):
        if f.name in seen:
            return
        seen.add(f.name)
        for d in f.dependencies:
            walk(d)
        proto = descriptor_pb2.FileDescriptorProto()
        f.CopyToProto(proto)
        out.append(proto.SerializeToString(deterministic=True))

    walk(file_desc)
    return sorted(out)


class _Schemas:
    def __init__(self):
        self.defs: dict[str, Any] = {}

    def message(self, desc, depth: int = 0) -> dict:
        name = desc.full_name
        if depth > MAX_DEPTH:
            raise Unavailable("the request message is nested too deeply")
        if name == "google.protobuf.Any":
            raise Unavailable("google.protobuf.Any is not supported")
        if name in _STRINGS:
            return {"type": "string"}
        if name == "google.protobuf.Struct":
            return {"type": "object"}
        if name == "google.protobuf.Value":
            return {}
        if name == "google.protobuf.ListValue":
            return {"type": "array"}
        if name in _WRAPPERS:
            return self._scalar_kind(_WRAPPERS[name])
        if name not in self.defs:
            self.defs[name] = True
            properties = {f.json_name: self.field(f, depth + 1) for f in desc.fields}
            self.defs[name] = {"type": "object", "additionalProperties": False, "properties": properties}
        return {"$ref": f"#/$defs/{name}"}

    @staticmethod
    def _scalar_kind(kind: str) -> dict:
        if kind == "int64":
            return {"type": ["integer", "string"], "pattern": "^-?[0-9]{1,20}$"}
        return {"type": kind}

    def scalar(self, f, depth: int) -> dict:
        if f.type == _F.TYPE_MESSAGE:
            return self.message(f.message_type, depth)
        if f.type == _F.TYPE_ENUM:
            names = [v.name for v in f.enum_type.values]
            if len(names) > MAX_ENUM_VALUES:
                raise Unavailable("an enum has too many values")
            return {"type": "string", "enum": names}
        if f.type in _INT32:
            return {"type": "integer"}
        if f.type in _INT64:
            return self._scalar_kind("int64")
        if f.type in (_F.TYPE_DOUBLE, _F.TYPE_FLOAT):
            return {"type": "number"}
        if f.type == _F.TYPE_BOOL:
            return {"type": "boolean"}
        if f.type in (_F.TYPE_STRING, _F.TYPE_BYTES):
            return {"type": "string"}
        raise Unavailable("unsupported field type")

    def field(self, f, depth: int) -> dict:
        if f.type == _F.TYPE_MESSAGE and f.message_type.GetOptions().map_entry:
            value = f.message_type.fields_by_name["value"]
            return {"type": "object", "additionalProperties": self.scalar(value, depth)}
        if f.is_repeated:
            return {"type": "array", "items": self.scalar(f, depth)}
        return self.scalar(f, depth)


@dataclass(frozen=True)
class Method:
    name: str                 # "<package.Service>/<Method>"
    path: str                 # "/<package.Service>/<Method>"
    input: Any                # message classes
    output: Any
    server_streaming: bool
    revision: str
    client_streaming: bool = False

    @property
    def mode(self) -> Mode:
        if self.client_streaming:
            return Mode.BIDI_STREAM if self.server_streaming else Mode.CLIENT_STREAM
        return Mode.SERVER_STREAM if self.server_streaming else Mode.UNARY


@dataclass
class Discovered:
    descriptors: list[CapabilityDescriptor]
    methods: dict[str, Method]
    unavailable: list[str]


def methods(pool, files: list[descriptor_pb2.FileDescriptorProto]) -> Discovered:
    out: list[CapabilityDescriptor] = []
    found: dict[str, Method] = {}
    unavailable: list[str] = []
    services = []
    for f in files:
        for service in f.service:
            full = f"{f.package}.{service.name}" if f.package else service.name
            if full.startswith("grpc.reflection.") or full == "grpc.health.v1.Health":
                continue
            services.append(full)
    if len(services) > MAX_SERVICES:
        raise DescriptorError("too many services")
    count = 0
    for full in sorted(set(services)):
        if not SERVICE_NAME.fullmatch(full):
            unavailable.append(f"{full[:128]!r}: the service name is not an ASCII protobuf identifier")
            continue
        service = pool.FindServiceByName(full)
        closure = hashlib.sha256(b"".join(hashlib.sha256(b).digest() for b in _closure(pool, service.file))).hexdigest()
        for method in sorted(service.methods, key=lambda m: m.name):
            count += 1
            if count > MAX_METHODS:
                raise DescriptorError("too many methods")
            name = f"{full}/{method.name}"
            if not METHOD_NAME.fullmatch(method.name):
                unavailable.append(f"{name[:200]!r}: the method name is not an ASCII protobuf identifier")
                continue
            try:
                schemas = _Schemas()
                root = schemas.message(method.input_type)
                if "$ref" not in root:
                    raise Unavailable("the request must be a message type")
                # The request message itself at the root (MCP clients expect an object
                # schema), with every message type, itself included, in $defs.
                schema = dict(schemas.defs[method.input_type.full_name])
                schema["$defs"] = dict(sorted(schemas.defs.items()))
                if len(canonical_json(schema).encode()) > MAX_SCHEMA_BYTES:
                    raise Unavailable("the request schema is too large")
                _Schemas().message(method.output_type)       # the response must be representable too
            except Unavailable as exc:
                unavailable.append(f"{name}: {exc}")
                continue
            display = f"{service.name}_{method.name}"
            annotations = {"grpc": {"service": full, "method": method.name,
                                    "input_type": method.input_type.full_name,
                                    "output_type": method.output_type.full_name,
                                    "server_streaming": method.server_streaming,
                                    "client_streaming": method.client_streaming,
                                    "descriptors_sha256": closure, "display": display}}
            descriptor = CapabilityDescriptor(name, "", schema, None, annotations)
            out.append(descriptor)
            found[name] = Method(name, "/" + name, message_factory.GetMessageClass(method.input_type),
                                 message_factory.GetMessageClass(method.output_type), method.server_streaming,
                                 descriptor.revision(), method.client_streaming)
    _display_names(out)
    for descriptor in out:          # the display name is part of the revision: recompute
        m = found[descriptor.name]
        found[descriptor.name] = Method(m.name, m.path, m.input, m.output, m.server_streaming, descriptor.revision(),
                                        m.client_streaming)
    return Discovered(out, found, unavailable)


def _display_names(descriptors: list[CapabilityDescriptor]) -> None:
    counts: dict[str, int] = {}
    for d in descriptors:
        counts[d.annotations["grpc"]["display"]] = counts.get(d.annotations["grpc"]["display"], 0) + 1
    for d in descriptors:
        name = d.annotations["grpc"]["display"]
        if counts[name] > 1 or len(name) > 40:
            name = f"{name[:30]}_{hashlib.sha256(d.name.encode()).hexdigest()[:8]}"
        d.annotations["grpc"]["display"] = name


# -- channels -----------------------------------------------------------------------------------------

def _tls_credentials(policy: UpstreamTLS) -> grpc.ChannelCredentials:
    """The service's TLS policy (5c-2): its CA file instead of gRPC's default roots,
    and its client certificate for mutual TLS, read now."""
    roots, key, chain = policy.grpc_files()        # raises TLSConfigError (an UpstreamError)
    return grpc.ssl_channel_credentials(root_certificates=roots, private_key=key, certificate_chain=chain)


async def pinned_channel(target: Target) -> tuple[grpc.aio.Channel, str]:
    """A channel to the checked address of the registered target; raises
    UpstreamError before any connection. Returns the channel and the dialed address."""
    url = target.destination["url"]
    scheme, host, port = check_url_syntax(url)
    addresses = await checked_addresses(url, private_networks(target.flags))
    address = addresses[0]
    dial = f"ipv6:[{address}]:{port}" if address.version == 6 else f"ipv4:{address}:{port}"
    authority = f"{host}:{port}" if ":" not in host else f"[{host}]:{port}"
    options = [("grpc.enable_http_proxy", 0), ("grpc.enable_retries", 0),
               ("grpc.service_config_disable_resolution", 1), ("grpc.lb_policy_name", "pick_first"),
               ("grpc.max_receive_message_length", MAX_MESSAGE_BYTES),
               ("grpc.max_send_message_length", MAX_MESSAGE_BYTES), ("grpc.default_authority", authority),
               ("grpc.use_local_subchannel_pool", 1)]
    if scheme == "https":
        options.append(("grpc.ssl_target_name_override", host))
        credentials = _tls_credentials(UpstreamTLS.from_flags(target.flags))
        return grpc.aio.secure_channel(dial, credentials, options=options), str(address)
    return grpc.aio.insecure_channel(dial, options=options), str(address)


async def _connected(channel: grpc.aio.Channel) -> None:
    """Wait until the channel is ready; raises ConnectionError on its first failure."""
    state = channel.get_state(try_to_connect=True)
    while state != grpc.ChannelConnectivity.READY:
        if state in (grpc.ChannelConnectivity.TRANSIENT_FAILURE, grpc.ChannelConnectivity.SHUTDOWN):
            raise ConnectionError("the channel could not connect")
        await channel.wait_for_state_change(state)
        state = channel.get_state(try_to_connect=True)


async def _metadata(target: Target) -> tuple[tuple[str, str], ...]:
    """The credential as call metadata, read now: before the channel connects (phase 5:
    also from the vault). Raises CredentialUnavailable or UpstreamError."""
    headers = await credential_headers(target.credential_ref, target.namespace)
    return tuple((k.lower(), v) for k, v in headers.items())


def _trailers(metadata) -> dict[str, str]:
    out = {}
    for key, value in (metadata or ()):
        if len(out) >= 16:
            break
        if not isinstance(key, str) or not _TRAILER_KEY.fullmatch(key) or key.endswith("-bin") \
                or key.startswith("grpc-") or not isinstance(value, str) or not _PRINTABLE.fullmatch(value):
            continue
        out[key] = value
    return out


def _timeout(request: Request) -> float:
    if request.deadline is None:
        return DEFAULT_TIMEOUT
    return max(0.001, request.deadline - time.monotonic())


# -- the adapter --------------------------------------------------------------------------------------

class GRPCAdapter(Adapter):
    protocol = PROTOCOL

    def __init__(self):
        self._methods: dict[tuple[str, int], dict[str, Method]] = {}
        self._calls: dict[str, dict] = {}

    def features(self, target: Target) -> Features:
        method = self._methods.get((target.upstream_id, target.upstream_revision), {}).get(target.name)
        if method is None:       # resolved (and the mode checked) at call time
            return Features(frozenset({Mode.UNARY, Mode.SERVER_STREAM, Mode.CLIENT_STREAM, Mode.BIDI_STREAM}))
        return Features(frozenset({method.mode}), cancellable=True)

    async def _files(self, target: Target) -> list[descriptor_pb2.FileDescriptorProto]:
        destination = target.destination
        if "descriptor_set" in destination:
            try:
                with open(destination["descriptor_set"], "rb") as handle:
                    body = handle.read(MAX_DESCRIPTOR_BYTES + 1)
            except OSError as exc:
                raise DescriptorError("the descriptor set cannot be read") from exc
            return parse_descriptor_set(body)
        return await self._reflect(target)

    async def _reflect(self, target: Target) -> list[descriptor_pb2.FileDescriptorProto]:
        """Server reflection on the registered target (bounded, untrusted)."""
        from grpc_reflection.v1alpha import reflection_pb2, reflection_pb2_grpc
        metadata = await _metadata(target)
        channel, _ = await pinned_channel(target)
        files: dict[str, descriptor_pb2.FileDescriptorProto] = {}
        total = 0
        async with channel:
            await asyncio.wait_for(_connected(channel), CONNECT_TIMEOUT)
            stub = reflection_pb2_grpc.ServerReflectionStub(channel)
            call = stub.ServerReflectionInfo(timeout=DEFAULT_TIMEOUT, metadata=metadata)

            async def ask(**kwargs):
                await call.write(reflection_pb2.ServerReflectionRequest(**kwargs))
                answer = await call.read()
                if answer is grpc.aio.EOF:
                    raise DescriptorError("reflection ended early")
                if answer.HasField("error_response"):
                    raise DescriptorError("reflection refused a request")
                return answer

            listed = await ask(list_services="")
            names = [s.name for s in listed.list_services_response.service][:MAX_SERVICES + 1]
            if len(names) > MAX_SERVICES:
                raise DescriptorError("too many services")
            pending = []
            for name in names:
                if name.startswith("grpc.reflection.") or name == "grpc.health.v1.Health":
                    continue
                answer = await ask(file_containing_symbol=name)
                pending.extend(answer.file_descriptor_response.file_descriptor_proto)
            while pending:
                raw = pending.pop()
                total += len(raw)
                if total > MAX_DESCRIPTOR_BYTES or len(files) >= MAX_FILES:
                    raise DescriptorError("reflection returned too much")
                proto = descriptor_pb2.FileDescriptorProto.FromString(raw)
                if proto.name in files:
                    continue
                files[proto.name] = proto
                for dependency in proto.dependency:
                    if dependency not in files:
                        answer = await ask(file_by_filename=dependency)
                        pending.extend(answer.file_descriptor_response.file_descriptor_proto)
            await call.done_writing()
        return list(files.values())

    async def discover(self, target: Target) -> list[CapabilityDescriptor]:
        files = await self._files(target)
        found = methods(load_files(files), files)
        for problem in found.unavailable:
            _log.warning("gRPC %s: not exposed: %s", target.namespace, problem)
        self._methods = {k: v for k, v in self._methods.items() if k[0] != target.upstream_id}
        self._methods[(target.upstream_id, target.upstream_revision)] = found.methods
        return found.descriptors

    async def method_for(self, target: Target, revision: str | None) -> Method | None:
        """The method ``target.name`` exactly as the capability revision ``revision``
        describes it, rediscovered if not known to this process; None if the
        descriptors no longer give that revision. Raises if discovery fails."""
        key = (target.upstream_id, target.upstream_revision)
        for attempt in range(2):
            method = self._methods.get(key, {}).get(target.name)
            if method is not None and method.revision == revision:
                return method
            if attempt == 0:
                await self.discover(target)
        return None

    async def _method(self, request: Request) -> Method:
        """The method exactly as its approved revision describes it: NotSent if the
        descriptors changed since."""
        try:
            method = await self.method_for(request.target, request.binding.capability_revision)
        except Exception as exc:
            raise NotSent(ProtocolStatus(PROTOCOL, "descriptors_unavailable")) from exc
        if method is None:
            raise NotSent(ProtocolStatus(PROTOCOL, "descriptors_changed"))
        return method

    @staticmethod
    def _encode(method: Method, payload: Any):
        """One request message from validated JSON; raises ContractError."""
        try:
            message = json_format.ParseDict(payload, method.input(), ignore_unknown_fields=False)
            size = len(message.SerializeToString())
        except (json_format.ParseError, TypeError, ValueError) as exc:
            raise ContractError("the message does not encode") from exc
        if size > MAX_MESSAGE_BYTES:
            raise ContractError("the message is too large")
        return message

    async def _prepare(self, request: Request, mode: Mode):
        method = await self._method(request)
        if method.mode != mode:
            raise NotSent(ProtocolStatus(PROTOCOL, "wrong_mode"))
        message = None
        if mode in (Mode.UNARY, Mode.SERVER_STREAM):
            try:
                message = self._encode(method, request.arguments)
            except ContractError as exc:
                raise NotSent(ProtocolStatus(PROTOCOL, "invalid_request")) from exc
        try:
            metadata = await _metadata(request.target)
            channel, _ = await pinned_channel(request.target)
        except CredentialUnavailable as exc:
            raise NotSent(ProtocolStatus(PROTOCOL, "credential_unavailable")) from exc
        except UpstreamError as exc:
            raise NotSent(ProtocolStatus(PROTOCOL, "upstream_unavailable")) from exc
        # Connect before anything is sent. A connection or TLS handshake that fails puts
        # the channel in TRANSIENT_FAILURE (grpc would retry it until the deadline):
        # that is reported at once as not sent, and the wait always ends before the
        # call's deadline, so the dispatcher's cancellation never turns a call that
        # was never sent into an uncertain one.
        try:
            await asyncio.wait_for(_connected(channel), max(0.001, min(CONNECT_TIMEOUT, _timeout(request) * 0.8)))
        except (asyncio.TimeoutError, grpc.RpcError, ConnectionError) as exc:
            await channel.close()
            raise NotSent(ProtocolStatus(PROTOCOL, "upstream_unavailable")) from exc
        return method, message, metadata, channel

    @staticmethod
    def _decode(method: Method, response) -> dict:
        try:
            return json_format.MessageToDict(response)
        except Exception as exc:
            raise ContractError("the response cannot be represented as JSON") from exc

    async def unary(self, request: Request) -> Result:
        report = {"stage": "preparing"}
        self._calls[request.request_id] = report
        try:
            method, message, metadata, channel = await self._prepare(request, Mode.UNARY)
        except BaseException:
            self._calls.pop(request.request_id, None)
            raise
        try:
            async with channel:
                call = channel.unary_unary(method.path, request_serializer=lambda m: m.SerializeToString(),
                                           response_deserializer=method.output.FromString)(
                    message, timeout=_timeout(request), metadata=metadata, wait_for_ready=False)
                report["stage"] = "sent"
                try:
                    response = await call
                except grpc.aio.AioRpcError as exc:
                    code = exc.code().name
                    if code in UNCERTAIN:
                        raise
                    detail = canonical_json({"trailers": _trailers(exc.trailing_metadata())})
                    return Result.failed(ProtocolStatus(PROTOCOL, code, "", detail))
                value = self._decode(method, response)
                trailers = _trailers(await call.trailing_metadata())
        except asyncio.CancelledError:
            raise                          # the report stays for cancel()
        except BaseException:
            self._calls.pop(request.request_id, None)
            raise
        self._calls.pop(request.request_id, None)
        return Result.completed({"message": value, "trailers": trailers})

    async def server_stream(self, request: Request) -> AsyncIterator[Event]:
        report = {"stage": "preparing"}
        self._calls[request.request_id] = report
        try:
            method, message, metadata, channel = await self._prepare(request, Mode.SERVER_STREAM)
        except BaseException:
            self._calls.pop(request.request_id, None)
            raise
        call = None
        try:
            async with channel:
                call = channel.unary_stream(method.path, request_serializer=lambda m: m.SerializeToString(),
                                            response_deserializer=method.output.FromString)(
                    message, timeout=_timeout(request), metadata=metadata, wait_for_ready=False)
                report["stage"] = "sent"
                code = "OK"
                trailing = None
                try:
                    while True:
                        response = await call.read()          # one message per event requested
                        if response is grpc.aio.EOF:
                            break
                        yield Event.of(EventKind.DATA, self._decode(method, response))
                    trailing = await call.trailing_metadata()
                except grpc.aio.AioRpcError as exc:
                    code = exc.code().name
                    if code in UNCERTAIN:
                        raise
                    trailing = exc.trailing_metadata()
                yield Event.of(EventKind.TRAILER, {"status": code, "trailers": _trailers(trailing)})
                yield Event.of(EventKind.END)
        finally:
            if call is not None and not call.done():
                call.cancel()
            if report.get("stage") != "sent" or call is None or call.done():
                self._calls.pop(request.request_id, None)

    async def _writer(self, method: Method, call, inputs: AsyncIterator[Event]) -> None:
        """Feeds the caller's input stream (already checked by the core) to the call.
        Any failure, including the core refusing an input, propagates."""
        async for event in inputs:
            if event.kind == EventKind.END:
                break
            await call.write(self._encode(method, event.payload))
        await call.done_writing()

    async def client_stream(self, request: Request, inputs: AsyncIterator[Event]) -> Result:
        report = {"stage": "preparing"}
        self._calls[request.request_id] = report
        try:
            method, _, metadata, channel = await self._prepare(request, Mode.CLIENT_STREAM)
        except BaseException:
            self._calls.pop(request.request_id, None)
            raise
        writer = None
        try:
            async with channel:
                call = channel.stream_unary(method.path, request_serializer=lambda m: m.SerializeToString(),
                                            response_deserializer=method.output.FromString)(
                    timeout=_timeout(request), metadata=metadata, wait_for_ready=False)
                report["stage"] = "sent"
                writer = asyncio.ensure_future(self._writer(method, call, inputs))
                try:
                    await writer                 # an input refused by the core ends the call here
                    response = await call
                except grpc.aio.AioRpcError as exc:
                    code = exc.code().name
                    if code in UNCERTAIN:
                        raise
                    detail = canonical_json({"trailers": _trailers(exc.trailing_metadata())})
                    return Result.failed(ProtocolStatus(PROTOCOL, code, "", detail))
                except BaseException:
                    call.cancel()
                    raise
                value = self._decode(method, response)
                trailers = _trailers(await call.trailing_metadata())
        except asyncio.CancelledError:
            raise
        except BaseException:
            self._calls.pop(request.request_id, None)
            raise
        finally:
            if writer is not None and not writer.done():
                writer.cancel()
                await asyncio.gather(writer, return_exceptions=True)
        self._calls.pop(request.request_id, None)
        return Result.completed({"message": value, "trailers": trailers})

    async def bidi_stream(self, request: Request, inputs: AsyncIterator[Event]) -> AsyncIterator[Event]:
        report = {"stage": "preparing"}
        self._calls[request.request_id] = report
        try:
            method, _, metadata, channel = await self._prepare(request, Mode.BIDI_STREAM)
        except BaseException:
            self._calls.pop(request.request_id, None)
            raise
        call = writer = read = None
        try:
            async with channel:
                call = channel.stream_stream(method.path, request_serializer=lambda m: m.SerializeToString(),
                                             response_deserializer=method.output.FromString)(
                    timeout=_timeout(request), metadata=metadata, wait_for_ready=False)
                report["stage"] = "sent"
                writer = asyncio.ensure_future(self._writer(method, call, inputs))
                code, trailing = "OK", None
                try:
                    while True:
                        read = asyncio.ensure_future(call.read())
                        done, _ = await asyncio.wait({read, writer} if not writer.done() else {read},
                                                     return_when=asyncio.FIRST_COMPLETED)
                        if writer in done and writer.exception() is not None:
                            read.cancel()
                            await asyncio.gather(read, return_exceptions=True)
                            raise writer.exception()        # the core refused an input: stop
                        if read not in done:
                            await asyncio.wait({read})
                        response, read = read.result(), None
                        if response is grpc.aio.EOF:
                            break
                        yield Event.of(EventKind.DATA, self._decode(method, response))
                    trailing = await call.trailing_metadata()
                except grpc.aio.AioRpcError as exc:
                    code = exc.code().name
                    if code in UNCERTAIN:
                        raise
                    trailing = exc.trailing_metadata()
                yield Event.of(EventKind.TRAILER, {"status": code, "trailers": _trailers(trailing)})
                yield Event.of(EventKind.END)
        finally:
            for task in (writer, read):
                if task is not None and not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            if call is not None and not call.done():
                call.cancel()
            if report.get("stage") != "sent" or call is None or call.done():
                self._calls.pop(request.request_id, None)

    async def cancel(self, target: Target, request_id: str, upstream_ref: str | None = None) -> CancelResult:
        report = self._calls.pop(request_id, None)
        if report is None:
            return CancelResult.UNSUPPORTED
        return CancelResult.SENT if report["stage"] == "sent" else CancelResult.CONFIRMED
