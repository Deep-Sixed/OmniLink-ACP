"""The native gRPC front end (4d-2): gRPC clients call registered services through OmniLink.

A gRPC listener of its own on loopback (``--grpc-port``; off by default). With the
listeners' TLS pair (5c-2) it serves TLS 1.3 only: gRPC's own TLS cannot be held to
1.3, so the gRPC server then listens only on a Unix socket in a private directory
(``0700``) and a TLS 1.3 relay on the port, with ALPN ``h2`` required, carries each
connection's bytes to it unchanged. Clients use their own
generated stubs, unchanged: the method path is the upstream's
(``/<package.Service>/<Method>``). Every call goes through the core and the gRPC
adapter (4d-1), so authorization, audit, the send boundary, deadlines, stream limits,
pinned channels and the approved descriptors all apply; OmniLink never forwards a
client's bytes to the upstream.

**Authentication.** A client token in the ``authorization`` metadata (``Bearer
<token>``), checked against the registry on every call; anything else is
``UNAUTHENTICATED``. The credential is checked again inside the send boundary and
before every message or status is released. (OAuth access tokens for gRPC are not
accepted yet.)

**Routing.** The method path names a capability ``grpc:<namespace>/<path>``. When
several registered upstreams serve the same full method name, the client names one
with the ``omnilink-namespace`` metadata; otherwise the path must match exactly one
current capability (all upstreams, not only the caller's), so a call is never
routed by what the caller happens to be granted. An unknown method, an ambiguous
one and one the caller may not call all answer ``UNIMPLEMENTED`` with the same
message.

**Messages.** Requests are decoded with the method's approved descriptors and
re-encoded by the adapter from their JSON form: only declared fields reach the
upstream (unknown fields are dropped), and a message that does not decode is
``INVALID_ARGUMENT``. Unary and server-streaming requests are exactly one message.

**Statuses.** An upstream status is returned as itself with a generic message and
the adapter's filtered trailers; a call that was not sent is ``UNAVAILABLE``; an
uncertain outcome is ``UNKNOWN`` with a message saying so; arguments that do not
match the schema are ``INVALID_ARGUMENT``.

**Limits.** 4 MiB per message each way, at most ``MAX_STREAMS_PER_PRINCIPAL``
concurrent streaming calls per principal, and the dispatcher's per-stream event,
byte and time budgets.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import shutil
import tempfile
import time
from collections import Counter
from dataclasses import replace
from typing import Any, AsyncIterator

import grpc
from google.protobuf import json_format

from .config_sync import target_of
from .core.adapter import Event, EventKind, Mode, Status
from .core.dispatch import Denied, StreamClosed
from .core.model import Capability
from .front import CoreTokenVerifier, credential_current
from .grpc_backend import MAX_MESSAGE_BYTES, Method

_log = logging.getLogger("omnilink.grpc_front")

LOOPBACK = "127.0.0.1"
NAMESPACE_KEY = "omnilink-namespace"
MAX_STREAMS_PER_PRINCIPAL = 4
UNIMPLEMENTED = "unknown method, or one you may not call; if several services share this name, " \
                "set the omnilink-namespace metadata"
_CODES = {code.name: code for code in grpc.StatusCode}


def resolve(capabilities: list[Capability], path: str, namespace: str | None) -> Capability | None:
    """The one current gRPC capability for this method path (and namespace, if given)."""
    name = path[1:] if path.startswith("/") else None
    if not name:
        return None
    found = [c for c in capabilities if c.capability_id.startswith("grpc:") and c.name == name
             and (namespace is None or c.capability_id == f"grpc:{namespace}/{name}")]
    return found[0] if len(found) == 1 else None


class _Denied(Exception):
    def __init__(self, code: grpc.StatusCode, message: str, trailers=()):
        super().__init__(message)
        self.code, self.message, self.trailers = code, message, tuple(trailers)


def _outcome(result) -> _Denied | None:
    """The status for a call's result, or None if it completed."""
    if result.status == Status.COMPLETED:
        return None
    error = result.error
    if result.status == Status.FAILED and error is not None and error.protocol == "grpc" and error.code in _CODES:
        trailers = json.loads(error.detail_json).get("trailers", {}) if error.detail_json else {}
        return _Denied(_CODES[error.code], f"the upstream returned {error.code}", trailers.items())
    if result.status == Status.FAILED and result.reason == "not_sent":
        if error is not None and error.code == "invalid_request":
            return _Denied(grpc.StatusCode.INVALID_ARGUMENT, "the request cannot be sent to the upstream")
        return _Denied(grpc.StatusCode.UNAVAILABLE, "the upstream is unavailable; the request was not sent")
    if result.status == Status.CANCELLED:
        return _Denied(grpc.StatusCode.CANCELLED, "the call was cancelled before the upstream acted")
    return _Denied(grpc.StatusCode.UNKNOWN, "the upstream's outcome is unknown: it may or may not have acted")


def _closed(exc: StreamClosed) -> _Denied:
    if exc.status == Status.FAILED and exc.reason == "not_sent":
        return _Denied(grpc.StatusCode.UNAVAILABLE, "the upstream is unavailable; the request was not sent")
    if exc.status == Status.CANCELLED:
        return _Denied(grpc.StatusCode.CANCELLED, "the stream was cancelled")
    if "deadline" in (exc.reason or ""):
        return _Denied(grpc.StatusCode.DEADLINE_EXCEEDED, "the stream exceeded its deadline")
    if "limit" in (exc.reason or "") or "too many" in (exc.reason or ""):
        return _Denied(grpc.StatusCode.RESOURCE_EXHAUSTED, "the stream exceeded OmniLink's limits")
    return _Denied(grpc.StatusCode.UNKNOWN, "the stream ended without a known outcome")


class GRPCFront:
    def __init__(self, runtime: Any):
        self.runtime = runtime
        self.verifier = CoreTokenVerifier(runtime)
        self.streams: Counter[str] = Counter()

    # -- one call -----------------------------------------------------------------------------------

    async def handle(self, path: str, request_iterator: AsyncIterator[bytes], context) -> AsyncIterator[bytes]:
        runtime = self.runtime
        try:
            principal, claims, capability, method = await self._admit(path, context)
        except _Denied as exc:
            await context.abort(exc.code, exc.message)
            return
        state = runtime.state
        remaining = context.time_remaining()
        options = {"deadline": time.monotonic() + remaining} if remaining is not None else {}

        def at_send(conn) -> str | None:
            if not state.ready:
                return "configuration not available"
            if not credential_current(conn, principal, claims):
                return "credential changed"
            return None

        def still() -> bool:
            with runtime.store.snapshot() as conn:
                return credential_current(conn, principal, claims)

        async def released() -> None:
            if not runtime.state.ready or not await asyncio.to_thread(still):
                raise _Denied(grpc.StatusCode.UNAUTHENTICATED, "unauthenticated")

        decode_failed = []

        def decode(raw: bytes) -> dict:
            try:
                return json_format.MessageToDict(method.input.FromString(raw))
            except Exception as exc:          # DecodeError, or JSON the mapping refuses
                decode_failed.append(True)
                raise _Denied(grpc.StatusCode.INVALID_ARGUMENT, "the request message does not decode") from exc

        def encode(value: dict) -> bytes:
            return json_format.ParseDict(value, method.output(), ignore_unknown_fields=True).SerializeToString()

        async def single() -> dict:
            messages = []
            async for raw in request_iterator:
                messages.append(raw)
                if len(messages) > 1:
                    break
            if len(messages) != 1:
                raise _Denied(grpc.StatusCode.INVALID_ARGUMENT, "this method takes exactly one request message")
            return decode(messages[0])

        async def inputs() -> AsyncIterator[Event]:
            async for raw in request_iterator:
                yield Event.of(EventKind.DATA, decode(raw))
            yield Event.of(EventKind.END)

        async def relay(events: AsyncIterator[Event]) -> AsyncIterator[bytes]:
            try:
                async for event in events:
                    await released()
                    if event.kind == EventKind.DATA:
                        yield encode(event.payload)
                    elif event.kind == EventKind.TRAILER:
                        payload = event.payload or {}
                        trailers = tuple((payload.get("trailers") or {}).items())
                        if payload.get("status", "OK") != "OK":
                            code = _CODES.get(payload.get("status"), grpc.StatusCode.UNKNOWN)
                            raise _Denied(code, f"the upstream returned {code.name}", trailers)
                        context.set_trailing_metadata(trailers)
            except StreamClosed as exc:
                raise _closed(exc) from exc

        streaming = method.mode != Mode.UNARY
        if streaming:
            if self.streams[principal] >= MAX_STREAMS_PER_PRINCIPAL:
                await context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too many concurrent streams")
                return
            self.streams[principal] += 1
        try:
            if method.mode == Mode.UNARY:
                result = await runtime.dispatcher.call(principal, capability.capability_id, await single(),
                                                       check=at_send, **options)
                await released()
                failure = _outcome(result)
                if failure is not None:
                    raise failure
                context.set_trailing_metadata(tuple((result.value.get("trailers") or {}).items()))
                yield encode(result.value["message"])
            elif method.mode == Mode.CLIENT_STREAM:
                result = await runtime.dispatcher.client_stream(principal, capability.capability_id, {}, inputs(),
                                                                check=at_send, **options)
                if decode_failed:
                    raise _Denied(grpc.StatusCode.INVALID_ARGUMENT, "a request message does not decode")
                await released()
                failure = _outcome(result)
                if failure is not None:
                    raise failure
                context.set_trailing_metadata(tuple((result.value.get("trailers") or {}).items()))
                yield encode(result.value["message"])
            elif method.mode == Mode.SERVER_STREAM:
                events = await runtime.dispatcher.stream(principal, capability.capability_id, await single(),
                                                         check=at_send, **options)
                async for message in relay(events):
                    yield message
            else:
                events = await runtime.dispatcher.stream(principal, capability.capability_id, {}, inputs=inputs(),
                                                         check=at_send, **options)
                async for message in relay(events):
                    yield message
        except _Denied as exc:
            if decode_failed and exc.code != grpc.StatusCode.INVALID_ARGUMENT:
                exc = _Denied(grpc.StatusCode.INVALID_ARGUMENT, "a request message does not decode")
            if exc.trailers:
                context.set_trailing_metadata(exc.trailers)
            await context.abort(exc.code, exc.message)
        except StreamClosed as exc:
            failure = _closed(exc)
            await context.abort(failure.code, failure.message)
        except Denied as exc:
            if exc.busy:
                await context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "the gateway is busy; retry later")
            if "do not match" in exc.reason:
                await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "the request does not match the method's schema")
            await context.abort(grpc.StatusCode.PERMISSION_DENIED, "the call was refused")
        finally:
            if streaming:
                self.streams[principal] -= 1
                if self.streams[principal] <= 0:
                    del self.streams[principal]

    async def _admit(self, path: str, context) -> tuple[str, dict, Capability, Method]:
        runtime = self.runtime
        metadata = {k: v for k, v in context.invocation_metadata() if isinstance(v, str)}
        if not runtime.state.ready:
            raise _Denied(grpc.StatusCode.UNAVAILABLE, "the gateway configuration is not available")
        scheme, _, token = metadata.get("authorization", "").partition(" ")
        found = await self.verifier.verify_token(token.strip()) if scheme.lower() == "bearer" else None
        if found is None:
            raise _Denied(grpc.StatusCode.UNAUTHENTICATED, "unauthenticated")
        principal, claims = found.claims["principal_id"], dict(found.claims)
        capabilities = await asyncio.to_thread(runtime.registry.all_current_capabilities)
        capability = resolve(capabilities, path, metadata.get(NAMESPACE_KEY))
        if capability is None:
            raise _Denied(grpc.StatusCode.UNIMPLEMENTED, UNIMPLEMENTED)
        decision = await asyncio.to_thread(runtime.evaluator.decide, principal, capability.capability_id)
        if not decision.allowed:
            raise _Denied(grpc.StatusCode.UNIMPLEMENTED, UNIMPLEMENTED)
        upstream = await asyncio.to_thread(runtime.registry.get_upstream, capability.upstream_id)
        try:
            method = await runtime.grpc.method_for(replace(target_of(upstream), name=capability.name),
                                                   capability.revision)
        except Exception:
            method = None
        if method is None:
            raise _Denied(grpc.StatusCode.UNAVAILABLE, "the service's descriptors are not available")
        return principal, claims, capability, method


class _Handler(grpc.GenericRpcHandler):
    """Every method path, as a raw-bytes bidirectional handler: wire-compatible with
    all four call types, which are then handled by the method's declared mode."""

    def __init__(self, front: GRPCFront):
        self.front = front

    def service(self, handler_call_details):
        path = handler_call_details.method
        if not isinstance(path, str) or len(path) > 512:
            return None

        async def handler(request_iterator, context):
            async for message in self.front.handle(path, request_iterator, context):
                yield message

        return grpc.stream_stream_rpc_method_handler(handler)


def build_server(runtime: Any, port: int, unix_path: str | None = None) -> grpc.aio.Server:
    server = grpc.aio.server(options=[("grpc.max_receive_message_length", MAX_MESSAGE_BYTES),
                                      ("grpc.max_send_message_length", MAX_MESSAGE_BYTES),
                                      ("grpc.max_concurrent_streams", 64), ("grpc.so_reuseport", 0)])
    server.add_generic_rpc_handlers((_Handler(GRPCFront(runtime)),))
    if unix_path is not None:
        if not server.add_insecure_port(f"unix:{unix_path}"):
            raise OSError("the gRPC server's private socket could not be created")
    elif server.add_insecure_port(f"{LOOPBACK}:{port}") != port:
        raise OSError(f"the gRPC port {port} is not available")
    return server


MAX_RELAY_CONNECTIONS = 256
_RELAY_CHUNK = 64 << 10


class TLSRelay:
    """TLS 1.3 on the gRPC port, relayed byte for byte to the gRPC server's private
    Unix socket. A connection without ALPN ``h2`` is closed; at most
    ``MAX_RELAY_CONNECTIONS`` are relayed at once."""

    def __init__(self, port: int, context: Any, unix_path: str):
        self.port, self.context, self.unix_path = port, context, unix_path
        self.active = 0
        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._connection, LOOPBACK, self.port, ssl=self.context,
                                                  ssl_handshake_timeout=10, reuse_address=True)

    async def _connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_object = writer.get_extra_info("ssl_object")
        if self.active >= MAX_RELAY_CONNECTIONS or ssl_object is None or ssl_object.selected_alpn_protocol() != "h2":
            writer.close()
            return
        self.active += 1
        inner_writer = None
        try:
            inner_reader, inner_writer = await asyncio.open_unix_connection(self.unix_path)
            await asyncio.gather(self._pipe(reader, inner_writer), self._pipe(inner_reader, writer),
                                 return_exceptions=True)
        except OSError:
            pass
        finally:
            self.active -= 1
            for w in (writer, inner_writer):
                if w is not None:
                    w.close()

    @staticmethod
    async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(_RELAY_CHUNK):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), 2)


async def serve(runtime: Any, port: int, tls: Any = None) -> None:
    """Serve the gRPC front end; with ``tls`` (the listeners' TLS 1.3 context with
    ALPN ``h2``), behind the TLS relay."""
    if tls is None:
        server = build_server(runtime, port)
        await server.start()
        try:
            await server.wait_for_termination()
        finally:
            await server.stop(1)
        return
    private = tempfile.mkdtemp(prefix="omnilink-grpc-")         # 0700, this user's only
    unix_path = os.path.join(private, "grpc.sock")
    server = build_server(runtime, port, unix_path)
    relay = TLSRelay(port, tls, unix_path)
    try:
        await server.start()
        await relay.start()
        await server.wait_for_termination()
    finally:
        await relay.stop()
        await server.stop(1)
        shutil.rmtree(private, ignore_errors=True)
