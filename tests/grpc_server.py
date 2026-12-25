"""A small gRPC server on a loopback port for the 4d tests, with no generated code:
its descriptors are built here, its handlers are generic, and it can serve
reflection. It records every call (method, request as JSON, metadata)."""
from __future__ import annotations

import asyncio
import socket

import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory

F = descriptor_pb2.FieldDescriptorProto


def _field(name, number, kind, label=F.LABEL_OPTIONAL, type_name=None):
    field = F(name=name, number=number, type=kind, label=label)
    if type_name:
        field.type_name = type_name
    return field


def files(extra_method=None, package='billing.v1', comment_field=None):
    """The test API's file descriptors: billing.v1.Items with GetItem (unary),
    ListItems (server streaming), Upload (client streaming), Fail (unary)."""
    common = descriptor_pb2.FileDescriptorProto(name='billing/v1/common.proto', package=package, syntax='proto3')
    common.message_type.add(name='Money', field=[_field('currency', 1, F.TYPE_STRING),
                                                 _field('units', 2, F.TYPE_INT64)])
    main = descriptor_pb2.FileDescriptorProto(name='billing/v1/items.proto', package=package, syntax='proto3',
                                              dependency=['billing/v1/common.proto'])
    status = main.enum_type.add(name='Status')
    for i, n in enumerate(['STATUS_UNSPECIFIED', 'ACTIVE', 'ARCHIVED']):
        status.value.add(name=n, number=i)
    get = main.message_type.add(name='GetItemRequest', field=[
        _field('item_id', 1, F.TYPE_STRING), _field('count', 2, F.TYPE_INT32),
        _field('tags', 3, F.TYPE_STRING, F.LABEL_REPEATED),
        _field('price', 4, F.TYPE_MESSAGE, type_name=f'.{package}.Money'),
        _field('status', 5, F.TYPE_ENUM, type_name=f'.{package}.Status')])
    if comment_field:
        get.field.add(name=comment_field, number=6, type=F.TYPE_STRING, label=F.LABEL_OPTIONAL)
    main.message_type.add(name='Item', field=[
        _field('item_id', 1, F.TYPE_STRING), _field('note', 2, F.TYPE_STRING),
        _field('price', 3, F.TYPE_MESSAGE, type_name=f'.{package}.Money'),
        _field('children', 4, F.TYPE_MESSAGE, F.LABEL_REPEATED, type_name=f'.{package}.Item')])
    main.message_type.add(name='ListRequest', field=[_field('limit', 1, F.TYPE_INT32)])
    service = main.service.add(name='Items')
    service.method.add(name='GetItem', input_type=f'.{package}.GetItemRequest', output_type=f'.{package}.Item')
    service.method.add(name='ListItems', input_type=f'.{package}.ListRequest', output_type=f'.{package}.Item',
                       server_streaming=True)
    service.method.add(name='Upload', input_type=f'.{package}.Item', output_type=f'.{package}.Item',
                       client_streaming=True)
    service.method.add(name='Fail', input_type=f'.{package}.GetItemRequest', output_type=f'.{package}.Item')
    if extra_method:
        service.method.add(**extra_method)
    return [common, main]


def descriptor_set(*args, **kwargs) -> bytes:
    return descriptor_pb2.FileDescriptorSet(file=files(*args, **kwargs)).SerializeToString()


class Server:
    """``port``, ``calls`` (method, request JSON, metadata dict); ``fail`` maps a
    method to ``(grpc.StatusCode, message, trailers)``; ``hang`` makes calls wait;
    ``stream_items`` is what ListItems sends."""

    def __init__(self, *, reflection=False, file_list=None):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.pool = descriptor_pool.DescriptorPool()
        for f in (file_list or files()):
            self.pool.Add(f)
        self.calls: list[tuple[str, dict, dict]] = []
        self.fail: dict[str, tuple] = {}
        self.hang = False
        self.stream_items = [{'itemId': str(i)} for i in range(3)]
        self.big = 0
        self.started = asyncio.Event()
        self.cancelled = asyncio.Event()
        self.reflection = reflection
        self._server = None

    def _cls(self, name):
        return message_factory.GetMessageClass(self.pool.FindMessageTypeByName(name))

    def _handlers(self):
        service = self.pool.FindServiceByName('billing.v1.Items')
        handlers = {}
        for method in service.methods:
            request_cls, response_cls = self._cls(method.input_type.full_name), self._cls(method.output_type.full_name)
            name = method.name
            if method.client_streaming and method.server_streaming:
                async def chat(request_iterator, context, _name=name):
                    metadata = {k: v for k, v in context.invocation_metadata()}
                    async for request in request_iterator:
                        self.calls.append((_name, json_format.MessageToDict(request), metadata))
                        self.started.set()
                        if self.hang:
                            try:
                                await asyncio.sleep(3600)
                            except asyncio.CancelledError:
                                self.cancelled.set()
                                raise
                        yield response_cls(item_id='echo:' + request.item_id)
                handlers[name] = grpc.stream_stream_rpc_method_handler(
                    chat, request_deserializer=request_cls.FromString, response_serializer=response_cls.SerializeToString)
            elif method.client_streaming:
                async def upload(request_iterator, context, _name=name):
                    metadata = {k: v for k, v in context.invocation_metadata()}
                    count = 0
                    async for request in request_iterator:
                        count += 1
                        self.calls.append((_name, json_format.MessageToDict(request), metadata))
                    return response_cls(item_id=f'uploaded:{count}')
                handlers[name] = grpc.stream_unary_rpc_method_handler(
                    upload, request_deserializer=request_cls.FromString, response_serializer=response_cls.SerializeToString)
            elif method.server_streaming:
                async def stream(request, context, _name=name):
                    await self._record(_name, request, context)
                    if _name in self.fail:
                        code, message, trailers = self.fail[_name]
                        yield response_cls(**{'item_id': 'partial'})
                        context.set_trailing_metadata(trailers)
                        await context.abort(code, message)
                    for item in self.stream_items:
                        if self.hang:
                            try:
                                await asyncio.sleep(3600)
                            except asyncio.CancelledError:
                                self.cancelled.set()
                                raise
                        yield json_format.ParseDict(item, response_cls())
                    context.set_trailing_metadata((('x-items', str(len(self.stream_items))),))
                handlers[name] = grpc.unary_stream_rpc_method_handler(
                    stream, request_deserializer=request_cls.FromString, response_serializer=response_cls.SerializeToString)
            else:
                async def unary(request, context, _name=name):
                    await self._record(_name, request, context)
                    if self.hang:
                        try:
                            await asyncio.sleep(3600)
                        except asyncio.CancelledError:
                            self.cancelled.set()
                            raise
                    if _name in self.fail:
                        code, message, trailers = self.fail[_name]
                        context.set_trailing_metadata(trailers)
                        await context.abort(code, message)
                    context.set_trailing_metadata((('x-served-by', 'test'), ('grpc-internal', 'no'),
                                                   ('secret-bin', b'\x00')))
                    item = response_cls(item_id=getattr(request, 'item_id', ''), note='x' * self.big)
                    return item
                handlers[name] = grpc.unary_unary_rpc_method_handler(
                    unary, request_deserializer=request_cls.FromString, response_serializer=response_cls.SerializeToString)
        return grpc.method_handlers_generic_handler('billing.v1.Items', handlers)

    async def _record(self, name, request, context):
        metadata = {k: v for k, v in context.invocation_metadata()}
        self.calls.append((name, json_format.MessageToDict(request), metadata))
        self.started.set()

    async def start(self, credentials=None):
        self._server = grpc.aio.server()
        self._server.add_generic_rpc_handlers((self._handlers(),))
        if self.reflection:
            from grpc_reflection.v1alpha import reflection
            reflection.enable_server_reflection(('billing.v1.Items', reflection.SERVICE_NAME), self._server,
                                                pool=self.pool)
        address = f'127.0.0.1:{self.port}'
        if credentials is None:
            self._server.add_insecure_port(address)
        else:
            self._server.add_secure_port(address, credentials)
        await self._server.start()
        return self

    async def stop(self):
        if self._server is not None:
            await self._server.stop(0)

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *exc):
        await self.stop()
