"""Phase 4d-2: the native gRPC front end.

Plain grpcio clients (no generated code) call OmniLink's gRPC listener, and OmniLink
calls a real loopback grpcio server behind it through the core and the gRPC adapter:
all four call types, routing (never by the caller's grants), authentication,
statuses and trailers, what is and is not forwarded, limits and the credential
re-checks."""
import asyncio
import contextlib

import grpc
import pytest
from google.protobuf import descriptor_pool, json_format, message_factory

from omnilink import grpc_front
from omnilink.grpc_front import build_server

import grpc_server
from conftest import free_port
from grpc_server import Server
from test_front import Setup

CHAT = {'name': 'Chat', 'input_type': '.billing.v1.Item', 'output_type': '.billing.v1.Item',
        'client_streaming': True, 'server_streaming': True}
CAPS = ['grpc:billing/billing.v1.Items/' + m for m in ('GetItem', 'ListItems', 'Upload', 'Chat', 'Fail')]


def file_list():
    return grpc_server.files(extra_method=CHAT)


POOL = descriptor_pool.DescriptorPool()
for _f in file_list():
    POOL.Add(_f)


def cls(name):
    return message_factory.GetMessageClass(POOL.FindMessageTypeByName(name))


Item, GetItemRequest, ListRequest = cls('billing.v1.Item'), cls('billing.v1.GetItemRequest'), cls('billing.v1.ListRequest')


class World:
    def __init__(self, setup, runtime, server, port):
        self.setup, self.runtime, self.server, self.port = setup, runtime, server, port

    @contextlib.asynccontextmanager
    async def channel(self):
        async with grpc.aio.insecure_channel(f'127.0.0.1:{self.port}') as channel:
            yield channel

    def metadata(self, who='alice', **extra):
        token = {'alice': self.setup.alice, 'bob': self.setup.bob}.get(who, who)
        out = [('authorization', f'Bearer {token}')] if token else []
        return tuple(out + list(extra.items()))

    async def unary(self, method, request, response_cls=Item, who='alice', raw=False, **kwargs):
        async with self.channel() as channel:
            call = channel.unary_unary(f'/billing.v1.Items/{method}',
                                       request_serializer=(lambda b: b) if raw else (lambda m: m.SerializeToString()),
                                       response_deserializer=response_cls.FromString)(
                request, metadata=kwargs.pop('metadata', self.metadata(who)), **kwargs)
            response = await call
            return response, await call.trailing_metadata()


@contextlib.asynccontextmanager
async def world(tmp_path, *, alice=CAPS, bob=(), extra_grpc=()):
    async with Server(file_list=file_list()) as server:
        path = tmp_path / 'billing.pb'
        from google.protobuf import descriptor_pb2
        path.write_bytes(descriptor_pb2.FileDescriptorSet(file=file_list()).SerializeToString())
        setup = Setup(tmp_path)
        cfg = setup.config()
        cfg['grpc'] = [{'namespace': 'billing', 'url': f'http://127.0.0.1:{server.port}', 'descriptor_set': str(path),
                        'allow_private': ['127.0.0.1']}] + [
            {'namespace': ns, 'url': f'http://127.0.0.1:{server.port}', 'descriptor_set': str(path),
             'allow_private': ['127.0.0.1']} for ns in extra_grpc]
        cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + list(alice)
        cfg['clients'][1]['allow'] = list(bob)
        setup.write(cfg)
        async with setup.runtime() as runtime:
            port = free_port()
            front = build_server(runtime, port)
            await front.start()
            try:
                yield World(setup, runtime, server, port)
            finally:
                await front.stop(0)


def code_of(raised):
    return raised.value.code()


# -- the four call types ------------------------------------------------------------------------------------

async def test_unary_calls_relay_the_response_and_filtered_trailers(tmp_path):
    async with world(tmp_path) as w:
        response, trailers = await w.unary('GetItem', GetItemRequest(item_id='a1', count=2))
        assert response.item_id == 'a1'
        assert dict(trailers) == {'x-served-by': 'test'}
        name, request, metadata = w.server.calls[-1]
        assert name == 'GetItem' and request == {'itemId': 'a1', 'count': 2}
        assert 'authorization' not in metadata                    # the client's token never reaches the upstream


async def test_only_declared_fields_reach_the_upstream(tmp_path):
    async with world(tmp_path) as w:
        raw = GetItemRequest(item_id='a2').SerializeToString() + b'\xfa\x06\x05hello'     # unknown field 111
        response, _ = await w.unary('GetItem', raw, raw=True)
        assert response.item_id == 'a2' and w.server.calls[-1][1] == {'itemId': 'a2'}
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('GetItem', b'\xff\xff\xff', raw=True)
        assert code_of(raised) == grpc.StatusCode.INVALID_ARGUMENT
        assert len(w.server.calls) == 1


async def test_server_streams_relay_messages_then_status(tmp_path):
    async with world(tmp_path) as w:
        async with w.channel() as channel:
            call = channel.unary_stream('/billing.v1.Items/ListItems', request_serializer=lambda m: m.SerializeToString(),
                                        response_deserializer=Item.FromString)(ListRequest(limit=3), metadata=w.metadata())
            items = [item.item_id async for item in call]
            assert items == ['0', '1', '2'] and dict(await call.trailing_metadata()) == {'x-items': '3'}
            w.server.fail['ListItems'] = (grpc.StatusCode.PERMISSION_DENIED, 'secret reason', (('x-why', 'quota'),))
            call = channel.unary_stream('/billing.v1.Items/ListItems', request_serializer=lambda m: m.SerializeToString(),
                                        response_deserializer=Item.FromString)(ListRequest(), metadata=w.metadata())
            seen = []
            with pytest.raises(grpc.aio.AioRpcError) as raised:
                async for item in call:
                    seen.append(item.item_id)
            assert seen == ['partial'] and code_of(raised) == grpc.StatusCode.PERMISSION_DENIED
            assert 'secret' not in raised.value.details() and dict(raised.value.trailing_metadata()) == {'x-why': 'quota'}


async def test_client_streams_and_bidirectional_streams(tmp_path):
    async with world(tmp_path) as w:
        async with w.channel() as channel:
            upload = channel.stream_unary('/billing.v1.Items/Upload', request_serializer=lambda m: m.SerializeToString(),
                                          response_deserializer=Item.FromString)

            async def items(*ids):
                for i in ids:
                    yield Item(item_id=i)

            response = await upload(items('u1', 'u2', 'u3'), metadata=w.metadata())
            assert response.item_id == 'uploaded:3'
            assert [c[1]['itemId'] for c in w.server.calls if c[0] == 'Upload'] == ['u1', 'u2', 'u3']
            chat = channel.stream_stream('/billing.v1.Items/Chat', request_serializer=lambda m: m.SerializeToString(),
                                         response_deserializer=Item.FromString)(items('c1', 'c2'), metadata=w.metadata())
            assert [m.item_id async for m in chat] == ['echo:c1', 'echo:c2']


async def test_a_unary_method_takes_exactly_one_message(tmp_path):
    async with world(tmp_path) as w:
        async with w.channel() as channel:
            call = channel.stream_stream('/billing.v1.Items/GetItem', request_serializer=lambda m: m.SerializeToString(),
                                         response_deserializer=Item.FromString)

            async def two():
                yield GetItemRequest(item_id='x')
                yield GetItemRequest(item_id='y')

            with pytest.raises(grpc.aio.AioRpcError) as raised:
                [m async for m in call(two(), metadata=w.metadata())]
            assert code_of(raised) == grpc.StatusCode.INVALID_ARGUMENT
        assert w.server.calls == []


# -- authentication, authority and routing --------------------------------------------------------------------------

async def test_callers_without_a_token_or_authority_get_nothing(tmp_path):
    async with world(tmp_path, bob=('grpc:billing/billing.v1.Items/Fail',)) as w:
        for who, expected in ((None, grpc.StatusCode.UNAUTHENTICATED), ('not-a-token-' + 'x' * 40,
                                                                       grpc.StatusCode.UNAUTHENTICATED)):
            with pytest.raises(grpc.aio.AioRpcError) as raised:
                await w.unary('GetItem', GetItemRequest(item_id='a'), who=who)
            assert code_of(raised) == expected
        answers = []
        for method in ('GetItem', 'Nope'):
            with pytest.raises(grpc.aio.AioRpcError) as raised:
                await w.unary(method, GetItemRequest(item_id='b'), who='bob')
            answers.append((code_of(raised), raised.value.details()))
        assert answers[0] == answers[1] and answers[0][0] == grpc.StatusCode.UNIMPLEMENTED
        assert w.server.calls == []


async def test_a_method_served_twice_needs_the_namespace_and_is_never_routed_by_grants(tmp_path):
    """billing and billing2 both serve billing.v1.Items; Alice holds only billing2's
    GetItem. Without the namespace the call is ambiguous (never routed to the one
    she holds); with it, it goes exactly there."""
    async with world(tmp_path, alice=['grpc:billing2/billing.v1.Items/GetItem'], extra_grpc=('billing2',)) as w:
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('GetItem', GetItemRequest(item_id='a'))
        assert code_of(raised) == grpc.StatusCode.UNIMPLEMENTED
        response, _ = await w.unary('GetItem', GetItemRequest(item_id='n2'),
                                    metadata=w.metadata(**{'omnilink-namespace': 'billing2'}))
        assert response.item_id == 'n2'
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('GetItem', GetItemRequest(item_id='n1'), metadata=w.metadata(**{'omnilink-namespace': 'billing'}))
        assert code_of(raised) == grpc.StatusCode.UNIMPLEMENTED
        assert [c[1]['itemId'] for c in w.server.calls] == ['n2']


# -- statuses, limits and the credential re-checks ---------------------------------------------------------------------

async def test_upstream_statuses_come_back_as_themselves_without_their_message(tmp_path):
    async with world(tmp_path) as w:
        w.server.fail['Fail'] = (grpc.StatusCode.NOT_FOUND, 'internal: db=prod-7', (('x-reason', 'missing'),))
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('Fail', GetItemRequest(item_id='f'))
        assert code_of(raised) == grpc.StatusCode.NOT_FOUND and 'prod-7' not in raised.value.details()
        assert dict(raised.value.trailing_metadata()) == {'x-reason': 'missing'}
        w.server.fail['Fail'] = (grpc.StatusCode.INTERNAL, 'boom', ())
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('Fail', GetItemRequest(item_id='f'))
        assert code_of(raised) == grpc.StatusCode.UNKNOWN and 'may or may not' in raised.value.details()


async def test_a_client_deadline_bounds_the_upstream_call(tmp_path):
    async with world(tmp_path) as w:
        w.server.hang = True
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('GetItem', GetItemRequest(item_id='slow'), timeout=1.0)
        assert code_of(raised) in (grpc.StatusCode.DEADLINE_EXCEEDED, grpc.StatusCode.UNKNOWN)
        await asyncio.wait_for(w.server.cancelled.wait(), 10)


async def test_streams_are_limited_per_principal(tmp_path):
    async with world(tmp_path) as w:
        w.server.hang = True
        async with w.channel() as channel:
            method = channel.unary_stream('/billing.v1.Items/ListItems', request_serializer=lambda m: m.SerializeToString(),
                                          response_deserializer=Item.FromString)
            calls = [method(ListRequest(), metadata=w.metadata()) for _ in range(grpc_front.MAX_STREAMS_PER_PRINCIPAL)]
            readers = [asyncio.ensure_future(c.read()) for c in calls]
            for _ in range(200):
                if len(w.server.calls) >= grpc_front.MAX_STREAMS_PER_PRINCIPAL:
                    break
                await asyncio.sleep(0.05)
            assert len(w.server.calls) == grpc_front.MAX_STREAMS_PER_PRINCIPAL
            extra = method(ListRequest(), metadata=w.metadata())
            with pytest.raises(grpc.aio.AioRpcError) as raised:
                await extra.read()
            assert code_of(raised) == grpc.StatusCode.RESOURCE_EXHAUSTED
            for c in calls:
                c.cancel()
            await asyncio.gather(*readers, return_exceptions=True)


async def test_the_send_boundary_rechecks_the_credential(tmp_path, monkeypatch):
    async with world(tmp_path) as w:
        monkeypatch.setattr(grpc_front, 'credential_current', lambda conn, principal, claims: False)
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('GetItem', GetItemRequest(item_id='late'))
        assert code_of(raised) in (grpc.StatusCode.PERMISSION_DENIED, grpc.StatusCode.UNAUTHENTICATED)
        assert w.server.calls == []


async def test_a_rotated_token_is_refused(tmp_path):
    import json
    from omnilink.auth import hash_token, new_token
    from test_front import until
    async with world(tmp_path) as w:
        await w.unary('GetItem', GetItemRequest(item_id='before'))
        cfg = json.loads(w.setup.path.read_text())
        cfg['clients'][0]['token_sha256'] = hash_token(new_token())
        w.setup.write(cfg)

        async def refused():
            try:
                await w.unary('GetItem', GetItemRequest(item_id='polling'))
            except grpc.aio.AioRpcError as exc:
                return exc.code() == grpc.StatusCode.UNAUTHENTICATED
            return False

        await until(refused)
        sent = len(w.server.calls)
        with pytest.raises(grpc.aio.AioRpcError):
            await w.unary('GetItem', GetItemRequest(item_id='after'))
        assert len(w.server.calls) == sent


def test_the_cli_refuses_a_grpc_port_shared_with_another_listener(tmp_path):
    import subprocess
    import sys
    result = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(tmp_path / 'none.json'),
                             '--port', '18800', '--grpc-port', '18800'], capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
