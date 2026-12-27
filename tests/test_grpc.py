"""Phase 4d-1: the gRPC back-end adapter.

Against a real loopback grpcio server (``grpc_server.Server``, no generated code):
registration, untrusted and bounded descriptors (file and reflection), method
identity and schemas, unary calls and server streams through the dispatcher,
deadlines, cancellation, status and trailer mapping, stream limits, descriptor
binding, pinned channels (plaintext to loopback, TLS by name to a checked address)
and the MCP front end over unary methods."""
import asyncio
import datetime
import json
import socket

import grpc
import pytest
from google.protobuf import descriptor_pb2

from omnilink import grpc_backend, upstream
from omnilink.config_sync import target_of
from omnilink.core.adapter import EventKind, Limits, Status
from omnilink.core.dispatch import Denied, Dispatcher, StreamClosed
from omnilink.core.policy import Evaluator
from omnilink.core.registry import Registry
from omnilink.core.store import Store
from omnilink.grpc_backend import (DescriptorError, GRPCAdapter, GRPCConfigError, load_files, methods,
                                   parse_descriptor_set, parse_grpc)

import grpc_server
from grpc_server import Server, descriptor_set

GET = 'grpc:billing/billing.v1.Items/GetItem'
LIST = 'grpc:billing/billing.v1.Items/ListItems'
FAIL = 'grpc:billing/billing.v1.Items/Fail'


def discovered(file_list):
    return methods(load_files(file_list), file_list)


class World:
    def __init__(self, tmp_path, server, limits=None, **entry):
        self.server = server
        self.path = tmp_path / 'billing.pb'
        self.path.write_bytes(descriptor_set())
        self.store = Store(tmp_path / 'grpc.db')
        self.reg = Registry(self.store)
        self.adapter = GRPCAdapter()
        spec = {'namespace': 'billing', 'url': f'http://127.0.0.1:{server.port}', 'descriptor_set': str(self.path),
                'allow_private': ['127.0.0.1'], **entry}
        if spec.get('reflection'):
            spec.pop('descriptor_set')
        namespace, destination, credential_ref, flags = parse_grpc(spec)
        self.upstream = self.reg.register_upstream(namespace, 'grpc', destination, credential_ref, flags)
        self.reg.add_principal('alice')
        self.dispatcher = Dispatcher(Evaluator(self.reg), {'grpc': self.adapter},
                                     **({'limits': limits} if limits else {}))

    async def discover(self):
        u = self.reg.get_upstream(self.upstream)
        descriptors = await self.adapter.discover(target_of(u))
        self.reg.refresh_catalogue(u.id, descriptors, upstream_revision=u.revision)
        return descriptors

    def allow(self, *capabilities):
        for kind, target in [('upstream', 'billing')] + [('capability', c) for c in capabilities]:
            self.reg.grant('principal', 'alice', 'allow', kind, target, expect=self.reg.binding_for(kind, target))

    async def events(self, capability, arguments):
        out = []
        async for event in await self.dispatcher.stream('alice', capability, arguments):
            out.append(event)
        return out


@pytest.fixture
async def world(tmp_path):
    async with Server() as server:
        w = World(tmp_path, server)
        await w.discover()
        w.allow(GET, LIST, FAIL)
        try:
            yield w
        finally:
            w.store.close()


# -- registration -------------------------------------------------------------------------------------------

def test_a_grpc_service_is_registered_with_its_target_and_one_descriptor_source():
    namespace, destination, ref, flags = parse_grpc({'namespace': 'billing', 'url': 'https://billing.example:443',
                                                     'descriptor_set': '/etc/omnilink/billing.pb',
                                                     'credential': {'env': 'BILLING_TOKEN'}})
    assert destination == {'transport': 'grpc', 'url': 'https://billing.example:443',
                           'descriptor_set': '/etc/omnilink/billing.pb'}
    assert json.loads(ref) == {'env': 'BILLING_TOKEN'} and flags == {}
    _, destination, _, _ = parse_grpc({'namespace': 'b', 'url': 'http://127.0.0.1:50051', 'reflection': True})
    assert destination == {'transport': 'grpc', 'url': 'http://127.0.0.1:50051', 'reflection': True}
    base = {'namespace': 'b', 'url': 'https://b.example:443'}
    for bad, message in (({**base}, 'exactly one'),
                         ({**base, 'descriptor_set': '/x.pb', 'reflection': True}, 'exactly one'),
                         ({**base, 'reflection': 'yes'}, 'reflection must be'),
                         ({**base, 'descriptor_set': 'x.pb'}, 'absolute'),
                         ({**base, 'url': 'https://b.example', 'reflection': True}, 'explicit port'),
                         ({**base, 'url': 'https://b.example:443/svc', 'reflection': True}, 'no path'),
                         ({**base, 'url': 'grpc://b.example:443', 'reflection': True}, 'http or https'),
                         ({**base, 'reflection': True, 'target': 'x'}, 'unknown gRPC fields'),
                         ({**base, 'namespace': 'B', 'reflection': True}, 'namespace')):
        with pytest.raises(GRPCConfigError, match=message):
            parse_grpc(bad)


# -- descriptors -------------------------------------------------------------------------------------------------

def test_methods_become_capabilities_with_proto3_json_schemas():
    found = discovered(grpc_server.files())
    assert [d.name for d in found.descriptors] == ['billing.v1.Items/Fail', 'billing.v1.Items/GetItem',
                                                   'billing.v1.Items/ListItems', 'billing.v1.Items/Upload']
    upload = {d.name: d for d in found.descriptors}['billing.v1.Items/Upload'].annotations['grpc']
    assert upload['client_streaming'] is True and upload['server_streaming'] is False and found.unavailable == []
    get = {d.name: d for d in found.descriptors}['billing.v1.Items/GetItem']
    schema = get.input_schema
    assert schema['type'] == 'object' and schema['additionalProperties'] is False
    properties = schema['properties']
    assert properties['itemId'] == {'type': 'string'} and properties['count'] == {'type': 'integer'}
    assert properties['tags'] == {'type': 'array', 'items': {'type': 'string'}}
    assert properties['status'] == {'type': 'string', 'enum': ['STATUS_UNSPECIFIED', 'ACTIVE', 'ARCHIVED']}
    assert properties['price'] == {'$ref': '#/$defs/billing.v1.Money'}
    assert schema['$defs']['billing.v1.Money']['properties']['units']['type'] == ['integer', 'string']
    meta = get.annotations['grpc']
    assert meta['display'] == 'Items_GetItem' and meta['server_streaming'] is False
    assert {d.name: d for d in found.descriptors}['billing.v1.Items/ListItems'].annotations['grpc']['server_streaming']


def test_any_change_to_the_descriptor_closure_changes_every_methods_revision():
    before = {d.name: d.revision() for d in discovered(grpc_server.files()).descriptors}
    after = {d.name: d.revision() for d in discovered(grpc_server.files(comment_field='comment')).descriptors}
    assert before.keys() == after.keys() and all(before[n] != after[n] for n in before)
    again = {d.name: d.revision() for d in discovered(grpc_server.files()).descriptors}
    assert again == before


def test_untrusted_descriptors_are_bounded_and_unusable_ones_are_refused():
    with pytest.raises(DescriptorError, match='too large'):
        parse_descriptor_set(b'\x00' * (grpc_backend.MAX_DESCRIPTOR_BYTES + 1))
    with pytest.raises(DescriptorError, match='not a FileDescriptorSet'):
        parse_descriptor_set(b'\xff\xff\xff')
    common, main = grpc_server.files()
    with pytest.raises(DescriptorError, match='import is missing'):
        load_files([main])
    with pytest.raises(DescriptorError, match='twice'):
        load_files([common, common, main])
    cyclic = descriptor_pb2.FileDescriptorProto(name='a.proto', dependency=['b.proto'])
    with pytest.raises(DescriptorError, match='cyclic'):
        load_files([cyclic, descriptor_pb2.FileDescriptorProto(name='b.proto', dependency=['a.proto'])])
    # google.protobuf.Any (arbitrary embedded types) is not supported.
    any_file = descriptor_pb2.FileDescriptorProto(name='google/protobuf/any.proto', package='google.protobuf',
                                                  syntax='proto3')
    any_file.message_type.add(name='Any', field=[grpc_server._field('type_url', 1, grpc_server.F.TYPE_STRING),
                                                 grpc_server._field('value', 2, grpc_server.F.TYPE_BYTES)])
    common, main = grpc_server.files(extra_method={'name': 'Wrap', 'input_type': '.google.protobuf.Any',
                                                   'output_type': '.billing.v1.Item'})
    main.dependency.append('google/protobuf/any.proto')
    found = discovered([any_file, common, main])
    assert 'billing.v1.Items/Wrap' not in [d.name for d in found.descriptors]
    assert any('Any is not supported' in u for u in found.unavailable)


# -- unary calls ----------------------------------------------------------------------------------------------------

async def test_a_unary_call_reaches_the_service_with_validated_arguments(world, monkeypatch):
    result = await world.dispatcher.call('alice', GET, {'itemId': 'a1', 'count': 2, 'tags': ['x'],
                                                        'price': {'currency': 'EUR', 'units': '12'},
                                                        'status': 'ACTIVE'})
    assert result.status == Status.COMPLETED
    assert result.value == {'message': {'itemId': 'a1'}, 'trailers': {'x-served-by': 'test'}}
    name, request, metadata = world.server.calls[-1]
    assert name == 'GetItem' and request == {'itemId': 'a1', 'count': 2, 'tags': ['x'],
                                            'price': {'currency': 'EUR', 'units': '12'}, 'status': 'ACTIVE'}
    for bad in ({'unknown': 1}, {'count': 'two'}, {'status': 'GONE'}, {'tags': 'x'}, {'price': {'units': 'lots'}}):
        with pytest.raises(Denied, match='do not match'):
            await world.dispatcher.call('alice', GET, bad)
    assert len(world.server.calls) == 1


async def test_statuses_map_to_failures_or_uncertain_outcomes(world):
    world.server.fail['Fail'] = (grpc.StatusCode.NOT_FOUND, 'internal detail: db=prod-7',
                                 (('x-reason', 'missing'), ('x-long', 'y' * 300), ('k-bin', b'\x01')))
    result = await world.dispatcher.call('alice', FAIL, {'itemId': 'a'})
    assert result.status == Status.FAILED and (result.error.protocol, result.error.code) == ('grpc', 'NOT_FOUND')
    assert 'prod-7' not in result.error.message and json.loads(result.error.detail_json) == {
        'trailers': {'x-reason': 'missing'}}
    for code in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.INTERNAL, grpc.StatusCode.UNKNOWN):
        world.server.fail['Fail'] = (code, 'x', ())
        assert (await world.dispatcher.call('alice', FAIL, {})).status == Status.UNCERTAIN


async def test_a_deadline_ends_the_call_as_uncertain_and_cancels_it_upstream(tmp_path):
    async with Server() as server:
        w = World(tmp_path, server, limits=Limits(default_deadline=0.5))
        await w.discover()
        w.allow(GET)
        server.hang = True
        result = await w.dispatcher.call('alice', GET, {'itemId': 'a'})
        assert result.status == Status.UNCERTAIN
        await asyncio.wait_for(server.cancelled.wait(), 5)
        w.store.close()


async def test_an_oversized_response_is_uncertain(world):
    world.server.big = grpc_backend.MAX_MESSAGE_BYTES + 10
    result = await world.dispatcher.call('alice', GET, {'itemId': 'a'})
    assert result.status == Status.UNCERTAIN and result.value_json is None


# -- server streams ------------------------------------------------------------------------------------------------------

async def test_a_server_stream_relays_messages_then_status_and_trailers(world):
    events = await world.events(LIST, {'limit': 3})
    assert [e.kind for e in events] == [EventKind.DATA] * 3 + [EventKind.TRAILER, EventKind.END]
    assert [e.payload for e in events[:3]] == [{'itemId': '0'}, {'itemId': '1'}, {'itemId': '2'}]
    assert events[3].payload == {'status': 'OK', 'trailers': {'x-items': '3'}}
    world.server.fail['ListItems'] = (grpc.StatusCode.PERMISSION_DENIED, 'no', (('x-why', 'quota'),))
    failed = await world.events(LIST, {})
    assert [e.kind for e in failed] == [EventKind.DATA, EventKind.TRAILER, EventKind.END]
    assert failed[1].payload == {'status': 'PERMISSION_DENIED', 'trailers': {'x-why': 'quota'}}
    with pytest.raises(Exception):
        await world.dispatcher.call('alice', LIST, {})              # a stream is not unary


async def test_stream_limits_end_the_stream_and_cancel_the_call(tmp_path):
    async with Server() as server:
        w = World(tmp_path, server, limits=Limits(max_events=2, default_deadline=1.0))
        await w.discover()
        w.allow(LIST)
        server.stream_items = [{'itemId': str(i)} for i in range(50)]
        with pytest.raises(StreamClosed):
            await w.events(LIST, {})
        # A stream that stops producing ends at the deadline, and the call is cancelled upstream.
        server.hang = True
        stream = await w.dispatcher.stream('alice', LIST, {})
        with pytest.raises(StreamClosed):
            async for _ in stream:
                pass
        await asyncio.wait_for(server.cancelled.wait(), 5)
        w.store.close()


async def test_closing_a_stream_early_cancels_the_upstream_call(tmp_path):
    async with Server() as server:
        w = World(tmp_path, server, limits=Limits(default_deadline=30))
        await w.discover()
        w.allow(LIST)
        server.stream_items = [{'itemId': '0'}, {'itemId': '1'}]
        server.hang = False
        stream = await w.dispatcher.stream('alice', LIST, {})
        first = await anext(stream)
        assert first.payload == {'itemId': '0'}
        server.hang = True
        await stream.aclose()
        assert server.calls and len(server.calls) == 1
        w.store.close()


# -- descriptors bind every call ---------------------------------------------------------------------------------------

async def test_a_call_never_uses_descriptors_other_than_the_approved_ones(world):
    assert (await world.dispatcher.call('alice', GET, {'itemId': 'a'})).status == Status.COMPLETED
    # The file changes after review; this process forgets what it discovered.
    world.path.write_bytes(descriptor_set(comment_field='comment'))
    world.adapter._methods.clear()
    result = await world.dispatcher.call('alice', GET, {'itemId': 'b'})
    assert result.status == Status.FAILED and result.reason == 'not_sent'
    assert result.error is None or result.error.code in ('descriptors_changed', 'not_sent')
    assert [c[1].get('itemId') for c in world.server.calls] == ['a']
    # Refreshing the catalogue suspends the grant until it is reviewed again.
    await world.discover()
    with pytest.raises(Denied):
        await world.dispatcher.call('alice', GET, {'itemId': 'c'})


async def test_reflection_discovers_the_same_methods_and_revisions(tmp_path):
    async with Server(reflection=True) as server:
        w = World(tmp_path, server, reflection=True)
        by_reflection = {d.name: d.revision() for d in await w.discover()}
        from_file = {d.name: d.revision() for d in discovered(grpc_server.files()).descriptors}
        assert by_reflection == from_file
        w.allow(GET)
        assert (await w.dispatcher.call('alice', GET, {'itemId': 'r'})).status == Status.COMPLETED
        w.store.close()


# -- channels ---------------------------------------------------------------------------------------------------------------

def _rebinding(monkeypatch, host, first='127.0.0.1', later='169.254.169.254'):
    answers = []
    real = upstream.anyio.getaddrinfo

    async def resolve(name, port, *args, **kwargs):
        if name == host:
            answers.append(name)
            address = first if len(answers) == 1 else later
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, port))]
        return await real(name, port, *args, **kwargs)

    monkeypatch.setattr(upstream.anyio, 'getaddrinfo', resolve)
    return answers


async def test_channels_dial_the_checked_address_and_never_resolve_again(tmp_path, monkeypatch):
    async with Server() as server:
        w = World(tmp_path, server, url=f'http://billing.test:{server.port}')
        await w.discover()
        w.allow(GET)
        answers = _rebinding(monkeypatch, 'billing.test')
        for _ in range(3):
            answers.clear()
            result = await w.dispatcher.call('alice', GET, {'itemId': 'p'})
            assert result.status == Status.COMPLETED and answers == ['billing.test']
        _rebinding(monkeypatch, 'billing.test', first='169.254.169.254')
        result = await w.dispatcher.call('alice', GET, {'itemId': 'refused'})
        assert result.status == Status.FAILED and result.reason == 'not_sent'
        _rebinding(monkeypatch, 'billing.test', first='10.1.2.3')
        result = await w.dispatcher.call('alice', GET, {'itemId': 'plaintext'})
        assert result.status == Status.FAILED and result.reason == 'not_sent'      # plaintext only to loopback
        assert [c[1]['itemId'] for c in server.calls] == ['p', 'p', 'p']
        w.store.close()


async def test_environment_proxies_are_never_used(tmp_path, monkeypatch):
    for name in ('http_proxy', 'https_proxy', 'grpc_proxy', 'HTTP_PROXY', 'HTTPS_PROXY'):
        monkeypatch.setenv(name, 'http://127.0.0.1:9')
    monkeypatch.delenv('no_proxy', raising=False)
    monkeypatch.delenv('NO_PROXY', raising=False)
    async with Server() as server:
        w = World(tmp_path, server)
        await w.discover()
        w.allow(GET)
        assert (await w.dispatcher.call('alice', GET, {'itemId': 'direct'})).status == Status.COMPLETED
        w.store.close()


def _certificate(name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


async def test_tls_verifies_the_registered_name_while_dialing_the_checked_address(tmp_path, monkeypatch):
    cert, key = _certificate('billing.test')
    ca = tmp_path / 'ca.pem'
    ca.write_bytes(cert)
    server = Server()
    await server.start(grpc.ssl_server_credentials([(key, cert)]))
    try:
        # The service's own CA file (5c-2) instead of the default roots.
        w = World(tmp_path, server, url=f'https://billing.test:{server.port}', allow_private=['127.0.0.1'],
                  tls={'ca_file': str(ca)})
        _rebinding(monkeypatch, 'billing.test', later='127.0.0.1')
        await w.discover()
        w.allow(GET)
        assert (await w.dispatcher.call('alice', GET, {'itemId': 'tls'})).status == Status.COMPLETED
        # The CA file is read for each connection: replaced by one that does not sign
        # the server's certificate, the next call is refused before anything is sent.
        other, _ = _certificate('other.test')
        ca.write_bytes(other)
        # The failed handshake is seen at once: not sent, well before the deadline
        # (whose cancellation would make it uncertain).
        w.dispatcher.limits = Limits(default_deadline=10)
        started = asyncio.get_running_loop().time()
        result = await w.dispatcher.call('alice', GET, {'itemId': 'wrong-ca'})
        assert result.status == Status.FAILED and result.reason == 'not_sent'
        assert asyncio.get_running_loop().time() - started < 5
        assert [c[1]['itemId'] for c in server.calls] == ['tls']
        w.store.close()
    finally:
        await server.stop()


async def test_mutual_tls_sends_the_configured_client_certificate(tmp_path, monkeypatch):
    cert, key = _certificate('billing.test')
    client_cert, client_key = _certificate('omnilink-client')
    (tmp_path / 'ca.pem').write_bytes(cert)
    (tmp_path / 'client.pem').write_bytes(client_cert)
    key_file = tmp_path / 'client.key'
    key_file.write_bytes(client_key)
    key_file.chmod(0o600)
    server = Server()
    await server.start(grpc.ssl_server_credentials([(key, cert)], root_certificates=client_cert,
                                                   require_client_auth=True))
    try:
        w = World(tmp_path, server, url=f'https://billing.test:{server.port}', allow_private=['127.0.0.1'],
                  tls={'ca_file': str(tmp_path / 'ca.pem'), 'client_cert': str(tmp_path / 'client.pem'),
                       'client_key': str(key_file)})
        _rebinding(monkeypatch, 'billing.test', later='127.0.0.1')
        await w.discover()
        w.allow(GET)
        assert (await w.dispatcher.call('alice', GET, {'itemId': 'mtls'})).status == Status.COMPLETED
        # A client key readable by others is refused before any connection.
        key_file.chmod(0o644)
        result = await w.dispatcher.call('alice', GET, {'itemId': 'exposed'})
        assert result.status == Status.FAILED and result.reason == 'not_sent'
        assert [c[1]['itemId'] for c in server.calls] == ['mtls']
        w.store.close()
    finally:
        await server.stop()


def test_grpc_services_cannot_ask_for_tls_1_3_only(tmp_path):
    from omnilink.grpc_backend import GRPCConfigError
    with pytest.raises(GRPCConfigError, match='not available for gRPC'):
        parse_grpc({'namespace': 'billing', 'url': 'https://billing.test:443', 'reflection': True,
                    'tls': {'min_version': '1.3'}})


async def test_the_credential_is_sent_as_metadata_and_a_missing_one_sends_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv('BILLING_TOKEN', 'grpc-secret')
    async with Server() as server:
        w = World(tmp_path, server, credential={'env': 'BILLING_TOKEN'})
        await w.discover()
        w.allow(GET)
        assert (await w.dispatcher.call('alice', GET, {'itemId': 'c'})).status == Status.COMPLETED
        assert server.calls[-1][2]['authorization'] == 'Bearer grpc-secret'
        monkeypatch.delenv('BILLING_TOKEN')
        result = await w.dispatcher.call('alice', GET, {'itemId': 'none'})
        assert result.status == Status.FAILED and result.reason == 'not_sent' and len(server.calls) == 1
        w.store.close()


# -- through the MCP front end and the configuration file ---------------------------------------------------------------

async def test_mcp_clients_call_unary_methods_and_never_see_streams(tmp_path):
    from fastmcp.exceptions import ToolError
    from omnilink.front import build_front
    from conftest import client, serve
    from test_front import Setup
    async with Server() as server:
        path = tmp_path / 'billing.pb'
        path.write_bytes(descriptor_set())
        setup = Setup(tmp_path)
        cfg = setup.config()
        cfg['grpc'] = [{'namespace': 'billing', 'url': f'http://127.0.0.1:{server.port}', 'descriptor_set': str(path),
                        'allow_private': ['127.0.0.1']}]
        cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + [GET, LIST, FAIL]
        setup.write(cfg)
        server.fail['Fail'] = (grpc.StatusCode.FAILED_PRECONDITION, 'secret detail', ())
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                async with client(url, setup.alice) as c:
                    tools = {t.name: t for t in await c.list_tools()}
                    assert {'billing__Items_GetItem', 'billing__Items_Fail'} <= set(tools)
                    assert not [n for n in tools if 'ListItems' in n or 'Upload' in n]
                    assert tools['billing__Items_GetItem'].description.startswith('gRPC billing.v1.Items/GetItem')
                    result = await c.call_tool('billing__Items_GetItem', {'itemId': 'm1'})
                    assert json.loads(result.content[0].text) == {'itemId': 'm1'}
                    assert result.structured_content['trailers'] == {'x-served-by': 'test'}
                    with pytest.raises(ToolError, match='gRPC status FAILED_PRECONDITION') as raised:
                        await c.call_tool('billing__Items_Fail', {})
                    assert 'secret' not in str(raised.value)
                    with pytest.raises(ToolError, match='INVALID_ARGUMENTS'):
                        await c.call_tool('billing__Items_GetItem', {'itemId': 1})
                async with client(url, setup.bob) as c:
                    assert not [t for t in await c.list_tools() if t.name.startswith('billing__')]
                    with pytest.raises(ToolError, match='not permitted'):
                        await c.call_tool('billing__Items_GetItem', {'itemId': 'b'})
        assert [c[1].get('itemId') for c in server.calls] == ['m1', None]


def test_the_management_api_registers_grpc_upstreams():
    from omnilink.management import Refused, _server
    body = {'namespace': 'billing', 'transport': 'grpc', 'url': 'https://billing.example:443',
            'descriptor_set': '/etc/omnilink/billing.pb'}
    namespace, destination, _, _, _, protocol = _server(body)
    assert (namespace, protocol, destination['transport']) == ('billing', 'grpc', 'grpc')
    with pytest.raises(Refused):
        _server({**body, 'base_url': 'https://x.example/'})
    with pytest.raises(GRPCConfigError):
        _server({**body, 'reflection': True})
