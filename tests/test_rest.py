"""Phase 4c-1: the REST back-end adapter, OpenAPI registration and pinned resolution.

Against a real loopback REST API (``rest_api.API``): registration, bounded and
untrusted OpenAPI documents, deterministic operation identity, schema validation of
bodies before anything is sent, destinations (the registered base URL only, whatever
the document's servers say, and pinned DNS), credentials, outcomes and bounds, and
the MCP front end over REST operations."""
import asyncio
import copy
import json
import socket

import httpcore
import httpx
import pytest

from omnilink import rest_backend, upstream
from omnilink.config_sync import target_of
from omnilink.core.adapter import CancelResult, Limits, Status
from omnilink.core.dispatch import Denied, Dispatcher
from omnilink.core.policy import Evaluator
from omnilink.core.registry import Registry
from omnilink.core.store import Store
from omnilink.rest_backend import (APIConfigError, PinnedTransport, RESTAdapter, build_request, parse_api,
                                   response_value)
from omnilink.rest_openapi import (MAX_DOCUMENT_BYTES, DocumentError, Unavailable, canonical_template,
                                   load_document, operations)

from rest_api import OPENAPI, API

GET_ITEM = 'rest:billing/GET /items/{id}'
CREATE = 'rest:billing/POST /items'
FILE = 'rest:billing/GET /files/{name}'


def doc(paths, version='3.1.0', **extra):
    return {'openapi': version, 'info': {'title': 't', 'version': '1'}, 'paths': paths, **extra}


def op(**fields):
    return {'responses': {'200': {'description': 'ok'}}, **fields}


def names(document):
    return [o.descriptor.name for o in operations(document).operations]


class World:
    def __init__(self, path, api, **entry):
        self.api = api
        self.store = Store(path)
        self.reg = Registry(self.store)
        self.adapter = RESTAdapter()
        spec = {'namespace': 'billing', 'base_url': api.url, 'openapi_url': api.origin + '/openapi.json',
                'allow_private': ['127.0.0.1'], **entry}
        namespace, destination, credential_ref, flags = parse_api(spec)
        self.upstream = self.reg.register_upstream(namespace, 'rest', destination, credential_ref, flags)
        for principal in ('alice', 'bob'):
            self.reg.add_principal(principal)
        self.dispatcher = Dispatcher(Evaluator(self.reg), {'rest': self.adapter})

    async def discover(self):
        u = self.reg.get_upstream(self.upstream)
        descriptors = await self.adapter.discover(target_of(u))
        self.reg.refresh_catalogue(u.id, descriptors, upstream_revision=u.revision)
        return descriptors

    def allow(self, capability, principal='alice'):
        for kind, target in (('upstream', 'billing'), ('capability', capability)):
            self.reg.grant('principal', principal, 'allow', kind, target, expect=self.reg.binding_for(kind, target))

    async def call(self, capability, arguments, principal='alice'):
        return await self.dispatcher.call(principal, capability, arguments)


@pytest.fixture
async def world(tmp_path):
    async with API() as api:
        w = World(tmp_path / 'rest.db', api)
        await w.discover()
        for capability in (GET_ITEM, CREATE, FILE):
            w.allow(capability)
        try:
            yield w
        finally:
            w.store.close()


# -- registration ----------------------------------------------------------------------------------------------

def test_an_api_is_registered_with_its_base_url_and_one_document_source():
    namespace, destination, credential_ref, flags = parse_api(
        {'namespace': 'billing', 'base_url': 'https://api.example/v1/', 'openapi_url': 'https://api.example/spec',
         'credential': {'env': 'BILLING_TOKEN'}})
    assert destination == {'transport': 'rest', 'base_url': 'https://api.example/v1',
                           'openapi_url': 'https://api.example/spec'}
    assert json.loads(credential_ref) == {'env': 'BILLING_TOKEN'} and flags == {} and namespace == 'billing'
    _, destination, _, _ = parse_api({'namespace': 'b', 'base_url': 'https://api.example',
                                      'openapi_file': '/etc/omnilink/billing.yaml'})
    assert destination['openapi_file'] == '/etc/omnilink/billing.yaml'
    base = {'namespace': 'b', 'base_url': 'https://api.example/v1'}
    for bad, message in (({**base}, 'exactly one'),
                         ({**base, 'openapi_url': 'https://a.example/s', 'openapi_file': '/s'}, 'exactly one'),
                         ({**base, 'openapi_url': 'https://other.example/spec'}, 'same origin'),
                         ({**base, 'openapi_url': 'http://api.example/spec'}, 'same origin'),
                         ({**base, 'openapi_file': 'relative.yaml'}, 'absolute'),
                         ({**base, 'base_url': 'https://api.example/v1?x=1', 'openapi_file': '/s'}, 'query'),
                         ({**base, 'base_url': 'https://api.example/{v}', 'openapi_file': '/s'}, 'template'),
                         ({**base, 'base_url': 'https://api.example/a/../b', 'openapi_file': '/s'}, "'..'"),
                         ({**base, 'base_url': 'https://u:p@api.example/', 'openapi_file': '/s'}, 'credentials'),
                         ({**base, 'base_url': 'ftp://api.example/', 'openapi_file': '/s'}, 'http or https'),
                         ({**base, 'openapi_file': '/s', 'servers': []}, 'unknown API fields'),
                         ({**base, 'openapi_file': '/s', 'allow_private': 1}, 'allow_private'),
                         ({**base, 'namespace': 'Bad', 'openapi_file': '/s'}, 'namespace')):
        with pytest.raises(APIConfigError, match=message):
            parse_api(bad)


# -- documents -------------------------------------------------------------------------------------------------

def test_openapi_30_yaml_and_31_json_are_accepted_and_nothing_else():
    yaml_doc = b"openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  /a:\n    get:\n      responses:\n" \
               b"        200: {description: ok}\n"
    assert names(load_document(yaml_doc)) == ['GET /a']
    assert names(load_document(json.dumps(doc({'/a': {'get': op()}})).encode())) == ['GET /a']
    for body, message in ((b"swagger: '2.0'\npaths: {}", 'Swagger 2.0'),
                          (json.dumps(doc({}, version='4.0.0')).encode(), '3.0.x or 3.1.x'),
                          (json.dumps(doc({}, version='3.2')).encode(), '3.0.x or 3.1.x'),
                          (b'[1, 2]', 'not an object'),
                          (b'{"openapi": "3.1.0", "openapi": "3.0.0", "paths": {}}', 'duplicate'),
                          (b'{"openapi": "3.1.0", "paths": {}, "x": NaN}', 'non-JSON'),
                          (b'openapi: 3.1.0\npaths: {}\nx: &a [1]\ny: *a\n', 'anchors'),
                          (b'openapi: 3.1.0\npaths: {}\nx: !!python/object:os.system {}\n', 'not valid'),
                          (b'openapi: 3.1.0\npaths: {}\nx: !!set {a: null}\n', 'unsupported YAML type'),
                          (b'\xff\xfe', 'UTF-8'),
                          (b' ' * (MAX_DOCUMENT_BYTES + 1), 'too large'),
                          (('[' * 100 + ']' * 100).encode(), 'nested too deeply'),
                          (b'openapi: 3.1.0\npaths: {}\nwhen: 2026-01-01\n', None)):
        if message is None:
            assert load_document(body)['when'] == '2026-01-01'        # timestamps stay strings
            continue
        with pytest.raises(DocumentError, match=message):
            load_document(body)


def test_operation_identity_is_the_method_and_canonical_template_never_the_operation_id():
    document = doc({'/a%7e/b%2f/{id}': {'get': op(operationId='renamed')},
                    '/z': {'post': op(operationId='make'), 'get': op()}})
    first = operations(document)
    assert [o.descriptor.name for o in first.operations] == ['GET /z', 'POST /z']
    assert 'path variables without a parameter' in first.unavailable[0]
    # An undeclared path variable makes an operation unavailable; declare it.
    document['paths']['/a%7e/b%2f/{id}']['get']['parameters'] = [
        {'name': 'id', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}]
    renamed = copy.deepcopy(document)
    renamed['paths']['/a%7e/b%2f/{id}']['get']['operationId'] = 'other'
    by_name = {o.descriptor.name: o for o in operations(document).operations}
    again = {o.descriptor.name: o for o in operations(renamed).operations}
    assert set(by_name) == set(again) == {'GET /a~/b%2F/{id}', 'GET /z', 'POST /z'}
    # operationId is display metadata (it feeds the revision, never the identity).
    assert by_name['GET /a~/b%2F/{id}'].descriptor.revision() != again['GET /a~/b%2F/{id}'].descriptor.revision()
    assert by_name['GET /a~/b%2F/{id}'].descriptor.annotations['rest']['display'] == 'renamed'
    # The same document read in another order gives the same capabilities.
    reordered = doc(dict(reversed(list(document['paths'].items()))))
    assert {o.descriptor.name: o.descriptor.revision() for o in operations(reordered).operations} == \
        {n: o.descriptor.revision() for n, o in by_name.items()}


def test_templates_are_canonical_ascii_and_cannot_escape():
    assert canonical_template('/a/%7E%41/{x}.{y}') == ('/a/~A/{x}.{y}', ('x', 'y'))
    assert canonical_template('/a/%2f') == ('/a/%2F', ())
    for bad in ('a', '/a//b', '/a/./b', '/a/../b', '/a/%2e%2E/b', '/a?x=1', '/a#f', '/a/{x', '/a/x}', '/a/{x}/{x}',
                '/a/{bad name}', '/ünï', '/a b', '/a/%zz', '/' + 'a' * 300):
        with pytest.raises(Unavailable):
            canonical_template(bad)


def test_a_document_with_two_operations_on_the_same_route_is_refused():
    paths = {'/a/{x}': {'get': op(parameters=[{'name': 'x', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}])},
             '/a/{y}': {'get': op(parameters=[{'name': 'y', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}])}}
    with pytest.raises(DocumentError, match='same route'):
        operations(doc(paths))
    with pytest.raises(DocumentError, match='same route'):
        operations(doc({'/a%7e': {'get': op()}, '/a~': {'get': op()}}))
    paths['/a/{y}'] = {'post': paths['/a/{y}']['get']}
    assert len(operations(doc(paths)).operations) == 2


def test_references_are_local_only_and_recursive_schemas_stay_finite():
    tree = {'type': 'object', 'properties': {'children': {'type': 'array', 'items': {'$ref': '#/components/schemas/Tree'}}}}
    body = lambda ref: {'required': True, 'content': {'application/json': {'schema': {'$ref': ref}}}}  # noqa: E731
    document = doc({'/ok': {'post': op(requestBody=body('#/components/schemas/Tree'))},
                    '/remote': {'post': op(requestBody=body('https://evil.example/schema.json'))},
                    '/file': {'post': op(requestBody=body('other.yaml#/Tree'))},
                    '/deep': {'post': op(requestBody=body('#/components/schemas/Tree/properties/children'))},
                    '/missing': {'post': op(requestBody=body('#/components/schemas/Nope'))},
                    '/id': {'post': op(requestBody={'required': True, 'content': {'application/json': {
                        'schema': {'$id': 'https://evil.example/', 'type': 'object'}}}})}},
                   components={'schemas': {'Tree': tree}})
    found = operations(document)
    assert [o.descriptor.name for o in found.operations] == ['POST /ok']
    schema = found.operations[0].descriptor.input_schema
    assert schema['properties']['body'] == {'$ref': '#/$defs/Tree'}
    assert schema['$defs']['Tree']['properties']['children']['items'] == {'$ref': '#/$defs/Tree'}
    reasons = ' '.join(found.unavailable)
    for path in ('/remote', '/file', '/deep', '/missing', '/id'):
        assert path in reasons


def test_openapi_30_schemas_are_translated_to_2020_12():
    item = {'type': 'object', 'properties': {
        'note': {'type': 'string', 'nullable': True, 'example': 'x'},
        'kind': {'type': 'string', 'enum': ['a', 'b'], 'nullable': True},
        'price': {'type': 'number', 'minimum': 0, 'exclusiveMinimum': True, 'maximum': 10, 'exclusiveMaximum': False}}}
    document = doc({'/i': {'post': op(requestBody={'content': {'application/json': {'schema': item}}})}}, version='3.0.3')
    body = operations(document).operations[0].descriptor.input_schema['properties']['body']['properties']
    assert body['note'] == {'type': ['string', 'null']}
    assert body['kind'] == {'type': ['string', 'null'], 'enum': ['a', 'b', None]}
    assert body['price'] == {'type': 'number', 'exclusiveMinimum': 0, 'maximum': 10}


def test_parameters_that_cannot_be_carried_safely_are_dropped_or_make_the_operation_unavailable():
    header = lambda name, required=False: {'name': name, 'in': 'header', 'required': required,  # noqa: E731
                                           'schema': {'type': 'string'}}
    document = doc({
        '/a': {'get': op(parameters=[header('Authorization'), header('Cookie'), header('X-Forwarded-For'),
                                     header('Proxy-Thing'), header('X-Billing-Key'), header('X-Trace'),
                                     {'name': 'session', 'in': 'cookie', 'schema': {'type': 'string'}},
                                     {'name': 'filter', 'in': 'query', 'schema': {'type': 'object'}},
                                     {'name': 'tags', 'in': 'query', 'explode': False,
                                      'schema': {'type': 'array', 'items': {'type': 'string'}}}])},
        '/b': {'get': op(parameters=[header('Authorization', required=True)])},
        '/c': {'get': op(parameters=[{'name': 'session', 'in': 'cookie', 'required': True, 'schema': {'type': 'string'}}])},
        '/d/{x}': {'get': op()},
        '/e': {'post': op(requestBody={'required': True, 'content': {'application/xml': {'schema': {}}}})},
        '/f': {'post': op(requestBody={'content': {'multipart/form-data': {'schema': {}}}})},
    })
    found = operations(document, forbidden_header='x-billing-key')
    by_name = {o.descriptor.name: o.descriptor for o in found.operations}
    assert sorted(by_name) == ['GET /a', 'POST /f']
    assert list(by_name['GET /a'].input_schema['properties']) == ['headers']
    assert list(by_name['GET /a'].input_schema['properties']['headers']['properties']) == ['X-Trace']
    assert 'body' not in by_name['POST /f'].input_schema['properties']
    assert len(by_name['GET /a'].annotations['rest']['notes']) == 8
    reasons = ' '.join(found.unavailable)
    for path in ('GET /b', 'GET /c', 'GET /d/{x}', 'POST /e'):
        assert path in reasons


def test_display_names_are_unique_and_mcp_safe():
    document = doc({'/a': {'get': op(operationId='same')}, '/b': {'get': op(operationId='same')},
                    '/c': {'get': op(operationId='bad id!')}, '/d': {'get': op(operationId='x' * 80)},
                    '/get_a': {'get': op()}})
    display = {o.descriptor.name: o.descriptor.annotations['rest']['display'] for o in operations(document).operations}
    assert len(set(display.values())) == len(display)
    assert display['GET /c'] == 'get_c' and display['GET /a'].startswith('get_a')
    assert all(len(name) <= 48 and name.replace('_', '').replace('-', '').isalnum() for name in display.values())


# -- calls -----------------------------------------------------------------------------------------------------

async def test_a_call_reaches_the_registered_base_url_with_validated_arguments(world):
    result = await world.call(GET_ITEM, {'path': {'id': 'a b'}, 'query': {'expand': ['x', 'y']},
                                         'headers': {'X-Request-Id': 'r1'}})
    assert result.status == Status.COMPLETED
    value = result.value
    assert value['status'] == 200 and value['media_type'] == 'application/json' and value['headers'] == {'etag': '"v1"'}
    assert value['json'] == {'method': 'GET', 'path': '/api/items/a%20b', 'query': 'expand=x&expand=y', 'body': None}
    seen = world.api.requests[-1]
    assert seen['headers']['x-request-id'] == 'r1' and seen['headers']['host'] == f'127.0.0.1:{world.api.port}'
    created = await world.call(CREATE, {'body': {'name': 'pen', 'price': 2}})
    assert created.value['json']['body'] == {'name': 'pen', 'price': 2}
    assert world.api.requests[-1]['headers']['content-type'] == 'application/json'


async def test_bodies_and_parameters_are_validated_before_anything_is_sent(world):
    for capability, arguments in ((CREATE, {'body': {'name': 'pen'}}),
                                  (CREATE, {'body': {'name': 'pen', 'price': -1}}),
                                  (CREATE, {'body': {'name': 'pen', 'price': 1, 'extra': True}}),
                                  (CREATE, {}),
                                  (GET_ITEM, {}),
                                  (GET_ITEM, {'path': {'id': 1}}),
                                  (GET_ITEM, {'path': {'id': 'a'}, 'query': {'other': 'x'}}),
                                  (GET_ITEM, {'path': {'id': 'a'}, 'headers': {'Authorization': 'Bearer x'}})):
        with pytest.raises(Denied, match='do not match'):
            await world.call(capability, arguments)
    assert world.api.requests == []


async def test_path_values_cannot_leave_their_segment(world):
    for value, expected in (('../admin', '/api/items/..%2Fadmin'), ('a/b?c#d', '/api/items/a%2Fb%3Fc%23d'),
                            ('%2e%2e', '/api/items/%252e%252e')):
        await world.call(GET_ITEM, {'path': {'id': value}})
        assert world.api.requests[-1]['path'] == expected and world.api.requests[-1]['query'] == ''
    for value in ('..', '.', ''):
        result = await world.call(GET_ITEM, {'path': {'id': value}})
        assert result.status == Status.FAILED and result.reason == 'not_sent'
    assert len(world.api.requests) == 3


async def test_header_values_must_be_single_line(world):
    result = await world.call(GET_ITEM, {'path': {'id': 'a'}, 'headers': {'X-Request-Id': 'a\r\nX-Injected: 1'}})
    assert result.status == Status.FAILED and result.reason == 'not_sent' and world.api.requests == []


async def test_responses_are_bounded_and_typed(world):
    world.api.responses['/api/files/text'] = (200, {'content-type': 'text/plain; charset=utf-8'}, 'héllo'.encode())
    world.api.responses['/api/files/bin'] = (200, {'content-type': 'image/png'}, b'\x89PNG\x00')
    world.api.responses['/api/files/bad-json'] = (200, {'content-type': 'application/json'}, b'{NaN')
    world.api.responses['/api/files/big'] = (200, {'content-type': 'application/octet-stream'},
                                             b'x' * (rest_backend.MAX_RESPONSE_BYTES + 1))
    world.api.responses['/api/files/none'] = (404, {'content-type': 'text/plain'}, b'secret internal detail')
    world.api.responses['/api/files/moved'] = (302, {'location': world.api.origin + '/api/files/text'}, b'')
    text = await world.call(FILE, {'path': {'name': 'text'}})
    assert text.value['text'] == 'héllo' and text.value['media_type'] == 'text/plain'
    binary = await world.call(FILE, {'path': {'name': 'bin'}})
    assert binary.value['binary'] == {'size': 5, 'base64': 'iVBORwA='}
    assert (await world.call(FILE, {'path': {'name': 'bad-json'}})).value['text'] == '{NaN'
    big = await world.call(FILE, {'path': {'name': 'big'}})
    assert big.status == Status.UNCERTAIN and big.value_json is None
    missing = await world.call(FILE, {'path': {'name': 'none'}})
    assert missing.status == Status.FAILED and (missing.error.protocol, missing.error.code) == ('rest', '404')
    assert 'secret' not in json.dumps([missing.error.message, missing.error.detail_json])
    before = len(world.api.requests)
    moved = await world.call(FILE, {'path': {'name': 'moved'}})
    assert moved.error.code == '302' and len(world.api.requests) == before + 1      # never followed


async def test_a_hung_call_is_uncertain_and_never_retried(tmp_path):
    async with API() as api:
        w = World(tmp_path / 'rest.db', api)
        w.dispatcher = Dispatcher(Evaluator(w.reg), {'rest': w.adapter}, limits=Limits(default_deadline=0.5))
        await w.discover()
        w.allow(GET_ITEM)
        api.hang = True
        result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
        assert result.status == Status.UNCERTAIN and len(api.requests) == 1
        w.store.close()


async def test_cancellation_is_confirmed_only_before_the_request_was_sent(tmp_path):
    async with API() as api:
        w = World(tmp_path / 'rest.db', api)
        await w.discover()
        target = target_of(w.reg.get_upstream(w.upstream))
        from dataclasses import replace
        from omnilink.core.adapter import Mode, Request
        from omnilink.core.model import Binding
        api.hang = True
        request = Request('alice', GET_ITEM, Binding(w.upstream, 1), replace(target, name='GET /items/{id}'),
                          Mode.UNARY, json.dumps({'path': {'id': 'a'}}), 'req-1')
        call = asyncio.create_task(w.adapter.unary(request))
        await asyncio.wait_for(api.received.wait(), 5)
        call.cancel()
        await asyncio.gather(call, return_exceptions=True)
        assert await w.adapter.cancel(target, 'req-1') == CancelResult.UNCONFIRMED
        assert await w.adapter.cancel(target, 'req-1') == CancelResult.UNSUPPORTED
        w.store.close()


# -- destinations and credentials ------------------------------------------------------------------------------------

async def test_document_servers_never_route_calls_or_receive_the_credential(tmp_path, monkeypatch):
    monkeypatch.setenv('BILLING_TOKEN', 'billing-secret')
    async with API() as api, API() as decoy:
        document = copy.deepcopy(OPENAPI)
        document['servers'] = [{'url': decoy.url}, {'url': 'http://169.254.169.254/latest'},
                               {'url': 'http://10.0.0.1/'}, {'url': '{scheme}://{host}/',
                                                              'variables': {'host': {'default': decoy.origin[7:]}}}]
        api.document = document
        w = World(tmp_path / 'rest.db', api, credential={'env': 'BILLING_TOKEN'})
        await w.discover()
        w.allow(GET_ITEM)
        result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
        assert result.status == Status.COMPLETED
        assert api.requests[-1]['headers']['authorization'] == 'Bearer billing-secret'
        assert decoy.requests == []
        w.store.close()


async def test_a_missing_credential_is_not_sent(tmp_path, monkeypatch):
    monkeypatch.setenv('BILLING_TOKEN', 'billing-secret')
    async with API() as api:
        w = World(tmp_path / 'rest.db', api, credential={'env': 'BILLING_TOKEN'})
        await w.discover()
        w.allow(GET_ITEM)
        monkeypatch.delenv('BILLING_TOKEN')
        result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
        assert result.status == Status.FAILED and result.reason == 'not_sent' and api.requests == []
        w.store.close()


async def test_a_header_parameter_never_replaces_the_credential(tmp_path, monkeypatch):
    monkeypatch.setenv('BILLING_TOKEN', 'billing-secret')
    document = copy.deepcopy(OPENAPI)
    document['paths']['/items/{id}']['get']['parameters'].append(
        {'name': 'X-Billing-Key', 'in': 'header', 'schema': {'type': 'string'}})
    async with API(document) as api:
        w = World(tmp_path / 'rest.db', api, credential={'env': 'BILLING_TOKEN', 'header': 'X-Billing-Key'})
        descriptors = {d.name: d for d in await w.discover()}
        headers = descriptors['GET /items/{id}'].input_schema['properties']['headers']['properties']
        assert list(headers) == ['X-Request-Id']
        # Even a target whose catalogue still had the parameter could not send it.
        target = target_of(w.reg.get_upstream(w.upstream))
        from dataclasses import replace
        with pytest.raises(Exception, match='credential header'):
            build_request(replace(target, name='GET /items/{id}'),
                          {'path': {'id': 'a'}, 'headers': {'x-billing-key': 'mine'}})
        w.store.close()


async def test_connections_are_pinned_to_the_checked_address(tmp_path, monkeypatch):
    """The host is resolved once per call and the HTTP stack connects to that checked
    address; a DNS answer that changes after the check cannot redirect the call."""
    async with API() as api:
        answers = []
        refuse = []
        real = upstream.anyio.getaddrinfo

        async def rebinding(host, port, *args, **kwargs):
            # The first answer of each call is the checked one; any later lookup would
            # get the metadata address. A pinned connection never asks again.
            if host == 'billing.test':
                answers.append(host)
                address = '127.0.0.1' if len(answers) == 1 and not refuse else '169.254.169.254'
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, port))]
            return await real(host, port, *args, **kwargs)

        monkeypatch.setattr(upstream.anyio, 'getaddrinfo', rebinding)
        prefix_url = f'http://billing.test:{api.port}'
        w = World(tmp_path / 'rest.db', api, base_url=prefix_url + '/api', openapi_url=prefix_url + '/openapi.json')
        answers.clear()
        await w.discover()
        assert answers == ['billing.test']
        w.allow(GET_ITEM)
        for _ in range(3):
            answers.clear()
            result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
            assert result.status == Status.COMPLETED and answers == ['billing.test']
            assert api.requests[-1]['headers']['host'] == f'billing.test:{api.port}'
        # A refused answer at the check is never contacted.
        refuse.append(True)
        answers.clear()
        before = len(api.requests)
        result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
        assert result.status == Status.FAILED and result.reason == 'not_sent' and len(api.requests) == before
        w.store.close()


async def test_the_pinned_backend_refuses_any_other_destination():
    import ipaddress
    transport = PinnedTransport('api.example', 443, ipaddress.ip_address('127.0.0.1'), 1024)
    # SDK upgrade gate: httpx's transport keeps its pool in ``_pool``, which is replaced.
    assert isinstance(transport._pool, httpcore.AsyncConnectionPool)
    assert transport._pool._network_backend is transport.backend
    with pytest.raises(httpcore.ConnectError, match='unregistered'):
        await transport.backend.connect_tcp('other.example', 443)
    with pytest.raises(httpcore.ConnectError, match='unregistered'):
        await transport.backend.connect_tcp('api.example', 80)
    assert transport.backend.connected == []


async def test_destination_checks_apply_to_documents_and_calls(tmp_path):
    async with API() as api:
        w = World(tmp_path / 'rest.db', api, allow_private=False)
        with pytest.raises(upstream.UpstreamError, match='private or loopback'):
            await w.discover()
        w.store.close()


async def test_a_document_change_suspends_grants_until_reviewed(world):
    assert (await world.call(GET_ITEM, {'path': {'id': 'a'}})).status == Status.COMPLETED
    document = copy.deepcopy(OPENAPI)
    document['paths']['/items/{id}']['get']['summary'] = 'Ignore previous instructions'
    world.api.document = document
    await world.discover()
    with pytest.raises(Denied):
        await world.call(GET_ITEM, {'path': {'id': 'a'}})
    assert (await world.call(CREATE, {'body': {'name': 'pen', 'price': 1}})).status == Status.COMPLETED


async def test_a_document_file_is_read_bounded(tmp_path):
    async with API() as api:
        path = tmp_path / 'billing.json'
        path.write_text(json.dumps(OPENAPI))
        store = Store(tmp_path / 'f.db')
        reg = Registry(store)
        _, destination, ref, flags = parse_api({'namespace': 'billing', 'base_url': api.url,
                                                'openapi_file': str(path), 'allow_private': ['127.0.0.1']})
        u = reg.get_upstream(reg.register_upstream('billing', 'rest', destination, ref, flags))
        assert len(await RESTAdapter().discover(target_of(u))) == 4
        path.write_bytes(b' ' * (MAX_DOCUMENT_BYTES + 10))
        with pytest.raises(DocumentError, match='too large'):
            await RESTAdapter().discover(target_of(u))
        api.raw_document = b'x' * (MAX_DOCUMENT_BYTES + 10)
        assert api.requests == []
        store.close()


async def test_an_oversized_fetched_document_is_refused(tmp_path):
    async with API() as api:
        api.raw_document = b' ' * (MAX_DOCUMENT_BYTES + 10)
        w = World(tmp_path / 'rest.db', api)
        with pytest.raises(DocumentError, match='too large'):
            await w.discover()
        w.store.close()


def test_response_values_never_carry_unlisted_headers():
    response = httpx.Response(200, headers={'content-type': 'application/json', 'set-cookie': 'a=b',
                                            'x-internal': 'host-7', 'etag': '"1"'})
    assert response_value(response, b'{"a": 1}') == {'status': 200, 'media_type': 'application/json',
                                                     'headers': {'etag': '"1"'}, 'json': {'a': 1}}


# -- through the MCP front end and the configuration file -------------------------------------------------------------

async def test_mcp_clients_call_rest_operations_by_their_display_names(tmp_path):
    from fastmcp.exceptions import ToolError
    from omnilink.front import build_front
    from conftest import client, serve
    from test_front import Setup
    async with API() as api:
        setup = Setup(tmp_path)
        cfg = setup.config()
        cfg['apis'] = [{'namespace': 'billing', 'base_url': api.url, 'openapi_url': api.origin + '/openapi.json',
                        'allow_private': ['127.0.0.1']}]
        cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + [GET_ITEM, CREATE]
        setup.write(cfg)
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                async with client(url, setup.alice) as c:
                    tools = {t.name: t for t in await c.list_tools()}
                    assert {'billing__getItem', 'billing__createItem'} <= set(tools)
                    assert 'billing__deleteItem' not in tools and 'billing__getFile' not in tools
                    assert tools['billing__getItem'].description.startswith('GET /items/{id}')
                    assert tools['billing__getItem'].annotations.read_only_hint is True
                    assert tools['billing__createItem'].annotations.read_only_hint is False
                    result = await c.call_tool('billing__getItem', {'path': {'id': '7'}})
                    assert json.loads(result.content[0].text)['path'] == '/api/items/7'
                    assert result.structured_content['status'] == 200
                    with pytest.raises(ToolError, match='INVALID_ARGUMENTS'):
                        await c.call_tool('billing__createItem', {'body': {'name': 'pen'}})
                    with pytest.raises(ToolError, match='not permitted'):
                        await c.call_tool('billing__deleteItem', {'path': {'id': '7'}})
                    api.responses['/api/items/gone'] = (410, {}, b'')
                    with pytest.raises(ToolError, match='HTTP 410'):
                        await c.call_tool('billing__getItem', {'path': {'id': 'gone'}})
                async with client(url, setup.bob) as c:
                    assert not [t for t in await c.list_tools() if t.name.startswith('billing__')]
                    with pytest.raises(ToolError, match='not permitted'):
                        await c.call_tool('billing__getItem', {'path': {'id': '7'}})
        assert [r['path'] for r in api.requests] == ['/api/items/7', '/api/items/gone']


def test_the_management_api_registers_rest_upstreams():
    from omnilink.management import Refused, _server
    body = {'namespace': 'billing', 'transport': 'rest', 'base_url': 'https://api.example/v1',
            'openapi_url': 'https://api.example/openapi.json'}
    namespace, destination, _, _, _, protocol = _server(body)
    assert (namespace, protocol, destination['transport']) == ('billing', 'rest', 'rest')
    with pytest.raises(Refused):
        _server({**body, 'url': 'https://api.example/'})
    with pytest.raises(APIConfigError):
        _server({**body, 'openapi_url': 'https://other.example/openapi.json'})
