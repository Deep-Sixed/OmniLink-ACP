"""Phase 4c-2: the native REST front end at /rest/<namespace>/<path>.

Plain HTTP clients call OmniLink, and OmniLink calls a real loopback REST API
(``rest_api.API``) through the core and the REST adapter: matching (the most specific
operation, never re-routed to a granted one), argument building and validation
before anything is sent, what is and is not forwarded either way, status mapping,
the credential re-checks and the OAuth plane."""
import contextlib
import copy
import json

import httpx
import pytest

from omnilink import rest_front
from omnilink.front import build_front
from omnilink.rest_front import BadPath, canonical_path

from conftest import serve
from rest_api import OPENAPI, API
from test_front import Setup

GET_ITEM = 'rest:billing/GET /items/{id}'
CREATE = 'rest:billing/POST /items'
FILE = 'rest:billing/GET /files/{name}'


def document():
    doc = copy.deepcopy(OPENAPI)
    doc['paths']['/items/new'] = {'get': {'operationId': 'newItemForm', 'responses': {'200': {'description': 'ok'}}}}
    doc['paths']['/counts/{n}'] = {'get': {'operationId': 'count', 'parameters': [
        {'name': 'n', 'in': 'path', 'required': True, 'schema': {'type': 'integer', 'minimum': 1}},
        {'name': 'exact', 'in': 'query', 'schema': {'type': 'boolean'}},
        {'name': 'limit', 'in': 'query', 'schema': {'type': 'integer'}}], 'responses': {'200': {'description': 'ok'}}}}
    return doc


class World:
    def __init__(self, setup, runtime, api, base):
        self.setup, self.runtime, self.api, self.base = setup, runtime, api, base

    def http(self, who='alice', **headers):
        token = {'alice': self.setup.alice, 'bob': self.setup.bob}.get(who, who)
        if token:
            headers['Authorization'] = f'Bearer {token}'
        return httpx.AsyncClient(base_url=self.base + '/rest/billing', headers=headers, timeout=30)


@contextlib.asynccontextmanager
async def world(tmp_path, alice=(GET_ITEM, CREATE, FILE, 'rest:billing/GET /counts/{n}'), bob=(), env=None,
                **api_entry):
    async with API(document()) as api:
        setup = Setup(tmp_path)
        cfg = setup.config()
        cfg['apis'] = [{'namespace': 'billing', 'base_url': api.url, 'openapi_url': api.origin + '/openapi.json',
                        'allow_private': ['127.0.0.1'], **api_entry}]
        cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + list(alice)
        cfg['clients'][1]['allow'] = list(bob)
        setup.write(cfg)
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                yield World(setup, runtime, api, url.removesuffix('/mcp'))


# -- the protocol, through OmniLink ------------------------------------------------------------------------------

async def test_a_request_reaches_the_api_with_only_what_the_operation_declares(tmp_path, monkeypatch):
    monkeypatch.setenv('BILLING_TOKEN', 'billing-secret')
    async with world(tmp_path, credential={'env': 'BILLING_TOKEN'}) as w:
        w.api.responses['/api/items/7'] = (200, {'content-type': 'application/json', 'etag': '"v7"',
                                                 'set-cookie': 'upstream=1', 'x-internal-host': 'node-3'},
                                           b'{"id": "7"}')
        async with w.http(Cookie='session=client', **{'X-Request-Id': 'r1', 'X-Forwarded-For': '1.2.3.4',
                                                     'X-Other': 'no'}) as http:
            response = await http.get('/items/7', params=[('expand', 'a'), ('expand', 'b')])
        assert response.status_code == 200 and response.json() == {'id': '7'}
        assert response.headers['etag'] == '"v7"' and response.headers['content-type'] == 'application/json'
        assert 'set-cookie' not in response.headers and 'x-internal-host' not in response.headers
        seen = w.api.requests[-1]
        assert seen['path'] == '/api/items/7' and seen['query'] == 'expand=a&expand=b'
        assert seen['headers']['authorization'] == 'Bearer billing-secret'         # the upstream's own, never the caller's
        assert seen['headers']['x-request-id'] == 'r1'
        for header in ('cookie', 'x-forwarded-for', 'x-other'):
            assert header not in seen['headers']


async def test_json_bodies_are_validated_before_anything_is_sent(tmp_path):
    async with world(tmp_path) as w:
        async with w.http() as http:
            created = await http.post('/items', json={'name': 'pen', 'price': 2})
            assert created.status_code == 200 and created.json()['body'] == {'name': 'pen', 'price': 2}
            sent = len(w.api.requests)
            for kwargs, status in (({'json': {'name': 'pen'}}, 400),
                                   ({'json': {'name': 'pen', 'price': -1}}, 400),
                                   ({'content': b'{"name": "pen", "price": NaN}',
                                     'headers': {'content-type': 'application/json'}}, 400),
                                   ({'content': b'name=pen', 'headers': {'content-type': 'text/plain'}}, 415),
                                   ({}, 400)):
                response = await http.post('/items', **kwargs)
                assert response.status_code == status, (kwargs, response.text)
            assert (await http.request('GET', '/items/7', content=b'{}',
                                       headers={'content-type': 'application/json'})).status_code == 400
            assert (await http.get('/items/7', params={'unknown': 'x'})).status_code == 400
            assert (await http.get('/items/7', params=[('expand', 'a')], headers={})).status_code == 200
            big = b'{"name": "' + b'x' * rest_front.MAX_BODY + b'"}'
            assert (await http.post('/items', content=big, headers={'content-type': 'application/json'})).status_code == 413
        assert len(w.api.requests) == sent + 1


async def test_values_are_converted_to_their_declared_types(tmp_path):
    async with world(tmp_path) as w:
        async with w.http() as http:
            ok = await http.get('/counts/3', params={'exact': 'true', 'limit': '10'})
            assert ok.status_code == 200 and ok.json()['query'] == 'exact=true&limit=10'
            for path, params in (('/counts/x', {}), ('/counts/0', {}), ('/counts/3', {'exact': 'yes'}),
                                 ('/counts/3', {'limit': '1.5'}), ('/counts/3', [('limit', '1'), ('limit', '2')])):
                assert (await http.get(path, params=params)).status_code == 400, (path, params)
        assert len(w.api.requests) == 1


async def test_paths_are_canonical_and_values_stay_in_their_segment(tmp_path):
    async with world(tmp_path) as w:
        async with w.http() as http:
            assert (await http.get('/items/a%2Fb')).json()['path'] == '/api/items/a%2Fb'
            assert (await http.get('/items/%7E')).json()['path'] == '/api/items/~'
            assert (await http.get('/items/a%20b')).json()['path'] == '/api/items/a%20b'
            for raw in ('/rest/billing/items/%2e%2e', '/rest/billing/items/..', '/rest/billing//items/1',
                        '/rest/billing/items/1/', '/rest/billing/items/%zz', '/rest/billing/items'):
                response = await http.request('GET', httpx.URL(w.base + raw))
                assert response.status_code == 404, raw
        assert len(w.api.requests) == 3
    assert canonical_path('/a/%7e%41/%2f') == '/a/~A/%2F'
    for bad in ('/a/./b', '/a/%2E', '//a', '/a b', 'a'):
        with pytest.raises(BadPath):
            canonical_path(bad)


async def test_the_most_specific_operation_is_matched_and_never_rerouted(tmp_path):
    """Alice holds GET /items/{id} but not GET /items/new: /items/new is the denied
    operation (the upstream would route it there), never /items/{id} with id=new."""
    async with world(tmp_path) as w:
        async with w.http() as http:
            assert (await http.get('/items/new')).status_code == 404
            assert (await http.get('/items/newer')).json()['path'] == '/api/items/newer'
        assert [r['path'] for r in w.api.requests] == ['/api/items/newer']


async def test_callers_without_authority_see_the_same_not_found(tmp_path):
    async with world(tmp_path, bob=(FILE,)) as w:
        async with w.http('bob') as http:
            answers = [await http.get('/items/7'), await http.get('/nowhere'), await http.delete('/items/7'),
                       await http.get(w.base + '/rest/other/items/7'), await http.get(w.base + '/rest/Bad/x')]
            assert {(r.status_code, r.text) for r in answers} == {(404, '{"error":"not found"}')}
            assert (await http.get('/files/a')).status_code == 200
        for who in (None, 'not-a-token-' + 'x' * 40):
            async with w.http(who) as http:
                response = await http.get('/items/7')
                assert response.status_code == 401 and response.headers['www-authenticate'] == 'Bearer'
        assert [r['path'] for r in w.api.requests] == ['/api/files/a']


async def test_upstream_statuses_and_outcomes_are_mapped(tmp_path):
    async with world(tmp_path) as w:
        w.api.responses['/api/files/none'] = (404, {'content-type': 'text/plain'}, b'internal stack trace')
        w.api.responses['/api/files/teapot'] = (503, {'retry-after': '5'}, b'busy')
        w.api.responses['/api/files/moved'] = (302, {'location': 'http://169.254.169.254/'}, b'')
        w.api.responses['/api/files/empty'] = (204, {}, b'')
        w.api.responses['/api/files/pic'] = (200, {'content-type': 'image/png'}, b'\x89PNG\x00')
        w.api.responses['/api/files/text'] = (200, {'content-type': 'text/plain'}, 'héllo'.encode())
        async with w.http() as http:
            missing = await http.get('/files/none')
            assert missing.status_code == 404 and 'stack' not in missing.text and '404' in missing.json()['error']
            assert (await http.get('/files/teapot')).status_code == 503
            moved = await http.get('/files/moved')
            assert moved.status_code == 302 and 'location' not in moved.headers
            empty = await http.get('/files/empty')
            assert empty.status_code == 204 and empty.content == b''
            pic = await http.get('/files/pic')
            assert pic.content == b'\x89PNG\x00' and pic.headers['content-type'] == 'image/png'
            assert pic.headers['x-content-type-options'] == 'nosniff'
            text = await http.get('/files/text')
            assert text.text == 'héllo' and text.headers['content-type'].startswith('text/plain')
            head = await http.head('/files/text')
            assert head.status_code == 404                 # HEAD is its own operation (none is declared here)
            w.api.hang = True
            w.runtime.dispatcher.limits = type(w.runtime.dispatcher.limits)(default_deadline=0.5)
            hung = await http.get('/files/slow')
            assert hung.status_code == 502 and 'unknown' in hung.json()['error']


async def test_the_send_boundary_rechecks_the_credential(tmp_path, monkeypatch):
    async with world(tmp_path) as w:
        monkeypatch.setattr(rest_front, 'credential_current', lambda conn, principal, claims: False)
        async with w.http() as http:
            response = await http.get('/items/7')
        assert response.status_code == 404 and w.api.requests == []


async def test_a_rotated_token_is_refused(tmp_path):
    from omnilink.auth import hash_token, new_token
    async with world(tmp_path) as w:
        async with w.http() as http:
            assert (await http.get('/items/1')).status_code == 200
        cfg = json.loads(w.setup.path.read_text())
        cfg['clients'][0]['token_sha256'] = hash_token(new_token())
        w.setup.write(cfg)
        from test_front import until

        async def refused():
            async with w.http() as http:
                return (await http.get('/items/2')).status_code == 401
        await until(refused)
        # Requests before the reload landed were still authorized; once the token is
        # refused, nothing more reaches the API.
        sent = len(w.api.requests)
        async with w.http() as http:
            assert (await http.get('/items/3')).status_code == 401
            assert (await http.post('/items', json={'name': 'pen', 'price': 1})).status_code == 401
        assert len(w.api.requests) == sent and '/api/items/3' not in [r['path'] for r in w.api.requests]


# -- the OAuth plane ------------------------------------------------------------------------------------------------

async def test_the_oauth_listener_serves_rest_with_its_own_audience_and_scope(tmp_path):
    from urllib.parse import parse_qs, urlsplit
    from omnilink.core.logins import Logins
    from omnilink.oauth import OAuthSettings
    from test_oauth import PASS, World as OAuthWorld, _code_from, _hidden, exchange, listening, pkce, register
    from conftest import free_port
    async with API(document()) as api:
        setup = Setup(tmp_path)
        cfg = setup.config()
        cfg['apis'] = [{'namespace': 'billing', 'base_url': api.url, 'openapi_url': api.origin + '/openapi.json',
                        'allow_private': ['127.0.0.1']}]
        cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + [GET_ITEM]
        setup.write(cfg)
        async with setup.runtime() as runtime:
            runtime.admins.create('root', 'admin')
            seeds = {'root': Logins(runtime.store, runtime.registry.audit).set('root', PASS)}
            settings = OAuthSettings(free_port())
            async with listening(runtime, settings) as http:
                w = OAuthWorld(setup, runtime, settings, http, seeds, '')

                async def token(scope, resource):
                    client_id = (await register(w, scope=scope)).json()['client_id']
                    verifier, challenge = pkce()
                    answer = await http.get('/authorize', params={
                        'response_type': 'code', 'client_id': client_id, 'redirect_uri': 'http://127.0.0.1:9/callback',
                        'state': 'st8', 'code_challenge': challenge, 'code_challenge_method': 'S256',
                        'scope': scope, 'resource': resource})
                    assert answer.status_code == 302, answer.text
                    request_id = parse_qs(urlsplit(answer.headers['location']).query)['request'][0]
                    page = await http.get('/consent', params={'request': request_id})
                    response = await http.post('/consent', data={
                        'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': 'approve',
                        'principal': 'alice', 'admin': 'root', 'passphrase': PASS, 'totp': w.code()})
                    issued = await exchange(w, client_id, _code_from(response), verifier)
                    assert issued.status_code == 200, issued.text
                    return issued.json()['access_token']

                rest_token = await token('rest', settings.rest_resource)
                mcp_token = await token('mcp', settings.resource)
                url = settings.issuer + '/rest/billing/items/9'
                async with httpx.AsyncClient(timeout=30) as raw:
                    ok = await raw.get(url, headers={'Authorization': f'Bearer {rest_token}'})
                    assert ok.status_code == 200 and ok.json()['path'] == '/api/items/9'
                    refused = await raw.get(url, headers={'Authorization': f'Bearer {mcp_token}'})
                    assert refused.status_code == 401
                    assert 'oauth-protected-resource/rest' in refused.headers['www-authenticate']
                with pytest.raises(Exception):                                   # a REST token is not an MCP one
                    from conftest import client
                    async with client(settings.resource, rest_token) as c:
                        await c.list_tools()
                mixed = await http.get('/authorize', params={
                    'response_type': 'code', 'client_id': (await register(w, scope='mcp rest')).json()['client_id'],
                    'redirect_uri': 'http://127.0.0.1:9/callback', 'state': 's', 'code_challenge': pkce()[1],
                    'code_challenge_method': 'S256', 'scope': 'mcp rest'})
                assert 'error=invalid_scope' in mixed.headers['location']
                meta = (await http.get('/.well-known/oauth-protected-resource/rest')).json()
                assert meta['resource'] == settings.rest_resource and meta['scopes_supported'] == ['rest']
        assert [r['path'] for r in api.requests] == ['/api/items/9']
