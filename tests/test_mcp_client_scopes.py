"""6b: a standard MCP client (Claude Code) authorizes for MCP only.

Found in production: Claude Code read ``/mcp``'s protected-resource metadata, which
advertised every scope (``mcp a2a rest admin:read admin:write``), asked for all of them,
and was refused with ``invalid_scope``: each authorization is for one plane. ``/mcp``
now advertises ``mcp`` only, as A2A's and REST's metadata advertise their own scope,
and a request naming no scope gets its resource's plane, never every registered scope.
The planes stay separate: a request naming several is still refused."""
from urllib.parse import parse_qs, urlsplit

import pytest

from omnilink.core.logins import Logins
from omnilink.oauth import OAuthSettings

from conftest import client, free_port
from test_front import Setup
from test_oauth import PASS, World, _hidden, listening, pkce, to_client

CALLBACK = 'http://localhost:51473/callback'           # Claude Code's loopback callback
EVERY_SCOPE = 'mcp a2a rest admin:read admin:write'


@pytest.fixture
async def world(tmp_path):
    """As in production: the management API is configured, so all five scopes exist."""
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        root_token = runtime.admins.create('root', 'admin')
        seeds = {'root': Logins(runtime.store, runtime.registry.audit).set('root', PASS)}
        settings = OAuthSettings(free_port(), admin_port=free_port())
        async with listening(runtime, settings) as http:
            yield World(setup, runtime, settings, http, seeds, root_token)


async def discover(w):
    """What an MCP client does first: the 401 challenge, then the resource's metadata."""
    challenge = await w.http.post('/mcp', json={})
    assert challenge.status_code == 401
    url = challenge.headers['www-authenticate'].split('resource_metadata="')[1].split('"')[0]
    return (await w.http.get(urlsplit(url).path)).json()


async def register(w, scope=None):
    body = {'redirect_uris': [CALLBACK], 'token_endpoint_auth_method': 'none', 'client_name': 'Claude Code (omnilink)',
            'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code']}
    if scope is not None:
        body['scope'] = scope
    answer = await w.http.post('/register', json=body)
    assert answer.status_code == 201, answer.text
    return answer.json()['client_id']


async def authorize(w, client_id, challenge, scope):
    query = {'response_type': 'code', 'client_id': client_id, 'redirect_uri': CALLBACK, 'state': 'st8',
             'code_challenge': challenge, 'code_challenge_method': 'S256', 'resource': w.settings.resource}
    if scope is not None:
        query['scope'] = scope
    return await w.http.get('/authorize', params=query)


def refused_scope(answer):
    return answer.status_code == 302 and 'error=invalid_scope' in answer.headers['location']


async def approve(w, answer):
    """The owner's consent on OmniLink's page, as principal alice; then the code."""
    assert answer.status_code == 302, answer.text
    location = urlsplit(answer.headers['location'])
    assert location.path == '/consent', answer.headers['location']
    request_id = parse_qs(location.query)['request'][0]
    page = await w.http.get('/consent', params={'request': request_id})
    form = {'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': 'approve',
            'principal': 'alice', 'admin': 'root', 'passphrase': PASS, 'totp': w.code('root')}
    done = await w.http.post('/consent', data=form)
    return parse_qs(urlsplit(to_client(done)).query)['code'][0]


async def test_the_mcp_resource_advertises_only_the_mcp_scope(world):
    w = world
    metadata = await discover(w)
    assert metadata['resource'].rstrip('/') == w.settings.resource
    assert metadata['scopes_supported'] == ['mcp']
    assert [a.rstrip('/') for a in metadata['authorization_servers']] == [w.settings.issuer]
    # The authorization server serves every plane; each resource names its own.
    server = (await w.http.get('/.well-known/oauth-authorization-server')).json()
    assert set(server['scopes_supported']) == set(EVERY_SCOPE.split())
    assert (await w.http.get('/.well-known/oauth-protected-resource/a2a')).json()['scopes_supported'] == ['a2a']
    assert (await w.http.get('/.well-known/oauth-protected-resource/rest')).json()['scopes_supported'] == ['rest']


@pytest.mark.parametrize('registered', [None, 'mcp', EVERY_SCOPE])
async def test_claude_codes_flow_authorizes_for_mcp_only_and_the_token_works(world, registered):
    """Discovery, registration (with whatever scope the client registers), authorization
    with the scope the resource advertises, consent, exchange, and an MCP call."""
    w = world
    scope = ' '.join((await discover(w))['scopes_supported'])
    client_id = await register(w, registered)
    verifier, challenge = pkce()
    code = await approve(w, await authorize(w, client_id, challenge, scope))
    tokens = (await w.http.post('/token', data={'grant_type': 'authorization_code', 'client_id': client_id,
                                                'code': code, 'code_verifier': verifier,
                                                'redirect_uri': CALLBACK})).json()
    assert tokens['scope'] == 'mcp'
    async with client(w.settings.resource, tokens['access_token']) as c:
        assert {t.name for t in await c.list_tools()}               # alice's MCP tools, nothing more


async def test_a_request_naming_no_scope_gets_its_resources_plane_never_every_registered_scope(world):
    w = world
    client_id = await register(w, EVERY_SCOPE)
    answer = await authorize(w, client_id, pkce()[1], None)
    assert answer.status_code == 302 and urlsplit(answer.headers['location']).path == '/consent'
    request_id = parse_qs(urlsplit(answer.headers['location']).query)['request'][0]
    page = await w.http.get('/consent', params={'request': request_id})
    # The page shows random identifiers (the client's and the request's); their hex can
    # contain "a2a", so they are removed before looking for the scopes.
    text = page.text.replace(client_id, '').replace(request_id, '')
    assert 'admin:' not in text and 'a2a' not in text                # MCP only is shown for approval


async def test_the_planes_stay_separate(world):
    w = world
    client_id = await register(w, EVERY_SCOPE)
    for scope in (EVERY_SCOPE, 'mcp a2a', 'mcp admin:read', 'a2a rest'):
        assert refused_scope(await authorize(w, client_id, pkce()[1], scope)), scope
    # No scope, and a resource whose plane the client did not register: refused.
    only_mcp = await register(w, 'mcp')
    query = {'response_type': 'code', 'client_id': only_mcp, 'redirect_uri': CALLBACK, 'state': 'st8',
             'code_challenge': pkce()[1], 'code_challenge_method': 'S256', 'resource': w.settings.a2a_resource}
    assert refused_scope(await w.http.get('/authorize', params=query))
    # No scope and the management API: its two scopes must be named.
    query = {**query, 'client_id': client_id, 'resource': w.settings.admin_resource}
    assert refused_scope(await w.http.get('/authorize', params=query))
