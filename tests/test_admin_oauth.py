"""Phase 4a-2: the admin plane on OAuth.

The management API accepts OAuth access tokens issued for it (an administrator
subject, the management audience), with the role narrowed by the token's scopes
and the same release check as administrator tokens. The dashboard signs in with
them (authorization code with PKCE, in a popup). Data-plane and admin-plane tokens
never cross."""
import asyncio
import contextlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from omnilink.core.admins import AdminIdentity, SCOPE_PERMISSIONS, allowed, scopes_for_role
from omnilink.core.logins import Logins, totp, totp_step
from omnilink.core.oauth import DASHBOARD_CLIENT, OAuthState
from omnilink.core.store import MIGRATIONS, Store, _split_sql
from omnilink.management import AdminOAuth, serve as serve_management
from omnilink.oauth import ADMIN_SCOPES, OAuthSettings

from conftest import client, free_port, UPSTREAM_PYTHON
from test_front import Setup
from test_oauth import PASS, REDIRECT, _code_from, _hidden, invalid_grant, listening, pkce

READ = 'admin:read'
WRITE = 'admin:write'


@dataclass
class Planes:
    setup: Setup
    runtime: object
    settings: OAuthSettings
    http: httpx.AsyncClient          # the OAuth listener
    api: str                         # the management API base
    totp: dict
    tokens: dict

    @property
    def store(self):
        return self.runtime.store

    def code(self, admin='root'):
        with self.store.transaction() as conn:
            conn.execute('UPDATE admin_logins SET last_totp_step = 0 WHERE admin_id = ?', (admin,))
        return totp(self.totp[admin], totp_step())


def _ports():
    ports = set()
    while len(ports) < 2:
        ports.add(free_port())
    return sorted(ports)


@contextlib.asynccontextmanager
async def _management(runtime, port, oauth):
    task = asyncio.create_task(serve_management(runtime, port, oauth=oauth))
    base = f'http://127.0.0.1:{port}/api/v1'
    async with httpx.AsyncClient() as http:
        for _ in range(200):
            try:
                await http.get(base + '/health')
                break
            except httpx.TransportError:
                await asyncio.sleep(0.05)
    try:
        yield base
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def admin_oauth(settings):
    return AdminOAuth(settings.issuer, settings.admin_resource, DASHBOARD_CLIENT, settings.dashboard_redirect,
                      ADMIN_SCOPES)


@contextlib.asynccontextmanager
async def planes_for(setup, *, migrated=False):
    async with setup.runtime() as runtime:
        tokens = {'admin': runtime.admins.create('root', 'admin'), 'viewer': runtime.admins.create('watcher', 'viewer')}
        if migrated:
            await runtime.migrate(by='root')
        logins = Logins(runtime.store, runtime.registry.audit)
        seeds = {'root': logins.set('root', PASS), 'watcher': logins.set('watcher', PASS)}
        oauth_port, admin_port = _ports()
        settings = OAuthSettings(oauth_port, ('client.example',), admin_port=admin_port)
        async with listening(runtime, settings) as http, \
                _management(runtime, admin_port, admin_oauth(settings)) as api:
            yield Planes(setup, runtime, settings, http, api, seeds, tokens)


@pytest.fixture
async def planes(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with planes_for(setup, migrated=True) as p:
        yield p


async def register(p, scope=f'{READ} {WRITE}', redirect=REDIRECT):
    response = await p.http.post('/register', json={
        'redirect_uris': [redirect], 'token_endpoint_auth_method': 'none', 'client_name': 'Ops tool',
        'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code'], 'scope': scope})
    assert response.status_code == 201, response.text
    return response.json()['client_id']


async def authorize(p, client_id, challenge, *, scope=f'{READ} {WRITE}', resource='admin', redirect=REDIRECT):
    query = {'response_type': 'code', 'client_id': client_id, 'redirect_uri': redirect, 'state': 'st8',
             'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': scope}
    if resource is not None:
        query['resource'] = p.settings.admin_resource if resource == 'admin' else resource
    return await p.http.get('/authorize', params=query)


async def consent(p, client_id, challenge, *, admin='root', scope=f'{READ} {WRITE}', redirect=REDIRECT, **extra):
    response = await authorize(p, client_id, challenge, scope=scope, redirect=redirect)
    assert response.status_code == 302, response.text
    request_id = parse_qs(urlsplit(response.headers['location']).query)['request'][0]
    page = await p.http.get('/consent', params={'request': request_id})
    assert 'name="principal"' not in page.text                    # the administrator is the subject
    form = {'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': 'approve',
            'admin': admin, 'passphrase': PASS, 'totp': p.code(admin), **extra}
    return await p.http.post('/consent', data=form)


async def sign_in(p, *, admin='root', scope=f'{READ} {WRITE}'):
    client_id = await register(p)
    verifier, challenge = pkce()
    code = _code_from(await consent(p, client_id, challenge, admin=admin, scope=scope))
    response = await p.http.post('/token', data={'grant_type': 'authorization_code', 'client_id': client_id,
                                                 'code': code, 'code_verifier': verifier, 'redirect_uri': REDIRECT})
    assert response.status_code == 200, response.text
    return client_id, response.json()


def _auth(token):
    return {'Authorization': f'Bearer {token}'}


async def get(p, path, token):
    async with httpx.AsyncClient() as http:
        return await http.get(p.api + path, headers=_auth(token))


async def post(p, path, token, body=None):
    async with httpx.AsyncClient() as http:
        return await http.post(p.api + path, headers=_auth(token), json=body or {})


# -- the management API with OAuth tokens ---------------------------------------------------------------

async def test_an_administrator_signs_in_and_uses_the_management_api(planes):
    p = planes
    _, issued = await sign_in(p)
    assert issued['scope'] == f'{READ} {WRITE}'
    me = (await get(p, '/whoami', issued['access_token'])).json()
    assert me['id'] == 'root' and me['role'] == 'admin'
    assert set(me['permissions']) == SCOPE_PERMISSIONS[READ] | SCOPE_PERMISSIONS[WRITE]
    assert 'oauth.consent' not in me['permissions']                # never through a token
    made = await post(p, '/clients', issued['access_token'], {'id': 'carol'})
    assert made.status_code == 200, made.text
    changes = [e for e in p.runtime.registry.audit.events('admin.change')]
    assert json.loads(changes[-1]['detail'])['admin_id'] == 'root'
    grants = OAuthState(p.store, None).grants()
    assert [(g['admin_id'], g['principal_id'], g['resource']) for g in grants] == \
        [('root', None, p.settings.admin_resource)]


async def test_a_viewer_gets_only_read_whatever_it_asks_for(planes):
    p = planes
    _, issued = await sign_in(p, admin='watcher')
    assert issued['scope'] == READ                                 # admin:write was not issued
    me = (await get(p, '/whoami', issued['access_token'])).json()
    assert me['role'] == 'viewer' and me['permissions'] == ['read']
    assert (await post(p, '/clients', issued['access_token'], {'id': 'carol'})).status_code == 403


async def test_scopes_narrow_an_administrator(planes):
    p = planes
    _, issued = await sign_in(p, scope=READ)
    me = (await get(p, '/whoami', issued['access_token'])).json()
    assert set(me['permissions']) == SCOPE_PERMISSIONS[READ]
    assert (await post(p, '/clients', issued['access_token'], {'id': 'carol'})).status_code == 403
    assert (await get(p, '/admins', issued['access_token'])).status_code == 200


async def test_a_demoted_administrator_keeps_only_what_the_new_role_allows(planes):
    p = planes
    _, issued = await sign_in(p)
    p.runtime.admins.create('spare', 'admin')
    p.runtime.admins.set_role('root', 'viewer')
    me = (await get(p, '/whoami', issued['access_token'])).json()
    assert me['role'] == 'viewer' and me['permissions'] == ['read']       # role and scopes intersect
    assert (await post(p, '/clients', issued['access_token'], {'id': 'carol'})).status_code == 403


@pytest.mark.parametrize('change', ['revoke_grant', 'disable', 'expire_token', 'expire_admin'])
async def test_a_token_stops_working_at_once(planes, change):
    p = planes
    _, issued = await sign_in(p)
    assert (await get(p, '/whoami', issued['access_token'])).status_code == 200
    p.runtime.admins.create('spare', 'admin')
    if change == 'revoke_grant':
        OAuthState(p.store, p.runtime.registry.audit).revoke_grant(OAuthState(p.store, None).grants()[0]['id'])
    elif change == 'disable':
        p.runtime.admins.set_enabled('root', False)
    elif change == 'expire_token':
        with p.store.transaction() as conn:
            conn.execute("UPDATE oauth_tokens SET expires_at = ? WHERE kind = 'access'", (time.time() - 1,))
    else:
        with p.store.transaction() as conn:
            conn.execute("UPDATE admins SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = 'root'")
    response = await get(p, '/whoami', issued['access_token'])
    assert response.status_code == 401
    assert 'resource_metadata=' in response.headers['www-authenticate']


async def test_the_release_check_refuses_a_token_changed_during_the_request(planes):
    from omnilink.management import Management
    p = planes
    _, issued = await sign_in(p)
    api = Management(p.runtime, admin_oauth(p.settings))
    identity, credential = api._oauth_identity(issued['access_token'])
    assert credential[0] == 'oauth' and api.credential_valid(identity, credential)
    p.runtime.admins.create('spare', 'admin')
    p.runtime.admins.set_role('root', 'viewer')                     # demoted after authentication
    assert not api.credential_valid(identity, credential)
    p.runtime.admins.set_role('root', 'admin')
    assert api.credential_valid(identity, credential)
    OAuthState(p.store, p.runtime.registry.audit).revoke_grant(OAuthState(p.store, None).grants()[0]['id'])
    assert not api.credential_valid(identity, credential)


async def test_refresh_rotates_admin_tokens_and_needs_an_active_administrator(planes):
    p = planes
    client_id, issued = await sign_in(p)
    renewed = await p.http.post('/token', data={'grant_type': 'refresh_token', 'client_id': client_id,
                                                'refresh_token': issued['refresh_token']})
    assert renewed.status_code == 200
    fresh = renewed.json()
    assert (await get(p, '/whoami', fresh['access_token'])).status_code == 200
    p.runtime.admins.create('spare', 'admin')
    p.runtime.admins.set_enabled('root', False)
    assert invalid_grant(await p.http.post('/token', data={'grant_type': 'refresh_token', 'client_id': client_id,
                                                           'refresh_token': fresh['refresh_token']}))


# -- separation ---------------------------------------------------------------------------------------------

async def test_the_planes_never_accept_each_others_tokens(planes):
    from test_oauth import flow
    p = planes
    _, admin_tokens = await sign_in(p)
    with pytest.raises(Exception):                                   # an admin-plane token on /mcp
        async with client(p.settings.resource, admin_tokens['access_token']) as c:
            await c.list_tools()
    data_world = type('W', (), {})()
    data_world.http, data_world.settings, data_world.code = p.http, p.settings, p.code
    _, data_tokens = await flow(data_world)
    assert (await get(p, '/whoami', data_tokens['access_token'])).status_code == 401   # a data-plane token
    assert (await get(p, '/whoami', admin_tokens['refresh_token'])).status_code == 401
    assert (await get(p, '/whoami', p.tokens['admin'])).status_code == 200            # bearer tokens still work
    assert (await get(p, '/whoami', p.setup.alice)).status_code == 401                 # a client token never


async def test_without_oauth_the_management_api_refuses_oauth_tokens(planes):
    p = planes
    _, issued = await sign_in(p)
    port = free_port()
    async with _management(p.runtime, port, None) as base:
        async with httpx.AsyncClient() as http:
            response = await http.get(base + '/whoami', headers=_auth(issued['access_token']))
    assert response.status_code == 401 and 'www-authenticate' not in response.headers


async def test_one_plane_per_request(planes):
    p = planes
    client_id = await register(p, scope=f'mcp {READ}')
    mixed = await authorize(p, client_id, pkce()[1], scope=f'mcp {READ}', resource=None)
    assert mixed.status_code == 302 and 'error=invalid_scope' in mixed.headers['location']
    wrong = await authorize(p, client_id, pkce()[1], scope=READ, resource=p.settings.resource)
    assert wrong.status_code == 302 and 'error=invalid_request' in wrong.headers['location']


async def test_admin_scopes_are_not_offered_without_the_admin_plane(tmp_path):
    from test_oauth import listening as listen
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        settings = OAuthSettings(free_port())
        async with listen(runtime, settings) as http:
            meta = (await http.get('/.well-known/oauth-authorization-server')).json()
            assert meta['scopes_supported'] == ['mcp', 'a2a', 'rest']
            assert (await http.post('/register', json={
                'redirect_uris': [REDIRECT], 'token_endpoint_auth_method': 'none', 'scope': READ})).status_code == 400
        assert OAuthState(runtime.store, None).get_client(DASHBOARD_CLIENT) is None


# -- the permission model -------------------------------------------------------------------------------------------

def test_scopes_intersect_roles():
    admin = AdminIdentity('root', 'admin', frozenset({READ}))
    assert allowed(admin, 'read') and not allowed(admin, 'write') and not allowed(admin, 'oauth.consent')
    viewer = AdminIdentity('w', 'viewer', frozenset({READ, WRITE}))
    assert allowed(viewer, 'read') and not allowed(viewer, 'write') and not allowed(viewer, 'admins.read')
    assert allowed(AdminIdentity('root', 'admin'), 'oauth.consent')          # a bearer token: the role decides
    assert not allowed(AdminIdentity('root', 'admin', frozenset()), 'read')  # no scope, nothing
    assert scopes_for_role('viewer', [READ, WRITE]) == [READ]
    assert scopes_for_role('admin', [WRITE, READ, 'mcp']) == [READ, WRITE]


# -- the dashboard's client and configuration ---------------------------------------------------------------------

async def test_the_dashboard_client_is_first_party_and_fixed(planes):
    p = planes
    meta = OAuthState(p.store, None).get_client(DASHBOARD_CLIENT)
    assert meta['redirect_uris'] == [p.settings.dashboard_redirect]
    assert meta['token_endpoint_auth_method'] == 'none' and meta['scope'] == f'{READ} {WRITE}'
    # It can only redirect to the dashboard's callback.
    response = await authorize(p, DASHBOARD_CLIENT, pkce()[1], redirect='http://127.0.0.1:9/elsewhere')
    assert response.status_code == 400
    # It is never purged to make room for other clients.
    with p.store.transaction() as conn:
        conn.execute("UPDATE oauth_clients SET created_at = '2000-01-01T00:00:00+00:00'")
    import omnilink.core.oauth as core_oauth
    old = core_oauth.MAX_CLIENTS
    core_oauth.MAX_CLIENTS = 1
    try:
        assert (await p.http.post('/register', json={'redirect_uris': [REDIRECT],
                                                     'token_endpoint_auth_method': 'none'})).status_code == 400
    finally:
        core_oauth.MAX_CLIENTS = old
    assert OAuthState(p.store, None).get_client(DASHBOARD_CLIENT) is not None


async def test_the_dashboard_is_told_where_to_sign_in_and_may_reach_only_that(planes):
    p = planes
    base = p.api.removesuffix('/api/v1')
    async with httpx.AsyncClient() as http:
        config = (await http.get(base + '/dashboard/sign-in.json')).json()
        assert config == {'issuer': p.settings.issuer, 'authorization_endpoint': p.settings.issuer + '/authorize',
                          'token_endpoint': p.settings.issuer + '/token',
                          'revocation_endpoint': p.settings.issuer + '/revoke', 'client_id': DASHBOARD_CLIENT,
                          'redirect_uri': p.settings.dashboard_redirect, 'scope': f'{READ} {WRITE}',
                          'resource': p.settings.admin_resource}
        page = await http.get(base + '/dashboard/')
        assert f"connect-src 'self' {p.settings.issuer};" in page.headers['content-security-policy']
        callback = await http.get(base + '/dashboard/callback')
        assert callback.status_code == 200 and 'callback.js' in callback.text
        assert callback.headers['referrer-policy'] == 'no-referrer'
        resource = (await http.get(base + '/.well-known/oauth-protected-resource/api/v1')).json()
        assert resource == {'resource': p.settings.admin_resource, 'authorization_servers': [p.settings.issuer],
                            'scopes_supported': [READ, WRITE], 'bearer_methods_supported': ['header']}
    port = free_port()
    async with _management(p.runtime, port, None) as other:             # without OAuth: none of it
        async with httpx.AsyncClient() as http:
            root = other.removesuffix('/api/v1')
            for path in ('/dashboard/sign-in.json', '/dashboard/callback', '/.well-known/oauth-protected-resource/api/v1'):
                assert (await http.get(root + path)).status_code == 404, path


# -- schema 5 ----------------------------------------------------------------------------------------------------------

def test_schema_5_keeps_data_plane_grants_and_their_tokens(tmp_path):
    path = tmp_path / 'v4.db'
    path.touch(mode=0o600)
    conn = sqlite3.connect(path)
    conn.execute('PRAGMA foreign_keys = ON')
    for _, sql in MIGRATIONS[:4]:
        for statement in _split_sql(sql):
            conn.execute(statement)
    conn.execute('PRAGMA user_version = 4')
    conn.execute("INSERT INTO principals (id, created_at) VALUES ('alice', 'n')")
    conn.execute("INSERT INTO admins (id, role, created_at, updated_at) VALUES ('root', 'admin', 'n', 'n')")
    conn.execute("INSERT INTO oauth_clients VALUES ('c', '{}', 'n')")
    conn.execute("INSERT INTO oauth_grants VALUES ('g', 'c', 'alice', '[\"mcp\"]', 'r', 'root', 'active', NULL, 'n', 'n')")
    conn.execute("INSERT INTO oauth_tokens VALUES ('h', 'g', 'access', '[]', 1.0, 'active', 'n')")
    conn.execute("INSERT INTO oauth_codes VALUES ('k', 'c', 'alice', 'root', '[]', 'r', 'u', 1, 'ch', 1.0, 'g', 'n')")
    conn.commit()
    conn.close()
    store = Store(path)
    try:
        assert store.schema_version >= 5
        assert [tuple(r) for r in store.query('SELECT id, principal_id, admin_id FROM oauth_grants')] == \
            [('g', 'alice', None)]
        assert store.query_one('SELECT grant_id FROM oauth_tokens')[0] == 'g'
        assert store.query_one('PRAGMA foreign_keys')[0] == 1
        with pytest.raises(sqlite3.IntegrityError):                       # exactly one subject
            with store.transaction() as c:
                c.execute("INSERT INTO oauth_grants VALUES ('x', 'c', 'alice', 'root', '[]', 'r', 'root', 'active',"
                          " NULL, 'n', 'n')")
        with pytest.raises(sqlite3.IntegrityError):                       # foreign keys are on again
            with store.transaction() as c:
                c.execute("INSERT INTO oauth_tokens VALUES ('y', 'nope', 'access', '[]', 1.0, 'active', 'n')")
        with pytest.raises(Exception, match='stays revoked'):
            with store.transaction() as c:
                c.execute("UPDATE oauth_grants SET state = 'revoked'")
                c.execute("UPDATE oauth_grants SET state = 'active'")
    finally:
        store.close()


def test_a_migration_leaving_a_dangling_reference_is_rolled_back(tmp_path, monkeypatch):
    import omnilink.core.store as store_module
    after = store_module.LATEST + 1
    broken = list(MIGRATIONS) + [(after, "INSERT INTO oauth_tokens VALUES ('z', 'missing', 'access', '[]', 1.0, "
                                         "'active', 'n');")]
    monkeypatch.setattr(store_module, 'MIGRATIONS', broken)
    monkeypatch.setattr(store_module, 'LATEST', after)
    with pytest.raises(store_module.StoreError, match='foreign-key'):
        Store(tmp_path / 'b.db')


async def test_the_cli_wires_the_admin_plane_to_the_authorization_server(tmp_path):
    import subprocess
    import sys
    from omnilink.auth import hash_token, new_token
    from test_front import MOCK
    ports = set()
    while len(ports) < 3:
        ports.add(free_port())
    data, admin_port, oauth_port = sorted(ports)
    config = tmp_path / 'gateway.json'
    config.write_text(json.dumps({
        'servers': [{'namespace': 'mock', 'transport': 'stdio', 'sandbox': False, 'command': UPSTREAM_PYTHON, 'args': [MOCK]}],
        'clients': [{'id': 'alice', 'token_sha256': hash_token(new_token()), 'allow': ['mcp:mock/echo']}]}))
    process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--config', str(config), '--port', str(data),
                                '--admin-port', str(admin_port), '--oauth-port', str(oauth_port)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        async with httpx.AsyncClient() as http:
            for _ in range(150):
                try:
                    config_response = await http.get(f'http://127.0.0.1:{admin_port}/dashboard/sign-in.json')
                    break
                except httpx.TransportError:
                    if process.poll() is not None:
                        pytest.fail('CLI exited before readiness')
                    await asyncio.sleep(0.1)
            else:
                pytest.fail('the management listener did not start')
            sign_in = config_response.json()
            assert sign_in['issuer'] == f'http://127.0.0.1:{oauth_port}'
            assert sign_in['resource'] == f'http://127.0.0.1:{admin_port}/api/v1'
            assert sign_in['redirect_uri'] == f'http://127.0.0.1:{admin_port}/dashboard/callback'
            meta = (await http.get(sign_in['issuer'] + '/.well-known/oauth-authorization-server')).json()
            assert set(meta['scopes_supported']) == {'mcp', 'a2a', 'rest', READ, WRITE}
            unauthorized = await http.get(f'http://127.0.0.1:{admin_port}/api/v1/whoami')
            assert unauthorized.status_code == 401 and 'resource_metadata=' in unauthorized.headers['www-authenticate']
    finally:
        process.terminate()
        process.wait(timeout=15)
