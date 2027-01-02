"""Phase 4a-1: OAuth 2.1 for the MCP data plane on an isolated loopback listener.

Issuer, audience, expiry, scope, PKCE, rotation and lockout, end to end through the
listener's HTTP endpoints, plus the state and login modules directly."""
import asyncio
import base64
import contextlib
import hashlib
import json
import html
import re
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastmcp.exceptions import ToolError

from omnilink.core import logins as logins_module
from omnilink.core.logins import (ADMIN_FAILURES, GLOBAL_FAILURES, LoginError, Logins, check_passphrase,
                                  hash_passphrase, matching_step, totp, totp_step)
from omnilink.core.oauth import OAuthState
from omnilink.core.store import Store
from omnilink.front import build_front
from omnilink.management import serve as serve_management
from omnilink.oauth import OAuthSettings, bind, check_redirect, normal_redirect, serve as serve_oauth

from conftest import client, free_port, serve
from test_front import Setup

PASS = 'correct horse battery staple'
REDIRECT = 'http://127.0.0.1:9/callback'


@dataclass
class World:
    setup: Setup
    runtime: object
    settings: OAuthSettings
    http: httpx.AsyncClient
    totp: dict
    root_token: str

    @property
    def store(self):
        return self.runtime.store

    def code(self, admin='root'):
        # Each consent needs a code for a later time step than the last one used;
        # tests that consent several times forget the last step instead of waiting.
        with self.store.transaction() as conn:
            conn.execute('UPDATE admin_logins SET last_totp_step = 0 WHERE admin_id = ?', (admin,))
        return totp(self.totp[admin], totp_step())


@contextlib.asynccontextmanager
async def listening(runtime, settings, sessions=None):
    task = asyncio.create_task(serve_oauth(runtime, settings, bind(settings.port), sessions=sessions))
    async with httpx.AsyncClient(base_url=settings.issuer, follow_redirects=False) as http:
        for _ in range(200):
            if task.done():
                task.result()
            try:
                await http.get('/.well-known/oauth-authorization-server')
                break
            except httpx.TransportError:
                await asyncio.sleep(0.05)
        else:
            pytest.fail('the OAuth listener did not start')
        try:
            yield http
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.fixture
async def world(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        root_token = runtime.admins.create('root', 'admin')
        runtime.admins.create('watcher', 'viewer')
        logins = Logins(runtime.store, runtime.registry.audit)
        seeds = {'root': logins.set('root', PASS), 'watcher': logins.set('watcher', PASS)}
        settings = OAuthSettings(free_port(), redirect_hosts=('client.example',),
                                 redirect_uris=(normal_redirect('https://exact.example/rest/cb'),))
        async with listening(runtime, settings) as http:
            yield World(setup, runtime, settings, http, seeds, root_token)


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    return verifier, challenge


async def register(w, redirect=REDIRECT, **extra):
    body = {'redirect_uris': [redirect], 'token_endpoint_auth_method': 'none', 'client_name': 'Test client',
            'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code'], **extra}
    return await w.http.post('/register', json=body)


async def authorize(w, client_id, challenge, **params):
    query = {'response_type': 'code', 'client_id': client_id, 'redirect_uri': REDIRECT, 'state': 'st8',
             'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'mcp',
             'resource': w.settings.resource, **params}
    return await w.http.get('/authorize', params={k: v for k, v in query.items() if v is not None})


def _hidden(page: str, name: str) -> str:
    return re.search(rf'name="{name}" value="([^"]*)"', page).group(1)


def without_random_values(page: str) -> str:
    """The consent page minus its request id, form token and client id. They are random,
    so now and then one contains a short name such as 'bob' that a test checks is absent."""
    page, tokens = re.subn(r'(name="(?:request|form_token)" value=")[^"]+"', r'\1"', page)
    page, clients = re.subn(r'(OAuth client: <code>)[^<]+', r'\1', page)
    assert (tokens, clients) == (2, 1), page
    return page


async def consent(w, client_id, challenge, *, principal='alice', admin='root', passphrase=PASS, code=None,
                  action='approve', origin=None):
    response = await authorize(w, client_id, challenge)
    assert response.status_code == 302, response.text
    location = urlsplit(response.headers['location'])
    assert f'{location.scheme}://{location.netloc}' == w.settings.issuer and location.path == '/consent'
    request_id = parse_qs(location.query)['request'][0]
    page = await w.http.get('/consent', params={'request': request_id})
    assert page.status_code == 200
    form = {'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': action,
            'principal': principal, 'admin': admin, 'passphrase': passphrase,
            'totp': code if code is not None else w.code(admin)}
    headers = {'Origin': origin} if origin else {}
    return await w.http.post('/consent', data=form, headers=headers)


def invalid_grant(response):
    # FastMCP answers invalid_grant with 401, as the MCP specification asks.
    return response.status_code in (400, 401) and response.json()['error'] == 'invalid_grant'


def to_client(response) -> str:
    """The client redirect URI the consent answer sends the browser to: a page with a
    meta refresh and a link to the same address, never a 302 answering the form
    (CSP form-action would block a client whose redirect URI forwards elsewhere)."""
    assert response.status_code == 200, response.text
    refresh = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]*)">', response.text).group(1)
    link = re.search(r'<a href="([^"]*)">Continue</a>', response.text).group(1)
    assert refresh == link
    return html.unescape(link)


def _code_from(response):
    query = parse_qs(urlsplit(to_client(response)).query)
    assert query['state'] == ['st8']
    return query['code'][0]


async def exchange(w, client_id, code, verifier, **extra):
    return await w.http.post('/token', data={'grant_type': 'authorization_code', 'client_id': client_id,
                                             'code': code, 'code_verifier': verifier, 'redirect_uri': REDIRECT,
                                             **extra})


async def refresh(w, client_id, token):
    return await w.http.post('/token', data={'grant_type': 'refresh_token', 'client_id': client_id,
                                             'refresh_token': token})


async def flow(w, principal='alice'):
    client_id = (await register(w)).json()['client_id']
    verifier, challenge = pkce()
    code = _code_from(await consent(w, client_id, challenge, principal=principal))
    response = await exchange(w, client_id, code, verifier)
    assert response.status_code == 200, response.text
    return client_id, response.json()


def mcp(w, token):
    return client(w.settings.resource, token)


async def tools(w, token):
    async with mcp(w, token) as c:
        return sorted(t.name for t in await c.list_tools())


async def refused(w, token):
    with pytest.raises(Exception):
        async with mcp(w, token) as c:
            await c.list_tools()
    return True


def audit_dump(w):
    return json.dumps([dict(r) for r in w.store.query('SELECT * FROM audit_events')])


# -- discovery ------------------------------------------------------------------------------------------

async def test_discovery_names_the_issuer_the_resource_and_pkce(world):
    w = world
    meta = (await w.http.get('/.well-known/oauth-authorization-server')).json()
    assert meta['issuer'].rstrip('/') == w.settings.issuer
    assert meta['code_challenge_methods_supported'] == ['S256']
    assert meta['scopes_supported'] == ['mcp', 'a2a', 'rest'] and 'none' in meta['token_endpoint_auth_methods_supported']
    resource = (await w.http.get('/.well-known/oauth-protected-resource/mcp')).json()
    assert resource['resource'].rstrip('/') == w.settings.resource
    assert [a.rstrip('/') for a in resource['authorization_servers']] == [w.settings.issuer]
    unauthenticated = await w.http.post('/mcp', json={})
    assert unauthenticated.status_code == 401
    assert 'resource_metadata=' in unauthenticated.headers['www-authenticate']


# -- the whole flow ---------------------------------------------------------------------------------------

async def test_an_approved_client_acts_as_the_chosen_principal_with_its_grants_only(world):
    w = world
    client_id, issued = await flow(w, principal='alice')
    assert issued['access_token'].startswith('omlo_') and issued['refresh_token'].startswith('omlr_')
    assert issued['token_type'].lower() == 'bearer' and issued['scope'] == 'mcp'
    assert issued['expires_in'] == w.settings.access_seconds
    async with mcp(w, issued['access_token']) as c:
        assert sorted(t.name for t in await c.list_tools()) == ['mock__echo', 'mock__environment', 'mock__fail']
        assert (await c.call_tool('mock__echo', {'value': 'over oauth'})).content[0].text == 'over oauth'
    # Bob has no grants: a client approved as bob sees nothing and may call nothing.
    _, as_bob = await flow(w, principal='bob')
    async with mcp(w, as_bob['access_token']) as c:
        assert await c.list_tools() == []
        with pytest.raises(ToolError, match='not permitted'):
            await c.call_tool('mock__echo', {'value': 'x'})
    grants = OAuthState(w.store, None).grants()
    assert [(g['principal_id'], g['approved_by'], g['state']) for g in grants] == \
        [('alice', 'root', 'active'), ('bob', 'root', 'active')]
    # Nothing secret reaches the database or the audit log in clear.
    dump = audit_dump(w) + json.dumps([dict(r) for r in w.store.query('SELECT * FROM oauth_tokens')])
    for secret in (issued['access_token'], issued['refresh_token'], PASS, w.totp['root']):
        assert secret not in dump
    kinds = [e['kind'] for e in w.runtime.registry.audit.events() if e['kind'].startswith(('oauth.', 'login.'))]
    assert {'oauth.client_registered', 'oauth.authorization_requested', 'login.succeeded',
            'oauth.consent_granted', 'oauth.token_issued'} <= set(kinds)


async def test_the_listeners_never_accept_each_others_tokens(world):
    w = world
    _, issued = await flow(w)
    async with serve(build_front(w.runtime)) as static_url:
        with pytest.raises(Exception):                                   # an OAuth token on the static listener
            async with client(static_url, issued['access_token']) as c:
                await c.list_tools()
        async with client(static_url, w.setup.alice) as c:               # which still works with its own
            assert await c.list_tools()
    assert await refused(w, w.setup.alice)                                # a static token on the OAuth listener
    assert await refused(w, w.root_token)                                 # an administrator token
    assert await refused(w, issued['refresh_token'])                      # a refresh token is not an access token


# -- PKCE, codes and redirects ---------------------------------------------------------------------------

async def test_pkce_is_required_and_checked(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    verifier, challenge = pkce()
    missing = await authorize(w, client_id, None)
    assert missing.status_code in (302, 400) and 'code' not in parse_qs(urlsplit(
        missing.headers.get('location', '')).query)
    plain = await authorize(w, client_id, challenge, code_challenge_method='plain')
    assert 'error' in (plain.text + plain.headers.get('location', ''))
    code = _code_from(await consent(w, client_id, challenge))
    assert invalid_grant(await exchange(w, client_id, code, pkce()[0]))
    assert (await exchange(w, client_id, code, verifier)).status_code == 200      # the right verifier still works


async def test_a_code_works_once_and_its_reuse_revokes_the_grant(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    verifier, challenge = pkce()
    code = _code_from(await consent(w, client_id, challenge))
    first = (await exchange(w, client_id, code, verifier)).json()
    assert (await tools(w, first['access_token']))
    assert invalid_grant(await exchange(w, client_id, code, verifier))
    assert await refused(w, first['access_token'])
    assert invalid_grant(await refresh(w, client_id, first['refresh_token']))
    assert w.runtime.registry.audit.events('oauth.code_reused')


async def test_a_code_expires_and_is_bound_to_its_client_and_redirect(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    other = (await register(w)).json()['client_id']
    verifier, challenge = pkce()
    code = _code_from(await consent(w, client_id, challenge))
    assert invalid_grant(await exchange(w, other, code, verifier))                              # another client
    moved = await exchange(w, client_id, code, verifier, redirect_uri='http://127.0.0.1:9/other')
    assert moved.status_code == 400                                                             # another redirect
    with w.store.transaction() as conn:
        conn.execute('UPDATE oauth_codes SET expires_at = ?', (time.time() - 1,))
    assert invalid_grant(await exchange(w, client_id, code, verifier))                          # expired


async def test_an_unregistered_redirect_is_never_followed(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    response = await authorize(w, client_id, pkce()[1], redirect_uri='http://127.0.0.1:9/elsewhere')
    assert response.status_code == 400 and 'location' not in response.headers


# -- registration -------------------------------------------------------------------------------------------

@pytest.mark.parametrize('uri', ['https://evil.example/cb', 'http://client.example/cb',
                                 'https://user:pw@client.example/cb', 'http://10.0.0.1/cb'])
async def test_registration_refuses_redirects_off_the_allowed_hosts(world, uri):
    response = await register(world, redirect=uri)
    assert response.status_code == 400 and response.json()['error'] == 'invalid_redirect_uri'


async def test_a_refused_redirect_names_its_host_but_not_its_path(world, caplog):
    with caplog.at_level('WARNING', logger='omnilink.oauth'):
        response = await register(world, redirect='https://Staging.Provider.example/rest/cb?state=secret')
    description = response.json()['error_description']
    assert 'https://staging.provider.example' in description and 'secret' not in description
    assert '/rest/cb' not in description
    assert 'https://staging.provider.example' in caplog.text and 'secret' not in caplog.text


@pytest.mark.parametrize('uri', ['com.example.app:/cb?code=secret', 'com.example.app:secret',
                                 'urn:secret:cb', 'file:///secret/cb?token=secret'])
async def test_a_refused_hostless_redirect_shows_nothing_of_the_uri_but_its_scheme(world, caplog, uri):
    with caplog.at_level('WARNING', logger='omnilink.oauth'):
        response = await register(world, redirect=uri)
    assert response.status_code == 400 and response.json()['error'] == 'invalid_redirect_uri'
    assert 'secret' not in response.text and 'secret' not in caplog.text


@pytest.mark.parametrize('uri', ['https://exact.example/rest/cb', 'HTTPS://Exact.Example:443/rest/cb'])
async def test_registration_accepts_an_allowed_exact_redirect_uri_however_it_is_written(world, uri):
    assert (await register(world, redirect=uri)).status_code == 201


@pytest.mark.parametrize('uri', ['https://exact.example/other', 'https://exact.example/rest/cb/',
                                 'https://exact.example/rest/cb?next=x', 'https://exact.example/REST/cb',
                                 'https://exact.example:8443/rest/cb', 'http://exact.example/rest/cb',
                                 'https://sub.exact.example/rest/cb'])
async def test_an_exact_redirect_uri_allows_nothing_else_on_its_host(world, uri):
    response = await register(world, redirect=uri)
    assert response.status_code == 400 and response.json()['error'] == 'invalid_redirect_uri'
    assert '/rest' not in response.json()['error_description'].lower().split('refused')[-1]


async def test_a_client_with_several_redirects_is_refused_whole_naming_the_first_refused_host(world):
    """As some providers register: every redirect in their metadata, here one host not allowed."""
    uris = ['https://client.example/cb', 'https://exact.example/rest/cb', 'https://staging.other.example/rest/cb',
            'https://testing.other.example/rest/cb']
    response = await register(world, redirect_uris=uris)
    assert response.status_code == 400
    assert response.json()['error_description'].endswith('refused https://staging.other.example')
    assert world.store.query('SELECT * FROM oauth_clients') == []
    assert (await register(world, redirect_uris=uris[:2])).status_code == 201


def test_check_redirect_compares_exact_uris_in_normal_form():
    allowed = (normal_redirect('https://a.example/cb'),)
    check_redirect(normal_redirect('https://A.example/cb'), (), allowed)
    for uri in ('https://a.example/cb2', 'https://a.example/', 'https://b.example/cb'):
        with pytest.raises(Exception):
            check_redirect(normal_redirect(uri), (), allowed)
    check_redirect('https://b.example/anything', ('b.example',), allowed)


async def test_registration_accepts_allowed_https_and_loopback_only_for_public_clients(world):
    w = world
    assert (await register(w, redirect='https://client.example/cb')).status_code == 201
    assert (await register(w, redirect='http://localhost:4000/cb')).status_code == 201
    confidential = await register(w, token_endpoint_auth_method='client_secret_post')
    assert confidential.status_code == 400 and confidential.json()['error'] == 'invalid_client_metadata'
    assert (await register(w, scope='admin')).status_code == 400
    assert 'client_secret' not in json.dumps([dict(r) for r in w.store.query('SELECT * FROM oauth_clients')])


async def test_registered_clients_are_bounded(world, monkeypatch):
    w = world
    monkeypatch.setattr('omnilink.core.oauth.MAX_CLIENTS', 3)
    for _ in range(3):
        assert (await register(w)).status_code == 201
    assert (await register(w)).status_code == 400
    with w.store.transaction() as conn:                         # a day later, unused clients make room
        conn.execute("UPDATE oauth_clients SET created_at = '2000-01-01T00:00:00+00:00'")
    assert (await register(w)).status_code == 201
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_clients')[0] == 3


# -- audience and scope ---------------------------------------------------------------------------------------

async def test_another_resource_is_refused_at_authorization_and_at_use(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    response = await authorize(w, client_id, pkce()[1], resource='http://127.0.0.1:1/mcp')
    assert response.status_code == 302 and 'error=invalid_request' in response.headers['location']
    _, issued = await flow(w)
    with w.store.transaction() as conn:
        conn.execute("UPDATE oauth_grants SET resource = 'http://127.0.0.1:1/mcp'")
    assert await refused(w, issued['access_token'])


async def test_only_the_mcp_scope_is_issued_and_required(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    response = await authorize(w, client_id, pkce()[1], scope='mcp admin')
    assert response.status_code == 302 and 'error=invalid_scope' in response.headers['location']
    _, issued = await flow(w)
    with w.store.transaction() as conn:                          # a token without the scope
        conn.execute("UPDATE oauth_tokens SET scopes = '[]' WHERE kind = 'access'")
    answer = await w.http.post('/mcp', json={}, headers={'Authorization': f"Bearer {issued['access_token']}"})
    assert answer.status_code == 403 and 'insufficient_scope' in answer.headers['www-authenticate']


# -- expiry, rotation and revocation ----------------------------------------------------------------------------

async def test_an_expired_access_token_is_refused_and_refresh_issues_a_new_one(world):
    w = world
    client_id, issued = await flow(w)
    with w.store.transaction() as conn:
        conn.execute("UPDATE oauth_tokens SET expires_at = ? WHERE kind = 'access'", (time.time() - 1,))
    assert await refused(w, issued['access_token'])
    renewed = await refresh(w, client_id, issued['refresh_token'])
    assert renewed.status_code == 200
    fresh = renewed.json()
    assert fresh['refresh_token'] != issued['refresh_token']
    assert await tools(w, fresh['access_token'])


async def test_refresh_tokens_rotate_and_a_reused_one_revokes_the_grant(world):
    w = world
    client_id, issued = await flow(w)
    second = (await refresh(w, client_id, issued['refresh_token'])).json()
    third = (await refresh(w, client_id, second['refresh_token'])).json()
    assert await tools(w, third['access_token'])
    assert invalid_grant(await refresh(w, client_id, issued['refresh_token']))     # an old one comes back
    assert await refused(w, third['access_token'])                          # the whole grant is gone
    assert invalid_grant(await refresh(w, client_id, third['refresh_token']))
    assert OAuthState(w.store, None).grants()[0]['revoked_reason'] == 'refresh_reused'
    assert w.runtime.registry.audit.events('oauth.refresh_reused')


async def test_a_refresh_token_belongs_to_its_client(world):
    w = world
    _, issued = await flow(w)
    other = (await register(w)).json()['client_id']
    assert invalid_grant(await refresh(w, other, issued['refresh_token']))
    assert OAuthState(w.store, None).grants()[0]['state'] == 'active'       # not a reuse: nothing revoked


async def test_a_refresh_cannot_widen_scope(world):
    w = world
    client_id, issued = await flow(w)
    wider = await w.http.post('/token', data={'grant_type': 'refresh_token', 'client_id': client_id,
                                              'refresh_token': issued['refresh_token'], 'scope': 'mcp admin'})
    assert wider.status_code == 400 and wider.json()['error'] == 'invalid_scope'


async def test_revocation_by_the_client_ends_the_grant(world):
    w = world
    client_id, issued = await flow(w)
    response = await w.http.post('/revoke', data={'client_id': client_id, 'token': issued['refresh_token']})
    assert response.status_code == 200
    assert await refused(w, issued['access_token'])
    client_id, issued = await flow(w)
    other = (await register(w)).json()['client_id']
    assert (await w.http.post('/revoke', data={'client_id': other, 'token': issued['access_token']})
            ).status_code == 200
    assert await tools(w, issued['access_token'])                       # another client's revocation is ignored
    await w.http.post('/revoke', data={'client_id': client_id, 'token': issued['access_token']})
    assert await refused(w, issued['access_token'])
    assert invalid_grant(await refresh(w, client_id, issued['refresh_token']))
    assert (await w.http.post('/revoke', data={'client_id': 'nobody', 'token': 'x'})).status_code == 401


async def test_a_disabled_or_expired_principal_stops_every_token_at_once(world):
    w = world
    client_id, issued = await flow(w)
    w.runtime.registry.set_principal_enabled('alice', False)
    assert await refused(w, issued['access_token'])
    assert invalid_grant(await refresh(w, client_id, issued['refresh_token']))
    w.runtime.registry.set_principal_enabled('alice', True)
    assert await tools(w, issued['access_token'])                            # the grant itself was not revoked
    w.runtime.registry.update_principal('alice', expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert await refused(w, issued['access_token'])


async def test_the_send_boundary_rechecks_the_oauth_credential(world):
    w = world
    _, issued = await flow(w)
    state = OAuthState(w.store, w.runtime.registry.audit)
    before = state.find_access(issued['access_token'])
    original = OAuthState.find_access
    # Authentication passes on the record read before the revocation (as if the
    # revocation landed just after authentication); the check inside the final
    # audited authorization must still refuse the call before it reaches the upstream.
    OAuthState.find_access = lambda self, token: before
    try:
        async with mcp(w, issued['access_token']) as c:
            assert await c.list_tools()
            state.revoke_grant(before.grant_id, by='root')
            assert await c.list_tools() == []                              # listing re-checks too
            with pytest.raises(ToolError, match='not permitted'):
                await c.call_tool('mock__echo', {'value': 'after revocation'})
    finally:
        OAuthState.find_access = original
    denials = [e for e in w.runtime.registry.audit.events() if e['outcome'] == 'deny'
               and e['capability_id'] == 'mcp:mock/echo']
    assert denials and json.loads(denials[-1]['detail'])['reason'] == 'credential changed'


async def test_credential_current_refuses_a_revoked_grant_inside_the_transaction(world):
    from omnilink.front import credential_current
    w = world
    _, issued = await flow(w)
    found = OAuthState(w.store, None).find_access(issued['access_token'])
    claims = {'credential': 'oauth', 'principal_id': 'alice', 'token_sha256': found.token_sha256}
    with w.store.snapshot() as conn:
        assert credential_current(conn, 'alice', claims)
        assert not credential_current(conn, 'bob', claims)                  # bound to its principal
    OAuthState(w.store, w.runtime.registry.audit).revoke_grant(found.grant_id)
    with w.store.snapshot() as conn:
        assert not credential_current(conn, 'alice', claims)


async def test_the_data_plane_fails_closed_when_the_configuration_breaks(world):
    w = world
    _, issued = await flow(w)
    w.setup.write('{not json')
    from test_front import until
    await until(lambda: not w.runtime.state.ready)
    assert await refused(w, issued['access_token'])


# -- consent -----------------------------------------------------------------------------------------------------

async def test_consent_needs_both_factors_and_a_permitted_administrator(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    _, challenge = pkce()
    assert (await consent(w, client_id, challenge, passphrase='wrong passphrase!')).status_code == 401
    assert (await consent(w, client_id, challenge, code='000000' if w.code() != '000000' else '111111')
            ).status_code == 401
    assert (await consent(w, client_id, challenge, admin='nobody', code=w.code())).status_code == 401
    viewer = await consent(w, client_id, challenge, admin='watcher')
    assert viewer.status_code == 403 and 'cannot give access' in viewer.text
    w.runtime.admins.create('spare', 'admin')
    w.runtime.admins.set_enabled('root', False)
    assert (await consent(w, client_id, challenge)).status_code == 403            # a disabled administrator
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0


async def test_consent_names_an_enabled_principal(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    _, challenge = pkce()
    assert (await consent(w, client_id, challenge, principal='ghost')).status_code == 400
    w.runtime.registry.set_principal_enabled('bob', False)
    assert (await consent(w, client_id, challenge, principal='bob')).status_code == 400
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0


async def test_a_totp_code_is_accepted_once(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    _, challenge = pkce()
    code = w.code()
    assert 'code=' in to_client(await consent(w, client_id, challenge, code=code))
    assert (await consent(w, client_id, challenge, code=code)).status_code == 401      # replayed


async def test_the_answer_is_a_page_not_a_redirect_so_form_action_never_blocks_the_client(world):
    """Browsers apply CSP form-action to every redirect after a form, so a 302 to a
    redirect URI that forwards to another origin (Google's oauth-redirect host does)
    was blocked: the form stayed on screen with its request already consumed, and a
    second click showed 'expired'. The answer is now a script-free page whose meta
    refresh and link carry the escaped client URI, under the same strict CSP."""
    w = world
    client_id = (await register(w)).json()['client_id']
    response = await consent(w, client_id, pkce()[1])
    assert response.status_code == 200 and 'location' not in response.headers
    csp = response.headers['content-security-policy']
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert csp.split('form-action ')[1].split(';')[0].split() == ["'self'", 'http://127.0.0.1:9']
    assert '<script' not in response.text.lower()
    assert '&amp;state=st8' in response.text and '&state=st8' not in response.text       # escaped in HTML
    target = urlsplit(to_client(response))
    assert f'{target.scheme}://{target.netloc}{target.path}' == REDIRECT
    assert parse_qs(target.query)['state'] == ['st8'] and parse_qs(target.query)['code']


async def test_deny_redirects_with_access_denied_and_issues_nothing(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    response = await consent(w, client_id, pkce()[1], action='deny', passphrase='')
    assert parse_qs(urlsplit(to_client(response)).query)['error'] == ['access_denied']
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0


async def test_five_failures_lock_the_administrator_even_with_the_right_credentials(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    _, challenge = pkce()
    for _ in range(ADMIN_FAILURES - 1):
        assert (await consent(w, client_id, challenge, passphrase='wrong passphrase!')).status_code == 401
    locked = await consent(w, client_id, challenge, passphrase='wrong passphrase!')
    assert locked.status_code == 429 and 'locked' in locked.text
    assert (await consent(w, client_id, challenge)).status_code == 429                 # right, but locked
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0
    with w.store.transaction() as conn:                                                 # 15 minutes later
        conn.execute('UPDATE admin_logins SET locked_until = ?', (time.time() - 1,))
    assert 'code=' in to_client(await consent(w, client_id, challenge))
    assert w.runtime.registry.audit.events('login.locked')


async def test_failures_across_names_lock_every_login(world):
    w = world
    logins = Logins(w.store, w.runtime.registry.audit)
    for i in range(GLOBAL_FAILURES - 1):
        assert logins.verify(f'nobody{i}', 'x' * 12, '123456', 'oauth.consent').failure == 'invalid'
    assert logins.verify('nobody', 'x' * 12, '123456', 'oauth.consent').failure == 'locked'
    result = logins.verify('root', PASS, w.code(), 'oauth.consent')
    assert result.failure == 'locked' and result.identity is None
    with w.store.transaction() as conn:
        conn.execute('UPDATE login_lockout SET locked_until = ?', (time.time() - 1,))
    assert logins.verify('root', PASS, w.code(), 'oauth.consent').identity.id == 'root'


async def test_the_consent_form_is_bound_to_its_request_and_origin(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    _, challenge = pkce()
    assert (await consent(w, client_id, challenge, origin='https://evil.example')).status_code == 403
    assert (await consent(w, client_id, challenge, origin='null')).status_code == 403
    response = await authorize(w, client_id, challenge)
    request_id = parse_qs(urlsplit(response.headers['location']).query)['request'][0]
    forged = await w.http.post('/consent', data={'request': request_id, 'form_token': 'guess', 'action': 'approve',
                                                 'principal': 'alice', 'admin': 'root', 'passphrase': PASS,
                                                 'totp': w.code()})
    assert forged.status_code == 400
    unknown = await w.http.get('/consent', params={'request': 'nope'})
    assert unknown.status_code == 400
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0


async def test_the_consent_page_is_hardened_and_escapes_client_metadata(world):
    w = world
    client_id = (await register(w, client_name='<script>alert(1)</script>')).json()['client_id']
    response = await authorize(w, client_id, pkce()[1])
    request_id = parse_qs(urlsplit(response.headers['location']).query)['request'][0]
    page = await w.http.get('/consent', params={'request': request_id})
    assert '<script>' not in page.text and '&lt;script&gt;' in page.text
    csp = page.headers['content-security-policy']
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and 'script-src' not in csp
    assert "style-src 'sha256-" in csp and 'unsafe-inline' not in csp
    assert "form-action 'self' http://127.0.0.1:9" in csp
    assert page.headers['cache-control'] == 'no-store' and page.headers['x-frame-options'] == 'DENY'
    assert page.headers['referrer-policy'] == 'same-origin'
    assert 'set-cookie' not in page.headers


async def test_pending_requests_are_bounded_per_client(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    first = await authorize(w, client_id, pkce()[1])
    for _ in range(3):
        await authorize(w, client_id, pkce()[1])
    request_id = parse_qs(urlsplit(first.headers['location']).query)['request'][0]
    assert (await w.http.get('/consent', params={'request': request_id})).status_code == 400   # pushed out


# -- the listener ----------------------------------------------------------------------------------------------------

async def test_only_a_loopback_host_is_served(world):
    w = world
    response = await w.http.get('/.well-known/oauth-authorization-server', headers={'Host': 'evil.example'})
    assert response.status_code == 400
    assert (await w.http.get('/.well-known/oauth-authorization-server',
                             headers={'Host': f'localhost:{w.settings.port}'})).status_code == 200


async def test_every_response_is_no_store(world):
    w = world
    for response in (await w.http.get('/.well-known/oauth-authorization-server'), await register(w),
                     await w.http.post('/mcp', json={})):
        assert response.headers['cache-control'] == 'no-store'
        assert response.headers['x-content-type-options'] == 'nosniff'


# -- the management API ------------------------------------------------------------------------------------------------

async def test_administrators_list_and_revoke_oauth_grants_through_the_api(world):
    w = world
    _, issued = await flow(w)
    viewer = w.runtime.admins.rotate('watcher')
    port = free_port()
    task = asyncio.create_task(serve_management(w.runtime, port))
    base = f'http://127.0.0.1:{port}/api/v1'
    try:
        async with httpx.AsyncClient() as http:
            for _ in range(200):
                try:
                    await http.get(base + '/health')
                    break
                except httpx.TransportError:
                    await asyncio.sleep(0.05)
            root = {'Authorization': f'Bearer {w.root_token}'}
            grants = (await http.get(base + '/oauth/grants', headers=root)).json()
            assert [(g['principal_id'], g['state']) for g in grants] == [('alice', 'active')]
            assert issued['access_token'] not in json.dumps(grants) and 'token' not in json.dumps(grants)
            clients = (await http.get(base + '/oauth/clients', headers=root)).json()
            assert clients[0]['client_name'] == 'Test client'
            path = f"{base}/oauth/grants/{grants[0]['id']}/revoke"
            denied = await http.post(path, headers={'Authorization': f'Bearer {viewer}'})
            assert denied.status_code == 403
            assert (await http.post(base + '/oauth/grants/' + '0' * 32 + '/revoke', headers=root)).status_code == 404
            done = await http.post(path, headers=root)
            assert done.status_code == 200 and done.json()['changed'] is True       # file mode: allowed
            assert (await http.post(path, headers=root)).json()['changed'] is False
            events = (await http.get(base + '/audit', headers=root, params={'limit': 500})).json()['events']
            revoked = [e for e in events if e['kind'] == 'oauth.grant_revoked']
            assert revoked and revoked[0]['detail']['oauth_grant'] == grants[0]['id']
            change = [e for e in events if e['kind'] == 'admin.change'
                      and e['detail'].get('action') == 'oauth_grant.revoke']
            assert len(change) == 2                                     # the no-op is audited too
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert await refused(w, issued['access_token'])


# -- the login module --------------------------------------------------------------------------------------------------

def test_totp_matches_the_rfc_6238_vectors():
    seed = base64.b32encode(b'12345678901234567890').decode()
    for at, expected in ((59, '287082'), (1111111109, '081804'), (1234567890, '005924'), (2000000000, '279037')):
        assert totp(seed, totp_step(at)) == expected
    step = totp_step(1234567890)
    assert matching_step(seed, '005924', 0, at=1234567890) == step
    assert matching_step(seed, '005924', step, at=1234567890) is None           # not twice
    assert matching_step(seed, '005924', 0, at=1234567890 + 90) is None         # out of the drift
    assert matching_step(seed, '00592', 0, at=1234567890) is None


def test_passphrases_are_scrypt_hashes():
    stored = hash_passphrase('a passphrase here')
    assert stored.startswith('scrypt$') and 'a passphrase here' not in stored
    assert check_passphrase('a passphrase here', stored) and not check_passphrase('a passphrase herE', stored)
    assert not check_passphrase('x', 'garbage') and hash_passphrase('a passphrase here') != stored


def test_logins_are_set_offline_and_refuse_short_passphrases(tmp_path):
    from omnilink.core.registry import Registry
    from omnilink.core.admins import Admins
    store = Store(tmp_path / 'l.db')
    try:
        audit = Registry(store).audit
        Admins(store, audit).create('root', 'admin')
        logins = Logins(store, audit)
        with pytest.raises(LoginError):
            logins.set('root', 'short')
        with pytest.raises(LoginError):
            logins.set('ghost', PASS)
        seed = logins.set('root', PASS)
        assert seed not in json.dumps([dict(r) for r in store.query('SELECT * FROM audit_events')])
        assert logins.verify('root', PASS, totp(seed, totp_step()), 'oauth.consent').identity.id == 'root'
        logins.clear('root')
        assert logins.verify('root', PASS, totp(seed, totp_step() + 1), 'oauth.consent').failure == 'invalid'
    finally:
        store.close()


def test_revoked_grants_stay_revoked(tmp_path):
    store = Store(tmp_path / 'r.db')
    try:
        with store.transaction() as conn:
            conn.execute("INSERT INTO principals (id, created_at) VALUES ('alice', 'now')")
            conn.execute("INSERT INTO admins (id, role, created_at, updated_at) VALUES ('root', 'admin', 'n', 'n')")
            conn.execute("INSERT INTO oauth_clients VALUES ('c', '{}', 'now')")
            conn.execute("INSERT INTO oauth_grants (id, client_id, principal_id, scopes, resource, approved_by, state,"
                         " created_at, updated_at) VALUES ('g', 'c', 'alice', '[]', 'r', 'root', 'revoked', 'n', 'n')")
        with pytest.raises(Exception, match='stays revoked'):
            with store.transaction() as conn:
                conn.execute("UPDATE oauth_grants SET state = 'active'")
    finally:
        store.close()


# -- the command line ----------------------------------------------------------------------------------------------------

def test_set_admin_login_reads_the_passphrase_from_stdin_and_prints_the_seed_once(tmp_path):
    database = tmp_path / 'cli.db'
    run = [sys.executable, '-m', 'omnilink.admin', '--database', str(database)]
    assert subprocess.run(run + ['create-admin', 'root', '--role', 'admin'], capture_output=True).returncode == 0
    done = subprocess.run(run + ['set-admin-login', 'root', '--passphrase-stdin'], input=PASS + '\n',
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    seed = re.search(r'totp_secret: (\S+)', done.stdout).group(1)
    assert 'otpauth://totp/OmniLink%3Aroot?secret=' + seed in done.stdout
    short = subprocess.run(run + ['set-admin-login', 'root', '--passphrase-stdin'], input='short\n',
                           capture_output=True, text=True)
    assert short.returncode != 0 and 'passphrase' in short.stderr
    listed = subprocess.run(run + ['oauth-grants'], capture_output=True, text=True)
    assert listed.returncode == 0 and listed.stdout == ''


@pytest.mark.parametrize('args, message', [
    (['--oauth-port', '{data}'], 'must differ'),
    (['--oauth-port', '{free}', '--oauth-access-seconds', '5'], 'between 60 and 3600'),
    (['--oauth-port', '{free}', '--oauth-redirect-host', 'https://x'], 'DNS host name'),
    (['--oauth-port', '{free}', '--oauth-redirect-uri', 'http://client.example/cb'], 'https URI'),
    (['--oauth-port', '{free}', '--oauth-redirect-uri', 'https://user:pw@client.example/cb'], 'https URI'),
    (['--oauth-port', '{free}', '--oauth-redirect-uri', 'https://client.example/cb#f'], 'https URI'),
    (['--oauth-port', '{free}', '--oauth-redirect-uri', 'https://localhost/cb'], 'https URI'),
    (['--oauth-port', '{free}', '--oauth-redirect-uri', 'client.example/cb'], 'https URI'),
    (['--oauth-port', '{free}', '--oauth-client-metadata-host', 'https://www.provider.example'], 'DNS host name'),
])
def test_the_cli_validates_the_oauth_options(tmp_path, args, message):
    # The administrator listener takes the port after the data port: a "free" port that
    # is either of them is refused as a clash, before the option this test checks.
    data = free = free_port()
    while free in (data, data + 1):
        free = free_port()
    args = [a.format(data=data, free=free) for a in args]
    config = tmp_path / 'g.json'
    config.write_text('{"servers": [], "clients": []}')
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(config), '--port', str(data),
                           *args], capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and message in done.stderr


async def test_the_cli_serves_the_oauth_listener_beside_the_others(tmp_path):
    from omnilink.auth import hash_token, new_token
    from test_front import MOCK
    ports = set()
    while len(ports) < 3:
        ports.add(free_port())
    data, admin_port, oauth_port = ports
    token = new_token()
    config = tmp_path / 'gateway.json'
    config.write_text(json.dumps({
        'servers': [{'namespace': 'mock', 'transport': 'stdio', 'sandbox': False, 'command': sys.executable, 'args': [MOCK]}],
        'clients': [{'id': 'alice', 'token_sha256': hash_token(token), 'allow': ['mcp:mock/echo']}]}))
    process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--config', str(config), '--port', str(data),
                                '--admin-port', str(admin_port), '--oauth-port', str(oauth_port),
                                '--oauth-redirect-uri', 'HTTPS://Exact.Example/rest/cb'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    issuer = f'http://127.0.0.1:{oauth_port}'
    try:
        async with httpx.AsyncClient() as http:
            for _ in range(150):
                try:
                    meta = (await http.get(issuer + '/.well-known/oauth-authorization-server')).json()
                    break
                except httpx.TransportError:
                    if process.poll() is not None:
                        pytest.fail('CLI exited before readiness')
                    await asyncio.sleep(0.1)
            else:
                pytest.fail('the OAuth listener did not start')
            assert meta['issuer'].rstrip('/') == issuer
            assert (await http.post(issuer + '/mcp', json={})).status_code == 401
            body = {'redirect_uris': ['https://exact.example/rest/cb'], 'token_endpoint_auth_method': 'none',
                    'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code']}
            assert (await http.post(issuer + '/register', json=body)).status_code == 201     # --oauth-redirect-uri
            body['redirect_uris'] = ['https://exact.example/rest/other']
            assert (await http.post(issuer + '/register', json=body)).status_code == 400
        async with client(f'http://127.0.0.1:{data}/mcp', token) as c:          # the static listener is unchanged
            assert [t.name for t in await c.list_tools()] == ['mock__echo']
        with pytest.raises(Exception):                                          # and the OAuth one refuses its token
            async with client(issuer + '/mcp', token) as c:
                await c.list_tools()
    finally:
        process.terminate()
        process.wait(timeout=15)
    assert process.returncode is not None


async def test_forms_are_bounded_and_must_be_url_encoded(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    big = await w.http.post('/consent', content=b'request=' + b'x' * 20000,
                            headers={'Content-Type': 'application/x-www-form-urlencoded'})
    assert big.status_code == 400
    async def chunks():
        for _ in range(3):
            yield b'request=' + b'x' * 8192

    chunked = await w.http.post('/consent', content=chunks(),
                                headers={'Content-Type': 'application/x-www-form-urlencoded'})
    assert chunked.status_code == 400                     # no Content-Length: still bounded
    multipart = await w.http.post('/revoke', files={'token': ('t', b'x')}, data={'client_id': client_id})
    assert multipart.status_code == 400


# -- review 6090648682 ----------------------------------------------------------------------------------------------------

async def test_p2_1_two_simultaneous_refreshes_the_second_revokes_the_grant(world):
    # Both requests pass find_refresh before either rotates (the barrier); the one
    # that rotates second must treat the retired token as reuse and revoke.
    w = world
    client_id, issued = await flow(w)
    state = OAuthState(w.store, w.runtime.registry.audit)
    first = state.find_refresh(issued['refresh_token'], client_id)
    second = state.find_refresh(issued['refresh_token'], client_id)
    assert first is not None and second is not None
    won = state.rotate(issued['refresh_token'], client_id, ['mcp'], access_seconds=600, refresh_seconds=3600)
    lost = state.rotate(issued['refresh_token'], client_id, ['mcp'], access_seconds=600, refresh_seconds=3600)
    assert won is not None and lost is None
    assert state.grants()[0]['state'] == 'revoked' and state.grants()[0]['revoked_reason'] == 'refresh_reused'
    assert await refused(w, won.access)
    assert w.runtime.registry.audit.events('oauth.refresh_reused')


async def test_p2_1_concurrent_refresh_requests_over_http_revoke_the_grant(world, monkeypatch):
    w = world
    client_id, issued = await flow(w)
    original = OAuthState.find_refresh
    arrived, release = [], asyncio.Event()
    loop = asyncio.get_running_loop()

    def held(self, token, client):
        found = original(self, token, client)
        arrived.append(1)
        asyncio.run_coroutine_threadsafe(release.wait(), loop).result(10)     # both pass before either rotates
        return found

    monkeypatch.setattr(OAuthState, 'find_refresh', held)
    both = asyncio.gather(refresh(w, client_id, issued['refresh_token']),
                          refresh(w, client_id, issued['refresh_token']))
    from test_front import until
    await until(lambda: len(arrived) == 2)
    release.set()
    answers = await both
    assert sorted(a.status_code for a in answers)[0] == 200 and any(invalid_grant(a) for a in answers)
    assert OAuthState(w.store, None).grants()[0]['revoked_reason'] == 'refresh_reused'
    winner = next(a for a in answers if a.status_code == 200).json()
    assert await refused(w, winner['access_token'])


async def _consent_form(w, client_id, challenge):
    response = await authorize(w, client_id, challenge)
    request_id = parse_qs(urlsplit(response.headers['location']).query)['request'][0]
    page = await w.http.get('/consent', params={'request': request_id})
    return {'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': 'approve',
            'principal': 'alice', 'admin': 'root', 'passphrase': PASS}


def _hold_verify(monkeypatch, loop, during=None):
    """Logins.verify finishes, then waits for the test (a barrier between
    authentication and issuance); ``during`` runs at the barrier."""
    original = Logins.verify
    arrived, release = [], asyncio.Event()

    def held(self, *args, **kw):
        result = original(self, *args, **kw)
        arrived.append(result)
        if during is not None:
            during()
        asyncio.run_coroutine_threadsafe(release.wait(), loop).result(10)
        return result

    monkeypatch.setattr(Logins, 'verify', held)
    return arrived, release


async def test_p2_2_an_answer_in_flight_excludes_every_other_answer(world, monkeypatch):
    from test_front import until
    w = world
    client_id = (await register(w)).json()['client_id']
    form = await _consent_form(w, client_id, pkce()[1])
    arrived, release = _hold_verify(monkeypatch, asyncio.get_running_loop())
    first = asyncio.create_task(w.http.post('/consent', data={**form, 'totp': w.code()}))
    await until(lambda: arrived)
    again = await w.http.post('/consent', data={**form, 'admin': 'root', 'totp': w.code()})
    deny = await w.http.post('/consent', data={**form, 'action': 'deny'})
    assert again.status_code == 409 and deny.status_code == 409
    release.set()
    assert 'code=' in to_client(await first)
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 1                 # exactly one code
    late = await w.http.post('/consent', data={**form, 'totp': w.code()})
    assert late.status_code == 400                                                       # consumed


async def test_p2_2_a_failed_approval_releases_the_request(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    form = await _consent_form(w, client_id, pkce()[1])
    assert (await w.http.post('/consent', data={**form, 'passphrase': 'wrong passphrase!', 'totp': '000000'})
            ).status_code == 401
    assert 'code=' in to_client(await w.http.post('/consent', data={**form, 'totp': w.code()}))


@pytest.mark.parametrize('what', ['expired', 'evicted'])
async def test_p2_2_a_request_that_expires_or_is_evicted_during_approval_issues_nothing(world, monkeypatch, what):
    from test_front import until
    w = world
    client_id = (await register(w)).json()['client_id']
    form = await _consent_form(w, client_id, pkce()[1])
    provider = None
    arrived, release = _hold_verify(monkeypatch, asyncio.get_running_loop())
    task = asyncio.create_task(w.http.post('/consent', data={**form, 'totp': w.code()}))
    await until(lambda: arrived)
    import gc
    from omnilink.oauth import OmniLinkOAuth
    provider = next(o for o in gc.get_objects() if isinstance(o, OmniLinkOAuth) and form['request'] in o._pending)
    if what == 'expired':
        provider._pending[form['request']].expires_at = time.time() - 1
    else:
        for _ in range(4):                                       # the client's newer requests push it out
            await authorize(w, client_id, pkce()[1])
        assert form['request'] not in provider._pending
    release.set()
    assert (await task).status_code == 400
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0


@pytest.mark.parametrize('change', ['disable', 'demote', 'expire', 'reset_login', 'clear_login'])
async def test_p2_3_the_approver_is_rechecked_when_the_code_is_issued(world, monkeypatch, change):
    from test_front import until
    w = world
    w.runtime.admins.create('spare', 'admin')                    # so root can be disabled or demoted
    client_id = (await register(w)).json()['client_id']
    form = await _consent_form(w, client_id, pkce()[1])
    logins = Logins(w.store, w.runtime.registry.audit)
    act = {'disable': lambda: w.runtime.admins.set_enabled('root', False),
           'demote': lambda: w.runtime.admins.set_role('root', 'viewer'),
           'expire': lambda: w.runtime.admins.set_expiry('root', datetime.now(timezone.utc) + timedelta(seconds=1)),
           'reset_login': lambda: logins.set('root', PASS + ' again'),
           'clear_login': lambda: logins.clear('root')}[change]
    done = []
    arrived, release = _hold_verify(monkeypatch, asyncio.get_running_loop(), during=lambda: (act(), done.append(1)))
    task = asyncio.create_task(w.http.post('/consent', data={**form, 'totp': w.code()}))
    await until(lambda: arrived)
    assert arrived[0].identity is not None                       # signed in before the change
    if change == 'expire':
        await asyncio.sleep(1.2)
    release.set()
    response = await task
    assert response.status_code == 409
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0
    assert not w.runtime.registry.audit.events('oauth.consent_granted')


@pytest.mark.parametrize('lock', ['admin', 'global'])
async def test_p2_4_a_locked_login_never_runs_scrypt(world, monkeypatch, lock):
    w = world
    with w.store.transaction() as conn:
        if lock == 'admin':
            conn.execute('UPDATE admin_logins SET locked_until = ? WHERE admin_id = ?', (time.time() + 600, 'root'))
        else:
            conn.execute('UPDATE login_lockout SET locked_until = ?', (time.time() + 600,))
    calls = []
    monkeypatch.setattr(logins_module, 'check_passphrase', lambda *a: calls.append(a) or True)
    result = Logins(w.store, w.runtime.registry.audit).verify('root', PASS, w.code(), 'oauth.consent')
    assert result.failure == 'locked' and calls == []
    client_id = (await register(w)).json()['client_id']
    assert (await consent(w, client_id, pkce()[1])).status_code == 429 and calls == []


def test_p2_4_passphrase_checks_are_bounded(tmp_path, monkeypatch):
    import threading
    from omnilink.core.admins import Admins
    from omnilink.core.registry import Registry
    store = Store(tmp_path / 'b.db')
    try:
        audit = Registry(store).audit
        Admins(store, audit).create('root', 'admin')
        logins = Logins(store, audit)
        logins.set('root', PASS)
        running, peak, lock = [0], [0], threading.Lock()
        original = logins_module.check_passphrase

        def counted(*args):
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            time.sleep(0.05)
            try:
                return original(*args)
            finally:
                with lock:
                    running[0] -= 1

        monkeypatch.setattr(logins_module, 'check_passphrase', counted)
        threads = [threading.Thread(target=logins.verify, args=(f'n{i}', 'x' * 12, '123456', 'oauth.consent'))
                   for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert peak[0] <= logins_module.SCRYPT_CONCURRENCY
    finally:
        store.close()


async def test_p3_non_ascii_form_values_are_refused_cleanly(world):
    w = world
    client_id = (await register(w)).json()['client_id']
    form = await _consent_form(w, client_id, pkce()[1])
    assert (await w.http.post('/consent', data={**form, 'form_token': 'é' * 32, 'totp': w.code()})).status_code == 400
    arabic = '١٢٣٤٥٦'                     # digits, but not ASCII
    assert (await w.http.post('/consent', data={**form, 'totp': arabic})).status_code == 401
    assert matching_step(w.totp['root'], arabic, 0) is None
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0


def _raw_bad_length(world):
    import socket
    w = world

    def send():
        with socket.create_connection(('127.0.0.1', w.settings.port), timeout=5) as sock:
            sock.sendall(b'POST /consent HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: '
                         b'application/x-www-form-urlencoded\r\nContent-Length: nonsense\r\n\r\na=b')
            return sock.recv(200)

    return send


async def test_p3_malformed_content_length(world):
    answer = await asyncio.to_thread(_raw_bad_length(world))
    assert answer.startswith(b'HTTP/1.1 400')


# -- re-review 6091240968 -----------------------------------------------------------------------------------------------

async def test_r1_a_request_expiring_inside_issuance_gives_no_code(world, monkeypatch):
    # The request is current when issuance starts; the wait inside the issuing
    # transaction (here the approver re-check, which runs before the INSERT)
    # carries it past its deadline: no code may be written.
    from test_front import until
    import gc
    from omnilink.oauth import OmniLinkOAuth
    w = world
    client_id = (await register(w)).json()['client_id']
    form = await _consent_form(w, client_id, pkce()[1])
    arrived, release = _hold_verify(monkeypatch, asyncio.get_running_loop())
    original = Logins.still_permitted

    def slow(conn, *args):
        result = original(conn, *args)
        time.sleep(1.2)                                # past the deadline, before the INSERT
        return result

    monkeypatch.setattr(Logins, 'still_permitted', staticmethod(slow))
    task = asyncio.create_task(w.http.post('/consent', data={**form, 'totp': w.code()}))
    await until(lambda: arrived)
    provider = next(o for o in gc.get_objects() if isinstance(o, OmniLinkOAuth) and form['request'] in o._pending)
    provider._pending[form['request']].expires_at = time.time() + 0.8
    release.set()
    assert (await task).status_code == 409
    assert w.store.query_one('SELECT COUNT(*) FROM oauth_codes')[0] == 0
    assert not w.runtime.registry.audit.events('oauth.consent_granted')


def test_r2_a_request_queued_for_a_scrypt_slot_when_a_lockout_begins_computes_nothing(tmp_path, monkeypatch):
    import threading
    from omnilink.core.admins import Admins
    from omnilink.core.registry import Registry
    store = Store(tmp_path / 'q.db')
    try:
        audit = Registry(store).audit
        Admins(store, audit).create('root', 'admin')
        logins = Logins(store, audit)
        seed = logins.set('root', PASS)
        calls = []
        monkeypatch.setattr(logins_module, 'check_passphrase', lambda *a: calls.append(a) or True)
        slots = logins_module._SCRYPT_SLOTS
        for _ in range(logins_module.SCRYPT_CONCURRENCY):           # every slot busy
            slots.acquire()
        results = []
        waiting = threading.Thread(target=lambda: results.append(
            logins.verify('root', PASS, totp(seed, totp_step()), 'oauth.consent')))
        try:
            waiting.start()                                            # passes the precheck, then queues
            deadline = time.time() + 5
            while not _queued(slots):                                  # it waits for a slot
                assert time.time() < deadline and waiting.is_alive()
                time.sleep(0.01)
            with store.transaction() as conn:                          # a lockout begins meanwhile
                conn.execute('UPDATE login_lockout SET locked_until = ?', (time.time() + 600,))
        finally:
            for _ in range(logins_module.SCRYPT_CONCURRENCY):
                slots.release()
        waiting.join(10)
        assert results and results[0].failure == 'locked' and results[0].identity is None
        assert calls == []                                             # scrypt never ran
    finally:
        store.close()


def _queued(semaphore) -> bool:
    # A thread blocked on the semaphore is waiting on its condition.
    return bool(getattr(semaphore, '_cond', None) and semaphore._cond._waiters)
