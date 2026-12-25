"""OmniLink Vault, phase 5b.1: the dashboard's management session
(docs/openbao-phase-5b-plan.md).

Against OpenBao and HashiCorp Vault in development mode, provisioned with the
production management policy (``omnilink-manager`` from ``vault_admin.py``), the
dashboard user's production limits and TOTP enforced on its mount (codes use a
5-second period, so tests do not wait 30 seconds). Each test that changes a backend
identity uses its own user.
"""
import asyncio
import contextlib
import json
import logging
import socket
import time
import urllib.parse

import httpx
import pytest

from omnilink import vault
from omnilink.management import Management

from test_front import Setup
from test_vault_backends import BINARIES, Server, _production_module
from test_vault_source import _offline

PASSWORD = 'dashboard-test-password-' + 'x' * 12
PERIOD = 5
ORIGIN = 'http://127.0.0.1'


def _totp_module():
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().parents[1] / 'deploy/openbao/probe/capability_probe.py'
    spec = importlib.util.spec_from_file_location('capability_probe_for_tests', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOTP = _totp_module().totp


class Codes:
    """TOTP codes for one entity, never the same time step twice (the backend refuses
    a code that was already used)."""

    def __init__(self, secret):
        self.secret, self.last = secret, None

    async def next(self):
        while True:
            step = int(time.time() // PERIOD)
            if step != self.last and time.time() % PERIOD < PERIOD - 1:
                self.last = step
                return TOTP(self.secret, step=PERIOD)
            await asyncio.sleep(0.2)


class Backend:
    """A dev server with the dashboard mount, the management policy and TOTP."""

    def __init__(self, server):
        self.server = s = server
        admin = _production_module()
        s.api('PUT', 'sys/policies/acl/omnilink-manager', {'policy': admin.manager_policy(['qg'])})
        s.api('PUT', 'sys/policies/acl/extra', {'policy': 'path "sys/policies/acl/*" { capabilities = ["update"] }'})
        for mount in ('userpass-dashboard', 'userpass-plain'):
            s.api('POST', f'sys/auth/{mount}', {'type': 'userpass'})
        # The project and human-only mounts, configured as phase 2 does (check-and-set required).
        s.api('POST', 'sys/mounts/human', {'type': 'kv', 'options': {'version': '2'}})
        for mount in ('secret', 'human'):
            s.api('POST', f'{mount}/config', {'cas_required': True, 'max_versions': 10})
        auth = s.api('GET', 'sys/auth')
        auth = auth.get('data') or auth
        self.accessors = {m: auth[f'{m}/']['accessor'] for m in ('userpass-dashboard', 'userpass-plain')}
        self.method = s.api('POST', 'identity/mfa/method/totp', {
            'issuer': 'omnilink-test', 'period': PERIOD, 'key_size': 20, 'algorithm': 'SHA1', 'digits': 6,
            'max_validation_attempts': 1000})['data']['method_id']
        s.api('POST', 'identity/mfa/login-enforcement/dashboard', {
            'mfa_method_ids': [self.method], 'auth_method_accessors': [self.accessors['userpass-dashboard']]})
        self.owner = self.user('owner-dashboard')

    def user(self, name, *, mount='userpass-dashboard', policies=('omnilink-manager',), ttl='15m',
             explicit='1h'):
        """A dashboard user (the production settings unless overridden) and its TOTP codes."""
        s = self.server
        s.api('POST', f'auth/{mount}/users/{name}', {
            'password': PASSWORD, 'token_policies': list(policies), 'token_ttl': ttl, 'token_max_ttl': explicit,
            'token_explicit_max_ttl': explicit})
        entity = s.api('POST', 'identity/entity', {'name': name})['data']['id']
        s.api('POST', 'identity/entity-alias', {'name': name, 'canonical_id': entity,
                                                'mount_accessor': self.accessors[mount]})
        url = s.api('POST', 'identity/mfa/method/totp/admin-generate',
                    {'method_id': self.method, 'entity_id': entity})['data']['url']
        secret = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['secret'][0]
        return User(name, mount, entity, Codes(secret))

    def config(self, user, **management):
        return self.server.config(backend=self.server.backend,
                                  management={'mount': user.mount, 'user': user.name, **management})

    def live_tokens(self, user):
        """The user's tokens the backend still holds."""
        s = self.server
        try:
            keys = s.api('LIST', 'auth/token/accessors')['data']['keys']
        except Exception:
            return 0
        count = 0
        for accessor in keys:
            with contextlib.suppress(Exception):
                data = s.api('POST', 'auth/token/lookup-accessor', {'accessor': accessor})['data']
                if data.get('display_name') == f'{user.mount}-{user.name}':
                    count += 1
        return count


class User:
    def __init__(self, name, mount, entity, codes):
        self.name, self.mount, self.entity, self.codes = name, mount, entity, codes


@pytest.fixture(scope='module', params=sorted(BINARIES))
def backend(request, tmp_path_factory):
    server = Server(request.param, tmp_path_factory.mktemp(f'{request.param}-management'))
    server.provision()
    yield Backend(server)
    server.stop()


class Plane:
    """The management API, in process, with a handle on its vault sessions."""

    def __init__(self, runtime, management, http, tokens, setup):
        self.runtime, self.management, self.http, self.tokens, self.setup = runtime, management, http, tokens, setup

    def headers(self, who='admin', session=None, **extra):
        h = {'Authorization': f'Bearer {self.tokens[who]}', **extra}
        if session:
            h['X-OmniLink-Vault-Session'] = session
        return h

    async def status(self, who='admin', session=None):
        return await self.http.get('/api/v1/vault/status', headers=self.headers(who, session))

    async def post(self, path, body, who='admin', session=None, origin=ORIGIN, json_type=True):
        headers = self.headers(who, session)
        if origin is not None:
            headers['Origin'] = origin
        content = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json' if json_type else 'text/plain'
        return await self.http.post('/api/v1' + path, content=content, headers=headers)

    async def sign_in(self, user, who='admin', password=PASSWORD):
        return await self.post('/vault/session', {'password': password, 'code': await user.codes.next()}, who)

    def manager(self):
        return self.management._vault()

    def token_of(self, session_id):
        return self.manager()._sessions[session_id].token

    def audit(self, kind):
        return [json.loads(e['detail']) for e in self.runtime.registry.audit.events(kind)]


@contextlib.asynccontextmanager
async def plane(tmp_path, config, *, registry=False):
    vault.configure(config)
    tmp_path.mkdir(parents=True, exist_ok=True)
    setup = Setup(tmp_path)
    setup.write(setup.config())
    try:
        async with setup.runtime() as runtime:
            if registry:
                await runtime.migrate(by='root')
            tokens = {'admin': runtime.admins.create('root', 'admin'),
                      'second': runtime.admins.create('second', 'admin'),
                      'viewer': runtime.admins.create('watcher', 'viewer'),
                      'client': setup.alice}
            management = Management(runtime)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=management.app()),
                                         base_url=ORIGIN) as http:
                yield Plane(runtime, management, http, tokens, setup)
    finally:
        vault.configure(None)


# -- status --------------------------------------------------------------------------------------------------

async def test_without_a_vault_the_status_says_not_configured(tmp_path):
    async with plane(tmp_path, None) as p:
        data = (await p.status()).json()
        assert data == {'state': 'not_configured', 'backend': None, 'address': None, 'version': None,
                        'management': False, 'session': None, 'kill_switch': None}
        assert (await p.sign_in(User('x', 'userpass-dashboard', '', Codes('A' * 32)))).json() == \
            {'error': 'not_configured'}


async def test_the_status_shows_the_backend_to_viewers_and_admins(backend, tmp_path):
    async with plane(tmp_path, backend.config(backend.owner)) as p:
        for who, management in (('admin', True), ('viewer', False)):
            data = (await p.status(who)).json()
            assert data['state'] == 'unsealed' and data['backend'] == backend.server.backend
            assert data['version'] and data['address'].startswith('https://127.0.0.1:')
            assert data['management'] is management and data['session'] is None
        assert (await p.http.get('/api/v1/vault/status')).status_code == 401
        assert (await p.status('client')).status_code == 401


async def test_an_unreachable_backend_is_shown_and_sign_in_fails(tmp_path):
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    config = _offline(tmp_path, port)
    config = vault.VaultConfig.parse({'address': config.address, 'ca_file': config.ca_file,
                                      'server_name': config.server_name, 'timeout_seconds': 1,
                                      'approle': {'role_id_file': config.role_id_file,
                                                  'secret_id_file': config.secret_id_file},
                                      'management': {}})
    async with plane(tmp_path, config) as p:
        assert (await p.status()).json()['state'] == 'unreachable'
        response = await p.post('/vault/session', {'password': PASSWORD, 'code': '123456'})
        assert response.status_code == 502 and response.json() == {'error': 'unavailable'}


async def test_a_sealed_backend_is_shown_and_sign_in_fails(tmp_path_factory, tmp_path):
    server = Server(sorted(BINARIES)[0], tmp_path_factory.mktemp('sealed'))
    try:
        server.provision()
        b = Backend(server)
        config = b.config(b.owner)                      # issued while unsealed
        server.api('PUT', 'sys/seal', {})
        async with plane(tmp_path, config) as p:
            assert (await p.status()).json()['state'] == 'sealed'
            response = await p.post('/vault/session', {'password': PASSWORD, 'code': '123456'})
            assert response.status_code == 503 and response.json() == {'error': 'sealed'}
    finally:
        server.stop()


# -- sign-in -------------------------------------------------------------------------------------------------

async def test_sign_in_with_totp_opens_a_session_and_sign_out_revokes_it(backend, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    async with plane(tmp_path, backend.config(backend.owner)) as p:
        response = await p.sign_in(backend.owner)
        assert response.status_code == 200, response.text
        data = response.json()
        sid = data['session']
        assert data['fresh'] is True and 0 < data['expires_in'] <= 900 and 3500 < data['ends_in'] <= 3600
        token = p.token_of(sid)
        assert backend.live_tokens(backend.owner) == 1
        status = (await p.status(session=sid)).json()
        assert status['session']['fresh'] is True and status['session']['signed_in_at']
        # The browser never sees the backend token; nothing carries the password.
        text = json.dumps([data, status]) + json.dumps([dict(r) for r in p.runtime.store.query(
            'SELECT * FROM audit_events')]) + ' '.join(r.getMessage() for r in caplog.records)
        assert token not in text and PASSWORD not in text
        assert (await p.post('/vault/session/end', {}, session=sid)).json() == {'ended': True}
        assert backend.live_tokens(backend.owner) == 0                     # revoked, not left to expire
        assert (await p.status(session=sid)).json()['session'] is None
        assert [a['vault_reason'] for a in p.audit('vault.session_ended')] == ['signed_out']
        assert p.audit('vault.session_started')[0]['admin_id'] == 'root'


async def test_a_wrong_code_or_password_is_denied_and_audited_without_secrets(backend, tmp_path):
    user = backend.user('wrong-inputs')
    async with plane(tmp_path, backend.config(user)) as p:
        bad_code = await p.post('/vault/session', {'password': PASSWORD, 'code': '000000'})
        bad_password = await p.sign_in(user, password='not-the-password')
        for response in (bad_code, bad_password):
            assert response.status_code == 403 and response.json() == {'error': 'denied'}
        assert [a['vault_reason'] for a in p.audit('vault.sign_in_refused')] == ['denied', 'denied']
        audit = json.dumps([dict(r) for r in p.runtime.store.query('SELECT * FROM audit_events')])
        assert PASSWORD not in audit and 'not-the-password' not in audit
        assert backend.live_tokens(user) == 0
        for body in ({'password': PASSWORD}, {'password': PASSWORD, 'code': 'abc'}, {'password': '', 'code': '123456'},
                     {'password': PASSWORD, 'code': '123456', 'user': 'root'}):
            assert (await p.post('/vault/session', body)).status_code == 400


async def test_failed_sign_ins_lock_until_restart(backend, tmp_path):
    user = backend.user('rate-limited')
    async with plane(tmp_path, backend.config(user)) as p:
        for _ in range(5):
            assert (await p.post('/vault/session', {'password': PASSWORD, 'code': '000000'})).status_code == 403
        # Locked: refused before the backend is contacted, even with the right code.
        response = await p.sign_in(user)
        assert response.status_code == 429 and response.json() == {'error': 'rate_limited'}
        assert p.audit('vault.sign_in_refused')[-1]['vault_reason'] == 'rate_limited'
        assert (await p.sign_in(user, who='second')).status_code == 429      # 5 in total lock everyone
        assert backend.live_tokens(user) == 0


@pytest.mark.parametrize('variant', ['extra-policy', 'other-mount-identity', 'long-ttl', 'no-totp'])
async def test_a_token_that_is_not_the_management_sessions_is_revoked_and_refused(backend, tmp_path, variant):
    if variant == 'extra-policy':                       # e.g. the administrator identity typed into the dashboard
        user = backend.user('admin-like', policies=('omnilink-manager', 'extra'))
    elif variant == 'other-mount-identity':             # policies that come from its entity's group
        user = backend.user('grouped')
        backend.server.api('POST', 'identity/group', {'name': 'g-grouped', 'policies': ['extra'],
                                                      'member_entity_ids': [user.entity]})
    elif variant == 'long-ttl':                         # not the production limits
        user = backend.user('long-lived', ttl='2h', explicit='8h')
    else:                                               # a mount without TOTP enforced
        user = backend.user('no-totp', mount='userpass-plain')
    async with plane(tmp_path, backend.config(user)) as p:
        response = await p.sign_in(user)
        assert response.status_code == 403 and response.json() == {'error': 'denied'}
        assert backend.live_tokens(user) == 0          # issued, then revoked at once
        assert p.manager()._sessions == {}


async def test_a_newer_sign_in_replaces_the_older_session(backend, tmp_path):
    async with plane(tmp_path, backend.config(backend.owner)) as p:
        first = (await p.sign_in(backend.owner)).json()['session']
        second = (await p.sign_in(backend.owner)).json()['session']
        assert first != second and backend.live_tokens(backend.owner) == 1
        assert (await p.status(session=first)).json()['session'] is None
        assert (await p.status(session=second)).json()['session'] is not None
        assert [a['vault_reason'] for a in p.audit('vault.session_ended')] == ['replaced']
        await p.post('/vault/session/end', {}, session=second)


# -- isolation and CSRF --------------------------------------------------------------------------------------

async def test_a_session_id_with_another_administrators_token_ends_the_session(backend, tmp_path):
    async with plane(tmp_path, backend.config(backend.owner)) as p:
        sid = (await p.sign_in(backend.owner)).json()['session']
        response = await p.status('second', session=sid)
        assert response.status_code == 409 and response.json() == {'error': 'ended'}
        assert backend.live_tokens(backend.owner) == 0
        assert (await p.status(session=sid)).json()['session'] is None      # gone for its owner too
        assert p.audit('vault.session_ended')[-1]['vault_reason'] == 'binding'


async def test_vault_requests_need_json_from_the_dashboards_origin(backend, tmp_path):
    async with plane(tmp_path, backend.config(backend.owner)) as p:
        body = {'password': PASSWORD, 'code': '123456'}
        for kwargs in ({'json_type': False}, {'origin': 'http://attacker.example'}, {'origin': None},
                       {'origin': 'http://127.0.0.1:1'}):
            response = await p.post('/vault/session', body, **kwargs)
            assert response.status_code == 403, kwargs
        assert p.audit('vault.sign_in_refused') == []                     # refused before any work
        assert (await p.post('/vault/session', body, who='viewer')).status_code == 403
        assert (await p.post('/vault/session', body, who='client')).status_code == 401
        assert (await p.post('/vault/session/end', {}, who='viewer')).status_code == 403


# -- renewal and expiry --------------------------------------------------------------------------------------

async def test_renewal_happens_only_while_the_dashboard_is_active(backend, tmp_path):
    user = backend.user('short-lived', ttl='6s', explicit='1h')
    async with plane(tmp_path, backend.config(user)) as p:
        manager = p.manager()
        # Renewals ask for the user's own 6 seconds (in production, 15 minutes).
        manager.renew_every, manager.active_window, manager.ttl_max = 1.0, 2.0, 6
        sid = (await p.sign_in(user)).json()['session']
        session = manager._sessions[sid]
        for _ in range(9):                                  # active for 9 s: renewed past its 6-second TTL
            await p.status(session=sid)
            await asyncio.sleep(1)
        assert not session.ended and backend.live_tokens(user) == 1
        await asyncio.sleep(9)                              # inactive: not renewed, so it runs out
        assert session.ended and backend.live_tokens(user) == 0
        assert (await p.status(session=sid)).json()['session'] is None
        assert p.audit('vault.session_ended')[-1]['vault_reason'] == 'expired'


async def test_no_session_outlives_its_maximum(backend, tmp_path):
    user = backend.user('capped', ttl='3s', explicit='5s')
    async with plane(tmp_path, backend.config(user)) as p:
        manager = p.manager()
        manager.renew_every, manager.active_window = 1.0, 5.0
        sid = (await p.sign_in(user)).json()['session']
        for _ in range(8):                                  # active all along
            await p.status(session=sid)
            await asyncio.sleep(1)
        assert (await p.status(session=sid)).json()['session'] is None
        assert backend.live_tokens(user) == 0


async def test_a_policy_added_to_the_users_group_ends_the_session_at_renewal(backend, tmp_path):
    user = backend.user('regrouped')
    async with plane(tmp_path, backend.config(user)) as p:
        manager = p.manager()
        manager.renew_every, manager.active_window = 1.0, 5.0
        sid = (await p.sign_in(user)).json()['session']
        backend.server.api('POST', 'identity/group', {'name': 'g-regrouped', 'policies': ['extra'],
                                                      'member_entity_ids': [user.entity]})
        for _ in range(4):
            await p.status(session=sid)
            await asyncio.sleep(1)
        assert (await p.status(session=sid)).json()['session'] is None
        assert p.audit('vault.session_ended')[-1]['vault_reason'] == 'policy'
        assert backend.live_tokens(user) == 0


async def test_stopping_the_gateway_revokes_every_session(backend, tmp_path):
    user = backend.user('stopped')
    async with plane(tmp_path, backend.config(user)) as p:
        assert (await p.sign_in(user)).status_code == 200
        assert backend.live_tokens(user) == 1
    assert backend.live_tokens(user) == 0                  # runtime.stop -> vault.aclose
