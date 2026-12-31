"""OmniLink Vault, phase 5c.1: the secrets API for principals.

Against OpenBao and HashiCorp Vault in development mode, provisioned with the real
administrator tool (deploy/openbao/scripts/vault_admin.py: add-project, add-principal,
the principal-only project policies of 5c.0). Principal ``alice`` uses the backend as
its own AppRole ``claude-code`` on ``approle-agents/``, a member of ``g-qg-rwd``;
``bob`` as ``backup-job`` on ``approle-services/``, in ``g-other-ro``. OmniLink checks
each grant first; the backend bounds each principal again.
"""
import contextlib
import json
import logging
from pathlib import Path

import httpx
import pytest
from test_front import Setup
from test_vault_backends import BINARIES, SERVER_NAME, Server, _production_module

from omnilink import admin, vault
from omnilink.cli import check_secrets_bind
from omnilink.secrets_api import Access, AccessError, Secrets, app

va = _production_module()
VALUE = 'principal-written-secret-value'
URL = 'http://127.0.0.1'


@pytest.fixture(scope='module', params=sorted(BINARIES))
def server(request, tmp_path_factory):
    s = Server(request.param, tmp_path_factory.mktemp(f'{request.param}-secrets-api'))
    s.provision()
    c = va.Client(f'https://{SERVER_NAME}:{s.tls_port}', str(s.ca.file), '127.0.0.1', 'root')
    for project in ('qg', 'other'):
        va.add_project(c, project)
    va.add_principal(c, 'agents', 'claude-code')
    va.add_principal(c, 'services', 'backup-job')
    entity = lambda name: s.api('GET', f'identity/entity/name/{name}')['data']['id']
    s.api('POST', 'identity/group/name/g-qg-rwd', {'member_entity_ids': [entity('principal-claude-code')]})
    s.api('POST', 'identity/group/name/g-other-ro', {'member_entity_ids': [entity('principal-backup-job')]})
    for path, value in (('secret/data/qg/api', 'qg-api-value'), ('secret/data/qg/db/main', 'qg-db-value'),
                        ('secret/data/other/api', 'other-api-value')):
        s.api('POST', path, {'data': {'token': value}})
    s.logins = {}
    for principal, mount, role in (('alice', 'approle-agents', 'claude-code'),
                                   ('bob', 'approle-services', 'backup-job')):
        role_id = s.api('GET', f'auth/{mount}/role/{role}/role-id')['data']['role_id']
        secret_id = s.api('POST', f'auth/{mount}/role/{role}/secret-id')['data']['secret_id']
        s.logins[principal] = (mount, role_id, secret_id)
    yield s
    s.stop()


class API:
    def __init__(self, runtime, access, secrets, http, setup, admin_token):
        self.runtime, self.access, self.secrets, self.http, self.setup = runtime, access, secrets, http, setup
        self.tokens = {'alice': setup.alice, 'bob': setup.bob, 'admin': admin_token}

    async def call(self, operation, body, who='alice', content_type='application/json'):
        headers = {'Content-Type': content_type}
        if who is not None:
            headers['Authorization'] = f'Bearer {self.tokens.get(who, who)}'
        return await self.http.post(f'/api/v1/secrets/{operation}', content=json.dumps(body), headers=headers)

    def audit(self, kind):
        return [(e['principal_id'], json.loads(e['detail'])) for e in self.runtime.registry.audit.events(kind)]


@contextlib.asynccontextmanager
async def api(server, tmp_path, *, identities=('alice', 'bob')):
    vault.configure(server.config())
    setup = Setup(tmp_path)
    setup.write(setup.config())
    try:
        async with setup.runtime() as runtime:
            access = Access(runtime.store, runtime.registry)
            for principal in identities:
                mount, role_id, secret_id = server.logins[principal]
                access.set_identity(principal, mount, role_id, secret_id, set_by='test')
            admin_token = runtime.admins.create('root', 'admin')
            secrets = Secrets(runtime)
            try:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app(runtime, secrets)),
                                             base_url=URL) as http:
                    yield API(runtime, access, secrets, http, setup, admin_token)
            finally:
                await secrets.aclose()
    finally:
        vault.configure(None)


async def test_a_principal_reads_only_what_it_is_granted(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read', 'list'], created_by='test')
        a.access.name('QG_API', 'secret/qg/api#token')
        a.access.name('OTHER_API', 'secret/other/api#token')
        response = await a.call('get', {'names': ['secret/qg/api#token', 'QG_API', 'secret/qg/db/main',
                                                  'OTHER_API', 'NOT_MAPPED', 'secret/qg/absent#token']})
        assert response.status_code == 200, response.text
        assert response.headers['cache-control'] == 'no-store'
        assert response.json()['names'] == {
            'secret/qg/api#token': {'outcome': 'ok', 'value': 'qg-api-value'},
            'QG_API': {'outcome': 'ok', 'value': 'qg-api-value'},
            'secret/qg/db/main': {'outcome': 'ok', 'value': 'qg-db-value'},     # field defaults to token
            'OTHER_API': {'outcome': 'not_allowed'},                              # mapped, not granted
            'NOT_MAPPED': {'outcome': 'not_mapped'},
            'secret/qg/absent#token': {'outcome': 'missing'}}
        status = (await a.call('status', {'names': ['QG_API', 'OTHER_API']})).json()['names']
        assert status == {'QG_API': {'outcome': 'ok'}, 'OTHER_API': {'outcome': 'not_allowed'}}
        listed = await a.call('list', {'prefix': 'secret/qg/'})
        assert sorted(listed.json()['names']) == ['secret/qg/api', 'secret/qg/db/']
        assert (await a.call('list', {'prefix': 'secret/other/'})).json() == {'error': 'not_allowed'}
        meta = (await a.call('meta', {'name': 'QG_API'})).json()
        assert meta['name'] == 'secret/qg/api#token' and meta['version'] == 1 and meta['versions'] == [1]
        assert 'value' not in meta and 'qg-api-value' not in json.dumps(meta)
        # Read and list only: no writes or deletes.
        assert (await a.call('set', {'name': 'QG_API', 'value': VALUE, 'cas': 1})).json() == {'error': 'not_allowed'}
        assert (await a.call('delete', {'name': 'QG_API'})).json() == {'error': 'not_allowed'}
        # Paths outside the grammar: refused before anything is resolved.
        for name in ('secret/qg/../other/api#token', 'omnilink/upstreams/qg/x#token', 'secret/QG/api#token',
                     'sys/policies#x', '$(id)', ''):
            refused = (await a.call('get', {'names': [name]})).json()['names'][name]
            assert refused == {'outcome': 'invalid'}, name


async def test_the_backend_bounds_each_principal_again(server, tmp_path):
    """Granted in OmniLink, not in the backend: bob is in g-other-ro only, so qg is
    refused by the backend, and other is read-only there."""
    async with api(server, tmp_path) as a:
        for prefix in ('secret/qg/', 'secret/other/'):
            a.access.grant('bob', prefix, ['read', 'write', 'list', 'delete'], created_by='test')
        names = (await a.call('get', {'names': ['secret/qg/api#token', 'secret/other/api#token']}, who='bob')).json()
        assert names['names'] == {'secret/qg/api#token': {'outcome': 'not_allowed'},
                                  'secret/other/api#token': {'outcome': 'ok', 'value': 'other-api-value'}}
        written = await a.call('set', {'name': 'secret/other/api#token', 'value': VALUE, 'cas': 1}, who='bob')
        assert written.status_code == 403 and written.json() == {'error': 'not_allowed'}
        assert (await a.call('list', {'prefix': 'secret/qg/'}, who='bob')).json() == {'error': 'not_allowed'}
        assert server.api('GET', 'secret/data/other/api')['data']['data'] == {'token': 'other-api-value'}


async def test_writes_use_check_and_set_and_never_log_values(server, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/written/', ['read', 'write', 'delete', 'list'], created_by='test')
        created = await a.call('set', {'name': 'secret/qg/written/one#token', 'value': VALUE, 'cas': 0})
        assert created.status_code == 200, created.text
        assert created.json() == {'name': 'secret/qg/written/one#token', 'version': 1}
        again = await a.call('set', {'name': 'secret/qg/written/one#token', 'value': VALUE + '-2', 'cas': 1})
        assert again.json()['version'] == 2
        stale = await a.call('set', {'name': 'secret/qg/written/one#token', 'value': 'lost', 'cas': 1})
        assert stale.status_code == 409 and stale.json() == {'error': 'cas_mismatch'}
        assert (await a.call('set', {'name': 'secret/qg/written/one#token', 'value': 'lost', 'cas': 0})).json() \
            == {'error': 'cas_mismatch'}
        for bad in ({'value': '', 'cas': 0}, {'value': 'a\nb', 'cas': 0}, {'value': VALUE},
                    {'value': VALUE, 'cas': True}, {'value': 7, 'cas': 0}):
            response = await a.call('set', {'name': 'secret/qg/written/two#token', **bad})
            assert response.json() == {'error': 'invalid'}, bad
        # Another field of a multi-field secret is not overwritten through the API.
        server.api('POST', 'secret/data/qg/written/pair', {'data': {'user': 'u', 'token': 't'}})
        assert (await a.call('set', {'name': 'secret/qg/written/pair#token', 'value': VALUE, 'cas': 1})).json() \
            == {'error': 'invalid'}
        deleted = await a.call('delete', {'name': 'secret/qg/written/one#token'})
        assert deleted.json() == {'name': 'secret/qg/written/one#token', 'deleted': True}
        gone = (await a.call('get', {'names': ['secret/qg/written/one#token']})).json()['names']
        assert gone == {'secret/qg/written/one#token': {'outcome': 'missing'}}
        versions = server.api('GET', 'secret/metadata/qg/written/one')['data']['versions']
        assert versions['2']['deletion_time'] and not versions['2']['destroyed']     # soft: recoverable
        events = a.audit('vault.secret_written') + a.audit('vault.secret_deleted')
        assert ('alice', {'vault_path': 'secret/qg/written/one#token', 'vault_reason': 'ok',
                          'vault_version': 2, 'vault_interface': 'api'}) in events
        assert any(d['vault_reason'] == 'cas_mismatch' for _, d in events)
        everything = json.dumps([dict(e) for e in a.runtime.registry.audit.events()]) + caplog.text
        assert VALUE not in everything and 'qg-api-value' not in everything


async def test_limits_count_each_name_of_a_batch(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read', 'write'], created_by='test')
        a.access.limits('alice', 3, 1)
        names = ['secret/qg/api#token', 'secret/qg/db/main#token']
        assert (await a.call('get', {'names': names})).status_code == 200
        limited = await a.call('get', {'names': names})                      # 2 + 2 > 3
        assert limited.status_code == 429 and limited.json() == {'error': 'rate_limited'}
        assert (await a.call('status', {'names': names[:1]})).status_code == 200    # 3: at the limit
        assert (await a.call('get', {'names': names[:1]})).json() == {'error': 'rate_limited'}
        assert (await a.call('set', {'name': 'secret/qg/lim#token', 'value': VALUE, 'cas': 0})).status_code == 200
        assert (await a.call('set', {'name': 'secret/qg/lim#token', 'value': VALUE, 'cas': 1})).json() == \
            {'error': 'rate_limited'}
        # Unused names and batches too large are refused, not counted.
        assert (await a.call('get', {'names': ['x'] * 2})).json() == {'error': 'invalid'}
        assert (await a.call('get', {'names': [f'N{i}' for i in range(101)]})).json() == {'error': 'invalid'}
        assert (await a.call('get', {'names': []})).json() == {'error': 'invalid'}


async def test_the_kill_switch_and_suspension(server, tmp_path):
    async with api(server, tmp_path) as a:
        for who in ('alice', 'bob'):
            a.access.grant(who, 'secret/other/', ['read'], created_by='test')
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        name = {'names': ['secret/qg/api#token']}
        assert (await a.call('get', name)).status_code == 200
        a.access.suspend('alice', True)
        assert (await a.call('get', name)).json() == {'error': 'suspended'}
        assert (await a.call('get', {'names': ['secret/other/api#token']}, who='bob')).status_code == 200
        a.access.suspend('alice', False)
        assert (await a.call('get', name)).status_code == 200
        a.access.suspend(None, True)
        for who in ('alice', 'bob'):
            refused = await a.call('get', {'names': ['secret/other/api#token']}, who=who)
            assert refused.status_code == 403 and refused.json() == {'error': 'suspended'}
        a.access.suspend(None, False)
        assert (await a.call('get', name)).status_code == 200
        kinds = [d['vault_reason'] for _, d in a.audit('vault.access_changed')]
        assert {'suspended', 'resumed', 'all suspended', 'all resumed'} <= set(kinds)


async def test_who_may_call(server, tmp_path):
    async with api(server, tmp_path, identities=('alice',)) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        a.access.grant('bob', 'secret/qg/', ['read'], created_by='test')
        name = {'names': ['secret/qg/api#token']}
        for who in (None, 'admin', 'not-a-token'):
            response = await a.call('get', name, who=who)
            assert response.status_code == 401 and response.json() == {'error': 'unauthorized'}, who
        # A principal with a grant but no backend identity of its own: never the gateway's.
        assert (await a.call('get', name, who='bob')).json() == {'error': 'suspended'}
        assert (await a.call('get', name, content_type='text/plain')).status_code == 415
        assert (await a.call('nothing', name)).status_code == 404
        # A grant that needs the owner's approval holds the operation for the owner (5c.4).
        a.access.grant('alice', 'secret/qg/', ['read', 'write'], approval='writes', created_by='test')
        assert (await a.call('get', name)).status_code == 200
        held = await a.call('set', {'name': 'secret/qg/x#token', 'value': VALUE, 'cas': 0})
        assert held.json() == {'error': 'approval_required'}
        a.access.grant('alice', 'secret/qg/', ['read'], approval='reads', created_by='test')
        assert (await a.call('get', name)).json()['names']['secret/qg/api#token'] == {'outcome': 'approval_required'}


async def test_the_longest_grant_decides(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        a.access.grant('alice', 'secret/qg/db/', ['list'], created_by='test')
        names = (await a.call('get', {'names': ['secret/qg/api#token', 'secret/qg/db/main#token']})).json()
        assert names['names']['secret/qg/api#token']['outcome'] == 'ok'
        assert names['names']['secret/qg/db/main#token'] == {'outcome': 'not_allowed'}
        a.access.revoke('alice', 'secret/qg/db/')
        names = (await a.call('get', {'names': ['secret/qg/db/main#token']})).json()
        assert names['names']['secret/qg/db/main#token']['outcome'] == 'ok'


async def test_an_unreachable_backend_is_unavailable(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        vault.configure(vault.VaultConfig.parse({**_config_dict(server), 'address': 'https://127.0.0.1:9'}))
        response = await a.call('get', {'names': ['secret/qg/api#token']})
        assert response.status_code == 503 and response.json() == {'error': 'unavailable'}


def _config_dict(server):
    c = server.config()
    return {'address': c.address, 'ca_file': c.ca_file, 'server_name': c.server_name,
            'approle': {'role_id_file': c.role_id_file, 'secret_id_file': c.secret_id_file},
            'timeout_seconds': 2}


def test_administration_is_checked_and_audited(server, tmp_path):
    database = tmp_path / 'gateway.db'

    async def start():
        setup = Setup(tmp_path)
        setup.write(setup.config())
        async with setup.runtime() as runtime:
            return runtime.store.path
    import asyncio
    asyncio.run(start())
    _, role_id, secret_id = server.logins['alice']
    (tmp_path / 'role').write_text(role_id)
    (tmp_path / 'secret').write_text(secret_id)
    run = lambda *argv: admin.main(['--database', str(database), *argv])
    run('vault-identity', 'alice', 'agents', '--role-id-file', str(tmp_path / 'role'),
        '--secret-id-file', str(tmp_path / 'secret'))
    run('vault-grant', 'alice', 'secret/qg/', '--ops', 'read,list')
    run('vault-name', 'QG_API', 'secret/qg/api#token')
    run('vault-limits', 'alice', '--reads', '10', '--writes', '0')
    run('vault-suspend', '--all')
    for argv in (('vault-grant', 'nobody', 'secret/qg/', '--ops', 'read'),
                 ('vault-grant', 'alice', 'omnilink/x/', '--ops', 'read'),
                 ('vault-grant', 'alice', 'secret/qg/', '--ops', 'read,destroy'),
                 ('vault-name', 'bad-name', 'secret/qg/api#token'),
                 ('vault-name', 'OK', 'secret/qg/../x#token'),
                 ('vault-revoke', 'alice', 'secret/other/'),
                 ('vault-suspend', 'bob')):
        with pytest.raises(SystemExit) as refused:
            run(*argv)
        assert str(refused.value).startswith('Refused: '), argv
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store
    store = Store(database)
    try:
        listed = Access(store, Registry(store)).listing()
        assert listed['suspended'] is True
        assert listed['identities'] == [{'principal': 'alice', 'mount': 'approle-agents', 'suspended': False,
                                         'backend_name': 'alice', 'reads_per_hour': 10, 'writes_per_hour': 0}]
        assert listed['grants'][0]['prefix'] == 'secret/qg/' and listed['grants'][0]['operations'] == ['list', 'read']
        assert listed['names'] == [{'name': 'QG_API', 'target': 'secret/qg/api#token'}]
        row = store.query_one('SELECT role_id_file, secret_id_file FROM vault_identities')
        import os
        import stat
        for path in row:
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and str(path).startswith(str(database))
        assert Path(row['secret_id_file']).read_text() == secret_id
        audit = [dict(e) for e in store.query("SELECT * FROM audit_events WHERE kind = 'vault.access_changed'")]
        assert len(audit) == 5 and secret_id not in json.dumps(audit) and role_id not in json.dumps(audit)
        with pytest.raises(AccessError):
            Access(store, Registry(store)).set_identity('alice', 'approle-omnilink', role_id, secret_id, set_by='x')
    finally:
        store.close()


def test_the_listener_is_never_public():
    assert check_secrets_bind('127.0.0.1', tls=False) is None
    assert check_secrets_bind('::1', tls=False) is None
    assert check_secrets_bind('100.101.102.103', tls=True) is None          # Tailscale
    assert check_secrets_bind('192.168.1.5', tls=True) is None
    assert 'TLS' in check_secrets_bind('192.168.1.5', tls=False)
    for address in ('0.0.0.0', '::', '8.8.8.8', '2001:4860::1', '169.254.1.1'):
        assert 'never public' in check_secrets_bind(address, tls=True), address
    assert 'IP address' in check_secrets_bind('example.com', tls=True)


def test_vault_switch_missing_row_fails_closed_for_listing_and_suspend(tmp_path):
    """N2: if the vault_switch singleton is absent on an open store, listing() reports
    suspended=True (matching admission's fail-closed behavior) and global suspend/resume fails closed."""
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store

    store = Store(tmp_path / 'n2_access.db')
    try:
        access = Access(store, Registry(store))
        assert access.listing()['suspended'] is False
        # Simulate missing singleton on an already-open connection.
        with store.transaction() as conn:
            conn.execute("DROP TRIGGER vault_switch_no_delete")
            conn.execute("DELETE FROM vault_switch")
        assert access.listing()['suspended'] is True
        with pytest.raises(AccessError, match='vault switch is missing'):
            access.suspend(None, False)
        with pytest.raises(AccessError, match='vault switch is missing'):
            access.suspend(None, True)
    finally:
        store.close()


async def test_a_strict_get_reads_nothing_if_any_name_is_refused(server, tmp_path):
    """5c.2: the CLI's batches are all or nothing, so a granted name is not read (or
    counted, or audited as read) when another name of the same command is refused."""
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        a.access.limits('alice', 1, 0)
        body = {'names': ['secret/qg/api#token', 'secret/other/api#token'], 'strict': True}
        names = (await a.call('get', body)).json()['names']
        assert names == {'secret/qg/api#token': {'outcome': 'not_read'},
                         'secret/other/api#token': {'outcome': 'not_allowed'}}
        assert not [d for _, d in a.audit('vault.secret_read') if d['vault_reason'] == 'ok']
        ok = (await a.call('get', {'names': ['secret/qg/api#token'], 'strict': True})).json()['names']
        assert ok['secret/qg/api#token']['value'] == 'qg-api-value'           # the limit of 1 was not used


def test_rate_limit_is_atomic_under_concurrent_threads(tmp_path):
    """N4: concurrent worker threads calling _limit() must never admit more than the hourly maximum."""
    import concurrent.futures
    import threading
    from types import SimpleNamespace
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store
    from omnilink.secrets_api import SecretsError

    store = Store(tmp_path / 'n4_limit.db')
    try:
        reg = Registry(store)
        reg.add_principal('alice')
        Access(store, reg).limits('alice', 5, 2)
        runtime = SimpleNamespace(store=store, registry=reg)
        service = Secrets(runtime, clock=lambda: 1000.0)
        barrier = threading.Barrier(16)

        def hit():
            barrier.wait()
            try:
                service._limit('alice', 'read', 1)
                return 'ok'
            except SecretsError as exc:
                return exc.outcome

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(lambda _: hit(), range(16)))
        assert outcomes.count('ok') == 5
        assert outcomes.count('rate_limited') == 11
    finally:
        store.close()


async def test_list_filters_entries_denied_by_narrower_grants(tmp_path):
    """B3 (core): Secrets.list() must hide child entries denied by a narrower most-specific grant
    (e.g., narrower grant omitting list or requiring read approval), and drop dot segments."""
    from types import SimpleNamespace
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store
    from omnilink.secrets_api import SecretsError

    store = Store(tmp_path / 'b3_list_core.db')
    try:
        reg = Registry(store)
        reg.add_principal('alice')
        access = Access(store, reg)
        access.set_identity('alice', 'approle-agents', 'role', 'secret', set_by='test')
        access.grant('alice', 'secret/qg/', ['list', 'read'], created_by='test')
        access.grant('alice', 'secret/qg/restricted/', ['read'], created_by='test')
        access.grant('alice', 'secret/qg/held/', ['list', 'read'], approval='reads', created_by='test')

        class _FakeResponse:
            status_code = 200

            def json(self):
                return {'data': {'keys': ['public', 'restricted/', 'restricted', 'held/', 'ok/', '.', '..']}}

        class _FakeClient:
            async def call(self, method, path, **_kw):
                assert method == 'LIST' and path == '/v1/secret/metadata/qg/'
                return _FakeResponse()

        runtime = SimpleNamespace(store=store, registry=reg)
        service = Secrets(runtime)
        service._client = lambda _identity: _FakeClient()

        listed = await service.list('alice', 'secret/qg/')
        assert listed == ['secret/qg/public', 'secret/qg/ok/']
    finally:
        store.close()


async def test_a_refusal_is_audited_with_the_secret_it_concerned(server, tmp_path):
    """A mapped name or a full path is recorded as its path. A name that is neither is
    not recorded: it is whatever the caller sent, which could be a value."""
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        a.access.name('OTHER_API', 'secret/other/api#token')
        last = lambda kind: {k: v for k, v in a.audit(kind)[-1][1].items() if k != 'vault_interface'}
        denied = {'vault_reason': 'not_allowed', 'vault_path': 'secret/other/api#token'}
        for name in ('OTHER_API', 'secret/other/api#token'):
            await a.call('get', {'names': [name]})
            assert last('vault.secret_read') == denied
            await a.call('set', {'name': name, 'value': VALUE, 'cas': 0})
            assert last('vault.secret_written') == denied
            await a.call('delete', {'name': name})
            assert last('vault.secret_deleted') == denied
            await a.call('meta', {'name': name})
            assert last('vault.secret_meta') == denied
        # A strict batch: the name that was not read because of another is recorded too.
        await a.call('get', {'names': ['secret/qg/api#token', 'OTHER_API'], 'strict': True})
        assert [d.get('vault_path') for _, d in a.audit('vault.secret_read')[-2:]] == \
            ['secret/qg/api#token', 'secret/other/api#token']
        assert [d['vault_reason'] for _, d in a.audit('vault.secret_read')[-2:]] == ['not_read', 'not_allowed']
        for name, reason in (('PASTED_BY_MISTAKE', 'not_mapped'), ('pasted-by-mistake', 'invalid')):
            await a.call('get', {'names': [name]})
            assert last('vault.secret_read') == {'vault_reason': reason}
            await a.call('meta', {'name': name})
            assert last('vault.secret_meta') == {'vault_reason': reason}
        text = json.dumps([dict(e) for e in a.runtime.registry.audit.events()])
        assert 'pasted' not in text.lower() and VALUE not in text
        # A write refused for the secret's other fields.
        made = server.api('POST', 'secret/data/qg/pair', {'data': {'token': 'one', 'user': 'two'}})
        a.access.grant('alice', 'secret/qg/', ['write'], created_by='test')
        await a.call('set', {'name': 'secret/qg/pair#token', 'value': VALUE, 'cas': made['data']['version']})
        assert last('vault.secret_written') == {'vault_reason': 'invalid', 'vault_path': 'secret/qg/pair#token'}
