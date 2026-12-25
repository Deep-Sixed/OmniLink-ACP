"""OmniLink Vault, phase 5.3: the binding source (docs/openbao-phase-5-plan.md).

A principal-mode upstream's per-principal binding holds a vault reference instead of
a secret file: ``omnilink-admin set-credential <principal> <namespace> --from-vault
omnilink/upstreams/<namespace>/principals/<principal>#<field>``. Only the reference
is checked when it is set; the value is read from the vault for each call. Against
a real HTTP MCP upstream that records the Authorization header of every request it
receives, and against both OpenBao and HashiCorp Vault in development mode: each
principal reaches the upstream with its own vault secret, never another principal's,
a failure sends nothing and leaks nothing, a rotation takes effect on the next call,
and the schema migration keeps every existing binding."""
import asyncio
import json
import os
import socket
import sqlite3
import subprocess
import sys

import pytest
from fastmcp.exceptions import ToolError

from omnilink import vault
from omnilink.core.adapter import NotSent
from omnilink.core.store import LATEST, MIGRATIONS, Store, _split_sql
from omnilink.principal_credentials import CredentialError

from test_principal_credentials import names, qg, whoami, world, world_again
from test_vault_backends import BINARIES, Server
from test_vault_source import _everything, _offline

SECRETS = {'alice': 'alice-secret-from-the-vault', 'bob': 'bob-secret-from-the-vault'}


def ref(principal, namespace='qg', field='token'):
    return f'omnilink/upstreams/{namespace}/principals/{principal}#{field}'


@pytest.fixture(scope='module', params=sorted(BINARIES))
def server(request, tmp_path_factory):
    instance = Server(request.param, tmp_path_factory.mktemp(f'{request.param}-bindings'))
    instance.provision()
    yield instance
    instance.stop()


@pytest.fixture
def enabled(server):
    for principal, value in SECRETS.items():
        server.write(f'upstreams/qg/principals/{principal}', {'token': value})
    vault.configure(server.config())
    yield server
    vault.configure(None)


@pytest.fixture
def configured(tmp_path):
    """Any configuration, its backend down: setting a binding never reads the value."""
    vault.configure(_offline(tmp_path, _closed_port()))
    yield
    vault.configure(None)


def _closed_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _vault_file(server, path):
    """The operator's --vault file for this server: ``{"vault": {...}}``."""
    role_id_file, secret_id_file = server.approle_files(stem='admin')
    path.write_text(json.dumps({'vault': {
        'address': f'https://127.0.0.1:{server.tls_port}', 'ca_file': str(server.ca.file),
        'server_name': 'vault.example.com',
        'approle': {'role_id_file': role_id_file, 'secret_id_file': secret_id_file}}}))
    return path


def _audit(runtime, kind=None):
    rows = runtime.store.query('SELECT kind, outcome, detail FROM audit_events ORDER BY id')
    return [dict(r) for r in rows if kind is None or r['kind'] == kind]


def _refusals(runtime, monkeypatch):
    """The protocol code of every call the MCP adapter refused with nothing sent (the
    front shows the client only a generic error)."""
    codes, real = [], runtime.adapter.unary

    async def unary(request):
        try:
            return await real(request)
        except NotSent as exc:
            codes.append(exc.status.code if exc.status else None)
            raise
    monkeypatch.setattr(runtime.adapter, 'unary', unary)
    return codes


def _credentials_directory(setup):
    directory = setup.database.with_name(setup.database.name + '.credentials')
    return sorted(p.name for p in directory.iterdir()) if directory.exists() else []


# -- setting a binding ------------------------------------------------------------------------------------------

async def test_a_binding_holds_only_the_reference_and_the_value_is_not_read(configured, tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        # The configured vault is down: setting succeeds because nothing is read.
        binding = credentials.set_reference('alice', qg(runtime), ref('alice'))
        row = runtime.store.query_one('SELECT * FROM principal_credentials WHERE id = ?', (binding,))
        assert row['secret_ref'] == ref('alice') and row['secret_file'] is None and row['state'] == 'active'
        assert _credentials_directory(setup) == []                       # no secret file is written
        [listed] = credentials.listing()
        assert listed['source'] == 'vault' and listed['reference'] == f'vault:{ref("alice")}'
        detail = json.loads(_audit(runtime, 'credential.set')[-1]['detail'])
        assert detail['source'] == 'vault' and detail['credential'] == binding
        # A binding decides visibility, as a file binding does.
        assert {'qg__whoami', 'qg__echo'} <= await names(url, setup.alice)


@pytest.mark.parametrize('reference, message', [
    (ref('bob'), 'own path'),                                            # another principal's
    ('omnilink/upstreams/qg/shared#token', 'own path'),                  # the upstream's shared secret
    (ref('alice', namespace='billing'), 'own path'),                     # another upstream's
    ('kv/upstreams/qg/principals/alice#token', 'own path'),              # another mount
    ('omnilink/upstreams/qg/principals/alice', '#<field>'),
    ('omnilink/upstreams/qg/principals/../bob#token', 'segments'),
    ('omnilink/upstreams/qg/principals/alice#to ken', 'segments'),
])
async def test_only_the_principals_own_reference_can_be_bound(configured, tmp_path, reference, message):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        with pytest.raises(CredentialError, match=message):
            credentials.set_reference('alice', qg(runtime), reference)
        assert credentials.listing() == []


async def test_the_reference_is_refused_unless_the_vault_is_configured(tmp_path):
    vault.configure(None)
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        with pytest.raises(CredentialError, match='--vault'):
            credentials.set_reference('alice', qg(runtime), ref('alice'))
        assert credentials.listing() == []


# -- calls, against both backends ------------------------------------------------------------------------------

async def test_each_principal_reaches_the_upstream_with_its_own_vault_secret(enabled, tmp_path, caplog):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        credentials.set_reference('alice', qg(runtime), ref('alice'))
        credentials.set_reference('bob', qg(runtime), ref('bob'))
        answers = await asyncio.gather(*[whoami(url, setup.alice if i % 2 else setup.bob) for i in range(8)])
        assert answers == [f'Bearer {SECRETS["bob"]}', f'Bearer {SECRETS["alice"]}'] * 4
        assert set(upstream.seen) == {f'Bearer {SECRETS["alice"]}', f'Bearer {SECRETS["bob"]}'}
        # A rotation (a new KV version) takes effect on the next call, without a restart.
        enabled.write('upstreams/qg/principals/alice', {'token': 'alice-rotated'})
        assert await whoami(url, setup.alice) == 'Bearer alice-rotated'
        assert await whoami(url, setup.bob) == f'Bearer {SECRETS["bob"]}'
        text = _everything(runtime.store) + ' '.join(r.getMessage() for r in caplog.records)
        for secret in (*SECRETS.values(), 'alice-rotated'):
            assert secret not in text


async def test_a_principal_never_receives_another_principals_vault_reference(enabled, tmp_path, monkeypatch):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        refused = _refusals(runtime, monkeypatch)
        alice = credentials.set_reference('alice', qg(runtime), ref('alice'))
        credentials.set_reference('bob', qg(runtime), ref('bob'))
        assert await whoami(url, setup.alice) == f'Bearer {SECRETS["alice"]}'
        for stolen in (ref('bob'), 'omnilink/upstreams/qg/shared#token'):
            # Written behind every check: bob's or the upstream's secret, stored directly.
            with runtime.store.transaction() as conn:
                conn.execute('UPDATE principal_credentials SET secret_ref = ? WHERE id = ?', (stolen, alice))
            before = len(upstream.seen)
            with pytest.raises(ToolError):
                await whoami(url, setup.alice)
            assert len(upstream.seen) == before                          # nothing sent
            assert refused[-1] == 'credential_unavailable'
            assert json.loads(_audit(runtime)[-1]['detail'])['reason'] == 'not_sent'
            assert await whoami(url, setup.bob) == f'Bearer {SECRETS["bob"]}'
        assert SECRETS['bob'] not in json.dumps(_audit(runtime))


async def test_a_vault_failure_sends_nothing_and_leaks_nothing(enabled, tmp_path, caplog, monkeypatch):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        refused = _refusals(runtime, monkeypatch)
        credentials.set_reference('alice', qg(runtime), ref('alice'))
        credentials.set_reference('bob', qg(runtime), ref('bob', field='missing'))
        before = len(upstream.seen)
        with pytest.raises(ToolError):
            await whoami(url, setup.bob)                                 # field_missing
        enabled.api('DELETE', 'omnilink/data/upstreams/qg/principals/alice')
        try:
            with pytest.raises(ToolError):
                await whoami(url, setup.alice)                           # not_found
        finally:
            enabled.write('upstreams/qg/principals/alice', {'token': SECRETS['alice']})
        assert len(upstream.seen) == before
        assert refused == ['credential_unavailable', 'credential_unavailable']
        not_sent = [a for a in _audit(runtime) if json.loads(a['detail'] or '{}').get('reason') == 'not_sent']
        assert len(not_sent) == 2
        text = _everything(runtime.store) + ' '.join(r.getMessage() for r in caplog.records)
        assert not any(secret in text for secret in SECRETS.values())
        assert await whoami(url, setup.alice) == f'Bearer {SECRETS["alice"]}'


async def test_file_and_vault_bindings_replace_each_other(enabled, tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        credentials.set('alice', qg(runtime), 'alice-file-token')
        assert await whoami(url, setup.alice) == 'Bearer alice-file-token'
        [secret_file] = _credentials_directory(setup)
        vault_binding = credentials.set_reference('alice', qg(runtime), ref('alice'), header='Authorization',
                                                  scheme='Token')
        assert _credentials_directory(setup) == []                       # the replaced file is gone
        assert await whoami(url, setup.alice) == f'Token {SECRETS["alice"]}'
        assert credentials.active('alice', qg(runtime).id).id == vault_binding
        credentials.set('alice', qg(runtime), 'alice-file-again')
        assert await whoami(url, setup.alice) == 'Bearer alice-file-again'
        assert [r['reason'] for r in runtime.store.query(
            'SELECT reason FROM principal_credentials ORDER BY rowid')] == ['replaced', 'replaced', None]
        bob = credentials.set_reference('bob', qg(runtime), ref('bob'))
        assert credentials.revoke(bob, 'administrator')                  # nothing to remove, nothing fails
        with pytest.raises(ToolError):
            await whoami(url, setup.bob)
        assert secret_file not in _credentials_directory(setup)


async def test_the_source_disabled_after_the_binding_sends_nothing(enabled, tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        credentials.set_reference('alice', qg(runtime), ref('alice'))
        credentials.set('bob', qg(runtime), 'bob-file-token')
        vault.configure(None)                                            # restarted without --vault
        before = len(upstream.seen)
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)
        assert len(upstream.seen) == before
        assert await whoami(url, setup.bob) == 'Bearer bob-file-token'   # file bindings are unaffected


async def test_a_vault_outage_leaves_file_bindings_working(tmp_path):
    with socket.socket() as hanging:
        hanging.bind(('127.0.0.1', 0))
        hanging.listen(16)                                               # accepts, never answers
        vault.configure(_offline(tmp_path, hanging.getsockname()[1], timeout=4.0))
        try:
            async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
                credentials.set_reference('alice', qg(runtime), ref('alice'))
                credentials.set('bob', qg(runtime), 'bob-file-token')
                loop = asyncio.get_running_loop()
                start = loop.time()
                pending = asyncio.ensure_future(whoami(url, setup.alice))
                await asyncio.sleep(0.05)
                assert await whoami(url, setup.bob) == 'Bearer bob-file-token'
                # Before the vault could time out, so not delayed by it.
                assert loop.time() - start < 4.0 and not pending.done()
                with pytest.raises(ToolError):
                    await pending
                assert loop.time() - start < 12.0                         # failed at its deadline
                assert upstream.seen and all(s == 'Bearer bob-file-token' for s in upstream.seen)
        finally:
            vault.configure(None)


async def test_the_management_api_lists_and_revokes_a_vault_binding(enabled, tmp_path):
    """Unchanged for the API: a vault binding is a ``static_credential`` pair, listed
    and revoked like a file one; never set, checked or shown through the API."""
    import httpx
    from omnilink.management import Management
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        admin = runtime.admins.create('root', 'admin')
        binding = credentials.set_reference('alice', qg(runtime), ref('alice'))
        headers = {'Authorization': f'Bearer {admin}'}
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as api:
            listing = await api.get('/api/v1/delegations', headers=headers)
            assert listing.status_code == 200 and SECRETS['alice'] not in listing.text
            [up] = listing.json()['upstreams']
            entry = next(e for e in up['entries'] if e['principal'] == 'alice')
            assert up['kind'] == 'static_credential' and entry['state'] == 'active'
            assert entry['delegation']['id'] == binding
            assert (await api.post(f'/api/v1/delegations/{binding}/check', headers=headers)).status_code == 404
            assert await whoami(url, setup.alice) == f'Bearer {SECRETS["alice"]}'
            revoked = await api.post(f'/api/v1/delegations/{binding}/revoke', headers=headers)
            assert revoked.status_code == 200 and revoked.json()['state'] == 'revoked'
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)


# -- the administrator command ----------------------------------------------------------------------------------

async def test_set_credential_from_vault_checks_only_the_reference(enabled, tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        pass                                                             # the gateway ran once, then stopped
    vault_file = _vault_file(enabled, tmp_path / 'vault.json')

    def admin(*args, with_vault=True):
        base = [sys.executable, '-m', 'omnilink.admin', '--database', str(setup.database)]
        if with_vault:
            base += ['--vault', str(vault_file)]
        return subprocess.run(base + list(args), capture_output=True, text=True, timeout=60)

    refused = admin('set-credential', 'alice', 'qg', '--from-vault', ref('alice'), with_vault=False)
    assert refused.returncode != 0 and '--vault' in refused.stderr
    for argv, message in ((['--from-vault', ref('bob')], 'own path'),
                          (['--from-vault', ref('alice'), '--stdin'], 'not allowed with')):
        refused = admin('set-credential', 'alice', 'qg', *argv)
        assert refused.returncode != 0 and message in refused.stderr, refused.stderr
    done = admin('set-credential', 'alice', 'qg', '--from-vault', ref('alice'))
    assert done.returncode == 0, done.stderr
    assert 'is active for alice on qg' in done.stdout and SECRETS['alice'] not in done.stdout
    listed = admin('credentials', with_vault=False)                     # listing needs no vault
    assert listed.returncode == 0 and f'source=vault:{ref("alice")}' in listed.stdout
    assert SECRETS['alice'] not in listed.stdout
    # The gateway, started again, calls with alice's own vault secret.
    async with world_again(setup, upstream) as url:
        assert await whoami(url, setup.alice) == f'Bearer {SECRETS["alice"]}'
    revoked = admin('revoke-credential', 'alice', 'qg', with_vault=False)
    assert revoked.returncode == 0 and 'revoked credential' in revoked.stdout


# -- the schema ---------------------------------------------------------------------------------------------------

def _database_at(path, version):
    conn = sqlite3.connect(path)
    for v, sql in MIGRATIONS:
        if v > version:
            break
        for statement in _split_sql(sql):
            conn.execute(statement)
    conn.execute(f'PRAGMA user_version = {version}')
    return conn


def test_the_bindings_migration_keeps_every_binding_after_a_verified_backup(tmp_path):
    path = tmp_path / 'v10.db'
    conn = _database_at(path, 10)
    conn.execute("INSERT INTO principals (id, created_at) VALUES ('alice', 'now')")
    conn.execute("INSERT INTO upstreams (id, namespace, protocol, destination, revision, state, created_at,"
                 " updated_at) VALUES ('u1', 'qg', 'mcp', '{}', 1, 'active', 'now', 'now')")
    for n, state in enumerate(('revoked', 'active')):
        conn.execute("INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision, header,"
                     " scheme, secret_file, state, set_by, created_at, updated_at)"
                     " VALUES (?, 'alice', 'u1', 1, 'Authorization', 'Bearer', ?, ?, 'offline', ?, ?)",
                     (f'{n:032x}', f'/db.credentials/{n:032x}', state, f't{n}', f't{n}'))
    conn.commit()
    conn.close()
    path.chmod(0o600)
    store = Store(path)
    try:
        assert store.schema_version == LATEST
        assert store.pre_migration_backup is not None
        assert store.pre_migration_backup.name.startswith(f'pre-schema-10-{LATEST}-')
        rows = [dict(r) for r in store.query('SELECT * FROM principal_credentials ORDER BY id')]
        assert [(r['state'], r['secret_file'], r['secret_ref']) for r in rows] == [
            ('revoked', f'/db.credentials/{0:032x}', None), ('active', f'/db.credentials/{1:032x}', None)]
        # Exactly one of the two, and still one active binding per pair and revocation final.
        for secret_file, secret_ref in ((None, None), ('/f', ref('alice'))):
            with pytest.raises(sqlite3.IntegrityError), store.transaction() as c:
                c.execute("INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision,"
                          " header, secret_file, secret_ref, state, created_at, updated_at)"
                          " VALUES ('x', 'alice', 'u1', 1, 'Authorization', ?, ?, 'revoked', 'n', 'n')",
                          (secret_file, secret_ref))
        with pytest.raises(sqlite3.IntegrityError), store.transaction() as c:
            c.execute("INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision,"
                      " header, secret_ref, state, created_at, updated_at)"
                      " VALUES ('y', 'alice', 'u1', 1, 'Authorization', ?, 'active', 'n', 'n')", (ref('alice'),))
        with pytest.raises(sqlite3.IntegrityError, match='stays revoked'), store.transaction() as c:
            c.execute(f"UPDATE principal_credentials SET state = 'active' WHERE id = '{0:032x}'")
    finally:
        store.close()
    assert os.path.exists(path)
