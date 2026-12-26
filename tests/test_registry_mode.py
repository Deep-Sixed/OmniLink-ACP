"""Phase 3b-2: registry mode, the one-way migration and changes through the management API."""
import asyncio
import json
import os
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastmcp.exceptions import ToolError

from omnilink import registry_mode
from omnilink.core.store import Store, StoreError
from omnilink.front import build_front
from omnilink.management import Management
from omnilink.runtime import Runtime

from conftest import client, free_port, serve
from test_front import MOCK, Setup, until


def _auth(token):
    return {'Authorization': f'Bearer {token}'}


class Plane:
    def __init__(self, setup, runtime, api, mcp, tokens):
        self.setup, self.runtime, self.api, self.mcp, self.tokens = setup, runtime, api, mcp, tokens

    async def call(self, method, path, role='admin', **kw):
        return await self.api.request(method, '/api/v1' + path, headers=_auth(self.tokens[role]), **kw)

    async def tool(self, token, value='x'):
        async with client(self.mcp, token) as c:
            return (await c.call_tool('mock__echo', {'value': value})).content[0].text


@pytest.fixture
async def plane(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        tokens = {'admin': runtime.admins.create('root', 'admin'), 'viewer': runtime.admins.create('watcher', 'viewer')}
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as api:
            async with serve(build_front(runtime)) as mcp:
                yield Plane(setup, runtime, api, mcp, tokens)


async def _migrate(p):
    response = await p.call('POST', '/migrate')
    assert response.status_code == 200, response.text
    return response.json()


def _configuration(store):
    """Everything the migration must preserve, row by row."""
    tables = ('principals', 'admins', 'upstreams', 'catalogue_snapshots', 'capabilities', 'grants', 'groups',
              'group_members', 'policy_state')
    return {t: [tuple(r) for r in store.query(f'SELECT * FROM {t} ORDER BY rowid')] for t in tables}


# -- the migration --------------------------------------------------------------------------------------

async def test_the_migration_is_explicit_verified_permanent_and_preserves_everything(plane):
    p = plane
    before = _configuration(p.runtime.store)
    audit_before = [tuple(r) for r in p.runtime.store.query('SELECT * FROM audit_events ORDER BY id')]
    assert (await p.call('POST', '/migrate', role='viewer')).status_code == 403
    result = await _migrate(p)
    assert result['migrated'] and result['configuration_mode'] == 'registry'
    backup = p.setup.database.parent / (p.setup.database.name + '.backups') / result['backup']
    assert backup.exists() and stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(backup.parent.stat().st_mode) == 0o700
    assert '/' not in result['backup']                                   # a name, never a path
    after = _configuration(p.runtime.store)
    for table in ('principals', 'admins', 'grants', 'groups', 'group_members'):
        assert after[table] == before[table], table                        # identities, hashes, grants: unchanged
    # The last sync re-discovers each upstream: a new snapshot of the same catalogue,
    # every earlier row kept, revisions and activations (what grants bind) unchanged.
    for table in ('catalogue_snapshots', 'capabilities'):
        assert set(before[table]) <= set(after[table]), table
    bound = lambda rows: sorted({(r[3], r[5], r[-1]) for r in rows})     # capability_id, revision, activation
    assert bound(after['capabilities']) >= bound(before['capabilities'])
    strip = lambda rows: [r[:8] for r in rows]                           # upstream id .. revision
    assert strip(after['upstreams']) == strip(before['upstreams'])
    audit_after = [tuple(r) for r in p.runtime.store.query('SELECT * FROM audit_events ORDER BY id')]
    assert audit_after[:len(audit_before)] == audit_before                # no audit record changed
    assert p.runtime.store.configuration_mode == 'registry'
    assert p.runtime.registry.audit.events('config.migrated')
    copy = Store.restore(backup, p.setup.database.with_name('restored.db'))
    try:
        assert copy.configuration_mode == 'file'                           # the backup is from before the switch
        assert _configuration(copy)['principals'] == before['principals']
    finally:
        copy.close()
    again = await p.call('POST', '/migrate')                             # idempotent: nothing changes
    assert again.status_code == 200 and again.json() == {'migrated': False, 'configuration_mode': 'registry',
                                                          'backup': None}


async def test_after_the_migration_the_file_is_never_read_again(plane):
    p = plane
    await _migrate(p)
    assert await p.tool(p.setup.alice) == 'x'
    p.setup.write(p.setup.config(allow_alice=()))                        # would revoke alice in file mode
    p.setup.write('{not json')                                           # would refuse everyone in file mode
    await asyncio.sleep(0.5)                                             # several watcher intervals
    assert p.runtime.state.ready and await p.tool(p.setup.alice) == 'x'
    health = (await p.call('GET', '/health')).json()
    assert health['configuration_mode'] == 'registry' and health['ready']


async def test_registry_mode_starts_without_the_file_and_existing_clients_keep_working(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        runtime.admins.create('root', 'admin')
        await runtime.migrate(by='root')
    setup.path.unlink()                                                  # the file is gone for good
    async with Runtime(None, setup.database, cleanup_timeout=1.0) as runtime:
        assert runtime.mode == 'registry' and runtime.state.ready
        async with serve(build_front(runtime)) as url:
            async with client(url, setup.alice) as c:
                assert (await c.call_tool('mock__echo', {'value': 'same token'})).content[0].text == 'same token'


async def test_a_file_that_cannot_be_applied_is_never_migrated(plane):
    p = plane
    p.setup.write('{not json')
    await until(lambda: not p.runtime.state.ready)
    response = await p.call('POST', '/migrate')
    assert response.status_code == 400 and p.runtime.store.configuration_mode == 'file'
    assert not list((p.setup.database.parent).glob('*.backups/*'))


async def test_a_file_changed_during_the_migration_refuses_it(plane, monkeypatch):
    p = plane
    real = registry_mode.sync_file_locked

    async def then_edit(*args, **kwargs):
        report = await real(*args, **kwargs)
        p.setup.write(p.setup.config(allow_alice=()))                    # changed after the last sync
        return report

    monkeypatch.setattr(registry_mode, 'sync_file_locked', then_edit)
    response = await p.call('POST', '/migrate')
    assert response.status_code == 400 and 'changed' in response.json()['error']
    assert p.runtime.store.configuration_mode == 'file'


def test_a_backup_that_does_not_match_is_removed(tmp_path, monkeypatch):
    from omnilink.core import store as store_module
    store = Store(tmp_path / 'x.db')
    calls = iter(['live', 'different'])
    monkeypatch.setattr(store_module, '_digest', lambda conn: next(calls))
    with pytest.raises(StoreError, match='does not match'):
        store.verified_backup(tmp_path / 'b.db')
    assert not (tmp_path / 'b.db').exists()
    store.close()


def test_the_offline_migration_and_a_gateway_started_from_the_database_alone(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())

    async def once():
        async with setup.runtime():
            pass

    asyncio.run(once())
    run = subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(setup.path), 'migrate-to-registry'],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0 and 'Verified backup' in run.stdout, run.stderr
    again = subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(setup.path), 'migrate-to-registry'],
                           capture_output=True, text=True, timeout=60)
    assert again.returncode == 0 and 'Already in registry mode' in again.stdout
    port, admin_port = free_port(), free_port()
    process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--database', str(setup.database),
                                '--port', str(port), '--admin-port', str(admin_port)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        async def call():
            for _ in range(150):
                try:
                    async with client(f'http://127.0.0.1:{port}/mcp', setup.alice) as c:
                        return (await c.call_tool('mock__echo', {'value': 'from the registry'})).content[0].text
                except Exception:
                    if process.poll() is not None:
                        pytest.fail('the gateway exited')
                    await asyncio.sleep(0.2)
            pytest.fail('gateway not ready')

        assert asyncio.run(call()) == 'from the registry'
    finally:
        process.terminate()
        process.wait(timeout=30)


# -- changes through the API ------------------------------------------------------------------------------

async def test_changes_are_refused_in_file_mode(plane):
    p = plane
    response = await p.call('POST', '/clients', json={'id': 'carol'})
    assert response.status_code == 409 and 'owned by the file' in response.json()['error']


async def _authority(p, capability='mcp:mock/echo'):
    caps = (await p.call('GET', '/capabilities', role='viewer')).json()
    return [c for c in caps if c['capability_id'] == capability][0]['authority']


async def test_a_client_lifecycle_through_the_api(plane):
    p = plane
    await _migrate(p)
    assert (await p.call('POST', '/clients', role='viewer', json={'id': 'carol'})).status_code == 403
    created = (await p.call('POST', '/clients', json={'id': 'carol'})).json()
    carol = created['token']
    assert carol not in (await p.call('GET', '/clients')).text
    with pytest.raises(ToolError):
        await p.tool(carol)                                               # no grant yet
    authority = await _authority(p)
    stale = {**authority, 'activation': authority['activation'] + 1}
    refused = await p.call('POST', '/grants', json={'client': 'carol', 'capability': 'mcp:mock/echo', 'authority': stale})
    assert refused.status_code == 409 and 'changed' in refused.json()['error']
    granted = await p.call('POST', '/grants', json={'client': 'carol', 'capability': 'mcp:mock/echo',
                                                    'authority': authority})
    assert granted.status_code == 200 and len(granted.json()['done']) == 2
    assert await p.tool(carol) == 'x'
    assert (await p.call('POST', '/clients/carol/disable')).status_code == 200
    with pytest.raises(Exception):
        await p.tool(carol)
    assert (await p.call('POST', '/clients/carol/enable')).status_code == 200
    rotated = (await p.call('POST', '/clients/carol/rotate')).json()['token']
    with pytest.raises(Exception):
        await p.tool(carol)
    assert await p.tool(rotated) == 'x'
    past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    assert (await p.call('PUT', '/clients/carol/expiry', json={'expires_at': past})).status_code == 200
    with pytest.raises(Exception):
        await p.tool(rotated)
    grant = [g for g in (await p.call('GET', '/grants?subject=carol&state=active')).json()
             if g['target'] == 'mcp:mock/echo'][0]
    assert (await p.call('DELETE', f"/grants/{grant['id']}")).status_code == 200
    assert (await p.call('POST', '/clients/nobody/rotate')).status_code == 404
    assert (await p.call('POST', '/clients', json={'id': 'carol'})).status_code == 409
    assert (await p.call('POST', '/clients', json={'id': 'carol', 'token_sha256': 'x'})).status_code == 400


async def test_an_upstream_lifecycle_with_review_through_the_api(plane):
    p = plane
    await _migrate(p)
    server = {'namespace': 'mock', 'transport': 'stdio', 'sandbox': False, 'command': sys.executable, 'args': [MOCK],
              'env': {'PROBE': 'changed'}}
    changed = await p.call('PUT', '/upstreams/mock', json=server)
    assert changed.status_code == 200 and changed.json()['catalogue_refreshed']
    with pytest.raises(ToolError):
        await p.tool(p.setup.alice)                                       # suspended by the change
    entries = (await p.call('GET', '/pending', role='viewer')).json()['entries']
    echo = [e for e in entries if e['capability'] == 'mcp:mock/echo'][0]
    assert echo['state'] == 'suspended'
    wrong = await p.call('POST', '/approvals', json={'client': 'alice', 'capability': 'mcp:mock/echo', 'review': 'x'})
    assert wrong.status_code == 400 and 'changed' in wrong.json()['error']
    approved = await p.call('POST', '/approvals', json={'client': 'alice', 'capability': 'mcp:mock/echo',
                                                        'review': echo['review']})
    assert approved.status_code == 200 and approved.json()['done']
    assert await p.tool(p.setup.alice) == 'x'
    second = {**server, 'namespace': 'second', 'env': {}}
    created = await p.call('POST', '/upstreams', json=second)
    assert created.status_code == 200 and created.json()['catalogue_refreshed']
    assert (await p.call('POST', '/upstreams', json=second)).status_code == 409
    assert (await p.call('POST', '/upstreams/second/refresh')).json()['catalogue_refreshed']
    assert (await p.call('DELETE', '/upstreams/mock')).status_code == 200
    with pytest.raises(ToolError):
        await p.tool(p.setup.alice)
    upstreams = (await p.call('GET', '/upstreams')).json()
    assert [(u['namespace'], u['error_text']) for u in upstreams] == [('second', None)]
    assert (await p.call('PUT', '/upstreams/second', json={**second, 'error_text': False})).status_code == 200
    assert (await p.call('GET', '/upstreams')).json()[0]['error_text'] is False
    refused = await p.call('PUT', '/upstreams/second', json={**second, 'error_text': 'yes'})
    assert refused.status_code == 400 and refused.json()['error'] == 'error_text must be true or false'
    bad = await p.call('POST', '/upstreams', json={'namespace': 'x', 'transport': 'stdio', 'sandbox': False, 'command': 'relative'})
    assert bad.status_code == 400


async def test_a_change_is_authorized_inside_its_transaction(plane, monkeypatch):
    p = plane
    await _migrate(p)
    from omnilink import management
    real = management._body

    async def then_rotate(request):
        body = await real(request)
        p.runtime.admins.create('spare', 'admin')
        p.runtime.admins.rotate('root')                                   # after authentication, before the write
        return body

    monkeypatch.setattr(management, '_body', then_rotate)
    response = await p.call('POST', '/clients', json={'id': 'dave'})
    assert response.status_code == 401
    assert p.runtime.registry.get_principal('dave') is None                # nothing was written
    assert not [e for e in p.runtime.registry.audit.events('admin.change') if '"client.create"' in e['detail']]


async def test_a_refused_change_leaves_no_audit_record_and_changes_are_attributed(plane):
    p = plane
    await _migrate(p)
    assert (await p.call('POST', '/clients', json={'id': 'erin'})).status_code == 200
    assert (await p.call('POST', '/clients', json={'id': 'erin'})).status_code == 409
    creations = [e for e in p.runtime.registry.audit.events('admin.change') if '"client.create"' in e['detail']]
    assert len(creations) == 1                                           # the refused one rolled back with its record
    exported = (await p.call('GET', '/audit?limit=500')).json()['events']
    change = [e for e in exported if e['kind'] == 'admin.change' and e['detail'].get('action') == 'client.create'][0]
    assert change['detail']['admin_id'] == 'root' and change['detail']['path'] == '/api/v1/clients'
    migrated = [e for e in exported if e['kind'] == 'config.migrated'][0]
    assert migrated['detail'] == {'config_mode': 'registry', 'admin_id': 'root'}


async def test_a_change_triggers_a_revocation_sweep_at_once(plane):
    p = plane
    await _migrate(p)
    sweeps = p.runtime.sweeps
    await p.call('POST', '/clients/alice/disable')
    await until(lambda: p.runtime.sweeps > sweeps, timeout=5)


async def test_request_bodies_are_bounded_and_strict(plane):
    p = plane
    await _migrate(p)
    huge = await p.call('POST', '/clients', content=b'{"id": "' + b'a' * (70 << 10) + b'"}')
    assert huge.status_code == 413
    assert (await p.call('POST', '/clients', content=b'[1]')).status_code == 400
    assert (await p.call('POST', '/clients', json={'id': 'Bad Id'})).status_code == 400
    assert (await p.call('PUT', '/clients/alice/expiry', json={'expires_at': '2030-01-01T00:00:00'})).status_code == 400


async def test_the_management_api_stays_available_while_the_data_plane_is_not_ready(plane):
    p = plane
    p.setup.write('{not json')
    await until(lambda: not p.runtime.state.ready)
    health = await p.call('GET', '/health', role='viewer')
    assert health.status_code == 200 and health.json()['error_code'] == 'configuration_unreadable'
    assert (await p.call('GET', '/upstreams', role='viewer')).status_code == 200


# -- review 6076785451 (PR #13) ---------------------------------------------------------------------------

import threading
from pathlib import Path

from omnilink import admin, management
from omnilink.config_sync import read_config
from omnilink.core.adapter import TaskState
from omnilink.core.model import CapabilityDescriptor
from omnilink.core.tasks import TaskLedger
from omnilink.mcp_backend import MCPAdapter
from synthetic_adapters import TaskAdapter

# Gated worker threads (threading.Event pairs below) hold a change inside its store
# transaction. The event loop must keep running meanwhile: a test waits for its gate
# with ``until(entered.is_set, ...)`` on the loop, which fails if the gate is never
# reached or the loop stalls, and the gates' own timeout is long, so only the test
# releases them. Before the runtime's revocation watcher read the policy revision off
# the loop, that read waited for the held transaction's store lock on the loop thread:
# the loop froze until the gate released itself, the "held" change had committed by the
# time the test went on, and test_p3_9r_stopping_drains_a_change_before_the_store_closes
# failed whenever the watcher's poll fell inside the gate.
GATE_TIMEOUT = 60.0

LONG = str(Path(__file__).with_name('long_name_upstream.py'))
STDIO = {'namespace': 'mock', 'transport': 'stdio', 'sandbox': False, 'command': sys.executable, 'args': [MOCK]}


def _backups(p):
    return list(p.setup.database.parent.glob('*.backups/*'))


def _failing(monkeypatch, namespaces, gate=None):
    """Discovery of these namespaces fails (after ``gate``, if given)."""
    real = MCPAdapter.discover

    async def discover(self, target):
        if target.namespace in namespaces:
            if gate is not None:
                gate[0].set()
                await gate[1].wait()
            raise ConnectionError('unreachable')
        return await real(self, target)

    monkeypatch.setattr(MCPAdapter, 'discover', discover)


# P2-1: no migration on a failed discovery


async def test_p2_1_a_stale_retained_catalogue_is_never_migrated(plane, monkeypatch):
    p = plane
    assert p.runtime.registry.all_current_capabilities()                 # a catalogue exists, and would be kept
    _failing(monkeypatch, {'mock'})
    response = await p.call('POST', '/migrate')
    assert response.status_code == 400 and 'discovery failed' in response.json()['error']
    assert p.runtime.store.configuration_mode == 'file' and not _backups(p)


async def test_p2_1_an_upstream_never_discovered_is_never_migrated(plane, monkeypatch):
    p = plane
    _failing(monkeypatch, {'second'})
    cfg = p.setup.config()
    cfg['servers'].append({**STDIO, 'namespace': 'second'})
    p.setup.write(cfg)
    response = await p.call('POST', '/migrate')
    assert response.status_code == 400 and 'discovery failed' in response.json()['error']
    assert p.runtime.store.configuration_mode == 'file' and not _backups(p)
    assert 'second' not in {c.capability_id.split(':')[1].split('/')[0]
                            for c in p.runtime.registry.all_current_capabilities()}


# P2-2: one exclusion from the backup to the switch; the file checked at the switch


async def test_p2_2_a_concurrent_writer_waits_until_after_the_switch(plane, monkeypatch):
    p = plane
    real = Store.verified_backup
    writers, blocked, seen = [], [], []

    def write():
        with p.runtime.store.transaction() as conn:
            seen.append(conn.execute('SELECT mode FROM config_state').fetchone()[0])
            p.runtime.registry.add_principal('late')

    def backup_with_a_writer(self, destination):
        writer = threading.Thread(target=write)
        writer.start()
        writers.append(writer)
        path = real(self, destination)
        writer.join(0.3)                     # time for the writer to get in, if anything let it
        blocked.append(writer.is_alive())
        return path

    monkeypatch.setattr(Store, 'verified_backup', backup_with_a_writer)
    result = await _migrate(p)
    writers[0].join(10)
    assert blocked == [True] and result['migrated']
    assert seen == ['registry']                                           # no write between the backup and the switch
    assert p.runtime.registry.get_principal('late') is not None           # it ran after the switch
    copy = Store.restore(_backups(p)[0], p.setup.database.with_name('restored.db'))
    try:
        live = _configuration(p.runtime.store)['principals']
        assert _configuration(copy)['principals'] == [r for r in live if r[0] != 'late']
    finally:
        copy.close()


async def test_p2_2_a_file_replaced_during_the_backup_refuses_the_switch(plane, monkeypatch):
    p = plane
    real = Store.backup

    def replacing(self, destination):
        p.setup.write(p.setup.config(allow_alice=()))
        return real(self, destination)

    monkeypatch.setattr(Store, 'backup', replacing)
    response = await p.call('POST', '/migrate')
    assert response.status_code == 400 and 'changed' in response.json()['error']
    assert p.runtime.store.configuration_mode == 'file'
    assert not _backups(p)                                                # the unused backup is removed


async def test_p2_2_an_expired_administrator_cannot_start_the_final_sync(plane, monkeypatch):
    p = plane
    calls = []
    real_sync = registry_mode.sync_file_locked

    async def recording(*args, **kwargs):
        calls.append(1)
        return await real_sync(*args, **kwargs)

    real_body = management._body

    async def then_rotate(request):
        body = await real_body(request)
        p.runtime.admins.create('spare', 'admin')
        p.runtime.admins.rotate('root')
        return body

    monkeypatch.setattr(registry_mode, 'sync_file_locked', recording)
    monkeypatch.setattr(management, '_body', then_rotate)
    assert (await p.call('POST', '/migrate')).status_code == 401
    assert calls == [] and not _backups(p) and p.runtime.store.configuration_mode == 'file'


async def test_p2_2_a_switch_refused_after_the_backup_removes_the_backup(plane, monkeypatch):
    p = plane
    real_sync = registry_mode.sync_file_locked

    async def then_rotate(*args, **kwargs):
        report = await real_sync(*args, **kwargs)
        p.runtime.admins.create('spare', 'admin')
        p.runtime.admins.rotate('root')                                   # after the precheck, before the switch
        return report

    monkeypatch.setattr(registry_mode, 'sync_file_locked', then_rotate)
    assert (await p.call('POST', '/migrate')).status_code == 401
    assert not _backups(p) and p.runtime.store.configuration_mode == 'file'
    assert not p.runtime.registry.audit.events('config.migrated')


# P2-3: one snapshot for a capability and its authority


async def test_p2_3_a_capability_is_never_paired_with_another_revisions_authority(plane, monkeypatch):
    p = plane
    registry = p.runtime.registry
    upstream = registry.active_upstream('mock')
    real = registry.binding_for
    writers = []

    def binding_for(kind, target):
        if not writers:
            changed = [CapabilityDescriptor('echo', 'replaced meanwhile', {'type': 'object'})]
            writer = threading.Thread(target=lambda: registry.refresh_catalogue(
                upstream.id, changed, upstream_revision=upstream.revision))
            writer.start()
            writer.join(0.3)
            writers.append((writer, writer.is_alive()))
        return real(kind, target)

    monkeypatch.setattr(registry, 'binding_for', binding_for)
    for path in ('/capabilities', '/capabilities/metadata?id=mcp:mock/echo'):
        writers.clear()
        response = await p.call('GET', path)
        writers[0][0].join(10)
        assert writers[0][1], 'the catalogue was replaced inside the read'
        rows = response.json() if isinstance(response.json(), list) else [response.json()]
        for row in rows:
            assert row['authority']['capability_revision'] == row['revision'], path


# P2-4: reviews serialized with refreshes; approvals only re-bind suspended grants


async def test_p2_4_a_grant_waits_for_a_refresh_in_progress_and_a_failed_one_refuses_it(plane, monkeypatch):
    p = plane
    await _migrate(p)
    authority = await _authority(p)
    assert (await p.call('POST', '/clients', json={'id': 'carol'})).status_code == 200
    gate = (asyncio.Event(), asyncio.Event())
    _failing(monkeypatch, {'mock'}, gate)
    refresh = asyncio.create_task(p.call('POST', '/upstreams/mock/refresh'))
    await gate[0].wait()                                                  # discovery is in progress
    grant = asyncio.create_task(p.call('POST', '/grants', json={'client': 'carol', 'capability': 'mcp:mock/echo',
                                                                 'authority': authority}))
    await asyncio.sleep(0.3)
    assert not grant.done()                                               # it waits for the refresh
    gate[1].set()
    refreshed = (await refresh).json()
    assert refreshed['discovery_failed'] == 'discovery_failed' and refreshed['committed']
    refused = await grant
    assert refused.status_code == 409 and 'not fresh' in refused.json()['error']
    assert await _authority(p) == authority                               # the binding itself did not change
    assert not [g for g in p.runtime.registry.grants_for([('principal', 'carol')])]


async def test_p2_4_approval_never_recreates_a_revoked_capability(plane):
    p = plane
    await _migrate(p)
    assert (await p.call('PUT', '/upstreams/mock', json={**STDIO, 'env': {'PROBE': 'changed'}})).status_code == 200
    echo = [e for e in (await p.call('GET', '/pending')).json()['entries'] if e['capability'] == 'mcp:mock/echo'][0]
    suspended = [g for g in (await p.call('GET', '/grants?subject=alice&state=suspended')).json()
                 if g['target'] == 'mcp:mock/echo'][0]
    assert (await p.call('DELETE', f"/grants/{suspended['id']}")).status_code == 200
    refused = await p.call('POST', '/approvals', json={'client': 'alice', 'capability': 'mcp:mock/echo',
                                                       'review': echo['review']})
    assert refused.status_code == 400 and refused.json()['error'] == 'nothing to approve for this entry'
    active = [g.target for g in p.runtime.registry.grants_for([('principal', 'alice')])]
    assert 'mcp:mock/echo' not in active and 'mock' not in active
    assert 'mcp:mock/echo' not in [e['capability'] for e in (await p.call('GET', '/pending')).json()['entries']]


async def test_p2_4_a_computed_review_for_a_target_that_is_not_pending_creates_nothing(plane):
    p = plane
    await _migrate(p)
    assert (await p.call('POST', '/clients', json={'id': 'carol'})).status_code == 200
    registry = p.runtime.registry
    namespace, up, cap = admin._bindings(registry, 'mcp:mock/echo')
    for state in ('needs approval', 'suspended'):
        review = admin._review('carol', 'mcp:mock/echo', state, up, cap, ())
        response = await p.call('POST', '/approvals', json={'client': 'carol', 'capability': 'mcp:mock/echo',
                                                            'review': review})
        assert response.status_code == 400
    assert not registry.grants_for([('principal', 'carol')])


# P2-5: registry mode starts degraded; the API repairs it


async def test_p2_5_an_unexposable_catalogue_starts_degraded_and_is_repaired(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        token = runtime.admins.create('root', 'admin')
        await runtime.migrate(by='root')
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as api:
            added = await api.post('/api/v1/upstreams', headers=_auth(token),
                                   json={**STDIO, 'namespace': 'long', 'args': [LONG]})
            assert added.status_code == 200
    async with Runtime(None, setup.database, cleanup_timeout=1.0, intervals=setup.runtime().intervals) as runtime:
        assert not runtime.state.ready and runtime.state.error_code == 'tools_not_exposable'
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as api:
            async with serve(build_front(runtime)) as url:
                with pytest.raises(Exception):
                    async with client(url, setup.alice) as c:
                        await c.call_tool('mock__echo', {'value': 'x'})
                health = (await api.get('/api/v1/health', headers=_auth(token))).json()
                assert health['error_code'] == 'tools_not_exposable'
                deleted = await api.delete('/api/v1/upstreams/long', headers=_auth(token))
                assert deleted.status_code == 200 and deleted.json()['ready']
                async with client(url, setup.alice) as c:
                    assert (await c.call_tool('mock__echo', {'value': 'repaired'})).content[0].text == 'repaired'


async def test_p2_5_a_failed_start_up_discovery_recovers_without_the_file(tmp_path, monkeypatch):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        runtime.admins.create('root', 'admin')
        await runtime.migrate(by='root')
    down = {'mock'}
    _failing(monkeypatch, down)
    async with Runtime(None, setup.database, cleanup_timeout=1.0, intervals=setup.runtime().intervals) as runtime:
        assert not runtime.state.ready and runtime.state.error_code == 'discovery_failed'
        assert set(runtime.state.stale) == {'mock'}
        down.clear()                                                      # the upstream comes back
        await until(lambda: runtime.state.ready)                         # retried by the watcher
        assert not runtime.state.stale and runtime.established


def test_p2_5_the_gateway_cli_starts_degraded_and_is_repaired_through_the_api(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())

    async def prepare():
        async with setup.runtime() as runtime:
            token = runtime.admins.create('root', 'admin')
            await runtime.migrate(by='root')
            up = runtime.registry.active_upstream('mock')
            runtime.registry.update_upstream(up.id, destination={**up.destination, 'command': '/bin/false',
                                                                 'args': []})
            return token

    token = asyncio.run(prepare())
    port, admin_port = free_port(), free_port()
    process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--database', str(setup.database),
                                '--port', str(port), '--admin-port', str(admin_port)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mcp = f'http://127.0.0.1:{port}/mcp'

    async def check():
        async with httpx.AsyncClient(base_url=f'http://127.0.0.1:{admin_port}', headers=_auth(token),
                                     timeout=60) as http:
            for _ in range(150):
                try:
                    health = (await http.get('/api/v1/health')).json()
                    break
                except httpx.TransportError:
                    if process.poll() is not None:
                        pytest.fail('the gateway exited instead of starting degraded')
                    await asyncio.sleep(0.2)
            else:
                pytest.fail('the management API never came up')
            assert not health['ready'] and health['error_code'] == 'discovery_failed'
            with pytest.raises(Exception):
                async with client(mcp, setup.alice) as c:
                    await c.call_tool('mock__echo', {'value': 'x'})
            repaired = await http.put('/api/v1/upstreams/mock', json=STDIO)
            assert repaired.status_code == 200 and repaired.json()['catalogue_refreshed'] and repaired.json()['ready']
            # The destination changed twice since alice's grants were approved: they wait for review.
            entries = (await http.get('/api/v1/pending')).json()['entries']
            echo = [e for e in entries if e['capability'] == 'mcp:mock/echo'][0]
            approved = await http.post('/api/v1/approvals', json={'client': 'alice', 'capability': 'mcp:mock/echo',
                                                                   'review': echo['review']})
            assert approved.status_code == 200, approved.text
            async with client(mcp, setup.alice) as c:
                return (await c.call_tool('mock__echo', {'value': 'repaired'})).content[0].text

    try:
        assert asyncio.run(check()) == 'repaired'
    finally:
        process.terminate()
        process.wait(timeout=30)


# P2-6: the release check after a committed change


async def test_p2_6_a_new_client_token_is_not_released_after_the_credential_changed(plane, monkeypatch):
    p = plane
    await _migrate(p)
    real = management.Change.run

    async def then_rotate(self, action, fn, **detail):
        result = await real(self, action, fn, **detail)
        p.runtime.admins.create('spare', 'admin')
        p.runtime.admins.rotate('root')                                   # after the commit, before the release
        return result

    monkeypatch.setattr(management.Change, 'run', then_rotate)
    response = await p.call('POST', '/clients', json={'id': 'frank'})
    assert response.status_code == 401 and 'token' not in response.json()
    assert p.runtime.registry.get_principal('frank') is not None          # committed, and audited
    assert [e for e in p.runtime.registry.audit.events('admin.change') if '"client.create"' in e['detail']]


async def test_p2_6_a_committed_change_is_never_reported_as_rolled_back(plane, monkeypatch):
    p = plane
    await _migrate(p)
    revision = p.runtime.registry.active_upstream('mock').revision

    async def broken(namespaces=None, **kwargs):
        raise RuntimeError('refresh failed')

    monkeypatch.setattr(p.runtime, 'refresh', broken)
    response = await p.call('PUT', '/upstreams/mock', json={**STDIO, 'env': {'PROBE': 'x'}})
    assert response.status_code == 200
    assert response.json()['committed'] and response.json()['discovery_failed'] == 'refresh_failed'
    assert p.runtime.registry.active_upstream('mock').revision == revision + 1

    async def failing(self, namespace):
        raise RuntimeError('boom')

    monkeypatch.setattr(Management, '_refreshed', failing)
    sweeps = p.runtime.sweeps
    response = await p.call('POST', '/upstreams/mock/refresh')
    assert response.status_code == 500 and response.json()['committed'] is True
    await until(lambda: p.runtime.sweeps > sweeps)                       # the committed change is still swept


# P3-7: strict bodies, fixed error text


async def test_p3_7_upstream_bodies_are_strict_and_errors_never_echo_values(plane):
    p = plane
    await _migrate(p)
    canary = 'CANARY-7d1-request-value'
    for body in ({**STDIO, 'namespace': 'x', canary: 1},
                 {**STDIO, 'namespace': 'x', 'url': 'https://example.com'},                  # another transport's field
                 {'namespace': 'x', 'transport': 'http', 'url': 'https://example.com',
                  'credential': {'env': 'TOKEN', canary: 1}},
                 {'namespace': 'x', 'transport': 'http', 'url': f'https://{canary}:x@example.com'},
                 {**STDIO, 'namespace': 'x', 'command': 7},
                 {**STDIO, 'namespace': 'x', 'transport': canary}):
        response = await p.call('POST', '/upstreams', json=body)
        assert response.status_code == 400, body
        assert canary not in response.text and canary.lower() not in response.text.lower()
    authority = await _authority(p)
    for key, value in (('upstream_revision', True), ('activation', 1.0), ('capability_revision', 3)):
        response = await p.call('POST', '/grants', json={'client': 'alice', 'capability': 'mcp:mock/echo',
                                                         'authority': {**authority, key: value}})
        assert response.status_code == 400, key
    response = await p.call('POST', '/clients', json={'id': 'carol', canary: 1})
    assert response.status_code == 400 and canary not in response.text


# P3-8: updates against the upstream as it is inside the transaction


async def test_p3_8_concurrent_updates_never_lose_one_silently(plane):
    p = plane
    await _migrate(p)
    revision = p.runtime.registry.active_upstream('mock').revision
    upstream_id = p.runtime.registry.active_upstream('mock').id
    expect = {'expected_upstream_id': upstream_id, 'expected_revision': revision}
    a = p.call('PUT', '/upstreams/mock', json={**STDIO, 'env': {'PROBE': 'a'}, **expect})
    b = p.call('PUT', '/upstreams/mock', json={**STDIO, 'env': {'PROBE': 'b'}, **expect})
    statuses = sorted(r.status_code for r in await asyncio.gather(a, b))
    assert statuses == [200, 409]
    assert p.runtime.registry.active_upstream('mock').revision == revision + 1
    assert (await p.call('PUT', '/upstreams/mock', json={**STDIO, 'expected_revision': revision})).status_code == 400
    assert (await p.call('PUT', '/upstreams/mock', json={**STDIO, **expect, 'expected_revision': True})).status_code == 400
    assert (await p.call('DELETE', '/upstreams/mock', json=expect)).status_code == 409
    assert (await p.call('DELETE', '/upstreams/mock')).status_code == 200
    assert (await p.call('PUT', '/upstreams/mock', json=STDIO)).status_code == 404


# P3-9: requested sweeps are tracked; a revocation cancels a running task


async def test_p3_9_requested_sweeps_are_cancelled_before_the_store_closes(tmp_path, monkeypatch):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    runtime = setup.runtime()
    await runtime.start()
    try:
        token = runtime.admins.create('root', 'admin')
        await runtime.migrate(by='root')
        entered, seen = asyncio.Event(), []

        async def blocked(self):
            entered.set()
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                seen.append(runtime.store is not None)                    # still open when cancelled
                raise

        monkeypatch.setattr(TaskLedger, 'enforce_revocations', blocked)
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as api:
            assert (await api.post('/api/v1/clients/alice/disable', headers=_auth(token))).status_code == 200
        await entered.wait()
        requested = set(runtime._requested)
        assert requested
    finally:
        await runtime.stop()
    assert all(t.done() for t in requested) and seen and all(seen) and not runtime._requested


async def test_p3_9_revoking_through_the_api_cancels_a_running_task(plane):
    p = plane
    await _migrate(p)
    runtime, registry = p.runtime, p.runtime.registry
    adapter = TaskAdapter()
    runtime.dispatcher.adapters['faketask'] = adapter
    upstream = registry.get_upstream(registry.register_upstream('job', 'faketask', {'url': 'https://job.example'}))
    registry.refresh_catalogue(upstream.id, adapter.DESCRIPTORS, upstream_revision=upstream.revision)
    for kind, target in (('upstream', 'job'), ('capability', 'faketask:job/job')):
        registry.grant('principal', 'alice', 'allow', kind, target, expect=registry.binding_for(kind, target))
    view = await runtime.ledger.send('alice', 'faketask:job/job', {})
    assert view.state == TaskState.WORKING
    grant = [g for g in (await p.call('GET', '/grants?subject=alice&state=active')).json()
             if g['target'] == 'faketask:job/job'][0]
    assert (await p.call('DELETE', f"/grants/{grant['id']}")).status_code == 200
    await until(lambda: runtime.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))['state']
                == 'cancelled')
    assert adapter.cancels


# P3-10: the ownership transition is serialized


async def test_p3_10_concurrent_migrations_switch_once(plane):
    p = plane
    first, second = await asyncio.gather(p.call('POST', '/migrate'), p.call('POST', '/migrate'))
    assert first.status_code == second.status_code == 200
    assert sorted([first.json()['migrated'], second.json()['migrated']]) == [False, True]
    assert len(_backups(p)) == 1 and len(p.runtime.registry.audit.events('config.migrated')) == 1


async def test_p3_10_a_queued_file_sync_never_crosses_the_switch(plane, monkeypatch):
    p = plane
    from omnilink import config_sync
    reads, at_switch = [], []
    real_read = config_sync.read_config

    def counting(path):
        reads.append(1)
        return real_read(path)

    real_sync = registry_mode.sync_file_locked
    queued = []

    async def then_queue(*args, **kwargs):
        report = await real_sync(*args, **kwargs)
        at_switch.append(len(reads))
        queued.append(asyncio.create_task(p.runtime.reload()))           # waits for the sync lock
        await asyncio.sleep(0.1)
        return report

    monkeypatch.setattr(config_sync, 'read_config', counting)
    monkeypatch.setattr(registry_mode, 'sync_file_locked', then_queue)
    await _migrate(p)
    assert await queued[0] is None
    assert len(reads) == at_switch[0]                                     # the file was not read again
    assert p.runtime.mode == 'registry'


async def test_p3_10_a_cancelled_migration_request_still_completes_the_switch(plane, monkeypatch):
    p = plane
    real = registry_mode._switch
    entered, go = threading.Event(), threading.Event()

    def gated(*args, **kwargs):
        entered.set()
        go.wait(GATE_TIMEOUT)
        return real(*args, **kwargs)

    monkeypatch.setattr(registry_mode, '_switch', gated)
    request = asyncio.create_task(p.runtime.migrate(by='root'))
    await until(entered.is_set, GATE_TIMEOUT)
    request.cancel()
    go.set()
    with pytest.raises(asyncio.CancelledError):
        await request
    await until(lambda: p.runtime.mode == 'registry')
    assert p.runtime.store.configuration_mode == 'registry'
    p.setup.write('{not json')                                            # never read: the watcher followed the mode
    await asyncio.sleep(0.5)
    assert p.runtime.state.ready


# -- re-review 6077158649 (residuals) -----------------------------------------------------------------------

from omnilink import config_sync
from omnilink.config_sync import RegistryOwned, _sync_lock
from omnilink.mcp_backend import parse_server
from test_front import FAST


def _gated(monkeypatch, namespace):
    """Discovery of ``namespace`` waits for the gate, then succeeds."""
    started, release = asyncio.Event(), asyncio.Event()
    real = MCPAdapter.discover

    async def discover(self, target):
        if target.namespace == namespace and not release.is_set():
            started.set()
            await release.wait()
        return await real(self, target)

    monkeypatch.setattr(MCPAdapter, 'discover', discover)
    return started, release


def _namespaces(runtime):
    return {c.capability_id.split(':')[1].split('/')[0] for c in runtime.registry.all_current_capabilities()}


async def test_p2_4r_an_upstream_change_and_its_refresh_are_one_step_under_the_lock(plane, monkeypatch):
    p = plane
    await _migrate(p)
    started, release = _gated(monkeypatch, 'mock')
    refresh = asyncio.create_task(p.call('POST', '/upstreams/mock/refresh'))
    await started.wait()                                                  # a refresh holds the lock
    create = asyncio.create_task(p.call('POST', '/upstreams', json={**STDIO, 'namespace': 'second'}))
    await asyncio.sleep(0.3)
    assert not create.done() and p.runtime.registry.active_upstream('second') is None    # not even committed
    release.set()
    assert (await refresh).status_code == 200
    created = (await create).json()
    assert created['catalogue_refreshed'] and 'second' in _namespaces(p.runtime)


async def test_p2_4r_an_undiscovered_upstream_never_counts_as_recovered(tmp_path, monkeypatch):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        runtime.admins.create('root', 'admin')
        await runtime.migrate(by='root')
    down = {'mock'}
    _failing(monkeypatch, down)
    async with Runtime(None, setup.database, cleanup_timeout=1.0, intervals=FAST) as runtime:
        assert not runtime.state.ready
        # Committed without its refresh (the gap the review describes).
        namespace, destination, credential_ref, flags = parse_server({**STDIO, 'namespace': 'second'})
        runtime.registry.register_upstream(namespace, 'mcp', destination, credential_ref, flags)
        down.clear()
        await runtime.refresh(['mock'])                                  # mock recovers; second never discovered
        assert not runtime.state.ready and 'second' in runtime.state.stale
        await until(lambda: runtime.state.ready)                         # the watcher discovers it
        assert 'second' in _namespaces(runtime) and not runtime.state.stale


async def test_p2_4r_a_request_cancelled_between_commit_and_discovery_still_publishes(plane, monkeypatch):
    p = plane
    await _migrate(p)
    started, release = _gated(monkeypatch, 'second')
    sweeps = p.runtime.sweeps
    create = asyncio.create_task(p.call('POST', '/upstreams', json={**STDIO, 'namespace': 'second'}))
    await started.wait()                                                  # committed, discovering
    create.cancel()
    await asyncio.gather(create, return_exceptions=True)
    release.set()
    await until(lambda: 'second' in _namespaces(p.runtime) and p.runtime.sweeps > sweeps)
    assert 'second' not in p.runtime.state.stale


async def test_p3_7r_non_string_transports_and_backup_directory_errors_are_fixed_400s(plane):
    p = plane
    for transport in (['stdio'], {'a': 1}, 3, None):
        response = await p.call('POST', '/upstreams', json={**STDIO, 'transport': transport})
        assert response.status_code in (400, 409), transport           # never a 500
    backups = Path(f'{os.path.realpath(p.setup.database)}.backups')
    backups.mkdir(mode=0o755)
    os.chmod(backups, 0o755)
    response = await p.call('POST', '/migrate')
    assert response.status_code == 400 and 'mode to 0700' in response.json()['error']
    assert str(p.setup.database.parent) not in response.text and p.runtime.store.configuration_mode == 'file'


async def test_p3_7r_non_string_transports_are_400_in_registry_mode(plane):
    p = plane
    await _migrate(p)
    for transport in (['stdio'], {'a': 1}, 3, None):
        response = await p.call('POST', '/upstreams', json={**STDIO, 'namespace': 'x', 'transport': transport})
        assert response.status_code == 400, transport


async def test_p3_8r_a_condition_never_matches_a_namespace_registered_again(plane):
    p = plane
    await _migrate(p)
    old = p.runtime.registry.active_upstream('mock')
    expect = {'expected_upstream_id': old.id, 'expected_revision': old.revision}
    assert (await p.call('DELETE', '/upstreams/mock')).status_code == 200
    assert (await p.call('POST', '/upstreams', json=STDIO)).status_code == 200
    new = p.runtime.registry.active_upstream('mock')
    assert new.id != old.id
    assert (await p.call('PUT', '/upstreams/mock', json={**STDIO, 'env': {'PROBE': 'x'}, **expect})).status_code == 409
    assert (await p.call('DELETE', '/upstreams/mock', json=expect)).status_code == 409
    assert p.runtime.registry.active_upstream('mock').id == new.id


def _gate_disable(registry):
    entered, go = threading.Event(), threading.Event()
    real = registry.set_principal_enabled

    def gated(principal, enabled):
        entered.set()
        go.wait(GATE_TIMEOUT)
        return real(principal, enabled)

    registry.set_principal_enabled = gated
    return entered, go


async def test_p3_9r_a_change_cancelled_during_its_worker_still_commits_and_is_swept(plane):
    p = plane
    await _migrate(p)
    entered, go = _gate_disable(p.runtime.registry)
    sweeps = p.runtime.sweeps
    request = asyncio.create_task(p.call('POST', '/clients/alice/disable'))
    await until(entered.is_set, GATE_TIMEOUT)
    request.cancel()
    await asyncio.gather(request, return_exceptions=True)
    sweeps_at_cancel = p.runtime.sweeps
    go.set()
    await until(lambda: not p.runtime.registry.get_principal('alice')['enabled'])
    await until(lambda: p.runtime.sweeps > max(sweeps, sweeps_at_cancel))


async def test_a_held_change_does_not_stall_the_event_loop(plane):
    """While a change holds its transaction (and the store's lock), the runtime's
    background work must not block the event loop waiting for it."""
    p = plane
    await _migrate(p)
    entered, go = _gate_disable(p.runtime.registry)
    request = asyncio.create_task(p.call('POST', '/clients/alice/disable'))
    try:
        await until(entered.is_set, GATE_TIMEOUT)
        loop = asyncio.get_running_loop()
        worst = 0.0
        for _ in range(20):                       # 2 s: several of the watcher's FAST polls
            started = loop.time()
            await asyncio.sleep(0.1)
            worst = max(worst, loop.time() - started - 0.1)
        assert worst < 1.0, f'the event loop stalled for {worst:.1f}s'
    finally:
        go.set()
    assert (await request).status_code == 200


async def test_p3_9r_stopping_drains_a_change_before_the_store_closes(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    runtime = setup.runtime()
    await runtime.start()
    stopped = False
    try:
        token = runtime.admins.create('root', 'admin')
        await runtime.migrate(by='root')
        entered, go = _gate_disable(runtime.registry)
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as api:
            request = asyncio.create_task(api.post('/api/v1/clients/alice/disable', headers=_auth(token)))
            await until(entered.is_set, GATE_TIMEOUT)
            stop = asyncio.create_task(runtime.stop())
            await asyncio.sleep(0.3)
            assert not stop.done() and runtime.store is not None          # waiting for the change
            go.set()
            await stop
            stopped = True
            # Committed either way. Whether its response is released depends on which
            # runs first once the change ends: the handler's release check (the store is
            # still open: 200) or stop() closing the store (nothing is released: 503).
            # Both are correct; asserting one of them made this test fail under load.
            assert (await request).status_code in (200, 503)
    finally:
        if not stopped:
            go.set()
            await runtime.stop()
    store = Store(setup.database)
    try:
        assert not store.query_one("SELECT enabled FROM principals WHERE id = 'alice'")[0]
    finally:
        store.close()


async def test_p3_10r_stopping_during_the_switch_waits_for_it(plane, monkeypatch):
    p = plane
    real = registry_mode._switch
    entered, go = threading.Event(), threading.Event()

    def gated(*args, **kwargs):
        entered.set()
        go.wait(GATE_TIMEOUT)
        return real(*args, **kwargs)

    monkeypatch.setattr(registry_mode, '_switch', gated)
    migration = asyncio.create_task(p.runtime.migrate(by='root'))
    await until(entered.is_set, GATE_TIMEOUT)
    stop = asyncio.create_task(p.runtime.stop())
    await asyncio.sleep(0.3)
    assert not stop.done() and p.runtime.store is not None
    go.set()
    await stop
    assert (await migration)['migrated']
    store = Store(p.setup.database)
    try:
        assert store.configuration_mode == 'registry'
    finally:
        store.close()


async def test_p3_10r_every_sync_entry_point_refuses_a_registry_mode_database(plane):
    p = plane
    await _migrate(p)
    with pytest.raises(RegistryOwned):
        await config_sync.sync(p.runtime.registry, p.setup.config(allow_alice=()), p.runtime.adapter)
    with pytest.raises(RegistryOwned):
        await config_sync.sync_file(p.runtime.registry, p.setup.path, p.runtime.adapter, config_sync.SyncState())
    assert await p.tool(p.setup.alice) == 'x'


async def test_p3_10r_the_credential_is_checked_again_once_the_lock_is_held(plane, monkeypatch):
    p = plane
    calls = []
    real = registry_mode.sync_file_locked

    async def recording(*args, **kwargs):
        calls.append(1)
        return await real(*args, **kwargs)

    monkeypatch.setattr(registry_mode, 'sync_file_locked', recording)
    lock = _sync_lock(p.runtime.registry)
    await lock.acquire()
    try:
        request = asyncio.create_task(p.call('POST', '/migrate'))
        await asyncio.sleep(0.3)                                          # past the first check, waiting
        p.runtime.admins.create('spare', 'admin')
        p.runtime.admins.rotate('root')
    finally:
        lock.release()
    assert (await request).status_code == 401
    assert calls == [] and not _backups(p) and p.runtime.store.configuration_mode == 'file'


# -- final re-review 6077438748 (non-blocking notes) --------------------------------------------------------

async def test_a_change_arriving_while_stopping_is_a_fixed_503(plane):
    p = plane
    await _migrate(p)
    p.runtime._stopping = True
    try:
        response = await p.call('POST', '/clients', json={'id': 'late'})
    finally:
        p.runtime._stopping = False
    assert response.status_code == 503 and response.json() == {'error': 'the gateway is stopping'}
    assert p.runtime.registry.get_principal('late') is None


async def test_the_body_is_read_before_the_change_is_admitted(plane, monkeypatch):
    p = plane
    await _migrate(p)
    admitted = []
    real = p.runtime.job

    def job(coro):
        admitted.append(1)
        return real(coro)

    monkeypatch.setattr(p.runtime, 'job', job)
    huge = await p.call('POST', '/clients', content=b'{"id": "' + b'a' * (70 << 10) + b'"}')
    assert huge.status_code == 413 and admitted == []
    assert (await p.call('POST', '/clients', json={'id': 'carol'})).status_code == 200 and admitted == [1]
