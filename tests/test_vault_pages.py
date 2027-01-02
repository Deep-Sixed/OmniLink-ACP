"""OmniLink Vault, phase 5b.3: the Bindings, Health and Backend pages' API, against
OpenBao and HashiCorp Vault in development mode (provisioned as in test_vault_management)."""
import json
import os
import time

from test_vault_management import backend, plane  # noqa: F401  (the module-scoped backend fixture)

QG = {'transport': 'http', 'url': 'https://qg.example/mcp', 'credential_mode': 'principal',
      'catalogue': '/etc/omnilink/qg-tools.json'}
BILLING = {'transport': 'http', 'url': 'https://billing.example/mcp'}


def ref(namespace, principal=None, field='token'):
    tail = 'shared' if principal is None else f'principals/{principal}'
    return f'omnilink/upstreams/{namespace}/{tail}#{field}'


def upstreams(runtime, *, billing_ref=None):
    reg = runtime.registry
    reg.register_upstream('qg', 'mcp', QG, flags={'requires_delegation': True})
    reg.register_upstream('billing', 'mcp', BILLING,
                          json.dumps({'vault': billing_ref}) if billing_ref else json.dumps({'env': 'BILLING_TOKEN'}))


async def get(p, path, who='admin'):
    return await p.http.get('/api/v1' + path, headers=p.headers(who))


async def test_bindings_list_every_reference_and_whether_it_resolves(backend, tmp_path):  # noqa: F811
    s = backend.server
    s.write('upstreams/billing/shared', {'token': 'billing-value'})
    s.write('upstreams/qg/principals/alice', {'token': 'alice-value'})
    async with plane(tmp_path, backend.config(backend.owner)) as p:
        upstreams(p.runtime, billing_ref=ref('billing'))
        created = await p.post('/vault/bindings/principal', {'principal': 'alice', 'namespace': 'qg',
                                                             'reference': ref('qg', 'alice')})
        assert created.status_code == 200, created.text
        await p.post('/vault/bindings/principal', {'principal': 'bob', 'namespace': 'qg',
                                                   'reference': ref('qg', 'bob')})          # bob's is missing
        data = (await get(p, '/vault/bindings')).json()
        assert data['configured'] is True
        assert [(e['namespace'], e['reference'], e['resolves']) for e in data['shared']] == [
            ('billing', ref('billing'), 'ok')]
        assert {(e['principal'], e['resolves'], e['current']) for e in data['principals']} == {
            ('alice', 'ok', True), ('bob', 'not_found', True)}
        text = json.dumps(data)
        assert 'billing-value' not in text and 'alice-value' not in text             # never a value
        # A reference changed behind every check to another's path is shown as invalid, never read.
        with p.runtime.store.transaction() as conn:
            conn.execute("UPDATE principal_credentials SET secret_ref = ? WHERE principal_id = 'bob'"
                         " AND state = 'active'", (ref('qg', 'alice'),))
        bob = next(e for e in (await get(p, '/vault/bindings')).json()['principals'] if e['principal'] == 'bob')
        assert bob['resolves'] == 'invalid'
        assert (await get(p, '/vault/bindings', 'viewer')).status_code == 403
        assert (await get(p, '/vault/bindings', 'client')).status_code == 401


async def test_a_principals_binding_is_set_within_its_own_path_and_audited(backend, tmp_path):  # noqa: F811
    async with plane(tmp_path, backend.config(backend.owner)) as p:                # file mode: allowed (database)
        upstreams(p.runtime)
        for reference, status in ((ref('qg', 'bob'), 400), (ref('qg'), 400), (ref('billing', 'alice'), 400),
                                  ('kv/upstreams/qg/principals/alice#token', 400)):
            response = await p.post('/vault/bindings/principal', {'principal': 'alice', 'namespace': 'qg',
                                                                  'reference': reference})
            assert response.status_code == status, reference
        assert (await p.post('/vault/bindings/principal', {'principal': 'mallory', 'namespace': 'qg',
                                                           'reference': ref('qg', 'mallory')})).status_code == 404
        viewer = await p.post('/vault/bindings/principal', {'principal': 'alice', 'namespace': 'qg',
                                                            'reference': ref('qg', 'alice')}, who='viewer')
        assert viewer.status_code == 403
        done = await p.post('/vault/bindings/principal', {'principal': 'alice', 'namespace': 'qg',
                                                          'reference': ref('qg', 'alice')})
        assert done.status_code == 200 and done.json()['principal'] == 'alice'
        row = p.runtime.store.query_one("SELECT secret_ref, set_by FROM principal_credentials WHERE state = 'active'")
        assert row['secret_ref'] == ref('qg', 'alice') and row['set_by'] == 'root'
        changes = [a for a in p.audit('admin.change') if a.get('action') == 'credential.vault_reference']
        assert changes and changes[-1]['admin_id'] == 'root'


async def test_an_upstreams_shared_reference_changes_its_revision(backend, tmp_path):  # noqa: F811
    async with plane(tmp_path, backend.config(backend.owner), registry=True) as p:
        upstreams(p.runtime)
        before = p.runtime.registry.active_upstream('billing')
        for reference in (ref('qg'), ref('billing', 'alice'), 'omnilink/../x#token'):
            response = await p.post('/vault/bindings/upstream', {'namespace': 'billing', 'reference': reference})
            assert response.status_code == 400, reference
        principal_mode = await p.post('/vault/bindings/upstream', {'namespace': 'qg', 'reference': ref('qg')})
        assert principal_mode.status_code == 409
        response = await p.post('/vault/bindings/upstream', {'namespace': 'billing', 'reference': ref('billing')})
        # Committed as a new revision; the test host does not resolve, so its discovery is reported failed.
        assert response.status_code == 200 and response.json()['committed'] is True
        assert response.json()['revision'] == before.revision + 1
        after = p.runtime.registry.active_upstream('billing')
        assert json.loads(after.credential_ref) == {'vault': ref('billing')}
        assert after.revision == before.revision + 1                   # its grants are approved again
        stale = await p.post('/vault/bindings/upstream', {'namespace': 'billing', 'reference': ref('billing'),
                                                          'expected_revision': before.revision})
        assert stale.status_code == 409
    async with plane(tmp_path / 'file', backend.config(backend.owner)) as p:      # file mode: the file owns upstreams
        upstreams(p.runtime)
        refused = await p.post('/vault/bindings/upstream', {'namespace': 'billing', 'reference': ref('billing')})
        assert refused.status_code == 409


async def test_the_health_page_reads_the_local_monitors_file(backend, tmp_path):  # noqa: F811
    status = tmp_path / 'monitor-status.json'
    async with plane(tmp_path, backend.config(backend.owner, health_file=str(status))) as p:
        assert (await get(p, '/vault/health')).json() == {'configured': True, 'readable': False}
        status.write_text(json.dumps({
            'checked_at': int(time.time()) - 30, 'mode': 'full', 'ok': False,
            'problems': ['last snapshot 30 hours old', 'line\nbreak\x1b[31m'], 'notes': ['x' * 1000],
            'checks': {'volumes': {'/srv/openbao/data': 41, '/etc/passwd; rm': 5, '/srv/openbao/audit': 900},
                       'audit_writable': True, 'certificate_ok_30_days': True, 'snapshot_age_hours': 30.2,
                       'extra': 'dropped'}}))
        data = (await get(p, '/vault/health')).json()
        assert data['readable'] and not data['stale'] and data['mode'] == 'full' and data['ok'] is False
        assert data['problems'] == ['last snapshot 30 hours old', 'line break [31m']
        assert len(data['notes'][0]) == 300
        assert data['volumes'] == {'/srv/openbao/data': 41}              # malformed paths and values dropped
        assert data['snapshot_age_hours'] == 30.2 and 'extra' not in json.dumps(data)
        os.utime(status, None)
        status.write_text(json.dumps({'checked_at': int(time.time()) - 3600, 'mode': 'quick', 'ok': True}))
        assert (await get(p, '/vault/health')).json()['stale'] is True    # the monitor stopped
        assert (await get(p, '/vault/health', 'viewer')).status_code == 403
    async with plane(tmp_path / 'none', backend.config(backend.owner)) as p:
        assert (await get(p, '/vault/health')).json() == {'configured': False}


async def test_the_backend_page_shows_its_identity(backend, tmp_path):  # noqa: F811
    async with plane(tmp_path, backend.config(backend.owner, projects=['qg'])) as p:
        data = (await get(p, '/vault/backend')).json()
        assert data['backend'] == backend.server.backend and data['state'] == 'unsealed'
        assert data['cluster_id'] and data['version'] and data['runtime_mount'] == 'approle-omnilink'
        assert len(data['ca_sha256']) == 1 and len(data['ca_sha256'][0]) == 64
        assert data['management'] == {'mount': 'userpass-dashboard', 'user': 'owner-dashboard',
                                      'policy': 'omnilink-manager', 'projects': ['qg'], 'reveal': True}
        assert (await get(p, '/vault/backend', 'viewer')).status_code == 403
    async with plane(tmp_path / 'none', None) as p:
        assert (await get(p, '/vault/backend')).json() == {'configured': False}


def test_the_monitors_status_file_is_what_the_health_page_reads(tmp_path, monkeypatch):
    """monitor.py's MONITOR_STATUS_FILE, read back by OmniLink's reader."""
    import importlib.util
    import pathlib
    from omnilink.vault_management import read_health
    root = pathlib.Path(__file__).resolve().parents[1] / 'deploy/openbao'
    monkeypatch.syspath_prepend(str(root / 'scripts'))
    spec = importlib.util.spec_from_file_location('monitor_for_tests', root / 'monitor/monitor.py')
    monitor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(monitor)
    path = tmp_path / 'status.json'
    monkeypatch.setenv('MONITOR_STATUS_FILE', str(path))
    monitor.problems[:] = ['last snapshot 30 hours old']
    monitor.notes[:] = ['no snapshot yet (backups start in phase 3)']
    monitor.checks.update({'volumes': {'/srv/openbao/data': 41}, 'audit_writable': True,
                           'certificate_ok_30_days': True, 'snapshot_age_hours': 30.0})
    before = os.umask(0o022)                    # the mode below is what the monitor asks for, less the umask
    try:
        monitor.write_status('full')
    finally:
        os.umask(before)
    assert oct(path.stat().st_mode & 0o777) == '0o640'
    health = read_health(str(path))
    assert health['readable'] and not health['stale'] and health['mode'] == 'full' and health['ok'] is False
    assert health['problems'] == ['last snapshot 30 hours old'] and health['volumes'] == {'/srv/openbao/data': 41}
    assert health['audit_writable'] is True and health['snapshot_age_hours'] == 30.0
