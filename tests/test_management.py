"""Phase 3b-1: administrator identities, roles and the read-only management API."""
import asyncio
import contextlib
import json
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from omnilink.auth import hash_token, new_token
from omnilink.core.admins import AdminError, AdminIdentity, Admins, allowed
from omnilink.core.registry import Registry
from omnilink.core.store import Store, StoreError
from omnilink.management import Management, serve as serve_management

from conftest import client, free_port, serve
from test_front import MOCK, Setup, until

LATER = datetime.now(timezone.utc) + timedelta(days=30)


@pytest.fixture
def admins(tmp_path):
    store = Store(tmp_path / 'm.db')
    yield Admins(store, Registry(store).audit), store
    store.close()


# -- schema ---------------------------------------------------------------------------------------------

def test_configuration_mode_starts_as_file_and_registry_is_one_way(admins):
    _, store = admins
    assert store.query_one('SELECT mode FROM config_state')['mode'] == 'file'
    with store.transaction() as conn:
        conn.execute("UPDATE config_state SET mode = 'registry'")
    with pytest.raises(sqlite3.IntegrityError, match='permanent'):
        with store.transaction() as conn:
            conn.execute("UPDATE config_state SET mode = 'file'")
    with pytest.raises(sqlite3.IntegrityError):
        with store.transaction() as conn:
            conn.execute('DELETE FROM config_state')


def test_admin_and_client_token_hashes_never_overlap(admins):
    a, store = admins
    reg = Registry(store)
    reg.add_principal('alice', hash_token('client-token-' + 'x' * 40))
    with pytest.raises(sqlite3.IntegrityError, match='belongs to a client'):
        with store.transaction() as conn:
            conn.execute("INSERT INTO admins (id, role, token_sha256, created_at, updated_at) VALUES"
                         " ('root', 'admin', ?, 'now', 'now')", (hash_token('client-token-' + 'x' * 40),))
    token = a.create('root', 'admin')
    with pytest.raises(Exception):                                      # refused by the database trigger
        reg.add_principal('bob', hash_token(token))
    with pytest.raises(Exception):
        reg.update_principal('alice', token_sha256=hash_token(token))
    assert reg.get_principal('bob') is None
    assert reg.get_principal('alice')['token_sha256'] != hash_token(token)


# -- identities -----------------------------------------------------------------------------------------

def test_tokens_are_shown_once_and_stored_as_hashes(admins):
    a, store = admins
    token = a.create('root', 'admin', LATER)
    assert token.startswith('omla_')
    row = store.query_one('SELECT * FROM admins')
    assert row['token_sha256'] == hash_token(token) and token not in json.dumps([dict(r) for r in
                                                                                 store.query('SELECT * FROM audit_events')])
    assert a.authenticate(token) == AdminIdentity('root', 'admin')
    assert 'token_sha256' not in a.list()[0] and a.list()[0]['has_token']
    assert a.authenticate(token[:-1] + ('A' if token[-1] != 'A' else 'B')) is None
    assert a.authenticate(new_token()) is None                          # a client-shaped token is never an admin's


def test_rotation_disabling_expiry_and_revocation(admins):
    a, _ = admins
    a.create('root', 'admin')
    old = a.create('ops', 'admin')
    new = a.rotate('ops')
    assert a.authenticate(old) is None and a.authenticate(new).id == 'ops'
    a.set_enabled('ops', False)
    assert a.authenticate(new) is None
    a.set_enabled('ops', True)
    a.set_expiry('ops', datetime.now(timezone.utc) - timedelta(seconds=1))
    assert a.authenticate(new) is None
    a.set_expiry('ops', None)
    assert a.authenticate(new).id == 'ops'
    a.revoke('ops')
    assert a.authenticate(new) is None and not {x['id']: x for x in a.list()}['ops']['has_token']
    kinds = [e['kind'] for e in a.audit.events() if e['kind'].startswith('admin.')]
    assert kinds == ['admin.created', 'admin.created', 'admin.rotated', 'admin.disabled', 'admin.enabled',
                     'admin.expiry_changed', 'admin.expiry_changed', 'admin.revoked']


@pytest.mark.parametrize('change', [
    lambda a: a.set_enabled('root', False),
    lambda a: a.revoke('root'),
    lambda a: a.set_role('root', 'viewer'),
    lambda a: a.set_expiry('root', datetime.now(timezone.utc) - timedelta(seconds=1)),
])
def test_the_last_usable_full_administrator_cannot_be_removed(admins, change):
    a, _ = admins
    token = a.create('root', 'admin')
    a.create('watcher', 'viewer')
    with pytest.raises(AdminError, match='no usable full administrator'):
        change(a)
    assert a.authenticate(token).role == 'admin'                         # rolled back
    a.create('second', 'admin')
    change(a)                                                            # allowed once another remains


def test_offline_recovery_when_no_usable_administrator_is_left(admins):
    a, store = admins
    a.create('root', 'admin', datetime.now(timezone.utc) + timedelta(seconds=1))
    with store.transaction() as conn:                                    # time passes: it expires
        conn.execute("UPDATE admins SET expires_at = ?", ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),))
    token = a.create('recovered', 'admin')
    assert a.authenticate(token).role == 'admin'


def test_permissions_deny_by_default():
    viewer, admin = AdminIdentity('v', 'viewer'), AdminIdentity('a', 'admin')
    assert allowed(viewer, 'read') and not allowed(viewer, 'write') and not allowed(viewer, 'admins.read')
    assert all(allowed(admin, p) for p in ('read', 'write', 'approve', 'revoke', 'migrate', 'admins.read'))
    assert not allowed(admin, 'unknown') and not allowed(None, 'read')
    assert not allowed(AdminIdentity('x', 'superuser'), 'read')


def test_a_route_without_a_known_permission_cannot_exist():
    with pytest.raises(ValueError, match='unknown permission'):
        Management.__new__(Management)._add('GET', '/x', 'everything', None)


# -- the API -----------------------------------------------------------------------------------------------

@pytest.fixture
async def plane(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        root = runtime.admins.create('root', 'admin')
        viewer = runtime.admins.create('watcher', 'viewer')
        port = free_port()
        task = asyncio.create_task(serve_management(runtime, port))
        base = f'http://127.0.0.1:{port}/api/v1'
        async with httpx.AsyncClient() as http:
            for _ in range(200):
                try:
                    await http.get(base + '/health')
                    break
                except httpx.TransportError:
                    await asyncio.sleep(0.05)
            yield setup, runtime, base, http, {'admin': root, 'viewer': viewer}
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def _auth(token):
    return {'Authorization': f'Bearer {token}'}


async def test_every_route_needs_an_administrator(plane):
    setup, runtime, base, http, tokens = plane
    for path in ('/health', '/upstreams', '/clients', '/grants', '/audit', '/admins', '/whoami'):
        assert (await http.get(base + path)).status_code == 401
        assert (await http.get(base + path, headers=_auth(setup.alice))).status_code == 401   # a client token
    failures = runtime.registry.audit.events('admin.auth_failed')
    assert failures and setup.alice not in json.dumps([dict(e) for e in failures])


async def test_admin_tokens_are_refused_by_the_mcp_endpoint(plane):
    from omnilink.front import build_front
    setup, runtime, base, http, tokens = plane
    async with serve(build_front(runtime)) as url:
        with pytest.raises(Exception):
            async with client(url, tokens['admin']) as c:
                await c.list_tools()


async def test_viewers_read_and_only_admins_see_administrators(plane):
    setup, runtime, base, http, tokens = plane
    me = (await http.get(base + '/whoami', headers=_auth(tokens['viewer']))).json()
    assert me == {'id': 'watcher', 'role': 'viewer', 'permissions': ['read']}
    for path in ('/health', '/upstreams', '/capabilities', '/clients', '/grants', '/pending', '/audit'):
        assert (await http.get(base + path, headers=_auth(tokens['viewer']))).status_code == 200, path
    assert (await http.get(base + '/admins', headers=_auth(tokens['viewer']))).status_code == 403
    denied = runtime.registry.audit.events('admin.denied')
    assert denied and '"admin_id":"watcher"' in denied[-1]['detail']
    admins = (await http.get(base + '/admins', headers=_auth(tokens['admin']))).json()
    assert sorted(a['id'] for a in admins) == ['root', 'watcher']


async def test_responses_never_carry_secrets(plane):
    setup, runtime, base, http, tokens = plane
    bodies = []
    for path in ('/health', '/upstreams', '/capabilities', '/clients', '/grants', '/pending', '/audit', '/admins'):
        response = await http.get(base + path, headers=_auth(tokens['admin']))
        assert response.status_code == 200 and response.headers['cache-control'] == 'no-store'
        bodies.append(response.text)
    text = '\n'.join(bodies)
    secrets = [setup.alice, setup.bob, hash_token(setup.alice), hash_token(setup.bob), tokens['admin'],
               hash_token(tokens['admin']), tokens['viewer'], MOCK, sys.executable]
    assert not [s for s in secrets if s in text]
    upstream = json.loads(bodies[1])[0]
    assert upstream['namespace'] == 'mock' and upstream['transport'] == 'stdio' and 'destination' not in upstream
    health = json.loads(bodies[0])
    assert health['ready'] and health['configuration_mode'] == 'file'


async def test_the_audit_is_paged_and_bounded(plane):
    setup, runtime, base, http, tokens = plane
    first = (await http.get(base + '/audit?limit=2', headers=_auth(tokens['viewer']))).json()
    assert len(first['events']) == 2
    second = (await http.get(base + f"/audit?after={first['next']}&limit=2", headers=_auth(tokens['viewer']))).json()
    assert second['events'][0]['id'] > first['events'][-1]['id']
    huge = (await http.get(base + '/audit?limit=100000', headers=_auth(tokens['viewer']))).json()
    assert len(huge['events']) <= 500
    assert (await http.get(base + '/audit?limit=x', headers=_auth(tokens['viewer']))).status_code == 400


async def test_the_audit_pages_newest_first_on_request(plane):
    setup, runtime, base, http, tokens = plane
    get = lambda q: http.get(base + '/audit' + q, headers=_auth(tokens['viewer']))
    everything = [e['id'] for e in (await get('?limit=500')).json()['events']]
    latest = (await get('?order=desc&limit=3')).json()
    assert [e['id'] for e in latest['events']] == sorted(everything, reverse=True)[:3]
    older = (await get(f"?order=desc&before={latest['next']}&limit=3")).json()
    assert [e['id'] for e in older['events']] == sorted(everything, reverse=True)[3:6]
    assert (await get('?order=sideways')).status_code == 400
    assert (await get('?order=desc&before=x')).status_code == 400


async def test_requests_must_name_the_loopback_host(plane):
    setup, runtime, base, http, tokens = plane
    response = await http.get(base + '/health', headers={**_auth(tokens['admin']), 'Host': 'attacker.example'})
    assert response.status_code == 400


async def test_a_disabled_administrator_is_refused_at_once(plane):
    setup, runtime, base, http, tokens = plane
    assert (await http.get(base + '/health', headers=_auth(tokens['viewer']))).status_code == 200
    runtime.admins.set_enabled('watcher', False)
    assert (await http.get(base + '/health', headers=_auth(tokens['viewer']))).status_code == 401


# -- the CLIs --------------------------------------------------------------------------------------------

def _admin(setup, *args):
    return subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(setup.path), *args],
                          capture_output=True, text=True, timeout=60)


def test_offline_administrator_commands(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    run = _admin(setup, 'create-admin', 'root', '--role', 'admin')
    assert run.returncode == 0, run.stderr
    token = [line for line in run.stdout.splitlines() if line.startswith('token: ')][0].split(' ', 1)[1]
    assert 'shown only once' in run.stderr
    listing = _admin(setup, 'list-admins')
    assert 'root\tadmin\tenabled\ttoken' in listing.stdout and hash_token(token) not in listing.stdout
    run = _admin(setup, 'disable-admin', 'root')
    assert run.returncode != 0 and 'no usable full administrator' in run.stderr
    assert _admin(setup, 'create-admin', 'viewer1', '--role', 'viewer').returncode == 0
    assert _admin(setup, 'set-admin-expiry', 'viewer1', '2099-01-01T00:00:00+00:00').returncode == 0
    assert _admin(setup, 'rotate-admin', 'viewer1').returncode == 0


def test_offline_administrator_commands_are_refused_while_serving(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())

    async def hold():
        async with setup.runtime():
            return await asyncio.to_thread(_admin, setup, 'create-admin', 'root', '--role', 'admin')

    run = asyncio.run(hold())
    assert run.returncode != 0 and 'another OmniLink instance' in run.stderr


async def test_the_gateway_cli_serves_both_planes_on_separate_loopback_ports(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    run = await asyncio.to_thread(_admin, setup, 'create-admin', 'root', '--role', 'admin')
    token = [line for line in run.stdout.splitlines() if line.startswith('token: ')][0].split(' ', 1)[1]
    port = free_port()
    process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path),
                                '--port', str(port), '--admin-port', str(free_port_other(port))],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    admin_base = f'http://127.0.0.1:{free_port_other.last}/api/v1'
    try:
        async with httpx.AsyncClient() as http:
            async def up():
                try:
                    return (await http.get(admin_base + '/health', headers=_auth(token))).status_code == 200
                except httpx.TransportError:
                    return False

            await until(up, timeout=30)
            assert (await http.get(admin_base + '/health', headers=_auth(setup.alice))).status_code == 401
        async with client(f'http://127.0.0.1:{port}/mcp', setup.alice) as c:
            assert [t.name for t in await c.list_tools()] == ['mock__echo', 'mock__environment', 'mock__fail']
        with pytest.raises(Exception):
            async with client(f'http://127.0.0.1:{port}/mcp', token) as c:
                await c.list_tools()
    finally:
        process.terminate()
        process.wait(timeout=10)


def free_port_other(port):
    other = free_port()
    while other == port:
        other = free_port()
    free_port_other.last = other
    return other


def test_the_admin_port_must_differ_from_the_data_port(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    run = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port', '9001',
                          '--admin-port', '9001'], capture_output=True, text=True, timeout=30)
    assert run.returncode != 0 and 'own listener' in run.stderr


def test_upgrading_a_schema_2_database_keeps_everything_and_starts_in_file_mode(tmp_path):
    from omnilink.core.store import LATEST, MIGRATIONS, _split_sql
    path = tmp_path / 'v2.db'
    conn = sqlite3.connect(path)
    for version, sql in MIGRATIONS[:2]:
        for statement in _split_sql(sql):
            conn.execute(statement)
    conn.execute('PRAGMA user_version = 2')
    conn.execute("INSERT INTO principals (id, token_sha256, created_at) VALUES ('alice', ?, 'now')", (hash_token('t' * 40),))
    conn.commit()
    conn.close()
    path.chmod(0o600)
    store = Store(path)
    try:
        assert store.schema_version == LATEST == 16
        assert store.query_one('SELECT token_sha256 FROM principals')['token_sha256'] == hash_token('t' * 40)
        assert store.query_one('SELECT mode FROM config_state')['mode'] == 'file'
        assert store.query('SELECT * FROM admins') == []
    finally:
        store.close()


# -- ChatGPT review 6075371032 ----------------------------------------------------------------------

CANARY = 'CANARY-3f9c1e-secret-in-metadata'
CANARY_UPSTREAM = str(__import__('pathlib').Path(__file__).with_name('canary_upstream.py'))


async def _get(http, base, path, token):
    return await http.get(base + path, headers=_auth(token))


async def test_p2_1_configuration_errors_are_codes_never_text(plane):
    setup, runtime, base, http, tokens = plane
    bad = setup.config()
    bad['clients'][0][f'field-{CANARY}'] = 1                          # an unknown field named after a secret
    bad['clients'][1]['allow'] = [f'mcp:{CANARY}']                    # an invalid capability carrying one
    setup.write(bad)
    await until(lambda: not runtime.state.ready)
    assert CANARY in (runtime.state.last_error or '')                  # the local log keeps the detail
    response = await _get(http, base, '/health', tokens['viewer'])
    assert response.status_code == 200 and CANARY not in response.text
    assert response.json()['error_code'] == 'configuration_invalid' and response.json()['status'] == 'not_ready'


@pytest.fixture
async def canary_plane(tmp_path):
    setup = Setup(tmp_path)
    cfg = setup.config(allow_alice=('mcp:canary/probe',))
    cfg['servers'] = [{'namespace': 'canary', 'transport': 'stdio', 'sandbox': False, 'command': sys.executable,
                       'args': [CANARY_UPSTREAM], 'env': {'SECRET_SETTING': CANARY}}]
    setup.write(cfg)
    async with setup.runtime() as runtime:
        tokens = {'admin': runtime.admins.create('root', 'admin'), 'viewer': runtime.admins.create('w', 'viewer')}
        port = free_port()
        task = asyncio.create_task(serve_management(runtime, port))
        base = f'http://127.0.0.1:{port}/api/v1'
        async with httpx.AsyncClient() as http:
            await until(lambda: _up(http, base), timeout=15)
            yield runtime, base, http, tokens
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def _up(http, base):
    try:
        await http.get(base + '/health')
        return True
    except httpx.TransportError:
        return False


async def test_p2_1_untrusted_upstream_metadata_never_reaches_viewers(canary_plane):
    runtime, base, http, tokens = canary_plane
    for path in ('/health', '/upstreams', '/capabilities', '/clients', '/grants', '/pending', '/audit'):
        for role in ('viewer', 'admin'):
            response = await _get(http, base, path, tokens[role])
            assert response.status_code == 200 and CANARY not in response.text, (path, role)
    assert (await _get(http, base, '/capabilities/metadata?id=mcp:canary/probe', tokens['viewer'])).status_code == 403
    raw = (await _get(http, base, '/capabilities/metadata?id=mcp:canary/probe', tokens['admin'])).json()
    assert raw['trust'] == 'untrusted_upstream_content' and CANARY in json.dumps(raw['untrusted_upstream_metadata'])


async def test_p2_1_free_form_audit_detail_is_not_exported(plane):
    setup, runtime, base, http, tokens = plane
    runtime.registry.audit.record('test.canary', reason=CANARY, subject_id='alice', hook=CANARY, fields=CANARY)
    response = await _get(http, base, '/audit?limit=500', tokens['admin'])
    assert CANARY not in response.text
    event = [e for e in response.json()['events'] if e['kind'] == 'test.canary'][0]
    assert event['detail'] == {'subject_id': 'alice'}


@pytest.mark.parametrize('change', ['expire', 'rotate', 'disable', 'demote'])
async def test_p2_2_a_response_is_not_released_after_the_credential_changed(plane, monkeypatch, change):
    setup, runtime, base, http, tokens = plane
    runtime.admins.create('second', 'admin')                            # so the guard allows every change
    entered, release = asyncio.Event(), asyncio.Event()

    async def held(self, request, identity):                           # a slow read, after authentication
        entered.set()
        await asyncio.wait_for(release.wait(), 15)
        return {'data': 'read before the change'}

    monkeypatch.setattr(Management, 'health', held)
    app = Management(runtime).app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as local:
        request = asyncio.create_task(local.get('/api/v1/health', headers=_auth(tokens['admin'])))
        await asyncio.wait_for(entered.wait(), 15)
        {'expire': lambda: runtime.admins.set_expiry('root', datetime.now(timezone.utc) - timedelta(seconds=1)),
         'rotate': lambda: runtime.admins.rotate('root'),
         'disable': lambda: runtime.admins.set_enabled('root', False),
         'demote': lambda: runtime.admins.set_role('root', 'viewer')}[change]()
        release.set()
        response = await asyncio.wait_for(request, 30)
    assert response.status_code == 401 and 'read before the change' not in response.text
    assert '"reason":"changed"' in runtime.registry.audit.events('admin.auth_failed')[-1]['detail']


async def test_p2_2_an_unchanged_credential_is_released(plane, monkeypatch):
    setup, runtime, base, http, tokens = plane

    async def slow(self, request, identity):
        await asyncio.sleep(0.2)
        return {'data': 'released'}

    monkeypatch.setattr(Management, 'health', slow)
    app = Management(runtime).app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as local:
        response = await local.get('/api/v1/health', headers=_auth(tokens['admin']))
    assert response.status_code == 200 and response.json() == {'data': 'released'}


async def test_p3_3_no_value_derived_from_the_destination_is_returned(plane):
    setup, runtime, base, http, tokens = plane
    before = (await _get(http, base, '/upstreams', tokens['viewer'])).json()[0]
    generation = runtime.state.generation
    setup.write(setup.config(env={'TOKEN': 'low-entropy-1234'}))
    await until(lambda: runtime.state.generation > generation)
    after = (await _get(http, base, '/upstreams', tokens['viewer'])).json()[0]
    assert set(after) == set(before) and 'destination_fingerprint' not in after
    assert after['revision'] == before['revision'] + 1                 # the change shows as a revision only
    changed = {k for k in after if after[k] != before[k]}
    assert changed <= {'revision', 'updated_at', 'current_snapshot_id'}


async def test_p3_4_a_registry_mode_database_never_has_the_file_re_applied(tmp_path):
    # 3b-1 refused a registry-mode database; since 3b-2 it is served without ever
    # reading the file, so the file can never be silently re-applied to it.
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime():
        pass
    store = Store(setup.database)
    with store.transaction() as conn:
        conn.execute("UPDATE config_state SET mode = 'registry'")
    store.close()
    setup.write(setup.config(allow_alice=()))                          # would revoke alice if it were applied
    async with setup.runtime() as runtime:
        assert runtime.mode == 'registry' and runtime.state.ready
        assert runtime.registry.grants_for([('principal', 'alice')])     # untouched
    run = await asyncio.to_thread(_admin, setup, 'pending')
    assert run.returncode == 0 and 'nothing to review' in run.stdout, run.stderr


def test_p3_4_the_configuration_mode_must_be_one_valid_row(tmp_path):
    path = tmp_path / 'x.db'
    Store(path).close()
    conn = sqlite3.connect(path)
    trigger = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'config_state_no_delete'").fetchone()[0]
    conn.execute('DROP TRIGGER config_state_no_delete')
    conn.execute('DELETE FROM config_state')
    conn.execute(trigger)                                              # the trigger is back, the row is not
    conn.commit()
    conn.close()
    with pytest.raises(StoreError, match='configuration mode'):
        Store(path)


async def test_p3_5_a_client_token_with_the_admin_prefix_still_works_on_mcp(tmp_path):
    from omnilink.front import build_front
    setup = Setup(tmp_path)
    setup.alice = 'omla_' + new_token()                                 # chosen before 3b reserved the prefix
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            async with client(url, setup.alice) as c:
                assert (await c.call_tool('mock__echo', {'value': 'kept'})).content[0].text == 'kept'


def _cli(setup, *args, **kw):
    return subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), *args],
                          capture_output=True, text=True, timeout=60, **kw)


@pytest.mark.parametrize('busy', ['admin', 'data'])
def test_p3_6_a_busy_port_refuses_start_up_and_releases_the_lock(tmp_path, busy):
    import socket
    setup = Setup(tmp_path)
    setup.write(setup.config())
    blocker = socket.socket()
    blocker.bind(('127.0.0.1', 0))
    blocker.listen()
    taken = blocker.getsockname()[1]
    try:
        free = free_port_other(taken)
        ports = ['--port', str(free), '--admin-port', str(taken)] if busy == 'admin' else \
            ['--port', str(taken), '--admin-port', str(free)]
        run = _cli(setup, *ports)
        assert run.returncode != 0
        if busy == 'admin':
            assert f'management port {taken} is not available' in run.stderr
    finally:
        blocker.close()
    assert _admin(setup, 'list-admins').returncode == 0                # the lock was released


def test_p3_6_a_terminated_gateway_stops_both_planes_and_releases_the_lock(tmp_path):
    import signal
    import time
    setup = Setup(tmp_path)
    setup.write(setup.config())
    data, admin_port = free_port(), None
    admin_port = free_port_other(data)
    process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path),
                                '--port', str(data), '--admin-port', str(admin_port)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if httpx.get(f'http://127.0.0.1:{admin_port}/api/v1/health').status_code == 401:
                    break
            except httpx.TransportError:
                time.sleep(0.1)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=30) == 0
    finally:
        if process.poll() is None:
            process.kill()
    for port in (data, admin_port):
        with pytest.raises(httpx.TransportError):
            httpx.get(f'http://127.0.0.1:{port}/', timeout=2)
    assert _admin(setup, 'list-admins').returncode == 0


@pytest.mark.parametrize('ports, message', [
    (['--port', '0'], 'between 1 and 65535'),
    (['--port', '70000'], 'between 1 and 65535'),
    (['--port', '8000', '--admin-port', '0'], 'between 1 and 65535'),
    (['--port', '65535'], '--admin-port is required'),
])
def test_p3_6_ports_are_validated(tmp_path, ports, message):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    run = _cli(setup, *ports)
    assert run.returncode != 0 and message in run.stderr


async def test_p3_6_framework_errors_are_not_cached_either(plane):
    setup, runtime, base, http, tokens = plane
    missing = await http.get(base + '/nothing-here', headers=_auth(tokens['admin']))
    host = await http.get(base + '/health', headers={**_auth(tokens['admin']), 'Host': 'attacker.example'})
    wrong_method = await http.post(base + '/health', headers=_auth(tokens['admin']))
    for response in (missing, host, wrong_method):
        assert response.status_code in (400, 404, 405) and response.headers['cache-control'] == 'no-store'


# -- ChatGPT re-review 6075621503 ----------------------------------------------------------------------

async def test_p2_1_canaries_under_exported_fields_are_dropped_and_real_metadata_survives(plane):
    setup, runtime, base, http, tokens = plane
    async with serve(__import__('omnilink.front', fromlist=['build_front']).build_front(runtime)) as url:
        async with client(url, setup.alice) as c:
            await c.call_tool('mock__echo', {'value': 'x'})                # a real invoke.authorize event
    await http.get(base + '/admins', headers=_auth(tokens['viewer']))   # a real admin.denied event
    runtime.registry.audit.record(
        'test.canary', principal_id='alice', status=CANARY, operation=CANARY, target=CANARY, request_id=CANARY,
        subject_id=CANARY.lower()[:60], admin_id='canary-x', method=CANARY, path=CANARY, protocol=CANARY,
        namespace=CANARY.lower()[:20], state=CANARY, mode=CANARY, role=CANARY, cancel=CANARY, stage=CANARY,
        count=CANARY, subject_kind=CANARY, effect=CANARY)
    response = await _get(http, base, '/audit?limit=500', tokens['admin'])
    assert CANARY not in response.text and CANARY.lower()[:20] not in response.text
    events = response.json()['events']
    canary = [e for e in events if e['kind'] == 'test.canary'][0]
    assert canary['principal_id'] == 'alice' and canary['detail'] == {}   # a known ID survives, nothing else
    authorize = [e for e in events if e['kind'] == 'invoke.authorize'][-1]
    assert authorize['capability_id'] == 'mcp:mock/echo' and authorize['outcome'] == 'allow'
    assert authorize['detail']['operation'] in ('invoke.unary', 'dispatch')
    assert len(authorize['detail']['request_id']) == 32
    denied = [e for e in events if e['kind'] == 'admin.denied'][-1]
    assert denied['detail'] == {'admin_id': 'watcher', 'role': 'viewer', 'method': 'GET', 'path': '/api/v1/admins'}


async def test_an_unhandled_error_is_not_cached_either(plane, monkeypatch):
    setup, runtime, base, http, tokens = plane

    async def broken(self, request, identity):
        raise RuntimeError('unexpected')

    monkeypatch.setattr(Management, 'health', broken)
    app = Management(runtime).app()
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url='http://127.0.0.1') as local:
        response = await local.get('/api/v1/health', headers=_auth(tokens['admin']))
    assert response.status_code == 500 and response.headers['cache-control'] == 'no-store'
    assert 'unexpected' not in response.text


def test_every_change_action_is_exportable():
    """Each action a change handler audits (``change.run`` or ``change.authorize``) is in
    the export's enumeration, so its ``admin.change`` record keeps its action."""
    import re
    from pathlib import Path
    import omnilink.management as management
    source = Path(management.__file__).read_text()
    written = set()
    # The handlers' own calls, and the helpers that pass an action on (the first may span
    # lines or choose between two actions).
    for call in re.findall(r'(?:change\.(?:run|authorize)\((?:conn,)?|self\._(?:access|published)\(\s*change,)([^)]*)', source):
        written |= set(re.findall(r'"([a-z_]+\.[a-z_]+)"', call))
    assert len(written) >= 20                                            # the pattern still finds them
    assert written - set(management.ACTIONS) == set()
