"""Milestone 7a: upstream delegation management through the management API.

Against a real ContextBridge (the pinned test dependency, unchanged, on loopback),
OmniLink's real OAuth listener (the origin ContextBridge answers to) and the
management API: link, re-link, supersede, revoke and check, the states each produces,
that revocations on either side stay independent, that refreshes are serialized,
that viewers act on nothing and that no response carries a secret."""
import asyncio
import contextlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastmcp.exceptions import ToolError

import omnilink.contextbridge as cb
from omnilink.management import Endpoints, Management
from omnilink.oauth import OAuthSettings

from conftest import free_port
from test_contextbridge import start
from test_cutover import direct_client, read_directly
from test_oauth import listening

pytest.importorskip('contextbridge')


def _auth(token):
    return {'Authorization': f'Bearer {token}'}


class Console:
    def __init__(self, w, api, tokens, settings):
        self.w, self.api, self.tokens, self.settings = w, api, tokens, settings

    async def get(self, path, who='admin'):
        return await self.api.get('/api/v1' + path, headers=_auth(self.tokens[who]) if who else {})

    async def post(self, path, body=None, who='admin'):
        return await self.api.post('/api/v1' + path, json=body if body is not None else {},
                                   headers=_auth(self.tokens[who]) if who else {})

    async def link(self, principal='alice', devices=('local',), scopes=('computer:read',)):
        response = await self.post('/delegations', {'principal': principal, 'namespace': 'cb',
                                                    'devices': list(devices), 'scopes': list(scopes)})
        assert response.status_code == 200, response.text
        return response.json()

    async def linked(self, principal='alice', **kw):
        data = await self.link(principal, **kw)
        page = await self.w.bridge.approve(data['authorization_url'])
        assert page.status_code == 200 and 'Connected' in page.text, page.text
        return (await self.entry(principal))['delegation']

    async def entry(self, principal, namespace='cb'):
        response = await self.get('/delegations')
        assert response.status_code == 200, response.text
        upstream = next(u for u in response.json()['upstreams'] if u['namespace'] == namespace)
        return next(e for e in upstream['entries'] if e['principal'] == principal)

    async def request(self, name):
        return (await self.get(f'/delegations/requests/{name}')).json()

    def row(self, delegation_id):
        return self.w.runtime.store.query_one('SELECT * FROM delegations WHERE id = ?', (delegation_id,))

    def active(self, principal='alice'):
        return self.w.runtime.store.query('SELECT * FROM delegations WHERE principal_id = ? AND state = ?',
                                          (principal, 'active'))

    def bridge_state(self):
        return json.loads((self.w.bridge.secret_dir / 'oauth.json').read_text())

    def bridge_grants(self, client_id):
        return [g for g in self.bridge_state()['grants'].values() if g['client_id'] == client_id]

    def revoke_in_contextbridge(self, client_id):
        """The owner revokes one client in ContextBridge (its own admin command)."""
        executable = shutil.which('contextbridge-admin', path=os.path.dirname(sys.executable))
        subprocess.run([executable, '--config', str(self.w.bridge.config), 'oauth-revoke', client_id],
                       check=True, capture_output=True, timeout=60)


@contextlib.asynccontextmanager
async def console(tmp_path, *, linking=True, endpoints=None):
    w, close = await start(tmp_path)
    try:
        settings = OAuthSettings(free_port())
        tokens = {'admin': w.runtime.admins.create('root', 'admin'),
                  'viewer': w.runtime.admins.create('watcher', 'viewer')}
        endpoints = endpoints or (Endpoints(issuer=settings.issuer) if linking else None)
        app = Management(w.runtime, endpoints=endpoints).app()
        async with listening(w.runtime, settings):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1',
                                         timeout=60) as api:
                yield Console(w, api, tokens, settings)
    finally:
        await close()


async def read(w, who='alice'):
    async with w.client(who) as c:
        result = await c.call_tool('cb__read_file', {'path': 'hello.txt'})
    return json.dumps(result.structured_content or [b.model_dump() for b in result.content])


# -- linking ---------------------------------------------------------------------------------------------------

async def test_a_link_started_from_the_api_is_approved_in_contextbridge_and_carries_calls(tmp_path):
    async with console(tmp_path) as c:
        data = await c.link('alice')
        assert set(data) == {'request', 'authorization_url', 'principal', 'namespace', 'devices', 'scopes',
                             'expires_in', 'local_only'}
        assert data['authorization_url'].startswith(c.w.bridge.origin + '/authorize?') and data['local_only']
        assert (await c.request(data['request']))['status'] == 'pending'
        pending = (await c.get('/delegations')).json()['upstreams'][0]['pending']
        assert [(p['request'], p['principal'], p['devices'], p['scopes']) for p in pending] == \
            [(data['request'], 'alice', ['local'], ['computer:read'])]

        page = await c.w.bridge.approve(data['authorization_url'])
        assert page.status_code == 200 and 'Connected' in page.text
        status = await c.request(data['request'])
        assert status['status'] == 'connected' and status['principal'] == 'alice' and status['devices'] == ['local']

        alice = await c.entry('alice')
        assert alice['state'] == 'active' and alice['granted'] and alice['principal_enabled']
        d = alice['delegation']
        assert d['devices'] == ['local'] and d['scopes'] == ['computer:read'] and d['upstream_revision'] == 1
        assert d['refreshed_at'] and d['access_expires_at'] and len(d['client_hint']) == 8
        assert (await c.entry('bob'))['state'] == 'not_linked'
        assert 'hello from the device' in await read(c.w)

        # The registration says it is a gateway's delegation (7a), as ContextBridge stores it.
        client = c.bridge_state()['clients'][c.row(d['id'])['oauth_client_id']]
        assert client['client_name'] == 'OmniLink for alice' and client['software_id'] == 'omnilink-acp'
        assert client['software_version'] and client['client_uri'].rstrip('/') == c.settings.issuer

        changes = [json.loads(e['detail']) for e in c.w.runtime.registry.audit.events('admin.change')]
        assert any(x['action'] == 'delegation.link' and x['admin_id'] == 'root' for x in changes)


async def test_a_relink_replaces_the_delegation_and_revokes_the_old_grant_upstream(tmp_path):
    async with console(tmp_path) as c:
        first = await c.linked('alice')
        old_client = c.row(first['id'])['oauth_client_id']
        second = await c.linked('alice')
        assert second['id'] != first['id'] and len(c.active('alice')) == 1
        alice = await c.entry('alice')
        assert alice['state'] == 'active'
        history = {h['id']: h for h in alice['history']}
        assert history[first['id']]['state'] == 'revoked' and history[first['id']]['reason_code'] == 'replaced'
        assert not Path(c.row(first['id'])['token_file']).exists()
        # ContextBridge was asked to revoke the replaced grant, and confirmed.
        assert all(g['revoked_at'] is not None for g in c.bridge_grants(old_client))
        confirmed = [json.loads(e['detail']) for e in c.w.runtime.registry.audit.events('delegation.upstream_revoke')]
        assert confirmed and confirmed[-1]['confirmed'] is True and confirmed[-1]['delegation'] == first['id']
        assert 'hello from the device' in await read(c.w)


async def test_a_newer_request_supersedes_one_still_waiting(tmp_path):
    async with console(tmp_path) as c:
        older = await c.link('alice')
        newer = await c.link('alice')
        status = await c.request(older['request'])
        assert status['status'] == 'superseded' and status['reason_code'] == 'superseded'
        assert (await c.request(newer['request']))['status'] == 'pending'
        # The owner approves the older one in ContextBridge anyway: OmniLink never uses it.
        page = await c.w.bridge.approve(older['authorization_url'])
        assert page.status_code == 400 and 'newer link request' in page.text
        assert not c.active('alice') and (await c.entry('alice'))['state'] == 'not_linked'
        page = await c.w.bridge.approve(newer['authorization_url'])
        assert page.status_code == 200 and len(c.active('alice')) == 1
        ended = [json.loads(e['detail']) for e in c.w.runtime.registry.audit.events('delegation.request_ended')]
        assert any(x['status'] == 'superseded' for x in ended)


async def test_a_request_being_completed_reads_as_completing_never_unknown(tmp_path, monkeypatch):
    """Between the callback's claim and its outcome (the code exchange), whoever follows
    the request keeps waiting: it reads ``completing``, never ``unknown``."""
    async with console(tmp_path) as c:
        data = await c.link('alice')
        entered, gate = asyncio.Event(), asyncio.Event()
        real = cb.ContextBridgeOAuth.exchange

        async def slow(self, *args, **kwargs):
            entered.set()
            await gate.wait()
            return await real(self, *args, **kwargs)

        monkeypatch.setattr(cb.ContextBridgeOAuth, 'exchange', slow)
        approving = asyncio.create_task(c.w.bridge.approve(data['authorization_url']))
        await asyncio.wait_for(entered.wait(), 30)
        assert (await c.request(data['request']))['status'] == 'completing'
        gate.set()
        assert (await approving).status_code == 200
        assert (await c.request(data['request']))['status'] == 'connected'


async def test_approvals_completing_at_once_leave_one_active_delegation(tmp_path):
    async with console(tmp_path) as c:
        upstream = c.w.runtime.registry.active_upstream('cb')
        tokens = [{'access_token': f'a{n}', 'refresh_token': f'r{n}', 'expires_at': time.time() + 3600}
                  for n in range(4)]
        ids = await asyncio.gather(*(c.w.runtime.delegations.record('alice', upstream, ['local'], f'client-{n}', t)
                                     for n, t in enumerate(tokens)))
        active = c.active('alice')
        assert len(active) == 1 and active[0]['id'] in ids
        files = {p.name for p in c.w.runtime.delegations.files.directory.glob('*.json')
                 if not p.name.startswith('request-')}
        assert files == {f"{active[0]['id']}.json"}                   # no replaced token file left behind


async def test_linking_needs_the_oauth_listener(tmp_path):
    async with console(tmp_path, linking=False) as c:
        linking = (await c.get('/delegations')).json()['linking']
        assert linking == {'available': False, 'local_only': False, 'reason_code': 'no_oauth_listener',
                           'callback': None}
        response = await c.post('/delegations', {'principal': 'alice', 'namespace': 'cb', 'devices': ['local'],
                                                 'scopes': ['computer:read']})
        assert response.status_code == 409 and 'omnilink-admin delegate' in response.json()['error']


@pytest.mark.parametrize('body, status', [
    ({'principal': 'alice', 'namespace': 'cb', 'devices': [], 'scopes': ['computer:read']}, 400),
    ({'principal': 'alice', 'namespace': 'cb', 'devices': ['a b'], 'scopes': ['computer:read']}, 400),
    ({'principal': 'alice', 'namespace': 'cb', 'devices': ['local'], 'scopes': ['ALL']}, 400),
    ({'principal': 'alice', 'namespace': 'cb', 'devices': ['local'], 'scopes': ['computer:read'], 'x': 1}, 400),
    ({'principal': 'nobody', 'namespace': 'cb', 'devices': ['local'], 'scopes': ['computer:read']}, 409),
    ({'principal': 'alice', 'namespace': 'mock', 'devices': ['local'], 'scopes': ['computer:read']}, 409),
    ({'principal': 'alice', 'namespace': 'none', 'devices': ['local'], 'scopes': ['computer:read']}, 404),
])
async def test_a_link_request_is_strict(tmp_path, body, status):
    async with console(tmp_path) as c:
        response = await c.post('/delegations', body)
        assert response.status_code == status, response.text
        assert not c.w.runtime.registry.audit.events('delegation.requested')


# -- revocation, on either side -------------------------------------------------------------------------------

async def test_revoking_through_the_api_stops_that_principal_only_and_revokes_upstream(tmp_path):
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        bob = await c.linked('bob')
        alice_client = c.row(alice['id'])['oauth_client_id']
        response = await c.post(f"/delegations/{alice['id']}/revoke")
        assert response.status_code == 200
        assert response.json() == {'id': alice['id'], 'kind': 'oauth_delegation', 'principal': 'alice',
                                    'state': 'revoked', 'upstream_confirmed': True,
                                    'upstream_revocation': 'confirmed'}
        with pytest.raises(ToolError):
            await read(c.w, 'alice')
        assert 'hello from the device' in await read(c.w, 'bob')
        assert all(g['revoked_at'] is not None for g in c.bridge_grants(alice_client))
        assert all(g['revoked_at'] is None for g in c.bridge_grants(c.row(bob['id'])['oauth_client_id']))
        entry = await c.entry('alice')
        assert entry['state'] == 'revoked' and entry['delegation'] is None
        assert entry['history'][0]['reason_code'] == 'administrator'
        assert (await c.post(f"/delegations/{alice['id']}/revoke")).status_code == 404
        revoked = c.w.runtime.registry.audit.events('delegation.revoked')
        assert '"admin_id":"root"' in revoked[-1]['detail']


async def test_revocations_on_either_side_are_independent(tmp_path):
    """The owner revoking OmniLink's grant for one principal in ContextBridge ends that
    delegation only; revoking a direct ContextBridge client leaves OmniLink's alone."""
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        bob = await c.linked('bob')
        direct = await direct_client(c.w.bridge)
        direct_id = next(cid for cid, client in c.bridge_state()['clients'].items()
                         if client['client_name'] == 'a direct remote client')

        # A direct client revoked in ContextBridge: OmniLink's delegations are unaffected.
        c.revoke_in_contextbridge(direct_id)
        assert (await c.post(f"/delegations/{alice['id']}/check")).json()['outcome'] == 'ok'
        assert 'hello from the device' in await read(c.w, 'alice')

        # OmniLink's grant for alice revoked in ContextBridge: a check finds it, and alice only.
        direct = await direct_client(c.w.bridge)
        c.revoke_in_contextbridge(c.row(alice['id'])['oauth_client_id'])
        response = await c.post(f"/delegations/{alice['id']}/check")
        assert response.status_code == 200 and response.json()['outcome'] == 'revoked_upstream'
        entry = await c.entry('alice')
        assert entry['state'] == 'revoked_upstream' and entry['history'][0]['reason_code'] == 'revoked_upstream'
        with pytest.raises(ToolError):
            await read(c.w, 'alice')
        assert (await c.post(f"/delegations/{bob['id']}/check")).json()['outcome'] == 'ok'
        assert 'hello from the device' in await read(c.w, 'bob')
        assert 'hello from the device' in await read_directly(c.w.bridge, direct)


# -- the check ----------------------------------------------------------------------------------------------------

async def test_an_unreachable_upstream_is_reported_and_never_revokes(tmp_path):
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        await c.w.bridge.stop()
        response = await c.post(f"/delegations/{alice['id']}/check")
        assert response.status_code == 200 and response.json()['outcome'] == 'unreachable'
        entry = await c.entry('alice')
        assert entry['state'] == 'unreachable' and entry['last_check']['outcome'] == 'unreachable'
        assert len(c.active('alice')) == 1
        await c.w.bridge.start()
        assert (await c.post(f"/delegations/{alice['id']}/check")).json()['outcome'] == 'ok'
        assert (await c.entry('alice'))['state'] == 'active'
        checked = [json.loads(e['detail'])['check'] for e in c.w.runtime.registry.audit.events('delegation.checked')]
        assert checked == ['unreachable', 'ok']


async def test_checks_and_calls_refresh_one_at_a_time(tmp_path):
    """ContextBridge revokes a grant whose rotated refresh token is reused: concurrent
    checks and calls that all need a refresh must take turns."""
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        files, path = c.w.runtime.delegations.files, Path(c.row(alice['id'])['token_file'])
        tokens = files.read(path)
        files.write(path, {**tokens, 'expires_at': 0})                # every use refreshes first
        results = await asyncio.gather(*(c.post(f"/delegations/{alice['id']}/check") for _ in range(3)),
                                       *(read(c.w) for _ in range(3)))
        assert [r.json()['outcome'] for r in results[:3]] == ['ok'] * 3
        assert all('hello from the device' in r for r in results[3:])
        assert len(c.active('alice')) == 1 and (await c.entry('alice'))['state'] == 'active'


async def test_a_revocation_waits_for_a_refresh_in_flight_and_leaves_no_token_file(tmp_path, monkeypatch):
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        path = Path(c.row(alice['id'])['token_file'])
        entered, gate = asyncio.Event(), asyncio.Event()
        real = cb.ContextBridgeOAuth.refresh

        async def slow(self, *args, **kwargs):
            entered.set()
            await gate.wait()
            return await real(self, *args, **kwargs)

        monkeypatch.setattr(cb.ContextBridgeOAuth, 'refresh', slow)
        check = asyncio.create_task(c.post(f"/delegations/{alice['id']}/check"))
        await asyncio.wait_for(entered.wait(), 30)
        revoke = asyncio.create_task(c.post(f"/delegations/{alice['id']}/revoke"))
        await asyncio.sleep(0.3)
        assert not revoke.done()                                       # it waits for the refresh's lock
        gate.set()
        assert (await check).json()['outcome'] == 'ok'
        assert (await revoke).json()['state'] == 'revoked'
        assert not path.exists()


async def test_a_check_of_a_delegation_for_an_earlier_revision_sends_nothing(tmp_path):
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        with c.w.runtime.store.transaction() as conn:                  # as if made before the upstream changed
            conn.execute('UPDATE delegations SET upstream_revision = 0 WHERE id = ?', (alice['id'],))
        sent = []
        monkey = cb.ContextBridgeOAuth.refresh

        async def spy(self, *args, **kwargs):
            sent.append(args)
            return await monkey(self, *args, **kwargs)

        cb.ContextBridgeOAuth.refresh = spy
        try:
            response = await c.post(f"/delegations/{alice['id']}/check")
        finally:
            cb.ContextBridgeOAuth.refresh = monkey
        assert response.json()['outcome'] == 'outdated' and not sent
        assert (await c.entry('alice'))['state'] == 'outdated'


# -- the security review's findings (OL-01 to OL-03) --------------------------------------------------------------

def posted_tokens(monkeypatch):
    """Every form value OmniLink posts to any ContextBridge OAuth endpoint, with where it went."""
    sent = []
    real = cb.ContextBridgeOAuth._post

    async def spy(self, path, *, data=None, payload=None):
        sent.append((self.origin + path, dict(data or {})))
        return await real(self, path, data=data, payload=payload)

    monkeypatch.setattr(cb.ContextBridgeOAuth, '_post', spy)
    return sent


def _move(c, **destination):
    """A material change to the upstream: its revision moves (and its destination, if given)."""
    upstream = c.w.runtime.registry.active_upstream('cb')
    with c.w.runtime.store.transaction() as conn:
        conn.execute('UPDATE upstreams SET destination = ?, revision = revision + 1 WHERE id = ?',
                     (json.dumps({**upstream.destination, **destination}), upstream.id))


async def test_ol01_revoking_never_sends_a_token_to_the_upstream_as_changed(tmp_path, monkeypatch):
    """OL-01: a delegation approved for one revision of an upstream is revoked here only;
    its refresh token is never sent to the upstream's new destination."""
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        row = c.row(alice['id'])
        refresh = c.w.runtime.delegations.files.read(Path(row['token_file']))['refresh_token']
        sent = posted_tokens(monkeypatch)
        _move(c, url='http://127.0.0.1:9/mcp')                        # elsewhere: a host that never issued it
        response = await c.post(f"/delegations/{alice['id']}/revoke")
        assert response.status_code == 200, response.text
        assert response.json()['upstream_revocation'] == 'not_sent' and response.json()['upstream_confirmed'] is False
        assert not [d for _, d in sent if refresh in d.values()]       # the token went nowhere
        assert not c.active('alice') and not Path(row['token_file']).exists()
        # ContextBridge was not told: the page says to revoke the client there.
        assert all(g['revoked_at'] is None for g in c.bridge_grants(row['oauth_client_id']))
        detail = json.loads(c.w.runtime.registry.audit.events('delegation.upstream_revoke')[-1]['detail'])
        assert detail['reason'] == 'not_sent' and detail['confirmed'] is False


async def test_ol01_a_relink_never_sends_the_replaced_token_across_revisions(tmp_path, monkeypatch):
    async with console(tmp_path) as c:
        first = await c.linked('alice')
        refresh = c.w.runtime.delegations.files.read(Path(c.row(first['id'])['token_file']))['refresh_token']
        _move(c)                                                       # a new revision, same destination
        sent = posted_tokens(monkeypatch)
        second = await c.linked('alice')
        assert second['upstream_revision'] == 2 and len(c.active('alice')) == 1
        assert not [d for _, d in sent if refresh in d.values()]
        assert json.loads(c.w.runtime.registry.audit.events('delegation.upstream_revoke')[-1]['detail'])['reason'] \
            == 'not_sent'


async def test_ol01_the_offline_command_never_sends_a_token_across_revisions(tmp_path, monkeypatch, capfd):
    from omnilink import admin
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        refresh = c.w.runtime.delegations.files.read(Path(c.row(alice['id'])['token_file']))['refresh_token']
        _move(c, url='http://127.0.0.1:9/mcp')
    # The gateway has stopped: the command takes the instance lock.
    sent = posted_tokens(monkeypatch)
    capfd.readouterr()
    await asyncio.to_thread(admin.main, ['--config', str(c.w.setup.path), 'revoke-delegation', 'alice', 'cb'])
    out = capfd.readouterr()
    assert f"revoked delegation {alice['id']}" in out.out and 'upstream changed' in out.err
    assert not [d for _, d in sent if refresh in d.values()]


async def test_ol02_concurrent_replacements_revoke_every_replaced_grant_upstream(tmp_path, monkeypatch):
    """OL-02: however replacements interleave, each replaced delegation is revoked
    upstream exactly once, with its own refresh token, and no token file is left over."""
    async with console(tmp_path) as c:
        upstream = c.w.runtime.registry.active_upstream('cb')
        revoked = []

        async def spy(self, client_id, token):
            revoked.append((client_id, token))
            await asyncio.sleep(0)
            return True

        monkeypatch.setattr(cb.ContextBridgeOAuth, 'revoke', spy)
        n = 8
        tokens = [{'access_token': f'a{i}', 'refresh_token': f'r{i}', 'expires_at': time.time() + 3600}
                  for i in range(n)]
        await asyncio.gather(*(c.w.runtime.delegations.record('alice', upstream, ['local'], f'client-{i}', t)
                               for i, t in enumerate(tokens)))
        [active] = c.active('alice')
        replaced = {f'client-{i}' for i in range(n)} - {active['oauth_client_id']}
        assert sorted(cid for cid, _ in revoked) == sorted(replaced)
        assert all(token == 'r' + cid.split('-')[1] for cid, token in revoked)
        files = {p.name for p in c.w.runtime.delegations.files.directory.glob('*.json')
                 if not p.name.startswith(('request-', 'newest-'))}
        assert files == {f"{active['id']}.json"}


async def test_ol02_a_refresh_in_flight_never_revives_a_delegation_revoked_meanwhile(tmp_path, monkeypatch):
    """OL-02: a delegation revoked while its refresh is in flight (by a path that does not
    take its lock) gets no token file back, and the grant that refresh obtained is
    revoked in ContextBridge."""
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        row = c.row(alice['id'])
        files, path = c.w.runtime.delegations.files, Path(row['token_file'])
        files.write(path, {**files.read(path), 'expires_at': 0})       # the next call refreshes first
        entered, gate = asyncio.Event(), asyncio.Event()
        real = cb.ContextBridgeOAuth.refresh

        async def slow(self, *args, **kwargs):
            entered.set()
            await gate.wait()
            return await real(self, *args, **kwargs)

        monkeypatch.setattr(cb.ContextBridgeOAuth, 'refresh', slow)
        call = asyncio.create_task(read(c.w))
        await asyncio.wait_for(entered.wait(), 30)
        assert c.w.runtime.delegations.revoke(alice['id'], 'rolled back')   # no lock taken
        gate.set()
        with pytest.raises(ToolError):
            await call
        assert not path.exists()
        assert all(g['revoked_at'] is not None for g in c.bridge_grants(row['oauth_client_id']))


async def test_ol03_an_older_approval_completing_last_never_replaces_a_newer_one(tmp_path, monkeypatch):
    """OL-03: the pair's newest request decides, whichever exchange finishes last. The
    older one, already being completed when the newer one was made, ends superseded,
    and the grant it obtained is revoked in ContextBridge."""
    async with console(tmp_path) as c:
        older = await c.link('alice')
        older_client = parse_qs(urlsplit(older['authorization_url']).query)['client_id'][0]
        entered, gate = asyncio.Event(), asyncio.Event()
        real = cb.ContextBridgeOAuth.exchange

        async def slow(self, client_id, *args, **kwargs):
            if client_id == older_client:
                entered.set()
                await gate.wait()
            return await real(self, client_id, *args, **kwargs)

        monkeypatch.setattr(cb.ContextBridgeOAuth, 'exchange', slow)
        approving = asyncio.create_task(c.w.bridge.approve(older['authorization_url']))
        await asyncio.wait_for(entered.wait(), 30)
        assert (await c.request(older['request']))['status'] == 'completing'
        newer = await c.link('alice')                                  # the older one is not waiting any more
        assert (await c.w.bridge.approve(newer['authorization_url'])).status_code == 200
        newest = (await c.entry('alice'))['delegation']
        gate.set()
        late = await approving
        assert late.status_code == 400 and 'newer link request' in late.text
        status = await c.request(older['request'])
        assert status['status'] == 'superseded' and status['reason_code'] == 'superseded'
        assert len(c.active('alice')) == 1 and (await c.entry('alice'))['delegation']['id'] == newest['id']
        assert c.row(newest['id'])['oauth_client_id'] != older_client
        assert c.bridge_grants(older_client) and all(g['revoked_at'] is not None
                                                     for g in c.bridge_grants(older_client))
        assert 'hello from the device' in await read(c.w)


async def test_ol03_an_offline_link_supersedes_hosted_requests_for_the_pair(tmp_path):
    async with console(tmp_path) as c:
        hosted = await c.link('alice')
        requests = cb.LinkRequests(c.w.runtime.delegations.files)
        upstream = c.w.runtime.registry.active_upstream('cb')
        assert requests.is_newest('alice', upstream.id, hosted['request'])
        requests.supersede_all('alice', upstream.id)
        assert not requests.is_newest('alice', upstream.id, hosted['request'])
        assert (await c.request(hosted['request']))['status'] == 'superseded'
        assert requests.is_newest('bob', upstream.id, 'anything')       # another pair: no marker, nothing newer


async def test_ol04_an_offline_link_that_cannot_be_recorded_revokes_its_grant(tmp_path, monkeypatch):
    """OL-04: the offline command, like the hosted path, never leaves the grant it just
    obtained alive in ContextBridge when recording the delegation fails."""
    from test_contextbridge import delegate
    async with console(tmp_path) as c:
        async def broken(self, *args, **kwargs):
            raise cb.DelegationError('simulated failure while recording')

        monkeypatch.setattr(cb.Delegations, 'record', broken)
        revoked = []
        real = cb.ContextBridgeOAuth.revoke

        async def spy(self, client_id, token):
            revoked.append(client_id)
            return await real(self, client_id, token)

        monkeypatch.setattr(cb.ContextBridgeOAuth, 'revoke', spy)
        with pytest.raises(cb.DelegationError, match='simulated'):
            await delegate(c.w.runtime, c.w.bridge, 'alice')
        assert not c.active('alice')
        [client_id] = revoked
        assert c.bridge_grants(client_id) and all(g['revoked_at'] is not None for g in c.bridge_grants(client_id))


async def test_the_lock_tables_keep_only_the_work_in_progress(tmp_path):
    """Locks are removed once nobody holds or waits for them, and still serialize
    whoever uses the same key at the same time."""
    async with console(tmp_path) as c:
        delegations = c.w.runtime.delegations
        await c.linked('alice')
        await c.linked('alice')                                        # a replacement
        d = (await c.entry('alice'))['delegation']
        assert (await c.post(f"/delegations/{d['id']}/check")).json()['outcome'] == 'ok'
        assert 'hello from the device' in await read(c.w)
        assert (await c.post(f"/delegations/{d['id']}/revoke")).status_code == 200
        assert delegations._locks == {} and delegations._pair_locks == {}
        order = []

        async def hold(tag):
            async with delegations.pair_lock('alice', 'upstream'):
                order.append(tag + '+')
                await asyncio.sleep(0.05)
                order.append(tag + '-')

        await asyncio.gather(*(hold(tag) for tag in 'abc'))
        assert order == ['a+', 'a-', 'b+', 'b-', 'c+', 'c-']
        assert delegations._pair_locks == {}


# -- who may act, and what is never returned --------------------------------------------------------------------

async def test_viewers_read_and_act_on_nothing(tmp_path):
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        for path in ('/delegations', '/endpoints', '/delegations/requests/' + '0' * 32):
            assert (await c.get(path, who='viewer')).status_code == 200, path
            assert (await c.get(path, who=None)).status_code == 401, path
        denied = len(c.w.runtime.registry.audit.events('admin.denied'))
        for path, body in (('/delegations', {'principal': 'alice', 'namespace': 'cb', 'devices': ['local'],
                                             'scopes': ['computer:read']}),
                           (f"/delegations/{alice['id']}/revoke", {}), (f"/delegations/{alice['id']}/check", {})):
            assert (await c.post(path, body, who='viewer')).status_code == 403, path
            assert (await c.post(path, body, who=None)).status_code == 401, path
        assert len(c.w.runtime.registry.audit.events('admin.denied')) == denied + 3
        assert len(c.active('alice')) == 1 and len(c.w.runtime.registry.audit.events('delegation.requested')) == 1


async def test_no_response_carries_a_token_a_path_a_verifier_or_a_state(tmp_path):
    async with console(tmp_path) as c:
        alice = await c.linked('alice')
        await c.post(f"/delegations/{alice['id']}/check")
        row = c.row(alice['id'])
        tokens = c.w.runtime.delegations.files.read(Path(row['token_file']))
        waiting = await c.link('bob')                                   # a request still waiting
        state = parse_qs(urlsplit(waiting['authorization_url']).query)['state'][0]
        request_file = c.w.runtime.delegations.files.directory / f"request-{waiting['request']}.json"
        verifier = json.loads(request_file.read_text())['verifier']
        secrets = {tokens['access_token'], tokens['refresh_token'], row['token_file'], verifier, state,
                   row['oauth_client_id'], str(c.w.runtime.delegations.files.directory)}
        bodies = [(await c.get(p)).text for p in ('/delegations', '/endpoints', f"/delegations/requests/{waiting['request']}",
                                                  '/audit?limit=500')]
        for body in bodies:
            for secret in secrets:
                assert secret not in body
        exported = (await c.get('/audit?limit=500')).json()['events']
        checked = [e for e in exported if e['kind'] == 'delegation.checked']
        assert checked and checked[-1]['detail'] == {'delegation': alice['id'], 'check': 'ok'}
        actions = {e['detail'].get('action') for e in exported if e['kind'] == 'admin.change'}
        assert {'delegation.link', 'delegation.check'} <= actions


# -- the endpoints -----------------------------------------------------------------------------------------------

async def test_the_endpoints_show_the_gateway_and_the_upstream_gateways_it_fronts(tmp_path):
    endpoints = Endpoints(issuer='https://acp.example.test', public=True, data_port=8790, admin_port=8791,
                          grpc_port=None, redirect_hosts=('chatgpt.com', 'claude.ai'),
                          redirect_uris=('https://staging.provider.example/rest/connections/oauth_callback',),
                          client_metadata_hosts=('www.provider.example',),
                          principal_hints=(('chatgpt.com', 'alice'),))
    async with console(tmp_path, endpoints=endpoints) as c:
        data = (await c.get('/endpoints')).json()
        assert data['public'] == {
            'origin': 'https://acp.example.test', 'public_host': True, 'mcp': 'https://acp.example.test/mcp',
            'a2a': 'https://acp.example.test/a2a', 'rest': 'https://acp.example.test/rest',
            'authorization_server_metadata': 'https://acp.example.test/.well-known/oauth-authorization-server',
            'protected_resource_metadata': 'https://acp.example.test/.well-known/oauth-protected-resource/mcp',
            'delegation_callback': 'https://acp.example.test/delegation/callback'}
        assert data['local'] == {'mcp': 'http://127.0.0.1:8790/mcp', 'management': 'http://127.0.0.1:8791/api/v1',
                                 'dashboard': 'http://127.0.0.1:8791/dashboard/', 'grpc': None}
        assert data['redirect_hosts'] == ['chatgpt.com', 'claude.ai']
        assert data['redirect_uris'] == ['https://staging.provider.example/rest/connections/oauth_callback']
        assert data['client_metadata_hosts'] == ['www.provider.example']
        assert data['principal_hints'] == [{'host': 'chatgpt.com', 'principal': 'alice'}]
        upstream = c.w.runtime.registry.active_upstream('cb')
        assert data['upstream_gateways'] == [{'namespace': 'cb', 'upstream_id': upstream.id, 'revision': 1,
                                              'kind': 'contextbridge', 'resource': c.w.bridge.resource,
                                              'active_delegations': 0}]
        linking = (await c.get('/delegations')).json()['linking']
        assert linking == {'available': True, 'local_only': False, 'reason_code': None,
                           'callback': 'https://acp.example.test/delegation/callback'}


async def test_without_listeners_the_endpoints_say_so(tmp_path):
    async with console(tmp_path, linking=False) as c:
        data = (await c.get('/endpoints')).json()
        assert data['public'] is None and set(data['local'].values()) == {None}
        assert data['upstream_gateways'][0]['namespace'] == 'cb'


# -- the dashboard, in a real browser ----------------------------------------------------------------------------

from omnilink.management import bind, serve as serve_management  # noqa: E402
from test_dashboard import Console as BrowserConsole, async_playwright, browser_test  # noqa: E402


@contextlib.asynccontextmanager
async def browsing(tmp_path, *, bridge_kwargs=None):
    """ContextBridge, OmniLink with its OAuth listener, the management API knowing the
    listener's origin (so it can start links), and a browser on the dashboard."""
    if async_playwright is None:
        pytest.fail('OMNILINK_REQUIRE_BROWSER=1 but Playwright is not installed')
    w, close = await start(tmp_path, bridge_kwargs=bridge_kwargs)
    try:
        settings = OAuthSettings(free_port())
        w.setup.tokens = {'admin': w.runtime.admins.create('root', 'admin'),
                          'viewer': w.runtime.admins.create('watcher', 'viewer')}
        port = free_port()
        server = asyncio.create_task(serve_management(w.runtime, sock=bind(port),
                                                      endpoints=Endpoints(
            issuer=settings.issuer, redirect_hosts=('chatgpt.com',),
            redirect_uris=('https://staging.provider.example/rest/connections/oauth_callback',),
            client_metadata_hosts=('www.provider.example',),
            principal_hints=(('staging.provider.example', 'alice'),))))
        base = f'http://127.0.0.1:{port}/dashboard/'
        try:
            async with httpx.AsyncClient() as http:
                for _ in range(200):
                    try:
                        await http.get(base)
                        break
                    except httpx.TransportError:
                        await asyncio.sleep(0.05)
            async with listening(w.runtime, settings), async_playwright() as pw:
                browser = await pw.chromium.launch()
                try:
                    context = await browser.new_context()
                    context.set_default_timeout(15000)
                    page = await context.new_page()
                    messages, requests = [], []
                    page.on('console', lambda m: messages.append(m.text))
                    page.on('pageerror', lambda e: messages.append(f'pageerror: {e}'))
                    page.on('request', lambda r: requests.append((r.url, r.headers)))
                    page.on('dialog', lambda d: asyncio.ensure_future(d.accept()))
                    yield w, BrowserConsole(w.setup, w.runtime, base, w.url, page, context, messages, requests)
                finally:
                    await browser.close()
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)
    finally:
        await close()


def _row(namespace, principal):
    return f'tr[data-delegation="{namespace} {principal}"]'


@browser_test
async def test_the_dashboard_links_checks_and_revokes_a_delegation(tmp_path):
    async with browsing(tmp_path) as (w, c):
        await c.sign_in(c.setup.tokens['admin'])
        await c.go('delegations')
        assert await c.page.get_attribute(_row('cb', 'alice'), 'data-state') == 'not_linked'
        await c.page.click(f"{_row('cb', 'alice')} button[data-action=link]")
        await c.page.fill('#link-devices', 'local')
        assert await c.page.is_checked('#link-form input[value="computer:read"]')
        await c.page.click('#link-form button[type=submit]')
        address = await c.page.get_attribute('#link-address', 'href')
        assert address.startswith(w.bridge.origin + '/authorize?')
        assert await c.page.get_attribute('#link-address', 'rel') == 'noopener noreferrer'
        page = await w.bridge.approve(address)                    # the owner, in ContextBridge
        assert page.status_code == 200 and 'Connected' in page.text
        # The page follows the request, then shows the delegation.
        await c.page.wait_for_selector(f"{_row('cb', 'alice')}[data-state=active]", timeout=30000)
        assert 'Linked alice' in await c.notice()
        assert 'hello from the device' in await read(w)

        await c.page.click(f"{_row('cb', 'alice')} button[data-action=check]")
        assert 'still honours it' in await c.notice()
        await c.page.wait_for_selector('main[data-ready="delegations"]')
        await c.page.click(f"{_row('cb', 'alice')} button[data-action=revoke-delegation]")
        await c.page.wait_for_selector(f"{_row('cb', 'alice')}[data-state=revoked]", timeout=30000)
        assert "Revoked alice's authorization" in await c.notice()
        assert await c.page.locator('main tr[data-history]').count() == 1
        with pytest.raises(ToolError):
            await read(w)
        body = await c.page.inner_text('body')
        assert '[object' not in body and 'access_token' not in body
        assert not [m for m in c.messages if 'pageerror' in m]


ADMINISTRATIVE = {'admin:write', 'logs:read', 'logs:security', 'registry:read', 'diagnostics:crash'}


async def _open_link_form(c):
    """Open alice's link form: every scope it offers, and whether it is ticked."""
    await c.page.click(f"{_row('cb', 'alice')} button[data-action=link]")
    boxes = await c.page.eval_on_selector_all('#link-form input[name=scope]', 'all => all.map(i => [i.value, i.checked])')
    assert len(boxes) == len(dict(boxes))                         # no scope is offered twice
    return dict(boxes)


async def _submit_link_form(c):
    """Submit the form: the approval address, and the scopes it asks ContextBridge for."""
    await c.page.click('#link-form button[type=submit]')
    address = await c.page.get_attribute('#link-address', 'href')
    return address, sorted(parse_qs(urlsplit(address).query)['scope'][0].split())


@browser_test
async def test_the_link_form_offers_the_desktop_and_browser_scopes_unticked(tmp_path):
    async with browsing(tmp_path) as (w, c):
        await c.sign_in(c.setup.tokens['admin'])
        await c.go('delegations')
        offered = await _open_link_form(c)
        assert {'desktop:observe', 'desktop:app_capture', 'desktop:consent_request', 'desktop:lock',
                'browser:observe', 'browser:act'} <= set(offered)
        assert not ADMINISTRATIVE & set(offered)                  # first requested offline only
        assert [s for s, ticked in offered.items() if ticked] == ['computer:read']
        assert await c.page.locator('#link-scopes-unknown').count() == 0               # a first link holds nothing
        await c.page.fill('#link-devices', 'local')
        # The pinned ContextBridge knows these two; it refuses to register a scope it does not know.
        for scope in ('desktop:app_capture', 'desktop:lock'):
            await c.page.check(f'#link-form input[value="{scope}"]')
        _, requested = await _submit_link_form(c)
        assert requested == ['computer:read', 'desktop:app_capture', 'desktop:lock']


@browser_test
async def test_a_relink_from_the_dashboard_keeps_a_scope_the_form_does_not_list(tmp_path):
    held = ['computer:read', 'desktop:lock', 'logs:read']
    async with browsing(tmp_path, bridge_kwargs={'allow_scopes': held}) as (w, c):
        await c.sign_in(c.setup.tokens['admin'])
        # A delegation with an administrative scope, which the form does not offer by itself.
        started = await c.page.request.post(c.base.replace('/dashboard/', '/api/v1/delegations'),
                                            headers=_auth(c.setup.tokens['admin']),
                                            data={'principal': 'alice', 'namespace': 'cb', 'devices': ['local'],
                                                  'scopes': held})
        assert started.status == 200, await started.text()
        page = await w.bridge.approve((await started.json())['authorization_url'], scopes=held)
        assert page.status_code == 200 and 'Connected' in page.text

        await c.go('delegations')
        offered = await _open_link_form(c)
        assert sorted(s for s, ticked in offered.items() if ticked) == held       # all it holds, and nothing new
        assert ADMINISTRATIVE & set(offered) == {'logs:read'}
        assert await c.page.locator('#link-scopes-unknown').count() == 0
        address, requested = await _submit_link_form(c)
        assert requested == held
        page = await w.bridge.approve(address, scopes=held)
        assert page.status_code == 200 and 'Connected' in page.text
        await c.page.wait_for_selector('main tr[data-history] >> nth=1', timeout=30000)       # the re-link is shown
        assert 'computer:read desktop:lock logs:read' in await c.page.inner_text(_row('cb', 'alice'))
        # Still the administrator's choice: a held scope can be given up.
        await _open_link_form(c)
        await c.page.uncheck('#link-form input[value="logs:read"]')
        _, requested = await _submit_link_form(c)
        assert requested == ['computer:read', 'desktop:lock']

        # Its token file damaged, what it holds is unknown: the form says so instead of dropping it silently.
        active = w.runtime.store.query_one("SELECT token_file FROM delegations WHERE state = 'active'")
        Path(active['token_file']).write_text('damaged')
        await c.go('overview')
        await c.go('delegations')
        assert await c.page.get_attribute(_row('cb', 'alice'), 'data-state') == 'broken'
        offered = await _open_link_form(c)
        assert [s for s, ticked in offered.items() if ticked] == ['computer:read']
        warning = await c.page.inner_text('#link-scopes-unknown')
        assert 'cannot tell which scopes' in warning and 'omnilink-admin delegate --scope' in warning
        assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_the_dashboard_shows_the_endpoints_and_the_upstream_gateway(tmp_path):
    async with browsing(tmp_path) as (w, c):
        await c.sign_in(c.setup.tokens['viewer'])
        await c.go('endpoints')
        text = await c.page.inner_text('main')
        assert '/delegation/callback' in text and 'Upstream gateways' in text
        assert 'chatgpt.com (any path)' in text
        assert 'www.provider.example (metadata documents' in text
        uri_row = c.page.locator('tr', has_text='https://staging.provider.example/rest/connections/oauth_callback')
        assert 'alice' in await uri_row.inner_text()
        assert await c.page.locator('tr[data-gateway="cb"]').count() == 1
        assert w.bridge.resource in await c.page.inner_text('tr[data-gateway="cb"]')
        await c.page.click('tr[data-gateway="cb"] button')         # Manage delegations →
        await c.page.wait_for_selector('main[data-ready="delegations"]')
        assert await c.page.locator('main button[data-action]').count() == 0     # a viewer acts on nothing
        assert not [m for m in c.messages if 'pageerror' in m]
