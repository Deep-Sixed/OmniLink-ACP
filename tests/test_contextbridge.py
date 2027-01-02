"""Phase 4e: ContextBridge as an independently authorized upstream.

Against a real ContextBridge (the pinned test dependency, unchanged, on loopback):
per-principal delegation through ContextBridge's own OAuth consent, the device and
scope denial matrix (OmniLink's check and ContextBridge's check, each alone and
together), the authoritative catalogue, token storage and rotation, revocation on
either side, and that no shared or privileged credential is ever used."""
import asyncio
import json
import os
import stat
import time
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError

import omnilink.contextbridge as cb
from omnilink.contextbridge import (ContextBridgeConfigError, Contracts, Delegations, TokenFiles, device_of, link,
                                    device_parameters, filter_device_listing, names_devices,
                                    load_catalogue, parse_contextbridge)
from omnilink.front import build_front

from conftest import client, serve
from contextbridge_fixture import running, needs_contextbridge
from test_front import Setup

pytestmark = needs_contextbridge

READ = 'mcp:cb/read_file'
LIST = 'mcp:cb/list_directory'
WRITE = 'mcp:cb/write_file'


async def catalogue(bridge, path: Path):
    path.write_text(json.dumps({'tools': await bridge.tools()}))
    return path


def configured(setup, bridge, catalogue_path, alice=(READ, LIST, WRITE), bob=(READ,)):
    cfg = setup.config()
    cfg['contextbridge'] = [{'namespace': 'cb', 'url': bridge.url, 'resource': bridge.resource,
                             'catalogue': str(catalogue_path), 'allow_private': ['127.0.0.1']}]
    cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + list(alice)
    cfg['clients'][1]['allow'] = list(bob)
    return cfg


async def delegate(runtime, bridge, principal, *, devices=('local',), scopes=('computer:read',),
                   approve_scopes=None, approve_devices=('local',), upstream='cb'):
    shown = asyncio.get_running_loop().create_future()
    task = asyncio.ensure_future(link(runtime.store, runtime.registry.audit, runtime.registry.active_upstream(upstream),
                                      principal, list(devices), list(scopes), show=shown.set_result, timeout=60))
    url = await asyncio.wait_for(shown, 30)
    await bridge.approve(url, scopes=approve_scopes or scopes, devices=approve_devices)
    return await asyncio.wait_for(task, 30)


class World:
    def __init__(self, setup, runtime, bridge, url):
        self.setup, self.runtime, self.bridge, self.url = setup, runtime, bridge, url

    def client(self, who='alice'):
        return client(self.url, {'alice': self.setup.alice, 'bob': self.setup.bob}[who])

    def audit(self):
        path = self.bridge.root / 'audit.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def calls(self):
        return [e for e in self.audit() if e.get('tool') or e.get('event') in ('tool_call', 'call')]


async def start(tmp_path, *, bridge_kwargs=None, upstream=None, **cfg):
    bridge_cm = running(tmp_path / 'bridge', **(bridge_kwargs or {}))
    bridge = await bridge_cm.__aenter__()
    setup = Setup(tmp_path)
    written = configured(setup, bridge, await catalogue(bridge, tmp_path / 'cb-tools.json'), **cfg)
    written['contextbridge'][0].update(upstream or {})
    setup.write(written)
    runtime_cm = setup.runtime()
    runtime = await runtime_cm.__aenter__()
    serve_cm = serve(build_front(runtime))
    url = await serve_cm.__aenter__()

    async def close():
        await serve_cm.__aexit__(None, None, None)
        await runtime_cm.__aexit__(None, None, None)
        await bridge_cm.__aexit__(None, None, None)
    return World(setup, runtime, bridge, url), close


# -- registration and the catalogue ------------------------------------------------------------------------

def test_a_contextbridge_upstream_is_an_mcp_upstream_that_requires_delegation():
    namespace, destination, ref, flags = parse_contextbridge(
        {'namespace': 'cb', 'url': 'http://127.0.0.1:8793/mcp', 'resource': 'https://mcp.example.com/mcp',
         'catalogue': '/etc/omnilink/cb-tools.json'})
    assert destination == {'transport': 'contextbridge', 'url': 'http://127.0.0.1:8793/mcp',
                           'resource': 'https://mcp.example.com/mcp', 'catalogue': '/etc/omnilink/cb-tools.json'}
    assert ref is None and flags == {'requires_delegation': True}
    base = {'namespace': 'cb', 'url': 'http://127.0.0.1:1/mcp', 'resource': 'https://x.example/mcp',
            'catalogue': '/c.json'}
    for bad, message in (({**base, 'credential': {'env': 'CB_TOKEN'}}, 'unknown ContextBridge fields'),
                         ({**base, 'catalogue': 'c.json'}, 'absolute'),
                         ({**base, 'resource': 'ftp://x/mcp'}, 'http or https'),
                         ({**base, 'url': 'http://127.0.0.1:1/mcp?t=1'}, 'query'),
                         ({k: v for k, v in base.items() if k != 'resource'}, 'resource')):
        with pytest.raises(ContextBridgeConfigError, match=message):
            parse_contextbridge(bad)


def test_the_catalogue_is_bounded_and_strict(tmp_path):
    path = tmp_path / 'tools.json'
    for body, message in (('[]', 'list of at most'), ('{"tools": [{"name": "a b"}]}', 'name matching'),
                          ('{"tools": [{"name": "a"}, {"name": "a"}]}', 'twice'), ('x', 'not JSON'),
                          ('{"tools": [{"name": "a", "inputSchema": []}]}', 'malformed')):
        path.write_text(body)
        with pytest.raises(ContextBridgeConfigError, match=message):
            load_catalogue(str(path))
    path.write_text(json.dumps({'tools': [{'name': 'read_file', 'inputSchema': {'type': 'object'}}]}))
    assert [d.name for d in load_catalogue(str(path))] == ['read_file']


def test_the_device_is_normalized_from_the_final_arguments():
    assert device_of({}) == 'local' and device_of({'device': None}) == 'local'
    assert device_of({'device': 'workstation'}) == 'workstation'
    for bad in ({'device': ''}, {'device': 3}, {'device': 'a b'}, {'device': '../x'}, 'x'):
        assert device_of(bad) is None


NO_DEVICE = json.dumps({'type': 'object', 'properties': {'job_id': {}}})
WITH_DEVICE = json.dumps({'type': 'object', 'properties': {'path': {}, 'device': {}}})
COPY = json.dumps({'type': 'object', 'properties': {'source_device': {}, 'destination_device': {}}})
BOTH = ('source_device', 'destination_device')


def test_the_parameters_that_name_a_calls_devices():
    assert device_parameters({}, NO_DEVICE) == ()                          # list_devices on a gateway
    assert device_parameters({}, WITH_DEVICE) == ('device',)               # ``local`` when absent
    assert device_parameters({'device': 'hermes'}, NO_DEVICE) == ('device',)       # named anyway: still checked
    assert device_parameters({}, COPY) == BOTH                             # a copy names two devices
    assert device_parameters({'source_device': 'hermes'}, NO_DEVICE) == ('source_device',)
    for unknown in (None, 'not json', json.dumps({'type': 'object'})):     # unknown parameters
        assert device_parameters({}, unknown) == ('device',)
        assert device_parameters({'source_device': 'x'}, unknown) == ('device', 'source_device')
    assert device_parameters('x', NO_DEVICE) == ('device',)


def test_a_call_names_its_devices_only_with_device_names():
    assert names_devices({'device': 'desktop'}, WITH_DEVICE)
    assert names_devices({'device': 'local', 'path': 'x'}, WITH_DEVICE)
    for arguments in ({}, {'device': None}, {'device': 3}, None, ['device']):
        assert not names_devices(arguments, WITH_DEVICE)
    assert not names_devices({'job_id': 'x'}, NO_DEVICE)
    assert names_devices({'source_device': 'desktop', 'destination_device': 'local'}, COPY)
    assert not names_devices({'source_device': 'desktop'}, COPY)            # the other is ``local`` by default


def ignoring_requested_devices(monkeypatch):
    """As against a ContextBridge that predates consent limited to the requested devices:
    the link names none, so the owner may approve devices OmniLink did not ask for. The
    tests using this check OmniLink's own device enforcement, whatever ContextBridge's
    consent allowed."""
    original = cb.ContextBridgeOAuth.authorize_url

    def without_devices(self, *args, devices=None, **kwargs):
        return original(self, *args, **kwargs)

    monkeypatch.setattr(cb.ContextBridgeOAuth, 'authorize_url', without_devices)


async def test_a_tool_without_a_device_is_not_refused_for_a_delegation_without_local(tmp_path, monkeypatch):
    """6b, found in production: a ContextBridge gateway has no ``local`` device, so a
    delegation names real devices only. ``list_devices`` takes no device and must
    still pass OmniLink's device check; a device-scoped call naming none is still
    ``local`` and refused, with nothing sent."""
    ignoring_requested_devices(monkeypatch)
    w, close = await start(tmp_path, alice=(READ, LIST, 'mcp:cb/list_devices'))
    try:
        await delegate(w.runtime, w.bridge, 'alice', devices=('desktop',), approve_devices=('local',))
        async with w.client() as c:
            listed = await c.call_tool('cb__list_devices', {})
            # Answered, and filtered to the delegation: ContextBridge's own device is not shown.
            assert listed.structured_content == {'devices': []}
            assert [json.loads(b.text) for b in listed.content] == [{'devices': []}]
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})              # local: not delegated
            with pytest.raises(ToolError):
                await c.call_tool('cb__list_devices', {'device': 'hermes'})           # named: still checked
    finally:
        await close()


async def test_contextbridges_error_text_is_shown_for_a_call_that_names_its_device(tmp_path, monkeypatch):
    """Where the operator allows this upstream's error text, it reaches the caller when
    the call names its device: then ContextBridge answers about that device. A call naming none can be answered with
    a choice of devices the delegation does not show, so it gets the fixed text."""
    ignoring_requested_devices(monkeypatch)
    w, close = await start(tmp_path, upstream={'error_text': True})
    try:
        await delegate(w.runtime, w.bridge, 'alice', devices=('local', 'workstation'))
        async with w.client() as c:
            with pytest.raises(ToolError, match='"message": "This client is not authorized for device .workstation.'):
                await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'workstation'})
            with pytest.raises(ToolError) as named:
                await c.call_tool('cb__read_file', {'path': 'missing.txt', 'device': 'local'})
            assert _error(named.value) == {'code': 'UPSTREAM_TOOL_ERROR', 'message': 'No such file: missing.txt'}
            with pytest.raises(ToolError, match='"message": "Upstream returned a tool error"}}$'):     # local, by default
                await c.call_tool('cb__read_file', {'path': 'missing.txt'})
    finally:
        await close()


async def test_contextbridges_error_text_is_withheld_by_default(tmp_path):
    w, close = await start(tmp_path)
    try:
        await delegate(w.runtime, w.bridge, 'alice', devices=('local',))
        async with w.client() as c:
            with pytest.raises(ToolError, match='"message": "Upstream returned a tool error"}}$'):
                await c.call_tool('cb__read_file', {'path': 'missing.txt', 'device': 'local'})
    finally:
        await close()


ROWS = [{'device': 'desktop', 'online': True, 'policy': {'readable_roots': ['/home/demo']}},
        {'device': 'hermes', 'online': True, 'policy': {'readable_roots': ['/home/x']}},
        {'device': 'workstation', 'online': False}]


def test_a_device_listing_shows_only_the_delegated_devices():
    listing = {'devices': ROWS}
    value = {'content': [{'type': 'text', 'text': json.dumps(listing)}], 'structuredContent': listing}
    out = filter_device_listing(value, ('desktop', 'workstation'))
    assert out['structuredContent'] == {'devices': [ROWS[0], ROWS[2]]}
    assert json.loads(out['content'][0]['text']) == {'devices': [ROWS[0], ROWS[2]]}
    assert 'hermes' not in json.dumps(out)
    only_text = filter_device_listing({'content': value['content']}, ('nothing',))
    assert only_text == {'content': [{'type': 'text', 'text': '{"devices":[]}'}]}


def job(source, destination):
    return {'job_id': 'j1', 'state': 'completed', 'source_device': source, 'destination_device': destination}


def answer(body):
    return {'content': [{'type': 'text', 'text': json.dumps(body)}], 'structuredContent': body}


def test_a_copy_job_shows_only_when_both_its_devices_are_delegated():
    seen = ('desktop', 'workstation')
    ours, theirs = job('desktop', 'workstation'), [job('desktop', 'hermes'), job('hermes', 'desktop')]
    out = filter_device_listing(answer({'jobs': [ours, *theirs]}), seen)
    assert out['structuredContent'] == {'jobs': [ours]} == json.loads(out['content'][0]['text'])
    assert filter_device_listing(answer({'jobs': []}), seen)['structuredContent'] == {'jobs': []}
    assert filter_device_listing(answer(ours), seen)['structuredContent'] == ours
    for hidden in theirs:
        assert filter_device_listing(answer(hidden), seen) is None
    for unknown in ({'jobs': [ours], 'gateway': 'x'}, {'jobs': [{'job_id': 'j1'}]}, {'jobs': {}},
                    {k: v for k, v in ours.items() if k != 'destination_device'}):
        assert filter_device_listing(answer(unknown), seen) is None


@pytest.mark.parametrize('value', [
    None, [], {},
    {'content': []},                                                            # nothing to check
    {'content': [{'type': 'text', 'text': 'not json'}]},
    {'content': [{'type': 'text', 'text': json.dumps({'devices': ROWS, 'gateway': 'x'})}]},   # an extra key
    {'content': [{'type': 'text', 'text': json.dumps({'devices': [{'name': 'desktop'}]})}]},   # no device field
    {'content': [{'type': 'text', 'text': json.dumps({'devices': ['desktop']})}]},
    {'content': [{'type': 'text', 'text': json.dumps(ROWS)}]},                 # not an object
    {'content': [{'type': 'image', 'data': 'x', 'mimeType': 'image/png'}]},
    {'content': [{'type': 'text', 'text': '{"devices": []}', 'annotations': {}}]},
    {'content': [{'type': 'text', 'text': '{"devices": []}'}], 'structuredContent': {'result': ROWS}},
    {'content': [{'type': 'text', 'text': '{"devices": []}'}], 'isError': False},
])
def test_an_unrecognized_listing_fails_closed(value):
    assert filter_device_listing(value, ('desktop',)) is None


async def test_a_listing_shows_a_delegated_device_and_still_fails_closed_end_to_end(tmp_path, monkeypatch):
    w, close = await start(tmp_path, alice=(READ, 'mcp:cb/list_devices'))
    try:
        await delegate(w.runtime, w.bridge, 'alice', devices=('local',), approve_devices=('local',))
        async with w.client() as c:
            listed = await c.call_tool('cb__list_devices', {})
            assert [row['device'] for row in listed.structured_content['devices']] == ['local']
        # An answer OmniLink does not recognize is never passed on.
        import omnilink.contextbridge as cb
        monkeypatch.setattr(cb, 'filter_device_listing', lambda value, devices: None)
        async with w.client() as c:
            with pytest.raises(ToolError):
                await c.call_tool('cb__list_devices', {})
    finally:
        await close()


async def test_copies_are_answered_and_both_their_devices_are_checked(tmp_path, monkeypatch):
    """Found in production: a copy names ``source_device`` and ``destination_device``, not
    ``device``, so neither was checked, and its answer was refused as an unknown listing
    although the copy had run."""
    ignoring_requested_devices(monkeypatch)
    names = ('copy_file', 'sync_folders', 'copy_status', 'copy_cancel')
    w, close = await start(tmp_path, alice=(READ, *(f'mcp:cb/{n}' for n in names)),
                           bridge_kwargs={'allow_scopes': ('computer:read', 'computer:write'), 'writable': True})
    try:
        scopes = ('computer:read', 'computer:write')
        await delegate(w.runtime, w.bridge, 'alice', scopes=scopes)
        paths = {'source_path': 'hello.txt', 'destination_path': 'copy.txt'}
        async with w.client() as c:
            done = (await c.call_tool('cb__copy_file', paths)).structured_content
            assert done['state'] == 'completed'
            assert (w.bridge.files / 'copy.txt').read_bytes() == (w.bridge.files / 'hello.txt').read_bytes()
            listed = (await c.call_tool('cb__copy_status', {})).structured_content
            assert [j['job_id'] for j in listed['jobs']] == [done['job_id']]
            one = (await c.call_tool('cb__copy_status', {'job_id': done['job_id']})).structured_content
            assert one['state'] == 'completed'
            before = len(w.audit())
            for tool in ('cb__copy_file', 'cb__sync_folders'):             # nothing reaches ContextBridge
                for named in ('source_device', 'destination_device'):
                    with pytest.raises(ToolError):
                        await c.call_tool(tool, {**paths, named: 'hermes'})
            assert len(w.audit()) == before
        # A delegation without the job's device no longer sees the job.
        await delegate(w.runtime, w.bridge, 'alice', devices=('desktop',), scopes=scopes)
        async with w.client() as c:
            assert (await c.call_tool('cb__copy_status', {})).structured_content == {'jobs': []}
            with pytest.raises(ToolError):
                await c.call_tool('cb__copy_file', paths)                  # local, by default: not delegated
    finally:
        await close()


# -- delegation and the denial matrix ------------------------------------------------------------------------------

async def test_a_delegated_call_uses_the_principals_own_contextbridge_grant(tmp_path):
    w, close = await start(tmp_path)
    try:
        # Without a delegation, OmniLink's contract denies and the tools are hidden.
        async with w.client() as c:
            assert not [t for t in await c.list_tools() if t.name.startswith('cb__')]
            with pytest.raises(ToolError, match='not permitted'):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})
        delegation_id = await delegate(w.runtime, w.bridge, 'alice')
        async with w.client() as c:
            names = {t.name for t in await c.list_tools()}
            assert {'cb__read_file', 'cb__list_directory'} <= names
            result = await c.call_tool('cb__read_file', {'path': 'hello.txt'})
            assert 'hello from the device' in json.dumps(result.structured_content or [b.model_dump() for b in
                                                                                       result.content])
        # The call carried Alice's own grant: ContextBridge holds one grant, for her client.
        grants = w.bridge.grants()
        assert len(grants) == 1
        row = w.runtime.store.query_one('SELECT * FROM delegations WHERE id = ?', (delegation_id,))
        assert row['principal_id'] == 'alice' and row['state'] == 'active'
        assert list(grants.values())[0]['client_id'] == row['oauth_client_id']
    finally:
        await close()


async def test_the_device_matrix_needs_both_omnilinks_and_contextbridges_consent(tmp_path, monkeypatch):
    ignoring_requested_devices(monkeypatch)
    w, close = await start(tmp_path)
    try:
        # OmniLink lets Alice name local and workstation; the owner approved only local in ContextBridge.
        await delegate(w.runtime, w.bridge, 'alice', devices=('local', 'workstation'))
        async with w.client() as c:
            ok = await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'local'})
            assert ok is not None
            before = len(w.audit())
            with pytest.raises(ToolError):                                    # ContextBridge refuses workstation
                await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'workstation'})
            assert len(w.audit()) > before                                   # it reached ContextBridge, which said no
            # A device OmniLink does not allow never reaches ContextBridge.
            before = len(w.audit())
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'desktop'})
            assert len(w.audit()) == before
        # Now OmniLink allows only workstation: even local, which ContextBridge allows, is refused.
        await delegate(w.runtime, w.bridge, 'alice', devices=('workstation',))
        async with w.client() as c:
            before = len(w.audit())
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})
            assert len(w.audit()) == before
    finally:
        await close()


async def test_the_scope_matrix_needs_both_omnilinks_grant_and_contextbridges(tmp_path):
    w, close = await start(tmp_path, bridge_kwargs={'allow_scopes': ('computer:read', 'computer:write'),
                                                    'writable': True})
    try:
        # Alice holds OmniLink grants for read and write; the owner approved only read in ContextBridge.
        await delegate(w.runtime, w.bridge, 'alice', scopes=('computer:read', 'computer:write'),
                       approve_scopes=('computer:read',))
        async with w.client() as c:
            assert await c.call_tool('cb__read_file', {'path': 'hello.txt'}) is not None
            with pytest.raises(ToolError):                                    # ContextBridge refuses the write
                await c.call_tool('cb__write_file', {'path': 'new.txt', 'content': 'x'})
        assert not (w.bridge.files / 'new.txt').exists()
        # Bob holds ContextBridge read (his own delegation) but only OmniLink's read grant.
        await delegate(w.runtime, w.bridge, 'bob')
        async with w.client('bob') as c:
            assert await c.call_tool('cb__read_file', {'path': 'hello.txt'}) is not None
            with pytest.raises(ToolError, match='not permitted'):            # OmniLink refuses list_directory
                await c.call_tool('cb__list_directory', {'path': '.'})
        assert len(w.bridge.grants()) == 2                                    # one grant per principal
    finally:
        await close()


# -- tokens ------------------------------------------------------------------------------------------------------------------

async def test_tokens_live_only_in_restricted_files_and_rotate_one_at_a_time(tmp_path):
    w, close = await start(tmp_path)
    try:
        delegation_id = await delegate(w.runtime, w.bridge, 'alice')
        files = TokenFiles(w.runtime.store.path)
        path = files.path_for(delegation_id)
        assert stat.S_IMODE(os.stat(files.directory).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        tokens = json.loads(path.read_text())
        dump = '\n'.join(str(tuple(r)) for t in ('delegations', 'audit_events')
                         for r in w.runtime.store.query(f'SELECT * FROM {t}'))
        assert tokens['access_token'] not in dump and tokens['refresh_token'] not in dump
        # Expired: concurrent calls refresh once (a reused rotated refresh token would
        # make ContextBridge revoke the whole grant).
        tokens['expires_at'] = time.time() - 1
        path.write_text(json.dumps(tokens))
        async with w.client() as c:
            results = await asyncio.gather(*[c.call_tool('cb__read_file', {'path': 'hello.txt'}) for _ in range(4)])
        assert all(r is not None for r in results)
        rotated = json.loads(path.read_text())
        assert rotated['refresh_token'] != tokens['refresh_token'] and rotated['expires_at'] > time.time()
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        # Group- or world-readable token files are refused.
        os.chmod(path, 0o644)
        async with w.client() as c:
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})
        os.chmod(path, 0o600)
    finally:
        await close()


# -- revocation ----------------------------------------------------------------------------------------------------------------

async def test_revocation_on_either_side_stops_new_calls(tmp_path):
    w, close = await start(tmp_path)
    try:
        delegation_id = await delegate(w.runtime, w.bridge, 'alice')
        delegations = Delegations(w.runtime.store, w.runtime.registry.audit)
        # OmniLink revokes: the contract denies, the token file is gone.
        assert delegations.revoke(delegation_id, 'administrator')
        assert not TokenFiles(w.runtime.store.path).path_for(delegation_id).exists()
        async with w.client() as c:
            with pytest.raises(ToolError, match='not permitted'):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})
        with pytest.raises(Exception):
            with w.runtime.store.transaction() as conn:               # revocation is final
                conn.execute("UPDATE delegations SET state = 'active' WHERE id = ?", (delegation_id,))
        # The owner revokes in ContextBridge: the next call is refused there and nothing runs.
        second = await delegate(w.runtime, w.bridge, 'alice')
        w.bridge.revoke_all()
        before = len(w.audit())
        async with w.client() as c:
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})
        # And at the next refresh OmniLink records the revocation itself.
        path = TokenFiles(w.runtime.store.path).path_for(second)
        tokens = json.loads(path.read_text())
        tokens['expires_at'] = time.time() - 1
        path.write_text(json.dumps(tokens))
        async with w.client() as c:
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})
        row = w.runtime.store.query_one('SELECT state, reason FROM delegations WHERE id = ?', (second,))
        assert (row['state'], row['reason']) == ('revoked', 'revoked in ContextBridge') and not path.exists()
    finally:
        await close()


async def test_a_delegation_is_bound_to_the_upstream_revision(tmp_path):
    w, close = await start(tmp_path)
    try:
        await delegate(w.runtime, w.bridge, 'alice')
        upstream = w.runtime.registry.active_upstream('cb')
        contract = Contracts(w.runtime.store).get((upstream.id, upstream.revision))
        assert contract.permits('alice', READ) and not contract.permits('bob', READ)
        assert Contracts(w.runtime.store).get((upstream.id, upstream.revision + 1)) is None
        # A changed destination is a new revision: the delegation no longer permits.
        cfg = json.loads(w.setup.path.read_text())
        cfg['contextbridge'][0]['resource'] = w.bridge.origin + '/mcp/'
        w.setup.write(cfg)
        from test_front import until
        await until(lambda: w.runtime.registry.active_upstream('cb').revision != upstream.revision)
        changed = w.runtime.registry.active_upstream('cb')
        assert not Contracts(w.runtime.store).get((changed.id, changed.revision)).permits('alice', READ)
    finally:
        await close()


def test_no_privileged_or_shared_credential_is_configurable():
    # A ContextBridge upstream has no credential field at all: ContextBridge's local
    # token (every device) can never be configured, and every call carries its
    # caller's own delegated token.
    with pytest.raises(ContextBridgeConfigError):
        parse_contextbridge({'namespace': 'cb', 'url': 'http://127.0.0.1:1/mcp', 'resource': 'http://127.0.0.1:1/mcp',
                             'catalogue': '/c.json', 'credential': {'env': 'CONTEXTBRIDGE_COMPUTER_TOKEN'}})




async def test_the_offline_admin_commands_list_and_revoke_delegations(tmp_path, capfd):
    from omnilink import admin
    from omnilink.contextbridge import ContextBridgeOAuth, GrantRevoked
    from omnilink.core.store import Store
    async with running(tmp_path / 'bridge') as bridge:
        setup = Setup(tmp_path)
        setup.write(configured(setup, bridge, await catalogue(bridge, tmp_path / 'cb-tools.json')))
        async with setup.runtime() as runtime:
            delegation_id = await delegate(runtime, bridge, 'alice')
            delegation = Delegations(runtime.store, runtime.registry.audit).active(
                'alice', runtime.registry.active_upstream('cb').id)
            refresh_token = json.loads(Path(delegation.token_file).read_text())['refresh_token']
        capfd.readouterr()
        # OmniLink is stopped: the commands take the instance lock.
        await asyncio.to_thread(admin.main, ['--config', str(setup.path), 'delegations'])
        listed = capfd.readouterr().out
        assert delegation_id in listed and 'principal=alice' in listed and 'devices=local' in listed
        assert refresh_token not in listed
        await asyncio.to_thread(admin.main, ['--config', str(setup.path), 'revoke-delegation', 'alice', 'cb'])
        assert f'revoked delegation {delegation_id}' in capfd.readouterr().out
        store = Store(setup.database)
        try:
            assert store.query_one('SELECT state FROM delegations WHERE id = ?', (delegation_id,))['state'] == 'revoked'
        finally:
            store.close()
        assert not Path(delegation.token_file).exists()
        # ContextBridge was asked to revoke the token too: it no longer refreshes.
        _, destination, _, _ = parse_contextbridge({'namespace': 'cb', 'url': bridge.url, 'resource': bridge.resource,
                                                    'catalogue': '/x.json'})
        with pytest.raises(GrantRevoked):
            await ContextBridgeOAuth(destination, ('127.0.0.1',)).refresh(delegation.oauth_client_id, refresh_token)


async def test_a_delegation_change_reaches_cached_listings_at_once(tmp_path):
    """Delegations decide visibility (the contract), so creating or revoking one
    moves the policy revision: a cached listing (5b) never shows tools a revoked
    delegation no longer covers, nor hides ones a new delegation does."""
    w, close = await start(tmp_path)
    try:
        async with w.client() as c:
            assert not [t for t in await c.list_tools() if t.name.startswith('cb__')]       # cached without
        delegation_id = await delegate(w.runtime, w.bridge, 'alice')
        async with w.client() as c:
            assert [t for t in await c.list_tools() if t.name.startswith('cb__')]           # shown at once
        Delegations(w.runtime.store, w.runtime.registry.audit).revoke(delegation_id, 'administrator')
        async with w.client() as c:
            assert not [t for t in await c.list_tools() if t.name.startswith('cb__')]       # hidden at once
    finally:
        await close()


def _error(exc: ToolError) -> dict:
    return json.loads(str(exc))['error']


async def test_an_unknown_device_is_a_coded_error_and_nothing_is_sent(tmp_path, monkeypatch):
    """A device that does not exist, or is
    not in the caller's delegation, is refused by OmniLink before anything reaches
    ContextBridge. The caller is told so with a stable code, not the generic
    "Upstream invocation failed", and the two cases read the same."""
    ignoring_requested_devices(monkeypatch)
    w, close = await start(tmp_path)
    try:
        await delegate(w.runtime, w.bridge, 'alice', devices=('local', 'workstation'))
        async with w.client() as c:
            before = len(w.audit())
            for device in ('no-such-device', 'laptop'):          # unknown; known but not delegated
                with pytest.raises(ToolError) as caught:
                    await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': device})
                error = _error(caught.value)
                assert error['code'] == 'DEVICE_NOT_AVAILABLE'
                assert 'nothing was sent' in error['message'] and device not in error['message']
            assert len(w.audit()) == before                                  # ContextBridge saw nothing
            # ContextBridge's own refusal reached it, and is a tool error, not a device error.
            with pytest.raises(ToolError) as caught:
                await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'workstation'})
            assert _error(caught.value)['code'] == 'UPSTREAM_TOOL_ERROR'
    finally:
        await close()


async def test_a_second_upstream_on_one_contextbridge_is_linked_and_revoked_on_its_own(tmp_path):
    """ContextBridge replaces a connection when one of the same name is approved, so a
    further upstream's connection has the namespace in its name. Two of the same name
    would end the principal's access through the first."""
    async with running(tmp_path / 'bridge') as bridge:
        setup = Setup(tmp_path)
        cfg = configured(setup, bridge, await catalogue(bridge, tmp_path / 'cb-tools.json'),
                         alice=(READ, READ.replace('mcp:cb/', 'mcp:second/')))
        cfg['contextbridge'].append({**cfg['contextbridge'][0], 'namespace': 'second'})
        setup.write(cfg)
        async with setup.runtime() as runtime, serve(build_front(runtime)) as url:
            async def works(namespace):
                async with client(url, setup.alice) as c:
                    try:
                        return bool(await c.call_tool(f'{namespace}__read_file', {'path': 'hello.txt'}))
                    except ToolError:
                        return False

            first = await delegate(runtime, bridge, 'alice')
            second = await delegate(runtime, bridge, 'alice', upstream='second')
            assert await works('cb') and await works('second')
            state = json.loads((bridge.secret_dir / 'oauth.json').read_text())
            assert {c['client_name'] for c in state['clients'].values()} == {'OmniLink for alice',
                                                                             'OmniLink for alice (second)'}
            delegations = Delegations(runtime.store, runtime.registry.audit)
            assert delegations.revoke(second, 'administrator')
            assert await works('cb') and not await works('second')
            await delegate(runtime, bridge, 'alice', upstream='second')
            assert delegations.revoke(first, 'administrator')
            assert not await works('cb') and await works('second')
