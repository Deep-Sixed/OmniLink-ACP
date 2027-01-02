"""Phase 3a-3a: the MCP back-end adapter, the JSON-to-SQLite configuration sync and
the single-instance lock. The gateway itself is unchanged until 3a-3b."""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from omnilink.auth import ConfigError, hash_token, new_token
from omnilink.config_sync import SyncState, parse_config, sync, sync_file
from omnilink.core.adapter import Limits, Status
from omnilink.core.dispatch import Denied, Dispatcher
from omnilink.core.lock import InstanceLock
from omnilink.core.model import canonical_json
from omnilink.core.policy import Evaluator
from omnilink.core.registry import Registry
from omnilink.core.store import Store, StoreError
from omnilink.mcp_backend import MCPAdapter, ServerConfigError, descriptor, parse_server, shows_error_text
from omnilink.upstream import UpstreamError

from conftest import UPSTREAM_PYTHON

MOCK = str(Path(__file__).with_name('mock_upstream.py'))
ALICE, BOB = new_token(), new_token()


def config(allow_alice=('mcp:mock/echo',), allow_bob=(), **server_extra):
    server = {'namespace': 'mock', 'transport': 'stdio', 'sandbox': False, 'command': UPSTREAM_PYTHON, 'args': [MOCK]}
    server.update(server_extra)
    return {'servers': [server],
            'clients': [{'id': 'alice', 'token_sha256': hash_token(ALICE), 'allow': list(allow_alice)},
                        {'id': 'bob', 'token_sha256': hash_token(BOB), 'allow': list(allow_bob)}]}


class World:
    def __init__(self, path):
        self.store = Store(path)
        self.reg = Registry(self.store)
        self.adapter = MCPAdapter(cleanup_timeout=1.0)
        self.evaluator = Evaluator(self.reg)
        self.dispatcher = Dispatcher(self.evaluator, {'mcp': self.adapter},
                                     limits=Limits(cancel_timeout=2, abandon_grace=4, default_deadline=30))

    def grants(self, principal, state='active'):
        return sorted((g.target_kind, g.target) for g in self.reg.grants_for([('principal', principal)], state=state))


@pytest.fixture
async def world(tmp_path):
    w = World(tmp_path / 'omnilink.db')
    report = await sync(w.reg, config(), w.adapter)
    assert report.catalogues_refreshed == ['mock'] and not report.discovery_failed
    yield w
    w.store.close()


# -- configuration parsing ------------------------------------------------------------------------

def test_servers_are_stored_as_destination_credential_reference_and_flags():
    namespace, destination, credential_ref, flags = parse_server({
        'namespace': 'docs', 'transport': 'http', 'url': 'https://docs.example/mcp',
        'credential': {'env': 'DOCS_TOKEN'}, 'allow_private': ['127.0.0.1']})
    assert (namespace, destination, flags) == ('docs', {'transport': 'http', 'url': 'https://docs.example/mcp'},
                                               {'allow_private': ['127.0.0.1/32']})
    assert credential_ref == canonical_json({'env': 'DOCS_TOKEN'})          # a reference, never a value
    _, destination, credential_ref, flags = parse_server(
        {'namespace': 'local', 'transport': 'stdio', 'sandbox': False, 'command': UPSTREAM_PYTHON, 'args': [MOCK], 'env': {'B': '2', 'A': '1'}})
    assert destination['env'] == {'A': '1', 'B': '2'} and credential_ref is None and flags == {}


@pytest.mark.parametrize('server, message', [
    ({'namespace': 'x', 'transport': 'ftp'}, 'Unsupported transport'),
    ({'namespace': 'x', 'transport': 'http', 'url': 'https://x.example', 'allow_private': 'yes'}, 'allow_private'),
    ({'namespace': 'x', 'transport': 'http', 'url': 'file:///etc/passwd'}, 'http or https'),
    ({'namespace': 'x', 'transport': 'http', 'url': 'https://x.example', 'credential': {'value': 's3cret'}}, 'unknown'),
    ({'namespace': 'x', 'transport': 'stdio', 'sandbox': False, 'command': 'python'}, 'absolute path'),
    ({'namespace': 1, 'transport': 'stdio'}, 'namespace'),
    # Unknown fields are refused, never dropped. A misspelled credential
    # would otherwise leave the upstream called with no credential at all.
    ({'namespace': 'x', 'transport': 'http', 'url': 'https://x.example', 'credentail': {'env': 'X'}},
     r"unknown http server fields \['credentail'\]"),
    ({'namespace': 'x', 'transport': 'http', 'url': 'https://x.example', 'credential_mode': 'principal',
      'principal_credential': 'static', 'catalogue': '/etc/qg.json'}, 'principal_credential'),
    ({'namespace': 'x', 'transport': 'stdio', 'sandbox': False, 'command': '/bin/true', 'url': 'https://x'},
     r"unknown stdio server fields \['url'\]"),
    # The more specific messages still come first.
    ({'namespace': 'x', 'transport': 'stdio', 'command': '/bin/true', 'tls': {}}, 'tls applies to http'),
    ({'namespace': 'x', 'transport': 'stdio', 'command': '/bin/true', 'catalogue': '/x'}, 'http servers only'),
    ({'namespace': 'x', 'transport': 'http', 'url': 'https://x.example', 'error_text': 'yes'}, 'error_text'),
])
def test_invalid_servers_are_refused(server, message):
    with pytest.raises((ServerConfigError, UpstreamError), match=message):
        parse_server(server)


def test_every_documented_server_field_is_accepted():
    from omnilink.mcp_backend import SERVER_FIELDS
    http = {'namespace': 'x', 'transport': 'http', 'url': 'https://x.example', 'credential_mode': 'principal',
            'catalogue': '/etc/x.json', 'allow_private': [], 'tls': {}, 'error_text': False}
    assert set(http) | {'credential'} == SERVER_FIELDS['http']
    parse_server(http)
    stdio = {'namespace': 'x', 'transport': 'stdio', 'command': '/bin/true', 'args': [], 'env': {}, 'pass_env': [],
             'cwd': '/', 'sandbox': False, 'error_text': True}
    assert set(stdio) == SERVER_FIELDS['stdio']
    parse_server(stdio)


@pytest.mark.parametrize('mutate, message', [
    (lambda c: c.update(allow_tools=['x']), 'allow_tools'),
    (lambda c: c['servers'].append(dict(c['servers'][0])), 'duplicate namespace'),
    (lambda c: c['clients'][0].update(allow=['not an id']), 'alice'),
    (lambda c: c['servers'][0].update(transport='ftp'), 'Unsupported'),
    (lambda c: c['servers'][0].update(namespace='Bad NS'), 'namespace'),
    (lambda c: c['servers'][0].update(args='--flag'), 'args'),
    (lambda c: c['servers'][0].update(pass_env=('HOME',)), 'pass_env'),
    (lambda c: c['servers'][0].update(enviroment={'A': 'b'}), 'enviroment'),
    (lambda c: c.update(client=[]), r"unknown top-level fields \['client'\]"),
])
def test_an_invalid_file_is_refused_before_anything_is_written(tmp_path, mutate, message):
    store = Store(tmp_path / 'x.db')
    reg = Registry(store)
    bad = config()
    mutate(bad)
    with pytest.raises(ConfigError, match=message):
        asyncio.run(sync(reg, bad, MCPAdapter(), discover=False))
    assert reg.principal_ids() == [] and reg.policy_revision() == 1
    store.close()


# -- the adapter through the dispatcher ---------------------------------------------------------------

async def test_a_tool_call_runs_through_the_core(world):
    result = await world.dispatcher.call('alice', 'mcp:mock/echo', {'value': 'round trip'})
    assert result.status == Status.COMPLETED
    assert result.value['content'][0] == {'type': 'text', 'text': 'round trip'}
    with pytest.raises(Denied, match='no upstream access'):
        await world.dispatcher.call('bob', 'mcp:mock/echo', {'value': 'x'})
    with pytest.raises(Denied, match='do not match'):
        await world.dispatcher.call('alice', 'mcp:mock/echo', {'value': 7})     # schema from the upstream


async def test_tool_errors_keep_their_status_and_pass_on_their_text(world):
    await sync(world.reg, config(allow_alice=('mcp:mock/echo', 'mcp:mock/fail')), world.adapter)
    result = await world.dispatcher.call('alice', 'mcp:mock/fail', {})
    assert result.status == Status.FAILED
    assert (result.error.protocol, result.error.code, result.error.message) == \
        ('mcp', 'tool_error', "Error calling tool 'fail': mock failure")


STDIO = {'transport': 'stdio', 'sandbox': False, 'command': UPSTREAM_PYTHON, 'args': [MOCK]}
HTTP = {'transport': 'http', 'url': 'https://x.example/mcp'}


@pytest.mark.parametrize('server, shown', [
    (HTTP, True), (STDIO, True),
    ({**HTTP, 'credential': {'env': 'X_TOKEN'}}, False),
    ({**HTTP, 'credential_mode': 'principal', 'catalogue': '/c.json'}, False),
    ({**HTTP, 'url': 'https://x.example/mcp?key=abc'}, False),
    ({**STDIO, 'env': {'API_KEY': 'abc'}}, False),
    ({**STDIO, 'pass_env': ['API_KEY']}, False),
])
def test_only_an_upstream_given_no_credential_shows_its_error_text_by_default(server, shown):
    _, destination, ref, flags = parse_server({'namespace': 'x', **server})
    assert 'error_text' not in flags                       # an existing upstream keeps its revision
    assert shows_error_text(destination, ref, flags) is shown
    for chosen in (True, False):
        _, destination, ref, flags = parse_server({'namespace': 'x', **server, 'error_text': chosen})
        assert flags['error_text'] is chosen and shows_error_text(destination, ref, flags) is chosen


@pytest.mark.parametrize('extra, message', [
    ({}, ''), ({'error_text': True}, "Error calling tool 'fail': mock failure")])
async def test_the_error_text_of_an_upstream_given_a_credential_is_withheld_unless_allowed(tmp_path, extra, message):
    w = World(tmp_path / 'omnilink.db')
    try:
        await sync(w.reg, config(allow_alice=('mcp:mock/fail',), env={'PROBE': 'secret-value'}, **extra), w.adapter)
        result = await w.dispatcher.call('alice', 'mcp:mock/fail', {})
        assert (result.status, result.error.code, result.error.message) == (Status.FAILED, 'tool_error', message)
    finally:
        w.store.close()


async def test_a_tool_errors_text_is_its_text_blocks_bounded_by_the_core(world, monkeypatch):
    from mcp.types import CallToolResult, ImageContent, TextContent
    target_transport = world.adapter.transport(world.dispatcher.resolve(
        world.reg.binding_for('capability', 'mcp:mock/echo'), 'mcp:mock/echo')[0])
    answers = iter([
        [TextContent(type='text', text='first\nline\x00'), ImageContent(type='image', data='aW1n', mimeType='image/png'),
         TextContent(type='text', text='x' * 5000)],
        [ImageContent(type='image', data='aW1n', mimeType='image/png')],
        [],
    ])

    async def answer(self, name, arguments, report=None, input_schema=None):
        return CallToolResult(content=next(answers), isError=True)

    monkeypatch.setattr(type(target_transport), 'invoke', answer)
    long = (await world.dispatcher.call('alice', 'mcp:mock/echo', {'value': 'x'})).error
    assert (long.protocol, long.code) == ('mcp', 'tool_error')
    assert long.message.startswith('first line  xxx')            # control characters become spaces
    assert len(long.message) == Limits().max_status_message and 'aW1n' not in long.message
    for _ in range(2):                                               # nothing to show: no message
        empty = (await world.dispatcher.call('alice', 'mcp:mock/echo', {'value': 'x'})).error
        assert (empty.code, empty.message) == ('tool_error', '')


def test_only_a_bounded_amount_of_a_tool_errors_text_is_read():
    from mcp.types import TextContent
    from omnilink.mcp_backend import MAX_ERROR_TEXT, tool_error_text
    blocks = [TextContent(type='text', text=c * MAX_ERROR_TEXT) for c in 'abc']
    text = tool_error_text(blocks)
    assert text == 'a' * MAX_ERROR_TEXT
    assert tool_error_text([TextContent(type='text', text=' one '), TextContent(type='text', text=''),
                            TextContent(type='text', text='two ')]) == 'one  two'
    assert tool_error_text(None) == tool_error_text([]) == ''


async def test_refused_destinations_and_missing_credentials_are_not_sent(tmp_path):
    w = World(tmp_path / 'x.db')
    for server in ({'transport': 'http', 'url': 'http://169.254.169.254/mcp'},
                   {'transport': 'http', 'url': 'https://example.invalid/mcp', 'credential': {'env': 'OMNILINK_MISSING_TOKEN'}}):
        cfg = config()
        cfg['servers'] = [{'namespace': 'mock', **server}]
        report = await sync(w.reg, cfg, w.adapter)
        assert report.discovery_failed and report.discovery_failed[0][0] == 'mock'
    w.store.close()


async def test_upstream_errors_before_sending_are_not_sent(world, monkeypatch):
    target_transport = world.adapter.transport(world.dispatcher.resolve(
        world.reg.binding_for('capability', 'mcp:mock/echo'), 'mcp:mock/echo')[0])

    async def refuse(*args, **kwargs):
        raise UpstreamError('upstream destination refused')

    monkeypatch.setattr(type(target_transport), 'invoke', refuse)
    result = await world.dispatcher.call('alice', 'mcp:mock/echo', {'value': 'x'})
    assert (result.status, result.reason, result.error.code) == (Status.FAILED, 'not_sent', 'upstream_unavailable')


async def cut_off_while_running(world, tmp_path):
    """The result of a call whose deadline passes while its tool runs, and the marker. The
    deadline also covers starting the upstream. If it passes before the call is sent,
    "confirmed" is right (nothing began), so on a slow runner allow longer."""
    for allowed in (3, 10, 25):
        marker = tmp_path / f'call-{allowed}'
        result = await world.dispatcher.call('alice', 'mcp:mock/wait', {'marker': str(marker)},
                                             deadline=time.monotonic() + allowed)
        if marker.with_suffix('.started').exists():
            break
        assert 'cancellation confirmed' in result.reason
    return result, marker


async def test_cancellation_reaches_the_upstream_and_is_recorded_as_sent(world, tmp_path):
    await sync(world.reg, config(allow_alice=('mcp:mock/echo', 'mcp:mock/wait')), world.adapter)
    result, marker = await cut_off_while_running(world, tmp_path)
    assert result.status == Status.UNCERTAIN
    assert 'cancellation sent' in result.reason
    assert marker.with_suffix('.started').exists() and not marker.with_suffix('.completed').exists()
    assert world.dispatcher.abandoned == 0


def test_descriptors_carry_everything_the_revision_must_cover():
    from mcp.types import Tool, ToolAnnotations
    tool = Tool(name='t', description='d', inputSchema={'type': 'object'}, outputSchema={'type': 'object'},
                annotations=ToolAnnotations(destructiveHint=True))
    d = descriptor(tool)
    assert d.output_schema == {'type': 'object', 'required': ['structuredContent'],
                               'properties': {'structuredContent': {'type': 'object'}}}
    assert d.annotations == {'destructiveHint': True}
    changed = descriptor(Tool(name='t', description='d', inputSchema={'type': 'object'}, outputSchema={'type': 'object'},
                              annotations=ToolAnnotations(destructiveHint=False)))
    assert changed.revision() != d.revision()


# -- configuration sync ------------------------------------------------------------------------------

async def test_initial_import_grants_exactly_the_file(world):
    assert world.reg.principal_ids() == ['alice', 'bob']
    assert world.grants('alice') == [('capability', 'mcp:mock/echo'), ('upstream', 'mock')]
    assert world.grants('bob') == []
    assert world.reg.get_principal('alice')['token_sha256'] == hash_token(ALICE)
    assert sorted(world.evaluator.visible('alice')) == ['mcp:mock/echo']


async def test_sync_is_idempotent(world):
    revision = world.reg.policy_revision()
    report = await sync(world.reg, config(), world.adapter)
    assert report.grants_created == [] and report.grants_revoked == [] and report.upstreams_changed == []
    # The identical catalogue is a new snapshot but keeps every activation.
    assert world.reg.policy_revision() == revision + 1
    assert world.grants('alice') == [('capability', 'mcp:mock/echo'), ('upstream', 'mock')]


async def test_editing_the_file_adds_and_revokes_grants(world):
    report = await sync(world.reg, config(allow_alice=('mcp:mock/fail',), allow_bob=('mcp:mock/echo',)), world.adapter)
    assert ('alice', 'mcp:mock/echo') in report.grants_revoked
    assert world.grants('alice') == [('capability', 'mcp:mock/fail'), ('upstream', 'mock')]
    assert world.grants('bob') == [('capability', 'mcp:mock/echo'), ('upstream', 'mock')]
    await sync(world.reg, config(allow_alice=()), world.adapter)
    assert world.grants('alice') == []                       # upstream access goes with the last grant


async def test_revoking_removing_rotating_and_expiring_clients(world):
    cfg = config()
    cfg['clients'][0]['revoked'] = True
    report = await sync(world.reg, cfg, world.adapter)
    assert report.principals_disabled == ['alice'] and world.grants('alice') == []
    assert not world.reg.principal_active('alice')
    rotated = new_token()
    cfg = config()
    cfg['clients'][0]['token_sha256'] = hash_token(rotated)
    cfg['clients'][0]['expires'] = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    report = await sync(world.reg, cfg, world.adapter)
    assert report.principals_enabled == ['alice'] and report.principals_updated == ['alice']
    row = world.reg.get_principal('alice')
    assert row['token_sha256'] == hash_token(rotated) and row['expires_at']
    cfg['clients'] = cfg['clients'][:1]
    report = await sync(world.reg, cfg, world.adapter)
    assert report.principals_disabled == ['bob'] and not world.reg.principal_active('bob')


async def test_a_changed_upstream_is_never_reapproved_by_a_sync(world):
    changed = config(env={'PROBE': 'changed'})                  # a material destination change
    report = await sync(world.reg, changed, world.adapter)
    assert report.upstreams_changed == ['mock']
    assert world.grants('alice') == []
    assert world.grants('alice', 'suspended') == [('capability', 'mcp:mock/echo'), ('upstream', 'mock')]
    assert report.grants_suspended == [('alice', 'mcp:mock/echo')]
    with pytest.raises(Denied):
        await world.dispatcher.call('alice', 'mcp:mock/echo', {'value': 'x'})
    report = await sync(world.reg, changed, world.adapter)        # reloading changes nothing
    assert report.grants_created == [] and world.grants('alice') == []


async def test_capabilities_not_yet_discovered_are_pending(world):
    report = await sync(world.reg, config(allow_alice=('mcp:mock/echo', 'mcp:mock/later', 'a2a:mock/echo')),
                        world.adapter)
    assert report.grants_pending == [('alice', 'a2a:mock/echo'), ('alice', 'mcp:mock/later')]
    assert world.grants('alice') == [('capability', 'mcp:mock/echo'), ('upstream', 'mock')]


async def test_removing_a_server_deletes_its_upstream(world):
    cfg = config()
    cfg['servers'] = []
    report = await sync(world.reg, cfg, world.adapter)
    assert report.upstreams_deleted == ['mock']
    assert world.reg.active_upstream('mock') is None
    assert world.grants('alice', 'suspended') == [('capability', 'mcp:mock/echo'), ('upstream', 'mock')]


async def test_a_failed_discovery_keeps_the_previous_catalogue(world, monkeypatch):
    async def broken(self, target):
        raise RuntimeError('down')
    monkeypatch.setattr(MCPAdapter, 'discover', broken)
    report = await sync(world.reg, config(), world.adapter)
    assert report.discovery_failed == [('mock', 'RuntimeError')]
    assert world.evaluator.decide('alice', 'mcp:mock/echo').allowed


# -- single instance ---------------------------------------------------------------------------------

def test_only_one_process_may_serve_a_database(tmp_path):
    database = tmp_path / 'omnilink.db'
    with InstanceLock(database) as first:
        assert first.held and os.stat(first.path).st_mode & 0o077 == 0
        with pytest.raises(StoreError, match='another OmniLink instance'):
            InstanceLock(database).acquire()
    with InstanceLock(database) as again:                 # released on exit
        assert again.held
    assert not again.held


def test_the_lock_is_released_when_the_process_dies(tmp_path):
    import subprocess
    database = tmp_path / 'omnilink.db'
    code = ("import sys, time; from omnilink.core.lock import InstanceLock; "
            f"InstanceLock({str(database)!r}).acquire(); print('locked', flush=True); time.sleep(30)")
    child = subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == 'locked'
        with pytest.raises(StoreError):
            InstanceLock(database).acquire()
    finally:
        child.kill()
        child.wait(timeout=10)
    with InstanceLock(database):
        pass


# -- ChatGPT review of c5b345e ---------------------------------------------------------------------

async def test_a_failed_sync_keeps_its_restrictions_and_grants_nothing(world):
    world.reg.add_principal('carol', hash_token(ALICE.upper()))   # holds the hash the file will give alice
    cfg = config()
    cfg['clients'] = [{'id': 'bob', 'token_sha256': hash_token(BOB), 'allow': [], 'revoked': True},
                      {'id': 'alice', 'token_sha256': hash_token(ALICE.upper()), 'allow': ['mcp:mock/echo']},
                      {'id': 'carol', 'token_sha256': hash_token(ALICE.upper()), 'allow': []}]
    state = SyncState()
    with pytest.raises(ConfigError):                               # caught by validation: shared hash
        await sync(world.reg, cfg, world.adapter, state=state)
    assert not state.ready and 'invalid configuration' in state.last_error
    cfg['clients'] = cfg['clients'][:2]                           # valid file, conflicting with the registry
    with pytest.raises(Exception):
        await sync(world.reg, cfg, world.adapter, state=state)
    assert not state.ready and 'sync failed' in state.last_error
    # The restrictions (phase 1) stay; nothing that adds authority (phase 2) was applied.
    assert not world.reg.principal_active('bob')
    assert world.reg.get_principal('alice')['token_sha256'] is None   # the old token stopped, the new one never started
    await sync(world.reg, config(), world.adapter, state=state)
    assert state.ready and state.last_error is None


async def _change_upstream(world):
    await sync(world.reg, config(env={'PROBE': 'changed'}), world.adapter)


def _no_alice():
    cfg = config()
    cfg['clients'] = cfg['clients'][1:]
    return cfg


@pytest.mark.parametrize('sequence', ['suspended_then_removed', 'removed_then_changed',
                                      'disabled_then_changed', 'namespace_replaced'])
async def test_review_is_never_bypassed_through_the_file(world, sequence):
    changed = config(env={'PROBE': 'changed'})
    if sequence == 'suspended_then_removed':
        await sync(world.reg, changed, world.adapter)
        no_alice = _no_alice()
        no_alice['servers'] = changed['servers']
        await sync(world.reg, no_alice, world.adapter)
    elif sequence == 'removed_then_changed':
        await sync(world.reg, _no_alice(), world.adapter)
        no_alice = _no_alice()
        no_alice['servers'] = changed['servers']
        await sync(world.reg, no_alice, world.adapter)
    elif sequence == 'disabled_then_changed':
        disabled = config(env={'PROBE': 'changed'})
        disabled['clients'][0]['revoked'] = True
        await sync(world.reg, disabled, world.adapter)
    else:
        empty = config()
        empty['servers'] = []
        await sync(world.reg, empty, world.adapter)               # the namespace is deleted
    report = await sync(world.reg, changed if sequence != 'namespace_replaced' else config(), world.adapter)
    assert report.grants_created == []
    # Reported for review either way: as still suspended, or as needing approval.
    assert ('alice', 'mcp:mock/echo') in report.grants_needing_approval + report.grants_suspended
    assert world.grants('alice') == []
    assert not world.evaluator.decide('alice', 'mcp:mock/echo').allowed


async def test_an_unchanged_target_can_be_granted_again(world):
    await sync(world.reg, config(allow_alice=()), world.adapter)  # removed from the file
    report = await sync(world.reg, config(), world.adapter)       # added back; nothing changed meanwhile
    assert report.grants_created == [('alice', 'mcp:mock/echo')] and not report.grants_needing_approval
    assert world.evaluator.decide('alice', 'mcp:mock/echo').allowed


async def test_discovery_needs_its_audit_record_first(world, monkeypatch):
    calls = []

    async def discover(self, target):
        calls.append(target.namespace)
        return []

    monkeypatch.setattr(MCPAdapter, 'discover', discover)
    world.store._conn.execute("CREATE TEMP TRIGGER no_intent BEFORE INSERT ON main.audit_events"
                              " WHEN NEW.kind = 'upstream.discovery_intent' BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    report = await sync(world.reg, config(), world.adapter)
    assert calls == [] and report.discovery_failed == [('mock', 'audit unavailable')]
    assert world.evaluator.decide('alice', 'mcp:mock/echo').allowed        # previous catalogue kept
    world.store._conn.execute('DROP TRIGGER no_intent')
    await sync(world.reg, config(), world.adapter)
    assert calls == ['mock']
    assert world.reg.audit.events('upstream.discovery_intent')


async def test_concurrent_syncs_are_serialized(world, monkeypatch):
    active, peak = [0], [0]
    real = MCPAdapter.discover

    async def slow(self, target):
        active[0] += 1
        peak[0] = max(peak[0], active[0])
        await asyncio.sleep(0.05)
        try:
            return await real(self, target)
        finally:
            active[0] -= 1

    monkeypatch.setattr(MCPAdapter, 'discover', slow)
    await asyncio.gather(sync(world.reg, config(), world.adapter),
                         sync(world.reg, config(allow_bob=('mcp:mock/echo',)), world.adapter))
    assert peak[0] == 1


@pytest.mark.parametrize('report, expected', [
    (None, 'unsupported'),                                            # nothing in flight
    ({'stage': 'dispatched'}, 'unconfirmed'),                        # never reported cancellation
    ({'stage': 'session', 'cancelled': 'yes'}, 'confirmed'),         # before the tool request
    ({'stage': 'preflight', 'cancelled': 'yes'}, 'confirmed'),
    ({'stage': 'dispatched', 'cancelled': 'yes', 'cancel': 'sent'}, 'sent'),
    ({'stage': 'dispatched', 'cancelled': 'yes', 'cancel': 'failed'}, 'unconfirmed'),
    ({'stage': 'dispatched', 'cancelled': 'yes', 'cancel': 'unconfirmed'}, 'unconfirmed'),
])
async def test_cancellation_outcomes_follow_what_the_transport_achieved(report, expected):
    adapter = MCPAdapter()
    if report is not None:
        adapter._calls['r1'] = report
    assert str(await adapter.cancel(None, 'r1')) == expected


async def test_a_failed_cancellation_notice_is_unconfirmed(world, monkeypatch, tmp_path):
    from omnilink.transports import ClientAdapter
    await sync(world.reg, config(allow_alice=('mcp:mock/echo', 'mcp:mock/wait')), world.adapter)

    async def failing(self, client, name):
        return 'failed'

    monkeypatch.setattr(ClientAdapter, '_after_cancellation', failing)
    result, _ = await cut_off_while_running(world, tmp_path)
    assert result.status == Status.UNCERTAIN and 'cancellation unconfirmed' in result.reason


def test_the_lock_is_found_through_any_spelling_of_the_path(tmp_path):
    database = tmp_path / 'omnilink.db'
    alias = tmp_path / 'alias.db'
    alias.symlink_to(database)
    with InstanceLock(database) as lock:
        with pytest.raises(StoreError, match='another OmniLink instance'):
            InstanceLock(alias).acquire()
        with pytest.raises(StoreError, match='already held'):
            lock.acquire()


def test_an_insecure_lock_file_is_refused(tmp_path):
    database = tmp_path / 'omnilink.db'
    lock_path = tmp_path / 'omnilink.db.lock'
    lock_path.write_text('')
    lock_path.chmod(0o644)
    with pytest.raises(StoreError, match='accessible to other users'):
        InstanceLock(database).acquire()
    lock_path.unlink()
    lock_path.symlink_to(tmp_path / 'elsewhere')
    with pytest.raises(StoreError):
        InstanceLock(database).acquire()


def test_structured_content_is_required_when_an_output_schema_is_declared():
    from mcp.types import Tool
    from omnilink.core.dispatch import validate_against
    schema = canonical_json(descriptor(Tool(name='t', inputSchema={'type': 'object'},
                                            outputSchema={'type': 'object'})).output_schema)
    with pytest.raises(Denied):
        validate_against(schema, canonical_json({'content': []}), 'result')
    validate_against(schema, canonical_json({'content': [], 'structuredContent': {}}), 'result')


# -- ChatGPT review of 1e4b561: restrictions first, authority after discovery -------------------------

class _Held:
    """Holds discovery open until released, so a test can look at the registry mid-sync."""

    def __init__(self, monkeypatch):
        self.entered, self.release = asyncio.Event(), asyncio.Event()
        real = MCPAdapter.discover

        async def held(adapter, target):
            self.entered.set()
            await asyncio.wait_for(self.release.wait(), 15)
            return await real(adapter, target)

        monkeypatch.setattr(MCPAdapter, 'discover', held)


async def test_removed_permissions_stop_before_discovery(world, monkeypatch):
    held = _Held(monkeypatch)
    task = asyncio.create_task(sync(world.reg, config(allow_alice=()), world.adapter))
    await asyncio.wait_for(held.entered.wait(), 15)
    assert not world.evaluator.decide('alice', 'mcp:mock/echo').allowed      # already gone mid-sync
    with pytest.raises(Denied):
        await world.dispatcher.call('alice', 'mcp:mock/echo', {'value': 'x'})
    held.release.set()
    await task
    assert world.grants('alice') == []


async def test_a_reenabled_client_waits_for_the_end_of_the_sync(world, monkeypatch):
    cfg = config()
    cfg['clients'][0]['revoked'] = True
    await sync(world.reg, cfg, world.adapter)
    held = _Held(monkeypatch)
    task = asyncio.create_task(sync(world.reg, config(), world.adapter))
    await asyncio.wait_for(held.entered.wait(), 15)
    assert not world.reg.principal_active('alice')                           # not yet re-enabled
    held.release.set()
    report = await task
    assert world.reg.principal_active('alice') and report.principals_enabled == ['alice']
    # Its unchanged grant comes back in the same transaction as the enabling, never before it.
    assert report.grants_created == [('alice', 'mcp:mock/echo')]


async def test_a_rotated_token_stops_at_once_and_the_new_one_starts_last(world, monkeypatch):
    rotated = new_token()
    cfg = config()
    cfg['clients'][0]['token_sha256'] = hash_token(rotated)
    held = _Held(monkeypatch)
    task = asyncio.create_task(sync(world.reg, cfg, world.adapter))
    await asyncio.wait_for(held.entered.wait(), 15)
    assert world.reg.get_principal('alice')['token_sha256'] is None          # neither token works mid-sync
    held.release.set()
    await task
    assert world.reg.get_principal('alice')['token_sha256'] == hash_token(rotated)


async def test_expiry_shortened_before_discovery_and_extended_after(world, monkeypatch):
    soon = datetime.now(timezone.utc) + timedelta(hours=1)
    later = soon + timedelta(days=30)
    cfg = config()
    cfg['clients'][0]['expires'] = later.isoformat()
    await sync(world.reg, cfg, world.adapter)
    held = _Held(monkeypatch)
    cfg['clients'][0]['expires'] = soon.isoformat()
    task = asyncio.create_task(sync(world.reg, cfg, world.adapter))
    await asyncio.wait_for(held.entered.wait(), 15)
    assert datetime.fromisoformat(world.reg.get_principal('alice')['expires_at']) == soon
    held.release.set()
    await task
    cfg['clients'][0]['expires'] = later.isoformat()
    held.entered.clear()
    task = asyncio.create_task(sync(world.reg, cfg, world.adapter))
    await asyncio.wait_for(held.entered.wait(), 15)
    assert datetime.fromisoformat(world.reg.get_principal('alice')['expires_at']) == soon   # not yet extended
    held.release.set()
    await task
    assert datetime.fromisoformat(world.reg.get_principal('alice')['expires_at']) == later


async def test_a_new_client_is_inert_until_the_sync_completes(world, monkeypatch):
    dave = new_token()
    cfg = config()
    cfg['clients'].append({'id': 'dave', 'token_sha256': hash_token(dave), 'allow': ['mcp:mock/echo']})
    held = _Held(monkeypatch)
    task = asyncio.create_task(sync(world.reg, cfg, world.adapter))
    await asyncio.wait_for(held.entered.wait(), 15)
    row = world.reg.get_principal('dave')
    assert row is not None and not row['enabled'] and row['token_sha256'] is None
    held.release.set()
    report = await task
    assert world.reg.principal_active('dave') and report.principals_added == ['dave']
    assert world.grants('dave') == [('capability', 'mcp:mock/echo'), ('upstream', 'mock')]


async def test_a_failed_second_phase_keeps_the_removals(world):
    conn = world.store._conn
    conn.execute("CREATE TEMP TRIGGER no_grants BEFORE INSERT ON grants BEGIN "
                 "SELECT RAISE(ABORT, 'injected'); END")
    state = SyncState()
    cfg = config(allow_alice=(), allow_bob=('mcp:mock/echo',))     # one removal, one addition
    cfg['clients'][0]['revoked'] = True
    with pytest.raises(Exception):
        await sync(world.reg, cfg, world.adapter, state=state)
    conn.execute("DROP TRIGGER no_grants")
    assert not state.ready
    assert world.grants('alice') == [] and not world.reg.principal_active('alice')   # removals persist
    assert world.grants('bob') == []                                                   # the addition never landed


async def test_an_unreadable_or_invalid_file_marks_the_state_not_ready(world, tmp_path):
    state = SyncState()
    good = tmp_path / 'good.json'
    good.write_text(__import__('json').dumps(config()))
    await sync_file(world.reg, good, world.adapter, state)
    assert state.ready and state.generation == 1
    broken = tmp_path / 'broken.json'
    broken.write_text('{not json')
    with pytest.raises(ConfigError):
        await sync_file(world.reg, broken, world.adapter, state)
    assert not state.ready and 'unreadable' in state.last_error
    await sync_file(world.reg, good, world.adapter, state)
    with pytest.raises(ConfigError):
        await sync_file(world.reg, tmp_path / 'missing.json', world.adapter, state)
    assert not state.ready
