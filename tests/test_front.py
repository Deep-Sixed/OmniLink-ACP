"""Phase 3a-3b: the MCP front end on the core, the serving runtime and grant review.

The Phase 2 gateway tests run unchanged against the CLI, which now serves through
this path; these tests cover what is new."""
import asyncio
import contextlib
import inspect
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError

from omnilink import admin
from omnilink.auth import hash_token, new_token
from omnilink.config_sync import SyncReport, SyncState, sync_file
from omnilink.core.adapter import Limits, ProtocolStatus, Result, Status
from omnilink.core.dispatch import CAPACITY, Denied
from omnilink.core.store import StoreError
from omnilink.front import build_front
from omnilink.mcp_backend import MCPAdapter
from omnilink.runtime import Intervals, Runtime, StartupError

from conftest import client, serve, UPSTREAM_PYTHON

MOCK = str(Path(__file__).with_name('mock_upstream.py'))
FAST = Intervals(reload=0.05, retry=0.3, revision=0.05, sweep=0.3)


def config(allow_alice=('mcp:mock/echo', 'mcp:mock/environment', 'mcp:mock/fail'), allow_bob=(),
           alice_token=None, bob_token=None, **server_extra):
    server = {'namespace': 'mock', 'transport': 'stdio', 'sandbox': False, 'command': UPSTREAM_PYTHON, 'args': [MOCK]}
    server.update(server_extra)
    return {'servers': [server],
            'clients': [{'id': 'alice', 'token_sha256': hash_token(alice_token), 'allow': list(allow_alice)},
                        {'id': 'bob', 'token_sha256': hash_token(bob_token), 'allow': list(allow_bob)}]}


class Setup:
    def __init__(self, tmp_path):
        self.path = tmp_path / 'gateway.json'
        self.database = tmp_path / 'gateway.db'
        self.alice, self.bob = new_token(), new_token()
        self._n = 0

    def config(self, **kw):
        kw.setdefault('alice_token', self.alice)
        kw.setdefault('bob_token', self.bob)
        return config(**kw)

    def write(self, cfg):
        # Atomic replacement, as an editor or deployment tool would do it.
        self._n += 1
        tmp = self.path.with_name(f'.gateway.{self._n}.json')
        tmp.write_text(cfg if isinstance(cfg, str) else json.dumps(cfg))
        os.replace(tmp, self.path)

    def runtime(self, **kw):
        kw.setdefault('cleanup_timeout', 1.0)
        kw.setdefault('intervals', FAST)
        return Runtime(self.path, self.database, **kw)


async def until(predicate, timeout=15.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        value = predicate()
        if inspect.isawaitable(value):
            value = await value
        if value:
            return
        await asyncio.sleep(0.05)
    pytest.fail('condition not reached')


@pytest.fixture
def setup(tmp_path):
    s = Setup(tmp_path)
    s.write(s.config())
    return s


@pytest.fixture
async def running(setup):
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            yield setup, runtime, url


def _free_ports():
    # Unprivileged ports that are free now: the CLI binds the management port first,
    # so a privileged or busy one would fail before the condition a test checks.
    from conftest import free_port
    data = free_port()
    admin_port = free_port()
    while admin_port == data:
        admin_port = free_port()
    return ['--port', str(data), '--admin-port', str(admin_port)]


async def _call(url, token, name='mock__echo', args=None):
    async with client(url, token) as c:
        return await c.call_tool(name, {'value': 'x'} if args is None else args)


# -- the front end ------------------------------------------------------------------------------------

async def test_calls_go_through_the_core(running):
    setup, runtime, url = running
    async with client(url, setup.alice) as c:
        assert sorted(t.name for t in await c.list_tools()) == ['mock__echo', 'mock__environment', 'mock__fail']
        result = await c.call_tool('mock__echo', {'value': 'through the core'})
        assert result.content[0].text == 'through the core'
        structured = await c.call_tool('mock__environment', {})
        assert 'names' in structured.structured_content
        with pytest.raises(ToolError, match='"message": "Error calling tool \'fail\': mock failure"}}$'):    # the upstream's text
            await c.call_tool('mock__fail', {})
    assert runtime.registry.audit.events('invoke.authorize')          # the core's audited decision
    async with client(url, setup.bob) as c:
        assert await c.list_tools() == []
        with pytest.raises(ToolError, match='not permitted'):          # hidden, but named
            await c.call_tool('mock__echo', {'value': 'x'})
    with pytest.raises(Exception):
        async with client(url) as anonymous:
            await anonymous.list_tools()
    with pytest.raises(Exception):
        async with client(url, new_token()) as stranger:
            await stranger.list_tools()


async def test_arguments_are_validated_by_the_core(running):
    setup, _, url = running
    # An authorized caller is told its arguments are invalid (and that nothing was sent).
    with pytest.raises(ToolError, match='INVALID_ARGUMENTS'):
        await _call(url, setup.alice, args={'value': 7})


async def test_a_file_edit_applies_without_a_restart(running):
    setup, runtime, url = running
    async with client(url, setup.alice) as c:
        assert (await c.call_tool('mock__echo', {'value': 'before'})).content[0].text == 'before'
        generation = runtime.state.generation
        setup.write(setup.config(allow_alice=(), allow_bob=('mcp:mock/echo',)))

        async def revoked():
            try:
                await c.call_tool('mock__echo', {'value': 'x'})
            except ToolError:
                return True
            return False

        await until(revoked)                                           # the same open session
    await until(lambda: runtime.state.generation > generation)        # bob's grant lands in phase 2
    assert (await _call(url, setup.bob)).content[0].text == 'x'


async def test_rotation_revocation_and_expiry(running):
    setup, runtime, url = running
    rotated = new_token()
    generation = runtime.state.generation
    setup.write(setup.config(alice_token=rotated))
    await until(lambda: runtime.state.generation > generation)
    with pytest.raises(Exception):
        await _call(url, setup.alice)
    assert (await _call(url, rotated)).content[0].text == 'x'
    cfg = setup.config(alice_token=rotated)
    cfg['clients'][0]['expires'] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    generation = runtime.state.generation
    setup.write(cfg)
    await until(lambda: runtime.state.generation > generation)
    with pytest.raises(Exception):
        await _call(url, rotated)


async def test_a_broken_file_refuses_every_client_including_open_sessions(running):
    setup, runtime, url = running
    c = client(url, setup.alice)
    await c.__aenter__()
    try:
        await c.call_tool('mock__echo', {'value': 'x'})
        setup.write('{not json')
        await until(lambda: not runtime.state.ready)
        with pytest.raises(Exception):                                 # the bearer is re-verified per request
            await c.call_tool('mock__echo', {'value': 'x'})
    finally:
        with contextlib.suppress(Exception):                           # closing the session is refused too
            await c.__aexit__(None, None, None)
    with pytest.raises(Exception):
        await _call(url, setup.alice)
    setup.write(setup.config())
    await until(lambda: runtime.state.ready)
    assert (await _call(url, setup.alice)).content[0].text == 'x'


async def test_the_front_end_refuses_while_not_ready(running):
    setup, runtime, url = running
    runtime.state.failed('test')
    with pytest.raises(Exception):
        await _call(url, setup.alice)
    from omnilink.front import CoreProvider, CoreTool
    assert await CoreProvider(runtime)._list_tools() == []
    tool = await CoreProvider(runtime)._get_tool('mock__echo')
    with pytest.raises(ToolError, match='not available'):
        await tool.run({'value': 'x'})


# -- start-up ---------------------------------------------------------------------------------------

async def test_the_lock_is_taken_before_anything_else(setup):
    async with setup.runtime() as first:
        intents = len(first.registry.audit.events('upstream.discovery_intent'))
        with pytest.raises(StoreError, match='another OmniLink instance'):
            await setup.runtime().start()
        assert len(first.registry.audit.events('upstream.discovery_intent')) == intents   # no sync ran


async def test_start_up_refuses_a_failed_discovery_and_releases_the_lock(setup):
    setup.write(setup.config(command='/bin/false', args=[]))
    with pytest.raises(StartupError, match='discovery failed'):
        await setup.runtime().start()
    setup.write(setup.config())
    async with setup.runtime() as runtime:                              # the lock was released
        assert runtime.state.ready


async def test_start_up_refuses_an_invalid_file(setup):
    setup.write('{not json')
    with pytest.raises(StartupError):
        await setup.runtime().start()
    setup.write(setup.config())
    async with setup.runtime():
        pass


async def test_abandon_grace_must_cover_the_cleanup_budget(setup):
    with pytest.raises(StartupError, match='cleanup budget'):
        await setup.runtime(cleanup_timeout=5.0, limits=Limits(abandon_grace=19.0)).start()   # needs 4 x 5 s
    async with setup.runtime(cleanup_timeout=5.0) as runtime:
        assert runtime.limits.abandon_grace >= 20.0


async def test_reconciliation_runs_under_the_lock_after_the_first_sync(setup, monkeypatch):
    from omnilink.core.tasks import TaskLedger
    seen = []
    real = TaskLedger.reconcile

    async def watched(self):
        seen.append((self.d.registry.store is not None, Runtime_lock_held(setup)))
        return await real(self)

    monkeypatch.setattr(TaskLedger, 'reconcile', watched)
    async with setup.runtime() as runtime:
        assert seen == [(True, True)] and runtime.state.ready


def Runtime_lock_held(setup):
    from omnilink.core.lock import InstanceLock
    try:
        InstanceLock(setup.database).acquire().release()
    except StoreError:
        return True
    return False


# -- while serving ------------------------------------------------------------------------------------

async def test_revocations_are_enforced_on_policy_changes_and_periodically(setup):
    async with setup.runtime(intervals=Intervals(reload=0.05, retry=0.3, revision=0.05, sweep=3600)) as runtime:
        sweeps = runtime.sweeps
        runtime.registry.set_principal_enabled('bob', False)          # any policy change, not only a sync
        await until(lambda: runtime.sweeps > sweeps)
    async with setup.runtime(intervals=Intervals(reload=0.05, retry=0.3, revision=0.05, sweep=0.2)) as runtime:
        sweeps = runtime.sweeps
        await until(lambda: runtime.sweeps >= sweeps + 2)             # without any change (expiries)


async def test_a_later_discovery_failure_marks_the_namespace_stale(running, monkeypatch):
    setup, runtime, url = running

    async def broken(self, target):
        raise RuntimeError('down')

    monkeypatch.setattr(MCPAdapter, 'discover', broken)
    report = await runtime.reload()
    assert report.discovery_failed == [('mock', 'RuntimeError')]
    assert runtime.state.ready and runtime.state.stale == {'mock': 'RuntimeError'}
    monkeypatch.undo()
    await runtime.reload()
    assert runtime.state.stale == {}


async def test_an_older_sync_never_clears_a_newer_failure():
    state = SyncState()
    older, newer = state.begin(), state.begin()
    state.failed('newer file invalid')
    assert not state.succeeded(older, SyncReport()) and not state.ready
    assert state.succeeded(newer, SyncReport()) and state.ready


async def test_files_are_read_and_applied_in_order(running, monkeypatch):
    setup, runtime, url = running
    entered, release = asyncio.Event(), asyncio.Event()
    real = MCPAdapter.discover

    async def held(self, target):
        entered.set()
        await asyncio.wait_for(release.wait(), 15)
        return await real(self, target)

    monkeypatch.setattr(MCPAdapter, 'discover', held)
    first = asyncio.create_task(sync_file(runtime.registry, setup.path, runtime.adapter, runtime.state))
    await asyncio.wait_for(entered.wait(), 15)
    setup.write('{not json')                                         # a newer, invalid file
    second = asyncio.create_task(sync_file(runtime.registry, setup.path, runtime.adapter, runtime.state))
    await asyncio.sleep(0.1)
    release.set()
    outcomes = await asyncio.gather(first, second, return_exceptions=True)
    assert all(isinstance(o, Exception) for o in outcomes)           # superseded, then invalid
    assert not runtime.state.ready                                    # the newer failure stands


# -- grant review -------------------------------------------------------------------------------------

async def test_suspended_grants_are_reviewed_and_approved(running):
    setup, runtime, url = running
    changed = setup.config(env={'PROBE': 'changed'})
    generation = runtime.state.generation
    setup.write(changed)
    await until(lambda: runtime.state.generation > generation)
    assert runtime.registry.grants_for([('principal', 'alice')], state='suspended')
    with pytest.raises(ToolError):
        await _call(url, setup.alice)
    entries = {p.capability: p for p in admin.pending(runtime.registry, changed)}
    echo = entries['mcp:mock/echo']
    assert echo.state == 'suspended' and echo.grant_ids
    with pytest.raises(admin.AdminError, match='changed since'):
        admin.approve(runtime.registry, changed, 'alice', 'mcp:mock/echo', 'stale-review')
    with pytest.raises(admin.AdminError, match='does not grant'):
        admin.approve(runtime.registry, changed, 'bob', 'mcp:mock/echo', echo.review)
    done = admin.approve(runtime.registry, changed, 'alice', 'mcp:mock/echo', echo.review)
    assert done and (await _call(url, setup.alice)).content[0].text == 'x'
    assert 'mcp:mock/echo' not in {p.capability for p in admin.pending(runtime.registry, changed)}
    assert runtime.registry.audit.events('grant.approved')
    fail = entries['mcp:mock/fail']
    capability_grant = [g for g in runtime.registry.grants_for([('principal', 'alice')], state='suspended')
                        if g.target == 'mcp:mock/fail'][0]
    admin.reject(runtime.registry, capability_grant.id)
    assert runtime.registry.audit.events('grant.rejected') and fail.state == 'suspended'


async def test_entries_needing_approval_are_granted_only_by_review(running):
    setup, runtime, url = running
    generation = runtime.state.generation
    setup.write(setup.config(allow_alice=()))                          # removed ...
    await until(lambda: runtime.state.generation > generation)
    generation = runtime.state.generation
    setup.write(setup.config(allow_alice=(), env={'PROBE': 'changed'}))  # ... the upstream changes ...
    await until(lambda: runtime.state.generation > generation)
    readded = setup.config(env={'PROBE': 'changed'})                   # ... and it is added back
    generation = runtime.state.generation
    setup.write(readded)
    await until(lambda: runtime.state.generation > generation)
    assert ('alice', 'mcp:mock/echo') in runtime.last_report.grants_needing_approval
    with pytest.raises(ToolError):
        await _call(url, setup.alice)
    entry = {p.capability: p for p in admin.pending(runtime.registry, readded)}['mcp:mock/echo']
    assert entry.state == 'needs approval'
    admin.approve(runtime.registry, readded, 'alice', 'mcp:mock/echo', entry.review)
    assert (await _call(url, setup.alice)).content[0].text == 'x'
    await runtime.reload()                                             # the next sync keeps it
    assert (await _call(url, setup.alice)).content[0].text == 'x'


def test_the_admin_cli(setup, tmp_path):
    async def start_and_stop():
        async with setup.runtime():
            pass

    asyncio.run(start_and_stop())
    run = subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(setup.path), 'pending'],
                         capture_output=True, text=True, timeout=30)
    assert run.returncode == 0 and 'nothing to review' in run.stdout
    run = subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(setup.path), 'approve',
                          'bob', 'mcp:mock/echo', '--review', 'x'], capture_output=True, text=True, timeout=30)
    assert run.returncode != 0 and 'does not grant' in run.stderr
    missing = tmp_path / 'other.json'
    missing.write_text('{}')
    run = subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(missing), 'pending'],
                         capture_output=True, text=True, timeout=30)
    assert run.returncode != 0 and 'start the gateway once' in run.stderr


def test_the_cli_refuses_a_second_instance(setup):
    async def hold():
        async with setup.runtime():
            run = await asyncio.to_thread(
                subprocess.run, [sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), *_free_ports()],
                capture_output=True, text=True, timeout=60)
            return run

    run = asyncio.run(hold())
    assert run.returncode != 0 and 'another OmniLink instance' in run.stderr


# -- ChatGPT review 6073276316 ------------------------------------------------------------------------

LONG = str(Path(__file__).with_name('long_name_upstream.py'))


async def _suspend_echo(setup, runtime, **server):
    cfg = setup.config(**server)
    generation = runtime.state.generation
    setup.write(cfg)
    await until(lambda: runtime.state.generation > generation)
    return cfg


def _echo_entry(runtime, cfg):
    return {p.capability: p for p in admin.pending(runtime.registry, cfg)}['mcp:mock/echo']


async def test_p2_1_a_changed_destination_after_review_is_refused(running):
    setup, runtime, url = running
    cfg = await _suspend_echo(setup, runtime, env={'PROBE': 'reviewed'})
    entry = _echo_entry(runtime, cfg)
    cfg = await _suspend_echo(setup, runtime, env={'PROBE': 'swapped'})    # same tools, new destination
    assert _echo_entry(runtime, cfg).revision == entry.revision            # the capability revision alone is equal
    with pytest.raises(admin.AdminError, match='authority changed'):
        admin.approve(runtime.registry, cfg, 'alice', 'mcp:mock/echo', entry.review)


async def test_p2_1_a_replaced_namespace_after_review_is_refused(running):
    setup, runtime, url = running
    cfg = await _suspend_echo(setup, runtime, env={'PROBE': 'reviewed'})
    entry = _echo_entry(runtime, cfg)
    removed = setup.config()
    removed['servers'] = []
    generation = runtime.state.generation
    setup.write(removed)
    await until(lambda: runtime.state.generation > generation)
    cfg = await _suspend_echo(setup, runtime, env={'PROBE': 'reviewed'})   # identical settings, new upstream ID
    with pytest.raises(admin.AdminError):
        admin.approve(runtime.registry, cfg, 'alice', 'mcp:mock/echo', entry.review)


async def test_p2_1_an_identical_reappearance_after_review_is_refused(running):
    setup, runtime, url = running
    cfg = await _suspend_echo(setup, runtime, env={'PROBE': 'reviewed'})
    entry = _echo_entry(runtime, cfg)
    upstream = runtime.registry.active_upstream('mock')
    descriptors = await runtime.adapter.discover(
        __import__('omnilink.config_sync', fromlist=['_target'])._target(runtime.registry, upstream.id))
    without = [d for d in descriptors if d.name != 'echo']
    runtime.registry.refresh_catalogue(upstream.id, without, upstream_revision=upstream.revision)
    runtime.registry.refresh_catalogue(upstream.id, descriptors, upstream_revision=upstream.revision)
    assert _echo_entry(runtime, cfg).revision == entry.revision            # identical, but a new activation
    with pytest.raises(admin.AdminError, match='authority changed'):
        admin.approve(runtime.registry, cfg, 'alice', 'mcp:mock/echo', entry.review)


async def test_p2_2_discovery_is_one_consistent_view(running, monkeypatch):
    setup, runtime, url = running
    from omnilink.front import CoreProvider
    from omnilink.core.policy import Evaluator
    real = Evaluator.visible
    changes = []

    def moving(self, principal):
        result = real(self, principal)
        if len(changes) < limit[0]:
            changes.append(1)
            runtime.registry.set_principal_enabled('bob', len(changes) % 2 == 0)   # any policy change
        return result

    monkeypatch.setattr(Evaluator, 'visible', moving)
    limit = [1]
    async with client(url, setup.alice) as c:
        assert len(await c.list_tools()) == 3                              # retried once, then consistent
        limit[0] = 100
        changes.clear()
        # An unchanged policy is served from the listing cache (5b) without asking the
        # evaluator; a real change first makes the next listing ask it again.
        runtime.registry.set_principal_enabled('bob', True)
        assert await c.list_tools() == []                                  # keeps moving: nothing shown


class _Gate:
    """Holds a call inside the dispatcher, after the first authorization and before
    the send boundary, so a test can change things mid-flight."""

    def __init__(self, runtime, monkeypatch):
        self.entered, self.release = asyncio.Event(), asyncio.Event()
        self.sent = []
        real_hooks = runtime.dispatcher.pre_hooks

        async def held(*args, **kwargs):
            self.entered.set()
            await asyncio.wait_for(self.release.wait(), 15)
            return await real_hooks(*args, **kwargs)

        real_unary = MCPAdapter.unary

        async def counted(adapter, request):
            self.sent.append(request.capability_id)
            return await real_unary(adapter, request)

        monkeypatch.setattr(runtime.dispatcher, 'pre_hooks', held)
        monkeypatch.setattr(MCPAdapter, 'unary', counted)


async def test_p2_3_a_failed_configuration_stops_an_authorized_call_before_sending(running, monkeypatch):
    setup, runtime, url = running
    gate = _Gate(runtime, monkeypatch)
    call = asyncio.create_task(_call(url, setup.alice))
    await asyncio.wait_for(gate.entered.wait(), 15)
    runtime.state.failed('broken file')                                    # no policy revision change
    gate.release.set()
    with pytest.raises(ToolError, match='not permitted'):
        await call
    assert gate.sent == []
    events = runtime.registry.audit.events('invoke.authorize')
    assert 'configuration not available' in events[-1]['detail']


async def test_p2_3_a_rotated_token_stops_an_authorized_call_before_sending(running, monkeypatch):
    setup, runtime, url = running
    gate = _Gate(runtime, monkeypatch)
    call = asyncio.create_task(_call(url, setup.alice))
    await asyncio.wait_for(gate.entered.wait(), 15)
    runtime.registry.update_principal('alice', token_sha256=hash_token(new_token()))
    gate.release.set()
    with pytest.raises(ToolError, match='not permitted'):
        await call
    assert gate.sent == []
    assert 'credential changed' in runtime.registry.audit.events('invoke.authorize')[-1]['detail']


def _admin(setup, *args):
    return subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(setup.path), *args],
                          capture_output=True, text=True, timeout=60)


async def test_p2_4_review_is_refused_while_a_gateway_serves(running):
    setup, runtime, url = running
    run = await asyncio.to_thread(_admin, setup, 'pending')
    assert run.returncode != 0 and 'another OmniLink instance' in run.stderr


def test_p2_4_approval_uses_the_current_file_not_the_reviewed_one(setup):
    async def start_and_stop():
        async with setup.runtime():
            pass

    asyncio.run(start_and_stop())
    setup.write(setup.config(env={'PROBE': 'changed'}))
    run = _admin(setup, 'pending')
    assert run.returncode == 0, run.stderr
    line = [line for line in run.stdout.splitlines() if 'mcp:mock/echo' in line][0]
    review = line.split('review=')[1].split('\t')[0]
    setup.write(setup.config(allow_alice=(), env={'PROBE': 'changed'}))    # the allow is removed after review
    run = _admin(setup, 'approve', 'alice', 'mcp:mock/echo', '--review', review)
    assert run.returncode != 0 and 'does not grant' in run.stderr
    setup.write(setup.config(env={'PROBE': 'changed'}))                    # re-added: revoked meanwhile, so
    run = _admin(setup, 'approve', 'alice', 'mcp:mock/echo', '--review', review)   # the old review is stale
    assert run.returncode != 0 and 'authority changed' in run.stderr
    run = _admin(setup, 'pending')
    line = [line for line in run.stdout.splitlines() if 'mcp:mock/echo' in line][0]
    assert 'needs approval' in line
    review = line.split('review=')[1].split('\t')[0]
    run = _admin(setup, 'approve', 'alice', 'mcp:mock/echo', '--review', review)
    assert run.returncode == 0 and 'granted capability mcp:mock/echo' in run.stdout, run.stderr


async def test_p2_5_a_file_replaced_during_discovery_publishes_nothing(running, monkeypatch):
    setup, runtime, url = running
    entered, release = asyncio.Event(), asyncio.Event()
    real = MCPAdapter.discover

    async def held(self, target):
        entered.set()
        await asyncio.wait_for(release.wait(), 15)
        return await real(self, target)

    monkeypatch.setattr(MCPAdapter, 'discover', held)
    setup.write(setup.config(allow_bob=('mcp:mock/echo',)))                # the old file adds a grant ...
    first = asyncio.create_task(sync_file(runtime.registry, setup.path, runtime.adapter, runtime.state))
    await asyncio.wait_for(entered.wait(), 15)
    setup.write(setup.config())                                            # ... the newer one does not
    release.set()
    from omnilink.config_sync import SyncSuperseded
    with pytest.raises(SyncSuperseded):
        await first
    assert runtime.registry.grants_for([('principal', 'bob')]) == []       # never published
    assert not runtime.state.ready
    monkeypatch.undo()
    await until(lambda: runtime.state.ready)
    assert runtime.registry.grants_for([('principal', 'bob')]) == []


async def test_p2_5_discovery_is_bounded(setup, monkeypatch):
    async def hang(self, target):
        await asyncio.sleep(3600)

    async with setup.runtime(discovery_timeout=5.0) as runtime:
        monkeypatch.setattr(MCPAdapter, 'discover', hang)
        loop = asyncio.get_running_loop()
        start = loop.time()
        report = await runtime.reload()
        assert report.discovery_failed == [('mock', 'TimeoutError')] and loop.time() - start < 10
        assert runtime.state.stale == {'mock': 'TimeoutError'}


async def test_p2_6_an_unrepresentable_tool_name_refuses_to_start(setup):
    setup.write(setup.config(command=sys.executable, args=[LONG]))
    with pytest.raises(StartupError, match='cannot be exposed'):
        await setup.runtime().start()


def test_p2_6_through_the_cli(setup):
    setup.write(setup.config(command=sys.executable, args=[LONG]))
    run = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), *_free_ports()],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode != 0 and 'cannot be exposed' in run.stderr


def test_p2_6_exposed_names_are_injective_and_collisions_fail_closed():
    from omnilink.core.model import Capability
    from omnilink.front import ExposureError, exposure

    def cap(cid):
        name = cid.split('/', 1)[1]
        return Capability(cid, 'u', name, 'r', '', {}, None, {}, ())

    names, problems = exposure([cap('mcp:a/b__c'), cap('mcp:a-b/c'), cap('mcp:x/' + 'y' * 70), cap('a2a:a/b')])
    assert sorted(names) == ['a-b__c', 'a__b__c'] and len(problems) == 1
    with pytest.raises(ExposureError):
        exposure([cap('mcp:a/b'), cap('mcp:a/b')])


async def test_p3_8_sweeps_never_overlap_and_a_failed_sweep_is_retried(setup, monkeypatch):
    from omnilink.core.tasks import TaskLedger
    active, peak, fail = [0], [0], [True]

    async def slow(self):
        active[0] += 1
        peak[0] = max(peak[0], active[0])
        try:
            await asyncio.sleep(0.1)
            if fail[0]:
                raise RuntimeError('store unavailable')
            return []
        finally:
            active[0] -= 1

    async with setup.runtime(intervals=Intervals(reload=0.05, retry=0.3, revision=0.05, sweep=3600)) as runtime:
        monkeypatch.setattr(TaskLedger, 'enforce_revocations', slow)
        await asyncio.gather(runtime.sweep(), runtime.sweep(), runtime.sweep())
        assert peak[0] == 1
        sweeps = runtime.sweeps
        await until(lambda: runtime.sweeps >= sweeps + 2)                  # failed: retried, not recorded
        fail[0] = False
        await until(lambda: runtime._revision == runtime.registry.policy_revision())


async def test_p3_8_a_revoked_task_is_cancelled_by_the_sweep(setup):
    from synthetic_adapters import TaskAdapter
    async with setup.runtime(intervals=Intervals(reload=0.05, retry=0.3, revision=0.05, sweep=3600)) as runtime:
        adapter = TaskAdapter()
        runtime.dispatcher.adapters[adapter.protocol] = adapter
        reg = runtime.registry
        upstream = reg.register_upstream('job', adapter.protocol, {'url': 'https://job.example'})
        reg.refresh_catalogue(upstream, adapter.DESCRIPTORS, upstream_revision=reg.get_upstream(upstream).revision)
        job = 'faketask:job/job'
        grants = [reg.grant('principal', 'alice', 'allow', kind, target, expect=reg.binding_for(kind, target))
                  for kind, target in (('upstream', 'job'), ('capability', job))]
        view = await runtime.ledger.send('alice', job, {})
        reg.revoke(grants[1])                                              # a policy change, no file change

        def cancelled():
            row = runtime.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))
            return row['state'] == 'cancelled'

        await until(cancelled)
        assert adapter.cancels


# -- ChatGPT re-review 6074175053 ---------------------------------------------------------------------

async def _held_list(url, token):
    c = client(url, token)
    await c.__aenter__()
    try:
        return await c.list_tools()
    finally:
        with contextlib.suppress(Exception):
            await c.__aexit__(None, None, None)


async def test_p2_2_a_listing_held_across_a_rotation_shows_nothing(running, monkeypatch):
    setup, runtime, url = running
    import threading
    from omnilink.core.policy import Evaluator
    entered, release = threading.Event(), threading.Event()
    real = Evaluator.visible

    def held(self, principal):
        entered.set()
        release.wait(15)
        return real(self, principal)

    monkeypatch.setattr(Evaluator, 'visible', held)
    listing = asyncio.create_task(_held_list(url, setup.bob))           # bob: no tools yet
    await until(entered.is_set)
    rotated = new_token()
    with runtime.registry.store.transaction():                          # rotation and a new grant together
        runtime.registry.update_principal('bob', token_sha256=hash_token(rotated))
        for kind, target in (('upstream', 'mock'), ('capability', 'mcp:mock/echo')):
            runtime.registry.grant('principal', 'bob', 'allow', kind, target,
                                   expect=runtime.registry.binding_for(kind, target))
    release.set()
    assert await asyncio.wait_for(listing, 30) == []                    # the old credential learns nothing
    monkeypatch.undo()
    assert [t.name for t in await _held_list(url, rotated)] == ['mock__echo']


async def test_p2_2_a_configuration_failure_during_the_final_check_releases_nothing(running, monkeypatch):
    setup, runtime, url = running
    import threading
    from omnilink.front import CoreProvider
    entered, release = threading.Event(), threading.Event()
    real = CoreProvider._still_valid

    def held(self, *args):
        entered.set()
        release.wait(15)
        return real(self, *args)

    monkeypatch.setattr(CoreProvider, '_still_valid', held)
    listing = asyncio.create_task(_held_list(url, setup.alice))
    await until(entered.is_set)
    revision = runtime.registry.policy_revision()
    runtime.state.failed('broken file')                                  # no policy revision change
    release.set()
    assert await asyncio.wait_for(listing, 30) == []
    assert runtime.registry.policy_revision() == revision


async def test_approval_is_refused_against_a_stale_catalogue(running, monkeypatch):
    setup, runtime, url = running
    cfg = await _suspend_echo(setup, runtime, env={'PROBE': 'reviewed'})
    entry = _echo_entry(runtime, cfg)
    with pytest.raises(admin.AdminError, match='not fresh'):
        admin.approve(runtime.registry, cfg, 'alice', 'mcp:mock/echo', entry.review, frozenset({'mock'}))
    assert admin.approve(runtime.registry, cfg, 'alice', 'mcp:mock/echo', entry.review, frozenset())


# -- coded errors (docs/errors.md) --------------------------------------------------------------------------------

def _error(exc) -> dict:
    return json.loads(str(exc))['error']


async def test_errors_carry_a_stable_code_and_message(running):
    setup, runtime, url = running
    async with client(url, setup.alice) as c:
        with pytest.raises(ToolError) as caught:
            await c.call_tool('mock__fail', {})
        assert _error(caught.value) == {'code': 'UPSTREAM_TOOL_ERROR',
                                        'message': "Error calling tool 'fail': mock failure"}   # the upstream's text
        with pytest.raises(ToolError) as caught:
            await c.call_tool('mock__echo', {'value': 1})                    # authorized, but invalid input
        assert _error(caught.value)['code'] == 'INVALID_ARGUMENTS'
    async with client(url, setup.bob) as c:
        for args in ({'value': 'x'}, {'value': 1}):                       # hidden: invalid input reveals nothing
            with pytest.raises(ToolError) as caught:
                await c.call_tool('mock__echo', args)
            assert _error(caught.value) == {'code': 'TOOL_NOT_PERMITTED', 'message': 'Tool is not permitted'}


def test_only_a_tool_errors_own_text_is_shown_and_the_fixed_text_stands_in_for_none():
    from omnilink.front import denied_error, failure_error
    for text, shown in (('no such "file"\nhere', 'no such "file"\nhere'), ('', 'Upstream returned a tool error')):
        error = _error(failure_error(Result(Status.FAILED, None, ProtocolStatus('mcp', 'tool_error', text))))
        assert error == {'code': 'UPSTREAM_TOOL_ERROR', 'message': shown}
    assert _error(denied_error(Denied(CAPACITY))) == {
        'code': 'GATEWAY_BUSY', 'message': 'Gateway is busy; retry later. Nothing was sent'}
    assert _error(denied_error(Denied('an internal reason')))['code'] == 'TOOL_NOT_PERMITTED'


@pytest.mark.parametrize('result, code', [
    (Result(Status.UNCERTAIN, reason='deadline exceeded; cancellation unconfirmed'), 'OUTCOME_UNKNOWN'),
    (Result(Status.FAILED, None, ProtocolStatus('mcp', 'device_not_delegated'), 'not_sent'), 'DEVICE_NOT_AVAILABLE'),
    (Result(Status.FAILED, None, ProtocolStatus('mcp', 'upstream_unavailable'), 'not_sent'), 'UPSTREAM_UNAVAILABLE'),
    (Result(Status.FAILED, None, ProtocolStatus('mcp', 'connect_refused'), 'not_sent'), 'NOT_SENT'),
    (Result(Status.FAILED, None, ProtocolStatus('omnilink', 'result_withheld')), 'RESULT_WITHHELD'),
    (Result(Status.FAILED, None, ProtocolStatus('mcp', 'something_new', 'token=SECRET')),
     'UPSTREAM_INVOCATION_FAILED'),
])
def test_failures_map_to_a_fixed_table_and_never_echo_upstream_text(result, code):
    from omnilink.front import ERROR_CODES, failure_error
    error = _error(failure_error(result))
    assert error == {'code': code, 'message': ERROR_CODES[code]}


def test_http_and_grpc_statuses_are_named_by_code_only():
    from omnilink.front import failure_error
    http = _error(failure_error(Result(Status.FAILED, None, ProtocolStatus('rest', '404', 'secret body'))))
    assert http == {'code': 'UPSTREAM_HTTP_ERROR', 'message': 'Upstream returned HTTP 404'}
    grpc = _error(failure_error(Result(Status.FAILED, None, ProtocolStatus('grpc', 'NOT_FOUND', 'secret'))))
    assert grpc == {'code': 'UPSTREAM_GRPC_ERROR', 'message': 'Upstream returned gRPC status NOT_FOUND'}
