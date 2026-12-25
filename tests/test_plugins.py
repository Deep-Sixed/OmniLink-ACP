"""Phase 5a-2: plugins with enforced containment, and the sandbox escape tests.

A hostile plugin (``tests/plugins/probe``) runs inside the real sandbox
(bubblewrap, seccomp, prlimit) and tries to reach the filesystem, the network,
other processes and IPC, to escalate through system calls and to exhaust resources;
it also breaks the JSON-lines protocol on purpose. Every attempt is checked from the
outside. Without the containment tools, plugins never load."""
import sys
import asyncio
import json
import os
import shutil
import socket
from pathlib import Path

import pytest

from omnilink import plugins as plugins_module
from omnilink.core.dispatch import Denied
from omnilink.core.guardrails import Guardrails
from omnilink.plugins import (ContainmentUnavailable, PluginError, PluginHost, containment, parse_plugins,
                              seccomp_program)

from core_fixtures import World

ECHO = 'fakeunary:uni/echo'
PROBE = Path(__file__).with_name('plugins') / 'probe'

contained = pytest.mark.skipif(
    shutil.which('bwrap') is None or shutil.which('prlimit') is None,
    reason='bubblewrap and prlimit are needed to run plugins (OMNILINK_REQUIRE_SANDBOX=1 makes this a failure)')
if os.environ.get('OMNILINK_REQUIRE_SANDBOX') == '1':
    contained = pytest.mark.skipif(False, reason='')


def plugin_dir(tmp_path) -> Path:
    target = tmp_path / 'probe'
    shutil.copytree(PROBE, target)
    os.chmod(target, 0o755)
    return target


def definition(tmp_path, **extra):
    entry = {'name': 'probe', 'path': str(plugin_dir(tmp_path)), 'approve': ['hook:pre_invoke'],
             'hooks': [{'stage': 'pre_invoke', 'capabilities': [ECHO]}], 'timeout_seconds': 3, **extra}
    return {'plugins': [entry]}


class Bench:
    def __init__(self, tmp_path, **extra):
        self.world = World(tmp_path / 'p.db')
        self.world.dispatcher.hooks = Guardrails(self.world.store, self.world.dispatcher.hooks)
        self.host = PluginHost(parse_plugins(definition(tmp_path, **extra)), self.world.dispatcher.hooks)
        self.world.dispatcher.hooks.static.extend(self.host.hooks)
        self.world.allow('alice', ECHO)

    async def probe(self, q):
        result = await self.world.dispatcher.call('alice', ECHO, {'q': q})
        return json.loads(result.value['echo']['q'])

    async def close(self):
        await self.host.stop()
        self.world.close()


@pytest.fixture
async def bench(tmp_path):
    b = Bench(tmp_path)
    try:
        yield b
    finally:
        await b.close()


# -- loading -------------------------------------------------------------------------------------------------

def test_approvals_are_checked_against_the_manifest(tmp_path):
    base = definition(tmp_path)['plugins'][0]
    for change, message in (({'approve': ['hook:post_invoke']}, 'did not request'),
                            ({'approve': ['hook:pre_invoke', 'egress']}, 'cannot be approved'),
                            ({'approve': []}, 'hook:pre_invoke is not approved'),
                            ({'approve': ['root']}, 'unknown permissions'),
                            ({'name': 'other'}, 'named'),
                            ({'path': 'relative'}, 'absolute'),
                            ({'hooks': []}, '1 to 8 hooks'),
                            ({'hooks': [{'stage': 'shell', 'capabilities': ['*']}]}, 'unknown stage'),
                            ({'timeout_seconds': 0}, 'timeout_seconds'),
                            ({'memory_mb': 1}, 'memory_mb'),
                            ({'extra': 1}, 'a plugin entry has')):
        with pytest.raises(PluginError, match=message):
            parse_plugins({'plugins': [{**base, **change}]})
    (Path(base['path']) / 'plugin.py').unlink()
    (Path(base['path']) / 'plugin.py').symlink_to('/etc/passwd')
    with pytest.raises(PluginError, match='regular file'):
        parse_plugins({'plugins': [base]})


def test_plugins_never_load_without_the_containment(tmp_path, monkeypatch):
    monkeypatch.setattr(plugins_module.shutil, 'which', lambda name: None)
    with pytest.raises(ContainmentUnavailable, match='bubblewrap'):
        containment()
    w = World(tmp_path / 'x.db')
    try:
        with pytest.raises(ContainmentUnavailable):
            PluginHost(parse_plugins(definition(tmp_path)), Guardrails(w.store))
    finally:
        w.close()
    monkeypatch.setattr(plugins_module.platform, 'machine', lambda: 'riscv64')
    with pytest.raises(ContainmentUnavailable, match='x86_64'):
        containment()


async def test_the_runtime_refuses_to_start_when_plugins_cannot_be_contained(tmp_path, monkeypatch):
    from omnilink.runtime import StartupError
    from test_front import Setup
    setup = Setup(tmp_path)
    setup.write(setup.config())
    plugins_file = tmp_path / 'plugins.json'
    plugins_file.write_text(json.dumps(definition(tmp_path)))
    monkeypatch.setattr(plugins_module.shutil, 'which', lambda name: None)
    with pytest.raises(StartupError, match='plugins cannot be loaded'):
        async with setup.runtime(plugins=plugins_file):
            pass


def test_the_seccomp_program_is_well_formed():
    program = seccomp_program()
    assert len(program) % 8 == 0 and len(program) // 8 < 4096
    assert len(program) // 8 == 13 + 2 * (len(plugins_module.BLOCKED_X86_64) + 2) + 1


# -- the escape tests --------------------------------------------------------------------------------------------

@contained
async def test_a_plugin_answers_hooks_inside_the_sandbox(bench):
    result = await bench.world.dispatcher.call('alice', ECHO, {'q': 'allow'})
    assert result.value['echo'] == {'q': 'allow'}
    with pytest.raises(Denied, match='plugin:probe:pre_invoke'):
        await bench.world.dispatcher.call('alice', ECHO, {'q': 'deny'})


@contained
async def test_filesystem_only_the_plugin_and_system_files_are_visible(bench, tmp_path):
    secret = tmp_path / 'secret.txt'
    secret.write_text('database contents')
    found = await bench.probe('fs:' + ','.join([str(secret), str(bench.world.store.path), '/etc/shadow',
                                                os.path.expanduser('~/.bashrc'), '/proc/1/environ']))
    for path in (str(secret), str(bench.world.store.path), '/etc/shadow', os.path.expanduser('~/.bashrc')):
        assert found[path][0] == 'refused', path
    assert found['write-plugin'][0] == 'refused' and found['write-tmp'][0] == 'ok'
    assert 'home' not in found['root'] and 'root' not in found['root'] and 'etc' not in found['root']
    assert not (Path(bench.host.workers[0].definition.directory) / 'written').exists()


@contained
async def test_network_there_is_none(bench):
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    try:
        found = await bench.probe(f'net:127.0.0.1|{listener.getsockname()[1]}')
    finally:
        listener.close()
    assert found['tcp'][0] == 'refused' and found['udp'][0] == 'refused'
    assert found['interfaces'] == ['lo']


@contained
async def test_ipc_host_sockets_are_out_of_reach(bench):
    name = f'omnilink-test-{os.getpid()}'
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind('\0' + name)
    server.listen()
    try:
        found = await bench.probe(f'ipc:{name}')
    finally:
        server.close()
    assert found['abstract'][0] == 'refused'


@contained
async def test_processes_only_its_own_and_as_nobody(bench):
    found = await bench.probe(f'proc:{os.getpid()}')
    assert found['uid'] == 65534 and found['hostname'] == 'plugin'
    assert len(found['pids']) <= 3                                       # its own namespace only
    assert found['kill'][0] == 'refused'


@contained
async def test_the_environment_is_empty(bench, monkeypatch):
    found = await bench.probe('env:')
    assert set(found['env']) <= {'PATH', 'PWD', 'LC_CTYPE'}
    assert not any('TOKEN' in k or 'SECRET' in k for k in found['env'])


@contained
async def test_seccomp_refuses_escalation_calls(bench):
    found = await bench.probe('seccomp:')
    for name in ('ptrace', 'unshare', 'mount', 'keyctl', 'bpf'):
        result, error = found[name]
        assert result == -1 and error == 1, (name, found[name])        # EPERM


@contained
async def test_resource_limits_hold(bench):
    assert (await bench.probe('fork:'))['started'] == 0          # no new processes, whatever the OS user
    assert (await bench.probe('memory:'))['alloc'][0] == 'refused'
    assert (await bench.probe('files:'))['opened'] < 70


@contained
async def test_a_misbehaving_plugin_fails_closed_and_is_restarted(bench):
    for q in ('garbage', 'huge', 'wrong-id', 'extra', 'exit', 'silent', 'spin'):
        with pytest.raises(Denied, match='mandatory guardrail plugin:probe:pre_invoke failed'):
            await bench.world.dispatcher.call('alice', ECHO, {'q': q})
        bench.host.workers[0].failures = 0                    # keep the restart budget for the next probe
    assert bench.world.unary.calls == []
    result = await bench.world.dispatcher.call('alice', ECHO, {'q': 'allow'})
    assert result.value['echo'] == {'q': 'allow'}
    assert bench.host.workers[0].started >= 6
    assert any(e['kind'] == 'hook.failed' for e in bench.world.reg.audit.events())


@contained
async def test_repeated_failures_stop_restarts_and_keep_denying(bench):
    for _ in range(plugins_module.MAX_FAILURES):
        with pytest.raises(Denied):
            await bench.world.dispatcher.call('alice', ECHO, {'q': 'exit'})
    started = bench.host.workers[0].started
    with pytest.raises(Denied):
        await bench.world.dispatcher.call('alice', ECHO, {'q': 'allow'})
    assert bench.host.workers[0].started == started


@contained
async def test_a_plugin_never_receives_the_principal_or_credentials(bench, tmp_path):
    # The request the plugin sees: stage, capability, payload kind, mode and payload only.
    seen = []
    original = bench.host.workers[0].call

    async def spy(request, timeout):
        seen.append(request)
        return await original(request, timeout)
    bench.host.workers[0].call = spy
    await bench.world.dispatcher.call('alice', ECHO, {'q': 'allow'})
    assert set(seen[0]) == {'stage', 'capability_id', 'payload_kind', 'mode', 'payload'}


@contained
async def test_an_optional_plugin_hook_is_skipped_when_it_fails(tmp_path):
    b = Bench(tmp_path, hooks=[{'stage': 'pre_invoke', 'capabilities': [ECHO], 'mandatory': False}])
    try:
        result = await b.world.dispatcher.call('alice', ECHO, {'q': 'garbage'})
        assert result.value['echo'] == {'q': 'garbage'}
    finally:
        await b.close()


@contained
async def test_stopping_kills_the_sandbox(bench):
    await bench.world.dispatcher.call('alice', ECHO, {'q': 'allow'})
    process = bench.host.workers[0].process
    assert process is not None and process.returncode is None
    await bench.host.stop()
    assert process.returncode is not None
    await asyncio.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.killpg(process.pid, 0)


def test_no_per_user_process_limit_is_applied():
    """RLIMIT_NPROC counts every thread of the real user, OmniLink's own included, so
    under any non-root user it made bubblewrap fail ("Creating new namespace failed:
    Resource temporarily unavailable") and no plugin could start. CI found it on its
    unprivileged runner in 6a.1; as root the limit is not enforced, which hid it. New
    processes are refused by the seccomp filter instead."""
    command = plugins_module.sandbox_command(plugins_module.Containment('/usr/bin/bwrap', '/usr/bin/prlimit',
                                                                        sys.executable, sys.base_prefix),
                                             Path('/tmp'), 'plugin.py', 3, 1 << 20)
    assert not any(part.startswith('--nproc') for part in command)
    assert 'nproc' not in plugins_module.LIMITS
