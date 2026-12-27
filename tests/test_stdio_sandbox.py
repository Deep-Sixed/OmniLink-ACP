"""Phase 5c-3a: stdio upstreams run in a bubblewrap sandbox by default; descendants
cannot outlive it; the operator's sandbox: false is audited; no bubblewrap, no start;
a pipe close that misses its deadline is reported."""
import asyncio
import json
import logging
import os
import shutil
import socket
import sys
import time
from pathlib import Path

import pytest

from omnilink import stdio_sandbox
from omnilink.core.registry import Registry
from omnilink.core.store import Store
from omnilink.mcp_backend import ServerConfigError, build_transport, parse_server
from omnilink.stdio_sandbox import SandboxError, StdioSandbox
from omnilink.transports import StdioAdapter

PROBE = str(Path(__file__).with_name('sandbox_probe_upstream.py'))
MOCK = str(Path(__file__).with_name('mock_upstream.py'))

sandboxed = pytest.mark.skipif(
    shutil.which('bwrap') is None,
    reason='bubblewrap is needed to sandbox stdio upstreams (OMNILINK_REQUIRE_SANDBOX=1 makes this a failure)')
if os.environ.get('OMNILINK_REQUIRE_SANDBOX') == '1':
    sandboxed = pytest.mark.skipif(False, reason='')


def python_paths():
    """What a Python upstream from this test environment needs to read."""
    return tuple(sorted({sys.prefix, sys.base_prefix, str(Path(__file__).parent)}))


def test_the_sandbox_is_parsed_stored_only_when_it_differs_and_validated(tmp_path):
    base = {'namespace': 'local', 'transport': 'stdio', 'command': sys.executable, 'args': [MOCK]}
    _, destination, _, _ = parse_server(base)
    assert 'sandbox' not in destination                         # the default sandbox
    assert StdioSandbox.from_destination(destination) == StdioSandbox()
    _, destination, _, _ = parse_server({**base, 'sandbox': {'network': True, 'read': ['/opt/tool', '/opt/tool'],
                                                             'write': [str(tmp_path)]}})
    assert destination['sandbox'] == {'network': True, 'read': ['/opt/tool'], 'write': [str(tmp_path)]}
    _, destination, _, _ = parse_server({**base, 'sandbox': False})
    assert destination['sandbox'] is False and StdioSandbox.from_destination(destination) is None
    for bad, message in (('yes', 'object or false'), ({'net': True}, 'unknown sandbox fields'),
                         ({'network': 'yes'}, 'network must be'), ({'read': ['relative']}, 'absolute paths'),
                         ({'write': ['/']}, 'cannot name'), ({'read': ['/proc']}, 'cannot name')):
        with pytest.raises(ServerConfigError, match=message):
            parse_server({**base, 'sandbox': bad})


def test_without_bubblewrap_a_sandboxed_upstream_is_never_started(monkeypatch):
    monkeypatch.setattr(stdio_sandbox.shutil, 'which', lambda name: None)
    with pytest.raises(SandboxError, match='bubblewrap'):
        StdioAdapter(sys.executable, (MOCK,)).client()
    # The operator's explicit opt-out still runs (Phase 2b behaviour).
    assert StdioAdapter(sys.executable, (MOCK,), sandbox=None).client() is not None


async def test_through_the_adapter_a_missing_sandbox_sends_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(stdio_sandbox.shutil, 'which', lambda name: None)
    _, destination, ref, flags = parse_server({'namespace': 'local', 'transport': 'stdio',
                                               'command': sys.executable, 'args': [MOCK]})
    transport = build_transport(destination, ref, flags)
    with pytest.raises(SandboxError):
        await transport.discover()


def test_the_opt_out_is_audited_when_registered_and_when_changed(tmp_path):
    store = Store(tmp_path / 'audit.db')
    reg = Registry(store)
    _, sandboxed_destination, _, _ = parse_server({'namespace': 'boxed', 'transport': 'stdio',
                                                   'command': sys.executable, 'args': [MOCK]})
    boxed = reg.register_upstream('boxed', 'mcp', sandboxed_destination)
    assert reg.audit.events('upstream.unsandboxed') == []
    _, open_destination, _, _ = parse_server({'namespace': 'open', 'transport': 'stdio', 'sandbox': False,
                                              'command': sys.executable, 'args': [MOCK]})
    opened = reg.register_upstream('open', 'mcp', open_destination)
    reg.update_upstream(boxed, destination=open_destination)
    events = reg.audit.events('upstream.unsandboxed')
    assert [e['upstream_id'] for e in events] == [opened, boxed]
    assert all('opt-out' in json.loads(e['detail'])['reason'] for e in events)
    store.close()


@sandboxed
async def test_a_sandboxed_upstream_works_and_sees_only_what_it_was_given(tmp_path):
    secret = Path.home() / f'.omnilink-sandbox-secret-{os.getpid()}'
    secret.write_text('the gateway user\'s file')
    readonly, writable = tmp_path / 'readonly', tmp_path / 'writable'
    readonly.mkdir()
    writable.mkdir()
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    port = listener.getsockname()[1]
    try:
        adapter = StdioAdapter(sys.executable, (PROBE,), cwd=str(tmp_path),
                               sandbox=StdioSandbox(read=python_paths() + (str(readonly),), write=(str(writable),)))
        assert {t.name for t in await adapter.discover()} >= {'probe', 'spawn'}
        result = await adapter.invoke('probe', {'secret': str(secret), 'readonly': str(readonly / 'x'),
                                                'writable': str(writable / 'x'), 'port': port})
        report = result.structured_content
        assert report['uid'] == 65534 and report['pid'] < 10           # its own user and PID namespace
        assert report['secret'] is False                                # the home directory is not in view
        assert report['readonly'] is False and report['writable'] is True
        assert report['network'] is False                               # no network without network: true
        assert (writable / 'x').read_text() == 'x'
        with_network = StdioAdapter(sys.executable, (PROBE,), cwd=str(tmp_path),
                                    sandbox=StdioSandbox(network=True, read=python_paths()))
        result = await with_network.invoke('probe', {'secret': str(secret), 'readonly': '/usr/x',
                                                     'writable': '/usr/x', 'port': port})
        assert result.structured_content['network'] is True
    finally:
        listener.close()
        secret.unlink()


@sandboxed
async def test_descendants_die_with_the_session_whatever_session_they_moved_to(tmp_path):
    heartbeat = tmp_path / 'heartbeat'
    adapter = StdioAdapter(sys.executable, (PROBE,), cwd=str(tmp_path),
                           sandbox=StdioSandbox(read=python_paths(), write=(str(tmp_path),)))
    assert (await adapter.invoke('spawn', {'heartbeat': str(heartbeat)})).structured_content is not None
    for _ in range(50):
        if heartbeat.exists():
            break
        await asyncio.sleep(0.1)
    assert heartbeat.exists()
    # The session is closed: the grandchild, in a session of its own, must have died too.
    await asyncio.sleep(0.5)
    last = heartbeat.read_text()
    await asyncio.sleep(1.0)
    assert heartbeat.read_text() == last, 'a descendant outlived the sandboxed session'


@sandboxed
async def test_the_sandboxed_process_is_refused_the_blocked_system_calls(tmp_path):
    script = tmp_path / 'seccomp_probe.py'
    script.write_text('import ctypes, os\n'
                      'libc = ctypes.CDLL(None, use_errno=True)\n'
                      'r = libc.unshare(0x10000000)\n'                       # CLONE_NEWUSER
                      'print("unshare", r, ctypes.get_errno())\n'
                      'pid = os.fork()\n'                                    # processes are allowed
                      'if pid == 0:\n    os._exit(7)\n'
                      'print("fork", os.waitpid(pid, 0)[1] >> 8)\n')
    python, args = stdio_sandbox.command(StdioSandbox(read=python_paths() + (str(tmp_path),)), sys.executable,
                                         [str(script)], '/')
    process = await asyncio.create_subprocess_exec(python, *args, stdout=asyncio.subprocess.PIPE)
    out, _ = await asyncio.wait_for(process.communicate(), 30)
    assert b'unshare -1 1' in out                                             # EPERM
    assert b'fork 7' in out


async def test_a_pipe_close_that_misses_its_deadline_is_reported(caplog):
    adapter = StdioAdapter(sys.executable, (MOCK,), sandbox=None)
    object.__setattr__(adapter, 'cleanup_timeout', 0.2)

    class Stuck:
        returncode, pid = 0, 0

        async def wait(self):
            return 0

        async def aclose(self):
            await asyncio.sleep(10)

    started = time.monotonic()
    with caplog.at_level(logging.WARNING, logger='omnilink.transports'):
        await adapter._reap([Stuck()], 'stuck')
    assert time.monotonic() - started < 2
    assert any('pipes' in r.getMessage() and 'exceeded' in r.getMessage() for r in caplog.records)
