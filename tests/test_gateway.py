import dataclasses
import asyncio
import contextlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from mcp.types import Tool

from omnilink.auth import ClientRegistry, RegistryTokenVerifier, hash_token, new_token
from omnilink.gateway import Grants, Upstream, build_gateway
from omnilink.transports import ClientAdapter, HTTPAdapter, StdioAdapter as _StdioAdapter


@dataclasses.dataclass(frozen=True)
class StdioAdapter(_StdioAdapter):
    """Phase 2b's behaviour, outside the 5c-3a sandbox (tests/test_stdio_sandbox.py covers it)."""
    sandbox: object = None

from conftest import CLIENT_VERSION, RawMCP, client, free_port, registry_for, serve, UPSTREAM_PYTHON

MOCK = str(Path(__file__).with_name('mock_upstream.py'))

@pytest.fixture(params=['stdio', 'http'])
async def adapter(request):
    if request.param == 'stdio':
        yield StdioAdapter(UPSTREAM_PYTHON, (MOCK,))
        return
    port = free_port()
    process = subprocess.Popen([UPSTREAM_PYTHON, MOCK, str(port)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    transport = HTTPAdapter(f'http://127.0.0.1:{port}/mcp', allow_private=('127.0.0.1',))
    try:
        for _ in range(100):
            try:
                await transport.discover()
                break
            except Exception:
                await asyncio.sleep(.1)
        else:
            pytest.fail('mock HTTP upstream failed to start')
        yield transport
    finally:
        process.terminate()
        process.wait(timeout=10)

async def gateway_for(upstreams, clients):
    """Gateway with registry-backed auth; returns (gateway, tokens by client ID)."""
    registry, tokens = registry_for(clients)
    gateway = await build_gateway(upstreams, registry, RegistryTokenVerifier(registry))
    return gateway, tokens

async def test_initialize_discover_invoke(adapter):
    gateway, tokens = await gateway_for([Upstream('mock', adapter)], {'alice': {'mcp:mock/echo'}})
    async with serve(gateway) as url, client(url, tokens['alice']) as c:
        assert [t.name for t in await c.list_tools()] == ['mock__echo']
        result = await c.call_tool('mock__echo', {'value': 'round trip'})
        assert result.content[0].text == 'round trip'
        with pytest.raises(ToolError):
            await c.call_tool('mock__fail', {})

def write_clients(path, entries):
    path.write_text(json.dumps({'clients': entries}))

async def test_default_deny_and_revocation(adapter, tmp_path):
    token = new_token()
    config = tmp_path / 'gateway.json'
    entry = {'id': 'alice', 'token_sha256': hash_token(token), 'allow': []}
    write_clients(config, [entry])
    registry = ClientRegistry.from_file(config)
    gateway = await build_gateway([Upstream('mock', adapter)], registry,
                                  RegistryTokenVerifier(registry))
    async with serve(gateway) as url:
        c = client(url, token)
        await c.__aenter__()
        try:
            assert await c.list_tools() == []
            with pytest.raises(ToolError):
                await c.call_tool('mock__echo', {'value': 'hidden'})
            write_clients(config, [{**entry, 'allow': ['mcp:mock/echo']}])
            assert [t.name for t in await c.list_tools()] == ['mock__echo']
            assert (await c.call_tool('mock__echo', {'value': 'granted'})).content[0].text == 'granted'
            # Revocation applies to the open session's next request.
            write_clients(config, [{**entry, 'allow': ['mcp:mock/echo'], 'revoked': True}])
            with pytest.raises(Exception):
                await c.call_tool('mock__echo', {'value': 'revoked'})
        finally:
            with contextlib.suppress(Exception):  # the revoked session's DELETE is refused too
                await c.__aexit__(None, None, None)
        with pytest.raises(Exception):
            async with client(url, token) as again:
                await again.list_tools()

async def test_error_and_cancellation(adapter, tmp_path):
    gateway, tokens = await gateway_for([Upstream('mock', adapter)],
                                        {'alice': {'mcp:mock/fail', 'mcp:mock/wait', 'mcp:mock/echo'}})
    async with serve(gateway) as url, client(url, tokens['alice']) as c, httpx.AsyncClient(timeout=30) as http:
        with pytest.raises(ToolError):
            await c.call_tool('mock__fail', {})
        marker = tmp_path / 'execution'
        raw = RawMCP(url, tokens['alice'], CLIENT_VERSION)
        if not raw.modern:
            await raw.open(http)
        call = {'name': 'mock__wait', 'arguments': {'marker': str(marker)}}
        task = asyncio.create_task(raw.post(http, 'tools/call', call, 7))
        try:
            async with asyncio.timeout(10):
                while not marker.with_suffix('.started').exists():
                    await asyncio.sleep(.02)
            pid = int(marker.with_suffix('.started').read_text())
            if raw.modern:
                task.cancel()             # closing the response stream is the cancellation
            else:
                await raw.post(http, 'notifications/cancelled', {'requestId': 7})
                # The caller receives a cancellation response, not a timeout or a result.
                async with asyncio.timeout(10):
                    assert raw.answer(await task)['error']['message'] == 'Request cancelled'
            async with asyncio.timeout(10):
                while not marker.with_suffix('.cancelled').exists():
                    await asyncio.sleep(.02)
            assert not marker.with_suffix('.completed').exists()
            if isinstance(adapter, StdioAdapter):
                async with asyncio.timeout(10):
                    while True:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            break
                        await asyncio.sleep(.02)
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        result = await c.call_tool('mock__echo', {'value': 'still usable'})
        assert result.content[0].text == 'still usable'

async def test_namespace_validation(adapter):
    with pytest.raises(ValueError, match='Duplicate'):
        await build_gateway([Upstream('same', adapter), Upstream('same', adapter)])
    with pytest.raises(ValueError, match='Invalid namespace'):
        await build_gateway([Upstream('bad__namespace', adapter)])
    gateway, tokens = await gateway_for([Upstream('one', adapter), Upstream('two', adapter)],
                                        {'alice': {'mcp:one/echo', 'mcp:two/echo'}})
    async with serve(gateway) as url, client(url, tokens['alice']) as c:
        assert {t.name for t in await c.list_tools()} == {'one__echo', 'two__echo'}

BOUND = .2
TOLERANCE = 2.0  # scheduling slack on loaded CI runners

def staged_adapter(hang: str):
    """Fake adapter whose named stage ('ping', 'exit' or 'none') never returns."""
    started = asyncio.Event()

    async def stage(name):
        if name == hang:
            await asyncio.Event().wait()

    class Session:
        async def send_ping(self):
            await stage('ping')

    class FakeClient:
        protocol_version = '2025-11-25'
        session = Session()
        async def __aenter__(self):
            return self
        async def __aexit__(self, *exc):
            await stage('exit')
        async def call_tool_mcp(self, name, arguments):
            started.set()
            if arguments.get('block'):
                await asyncio.Event().wait()
            return 'result'

    class Staged(ClientAdapter):
        cleanup_timeout = BOUND
        def client(self):
            return FakeClient()

    return Staged(), started

@pytest.mark.parametrize('hang, warning', [
    ('ping', 'unconfirmed'), ('exit', 'close')])
async def test_cancellation_cleanup_stage_is_bounded(hang, warning, caplog):
    adapter, started = staged_adapter(hang)
    task = asyncio.create_task(adapter.invoke('wait', {'block': True}))
    async with asyncio.timeout(5):
        await started.wait()
    begin = asyncio.get_running_loop().time()
    task.cancel()
    async with asyncio.timeout(5):
        with pytest.raises(asyncio.CancelledError):
            await task
    elapsed = asyncio.get_running_loop().time() - begin
    assert BOUND * .9 <= elapsed < BOUND * 2 + TOLERANCE
    assert any(warning in r.getMessage() for r in caplog.records)

async def test_successful_call_reports_hanging_close(caplog):
    adapter, _ = staged_adapter('exit')
    begin = asyncio.get_running_loop().time()
    async with asyncio.timeout(5):
        assert await adapter.invoke('echo', {}) == 'result'
    elapsed = asyncio.get_running_loop().time() - begin
    assert BOUND * .9 <= elapsed < BOUND + TOLERANCE
    messages = [r.getMessage() for r in caplog.records]
    assert any('close' in m and 'completed' in m for m in messages)

async def test_clean_cancellation_logs_nothing(caplog):
    adapter, started = staged_adapter('none')
    task = asyncio.create_task(adapter.invoke('wait', {'block': True}))
    async with asyncio.timeout(5):
        await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not [r for r in caplog.records if r.name == 'omnilink.transports']

async def test_collision_and_transport_failure():
    class Duplicate:
        async def discover(self):
            return [Tool(name='echo', inputSchema={}), Tool(name='echo', inputSchema={})]
    with pytest.raises(ValueError, match='colliding'):
        await build_gateway([Upstream('mock', Duplicate())])
    class Broken:
        async def discover(self):
            raise ConnectionError('offline')
    with pytest.raises(ConnectionError):
        await build_gateway([Upstream('mock', Broken())])

def _other_free_port(port):
    # The management listener's port (since 3b-1): a free one, never port + 1 by chance.
    other = free_port()
    while other == port:
        other = free_port()
    return other


async def test_cli_mcp_endpoint(tmp_path):
    port = free_port()
    token = new_token()
    config = tmp_path / 'gateway.json'
    config.write_text(json.dumps({
        'servers': [{'namespace': 'mock', 'transport': 'stdio', 'sandbox': False,
                     'command': UPSTREAM_PYTHON, 'args': [MOCK]}],
        'clients': [{'id': 'alice', 'token_sha256': hash_token(token),
                     'allow': ['mcp:mock/echo']}]}))
    process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--config', str(config),
                                '--port', str(port), '--admin-port', str(_other_free_port(port))],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f'http://127.0.0.1:{port}/mcp'
    try:
        for _ in range(100):
            try:
                async with client(url, token) as c:
                    tools = await c.list_tools()
                break
            except Exception:
                if process.poll() is not None:
                    pytest.fail('CLI exited before readiness')
                await asyncio.sleep(.1)
        else:
            pytest.fail('gateway not ready')
        assert [t.name for t in tools] == ['mock__echo']
        async with client(url, token) as c:
            result = await c.call_tool('mock__echo', {'value': 'over HTTP'})
        assert result.content[0].text == 'over HTTP'
        with pytest.raises(Exception):
            async with client(url) as anonymous:
                await anonymous.list_tools()
    finally:
        process.terminate()
        process.wait(timeout=10)

def test_cli_rejects_legacy_allow_tools(tmp_path):
    config = tmp_path / 'gateway.json'
    config.write_text(json.dumps({'servers': [], 'allow_tools': ['mock__echo']}))
    run = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(config)],
                         capture_output=True, text=True, timeout=30)
    assert run.returncode != 0 and 'per client' in run.stderr

def test_cli_rejects_per_client_allow_tools(tmp_path):
    config = tmp_path / 'gateway.json'
    config.write_text(json.dumps({'servers': [], 'clients': [
        {'id': 'alice', 'token_sha256': hash_token(new_token()), 'allow_tools': ['mock__echo']}]}))
    run = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(config)],
                         capture_output=True, text=True, timeout=30)
    assert run.returncode != 0
    assert 'allow_tools was replaced by allow' in run.stderr and 'mcp:mock/echo' in run.stderr

STUBBORN = str(Path(__file__).with_name('stubborn_upstream.py'))

def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True

@pytest.mark.skipif(os.name != 'posix', reason='process-group kill is POSIX')
@pytest.mark.parametrize('bound', [1.0, 5.0])
async def test_stubborn_stdio_child_is_killed_and_reaped(bound, tmp_path, caplog):
    class Stubborn(StdioAdapter):
        cleanup_timeout = bound
    adapter = Stubborn(sys.executable, (STUBBORN,))
    marker = tmp_path / 'pid'
    result = await adapter.invoke('hang_on_exit', {'marker': str(marker)})
    # From when the tool ran (it writes the marker): starting Python and the server is
    # not part of the bound, and takes seconds on a loaded runner.
    elapsed = time.time() - marker.stat().st_mtime
    pid = int(marker.read_text())
    try:
        assert result.content[0].text == 'ok'
        # Caller wait: the session close bound plus kill/reap and scheduling slack.
        assert elapsed < bound + TOLERANCE + 1
        assert not pid_alive(pid), 'stubborn upstream outlived the invocation'
        assert any('sent SIGKILL to its process group' in r.getMessage() for r in caplog.records)
    finally:
        if pid_alive(pid):
            os.kill(pid, 9)

def raising_adapter(fail: str):
    """Fake adapter whose named stage ('ping' or 'exit') raises."""
    started = asyncio.Event()

    async def stage(name):
        if name == fail:
            raise ConnectionError('upstream detail that must not be logged')

    class Session:
        async def send_ping(self):
            await stage('ping')

    class FakeClient:
        protocol_version = '2025-11-25'
        session = Session()
        async def __aenter__(self):
            return self
        async def __aexit__(self, *exc):
            await stage('exit')
        async def call_tool_mcp(self, name, arguments):
            started.set()
            if arguments.get('block'):
                await asyncio.Event().wait()
            return 'result'

    class Raising(ClientAdapter):
        cleanup_timeout = BOUND
        def client(self):
            return FakeClient()

    return Raising(), started

@pytest.mark.parametrize('fail', ['ping', 'exit'])
async def test_cleanup_exception_does_not_replace_cancellation(fail, caplog):
    adapter, started = raising_adapter(fail)
    task = asyncio.create_task(adapter.invoke('wait', {'block': True}))
    async with asyncio.timeout(5):
        await started.wait()
    task.cancel()
    async with asyncio.timeout(5):
        with pytest.raises(asyncio.CancelledError):
            await task
    messages = [r.getMessage() for r in caplog.records]
    assert any('failed: ConnectionError' in m for m in messages)
    assert not any('must not be logged' in m for m in messages)

async def test_close_exception_does_not_replace_result(caplog):
    adapter, _ = raising_adapter('exit')
    assert await adapter.invoke('echo', {}) == 'result'
    assert any('close' in r.getMessage() and 'failed: ConnectionError' in r.getMessage()
               for r in caplog.records)

async def test_deadline_detected_when_sdk_suppresses_cancellation(caplog):
    # Emulates FastMCP's _disconnect: it swallows the CancelledError our deadline
    # delivers, then waits again inside its own shield.
    import contextlib
    import anyio

    class SuppressingClient:
        protocol_version = '2025-11-25'
        _disconnect_timeout = None
        async def __aenter__(self):
            return self
        async def __aexit__(self, *exc):
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.Event().wait()
            with anyio.CancelScope(shield=True):
                await asyncio.sleep(.3)
        async def call_tool_mcp(self, name, arguments):
            return 'result'

    class Suppressing(ClientAdapter):
        cleanup_timeout = BOUND
        def client(self):
            return SuppressingClient()

    begin = asyncio.get_running_loop().time()
    async with asyncio.timeout(5):
        assert await Suppressing().invoke('echo', {}) == 'result'
    elapsed = asyncio.get_running_loop().time() - begin
    assert elapsed < BOUND + .3 + TOLERANCE
    assert any('exceeded' in r.getMessage() for r in caplog.records)


async def wait_for_pid(marker):
    async with asyncio.timeout(15):
        while not marker.exists() or not marker.read_text():
            await asyncio.sleep(.02)
    return int(marker.read_text())


async def wait_dead(pid, seconds):
    async with asyncio.timeout(seconds):
        while pid_alive(pid):
            await asyncio.sleep(.05)


@pytest.mark.skipif(os.name != 'posix', reason='process-group kill is POSIX')
async def test_stubborn_discovery_is_reaped(tmp_path, caplog):
    class Stubborn(StdioAdapter):
        cleanup_timeout = 1.0
    marker = tmp_path / 'pid'
    adapter = Stubborn(sys.executable, (STUBBORN, '--hang-on-exit', str(marker)))
    begin = asyncio.get_running_loop().time()
    tools = await adapter.discover()
    elapsed = asyncio.get_running_loop().time() - begin
    pid = int(marker.read_text())
    try:
        assert [t.name for t in tools] == ['hang_on_exit']
        assert elapsed < 1.0 + TOLERANCE + 2  # startup plus bounded close and reap
        await wait_dead(pid, 2)
        assert any('sent SIGKILL to its process group' in r.getMessage() for r in caplog.records)
    finally:
        if pid_alive(pid):
            os.kill(pid, 9)


@pytest.mark.skipif(os.name != 'posix', reason='process-group kill is POSIX')
@pytest.mark.parametrize('operation', ['discover', 'invoke'])
async def test_cancellation_during_startup_reaps_child(operation, tmp_path):
    class Stubborn(StdioAdapter):
        cleanup_timeout = 1.0
    marker = tmp_path / 'pid'
    adapter = Stubborn(sys.executable, (STUBBORN, '--slow-start', str(marker)))
    call = adapter.discover() if operation == 'discover' else adapter.invoke('hang_on_exit', {'marker': '/dev/null'})
    task = asyncio.create_task(call)
    pid = await wait_for_pid(marker)
    try:
        task.cancel()
        async with asyncio.timeout(10):
            with pytest.raises(asyncio.CancelledError):
                await task
        await wait_dead(pid, 3)
    finally:
        if pid_alive(pid):
            os.kill(pid, 9)


LOOP_ENDS_DURING_CLOSE = """
import asyncio, sys
from omnilink.transports import StdioAdapter

closing = asyncio.Event()

class Stubborn(StdioAdapter):
    cleanup_timeout = 5.0
    async def _close(self, *args):
        closing.set()
        await super()._close(*args)

async def main():
    global call
    adapter = Stubborn(sys.executable, (sys.argv[1],), sandbox=None)
    call = asyncio.create_task(adapter.invoke('hang_on_exit', {'marker': sys.argv[2]}))
    close = asyncio.create_task(closing.wait())
    await asyncio.wait({call, close}, return_when=asyncio.FIRST_COMPLETED)
    assert not call.done(), 'the call ended before its close: ' + repr(call)
    await asyncio.sleep(float(sys.argv[3]))

asyncio.run(main())
"""


@pytest.mark.skipif(os.name != 'posix', reason='process-group kill is POSIX')
@pytest.mark.parametrize('into_the_close', [.3, 1.5])
async def test_an_event_loop_that_ends_during_a_close_reaps_the_child_and_stops(into_the_close, tmp_path):
    # asyncio.run ends by cancelling every task once, the SDK's own included. That cuts
    # the SDK's shutdown of the child short, and its reader then waits, shielded, for the
    # end of the child's output: for ever, unless the child is killed. In a process of its
    # own, so that the failure is a timeout here and not a suite that hangs.
    marker = tmp_path / 'pid'
    gateway = subprocess.Popen([sys.executable, '-c', LOOP_ENDS_DURING_CLOSE, STUBBORN, str(marker),
                                str(into_the_close)], stderr=subprocess.DEVNULL)
    try:
        assert await asyncio.to_thread(gateway.wait, 40) == 0
        await wait_dead(int(marker.read_text()), 3)
    finally:
        gateway.kill()
        gateway.wait()
        if marker.exists() and pid_alive(int(marker.read_text())):
            os.kill(int(marker.read_text()), 9)


class FakeProcess:
    def __init__(self, wait_error=None):
        self.pid, self.returncode, self.wait_error = 2 ** 22 + 12345, None, wait_error

    async def wait(self):
        if self.wait_error:
            raise self.wait_error
        await asyncio.Event().wait()

    async def aclose(self):
        pass


async def test_reap_reports_verified_outcomes_and_never_raises(monkeypatch, caplog):
    import signal as signal_module

    class Adapter(ClientAdapter):
        cleanup_timeout = BOUND

    def refuse(pid, sig):
        assert sig == signal_module.SIGKILL
        raise PermissionError

    monkeypatch.setattr(os, 'killpg', refuse)
    await Adapter()._reap([FakeProcess()], 'tool')
    messages = [r.getMessage() for r in caplog.records]
    assert any('not permitted' in m and 'still running after cleanup' in m for m in messages)
    assert not any('reaped (exit' in m for m in messages)
    caplog.clear()
    monkeypatch.setattr(os, 'killpg', lambda pid, sig: None)
    await Adapter()._reap([FakeProcess(RuntimeError('boom'))], 'tool')
    assert any('Reaping upstream process' in r.getMessage() and 'RuntimeError' in r.getMessage()
               for r in caplog.records)


@pytest.mark.skipif(os.name != 'posix', reason='stubborn child relies on POSIX signals')
async def test_pinned_sdk_honours_disconnect_timeout(tmp_path):
    # SDK upgrade gate for the private contracts the adapter relies on: the stdio
    # creation hook is installed, Client has _disconnect_timeout, and the real
    # disconnect honours it. Without the override, closing this child takes the
    # SDK's full stdin-wait plus SIGTERM escalation (about 4 seconds).
    import mcp.client.stdio as sdk_stdio
    from fastmcp.client.transports import StdioTransport
    from omnilink import transports
    assert sdk_stdio._create_platform_compatible_process is transports._recording_create_process
    marker = tmp_path / 'pid'
    sdk_client = Client(StdioTransport(sys.executable, [STUBBORN, '--hang-on-exit', str(marker)],
                                       env={}, keep_alive=False))
    assert sdk_client._disconnect_timeout >= 2  # default; the adapter overrides it
    sdk_client._disconnect_timeout = .4
    recorded = []
    token = transports._spawned.set(recorded)
    try:
        await sdk_client.__aenter__()
    finally:
        transports._spawned.reset(token)
    pid = await wait_for_pid(marker)
    try:
        assert [p.pid for p in recorded] == [pid], 'creation hook did not record the child'
        begin = asyncio.get_running_loop().time()
        await sdk_client.__aexit__(None, None, None)
        elapsed = asyncio.get_running_loop().time() - begin
        assert elapsed < 1.8, f'disconnect took {elapsed:.2f}s; _disconnect_timeout not honoured'
    finally:
        if pid_alive(pid):
            os.kill(pid, 9)
        for process in recorded:  # the cancelled SDK session leaves these pipes open
            await process.wait()
            await process.aclose()
