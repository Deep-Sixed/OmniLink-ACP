"""Phase 5c-3b: MCP cancellation and session qualification against a non-Python
upstream (the official TypeScript SDK, pinned in tests/interop): the Phase 2a rows.

Each test drives the MCP adapter's own transports (as a call through the core does)
against tests/interop/mcp_server.mjs, which records what it received."""
import asyncio
import contextlib
import json
import subprocess

import httpx
import pytest

from omnilink.transports import HTTPAdapter, StdioAdapter

from conftest import free_port
from interop_support import INTEROP, needs_node, require_node

SERVER = str(INTEROP / 'mcp_server.mjs')
LOCAL = ('127.0.0.1',)

pytestmark = needs_node


def events(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


async def until(predicate, timeout=15.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if predicate():
            return
        await asyncio.sleep(0.02)
    pytest.fail('condition not reached')


@contextlib.asynccontextmanager
async def http_server(tmp_path, mode, *flags):
    log = tmp_path / f'{mode}.jsonl'
    port = free_port()
    process = subprocess.Popen([require_node(), SERVER, mode, str(log), str(port), *flags], cwd=INTEROP,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        await until(lambda: any(e['event'] == 'ready' for e in events(log)))
        yield f'http://127.0.0.1:{port}', log
    finally:
        process.terminate()
        process.wait(10)


async def cancel_while_waiting(adapter, log, label='a'):
    """Start ``wait``, cancel it once the upstream started it, and return the report."""
    report = {}
    task = asyncio.create_task(adapter.invoke('wait', {'label': label}, report))
    await until(lambda: any(e['event'] == 'started' and e['label'] == label for e in events(log)))
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    return report


def adapter_for(url):
    a = HTTPAdapter(url + '/mcp', allow_private=LOCAL)
    object.__setattr__(a, 'cleanup_timeout', 3.0)
    return a


async def test_a_non_python_stdio_upstream_receives_the_cancellation_in_order(tmp_path):
    log = tmp_path / 'stdio.jsonl'
    adapter = StdioAdapter(require_node(), (SERVER, 'stdio', str(log)), cwd=str(INTEROP), sandbox=None)
    object.__setattr__(adapter, 'cleanup_timeout', 3.0)
    report = await cancel_while_waiting(adapter, log)
    # Confirmed in order: the TypeScript server processed the notice before the ping,
    # so the call was cancelled before the session closed.
    assert report == {'stage': 'dispatched', 'cancel': 'sent'}
    started = next(e for e in events(log) if e['event'] == 'started')
    cancelled = [e for e in events(log) if e['event'] == 'cancelled']
    assert [c['requestId'] for c in cancelled] == [started['requestId']]
    assert not any(e['event'] == 'completed' for e in events(log))


async def test_a_stateful_http_upstream_cancels_the_call_and_its_session_is_released(tmp_path):
    async with http_server(tmp_path, 'stateful') as (url, log):
        adapter = adapter_for(url)
        report = await cancel_while_waiting(adapter, log)
        assert report == {'stage': 'dispatched', 'cancel': 'sent'}
        started = next(e for e in events(log) if e['event'] == 'started')
        assert [e['requestId'] for e in events(log) if e['event'] == 'cancelled'] == [started['requestId']]
        assert (await adapter.invoke('echo', {'value': 'after'})).content[0].text == 'after'
        # Teardown: every session OmniLink opened was closed (DELETE), the cancelled one too.
        await until(lambda: sum(e['event'] == 'session_closed' for e in events(log)) == 2)
        async with httpx.AsyncClient() as http:
            assert (await http.get(url + '/open')).json() == {'open': 0}


async def test_a_stateless_http_upstream_cannot_confirm_a_cancellation(tmp_path):
    async with http_server(tmp_path, 'stateless') as (url, log):
        report = await cancel_while_waiting(adapter_for(url), log)
        # The notice reached a transport of its own, which knows nothing of the call:
        # OmniLink says so rather than reporting the ping's reply as a confirmation.
        assert report == {'stage': 'dispatched', 'cancel': 'unconfirmed'}
        assert any(e['event'] == 'cancel_received' for e in events(log))
        # Whether the call stops is up to the upstream's own teardown (closing the call's
        # stream may abort it, depending on timing); the notice cannot be what stops it.


async def test_a_failed_notice_delivery_is_reported_as_failed(tmp_path):
    async with http_server(tmp_path, 'stateful', '--fail-cancel') as (url, log):
        report = await cancel_while_waiting(adapter_for(url), log)
        assert report == {'stage': 'dispatched', 'cancel': 'failed'}
        assert any(e['event'] == 'refused_cancel' for e in events(log))
        assert not any(e['event'] == 'cancel_received' for e in events(log))         # the notice never arrived
        # Observed: the TypeScript server still aborts the call when OmniLink closes the
        # session (the call's own stream ends); OmniLink does not claim that as delivery.
        kinds = [e['event'] for e in events(log)]
        if 'cancelled' in kinds:
            assert kinds.index('refused_cancel') < kinds.index('cancelled')


async def test_cancelling_before_the_call_is_sent_sends_no_call(tmp_path):
    async with http_server(tmp_path, 'stateful') as (url, log):
        adapter = adapter_for(url)
        report = {}
        task = asyncio.create_task(adapter.invoke('wait', {'label': 'early'}, report))
        while report.get('stage') != 'session':           # the session is being opened
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert report['stage'] == 'session' and 'cancel' not in report
        await asyncio.sleep(0.3)
        assert not any(e['event'] == 'started' for e in events(log))           # the tool was never requested
        async with httpx.AsyncClient() as http:
            await until(lambda: True)
            assert (await http.get(url + '/open')).json() == {'open': 0}


async def test_repeated_cancellation_sends_one_notice(tmp_path):
    async with http_server(tmp_path, 'stateful') as (url, log):
        adapter = adapter_for(url)
        report = {}
        task = asyncio.create_task(adapter.invoke('wait', {'label': 'twice'}, report))
        await until(lambda: any(e['event'] == 'started' for e in events(log)))
        task.cancel()
        await asyncio.sleep(0)
        task.cancel()                                       # again, while the first is being handled
        with pytest.raises(asyncio.CancelledError):
            await task
        assert report['cancel'] == 'sent'
        assert sum(e['event'] == 'cancel_received' for e in events(log)) == 1
        assert sum(e['event'] == 'cancelled' for e in events(log)) == 1


async def test_concurrent_calls_never_share_a_session_and_cancel_independently(tmp_path):
    async with http_server(tmp_path, 'stateful') as (url, log):
        adapter = adapter_for(url)
        reports = {'a': {}, 'b': {}}
        tasks = {k: asyncio.create_task(adapter.invoke('wait', {'label': k}, reports[k])) for k in reports}
        await until(lambda: {e['label'] for e in events(log) if e['event'] == 'started'} == {'a', 'b'})
        sessions = {e['label']: e['session'] for e in events(log) if e['event'] == 'started'}
        assert sessions['a'] != sessions['b']                # each invocation owns its session
        tasks['a'].cancel()
        with pytest.raises(asyncio.CancelledError):
            await tasks['a']
        await asyncio.sleep(0.3)
        assert [e['label'] for e in events(log) if e['event'] == 'cancelled'] == ['a']    # b is untouched
        assert not tasks['b'].done()
        tasks['b'].cancel()
        with pytest.raises(asyncio.CancelledError):
            await tasks['b']
        assert reports['a']['cancel'] == reports['b']['cancel'] == 'sent'
        async with httpx.AsyncClient() as http:
            await until(lambda: sum(e['event'] == 'session_closed' for e in events(log)) == 2)
            assert (await http.get(url + '/open')).json() == {'open': 0}
