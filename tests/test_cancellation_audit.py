"""Every call that reached the send boundary leaves an ``invoke.result``, however the
caller goes away.

The MCP server cancels a request through an anyio cancel scope, which cancels the task
again at every await until it ends, unlike one ``task.cancel()``. Cleanup that awaits
must therefore be shielded, or it ends before the outcome is recorded."""
import asyncio
import contextlib
import json
import sqlite3
import sys
import threading
import time

import anyio
import httpx
import pytest

from omnilink.core.adapter import CancelResult, Event, EventKind, Limits
from omnilink.core.dispatch import Denied
from omnilink.core.hooks import HookVerdict, Stage
from omnilink.front import build_front

from conftest import CLIENT_VERSION, RawMCP, free_port, serve
from core_fixtures import World
from test_front import Setup, until

UNARY, STREAM = 'fakeunary:uni/echo', 'fakestream:str/watch'


class Waiting:
    """A guardrail that holds the call at its stage."""
    name, version, mandatory = 'waiting', '1', True

    def __init__(self, stage):
        self.stage, self.reached = stage, asyncio.Event()

    async def __call__(self, context):
        self.reached.set()
        await asyncio.sleep(3600)
        return HookVerdict.allow()


@contextlib.contextmanager
def opened(tmp_path, hooks=(), **limits):
    w = World(tmp_path / 'core.db', hooks=hooks, limits=Limits(**{'cancel_timeout': 0.2, 'hook_timeout': 30, **limits}))
    w.allow('alice', UNARY)
    w.allow('alice', STREAM)
    try:
        yield w
    finally:
        w.close()


def outcomes(audit):
    return [(d['status'], d['reason']) for d in (json.loads(e['detail']) for e in audit.events('invoke.result'))]


async def scope_cancelled(call, ready):
    """Run ``call`` and cancel it as the MCP server does, once ``ready``."""
    async with asyncio.timeout(10), anyio.create_task_group() as group:
        group.start_soon(call)
        while not ready():
            await asyncio.sleep(0.01)
        group.cancel_scope.cancel()


@pytest.mark.parametrize('result, text', [(CancelResult.CONFIRMED, 'confirmed'), (CancelResult.SENT, 'sent'),
                                          ('raise', 'unconfirmed'), ('hang', 'unconfirmed')])
async def test_a_cancelled_call_is_recorded_with_what_its_cancellation_achieved(tmp_path, result, text):
    with opened(tmp_path) as w:
        w.unary.behaviour, w.unary.cancel_result = 'hang', result
        await scope_cancelled(lambda: w.dispatcher.call('alice', UNARY, {}), lambda: w.unary.calls)
        assert outcomes(w.reg.audit) == [('uncertain', f'caller cancelled; cancellation {text}')]
        assert len(w.unary.cancels) == 1 and w.dispatcher._in_flight == 0


async def test_an_adapter_that_ignores_cancellation_is_abandoned_and_recorded(tmp_path):
    with opened(tmp_path, abandon_grace=0.2) as w:
        w.unary.behaviour = 'stubborn'
        started = time.monotonic()
        try:
            await scope_cancelled(lambda: w.dispatcher.call('alice', UNARY, {}), lambda: w.unary.calls)
            assert time.monotonic() - started < 5
            assert w.dispatcher.abandoned == 1 and [s for s, _ in outcomes(w.reg.audit)] == ['uncertain']
        finally:
            w.unary.released = True
            await asyncio.sleep(0.05)


async def test_a_second_cancellation_during_the_cleanup_still_leaves_a_record(tmp_path):
    with opened(tmp_path, cancel_timeout=30) as w:
        w.unary.behaviour, w.unary.cancel_result = 'hang', 'hang'
        task = asyncio.create_task(w.dispatcher.call('alice', UNARY, {}))
        for ready in (lambda: w.unary.calls, lambda: w.unary.cancels):
            await until(ready)
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert outcomes(w.reg.audit) == [('uncertain', 'caller cancelled; cancellation unconfirmed')]


async def test_a_caller_leaving_while_an_expired_call_is_cancelled(tmp_path):
    with opened(tmp_path) as w:
        w.unary.behaviour, w.unary.cancel_result = 'hang', 'hang'
        await scope_cancelled(lambda: w.dispatcher.call('alice', UNARY, {}, deadline=time.monotonic() + 0.5),
                              lambda: w.unary.cancels)
        assert outcomes(w.reg.audit) == [('uncertain', 'deadline exceeded; cancellation unconfirmed')]


async def test_a_call_that_finished_before_its_caller_left_is_recorded_as_finished(tmp_path):
    hook = Waiting(Stage.POST_INVOKE)
    with opened(tmp_path, hooks=[hook]) as w:
        await scope_cancelled(lambda: w.dispatcher.call('alice', UNARY, {}), hook.reached.is_set)
        assert outcomes(w.reg.audit) == [('completed', 'caller cancelled before delivery')]


async def test_a_call_cancelled_at_the_send_boundary_is_recorded_as_not_sent(tmp_path, monkeypatch):
    with opened(tmp_path) as w:
        reached = asyncio.Event()

        async def confirm(*args, **kwargs):
            reached.set()
            await asyncio.sleep(3600)
        monkeypatch.setattr(w.dispatcher, 'confirm', confirm)
        await scope_cancelled(lambda: w.dispatcher.call('alice', UNARY, {}), reached.is_set)
        assert outcomes(w.reg.audit) == [('cancelled', 'caller cancelled; not_sent')] and not w.unary.calls


def decisions(audit):
    """Each authorization's operation, and each outcome's status, in the order of the log."""
    rows = [(e['kind'], json.loads(e['detail'])) for e in audit.events() if e['kind'].startswith('invoke.')]
    return [d['operation'] if kind == 'invoke.authorize' else d['status'] for kind, d in rows]


@pytest.mark.parametrize('leave', ['caller', 'gateway', 'deadline'])
async def test_an_authorization_abandoned_before_its_record_leaves_none(tmp_path, monkeypatch, leave):
    """Its thread outlives the call. It must not log a dispatch after the call was given up."""
    with opened(tmp_path) as w:
        authorize, reached = w.dispatcher.evaluator.authorize, asyncio.Event()
        loop, release, done = asyncio.get_running_loop(), threading.Event(), threading.Event()

        def late(principal, capability, request_id, operation, **options):
            if operation != 'dispatch':
                return authorize(principal, capability, request_id, operation, **options)
            loop.call_soon_threadsafe(reached.set)
            release.wait(10)
            try:
                return authorize(principal, capability, request_id, operation, **options)
            finally:
                done.set()
        monkeypatch.setattr(w.dispatcher.evaluator, 'authorize', late)
        try:
            if leave == 'caller':
                await scope_cancelled(lambda: w.dispatcher.call('alice', UNARY, {}), reached.is_set)
            elif leave == 'deadline':
                with pytest.raises(Denied, match='deadline'):
                    await w.dispatcher.call('alice', UNARY, {}, deadline=time.monotonic() + 1)
                assert reached.is_set()
            else:
                call = asyncio.create_task(w.dispatcher.call('alice', UNARY, {}))
                await until(reached.is_set)
                await w.dispatcher.stop(5)
                with pytest.raises(asyncio.CancelledError):
                    await call
        finally:
            release.set()
        assert await asyncio.to_thread(done.wait, 10)
        outcome = [] if leave == 'deadline' else ['cancelled']
        assert decisions(w.reg.audit) == ['invoke.unary', *outcome] and not w.unary.calls


async def test_an_authorization_abandoned_during_its_record_comes_before_the_outcome(tmp_path):
    with opened(tmp_path) as w:
        loop, reached = asyncio.get_running_loop(), asyncio.Event()

        def check(conn):                               # inside the transaction that records the decision
            loop.call_soon_threadsafe(reached.set)
            time.sleep(0.5)
        await scope_cancelled(lambda: w.dispatcher.call('alice', UNARY, {}, check=check), reached.is_set)
        assert decisions(w.reg.audit) == ['invoke.unary', 'dispatch', 'cancelled'] and not w.unary.calls


async def test_a_cancelled_stream_is_recorded(tmp_path):
    with opened(tmp_path) as w:
        w.streaming.script = [Event.of(EventKind.DATA, 1), 'hang']
        seen = []

        async def read():
            async for event in await w.dispatcher.stream('alice', STREAM, {}):
                seen.append(event)
        await scope_cancelled(read, lambda: seen)
        assert outcomes(w.reg.audit) == [('uncertain', 'closed by caller; cancellation sent')]
        assert w.streaming.closed and w.dispatcher._in_flight == 0


async def test_stopping_records_every_call_in_flight_once(tmp_path):
    with opened(tmp_path) as w:
        w.unary.behaviour = 'hang'
        w.streaming.script = [Event.of(EventKind.DATA, 1), 'hang']
        stream = await w.dispatcher.stream('alice', STREAM, {})
        await anext(stream)
        call = asyncio.create_task(w.dispatcher.call('alice', UNARY, {}))
        await until(lambda: w.unary.calls)
        await w.dispatcher.stop(5)
        assert outcomes(w.reg.audit) == [('uncertain', 'gateway stopping; cancellation confirmed'),
                                         ('uncertain', 'gateway stopping; cancellation unconfirmed')]
        with pytest.raises(asyncio.CancelledError):
            await call
        await stream.aclose()                          # its own late outcome is not a second record
        with pytest.raises(Denied, match='stopping'):
            await w.dispatcher.call('alice', UNARY, {})
        assert len(outcomes(w.reg.audit)) == 2 and len(w.unary.calls) == 1


async def test_stopping_does_not_wait_forever(tmp_path):
    with opened(tmp_path, abandon_grace=30) as w:
        w.unary.behaviour = 'stubborn'
        call = asyncio.create_task(w.dispatcher.call('alice', UNARY, {}))
        try:
            await until(lambda: w.unary.calls)
            await asyncio.wait_for(w.dispatcher.stop(0.2), 5)
            assert outcomes(w.reg.audit) == [('uncertain', 'gateway stopping; cancellation unconfirmed')]
        finally:
            w.unary.released = True
            await asyncio.gather(call, return_exceptions=True)
        assert len(outcomes(w.reg.audit)) == 1


async def waiting_call(tmp_path, url, setup, http, version=CLIENT_VERSION):
    """A call in progress, over plain HTTP: its request ID is 7."""
    marker = tmp_path / 'call'
    raw = RawMCP(url, setup.alice, version)
    if not raw.modern:
        await raw.open(http)
    task = asyncio.create_task(raw.post(http, 'tools/call', {'name': 'mock__wait',
                                                             'arguments': {'marker': str(marker)}}, 7))
    await until(marker.with_suffix('.started').exists)
    return raw, task, marker


@pytest.mark.parametrize('version', ['2025-11-25', '2026-07-28'])
async def test_an_mcp_client_cancelling_over_http_is_recorded(tmp_path, version):
    setup = Setup(tmp_path)
    setup.write(setup.config(allow_alice=('mcp:mock/wait',)))
    async with setup.runtime(cleanup_timeout=2.0) as runtime, serve(build_front(runtime)) as url, \
            httpx.AsyncClient(timeout=30) as http:
        raw, task, marker = await waiting_call(tmp_path, url, setup, http, version)
        if raw.modern:
            task.cancel()                      # closing the response stream is the cancellation
        else:
            await raw.post(http, 'notifications/cancelled', {'requestId': 7})
            answer = raw.answer(await asyncio.wait_for(task, 10))
            assert answer['error']['message'] == 'Request cancelled'
        await until(lambda: outcomes(runtime.registry.audit))
        assert outcomes(runtime.registry.audit) == [('uncertain', 'caller cancelled; cancellation sent')]
        assert marker.with_suffix('.cancelled').exists() and not marker.with_suffix('.completed').exists()


async def test_a_gateway_told_to_stop_records_the_calls_in_flight(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config(allow_alice=('mcp:mock/wait',)))
    port = free_port()
    process = await asyncio.create_subprocess_exec(
        sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--database', str(setup.database),
        '--port', str(port), '--admin-port', str(free_port()),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    try:
        async with asyncio.timeout(30):
            while True:
                assert process.returncode is None
                with contextlib.suppress(OSError):
                    (await asyncio.open_connection('127.0.0.1', port))[1].close()
                    break
                await asyncio.sleep(0.1)
        async with httpx.AsyncClient(timeout=30) as http:
            _, task, _ = await waiting_call(tmp_path, f'http://127.0.0.1:{port}/mcp', setup, http)
            process.terminate()
            await asyncio.wait_for(process.wait(), 20)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    with contextlib.closing(sqlite3.connect(setup.database)) as conn:
        details = [json.loads(d) for d, in conn.execute("SELECT detail FROM audit_events WHERE kind = 'invoke.result'")]
    assert [(d['status'], d['reason'].split(';')[0]) for d in details] == [('uncertain', 'gateway stopping')]
