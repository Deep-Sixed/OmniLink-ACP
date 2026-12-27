"""A cancellation that arrives while an upstream session is closing is not lost.

FastMCP's disconnect suppresses a ``CancelledError`` delivered while it waits for its session
task. ``Runtime.stop`` cancels its watchers once and waits for them, so a watcher that was
discovering an upstream at that moment ran on, and the gateway never stopped."""
import asyncio
import sys

import pytest

from omnilink import transports
from omnilink.runtime import Runtime
from omnilink.transports import StdioAdapter

from test_front import MOCK, Setup


@pytest.fixture
def closing(monkeypatch):
    """Set each time an upstream session starts to close."""
    event, close = asyncio.Event(), transports.ClientAdapter._close

    async def announced(self, client, name, outcome):
        event.set()
        await close(self, client, name, outcome)

    monkeypatch.setattr(transports.ClientAdapter, '_close', announced)
    return event


@pytest.mark.parametrize('operation', ['discover', 'invoke'])
async def test_a_cancellation_during_the_session_close_reaches_the_caller(closing, operation):
    adapter = StdioAdapter(sys.executable, (MOCK,), sandbox=None)
    work = adapter.discover() if operation == 'discover' else adapter.invoke('echo', {'value': 'x'})
    task = asyncio.create_task(work)
    await asyncio.wait_for(closing.wait(), 30)
    await asyncio.sleep(0.02)                   # past the disconnect's lock, to its wait for the session task
    assert task.cancel()
    await asyncio.wait({task}, timeout=30)
    assert task.cancelled()


async def test_a_session_that_is_not_cancelled_closes_normally(closing):
    assert await StdioAdapter(sys.executable, (MOCK,), sandbox=None).discover()
    assert closing.is_set() and not asyncio.current_task().cancelling()


async def stop_during_discovery(tmp_path, closing):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    runtime = setup.runtime()
    await runtime.start()
    closing.clear()
    setup.write(setup.config())                 # the watcher discovers the upstream again
    await asyncio.wait_for(closing.wait(), 30)
    watchers = list(runtime._tasks)
    stopping = asyncio.create_task(runtime.stop())
    done, _ = await asyncio.wait({stopping}, timeout=10)
    for task in watchers:                       # so that a failure does not hang the test
        task.cancel()
    await stopping
    return bool(done)


async def test_the_runtime_stops_while_its_watcher_discovers(tmp_path, closing):
    assert await stop_during_discovery(tmp_path, closing)


async def test_a_watcher_ends_even_if_a_library_absorbs_its_cancellation(tmp_path, closing, monkeypatch):
    reload = Runtime.reload

    async def absorbing(self):
        try:
            return await reload(self)
        except asyncio.CancelledError:
            return None

    monkeypatch.setattr(Runtime, 'reload', absorbing)
    assert await stop_during_discovery(tmp_path, closing)
