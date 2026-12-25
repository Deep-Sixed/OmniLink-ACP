"""Phase 5c-1: operational qualification of the data plane: liveness and
readiness, and bounded admission."""
import asyncio

import httpx
import pytest

from omnilink.core.adapter import Limits
from omnilink.core.dispatch import Denied
from omnilink.front import build_front

from conftest import serve
from core_fixtures import World
from test_front import Setup

ECHO = 'fakeunary:uni/echo'


async def test_liveness_and_readiness_are_separate_and_say_nothing_else(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            base = url.removesuffix('/mcp')
            async with httpx.AsyncClient() as http:
                live, ready = await http.get(base + '/healthz'), await http.get(base + '/readyz')
                assert (live.status_code, live.json()) == (200, {'status': 'alive'})
                assert (ready.status_code, ready.json()) == (200, {'ready': True})
                setup.write('{ not json')                                   # a broken configuration
                from test_front import until

                async def unready():
                    return (await http.get(base + '/readyz')).status_code == 503
                await until(unready)
                assert (await http.get(base + '/healthz')).status_code == 200       # alive, not ready
                assert (await http.get(base + '/readyz')).json() == {'ready': False}


async def test_admission_bounds_calls_in_flight_per_principal_and_in_total(tmp_path):
    w = World(tmp_path / 'q.db', limits=Limits(max_in_flight=3, max_in_flight_per_principal=2))
    try:
        for principal in ('alice', 'bob'):
            w.allow(principal, ECHO)
        w.unary.behaviour = 'hang'
        held = [asyncio.ensure_future(w.dispatcher.call(p, ECHO, {})) for p in ('alice', 'alice', 'bob')]
        for _ in range(100):
            if len(w.unary.calls) == 3:
                break
            await asyncio.sleep(0.01)
        assert len(w.unary.calls) == 3
        with pytest.raises(Denied, match='too many calls in flight'):            # alice's own limit
            await w.dispatcher.call('alice', ECHO, {})
        with pytest.raises(Denied, match='too many calls in flight'):            # the total limit
            await w.dispatcher.call('bob', ECHO, {})                             # bob holds 1 of 2, total 3 of 3
        assert len(w.unary.calls) == 3                                           # nothing more was sent
        for task in held:
            task.cancel()
        await asyncio.gather(*held, return_exceptions=True)
        w.unary.behaviour = 'echo'
        assert (await w.dispatcher.call('alice', ECHO, {})).value is not None   # slots released
        assert w.dispatcher._in_flight == 0 and w.dispatcher._per_principal == {}
        assert any(e['kind'] == 'invoke.denied' and 'in flight' in e['detail'] for e in w.reg.audit.events())
    finally:
        w.close()


async def test_streams_hold_a_slot_until_they_end(tmp_path):
    w = World(tmp_path / 's.db', limits=Limits(max_in_flight=1, max_in_flight_per_principal=1))
    try:
        w.allow('alice', 'fakestream:str/watch')
        stream = await w.dispatcher.stream('alice', 'fakestream:str/watch', {})
        first = await anext(stream)
        assert first is not None
        with pytest.raises(Denied, match='too many calls in flight'):
            async for _ in await w.dispatcher.stream('alice', 'fakestream:str/watch', {}):
                pass
        await stream.aclose()                                   # closing early releases the slot at once
        assert w.dispatcher._in_flight == 0 and w.streaming.closed
        events = [e async for e in await w.dispatcher.stream('alice', 'fakestream:str/watch', {})]
        assert events
    finally:
        w.close()
