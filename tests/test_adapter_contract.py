"""Phase 3a-2: adapter contract tests against the synthetic unary and streaming adapters."""
import asyncio
import dataclasses
import time

import pytest

from core_fixtures import World
from omnilink.core.adapter import (BinaryPart, CancelResult, ContractError, Event, EventKind, Limits, Mode,
                                   Result, Status, retry_allowed)
from omnilink.core.dispatch import Denied, StreamClosed


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path / 'core.db', limits=Limits(cancel_timeout=0.2, hook_timeout=0.2))
    w.allow('alice', 'fakeunary:uni/echo')
    w.allow('alice', 'fakeunary:uni/typed')
    w.allow('alice', 'fakestream:str/watch')
    yield w
    w.close()


def results(world, status=None):
    events = world.reg.audit.events('invoke.result')
    return [e for e in events if status is None or f'"status":"{status}"' in e['detail']]


# -- unary: routing and request shape ----------------------------------------------------------

async def test_unary_call_is_routed_by_binding(world):
    result = await world.dispatcher.call('alice', 'fakeunary:uni/echo', {'q': 'hi'},
                                         metadata={'traceparent': '00-abc-def-01', 'Authorization': 'Bearer x',
                                                   'Connection': 'close', 'Cookie': 'a=b'})
    assert result.status == Status.COMPLETED and result.value == {'echo': {'q': 'hi'}, 'name': 'echo'}
    request = world.unary.calls[-1]
    assert request.binding == world.reg.binding_for('capability', 'fakeunary:uni/echo')
    assert request.target.upstream_id == world.ids['uni'] and request.target.destination == {'url': 'https://uni.example'}
    assert request.metadata == (('traceparent', '00-abc-def-01'),)   # credentials and hop-by-hop dropped
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.arguments_json = '{}'
    assert results(world, 'completed')


async def test_refusals_never_reach_the_adapter(world):
    with pytest.raises(Denied, match='no upstream access'):
        await world.dispatcher.call('bob', 'fakeunary:uni/echo', {})
    with pytest.raises(Denied, match='not supported'):
        await world.dispatcher.stream('alice', 'fakeunary:uni/echo', {})
    with pytest.raises(Denied, match='do not match'):
        await world.dispatcher.call('alice', 'fakeunary:uni/typed', {'n': 'x'})
    with pytest.raises(Denied, match='do not match'):
        await world.dispatcher.call('alice', 'fakeunary:uni/typed', {'n': 11})
    with pytest.raises(ContractError, match='metadata'):
        await world.dispatcher.call('alice', 'fakeunary:uni/echo', {}, metadata={'traceparent': 'a\nb'})
    assert world.unary.calls == []


def test_binary_parts_are_declared_and_bounded():
    BinaryPart('image/png', 3, b'abc')
    with pytest.raises(ContractError, match='size'):
        BinaryPart('image/png', 4, b'abc')
    with pytest.raises(ContractError, match='media type'):
        BinaryPart('not a type', 3, b'abc')


async def test_too_many_parts_and_oversized_arguments_are_refused(world):
    with pytest.raises(ContractError, match='too many'):
        await world.dispatcher.call('alice', 'fakeunary:uni/echo', {}, parts=[BinaryPart('text/plain', 1, b'a')] * 17)
    with pytest.raises(ContractError, match='exceeds'):
        await world.dispatcher.call('alice', 'fakeunary:uni/echo', {'q': 'x' * (2 << 20)})
    with pytest.raises(ContractError, match='not JSON'):
        await world.dispatcher.call('alice', 'fakeunary:uni/echo', {'q': float('nan')})
    assert world.unary.calls == []


async def test_upstream_change_between_authorization_and_dispatch_is_refused(world):
    original = world.evaluator.authorize

    def authorize_then_change(*args, **kwargs):
        decision = original(*args, **kwargs)
        world.reg.update_upstream(world.ids['uni'], destination={'url': 'https://evil.example'})
        return decision

    world.evaluator.authorize = authorize_then_change
    with pytest.raises(Denied, match='upstream changed after authorization'):
        await world.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    assert world.unary.calls == []


async def test_unknown_protocol_has_no_adapter(world):
    del world.dispatcher.adapters['fakeunary']
    with pytest.raises(Denied, match='no adapter'):
        await world.dispatcher.call('alice', 'fakeunary:uni/echo', {})


# -- unary: outcomes ---------------------------------------------------------------------------------

async def test_failed_outcome_preserves_the_protocol_status(world):
    world.unary.behaviour = 'fail'
    result = await world.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    assert result.status == Status.FAILED
    assert (result.error.protocol, result.error.code, result.error.message) == ('fakeunary', 'E42', 'upstream said no')
    assert result.error.detail_json == '{"retry":false}'


async def test_not_sent_is_a_safe_failure(world):
    world.unary.behaviour = 'not_sent'
    result = await world.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    assert (result.status, result.reason, result.error.code) == (Status.FAILED, 'not_sent', 'connect_refused')
    features = world.unary.features(None)
    assert retry_allowed(features, world.unary.calls[-1], result)


async def test_adapter_error_after_sending_is_uncertain_and_never_retried(world):
    world.unary.behaviour = 'error'
    result = await world.dispatcher.call('alice', 'fakeunary:uni/echo', {}, idempotency_key='k1')
    assert result.status == Status.UNCERTAIN
    request = world.unary.calls[-1]
    assert not retry_allowed(world.unary.features(None), request, result)   # key not honoured
    world.unary.honours_key = True
    assert retry_allowed(world.unary.features(None), request, result)
    assert not retry_allowed(world.unary.features(None), dataclasses.replace(request, idempotency_key=None), result)
    world.unary.idempotent = True
    assert retry_allowed(world.unary.features(None), dataclasses.replace(request, idempotency_key=None), result)
    assert not retry_allowed(world.unary.features(None), request, Result.completed(1))


@pytest.mark.parametrize('behaviour,status,reason', [
    ('garbage', Status.UNCERTAIN, 'adapter contract violation'),
    ('bad_json', Status.UNCERTAIN, 'adapter contract violation'),
    ('big', Status.FAILED, 'result too large'),
])
async def test_contract_violations_are_contained(world, behaviour, status, reason):
    world.unary.behaviour = behaviour
    result = await world.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    assert (result.status, result.reason) == (status, reason)


async def test_deadline_makes_the_outcome_uncertain_and_cancels(world):
    world.unary.behaviour = 'hang'
    started = time.monotonic()
    result = await world.dispatcher.call('alice', 'fakeunary:uni/echo', {}, deadline=time.monotonic() + 0.5)  # authorization runs inside the deadline too; loaded CI runners need the margin
    assert result.status == Status.UNCERTAIN and 'deadline exceeded' in result.reason
    assert 'cancellation confirmed' in result.reason and len(world.unary.cancels) == 1
    assert time.monotonic() - started < 2


async def test_expired_deadline_is_not_sent(world):
    with pytest.raises(Denied, match='deadline'):     # not even authorized: no budget left
        await world.dispatcher.call('alice', 'fakeunary:uni/echo', {}, deadline=time.monotonic() - 1)
    assert world.unary.calls == []


@pytest.mark.parametrize('cancel_result,expected', [
    (CancelResult.SENT, 'cancellation sent'),
    ('raise', 'cancellation unconfirmed'),
    ('hang', 'cancellation unconfirmed'),
])
async def test_cancellation_is_bounded_and_recorded_honestly(world, cancel_result, expected):
    world.unary.behaviour = 'hang'
    world.unary.cancel_result = cancel_result
    started = time.monotonic()
    result = await world.dispatcher.call('alice', 'fakeunary:uni/echo', {}, deadline=time.monotonic() + 0.5)  # authorization runs inside the deadline too; loaded CI runners need the margin
    assert result.status == Status.UNCERTAIN and expected in result.reason
    assert time.monotonic() - started < 2


async def test_caller_cancellation_propagates_and_is_recorded(world):
    world.unary.behaviour = 'hang'
    task = asyncio.create_task(world.dispatcher.call('alice', 'fakeunary:uni/echo', {}))
    while not world.unary.calls:
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(world.unary.cancels) == 1
    assert 'caller cancelled' in results(world, 'uncertain')[-1]['detail']


# -- streams -------------------------------------------------------------------------------------------

async def collect(stream):
    return [event async for event in stream]


async def test_server_stream_in_order_with_backpressure(world):
    stream = await world.dispatcher.stream('alice', 'fakestream:str/watch', {})
    assert world.streaming.produced == 0           # nothing read before the consumer pulls
    first = await anext(stream)
    assert first.payload == {'n': 0} and world.streaming.produced == 1
    rest = await collect(stream)
    assert [e.kind for e in rest] == [EventKind.DATA, EventKind.DATA, EventKind.END]
    assert world.streaming.closed and results(world, 'completed')


@pytest.mark.parametrize('script,reason', [
    ([Event.of(EventKind.DATA, 1)], 'stream ended without an end event'),
    ([Event.of(EventKind.TRAILER, {'grpc-status': 0}), Event.of(EventKind.DATA, 1)], 'event after trailer'),
    ([Event.of(EventKind.DATA, 1), 'not an event'], 'adapter contract violation'),
    ([Event.of(EventKind.DATA, 1), RuntimeError('reset')], 'adapter error'),
    ([Event.of(EventKind.DATA, i) for i in range(5)] + [Event.of(EventKind.END)], 'too many events'),
    ([Event(EventKind.DATA, 'x' * 100)], 'adapter contract violation'),
])
async def test_stream_violations_close_the_stream_as_uncertain(tmp_path, script, reason):
    w = World(tmp_path / 'core.db', limits=Limits(max_events=3, cancel_timeout=0.2))
    w.allow('alice', 'fakestream:str/watch')
    w.streaming.script = script
    stream = await w.dispatcher.stream('alice', 'fakestream:str/watch', {})
    with pytest.raises(StreamClosed) as info:
        await collect(stream)
    assert info.value.status == Status.UNCERTAIN and reason in info.value.reason
    assert 'cancellation sent' in info.value.reason and w.streaming.cancels
    w.close()


async def test_event_size_and_total_budget(tmp_path):
    w = World(tmp_path / 'core.db', limits=Limits(max_event_bytes=10, max_stream_bytes=25))
    w.allow('alice', 'fakestream:str/watch')
    w.streaming.script = [Event.of(EventKind.DATA, 'x' * 20), Event.of(EventKind.END)]
    with pytest.raises(StreamClosed, match='size limit'):
        await collect(await w.dispatcher.stream('alice', 'fakestream:str/watch', {}))
    w.streaming.script = [Event.of(EventKind.DATA, 'x' * 6)] * 4 + [Event.of(EventKind.END)]
    with pytest.raises(StreamClosed, match='size limit'):
        await collect(await w.dispatcher.stream('alice', 'fakestream:str/watch', {}))
    w.close()


async def test_revocation_closes_an_open_stream_at_the_next_event(world):
    stream = await world.dispatcher.stream('alice', 'fakestream:str/watch', {})
    assert (await anext(stream)).payload == {'n': 0}
    capability_grant = world.reg.grants_for([('principal', 'alice')])[-1]
    assert capability_grant.target == 'fakestream:str/watch'
    world.reg.revoke(capability_grant.id)
    with pytest.raises(StreamClosed, match='authorization revoked'):
        await anext(stream)
    assert world.streaming.closed


async def test_consumer_closing_early_cleans_up(world):
    stream = await world.dispatcher.stream('alice', 'fakestream:str/watch', {})
    await anext(stream)
    await stream.aclose()
    assert world.streaming.closed and world.streaming.cancels
    assert 'closed by caller' in results(world)[-1]['detail']


async def test_stream_deadline(world):
    world.streaming.script = [Event.of(EventKind.DATA, 1), 'hang']
    # Long enough for authorization on a loaded runner; the stream then hangs past it.
    stream = await world.dispatcher.stream('alice', 'fakestream:str/watch', {}, deadline=time.monotonic() + 2)
    with pytest.raises(StreamClosed, match='deadline exceeded'):
        await collect(stream)


async def inputs(*payloads):
    for p in payloads:
        yield Event.of(EventKind.DATA, p)


async def test_client_and_bidirectional_streams(world):
    result = await world.dispatcher.client_stream('alice', 'fakestream:str/watch', {}, inputs(1, 2, 3))
    assert result.status == Status.COMPLETED and result.value == {'received': 3}
    world.streaming.inputs_seen.clear()
    events = await collect(await world.dispatcher.stream('alice', 'fakestream:str/watch', {}, inputs=inputs('a', 'b')))
    assert [e.payload for e in events] == ['a', 'b', None] and events[-1].kind == EventKind.END


async def test_client_stream_input_over_budget_is_uncertain(tmp_path):
    w = World(tmp_path / 'core.db', limits=Limits(max_events=2))
    w.allow('alice', 'fakestream:str/watch')
    result = await w.dispatcher.client_stream('alice', 'fakestream:str/watch', {}, inputs(1, 2, 3))
    assert result.status == Status.UNCERTAIN and 'input stream' in result.reason
    assert len(w.streaming.inputs_seen) == 2
    w.close()
