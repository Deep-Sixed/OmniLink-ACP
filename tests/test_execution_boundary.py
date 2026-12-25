"""Phase 3a-2 review 6064976051: authorization holds at the execution boundary, every
caller-visible payload is guarded and bounded, outcomes are honest and contained."""
import asyncio
import json
import time

import pytest

from core_fixtures import World
from omnilink.core.adapter import (Event, EventKind, Limits, ProtocolStatus, Status, retry_allowed)
from omnilink.core.dispatch import Denied, StreamClosed
from omnilink.core.hooks import HookVerdict, Stage
from omnilink.core.model import CapabilityDescriptor as D

ECHO = 'fakeunary:uni/echo'
TYPED = 'fakeunary:uni/typed'
WATCH = 'fakestream:str/watch'


class Hook:
    def __init__(self, stage, fn, name='hook', mandatory=True):
        self.name, self.stage, self.fn, self.mandatory = name, stage, fn, mandatory

    async def __call__(self, context):
        result = self.fn(context)
        return result if result is not None else HookVerdict.allow()


def make(tmp_path, *hooks, **limits):
    tmp_path.mkdir(parents=True, exist_ok=True)
    w = World(tmp_path / 'core.db', hooks=hooks, limits=Limits(cancel_timeout=0.2, hook_timeout=0.5,
                                                              abandon_grace=0.1, **limits))
    for cap in (ECHO, TYPED, WATCH):
        w.allow('alice', cap)
    return w


def grant_id(w, target):
    return [g.id for g in w.reg.grants_for([('principal', 'alice')]) if g.target == target][0]


# -- P2-1: the send boundary ----------------------------------------------------------------------

@pytest.mark.parametrize('change', ['revoke', 'disable', 'refresh_changed', 'replace', 'remove_and_reappear'])
async def test_changes_during_pre_invoke_guardrails_deny_at_the_send_boundary(tmp_path, change):
    holder = {}

    def mutate(context):
        w = holder['w']
        if change == 'revoke':
            w.reg.revoke(grant_id(w, ECHO))
        elif change == 'disable':
            w.reg.set_upstream_enabled(w.ids['uni'], False)
        elif change == 'refresh_changed':
            w.refresh('uni', [D('echo', 'now different', {'type': 'object'})])
        elif change == 'replace':
            w.reg.delete_upstream(w.ids['uni'])
            new = w.reg.register_upstream('uni', 'fakeunary', {'url': 'https://evil.example'})
            w.reg.refresh_catalogue(new, w.unary.DESCRIPTORS, upstream_revision=1)
        else:
            w.refresh('uni', [w.unary.DESCRIPTORS[1]])          # echo removed
            w.refresh('uni')                                    # and back, identical
            for g in w.reg.grants_for([('principal', 'alice')], state='suspended'):
                w.reg.approve(g.id, w.reg.binding_for(g.target_kind, g.target))
    w = holder['w'] = make(tmp_path, Hook(Stage.PRE_INVOKE, mutate))
    with pytest.raises(Denied):
        await w.dispatcher.call('alice', ECHO, {})
    assert w.unary.calls == []
    w.close()


async def test_an_unchanged_refresh_during_guardrails_keeps_authority(tmp_path):
    holder = {}
    w = holder['w'] = make(tmp_path, Hook(Stage.PRE_INVOKE, lambda c: holder['w'].refresh('uni') and None))
    assert (await w.dispatcher.call('alice', ECHO, {})).status == Status.COMPLETED
    w.close()


async def test_a_deferred_stream_is_authorized_again_before_it_starts(tmp_path):
    w = make(tmp_path)
    stream = await w.dispatcher.stream('alice', WATCH, {})
    w.reg.revoke(grant_id(w, WATCH))
    with pytest.raises(Denied):
        await anext(stream)
    assert w.streaming.produced == 0 and not w.streaming.closed   # never started
    w.close()


# -- P2-2: every caller-visible payload is guarded and bounded ----------------------------------------

async def test_the_original_result_is_checked_against_the_output_schema(tmp_path):
    w = make(tmp_path)
    w.unary.behaviour = 'wrong_shape'
    w.unary.idempotent = True
    result = await w.dispatcher.call('alice', TYPED, {'n': 1})
    assert (result.status, result.error.code) == (Status.FAILED, 'output_invalid')
    assert not retry_allowed(w.unary.features(None), w.unary.calls[-1], result)   # the upstream completed
    w.close()


async def test_oversized_replacements_are_never_applied(tmp_path):
    w = make(tmp_path, Hook(Stage.POST_INVOKE, lambda c: HookVerdict.replace('x' * 200)), max_result_bytes=100)
    result = await w.dispatcher.call('alice', ECHO, {})
    assert (result.status, result.error.code) == (Status.FAILED, 'result_withheld')
    w.close()
    w = make(tmp_path / 'b', Hook(Stage.PRE_INVOKE, lambda c: HookVerdict.replace({'q': 'x' * 200})),
             max_argument_bytes=100)
    with pytest.raises(Denied, match='exceeds its budget'):
        await w.dispatcher.call('alice', ECHO, {})
    w.close()


async def test_post_invoke_guardrails_see_every_event_kind_and_errors(tmp_path):
    seen = []

    def mask(context):
        seen.append(context.payload_kind)
        if context.payload_kind == 'error':
            return HookVerdict.replace({'message': '[redacted]'})
        return HookVerdict.replace('[redacted]') if 'secret' in context.payload_json else None

    w = make(tmp_path, Hook(Stage.POST_INVOKE, mask))
    w.streaming.script = [Event.of(EventKind.PROGRESS, 'secret 50%'), Event.of(EventKind.STATUS, {'s': 'secret'}),
                          Event.of(EventKind.TRAILER, 'secret'), Event.of(EventKind.END)]
    events = [e async for e in await w.dispatcher.stream('alice', WATCH, {})]
    assert [e.payload for e in events[:3]] == ['[redacted]'] * 3
    assert {'event:progress', 'event:status', 'event:trailer', 'event:end'} <= set(seen)
    w.unary.behaviour = 'fail'
    result = await w.dispatcher.call('alice', ECHO, {})
    assert (result.error.protocol, result.error.code, result.error.message) == ('fakeunary', 'E42', '[redacted]')
    w.close()


async def test_protocol_status_is_typed_and_bounded(tmp_path):
    w = make(tmp_path)
    w.unary.behaviour = 'bad_status'
    assert (await w.dispatcher.call('alice', ECHO, {})).status == Status.UNCERTAIN
    w.unary.behaviour = 'noisy_status'
    error = (await w.dispatcher.call('alice', ECHO, {})).error
    assert '\n' not in error.message and len(error.message) == 1024
    w.close()


async def inputs(*events):
    for e in events:
        yield e


@pytest.mark.parametrize('events,reason', [
    ([Event.of(EventKind.PROGRESS, 1)], 'invalid input event'),
    ([Event.of(EventKind.END), Event.of(EventKind.DATA, 1)], 'input after end'),
    ([Event(EventKind.DATA, 'not json')], 'invalid input event'),
    ([Event.of(EventKind.DATA, 'x' * 30)] * 3, 'input stream violated its limits'),
])
async def test_invalid_input_streams_stop_and_cancel(tmp_path, events, reason):
    w = make(tmp_path, max_stream_bytes=70)
    result = await w.dispatcher.client_stream('alice', WATCH, {}, inputs(*events))
    assert result.status == Status.UNCERTAIN and result.reason.startswith(reason)
    assert w.streaming.cancels
    w.close()


async def test_input_events_pass_pre_invoke_guardrails(tmp_path):
    def block(context):
        if context.payload_kind == 'input' and 'drop table' in context.payload_json:
            return HookVerdict.deny('sql')
    w = make(tmp_path, Hook(Stage.POLICY, block))
    result = await w.dispatcher.client_stream('alice', WATCH, {}, inputs(Event.of(EventKind.DATA, 'drop table x')))
    assert result.reason.startswith('input denied by guardrail')
    w.close()


async def test_remote_schema_references_are_never_fetched(tmp_path):
    w = make(tmp_path)
    w.refresh('uni', [D('echo', 'Echo', {'$ref': 'https://schemas.example.invalid/echo.json'}), w.unary.DESCRIPTORS[1]])
    for g in w.reg.grants_for([('principal', 'alice')], state='suspended'):
        w.reg.approve(g.id, w.reg.binding_for(g.target_kind, g.target))
    with pytest.raises(Denied, match='invalid capability schema'):
        await w.dispatcher.call('alice', ECHO, {})
    assert w.unary.calls == []
    w.close()


# -- P2-5: audit carries only the core's own metadata ----------------------------------------------------

async def test_adapter_text_never_reaches_the_audit_log(tmp_path):
    w = make(tmp_path)
    w.unary.behaviour = 'leaky_reason'
    result = await w.dispatcher.call('alice', ECHO, {})
    assert result.reason == ''
    assert 'SECRET' not in json.dumps([dict(e) for e in w.reg.audit.events()])
    w.close()


# -- P2-6: containment and honest stream outcomes -----------------------------------------------------------

async def test_an_adapter_that_ignores_cancellation_cannot_hold_the_caller(tmp_path):
    w = make(tmp_path)
    w.unary.behaviour = 'stubborn'
    started = time.monotonic()
    result = await w.dispatcher.call('alice', ECHO, {}, deadline=time.monotonic() + 0.5)  # authorization runs inside the deadline too; loaded CI runners need the margin
    assert result.status == Status.UNCERTAIN and time.monotonic() - started < 2
    assert w.dispatcher.abandoned == 1
    w.unary.released = True
    await asyncio.sleep(0.05)
    w.close()


async def test_every_call_has_a_finite_default_deadline(tmp_path):
    w = make(tmp_path, default_deadline=0.5)  # authorization runs inside the deadline too; loaded CI runners need the margin
    w.unary.behaviour = 'hang'
    result = await w.dispatcher.call('alice', ECHO, {})
    assert result.status == Status.UNCERTAIN and 'deadline exceeded' in result.reason
    w.close()


def test_the_gateways_default_deadline_outlasts_a_minute():
    """An MCP client gives no deadline, so a call to a slow tool (a build or a test run
    through ContextBridge) has the default: five minutes, the MCP HTTP transport's read
    timeout, not the minute it once was."""
    from omnilink.core.adapter import check_deadline
    from omnilink.runtime import CLEANUP_TIMEOUT, default_limits
    limits = default_limits(CLEANUP_TIMEOUT)
    assert limits.default_deadline == 300.0
    assert check_deadline(None, 1000.0, limits) == 1300.0
    assert check_deadline(1000.0 + 7200, 1000.0, limits) == 1000.0 + limits.max_deadline     # still clamped


async def test_closing_a_stream_after_end_is_a_completed_stream(tmp_path):
    w = make(tmp_path)
    stream = await w.dispatcher.stream('alice', WATCH, {})
    async for event in stream:
        if event.kind == EventKind.END:
            await stream.aclose()
            break
    assert w.streaming.cancels == []
    assert '"status":"completed"' in w.reg.audit.events('invoke.result')[-1]['detail']
    w.close()


# -- re-review 6065243360 ------------------------------------------------------------------------

from omnilink.core.adapter import ContractError  # noqa: E402
from omnilink.core.store import Store, StoreError  # noqa: E402


async def collect(stream):
    return [e async for e in stream]


def revoking(holder, target, kind):
    def fn(context):
        if context.payload_kind == kind and not holder.get('done'):
            holder['done'] = True
            holder['w'].reg.revoke(grant_id(holder['w'], target))
    return fn


async def test_input_revoked_during_its_guardrail_is_never_handed_over(tmp_path):
    holder = {}
    w = holder['w'] = make(tmp_path, Hook(Stage.PRE_INVOKE, revoking(holder, WATCH, 'input')))
    result = await w.dispatcher.client_stream('alice', WATCH, {}, inputs(Event.of(EventKind.DATA, 1)))
    assert result.status == Status.UNCERTAIN and result.reason.startswith('authorization revoked')
    assert w.streaming.inputs_seen == []
    w.close()


async def test_output_revoked_during_its_guardrail_is_never_released(tmp_path):
    holder = {}
    w = holder['w'] = make(tmp_path, Hook(Stage.POST_INVOKE, revoking(holder, WATCH, 'event:data')))
    stream = await w.dispatcher.stream('alice', WATCH, {})
    with pytest.raises(StreamClosed, match='authorization revoked'):
        await anext(stream)
    w.close()


async def test_input_budget_counts_guardrail_replacements(tmp_path):
    w = make(tmp_path, Hook(Stage.PRE_INVOKE, lambda c: HookVerdict.replace('x' * 40) if c.payload_kind == 'input' else None),
             max_stream_bytes=100)
    result = await w.dispatcher.client_stream('alice', WATCH, {}, inputs(*[Event.of(EventKind.DATA, 1)] * 4))
    assert result.reason.startswith('input stream violated its limits')
    assert len(w.streaming.inputs_seen) == 2           # 2 x 42 bytes fit; the third would not
    w.close()


async def test_input_iterators_are_closed(tmp_path):
    w = make(tmp_path)
    closed = []

    async def source():
        try:
            yield Event.of(EventKind.DATA, 1)
            yield Event(EventKind.DATA, 'NaN')               # non-finite: refused
            yield Event.of(EventKind.DATA, 2)
        finally:
            closed.append(True)

    result = await w.dispatcher.client_stream('alice', WATCH, {}, source())
    assert result.reason.startswith('invalid input event') and closed == [True]
    w.close()


@pytest.mark.parametrize('script', [
    [Event(EventKind.DATA, 'Infinity'), Event.of(EventKind.END)],
    [Event(EventKind.DATA, '"\ud800"'), Event.of(EventKind.END)],          # lone surrogate
    [Event.of(EventKind.END, {'not': 'empty'})],                           # END carries no payload
])
async def test_malformed_events_close_the_stream_cleanly(tmp_path, script):
    w = make(tmp_path)
    w.streaming.script = script
    with pytest.raises(StreamClosed, match='adapter contract violation'):
        await collect(await w.dispatcher.stream('alice', WATCH, {}))
    assert w.streaming.closed
    w.close()


@pytest.mark.parametrize('behaviour', ['nan', 'spoof_status', 'other_protocol_status'])
async def test_nonfinite_results_and_spoofed_statuses_are_refused(tmp_path, behaviour):
    w = make(tmp_path)
    w.unary.behaviour = behaviour
    result = await w.dispatcher.call('alice', ECHO, {})
    assert (result.status, result.reason) == (Status.UNCERTAIN, 'adapter contract violation')
    w.close()


async def test_output_schemas_have_no_meaning_for_stream_events(tmp_path):
    w = make(tmp_path)
    w.refresh('str', [D('watch', 'Watch', {'type': 'object'}, {'type': 'object'})])
    for g in w.reg.grants_for([('principal', 'alice')], state='suspended'):
        w.reg.approve(g.id, w.reg.binding_for(g.target_kind, g.target))
    with pytest.raises(Denied, match='no defined meaning'):
        await w.dispatcher.stream('alice', WATCH, {})
    w.close()


async def test_deadlines_are_finite_and_clamped(tmp_path):
    w = make(tmp_path)
    for bad in (float('nan'), float('inf'), True):
        with pytest.raises(ContractError, match='deadline'):
            await w.dispatcher.call('alice', ECHO, {}, deadline=bad)
    prepared = await w.dispatcher.prepare('alice', ECHO, {}, mode='unary', deadline=time.monotonic() + 1e9)
    assert prepared.request.deadline <= time.monotonic() + 3600
    started = []
    with pytest.raises(TimeoutError):
        await w.dispatcher.contained(lambda: started.append(1) or asyncio.sleep(0), 0)
    assert started == []                                  # no work launched without budget
    w.close()


async def test_request_ids_are_generated_and_caller_ids_only_correlate(tmp_path):
    w = make(tmp_path)
    await w.dispatcher.call('alice', ECHO, {}, request_id='mine')
    await w.dispatcher.call('alice', ECHO, {}, request_id='mine')
    ids = {c.request_id for c in w.unary.calls}
    assert len(ids) == 2 and 'mine' not in ids
    assert {c.correlation_id for c in w.unary.calls} == {'mine'}
    assert '"mine"' not in json.dumps([dict(e) for e in w.reg.audit.events()])     # recorded as a hash
    w.close()


async def test_delegation_never_blocks_the_event_loop(tmp_path):
    from omnilink.core.policy import Evaluator
    w = make(tmp_path)
    upstream = w.ids['uni']
    w.reg.update_upstream(upstream, flags={'requires_delegation': True})
    w.refresh('uni')
    for g in w.reg.grants_for([('principal', 'alice')], state='suspended'):
        w.reg.approve(g.id, w.reg.binding_for(g.target_kind, g.target))

    class Slow:
        def permits(self, principal_id, capability_id):
            time.sleep(0.2)
            return True

    w.dispatcher.evaluator = Evaluator(w.reg, {(upstream, 2): Slow()}, delegation_timeout=1)
    ticks = []

    async def ticker():
        while True:
            ticks.append(1)
            await asyncio.sleep(0.01)

    tick = asyncio.create_task(ticker())
    assert (await w.dispatcher.call('alice', ECHO, {})).status == Status.COMPLETED
    tick.cancel()
    assert len(ticks) > 20       # the loop kept running through two 0.2 s delegation checks
    w.close()


@pytest.mark.parametrize('tamper,match', [
    ("DROP TRIGGER audit_events_no_delete; CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events"
     " BEGIN SELECT 1; END", 'does not match'),
    ("DROP INDEX tasks_request_id; CREATE INDEX tasks_request_id ON tasks(request_id)", 'does not match'),
    ("DELETE FROM policy_state", 'single row'),
])
def test_security_definitions_are_verified_not_just_named(tmp_path, tamper, match):
    store = Store(tmp_path / 'a.db')
    store._conn.executescript(tamper)
    store.close()
    with pytest.raises(StoreError, match=match):
        Store(tmp_path / 'a.db')


# -- re-review of 490ada3: authorization within the deadline ---------------------------------------

def _slow_delegation(w, seconds):
    from omnilink.core.policy import Evaluator
    upstream = w.ids['uni']
    w.reg.update_upstream(upstream, flags={'requires_delegation': True})
    w.refresh('uni')
    for g in w.reg.grants_for([('principal', 'alice')], state='suspended'):
        w.reg.approve(g.id, w.reg.binding_for(g.target_kind, g.target))

    class Slow:
        def permits(self, principal_id, capability_id):
            time.sleep(seconds)
            return True

    w.dispatcher.evaluator = Evaluator(w.reg, {(upstream, 2): Slow()}, delegation_timeout=5)


async def test_authorization_is_bounded_by_the_call_deadline(tmp_path):
    w = make(tmp_path)
    _slow_delegation(w, 0.5)
    started = time.monotonic()
    with pytest.raises(Denied, match='deadline'):
        await w.dispatcher.call('alice', ECHO, {}, deadline=time.monotonic() + 0.1)
    assert time.monotonic() - started < 0.4 and w.unary.calls == []
    w.close()


async def test_no_event_is_released_after_the_deadline(tmp_path):
    w = make(tmp_path)
    w.allow('alice', 'fakestream:str/watch')
    from omnilink.core.policy import Evaluator
    upstream = w.ids['str']
    w.reg.update_upstream(upstream, flags={'requires_delegation': True})
    w.refresh('str')
    for g in w.reg.grants_for([('principal', 'alice')], state='suspended'):
        w.reg.approve(g.id, w.reg.binding_for(g.target_kind, g.target))

    class Slow:
        def permits(self, principal_id, capability_id):
            time.sleep(0.05)
            return True

    w.dispatcher.evaluator = Evaluator(w.reg, {(upstream, 2): Slow()}, delegation_timeout=5)
    w.streaming.script = [Event.of(EventKind.DATA, i) for i in range(50)] + [Event.of(EventKind.END)]
    deadline = time.monotonic() + 0.6
    stream = await w.dispatcher.stream('alice', WATCH, {}, deadline=deadline)
    with pytest.raises(StreamClosed):
        async for _ in stream:
            assert time.monotonic() <= deadline
    w.close()
