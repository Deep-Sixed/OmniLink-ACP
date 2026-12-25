"""Phase 3a-2: guardrail hooks cannot rewrite who, what or where (invariant 6)."""
import asyncio
import dataclasses

import pytest

from core_fixtures import World
from omnilink.core.adapter import Limits, Status
from omnilink.core.dispatch import Denied, StreamClosed
from omnilink.core.hooks import (HookVerdict, PluginLoadingDisabled, PluginManifest, Stage, load_plugin)


class Hook:
    def __init__(self, name, stage, fn, mandatory=True):
        self.name, self.stage, self.fn, self.mandatory = name, stage, fn, mandatory
        self.seen = []

    async def __call__(self, context):
        self.seen.append(context)
        result = self.fn(context)
        if asyncio.iscoroutine(result):
            result = await result
        return result


def make(tmp_path, *hooks):
    tmp_path.mkdir(parents=True, exist_ok=True)
    w = World(tmp_path / 'core.db', hooks=hooks, limits=Limits(hook_timeout=0.1))
    w.allow('alice', 'fakeunary:uni/echo')
    w.allow('alice', 'fakeunary:uni/typed')
    w.allow('alice', 'fakestream:str/watch')
    return w


async def test_hooks_run_in_stage_order_with_an_immutable_context(tmp_path):
    order = []
    hooks = [Hook(s.value, s, lambda c, s=s: order.append(s) or HookVerdict.allow())
             for s in (Stage.PRE_INVOKE, Stage.RATE_LIMIT, Stage.VALIDATE, Stage.POLICY, Stage.POST_INVOKE)]
    w = make(tmp_path, *hooks)
    result = await w.dispatcher.call('alice', 'fakeunary:uni/echo', {'q': 'x'})
    assert result.status == Status.COMPLETED
    assert order == [Stage.VALIDATE, Stage.POLICY, Stage.RATE_LIMIT, Stage.PRE_INVOKE, Stage.POST_INVOKE]
    context = hooks[0].seen[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        context.principal_id = 'bob'
    w.close()


async def test_a_hook_cannot_change_who_what_or_where(tmp_path):
    def tamper(context):
        context.principal_id = 'bob'   # raises: the context is frozen
    w = make(tmp_path, Hook('tamper', Stage.PRE_INVOKE, tamper))
    with pytest.raises(Denied, match='mandatory guardrail tamper failed'):
        await w.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    assert w.unary.calls == []
    # A verdict carries only an action, a reason and a JSON payload: no route fields exist.
    assert {f.name for f in dataclasses.fields(HookVerdict)} == {'action', 'reason', 'replacement_json'}
    w.close()


async def test_deny_stops_the_call_and_is_audited(tmp_path):
    w = make(tmp_path, Hook('block', Stage.POLICY, lambda c: HookVerdict.deny('no')))
    with pytest.raises(Denied, match='denied by guardrail block'):
        await w.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    assert w.unary.calls == [] and w.reg.audit.events('invoke.denied')
    w.close()


async def test_pre_invoke_replacement_is_revalidated_against_the_schema(tmp_path):
    w = make(tmp_path, Hook('clamp', Stage.PRE_INVOKE, lambda c: HookVerdict.replace({'n': min(c_n(c), 5)})))
    result = await w.dispatcher.call('alice', 'fakeunary:uni/typed', {'n': 9})
    assert result.value['echo'] == {'n': 5} and w.unary.calls[-1].arguments == {'n': 5}
    w.close()
    w = make(tmp_path / 'b', Hook('break', Stage.PRE_INVOKE, lambda c: HookVerdict.replace({'n': 'nope'})))
    with pytest.raises(Denied, match='replaced arguments do not match'):
        await w.dispatcher.call('alice', 'fakeunary:uni/typed', {'n': 1})
    assert w.unary.calls == []
    w.close()


def c_n(context):
    import json
    return json.loads(context.payload_json)['n']


@pytest.mark.parametrize('stage', [Stage.VALIDATE, Stage.POLICY, Stage.RATE_LIMIT])
async def test_replacement_is_only_allowed_before_and_after_invoke(tmp_path, stage):
    w = make(tmp_path, Hook('rewrite', stage, lambda c: HookVerdict.replace({'q': 'other'})))
    with pytest.raises(Denied, match='mandatory guardrail rewrite failed'):
        await w.dispatcher.call('alice', 'fakeunary:uni/echo', {'q': 'x'})
    w.close()
    w = make(tmp_path / 'b', Hook('rewrite', stage, lambda c: HookVerdict.replace({'q': 'other'}), mandatory=False))
    result = await w.dispatcher.call('alice', 'fakeunary:uni/echo', {'q': 'x'})
    assert result.value['echo'] == {'q': 'x'}   # skipped, not applied
    assert w.reg.audit.events('hook.failed')
    w.close()


async def sleeper(context):
    await asyncio.sleep(10)


@pytest.mark.parametrize('fn', [
    lambda c: 1 / 0,                    # raises
    lambda c: 'allow',                  # not a verdict
    sleeper,                            # exceeds the hook budget
])
async def test_failing_hooks_fail_closed_only_when_mandatory(tmp_path, fn):
    w = make(tmp_path, Hook('flaky', Stage.VALIDATE, fn))
    with pytest.raises(Denied, match='mandatory guardrail flaky failed'):
        await w.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    w.close()
    w = make(tmp_path / 'b', Hook('flaky', Stage.VALIDATE, fn, mandatory=False))
    assert (await w.dispatcher.call('alice', 'fakeunary:uni/echo', {})).status == Status.COMPLETED
    event = w.reg.audit.events('hook.failed')[-1]
    assert '"hook":"flaky"' in event['detail'] and '"reason":"optional"' in event['detail']
    w.close()


async def test_post_invoke_redaction_and_withholding(tmp_path):
    w = make(tmp_path, Hook('redact', Stage.POST_INVOKE, lambda c: HookVerdict.replace({'echo': '[redacted]'})))
    result = await w.dispatcher.call('alice', 'fakeunary:uni/echo', {'q': 'secret'})
    assert result.value == {'echo': '[redacted]'}
    w.close()
    # A replacement that breaks the declared output schema is not applied; mandatory -> withheld.
    w = make(tmp_path / 'b', Hook('bad', Stage.POST_INVOKE, lambda c: HookVerdict.replace({'other': 1})))
    result = await w.dispatcher.call('alice', 'fakeunary:uni/typed', {'n': 1})
    assert (result.status, result.reason) == (Status.FAILED, 'result withheld by guardrail')
    w.close()
    w = make(tmp_path / 'c', Hook('deny', Stage.POST_INVOKE, lambda c: HookVerdict.deny('pii')))
    result = await w.dispatcher.call('alice', 'fakeunary:uni/echo', {})
    assert result.status == Status.FAILED and result.value is None
    w.close()


async def test_stream_events_pass_post_invoke_hooks(tmp_path):
    w = make(tmp_path, Hook('mask', Stage.POST_INVOKE,
                            lambda c: HookVerdict.replace('masked') if c.payload_kind == 'event:data' else HookVerdict.allow()))
    events = [e async for e in await w.dispatcher.stream('alice', 'fakestream:str/watch', {})]
    assert [e.payload for e in events[:-1]] == ['masked'] * 3
    w.close()
    # END carries no payload: a guardrail that gives it one withholds the end of the stream.
    w = make(tmp_path / 'b', Hook('mask', Stage.POST_INVOKE, lambda c: HookVerdict.replace('masked')))
    with pytest.raises(StreamClosed, match='withheld'):
        [e async for e in await w.dispatcher.stream('alice', 'fakestream:str/watch', {})]
    w.close()


def test_plugins_cannot_be_loaded_before_containment():
    manifest = PluginManifest('pii-filter', '1.0', frozenset({'hook:post_invoke'}))
    with pytest.raises(PluginLoadingDisabled):
        load_plugin(manifest, frozenset({'hook:post_invoke'}))
    with pytest.raises(ValueError, match='unknown plugin permissions'):
        PluginManifest('x', '1', frozenset({'database'}))
    with pytest.raises(ValueError, match='invalid plugin name'):
        PluginManifest('Bad Name', '1', frozenset())
