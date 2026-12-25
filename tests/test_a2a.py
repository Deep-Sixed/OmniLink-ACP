"""Phase 4b-1: the A2A back-end adapter on the generic task ledger.

Against a real agent built on the pinned a2a-sdk server (``a2a_agent.Agent``):
registration, the bounded and untrusted Agent Card, agent-level authority,
send/get/continue/subscribe/cancel through the ledger, verified cancellation,
outcomes that were not sent or are uncertain, reconciliation, context isolation
and the bounds on what an agent can send back."""
import asyncio
import json
import time

import httpx
import pytest
from google.protobuf import json_format

from omnilink.a2a_backend import (MAX_CARD_BYTES, A2AAdapter, AgentConfigError, CardError, default_card_url,
                                  parse_agent, validate_card)
from omnilink.capabilities import agent_id, parse_agent_id
from omnilink.config_sync import target_of
from omnilink.core.adapter import Limits, TaskState
from omnilink.core.dispatch import Denied, Dispatcher
from omnilink.core.policy import Evaluator
from omnilink.core.registry import Registry
from omnilink.core.store import Store
from omnilink.core.tasks import TaskLedger

from a2a_agent import Agent, card, skill
from a2a.types import a2a_pb2 as pb

AGENT = agent_id('helper')


def message(text, **extra):
    return {'parts': [{'text': text}], **extra}


class World:
    def __init__(self, path, agent, limits=None, **agent_extra):
        self.agent = agent
        self.store = Store(path)
        self.reg = Registry(self.store)
        self.adapter = A2AAdapter()
        namespace, destination, credential_ref, flags = parse_agent(
            {'namespace': 'helper', 'url': agent.url, 'allow_private': ['127.0.0.1'], **agent_extra})
        self.upstream = self.reg.register_upstream(namespace, 'a2a', destination, credential_ref, flags)
        for principal in ('alice', 'bob'):
            self.reg.add_principal(principal)
        self.evaluator = Evaluator(self.reg)
        self.dispatcher = Dispatcher(self.evaluator, {'a2a': self.adapter},
                                     **({'limits': limits} if limits else {}))
        self.ledger = TaskLedger(self.dispatcher)

    async def discover(self):
        upstream = self.reg.get_upstream(self.upstream)
        descriptors = await self.adapter.discover(target_of(upstream))
        self.reg.refresh_catalogue(upstream.id, descriptors, upstream_revision=upstream.revision)
        return descriptors

    def allow_agent(self, principal='alice'):
        for kind in ('upstream', 'agent'):
            self.reg.grant('principal', principal, 'allow', kind, 'helper', expect=self.reg.binding_for(kind, 'helper'))

    async def settle(self, task_id, actor='alice', states=(TaskState.COMPLETED, TaskState.FAILED,
                                                             TaskState.CANCELLED, TaskState.INPUT_REQUIRED)):
        for _ in range(100):
            view = await self.ledger.get(actor, task_id)
            if view.state in states:
                return view
            await asyncio.sleep(0.05)
        pytest.fail(f'task stayed {view.state}')


@pytest.fixture
async def world(tmp_path):
    async with Agent() as agent:
        w = World(tmp_path / 'a2a.db', agent)
        await w.discover()
        w.allow_agent()
        try:
            yield w
        finally:
            w.store.close()


def artifact_texts(view):
    data = json.loads(view.artifact_json) if view.artifact_json else {}
    parts = [p for a in data.get('artifacts', []) for p in a.get('parts', [])]
    parts += [p for p in data.get('artifact', {}).get('parts', [])]
    parts += [p for p in data.get('message', {}).get('parts', [])]
    return [p.get('text') for p in parts]


# -- registration ------------------------------------------------------------------------------------

def test_an_agent_is_registered_with_its_endpoint_and_a_same_origin_card():
    namespace, destination, credential_ref, flags = parse_agent(
        {'namespace': 'helper', 'url': 'https://agent.example/rpc', 'credential': {'env': 'AGENT_TOKEN'}})
    assert destination == {'transport': 'a2a', 'url': 'https://agent.example/rpc',
                           'card_url': 'https://agent.example/.well-known/agent-card.json'}
    assert json.loads(credential_ref) == {'env': 'AGENT_TOKEN'} and flags == {}
    assert default_card_url('http://127.0.0.1:9/x/y') == 'http://127.0.0.1:9/.well-known/agent-card.json'
    for bad, message_ in (({'namespace': 'Bad', 'url': 'https://a.example/'}, 'namespace'),
                          ({'namespace': 'a', 'url': 'ftp://a.example/'}, 'http or https'),
                          ({'namespace': 'a', 'url': 'https://u:p@a.example/'}, 'credentials'),
                          ({'namespace': 'a', 'url': 'https://a.example/', 'card_url': 'https://b.example/c'},
                           'same origin'),
                          ({'namespace': 'a', 'url': 'https://a.example/', 'allow_private': 'yes'}, 'allow_private'),
                          ({'namespace': 'a', 'url': 'https://a.example/', 'extra': 1}, 'unknown agent fields'),
                          ({'namespace': 'a', 'url': 'https://a.example/', 'credential': {'env': 'x'}}, 'upper-case')):
        with pytest.raises(AgentConfigError, match=message_):
            parse_agent(bad)


def test_agent_ids_never_parse_as_capabilities():
    from omnilink.capabilities import CapabilityError, parse_capability
    assert parse_agent_id('a2a:helper') == 'helper' and agent_id('helper') == 'a2a:helper'
    for value in ('a2a:helper/x', 'mcp:helper', 'a2a:', 'a2a:Bad', 'a2a:helper/'):
        assert parse_agent_id(value) is None
    with pytest.raises(CapabilityError):
        parse_capability('a2a:helper')


# -- the Agent Card ----------------------------------------------------------------------------------------

def _card_bytes(skills=None, **fields):
    data = json_format.MessageToDict(card('http://127.0.0.1:9/', skills))
    data.update(fields)
    return json.dumps(data).encode()


def test_skills_become_capabilities_and_every_card_field_feeds_their_revision():
    descriptors, skipped = validate_card(_card_bytes())
    assert [d.name for d in descriptors] == ['summarize', 'translate'] and skipped == []
    first = descriptors[0]
    assert first.annotations['agent']['name'] == 'Test agent' and first.annotations['skill']['tags'] == ['test']
    assert first.input_schema['required'] == ['parts'] and first.output_schema is None
    changed, _ = validate_card(_card_bytes(description='Another description'))
    assert changed[0].canonical().revision != first.canonical().revision     # an agent field changed every skill


@pytest.mark.parametrize('body, reason', [
    (b'x' * (MAX_CARD_BYTES + 1), 'too large'),
    (b'not json', 'not JSON'),
    (b'{"name": NaN}', 'not JSON'),
    (b'[]', 'not an object'),
    (b'{"skills": "nope"}', 'A2A schema'),
])
def test_unusable_cards_are_refused(body, reason):
    with pytest.raises(CardError, match=reason):
        validate_card(body)


def test_card_bounds():
    too_many = [skill(f's{i}') for i in range(65)]
    with pytest.raises(CardError, match='more than 64'):
        validate_card(_card_bytes(too_many))
    with pytest.raises(CardError, match='twice'):
        validate_card(_card_bytes([skill('a'), skill('a')]))
    with pytest.raises(CardError, match='agent name'):
        validate_card(_card_bytes(name='n' * 129))
    descriptors, skipped = validate_card(_card_bytes([
        skill('good'), skill('café'), skill('has space'), skill('x' * 129), skill('long', name='n' * 129),
        skill('tags', tags=[str(i) for i in range(17)])]))
    assert [d.name for d in descriptors] == ['good'] and len(skipped) == 5


async def test_discovery_reads_the_card_from_the_registered_origin_only(tmp_path):
    async with Agent() as agent:
        # The card advertises another endpoint; it is never followed.
        agent.card.supported_interfaces[0].url = 'http://203.0.113.9/rpc'
        w = World(tmp_path / 'c.db', agent)
        try:
            await w.discover()
            w.allow_agent()
            view = await w.ledger.send('alice', AGENT, message('echo hello'))
            assert (await w.settle(view.id)).state == TaskState.COMPLETED      # sent to the registered url
        finally:
            w.store.close()


async def test_a_card_change_suspends_agent_level_authority(world):
    w = world
    assert w.evaluator.decide('alice', AGENT).allowed
    w.agent.card.skills.append(skill('extra'))
    await w.discover()
    decision = w.evaluator.decide('alice', AGENT)
    assert not decision.allowed and decision.reason == 'no agent-level grant'
    suspended = w.reg.grants_for([('principal', 'alice')], state='suspended')
    assert [g.target_kind for g in suspended] == ['agent']
    w.reg.approve(suspended[0].id, w.reg.binding_for('agent', 'helper'))
    assert w.evaluator.decide('alice', AGENT).allowed


async def test_a_card_with_nothing_exposable_is_a_discovery_failure(tmp_path):
    async with Agent(skills=[skill('café')]) as agent:
        w = World(tmp_path / 'n.db', agent)
        try:
            with pytest.raises(CardError, match='no skill'):
                await w.discover()
            agent.raw_card = b'{' * 10
            with pytest.raises(CardError):
                await w.discover()
        finally:
            w.store.close()


# -- authority -------------------------------------------------------------------------------------------------

async def test_sends_need_the_agent_level_grant_not_a_skill_grant(world):
    w = world
    with pytest.raises(Denied, match='no upstream access'):
        await w.ledger.send('bob', AGENT, message('echo x'))
    w.reg.grant('principal', 'bob', 'allow', 'upstream', 'helper', expect=w.reg.binding_for('upstream', 'helper'))
    w.reg.grant('principal', 'bob', 'allow', 'capability', 'a2a:helper/summarize',
                expect=w.reg.binding_for('capability', 'a2a:helper/summarize'))
    with pytest.raises(Denied, match='no agent-level grant'):
        await w.ledger.send('bob', AGENT, message('echo x'))
    assert w.agent.received == []                                      # nothing reached the agent
    w.reg.grant('principal', 'bob', 'deny', 'capability', 'a2a:helper/translate')
    w.allow_agent('bob')
    with pytest.raises(Denied, match='explicit deny'):                  # any skill deny denies the agent
        await w.ledger.send('bob', AGENT, message('echo x'))


async def test_only_the_owner_reaches_a_task(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('ask'))
    w.allow_agent('bob')
    for operation in (lambda: w.ledger.get('bob', view.id), lambda: w.ledger.cancel('bob', view.id),
                      lambda: w.ledger.continue_task('bob', view.id, message('mine now'))):
        with pytest.raises(Denied, match='not found or not permitted'):
            await operation()
    assert w.agent.received == ['ask']


async def test_revoking_the_agent_grant_stops_every_operation(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('ask'))
    agent_grant = next(g for g in w.reg.grants_for([('principal', 'alice')]) if g.target_kind == 'agent')
    w.reg.revoke(agent_grant.id)
    with pytest.raises(Denied):
        await w.ledger.get('alice', view.id)
    with pytest.raises(Denied):
        await w.ledger.send('alice', AGENT, message('echo again'))


# -- the operations --------------------------------------------------------------------------------------------

async def test_a_task_completes_with_its_artifact(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('echo hello there'))
    assert view.capability_id == AGENT and view.state in (TaskState.SUBMITTED, TaskState.WORKING,
                                                          TaskState.COMPLETED)
    done = await w.settle(view.id)
    assert done.state == TaskState.COMPLETED and 'hello there' in artifact_texts(done)


async def test_a_direct_reply_is_a_completed_task(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('reply'))
    assert view.state == TaskState.COMPLETED and artifact_texts(view) == ['a direct reply']


async def test_a_task_asks_for_input_and_continues(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('ask'))
    waiting = await w.settle(view.id)
    assert waiting.state == TaskState.INPUT_REQUIRED and waiting.status.message == 'what next?'
    answered = await w.ledger.continue_task('alice', view.id, message('the answer'))
    texts = artifact_texts(answered)
    if answered.state != TaskState.COMPLETED:
        done = await w.settle(view.id, states=(TaskState.COMPLETED,))
        texts += artifact_texts(done)
    assert 'continued: the answer' in texts
    assert w.agent.received == ['ask', 'the answer']


async def test_failure_and_rejection_keep_the_agents_status(world):
    w = world
    failed = await w.settle((await w.ledger.send('alice', AGENT, message('fail'))).id)
    assert failed.state == TaskState.FAILED and (failed.status.protocol, failed.status.code) == ('a2a', 'failed')
    assert failed.status.message == 'it went wrong'
    rejected = await w.settle((await w.ledger.send('alice', AGENT, message('nonsense'))).id)
    assert rejected.state == TaskState.FAILED and rejected.status.code == 'rejected'


async def test_cancellation_is_verified_before_it_is_recorded(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('wait'))
    await asyncio.wait_for(w.agent.working.wait(), 5)
    cancelled = await w.ledger.cancel('alice', view.id)
    assert cancelled.state == TaskState.CANCELLED and cancelled.cancel_state == 'confirmed'
    assert w.agent.cancels == 1


@pytest.mark.parametrize('mode', ['refuse', 'claim'])
async def test_a_cancellation_the_agent_does_not_confirm_is_not_recorded_as_cancelled(world, mode):
    # 'refuse': the agent answers that it cannot cancel. 'claim': it answers
    # "canceled" but, asked again, still reports the task working (verification).
    w = world
    view = await w.ledger.send('alice', AGENT, message('wait'))
    await asyncio.wait_for(w.agent.working.wait(), 5)
    w.agent.cancel_mode = mode
    result = await w.ledger.cancel('alice', view.id)
    assert result.state != TaskState.CANCELLED and result.cancel_state == 'sent'
    w.agent.cancel_mode = None
    # The fence stays (uncertain) until reconciliation resolves it: no continuation meanwhile.
    assert w.store.query_one('SELECT state FROM task_claims WHERE task_id = ?', (view.id,))['state'] == 'uncertain'


async def test_a_subscription_relays_each_update_in_order(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('progress'))
    seen = []

    async def follow():
        async for update in await w.ledger.subscribe('alice', view.id):
            seen.append((update.state, artifact_texts(update)))
            if update.state == TaskState.COMPLETED:
                return

    following = asyncio.create_task(follow())
    for _ in range(3):
        await asyncio.sleep(0.2)
        w.agent.step.set()
    await asyncio.wait_for(following, 10)
    texts = [t for _, ts in seen for t in ts]
    assert [t for t in texts if t.startswith('step')] == ['step 0', 'step 1', 'step 2']
    assert 'done' in texts and seen[-1][0] == TaskState.COMPLETED


async def test_revocation_closes_a_subscription_at_the_next_update(world):
    w = world
    view = await w.ledger.send('alice', AGENT, message('progress'))
    seen = []

    async def follow():
        async for update in await w.ledger.subscribe('alice', view.id):
            seen.append(update.state)

    following = asyncio.create_task(follow())
    await asyncio.sleep(0.3)
    w.agent.step.set()
    await asyncio.sleep(0.3)
    agent_grant = next(g for g in w.reg.grants_for([('principal', 'alice')]) if g.target_kind == 'agent')
    w.reg.revoke(agent_grant.id)
    w.agent.step.set()
    with pytest.raises(Exception):
        await asyncio.wait_for(following, 10)
    assert TaskState.COMPLETED not in seen


# -- what is forwarded, and what comes back --------------------------------------------------------------------

async def test_only_the_callers_message_is_forwarded_with_the_agents_own_credential(tmp_path, monkeypatch):
    monkeypatch.setenv('HELPER_TOKEN', 'agent-secret-123')
    async with Agent() as agent:
        w = World(tmp_path / 'f.db', agent, credential={'env': 'HELPER_TOKEN'})
        try:
            agent.headers.clear()                                   # (the start-up probe)
            await w.discover()
            w.allow_agent()
            requests = []
            original = httpx.AsyncClient.send

            async def spy(self, request, **kw):
                requests.append(request)
                return await original(self, request, **kw)

            monkeypatch.setattr(httpx.AsyncClient, 'send', spy)
            view = await w.ledger.send('alice', AGENT, message('echo private', metadata={'k': 'v'}),
                                       context_id='ctx-local', request_id='caller-correlation')
            sent = json.loads(next(r for r in requests if r.method == 'POST').content)
            msg = sent['params']['message']
            assert msg['parts'] == [{'text': 'echo private'}] and msg['metadata'] == {'k': 'v'}
            assert 'contextId' not in msg and 'taskId' not in msg                    # nothing of OmniLink's
            assert msg['messageId'] != 'caller-correlation' and len(msg['messageId']) == 32
            assert sent['method'] == 'SendMessage'
            headers = [h for h in agent.headers if h.get('authorization')]
            assert headers and all(h['authorization'] == 'Bearer agent-secret-123' for h in headers)
            assert all(h.get('a2a-version') == '1.0' for h in agent.headers)
            await w.settle(view.id)
        finally:
            w.store.close()


async def test_a_refused_destination_or_missing_credential_is_not_sent(tmp_path, monkeypatch):
    async with Agent() as agent:
        w = World(tmp_path / 'r.db', agent, credential={'env': 'HELPER_TOKEN'})
        try:
            monkeypatch.setenv('HELPER_TOKEN', 'x' * 20)
            await w.discover()
            w.allow_agent()
            monkeypatch.delenv('HELPER_TOKEN')
            view = await w.ledger.send('alice', AGENT, message('echo x'))
            assert view.state == TaskState.FAILED and agent.received == []
            with w.store.transaction() as conn:                     # private address without allow_private
                conn.execute("UPDATE upstreams SET flags = '{}'")
            monkeypatch.setenv('HELPER_TOKEN', 'x' * 20)
            with pytest.raises(Exception):
                await w.discover()
        finally:
            w.store.close()


async def test_an_unreachable_agent_is_not_sent(tmp_path):
    agent = Agent()
    await agent.start()
    w = World(tmp_path / 'u.db', agent)
    try:
        await w.discover()
        w.allow_agent()
        await agent.stop()
        view = await w.ledger.send('alice', AGENT, message('echo x'))
        assert view.state == TaskState.FAILED
        events = [e['kind'] for e in w.ledger.events(view.id)]
        assert 'start_failed' in events and 'start_uncertain' not in events
    finally:
        w.store.close()


async def test_a_send_that_gets_no_answer_is_uncertain_and_never_retried(tmp_path):
    async with Agent() as agent:
        w = World(tmp_path / 'h.db', agent, limits=Limits(task_call_timeout=1.0, default_deadline=1.5))
        try:
            await w.discover()
            w.allow_agent()
            view = await w.ledger.send('alice', AGENT, message('hang'), deadline=time.monotonic() + 1.0)
            assert view.state == TaskState.UNCERTAIN
            assert agent.received == ['hang']                       # sent once
        finally:
            w.store.close()


async def test_a_response_larger_than_the_cap_is_refused(tmp_path, monkeypatch):
    import omnilink.a2a_backend as backend
    async with Agent() as agent:
        w = World(tmp_path / 'b.db', agent)
        try:
            await w.discover()
            w.allow_agent()
            monkeypatch.setattr(backend, 'MAX_RESPONSE_BYTES', 64)
            view = await w.ledger.send('alice', AGENT, message('echo ' + 'x' * 500))
            assert view.state == TaskState.UNCERTAIN                # sent; the answer was cut off
            agent.raw_card = b' ' * (MAX_CARD_BYTES + 10) + b'{}'
            with pytest.raises(Exception):
                await w.discover()
        finally:
            w.store.close()


# -- restart -----------------------------------------------------------------------------------------------------

async def test_reconciliation_asks_the_agent_and_marks_unreachable_tasks_uncertain(tmp_path):
    agent = Agent()
    await agent.start()
    w = World(tmp_path / 'g.db', agent)
    try:
        await w.discover()
        w.allow_agent()
        done = await w.ledger.send('alice', AGENT, message('echo finished'))
        waiting = await w.ledger.send('alice', AGENT, message('ask'))
        await w.settle(waiting.id)
        with w.store.transaction() as conn:              # as if the process died before recording them
            conn.execute("UPDATE tasks SET state = 'working'")
        restarted = TaskLedger(w.dispatcher)
        await restarted.reconcile()
        states = {r['id']: r['state'] for r in w.store.query('SELECT id, state FROM tasks')}
        assert states[done.id] == 'completed' and states[waiting.id] == 'input_required'
        with w.store.transaction() as conn:
            conn.execute("UPDATE tasks SET state = 'working' WHERE id = ?", (waiting.id,))
        await agent.stop()
        await TaskLedger(w.dispatcher).reconcile()
        state = w.store.query_one('SELECT state FROM tasks WHERE id = ?', (waiting.id,))['state']
        assert state in ('working', 'uncertain')                    # never silently completed or resent
        assert agent.received.count('ask') == 1
    finally:
        await agent.stop()
        w.store.close()
