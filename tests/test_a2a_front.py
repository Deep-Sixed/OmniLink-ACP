"""Phase 4b-2: the native A2A front end.

The pinned a2a-sdk *client* talks to OmniLink's A2A endpoint, and OmniLink talks to
a real a2a-sdk *agent* behind it: ownership and the operation matrix across two
principals, revocation during a stream, stream limits, the card, contexts, the
credential re-checks and the OAuth plane."""
import asyncio
import contextlib
import json

import httpx
import pytest
from a2a.client.transports.jsonrpc import JsonRpcTransport
from a2a.types import a2a_pb2 as pb
from a2a.utils.errors import A2AError, TaskNotFoundError

from omnilink import a2a_front
from omnilink.auth import hash_token
from omnilink.front import build_front

from a2a_agent import Agent
from conftest import serve
from test_front import Setup, until

AGENT = 'a2a:helper'


def configured(setup, agent, *, alice=(AGENT,), bob=(AGENT,)):
    cfg = setup.config()
    cfg['agents'] = [{'namespace': 'helper', 'url': agent.url, 'allow_private': ['127.0.0.1']}]
    cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + list(alice)
    cfg['clients'][1]['allow'] = list(bob)
    return cfg


@contextlib.asynccontextmanager
async def a2a_client(url, token):
    headers = {'A2A-Version': '1.0'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    async with httpx.AsyncClient(headers=headers, timeout=30) as http:
        yield JsonRpcTransport(http, pb.AgentCard(), url), http


def send_request(text, *, task_id=None, context_id=None, blocking=False):
    message = pb.Message(message_id='client-msg', role=pb.ROLE_USER, parts=[pb.Part(text=text)])
    if task_id:
        message.task_id = task_id
    if context_id:
        message.context_id = context_id
    return pb.SendMessageRequest(message=message,
                                 configuration=pb.SendMessageConfiguration(return_immediately=not blocking))


class Front:
    def __init__(self, setup, runtime, agent, base):
        self.setup, self.runtime, self.agent, self.base = setup, runtime, agent, base
        self.url = base + '/a2a/helper'

    def client(self, who='alice'):
        return a2a_client(self.url, {'alice': self.setup.alice, 'bob': self.setup.bob}[who])

    async def settle(self, transport, task_id, states=(pb.TASK_STATE_COMPLETED, pb.TASK_STATE_FAILED,
                                                       pb.TASK_STATE_CANCELED, pb.TASK_STATE_INPUT_REQUIRED)):
        for _ in range(100):
            task = await transport.get_task(pb.GetTaskRequest(id=task_id))
            if task.status.state in states:
                return task
            await asyncio.sleep(0.05)
        pytest.fail('task did not settle')


@pytest.fixture
async def front(tmp_path):
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(configured(setup, agent))
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                yield Front(setup, runtime, agent, url.removesuffix('/mcp'))


def texts(task):
    out = [p.text for a in task.artifacts for p in a.parts if p.text]
    if task.status.HasField('message'):
        out += [p.text for p in task.status.message.parts if p.text]
    return out


# -- the protocol, through OmniLink ------------------------------------------------------------------------

async def test_a_client_sends_and_gets_a_task_through_omnilink(front):
    async with front.client() as (t, _):
        sent = await t.send_message(send_request('echo across the gateway'))
        task = await front.settle(t, sent.task.id)
        assert task.status.state == pb.TASK_STATE_COMPLETED and 'across the gateway' in texts(task)
        assert len(task.id) == 32                                   # OmniLink's task ID, not the agent's
    assert front.agent.received == ['echo across the gateway']


async def test_a_blocking_send_waits_for_the_outcome(front):
    async with front.client() as (t, _):
        answer = await t.send_message(send_request('echo wait for me', blocking=True))
        assert answer.task.status.state == pb.TASK_STATE_COMPLETED and 'wait for me' in texts(answer.task)


async def test_input_required_then_continue_on_the_same_task(front):
    async with front.client() as (t, _):
        sent = await t.send_message(send_request('ask'))
        waiting = await front.settle(t, sent.task.id)
        assert waiting.status.state == pb.TASK_STATE_INPUT_REQUIRED and 'what next?' in texts(waiting)
        await t.send_message(send_request('the reply', task_id=sent.task.id))
        done = await front.settle(t, sent.task.id, states=(pb.TASK_STATE_COMPLETED,))
        assert done.status.state == pb.TASK_STATE_COMPLETED


async def test_streaming_relays_every_update(front):
    async with front.client() as (t, _):
        events = []

        async def follow():
            async for event in t.send_message_streaming(send_request('progress')):
                events.append(event)

        following = asyncio.create_task(follow())
        # Release each step only once the previous one has arrived: two releases
        # before the agent takes one would merge into one, and the stream would hang.
        await until(lambda: events)
        for i in range(3):
            if i:
                await until(lambda i=i: f'step {i - 1}' in _texts(events))
            front.agent.step.set()
        await asyncio.wait_for(following, 15)
    kinds = [e.WhichOneof('payload') for e in events]
    assert kinds[0] == 'task'
    steps = [p.text for e in events if e.HasField('status_update') and e.status_update.status.HasField('message')
             for p in e.status_update.status.message.parts]
    assert [s for s in steps if s.startswith('step')] == ['step 0', 'step 1', 'step 2']
    assert any(e.HasField('artifact_update') for e in events)
    assert events[-1].status_update.status.state == pb.TASK_STATE_COMPLETED


async def test_an_update_seen_twice_is_relayed_once(front, monkeypatch):
    """An update that lands while the subscription opens arrives both in the agent's
    snapshot and as an event. Delivering every update twice must not repeat a status."""
    ledger = front.runtime.ledger
    original = ledger.subscribe

    async def twice(actor, task_id):
        updates = await original(actor, task_id)

        async def doubled():
            async for update in updates:
                yield update
                yield update
        return doubled()
    monkeypatch.setattr(ledger, 'subscribe', twice)
    async with front.client() as (t, _):
        events = []

        async def follow():
            async for event in t.send_message_streaming(send_request('progress')):
                events.append(event)

        following = asyncio.create_task(follow())
        await until(lambda: events)
        for i in range(3):
            if i:
                await until(lambda i=i: f'step {i - 1}' in _texts(events))
            front.agent.step.set()
        await asyncio.wait_for(following, 15)
    assert [s for s in _texts(events) if s.startswith('step')] == ['step 0', 'step 1', 'step 2']
    assert events[-1].status_update.status.state == pb.TASK_STATE_COMPLETED


def _texts(events):
    return [p.text for e in events if e.HasField('status_update') and e.status_update.status.HasField('message')
            for p in e.status_update.status.message.parts]


async def test_cancel_through_omnilink_is_verified(front):
    async with front.client() as (t, _):
        sent = await t.send_message(send_request('wait'))
        await asyncio.wait_for(front.agent.working.wait(), 5)
        cancelled = await t.cancel_task(pb.CancelTaskRequest(id=sent.task.id))
        assert cancelled.status.state == pb.TASK_STATE_CANCELED


async def test_unsupported_methods_answer_with_a2a_errors(front):
    async with front.client() as (t, _):
        with pytest.raises(A2AError):
            await t.list_tasks(pb.ListTasksRequest())
        with pytest.raises(A2AError):
            await t.create_task_push_notification_config(pb.TaskPushNotificationConfig(task_id='x', url='https://x'))
        with pytest.raises(TaskNotFoundError):
            await t.get_task(pb.GetTaskRequest(id='0' * 32))


async def test_only_text_and_data_parts_are_forwarded(front):
    async with front.client() as (t, _):
        message = pb.Message(message_id='m', role=pb.ROLE_USER, parts=[pb.Part(url='https://example.com/f')])
        with pytest.raises(A2AError):
            await t.send_message(pb.SendMessageRequest(message=message))
    assert front.agent.received == []


# -- the ownership and operation matrix --------------------------------------------------------------------------

async def test_another_principal_can_do_nothing_with_a_task(front):
    async with front.client('alice') as (alice, _), front.client('bob') as (bob, _):
        sent = await alice.send_message(send_request('ask'))
        await front.settle(alice, sent.task.id)
        task_id = sent.task.id
        operations = {
            'get': lambda: bob.get_task(pb.GetTaskRequest(id=task_id)),
            'cancel': lambda: bob.cancel_task(pb.CancelTaskRequest(id=task_id)),
            'continue': lambda: bob.send_message(send_request('hijack', task_id=task_id)),
        }
        for name, operation in operations.items():
            with pytest.raises(TaskNotFoundError):
                await operation()
        with pytest.raises(A2AError):                                  # subscribe
            async for _ in bob.subscribe(pb.SubscribeToTaskRequest(id=task_id)):
                pass
        # The owner still can, and the agent saw only the owner's messages.
        await alice.send_message(send_request('mine', task_id=task_id))
        assert (await front.settle(alice, task_id, states=(pb.TASK_STATE_COMPLETED,))).status.state == \
            pb.TASK_STATE_COMPLETED
    assert front.agent.received == ['ask', 'mine']
    denied = [e for e in front.runtime.registry.audit.events('task.denied')]
    assert len(denied) >= 3


async def test_contexts_are_scoped_to_their_principal(front):
    async with front.client('alice') as (alice, _), front.client('bob') as (bob, _):
        mine = await alice.send_message(send_request('echo a', context_id='shared-ctx'))
        theirs = await bob.send_message(send_request('echo b', context_id='shared-ctx'))   # no clash, no leak
        assert mine.task.context_id == 'shared-ctx' and theirs.task.context_id == 'shared-ctx'
        rows = front.runtime.store.query('SELECT owner_principal_id, context_id FROM tasks ORDER BY created_at')
        assert len({r['context_id'] for r in rows}) == 2 and all(r['context_id'].startswith('a2a-') for r in rows)
        with pytest.raises(A2AError):
            await alice.send_message(send_request('echo c', context_id='bad context!'))


async def test_a_task_is_reachable_only_at_its_own_agent(front):
    async with front.client() as (t, http):
        sent = await t.send_message(send_request('echo here'))
        other = JsonRpcTransport(http, pb.AgentCard(), front.base + '/a2a/nowhere')
        with pytest.raises(Exception):
            await other.get_task(pb.GetTaskRequest(id=sent.task.id))


# -- authentication and authority --------------------------------------------------------------------------------

async def test_credentials_and_authority_are_required(front):
    async with httpx.AsyncClient() as http:
        body = {'jsonrpc': '2.0', 'id': 1, 'method': 'GetTask', 'params': {'id': 'x'}}
        assert (await http.post(front.url, json=body)).status_code == 401
        assert (await http.post(front.url, json=body, headers={'Authorization': 'Bearer nope' * 8})).status_code == 401
        unknown = await http.post(front.base + '/a2a/nowhere', json=body,
                                  headers={'Authorization': f'Bearer {front.setup.alice}'})
        assert unknown.status_code == 404
        big = await http.post(front.url, content=b'x' * (a2a_front.MAX_BODY + 1),
                              headers={'Authorization': f'Bearer {front.setup.alice}'})
        assert big.status_code == 413
    # Without the agent-level grant the agent does not exist for the caller.
    cfg = configured(front.setup, front.agent, bob=())
    front.setup.write(cfg)
    await until(lambda: not front.runtime.evaluator.decide('bob', AGENT).allowed)
    async with httpx.AsyncClient() as http:
        response = await http.post(front.url, json={'jsonrpc': '2.0', 'id': 1, 'method': 'GetTask',
                                                    'params': {'id': 'x'}},
                                   headers={'Authorization': f'Bearer {front.setup.bob}', 'A2A-Version': '1.0'})
        assert response.status_code == 404
        card = await http.get(front.url + '/.well-known/agent-card.json',
                              headers={'Authorization': f'Bearer {front.setup.bob}'})
        assert card.status_code == 404


async def test_the_card_describes_the_agent_at_omnilinks_endpoint(front):
    async with httpx.AsyncClient() as http:
        response = await http.get(front.url + '/.well-known/agent-card.json',
                                  headers={'Authorization': f'Bearer {front.setup.alice}'})
        assert (await http.get(front.url + '/.well-known/agent-card.json')).status_code == 401
    card = response.json()
    assert card['name'] == 'Test agent'
    assert card['supportedInterfaces'][0]['url'] == front.url                      # OmniLink, not the agent
    assert front.agent.url not in json.dumps(card)
    assert [s['id'] for s in card['skills']] == ['summarize', 'translate']
    assert card['capabilities']['streaming'] is True and not card['capabilities'].get('pushNotifications')


async def test_a_rotated_token_ends_the_request_at_the_next_check(front):
    async with front.client() as (t, _):
        sent = await t.send_message(send_request('ask'))
        await front.settle(t, sent.task.id)
        cfg = configured(front.setup, front.agent)
        cfg['clients'][0]['token_sha256'] = hash_token('another-token-' + 'x' * 40)
        front.setup.write(cfg)
        await until(lambda: front.runtime.registry.principal_for_token(hash_token(front.setup.alice)) is None)
        with pytest.raises(Exception):
            await t.get_task(pb.GetTaskRequest(id=sent.task.id))


async def test_the_send_boundary_rechecks_the_credential(front, monkeypatch):
    # Authentication passes (as if the token was replaced just after it); the check
    # inside the final authorization must refuse the send before the agent sees it.
    from omnilink import front as front_module
    monkeypatch.setattr(a2a_front, 'credential_current', lambda conn, principal, claims: False)
    async with front.client() as (t, _):
        with pytest.raises(A2AError):
            await t.send_message(send_request('echo should not arrive'))
    assert front.agent.received == []


# -- revocation and limits during streams ---------------------------------------------------------------------------

async def test_revocation_closes_an_open_stream(front):
    async with front.client() as (t, _):
        events = []

        async def follow():
            async for event in t.send_message_streaming(send_request('progress')):
                events.append(event)

        following = asyncio.create_task(follow())
        await asyncio.sleep(0.3)
        front.agent.step.set()
        await asyncio.sleep(0.3)
        cfg = configured(front.setup, front.agent, alice=())
        front.setup.write(cfg)
        await until(lambda: not front.runtime.evaluator.decide('alice', AGENT).allowed)
        front.agent.step.set()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(following, 15)
    states = [e.status_update.status.state for e in events if e.HasField('status_update')]
    assert pb.TASK_STATE_COMPLETED not in states


async def test_streams_are_limited_per_principal_and_per_stream(front, monkeypatch):
    monkeypatch.setattr(a2a_front, 'MAX_STREAMS_PER_PRINCIPAL', 1)
    async with front.client() as (t, _):
        first_events = []

        async def first():
            async for event in t.send_message_streaming(send_request('progress')):
                first_events.append(event)

        running = asyncio.create_task(first())
        await until(lambda: first_events)
        with pytest.raises(A2AError):
            async for _ in t.send_message_streaming(send_request('echo second')):
                pass
        for _ in range(3):
            front.agent.step.set()
            await asyncio.sleep(0.2)
        await asyncio.wait_for(running, 15)
    monkeypatch.setattr(a2a_front, 'MAX_STREAMS_PER_PRINCIPAL', 4)
    monkeypatch.setattr(a2a_front, 'MAX_STREAM_EVENTS', 2)
    async with front.client() as (t, _):
        seen = []

        async def capped():
            async for event in t.send_message_streaming(send_request('progress')):
                seen.append(event)

        task = asyncio.create_task(capped())
        for _ in range(3):
            await asyncio.sleep(0.2)
            front.agent.step.set()
        with pytest.raises(Exception):
            await asyncio.wait_for(task, 15)
        assert len(seen) <= 2


# -- the MCP-to-A2A facade -----------------------------------------------------------------------------------------

@contextlib.asynccontextmanager
async def facade_world(tmp_path, enabled=True):
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(configured(setup, agent, bob=()))
        async with setup.runtime(a2a_facade=enabled) as runtime:
            async with serve(build_front(runtime)) as url:
                yield setup, runtime, agent, url


async def test_the_facade_is_off_unless_enabled(tmp_path):
    from conftest import client
    async with facade_world(tmp_path, enabled=False) as (setup, runtime, agent, url):
        async with client(url, setup.alice) as c:
            assert not [t.name for t in await c.list_tools() if t.name.startswith('a2a_')]


async def test_the_facade_sends_gets_and_cancels_as_the_mcp_caller(tmp_path):
    from conftest import client
    from fastmcp.exceptions import ToolError
    async with facade_world(tmp_path) as (setup, runtime, agent, url):
        async with client(url, setup.alice) as c:
            names = sorted(t.name for t in await c.list_tools() if t.name.startswith('a2a_'))
            assert names == ['a2a_cancel_task', 'a2a_get_task', 'a2a_list_agents', 'a2a_send_message']
            agents = (await c.call_tool('a2a_list_agents', {})).structured_content
            assert agents == {'agents': [{'agent': 'helper', 'skills': ['summarize', 'translate']}]}
            task = (await c.call_tool('a2a_send_message', {'agent': 'helper', 'text': 'echo via mcp'})).structured_content
            for _ in range(50):
                task = (await c.call_tool('a2a_get_task', {'task_id': task['task_id']})).structured_content
                if task['state'] == 'completed':
                    break
                await asyncio.sleep(0.05)
            assert task['state'] == 'completed' and 'via mcp' in task['texts']
            waiting = (await c.call_tool('a2a_send_message', {'agent': 'helper', 'text': 'wait'})).structured_content
            await asyncio.wait_for(agent.working.wait(), 5)
            cancelled = (await c.call_tool('a2a_cancel_task', {'task_id': waiting['task_id']})).structured_content
            assert cancelled['state'] == 'cancelled' and cancelled['cancel_state'] == 'confirmed'
            with pytest.raises(ToolError, match='not permitted'):
                await c.call_tool('a2a_send_message', {'agent': 'nowhere', 'text': 'x'})
        # Bob holds no agent authority: no facade tools, and naming one is refused.
        async with client(url, setup.bob) as c:
            assert not [t.name for t in await c.list_tools() if t.name.startswith('a2a_')]
            with pytest.raises(ToolError):
                await c.call_tool('a2a_get_task', {'task_id': task['task_id']})
            with pytest.raises(ToolError):
                await c.call_tool('a2a_send_message', {'agent': 'helper', 'text': 'echo no'})
    assert agent.received == ['echo via mcp', 'wait']


# -- the OAuth plane --------------------------------------------------------------------------------------------------

async def test_the_oauth_listener_serves_a2a_with_its_own_audience_and_scope(tmp_path):
    from omnilink.core.logins import Logins
    from omnilink.oauth import OAuthSettings
    from test_oauth import PASS, World, _code_from, consent, exchange, listening, pkce, register
    from conftest import free_port
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(configured(setup, agent))
        async with setup.runtime() as runtime:
            runtime.admins.create('root', 'admin')
            seeds = {'root': Logins(runtime.store, runtime.registry.audit).set('root', PASS)}
            settings = OAuthSettings(free_port())
            async with listening(runtime, settings) as http:
                w = World(setup, runtime, settings, http, seeds, '')

                async def token(scope, resource):
                    client_id = (await register(w, scope=scope)).json()['client_id']
                    verifier, challenge = pkce()
                    response = await consent_for(w, client_id, challenge, scope, resource)
                    issued = await exchange(w, client_id, _code_from(response), verifier)
                    assert issued.status_code == 200, issued.text
                    return issued.json()['access_token']

                async def consent_for(w, client_id, challenge, scope, resource):
                    from test_oauth import _hidden
                    from urllib.parse import parse_qs, urlsplit
                    answer = await http.get('/authorize', params={
                        'response_type': 'code', 'client_id': client_id, 'redirect_uri': 'http://127.0.0.1:9/callback',
                        'state': 'st8', 'code_challenge': challenge, 'code_challenge_method': 'S256',
                        'scope': scope, 'resource': resource})
                    assert answer.status_code == 302, answer.text
                    request_id = parse_qs(urlsplit(answer.headers['location']).query)['request'][0]
                    page = await http.get('/consent', params={'request': request_id})
                    return await http.post('/consent', data={
                        'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': 'approve',
                        'principal': 'alice', 'admin': 'root', 'passphrase': PASS, 'totp': w.code()})

                a2a_token = await token('a2a', settings.a2a_resource)
                mcp_token = await token('mcp', settings.resource)
                url = settings.issuer + '/a2a/helper'
                async with a2a_client(url, a2a_token) as (t, _):
                    sent = await t.send_message(send_request('echo over oauth'))
                    assert sent.task.id
                async with a2a_client(url, mcp_token) as (t, raw):            # an MCP token is not an A2A one
                    response = await raw.post(url, json={'jsonrpc': '2.0', 'id': 1, 'method': 'GetTask',
                                                         'params': {'id': 'x'}})
                    assert response.status_code == 401
                    assert 'oauth-protected-resource/a2a' in response.headers['www-authenticate']
                with pytest.raises(Exception):                                   # and an A2A token is not an MCP one
                    from conftest import client
                    async with client(settings.resource, a2a_token) as c:
                        await c.list_tools()
                mixed = await http.get('/authorize', params={
                    'response_type': 'code', 'client_id': (await register(w, scope='mcp a2a')).json()['client_id'],
                    'redirect_uri': 'http://127.0.0.1:9/callback', 'state': 's', 'code_challenge': pkce()[1],
                    'code_challenge_method': 'S256', 'scope': 'mcp a2a'})
                assert 'error=invalid_scope' in mixed.headers['location']
                meta = (await http.get('/.well-known/oauth-protected-resource/a2a')).json()
                assert meta['resource'] == settings.a2a_resource and meta['scopes_supported'] == ['a2a']
