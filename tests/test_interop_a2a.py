"""Phase 5c-3b: cross-SDK A2A interoperability with the official JavaScript SDK
(pinned in tests/interop): a JavaScript agent behind OmniLink, and the JavaScript
client in front of it."""
import asyncio
import contextlib
import json
import subprocess

import pytest

from omnilink.core.tasks import TaskState
from omnilink.front import build_front

from a2a_agent import Agent
from conftest import free_port, serve
from interop_support import INTEROP, needs_node, require_node
from test_a2a import World, message
from test_a2a_front import configured
from test_front import Setup, until

pytestmark = needs_node
AGENT = 'a2a:helper'


def events(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


@contextlib.asynccontextmanager
async def js_agent(tmp_path):
    log, port = tmp_path / 'agent.jsonl', free_port()
    process = subprocess.Popen([require_node(), str(INTEROP / 'a2a_agent.mjs'), str(port), str(log)], cwd=INTEROP,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        await until(lambda: any(e['event'] == 'ready' for e in events(log)))
        yield type('JSAgent', (), {'url': f'http://127.0.0.1:{port}/', 'log': log})()
    finally:
        process.terminate()
        process.wait(10)


async def js_client(url, token, long_running):
    process = await asyncio.create_subprocess_exec(
        require_node(), str(INTEROP / 'a2a_client.mjs'), url, token or '', long_running, cwd=INTEROP,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await asyncio.wait_for(process.communicate(), 60)
    return json.loads(out.decode().strip().splitlines()[-1])


async def test_a_javascript_agent_behind_omnilink(tmp_path):
    async with js_agent(tmp_path) as agent:
        w = World(tmp_path / 'js.db', agent)
        try:
            descriptors = await w.discover()
            assert [d.name for d in descriptors] == ['echo']              # its card's skills, validated
            w.allow_agent()
            view = await w.ledger.send('alice', AGENT, message('echo across SDKs'))
            assert view.state == TaskState.COMPLETED
            # The agent answers in its status message, as A2A allows: it reaches the caller.
            assert 'across SDKs' in view.artifact_json and view.status.message == 'across SDKs'
            slow = await w.ledger.send('alice', AGENT, message('slow'))
            await until(lambda: any(e['event'] == 'working' for e in events(agent.log)))
            await w.ledger.cancel('alice', slow.id)
            assert (await w.settle(slow.id)).state == TaskState.CANCELLED
            assert [e['known'] for e in events(agent.log) if e['event'] == 'cancel'] == [True]
            # Ownership holds whatever SDK the agent was built with.
            with pytest.raises(Exception):
                await w.ledger.get('bob', slow.id)
        finally:
            w.store.close()


async def test_the_javascript_client_in_front_of_omnilink(tmp_path):
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(configured(setup, agent))
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                endpoint = url.removesuffix('/mcp') + '/a2a/helper'
                seen = await js_client(endpoint, setup.alice, 'wait')
                assert seen.get('error') is None, seen
                assert seen['echo'] == {'state': 'TASK_STATE_COMPLETED', 'text': True}
                assert seen['started'] in ('TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING')
                assert seen['cancelled'] == 'TASK_STATE_CANCELED'
                assert seen['unknown'] != 'found'
                assert agent.cancels == 1
                # Without a token the JavaScript client gets nothing, not even the card's skills.
                refused = await js_client(endpoint, None, 'wait')
                assert 'error' in refused and 'card' not in refused


async def test_javascript_on_both_sides_of_omnilink(tmp_path):
    async with js_agent(tmp_path) as agent:
        setup = Setup(tmp_path)
        setup.write(configured(setup, agent))
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                seen = await js_client(url.removesuffix('/mcp') + '/a2a/helper', setup.alice, 'slow')
                assert seen.get('error') is None, seen
                assert seen['echo'] == {'state': 'TASK_STATE_COMPLETED', 'text': True}
                assert seen['cancelled'] == 'TASK_STATE_CANCELED'
                assert [e['known'] for e in events(agent.log) if e['event'] == 'cancel'] == [True]
