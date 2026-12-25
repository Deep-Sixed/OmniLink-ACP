"""Phase 4b-1: registering A2A agents and granting agent-level authority, through
the configuration file and the management API, end to end through the runtime;
and task retention."""
import asyncio
import json
import sqlite3

import httpx
import pytest

from omnilink.auth import hash_token
from omnilink.core.adapter import TaskState
from omnilink.core.dispatch import Denied
from omnilink.management import serve as serve_management

from a2a_agent import Agent, skill
from conftest import free_port
from test_front import Setup, until

AGENT = 'a2a:helper'


def agent_entry(agent, **extra):
    return {'namespace': 'helper', 'url': agent.url, 'allow_private': ['127.0.0.1'], **extra}


def with_agent(setup, agent, allow=(AGENT,), **extra):
    cfg = setup.config()
    cfg['agents'] = [agent_entry(agent, **extra)]
    cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + list(allow)
    return cfg


async def settle(runtime, task_id, actor='alice'):
    for _ in range(100):
        view = await runtime.ledger.get(actor, task_id)
        if view.state in (TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED):
            return view
        await asyncio.sleep(0.05)
    pytest.fail('task did not settle')


# -- the configuration file ---------------------------------------------------------------------------

async def test_a_file_registers_an_agent_and_grants_agent_level_authority(tmp_path):
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(with_agent(setup, agent))
        async with setup.runtime() as runtime:
            row = runtime.store.query_one("SELECT * FROM upstreams WHERE namespace = 'helper'")
            assert row['protocol'] == 'a2a' and json.loads(row['destination'])['url'] == agent.url
            skills = [r[0] for r in runtime.store.query(
                "SELECT capability_id FROM capabilities c JOIN upstreams u ON c.snapshot_id = u.current_snapshot_id"
                " WHERE u.namespace = 'helper' ORDER BY 1")]
            assert skills == ['a2a:helper/summarize', 'a2a:helper/translate']
            kinds = sorted(r['target_kind'] for r in runtime.store.query(
                "SELECT target_kind FROM grants WHERE subject_id = 'alice' AND state = 'active'"
                " AND (target = 'helper' OR target LIKE 'a2a:%')"))
            assert kinds == ['agent', 'upstream']
            view = await runtime.ledger.send('alice', AGENT, {'parts': [{'text': 'echo from the file'}]})
            assert (await settle(runtime, view.id)).state == TaskState.COMPLETED
            with pytest.raises(Denied):
                await runtime.ledger.send('bob', AGENT, {'parts': [{'text': 'echo no'}]})
            # Removing the grant from the file revokes it; removing the agent deletes it.
            cfg = with_agent(setup, agent, allow=())
            setup.write(cfg)
            await until(lambda: not runtime.evaluator.decide('alice', AGENT).allowed)
            cfg.pop('agents')
            setup.write(cfg)
            await until(lambda: runtime.store.query_one(
                "SELECT state FROM upstreams WHERE namespace = 'helper'")['state'] == 'deleted')


async def test_a_changed_card_suspends_the_file_grant_until_reviewed(tmp_path):
    from omnilink import admin
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(with_agent(setup, agent))
        async with setup.runtime() as runtime:
            assert runtime.evaluator.decide('alice', AGENT).allowed
            agent.card.skills.append(skill('extra'))
            await runtime.refresh(['helper'])
            assert not runtime.evaluator.decide('alice', AGENT).allowed
            config = json.loads(setup.path.read_text())
            entries = admin.pending(runtime.registry, config)
            entry = next(e for e in entries if e.capability == AGENT)
            assert entry.state == 'suspended' and entry.activation is None
            admin.approve(runtime.registry, config, 'alice', AGENT, entry.review)
            assert runtime.evaluator.decide('alice', AGENT).allowed


def test_the_file_refuses_bad_agents_and_duplicate_namespaces(tmp_path):
    from omnilink.auth import ConfigError
    from omnilink.config_sync import parse_config
    setup = Setup(tmp_path)
    base = setup.config()
    for agents, message in (([{'namespace': 'mock', 'url': 'https://a.example/'}], 'duplicate namespace'),
                            ([{'namespace': 'x', 'url': 'https://a.example/', 'card_url': 'https://b.example/'}],
                             'same origin'),
                            ('nope', 'agents must be a list')):
        with pytest.raises(ConfigError, match=message):
            parse_config({**base, 'agents': agents})
    cfg = {**base, 'clients': [{'id': 'alice', 'token_sha256': hash_token('t' * 40), 'allow': ['a2a:Bad']}]}
    with pytest.raises(ConfigError):
        parse_config(cfg)


# -- the management API -----------------------------------------------------------------------------------

@pytest.fixture
async def registry_plane(tmp_path):
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(setup.config())
        async with setup.runtime() as runtime:
            token = runtime.admins.create('root', 'admin')
            await runtime.migrate(by='root')
            port = free_port()
            task = asyncio.create_task(serve_management(runtime, port))
            base = f'http://127.0.0.1:{port}/api/v1'
            async with httpx.AsyncClient(headers={'Authorization': f'Bearer {token}'}) as http:
                for _ in range(200):
                    try:
                        await http.get(base + '/health')
                        break
                    except httpx.TransportError:
                        await asyncio.sleep(0.05)
                yield agent, runtime, base, http
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def test_an_administrator_registers_an_agent_and_grants_it(registry_plane):
    agent, runtime, base, http = registry_plane
    created = await http.post(base + '/upstreams', json={'transport': 'a2a', **agent_entry(agent)})
    assert created.status_code == 200, created.text
    upstreams = (await http.get(base + '/upstreams')).json()
    helper = next(u for u in upstreams if u['namespace'] == 'helper')
    assert helper['protocol'] == 'a2a' and helper['transport'] == 'a2a' and 'url' not in json.dumps(helper)
    agents = (await http.get(base + '/agents')).json()
    assert [a['agent_id'] for a in agents] == [AGENT]
    assert agents[0]['skills'] == ['a2a:helper/summarize', 'a2a:helper/translate']
    authority = agents[0]['authority']
    assert authority['activation'] is None and authority['upstream_id'] == helper['id']
    stale = {**authority, 'capability_revision': '0' * 64}
    assert (await http.post(base + '/grants', json={'client': 'alice', 'capability': AGENT,
                                                     'authority': stale})).status_code == 409
    wrong = {**authority, 'activation': 1}
    assert (await http.post(base + '/grants', json={'client': 'alice', 'capability': AGENT,
                                                     'authority': wrong})).status_code == 400
    granted = await http.post(base + '/grants', json={'client': 'alice', 'capability': AGENT, 'authority': authority})
    assert granted.status_code == 200 and granted.json()['done'] == ['granted upstream helper', 'granted agent helper']
    view = await runtime.ledger.send('alice', AGENT, {'parts': [{'text': 'echo via the api'}]})
    assert (await settle(runtime, view.id)).state == TaskState.COMPLETED
    events = (await http.get(base + '/audit', params={'limit': 500})).json()['events']
    change = [e for e in events if e['kind'] == 'admin.change' and e['detail'].get('action') == 'grant.create']
    assert change and change[-1]['detail']['target'] == AGENT


async def test_agent_definitions_are_validated_and_updates_are_material(registry_plane):
    agent, runtime, base, http = registry_plane
    bad = await http.post(base + '/upstreams', json={'transport': 'a2a', 'namespace': 'helper', 'url': agent.url,
                                                      'card_url': 'https://elsewhere.example/card'})
    assert bad.status_code == 400 and bad.json()['error'] == 'invalid agent configuration'
    unknown = await http.post(base + '/upstreams', json={'transport': 'a2a', 'namespace': 'helper', 'url': agent.url,
                                                          'command': '/bin/sh'})
    assert unknown.status_code == 400
    assert (await http.post(base + '/upstreams', json={'transport': 'a2a', **agent_entry(agent)})).status_code == 200
    before = runtime.registry.active_upstream('helper').revision
    moved = await http.put(base + '/upstreams/helper', json={'transport': 'a2a', **agent_entry(agent),
                                                             'card_url': agent.url.rstrip('/') + '/card.json'})
    assert moved.status_code in (200, 500)                    # committed (the new card URL may not discover)
    assert runtime.registry.active_upstream('helper').revision == before + 1


# -- retention ------------------------------------------------------------------------------------------------

async def test_finished_tasks_are_purged_after_thirty_days_and_nothing_else_is(tmp_path):
    async with Agent() as agent:
        setup = Setup(tmp_path)
        setup.write(with_agent(setup, agent))
        async with setup.runtime() as runtime:
            old = await runtime.ledger.send('alice', AGENT, {'parts': [{'text': 'echo old'}]}, context_id='ctx-old')
            await settle(runtime, old.id)
            recent = await runtime.ledger.send('alice', AGENT, {'parts': [{'text': 'echo recent'}]})
            await settle(runtime, recent.id)
            waiting = await runtime.ledger.send('alice', AGENT, {'parts': [{'text': 'ask'}]})
            store = runtime.store
            with store.transaction() as conn:
                conn.execute("UPDATE tasks SET updated_at = '2000-01-01T00:00:00+00:00' WHERE id IN (?, ?)",
                             (old.id, waiting.id))
            # The database refuses deleting events of a task that is not finished and old.
            with pytest.raises(sqlite3.IntegrityError, match='append-only'):
                with store.transaction() as conn:
                    conn.execute('DELETE FROM task_events WHERE task_id = ?', (recent.id,))
            with pytest.raises(ValueError):
                runtime.ledger.purge(7)                                 # never shorter than 30 days
            assert runtime.ledger.purge() == 1
            remaining = {r[0] for r in store.query('SELECT id FROM tasks')}
            assert remaining == {recent.id, waiting.id}                 # the open task stays, however old
            assert store.query_one('SELECT COUNT(*) FROM task_events WHERE task_id = ?', (old.id,))[0] == 0
            assert store.query_one("SELECT COUNT(*) FROM contexts WHERE id = 'ctx-old'")[0] == 0
            assert runtime.registry.audit.events('task.purged')
            assert store.query_one("SELECT COUNT(*) FROM audit_events")[0] > 0     # audit is never purged
