"""Calls that name no tool are refused before the dispatcher sees them. Each one must
still leave exactly one audit record, with the caller and the reason."""
import json

import pytest
from fastmcp.exceptions import ToolError

from omnilink.auth import hash_token, new_token
from omnilink.core.audit import AuditUnavailable
from omnilink.front import ExposureError, build_front

from conftest import client, serve
from test_front import Setup
from test_oauth import flow, mcp, world  # noqa: F401  (world is a fixture)


@pytest.fixture
async def running(tmp_path):
    """Alice has the full profile; Carol the ``search`` profile and one tool."""
    setup = Setup(tmp_path)
    cfg, setup.carol = setup.config(), new_token()
    cfg['clients'].append({'id': 'carol', 'token_sha256': hash_token(setup.carol), 'allow': ['mcp:mock/echo'],
                           'profile': 'search'})
    setup.write(cfg)
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            yield setup, runtime, url


def invocations(runtime):
    return [(e['kind'], e['principal_id'], e['capability_id'], e['outcome'],
             json.loads(e['detail'])['reason'], json.loads(e['detail']).get('target'))
            for e in runtime.registry.audit.events() if e['kind'].startswith('invoke.')]


def denied(principal, reason, target=None):
    return [('invoke.denied', principal, None, None, reason, target)]


REFUSED = r'^\{"error": \{"code": "TOOL_NOT_PERMITTED", "message": "Tool is not permitted"\}\}$'


@pytest.mark.parametrize('name, target', [
    ('mock__nothing', 'mock__nothing'),
    ('other__echo', 'other__echo'),
    ('mcp:mock/fail', 'mcp:mock/fail'),                    # a real tool she lacks, by its capability ID
    ('nope', None),
    ('', None),
    ('Sup3r-secret_' + 'x' * 30, None),                    # what a token looks like
    ('mock__echo\nforged line', None),
    ('m' * 5000, None),
])
async def test_an_unknown_name_is_recorded_once(running, name, target):
    setup, runtime, url = running
    async with client(url, setup.carol) as c:
        with pytest.raises(ToolError, match=REFUSED):
            await c.call_tool('omnilink_call', {'name': name, 'arguments': {'value': 'PAYLOAD'}})
    assert invocations(runtime) == denied('carol', 'unknown tool', target)
    async with client(url, setup.alice) as c:              # the same name, called directly
        with pytest.raises(ToolError, match='^Unknown tool: '):
            await c.call_tool(name, {'value': 'PAYLOAD'})
    assert invocations(runtime) == denied('carol', 'unknown tool', target) + denied('alice', 'unknown tool', target)
    rows = [tuple(e) for e in runtime.registry.audit.events('invoke.denied')]
    assert not any(text in repr(rows) for text in ('PAYLOAD', 'Sup3r', 'forged', 'mmmm'))


@pytest.mark.parametrize('arguments', [{}, {'name': 7}, {'name': ['mock__echo']}])
async def test_a_call_without_a_name_is_recorded(running, arguments):
    setup, runtime, url = running
    async with client(url, setup.carol) as c:
        with pytest.raises(ToolError, match='not permitted'):
            await c.call_tool('omnilink_call', arguments)
    assert invocations(runtime) == denied('carol', 'malformed call')


async def test_arguments_that_are_no_object_are_recorded(running):
    setup, runtime, url = running
    async with client(url, setup.carol) as c:
        with pytest.raises(ToolError, match='not permitted'):
            await c.call_tool('omnilink_call', {'name': 'mock__echo', 'arguments': 'PAYLOAD'})
    assert invocations(runtime) == denied('carol', 'malformed call', 'mock__echo')


async def test_colliding_names_are_recorded_with_that_reason(running, monkeypatch):
    setup, runtime, url = running

    def collide(capabilities):
        raise ExposureError('two tools, one name')
    async with client(url, setup.carol) as carol, client(url, setup.alice) as alice:
        monkeypatch.setattr('omnilink.front.exposure', collide)
        runtime.registry.add_principal('dave')             # moves the revision, so the names are read again
        with pytest.raises(ToolError, match='not permitted'):
            await carol.call_tool('omnilink_call', {'name': 'mock__echo', 'arguments': {'value': 'x'}})
        with pytest.raises(ToolError, match='Unknown tool'):
            await alice.call_tool('mock__echo', {'value': 'x'})
    assert invocations(runtime) == denied('carol', 'tool names collide', 'mock__echo') + \
        denied('alice', 'tool names collide', 'mock__echo')


async def test_calls_the_dispatcher_decides_are_not_recorded_twice(running):
    setup, runtime, url = running
    async with client(url, setup.carol) as c:
        await c.call_tool('omnilink_search', {'query': 'echo'})
        with pytest.raises(ToolError, match='not permitted'):
            await c.call_tool('omnilink_call', {'name': 'mock__fail', 'arguments': {}})
        assert invocations(runtime) == [
            ('invoke.authorize', 'carol', 'mcp:mock/fail', 'deny', 'no capability grant', None)]
        await c.call_tool('omnilink_call', {'name': 'mock__echo', 'arguments': {'value': 'x'}})
    assert [i[0] for i in invocations(runtime)[1:]] == ['invoke.authorize', 'invoke.authorize', 'invoke.result']


async def test_the_call_is_refused_even_if_it_cannot_be_recorded(running, monkeypatch):
    setup, runtime, url = running

    def broken(*args, **kwargs):
        raise AuditUnavailable('disk full')
    async with client(url, setup.carol) as c, client(url, setup.alice) as alice:
        monkeypatch.setattr(runtime.registry.audit, 'record', broken)
        with pytest.raises(ToolError, match=REFUSED):
            await c.call_tool('omnilink_call', {'name': 'mock__nothing'})
        with pytest.raises(ToolError, match='^Unknown tool: '):
            await alice.call_tool('mock__nothing', {})
    assert runtime.dispatcher.audit_failures == 2


async def test_the_oauth_listener_records_them_too(world):  # noqa: F811
    _, issued = await flow(world)
    async with mcp(world, issued['access_token']) as c:
        with pytest.raises(ToolError, match='^Unknown tool: '):
            await c.call_tool('mock__nothing', {})
    assert invocations(world.runtime) == denied('alice', 'unknown tool', 'mock__nothing')
