"""Phase 5b: agent and tool calling optimization.

Calling profiles (full, compact, search), the listing and tool caches, and the
measurements against the baseline (today's full listing), with the leak tests:
filtering, caching and search never show, find or allow anything a client is not
granted."""
import json
import sys
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError

from omnilink.auth import hash_token, new_token
from omnilink.front import build_front
from omnilink.optimize import compact_description, compact_schema, estimate_tokens, search, size

from conftest import client, serve
from test_front import Setup, until

MANY = str(Path(__file__).with_name('many_tools_upstream.py'))


def tool_names(n):
    topics = ['invoices', 'customers', 'orders', 'shipments', 'tickets', 'documents', 'calendars', 'reports',
              'repositories', 'deployments']
    return [f'search_{topics[i % len(topics)]}_{i}' for i in range(n)]


def configured(setup, n, *, alice_profile='full', bob_profile='compact', carol_profile='search', bob_tools=None,
               carol_token=None):
    cfg = setup.config()
    cfg['servers'].append({'namespace': 'many', 'transport': 'stdio', 'sandbox': False, 'command': sys.executable, 'args': [MANY],
                           'env': {'MANY_TOOLS': str(n)}})
    every = [f'mcp:many/{t}' for t in tool_names(n)]
    cfg['clients'][0]['allow'] = list(cfg['clients'][0]['allow']) + every
    cfg['clients'][0]['profile'] = alice_profile
    cfg['clients'][1]['allow'] = every if bob_tools is None else [f'mcp:many/{t}' for t in bob_tools]
    cfg['clients'][1]['profile'] = bob_profile
    cfg['clients'].append({'id': 'carol', 'token_sha256': hash_token(carol_token), 'allow': every[: n // 2],
                           'profile': carol_profile})
    return cfg


async def listing(url, token):
    async with client(url, token) as c:
        tools = await c.list_tools()
    return [t.model_dump(mode='json', by_alias=True, exclude_none=True) for t in tools]


# -- compaction and search, as functions ---------------------------------------------------------------------------

def test_compact_descriptions_keep_the_first_sentence():
    assert compact_description('Search invoices. Returns records.') == 'Search invoices.'
    assert compact_description('  one\n  two  ') == 'one two'
    long = 'x' * 400
    assert len(compact_description(long)) == 160 and compact_description(long).endswith('…')
    assert compact_description(None) is None and compact_description('') == ''


def test_compact_schemas_drop_annotations_and_keep_every_validation_keyword():
    schema = {'type': 'object', 'title': 'T', 'description': 'd', 'additionalProperties': False, 'required': ['a'],
              'properties': {'a': {'type': 'integer', 'minimum': 1, 'description': 'x', 'examples': [1],
                                   'default': 2},
                             'description': {'type': 'string', 'maxLength': 5, '$comment': 'c'},
                             'nested': {'anyOf': [{'type': 'string', 'title': 'S', 'pattern': '^a'}, {'type': 'null'}]}},
              '$defs': {'title': {'type': 'string', 'enum': ['x'], 'description': 'gone'}}}
    out = compact_schema(schema)
    assert out == {'type': 'object', 'additionalProperties': False, 'required': ['a'],
                   'properties': {'a': {'type': 'integer', 'minimum': 1, 'default': 2},
                                  'description': {'type': 'string', 'maxLength': 5},       # a property, kept
                                  'nested': {'anyOf': [{'type': 'string', 'pattern': '^a'}, {'type': 'null'}]}},
                   '$defs': {'title': {'type': 'string', 'enum': ['x']}}}
    import jsonschema
    for value in ({'a': 1}, {'a': 0}, {}, {'a': 1, 'extra': 1}, {'a': 1, 'description': 'toolong'}):
        assert jsonschema.Draft202012Validator(schema).is_valid(value) == \
            jsonschema.Draft202012Validator(out).is_valid(value)


def test_search_ranks_names_above_descriptions():
    entries = [('many__search_invoices_0', 'Search invoices.'), ('many__search_orders_2', 'Orders, not invoices.'),
               ('many__search_tickets_4', 'Tickets.')]
    assert search(entries, 'invoices', 10) == ['many__search_invoices_0', 'many__search_orders_2']
    assert search(entries, '', 2) == ['many__search_invoices_0', 'many__search_orders_2']
    assert search(entries, 'nothing here', 10) == []


# -- profiles end to end ----------------------------------------------------------------------------------------------

async def test_profiles_change_only_how_tools_are_shown(tmp_path):
    carol = new_token()
    setup = Setup(tmp_path)
    setup.write(configured(setup, 20, carol_token=carol))
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            full, compact, searched = await listing(url, setup.alice), await listing(url, setup.bob), \
                await listing(url, carol)
            full_many = [t for t in full if t['name'].startswith('many__')]
            assert len(full_many) == 20 and len(compact) == 20
            assert [t['name'] for t in searched] == ['omnilink_search', 'omnilink_call']
            by_name = {t['name']: t for t in compact}
            assert by_name['many__search_invoices_0']['description'].count('.') == 1
            schema = by_name['many__search_invoices_0']['inputSchema']
            assert 'description' not in schema['properties']['query'] and schema['properties']['limit']['maximum'] == 100
            # Compact clients are validated against the full schema: limit 0 is refused.
            async with client(url, setup.bob) as c:
                ok = await c.call_tool('many__search_invoices_0', {'query': 'x'})
                assert json.loads(ok.content[0].text)['tool'] == 0
                with pytest.raises(ToolError):
                    await c.call_tool('many__search_invoices_0', {'query': 'x', 'limit': 0})
            # Search: finds only Carol's own tools, and calls go through the same path.
            async with client(url, carol) as c:
                found = (await c.call_tool('omnilink_search', {'query': 'invoices', 'limit': 25})).structured_content
                names = [t['name'] for t in found['tools']]
                assert names and all(int(n.rsplit('_', 1)[1]) < 10 for n in names)       # her first half only
                assert 'description' not in found['tools'][0]['input_schema']['properties']['query']
                called = await c.call_tool('omnilink_call', {'name': names[0], 'arguments': {'query': 'q'}})
                assert json.loads(called.content[0].text)['query'] == 'q'
                for name in ('many__search_tickets_14', 'mock__echo', 'nope'):              # not hers
                    with pytest.raises(ToolError, match='not permitted'):
                        await c.call_tool('omnilink_call', {'name': name, 'arguments': {'query': 'q'}})
                everything = (await c.call_tool('omnilink_search', {'query': 'search', 'limit': 25})).structured_content
                assert len(everything['tools']) == 10


async def test_caches_never_outlive_a_change_of_authority(tmp_path):
    carol = new_token()
    setup = Setup(tmp_path)
    cfg = configured(setup, 10, bob_tools=tool_names(10)[:3], carol_token=carol)
    setup.write(cfg)
    async with setup.runtime() as runtime:
        calls = []
        original = runtime.evaluator.visible

        def counted(principal):
            calls.append(principal)
            return original(principal)
        runtime.evaluator.visible = counted
        async with serve(build_front(runtime)) as url:
            first = await listing(url, setup.bob)
            again = await listing(url, setup.bob)
            assert first == again and calls.count('bob') == 1                      # served from the cache
            # A revoked grant: the next listing and search exclude it at once.
            cfg['clients'][1]['allow'] = cfg['clients'][1]['allow'][:1]
            cfg['clients'][2]['allow'] = cfg['clients'][2]['allow'][:1]
            setup.write(cfg)
            await until(lambda: len([g for g in runtime.registry.grants_for([('principal', 'bob')], state='active')
                                     if g.target_kind == 'capability']) == 1)
            assert [t['name'] for t in await listing(url, setup.bob)] == ['many__search_invoices_0']
            async with client(url, carol) as c:
                found = (await c.call_tool('omnilink_search', {'query': 'search', 'limit': 25})).structured_content
                assert [t['name'] for t in found['tools']] == ['many__search_invoices_0']
            # A rotated token: the cached view is never released to the old credential.
            cfg['clients'][1]['token_sha256'] = hash_token(new_token())
            setup.write(cfg)
            await until(lambda: runtime.registry.get_principal('bob')['token_sha256'] == cfg['clients'][1]['token_sha256'],
                        timeout=60)       # applied after the upstreams are discovered again: slow on a loaded runner
            with pytest.raises(Exception):
                await listing(url, setup.bob)


async def test_a_profile_never_changes_what_a_client_may_call(tmp_path):
    carol = new_token()
    setup = Setup(tmp_path)
    setup.write(configured(setup, 10, bob_tools=[], carol_token=carol, bob_profile='search'))
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            assert await listing(url, setup.bob) == [] or all(
                t['name'] in ('omnilink_search', 'omnilink_call') for t in await listing(url, setup.bob))
            async with client(url, setup.bob) as c:
                found = (await c.call_tool('omnilink_search', {'query': 'invoices'})).structured_content
                assert found == {'tools': []}
                for name in tool_names(3):
                    with pytest.raises(ToolError, match='not permitted'):
                        await c.call_tool('omnilink_call', {'name': f'many__{name}', 'arguments': {'query': 'q'}})
                    with pytest.raises(ToolError, match='not permitted'):
                        await c.call_tool(f'many__{name}', {'query': 'q'})


def test_profiles_are_validated_in_the_file():
    from omnilink.config_sync import ConfigError, parse_config
    setup_cfg = {'servers': [], 'clients': [{'id': 'a', 'token_sha256': 'a' * 64, 'profile': 'tiny'}]}
    with pytest.raises(ConfigError, match='profile'):
        parse_config(setup_cfg)


from test_registry_mode import _migrate, plane  # noqa: E402,F401  (the registry-mode management fixture)


async def test_the_management_api_sets_a_clients_profile(plane):
    await _migrate(plane)
    assert (await plane.call('PUT', '/clients/alice/profile', role='viewer', json={'profile': 'compact'})).status_code == 403
    assert (await plane.call('PUT', '/clients/alice/profile', json={'profile': 'tiny'})).status_code == 400
    response = await plane.call('PUT', '/clients/alice/profile', json={'profile': 'compact'})
    assert response.status_code == 200 and response.json() == {'id': 'alice', 'profile': 'compact'}
    clients = {c['id']: c for c in (await plane.call('GET', '/clients')).json()}
    assert clients['alice']['profile'] == 'compact' and clients['bob']['profile'] == 'full'


# -- the measurements ---------------------------------------------------------------------------------------------------

async def measure(tmp_path, n):
    carol = new_token()
    setup = Setup(tmp_path)
    setup.write(configured(setup, n, carol_token=carol))
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            full = [t for t in await listing(url, setup.alice) if t['name'].startswith('many__')]
            compact = await listing(url, setup.bob)
            searched = await listing(url, carol)
    return {'full': size(full), 'compact': size(compact), 'search': size(searched)}


async def test_the_gate_tokens_against_the_baseline(tmp_path):
    """5b gate: listing bytes (and the bytes/4 token estimate) against today's full
    listing as the baseline."""
    sizes = await measure(tmp_path, 100)
    assert sizes['compact'] <= 0.6 * sizes['full']
    assert sizes['search'] <= 2048 and sizes['search'] * 20 < sizes['full']
    assert estimate_tokens(sizes['full']) > estimate_tokens(sizes['compact']) > estimate_tokens(sizes['search'])
