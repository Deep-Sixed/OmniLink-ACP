import dataclasses
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError

from omnilink.auth import ClientRegistry, ConfigError, RegistryTokenVerifier, hash_token, new_token, parse_clients
from omnilink.gateway import Upstream, build_gateway
from omnilink.transports import StdioAdapter as _StdioAdapter


@dataclasses.dataclass(frozen=True)
class StdioAdapter(_StdioAdapter):
    """Phase 2b's behaviour, outside the 5c-3a sandbox (tests/test_stdio_sandbox.py covers it)."""
    sandbox: object = None

from conftest import client, serve

MOCK = str(Path(__file__).with_name('mock_upstream.py'))


def entry(client_id='alice', token=None, **extra):
    return {'id': client_id, 'token_sha256': hash_token(token or new_token()), **extra}


@pytest.mark.parametrize('entries, message', [
    ('nope', 'must be a list'),
    ([{'id': 'Alice', 'token_sha256': '0' * 64}], 'client id'),
    ([entry(), entry()], 'duplicate client id'),
    ([{'id': 'a', 'token_sha256': 'ab' * 32}, {'id': 'b', 'token_sha256': 'ab' * 32}], 'shared'),
    ([{'id': 'a', 'token_sha256': 'XYZ'}], '64 lowercase hex'),
    ([entry(allow='mcp:mock/echo')], 'allow must be a list'),
    ([entry(allow=['mock__echo'])], 'protocol'),
    ([entry(allow=['MCP:mock/echo'])], 'protocol'),
    ([entry(allow=['mcp:Mock/echo'])], 'namespace'),
    ([entry(allow=['mcp:mock'])], 'namespace'),
    ([entry(allow=['mcp:mock/'])], 'name must be'),
    ([entry(allow=['mcp:mock/a\nb'])], 'name must be'),
    ([entry(allow=['mcp:mock/' + 'x' * 257])], 'name must be'),
    ([entry(allow=[42])], 'must be a string'),
    ([entry(expires='2030-01-01T00:00:00')], 'timezone'),
    ([entry(expires='soon')], 'ISO 8601'),
    ([entry(revoked='yes')], 'revoked'),
    ([entry(scope='admin')], 'unknown client fields'),
])
def test_config_validation(entries, message):
    with pytest.raises(ConfigError, match=message):
        parse_clients(entries)


def registry(*entries):
    return ClientRegistry(parse_clients(list(entries)))


def test_token_rules():
    token = new_token()
    now = datetime.now(timezone.utc)
    reg = registry(entry('alice', token, allow=['mcp:t/t']))
    assert reg.authenticate(token).client_id == 'alice'
    assert reg.authenticate(new_token()) is None
    assert reg.authenticate(token[:20]) is None  # below minimum length, never hashed
    assert reg.authenticate(token + 'x') is None
    expired = registry(entry('alice', token, expires=(now - timedelta(seconds=1)).isoformat()))
    assert expired.authenticate(token) is None and not expired.allows('alice', 'mcp:t/t')
    revoked = registry(entry('alice', token, allow=['mcp:t/t'], revoked=True))
    assert revoked.authenticate(token) is None and not revoked.allows('alice', 'mcp:t/t')


def test_grants_are_per_client_and_deny_by_default():
    reg = registry(entry('alice', allow=['mcp:a/x']), entry('bob', allow=['mcp:b/y']))
    assert reg.allows('alice', 'mcp:a/x') and not reg.allows('alice', 'mcp:b/y')
    assert reg.allows('bob', 'mcp:b/y') and not reg.allows('bob', 'mcp:a/x')
    assert not reg.allows(None, 'mcp:a/x') and not reg.allows('mallory', 'mcp:a/x')
    assert not registry(entry('carol')).allows('carol', 'mcp:a/x')


def test_broken_config_edit_fails_closed(tmp_path):
    token = new_token()
    path = tmp_path / 'gateway.json'
    good = json.dumps({'clients': [entry('alice', token, allow=['mcp:t/t'])]})
    path.write_text(good)
    reg = ClientRegistry.from_file(path)
    assert reg.authenticate(token) is not None
    path.write_text('{"clients": [ {broken')
    assert reg.authenticate(token) is None and not reg.allows('alice', 'mcp:t/t')
    path.write_text(good + ' ')  # a fixed file is picked up again
    assert reg.authenticate(token) is not None and reg.allows('alice', 'mcp:t/t')
    path.unlink()
    assert reg.authenticate(token) is None


async def test_verifier_does_not_echo_token():
    token = new_token()
    access = await RegistryTokenVerifier(registry(entry('alice', token))).verify_token(token)
    assert access.client_id == 'alice' and token not in access.model_dump_json()


async def test_cross_client_isolation_over_http():
    alice, bob, expired_token = new_token(), new_token(), new_token()
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    reg = registry(entry('alice', alice, allow=['mcp:mock/echo']),
                   entry('bob', bob, allow=['mcp:mock/wait']),
                   entry('eve', expired_token, allow=['mcp:mock/echo'], expires=past))
    gateway = await build_gateway([Upstream('mock', StdioAdapter(sys.executable, (MOCK,)))],
                                  reg, RegistryTokenVerifier(reg))
    async with serve(gateway) as url:
        async with client(url, alice) as c:
            assert [t.name for t in await c.list_tools()] == ['mock__echo']
            # Bob's tool is hidden from Alice and refused when she calls it by name,
            # without confirming that it exists.
            with pytest.raises(ToolError, match="Unknown tool: 'mock__wait'"):
                await c.call_tool('mock__wait', {'marker': '/nonexistent/never-written'})
            assert (await c.call_tool('mock__echo', {'value': 'mine'})).content[0].text == 'mine'
        async with client(url, bob) as c:
            assert [t.name for t in await c.list_tools()] == ['mock__wait']
            with pytest.raises(ToolError, match="Unknown tool: 'mock__echo'"):
                await c.call_tool('mock__echo', {'value': 'not yours'})
        for token in (None, new_token(), expired_token, alice[:-1] + ('A' if alice[-1] != 'A' else 'B')):
            with pytest.raises(Exception, match='401'):
                async with client(url, token) as c:
                    await c.list_tools()


async def test_routed_tool_refuses_without_caller_identity():
    # Second layer: the tool itself checks the caller, independent of FastMCP's
    # listing filter (which FastMCP skips on STDIO-served servers).
    from omnilink.gateway import RoutedTool

    class NeverCalled:
        async def invoke(self, name, arguments):
            raise AssertionError('upstream must not be reached')

    tool = RoutedTool(name='mock__echo', parameters={'type': 'object'})
    tool._transport, tool._original, tool._capability = NeverCalled(), 'echo', 'mcp:mock/echo'
    tool._policy = registry(entry('alice', allow=['mcp:mock/echo']))
    with pytest.raises(ToolError, match='not permitted'):
        await tool.run({'value': 'no caller'})


async def test_concurrent_clients_with_disjoint_grants():
    import asyncio
    alice, bob = new_token(), new_token()
    reg = registry(entry('alice', alice, allow=['mcp:mock/echo']),
                   entry('bob', bob, allow=['mcp:mock/environment']))
    gateway = await build_gateway([Upstream('mock', StdioAdapter(sys.executable, (MOCK,)))],
                                  reg, RegistryTokenVerifier(reg))

    async def session(token, own, own_args, other, label):
        async with client(url, token) as c:
            listed = [t.name for t in await c.list_tools()]
            results = []
            for i in range(3):
                results.append(await c.call_tool(own, {**own_args, **({'value': f'{label}-{i}'}
                                                                        if 'value' in own_args else {})}))
                with pytest.raises(ToolError, match=f"Unknown tool: '{other}'"):
                    await c.call_tool(other, {'value': 'not yours'} if other == 'mock__echo' else {})
            return listed, results

    async with serve(gateway) as url:
        (a_list, a_res), (b_list, b_res) = await asyncio.gather(
            session(alice, 'mock__echo', {'value': ''}, 'mock__environment', 'alice'),
            session(bob, 'mock__environment', {}, 'mock__echo', 'bob'))
    assert a_list == ['mock__echo'] and b_list == ['mock__environment']
    assert [r.content[0].text for r in a_res] == ['alice-0', 'alice-1', 'alice-2']
    assert all('names' in (r.structured_content or {}) for r in b_res)


def test_cli_serves_loopback_only():
    import subprocess
    from omnilink import cli
    assert cli.LOOPBACK == '127.0.0.1'
    help_text = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--help'],
                               capture_output=True, text=True, timeout=30).stdout
    assert '--host' not in help_text and '--port' in help_text



@pytest.mark.parametrize('root', ['[]', 'null', '"text"', '42'])
def test_non_object_root_is_refused(tmp_path, root):
    path = tmp_path / 'gateway.json'
    path.write_text(root)
    with pytest.raises(ConfigError, match='JSON object'):
        ClientRegistry.from_file(path)


@pytest.mark.parametrize('root', ['[]', 'null'])
def test_non_object_root_on_reload_fails_closed(tmp_path, root):
    token = new_token()
    path = tmp_path / 'gateway.json'
    path.write_text(json.dumps({'clients': [entry('alice', token, allow=['mcp:t/t'])]}))
    reg = ClientRegistry.from_file(path)
    path.write_text(root)
    assert reg.authenticate(token) is None and not reg.allows('alice', 'mcp:t/t')


def test_atomic_replacement_with_identical_mtime_and_size_is_detected(tmp_path):
    import os
    old_token, new_token_value = new_token(), new_token()
    path, staged = tmp_path / 'gateway.json', tmp_path / 'staged.json'
    path.write_text(json.dumps({'clients': [entry('alice', old_token, allow=['mcp:t/t'])]}))
    reg = ClientRegistry.from_file(path)
    staged.write_text(json.dumps({'clients': [entry('alice', new_token_value, allow=['mcp:t/t'])]}))
    stat = path.stat()
    assert staged.stat().st_size == stat.st_size
    os.utime(staged, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    os.replace(staged, path)  # same size and mtime; only the inode differs
    assert reg.authenticate(old_token) is None
    assert reg.authenticate(new_token_value).client_id == 'alice'


def test_read_snapshot_stamp_matches_bytes_read(tmp_path):
    import os
    from omnilink.auth import read_clients
    path = tmp_path / 'gateway.json'
    path.write_text(json.dumps({'clients': [entry('alice')]}))
    stamp, records = read_clients(path)
    stat = os.stat(path)
    assert stamp == (stat.st_mtime_ns, stat.st_size, stat.st_ino)
    assert [r.client_id for r in records.values()] == ['alice']


def test_recovers_when_file_returns_with_original_stamp(tmp_path):
    token = new_token()
    path, aside = tmp_path / 'gateway.json', tmp_path / 'aside.json'
    path.write_text(json.dumps({'clients': [entry('alice', token, allow=['mcp:t/t'])]}))
    reg = ClientRegistry.from_file(path)
    path.rename(aside)  # transient stat failure
    assert reg.authenticate(token) is None
    aside.rename(path)  # same inode, mtime and size as before
    assert reg.authenticate(token).client_id == 'alice' and reg.allows('alice', 'mcp:t/t')


async def test_broken_config_is_a_denial_not_a_server_error(tmp_path):
    token = new_token()
    path = tmp_path / 'gateway.json'
    path.write_text(json.dumps({'clients': [entry('alice', token, allow=['mcp:mock/echo'])]}))
    reg = ClientRegistry.from_file(path)
    gateway = await build_gateway([Upstream('mock', StdioAdapter(sys.executable, (MOCK,)))],
                                  reg, RegistryTokenVerifier(reg))
    async with serve(gateway) as url:
        path.write_text('[]')
        with pytest.raises(Exception, match='401'):
            async with client(url, token) as c:
                await c.list_tools()



def test_legacy_allow_tools_is_refused_with_translation():
    with pytest.raises(ConfigError) as raised:
        parse_clients([entry('alice', allow_tools=['docs__search', 'mock__echo'])])
    message = str(raised.value)
    assert 'allow_tools was replaced by allow' in message
    assert '["mcp:docs/search", "mcp:mock/echo"]' in message
    with pytest.raises(ConfigError, match='mcp:<namespace>/<tool>'):
        parse_clients([entry('alice', allow_tools=['no-separator'])])


def test_capability_grammar_and_exact_matching():
    from omnilink.capabilities import capability_id, legacy_tool_to_capability, parse_capability
    assert parse_capability('grpc:inventory/inventory.v1.Stock/GetProduct') == (
        'grpc', 'inventory', 'inventory.v1.Stock/GetProduct')
    assert parse_capability('rest:billing/GET /invoices/{id}') == ('rest', 'billing', 'GET /invoices/{id}')
    assert parse_capability('a2a:research/skill:summarize')[2] == 'skill:summarize'
    assert parse_capability('futureproto:ns/x')[0] == 'futureproto'
    assert capability_id('mcp', 'docs', 'search') == 'mcp:docs/search'
    assert legacy_tool_to_capability('docs__search') == 'mcp:docs/search'
    assert legacy_tool_to_capability('docs__with__underscores') == 'mcp:docs/with__underscores'
    reg = registry(entry('alice', allow=['mcp:docs/search', 'a2a:docs/search']))
    assert reg.allows('alice', 'mcp:docs/search') and reg.allows('alice', 'a2a:docs/search')
    for other in ('rest:docs/search', 'mcp:docs2/search', 'mcp:docs/search2', 'mcp:docs/Search',
                  'mcp:docs/*', 'mcp:docs'):
        assert not reg.allows('alice', other), other


async def test_grant_for_another_protocol_does_not_expose_mcp_tool():
    token = new_token()
    reg = registry(entry('alice', token, allow=['a2a:mock/echo', 'rest:mock/echo', 'mcp:other/echo']))
    gateway = await build_gateway([Upstream('mock', StdioAdapter(sys.executable, (MOCK,)))],
                                  reg, RegistryTokenVerifier(reg))
    async with serve(gateway) as url, client(url, token) as c:
        assert await c.list_tools() == []
        with pytest.raises(ToolError, match="Unknown tool: 'mock__echo'"):
            await c.call_tool('mock__echo', {'value': 'x'})



@pytest.mark.parametrize('parts', [
    ('mcp', 'a/b', 'x'),        # would otherwise join to mcp:a/b/x and parse as namespace a
    ('mcp:x', 'ns', 'y'),
    ('MCP', 'ns', 'y'),
    ('mcp', 'Ns', 'y'),
    ('mcp', 'ns', ''),
    ('mcp', 'ns', 'a\x00b'),
])
def test_capability_builder_validates_each_part(parts):
    from omnilink.capabilities import CapabilityError, capability_id
    with pytest.raises(CapabilityError):
        capability_id(*parts)


def test_star_in_an_exact_grant_is_literal():
    reg = registry(entry('alice', allow=['mcp:docs/*']))
    assert reg.allows('alice', 'mcp:docs/*')
    assert not reg.allows('alice', 'mcp:docs/search')
