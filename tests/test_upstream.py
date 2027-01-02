import asyncio
import os
import socket
import subprocess
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError

from omnilink.auth import RegistryTokenVerifier
from omnilink.gateway import Upstream, build_gateway
from omnilink.transports import HTTPAdapter
from omnilink.upstream import Credential, UpstreamError, check_destination, check_url_syntax

from conftest import UPSTREAM_PYTHON, client, free_port, registry_for, serve

MOCK = str(Path(__file__).with_name('mock_upstream.py'))


ALL = ['10.0.0.0/8', '127.0.0.0/8', '::1/128', '192.168.0.0/16', '100.64.0.0/10']


@pytest.mark.parametrize('url, allow_private, message', [
    ('ftp://127.0.0.1/mcp', ALL, 'http or https'),
    ('https://user:pw@93.184.216.34/mcp', (), 'credentials'),
    ('https:///mcp', (), 'no host'),
    ('http://169.254.169.254/latest', ALL, 'link-local'),
    ('http://[::ffff:169.254.169.254]/', ALL, 'link-local'),
    ('http://[fe80::1]/', ALL, 'link-local'),
    ('http://[fd00:ec2::254]/', ALL, 'metadata'),
    ('http://0.0.0.0/', ALL, 'unspecified'),
    ('https://10.0.0.5/mcp', (), 'allow_private'),
    ('https://192.168.1.10/mcp', (), 'allow_private'),
    ('https://100.64.0.1/mcp', (), 'allow_private'),
    ('http://127.0.0.1/mcp', (), 'allow_private'),
    ('http://10.0.0.5/mcp', ALL, 'only allowed to loopback'),
    ('http://93.184.216.34/mcp', (), 'only allowed to loopback'),
])
async def test_destination_refused(url, allow_private, message):
    with pytest.raises(UpstreamError, match=message):
        await check_destination(url, allow_private)


@pytest.mark.parametrize('url, allow_private', [
    ('https://93.184.216.34/mcp', ()),
    ('https://10.0.0.5/mcp', ALL),
    ('http://127.0.0.1:8080/mcp', ALL),
    ('http://[::1]:8080/mcp', ALL),
])
async def test_destination_allowed(url, allow_private):
    await check_destination(url, allow_private)


def test_url_syntax_does_not_echo_secrets():
    with pytest.raises(UpstreamError) as raised:
        check_url_syntax('https://admin:hunter2@example.com/mcp')
    assert 'hunter2' not in str(raised.value)


@pytest.mark.parametrize('value, message', [
    ({}, 'exactly one'),
    ({'env': 'A', 'file': '/x'}, 'exactly one'),
    ({'env': 'lower'}, 'upper-case'),
    ({'file': 'relative/path'}, 'absolute'),
    ({'env': 'A', 'header': 'Bad Header'}, 'header name'),
    ({'env': 'A', 'scheme': 'two words'}, 'single word'),
    ({'env': 'A', 'value': 'inline-secret'}, 'unknown credential fields'),
])
def test_credential_config(value, message):
    with pytest.raises(UpstreamError, match=message):
        Credential.parse(value)


def test_credential_sources(tmp_path, monkeypatch):
    monkeypatch.setenv('UPSTREAM_TOKEN', 'from-env')
    assert Credential.parse({'env': 'UPSTREAM_TOKEN'}).headers() == {'Authorization': 'Bearer from-env'}
    secret = tmp_path / 'token'
    secret.write_text('from-file\n')
    assert Credential.parse({'file': str(secret), 'header': 'X-Api-Key'}).headers() == {'X-Api-Key': 'from-file'}
    monkeypatch.delenv('UPSTREAM_TOKEN')
    with pytest.raises(UpstreamError, match='not available'):
        Credential.parse({'env': 'UPSTREAM_TOKEN'}).headers()
    secret.write_text('a\r\nInjected: header')
    with pytest.raises(UpstreamError, match='line break'):
        Credential.parse({'file': str(secret)}).headers()


@pytest.fixture
async def http_upstream():
    port = free_port()
    # FastMCP 4 answers on loopback only for the host names it is told (test_pinning.py).
    process = subprocess.Popen([UPSTREAM_PYTHON, MOCK, str(port)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL,
                               env={**os.environ, 'FASTMCP_HTTP_ALLOWED_HOSTS': '["mcp.test"]'})
    url = f'http://127.0.0.1:{port}/mcp'
    probe = HTTPAdapter(url, allow_private=('127.0.0.1',))
    try:
        for _ in range(100):
            try:
                await probe.discover()
                break
            except Exception:
                await asyncio.sleep(.1)
        else:
            pytest.fail('mock HTTP upstream failed to start')
        yield url
    finally:
        process.terminate()
        process.wait(timeout=10)


async def test_upstream_sees_only_its_own_credential(http_upstream, monkeypatch):
    monkeypatch.setenv('MOCK_UPSTREAM_TOKEN', 'upstream-secret')
    adapter = HTTPAdapter(http_upstream, Credential.parse({'env': 'MOCK_UPSTREAM_TOKEN'}), ('127.0.0.1',))
    registry, tokens = registry_for({'alice': {'mcp:mock/auth_header'}})
    gateway = await build_gateway([Upstream('mock', adapter)], registry, RegistryTokenVerifier(registry))
    async with serve(gateway) as url, client(url, tokens['alice']) as c:
        seen = (await c.call_tool('mock__auth_header', {})).content[0].text
    assert seen == 'Bearer upstream-secret'
    assert tokens['alice'] not in seen


async def test_upstream_without_credential_gets_no_caller_token(http_upstream):
    adapter = HTTPAdapter(http_upstream, allow_private=('127.0.0.1',))
    registry, tokens = registry_for({'alice': {'mcp:mock/auth_header'}})
    gateway = await build_gateway([Upstream('mock', adapter)], registry, RegistryTokenVerifier(registry))
    async with serve(gateway) as url, client(url, tokens['alice']) as c:
        assert (await c.call_tool('mock__auth_header', {})).content[0].text == 'none'


async def test_missing_credential_fails_closed(http_upstream, monkeypatch):
    monkeypatch.setenv('MOCK_UPSTREAM_TOKEN', 'present-at-startup')
    adapter = HTTPAdapter(http_upstream, Credential.parse({'env': 'MOCK_UPSTREAM_TOKEN'}), ('127.0.0.1',))
    registry, tokens = registry_for({'alice': {'mcp:mock/auth_header'}})
    gateway = await build_gateway([Upstream('mock', adapter)], registry, RegistryTokenVerifier(registry))
    monkeypatch.delenv('MOCK_UPSTREAM_TOKEN')
    async with serve(gateway) as url, client(url, tokens['alice']) as c:
        with pytest.raises(ToolError, match='Upstream invocation failed'):
            await c.call_tool('mock__auth_header', {})


async def test_cross_origin_redirect_is_not_followed(http_upstream):
    # In mcp==1.30.0 this guarantee comes from the SDK (stream_within_origin follows
    # only same-origin redirects, whatever follow_redirects says); the adapter's
    # no-redirect client is defence in depth. This test is an SDK upgrade gate.
    hits = []

    async def target(reader, writer):
        hits.append(await reader.read(1024))
        writer.close()

    async def redirector(reader, writer):
        await reader.read(4096)
        writer.write(f'HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{target_port}/mcp\r\n'
                     'Content-Length: 0\r\nConnection: close\r\n\r\n'.encode())
        await writer.drain()
        writer.close()

    target_server = await asyncio.start_server(target, '127.0.0.1', 0)
    target_port = target_server.sockets[0].getsockname()[1]
    redirect_server = await asyncio.start_server(redirector, '127.0.0.1', 0)
    redirect_port = redirect_server.sockets[0].getsockname()[1]
    try:
        adapter = HTTPAdapter(f'http://127.0.0.1:{redirect_port}/mcp', allow_private=('127.0.0.1',))
        with pytest.raises(Exception):
            await adapter.invoke('echo', {'value': 'x'})
        await asyncio.sleep(.2)
        assert hits == [], 'redirect target was contacted'
    finally:
        for server in (redirect_server, target_server):
            server.close()
            await server.wait_closed()


async def test_destination_rechecked_before_each_call(http_upstream):
    adapter = HTTPAdapter(http_upstream, allow_private=('127.0.0.1',))
    assert await adapter.discover()
    object.__setattr__(adapter, 'allow_private', ())  # approval withdrawn after discovery
    with pytest.raises(UpstreamError, match='allow_private'):
        await adapter.invoke('echo', {'value': 'x'})


async def test_environment_proxies_are_not_used(http_upstream, monkeypatch):
    hits = []

    async def proxy(reader, writer):
        hits.append(await reader.read(200))
        writer.close()

    server = await asyncio.start_server(proxy, '127.0.0.1', 0)
    proxy_url = f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}'
    for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        monkeypatch.setenv(name, proxy_url)
    for name in ('NO_PROXY', 'no_proxy'):
        monkeypatch.delenv(name, raising=False)
    try:
        adapter = HTTPAdapter(http_upstream, allow_private=('127.0.0.1',))
        result = await adapter.invoke('echo', {'value': 'direct'})
        assert result.content[0].text == 'direct'
        assert hits == [], 'environment proxy was contacted'
    finally:
        server.close()
        await server.wait_closed()


# -- allow_private per address (5c-3a) ---------------------------------------------------------------------

def test_allow_private_lists_private_addresses_and_refuses_true():
    from omnilink.upstream import parse_allow_private
    assert parse_allow_private(None) == parse_allow_private(False) == []
    assert parse_allow_private(['10.0.0.5', '192.168.1.7/24', '10.0.0.5', '::1']) == \
        ['10.0.0.5/32', '192.168.1.0/24', '::1/128']
    with pytest.raises(UpstreamError, match='was replaced in 5c-3a'):
        parse_allow_private(True)
    for bad in (['93.184.216.34'], ['169.254.169.254'], ['fe80::1'], ['fd00:ec2::254'], ['10.0.0.0/7'],
                ['0.0.0.0/0'], ['not an address'], 'yes', [1], ['10.0.0.1'] * 33):
        with pytest.raises(UpstreamError):
            parse_allow_private(bad)


def _resolving(monkeypatch, *addresses):
    import anyio

    async def resolve(host, port, **kw):
        return [(socket.AF_INET6 if ':' in a else socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port))
                for a in addresses]
    monkeypatch.setattr(anyio, 'getaddrinfo', resolve)


async def test_every_private_address_a_host_resolves_to_must_be_approved(monkeypatch):
    from omnilink.upstream import checked_addresses
    _resolving(monkeypatch, '10.0.0.5', '10.0.0.6')
    with pytest.raises(UpstreamError, match='not approved by allow_private'):
        await checked_addresses('https://svc.internal/', ['10.0.0.5'])        # 10.0.0.6 was never approved
    assert len(await checked_addresses('https://svc.internal/', ['10.0.0.5', '10.0.0.6'])) == 2
    assert len(await checked_addresses('https://svc.internal/', ['10.0.0.0/24'])) == 2
    _resolving(monkeypatch, '10.0.0.5', '93.184.216.34')
    with pytest.raises(UpstreamError, match='not approved'):                    # a public answer does not help
        await checked_addresses('https://svc.internal/', ['10.0.0.6'])


async def test_a_legacy_true_is_narrowed_to_the_addresses_resolved_at_start(tmp_path, monkeypatch):
    import json
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store
    from omnilink.upstream import migrate_legacy_allow_private, private_networks
    store = Store(tmp_path / 'legacy.db')
    reg = Registry(store)
    narrowed_id = reg.register_upstream('svc', 'mcp', {'transport': 'http', 'url': 'https://svc.internal/mcp'},
                                        None, {'allow_private': True})
    public_id = reg.register_upstream('pub', 'rest', {'transport': 'rest', 'base_url': 'https://pub.example'},
                                      None, {'allow_private': True})
    plain_id = reg.register_upstream('plain', 'mcp', {'transport': 'http', 'url': 'https://plain.example/mcp'})
    revisions = {u: reg.get_upstream(u).revision for u in (narrowed_id, public_id, plain_id)}
    # Stored before 5c-3a, a legacy true approves nothing until it is migrated.
    assert private_networks(reg.get_upstream(narrowed_id).flags) == ()
    import anyio

    async def resolve(host, port, **kw):
        answers = {'svc.internal': ['10.0.0.5', '93.184.216.34'], 'pub.example': ['93.184.216.34']}[host]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port)) for a in answers]
    monkeypatch.setattr(anyio, 'getaddrinfo', resolve)
    assert await migrate_legacy_allow_private(reg) == 2
    assert reg.get_upstream(narrowed_id).flags == {'allow_private': ['10.0.0.5/32']}
    assert reg.get_upstream(public_id).flags == {}                       # nothing private to approve
    # Narrowing approves less, so it is no material change: same revisions, nothing suspended.
    assert {u: reg.get_upstream(u).revision for u in revisions} == revisions
    events = reg.audit.events('upstream.narrowed')
    assert sorted(json.loads(e['detail'])['count'] for e in events) == [0, 1]
    assert await migrate_legacy_allow_private(reg) == 0                  # once only
    store.close()


def test_a_config_file_with_true_is_refused_with_the_migration_message():
    from omnilink.rest_backend import APIConfigError, parse_api
    with pytest.raises(APIConfigError, match='list the approved private addresses'):
        parse_api({'namespace': 'api', 'base_url': 'https://api.test', 'openapi_file': '/o.json',
                   'allow_private': True})
