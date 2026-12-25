"""The vault credential source (OmniLink Vault phase 5.2): an upstream's shared
credential read from OpenBao or HashiCorp Vault, through the REST, A2A, gRPC and MCP
backends, against real servers (test_vault_backends.Server). Also: confinement at
registration and at the send boundary, the source disabled without --vault, and a
vault outage affecting vault-backed calls only."""
import asyncio
import json
import socket
import subprocess
import sys

import pytest

from omnilink import vault
from omnilink.a2a_backend import AgentConfigError, parse_agent
from omnilink.config_sync import ConfigError, parse_config
from omnilink.core.adapter import Status
from omnilink.grpc_backend import GRPCConfigError, parse_grpc
from omnilink.mcp_backend import parse_server
from omnilink.rest_backend import APIConfigError, parse_api
from omnilink.upstream import Credential, CredentialUnavailable, UpstreamError

from conftest import free_port
from test_vault_backends import BINARIES, Server
from test_upstream import http_upstream  # noqa: F401,F811  (the MCP HTTP upstream fixture)

SECRETS = {'billing': 'billing-secret-from-the-vault', 'helper': 'helper-secret-from-the-vault',
           'mock': 'mock-secret-from-the-vault'}


def ref(namespace, principal=None):
    tail = 'shared' if principal is None else f'principals/{principal}'
    return f'omnilink/upstreams/{namespace}/{tail}#token'


@pytest.fixture(scope='module', params=sorted(BINARIES))
def server(request, tmp_path_factory):
    instance = Server(request.param, tmp_path_factory.mktemp(f'{request.param}-source'))
    instance.provision()
    for namespace, value in SECRETS.items():
        instance.write(f'upstreams/{namespace}/shared', {'token': value})
    yield instance
    instance.stop()


@pytest.fixture
def enabled(server):
    vault.configure(server.config())
    yield server
    vault.configure(None)


@pytest.fixture
def disabled():
    vault.configure(None)
    yield
    vault.configure(None)


def _offline(tmp_path, port, timeout=0.5):
    """A vault configuration whose backend is down (closed port) or hangs (listener)."""
    from test_tls import CA
    ca = CA(tmp_path, 'Unused CA')
    for name in ('role-id', 'secret-id'):
        (tmp_path / name).write_text('x\n')
    return vault.VaultConfig.parse({'address': f'https://127.0.0.1:{port}', 'ca_file': str(ca.file),
                                    'server_name': 'vault.example.com', 'timeout_seconds': timeout,
                                    'approle': {'role_id_file': str(tmp_path / 'role-id'),
                                                'secret_id_file': str(tmp_path / 'secret-id')}})


def _audit_text(store):
    rows = store.query('SELECT kind, outcome, detail FROM audit_events ORDER BY id')
    return [dict(r) for r in rows]


def _everything(store):
    """Every row of every table, as text: for 'no value or token anywhere'."""
    tables = [r['name'] for r in store.query("SELECT name FROM sqlite_master WHERE type = 'table'")]
    return ''.join(json.dumps([dict(r) for r in store.query(f'SELECT * FROM "{t}"')]) for t in tables)


# -- registration -------------------------------------------------------------------------------------------

def test_the_source_is_refused_unless_the_vault_is_configured(disabled):
    with pytest.raises(CredentialUnavailable, match='--vault'):
        Credential.parse({'vault': ref('billing')}).require_own('billing')
    with pytest.raises(APIConfigError, match='--vault'):
        parse_api({'namespace': 'billing', 'base_url': 'https://api.example/v1',
                   'openapi_url': 'https://api.example/openapi.json', 'credential': {'vault': ref('billing')}})


@pytest.fixture
def configured(tmp_path):
    """Any configuration: registration needs the source enabled, not the backend."""
    vault.configure(_offline(tmp_path, free_port()))
    yield
    vault.configure(None)


def test_exactly_one_source_and_a_valid_reference(configured):
    Credential.parse({'vault': ref('billing'), 'header': 'X-Billing-Key'})
    for value in ({'vault': ref('billing'), 'env': 'X'}, {'vault': ref('billing'), 'file': '/x'},
                  {'vault': 'omnilink/../x#token'}, {'vault': 'omnilink/upstreams/billing/shared'}, {'vault': 7}):
        with pytest.raises(UpstreamError):
            Credential.parse(value)


@pytest.mark.parametrize('parse, error, entry', [
    (parse_api, APIConfigError, {'namespace': 'billing', 'base_url': 'https://api.example/v1',
                                 'openapi_url': 'https://api.example/openapi.json'}),
    (parse_agent, AgentConfigError, {'namespace': 'billing', 'url': 'https://agent.example/a2a'}),
    (parse_grpc, GRPCConfigError, {'namespace': 'billing', 'url': 'https://grpc.example:443', 'reflection': True}),
    (parse_server, UpstreamError, {'namespace': 'billing', 'transport': 'http', 'url': 'https://mcp.example/mcp'}),
])
def test_each_backend_confines_a_reference_to_its_own_path(configured, parse, error, entry):
    parse({**entry, 'credential': {'vault': ref('billing')}})
    for other in (ref('other'), ref('billing', 'alice'), 'secret/upstreams/billing/shared#token',
                  'omnilink/upstreams/billing/shared/x#token'):
        with pytest.raises((error, UpstreamError), match='own path'):
            parse({**entry, 'credential': {'vault': other}})


def test_the_vault_block_is_not_part_of_the_configuration_file():
    with pytest.raises(ConfigError, match='--vault'):
        parse_config({'vault': {'address': 'https://vault.example'}})


def test_the_cli_checks_the_vault_file_before_anything_else(tmp_path):
    config = tmp_path / 'omnilink.json'
    config.write_text(json.dumps({'apis': [{'namespace': 'billing', 'base_url': 'https://api.example/v1',
                                            'openapi_url': 'https://api.example/openapi.json',
                                            'credential': {'vault': ref('billing')}}]}))

    def run(*args):
        return subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(config), *args],
                              capture_output=True, text=True, timeout=60)
    without = run()
    assert without.returncode != 0 and '--vault' in without.stderr
    bad = tmp_path / 'vault.json'
    bad.write_text(json.dumps({'vault': {'address': 'http://vault.example'}}))
    result = run('--vault', str(bad))
    assert result.returncode != 0 and 'Invalid --vault file' in result.stderr and 'https' in result.stderr
    bad.write_text(json.dumps({'address': 'https://vault.example'}))
    result = run('--vault', str(bad))
    assert result.returncode != 0 and '{"vault": {...}}' in result.stderr


def test_omnilink_admin_takes_the_same_vault_file(tmp_path):
    # In file mode omnilink-admin syncs the file (registration and discovery), so it
    # needs the vault file whenever the configuration has vault references.
    config = tmp_path / 'omnilink.json'
    config.write_text(json.dumps({'apis': [{'namespace': 'billing', 'base_url': 'https://api.example/v1',
                                            'openapi_url': 'https://api.example/openapi.json',
                                            'credential': {'vault': ref('billing')}}]}))
    from omnilink.core.store import Store
    Store(tmp_path / 'omnilink.db').close()          # a registry, as the gateway's first start leaves it

    def admin(*args):
        return subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(config), *args, 'pending'],
                              capture_output=True, text=True, timeout=60)
    without = admin()
    assert without.returncode != 0 and '--vault' in without.stderr
    bad = tmp_path / 'vault.json'
    bad.write_text('{not json')
    result = admin('--vault', str(bad))
    assert result.returncode != 0 and 'Invalid --vault file: the vault file is not JSON' in result.stderr


# -- REST, against both backends ----------------------------------------------------------------------------

async def test_rest_reads_the_vault_credential_and_rotation_takes_effect(enabled, tmp_path, caplog):
    from rest_api import API
    from test_rest import GET_ITEM, World
    async with API() as api:
        w = World(tmp_path / 'rest.db', api, credential={'vault': ref('billing')})
        try:
            await w.discover()                                  # the OpenAPI document is fetched with it too
            w.allow(GET_ITEM)
            assert (await w.call(GET_ITEM, {'path': {'id': 'a'}})).status == Status.COMPLETED
            assert api.requests[-1]['headers']['authorization'] == f'Bearer {SECRETS["billing"]}'
            enabled.write('upstreams/billing/shared', {'token': 'billing-rotated'})      # a new KV version
            assert (await w.call(GET_ITEM, {'path': {'id': 'a'}})).status == Status.COMPLETED
            assert api.requests[-1]['headers']['authorization'] == 'Bearer billing-rotated'
            sent = len(api.requests)
            enabled.api('DELETE', 'omnilink/data/upstreams/billing/shared')            # gone
            result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
            assert result.status == Status.FAILED and result.reason == 'not_sent'
            assert result.error.code == 'credential_unavailable' and len(api.requests) == sent
            last = _audit_text(w.store)[-1]
            assert 'not_sent' in json.dumps(last)
            text = _everything(w.store) + ' '.join(r.getMessage() for r in caplog.records)
            for secret in (SECRETS['billing'], 'billing-rotated'):
                assert secret not in text
        finally:
            enabled.write('upstreams/billing/shared', {'token': SECRETS['billing']})
            w.store.close()


async def test_a_reference_is_confined_again_at_the_send_boundary(enabled, tmp_path):
    from rest_api import API
    from test_rest import GET_ITEM, World
    async with API() as api:
        w = World(tmp_path / 'rest.db', api, credential={'vault': ref('billing')})
        try:
            await w.discover()
            w.allow(GET_ITEM)
            sent = len(api.requests)
            # Written behind every check: another upstream's secret, stored directly.
            with w.store.transaction() as conn:
                conn.execute('UPDATE upstreams SET credential_ref = ?',
                             (json.dumps({'vault': ref('helper')}),))
            result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
            assert result.status == Status.FAILED and result.reason == 'not_sent' and len(api.requests) == sent
        finally:
            w.store.close()


async def test_the_source_disabled_after_registration_sends_nothing(enabled, tmp_path):
    from rest_api import API
    from test_rest import GET_ITEM, World
    async with API() as api:
        w = World(tmp_path / 'rest.db', api, credential={'vault': ref('billing')})
        try:
            await w.discover()
            w.allow(GET_ITEM)
            sent = len(api.requests)
            vault.configure(None)                       # the gateway restarted without --vault
            result = await w.call(GET_ITEM, {'path': {'id': 'a'}})
            assert result.status == Status.FAILED and result.error.code == 'credential_unavailable'
            assert len(api.requests) == sent
        finally:
            w.store.close()


# -- A2A, gRPC and MCP, against both backends ----------------------------------------------------------------

async def test_a2a_sends_the_vault_credential(enabled, tmp_path):
    from a2a_agent import Agent
    from test_a2a import AGENT, World, message
    async with Agent() as agent:
        w = World(tmp_path / 'a2a.db', agent, credential={'vault': ref('helper')})
        try:
            await w.discover()
            w.allow_agent()
            await w.ledger.send('alice', AGENT, message('echo x'))
            # As in test_a2a: the agent fixture's own start-up probe carries no credential.
            sent = [h['authorization'] for h in agent.headers if h.get('authorization')]
            assert sent and set(sent) == {f'Bearer {SECRETS["helper"]}'}
        finally:
            w.store.close()


async def test_grpc_sends_the_vault_credential_as_metadata(enabled, tmp_path):
    from grpc_server import Server as GRPCServer
    from test_grpc import GET, World
    async with GRPCServer() as grpc_server:
        w = World(tmp_path, grpc_server, credential={'vault': ref('billing')})
        try:
            await w.discover()
            w.allow(GET)
            assert (await w.dispatcher.call('alice', GET, {'itemId': 'c'})).status == Status.COMPLETED
            assert grpc_server.calls[-1][2]['authorization'] == f'Bearer {SECRETS["billing"]}'
            enabled.api('DELETE', 'omnilink/data/upstreams/billing/shared')
            result = await w.dispatcher.call('alice', GET, {'itemId': 'none'})
            assert result.status == Status.FAILED and result.error.code == 'credential_unavailable'
            assert len(grpc_server.calls) == 1
        finally:
            enabled.write('upstreams/billing/shared', {'token': SECRETS['billing']})
            w.store.close()


async def test_mcp_sends_the_vault_credential(enabled, http_upstream):  # noqa: F811
    from conftest import client, registry_for, serve
    from omnilink.auth import RegistryTokenVerifier
    from omnilink.gateway import Upstream, build_gateway
    from omnilink.transports import HTTPAdapter
    adapter = HTTPAdapter(http_upstream, Credential.parse({'vault': ref('mock')}), ('127.0.0.1',), namespace='mock')
    registry, tokens = registry_for({'alice': {'mcp:mock/auth_header'}})
    gateway = await build_gateway([Upstream('mock', adapter)], registry, RegistryTokenVerifier(registry))
    async with serve(gateway) as url, client(url, tokens['alice']) as c:
        seen = (await c.call_tool('mock__auth_header', {})).content[0].text
    assert seen == f'Bearer {SECRETS["mock"]}'


# -- a vault outage affects vault-backed calls only -----------------------------------------------------------

async def test_a_vault_outage_leaves_other_credentials_working(tmp_path, monkeypatch):
    from rest_api import API
    from test_rest import GET_ITEM, World
    monkeypatch.setenv('BILLING_TOKEN', 'env-secret')
    with socket.socket() as hanging:
        hanging.bind(('127.0.0.1', 0))
        hanging.listen(16)                              # accepts, never answers
        vault.configure(_offline(tmp_path, hanging.getsockname()[1], timeout=1.0))
        try:
            async with API() as api:
                env_world = World(tmp_path / 'env.db', api, credential={'env': 'BILLING_TOKEN'})
                vault_world = World(tmp_path / 'vault.db', api, credential={'vault': ref('billing')})
                try:
                    await env_world.discover()
                    env_world.allow(GET_ITEM)
                    # The vault-backed upstream's catalogue cannot be fetched, so copy the
                    # env one's: discovery from a known catalogue keeps working.
                    u = vault_world.reg.get_upstream(vault_world.upstream)
                    vault_world.reg.refresh_catalogue(
                        u.id, await env_world.adapter.discover(
                            __import__('omnilink.config_sync', fromlist=['target_of']).target_of(
                                env_world.reg.get_upstream(env_world.upstream))),
                        upstream_revision=u.revision)
                    vault_world.allow(GET_ITEM)
                    loop = asyncio.get_running_loop()
                    pending = asyncio.ensure_future(vault_world.call(GET_ITEM, {'path': {'id': 'a'}}))
                    await asyncio.sleep(0.05)
                    start = loop.time()
                    assert (await env_world.call(GET_ITEM, {'path': {'id': 'a'}})).status == Status.COMPLETED
                    assert loop.time() - start < 0.5            # not delayed by the hanging vault
                    result = await pending
                    assert result.status == Status.FAILED and result.error.code == 'credential_unavailable'
                    assert loop.time() - start < 2.5            # failed at its deadline
                    assert api.requests[-1]['headers']['authorization'] == 'Bearer env-secret'
                finally:
                    env_world.store.close()
                    vault_world.store.close()
        finally:
            vault.configure(None)
