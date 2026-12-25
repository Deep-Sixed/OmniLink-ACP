"""Per-principal upstream credentials, static (docs/per-principal-credentials-design.md).

A principal-mode HTTP MCP upstream is called with each principal's own credential,
never a shared one: a principal without one is refused with nothing sent and does
not see the upstream's tools. Discovery is the operator's pinned catalogue. Against
a real HTTP MCP upstream that records the Authorization header of every request it
receives."""
import asyncio
import contextlib
import json
import os
import subprocess
import sys

import httpx
import pytest
import uvicorn
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_request

from omnilink.front import build_front
from omnilink.mcp_backend import ServerConfigError, build_transport, parse_server
from omnilink.principal_credentials import CredentialError, PrincipalCredentials, SecretFiles

from conftest import client, free_port, serve
from test_front import Setup, until


class Upstream:
    """An HTTP MCP server that records the Authorization header of every request."""

    def __init__(self):
        self.seen: list[str | None] = []
        mcp = FastMCP('qg')

        @mcp.tool
        def whoami() -> str:
            return get_http_request().headers.get('authorization', '')

        @mcp.tool
        def echo(value: str) -> str:
            return value

        inner = mcp.http_app(path='/mcp')

        async def app(scope, receive, send):
            if scope['type'] == 'http':
                headers = dict(scope['headers'])
                value = headers.get(b'authorization')
                self.seen.append(value.decode() if value is not None else None)
            await inner(scope, receive, send)

        self.app, self.lifespan_app = app, inner
        self.port = free_port()
        self.url = f'http://127.0.0.1:{self.port}/mcp'

    @contextlib.asynccontextmanager
    async def running(self):
        config = uvicorn.Config(self.app, host='127.0.0.1', port=self.port, log_level='warning', lifespan='on')
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve())
        try:
            async with httpx.AsyncClient() as http:
                for _ in range(200):
                    try:
                        await http.get(f'http://127.0.0.1:{self.port}/')
                        break
                    except httpx.TransportError:
                        await asyncio.sleep(.05)
            self.seen.clear()
            yield self
        finally:
            server.should_exit = True
            await asyncio.gather(task, return_exceptions=True)


CATALOGUE = {'tools': [{'name': 'whoami', 'description': 'who the upstream sees', 'inputSchema': {'type': 'object'}},
                       {'name': 'echo', 'description': 'echo',
                        'inputSchema': {'type': 'object', 'properties': {'value': {'type': 'string'}},
                                        'required': ['value']}}]}


def qg_config(setup, url, catalogue, **extra):
    cfg = setup.config(allow_alice=('mcp:qg/whoami', 'mcp:qg/echo'), allow_bob=('mcp:qg/whoami',))
    cfg['servers'] = [{'namespace': 'qg', 'transport': 'http', 'url': url, 'credential_mode': 'principal',
                       'catalogue': str(catalogue), 'allow_private': ['127.0.0.1'], **extra}]
    return cfg


@contextlib.asynccontextmanager
async def world(tmp_path):
    upstream = Upstream()
    catalogue = tmp_path / 'qg-tools.json'
    catalogue.write_text(json.dumps(CATALOGUE))
    setup = Setup(tmp_path)
    setup.write(qg_config(setup, upstream.url, catalogue))
    async with upstream.running():
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                credentials = PrincipalCredentials(runtime.store, runtime.registry.audit)
                yield setup, runtime, url, upstream, credentials, catalogue


def qg(runtime):
    return runtime.registry.active_upstream('qg')


async def names(url, token):
    async with client(url, token) as c:
        return {t.name for t in await c.list_tools()}


async def whoami(url, token):
    async with client(url, token) as c:
        result = await c.call_tool('qg__whoami', {})
    return result.content[0].text


# -- configuration --------------------------------------------------------------------------------------------

def test_a_principal_mode_server_has_a_pinned_catalogue_and_no_shared_credential():
    _, destination, credential_ref, flags = parse_server(
        {'namespace': 'qg', 'transport': 'http', 'url': 'https://qg.example/mcp', 'credential_mode': 'principal',
         'catalogue': '/etc/omnilink/qg-tools.json'})
    assert destination == {'transport': 'http', 'url': 'https://qg.example/mcp', 'credential_mode': 'principal',
                           'catalogue': '/etc/omnilink/qg-tools.json'}
    assert credential_ref is None and flags == {'requires_delegation': True}
    # Today's servers are unchanged: no mode, or shared, is the same destination as before.
    plain = parse_server({'namespace': 'd', 'transport': 'http', 'url': 'https://d.example/mcp'})
    shared = parse_server({'namespace': 'd', 'transport': 'http', 'url': 'https://d.example/mcp',
                           'credential_mode': 'shared'})
    assert plain == shared and plain[1] == {'transport': 'http', 'url': 'https://d.example/mcp'}
    # There is never a shared transport for one.
    with pytest.raises(ServerConfigError, match='no shared transport'):
        build_transport(destination, None, flags)


@pytest.mark.parametrize('server, message', [
    ({'credential_mode': 'principal'}, 'needs catalogue'),
    ({'credential_mode': 'principal', 'catalogue': 'relative.json'}, 'absolute path'),
    ({'credential_mode': 'principal', 'catalogue': '/c.json', 'credential': {'env': 'QG_TOKEN'}},
     'no shared credential'),
    ({'credential_mode': 'each'}, 'credential_mode must be'),
    ({'catalogue': '/c.json'}, 'principal-mode servers only'),
])
def test_invalid_principal_mode_servers_are_refused(server, message):
    entry = {'namespace': 'qg', 'transport': 'http', 'url': 'https://qg.example/mcp', **server}
    with pytest.raises(ServerConfigError, match=message):
        parse_server(entry)


def test_principal_mode_is_for_http_servers_only():
    with pytest.raises(ServerConfigError, match='http servers only'):
        parse_server({'namespace': 'qg', 'transport': 'stdio', 'command': sys.executable,
                      'credential_mode': 'principal', 'catalogue': '/c.json'})


# -- calls ----------------------------------------------------------------------------------------------------

async def test_without_a_credential_nothing_is_listed_and_nothing_is_sent(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        assert not {n for n in await names(url, setup.alice) if n.startswith('qg__')}
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)
        assert upstream.seen == []                     # discovery and the refused call sent nothing


async def test_each_principal_reaches_the_upstream_with_its_own_credential(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        credentials.set('alice', qg(runtime), 'alice-agent-token')
        credentials.set('bob', qg(runtime), 'bob-agent-token')
        assert {'qg__whoami', 'qg__echo'} <= await names(url, setup.alice)
        assert 'qg__whoami' in await names(url, setup.bob)
        answers = await asyncio.gather(*[whoami(url, setup.alice if i % 2 else setup.bob) for i in range(8)])
        assert answers == ['Bearer bob-agent-token', 'Bearer alice-agent-token'] * 4
        # Never the caller's own OmniLink token, never a shared one, never nothing.
        assert set(upstream.seen) == {'Bearer alice-agent-token', 'Bearer bob-agent-token'}
        assert not any(setup.alice in (s or '') or setup.bob in (s or '') for s in upstream.seen)


async def test_a_revoked_credential_refuses_with_nothing_sent_and_leaves_others_alone(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        alice = credentials.set('alice', qg(runtime), 'alice-agent-token')
        credentials.set('bob', qg(runtime), 'bob-agent-token')
        assert await whoami(url, setup.alice) == 'Bearer alice-agent-token'
        secret_file = credentials.active('alice', qg(runtime).id).secret_file
        assert credentials.revoke(alice, 'administrator')
        assert not os.path.exists(secret_file)                     # the secret is gone with it
        before = len(upstream.seen)
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)
        assert len(upstream.seen) == before
        assert await whoami(url, setup.bob) == 'Bearer bob-agent-token'
        assert not credentials.revoke(alice, 'again')                # revocation is final


async def test_setting_again_replaces_the_credential(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        first = credentials.set('alice', qg(runtime), 'old-token')
        old_file = credentials.active('alice', qg(runtime).id).secret_file
        second = credentials.set('alice', qg(runtime), 'new-token')
        assert first != second and not os.path.exists(old_file)
        assert await whoami(url, setup.alice) == 'Bearer new-token'
        states = {c['id']: (c['state'], c['reason']) for c in credentials.listing()}
        assert states[first] == ('revoked', 'replaced') and states[second] == ('active', None)


@pytest.mark.parametrize('damage', ['missing', 'readable_by_others', 'symlink', 'empty'])
async def test_an_unusable_secret_file_refuses_with_nothing_sent(tmp_path, damage):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        credentials.set('alice', qg(runtime), 'alice-agent-token')
        path = credentials.active('alice', qg(runtime).id).secret_file
        if damage == 'missing':
            os.unlink(path)
        elif damage == 'readable_by_others':
            os.chmod(path, 0o644)
        elif damage == 'symlink':
            other = tmp_path / 'elsewhere'
            other.write_text('stolen-token')
            os.chmod(other, 0o600)
            os.unlink(path)
            os.symlink(other, path)
        else:
            with open(path, 'w') as handle:
                handle.write('   ')
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)
        assert upstream.seen == []


async def test_a_changed_upstream_needs_the_credential_set_again(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, catalogue):
        credentials.set('alice', qg(runtime), 'alice-agent-token')
        assert await whoami(url, setup.alice) == 'Bearer alice-agent-token'
        revision = qg(runtime).revision
        moved = tmp_path / 'qg-tools-2.json'
        moved.write_text(catalogue.read_text())
        setup.write(qg_config(setup, upstream.url, moved))           # a new destination: a new revision
        await until(lambda: qg(runtime).revision != revision)
        before = len(upstream.seen)
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)
        assert len(upstream.seen) == before                          # bound to the old revision: nothing sent
        credentials.set('alice', qg(runtime), 'alice-agent-token')
        # Grants on the changed upstream need review again (invariant 1); the binding
        # itself is current, which is what this test checks.
        assert credentials.active('alice', qg(runtime).id).upstream_revision == qg(runtime).revision


async def test_secret_values_never_reach_the_audit_log_or_listings(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        binding = credentials.set('alice', qg(runtime), 'alice-agent-token-s3cret')
        await whoami(url, setup.alice)
        credentials.revoke(binding, 'administrator')
        rows = runtime.store.query("SELECT * FROM audit_events")
        assert not any('s3cret' in json.dumps(dict(r)) for r in rows)
        kinds = [r['kind'] for r in rows if r['kind'].startswith('credential.')]
        assert kinds == ['credential.set', 'credential.revoked']
        assert not any('s3cret' in json.dumps(c) for c in credentials.listing())
        assert not any('s3cret' in json.dumps(dict(r)) for r in
                       runtime.store.query("SELECT * FROM principal_credentials"))


async def test_credentials_are_only_for_principal_mode_upstreams_and_valid_values(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        for secret, message in (('', 'empty'), ('a\nb', 'control character'), ('x' * 9000, 'longer')):
            with pytest.raises(CredentialError, match=message):
                credentials.set('alice', qg(runtime), secret)
        for header, scheme in (('Host', None), ('bad header', 'Bearer'), ('Authorization', 'two words')):
            with pytest.raises(CredentialError):
                credentials.set('alice', qg(runtime), 'token', header=header, scheme=scheme)
        with pytest.raises(CredentialError, match='no principal'):
            credentials.set('mallory', qg(runtime), 'token')
        mock = runtime.registry.active_upstream('mock')
        if mock is not None:
            with pytest.raises(CredentialError, match='does not take per-principal credentials'):
                credentials.set('alice', mock, 'token')
        # Another header and no scheme, as an upstream may want.
        credentials.set('alice', qg(runtime), 'raw-key', header='X-Agent-Key', scheme=None)
        assert credentials.active('alice', qg(runtime).id).header == 'X-Agent-Key'


def test_secret_files_are_private(tmp_path):
    files = SecretFiles(tmp_path / 'gateway.db')
    path = files.path_for('a' * 32)
    files.write(path, 'token')
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert os.stat(files.directory).st_mode & 0o777 == 0o700
    assert files.read(path) == 'token'
    os.chmod(files.directory, 0o755)
    with pytest.raises(CredentialError, match='0700'):
        files.path_for('b' * 32)


# -- the administrator commands --------------------------------------------------------------------------------

async def test_the_admin_commands_set_list_and_revoke_offline(tmp_path):
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        pass                                                       # the gateway ran once, then stopped
    run = [sys.executable, '-m', 'omnilink.admin', '--database', str(setup.database)]
    done = subprocess.run(run + ['set-credential', 'alice', 'qg', '--stdin'], input='alice-cli-token\n',
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert 'is active for alice on qg' in done.stdout and 'alice-cli-token' not in done.stdout
    token_file = tmp_path / 'bob-token'
    token_file.write_text('bob-cli-token')
    done = subprocess.run(run + ['set-credential', 'bob', 'qg', '--from-file', str(token_file)],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    listed = subprocess.run(run + ['credentials'], capture_output=True, text=True, timeout=60)
    assert listed.returncode == 0 and 'principal=alice' in listed.stdout and 'principal=bob' in listed.stdout
    assert 'cli-token' not in listed.stdout
    for argv, message in ((['set-credential', 'alice', 'qg'], 'exactly one of'),
                          (['set-credential', 'alice', 'nope', '--stdin'], 'no active upstream'),
                          (['set-credential', 'mallory', 'qg', '--stdin'], 'no active principal')):
        refused = subprocess.run(run + argv, input='x\n', capture_output=True, text=True, timeout=60)
        assert refused.returncode != 0 and message in refused.stderr, refused.stderr
    revoked = subprocess.run(run + ['revoke-credential', 'alice', 'qg'], capture_output=True, text=True, timeout=60)
    assert revoked.returncode == 0 and 'revoked credential' in revoked.stdout
    again = subprocess.run(run + ['revoke-credential', 'alice', 'qg'], capture_output=True, text=True, timeout=60)
    assert 'no active credential' in again.stdout
    # The gateway, started again, calls with bob's own credential and refuses alice.
    async with world_again(setup, upstream) as url:
        assert await whoami(url, setup.bob) == 'Bearer bob-cli-token'
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)


@contextlib.asynccontextmanager
async def world_again(setup, upstream):
    async with upstream.running():
        async with setup.runtime() as runtime:
            async with serve(build_front(runtime)) as url:
                yield url


# -- the management API (7a) ------------------------------------------------------------------------------------

async def test_the_management_api_lists_and_revokes_static_credentials_but_never_sets_or_checks_them(tmp_path):
    """A principal-mode upstream is a ``static_credential`` upstream on the Delegations
    page: its pairs are listed and can be revoked; a secret is never set, shown or
    checked through the API (it stays ``set-credential --stdin``)."""
    from omnilink.management import Management
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        admin = runtime.admins.create('root', 'admin')
        binding = credentials.set('alice', qg(runtime), 'alice-static-secret')
        app = Management(runtime).app()
        headers = {'Authorization': f'Bearer {admin}'}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as api:
            listing = await api.get('/api/v1/delegations', headers=headers)
            assert listing.status_code == 200 and 'alice-static-secret' not in listing.text
            [up] = listing.json()['upstreams']
            assert up['namespace'] == 'qg' and up['kind'] == 'static_credential' and up['pending'] == []
            entries = {e['principal']: e for e in up['entries']}
            assert entries['alice']['state'] == 'active' and entries['alice']['delegation']['id'] == binding
            assert entries['bob']['state'] == 'not_linked' and entries['bob']['granted']
            assert (await api.post(f'/api/v1/delegations/{binding}/check', headers=headers)).status_code == 404
            assert await whoami(url, setup.alice) == 'Bearer alice-static-secret'
            revoked = await api.post(f'/api/v1/delegations/{binding}/revoke', headers=headers)
            assert revoked.status_code == 200 and revoked.json() == {
                'id': binding, 'kind': 'static_credential', 'principal': 'alice', 'state': 'revoked',
                'upstream_confirmed': None, 'upstream_revocation': None}
            entry = next(e for e in (await api.get('/api/v1/delegations', headers=headers)).json()['upstreams'][0]
                         ['entries'] if e['principal'] == 'alice')
            assert entry['state'] == 'revoked' and entry['history'][0]['reason_code'] == 'administrator'
        with pytest.raises(ToolError):
            await whoami(url, setup.alice)
        assert '"admin_id":"root"' in runtime.registry.audit.events('credential.revoked')[-1]['detail']
