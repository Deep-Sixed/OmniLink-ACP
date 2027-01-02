"""OmniLink Vault, phase 5c.3: the vault as MCP tools.

On OpenBao and HashiCorp Vault, provisioned as in test_vault_secrets_api, through real
MCP clients on both of OmniLink's MCP listeners: the data port with alice's static
token (a local agent), and the OAuth listener with an access token alice obtained
through the owner's consent (a cloud agent's public route).
"""
import asyncio
import contextlib
import json

import pytest
from fastmcp.exceptions import ToolError

from omnilink import vault
from omnilink.auth import hash_token
from omnilink.core.logins import Logins
from omnilink.front import build_front
from omnilink.oauth import OAuthSettings
from omnilink.secrets_api import Access, shared

from conftest import client, free_port, refused_with_401, serve
from test_front import Setup
from test_mcp_client_scopes import CALLBACK, approve, authorize, register
from test_oauth import PASS, World, listening, pkce
from test_vault_secrets_api import server  # noqa: F401  (the module-scoped, provisioned backend)

TOOLS = {'omnilink_vault_status', 'omnilink_vault_get', 'omnilink_vault_list', 'omnilink_vault_meta',
         'omnilink_vault_set', 'omnilink_vault_delete'}
VALUE = 'mcp-written-secret-value'


class Both:
    def __init__(self, world, data_url, oauth_token, access):
        self.w, self.data_url, self.oauth_token, self.access = world, data_url, oauth_token, access
        self.runtime = world.runtime

    def local(self, token=None):
        return client(self.data_url, token or self.w.setup.alice)

    def cloud(self):
        return client(self.w.settings.resource, self.oauth_token)

    def audit(self, kind=None):
        return [(e['kind'], e['principal_id'], json.loads(e['detail'])) for e in self.runtime.registry.audit.events()
                if e['kind'].startswith('vault.secret') and (kind is None or e['kind'] == kind)]


@contextlib.asynccontextmanager
async def both(server, tmp_path, *, configured=True):  # noqa: F811
    vault.configure(server.config() if configured else None)
    setup = Setup(tmp_path)
    setup.write(setup.config())
    try:
        async with setup.runtime() as runtime:
            root_token = runtime.admins.create('root', 'admin')
            seeds = {'root': Logins(runtime.store, runtime.registry.audit).set('root', PASS)}
            settings = OAuthSettings(free_port(), admin_port=free_port())
            access = Access(runtime.store, runtime.registry)
            for principal in ('alice', 'bob'):
                mount, role_id, secret_id = server.logins[principal]
                access.set_identity(principal, mount, role_id, secret_id, set_by='test')
            access.name('QG_API', 'secret/qg/api#token')
            async with listening(runtime, settings) as http, serve(build_front(runtime)) as data_url:
                w = World(setup, runtime, settings, http, seeds, root_token)
                client_id = await register(w, 'mcp')
                verifier, challenge = pkce()
                code = await approve(w, await authorize(w, client_id, challenge, 'mcp'))
                tokens = (await http.post('/token', data={
                    'grant_type': 'authorization_code', 'client_id': client_id, 'code': code,
                    'code_verifier': verifier, 'redirect_uri': CALLBACK})).json()
                try:
                    yield Both(w, data_url, tokens['access_token'], access)
                finally:
                    await shared(runtime).aclose()
    finally:
        vault.configure(None)


async def names(c):
    return {t.name for t in await c.list_tools()}


async def test_tools_are_listed_only_to_principals_with_vault_access(server, tmp_path):  # noqa: F811
    async with both(server, tmp_path) as b:
        async with b.local() as c:
            assert not names_overlap(await names(c))                  # an identity, but no grant yet
        b.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        async with b.local() as c, b.local(b.w.setup.bob) as bob:
            assert TOOLS <= await names(c)
            assert not names_overlap(await names(bob))               # bob: no grant
            b.access.suspend('alice', True)
            assert not names_overlap(await names(c))
            b.access.suspend('alice', False)
            b.access.suspend(None, True)                             # the kill switch
            assert not names_overlap(await names(c))
            b.access.suspend(None, False)
            assert TOOLS <= await names(c)
            # A grant that holds reads for approval does not offer the tools (5c.4 keeps this).
            b.access.grant('alice', 'secret/qg/', ['read'], approval='reads', created_by='test')
            assert not names_overlap(await names(c))


async def test_no_vault_no_tools(server, tmp_path):  # noqa: F811
    async with both(server, tmp_path, configured=False) as b:
        b.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        async with b.local() as c:
            assert not names_overlap(await names(c))
            with pytest.raises(ToolError):
                await c.call_tool('omnilink_vault_get', {'name': 'QG_API'})


def names_overlap(listed):
    return listed & TOOLS


async def test_a_local_agent_uses_its_grants(server, tmp_path):  # noqa: F811
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['read', 'list', 'write', 'delete'], created_by='test')
        async with b.local() as c:
            got = await c.call_tool('omnilink_vault_get', {'name': 'QG_API'})
            assert [x.text for x in got.content] == ['qg-api-value']          # the value and nothing else
            status = await c.call_tool('omnilink_vault_status',
                                       {'names': ['QG_API', 'secret/qg/absent', 'secret/other/api#token']})
            assert status.structured_content == {'names': {'QG_API': 'present', 'secret/qg/absent': 'missing',
                                                           'secret/other/api#token': 'not_allowed'}}
            for name in ('secret/other/api#token', 'NOT_MAPPED', 'secret/qg/../other/api#token'):
                with pytest.raises(ToolError) as refused:
                    await c.call_tool('omnilink_vault_get', {'name': name})
                assert 'other-api-value' not in str(refused.value)
            assert 'secret/qg/api' in (await c.call_tool('omnilink_vault_list', {'prefix': 'secret/qg/'})) \
                .structured_content['names']
            written = await c.call_tool('omnilink_vault_set', {'name': 'secret/qg/mcp/one', 'value': VALUE, 'cas': 0})
            assert written.structured_content == {'name': 'secret/qg/mcp/one#token', 'version': 1}
            with pytest.raises(ToolError, match='changed since that version'):
                await c.call_tool('omnilink_vault_set', {'name': 'secret/qg/mcp/one', 'value': 'x', 'cas': 0})
            meta = await c.call_tool('omnilink_vault_meta', {'name': 'secret/qg/mcp/one'})
            assert meta.structured_content['version'] == 1 and VALUE not in json.dumps(meta.structured_content)
            assert (await c.call_tool('omnilink_vault_delete', {'name': 'secret/qg/mcp/one'})) \
                .structured_content == {'name': 'secret/qg/mcp/one#token', 'deleted': True}
        events = b.audit()
        assert events and {d['vault_interface'] for _, _, d in events} == {'mcp'}
        assert all(p == 'alice' for _, p, _ in events)
        everything = json.dumps([dict(e) for e in b.runtime.registry.audit.events()])
        assert VALUE not in everything and 'qg-api-value' not in everything


async def test_the_public_route_needs_the_owners_opt_in(server, tmp_path):  # noqa: F811
    """A cloud agent (OAuth) uses only grants enabled for the public route; the same
    principal's local token keeps its ordinary grants."""
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['read', 'write'], created_by='test')
        async with b.cloud() as cloud, b.local() as local:
            assert not names_overlap(await names(cloud))
            with pytest.raises(ToolError, match='Not allowed'):
                await cloud.call_tool('omnilink_vault_get', {'name': 'QG_API'})       # named, still refused
            assert (await local.call_tool('omnilink_vault_get', {'name': 'QG_API'})).content[0].text == \
                'qg-api-value'
            b.access.grant('alice', 'secret/qg/', ['read'], public_route=True, created_by='test')
            assert TOOLS <= await names(cloud)
            assert (await cloud.call_tool('omnilink_vault_get', {'name': 'QG_API'})).content[0].text == \
                'qg-api-value'
            # Enabled for reads only: the public route cannot write.
            with pytest.raises(ToolError, match='Not allowed'):
                await cloud.call_tool('omnilink_vault_set', {'name': 'secret/qg/x', 'value': VALUE, 'cas': 0})
            # A narrower grant not enabled for the public route keeps that path off it.
            b.access.grant('alice', 'secret/qg/db/', ['read'], created_by='test')
            with pytest.raises(ToolError, match='Not allowed'):
                await cloud.call_tool('omnilink_vault_get', {'name': 'secret/qg/db/main'})
            assert (await local.call_tool('omnilink_vault_get', {'name': 'secret/qg/db/main'})).content[0].text \
                == 'qg-db-value'
        interfaces = {d['vault_interface'] for _, _, d in b.audit('vault.secret_read')}
        assert interfaces == {'mcp', 'mcp-public'}


async def test_the_tools_and_the_api_count_one_limit(server, tmp_path):  # noqa: F811
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        b.access.limits('alice', 2, 0)
        async with b.local() as c:
            await c.call_tool('omnilink_vault_get', {'name': 'QG_API'})
        # The secrets API's service, as its listener uses it: the same count.
        assert (await shared(b.runtime).read('alice', ['QG_API'], values=False))['QG_API']['outcome'] == 'ok'
        async with b.local() as c:
            with pytest.raises(ToolError, match='hourly limit'):
                await c.call_tool('omnilink_vault_get', {'name': 'QG_API'})


async def test_a_rotated_token_gets_nothing(server, tmp_path):  # noqa: F811
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        async with b.local() as c:
            assert TOOLS <= await names(c)
        b.w.setup.write(b.w.setup.config(alice_token='omlc_' + 'r' * 40))     # alice's token replaced
        for _ in range(100):
            if b.runtime.registry.principal_for_token(hash_token(b.w.setup.alice)) is None:
                break
            await asyncio.sleep(0.05)
        else:
            pytest.fail('the new token was not applied')
        with pytest.raises(Exception):
            async with b.local() as c:
                await c.call_tool('omnilink_vault_get', {'name': 'QG_API'})
        await refused_with_401(b.data_url, b.w.setup.alice)


async def test_a_credential_replaced_mid_request_gets_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    """The race the listener cannot see: the token was valid when the request was
    authenticated and is replaced before the tool runs. The tool checks the credential
    again, before reading anything and before releasing a result."""
    from omnilink import front
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        from omnilink.vault_tools import vault_tools
        get = vault_tools(b.runtime)['omnilink_vault_get']
        stale = {'credential': 'static', 'principal_id': 'alice', 'token_sha256': hash_token('replaced-token')}
        monkeypatch.setattr(front, '_caller', lambda: ('alice', stale))
        with pytest.raises(ToolError, match='not permitted'):
            await get.run({'name': 'QG_API'})
        assert not [d for _, _, d in b.audit('vault.secret_read')]                   # nothing was read
        current = {'credential': 'static', 'principal_id': 'alice', 'token_sha256': hash_token(b.w.setup.alice)}
        monkeypatch.setattr(front, '_caller', lambda: ('alice', current))
        assert (await get.run({'name': 'QG_API'})).content[0].text == 'qg-api-value'


async def test_public_route_list_hides_narrower_private_children(server, tmp_path):  # noqa: F811
    """B3 (live dual-backend): an OAuth caller permitted to list a public parent prefix must not
    receive the names of narrower child prefixes whose grants are not enabled for the public route."""
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['list', 'read'], public_route=True, created_by='test')
        b.access.grant('alice', 'secret/qg/db/', ['list', 'read'], public_route=False, created_by='test')
        async with b.cloud() as cloud, b.local() as local:
            public_listed = json.loads(
                (await cloud.call_tool('omnilink_vault_list', {'prefix': 'secret/qg/'})).content[0].text
            )['names']
            assert 'secret/qg/api' in public_listed
            assert 'secret/qg/db/' not in public_listed
            assert not any(n.startswith('secret/qg/db') for n in public_listed)
            with pytest.raises(ToolError, match='Not allowed'):
                await cloud.call_tool('omnilink_vault_list', {'prefix': 'secret/qg/db/'})

            local_listed = json.loads(
                (await local.call_tool('omnilink_vault_list', {'prefix': 'secret/qg/'})).content[0].text
            )['names']
            assert 'secret/qg/api' in local_listed
            assert 'secret/qg/db/' in local_listed


# -- socket-free offline unit tests (B3, N4, N5, N6) -------------------------------------------------------

async def test_vault_mcp_public_route_listing_and_status_offline(tmp_path, monkeypatch):
    """B3, N4, N5, N6: socket-free unit verification of MCP public-route listing confidentiality,
    tool visibility gating, tool naming, thread-safe shared() initialization, and value-free status."""
    import concurrent.futures
    import threading
    from types import SimpleNamespace
    from omnilink import front, vault
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store
    from omnilink.secrets_api import Access, shared as shared_secrets
    from omnilink.vault_tools import offered_to, vault_tools

    store = Store(tmp_path / 'mcp_offline.db')
    try:
        reg = Registry(store)
        reg.add_principal('alice', token_sha256=hash_token('alice-static-tok'))
        access = Access(store, reg)
        access.set_identity('alice', 'approle-agents', 'role', 'secret', set_by='test')
        access.name('QG_API', 'secret/qg/api#token')
        access.name('QG_ALT', 'secret/qg/api#other')

        runtime = SimpleNamespace(store=store, registry=reg, state=SimpleNamespace(ready=True))
        oauth_claims = {'credential': 'oauth', 'principal_id': 'alice', 'grant_id': 'g1'}
        static_claims = {'credential': 'static', 'principal_id': 'alice', 'token_sha256': hash_token('alice-static-tok')}

        # Tool names never collide with upstream namespace__tool naming.
        assert all('__' not in name for name in TOOLS)

        # N4: shared(runtime) returns the exact same Secrets instance across concurrent threads.
        barrier = threading.Barrier(8)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            instances = list(pool.map(lambda _: (barrier.wait(), shared_secrets(runtime))[1], range(8)))
        assert len({id(inst) for inst in instances}) == 1
        service = instances[0]

        # Visibility gating: hidden when vault unconfigured or when OAuth lacks public_route grant.
        monkeypatch.setattr(vault, 'current', lambda: None)
        assert not offered_to(runtime, 'alice', static_claims)
        monkeypatch.setattr(vault, 'current', lambda: object())
        access.grant('alice', 'secret/qg/', ['list', 'read'], public_route=False, created_by='test')
        assert offered_to(runtime, 'alice', static_claims)
        assert not offered_to(runtime, 'alice', oauth_claims)

        # Enable public parent grant while keeping narrower private child off the public route.
        access.grant('alice', 'secret/qg/', ['list', 'read'], public_route=True, created_by='test')
        access.grant('alice', 'secret/qg/private/', ['list', 'read'], public_route=False, created_by='test')
        assert offered_to(runtime, 'alice', oauth_claims)

        class _FakeResp:
            def __init__(self, code, payload):
                self.status_code = code
                self._payload = payload

            def json(self):
                return self._payload

        class _FakeClient:
            async def call(self, method, path, **_kw):
                if method == 'LIST' and path == '/v1/secret/metadata/qg/':
                    return _FakeResp(200, {'data': {'keys': ['api', 'private/', 'private', 'shared/']}})
                if method == 'GET' and path == '/v1/secret/data/qg/api':
                    return _FakeResp(200, {'data': {'data': {'token': 'SUPER-SECRET-VAL'}, 'metadata': {'version': 3}}})
                return _FakeResp(404, {})

        service._client = lambda _identity: _FakeClient()
        monkeypatch.setattr(front, 'credential_current', lambda _conn, _p, _c: True)
        tools = vault_tools(runtime)

        # B3: OAuth parent listing hides private child entries; direct access to child is refused.
        monkeypatch.setattr(front, '_caller', lambda: ('alice', oauth_claims))
        pub_res = await tools['omnilink_vault_list'].run({'prefix': 'secret/qg/'})
        assert pub_res.structured_content == {'names': ['secret/qg/api', 'secret/qg/shared/']}
        with pytest.raises(ToolError, match='Not allowed'):
            await tools['omnilink_vault_list'].run({'prefix': 'secret/qg/private/'})
        with pytest.raises(ToolError, match='Not allowed'):
            await tools['omnilink_vault_get'].run({'name': 'secret/qg/private/k#token'})

        # Static caller on private route still sees the private child.
        monkeypatch.setattr(front, '_caller', lambda: ('alice', static_claims))
        priv_res = await tools['omnilink_vault_list'].run({'prefix': 'secret/qg/'})
        assert priv_res.structured_content == {
            'names': ['secret/qg/api', 'secret/qg/private/', 'secret/qg/private', 'secret/qg/shared/']
        }

        # N6: status checks per-field presence and never leaks secret value in output or audit.
        monkeypatch.setattr(front, '_caller', lambda: ('alice', oauth_claims))
        st_res = await tools['omnilink_vault_status'].run({'names': ['QG_API', 'QG_ALT', 'UNMAPPED']})
        assert st_res.structured_content == {'names': {'QG_API': 'present', 'QG_ALT': 'missing', 'UNMAPPED': 'not_allowed'}}
        assert 'SUPER-SECRET-VAL' not in st_res.content[0].text
        audits = [dict(r) for r in store.query("SELECT * FROM audit_events")]
        assert 'SUPER-SECRET-VAL' not in json.dumps(audits)
    finally:
        store.close()


async def test_a_held_write_says_so_and_runs_once_approved(server, tmp_path):  # noqa: F811
    """5c.4: a write under a writes-approval grant is held for the owner, with a fixed
    message; approved exactly as shown, the same call runs once."""
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['read', 'write'], approval='writes', created_by='test')
        args = {'name': 'secret/qg/mcp-held#token', 'value': VALUE, 'cas': 0}
        async with b.local() as c:
            with pytest.raises(ToolError) as held:
                await c.call_tool('omnilink_vault_set', args)
            assert str(held.value) == "Held for the owner's approval; retry after it is approved"
            approvals = shared(b.runtime).approvals
            (entry,) = approvals.pending()
            assert entry['interface'] == 'mcp' and entry['route'] == 'private'
            approvals.decide(entry['id'], 'approve', entry['review'], admin_id='root')
            done = await c.call_tool('omnilink_vault_set', args)
            assert json.loads(done.content[0].text) == {'name': 'secret/qg/mcp-held#token', 'version': 1}
            with pytest.raises(ToolError):
                await c.call_tool('omnilink_vault_set', args)        # released once
        assert VALUE not in json.dumps([dict(e) for e in b.runtime.registry.audit.events()])


async def test_status_says_when_a_secret_waits_for_the_owner(server, tmp_path):  # noqa: F811
    async with both(server, tmp_path) as b:
        b.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        b.access.grant('alice', 'secret/qg/db/', ['read'], approval='reads', created_by='test')
        wanted = {'names': ['QG_API', 'secret/qg/db/main', 'secret/other/api#token']}
        async with b.local() as c:
            status = await c.call_tool('omnilink_vault_status', wanted)
            assert status.structured_content == {'names': {
                'QG_API': 'present', 'secret/qg/db/main': 'approval_required', 'secret/other/api#token': 'not_allowed'}}
            approvals = shared(b.runtime).approvals
            (entry,) = approvals.pending()
            approvals.decide(entry['id'], 'approve', entry['review'], admin_id='root')
            status = await c.call_tool('omnilink_vault_status', wanted)
            assert status.structured_content['names']['secret/qg/db/main'] == 'present'
