"""Milestone 6a: the cut-over and its rollback, rehearsed against a real ContextBridge
(the pinned test dependency, unchanged, on loopback). Nothing touches a production
ContextBridge, and nothing is deployed.

- **Before:** a remote client uses ContextBridge's own endpoint directly, with its
  own OAuth grant.
- **Cut-over:** the same person reaches the same device through OmniLink, by
  delegation: OmniLink's grant and ContextBridge's consent both apply.
- **Rollback:** the direct endpoint was never changed, so the direct client still
  works with the grant it had. Revoking the OmniLink route leaves it working too.
"""
import json
import re
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError

from omnilink.contextbridge import ContextBridgeOAuth, pkce

from contextbridge_fixture import PASSPHRASE
from test_contextbridge import delegate, start

pytest.importorskip('contextbridge')
REDIRECT = 'http://127.0.0.1:9/callback'          # never contacted: the code is read from the redirect itself


async def direct_client(bridge, origin=None):
    """A remote client of ContextBridge's own endpoint (what clients use before 6),
    approved by the owner in ContextBridge. Returns its access token. ``origin`` is
    the address it uses (default: the listener's own)."""
    origin = origin or bridge.origin
    oauth = ContextBridgeOAuth({'url': origin + '/mcp', 'resource': bridge.resource}, ('127.0.0.1',))
    client_id = await oauth.register(REDIRECT, ['computer:read'], 'a direct remote client')
    verifier, challenge = pkce()
    url = oauth.authorize_url(client_id, REDIRECT, 'state-1', challenge, ['computer:read'])
    async with httpx.AsyncClient(timeout=30) as http:
        answer = await http.get(url)
        request_id = parse_qs(urlsplit(answer.headers['location']).query)['request'][0]
        page = await http.get(origin + '/consent', params={'request': request_id})
        form_token = re.search(r'name="form_token" value="([^"]+)"', page.text).group(1)
        consent = await http.post(origin + '/consent', data={
            'request': request_id, 'form_token': form_token, 'passphrase': PASSPHRASE, 'totp': bridge.code(),
            'action': 'approve', 'scope': ['computer:read'], 'device': ['local']})
        assert consent.status_code == 302, consent.text
    code = parse_qs(urlsplit(consent.headers['location']).query)['code'][0]
    tokens = await oauth.exchange(client_id, code, verifier, REDIRECT)
    return tokens['access_token']


async def read_directly(bridge, token, origin=None):
    async with Client(StreamableHttpTransport((origin or bridge.origin) + '/mcp', auth=token)) as c:
        result = await c.call_tool('read_file', {'path': 'hello.txt'})
    return json.dumps(result.structured_content or [b.model_dump() for b in result.content])


async def read_through_omnilink(world):
    async with world.client() as c:
        result = await c.call_tool('cb__read_file', {'path': 'hello.txt'})
    return json.dumps(result.structured_content or [b.model_dump() for b in result.content])


async def test_the_cut_over_and_its_rollback(tmp_path):
    w, close = await start(tmp_path)
    try:
        # Before: the client uses ContextBridge's own endpoint.
        token = await direct_client(w.bridge)
        assert 'hello from the device' in await read_directly(w.bridge, token)
        direct_grants = set(w.bridge.grants())
        assert len(direct_grants) == 1

        # Cut-over: the same person through OmniLink, by delegation. OmniLink holds a
        # grant of its own in ContextBridge, so the direct grant is untouched.
        delegation_id = await delegate(w.runtime, w.bridge, 'alice')
        assert 'hello from the device' in await read_through_omnilink(w)
        assert direct_grants < set(w.bridge.grants())
        assert len(w.bridge.grants()) == 2
        # The delegation still bounds the new route: a device outside it is refused.
        async with w.client() as c:
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'elsewhere'})

        # Rollback, while the OmniLink route still exists: the direct endpoint answers as before.
        assert 'hello from the device' in await read_directly(w.bridge, token)

        # Rollback, after removing the OmniLink route: revoking the delegation ends
        # OmniLink's own grant, never the direct client's.
        from omnilink.contextbridge import Delegations
        assert Delegations(w.runtime.store, w.runtime.registry.audit).revoke(delegation_id, 'rolled back')
        async with w.client() as c:
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})
        assert 'hello from the device' in await read_directly(w.bridge, token)
        assert direct_grants <= set(w.bridge.grants())
    finally:
        await close()


async def _restart(bridge, *, remote: bool):
    """Restart the pinned ContextBridge with its remote listener on or off: an owner's
    configuration change only, its code unchanged. Its state file (grants) persists."""
    import asyncio
    import socket
    await bridge.stop()
    config = json.loads(bridge.config.read_text())
    config['remote']['enabled'] = remote
    bridge.config.write_text(json.dumps(config))
    if remote:
        await bridge.start()
        return
    import os
    import shutil
    import subprocess
    import sys
    executable = shutil.which('contextbridge-computer', path=os.path.dirname(sys.executable))
    env = {k: v for k, v in os.environ.items() if not k.startswith('CONTEXTBRIDGE')}
    env['CONTEXTBRIDGE_COMPUTER_TOKEN'] = bridge.token
    bridge.process = subprocess.Popen([executable, '--config', str(bridge.config)], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(300):                                     # only the local listener comes up
        try:
            socket.create_connection(('127.0.0.1', bridge.local_port), timeout=1).close()
            return
        except OSError:
            await asyncio.sleep(0.05)
    raise RuntimeError('ContextBridge did not start')


async def test_retiring_the_remote_listener_would_cut_omnilink_off_and_re_enabling_restores_both(tmp_path):
    """After the cut-over, OmniLink's delegations use ContextBridge's OAuth listener (its
    "remote" listener): client registration, tokens, and the delegated MCP calls. So
    retirement means unpublishing that listener (keeping it on loopback), never
    disabling it. Rollback after a retirement is re-enabling it, and every grant,
    direct or OmniLink's, survives in ContextBridge's state."""
    w, close = await start(tmp_path)
    try:
        token = await direct_client(w.bridge)
        await delegate(w.runtime, w.bridge, 'alice')
        assert 'hello from the device' in await read_through_omnilink(w)
        grants = set(w.bridge.grants())

        await _restart(w.bridge, remote=False)              # the remote listener disabled
        with pytest.raises(Exception):
            await read_directly(w.bridge, token)           # the direct route is gone, as intended ...
        async with w.client() as c:
            with pytest.raises(ToolError):                 # ... and so is OmniLink's: it uses that listener
                await c.call_tool('cb__read_file', {'path': 'hello.txt'})

        await _restart(w.bridge, remote=True)               # rollback: re-enabled, same configuration otherwise
        assert set(w.bridge.grants()) == grants             # nothing was lost
        assert 'hello from the device' in await read_directly(w.bridge, token)
        assert 'hello from the device' in await read_through_omnilink(w)
    finally:
        await close()


class PublicRoute:
    """A stand-in for ContextBridge's public route (a tunnel or reverse proxy): a TCP
    forwarder on its own port in front of ContextBridge's OAuth listener. Stopping it
    is unpublishing; starting it again is restoring public access."""

    def __init__(self, target_port):
        import socket
        self.target_port = target_port
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.origin = f'http://127.0.0.1:{self.port}'
        self._server, self._writers = None, set()

    async def start(self):
        import asyncio

        async def pipe(reader, writer):
            try:
                while data := await reader.read(65536):
                    writer.write(data)
                    await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()

        async def handle(reader, writer):
            self._writers.add(writer)
            try:
                upstream_reader, upstream_writer = await asyncio.open_connection('127.0.0.1', self.target_port)
            except OSError:
                writer.close()
                return
            self._writers.add(upstream_writer)
            await asyncio.gather(pipe(reader, upstream_writer), pipe(upstream_reader, writer))
        self._server = await asyncio.start_server(handle, '127.0.0.1', self.port, reuse_address=True)

    async def stop(self):
        self._server.close()
        for writer in list(self._writers):
            writer.close()
        self._writers.clear()
        await self._server.wait_closed()


async def test_unpublishing_contextbridge_keeps_omnilinks_private_route_and_restoring_brings_clients_back(tmp_path):
    """The corrected retirement: ContextBridge's OAuth listener keeps running on
    loopback, and only its public route is removed. Direct clients lose access;
    OmniLink's private, delegated route keeps working, refresh included, with every
    grant intact. Rollback restores the public route, and direct clients come back
    with the tokens they had."""
    import asyncio
    from contextbridge_fixture import Bridge
    from test_contextbridge import World, catalogue, configured
    from test_front import Setup
    from conftest import serve
    from omnilink.front import build_front

    bridge = Bridge(tmp_path / 'bridge')
    public = PublicRoute(bridge.remote_port)
    config = json.loads(bridge.config.read_text())
    config['remote']['public_url'] = public.origin                 # what remote clients are told to use
    bridge.config.write_text(json.dumps(config))
    bridge.resource = public.origin + '/mcp'                       # the audience its tokens carry
    await bridge.start()
    await public.start()
    setup = Setup(tmp_path)
    # OmniLink reaches ContextBridge privately: the listener's own loopback address,
    # with the public resource name as the audience.
    setup.write(configured(setup, bridge, await catalogue(bridge, tmp_path / 'cb-tools.json')))
    async with setup.runtime() as runtime, serve(build_front(runtime)) as url:
        w = World(setup, runtime, bridge, url)
        try:
            token = await direct_client(bridge, public.origin)
            assert 'hello from the device' in await read_directly(bridge, token, public.origin)
            await delegate(runtime, bridge, 'alice')
            assert 'hello from the device' in await read_through_omnilink(w)
            grants = set(bridge.grants())
            assert len(grants) == 2

            await public.stop()                                    # unpublished; ContextBridge untouched
            with pytest.raises(Exception):
                await read_directly(bridge, token, public.origin)  # direct clients lose the public route
            # OmniLink's private route: issuer discovery, a call, and a forced token refresh.
            async with httpx.AsyncClient() as http:
                metadata = (await http.get(bridge.origin + '/.well-known/oauth-authorization-server')).json()
            assert metadata['issuer'].rstrip('/') == public.origin
            assert 'hello from the device' in await read_through_omnilink(w)
            delegation = runtime.store.query_one("SELECT * FROM delegations WHERE principal_id = 'alice'")
            files = runtime.delegations.files
            from pathlib import Path
            path = Path(delegation['token_file'])
            before = await asyncio.to_thread(files.read, path)
            await asyncio.to_thread(files.write, path, {**before, 'expires_at': 0})
            assert 'hello from the device' in await read_through_omnilink(w)
            after = await asyncio.to_thread(files.read, path)
            assert after['access_token'] != before['access_token']   # refreshed over the private route
            assert set(bridge.grants()) == grants                    # nothing lost

            await public.start()                                   # rollback: the public route restored
            assert 'hello from the device' in await read_directly(bridge, token, public.origin)
            assert 'hello from the device' in await read_through_omnilink(w)
            assert set(bridge.grants()) == grants
        finally:
            await bridge.stop()
