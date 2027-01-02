"""The stdio bridge (clients/mcpfs-bridge), run as a client runs it: a
subprocess speaking MCP on stdio, against real OmniLink listeners."""
import asyncio
import contextlib
import json
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from fastmcp.exceptions import ToolError
from mcp import MCPError

from omnilink.front import build_front

from conftest import free_port, serve
from test_front import Setup
from test_oauth import PASS, _hidden, listening, to_client, world  # noqa: F401  (a fixture)

BRIDGE = str(Path(__file__).parent.parent / 'clients' / 'mcpfs-bridge' / 'omnilink_bridge.py')


def bridge(*args):
    return Client(StdioTransport(sys.executable, [BRIDGE, 'serve', *map(str, args)], keep_alive=False))


def private(path, text):
    path.write_text(text)
    path.chmod(0o600)
    return path


async def echo(c, value='hi'):
    return (await c.call_tool('mock__echo', {'value': value})).content[0].text


async def sign_in(w, path, principal='alice'):
    """``login`` in a subprocess, with this test as the administrator's browser."""
    process = await asyncio.create_subprocess_exec(sys.executable, BRIDGE, 'login', w.settings.resource,
                                                   '--credentials', str(path), stdout=asyncio.subprocess.PIPE)
    async with asyncio.timeout(20):
        while not (line := (await process.stdout.readline()).decode().strip()).startswith('http'):
            assert process.returncode is None
        response = await w.http.get(line)
        request_id = dict(parse_qsl(urlsplit(response.headers['location']).query))['request']
        page = await w.http.get('/consent', params={'request': request_id})
        response = await w.http.post('/consent', data={
            'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': 'approve',
            'principal': principal, 'admin': 'root', 'passphrase': PASS, 'totp': w.code()})
        assert (await w.http.get(to_client(response))).status_code == 200
        await process.communicate()
    assert process.returncode == 0
    return path


def expire(path):
    data = json.loads(path.read_text())
    data['expires_at'] = 0
    private(path, json.dumps(data))
    return data


async def test_sign_in_then_calls_with_the_principals_own_grants(world, tmp_path):
    path = await sign_in(world, tmp_path / 'private' / 'alice.json')
    assert path.stat().st_mode & 0o777 == 0o600
    async with bridge('--credentials', path) as c:
        assert sorted(t.name for t in await c.list_tools()) == ['mock__echo', 'mock__environment', 'mock__fail']
        assert await echo(c) == 'hi'
        with pytest.raises(ToolError, match='mock failure'):
            await c.call_tool('mock__fail')
    bob = await sign_in(world, tmp_path / 'bob.json', 'bob')
    async with bridge('--credentials', bob) as c:
        assert await c.list_tools() == []
        with pytest.raises(ToolError, match='not permitted'):
            await echo(c)


async def test_a_token_that_expires_during_the_session_is_refreshed(world, tmp_path):
    path = await sign_in(world, tmp_path / 'c.json')
    async with bridge('--credentials', path) as c:
        assert await echo(c) == 'hi'
        before = json.loads(path.read_text())
        # The gateway expires it while the bridge still believes it is good (a 401).
        with world.store.transaction() as conn:
            conn.execute("UPDATE oauth_tokens SET expires_at = 1 WHERE kind = 'access'")
        assert await echo(c, 'again') == 'again'
        after = json.loads(path.read_text())
        assert after['access_token'] != before['access_token'] and after['refresh_token'] != before['refresh_token']


async def test_bridges_sharing_credentials_refresh_once(world, tmp_path):
    # Presenting a rotated refresh token again would revoke the whole grant.
    path = await sign_in(world, tmp_path / 'c.json')
    async with bridge('--credentials', path) as a, bridge('--credentials', path) as b:
        for n in range(3):
            expire(path)
            answers = await asyncio.gather(*(echo(c, f'{n}-{i}') for i, c in enumerate([a, b] * 3)))
            assert answers == [f'{n}-{i}' for i in range(6)]
    assert not world.runtime.registry.audit.events('oauth.refresh_reused')


async def test_revocation_at_the_gateway_ends_access(world, tmp_path):
    path = await sign_in(world, tmp_path / 'c.json')
    async with bridge('--credentials', path) as c:
        assert await echo(c) == 'hi'
        world.runtime.registry.set_principal_enabled('alice', False)
        with pytest.raises(MCPError, match='not carried out'):
            await echo(c)


async def test_a_gateway_restart_is_survived_by_concurrent_calls(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    token, port = private(tmp_path / 'token', setup.alice), free_port()
    url = f'http://127.0.0.1:{port}/mcp'

    async def start():
        process = await asyncio.create_subprocess_exec(
            sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--database', str(setup.database),
            '--port', str(port), '--admin-port', str(free_port()),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        async with asyncio.timeout(30), httpx.AsyncClient() as http:
            while True:
                assert process.returncode is None
                with contextlib.suppress(httpx.TransportError):
                    await http.get(url)
                    return process
                await asyncio.sleep(0.1)

    async def stop(process):
        if process.returncode is None:
            process.terminate()
        await asyncio.wait_for(process.wait(), 20)

    gateway = await start()
    try:
        async with bridge('--token-file', token, '--url', url) as c:
            assert await echo(c) == 'hi'
            await stop(gateway)
            calls = asyncio.gather(*(echo(c, str(n)) for n in range(4)))
            await asyncio.sleep(0.5)                    # the calls wait while it is down
            assert not calls.done()
            gateway = await start()
            assert await asyncio.wait_for(calls, 30) == ['0', '1', '2', '3']
    finally:
        await stop(gateway)


async def test_a_token_that_must_be_refreshed_while_the_gateway_is_down(world, tmp_path):
    """The refresh waits for the gateway as the call does. It was never sent, so it may be repeated."""
    path = await sign_in(world, tmp_path / 'c.json')
    port, down = world.settings.port, free_port()        # the token endpoint, moved to where nothing listens yet

    async def relay(reader, writer):
        upstream = await asyncio.open_connection('127.0.0.1', port)

        async def pump(source, sink):
            while data := await source.read(65536):
                sink.write(data)
            sink.close()
        await asyncio.gather(pump(reader, upstream[1]), pump(upstream[0], writer))

    data = json.loads(path.read_text())
    async with bridge('--credentials', path) as c:
        assert await echo(c) == 'hi'
        private(path, json.dumps({**data, 'expires_at': 0,
                                  'token_endpoint': data['token_endpoint'].replace(str(port), str(down))}))
        waiting = asyncio.create_task(echo(c, 'later'))
        await asyncio.sleep(1)
        early = waiting.done()
        async with await asyncio.start_server(relay, '127.0.0.1', down):
            assert await asyncio.wait_for(waiting, 20) == 'later'
        assert not early


async def test_a_rotated_static_token_is_read_again(world, tmp_path):
    token = private(tmp_path / 'token', world.setup.alice)
    async with serve(build_front(world.runtime)) as url:
        async with bridge('--token-file', token, '--url', url) as c:
            assert await echo(c) == 'hi'
            from omnilink.auth import hash_token, new_token
            fresh = new_token()
            private(token, fresh)
            world.runtime.registry.update_principal('alice', token_sha256=hash_token(fresh))
            assert await echo(c, 'rotated') == 'rotated'


# -- what the gateway cannot be made to do on demand: a scripted server ---------------------------------

class Scripted:
    """Answers initialize; what a tool call gets is the test's choice."""

    def __init__(self, on_call):
        self.on_call, self.seen = on_call, []

    async def __call__(self, reader, writer):
        with contextlib.suppress(ConnectionError, asyncio.IncompleteReadError):
            head = (await reader.readuntil(b'\r\n\r\n')).decode().lower()
            length = next((int(h.split(':')[1]) for h in head.split('\r\n') if h.startswith('content-length')), 0)
            message = json.loads(await reader.readexactly(length) or b'{}')
            self.seen.append(message.get('method'))
            if message.get('method') == 'initialize':
                self.reply(writer, 200, {'jsonrpc': '2.0', 'id': message['id'], 'result': {
                    'protocolVersion': message['params']['protocolVersion'], 'capabilities': {'tools': {}},
                    'serverInfo': {'name': 'scripted', 'version': '0'}}})
            elif message.get('method') == 'tools/call':
                await self.on_call(self, writer, message)
            else:
                self.reply(writer, 202)
            await writer.drain()
        writer.close()

    @staticmethod
    def reply(writer, status, body=None):
        data = json.dumps(body).encode() if body is not None else b''
        writer.write(f'HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nMcp-Session-Id: s\r\n'
                     f'Content-Length: {len(data)}\r\nConnection: close\r\n\r\n'.encode() + data)


@contextlib.asynccontextmanager
async def scripted(tmp_path, on_call):
    script = Scripted(on_call)
    server = await asyncio.start_server(script, '127.0.0.1', 0)
    try:
        url = f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}/mcp'
        async with bridge('--token-file', private(tmp_path / 't', 'x' * 40), '--url', url) as c:
            yield script, c
    finally:
        server.close()


async def dropped(script, writer, message):
    pass                                                # closed without a response


async def bad_gateway(script, writer, message):
    script.reply(writer, 502)


async def cut_stream(script, writer, message):
    writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: ping\r\n\r\n')


async def stopping(script, writer, message):
    # What a gateway on MCP SDK 2 answers a call that its shutdown cuts off.
    script.reply(writer, 200, {'jsonrpc': '2.0', 'id': message['id'],
                               'error': {'code': -32000, 'message': 'Connection closed'}})


@pytest.mark.parametrize('failure', [dropped, bad_gateway, cut_stream, stopping])
async def test_a_call_that_may_have_run_is_never_sent_again(tmp_path, failure):
    async with scripted(tmp_path, failure) as (script, c):
        with pytest.raises(MCPError, match='outcome is unknown'):
            await c.call_tool('x', {})
        assert script.seen.count('tools/call') == 1


async def test_calls_made_while_a_lost_session_is_replaced(tmp_path):
    """None may go out without a session, or with a new one that is not yet initialized."""
    opened, ready, wrong = [], set(), []

    async def server(reader, writer):
        head = (await reader.readuntil(b'\r\n\r\n')).decode().lower()
        headers = dict(line.split(': ', 1) for line in head.split('\r\n')[1:] if ': ' in line)
        message = json.loads(await reader.readexactly(int(headers.get('content-length', 0))) or b'{}')
        session, method, status, result = headers.get('mcp-session-id'), message.get('method'), 200, {'tools': []}
        if method == 'initialize':
            await asyncio.sleep(0.3)
            opened.append(session := f's{len(opened)}')
            result = {'protocolVersion': message['params']['protocolVersion'], 'capabilities': {'tools': {}},
                      'serverInfo': {'name': 'scripted', 'version': '0'}}
        elif method == 'notifications/initialized':
            await asyncio.sleep(0.3)
            ready.add(session)
            status = 202
        elif method == 'tools/call':
            if session is None or session == opened[-1] and session not in ready:
                wrong.append(session)
                status = 400
            elif session != opened[-1] or session == 's0' and message['params']['name'] == 'lost':
                status = 404
            result = {'content': [{'type': 'text', 'text': 'ok'}]}
        body = json.dumps({'jsonrpc': '2.0', 'id': message.get('id'), 'result': result}).encode() if status == 200 else b''
        writer.write(f'HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nMcp-Session-Id: {session}\r\n'
                     f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
        await writer.drain()
        writer.close()

    async def later(c, delay):
        await asyncio.sleep(delay)
        return (await c.call_tool('lost', {})).content[0].text
    async with await asyncio.start_server(server, '127.0.0.1', 0) as listener:
        url = f'http://127.0.0.1:{listener.sockets[0].getsockname()[1]}/mcp'
        async with bridge('--token-file', private(tmp_path / 't', 'x' * 40), '--url', url) as c:
            answers = await asyncio.gather(*(later(c, n / 10) for n in range(9)), return_exceptions=True)
    assert answers == ['ok'] * 9 and not wrong and opened == ['s0', 's1']


async def test_a_refusal_is_reported_as_not_carried_out(tmp_path):
    async def forbidden(script, writer, message):
        script.reply(writer, 403)
    async with scripted(tmp_path, forbidden) as (script, c):
        with pytest.raises(MCPError, match='HTTP 403.*not carried out'):
            await c.call_tool('x', {})
        assert script.seen.count('tools/call') == 1


async def raw(url, token):
    """The bridge with its stdio in the test's hands."""
    process = await asyncio.create_subprocess_exec(
        sys.executable, BRIDGE, 'serve', '--token-file', str(token), '--url', url,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)

    def send(**message):
        process.stdin.write(json.dumps({'jsonrpc': '2.0', **message}).encode() + b'\n')
    return process, send


INIT = {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '0'}}


async def test_a_cancelled_call_that_was_waiting_is_never_sent(tmp_path):
    script = Scripted(dropped)
    server = await asyncio.start_server(script, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    process, send = await raw(f'http://127.0.0.1:{port}/mcp', private(tmp_path / 't', 'x' * 40))
    send(id=1, method='initialize', params=INIT)
    assert json.loads(await asyncio.wait_for(process.stdout.readline(), 10))['id'] == 1
    server.close()
    send(id=2, method='tools/call', params={'name': 'x'})
    await asyncio.sleep(0.5)
    send(method='notifications/cancelled', params={'requestId': 2})
    await asyncio.sleep(0.5)
    server = await asyncio.start_server(script, '127.0.0.1', port)
    await asyncio.sleep(3.5)                            # longer than the longest retry delay
    assert 'tools/call' not in script.seen
    server.close()
    process.stdin.close()
    await asyncio.wait_for(process.wait(), 10)


async def test_a_cancellation_reaches_the_gateway_while_the_call_runs(tmp_path):
    stop = asyncio.Event()

    async def hold(script, writer, message):
        await stop.wait()
    script = Scripted(hold)
    server = await asyncio.start_server(script, '127.0.0.1', 0)
    process, send = await raw(f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}/mcp',
                              private(tmp_path / 't', 'x' * 40))
    send(id=0, method='server/discover')
    assert json.loads(await process.stdout.readline())['error']['code'] == -32601
    send(id=1, method='initialize', params=INIT)
    await process.stdout.readline()
    send(id=2, method='tools/call', params={'name': 'x'})
    await asyncio.sleep(0.5)
    send(method='notifications/cancelled', params={'requestId': 2})
    await asyncio.sleep(0.5)
    assert script.seen[-1] == 'notifications/cancelled' and script.seen.count('tools/call') == 1
    process.stdin.close()
    assert await asyncio.wait_for(process.stdout.read(), 10) == b''      # a cancelled call gets no answer
    stop.set()
    server.close()


@pytest.mark.parametrize('url, mode, message', [('http://gateway.example/mcp', 0o600, 'use https'),
                                                ('http://127.0.0.1:1/mcp', 0o644, 'mode 600')])
async def test_tokens_are_kept_private(tmp_path, url, mode, message):
    token = private(tmp_path / 't', 'x' * 40)
    os.chmod(token, mode)
    process = await asyncio.create_subprocess_exec(
        sys.executable, BRIDGE, 'serve', '--token-file', str(token), '--url', url, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    line = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': INIT}).encode() + b'\n'
    out, err = await asyncio.wait_for(process.communicate(line), 10)
    assert message in (out + err).decode()
