import asyncio
import collections
import contextlib
import fcntl
import json
import os
import random
import socket
import sys
import tempfile

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from peers import LEGACY_PYTHON, legacy_has

from omnilink.auth import ClientRecord, ClientRegistry, RegistryTokenVerifier, hash_token, new_token

# The MCP generation that the suite's own clients and mock upstreams speak. The same tests
# run with each combination (.github/workflows/ci.yml); test_protocol_versions.py has all
# four in every run.
#   OMNILINK_TEST_CLIENT:   'legacy' (initialize, 2025-11-25; the default) or '2026-07-28'
#   OMNILINK_TEST_UPSTREAM: '2026-07-28' (the default) or 'legacy', a real server on the
#                           earlier SDK (peers.py)
CLIENT_MODE = os.environ.get('OMNILINK_TEST_CLIENT', 'legacy')
UPSTREAM_ERA = os.environ.get('OMNILINK_TEST_UPSTREAM', '2026-07-28')
if CLIENT_MODE not in ('legacy', '2026-07-28') or UPSTREAM_ERA not in ('legacy', '2026-07-28'):
    raise RuntimeError('OMNILINK_TEST_CLIENT and OMNILINK_TEST_UPSTREAM are each legacy or 2026-07-28')
if UPSTREAM_ERA == 'legacy' and not legacy_has('fastmcp'):
    raise RuntimeError('OMNILINK_TEST_UPSTREAM=legacy needs OMNILINK_LEGACY_PYTHON (tests/peers.py)')
CLIENT_VERSION = '2025-11-25' if CLIENT_MODE == 'legacy' else CLIENT_MODE
UPSTREAM_PYTHON = LEGACY_PYTHON if UPSTREAM_ERA == 'legacy' else sys.executable


@pytest.fixture(autouse=True)
def _no_shutdown_left_over():
    """sse-starlette keeps one process-wide "the server is stopping" flag, which a
    test's listener can set as it stops (when the library's half-second poll sees it)
    and nothing clears. Every later MCP response stream in the process then ends
    empty, and a client waits for its answer for ever. A gateway process stops once,
    so only tests are affected."""
    from sse_starlette.sse import AppStatus
    AppStatus.should_exit = False


_reserved_ports: collections.deque = collections.deque()
_reservations = None


def free_port() -> int:
    """A port for a server that a test starts a moment later: free now, with the next one,
    and reserved by this process, so that no parallel worker is given it meanwhile. OpenBao
    and HashiCorp Vault also listen on the port after the one they are told. Not a port the
    system would give (``bind`` to 0): those also go to every outgoing connection, which can
    take it first. Ours are below that range (32768 on Linux)."""
    global _reservations
    if _reservations is None:
        path = os.path.join(tempfile.gettempdir(), f'omnilink-test-ports-{os.getuid()}')
        _reservations = open(path, 'a')                 # noqa: SIM115  (locks last as long as it is open)
    choose = random.SystemRandom()
    for _ in range(1000):
        port = choose.randrange(20000, 32000, 2)
        if port in _reserved_ports:
            continue
        try:
            fcntl.lockf(_reservations, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, port)
        except OSError:                                 # another worker's
            continue
        try:
            for number in (port, port + 1):
                with socket.socket() as sock:
                    sock.bind(('127.0.0.1', number))
        except OSError:
            fcntl.lockf(_reservations, fcntl.LOCK_UN, 1, port)
            continue
        _reserved_ports.append(port)
        if len(_reserved_ports) > 500:
            fcntl.lockf(_reservations, fcntl.LOCK_UN, 1, _reserved_ports.popleft())
        return port
    raise RuntimeError('no free port')


def registry_for(clients: dict[str, set[str]]) -> tuple[ClientRegistry, dict[str, str]]:
    """Registry with one fresh token per client ID; returns it and the raw tokens."""
    tokens = {client_id: new_token() for client_id in clients}
    records = {hash_token(tokens[c]): ClientRecord(c, hash_token(tokens[c]), frozenset(tools))
               for c, tools in clients.items()}
    return ClientRegistry(records), tokens


@contextlib.asynccontextmanager
async def serve(gateway):
    """Serve a gateway on loopback HTTP for the duration of the block; yields its URL."""
    port = free_port()
    task = asyncio.create_task(gateway.run_http_async(
        transport='http', host='127.0.0.1', port=port, path='/mcp', show_banner=False))
    url = f'http://127.0.0.1:{port}/mcp'
    try:
        async with httpx.AsyncClient() as http:
            for _ in range(200):
                if task.done():
                    task.result()
                try:
                    await http.get(url)
                    break
                except httpx.TransportError:
                    await asyncio.sleep(.05)
            else:
                pytest.fail('gateway did not start')
        yield url
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def client(url: str, token: str | None = None, mode: str = CLIENT_MODE) -> Client:
    return Client(StreamableHttpTransport(url, auth=token), mode=mode)


class RawMCP:
    """A minimal client over plain HTTP, for what no SDK client lets a test do: choose the
    request IDs, and see every answer and header. ``version`` picks the generation."""

    def __init__(self, url: str, token: str | None, version: str = '2025-11-25'):
        self.url, self.version, self.session = url, version, None
        self.modern = version >= '2026-07-28'
        self.headers = {'Accept': 'application/json, text/event-stream', 'Content-Type': 'application/json'}
        if token is not None:
            self.headers['Authorization'] = f'Bearer {token}'

    def message(self, method: str, params: dict | None = None, ident=None) -> tuple[dict, dict]:
        """The body and the headers of one message; a notification without ``ident``."""
        params, headers = dict(params or {}), dict(self.headers)
        if self.modern:
            params['_meta'] = {'io.modelcontextprotocol/protocolVersion': self.version,
                               'io.modelcontextprotocol/clientInfo': {'name': 'raw', 'version': '1'},
                               'io.modelcontextprotocol/clientCapabilities': {}}
            headers |= {'MCP-Protocol-Version': self.version, 'Mcp-Method': method}
            if 'name' in params:
                headers['Mcp-Name'] = params['name']
        elif self.session is not None:
            headers |= {'MCP-Protocol-Version': self.version, 'Mcp-Session-Id': self.session}
        body = {'jsonrpc': '2.0', 'method': method, 'params': params}
        return body if ident is None else {**body, 'id': ident}, headers

    async def post(self, http: httpx.AsyncClient, method: str, params: dict | None = None, ident=None):
        body, headers = self.message(method, params, ident)
        return await http.post(self.url, json=body, headers=headers)

    async def open(self, http: httpx.AsyncClient) -> httpx.Response:
        answer = await self.post(http, 'initialize', {'protocolVersion': self.version, 'capabilities': {},
                                                      'clientInfo': {'name': 'raw', 'version': '1'}}, 0)
        if answer.status_code == 200:
            self.session = answer.headers.get('mcp-session-id')
            await self.post(http, 'notifications/initialized')
        return answer

    @staticmethod
    def answer(response: httpx.Response) -> dict:
        """The JSON-RPC answer in a JSON or an event-stream response."""
        if response.headers.get('content-type', '').startswith('application/json'):
            return response.json()
        data = [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith('data:') and line[5:].strip()]
        return next(m for m in reversed(data) if 'method' not in m)


async def refused_with_401(url: str, token: str | None) -> None:
    """The SDK's client fails, and it is for the HTTP status 401, which it does not name:
    both generations are answered so."""
    with pytest.raises(Exception):
        async with client(url, token) as c:
            await c.list_tools()
    async with httpx.AsyncClient() as http:
        assert (await RawMCP(url, token).open(http)).status_code == 401
        assert (await RawMCP(url, token, '2026-07-28').post(http, 'tools/list', {}, 1)).status_code == 401
