import asyncio
import collections
import contextlib
import fcntl
import os
import random
import socket
import tempfile

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from omnilink.auth import ClientRecord, ClientRegistry, RegistryTokenVerifier, hash_token, new_token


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


def client(url: str, token: str | None = None) -> Client:
    return Client(StreamableHttpTransport(url, auth=token))

