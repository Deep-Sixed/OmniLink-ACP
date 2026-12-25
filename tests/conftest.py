import asyncio
import contextlib
import socket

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


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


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

