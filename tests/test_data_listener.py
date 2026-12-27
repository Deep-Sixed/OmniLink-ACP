"""The data listener as the CLI serves it (front.serve): the Host and Origin guard
and per-principal MCP session limits."""
import asyncio
import contextlib

import httpx
import pytest

from omnilink.front import build_front, serve
from omnilink.listeners import ConnectionGuard

from conftest import client, free_port
from test_front import Setup

INIT = {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
        'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '1'}}}
MCP = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}


@contextlib.asynccontextmanager
async def listening(runtime, **kw):
    port = free_port()
    task = asyncio.create_task(serve(build_front(runtime), port, guard=ConnectionGuard(256, 64), **kw))
    async with httpx.AsyncClient(trust_env=False) as http:
        for _ in range(300):
            if task.done():
                task.result()
            with contextlib.suppress(httpx.TransportError):
                if (await http.get(f'http://127.0.0.1:{port}/readyz')).status_code == 200:
                    break
            await asyncio.sleep(.05)
        else:
            pytest.fail('the data listener did not start')
    try:
        yield port
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.fixture
async def world(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        async with listening(runtime) as port:
            yield setup, port


async def post(port, token, **headers):
    async with httpx.AsyncClient(trust_env=False) as http:
        return await http.post(f'http://127.0.0.1:{port}/mcp', json=INIT,
                               headers={**MCP, 'Authorization': f'Bearer {token}', **headers})


# -- Host and Origin ---------------------------------------------------------------------------------------

@pytest.mark.parametrize('host', ['evil.example', 'evil.example:{port}', '127.1', 'omnilink.example'])
async def test_a_foreign_host_is_refused_with_a_valid_token(world, host):
    setup, port = world
    assert (await post(port, setup.alice, Host=host.format(port=port))).status_code == 421


@pytest.mark.parametrize('path', ['/healthz', '/readyz', '/a2a/mock', '/rest/mock/x'])
async def test_a_foreign_host_gets_nothing_on_the_other_routes(world, path):
    setup, port = world
    async with httpx.AsyncClient(trust_env=False) as http:
        response = await http.get(f'http://127.0.0.1:{port}{path}', headers={'Host': 'evil.example',
                                                                              'Authorization': f'Bearer {setup.alice}'})
    assert response.status_code == 421
    assert 'alive' not in response.text and 'ready' not in response.text


@pytest.mark.parametrize('host', ['127.0.0.1:{port}', 'localhost:{port}', '[::1]:{port}', '127.0.0.1', 'localhost'])
async def test_loopback_names_are_served(world, host):
    setup, port = world
    assert (await post(port, setup.alice, Host=host.format(port=port))).status_code == 200


@pytest.mark.parametrize('origin', ['https://evil.example', 'http://evil.example:{port}', 'null'])
async def test_a_page_on_another_origin_is_refused_with_a_valid_token(world, origin):
    setup, port = world
    assert (await post(port, setup.alice, Origin=origin.format(port=port))).status_code == 403


@pytest.mark.parametrize('origin', ['http://127.0.0.1:{port}', 'http://localhost:3000'])
async def test_a_page_on_a_loopback_origin_is_served(world, origin):
    setup, port = world
    assert (await post(port, setup.alice, Origin=origin.format(port=port))).status_code == 200


async def test_a_rebound_page_is_refused_before_authentication(world):
    """What a rebound page sends: its own name as Host and as Origin, no token."""
    _, port = world
    async with httpx.AsyncClient(trust_env=False) as http:
        for path in ('/healthz', '/mcp'):
            response = await http.get(f'http://127.0.0.1:{port}{path}',
                                      headers={'Host': f'evil.example:{port}', 'Origin': f'http://evil.example:{port}'})
            assert response.status_code == 421


async def test_mcp_clients_are_unaffected(world):
    setup, port = world
    async with client(f'http://127.0.0.1:{port}/mcp', setup.alice) as c:
        assert (await c.call_tool('mock__echo', {'value': 'hi'})).data == 'hi'
    async with client(f'http://localhost:{port}/mcp', setup.alice) as c:
        assert 'mock__echo' in {t.name for t in await c.list_tools()}
