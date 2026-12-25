"""Phase 5c-1: pinned resolution for MCP over HTTP and A2A (REST and gRPC are
covered in test_rest and test_grpc).

A host name resolves to loopback once, and to the metadata address on every later
lookup; a pinned client makes exactly one lookup per discovery or call and connects
to the checked address, so the call works and never reaches the second answer."""
import socket

import pytest

from omnilink import upstream
from omnilink.transports import HTTPAdapter

from test_upstream import http_upstream  # noqa: F401  (fixture)


def rebinding(monkeypatch, host):
    answers = []
    real = upstream.anyio.getaddrinfo

    async def resolve(name, port, *args, **kwargs):
        if name == host:
            answers.append(name)
            address = '127.0.0.1' if len(answers) == 1 else '169.254.169.254'
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, port))]
        return await real(name, port, *args, **kwargs)

    monkeypatch.setattr(upstream.anyio, 'getaddrinfo', resolve)
    return answers


async def test_mcp_over_http_connects_only_to_the_checked_address(http_upstream, monkeypatch):  # noqa: F811
    url = http_upstream.replace('127.0.0.1', 'mcp.test')
    adapter = HTTPAdapter(url, allow_private=('127.0.0.1',))
    for _ in range(2):
        answers = rebinding(monkeypatch, 'mcp.test')
        tools = await adapter.discover()
        assert tools and answers == ['mcp.test']                     # one lookup per session
        answers.clear()
        result = await adapter.invoke('echo', {'value': 'pinned'})
        assert 'pinned' in result.content[0].text and answers == ['mcp.test']


async def test_mcp_over_http_refuses_a_session_without_its_check():
    from omnilink.transports import _checked_address
    from omnilink.upstream import UpstreamError
    _checked_address.set(None)
    with pytest.raises(UpstreamError, match='destination check'):
        HTTPAdapter('http://127.0.0.1:9/mcp', allow_private=('127.0.0.1',)).client()


async def test_a2a_connects_only_to_the_checked_address(tmp_path, monkeypatch):
    from omnilink.a2a_backend import A2AAdapter, parse_agent
    from omnilink.config_sync import target_of
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store
    from a2a_agent import Agent
    async with Agent() as agent:
        store = Store(tmp_path / 'a.db')
        try:
            reg = Registry(store)
            url = agent.url.replace('127.0.0.1', 'agent.test')
            ns, destination, ref, flags = parse_agent({'namespace': 'helper', 'url': url, 'allow_private': ['127.0.0.1']})
            target = target_of(reg.get_upstream(reg.register_upstream(ns, 'a2a', destination, ref, flags)))
            answers = rebinding(monkeypatch, 'agent.test')
            descriptors = await A2AAdapter().discover(target)
            assert descriptors and answers == ['agent.test']
            assert agent.headers[-1]['host'] == f'agent.test:{agent.port}'
        finally:
            store.close()
