"""A call refused by bounded admission (too many calls in flight) tells the
client the gateway is busy and to retry, rather than that it is not permitted."""
import asyncio
import contextlib
import json

import grpc
import pytest

from omnilink.core.adapter import Limits
from omnilink.core.dispatch import CAPACITY, Denied
from omnilink.front import BUSY, NOT_PERMITTED, build_front

from conftest import client, serve
from test_front import Setup, until

import test_grpc_front
import test_rest_front


def test_only_the_capacity_reason_is_busy():
    assert Denied(CAPACITY).busy
    assert not Denied('denied by guardrail g').busy and not Denied('no grant').busy


async def test_mcp_says_busy_when_the_principal_is_at_its_limit(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config(allow_alice=('mcp:mock/echo', 'mcp:mock/wait')))
    limits = Limits(max_in_flight=8, max_in_flight_per_principal=1, abandon_grace=5.0)
    async with setup.runtime(limits=limits) as runtime:
        async with serve(build_front(runtime)) as url:
            marker = tmp_path / 'slow'
            async with client(url, setup.alice) as holder:
                slow = asyncio.create_task(holder.call_tool('mock__wait', {'marker': str(marker)}))
                await until(lambda: marker.with_suffix('.started').exists())
                async with client(url, setup.alice) as second:
                    result = await second.call_tool('mock__echo', {'value': 'x'}, raise_on_error=False)
                    assert result.is_error and json.loads(result.content[0].text) == {
                        'error': {'code': 'GATEWAY_BUSY', 'message': BUSY}}
                    assert NOT_PERMITTED not in result.content[0].text
                slow.cancel()
                with contextlib.suppress(BaseException):
                    await slow


async def refuse(*args, **kwargs):
    raise Denied(CAPACITY)


async def test_rest_says_busy_with_503_and_retry_after(tmp_path, monkeypatch):
    async with test_rest_front.world(tmp_path) as w:
        monkeypatch.setattr(w.runtime.dispatcher, 'call', refuse)
        async with w.http() as http:
            response = await http.get('/items/7')
        assert response.status_code == 503 and response.headers['retry-after'] == '1'
        assert 'busy' in response.json()['error']


async def test_grpc_says_resource_exhausted(tmp_path, monkeypatch):
    GetItemRequest = test_grpc_front.GetItemRequest
    async with test_grpc_front.world(tmp_path) as w:
        monkeypatch.setattr(w.runtime.dispatcher, 'call', refuse)
        with pytest.raises(grpc.aio.AioRpcError) as raised:
            await w.unary('GetItem', GetItemRequest(item_id='a1', count=1))
        assert raised.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
        assert 'busy' in raised.value.details()
