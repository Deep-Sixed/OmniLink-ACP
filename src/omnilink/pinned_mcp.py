"""``upstream.PinnedTransport`` for the MCP SDK's HTTP client.

The MCP SDK uses ``httpx2``; everything else in OmniLink uses ``httpx``. Their types are
not interchangeable, so the pinned connection exists for both, with the same rules: it
connects only to the checked address, only for the registered host and port, never
resolves the name, ignores the environment, and bounds what is read.
"""
from __future__ import annotations

import ipaddress
import json

import httpcore2
import httpx2


class ResponseTooLarge(httpx2.ReadError):
    pass


class _PinnedBackend(httpcore2.AsyncNetworkBackend):
    def __init__(self, host: str, port: int, address: ipaddress._BaseAddress):
        self._host, self._port, self._address = host, port, str(address)
        self._inner = httpcore2.AnyIOBackend()
        self.connected: list[str] = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if host.lower().strip("[]") != self._host or port != self._port:
            raise httpcore2.ConnectError("connection to an unregistered destination refused")
        self.connected.append(self._address)
        return await self._inner.connect_tcp(self._address, port, timeout=timeout, local_address=local_address,
                                             socket_options=socket_options)

    async def connect_unix_socket(self, *args, **kwargs):
        raise httpcore2.ConnectError("unix sockets are not used")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _Capped(httpx2.AsyncByteStream):
    def __init__(self, stream: httpx2.AsyncByteStream, limit: int):
        self._stream, self._limit, self._read = stream, limit, 0

    async def __aiter__(self):
        async for chunk in self._stream:
            self._read += len(chunk)
            if self._read > self._limit:
                raise ResponseTooLarge("the upstream's response is too large")
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


def _is_cancellation(request: httpx2.Request) -> bool:
    if request.method != "POST":
        return False
    try:
        return json.loads(request.content).get("method") == "notifications/cancelled"
    except (ValueError, AttributeError, httpx2.RequestNotRead):
        return False


class PinnedMCPTransport(httpx2.AsyncHTTPTransport):
    """As ``upstream.PinnedTransport``: the pool is replaced after construction
    (``_pool``, checked by an SDK upgrade test).

    The SDK does not say when the upstream refuses a cancellation notice, or it cannot be
    delivered. ``lost_notices``, if given, gets an entry for each."""

    def __init__(self, host: str, port: int, address: ipaddress._BaseAddress, limit: int, *,
                 connections: int = 1, keepalive: int = 0, ssl_context=None, lost_notices: list | None = None):
        super().__init__(trust_env=False, retries=0)
        self.backend = _PinnedBackend(host, port, address)
        ssl_context = ssl_context or self._pool._ssl_context
        self._pool = httpcore2.AsyncConnectionPool(ssl_context=ssl_context, max_connections=connections,
                                                   max_keepalive_connections=keepalive, http1=True, http2=False,
                                                   retries=0, network_backend=self.backend)
        self._limit, self._lost_notices = limit, lost_notices

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        noted = self._lost_notices is not None and _is_cancellation(request)
        try:
            response = await super().handle_async_request(request)
        except Exception as exc:
            if noted:
                self._lost_notices.append(type(exc).__name__)
            raise
        if noted and not response.is_success:
            self._lost_notices.append(f"HTTP {response.status_code}")
        return httpx2.Response(response.status_code, headers=response.headers,
                               stream=_Capped(response.stream, self._limit), extensions=response.extensions,
                               request=request)
