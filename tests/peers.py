"""Real MCP peers of another generation, for the cross-version tests.

OmniLink and this test environment use version 2 of the MCP SDK, which speaks
2026-07-28 and the versions before it. A peer of the earlier generation runs FastMCP 3 on
version 1 of the SDK, which knows nothing later than 2025-11-25, in an environment of its
own (``tests/contextbridge-requirements.txt``) and always as another process.

``OMNILINK_LEGACY_PYTHON`` names that environment's interpreter.
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import itertools
import json
import os
import subprocess
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

LEGACY_PYTHON = os.environ.get('OMNILINK_LEGACY_PYTHON', '')


@functools.cache
def legacy_has(module: str) -> bool:
    if not LEGACY_PYTHON:
        return False
    try:
        return subprocess.run([LEGACY_PYTHON, '-c', f'import {module}'], capture_output=True,
                              timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


needs_legacy = pytest.mark.skipif(
    not legacy_has('fastmcp') and os.environ.get('OMNILINK_REQUIRE_LEGACY') != '1',
    reason='a FastMCP 3 environment is needed (tests/contextbridge-requirements.txt, '
           'OMNILINK_LEGACY_PYTHON; OMNILINK_REQUIRE_LEGACY=1 makes this a failure)')


class LegacyClient:
    """A FastMCP 3 client in its own process (``legacy_client.py``)."""

    def __init__(self, url: str, token: str):
        self.url, self.token = url, token
        self.answers: dict[int, asyncio.Future] = {}
        self.ids = itertools.count(1)

    async def __aenter__(self):
        self.process = await asyncio.create_subprocess_exec(
            LEGACY_PYTHON, str(Path(__file__).with_name('legacy_client.py')), self.url,
            env={**os.environ, 'LEGACY_CLIENT_TOKEN': self.token}, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, limit=1 << 24)
        async with asyncio.timeout(30):
            self.info = json.loads(await self.process.stdout.readline())
        self.reader = asyncio.create_task(self._read())
        return self

    async def _read(self):
        while line := await self.process.stdout.readline():
            answer = json.loads(line)
            self.answers.pop(answer['id']).set_result(answer)

    async def _ask(self, **command) -> dict:
        ident = next(self.ids)
        self.answers[ident] = future = asyncio.get_running_loop().create_future()
        self.process.stdin.write(json.dumps({'id': ident, **command}).encode() + b'\n')
        try:
            async with asyncio.timeout(60):
                return await future
        except asyncio.CancelledError:
            self.answers[ident] = asyncio.get_running_loop().create_future()
            self.process.stdin.write(json.dumps({'id': 0, 'op': 'cancel', 'target': ident}).encode() + b'\n')
            raise

    async def tools(self) -> list[dict]:
        answer = await self._ask(op='tools')
        if 'refused' in answer:
            raise PeerRefused(answer['refused'])
        return answer['tools']

    async def call(self, name: str, arguments: dict) -> dict:
        answer = await self._ask(op='call', name=name, arguments=arguments)
        if 'refused' in answer:
            raise PeerRefused(answer['refused'])
        return answer['result']

    async def __aexit__(self, *exc):
        self.process.stdin.close()
        try:
            async with asyncio.timeout(15):
                await self.process.wait()
        except TimeoutError:
            self.process.kill()
            await self.process.wait()
        self.reader.cancel()
        await asyncio.gather(self.reader, return_exceptions=True)


class PeerRefused(Exception):
    """The request failed as a whole: a transport or protocol error, not a tool's error."""


class ModernClient:
    """A client that speaks only 2026-07-28, with ``LegacyClient``'s interface."""

    def __init__(self, url: str, token: str):
        self.client = Client(StreamableHttpTransport(url, auth=token), mode='2026-07-28')

    async def __aenter__(self):
        await self.client.__aenter__()
        self.info = {'version': self.client.protocol_version}
        return self

    async def __aexit__(self, *exc):
        with contextlib.suppress(Exception):
            await self.client.__aexit__(None, None, None)

    async def tools(self) -> list[dict]:
        try:
            return [t.model_dump(mode='json', by_alias=True, exclude_none=True) for t in await self.client.list_tools()]
        except Exception as exc:
            raise PeerRefused(str(exc)) from exc

    async def call(self, name: str, arguments: dict) -> dict:
        try:
            result = await self.client.call_tool_mcp(name, arguments)
        except Exception as exc:
            raise PeerRefused(str(exc)) from exc
        return {'text': ''.join(getattr(b, 'text', '') for b in result.content),
                'structured': result.structured_content, 'error': bool(result.is_error)}


CLIENTS = {'2025-11-25': LegacyClient, '2026-07-28': ModernClient}
