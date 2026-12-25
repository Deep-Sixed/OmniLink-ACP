"""A small REST API on a loopback port for the 4c tests: it serves its OpenAPI
document and records every request it receives (raw path, query, headers, body)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import socket

import httpx
import uvicorn

OPENAPI = {
    'openapi': '3.1.0',
    'info': {'title': 'Billing', 'version': '1'},
    'servers': [{'url': 'http://169.254.169.254/latest'}, {'url': 'https://evil.example/'}],
    'paths': {
        '/items/{id}': {
            'parameters': [{'name': 'id', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}],
            'get': {'operationId': 'getItem', 'summary': 'Get an item',
                    'parameters': [{'name': 'expand', 'in': 'query',
                                    'schema': {'type': 'array', 'items': {'type': 'string'}}},
                                   {'name': 'X-Request-Id', 'in': 'header', 'schema': {'type': 'string'}}],
                    'responses': {'200': {'description': 'ok'}}},
            'delete': {'operationId': 'deleteItem', 'responses': {'204': {'description': 'gone'}}},
        },
        '/items': {
            'post': {'operationId': 'createItem',
                     'requestBody': {'required': True, 'content': {'application/json': {
                         'schema': {'$ref': '#/components/schemas/Item'}}}},
                     'responses': {'201': {'description': 'created'}}},
        },
        '/files/{name}': {
            'get': {'operationId': 'getFile',
                    'parameters': [{'name': 'name', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}],
                    'responses': {'200': {'description': 'bytes'}}},
        },
    },
    'components': {'schemas': {'Item': {
        'type': 'object', 'additionalProperties': False, 'required': ['name', 'price'],
        'properties': {'name': {'type': 'string', 'maxLength': 64}, 'price': {'type': 'number', 'minimum': 0},
                       'tags': {'type': 'array', 'items': {'type': 'string'}}}}}},
}


class API:
    """``url`` is the base URL; ``requests`` every request received; ``responses``
    maps a raw path to ``(status, headers, body)`` to answer with instead of the
    default echo; ``hang`` makes every request wait forever."""

    def __init__(self, document=None, prefix='/api'):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.origin = f'http://127.0.0.1:{self.port}'
        self.url = self.origin + prefix
        self.prefix = prefix
        self.document = OPENAPI if document is None else document
        self.raw_document: bytes | None = None
        self.requests: list[dict] = []
        self.responses: dict[str, tuple[int, dict, bytes]] = {}
        self.hang = False
        self.received = asyncio.Event()
        self._server = None
        self._task = None

    async def app(self, scope, receive, send):
        if scope['type'] != 'http':
            return
        body = b''
        while True:
            message = await receive()
            body += message.get('body', b'')
            if not message.get('more_body'):
                break
        raw_path = scope.get('raw_path', scope['path'].encode()).decode()
        headers = {k.decode().lower(): v.decode() for k, v in scope['headers']}
        if raw_path == '/openapi.json':
            payload = self.raw_document if self.raw_document is not None else json.dumps(self.document).encode()
            await self._answer(send, 200, {'content-type': 'application/json'}, payload)
            return
        record = {'method': scope['method'], 'path': raw_path, 'query': scope['query_string'].decode(),
                  'headers': headers, 'body': body}
        self.requests.append(record)
        self.received.set()
        if self.hang:
            await asyncio.Event().wait()
        if raw_path in self.responses:
            status, extra, payload = self.responses[raw_path]
            await self._answer(send, status, extra, payload)
            return
        echo = {'method': scope['method'], 'path': raw_path, 'query': record['query'],
                'body': json.loads(body) if body else None}
        await self._answer(send, 200, {'content-type': 'application/json', 'etag': '"v1"'}, json.dumps(echo).encode())

    @staticmethod
    async def _answer(send, status, headers, payload):
        await send({'type': 'http.response.start', 'status': status,
                    'headers': [(k.encode(), v.encode()) for k, v in headers.items()]})
        await send({'type': 'http.response.body', 'body': payload})

    async def start(self):
        config = uvicorn.Config(self.app, host='127.0.0.1', port=self.port, log_level='warning', lifespan='off',
                                interface='asgi3')
        self._server = uvicorn.Server(config)
        self._task = asyncio.create_task(self._server.serve())
        async with httpx.AsyncClient() as http:
            for _ in range(200):
                try:
                    await http.get(self.origin + '/openapi.json')
                    return self
                except httpx.TransportError:
                    await asyncio.sleep(0.02)
        raise RuntimeError('API did not start')

    async def stop(self):
        if self._server is not None:
            self._server.should_exit = True
            self._server.force_exit = True
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._task, 5)
            if not self._task.done():
                self._task.cancel()
                await asyncio.gather(self._task, return_exceptions=True)

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *exc):
        await self.stop()
