"""A FastMCP 3 client driven over its standard input (``peers.LegacyClient``). It runs with
``OMNILINK_LEGACY_PYTHON``: one JSON command per line in, one JSON answer per line out."""
import asyncio
import json
import os
import sys

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from mcp.types import CancelledNotification, CancelledNotificationParams, ClientNotification


async def main(url):
    running, requests = {}, {}
    async with Client(StreamableHttpTransport(url, auth=os.environ['LEGACY_CLIENT_TOKEN'])) as client:
        def write(value):
            print(json.dumps(value), flush=True)

        async def carry_out(command):
            try:
                if command['op'] == 'tools':
                    answer = {'tools': [t.model_dump(mode='json', by_alias=True, exclude_none=True)
                                        for t in await client.list_tools()]}
                else:
                    # This SDK tells the server of a cancellation only if asked to, by ID.
                    requests[command['id']] = client.session._request_id
                    result = await client.call_tool_mcp(command['name'], command['arguments'])
                    answer = {'result': {'text': ''.join(getattr(b, 'text', '') for b in result.content),
                                         'structured': result.structuredContent, 'error': bool(result.isError)}}
            except asyncio.CancelledError:
                answer = {'refused': 'cancelled'}
            except Exception as exc:
                answer = {'refused': f'{type(exc).__name__}: {exc}'}
            write({'id': command['id'], **answer})

        write({'version': client.initialize_result.protocolVersion})
        reader = asyncio.StreamReader(limit=1 << 24)
        await asyncio.get_running_loop().connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
        while line := await reader.readline():
            command = json.loads(line)
            if command['op'] == 'cancel':
                await client.session.send_notification(ClientNotification(CancelledNotification(
                    params=CancelledNotificationParams(requestId=requests[command['target']]))))
            else:
                running[command['id']] = asyncio.create_task(carry_out(command))


asyncio.run(main(sys.argv[1]))
