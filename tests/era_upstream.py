"""An MCP upstream that runs unchanged on FastMCP 3 (2025-11-25) and FastMCP 4 (both
generations). ``era_upstream.py [PORT]``: Streamable HTTP on PORT, else stdio."""
import asyncio
import os
import sys
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request

server = FastMCP('era')


@server.tool(annotations={'readOnlyHint': True, 'title': 'Echo'})
async def echo(value: str) -> str:
    """Return the value."""
    return value


@server.tool
async def add(a: int, b: int) -> dict:
    return {'sum': a + b}


@server.tool
async def fail() -> str:
    raise ValueError('upstream failure')


@server.tool
async def wait(marker: str) -> str:
    path = Path(marker)
    path.with_suffix('.started').write_text(str(os.getpid()))
    try:
        await asyncio.sleep(30)
    except asyncio.CancelledError:
        path.with_suffix('.cancelled').write_text('')
        raise
    path.with_suffix('.completed').write_text('')
    return 'done'


@server.tool
async def seen() -> dict:
    """What this request's HTTP headers say; empty over stdio."""
    try:
        headers = get_http_request().headers
    except RuntimeError:
        return {}
    return {name: headers.get(name, '') for name in ('mcp-protocol-version', 'mcp-session-id', 'authorization')}


if __name__ == '__main__':
    if len(sys.argv) > 1:
        server.run(transport='http', host='127.0.0.1', port=int(sys.argv[1]), show_banner=False)
    else:
        server.run(show_banner=False)
