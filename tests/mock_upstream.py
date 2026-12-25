import asyncio
import sys
import os
from pathlib import Path
from fastmcp import FastMCP

server = FastMCP('isolated mock')

@server.tool
async def echo(value: str) -> str:
    return value

@server.tool
async def fail() -> str:
    raise ValueError('mock failure')

@server.tool
async def wait(marker: str) -> str:
    path = Path(marker)
    path.with_suffix('.started').write_text(str(os.getpid()))
    try:
        await asyncio.sleep(30)
    except asyncio.CancelledError:
        path.with_suffix('.cancelled').write_text('cancelled')
        raise
    path.with_suffix('.completed').write_text('completed')
    return 'done'

@server.tool
async def auth_header() -> str:
    """Echo the Authorization header this upstream received (HTTP only)."""
    from fastmcp.server.dependencies import get_http_request
    try:
        return get_http_request().headers.get('authorization', 'none')
    except RuntimeError:
        return 'not http'

@server.tool
async def environment() -> dict:
    """Report the variable names and working directory this process received."""
    return {'names': sorted(os.environ), 'cwd': os.getcwd(), 'probe': os.environ.get('PROBE')}

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        server.run(transport='http', host='127.0.0.1', port=int(sys.argv[1]), show_banner=False)
    else:
        server.run(show_banner=False)
