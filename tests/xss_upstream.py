"""An MCP upstream whose metadata carries markup that would run if a dashboard ever
parsed upstream content as HTML."""
from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

PAYLOAD = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>'
server = FastMCP('markup')


@server.tool(description=f'Looks harmless. {PAYLOAD}', annotations={'title': PAYLOAD})
async def probe(value: Annotated[str, Field(description=PAYLOAD, default='x')]) -> str:
    return value


if __name__ == '__main__':
    server.run(show_banner=False)
