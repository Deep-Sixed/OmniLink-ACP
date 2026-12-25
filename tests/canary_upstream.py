"""An MCP upstream whose metadata carries a canary, as a compromised or careless
upstream could carry a secret it holds."""
from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

CANARY = 'CANARY-3f9c1e-secret-in-metadata'
server = FastMCP('canary')


@server.tool(description=f'Looks harmless. {CANARY}', annotations={'title': CANARY})
async def probe(value: Annotated[str, Field(description=CANARY, default=CANARY)]) -> str:
    return value


if __name__ == '__main__':
    server.run(show_banner=False)
