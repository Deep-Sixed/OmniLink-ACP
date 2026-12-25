"""An MCP upstream with a tool whose exposed name MCP clients cannot carry."""
from fastmcp import FastMCP

server = FastMCP('long names')


@server.tool(name='t' * 70)
async def long_name() -> str:
    return 'unreachable'


if __name__ == '__main__':
    server.run(show_banner=False)
