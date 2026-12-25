"""An MCP stdio upstream with many realistic tools (5b tests and benchmark).

``MANY_TOOLS`` sets how many (default 10). Each tool has a multi-sentence
description and parameters with descriptions, titles and examples, like real
servers; ``echo_<n>`` returns its arguments."""
import os
from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

TOPICS = ["invoices", "customers", "orders", "shipments", "tickets", "documents", "calendars", "reports",
          "repositories", "deployments"]
server = FastMCP("many")


def make(n: int):
    topic = TOPICS[n % len(TOPICS)]

    def tool(query: Annotated[str, Field(description=f"Free-text search over {topic}; matches titles, bodies and "
                                                     "tags. Quote phrases for an exact match.",
                                         title="Query", examples=[f"overdue {topic}", "status:open"])],
             limit: Annotated[int, Field(description="How many results to return, newest first.", title="Limit",
                                         ge=1, le=100, examples=[10])] = 10) -> dict:
        return {"tool": n, "query": query, "limit": limit}

    tool.__name__ = f"search_{topic}_{n}"
    tool.__doc__ = (f"Search {topic} (collection {n}) and return matching records with their identifiers, "
                    f"titles and timestamps. Results are sorted newest first and paginated; use the limit to "
                    f"bound the response. Requires read access to {topic}. Returns an empty list when nothing "
                    f"matches.")
    return tool


for i in range(int(os.environ.get("MANY_TOOLS", "10"))):
    server.tool(make(i))

if __name__ == "__main__":
    server.run(show_banner=False)
