"""Deny-by-default routing with per-client grants; no persistent registry yet."""
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AuthProvider
from fastmcp.server.dependencies import get_access_token
from fastmcp.tools import Tool
from fastmcp.tools.tool import ToolResult
from pydantic import PrivateAttr

from .capabilities import NAMESPACE, capability_id
from .transports import Transport


class Policy(Protocol):
    def allows(self, client_id: str | None, capability: str) -> bool: ...


@dataclass
class Grants:
    """Static per-client grants: client ID to the capability IDs it may use."""
    clients: dict[str, set[str]] = field(default_factory=dict)

    def allows(self, client_id: str | None, capability: str) -> bool:
        return client_id is not None and capability in self.clients.get(client_id, set())


@dataclass(frozen=True)
class Upstream:
    namespace: str
    transport: Transport


def _caller() -> str | None:
    token = get_access_token()
    return token.client_id if token is not None else None


class RoutedTool(Tool):
    _transport: Transport = PrivateAttr()
    _original: str = PrivateAttr()
    _capability: str = PrivateAttr()
    _policy: Policy = PrivateAttr()

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        # Checked here as well as in listing: FastMCP skips component auth checks
        # on some transports, and a hidden tool may still be called by name.
        if not self._policy.allows(_caller(), self._capability):
            raise ToolError("Tool is not permitted")
        try:
            result = await self._transport.invoke(self._original, arguments)
        except Exception as exc:
            raise ToolError("Upstream invocation failed") from exc
        if result.isError:
            raise ToolError("Upstream returned a tool error")
        return ToolResult(content=result.content, structured_content=result.structuredContent)


async def build_gateway(upstreams: list[Upstream], policy: Policy | None = None,
                        auth: AuthProvider | None = None) -> FastMCP:
    policy = policy if policy is not None else Grants()
    namespaces = [u.namespace for u in upstreams]
    if len(namespaces) != len(set(namespaces)):
        raise ValueError("Duplicate namespace")
    if any(not NAMESPACE.fullmatch(n) for n in namespaces):
        raise ValueError("Invalid namespace")
    gateway = FastMCP("OmniLink", auth=auth)
    seen: set[str] = set()
    for upstream in upstreams:
        for tool in await upstream.transport.discover():
            name = f"{upstream.namespace}__{tool.name}"
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) or name in seen:
                raise ValueError("Invalid or colliding tool name")
            seen.add(name)
            # The exposed MCP name is a display mapping; policy keys on the
            # protocol-qualified ID built from the registered parts.
            capability = capability_id("mcp", upstream.namespace, tool.name)
            routed = RoutedTool(
                name=name, description=tool.description,
                parameters=tool.inputSchema, output_schema=tool.outputSchema,
                annotations=tool.annotations,
                auth=lambda ctx, c=capability: policy.allows(
                    ctx.token.client_id if ctx.token is not None else None, c))
            routed._transport = upstream.transport
            routed._original = tool.name
            routed._capability = capability
            routed._policy = policy
            gateway.add_tool(routed)
    return gateway
