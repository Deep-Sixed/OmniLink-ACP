"""OmniLink Vault, phase 5c.3: the vault as MCP tools.

The secrets API's operations (5c.1) as tools on OmniLink's MCP front, for agents
without a shell, through the same service: the same grants, the principal's own
backend identity, the same hourly limits (one shared count), suspension, the kill
switch and the audit (``vault_interface`` ``mcp`` or ``mcp-public``).

- **Listed only** to a principal with a backend identity, not suspended, with a grant
  usable on its route; to nobody while no vault is configured.
- **The public route.** A caller authenticated by OAuth (the cloud agents: ChatGPT,
  Claude) uses only grants the owner enabled for the public route
  (``vault-grant --public-route``): per principal and per prefix, off by default.
  Static tokens (local agents, on loopback or the private network) use their grants
  as the secrets API does.
- **Results.** ``omnilink_vault_get`` returns the value and nothing else. Errors say
  what failed, never a value.
- The credential is checked again before a result is released, as for every tool.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from fastmcp.exceptions import ToolError
from fastmcp.tools.tool import Tool, ToolResult
from mcp.types import TextContent, ToolAnnotations
from pydantic import PrivateAttr

from . import secrets_api, vault
from .secrets_api import _INTERFACE, _ROUTE, SecretsError

NAME = {"type": "string", "maxLength": 600,
        "description": "A full path, secret/<project>/<path>#<field> (field defaults to token), or a name "
                       "from the owner's name map"}
TOOLS: dict[str, tuple[str, dict, bool]] = {
    "omnilink_vault_status": (
        "Whether each named secret field is present and non-empty. OmniLink checks the backend data endpoint "
        "internally (required by KV v2 for field-level presence) and discards the value without returning, "
        "logging, or auditing it. approval_required: held for the owner; ask again after it is approved.",
        {"type": "object", "additionalProperties": False, "required": ["names"],
         "properties": {"names": {"type": "array", "items": NAME, "minItems": 1, "maxItems": 25}}}, True),
    "omnilink_vault_get": (
        "Read one secret you are granted. The result is the value and nothing else; it enters this "
        "conversation, so read only what the task needs.",
        {"type": "object", "additionalProperties": False, "required": ["name"], "properties": {"name": NAME}}, True),
    "omnilink_vault_list": (
        "The paths below a prefix (secret/<project>/[<path>/]) you may list. No values.",
        {"type": "object", "additionalProperties": False, "required": ["prefix"],
         "properties": {"prefix": {"type": "string", "maxLength": 600}}}, True),
    "omnilink_vault_meta": (
        "A secret's versions and times. Never the value.",
        {"type": "object", "additionalProperties": False, "required": ["name"], "properties": {"name": NAME}}, True),
    "omnilink_vault_set": (
        "Write a new version of a secret you may write, check-and-set: cas is the version you saw "
        "(omnilink_vault_meta), or 0 to create.",
        {"type": "object", "additionalProperties": False, "required": ["name", "value", "cas"],
         "properties": {"name": NAME, "value": {"type": "string", "maxLength": 8192},
                        "cas": {"type": "integer", "minimum": 0}}}, False),
    "omnilink_vault_delete": (
        "Soft-delete the current version of a secret you may delete (the owner can recover it).",
        {"type": "object", "additionalProperties": False, "required": ["name"], "properties": {"name": NAME}}, False),
}
MESSAGES = {
    "missing": "The secret does not exist", "not_allowed": "Not allowed", "not_mapped": "Not allowed",
    "invalid": "Invalid name or value", "rate_limited": "The hourly limit is reached",
    "suspended": "Vault access is suspended",
    "approval_required": "Held for the owner's approval; retry after it is approved",
    "cas_mismatch": "The secret changed since that version; read its metadata and try again",
    "sealed": "The vault is sealed; retry later", "unavailable": "The vault is unavailable; retry later",
    "not_read": "Not read: another name was refused",
}


def _route(claims: dict) -> tuple[str, str]:
    return ("public", "mcp-public") if claims.get("credential") == "oauth" else ("private", "mcp")


class VaultTool(Tool):
    _runtime: Any = PrivateAttr()

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        from .front import NOT_PERMITTED, NOT_READY, _caller, credential_current
        runtime = self._runtime
        if not runtime.state.ready:
            raise ToolError(NOT_READY)
        caller = _caller()
        if caller is None or vault.current() is None:
            raise ToolError(NOT_PERMITTED)
        principal, claims = caller
        route, interface = _route(claims)
        _ROUTE.set(route)
        _INTERFACE.set(interface)

        def still() -> bool:
            with runtime.store.snapshot() as conn:
                return credential_current(conn, principal, claims)

        if not await asyncio.to_thread(still):
            raise ToolError(NOT_PERMITTED)
        secrets = secrets_api.shared(runtime)
        text: str
        structured: Any = None
        try:
            if self.name == "omnilink_vault_status":
                names = await secrets.read(principal, arguments.get("names"), values=False)
                # Else not_allowed (unmapped and ungranted names alike).
                shown = {"ok": "present", "missing": "missing", "invalid": "invalid",
                         "approval_required": "approval_required", "unavailable": "unavailable"}
                structured = {"names": {n: shown.get(e["outcome"], "not_allowed") for n, e in names.items()}}
                text = json.dumps(structured, sort_keys=True)
            elif self.name == "omnilink_vault_get":
                names = await secrets.read(principal, [arguments.get("name")], values=True)
                (entry,) = names.values()
                if entry["outcome"] != "ok":
                    raise SecretsError(entry["outcome"])
                text = entry["value"]                       # the value and nothing else
            elif self.name == "omnilink_vault_list":
                structured = {"names": await secrets.list(principal, arguments.get("prefix"))}
                text = json.dumps(structured)
            elif self.name == "omnilink_vault_meta":
                structured = await secrets.meta(principal, arguments.get("name"))
                text = json.dumps(structured, sort_keys=True)
            elif self.name == "omnilink_vault_set":
                structured = await secrets.write(principal, arguments.get("name"), arguments.get("value"),
                                                 arguments.get("cas"))
                text = json.dumps(structured, sort_keys=True)
            else:
                structured = await secrets.delete(principal, arguments.get("name"))
                text = json.dumps(structured, sort_keys=True)
        except SecretsError as exc:
            raise ToolError(MESSAGES.get(exc.outcome, "Not allowed")) from None
        if not runtime.state.ready or not await asyncio.to_thread(still):
            raise ToolError(NOT_PERMITTED)
        return ToolResult(content=[TextContent(type="text", text=text)], structured_content=structured)


def vault_tools(runtime: Any) -> dict[str, VaultTool]:
    tools = {}
    for name, (description, schema, read_only) in TOOLS.items():
        tool = VaultTool(name=name, description=description, parameters=schema,
                         annotations=ToolAnnotations(readOnlyHint=read_only, destructiveHint=name.endswith("delete"),
                                                     openWorldHint=False))
        tool._runtime = runtime
        tools[name] = tool
    return tools


def offered_to(runtime: Any, principal: str, claims: dict) -> bool:
    """Whether the vault tools are listed to this caller now (see the module)."""
    if vault.current() is None:
        return False
    _ROUTE.set(_route(claims)[0])
    return secrets_api.shared(runtime).offered(principal)
