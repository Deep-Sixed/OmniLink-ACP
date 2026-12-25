"""The optional MCP-to-A2A facade (4b-2): A2A agents as four generic MCP tools.

For MCP clients without native A2A support. It is an adapter over the same routing
and policy layer as the A2A front end, so authorization, ownership and audit behave
identically; it adds no credential and no application-specific schema (the Nexus
facade's per-agent tools are not inherited). Off unless the operator enables it
(``--a2a-facade``).

- ``a2a_list_agents``: the agents the caller holds agent-level authority over, with
  their skills;
- ``a2a_send_message``: a text message to an agent (``agent`` is its namespace), or
  to one of the caller's tasks with ``task_id``;
- ``a2a_get_task`` and ``a2a_cancel_task``: the caller's own tasks only.

The tools are listed only to a caller with at least one agent's authority. Every
call is authorized by the ledger as the MCP caller, with the caller's credential
re-checked at the send boundary and before the result is released, exactly as for
the A2A front end. Results are JSON: the task's ID, state, status text and the text
of its artifacts (untrusted agent output).
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from fastmcp.exceptions import ToolError
from fastmcp.tools import Tool
from fastmcp.tools.tool import ToolResult
from mcp.types import TextContent
from pydantic import PrivateAttr

from .capabilities import NAMESPACE, agent_id, parse_agent_id
from .core.adapter import ContractError
from .core.dispatch import Denied
from .core.registry import CURRENT_CAPABILITIES

NOT_PERMITTED = "Task or agent not found, or not permitted"

TOOLS = {
    "a2a_list_agents": ("List the A2A agents you may send tasks to, with their skills.",
                        {"type": "object", "properties": {}, "additionalProperties": False}),
    "a2a_send_message": ("Send a text message to an A2A agent, starting a task (or continuing one of yours "
                         "with task_id). Returns the task.",
                         {"type": "object", "additionalProperties": False, "required": ["agent", "text"],
                          "properties": {"agent": {"type": "string", "maxLength": 24},
                                         "text": {"type": "string", "maxLength": 1 << 20},
                                         "task_id": {"type": "string", "maxLength": 64}}}),
    "a2a_get_task": ("Get one of your A2A tasks.",
                     {"type": "object", "additionalProperties": False, "required": ["task_id"],
                      "properties": {"task_id": {"type": "string", "maxLength": 64}}}),
    "a2a_cancel_task": ("Cancel one of your A2A tasks. The task is reported cancelled only if the agent "
                        "confirms it.",
                        {"type": "object", "additionalProperties": False, "required": ["task_id"],
                         "properties": {"task_id": {"type": "string", "maxLength": 64}}}),
}


def _texts(view) -> list[str]:
    if not view.artifact_json:
        return []
    data = json.loads(view.artifact_json)
    parts = [p for a in data.get("artifacts", []) for p in a.get("parts", [])]
    parts += data.get("artifact", {}).get("parts", [])
    parts += data.get("message", {}).get("parts", [])
    return [p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]


def _task(view) -> dict:
    namespace = parse_agent_id(view.capability_id)
    return {"task_id": view.id, "agent": namespace, "state": str(view.state), "cancel_state": view.cancel_state,
            "status": view.status.message if view.status is not None else None, "texts": _texts(view)}


def agents_for(runtime: Any, principal: str) -> list[dict]:
    rows = runtime.store.query("SELECT namespace FROM upstreams WHERE protocol = 'a2a' AND state = 'active'"
                               " AND enabled = 1 ORDER BY namespace")
    out = []
    for row in rows:
        if not runtime.evaluator.decide(principal, agent_id(row["namespace"])).allowed:
            continue
        skills = [r["name"] for r in runtime.store.query(
            CURRENT_CAPABILITIES + " AND u.namespace = ? ORDER BY c.capability_id", (row["namespace"],))]
        out.append({"agent": row["namespace"], "skills": skills})
    return out


class FacadeTool(Tool):
    _runtime: Any = PrivateAttr()

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        from .front import NOT_READY, _caller, credential_current
        runtime = self._runtime
        if not runtime.state.ready:
            raise ToolError(NOT_READY)
        caller = _caller()
        if caller is None:
            raise ToolError(NOT_PERMITTED)
        principal, claims = caller

        def check(conn):
            return None if credential_current(conn, principal, claims) else "credential changed"

        def still() -> bool:
            with runtime.store.snapshot() as conn:
                return credential_current(conn, principal, claims)

        ledger = runtime.ledger
        try:
            if self.name == "a2a_list_agents":
                result: Any = {"agents": await asyncio.to_thread(agents_for, runtime, principal)}
            elif self.name == "a2a_send_message":
                agent = arguments.get("agent")
                if not isinstance(agent, str) or not NAMESPACE.fullmatch(agent):
                    raise ToolError(NOT_PERMITTED)
                message = {"parts": [{"text": arguments["text"]}]}
                if arguments.get("task_id"):
                    view = await ledger.get(principal, arguments["task_id"], refresh=False)
                    if view.capability_id != agent_id(agent):
                        raise ToolError(NOT_PERMITTED)
                    view = await ledger.continue_task(principal, arguments["task_id"], message, check=check)
                else:
                    view = await ledger.send(principal, agent_id(agent), message, check=check)
                result = _task(view)
            elif self.name == "a2a_get_task":
                view = await ledger.get(principal, arguments["task_id"])
                if parse_agent_id(view.capability_id) is None:
                    raise ToolError(NOT_PERMITTED)
                result = _task(view)
            else:
                view = await ledger.get(principal, arguments["task_id"], refresh=False)
                if parse_agent_id(view.capability_id) is None:
                    raise ToolError(NOT_PERMITTED)
                result = _task(await ledger.cancel(principal, arguments["task_id"]))
        except (Denied, ContractError, KeyError) as exc:
            raise ToolError(NOT_PERMITTED) from exc
        if not runtime.state.ready or not await asyncio.to_thread(still):
            raise ToolError(NOT_PERMITTED)
        text = json.dumps(result, sort_keys=True)
        return ToolResult(content=[TextContent(type="text", text=text)], structured_content=result)


def facade_tools(runtime: Any) -> dict[str, FacadeTool]:
    tools = {}
    for name, (description, schema) in TOOLS.items():
        tool = FacadeTool(name=name, description=description, parameters=schema)
        tool._runtime = runtime
        tools[name] = tool
    return tools


def offered_to(runtime: Any, principal: str) -> bool:
    """Whether the facade is listed to this caller: at least one agent it may use."""
    return bool(agents_for(runtime, principal))
