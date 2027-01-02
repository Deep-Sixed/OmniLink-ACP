"""The MCP front end on the protocol-neutral core (3a-3b).

Clients still speak MCP to OmniLink exactly as in Phase 2b: the same loopback HTTP
endpoint, the same bearer tokens, the same ``<namespace>__<tool>`` names. What is
behind it changed. Every decision is now the core's:

- **Authentication** looks the token's hash up in the registry's principals, so a
  disabled, expired or mid-rotation principal is refused.
- **Discovery** lists exactly what the evaluator would allow this caller
  (``Evaluator.visible``), from the current catalogues.
- **Invocation** goes through the dispatcher: one audited authorization, input
  validation, the confirm-at-send boundary, deadlines, cancellation and output
  validation.

All three refuse every client while the configuration sync is not ready
(``SyncState``): before the first sync succeeds, and after any sync fails or the
file becomes unreadable or invalid. The bearer token is verified on every HTTP
request, so this applies to sessions that were already authenticated as well.

**The send boundary.** Readiness and the caller's credential are checked again
inside the dispatcher's final audited authorization (``confirm``), so a request
that was authenticated before the configuration broke, or before its client's
token was rotated, never reaches the upstream: the token hash the request was
authenticated with must still be the principal's. A call already handed to the
upstream is not recalled; its result is returned.

**Names.** A capability is exposed as ``<namespace>__<tool>``. Namespaces cannot
contain ``_``, so the mapping is injective; it is still checked, and a collision
hides every tool (fail closed). A capability whose name MCP clients cannot carry
is not exposed; the runtime refuses to start if any exists, as Phase 2b did.

**Errors.** A refused or failed call is an MCP tool error whose text is a JSON
envelope, ``{"error": {"code": ..., "message": ...}}``, chosen from a fixed table
(``ERROR_CODES``): the code says what happened and whether the request reached the
upstream, so an agent can recover. The message is OmniLink's own fixed text, except
that ``UPSTREAM_TOOL_ERROR`` carries the upstream tool's own text, after the
post-invoke guardrails, where the upstream's settings allow it (by default only an
upstream given no credential; see ``mcp_backend``).
Internal reasons are never passed on; they stay in the audit log.

**The listener** (``serve``) answers only requests that name it by a loopback name
(``127.0.0.1``, ``localhost`` or ``::1``, any port) and, from a browser, only pages
on a loopback origin or its own: a page at another name that DNS rebinding points at
this machine gets nothing, not even ``/healthz``. It runs under the process's
connection admission (``listeners.ConnectionGuard``). It serves the MCP versions with
sessions (up to 2025-11-25) and without them (2026-07-28); both are limited per
principal, and idle sessions end (``sessions.SessionLimits``).
"""
from __future__ import annotations

import asyncio
import collections
import json
import logging
import re
import time
import uuid
from typing import Any

from fastmcp import FastMCP
from fastmcp.exceptions import NotFoundError, ToolError
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware
from fastmcp.server.providers import Provider
from fastmcp.tools import Tool, ToolResult
from mcp.types import ContentBlock, TextContent, ToolAnnotations
from pydantic import PrivateAttr, TypeAdapter

from .auth import MIN_TOKEN_LENGTH, hash_token
from .capabilities import NAMESPACE, CapabilityError, parse_capability
from .config_sync import SyncState
from .core.adapter import Status
from .core.audit import AuditUnavailable
from .core.dispatch import Denied, Dispatcher
from .core.oauth import access_current
from .core.model import Capability
from .transports import WireAnnotations

_log = logging.getLogger("omnilink.front")
_CONTENT = TypeAdapter(list[ContentBlock])
_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")

NOT_READY = "Gateway configuration is not available"
NOT_PERMITTED = "Tool is not permitted"
BUSY = "Gateway is busy; retry later. Nothing was sent"          # admission refused the call
TOOL_ERROR = "Upstream returned a tool error"
HTTP_ERROR = "Upstream returned HTTP {}"
GRPC_ERROR = "Upstream returned gRPC status {}"
FAILED = "Upstream invocation failed"
# Audit reasons for calls refused before there is a capability to authorize.
UNKNOWN = "unknown tool"
COLLISION = "tool names collide"

# The error codes a caller can see (docs/errors.md), each with OmniLink's own fixed message. The
# code is stable; the message is for people. UPSTREAM_TOOL_ERROR shows the tool's own text
# when there is any. "Nothing was sent" is said only where the dispatcher guarantees that the
# request never left OmniLink.
ERROR_CODES: dict[str, str] = {
    "GATEWAY_NOT_READY": NOT_READY,
    "TOOL_NOT_PERMITTED": NOT_PERMITTED,
    "INVALID_ARGUMENTS": "The arguments do not match the tool's input schema; nothing was sent",
    "GATEWAY_BUSY": BUSY,
    "DEVICE_NOT_AVAILABLE": "The requested device does not exist or is not available to this client; "
                            "nothing was sent",
    "DELEGATION_UNAVAILABLE": "This client has no usable delegation for the upstream; nothing was sent",
    "CREDENTIAL_UNAVAILABLE": "This client has no usable credential for the upstream; nothing was sent",
    "UPSTREAM_UNAVAILABLE": "The upstream could not be reached; nothing was sent",
    "DEADLINE_EXCEEDED": "The call's deadline passed before it was sent; nothing was sent",
    "NOT_SENT": "The call was not sent to the upstream",
    "UPSTREAM_TOOL_ERROR": TOOL_ERROR,
    "UPSTREAM_ERROR_WITHHELD": "Upstream returned an error that a guardrail withheld",
    "UPSTREAM_HTTP_ERROR": HTTP_ERROR,
    "UPSTREAM_GRPC_ERROR": GRPC_ERROR,
    "RESULT_INVALID": "The upstream's result was not accepted",
    "RESULT_TOO_LARGE": "The upstream's result is too large",
    "RESULT_WITHHELD": "The upstream's result was withheld by a guardrail",
    "OUTCOME_UNKNOWN": "The call may have reached the upstream and its outcome is unknown; "
                       "check before retrying",
    "UPSTREAM_INVOCATION_FAILED": FAILED,
}

# A dispatcher status (protocol, code) to the caller's code. Anything else is
# UPSTREAM_INVOCATION_FAILED.
_STATUS_CODES = {
    ("mcp", "tool_error"): "UPSTREAM_TOOL_ERROR",
    ("mcp", "device_not_delegated"): "DEVICE_NOT_AVAILABLE",
    ("mcp", "delegation_unavailable"): "DELEGATION_UNAVAILABLE",
    ("mcp", "credential_unavailable"): "CREDENTIAL_UNAVAILABLE",
    ("mcp", "upstream_unavailable"): "UPSTREAM_UNAVAILABLE",
    ("mcp", "unrecognized_device_listing"): "RESULT_INVALID",
    ("omnilink", "deadline_exceeded"): "DEADLINE_EXCEEDED",
    ("omnilink", "not_sent"): "NOT_SENT",
    ("omnilink", "error_withheld"): "UPSTREAM_ERROR_WITHHELD",
    ("omnilink", "output_invalid"): "RESULT_INVALID",
    ("omnilink", "result_too_large"): "RESULT_TOO_LARGE",
    ("omnilink", "result_withheld"): "RESULT_WITHHELD",
}

# The dispatcher's refusals a caller may tell apart; every other refusal is
# TOOL_NOT_PERMITTED. Input is validated only after authorization, so an invalid
# argument never reveals a tool the caller may not call.
_DENIED_CODES = {
    "arguments do not match the capability schema": "INVALID_ARGUMENTS",
}


def tool_error(code: str, *args: object) -> ToolError:
    """An MCP tool error carrying ``code`` and its fixed message (formatted with
    ``args``, which are OmniLink's own: an HTTP or gRPC status code)."""
    return _envelope(code, ERROR_CODES[code].format(*args) if args else ERROR_CODES[code])


def _envelope(code: str, message: str) -> ToolError:
    return ToolError(json.dumps({"error": {"code": code, "message": message}}, ensure_ascii=False))


def denied_error(exc: Denied) -> ToolError:
    if exc.busy:
        return tool_error("GATEWAY_BUSY")
    return tool_error(_DENIED_CODES.get(exc.reason, "TOOL_NOT_PERMITTED"))


def failure_error(result) -> ToolError:
    """The caller's error for a call that did not complete."""
    if result.status == Status.UNCERTAIN:
        return tool_error("OUTCOME_UNKNOWN")
    error = result.error
    if result.status == Status.FAILED and error is not None:
        if error.protocol == "rest" and error.code.isdigit():
            return tool_error("UPSTREAM_HTTP_ERROR", error.code)
        if error.protocol == "grpc" and error.code.isupper() and error.code.replace("_", "").isalpha():
            return tool_error("UPSTREAM_GRPC_ERROR", error.code)
        code = _STATUS_CODES.get((error.protocol, error.code))
        if code == "UPSTREAM_TOOL_ERROR" and error.message:
            return _envelope(code, error.message)       # the tool's own text, already past the guardrails
        if code is not None:
            return tool_error(code)
        if result.reason == "not_sent":
            return tool_error("NOT_SENT")
    return tool_error("UPSTREAM_INVOCATION_FAILED")


def _caller() -> tuple[str, dict] | None:
    """The authenticated principal and the credential it was authenticated with: a
    static client token (``credential: static``) or an OAuth access token (4a,
    ``credential: oauth``), each identified by its hash."""
    token = get_access_token()
    if token is None:
        return None
    claims = token.claims or {}
    principal = claims.get("principal_id")
    if claims.get("credential") not in ("static", "oauth") or not isinstance(principal, str) \
            or not isinstance(claims.get("token_sha256"), str):
        return None
    return principal, claims


def credential_current(conn, principal: str, claims: dict) -> bool:
    """Whether the credential a request was authenticated with is still this
    principal's, read on ``conn``: the static token hash is still the principal's,
    or the OAuth access token, its grant and the principal are all still active."""
    if claims.get("credential") == "oauth":
        return access_current(conn, claims["token_sha256"], principal)
    row = conn.execute("SELECT token_sha256 FROM principals WHERE id = ?", (principal,)).fetchone()
    return row is not None and row[0] == claims["token_sha256"]


def _grpc_streaming(capability: Capability) -> bool:
    meta = capability.annotations.get("grpc") if capability.capability_id.startswith("grpc:") \
        and isinstance(capability.annotations, dict) else None
    return isinstance(meta, dict) and bool(meta.get("server_streaming") or meta.get("client_streaming"))


class ExposureError(ValueError):
    pass


def exposure(capabilities: list[Capability]) -> tuple[dict[str, Capability], list[str]]:
    """The exposed names and the problems: capabilities MCP cannot carry, and
    collisions (raised: a collision makes the whole mapping untrustworthy)."""
    names: dict[str, Capability] = {}
    problems = []
    for capability in capabilities:
        if not capability.capability_id.startswith(("mcp:", "rest:", "grpc:")):
            continue
        if _grpc_streaming(capability):
            continue                  # streaming methods are served by the gRPC front end (4d-2), not MCP
        name = exposed_name(capability)
        if name is None:
            problems.append(f"{capability.capability_id}: the name cannot be exposed over MCP")
            continue
        if name in names:
            raise ExposureError(f"{name} is claimed by {names[name].capability_id} and {capability.capability_id}")
        names[name] = capability
    return names, problems


def exposed_name(capability: Capability) -> str | None:
    """The MCP name a client sees, or None if the capability cannot be shown over
    MCP (another protocol, or a name MCP clients cannot carry)."""
    try:
        protocol, namespace, name = parse_capability(capability.capability_id)
    except CapabilityError:
        return None
    if protocol in ("rest", "grpc"):
        # A REST operation (4c) or a unary gRPC method (4d) is shown under the display
        # name its discovery chose (unique within its upstream, and part of its
        # revision); never parsed back.
        meta = capability.annotations.get(protocol) if isinstance(capability.annotations, dict) else None
        display = meta.get("display") if isinstance(meta, dict) else None
        if not isinstance(display, str):
            return None
        exposed = f"{namespace}__{display}"
        return exposed if _NAME.fullmatch(exposed) else None
    exposed = f"{namespace}__{name}"
    return exposed if protocol == "mcp" and _NAME.fullmatch(exposed) else None


def _output_schema(capability: Capability) -> dict | None:
    # The core stores an MCP output schema wrapped around structuredContent
    # (mcp_backend._envelope); clients see the upstream's own schema.
    schema = capability.output_schema
    if schema is None:
        return None
    inner = schema.get("properties", {}).get("structuredContent")
    # Only a schema for an object: from 2026-07-28 an upstream may declare any other, which
    # a client of an earlier version would refuse, and the whole listing with it. Such a
    # result is shown in an object (_structured), without a schema.
    return _object_schema(inner) if isinstance(inner, dict) and inner.get("type", "object") == "object" else None


def _object_schema(schema: dict) -> dict:
    """``schema`` with the type that MCP requires and some upstreams leave out."""
    return schema if "type" in schema else {**schema, "type": "object"}


def _structured(value: Any) -> dict | None:
    """Structured content every MCP version can carry: an object as it is, and any other
    value (allowed from 2026-07-28) as ``{"result": value}``."""
    return value if value is None or isinstance(value, dict) else {"result": value}


class CoreTool(Tool):
    _runtime: Any = PrivateAttr()
    _capability: str = PrivateAttr()

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        runtime = self._runtime
        if not runtime.state.ready:
            raise tool_error("GATEWAY_NOT_READY")
        caller = _caller()
        if caller is None:
            raise tool_error("TOOL_NOT_PERMITTED")
        principal, claims = caller
        state = runtime.state

        def at_send(conn) -> str | None:
            # Runs inside the final audited authorization, immediately before sending.
            if not state.ready:
                return "configuration not available"
            if not credential_current(conn, principal, claims):
                return "credential changed"
            return None

        dispatcher: Dispatcher = runtime.dispatcher
        try:
            result = await dispatcher.call(principal, self._capability, arguments, check=at_send)
        except Denied as exc:
            raise denied_error(exc) from exc
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise tool_error("UPSTREAM_INVOCATION_FAILED") from exc
        if self._capability.startswith("rest:"):
            return _rest_result(result)
        if self._capability.startswith("grpc:"):
            return _grpc_result(result)
        if result.status == Status.COMPLETED:
            value = result.value or {}
            try:
                content = _CONTENT.validate_python(value.get("content", []))
            except ValueError as exc:
                raise tool_error("RESULT_INVALID") from exc
            return ToolResult(content=content, structured_content=_structured(value.get("structuredContent")))
        raise failure_error(result)


def _rest_result(result) -> ToolResult:
    """A REST call's outcome (4c) as an MCP tool result: the response body as text
    (JSON, text, or a note for binary bodies) and the whole response as structured
    content. A non-2xx status is a tool error naming the status only."""
    if result.status == Status.COMPLETED:
        value = result.value or {}
        if "json" in value:
            text = json.dumps(value["json"], ensure_ascii=False)
        elif "text" in value:
            text = value["text"]
        elif "binary" in value:
            text = f"Binary response: {value.get('media_type') or 'unknown type'}, {value['binary']['size']} bytes"
        else:
            text = f"HTTP {value.get('status')} with no body"
        return ToolResult(content=[TextContent(type="text", text=text)], structured_content=value)
    raise failure_error(result)


def _grpc_result(result) -> ToolResult:
    """A unary gRPC call's outcome (4d) as an MCP tool result: the response message
    as JSON text and structured content. A status from the server is a tool error
    naming the status code only."""
    if result.status == Status.COMPLETED:
        value = result.value or {}
        return ToolResult(content=[TextContent(type="text", text=json.dumps(value.get("message", {}),
                                                                         ensure_ascii=False))],
                          structured_content=value)
    raise failure_error(result)


SEARCH_TOOL = "omnilink_search"
CALL_TOOL = "omnilink_call"
LISTING_CACHE = 256


class SearchTool(Tool):
    """``search`` profile (5b): find the caller's own tools by words."""
    _provider: Any = PrivateAttr()

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        from .optimize import MAX_RESULTS, compact_description, compact_schema, search
        listing = await self._provider._granted()
        if listing is None:
            raise tool_error("TOOL_NOT_PERMITTED")
        query = arguments.get("query", "")
        limit = arguments.get("limit", 10)
        if not isinstance(query, str) or isinstance(limit, bool) or not isinstance(limit, int):
            raise tool_error("TOOL_NOT_PERMITTED")
        limit = max(1, min(limit, MAX_RESULTS))
        entries = {name: c for name, c in listing}
        found = search([(name, c.description or "") for name, c in listing], query[:256], limit)
        tools = [{"name": name, "description": compact_description(self._provider._description(entries[name])),
                  "input_schema": compact_schema(entries[name].input_schema or {"type": "object"})}
                 for name in found]
        result = {"tools": tools}
        return ToolResult(content=[TextContent(type="text", text=json.dumps(result, ensure_ascii=False))],
                          structured_content=result)


class CallTool(Tool):
    """``search`` profile (5b): call one of the caller's tools by name, through the
    same dispatcher path as calling it directly."""
    _provider: Any = PrivateAttr()

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        name, inner = arguments.get("name"), arguments.get("arguments", {})
        if not isinstance(name, str) or not isinstance(inner, dict):
            self._provider.refused(name, "malformed call")
            raise tool_error("TOOL_NOT_PERMITTED")
        try:
            _, names = await self._provider._names()
        except ExposureError as exc:
            self._provider.refused(name, COLLISION)
            raise tool_error("TOOL_NOT_PERMITTED") from exc
        capability = names.get(name)
        if capability is None:
            self._provider.refused(name, UNKNOWN)
            raise tool_error("TOOL_NOT_PERMITTED")
        return await self._provider._tool(capability, name).run(inner)


def _names_a_tool(name: str) -> bool:
    if _NAME.fullmatch(name):
        namespace, separator, tool = name.partition("__")
        return bool(separator and tool and NAMESPACE.fullmatch(namespace))
    try:
        parse_capability(name)
    except CapabilityError:
        return False
    return True


class RefusedCalls(Middleware):
    """Audits a ``tools/call`` whose name is no tool: FastMCP refuses it itself."""

    def __init__(self, provider: CoreProvider):
        self.provider = provider

    async def on_call_tool(self, context, call_next):
        try:
            return await call_next(context)
        except NotFoundError:
            name = context.message.name
            try:
                await self.provider._names()
            except ExposureError:
                self.provider.refused(name, COLLISION)
            else:
                self.provider.refused(name, UNKNOWN)
            raise


class CoreProvider(Provider):
    """Tools from the registry's current catalogues, filtered per caller, shown
    according to the caller's calling profile (5b, ``optimize``)."""

    def __init__(self, runtime: Any):
        super().__init__()
        self.runtime = runtime
        # The optional MCP-to-A2A facade (4b-2), when the operator enabled it.
        self.facade = {}
        if getattr(runtime, "a2a_facade", False):
            from .a2a_facade import facade_tools
            self.facade = facade_tools(runtime)
        # 5b caches: the exposed names per policy revision; each caller's visible set
        # and profile per (principal, revision, credential); built tools per capability
        # revision and profile. Every grant, catalogue, principal or guardrail change
        # moves the revision, and the credential is checked again before release.
        self._names_cache: tuple[int, dict[str, Capability]] | None = None
        self._visible: collections.OrderedDict[tuple, tuple[frozenset[str], str]] = collections.OrderedDict()
        self._tools: collections.OrderedDict[tuple, CoreTool] = collections.OrderedDict()
        self.meta = self._meta_tools()
        # OmniLink Vault (5c.3): the vault tools, listed per caller (vault_tools.offered_to).
        from .vault_tools import vault_tools
        self.vault = vault_tools(runtime)

    def _meta_tools(self) -> dict[str, Tool]:
        search = SearchTool(name=SEARCH_TOOL, description="Find the tools you may call by words; returns their "
                            "names, short descriptions and input schemas.",
                            parameters={"type": "object", "additionalProperties": False,
                                        "properties": {"query": {"type": "string", "maxLength": 256},
                                                       "limit": {"type": "integer", "minimum": 1, "maximum": 25}}})
        call = CallTool(name=CALL_TOOL, description="Call one of your tools by the name omnilink_search returned.",
                        parameters={"type": "object", "additionalProperties": False, "required": ["name"],
                                    "properties": {"name": {"type": "string", "maxLength": 64},
                                                   "arguments": {"type": "object"}}})
        search._provider = call._provider = self
        return {SEARCH_TOOL: search, CALL_TOOL: call}

    @staticmethod
    def _description(capability: Capability) -> str | None:
        if capability.capability_id.startswith("grpc:"):
            meta = capability.annotations.get("grpc", {})
            heading = f"gRPC {meta.get('service')}/{meta.get('method')}"
            return heading + ("\n\n" + capability.description if capability.description else "")
        if capability.capability_id.startswith("rest:"):
            rest = capability.annotations.get("rest", {})
            heading = f"{rest.get('method')} {rest.get('path')}"
            return heading + ("\n\n" + capability.description if capability.description else "")
        return capability.description or None

    def _tool(self, capability: Capability, name: str, compact: bool = False) -> CoreTool:
        key = (capability.capability_id, capability.revision, name, compact)
        cached = self._tools.get(key)
        if cached is not None:
            self._tools.move_to_end(key)
            return cached
        description = self._description(capability)
        if capability.capability_id.startswith("grpc:"):
            annotations = None
        elif capability.capability_id.startswith("rest:"):
            # REST metadata is OmniLink's own (4c); only the read-only hint is an MCP annotation.
            annotations = ToolAnnotations(readOnlyHint=bool(capability.annotations.get("readOnlyHint")))
        else:
            annotations = WireAnnotations(**capability.annotations) if capability.annotations else None
        parameters = _object_schema(capability.input_schema or {})
        output_schema = _output_schema(capability)
        if compact:
            from .optimize import compact_description, compact_schema
            description = compact_description(description)
            parameters = compact_schema(parameters)
            output_schema = compact_schema(output_schema) if output_schema is not None else None
        tool = CoreTool(name=name, description=description, parameters=parameters,
                        output_schema=output_schema, annotations=annotations)
        tool._runtime = self.runtime
        tool._capability = capability.capability_id
        self._tools[key] = tool
        while len(self._tools) > 4 * LISTING_CACHE:
            self._tools.popitem(last=False)
        return tool

    def _snapshot(self) -> tuple[int, dict[str, Capability]]:
        registry = self.runtime.registry
        with registry.store.snapshot():
            revision = registry.policy_revision()
            cached = self._names_cache
            if cached is not None and cached[0] == revision:
                return cached
            names, _ = exposure(registry.all_current_capabilities())
        self._names_cache = (revision, names)
        return revision, names

    def refused(self, name: Any, reason: str) -> None:
        """Audit a call that names no capability, so that never reaches the dispatcher's
        own audited decision. The name is the caller's text: it is kept only if it has
        the form of an exposed name or a capability ID."""
        caller = _caller()
        if caller is None:
            return
        target = name if isinstance(name, str) and _names_a_tool(name) else None
        self.runtime.dispatcher.audit("invoke.denied", None, caller[0], None, uuid.uuid4().hex,
                                      reason=reason, target=target)

    async def _names(self) -> tuple[int, dict[str, Capability]]:
        return await asyncio.to_thread(self._snapshot)

    def _decide(self, principal: str, revision: int, token: str) -> tuple[frozenset[str], str]:
        key = (principal, revision, token)
        found = self._visible.get(key)
        if found is not None:
            self._visible.move_to_end(key)
            return found
        visible = frozenset(self.runtime.evaluator.visible(principal))
        row = self.runtime.registry.get_principal(principal)
        profile = row["profile"] if row is not None and "profile" in row.keys() else "full"
        self._visible[key] = (visible, profile)
        while len(self._visible) > LISTING_CACHE:
            self._visible.popitem(last=False)
        return visible, profile

    def _still_valid(self, principal: str, claims: dict, revision: int) -> bool:
        """The final check before a listing is released, in one read: the policy
        revision is unchanged, and the credential the request was authenticated with
        is still this principal's, which is enabled and not expired."""
        registry = self.runtime.registry
        with registry.store.snapshot() as conn:
            if registry.policy_revision() != revision:
                return False
            if claims.get("credential") == "oauth":
                return access_current(conn, claims["token_sha256"], principal)
            found = registry.principal_for_token(claims["token_sha256"])
        return found is not None and found[0] == principal

    async def _view(self):
        """``(principal, profile, [(name, capability)])`` for the caller's granted
        tools, from one consistent view: the catalogue and the decisions are read
        under the same policy revision (any catalogue refresh or policy change bumps
        it), retried if it moved, and nothing is shown if it keeps moving. Before it
        is released the caller's credential is checked again under that revision,
        and readiness after the last await, so a view never outlives a token
        rotation or a configuration failure. None if there is nothing to show."""
        caller = _caller()
        if caller is None:
            return None
        principal, claims = caller
        for _ in range(3):
            if not self.runtime.state.ready:
                return None
            try:
                revision, names = await self._names()
            except ExposureError:
                _log.error("Tool names collide; no tools are listed")
                return None
            visible, profile = await asyncio.to_thread(self._decide, principal, revision, claims["token_sha256"])
            valid = await asyncio.to_thread(self._still_valid, principal, claims, revision)
            if not self.runtime.state.ready:      # after the final await, with nothing awaited after it
                return None
            if valid:
                return principal, profile, [(name, c) for name, c in sorted(names.items())
                                            if c.capability_id in visible]
        return None

    async def _granted(self):
        view = await self._view()
        return None if view is None else view[2]

    async def _list_tools(self) -> list[Tool]:
        view = await self._view()
        if view is None:
            return []
        principal, profile, granted = view
        if profile == "search":
            tools: list[Tool] = list(self.meta.values()) if granted else []
        else:
            tools = [self._tool(c, name, compact=profile == "compact") for name, c in granted]
        if self.facade:
            from .a2a_facade import offered_to
            if await asyncio.to_thread(offered_to, self.runtime, principal) and self.runtime.state.ready:
                tools += list(self.facade.values())
        caller = _caller()
        if caller is not None:
            from .vault_tools import offered_to as vault_offered
            if await asyncio.to_thread(vault_offered, self.runtime, *caller) and self.runtime.state.ready:
                tools += list(self.vault.values())
        return tools

    async def _get_tool(self, name: str, version: Any = None) -> Tool | None:
        # A tool hidden from the caller can still be named; the call is then refused
        # by the dispatcher, as Phase 2b refused it (and a facade tool by the ledger).
        if name in self.facade:
            return self.facade[name]
        if name in self.meta:
            return self.meta[name]
        if name in self.vault:
            return self.vault[name]
        try:
            _, names = await self._names()
        except ExposureError:
            return None
        capability = names.get(name)
        return None if capability is None else self._tool(capability, name)


AUTH_FAILURES = ("malformed", "unknown", "disabled", "expired", "inactive")
AUTH_AUDIT_INTERVAL = 60.0


class AuthFailureAudit:
    """``principal.auth_failed`` for a client token the data listener refuses:
    at most one event per interval for each (reason, principal) pair, carrying in
    ``count`` how many refusals it stands for (those held back since the last one
    included). The token itself is never recorded, nor its hash; the principal only
    when the token is one a principal holds (``disabled``, ``expired``). The pairs are
    bounded by the principals, plus ``malformed`` and ``unknown`` once each.

    A request without a credential is not an attempt with one, and is not audited."""

    def __init__(self, runtime: Any, interval: float = AUTH_AUDIT_INTERVAL, clock=time.monotonic):
        self.runtime, self.interval, self.clock = runtime, interval, clock
        self._windows: dict[tuple[str, str | None], list] = {}       # key -> [opened, held]

    async def refused(self, failure: str, principal: str | None) -> None:
        key = (failure, principal)
        now = self.clock()
        window = self._windows.get(key)
        if window is not None and now - window[0] < self.interval:
            window[1] += 1
            return
        count = 1 + (window[1] if window else 0)
        self._windows[key] = [now, 0]
        fields: dict[str, Any] = {"outcome": "deny", "auth_failure": failure, "count": count}
        if principal is not None:
            fields["principal_id"] = principal
        try:
            await asyncio.to_thread(self.runtime.registry.audit.record, "principal.auth_failed", **fields)
        except (AuditUnavailable, ValueError):  # the refusal stands whatever the audit does
            _log.error("Could not audit a refused client token (%s)", failure)


class CoreTokenVerifier(TokenVerifier):
    """Bearer tokens checked against the registry on every HTTP request."""

    def __init__(self, runtime: Any):
        super().__init__()
        self.runtime = runtime
        self.failures = AuthFailureAudit(runtime)

    async def verify_token(self, token: str) -> AccessToken | None:
        if not self.runtime.state.ready:
            return None
        if not isinstance(token, str) or len(token) < MIN_TOKEN_LENGTH:
            await self.failures.refused("malformed", None)
            return None
        # Administrator tokens are never accepted here: they are not principals, and the
        # database keeps the two kinds of token hash disjoint. The ``omla_`` prefix is
        # not refused, so a client token chosen before 3b that happens to start with
        # it keeps working.
        found = await asyncio.to_thread(self.runtime.registry.principal_for_token, hash_token(token))
        if found is None:
            holder, failure = await asyncio.to_thread(self.runtime.registry.token_refusal, hash_token(token))
            await self.failures.refused(failure, holder)
            return None
        principal, expires_at = found
        expires = int(expires_at.timestamp()) if expires_at else None
        if expires is not None and expires <= time.time():
            await self.failures.refused("expired", principal)
            return None
        if not self.runtime.state.ready:          # re-checked after the lookup's await
            return None
        # A rotation after this lookup is not seen here; what the request can then
        # learn or do is checked again against the token hash kept below: listings
        # (``_still_valid``) and calls (the send boundary) refuse a replaced token.
        # The raw token is deliberately not echoed back into the AccessToken; its hash
        # is kept so the send boundary can check it is still the principal's.
        return AccessToken(token="", client_id=principal, scopes=[], expires_at=expires,
                           claims={"credential": "static", "principal_id": principal,
                                   "token_sha256": hash_token(token)})


def health_routes(runtime: Any) -> list:
    """Liveness and readiness (5c-1), unauthenticated and minimal: ``/healthz`` is 200
    while the process serves; ``/readyz`` is 200 only while the configuration is
    applied and current (the data plane serves), else 503. Neither says why; the
    management API's ``/health`` carries the error code for administrators."""
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def healthz(request):
        return JSONResponse({"status": "alive"}, headers={"Cache-Control": "no-store"})

    async def readyz(request):
        ready = bool(runtime.state.ready and runtime.store is not None)
        return JSONResponse({"ready": ready}, status_code=200 if ready else 503, headers={"Cache-Control": "no-store"})

    return [Route("/healthz", healthz, methods=["GET"]), Route("/readyz", readyz, methods=["GET"])]


def build_front(runtime: Any) -> FastMCP:
    verifier = CoreTokenVerifier(runtime)
    provider = CoreProvider(runtime)
    server = FastMCP("OmniLink", auth=verifier, providers=[provider], middleware=[RefusedCalls(provider)])

    async def caller(token: str):
        # The A2A endpoints (4b-2) on this listener take the same client tokens.
        from .a2a_front import Caller
        found = await verifier.verify_token(token)
        return None if found is None else Caller(found.claims["principal_id"], dict(found.claims))

    from .a2a_front import routes as a2a_routes
    from .rest_front import routes as rest_routes
    server._additional_http_routes.extend(a2a_routes(runtime, caller))
    # The REST proxy (4c-2) on this listener takes the same client tokens.
    server._additional_http_routes.extend(rest_routes(runtime, caller))
    server._additional_http_routes.extend(health_routes(runtime))
    return server


# The only Host names the data listener answers to: FastMCP's loopback defaults
# (127.0.0.1, localhost, ::1; any port) and nothing else.
ALLOWED_HOSTS: list[str] = []
ALLOWED_ORIGINS: list[str] = []


def http_app(gateway: FastMCP, sessions: Any = None):
    """The data listener's application: MCP at ``/mcp`` and the A2A, REST and health
    routes, behind FastMCP's strict Host and Origin guard, with MCP sessions and
    sessionless requests limited per principal (``sessions.SessionLimits``)."""
    from .sessions import SessionLimits, limited_app
    return limited_app(gateway, sessions if sessions is not None else SessionLimits(), host_origin_protection=True,
                       allowed_hosts=ALLOWED_HOSTS, allowed_origins=ALLOWED_ORIGINS)


async def serve(gateway: FastMCP, port: int, *, host: str = "127.0.0.1", tls: Any = None,
                guard: Any = None, sessions: Any = None) -> None:
    """Serve the data listener on loopback until cancelled. ``tls`` is the listeners'
    TLS 1.3 context (5c-2); ``guard`` the process's connection admission; ``sessions``
    the MCP session limits (default ``SessionLimits()``)."""
    import uvicorn
    import fastmcp
    from .listeners import ConnectionGuard, serve as serve_listener
    from .tls import uvicorn_tls
    guard = guard if guard is not None else ConnectionGuard.for_process()
    config = uvicorn.Config(http_app(gateway, sessions), host=host, port=port, lifespan="on",
                            timeout_graceful_shutdown=2,
                            log_level=fastmcp.settings.log_level.lower(), **guard.options(uvicorn_tls(tls)))
    _log.info("Serving MCP on http%s://%s:%d/mcp", "s" if tls else "", host, port)
    await serve_listener(config, guard)
