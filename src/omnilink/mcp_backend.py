"""The MCP back-end adapter: existing MCP upstreams behind the neutral adapter contract.

This is the MCP side of the core (3a-3). It reuses the Phase 2b transports
unchanged, so every protection they carry still applies to every call: the
destination check before each connection, per-upstream credentials read at use
time, no redirects or environment proxies, STDIO isolation and bounded cleanup
with process-group reaping.

How an MCP upstream is stored in the registry:

- ``destination``: the transport settings (``transport`` plus ``url``, or
  ``command``, ``args``, ``env``, ``pass_env`` and ``cwd``);
- ``credential_ref``: the canonical JSON of the ``credential`` reference (an
  environment variable or file name, never a secret value);
- ``flags``: approval flags: ``allow_private``, ``tls`` and ``error_text``.

All three are material: changing any of them is a new upstream revision, which
suspends the grants bound to it (invariant 1).

Outcomes: a refused destination, a missing credential or a missing ``pass_env``
variable is raised before any connection, so it is ``NotSent``. An MCP tool
error is a failure with protocol status ``mcp/tool_error``. Its message is the tool's
own text (``tool_error_text``), which the post-invoke guardrails see like any result,
only where ``shows_error_text`` allows it: an upstream that is given a credential can
quote it in a diagnostic, so its text is withheld unless the operator sets
``error_text: true``. A ContextBridge call that names no device always keeps an empty
message, because its answer can be about devices the delegation does not show. Anything
else after
the session started is left to the dispatcher, which classifies it as uncertain.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any

from .core.adapter import (Adapter, CancelResult, Features, Mode, NotSent, ProtocolStatus, Request, Result,
                           Target)
from .core.model import CapabilityDescriptor, canonical_json
from .transports import HTTPAdapter, StdioAdapter, Transport
from .capabilities import NAMESPACE
from .stdio_sandbox import StdioSandbox
from .tls import UpstreamTLS, parse_upstream_tls
from .upstream import parse_entry_allow_private, private_networks  # noqa: F401
from .upstream import Credential, CredentialUnavailable, UpstreamError, check_url_syntax


class ServerConfigError(ValueError):
    pass


# The fields a ``servers[]`` entry may have, per transport. Anything else is refused:
# a misspelled or unsupported key, above all a credential one, must never be dropped
# silently, leaving the operator believing a setting is in force.
SERVER_FIELDS = {"http": frozenset({"namespace", "transport", "url", "credential", "credential_mode", "catalogue",
                                    "allow_private", "tls", "error_text"}),
                 "stdio": frozenset({"namespace", "transport", "command", "args", "env", "pass_env", "cwd",
                                     "sandbox", "error_text"})}


def _known_fields(server: dict, kind: str) -> None:
    unknown = set(server) - SERVER_FIELDS[kind]
    if unknown:
        raise ServerConfigError(f"unknown {kind} server fields {sorted(map(str, unknown))}; allowed: "
                                + ", ".join(sorted(SERVER_FIELDS[kind])))


def parse_server(server: Any) -> tuple[str, dict, str | None, dict]:
    """One ``servers[]`` entry of the operator configuration, validated, as
    ``(namespace, destination, credential_ref, flags)``."""
    if not isinstance(server, dict):
        raise ServerConfigError("each server must be an object")
    namespace = server.get("namespace")
    if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
        raise ServerConfigError("server namespace must match [a-z][a-z0-9-]{0,23}")
    kind = server.get("transport")
    flags: dict = {}
    credential_ref = None
    if kind == "http":
        url = server.get("url")
        if not isinstance(url, str):
            raise ServerConfigError("http server needs a url")
        check_url_syntax(url)
        destination = {"transport": "http", "url": url}
        mode = server.get("credential_mode", "shared")
        if mode not in ("shared", "principal"):
            raise ServerConfigError('credential_mode must be "shared" or "principal"')
        if mode == "principal":
            # Each principal's own credential (principal_credentials): no credential of
            # the upstream's for calls, and the operator's pinned catalogue for discovery.
            if "credential" in server:
                raise ServerConfigError("a principal-mode server has no shared credential: "
                                        "each principal's is set with omnilink-admin set-credential")
            catalogue = server.get("catalogue")
            if not isinstance(catalogue, str) or not catalogue.startswith("/"):
                raise ServerConfigError("a principal-mode server needs catalogue, an absolute path to its "
                                        "pinned tool list")
            destination.update(credential_mode="principal", catalogue=catalogue)
            flags["requires_delegation"] = True
        elif "catalogue" in server:
            raise ServerConfigError("catalogue applies to principal-mode servers only")
        if "credential" in server:
            Credential.parse(server["credential"]).require_own(namespace)
            credential_ref = canonical_json(server["credential"])
        parse_entry_allow_private(server, flags, ServerConfigError)
        parse_upstream_tls(server, flags, ServerConfigError)
        _known_fields(server, "http")
        parse_error_text(server, flags, ServerConfigError)
    elif kind == "stdio":
        if "tls" in server:
            raise ServerConfigError("tls applies to http servers only")
        if "credential_mode" in server or "catalogue" in server:
            raise ServerConfigError("credential_mode and catalogue apply to http servers only")
        env = server.get("env", {})
        if not isinstance(env, dict):
            raise ServerConfigError("stdio env must be an object")
        args, pass_env = server.get("args", []), server.get("pass_env", [])
        # Types are checked as written, before anything is converted.
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ServerConfigError("stdio args must be a list of strings")
        if not isinstance(pass_env, list) or not all(isinstance(n, str) for n in pass_env):
            raise ServerConfigError("stdio pass_env must be a list of variable names")
        destination = {"transport": "stdio", "command": server.get("command"), "args": list(args),
                       "env": dict(sorted(env.items())), "pass_env": list(pass_env),
                       "cwd": server.get("cwd", "/")}
        # 5c-3a: sandboxed unless the operator says sandbox: false; stored only when
        # it differs from the default sandbox.
        try:
            sandbox = StdioSandbox.parse(server.get("sandbox"))
        except UpstreamError as exc:
            raise ServerConfigError(str(exc)) from exc
        if sandbox is None:
            destination["sandbox"] = False
        elif sandbox.to_json():
            destination["sandbox"] = sandbox.to_json()
        _known_fields(server, "stdio")
        _stdio(destination)          # validates now, as Phase 2b did at start-up
        parse_error_text(server, flags, ServerConfigError)
    else:
        raise ServerConfigError("Unsupported transport")
    return namespace, destination, credential_ref, flags


def parse_error_text(entry: dict, flags: dict, error: type[Exception]) -> None:
    """Parse an entry's optional ``error_text`` into ``flags`` (stored only when given, so
    an upstream registered before this setting keeps its revision)."""
    if "error_text" in entry:
        if not isinstance(entry["error_text"], bool):
            raise error("error_text must be true or false")
        flags["error_text"] = entry["error_text"]


def carries_credential(destination: dict, credential_ref: str | None) -> bool:
    """Whether calls to this upstream are given something secret: a shared credential, a
    principal's own or a delegation's token, a URL query (which can hold a key), or a
    stdio process's configured environment."""
    return bool(credential_ref is not None or destination.get("transport") == "contextbridge"
                or destination.get("credential_mode") == "principal"
                or "?" in (destination.get("url") or "")
                or destination.get("env") or destination.get("pass_env"))


def shows_error_text(destination: dict, credential_ref: str | None, flags: dict) -> bool:
    """Whether this upstream's own tool error text may reach callers: the operator's
    ``error_text`` when set, otherwise only for an upstream given no credential."""
    chosen = flags.get("error_text")
    return chosen if isinstance(chosen, bool) else not carries_credential(destination, credential_ref)


def _stdio(destination: dict) -> StdioAdapter:
    return StdioAdapter(destination["command"], tuple(destination["args"]),
                        tuple(sorted(destination["env"].items())), tuple(destination["pass_env"]),
                        destination["cwd"], StdioSandbox.from_destination(destination))


def build_transport(destination: dict, credential_ref: str | None, flags: dict, namespace: str = "") -> Transport:
    kind = destination.get("transport")
    if destination.get("credential_mode") == "principal":
        # Never a shared transport: every call carries its caller's own credential.
        raise ServerConfigError("a principal-mode upstream has no shared transport")
    if kind == "http":
        credential = Credential.parse(json.loads(credential_ref)) if credential_ref else None
        return HTTPAdapter(destination["url"], credential, private_networks(flags),
                           UpstreamTLS.from_flags(flags), namespace)
    if kind == "stdio":
        return _stdio(destination)
    raise ServerConfigError("Unsupported transport")


def _envelope(output_schema: dict | None) -> dict | None:
    # An MCP output schema describes structuredContent, which a server that declares
    # one must return; the core validates the whole result value, so the schema is
    # applied to that member, and the member is required.
    if output_schema is None:
        return None
    return {"type": "object", "required": ["structuredContent"],
            "properties": {"structuredContent": output_schema}}


def descriptor(tool: Any) -> CapabilityDescriptor:
    """An MCP tool as the core sees it. Everything here is untrusted upstream
    metadata, and all of it feeds the capability revision."""
    # Under the protocol's own names, never the SDK's: the revision must not depend on it.
    annotations = tool.annotations.model_dump(mode="json", by_alias=True, exclude_none=True) \
        if tool.annotations else {}
    sent = getattr(tool, "sent_schemas", {})        # transports.UpstreamTool: where the SDK needed a change
    return CapabilityDescriptor(tool.name, tool.description or "",
                                dict(sent.get("inputSchema", tool.input_schema) or {}),
                                _envelope(sent.get("outputSchema", tool.output_schema)), annotations)


# How much of a tool error's text is read; the core keeps Limits.max_status_message of it.
MAX_ERROR_TEXT = 16 << 10


def tool_error_text(content: Any) -> str:
    """The text of an MCP tool error, for its caller: its text blocks in order, joined
    by a space. Other blocks (images, audio, resources) are not shown. At most
    ``MAX_ERROR_TEXT`` characters are read; the core then replaces control characters
    and bounds the message (``ProtocolStatus.checked``)."""
    parts: list[str] = []
    room = MAX_ERROR_TEXT
    for block in content or ():
        text = getattr(block, "text", None)
        if getattr(block, "type", None) != "text" or not isinstance(text, str) or not text:
            continue
        parts.append(text[:room])
        room -= len(parts[-1])
        if room <= 0:
            break
    return " ".join(parts).strip()


@dataclass(frozen=True)
class _Bearer:
    """A delegated access token as a request header (4e); never logged or echoed."""
    token: str

    def headers(self) -> dict[str, str]:
        if not self.token or any(c in self.token for c in "\r\n"):
            raise UpstreamError("the delegated token is not usable")
        return {"Authorization": f"Bearer {self.token}"}


class MCPAdapter(Adapter):
    """Unary MCP tool calls through the Phase 2b transports. One transport per
    upstream revision; a material change builds a new one."""

    protocol = "mcp"

    def __init__(self, cleanup_timeout: float | None = None, delegations: Any = None, credentials: Any = None):
        self.cleanup_timeout = cleanup_timeout
        self._transports: dict[tuple, Transport] = {}
        self._calls: dict[str, dict] = {}     # request ID -> the transport's report of the call
        # ContextBridge upstreams (4e): each call is made with its caller's own delegation.
        self.delegations = delegations
        # Principal-mode upstreams: each call is made with its caller's own credential.
        self.credentials = credentials

    def transport(self, target: Target) -> Transport:
        key = (target.upstream_id, target.upstream_revision, target.destination_json, target.credential_ref,
               target.flags_json)
        transport = self._transports.get(key)
        if transport is None:
            transport = build_transport(target.destination, target.credential_ref, target.flags, target.namespace)
            if self.cleanup_timeout is not None:
                object.__setattr__(transport, "cleanup_timeout", self.cleanup_timeout)
            self._transports = {k: v for k, v in self._transports.items() if k[0] != target.upstream_id}
            self._transports[key] = transport
        return transport

    def features(self, target: Target) -> Features:
        return Features(frozenset({Mode.UNARY}))

    async def discover(self, target: Target) -> list[CapabilityDescriptor]:
        from .contextbridge import is_contextbridge, load_catalogue
        from .principal_credentials import principal_mode
        if is_contextbridge(target.destination) or principal_mode(target.destination):
            # The authoritative catalogue is the operator's pinned list (4e), never a
            # principal's own tool list: discovery never uses a principal's credential.
            return await asyncio.to_thread(load_catalogue, target.destination["catalogue"])
        return [descriptor(tool) for tool in await self.transport(target).discover()]

    async def _delegated(self, request: Request) -> tuple[Transport, tuple[str, ...] | None]:
        """The transport for one ContextBridge call (4e): the caller's own delegation,
        made for this upstream revision, covering every device the final arguments name;
        its access token, refreshed if due. NotSent otherwise: nothing reaches
        ContextBridge. Also returns the delegation's devices when the call names no
        device, so its result is filtered to them (``filter_device_listing``)."""
        from .contextbridge import DelegationError, device_of, device_parameters
        target = request.target
        if self.delegations is None:
            raise NotSent(ProtocolStatus("mcp", "delegation_unavailable"))
        delegation = await asyncio.to_thread(self.delegations.active, request.principal_id, target.upstream_id)
        if delegation is None or delegation.upstream_revision != target.upstream_revision:
            raise NotSent(ProtocolStatus("mcp", "delegation_unavailable"))
        parameters = device_parameters(request.arguments, request.input_schema)
        for parameter in parameters:         # a copy names two devices: each is checked
            device = device_of(request.arguments, parameter)
            if device is None or device not in delegation.devices:
                raise NotSent(ProtocolStatus("mcp", "device_not_delegated"))
        allow_private = private_networks(target.flags)
        try:
            token = await self.delegations.access_token(delegation, target.destination, allow_private,
                                                        UpstreamTLS.from_flags(target.flags))
        except (DelegationError, UpstreamError) as exc:
            raise NotSent(ProtocolStatus("mcp", "delegation_unavailable")) from exc
        except Exception as exc:          # the token endpoint could not be reached: nothing was sent
            raise NotSent(ProtocolStatus("mcp", "delegation_unavailable")) from exc
        transport = HTTPAdapter(target.destination["url"], _Bearer(token), allow_private,
                                UpstreamTLS.from_flags(target.flags))
        if self.cleanup_timeout is not None:
            object.__setattr__(transport, "cleanup_timeout", self.cleanup_timeout)
        return transport, (None if parameters else tuple(delegation.devices))

    async def _own_credential(self, request: Request) -> Transport:
        """The transport for one call to a principal-mode upstream: the caller's own
        credential for this upstream revision, read at use time. NotSent otherwise:
        never the upstream's or another principal's credential."""
        target = request.target
        if self.credentials is None:
            raise NotSent(ProtocolStatus("mcp", "credential_unavailable"))
        try:
            credential = await asyncio.to_thread(self.credentials.credential, request.principal_id,
                                                 target.upstream_id, target.upstream_revision)
            if credential.vault is None:
                await asyncio.to_thread(credential.headers)  # readable now, or nothing is sent
            else:
                # The caller's own vault path only, checked again here; the value is
                # read in the call's preflight, after the destination check (5.3).
                credential.require_own(target.namespace)
        except UpstreamError as exc:
            raise NotSent(ProtocolStatus("mcp", "credential_unavailable")) from exc
        transport = HTTPAdapter(target.destination["url"], credential, private_networks(target.flags),
                                UpstreamTLS.from_flags(target.flags), namespace=target.namespace)
        if self.cleanup_timeout is not None:
            object.__setattr__(transport, "cleanup_timeout", self.cleanup_timeout)
        return transport

    async def unary(self, request: Request) -> Result:
        from .contextbridge import is_contextbridge
        from .principal_credentials import principal_mode
        delegated = is_contextbridge(request.target.destination)
        own = principal_mode(request.target.destination)
        listing_for = None                   # the delegation's devices, for a call naming none
        try:
            if delegated:
                transport, listing_for = await self._delegated(request)
            elif own:
                transport = await self._own_credential(request)
            else:
                transport = self.transport(request.target)
        except (UpstreamError, ServerConfigError) as exc:
            raise NotSent(ProtocolStatus("mcp", "upstream_unavailable")) from exc
        report: dict[str, str] = {}
        self._calls[request.request_id] = report
        try:
            result = await transport.invoke(request.target.name, request.arguments, report=report,
                                            input_schema=request.input_schema)
        except CredentialUnavailable as exc:
            # A missing variable or file, or a vault failure: read in the preflight,
            # before any connection.
            self._calls.pop(request.request_id, None)
            raise NotSent(ProtocolStatus("mcp", "credential_unavailable")) from exc
        except UpstreamError as exc:
            # Raised by the destination check or the credential lookup, before any
            # connection is made.
            self._calls.pop(request.request_id, None)
            raise NotSent(ProtocolStatus("mcp", "upstream_unavailable")) from exc
        except asyncio.CancelledError:
            report["cancelled"] = "yes"      # kept for cancel(), which reads the report
            raise
        except BaseException as exc:
            self._calls.pop(request.request_id, None)
            if (delegated or own) and report.get("stage") in ("preflight", "session") \
                    and isinstance(exc, Exception):
                # The upstream refused the session (for example a token revoked there)
                # before the tool request was sent.
                raise NotSent(ProtocolStatus("mcp", "upstream_unavailable")) from exc
            raise
        self._calls.pop(request.request_id, None)
        if result.is_error:
            # The tool's own text is passed on (and the post-invoke guardrails see it)
            # only where the upstream's settings allow it: it can quote a credential the
            # upstream was given. A ContextBridge call that does not name its devices can
            # be answered about devices the delegation does not show (6b), so its text
            # is withheld whatever the setting.
            from .contextbridge import names_devices
            target = request.target
            shown = shows_error_text(target.destination, target.credential_ref, target.flags) \
                and (not delegated or names_devices(request.arguments, request.input_schema))
            return Result.failed(ProtocolStatus("mcp", "tool_error",
                                                tool_error_text(result.content) if shown else ""))
        value: dict[str, Any] = {"content": [c.model_dump(mode="json", by_alias=True, exclude_none=True)
                                             for c in result.content]}
        if result.structured_content is not None:
            value["structuredContent"] = result.structured_content
        if listing_for is not None:
            from .contextbridge import filter_device_listing
            value = filter_device_listing(value, listing_for)
            if value is None:            # fail closed: an unrecognized answer is not passed on
                return Result.failed(ProtocolStatus("mcp", "unrecognized_device_listing"))
        return Result.completed(value)

    async def cancel(self, target: Target, request_id: str, upstream_ref: str | None = None) -> CancelResult:
        """What the transport achieved when the call was cancelled, from its report:

        - cancelled before the tool request was sent: CONFIRMED (no tool work began);
        - the MCP cancellation notice was submitted and the session answered after it:
          SENT (MCP has no acknowledgement, so this is not proof that the tool stopped);
        - the notice failed, or its bound ran out: UNCONFIRMED;
        - the call never reported cancellation (it ignored it, or is still running):
          UNCONFIRMED; nothing in flight under this ID: UNSUPPORTED."""
        report = self._calls.pop(request_id, None)
        if report is None:
            return CancelResult.UNSUPPORTED
        if "cancelled" not in report:
            return CancelResult.UNCONFIRMED
        if report.get("stage") != "dispatched":
            return CancelResult.CONFIRMED
        return CancelResult.SENT if report.get("cancel") == "sent" else CancelResult.UNCONFIRMED
