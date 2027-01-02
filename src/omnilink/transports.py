"""Typed SDK boundary. Sessions are scoped to each operation."""
import asyncio
import collections
import contextlib
import contextvars
import functools
import logging
import os
import signal
from dataclasses import dataclass
from typing import Any, Protocol

import anyio
import httpx2
import mcp.client.stdio as _mcp_stdio
from fastmcp import Client
from fastmcp.client.transports import StdioTransport, StreamableHttpTransport
from mcp import ConnectionClosedError, MCPError, RequestTimeoutError
from mcp.client import MCPMessage, SendNext
from mcp.shared.inbound import find_invalid_x_mcp_header, x_mcp_header_map
from mcp.types import (CallToolResult, DiscoverRequest, DiscoverResult, ListToolsRequest, ListToolsResult,
                       PaginatedRequestParams, Tool, ToolAnnotations)
from mcp.types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import ConfigDict, Field

from .pinned_mcp import PinnedMCPTransport, ResponseTooLarge
from .stdio_sandbox import StdioSandbox, command as sandbox_command
from .tls import UpstreamTLS
from .upstream import (Credential, UpstreamError, check_destination, check_stdio,  # noqa: F401
                       check_url_syntax, checked_addresses)

_log = logging.getLogger(__name__)

# STDIO children spawned while an invocation's session starts. The pinned MCP SDK
# creates them through the module-level _create_platform_compatible_process (POSIX:
# its own session and process group). Recording them lets invoke() kill and reap a
# child that the SDK's own shutdown left running, for example because a cleanup
# deadline interrupted its SIGTERM/SIGKILL escalation. Private SDK dependency:
# revalidate before upgrading mcp.
_spawned: contextvars.ContextVar[list | None] = contextvars.ContextVar("omnilink_spawned", default=None)
_sdk_create_process = _mcp_stdio._create_platform_compatible_process


async def _recording_create_process(*args, **kwargs):
    process = await _sdk_create_process(*args, **kwargs)
    holder = _spawned.get()
    if holder is not None:
        holder.append(process)
    return process


_mcp_stdio._create_platform_compatible_process = _recording_create_process


def _stateless(client: Client) -> bool:
    """A Streamable HTTP session without a session ID (a stateless upstream)."""
    transport = getattr(client, "transport", None)
    return isinstance(transport, StreamableHttpTransport) and not transport.get_session_id()


def _sessionless(client: Client) -> bool:
    """Whether the connection speaks a version without sessions (2026-07-28 on)."""
    return client.protocol_version in MODERN_PROTOCOL_VERSIONS


# -- the protocol version, per upstream --------------------------------------------------------------------
#
# OmniLink's client speaks both generations of MCP, whatever its own caller speaks. A
# connection first asks ``server/discover`` (2026-07-28) and falls back to ``initialize``.
# Every call has a connection of its own, so an upstream known to need ``initialize`` is
# not asked again at each one: the question costs a round trip, and some servers answer it
# by opening a session that nobody ends. Discovery always asks, so an upgraded upstream is
# noticed at its next refresh, and so does the connection after one that failed to open.
_HANDSHAKE_REMEMBERED = 1024
_handshake: collections.OrderedDict[tuple, None] = collections.OrderedDict()


def _remember_handshake(key: tuple | None, needed: bool) -> None:
    if key is None:
        return
    _handshake.pop(key, None)
    if needed:
        _handshake[key] = None
        while len(_handshake) > _HANDSHAKE_REMEMBERED:
            _handshake.popitem(last=False)


def _dropped(exc: BaseException | None) -> bool:
    """Whether the upstream ended the connection, rather than refusing it or timing out."""
    while exc is not None:
        if isinstance(exc, (ConnectionClosedError, httpx2.RemoteProtocolError, httpx2.ReadError)):
            return not isinstance(exc, ResponseTooLarge)
        exc = exc.__cause__ or exc.__context__
    return False


def _refused(exc: BaseException | None) -> bool:
    """Whether the upstream answered with a protocol error."""
    while exc is not None:
        if isinstance(exc, MCPError):
            return not isinstance(exc, (ConnectionClosedError, RequestTimeoutError))
        exc = exc.__cause__ or exc.__context__
    return False


# -- tools as the upstream sent them -----------------------------------------------------------------------

_SENT = "omnilink.sentSchemas"


class WireAnnotations(ToolAnnotations):
    """A tool's annotations with every key the upstream sent. The SDK's own model drops
    the keys it does not know, but all of them are part of the capability's revision:
    dropping one would change the revision and suspend the grants made for it."""
    model_config = ConfigDict(extra="allow")


class UpstreamTool(Tool):
    annotations: WireAnnotations | None = None
    # The schemas as sent, where _accept_untyped_schemas changed them.
    sent_schemas: dict[str, dict] = Field(default_factory=dict, alias=_SENT)


async def _accept_untyped_schemas(message: MCPMessage, call_next: SendNext):
    """Client middleware. Up to 2025-11-25 many servers leave ``"type": "object"`` out of
    a tool's schema, ``{}`` for no arguments above all. The SDK would refuse their whole
    tool list for it, so it is shown the type, and the schema as sent is kept beside it
    for the capability and its revision."""
    result = await call_next(message)
    if message.method != "tools/list" or not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return result
    lenient = message.context.protocol_version not in MODERN_PROTOCOL_VERSIONS
    tools = []
    for tool in result["tools"]:
        if isinstance(tool, dict):
            sent = {} if not lenient else {key: tool[key] for key in ("inputSchema", "outputSchema")
                    if isinstance(tool.get(key), dict) and tool[key].get("type") != "object"}
            tool = {**tool, **{key: {**schema, "type": "object"} for key, schema in sent.items()}, _SENT: sent}
        tools.append(tool)
    return {**result, "tools": tools}


class _Lenient:
    """Adds that middleware to a FastMCP transport's sessions."""

    def connect_session(self, **kwargs: Any):
        return super().connect_session(middleware=[_accept_untyped_schemas], **kwargs)


class _HTTPTransport(_Lenient, StreamableHttpTransport):
    lost_notices: list      # cancellation notices the upstream did not take (PinnedMCPTransport)


class _StdioTransport(_Lenient, StdioTransport):
    pass


class _ToolPage(ListToolsResult):
    tools: list[UpstreamTool]


MAX_TOOL_PAGES = 250


async def _all_tools(client: Client) -> list[Tool]:
    """Every page of the upstream's ``tools/list``. From 2026-07-28 a client must leave out
    a tool whose ``x-mcp-header`` declarations are invalid."""
    tools: list[Tool] = []
    cursor, seen = None, set()
    for _ in range(MAX_TOOL_PAGES):
        page = await client.session.send_request(
            ListToolsRequest(params=PaginatedRequestParams(cursor=cursor) if cursor is not None else None), _ToolPage)
        tools += page.tools
        cursor = page.next_cursor
        if cursor is None:
            break
        if cursor in seen:
            raise UpstreamError("the upstream's tool list repeats a page")
        seen.add(cursor)
    else:
        raise UpstreamError("the upstream's tool list has too many pages")
    if not _sessionless(client):
        return tools
    kept = []
    for tool in tools:
        problem = find_invalid_x_mcp_header(tool.input_schema)
        if problem is None:
            kept.append(tool)
        else:
            _log.warning("Leaving out upstream tool %r: invalid x-mcp-header", tool.name)
    return kept


class Transport(Protocol):
    async def discover(self) -> list[Tool]: ...
    async def invoke(self, name: str, arguments: dict[str, Any]) -> CallToolResult: ...


async def _list_until(client: Client, name: str) -> None:
    """List the upstream's tools on this connection up to the page that has ``name``."""
    cursor = None
    for _ in range(MAX_TOOL_PAGES):
        page = await client.session.list_tools(
            params=PaginatedRequestParams(cursor=cursor) if cursor is not None else None)
        cursor = page.next_cursor
        if cursor is None or any(tool.name == name for tool in page.tools):
            return


class ClientAdapter:
    # Upper bound, in seconds, the caller waits for each cleanup stage: the
    # cancellation notice plus its ping, and the session close. Hitting a bound
    # ends the wait; it does not prove the upstream released its resources, so
    # recorded STDIO children are then killed and reaped explicitly.
    cleanup_timeout: float = 5.0

    def client(self) -> Client:
        raise NotImplementedError

    def handshake_key(self) -> tuple | None:
        """What identifies the upstream in ``_handshake``; None to ask every time."""
        return None

    async def preflight(self) -> None:
        """Checks that must pass before each connection; none by default."""

    def _bounded_client(self, legacy: bool) -> Client:
        client = self.client()
        if legacy:
            client.mode = "legacy"
        # FastMCP's disconnect waits up to this long, then cancels the session task
        # and waits again inside a shield that our deadline cannot interrupt. Half
        # the bound for each keeps the close within cleanup_timeout.
        client._disconnect_timeout = self.cleanup_timeout / 2
        return client

    async def _open(self, name: str, legacy: bool) -> tuple[Client, list]:
        """A connected client, and the STDIO children it started; reaped if it fails."""
        processes: list = []
        client = self._bounded_client(legacy)
        token = _spawned.set(processes)
        try:
            try:
                await client.__aenter__()
            finally:
                _spawned.reset(token)
        except BaseException:
            await self._reap(processes, name)
            raise
        return client, processes

    @contextlib.asynccontextmanager
    async def _session(self, name: str, state: dict[str, str], ask: bool = False):
        """One managed upstream session for discovery or invocation.

        The bounded client, STDIO child recording, bounded close and reaping apply
        whether the session fails to start, is cancelled, raises or succeeds.
        state["outcome"] is read at close time for diagnostics only.
        """
        key = self.handshake_key()
        legacy = not ask and key in _handshake
        try:
            try:
                client, processes = await self._open(name, legacy)
            except Exception as exc:
                # No tool was requested yet, so opening once more is safe. Some servers
                # end the connection at a request they do not know, such as the question;
                # and one remembered for initialize may have been replaced since by one
                # that refuses it.
                if not (_refused(exc) if legacy else _dropped(exc)):
                    raise
                client, processes = await self._open(name, not legacy)
        except Exception:
            _remember_handshake(key, False)
            raise
        _remember_handshake(key, not _sessionless(client))
        task = asyncio.current_task()
        try:
            yield client
        finally:
            cancellations = task.cancelling()
            try:
                await self._close(client, name, state["outcome"])
            finally:
                # Also when a further cancellation ends the close, as when the event loop
                # ends. The SDK's own shutdown is then cut short too, and waits for the end
                # of the child's output: for ever, if nothing kills the child.
                await self._reap(processes, name)
            # FastMCP's disconnect suppresses a CancelledError that arrives while it
            # waits for its session task. The caller's cancellation must not be lost: a
            # task cancelled only once (a watcher, by Runtime.stop) would run on. AnyIO
            # takes back its own scopes' cancellations, so any still counted is a caller's.
            if task.cancelling() > cancellations:
                raise asyncio.CancelledError

    async def discover(self) -> list[Tool]:
        await self.preflight()
        state = {"outcome": "failed"}
        async with self._session("<discovery>", state, ask=True) as client:
            tools = await _all_tools(client)
            state["outcome"] = "completed"
            return tools

    async def invoke(self, name: str, arguments: dict[str, Any], report: dict[str, str] | None = None,
                     input_schema: dict | None = None) -> CallToolResult:
        """Call one tool. ``input_schema`` is the tool's, if known. ``report``, if given,
        records how far the call got:
        ``stage`` is ``preflight``, ``session`` (the session was being opened; the
        tool was not requested) or ``dispatched`` (the tool request was sent), and
        after a cancellation ``cancel`` is ``sent``, ``failed`` or ``unconfirmed``."""
        report = report if report is not None else {}
        report["stage"] = "preflight"
        await self.preflight()
        state = {"outcome": "failed"}
        report["stage"] = "session"
        async with self._session(name, state) as client:
            if _sessionless(client) and input_schema is not None and x_mcp_header_map(input_schema):
                # This tool wants some arguments repeated as headers (2026-07-28). The SDK
                # does so for a tool it has listed on this connection.
                await _list_until(client, name)
            report["stage"] = "dispatched"
            try:
                result = await client.call_tool_mcp(name, arguments)
                state["outcome"] = "completed"
                return result
            except asyncio.CancelledError:
                state["outcome"] = "cancelled"
                report["cancel"] = await self._after_cancellation(client, name)
                raise

    async def _after_cancellation(self, client: Client, name: str) -> str:
        """What is known of the cancellation of ``name``, once its call was abandoned.

        The SDK itself tells the upstream when a call is abandoned, before the
        cancellation gets here: with ``notifications/cancelled`` or, over HTTP from
        2026-07-28, by closing the call's response stream."""
        sessionless = _sessionless(client)
        if sessionless and isinstance(client.transport, StreamableHttpTransport):
            # Closing a stream has no answer, and every request stands alone, so
            # nothing shows that the upstream noticed.
            _log.warning("Cancellation of %r unconfirmed: over HTTP, MCP %s has no acknowledgement",
                         name, client.protocol_version)
            return "unconfirmed"
        # Shielded so it runs despite cancellation, but bounded so an unresponsive
        # upstream cannot hold the caller indefinitely. Failures are logged and never
        # replace the caller's cancellation.
        with anyio.move_on_after(self.cleanup_timeout, shield=True) as notice:
            try:
                # The notice is only queued; streamable HTTP posts it from a background
                # writer that closing the session cancels. The writer finishes a
                # notification POST before taking the next message, and the Python SDK
                # server handles a session's messages in order, so for that stateful
                # pairing a ping reply means the cancellation was processed. Ping is not
                # an MCP cancellation acknowledgement: other servers, or stateless HTTP
                # where each request has its own transport, may not give this ordering
                # (Phase 5 interoperability validation).
                if sessionless:       # over stdio: still one ordered channel, without a ping
                    await client.session.send_request(DiscoverRequest(), DiscoverResult)
                else:
                    await client.session.send_ping()
            except Exception as exc:
                _log.warning("Cancellation notice for %r failed: %s", name, type(exc).__name__)
                return "failed"
        lost = getattr(getattr(client, "transport", None), "lost_notices", None)
        if lost:
            _log.warning("Cancellation notice for %r failed: %s", name, lost[0])
            return "failed"
        # cancel_called, not cancelled_caught: SDK code below us may suppress the
        # CancelledError our deadline delivers, which leaves cancelled_caught False.
        if notice.cancel_called:
            _log.warning("Cancellation notice for %r unconfirmed after %.1fs",
                         name, self.cleanup_timeout)
            return "unconfirmed"
        if _stateless(client):
            # 5c-3b: a stateless Streamable HTTP upstream gave no session ID, so the
            # notice and the ping each reached a transport of their own; the ping's
            # reply says nothing about the call (tests/test_interop_mcp.py).
            _log.warning("Cancellation notice for %r unconfirmed: the upstream is stateless", name)
            return "unconfirmed"
        return "sent"

    async def _close(self, client: Client, name: str, outcome: str) -> None:
        # Close is attempted within the bound whatever the outcome. The primary
        # result or cancellation is preserved, and the tool is never retried.
        with anyio.move_on_after(self.cleanup_timeout, shield=True) as close:
            try:
                await client.__aexit__(None, None, None)
            except Exception as exc:
                _log.warning("Upstream session close for %r (%s) failed: %s",
                             name, outcome, type(exc).__name__)
        if close.cancel_called:
            _log.warning("Upstream session close for %r (%s) exceeded %.1fs; "
                         "resources may not have been released",
                         name, outcome, self.cleanup_timeout)

    async def _reap(self, processes: list, name: str) -> None:
        # Never raises: a reaping failure is logged and cannot replace the
        # session's result or cancellation.
        for process in processes:
            try:
                await self._reap_one(process, name)
            except Exception as exc:
                _log.warning("Reaping upstream process for %r failed: %s", name, type(exc).__name__)
            # Close the pipes even when the child already exited: if the SDK's
            # session task was cancelled before its own cleanup, nothing else will,
            # and the transport would outlive the event loop.
            try:
                with anyio.move_on_after(self.cleanup_timeout, shield=True) as closing:
                    await process.aclose()
                if closing.cancel_called:
                    # 5c-3a: a pipe close that hits its deadline is reported, not silent.
                    _log.warning("Closing upstream process pipes for %r exceeded %.1fs (exit %s); "
                                 "they may still be open", name, self.cleanup_timeout, process.returncode)
            except Exception as exc:
                _log.warning("Closing upstream process pipes for %r failed: %s", name,
                             type(exc).__name__)

    async def _reap_one(self, process, name: str) -> None:
        if process.returncode is not None:
            return
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
                action = "sent SIGKILL to its process group"
            except ProcessLookupError:
                action = "its process group had already exited"
            except PermissionError:
                action = "not permitted to signal its process group"
        else:  # pragma: no cover - Windows children are owned by SDK job objects
            process.kill()
            action = "killed it"
        with anyio.move_on_after(self.cleanup_timeout, shield=True):
            await process.wait()
        if process.returncode is None:
            _log.error("Upstream process for %r is still running after cleanup (%s; not "
                       "reaped within %.1fs)", name, action, self.cleanup_timeout)
        else:
            _log.warning("Upstream process for %r was still running or unreaped after "
                         "session close; %s; reaped (exit %s)", name, action, process.returncode)


def _pinned_client(host: str, port: int, address, ssl_context=None, lost_notices: list | None = None,
                   **kwargs: Any) -> httpx2.AsyncClient:
    """``_no_redirect_client`` over a transport pinned to the checked address, with
    the upstream's TLS policy (5c-2)."""
    kwargs["transport"] = PinnedMCPTransport(host, port, address, MAX_SESSION_BYTES, connections=4, keepalive=4,
                                             ssl_context=ssl_context, lost_notices=lost_notices)
    return _no_redirect_client(**kwargs)


def _no_redirect_client(**kwargs: Any) -> httpx2.AsyncClient:
    # FastMCP always asks for follow_redirects=True. The pinned MCP SDK already
    # follows only same-origin redirects for its own requests (stream_within_origin),
    # so this is defence in depth: any request outside that helper also refuses a
    # redirect, which could otherwise carry this upstream's credential to a
    # destination that was never checked.
    kwargs["follow_redirects"] = False
    # httpx2 trusts the environment by default: HTTP(S)_PROXY / ALL_PROXY would route
    # the connection through a proxy the destination check never saw, and ~/.netrc
    # could add credentials. Neither is implicit here. This also ignores
    # SSL_CERT_FILE / SSL_CERT_DIR, so a private CA needs explicit configuration.
    kwargs["trust_env"] = False
    kwargs.setdefault("timeout", httpx2.Timeout(30.0, read=300.0))
    return httpx2.AsyncClient(**kwargs)


# The address the current task's preflight checked (5c-1): one discovery or call
# resolves and checks once, and its session connects only there.
_checked_address: contextvars.ContextVar = contextvars.ContextVar("omnilink_checked_address", default=None)
# The header a vault credential resolved to in the same task's preflight (phase 5): the
# read is network I/O with its own deadline, so it happens there, not in client().
_vault_headers: contextvars.ContextVar = contextvars.ContextVar("omnilink_vault_headers", default=None)
MAX_SESSION_BYTES = 256 << 20


@dataclass(frozen=True)
class HTTPAdapter(ClientAdapter):
    """MCP over Streamable HTTP. Each discovery or call resolves the host once,
    checks every address, and its session connects only to the first checked
    address (pinned, 5c-1): the HTTP stack never resolves the name again, so a DNS
    answer that changes after the check cannot redirect the session. TLS still
    verifies the registered host name."""
    url: str
    credential: Credential | None = None
    allow_private: tuple = ()        # the approved private networks (5c-3a)
    tls: UpstreamTLS = UpstreamTLS()
    namespace: str = ""              # the upstream's, to confine a vault reference to its own path

    @property
    def _from_vault(self) -> bool:
        # An upstream's credential, or a principal's own binding (5.3): both name a
        # vault reference and read it with ``resolve(namespace)``.
        return getattr(self.credential, "vault", None) is not None

    async def preflight(self) -> None:
        addresses = await checked_addresses(self.url, self.allow_private)
        _checked_address.set(addresses[0])
        # After the destination check, before any connection. Raises CredentialUnavailable.
        _vault_headers.set(await self.credential.resolve(self.namespace) if self._from_vault else None)

    def client(self) -> Client:
        address = _checked_address.get()
        if address is None:
            raise UpstreamError("an HTTP upstream is connected only after its destination check")
        scheme, host, port = check_url_syntax(self.url)
        if self._from_vault:
            headers = _vault_headers.get()
            if headers is None:
                raise UpstreamError("a vault credential is read in the preflight, before the session")
        else:
            headers = self.credential.headers() if self.credential else {}
        context = self.tls.context() if scheme == "https" else None     # raises before any connection
        lost: list = []
        factory = functools.partial(_pinned_client, host.lower(), port, address, context, lost)
        # The caller's own headers, its Authorization above all, never reach an upstream:
        # FastMCP forwards them only for a client given that transport option.
        transport = _HTTPTransport(self.url, headers=headers, httpx_client_factory=factory)
        transport.lost_notices = lost
        return Client(transport)

    def handshake_key(self) -> tuple:
        return "http", self.url


@dataclass(frozen=True)
class StdioAdapter(ClientAdapter):
    """An operator-approved executable, run without a shell in a minimal environment.

    The child receives only the pinned SDK's fixed non-secret variables (HOME,
    LOGNAME, PATH, SHELL, TERM, USER on POSIX), the literal env values configured
    here, and the gateway variables named in pass_env. Nothing else from the
    gateway's environment, including its secrets, is inherited.
    """
    command: str
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    pass_env: tuple[str, ...] = ()
    cwd: str = "/"
    # 5c-3a: the bubblewrap sandbox it runs in (stdio_sandbox.py); None only for the
    # operator's explicit sandbox: false.
    sandbox: StdioSandbox | None = StdioSandbox()

    def __post_init__(self) -> None:
        check_stdio(self.command, self.args, self.env, self.pass_env, self.cwd)

    def client(self) -> Client:
        env = dict(self.env)
        for name in self.pass_env:
            value = os.environ.get(name)
            if value is None:
                raise UpstreamError("a pass_env variable for this upstream is not set")
            env[name] = value
        if self.sandbox is None:
            command, args = self.command, list(self.args)
        else:
            command, args = sandbox_command(self.sandbox, self.command, list(self.args), self.cwd)  # raises first
        return Client(_StdioTransport(command, args, env=env, cwd=self.cwd, keep_alive=False))

    def handshake_key(self) -> tuple:
        return "stdio", self.command, self.args, self.cwd
