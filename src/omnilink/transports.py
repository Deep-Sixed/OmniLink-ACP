"""Typed SDK boundary. Sessions are scoped to each operation."""
import asyncio
import contextlib
import contextvars
import functools
import logging
import os
import signal
from dataclasses import dataclass
from typing import Any, Protocol

import anyio
import httpx
import mcp.client.stdio as _mcp_stdio
from fastmcp import Client
from fastmcp.client.transports import StdioTransport, StreamableHttpTransport
from mcp.types import CallToolResult, Tool, ClientNotification, CancelledNotification, CancelledNotificationParams

from .stdio_sandbox import StdioSandbox, command as sandbox_command
from .tls import UpstreamTLS
from .upstream import (Credential, PinnedTransport, UpstreamError, check_destination, check_stdio,  # noqa: F401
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


class Transport(Protocol):
    async def discover(self) -> list[Tool]: ...
    async def invoke(self, name: str, arguments: dict[str, Any]) -> CallToolResult: ...


class ClientAdapter:
    # Upper bound, in seconds, the caller waits for each cleanup stage: the
    # cancellation notice plus its ping, and the session close. Hitting a bound
    # ends the wait; it does not prove the upstream released its resources, so
    # recorded STDIO children are then killed and reaped explicitly.
    cleanup_timeout: float = 5.0

    def client(self) -> Client:
        raise NotImplementedError

    async def preflight(self) -> None:
        """Checks that must pass before each connection; none by default."""

    def _bounded_client(self) -> Client:
        client = self.client()
        # FastMCP's disconnect waits up to this long, then cancels the session task
        # and waits again inside a shield that our deadline cannot interrupt. Half
        # the bound for each keeps the close within cleanup_timeout.
        client._disconnect_timeout = self.cleanup_timeout / 2
        return client

    @contextlib.asynccontextmanager
    async def _session(self, name: str, state: dict[str, str]):
        """One managed upstream session for discovery or invocation.

        The bounded client, STDIO child recording, bounded close and reaping apply
        whether the session fails to start, is cancelled, raises or succeeds.
        state["outcome"] is read at close time for diagnostics only.
        """
        processes: list = []
        client = self._bounded_client()
        token = _spawned.set(processes)
        try:
            try:
                await client.__aenter__()
            finally:
                _spawned.reset(token)
        except BaseException:
            await self._reap(processes, name)
            raise
        task = asyncio.current_task()
        try:
            yield client
        finally:
            cancellations = task.cancelling()
            await self._close(client, name, state["outcome"])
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
        async with self._session("<discovery>", state) as client:
            tools = await client.list_tools()
            state["outcome"] = "completed"
            return tools

    async def invoke(self, name: str, arguments: dict[str, Any],
                     report: dict[str, str] | None = None) -> CallToolResult:
        """Call one tool. ``report``, if given, records how far the call got:
        ``stage`` is ``preflight``, ``session`` (the session was being opened; the
        tool was not requested) or ``dispatched`` (the tool request was sent), and
        after a cancellation ``cancel`` is ``sent``, ``failed`` or ``unconfirmed``."""
        report = report if report is not None else {}
        report["stage"] = "preflight"
        await self.preflight()
        state = {"outcome": "failed"}
        report["stage"] = "session"
        async with self._session(name, state) as client:
            # Each invocation owns this session. The pinned SDK does not propagate
            # task cancellation, so retain its next request ID for the notification.
            request_id = client.session._request_id
            report["stage"] = "dispatched"
            try:
                result = await client.call_tool_mcp(name, arguments)
                state["outcome"] = "completed"
                return result
            except asyncio.CancelledError:
                state["outcome"] = "cancelled"
                report["cancel"] = await self._send_cancellation(client, request_id, name)
                raise

    async def _send_cancellation(self, client: Client, request_id: Any, name: str) -> str:
        # Shielded so the notice is sent despite cancellation, but bounded so an
        # unresponsive upstream cannot hold the caller indefinitely. Failures are
        # logged and never replace the caller's cancellation.
        with anyio.move_on_after(self.cleanup_timeout, shield=True) as notice:
            try:
                await client.session.send_notification(ClientNotification(
                    CancelledNotification(params=CancelledNotificationParams(requestId=request_id))))
                # send_notification only queues the message; streamable HTTP posts
                # it from a background writer that closing the session cancels.
                # The writer finishes a notification POST before taking the next
                # message, and the pinned Python SDK server handles a session's
                # messages in order, so for that stateful pairing a ping reply
                # means the cancellation was processed. Ping is not an MCP
                # cancellation acknowledgement: other servers, or stateless HTTP
                # where each request has its own transport, may not give this
                # ordering (Phase 5 interoperability validation).
                await client.session.send_ping()
            except Exception as exc:
                _log.warning("Cancellation notice for %r failed: %s", name, type(exc).__name__)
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


def _pinned_client(host: str, port: int, address, ssl_context=None, **kwargs: Any) -> httpx.AsyncClient:
    """``_no_redirect_client`` over a transport pinned to the checked address, with
    the upstream's TLS policy (5c-2)."""
    kwargs["transport"] = PinnedTransport(host, port, address, MAX_SESSION_BYTES, connections=4, keepalive=4,
                                          ssl_context=ssl_context)
    return _no_redirect_client(**kwargs)


def _no_redirect_client(**kwargs: Any) -> httpx.AsyncClient:
    # FastMCP always asks for follow_redirects=True. The pinned MCP SDK already
    # follows only same-origin redirects for its own requests (stream_within_origin),
    # so this is defence in depth: any request outside that helper also refuses a
    # redirect, which could otherwise carry this upstream's credential to a
    # destination that was never checked.
    kwargs["follow_redirects"] = False
    # httpx trusts the environment by default: HTTP(S)_PROXY / ALL_PROXY would route
    # the connection through a proxy the destination check never saw, and ~/.netrc
    # could add credentials. Neither is implicit here. This also ignores
    # SSL_CERT_FILE / SSL_CERT_DIR, so a private CA needs explicit configuration.
    kwargs["trust_env"] = False
    kwargs.setdefault("timeout", httpx.Timeout(30.0, read=300.0))
    return httpx.AsyncClient(**kwargs)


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
        factory = functools.partial(_pinned_client, host.lower(), port, address, context)
        transport = StreamableHttpTransport(self.url, headers=headers, httpx_client_factory=factory)
        # Off by default in the pinned FastMCP; pinned off here so the caller's
        # Authorization header can never reach an upstream.
        transport.forward_incoming_headers = False
        return Client(transport)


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
        return Client(StdioTransport(command, args, env=env, cwd=self.cwd, keep_alive=False))
