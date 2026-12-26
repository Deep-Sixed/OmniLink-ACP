"""Connection admission for every HTTP listener.

The data listener, the management API, the OAuth listener and the secrets API are
uvicorn servers in one process, so they share one file-descriptor table. Without a bound, a client that
opens connections and never finishes a request's headers holds a descriptor per
connection for as long as it likes; at the descriptor limit every listener stops
accepting, and the event loop logs a traceback for every refused ``accept()``.

Each listener therefore runs uvicorn's h11 protocol through ``ConnectionGuard``,
which acts before a byte of HTTP is parsed:

- **A process-wide connection budget.** A connection over it is aborted as soon as it
  is accepted. The budget is derived from the descriptor limit (raised towards the
  hard limit at start), leaving a reserve for upstream connections, STDIO pipes and
  the database.
- **A bound on connections still waiting for headers.** When it is reached, the
  *oldest* waiting connection is dropped to make room: a client that sends its
  request at once is admitted, and a flood of half-sent requests drains itself.
- **A header deadline.** A connection must complete each request's headers (the
  first one, and each one after a keep-alive response) within ``header_timeout``
  seconds, or it is closed.
- **Bounded logging.** Refusals, evictions and deadlines are summarized at most once
  per ``LOG_INTERVAL`` seconds, as are the event loop's ``accept()`` resource errors,
  so no client can make the log grow without bound.

What it does not cover: TLS handshakes complete before the protocol sees the
connection, so a connection still in its handshake is bounded only by asyncio's
handshake timeout (60 seconds); authenticated clients holding long-lived streams count
against the connection budget like any other connection.
"""
from __future__ import annotations

import asyncio
import collections
import logging
import resource
import time
from dataclasses import dataclass, field
from typing import Any

import h11
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

_log = logging.getLogger("omnilink.listeners")

HEADER_TIMEOUT = 10.0          # seconds to complete a request's headers
LOG_INTERVAL = 60.0            # at most one summary line per interval and kind
FD_TARGET = 65536              # the soft descriptor limit asked for at start
FD_WARNING = 4096              # below this, start-up warns that the budget is small
MAX_CONNECTIONS = 8192         # the connection budget's ceiling
MAX_PENDING = 256              # the ceiling on connections still sending headers
STOP_TIMEOUT = 10.0            # how long a cancelled listener may take to stop


def raise_descriptor_limit(target: int = FD_TARGET) -> int:
    """Raise the soft descriptor limit towards the hard limit (never above
    ``target``); returns the soft limit in force afterwards."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    ceiling = target if hard == resource.RLIM_INFINITY else min(hard, target)
    if soft != resource.RLIM_INFINITY and soft < ceiling:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (ceiling, hard))
            soft = ceiling
        except (ValueError, OSError):
            pass
    return soft


def budget(descriptors: int) -> tuple[int, int]:
    """(connections, pending) for a process allowed ``descriptors`` open files: a
    quarter (at least 512) is kept for everything that is not a client connection."""
    if descriptors == resource.RLIM_INFINITY:
        descriptors = FD_TARGET
    reserve = max(512, descriptors // 4)
    connections = max(64, min(MAX_CONNECTIONS, descriptors - reserve))
    pending = max(16, min(MAX_PENDING, connections // 4))
    return connections, pending


class _Summary:
    """Counts events and logs one line per interval, never one per event."""

    def __init__(self, logger: logging.Logger, interval: float, clock=time.monotonic):
        self._logger, self._interval, self._clock = logger, interval, clock
        self._counts: collections.Counter[str] = collections.Counter()
        self._last: float | None = None

    def count(self, kind: str) -> None:
        self._counts[kind] += 1
        now = self._clock()
        if self._last is None or now - self._last >= self._interval:
            self._last = now
            parts = ", ".join(f"{n} {k}" for k, n in sorted(self._counts.items()))
            self._counts.clear()
            self._logger.warning("HTTP connections limited: %s (in the last %.0fs at most)", parts, self._interval)


@dataclass
class ConnectionGuard:
    """The admission state every listener's protocol shares."""
    max_connections: int
    max_pending: int
    header_timeout: float = HEADER_TIMEOUT
    log_interval: float = LOG_INTERVAL
    open: int = 0
    pending: "collections.OrderedDict[Any, None]" = field(default_factory=collections.OrderedDict)
    refused: int = 0
    evicted: int = 0
    timed_out: int = 0
    stopping: asyncio.Event = field(default_factory=asyncio.Event)     # set by a signal; the CLI then stops every listener

    def __post_init__(self) -> None:
        if self.max_connections < 1 or self.max_pending < 1 or not self.header_timeout > 0:
            raise ValueError("connection limits must be positive")
        self._summary = _Summary(_log, self.log_interval)
        guard = self

        class Protocol(GuardedH11Protocol):
            pass
        Protocol.guard = guard
        self.protocol = Protocol

    @classmethod
    def for_process(cls, header_timeout: float = HEADER_TIMEOUT) -> "ConnectionGuard":
        descriptors = raise_descriptor_limit()
        if descriptors != resource.RLIM_INFINITY and descriptors < FD_WARNING:
            _log.warning("Only %d file descriptors are available; set a higher limit (LimitNOFILE= in a "
                         "systemd unit) so the connection budget is not small", descriptors)
        connections, pending = budget(descriptors)
        return cls(connections, pending, header_timeout)

    # -- the protocol's calls -----------------------------------------------------------------------------

    def admit(self) -> bool:
        if self.open >= self.max_connections:
            self.refused += 1
            self._summary.count("refused over the connection budget")
            return False
        self.open += 1
        return True

    def waiting(self, protocol: Any) -> None:
        if protocol in self.pending:
            return
        while len(self.pending) >= self.max_pending:
            oldest, _ = self.pending.popitem(last=False)
            self.evicted += 1
            self._summary.count("dropped while still sending headers")
            oldest.drop()
        self.pending[protocol] = None

    def done_waiting(self, protocol: Any) -> None:
        self.pending.pop(protocol, None)

    def timed_out_waiting(self) -> None:
        self.timed_out += 1
        self._summary.count("closed at the header deadline")

    def closed(self, protocol: Any) -> None:
        self.pending.pop(protocol, None)
        self.open -= 1

    def options(self, tls_options: dict | None = None) -> dict:
        """uvicorn settings for a listener under this guard."""
        return {"http": self.protocol, "ws": "none", **(tls_options or {})}


class _Server(uvicorn.Server):
    """Every uvicorn server installs signal handlers, and only those of the last one to start
    are called: it tells the others, through the guard they share."""

    def __init__(self, config: uvicorn.Config, stopping: asyncio.Event) -> None:
        super().__init__(config)
        self._stopping, self._loop = stopping, asyncio.get_running_loop()

    def handle_exit(self, sig: int, frame: Any) -> None:
        super().handle_exit(sig, frame)
        # Not raised again when this server has stopped: the next one's handler would take
        # a repeated SIGINT as a request not to wait for its connections.
        self._captured_signals.clear()
        self._loop.call_soon_threadsafe(self._stopping.set)


async def serve(config: uvicorn.Config, guard: ConnectionGuard, sockets: list | None = None) -> None:
    """Serve until a signal or cancelled. Cancelling stops through the server: it closes its
    sockets first, and its lifespan ends in order."""
    server = _Server(config, guard.stopping)
    running = asyncio.create_task(server.serve(sockets=sockets))
    try:
        await asyncio.shield(running)
    except asyncio.CancelledError:
        server.should_exit = True
        await asyncio.wait({running}, timeout=STOP_TIMEOUT)
        raise


class GuardedH11Protocol(H11Protocol):
    """uvicorn's h11 protocol, admitted and timed by ``guard``."""
    guard: ConnectionGuard

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._admitted = self._counted = False
        self._deadline: asyncio.TimerHandle | None = None

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        if not self.guard.admit():
            self.transport = transport
            transport.abort()
            return
        self._admitted = self._counted = True
        super().connection_made(transport)
        self._track()

    def data_received(self, data: bytes) -> None:
        if not self._admitted:
            return
        super().data_received(data)
        self._track()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        self._track()

    def connection_lost(self, exc: Exception | None) -> None:
        if not self._admitted:
            return
        self._admitted = False
        self._stop_waiting()
        self._release()
        super().connection_lost(exc)

    def shutdown(self) -> None:
        if self._admitted:
            super().shutdown()

    def _release(self) -> None:
        """Give this connection's place in the budget back, once."""
        if self._counted:
            self._counted = False
            self.guard.closed(self)

    # -- waiting for headers ------------------------------------------------------------------------------

    def _track(self) -> None:
        """Waiting while the peer has not completed a request's headers."""
        if not self._admitted or self.transport.is_closing():
            self._stop_waiting()
        elif self.conn.their_state is h11.IDLE:
            if self._deadline is None:
                self._deadline = self.loop.call_later(self.guard.header_timeout, self._expired)
            self.guard.waiting(self)
        else:
            self._stop_waiting()

    def _stop_waiting(self) -> None:
        if self._deadline is not None:
            self._deadline.cancel()
            self._deadline = None
        self.guard.done_waiting(self)

    def _expired(self) -> None:
        self._deadline = None
        if self._admitted and self.conn.their_state is h11.IDLE and not self.transport.is_closing():
            self.guard.timed_out_waiting()
            self.drop()

    def drop(self) -> None:
        """Close at once, sending nothing: the peer has not completed a request."""
        if self._deadline is not None:
            self._deadline.cancel()
            self._deadline = None
        self.guard.done_waiting(self)
        if not self.transport.is_closing():
            self.transport.abort()
        # Not when the event loop gets to closing it: a burst accepted in one turn would find
        # the budget taken by connections that are gone, and a complete request refused.
        self._release()


# -- the event loop's own accept errors ---------------------------------------------------------------------

_ACCEPT_ERROR = "socket.accept() out of system resource"


def limit_loop_logging(loop: asyncio.AbstractEventLoop, interval: float = LOG_INTERVAL) -> None:
    """Summarize the loop's ``accept()`` resource errors instead of logging a
    traceback for each; every other exception reaches the previous handler."""
    previous = loop.get_exception_handler()
    summary = _Summary(logging.getLogger("omnilink.listeners"), interval)

    def handler(loop: asyncio.AbstractEventLoop, context: dict) -> None:
        if str(context.get("message", "")).startswith(_ACCEPT_ERROR):
            summary.count("accept() failed for lack of resources")
            return
        if previous is not None:
            previous(loop, context)
        else:
            loop.default_exception_handler(context)

    loop.set_exception_handler(handler)


class RepeatFilter(logging.Filter):
    """Lets the same message through at most ``burst`` times per ``interval``, then
    once more as a count of what was held back."""

    def __init__(self, burst: int = 5, interval: float = LOG_INTERVAL, clock=time.monotonic):
        super().__init__()
        self._burst, self._interval, self._clock = burst, interval, clock
        self._seen: dict[tuple[str, str], list] = {}

    def filter(self, record: logging.LogRecord) -> bool:
        key = (record.name, str(record.msg))
        now = self._clock()
        entry = self._seen.get(key)
        if entry is None or now - entry[0] >= self._interval:
            held = entry[2] if entry else 0
            self._seen[key] = [now, 1, 0]
            if len(self._seen) > 1024:          # distinct messages are bounded too
                self._seen = {key: self._seen[key]}
            if held:
                record.msg = f"{record.msg} (and {held} more like it held back)"
            return True
        entry[1] += 1
        if entry[1] <= self._burst:
            return True
        entry[2] += 1
        return False


def limit_server_logging() -> None:
    """Install the repeat filter on uvicorn's error logger (one per process)."""
    logger = logging.getLogger("uvicorn.error")
    if not any(isinstance(f, RepeatFilter) for f in logger.filters):
        logger.addFilter(RepeatFilter())
