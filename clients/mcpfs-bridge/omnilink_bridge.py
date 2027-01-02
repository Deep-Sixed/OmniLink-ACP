#!/usr/bin/env python3
"""A stdio MCP server that relays to an OmniLink gateway.

For MCP clients that can start a local program but cannot sign in with OAuth, refresh
a token or recover a lost session, such as mcpfs. See README.md beside this file.

It is only a client. It relays JSON-RPC messages unchanged and decides nothing about
access: OmniLink still authenticates the principal, authorizes and audits every call.

**A call is never repeated if it may have run.** A request is sent again only when the
gateway cannot have acted on it: the connection was never made, or the gateway refused
it with 401 (credential) or 404 (unknown session). After any other failure the client
gets an error saying whether the outcome is unknown.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import fcntl
import hashlib
import http.server
import ipaddress
import json
import os
import secrets
import stat
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

MAX_MESSAGE = 16 << 20
REFRESH_MARGIN = 30             # seconds before expiry at which a token is refreshed
RECONNECT_SECONDS = 30.0        # how long a request waits for an unreachable gateway
LOGIN_SECONDS = 600
# Longer than the gateway's own 300-second deadline, so that its answer comes first.
TIMEOUT = httpx.Timeout(30, read=330)
UNSENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
ERROR = -32000
# How a gateway that is stopping answers the calls it cuts off. It says nothing of what they did.
CUT_OFF = {"code": -32000, "message": "Connection closed"}


class BridgeError(Exception):
    """A failure to report; the request it concerns was not acted on."""


class OutcomeUnknown(BridgeError):
    """The request was sent and may have taken effect."""


def checked_url(url: str) -> str:
    """An https URL, or http on loopback: a token never crosses a network in clear."""
    parts = urlsplit(url)
    if parts.username or parts.password or parts.fragment or not parts.hostname:
        raise BridgeError(f"not a usable URL: {url}")
    if parts.scheme != "https" and not (parts.scheme == "http" and is_loopback(url)):
        raise BridgeError(f"{url}: use https (http is accepted for loopback only)")
    return url


def is_loopback(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def http_options(url: str) -> dict:
    # A proxy from the environment must never receive a loopback request's token.
    return {"timeout": TIMEOUT, "trust_env": not is_loopback(url), "follow_redirects": False}


def read_private(path: Path) -> str:
    """The contents of this user's own file, which nobody else can read."""
    try:
        with open(path, encoding="utf-8") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise BridgeError(f"{path} must be your own file with mode 600")
            return file.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise BridgeError(f"cannot read {path}: {exc}") from exc


# -- credentials --------------------------------------------------------------------------------------

class StaticToken:
    """A client token for the loopback listener, read again if refused (a rotation)."""

    def __init__(self, url: str, path: Path):
        self.url, self.path = checked_url(url), path

    def access(self, refused: str | None = None) -> str:
        token = read_private(self.path).strip()
        if not token or not token.isascii() or not token.isprintable() or token == refused:
            raise BridgeError(f"the gateway needs a valid token in {self.path}")
        return token


class OAuthTokens:
    """The tokens ``login`` stored. They are only ever sent to the gateway they are for.

    OmniLink rotates the refresh token on every use and revokes the whole grant if an
    old one is presented again. Every bridge that shares this file therefore refreshes
    under one lock, and stores the new tokens before using them."""

    def __init__(self, path: Path):
        self.path = path
        self.url = self._read()["url"]

    def _read(self) -> dict:
        try:
            data = json.loads(read_private(self.path))
            checked_url(data["url"]), checked_url(data["token_endpoint"])
            data["access_token"], data["refresh_token"], data["client_id"], data["expires_at"] + 0
        except (ValueError, KeyError, TypeError) as exc:
            raise BridgeError(f"{self.path} is not a credentials file; run login again") from exc
        return data

    def access(self, refused: str | None = None) -> str:
        with open(f"{self.path}.lock", "a", opener=lambda p, f: os.open(p, f, 0o600)) as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = self._read()
            if data["access_token"] != refused and data["expires_at"] - REFRESH_MARGIN > time.time():
                return data["access_token"]
            with httpx.Client(**http_options(data["token_endpoint"])) as client:
                response = client.post(data["token_endpoint"], data={
                    "grant_type": "refresh_token", "client_id": data["client_id"],
                    "refresh_token": data["refresh_token"], "resource": data["url"]})
            if response.status_code in (400, 401):
                raise BridgeError("OmniLink no longer accepts this sign-in; run login again")
            data.update(token_fields(response))
            write_private(self.path, data)
            return data["access_token"]


def token_fields(response: httpx.Response) -> dict:
    try:
        response.raise_for_status()
        body = response.json()
        return {"access_token": body["access_token"], "refresh_token": body["refresh_token"],
                "expires_at": time.time() + body["expires_in"]}
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise BridgeError(f"the token endpoint answered HTTP {response.status_code} without usable tokens") from exc


def write_private(path: Path, data: dict) -> None:
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    try:
        with open(temporary, "x", opener=lambda p, f: os.open(p, f, 0o600)) as file:
            json.dump(data, file)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


# -- the relay ----------------------------------------------------------------------------------------

class Bridge:
    def __init__(self, credentials, client: httpx.AsyncClient, write):
        self.credentials, self.client, self.write = credentials, client, write
        self.url = credentials.url
        self.initialize: dict | None = None        # the client's own, to open a new session with
        self.protocol: str | None = None
        self.session: str | None = None
        self.opened: tuple | None = None         # what the last initialize brought
        self.opening = asyncio.Lock()
        self.tasks: dict[object, asyncio.Task] = {}
        self.cancelled: set = set()

    async def receive(self, message: dict) -> None:
        """Take one message from the client. Requests run concurrently."""
        method, ident = message.get("method"), message.get("id")
        if method == "initialize":
            self.initialize, self.session, self.protocol = message, None, None
            await self.request(message)
        elif method == "server/discover":
            # The sessionless revision of MCP is not relayed: the client falls back.
            self.fail(ident, "Method not found", -32601)
        elif method is not None and ident is not None:
            task = asyncio.create_task(self.request(message))
            self.tasks[ident] = task
            task.add_done_callback(lambda _: self.forget(ident, task))
        elif method == "notifications/cancelled":
            target = (message.get("params") or {}).get("requestId")
            if target in self.tasks:
                # Marked before anything is awaited: a request still waiting for the
                # gateway is then never sent.
                self.cancelled.add(target)
                key = object()
                self.tasks[key] = task = asyncio.create_task(self.cancel(message, target))
                task.add_done_callback(lambda _: self.forget(key, task))
        else:
            await self.notify(message)

    def forget(self, key, task) -> None:
        if self.tasks.get(key) is task:
            del self.tasks[key]
            self.cancelled.discard(key)

    async def cancel(self, message: dict, target) -> None:
        running = self.tasks.get(target)
        await self.notify(message)                 # while the call's own connection is open
        if running is not None:
            running.cancel()

    async def notify(self, message: dict) -> None:
        try:
            async with asyncio.timeout(10):
                await self.post(message, lambda _: None)
        except (BridgeError, httpx.HTTPError, TimeoutError) as exc:
            print(f"omnilink-bridge: {message.get('method')} was not delivered: {exc}", file=sys.stderr)

    async def request(self, message: dict) -> None:
        try:
            await self.exchange(message)
        except OutcomeUnknown as exc:
            self.fail(message["id"], f"{exc}. The outcome is unknown: it may have taken effect. "
                                     "It was not sent again; check before repeating it.")
        except (BridgeError, httpx.HTTPError) as exc:
            self.fail(message["id"], f"{exc or type(exc).__name__}. The request was not carried out.")

    def fail(self, ident, text: str, code: int = ERROR) -> None:
        self.write({"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": text}})

    async def exchange(self, message: dict) -> None:
        """Send a request, again only where it cannot have been acted on."""
        until, delay = time.monotonic() + RECONNECT_SECONDS, 0.2
        token = refused = None
        reopened = False
        while message["id"] not in self.cancelled:
            try:
                # Getting a token, or a new session, waits for the gateway as the call does.
                token = token or await self.token(refused)
                session = self.session
                status = await self.post(message, self.write, token)
                if status == 404 and session is not None and not reopened:
                    await self.reopen(session)
                    reopened = True
                    continue
            except UNSENT as exc:
                if time.monotonic() + delay > until:
                    raise BridgeError(f"OmniLink cannot be reached: {exc or type(exc).__name__}") from exc
                await asyncio.sleep(delay)
                delay = min(delay * 2, 3)
                continue
            if status == 401 and refused is None:
                refused, token = token, None
            elif status is None:
                return
            else:
                raise BridgeError(f"OmniLink refused the request with HTTP {status}")

    async def token(self, refused: str | None = None) -> str:
        # In a thread, which finishes and stores what it got even if this is cancelled.
        try:
            return await asyncio.to_thread(self.credentials.access, refused)
        except UNSENT:                             # the refresh token was not used
            raise
        except httpx.HTTPError as exc:
            raise BridgeError(f"the token could not be refreshed: {exc or type(exc).__name__}") from exc

    async def reopen(self, lost: str) -> None:
        """Replace a session the gateway no longer knows, once for all who need it."""
        async with self.opening:
            if self.session != lost:
                return
            opening = {**self.initialize, "id": f"omnilink-bridge-{secrets.token_hex(8)}"}
            self.opened = None
            status = await self.post(opening, lambda _: None, session=(None, None))
            if status is not None or self.opened is None or self.opened[1] != self.protocol:
                raise BridgeError("OmniLink did not open an equivalent session; restart the client")
            opened = self.opened
            await self.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, lambda _: None, session=opened)
            # Only now, when it is ready for use. Until then other requests go out with the
            # old one, are refused, and wait here.
            self.session, self.protocol = opened

    async def post(self, message: dict, write, token: str | None = None, session: tuple | None = None) -> int | None:
        """POST one message and relay what comes back. Returns a 4xx status, which means
        the gateway did not act on it, or None once the message is dealt with."""
        token = token or await self.token()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
        ident, protocol = session or (self.session, self.protocol)
        if ident:
            headers["Mcp-Session-Id"] = ident
        if protocol:
            headers["Mcp-Protocol-Version"] = protocol
        wanted = message.get("id") if "method" in message else None
        try:
            async with self.client.stream("POST", self.url, json=message, headers=headers) as response:
                if 400 <= response.status_code < 500:
                    return response.status_code
                if not response.is_success:
                    raise OutcomeUnknown(f"OmniLink answered HTTP {response.status_code}")
                if wanted is None:
                    return None
                async for answer in messages(response):
                    final = answer.get("id") == wanted and "method" not in answer
                    if final and answer.get("error") == CUT_OFF:
                        raise OutcomeUnknown("OmniLink stopped before the call ended")
                    if final and message["method"] == "initialize" and "result" in answer:
                        self.opened = response.headers.get("mcp-session-id"), answer["result"].get("protocolVersion")
                        if session is None:                     # the client's own; reopen() waits
                            self.session, self.protocol = self.opened
                    write(answer)
                    if final:
                        return None
        except UNSENT:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise OutcomeUnknown(f"the connection to OmniLink failed ({type(exc).__name__})") from exc
        raise OutcomeUnknown("OmniLink ended the response without an answer")

    async def close(self) -> None:
        running = list(self.tasks.values())
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
        if self.session:
            with contextlib.suppress(BridgeError, httpx.HTTPError, TimeoutError):
                async with asyncio.timeout(3):
                    await self.client.delete(self.url, headers={"Authorization": f"Bearer {await self.token()}",
                                                                "Mcp-Session-Id": self.session})


async def messages(response: httpx.Response):
    """The JSON-RPC messages of a JSON or an event-stream response, bounded in size."""
    events = response.headers.get("content-type", "").startswith("text/event-stream")
    buffer, data = bytearray(), bytearray()
    async for chunk in response.aiter_bytes():
        buffer += chunk
        if events and b"\n" in chunk:
            *lines, rest = bytes(buffer).split(b"\n")
            buffer = bytearray(rest)
            for line in lines:
                line = line.rstrip(b"\r")
                if line.startswith(b"data:"):
                    data += line[5:].removeprefix(b" ") + b"\n"
                elif not line and data:
                    if data.strip():
                        yield decoded(data)
                    data = bytearray()
        if len(buffer) + len(data) > MAX_MESSAGE:
            raise ValueError("message too large")
    if not events:
        yield decoded(buffer)


def decoded(raw: bytes | bytearray) -> dict:
    message = json.loads(raw)
    if not isinstance(message, dict):
        raise ValueError("not a JSON-RPC message")
    return message


async def run(credentials) -> None:
    loop, lines = asyncio.get_running_loop(), asyncio.Queue()

    def read() -> None:
        for line in sys.stdin.buffer:
            loop.call_soon_threadsafe(lines.put_nowait, line)
        loop.call_soon_threadsafe(lines.put_nowait, None)

    def write(message: dict) -> None:
        sys.stdout.write(json.dumps(message, ensure_ascii=True, separators=(",", ":")) + "\n")
        sys.stdout.flush()

    threading.Thread(target=read, daemon=True).start()
    # A connection per request: one kept open across a gateway restart would make a call
    # that never ran indistinguishable from one that did.
    limits = httpx.Limits(max_connections=100, max_keepalive_connections=0)
    async with httpx.AsyncClient(limits=limits, **http_options(credentials.url)) as client:
        bridge = Bridge(credentials, client, write)
        try:
            while (line := await lines.get()) is not None:
                if not line.strip():
                    continue
                try:
                    message = decoded(line)
                except ValueError:
                    bridge.fail(None, "Parse error", -32700)
                    continue
                await bridge.receive(message)
        finally:
            await bridge.close()


# -- sign-in ------------------------------------------------------------------------------------------

def login(url: str, path: Path, paste: bool) -> None:
    """The OAuth authorization code flow with PKCE, once, in the owner's browser."""
    checked_url(url)
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    with httpx.Client(**http_options(url)) as client:
        resource = fetch(client, f"{origin}/.well-known/oauth-protected-resource{parts.path}")
        if str(resource.get("resource", "")).rstrip("/") != url.rstrip("/"):
            raise BridgeError(f"{origin} does not describe {url}")
        issuer = str((resource.get("authorization_servers") or [""])[0]).rstrip("/")
        if issuer != origin:                       # OmniLink is its own authorization server
            raise BridgeError(f"unexpected authorization server {issuer!r}")
        server = fetch(client, f"{origin}/.well-known/oauth-authorization-server")
        endpoints = {name: str(server.get(name, "")) for name in
                     ("registration_endpoint", "authorization_endpoint", "token_endpoint")}
        for name, endpoint in endpoints.items():
            if not endpoint.startswith(f"{origin}/"):
                raise BridgeError(f"unexpected {name} {endpoint!r}")

        answers: list[str] = []
        listener = http.server.HTTPServer(("127.0.0.1", 0), callback_handler(answers))
        try:
            redirect = f"http://127.0.0.1:{listener.server_port}/callback"
            registered = client.post(endpoints["registration_endpoint"], json={
                "client_name": "OmniLink stdio bridge", "redirect_uris": [redirect],
                "token_endpoint_auth_method": "none", "response_types": ["code"],
                "grant_types": ["authorization_code", "refresh_token"], "scope": "mcp"})
            if registered.status_code != 201:
                raise BridgeError(f"registration was refused with HTTP {registered.status_code}")
            client_id = registered.json()["client_id"]
            verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(24)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            print("Open this address in a browser and approve the principal this bridge acts as:\n\n"
                  + endpoints["authorization_endpoint"] + "?" + urlencode({
                      "response_type": "code", "client_id": client_id, "redirect_uri": redirect, "state": state,
                      "code_challenge": challenge, "code_challenge_method": "S256", "scope": "mcp",
                      "resource": url}) + "\n", flush=True)
            if paste:
                answers.append(input("Then paste the address the browser ends on (it may not load): ").strip())
            until = time.monotonic() + LOGIN_SECONDS
            while not answers:
                listener.timeout = until - time.monotonic()
                if listener.timeout <= 0:
                    raise BridgeError("no answer from the browser")
                listener.handle_request()
        finally:
            listener.server_close()
        answer = parse_qs(urlsplit(answers[0]).query)
        if not secrets.compare_digest(answer.get("state", [""])[0].encode(), state.encode()):
            raise BridgeError("the answer is not for this sign-in")
        if "code" not in answer:
            raise BridgeError(f"not approved: {answer.get('error', ['no code'])[0]}")
        issued = client.post(endpoints["token_endpoint"], data={
            "grant_type": "authorization_code", "client_id": client_id, "code": answer["code"][0],
            "code_verifier": verifier, "redirect_uri": redirect, "resource": url})
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_private(path, {"url": url, "token_endpoint": endpoints["token_endpoint"], "client_id": client_id,
                             **token_fields(issued)})
    print(f"Signed in. Credentials are in {path}")


def fetch(client: httpx.Client, url: str) -> dict:
    response = client.get(url)
    try:
        response.raise_for_status()
        return decoded(response.content)
    except (httpx.HTTPError, ValueError) as exc:
        raise BridgeError(f"{url} answered HTTP {response.status_code} without usable metadata") from exc


def callback_handler(answers: list[str]):
    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 10

        def do_GET(self) -> None:
            found = urlsplit(self.path).path == "/callback"
            if found:
                answers.append(self.path)
            self.send_response(200 if found else 404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"You can close this page and return to the terminal.\n" if found else b"")

        def log_message(self, *args) -> None:      # the request line holds the code
            pass

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="omnilink-bridge", description="Relay a stdio MCP client to OmniLink")
    commands = parser.add_subparsers(dest="command", required=True)
    signin = commands.add_parser("login", help="sign in to an OAuth listener, once")
    signin.add_argument("url", help="the MCP endpoint, such as https://gateway.example/mcp")
    signin.add_argument("--credentials", type=Path, required=True, help="where to keep the tokens (mode 600)")
    signin.add_argument("--paste", action="store_true", help="paste the final address (browser on another machine)")
    serve = commands.add_parser("serve", help="relay MCP between stdio and the gateway")
    source = serve.add_mutually_exclusive_group(required=True)
    source.add_argument("--credentials", type=Path, help="the file login wrote")
    source.add_argument("--token-file", type=Path, help="a client token for the loopback listener (mode 600)")
    serve.add_argument("--url", help="the MCP endpoint, with --token-file")
    args = parser.parse_args(argv)
    if args.command == "serve" and bool(args.token_file) != bool(args.url):
        parser.error("--token-file and --url go together")
    try:
        if args.command == "login":
            login(args.url, args.credentials, args.paste)
        else:
            asyncio.run(run(StaticToken(args.url, args.token_file) if args.token_file
                            else OAuthTokens(args.credentials)))
    except (BridgeError, httpx.HTTPError) as exc:
        print(f"omnilink-bridge: {exc or type(exc).__name__}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
