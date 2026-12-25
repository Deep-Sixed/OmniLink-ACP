"""Upstream destination checks and per-upstream credentials.

Every HTTP upstream is validated when it is configured and again before each
connection, because DNS can change after registration. Credentials belong to one
upstream and are read at use time from the operator's environment or a file;
the caller's own credentials are never forwarded.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import anyio
import httpcore
import httpx

_HEADER = re.compile(r"[A-Za-z0-9-]{1,64}")


class UpstreamError(ValueError):
    pass


# -- allow_private: approved private addresses (per address since 5c-3a) -------------------------------

MAX_ALLOW_PRIVATE = 32
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_METADATA6 = ipaddress.ip_network("fd00:ec2::/32")
Networks = tuple  # of ipaddress networks


def _unmapped(address: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _never(address: ipaddress._BaseAddress) -> str | None:
    """Addresses refused for every upstream, approved or not."""
    if address.is_loopback:  # before is_reserved: IPv6 ::1 sits in reserved ::/8
        return None
    # Link-local covers 169.254.169.254 and other cloud metadata endpoints.
    if address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
        return "link-local, multicast, unspecified or reserved address"
    if isinstance(address, ipaddress.IPv6Address) and address in _METADATA6:
        return "metadata address"
    return None


def _needs_approval(address: ipaddress._BaseAddress) -> bool:
    return address.is_private or address.is_loopback or address in _CGNAT


def _address_problem(address: ipaddress._BaseAddress, allowed: Networks) -> str | None:
    address = _unmapped(address)
    problem = _never(address)
    if problem:
        return problem
    if _needs_approval(address) and not any(address.version == n.version and address in n for n in allowed):
        return "private or loopback address not approved by allow_private"
    return None


REPLACED_TRUE = ('allow_private: true was replaced in 5c-3a; list the approved private addresses or networks, '
                 'for example ["10.0.0.5", "192.168.1.0/24"]')


def parse_allow_private(value: object) -> list[str]:
    """An entry's ``allow_private``: a list of private or loopback addresses and
    networks, returned canonical and sorted (empty: none approved). ``true``, which
    approved every private address a host resolved to, is refused."""
    if value is None or value is False:
        return []
    if value is True:
        raise UpstreamError(REPLACED_TRUE)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value) or len(value) > MAX_ALLOW_PRIVATE:
        raise UpstreamError(f"allow_private must be a list of at most {MAX_ALLOW_PRIVATE} private addresses "
                            "or networks")
    networks = set()
    for text in value:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise UpstreamError("allow_private entries must be IP addresses or networks") from exc
        first, last = _unmapped(network.network_address), _unmapped(network.broadcast_address)
        if any(_never(a) for a in (first, last)) or not all(_needs_approval(a) for a in (first, last)):
            raise UpstreamError("allow_private entries must be private or loopback addresses "
                                "(never link-local, metadata or public ones)")
        networks.add(network)
    return [str(n) for n in sorted(networks, key=lambda n: (n.version, n))]


def private_networks(flags: dict) -> Networks:
    """The networks an upstream's stored flags approve. A legacy ``true`` that was
    not migrated approves nothing (fail closed)."""
    stored = flags.get("allow_private")
    if not isinstance(stored, list):
        return ()
    out = []
    for text in stored:
        try:
            out.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return tuple(out)


def allowance(value: object) -> Networks:
    """Networks from whatever a caller holds: stored flags' list, a tuple of
    networks, or nothing."""
    if isinstance(value, bool):
        # Since 5c-3a an approval is a list of addresses; a boolean is a caller's bug.
        raise TypeError("allow_private is a list of approved private networks, not a boolean")
    if isinstance(value, (tuple, list)):
        return tuple(v if isinstance(v, (ipaddress.IPv4Network, ipaddress.IPv6Network))
                     else ipaddress.ip_network(v, strict=False) for v in value)
    return ()


def check_url_syntax(url: str) -> tuple[str, str, int]:
    """Validate scheme and form; returns (scheme, host, port)."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise UpstreamError("upstream URL is malformed") from exc
    if parts.scheme not in ("http", "https"):
        raise UpstreamError("upstream URL must use http or https")
    if parts.username is not None or parts.password is not None:
        raise UpstreamError("upstream URL must not contain credentials")
    if not parts.hostname:
        raise UpstreamError("upstream URL has no host")
    return parts.scheme, parts.hostname, port or (443 if parts.scheme == "https" else 80)


async def resolve(url: str) -> list[ipaddress._BaseAddress]:
    """The URL host's addresses, in resolution order (one lookup)."""
    scheme, host, port = check_url_syntax(url)
    try:
        infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UpstreamError("upstream host does not resolve") from exc
    addresses: list[ipaddress._BaseAddress] = []
    for info in infos:
        address = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise UpstreamError("upstream host does not resolve")
    return addresses


async def checked_addresses(url: str, allow_private: Networks | list) -> list[ipaddress._BaseAddress]:
    """Resolve the URL's host once and check every address it resolves to; returns
    them in resolution order. A caller that connects to one of these addresses (rather
    than resolving the name again) closes the DNS check-to-connect gap. Every private
    or loopback address must be inside ``allow_private`` (5c-3a)."""
    allowed = allowance(allow_private)
    scheme = check_url_syntax(url)[0]
    addresses = await resolve(url)
    for address in addresses:
        problem = _address_problem(address, allowed)
        if problem:
            raise UpstreamError(f"upstream destination refused: {problem}")
    if scheme == "http" and not all(a.is_loopback for a in addresses):
        raise UpstreamError("plain http is only allowed to loopback; use https")
    return addresses


async def check_destination(url: str, allow_private: Networks | list) -> None:
    """Refuse destinations an upstream must not reach; run before each connection."""
    await checked_addresses(url, allow_private)


# -- pinned connections (4c-1; MCP over HTTP and A2A in 5c-1) ------------------------------------------

class ResponseTooLarge(httpx.ReadError):
    pass


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    """Connects only to the checked address, and only for the registered host and
    port; the HTTP stack never resolves the name."""

    def __init__(self, host: str, port: int, address: ipaddress._BaseAddress):
        self._host, self._port, self._address = host, port, str(address)
        self._inner = httpcore.AnyIOBackend()
        self.connected: list[str] = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if host.lower().strip("[]") != self._host or port != self._port:
            raise httpcore.ConnectError("connection to an unregistered destination refused")
        self.connected.append(self._address)
        return await self._inner.connect_tcp(self._address, port, timeout=timeout, local_address=local_address,
                                             socket_options=socket_options)

    async def connect_unix_socket(self, *args, **kwargs):
        raise httpcore.ConnectError("unix sockets are not used")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _Capped(httpx.AsyncByteStream):
    def __init__(self, stream: httpx.AsyncByteStream, limit: int):
        self._stream, self._limit, self._read = stream, limit, 0

    async def __aiter__(self):
        async for chunk in self._stream:
            self._read += len(chunk)
            if self._read > self._limit:
                raise ResponseTooLarge("the upstream's response is too large")
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class PinnedTransport(httpx.AsyncHTTPTransport):
    """``httpx``'s transport over a connection pool whose network backend is pinned.
    The pool is replaced after construction (``_pool``, checked by an SDK upgrade
    test); everything else, including exception mapping, is httpx's own."""

    def __init__(self, host: str, port: int, address: ipaddress._BaseAddress, limit: int, *,
                 connections: int = 1, keepalive: int = 0, ssl_context=None):
        super().__init__(trust_env=False, retries=0)
        self.backend = _PinnedBackend(host, port, address)
        ssl_context = ssl_context or self._pool._ssl_context
        self._pool = httpcore.AsyncConnectionPool(ssl_context=ssl_context, max_connections=connections,
                                                  max_keepalive_connections=keepalive, http1=True, http2=False,
                                                  retries=0, network_backend=self.backend)
        self._limit = limit

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await super().handle_async_request(request)
        return httpx.Response(response.status_code, headers=response.headers,
                              stream=_Capped(response.stream, self._limit), extensions=response.extensions,
                              request=request)



class CredentialUnavailable(UpstreamError):
    """A configured credential that cannot be read now: a missing variable or file, or
    a vault failure. The call is not sent (``credential_unavailable``)."""


@dataclass(frozen=True)
class Credential:
    """One upstream's credential, read at use time; never logged or echoed.

    Exactly one source: an environment variable (``env``), a file (``file``) or,
    with OmniLink Vault (phase 5), a KV v2 reference (``vault``), read from the
    backend just before the connection, in ``resolve``.
    """
    env: str | None = None
    file: str | None = None
    header: str = "Authorization"
    scheme: str | None = "Bearer"
    vault: str | None = None

    @classmethod
    def parse(cls, value: object) -> "Credential":
        if not isinstance(value, dict):
            raise UpstreamError("credential must be an object")
        unknown = set(value) - {"env", "file", "vault", "header", "scheme"}
        if unknown:
            raise UpstreamError(f"unknown credential fields: {sorted(unknown)}")
        env, file, vault_ref = value.get("env"), value.get("file"), value.get("vault")
        if sum(source is not None for source in (env, file, vault_ref)) != 1:
            raise UpstreamError("credential needs exactly one of env, file or vault")
        if env is not None and not (isinstance(env, str) and re.fullmatch(r"[A-Z_][A-Z0-9_]*", env)):
            raise UpstreamError("credential env must be an upper-case variable name")
        if file is not None and not (isinstance(file, str) and Path(file).is_absolute()):
            raise UpstreamError("credential file must be an absolute path")
        if vault_ref is not None:
            from . import vault
            vault.Reference.parse(vault_ref)            # the syntax, before anything is stored
        header = value.get("header", "Authorization")
        if not isinstance(header, str) or not _HEADER.fullmatch(header):
            raise UpstreamError("credential header must be a header name")
        scheme = value.get("scheme", "Bearer" if header.lower() == "authorization" else None)
        if scheme is not None and not (isinstance(scheme, str) and re.fullmatch(r"[A-Za-z]{1,32}", scheme)):
            raise UpstreamError("credential scheme must be a single word")
        return cls(env, file, header, scheme, vault_ref)

    def require_own(self, namespace: str) -> None:
        """For a vault reference: the source is enabled, and the reference names only
        its upstream's own path (``omnilink/upstreams/<namespace>/shared``). Checked at
        registration, at sync and at the send boundary. Nothing to check for the other
        sources."""
        if self.vault is not None:
            from . import vault
            if not vault.configured():
                # Absent the vault configuration the source is disabled: refused at
                # registration, and not sent at use time.
                raise CredentialUnavailable("vault credentials need the --vault file (omnilink and omnilink-admin)")
            vault.Reference.parse(self.vault).require_own(namespace)

    def headers(self) -> dict[str, str]:
        """The header from an environment variable or a file, read now."""
        if self.vault is not None:
            raise UpstreamError("a vault credential is read with resolve(), before the connection")
        if self.env is not None:
            secret = os.environ.get(self.env)
        else:
            try:
                secret = Path(self.file).read_text().strip()
            except OSError:
                secret = None
        if not secret:
            # Fail closed: a configured credential that is missing must not turn
            # into an unauthenticated request.
            raise CredentialUnavailable("upstream credential is not available")
        if any(c in secret for c in "\r\n"):
            raise CredentialUnavailable("upstream credential contains a line break")
        return self._header(secret)

    async def resolve(self, namespace: str) -> dict[str, str]:
        """The header, from any source, read now. A vault read is network I/O with
        its own deadline, so it happens here, in the call's asynchronous preflight,
        before the upstream connection. Raises CredentialUnavailable (a VaultError
        for a vault failure, with its reason code) or UpstreamError."""
        if self.vault is None:
            return self.headers()
        from . import vault
        self.require_own(namespace)                     # again, at the send boundary
        client = vault.client()
        if client is None:
            raise CredentialUnavailable("vault credentials need the --vault file (omnilink and omnilink-admin)")
        return self._header(await client.read(vault.Reference.parse(self.vault)))

    def _header(self, secret: str) -> dict[str, str]:
        return {self.header: f"{self.scheme} {secret}" if self.scheme else secret}


async def credential_headers(credential_ref: str | None, namespace: str) -> dict[str, str]:
    """The headers for an upstream's stored credential reference (none without one)."""
    if not credential_ref:
        return {}
    return await Credential.parse(json.loads(credential_ref)).resolve(namespace)


_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")


def check_stdio(command: str, args, env, pass_env, cwd: str) -> None:
    """Validate an operator-approved STDIO upstream; there is never a shell."""
    if not isinstance(command, str) or not Path(command).is_absolute():
        raise UpstreamError("stdio command must be an absolute path")
    if not Path(command).is_file() or not os.access(command, os.X_OK):
        raise UpstreamError("stdio command must be an existing executable file")
    if not all(isinstance(a, str) and "\0" not in a for a in args):
        raise UpstreamError("stdio args must be strings")
    for name, value in env:
        if not _ENV_NAME.fullmatch(name) or not isinstance(value, str) or "\0" in value:
            raise UpstreamError("stdio env must map upper-case names to strings")
    if not all(isinstance(n, str) and _ENV_NAME.fullmatch(n) for n in pass_env):
        raise UpstreamError("stdio pass_env must list upper-case variable names")
    if not isinstance(cwd, str) or not Path(cwd).is_absolute() or not Path(cwd).is_dir():
        raise UpstreamError("stdio cwd must be an existing absolute directory")


def parse_entry_allow_private(entry: dict, flags: dict, error: type[Exception]) -> None:
    """Parse an entry's ``allow_private`` into ``flags`` (stored only when non-empty),
    raising the entry's own configuration error."""
    try:
        networks = parse_allow_private(entry.get("allow_private"))
    except UpstreamError as exc:
        raise error(str(exc)) from exc
    if networks:
        flags["allow_private"] = networks


async def legacy_allowance(destination: dict, timeout: float = 5.0) -> list[str]:
    """For a stored legacy ``allow_private: true``: the private and loopback addresses
    the upstream's host resolves to now, each as a single-address network (5c-3a).
    Nothing is approved if the host does not resolve in time."""
    url = destination.get("url") or destination.get("base_url")
    if not isinstance(url, str):
        return []
    try:
        with anyio.fail_after(timeout):
            addresses = await resolve(url)
    except (UpstreamError, TimeoutError):
        return []
    approved = {ipaddress.ip_network(_unmapped(a)) for a in addresses
                if _needs_approval(_unmapped(a)) and not _never(_unmapped(a))}
    return [str(n) for n in sorted(approved, key=lambda n: (n.version, n))]


async def migrate_legacy_allow_private(registry) -> int:
    """Narrow every stored ``allow_private: true`` to the addresses its host resolves
    to now; returns how many upstreams were narrowed."""
    rows = registry.store.query("SELECT id, destination, flags FROM upstreams WHERE state = 'active'")
    narrowed = 0
    import json
    for row in rows:
        flags = json.loads(row["flags"])
        if flags.get("allow_private") is not True:
            continue
        approved = await legacy_allowance(json.loads(row["destination"]))
        new = {k: v for k, v in flags.items() if k != "allow_private"}
        if approved:
            new["allow_private"] = approved
        reason = ("allow_private true narrowed to the addresses resolved at start" if approved
                  else "allow_private true withdrawn: the host did not resolve to a private address")
        if registry.narrow_upstream_flags(row["id"], new, flags, reason):
            narrowed += 1
    return narrowed
