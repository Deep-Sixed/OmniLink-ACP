"""OmniLink Vault (phase 5): the runtime client for ``vault`` credential references.

An upstream credential, or a principal's own credential, may name a secret in
OpenBao or HashiCorp Vault instead of an environment variable or a file::

    {"vault": "omnilink/upstreams/qg/shared#token"}

This module is the only code that talks to the backend at run time. It uses two
endpoints that both products serve with the same semantics, AppRole login and the
KV v2 read, and nothing else (docs/openbao-secrets-design.md, "OmniLink
integration"). Neither product is modified or wrapped.

Kept here, whatever the caller does:

- the backend is reached only at the configured address, over TLS 1.2 or later,
  with the pinned CA and server name; redirects are refused, and no environment
  variable (proxies, certificate bundles, ``.netrc``, ``VAULT_*``, ``BAO_*``) has
  any effect;
- the token lives in memory only; it is obtained lazily, by one login at a time,
  and a refused login backs off instead of being retried per call;
- every read is bounded by a concurrency limit and a total deadline, which
  include the wait for a slot and the login;
- every failure is a ``VaultError`` carrying one fixed reason code. No value,
  token, ``role_id``, ``secret_id`` or backend error body appears in an exception
  or a log line.
"""
from __future__ import annotations

import asyncio
import logging
import re
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import httpx

from .upstream import CredentialUnavailable, UpstreamError

_log = logging.getLogger("omnilink.vault")

#: The fixed answers to "does this reference resolve", besides "ok". Nothing else,
#: never the value, its length, a hash or a prefix.
REASONS = ("not_found", "field_missing", "empty", "invalid", "sealed", "unavailable")

#: The gateway's own KV v2 mount. References are confined to it.
MOUNT = "omnilink"
MAX_VALUE = 8192                    # the existing secret checks
_SEGMENT = re.compile(r"[A-Za-z0-9_.-]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class VaultError(CredentialUnavailable):
    """A vault credential could not be read. ``reason`` is one of ``REASONS``. The
    call that needed it is not sent (``credential_unavailable``)."""

    def __init__(self, reason: str):
        if reason not in REASONS:
            raise ValueError(f"unknown vault reason {reason!r}")
        super().__init__(f"vault credential unavailable: {reason}")
        self.reason = reason


class VaultReferenceError(UpstreamError):
    """A reference that is malformed or names a path that is not its own."""


class VaultConfigError(ValueError):
    pass


# -- the reference ------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Reference:
    """``<mount>/<path>#<field>``: a KV v2 secret and one of its fields.

    No version selector: the current version is read, so a rotation takes effect
    on the next call. Written as text it is ``vault:<mount>/<path>#<field>``.
    """
    mount: str
    path: tuple[str, ...]
    field: str

    @classmethod
    def parse(cls, value: object) -> "Reference":
        if not isinstance(value, str):
            raise VaultReferenceError("vault reference must be a string")
        location, hash_, field = value.partition("#")
        if not hash_:
            raise VaultReferenceError("vault reference must end with #<field>")
        segments = location.split("/")
        if len(segments) < 2:
            raise VaultReferenceError("vault reference must be <mount>/<path>#<field>")
        for part in (*segments, field):
            if part in (".", "..") or not _SEGMENT.fullmatch(part):
                raise VaultReferenceError(
                    "vault reference segments and field use only letters, digits, '_', '.' and '-'")
        return cls(segments[0], tuple(segments[1:]), field)

    def __str__(self) -> str:
        return f"{self.mount}/{'/'.join(self.path)}#{self.field}"

    @property
    def text(self) -> str:
        return f"vault:{self}"

    @property
    def api_path(self) -> str:
        # KV v2: OmniLink inserts data/. Every segment was checked, so nothing to quote.
        return f"/v1/{self.mount}/data/{'/'.join(self.path)}"

    def require_own(self, namespace: str, principal: str | None = None) -> None:
        """Confine the reference to its upstream's or principal's own path, so an
        administrator cannot point one upstream at another's secret (the confused
        deputy rule). Checked at registration, at sync and at the send boundary."""
        if principal is None:
            own = ("upstreams", namespace, "shared")
            where = f"vault:{MOUNT}/upstreams/{namespace}/shared"
        else:
            own = ("upstreams", namespace, "principals", principal)
            where = f"vault:{MOUNT}/upstreams/{namespace}/principals/{principal}"
        if self.mount != MOUNT or self.path != own:
            raise VaultReferenceError(f"vault reference must name its own path, {where}#<field>")


# -- the configuration ---------------------------------------------------------------------------------------

#: Project names under secret/, as vault_admin.py accepts them, and names that are
#: mounts or infrastructure, never projects.
PROJECT = re.compile(r"[a-z][a-z0-9-]{1,30}")
RESERVED_PROJECTS = frozenset({"omnilink", "human", "secret", "sys", "auth", "identity", "canary"})

BACKENDS = ("openbao", "vault")             # the operator's declared product; the calls are the same


@dataclass(frozen=True)
class ManagementConfig:
    """The dashboard's management session (phase 5b): the owner's backend user, on its
    own auth mount, holding only the management policy."""
    mount: str = "userpass-dashboard"
    user: str = "owner-dashboard"
    policy: str = "omnilink-manager"
    # 5b.2: the projects under secret/ the Secrets page manages (each the
    # administrator's own, as vault_admin.py add-project creates them), and whether
    # Reveal is offered (owner decision: on).
    projects: tuple[str, ...] = ()
    reveal: bool = True
    # 5b.3: the local monitor's status file (monitor.py, MONITOR_STATUS_FILE), for the
    # Health page; None: the page says no monitor is configured.
    health_file: str | None = None

    @classmethod
    def parse(cls, value: object) -> "ManagementConfig":
        if not isinstance(value, dict):
            raise VaultConfigError("vault.management must be an object")
        unknown = set(value) - {"mount", "user", "policy", "projects", "reveal", "health_file"}
        if unknown:
            raise VaultConfigError(f"unknown vault.management fields: {sorted(unknown)}")
        defaults = cls()
        fields = {}
        for name in ("mount", "user", "policy"):
            item = value.get(name, getattr(defaults, name))
            if not isinstance(item, str) or not _SEGMENT.fullmatch(item) or item in (".", "..", "root", "default"):
                raise VaultConfigError(f"vault.management.{name} must be a name")
            fields[name] = item
        projects = value.get("projects", [])
        if not isinstance(projects, list) or len(projects) > 100 or len(set(projects)) != len(projects) or not all(
                isinstance(p, str) and PROJECT.fullmatch(p) and p not in RESERVED_PROJECTS for p in projects):
            raise VaultConfigError("vault.management.projects must be distinct project names ([a-z][a-z0-9-]{1,30})")
        reveal = value.get("reveal", True)
        if not isinstance(reveal, bool):
            raise VaultConfigError("vault.management.reveal must be true or false")
        health_file = value.get("health_file")
        if health_file is not None:
            health_file = _absolute(health_file, "vault.management.health_file")
        return cls(**fields, projects=tuple(projects), reveal=reveal, health_file=health_file)


@dataclass(frozen=True)
class VaultConfig:
    """OmniLink's one ``vault`` block. Absent: the source is disabled."""
    address: str                    # https://host[:port], the operator's explicit choice
    ca_file: str                    # the pinned CA; nothing else is trusted
    server_name: str                # the name the server certificate must carry
    role_id_file: str
    secret_id_file: str
    approle_mount: str = "approle-omnilink"
    timeout_seconds: float = 3.0    # the total deadline per read, login included
    connections: int = 4            # pool size, and the concurrency limit on reads
    backend: str = "openbao"        # declared, shown on the dashboard (5b)
    management: ManagementConfig | None = None      # None: no dashboard sign-in (5b)

    @classmethod
    def parse(cls, value: object) -> "VaultConfig":
        if not isinstance(value, dict):
            raise VaultConfigError("vault must be an object")
        unknown = set(value) - {"address", "ca_file", "server_name", "approle", "timeout_seconds", "backend",
                                "management"}
        if unknown:
            raise VaultConfigError(f"unknown vault fields: {sorted(unknown)}")
        address = value.get("address")
        if not isinstance(address, str):
            raise VaultConfigError("vault.address is required")
        parts = urlsplit(address)
        if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                or parts.path not in ("", "/") or parts.query or parts.fragment):
            raise VaultConfigError("vault.address must be https://host[:port] with no path")
        try:
            parts.port
        except ValueError:
            raise VaultConfigError("vault.address has an invalid port") from None
        ca_file = _absolute(value.get("ca_file"), "vault.ca_file")
        server_name = value.get("server_name", parts.hostname)
        if not isinstance(server_name, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", server_name):
            raise VaultConfigError("vault.server_name must be a host name")
        approle = value.get("approle")
        if not isinstance(approle, dict):
            raise VaultConfigError("vault.approle is required")
        unknown = set(approle) - {"role_id_file", "secret_id_file", "mount"}
        if unknown:
            raise VaultConfigError(f"unknown vault.approle fields: {sorted(unknown)}")
        mount = approle.get("mount", "approle-omnilink")
        if not isinstance(mount, str) or not _SEGMENT.fullmatch(mount) or mount in (".", ".."):
            raise VaultConfigError("vault.approle.mount must be a mount name")
        timeout = value.get("timeout_seconds", 3)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
            raise VaultConfigError("vault.timeout_seconds must be a number from 0 to 30")
        backend = value.get("backend", "openbao")
        if backend not in BACKENDS:
            raise VaultConfigError(f"vault.backend must be one of {list(BACKENDS)}")
        management = value.get("management")
        return cls(address.rstrip("/"), ca_file, server_name,
                   _absolute(approle.get("role_id_file"), "vault.approle.role_id_file"),
                   _absolute(approle.get("secret_id_file"), "vault.approle.secret_id_file"),
                   mount, float(timeout), backend=backend,
                   management=None if management is None else ManagementConfig.parse(management))


def _absolute(value: object, name: str) -> str:
    if not isinstance(value, str) or not Path(value).is_absolute() or "\0" in value:
        raise VaultConfigError(f"{name} must be an absolute path")
    return value


def _context(ca_file: str) -> ssl.SSLContext:
    """TLS 1.2 or later, verifying the server against the pinned CA only."""
    context = ssl.create_default_context(cafile=ca_file)     # cafile given: no system roots
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _secret_file(path: str) -> str:
    text = Path(path).read_text().strip()
    if not text or _CONTROL.search(text):
        raise OSError("empty or malformed")
    return text


# -- the client ----------------------------------------------------------------------------------------------

class VaultClient:
    """One shared client per gateway: AppRole login and KV v2 read, bounded."""

    BACKOFF_FIRST = 30.0            # a failed login is retried once, then backs off
    BACKOFF_MAX = 300.0             # doubling to 5 minutes
    RENEW_BEFORE = 60.0             # log in again shortly before the token expires

    def __init__(self, config: VaultConfig, *, transport: httpx.AsyncBaseTransport | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.config = config
        self._clock = clock
        self._http = httpx.AsyncClient(
            base_url=config.address,
            verify=_context(config.ca_file) if transport is None else True,
            transport=transport,
            trust_env=False,                    # no ambient proxy, CA bundle or .netrc
            follow_redirects=False,
            limits=httpx.Limits(max_connections=config.connections,
                                max_keepalive_connections=config.connections),
            timeout=httpx.Timeout(config.timeout_seconds),
            headers={"User-Agent": "OmniLink"})
        self._slots = asyncio.Semaphore(config.connections)
        self._token: str | None = None
        self._token_expires = 0.0
        self._login_task: asyncio.Task | None = None
        self._backoff = 0.0
        self._backoff_until = 0.0
        self._loop: asyncio.AbstractEventLoop | None = None

    async def aclose(self) -> None:
        await self._http.aclose()

    async def read(self, reference: Reference) -> str:
        """The current value of the reference's field. Raises VaultError."""
        try:
            return await asyncio.wait_for(self._read(reference), self.config.timeout_seconds)
        except TimeoutError:
            raise VaultError("unavailable") from None

    async def call(self, method: str, path: str, body: dict | None = None) -> httpx.Response:
        """One request as this client's AppRole identity (5c.1, a principal's own), under
        the same concurrency limit and total deadline as a read. A 403 is retried once
        after a fresh login; a second 403 is the backend's refusal and is returned.
        Raises VaultError (``sealed`` or ``unavailable``)."""
        async def run() -> httpx.Response:
            async with self._slots:
                token = await self._ensure_token()
                response = await self._request(method, path, token=token, body=body)
                if response.status_code == 403:
                    self._drop(token)
                    token = await self._ensure_token()
                    response = await self._request(method, path, token=token, body=body)
                if response.status_code == 503:
                    raise VaultError("sealed")
                return response
        try:
            return await asyncio.wait_for(run(), self.config.timeout_seconds)
        except TimeoutError:
            raise VaultError("unavailable") from None

    async def check(self, reference: Reference) -> str:
        """``ok`` or one reason code. The value is read by the runtime identity and
        discarded: never returned, measured or logged."""
        try:
            await self.read(reference)
        except VaultError as exc:
            return exc.reason
        return "ok"

    # -- internals ----------------------------------------------------------------------------------------

    async def _read(self, reference: Reference) -> str:
        async with self._slots:
            token = await self._ensure_token()
            response = await self._request("GET", reference.api_path, token=token)
            if response.status_code == 403:
                # Expired or revoked: log in again once, through the single-flight login.
                self._drop(token)
                token = await self._ensure_token()
                response = await self._request("GET", reference.api_path, token=token)
            return _field(response, reference.field)

    async def _request(self, method: str, path: str, *, token: str | None = None,
                       body: dict | None = None) -> httpx.Response:
        headers = {"X-Vault-Token": token} if token is not None else {}
        try:
            return await self._http.request(method, path, json=body, headers=headers,
                                            extensions={"sni_hostname": self.config.server_name})
        except httpx.HTTPError:
            raise VaultError("unavailable") from None

    async def _ensure_token(self) -> str:
        now = self._clock()
        if self._token is not None and now < self._token_expires - self.RENEW_BEFORE:
            return self._token
        if now < self._backoff_until:
            raise VaultError("unavailable")     # backing off: fail closed without contacting the vault
        task = self._login_task
        if task is None or task.done():
            task = self._login_task = asyncio.ensure_future(self._login())
            # Retrieved even if every waiter reached its deadline first.
            task.add_done_callback(lambda t: t.cancelled() or t.exception())
        # Shielded: a caller reaching its deadline does not cancel the login others wait for.
        return await asyncio.shield(task)

    def _drop(self, token: str) -> None:
        if self._token == token:
            self._token = None

    async def _login(self) -> str:
        cause = reason = ""
        for _attempt in range(2):           # retried at most once, then back off
            try:
                token, ttl = await self._login_once()
            except _LoginFailed as exc:
                cause, reason = exc.cause, exc.reason
                continue
            self._token, self._token_expires = token, self._clock() + ttl
            self._backoff = self._backoff_until = 0.0
            return token
        self._token = None
        self._backoff = min(self.BACKOFF_MAX, self._backoff * 2 if self._backoff else self.BACKOFF_FIRST)
        self._backoff_until = self._clock() + self._backoff
        # One line naming the cause, never a credential or the backend's error body.
        _log.warning("vault login failed (%s); vault-backed calls fail closed for %ds",
                     cause, int(self._backoff))
        raise VaultError(reason)

    async def _login_once(self) -> tuple[str, float]:
        try:
            role_id = _secret_file(self.config.role_id_file)
            secret_id = _secret_file(self.config.secret_id_file)
        except OSError:
            raise _LoginFailed("AppRole file unreadable", "unavailable") from None
        try:
            response = await self._request("POST", f"/v1/auth/{self.config.approle_mount}/login",
                                           body={"role_id": role_id, "secret_id": secret_id})
        except VaultError:
            raise _LoginFailed("backend unreachable", "unavailable") from None
        if response.status_code == 503:
            raise _LoginFailed("backend sealed", "sealed")
        if response.status_code != 200:
            raise _LoginFailed(f"HTTP {response.status_code}", "unavailable")
        try:
            auth = response.json()["auth"]
            token, ttl = auth["client_token"], auth["lease_duration"]
        except (ValueError, KeyError, TypeError):
            raise _LoginFailed("malformed login response", "unavailable") from None
        if not isinstance(token, str) or not token or _CONTROL.search(token) \
                or isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0:
            raise _LoginFailed("malformed login response", "unavailable")
        return token, float(ttl)


class _LoginFailed(Exception):
    def __init__(self, cause: str, reason: str):
        super().__init__(cause)
        self.cause, self.reason = cause, reason


def _field(response: httpx.Response, field: str) -> str:
    """The field's value from a KV v2 read, checked as any secret is."""
    status = response.status_code
    if status == 404:
        return _raise("not_found")
    if status == 503:
        return _raise("sealed")
    if status != 200:                       # 3xx (redirects are refused), 403 after a fresh login, 5xx
        return _raise("unavailable")
    try:
        data = response.json()["data"]["data"]
    except (ValueError, KeyError, TypeError):
        return _raise("unavailable")
    if not isinstance(data, dict):
        return _raise("not_found")          # a deleted current version has no data
    if field not in data:
        return _raise("field_missing")
    value = data[field]
    if not isinstance(value, str):
        return _raise("invalid")
    if not value.strip():
        return _raise("empty")
    if len(value) > MAX_VALUE or _CONTROL.search(value):
        return _raise("invalid")            # line breaks and control characters included
    return value


def _raise(reason: str):
    raise VaultError(reason)


# -- the gateway's vault -------------------------------------------------------------------------------------

_config: VaultConfig | None = None
_clients: dict[int, VaultClient] = {}           # one per event loop (tests run several)


def configure(config: VaultConfig | None) -> None:
    """Set the gateway's vault configuration (``--vault``), or disable the source
    with None. No connection is made here: OmniLink contacts the vault on the first
    read that needs it."""
    global _config
    _config = config
    _clients.clear()


def configured() -> bool:
    return _config is not None


def current() -> VaultConfig | None:
    """The gateway's vault configuration, or None when the source is disabled."""
    return _config


def load_file(path: str | Path) -> VaultConfig:
    """The operator's vault file, ``{"vault": {...}}`` (``--vault``, for both
    ``omnilink`` and ``omnilink-admin``). Raises VaultConfigError."""
    import json
    try:
        document = json.loads(Path(path).read_text())
    except OSError as exc:
        raise VaultConfigError(f"cannot read the vault file ({type(exc).__name__})") from None
    except ValueError:
        raise VaultConfigError("the vault file is not JSON") from None
    if not isinstance(document, dict) or set(document) != {"vault"}:
        raise VaultConfigError('the vault file must be {"vault": {...}}')
    return VaultConfig.parse(document["vault"])


def client() -> VaultClient | None:
    """The shared client for the running event loop, or None if disabled."""
    if _config is None:
        return None
    loop = asyncio.get_running_loop()
    existing = _clients.get(id(loop))
    if existing is None or existing._loop is not loop:
        existing = _clients[id(loop)] = VaultClient(_config)
        existing._loop = loop
    return existing


async def aclose() -> None:
    """Close the running loop's client and its dashboard management sessions, if any
    (at shutdown: each session's token is revoked)."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    from . import vault_management
    await vault_management.aclose()
    existing = _clients.pop(id(loop), None)
    if existing is not None and existing._loop is loop:
        await existing.aclose()
