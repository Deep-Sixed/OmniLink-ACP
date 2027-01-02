"""ContextBridge as an independently authorized upstream (4e).

ContextBridge's Computer Engine is registered in OmniLink as an MCP upstream
(``contextbridge[]`` in the configuration file), so its tools are ordinary
capabilities (``mcp:<namespace>/read_file``), granted per client and evaluated like
any other. Two independent checks apply to every call, and neither replaces the
other (architecture, "Integration boundary: ContextBridge"):

1. **OmniLink**: the caller's grants, and this upstream's **delegation contract**:
   the caller must hold an active delegation for this upstream revision, and the
   device the call names (``device``, ``local`` when absent) must be one OmniLink
   lets that principal name. The device is read from the final arguments, after the
   guardrails, at the moment of sending.
2. **ContextBridge**: the call is made with **that principal's own ContextBridge
   OAuth token**, so ContextBridge enforces the scopes and devices its owner
   approved for this principal, and every device policy on the device, on its own.

**Delegation, never a shared account.** Each OmniLink principal that should reach
ContextBridge gets its own grant through ContextBridge's existing remote OAuth
endpoint: OmniLink registers as a client with a loopback redirect, the owner
approves in ContextBridge's consent page (passphrase and authenticator code,
choosing scopes and devices), and OmniLink keeps the resulting tokens. ContextBridge's
local bearer token, which reaches every device, is never used. No ContextBridge code
changes; using a production ContextBridge needs ``127.0.0.1`` in its
``remote.allowed_redirect_hosts`` (a line in its own configuration, done by its
operator).

**The authoritative catalogue** is the operator's pinned tool list (``catalogue``,
an absolute path to a JSON file of MCP tools, for example exported once from
ContextBridge). It is reviewed and approved like any catalogue, and no principal's
own ContextBridge tool list ever feeds it, so one client's grant can never suspend
or expose another client's capabilities, and no token needs every scope to list
tools. A changed file is a new snapshot (grants on changed tools are suspended).

**Tokens** are never in SQLite: each delegation has a ``0600`` file in a ``0700``
directory beside the database (``<database>.delegations/``), written atomically.
Access tokens are refreshed shortly before they expire, one refresh at a time per
delegation (ContextBridge revokes a grant whose rotated refresh token is reused). A
refresh ContextBridge refuses means the owner revoked the grant: the delegation is
revoked in OmniLink and its file removed. Encryption at rest is a 5c item, as for
the other registry secrets.

**Revocation and running work.** Revoking a delegation (in OmniLink, or the owner
revoking the grant in ContextBridge) stops new calls at the next authorization (the
contract) or the next send (the token). A call already sent is not recalled:
ContextBridge's tools are unary MCP calls, cancelled with the MCP cancellation
notice, whose outcome is reported as ``SENT`` (no acknowledgement) or
``UNCONFIRMED``; a process or session a tool started on a device may keep running.
Neither is claimed to stop.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import stat
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx

from .capabilities import NAMESPACE
from .core.audit import now
from .core.model import CapabilityDescriptor, canonical_json
from .upstream import parse_entry_allow_private, private_networks  # noqa: F401
from .upstream import UpstreamError, check_url_syntax

_log = logging.getLogger("omnilink.contextbridge")

MAX_CATALOGUE_BYTES = 1 << 20
MAX_TOOLS = 256
MAX_RESPONSE = 64 << 10
REFRESH_MARGIN = 60.0
TOOL_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SCOPE = re.compile(r"[a-z]+:[a-z_]+")
DEFAULT_DEVICE = "local"
COPY_PARAMETERS = ("source_device", "destination_device")          # copy_file and sync_folders
DEVICE_PARAMETERS = ("device", *COPY_PARAMETERS)
TIMEOUT = httpx.Timeout(30.0, connect=10.0)


SOFTWARE_ID = "omnilink-acp"          # how OmniLink names itself in its registrations (7a)


def software_version() -> str:
    try:
        from importlib.metadata import version
        return version("omnilink-acp")[:32]
    except Exception:
        return "unknown"


class ContextBridgeConfigError(ValueError):
    pass


class DelegationError(RuntimeError):
    pass


class GrantRevoked(DelegationError):
    """ContextBridge refused the delegation's refresh token: the owner revoked it."""


# -- registration ----------------------------------------------------------------------------------------

def parse_contextbridge(entry: Any) -> tuple[str, dict, None, dict]:
    """One ``contextbridge[]`` entry, validated, as ``(namespace, destination, None, flags)``.
    There is no upstream credential: every call carries its caller's own delegation."""
    if not isinstance(entry, dict):
        raise ContextBridgeConfigError("each ContextBridge upstream must be an object")
    allowed = {"namespace", "url", "resource", "catalogue", "allow_private", "tls", "error_text"}
    if set(entry) - allowed:
        raise ContextBridgeConfigError("unknown ContextBridge fields; allowed: " + ", ".join(sorted(allowed)))
    namespace = entry.get("namespace")
    if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
        raise ContextBridgeConfigError("ContextBridge namespace must match [a-z][a-z0-9-]{0,23}")
    url, resource, catalogue = entry.get("url"), entry.get("resource"), entry.get("catalogue")
    for name, value in (("url", url), ("resource", resource)):
        if not isinstance(value, str):
            raise ContextBridgeConfigError(f"a ContextBridge upstream needs {name}")
        try:
            check_url_syntax(value)
        except UpstreamError as exc:
            raise ContextBridgeConfigError(f"{name}: {exc}") from exc
        if urlsplit(value).query or urlsplit(value).fragment:
            raise ContextBridgeConfigError(f"{name} must not have a query or fragment")
    if not isinstance(catalogue, str) or not Path(catalogue).is_absolute():
        raise ContextBridgeConfigError("catalogue must be an absolute path to the pinned tool list")
    flags: dict = {"requires_delegation": True}
    parse_entry_allow_private(entry, flags, ContextBridgeConfigError)
    from .tls import parse_upstream_tls
    parse_upstream_tls(entry, flags, ContextBridgeConfigError)
    from .mcp_backend import parse_error_text
    parse_error_text(entry, flags, ContextBridgeConfigError)
    return namespace, {"transport": "contextbridge", "url": url, "resource": resource,
                       "catalogue": catalogue}, None, flags


def is_contextbridge(destination: dict) -> bool:
    return isinstance(destination, dict) and destination.get("transport") == "contextbridge"


def load_catalogue(path: str) -> list[CapabilityDescriptor]:
    """The operator's pinned tool list: ``{"tools": [<MCP tool>, ...]}``, bounded."""
    from .mcp_backend import _envelope
    try:
        with open(path, "rb") as handle:
            body = handle.read(MAX_CATALOGUE_BYTES + 1)
    except OSError as exc:
        raise ContextBridgeConfigError("the catalogue cannot be read") from exc
    if len(body) > MAX_CATALOGUE_BYTES:
        raise ContextBridgeConfigError("the catalogue is too large")
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ContextBridgeConfigError("the catalogue is not JSON") from exc
    tools = data.get("tools") if isinstance(data, dict) else None
    if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
        raise ContextBridgeConfigError(f"the catalogue must hold a list of at most {MAX_TOOLS} tools")
    out, seen = [], set()
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not TOOL_NAME.fullmatch(tool["name"]):
            raise ContextBridgeConfigError("every catalogue tool needs a name matching [A-Za-z0-9_-]{1,64}")
        if tool["name"] in seen:
            raise ContextBridgeConfigError(f"the catalogue lists {tool['name']!r} twice")
        seen.add(tool["name"])
        schema = tool.get("inputSchema", {"type": "object"})
        annotations = tool.get("annotations") or {}
        if not isinstance(schema, dict) or not isinstance(annotations, dict) \
                or not isinstance(tool.get("description", ""), str):
            raise ContextBridgeConfigError(f"catalogue tool {tool['name']!r} is malformed")
        output = tool.get("outputSchema")
        out.append(CapabilityDescriptor(tool["name"], tool.get("description", ""), schema,
                                        _envelope(output) if isinstance(output, dict) else None, annotations))
    return out


def device_of(arguments: Any, parameter: str = "device") -> str | None:
    """The device one parameter names, normalized (``local`` when absent); None if invalid."""
    if not isinstance(arguments, dict):
        return None
    device = arguments.get(parameter, DEFAULT_DEVICE)
    if device is None:
        device = DEFAULT_DEVICE
    return device if isinstance(device, str) and DEVICE.fullmatch(device) else None


def device_parameters(arguments: Any, input_schema: str | None) -> tuple[str, ...]:
    """The parameters of a call that name a device: ``device``, or a copy's
    ``source_device`` and ``destination_device``. One counts when the tool's approved
    input schema declares it (``local`` when the arguments leave it out) or the
    arguments give it anyway. Empty when the call is not about any one device
    (``list_devices`` and ``copy_status`` on a ContextBridge gateway): it has no device
    to check against the delegation, and ContextBridge still applies the grant's scopes
    and devices. Without a usable schema, ``device`` is assumed."""
    declared: Any = None
    try:
        schema = json.loads(input_schema) if input_schema is not None else None
    except ValueError:
        schema = None
    if isinstance(schema, dict) and schema.get("type") == "object":
        declared = schema.get("properties")          # declared explicitly; none declared is unknown
    if not isinstance(declared, dict) or not isinstance(arguments, dict):
        declared = {"device": {}}
    given = arguments if isinstance(arguments, dict) else {}
    return tuple(p for p in DEVICE_PARAMETERS if p in declared or p in given)


def names_devices(arguments: Any, input_schema: str | None) -> bool:
    """True when the arguments themselves name every device the call is about (strings,
    not absent or null). ContextBridge's answer to such a call names no device but the
    ones the call names; any other call can be answered with a choice of devices."""
    parameters = device_parameters(arguments, input_schema)
    return bool(parameters) and isinstance(arguments, dict) \
        and all(isinstance(arguments.get(p), str) for p in parameters)


def _is_job(row: Any) -> bool:
    return isinstance(row, dict) and all(isinstance(row.get(k), str) for k in ("job_id", *COPY_PARAMETERS))


def _visible(answer: Any, devices: tuple[str, ...]) -> dict | None:
    """An answer reduced to ``devices``, or None if it is not exactly a known shape:
    ``{"devices": [...]}`` (``list_devices``), ``{"jobs": [...]}`` (``copy_status``), each
    row naming its device or devices, or one copy job. A job shows only when both its
    devices do."""
    if not isinstance(answer, dict):
        return None

    def job_shown(job: dict) -> bool:
        return all(job[k] in devices for k in COPY_PARAMETERS)

    if set(answer) == {"devices"} and isinstance(answer["devices"], list):
        rows = answer["devices"]
        if not all(isinstance(row, dict) and isinstance(row.get("device"), str) for row in rows):
            return None
        return {"devices": [row for row in rows if row["device"] in devices]}
    if set(answer) == {"jobs"} and isinstance(answer["jobs"], list):
        if not all(_is_job(row) for row in answer["jobs"]):
            return None
        return {"jobs": [row for row in answer["jobs"] if job_shown(row)]}
    return answer if _is_job(answer) and job_shown(answer) else None


def filter_device_listing(value: Any, devices: tuple[str, ...]) -> dict | None:
    """The result of a delegated call that names no device (``list_devices``, and
    ``copy_status`` and the other tools taking a copy's job id), reduced to the
    delegation's devices (6b). ContextBridge's grant bounds which devices can be
    *called*, but its listing shows every device the gateway has; the delegation
    decides what this principal may see. Only the known shapes are passed: text content
    holding the answer as JSON, and optionally the same answer as structured content.
    Anything else is refused (None), so nothing unrecognized reaches the caller."""
    if not isinstance(value, dict) or set(value) - {"content", "structuredContent"}:
        return None
    content = value.get("content")
    if not isinstance(content, list) or not content:
        return None
    out_content = []
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "text" or set(block) - {"type", "text"} \
                or not isinstance(block.get("text"), str):
            return None
        try:
            listing = json.loads(block["text"])
        except ValueError:
            return None
        visible = _visible(listing, devices)
        if visible is None:
            return None
        out_content.append({"type": "text", "text": json.dumps(visible, separators=(",", ":"))})
    out: dict = {"content": out_content}
    if "structuredContent" in value:
        visible = _visible(value["structuredContent"], devices)
        if visible is None:
            return None
        out["structuredContent"] = visible
    return out


# -- token files ------------------------------------------------------------------------------------------

class TokenFiles:
    """One ``0600`` JSON file per delegation in a ``0700`` directory beside the database."""

    def __init__(self, database: str | os.PathLike):
        # Absolute (links kept as named), and files are found by delegation ID here, never by a row's stored
        # path: a database restored elsewhere uses its own (restored) token files.
        self.directory = Path(os.path.abspath(os.fspath(database)) + ".delegations")

    def _ready(self) -> Path:
        self.directory.mkdir(mode=0o700, exist_ok=True)
        st = os.lstat(self.directory)
        if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()) \
                or st.st_mode & 0o077:
            raise DelegationError(f"{self.directory} must be a directory of this user with mode 0700")
        return self.directory

    def path_for(self, delegation_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", delegation_id):
            raise DelegationError("invalid delegation ID")
        return self._ready() / f"{delegation_id}.json"

    def write(self, path: Path, data: dict) -> None:
        temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(canonical_json(data))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            with _suppress():
                os.unlink(temporary)
            raise

    def read(self, path: Path) -> dict:
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise DelegationError("the delegation's tokens are not available") from exc
        with os.fdopen(fd) as handle:
            st = os.fstat(handle.fileno())
            if st.st_mode & 0o077 or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                raise DelegationError("the delegation's token file must be 0600 and this user's")
            try:
                data = json.loads(handle.read(MAX_RESPONSE))
            except ValueError as exc:
                raise DelegationError("the delegation's token file is damaged") from exc
        if not isinstance(data, dict) or not isinstance(data.get("access_token"), str):
            raise DelegationError("the delegation's token file is damaged")
        return data

    def remove(self, path: str | os.PathLike) -> None:
        with _suppress():
            os.unlink(path)


class _suppress:
    def __enter__(self):
        return self

    def __exit__(self, kind, value, tb):
        return kind is not None and issubclass(kind, OSError)


# -- ContextBridge's OAuth endpoints -------------------------------------------------------------------------

def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


class ContextBridgeOAuth:
    """OmniLink as an OAuth client of one ContextBridge upstream. Its endpoints are on
    the registered ``url``'s origin; every request is destination-checked, never
    redirected, size-bounded and pinned to the checked address (5c-2), with the
    upstream's TLS policy."""

    def __init__(self, destination: dict, allow_private: tuple, tls=None):
        from .tls import UpstreamTLS
        self.url, self.resource = destination["url"], destination["resource"]
        self.origin = _origin(self.url)
        self.allow_private = allow_private
        self.tls = tls if tls is not None else UpstreamTLS()

    async def _post(self, path: str, *, data: dict | None = None, payload: dict | None = None) -> httpx.Response:
        from .upstream import PinnedTransport, checked_addresses
        target = self.origin + path
        scheme, host, port = check_url_syntax(target)
        addresses = await checked_addresses(target, self.allow_private)
        context = self.tls.context() if scheme == "https" else None
        transport = PinnedTransport(host.lower(), port, addresses[0], 2 * MAX_RESPONSE, ssl_context=context)
        async with httpx.AsyncClient(transport=transport, timeout=TIMEOUT, follow_redirects=False,
                                     trust_env=False) as http:
            async with http.stream("POST", target, data=data, json=payload,
                                   headers={"Accept": "application/json"}) as response:
                body = b""
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_RESPONSE:
                        raise DelegationError("ContextBridge's answer is too large")
        return httpx.Response(response.status_code, headers=response.headers, content=body)

    @staticmethod
    def _json(response: httpx.Response) -> dict:
        try:
            data = response.json()
        except ValueError as exc:
            raise DelegationError("ContextBridge's answer is not JSON") from exc
        if not isinstance(data, dict):
            raise DelegationError("ContextBridge's answer is not an object")
        return data

    async def register(self, redirect_uri: str, scopes: list[str], name: str, *, client_uri: str | None = None) -> str:
        """Register OmniLink as a public client. The registration says it is a gateway's
        delegation (7a): ``software_id`` and ``software_version`` (RFC 7591), and with a
        hosted link ``client_uri``, OmniLink's public origin, the redirect URI's own."""
        payload = {"redirect_uris": [redirect_uri], "token_endpoint_auth_method": "none",
                   "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                   "client_name": name[:120], "scope": " ".join(scopes),
                   "software_id": SOFTWARE_ID, "software_version": software_version()}
        if client_uri is not None:
            payload["client_uri"] = client_uri
        response = await self._post("/register", payload=payload)
        data = self._json(response)
        if response.status_code not in (200, 201) or not isinstance(data.get("client_id"), str):
            raise DelegationError(f"ContextBridge refused the client registration ({response.status_code}): "
                                  f"{str(data.get('error_description') or data.get('error'))[:200]}")
        return data["client_id"]

    def authorize_url(self, client_id: str, redirect_uri: str, state: str, challenge: str, scopes: list[str],
                      *, public: bool = False, devices: list[str] | None = None) -> str:
        """The address the owner opens. ``public`` (hosted linking, 6b): on the origin of
        ContextBridge's public ``resource``, which any browser can reach; otherwise on
        the registered ``url``'s origin, the route OmniLink itself uses (often loopback).
        ``devices`` names the devices the delegation is for: a ContextBridge that knows
        the parameter offers only those on its consent page; an older one ignores it."""
        origin = _origin(self.resource) if public else self.origin
        query = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "state": state,
                 "code_challenge": challenge, "code_challenge_method": "S256", "scope": " ".join(scopes),
                 "resource": self.resource}
        if devices:
            query["devices"] = " ".join(sorted(set(devices)))
        return origin + "/authorize?" + urlencode(query)

    async def _token(self, form: dict) -> dict:
        response = await self._post("/token", data={**form, "resource": self.resource})
        data = self._json(response)
        if response.status_code != 200:
            if data.get("error") in ("invalid_grant", "invalid_client", "unauthorized_client"):
                raise GrantRevoked(str(data.get("error")))
            raise DelegationError(f"ContextBridge's token endpoint answered {response.status_code}")
        if not isinstance(data.get("access_token"), str) or not isinstance(data.get("refresh_token"), str):
            raise DelegationError("ContextBridge did not return a token pair")
        expires_in = data.get("expires_in")
        expires_in = expires_in if isinstance(expires_in, (int, float)) and expires_in > 0 else 300
        return {"access_token": data["access_token"], "refresh_token": data["refresh_token"],
                "expires_at": time.time() + float(expires_in), "scope": str(data.get("scope") or "")[:512]}

    async def exchange(self, client_id: str, code: str, verifier: str, redirect_uri: str) -> dict:
        return await self._token({"grant_type": "authorization_code", "client_id": client_id, "code": code,
                                  "code_verifier": verifier, "redirect_uri": redirect_uri})

    async def refresh(self, client_id: str, refresh_token: str) -> dict:
        return await self._token({"grant_type": "refresh_token", "client_id": client_id,
                                  "refresh_token": refresh_token})

    async def revoke(self, client_id: str, token: str) -> bool:
        """Ask ContextBridge to revoke the grant behind ``token`` (RFC 7009). OmniLink is
        a public client: the endpoint's client check takes the client ID with an
        empty secret. Best effort: True if ContextBridge confirmed it."""
        with _suppress_all():
            response = await self._post("/revoke", data={"client_id": client_id, "client_secret": "",
                                                         "token": token, "token_type_hint": "refresh_token"})
            return response.status_code == 200
        return False


class _suppress_all:
    def __enter__(self):
        return self

    def __exit__(self, kind, value, tb):
        return kind is not None and issubclass(kind, Exception)


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


# -- delegations ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Delegation:
    id: str
    principal_id: str
    upstream_id: str
    upstream_revision: int
    devices: tuple[str, ...]
    oauth_client_id: str
    token_file: str


def _row(row) -> Delegation:
    return Delegation(row["id"], row["principal_id"], row["upstream_id"], row["upstream_revision"],
                      tuple(json.loads(row["devices"])), row["oauth_client_id"], row["token_file"])


# The outcome of a delegation's last refresh or check (7a), kept in memory.
OUTCOMES = ("ok", "revoked_upstream", "unreachable", "broken", "outdated")
# How asking the upstream to revoke a grant went (7a): ``confirmed``; ``unconfirmed``
# (sent, but not confirmed, or it failed); ``not_sent``: the grant was approved for
# another revision of the upstream, whose destination may differ, so its token is never
# sent to the current one (OL-01); ``no_token``: OmniLink holds no token to send.
UPSTREAM_REVOCATIONS = ("confirmed", "unconfirmed", "not_sent", "no_token")


class Superseded(DelegationError):
    """A newer link request for the same principal and upstream exists (OL-03)."""


class RevokedMeanwhile(DelegationError):
    """The delegation was revoked while its refresh was in flight."""


class Delegations:
    """The delegations of one database: lookups, token use with rotation, checks and
    revocation. Safe to share within one process.

    Two kinds of lock, always taken in this order:

    - one per (principal, upstream) pair (``pair_lock``): replacing and revoking the
      pair's delegation, so the delegation that is replaced is exactly the one revoked
      upstream, and only the newest link request can complete (OL-02, OL-03);
    - one per delegation (``lock``): its refreshes, its checks, and its replacement or
      revocation, so a refresh token is never used twice and no token file is written
      after its delegation was revoked. A refresh takes only this one."""

    def __init__(self, store, audit, files: TokenFiles | None = None):
        self.store, self.audit = store, audit
        self.files = files or TokenFiles(store.path)
        # Key -> [lock, users]: an entry lives only while someone holds or waits for
        # its lock, so the tables stay as small as the work in progress (they used to
        # keep one lock per delegation ever used). One event loop runs all of this, so
        # counting between awaits needs no further synchronization.
        self._locks: dict[str, list] = {}
        self._pair_locks: dict[tuple[str, str], list] = {}
        # Delegation ID -> (outcome, when): the last refresh or check. In memory only;
        # the next refresh after a restart records it again.
        self.outcomes: dict[str, tuple[str, str]] = {}

    def lock(self, delegation_id: str):
        """``async with``: the delegation's own lock."""
        return _held(self._locks, delegation_id)

    def pair_lock(self, principal_id: str, upstream_id: str):
        """``async with``: the (principal, upstream) pair's lock."""
        return _held(self._pair_locks, (principal_id, upstream_id))

    def _note(self, delegation_id: str, outcome: str) -> None:
        self.outcomes[delegation_id] = (outcome, now())

    def active(self, principal_id: str, upstream_id: str) -> Delegation | None:
        row = self.store.query_one("SELECT * FROM delegations WHERE principal_id = ? AND upstream_id = ?"
                                   " AND state = 'active'", (principal_id, upstream_id))
        return None if row is None else _row(row)

    def get_active(self, delegation_id: str) -> Delegation | None:
        row = self.store.query_one("SELECT * FROM delegations WHERE id = ? AND state = 'active'", (delegation_id,))
        return None if row is None else _row(row)

    def _tokens(self, delegation: Delegation) -> dict:
        tokens = self.files.read(self.files.path_for(delegation.id))
        if not isinstance(tokens.get("refresh_token"), str):
            raise DelegationError("the delegation's token file is damaged")
        return tokens

    def listing(self) -> list[dict]:
        return [{"id": r["id"], "principal": r["principal_id"], "upstream_id": r["upstream_id"],
                 "upstream_revision": r["upstream_revision"], "devices": json.loads(r["devices"]),
                 "state": r["state"], "reason": r["reason"], "created_at": r["created_at"]}
                for r in self.store.query("SELECT * FROM delegations ORDER BY created_at")]

    def create(self, principal_id: str, upstream, devices: list[str], client_id: str, tokens: dict,
               approved_by: str | None = None) -> str:
        """Record an approved delegation, replacing any active one for the same pair."""
        return self._create(principal_id, upstream, devices, client_id, tokens, approved_by)[0]

    def _create(self, principal_id: str, upstream, devices: list[str], client_id: str, tokens: dict,
                approved_by: str | None = None) -> tuple[str, Delegation | None]:
        """``create``, returning the new delegation's ID and the delegation it replaced
        in the same transaction, if any."""
        if not devices or any(not DEVICE.fullmatch(d) for d in devices):
            raise DelegationError("devices must be device names")
        delegation_id = uuid.uuid4().hex
        path = self.files.path_for(delegation_id)
        self.files.write(path, tokens)
        replaced = None
        try:
            with self.store.transaction() as conn:
                previous = conn.execute("SELECT * FROM delegations WHERE principal_id = ? AND"
                                        " upstream_id = ? AND state = 'active'",
                                        (principal_id, upstream.id)).fetchone()
                if previous is not None:
                    conn.execute("UPDATE delegations SET state = 'revoked', reason = 'replaced', updated_at = ?"
                                 " WHERE id = ?", (now(), previous["id"]))
                    replaced = _row(previous)
                conn.execute("INSERT INTO delegations (id, principal_id, upstream_id, upstream_revision, devices,"
                             " oauth_client_id, token_file, state, created_at, updated_at)"
                             " VALUES (?,?,?,?,?,?,?, 'active', ?, ?)",
                             (delegation_id, principal_id, upstream.id, upstream.revision,
                              canonical_json(sorted(set(devices))), client_id, str(path), now(), now()))
                # A delegation decides visibility (the contract): the policy revision
                # moves, so no cached listing outlives it (5b).
                conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")
                self.audit.write(conn, "delegation.created", principal_id=principal_id, upstream_id=upstream.id,
                                 delegation=delegation_id, device=",".join(sorted(set(devices)))[:200],
                                 admin_id=approved_by)
        except BaseException:
            self.files.remove(path)
            raise
        if replaced is not None:
            self.files.remove(self.files.path_for(replaced.id))
        return delegation_id, replaced

    async def record(self, principal_id: str, upstream, devices: list[str], client_id: str, tokens: dict,
                     approved_by: str | None = None, *, still_wanted=None) -> str:
        """Record an approved delegation, replacing the pair's active one (7a).

        Under the pair's lock: ``still_wanted()``, when given, must still hold (the link
        request is the pair's newest, OL-03), else ``Superseded`` and nothing changes.
        The delegation being replaced is read and replaced under its own lock as well,
        so no refresh of it writes a token file after it is revoked. Then the upstream
        is asked to revoke exactly the grant that was replaced (OL-02), never across
        upstream revisions (OL-01)."""
        async with self.pair_lock(principal_id, upstream.id):
            if still_wanted is not None and not await asyncio.to_thread(still_wanted):
                raise Superseded("a newer link request for this principal and upstream replaced it")
            previous = await asyncio.to_thread(self.active, principal_id, upstream.id)
            if previous is None:
                delegation_id, replaced = await asyncio.to_thread(self._create, principal_id, upstream, devices,
                                                                  client_id, tokens, approved_by)
                old_tokens = None
            else:
                async with self.lock(previous.id):
                    try:
                        old_tokens = await asyncio.to_thread(self._tokens, previous)
                    except DelegationError:
                        old_tokens = None
                    delegation_id, replaced = await asyncio.to_thread(self._create, principal_id, upstream, devices,
                                                                      client_id, tokens, approved_by)
        if replaced is not None:
            # Only the tokens read under the replaced delegation's own lock are its own.
            known = old_tokens if previous is not None and replaced.id == previous.id else None
            await self._revoke_upstream(replaced, known, upstream)
        return delegation_id

    def revoke(self, delegation_id: str, reason: str, *, authorize=None, by: str | None = None) -> bool:
        """Revoke an active delegation. ``authorize(conn)``, when given, runs inside the
        transaction before anything changes (the management API's re-check and its
        ``admin.change`` record): if it raises, nothing is revoked."""
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM delegations WHERE id = ? AND state = 'active'",
                               (delegation_id,)).fetchone()
            if row is None:
                return False
            if authorize is not None:
                authorize(conn)
            conn.execute("UPDATE delegations SET state = 'revoked', reason = ?, updated_at = ? WHERE id = ?",
                         (reason[:100], now(), delegation_id))
            conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")     # see create
            self.audit.write(conn, "delegation.revoked", principal_id=row["principal_id"],
                             upstream_id=row["upstream_id"], delegation=delegation_id, reason=reason[:100],
                             admin_id=by)
        self.files.remove(self.files.path_for(delegation_id))
        return True

    async def revoke_everywhere(self, delegation_id: str, reason: str, upstream, *, authorize=None,
                                by: str | None = None) -> tuple[bool, str]:
        """Revoke in OmniLink, then ask the upstream to revoke the grant too (7a), under
        the pair's lock and the delegation's. Revocation in OmniLink never depends on
        reaching the upstream. Returns (revoked here, how the upstream revocation went:
        one of ``UPSTREAM_REVOCATIONS``)."""
        found = await asyncio.to_thread(self.get_active, delegation_id)
        if found is None:
            return False, "no_token"
        async with self.pair_lock(found.principal_id, found.upstream_id):
            async with self.lock(delegation_id):
                delegation = await asyncio.to_thread(self.get_active, delegation_id)
                if delegation is None:
                    return False, "no_token"
                try:
                    tokens = await asyncio.to_thread(self._tokens, delegation)
                except DelegationError:
                    tokens = None
                revoked = await asyncio.to_thread(
                    lambda: self.revoke(delegation_id, reason, authorize=authorize, by=by))
        if not revoked:
            return False, "no_token"
        return True, await self._revoke_upstream(delegation, tokens, upstream)

    async def _revoke_upstream(self, delegation: Delegation, tokens: dict | None, upstream) -> str:
        refresh = tokens.get("refresh_token") if isinstance(tokens, dict) else None
        return await self.revoke_grant(delegation.principal_id, delegation.upstream_id, delegation.upstream_revision,
                                       delegation.oauth_client_id, refresh, upstream, delegation_id=delegation.id)

    async def revoke_grant(self, principal_id: str, upstream_id: str, revision: int, client_id: str,
                           refresh_token: str | None, upstream, *, delegation_id: str | None = None) -> str:
        """Ask the upstream to revoke one grant OmniLink no longer uses (RFC 7009, best
        effort), and audit how it went. The refresh token goes only to the upstream it
        was issued for: the same upstream at the same revision the grant was approved
        for (OL-01). Any material change to an upstream (its destination included)
        bumps its revision, so a grant of another revision is ``not_sent``: the
        administrator revokes it in the upstream's own dashboard."""
        if not isinstance(refresh_token, str):
            outcome = "no_token"
        elif upstream is None or upstream.id != upstream_id or upstream.revision != revision \
                or not is_contextbridge(upstream.destination):
            outcome = "not_sent"
        else:
            from .tls import UpstreamTLS
            try:
                confirmed = await ContextBridgeOAuth(upstream.destination, private_networks(upstream.flags),
                                                     UpstreamTLS.from_flags(upstream.flags)) \
                    .revoke(client_id, refresh_token)
            except Exception:
                confirmed = False
            outcome = "confirmed" if confirmed else "unconfirmed"
        try:
            await asyncio.to_thread(self.audit.record, "delegation.upstream_revoke", principal_id=principal_id,
                                    upstream_id=upstream_id, delegation=delegation_id,
                                    confirmed=outcome == "confirmed", reason=outcome)
        except Exception:
            _log.error("Could not audit the upstream revocation of a delegation")
        return outcome

    async def access_token(self, delegation: Delegation, destination: dict, allow_private: tuple,
                           tls=None) -> str:
        """A current access token for the delegation, refreshed (and rotated on disk)
        shortly before it expires; one refresh at a time per delegation."""
        async with self.lock(delegation.id):
            if await asyncio.to_thread(self.get_active, delegation.id) is None:
                raise DelegationError("the delegation is no longer active")
            try:
                tokens = await asyncio.to_thread(self._tokens, delegation)
            except DelegationError:
                self._note(delegation.id, "broken")
                raise
            if float(tokens.get("expires_at", 0)) - time.time() > REFRESH_MARGIN:
                return tokens["access_token"]
            return await self._refresh(delegation, destination, allow_private, tls, tokens)

    async def _refresh(self, delegation: Delegation, destination: dict, allow_private: tuple, tls,
                       tokens: dict) -> str:
        """One refresh, with the delegation's lock held: the new pair is written, or the
        outcome records why not (a refused refresh token revokes the delegation). If
        the delegation was revoked while the refresh was in flight (by a path that did
        not take its lock), the new pair is never written, and its grant is revoked
        upstream with the new refresh token, to the destination it was just issued by."""
        oauth = ContextBridgeOAuth(destination, allow_private, tls)
        try:
            fresh = await oauth.refresh(delegation.oauth_client_id, tokens["refresh_token"])
        except GrantRevoked:
            self._note(delegation.id, "revoked_upstream")
            await asyncio.to_thread(self.revoke, delegation.id, "revoked in ContextBridge")
            raise
        except Exception:
            self._note(delegation.id, "unreachable")
            raise
        if await asyncio.to_thread(self.get_active, delegation.id) is None:
            try:
                confirmed = await oauth.revoke(delegation.oauth_client_id, fresh["refresh_token"])
            except Exception:
                confirmed = False
            try:
                await asyncio.to_thread(self.audit.record, "delegation.upstream_revoke",
                                        principal_id=delegation.principal_id, upstream_id=delegation.upstream_id,
                                        delegation=delegation.id, confirmed=confirmed,
                                        reason="confirmed" if confirmed else "unconfirmed")
            except Exception:
                _log.error("Could not audit the upstream revocation of a delegation")
            raise RevokedMeanwhile("the delegation was revoked while it was being refreshed")
        await asyncio.to_thread(self.files.write, self.files.path_for(delegation.id), fresh)
        self._note(delegation.id, "ok")
        return fresh["access_token"]

    async def check(self, delegation: Delegation, destination: dict, allow_private: tuple, tls=None) -> str:
        """Whether the upstream still honours the delegation, without executing
        anything (7a): one forced refresh, under the same lock as every call's refresh.
        Returns ``ok``, ``revoked_upstream`` (the delegation is then revoked here too),
        ``unreachable`` or ``broken``; raises DelegationError if it is no longer active."""
        async with self.lock(delegation.id):
            if await asyncio.to_thread(self.get_active, delegation.id) is None:
                raise DelegationError("the delegation is no longer active")
            try:
                tokens = await asyncio.to_thread(self._tokens, delegation)
            except DelegationError:
                outcome = "broken"
                self._note(delegation.id, outcome)
            else:
                try:
                    await self._refresh(delegation, destination, allow_private, tls, tokens)
                    outcome = "ok"
                except GrantRevoked:
                    outcome = "revoked_upstream"
                except RevokedMeanwhile:
                    raise DelegationError("the delegation is no longer active")
                except Exception:
                    outcome = "unreachable"
        try:
            await asyncio.to_thread(self.audit.record, "delegation.checked", principal_id=delegation.principal_id,
                                    upstream_id=delegation.upstream_id, delegation=delegation.id, check=outcome)
        except Exception:
            _log.error("Could not audit a delegation check")
        return outcome


@contextlib.asynccontextmanager
async def _held(table: dict, key):
    """Hold ``table``'s lock for ``key``, creating it on first use and removing it
    when its last holder or waiter leaves. A waiter is counted before it waits, so
    there is never more than one lock for a key while anyone uses it."""
    entry = table.get(key)
    if entry is None:
        entry = table[key] = [asyncio.Lock(), 0]
    entry[1] += 1
    try:
        async with entry[0]:
            yield
    finally:
        entry[1] -= 1
        if entry[1] == 0 and table.get(key) is entry:
            del table[key]


class DelegationContract:
    """The evaluator's contract for one ContextBridge upstream revision: the caller
    holds an active delegation made for exactly this upstream revision."""

    def __init__(self, store, upstream_id: str, revision: int):
        self.store, self.upstream_id, self.revision = store, upstream_id, revision

    def permits(self, principal_id: str, capability_id: str) -> bool:
        row = self.store.query_one("SELECT upstream_revision FROM delegations WHERE principal_id = ? AND"
                                   " upstream_id = ? AND state = 'active'", (principal_id, self.upstream_id))
        return row is not None and row["upstream_revision"] == self.revision


class Contracts(Mapping):
    """Delegation contracts by ``(upstream ID, revision)``, for every ContextBridge
    upstream in the registry (looked up when asked, so a new revision has one), and for
    every principal-mode upstream (its per-principal credentials)."""

    def __init__(self, store):
        self.store = store

    def get(self, key, default=None):
        if not isinstance(key, tuple) or len(key) != 2:
            return default
        row = self.store.query_one("SELECT destination, revision FROM upstreams WHERE id = ?", (key[0],))
        if row is None or row["revision"] != key[1]:
            return default
        if is_contextbridge(json.loads(row["destination"])):
            return DelegationContract(self.store, key[0], key[1])
        from .principal_credentials import contract_for
        found = contract_for(self.store, key[0], key[1], row["destination"])
        return default if found is None else found

    def __getitem__(self, key):
        found = self.get(key)
        if found is None:
            raise KeyError(key)
        return found

    def __iter__(self):
        return iter(())

    def __len__(self):
        return 0


def connection_name(store, upstream, principal_id: str) -> str:
    """What ContextBridge calls this principal's connection. ContextBridge replaces a
    connection when one of the same name is approved, so a second upstream on the same
    ContextBridge (the same ``resource``) needs a name of its own: linking a principal
    there must not end its access through the first. The first registered keeps the plain
    name, which every delegation had before."""
    first = None
    for row in store.query("SELECT id, destination FROM upstreams WHERE state = 'active' ORDER BY created_at, rowid"):
        destination = json.loads(row["destination"])
        if is_contextbridge(destination) and destination.get("resource") == upstream.destination["resource"]:
            first = row["id"]
            break
    name = f"OmniLink for {principal_id}"
    return name if first in (None, upstream.id) else f"{name} ({upstream.namespace})"


# -- linking (the offline administrator command) ------------------------------------------------------------------

async def link(store, audit, upstream, principal_id: str, devices: list[str], scopes: list[str], *,
               show, timeout: float = 600.0, files: TokenFiles | None = None, admin_id: str | None = None) -> str:
    """Create a principal's delegation: register OmniLink with ContextBridge (a
    loopback redirect), show the owner the authorization URL, wait for ContextBridge's
    redirect after the owner approves, exchange the code (PKCE) and record the
    delegation. ``show(url)`` presents the URL; returns the delegation ID."""
    import uvicorn
    from starlette.applications import Starlette
    from starlette.responses import HTMLResponse
    from starlette.routing import Route

    oauth = _link_oauth(upstream, devices, scopes)
    # Any hosted request for this pair, waiting or being completed, can no longer win (OL-03).
    for old in LinkRequests(files or TokenFiles(store.path)).supersede_all(principal_id, upstream.id):
        await asyncio.to_thread(audit.record, "delegation.request_ended", principal_id=principal_id,
                                upstream_id=upstream.id, oauth_client=old.get("client_id"), status="superseded",
                                reason="a newer request for this principal and upstream replaced it")
    state, (verifier, challenge) = secrets.token_urlsafe(24), pkce()
    answer: asyncio.Future = asyncio.get_running_loop().create_future()

    async def callback(request):
        if not secrets.compare_digest(request.query_params.get("state", ""), state) or answer.done():
            return HTMLResponse("This link is not valid.", status_code=400)
        if "code" not in request.query_params:
            answer.set_exception(DelegationError(f"the owner did not approve: "
                                                 f"{request.query_params.get('error', 'no code')[:100]}"))
            return HTMLResponse("The delegation was not approved.", status_code=400)
        answer.set_result(request.query_params["code"])
        return HTMLResponse("OmniLink received the approval. You can close this page.")

    app = Starlette(routes=[Route("/callback", callback)])
    import socket
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off"))
    serving = asyncio.ensure_future(server.serve(sockets=[sock]))
    try:
        redirect_uri = f"http://127.0.0.1:{port}/callback"
        client_id = await oauth.register(redirect_uri, scopes, connection_name(store, upstream, principal_id))
        show(oauth.authorize_url(client_id, redirect_uri, state, challenge, scopes, devices=devices))
        code = await asyncio.wait_for(answer, timeout)
        tokens = await oauth.exchange(client_id, code, verifier, redirect_uri)
    finally:
        server.should_exit = True
        await asyncio.gather(serving, return_exceptions=True)
        sock.close()
    delegations = Delegations(store, audit, files)
    try:
        return await delegations.record(principal_id, upstream, devices, client_id, tokens, admin_id)
    except Exception:
        # Nothing was recorded, so the grant just obtained is never used: revoked
        # upstream too, as the hosted path does (OL-04).
        await delegations.revoke_grant(principal_id, upstream.id, upstream.revision, client_id,
                                       tokens.get("refresh_token"), upstream)
        raise


def _link_oauth(upstream, devices: list[str], scopes: list[str]) -> "ContextBridgeOAuth":
    """The checks every way of linking shares, and the OAuth client for the upstream."""
    if not is_contextbridge(upstream.destination):
        raise DelegationError(f"{upstream.namespace} is not a ContextBridge upstream")
    if not scopes or any(not SCOPE.fullmatch(s) for s in scopes):
        raise DelegationError("scopes must be ContextBridge scopes, for example computer:read")
    if not devices or any(not DEVICE.fullmatch(d) for d in devices):
        raise DelegationError("devices must be device names, for example local")
    from .tls import UpstreamTLS
    return ContextBridgeOAuth(upstream.destination, private_networks(upstream.flags),
                              UpstreamTLS.from_flags(upstream.flags))


# -- hosted linking (6b): OmniLink's own listener receives ContextBridge's answer ---------------------------

CALLBACK_PATH = "/delegation/callback"
REQUEST_SECONDS = 900                 # how long the owner has to approve in ContextBridge
MAX_PENDING_REQUESTS = 16


def callback_uri(via: str) -> str:
    """The redirect URI for OmniLink's public origin ``via``: https, or http on loopback
    (tests and local use), with no path, query or fragment."""
    parts = urlsplit(via if isinstance(via, str) else "")
    loopback = parts.hostname in ("127.0.0.1", "::1", "localhost")
    if parts.scheme not in ("https", "http") or (parts.scheme == "http" and not loopback) or not parts.hostname \
            or parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        raise DelegationError("--via must be OmniLink's origin, for example https://omnilink.example.com")
    return f"{parts.scheme}://{parts.netloc}{CALLBACK_PATH}"


class LinkRequests:
    """Pending hosted links: one ``0600`` file per request beside the token files,
    named by a hash of its state (the request's *name*, ``key``), so the state itself
    is never stored. A request is claimed once, atomically; its outcome (no secrets) is
    kept for the command or dashboard that started it. A newer request for the same
    principal and upstream supersedes one still waiting (7a): only the newest can
    complete."""

    def __init__(self, files: TokenFiles):
        self.files = files

    @staticmethod
    def key(state: str) -> str:
        return hashlib.sha256(state.encode()).hexdigest()[:32]

    def _path(self, state: str, suffix: str = "") -> Path:
        return self._keyed(self.key(state), suffix)

    def _keyed(self, key: str, suffix: str = "") -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", key):
            raise DelegationError("invalid request name")
        return self.files._ready() / f"request-{key}{suffix}.json"

    def _waiting(self) -> list[tuple[str, dict]]:
        """The requests still waiting (unexpired), as (name, request)."""
        out = []
        for path in self.files._ready().glob("request-*.json"):
            name = path.name[len("request-"):-len(".json")]
            if not re.fullmatch(r"[0-9a-f]{32}", name):
                continue                               # an outcome (``.result``) or a stranger
            data = self._read(path)
            if data is not None and data.get("expires_at", 0) >= time.time():
                out.append((name, data))
        return out

    def waiting(self) -> list[dict]:
        """What the management API shows of the requests still waiting: never the
        verifier, the client ID or anything else that is not already public."""
        return [{"request": name, "principal": d.get("principal"), "namespace": d.get("namespace"),
                 "upstream_id": d.get("upstream_id"), "upstream_revision": d.get("upstream_revision"),
                 "devices": d.get("devices") or [], "scopes": d.get("scopes") or [],
                 "expires_at": d.get("expires_at")} for name, d in sorted(self._waiting())]

    def status(self, key: str) -> dict:
        """A request's state by name: ``pending``, ``expired``, its outcome
        (``connected``, ``refused``, ``failed``, ``superseded``), or ``unknown``."""
        waiting = self._read(self._keyed(key))
        if waiting is not None:
            expired = waiting.get("expires_at", 0) < time.time()
            return {"status": "expired" if expired else "pending", "principal": waiting.get("principal"),
                    "devices": waiting.get("devices") or []}
        outcome = self._read(self._keyed(key, ".result"))
        return outcome if outcome is not None else {"status": "unknown"}

    def _supersede(self, principal: Any, upstream_id: Any) -> list[dict]:
        """End every waiting request for this principal and upstream: claimed (so the
        callback can never complete it) and answered ``superseded``."""
        ended = []
        for name, data in self._waiting():
            if data.get("principal") != principal or data.get("upstream_id") != upstream_id:
                continue
            path = self._keyed(name)
            claimed = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
            try:
                os.rename(path, claimed)
            except OSError:
                continue                               # completed or ended meanwhile
            self.files.remove(claimed)
            self.files.write(self._keyed(name, ".result"), {
                "principal": principal, "devices": data.get("devices") or [], "status": "superseded",
                "reason": "a newer request for this principal and upstream replaced it",
                "expires_at": time.time() + REQUEST_SECONDS})
            ended.append(data)
        return ended

    def _read(self, path: Path) -> dict | None:
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            return None
        with os.fdopen(fd) as handle:
            st = os.fstat(handle.fileno())
            if st.st_mode & 0o077 or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                return None
            try:
                data = json.loads(handle.read(MAX_RESPONSE))
            except ValueError:
                return None
        return data if isinstance(data, dict) else None

    def _prune(self) -> int:
        """Remove requests and outcomes past their time; return how many remain pending."""
        pending = 0
        for path in self.files._ready().glob("request-*.json"):
            data = self._read(path)
            if data is None or data.get("expires_at", 0) < time.time():
                self.files.remove(path)
            elif not path.name.endswith(".result.json"):
                pending += 1
        return pending

    def create(self, state: str, data: dict) -> list[dict]:
        """Save a request, superseding any still waiting for the same principal and
        upstream, and mark it the pair's newest. Returns the superseded requests."""
        ended = self._supersede(data.get("principal"), data.get("upstream_id"))
        if self._prune() >= MAX_PENDING_REQUESTS:
            raise DelegationError("too many delegation requests are waiting; try again later")
        self.files.write(self._path(state), data)
        self.mark_newest(data.get("principal"), data.get("upstream_id"), self.key(state))
        return ended

    # The pair's newest request (OL-03). A request already being completed is no longer
    # waiting, so ``_supersede`` cannot end it; only the newest request for a principal
    # and upstream may record its delegation, checked under the pair's lock.

    def _newest(self, principal: Any, upstream_id: Any) -> Path:
        pair = hashlib.sha256(f"{principal}\x00{upstream_id}".encode()).hexdigest()[:32]
        return self.files._ready() / f"newest-{pair}.json"

    def mark_newest(self, principal: Any, upstream_id: Any, name: str) -> None:
        self.files.write(self._newest(principal, upstream_id), {"request": name})

    def is_newest(self, principal: Any, upstream_id: Any, name: str) -> bool:
        """Whether ``name`` is the pair's newest request. With no marker (requests made
        before markers existed), no newer request was made since, so it is."""
        marker = self._read(self._newest(principal, upstream_id))
        return marker is None or marker.get("request") == name

    def supersede_all(self, principal: Any, upstream_id: Any) -> list[dict]:
        """For a link made another way (the offline command): every request for the pair,
        waiting or being completed, is superseded."""
        ended = self._supersede(principal, upstream_id)
        self.mark_newest(principal, upstream_id, "offline-" + secrets.token_hex(16))
        return ended

    def claim(self, state: str) -> dict | None:
        """The request, removed so it cannot be used twice; None if unknown or used."""
        path = self._path(state)
        claimed = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
        try:
            os.rename(path, claimed)
        except OSError:
            return None
        try:
            return self._read(claimed)
        finally:
            self.files.remove(claimed)

    def finish(self, state: str, outcome: dict) -> None:
        self.files.write(self._path(state, ".result"), {**outcome, "expires_at": time.time() + REQUEST_SECONDS})

    def outcome(self, state: str) -> dict | None:
        return self._read(self._path(state, ".result"))


async def request_link(store, audit, upstream, principal_id: str, devices: list[str], scopes: list[str], via: str,
                       *, files: TokenFiles | None = None, admin_id: str | None = None) -> tuple[str, str]:
    """Start a hosted link: register OmniLink with ContextBridge, redirecting to
    OmniLink's own ``/delegation/callback`` at ``via``, and save the request for the
    running gateway to complete. Returns (the authorization URL, the request's state)."""
    oauth = _link_oauth(upstream, devices, scopes)
    redirect_uri = callback_uri(via)
    client_id = await oauth.register(redirect_uri, scopes, connection_name(store, upstream, principal_id),
                                     client_uri=redirect_uri[:-len(CALLBACK_PATH)])
    state, (verifier, challenge) = secrets.token_urlsafe(32), pkce()
    superseded = LinkRequests(files or TokenFiles(store.path)).create(state, {
        "principal": principal_id, "namespace": upstream.namespace, "upstream_id": upstream.id,
        "upstream_revision": upstream.revision, "devices": sorted(set(devices)), "scopes": sorted(set(scopes)),
        "client_id": client_id, "verifier": verifier, "redirect_uri": redirect_uri, "admin_id": admin_id,
        "expires_at": time.time() + REQUEST_SECONDS})
    for old in superseded:
        await asyncio.to_thread(audit.record, "delegation.request_ended", principal_id=principal_id,
                                upstream_id=upstream.id, oauth_client=old.get("client_id"), status="superseded",
                                reason="a newer request for this principal and upstream replaced it")
    await asyncio.to_thread(audit.record, "delegation.requested", principal_id=principal_id,
                            upstream_id=upstream.id, oauth_client=client_id,
                            device=",".join(sorted(set(devices)))[:200], admin_id=admin_id)
    return oauth.authorize_url(client_id, redirect_uri, state, challenge, scopes, public=True,
                               devices=devices), state


async def complete_link(store, audit, registry, state: str, code: str | None, error: str | None,
                        *, files: TokenFiles | None = None, delegations: Delegations | None = None) -> dict:
    """ContextBridge's answer to a hosted link, at OmniLink's callback: claim the
    request (once), exchange the code with its PKCE verifier and record the
    delegation. Returns the outcome shown to the owner and to the waiting command:
    ``status`` is ``connected``, ``refused``, ``failed``, ``superseded`` or
    ``invalid``. ``delegations`` is the running gateway's own (its refresh locks)."""
    if not isinstance(state, str) or not 20 <= len(state) <= 128:
        return {"status": "invalid"}
    delegations = delegations or Delegations(store, audit, files)
    files = delegations.files
    requests = LinkRequests(files)
    request = requests.claim(state)
    if request is None:
        ended = requests.outcome(state)
        if ended is not None and ended.get("status") == "superseded":       # never another outcome replayed
            return {"status": "superseded", "principal": ended.get("principal"), "devices": ended.get("devices")}
        return {"status": "invalid"}
    principal, devices = request.get("principal"), request.get("devices") or []
    outcome = {"principal": principal, "devices": devices}
    # Claimed, not yet ended: whoever follows the request (the dashboard, the command)
    # keeps waiting instead of finding it unknown while the code is exchanged.
    requests.finish(state, {**outcome, "status": "completing"})

    async def ended(status: str, reason: str) -> dict:
        result = {**outcome, "status": status, "reason": reason}
        requests.finish(state, result)
        try:            # nothing was granted; the owner still gets an answer if the audit is unavailable
            await asyncio.to_thread(audit.record, "delegation.request_ended", principal_id=principal,
                                    upstream_id=request.get("upstream_id"), oauth_client=request.get("client_id"),
                                    status=status, reason=reason)
        except Exception:
            pass
        return result

    if request.get("expires_at", 0) < time.time():
        return await ended("failed", "the request expired")
    if error or not code:
        return await ended("refused", "the owner did not approve in ContextBridge")
    upstream = registry.active_upstream(request.get("namespace", ""))
    if upstream is None or upstream.id != request.get("upstream_id") \
            or upstream.revision != request.get("upstream_revision"):
        return await ended("failed", "the ContextBridge upstream changed since the request")
    if not registry.principal_active(principal):
        return await ended("failed", "the principal is not active")
    name = LinkRequests.key(state)
    try:
        oauth = _link_oauth(upstream, devices, ["computer:read"])
        tokens = await oauth.exchange(request["client_id"], code, request["verifier"], request["redirect_uri"])
    except Exception:
        return await ended("failed", "ContextBridge's answer could not be exchanged")
    try:
        # Only the pair's newest request may record its delegation (OL-03), checked
        # under the pair's lock, whichever exchange finished first.
        delegation_id = await delegations.record(principal, upstream, devices, request["client_id"], tokens,
                                                 request.get("admin_id"),
                                                 still_wanted=lambda: requests.is_newest(principal, upstream.id, name))
    except Superseded:
        # Approved, but a newer request for this pair was made meanwhile: the grant
        # just obtained is never used, and is revoked upstream.
        await delegations.revoke_grant(principal, upstream.id, upstream.revision, request["client_id"],
                                       tokens.get("refresh_token"), upstream)
        return await ended("superseded", "a newer request for this principal and upstream replaced it")
    except Exception:
        # Nothing was recorded, so the grant just obtained is never used: revoked upstream too.
        await delegations.revoke_grant(principal, upstream.id, upstream.revision, request["client_id"],
                                       tokens.get("refresh_token"), upstream)
        return await ended("failed", "ContextBridge's answer could not be exchanged")
    result = {**outcome, "status": "connected", "delegation": delegation_id}
    requests.finish(state, result)
    return result
