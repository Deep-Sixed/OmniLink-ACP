"""Per-client identity: hashed bearer tokens, expiry, revocation and tool grants.

Protocol-neutral by design: a Principal carries only the client identity, so the
planned A2A gateway can reuse the same registry and grants. Tokens are never
stored; the operator's configuration holds the SHA-256 of each high-entropy
token. Until the Phase 3 SQLite registry exists, client records live in the JSON
configuration file and are re-read when it changes, so revocation and grant
changes take effect on the next request without a restart.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastmcp.server.auth import AccessToken, TokenVerifier

from .capabilities import CapabilityError, legacy_tool_to_capability, parse_agent_id, parse_capability
from .identifiers import PRINCIPAL_ID, SHA256_HEX

_log = logging.getLogger(__name__)

MIN_TOKEN_LENGTH = 32
_CLIENT_ID = PRINCIPAL_ID
_SHA256_HEX = SHA256_HEX


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    """A 256-bit URL-safe token for a new client."""
    return secrets.token_urlsafe(32)


@dataclass(frozen=True)
class ClientRecord:
    client_id: str
    token_sha256: str
    allow: frozenset[str]  # protocol-qualified capability IDs, see capabilities.py
    expires_at: datetime | None = None
    revoked: bool = False
    profile: str = "full"          # the calling profile (5b): full, compact or search

    def usable(self, now: datetime) -> bool:
        return not self.revoked and (self.expires_at is None or now < self.expires_at)


class ConfigError(ValueError):
    pass


def _legacy_allow_tools_message(client_id: Any, tools: Any) -> str:
    who = f"client {client_id!r}: " if isinstance(client_id, str) else ""
    suggested = ([legacy_tool_to_capability(t) if isinstance(t, str) else None for t in tools]
                 if isinstance(tools, list) else [None])
    hint = (f'; use "allow": {json.dumps(suggested)}' if suggested and None not in suggested
            else '; use "allow" with IDs such as "mcp:<namespace>/<tool>"')
    return f"{who}allow_tools was replaced by allow (protocol-qualified capability IDs){hint}"


def parse_clients(entries: Any) -> dict[str, ClientRecord]:
    """Validate client entries; returns records keyed by token hash."""
    if not isinstance(entries, list):
        raise ConfigError("clients must be a list")
    by_hash: dict[str, ClientRecord] = {}
    ids: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ConfigError("each client must be an object")
        if "allow_tools" in entry:
            raise ConfigError(_legacy_allow_tools_message(entry.get("id"), entry["allow_tools"]))
        unknown = set(entry) - {"id", "token_sha256", "allow", "expires", "revoked", "profile"}
        if unknown:
            raise ConfigError(f"unknown client fields: {sorted(unknown)}")
        client_id = entry.get("id")
        if not isinstance(client_id, str) or not _CLIENT_ID.fullmatch(client_id):
            raise ConfigError("client id must match [a-z][a-z0-9-]{0,63}")
        if client_id in ids:
            raise ConfigError(f"duplicate client id {client_id!r}")
        digest = entry.get("token_sha256")
        if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest):
            raise ConfigError(f"client {client_id!r}: token_sha256 must be 64 lowercase hex digits")
        if digest in by_hash:
            raise ConfigError(f"client {client_id!r}: token hash shared with another client")
        allow = entry.get("allow", [])
        if not isinstance(allow, list):
            raise ConfigError(f"client {client_id!r}: allow must be a list of capability IDs")
        for capability in allow:
            if parse_agent_id(capability) is not None:
                continue                 # an agent ID (4b): agent-level authority over an A2A agent
            try:
                parse_capability(capability)
            except CapabilityError as exc:
                raise ConfigError(f"client {client_id!r}: {capability!r}: {exc}") from exc
        expires = entry.get("expires")
        expires_at = None
        if expires is not None:
            try:
                expires_at = datetime.fromisoformat(expires)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"client {client_id!r}: expires must be ISO 8601") from exc
            if expires_at.tzinfo is None:
                raise ConfigError(f"client {client_id!r}: expires must include a timezone")
        revoked = entry.get("revoked", False)
        if not isinstance(revoked, bool):
            raise ConfigError(f"client {client_id!r}: revoked must be true or false")
        profile = entry.get("profile", "full")
        if profile not in ("full", "compact", "search"):
            raise ConfigError(f"client {client_id!r}: profile must be full, compact or search")
        ids.add(client_id)
        by_hash[digest] = ClientRecord(client_id, digest, frozenset(allow), expires_at, revoked, profile)
    return by_hash


def _path_stamp(path: Path) -> tuple:
    stat = path.stat()
    return (stat.st_mtime_ns, stat.st_size, stat.st_ino)


def read_clients(path: Path) -> tuple[tuple, dict[str, ClientRecord]]:
    """Read and validate client records; the stamp describes exactly the bytes read.

    The stamp comes from fstat on the descriptor the content is read from, so an
    atomic replacement between reading and stamping cannot cache stale records
    under the new file's stamp.
    """
    with open(path, "rb") as handle:
        stat = os.fstat(handle.fileno())
        data = handle.read()
    stamp = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
    try:
        config = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError("configuration is not valid JSON") from exc
    if not isinstance(config, dict):
        raise ConfigError("configuration must be a JSON object")
    return stamp, parse_clients(config.get("clients", []))


class ClientRegistry:
    """Client records, optionally re-read from the configuration file on change.

    If a changed file fails to parse, every request is refused until it is fixed:
    an operator editing a revocation must never fall back to stale grants.
    """

    def __init__(self, records: dict[str, ClientRecord], path: Path | None = None,
                 stamp: tuple | None = None):
        self._records = records
        self._path = path
        self._stamp = stamp
        self._broken = False

    @classmethod
    def from_file(cls, path: Path) -> "ClientRegistry":
        stamp, records = read_clients(path)
        return cls(records, path, stamp)

    def _refresh(self) -> None:
        if self._path is None:
            return
        try:
            stamp = _path_stamp(self._path)
        except OSError:
            self._broken = True
            _log.error("Client configuration unreadable; refusing all clients")
            return
        # A broken registry retries on every request, so it recovers even when the
        # file returns with the stamp it had before the failure.
        if stamp == self._stamp and not self._broken:
            return
        try:
            self._stamp, self._records = read_clients(self._path)
            self._broken = False
        except (OSError, ValueError) as exc:
            self._broken = True
            _log.error("Client configuration invalid (%s); refusing all clients", type(exc).__name__)

    def authenticate(self, token: str) -> ClientRecord | None:
        self._refresh()
        if self._broken or len(token) < MIN_TOKEN_LENGTH:
            return None
        digest = hash_token(token)
        record = self._records.get(digest)
        if record is None or not hmac.compare_digest(record.token_sha256, digest):
            return None
        return record if record.usable(datetime.now(timezone.utc)) else None

    def allows(self, client_id: str | None, capability: str) -> bool:
        """Deny unless an active client explicitly holds a grant for this tool."""
        if client_id is None:
            return False
        self._refresh()
        if self._broken:
            return False
        now = datetime.now(timezone.utc)
        return any(r.client_id == client_id and r.usable(now) and capability in r.allow
                   for r in self._records.values())


class RegistryTokenVerifier(TokenVerifier):
    """Bearer token verification against the client registry, per request."""

    def __init__(self, registry: ClientRegistry):
        super().__init__()
        self.registry = registry

    async def verify_token(self, token: str) -> AccessToken | None:
        record = self.registry.authenticate(token)
        if record is None:
            return None
        expires = int(record.expires_at.timestamp()) if record.expires_at else None
        if expires is not None and expires <= time.time():
            return None
        # The raw token is deliberately not echoed back into the AccessToken.
        return AccessToken(token="", client_id=record.client_id, scopes=[], expires_at=expires)
