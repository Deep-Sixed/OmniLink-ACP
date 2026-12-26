"""Mandatory local audit log: metadata only, append-only, fail closed.

Events go to the ``audit_events`` table in the same SQLite store. Registry changes
record their events inside the transaction that makes the change, so a change is
never committed without its audit record. For invocations, ``record`` is called
before the upstream is contacted; if it fails, the caller must refuse the call
(``AuditUnavailable``). An optional external export may be added later; its failure
must never turn a deny into an allow.
"""
from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .model import canonical_json

# Only these detail keys are stored, and only as bounded scalars (strings, integers,
# booleans or None). Arguments, results, message bodies, tokens and credentials are
# never audit fields, and nested values are refused so no caller payload can be
# smuggled in under an allowed key.
ALLOWED_DETAIL_KEYS = frozenset({
    "reason", "from_revision", "to_revision", "namespace", "protocol", "operation",
    "subject_kind", "subject_id", "target_kind", "target", "effect", "count",
    "snapshot_id", "fields", "request_id", "status", "task_id", "state", "cancel", "hook",
    "stage", "mode", "context_id", "correlation", "admin_id", "role", "method", "path",
    "config_mode", "action", "oauth_client", "oauth_grant", "scope", "delegation", "device", "guardrail",
    "credential",
    # Mission profiles and permission mirroring: the profile's name, the one it was
    # duplicated from, a version number, an assignment ID, a review token, the
    # principal permissions were mirrored from, and whether a change expanded them.
    "profile", "from_profile", "version", "assignment", "review", "mirrored_from", "expands",
    # 7a: a delegation check's outcome, and whether the upstream confirmed a revocation.
    "check", "confirmed",
    # OmniLink Vault (5.3): where a per-principal binding's secret is, file or vault.
    "source",
    # OmniLink Vault (5b): why a management session ended or a sign-in was refused.
    "vault_reason",
    # A refused client token's reason class on the data plane; never the token.
    "auth_failure",
    # 5b.2: the secret a dashboard change concerned: its mount, path and version.
    "vault_mount", "vault_path", "vault_version",
    # 5c.2: which interface a principal used (api, cli, jarvis-secret), so the
    # compatibility wrapper's remaining users can be found before it is removed.
    "vault_interface",
    # 5c.4: the held operation (its id) an approval decision or a release concerned.
    "vault_approval",
})
MAX_DETAIL_VALUE = 200
MAX_DETAIL_BYTES = 2048
MAX_ID = 512
OUTCOMES = frozenset({"allow", "deny"})
_KIND = re.compile(r"[a-z][a-z_]*(\.[a-z_]+)+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_INT_LIMIT = 2 ** 63


class AuditUnavailable(RuntimeError):
    """The mandatory audit sink could not record an event; the action must not proceed."""


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value: str, limit: int) -> str:
    value = _CONTROL.sub("?", value)
    return value if len(value) <= limit else value[:limit] + "..."


def _scalar(key: str, value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if not -_INT_LIMIT < value < _INT_LIMIT:
            raise ValueError(f"audit field {key!r} is out of range")
        return value
    if isinstance(value, str):
        return _text(value, MAX_DETAIL_VALUE)
    raise ValueError(f"audit field {key!r} must be a string, integer, boolean or None")


def _identifier(key: str, value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > MAX_ID:
        raise ValueError(f"audit field {key!r} must be a string of at most {MAX_ID} characters")
    return _CONTROL.sub("?", value)


def _optional_int(key: str, value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not -_INT_LIMIT < value < _INT_LIMIT:
        raise ValueError(f"audit field {key!r} must be an integer")
    return value


class AuditLog:
    def __init__(self, store):
        self._store = store

    @property
    def store(self):
        return self._store

    @staticmethod
    def _detail(detail: dict[str, Any]) -> str:
        unknown = set(detail) - ALLOWED_DETAIL_KEYS
        if unknown:
            raise ValueError(f"audit detail keys not allowed: {sorted(unknown)}")
        encoded = canonical_json({key: _scalar(key, value) for key, value in detail.items()})
        if len(encoded.encode()) > MAX_DETAIL_BYTES:
            raise ValueError("audit detail is too large")
        return encoded

    def write(self, conn: sqlite3.Connection, kind: str, *, principal_id: str | None = None,
              capability_id: str | None = None, upstream_id: str | None = None,
              grant_id: int | None = None, outcome: str | None = None,
              policy_revision: int | None = None, **detail: Any) -> None:
        """Write an event inside an existing transaction. Invalid fields raise
        ValueError, which aborts that transaction."""
        if not isinstance(kind, str) or not _KIND.fullmatch(kind):
            raise ValueError("invalid audit event kind")
        if outcome is not None and outcome not in OUTCOMES:
            raise ValueError("invalid audit outcome")
        conn.execute(
            "INSERT INTO audit_events (at, kind, principal_id, capability_id, upstream_id,"
            " grant_id, outcome, policy_revision, detail) VALUES (?,?,?,?,?,?,?,?,?)",
            (now(), kind, _identifier("principal_id", principal_id),
             _identifier("capability_id", capability_id), _identifier("upstream_id", upstream_id),
             _optional_int("grant_id", grant_id), outcome,
             _optional_int("policy_revision", policy_revision), self._detail(detail)))

    def record(self, kind: str, **fields: Any) -> None:
        """Write an event in its own transaction; raise AuditUnavailable on any failure."""
        try:
            with self._store.transaction() as conn:
                self.write(conn, kind, **fields)
        except ValueError:
            raise
        except Exception as exc:
            raise AuditUnavailable(type(exc).__name__) from exc

    def events(self, kind: str | None = None) -> list[sqlite3.Row]:
        if kind is None:
            return self._store.query("SELECT * FROM audit_events ORDER BY id")
        return self._store.query("SELECT * FROM audit_events WHERE kind = ? ORDER BY id", (kind,))
