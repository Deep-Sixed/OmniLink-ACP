"""Administrative identities for the management API (3b).

Administrators are not principals. They live in their own table, are created and
recovered offline (``omnilink-admin create-admin``, with the instance lock held),
and authenticate only to the management API; a client token is never accepted
there, and an admin token is never accepted by a data-plane front end. The
database refuses a token hash that is already the other kind's.

Roles, checked centrally and denying by default (``allowed``):

| Permission | viewer | admin |
| --- | --- | --- |
| ``read`` (health, upstreams, capabilities, clients, grants, sanitized audit) | yes | yes |
| ``admins.read`` | no | yes |
| ``metadata.read`` (raw upstream descriptions and schemas, untrusted) | no | yes |
| ``write`` (registry changes), ``approve``, ``revoke``, ``migrate`` | no | yes |

No role can read a token, a token hash or a credential: no API response carries
one.

**The last administrator.** A change that would leave no *usable* full
administrator (role ``admin``, enabled, with a token, not expired) is refused.
Expiry can still leave none as time passes; recovery is offline: stop the gateway
and run ``omnilink-admin create-admin <id> --role admin``, which works whatever the
state of the other administrators.

Tokens are random (256 bits) with the prefix ``omla_``, shown once and stored only
as SHA-256 hashes. Every change is audited without the token. The model is a table
of identities with one role each, so an external identity provider (4a) and finer
roles can be added later without changing how permissions are checked.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime, timezone

from ..auth import hash_token, new_token
from ..identifiers import PRINCIPAL_ID
from .audit import now
from .store import Store

TOKEN_PREFIX = "omla_"
ROLES = ("viewer", "admin")
PERMISSIONS: dict[str, frozenset[str]] = {
    "read": frozenset({"viewer", "admin"}),
    "admins.read": frozenset({"admin"}),
    "metadata.read": frozenset({"admin"}),     # raw, untrusted upstream descriptions and schemas
    "write": frozenset({"admin"}),
    "approve": frozenset({"admin"}),
    "revoke": frozenset({"admin"}),
    "migrate": frozenset({"admin"}),
    # Giving an OAuth client access as a principal (4a), confirmed with a
    # passphrase and an authenticator code, never with a bearer token.
    "oauth.consent": frozenset({"admin"}),
}


class AdminError(ValueError):
    pass


# OAuth scopes for the management API (4a-2). A token's permissions are its
# administrator's role's permissions *and* those of its scopes: a scope never
# widens a role, and ``oauth.consent`` is in no scope (consent needs a person).
SCOPE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin:read": frozenset({"read", "admins.read", "metadata.read"}),
    "admin:write": frozenset({"write", "approve", "revoke", "migrate"}),
}


@dataclass(frozen=True)
class AdminIdentity:
    id: str
    role: str
    scopes: frozenset[str] | None = None     # None: an administrator token (the role alone decides)


def allowed(identity: AdminIdentity | None, permission: str) -> bool:
    """The one permission check. Unknown permissions and unknown roles deny; an
    OAuth identity also needs a scope that carries the permission."""
    if identity is None or identity.role not in PERMISSIONS.get(permission, frozenset()):
        return False
    return identity.scopes is None or any(permission in SCOPE_PERMISSIONS.get(s, frozenset())
                                          for s in identity.scopes)


def scopes_for_role(role: str, requested) -> list[str]:
    """The admin scopes a role can use, of those requested: a scope is granted only
    if the role holds at least one of its permissions."""
    return sorted(s for s in requested if s in SCOPE_PERMISSIONS
                  and any(role in PERMISSIONS[p] for p in SCOPE_PERMISSIONS[s]))


def new_admin_token() -> str:
    return TOKEN_PREFIX + new_token()


def _expired(expires_at: str | None, at: datetime) -> bool:
    return bool(expires_at) and datetime.fromisoformat(expires_at) <= at


class Admins:
    def __init__(self, store: Store, audit):
        self.store = store
        self.audit = audit

    # -- reading ------------------------------------------------------------------------------------

    def list(self) -> list[dict]:
        """Every administrator, without token hashes."""
        return [{"id": r["id"], "role": r["role"], "enabled": bool(r["enabled"]),
                 "has_token": r["token_sha256"] is not None, "expires_at": r["expires_at"],
                 "created_at": r["created_at"], "updated_at": r["updated_at"]}
                for r in self.store.query("SELECT * FROM admins ORDER BY id")]

    def authenticate(self, token: str) -> AdminIdentity | None:
        if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX) or len(token) < 32 + len(TOKEN_PREFIX):
            return None
        digest = hash_token(token)
        row = self.store.query_one("SELECT * FROM admins WHERE token_sha256 = ?", (digest,))
        if row is None or not hmac.compare_digest(row["token_sha256"], digest):
            return None
        if not row["enabled"] or _expired(row["expires_at"], datetime.now(timezone.utc)):
            return None
        return AdminIdentity(row["id"], row["role"])

    def authenticate_hash(self, token: str) -> tuple[AdminIdentity, str] | None:
        """``authenticate``, also returning the token hash for ``still_valid``."""
        identity = self.authenticate(token)
        return None if identity is None else (identity, hash_token(token))

    def still_valid(self, identity: AdminIdentity, token_sha256: str) -> bool:
        """The release check: the token this request was authenticated with is still
        this administrator's, which is still enabled, unexpired and in the same role."""
        row = self.store.query_one("SELECT * FROM admins WHERE id = ?", (identity.id,))
        return (row is not None and row["token_sha256"] is not None
                and hmac.compare_digest(row["token_sha256"], token_sha256)
                and bool(row["enabled"]) and row["role"] == identity.role
                and not _expired(row["expires_at"], datetime.now(timezone.utc)))

    @staticmethod
    def _usable_full(conn) -> int:
        at = datetime.now(timezone.utc)
        rows = conn.execute("SELECT expires_at FROM admins WHERE role = 'admin' AND enabled = 1"
                            " AND token_sha256 IS NOT NULL").fetchall()
        return sum(1 for r in rows if not _expired(r["expires_at"], at))

    # -- changes ------------------------------------------------------------------------------------

    def create(self, admin_id: str, role: str, expires_at: datetime | None = None, *, by: str | None = None) -> str:
        """Create an administrator; returns its token, which is not stored."""
        if not isinstance(admin_id, str) or not PRINCIPAL_ID.fullmatch(admin_id):
            raise AdminError("invalid administrator id")
        if role not in ROLES:
            raise AdminError(f"role must be one of {', '.join(ROLES)}")
        if expires_at is not None and expires_at.tzinfo is None:
            raise AdminError("expires_at must include a timezone")
        token = new_admin_token()
        with self.store.transaction() as conn:
            if conn.execute("SELECT 1 FROM admins WHERE id = ?", (admin_id,)).fetchone():
                raise AdminError("administrator already exists")
            stamp = now()
            conn.execute("INSERT INTO admins (id, role, token_sha256, enabled, expires_at, created_at, updated_at)"
                         " VALUES (?,?,?,1,?,?,?)",
                         (admin_id, role, hash_token(token), expires_at.isoformat() if expires_at else None,
                          stamp, stamp))
            self.audit.write(conn, "admin.created", admin_id=admin_id, role=role, subject_id=by)
        return token

    def _change(self, admin_id: str, kind: str, sql: str, params: tuple, *, by: str | None, **detail) -> None:
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM admins WHERE id = ?", (admin_id,)).fetchone()
            if row is None:
                raise AdminError("unknown administrator")
            before = self._usable_full(conn)
            conn.execute(sql, params + (now(), admin_id))
            if before > 0 and self._usable_full(conn) == 0:
                raise AdminError("refused: this would leave no usable full administrator")
            self.audit.write(conn, kind, admin_id=admin_id, subject_id=by, **detail)

    def rotate(self, admin_id: str, *, by: str | None = None) -> str:
        token = new_admin_token()
        self._change(admin_id, "admin.rotated", "UPDATE admins SET token_sha256 = ?, updated_at = ? WHERE id = ?",
                     (hash_token(token),), by=by)
        return token

    def set_enabled(self, admin_id: str, enabled: bool, *, by: str | None = None) -> None:
        self._change(admin_id, "admin.enabled" if enabled else "admin.disabled",
                     "UPDATE admins SET enabled = ?, updated_at = ? WHERE id = ?", (int(enabled),), by=by)

    def revoke(self, admin_id: str, *, by: str | None = None) -> None:
        """Disable and remove the token: only a rotation can make it usable again."""
        self._change(admin_id, "admin.revoked",
                     "UPDATE admins SET enabled = 0, token_sha256 = NULL, updated_at = ? WHERE id = ?", (), by=by)

    def set_expiry(self, admin_id: str, expires_at: datetime | None, *, by: str | None = None) -> None:
        if expires_at is not None and expires_at.tzinfo is None:
            raise AdminError("expires_at must include a timezone")
        self._change(admin_id, "admin.expiry_changed", "UPDATE admins SET expires_at = ?, updated_at = ? WHERE id = ?",
                     (expires_at.isoformat() if expires_at else None,), by=by)

    def set_role(self, admin_id: str, role: str, *, by: str | None = None) -> None:
        if role not in ROLES:
            raise AdminError(f"role must be one of {', '.join(ROLES)}")
        self._change(admin_id, "admin.role_changed", "UPDATE admins SET role = ?, updated_at = ? WHERE id = ?",
                     (role,), by=by, role=role)
