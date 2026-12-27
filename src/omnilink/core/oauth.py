"""OAuth 2.1 state (4a): registered clients, consents, codes and tokens.

Everything is in the registry's SQLite store, and every change is written in one
transaction with its audit record. The HTTP side (``omnilink.oauth``) makes the
protocol decisions; this module keeps the records and enforces what must hold
whatever the protocol layer does:

- **Codes and tokens are stored as SHA-256 hashes**, never in clear. Access tokens
  (``omlo_``), refresh tokens (``omlr_``) and codes are 256-bit random values.
- **A code is used once.** Presenting a used code again revokes the grant it
  produced (RFC 9700 section 4.5): someone else may have the code.
- **Refresh tokens rotate.** Each use returns a new refresh token and retires the
  old one; presenting a retired one revokes the whole grant, because one of the two
  holders is not the client.
- **A grant binds one OAuth client to one subject** for its scopes and one
  resource (RFC 8707 audience). The subject is a principal (the data plane, 4a-1:
  access is the principal's, under its own grants; OAuth never widens what the
  evaluator allows) or an administrator (the management API, 4a-2: access is the
  administrator's role, narrowed by the token's scopes). A token is refused as
  soon as its grant is revoked, its subject is disabled or expired, or the token
  itself expires.
- **Revocation is final** (a database trigger refuses reactivating a grant).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from .audit import now
from .store import Store

ACCESS_PREFIX = "omlo_"
REFRESH_PREFIX = "omlr_"
MAX_CLIENTS = 100
DASHBOARD_CLIENT = "omnilink-dashboard"   # the first-party client (4a-2): never purged, never registered by DCR
UNUSED_CLIENT_SECONDS = 24 * 3600      # a client never approved may be dropped after this
KEEP_USED_CODES = 24 * 3600            # used codes are kept this long to detect replay


class OAuthStateError(ValueError):
    pass


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_secret(prefix: str = "") -> str:
    return prefix + secrets.token_urlsafe(32)


from .connector_gate import dedicated_connector_blocked


def _principal_active(conn, principal_id: str, at: datetime | None = None) -> bool:
    row = conn.execute("SELECT enabled, expires_at FROM principals WHERE id = ?", (principal_id,)).fetchone()
    if row is None or not row["enabled"]:
        return False
    at = at or datetime.now(timezone.utc)
    if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= at:
        return False
    return not dedicated_connector_blocked(conn, principal_id)


def _admin_active(conn, admin_id: str, at: datetime | None = None) -> bool:
    row = conn.execute("SELECT enabled, expires_at FROM admins WHERE id = ?", (admin_id,)).fetchone()
    if row is None or not row["enabled"]:
        return False
    at = at or datetime.now(timezone.utc)
    return not (row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= at)


def _subject_active(conn, row) -> bool:
    """A grant's or code's subject: the principal, or else the administrator."""
    if row["principal_id"] is not None:
        return _principal_active(conn, row["principal_id"])
    return row["admin_id"] is not None and _admin_active(conn, row["admin_id"])


def admin_access_current(conn, token_sha256: str, admin_id: str, resource: str) -> bool:
    """The management API's re-check (4a-2): this access token is active and
    unexpired, its grant is active, binds this administrator and this resource,
    and the administrator is enabled and unexpired. The role is checked by the
    caller, which compares it with the one the request was authorized under."""
    if not isinstance(token_sha256, str):
        return False
    row = conn.execute(
        "SELECT t.token_sha256, t.expires_at, g.admin_id, g.resource FROM oauth_tokens t"
        " JOIN oauth_grants g ON g.id = t.grant_id WHERE t.token_sha256 = ? AND t.kind = 'access'"
        " AND t.state = 'active' AND g.state = 'active'", (token_sha256,)).fetchone()
    if row is None or not hmac.compare_digest(row["token_sha256"], token_sha256):
        return False
    if row["expires_at"] <= time.time() or row["admin_id"] != admin_id or row["resource"] != resource:
        return False
    return _admin_active(conn, admin_id)


def access_current(conn, token_sha256: str, principal_id: str, resource: str | None = None) -> bool:
    """Whether this access token still authenticates this principal: the token is
    active and unexpired, its grant is active and binds this principal (and, if
    given, this resource), and the principal is enabled and unexpired. Used by
    every check the data plane makes after authentication (listing, send)."""
    if not isinstance(token_sha256, str):
        return False
    row = conn.execute(
        "SELECT t.token_sha256, t.expires_at, g.principal_id, g.resource FROM oauth_tokens t"
        " JOIN oauth_grants g ON g.id = t.grant_id WHERE t.token_sha256 = ? AND t.kind = 'access'"
        " AND t.state = 'active' AND g.state = 'active'", (token_sha256,)).fetchone()
    if row is None or not hmac.compare_digest(row["token_sha256"], token_sha256):
        return False
    if row["expires_at"] <= time.time() or row["principal_id"] != principal_id:
        return False
    if resource is not None and row["resource"] != resource:
        return False
    return _principal_active(conn, principal_id)


@dataclass(frozen=True)
class Access:
    grant_id: str
    client_id: str
    principal_id: str | None          # exactly one of principal_id and admin_id is set
    scopes: tuple[str, ...]
    resource: str
    expires_at: float
    token_sha256: str
    admin_id: str | None = None


@dataclass(frozen=True)
class Refresh:
    grant_id: str
    client_id: str
    scopes: tuple[str, ...]
    expires_at: float


@dataclass(frozen=True)
class Issued:
    grant_id: str
    access: str
    refresh: str
    scopes: tuple[str, ...]


class OAuthState:
    def __init__(self, store: Store, audit):
        self.store = store
        self.audit = audit

    # -- clients ------------------------------------------------------------------------------------

    def register_client(self, client_id: str, metadata: dict) -> None:
        """Keep at most MAX_CLIENTS. When full, clients older than a day that never
        received a grant (and hold no code) make room; otherwise registration is refused."""
        with self.store.transaction() as conn:
            count = conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0]
            if count >= MAX_CLIENTS:
                cutoff = datetime.fromtimestamp(time.time() - UNUSED_CLIENT_SECONDS, timezone.utc).isoformat()
                stale = conn.execute(
                    "SELECT client_id FROM oauth_clients c WHERE created_at < ? AND client_id != ?"
                    " AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = c.client_id)"
                    " AND NOT EXISTS (SELECT 1 FROM oauth_codes o WHERE o.client_id = c.client_id)"
                    " ORDER BY created_at LIMIT ?", (cutoff, DASHBOARD_CLIENT, count - MAX_CLIENTS + 1)).fetchall()
                for row in stale:
                    conn.execute("DELETE FROM oauth_clients WHERE client_id = ?", (row["client_id"],))
                if count - len(stale) >= MAX_CLIENTS:
                    raise OAuthStateError("too many registered clients")
            conn.execute("INSERT INTO oauth_clients (client_id, metadata, created_at) VALUES (?,?,?)",
                         (client_id, json.dumps(metadata, sort_keys=True), now()))
            self.audit.write(conn, "oauth.client_registered", oauth_client=client_id)

    def ensure_client(self, client_id: str, metadata: dict, reason: str = "first_party") -> None:
        """Register or update a client with exactly this metadata: a first-party client
        (the dashboard), or one described by a Client ID Metadata Document
        (``metadata_document``); audited only when something changes."""
        encoded = json.dumps(metadata, sort_keys=True)
        with self.store.transaction() as conn:
            row = conn.execute("SELECT metadata FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
            if row is not None and row["metadata"] == encoded:
                return
            conn.execute("INSERT INTO oauth_clients (client_id, metadata, created_at) VALUES (?,?,?)"
                         " ON CONFLICT(client_id) DO UPDATE SET metadata = excluded.metadata",
                         (client_id, encoded, now()))
            self.audit.write(conn, "oauth.client_registered", oauth_client=client_id, reason=reason)

    def get_client(self, client_id: str) -> dict | None:
        row = self.store.query_one("SELECT metadata FROM oauth_clients WHERE client_id = ?", (client_id,))
        return None if row is None else json.loads(row["metadata"])

    # -- codes ----------------------------------------------------------------------------------------

    def issue_code(self, *, client_id: str, principal_id: str | None = None, admin_id: str | None = None,
                   approved_by: str, scopes: list[str], resource: str,
                   redirect_uri: str, redirect_uri_explicit: bool, code_challenge: str, seconds: int,
                   approver_current=None, not_after: float | None = None) -> str:
        """Issue a code for a consent. ``approver_current(conn)``, if given, re-checks
        inside this transaction that the approving administrator may still consent
        (``Logins.still_permitted``): an administrator disabled, demoted, expired or
        whose login was reset after signing in gives no code. ``not_after`` is the
        consent request's deadline, checked in the transaction immediately before
        the code is written, so a wait for the executor or the database cannot carry
        an expired request into a code."""
        code = new_secret()
        with self.store.transaction() as conn:
            if approver_current is not None and not approver_current(conn):
                raise OAuthStateError("approver no longer permitted")
            if not_after is not None and time.time() >= not_after:
                raise OAuthStateError("request expired")
            if conn.execute("SELECT 1 FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone() is None:
                raise OAuthStateError("unknown client")
            if (principal_id is None) == (admin_id is None):
                raise OAuthStateError("a code has exactly one subject")
            if not _subject_active(conn, {"principal_id": principal_id, "admin_id": admin_id}):
                raise OAuthStateError("subject not available")
            self._purge(conn)
            conn.execute("INSERT INTO oauth_codes (code_sha256, client_id, principal_id, admin_id, approved_by, scopes,"
                         " resource, redirect_uri, redirect_uri_explicit, code_challenge, expires_at, grant_id,"
                         " created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,?)",
                         (_sha(code), client_id, principal_id, admin_id, approved_by, json.dumps(scopes), resource,
                          redirect_uri, int(redirect_uri_explicit), code_challenge, time.time() + seconds, now()))
            self.audit.write(conn, "oauth.consent_granted", admin_id=approved_by, principal_id=principal_id,
                             oauth_client=client_id, scope=" ".join(scopes))
        return code

    def get_code(self, code: str) -> dict | None:
        """An unused code's record (expiry is checked by the caller); None if unknown
        or already used. A used code is detected and acted on at exchange."""
        row = self.store.query_one("SELECT * FROM oauth_codes WHERE code_sha256 = ?", (_sha(code),))
        if row is None:
            return None
        record = dict(row)
        record["scopes"] = json.loads(record["scopes"])
        return record

    def exchange_code(self, code: str, client_id: str, *, access_seconds: int, refresh_seconds: int) -> Issued | None:
        """Turn a code into a grant with its first tokens, once. A second use revokes
        the grant the first produced, commits that revocation and returns None. The
        principal must still be active."""
        digest = _sha(code)
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM oauth_codes WHERE code_sha256 = ?", (digest,)).fetchone()
            if row is None or row["client_id"] != client_id:
                raise OAuthStateError("unknown code")
            if row["grant_id"] is not None:
                self._revoke(conn, row["grant_id"], "code_reused", by=None)
                self.audit.write(conn, "oauth.code_reused", oauth_client=client_id, oauth_grant=row["grant_id"],
                                 principal_id=row["principal_id"], admin_id=row["admin_id"])
                return None        # committed: the revocation stands though the request fails
            if row["expires_at"] <= time.time():
                raise OAuthStateError("code expired")
            if not _subject_active(conn, row):
                raise OAuthStateError("subject not available")
            grant_id = secrets.token_hex(16)
            stamp = now()
            conn.execute("INSERT INTO oauth_grants (id, client_id, principal_id, admin_id, scopes, resource, approved_by,"
                         " state, revoked_reason, created_at, updated_at) VALUES (?,?,?,?,?,?,?, 'active', NULL, ?, ?)",
                         (grant_id, client_id, row["principal_id"], row["admin_id"], row["scopes"], row["resource"],
                          row["approved_by"], stamp, stamp))
            conn.execute("UPDATE oauth_codes SET grant_id = ? WHERE code_sha256 = ?", (grant_id, digest))
            scopes = json.loads(row["scopes"])
            access, refresh = self._tokens(conn, grant_id, scopes, access_seconds, refresh_seconds)
            self.audit.write(conn, "oauth.token_issued", oauth_client=client_id, oauth_grant=grant_id,
                             principal_id=row["principal_id"], admin_id=row["admin_id"], scope=" ".join(scopes))
        return Issued(grant_id, access, refresh, tuple(scopes))

    # -- tokens ---------------------------------------------------------------------------------------

    def _tokens(self, conn, grant_id: str, scopes: list[str], access_seconds: int,
                refresh_seconds: int) -> tuple[str, str]:
        access, refresh = new_secret(ACCESS_PREFIX), new_secret(REFRESH_PREFIX)
        at, stamp = time.time(), now()
        for token, kind, seconds in ((access, "access", access_seconds), (refresh, "refresh", refresh_seconds)):
            conn.execute("INSERT INTO oauth_tokens (token_sha256, grant_id, kind, scopes, expires_at, state, created_at)"
                         " VALUES (?,?,?,?,?, 'active', ?)", (_sha(token), grant_id, kind, json.dumps(scopes),
                                                              at + seconds, stamp))
        return access, refresh

    def find_refresh(self, token: str, client_id: str) -> Refresh | None:
        """An active refresh token of an active grant of this client. A retired
        (rotated) one revokes its grant."""
        if not isinstance(token, str) or not token.startswith(REFRESH_PREFIX):
            return None
        digest = _sha(token)
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT t.*, g.client_id, g.state AS grant_state, g.principal_id, g.admin_id FROM oauth_tokens t"
                " JOIN oauth_grants g ON g.id = t.grant_id WHERE t.token_sha256 = ? AND t.kind = 'refresh'",
                (digest,)).fetchone()
            if row is None or row["client_id"] != client_id:
                return None
            if row["state"] == "rotated" and row["grant_state"] == "active":
                self._revoke(conn, row["grant_id"], "refresh_reused", by=None)
                self.audit.write(conn, "oauth.refresh_reused", oauth_client=client_id, oauth_grant=row["grant_id"],
                                 principal_id=row["principal_id"], admin_id=row["admin_id"])
                return None
            if row["state"] != "active" or row["grant_state"] != "active" or row["expires_at"] <= time.time():
                return None
            if not _subject_active(conn, row):
                return None
            return Refresh(row["grant_id"], client_id, tuple(json.loads(row["scopes"])), row["expires_at"])

    def rotate(self, token: str, client_id: str, scopes: list[str], *, access_seconds: int,
               refresh_seconds: int) -> Issued | None:
        """Retire this refresh token and issue a new pair, in one transaction; the
        same checks as ``find_refresh`` are made again inside it, reuse detection
        included. Two requests presenting the same refresh token can both pass
        ``find_refresh``; whichever rotates second finds it already retired here,
        revokes the grant, commits that revocation and returns None."""
        digest = _sha(token)
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT t.*, g.client_id, g.state AS grant_state, g.principal_id, g.admin_id, g.scopes AS grant_scopes"
                " FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id"
                " WHERE t.token_sha256 = ? AND t.kind = 'refresh'", (digest,)).fetchone()
            if (row is not None and row["client_id"] == client_id and row["state"] == "rotated"
                    and row["grant_state"] == "active"):
                self._revoke(conn, row["grant_id"], "refresh_reused", by=None)
                self.audit.write(conn, "oauth.refresh_reused", oauth_client=client_id, oauth_grant=row["grant_id"],
                                 principal_id=row["principal_id"], admin_id=row["admin_id"])
                return None        # committed: the revocation stands though the request fails
            if (row is None or row["client_id"] != client_id or row["state"] != "active"
                    or row["grant_state"] != "active" or row["expires_at"] <= time.time()
                    or not _subject_active(conn, row)):
                raise OAuthStateError("refresh token is no longer valid")
            if not set(scopes) <= set(json.loads(row["grant_scopes"])):
                raise OAuthStateError("scope not granted")
            conn.execute("UPDATE oauth_tokens SET state = 'rotated' WHERE token_sha256 = ?", (digest,))
            access, refresh = self._tokens(conn, row["grant_id"], scopes, access_seconds, refresh_seconds)
            self.audit.write(conn, "oauth.token_refreshed", oauth_client=client_id, oauth_grant=row["grant_id"],
                             principal_id=row["principal_id"], admin_id=row["admin_id"], scope=" ".join(scopes))
        return Issued(row["grant_id"], access, refresh, tuple(scopes))

    def find_access(self, token: str) -> Access | None:
        if not isinstance(token, str) or not token.startswith(ACCESS_PREFIX):
            return None
        digest = _sha(token)
        with self.store.snapshot() as conn:
            row = conn.execute(
                "SELECT t.*, g.client_id, g.principal_id, g.admin_id, g.resource FROM oauth_tokens t"
                " JOIN oauth_grants g ON g.id = t.grant_id WHERE t.token_sha256 = ? AND t.kind = 'access'",
                (digest,)).fetchone()
            if row is None:
                return None
            current = (access_current(conn, digest, row["principal_id"]) if row["principal_id"] is not None
                       else admin_access_current(conn, digest, row["admin_id"], row["resource"]))
            if not current:
                return None
            return Access(row["grant_id"], row["client_id"], row["principal_id"], tuple(json.loads(row["scopes"])),
                          row["resource"], row["expires_at"], digest, row["admin_id"])

    # -- revocation ---------------------------------------------------------------------------------------

    def _revoke(self, conn, grant_id: str, reason: str, *, by: str | None) -> bool:
        changed = conn.execute("UPDATE oauth_grants SET state = 'revoked', revoked_reason = ?, updated_at = ?"
                               " WHERE id = ? AND state = 'active'", (reason, now(), grant_id)).rowcount
        conn.execute("UPDATE oauth_tokens SET state = 'revoked' WHERE grant_id = ? AND state != 'revoked'",
                     (grant_id,))
        if changed:
            self.audit.write(conn, "oauth.grant_revoked", oauth_grant=grant_id, reason=reason, subject_id=by)
        return bool(changed)

    def revoke_grant(self, grant_id: str, reason: str = "administrator", *, by: str | None = None,
                     authorize=None) -> bool:
        """Revoke a grant and every token it issued. ``authorize(conn)``, if given,
        runs first inside the same transaction (the management API's re-check)."""
        with self.store.transaction() as conn:
            if authorize is not None:
                authorize(conn)
            if conn.execute("SELECT 1 FROM oauth_grants WHERE id = ?", (grant_id,)).fetchone() is None:
                raise OAuthStateError("unknown grant")
            return self._revoke(conn, grant_id, reason, by=by)

    def revoke_token(self, token: str, client_id: str) -> None:
        """RFC 7009: revoking either token of a grant revokes the grant. Unknown
        tokens, and tokens of another client, are ignored."""
        with self.store.transaction() as conn:
            row = conn.execute("SELECT t.grant_id, g.client_id FROM oauth_tokens t JOIN oauth_grants g"
                               " ON g.id = t.grant_id WHERE t.token_sha256 = ?", (_sha(token),)).fetchone()
            if row is not None and row["client_id"] == client_id:
                self._revoke(conn, row["grant_id"], "client", by=None)

    # -- reading -------------------------------------------------------------------------------------------

    def grants(self) -> list[dict]:
        """Every grant, without tokens or token hashes."""
        rows = self.store.query("SELECT g.*, (SELECT MAX(expires_at) FROM oauth_tokens t WHERE t.grant_id = g.id"
                                " AND t.kind = 'refresh' AND t.state = 'active') AS refresh_expires_at"
                                " FROM oauth_grants g ORDER BY created_at, id")
        return [{"id": r["id"], "client_id": r["client_id"], "principal_id": r["principal_id"],
                 "admin_id": r["admin_id"],
                 "scopes": json.loads(r["scopes"]), "resource": r["resource"], "approved_by": r["approved_by"],
                 "state": r["state"], "revoked_reason": r["revoked_reason"],
                 "refresh_expires_at": r["refresh_expires_at"], "created_at": r["created_at"],
                 "updated_at": r["updated_at"]} for r in rows]

    def clients(self) -> list[dict]:
        out = []
        for r in self.store.query("SELECT * FROM oauth_clients ORDER BY created_at, client_id"):
            meta = json.loads(r["metadata"])
            out.append({"client_id": r["client_id"], "client_name": meta.get("client_name"),
                        "redirect_uris": meta.get("redirect_uris", []), "created_at": r["created_at"]})
        return out

    # -- housekeeping ----------------------------------------------------------------------------------------

    @staticmethod
    def _purge(conn) -> None:
        """Expired unused codes go at once; used codes are kept a day, so a replay
        within that time still revokes the grant it produced."""
        at = time.time()
        conn.execute("DELETE FROM oauth_codes WHERE grant_id IS NULL AND expires_at <= ?", (at,))
        conn.execute("DELETE FROM oauth_codes WHERE grant_id IS NOT NULL AND expires_at <= ?", (at - KEEP_USED_CODES,))
