"""Administrator logins for consent (4a): a passphrase and a TOTP authenticator.

An administrator's bearer token (``core.admins``) is for programs and the
dashboard. Giving an OAuth client access is a decision a person makes in a
browser, so it is confirmed with something a person holds: a passphrase *and* a
code from an authenticator app (RFC 6238, SHA-1, 6 digits, 30 seconds, one step
of clock drift either way). Both are set offline (``omnilink-admin
set-admin-login``) and never travel through an API.

- **Storage.** The passphrase is kept as a scrypt hash with its parameters and a
  random salt. The TOTP seed has to be kept as it is (a code cannot be checked
  otherwise); it is printed once when set and never returned by anything.
- **One use per code.** A code is accepted only for a time step later than the
  last one accepted, so an observed code cannot be replayed.
- **Lockout.** Five failures in a row lock that administrator's login for 15
  minutes; twenty failures within 15 minutes, across every name tried (including
  names that do not exist), lock every login for 15 minutes. While locked, no
  credential is checked: the lock is read before any scrypt runs, and again in
  the transaction that records the outcome. A success clears the administrator's
  own count.
- **Bounded cost.** At most two passphrase checks (scrypt, about 32 MiB each) run
  at once; further requests wait for a slot.
- **No oracle.** An unknown name, a wrong passphrase and a wrong code all fail the
  same way, and an unknown name still costs a scrypt computation. Only after both
  factors are right is a role or state that does not permit the action reported.

Every outcome is audited (``login.failed``, ``login.locked``, ``login.succeeded``)
in the transaction that updates the counters, so a failure is never uncounted.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote

from ..identifiers import PRINCIPAL_ID
from .admins import AdminIdentity, allowed
from .audit import now
from .store import Store

MIN_PASSPHRASE = 12
MAX_PASSPHRASE = 1024
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_DRIFT = 1                # steps accepted either side of now
ADMIN_FAILURES = 5
GLOBAL_FAILURES = 20
LOCK_SECONDS = 15 * 60
WINDOW_SECONDS = 15 * 60
SCRYPT_CONCURRENCY = 2          # passphrase checks running at once (each uses ~32 MiB)
_SCRYPT_SLOTS = threading.BoundedSemaphore(SCRYPT_CONCURRENCY)


class LoginError(ValueError):
    pass


def hash_passphrase(passphrase: str, *, n: int = SCRYPT_N) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(passphrase.encode(), salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P, maxmem=128 << 20)
    return f"scrypt${n}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def check_passphrase(passphrase: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, expected = stored.split("$")
        if kind != "scrypt":
            return False
        digest = hashlib.scrypt(passphrase.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                                maxmem=128 << 20)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), expected)


_DUMMY = hash_passphrase("not a passphrase anyone has", n=SCRYPT_N)


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)


def totp(secret: str, step: int) -> str:
    mac = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** TOTP_DIGITS).zfill(TOTP_DIGITS)


def totp_step(at: float | None = None) -> int:
    return int((time.time() if at is None else at) // TOTP_STEP)


def matching_step(secret: str, code: str, after: int, at: float | None = None) -> int | None:
    """The time step this code belongs to, if it is within the drift and later than
    ``after`` (the last step accepted); otherwise None."""
    code = "".join(code.split())
    if len(code) != TOTP_DIGITS or not code.isascii() or not code.isdigit():   # isdigit alone accepts any script
        return None
    current = totp_step(at)
    found = None
    for step in range(current - TOTP_DRIFT, current + TOTP_DRIFT + 1):
        if hmac.compare_digest(totp(secret, step), code) and step > after:
            found = step
    return found


def provisioning_uri(secret: str, admin_id: str, issuer: str = "OmniLink") -> str:
    label = quote(f"{issuer}:{admin_id}")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


@dataclass(frozen=True)
class LoginResult:
    identity: AdminIdentity | None      # set only on success
    failure: str | None = None          # invalid, locked or not_permitted
    locked_until: float | None = None
    login: str | None = None            # the login generation signed in with (its passphrase hash)


def _usable(row, at: datetime) -> bool:
    return bool(row["enabled"]) and not (row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= at)


class Logins:
    def __init__(self, store: Store, audit):
        self.store = store
        self.audit = audit

    # -- offline ---------------------------------------------------------------------------------

    def set(self, admin_id: str, passphrase: str, *, by: str | None = None) -> str:
        """Set (or replace) an administrator's login; returns the new TOTP seed, which
        is shown once. Replacing a login clears its lockout."""
        if not isinstance(passphrase, str) or not MIN_PASSPHRASE <= len(passphrase) <= MAX_PASSPHRASE:
            raise LoginError(f"the passphrase must be {MIN_PASSPHRASE} to {MAX_PASSPHRASE} characters")
        secret = new_totp_secret()
        hashed = hash_passphrase(passphrase)
        with self.store.transaction() as conn:
            if conn.execute("SELECT 1 FROM admins WHERE id = ?", (admin_id,)).fetchone() is None:
                raise LoginError("unknown administrator")
            conn.execute("INSERT INTO admin_logins (admin_id, passphrase_hash, totp_secret, last_totp_step, failures,"
                         " locked_until, updated_at) VALUES (?,?,?,0,0,NULL,?)"
                         " ON CONFLICT(admin_id) DO UPDATE SET passphrase_hash = excluded.passphrase_hash,"
                         " totp_secret = excluded.totp_secret, last_totp_step = 0, failures = 0,"
                         " locked_until = NULL, updated_at = excluded.updated_at",
                         (admin_id, hashed, secret, now()))
            self.audit.write(conn, "login.set", admin_id=admin_id, subject_id=by)
        return secret

    def clear(self, admin_id: str, *, by: str | None = None) -> None:
        with self.store.transaction() as conn:
            if conn.execute("DELETE FROM admin_logins WHERE admin_id = ?", (admin_id,)).rowcount == 0:
                raise LoginError("this administrator has no login")
            self.audit.write(conn, "login.cleared", admin_id=admin_id, subject_id=by)

    def has_login(self, admin_id: str) -> bool:
        return self.store.query_one("SELECT 1 FROM admin_logins WHERE admin_id = ?", (admin_id,)) is not None

    # -- verification ------------------------------------------------------------------------------

    def verify(self, admin_id: str, passphrase: str, code: str, permission: str, *,
               at: float | None = None) -> LoginResult:
        """Check both factors under the lockout, then the administrator's state and
        permission. Counters and the audit record are written in one transaction.

        The lockout is checked three times, each with the time read then: before
        waiting for a scrypt slot, after getting one (a request queued while a
        lockout began computes nothing), and in the transaction. ``at`` fixes the
        clock for all three (tests)."""
        clock = time.time if at is None else (lambda: at)
        named = admin_id if isinstance(admin_id, str) and PRINCIPAL_ID.fullmatch(admin_id) else None
        if not isinstance(passphrase, str) or len(passphrase) > MAX_PASSPHRASE:
            passphrase = ""
        code = code if isinstance(code, str) else ""
        # While locked, no credential is checked: a cheap read decides before any
        # scrypt runs (and the transaction below checks again).
        precheck = self._locked(named, clock())
        if precheck is not None:
            return self._refused_locked(named, precheck)
        # The expensive check runs outside the store lock, at most SCRYPT_CONCURRENCY
        # at a time; its result is only trusted after the state is read again inside
        # the transaction below.
        row = self.store.query_one("SELECT passphrase_hash FROM admin_logins WHERE admin_id = ?", (named,)) \
            if named else None
        with _SCRYPT_SLOTS:
            queued = self._locked(named, clock())
            if queued is not None:
                return self._refused_locked(named, queued)
            passphrase_ok = check_passphrase(passphrase, row["passphrase_hash"] if row else _DUMMY) and row is not None
        at = clock()
        with self.store.transaction() as conn:
            lock = conn.execute("SELECT * FROM login_lockout WHERE id = 1").fetchone()
            login = conn.execute("SELECT * FROM admin_logins WHERE admin_id = ?", (named,)).fetchone() \
                if named else None
            if lock["locked_until"] and lock["locked_until"] > at:
                self.audit.write(conn, "login.failed", admin_id=named, reason="global_locked")
                return LoginResult(None, "locked", lock["locked_until"])
            if login is not None and login["locked_until"] and login["locked_until"] > at:
                self.audit.write(conn, "login.failed", admin_id=named, reason="locked")
                return LoginResult(None, "locked", login["locked_until"])
            step = None
            if login is not None and passphrase_ok and row["passphrase_hash"] == login["passphrase_hash"]:
                step = matching_step(login["totp_secret"], code, login["last_totp_step"], at)
            if step is None:
                return self._failed(conn, named, login, lock, at)
            conn.execute("UPDATE admin_logins SET last_totp_step = ?, failures = 0, locked_until = NULL"
                         " WHERE admin_id = ?", (step, named))
            admin = conn.execute("SELECT * FROM admins WHERE id = ?", (named,)).fetchone()
            identity = AdminIdentity(admin["id"], admin["role"]) if admin is not None else None
            if admin is None or not _usable(admin, datetime.now(timezone.utc)) or not allowed(identity, permission):
                self.audit.write(conn, "login.failed", admin_id=named, reason="not_permitted")
                return LoginResult(None, "not_permitted")
            self.audit.write(conn, "login.succeeded", admin_id=named, role=identity.role)
            return LoginResult(identity, login=login["passphrase_hash"])

    def _locked(self, named: str | None, at: float) -> tuple[str, float] | None:
        lock = self.store.query_one("SELECT locked_until FROM login_lockout WHERE id = 1")
        if lock["locked_until"] and lock["locked_until"] > at:
            return "global_locked", lock["locked_until"]
        if named:
            own = self.store.query_one("SELECT locked_until FROM admin_logins WHERE admin_id = ?", (named,))
            if own is not None and own["locked_until"] and own["locked_until"] > at:
                return "locked", own["locked_until"]
        return None

    def _refused_locked(self, named: str | None, found: tuple[str, float]) -> LoginResult:
        reason, until = found
        with self.store.transaction() as conn:
            self.audit.write(conn, "login.failed", admin_id=named, reason=reason)
        return LoginResult(None, "locked", until)

    @staticmethod
    def still_permitted(conn, admin_id: str, login: str | None, permission: str) -> bool:
        """At the commit of what a login authorized: the administrator is still
        enabled, unexpired and holds the permission, and the login it signed in
        with has not been replaced or cleared since."""
        admin = conn.execute("SELECT * FROM admins WHERE id = ?", (admin_id,)).fetchone()
        row = conn.execute("SELECT passphrase_hash FROM admin_logins WHERE admin_id = ?", (admin_id,)).fetchone()
        if admin is None or row is None or login is None or not hmac.compare_digest(row["passphrase_hash"], login):
            return False
        return _usable(admin, datetime.now(timezone.utc)) and allowed(AdminIdentity(admin["id"], admin["role"]),
                                                                      permission)

    def _failed(self, conn, named, login, lock, at: float) -> LoginResult:
        window, failures = lock["window_started"], lock["failures"]
        if window is None or at - window > WINDOW_SECONDS:
            window, failures = at, 0
        failures += 1
        locked_until = at + LOCK_SECONDS if failures >= GLOBAL_FAILURES else None
        conn.execute("UPDATE login_lockout SET failures = ?, window_started = ?, locked_until = ? WHERE id = 1",
                     (0 if locked_until else failures, None if locked_until else window, locked_until))
        self.audit.write(conn, "login.failed", admin_id=named, reason="invalid")
        if locked_until:
            self.audit.write(conn, "login.locked", reason="global")
            return LoginResult(None, "locked", locked_until)
        if login is not None:
            own = login["failures"] + 1
            own_lock = at + LOCK_SECONDS if own >= ADMIN_FAILURES else None
            conn.execute("UPDATE admin_logins SET failures = ?, locked_until = ? WHERE admin_id = ?",
                         (0 if own_lock else own, own_lock, named))
            if own_lock:
                self.audit.write(conn, "login.locked", admin_id=named)
                return LoginResult(None, "locked", own_lock)
        return LoginResult(None, "invalid")
