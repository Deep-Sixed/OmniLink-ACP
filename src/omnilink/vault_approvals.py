"""OmniLink Vault, phase 5c.4: operations held for the owner's approval.

A grant whose ``approval`` is ``writes`` (or ``reads``) holds the operations under it.
A held operation is recorded once, in the database (``vault_held``), so it survives a
restart. The owner approves it "exactly as shown" (its review token) or denies it. The
same principal then repeats the same operation and it is released once. Every other
check (identity, suspension, the kill switch, the grant, the limit, the backend) still
applies at release, and the backend is asked whether it answers just before it, so an
outage leaves the approval for a retry. A release is final: if the backend fails after
it, whether the operation ran may be unknown, so it is not given back.

Never a value here. A write is bound to ``value_mac``: an HMAC-SHA256 of its value under
a key in OmniLink's own 0600 file beside the database. The MAC is never shown, returned
or audited, and without that file it reveals nothing about the value.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import stat
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

TTL = timedelta(hours=24)
MAX_PENDING_PER_PRINCIPAL = 20
MAX_PENDING = 200
OPERATIONS = ("read", "list", "write", "delete")
DECISIONS = ("approve", "deny")
KEY_NAME = "vault-approvals.key"
_REVIEW_VERSION = "omnilink-vault-approval-v2"         # v2: the route is part of what is approved


class ApprovalError(ValueError):
    """A decision refused; the message says why (never a value)."""


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def review_token(row: Any) -> str:
    """What the owner approves: the entry exactly as shown. Not the MAC."""
    payload = json.dumps([_REVIEW_VERSION, row["id"], row["principal_id"], row["operation"], row["target"],
                          row["cas"], row["route"], row["created_at"], row["expires_at"]], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def view(row: Any) -> dict:
    """An entry as the dashboard and the offline command show it: never a value or MAC."""
    return {"id": row["id"], "kind": "vault_operation", "principal": row["principal_id"],
            "operation": row["operation"], "target": row["target"], "cas": row["cas"],
            "binds_value": row["value_mac"] is not None, "interface": row["interface"], "route": row["route"],
            "state": row["state"], "created_at": row["created_at"], "expires_at": row["expires_at"],
            "review": review_token(row)}


#: A temporary key file older than this was left by an interrupted start and is removed.
STALE_KEY_SECONDS = 600


class Approvals:
    """The held-operation queue of one database."""

    def __init__(self, store: Any, audit: Any, *, wall: Callable[[], float] = time.time):
        self.store, self.audit = store, audit
        self._wall = wall
        self._key: bytes | None = None

    # -- the MAC key ------------------------------------------------------------------------------------------

    def _key_path(self) -> Path:
        from .principal_credentials import SecretFiles
        return SecretFiles(self.store.path)._ready() / KEY_NAME

    def _load_key(self) -> bytes:
        """This database's MAC key: 32 random bytes in a 0600 file of this user, made once.

        The key is never in a database backup (a backup copies only the active credentials
        and delegation tokens beside it, and the key with a stored MAC would allow guessing a value offline). So a database
        restored to a new path, or one whose key file was lost, gets a new key here, and
        every write still pending or approved was bound under the old one and can never
        match: those entries are expired, with an audit record, so the queue shows the
        truth. The principal submits the write again and the owner approves it again.

        Crash-safe by order. The new key is written to a temporary file; the old entries
        are expired in one committed transaction; only then is the key published under
        its name, atomically (``link`` fails if a key is already there). So the key file
        exists only once every live write bound to another key has been expired: a crash
        before the publication leaves no key, and the next start repeats the step (the
        expiry is idempotent); entries are only ever bound to a published key. Two
        processes making a key at once both expire, one publishes, the other loads it."""
        if self._key is not None:
            return self._key
        path = self._key_path()
        if not os.path.lexists(path):
            self._publish_key(path)
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd) as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 \
                    or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                raise ApprovalError("the approval key file must be 0600 and this user's")
            text = handle.read(65).strip()
        if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
            raise ApprovalError("the approval key file is not usable")
        self._key = bytes.fromhex(text)
        return self._key

    def _publish_key(self, path: Path) -> None:
        for stale in path.parent.glob(f".{KEY_NAME}.*"):     # left by an interrupted start
            with contextlib.suppress(OSError):
                if time.time() - stale.lstat().st_mtime > STALE_KEY_SECONDS:  # never one in use
                    stale.unlink()
        temporary = path.with_name(f".{KEY_NAME}.{secrets.token_hex(8)}")
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(secrets.token_hex(32))
                handle.flush()
                os.fsync(handle.fileno())
            self._expire_unbound(path)                        # committed before the key exists
            try:
                os.link(temporary, path)
            except FileExistsError:
                pass                                          # another process published first
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            with contextlib.suppress(OSError):
                temporary.unlink()

    def mac(self, value: str) -> str:
        return hmac.new(self._load_key(), value.encode("utf-8"), hashlib.sha256).hexdigest()

    def _expire_unbound(self, path: Path) -> None:
        """No key is published yet: expire every live write bound to a MAC (all were bound
        under a previous key). Idempotent; each entry is expired and audited once.

        Checked again inside the write transaction (BEGIN IMMEDIATE): if another process
        has published a key meanwhile, entries may already be bound to it, so nothing is
        expired. An entry bound to a published key is inserted only after that key exists,
        and never while this transaction holds the write lock."""
        stamp = _iso(self._now())
        with self.store.transaction() as conn:
            if os.path.lexists(path):
                return
            rows = conn.execute("SELECT id, principal_id, operation, target FROM vault_held"
                                " WHERE state IN ('pending', 'approved') AND value_mac IS NOT NULL").fetchall()
            for row in rows:
                conn.execute("UPDATE vault_held SET state = 'expired', updated_at = ? WHERE id = ?",
                             (stamp, row["id"]))
                if self.audit is not None:
                    self.audit.write(conn, "vault.approval_decided", principal_id=row["principal_id"],
                                     operation=row["operation"], vault_path=row["target"],
                                     vault_reason="key_replaced", vault_approval=row["id"])

    def _settle_key(self) -> None:
        """Before the queue is shown or decided: if live writes are bound to a MAC, make
        sure this database's key exists (a missing one expires them, as above), so the
        owner is never asked to approve a write that can no longer be released."""
        if self._key is None and self.store.query_one(
                "SELECT 1 FROM vault_held WHERE state IN ('pending', 'approved') AND value_mac IS NOT NULL LIMIT 1"):
            self._load_key()

    # -- the queue --------------------------------------------------------------------------------------------

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self._wall(), timezone.utc)

    def _expire(self, conn) -> None:
        stamp = _iso(self._now())
        conn.execute("UPDATE vault_held SET state = 'expired', updated_at = ? WHERE state IN ('pending', 'approved')"
                     " AND expires_at <= ?", (stamp, stamp))

    @staticmethod
    def _match(cas: int | None, mac: str | None, route: str) -> tuple[str, tuple]:
        return " AND cas IS ? AND value_mac IS ? AND route = ?", (cas, mac, route)

    def approved(self, principal: str, operation: str, target: str, *, route: str, cas: int | None = None,
                 mac: str | None = None) -> str | None:
        """The id of an approved, unexpired entry for exactly this operation on this route,
        or None. One principal can come by both routes: what the owner approved for a
        local agent is never released to a cloud agent, or the other way round."""
        where, params = self._match(cas, mac, route)
        row = self.store.query_one(
            "SELECT id FROM vault_held WHERE state = 'approved' AND principal_id = ? AND operation = ? AND target = ?"
            + where + " AND expires_at > ? ORDER BY created_at LIMIT 1",
            (principal, operation, target, *params, _iso(self._now())))
        return row["id"] if row else None

    def hold(self, principal: str, operation: str, target: str, *, cas: int | None = None, mac: str | None = None,
             interface: str, route: str) -> str | None:
        """Record this operation for the owner (once while pending). None when the queue
        is full for this principal or in all: the operation is still refused."""
        if operation not in OPERATIONS:
            raise ValueError("unknown operation")
        where, params = self._match(cas, mac, route)
        with self.store.transaction() as conn:
            self._expire(conn)
            found = conn.execute(
                "SELECT id FROM vault_held WHERE state = 'pending' AND principal_id = ? AND operation = ?"
                " AND target = ?" + where, (principal, operation, target, *params)).fetchone()
            if found is not None:
                return found["id"]
            mine = conn.execute("SELECT COUNT(*) AS n FROM vault_held WHERE state = 'pending' AND principal_id = ?",
                                (principal,)).fetchone()["n"]
            total = conn.execute("SELECT COUNT(*) AS n FROM vault_held WHERE state = 'pending'").fetchone()["n"]
            if mine >= MAX_PENDING_PER_PRINCIPAL or total >= MAX_PENDING:
                self.audit.write(conn, "vault.operation_held", principal_id=principal, operation=operation,
                                 vault_path=target, vault_reason="not_held", vault_interface=interface)
                return None
            now = self._now()
            entry = secrets.token_hex(12)
            conn.execute(
                "INSERT INTO vault_held (id, principal_id, operation, target, cas, value_mac, interface, route, state,"
                " created_at, expires_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
                (entry, principal, operation, target, cas, mac, interface, route, _iso(now), _iso(now + TTL),
                 _iso(now)))
            self.audit.write(conn, "vault.operation_held", principal_id=principal, operation=operation,
                             vault_path=target, vault_reason="held", vault_approval=entry, vault_interface=interface)
            return entry

    def release(self, entries: list[str]) -> bool:
        """Release approved entries once, all or none: each must still be approved and
        unexpired. Two concurrent releases of one entry: one wins."""
        if not entries:
            return True
        try:
            with self.store.transaction() as conn:
                # Read once the write lock is held: waiting for it can cross the expiry.
                stamp = _iso(self._now())
                for entry in entries:
                    done = conn.execute("UPDATE vault_held SET state = 'released', updated_at = ? WHERE id = ?"
                                        " AND state = 'approved' AND expires_at > ?", (stamp, entry, stamp))
                    if done.rowcount != 1:
                        raise _NotReleased
        except _NotReleased:
            return False
        return True

    def pending(self) -> list[dict]:
        self._settle_key()
        with self.store.transaction() as conn:
            self._expire(conn)
        return [view(r) for r in self.store.query(
            "SELECT * FROM vault_held WHERE state = 'pending' ORDER BY created_at, id")]

    def pending_counts(self) -> dict[str, int]:
        stamp = _iso(self._now())
        return {r["principal_id"]: r["n"] for r in self.store.query(
            "SELECT principal_id, COUNT(*) AS n FROM vault_held WHERE state = 'pending' AND expires_at > ?"
            " GROUP BY principal_id", (stamp,))}

    def decide(self, entry: object, decision: object, review: object, *, admin_id: str,
               authorize: Callable[[Any], None] | None = None) -> dict:
        """Approve (only with the entry's current review token) or deny one pending
        entry, in one transaction with its audit record (and ``authorize``, the
        management API's check of the administrator, first)."""
        if not isinstance(entry, str) or len(entry) != 24 or decision not in DECISIONS:
            raise ApprovalError("give a held operation's id and approve or deny")
        self._settle_key()
        with self.store.transaction() as conn:
            if authorize is not None:
                authorize(conn)
            self._expire(conn)
            row = conn.execute("SELECT * FROM vault_held WHERE id = ?", (entry,)).fetchone()
            if row is None or row["state"] != "pending":
                raise ApprovalError("no pending held operation with this id (it may have expired)")
            if decision == "approve" and (not isinstance(review, str)
                                          or not hmac.compare_digest(review, review_token(row))):
                raise ApprovalError("the review token does not match this held operation")
            state = "approved" if decision == "approve" else "denied"
            conn.execute("UPDATE vault_held SET state = ?, decided_by = ?, updated_at = ? WHERE id = ?",
                         (state, admin_id, _iso(self._now()), entry))
            self.audit.write(conn, "vault.approval_decided", principal_id=row["principal_id"], admin_id=admin_id,
                             operation=row["operation"], vault_path=row["target"], vault_reason=state,
                             vault_approval=entry)
            done = dict(row) | {"state": state}
        return view(done)


class _NotReleased(Exception):
    pass
