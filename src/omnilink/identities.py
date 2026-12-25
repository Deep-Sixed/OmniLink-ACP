"""Agent identity records and the migration of today's principals (AC-M1, M1-B).

Design: docs/agent-identity-records.md. Records only: nothing in authorization reads
them yet, so they change no decision OmniLink makes.

- **Principals are never changed.** An association links a principal to its provider
  account, client registration and, optionally, a worker instance and a pinned agent
  profile revision. The associations are the crosswalk from today's principals.
- **Opaque IDs, never reused.** Every record gets a fresh random ID; rows are never
  deleted or replaced (triggers), and IDs/provenance are immutable.
- **Attested, not claimed.** A client registration is ``attested`` only with evidence
  (a 64-character lower-case SHA-256 hex digest of what the operator verified).
  Anything unverifiable gives a ``quarantined`` association, which later work keeps
  from autonomous dispatch.
- **Dry run first.** ``plan`` and ``plan_database`` report what ``apply`` would do
  and write nothing (including leaving a schema-10 database completely untouched).
  ``apply`` is idempotent: replaying an applied plan changes nothing and explicitly
  reports a replay rather than pretending mutations ran.
- **Rollback revokes; it never restores.** Rolling a run back revokes the
  associations it created while preserving any original quarantine reason, and
  retires/revokes unused provider accounts and client registrations created by that
  run. A revoked association stays revoked, and applying again creates new ones with
  new IDs.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .core.model import canonical_json
from .core.registry import now
from .core.store import LATEST, StoreError, _check_permissions

PLAN_VERSION = 1
_KEY = re.compile(r"[a-z][a-z0-9-]{0,63}")
_OPAQUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TEXT = re.compile(r"[^\x00-\x1f\x7f]{1,128}")

# Bounded allowlist of revocation reason codes so free-form text or sensitive
# evidence digests can never enter audit logs or identity listings.
REVOKE_REASONS = frozenset({
    "operator_revoked",
    "token_leaked",
    "account_retired",
    "account_revoked",
    "client_revoked",
    "attestation_invalidated",
    "principal_disabled",
    "principal_expired",
    "policy_violation",
    "superseded",
    "migration_rolled_back",
})


class IdentityError(ValueError):
    pass


@dataclass(frozen=True)
class Plan:
    """An operator's mapping of today's principals, parsed and checked."""
    accounts: dict[str, dict[str, str]]
    clients: dict[str, dict[str, str | None]]
    principals: dict[str, dict[str, str]]
    sha256: str


@dataclass
class Decision:
    principal_id: str
    action: str                      # associate | quarantine | skip
    reason: str | None = None
    account: str | None = None
    client: str | None = None


@dataclass
class Report:
    principals_total: int
    decisions: list[Decision] = field(default_factory=list)
    replayed: bool = False
    recorded_counts: dict[str, int] | None = None
    outstanding: list[Decision] = field(default_factory=list)

    def count(self, action: str) -> int:
        return sum(1 for d in self.decisions if d.action == action)

    def counts(self) -> dict[str, int]:
        if self.replayed:
            return {"principals": self.principals_total, "associate": 0,
                    "quarantine": 0, "skip": self.principals_total}
        return {"principals": self.principals_total, "associate": self.count("associate"),
                "quarantine": self.count("quarantine"), "skip": self.count("skip")}


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise IdentityError(f"duplicate key in plan: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise IdentityError(f"non-standard JSON constant in plan: {token}")


def _object(value: Any, where: str, allowed: set[str], required: set[str]) -> dict:
    if not isinstance(value, dict):
        raise IdentityError(f"{where} must be an object")
    unknown = set(value) - allowed
    if unknown:
        raise IdentityError(f"{where} has unknown fields: {sorted(unknown)}")
    missing = required - set(value)
    if missing:
        raise IdentityError(f"{where} lacks: {sorted(missing)}")
    return value


def _keyed(value: Any, where: str) -> dict:
    if not isinstance(value, dict):
        raise IdentityError(f"{where} must be an object")
    for key in value:
        if not isinstance(key, str) or not _KEY.fullmatch(key):
            raise IdentityError(f"{where}: {key!r} is not a valid key")
    return value


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _TEXT.fullmatch(value):
        raise IdentityError(f"{where} must be one line of 1 to 128 characters")
    return value


def _ref_key(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _KEY.fullmatch(value):
        raise IdentityError(f"{where} must be a lower-case key string")
    return value


def parse_plan(text: str) -> Plan:
    """Parse and check a plan. Duplicate keys, non-standard JSON constants,
    unknown fields, and invalid reference types are refused."""
    try:
        data = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise IdentityError(f"the plan is not JSON: {exc.msg}") from None
    _object(data, "plan", {"plan_version", "accounts", "clients", "principals"},
            {"plan_version", "accounts", "clients", "principals"})
    if data["plan_version"] != PLAN_VERSION or isinstance(data["plan_version"], bool):
        raise IdentityError(f"plan_version must be {PLAN_VERSION}")
    accounts = {}
    for key, value in _keyed(data["accounts"], "accounts").items():
        entry = _object(value, f"accounts.{key}", {"provider", "display_name"}, {"provider", "display_name"})
        provider = entry["provider"]
        if not isinstance(provider, str) or not _KEY.fullmatch(provider):
            raise IdentityError(f"accounts.{key}.provider must be a lower-case name")
        accounts[key] = {"provider": provider,
                         "display_name": _text(entry["display_name"], f"accounts.{key}.display_name")}
    clients: dict[str, dict[str, str | None]] = {}
    for key, value in _keyed(data["clients"], "clients").items():
        entry = _object(value, f"clients.{key}", {"client_type", "evidence_sha256"},
                        {"client_type", "evidence_sha256"})
        client_type = entry["client_type"]
        if not isinstance(client_type, str) or not _KEY.fullmatch(client_type):
            raise IdentityError(f"clients.{key}.client_type must be a lower-case name")
        evidence = entry["evidence_sha256"]
        if evidence is not None and (not isinstance(evidence, str) or not _SHA256.fullmatch(evidence)):
            raise IdentityError(f"clients.{key}.evidence_sha256 must be 64 lower-case hex digits or null")
        clients[key] = {"client_type": client_type, "evidence_sha256": evidence}
    principals = {}
    for key, value in _keyed(data["principals"], "principals").items():
        entry = _object(value, f"principals.{key}", {"account", "client"}, {"account", "client"})
        account_ref = _ref_key(entry["account"], f"principals.{key}.account")
        client_ref = _ref_key(entry["client"], f"principals.{key}.client")
        if account_ref not in accounts:
            raise IdentityError(f"principals.{key}.account names no account in the plan")
        if client_ref not in clients:
            raise IdentityError(f"principals.{key}.client names no client in the plan")
        principals[key] = {"account": account_ref, "client": client_ref}
    digest = hashlib.sha256(canonical_json(data).encode()).hexdigest()
    return Plan(accounts, clients, principals, digest)


def _expired(expires_at: str | None, at: datetime) -> bool:
    if expires_at is None:
        return False
    try:
        return datetime.fromisoformat(expires_at) <= at
    except ValueError:
        return True                                           # unreadable: treat as expired


def _plan_rows(rows: list, current: set[str], the_plan: Plan) -> Report:
    known = {r["id"] for r in rows}
    stray = sorted(set(the_plan.principals) - known)
    if stray:
        raise IdentityError(f"the plan names principals that do not exist: {stray}")
    at = datetime.now(timezone.utc)
    report = Report(principals_total=len(rows))
    for row in rows:
        pid = row["id"]
        mapping = the_plan.principals.get(pid)
        decision = Decision(pid, "associate",
                            account=mapping["account"] if mapping else None,
                            client=mapping["client"] if mapping else None)
        if pid in current:
            decision.action, decision.reason = "skip", "already associated"
        elif mapping is None:
            decision.action, decision.reason = "quarantine", "no mapping in the plan"
        elif not row["enabled"]:
            decision.action, decision.reason = "quarantine", "principal is disabled"
        elif _expired(row["expires_at"], at):
            decision.action, decision.reason = "quarantine", "principal has expired"
        elif the_plan.clients[mapping["client"]]["evidence_sha256"] is None:
            decision.action, decision.reason = "quarantine", "client type is not attested"
        report.decisions.append(decision)
    return report


def _open_readonly(database: str | Path) -> tuple[sqlite3.Connection, int]:
    """Open an existing OmniLink database strictly read-only without migrating or creating backups."""
    path = Path(database)
    if not path.is_file():
        raise StoreError(f"database does not exist: {path}")
    _check_permissions(path)
    uri = f"file:{quote(str(path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, isolation_level=None)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > LATEST:
            raise StoreError(f"database schema {version} is newer than this OmniLink ({LATEST})")
        if version < 10:
            raise StoreError(f"database schema {version} is older than supported for identity planning (requires >= 10)")
        return conn, version
    except BaseException:
        conn.close()
        raise


def plan(store, the_plan: Plan) -> Report:
    """What ``apply`` would do against an open store. Writes nothing."""
    rows = store.query("SELECT id, enabled, expires_at FROM principals ORDER BY id")
    current = {r["principal_id"] for r in store.query(
        "SELECT principal_id FROM identity_associations WHERE state <> 'revoked'")}
    return _plan_rows(rows, current, the_plan)


def plan_database(database: str | Path, the_plan: Plan) -> Report:
    """Genuinely read-only dry run against a database file (schema 10 or 11).

    Never upgrades the schema, never creates backups, and never writes to the database.
    """
    conn, _ = _open_readonly(database)
    try:
        rows = conn.execute("SELECT id, enabled, expires_at FROM principals ORDER BY id").fetchall()
        has_assoc = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'identity_associations'"
        ).fetchone() is not None
        current = (
            {r["principal_id"] for r in conn.execute(
                "SELECT principal_id FROM identity_associations WHERE state <> 'revoked'"
            )}
            if has_assoc
            else set()
        )
        return _plan_rows(rows, current, the_plan)
    finally:
        conn.close()


def apply(store, audit, the_plan: Plan) -> tuple[str | None, Report]:
    """Apply a plan in one transaction. Returns the run ID (None when there was nothing
    to do) and the report. Replaying an already-applied plan writes nothing and returns
    a truthful replay report (with any post-run drift surfaced in ``report.outstanding``)."""
    with store.transaction() as conn:
        earlier = conn.execute(
            "SELECT id, counts FROM identity_migration_runs WHERE plan_sha256 = ? AND state = 'applied'",
            (the_plan.sha256,),
        ).fetchone()
        current_report = plan(store, the_plan)
        if earlier is not None:
            recorded = json.loads(earlier[1])
            outstanding = [d for d in current_report.decisions if d.action != "skip"]
            return earlier[0], Report(
                principals_total=current_report.principals_total,
                decisions=[],
                replayed=True,
                recorded_counts=recorded,
                outstanding=outstanding,
            )
        todo = [d for d in current_report.decisions if d.action != "skip"]
        if not todo:
            return None, current_report
        stamp = now()
        run = _new_id("run")
        conn.execute(
            "INSERT INTO identity_migration_runs (id, plan_sha256, state, counts, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?)",
            (run, the_plan.sha256, "applied", canonical_json(current_report.counts()), stamp, stamp),
        )
        accounts: dict[str, str] = {}
        clients: dict[str, str] = {}
        for decision in todo:
            account_id = client_id = None
            if decision.account is not None and decision.client is not None:
                if decision.account not in accounts:
                    spec = the_plan.accounts[decision.account]
                    accounts[decision.account] = _new_id("acct")
                    conn.execute(
                        "INSERT INTO provider_accounts (id, provider, display_name, state,"
                        " migration_run, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                        (accounts[decision.account], spec["provider"], spec["display_name"],
                         "active", run, stamp, stamp),
                    )
                if decision.client not in clients:
                    spec_c = the_plan.clients[decision.client]
                    evidence = spec_c["evidence_sha256"]
                    attestation = "attested" if evidence else "unverified"
                    clients[decision.client] = _new_id("client")
                    conn.execute(
                        "INSERT INTO client_registrations (id, client_type, attestation,"
                        " evidence_sha256, state, migration_run, created_at, updated_at)"
                        " VALUES (?,?,?,?,?,?,?,?)",
                        (clients[decision.client], spec_c["client_type"], attestation,
                         evidence, "active", run, stamp, stamp),
                    )
                account_id, client_id = accounts[decision.account], clients[decision.client]
            association = _new_id("assoc")
            state = "active" if decision.action == "associate" else "quarantined"
            conn.execute(
                "INSERT INTO identity_associations (id, principal_id, provider_account_id,"
                " client_registration_id, state, reason, migration_run, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (association, decision.principal_id, account_id, client_id, state, decision.reason,
                 run, stamp, stamp),
            )
            audit.write(conn, "identity.association", principal_id=decision.principal_id,
                        subject_kind="association", subject_id=association, state=state,
                        reason=decision.reason)
        audit.write(conn, "identity.migration", action="apply", subject_id=run, count=len(todo))
        after = conn.execute("SELECT COUNT(*) FROM principals").fetchone()[0]
        if after != current_report.principals_total:          # principals are never changed
            raise IdentityError("the principal count changed during the migration")
        return run, current_report


def rollback(store, audit, run: str) -> int:
    """Revoke every non-revoked association created by ``run`` (preserving any original
    quarantine reason) and retire/revoke unused accounts and client registrations created
    by ``run``. Returns how many associations were revoked. Nothing revoked is ever restored."""
    with store.transaction() as conn:
        row = conn.execute("SELECT state FROM identity_migration_runs WHERE id = ?", (run,)).fetchone()
        if row is None:
            raise IdentityError(f"no migration run {run!r}")
        if row[0] != "applied":
            raise IdentityError(f"run {run} is already rolled back")
        stamp = now()
        ids = [r[0] for r in conn.execute(
            "SELECT id FROM identity_associations WHERE migration_run = ? AND state <> 'revoked'",
            (run,),
        )]
        for association in ids:
            conn.execute(
                "UPDATE identity_associations"
                " SET state = 'revoked', reason = COALESCE(reason, 'migration_rolled_back'),"
                "     revoked_reason = 'migration_rolled_back', updated_at = ?"
                " WHERE id = ?",
                (stamp, association),
            )
            audit.write(conn, "identity.association", subject_kind="association",
                        subject_id=association, state="revoked", reason="migration_rolled_back")
        # Retire/revoke accounts and client registrations created by this run when no
        # active association (or active worker) still depends on them.
        unused_accounts = [r[0] for r in conn.execute(
            "SELECT id FROM provider_accounts"
            " WHERE migration_run = ? AND state = 'active'"
            "   AND NOT EXISTS (SELECT 1 FROM identity_associations"
            "                   WHERE provider_account_id = provider_accounts.id AND state = 'active')",
            (run,),
        )]
        for acct_id in unused_accounts:
            conn.execute(
                "UPDATE provider_accounts SET state = 'retired', updated_at = ? WHERE id = ?",
                (stamp, acct_id),
            )
            audit.write(conn, "identity.account", subject_kind="provider_account",
                        subject_id=acct_id, state="retired", reason="migration_rolled_back")
        unused_clients = [r[0] for r in conn.execute(
            "SELECT id FROM client_registrations"
            " WHERE migration_run = ? AND state = 'active'"
            "   AND NOT EXISTS (SELECT 1 FROM identity_associations"
            "                   WHERE client_registration_id = client_registrations.id AND state = 'active')"
            "   AND NOT EXISTS (SELECT 1 FROM worker_instances"
            "                   WHERE client_registration_id = client_registrations.id AND state = 'active')",
            (run,),
        )]
        for client_id in unused_clients:
            conn.execute(
                "UPDATE client_registrations SET state = 'revoked', updated_at = ? WHERE id = ?",
                (stamp, client_id),
            )
            audit.write(conn, "identity.client", subject_kind="client_registration",
                        subject_id=client_id, state="revoked", reason="migration_rolled_back")
        conn.execute(
            "UPDATE identity_migration_runs SET state = 'rolled_back', updated_at = ? WHERE id = ?",
            (stamp, run),
        )
        audit.write(conn, "identity.migration", action="rollback", subject_id=run, count=len(ids))
        return len(ids)


def revoke(store, audit, association: str, reason: str) -> None:
    """Revoke one association using an allowlisted reason code. Final."""
    if not isinstance(reason, str) or reason not in REVOKE_REASONS:
        allowed = ", ".join(sorted(REVOKE_REASONS))
        raise IdentityError(f"reason must be one of the allowed codes: {allowed}")
    with store.transaction() as conn:
        row = conn.execute("SELECT state FROM identity_associations WHERE id = ?", (association,)).fetchone()
        if row is None:
            raise IdentityError(f"no association {association!r}")
        if row[0] == "revoked":
            raise IdentityError(f"association {association} is already revoked")
        conn.execute(
            "UPDATE identity_associations"
            " SET state = 'revoked', reason = COALESCE(reason, ?), revoked_reason = ?, updated_at = ?"
            " WHERE id = ?",
            (reason, reason, now(), association),
        )
        audit.write(conn, "identity.association", subject_kind="association", subject_id=association,
                    state="revoked", reason=reason)


def add_profile_revision(store, audit, profile_id: str, definition: dict) -> int:
    """Record a new, immutable revision of an agent profile; returns its number."""
    if not isinstance(profile_id, str) or not _OPAQUE.fullmatch(profile_id):
        raise IdentityError("invalid profile id")
    if not isinstance(definition, dict) or not definition:
        raise IdentityError("a profile definition is a non-empty object")
    text = canonical_json(definition)
    if len(text) > 65536:
        raise IdentityError("the profile definition is too large")
    with store.transaction() as conn:
        latest = conn.execute("SELECT MAX(revision) FROM agent_profile_revisions WHERE profile_id = ?",
                              (profile_id,)).fetchone()[0] or 0
        revision = latest + 1
        conn.execute("INSERT INTO agent_profile_revisions (profile_id, revision, definition, definition_sha256,"
                     " created_at) VALUES (?,?,?,?,?)",
                     (profile_id, revision, text, hashlib.sha256(text.encode()).hexdigest(), now()))
        audit.write(conn, "identity.profile_revision", subject_kind="agent_profile", subject_id=profile_id,
                    to_revision=revision)
        return revision


def register_worker(store, audit, client_registration_id: str, host: str) -> str:
    """Record a worker instance of a registered client. A worker of an unverified
    client starts quarantined."""
    host = _text(host, "host")
    with store.transaction() as conn:
        row = conn.execute("SELECT attestation, state FROM client_registrations WHERE id = ?",
                           (client_registration_id,)).fetchone()
        if row is None or row[1] != "active":
            raise IdentityError(f"no active client registration {client_registration_id!r}")
        state, reason = ("active", None) if row[0] == "attested" else ("quarantined", "client type is not attested")
        worker = _new_id("worker")
        stamp = now()
        conn.execute("INSERT INTO worker_instances (id, client_registration_id, host, state, reason, created_at,"
                     " updated_at) VALUES (?,?,?,?,?,?,?)",
                     (worker, client_registration_id, host, state, reason, stamp, stamp))
        audit.write(conn, "identity.worker", subject_kind="worker", subject_id=worker, state=state, reason=reason)
        return worker


_ASSOCIATIONS_SQL = (
    "SELECT a.id, a.principal_id, a.state, a.reason, a.revoked_reason, a.migration_run,"
    " p.provider, p.display_name, c.client_type, c.attestation, a.profile_id, a.profile_revision"
    " FROM identity_associations a"
    " LEFT JOIN provider_accounts p ON p.id = a.provider_account_id"
    " LEFT JOIN client_registrations c ON c.id = a.client_registration_id"
    " ORDER BY a.principal_id, a.created_at"
)


def associations(store) -> list[dict]:
    """Every association with its records' presentation fields (never evidence)."""
    return [dict(r) for r in store.query(_ASSOCIATIONS_SQL)]


def associations_database(database: str | Path) -> list[dict]:
    """Read-only listing of associations from a database file without migrating it."""
    conn, _ = _open_readonly(database)
    try:
        has_assoc = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'identity_associations'"
        ).fetchone() is not None
        if not has_assoc:
            return []
        return [dict(r) for r in conn.execute(_ASSOCIATIONS_SQL).fetchall()]
    finally:
        conn.close()


__all__ = [
    "PLAN_VERSION",
    "REVOKE_REASONS",
    "Decision",
    "IdentityError",
    "Plan",
    "Report",
    "add_profile_revision",
    "apply",
    "associations",
    "associations_database",
    "parse_plan",
    "plan",
    "plan_database",
    "register_worker",
    "revoke",
    "rollback",
]
