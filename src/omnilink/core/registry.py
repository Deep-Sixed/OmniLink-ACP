"""Registry: upstreams, catalogue snapshots, principals, groups and grants.

Every mutating method runs in a single store transaction that reads the current
state, applies the change, bumps the policy revision, applies any grant
suspensions the change causes (architecture invariant 1) and writes the audit
events. Nothing is edited in place: a catalogue refresh creates a new snapshot.

A catalogue snapshot is current only for the upstream revision it was discovered
against: a material upstream change retires it, and a refresh must name the
upstream revision its discovery ran against. Allows are created and re-approved
only against the exact ``Binding`` an administrator reviewed.
"""
from __future__ import annotations

import hashlib
import json
import hmac
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable

from ..capabilities import NAMESPACE, CapabilityError, capability_id, parse_capability
from ..identifiers import PRINCIPAL_ID, SHA256_HEX, valid_display_name
from .audit import AuditLog, now
from .model import Binding, Capability, CapabilityDescriptor, Grant, Upstream, canonical_json
from .store import Store

_UNCHANGED: Any = object()
# Capabilities in an active upstream's current snapshot, and only while that snapshot
# was discovered against the upstream's current ID and revision.
CURRENT_CAPABILITIES = (
    "SELECT c.*, u.revision AS upstream_revision FROM capabilities c"
    " JOIN upstreams u ON c.snapshot_id = u.current_snapshot_id"
    " JOIN catalogue_snapshots s ON s.id = c.snapshot_id"
    " WHERE u.state = 'active' AND s.upstream_id = u.id AND s.upstream_revision = u.revision")
_CURRENT_CAPABILITY = CURRENT_CAPABILITIES + " AND c.capability_id = ?"


def agent_catalogue(conn, upstream_id: str) -> tuple[int, str, frozenset[str]] | None:
    """An A2A agent's current catalogue as one reviewable unit: its snapshot, a
    revision over every skill's capability ID, revision and activation, and the union
    of the skills' required scopes. None if the agent has no current catalogue."""
    rows = conn.execute(CURRENT_CAPABILITIES + " AND u.id = ? ORDER BY c.capability_id", (upstream_id,)).fetchall()
    if not rows:
        return None
    material = canonical_json([[r["capability_id"], r["revision"], r["activation"]] for r in rows])
    scopes = frozenset(s for r in rows for s in json.loads(r["required_scopes"]))
    return rows[0]["snapshot_id"], hashlib.sha256(material.encode()).hexdigest(), scopes



def _audit_unsandboxed(audit, conn, upstream_id: str, revision: int, destination: dict) -> None:
    """A stdio upstream the operator runs outside the sandbox (``sandbox: false``,
    5c-3a) is recorded, in the same transaction as its registration or change."""
    if destination.get("transport") == "stdio" and destination.get("sandbox") is False:
        audit.write(conn, "upstream.unsandboxed", upstream_id=upstream_id, policy_revision=revision,
                    reason="sandbox: false (the operator's opt-out)")

class RegistryError(ValueError):
    pass


def _upstream(row: sqlite3.Row) -> Upstream:
    return Upstream(row["id"], row["namespace"], row["protocol"], json.loads(row["destination"]),
                    row["credential_ref"], json.loads(row["flags"]), bool(row["enabled"]),
                    row["state"], row["revision"], row["current_snapshot_id"])


def _capability(row: sqlite3.Row) -> Capability:
    return Capability(row["capability_id"], row["upstream_id"], row["name"], row["revision"],
                      row["description"], json.loads(row["input_schema"]),
                      json.loads(row["output_schema"]) if row["output_schema"] else None,
                      json.loads(row["annotations"]), tuple(json.loads(row["required_scopes"])))


def _grant(row: sqlite3.Row) -> Grant:
    return Grant(row["id"], row["subject_kind"], row["subject_id"], row["effect"],
                 row["target_kind"], row["target"], row["upstream_id"], row["upstream_revision"],
                 row["capability_revision"], tuple(json.loads(row["scopes"])), row["state"],
                 row["suspended_reason"])


def _insert(conn: sqlite3.Connection, conflict: str, sql: str, params: tuple) -> None:
    """Run one INSERT, reporting only its own constraint violation as ``conflict``.
    Any other failure in the transaction (an audit write, say) propagates unchanged."""
    try:
        conn.execute(sql, params)
    except sqlite3.IntegrityError as exc:
        raise RegistryError(conflict) from exc


def _check_protocol(protocol: str, namespace: str) -> None:
    try:
        capability_id(protocol, namespace, "probe")
    except CapabilityError as exc:
        raise RegistryError("invalid protocol") from exc


class Registry:
    def __init__(self, store: Store):
        self.store = store
        self.audit = AuditLog(store)

    # -- internals --------------------------------------------------------------

    @staticmethod
    def _bump(conn: sqlite3.Connection) -> int:
        conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")
        return conn.execute("SELECT revision FROM policy_state WHERE id = 1").fetchone()[0]

    def _suspend(self, conn, where: str, params: tuple, reason: str, revision: int) -> int:
        rows = conn.execute(
            "SELECT id, upstream_id, target FROM grants"
            f" WHERE effect = 'allow' AND state = 'active' AND {where}", params).fetchall()
        for row in rows:
            conn.execute("UPDATE grants SET state = 'suspended', suspended_reason = ?, updated_at = ? WHERE id = ?",
                         (reason, now(), row["id"]))
            self.audit.write(conn, "grant.suspended", grant_id=row["id"], upstream_id=row["upstream_id"],
                             policy_revision=revision, reason=reason, target=row["target"])
        return len(rows)

    @staticmethod
    def _active_upstream(conn, namespace: str) -> Upstream | None:
        row = conn.execute("SELECT * FROM upstreams WHERE namespace = ? AND state = 'active'",
                           (namespace,)).fetchone()
        return _upstream(row) if row else None

    @staticmethod
    def _upstream_by_id(conn, upstream_id: str) -> Upstream:
        row = conn.execute("SELECT * FROM upstreams WHERE id = ?", (upstream_id,)).fetchone()
        if row is None:
            raise RegistryError("unknown upstream")
        return _upstream(row)

    def _binding(self, conn, target_kind: str, target: str) -> Binding:
        """The current binding for an allow target."""
        if target_kind in ("upstream", "agent"):
            upstream = self._active_upstream(conn, target)
            if upstream is None:
                raise RegistryError("no active upstream with that namespace")
            if target_kind == "upstream":
                return Binding(upstream.id, upstream.revision)
            if upstream.protocol != "a2a":
                raise RegistryError("agent-level grants apply only to A2A upstreams")
            catalogue = agent_catalogue(conn, upstream.id)
            if catalogue is None:
                raise RegistryError("the agent has no current catalogue to review")
            return Binding(upstream.id, upstream.revision, catalogue[0], catalogue[1])
        try:
            _, namespace, _ = parse_capability(target)
        except CapabilityError as exc:
            raise RegistryError(str(exc)) from exc
        upstream = self._active_upstream(conn, namespace)
        if upstream is None:
            raise RegistryError("no active upstream with that namespace")
        row = conn.execute(_CURRENT_CAPABILITY, (target,)).fetchone()
        if row is None or row["upstream_id"] != upstream.id:
            raise RegistryError("capability is not in the upstream's current catalogue")
        return Binding(upstream.id, upstream.revision, row["snapshot_id"], row["revision"], row["activation"])

    def _expect(self, conn, target_kind: str, target: str, expect: Binding | None) -> Binding:
        if not isinstance(expect, Binding):
            raise RegistryError("an allow needs the binding that was reviewed (see binding_for)")
        current = self._binding(conn, target_kind, target)
        # The snapshot ID may differ (an unchanged refresh); authority may not.
        if current.authority() != expect.authority():
            raise RegistryError("the target changed since it was reviewed; review it again")
        return current

    # -- reads ------------------------------------------------------------------

    def binding_for(self, target_kind: str, target: str) -> Binding:
        """What an allow for this target would be bound to now. Show it to the
        administrator and pass it back to ``grant`` or ``approve`` unchanged."""
        with self.store.snapshot() as conn:
            return self._binding(conn, target_kind, target)

    def policy_revision(self) -> int:
        return self.store.query_one("SELECT revision FROM policy_state WHERE id = 1")[0]

    def get_upstream(self, upstream_id: str) -> Upstream:
        row = self.store.query_one("SELECT * FROM upstreams WHERE id = ?", (upstream_id,))
        if row is None:
            raise RegistryError("unknown upstream")
        return _upstream(row)

    def active_upstream(self, namespace: str) -> Upstream | None:
        row = self.store.query_one("SELECT * FROM upstreams WHERE namespace = ? AND state = 'active'",
                                   (namespace,))
        return _upstream(row) if row else None

    def current_capabilities(self, upstream_id: str) -> list[Capability]:
        return [_capability(r) for r in self.store.query(
            CURRENT_CAPABILITIES + " AND u.id = ? ORDER BY c.name", (upstream_id,))]

    def current_capability(self, cap_id: str) -> Capability | None:
        row = self.store.query_one(_CURRENT_CAPABILITY, (cap_id,))
        return _capability(row) if row else None

    def all_current_capabilities(self) -> list[Capability]:
        return [_capability(r) for r in self.store.query(CURRENT_CAPABILITIES + " ORDER BY c.capability_id")]

    def principal_active(self, principal_id: str) -> bool:
        from .connector_gate import dedicated_connector_blocked
        with self.store.snapshot() as conn:
            row = conn.execute("SELECT enabled, expires_at FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if row is None or not row["enabled"]:
                return False
            if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
                return False
            return not dedicated_connector_blocked(conn, principal_id)

    def principal_for_token(self, token_sha256: str) -> tuple[str, datetime | None] | None:
        """The active principal holding this token hash, with its expiry, or None.
        A principal without a token hash (for example mid-rotation) never matches."""
        if not isinstance(token_sha256, str) or not SHA256_HEX.fullmatch(token_sha256):
            return None
        row = self.store.query_one("SELECT id, token_sha256 FROM principals WHERE token_sha256 = ?", (token_sha256,))
        if row is None or not hmac.compare_digest(row["token_sha256"], token_sha256):
            return None
        if not self.principal_active(row["id"]):
            return None
        expires = self.get_principal(row["id"])["expires_at"]
        return row["id"], datetime.fromisoformat(expires) if expires else None

    def token_refusal(self, token_sha256: str) -> tuple[str | None, str]:
        """Why a presented token hash is refused, for the audit: (the principal
        holding it, or None) and ``unknown``, ``disabled``, ``expired`` or ``inactive``.
        Called only after ``principal_for_token`` refused it."""
        if not isinstance(token_sha256, str) or not SHA256_HEX.fullmatch(token_sha256):
            return None, "unknown"
        row = self.store.query_one("SELECT id, token_sha256, enabled, expires_at FROM principals "
                                   "WHERE token_sha256 = ?", (token_sha256,))
        if row is None or not hmac.compare_digest(row["token_sha256"], token_sha256):
            return None, "unknown"
        if not row["enabled"]:
            return row["id"], "disabled"
        if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            return row["id"], "expired"
        return row["id"], "inactive"

    def groups_of(self, principal_id: str) -> list[str]:
        return [r["group_id"] for r in self.store.query(
            "SELECT group_id FROM group_members WHERE principal_id = ? ORDER BY group_id", (principal_id,))]

    def get_grant(self, grant_id: int) -> Grant:
        row = self.store.query_one("SELECT * FROM grants WHERE id = ?", (grant_id,))
        if row is None:
            raise RegistryError("unknown grant")
        return _grant(row)

    def grants_for(self, subjects: list[tuple[str, str]], state: str = "active") -> list[Grant]:
        if not subjects:
            return []
        clause = " OR ".join("(subject_kind = ? AND subject_id = ?)" for _ in subjects)
        params = tuple(value for pair in subjects for value in pair)
        return [_grant(r) for r in self.store.query(
            f"SELECT * FROM grants WHERE state = ? AND ({clause}) ORDER BY id", (state, *params))]

    # -- upstreams ----------------------------------------------------------------

    def register_upstream(self, namespace: str, protocol: str, destination: dict,
                          credential_ref: str | None = None, flags: dict | None = None) -> str:
        """Register an upstream. A namespace in active use is refused; reuse needs delete first."""
        if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
            raise RegistryError("invalid namespace")
        _check_protocol(protocol, namespace)
        upstream_id = str(uuid.uuid4())
        stamp = now()
        with self.store.transaction() as conn:
            _insert(conn, f"namespace {namespace!r} is already registered",
                    "INSERT INTO upstreams (id, namespace, protocol, destination, credential_ref, flags,"
                    " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                    (upstream_id, namespace, protocol, canonical_json(destination), credential_ref,
                     canonical_json(flags or {}), stamp, stamp))
            revision = self._bump(conn)
            self.audit.write(conn, "upstream.registered", upstream_id=upstream_id,
                             policy_revision=revision, namespace=namespace, protocol=protocol)
            _audit_unsandboxed(self.audit, conn, upstream_id, revision, destination)
        return upstream_id

    def update_upstream(self, upstream_id: str, *, destination: dict | None = None,
                        credential_ref: Any = _UNCHANGED, protocol: str | None = None,
                        flags: dict | None = None) -> int:
        """Apply a material change. The new upstream revision suspends every allow bound
        to it and retires the current catalogue, which was discovered from the old
        destination; nothing on this upstream is callable until it is refreshed."""
        with self.store.transaction() as conn:
            current = self._upstream_by_id(conn, upstream_id)
            if current.state != "active":
                raise RegistryError("upstream is deleted")
            changes: dict[str, Any] = {}
            if destination is not None and destination != current.destination:
                changes["destination"] = canonical_json(destination)
            if credential_ref is not _UNCHANGED and credential_ref != current.credential_ref:
                changes["credential_ref"] = credential_ref
            if protocol is not None and protocol != current.protocol:
                _check_protocol(protocol, current.namespace)
                changes["protocol"] = protocol
            if flags is not None and flags != current.flags:
                changes["flags"] = canonical_json(flags)
            if not changes:
                return current.revision
            sets = ", ".join(f"{column} = ?" for column in changes)
            conn.execute(f"UPDATE upstreams SET {sets}, revision = revision + 1, current_snapshot_id = NULL,"
                         " updated_at = ? WHERE id = ?",
                         (*changes.values(), now(), upstream_id))
            revision = self._bump(conn)
            self.audit.write(conn, "upstream.changed", upstream_id=upstream_id, policy_revision=revision,
                             from_revision=current.revision, to_revision=current.revision + 1,
                             fields=",".join(sorted(changes)))
            self._suspend(conn, "upstream_id = ?", (upstream_id,), "upstream_changed", revision)
            if "destination" in changes:
                _audit_unsandboxed(self.audit, conn, upstream_id, revision, destination)
            return current.revision + 1

    def narrow_upstream_flags(self, upstream_id: str, flags: dict, expected: dict, reason: str) -> bool:
        """Replace an upstream's flags with ones that approve **less** (5c-3a: a legacy
        ``allow_private: true`` narrowed to the addresses its host resolves to now),
        without a new upstream revision: nothing widens, so no grant needs to be
        suspended. Applies only if the flags are still ``expected``; audited; moves
        the policy revision so no cached view outlives it."""
        with self.store.transaction() as conn:
            current = self._upstream_by_id(conn, upstream_id)
            if current.state != "active" or current.flags != expected:
                return False
            conn.execute("UPDATE upstreams SET flags = ?, updated_at = ? WHERE id = ?",
                         (canonical_json(flags), now(), upstream_id))
            revision = self._bump(conn)
            self.audit.write(conn, "upstream.narrowed", upstream_id=upstream_id, policy_revision=revision,
                             reason=reason[:200], count=len(flags.get("allow_private", [])))
            return True

    def set_upstream_enabled(self, upstream_id: str, enabled: bool) -> None:
        """Enable or disable; not a material change, so grants are not suspended."""
        with self.store.transaction() as conn:
            if not conn.execute("UPDATE upstreams SET enabled = ?, updated_at = ? WHERE id = ? AND state = 'active'",
                                (int(enabled), now(), upstream_id)).rowcount:
                raise RegistryError("unknown or deleted upstream")
            revision = self._bump(conn)
            self.audit.write(conn, "upstream.enabled" if enabled else "upstream.disabled",
                             upstream_id=upstream_id, policy_revision=revision)

    def delete_upstream(self, upstream_id: str) -> None:
        """Delete an upstream; its allows are suspended and can never bind to a successor."""
        with self.store.transaction() as conn:
            if not conn.execute(
                    "UPDATE upstreams SET state = 'deleted', enabled = 0, updated_at = ? WHERE id = ? AND state = 'active'",
                    (now(), upstream_id)).rowcount:
                raise RegistryError("unknown or already deleted upstream")
            revision = self._bump(conn)
            self.audit.write(conn, "upstream.deleted", upstream_id=upstream_id, policy_revision=revision)
            self._suspend(conn, "upstream_id = ?", (upstream_id,), "upstream_deleted", revision)

    # -- catalogue ------------------------------------------------------------------

    def refresh_catalogue(self, upstream_id: str, descriptors: Iterable[CapabilityDescriptor], *,
                          upstream_revision: int) -> int:
        """Record a new catalogue snapshot and suspend allows whose capability changed or vanished.

        ``upstream_revision`` is the revision read before discovery started. If the
        upstream changed meanwhile, the discovered catalogue came from the old
        destination and is refused rather than relabelled as the new revision.
        """
        canonical = []
        for d in descriptors:
            try:
                canonical.append(d.canonical())
            except (ValueError, TypeError) as exc:
                raise RegistryError(f"invalid capability metadata: {exc}") from exc
        names = [c.name for c in canonical]
        if len(names) != len(set(names)):
            raise RegistryError("duplicate capability name in catalogue")
        with self.store.transaction() as conn:
            upstream = self._upstream_by_id(conn, upstream_id)
            if upstream.state != "active":
                raise RegistryError("upstream is deleted")
            if upstream.revision != upstream_revision:
                raise RegistryError("the upstream changed during discovery; discover again")
            built = []
            for c in canonical:
                try:
                    built.append((capability_id(upstream.protocol, upstream.namespace, c.name), c))
                except CapabilityError as exc:
                    raise RegistryError(f"invalid capability name: {exc}") from exc
            snapshot_id = conn.execute(
                "INSERT INTO catalogue_snapshots (upstream_id, upstream_revision, created_at) VALUES (?,?,?)",
                (upstream_id, upstream.revision, now())).lastrowid
            # A capability keeps its activation only if it was in the previous current
            # catalogue with the same revision; otherwise this snapshot activates it.
            previous = {r["capability_id"]: (r["revision"], r["activation"]) for r in conn.execute(
                CURRENT_CAPABILITIES + " AND u.id = ?", (upstream_id,))}
            old_agent = agent_catalogue(conn, upstream_id)
            activations = {}
            for cap_id, c in built:
                prior = previous.get(cap_id)
                activations[cap_id] = prior[1] if prior and prior[0] == c.revision else snapshot_id
                # Exactly the strings that were hashed are persisted.
                conn.execute(
                    "INSERT INTO capabilities (snapshot_id, upstream_id, capability_id, name, revision,"
                    " description, input_schema, output_schema, annotations, required_scopes, activation)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (snapshot_id, upstream_id, cap_id, c.name, c.revision, c.description,
                     c.input_schema, c.output_schema, c.annotations, c.required_scopes, activations[cap_id]))
            conn.execute("UPDATE upstreams SET current_snapshot_id = ?, updated_at = ? WHERE id = ?",
                         (snapshot_id, now(), upstream_id))
            revision = self._bump(conn)
            self.audit.write(conn, "catalogue.refreshed", upstream_id=upstream_id, policy_revision=revision,
                             snapshot_id=snapshot_id, count=len(built))
            current = {cap_id: (c.revision, activations[cap_id]) for cap_id, c in built}
            bound = conn.execute(
                "SELECT id, target, capability_revision, capability_activation FROM grants WHERE effect = 'allow'"
                " AND state = 'active' AND target_kind = 'capability' AND upstream_id = ?", (upstream_id,)).fetchall()
            for row in bound:
                # A removed capability's grants are suspended here and stay suspended if it
                # later reappears, even unchanged, until an administrator re-approves them.
                if row["target"] not in current:
                    self._suspend(conn, "id = ?", (row["id"],), "capability_removed", revision)
                elif current[row["target"]] != (row["capability_revision"], row["capability_activation"]):
                    self._suspend(conn, "id = ?", (row["id"],), "capability_changed", revision)
            # Agent-level grants are bound to the whole catalogue: any added, changed or
            # removed skill suspends them.
            new_agent = agent_catalogue(conn, upstream_id)
            if old_agent is None or new_agent is None or old_agent[1] != new_agent[1]:
                self._suspend(conn, "target_kind = 'agent' AND upstream_id = ?", (upstream_id,),
                              "catalogue_changed", revision)
            return snapshot_id

    # -- principals and groups ----------------------------------------------------------

    def add_principal(self, principal_id: str, token_sha256: str | None = None,
                      expires_at: datetime | None = None) -> None:
        if not isinstance(principal_id, str) or not PRINCIPAL_ID.fullmatch(principal_id):
            raise RegistryError("invalid principal id")
        if token_sha256 is not None and not SHA256_HEX.fullmatch(token_sha256):
            raise RegistryError("token_sha256 must be 64 lowercase hex digits")
        if expires_at is not None and expires_at.tzinfo is None:
            raise RegistryError("expires_at must include a timezone")
        with self.store.transaction() as conn:
            _insert(conn, "principal or token hash already exists",
                    "INSERT INTO principals (id, token_sha256, expires_at, created_at) VALUES (?,?,?,?)",
                    (principal_id, token_sha256, expires_at.isoformat() if expires_at else None, now()))
            revision = self._bump(conn)
            self.audit.write(conn, "principal.added", principal_id=principal_id, policy_revision=revision)

    def get_principal(self, principal_id: str) -> sqlite3.Row | None:
        return self.store.query_one("SELECT * FROM principals WHERE id = ?", (principal_id,))

    def principal_ids(self) -> list[str]:
        return [r[0] for r in self.store.query("SELECT id FROM principals ORDER BY id")]

    def update_principal(self, principal_id: str, *, token_sha256: Any = _UNCHANGED,
                         expires_at: Any = _UNCHANGED, profile: Any = _UNCHANGED) -> None:
        """Rotate a principal's token hash, change its expiry (None clears it) or its
        calling profile (5b)."""
        changes: dict[str, Any] = {}
        if profile is not _UNCHANGED:
            if profile not in ("full", "compact", "search"):
                raise RegistryError("profile must be full, compact or search")
            changes["profile"] = profile
        if token_sha256 is not _UNCHANGED:
            if token_sha256 is not None and not (isinstance(token_sha256, str) and SHA256_HEX.fullmatch(token_sha256)):
                raise RegistryError("token_sha256 must be 64 lowercase hex digits")
            changes["token_sha256"] = token_sha256
        if expires_at is not _UNCHANGED:
            if expires_at is not None and expires_at.tzinfo is None:
                raise RegistryError("expires_at must include a timezone")
            changes["expires_at"] = expires_at.isoformat() if expires_at else None
        if not changes:
            return
        sets = ", ".join(f"{column} = ?" for column in changes)
        with self.store.transaction() as conn:
            try:
                updated = conn.execute(f"UPDATE principals SET {sets} WHERE id = ?",
                                       (*changes.values(), principal_id)).rowcount
            except sqlite3.IntegrityError as exc:
                raise RegistryError("token hash already belongs to another principal") from exc
            if not updated:
                raise RegistryError("unknown principal")
            revision = self._bump(conn)
            self.audit.write(conn, "principal.updated", principal_id=principal_id, policy_revision=revision,
                             fields=",".join(sorted(changes)))

    def set_display_name(self, principal_id: str, display_name: str | None) -> None:
        """Set or (None) clear the label shown beside a principal's id. It is never an
        identity and changes no policy, so the policy revision does not move."""
        if display_name is not None and not valid_display_name(display_name):
            raise RegistryError("display_name must be 1 to 64 printable characters without surrounding spaces")
        with self.store.transaction() as conn:
            if not conn.execute("UPDATE principals SET display_name = ? WHERE id = ?",
                                (display_name, principal_id)).rowcount:
                raise RegistryError("unknown principal")
            self.audit.write(conn, "principal.updated", principal_id=principal_id, fields="display_name")

    def set_principal_enabled(self, principal_id: str, enabled: bool) -> None:
        with self.store.transaction() as conn:
            if not conn.execute("UPDATE principals SET enabled = ? WHERE id = ?",
                                (int(enabled), principal_id)).rowcount:
                raise RegistryError("unknown principal")
            revision = self._bump(conn)
            self.audit.write(conn, "principal.enabled" if enabled else "principal.disabled",
                             principal_id=principal_id, policy_revision=revision)

    def add_group(self, group_id: str) -> None:
        if not isinstance(group_id, str) or not PRINCIPAL_ID.fullmatch(group_id):
            raise RegistryError("invalid group id")
        with self.store.transaction() as conn:
            _insert(conn, "group already exists", "INSERT INTO groups (id, created_at) VALUES (?,?)",
                    (group_id, now()))
            revision = self._bump(conn)
            self.audit.write(conn, "group.added", policy_revision=revision,
                             subject_kind="group", subject_id=group_id)

    def set_membership(self, group_id: str, principal_id: str, member: bool) -> None:
        with self.store.transaction() as conn:
            if member:
                _insert(conn, "unknown group or principal",
                        "INSERT OR IGNORE INTO group_members (group_id, principal_id) VALUES (?,?)",
                        (group_id, principal_id))
            else:
                conn.execute("DELETE FROM group_members WHERE group_id = ? AND principal_id = ?",
                             (group_id, principal_id))
            revision = self._bump(conn)
            self.audit.write(conn, "group.member_added" if member else "group.member_removed",
                             principal_id=principal_id, policy_revision=revision,
                             subject_kind="group", subject_id=group_id)

    # -- grants ---------------------------------------------------------------------------

    def grant(self, subject_kind: str, subject_id: str, effect: str, target_kind: str, target: str,
              scopes: Iterable[str] = (), *, expect: Binding | None = None) -> int:
        """Create a grant.

        An allow must pass ``expect``, the binding the administrator reviewed
        (``binding_for``); if the target changed since, the grant is refused. A deny
        takes no binding: it applies to whatever is registered under the target.
        """
        if subject_kind not in ("principal", "group") or effect not in ("allow", "deny") \
                or target_kind not in ("upstream", "capability", "agent"):
            raise RegistryError("invalid grant kind")
        if target_kind in ("upstream", "agent") and not (isinstance(target, str) and NAMESPACE.fullmatch(target)):
            raise RegistryError("invalid namespace")
        if target_kind == "capability":
            try:
                parse_capability(target)
            except CapabilityError as exc:
                raise RegistryError(str(exc)) from exc
        scopes = sorted(set(scopes))
        table = "principals" if subject_kind == "principal" else "groups"
        stamp = now()
        with self.store.transaction() as conn:
            if conn.execute(f"SELECT 1 FROM {table} WHERE id = ?", (subject_id,)).fetchone() is None:
                raise RegistryError(f"unknown {subject_kind}")
            # Denies are not bound to an upstream: they survive deletion and replacement.
            if effect == "deny":
                if expect is not None:
                    raise RegistryError("a deny is not bound to a revision")
                binding = (None, None, None, None)
            else:
                b = self._expect(conn, target_kind, target, expect)
                binding = (b.upstream_id, b.upstream_revision, b.capability_revision, b.activation)
            grant_id = conn.execute(
                "INSERT INTO grants (subject_kind, subject_id, effect, target_kind, target, upstream_id,"
                " upstream_revision, capability_revision, capability_activation, scopes, state, created_at,"
                " updated_at) VALUES (?,?,?,?,?,?,?,?,?,?, 'active', ?, ?)",
                (subject_kind, subject_id, effect, target_kind, target, *binding,
                 canonical_json(scopes), stamp, stamp)).lastrowid
            revision = self._bump(conn)
            self.audit.write(conn, "grant.created", grant_id=grant_id, upstream_id=binding[0],
                             policy_revision=revision, subject_kind=subject_kind, subject_id=subject_id,
                             effect=effect, target_kind=target_kind, target=target)
            return grant_id

    def approve(self, grant_id: int, expect: Binding) -> None:
        """Re-bind a suspended allow to the binding the administrator reviewed.

        Refused if the target's authority changed since it was reviewed, including a
        removal and identical reappearance (a new activation)."""
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
            if row is None or row["effect"] != "allow" or row["state"] != "suspended":
                raise RegistryError("only suspended allows can be approved")
            b = self._expect(conn, row["target_kind"], row["target"], expect)
            conn.execute(
                "UPDATE grants SET state = 'active', suspended_reason = NULL, upstream_id = ?,"
                " upstream_revision = ?, capability_revision = ?, capability_activation = ?, updated_at = ?"
                " WHERE id = ?",
                (b.upstream_id, b.upstream_revision, b.capability_revision, b.activation, now(), grant_id))
            revision = self._bump(conn)
            self.audit.write(conn, "grant.approved", grant_id=grant_id, upstream_id=b.upstream_id,
                             policy_revision=revision, target=row["target"])

    def reject(self, grant_id: int) -> None:
        """Record that the new revision was not approved; the grant stays suspended."""
        with self.store.transaction() as conn:
            row = conn.execute("SELECT state, target FROM grants WHERE id = ?", (grant_id,)).fetchone()
            if row is None or row["state"] != "suspended":
                raise RegistryError("only suspended grants can be rejected")
            revision = self._bump(conn)
            self.audit.write(conn, "grant.rejected", grant_id=grant_id, policy_revision=revision,
                             target=row["target"])

    def revoke(self, grant_id: int) -> None:
        with self.store.transaction() as conn:
            if not conn.execute("UPDATE grants SET state = 'revoked', updated_at = ? WHERE id = ? AND state != 'revoked'",
                                (now(), grant_id)).rowcount:
                raise RegistryError("unknown or already revoked grant")
            revision = self._bump(conn)
            self.audit.write(conn, "grant.revoked", grant_id=grant_id, policy_revision=revision)
