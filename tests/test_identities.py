"""AC-M1 work package M1-B: agent identity records and the principal migration."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from omnilink import identities
from omnilink.core.registry import Registry
from omnilink.core.store import LATEST, MIGRATIONS, Store, _split_sql

EVIDENCE = "ab" * 32


@pytest.fixture
def env(tmp_path):
    store = Store(tmp_path / "omnilink.db")
    registry = Registry(store)
    for pid in ("claude-code", "codex", "antigravity", "legacy-bot"):
        registry.add_principal(pid)
    yield store, registry
    store.close()


def plan_text(**overrides):
    data = {
        "plan_version": 1,
        "accounts": {"claude-desktop": {"provider": "anthropic", "display_name": "Claude on Desktop"},
                     "codex-desktop": {"provider": "openai", "display_name": "Codex on Desktop"},
                     "agy-desktop": {"provider": "google", "display_name": "Antigravity on Desktop"}},
        "clients": {"claude-code": {"client_type": "claude-code", "evidence_sha256": EVIDENCE},
                    "codex": {"client_type": "codex", "evidence_sha256": EVIDENCE},
                    "antigravity": {"client_type": "antigravity", "evidence_sha256": None}},
        "principals": {"claude-code": {"account": "claude-desktop", "client": "claude-code"},
                       "codex": {"account": "codex-desktop", "client": "codex"},
                       "antigravity": {"account": "agy-desktop", "client": "antigravity"}},
    }
    data.update(overrides)
    return json.dumps(data)


def states(store):
    return {r["principal_id"]: (r["state"], r["reason"])
            for r in store.query("SELECT principal_id, state, reason FROM identity_associations"
                                 " WHERE state <> 'revoked'")}


def snapshot_principals(store):
    return [tuple(r) for r in store.query("SELECT * FROM principals ORDER BY id")]


def test_dry_run_reports_and_writes_nothing(env):
    store, _ = env
    before = store.query_one("SELECT COUNT(*) FROM audit_events")[0]
    report = identities.plan(store, identities.parse_plan(plan_text()))
    assert {d.principal_id: (d.action, d.reason) for d in report.decisions} == {
        "claude-code": ("associate", None),
        "codex": ("associate", None),
        "antigravity": ("quarantine", "client type is not attested"),
        "legacy-bot": ("quarantine", "no mapping in the plan"),
    }
    assert report.counts() == {"principals": 4, "associate": 2, "quarantine": 2, "skip": 0}
    assert store.query("SELECT * FROM identity_associations") == []
    assert store.query("SELECT * FROM provider_accounts") == []
    assert store.query_one("SELECT COUNT(*) FROM audit_events")[0] == before


def test_apply_maps_every_principal_and_changes_none(env):
    store, registry = env
    principals = snapshot_principals(store)
    run, report = identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    assert run and run.startswith("run-")
    assert snapshot_principals(store) == principals                 # principals untouched
    assert states(store) == {"claude-code": ("active", None), "codex": ("active", None),
                             "antigravity": ("quarantined", "client type is not attested"),
                             "legacy-bot": ("quarantined", "no mapping in the plan")}
    # Counts are preserved: one current association for each principal.
    assert len(states(store)) == report.principals_total == len(principals)
    attest = {r["client_type"]: (r["attestation"], r["evidence_sha256"])
              for r in store.query("SELECT * FROM client_registrations")}
    assert attest == {"claude-code": ("attested", EVIDENCE), "codex": ("attested", EVIDENCE),
                      "antigravity": ("unverified", None)}
    kinds = [r["kind"] for r in store.query("SELECT kind FROM audit_events WHERE kind LIKE 'identity.%'")]
    assert kinds.count("identity.association") == 4 and kinds.count("identity.migration") == 1


def test_apply_is_idempotent(env):
    store, registry = env
    the_plan = identities.parse_plan(plan_text())
    run, _ = identities.apply(store, registry.audit, the_plan)
    rows = store.query("SELECT * FROM identity_associations ORDER BY id")
    again, report = identities.apply(store, registry.audit, the_plan)
    assert again == run
    assert store.query("SELECT * FROM identity_associations ORDER BY id") == rows
    # A different plan finds everyone already associated: nothing to do.
    other = identities.parse_plan(plan_text(principals={}))
    none, report = identities.apply(store, registry.audit, other)
    assert none is None and report.count("skip") == 4
    assert len(store.query("SELECT * FROM identity_migration_runs")) == 1


def test_disabled_and_expired_principals_are_quarantined(env):
    store, registry = env
    registry.set_principal_enabled("codex", False)
    registry.update_principal("claude-code", expires_at=datetime.now(timezone.utc) - timedelta(days=1))
    identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    found = states(store)
    assert found["codex"] == ("quarantined", "principal is disabled")
    assert found["claude-code"] == ("quarantined", "principal has expired")


def test_rollback_revokes_and_never_restores(env):
    store, registry = env
    the_plan = identities.parse_plan(plan_text())
    run, _ = identities.apply(store, registry.audit, the_plan)
    first_ids = {r["id"] for r in store.query("SELECT id FROM identity_associations")}
    assert identities.rollback(store, registry.audit, run) == 4
    assert states(store) == {}
    assert {r["state"] for r in store.query("SELECT state FROM identity_associations")} == {"revoked"}
    with pytest.raises(identities.IdentityError, match="already rolled back"):
        identities.rollback(store, registry.audit, run)
    # Nothing can bring a revoked association back.
    with pytest.raises(sqlite3.IntegrityError, match="stays revoked"):
        with store.transaction() as conn:
            conn.execute("UPDATE identity_associations SET state = 'active'")
    # Applying again creates new associations with new IDs.
    again, _ = identities.apply(store, registry.audit, the_plan)
    assert again != run
    new_ids = {r["id"] for r in store.query("SELECT id FROM identity_associations WHERE state <> 'revoked'")}
    assert len(new_ids) == 4 and not new_ids & first_ids


def test_a_revoked_association_is_not_restored_by_rolling_back(env):
    store, registry = env
    run, _ = identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    target = store.query_one("SELECT id FROM identity_associations WHERE principal_id = 'codex'")["id"]
    identities.revoke(store, registry.audit, target, "token_leaked")
    assert identities.rollback(store, registry.audit, run) == 3             # the revoked one is left alone
    row = store.query_one("SELECT state, reason, revoked_reason FROM identity_associations WHERE id = ?", (target,))
    assert tuple(row) == ("revoked", "token_leaked", "token_leaked")


def test_records_are_never_deleted(env):
    store, registry = env
    identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    for table in ("identity_associations", "provider_accounts", "client_registrations"):
        with pytest.raises(sqlite3.IntegrityError, match="never deleted"):
            with store.transaction() as conn:
                conn.execute(f"DELETE FROM {table}")


def test_an_active_association_needs_an_account_and_a_client(env):
    store, _ = env
    with pytest.raises(sqlite3.IntegrityError):
        with store.transaction() as conn:
            conn.execute("INSERT INTO identity_associations (id, principal_id, state, created_at, updated_at)"
                         " VALUES ('assoc-x', 'codex', 'active', 'now', 'now')")


def test_attestation_needs_evidence(env):
    store, _ = env
    with pytest.raises(sqlite3.IntegrityError):
        with store.transaction() as conn:
            conn.execute("INSERT INTO client_registrations (id, client_type, attestation, state, created_at,"
                         " updated_at) VALUES ('client-x', 'codex', 'attested', 'active', 'now', 'now')")


def test_profile_revisions_are_immutable_and_numbered(env):
    store, registry = env
    assert identities.add_profile_revision(store, registry.audit, "reviewer", {"mode": "review"}) == 1
    assert identities.add_profile_revision(store, registry.audit, "reviewer", {"mode": "review", "x": 1}) == 2
    for statement in ("UPDATE agent_profile_revisions SET definition = '{}'",
                      "DELETE FROM agent_profile_revisions"):
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            with store.transaction() as conn:
                conn.execute(statement)
    with pytest.raises(identities.IdentityError):
        identities.add_profile_revision(store, registry.audit, "bad id", {"x": 1})


def test_worker_of_an_unverified_client_starts_quarantined(env):
    store, registry = env
    identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    clients = {r["client_type"]: r["id"] for r in store.query("SELECT id, client_type FROM client_registrations")}
    attested = identities.register_worker(store, registry.audit, clients["codex"], "desktop")
    unverified = identities.register_worker(store, registry.audit, clients["antigravity"], "desktop")
    found = {r["id"]: r["state"] for r in store.query("SELECT id, state FROM worker_instances")}
    assert found == {attested: "active", unverified: "quarantined"}


@pytest.mark.parametrize(("change", "message"), [
    ({"plan_version": 2}, "plan_version"),
    ({"extra": {}}, "unknown fields"),
    ({"principals": {"ghost": {"account": "codex-desktop", "client": "codex"}}}, "do not exist"),
    ({"principals": {"codex": {"account": "nobody", "client": "codex"}}}, "names no account"),
    ({"principals": {"codex": {"account": "codex-desktop", "client": "nobody"}}}, "names no client"),
    ({"clients": {"codex": {"client_type": "codex", "evidence_sha256": "not-hex"}}}, "evidence_sha256"),
    ({"clients": {"codex": {"client_type": "Codex CLI", "evidence_sha256": None}}}, "client_type"),
    ({"accounts": {"a": {"provider": "openai", "display_name": "two\nlines"}}}, "display_name"),
    ({"accounts": {"Bad Key": {"provider": "openai", "display_name": "x"}}}, "not a valid key"),
])
def test_bad_plans_are_refused(env, change, message):
    store, _ = env
    with pytest.raises(identities.IdentityError, match=message):
        identities.plan(store, identities.parse_plan(plan_text(**change)))


def test_upgrading_a_schema_10_database_preserves_every_principal(tmp_path):
    path = tmp_path / "v10.db"
    conn = sqlite3.connect(path)
    for version, sql in MIGRATIONS:
        if version > 10:
            break
        for statement in _split_sql(sql):
            conn.execute(statement)
    conn.execute("PRAGMA user_version = 10")
    for pid in ("alice", "bob", "carol"):
        conn.execute("INSERT INTO principals (id, created_at) VALUES (?, 'then')", (pid,))
    conn.commit()
    rows = [tuple(r) for r in conn.execute("SELECT * FROM principals ORDER BY id")]
    conn.close()
    path.chmod(0o600)
    store = Store(path)
    try:
        assert store.schema_version == LATEST == 15
        assert store.pre_migration_backup is not None
        assert [tuple(r) for r in store.query("SELECT * FROM principals ORDER BY id")] == [(*r, None) for r in rows]
        assert store.query("SELECT * FROM identity_associations") == []
    finally:
        store.close()


def test_admin_commands_dry_run_apply_and_roll_back(env, tmp_path, capsys):
    from omnilink.admin import main
    store, _ = env
    database = str(store.path)
    store.close()
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(plan_text())
    main(["--database", database, "agent-identity-plan", str(plan_file)])
    out = capsys.readouterr().out
    assert "dry run, nothing written: principals=4, associate=2, quarantine=2, skip=0" in out
    main(["--database", database, "agent-identity-migrate", str(plan_file)])
    out = capsys.readouterr().out
    run = out.strip().splitlines()[-1].split()[1].rstrip(":")
    assert run.startswith("run-")
    main(["--database", database, "agent-identities"])
    listing = capsys.readouterr().out
    assert "principal=codex" in listing and "client=codex(attested)" in listing and EVIDENCE not in listing
    main(["--database", database, "agent-identity-rollback", run])
    assert "4 association(s) revoked" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="already rolled back"):
        main(["--database", database, "agent-identity-rollback", run])


# ------------------------------------------------ Wave 3 adjudicated fixes


def _make_schema_10_db(path):
    conn = sqlite3.connect(path)
    for version, sql in MIGRATIONS:
        if version > 10:
            break
        for statement in _split_sql(sql):
            conn.execute(statement)
    conn.execute("PRAGMA user_version = 10")
    for pid in ("claude-code", "codex", "antigravity", "legacy-bot"):
        conn.execute("INSERT INTO principals (id, created_at) VALUES (?, 'then')", (pid,))
    conn.commit()
    conn.close()
    path.chmod(0o600)


def test_69_c1_p2_active_associations_and_workers_enforce_parent_lifecycle(env):
    store, registry = env
    identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    accts = {r["provider"]: r["id"] for r in store.query("SELECT id, provider FROM provider_accounts")}
    clients = {r["client_type"]: r["id"] for r in store.query("SELECT id, client_type FROM client_registrations")}

    # Cannot promote quarantined association backed by unverified client to active.
    with pytest.raises(sqlite3.IntegrityError, match="active association requires"):
        with store.transaction() as conn:
            conn.execute("UPDATE identity_associations SET state = 'active' WHERE principal_id = 'antigravity'")

    # Cannot retire/revoke provider account or revoke/unverify client while active association exists.
    with pytest.raises(sqlite3.IntegrityError, match="active associations"):
        with store.transaction() as conn:
            conn.execute("UPDATE provider_accounts SET state = 'retired' WHERE id = ?", (accts["openai"],))
    with pytest.raises(sqlite3.IntegrityError, match="active associations"):
        with store.transaction() as conn:
            conn.execute("UPDATE client_registrations SET state = 'revoked' WHERE id = ?", (clients["codex"],))
    with pytest.raises(sqlite3.IntegrityError, match="active associations"):
        with store.transaction() as conn:
            conn.execute(
                "UPDATE client_registrations SET attestation = 'unverified', evidence_sha256 = NULL WHERE id = ?",
                (clients["codex"],),
            )

    # Cannot activate a worker belonging to an unverified client, or attach a wrong-client/quarantined worker.
    w_unv = identities.register_worker(store, registry.audit, clients["antigravity"], "desktop")
    w_claude = identities.register_worker(store, registry.audit, clients["claude-code"], "desktop")
    w_codex = identities.register_worker(store, registry.audit, clients["codex"], "desktop")
    with pytest.raises(sqlite3.IntegrityError, match="active worker requires"):
        with store.transaction() as conn:
            conn.execute("UPDATE worker_instances SET state = 'active' WHERE id = ?", (w_unv,))
    with pytest.raises(sqlite3.IntegrityError, match="active association requires"):
        with store.transaction() as conn:
            conn.execute(
                "UPDATE identity_associations SET worker_instance_id = ? WHERE principal_id = 'codex'",
                (w_claude,),
            )
    with pytest.raises(sqlite3.IntegrityError, match="active association requires"):
        with store.transaction() as conn:
            conn.execute(
                "UPDATE identity_associations SET worker_instance_id = ? WHERE principal_id = 'codex'",
                (w_unv,),
            )
    # Matching active worker succeeds, and then that worker cannot be revoked while attached.
    with store.transaction() as conn:
        conn.execute(
            "UPDATE identity_associations SET worker_instance_id = ? WHERE principal_id = 'codex'",
            (w_codex,),
        )
    with pytest.raises(sqlite3.IntegrityError, match="active associations"):
        with store.transaction() as conn:
            conn.execute("UPDATE worker_instances SET state = 'revoked' WHERE id = ?", (w_codex,))


def test_69_c2_p3_attestation_rejects_malformed_evidence_hashes_in_sqlite(env):
    store, registry = env
    identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    for bad in ("nothex", "zz", "AB" * 32, "a" * 63, "a" * 65):
        with pytest.raises(sqlite3.IntegrityError):
            with store.transaction() as conn:
                conn.execute(
                    "INSERT INTO client_registrations (id, client_type, attestation, evidence_sha256,"
                    " state, created_at, updated_at) VALUES (?, 'codex', 'attested', ?, 'active', 'now', 'now')",
                    (f"client-bad-{len(bad)}", bad),
                )
        with pytest.raises(sqlite3.IntegrityError):
            with store.transaction() as conn:
                conn.execute(
                    "UPDATE client_registrations SET evidence_sha256 = ? WHERE attestation = 'attested'",
                    (bad,),
                )


def test_69_c3_c4_p1_no_replace_non_null_immutable_ids_and_migration_run_no_delete(env):
    store, registry = env
    run, _ = identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    identities.add_profile_revision(store, registry.audit, "demo", {"mode": "review"})
    codex_assoc = store.query_one("SELECT id FROM identity_associations WHERE principal_id = 'codex'")["id"]
    identities.revoke(store, registry.audit, codex_assoc, "operator_revoked")
    db_path = store.path
    store.close()

    # Open raw SQLite connection with recursive_triggers = OFF and foreign_keys = OFF.
    raw = sqlite3.connect(db_path)
    try:
        raw.execute("PRAGMA recursive_triggers = OFF")
        raw.execute("PRAGMA foreign_keys = OFF")
        # INSERT OR REPLACE cannot overwrite immutable revisions or revoked associations.
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            raw.execute(
                "INSERT OR REPLACE INTO agent_profile_revisions VALUES ('demo', 1, '{}', ?, 'now')",
                ("ab" * 32,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="cannot be replaced"):
            raw.execute(
                "INSERT OR REPLACE INTO identity_associations"
                " (id, principal_id, state, created_at, updated_at)"
                " VALUES (?, 'codex', 'quarantined', 'now', 'now')",
                (codex_assoc,),
            )
        # Migration runs cannot be deleted even with foreign_keys = OFF and even if unreferenced.
        raw.execute(
            "INSERT INTO identity_migration_runs VALUES ('run-unref', ?, 'applied', '{}', 'now', 'now')",
            ("cd" * 32,),
        )
        with pytest.raises(sqlite3.IntegrityError, match="never deleted"):
            raw.execute("DELETE FROM identity_migration_runs WHERE id = 'run-unref'")
        with pytest.raises(sqlite3.IntegrityError, match="never deleted"):
            raw.execute("DELETE FROM identity_migration_runs WHERE id = ?", (run,))
        # NULL or empty IDs rejected.
        with pytest.raises(sqlite3.IntegrityError):
            raw.execute(
                "INSERT INTO provider_accounts (id, provider, display_name, state, created_at, updated_at)"
                " VALUES (NULL, 'openai', 'demo', 'active', 'now', 'now')"
            )
        with pytest.raises(sqlite3.IntegrityError):
            raw.execute(
                "INSERT INTO provider_accounts (id, provider, display_name, state, created_at, updated_at)"
                " VALUES ('', 'openai', 'demo', 'active', 'now', 'now')"
            )
        # IDs and provenance are immutable on UPDATE.
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            raw.execute("UPDATE identity_associations SET id = 'changed' WHERE state = 'active'")
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            raw.execute("UPDATE provider_accounts SET id = 'changed'")
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            raw.execute("UPDATE identity_migration_runs SET plan_sha256 = ? WHERE id = ?", ("ef" * 32, run))
    finally:
        raw.close()


def test_69_c5_p4_c9_duplicate_json_keys_and_non_string_references_refused():
    dup_principal = (
        '{"plan_version":1,"accounts":{"a":{"provider":"openai","display_name":"A"}},'
        '"clients":{"u":{"client_type":"codex","evidence_sha256":null},'
        '"ok":{"client_type":"codex","evidence_sha256":"' + EVIDENCE + '"}},'
        '"principals":{"codex":{"account":"a","client":"u"},"codex":{"account":"a","client":"ok"}}}'
    )
    with pytest.raises(identities.IdentityError, match="duplicate key"):
        identities.parse_plan(dup_principal)

    dup_field = (
        '{"plan_version":1,"accounts":{"a":{"provider":"openai","display_name":"A"}},'
        '"clients":{"ok":{"client_type":"codex","evidence_sha256":null,"evidence_sha256":"' + EVIDENCE + '"}},'
        '"principals":{}}'
    )
    with pytest.raises(identities.IdentityError, match="duplicate key"):
        identities.parse_plan(dup_field)

    # Non-string account/client references raise IdentityError (not TypeError).
    with pytest.raises(identities.IdentityError, match="lower-case key string"):
        identities.parse_plan(plan_text(principals={"codex": {"account": ["a"], "client": "codex"}}))
    with pytest.raises(identities.IdentityError, match="lower-case key string"):
        identities.parse_plan(plan_text(principals={"codex": {"account": "codex-desktop", "client": 123}}))


def test_69_c6_dry_run_never_migrates_or_mutates_schema_10_database(tmp_path, capsys):
    import hashlib
    from omnilink.admin import main

    db = tmp_path / "v10.db"
    _make_schema_10_db(db)
    before_sha = hashlib.sha256(db.read_bytes()).hexdigest()
    backup_dir = tmp_path / "v10.db.backups"

    good_plan = tmp_path / "good.json"
    good_plan.write_text(plan_text())
    bad_plan = tmp_path / "bad.json"
    bad_plan.write_text(plan_text(plan_version=99))
    stray_plan = tmp_path / "stray.json"
    stray_plan.write_text(plan_text(principals={"ghost": {"account": "codex-desktop", "client": "codex"}}))

    # Valid dry run on schema 10 succeeds without touching DB, schema version, or backup dir.
    main(["--database", str(db), "agent-identity-plan", str(good_plan)])
    out = capsys.readouterr().out
    assert "dry run, nothing written: principals=4, associate=2, quarantine=2, skip=0" in out

    # Invalid dry runs (parse error and unknown principal) and invalid migrate plan leave schema 10 untouched.
    with pytest.raises(SystemExit, match="plan_version"):
        main(["--database", str(db), "agent-identity-plan", str(bad_plan)])
    with pytest.raises(SystemExit, match="do not exist"):
        main(["--database", str(db), "agent-identity-plan", str(stray_plan)])
    with pytest.raises(SystemExit, match="plan_version"):
        main(["--database", str(db), "agent-identity-migrate", str(bad_plan)])
    with pytest.raises(SystemExit, match="do not exist"):
        main(["--database", str(db), "agent-identity-migrate", str(stray_plan)])

    # Read-only listing on schema 10 must also leave schema 10 untouched.
    main(["--database", str(db), "agent-identities"])
    assert capsys.readouterr().out == ""

    assert hashlib.sha256(db.read_bytes()).hexdigest() == before_sha
    assert not backup_dir.exists()
    check_conn = sqlite3.connect(db)
    try:
        assert check_conn.execute("PRAGMA user_version").fetchone()[0] == 10
    finally:
        check_conn.close()


def test_69_c7_idempotent_replay_is_truthful_under_drift(env):
    store, registry = env
    the_plan = identities.parse_plan(plan_text())
    run, first = identities.apply(store, registry.audit, the_plan)
    assert first.replayed is False
    target = store.query_one("SELECT id FROM identity_associations WHERE principal_id = 'codex'")["id"]
    identities.revoke(store, registry.audit, target, "operator_revoked")
    registry.add_principal("new-agent")

    replayed_run, replay = identities.apply(store, registry.audit, the_plan)
    assert replayed_run == run
    assert replay.replayed is True
    assert replay.counts() == {"principals": 5, "associate": 0, "quarantine": 0, "skip": 5}
    assert replay.recorded_counts == {"principals": 4, "associate": 2, "quarantine": 2, "skip": 0}
    assert {d.principal_id for d in replay.outstanding} == {"codex", "new-agent"}
    # Database state must remain unchanged (codex still revoked, new-agent still unassociated).
    assert store.query_one("SELECT state FROM identity_associations WHERE id = ?", (target,))["state"] == "revoked"
    assert store.query("SELECT * FROM identity_associations WHERE principal_id = 'new-agent'") == []


def test_69_c8_revoke_rejects_free_form_and_sensitive_reasons(env):
    store, registry = env
    identities.apply(store, registry.audit, identities.parse_plan(plan_text()))
    target = store.query_one("SELECT id FROM identity_associations WHERE principal_id = 'codex'")["id"]
    with pytest.raises(identities.IdentityError, match="allowed codes"):
        identities.revoke(store, registry.audit, target, EVIDENCE)
    with pytest.raises(identities.IdentityError, match="allowed codes"):
        identities.revoke(store, registry.audit, target, "free form text with secret")


def test_69_p5_rollback_preserves_quarantine_reason_and_avoids_duplicate_active_records(env):
    store, registry = env
    the_plan = identities.parse_plan(plan_text())
    run1, _ = identities.apply(store, registry.audit, the_plan)
    assert len(store.query("SELECT * FROM provider_accounts WHERE state = 'active'")) == 3
    assert len(store.query("SELECT * FROM client_registrations WHERE state = 'active'")) == 3

    identities.rollback(store, registry.audit, run1)
    # Quarantined associations retain their original quarantine reason alongside revoked_reason.
    agy = store.query_one("SELECT state, reason, revoked_reason FROM identity_associations WHERE principal_id = 'antigravity'")
    assert tuple(agy) == ("revoked", "client type is not attested", "migration_rolled_back")
    legacy = store.query_one("SELECT state, reason, revoked_reason FROM identity_associations WHERE principal_id = 'legacy-bot'")
    assert tuple(legacy) == ("revoked", "no mapping in the plan", "migration_rolled_back")
    # Unused accounts and clients from rolled-back run are retired/revoked.
    assert store.query("SELECT * FROM provider_accounts WHERE state = 'active'") == []
    assert store.query("SELECT * FROM client_registrations WHERE state = 'active'") == []

    # Re-applying creates exactly one active set without accumulating active duplicates.
    run2, _ = identities.apply(store, registry.audit, the_plan)
    assert run2 != run1
    assert len(store.query("SELECT * FROM provider_accounts WHERE state = 'active'")) == 3
    assert len(store.query("SELECT * FROM client_registrations WHERE state = 'active'")) == 3


def test_69_w3r2_without_rowid_nul_digests_distinct_identities_and_int_revision(env):
    store, registry = env
    db_path = store.path
    # 1. Distinct plan account/client keys with identical display/attributes keep distinct IDs,
    #    while principals referencing the same plan key share one ID (69-P-5).
    plan_distinct = identities.parse_plan(json.dumps({
        "plan_version": 1,
        "accounts": {
            "acct-one": {"provider": "openai", "display_name": "Shared Label"},
            "acct-two": {"provider": "openai", "display_name": "Shared Label"},
        },
        "clients": {
            "cli-one": {"client_type": "codex", "evidence_sha256": EVIDENCE},
            "cli-two": {"client_type": "codex", "evidence_sha256": EVIDENCE},
        },
        "principals": {
            "codex": {"account": "acct-one", "client": "cli-one"},
            "claude-code": {"account": "acct-one", "client": "cli-one"},
            "antigravity": {"account": "acct-two", "client": "cli-two"},
        },
    }))
    identities.apply(store, registry.audit, plan_distinct)
    rows = {
        r["principal_id"]: (r["provider_account_id"], r["client_registration_id"])
        for r in store.query(
            "SELECT principal_id, provider_account_id, client_registration_id"
            " FROM identity_associations WHERE state = 'active'"
        )
    }
    assert rows["codex"] == rows["claude-code"]           # intentional sharing via same plan key
    assert rows["codex"][0] != rows["antigravity"][0]     # distinct account keys never conflated
    assert rows["codex"][1] != rows["antigravity"][1]     # distinct client keys never conflated

    # 2. Embedded NUL after 64 lowercase hex chars rejected on INSERT and UPDATE (69-C-2 / 69-P-3).
    nul_digest = ("a" * 64) + "\x00Z"
    with pytest.raises(sqlite3.IntegrityError):
        with store.transaction() as conn:
            conn.execute(
                "INSERT INTO client_registrations (id, client_type, attestation, evidence_sha256,"
                " state, created_at, updated_at) VALUES ('client-nul', 'codex', 'attested', ?, 'active', 'now', 'now')",
                (nul_digest,),
            )
    with pytest.raises(sqlite3.IntegrityError):
        with store.transaction() as conn:
            conn.execute(
                "UPDATE client_registrations SET evidence_sha256 = ? WHERE attestation = 'attested'",
                (nul_digest,),
            )
    with pytest.raises(sqlite3.IntegrityError):
        with store.transaction() as conn:
            conn.execute(
                "INSERT INTO identity_migration_runs VALUES ('run-nul', ?, 'applied', '{}', 'now', 'now')",
                (nul_digest,),
            )

    # 3. Non-integer storage classes rejected for agent_profile_revisions.revision (69-C-4 / 69-C-10).
    for bad_rev in ("", 1.5, b"1", 0, -1):
        with pytest.raises(sqlite3.IntegrityError):
            with store.transaction() as conn:
                conn.execute(
                    "INSERT INTO agent_profile_revisions VALUES ('rev-test', ?, '{}', ?, 'now')",
                    (bad_rev, EVIDENCE),
                )

    # 4. WITHOUT ROWID eliminates implicit rowid replacement bypass across all six tables (69-C-3 / 69-C-4).
    store.close()
    raw = sqlite3.connect(db_path)
    try:
        raw.execute("PRAGMA recursive_triggers = OFF")
        for table in (
            "identity_migration_runs",
            "provider_accounts",
            "client_registrations",
            "worker_instances",
            "agent_profile_revisions",
            "identity_associations",
        ):
            with pytest.raises(sqlite3.OperationalError, match="no such column: rowid|no column named rowid"):
                raw.execute(f"SELECT rowid FROM {table}")
    finally:
        raw.close()


def test_69_verified_backup_restore_and_digest_with_without_rowid_tables(tmp_path):
    """Post-migration verified_backup(), Store.restore(), and _digest() work deterministically
    on schema-11 databases containing all six WITHOUT ROWID tables (including composite PKs
    in declared primary-key order), while preserving ordinary rowid-table digest behavior."""
    import hashlib
    from omnilink.core.store import _digest

    def _populate(db_path: Path, profile_rows: list[tuple[str, int, str, str, str]]) -> Store:
        store = Store(db_path)
        with store.transaction() as conn:
            conn.execute(
                "INSERT INTO principals (id, token_sha256, enabled, created_at)"
                " VALUES ('p-alice', 'tok-a', 1, '2026-01-01T00:00:00Z')"
            )
            conn.execute(
                "INSERT INTO identity_migration_runs VALUES ('run-1', ?, 'applied', '{}', 't0', 't0')",
                (EVIDENCE,),
            )
            conn.execute(
                "INSERT INTO provider_accounts VALUES ('acct-1', 'anthropic', 'Acct 1', 'active', 'run-1', 't0', 't0')"
            )
            conn.execute(
                "INSERT INTO client_registrations"
                " VALUES ('client-1', 'claude-code', 'attested', ?, 'active', 'run-1', 't0', 't0')",
                (EVIDENCE,),
            )
            conn.execute(
                "INSERT INTO worker_instances (id, client_registration_id, host, state, reason, created_at, updated_at)"
                " VALUES ('wrk-1', 'client-1', 'worker-host-01', 'active', NULL, 't0', 't0')"
            )
            for row in profile_rows:
                conn.execute("INSERT INTO agent_profile_revisions VALUES (?, ?, ?, ?, ?)", row)
            conn.execute(
                "INSERT INTO identity_associations"
                " (id, principal_id, provider_account_id, client_registration_id, worker_instance_id,"
                "  profile_id, profile_revision, state, reason, revoked_reason, migration_run, created_at, updated_at)"
                " VALUES ('assoc-1', 'p-alice', 'acct-1', 'client-1', 'wrk-1', 'prof-a', 1,"
                "         'active', NULL, NULL, 'run-1', 't0', 't0')"
            )
            conn.execute(
                "INSERT INTO audit_events (at, kind, principal_id, outcome, detail)"
                " VALUES ('2026-01-01T00:00:00Z', 'identity.migration', 'p-alice', 'ok', '{\"count\":1}')"
            )
        return store

    revs_order_a = [
        ("prof-b", 2, '{"v":2}', "11" * 32, "t0"),
        ("prof-a", 3, '{"v":3}', "22" * 32, "t0"),
        ("prof-a", 1, '{"v":1}', "33" * 32, "t0"),
        ("prof-b", 1, '{"v":1}', "44" * 32, "t0"),
        ("prof-a", 2, '{"v":2}', "55" * 32, "t0"),
    ]
    revs_order_b = list(reversed(revs_order_a))

    db_a = tmp_path / "live-a.db"
    db_b = tmp_path / "live-b.db"
    store_a = _populate(db_a, revs_order_a)
    store_b = _populate(db_b, revs_order_b)
    try:
        # 1. All six identity tables remain WITHOUT ROWID.
        wr_tables = {
            r[1] for r in store_a._conn.execute("PRAGMA table_list")
            if r[0] == "main" and r[2] == "table" and r[4] == 1
        }
        expected_wr = {
            "identity_migration_runs",
            "provider_accounts",
            "client_registrations",
            "worker_instances",
            "agent_profile_revisions",
            "identity_associations",
        }
        assert expected_wr.issubset(wr_tables)

        # 2. Composite-PK WITHOUT ROWID digest is deterministic across different insertion orders.
        digest_a = _digest(store_a._conn)
        digest_b = _digest(store_b._conn)
        assert digest_a == digest_b

        # 3. Post-migration verified_backup() succeeds on populated schema-11 DB and matches digest.
        backup_path = tmp_path / "schema11-verified.db"
        out = store_a.verified_backup(backup_path)
        assert out == backup_path and backup_path.is_file()
        bak_conn = sqlite3.connect(backup_path)
        try:
            assert _digest(bak_conn) == digest_a
        finally:
            bak_conn.close()

        # 4. Store.restore() from schema-11 verified backup succeeds with identical digest and rows.
        restored_path = tmp_path / "restored-schema11.db"
        restored = Store.restore(backup_path, restored_path)
        try:
            assert restored.schema_version == LATEST
            assert _digest(restored._conn) == digest_a
            got_revs = [
                tuple(r) for r in restored.query(
                    "SELECT profile_id, revision FROM agent_profile_revisions ORDER BY profile_id, revision"
                )
            ]
            assert got_revs == [
                ("prof-a", 1), ("prof-a", 2), ("prof-a", 3), ("prof-b", 1), ("prof-b", 2)
            ]
        finally:
            restored.close()

        # 5. Mutating a WITHOUT ROWID table changes the digest (proving rows are hashed, not skipped).
        with store_a.transaction() as conn:
            conn.execute(
                "INSERT INTO agent_profile_revisions VALUES ('prof-c', 1, '{}', ?, 't0')",
                ("66" * 32,),
            )
        assert _digest(store_a._conn) != digest_a
    finally:
        store_a.close()
        store_b.close()

    # 6. Composite PK ordering follows declared PRIMARY KEY order even when reversed from column order.
    comp_conn = sqlite3.connect(":memory:")
    try:
        comp_conn.execute(
            "CREATE TABLE composite_wr (val TEXT, k2 INTEGER, k1 TEXT, PRIMARY KEY (k1, k2)) WITHOUT ROWID"
        )
        comp_conn.executemany(
            "INSERT INTO composite_wr VALUES (?, ?, ?)",
            [("v1", 2, "a"), ("v2", 1, "b"), ("v3", 1, "a"), ("v4", 2, "b")],
        )
        expected_comp = hashlib.sha256()
        expected_comp.update(b"\0composite_wr\0")
        expected_comp.update(repr(["val", "k2", "k1"]).encode())
        for row in comp_conn.execute('SELECT * FROM "composite_wr" ORDER BY "k1", "k2"'):
            expected_comp.update(repr(tuple(row)).encode())
        assert _digest(comp_conn) == expected_comp.hexdigest()
    finally:
        comp_conn.close()

    # 7. Ordinary (rowid) table digest behavior is preserved bit-for-bit.
    plain_conn = sqlite3.connect(":memory:")
    try:
        plain_conn.execute("CREATE TABLE items (label TEXT, val INTEGER)")
        plain_conn.executemany("INSERT INTO items VALUES (?, ?)", [("z", 1), ("a", 2), ("m", 3)])
        expected = hashlib.sha256()
        expected.update(b"\0items\0")
        expected.update(repr(["label", "val"]).encode())
        for row in plain_conn.execute('SELECT * FROM "items" ORDER BY rowid'):
            expected.update(repr(tuple(row)).encode())
        assert _digest(plain_conn) == expected.hexdigest()
    finally:
        plain_conn.close()
