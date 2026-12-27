"""SQLite store: one authoritative local database with versioned migrations.

Rules from the architecture: WAL on local disk, foreign keys on every connection,
immediate write transactions with a bounded busy timeout, and no network
filesystem or multi-writer replicas. Every registry change runs inside one
transaction together with the policy-revision bump and its audit events, so a
change and its consequences commit or roll back together.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Iterator

BUSY_TIMEOUT_MS = 5000

MIGRATIONS: list[tuple[int, str]] = [
    (1, """
CREATE TABLE upstreams (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    protocol TEXT NOT NULL,
    destination TEXT NOT NULL,          -- JSON, adapter-specific
    credential_ref TEXT,                -- reference to a secret provider, never a value
    flags TEXT NOT NULL DEFAULT '{}',   -- JSON approval flags, e.g. allow_private
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'deleted')),
    revision INTEGER NOT NULL DEFAULT 1,
    current_snapshot_id INTEGER REFERENCES catalogue_snapshots(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX upstreams_active_namespace ON upstreams(namespace) WHERE state = 'active';

CREATE TABLE catalogue_snapshots (
    id INTEGER PRIMARY KEY,
    upstream_id TEXT NOT NULL REFERENCES upstreams(id),
    upstream_revision INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE capabilities (
    id INTEGER PRIMARY KEY,
    snapshot_id INTEGER NOT NULL REFERENCES catalogue_snapshots(id),
    upstream_id TEXT NOT NULL REFERENCES upstreams(id),
    capability_id TEXT NOT NULL,        -- protocol:namespace/name
    name TEXT NOT NULL,
    revision TEXT NOT NULL,             -- content hash of schemas, annotations, description, scopes
    description TEXT NOT NULL,
    input_schema TEXT NOT NULL,
    output_schema TEXT,
    annotations TEXT NOT NULL,
    required_scopes TEXT NOT NULL,
    UNIQUE (snapshot_id, name)
);
CREATE INDEX capabilities_by_id ON capabilities(capability_id);

CREATE TABLE principals (
    id TEXT PRIMARY KEY,
    token_sha256 TEXT UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    expires_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE groups (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
);
CREATE TABLE group_members (
    group_id TEXT NOT NULL REFERENCES groups(id),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    PRIMARY KEY (group_id, principal_id)
);

CREATE TABLE grants (
    id INTEGER PRIMARY KEY,
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('principal', 'group')),
    subject_id TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('upstream', 'capability')),
    target TEXT NOT NULL,               -- namespace for upstream targets, capability ID otherwise
    upstream_id TEXT REFERENCES upstreams(id),   -- allows only: what it was approved against
    upstream_revision INTEGER,
    capability_revision TEXT,
    scopes TEXT NOT NULL DEFAULT '[]',
    state TEXT NOT NULL CHECK (state IN ('active', 'suspended', 'revoked')),
    suspended_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (effect = 'deny' OR upstream_id IS NOT NULL)
);
CREATE INDEX grants_by_subject ON grants(subject_kind, subject_id);

CREATE TABLE policy_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL
);
INSERT INTO policy_state (id, revision) VALUES (1, 1);

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    principal_id TEXT,
    capability_id TEXT,
    upstream_id TEXT,
    grant_id INTEGER,
    outcome TEXT,
    policy_revision INTEGER,
    detail TEXT NOT NULL DEFAULT '{}'
);
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
-- INSERT OR REPLACE deletes the conflicting row without firing DELETE triggers
-- unless recursive_triggers is on; refuse any insert that reuses an existing ID.
CREATE TRIGGER audit_events_no_replace BEFORE INSERT ON audit_events
WHEN EXISTS (SELECT 1 FROM audit_events WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
"""),
    (2, """
-- Capability activation: a new value whenever a capability appears, reappears or
-- changes revision, preserved across unchanged refreshes (invariant 1).
ALTER TABLE capabilities ADD COLUMN activation INTEGER NOT NULL DEFAULT 0;
UPDATE capabilities SET activation = snapshot_id;

-- Agent-level grants for A2A (invariant 5) and activation binding: SQLite cannot
-- alter a CHECK constraint, so the grants table is rebuilt.
CREATE TABLE grants_v2 (
    id INTEGER PRIMARY KEY,
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('principal', 'group')),
    subject_id TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('upstream', 'capability', 'agent')),
    target TEXT NOT NULL,
    upstream_id TEXT REFERENCES upstreams(id),
    upstream_revision INTEGER,
    capability_revision TEXT,           -- capability revision, or the agent's catalogue revision
    capability_activation INTEGER,
    scopes TEXT NOT NULL DEFAULT '[]',
    state TEXT NOT NULL CHECK (state IN ('active', 'suspended', 'revoked')),
    suspended_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (effect = 'deny' OR upstream_id IS NOT NULL)
);
INSERT INTO grants_v2 (id, subject_kind, subject_id, effect, target_kind, target, upstream_id,
                       upstream_revision, capability_revision, capability_activation, scopes, state,
                       suspended_reason, created_at, updated_at)
SELECT g.id, g.subject_kind, g.subject_id, g.effect, g.target_kind, g.target, g.upstream_id,
       g.upstream_revision, g.capability_revision,
       (SELECT c.activation FROM capabilities c JOIN upstreams u ON c.snapshot_id = u.current_snapshot_id
        WHERE c.capability_id = g.target AND c.revision = g.capability_revision AND u.id = g.upstream_id),
       g.scopes, g.state, g.suspended_reason, g.created_at, g.updated_at
FROM grants g;
DROP TABLE grants;
ALTER TABLE grants_v2 RENAME TO grants;
CREATE INDEX grants_by_subject ON grants(subject_kind, subject_id);

-- Generic task ledger (invariant 4). Every context and task has an owner.
CREATE TABLE contexts (
    id TEXT PRIMARY KEY,
    owner_principal_id TEXT NOT NULL REFERENCES principals(id),
    created_at TEXT NOT NULL
);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    owner_principal_id TEXT NOT NULL REFERENCES principals(id),
    context_id TEXT REFERENCES contexts(id),
    capability_id TEXT NOT NULL,
    upstream_id TEXT NOT NULL REFERENCES upstreams(id),     -- the binding it was authorized against
    upstream_revision INTEGER NOT NULL,
    snapshot_id INTEGER REFERENCES catalogue_snapshots(id),
    capability_revision TEXT NOT NULL,
    capability_activation INTEGER NOT NULL,
    request_id TEXT NOT NULL,           -- the start request, so a lost reference can be recovered
    upstream_ref TEXT,                  -- the adapter's opaque task reference
    state TEXT NOT NULL CHECK (state IN ('submitted', 'working', 'input_required', 'completed',
                                         'failed', 'cancelled', 'uncertain', 'abandoned')),
    cancel_state TEXT CHECK (cancel_state IN ('requested', 'sent', 'unconfirmed', 'confirmed', 'unsupported')),
    idempotency_key TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX tasks_by_owner ON tasks(owner_principal_id);
CREATE INDEX tasks_open ON tasks(state) WHERE state IN ('submitted', 'working', 'input_required', 'uncertain');
CREATE UNIQUE INDEX tasks_upstream_ref ON tasks(upstream_id, upstream_ref) WHERE upstream_ref IS NOT NULL;
CREATE UNIQUE INDEX tasks_request_id ON tasks(request_id);

CREATE TABLE task_operators (
    task_id TEXT NOT NULL REFERENCES tasks(id),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    operations TEXT NOT NULL,           -- JSON list of get, subscribe, continue, cancel
    granted_at TEXT NOT NULL,
    PRIMARY KEY (task_id, principal_id)
);

-- One mutation fence per task: at most one in-flight operation that can change the
-- upstream task. A cancellation may take over a fence held by a continuation.
CREATE TABLE task_claims (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id),
    operation TEXT NOT NULL CHECK (operation IN ('continue', 'cancel')),
    claim_id TEXT NOT NULL,             -- the operation's execution ID
    instance_id TEXT NOT NULL,          -- the ledger instance that holds it
    state TEXT NOT NULL CHECK (state IN ('active', 'uncertain')),
    claimed_at TEXT NOT NULL
);

CREATE TABLE task_events (
    id INTEGER PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT,
    principal_id TEXT,
    detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX task_events_by_task ON task_events(task_id);
CREATE TRIGGER task_events_no_update BEFORE UPDATE ON task_events
BEGIN SELECT RAISE(ABORT, 'task_events is append-only'); END;
CREATE TRIGGER task_events_no_delete BEFORE DELETE ON task_events
BEGIN SELECT RAISE(ABORT, 'task_events is append-only'); END;
CREATE TRIGGER task_events_no_replace BEFORE INSERT ON task_events
WHEN EXISTS (SELECT 1 FROM task_events WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'task_events is append-only'); END;
"""),
    (3, """
-- Who owns the configuration (3b): 'file' (the operator's JSON file is synced into
-- the registry) or 'registry' (the registry is the only source of truth, changed
-- through the management API). The move to 'registry' is one-way.
CREATE TABLE config_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL CHECK (mode IN ('file', 'registry')),
    changed_at TEXT
);
INSERT INTO config_state (id, mode, changed_at) VALUES (1, 'file', NULL);
CREATE TRIGGER config_state_one_way BEFORE UPDATE ON config_state
WHEN OLD.mode = 'registry' AND NEW.mode != 'registry'
BEGIN SELECT RAISE(ABORT, 'registry mode is permanent'); END;
CREATE TRIGGER config_state_no_delete BEFORE DELETE ON config_state
BEGIN SELECT RAISE(ABORT, 'config_state cannot be deleted'); END;

-- Administrative identities for the management API (3b), kept apart from the
-- data-plane principals: an admin token is never a client token and the reverse.
CREATE TABLE admins (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'admin')),
    token_sha256 TEXT UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TRIGGER admins_token_not_a_client BEFORE INSERT ON admins
WHEN NEW.token_sha256 IS NOT NULL AND EXISTS (SELECT 1 FROM principals WHERE token_sha256 = NEW.token_sha256)
BEGIN SELECT RAISE(ABORT, 'token hash belongs to a client'); END;
CREATE TRIGGER admins_token_not_a_client_update BEFORE UPDATE OF token_sha256 ON admins
WHEN NEW.token_sha256 IS NOT NULL AND EXISTS (SELECT 1 FROM principals WHERE token_sha256 = NEW.token_sha256)
BEGIN SELECT RAISE(ABORT, 'token hash belongs to a client'); END;
CREATE TRIGGER principals_token_not_an_admin BEFORE INSERT ON principals
WHEN NEW.token_sha256 IS NOT NULL AND EXISTS (SELECT 1 FROM admins WHERE token_sha256 = NEW.token_sha256)
BEGIN SELECT RAISE(ABORT, 'token hash belongs to an administrator'); END;
CREATE TRIGGER principals_token_not_an_admin_update BEFORE UPDATE OF token_sha256 ON principals
WHEN NEW.token_sha256 IS NOT NULL AND EXISTS (SELECT 1 FROM admins WHERE token_sha256 = NEW.token_sha256)
BEGIN SELECT RAISE(ABORT, 'token hash belongs to an administrator'); END;
"""),
    (4, """
-- Remote authentication (4a). OmniLink is its own OAuth 2.1 authorization server
-- for an isolated listener. Nothing here is a credential in clear: passphrases are
-- scrypt hashes, and codes and tokens are stored as SHA-256 hashes. The TOTP seed
-- is the one secret kept as is (verifying a code needs it); it is never returned.

-- An administrator's interactive login, used to give consent: a passphrase and a
-- TOTP authenticator, with a per-administrator lockout.
CREATE TABLE admin_logins (
    admin_id TEXT PRIMARY KEY REFERENCES admins(id),
    passphrase_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    last_totp_step INTEGER NOT NULL DEFAULT 0,  -- a code is accepted once
    failures INTEGER NOT NULL DEFAULT 0,
    locked_until REAL,
    updated_at TEXT NOT NULL
);

-- One row: failures counted across every administrator and unknown names.
CREATE TABLE login_lockout (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    failures INTEGER NOT NULL,
    window_started REAL,
    locked_until REAL
);
INSERT INTO login_lockout (id, failures, window_started, locked_until) VALUES (1, 0, NULL, NULL);

-- Dynamically registered OAuth clients (RFC 7591): public clients only.
CREATE TABLE oauth_clients (
    client_id TEXT PRIMARY KEY,
    metadata TEXT NOT NULL,             -- the registered metadata (JSON), no secret
    created_at TEXT NOT NULL
);

-- A consent: one OAuth client acting as one principal, with scopes, for one resource.
CREATE TABLE oauth_grants (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    scopes TEXT NOT NULL,               -- JSON list
    resource TEXT NOT NULL,
    approved_by TEXT NOT NULL REFERENCES admins(id),
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    revoked_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX oauth_grants_by_principal ON oauth_grants(principal_id);

CREATE TABLE oauth_codes (
    code_sha256 TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    approved_by TEXT NOT NULL REFERENCES admins(id),
    scopes TEXT NOT NULL,
    resource TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    redirect_uri_explicit INTEGER NOT NULL CHECK (redirect_uri_explicit IN (0, 1)),
    code_challenge TEXT NOT NULL,
    expires_at REAL NOT NULL,
    grant_id TEXT REFERENCES oauth_grants(id),  -- set when exchanged: a code is used once
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_tokens (
    token_sha256 TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES oauth_grants(id),
    kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    scopes TEXT NOT NULL,
    expires_at REAL NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'rotated', 'revoked')),
    created_at TEXT NOT NULL
);
CREATE INDEX oauth_tokens_by_grant ON oauth_tokens(grant_id);

-- A revoked grant stays revoked.
CREATE TRIGGER oauth_grants_revocation_final BEFORE UPDATE ON oauth_grants
WHEN OLD.state = 'revoked' AND NEW.state != 'revoked'
BEGIN SELECT RAISE(ABORT, 'a revoked grant stays revoked'); END;
CREATE TRIGGER login_lockout_no_delete BEFORE DELETE ON login_lockout
BEGIN SELECT RAISE(ABORT, 'login_lockout cannot be deleted'); END;
"""),
    (5, """
-- The admin plane on OAuth (4a-2): a grant (and its code) binds an OAuth client
-- either to a principal (the data plane) or to an administrator (the management
-- API), never both. SQLite cannot alter a column's constraints, so both tables are
-- rebuilt (with foreign keys off; ``Store.migrate`` checks them all before commit).
CREATE TABLE oauth_grants_v5 (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id TEXT REFERENCES principals(id),
    admin_id TEXT REFERENCES admins(id),
    scopes TEXT NOT NULL,
    resource TEXT NOT NULL,
    approved_by TEXT NOT NULL REFERENCES admins(id),
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    revoked_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK ((principal_id IS NULL) != (admin_id IS NULL))
);
INSERT INTO oauth_grants_v5 (id, client_id, principal_id, admin_id, scopes, resource, approved_by, state,
                             revoked_reason, created_at, updated_at)
SELECT id, client_id, principal_id, NULL, scopes, resource, approved_by, state, revoked_reason, created_at,
       updated_at FROM oauth_grants;
DROP TABLE oauth_grants;
ALTER TABLE oauth_grants_v5 RENAME TO oauth_grants;
CREATE INDEX oauth_grants_by_principal ON oauth_grants(principal_id);
CREATE INDEX oauth_grants_by_admin ON oauth_grants(admin_id);
CREATE TRIGGER oauth_grants_revocation_final BEFORE UPDATE ON oauth_grants
WHEN OLD.state = 'revoked' AND NEW.state != 'revoked'
BEGIN SELECT RAISE(ABORT, 'a revoked grant stays revoked'); END;

CREATE TABLE oauth_codes_v5 (
    code_sha256 TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id TEXT REFERENCES principals(id),
    admin_id TEXT REFERENCES admins(id),
    approved_by TEXT NOT NULL REFERENCES admins(id),
    scopes TEXT NOT NULL,
    resource TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    redirect_uri_explicit INTEGER NOT NULL CHECK (redirect_uri_explicit IN (0, 1)),
    code_challenge TEXT NOT NULL,
    expires_at REAL NOT NULL,
    grant_id TEXT REFERENCES oauth_grants(id),
    created_at TEXT NOT NULL,
    CHECK ((principal_id IS NULL) != (admin_id IS NULL))
);
INSERT INTO oauth_codes_v5 (code_sha256, client_id, principal_id, admin_id, approved_by, scopes, resource,
                            redirect_uri, redirect_uri_explicit, code_challenge, expires_at, grant_id, created_at)
SELECT code_sha256, client_id, principal_id, NULL, approved_by, scopes, resource, redirect_uri,
       redirect_uri_explicit, code_challenge, expires_at, grant_id, created_at FROM oauth_codes;
DROP TABLE oauth_codes;
ALTER TABLE oauth_codes_v5 RENAME TO oauth_codes;
"""),
    (6, """
-- Task retention (4b): the owner's decision is that a finished task's ledger
-- metadata is kept for 30 days. Task events stay append-only for everything else:
-- an event can be deleted only when its task is terminal and has not changed for
-- 30 days (the ledger's purge). Audit events are never deleted.
DROP TRIGGER task_events_no_delete;
CREATE TRIGGER task_events_no_delete BEFORE DELETE ON task_events
WHEN NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = OLD.task_id
                 AND t.state IN ('completed', 'failed', 'cancelled', 'abandoned')
                 AND datetime(t.updated_at) < datetime('now', '-30 days'))
BEGIN SELECT RAISE(ABORT, 'task_events is append-only'); END;
"""),
    (7, """
-- ContextBridge delegation (4e): one OmniLink principal's own grant on a
-- ContextBridge upstream, approved by the owner in ContextBridge's consent. The
-- tokens are never stored here: token_file names a 0600 file in a 0700 directory
-- beside the database. A delegation is bound to the upstream revision it was made
-- for, and to the devices OmniLink lets the principal name (OmniLink's own check;
-- ContextBridge's device grant is enforced independently). Revocation is final.
CREATE TABLE delegations (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    upstream_id TEXT NOT NULL REFERENCES upstreams(id),
    upstream_revision INTEGER NOT NULL,
    devices TEXT NOT NULL,
    oauth_client_id TEXT NOT NULL,
    token_file TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX delegations_active ON delegations(principal_id, upstream_id) WHERE state = 'active';
CREATE TRIGGER delegations_revocation_final BEFORE UPDATE ON delegations
WHEN OLD.state = 'revoked'
BEGIN SELECT RAISE(ABORT, 'a revoked delegation stays revoked'); END;
"""),
    (8, """
-- Guardrail policies (5a-1): built-in hooks that can only deny or redact, never
-- widen a grant. ``definition`` is the policy's canonical JSON (its kind, targets,
-- settings and mandatory flag); ``source`` is the configuration file or the
-- management API, and a file sync replaces only the file's own policies.
CREATE TABLE guardrails (
    name TEXT PRIMARY KEY,
    source TEXT NOT NULL CHECK (source IN ('file', 'api')),
    kind TEXT NOT NULL CHECK (kind IN ('rate_limit', 'argument', 'redact')),
    definition TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""),
    (9, """
-- Calling profiles (5b): how a client's tools are shown to it. ``full`` is the
-- listing as before; ``compact`` shortens descriptions and drops schema
-- annotations; ``search`` lists two meta-tools. A profile never changes what a
-- client may call.
ALTER TABLE principals ADD COLUMN profile TEXT NOT NULL DEFAULT 'full'
    CHECK (profile IN ('full', 'compact', 'search'));
"""),
    (10, """
-- Per-principal upstream credentials (static): an HTTP MCP upstream in
-- ``principal`` credential mode is called with each principal's own credential.
-- The secret is never stored here: secret_file names a 0600 file in a 0700
-- directory beside the database. A binding is for the upstream revision it was set
-- for. Revocation is final; setting a credential again replaces the active one.
CREATE TABLE principal_credentials (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    upstream_id TEXT NOT NULL REFERENCES upstreams(id),
    upstream_revision INTEGER NOT NULL,
    header TEXT NOT NULL,
    scheme TEXT,
    secret_file TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    reason TEXT,
    set_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX principal_credentials_active ON principal_credentials(principal_id, upstream_id)
    WHERE state = 'active';
CREATE TRIGGER principal_credentials_revocation_final BEFORE UPDATE ON principal_credentials
WHEN OLD.state = 'revoked'
BEGIN SELECT RAISE(ABORT, 'a revoked credential stays revoked'); END;
"""),
    (11, """
-- Agent identity records (AC-M1, M1-B; docs/agent-identity-records.md). Records only:
-- nothing in authorization reads them yet. IDs are opaque, non-null, immutable and
-- never reused (rows are never deleted or replaced); display names are presentation
-- only. Principals are unchanged: an association links a principal to the records
-- that say what it is.
-- One run of the principal migration (plan digest, counts). Kept for good.
CREATE TABLE identity_migration_runs (
    id TEXT PRIMARY KEY NOT NULL CHECK (typeof(id) = 'text' AND length(id) > 0),
    plan_sha256 TEXT NOT NULL CHECK (typeof(plan_sha256) = 'text' AND length(plan_sha256) = 64 AND length(CAST(plan_sha256 AS BLOB)) = 64 AND plan_sha256 NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK (state IN ('applied', 'rolled_back')),
    counts TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER identity_migration_runs_no_delete BEFORE DELETE ON identity_migration_runs
BEGIN SELECT RAISE(ABORT, 'migration runs are never deleted'); END;
CREATE TRIGGER identity_migration_runs_no_replace BEFORE INSERT ON identity_migration_runs
WHEN EXISTS (SELECT 1 FROM identity_migration_runs WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'migration runs cannot be replaced'); END;
CREATE TRIGGER identity_migration_runs_immutable BEFORE UPDATE ON identity_migration_runs
WHEN OLD.state = 'rolled_back' OR NEW.id <> OLD.id OR NEW.plan_sha256 <> OLD.plan_sha256 OR NEW.counts <> OLD.counts OR NEW.created_at <> OLD.created_at OR NEW.state <> 'rolled_back'
BEGIN SELECT RAISE(ABORT, 'migration run history is immutable except for one-way rollback'); END;
CREATE TABLE provider_accounts (
    id TEXT PRIMARY KEY NOT NULL CHECK (typeof(id) = 'text' AND length(id) > 0),
    provider TEXT NOT NULL,
    display_name TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'retired', 'revoked')),
    migration_run TEXT REFERENCES identity_migration_runs(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER provider_accounts_no_delete BEFORE DELETE ON provider_accounts
BEGIN SELECT RAISE(ABORT, 'identity records are never deleted'); END;
CREATE TRIGGER provider_accounts_no_replace BEFORE INSERT ON provider_accounts
WHEN EXISTS (SELECT 1 FROM provider_accounts WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'identity records cannot be replaced'); END;
CREATE TRIGGER provider_accounts_id_immutable BEFORE UPDATE ON provider_accounts
WHEN NEW.id <> OLD.id OR NEW.migration_run IS NOT OLD.migration_run OR NEW.created_at <> OLD.created_at
BEGIN SELECT RAISE(ABORT, 'identity record IDs and provenance are immutable'); END;
-- A client registration says what kind of client a principal uses. The type is
-- attested by evidence (a 64-char lower-case SHA-256 hex digest of what was verified),
-- never taken from the client.
CREATE TABLE client_registrations (
    id TEXT PRIMARY KEY NOT NULL CHECK (typeof(id) = 'text' AND length(id) > 0),
    client_type TEXT NOT NULL,
    attestation TEXT NOT NULL CHECK (attestation IN ('attested', 'unverified')),
    evidence_sha256 TEXT,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    migration_run TEXT REFERENCES identity_migration_runs(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK ((attestation = 'attested') = (evidence_sha256 IS NOT NULL)),
    CHECK (evidence_sha256 IS NULL OR (typeof(evidence_sha256) = 'text' AND length(evidence_sha256) = 64 AND length(CAST(evidence_sha256 AS BLOB)) = 64 AND evidence_sha256 NOT GLOB '*[^0-9a-f]*'))
) WITHOUT ROWID;
CREATE TRIGGER client_registrations_no_delete BEFORE DELETE ON client_registrations
BEGIN SELECT RAISE(ABORT, 'identity records are never deleted'); END;
CREATE TRIGGER client_registrations_no_replace BEFORE INSERT ON client_registrations
WHEN EXISTS (SELECT 1 FROM client_registrations WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'identity records cannot be replaced'); END;
CREATE TRIGGER client_registrations_id_immutable BEFORE UPDATE ON client_registrations
WHEN NEW.id <> OLD.id OR NEW.migration_run IS NOT OLD.migration_run OR NEW.created_at <> OLD.created_at
BEGIN SELECT RAISE(ABORT, 'identity record IDs and provenance are immutable'); END;
CREATE TABLE worker_instances (
    id TEXT PRIMARY KEY NOT NULL CHECK (typeof(id) = 'text' AND length(id) > 0),
    client_registration_id TEXT NOT NULL REFERENCES client_registrations(id),
    host TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'quarantined', 'revoked')),
    reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER worker_instances_no_delete BEFORE DELETE ON worker_instances
BEGIN SELECT RAISE(ABORT, 'identity records are never deleted'); END;
CREATE TRIGGER worker_instances_no_replace BEFORE INSERT ON worker_instances
WHEN EXISTS (SELECT 1 FROM worker_instances WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'identity records cannot be replaced'); END;
CREATE TRIGGER worker_instances_id_immutable BEFORE UPDATE ON worker_instances
WHEN NEW.id <> OLD.id OR NEW.created_at <> OLD.created_at
BEGIN SELECT RAISE(ABORT, 'identity record IDs and provenance are immutable'); END;
CREATE TRIGGER worker_instances_active_valid_insert BEFORE INSERT ON worker_instances
WHEN NEW.state = 'active' AND NOT EXISTS (SELECT 1 FROM client_registrations WHERE id = NEW.client_registration_id AND state = 'active' AND attestation = 'attested')
BEGIN SELECT RAISE(ABORT, 'an active worker requires an active attested client registration'); END;
CREATE TRIGGER worker_instances_active_valid_update BEFORE UPDATE ON worker_instances
WHEN NEW.state = 'active' AND NOT EXISTS (SELECT 1 FROM client_registrations WHERE id = NEW.client_registration_id AND state = 'active' AND attestation = 'attested')
BEGIN SELECT RAISE(ABORT, 'an active worker requires an active attested client registration'); END;
CREATE TRIGGER client_registrations_guard_active_worker BEFORE UPDATE ON client_registrations
WHEN (NEW.state <> 'active' OR NEW.attestation <> 'attested') AND EXISTS (SELECT 1 FROM worker_instances WHERE client_registration_id = OLD.id AND state = 'active')
BEGIN SELECT RAISE(ABORT, 'client registration has active worker instances'); END;
-- An agent profile revision is immutable: a change is a new revision.
CREATE TABLE agent_profile_revisions (
    profile_id TEXT NOT NULL CHECK (typeof(profile_id) = 'text' AND length(profile_id) > 0),
    revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 1),
    definition TEXT NOT NULL,
    definition_sha256 TEXT NOT NULL CHECK (typeof(definition_sha256) = 'text' AND length(definition_sha256) = 64 AND length(CAST(definition_sha256 AS BLOB)) = 64 AND definition_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL,
    PRIMARY KEY (profile_id, revision)
) WITHOUT ROWID;
CREATE TRIGGER agent_profile_revisions_no_update BEFORE UPDATE ON agent_profile_revisions
BEGIN SELECT RAISE(ABORT, 'agent profile revisions are immutable'); END;
CREATE TRIGGER agent_profile_revisions_no_delete BEFORE DELETE ON agent_profile_revisions
BEGIN SELECT RAISE(ABORT, 'agent profile revisions are immutable'); END;
CREATE TRIGGER agent_profile_revisions_no_replace BEFORE INSERT ON agent_profile_revisions
WHEN EXISTS (SELECT 1 FROM agent_profile_revisions WHERE profile_id = NEW.profile_id AND revision = NEW.revision)
BEGIN SELECT RAISE(ABORT, 'agent profile revisions are immutable'); END;
-- The crosswalk: a principal and what it is. A quarantined association is kept from
-- autonomous dispatch; revocation is final.
CREATE TABLE identity_associations (
    id TEXT PRIMARY KEY NOT NULL CHECK (typeof(id) = 'text' AND length(id) > 0),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    provider_account_id TEXT REFERENCES provider_accounts(id),
    client_registration_id TEXT REFERENCES client_registrations(id),
    worker_instance_id TEXT REFERENCES worker_instances(id),
    profile_id TEXT,
    profile_revision INTEGER,
    state TEXT NOT NULL CHECK (state IN ('active', 'quarantined', 'revoked')),
    reason TEXT,
    revoked_reason TEXT,
    migration_run TEXT REFERENCES identity_migration_runs(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (profile_id, profile_revision) REFERENCES agent_profile_revisions(profile_id, revision),
    CHECK ((profile_id IS NULL) = (profile_revision IS NULL)),
    CHECK (profile_revision IS NULL OR (typeof(profile_revision) = 'integer' AND profile_revision >= 1)),
    CHECK (state <> 'active' OR (provider_account_id IS NOT NULL AND client_registration_id IS NOT NULL))
) WITHOUT ROWID;
CREATE UNIQUE INDEX identity_associations_current ON identity_associations(principal_id)
    WHERE state <> 'revoked';
CREATE TRIGGER identity_associations_revocation_final BEFORE UPDATE ON identity_associations
WHEN OLD.state = 'revoked'
BEGIN SELECT RAISE(ABORT, 'a revoked association stays revoked'); END;
CREATE TRIGGER identity_associations_no_delete BEFORE DELETE ON identity_associations
BEGIN SELECT RAISE(ABORT, 'associations are never deleted'); END;
CREATE TRIGGER identity_associations_no_replace BEFORE INSERT ON identity_associations
WHEN EXISTS (SELECT 1 FROM identity_associations WHERE id = NEW.id) OR (NEW.state <> 'revoked' AND EXISTS (SELECT 1 FROM identity_associations WHERE principal_id = NEW.principal_id AND state <> 'revoked'))
BEGIN SELECT RAISE(ABORT, 'associations cannot be replaced'); END;
CREATE TRIGGER identity_associations_immutable_fields BEFORE UPDATE ON identity_associations
WHEN NEW.id <> OLD.id OR NEW.principal_id <> OLD.principal_id OR NEW.migration_run IS NOT OLD.migration_run OR NEW.created_at <> OLD.created_at
BEGIN SELECT RAISE(ABORT, 'association identity and provenance are immutable'); END;
CREATE TRIGGER identity_associations_active_valid_insert BEFORE INSERT ON identity_associations
WHEN NEW.state = 'active' AND (NOT EXISTS (SELECT 1 FROM provider_accounts WHERE id = NEW.provider_account_id AND state = 'active') OR NOT EXISTS (SELECT 1 FROM client_registrations WHERE id = NEW.client_registration_id AND state = 'active' AND attestation = 'attested') OR (NEW.worker_instance_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM worker_instances WHERE id = NEW.worker_instance_id AND state = 'active' AND client_registration_id = NEW.client_registration_id)))
BEGIN SELECT RAISE(ABORT, 'active association requires active account, active attested client, and matching active worker'); END;
CREATE TRIGGER identity_associations_active_valid_update BEFORE UPDATE ON identity_associations
WHEN OLD.state <> 'revoked' AND NEW.state = 'active' AND (NOT EXISTS (SELECT 1 FROM provider_accounts WHERE id = NEW.provider_account_id AND state = 'active') OR NOT EXISTS (SELECT 1 FROM client_registrations WHERE id = NEW.client_registration_id AND state = 'active' AND attestation = 'attested') OR (NEW.worker_instance_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM worker_instances WHERE id = NEW.worker_instance_id AND state = 'active' AND client_registration_id = NEW.client_registration_id)))
BEGIN SELECT RAISE(ABORT, 'active association requires active account, active attested client, and matching active worker'); END;
CREATE TRIGGER provider_accounts_guard_active_assoc BEFORE UPDATE ON provider_accounts
WHEN NEW.state <> 'active' AND EXISTS (SELECT 1 FROM identity_associations WHERE provider_account_id = OLD.id AND state = 'active')
BEGIN SELECT RAISE(ABORT, 'provider account has active associations'); END;
CREATE TRIGGER client_registrations_guard_active_assoc BEFORE UPDATE ON client_registrations
WHEN (NEW.state <> 'active' OR NEW.attestation <> 'attested') AND EXISTS (SELECT 1 FROM identity_associations WHERE client_registration_id = OLD.id AND state = 'active')
BEGIN SELECT RAISE(ABORT, 'client registration has active associations'); END;
CREATE TRIGGER worker_instances_guard_active_assoc BEFORE UPDATE ON worker_instances
WHEN (NEW.state <> 'active' OR NEW.client_registration_id <> OLD.client_registration_id) AND EXISTS (SELECT 1 FROM identity_associations WHERE worker_instance_id = OLD.id AND state = 'active')
BEGIN SELECT RAISE(ABORT, 'worker instance has active associations'); END;
"""),
    # OmniLink Vault (phase 5.3). Numbered 12: AC-M1-B (#69) took 11 first, as agreed.
    (12, """
-- OmniLink Vault (phase 5.3): a binding's secret is either a 0600 file beside the
-- database (secret_file) or a vault reference (secret_ref,
-- ``omnilink/upstreams/<namespace>/principals/<principal>#<field>``), exactly one.
-- The reference is not a secret; the value is read from the vault at use time and
-- never stored. The table is rebuilt (SQLite cannot relax NOT NULL in place), with
-- foreign keys off; ``Store.migrate`` checks them all before commit.
CREATE TABLE principal_credentials_rebuilt (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    upstream_id TEXT NOT NULL REFERENCES upstreams(id),
    upstream_revision INTEGER NOT NULL,
    header TEXT NOT NULL,
    scheme TEXT,
    secret_file TEXT,
    secret_ref TEXT,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    reason TEXT,
    set_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK ((secret_file IS NULL) != (secret_ref IS NULL))
);
INSERT INTO principal_credentials_rebuilt (id, principal_id, upstream_id, upstream_revision, header, scheme,
                                       secret_file, secret_ref, state, reason, set_by, created_at, updated_at)
SELECT id, principal_id, upstream_id, upstream_revision, header, scheme, secret_file, NULL, state, reason, set_by,
       created_at, updated_at FROM principal_credentials;
DROP TABLE principal_credentials;
ALTER TABLE principal_credentials_rebuilt RENAME TO principal_credentials;
CREATE UNIQUE INDEX principal_credentials_active ON principal_credentials(principal_id, upstream_id)
    WHERE state = 'active';
CREATE TRIGGER principal_credentials_revocation_final BEFORE UPDATE ON principal_credentials
WHEN OLD.state = 'revoked'
BEGIN SELECT RAISE(ABORT, 'a revoked credential stays revoked'); END;
"""),
    (13, """
-- A client's display name: a label an administrator can change. The id stays the
-- client's identity everywhere (grants, sign-ins, delegations, audit); nothing is
-- decided by the name.
ALTER TABLE principals ADD COLUMN display_name TEXT
    CHECK (display_name IS NULL OR (typeof(display_name) = 'text' AND length(display_name) BETWEEN 1 AND 64));
"""),
    (14, """
-- OmniLink Vault, phase 5c.1: agent and CLI access. Never a secret value here.
-- Each principal's own backend identity: an AppRole on approle-agents/ or
-- approle-services/, its role_id and secret_id in OmniLink's own 0600 files beside the
-- database (the paths below), used only by OmniLink on that principal's behalf.
CREATE TABLE vault_identities (
    principal_id TEXT PRIMARY KEY REFERENCES principals(id),
    mount TEXT NOT NULL CHECK (mount IN ('approle-agents', 'approle-services')),
    role_id_file TEXT NOT NULL,
    secret_id_file TEXT NOT NULL,
    suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0, 1)),
    set_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
-- What each principal may do, by path prefix (secret/<project>/[...]/) and operation.
-- Default deny: no row, no access. approval: none, or every write or read held for
-- the owner (5c.4). public_route: usable by the MCP tools on the public route (5c.3).
CREATE TABLE vault_grants (
    id INTEGER PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    prefix TEXT NOT NULL,
    operations TEXT NOT NULL,
    approval TEXT NOT NULL DEFAULT 'none' CHECK (approval IN ('none', 'writes', 'reads')),
    public_route INTEGER NOT NULL DEFAULT 0 CHECK (public_route IN (0, 1)),
    created_by TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX vault_grants_one ON vault_grants(principal_id, prefix);
-- The name map: jarvis-secret-style flat names to a path and field (replaces
-- APPROVED_NAMES). A name grants nothing by itself: the caller's grant still decides.
CREATE TABLE vault_names (
    name TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    field TEXT NOT NULL,
    created_at TEXT NOT NULL
);
-- Per-principal rate limits (defaults: 120 reads and 30 writes an hour).
CREATE TABLE vault_limits (
    principal_id TEXT PRIMARY KEY REFERENCES principals(id),
    reads_per_hour INTEGER NOT NULL CHECK (reads_per_hour >= 0),
    writes_per_hour INTEGER NOT NULL CHECK (writes_per_hour >= 0)
);
-- The global kill switch: all principals' vault access suspended.
CREATE TABLE vault_switch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    suspended INTEGER NOT NULL CHECK (suspended IN (0, 1)),
    updated_at TEXT
);
INSERT INTO vault_switch (id, suspended) VALUES (1, 0);
CREATE TRIGGER vault_switch_no_delete BEFORE DELETE ON vault_switch
BEGIN SELECT RAISE(ABORT, 'vault_switch cannot be deleted'); END;
"""),
    (15, """
-- OmniLink Vault, phase 5c.4: operations held for the owner's approval. Never a secret
-- value here: a write is bound to value_mac, an HMAC-SHA256 of its value under a key
-- in OmniLink's own 0600 file beside the database, never shown or audited.
-- Pending entries expire after 24 hours; an approved one is released once.
CREATE TABLE vault_held (
    id TEXT PRIMARY KEY CHECK (length(id) = 24),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    operation TEXT NOT NULL CHECK (operation IN ('read', 'list', 'write', 'delete')),
    target TEXT NOT NULL,
    cas INTEGER CHECK (cas IS NULL OR cas >= 0),
    value_mac TEXT CHECK (value_mac IS NULL OR length(value_mac) = 64),
    interface TEXT NOT NULL,
    route TEXT NOT NULL CHECK (route IN ('private', 'public')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'released', 'expired')),
    decided_by TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX vault_held_by_state ON vault_held(state, principal_id);
-- The principal's name in the backend (vault_admin add-principal KIND NAME: the AppRole
-- NAME and the entity principal-NAME), for the Access page's g-* membership sync.
-- NULL: the OmniLink principal id.
ALTER TABLE vault_identities ADD COLUMN backend_name TEXT
    CHECK (backend_name IS NULL OR (length(backend_name) BETWEEN 2 AND 41 AND backend_name NOT GLOB '*[^a-z0-9-]*'));
-- A decided entry stays decided: denied, released and expired are final, and an
-- approval cannot return to pending or change what it approved.
CREATE TRIGGER vault_held_final BEFORE UPDATE ON vault_held
WHEN OLD.state IN ('denied', 'released', 'expired')
  OR (OLD.state = 'approved' AND NEW.state NOT IN ('released', 'expired'))
  OR NEW.id IS NOT OLD.id OR NEW.principal_id IS NOT OLD.principal_id OR NEW.operation IS NOT OLD.operation
  OR NEW.target IS NOT OLD.target OR NEW.cas IS NOT OLD.cas OR NEW.value_mac IS NOT OLD.value_mac
  OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT, 'a held vault operation cannot be changed this way'); END;
"""),
    (16, """
-- Dedicated connectors (Phase C0; docs/dedicated-connectors.md). Never a secret here.
-- One active connector instance per principal (unconditional partial unique index);
-- retirement is final; post-commit cleanup is tracked in a durable, lease-fenced outbox.
CREATE TABLE connector_instances (
    id TEXT PRIMARY KEY NOT NULL CHECK (typeof(id) = 'text' AND length(id) > 0),
    connector_id TEXT NOT NULL CHECK (typeof(connector_id) = 'text' AND length(connector_id) > 0),
    installed_version TEXT NOT NULL CHECK (typeof(installed_version) = 'text' AND length(installed_version) > 0),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    principal_ownership TEXT NOT NULL CHECK (principal_ownership IN ('dedicated', 'shared_legacy')),
    provider_account_id TEXT REFERENCES provider_accounts(id),
    client_registration_id TEXT REFERENCES client_registrations(id),
    oauth_grant_id TEXT REFERENCES oauth_grants(id),
    auth_mode TEXT NOT NULL CHECK (auth_mode IN ('oauth2_pkce', 'static_bearer')),
    state TEXT NOT NULL CHECK (state IN (
        'staged', 'pending_consent', 'active', 'degraded', 'outdated',
        'retiring', 'retiring_pending_file_removal', 'retired'
    )),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    retired_at TEXT,
    retired_reason TEXT
) WITHOUT ROWID;
CREATE UNIQUE INDEX connector_instances_active_principal ON connector_instances(principal_id)
    WHERE state != 'retired';
CREATE TRIGGER connector_instances_no_delete BEFORE DELETE ON connector_instances
BEGIN SELECT RAISE(ABORT, 'connector instances are never deleted'); END;
CREATE TRIGGER connector_instances_no_replace BEFORE INSERT ON connector_instances
WHEN EXISTS (SELECT 1 FROM connector_instances WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'connector instances cannot be replaced'); END;
CREATE TRIGGER connector_instances_immutable BEFORE UPDATE ON connector_instances
WHEN NEW.id <> OLD.id OR NEW.connector_id <> OLD.connector_id OR NEW.principal_id <> OLD.principal_id
  OR NEW.principal_ownership <> OLD.principal_ownership OR NEW.created_at <> OLD.created_at
BEGIN SELECT RAISE(ABORT, 'connector instance identity and ownership are immutable'); END;
CREATE TRIGGER connector_instances_retirement_final BEFORE UPDATE ON connector_instances
WHEN OLD.state = 'retired'
  OR (OLD.state IN ('retiring', 'retiring_pending_file_removal')
      AND NEW.state NOT IN ('retiring', 'retiring_pending_file_removal', 'retired'))
BEGIN SELECT RAISE(ABORT, 'connector retirement is final'); END;
-- Conclusively attributed OAuth grants bound to a connector instance (never guessed by
-- untrusted client_name). Unattributed grants on a shared_legacy principal stay outside
-- this table and are never auto-revoked during connector retirement.
CREATE TABLE connector_instance_grants (
    connector_instance_id TEXT NOT NULL REFERENCES connector_instances(id),
    oauth_grant_id TEXT NOT NULL REFERENCES oauth_grants(id),
    attribution_source TEXT NOT NULL CHECK (attribution_source IN ('enrollment', 'admin_plan')),
    created_by TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (connector_instance_id, oauth_grant_id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX connector_instance_grants_unique_grant ON connector_instance_grants(oauth_grant_id);
CREATE TRIGGER connector_instance_grants_no_delete BEFORE DELETE ON connector_instance_grants
BEGIN SELECT RAISE(ABORT, 'connector grant attributions are never deleted'); END;
CREATE TRIGGER connector_instance_grants_no_update BEFORE UPDATE ON connector_instance_grants
BEGIN SELECT RAISE(ABORT, 'connector grant attributions are immutable'); END;
CREATE TRIGGER connector_instance_grants_no_replace BEFORE INSERT ON connector_instance_grants
WHEN EXISTS (SELECT 1 FROM connector_instance_grants
             WHERE connector_instance_id = NEW.connector_instance_id AND oauth_grant_id = NEW.oauth_grant_id)
BEGIN SELECT RAISE(ABORT, 'connector grant attributions cannot be replaced'); END;
-- Durable, lease-fenced post-commit retirement outbox: zero disk or network I/O inside
-- SQLite transactions; monotonic lease_epoch fences expired workers; never holds secrets.
CREATE TABLE connector_retirement_tasks (
    task_id TEXT PRIMARY KEY NOT NULL CHECK (typeof(task_id) = 'text' AND length(task_id) > 0),
    connector_instance_id TEXT NOT NULL REFERENCES connector_instances(id),
    task_kind TEXT NOT NULL CHECK (task_kind IN ('upstream_rfc7009_revoke', 'delete_secret_file')),
    target_ref TEXT NOT NULL CHECK (typeof(target_ref) = 'text' AND length(target_ref) > 0),
    depends_on_task_id TEXT REFERENCES connector_retirement_tasks(task_id),
    status TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'done', 'failed', 'acknowledged')),
    lease_epoch INTEGER NOT NULL DEFAULT 0 CHECK (typeof(lease_epoch) = 'integer' AND lease_epoch >= 0),
    lease_token TEXT,
    leased_until REAL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (typeof(attempts) = 'integer' AND attempts >= 0),
    last_error_code TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) WITHOUT ROWID;
CREATE UNIQUE INDEX connector_retirement_tasks_unique_target
    ON connector_retirement_tasks(connector_instance_id, task_kind, target_ref);
CREATE INDEX connector_retirement_tasks_by_instance
    ON connector_retirement_tasks(connector_instance_id, status);
CREATE TRIGGER connector_retirement_tasks_no_delete BEFORE DELETE ON connector_retirement_tasks
BEGIN SELECT RAISE(ABORT, 'retirement tasks are never deleted'); END;
CREATE TRIGGER connector_retirement_tasks_no_replace BEFORE INSERT ON connector_retirement_tasks
WHEN EXISTS (SELECT 1 FROM connector_retirement_tasks WHERE task_id = NEW.task_id)
BEGIN SELECT RAISE(ABORT, 'retirement tasks cannot be replaced'); END;
CREATE TRIGGER connector_retirement_tasks_immutable BEFORE UPDATE ON connector_retirement_tasks
WHEN NEW.task_id <> OLD.task_id OR NEW.connector_instance_id <> OLD.connector_instance_id
  OR NEW.task_kind <> OLD.task_kind OR NEW.target_ref <> OLD.target_ref
  OR NEW.depends_on_task_id IS NOT OLD.depends_on_task_id OR NEW.created_at <> OLD.created_at
  OR NEW.lease_epoch < OLD.lease_epoch OR NEW.attempts < OLD.attempts
BEGIN SELECT RAISE(ABORT, 'retirement task identity and fencing counters are immutable'); END;
CREATE TRIGGER connector_retirement_tasks_terminal BEFORE UPDATE ON connector_retirement_tasks
WHEN OLD.status IN ('done', 'acknowledged')
BEGIN SELECT RAISE(ABORT, 'a completed retirement task is final'); END;
"""),
]


class StoreError(RuntimeError):
    pass


KEEP_PRE_MIGRATION = 5


def backup_directory(database: str | os.PathLike) -> Path:
    """``<database>.backups``: this user's only (0700), created when needed."""
    path = Path(f"{os.path.realpath(os.fspath(database))}.backups")
    path.mkdir(mode=0o700, exist_ok=True)
    if path.stat().st_mode & 0o077:
        raise StoreError("the backup directory is accessible to other users; set its mode to 0700")
    return path


LATEST = max(v for v, _ in MIGRATIONS)

# The schema contract checked on every open and restore: a database that carries a
# supported version number but lacks these objects is refused.
REQUIRED = {
    "table": {"upstreams", "catalogue_snapshots", "capabilities", "principals", "groups", "group_members",
              "grants", "policy_state", "audit_events", "contexts", "tasks", "task_operators", "task_claims",
              "task_events", "config_state", "admins", "admin_logins", "login_lockout", "oauth_clients",
              "oauth_grants", "oauth_codes", "oauth_tokens", "delegations", "guardrails",
              "principal_credentials", "provider_accounts", "client_registrations", "worker_instances",
              "agent_profile_revisions", "identity_migration_runs", "identity_associations",
              "vault_identities", "vault_grants", "vault_names", "vault_limits", "vault_switch",
              "vault_held", "connector_instances", "connector_instance_grants", "connector_retirement_tasks"},
    "trigger": {"audit_events_no_update", "audit_events_no_delete", "audit_events_no_replace",
                "task_events_no_update", "task_events_no_delete", "task_events_no_replace",
                "config_state_one_way", "config_state_no_delete", "admins_token_not_a_client",
                "admins_token_not_a_client_update", "principals_token_not_an_admin",
                "principals_token_not_an_admin_update", "oauth_grants_revocation_final",
                "login_lockout_no_delete", "delegations_revocation_final",
                "principal_credentials_revocation_final", "agent_profile_revisions_no_update",
                "agent_profile_revisions_no_delete", "agent_profile_revisions_no_replace",
                "identity_migration_runs_no_delete", "identity_migration_runs_no_replace",
                "identity_migration_runs_immutable", "provider_accounts_no_delete",
                "provider_accounts_no_replace", "provider_accounts_id_immutable",
                "provider_accounts_guard_active_assoc", "client_registrations_no_delete",
                "client_registrations_no_replace", "client_registrations_id_immutable",
                "client_registrations_guard_active_assoc", "client_registrations_guard_active_worker",
                "worker_instances_no_delete", "worker_instances_no_replace",
                "worker_instances_id_immutable", "worker_instances_active_valid_insert",
                "worker_instances_active_valid_update", "worker_instances_guard_active_assoc",
                "identity_associations_revocation_final", "identity_associations_no_delete",
                "identity_associations_no_replace", "identity_associations_immutable_fields",
                "identity_associations_active_valid_insert",
                "identity_associations_active_valid_update", "vault_switch_no_delete", "vault_held_final",
                "connector_instances_no_delete", "connector_instances_no_replace",
                "connector_instances_immutable", "connector_instances_retirement_final",
                "connector_instance_grants_no_delete", "connector_instance_grants_no_update",
                "connector_instance_grants_no_replace", "connector_retirement_tasks_no_delete",
                "connector_retirement_tasks_no_replace", "connector_retirement_tasks_immutable",
                "connector_retirement_tasks_terminal"},
    "index": {"upstreams_active_namespace", "grants_by_subject", "tasks_upstream_ref", "tasks_request_id",
              "delegations_active", "principal_credentials_active", "identity_associations_current",
              "vault_grants_one", "vault_held_by_state", "connector_instances_active_principal",
              "connector_instance_grants_unique_grant", "connector_retirement_tasks_unique_target",
              "connector_retirement_tasks_by_instance"},
}
# Columns a migration adds to a table that existed before it, as (schema, table, column).
# The names in REQUIRED cannot show that such a migration ran. Development branches used
# schemas 12 (mission profiles) and 13 (Vault) for other migrations: a database made by
# one of them says 12 or 13 but lacks the column.
MIGRATED_COLUMNS = ((12, "principal_credentials", "secret_ref"), (13, "principals", "display_name"),
                    (15, "vault_identities", "backend_name"))
# Security-critical objects whose definitions must match the migrations exactly: a
# same-named but altered trigger (for example one made a no-op) or a non-unique
# index is refused.
EXACT = {"audit_events_no_update", "audit_events_no_delete", "audit_events_no_replace",
         "task_events_no_update", "task_events_no_delete", "task_events_no_replace",
         "upstreams_active_namespace", "tasks_upstream_ref", "tasks_request_id",
         "config_state_one_way", "config_state_no_delete", "admins_token_not_a_client",
         "admins_token_not_a_client_update", "principals_token_not_an_admin",
         "principals_token_not_an_admin_update", "oauth_grants_revocation_final", "login_lockout_no_delete",
         "delegations_active", "delegations_revocation_final", "principal_credentials_active",
         "principal_credentials_revocation_final", "agent_profile_revisions_no_update",
         "agent_profile_revisions_no_delete", "agent_profile_revisions_no_replace",
         "identity_migration_runs_no_delete", "identity_migration_runs_no_replace",
         "identity_migration_runs_immutable", "provider_accounts_no_delete",
         "provider_accounts_no_replace", "provider_accounts_id_immutable",
         "provider_accounts_guard_active_assoc", "client_registrations_no_delete",
         "client_registrations_no_replace", "client_registrations_id_immutable",
         "client_registrations_guard_active_assoc", "client_registrations_guard_active_worker",
         "worker_instances_no_delete", "worker_instances_no_replace",
         "worker_instances_id_immutable", "worker_instances_active_valid_insert",
         "worker_instances_active_valid_update", "worker_instances_guard_active_assoc",
         "identity_associations_current", "identity_associations_revocation_final",
         "identity_associations_no_delete", "identity_associations_no_replace",
         "identity_associations_immutable_fields", "identity_associations_active_valid_insert",
         "identity_associations_active_valid_update", "vault_grants_one", "vault_switch_no_delete",
         "vault_held_final", "connector_instances_active_principal",
         "connector_instances_no_delete", "connector_instances_no_replace",
         "connector_instances_immutable", "connector_instances_retirement_final",
         "connector_instance_grants_unique_grant", "connector_instance_grants_no_delete",
         "connector_instance_grants_no_update", "connector_instance_grants_no_replace",
         "connector_retirement_tasks_unique_target", "connector_retirement_tasks_no_delete",
         "connector_retirement_tasks_no_replace", "connector_retirement_tasks_immutable",
         "connector_retirement_tasks_terminal"}


def _create_exclusive(path: Path) -> None:
    """Create an empty file only this user can read; fail if anything exists there."""
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError as exc:
        raise StoreError(f"{path} already exists") from exc


def _unlink_quietly(path: Path) -> None:
    for candidate in (path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm"),
                      path.with_name(path.name + "-journal")):
        with contextlib.suppress(FileNotFoundError):
            candidate.unlink()


def _check_permissions(path: Path) -> None:
    """The database must belong to this user and be inaccessible to anyone else."""
    st = os.stat(path)
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise StoreError(f"{path} is not owned by the current user")
    if st.st_mode & 0o077:
        raise StoreError(f"{path} is accessible to other users; set mode 0600")


def _check_database(conn: sqlite3.Connection) -> None:
    result = conn.execute("PRAGMA quick_check").fetchone()[0]
    if result != "ok":
        raise StoreError(f"database failed its integrity check: {result}")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if not 1 <= version <= LATEST:
        raise StoreError(f"not an OmniLink database of a supported schema (version {version})")


class Store:
    """A single SQLite connection used by one process; all access is serialized.

    The database file, its WAL and shared-memory files, and backups are owned by
    the OmniLink service account and must not be writable by anyone else: the
    append-only audit triggers protect against application mistakes, not against
    someone who can write the file directly.
    """

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._reading = False
        self._depth = 0          # open write transactions (outermost plus savepoints)
        self.pre_migration_backup: Path | None = None   # 5c-4: set when opening migrated an existing database
        if not self.path.exists():
            with contextlib.suppress(StoreError):  # another process may create it first
                _create_exclusive(self.path)
        _check_permissions(self.path)
        self._conn = sqlite3.connect(self.path, isolation_level=None,
                                     timeout=BUSY_TIMEOUT_MS / 1000, check_same_thread=False)
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA recursive_triggers = ON")
            self._conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
            self._initialize()
        except BaseException:
            self._conn.close()
            raise

    def _initialize(self) -> None:
        """Switch to WAL and migrate. While a new database is still in rollback-journal
        mode, SQLite reports "locked" at once (without waiting for the busy timeout)
        when two connections could otherwise deadlock, so concurrent first opens are
        retried with backoff, within the same overall busy timeout."""
        deadline = time.monotonic() + BUSY_TIMEOUT_MS / 1000
        delay = 0.005
        try:
            while True:
                # Each SQLite busy wait is bounded by what is left of the overall budget.
                remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
                self._conn.execute(f"PRAGMA busy_timeout = {remaining_ms}")
                try:
                    mode = self._conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
                    if mode.lower() != "wal":
                        raise StoreError(f"WAL journal mode unavailable (got {mode}); use a local filesystem")
                    self.migrate()
                    break
                except sqlite3.OperationalError as exc:
                    transient = "locked" in str(exc) or "busy" in str(exc)
                    if not transient or time.monotonic() + delay > deadline:
                        raise
                    time.sleep(delay)
                    delay = min(delay * 2, 0.2)
        finally:
            self._conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        self._check_contract()

    def _check_contract(self) -> None:
        with self._lock:
            present: dict[str, set] = {}
            for row in self._conn.execute("SELECT type, name FROM sqlite_master"):
                present.setdefault(row[0], set()).add(row[1])
            for kind, names in REQUIRED.items():
                missing = names - present.get(kind, set())
                if missing:
                    raise StoreError(f"database is missing required {kind}s: {sorted(missing)}")
            expected = _expected_definitions()
            for name, sql in self._conn.execute(
                    "SELECT name, sql FROM sqlite_master WHERE name IN (%s)" % ",".join("?" * len(EXACT)),
                    tuple(sorted(EXACT))):
                if _normalize(sql) != expected[name]:
                    raise StoreError(f"database object {name} does not match its required definition")
            if [tuple(r) for r in self._conn.execute("SELECT id FROM policy_state")] != [(1,)]:
                raise StoreError("database policy state is not a single row")
            modes = [tuple(r) for r in self._conn.execute("SELECT id, mode FROM config_state")]
            if len(modes) != 1 or modes[0][0] != 1 or modes[0][1] not in ("file", "registry"):
                raise StoreError("database configuration mode is not a single valid row")
            if [tuple(r) for r in self._conn.execute("SELECT id FROM login_lockout")] != [(1,)]:
                raise StoreError("database login lockout is not a single row")
            switches = [tuple(r) for r in self._conn.execute("SELECT id, suspended FROM vault_switch")]
            if (len(switches) != 1 or switches[0][0] != 1
                    or type(switches[0][1]) is not int or switches[0][1] not in (0, 1)):
                raise StoreError("database vault switch is not a single valid row")
            if self._conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise StoreError("database fails its foreign-key check")

    @property
    def configuration_mode(self) -> str:
        """``file`` or ``registry`` (3b): who owns the configuration."""
        return self.query_one("SELECT mode FROM config_state WHERE id = 1")["mode"]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @property
    def schema_version(self) -> int:
        with self._lock:
            return self._conn.execute("PRAGMA user_version").fetchone()[0]

    def _rollback(self) -> None:
        # Never mask the error that caused the rollback.
        if self._conn.in_transaction:
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute("ROLLBACK")

    def _check_history(self, version: int) -> None:
        """Refuse a database whose version number was given by another build's migrations,
        before it is backed up or migrated: the migrations it skipped would never run."""
        for since, table, column in MIGRATED_COLUMNS:
            if version >= since and column not in {
                    r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")}:
                raise StoreError(f"this database was made by a different build of schema {since}: {table} has no "
                                 f"{column}. Restore the pre-migration backup made before that schema")

    def migrate(self) -> None:
        """Apply pending migrations. The version is read under the write lock, so two
        processes opening a new database cannot both apply the same migration.

        Migrations that rebuild a table run as SQLite documents for that: foreign
        keys are off while the migration runs (a table referred to by others is
        dropped and its replacement renamed into place), and the whole database must
        pass ``foreign_key_check`` before the migration commits; then they are on
        again. A violation rolls everything back."""
        with self._lock:
            before = self._conn.execute("PRAGMA user_version").fetchone()[0]
            self._check_history(before)
            if 1 <= before < LATEST:
                # 5c-4: an existing database is backed up, verified, before it is migrated;
                # rolling an upgrade back is restoring this copy with the previous release.
                self.pre_migration_backup = self._pre_migration_backup(before)
            self._conn.execute("PRAGMA foreign_keys = OFF")     # only takes effect outside a transaction
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    current = self._conn.execute("PRAGMA user_version").fetchone()[0]
                    if current > LATEST:
                        raise StoreError(f"database schema {current} is newer than this OmniLink ({LATEST})")
                    for version, sql in MIGRATIONS:
                        if version <= current:
                            continue
                        for statement in _split_sql(sql):
                            self._conn.execute(statement)
                        self._conn.execute(f"PRAGMA user_version = {version}")
                    if self._conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
                        raise StoreError("a migration left a foreign-key violation")
                    self._conn.execute("COMMIT")
                except BaseException:
                    self._rollback()
                    raise
            finally:
                self._conn.execute("PRAGMA foreign_keys = ON")

    def _pre_migration_backup(self, version: int) -> Path:
        """``<database>.backups/pre-schema-<from>-<to>-<time>.db``, verified; the newest
        ``KEEP_PRE_MIGRATION`` are kept. A backup that fails stops the migration."""
        directory = backup_directory(self.path)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        target = directory / f"pre-schema-{version}-{LATEST}-{stamp}.db"
        n = 1
        while target.exists():
            n += 1
            target = directory / f"pre-schema-{version}-{LATEST}-{stamp}-{n}.db"
        try:
            path = self.verified_backup(target)
        except (OSError, sqlite3.Error, StoreError) as exc:
            raise StoreError(f"the pre-migration backup failed ({type(exc).__name__}); nothing was migrated") from exc
        kept = sorted(directory.glob("pre-schema-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in kept[KEEP_PRE_MIGRATION:]:
            _unlink_quietly(old)
        return path

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """An immediate write transaction; everything inside commits or rolls back
        together, including when COMMIT itself fails (for example a deferred
        foreign-key violation or an I/O error).

        Transactions nest: an inner one is a savepoint inside the outer one, so a
        caller can make several registry changes atomically (an inner failure that
        the caller handles rolls back only that inner change; an unhandled one rolls
        back everything)."""
        with self._lock:
            if self._depth:
                name = f"sp{self._depth}"
                self._conn.execute(f"SAVEPOINT {name}")
                self._depth += 1
                try:
                    yield self._conn
                    self._conn.execute(f"RELEASE {name}")
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        self._conn.execute(f"ROLLBACK TO {name}")
                        self._conn.execute(f"RELEASE {name}")
                    raise
                finally:
                    self._depth -= 1
                return
            self._conn.execute("BEGIN IMMEDIATE")
            self._depth = 1
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise
            finally:
                self._depth = 0

    @contextlib.contextmanager
    def snapshot(self) -> Iterator[sqlite3.Connection]:
        """A read transaction: every query inside sees one consistent state. It is
        always ended with ROLLBACK, so nothing done inside can be committed. Inside
        a write transaction it reads that transaction's own state, and inside another
        snapshot it joins that snapshot."""
        with self._lock:
            if self._depth or self._reading:
                yield self._conn
                return
            self._conn.execute("BEGIN")
            self._reading = True
            try:
                yield self._conn
            finally:
                self._reading = False
                self._rollback()

    @contextlib.contextmanager
    def exclusive(self) -> Iterator[None]:
        """Hold this process's store lock without opening any SQLite transaction: no
        other thread reads or writes through this store until the block ends (the
        instance lock excludes other processes). Transactions, backups and snapshots
        taken inside it by the same thread nest within it."""
        with self._lock:
            yield

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        """A locked read: never observes another thread's open transaction."""
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def query_one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def backup(self, destination: str | os.PathLike) -> Path:
        """A consistent, self-contained copy (rollback journal mode) using SQLite's
        online backup API. The destination is created exclusively with mode 0600 and
        removed again if anything fails."""
        destination = Path(destination)
        _create_exclusive(destination)
        try:
            target = sqlite3.connect(destination)
            try:
                with self._lock:
                    self._conn.backup(target)
                target.execute("PRAGMA journal_mode = DELETE")
                _check_database(target)
            finally:
                target.close()
        except BaseException:
            _unlink_quietly(destination)
            raise
        return destination

    def verified_backup(self, destination: str | os.PathLike) -> Path:
        """A backup proven to hold exactly what the database held at one moment, taken
        online (5c-4): inside one read transaction (a WAL snapshot), a digest of every
        row of every table is taken, the snapshot is copied with SQLite's backup API,
        and the same digest is taken from the copy, opened read-only. Other processes,
        a running gateway included, keep writing meanwhile; the copy is of the snapshot.
        Any difference removes the backup and raises."""
        with self._lock:
            own = not self._conn.in_transaction
            if own:
                self._conn.execute("BEGIN")                       # deferred: a read snapshot
            try:
                live = _digest(self._conn)
                path = self.backup(destination)
            finally:
                if own:
                    self._conn.execute("COMMIT")
            try:
                copy = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
                try:
                    _check_database(copy)
                    copied = _digest(copy)
                finally:
                    copy.close()
                if copied != live:
                    raise StoreError("the backup does not match the database")
            except BaseException:
                _unlink_quietly(path)
                raise
        return path

    @classmethod
    def restore(cls, backup: str | os.PathLike, path: str | os.PathLike) -> "Store":
        """Restore a validated backup into a new database path. The backup is opened
        read-only and must exist, pass an integrity check and carry a supported schema;
        an existing destination is never overwritten."""
        backup, path = Path(backup), Path(path)
        if not backup.is_file():
            raise StoreError("backup not found")
        source = sqlite3.connect(f"{backup.resolve().as_uri()}?mode=ro", uri=True)
        try:
            _check_database(source)
            _create_exclusive(path)
            try:
                target = sqlite3.connect(path)
                try:
                    source.backup(target)
                    _check_database(target)
                finally:
                    target.close()
            except BaseException:
                _unlink_quietly(path)
                raise
        finally:
            source.close()
        try:
            return cls(path)
        except BaseException:
            _unlink_quietly(path)   # a restored copy that fails the schema contract is not kept
            raise


def _digest(conn: sqlite3.Connection) -> str:
    """SHA-256 over every row of every table (any schema version), in a fixed order.

    Ordinary tables are ordered by ``rowid`` (preserving historical digests).
    ``WITHOUT ROWID`` tables have no implicit ``rowid`` and are ordered by their
    declared ``PRIMARY KEY`` columns in key order (including composite keys).
    """
    import hashlib
    h = hashlib.sha256()
    without_rowid = {
        r[1] for r in conn.execute("PRAGMA table_list")
        if r[0] == "main" and r[2] == "table" and r[4] == 1
    }
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'"
                                         " AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    for table in tables:
        qtable = '"' + table.replace('"', '""') + '"'
        h.update(f"\0{table}\0".encode())
        info = conn.execute(f"PRAGMA table_info({qtable})").fetchall()
        columns = [r[1] for r in info]
        h.update(repr(columns).encode())
        if table in without_rowid:
            pk_cols = [r[1] for r in sorted((r for r in info if r[5] > 0), key=lambda r: r[5])]
            if not pk_cols:
                raise StoreError(f"WITHOUT ROWID table {table!r} has no primary key")
            order_by = ", ".join('"' + col.replace('"', '""') + '"' for col in pk_cols)
        else:
            order_by = "rowid"
        for row in conn.execute(f"SELECT * FROM {qtable} ORDER BY {order_by}"):
            h.update(repr(tuple(row)).encode())
    return h.hexdigest()


def _normalize(sql: str | None) -> str:
    return " ".join((sql or "").split()).rstrip(";").strip()


_EXPECTED: dict[str, str] = {}


def _expected_definitions() -> dict[str, str]:
    """The exact definitions of the security-critical objects, from the migrations."""
    if not _EXPECTED:
        for _, migration in MIGRATIONS:
            for statement in _split_sql(migration):
                lines = [line for line in statement.splitlines() if not line.strip().startswith("--")]
                text = _normalize("\n".join(lines))
                words = text.split()
                for name in EXACT:
                    if name in words[:6] and words[0] == "CREATE":
                        _EXPECTED[name] = text
    return _EXPECTED


def _split_sql(sql: str) -> list[str]:
    """Split a migration into statements, keeping trigger bodies intact."""
    statements, buffer = [], []
    for line in sql.splitlines():
        buffer.append(line)
        text = "\n".join(buffer).strip()
        if text and sqlite3.complete_statement(text):
            statements.append(text)
            buffer = []
    if "\n".join(buffer).strip():
        raise StoreError("incomplete SQL statement in migration")
    return statements
