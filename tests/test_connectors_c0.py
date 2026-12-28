"""Phase C0 Dedicated Connectors Qualification Suite (CG-1, CD-2, CD-5, CG-4, CG-4b, CG-6, CG-6a, CG-6b, CG-6c).

Follows the strict sequential qualification policy in docs/dedicated-connectors.md:
all tests use local synthetic gateways and test principals (never production credentials).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

import omnilink.contextbridge as cb
from omnilink import vault
from omnilink.connectors import (
    ConnectorConflictError,
    ConnectorManifestError,
    Connectors,
    ReconcileHooks,
    RetirementReconciler,
    load_manifest,
    manifest_schema_bytes,
    reconcile_offline,
    validate_manifest,
)
from omnilink.core.adapter import (
    Adapter,
    CancelResult,
    Event,
    EventKind,
    Features,
    Mode,
    Request,
    Result,
    TaskState,
    TaskUpdate,
)
from omnilink.core.dispatch import Denied, Dispatcher, StreamClosed
from omnilink.core.lock import InstanceLock
from omnilink.core.logins import Logins
from omnilink.core.model import CapabilityDescriptor, canonical_json
from omnilink.core.oauth import OAuthState, OAuthStateError, access_current
from omnilink.core.policy import Evaluator
from omnilink.auth import hash_token, new_token
from omnilink.core.registry import Registry, now
from omnilink.core.store import Store, StoreError
from omnilink.core.tasks import TaskLedger
from omnilink.front import credential_current
from omnilink.management import Management
from omnilink.oauth import OAuthSettings
from omnilink.principal_credentials import PrincipalCredentials
from omnilink.secrets_api import Secrets, SecretsError

from conftest import free_port
from test_consent_principal import choose, options, selected, sign_in, start
from test_front import Setup
from test_oauth import PASS, World, _code_from, exchange, listening

REPO_ROOT = Path(__file__).resolve().parents[1]


# -- Shared synthetic helpers -------------------------------------------------------------------------------

def _valid_manifest(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": "1.0",
        "connector_id": "generic-mcp",
        "provider": "generic",
        "display_name": "Generic MCP",
        "description": "Provider-independent MCP connector",
        "version": "1.0.0",
        "surface": "generic",
        "distribution": "config_installer",
        "protocols": ["mcp"],
        "auth_modes": ["oauth2_pkce_dcr", "static_bearer"],
        "canonical_redirect_uris": ["https://client.example.com/oauth/callback"],
        "canonical_redirect_hosts": ["client.example.com"],
        "client_metadata_hosts": ["client.example.com"],
        "recommended_calling_profile": "compact",
        "compatibility": {
            "min_gateway_version": "0.1.2",
            "max_tools_advisory": 40,
            "supports_rfc8707": True,
            "supports_refresh_rotation": True,
        },
        "skill_bundle": {
            "ref": "connectors/skills/generic-mcp/v1",
            "sha256": "a" * 64,
        },
        "qualification": {
            "tier": "experimental",
            "last_verified_platform": "generic-mcp-1.0",
        },
        "package_sha256": "b" * 64,
    }
    base.update(overrides)
    return base


def _seed_identity(store: Store, *, account_id: str, provider: str, account_name: str,
                   client_reg_id: str, principal_id: str) -> str:
    stamp = now()
    assoc_id = f"assoc-{uuid.uuid4().hex}"
    with store.transaction() as conn:
        if conn.execute("SELECT 1 FROM provider_accounts WHERE id = ?", (account_id,)).fetchone() is None:
            conn.execute(
                "INSERT INTO provider_accounts (id, provider, display_name, state, created_at, updated_at) "
                "VALUES (?, ?, ?, 'active', ?, ?)",
                (account_id, provider, account_name, stamp, stamp),
            )
        if conn.execute("SELECT 1 FROM client_registrations WHERE id = ?", (client_reg_id,)).fetchone() is None:
            conn.execute(
                "INSERT INTO client_registrations "
                "(id, client_type, attestation, evidence_sha256, state, created_at, updated_at) "
                "VALUES (?, ?, 'attested', ?, 'active', ?, ?)",
                (client_reg_id, f"{provider}-connector", "c" * 64, stamp, stamp),
            )
        conn.execute(
            "INSERT INTO identity_associations "
            "(id, principal_id, provider_account_id, client_registration_id, state, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'active', ?, ?)",
            (assoc_id, principal_id, account_id, client_reg_id, stamp, stamp),
        )
    return assoc_id


def _seed_admin(store: Store, admin_id: str = "root") -> None:
    stamp = now()
    with store.transaction() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO admins (id, role, token_sha256, enabled, created_at, updated_at) "
            "VALUES (?, 'admin', ?, 1, ?, ?)",
            (admin_id, hash_token(new_token()), stamp, stamp),
        )


def _issue_oauth_grant(store: Store, registry: Registry, principal_id: str, *,
                       client_name: str = "Test Client",
                       redirect_uri: str = "https://client.example.com/cb",
                       approved_by: str = "root") -> tuple[str, str, str]:
    """Register an OAuth client, issue & exchange a code, returning (grant_id, access_sha, refresh_sha)."""
    _seed_admin(store, approved_by)
    oa = OAuthState(store, registry.audit)
    cid = f"cid-{uuid.uuid4().hex}"
    oa.register_client(cid, {
        "client_id": cid,
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
    verifier = "verifier-" + uuid.uuid4().hex + "0123456789abcdef"
    import base64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    code = oa.issue_code(
        client_id=cid, principal_id=principal_id, approved_by=approved_by,
        scopes=["mcp"], resource="https://gateway.example.com/mcp",
        redirect_uri=redirect_uri, redirect_uri_explicit=True,
        code_challenge=challenge, seconds=60,
    )
    issued = oa.exchange_code(code, cid, access_seconds=600, refresh_seconds=3600)
    assert issued is not None
    access_sha = hashlib.sha256(issued.access.encode()).hexdigest()
    refresh_sha = hashlib.sha256(issued.refresh.encode()).hexdigest()
    return issued.grant_id, access_sha, refresh_sha


def _seed_unused_code(store: Store, registry: Registry, principal_id: str, *,
                      approved_by: str = "root") -> tuple[str, str, str]:
    _seed_admin(store, approved_by)
    oa = OAuthState(store, registry.audit)
    redirect_uri = "https://client.example.com/cb"
    cid = f"cid-{uuid.uuid4().hex}"
    oa.register_client(cid, {
        "client_id": cid,
        "client_name": "Pending Code Client",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
    verifier = "verifier-" + uuid.uuid4().hex + "0123456789abcdef"
    import base64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    code = oa.issue_code(
        client_id=cid, principal_id=principal_id, approved_by=approved_by,
        scopes=["mcp"], resource="https://gateway.example.com/mcp",
        redirect_uri=redirect_uri, redirect_uri_explicit=True,
        code_challenge=challenge, seconds=60,
    )
    return code, cid, verifier


def _set_registry_mode(store: Store) -> None:
    with store.transaction() as conn:
        conn.execute("UPDATE config_state SET mode = 'registry', changed_at = ? WHERE id = 1", (now(),))


def _seed_vault_state(store: Store, principal_id: str, tmp_path: Path, *,
                      with_held: bool = True) -> dict[str, Any]:
    stamp = now()
    role_f = tmp_path / f"{principal_id}.role_id"
    sec_f = tmp_path / f"{principal_id}.secret_id"
    role_f.write_text("role-test", encoding="utf-8")
    sec_f.write_text("secret-test", encoding="utf-8")
    role_f.chmod(0o600)
    sec_f.chmod(0o600)
    held_pending_id = uuid.uuid4().hex[:24]
    held_approved_id = uuid.uuid4().hex[:24]
    with store.transaction() as conn:
        conn.execute(
            "INSERT INTO vault_identities (principal_id, mount, role_id_file, secret_id_file, suspended, created_at, updated_at) "
            "VALUES (?, 'approle-agents', ?, ?, 0, ?, ?)",
            (principal_id, str(role_f), str(sec_f), stamp, stamp),
        )
        conn.execute(
            "INSERT INTO vault_grants (principal_id, prefix, operations, approval, public_route, created_at) "
            "VALUES (?, 'secret/demo/', '[\"read\",\"write\"]', 'none', 1, ?)",
            (principal_id, stamp),
        )
        if with_held:
            future = "2099-01-01T00:00:00+00:00"
            conn.execute(
                "INSERT INTO vault_held (id, principal_id, operation, target, cas, value_mac, interface, route, state, created_at, expires_at, updated_at) "
                "VALUES (?, ?, 'read', 'secret/demo/app#tok', NULL, NULL, 'mcp', 'public', 'pending', ?, ?, ?)",
                (held_pending_id, principal_id, stamp, future, stamp),
            )
            conn.execute(
                "INSERT INTO vault_held (id, principal_id, operation, target, cas, value_mac, interface, route, state, created_at, expires_at, updated_at) "
                "VALUES (?, ?, 'read', 'secret/demo/app2#tok', NULL, NULL, 'mcp', 'public', 'approved', ?, ?, ?)",
                (held_approved_id, principal_id, stamp, future, stamp),
            )
    return {"pending_id": held_pending_id, "approved_id": held_approved_id}


def _seed_contextbridge_delegation(store: Store, registry: Registry, delegations: cb.Delegations,
                                   principal_id: str, namespace: str = "cb") -> tuple[str, str, Path]:
    dest = {"transport": "contextbridge", "url": "http://127.0.0.1:18793/mcp",
            "resource": "https://cb.example.com/mcp"}
    flags = {"requires_delegation": True, "allow_private": ["127.0.0.1"]}
    upstream = registry.active_upstream(namespace)
    if upstream is None:
        up_id = registry.register_upstream(namespace, "mcp", dest, flags=flags)
        upstream = registry.get_upstream(up_id)
    del_id = uuid.uuid4().hex
    tok_path = delegations.files.path_for(del_id)
    delegations.files.write(tok_path, {
        "access_token": "cb-access-" + del_id,
        "refresh_token": "cb-refresh-" + del_id,
        "expires_at": 100.0,  # expired so refresh triggers if called
    })
    stamp = now()
    with store.transaction() as conn:
        conn.execute(
            "INSERT INTO delegations (id, principal_id, upstream_id, upstream_revision, devices, "
            "oauth_client_id, token_file, state, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, '[\"workstation\"]', 'cb-client-1', ?, 'active', ?, ?)",
            (del_id, principal_id, upstream.id, upstream.revision, str(tok_path), stamp, stamp),
        )
    return del_id, upstream.id, tok_path


def _seed_file_credential(store: Store, registry: Registry, credentials: PrincipalCredentials,
                          principal_id: str, namespace: str = "qg") -> tuple[str, Path]:
    dest = {"transport": "http", "url": "http://127.0.0.1:18888/mcp", "credential_mode": "principal"}
    upstream = registry.active_upstream(namespace)
    if upstream is None:
        up_id = registry.register_upstream(namespace, "mcp", dest)
        upstream = registry.get_upstream(up_id)
    cred_id = uuid.uuid4().hex
    sec_path = credentials.files.path_for(cred_id)
    credentials.files.write(sec_path, "secret-token-" + cred_id)
    stamp = now()
    with store.transaction() as conn:
        conn.execute(
            "INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision, header, scheme, "
            "secret_file, secret_ref, state, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'Authorization', 'Bearer', ?, NULL, 'active', ?, ?)",
            (cred_id, principal_id, upstream.id, upstream.revision, str(sec_path), stamp, stamp),
        )
    return cred_id, sec_path


# ==========================================================================================================
# GATE CG-1: Manifest Schema Validation & Packaging Parity
# ==========================================================================================================

def test_cg1_manifest_schema_validation_and_parity(tmp_path):
    """CG-1: Valid v1 manifests pass; invalid/unsafe manifests fail closed; schema copies match byte-for-byte."""
    spec_bytes = (REPO_ROOT / "connectors" / "spec" / "v1" / "manifest.schema.json").read_bytes()
    assert spec_bytes == manifest_schema_bytes()

    good = validate_manifest(_valid_manifest())
    assert good["connector_id"] == "generic-mcp"

    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(good), encoding="utf-8")
    assert load_manifest(manifest_file) == good

    # Unknown top-level field rejected (additionalProperties: false).
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(extra_field="nope"))

    # Missing required field rejected.
    missing = _valid_manifest()
    del missing["package_sha256"]
    with pytest.raises(ConnectorManifestError):
        validate_manifest(missing)

    # Non-SemVer version rejected.
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(version="v1.0"))

    # Non-HTTPS canonical redirect URI rejected.
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(canonical_redirect_uris=["http://client.example.com/cb"]))

    # Wildcard redirect host or metadata host rejected.
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(canonical_redirect_hosts=["*.example.com"]))
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(client_metadata_hosts=["*.example.com"]))
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(canonical_redirect_uris=["https://*.example.com/cb"]))

    # Userinfo or fragment in canonical redirect URI rejected.
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(canonical_redirect_uris=["https://user@client.example.com/cb"]))
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(canonical_redirect_uris=["https://client.example.com/cb#frag"]))

    # Path traversal in skill_bundle.ref rejected.
    with pytest.raises(ConnectorManifestError):
        validate_manifest(_valid_manifest(skill_bundle={"ref": "connectors/../secrets", "sha256": "a" * 64}))

    # Duplicate keys and NaN JSON constants rejected.
    manifest_file.write_text('{"schema_version": "1.0", "schema_version": "1.0"}', encoding="utf-8")
    with pytest.raises(ConnectorManifestError):
        load_manifest(manifest_file)


# ==========================================================================================================
# GATE CD-2: Optional OAuth-Only Principal Creation
# ==========================================================================================================

async def test_cd2_oauth_only_principal_creation_via_management_api(tmp_path):
    """CD-2: POST /api/v1/clients with auth_mode='oauth' stores token_sha256 = NULL and mints no static bearer."""
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as rt:
        root_token = rt.admins.create("root", "admin")
        # Migrate to registry mode so POST /api/v1/clients is allowed.
        await rt.migrate(by="root")
        app = Management(rt, OAuthSettings(free_port())).app()
        transport = httpx.ASGITransport(app=app)
        headers = {"Authorization": f"Bearer {root_token}"}
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as api:
            # 1. OAuth-only principal creation.
            resp = await api.post("/api/v1/clients", json={"id": "chatgpt-personal", "auth_mode": "oauth"},
                                  headers=headers)
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body == {"id": "chatgpt-personal", "token": None, "auth_mode": "oauth", "expires_at": None}
            row = rt.store.query_one("SELECT enabled, token_sha256 FROM principals WHERE id = 'chatgpt-personal'")
            assert row["enabled"] == 1 and row["token_sha256"] is None
            assert rt.registry.principal_active("chatgpt-personal") is True

            # 2. Default (omitted auth_mode) preserves exact static bearer behavior and response shape.
            resp_static = await api.post("/api/v1/clients", json={"id": "static-cli"}, headers=headers)
            assert resp_static.status_code == 200, resp_static.text
            sbody = resp_static.json()
            assert set(sbody.keys()) == {"id", "token", "expires_at"}
            assert isinstance(sbody["token"], str) and len(sbody["token"]) > 20
            assert rt.registry.principal_for_token(hash_token(sbody["token"]))[0] == "static-cli"

            # 3. Invalid auth_mode refused with HTTP 400.
            resp_bad = await api.post("/api/v1/clients", json={"id": "bad-mode", "auth_mode": "magic"},
                                      headers=headers)
            assert resp_bad.status_code == 400


# ==========================================================================================================
# GATE CD-5: Multi-Account OAuth Consent UX
# ==========================================================================================================

async def test_cd5_multi_account_consent_grouping_ambiguity_and_retirement(tmp_path):
    """CD-5: Grouped post-login picker, disabled preselection when >1 account shares provider,
    preserved two-step privacy, and immediate hiding/refusal on dedicated connector retirement."""
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as rt:
        root_token = rt.admins.create("root", "admin")
        seeds = {"root": Logins(rt.store, rt.registry.audit).set("root", PASS)}
        await rt.migrate(by="root")
        rt.registry.add_principal("chatgpt-personal", None)
        rt.registry.set_display_name("chatgpt-personal", "ChatGPT Personal")
        rt.registry.add_principal("chatgpt-work", None)
        rt.registry.set_display_name("chatgpt-work", "ChatGPT Work")
        _seed_identity(rt.store, account_id="acct-cg-personal", provider="chatgpt", account_name="Personal",
                       client_reg_id="creg-cg", principal_id="chatgpt-personal")
        _seed_identity(rt.store, account_id="acct-cg-work", provider="chatgpt", account_name="Work",
                       client_reg_id="creg-cg", principal_id="chatgpt-work")
        # Give chatgpt-personal 1 active grant so the active-grant indicator renders.
        g_pers, _, _ = _issue_oauth_grant(rt.store, rt.registry, "chatgpt-personal")
        inst_pers = rt.connectors.stage_instance("chatgpt", "1.0.0", "chatgpt-personal",
                                                 provider_account_id="acct-cg-personal", state="active")
        rt.connectors.bind_grant(inst_pers["id"], g_pers)
        rt.connectors.stage_instance("chatgpt", "1.0.0", "chatgpt-work",
                                     provider_account_id="acct-cg-work", state="active")

        # Hint maps 127.0.0.1 -> chatgpt-personal, but TWO active accounts share provider 'chatgpt'.
        oauth_settings = OAuthSettings(
            free_port(),
            redirect_hosts=("client.example",),
            principal_hints=(("127.0.0.1", "chatgpt-personal"),),
        )
        async with listening(rt, oauth_settings) as http:
            w = World(setup, rt, oauth_settings, http, seeds, root_token)
            cid, verifier, request_id, page = await start(w)

            # Two-step privacy: neither principal IDs nor provider account labels appear before sign-in.
            assert "chatgpt-personal" not in page.text
            assert "chatgpt-work" not in page.text
            assert "acct-cg-personal" not in page.text
            assert "<optgroup" not in page.text

            # After sign-in: optgroups appear, active grant indicator appears, preselection is DISABLED.
            step2 = await sign_in(w, request_id, page)
            assert step2.status_code == 200
            assert '<optgroup label="chatgpt: Personal (acct-cg-personal)">' in step2.text
            assert '<optgroup label="chatgpt: Work (acct-cg-work)">' in step2.text
            assert "1 active grant" in step2.text
            assert selected(step2) == [""]
            assert "Multiple accounts match this provider: choose the account explicitly." in step2.text

            # Retire chatgpt-personal: its pending step-2 session is evicted AND it disappears from step 2.
            await rt.connectors.retire(inst_pers["id"], by="root")
            stale_try = await choose(w, request_id, step2, "chatgpt-personal")
            assert stale_try.status_code == 401

            # New flow: now only ONE active chatgpt account (chatgpt-work) remains; retired chatgpt-personal is gone.
            cid2, verifier2, req2, page2 = await start(w)
            step2_after = await sign_in(w, req2, page2)
            assert "chatgpt-personal" not in options(step2_after)
            assert "chatgpt-work" in options(step2_after)
            # Directly submitting the retired principal is refused.
            refused = await choose(w, req2, step2_after, "chatgpt-personal")
            assert refused.status_code == 400
            # Choosing chatgpt-work succeeds cleanly.
            done = await choose(w, req2, step2_after, "chatgpt-work")
            code = _code_from(done)
            tokens = (await exchange(w, cid2, code, verifier2)).json()
            assert tokens["access_token"]


async def test_cd5_regression_c0_r05_hintless_eviction_and_async_picker_race(tmp_path, monkeypatch):
    """C0-R05 regression:
    1) A step-2 consent picker opened WITHOUT any redirect-host hint is invalidated when a
       dedicated connector is retired.
    2) If retirement commits while _choice_context() is running asynchronously inside _choose(),
       the picker does not crash and cleanly forces re-sign-in (HTTP 401)."""
    import threading
    import omnilink.oauth as oauth_mod

    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as rt:
        root_token = rt.admins.create("root", "admin")
        seeds = {"root": Logins(rt.store, rt.registry.audit).set("root", PASS)}
        await rt.migrate(by="root")
        rt.registry.add_principal("nohint-a", None)
        rt.registry.add_principal("nohint-b", None)
        inst_a = rt.connectors.stage_instance("chatgpt", "1.0.0", "nohint-a", state="active")
        inst_b = rt.connectors.stage_instance("chatgpt", "1.0.0", "nohint-b", state="active")

        # Zero principal_hints configured!
        oauth_settings = OAuthSettings(free_port(), redirect_hosts=("client.example",), principal_hints=())
        async with listening(rt, oauth_settings) as http:
            w = World(setup, rt, oauth_settings, http, seeds, root_token)

            # Part 1: Step-2 picker opened with NO host hint -> retiring nohint-a evicts it!
            _, _, req1, page1 = await start(w)
            step2 = await sign_in(w, req1, page1)
            assert step2.status_code == 200 and "nohint-a" in options(step2)
            await rt.connectors.retire(inst_a["id"], by="root")
            stale = await choose(w, req1, step2, "nohint-a")
            assert stale.status_code == 401 and "Sign in again" in stale.text

            # Part 2: Retirement commits WHILE _choice_context() is executing asynchronously!
            entered = threading.Event()
            release = threading.Event()
            orig_ctx = oauth_mod.OmniLinkOAuth._choice_context

            def slow_ctx(self):
                res = orig_ctx(self)
                entered.set()
                release.wait(timeout=5.0)
                return res

            monkeypatch.setattr(oauth_mod.OmniLinkOAuth, "_choice_context", slow_ctx)
            _, _, req2, page2 = await start(w)
            sign_in_task = asyncio.create_task(sign_in(w, req2, page2))
            await asyncio.to_thread(entered.wait, 5.0)

            # Commit retirement while _choose is suspended inside await asyncio.to_thread(_choice_context)!
            await rt.connectors.retire(inst_b["id"], by="root")
            release.set()
            raced_resp = await sign_in_task
            assert raced_resp.status_code == 401
            assert "Sign in again" in raced_resp.text
            assert "nohint-b" not in raced_resp.text


# ==========================================================================================================
# GATE CG-4: Multi-Account & Principal Isolation + Schema 16 Triggers
# ==========================================================================================================

async def test_cg4_isolation_uniqueness_triggers_and_provider_account_siblings(tmp_path):
    """CG-4: Unconditional partial unique index, Schema 16 immutability triggers, two-account isolation,
    and multi-connector provider_account preservation until the last sibling retires."""
    store = Store(tmp_path / "gw.db")
    try:
        _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(store, registry, delegations, credentials)
        connectors = Connectors(store, registry, reconciler)

        # Two accounts on same provider; Account A has TWO connectors (a1, a2), Account B has one (b1).
        for pid in ("acct-a-web", "acct-a-cli", "acct-b-web"):
            registry.add_principal(pid, hash_token(new_token()))
        _seed_identity(store, account_id="acct-a", provider="claude", account_name="Account A",
                       client_reg_id="creg-claude", principal_id="acct-a-web")
        _seed_identity(store, account_id="acct-a", provider="claude", account_name="Account A",
                       client_reg_id="creg-claude", principal_id="acct-a-cli")
        _seed_identity(store, account_id="acct-b", provider="claude", account_name="Account B",
                       client_reg_id="creg-claude", principal_id="acct-b-web")

        ga1, ga1_acc, _ = _issue_oauth_grant(store, registry, "acct-a-web")
        ga2, ga2_acc, _ = _issue_oauth_grant(store, registry, "acct-a-cli")
        gb1, gb1_acc, _ = _issue_oauth_grant(store, registry, "acct-b-web")

        inst_a1 = connectors.stage_instance("claude-web", "1.0.0", "acct-a-web", provider_account_id="acct-a")
        connectors.bind_grant(inst_a1["id"], ga1)
        inst_a2 = connectors.stage_instance("claude-code", "1.0.0", "acct-a-cli", provider_account_id="acct-a")
        connectors.bind_grant(inst_a2["id"], ga2)
        inst_b1 = connectors.stage_instance("claude-web", "1.0.0", "acct-b-web", provider_account_id="acct-b")
        connectors.bind_grant(inst_b1["id"], gb1)

        # Unconditional partial unique index blocks a second non-retired connector on the same principal.
        with pytest.raises(ConnectorConflictError):
            connectors.stage_instance("generic-mcp", "1.0.0", "acct-a-web", ownership="shared_legacy")

        # Schema 16 triggers: no delete, no replace, immutable identity/ownership.
        with pytest.raises(sqlite3.IntegrityError):
            with store.transaction() as conn:
                conn.execute("DELETE FROM connector_instances WHERE id = ?", (inst_a1["id"],))
        with pytest.raises(sqlite3.IntegrityError):
            with store.transaction() as conn:
                conn.execute("UPDATE connector_instances SET principal_ownership = 'shared_legacy' WHERE id = ?",
                             (inst_a1["id"],))

        # Retiring inst_a1 with retire_provider_account=True MUST preserve acct-a because inst_a2 is still active!
        preview_a1 = connectors.retire_preview(inst_a1["id"], retire_provider_account=True)
        assert preview_a1["provider_account_eligible"] is False
        assert preview_a1["will_retire_provider_account"] is False

        res_a1 = await connectors.retire(inst_a1["id"], reason="account_retired", by="root",
                                         retire_provider_account=True)
        assert res_a1["state"] == "retired"
        assert store.query_one("SELECT state FROM provider_accounts WHERE id = 'acct-a'")["state"] == "active"

        # Account A sibling (acct-a-cli) AND Account B (acct-b-web) remain completely functional!
        with store.snapshot() as conn:
            assert access_current(conn, ga1_acc, "acct-a-web") is False
            assert access_current(conn, ga2_acc, "acct-a-cli") is True
            assert access_current(conn, gb1_acc, "acct-b-web") is True

        # Retirement is final (trigger refuses reverting retired -> active).
        with pytest.raises(sqlite3.IntegrityError):
            with store.transaction() as conn:
                conn.execute("UPDATE connector_instances SET state = 'active' WHERE id = ?", (inst_a1["id"],))

        # Now retire the LAST sibling on acct-a (inst_a2) with retire_provider_account=True -> acct-a retires!
        preview_a2 = connectors.retire_preview(inst_a2["id"], retire_provider_account=True)
        assert preview_a2["provider_account_eligible"] is True
        assert preview_a2["will_retire_provider_account"] is True
        res_a2 = await connectors.retire(inst_a2["id"], reason="account_retired", by="root",
                                         retire_provider_account=True)
        assert res_a2["state"] == "retired"
        assert store.query_one("SELECT state FROM provider_accounts WHERE id = 'acct-a'")["state"] == "retired"
        assert store.query_one("SELECT state FROM provider_accounts WHERE id = 'acct-b'")["state"] == "active"
        with store.snapshot() as conn:
            assert access_current(conn, gb1_acc, "acct-b-web") is True
    finally:
        store.close()


# ==========================================================================================================
# GATE CG-4b: Shared Legacy Ambiguous Grant Attribution
# ==========================================================================================================

async def test_cg4b_shared_legacy_ambiguous_grant_attribution_and_blast_radius(tmp_path):
    """CG-4b: 3 active grants on shared_legacy principal (1 bound, 1 other client, 1 unattributed with
    identical spoofed client_name) + static token + delegation + principal_credential + Vault grant.
    Automated plan never binds by client_name; retirement revokes ONLY the 1 bound grant."""
    store = Store(tmp_path / "legacy.db")
    try:
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(store, registry, delegations, credentials)
        connectors = Connectors(store, registry, reconciler)

        static_tok = new_token()
        registry.add_principal("legacy-shared", hash_token(static_tok))
        g1, g1_acc, _ = _issue_oauth_grant(store, registry, "legacy-shared",
                                           client_name="ChatGPT Connector",
                                           redirect_uri="https://chatgpt.example.com/cb1")
        g2, g2_acc, _ = _issue_oauth_grant(store, registry, "legacy-shared",
                                           client_name="Other Desktop Client",
                                           redirect_uri="https://other.example.com/cb")
        # Spoofed identical client_name!
        g3, g3_acc, _ = _issue_oauth_grant(store, registry, "legacy-shared",
                                           client_name="ChatGPT Connector",
                                           redirect_uri="https://spoof.example.com/cb")

        del_id, _, del_path = _seed_contextbridge_delegation(store, registry, delegations, "legacy-shared")
        cred_id, cred_path = _seed_file_credential(store, registry, credentials, "legacy-shared")
        _seed_vault_state(store, "legacy-shared", tmp_path, with_held=False)

        inst = connectors.stage_instance("chatgpt", "1.0.0", "legacy-shared",
                                         ownership="shared_legacy", state="active")

        # Empty plan binds ZERO grants (never guesses from client_name).
        empty_plan = connectors.plan_legacy_attribution(inst["id"])
        assert empty_plan["bound_grants"] == []
        assert {g["grant_id"] for g in empty_plan["unattributed_grants"]} == {g1, g2, g3}

        # Explicitly attribute ONLY g1 (immutable grant_id).
        applied = connectors.apply_legacy_attribution(inst["id"], [g1], by="root")
        assert [g["grant_id"] for g in applied["bound_grants"]] == [g1]
        assert {g["grant_id"] for g in applied["unattributed_grants"]} == {g2, g3}

        # Dry-run preview lists ONLY g1 as bound, flags g2 & g3 as unattributed, preserves static/delegations/vault.
        preview = connectors.retire_preview(inst["id"])
        assert preview["scoped_teardown_only"] is True
        assert [g["grant_id"] for g in preview["bound_grants"]] == [g1]
        assert {g["grant_id"] for g in preview["unattributed_grants"]} == {g2, g3}
        assert preview["static_token_action"] == "shared_static_token_preserved"
        assert preview["delegations_to_revoke"] == []
        assert preview["principal_credentials_to_revoke"] == []
        assert preview["vault_actions"]["suspend_identity"] is False

        # Retire shared_legacy instance.
        res = await connectors.retire(inst["id"], by="root")
        assert res["state"] == "retired"
        assert res["scoped_teardown_only"] is True
        assert res["revoked_grants"] == [g1]
        assert {g["grant_id"] for g in res["preserved_unattributed_grants"]} == {g2, g3}

        # ONLY g1 is revoked; g2, g3, shared principal, static token, delegation, credential, and Vault stay intact!
        with store.snapshot() as conn:
            assert access_current(conn, g1_acc, "legacy-shared") is False
            assert access_current(conn, g2_acc, "legacy-shared") is True
            assert access_current(conn, g3_acc, "legacy-shared") is True
            assert credential_current(conn, "legacy-shared",
                                      {"credential": "static", "token_sha256": hash_token(static_tok)}) is True
        assert registry.principal_active("legacy-shared") is True
        assert registry.principal_for_token(hash_token(static_tok))[0] == "legacy-shared"
        assert store.query_one("SELECT state FROM delegations WHERE id = ?", (del_id,))["state"] == "active"
        assert del_path.exists()
        assert store.query_one("SELECT state FROM principal_credentials WHERE id = ?", (cred_id,))["state"] == "active"
        assert cred_path.exists()
        assert store.query_one("SELECT suspended FROM vault_identities WHERE principal_id = 'legacy-shared'")["suspended"] == 0
        assert store.query_one("SELECT COUNT(*) AS n FROM vault_grants WHERE principal_id = 'legacy-shared'")["n"] == 1

        # Bonus guard: a dedicated principal with an unexpected unattributed grant refuses retirement rather than
        # silently blocking the unattributed grant under dedicated_connector_blocked.
        registry.add_principal("ded-surprise", None)
        _issue_oauth_grant(store, registry, "ded-surprise")
        inst_ded = connectors.stage_instance("chatgpt", "1.0.0", "ded-surprise", ownership="dedicated", state="active")
        with pytest.raises(ConnectorConflictError):
            await connectors.retire(inst_ded["id"], by="root")
    finally:
        store.close()


# ==========================================================================================================
# GATE CG-6: Lifecycle, Retirement & File-Mode Restart Safety
# ==========================================================================================================

async def test_cg6_registry_mode_full_teardown(tmp_path, monkeypatch):
    """CG-6 (registry mode): Preview matches mutations; full teardown revokes OAuth grants/tokens,
    purges unused oauth_codes, disables principal & clears static token, revokes delegations &
    principal_credentials, suspends Vault & closes vault_held, deletes 0600 files, retires account."""
    revoked_upstream: list[tuple[str, str]] = []

    async def fake_revoke(self, client_id: str, refresh_token: str) -> bool:
        revoked_upstream.append((client_id, refresh_token))
        return True

    monkeypatch.setattr(cb.ContextBridgeOAuth, "revoke", fake_revoke)

    store = Store(tmp_path / "reg.db")
    try:
        _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(store, registry, delegations, credentials)
        connectors = Connectors(store, registry, reconciler)

        static_tok = new_token()
        registry.add_principal("alice-conn", hash_token(static_tok))
        _seed_identity(store, account_id="acct-alice", provider="chatgpt", account_name="Alice",
                       client_reg_id="creg-cg", principal_id="alice-conn")
        grant_id, acc_sha, _ = _issue_oauth_grant(store, registry, "alice-conn")
        unused_code, code_cid, code_ver = _seed_unused_code(store, registry, "alice-conn")
        del_id, _, del_path = _seed_contextbridge_delegation(store, registry, delegations, "alice-conn")
        cred_id, cred_path = _seed_file_credential(store, registry, credentials, "alice-conn")
        held = _seed_vault_state(store, "alice-conn", tmp_path, with_held=True)

        inst = connectors.stage_instance("chatgpt", "1.0.0", "alice-conn",
                                         provider_account_id="acct-alice", state="active")
        connectors.bind_grant(inst["id"], grant_id)

        preview = connectors.retire_preview(inst["id"], retire_provider_account=True)
        assert preview["configuration_mode"] == "registry"
        assert preview["static_token_action"] == "clear"
        assert preview["unused_oauth_codes_to_purge"] == 1
        assert len(preview["delegations_to_revoke"]) == 1
        assert len(preview["principal_credentials_to_revoke"]) == 1
        assert preview["vault_actions"] == {
            "suspend_identity": True, "delete_grants": 1, "deny_pending_held": 1, "expire_approved_held": 1,
        }
        assert len(preview["planned_tasks"]) == 3  # 1 cred file delete + 1 upstream revoke + 1 del file delete
        assert preview["will_retire_provider_account"] is True

        res = await connectors.retire(inst["id"], reason="account_retired", by="root", retire_provider_account=True)
        assert res["state"] == "retired"
        assert res["tasks_enqueued"] == 3
        assert len(revoked_upstream) == 1 and revoked_upstream[0][1] == f"cb-refresh-{del_id}"

        # Verify every single artifact is terminated and files are gone.
        p_row = store.query_one("SELECT enabled, token_sha256 FROM principals WHERE id = 'alice-conn'")
        assert p_row["enabled"] == 0 and p_row["token_sha256"] is None
        assert store.query_one("SELECT COUNT(*) AS n FROM oauth_codes WHERE principal_id = 'alice-conn' AND grant_id IS NULL")["n"] == 0
        with pytest.raises(OAuthStateError):
            OAuthState(store, registry.audit).exchange_code(
                unused_code, code_cid, access_seconds=600, refresh_seconds=3600,
            )
        with store.snapshot() as conn:
            assert access_current(conn, acc_sha, "alice-conn") is False
            assert credential_current(conn, "alice-conn",
                                      {"credential": "static", "token_sha256": hash_token(static_tok)}) is False
        assert not cred_path.exists()
        assert not del_path.exists()
        assert store.query_one("SELECT suspended FROM vault_identities WHERE principal_id = 'alice-conn'")["suspended"] == 1
        assert store.query_one("SELECT COUNT(*) AS n FROM vault_grants WHERE principal_id = 'alice-conn'")["n"] == 0
        assert store.query_one("SELECT state FROM vault_held WHERE id = ?", (held["pending_id"],))["state"] == "denied"
        assert store.query_one("SELECT state FROM vault_held WHERE id = ?", (held["approved_id"],))["state"] == "expired"
        assert store.query_one("SELECT state FROM provider_accounts WHERE id = 'acct-alice'")["state"] == "retired"
        assert all(t["status"] == "done" for t in connectors.tasks_for_instance(inst["id"]))

        # Audit trail contains lifecycle events and zero secret values.
        events = store.query("SELECT kind, detail FROM audit_events WHERE kind LIKE 'connector.%'")
        kinds = {e["kind"] for e in events}
        assert {"connector.staged", "connector.grant_bound", "connector.retire_started",
                "connector.retire_task_done", "connector.retired"} <= kinds
        for e in events:
            assert static_tok not in e["detail"]
            assert f"cb-refresh-{del_id}" not in e["detail"]
    finally:
        store.close()


async def test_cg6_file_mode_restart_survival_and_finalization(tmp_path):
    """CG-6 (file mode): Retirement never mutates file-owned principals, survives gateway restart
    denying static bearer, OAuth code issuance, OAuth code exchange, and Vault even before JSON
    edit, persists retiring_pending_file_removal, and finalizes to retired after JSON edit + reload."""
    setup = Setup(tmp_path)
    cfg = setup.config()
    setup.write(cfg)

    async with setup.runtime() as rt:
        assert rt.mode == "file"
        alice_sha = hash_token(setup.alice)
        grant_id, acc_sha, _ = _issue_oauth_grant(rt.store, rt.registry, "alice")
        unused_code, code_cid, code_ver = _seed_unused_code(rt.store, rt.registry, "alice")
        _seed_vault_state(rt.store, "alice", tmp_path, with_held=False)

        inst = rt.connectors.stage_instance("chatgpt", "1.0.0", "alice", ownership="dedicated", state="active")
        rt.connectors.bind_grant(inst["id"], grant_id)

        res = await rt.connectors.retire(inst["id"], by="root")
        assert res["state"] == "retiring_pending_file_removal"

        # File-owned principal row was NOT mutated!
        p_row = rt.store.query_one("SELECT enabled, token_sha256 FROM principals WHERE id = 'alice'")
        assert p_row["enabled"] == 1 and p_row["token_sha256"] == alice_sha

        # Yet EVERY authority path fails closed immediately!
        assert rt.registry.principal_active("alice") is False
        assert rt.registry.principal_for_token(alice_sha) is None
        with rt.store.snapshot() as conn:
            assert access_current(conn, acc_sha, "alice") is False
            assert credential_current(conn, "alice", {"credential": "static", "token_sha256": alice_sha}) is False
        with pytest.raises(SecretsError, match="suspended"):
            Secrets(rt)._admitted("alice")

    # RESTART the gateway with the JSON config file UNCHANGED (sync_file runs again!).
    async with setup.runtime() as rt2:
        assert rt2.mode == "file"
        # State stays retiring_pending_file_removal; authority STILL cannot resurrect!
        assert rt2.connectors.get_instance(inst["id"])["state"] == "retiring_pending_file_removal"
        assert rt2.registry.principal_active("alice") is False
        assert rt2.registry.principal_for_token(alice_sha) is None
        with rt2.store.snapshot() as conn:
            assert credential_current(conn, "alice", {"credential": "static", "token_sha256": alice_sha}) is False
        with pytest.raises(SecretsError, match="suspended"):
            Secrets(rt2)._admitted("alice")

        # OAuth code issuance AND code exchange are both refused!
        oa = OAuthState(rt2.store, rt2.registry.audit)
        with pytest.raises(OAuthStateError):
            oa.issue_code(
                client_id=code_cid, principal_id="alice", approved_by="root",
                scopes=["mcp"], resource="https://gateway.example.com/mcp",
                redirect_uri="https://client.example.com/cb", redirect_uri_explicit=True,
                code_challenge="x" * 43, seconds=60,
            )
        with pytest.raises(OAuthStateError):
            oa.exchange_code(
                unused_code, code_cid, access_seconds=600, refresh_seconds=3600,
            )

        # Now operator removes/revokes alice in the JSON file and reloads -> finalizes cleanly to retired!
        for c in cfg["clients"]:
            if c["id"] == "alice":
                c["revoked"] = True
        setup.write(cfg)
        await rt2.reload()
        assert rt2.connectors.get_instance(inst["id"])["state"] == "retired"
        assert rt2.store.query_one("SELECT enabled FROM principals WHERE id = 'alice'")["enabled"] == 0


# ==========================================================================================================
# GATE CG-6a: Lease Expiration & Fencing (All 5 Guarantees)
# ==========================================================================================================

async def test_cg6a_lease_fencing_full_span_lock_replacement_immunity_and_offline_exclusion(tmp_path, monkeypatch):
    """CG-6a: Verifies all 5 fencing guarantees deterministically via fault injection."""
    revoke_calls = 0

    async def fake_revoke(self, client_id: str, refresh_token: str) -> bool:
        nonlocal revoke_calls
        revoke_calls += 1
        return True

    monkeypatch.setattr(cb.ContextBridgeOAuth, "revoke", fake_revoke)

    # --- Guarantees (1), (2), (3), (5) on a deterministic clock ---
    now_t = [1000.0]
    store = Store(tmp_path / "fence.db")
    try:
        _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(
            store, registry, delegations, credentials,
            lease_seconds=30.0, safety_margin=5.0, clock=lambda: now_t[0],
        )
        connectors = Connectors(store, registry, reconciler)

        # (1) Full-span lock: suspend Worker A AFTER stage-2 pre-I/O validation and BEFORE stage-3 external I/O.
        registry.add_principal("p1", None)
        del_id1, _, del_path1 = _seed_contextbridge_delegation(store, registry, delegations, "p1", namespace="cb1")
        inst1 = connectors.stage_instance("chatgpt", "1.0.0", "p1", state="active")
        await connectors.retire(inst1["id"], by="root", run_reconcile=False)
        tasks1 = connectors.tasks_for_instance(inst1["id"])
        rev_task = next(t for t in tasks1 if t["task_kind"] == "upstream_rfc7009_revoke")
        del_task = next(t for t in tasks1 if t["task_kind"] == "delete_secret_file")

        # (5a) delete_secret_file CANNOT be claimed while upstream_rfc7009_revoke is non-terminal!
        blocked_res = await reconciler.execute_task(del_task["task_id"])
        assert blocked_res["outcome"] == "not_claimable"
        assert del_path1.exists()

        worker_a_paused = asyncio.Event()
        release_worker_a = asyncio.Event()

        async def pause_before_io(task_id: str, epoch: int, token: str) -> None:
            if task_id == rev_task["task_id"]:
                worker_a_paused.set()
                await release_worker_a.wait()

        worker_a = asyncio.create_task(
            reconciler.reconcile_instance(inst1["id"], hooks=ReconcileHooks(before_io=pause_before_io))
        )
        await worker_a_paused.wait()

        # Concurrent execute_task on the SAME shared RetirementReconciler MUST block on _task_locks[task_id]
        # while Worker A is paused between validation and external I/O (never claiming epoch 2 mid-I/O)!
        worker_b_done = False

        async def run_worker_b():
            nonlocal worker_b_done
            r = await reconciler.execute_task(rev_task["task_id"])
            worker_b_done = True
            return r

        worker_b = asyncio.create_task(run_worker_b())
        await asyncio.sleep(0.05)
        assert not worker_b_done, "concurrent execute_task must block on full-span per-task lock"
        row_mid = store.query_one("SELECT lease_epoch, status FROM connector_retirement_tasks WHERE task_id = ?",
                                  (rev_task["task_id"],))
        assert row_mid["lease_epoch"] == 1 and row_mid["status"] == "in_progress"

        release_worker_a.set()
        res_a = await worker_a
        res_b = await worker_b
        assert res_a["state"] == "retired"
        assert res_b["outcome"] == "not_claimable"
        assert revoke_calls == 1, "simultaneous entry points must produce at most one RFC 7009 call"
        assert not del_path1.exists()
        assert store.query_one("SELECT lease_epoch, status FROM connector_retirement_tasks WHERE task_id = ?",
                               (rev_task["task_id"],))["lease_epoch"] == 1

        # (1b) Even if wall-clock passes leased_until WHILE Worker A is suspended between validation and I/O,
        #      concurrent reconcile_all() STILL blocks on _task_locks[task_id] (zero concurrent mid-I/O overlap),
        #      Worker A's stale commit is fenced (rowcount == 0), and Worker B only claims epoch 2 afterward!
        registry.add_principal("p1b", None)
        _, _, del_path1b = _seed_contextbridge_delegation(store, registry, delegations, "p1b", namespace="cb1b")
        inst1b = connectors.stage_instance("chatgpt", "1.0.0", "p1b", state="active")
        await connectors.retire(inst1b["id"], by="root", run_reconcile=False)
        rev_task1b = next(t for t in connectors.tasks_for_instance(inst1b["id"])
                          if t["task_kind"] == "upstream_rfc7009_revoke")
        paused_1b = asyncio.Event()
        release_1b = asyncio.Event()

        async def pause_and_expire_before_io(task_id: str, epoch: int, token: str) -> None:
            if task_id == rev_task1b["task_id"]:
                now_t[0] += 40.0  # lease expires while Worker A is between validation and I/O
                paused_1b.set()
                await release_1b.wait()

        wa_1b = asyncio.create_task(
            reconciler.execute_task(rev_task1b["task_id"], hooks=ReconcileHooks(before_io=pause_and_expire_before_io))
        )
        await paused_1b.wait()
        wb_1b_done = False

        async def run_wb_1b():
            nonlocal wb_1b_done
            r = await reconciler.reconcile_all()
            wb_1b_done = True
            return r

        wb_1b = asyncio.create_task(run_wb_1b())
        await asyncio.sleep(0.05)
        assert not wb_1b_done, "reconcile_all must block on full-span per-task lock even after lease expiry"
        assert store.query_one("SELECT lease_epoch FROM connector_retirement_tasks WHERE task_id = ?",
                               (rev_task1b["task_id"],))["lease_epoch"] == 1

        release_1b.set()
        res_wa1b = await wa_1b
        assert res_wa1b["outcome"] == "fenced_stale_commit" and res_wa1b["committed"] is False
        await wb_1b
        assert store.query_one("SELECT lease_epoch, status FROM connector_retirement_tasks WHERE task_id = ?",
                               (rev_task1b["task_id"],))["lease_epoch"] == 2
        assert connectors.get_instance(inst1b["id"])["state"] == "retired"
        assert not del_path1b.exists()

        # (2) Suspension BEFORE validation past leased_until -> Worker A aborts pre-I/O with ZERO external I/O,
        #     releases lock, and Worker B cleanly claims lease_epoch == 2 and completes!
        registry.add_principal("p2", None)
        cred_id2, cred_path2 = _seed_file_credential(store, registry, credentials, "p2", namespace="qg2")
        inst2 = connectors.stage_instance("generic-mcp", "1.0.0", "p2", state="active")
        await connectors.retire(inst2["id"], by="root", run_reconcile=False)
        (task2,) = connectors.tasks_for_instance(inst2["id"])

        async def expire_after_claim(task_id: str, epoch: int, token: str) -> None:
            now_t[0] += 40.0  # past lease_seconds (30.0)

        aborted = await reconciler.execute_task(task2["task_id"], hooks=ReconcileHooks(after_claim=expire_after_claim))
        assert aborted["outcome"] == "aborted_pre_io:lease_expired"
        assert aborted["committed"] is False
        assert cred_path2.exists(), "expired Worker A must NOT perform external I/O after failing pre-I/O check"

        res_b2 = await reconciler.reconcile_instance(inst2["id"])
        assert res_b2["state"] == "retired"
        assert not cred_path2.exists()
        row2 = store.query_one("SELECT lease_epoch, status FROM connector_retirement_tasks WHERE task_id = ?",
                               (task2["task_id"],))
        assert row2["lease_epoch"] == 2 and row2["status"] == "done"

        # (3) Simulated stale/expired worker resumption AFTER validation & BEFORE external I/O while
        #     Worker B holds lease_epoch == 2 AND a replacement binding (uuid_new) exists!
        registry.add_principal("p3", None)
        cred_old, path_old = _seed_file_credential(store, registry, credentials, "p3", namespace="qg3")
        inst3 = connectors.stage_instance("generic-mcp", "1.0.0", "p3", state="active")
        await connectors.retire(inst3["id"], by="root", run_reconcile=False)
        (task3,) = connectors.tasks_for_instance(inst3["id"])

        # Worker A claims epoch 1 and passes stage-2 pre-I/O validation.
        claimed_a = reconciler._claim_task(task3["task_id"])
        assert claimed_a is not None
        task3_dict, tok_a, epoch_a, _ = claimed_a
        assert epoch_a == 1
        assert reconciler._validate_before_io(task3["task_id"], tok_a, epoch_a) == (True, None)

        # Simulate Worker A preempted past leased_until; Worker B claims epoch 2 and a brand-new
        # active replacement binding (uuid_new) is created on the same upstream.
        now_t[0] += 40.0
        claimed_b = reconciler._claim_task(task3["task_id"])
        assert claimed_b is not None and claimed_b[2] == 2
        cred_new, path_new = _seed_file_credential(store, registry, credentials, "p3", namespace="qg3")
        assert cred_new != cred_old and path_new != path_old and path_new.exists()

        # Stale Worker A wakes up right before external I/O, executes unlink on its own old UUID target,
        # and attempts its stale SQLite completion commit -> SQLite rejects (rowcount == 0) AND uuid_new survives!
        next_st, err_c = reconciler._exec_delete_secret_file(task3_dict)
        assert next_st == "done"
        stale_committed = reconciler._commit_task_result(task3["task_id"], tok_a, epoch_a, next_st, err_c)
        assert stale_committed is False, "SQLite must reject stale worker commit under lease_epoch/lease_token/leased_until"
        assert path_new.exists() and path_new.read_text(encoding="utf-8") == f"secret-token-{cred_new}"

        # Worker B commits epoch 2 cleanly (idempotent ENOENT on path_old).
        assert reconciler._commit_task_result(task3["task_id"], claimed_b[1], claimed_b[2], "done", None) is True
        assert reconciler.maybe_finalize_instance(inst3["id"]) == "retired"
        assert path_new.exists()

        # (5b) Concurrent idempotency: simultaneous retire(), reconcile_instance(), reconcile_all(),
        #      and delegations.check() produce zero duplicate tasks and at most one RFC 7009 call.
        revoke_calls = 0
        registry.add_principal("p5", None)
        del_id5, up_id5, del_path5 = _seed_contextbridge_delegation(store, registry, delegations, "p5", namespace="cb5")
        inst5 = connectors.stage_instance("chatgpt", "1.0.0", "p5", state="active")

        async def fake_refresh(self, client_id: str, refresh_token: str) -> dict:
            raise cb.GrantRevoked("revoked")

        monkeypatch.setattr(cb.ContextBridgeOAuth, "refresh", fake_refresh)
        del_obj5 = delegations.get_active(del_id5)
        up5 = registry.get_upstream(up_id5)

        async def run_check():
            try:
                await delegations.check(del_obj5, up5.destination, ("127.0.0.1",))
            except Exception:
                pass

        await asyncio.gather(
            connectors.retire(inst5["id"], by="root"),
            connectors.retire(inst5["id"], by="root"),
            reconciler.reconcile_instance(inst5["id"]),
            reconciler.reconcile_all(),
            run_check(),
        )
        assert len(connectors.tasks_for_instance(inst5["id"])) == 2  # exactly 1 revoke + 1 delete, zero duplicates
        assert revoke_calls <= 1
        assert connectors.get_instance(inst5["id"])["state"] == "retired"
        assert not del_path5.exists()
    finally:
        store.close()

    # --- Guarantee (4): Offline InstanceLock mutual exclusion ---
    lock_dir = tmp_path / "lock_test"
    lock_dir.mkdir()
    setup = Setup(lock_dir)
    setup.write(setup.config())
    async with setup.runtime() as rt:
        with pytest.raises(StoreError, match="another OmniLink instance"):
            await reconcile_offline(rt.database)

    # Reverse direction: offline lock held -> Runtime.start() fails closed immediately with StoreError!
    offline_lock = InstanceLock(setup.database)
    offline_lock.acquire()
    try:
        with pytest.raises(StoreError, match="another OmniLink instance"):
            async with setup.runtime():
                pass
    finally:
        offline_lock.release()
    # Once lock released, offline reconciliation succeeds cleanly.
    assert await reconcile_offline(setup.database) == []


async def test_cg6a_regression_c0_r03_cancellation_and_shutdown_job_drain(tmp_path):
    """C0-R03 regression:
    1) Runtime.reload() / Runtime.reconcile_connectors() runs reconciliation inside a tracked
       Runtime.job(); cancelling the watcher / calling Runtime.stop() drains the in-flight
       worker thread BEFORE closing Store or releasing InstanceLock.
    2) Cancelling execute_task() while a worker thread is executing never releases _task_locks
       until the worker thread actually exits."""
    import threading
    from omnilink.connectors import _shielded_to_thread

    # Part 1: Direct _shielded_to_thread cancellation waits for worker thread completion.
    thread_started = threading.Event()
    allow_finish = threading.Event()
    thread_finished = threading.Event()

    def slow_io():
        thread_started.set()
        allow_finish.wait(timeout=5.0)
        thread_finished.set()
        return "done"

    t = asyncio.create_task(_shielded_to_thread(slow_io))
    await asyncio.to_thread(thread_started.wait, 5.0)
    t.cancel()
    await asyncio.sleep(0.05)
    assert not t.done(), "shielded worker thread must not finish cancellation before thread exits"
    allow_finish.set()
    with pytest.raises(asyncio.CancelledError):
        await t
    assert thread_finished.is_set()

    async def _wait_for_stop_draining(runtime_obj, task: asyncio.Task, *, timeout: float = 5.0) -> None:
        """Synchronize deterministically until ``Runtime.stop()`` has cancelled watchers
        and is parked draining ``runtime_obj._jobs``."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not (runtime_obj._stopping and not runtime_obj._tasks):
            assert not task.done(), "Runtime.stop() finished before draining in-flight jobs"
            if loop.time() >= deadline:
                raise TimeoutError("timed out waiting for Runtime.stop() to reach job-drain barrier")
            await asyncio.sleep(0)
        await asyncio.sleep(0)

    # Part 2: Synchronized Runtime.stop() while reconcile_connectors() is mid-flight drains before close/unlock!
    rt_dir = tmp_path / "shutdown_drain"
    rt_dir.mkdir()
    setup = Setup(rt_dir)
    setup.write(setup.config())
    rt = setup.runtime()
    await rt.start()
    in_io = asyncio.Event()
    release_io = asyncio.Event()
    reconcile_task: asyncio.Task | None = None
    stop_task: asyncio.Task | None = None
    try:
        await rt.migrate(by="root")
        rt.registry.add_principal("drain-p", None)
        cred_id, cred_path = _seed_file_credential(rt.store, rt.registry, rt.credentials, "drain-p", namespace="qgdrain")
        inst = rt.connectors.stage_instance("generic-mcp", "1.0.0", "drain-p", state="active")
        await rt.connectors.retire(inst["id"], by="root", run_reconcile=False)

        async def pause_before_io(task_id: str, epoch: int, token: str) -> None:
            in_io.set()
            await asyncio.wait_for(release_io.wait(), timeout=5.0)

        rt.reconciler.hooks = ReconcileHooks(before_io=pause_before_io)
        reconcile_task = asyncio.create_task(rt.reconcile_connectors())
        await asyncio.wait_for(in_io.wait(), timeout=5.0)

        # Cancel the caller (as Runtime.stop cancels watcher tasks) and initiate Runtime.stop()
        # while the shielded reconciliation job is mid-flight!
        reconcile_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(reconcile_task, timeout=5.0)
        stop_task = asyncio.create_task(rt.stop())
        await _wait_for_stop_draining(rt, stop_task, timeout=5.0)
        assert not stop_task.done(), "Runtime.stop() must wait for in-flight reconciliation job to drain"
        assert rt.store is not None and rt.lock.held, "Store and InstanceLock must remain held until job drains"

        # Release I/O -> shielded job commits cleanly -> Runtime.stop() closes store and releases lock!
        release_io.set()
        await asyncio.wait_for(stop_task, timeout=5.0)
        assert rt.store is None and not rt.lock.held
        assert not cred_path.exists()
    finally:
        release_io.set()
        if reconcile_task is not None and not reconcile_task.done():
            reconcile_task.cancel()
            try:
                await asyncio.wait_for(reconcile_task, timeout=5.0)
            except BaseException:
                pass
        if stop_task is not None and not stop_task.done():
            try:
                await asyncio.wait_for(stop_task, timeout=5.0)
            except BaseException:
                pass
        if rt.store is not None or rt.lock.held:
            await asyncio.wait_for(rt.stop(), timeout=5.0)

    # Verify DB state converged cleanly to retired (no corrupted or half-committed task).
    verify_store = Store(setup.database)
    try:
        assert verify_store.query_one("SELECT state FROM connector_instances WHERE id = ?", (inst["id"],))["state"] == "retired"
    finally:
        verify_store.close()


async def test_cg6a_regression_background_reconcile_does_not_trip_management_job_spy_and_drains(tmp_path, monkeypatch):
    """Deterministic regression for the background-tick vs. HTTP 413 management admission spy collision (C0-R03/C0-R07):
    1) Running background ``Runtime.reconcile_connectors()`` concurrently with an oversized HTTP 413
       ``POST /api/v1/clients`` does NOT increment a monkeypatched ``Runtime.job`` admission spy.
    2) A valid ``POST /api/v1/clients`` increments the spy once.
    3) Under the same spied ``Runtime.job``, an in-flight background ``reconcile_connectors()`` tick
       is still tracked in ``runtime._jobs`` and drained by ``Runtime.stop()`` before closing ``Store``
       and releasing ``InstanceLock`` (with bounded synchronization waits and unconditional cleanup).
    4) Failure-path proof: an assertion failure while I/O is paused cleans up cleanly without hanging."""

    async def _run_scenario(subdir: str, *, inject_failure: bool = False) -> tuple[Path, str]:
        rt_dir = tmp_path / subdir
        rt_dir.mkdir()
        setup = Setup(rt_dir)
        setup.write(setup.config())
        rt = setup.runtime()
        await rt.start()
        in_io = asyncio.Event()
        release_io = asyncio.Event()
        bg_task: asyncio.Task | None = None
        stop_task: asyncio.Task | None = None
        inst_id = ""
        try:
            root_token = rt.admins.create("root", "admin")
            await rt.migrate(by="root")

            admitted: list[int] = []
            real_job = rt.job

            def spy_job(coro):
                admitted.append(1)
                return real_job(coro)

            monkeypatch.setattr(rt, "job", spy_job)
            app = Management(rt, OAuthSettings(free_port())).app()
            headers = {"Authorization": f"Bearer {root_token}"}
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as api:
                # 1) Concurrent background reconciliation tick + oversized HTTP 413 request -> spy stays [].
                bg_res, huge = await asyncio.gather(
                    rt.reconcile_connectors(),
                    api.post("/api/v1/clients", content=b'{"id": "' + b"a" * (70 << 10) + b'"}', headers=headers),
                )
                assert bg_res == []
                assert huge.status_code == 413
                assert admitted == [], "background reconcile_connectors() must not trip management Runtime.job spy"

                # 2) Valid management write increments Runtime.job spy once.
                ok = await api.post("/api/v1/clients", json={"id": "bg-spy-client", "auth_mode": "oauth"}, headers=headers)
                assert ok.status_code == 200 and admitted == [1]

            # 3) Under the exact same spy, a real retiring background tick is tracked in rt._jobs and drained on stop!
            cred_id, cred_path = _seed_file_credential(rt.store, rt.registry, rt.credentials, "bg-spy-client", namespace="qgspy")
            inst = rt.connectors.stage_instance("generic-mcp", "1.0.0", "bg-spy-client", state="active")
            inst_id = inst["id"]
            await rt.connectors.retire(inst_id, by="root", run_reconcile=False)

            async def pause_before_io(task_id: str, epoch: int, token: str) -> None:
                in_io.set()
                await asyncio.wait_for(release_io.wait(), timeout=5.0)

            rt.reconciler.hooks = ReconcileHooks(before_io=pause_before_io)
            bg_task = asyncio.create_task(rt.reconcile_connectors())
            await asyncio.wait_for(in_io.wait(), timeout=5.0)
            assert len(rt._jobs) == 1, "background reconciliation must be tracked in runtime._jobs"
            assert admitted == [1], "background reconciliation must still not increment management Runtime.job spy"

            if inject_failure:
                raise AssertionError("deliberate invariant violation while I/O is paused")

            bg_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(bg_task, timeout=5.0)
            stop_task = asyncio.create_task(rt.stop())

            # Explicitly synchronize until Runtime.stop() has cancelled watchers and is parked draining _jobs.
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 5.0
            while not (rt._stopping and not rt._tasks):
                assert not stop_task.done(), "Runtime.stop() finished before draining in-flight jobs"
                if loop.time() >= deadline:
                    raise TimeoutError("timed out waiting for Runtime.stop() to reach job-drain barrier")
                await asyncio.sleep(0)
            await asyncio.sleep(0)
            assert not stop_task.done() and rt.store is not None and rt.lock.held

            release_io.set()
            await asyncio.wait_for(stop_task, timeout=5.0)
            assert rt.store is None and not rt.lock.held and not cred_path.exists()
            return setup.database, inst_id
        finally:
            release_io.set()
            if bg_task is not None and not bg_task.done():
                bg_task.cancel()
                try:
                    await asyncio.wait_for(bg_task, timeout=5.0)
                except BaseException:
                    pass
            if stop_task is not None and not stop_task.done():
                try:
                    await asyncio.wait_for(stop_task, timeout=5.0)
                except BaseException:
                    pass
            if rt.store is not None or rt.lock.held:
                await asyncio.wait_for(rt.stop(), timeout=5.0)

    db_path, inst_id = await _run_scenario("bg_spy", inject_failure=False)
    verify_store = Store(db_path)
    try:
        assert verify_store.query_one("SELECT state FROM connector_instances WHERE id = ?", (inst_id,))["state"] == "retired"
    finally:
        verify_store.close()

    # C0-R07 failure-path proof: an assertion failure while I/O is paused fails cleanly without hanging!
    with pytest.raises(AssertionError, match="deliberate invariant violation"):
        await asyncio.wait_for(_run_scenario("bg_spy_fail_path", inject_failure=True), timeout=5.0)


async def test_cg6a_regression_c0_r04_symlinked_and_permissive_secret_dir_refused(tmp_path):
    """C0-R04 regression:
    1) A symlinked <db>.credentials directory pointing to an external directory is refused,
       leaving the target file in the redirected directory untouched.
    2) A group/world-accessible (0755) <db>.credentials directory is refused.
    3) A symlinked leaf file inside a valid 0700 <db>.credentials directory is refused."""
    import os

    store = Store(tmp_path / "contain.db")
    try:
        _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(store, registry, delegations, credentials)
        connectors = Connectors(store, registry, reconciler)

        # Case 1: Symlinked <db>.credentials directory -> MUST BE REFUSED!
        victim_dir = tmp_path / "victim_dir"
        victim_dir.mkdir(mode=0o700)
        cred_dir = credentials.files.directory
        if cred_dir.exists():
            cred_dir.rmdir()
        os.symlink(victim_dir, cred_dir)

        registry.add_principal("sym-p", None)
        dest = {"transport": "http", "url": "http://127.0.0.1:18888/mcp", "credential_mode": "principal"}
        up_id = registry.register_upstream("qgsym", "mcp", dest)
        up = registry.get_upstream(up_id)
        cred_id = uuid.uuid4().hex
        victim_file = victim_dir / cred_id
        victim_file.write_text("victim-secret", encoding="utf-8")
        stamp = now()
        with store.transaction() as conn:
            conn.execute(
                "INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision, header, scheme, "
                "secret_file, secret_ref, state, created_at, updated_at) "
                "VALUES (?, 'sym-p', ?, ?, 'Authorization', 'Bearer', ?, NULL, 'active', ?, ?)",
                (cred_id, up.id, up.revision, str(cred_dir / cred_id), stamp, stamp),
            )
        inst = connectors.stage_instance("generic-mcp", "1.0.0", "sym-p", state="active")
        res = await connectors.retire(inst["id"], by="root")
        assert res["state"] == "retiring"
        assert victim_file.exists(), "symlinked .credentials directory must never allow unlinking victim file"
        (task,) = connectors.tasks_for_instance(inst["id"])
        assert task["status"] == "in_progress"  # aborted pre-I/O with unsafe_target_path
        # Direct _exec_delete_secret_file also refuses symlinked directory!
        assert reconciler._exec_delete_secret_file(task) == ("failed", "unsafe_target_path")
        assert victim_file.exists()

        # Replace symlink with a real directory but permissive 0755 mode -> MUST BE REFUSED!
        cred_dir.unlink()
        cred_dir.mkdir(mode=0o755)
        cred_dir.chmod(0o755)
        real_file = cred_dir / cred_id
        real_file.write_text("secret", encoding="utf-8")
        assert reconciler._exec_delete_secret_file(task) == ("failed", "unsafe_target_path")
        assert real_file.exists()

        # Tighten directory to 0700, replace leaf file with a symlink -> MUST BE REFUSED!
        cred_dir.chmod(0o700)
        real_file.unlink()
        os.symlink(victim_file, real_file)
        assert reconciler._exec_delete_secret_file(task) == ("failed", "unsafe_target_path")
        assert victim_file.exists() and os.path.islink(real_file)
    finally:
        store.close()


# ==========================================================================================================
# GATE CG-6b: Post-Upstream-Revoke Crash Consistency & Missing Token Attention State
# ==========================================================================================================

async def test_cg6b_post_upstream_revoke_crash_recovery_and_missing_token_ack(tmp_path, monkeypatch):
    """CG-6b:
    1) Upstream RFC 7009 returns 200 OK, local SQLite commit crashes before COMMIT; 0600 file stays on
       disk; after lease expiry/restart, startup reconciler re-claims epoch 2, sends idempotent RFC 7009
       200 OK, commits done, deletes 0600 file, and converges to retired.
    2) Missing 0600 delegation file before restart transitions cleanly to non-retriable token_file_missing
       attention state without looping, and operator acknowledge_task unblocks cleanup & retires."""
    revoke_calls: list[str] = []

    async def fake_revoke(self, client_id: str, refresh_token: str) -> bool:
        revoke_calls.append(refresh_token)
        return True

    monkeypatch.setattr(cb.ContextBridgeOAuth, "revoke", fake_revoke)

    # Sub-test 1: crash after upstream 200 OK, before local SQLite commit.
    now_t = [2000.0]
    db_path = tmp_path / "crash.db"
    store = Store(db_path)
    try:
        _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(
            store, registry, delegations, credentials,
            lease_seconds=20.0, safety_margin=2.0, clock=lambda: now_t[0],
        )
        connectors = Connectors(store, registry, reconciler)

        registry.add_principal("crash-p", None)
        del_id, _, del_path = _seed_contextbridge_delegation(store, registry, delegations, "crash-p")
        inst = connectors.stage_instance("chatgpt", "1.0.0", "crash-p", state="active")
        await connectors.retire(inst["id"], by="root", run_reconcile=False)

        async def crash_before_commit(task_id: str, epoch: int, token: str, next_status: str) -> None:
            raise RuntimeError("simulated crash before SQLite COMMIT")

        with pytest.raises(RuntimeError, match="simulated crash"):
            await reconciler.reconcile_instance(inst["id"], hooks=ReconcileHooks(before_commit=crash_before_commit))

        # Upstream 200 OK happened once, local commit crashed, 0600 token file MUST STILL BE ON DISK!
        assert revoke_calls == [f"cb-refresh-{del_id}"]
        assert del_path.exists()
        assert connectors.get_instance(inst["id"])["state"] == "retiring"
        tasks = connectors.tasks_for_instance(inst["id"])
        rev_t = next(t for t in tasks if t["task_kind"] == "upstream_rfc7009_revoke")
        assert rev_t["status"] == "in_progress" and rev_t["lease_epoch"] == 1
    finally:
        store.close()

    # Simulate process restart after lease expires: reconcile_offline (or Runtime.start()) recovers cleanly!
    now_t[0] += 30.0
    reports = await reconcile_offline(db_path, lease_seconds=20.0, safety_margin=2.0, clock=lambda: now_t[0])
    assert len(reports) == 1 and reports[0]["state"] == "retired"
    assert revoke_calls == [f"cb-refresh-{del_id}", f"cb-refresh-{del_id}"]  # idempotent RFC 7009 retry
    assert not del_path.exists()

    store2 = Store(db_path)
    try:
        row = store2.query_one("SELECT status, lease_epoch FROM connector_retirement_tasks WHERE task_id = ?",
                               (rev_t["task_id"],))
        assert row["status"] == "done" and row["lease_epoch"] == 2
        assert store2.query_one("SELECT state FROM connector_instances WHERE id = ?", (inst["id"],))["state"] == "retired"
    finally:
        store2.close()

    # Sub-test 2: missing 0600 delegation token file -> non-looping token_file_missing -> operator acknowledge_task.
    store3 = Store(tmp_path / "missing_tok.db")
    try:
        _set_registry_mode(store3)
        registry3 = Registry(store3)
        delegations3 = cb.Delegations(store3, registry3.audit)
        credentials3 = PrincipalCredentials(store3, registry3.audit)
        reconciler3 = RetirementReconciler(store3, registry3, delegations3, credentials3)
        connectors3 = Connectors(store3, registry3, reconciler3)

        registry3.add_principal("lost-p", None)
        del_id3, _, del_path3 = _seed_contextbridge_delegation(store3, registry3, delegations3, "lost-p")
        inst3 = connectors3.stage_instance("chatgpt", "1.0.0", "lost-p", state="active")
        await connectors3.retire(inst3["id"], by="root", run_reconcile=False)

        # Delete the 0600 file before reconciliation runs!
        del_path3.unlink()
        r1 = await reconciler3.reconcile_all()
        assert r1[0]["state"] == "retiring"
        tasks3 = connectors3.tasks_for_instance(inst3["id"])
        rev_t3 = next(t for t in tasks3 if t["task_kind"] == "upstream_rfc7009_revoke")
        assert rev_t3["status"] == "failed" and rev_t3["last_error_code"] == "token_file_missing"
        assert rev_t3["attempts"] == 1

        # Repeated reconcile_all() MUST NOT retry/loop on token_file_missing!
        r2 = await reconciler3.reconcile_all()
        assert r2[0]["tasks_run"] == []
        assert store3.query_one("SELECT attempts FROM connector_retirement_tasks WHERE task_id = ?",
                                (rev_t3["task_id"],))["attempts"] == 1

        # Operator verifies revocation in upstream dashboard and records audited acknowledgment -> converges to retired!
        ack_res = await reconciler3.acknowledge_task(rev_t3["task_id"], reason="verified_in_upstream_dashboard",
                                                     by="root")
        assert ack_res["state"] == "retired"
        assert store3.query_one("SELECT status FROM connector_retirement_tasks WHERE task_id = ?",
                                (rev_t3["task_id"],))["status"] == "acknowledged"
        ack_audit = store3.query("SELECT * FROM audit_events WHERE kind = 'connector.retire_task_acknowledged'")
        assert len(ack_audit) == 1
    finally:
        store3.close()


async def test_cg6b_regression_c0_r02_ol01_not_sent_preserves_attention_state(tmp_path):
    """C0-R02 regression: When an upstream's revision has changed (OL-01 mismatch -> not_sent),
    upstream_rfc7009_revoke MUST remain in non-retriable failed attention state (ol01_not_sent),
    MUST NOT unblock delete_secret_file or delete the 0600 delegation token file, and MUST only
    converge to retired after an authorized operator records an audited acknowledge_task."""
    store = Store(tmp_path / "ol01.db")
    try:
        _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(store, registry, delegations, credentials)
        connectors = Connectors(store, registry, reconciler)

        registry.add_principal("ol01-p", None)
        del_id, up_id, del_path = _seed_contextbridge_delegation(store, registry, delegations, "ol01-p", namespace="cbol")
        inst = connectors.stage_instance("chatgpt", "1.0.0", "ol01-p", state="active")

        # Change the upstream's revision so OL-01 refuses sending the old refresh token to the new destination!
        with store.transaction() as conn:
            conn.execute("UPDATE upstreams SET revision = revision + 1 WHERE id = ?", (up_id,))

        res = await connectors.retire(inst["id"], by="root")
        assert res["state"] == "retiring", "OL-01 not_sent must NOT mark retirement complete"
        assert del_path.exists(), "0600 delegation file must stay on disk until confirmed or acknowledged"

        tasks = connectors.tasks_for_instance(inst["id"])
        rev_t = next(t for t in tasks if t["task_kind"] == "upstream_rfc7009_revoke")
        del_t = next(t for t in tasks if t["task_kind"] == "delete_secret_file")
        assert rev_t["status"] == "failed" and rev_t["last_error_code"] == "ol01_not_sent"
        assert del_t["status"] == "pending"

        # Repeated reconciliation MUST NOT retry-loop on ol01_not_sent and MUST NOT claim delete_secret_file.
        again = await reconciler.reconcile_all()
        assert again[0]["tasks_run"] == []
        assert del_path.exists()
        assert (await reconciler.execute_task(del_t["task_id"]))["outcome"] == "not_claimable"

        # Operator verifies revocation in upstream dashboard and records audited acknowledgment -> unblocks & retires!
        ack = await reconciler.acknowledge_task(rev_t["task_id"], reason="verified_upstream_revoked", by="root")
        assert ack["state"] == "retired"
        assert not del_path.exists()
        assert store.query_one("SELECT status FROM connector_retirement_tasks WHERE task_id = ?",
                               (rev_t["task_id"],))["status"] == "acknowledged"
        assert store.query_one("SELECT status FROM connector_retirement_tasks WHERE task_id = ?",
                               (del_t["task_id"],))["status"] == "done"
    finally:
        store.close()


# ==========================================================================================================
# GATE CG-6c: Admission-vs-Retirement Authorization Races (MCP, A2A, REST, gRPC, Vault, Streams, Tasks, CB)
# ==========================================================================================================

class _BarrierFakeAdapter(Adapter):
    """Protocol-neutral adapter recording every upstream invocation and yielding controllable stream/task updates."""

    def __init__(self, protocol: str, stream_gate: asyncio.Event | None = None):
        self.protocol = protocol
        self.unary_calls = 0
        self.stream_calls = 0
        self.task_starts = 0
        self.task_cancels = 0
        self.stream_gate = stream_gate

    def features(self, target) -> Features:
        modes = {Mode.UNARY, Mode.SERVER_STREAM}
        if self.protocol == "a2a":
            modes.add(Mode.TASK)
        return Features(modes=frozenset(modes), cancellable=True)

    async def unary(self, request: Request) -> Result:
        self.unary_calls += 1
        return Result.completed({"ok": True})

    async def server_stream(self, request: Request):
        self.stream_calls += 1
        yield Event.of(EventKind.DATA, {"seq": 1})
        if self.stream_gate is not None:
            await self.stream_gate.wait()
        yield Event.of(EventKind.DATA, {"seq": 2})
        yield Event.of(EventKind.END, None)

    async def start_task(self, request: Request) -> TaskUpdate:
        self.task_starts += 1
        return TaskUpdate(TaskState.WORKING, upstream_ref="up-task-1")

    async def task_status(self, target, upstream_ref: str) -> TaskUpdate:
        return TaskUpdate(TaskState.WORKING, upstream_ref=upstream_ref)

    async def continue_task(self, request: Request, upstream_ref: str) -> TaskUpdate:
        return TaskUpdate(TaskState.WORKING, upstream_ref=upstream_ref)

    async def cancel(self, target, request_id: str, upstream_ref: str | None = None) -> CancelResult:
        self.task_cancels += 1
        return CancelResult.CONFIRMED


@pytest.mark.parametrize("config_mode", ["registry", "file"])
async def test_cg6c_admission_vs_retirement_races_all_protocols_and_vault(tmp_path, config_mode, monkeypatch):
    """CG-6c: Synchronized barrier tests across MCP, A2A, REST, gRPC, and Vault in BOTH registry and
    file modes, plus open stream termination, durable A2A task sweep, vault_held closure, and
    mid-refresh ContextBridge upstream revocation."""
    store = Store(tmp_path / f"race_{config_mode}.db")
    try:
        if config_mode == "registry":
            _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(store, registry, delegations, credentials)

        static_tok = new_token()
        static_sha = hash_token(static_tok)
        registry.add_principal("race-client", static_sha)

        # Register 4 protocol upstreams (MCP, A2A, REST, gRPC) and active grants for race-client.
        stream_gate = asyncio.Event()
        adapters = {
            "mcp": _BarrierFakeAdapter("mcp", stream_gate=stream_gate),
            "a2a": _BarrierFakeAdapter("a2a"),
            "rest": _BarrierFakeAdapter("rest"),
            "grpc": _BarrierFakeAdapter("grpc"),
        }
        caps_by_proto: dict[str, str] = {}
        schema_obj = {"type": "object", "properties": {}, "additionalProperties": True}
        for proto in ("mcp", "a2a", "rest", "grpc"):
            ns = f"ns-{proto}"
            up_id = registry.register_upstream(ns, proto, {"transport": "http", "url": f"http://127.0.0.1:9999/{proto}"})
            up = registry.get_upstream(up_id)
            cap_id = f"{proto}:{ns}/ping"
            desc = CapabilityDescriptor(
                name="ping", description="ping", input_schema=schema_obj,
                output_schema=None, annotations={}, required_scopes=(),
            )
            registry.refresh_catalogue(up.id, [desc], upstream_revision=up.revision)
            registry.grant("principal", "race-client", "allow", "upstream", ns,
                           expect=registry.binding_for("upstream", ns))
            registry.grant("principal", "race-client", "allow", "capability", cap_id,
                           expect=registry.binding_for("capability", cap_id))
            caps_by_proto[proto] = cap_id

        evaluator = Evaluator(registry)
        dispatcher = Dispatcher(evaluator, adapters)
        ledger = TaskLedger(dispatcher)
        connectors = Connectors(store, registry, reconciler)

        # Seed Vault identity, grant, and held approvals (pending + approved).
        held = _seed_vault_state(store, "race-client", tmp_path, with_held=True)

        @dataclass
        class _MiniRT:
            store: Store
            registry: Registry

        secrets_svc = Secrets(_MiniRT(store, registry))

        # Seed ContextBridge delegation for mid-refresh test.
        del_id, up_cb_id, del_path = _seed_contextbridge_delegation(store, registry, delegations, "race-client")
        del_obj = delegations.get_active(del_id)
        up_cb = registry.get_upstream(up_cb_id)

        inst = connectors.stage_instance("generic-mcp", "1.0.0", "race-client",
                                         ownership="dedicated", auth_mode="static_bearer", state="active")

        # 1. Admit requests across ALL FOUR protocols BEFORE retirement (prepare succeeds!).
        prepared_by_proto = {
            proto: await dispatcher.prepare("race-client", cap_id, {}, mode=Mode.UNARY)
            for proto, cap_id in caps_by_proto.items()
        }

        # 2. Start an open stream (receives event 1, pauses before event 2).
        stream_events: list[Event] = []
        stream_started = asyncio.Event()
        stream_closed_reason = ""

        async def consume_stream():
            nonlocal stream_closed_reason
            try:
                it = await dispatcher.stream("race-client", caps_by_proto["mcp"], {})
                async for ev in it:
                    stream_events.append(ev)
                    stream_started.set()
            except (Denied, StreamClosed) as exc:
                stream_closed_reason = getattr(exc, "reason", str(exc))
                stream_started.set()

        stream_task = asyncio.create_task(consume_stream())
        await stream_started.wait()
        assert len(stream_events) == 1

        # 3. Start a durable A2A task BEFORE retirement.
        a2a_view = await ledger.send("race-client", caps_by_proto["a2a"], {})
        a2a_task_id = a2a_view.id
        assert adapters["a2a"].task_starts == 1

        # 4. Pause a ContextBridge token refresh right in the middle of upstream HTTP refresh!
        refresh_in_flight = asyncio.Event()
        release_refresh = asyncio.Event()
        mid_refresh_revoked: list[str] = []

        async def slow_refresh(self, client_id: str, refresh_token: str) -> dict:
            refresh_in_flight.set()
            await release_refresh.wait()
            return {"access_token": "new-acc", "refresh_token": "new-rotated-refresh", "expires_at": 9999999999.0}

        async def spy_revoke(self, client_id: str, refresh_token: str) -> bool:
            mid_refresh_revoked.append(refresh_token)
            return True

        monkeypatch.setattr(cb.ContextBridgeOAuth, "refresh", slow_refresh)
        monkeypatch.setattr(cb.ContextBridgeOAuth, "revoke", spy_revoke)
        refresh_task = asyncio.create_task(
            delegations.access_token(del_obj, up_cb.destination, ("127.0.0.1",))
        )
        await refresh_in_flight.wait()

        # 5. Synchronized barrier: COMMIT Phase 1 retirement while all requests/streams/tasks/refreshes are paused!
        claims = {"credential": "static", "token_sha256": static_sha}
        p1 = connectors.retire_phase1(inst["id"], by="root")
        expected_state = "retiring_pending_file_removal" if config_mode == "file" else "retiring"
        assert p1["state"] == expected_state

        # 6. Release barriers across ALL FOUR protocols: Dispatcher.confirm() MUST deny with ZERO upstream calls!
        for proto, prep in prepared_by_proto.items():
            with pytest.raises(Denied):
                await dispatcher.confirm(prep, check=lambda conn: credential_current(conn, "race-client", claims))
            assert adapters[proto].unary_calls == 0, f"{proto} must have ZERO upstream invocations after retirement"

        # Verify deny audit records were emitted for all 4 protocols.
        deny_rows = store.query(
            "SELECT capability_id FROM audit_events WHERE principal_id = 'race-client' AND outcome = 'deny'"
        )
        denied_caps = {r["capability_id"] for r in deny_rows}
        for cap_id in caps_by_proto.values():
            assert cap_id in denied_caps

        # 7. Vault barrier: real Secrets.read() with instrumented VaultClient.call denies with ZERO backend calls!
        vault_backend_calls = 0

        class _InstrumentedVaultClient:
            async def call(self, method: str, path: str, body=None):
                nonlocal vault_backend_calls
                vault_backend_calls += 1
                return {"data": {"data": {"tok": "should-never-be-read"}, "metadata": {"version": 1}}}

            async def aclose(self):
                pass

        monkeypatch.setattr(vault, "current", lambda: object())
        monkeypatch.setattr(secrets_svc, "_client", lambda identity: _InstrumentedVaultClient())
        with pytest.raises(SecretsError, match="suspended"):
            await secrets_svc.read("race-client", ["secret/demo/app#tok"], values=True)
        assert vault_backend_calls == 0
        assert store.query_one("SELECT state FROM vault_held WHERE id = ?", (held["pending_id"],))["state"] == "denied"
        assert store.query_one("SELECT state FROM vault_held WHERE id = ?", (held["approved_id"],))["state"] == "expired"
        assert secrets_svc.approvals.release([held["approved_id"]]) is False

        # 8. Open stream releases event 2 -> re-authorizes at next event boundary and terminates immediately!
        stream_gate.set()
        await stream_task
        assert stream_closed_reason.startswith("authorization revoked")
        assert len(stream_events) == 1, "event 2 must never be delivered after retirement"

        # 9. Durable A2A task sweep cancels task and refuses get/continue!
        swept = await ledger.enforce_revocations()
        assert a2a_task_id in swept
        assert adapters["a2a"].task_cancels == 1
        with pytest.raises(Denied):
            await ledger.get("race-client", a2a_task_id)
        with pytest.raises(Denied):
            await ledger.continue_task("race-client", a2a_task_id, {})

        # 10. Mid-refresh ContextBridge releases -> detects get_active is None, revokes rotated refresh token
        #     upstream, raises RevokedMeanwhile, and never overwrites disk with the new token!
        release_refresh.set()
        with pytest.raises(cb.RevokedMeanwhile):
            await refresh_task
        assert "new-rotated-refresh" in mid_refresh_revoked
        assert "new-rotated-refresh" not in del_path.read_text(encoding="utf-8")
    finally:
        store.close()


@pytest.mark.parametrize("config_mode", ["registry", "file"])
async def test_cg6c_regression_c0_r06_real_frontends_and_instrumented_vault_barriers(tmp_path, config_mode, monkeypatch):
    """C0-R06 regression: Real protocol frontend admission-vs-retirement synchronized barriers across
    MCP (front.CoreTool), REST (rest_front.routes), A2A (a2a_front.LedgerHandler), gRPC (grpc_front.GRPCFront),
    and Vault (secrets_api.Secrets.read with instrumented VaultClient.call) in both registry and file modes."""
    import grpc
    from a2a.server.context import ServerCallContext
    from a2a.types import a2a_pb2
    from a2a.utils.errors import InvalidParamsError
    from fastmcp.exceptions import ToolError
    from fastmcp.server.auth import AccessToken
    from google.protobuf.empty_pb2 import Empty
    from starlette.applications import Starlette

    import omnilink.front as front_mod
    from omnilink import a2a_front, grpc_front, rest_front
    from omnilink.config_sync import SyncState
    from omnilink.front import CoreTool
    from omnilink.grpc_backend import Method

    store = Store(tmp_path / f"real_front_{config_mode}.db")
    try:
        if config_mode == "registry":
            _set_registry_mode(store)
        registry = Registry(store)
        delegations = cb.Delegations(store, registry.audit)
        credentials = PrincipalCredentials(store, registry.audit)
        reconciler = RetirementReconciler(store, registry, delegations, credentials)

        static_tok = new_token()
        static_sha = hash_token(static_tok)
        registry.add_principal("front-client", static_sha)

        adapters = {
            "mcp": _BarrierFakeAdapter("mcp"),
            "a2a": _BarrierFakeAdapter("a2a"),
            "rest": _BarrierFakeAdapter("rest"),
            "grpc": _BarrierFakeAdapter("grpc"),
        }
        schema_obj = {"type": "object", "properties": {}, "additionalProperties": True}

        # 1) MCP capability
        up_mcp = registry.get_upstream(registry.register_upstream("ns-mcp", "mcp", {"transport": "http", "url": "http://127.0.0.1:9901/mcp"}))
        registry.refresh_catalogue(up_mcp.id, [CapabilityDescriptor(name="ping", description="ping", input_schema=schema_obj)], upstream_revision=up_mcp.revision)
        registry.grant("principal", "front-client", "allow", "upstream", "ns-mcp", expect=registry.binding_for("upstream", "ns-mcp"))
        registry.grant("principal", "front-client", "allow", "capability", "mcp:ns-mcp/ping", expect=registry.binding_for("capability", "mcp:ns-mcp/ping"))

        # 2) REST capability (real rest_front route matching via annotations['rest'])
        up_rest = registry.get_upstream(registry.register_upstream("ns-rest", "rest", {"transport": "http", "url": "http://127.0.0.1:9902"}))
        rest_desc = CapabilityDescriptor(
            name="GET /ping", description="ping", input_schema=schema_obj,
            annotations={"rest": {"method": "GET", "path": "/ping", "display": "ping"}},
        )
        registry.refresh_catalogue(up_rest.id, [rest_desc], upstream_revision=up_rest.revision)
        rest_cap_id = "rest:ns-rest/GET /ping"
        registry.grant("principal", "front-client", "allow", "upstream", "ns-rest", expect=registry.binding_for("upstream", "ns-rest"))
        registry.grant("principal", "front-client", "allow", "capability", rest_cap_id, expect=registry.binding_for("capability", rest_cap_id))

        # 3) A2A agent capability (agent-level grant used by a2a_front.LedgerHandler)
        up_a2a = registry.get_upstream(registry.register_upstream("ns-a2a", "a2a", {"transport": "http", "url": "http://127.0.0.1:9903"}))
        registry.refresh_catalogue(up_a2a.id, [CapabilityDescriptor(name="chat", description="chat", input_schema=schema_obj)], upstream_revision=up_a2a.revision)
        registry.grant("principal", "front-client", "allow", "upstream", "ns-a2a", expect=registry.binding_for("upstream", "ns-a2a"))
        registry.grant("principal", "front-client", "allow", "agent", "ns-a2a", expect=registry.binding_for("agent", "ns-a2a"))

        # 4) gRPC capability (real grpc_front.GRPCFront resolution + protobuf Empty descriptor)
        up_grpc = registry.get_upstream(registry.register_upstream("ns-grpc", "grpc", {"transport": "grpc", "url": "http://127.0.0.1:9904"}))
        grpc_desc = CapabilityDescriptor(
            name="demo.PingService/Ping", description="ping", input_schema=schema_obj,
            annotations={"grpc": {"display": "ping"}},
        )
        registry.refresh_catalogue(up_grpc.id, [grpc_desc], upstream_revision=up_grpc.revision)
        grpc_cap_id = "grpc:ns-grpc/demo.PingService/Ping"
        registry.grant("principal", "front-client", "allow", "upstream", "ns-grpc", expect=registry.binding_for("upstream", "ns-grpc"))
        registry.grant("principal", "front-client", "allow", "capability", grpc_cap_id, expect=registry.binding_for("capability", grpc_cap_id))

        evaluator = Evaluator(registry)
        dispatcher = Dispatcher(evaluator, adapters)
        ledger = TaskLedger(dispatcher)
        connectors = Connectors(store, registry, reconciler)
        state = SyncState()
        state.ready = True

        class _FakeGRPCAdapter:
            async def method_for(self, target, revision: str) -> Method:
                return Method(
                    name="demo.PingService/Ping",
                    path="/demo.PingService/Ping",
                    input=Empty,
                    output=Empty,
                    server_streaming=False,
                    revision=revision,
                    client_streaming=False,
                )

        @dataclass
        class _FrontRT:
            store: Store
            registry: Registry
            evaluator: Evaluator
            dispatcher: Dispatcher
            ledger: TaskLedger
            state: SyncState
            grpc: Any

        rt = _FrontRT(store, registry, evaluator, dispatcher, ledger, state, _FakeGRPCAdapter())

        # Seed Vault state & instrument Secrets.read() with a barrier right between _prepare and final _admitted.
        _seed_vault_state(store, "front-client", tmp_path, with_held=False)
        secrets_svc = Secrets(rt)
        vault_backend_calls = 0

        class _SpyVaultClient:
            async def call(self, method: str, path: str, body=None):
                nonlocal vault_backend_calls
                vault_backend_calls += 1
                return {"data": {"data": {"tok": "leaked"}, "metadata": {"version": 1}}}

            async def aclose(self):
                pass

        monkeypatch.setattr(vault, "current", lambda: object())
        monkeypatch.setattr(secrets_svc, "_client", lambda identity: _SpyVaultClient())

        inst = connectors.stage_instance("generic-mcp", "1.0.0", "front-client",
                                         ownership="dedicated", auth_mode="static_bearer", state="active")

        # Synchronized barrier inside Dispatcher.confirm() (all 4 frontends) + Secrets._prepare() (Vault).
        arrived_confirm: set[str] = set()
        all_arrived = asyncio.Event()
        release_barrier = asyncio.Event()
        orig_confirm = dispatcher.confirm

        async def barrier_confirm(prepared, check=None, operation="dispatch"):
            arrived_confirm.add(prepared.request.target.protocol)
            if len(arrived_confirm) == 4 and vault_arrived.is_set():
                all_arrived.set()
            await release_barrier.wait()
            return await orig_confirm(prepared, check=check, operation=operation)

        monkeypatch.setattr(dispatcher, "confirm", barrier_confirm)

        vault_arrived = asyncio.Event()
        orig_prepare = secrets_svc._prepare

        async def barrier_vault_prepare(principal, names, operation, *, cas=None, mac=None):
            res = await orig_prepare(principal, names, operation, cas=cas, mac=mac)
            vault_arrived.set()
            if len(arrived_confirm) == 4:
                all_arrived.set()
            await release_barrier.wait()
            return res

        monkeypatch.setattr(secrets_svc, "_prepare", barrier_vault_prepare)

        claims = {"principal_id": "front-client", "credential": "static", "token_sha256": static_sha}
        monkeypatch.setattr(front_mod, "get_access_token",
                            lambda: AccessToken(token=static_tok, client_id="front-client", scopes=["mcp"], claims=claims))

        # Launch all 5 real frontend requests concurrently BEFORE retirement!
        # 1) MCP CoreTool.run
        mcp_tool = CoreTool(name="ping", description="ping", parameters=schema_obj)
        mcp_tool._runtime = rt
        mcp_tool._capability = "mcp:ns-mcp/ping"
        t_mcp = asyncio.create_task(mcp_tool.run({}))

        # 2) REST real Starlette ASGI route
        async def rest_auth(tok: str):
            if tok == static_tok:
                return rest_front.Caller("front-client", claims)
            return None

        rest_app = Starlette(routes=rest_front.routes(rt, rest_auth))

        async def call_rest():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=rest_app), base_url="http://127.0.0.1") as c:
                return await c.get("/rest/ns-rest/ping", headers={"Authorization": f"Bearer {static_tok}"})

        t_rest = asyncio.create_task(call_rest())

        # 3) A2A real LedgerHandler.on_message_send
        a2a_handler = a2a_front.LedgerHandler(rt)
        a2a_ctx = ServerCallContext(state={"omnilink": (a2a_front.Caller("front-client", claims), "ns-a2a")})
        a2a_req = a2a_pb2.SendMessageRequest(
            message=a2a_pb2.Message(
                message_id="m-1", role=a2a_pb2.ROLE_USER,
                parts=[a2a_pb2.Part(text="hello")],
            ),
            configuration=a2a_pb2.SendMessageConfiguration(return_immediately=True),
        )
        t_a2a = asyncio.create_task(a2a_handler.on_message_send(a2a_req, a2a_ctx))

        # 4) gRPC real GRPCFront.handle
        grpc_aborted: list[tuple[Any, str]] = []

        class _FakeGRPCContext:
            def invocation_metadata(self):
                return (("authorization", f"Bearer {static_tok}"), ("omnilink-namespace", "ns-grpc"))

            def time_remaining(self):
                return 30.0

            def set_trailing_metadata(self, md):
                pass

            async def abort(self, code, message):
                grpc_aborted.append((code, message))
                raise grpc.RpcError(message)

        async def _one_empty():
            yield Empty().SerializeToString()

        async def call_grpc():
            gfront = grpc_front.GRPCFront(rt)
            out = []
            try:
                async for msg in gfront.handle("/demo.PingService/Ping", _one_empty(), _FakeGRPCContext()):
                    out.append(msg)
            except grpc.RpcError:
                pass
            return out

        t_grpc = asyncio.create_task(call_grpc())

        # 5) Vault real Secrets.read
        t_vault = asyncio.create_task(secrets_svc.read("front-client", ["secret/demo/app#tok"], values=True))

        # Wait until ALL 5 real frontend requests have passed initial auth/admission and paused at the barrier!
        await asyncio.wait_for(all_arrived.wait(), timeout=5.0)

        # Commit Phase 1 retirement while all 5 real frontend requests are paused at the send boundary!
        p1 = connectors.retire_phase1(inst["id"], by="root")
        assert p1["state"] == ("retiring_pending_file_removal" if config_mode == "file" else "retiring")

        # Release the barrier!
        release_barrier.set()

        # Verify ALL 5 real frontends refuse with ZERO upstream/Vault invocations!
        with pytest.raises(ToolError):
            await t_mcp
        rest_resp = await t_rest
        assert rest_resp.status_code in (401, 404)
        with pytest.raises(InvalidParamsError):
            await t_a2a
        grpc_out = await t_grpc
        assert grpc_out == [] and grpc_aborted and grpc_aborted[0][0] == grpc.StatusCode.PERMISSION_DENIED
        with pytest.raises(SecretsError, match="suspended"):
            await t_vault

        assert adapters["mcp"].unary_calls == 0
        assert adapters["rest"].unary_calls == 0
        assert adapters["a2a"].task_starts == 0
        assert adapters["grpc"].unary_calls == 0
        assert vault_backend_calls == 0

        # Verify deny audit records were emitted for all 4 protocol frontends!
        deny_rows = store.query(
            "SELECT capability_id, detail FROM audit_events WHERE principal_id = 'front-client' AND outcome = 'deny'"
        )
        denied_caps = {r["capability_id"] for r in deny_rows if r["capability_id"] is not None}
        assert {"mcp:ns-mcp/ping", rest_cap_id, grpc_cap_id} <= denied_caps
        # Agent-level A2A authorize logs capability_id = NULL with its own deny record.
        assert any(r["capability_id"] is None for r in deny_rows)
        assert len(deny_rows) >= 4
    finally:
        store.close()
