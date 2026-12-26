"""Upstream authorizations (milestone 7a): what OmniLink holds, per principal, to act
on an upstream, as the management API reads it.

Two kinds, one model:

- ``oauth_delegation``: a principal's own OAuth delegation, approved in the upstream's
  consent. ContextBridge's (4e) is the first, with the whole lifecycle: link, re-link,
  revoke and check. A future OAuth 2.1 upstream (per-principal credentials, source 2)
  is another of this kind, with the same states and routes.
- ``static_credential``: a principal's own static credential for a principal-mode MCP
  upstream (per-principal credentials, step 1): read and revoke here, set offline only.

The state of each (principal, upstream) pair is derived when it is read; nothing new
is stored. Nothing here returns a token, a token file's path, a secret, a PKCE
verifier, a request's state or a stored free-text reason (reasons become codes)."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .contextbridge import SCOPE, DelegationError, LinkRequests, is_contextbridge
from .principal_credentials import principal_mode

KINDS = ("oauth_delegation", "static_credential")
STATES = ("active", "unreachable", "outdated", "broken", "revoked", "revoked_upstream", "not_linked")
REASONS = {"replaced": "replaced", "revoked in ContextBridge": "revoked_upstream", "administrator": "administrator"}
# A link request's ending reasons, as complete_link and LinkRequests write them, as codes.
REQUEST_REASONS = {"the request expired": "expired",
                   "the owner did not approve in ContextBridge": "refused",
                   "the ContextBridge upstream changed since the request": "upstream_changed",
                   "the principal is not active": "principal_inactive",
                   "ContextBridge's answer could not be exchanged": "exchange_failed",
                   "a newer request for this principal and upstream replaced it": "superseded"}
REQUEST_STATUSES = ("pending", "completing", "expired", "connected", "refused", "failed", "superseded",
                    "unknown")


def kind_of(destination: dict) -> str | None:
    if is_contextbridge(destination):
        return "oauth_delegation"
    if principal_mode(destination):
        return "static_credential"
    return None


def reason_code(reason: str | None) -> str | None:
    return None if reason is None else REASONS.get(reason, "other")


def _iso(seconds: Any) -> str | None:
    if not isinstance(seconds, (int, float)) or isinstance(seconds, bool):
        return None
    return datetime.fromtimestamp(float(seconds), timezone.utc).isoformat()


def client_hint(client_id: Any) -> str | None:
    """The first characters of the OAuth client ID OmniLink registered upstream: enough
    to find it in the upstream's own dashboard."""
    return client_id[:8] if isinstance(client_id, str) and client_id.isascii() and client_id.isprintable() else None


def request_status(runtime, key: str) -> dict:
    """One link request's state by name, as codes only."""
    found = LinkRequests(runtime.delegations.files).status(key)
    status = found.get("status") if found.get("status") in REQUEST_STATUSES else "unknown"
    out = {"request": key, "status": status, "devices": [d for d in found.get("devices") or [] if isinstance(d, str)]}
    if isinstance(found.get("principal"), str):
        out["principal"] = found["principal"]
    if isinstance(found.get("delegation"), str):
        out["delegation"] = found["delegation"]
    if found.get("reason") is not None:
        out["reason_code"] = REQUEST_REASONS.get(found["reason"], "other")
    return out


def _granted(store, namespace: str) -> set[str]:
    """Principals with an active allow grant on the upstream or one of its
    capabilities, directly or through a group."""
    rows = store.query("SELECT subject_kind, subject_id, target_kind, target FROM grants"
                       " WHERE effect = 'allow' AND state = 'active'")
    groups = {}
    for r in store.query("SELECT group_id, principal_id FROM group_members"):
        groups.setdefault(r["group_id"], set()).add(r["principal_id"])
    out: set[str] = set()
    for r in rows:
        target = r["target"]
        on_it = (r["target_kind"] == "upstream" and target == namespace) or \
            (r["target_kind"] == "capability" and target.split(":", 1)[-1].split("/", 1)[0] == namespace)
        if not on_it:
            continue
        out |= {r["subject_id"]} if r["subject_kind"] == "principal" else groups.get(r["subject_id"], set())
    return out


def _token_facts(runtime, row) -> dict | None:
    """The access token's expiry and when the pair was last written (created or
    refreshed); None if the token file cannot be read as it must be."""
    try:
        path = runtime.delegations.files.path_for(row["id"])
        tokens = runtime.delegations.files.read(path)
        written = os.stat(path).st_mtime
    except (DelegationError, OSError):
        return None
    if not isinstance(tokens.get("refresh_token"), str):
        return None
    # The scopes the upstream approved (its token response), as scope names only.
    approved = sorted({s for s in str(tokens.get("scope") or "").split() if SCOPE.fullmatch(s)})
    return {"access_expires_at": _iso(tokens.get("expires_at")), "refreshed_at": _iso(written), "scopes": approved}


def _delegation_entry(runtime, upstream, rows: list) -> dict:
    """One (principal, upstream) pair of an OAuth delegation upstream."""
    active = next((r for r in rows if r["state"] == "active"), None)
    entry: dict = {"state": "not_linked", "delegation": None, "last_check": None}
    if active is None:
        if rows:
            latest = rows[0]
            entry["state"] = "revoked_upstream" if latest["reason"] == "revoked in ContextBridge" else "revoked"
        return entry
    facts = _token_facts(runtime, active)
    outcome = runtime.delegations.outcomes.get(active["id"])
    if active["upstream_revision"] != upstream["revision"]:
        state = "outdated"
    elif facts is None:
        state = "broken"
    elif outcome is not None and outcome[0] == "unreachable":
        state = "unreachable"
    else:
        state = "active"
    entry["state"] = state
    entry["delegation"] = {"id": active["id"], "upstream_revision": active["upstream_revision"],
                           "devices": json.loads(active["devices"]), "created_at": active["created_at"],
                           "client_hint": client_hint(active["oauth_client_id"]),
                           **(facts or {"access_expires_at": None, "refreshed_at": None, "scopes": []})}
    if outcome is not None:
        entry["last_check"] = {"outcome": outcome[0], "at": outcome[1]}
    return entry


def _credential_entry(upstream, rows: list) -> dict:
    """One (principal, upstream) pair of a principal-mode upstream: no token to
    inspect and nothing to check."""
    active = next((r for r in rows if r["state"] == "active"), None)
    if active is None:
        return {"state": "revoked" if rows else "not_linked", "delegation": None, "last_check": None}
    return {"state": "outdated" if active["upstream_revision"] != upstream["revision"] else "active",
            "delegation": {"id": active["id"], "upstream_revision": active["upstream_revision"], "devices": [],
                           "created_at": active["created_at"], "client_hint": None, "access_expires_at": None,
                           "refreshed_at": None, "scopes": []},
            "last_check": None}


def _history(rows: list, kind: str) -> list[dict]:
    return [{"id": r["id"], "state": r["state"], "reason_code": reason_code(r["reason"]),
             "upstream_revision": r["upstream_revision"],
             "devices": json.loads(r["devices"]) if kind == "oauth_delegation" else [],
             "client_hint": client_hint(r["oauth_client_id"]) if kind == "oauth_delegation" else None,
             "created_at": r["created_at"], "updated_at": r["updated_at"]} for r in rows]


def overview(runtime, linking: dict) -> dict:
    """Every upstream that takes a per-principal authorization, with one entry per
    principal: its state, its current authorization, its pending link requests and its
    history (newest first). Read in one registry snapshot."""
    store = runtime.store
    with store.snapshot():
        principals = {r["id"]: bool(r["enabled"]) for r in store.query("SELECT id, enabled FROM principals ORDER BY id")}
        upstreams = []
        for up in store.query("SELECT id, namespace, revision, destination FROM upstreams WHERE state = 'active'"
                              " ORDER BY namespace"):
            kind = kind_of(json.loads(up["destination"]))
            if kind is None:
                continue
            table = "delegations" if kind == "oauth_delegation" else "principal_credentials"
            rows = store.query(f"SELECT * FROM {table} WHERE upstream_id = ? ORDER BY created_at DESC, id",
                               (up["id"],))
            granted = _granted(store, up["namespace"])
            by_principal: dict[str, list] = {}
            for r in rows:
                by_principal.setdefault(r["principal_id"], []).append(r)
            entries = []
            for principal, enabled in principals.items():
                mine = by_principal.get(principal, [])
                entry = _delegation_entry(runtime, up, mine) if kind == "oauth_delegation" \
                    else _credential_entry(up, mine)
                entries.append({"principal": principal, "principal_enabled": enabled,
                                "granted": principal in granted, **entry, "history": _history(mine, kind)})
            upstreams.append({"namespace": up["namespace"], "upstream_id": up["id"], "revision": up["revision"],
                              "kind": kind, "entries": entries})
    waiting = LinkRequests(runtime.delegations.files).waiting()
    for upstream in upstreams:
        upstream["pending"] = [{k: w[k] for k in ("request", "principal", "devices", "scopes", "upstream_revision")}
                               | {"expires_at": _iso(w["expires_at"])}
                               for w in waiting if w["upstream_id"] == upstream["upstream_id"]]
    return {"linking": linking, "upstreams": upstreams}
