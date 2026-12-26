"""The management API, version 1 (3b): the control plane on its own loopback listener.

It is a separate HTTP listener from the MCP data plane, and the two never share a
credential: only administrator tokens (``core.admins``) are accepted here, and
they are refused by the MCP endpoint. Every route declares the permission it
needs, and the one central check (``admins.allowed``) denies by default.

Reads are available in both configuration modes. Changes (3b-2) are made only in
registry mode, where the registry is the source of truth; in file mode the file
is, and the only change is the one-way ``POST /migrate`` (idempotent: in registry
mode it answers ``200`` with ``migrated: false``). Each change is authorized again
inside the transaction that writes it, together with its ``admin.change`` audit
record (``Change``), and a committed change triggers a tracked revocation sweep.

**Changes: two authorization points.** The authorization *inside the transaction*
decides whether the change commits. The *release check* (below) then decides
whether the response is returned. If the credential changed between the commit and
the release, the change stays committed (and audited) but the response is withheld
with ``401``: in particular a client token created or rotated in that window is
never shown, and the recovery is to rotate that client again with a valid
administrator. A failure after the commit (for example while refreshing a
catalogue) is never reported as a rolled-back ``400``: it is ``500`` with
``committed: true``.

**Changes are tracked jobs.** A change runs as a job of the runtime: the
request's cancellation never interrupts it (it keeps its locks until its worker
thread has finished), a committed change is swept from the job itself, and
stopping the gateway drains running jobs before the store closes. An upstream
change commits and publishes its refresh under the sync lock, so no other refresh
(or review) runs between the two.

**Reviews are serialized with catalogue refreshes.** ``POST /grants`` and
``POST /approvals`` hold the same lock as every discovery and refresh, and check
inside their transaction that the data plane is ready and the namespace is not
stale: no review commits against a refresh in progress or one that just failed.
Approvals only re-bind existing suspended grants; new grants are made with
``POST /grants`` against an authority read from ``/capabilities``, whose every row
(and ``/capabilities/metadata``) is read in one registry snapshot.

**Requests are strict.** Unknown fields are refused (upstream fields per
transport), values are type-checked (integers are never booleans), and error
messages are fixed text that never echoes a request value or an exception's text.

**What responses carry.** Responses are explicit projections, never whole rows or
whole files: no token, token hash, credential reference, STDIO argument or
environment value, upstream URL, or anything derived from them is returned (a
changed destination shows only as a new upstream revision). Free text that could
carry a secret is not returned either:

- configuration and sync failures are reported as stable codes (``error_code``),
  never as the error text, which can quote the operator's file;
- the audit export is a per-field projection: each exported field is validated as
  an enumeration of the values the code writes, an identifier grammar or an
  integer, and a value that does not pass is dropped; free-form reasons are never
  exported;
- upstream descriptions, schemas and annotations are untrusted upstream content:
  ``capabilities`` returns only identifiers and revisions, and the raw metadata is
  served separately (``capabilities/metadata``, role ``admin`` only), labelled as
  untrusted. **The no-secrets guarantee does not cover that endpoint**: it returns
  what the upstream published, which may contain anything the upstream holds.
  Capability revisions are content hashes for change detection, not a
  confidentiality measure.

**The release check.** A request is authenticated when it arrives, and the token
is checked again immediately before the response is released: it must still be
the same administrator's, enabled, unexpired and in the same role. That final
check is the authorization's linearization point; data read before it is
returned only if the check passes.

- Requests must name the loopback host (``Host: 127.0.0.1`` or ``localhost``),
  which refuses DNS-rebinding requests from a browser.
- A missing or invalid token is ``401``; a valid token without the permission is
  ``403``. Both are audited (``admin.auth_failed``, ``admin.denied``) without the
  token.
- Every response, including framework errors, is ``Cache-Control: no-store``, with
  ``nosniff``, no referrer, no framing and a Content-Security-Policy; no response
  sets a cookie (credentials are bearer tokens only, so there is no CSRF surface).

**OAuth (4a-2).** When the gateway serves OAuth (``AdminOAuth``), an access token
issued for this API (an administrator subject, this API's audience) is accepted
beside administrator tokens. Its identity carries its scopes, and every permission
check intersects them with the administrator's current role; the release check
also requires the token's grant to be active and the role unchanged. Data-plane
tokens are refused. The dashboard's sign-in configuration, its OAuth callback page
and this API's protected-resource metadata are served only then.

**The dashboard (3c)** is served at ``/dashboard/`` by this listener: static files
with no data, so unauthenticated, under a strict CSP (own script and style only, no
inline code, API calls to this origin only). It is a client of this API and has no
other path: it signs in with an administrator token held only in page memory.
"""
from __future__ import annotations

import asyncio
import json
from importlib import resources
import logging
import re
import socket
import sqlite3
from datetime import datetime
from typing import Any, Awaitable, Callable

import uvicorn
from dataclasses import dataclass
from urllib.parse import urlsplit
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from .admin import AdminError, _latest, _may_grant, approve_entry, pending, pending_registry
from .config_sync import _sync_lock
from .auth import ConfigError, hash_token, new_token
from .core.admins import AdminError as AdminIdentityError
from .core.registry import RegistryError
from .core.store import StoreError
from .a2a_backend import AgentConfigError, parse_agent
from .rest_backend import APIConfigError, parse_api
from .grpc_backend import GRPCConfigError, parse_grpc
from .contextbridge import (CALLBACK_PATH, DEVICE, OUTCOMES, REQUEST_SECONDS, SCOPE, ContextBridgeConfigError,
                            DelegationError, LinkRequests, is_contextbridge, parse_contextbridge, request_link)
from .mcp_backend import ServerConfigError, parse_server
from .registry_mode import MigrationError
from .runtime import Stopping
from .upstream import UpstreamError, private_networks
from .capabilities import NAMESPACE, CapabilityError, parse_agent_id, parse_capability
from .core.registry import CURRENT_CAPABILITIES
from .core.adapter import CancelResult, Mode, Status, TaskState
from .core.admins import PERMISSIONS, ROLES, AdminIdentity, allowed
from .core.hooks import Stage
from .core.guardrails import KINDS as GUARDRAIL_KIND_STAGES
from .core.tasks import OPERATIONS as TASK_OPERATIONS
from .identifiers import PRINCIPAL_ID, valid_display_name
from .core.audit import AuditUnavailable
from .core.oauth import ACCESS_PREFIX, OAuthState, OAuthStateError, admin_access_current
from .upstream_auth import kind_of, overview as delegation_overview, request_status

OAUTH_SCOPES = frozenset({"mcp", "admin:read", "admin:write"})      # the scopes ``oauth`` issues (4a)

_log = logging.getLogger("omnilink.management")

LOOPBACK = "127.0.0.1"
PREFIX = "/api/v1"
MAX_AUDIT_PAGE = 500

# The audit export policy. Each exported field has a validator: an enumeration of
# the values the code writes, an identifier grammar, or an integer. A value that does
# not pass is omitted (the field is dropped, never returned as text), so a value
# whose provenance is not established cannot leave through the export. Identifiers
# must also name something the registry holds (a principal, group, administrator,
# namespace or capability), so a secret that merely fits an identifier's grammar is
# dropped too. Free-form
# keys (reason, fields, hook, context and correlation values) are never exported.
# Capability IDs and namespaces in it follow their grammar but name upstream tools:
# they are untrusted identifiers, not confidential data.
_HEX = re.compile(r"[0-9a-f]{32}")
_OPERATIONS = frozenset({"dispatch", "task.send", "task.dispatch"} | {f"invoke.{m}" for m in Mode}
                        | {f"task.{o}" for o in TASK_OPERATIONS} | set(TASK_OPERATIONS))


def _enum(*values) -> Callable[[Any], bool]:
    allowed_values = frozenset(str(v) for group in values for v in group)
    return lambda v: isinstance(v, str) and v in allowed_values


def _integer(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _capability(v: Any) -> bool:
    try:
        parse_capability(v)
        return True
    except (CapabilityError, TypeError):
        return False


# Identifier fields: checked against what the registry holds (``Known``).
IDENTIFIERS = {"namespace": "namespaces", "subject_id": "subjects", "target": "targets", "admin_id": "admins",
               "principal_id": "principals", "capability_id": "capabilities", "upstream_id": "upstreams",
               "oauth_client": "oauth_clients", "oauth_grant": "oauth_grants", "profile": "profiles",
               "from_profile": "profiles", "mirrored_from": "principals", "guardrail": "guardrails",
               "delegation": "delegations"}


class Known:
    """The identifiers the registry holds, read once per export page."""

    def __init__(self, store):
        q = store.query
        self.principals = {r[0] for r in q("SELECT id FROM principals")}
        self.admins = {r[0] for r in q("SELECT id FROM admins")}
        self.subjects = self.principals | {r[0] for r in q("SELECT id FROM groups")} | self.admins
        self.namespaces = {r[0] for r in q("SELECT DISTINCT namespace FROM upstreams")}
        self.capabilities = {r[0] for r in q("SELECT DISTINCT capability_id FROM capabilities")}
        self.targets = self.namespaces | self.capabilities | {f"a2a:{n}" for n in self.namespaces}
        self.upstreams = {r[0] for r in q("SELECT id FROM upstreams")}
        self.oauth_clients = {r[0] for r in q("SELECT client_id FROM oauth_clients")}
        self.oauth_grants = {r[0] for r in q("SELECT id FROM oauth_grants")}
        self.profiles = {r[0] for r in q("SELECT name FROM mission_profiles")}
        # Guardrail policies (5a-1) are deleted outright, so a name is known if a policy
        # holds it now or the code recorded creating one under it.
        self.guardrails = {r[0] for r in q("SELECT name FROM guardrails")} | \
            {r[0] for r in q("SELECT json_extract(detail, '$.guardrail') FROM audit_events"
                             " WHERE kind = 'guardrail.created'") if isinstance(r[0], str)}
        # Upstream authorizations (7a): OAuth delegations and per-principal credentials.
        self.delegations = {r[0] for r in q("SELECT id FROM delegations")} | \
            {r[0] for r in q("SELECT id FROM principal_credentials")}


AUDIT_EXPORT: dict[str, Callable[[Any], bool]] = {
    "namespace": lambda v: isinstance(v, str) and bool(NAMESPACE.fullmatch(v)),
    "protocol": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[a-z][a-z0-9]{0,15}", v)),
    "operation": _enum(_OPERATIONS),
    "subject_kind": _enum(("principal", "group")),
    "subject_id": lambda v: isinstance(v, str) and bool(PRINCIPAL_ID.fullmatch(v)),
    "target_kind": _enum(("upstream", "capability", "agent")),
    "target": lambda v: isinstance(v, str) and (_capability(v) or bool(NAMESPACE.fullmatch(v))
                                                or parse_agent_id(v) is not None),
    "effect": _enum(("allow", "deny")),
    "count": _integer, "snapshot_id": _integer, "from_revision": _integer, "to_revision": _integer,
    "request_id": lambda v: isinstance(v, str) and bool(_HEX.fullmatch(v)),
    "task_id": lambda v: isinstance(v, str) and bool(_HEX.fullmatch(v)),
    "status": _enum(Status),
    "state": _enum(TaskState, ("active", "suspended", "revoked")),
    "cancel": _enum(CancelResult),
    "stage": _enum(Stage),
    "mode": _enum(Mode),
    "admin_id": lambda v: isinstance(v, str) and bool(PRINCIPAL_ID.fullmatch(v)),
    "role": _enum(ROLES),
    "method": _enum(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")),
    "action": lambda v: v in ACTIONS or v in GUARDRAIL_KINDS,
    "config_mode": _enum(("file", "registry")),
    # A refused client token's reason class; never the token or its hash.
    "auth_failure": _enum(("malformed", "unknown", "disabled", "expired", "inactive")),
    # OAuth (4a): client IDs are the authorization server's own, grant IDs its own
    # random hex; both must name a record the registry holds. Scopes are an
    # enumeration.
    "oauth_client": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z0-9-]{1,64}", v)),
    "oauth_grant": lambda v: isinstance(v, str) and bool(_HEX.fullmatch(v)),
    "scope": lambda v: isinstance(v, str) and bool(v) and all(s in OAUTH_SCOPES for s in v.split(" ")),
    # Mission profiles: names must name a profile the registry holds, the mirror source
    # a principal; assignment IDs and review tokens are the planner's own hex.
    "profile": lambda v: isinstance(v, str) and bool(PRINCIPAL_ID.fullmatch(v)),
    "from_profile": lambda v: isinstance(v, str) and bool(PRINCIPAL_ID.fullmatch(v)),
    "version": _integer,
    "assignment": lambda v: isinstance(v, str) and bool(_HEX.fullmatch(v)),
    "review": lambda v: isinstance(v, str) and bool(_HEX.fullmatch(v)),
    "mirrored_from": lambda v: isinstance(v, str) and bool(PRINCIPAL_ID.fullmatch(v)),
    "expands": lambda v: isinstance(v, bool),
    # A guardrail policy's name (its grammar; and see ``Known.guardrails``).
    "guardrail": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[a-z][a-z0-9-]{0,63}", v)),
    # Upstream authorizations (7a): an ID the registry holds, a check's outcome, and
    # whether the upstream confirmed a revocation.
    "delegation": lambda v: isinstance(v, str) and bool(_HEX.fullmatch(v)),
    "check": _enum(OUTCOMES),
    "confirmed": lambda v: isinstance(v, bool),
    # OmniLink Vault (5b): why a management session ended, or a sign-in was refused.
    "vault_reason": _enum(("signed_out", "replaced", "expired", "binding", "policy", "renew_failed", "stopped",
                           "denied", "sealed", "unavailable", "invalid", "rate_limited", "not_configured")),
    # 5b.2: which secret was written, deleted or revealed (a path, never a value).
    "vault_mount": _enum(("secret", "human")),
    "vault_path": lambda v: isinstance(v, str) and len(v) <= 512 and all(
        re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", x) and x not in (".", "..") for x in v.split("/")),
    "vault_version": _integer,
}
AUDIT_COLUMNS: dict[str, Callable[[Any], bool]] = {
    "principal_id": lambda v: isinstance(v, str) and bool(PRINCIPAL_ID.fullmatch(v)),
    "capability_id": _capability,
    "upstream_id": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[0-9a-f-]{32,36}", v)),
    "grant_id": _integer, "policy_revision": _integer,
    "outcome": _enum(("allow", "deny")),
}


Handler = Callable[[Request, AdminIdentity], Awaitable[Any]]


# OmniLink Vault (5b): each fixed outcome's status. Never 401, which the dashboard
# reads as its own administrator token no longer being valid.
_VAULT_STATUS = {"invalid": 400, "denied": 403, "ended": 409, "not_configured": 404, "rate_limited": 429,
                 "unavailable": 502, "sealed": 503, "no_session": 409, "step_up": 403, "cas_mismatch": 409,
                 "not_found": 404, "multi_field": 409, "read_only": 409, "reveal_off": 403, "no_entity": 404}


def _vault_request_problem(request: Request) -> str | None:
    """A vault change must be a JSON request from the dashboard's own origin."""
    media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media != "application/json":
        return "vault requests need Content-Type: application/json"
    origin = request.headers.get("origin")
    if not origin or origin != f"{request.url.scheme}://{request.headers.get('host', '')}":
        return "vault requests must come from the dashboard's own origin"
    return None


def _json(body: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


MAX_BODY = 64 << 10
ACTIONS = ("config.migrate", "client.create", "client.rotate", "client.enable", "client.disable", "client.expiry",
           "upstream.create", "upstream.update", "upstream.delete", "upstream.refresh", "grant.create",
           "grant.revoke", "grant.reject", "grant.approve", "oauth_grant.revoke", "client.profile",
           "client.display_name",
           "vault.approval", "vault.grant", "vault.revoke", "vault.name", "vault.unname", "vault.limits",
           "vault.suspend", "vault.resume",
           "guardrail.put", "guardrail.delete",
           "profile.create", "profile.update", "profile.duplicate", "profile.retire", "permissions.apply",
           "mirror.apply",
           "delegation.link", "delegation.revoke", "delegation.check",
           "credential.vault_reference")
# A ``guardrail.*`` event records the policy's kind in ``action`` (5a-1).
GUARDRAIL_KINDS = frozenset(GUARDRAIL_KIND_STAGES)


class Unauthorized(Exception):
    """The administrator's credential or permission no longer holds inside the change."""


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# Error text returned as it is: fixed messages that never contain a request value.
# Anything else is reported by its class's generic message.
_FIXED_MESSAGES = frozenset({
    "each server must be an object", "server namespace must match [a-z][a-z0-9-]{0,23}",
    "http server needs a url", "stdio env must be an object",
    "stdio args must be a list of strings", "stdio pass_env must be a list of variable names",
    "error_text must be true or false",
    "Unsupported transport", "upstream URL is malformed", "upstream URL must use http or https",
    "upstream URL must not contain credentials", "upstream URL has no host", "upstream host does not resolve",
    "plain http is only allowed to loopback; use https", "credential must be an object",
    "credential needs exactly one of env or file", "credential env must be an upper-case variable name",
    "credential file must be an absolute path", "credential header must be a header name",
    "credential scheme must be a single word", "stdio command must be an absolute path",
    "stdio command must be an existing executable file", "stdio args must be strings",
    "stdio env must map upper-case names to strings", "stdio pass_env must list upper-case variable names",
    "stdio cwd must be an existing absolute directory", "nothing to approve for this entry",
    "the authority changed since it was reviewed; run pending again",
    # 5c-3a: the stdio sandbox's fixed messages.
    "sandbox must be an object or false", "unknown sandbox fields; allowed: network, read, write",
    "sandbox network must be true or false", "sandbox read must be a list of at most 32 absolute paths",
    "sandbox write must be a list of at most 32 absolute paths",
    "sandbox read cannot name /, /proc, /dev, /sys or /tmp", "sandbox write cannot name /, /proc, /dev, /sys or /tmp",
    # 5c-3a: allow_private's fixed messages.
    'allow_private: true was replaced in 5c-3a; list the approved private addresses or networks, '
    'for example ["10.0.0.5", "192.168.1.0/24"]',
    "allow_private must be a list of at most 32 private addresses or networks",
    "allow_private entries must be IP addresses or networks",
    "allow_private entries must be private or loopback addresses (never link-local, metadata or public ones)",
    "private or loopback address not approved by allow_private",
    "upstream destination refused: private or loopback address not approved by allow_private",
    # 5c-2: the TLS policy's own fixed messages.
    "tls must be an object", "unknown tls fields; allowed: ca_file, client_cert, client_key, min_version",
    "tls ca_file must be an absolute path", "tls client_cert must be an absolute path",
    "tls client_key must be an absolute path", "tls client_cert and client_key go together",
    'tls min_version must be "1.2" or "1.3"', "tls applies to http servers only",
    'tls min_version "1.3" is not available for gRPC services (gRPC cannot be held to 1.3)'})
_GENERIC = ((MigrationError, None), (ServerConfigError, "invalid upstream configuration"),
            (AgentConfigError, "invalid agent configuration"), (APIConfigError, "invalid API configuration"),
            (GRPCConfigError, "invalid gRPC configuration"),
            (ContextBridgeConfigError, "invalid ContextBridge configuration"),
            (UpstreamError, "invalid upstream configuration"), (ConfigError, "invalid configuration"),
            (AdminError, "the approval was refused"), (AdminIdentityError, "the change was refused"),
            (RegistryError, "the registry refused the change"), (StoreError, "the store refused the change"),
            (ValueError, "bad request"))


def _safe(exc: Exception) -> str:
    text = str(exc)
    if text in _FIXED_MESSAGES:
        return text
    for kind, message in _GENERIC:
        if isinstance(exc, kind):
            return text[:200] if message is None else message     # MigrationError: fixed text by construction
    return "the change was refused"


async def _body(request: Request) -> dict:
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_BODY:
            raise Refused(413, "request body too large")
    if not data:
        return {}
    try:
        body = json.loads(data)
    except ValueError as exc:
        raise Refused(400, "the body must be a JSON object") from exc
    if not isinstance(body, dict):
        raise Refused(400, "the body must be a JSON object")
    return body


def _fields(body: dict, allowed_keys: set[str], required: set[str] = frozenset()) -> dict:
    # The messages name only this API's own field names, never what was sent.
    if set(body) - allowed_keys:
        raise Refused(400, f"unknown fields; allowed: {sorted(allowed_keys)}")
    missing = set(required) - set(body)
    if missing:
        raise Refused(400, f"missing fields: {sorted(missing)}")
    return body


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# ``tls`` (5c-2): the upstream's TLS policy (CA file, client certificate, minimum version).
# ``error_text``: whether an MCP upstream's own tool error text may reach callers.
UPSTREAM_FIELDS = {"http": {"namespace", "transport", "url", "credential", "allow_private", "tls", "error_text",
                            # Per-principal credentials (principal_credentials): each principal's own,
                            # and the operator's pinned catalogue for discovery.
                            "credential_mode", "catalogue"},
                   # sandbox (5c-3a): the stdio upstream's sandbox allowances, or false.
                   "stdio": {"namespace", "transport", "command", "args", "env", "pass_env", "cwd", "sandbox",
                             "error_text"},
                   # An A2A agent (4b): its JSON-RPC endpoint and, optionally, its card's URL.
                   "a2a": {"namespace", "transport", "url", "card_url", "credential", "allow_private", "tls"},
                   # A REST API (4c): calls go only to base_url; the document is read from
                   # openapi_url (same origin) or openapi_file.
                   "rest": {"namespace", "transport", "base_url", "openapi_url", "openapi_file", "credential",
                            "allow_private", "tls"},
                   # A gRPC service (4d): its target and its descriptors (a file, or reflection).
                   "grpc": {"namespace", "transport", "url", "descriptor_set", "reflection", "credential",
                            "allow_private", "tls"},
                   # ContextBridge's Computer Engine (4e): an MCP upstream reached only by delegation.
                   "contextbridge": {"namespace", "transport", "url", "resource", "catalogue", "allow_private",
                                     "tls", "error_text"}}
_UPSTREAM_STRINGS = ("namespace", "url", "command", "cwd", "card_url", "base_url", "openapi_url", "openapi_file",
                     "descriptor_set", "resource", "catalogue", "credential_mode")


def _expected(body: dict) -> tuple[str, int] | None:
    """The optional condition of an update or deletion: the upstream ID and revision
    the caller read (``GET /upstreams``). Both are required together: a revision
    alone would match a namespace deleted and registered again."""
    upstream_id, revision = body.pop("expected_upstream_id", None), body.pop("expected_revision", None)
    if upstream_id is None and revision is None:
        return None
    if not isinstance(upstream_id, str) or not _int(revision):
        raise Refused(400, "expected_upstream_id (a string) and expected_revision (an integer) go together")
    return upstream_id, revision


def _server(body: dict, *, revision: bool = False):
    """An upstream definition from a request body: strict, per transport, as
    ``(namespace, destination, credential_ref, flags, expected, protocol)``. With
    ``revision``, an optional condition (``_expected``) is accepted and returned."""
    body = dict(body)
    expected = _expected(body) if revision else None
    transport = body.get("transport")
    if not isinstance(transport, str) or transport not in UPSTREAM_FIELDS:
        raise Refused(400, "transport must be http, stdio, a2a, rest, grpc or contextbridge")
    _fields(body, UPSTREAM_FIELDS[transport], {"namespace", "transport"})
    for key in _UPSTREAM_STRINGS:
        if key in body and not isinstance(body[key], str):
            raise Refused(400, f"{key} must be a string")
    if transport == "a2a":
        body.pop("transport")
        return (*parse_agent(body), expected, "a2a")
    if transport == "rest":
        body.pop("transport")
        return (*parse_api(body), expected, "rest")
    if transport == "grpc":
        body.pop("transport")
        return (*parse_grpc(body), expected, "grpc")
    if transport == "contextbridge":
        body.pop("transport")
        return (*parse_contextbridge(body), expected, "mcp")
    return (*parse_server(body), expected, "mcp")


def _when(value: Any):
    if value is None:
        return None
    if not isinstance(value, str):
        raise Refused(400, "expires_at must be an ISO 8601 time with a timezone, or null")
    try:
        when = datetime.fromisoformat(value)
    except ValueError as exc:
        raise Refused(400, "expires_at must be an ISO 8601 time with a timezone, or null") from exc
    if when.tzinfo is None:
        raise Refused(400, "expires_at must include a timezone")
    return when


class Change:
    """One authorized change: ``run(action, fn)`` executes ``fn(conn)`` in a
    transaction that first re-checks the administrator's credential and permission
    and writes the change's audit record; any failure rolls all of it back."""

    def __init__(self, api: "Management", identity: AdminIdentity, credential: tuple[str, str], permission: str,
                 method: str, route: str):
        self.api, self.identity, self.credential, self.permission = api, identity, credential, permission
        self.method, self.route = method, route
        self.committed = False      # set (in the worker thread) as soon as a change has committed

    def valid(self) -> bool:
        return self.api.credential_valid(self.identity, self.credential) and \
            allowed(self.identity, self.permission)

    def precheck(self) -> None:
        """Before any preparatory work (the migration's final sync)."""
        if not self.valid():
            raise Unauthorized()

    def authorize(self, conn, action: str, **detail: Any) -> None:
        if not self.valid():
            raise Unauthorized()
        self.api.runtime.registry.audit.write(conn, "admin.change", admin_id=self.identity.id, role=self.identity.role,
                                              action=action, method=self.method, path=self.route, **detail)

    async def run(self, action: str, fn, **detail: Any):
        def work():
            with self.api.runtime.store.transaction() as conn:
                self.authorize(conn, action, **detail)
                result = fn(conn)
            self.committed = True
            return result
        return await asyncio.to_thread(work)


# The dashboard's Content-Security-Policy: only this origin's own script, style and
# images, API calls only to this origin, no framing, no forms posted anywhere, no
# inline script or style. API responses get the strictest policy (they are data).
DASHBOARD_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
                 "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
API_CSP = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
_SECURITY_HEADERS = [(b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer"),
                     (b"x-frame-options", b"DENY"), (b"cross-origin-opener-policy", b"same-origin"),
                     (b"cross-origin-resource-policy", b"same-origin"),
                     (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), clipboard-read=()")]
_REPLACED = {b"cache-control", b"set-cookie"} | {k for k, _ in _SECURITY_HEADERS}


class NoStore:
    """On every response, including framework errors: ``Cache-Control: no-store``,
    the browser security headers, a Content-Security-Policy (the strict API policy
    unless the response set its own) and never a cookie."""

    def __init__(self, app, keep_own: frozenset[bytes] = frozenset()):
        self.app = app
        self.keep_own = keep_own      # security headers a response may set for itself (the OAuth consent page)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def sending(message):
            if message["type"] == "http.response.start":
                own = {k.lower() for k, _ in message.get("headers", [])} & self.keep_own
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.lower() not in _REPLACED or k.lower() in own]
                if not any(k.lower() == b"content-security-policy" for k, _ in headers):
                    headers.append((b"content-security-policy", API_CSP.encode()))
                defaults = [(k, v) for k, v in _SECURITY_HEADERS if k not in own]
                message = {**message, "headers": headers + [(b"cache-control", b"no-store")] + defaults}
            await send(message)

        await self.app(scope, receive, sending)


DASHBOARD = "/dashboard"
_DASHBOARD_FILES = {"": ("index.html", "text/html; charset=utf-8"),
                    "app.js": ("app.js", "text/javascript; charset=utf-8"),
                    "app.css": ("app.css", "text/css; charset=utf-8"),
                    "icon.svg": ("icon.svg", "image/svg+xml"),
                    # Archivo (SIL Open Font License 1.1, ARCHIVO-OFL.txt), served from here:
                    # the dashboard loads nothing from elsewhere.
                    "archivo-400.woff2": ("archivo-400.woff2", "font/woff2"),
                    "archivo-600.woff2": ("archivo-600.woff2", "font/woff2"),
                    "archivo-800.woff2": ("archivo-800.woff2", "font/woff2"),
                    # The OAuth sign-in's callback page (4a-2), served at /dashboard/callback.
                    "callback.html": ("callback.html", "text/html; charset=utf-8"),
                    "callback.js": ("callback.js", "text/javascript; charset=utf-8")}


def _dashboard_assets() -> dict[str, tuple[bytes, str]]:
    root = resources.files("omnilink") / "dashboard"
    return {name: ((root / file).read_bytes(), media) for name, (file, media) in _DASHBOARD_FILES.items()}


@dataclass(frozen=True)
class AdminOAuth:
    """The management API's OAuth settings (4a-2): which authorization server issues
    its tokens, the audience they must carry, and the dashboard's own client."""
    issuer: str
    resource: str
    client_id: str
    redirect_uri: str
    scopes: tuple[str, ...]

    @property
    def metadata_path(self) -> str:
        return "/.well-known/oauth-protected-resource" + PREFIX


@dataclass(frozen=True)
class Endpoints:
    """Where the gateway's listeners are (7a), for ``GET /endpoints`` and for hosted
    delegation links. Nothing in it is secret. ``issuer`` is the OAuth listener's
    origin (public with ``--public-host``), None without an OAuth listener: then the
    dashboard cannot start a link, and linking stays the offline command."""
    issuer: str | None = None
    public: bool = False
    scheme: str = "http"
    data_port: int | None = None
    admin_port: int | None = None
    grpc_port: int | None = None
    redirect_hosts: tuple[str, ...] = ()
    principal_hints: tuple[tuple[str, str], ...] = ()


def _dashboard_csp(oauth: AdminOAuth | None) -> str:
    # With OAuth, the page also talks to the authorization server's token and
    # revocation endpoints (another loopback origin); nothing else.
    return DASHBOARD_CSP if oauth is None else DASHBOARD_CSP.replace(
        "connect-src 'self'", f"connect-src 'self' {oauth.issuer}")


class Management:
    def __init__(self, runtime: Any, oauth: AdminOAuth | None = None, endpoints: Endpoints | None = None):
        self.runtime = runtime
        self.oauth = oauth
        self.endpoints = endpoints
        self.csp = _dashboard_csp(oauth)
        self.routes: list[Route] = []
        self.paths: set[str] = set()
        for method, path, permission, handler in (
            ("GET", "/whoami", "read", self.whoami),
            ("GET", "/health", "read", self.health),
            ("GET", "/upstreams", "read", self.upstreams),
            ("GET", "/capabilities", "read", self.capabilities),
            ("GET", "/capabilities/metadata", "metadata.read", self.capability_metadata),
            ("GET", "/clients", "read", self.clients),
            ("GET", "/grants", "read", self.grants),
            ("GET", "/pending", "read", self.pending),
            ("GET", "/audit", "read", self.audit),
            ("GET", "/admins", "admins.read", self.admins),
            ("GET", "/oauth/clients", "read", self.oauth_clients),
            ("GET", "/agents", "read", self.agents),
            ("GET", "/oauth/grants", "read", self.oauth_grants),
            ("GET", "/guardrails", "read", self.guardrails),
            # Mission profiles and permission mirroring. Previews change nothing: each
            # plan is computed in a transaction that is rolled back.
            ("GET", "/profiles", "read", self.profiles),
            ("GET", "/profiles/{name}", "read", self.profile),
            ("GET", "/profiles/{name}/versions/{version:int}", "read", self.profile_version),
            ("POST", "/profiles/{name}/preview", "read", self.preview_profile),
            ("GET", "/clients/{client}/permissions", "read", self.client_permissions),
            ("GET", "/clients/{client}/delegation-template", "read", self.delegation_template),
            ("POST", "/permissions/preview", "read", self.preview_permissions),
            ("POST", "/mirror/preview", "read", self.preview_mirror),
            # Upstream authorizations and the gateway's addresses (7a).
            ("GET", "/endpoints", "read", self.endpoints_view),
            ("GET", "/delegations", "read", self.delegations_view),
            ("GET", "/delegations/requests/{request}", "read", self.delegation_request),
        ):
            self._add(method, path, permission, handler)
        for method, path, permission, handler, modes in (
            ("POST", "/migrate", "migrate", self.migrate, ("file", "registry")),
            ("POST", "/clients", "write", self.create_client, ("registry",)),
            ("POST", "/clients/{client}/rotate", "write", self.rotate_client, ("registry",)),
            ("POST", "/clients/{client}/enable", "write", self.enable_client, ("registry",)),
            ("POST", "/clients/{client}/disable", "revoke", self.disable_client, ("registry",)),
            ("PUT", "/clients/{client}/expiry", "write", self.client_expiry, ("registry",)),
            # How a client's tools are shown to it (5b); never what it may call.
            ("PUT", "/clients/{client}/profile", "write", self.client_profile, ("registry",)),
            # The label shown beside the client's id; the id itself never changes.
            ("PUT", "/clients/{client}/display-name", "write", self.client_display_name, ("registry",)),
            ("POST", "/upstreams", "write", self.create_upstream, ("registry",)),
            ("PUT", "/upstreams/{namespace}", "write", self.update_upstream, ("registry",)),
            ("DELETE", "/upstreams/{namespace}", "write", self.delete_upstream, ("registry",)),
            ("POST", "/upstreams/{namespace}/refresh", "write", self.refresh_upstream, ("registry",)),
            ("POST", "/grants", "approve", self.create_grant, ("registry",)),
            ("DELETE", "/grants/{grant_id:int}", "revoke", self.revoke_grant, ("registry",)),
            ("POST", "/grants/{grant_id:int}/reject", "approve", self.reject_grant, ("registry",)),
            ("POST", "/approvals", "approve", self.approve, ("registry",)),
            # OAuth grants live in the database in either mode, so they can be revoked in either.
            ("POST", "/oauth/grants/{grant_id}/revoke", "revoke", self.revoke_oauth_grant, ("file", "registry")),
            # Guardrail policies (5a-1). Changing or removing one can widen what is allowed,
            # so both need the approve permission.
            ("PUT", "/guardrails/{name}", "approve", self.put_guardrail, ("registry",)),
            ("DELETE", "/guardrails/{name}", "approve", self.delete_guardrail, ("registry",)),
            # Mission profiles. Creating, editing and duplicating one never gives anyone
            # anything (assignments are pinned to their approved version); retiring only
            # takes away. Assignments, restrictions and mirroring go through the planner:
            # an expansion commits only with the review token of its exact plan.
            ("POST", "/profiles", "write", self.create_profile, ("registry",)),
            ("PUT", "/profiles/{name}", "write", self.update_profile, ("registry",)),
            ("POST", "/profiles/{name}/duplicate", "write", self.duplicate_profile, ("registry",)),
            ("POST", "/profiles/{name}/retire", "revoke", self.retire_profile, ("registry",)),
            ("POST", "/permissions/apply", "approve", self.apply_permissions, ("registry",)),
            ("POST", "/mirror", "approve", self.mirror, ("registry",)),
            # Upstream authorizations (7a) live in the database in either mode, as OAuth
            # grants do. Linking creates authority elsewhere (approve); a check rotates
            # tokens and may revoke here (write).
            ("POST", "/delegations", "approve", self.link_delegation, ("file", "registry")),
            ("POST", "/delegations/{delegation_id}/revoke", "revoke", self.revoke_delegation, ("file", "registry")),
            ("POST", "/delegations/{delegation_id}/check", "write", self.check_delegation, ("file", "registry")),
        ):
            self._add_change(method, path, permission, handler, modes)
        # OmniLink Vault (5b): the backend's status, and the owner's management session.
        # Not registry changes: they work in either mode, and nothing is stored.
        self._vault_manager = None
        for method, path, permission, handler in (
            ("GET", "/vault/status", "read", self.vault_status),
            ("POST", "/vault/session", "write", self.vault_sign_in),
            ("POST", "/vault/session/end", "write", self.vault_sign_out),
            # The Secrets page (5b.2): metadata, new versions, soft delete and Reveal.
            ("GET", "/vault/secrets", "metadata.read", self.vault_secrets),
            ("POST", "/vault/secrets/write", "write", self.vault_write),
            ("POST", "/vault/secrets/delete", "write", self.vault_delete),
            ("POST", "/vault/secrets/reveal", "write", self.vault_reveal),
            # Pages 15 to 17 (5b.3): read with OmniLink's runtime identity and local
            # files; no management session needed.
            ("GET", "/vault/bindings", "metadata.read", self.vault_bindings),
            ("GET", "/vault/health", "metadata.read", self.vault_health),
            ("GET", "/vault/backend", "metadata.read", self.vault_backend),
            # The Access page and held operations (5c.4): read without a session; group
            # membership through the owner's management session.
            ("GET", "/vault/access", "metadata.read", self.vault_access),
            ("GET", "/vault/approvals", "read", self.vault_approvals),
            ("GET", "/vault/access/membership", "metadata.read", self.vault_membership),
            ("POST", "/vault/access/membership/sync", "write", self.vault_membership_sync),
        ):
            self._add_vault(method, path, permission, handler)
        # Changing a reference (5b.3): a change, authorized again inside its transaction.
        # An upstream's shared reference is an upstream change (a new revision, its
        # grants approved again, registry mode); a principal's binding lives in the
        # database in either mode, as delegations do, and creates authority (approve).
        for method, path, permission, handler, modes in (
            ("POST", "/vault/bindings/upstream", "write", self.vault_bind_upstream, ("registry",)),
            ("POST", "/vault/bindings/principal", "approve", self.vault_bind_principal, ("file", "registry")),
            # The Access page (5c.4). In file mode the Vault tab is read-only (design),
            # so these are registry mode only; omnilink-admin works in either.
            ("PUT", "/vault/access/grants", "approve", self.vault_grant, ("registry",)),
            ("POST", "/vault/access/grants/revoke", "revoke", self.vault_revoke, ("registry",)),
            ("PUT", "/vault/access/names", "approve", self.vault_name, ("registry",)),
            ("POST", "/vault/access/names/remove", "write", self.vault_unname, ("registry",)),
            ("PUT", "/vault/access/limits", "write", self.vault_limits, ("registry",)),
            ("POST", "/vault/access/suspend", "revoke", self.vault_suspend, ("registry",)),
            ("POST", "/vault/access/resume", "approve", self.vault_resume, ("registry",)),
            ("POST", "/vault/approvals/decide", "approve", self.vault_decide, ("registry",)),
        ):
            self._add_change(method, path, permission, handler, modes)
        self._dashboard()

    # -- the dashboard (3c) -----------------------------------------------------------------------------

    def _dashboard(self) -> None:
        """The dashboard's static files: the same for everyone and holding no data,
        so they are served without authentication. Everything the dashboard shows or
        changes goes through the API routes above, with the administrator's token."""
        assets = _dashboard_assets()

        async def redirect(request: Request) -> Response:
            return RedirectResponse(DASHBOARD + "/", status_code=308)

        async def asset(request: Request) -> Response:
            found = assets.get(request.path_params.get("name", ""))
            if found is None:
                return _json({"error": "not found"}, 404)
            body, media = found
            return Response(body, media_type=media, headers={"Content-Security-Policy": self.csp})

        async def sign_in(request: Request) -> Response:
            # Public configuration (no secret): where the dashboard's OAuth sign-in goes.
            o = self.oauth
            if o is None:
                return _json({"error": "not found"}, 404)
            return _json({"issuer": o.issuer, "authorization_endpoint": o.issuer + "/authorize",
                          "token_endpoint": o.issuer + "/token", "revocation_endpoint": o.issuer + "/revoke",
                          "client_id": o.client_id, "redirect_uri": o.redirect_uri, "scope": " ".join(o.scopes),
                          "resource": o.resource})

        async def callback(request: Request) -> Response:
            if self.oauth is None:
                return _json({"error": "not found"}, 404)
            body, media = assets["callback.html"]
            return Response(body, media_type=media, headers={"Content-Security-Policy": self.csp})

        async def resource_metadata(request: Request) -> Response:
            o = self.oauth
            if o is None:
                return _json({"error": "not found"}, 404)
            return _json({"resource": o.resource, "authorization_servers": [o.issuer],
                          "scopes_supported": list(o.scopes), "bearer_methods_supported": ["header"]})

        self.routes.append(Route(DASHBOARD + "/sign-in.json", sign_in, methods=["GET"]))
        self.routes.append(Route(DASHBOARD + "/callback", callback, methods=["GET"]))
        self.routes.append(Route("/.well-known/oauth-protected-resource" + PREFIX, resource_metadata, methods=["GET"]))
        self.routes.append(Route(DASHBOARD, redirect, methods=["GET"]))
        self.routes.append(Route(DASHBOARD + "/", asset, methods=["GET"]))
        self.routes.append(Route(DASHBOARD + "/{name}", asset, methods=["GET"]))

    # -- the one gate --------------------------------------------------------------------------------

    def _add(self, method: str, path: str, permission: str, handler: Handler) -> None:
        if permission not in PERMISSIONS:
            raise ValueError(f"route {path} names an unknown permission")    # no route without a known permission

        route = PREFIX + path

        async def endpoint(request: Request) -> JSONResponse:
            authenticated = await self._authenticate(request, route)
            if authenticated is None:
                return self._unauthorized()
            identity, credential = authenticated
            if not allowed(identity, permission):
                await self._audit("admin.denied", admin_id=identity.id, role=identity.role,
                                  method=request.method, path=route)
                return _json({"error": "forbidden"}, 403)
            try:
                body = await handler(request, identity)
            except Refused as exc:
                body, status = {"error": exc.message}, exc.status
            except ValueError:
                body, status = {"error": "bad request"}, 400
            else:
                status = 200
            # The release check: nothing is returned unless the credential is still valid.
            released = await self._release(lambda: self.credential_valid(identity, credential))
            if released is None:
                return _json({"error": "the gateway is stopping"}, 503)
            if not released:
                await self._audit("admin.auth_failed", reason="changed", admin_id=identity.id,
                                  method=request.method, path=route)
                return self._unauthorized()
            return _json(body, status)

        self.routes.append(Route(route, endpoint, methods=[method]))
        self.paths.add(route)

    async def _release(self, check) -> bool | None:
        """The release check; None if it cannot be made because the gateway stopped
        (nothing is released then)."""
        if self.runtime.store is None:
            return None
        try:
            return await asyncio.to_thread(check)
        except (sqlite3.ProgrammingError, StoreError, AttributeError):
            if self.runtime.store is None:
                return None
            raise

    async def _authenticate(self, request: Request, route: str) -> tuple[AdminIdentity, tuple[str, str]] | None:
        """The identity and the credential it was authenticated with: an administrator
        token (``admin``), or with OAuth configured an access token for this API
        (``oauth``, 4a-2) whose identity carries its scopes."""
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        token = token.strip()
        found = None
        if scheme.lower() == "bearer" and token:
            if token.startswith(ACCESS_PREFIX):
                found = await asyncio.to_thread(self._oauth_identity, token) if self.oauth is not None else None
            else:
                admin = await asyncio.to_thread(self.runtime.admins.authenticate_hash, token)
                found = None if admin is None else (admin[0], ("admin", admin[1]))
        if found is None:
            await self._audit("admin.auth_failed", reason="missing" if not header else "invalid",
                              method=request.method, path=route)
        return found

    def _oauth_identity(self, token: str) -> tuple[AdminIdentity, tuple[str, str]] | None:
        access = OAuthState(self.runtime.store, self.runtime.registry.audit).find_access(token)
        # Only a token for this API: an administrator subject and this audience. A
        # data-plane token (a principal, the MCP audience) is refused.
        if access is None or access.admin_id is None or access.resource != self.oauth.resource:
            return None
        row = self.runtime.store.query_one("SELECT role FROM admins WHERE id = ?", (access.admin_id,))
        if row is None:
            return None
        return AdminIdentity(access.admin_id, row["role"], frozenset(access.scopes)), ("oauth", access.token_sha256)

    def credential_valid(self, identity: AdminIdentity, credential: tuple[str, str]) -> bool:
        """The release check, for either credential: still this administrator's,
        enabled, unexpired and in the same role; for an OAuth token also its grant
        active, the token unexpired and for this API."""
        kind, digest = credential
        if kind == "admin":
            return self.runtime.admins.still_valid(identity, digest)
        if kind != "oauth" or self.oauth is None:
            return False
        with self.runtime.store.snapshot() as conn:
            if not admin_access_current(conn, digest, identity.id, self.oauth.resource):
                return False
            row = conn.execute("SELECT role FROM admins WHERE id = ?", (identity.id,)).fetchone()
        return row is not None and row["role"] == identity.role

    def _unauthorized(self, **extra: Any) -> JSONResponse:
        response = _json({"error": "unauthorized", **extra}, 401)
        if self.oauth is not None:
            resource = urlsplit(self.oauth.resource)
            response.headers["WWW-Authenticate"] = (f'Bearer resource_metadata="{resource.scheme}://{LOOPBACK}:'
                                                    f'{resource.port}{self.oauth.metadata_path}"')
        return response

    def _add_change(self, method: str, path: str, permission: str, handler, modes: tuple[str, ...]) -> None:
        """A change. Authorized again inside the transaction that writes it, together
        with its audit record, and released only after the release check."""
        if permission not in PERMISSIONS:
            raise ValueError(f"route {path} names an unknown permission")
        route = PREFIX + path

        async def endpoint(request: Request) -> JSONResponse:
            authenticated = await self._authenticate(request, route)
            if authenticated is None:
                return self._unauthorized()
            identity, credential = authenticated
            if not allowed(identity, permission):
                await self._audit("admin.denied", admin_id=identity.id, role=identity.role,
                                  method=request.method, path=route)
                return _json({"error": "forbidden"}, 403)
            if self.runtime.mode not in modes:
                return _json({"error": "the configuration is owned by the file; migrate to registry mode first"
                              if self.runtime.mode == "file" else "already in registry mode"}, 409)
            change = Change(self, identity, credential, permission, request.method, route)
            try:
                # Read (bounded) before the change is admitted as a job, so a slow
                # client never holds up a job that shutdown has to wait for.
                body = await _body(request)
            except Refused as exc:
                return _json({"error": exc.message}, exc.status)

            async def job():
                # A tracked job: the request's cancellation never reaches it, it keeps
                # its locks until its worker thread is done, ``stop`` drains it, and a
                # committed change is swept from here, whatever happens to the response.
                try:
                    return await handler(request, change, body)
                finally:
                    if change.committed:
                        self.runtime.request_sweep()

            try:
                admitted = self.runtime.job(job())
            except Stopping:
                return _json({"error": "the gateway is stopping"}, 503)
            try:
                result = await admitted
            except Unauthorized:
                await self._audit("admin.auth_failed", reason="changed", admin_id=identity.id,
                                  method=request.method, path=route)
                return self._unauthorized()
            except Exception as exc:
                if change.committed:
                    # Never reported as a rolled-back change: it was committed (and swept).
                    _log.error("A committed change could not complete its response (%s)", type(exc).__name__)
                    released = await self._release(change.valid)
                    if released is None:
                        return _json({"error": "the gateway is stopping", "committed": True}, 503)
                    if not released:
                        await self._audit("admin.auth_failed", reason="changed", admin_id=identity.id,
                                          method=request.method, path=route)
                        return self._unauthorized()
                    return _json({"error": "the change was committed, but its response could not be completed",
                                  "committed": True}, 500)
                if isinstance(exc, Refused):
                    return _json({"error": exc.message}, exc.status)
                if isinstance(exc, (AdminError, AdminIdentityError, RegistryError, ConfigError, ServerConfigError,
                                    AgentConfigError, UpstreamError, MigrationError, StoreError, ValueError)):
                    return _json({"error": _safe(exc)}, 400)
                raise
            # The release check: a committed change stays committed, but its response
            # (which may carry a new client token) is released only to a credential
            # that is still valid.
            released = await self._release(change.valid)
            if released is None:
                # Stopped while the change ran: it is committed, but no check can be made.
                return _json({"error": "the gateway is stopping", "committed": change.committed}, 503)
            if not released:
                await self._audit("admin.auth_failed", reason="changed", admin_id=identity.id,
                                  method=request.method, path=route)
                return self._unauthorized()
            return _json(result, 200)

        self.routes.append(Route(route, endpoint, methods=[method]))
        self.paths.add(route)

    # -- OmniLink Vault (5b) -------------------------------------------------------------------------

    def _add_vault(self, method: str, path: str, permission: str, handler) -> None:
        """A vault endpoint: the same authentication, permission and release check as
        every route; for a POST also a JSON body from the dashboard's own origin
        (CSRF). Outcomes are the fixed set of ``vault_management.OUTCOMES``."""
        if permission not in PERMISSIONS:
            raise ValueError(f"route {path} names an unknown permission")
        from .vault_management import ManagementError
        route = PREFIX + path

        async def endpoint(request: Request) -> JSONResponse:
            authenticated = await self._authenticate(request, route)
            if authenticated is None:
                return self._unauthorized()
            identity, credential = authenticated
            if not allowed(identity, permission):
                await self._audit("admin.denied", admin_id=identity.id, role=identity.role,
                                  method=request.method, path=route)
                return _json({"error": "forbidden"}, 403)
            body: dict = {}
            if method == "POST":
                problem = _vault_request_problem(request)
                if problem is not None:
                    return _json({"error": problem}, 403)
                try:
                    body = await _body(request)
                except Refused as exc:
                    return _json({"error": exc.message}, exc.status)
            binding = await self._vault_binding(request, credential)
            opened = None
            try:
                result, opened = await handler(request, identity, binding, body)
                status = 200
            except ManagementError as exc:
                result, status = {"error": exc.outcome}, _VAULT_STATUS[exc.outcome]
            except Refused as exc:
                result, status = {"error": exc.message}, exc.status
            released = await self._release(lambda: self.credential_valid(identity, credential))
            if not released:
                if opened is not None:          # never leave a session the caller cannot use
                    await opened()
                if released is None:
                    return _json({"error": "the gateway is stopping"}, 503)
                await self._audit("admin.auth_failed", reason="changed", admin_id=identity.id,
                                  method=request.method, path=route)
                return self._unauthorized()
            return _json(result, status)

        self.routes.append(Route(route, endpoint, methods=[method]))
        self.paths.add(route)

    def _vault(self):
        """This dashboard's management sessions, for the gateway's vault configuration
        (None when the vault source is disabled)."""
        from . import vault, vault_management
        config = vault.current()
        manager = self._vault_manager
        if manager is not None and (manager.config is not config or manager._closed):
            if not manager._closed:
                asyncio.ensure_future(manager.aclose())     # a replaced configuration ends its sessions
            manager = self._vault_manager = None
        if manager is None and config is not None:
            manager = self._vault_manager = vault_management.register(
                vault_management.Manager(config, self._audit))
        return manager

    async def _vault_binding(self, request: Request, credential: tuple[str, str]) -> tuple[str, str]:
        """What a management session is bound to: the administrator token, or for an
        OAuth sign-in its grant (the access token itself is refreshed)."""
        kind, digest = credential
        if kind != "oauth":
            return kind, digest
        token = request.headers.get("authorization", "").partition(" ")[2].strip()
        access = await asyncio.to_thread(
            OAuthState(self.runtime.store, self.runtime.registry.audit).find_access, token)
        return ("oauth", access.grant_id) if access is not None else ("oauth", digest)

    async def vault_status(self, request: Request, identity: AdminIdentity, binding, body):
        from .vault_management import SESSION_HEADER
        manager = self._vault()
        if manager is None:
            return {"state": "not_configured", "backend": None, "address": None, "version": None,
                    "management": False, "session": None, "kill_switch": None}, None
        status = await manager.status()
        session = await manager.current(request.headers.get(SESSION_HEADER), identity.id, binding)
        # The kill switch (5c.4), shown to every role; a missing row reads as engaged.
        switch = await asyncio.to_thread(self.runtime.store.query_one,
                                         "SELECT suspended FROM vault_switch WHERE id = 1")
        admin = manager.available and allowed(identity, "write")
        management = manager.config.management
        return {**status, "backend": manager.config.backend, "address": manager.config.address,
                "management": admin, "session": None if session is None else manager.view(session),
                "projects": list(management.projects) if admin else [],
                "reveal": bool(admin and management.reveal),
                "kill_switch": True if switch is None else bool(switch["suspended"])}, None

    async def vault_sign_in(self, request: Request, identity: AdminIdentity, binding, body):
        from .vault_management import ManagementError
        _fields(body, {"password", "code"}, {"password", "code"})
        manager = self._vault()
        if manager is None:
            raise ManagementError("not_configured")
        session = await manager.sign_in(identity.id, binding, body["password"], body["code"])

        async def undo():
            await manager.sign_out(session.id, identity.id, binding)
        return {"session": session.id, **manager.view(session)}, undo

    async def _vault_session(self, request: Request, identity: AdminIdentity, binding):
        from .vault_management import SESSION_HEADER, ManagementError
        manager = self._vault()
        if manager is None:
            raise ManagementError("not_configured")
        session = await manager.current(request.headers.get(SESSION_HEADER), identity.id, binding)
        if session is None:
            raise ManagementError("no_session")
        return manager, session

    def _vault_writable(self) -> None:
        from .vault_management import ManagementError
        if self.runtime.mode != "registry":
            raise ManagementError("read_only")      # file mode: the dashboard is read-only (design)

    async def vault_secrets(self, request: Request, identity: AdminIdentity, binding, body):
        manager, session = await self._vault_session(request, identity, binding)
        mount = request.query_params.get("mount")
        project = request.query_params.get("project")
        entries = await manager.list_secrets(session, mount, project)
        # Who wrote the current version, if the dashboard did: from OmniLink's own audit.
        written = await asyncio.to_thread(self._vault_writers, mount)
        prefix = f"{project}/" if mount == "secret" else ""
        for e in entries:
            by = written.get((prefix + e["path"], e["version"]))
            e["written_by"] = by
        return {"mount": mount, "project": project, "entries": entries}, None

    def _vault_writers(self, mount: str) -> dict:
        found = {}
        for row in self.runtime.store.query("SELECT detail FROM audit_events WHERE kind = 'vault.secret_written'"
                                            " ORDER BY id"):
            detail = json.loads(row["detail"])
            if detail.get("vault_mount") == mount:
                found[(detail.get("vault_path"), detail.get("vault_version"))] = detail.get("admin_id")
        return found

    async def vault_write(self, request: Request, identity: AdminIdentity, binding, body):
        _fields(body, {"mount", "project", "path", "value", "cas", "field"}, {"mount", "path", "value", "cas"})
        self._vault_writable()
        manager, session = await self._vault_session(request, identity, binding)
        done = await manager.write_secret(session, body["mount"], body.get("project"), body["path"], body["value"],
                                          body["cas"], body.get("field"))
        await self._audit("vault.secret_written", admin_id=identity.id, vault_mount=done["mount"],
                          vault_path=done["full_path"], vault_version=done["version"])
        return {"version": done["version"], "field": done["field"]}, None

    async def vault_delete(self, request: Request, identity: AdminIdentity, binding, body):
        _fields(body, {"mount", "project", "path"}, {"mount", "path"})
        self._vault_writable()
        manager, session = await self._vault_session(request, identity, binding)
        done = await manager.delete_secret(session, body["mount"], body.get("project"), body["path"])
        await self._audit("vault.secret_deleted", admin_id=identity.id, vault_mount=done["mount"],
                          vault_path=done["full_path"], vault_version=done["version"])
        return {"deleted": True, "version": done["version"]}, None

    async def vault_reveal(self, request: Request, identity: AdminIdentity, binding, body):
        _fields(body, {"mount", "project", "path"}, {"mount", "path"})
        manager, session = await self._vault_session(request, identity, binding)
        done = await manager.reveal_secret(session, identity.id, body["mount"], body.get("project"), body["path"])
        # Audited before it is returned, mandatorily (no record, no value); the value never is.
        from .vault_management import ManagementError
        try:
            await asyncio.to_thread(self.runtime.registry.audit.record, "vault.secret_revealed", admin_id=identity.id,
                                    vault_mount=done["mount"], vault_path=done["full_path"],
                                    vault_version=done["version"])
        except (AuditUnavailable, ValueError):
            done.clear()
            raise ManagementError("unavailable") from None
        return {"value": done["value"], "field": done["field"], "version": done["version"], "hide_after": 30}, None

    async def vault_bindings(self, request: Request, identity: AdminIdentity, binding, body):
        """Every vault reference and whether it resolves: ``ok`` or a reason code,
        computed with the runtime identity and discarded (never a value)."""
        from . import vault
        rows = await self._query(
            "SELECT namespace, credential_ref, destination FROM upstreams WHERE state = 'active' ORDER BY namespace")
        shared = []
        for r in rows:
            try:
                ref = json.loads(r["credential_ref"]) if r["credential_ref"] else None
            except ValueError:
                ref = None
            if isinstance(ref, dict) and isinstance(ref.get("vault"), str):
                shared.append({"namespace": r["namespace"], "reference": ref["vault"],
                               "header": ref.get("header", "Authorization"), "scheme": ref.get("scheme", "Bearer")})
        rows = await self._query(
            "SELECT c.id, c.principal_id, u.namespace, c.secret_ref, c.upstream_revision, u.revision"
            " FROM principal_credentials c JOIN upstreams u ON u.id = c.upstream_id"
            " WHERE c.state = 'active' AND c.secret_ref IS NOT NULL ORDER BY u.namespace, c.principal_id")
        principals = [{"id": r["id"], "principal": r["principal_id"], "namespace": r["namespace"],
                       "reference": r["secret_ref"], "current": r["upstream_revision"] == r["revision"]}
                      for r in rows]
        client = vault.client()

        async def check(entry, principal=None):
            if client is None:
                entry["resolves"] = "not_configured"
                return
            try:
                reference = vault.Reference.parse(entry["reference"])
                reference.require_own(entry["namespace"], principal)
            except vault.VaultReferenceError:
                entry["resolves"] = "invalid"       # not its own path: never read
                return
            entry["resolves"] = await client.check(reference)
        await asyncio.gather(*(check(e) for e in shared), *(check(e, e["principal"]) for e in principals))
        return {"configured": client is not None, "shared": shared, "principals": principals}, None

    async def vault_health(self, request: Request, identity: AdminIdentity, binding, body):
        from . import vault
        from .vault_management import read_health
        config = vault.current()
        path = config.management.health_file if config is not None and config.management is not None else None
        return await asyncio.to_thread(read_health, path), None

    async def vault_backend(self, request: Request, identity: AdminIdentity, binding, body):
        from .vault_management import ca_fingerprints
        manager = self._vault()
        if manager is None:
            return {"configured": False}, None
        c = manager.config
        status = await manager.status()
        m = c.management
        return {"configured": True, "backend": c.backend, "address": c.address, "server_name": c.server_name,
                "state": status["state"], "version": status["version"], "cluster_id": status["cluster_id"],
                "cluster_name": status["cluster_name"],
                "ca_sha256": await asyncio.to_thread(ca_fingerprints, c.ca_file),
                "runtime_mount": c.approle_mount,
                "management": None if m is None else {"mount": m.mount, "user": m.user, "policy": m.policy,
                                                      "projects": list(m.projects), "reveal": m.reveal}}, None

    async def vault_bind_upstream(self, request: Request, change: Change, body: dict) -> dict:
        """Set or change an upstream's shared vault reference, within its own path:
        a new upstream revision, published like any upstream change."""
        from .upstream import Credential, UpstreamError
        _fields(body, {"namespace", "reference", "expected_revision"}, {"namespace", "reference"})
        namespace = body["namespace"]
        if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
            raise Refused(400, "invalid namespace")

        def fn(conn):
            current = self._current(namespace, None)
            if body.get("expected_revision") is not None and body["expected_revision"] != current.revision:
                raise Refused(409, "the upstream changed since it was read; reload and try again")
            if isinstance(current.destination, dict) and current.destination.get("credential_mode") == "principal":
                raise Refused(409, "this upstream takes per-principal credentials, not a shared one")
            try:
                ref = json.loads(current.credential_ref) if current.credential_ref else {}
            except ValueError:
                ref = {}
            if not isinstance(ref, dict):
                ref = {}
            new = {k: v for k, v in ref.items() if k in ("header", "scheme")}
            new["vault"] = body["reference"]
            try:
                Credential.parse(new).require_own(namespace)
            except UpstreamError as exc:
                raise Refused(400, _safe(exc)) from None
            text = json.dumps(new, sort_keys=True, separators=(",", ":"))
            if text != current.credential_ref:
                self._registry().update_upstream(current.id, credential_ref=text)
        return await self._published(change, "upstream.update", fn, namespace)

    async def vault_bind_principal(self, request: Request, change: Change, body: dict) -> dict:
        """Set or change a principal's own binding to a vault reference (its own path
        only; the value is not read). Replaces its active binding."""
        from .principal_credentials import CredentialError, PrincipalCredentials
        _fields(body, {"principal", "namespace", "reference"}, {"principal", "namespace", "reference"})
        principal, namespace = body["principal"], body["namespace"]
        if not isinstance(principal, str) or not isinstance(namespace, str):
            raise Refused(400, "principal and namespace must be names")
        upstream = await asyncio.to_thread(self._registry().active_upstream, namespace)
        if upstream is None:
            raise Refused(404, "no such upstream")
        if not await asyncio.to_thread(self._registry().principal_active, principal):
            raise Refused(404, "no such principal")
        credentials = PrincipalCredentials(self.runtime.store, self.runtime.registry.audit)
        try:
            binding = await asyncio.to_thread(lambda: credentials.set_reference(
                principal, upstream, body["reference"], set_by=change.identity.id,
                authorize=lambda conn: change.authorize(conn, "credential.vault_reference", namespace=namespace,
                                                        subject_id=principal)))
        except CredentialError as exc:
            raise Refused(400, _safe(exc)) from None
        change.committed = True
        return {"id": binding, "principal": principal, "namespace": namespace}

    # -- the Access page and held operations (5c.4) -------------------------------------------------

    def _secrets(self):
        from .secrets_api import shared
        return shared(self.runtime)

    async def vault_access(self, request: Request, identity: AdminIdentity, binding, body):
        from .secrets_api import access_view
        return await asyncio.to_thread(access_view, self.runtime.store, self._secrets()), None

    async def vault_approvals(self, request: Request, identity: AdminIdentity, binding, body):
        return {"entries": await asyncio.to_thread(self._secrets().approvals.pending)}, None

    def _membership_inputs(self, principal: object) -> tuple[str, str, list[str], dict[str, str]]:
        """The principal's backend name, every project OmniLink knows of (any grant or
        name, now or in the audit), and the levels its own grants need."""
        from .secrets_api import Access, needed_levels
        if not isinstance(principal, str):
            raise Refused(400, "principal must be a name")
        listing = Access(self.runtime.store, None).listing()
        identity = next((i for i in listing["identities"] if i["principal"] == principal), None)
        if identity is None:
            raise Refused(404, "that principal has no vault identity")
        projects = {g["prefix"].split("/")[1] for g in listing["grants"]} | \
            {n["target"].split("/")[1] for n in listing["names"]}
        # And every project ever granted (from the audit of access changes), so a
        # revoked project's memberships are still checked and removed.
        for row in self.runtime.store.query("SELECT detail FROM audit_events WHERE kind = 'vault.access_changed'"):
            path = json.loads(row["detail"]).get("vault_path") or ""
            if path.startswith("secret/") and path.count("/") >= 1:
                projects.add(path.split("/")[1])
        mine = [g for g in listing["grants"] if g["principal"] == principal]
        return principal, identity["backend_name"], sorted(projects), needed_levels(mine)

    async def vault_membership(self, request: Request, identity: AdminIdentity, binding, body):
        manager, session = await self._vault_session(request, identity, binding)
        principal, name, projects, needed = await asyncio.to_thread(
            self._membership_inputs, request.query_params.get("principal"))
        return await manager.memberships(session, principal, name, projects, needed), None

    async def vault_membership_sync(self, request: Request, identity: AdminIdentity, binding, body):
        _fields(body, {"principal"}, {"principal"})
        self._vault_writable()
        manager, session = await self._vault_session(request, identity, binding)
        principal, name, projects, needed = await asyncio.to_thread(self._membership_inputs, body["principal"])
        done = await manager.sync_memberships(session, principal, name, projects, needed)
        await self._audit("vault.membership_synced", admin_id=identity.id, principal_id=principal,
                          vault_reason=(",".join(done["changed"]) or "unchanged")[:160]
                          + (f" conflict:{','.join(done['conflict'])}"[:40] if done["conflict"] else ""),
                          count=len(done["changed"]))
        return done, None

    def _access(self, change: Change, action: str, **detail):
        from .secrets_api import Access
        return Access(self.runtime.store, self.runtime.registry, admin_id=change.identity.id,
                      authorize=lambda conn: change.authorize(conn, action, **detail))

    async def _access_change(self, change: Change, fn) -> None:
        from .secrets_api import AccessError
        try:
            await asyncio.to_thread(fn)
        except AccessError as exc:
            # Its own fixed messages; one that would quote what was sent is not relayed.
            text = str(exc)
            raise Refused(400, text if "'" not in text and len(text) <= 200
                          else "the vault access change was refused (unknown principal, prefix or name)") from None
        change.committed = True

    async def vault_grant(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"principal", "prefix", "operations", "approval", "public_route"},
                {"principal", "prefix", "operations"})
        operations, approval = body["operations"], body.get("approval", "none")
        public = body.get("public_route", False)
        if not isinstance(operations, list) or not all(isinstance(o, str) for o in operations) \
                or not isinstance(public, bool) or not isinstance(approval, str):
            raise Refused(400, "operations is a list of names, approval a name and public_route true or false")
        access = self._access(change, "vault.grant", subject_id=str(body["principal"]))
        await self._access_change(change, lambda: access.grant(
            body["principal"], body["prefix"], operations, approval=approval, public_route=public,
            created_by=change.identity.id))
        return {"principal": body["principal"], "prefix": body["prefix"]}

    async def vault_revoke(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"principal", "prefix"}, {"principal", "prefix"})
        access = self._access(change, "vault.revoke", subject_id=str(body["principal"]))
        await self._access_change(change, lambda: access.revoke(body["principal"], body["prefix"]))
        return {"revoked": True}

    async def vault_name(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"name", "target"}, {"name", "target"})
        access = self._access(change, "vault.name")
        await self._access_change(change, lambda: access.name(body["name"], body["target"]))
        return {"name": body["name"]}

    async def vault_unname(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"name"}, {"name"})
        access = self._access(change, "vault.unname")
        await self._access_change(change, lambda: access.unname(body["name"]))
        return {"removed": True}

    async def vault_limits(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"principal", "reads_per_hour", "writes_per_hour"},
                {"principal", "reads_per_hour", "writes_per_hour"})
        reads, writes = body["reads_per_hour"], body["writes_per_hour"]
        if not _int(reads) or not _int(writes):
            raise Refused(400, "limits are integers")
        access = self._access(change, "vault.limits", subject_id=str(body["principal"]))
        await self._access_change(change, lambda: access.limits(body["principal"], reads, writes))
        return {"principal": body["principal"], "reads_per_hour": reads, "writes_per_hour": writes}

    async def _vault_switch(self, change: Change, body: dict, suspended: bool) -> dict:
        _fields(body, {"principal"}, {"principal"})
        principal = body["principal"]
        if principal is not None and not isinstance(principal, str):
            raise Refused(400, "principal is a name, or null for everyone (the kill switch)")
        access = self._access(change, "vault.suspend" if suspended else "vault.resume",
                              subject_id=principal or "*")
        await self._access_change(change, lambda: access.suspend(principal, suspended))
        return {"principal": principal, "suspended": suspended}

    async def vault_suspend(self, request: Request, change: Change, body: dict) -> dict:
        return await self._vault_switch(change, body, True)

    async def vault_resume(self, request: Request, change: Change, body: dict) -> dict:
        return await self._vault_switch(change, body, False)

    async def vault_decide(self, request: Request, change: Change, body: dict) -> dict:
        """Approve exactly what was shown (its review token), or deny, one held operation."""
        from .vault_approvals import ApprovalError
        _fields(body, {"id", "decision", "review"}, {"id", "decision"})
        approvals = self._secrets().approvals

        def work():
            return approvals.decide(body["id"], body["decision"], body.get("review"), admin_id=change.identity.id,
                                    authorize=lambda conn: change.authorize(conn, "vault.approval",
                                                                            target=str(body["id"])[:64]))
        try:
            done = await asyncio.to_thread(work)
        except ApprovalError as exc:
            raise Refused(409, str(exc)) from None          # fixed messages, never what was sent
        change.committed = True
        return done

    async def vault_sign_out(self, request: Request, identity: AdminIdentity, binding, body):
        from .vault_management import SESSION_HEADER
        _fields(body, set())
        manager = self._vault()
        ended = manager is not None and await manager.sign_out(request.headers.get(SESSION_HEADER),
                                                               identity.id, binding)
        return {"ended": ended}, None

    async def _audit(self, kind: str, **detail: Any) -> None:
        try:
            await asyncio.to_thread(self.runtime.registry.audit.record, kind, **detail)
        except (AuditUnavailable, ValueError):
            _log.error("Could not audit %s", kind)

    def app(self) -> "NoStore":
        # NoStore wraps the whole application, outside Starlette's own error
        # middleware, so an unhandled error's 500 response is covered too.
        return NoStore(Starlette(routes=self.routes, middleware=[
            Middleware(TrustedHostMiddleware, allowed_hosts=[LOOPBACK, "localhost"])]))

    # -- read-only resources --------------------------------------------------------------------------

    def _query(self, sql: str, params: tuple = ()) -> Awaitable[list]:
        return asyncio.to_thread(self.runtime.store.query, sql, params)

    async def whoami(self, request: Request, identity: AdminIdentity) -> dict:
        return {"id": identity.id, "role": identity.role,
                "permissions": sorted(p for p in PERMISSIONS if allowed(identity, p))}

    async def health(self, request: Request, identity: AdminIdentity) -> dict:
        state = self.runtime.state
        mode = (await self._query("SELECT mode FROM config_state WHERE id = 1"))[0]["mode"]
        # Reported whatever the data plane's state: the control plane must be able to
        # diagnose a failed configuration. Errors are stable codes, never their text.
        return {"status": "ok" if state.ready else "not_ready", "ready": state.ready,
                "configuration_mode": mode, "generation": state.generation,
                "error_code": state.error_code, "stale_namespaces": sorted(state.stale),
                "policy_revision": await asyncio.to_thread(self.runtime.registry.policy_revision)}

    async def upstreams(self, request: Request, identity: AdminIdentity) -> list:
        deleted = request.query_params.get("include_deleted") == "true"
        rows = await self._query("SELECT * FROM upstreams" + ("" if deleted else " WHERE state = 'active'")
                                 + " ORDER BY namespace, created_at")
        out = []
        for r in rows:
            destination = json.loads(r["destination"])
            flags = json.loads(r["flags"])
            out.append({
                "id": r["id"], "namespace": r["namespace"], "protocol": r["protocol"],
                "transport": destination.get("transport") if destination.get("transport") in ("http", "stdio", "a2a", "rest", "grpc", "contextbridge")
                else None,
                # A changed destination, credential reference or flag shows as a new
                # revision; nothing derived from those values is returned.
                "has_credential": r["credential_ref"] is not None,
                # Whose credential an http upstream's calls carry: its own (shared), or
                # each calling principal's own (principal).
                "credential_mode": (destination.get("credential_mode", "shared")
                                    if destination.get("transport") == "http" else None),
                # The approved private addresses and networks (5c-3a).
                "allow_private": [str(n) for n in private_networks(flags)],
                # A stdio upstream outside the sandbox (5c-3a: the operator's sandbox: false).
                "unsandboxed": destination.get("transport") == "stdio" and destination.get("sandbox") is False,
                # Whether the upstream has its own TLS policy (5c-2); its paths are not shown.
                "custom_tls": bool(flags.get("tls")),
                # The operator's error_text setting, or null: never the default that applies
                # then, which is derived from the destination.
                "error_text": flags.get("error_text"),
                "enabled": bool(r["enabled"]), "state": r["state"], "revision": r["revision"],
                "current_snapshot_id": r["current_snapshot_id"],
                "stale": r["namespace"] in self.runtime.state.stale,
                "created_at": r["created_at"], "updated_at": r["updated_at"]})
        return out

    def _catalogue(self, wanted=None) -> list[tuple[Any, dict | None]]:
        """Every current capability with its authority, read in one registry snapshot
        so a capability is never paired with the authority of another revision."""
        registry = self.runtime.registry
        with self.runtime.store.snapshot():
            out = []
            for c in registry.all_current_capabilities():
                if wanted is not None and not wanted(c):
                    continue
                try:
                    a = registry.binding_for("capability", c.capability_id).authority()
                    authority = dict(zip(("upstream_id", "upstream_revision", "capability_revision", "activation"), a))
                except RegistryError:
                    authority = None
                out.append((c, authority))
            return out

    async def capabilities(self, request: Request, identity: AdminIdentity) -> list:
        """Identifiers and revisions only: descriptions and schemas are upstream content."""
        namespace = request.query_params.get("namespace")
        rows = await asyncio.to_thread(
            self._catalogue,
            None if namespace is None else lambda c: c.capability_id.split(":", 1)[1].split("/", 1)[0] == namespace)
        # ``authority`` is what a grant made through the API is bound to (POST /grants).
        return [{"capability_id": c.capability_id, "upstream_id": c.upstream_id, "revision": c.revision,
                 "has_output_schema": c.output_schema is not None, "authority": authority}
                for c, authority in rows]

    async def agents(self, request: Request, identity: AdminIdentity) -> list:
        """A2A agents (4b) and the authority an agent-level grant is bound to: the
        agent's whole current catalogue (``capability_revision`` is the catalogue's
        revision; there is no single activation). No URL or credential."""
        def read():
            registry = self.runtime.registry
            out = []
            with self.runtime.store.snapshot():
                for row in self.runtime.store.query(
                        "SELECT * FROM upstreams WHERE protocol = 'a2a' AND state = 'active' ORDER BY namespace"):
                    try:
                        a = registry.binding_for("agent", row["namespace"]).authority()
                        authority = dict(zip(("upstream_id", "upstream_revision", "capability_revision",
                                              "activation"), a))
                    except RegistryError:
                        authority = None
                    skills = [r["capability_id"] for r in self.runtime.store.query(
                        CURRENT_CAPABILITIES + " AND u.id = ? ORDER BY c.capability_id", (row["id"],))]
                    out.append({"agent_id": f"a2a:{row['namespace']}", "namespace": row["namespace"],
                                "upstream_id": row["id"], "revision": row["revision"], "enabled": bool(row["enabled"]),
                                "skills": skills, "authority": authority})
            return out
        return await asyncio.to_thread(read)

    async def capability_metadata(self, request: Request, identity: AdminIdentity) -> dict:
        """The raw upstream metadata of one capability, for review, with the exact
        authority of the revision returned (read in the same snapshot): a grant made
        with that authority is bound to the metadata reviewed here, and refused if it
        changed. Untrusted: an upstream can put anything in it, including secrets it
        holds."""
        wanted = request.query_params.get("id")
        if not wanted:
            raise ValueError("id is required")
        rows = await asyncio.to_thread(self._catalogue, lambda c: c.capability_id == wanted)
        if not rows:
            raise ValueError("no such capability")
        c, authority = rows[0]
        return {"capability_id": c.capability_id, "revision": c.revision, "authority": authority,
                "trust": "untrusted_upstream_content",
                "untrusted_upstream_metadata": {"description": c.description, "input_schema": c.input_schema,
                                                 "output_schema": c.output_schema, "annotations": c.annotations}}

    async def clients(self, request: Request, identity: AdminIdentity) -> list:
        """Clients, each with the names of the OAuth clients (apps) that hold an active
        sign-in as it. An app chooses its own name when it registers: untrusted text, a
        hint to what is really using the client, never proof."""
        def read():
            with self.runtime.store.snapshot():
                apps: dict[str, set[str]] = {}
                for r in self.runtime.store.query(
                        "SELECT DISTINCT g.principal_id, c.client_id, c.metadata FROM oauth_grants g"
                        " JOIN oauth_clients c ON c.client_id = g.client_id"
                        " WHERE g.state = 'active' AND g.principal_id IS NOT NULL"):
                    name = json.loads(r["metadata"]).get("client_name")
                    apps.setdefault(r["principal_id"], set()).add(name or r["client_id"])
                return apps, self.runtime.store.query(
                    "SELECT id, token_sha256 IS NOT NULL AS has_token, enabled, expires_at, created_at,"
                    " profile, display_name FROM principals ORDER BY id")
        apps, rows = await asyncio.to_thread(read)
        return [{"id": r["id"], "display_name": r["display_name"], "apps": sorted(apps.get(r["id"], ())),
                 "enabled": bool(r["enabled"]), "has_token": bool(r["has_token"]),
                 "expires_at": r["expires_at"], "created_at": r["created_at"], "profile": r["profile"]} for r in rows]

    async def grants(self, request: Request, identity: AdminIdentity) -> list:
        sql = ("SELECT id, subject_kind, subject_id, effect, target_kind, target, upstream_id, upstream_revision,"
               " capability_revision, capability_activation, state, suspended_reason, created_at, updated_at"
               " FROM grants")
        params: tuple = ()
        if "subject" in request.query_params:
            sql += " WHERE subject_id = ?"
            params = (request.query_params["subject"],)
        if request.query_params.get("state") in ("active", "suspended", "revoked"):
            sql += (" AND" if params else " WHERE") + " state = ?"
            params += (request.query_params["state"],)
        return [dict(r) for r in await self._query(sql + " ORDER BY id", params)]

    async def pending(self, request: Request, identity: AdminIdentity) -> dict:
        state = self.runtime.state
        if self.runtime.mode == "registry":
            entries = await asyncio.to_thread(pending_registry, self.runtime.registry)
        elif state.config is None:
            return {"available": False, "reason": "no configuration applied", "entries": []}
        else:
            entries = await asyncio.to_thread(pending, self.runtime.registry, state.config)
        stale = set(state.stale)
        return {"available": True, "entries": [
            {"client": p.principal, "capability": p.capability, "state": p.state, "review": p.review,
             "revision": p.revision, "upstream_revision": p.upstream_revision, "grant_ids": list(p.grant_ids),
             # The capability authority the approval binds to, in the shape /capabilities and
             # /capabilities/metadata use, so a review can be matched to exactly this entry.
             "authority": {"upstream_id": p.upstream_id, "upstream_revision": p.upstream_revision,
                           "capability_revision": p.revision, "activation": p.activation},
             "stale": p.capability.split(":", 1)[1].split("/", 1)[0] in stale}
            for p in entries]}

    async def audit(self, request: Request, identity: AdminIdentity) -> dict:
        """The validated export, paged. Oldest first by default (``after`` is the
        cursor); ``order=desc`` pages newest first (``before`` is the cursor; omitted,
        it starts at the newest event)."""
        order = request.query_params.get("order", "asc")
        if order not in ("asc", "desc"):
            raise ValueError("order must be asc or desc")
        try:
            limit = min(max(int(request.query_params.get("limit", "100")), 1), MAX_AUDIT_PAGE)
            cursor = int(request.query_params.get("before" if order == "desc" else "after", "0"))
        except ValueError as exc:
            raise ValueError("after, before and limit must be integers") from exc
        kind = request.query_params.get("kind")
        if kind not in (None, "vault"):
            raise ValueError("kind must be vault")
        only = " AND kind LIKE 'vault.%'" if kind == "vault" else ""     # OmniLink Vault events (5b.2)
        if order == "desc":
            rows = await self._query("SELECT * FROM audit_events WHERE (? <= 0 OR id < ?)" + only +
                                     " ORDER BY id DESC LIMIT ?", (cursor, cursor, limit))
        else:
            rows = await self._query("SELECT * FROM audit_events WHERE id > ?" + only + " ORDER BY id LIMIT ?",
                                     (cursor, limit))
        known = await asyncio.to_thread(Known, self.runtime.store)
        events = [self._export(r, known) for r in rows]
        return {"events": events, "next": events[-1]["id"] if events else cursor, "order": order}

    def _export(self, row, known: Known) -> dict:
        def safe(key, value, validators):
            if key not in validators or not validators[key](value):
                return False
            return key not in IDENTIFIERS or value in getattr(known, IDENTIFIERS[key])

        event = {"id": row["id"], "at": row["at"], "kind": row["kind"], "detail": {}}
        for column in AUDIT_COLUMNS:
            event[column] = row[column] if safe(column, row[column], AUDIT_COLUMNS) else None
        detail = json.loads(row["detail"])
        for key, value in detail.items():
            if safe(key, value, AUDIT_EXPORT):
                event["detail"][key] = value
        # A request path is exported only if it is one of this API's own routes.
        if detail.get("path") in self.paths:
            event["detail"]["path"] = detail["path"]
        return event

    async def admins(self, request: Request, identity: AdminIdentity) -> list:
        return await asyncio.to_thread(self.runtime.admins.list)

    def _oauth(self) -> OAuthState:
        return OAuthState(self.runtime.store, self.runtime.registry.audit)

    async def oauth_clients(self, request: Request, identity: AdminIdentity) -> list:
        """Registered OAuth clients (4a). Their names and redirect URIs are what the
        client registered: untrusted text, like upstream metadata."""
        return await asyncio.to_thread(self._oauth().clients)

    async def oauth_grants(self, request: Request, identity: AdminIdentity) -> list:
        """OAuth consents (4a): which client acts as which principal, never a token."""
        return await asyncio.to_thread(self._oauth().grants)

    async def revoke_oauth_grant(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())
        grant_id = request.path_params["grant_id"]
        if not _HEX.fullmatch(grant_id):
            raise Refused(404, "unknown OAuth grant")

        def work():
            state = self._oauth()
            try:
                changed = state.revoke_grant(grant_id, "administrator", by=change.identity.id,
                                             authorize=lambda conn: change.authorize(conn, "oauth_grant.revoke",
                                                                                     oauth_grant=grant_id))
            except OAuthStateError as exc:
                raise Refused(404, "unknown OAuth grant") from exc
            change.committed = True
            return changed

        changed = await asyncio.to_thread(work)
        return {"grant_id": grant_id, "state": "revoked", "changed": changed}

    # -- changes ------------------------------------------------------------------------------------------

    def _registry(self):
        return self.runtime.registry

    async def migrate(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())

        def check(conn):
            change.authorize(conn, "config.migrate")

        result = await self.runtime.migrate(by=change.identity.id, check=check, precheck=change.precheck)
        change.committed = change.committed or result["migrated"]
        return result

    def _client(self, request: Request) -> str:
        client = request.path_params["client"]
        if self._registry().get_principal(client) is None:
            raise Refused(404, "no such client")
        return client

    async def create_client(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"id", "expires_at"}, {"id"})
        client, expires = body["id"], _when(body.get("expires_at"))
        if not isinstance(client, str) or not PRINCIPAL_ID.fullmatch(client):
            raise Refused(400, "client id must match [a-z][a-z0-9-]{0,63}")
        token = new_token()

        def fn(conn):
            if self._registry().get_principal(client) is not None:
                raise Refused(409, "client already exists")
            self._registry().add_principal(client, hash_token(token), expires)

        await change.run("client.create", fn)
        # The token is shown once; only its hash is stored.
        return {"id": client, "token": token, "expires_at": expires.isoformat() if expires else None}

    async def rotate_client(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())
        client, token = self._client(request), new_token()
        await change.run("client.rotate",
                         lambda conn: self._registry().update_principal(client, token_sha256=hash_token(token)))
        return {"id": client, "token": token}

    async def enable_client(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())
        client = self._client(request)
        await change.run("client.enable", lambda conn: self._registry().set_principal_enabled(client, True))
        return {"id": client, "enabled": True}

    async def disable_client(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())
        client = self._client(request)
        await change.run("client.disable", lambda conn: self._registry().set_principal_enabled(client, False))
        return {"id": client, "enabled": False}

    async def client_expiry(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"expires_at"}, {"expires_at"})
        client, expires = self._client(request), _when(body["expires_at"])
        await change.run("client.expiry", lambda conn: self._registry().update_principal(client, expires_at=expires))
        return {"id": client, "expires_at": expires.isoformat() if expires else None}

    async def client_profile(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"profile"}, {"profile"})
        client, profile = self._client(request), body["profile"]
        if profile not in ("full", "compact", "search"):
            raise Refused(400, "profile must be full, compact or search")
        await change.run("client.profile", lambda conn: self._registry().update_principal(client, profile=profile))
        return {"id": client, "profile": profile}

    async def client_display_name(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"display_name"}, {"display_name"})
        client, name = self._client(request), body["display_name"]
        if name is not None and not valid_display_name(name):
            raise Refused(400, "display_name must be null, or 1 to 64 printable characters without surrounding spaces")
        await change.run("client.display_name", lambda conn: self._registry().set_display_name(client, name))
        return {"id": client, "display_name": name}

    _DISCOVERY_CODES = {"audit unavailable": "audit_unavailable", "catalogue refused": "catalogue_refused",
                        "TimeoutError": "timeout"}

    async def _refreshed(self, namespace: str) -> dict:
        """After a committed upstream change: refresh that namespace (and readiness).
        A failure here does not undo the change; it is reported as a stable code."""
        try:
            report = await self.runtime.refresh([namespace], locked=True)
        except Exception as exc:
            _log.error("Refreshing %s after a change failed (%s)", namespace, type(exc).__name__)
            failed, refreshed = "refresh_failed", False
        else:
            reason = dict(report.discovery_failed).get(namespace)
            failed = None if reason is None else self._DISCOVERY_CODES.get(reason, "discovery_failed")
            refreshed = namespace in report.catalogues_refreshed
        upstream = await asyncio.to_thread(self._registry().active_upstream, namespace)
        return {"namespace": namespace, "committed": True, "revision": upstream.revision if upstream else None,
                "catalogue_refreshed": refreshed, "discovery_failed": failed,
                "ready": self.runtime.state.ready}

    async def create_upstream(self, request: Request, change: Change, body: dict) -> dict:
        namespace, destination, credential_ref, flags, _, protocol = _server(body)

        def fn(conn):
            if self._registry().active_upstream(namespace) is not None:
                raise Refused(409, "namespace already registered")
            self._registry().register_upstream(namespace, protocol, destination, credential_ref, flags)

        return await self._published(change, "upstream.create", fn, namespace)

    def _upstream(self, request: Request):
        upstream = self._registry().active_upstream(request.path_params["namespace"])
        if upstream is None:
            raise Refused(404, "no such upstream")
        return upstream

    def _current(self, namespace: str, expected: tuple[str, int] | None):
        """Inside a change's transaction: the upstream as it is now (never a copy read
        before the transaction), optionally required to be exactly ``expected``
        (upstream ID and revision). Without a condition the change is an explicit,
        unconditional replacement of whatever is registered under the namespace."""
        current = self._registry().active_upstream(namespace)
        if current is None:
            raise Refused(404, "no such upstream")
        if expected is not None and (current.id, current.revision) != expected:
            raise Refused(409, "the upstream changed; read it again")
        return current

    async def _published(self, change: Change, action: str, fn, namespace: str) -> dict:
        """An upstream change and the refresh that publishes its catalogue, under the
        sync lock that every refresh holds: no refresh (and no review) runs between
        the commit and the discovery of what it committed. No database transaction is
        open during the discovery."""
        async with _sync_lock(self._registry()):
            await change.run(action, fn, namespace=namespace)
            return await self._refreshed(namespace)

    async def update_upstream(self, request: Request, change: Change, body: dict) -> dict:
        """Replace an upstream's definition. Compared and written against the upstream
        as read inside the transaction; ``expected_upstream_id`` with
        ``expected_revision`` (optional, together) refuses the update if anything
        changed, deleted or replaced it since the caller read it."""
        self._upstream(request)
        namespace, destination, credential_ref, flags, expected, protocol = _server(body, revision=True)
        if namespace != request.path_params["namespace"]:
            raise Refused(400, "the namespace cannot be changed; delete the upstream and register a new one")

        def fn(conn):
            current = self._current(namespace, expected)
            if (protocol, destination, credential_ref, flags) != (current.protocol, current.destination,
                                                                  current.credential_ref, current.flags):
                self._registry().update_upstream(current.id, destination=destination, credential_ref=credential_ref,
                                                 protocol=protocol, flags=flags)

        return await self._published(change, "upstream.update", fn, namespace)

    async def delete_upstream(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"expected_upstream_id", "expected_revision"})
        expected = _expected(dict(body))
        namespace = self._upstream(request).namespace
        refreshed = await self._published(        # readiness no longer waits for it
            change, "upstream.delete",
            lambda conn: self._registry().delete_upstream(self._current(namespace, expected).id), namespace)
        return {"namespace": namespace, "deleted": True, "committed": True, "ready": refreshed["ready"]}

    async def refresh_upstream(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())
        current = self._upstream(request)
        return await self._published(change, "upstream.refresh", lambda conn: None, current.namespace)

    def _fresh(self, namespace: str) -> None:
        """Inside a review's transaction, with the sync lock held: the catalogue it is
        based on is current (no refresh can be in progress or start meanwhile)."""
        state = self.runtime.state
        if not state.ready:
            raise Refused(409, "the data plane is not ready; nothing can be reviewed until discovery succeeds")
        if namespace in state.stale:
            raise Refused(409, "discovery of this namespace failed; its catalogue is not fresh, so it cannot be reviewed")

    async def create_grant(self, request: Request, change: Change, body: dict) -> dict:
        """Grant a capability (and the upstream access it needs) to a client, bound to
        the authority the administrator reviewed (``authority`` from /capabilities).
        Serialized with every catalogue refresh."""
        _fields(body, {"client", "capability", "authority"}, {"client", "capability", "authority"})
        client, capability, reviewed = body["client"], body["capability"], body["authority"]
        if not isinstance(client, str) or not PRINCIPAL_ID.fullmatch(client):
            raise Refused(400, "client id must match [a-z][a-z0-9-]{0,63}")
        # A capability ID, or an agent ID (``a2a:<namespace>``, 4b) for agent-level
        # authority, whose authority (from /agents) has no activation.
        agent = parse_agent_id(capability)
        if agent is not None:
            namespace, kind, target = agent, "agent", agent
        else:
            try:
                _, namespace, _ = parse_capability(capability)
            except (CapabilityError, TypeError) as exc:
                raise Refused(400, "not a capability or agent ID") from exc
            kind, target = "capability", capability
        if not isinstance(reviewed, dict) or set(reviewed) != {"upstream_id", "upstream_revision",
                                                               "capability_revision", "activation"} \
                or not isinstance(reviewed["upstream_id"], str) or not isinstance(reviewed["capability_revision"], str) \
                or not _int(reviewed["upstream_revision"]) \
                or not (reviewed["activation"] is None if agent is not None else _int(reviewed["activation"])):
            raise Refused(400, "authority must be the authority read from /capabilities (or /agents)")

        def fn(conn):
            self._fresh(namespace)
            registry = self._registry()
            if registry.get_principal(client) is None:
                raise Refused(404, "no such client")
            try:
                cap_binding = registry.binding_for(kind, target)
                up_binding = registry.binding_for("upstream", namespace)
            except RegistryError as exc:
                raise Refused(404, "the capability is not in a current catalogue") from exc
            if tuple(reviewed[k] for k in ("upstream_id", "upstream_revision", "capability_revision",
                                           "activation")) != cap_binding.authority():
                raise Refused(409, "the authority changed since it was reviewed; read /capabilities again")
            done = []
            for kind_, target_, binding in (("upstream", namespace, up_binding), (kind, target, cap_binding)):
                state = _may_grant(registry, client, kind_, target_, binding)
                if state == "held":
                    continue
                if state == "suspended":
                    raise Refused(409, "a suspended grant exists; review it through /pending and /approvals")
                registry.grant("principal", client, "allow", kind_, target_, expect=binding)
                done.append(f"granted {kind_} {target_}")
            return done

        async with _sync_lock(self._registry()):
            done = await change.run("grant.create", fn, subject_id=client, target=capability)
        return {"client": client, "capability": capability, "done": done}

    def _grant(self, request: Request):
        try:
            return self._registry().get_grant(request.path_params["grant_id"])
        except RegistryError as exc:
            raise Refused(404, "no such grant") from exc

    async def guardrails(self, request: Request, identity: AdminIdentity) -> list:
        """The guardrail policies (5a-1): each policy's definition and where it is
        administered (``file`` or ``api``)."""
        rows = await self._query("SELECT name, source, definition, updated_at FROM guardrails ORDER BY name")
        return [{"source": r["source"], "updated_at": r["updated_at"], **json.loads(r["definition"])} for r in rows]

    async def put_guardrail(self, request: Request, change: Change, body: dict) -> dict:
        from .core.guardrails import GuardrailError, parse_policy, put
        name = request.path_params["name"]
        if "name" in body and body["name"] != name:
            raise Refused(400, "the policy name is the path's")
        try:
            policy = parse_policy({**body, "name": name})
        except GuardrailError as exc:
            raise Refused(400, str(exc)[:200]) from exc

        def fn(conn):
            return put(conn, self.runtime.registry.audit, policy, "api", admin_id=change.identity.id, takeover=True)
        outcome = await change.run("guardrail.put", fn, guardrail=name)
        return {"name": name, "outcome": outcome}

    async def delete_guardrail(self, request: Request, change: Change, body: dict) -> dict:
        from .core.guardrails import NAME, delete
        _fields(body, set())
        name = request.path_params["name"]
        if not NAME.fullmatch(name):
            raise Refused(404, "no such guardrail")

        def fn(conn):
            if not delete(conn, self.runtime.registry.audit, name, "api", admin_id=change.identity.id, takeover=True):
                raise Refused(404, "no such guardrail")         # inside the transaction: nothing commits
        await change.run("guardrail.delete", fn, guardrail=name)
        return {"name": name, "deleted": True}

    async def revoke_grant(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())
        grant = self._grant(request)
        await change.run("grant.revoke", lambda conn: self._registry().revoke(grant.id), target=grant.target)
        return {"grant_id": grant.id, "state": "revoked"}

    async def reject_grant(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, set())
        grant = self._grant(request)
        await change.run("grant.reject", lambda conn: self._registry().reject(grant.id), target=grant.target)
        return {"grant_id": grant.id, "state": "suspended", "rejected": True}

    async def approve(self, request: Request, change: Change, body: dict) -> dict:
        """Approve suspended grants listed by /pending, bound to their review token.
        Only existing suspended grants are re-bound; nothing is created. Serialized
        with every catalogue refresh, and freshness is checked in the transaction."""
        _fields(body, {"client", "capability", "review"}, {"client", "capability", "review"})
        client, capability, review = body["client"], body["capability"], body["review"]
        if not all(isinstance(v, str) for v in (client, capability, review)):
            raise Refused(400, "client, capability and review must be strings")
        try:
            _, namespace, _ = parse_capability(capability)
        except CapabilityError as exc:
            raise Refused(400, "not a capability ID") from exc

        def check(conn):
            change.authorize(conn, "grant.approve", target=capability)
            self._fresh(namespace)

        def work():
            done = approve_entry(self._registry(), client, capability, review, check=check, suspended_only=True)
            change.committed = True
            return done

        async with _sync_lock(self._registry()):
            done = await asyncio.to_thread(work)
        return {"client": client, "capability": capability, "done": done}

    # -- mission profiles and permission mirroring -------------------------------------------------------

    def _profiles(self):
        from .core.profiles import Profiles
        return Profiles(self._registry())

    async def _planned(self, fn):
        """Run a profile operation off the event loop; its refusals are fixed text."""
        from .core.profiles import ProfileError

        def work():
            try:
                return fn()
            except ProfileError as exc:
                raise Refused(exc.status, str(exc)) from exc
        return await asyncio.to_thread(work)

    def _registry_mode(self) -> None:
        if self.runtime.mode != "registry":
            raise Refused(409, "the configuration is owned by the file; migrate to registry mode first")

    def _fresh_namespaces(self, namespaces) -> None:
        for namespace in sorted(namespaces):
            self._fresh(namespace)

    @staticmethod
    def _definition(body: dict, path_name: str) -> tuple[dict, int | None]:
        """A profile definition from a ``PUT`` or a preview body, and its optional condition."""
        body = dict(body)
        if "name" in body and body.pop("name") != path_name:
            raise Refused(400, "the profile name is the path's")
        expected = body.pop("expected_version", None)
        if expected is not None and not _int(expected):
            raise Refused(400, "expected_version must be an integer")
        return body, expected

    async def profiles(self, request: Request, identity: AdminIdentity) -> list:
        return await self._planned(self._profiles().listing)

    async def profile(self, request: Request, identity: AdminIdentity) -> dict:
        return await self._planned(lambda: self._profiles().get(request.path_params["name"]))

    async def profile_version(self, request: Request, identity: AdminIdentity) -> dict:
        return await self._planned(lambda: self._profiles().version(request.path_params["name"],
                                                                    request.path_params["version"]))

    async def client_permissions(self, request: Request, identity: AdminIdentity) -> dict:
        """What a client holds and where each permission comes from: its own grants, its
        groups', its profiles' and its restrictions, with conflicts and stale entries."""
        return await self._planned(lambda: self._profiles().permissions(request.path_params["client"]))

    async def delegation_template(self, request: Request, identity: AdminIdentity) -> dict:
        """The ContextBridge delegation request a client's profiles suggest for a namespace.
        Only a request: the delegation is approved, or not, in ContextBridge's consent."""
        namespace = request.query_params.get("namespace")
        if namespace is None:
            raise Refused(400, "namespace is required")
        return await self._planned(lambda: self._profiles().template(
            request.path_params["client"], namespace, request.query_params.get("profile")))

    async def preview_profile(self, request: Request, identity: AdminIdentity) -> dict:
        """What a new version would take away from each client assigned the profile (it can
        never give anything). Nothing is written."""
        self._registry_mode()
        body, expected = self._definition(await _body(request), request.path_params["name"])
        return await self._planned(lambda: self._profiles().update(request.path_params["name"], body,
                                                                   expected_version=expected, preview=True))

    async def preview_permissions(self, request: Request, identity: AdminIdentity) -> dict:
        """The plan for assignments and restrictions: per client, the additions,
        restrictions, conflicts, stale entries and effective permissions, and the review
        token an expansion must be applied with. Nothing is written."""
        self._registry_mode()
        body = _fields(await _body(request), {"changes"}, {"changes"})
        return await self._planned(lambda: self._profiles().preview(body["changes"]))

    _MIRROR_FIELDS = {"source", "target", "grants", "profiles", "restrictions", "namespaces", "capabilities"}

    def _mirror_options(self, body: dict) -> dict:
        for key in ("source", "target"):
            if not isinstance(body[key], str) or not PRINCIPAL_ID.fullmatch(body[key]):
                raise Refused(400, "source and target must be client ids")
        return {k: body[k] for k in self._MIRROR_FIELDS if k in body}

    async def preview_mirror(self, request: Request, identity: AdminIdentity) -> dict:
        """The plan for mirroring one client's selected active permissions onto another:
        what is mirrored, what is skipped and why, the target's additions, restrictions and
        conflicts, and the review token. Nothing is written."""
        self._registry_mode()
        body = _fields(await _body(request), self._MIRROR_FIELDS, {"source", "target"})
        options = self._mirror_options(body)
        return await self._planned(lambda: self._profiles().mirror(**options, preview=True))

    async def create_profile(self, request: Request, change: Change, body: dict) -> dict:
        body = dict(body)
        name = body.pop("name", None)
        if not isinstance(name, str) or not PRINCIPAL_ID.fullmatch(name):
            raise Refused(400, "profile name must match [a-z][a-z0-9-]{0,63}")

        def fn(conn):
            return self._planned_sync(lambda: self._profiles().create(
                name, body, by=change.identity.id, check=lambda conn_, namespaces: self._fresh_namespaces(namespaces)))

        async with _sync_lock(self._registry()):
            return await change.run("profile.create", fn, profile=name)

    @staticmethod
    def _planned_sync(fn):
        from .core.profiles import ProfileError
        try:
            return fn()
        except ProfileError as exc:
            raise Refused(exc.status, str(exc)) from exc

    async def update_profile(self, request: Request, change: Change, body: dict) -> dict:
        """A new version of the profile. Its restrictions reach every assigned client at once
        (listed in the response); its additions reach none until approved for each."""
        name = request.path_params["name"]
        definition, expected = self._definition(body, name)

        def fn(conn):
            return self._planned_sync(lambda: self._profiles().update(
                name, definition, expected_version=expected, by=change.identity.id,
                check=lambda conn_, namespaces: self._fresh_namespaces(namespaces)))

        async with _sync_lock(self._registry()):
            return await change.run("profile.update", fn, profile=name if PRINCIPAL_ID.fullmatch(name) else None)

    async def duplicate_profile(self, request: Request, change: Change, body: dict) -> dict:
        _fields(body, {"name", "version"}, {"name"})
        if not isinstance(body["name"], str) or not PRINCIPAL_ID.fullmatch(body["name"]):
            raise Refused(400, "profile name must match [a-z][a-z0-9-]{0,63}")
        if "version" in body and not _int(body["version"]):
            raise Refused(400, "version must be an integer")
        name = request.path_params["name"]
        return await change.run("profile.duplicate", lambda conn: self._planned_sync(
            lambda: self._profiles().duplicate(name, body["name"], version=body.get("version"),
                                               by=change.identity.id)), profile=body["name"])

    async def retire_profile(self, request: Request, change: Change, body: dict) -> dict:
        """Retire for good: its allows stop at once for every client assigned it."""
        _fields(body, set())
        name = request.path_params["name"]
        return await change.run("profile.retire", lambda conn: self._planned_sync(
            lambda: self._profiles().retire(name, by=change.identity.id)),
            profile=name if PRINCIPAL_ID.fullmatch(name) else None)

    async def apply_permissions(self, request: Request, change: Change, body: dict) -> dict:
        """Apply assignments and restrictions atomically. A plan that expands any client's
        permissions commits only with the review token ``/permissions/preview`` returned
        for exactly this plan, recomputed here inside the applying transaction."""
        _fields(body, {"changes", "review"}, {"changes"})

        def fn(conn):
            return self._planned_sync(lambda: self._profiles().apply(
                body["changes"], review=body.get("review"), by=change.identity.id,
                may_expand=lambda: allowed(change.identity, "approve"), fresh=self._fresh_namespaces))

        async with _sync_lock(self._registry()):
            return await change.run("permissions.apply", fn)

    async def mirror(self, request: Request, change: Change, body: dict) -> dict:
        """Mirror a client's selected active permissions onto another, atomically, with the
        review token ``/mirror/preview`` returned for exactly this plan when it expands the
        target. Never copies credentials, tokens, delegations or identities."""
        _fields(body, self._MIRROR_FIELDS | {"review"}, {"source", "target"})
        options = self._mirror_options(body)

        def fn(conn):
            return self._planned_sync(lambda: self._profiles().mirror(
                **options, review=body.get("review"), by=change.identity.id,
                may_expand=lambda: allowed(change.identity, "approve"), fresh=self._fresh_namespaces))

        async with _sync_lock(self._registry()):
            return await change.run("mirror.apply", fn, mirrored_from=options["source"], subject_id=options["target"])
    # -- the gateway's addresses and upstream authorizations (7a) ----------------------------------

    async def endpoints_view(self, request: Request, identity: AdminIdentity) -> dict:
        """Where clients and upstreams reach this gateway, and the upstream gateways it
        fronts. Each ContextBridge upstream shows its public ``resource`` (already
        public: it is in every authorization address a browser opens), never its
        ``url``, OmniLink's private route to it."""
        e = self.endpoints or Endpoints()
        public = None
        if e.issuer:
            public = {"origin": e.issuer, "public_host": e.public, "mcp": e.issuer + "/mcp",
                      "a2a": e.issuer + "/a2a", "rest": e.issuer + "/rest",
                      "authorization_server_metadata": e.issuer + "/.well-known/oauth-authorization-server",
                      "protected_resource_metadata": e.issuer + "/.well-known/oauth-protected-resource/mcp",
                      "delegation_callback": e.issuer + CALLBACK_PATH}
        local = {"mcp": f"{e.scheme}://{LOOPBACK}:{e.data_port}/mcp" if e.data_port else None,
                 "management": f"{e.scheme}://{LOOPBACK}:{e.admin_port}{PREFIX}" if e.admin_port else None,
                 "dashboard": f"{e.scheme}://{LOOPBACK}:{e.admin_port}{DASHBOARD}/" if e.admin_port else None,
                 "grpc": f"{LOOPBACK}:{e.grpc_port}" if e.grpc_port else None}

        def gateways():
            out = []
            with self.runtime.store.snapshot():
                for row in self.runtime.store.query("SELECT id, namespace, revision, destination FROM upstreams"
                                                    " WHERE state = 'active' ORDER BY namespace"):
                    destination = json.loads(row["destination"])
                    if not is_contextbridge(destination):
                        continue
                    active = self.runtime.store.query_one(
                        "SELECT COUNT(*) AS n FROM delegations WHERE upstream_id = ? AND state = 'active'"
                        " AND upstream_revision = ?", (row["id"], row["revision"]))["n"]
                    out.append({"namespace": row["namespace"], "upstream_id": row["id"], "revision": row["revision"],
                                "kind": "contextbridge", "resource": _public_url(destination.get("resource")),
                                "active_delegations": active})
            return out

        return {"public": public, "local": local, "redirect_hosts": list(e.redirect_hosts),
                "principal_hints": [{"host": h, "principal": p} for h, p in e.principal_hints],
                "upstream_gateways": await asyncio.to_thread(gateways)}

    def _linking(self) -> dict:
        """Whether the dashboard can start a hosted link: it needs the OAuth listener,
        whose ``/delegation/callback`` receives the upstream's answer. Without a public
        host the callback is on loopback, so only a browser on this host reaches it."""
        e = self.endpoints
        if e is None or not e.issuer:
            return {"available": False, "local_only": False, "reason_code": "no_oauth_listener", "callback": None}
        return {"available": True, "local_only": not e.public, "reason_code": None,
                "callback": e.issuer + CALLBACK_PATH}

    async def delegations_view(self, request: Request, identity: AdminIdentity) -> dict:
        return await asyncio.to_thread(delegation_overview, self.runtime, self._linking())

    async def delegation_request(self, request: Request, identity: AdminIdentity) -> dict:
        key = request.path_params["request"]
        if not _HEX.fullmatch(key):
            raise ValueError("unknown request")
        return await asyncio.to_thread(request_status, self.runtime, key)

    def _in_transaction(self, fn) -> None:
        with self.runtime.store.transaction() as conn:
            fn(conn)

    async def link_delegation(self, request: Request, change: Change, body: dict) -> dict:
        """Start a link or re-link (the hosted link of 6b, started by the running
        gateway): register with the upstream and return the address its owner opens to
        approve. Nothing is granted until the owner approves in the upstream's own
        consent; the approval replaces the pair's active delegation."""
        keys = {"principal", "namespace", "devices", "scopes"}
        _fields(body, keys, keys)
        principal, namespace, devices, scopes = (body[k] for k in ("principal", "namespace", "devices", "scopes"))
        if not isinstance(principal, str) or not PRINCIPAL_ID.fullmatch(principal):
            raise Refused(400, "principal must match [a-z][a-z0-9-]{0,63}")
        if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
            raise Refused(400, "namespace must match [a-z][a-z0-9-]{0,23}")
        if not isinstance(devices, list) or not 1 <= len(devices) <= 32 \
                or not all(isinstance(d, str) and DEVICE.fullmatch(d) for d in devices):
            raise Refused(400, "devices must be a list of 1 to 32 device names")
        if not isinstance(scopes, list) or not 1 <= len(scopes) <= 16 \
                or not all(isinstance(s, str) and SCOPE.fullmatch(s) for s in scopes):
            raise Refused(400, "scopes must be a list of 1 to 16 scopes, for example computer:read")
        linking = self._linking()
        if not linking["available"]:
            raise Refused(409, "linking from here needs OmniLink's OAuth listener (--oauth-port); "
                               "link offline with omnilink-admin delegate instead")
        registry = self._registry()
        upstream = await asyncio.to_thread(registry.active_upstream, namespace)
        if upstream is None:
            raise Refused(404, "no such upstream")
        if kind_of(upstream.destination) != "oauth_delegation":
            raise Refused(409, "this upstream does not take OAuth delegations")
        if not await asyncio.to_thread(registry.principal_active, principal):
            raise Refused(409, "the client is not active (unknown, disabled or expired)")
        # The attempt is authorized and audited before anything is sent upstream.
        await asyncio.to_thread(self._in_transaction, lambda conn: change.authorize(
            conn, "delegation.link", subject_id=principal, namespace=namespace))
        try:
            url, state = await request_link(self.runtime.store, registry.audit, upstream, principal, devices, scopes,
                                            self.endpoints.issuer, files=self.runtime.delegations.files,
                                            admin_id=change.identity.id)
        except DelegationError as exc:
            if "too many" in str(exc):
                raise Refused(429, "too many link requests are waiting; let some expire first") from exc
            raise Refused(502, "the upstream refused or could not be reached to register the link; "
                               "nothing was requested") from exc
        except Exception as exc:
            _log.error("Starting a delegation link failed (%s)", type(exc).__name__)
            raise Refused(502, "the upstream refused or could not be reached to register the link; "
                               "nothing was requested") from exc
        return {"request": LinkRequests.key(state), "authorization_url": url, "principal": principal,
                "namespace": namespace, "devices": sorted(set(devices)), "scopes": sorted(set(scopes)),
                "expires_in": REQUEST_SECONDS, "local_only": linking["local_only"]}

    def _upstream_by_id(self, upstream_id: str):
        try:
            return self._registry().get_upstream(upstream_id)
        except RegistryError:
            return None

    async def revoke_delegation(self, request: Request, change: Change, body: dict) -> dict:
        """Revoke one upstream authorization of either kind. For an OAuth delegation,
        OmniLink revokes first, then asks the upstream to revoke its grant too (best
        effort): ``upstream_confirmed`` says whether it did."""
        _fields(body, set())
        found_id = request.path_params["delegation_id"]
        if not _HEX.fullmatch(found_id):
            raise Refused(404, "no active authorization with this ID")
        delegations, credentials = self.runtime.delegations, self.runtime.credentials
        delegation = await asyncio.to_thread(delegations.get_active, found_id)
        if delegation is not None:
            upstream = await asyncio.to_thread(self._upstream_by_id, delegation.upstream_id)
            revoked, outcome = await delegations.revoke_everywhere(
                found_id, "administrator", upstream, by=change.identity.id,
                authorize=lambda conn: change.authorize(conn, "delegation.revoke", delegation=found_id,
                                                        subject_id=delegation.principal_id))
            if not revoked:
                raise Refused(404, "no active authorization with this ID")
            change.committed = True
            # ``upstream_revocation``: confirmed, unconfirmed, not_sent (approved for another
            # upstream revision, so its token is never sent to the upstream as it is now:
            # OL-01) or no_token.
            return {"id": found_id, "kind": "oauth_delegation", "principal": delegation.principal_id,
                    "state": "revoked", "upstream_confirmed": outcome == "confirmed", "upstream_revocation": outcome}
        row = await asyncio.to_thread(self.runtime.store.query_one, "SELECT principal_id FROM principal_credentials"
                                      " WHERE id = ? AND state = 'active'", (found_id,))
        if row is None:
            raise Refused(404, "no active authorization with this ID")
        principal = row["principal_id"]
        revoked = await asyncio.to_thread(lambda: credentials.revoke(
            found_id, "administrator", by=change.identity.id,
            authorize=lambda conn: change.authorize(conn, "delegation.revoke", delegation=found_id,
                                                    subject_id=principal)))
        if not revoked:
            raise Refused(404, "no active authorization with this ID")
        change.committed = True
        return {"id": found_id, "kind": "static_credential", "principal": principal, "state": "revoked",
                "upstream_confirmed": None, "upstream_revocation": None}

    async def check_delegation(self, request: Request, change: Change, body: dict) -> dict:
        """Whether the upstream still honours an OAuth delegation, without executing
        anything: one forced refresh under the delegation's own refresh lock."""
        _fields(body, set())
        found_id = request.path_params["delegation_id"]
        if not _HEX.fullmatch(found_id):
            raise Refused(404, "no active OAuth delegation with this ID")
        delegations = self.runtime.delegations
        delegation = await asyncio.to_thread(delegations.get_active, found_id)
        if delegation is None:
            raise Refused(404, "no active OAuth delegation with this ID")
        upstream = await asyncio.to_thread(self._upstream_by_id, delegation.upstream_id)
        if upstream is None or upstream.state != "active":
            raise Refused(409, "the upstream is no longer active")
        await asyncio.to_thread(self._in_transaction, lambda conn: change.authorize(
            conn, "delegation.check", delegation=found_id, subject_id=delegation.principal_id))
        if delegation.upstream_revision != upstream.revision:
            outcome = "outdated"                     # the contract refuses it anyway; nothing is sent
            await self._audit("delegation.checked", principal_id=delegation.principal_id,
                              upstream_id=delegation.upstream_id, delegation=found_id, check=outcome)
        else:
            from .tls import UpstreamTLS
            try:
                outcome = await delegations.check(delegation, upstream.destination, private_networks(upstream.flags),
                                                  UpstreamTLS.from_flags(upstream.flags))
            except DelegationError as exc:
                raise Refused(409, "the delegation was revoked meanwhile") from exc
        if outcome == "revoked_upstream":
            change.committed = True                  # revoked here too: its work is swept
        return {"id": found_id, "principal": delegation.principal_id, "outcome": outcome}


def _public_url(value: Any) -> str | None:
    """A ContextBridge ``resource`` as returned: an http(s) URL with no credentials,
    query or fragment, else nothing."""
    if not isinstance(value, str) or len(value) > 512:
        return None
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password \
            or parts.query or parts.fragment:
        return None
    return value


def bind(port: int, host: str = LOOPBACK) -> socket.socket:
    """Bind a listener's socket, on loopback unless the caller (only the OAuth
    listener, 6a) names another address. Called before the gateway starts, so a port
    in use refuses start-up with a clear error and nothing else."""
    import ipaddress
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        # As uvicorn does for its own sockets: a port left in TIME_WAIT by a previous
        # gateway can be bound again; a port another listener holds still cannot.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
    except OSError:
        sock.close()
        raise
    sock.listen(128)
    return sock


async def serve(runtime: Any, port: int | None = None, sock: socket.socket | None = None,
                oauth: AdminOAuth | None = None, tls: Any = None, endpoints: Endpoints | None = None,
                guard: Any = None) -> None:
    """Serve the management API on loopback until cancelled; with ``tls`` (the
    listeners' TLS 1.3 context, 5c-2), over TLS only. ``endpoints`` says where the
    gateway's listeners are (7a). ``guard`` is the process's connection admission
    (``listeners.ConnectionGuard``), shared with the other listeners; a guard of its
    own when not given."""
    from .listeners import ConnectionGuard, serve as serve_listener
    from .tls import uvicorn_tls
    guard = guard if guard is not None else ConnectionGuard.for_process()
    sock = sock if sock is not None else bind(port)
    config = uvicorn.Config(Management(runtime, oauth, endpoints).app(), host=LOOPBACK, log_level="warning",
                            lifespan="off", access_log=False, **guard.options(uvicorn_tls(tls)))
    try:
        await serve_listener(config, guard, [sock])
    finally:
        sock.close()
