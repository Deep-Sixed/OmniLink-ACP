# Dedicated Connectors Architecture and Design

Status: **Approved and frozen design baseline (2026-12-27; documentation only; integration held until after `v0.1.2`)**.

> **Governance, parallel development, and release sequencing.**
> On 2026-12-27, the maintainer formally approved `CD-1` through `CD-9`, formally deferred
> `CD-10` (marketplace distribution), and froze this connector design under OmniLink's
> strict sequential qualification policy: **a partial pass or failure on any gate requires
> remediation and full gate retesting before advancing to the next gate**.
>
> **Parallel development vs. integration hold:**
> - **Phase C0 development** is authorized to begin on an **isolated development branch**
>   in this public repository (`OmniLink-ACP`), without touching `main` or affecting the
>   pending `v0.1.2` release cycle.
> - **Integration and deployment remain strictly held** until `v0.1.2` completes
>   qualification, is publicly tagged and released on `OmniLink-ACP`, and is imported into
>   downstream deployments. The Phase C0 branch must be rebased and fully requalified
>   against the released `v0.1.2` baseline before any merge to `main`.
> - This document makes **no production code, permission, or deployment changes** and
>   introduces no dependency on `v0.1.2`.

---

## 1. Purpose, Charter Alignment, and Terminology

### 1.1 Goal

Make dedicated AI-platform connectors a first-class capability of OmniLink ACP so an
operator can select an assistant (web, desktop, or CLI), guide its installation and
authentication against their self-hosted OmniLink gateway (for example,
`https://gateway.example.com`), approve its principal and capability grants, diagnose
incoming and outgoing health, manage multiple accounts per provider, update compatibility
metadata, and cleanly retire access when an account or subscription is rotated or ended.

### 1.2 Relationship to Existing Public Components

| Component | Role Today in `OmniLink-ACP` | Relationship to Dedicated Connectors |
| --- | --- | --- |
| Gateway core & control plane (`src/omnilink/`) | Multi-protocol gateway (MCP, A2A, REST, gRPC), policy evaluator, OAuth 2.1, delegations, Vault, management API, loopback dashboard | Reused verbatim as the authoritative identity, authorization, and audit layer; connectors never duplicate these subsystems |
| OAuth 2.1 & Client ID Metadata Documents ([docs/oauth.md](oauth.md), `src/omnilink/oauth.py`, `src/omnilink/client_metadata.py`) | PKCE S256, RFC 7591 DCR, exact redirect URIs (`--oauth-redirect-uri`), host allowlists (`--oauth-redirect-host`), and Client ID Metadata Documents (`--oauth-client-metadata-host`) | Primary authentication mechanism for web, desktop, and capable CLI connectors |
| MCPFS shell bridge ([clients/mcpfs-bridge/README.md](../clients/mcpfs-bridge/README.md), [qualification.md](../clients/mcpfs-bridge/qualification.md)) | Supported Linux shell access method with gates G1–G10 and fault-injected `--self-test` harnesses | Remains a supported specialized client; its threat model and self-tested gate methodology directly inform connector qualification ([Section 10](#10-compatibility-and-qualification-requirements)) |
| Official connectors (`connectors/`, planned) | Planned public monorepo directory for manifest schemas, independently versioned connector packages, generic skills, and local install/doctor CLI | Authoritative public home for all official connector packages and shared framework code |

### 1.3 Charter Alignment

Every part of this design preserves OmniLink ACP's core architectural invariants:

1. **OmniLink governs and routes; it never executes client agents or manages endpoints.**
   OmniLink is an agentic control plane, not an endpoint-management daemon. The gateway
   never reaches out to install software on user workstations or executes uncontained
   client code inside the gateway process. Local workstation configuration edits, package
   installs, or skill placements are executed locally by the operator (for example, via an
   explicitly invoked local CLI utility or guided instructions), never by the gateway
   server.
2. **One policy evaluator, strict default-deny, non-transferable grants.** A connector
   never grants or widens authority. Newly created principals begin with zero grants.
   Every allow grant remains bound to `(upstream_id, upstream_revision,
   capability_revision, activation)` (`src/omnilink/core/model.py`, `policy.py`).
3. **Separate control plane and strict loopback Admin UI.** The management API
   (`/api/v1/...`) stays on its separate loopback listener with administrator identities
   only, and the dashboard remains a zero-third-party-dependency client of the management
   API under its strict Content Security Policy (`connect-src 'self' <oauth.issuer>`).
4. **Two directions stay explicit.** Incoming client authentication (how an AI platform
   reaches OmniLink) and outgoing upstream authorization (what OmniLink may do upstream
   for a principal, such as ContextBridge delegations or per-principal credentials) remain
   distinct security domains.

### 1.4 Terminology Disambiguation

To prevent confusion with existing gateway-side extension points:

- **Guardrail Plugin** (`src/omnilink/plugins.py`): Untrusted *gateway-side* hook code
  running inside an enforced `bubblewrap` + seccomp + `prlimit` sandbox over brokered
  JSON-lines IPC.
- **Connector** (this document): A *client-side* integration package (web setup bundle,
  desktop/IDE extension, CLI plugin/installer, or generic MCP profile) paired with
  *declarative, non-executable* control-plane catalog metadata and instance lifecycle
  records in OmniLink Admin.

OmniLink Admin and public documentation must never refer to client-side connectors as
"OmniLink plugins" in contexts where they could be confused with sandboxed guardrail
plugins.

---

## 2. Review Against Existing Architecture and Component Reuse Audit

A core objective of this design is **zero duplicate functionality**. Every subsystem of the
connector lifecycle maps onto existing `OmniLink-ACP` modules (`src/omnilink/`):

| Connector Capability | Existing `OmniLink-ACP` Subsystem | Reuse Strategy | New Surface Required |
| --- | --- | --- | --- |
| **Data-plane identity & access control** | `principals`, `groups`, `grants`, `Evaluator` (`src/omnilink/core/model.py`, `registry.py`, `policy.py`, `store.py`) | **Reuse verbatim.** Every connector instance authenticates as an ordinary OmniLink principal. Policy evaluation, default-deny, deny precedence, and revision-bound grants remain unchanged. | Optional support for OAuth-only principals (`token_sha256 IS NULL`) so static bearer tokens are not minted unnecessarily ([AG-4](#121-architectural-gaps-identified-in-code-review)). |
| **Incoming remote OAuth 2.1** | `src/omnilink/oauth.py`, `src/omnilink/core/oauth.py`, `src/omnilink/client_metadata.py`, [docs/oauth.md](oauth.md) (RFC 8414, RFC 9728, RFC 7591 DCR, exact `--oauth-redirect-uri`, `--oauth-redirect-host`, `--oauth-client-metadata-host`, PKCE S256, RFC 8707 audience, RFC 7009 revocation, rotating refresh tokens with reuse revocation, two-step passphrase + TOTP `oauth.consent`) | **Reuse verbatim.** Connectors use OmniLink's existing OAuth 2.1 authorization server on `--oauth-port`. No second OAuth server or parallel token table. | Multi-account principal selection UX beyond 1:1 `--oauth-principal-hint` ([AG-2](#121-architectural-gaps-identified-in-code-review)); keep strict HTTPS + loopback redirect policy ([AG-3](#121-architectural-gaps-identified-in-code-review)). |
| **Multi-account & client provenance records** | Schema migration 11 (`src/omnilink/core/store.py`, `src/omnilink/identities.py`): `provider_accounts`, `client_registrations` (attested via 64-hex SHA-256 evidence), `worker_instances`, `agent_profile_revisions`, `identity_associations` | **Reuse and extend, never duplicate.** Do not create a competing `connector_accounts` table. Bind connector instances to existing `provider_accounts` (`acct-…`), `client_registrations` (`client-…`), `principals`, and `identity_associations` (`assoc-…`). | Lightweight `connector_instances`, `connector_instance_grants`, and `connector_retirement_tasks` tables referencing existing `principal_id` and identity IDs ([AG-1](#121-architectural-gaps-identified-in-code-review)). |
| **Outgoing upstream delegations & credentials** | `delegations` (`src/omnilink/contextbridge.py`), `principal_credentials` (`src/omnilink/principal_credentials.py`), OmniLink Vault (`src/omnilink/vault*.py`, `secrets_api.py`, `omnilink/upstreams/<ns>/principals/<principal>#<field>`), backup/restore (`src/omnilink/secret_backup.py`) | **Reuse verbatim.** Connectors do not create a separate delegation system. Diagnostics read existing delegation states (`active`, `unreachable`, `outdated`, `broken`, `revoked`, `revoked_upstream`, `not_linked`); retirement orchestrates existing revocation paths. | Aggregate read-only health summary in connector diagnostics and fenced two-phase teardown during retirement. |
| **Client calling profiles & tool shaping** | `principals.profile` (`full`, `compact`, `search`) and `principals.display_name` (`src/omnilink/optimize.py`, `PUT /api/v1/clients/{client}/profile`, `PUT /api/v1/clients/{client}/display-name`) | **Reuse verbatim as the foundation.** Connectors recommend a default calling profile (`full`, `compact`, or `search`) during guided setup. | Bounded, opt-in presentation-only schema adjustments strictly inside `optimize.py` without widening `Evaluator.visible` or weakening full-schema validation ([AG-9](#121-architectural-gaps-identified-in-code-review)). |
| **Gateway addresses & onboarding endpoints** | `GET /api/v1/endpoints` (`src/omnilink/management.py:endpoints_view`, `Endpoints` class) and Dashboard `Control → Endpoints` | **Reuse verbatim.** Guided setup reads `public.mcp`, `public.a2a`, `public.rest`, OAuth metadata URLs, allowed redirect hosts/URIs/metadata hosts, and `local` addresses from the same source. | Connector-specific config snippet generation rendered client-side from `/endpoints` + connector manifest. |
| **Admin RBAC & control-plane API** | `src/omnilink/core/admins.py` (`viewer` / `admin` roles, `PERMISSIONS`: `read`, `admins.read`, `metadata.read`, `write`, `approve`, `revoke`, `migrate`, `oauth.consent`), `Management._add` / `_add_change` | **Reuse verbatim.** Every new `/api/v1/connectors/*` route declares an existing permission and re-checks authorization inside the SQLite transaction. `oauth.consent` stays excluded from OAuth scopes. | New `/api/v1/connectors/*` management routes gated by existing permissions. |
| **Admin Dashboard UI** | `src/omnilink/dashboard/index.html`, `app.js`, `app.css` (loopback-only, vanilla JS, strict CSP `connect-src 'self' <oauth.issuer>`, `NAV` groups `Control`, `Registry`, `Governance`, `Vault`) | **Reuse architecture and views.** Link into existing `Clients`, `Grants`, `Approvals`, `OAuth access`, `Delegations`, and `Vault` pages instead of cloning their forms. | New `Connectors` view in `NAV` covering catalog, active instances, staged setup wizard, cross-layer diagnostics, and retirement workflow. |
| **Audit log & usage activity** | `src/omnilink/core/audit.py` (`audit_events`, strict `ALLOWED_DETAIL_KEYS`, metadata-only scalars, fail-closed) and [docs/agent-collaboration-contracts.md](agent-collaboration-contracts.md) (`usage-observation.schema.json`) | **Reuse verbatim.** All connector lifecycle events go to `audit_events` in the same transaction as the state change; gateway usage metrics derive from `audit_events`. | Bounded scalar allowlist additions in `ALLOWED_DETAIL_KEYS` for `connector.*` events ([AG-8](#121-architectural-gaps-identified-in-code-review)) and read-only aggregation endpoint. |
| **Client-side qualification harnesses** | [clients/mcpfs-bridge/qualification.md](../clients/mcpfs-bridge/qualification.md) (G1–G10 + `--self-test`), `tests/interop/` (Node 22 MCP/A2A SDKs) | **Reuse methodology.** Apply the same strict gate-ordering, no-partial-pass, and fault-injected `--self-test` rules to every official connector package. | Connector qualification suite `CG-1` through `CG-7` plus security gates `CG-1b`, `CG-4b`, `CG-6a`, `CG-6b`, `CG-6c` ([Section 10](#10-compatibility-and-qualification-requirements)). |

---

## 3. Provider-Independent Connector Framework

### 3.1 System Architecture

```text
Control Plane (Loopback / Admin Only)
=====================================
Admin ──► OmniLink Admin Dashboard (vanilla JS, strict CSP)
               │
               ├── Existing Views: Endpoints, Clients, Grants, Approvals,
               │                   OAuth access, Delegations, Audit, Vault
               └── New View:       Connectors (Catalog, Instances, Setup,
                                   Diagnostics, Retirement)
                                        │
                                        ▼
               Management API (/api/v1/connectors/* + existing /api/v1/*)
                                        │
                                        ▼
               SQLite Registry (principals, grants, oauth_*, delegations,
                                principal_credentials, vault_*, identity tables,
                                connector_instances, connector_instance_grants,
                                connector_retirement_tasks, audit_events)

Data Plane (Client Surfaces ──► Gateway ──► Upstreams)
======================================================
  Web Assistants          Desktop Apps            CLI Agents          Generic MCP
  (ChatGPT, Claude Web,   (Claude Desktop,        (Claude Code,       (Any MCP / A2A /
   Gemini Web, Perplexity, Antigravity, Copilot)   Codex, Gemini CLI)  REST client)
   Grok)                         │                       │                   │
        │                        ▼                       ▼                   │
        │             [Official or Operator Connector Packages / Installers] │
        │             (client-side only; zero execution inside gateway)      │
        └────────────────────────┴───────────┬───────────┴───────────────────┘
                                             │  OAuth 2.1 + PKCE (preferred)
                                             │  or isolated static bearer / stdio bridge
                                             ▼
                               OmniLink ACP Front Ends
                               (/mcp, /a2a, /rest, :grpc)
                                             │
                                             ▼
                     Core: Identity ──► Policy Evaluator ──► Guardrails ──► Audit
                                             │
                                             ▼
                                     Back-End Adapters
                    ┌────────────────────────┼────────────────────────┐
                    ▼                        ▼                        ▼
             ContextBridge              QuorumGit             Additional MCP /
           (OAuth delegation)    (per-principal credential)   A2A / REST / gRPC
```

### 3.2 Two-Layer Model: Declarative Manifests vs. Runtime Instances

The framework strictly separates **what a connector is** from **an active deployment of it**:

1. **Connector Manifest (Declarative Catalog Definition, Read-Only)**:
   - Shipped as versioned JSON/YAML data validated against a strict JSON Schema under
     `connectors/spec/v1/manifest.schema.json`.
   - **Never contains executable code** evaluated by the gateway.
   - Required fields:
     - `connector_id`: stable lowercase slug (for example, `generic-mcp`, `chatgpt-web`,
       `google-antigravity`, `claude-code`).
     - `provider`: provider family slug (for example, `generic`, `openai`, `google`,
       `anthropic`, `xai`, `perplexity`, `github`).
     - `version`: independent SemVer string (for example, `0.1.0`).
     - `surface`: one of `web`, `desktop`, `cli`, `generic`.
     - `distribution`: e.g., `custom_mcp_connector`, `native_plugin`, `ide_extension`,
       `cli_plugin`, `config_installer`, `guided_setup`.
     - `protocols`: supported gateway front ends (`mcp`, `a2a`, `rest`, `grpc`).
     - `auth_modes`: ordered preference list (`oauth2_pkce_metadata_doc`,
       `oauth2_pkce_dcr`, `oauth2_pkce_preregistered`, `static_bearer`, `stdio_bridge`).
     - `canonical_redirect_uris` and/or `canonical_redirect_hosts` and/or
       `client_metadata_hosts`: explicit vendor OAuth callback declarations (prefer exact
       URIs for `--oauth-redirect-uri` or Client ID Metadata Document hosts for
       `--oauth-client-metadata-host` per [docs/oauth.md](oauth.md); wildcards forbidden).
     - `recommended_calling_profile`: one of `full`, `compact`, `search` (defaults to
       `compact` or `search` for tool-count-constrained platforms).
     - `compatibility`: declared client constraints (`max_tools_advisory`,
       `schema_dialect_notes`, `supports_rfc8707`, `supports_refresh_rotation`,
       `min_gateway_version`).
     - `skill_bundle`: optional reference + SHA-256 digest to generic public OmniLink
       instructions/skills packaged with the connector.
     - `qualification`: declared qualification tier (`experimental`, `qualified`,
       `marketplace_ready`) and last verified platform/SDK version.
     - `package_sha256`: integrity digest of the distributable connector artifact.

2. **Connector Instance (Control-Plane Record in SQLite)**:
   - Represents one configured installation of a connector for one account/role.
   - **Holds no secrets** (no bearer tokens, refresh tokens, or upstream credentials).
   - Fields:
     - `id`: opaque, immutable, never-reused ID (`conn-…`).
     - `connector_id` and `installed_version`: references the manifest and pinned version
       (version updates are audited transitions).
     - `principal_id`: foreign key to `principals(id)` (the sole data-plane authorization
       identity).
     - `principal_ownership`: `dedicated` (default for all newly staged connectors) or
       `shared_legacy` (explicit opt-in only when attaching to an existing principal that
       also serves non-connector clients or other active OAuth clients).
     - `provider_account_id`: optional foreign key to `provider_accounts(id)` (`acct-…`),
       required whenever multi-account tracking is enabled.
     - `client_registration_id`: optional foreign key to `client_registrations(id)`
       (`client-…`).
     - `oauth_grant_id`: optional link to the currently bound incoming `oauth_grants(id)`
       (paired with an append-safe `connector_instance_grants` crosswalk recording
       conclusively `bound` grants across re-consents; pre-existing active grants on a
       `shared_legacy` principal that cannot be conclusively attributed remain
       `unattributed` and are never auto-revoked or matched by untrusted `client_name`).
     - `auth_mode`: selected authentication plane (`oauth2_pkce` or `static_bearer`).
     - `state`: derived + lifecycle status (`staged`, `pending_consent`, `active`,
       `degraded`, `outdated`, `retiring`, `retiring_pending_file_removal`, `retired`).
     - `created_at`, `updated_at`, `retired_at`, `retired_reason` (bounded allowlist).
   - **Database-enforced invariants** (all security-critical triggers registered in
     `Store`'s `EXACT` verification table in `src/omnilink/core/store.py` so trigger
     tampering fails closed on startup):
     - Follows schema migration 11 database safety rules: `WITHOUT ROWID` or append-safe
       lifecycle triggers, immutable IDs, and final retirement (neither `retiring`,
       `retiring_pending_file_removal`, nor `retired` can return to an active state; a new
       onboarding creates a new `conn-…` instance).
     - **One active connector instance per principal**: an unconditional partial unique
       index on `connector_instances(principal_id) WHERE state != 'retired'` enforces at
       most one non-retired connector instance per principal (mirroring
       `identity_associations_current`). Operators onboarding a second connector must always
       allocate a fresh dedicated principal; `shared_legacy` applies solely when one
       connector instance is attached to a pre-existing principal that also serves
       non-connector clients ([Section 5.6](#56-retirement-and-uninstall-workflow)).
     - **Durable, fenced retirement outbox (`connector_retirement_tasks`)**: stores
       non-secret post-commit cleanup items (`task_id`, `connector_instance_id`,
       `task_kind` in `{'upstream_rfc7009_revoke', 'delete_secret_file'}`, `target_ref`,
       `depends_on_task_id`, `status` in `{'pending', 'in_progress', 'done', 'failed',
       'acknowledged'}`, monotonic `lease_epoch`, `lease_token`, `leased_until`, `attempts`,
       `last_error_code`, `updated_at`) with `UNIQUE(connector_instance_id, task_kind,
       target_ref)` so concurrent or repeated retire calls can never enqueue duplicate
       cleanup work and expired workers are fenced from modifying state. Never stores token
       values or credentials.

### 3.3 Provider Independence Rules

- The core gateway (`src/omnilink/`) must never branch authorization, policy evaluation, or
  audit logic on a specific vendor name (`openai`, `anthropic`, `google`, etc.).
- Platform differences are expressed strictly as **declared capability flags** in the
  connector manifest (auth mode, redirect URIs/hosts/metadata hosts, calling profile
  recommendation, optional bounded schema compatibility profile) and handled inside the
  client-side connector package itself.
- `Generic MCP` serves as the provider-independent baseline connector: every framework
  feature must work cleanly with `Generic MCP` before any vendor-specific packaging is
  layered on top.

---

## 4. Dedicated Web, Desktop, and CLI Integrations

### 4.1 Initial Connector Catalogue (Approved Rollout Priority)

Each distribution method must be qualified against the respective platform's actual
documented and tested capabilities before leaving `experimental` status.

| Priority | Wave | Connector Family | Surface | Target Distribution | Primary Auth Mode | Redirect / Transport Notes |
| --- | --- | --- | --- | --- | --- | --- |
| **1** | **Wave 1** | **Generic MCP** | Generic | Universal configuration & `omnilink-connect` baseline | OAuth 2.1 + PKCE or static bearer | Reference implementation proving provider independence |
| **2** | **Wave 1** | **ChatGPT** | Web | Custom MCP connector (and potential directory listing) | OAuth 2.1 + PKCE + DCR / Metadata Doc | Public HTTPS `--public-host`; exact `--oauth-redirect-uri` or `--oauth-redirect-host`; MCP over Streamable HTTP |
| **3** | **Wave 1** | **Google Antigravity** | Desktop / CLI | Extension or guided MCP configuration | OAuth 2.1 + PKCE (loopback) or static bearer (qualified per build) | Loopback HTTP or HTTPS; coordinate with isolated credential homes |
| **4** | **Wave 1** | **Claude** (Web, Desktop, Claude Code) | Web / Desktop / CLI | Native MCP connector (Web), plugin/config (Desktop), clean-room installable CLI plugin | OAuth 2.1 + PKCE + DCR / Metadata Doc (Web); OAuth 2.1 loopback RFC 8252 (Desktop/CLI) | Public HTTPS redirect URI/host (Web); loopback HTTP (Desktop/CLI); retained in Wave 1 for broad adoption |
| **5** | **Wave 2** | **Codex CLI** | CLI | Configuration installer (`~/.codex/` or isolated `CODEX_HOME`) | OAuth 2.1 + PKCE (loopback) or static bearer | Must support explicit `--home` / `CODEX_HOME` for multi-account & profile isolation |
| **6** | **Wave 2** | **Gemini CLI / Web** | CLI / Web | Installable extension (CLI); guided connector setup (Web) | OAuth 2.1 + PKCE (loopback) or static bearer (CLI); Web qualified per platform support | Local extension package + generic skills (CLI); qualify Gemini Web custom MCP/OAuth availability |
| **7** | **Wave 2** | **Grok** | Web | Guided connector setup | Qualified against xAI/Grok custom MCP support | Requires qualification of endpoint & OAuth capabilities |
| **8** | **Wave 2** | **Perplexity** | Web / Desktop | Plugin or MCP configuration | Qualified against Perplexity MCP/OAuth support | Requires qualification of auth & tool schema constraints |
| **9** | **Wave 2** | **GitHub Copilot** | Desktop / IDE | Extension or MCP configuration | OAuth 2.1 + PKCE (loopback) or static bearer | Must use loopback RFC 8252 under `CD-3` (no custom URI schemes) ([AG-3](#121-architectural-gaps-identified-in-code-review)) |

### 4.2 Surface-Specific Integration Patterns

- **Web Assistants**: Never require local binaries on the user's machine. OmniLink Admin
  presents the verified public MCP URL (`GET /endpoints → public.mcp`), verifies whether
  the platform's canonical redirect URI (`--oauth-redirect-uri`), redirect host
  (`--oauth-redirect-host`), or Client ID Metadata Document host
  (`--oauth-client-metadata-host`) is configured, guides staged principal creation and
  grant approval, and walks the administrator through the existing two-step OAuth consent
  page (passphrase + TOTP).
- **Desktop Applications**: Deliver either a platform-native extension/plugin or a
  versioned configuration snippet/bundle applied by the local `omnilink-connect` utility
  (run explicitly by the user, never by the gateway daemon). Prefer OAuth 2.1 with
  loopback RFC 8252 redirect URIs (`http://127.0.0.1:<ephemeral-port>/callback`) so no
  long-lived static bearer tokens sit in plaintext JSON config files.
- **CLI Agents**: Deliver installable CLI plugins/extensions or declarative config writers
  via `omnilink-connect install <connector> --account <label> --profile-dir <dir>`. Must
  respect explicit profile/home directories (never silently mutating ambient `~/.config`
  without confirmation). Where a CLI lacks native MCP OAuth, an explicitly qualified
  stdio/local bridge (informed by `clients/mcpfs-bridge`) may mediate OAuth 2.1 with mode
  `0600` credential storage.

---

## 5. End-to-End Connector Lifecycle

### 5.1 Installation and Owner-Approved Principal Staging

A connector **must never** silently create a principal, mint a credential, or auto-grant
capabilities. Guided onboarding follows a **four-gate administrator-approved workflow**:

1. **Stage Proposal (`read` → `write`)**: In the loopback Admin UI (`Connectors → Add
   Connector`) or via `omnilink-admin`, the operator selects a connector from the catalog
   and an existing or new `provider_account` (`acct-…`). The manifest pre-populates a
   *proposed* configuration:
   - Suggested principal ID (matching `[a-z][a-z0-9-]{0,63}`) and display name
     (presentation-only).
   - Recommended calling profile (`full`, `compact`, or `search`).
   - Recommended auth mode (`oauth2_pkce` preferred; `static_bearer` only when required).
   - Pre-flight check of gateway prerequisites (`--public-host` + TLS for web connectors;
     exact `--oauth-redirect-uri`, `--oauth-redirect-host`, or
     `--oauth-client-metadata-host` match).
   - Advisory checklist of commonly paired upstreams/capabilities (display only; zero
     grants selected by default).
2. **Approve Principal Creation (`write`)**: The administrator reviews and confirms. In one
   audited transaction, OmniLink creates the `principals` row, sets its `profile` and
   `display_name`, records the `identity_associations` row (linking `principal_id`,
   `provider_account_id`, and `client_registration_id`), and creates the
   `connector_instances` row in state `pending_consent` (or `staged`).
3. **Approve Capability Grants (`approve`)**: Separately, the administrator grants only the
   exact upstreams and capabilities this connector should reach, reviewing exact `Binding`
   metadata (`upstream_id`, `upstream_revision`, `capability_revision`, `activation`) via
   the existing Grants/Approvals flow. If the connector will call ContextBridge or a
   `principal`-mode MCP upstream (for example, QuorumGit), the administrator separately
   links outgoing delegations in `Governance → Delegations` or binds a Vault secret
   reference (`omnilink/upstreams/<ns>/principals/<principal>#<field>`).
4. **Authenticate & Activate (`oauth.consent` or Client Config)**:
   - For OAuth connectors: the user configures the assistant with OmniLink's MCP URL (or
     runs `omnilink-connect install`). When the assistant starts OAuth 2.1 + PKCE, the
     administrator completes OmniLink's existing two-step consent page (passphrase + TOTP)
     and binds the grant to the staged principal. Upon token issuance, the connector
     instance transitions to `active`.
   - For static-bearer connectors (only where OAuth is unsupported): the admin explicitly
     opts into minting a one-time static bearer token on the isolated static listener and
     installs it locally (mode `0600` / OS keychain).

### 5.2 Authentication and Credential Lifecycle

- **Prefer OAuth 2.1 + PKCE S256 everywhere supported**: Short-lived access tokens
  (`--oauth-access-seconds`, default 600 s), rotating refresh tokens with reuse-triggered
  grant revocation, RFC 8707 resource binding (`<issuer>/mcp`), Client ID Metadata
  Documents (`--oauth-client-metadata-host`) or exact redirect URIs
  (`--oauth-redirect-uri`) where supported ([docs/oauth.md](oauth.md)), and SHA-256
  hash-only storage in SQLite (`src/omnilink/core/oauth.py`).
- **Listener isolation preserved**: Static bearer tokens are never accepted on the OAuth
  listener, and OAuth tokens are never accepted on the static listener. Principals created
  strictly for OAuth connectors have `token_sha256 = NULL` so no dormant static token
  exists ([AG-4](#121-architectural-gaps-identified-in-code-review), `CD-2`).
- **Independent credential revocation**: Revoking a connector's incoming OAuth grant
  (`POST /api/v1/oauth/grants/{grant_id}/revoke`) immediately cuts off that connector
  instance without affecting other connectors, other accounts on the same provider, or
  other principals. Revoking an outgoing delegation (`POST /api/v1/delegations/{id}/revoke`)
  cuts off upstream access while keeping the incoming/outgoing boundary visible and
  auditable.
- **Client-side credential custody**: Official desktop/CLI connectors and installers store
  OAuth refresh tokens or static tokens in the OS keychain where available, or in a
  dedicated `0600` file inside a `0700` directory with ownership and `O_NOFOLLOW` checks
  (matching `src/omnilink/principal_credentials.py` and `clients/mcpfs-bridge` T2). Tokens
  never appear in CLI arguments, process environments, version control, or logs.
- **Backup/restore consistency**: `omnilink-admin backup` / `restore`
  (`src/omnilink/secret_backup.py`) copies active credential and delegation secrets in
  `0700` directories; retirement reconciliation ensures revoked files are removed cleanly
  and restored databases immediately run startup reconciliation before serving traffic.

### 5.3 Non-Mutating Diagnostics and Permission Checks

Diagnostics are strictly **read-only and non-mutating** (never executing an upstream tool
call to test connectivity). A single unified `GET /api/v1/connectors/{id}/diagnostics`
view aggregates status across six layers:

| Layer | Data Source (Reused) | Failure / Warning Conditions Surfaced |
| --- | --- | --- |
| **1. Gateway & Endpoint Readiness** | `Endpoints` (`GET /endpoints`), TLS/public host state | Missing `--public-host` for web connector; required redirect URI/host or metadata host missing from startup flags; OAuth listener disabled |
| **2. Identity & Account State** | `principals`, `provider_accounts`, `client_registrations`, `identity_associations` | Principal disabled or expired; `provider_account` retired/revoked; `client_registration` unverified/quarantined |
| **3. Incoming Auth Health** | `oauth_grants`, `oauth_tokens`, `principals.token_sha256`, `connector_instance_grants` | No active OAuth grant; refresh token expired; grant revoked (with bounded `revoked_reason`); unused static token present on OAuth-only connector; preserved `unattributed` grants on `shared_legacy` principal |
| **4. Policy & Grants Health** | `grants`, `pending` approvals, `guardrails` | Zero active grants (client connects but sees zero tools); suspended grants awaiting re-approval after upstream refresh; explicit denies blocking expected capabilities |
| **5. Outgoing Upstream Authorizations** | `GET /delegations` (`delegations`, `principal_credentials`), Vault binding status, `connector_retirement_tasks` | ContextBridge delegation `not_linked`, `outdated`, `revoked_upstream`, `broken`, or `unreachable`; missing/invalid Vault reference; `retiring_pending_file_removal` or pending/failed retirement cleanup tasks |
| **6. Client-Side Self-Check (Local CLI)** | `omnilink-connect doctor <instance>` (runs locally on workstation) | TLS certificate / origin mismatch; redirect attempt detected (refused); token file permissions wider than `0600`; MCP `tools/list` round-trip failure; installed connector version older than manifest minimum |

### 5.4 Version Management and Updates

- Each official connector package in `connectors/packages/<name>` carries its own semantic
  version (`MAJOR.MINOR.PATCH`) and changelog, decoupled from the core gateway's release
  number while declaring an explicit `min_gateway_version` (and optional
  `max_gateway_version`) compatibility range.
- **No silent auto-update and no dashboard phone-home**: The loopback Admin dashboard keeps
  its strict CSP (`connect-src 'self' <oauth.issuer>`) and never contacts external
  registries from the browser. Update availability is determined either from catalog
  manifests bundled with an OmniLink gateway upgrade or via an explicit operator-run CLI
  check (`omnilink-connect check-updates`).
- When a connector instance's `installed_version` falls below the catalog's minimum
  compatible version or a platform breaking change is recorded in the manifest, the
  instance is marked `outdated` (informational/warning) or `degraded` (if auth/protocol
  incompatibility is detected), with concrete upgrade steps. Upgrading a connector
  package never silently modifies capability grants.

### 5.5 Usage and Activity Reporting

- **Gateway-observed activity**: Derived directly from `audit_events` filtered by the
  connector instance's `principal_id` — total invocations, allow vs. deny counts, top
  capabilities/upstreams invoked, auth failures, and last active timestamp. All metrics are
  metadata-only (never arguments or tool payloads).
- **Strict provenance discipline**: Align with
  [docs/agent-collaboration-contracts.md](agent-collaboration-contracts.md)
  (`src/omnilink/contracts/v1/usage-observation.schema.json`: `observed`, `estimated`,
  `unavailable`). Gateway invocation counts are `observed`. Provider subscription quotas
  and token counts remain `unavailable` unless supplied by a qualified probe with verified
  counter semantics, and must never be summed with incompatible counters.

### 5.6 Retirement and Uninstall Workflow

Account rotations, offboarding, and subscription cancellations require deterministic,
crash-recoverable, auditable teardown with zero lingering credentials and zero collateral
damage to unrelated installations.

`POST /api/v1/connectors/{id}/retire` (permission: `revoke`, paired with mandatory dry-run
preview `POST /api/v1/connectors/{id}/retire/preview` and explicit reconciliation
`POST /api/v1/connectors/{id}/retire/reconcile`) follows four strict engineering rules:

#### A. Shared-Principal Blast-Radius Guard and Legacy Grant Attribution

Before mutating a principal or revoking shared outgoing credentials, retirement verifies
principal ownership **inside the SQLite transaction**:

1. **Cardinality enforcement**: An unconditional partial unique index
   (`connector_instances(principal_id) WHERE state != 'retired'`) guarantees at most one
   non-retired connector instance per principal. Onboarding a second connector always
   requires a dedicated principal (`principal_ownership = 'dedicated'`); `shared_legacy`
   is restricted to attaching one connector instance to a pre-existing principal that also
   serves non-connector clients.
2. **Pre-teardown inspection**: Inside the transaction, OmniLink checks
   `principal_ownership` and live runtime state for any active `oauth_grants` belonging to
   a grant/client *not* explicitly recorded in this instance's `connector_instance_grants`
   binding, as well as any sibling active `identity_associations` sharing the same
   `provider_account_id`.
3. **Scoped vs. full teardown & ambiguous grant attribution (`shared_legacy`)**:
   - **`dedicated` principal with no unrelated active bindings**: full teardown proceeds
     (incoming OAuth grant revocation, unused `oauth_codes` purge, principal
     disable/static-token clear in registry mode, outgoing delegations & per-principal
     credentials revocation, Vault access suspension/revocation, and identity association
     revocation). Retiring the parent `provider_account` (`provider_accounts.state =
     'retired'`) is an **explicit opt-in** (`retire_provider_account: true`, default
     `false`) and is executed **only** when zero remaining active `identity_associations`
     or non-retired `connector_instances` reference that `provider_account_id` (matching
     the `provider_accounts_guard_active_assoc` trigger in `src/omnilink/core/store.py`).
   - **Shared legacy grant attribution (`bound` vs. `unattributed`)**: When adopting a
     pre-existing legacy principal that holds multiple active `oauth_grants`, ownership is
     **never** inferred automatically from untrusted DCR `client_name` text
     (`src/omnilink/management.py`). Instead, grants are classified explicitly:
     - **`bound`**: either newly issued through a connector-bound enrollment flow, or
       explicitly mapped to `connector_instance_id` by an administrator via a dry-run
       attribution plan (`omnilink-admin` or loopback Admin UI) reviewing immutable metadata
       `(grant_id, oauth_client_id, redirect_uris, scopes, created_at, approved_by)`.
     - **`unattributed`**: any pre-existing active `oauth_grant` whose ownership cannot be
       conclusively established remains explicitly `unattributed`.
   - **`shared_legacy` principal (or unexpected unrelated active OAuth grants)**:
     retirement **refuses** to disable the principal, clear `principals.token_sha256`,
     touch `delegations`, `principal_credentials`, `vault_identities`/`vault_grants`/
     `vault_held`, `identity_associations`, or `provider_accounts`. For OAuth
     `shared_legacy` instances, it revokes **only** conclusively `bound` grants recorded in
     `connector_instance_grants` for this instance and **never** auto-revokes
     `unattributed` grants; for `shared_legacy` + `static_bearer`, it marks
     `shared_static_token_preserved` without touching the shared static token. Both
     `retire/preview`, `POST /retire`, `GET /diagnostics`, and `audit_events` explicitly
     enumerate preserved `unattributed` grants and direct the operator to `Governance →
     OAuth access` for manual review/revocation and migration to dedicated principals.

#### B. Crash-Safe, Fenced, Idempotent, Concurrency-Safe Two-Phase Execution

Filesystem deletes and upstream HTTP calls cannot participate in a SQLite rollback, and
concurrent admin requests, startup reconciliation, or expired workers must never race,
double-revoke, or unlink files after losing a lease. Retirement runs inside
`Runtime.job(...)` (shielded from client disconnect cancellation and drained by
`Runtime.stop()`, per `src/omnilink/runtime.py`), and any offline `omnilink-admin`
reconciliation command acquires the same exclusive OS [`InstanceLock`](../src/omnilink/core/lock.py)
(`<database>.lock`) so at most one process ever operates on the store at once.

1. **Dry-Run Preview (`POST /api/v1/connectors/{id}/retire/preview`)**: Read-only summary
   of `configuration_mode` (`registry` vs. `file`), `principal_ownership` (`dedicated` vs.
   `shared_legacy`), conclusively `bound` vs. preserved `unattributed` OAuth grants, every
   outgoing credential, Vault binding, and delegation that will be revoked, every durable
   cleanup task that will be enqueued, whether `provider_account` is eligible for optional
   retirement, and any manual config-file action required in `file` mode.
2. **Phase 1 — Atomic, Idempotent Authority Cutover (SQLite `BEGIN IMMEDIATE` Only, Zero Disk or Network I/O)**:
   - **Idempotency**: If the instance is already `retiring`,
     `retiring_pending_file_removal`, or `retired`, Phase 1 performs no duplicate mutations
     and proceeds directly to returning current state (or running an idempotent leased
     reconcile pass).
   - Transition `connector_instances.state` to `retiring` (in `registry` mode) or
     `retiring_pending_file_removal` (in `file` mode when a dedicated principal remains
     in the JSON config file). Never mark `retired` before cleanup completes.
   - Revoke targeted incoming `oauth_grants` and `oauth_tokens` (final revocation; reason
     `administrator` or `account_retired`).
   - For **`dedicated`** principals:
     - Purge unused `oauth_codes` (`DELETE FROM oauth_codes WHERE principal_id = ? AND
       grant_id IS NULL`) so no 60-second code can be exchanged into a new grant after
       retirement begins (and evict matching in-memory `_pending` browser consents in
       `OmniLinkOAuth`).
     - In **`registry` mode**: disable `principal_id` (`enabled = 0`) and clear
       `token_sha256 = NULL` (row preserved for audit integrity; ID never reused).
     - Revoke active `principal_credentials` and `delegations` rows, bumping
       `policy_state.revision` so all data-plane calls fail closed immediately upon commit.
     - Suspend `vault_identities` (`suspended = 1`, if present), delete `vault_grants`,
       and transition `vault_held` entries (`pending -> denied`, `approved -> expired`,
       respecting `vault_held_final` in `src/omnilink/core/store.py`) so no Vault access
       or held approval survives retirement (`src/omnilink/secrets_api.py:_admitted`).
     - Revoke active `identity_associations` (`account_retired` or `operator_revoked`);
       transition `provider_accounts.state` to `retired` only when explicitly requested
       and zero active sibling associations remain.
   - Enqueue durable, non-secret `connector_retirement_tasks` rows in the **same**
     transaction (`INSERT OR IGNORE` backed by `UNIQUE(connector_instance_id, task_kind,
     target_ref)`):
     - For each revoked `principal_credentials` file binding: one `delete_secret_file`
       task referencing the binding ID / path under `<db>.credentials/`. (Vault secret
       deletion remains a separate explicit Vault operation.)
     - For each revoked ContextBridge `delegation`: one `upstream_rfc7009_revoke` task
       followed by a dependent `delete_secret_file` task (`depends_on_task_id`) under
       `<db>.delegations/`. Keeping the `0600` delegation file until upstream RFC 7009
       completes (or is explicitly closed) allows restart recovery without ever copying a
       refresh token into SQLite, while `delegations.state = 'revoked'` already blocks all
       data-plane sends.
   - Write `connector.retire_started` to `audit_events` inside the same transaction.
   - Immediately after commit, invoke `runtime.request_sweep()` so
     `TaskLedger.enforce_revocations()` cancels any in-flight durable A2A tasks and open
     streams owned by the retired dedicated principal.
3. **Phase 2 — Fenced, Concurrency-Safe Post-Commit Cleanup and Crash-Consistent Recovery**:
   - **Single shared reconciler & lock scope across every entry point**: A single
     `RetirementReconciler` instance owned by `Runtime` owns the process-wide per-task
     non-reentrant `asyncio.Lock` map (`_task_locks[task_id]`). **Every** reconciliation
     entry point in the serving process — (a) immediate post-commit Phase 2 inside
     `POST /api/v1/connectors/{id}/retire`, (b) on-demand
     `POST /api/v1/connectors/{id}/retire/reconcile`, (c) startup reconciliation in
     `Runtime.start()` before serving data-plane traffic, and (d) any periodic background
     reconciliation sweep — routes exclusively through this shared `RetirementReconciler`
     and contends on the exact same per-task lock (plus `Delegations.pair_lock` and
     `Delegations.lock` for ContextBridge revocations). No route or helper may instantiate
     an independent reconciler or bypass the lock.
   - **Offline administration mutual exclusion**: Offline `omnilink-admin` retirement and
     reconciliation commands must acquire the exact same exclusive OS
     [`InstanceLock`](../src/omnilink/core/lock.py) (`<database>.lock`, non-blocking
     `fcntl.flock(LOCK_EX | LOCK_NB)`) before opening `connector_retirement_tasks` or
     touching `<db>.credentials/` or `<db>.delegations/`. Offline administration refuses to
     run while a serving gateway holds `<database>.lock`, and a gateway refuses to start
     while offline administration holds it — making cross-process races structurally
     impossible.
   - **Full-span per-task lock & monotonic SQLite fencing**: For each task, the worker
     acquires `_task_locks[task_id]` **before** SQLite lease acquisition and holds it
     continuously across all four stages: **(1) SQLite lease acquisition**, **(2) pre-I/O
     lease and dependency validation**, **(3) external I/O** (HTTP RFC 7009 POST or
     `os.unlink()`), and **(4) SQLite completion/failure commit**. Because the lock spans
     all four stages, no second in-process worker can acquire a replacement lease while the
     first worker is paused between validation and external I/O. Inside stage (1), SQLite
     atomically increments `lease_epoch`:
     `UPDATE connector_retirement_tasks SET status = 'in_progress', lease_epoch = lease_epoch + 1, lease_token = ?, leased_until = ?, attempts = attempts + 1 WHERE task_id = ? AND (depends_on_task_id IS NULL OR EXISTS (SELECT 1 FROM connector_retirement_tasks p WHERE p.task_id = depends_on_task_id AND p.status IN ('done', 'acknowledged'))) AND (status IN ('pending', 'failed') OR (status = 'in_progress' AND leased_until <= ?))`.
     Stage (4) requires `WHERE task_id = ? AND status = 'in_progress' AND lease_token = ?
     AND lease_epoch = ? AND leased_until > ?` and verifies `rowcount == 1`, rejecting any
     expired or superseded worker from mutating SQLite state. HTTP requests remain strictly
     time-bounded well below `LEASE_TTL` (`TIMEOUT`), releasing the lock cleanly on timeout
     or cancellation.
   - **Pre-I/O validation & immunity of replacement credential files**: Immediately before
     external I/O (stage 2), the worker re-checks SQLite inside `Store.snapshot()` that its
     `(lease_token, lease_epoch)` is still active with `leased_until > now + SAFETY_MARGIN`,
     that `depends_on_task_id` is terminal, and that the target binding is `state =
     'revoked'`, aborting before I/O if expired. Recognizing that a pre-I/O check alone
     cannot prevent OS-level thread preemption right between validation and `os.unlink()`,
     two structural invariants guarantee an expired worker **can never delete a replacement
     credential file**:
     1. Every `delegations` token file (`<db>.delegations/<uuid>`) and
        `principal_credentials` secret file (`<db>.credentials/<uuid>`) is stored under an
        immutable, never-reused 128-bit random UUID filename (`uuid.uuid4().hex`); any
        replacement binding always allocates a fresh UUID filename.
     2. `delete_secret_file` targets strictly the old permanently revoked binding's UUID
        path and is unclaimable while `upstream_rfc7009_revoke` is non-terminal. Even if an
        expired worker were preempted after validation and resumed at `os.unlink()`, it can
        only ever unlink that old revoked UUID path (idempotent `ENOENT` if already
        deleted) — never a replacement credential file — and SQLite rejects its stale
        completion write (`rowcount == 0`).
   - **`upstream_rfc7009_revoke` & post-revoke crash consistency**: Acquires
     `Delegations.pair_lock(principal_id, upstream_id)` and `Delegations.lock(delegation_id)`
     (`src/omnilink/contextbridge.py`), re-checks OL-01 (`upstream_id` and
     `upstream_revision` must match exactly), reads the `0600` token file with `O_NOFOLLOW`,
     and sends RFC 7009 revocation (`ContextBridgeOAuth.revoke`, HTTP `200` = `confirmed`).
     - **Crash after upstream `200 OK`, before local SQLite commit**: On restart (or after
       lease expiry), the `0600` file is still on disk (since `delete_secret_file` was
       gated) and the task is re-claimed at `lease_epoch + 1`. Re-sending RFC 7009 to an
       RFC 7009 Section 2.2-compliant upstream returns idempotent `200 OK`, allowing the
       local completion transaction to commit `done`, unblock `delete_secret_file`, remove
       the `0600` file, and converge cleanly to `retired`.
     - **Missing token file (`ENOENT`) or non-200 / persistent upstream failure**: Never
       crash-loops indefinitely. Missing token files transition to a non-retriable
       attention state (`failed`, `last_error_code = 'token_file_missing'`), and persistent
       non-200 / unreachable responses hit a bounded retry cap — both surfacing in
       Diagnostics and requiring explicit audited operator acknowledgment (`acknowledged`)
       after verifying revocation directly in the upstream's dashboard.
   - **`delete_secret_file`**: Runs only once `depends_on_task_id` is terminal (`done` or
     `acknowledged`). After passing the pre-I/O lease fence check, verifies the target
     path resolves strictly inside `<db>.credentials/` or `<db>.delegations/`, unlinks
     with `O_NOFOLLOW` safety, and treats `ENOENT` as idempotent `done`.
   - When every `connector_retirement_tasks` row for the instance is terminal (`done` or
     `acknowledged`) — and, in `file` mode, once `sync_file` confirms a dedicated principal
     is disabled or removed — `connector_instances.state` advances atomically to terminal
     `retired` and writes `connector.retired` to `audit_events`.

#### C. File-Mode Ownership, Restart Guarantee, and Authorization Race Revalidation

In `file` mode (`config_state.mode = 'file'`), the operator's JSON configuration file owns
`principals`, `upstreams`, and `grants` (`src/omnilink/config_sync.py`), and existing
management routes refuse principal mutations with HTTP `409` (`src/omnilink/management.py`).
On startup or reload, `sync_file` (`_admit_principals`, `_create_grants`) re-applies
`clients[]` from the JSON file — including restoring `principals.enabled = 1` and
`token_sha256` for any non-revoked entry still present in the file.

To respect file-mode ownership **while guaranteeing that neither a gateway restart nor an
in-flight admission race can restore or continue a retiring/retired dedicated connector's
authority**, OmniLink enforces three complementary rules:

1. **Unified Fail-Closed Dedicated Connector Gate (All Front Ends, OAuth, and Vault)**:
   A single SQLite predicate checks whether `principal_id` owns a **`dedicated`**
   `connector_instances` row in `state IN ('retiring', 'retiring_pending_file_removal',
   'retired')` (never applied to `shared_legacy` instances). This predicate is enforced in:
   - `src/omnilink/front.py:credential_current` (called at `Dispatcher.confirm` by **all
     four protocol front ends** — MCP, A2A, REST, gRPC — and `vault_tools.py`, for both
     static bearer and OAuth tokens via `access_current`),
   - `src/omnilink/core/policy.py:_active_principal` (every `Evaluator.authorize` and
     discovery listing),
   - `src/omnilink/core/oauth.py:_principal_active` (`issue_code`, `exchange_code`,
     `find_refresh`, `rotate`), and
   - `src/omnilink/secrets_api.py:_admitted` (Vault HTTP/CLI/MCP access, alongside
     `vault_identities.suspended = 1`).
   Because these tables live in SQLite and are never overwritten by `sync_file`, restarting
   the gateway in `file` mode **cannot restore any authority** even before the JSON config
   file is edited.
2. **Send-Boundary & In-Flight Race Revalidation**:
   - **Admitted before retirement, not yet sent**: `Dispatcher.confirm`
     (`src/omnilink/core/dispatch.py`) re-runs `Evaluator.authorize` + `credential_current`
     inside a fresh SQLite write transaction with **no `await`** before adapter dispatch;
     requests admitted immediately before Phase 1 commits are denied at `confirm()` (and
     Vault calls at `_admitted()`) with zero upstream or Vault execution.
   - **Open streams and durable tasks**: Streaming calls re-authorize at the very next
     event boundary (`core/dispatch.py`) and terminate immediately; `runtime.request_sweep()`
     cancels active durable A2A tasks and refuses `get`/`continue`/`subscribe`;
     `ContextBridge._refresh` (`src/omnilink/contextbridge.py`) re-checks `get_active`
     after token refresh and revokes any newly rotated refresh token upstream if retirement
     committed mid-refresh.
   - **Unary calls already past `confirm()`**: Already on the wire to the upstream;
     cancelled best-effort where the protocol allows and audited truthfully without false
     guarantees.
3. **Two-Step File-Mode Retirement Procedure**:
   - **Step 1 — Immediate Control-Plane Cutover**: `POST /api/v1/connectors/{id}/retire`
     revokes all DB-owned runtime authorizations (`oauth_grants`, unused `oauth_codes`,
     `delegations`, `principal_credentials`, Vault access, identity associations), enqueues
     durable `connector_retirement_tasks`, and transitions `connector_instances.state` to
     `retiring_pending_file_removal` without mutating the file-owned `principals` row. All
     incoming and outgoing authority stops immediately and stays dead across restarts.
   - **Step 2 — Static Config File Cleanup (Finalizes `retired`)**: The operator either
     atomically replaces the JSON config file removing the client from `clients[]` (or
     setting `"revoked": true`) and triggers reload/restart (`sync_file` Phase 1 disables
     the principal, clears its token hash, and revokes file-managed grants), **or**
     migrates to registry mode (`POST /api/v1/migrate`) and runs
     `POST /api/v1/connectors/{id}/retire/reconcile`. Once the principal is confirmed
     disabled and all durable cleanup tasks are terminal, the instance settles to
     `retired`. Until Step 2 completes, Diagnostics and the Admin UI prominently surface
     `retiring_pending_file_removal` across restarts.

#### D. Client-Side Uninstall Checklist

Emit the exact local cleanup command (`omnilink-connect uninstall <instance>`) or manual
platform removal steps (for example, removing the custom connector entry in web assistant
settings, deleting local keychain/config entries and installed connector skills).

---

## 6. Multiple Accounts Per Provider

Operators routinely maintain multiple accounts on the same provider (for example, personal
and work accounts) and may add, rotate, or cancel one account independently of another.

### 6.1 Identity and Isolation Rules

1. **One `provider_account` per external account**: Stored in `provider_accounts`
   (`src/omnilink/identities.py`) with an opaque immutable ID (`acct-…`), provider slug,
   and presentation-only `display_name`. Distinct accounts are **never** merged by display
   name.
2. **Dedicated `principal` per `(provider_account, connector/role)`**: Two accounts on the
   same provider must never share a `principal_id`, an `oauth_grant`, a static token, or
   an outgoing ContextBridge/QuorumGit delegation.
3. **Isolated outgoing credentials**: Each principal receives its own ContextBridge
   delegation (`delegations`) and its own Vault path
   (`omnilink/upstreams/<namespace>/principals/<principal>#<field>`), enforced by
   `PrincipalCredential.require_own()`.
4. **Isolated local workstation state**: Local CLI and desktop installers key local
   credential files, keychain entries, and config profiles by `(gateway_origin,
   instance_id)` or explicit `--profile-dir` / `CODEX_HOME` / `HOME`. Retiring Account A
   deletes only Account A's local tokens and leaves Account B untouched.

### 6.2 Multi-Account OAuth Consent UX

Today `src/omnilink/oauth.py` supports `--oauth-principal-hint HOST=PRINCIPAL`, which maps
one verified redirect host to one preselected principal. When two or more active accounts
share the same provider redirect host, a 1:1 host hint is ambiguous and risks binding the
wrong principal during consent (`CD-5`):

- Preserve OmniLink's two-step sign-in privacy rule: **never** reveal principal names,
  account labels, or connector names before the administrator authenticates with
  passphrase + TOTP.
- After sign-in, group the principal picker by `provider` and `provider_account` display
  name, showing both the presentation label and the immutable `principal_id` (plus whether
  an active OAuth grant already exists for that principal, warning before accidental
  overlap).
- Whenever multiple active principals share a redirect host, disable automatic preselection
  and require explicit account selection.

---

## 7. Connector-Specific Skills, Instructions, and Compatibility Shaping

### 7.1 Standardized OmniLink Instructions and Skills

Connectors can package standardized instructions and skills so assistants use OmniLink
effectively out of the box (for example: how to discover tools via `omnilink_search` and
invoke via `omnilink_call` under the `search` profile; how to interpret permission denials
without looping; how to avoid blindly retrying `uncertain` outcomes; and how to pass
explicit device parameters for ContextBridge tools).

Three hard rules govern connector skills:

1. **Prompting is never enforcement**: Skills guide assistant ergonomics and tool-calling
   hygiene; they confer zero authority and are never relied upon for security or policy
   containment.
2. **Public generic skills vs. operator-local overlays**:
   - **Public (`connectors/skills/`)**: Generic, provider-neutral OmniLink usage skills
     (discovery, `search` profile usage, error/cancellation/uncertain-outcome semantics,
     MCP best practices). Must contain zero real hostnames, device names, private repo
     names, or operator-specific policies.
   - **Operator/downstream overlays**: Organization-specific runbooks and local skill
     overlays live strictly outside the public repository.
3. **Isolation from instruction-confined agent profiles**: Connector-installed skills
   target interactive, operator-directed assistant sessions and must be installed into a
   clearly scoped path that confined automated agent profiles exclude by default.

### 7.2 Client-Specific Tool Compatibility Shaping

Different AI platforms enforce varying MCP client constraints (maximum exposed tool counts,
restricted JSON Schema subsets such as limited `anyOf`/`oneOf`/`$defs`, strict tool-name
character or length caps, or differing annotation handling).

Under `CD-7`, compatibility shaping extends `src/omnilink/optimize.py` (`full`, `compact`,
`search`) under strict invariants:

- **Default preference**: Use existing `compact` or `search` profiles first (`search`
  reduces any arbitrary grant set to exactly two meta-tools: `omnilink_search` and
  `omnilink_call`, solving tool-count limits without schema distortion).
- **Opt-in bounded schema adjustments (only when `CG-7` proves necessary)**: Any
  client-specific schema adaptation must:
  1. Operate strictly on the output of `Evaluator.visible` — never widening which
     capabilities are visible or callable.
  2. Never rewrite the principal, capability ID, upstream destination, or credentials.
  3. Preserve full-schema validation in the core dispatcher on every invocation — lowered
     client schemas never weaken server-side argument validation.
  4. Never modify stored capability descriptors or bypass capability revision hashing.
  5. Be deterministic, audited via the principal's calling/compatibility profile, and
     verified by negative tests.

---

## 8. Admin UI and Management API Integration

### 8.1 Control-Plane API Design

All endpoints live on the loopback management listener under `/api/v1/connectors/...`,
using existing `Management._add` and `Management._add_change` guards (strict request field
allowlists, fixed error texts, authorization re-checked inside the SQLite transaction,
zero secrets in responses):

| Route | Permission | Modes | Purpose |
| --- | --- | --- | --- |
| `GET /api/v1/connectors/catalog` | `read` | `file`, `registry` | List available declarative connector manifests, supported surfaces, auth modes, compatibility metadata, and qualification tier |
| `GET /api/v1/connectors` | `read` | `file`, `registry` | List configured connector instances grouped with derived health, principal ID, ownership (`dedicated`/`shared_legacy`), display name, provider account, installed version, and any pending retirement tasks |
| `GET /api/v1/connectors/{id}` | `read` | `file`, `registry` | Detailed view of one connector instance (links to principal, OAuth grant metadata, delegations, durable retirement task status, and recent gateway-observed usage) |
| `GET /api/v1/connectors/{id}/diagnostics` | `read` | `file`, `registry` | Non-mutating six-layer diagnostic report ([Section 5.3](#53-non-mutating-diagnostics-and-permission-checks)), including `retiring_pending_file_removal` or pending cleanup task warnings |
| `POST /api/v1/connectors` | `write` | `registry` | Create a staged connector instance and (optionally, with explicit confirmation) its dedicated principal + identity association; zero grants created; refused with HTTP `409` in `file` mode |
| `PUT /api/v1/connectors/{id}/version` | `write` | `registry` | Record an operator-confirmed connector package version upgrade; refused with HTTP `409` in `file` mode |
| `POST /api/v1/connectors/{id}/retire/preview` | `read` | `file`, `registry` | Read-only dry-run listing mode (`file`/`registry`), `principal_ownership`, conclusively `bound` vs. preserved `unattributed` grants, exact outgoing credentials to be revoked, durable cleanup tasks, and any required config-file edit in `file` mode |
| `POST /api/v1/connectors/{id}/retire` | `revoke` | `file`, `registry` | Phase 1 atomic revocation + Phase 2 fenced durable cleanup ([Section 5.6](#56-retirement-and-uninstall-workflow)). In `registry` mode, disables dedicated principals; in `file` mode, revokes DB-owned runtime authorizations only and transitions to `retiring_pending_file_removal` without mutating file-owned `principals` |
| `POST /api/v1/connectors/{id}/retire/reconcile` | `revoke` | `file`, `registry` | Retry pending/failed `connector_retirement_tasks` through the shared `RetirementReconciler` (or record explicit audited operator acknowledgment for an unreachable upstream RFC 7009 revocation) and finalize `retired` once all cleanup and file-mode conditions are satisfied |

Grant creation and approval continue to use existing `POST /api/v1/grants` and
`POST /api/v1/approvals` (`approve` permission); outgoing delegation linking continues to
use `POST /api/v1/delegations` (`approve` permission). In `file` mode, any route that would
mutate file-owned `principals`, `upstreams`, or `grants` stays strictly refused with HTTP
`409`, matching `src/omnilink/management.py`.

### 8.2 Admin Dashboard Integration

Per `src/omnilink/dashboard/app.js`, the dashboard is organized into `Control` (`Overview`,
`Endpoints`), `Registry` (`Clients`, `Upstreams`, `Capabilities`, `Grants`), `Governance`
(`Delegations`, `Approvals`, `Audit`, `Administrators`, `OAuth access`), and `Vault`.

- **Navigation placement**: Add `Connectors` under `Control` (adjacent to `Endpoints`) or
  as a dedicated top-level navigation group, while keeping `Endpoints` (incoming listener
  addresses) and `Delegations` (outgoing upstream authorizations) intact and separate.
- **Role visibility**:
  - `viewer`: sees the connector catalog, active instances, sanitized diagnostics, and
    gateway-observed activity summaries.
  - `admin`: can stage new connector instances, generate copyable setup snippets/CLI
    commands, jump directly to `Grants` / `Delegations` for approval, and execute
    retirement with dry-run confirmation.
- **UI constraints preserved**: Zero third-party scripts/fonts/CDNs; strict CSP
  (`connect-src 'self' <oauth.issuer>`); untrusted metadata (such as DCR `client_name` or
  raw upstream descriptions) rendered safely as plain text.

---

## 9. Public Repository Boundaries and Packaging Hygiene

Per [AGENTS.md](../AGENTS.md) and `CD-6`, public `OmniLink-ACP` is the authoritative source
for all shared connector architecture, code, packages, skills, and tests, while operator
configuration, account mappings, private organizational skills, and credentials remain
strictly outside the public repository:

| Artifact Category | Public `OmniLink-ACP` | Downstream / Operator Deployment | Outside Git (Never Committed) |
| --- | --- | --- | --- |
| Connector design docs, manifest JSON Schema & framework code (`src/omnilink/`, `docs/`) | **Authoritative origin** | Imported via milestone tags (`vX.Y.Z`) | — |
| Official connector packages (`connectors/packages/<name>/`) | **Authoritative origin** (independently versioned) | Imported via milestone tags | — |
| Local installer / doctor CLI (`connectors/cli/` or `omnilink-connect`) | **Authoritative origin** | Imported via milestone tags | — |
| Generic public OmniLink skills & connector docs (`connectors/skills/`, `docs/`) | **Authoritative origin** | Imported via milestone tags | — |
| Compatibility & qualification test suites (`tests/`) | **Authoritative origin** | Imported via milestone tags | — |
| Operator deployment overlays, private experimental connectors & org skills | Never included | Owned downstream outside `connectors/` | — |
| Account mappings, real hostnames, device names, user emails | Never included (use placeholders like `gateway.example.com`) | Owned downstream (sanitized config only) | — |
| OAuth tokens, static bearer tokens, Vault secrets, signing keys, client auth files | Never | Never | **Vault / `0600` host files / hardware keys** |

### 9.1 Packaging, Release Origin, and Leak Prevention

1. **Clean downstream imports**: Official connector packages live under `connectors/` in
   `OmniLink-ACP`. Downstream deployments keep private connector configs, private skills,
   and experimental connectors strictly outside `connectors/` so milestone imports merge
   cleanly without conflicts.
2. **Exclusive public release origin (`OmniLink-ACP` only)**:
   [pyproject.toml](../pyproject.toml) sets `wheel.packages = ["src/omnilink"]` and
   `sdist.only-include = ["src", "tests", "clients", "docs", "LICENSE", "README.md",
   "pyproject.toml"]`, while [.github/workflows/ci.yml](../.github/workflows/ci.yml)
   verifies `dist/*.whl` contains **only** `omnilink/` and `omnilink_acp-*`. Because
   `sdist` includes `docs/`, **all public PyPI and connector release builds must originate
   exclusively from public `OmniLink-ACP`**:
   - Public release workflows live solely in `OmniLink-ACP` and enforce a hard repository
     guard (`github.repository == 'Deep-Sixed/OmniLink-ACP'`) before building or publishing
     any public wheel, sdist, or connector artifact.
   - Core manifest schemas loaded by the gateway may live inside `src/omnilink/` as package
     data; independently versioned connector packages under `connectors/packages/` remain
     outside the core Python wheel so gateway installations stay lean and MIT-clean
     ([LICENSE](../LICENSE)).
3. **Automated private-material leak gate & `.gitignore` hardening (`CG-1b`)**: `.gitignore`
   will additionally exclude local credential/backup directories (`*.credentials/`,
   `*.delegations/`, `*.backups/`, local connector auth stores) when connector tooling is
   introduced. Every public CI run and release build in `OmniLink-ACP` must execute an
   automated artifact scanner (`CG-1b`, with fault-injected `--self-test`) failing on
   forbidden paths (any non-test `deploy/` deployment overlays outside `deploy/openbao/`,
   `*.credentials/`, `*.delegations/`, `*.backups/`, `*.db`, `*.sqlite*`, `.env*`, `*.pem`,
   `*.key`), credential/token patterns (`omla_`, `omlo_`, `omlr_` token strings, private
   key headers), non-placeholder organizational identifiers, or wildcard redirect hosts
   (`*`) across `dist/*.whl`, `dist/*.tar.gz`, and `connectors/`.

---

## 10. Compatibility and Qualification Requirements

No official connector may be labelled `qualified` or `marketplace_ready` by inspection
alone. Following [clients/mcpfs-bridge/qualification.md](../clients/mcpfs-bridge/qualification.md):

- **Strict sequential qualification policy**: Gates execute in order; **any partial pass
  or failure requires remediation and full gate retesting before advancing to the next
  gate**.
- Acceptance criteria are fixed before execution and never relaxed to fit an outcome.
- Automated harnesses must include a fault-injected `--self-test` proving each check
  actually detects a broken condition.
- Local/CI qualification gates use local test gateways and synthetic test principals —
  **never** production credentials.

| Gate | Scope | Pass Criteria |
| --- | --- | --- |
| **CG-1: Manifest & Packaging** | Schema, licensing, hygiene | Manifest validates against `manifest.schema.json`; reproducible build + SHA-256 digest; MIT license check; core wheel contains only `omnilink/` and `omnilink_acp-*` |
| **CG-1b: Public/Private Isolation & Leak Gate** | Exclusive release origin & artifact scanning | Verifies public release workflow enforces `github.repository == 'Deep-Sixed/OmniLink-ACP'`; scans `dist/*.whl`, `dist/*.tar.gz`, and `connectors/` failing on forbidden paths (any `deploy/` files outside public `deploy/openbao/` test helpers, `*.credentials/`, `*.delegations/`, `*.backups/`, `*.db`, `.env*`, `*.key`), token values (`omla_`/`omlo_`/`omlr_`), private key headers, non-placeholder private identifiers, or wildcard redirect hosts; includes `--self-test` proving synthetic injected leaks fail the build |
| **CG-2: Auth & OAuth 2.1** | Incoming auth & credential custody | PKCE S256 enforced; exact redirect URI / host / Client ID Metadata Document allowlists enforced ([docs/oauth.md](oauth.md)); RFC 8707 audience verified; refresh token rotation succeeds and retired-token reuse revokes the grant; zero secrets in CLI args, env, logs, or DB; client files `0600` (`O_NOFOLLOW`) |
| **CG-3: Policy & Shaping** | Evaluator & compatibility profiles | Fresh principal sees zero tools (default deny); grant addition/removal takes effect on next call; suspended capability refused; `compact`/`search` and any opt-in compatibility shaping never widen `Evaluator.visible` or weaken core full-schema validation |
| **CG-4: Multi-Account & Principal Isolation** | Same-provider & parent-account separation | Two accounts on one provider hold distinct `provider_account`, `principal`, `oauth_grant`, outgoing `delegation`/`principal_credentials`, and local credential homes; unconditional partial unique index prevents duplicate active connector instances on any principal; retiring Account A leaves Account B fully functional; retiring one connector on a multi-connector `provider_account` leaves sibling connectors and the parent `provider_account` intact |
| **CG-4b: Shared Legacy Ambiguous Grant Attribution** | Legacy migration blast-radius proof | Legacy principal holds 3 active `oauth_grants` (1 explicitly `bound` to the connector, 1 belonging to another client, 1 `unattributed` with an identical spoofed `client_name`) plus active static token, ContextBridge delegation, and Vault grant; verifies automated adoption never binds by `client_name`, `retire/preview` lists only the 1 `bound` grant and flags preserved `unattributed` grants, and `POST /retire` revokes only the 1 `bound` grant while leaving the other 2 grants, shared principal, static token, outgoing delegation, and Vault access untouched |
| **CG-5: Fault, Cancel & Audit** | Resilience & truthfulness | Gateway restart/outage produces clear non-secret errors; cancellation propagates within deadline; `uncertain` outcomes are never retried blindly; audit log records every attempt fail-closed with bounded metadata only |
| **CG-6: Lifecycle, Retirement & File-Mode Restart Safety** | Teardown completeness & mode ownership | Dry-run preview matches actual mutations; in `registry` mode, retirement revokes incoming OAuth grants, purges unused `oauth_codes`, disables dedicated principal, clears static token, revokes outgoing delegations/credentials, suspends Vault identity/revokes Vault grants/closes `vault_held`, sweeps active tasks, updates identity associations, and leaves zero usable tokens; in `file` mode, retirement never mutates file-owned `principals`, refuses static-bearer calls, OAuth code issuance, and OAuth code exchange across gateway restarts via the fail-closed dedicated connector gate even before the JSON file is edited, persists `retiring_pending_file_removal`, and finalizes to `retired` once the JSON config entry is removed/revoked and reloaded |
| **CG-6a: Lease Expiration & Fencing** | Full-span locking, expired worker isolation & replacement-file immunity | Verifies all five fencing guarantees via fault-injection: **(1)** single shared `RetirementReconciler` per-task lock spans lease acquisition → validation → external I/O → SQLite completion across every entry point (`POST /retire`, `POST /retire/reconcile`, startup reconciliation, background sweep), verified by suspending Worker A **after** lease validation and **before** external I/O and proving concurrent entry points block on the same lock rather than acquiring `lease_epoch + 1` mid-I/O; **(2)** suspension before validation past `leased_until` causes Worker A to abort pre-I/O and release the lock so Worker B claims `lease_epoch + 1` cleanly; **(3)** simulated stale/expired worker resumption **after** validation and **before** external I/O while Worker B holds `lease_epoch + 1` and a replacement binding (`uuid_new`) exists proves SQLite rejects Worker A's stale commit (`rowcount == 0` under `lease_token`/`lease_epoch`/`leased_until`) and Worker A cannot delete or alter the replacement credential file `uuid_new`; **(4)** offline `omnilink-admin` reconciliation attempted while the gateway holds `InstanceLock` fails closed immediately (and vice versa); **(5)** `delete_secret_file` cannot be claimed while `upstream_rfc7009_revoke` is non-terminal, and simultaneous `/retire`, `/retire/reconcile`, startup reconcile, and `/delegations/{id}/check` produce zero duplicate outbox tasks or double-RFC-7009 sends |
| **CG-6b: Post-Upstream-Revoke Crash Consistency** | Recovery when local commit fails after upstream `200 OK` | Fault-injection test where mock ContextBridge confirms RFC 7009 (`200 OK`), local SQLite completion commit is forced to fail/crash before `COMMIT`, and gateway restarts: startup reconciliation re-claims `upstream_rfc7009_revoke` (`lease_epoch + 1`), sends idempotent RFC 7009 (`200 OK`), commits `done`, unblocks and completes `delete_secret_file`, and settles cleanly to `retired`; companion sub-test deletes the `0600` token file before restart and verifies clean transition to non-looping `token_file_missing` attention state awaiting audited operator `acknowledged` |
| **CG-6c: Admission-vs-Retirement Authorization Races** | Send-boundary & in-flight revalidation | Synchronized barrier tests across MCP, A2A, REST, gRPC, and Vault (in both `registry` and `file` modes): requests admitted immediately before retirement pause prior to `Dispatcher.confirm()` / `secrets_api._admitted()`, Phase 1 retirement commits, and released requests are denied with zero upstream/Vault invocation and a `deny` audit record; active open streams terminate at the next event boundary; active durable A2A tasks are swept and refuse `get`/`continue`; held Vault approvals (`vault_held`) are denied/expired and cannot be released; mid-refresh ContextBridge tokens are revoked upstream per `_refresh()` |
| **CG-7: Live Platform Acceptance** | Real assistant end-to-end | Live run against target platform version (Wave 1: Generic MCP, ChatGPT, Google Antigravity, Claude Web/Desktop/Code) against a test gateway with dedicated test principals; observed platform quirks recorded in manifest compatibility metadata |

CI matrix requirements remain Python `3.12`, `3.13`, and `3.14`, Node `22` for cross-SDK
interop (`tests/interop`), and Playwright Chromium for Admin UI browser tests
([.github/workflows/ci.yml](../.github/workflows/ci.yml)).

---

## 11. Potential Marketplace Distribution (Deferred — `CD-10`)

Publishing official connectors into vendor directories and extension marketplaces (such as
the ChatGPT Connector Directory, Anthropic Claude Connector Directory / Claude Code
Marketplace, Google Antigravity / VS Code / GitHub Copilot Extension Marketplaces, and
Gemini CLI Extension Registry) is **formally deferred (`CD-10`)** and is never a
prerequisite for self-hosted usability.

Mandatory gates before submitting any connector to an external marketplace:

1. **Self-hosted-first, zero central broker**: Every marketplace package must accept the
   user's own self-hosted OmniLink gateway origin (`https://gateway.example.com`). OmniLink
   does not operate a multi-tenant SaaS proxy; no user traffic, prompts, tool payloads, or
   credentials may traverse maintainer-operated infrastructure.
2. **Strict transport and origin safety**: Require HTTPS off loopback, refuse HTTP
   redirects on auth/token/tool requests, pin the configured origin per session, and
   validate TLS certificates strictly (matching `clients/mcpfs-bridge` T8).
3. **Zero telemetry and privacy transparency**: Marketplace packages collect no analytics
   or phone-home telemetry; privacy disclosures accurately reflect direct user-to-gateway
   communication.
4. **Explicit redirect URI / metadata-host documentation**: Marketplace connectors using
   vendor-owned OAuth redirect URIs or Client ID Metadata Documents publish exact
   canonical URIs/hosts in their manifest so operators allowlist them explicitly via
   `--oauth-redirect-uri`, `--oauth-redirect-host`, or `--oauth-client-metadata-host`
   (never recommending wildcards).
5. **Supply-chain provenance & signing**: Releases must be built reproducibly from tagged
   public `OmniLink-ACP` commits with signed artifacts, published SHA-256 checksums,
   dependency lockfiles, and an SBOM.
6. **Licensing, trademark, and per-channel maintainer approval**: Confirm MIT compatibility
   ([LICENSE](../LICENSE)), pass `CG-1` through `CG-7` plus an independent security review
   of client-side code, and obtain explicit maintainer sign-off for each marketplace
   submission individually (`CD-10`).

---

## 12. Architectural Gaps, Roadmap, and Sequencing

### 12.1 Architectural Gaps Identified in Code Review

| ID | Gap | Codebase Location | Risk if Unaddressed | Resolution |
| --- | --- | --- | --- | --- |
| **AG-1** | **Competing client and account models** | `src/omnilink/core/store.py`, `src/omnilink/identities.py`, `src/omnilink/management.py` (`GET /clients` vs. `oauth_clients` vs. migration 11 tables) | Adding a standalone connector accounts table would create a third conflicting source of truth alongside `principals` and identity records. | Anchor connectors on `principals` + `provider_accounts`, `client_registrations`, `identity_associations` (`CD-1`); keep `connector_instances` strictly to connector metadata/state. |
| **AG-2** | **`--oauth-principal-hint` assumes 1:1 host-to-principal** | `src/omnilink/oauth.py` (`OAuthSettings.principal_hint`) | Multiple accounts on one provider share the same redirect host, making host-only preselection ambiguous and error-prone. | Group post-login consent picker by `provider_account` + `principal_id`; require explicit account selection when >1 active principal matches a host (`CD-5`). |
| **AG-3** | **Redirect URI restrictions for desktop and IDE connectors** | `src/omnilink/oauth.py` (`check_redirect`), [docs/oauth.md](oauth.md) | `check_redirect()` permits only `https://` allowlisted hosts/URIs or `http://` on loopback (RFC 8252); custom URI schemes (`vscode://`, etc.) are refused. | Retain strict HTTPS + loopback RFC 8252 redirects (`CD-3`); official desktop/IDE connectors use loopback callbacks. |
| **AG-4** | **Static bearer tokens always minted for new principals** | `src/omnilink/management.py` (`create_client`) | Creating a principal for an OAuth-only connector currently mints and hashes a static bearer token (`new_token()`), creating an unnecessary long-lived credential surface. | Add opt-in OAuth-only principal creation (`auth_mode: "oauth"`, storing `token_sha256 = NULL`) (`CD-2`). |
| **AG-5** | **Startup-only OAuth allowlist configuration** | `src/omnilink/cli.py`, `src/omnilink/oauth.py` (`--oauth-redirect-host`, `--oauth-redirect-uri`, `--oauth-client-metadata-host`) | Onboarding a new web connector whose callback was not passed at startup requires updating startup flags and restarting the gateway. | Keep explicit operator startup allowlisting initially (`CD-4`, never auto-open from manifests) and surface exact missing flag guidance in diagnostics. |
| **AG-6** | **Global DCR client cap and untrusted client names** | `src/omnilink/core/oauth.py` (`MAX_CLIENTS = 100`), `management.py` (`clients`) | Unauthenticated DCR registrations share a flat 100-client cap and supply untrusted self-reported `client_name` text, insufficient to attest connector provenance. | Pair connector instances with `client_registrations` attestation (SHA-256 evidence), prefer Client ID Metadata Documents where supported, and evaluate DCR pruning for retired connector clients. |
| **AG-7** | **"Plugin" terminology collision** | `src/omnilink/plugins.py` vs. external assistant plugin ecosystems | Users or operators could conflate gateway-side sandboxed guardrail plugins with client-side assistant connectors. | Standardize on **Guardrail Plugins** (gateway-side) vs. **Connectors** (client-side) across API, Admin UI, and docs. |
| **AG-8** | **Audit detail key allowlist extension** | `src/omnilink/core/audit.py` (`ALLOWED_DETAIL_KEYS`) | `AuditLog._detail()` rejects any unlisted detail key (fail-closed). New `connector.*` audit events cannot log connector metadata without an explicit schema update. | Add minimal bounded scalar keys (`connector_id`, `connector_version`, `connector_instance`, `provider`, `provider_account`) preserving the no-payload, no-secret invariant. |
| **AG-9** | **Client-specific tool compatibility shaping boundaries** | `src/omnilink/optimize.py` (`PROFILES = ("full", "compact", "search")`) | Some platforms enforce strict schema dialects or tool limits beyond `compact`, yet naive schema rewriting could weaken validation or break authorization invariants. | Default to `search`/`compact`; allow strictly bounded, opt-in presentation-only adjustments only when `CG-7` proves it necessary, keeping core full-schema validation and `Evaluator.visible` untouched (`CD-7`). |
| **AG-10** | **Interactive connector skills vs. confined agent profiles** | `connectors/skills/` vs. isolated CLI homes | Host-installed connector skills could leak ambient instructions into confined automated agent profiles if placed in global CLI homes. | Scope connector skill installation explicitly to interactive profiles and keep confined automated profiles free of host-level instruction files. |
| **AG-11** | **Public monorepo layout, wheel purity, and release isolation** | `pyproject.toml`, `.github/workflows/ci.yml` | Putting connector packages under `src/omnilink/` would bloat the core Python wheel; building public releases outside `OmniLink-ACP` could expose downstream files via `sdist`. | Keep official packages in `OmniLink-ACP/connectors/packages/` (excluded from core wheel), restrict public release builds exclusively to `OmniLink-ACP` (`github.repository` guard), and enforce automated leak checks in `CG-1b` (`CD-6`). |
| **AG-12** | **Crash-safe, fenced, concurrency-safe retirement cleanup** | `src/omnilink/principal_credentials.py` (`revoke`), `src/omnilink/contextbridge.py` (`revoke_everywhere`, `pair_lock`, `lock`, `revoke`), `src/omnilink/secrets_api.py` (`_admitted`), `src/omnilink/runtime.py` (`job`, `request_sweep`), `src/omnilink/core/lock.py` (`InstanceLock`), `src/omnilink/core/store.py` (`EXACT`, `vault_held_final`) | Filesystem unlinks (`0600` files) and upstream RFC 7009 revocations cannot roll back with SQLite; an expired worker could modify state or unlink files after another worker acquires its lease; local commit failure after upstream `200 OK` or concurrent `/retire`, `/retire/reconcile`, startup reconciliation, or `/delegations/{id}/check` can race; Vault access, unused `oauth_codes`, or active tasks can outlive retirement. | Run retirement inside `Runtime.job(...)` (and `InstanceLock` for offline CLI) with zero disk/network I/O in SQLite transactions; enqueue unique `connector_retirement_tasks` (`INSERT OR IGNORE`) with monotonic `lease_epoch` + `lease_token` + full-span per-task lock in a single shared `RetirementReconciler` + pre-I/O lease fence check; acquire `Delegations.pair_lock` + `lock` before RFC 7009; defer delegation file unlink until RFC 7009 finishes or is operator-acknowledged; purge unused `oauth_codes`, suspend/revoke Vault access & close `vault_held`, trigger `runtime.request_sweep()`, register triggers in `Store.EXACT`, and qualify via `CG-6a` and `CG-6b` ([Section 5.6](#56-retirement-and-uninstall-workflow)). |
| **AG-13** | **Accidental shared-principal or parent-account teardown** | `src/omnilink/core/store.py` (`principals`, `oauth_grants`, `identity_associations_current`, `provider_accounts_guard_active_assoc`), `src/omnilink/management.py` (`clients`) | Retiring one connector attached to a shared legacy principal could disable unrelated clients or wipe shared delegations/Vault access/static tokens; ambiguous legacy `oauth_grants` cannot be safely attributed via untrusted `client_name`; retiring a `provider_account` while sibling connectors remain active aborts on `provider_accounts_guard_active_assoc`. | Enforce unconditional `UNIQUE(principal_id) WHERE state != 'retired'`; tag `principal_ownership` (`dedicated` vs. `shared_legacy`); classify legacy grants as conclusively `bound` (`connector_instance_grants`) vs. `unattributed` (never auto-revoked); under `shared_legacy`, preserve principal, static token, unattributed grants, delegations, Vault access, identity association, and `provider_account`; guard opt-in `provider_account` retirement by zero remaining active sibling associations; qualify via `CG-4` and `CG-4b` ([Section 5.6](#56-retirement-and-uninstall-workflow)). |
| **AG-14** | **File-mode configuration ownership, restart safety & authorization races** | `src/omnilink/management.py` (`_add_change`, HTTP `409`), `src/omnilink/config_sync.py` (`sync_file`, `_admit_principals`, `_create_grants`), `src/omnilink/core/policy.py`, `src/omnilink/front.py` (`credential_current`), `src/omnilink/core/dispatch.py` (`confirm`), `src/omnilink/core/oauth.py`, `src/omnilink/secrets_api.py` (`_admitted`) | In `file` mode, `sync_file` restores `principals.enabled = 1`, `token_sha256`, and file grants on reload/restart; requests admitted immediately before retirement could race toward upstream/Vault execution unless revalidated at the send boundary. | Never mutate file-owned `principals` in `file` mode; enforce a unified fail-closed dedicated connector gate in `credential_current` (all four front ends + `vault_tools.py` at `Dispatcher.confirm`), `_active_principal`, `_principal_active`, and `secrets_api._admitted`; re-authorize streams at next event and sweep A2A tasks; persist `retiring_pending_file_removal` until JSON config cleanup or registry migration completes; qualify via `CG-6` and `CG-6c` ([Section 5.6](#56-retirement-and-uninstall-workflow)). |

### 12.2 Roadmap, Prerequisites, and Milestone Sequence

**Release & Integration Gates:**

1. **Design Freeze & Decision Sign-Off**: **Met (2026-12-27)** — `CD-1` through `CD-9`
   approved, `CD-10` deferred, and design baseline frozen under the strict sequential
   qualification policy.
2. **Parallel Development Rule (Revised Hold)**: **Phase C0 implementation** may proceed on
   an **isolated development branch** in public `OmniLink-ACP` without modifying `main`,
   deploying to production, or introducing dependencies into `v0.1.2`.
3. **Integration Gate (`v0.1.2` Release & Downstream Import)**: **Pending** — no connector
   branch may be merged to `main` or deployed until `v0.1.2` completes qualification, is
   publicly tagged and released on `OmniLink-ACP`, is imported downstream, and the
   connector branch is rebased (including SQLite migration numbering) and fully requalified
   against the released `v0.1.2` baseline.

| Phase | Scope (Public `OmniLink-ACP`) | Status & Dependencies |
| --- | --- | --- |
| **C0: Framework & Core Plumbing** | `connectors/spec/v1/manifest.schema.json`; SQLite `connector_instances` (with unconditional partial unique index and `principal_ownership`), `connector_instance_grants`, and fenced `connector_retirement_tasks` migration aligned with migration 11 and `Store.EXACT`; shared `RetirementReconciler` + startup reconciliation runner; unified fail-closed dedicated connector gate; `core/audit.py` allowlist additions; optional OAuth-only principal creation (`AG-4`); multi-account consent UX (`AG-2`) | **Authorized on isolated dev branch** (merge held until post-`v0.1.2` rebase & requalification); `CD-1`, `CD-2`, `CD-3`, `CD-5` approved |
| **C1: Control Plane & Admin UI** | `/api/v1/connectors/*` management routes (`/retire/preview`, `/retire`, `/retire/reconcile`, shared-legacy attribution plan, file-mode ownership enforcement); Admin Dashboard `Connectors` view (catalog, staged setup wizard, six-layer diagnostics, fenced crash-safe retirement workflow); Playwright browser tests | Follows C0; `CD-4` approved; integration held until post-`v0.1.2` |
| **C2: Local CLI & Wave 1 Connectors** | `omnilink-connect` local installer/doctor/uninstall CLI; generic public skills; Wave 1 official packages in priority order: **1. Generic MCP**, **2. ChatGPT**, **3. Google Antigravity**, **4. Claude** (Web/Desktop/Code); Qualification Gates `CG-1` through `CG-7` including explicit security tests `CG-1b`, `CG-4b`, `CG-6a`, `CG-6b`, and `CG-6c` | Follows C1; `CD-6`, `CD-7`, `CD-8`, `CD-9` approved |
| **C3: Wave 2 Connectors & Marketplace Prep** | Wave 2 official packages in priority order: **5. Codex CLI**, **6. Gemini CLI/Web**, **7. Grok**, **8. Perplexity**, **9. GitHub Copilot**; reproducible signed release pipeline (exclusively in `OmniLink-ACP`); optional per-vendor marketplace submissions | Follows C2; `CD-10` deferred (separate maintainer approval per channel) |

---

## 13. Approved Design Decisions

On **2026-12-27**, the maintainer formally approved `CD-1` through `CD-9`, formally
deferred `CD-10`, and froze this design baseline (following design-level acceptance of
`CG-1b`, `CG-4b`, `CG-6a`, `CG-6b`, and `CG-6c`). Strict sequential qualification applies
to every implementation milestone: any partial pass or failure requires remediation and
full gate retesting before advancing.

| ID | Decision Topic | Recorded Direction | Decision (2026-12-27) | Impact |
| --- | --- | --- | --- | --- |
| **CD-1** | **Backing identity model for multi-account connectors** | Reuse schema migration 11 tables (`provider_accounts`, `client_registrations`, `identity_associations`) for connector multi-account and provenance records. | **Approved** | Prevents duplicate account/client tables (`AG-1`). |
| **CD-2** | **OAuth-only principals without static bearer tokens** | Allow `POST /api/v1/clients` and connector staging to create principals with `token_sha256 = NULL` when `auth_mode` is OAuth-only (static token still creatable explicitly via rotate/enable if needed). | **Approved** | Eliminates unused long-lived bearer credentials (`AG-4`). |
| **CD-3** | **Desktop/IDE OAuth redirect URI policy** | Retain strict `https://` allowlisted hosts/URIs + loopback `http://` (RFC 8252) only; official desktop/IDE connectors use loopback callbacks (no custom URI schemes). | **Approved** | Preserves current OAuth redirect security invariants (`AG-3`). |
| **CD-4** | **Managing OAuth allowlist flags for web connectors** | Keep `--oauth-redirect-host`, `--oauth-redirect-uri`, and `--oauth-client-metadata-host` as startup/deployment configuration initially (Connectors UI surfaces exact missing flag guidance). | **Approved** | Keeps listener security boundaries static at startup (`AG-5`). |
| **CD-5** | **Multi-account OAuth consent UX** | Group post-login principal picker by `provider_account` + `principal_id` and require explicit account selection whenever multiple principals share a redirect host. | **Approved** | Prevents cross-account mis-binding without weakening two-step sign-in privacy (`AG-2`). |
| **CD-6** | **Public monorepo layout and downstream separation** | Host official connector framework, schemas, CLI, and independently versioned packages under `OmniLink-ACP/connectors/`; keep operator overlays, account mappings, and private skills outside the public repository. | **Approved** | Avoids downstream merge conflicts and keeps core wheel clean (`AG-11`). |
| **CD-7** | **Client-specific tool compatibility shaping** | Default to existing `compact` / `search` profiles (`optimize.py`); allow strictly bounded, opt-in presentation-only schema adjustments per connector only when `CG-7` proves it necessary, keeping core full-schema validation unchanged. | **Approved** | Preserves evaluator and full-schema validation invariants (`AG-9`). |
| **CD-8** | **Clean-room Claude connector implementation** | Clean-room author the generic Claude Web / Desktop / Claude Code connectors in public `OmniLink-ACP/connectors/` with zero private history, hostnames, device names, or credentials copied; retain any operator-specific overlays outside the public repo. | **Approved** | Enforces strict public/private hygiene ([AGENTS.md](../AGENTS.md)). |
| **CD-9** | **Wave 1 & Wave 2 rollout priority** | Approved rollout order: Wave 1 = **1. Generic MCP**, **2. ChatGPT**, **3. Google Antigravity**, **4. Claude** (Web/Desktop/Code); Wave 2 = **5. Codex CLI**, **6. Gemini CLI/Web**, **7. Grok**, **8. Perplexity**, **9. GitHub Copilot**. | **Approved** | Proves provider independence first while prioritizing high-impact platforms. |
| **CD-10** | **External marketplace distribution authorization** | Defer marketplace submissions until Wave 1 passes `CG-1` through `CG-7`; require separate explicit maintainer approval, publisher identity, and release signing key custody per vendor store. | **Deferred** | Avoids premature vendor lock-in and ensures supply-chain readiness. |
