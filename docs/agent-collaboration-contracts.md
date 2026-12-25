# Agent collaboration contracts, version 1

Status: **proposed [P]** in work package **M1-A** of AC-M1 (the
specification, section 7). These contracts become binding
only after review and the owner's merge. Nothing in OmniLink, QuorumGit or ContextBridge
uses them yet. Each later work package that adopts one adds that use behind its own
feature flag.

The contracts are JSON Schema 2020-12 documents shipped in the `omnilink` package:

| Contract | Schema | What it covers |
| --- | --- | --- |
| Envelope | [`envelope.schema.json`](../src/omnilink/contracts/v1/envelope.schema.json) | Every request between the three projects |
| Error | [`error.schema.json`](../src/omnilink/contracts/v1/error.schema.json) | Every refusal or failure, with a closed taxonomy |
| Audit correlation | [`audit-correlation.schema.json`](../src/omnilink/contracts/v1/audit-correlation.schema.json) | The metadata that lets each project's own audit log be correlated with the others |
| Usage observation | [`usage-observation.schema.json`](../src/omnilink/contracts/v1/usage-observation.schema.json) | Quota observations and token telemetry, kept separate |

`omnilink.contracts` loads them and reports every violation (`validate`, `problems`).
Valid and invalid fixtures for each contract are in `tests/fixtures/contracts/v1/`, and
`tests/test_contracts.py` runs them (gate G1).

## Rules common to all contracts

- **Versioned and fail closed.** Every document carries `schema_version`, `"1.0"` here.
  A reader refuses any version it does not know, newer minor versions included, with
  `unsupported_version`. It never guesses what an unknown field means (SR-6). A new
  version is a new schema with its own `$id` (`urn:omnilink:contracts:v1:<name>`), and
  readers are updated before writers start sending it.
- **Closed objects.** No object accepts fields outside its contract. That stops an
  authority claim riding along in a request, or a payload being smuggled into an audit
  record. The envelope's `payload` is the only open object: its schema is chosen by
  `kind`, in the work package that defines that kind. The error's `details` holds bounded
  scalars only (single-line strings up to 200 characters without ASCII/Unicode control
  characters or Unicode line/paragraph separators, signed integers in
  `[-(2^63 - 1), 2^63 - 1]` matching `core/audit.py`, booleans, or null); human-readable
  `message` strings enforce the same control-character and line-separator exclusion.
- **Opaque IDs.** Request, correlation, idempotency, event and record IDs are opaque
  tokens (`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}` with no trailing newline or control
  characters). They are immutable, never reused and carry no meaning (spec section 2,
  Identity). Principal IDs keep OmniLink's existing rule. Consumers must not treat opaque
  IDs as filesystem path segments without their own path validation.
- **Time** is UTC in RFC 3339 form with a `Z` suffix (`format: date-time` plus the UTC
  `Z` pattern restricted to hours `00`–`23`, minutes `00`–`59`, seconds `00`–`59`). A local
  offset, impossible calendar date (such as February 30), out-of-range clock value
  (including `24:00:00Z` and leap second `:60`), or trailing newline is refused, so two
  projects never compare invalid or mismatched times. Because JSON Schema 2020-12 treats
  `format` as annotation-only by default, `omnilink.contracts` enables an explicit
  Gregorian RFC 3339 `date-time` format checker independent of interpreter `fromisoformat`
  quirks, and external consumers must enforce equivalent date-time validation.
- **No secrets.** No contract has a field for tokens, credentials, prompts, arguments or
  results. Error messages and details are for people and are bounded.

## Envelope

| Field | Meaning |
| --- | --- |
| `request_id` | Unique to this request |
| `correlation_id` | Shared by every request, in every project, that belongs to one logical operation (one assignment, one room turn) |
| `idempotency_key` | Required when `effect` is `mutating` or `privileged`. A repeat with the same key and the same payload returns the first outcome; a repeat with a different payload is refused with `idempotency_conflict` |
| `effect` | `read`, `mutating` or `privileged`. Only verified side-effect-free reads may omit an idempotency key (spec section 2, Grants) |
| `issuer` | The project and principal that sent the request. This is a claim the receiver authenticates; it is not authentication |
| `epoch` | The fencing epoch the issuer holds. A receiver that has seen a higher epoch for the same resource refuses the request with `stale_epoch`. Where the epoch comes from is owner decision OD-3 |
| `revision` | The revision of the record or policy the request was decided against. A mismatch is refused with `stale_revision`, never silently rebased |
| `kind`, `payload` | What the request asks for, and its arguments |

**The envelope carries no authority.** Authority comes from the receiver's own
authentication and policy decision (SR-3, SR-6). A well-formed envelope is only a request.

## Error taxonomy

Each code fixes its category and its retry rule; the schema refuses any other combination.
A receiver acts on `retry`, never on `message`.

Retry rules:

- `never`: do not send the same request again. Change it, or stop.
- `after_change`: retry only after the named condition changes, through a fresh decision.
  Examples: re-read the record, re-acquire the fence, wait for non-expired quota evidence,
  or requalify the adapter.
- `after_backoff`: a transient loss of availability. Retry with backoff.
- `after_reconciliation`: the effect may or may not have happened. Never retry
  automatically. Reconcile the effect first (spec section 2, Failure; SR-6).

| Code | Category | Retry | When |
| --- | --- | --- | --- |
| `unauthenticated` | `authority` | `never` | The caller's identity could not be established |
| `denied` | `authority` | `never` | Policy refuses the request |
| `replay_detected` | `authority` | `never` | A single-use grant or request was presented again |
| `authority_compromised` | `authority` | `never` | Evidence that a credential, grant or identity is no longer trustworthy |
| `invalid_request` | `request` | `never` | The request does not satisfy its contract |
| `unsupported_version` | `request` | `never` | The reader does not know the `schema_version` |
| `not_found` | `request` | `never` | The named record does not exist |
| `idempotency_conflict` | `request` | `never` | The idempotency key was already used with a different payload |
| `stale_revision` | `concurrency` | `after_change` | The record or policy changed since the request was decided |
| `stale_epoch` | `concurrency` | `after_change` | A newer fencing epoch exists for the resource |
| `stale_fence` | `concurrency` | `after_change` | The lease or execution fence is no longer held by the caller (distinct from `stale_epoch`, spec R-04 / FS-2) |
| `session_lost` | `concurrency` | `after_change` | The resumed native adapter session no longer exists; start a fresh session before retrying |
| `ineligible` | `eligibility` | `after_change` | The seat, adapter or client is not qualified (SR-1.5) |
| `instruction_leak` | `eligibility` | `never` | Out-of-room instructions or isolation violation detected; reply discarded, do not retry as is (spec R-02) |
| `quota_exhausted` | `capacity` | `after_change` | The account is held on an exhausted quota until new, non-expired evidence clears it |
| `rate_limited` | `capacity` | `after_backoff` | A short-term rate limit |
| `unavailable` | `availability` | `after_backoff` | A dependency is down. Availability loss, not authority loss |
| `audit_unavailable` | `availability` | `after_change` | The audit or replay store failed. All dispatch is denied until it recovers |
| `invocation_failed` | `availability` | `after_backoff` | Adapter invocation failed with verified no external effect (pre-dispatch or read-only); uncertain effects must use `outcome_uncertain` |
| `adapter_timeout` | `availability` | `after_backoff` | Adapter invocation timed out with verified no external effect (pre-dispatch or read-only); post-dispatch mutating timeouts must use `outcome_uncertain` |
| `outcome_uncertain` | `outcome` | `after_reconciliation` | The effect may have happened |
| `internal` | `internal` | `never` | An unexpected fault in the receiver |

### Cross-project failure mapping

Pre-dispatch and verified-no-effect adapter failures stay distinct from post-dispatch
uncertain effects (spec R-04, R-06, FS-2):

| Project / runtime condition | Canonical code | Category / retry | Notes |
| --- | --- | --- | --- |
| QuorumGit `InstructionLeak` (R-02) | `instruction_leak` | `eligibility` / `never` | Reply discarded; never retry tainted turn |
| QuorumGit `SessionLost` | `session_lost` | `concurrency` / `after_change` | Establish a fresh session before retrying |
| QuorumGit `InvocationFailed` (quota / usage limit) | `quota_exhausted` | `capacity` / `after_change` | Hold account until unexpired available evidence clears it |
| QuorumGit `InvocationFailed` (pre-dispatch or read-only) | `invocation_failed` | `availability` / `after_backoff` | Only when no external effect could have occurred |
| QuorumGit `InvocationFailed` (mutating, effect uncertain) | `outcome_uncertain` | `outcome` / `after_reconciliation` | Reconcile effect before any retry (R-06) |
| QuorumGit `AdapterTimeout` (pre-dispatch or read-only) | `adapter_timeout` | `availability` / `after_backoff` | Process group killed; no external effect possible |
| QuorumGit `AdapterTimeout` (mutating / post-dispatch) | `outcome_uncertain` | `outcome` / `after_reconciliation` | Effect may have happened; reconcile first (R-06) |
| Stale lease or execution fence (R-04, FS-2) | `stale_fence` | `concurrency` / `after_change` | Re-acquire fence through a fresh decision |
| Stale fencing epoch (R-04) | `stale_epoch` | `concurrency` / `after_change` | Refresh epoch from authority |
| Replayed grant or single-use request (R-04) | `replay_detected` | `authority` / `never` | Never retry |
| Audit or replay store failure (R-09, B-5) | `audit_unavailable` | `availability` / `after_change` | All dispatch denied until store recovers |
| Post-dispatch crash / `OUTCOME_UNKNOWN` (R-06, FS-2) | `outcome_uncertain` | `outcome` / `after_reconciliation` | Reconcile effect; never blind-retry |

**Alert 1 as an example.** QuorumGit alert 1 was the provider's weekly limit, reported
only as "exited 1". Under this contract it is `quota_exhausted`, retried `after_change`,
not a crash.

## Audit correlation

Each project keeps its own audit log; the logs are never merged (boundary B-5). Each
event carries `project`, `event_id` (its ID in its own log), `at`, `kind` and
`correlation_id`. Where known, it also carries `request_id`, `principal_id`, `outcome`,
`epoch`, `revision` and opaque `refs`: work package, room, assignment, grant, task,
device, and artifact digest. Given a correlation ID, each project answers from its own
log.

Mapping onto OmniLink's existing audit log (`core/audit.py`), which M1-A does not change:

| Contract field | OmniLink `audit_events` today |
| --- | --- |
| `event_id` | `id` |
| `at` | `at` (ISO 8601 UTC; written with `+00:00` today, so it must be normalized to `Z` when exported) |
| `kind`, `principal_id`, `outcome` | Columns of the same names |
| `revision` | `policy_revision` |
| `request_id` | `detail.request_id` |
| `correlation_id` | `detail.correlation` (an allowed detail key) |
| `refs.grant_id`, `refs.task_id` | `grant_id` column, `detail.task_id` |
| `epoch`, other `refs` | Not recorded yet; added by the work package that introduces them |

## Usage observation

These rules carry the rooms' usage decisions (spec section 2, Usage):

- **Quota and tokens are separate kinds.** A `quota` observation says whether an account
  can be used. A `tokens` observation is telemetry. Neither is derived from the other,
  and one observation never carries both.
- **Every value is labelled** `observed`, `estimated` or `unavailable`. An unknown value is
  `unavailable` with a null value, never a guess. Token counts are bounded non-negative
  integers (`0` to `2^63 - 1`); quota quantities are finite bounded non-negative numbers
  (`0` to `2^63 - 1`, permitting fractional credit or percentage readings and rejecting
  non-finite IEEE floats such as `NaN` and `Infinity`). A `null` CLI
  version means unknown; the field is never left out.
- **Quota evidence always expires** (`expires_at` is required). Expired evidence never
  clears an exhaustion hold: an account held as `exhausted` stays held until a newer,
  unexpired observation shows it `available`.
- **Counter semantics and aggregation.** A token counter declares `semantics` as
  `cumulative`, `delta`, `gauge`, or `unknown`, and declares its `scope` (`turn`,
  `session`, or `account`). `semantics_verified` says whether a probe (M1-C) confirmed the
  declaration; `unknown` semantics can never be verified. `gauge` is an M1-A contract
  extension beyond the spec's `cumulative`/`delta`/`unknown` set for point-in-time
  instantaneous readings (for example, current context-window occupancy).
  - **Delta counters** may be summed only when `semantics_verified` is `true`.
  - **Cumulative counters** may be differenced only when `semantics_verified` is `true`,
    within one unambiguous `scope` identity, and with a complete reset history where
    `reset_detected` is `false` across the interval.
  - **Unverified, `unknown`, `gauge`, reset-interrupted, or ambiguous counters** may be
    recorded and displayed per observation, but must **never** be summed or differenced
    into derived totals; any derived aggregate over them must be reported as `unavailable`
    (spec section 2, Usage; R-15).

The first valid fixture is alert 1 itself, read from Claude Code's session record: the
weekly window `exhausted`, used and limit `unavailable`, with the reset time the provider
reported.

## Open items

- The epoch's source and scope (OD-3) decide how `stale_epoch` is computed. The field is
  fixed here; its issuer is not.
- Payload schemas for each `kind` belong to the work packages that introduce them (M1-B
  records, M2 grants and dispatch).
- Whether QuorumGit and ContextBridge adopt these schemas is decided in their own
  repositories (boundary B-6). They can import the JSON documents without depending on
  OmniLink's code.
