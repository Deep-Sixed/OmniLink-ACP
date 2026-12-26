# Mission profiles and mirror permissions

Status: implemented (schema 16, `src/omnilink/core/profiles.py`, the management API in
registry mode, the dashboard, `omnilink-admin delegate --profile`). A database migrated to
schema 16 holds no profile, assignment or restriction until an administrator makes one:
every existing principal keeps exactly the permissions it has.

## What it adds

| Concept | Meaning |
| --- | --- |
| Mission profile | A reusable, administrator-defined set of permissions: the upstream access, capabilities and A2A agents it allows, the targets it explicitly denies, device limits for ContextBridge upstreams, and ContextBridge scope templates. Named, versioned, duplicable, retirable. |
| Profile version | The profile's content at one point. Immutable (the database refuses updates, deletes and replacements); editing adds a version. |
| Assignment | One principal holding one profile, at the version approved for it, optionally narrowed for that principal alone. A principal may hold several profiles. |
| Individual restrictions | Explicit denies and device limits for one principal, over everything it holds: its own grants, its groups' and its profiles'. |
| Plan | What a change does to every principal it affects, computed before it commits: additions, restrictions, conflicts, stale entries, effective permissions, and a review token. |
| Mirror | Copying one principal's selected active permissions to another, planned and applied like any change. |

## How it keeps the invariants

**One evaluator.** A principal's profile permissions and restrictions reach the evaluator
(`policy._grants`) in the shape of grant rows. Discovery and invocation, on every front end,
remain one decision (invariant 3); the cache stays keyed by the policy revision, which every
profile change moves (so a revocation applies on the next request, and the revocation sweep
reaches running tasks and streams).

**Bound to reviewed authority (invariant 1).** Every allow in a profile carries the authority
an administrator reviewed: upstream ID and revision, and for a capability its revision and
activation (`/capabilities`), for an agent its catalogue revision (`/agents`). A profile is
refused unless every allow names the authority current at that moment, exactly like
`POST /grants`. The evaluator checks the authority on every decision, so a changed, removed
(even if it returns identically) or replaced capability is **stale** in every profile that
names it and gives nothing until a new version binds the new authority and the assignment is
approved again. A capability is never added to a profile automatically.

**Deny precedence (invariant 2).** Profile denies and individual denies are explicit denies.
They beat every allow, whatever its source: a principal's own grants, its groups' or another
profile's. Groups and profiles never escalate.

**Restrictions at once, additions after review.** What an assignment gives is computed from
the version approved for it and every later one, up to the profile's current version:

| Part | Effect |
| --- | --- |
| Allows | Only those in all of these versions, with the same target and authority; scopes are the intersection |
| Denies | Those of any of them |
| Device limits | The intersection of all of theirs (and of the assignment's own) |

So editing a profile can only take away from the principals already assigned it, and does
so at once. What a new version adds reaches each of them only when its assignment is approved
for that version (`upgrade`), which is an expansion and needs review. An older version can
never give more than the current one. Undoing a restriction works the same way: if version 2
took a permission away by mistake and version 3 puts it back, the assigned principals get it
back when version 3 is approved for them. Every edit is also checked: an edit that would expand
any assigned principal is refused and rolled back (it cannot happen by construction; the check
guards the construction).

**Explicit authorization for every expansion.** Every assignment, restriction and mirror is
planned. The planner applies the change inside a transaction, compares each affected
principal's *authority* before and after (what it holds bound to current authority, its
denies and its device limits, not today's decisions), and rolls back. Applying recomputes the
plan inside the applying transaction:

- a plan that adds anything (an allow, a scope, a device, or lifts a deny or a device limit)
  commits only with the review token of an identical plan, and only for an administrator with
  the `approve` permission; if anything the plan depends on changed since it was previewed
  (a profile version, a catalogue, a grant), the token no longer matches and nothing commits;
- a plan that only restricts commits without a token, so revocation is never slowed by review.

Held authority counts even when it cannot be used today: an allow on a disabled upstream, or
for a disabled principal, becomes usable again without review, so granting it is an addition.
Through the management API an expansion is also refused while the data plane is not ready or
the catalogue it adds on is stale (its discovery failed), as grants and approvals are.

**Never around the upstream.** A profile is OmniLink's own authorization only. An upstream
that requires delegation still needs the principal's own ContextBridge delegation or
per-principal credential for its current revision, checked at send as before; a plan reports
`delegation: missing` for such a capability. Device limits only ever **narrow** the devices a
delegation lets the principal name (a call naming another device is refused before anything
is sent, `device_restricted`; a copy must be allowed both its devices; and the device and
copy-job listings show only the allowed ones);
ContextBridge's own grant and device policy still apply independently. Scope templates only
fill in the request for a delegation (`omnilink-admin delegate --profile`); ContextBridge's
owner still approves it, or not, in ContextBridge's own consent.

## Profiles

A definition, as sent to the API. The form `GET /profiles/{name}` returns is accepted too
(its read-only `current` marks are ignored), so a profile can be read, edited and sent back:

```json
{
  "description": "Research: read documents, summarize, read-only on the laptop",
  "allow": [
    {"capability": "mcp:docs/search", "authority": {"upstream_id": "…", "upstream_revision": 3,
                                                    "capability_revision": "…", "activation": 12}},
    {"capability": "a2a:helper", "authority": {"upstream_id": "…", "upstream_revision": 1,
                                               "capability_revision": "…", "activation": null}},
    {"capability": "mcp:cb/read_file", "authority": {…}, "scopes": []}
  ],
  "deny": ["mcp:docs/delete", "billing"],
  "devices": {"cb": ["laptop"]},
  "contextbridge": {"cb": {"scopes": ["computer:read"], "devices": ["laptop"]}}
}
```

- A capability or agent implies access to its upstream at the same upstream authority (as
  `POST /grants` grants both); `{"upstream": "<namespace>", "authority": {...}}` gives upstream
  access alone.
- `deny` takes namespaces, capability IDs and agent IDs (an agent is denied by its namespace).
- `devices` limits, per ContextBridge namespace, the devices a holder may name; `[]` permits none.
  A limit on a namespace that is not a registered ContextBridge upstream (a mistyped one, or one
  not registered yet) is kept but limits nothing until such an upstream has that name: creating,
  editing and reading the profile list it in `device_limits_not_applied`, and plans and
  permissions report the conflict `device_limit_not_applied`.
- A template's devices must be within the profile's own device limits.
- Bounds: 256 allows, 256 denies, 32 namespaces of devices, 64 devices, 32 scopes, a
  description of 500 characters without control characters.

Names follow the principal grammar (`[a-z][a-z0-9-]{0,63}`) and are never reused, retired
profiles' included. A retired profile is frozen: it cannot be edited, assigned or brought
back. Its allows stop applying at once for everyone assigned it; its denies and device limits
stay until each assignment is removed (removing them is an expansion, reviewed like any
other). Duplicating copies one version (of any profile, retired ones too) into a new
profile assigned to no one; allows that were stale stay stale in the copy.

## Changes: assignments and restrictions

`POST /api/v1/permissions/preview` and `POST /api/v1/permissions/apply` take a batch of at
most 64 changes, applied atomically (all or none):

| `op` | Fields | Effect |
| --- | --- | --- |
| `assign` | `profile`, `client`, `version` (default: current), `restrictions` | Create, or replace, the client's assignment of the profile |
| `upgrade` | `profile`, `client` | Approve the current version for an existing assignment, keeping its restrictions |
| `unassign` | `profile`, `client` | Remove the assignment |
| `restrict` | `client`, `restrictions` | Replace the client's individual restrictions (`{}` removes them) |

Assignment restrictions narrow one assignment for one client: `exclude` (namespaces,
capability or agent IDs), `namespaces` (an allowlist) and `devices`. An exclusion is not a
deny: the client's other sources still apply. Individual restrictions are `deny` (explicit
denies over everything) and `devices`.

A plan, per affected client:

```json
{"changes": [...], "expands": true, "review": "<32 hex>", "preview": true,
 "principals": {"bob": {
   "additions":    [{"change": "allow", "kind": "capability", "target": "mcp:docs/search",
                     "authority": {...}, "scopes": [], "sources": ["profile:research@2"]}],
   "restrictions": [{"change": "deny", "kind": "capability", "target": "mcp:docs/delete",
                     "sources": ["restrictions"]}],
   "conflicts":    [{"conflict": "explicit_deny", "kind": "capability", "target": "mcp:docs/fetch",
                     "allowed_by": ["profile:research@2"], "denied_by": ["profile:locked@1"]}],
   "stale":        [{"kind": "capability", "target": "mcp:docs/old", "source": "profile:research@2",
                     "authority": {...}}],
   "effective":    {"capabilities": [{"capability": "mcp:docs/search", "allowed": true,
                                      "reason": "allowed", "delegation": "not_required"}],
                    "denied": [...], "devices": {"cb": ["laptop"]}}}}}
```

Addition kinds: `allow`, `scopes`, `deny_removed`, `devices` (a device added or a limit
removed). Restriction kinds: `allow_removed`, `scopes_removed`, `deny`, `devices`. Conflict
kinds: `explicit_deny` (deny wins), `device_limits_differ`, `no_device_permitted`,
`device_limit_not_applied` (no ContextBridge upstream has that name). Sources:
`direct`, `group:<id>`, `profile:<name>@<approved version>`, `restrictions`. `effective` is
informational and not part of the review (it depends on state a plan does not change, such as
an upstream being enabled).

## Mirror permissions

`POST /api/v1/mirror/preview` and `POST /api/v1/mirror`:

```json
{"source": "alice", "target": "bob", "grants": true, "profiles": true, "restrictions": false,
 "namespaces": ["docs"], "capabilities": null, "review": "<from the preview>"}
```

- **Grants:** the source's own active allows that are still bound to current authority.
  `capabilities` selects capability or agent IDs (with the upstream access they need);
  `namespaces` filters by upstream namespace.
- **Profiles:** the source's assignments of active profiles, at the version approved for the
  source and with its restrictions; with `namespaces`, the copy is limited to them.
- **Restrictions** (only when asked): the source's explicit denies and device limits, added to
  the target's own (denies united, device limits intersected).

Mirroring is additive and never overrides the target: nothing the target holds is removed,
and what the target explicitly denies is skipped. The plan lists what is mirrored and what is
skipped, with a reason: `not_current` (the source's grant is bound to authority that changed),
`denied_for_target`, `suspended_for_target` (review it through `/pending`), `not_held_by_source`,
`profile_retired`, `assigned_differently_to_target`. It also carries the target's additions,
restrictions and conflicts, and a review token; a mirror that expands the target commits only
with it.

**Never duplicated:** credentials (per-principal upstream credentials), OAuth clients, grants and
tokens, ContextBridge delegations and their token files, and identities (principals, their
token hashes, administrators, and the agent identity records and associations), nor anything of Vault's: backend identities and
their files, grants, limits, held or approved operations, the name map and the kill switch. A mirrored capability that needs a delegation stays unusable for
the target (`delegation: missing`) until the target links its own through ContextBridge's
consent or is given its own credential. Mirrored rows are the target's own: a later change to
the source never reaches the target, and the reverse.

## Vault access is separate

OmniLink Vault decides who may read or write secrets from its own grants, not from OmniLink's
evaluator. So a profile, a deny or an individual restriction **does not limit a client's access to
secrets**, and removing them all does not give any. End or suspend that access on the dashboard's
Vault Access page or with `omnilink-admin`. The Permissions view says the same.

## Management API

| Method and path | Permission | |
| --- | --- | --- |
| `GET /profiles` | read | Names, states, current versions, descriptions, assignment counts |
| `GET /profiles/{name}` | read | Current definition (each allow marked `current` or not), versions, assignments |
| `GET /profiles/{name}/versions/{version}` | read | One version |
| `POST /profiles/{name}/preview` | read | What a new version would take away from each assigned client |
| `GET /clients/{client}/permissions` | read | Everything the client holds, with sources, conflicts, stale entries, effective permissions |
| `GET /clients/{client}/delegation-template?namespace=&profile=` | read | The ContextBridge request its profiles suggest |
| `POST /permissions/preview`, `POST /mirror/preview` | read | Plans; nothing is written |
| `POST /profiles` | write | Create (version 1) |
| `PUT /profiles/{name}` | write | A new version; `expected_version` refuses a lost update |
| `POST /profiles/{name}/duplicate` | write | `{"name", "version"}` |
| `POST /profiles/{name}/retire` | revoke | Retire for good |
| `POST /permissions/apply` | approve | Apply a batch; `review` for an expansion |
| `POST /mirror` | approve | Mirror; `review` for an expansion |

Changes are made in registry mode only (in file mode the file owns the configuration). Each is
authorized again inside its transaction, audited with `admin.change`, followed by a revocation
sweep, and released only after the release check, like every other change. Bodies are strict;
error messages are fixed text that never echo a request value.

## Dashboard

The dashboard is a client of the API above and has no other path.

- **Missions → Mission profiles** lists profiles. Opening one shows its allows (each marked
  current or stale), denies, device limits, templates, assignments (with the version each is
  approved at, and their restrictions) and versions.
- **Changes there** (registry mode, each needing the permission the API checks): create a profile
  from the reviewable capabilities, with, for each registered ContextBridge upstream, an optional
  device limit and delegation template; assign it to a client, with optional restrictions; approve an
  assignment for the current version; unassign; edit the definition as JSON (its impact is
  previewed before the new version is saved); duplicate; retire.
- **Clients → Permissions** shows what a client holds and where each permission comes from,
  its explicit denies, device limits, conflicts, stale entries and what it can call. Holders of
  `approve` can edit the client's own restrictions and mirror its permissions to another client.
- **Every assignment, restriction and mirror opens the plan first**: what it gives, what it takes
  away, its conflicts and stale entries, and what each client could call afterwards. Applying
  sends the plan's review token; a plan that only restricts is applied without one.
- **Viewers** see profiles and permissions with no change control, and send no preview.

## Audit

In the transaction that makes the change, metadata only (a profile's description and
definitions are never audited): `profile.created`, `profile.versioned`, `profile.duplicated`,
`profile.retired`, `profile.assigned`, `profile.unassigned` (reason `administrator` or
`replaced`), `principal.restricted`, `permissions.applied` (its review token, the number of
changes and whether it expanded anything), `mirror.applied` (source and target), plus the
`grant.created` of mirrored grants and every API change's `admin.change`. The audit export
validates the new fields: profile names and the mirror source must name what the registry
holds, versions are integers, assignment IDs and review tokens hex.

## Schema 16

`mission_profiles` (unique names; retirement final; never deleted), `mission_profile_versions`
(immutable: no update, delete or replace), `mission_profile_assignments` (one active per
profile and principal; revocation final; a foreign key to the approved version) and
`principal_restrictions`. The security-critical triggers and unique indexes are checked against
their exact definitions on every open, as the existing ones are. Opening an older database
migrates it after the usual verified pre-migration backup; the rehearsal tests cover an upgrade
from every earlier schema and its rollback.

## Evidence

`tests/test_profiles.py` (core) and `tests/test_profiles_api.py` (management API):

| Required validation | Tests |
| --- | --- |
| Privilege escalation prevention | `test_an_expansion_commits_only_with_the_review_of_its_exact_plan`, `test_a_review_is_refused_once_what_it_reviewed_has_changed`, `test_editing_a_profile_never_expands_an_assigned_principal`, `test_a_mistaken_restriction_can_be_undone_and_waits_for_approval`, `test_an_older_version_never_gives_more_than_the_current_one`, `test_lifting_a_deny_or_restriction_is_a_reviewed_expansion`, `test_held_authority_counts_even_while_it_cannot_be_used`, `test_a_profile_binds_only_the_authority_an_administrator_reviewed`, `test_a_tampered_version_fails_closed`, `test_an_expansion_on_a_stale_catalogue_is_refused` |
| Profile inheritance | `test_a_principal_holds_the_union_of_its_profiles_through_the_one_evaluator`, `test_authority_already_held_is_not_an_addition`, `test_scopes_from_profiles_meet_required_scopes_and_narrow_with_versions`, `test_assignment_restrictions_only_narrow_one_principals_assignment` |
| Conflicting permissions | `test_an_explicit_deny_wins_over_every_allow_and_is_reported`, `test_device_limits_intersect_and_disagreements_are_reported`, `test_a_device_limit_that_limits_nothing_is_reported`, `test_mirroring_reports_conflicts_and_never_overrides_the_targets_own_state` |
| Revocation propagation | `test_restrictions_in_a_new_version_reach_every_assigned_principal_at_once`, `test_retiring_stops_allows_at_once_and_keeps_denies_until_unassigned`, `test_revocation_reaches_running_work`, `test_a_profile_lifecycle_with_reviewed_assignment` (over MCP) |
| Stale capability revisions | `test_a_changed_capability_is_stale_in_every_profile_until_a_version_binds_it_again`, `test_a_capability_that_disappears_and_returns_identically_stays_stale`, `test_a_material_upstream_change_makes_its_profile_entries_stale` |
| Transactional rollback | `test_a_batch_is_applied_atomically`, `test_a_failed_mirror_leaves_the_target_untouched`, `test_invalid_batches_are_refused_whole`, `test_a_preview_never_reaches_the_evaluators_cache` |
| Independent principal isolation | `test_mirrored_permissions_are_independent_of_their_source`, `test_restrictions_are_per_principal`, `test_mirroring_never_copies_credentials_tokens_delegations_or_identities`, `test_mirroring_and_the_client_views_through_the_api` |
| Upstream and ContextBridge authorization never bypassed | `test_device_limits_narrow_a_delegation_at_send_and_never_widen_it` (a real ContextBridge), `test_a_scope_template_is_only_a_request_within_the_device_limits`, `test_delegate_fills_its_request_from_a_profile_template`, `test_mirroring_never_copies_credentials_tokens_delegations_or_identities` |
| Audit | `test_every_profile_change_is_audited_without_definitions`, `test_profile_changes_are_attributed_in_the_audit_export` |
| Dashboard (a real browser) | `test_a_profile_is_created_assigned_after_review_edited_and_retired`, `test_a_clients_permissions_are_restricted_and_mirrored_after_review`, `test_a_viewer_sees_profiles_and_permissions_without_any_change_control`, `test_a_profile_is_created_with_device_limits_and_a_delegation_template` |

## Not in this change

- **File mode.** Profiles exist only in registry mode, where the registry owns the
  configuration; the JSON file cannot express them (as it cannot express denies or groups).
- **Groups are not mirrored.** A group's grants are not the source's own; membership is
  managed apart.
- **Offline administration.** Besides `delegate --profile`, profiles are managed through the
  API; there are no offline `omnilink-admin` commands for them yet.
- **Device limits apply to ContextBridge upstreams** (the only upstreams with devices).
