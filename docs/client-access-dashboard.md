# Client profiles and access management

**Dashboard proposal · Registry mode · Design only**

An operator reviewing seven new tools for fifteen clients faces up to 105 individual grant decisions. The dashboard should let the operator review those decisions together, see what each client can actually use and preserve assignments when a client disconnects.

## Starting point for implementation

Check [PR #18](https://github.com/Deep-Sixed/OmniLink-ACP/pull/18) and its `docs/mission-profiles.md` before writing code. That draft proposes versioned mission profiles, assignment restrictions, a permission evaluator, reviewed plans and mirroring. Verify its status against current main. Reuse those facilities where available. If the draft is still separate, identify dependencies and coordinate changes there before adding dependent writes. Keep one evaluator and one source of grants.

Start with **Clients → Permissions → Compare**. Keep the existing Grants view for individual entries. A client profile presents a single principal. A mission profile supplies reusable permissions to one or more principals. Engineering, Research and Testing are examples an operator could define. None implies administrator rights or automatic access to future tools.

## 1. Compare and mirror

Select two clients and show differences first. Group rows by upstream and capability. Include a switch to show all rows, a search field and a filter for blocked access. Use text labels as well as color. Show the data revision and refresh on policy changes.

| Example capability | Client A | Client B | Proposed change to B |
| --- | --- | --- | --- |
| List files | Research profile · usable | Direct · usable | Skip duplicate |
| Start backup | Engineering profile · usable | Unassigned | Add if selected and eligible |
| Cancel backup | Direct · usable | Assigned · delegation revoked | Keep assignment, explain re-link |
| Write file | Direct · usable | Explicitly denied | Skip and show reason |

These are synthetic examples. Expand a cell to inspect direct and inherited grants, profile version, denials, device limits, authority revisions and delegation requirements. Distinguish assigned, eligible under current policy and genuinely usable for the selected device. If runtime conditions are unknown, say so. A recorded grant count alone cannot establish access.

Label the direction **Copy selected permissions from A to B**. Default to additive, one-time copying. Preserve target-only permissions and restrictions. Show ineligible rows with reasons. Use the existing mirror planner for supported selections. Never copy identity, credentials, tokens, delegations, Vault access or administrator privileges. Use profile assignment for ongoing shared policy.

## 2. Review multiple grants once

1. In Capabilities, filter by upstream or new tools and select reviewed capability revisions. In Clients, select eligible recipients individually or by a saved group. Show the exact scope of Select all, including how it treats filtered and paginated results. Default to no selection.
2. Choose a one-time grant or a versioned mission profile change. For a shared profile show every affected assignment, including clients outside the filter. Pin the reviewed recipient list. New members and newly discovered tools never join a pending change.
3. Preview a matrix with counts for additions, unchanged entries, restrictions, blocked entries and stale reviews. Let the operator remove rows or clients and recompute. Show which additions would remain unusable and why. Keep disabled and disconnected clients out of the default selection.
4. Confirm the exact plan once. Recheck administrator authority, recipient set, policy, upstream and capability revisions, activation and profile versions on the server. Reject changed plans and require fresh review. Preserve explicit denies, suspensions and existing approval requirements.
5. Apply local changes atomically through the authenticated management API. Avoid a browser loop of individual writes. Make retries idempotent. Return a summary linked to sanitized per-client and per-capability audit outcomes with a common operation ID. Keep remote authorization actions separate.

## 3. Suspend and return

Keep **Suspend client**, **Revoke upstream delegation** and **Remove permissions** separate. Explain the scope and consequences before each action. A revoked delegation blocks calls requiring that link. Unrelated upstreams retain their own policy decisions. Suspension blocks the client's access within the stated scope while retaining assignments. Display separate Vault and OAuth status so the operator can see what remains.

On return, preview retained permissions, changed authorities, pending approvals and missing links. Require explicit reauthorization for a revoked link. Re-evaluate against current policy and device limits. Keep stale or newly expanded access unavailable until reviewed. Never restore credentials from a profile. Reuse unchanged, eligible grants without making the operator enter them again.

## 4. Gateways and protocols

Give the sidebar a separate, read-only status section. Show protocols (MCP, A2A, REST and gRPC) and access methods (MCPFS and Code Mode) under distinct labels. [MCPFS](../clients/mcpfs-bridge/README.md) is a separately installed bridge. An MCP endpoint alone cannot establish that a filesystem is mounted. Verify Code Mode's implementation and scope before assigning it a status.

Show implementation status separately from instance availability. Use runtime evidence for live, disabled or degraded states and show unknown when evidence is missing. Label planned work only when supported by the roadmap. Link to details and last check when available. Count protocol-qualified capabilities once regardless of how many access methods expose them.

## Handoff and acceptance checks

Complete each step and rerun any failed or partial checks before proceeding. Use isolated fixtures and record test commands, results and skipped cases in the implementation PR.

- [ ] Map existing main and #18 routes, UI, evaluator and tests. List the remaining gaps. Demonstrate read-only comparison first. A viewer sees reasons and cannot preview or apply writes.
- [ ] Exercise a selective mirror in both directions. Target denies win, unrelated grants survive and no identity or secret material transfers.
- [ ] Exercise 7 × 15 with all pairs eligible. One confirmation creates 105 grants. A retry adds zero. Repeat with mixed eligibility, a changed revision, a concurrent edit, lost administrator authority and a failed write. Verify no partial commit and reconcile audit outcomes.
- [ ] Revoke one of two links, suspend, reactivate and re-link. Check assignments survive, unrelated links remain independent and stale permissions stay blocked. Check discovery and invocation agree under the same conditions.
- [ ] Test the sidebar independently with missing telemetry, an offline bridge, live MCP and planned or unavailable features. Verify counts and keyboard navigation in both themes.
- [ ] Run the affected API, policy, audit and dashboard browser suites and the repository CI matrix. Include synthetic before-and-after screens for review.

This proposal changes no runtime behavior, permissions, schema or deployment. It makes no release commitment.
