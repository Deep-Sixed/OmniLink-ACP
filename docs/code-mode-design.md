# Code Mode for MCP clients

Draft for review. This proposes a separate, opt-in milestone from the
[MCP roadmap](mcp-versions.md). No runtime, grant or release changes are included.

## What a client could do

A client could fetch two sets of inventory counts, compare them locally and
return only the differences in one MCP request. The gateway would still authorize
and audit two independent upstream calls. Measure the savings in bytes returned
to the client against the same direct calls.

Start with Linux and the MCP front end. Propose a gateway tool named
`run_code`, hidden and denied by default. Require an operator switch, a
per-principal grant for the tool and an explicit operator list of eligible
capabilities. Removing any of these must stop further calls in an active run.
Enabling Code Mode grants no access to upstream tools.

Limit the pilot to reviewed, non-sensitive, read-only unary tools with bounded
JSON inputs and outputs. Review the data flows between every pair allowed in
one run. A script can forward one result as another tool's arguments even
without a network socket. Default to one trust domain per run. An upstream
read-only annotation alone is insufficient. Exclude credentials, Vault,
administration, shell, arbitrary URLs, files, streams, tasks and recursive
calls to gateway tools. Use existing discovery to select names before execution.

## Proposed contract

The client supplies source text, JSON input and a finite list of tool names.
For example, a JavaScript function body could use two literal names.

```js
const a = await call("inventory__current", input)
const b = await call("inventory__previous", input)
return { change: a.count - b.count }
```

The example uses fictional tools. Only JSON values cross the boundary.
The gateway assigns a run ID and returns a terminal status, the number of
completed calls and, on success, a bounded JSON value. For example, counts of
12 and 9 produce `{"status":"completed","completed":2,"value":{"change":3}}`
plus the run ID. A failed run omits the value. Never return a stack trace,
raw upstream error, approval token or partial script output.

## Who authorizes each call

1. Authenticate the outer request through the existing MCP front end.
   Check readiness, admission and the Code Mode grant before starting a worker.
   Resolve declared names against current visibility and eligibility. Bind
   them to capability IDs and fingerprints for this run. Refuse unknown and
   inaccessible names identically.
2. Keep identity, credentials and the binding table in the gateway. Treat
   every worker message as untrusted. Accept only a bounded, sequential
   request with a declared name and JSON object arguments. Reject duplicate
   keys, invalid numbers, excessive nesting and concurrent calls.
3. Share the direct invocation logic in [front.py](../src/omnilink/front.py)
   with the broker. Use [Dispatcher.call](../src/omnilink/core/dispatch.py)
   with the original principal and the direct caller's `at_send` checks.
   In the same final authorization, also require a live run, current outer
   permission, eligibility and unchanged binding. Never invoke an adapter
   directly. Preserve normal admission, validation, policy, guardrails,
   approvals, deadlines and audit. Refuse if the checks cannot be composed.
4. Return only data the direct caller could receive after filtering. Apply
   the pilot's schema and size checks before handing data to the worker.
   Treat results as data. Apply output policy again to the final value.
   Any refusal terminates the run in the gateway, even if the script
   catches an exception.

## Approval and interruption

For the pilot, exclude tools that can create pending operations. If current
policy requires human approval, stop before creating a hold or sending the
call. Report `approval_required` only where policy permits that disclosure.
Otherwise report a generic denial. If a tool cannot signal this before
queuing work, keep it ineligible. The client can request the operation
separately through its ordinary approval flow. Approval never resumes a
worker, authorizes a script or repeats earlier steps.

For example, if call one succeeds and call two needs approval, the client
gets one completion and no result. Calls two and three never reach the
upstream. There is no rollback. A fresh run is a new request.

On cancellation, disconnect, timeout, shutdown or worker failure, close
admission first, propagate cancellation to the active dispatcher call and
reap the entire worker group. Preserve the [MCP cancellation outcome](mcp-versions.md#cancellation).
If a sent call may have taken effect, record `uncertain` and never retry
automatically. After restart, reconcile unfinished audit records without
restarting scripts.

## Isolation and proposed starting limits

Evaluate a standalone JavaScript engine in a disposable Linux process.
Expose only input and the call bridge. Provide no host bindings for imports,
dynamic code loading, filesystem, network, subprocesses, environment or clocks.
Use an empty environment, isolated mounts and network, an unprivileged identity,
a syscall allowlist and a dedicated cgroup per run. Inherit only the framed
broker channel. Keep the runtime image minimal and read-only. Require startup
checks for enforcement and cleanup. If isolation fails, refuse execution and
leave direct MCP calls available. Never fall back to in-process execution.

| Resource | Pilot ceiling | Enforcement |
| --- | --- | --- |
| Source and input combined | 32 KiB | Gateway before launch |
| Calls | 8 total, 1 at a time | Broker counts attempts |
| CPU and elapsed time | 1 CPU second, 30 seconds elapsed including calls | External supervisor and cumulative CPU accounting |
| Worker memory and processes | 64 MiB, 1 process | Kernel limits, deny process creation |
| Messages | 64 KiB each, 256 KiB total, depth 16 | Broker checks length before allocation and bounds parsing |
| Final JSON | 32 KiB | Gateway before delivery |
| Active runs | 1 per principal, 4 per gateway | Reject excess without queuing |

Use the shorter of the remaining run budget and each normal call deadline.
Keep cleanup independent of the worker. Quarantine capacity if cleanup cannot
be confirmed. Validate these ceilings on the selected runtime before adoption.

## Evidence required before production testing

Record run ID, principal, source digest, policy revision, call sequence,
dispatcher request IDs, outcomes, resource use and cleanup status. Keep source,
arguments, results and secrets out of new run records. Preserve direct audit
entries. Fail closed if required audit records cannot be written.

| Check | Required evidence on the same candidate |
| --- | --- |
| Default off and rollback | Tool absent and direct calls unchanged. Disabling during a run blocks the next send and drains workers. |
| Authorization parity | Compare direct and scripted calls across both supported client and upstream versions in all four pairings. Match policy, redaction and audit outcomes for eligible tools. |
| Live changes | Rotate the caller credential, revoke each grant, change a binding and lose sync before send. Count zero sends after each change. |
| Approval | Demonstrate the three-call example with one upstream invocation, no pending work and no automatic replay. |
| Isolation and capacity | Verify enforced restrictions and every limit at and above its boundary. Show bounded rejection and no surviving workers or leaked slots. |
| Interruption | Cancel before and during dispatch, disconnect, stop the gateway and restart. Correlate upstream counts with audit outcomes, including uncertainty. |
| Utility | Compare bytes, latency and resource use with direct calls on representative synthetic data. Report failures and repeat each failed group in full. |

Require green gateway CI, independent review of isolation and authorization,
and repeated qualification on an isolated host with synthetic data. Record
the commit, runtime build, host prerequisites and results. A green docs build
alone provides no runtime evidence. Obtain maintainer approval before any
production trial. Start with one principal and a reviewed tool list. Disable
on any unexplained send, audit gap, policy mismatch or cleanup failure.

## Decisions for review

- Is a read-only pilot that stops at approval sufficient for the first trial?
- Which runtime and host controls meet the limits above? Require a measured
  prototype before committing to a runtime or estimating a trial date.
- Which tool pair and data classification should qualify for the first trial?
