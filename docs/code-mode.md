# Code Mode: design

**Status: draft, for the maintainer's review.** Nothing here is built. The
[decisions](#decisions-to-approve) at the end need approval before any code is written.

## What it is for

An agent that needs ten tool calls today makes ten round trips, and every result goes through
the model. With Code Mode it writes one short program instead:

```python
open_items = call("tracker__list_issues", state="open")["issues"]
late = [i for i in open_items if i["due"] < "2027-01-01"]
owners = call_all([("people__get", {"id": i["owner"]}) for i in late])
result = [{"issue": i["id"], "owner": o["name"]} for i, o in zip(late, owners)]
```

OmniLink runs it in a sandbox, makes the calls, and returns only `result`. Large
intermediate results never reach the model.

Finding tools is not part of this: the `search` calling profile already does that.

**Goals**

1. A call made from code has exactly the authority, checks and audit of a direct call.
2. The code has no network, no files of the host and no credentials.
3. A run ends within fixed limits, and nothing of it is left behind.
4. It is off until the owner turns it on for a client.

**Not in the first version:** OmniLink Vault tools, A2A agents, streams and tasks, files,
packages, state kept between runs, and languages other than Python.

## How a run works

```
MCP client ── omnilink_run(code) ──▶ OmniLink ──────▶ dispatcher ──▶ upstreams
                                      │    ▲          (grants, guardrails,
                                 code │    │ calls     send boundary, audit)
                                      ▼    │
                                     sandbox
```

1. The client calls one new tool, `omnilink_run`, with `code` (at most 64 KiB).
2. OmniLink checks that Code Mode is on for the client and that a run is free, and starts a
   new sandbox. It is never reused, so nothing passes from one run to another.
3. The code calls `call(name, **arguments)`, or `call_all([...])` for several at once. Each
   becomes one JSON line to OmniLink, with a tool name and arguments and nothing else.
4. OmniLink makes the call as the client, through `Dispatcher.call`, as `omnilink_call` does
   now. The answer goes back as one JSON line.
5. When the code ends, OmniLink kills the sandbox and returns the value of `result`.

**The sandbox decides nothing.** The helper that provides `call` runs beside untrusted code,
so OmniLink treats every line as untrusted. Forging a line gains nothing: it can only ask for
a call, and the dispatcher decides. A line that is malformed or too long ends the run.

### What the code sees

- `call` returns the tool's structured result if it has one, and its text otherwise.
- A call that fails raises `ToolFailed`, with the same `code` and `message` as a direct call
  ([errors](errors.md)). The code can catch it and go on.
- `call_all` waits for all its calls and returns the results in order, with a `ToolFailed` in
  the place of each call that failed.
- `print` output is returned too, up to 16 KiB.
- The standard library is there. What needs a network, a process or the host's files fails.

### What the client gets

```json
{"result": [], "output": "",
 "calls": [{"tool": "tracker__list_issues", "outcome": "ok"},
           {"tool": "people__get", "outcome": "UPSTREAM_UNAVAILABLE"}]}
```

`calls` is always there, also when the code fails or hits a limit, because calls made before
that have happened. A run is never repeated or resumed by OmniLink. An agent that repeats one
must first check `calls`, above all for `OUTCOME_UNKNOWN`.

## Authority

Each call passes what a direct call passes: two audited authorizations, the input schema,
guardrails before and after, the send boundary with the client's credential, admission limits
and output checks. None of it is copied or moved. Code Mode adds conditions of its own.

**Fewer tools than the client's grants.** Many MCP clients ask their user before each tool
call. With Code Mode they see one call, `omnilink_run`, and cannot ask about those inside it.
So by default the code may call only granted tools that are marked read-only. The owner can
add others to the client, one exact capability at a time.

The mark comes from the upstream, so it is a claim and not proof. The dashboard does not show
it today. It must, and turning Code Mode on must list the tools the code could then call. If
an upstream changes the mark, the tool's grants are suspended, as below.

These conditions are checked before each call, and again at the send boundary. Turning Code
Mode off, removing a tool or rotating the client's credential therefore stops a run's next call.

**Approvals.** OmniLink has two kinds today:

- *A grant holds for the tool as it was when granted.* If the tool or its upstream changes, the
  grant is suspended until the owner approves it again. This applies unchanged.
- *A Vault operation can wait for the owner, up to 24 hours.* Vault tools cannot be called
  from code, so no run waits for a person.

If other tools get approval per call later, a held call will fail at once in the code with its
own error. A run will not wait for it.

**Vault tools are left out** because a secret's value would enter the sandbox, which is to
hold no credentials. Passing a secret to a call without showing it to the code would need a
design of its own.

**What guardrails see.** They check the arguments and the result of every call, before the
code gets the result. They do not check `result`, which the code made from data they have
already released. They cannot see that data from one tool is passed to another in a changed
form. That is also true of a model making direct calls, but code does it faster.

## The sandbox

The code runs in Python under bubblewrap, with the containment that plugins have: new
namespaces, no network, no capabilities, the seccomp filter that also refuses new processes,
an empty environment, and a read-only view of the system and Python only. A run adds:

| Limit | Default |
| --- | --- |
| Time for the whole run | 50 s, at most 300 s |
| CPU time | 10 s |
| Memory (address space) | 512 MiB |
| `/tmp` | 16 MiB; `/dev` is read-only |
| Calls in a run | 50 |
| Calls at once in a run | 4 |
| One line, either way | 1 MiB |
| `result` | 256 KiB |
| Runs at once | 1 for a client, 4 in all |

50 seconds is below the minute that many MCP clients wait. The calls also count against the
client's ordinary limit of calls in flight.

Without bubblewrap, `prlimit` or Linux x86_64, `omnilink_run` is not offered. There is no
option to run without the sandbox.

### Two engines were tried

A throwaway trial on 2027-01-02, on a Linux cloud machine with 4 CPUs and Python 3.12:

| | Python in OmniLink's sandbox | Monty 1.7.0, an interpreter for code written by AI |
| --- | --- | --- |
| Start and run `1` | 26 ms | 7 ms the first time, then 0.3 ms |
| One call and its answer, without an upstream | 0.08 ms | 0.49 ms |
| Language | All of Python | A subset; generators (`yield`) are missing, for example |
| Contained by | The kernel: namespaces, seccomp, limits | The interpreter, in a process of its own |
| New dependency | None | Yes: 45 releases in its first 11 months |

In the trial, code in OmniLink's sandbox could not reach the network or the host's loopback,
see a home directory or another process, start a process, write to the system, or go past the
limits above for memory, `/tmp` and `/dev`.

**Recommendation: Python in OmniLink's sandbox.** It adds no dependency, uses containment that
CI already tests, and 26 ms is small beside one upstream call. Its weakness is that the code
reaches the kernel through a seccomp filter that lists what is refused, not what is allowed. Monty
inside the same sandbox would be stricter. The lines between sandbox and OmniLink would stay
the same, so the engine can be changed later.

FastMCP has a Code Mode of its own, marked experimental. OmniLink would not use it: it has no
settings per client, and it would put a second search and listing beside OmniLink's.

## When a run ends early

| What happens | Effect |
| --- | --- |
| The code raises, or a limit is reached | The sandbox is killed. Calls in flight are cancelled and recorded as for a direct call. The client gets the error and `calls` |
| The client cancels or goes away | The same, and nothing is returned |
| The gateway stops | No further call is sent. Calls in flight are recorded, then the sandbox is killed |
| OmniLink itself is killed | The sandbox dies with it. Calls have their authorization in the audit log and no result, as today |

The kill must run however the run ends, also when its own cleanup is cancelled. #58 fixed
exactly that mistake for stdio upstreams, and its test is the model for this one.

## Audit

- `run.started` and `run.finished`: the client, a run ID, the SHA-256 and size of the code,
  the number of calls, the time and how it ended.
- Every call keeps its present records, with the run ID added, so a run's calls can be found
  together.
- Never the code, arguments, results or `print` output. The code can contain data, and the
  audit log is metadata only. The hash shows whether two runs had the same code.

## Settings and changes

- Per client: `code_mode` (off by default) and `code_mode_tools`, the exact capabilities
  allowed besides the read-only ones. In the configuration file, in the management API and on
  the dashboard. Turning it on is a change of authority, so it is audited and is not a
  calling profile, which never changes what a client may do.
- `omnilink_search` marks the tools that can be called from code.
- New error codes: `RUN_NOT_AVAILABLE`, `RUN_INVALID`, `RUN_FAILED` (the code raised) and
  `RUN_LIMIT` (with the limit's name).
- One database migration, for the two settings. It takes the next free number when it is
  merged: #18 and #40 both claim 16.
- No change to grants, the dispatcher's decisions, or clients without Code Mode.

## Building and qualifying it

Each step is a pull request of its own. Code Mode stays off and marked experimental until the
last gate has passed.

1. **The sandbox runner:** limits, the lines both ways, and the kill. No tool uses it yet.
2. **`omnilink_run`:** calls through the dispatcher, settings, audit, errors.
3. **Dashboard, management API and the guide.**

Then these gates, in order, on a real Linux machine and not only in CI. A partial pass is a
failure, and a gate that fails runs again in full after the fix.

| Gate | Passes when |
| --- | --- |
| CM-G1 Containment | Network, host files, processes, environment, other runs and the database are all out of reach. Each probe is first shown to succeed outside the sandbox |
| CM-G2 Same authority | For every kind of refusal, a call from code and a direct call give the same answer and the same audit decision |
| CM-G3 Changes during a run | A revoked grant, rotated credential, changed tool, or Code Mode turned off stops the next call |
| CM-G4 Limits | Each limit ends the run at its value, and the gateway keeps answering other clients |
| CM-G5 Ending | Cancelling, disconnecting, stopping and killing at each stage leave no process and no unrecorded call |
| CM-G6 Hostile code | Forged, malformed, endless and oversized lines gain nothing and harm no other run |
| CM-G7 Real agents | Two different AI agents finish multi-tool tasks with it, and the audit log matches what they did |

**What would stay open:** the sandbox runs as the same OS user as OmniLink, limits are for each
process and not through cgroups, and the seccomp filter is a deny-list. These limits are the
same as for plugins today.

## Decisions to approve

| | Decision | Recommendation |
| --- | --- | --- |
| CM-1 | Engine | Python in OmniLink's sandbox. Monty can replace it later |
| CM-2 | Who can use it | Off by default, turned on for each client |
| CM-3 | Which tools | Those marked read-only, plus exact capabilities the owner adds |
| CM-4 | Vault tools | Not callable from code |
| CM-5 | A call that needs approval | Fails at once; a run never waits for a person |
| CM-6 | Audit | The code's hash and size, never the code |
| CM-7 | Limits | The table above. An operator can lower all of them, and raise only the time, up to 300 s |
| CM-8 | Order | Does not wait for better tool discovery, which the roadmap lists first |
