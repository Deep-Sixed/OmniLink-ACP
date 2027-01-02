# Qualification of the mcpfs bridge

This page documents the threat model, test sequence and results for shell access
through MCPFS. **The bridge has not been approved for production use.**

## Rules

- A gate starts only when the one before it has passed.
- **A partial pass is a failure.** After a fix, the whole gate is run again.
- Criteria are written down before a gate runs, and are not relaxed to fit a result.
- After a change to the bridge, or to how OmniLink handles calls, the gates that depend on
  it are run again.
- G1 to G8 use a local test gateway with test tools, and no production credential. G9 and the second part
  of G10 use a deployed gateway, with principals made for them.
- mcpfs is pinned to commit `48b359f59fb58b7d679594d42dadaa205fd2e62c`.
- Each harness from G2 on has a `--self-test`: it breaks the run on purpose, and every fault must be
  noticed by its own check.

## Threat model

**What is protected:** the principal's access to its granted tools; its credentials (the
OAuth refresh token above all); the accuracy of OmniLink's audit log; and the machines
that the tools act on.

**Trust boundaries:** the mounting OS user; the stdio pipe from mcpfs to the bridge
(same user); the network to OmniLink. Everything to the left of OmniLink is a client,
and is not trusted with any decision about access.

| # | Threat | Control | What remains |
| --- | --- | --- | --- |
| T1 | Another process of the same OS user calls tools through the mount | None in mcpfs: file permissions stop other users only | **Open by design.** A separate OS user or VM per agent (G7) |
| T2 | The same process reads the credentials file | Mode 600, checked at every read; never in the environment or arguments | As T1 |
| T3 | An agent runs a mutating tool believing the mount is read-only | Grants at OmniLink; a principal with few grants | The mount says `ro` while its tools can write. Agents must be told |
| T4 | A call that ran is repeated after a timeout or a lost connection | The bridge re-sends only what cannot have run; mcpfs never re-sends; otherwise the error says the outcome is unknown | The agent itself may still retry (G8) |
| T5 | A cancelled call leaves no result in the audit log | OmniLink, in its own change (pull request 13) | A gateway killed with SIGKILL records nothing more |
| T6 | A hostile or compromised upstream supplies tool names or descriptions that become shell scripts | mcpfs writes names and values as quoted shell literals and help as comments; OmniLink restricts exposed names to `[A-Za-z0-9_-]{1,64}`; the `search` profile puts only OmniLink's own two tools on the mount | Tool descriptions and results are still untrusted text that the agent reads (prompt injection), as with any MCP client |
| T7 | A stolen refresh token | OmniLink rotates it on every use and revokes the grant on reuse; an administrator can revoke the grant | An access token works until it expires (10 minutes by default) or is revoked |
| T8 | A token sent to another host | https required off loopback; no redirects followed; sign-in accepts one origin only; no proxy for loopback | A compromised certificate authority |
| T9 | A mount outlives a revocation | OmniLink decides every call; the mount holds no authority | The tool files stay listed, but calls are refused (G6) |
| T10 | mcpfs is a developer demo, not production ready, and we patch it | Pinned commit; a minimal patch; built from source | No upstream security support. Review again before moving the pin |
| T11 | A hung bridge or gateway blocks shells that touch the mount | mcpfs handles calls apart from listings; every call has a deadline | A killed mcpfs can leave a dead mount until it is unmounted (G1) |

Source review (at the pinned commit): one `unsafe` block in the FUSE path, around the
ioctl; redirects refused and response bodies bounded; `allow_other` is not used; tool
calls are not replayed when a session expires; the five-second limit is a constant.

T1 and T3 are open risks. Each agent needs its own OS user or VM, and its own principal.

## Gates and results

The results below are for OmniLink on MCP SDK 1. **On MCP SDK 2, G2 to G10 have passed too:** see
[MCP SDK 2](#mcp-sdk-2).

Run on WSL 2 with Ubuntu 26.04, kernel 6.18 and Python 3.14, as an ordinary user. Each script's header
says what it needs.

- **G2 to G6 and G8:** on 2026-12-26 with OmniLink `v0.1.0` and again with `v0.1.1` (`08c3796`).
  On `v0.1.1`, all 338 checks and all six self-tests passed on the first run against isolated local gateways.
  Each gate and its self-test finished before the next gate started.
- **G9 and G10:** on 2026-12-26. G9 and the second part of G10 went through a deployed OmniLink `v0.1.0` behind a
  public tunnel, and ContextBridge. G10 used Codex CLI 0.179.0, Hermes Agent 1.1.0 and
  Antigravity CLI 1.6.4 with a Gemini model.
- **G1 and G7:** on 2026-12-24 and 2026-12-25, before `v0.1.0`. They test mcpfs and the separation of
  OS users.

| Gate | Passes when | Script | Result |
| --- | --- | --- | --- |
| **G1** FUSE | Without root, unmodified mcpfs builds, mounts and passes its own live test and demo; another OS user cannot enter the mount; nothing is left after unmounting; a dead mount can be replaced | `g1-wsl-fuse.sh` | Passed, 27 checks |
| **G2** Read-only tools | Search finds exactly the granted tools; valid calls work; errors and refusals exit nonzero; invalid arguments are never sent, and audited with the reason | `g2-read-only.py` | Passed, 89 checks |
| **G3** Timeout, cancellation | The limit is configurable, and a longer call stops at it; after Ctrl-C, SIGTERM or SIGKILL the command ends and the upstream gets the cancellation within 2 seconds | `g3-timeout-cancel.py` | Passed, 58 checks |
| **G4** OAuth | Calls succeed after the token expires, on the same mount; two bridges share one sign-in; a revoked grant fails with a clear message; no token in any argument, environment, log or database | `g4-oauth.py` | Passed, 48 checks |
| **G5** Restart | Calls begun while the gateway is down succeed once it is back, each run once; a longer outage ends in a clear error; a call under way gives its result or says that its outcome is unknown, and runs at most once | `g5-restart.py` | Passed, 39 checks |
| **G6** Grants | On a live mount, a new grant works and a removed one is refused, each at the next call | `g6-grants.py` | Passed, 49 checks |
| **G7** Isolation | Two agents under two OS users cannot use or reach each other's mount, credentials, processes or tools, or become root | `g7-isolation.py` | Passed, 80 checks, **only with Windows interoperability and drives turned off** |
| **G8** Audit | Every call that was sent has its authorizations and exactly one true result, under the right principal; an unknown outcome is recorded `uncertain`; no call runs twice | `g8-audit.py` | Passed, 55 checks |
| **G9** Real computer | A dedicated principal, read-only tools first, then one reversible write; results and audit agree with the computer | `g9-real-computer.py` | Passed, 53 checks, and all 19 calls agree in three logs |
| **G10** CLI agents | Two different agents find and call tools through the mount without MCP configuration, and handle a refusal and an unknown outcome without retrying blindly | `g10-agents.py` | Passed twice, 28 checks each: with Codex and Hermes, and with Codex and Antigravity |

Several gates failed before they passed. Two of the failures led to changes in what is tested here:

- **G3:** mcpfs could not interrupt a call. `mcpfs-interrupt.patch` was written for that.
- **G5:** its preparation found two faults in the bridge, now fixed. A token refresh during
  an outage failed at once, and calls could go out without a session while a lost one was replaced.

G4's count of audit records was corrected after its run on WSL. A command killed at the last moment can
have a call that already finished; OmniLink rightly records it, and the check now expects that.

Against `v0.1.0`, three gates failed once. Each was corrected and run again in full:

- **G2** still expected no audit record for a name that is no tool. OmniLink now records that refusal, and
  G2 requires the record.
- **G3** was started in a way that made its commands ignore Ctrl-C.
- **G5** took the outage to begin when the gateway's last listener closed. On SIGTERM the listeners closed
  seconds apart, so it counted too few calls. It now measures each mount's own listener.

**G9** compares every call with OmniLink's audit, ContextBridge's log and the computer's own. The principal could
write only during its second run, which changed one file in a scratch folder and restored it. Its first run
ended before any call, by a fault in the script, and was repeated in full.

**G10** passed with Codex and Hermes, which used models of the same company, and then with Codex and Antigravity,
which did not. Three runs failed. After each, the gate was run again in full:

- Claude Code, at first the second agent, could not start because its account had no usage left. Hermes took its
  place.
- Neither Codex nor Hermes called the tool that is refused. OmniLink's search leaves out what a client may not use,
  so both reported it as unavailable. The task now tells the agents to call it even so.
- Antigravity's sandbox hides the home folder, and mcpfs was there. Each command failed before it sent anything, and
  Antigravity repeated it outside the sandbox, the refused one too. mcpfs now runs from the test's own folder.

In the runs that passed, each agent met the refusal once, looked up the state after the unknown outcome, and booked
one shipment.

The other failed runs came from the harnesses or the test machine.

### MCP SDK 2

The change that adds MCP 2026-07-28 ([MCP versions](../../docs/mcp-versions.md)) replaces the SDK and changes the
bridge. On 2026-12-27 its gates ran at commit `c2c6eeb`, with FastMCP 4.2.11 and MCP SDK 2.4.1, on WSL 2 with
Ubuntu 26.04, kernel 6.18 and Python 3.14, as an ordinary user, with the same builds of mcpfs as before.

- **G2 to G6 and G8** passed in full, in order: 89, 58, 48, 39, 49 and 55 checks. Each gate's self-test passed before
  the next gate started.
- **G7** passed after them, with 80 checks and its self-test, in a WSL distribution of its own with Windows
  interoperability and drives turned off.
- **G9 and G10** passed on 2027-01-01, in order, each with its self-test. The gateway's code was the same as at
  `c2c6eeb`. They used a temporary OmniLink and ContextBridge 0.5.0 on loopback, with principals, sign-ins and two
  device agents made for them. **No public address, tunnel or HTTPS was involved**, unlike on MCP SDK 1.
  - **G9:** 23 checks read-only, then 30 with one reversible write. All 19 calls agree in the three logs.
  - **G10:** 28 checks with Codex CLI 0.179.0 and Claude Code 2.1.348, at `a060e06`, which changes only its harness.
- **G1** did not run again. It uses neither OmniLink nor the bridge.

What failed before that:

- **G5 found a fault.** A gateway that stops now answers the calls it cuts off with a bare "Connection closed", and
  the bridge passed that on without saying that the outcome is unknown. It now says so.
- **G8** counted a call as wrongly recorded that was given up while OmniLink authorized it the second time. OmniLink
  records it as cancelled and not sent, which is true and has been so since pull request 13. The check, "each that was
  not has none that says it ran", now accepts that record, and only for a call that was authorized and never reached
  the upstream.
- **G2's self-test** missed one of its faults at `4431f57`, while other work kept the machine busy. The likely cause is
  the limit of five seconds in unmodified mcpfs: calls reached it when the machine was loaded on purpose. The previous
  version did not reach it in the same trial, but failed other checks. A STDIO upstream on FastMCP 4 took about 0.3
  seconds longer for each call there, 1.6 instead of 1.3, which leaves less room. The sequence started again from G2,
  and each step waited for the machine to be quiet. The checks did not change. The whole sequence, with G7, then
  passed at `4431f57`. It was repeated because the merge of pull request 38 changed how sessions with upstreams close.

- **G10** failed twice before it passed, and was run again in full each time:
  - Antigravity could not start, because its account had no usage left. Claude Code took its place.
  - Claude Code could not list or read the mount, because the harness had not named that folder to it. It does now. In
    the same run, mcpfs did not exit within 10 seconds of its unmount. Another program's sandbox that starts while
    the mount exists keeps a copy of it, and mcpfs runs until that sandbox ends; a trial showed this, and other
    sandboxed work was running on the machine. That this was the cause is likely, but was not seen. The gate then ran
    with no other agent at work, and mcpfs exited in time. The checks did not change.

#### On `main`, after the merge

Pull request 54 then changed how OmniLink records a call that is given up while it is authorized, and `main` had Vault
changes that the runs above did not include. On 2027-01-02 the gates ran again at `a4c24d4`, on the same machine, with
the same versions and the same builds of mcpfs:

- **G2 to G10** passed: 89, 58, 48, 39, 49, 80, 55, 53 and 28 checks, 499 in all, and every self-test. G7 ran after G8,
  then G9 and G10, set up as above. G10 again used Codex CLI 0.179.0 and Claude Code 2.1.348.
- **G8** and its self-test passed once more at `5a48eac`, with 55 checks, because pull request 52 added a field to the
  audit log. The other gates did not run at that commit.

Two gates failed once. Each was run again in full, with the same code and checks:

- **G3:** two calls of one second reached the limit of five seconds, one in unmodified mcpfs and one in the patched one
  without the setting. The machine was busy, and a start condition of the run had been loosened. The code of `c2c6eeb`,
  tried beside it, missed the same limit in one of three runs, and `a4c24d4` in none. The gate passed once other
  programs were closed and the start condition was back.
- **G10:** neither mcpfs exited within 10 seconds of its unmount. Ubuntu's service `wsl-pro`, which has a mount
  namespace of its own, had started one second before. In a trial, three mounts that were up when it started were still
  in its mount table after they were unmounted, and their mcpfs still ran 60 seconds later. Without such a start, mcpfs
  exited in 0.4 seconds. The gate then ran between two starts of the service, as G2 to G8 do.

## What the results do not cover

- **On MCP SDK 2, no gate has used a public address, a tunnel or HTTPS.** Check that when it is deployed.
- **Unmounting does not always end mcpfs at once.** A sandbox of another program that started in the meantime can keep
  it running until that sandbox ends. On Ubuntu in WSL, the service `wsl-pro` does this too: see the limits in
  [README.md](README.md).
- **An ordinary WSL set-up has not passed G7.** See the limits in [README.md](README.md).
- **A gateway killed with SIGKILL records nothing more.** Calls under way then keep their authorization
  in the audit log and have no result: their outcome is unknown.
- **When mcpfs or the bridge is killed, the call is not cancelled.** It runs to its end and is
  recorded as completed, although the agent saw an error.
- **On SIGTERM, `v0.1.0` can take calls for some seconds that it no longer runs.** One listener closes and
  the others still accept. The bridge says that the outcome of such a call is unknown.
  `v0.1.1` closes them together.
