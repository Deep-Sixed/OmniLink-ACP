# Shell access with the MCPFS bridge

Mount an OmniLink principal's tools as shell commands with
[mcpfs](https://github.com/openai/mcpfs), which cannot sign in with OAuth, refresh a
token or recover a lost session. `omnilink_bridge.py` is a stdio MCP server that does
those three things and relays everything else:

    shell command -> mcpfs (FUSE) -> bridge (stdio) -> OmniLink -> upstream

The bridge runs on the client. Install it separately from the `omnilink-acp` package.
OmniLink authenticates the principal, enforces grants and revocations, and audits
each call. The upstream mcpfs project describes its software as a demo.
See the [qualification results and deployment limits](qualification.md).

## Setup

The bridge is one file; it needs Python 3.12+ on Linux and `httpx`.

**OAuth listener.** Sign in once. An OmniLink administrator approves in the browser and
chooses the principal; use a dedicated one with few grants.

```bash
python omnilink_bridge.py login https://gateway.example/mcp --credentials ~/.config/omnilink/agent.json
```

With the bridge in WSL, a browser on Windows works as it is. With the browser on another machine, add `--paste` and paste the address it ends on.

**Loopback listener.** Put the client token in a file with mode 600 and use
`--token-file FILE --url http://127.0.0.1:PORT/mcp` in place of `--credentials`.
A rotated token is picked up from the file without a remount.

**mcpfs.** It gives up on every tool call after 5 seconds and has no setting for it.
`mcpfs-tool-timeout.patch` adds one, `MCPFS_TOOL_TIMEOUT`: whole seconds from 1 to 86400,
for tool calls only, read when mounting. Without it, mcpfs behaves as before.

It also cannot interrupt a call: a command that gets Ctrl-C or is killed hangs until the
call ends, and the upstream finishes it. `mcpfs-interrupt.patch`, separate from the first
and applied after it, changes how a command waits:

- The command starts the call with a new ioctl, START, and asks for its outcome with
  another, POLL, sleeping in between. A signal can end it at any moment.
- When a command ends, for whatever reason, Linux closes its open file. mcpfs, which is
  still running, then cancels that file's call upstream. This is why SIGKILL works too,
  and why no other call is affected.
- A response that has arrived counts, even if the caller goes at that moment. No call is
  sent twice.
- RUN, the old blocking ioctl, stays. Old and new versions of mcpfs work together, but
  only two new ones can interrupt.

```bash
git clone https://github.com/openai/mcpfs && cd mcpfs && git checkout 48b359f59fb58b7d679594d42dadaa205fd2e62c
```

```bash
git apply /path/to/mcpfs-tool-timeout.patch && git apply /path/to/mcpfs-interrupt.patch && cargo build --workspace --locked --release
```

The patches change mcpfs, which is under the Apache License 2.0; they are not submitted upstream.

**Mount.** Give the principal the `search` calling profile: mcpfs reads the tool list
once, and that profile's two tools reach newly granted tools without a remount. OmniLink's
own deadline is 300 seconds; a limit above it lets OmniLink's answer arrive.

```bash
MCPFS_TOOL_TIMEOUT=360 mcpfs-fusefs mount stdio:// /mnt/omnilink -- python /path/to/omnilink_bridge.py serve --credentials ~/.config/omnilink/agent.json
```

```bash
/mnt/omnilink/tools/omnilink_call --name docs__search --arguments '{"query": "x"}'
```

## Behaviour

- **A call that may have run is never sent again.** The bridge repeats a request only if
  it could not connect, or was refused with 401 (it refreshes the token) or 404 (it opens
  a new session). Otherwise the error says that the outcome is unknown.
- While the gateway is down, a request waits up to 30 seconds for it, also if the token
  must be refreshed first. A call already under way when the gateway stops fails with an
  unknown outcome.
- Cancellations are passed on. A cancelled request still waiting is never sent.
- Bridges may share a credentials file: they refresh under a lock, because OmniLink
  revokes the grant if a used refresh token is presented again. Do not copy the file. If
  a refresh's answer is lost, sign in again.

## Secrets

A command on the mount prints its result into the agent's session, where it stays. Use both
of these:

**1. Mask known kinds of secret in OmniLink.** Add a `redact` guardrail for the mount's
principal to `guardrails` in the gateway's configuration. It runs before the result leaves
the gateway:

```json
{
  "name": "mount-secrets",
  "kind": "redact",
  "capabilities": ["*"],
  "principals": ["shell-agent"],
  "detectors": ["private_key", "aws_access_key", "jwt", "bearer", "github_token", "slack_token"]
}
```

It recognizes only those formats. **It does not recognize passwords, session cookies or
other API keys.** Do not list real secrets under `literals`: that stores them in the
configuration.

**2. Give the agent this rule** in the instructions it loads in every session, such as
`CLAUDE.md` or `AGENTS.md`:

```text
Never show a password, token, API key or session cookie in a session, without exception.
- If one appears in output, a file or a log, do not repeat it. Name only the field, where
  it came from and the safe next step.
- If you are not sure a value is sensitive, treat it as sensitive.
- Do not run a command that would print one. Check that it exists, or compare it, without
  printing it. Filter configuration files and logs before you display them.
```

The rule is an instruction, not a control: an agent can fail to follow it. Do not grant the
mount's principal tools that return secrets, such as a `read` grant in OmniLink Vault.

## Limits

- **A cancelled call has an unknown outcome.** Cancelling asks the upstream to stop; the
  tool may already have changed something. A command that dies of a signal reports nothing,
  and one that reaches the limit reports an error. Check before you repeat such a call:
  neither mcpfs nor the bridge does so by itself.
- OmniLink runs at most 32 calls of one principal at a time, and answers any more with
  "Gateway is busy; retry later"; its audit log has the reason. Calls that waited for the gateway
  all arrive at once when it is back.
- A program that starts with a mount namespace of its own (a sandbox, a container) while
  the mount is up can hold a copy of it. mcpfs and the bridge then run on after
  `fusermount3 -u`, until that program ends. On Ubuntu in WSL, the service `wsl-pro` does this
  for about 11 minutes after each of its starts.
- Every process of the user who mounts can call every tool of the mount and read the
  credentials file. Give each agent its own OS user or VM and its own principal.
- On WSL, an OS user of its own is not enough while Windows programs can be started from
  Linux, which is the default: `wsl.exe -u root` asks for no password, and Windows drives
  are open to all accounts. Turn off `interop` and `automount` in `/etc/wsl.conf` of a distribution
  that agents use.
- An agent whose sandbox hides the home folder, such as Antigravity CLI, needs `mcpfs-fusefs` outside it. The tools
  on the mount run that program, and otherwise fail with "No such file or directory" before anything is sent.
- Only messages answering a request are relayed: there is no listening stream, so
  notifications such as `tools/list_changed` do not reach the client.
- Tested on Linux with mcpfs over FUSE at the commit above. On WSL 2, tested
  with a local gateway, and with a real computer through a gateway behind a public tunnel.
  Not tested: virtio-fs.
- [qualification.md](qualification.md) has the threat model, the gates, their results
  and what those do not cover.
