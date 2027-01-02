# Using credentials without showing them: a credential broker for KeePassXC and OmniLink Vault

Status: **Proposed; decisions accepted in principle (2027-01-02).** Waiting for independent
review. Nothing here is built, and building, deploying and merging are not approved.

## The problem

An agent that needs a service usually has to be given that service's password or token.
Once it has one, the value is in the conversation, its logs and the model provider's
systems.

OmniLink already avoids this for services whose credential is in OmniLink Vault. It has no
answer for credentials kept in [KeePassXC](https://keepassxc.org), where many people
keep theirs. The MCP servers that exist for KeePassXC return the password to the caller.

**Goal:** an agent asks for an action, the action runs with the right credential, and the
agent gets the result. It never gets the credential.

**Not goals:** replacing OmniLink Vault, syncing the two stores, editing KeePassXC entries,
or protecting a vault from someone who already controls its owner's account.

## What exists today

| Need | Today |
| --- | --- |
| Use a credential without showing it, for a service OmniLink fronts | **Done.** The upstream's `credential` is read from OmniLink Vault and added to the request (`upstream.py`) |
| A separate credential per client | **Done.** Principal mode (`principal_credentials.py`) |
| Decide who may call what, limit, redact and audit | **Done.** Grants, guardrails and the audit log |
| Give a secret to a command without printing it | **Partly.** `omnilink vault run` puts it in the command's environment, and the command can print it |
| Hand the secret to the agent | `omnilink_vault_get`, on purpose. Leave `read` out of an agent's vault grants to withhold it |
| Anything with KeePassXC | **Missing** |

The gateway already supplies identity, grants, guardrails and audit. What is missing is a
component that can use a KeePassXC entry, and one tool interface that stays the same
whichever store holds the credential.

## Proposal

Add a **broker**: a small MCP server that runs defined actions with a credential it reads
from one of two sources. OmniLink registers it as an ordinary upstream.

```text
agent ──> OmniLink ──> broker ──────────────> service
          identity,    defined actions,
          grants,      owner's approval,
          guardrails,  filtered results
          audit           │
                          ├── KeePassXC, unlocked by its owner, on the broker's machine
                          └── OmniLink Vault, through its secrets API
```

- **OmniLink decides who may ask.** Each action is a normal capability, granted per client.
- **The broker decides what can happen.** It offers only the actions its operator defined.
- **A KeePassXC credential stays on the broker's machine** until it goes to the service.
  OmniLink never receives it.

It would live in `clients/credential-broker/`, installed separately like the MCPFS bridge.
**The gateway needs no code change for the first version.**

### Alternatives considered

| Alternative | Why not |
| --- | --- |
| A `keepassxc` source beside `env`, `file` and `vault` in the gateway | It brings passwords to the gateway, and needs a desktop application unlocked on the gateway's machine |
| KeePassXC as another backend in `vault.py` | That module is deliberately limited to the AppRole login and KV v2 read that OpenBao and HashiCorp Vault share |
| An existing KeePassXC MCP server behind OmniLink | Its read tool returns the password, so a grant on it is a grant to the secrets |
| Copying the entries into OmniLink Vault | Works today and is the better choice for unattended services. It leaves two copies to rotate |

## Actions

The operator writes actions in a file on the broker's machine. Nobody can add or change one
through OmniLink.

```json
{
  "name": "reports_restart",
  "description": "Restart the reports service",
  "effect": "mutating",
  "credential": {
    "source": "keepassxc",
    "url": "https://reports.example.com",
    "uuid": "00000000000000000000000000000000",
    "field": "password"
  },
  "request": {
    "method": "POST",
    "url": "https://reports.example.com/api/jobs/{job}/restart",
    "auth": {"header": "Authorization", "scheme": "Bearer"}
  },
  "input": {"job": {"type": "string", "pattern": "^[a-z0-9-]{1,40}$"}},
  "result": {"status": "/status", "started": "/started_at"}
}
```

**Version 1 does one kind of action: an HTTPS request to a fixed origin.**

1. **The destination is fixed.** Arguments fill path segments, query values and JSON fields,
   always encoded. They cannot change the scheme, host, port or credential header.
   Redirects are refused.
2. **One exact entry.** KeePassXC looks entries up by URL and may return several. The
   broker uses the one whose UUID matches the action, and otherwise refuses.
3. **Results are an allowlist.** Only the fields named in `result` come back. A service's
   error becomes a status code, without its body.
4. **The credential is removed from results** as a second check, including its
   percent-encoded and base64 forms. Anything that still matches withholds the result.
5. **No general actions.** There is no "request any URL" and no "run a command". Either one
   would let a caller send or print the credential.
6. **No raw reads.** The broker has no tool that returns, lists or searches entries.
7. **`effect` cannot understate the request.** The broker refuses to start if an action that
   uses any method but `GET` is not marked `mutating`. A `GET` that changes something must be
   marked by the operator.

## A changed action loses its approval

OmniLink suspends grants when a tool's name, description, schemas or annotations change.
**It cannot see the broker's action file.** A new destination, credential or result field
could leave the tool looking the same, with its grants still active. So the broker enforces
this itself:

1. **Each action has a digest**: SHA-256 over its whole definition in canonical JSON, with
   the version of the action format. Every field counts.
2. **A client's broker token is issued for a list of action digests.** The command that
   issues it shows each definition, and what changed since the last one, for the owner to
   accept.
3. **Every call is checked.** The broker compares the digest of the definition it is about
   to run with the digest the caller's token was issued for. If they differ, it refuses
   before asking for a credential.
4. **The check covers what runs.** Definitions are read once, at start, and the digest is of
   that copy. Editing the file changes nothing until a restart, and then the check fails.
5. **Renewal takes a new token**, set in OmniLink with `omnilink-admin set-credential`.
   Accepting a change only on the broker's machine does not restore access. Unchanged
   actions keep working meanwhile.

The OmniLink grant still reads as active while its action is refused. Showing the digest in
OmniLink's grant review would need a gateway change. Enforcement does not depend on it.

## Two different approvals

| | Releasing a credential | Running an action |
| --- | --- | --- |
| Question | May the broker read this entry? | May this client do this, now, with these arguments? |
| Asked by | KeePassXC | The broker |
| Needed for | Whatever the owner set for the entry | Every `mutating` action |

**One never counts as the other.** KeePassXC's prompt does not show the action or its
arguments, and the owner may have told it to remember the answer.

For a `mutating` action:

1. The broker checks the token, the digest and the arguments, then holds the call and
   answers `approval_required`. No credential has been requested.
2. The owner sees the client, the action, the destination and the exact arguments, and
   approves or denies them with a command on the broker's machine.
3. The client repeats the same call, and it runs once.

An approval covers that client, action digest and arguments only. It expires after 15
minutes. It is used up before the request is sent, and an unknown outcome does not give it
back. No tool lets a client approve, and version 1 has no setting that turns approval off for
a `mutating` action. OmniLink Vault already holds operations this way
(`vault_approvals.py`).

## One action, either store

**The same action must work with either store, with no change an agent can see.** Only
`credential` differs:

```json
{"source": "omnilink-vault", "name": "secret/reports/api#token"}
```

- **OmniLink Vault** is read through the secrets API. The broker is its own OmniLink client
  there, with a `read` grant on the paths its actions use and no others. The value passes
  from the gateway's machine to the broker's, and OmniLink audits the read.
- **Everything else is shared**: the tool's name, description and schemas, approvals, results
  and error codes. A store's own failures become one code, `credential_unavailable`. The
  broker's log has the detail.
- **Changing the store changes the digest**, so the owner reviews it. The agent's
  instructions stay the same.

**Acceptance test (gate K3).** Define one read-only and one `mutating` action twice, differing
only in `credential`, with the same value in both stores. Then:

- the exported tool catalogues are identical, byte for byte;
- one scripted client, unchanged, gets the same results from both, apart from values the
  service itself varies, such as times;
- the same failures give the same codes: store unavailable, entry missing, service error,
  approval needed, denied and expired;
- an agent completes the same task with the same instructions against both;
- switching stores is refused until the owner reviews it, then works with no change to the
  client.

The gateway's own credential injection stays the simpler choice for a service OmniLink can
front directly. It is not interchangeable with a broker action: its tools and results have a
different shape.

## Talking to KeePassXC

The broker uses KeePassXC's browser integration protocol. The owner enables it and approves
the broker's association once.

These requirements come from trying an existing MCP server with KeePassXC 2.8.0 on Linux:

| Seen | Requirement |
| --- | --- |
| The socket is `org.keepassxc.KeePassXC.BrowserServer` in the runtime directory. That server looked only for `kpxc_server` and failed | Look for both, and accept a configured path |
| A read got no answer for about two minutes, probably because of an unanswered access prompt | Use a deadline, then report `credential_unavailable` |
| After the timeout it reconnected and repeated the request without repeating the association check. KeePassXC answered "association failed" | Check the association on every connection. Never resend after a timeout |
| It accepts the next message on the socket as the answer, whatever that is | Match each answer to its request |

A locked or closed vault makes its actions unavailable. The broker never stores the master
password and never tries to unlock the vault.

**Access prompts.** KeePassXC can ask its owner before releasing an entry, and can remember
the answer. Asking each time gives a person the final say but rules out unattended use.
The choice belongs to the owner, per entry, and never replaces approval of an action.

## Between OmniLink and the broker

- **Transport.** Loopback when both are on one machine. Otherwise HTTPS with the upstream's
  `tls` settings (`ca_file`, `client_cert`) and its exact address in `allow_private`. Plain
  HTTP beyond loopback is already refused.
- **Identity.** Principal mode: each client has its own broker token, held by OmniLink. The
  broker can then log and limit by client, and refuses anyone without a token. The token also
  carries the reviewed action digests.
- **Catalogue.** Exported by the broker and pinned in OmniLink, as principal mode requires.
  A visible change to a tool suspends its grants. Other changes are caught by the digest.
- **Retries.** None for `mutating` actions. If the broker cannot tell whether the service
  acted, the outcome is unknown, and it says so.

| Situation | What the agent sees |
| --- | --- |
| No grant, or bad arguments | `TOOL_NOT_PERMITTED`, `INVALID_ARGUMENTS` |
| Broker not running | `UPSTREAM_UNAVAILABLE` |
| The action changed since the token was issued | `UPSTREAM_TOOL_ERROR`: `action_changed` |
| The action needs approval, or was denied | `UPSTREAM_TOOL_ERROR`: `approval_required` or `approval_denied` |
| Store locked or unreachable, access refused, or entry missing | `UPSTREAM_TOOL_ERROR`: `credential_unavailable` |
| The service refused the request | `UPSTREAM_TOOL_ERROR`, with the status code only |
| The broker sent the request and got no clear answer | `UPSTREAM_TOOL_ERROR`, saying the outcome is unknown |
| OmniLink lost the broker during the call | `OUTCOME_UNKNOWN` |

The broker's own codes reach the agent only with `error_text: true` on the upstream, so the
setup must set it.

**Audit.** OmniLink records each call as it does now. The broker keeps its own log: time,
client, action, digest, approval, outcome and the service's status code. Neither holds a
credential, an entry name or a response body.

## What this protects, and what it does not

| Threat | Protected? |
| --- | --- |
| A password in a conversation, a model provider's logs or OmniLink's logs | Yes |
| A tricked agent using a credential somewhere else | Yes: destinations are fixed |
| A tricked agent running an action it was granted | `mutating`: needs the owner's approval. Read-only: **no**, so grant few |
| An edited action running under an old approval | Yes, unless the editor can also issue tokens, as the broker's own user can |
| A service that returns its own credential in a changed form | Partly: the allowlist limits it |
| A program running as the vault owner's user, or as root | **No** |

The last row matters most. KeePassXC's socket, the broker's association and its approvals
belong to the owner's account. **An agent with a shell on that account can bypass the
broker**: it can ask KeePassXC directly, or approve its own action. So can an OmniLink client
granted shell tools for that machine.

To make the boundary real:

- do not grant shell or file tools on the KeePassXC machine to clients that should only use
  actions, and run local agents under another OS user, without `sudo`;
- or keep credentials for unattended use in OmniLink Vault, on a machine agents have no
  shell on.

One KeePassXC database can serve both people and agents. The association covers the whole
database, so the broker's own action list is what limits agents to certain entries.

## Which store for which credential

| | KeePassXC | OmniLink Vault |
| --- | --- | --- |
| Works with nobody present | No: needs an unlocked desktop session | Yes |
| The owner approves each `mutating` action | Yes | Yes, through the broker; not with gateway injection |
| People edit it in an application they know | Yes | Dashboard or command line |
| Best for | Personal accounts, occasional actions | Services and scheduled work |

Moving an action from one to the other needs the owner's review and no change to agents.

## Steps and gates

Each gate must pass in full before the next step starts.

| Step | Work | Gate |
| --- | --- | --- |
| K0 | A KeePassXC client: socket, association, one exact lookup | Tested against real KeePassXC with a throwaway database: locked, closed, prompt unanswered, prompt refused, two entries for one URL |
| K1 | The broker with a test service | A known credential never appears in any result, error or log, including when the service echoes it, redirects, fails or times out. Changing any field of an action blocks it until a new token is issued. A `mutating` action never runs without its own approval, even when KeePassXC releases the entry without asking |
| K2 | Behind OmniLink in principal mode | Two clients with different grants; a revoked client; a changed action with an unchanged tool definition; one client's approval is useless to another; a restart of each part |
| K3 | The OmniLink Vault source | The acceptance test in [One action, either store](#one-action-either-store) |
| K4 | One real, low-risk, read-only service | The owner's review after a period of normal use. `mutating` actions on real services need a separate decision |

## Decisions

Accepted in principle on 2027-01-02, pending independent review of this revision.

| | Question | Decision |
| --- | --- | --- |
| KB-1 | A separate broker, or a credential source in the gateway? | A separate broker. No new dependency in ContextBridge |
| KB-2 | HTTPS actions only in version 1? | Yes |
| KB-3 | Should the broker be able to create or change entries? | Not in version 1. People do that in KeePassXC |
| KB-4 | Write a new KeePassXC client, or fix an existing one? | A new, small one. It needs only association and lookup |
| KB-5 | How are `mutating` actions confirmed? | By the broker's own approval of the exact operation. KeePassXC's prompt is separate and never enough |
| KB-6 | Which service first? | One read-only action |
| KB-7 | Does the dedicated connectors work come first? | No. The two are independent |
