# Using credentials without showing them: a KeePassXC broker

Status: **Proposed.** A design for review. Nothing here is built, approved or scheduled.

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

So the shared adapter mostly exists: it is the gateway. What is missing is a component that
can use a KeePassXC entry.

## Proposal

Add a **broker**: a small MCP server on the machine where KeePassXC runs. OmniLink
registers it as an ordinary upstream.

```text
agent ──> OmniLink ──────────────────────────> service      credential from OmniLink Vault
          identity, grants,                                 (exists today)
          guardrails, audit
             │
             └──> broker ─────────────────────> service      credential from KeePassXC
                  on the KeePassXC machine                   (new)
                     │
                     └──> KeePassXC, unlocked by its owner
```

- **OmniLink decides who may ask.** Each action is a normal capability, granted per client.
- **The broker decides what can happen.** It offers only the actions its operator defined.
- **The credential stays on the KeePassXC machine.** It goes from KeePassXC to the service,
  and OmniLink never receives it.

It would live in `clients/keepassxc-broker/`, installed separately like the MCPFS bridge.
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
  "entry": {"url": "https://reports.example.com", "uuid": "00000000000000000000000000000000"},
  "request": {
    "method": "POST",
    "url": "https://reports.example.com/api/jobs/{job}/restart",
    "auth": {"header": "Authorization", "scheme": "Bearer", "field": "password"}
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

## Talking to KeePassXC

The broker uses KeePassXC's browser integration protocol. The owner enables it and approves
the broker's association once.

These requirements come from trying an existing MCP server with KeePassXC 2.8.0 on Linux:

| Seen | Requirement |
| --- | --- |
| The socket is `org.keepassxc.KeePassXC.BrowserServer` in the runtime directory. That server looked only for `kpxc_server` and failed | Look for both, and accept a configured path |
| A read got no answer for about two minutes, probably because of an unanswered access prompt | Use a deadline. Report "waiting for the owner", not a fault |
| After the timeout it reconnected and repeated the request without repeating the association check. KeePassXC answered "association failed" | Check the association on every connection. Never resend after a timeout |
| It accepts the next message on the socket as the answer, whatever that is | Match each answer to its request |

A locked or closed vault makes actions unavailable. The broker never stores the master
password and never tries to unlock the vault.

**Access prompts.** KeePassXC can ask its owner before releasing an entry, and can remember
the answer. Asking each time gives a person the final say but rules out unattended use.
The choice belongs to the owner, per entry.

## Between OmniLink and the broker

- **Transport.** Loopback when both are on one machine. Otherwise HTTPS with the upstream's
  `tls` settings (`ca_file`, `client_cert`) and its exact address in `allow_private`. Plain
  HTTP beyond loopback is already refused.
- **Identity.** Principal mode: each client has its own broker token, held by OmniLink. The
  broker can then log and limit by client, and refuses anyone without a token.
- **Catalogue.** Pinned, as principal mode requires. A changed action suspends its grants
  until they are reviewed.
- **Retries.** None for `mutating` actions. If the broker cannot tell whether the service
  acted, the outcome is unknown, and it says so.

| Situation | What the agent sees |
| --- | --- |
| No grant, or bad arguments | `TOOL_NOT_PERMITTED`, `INVALID_ARGUMENTS` |
| Broker not running | `UPSTREAM_UNAVAILABLE` |
| Vault locked, access refused, or entry missing | `UPSTREAM_TOOL_ERROR`. The upstream needs `error_text: true` to show which |
| The service refused the request | `UPSTREAM_TOOL_ERROR`, with the status code only |
| The broker sent the request and got no clear answer | `UPSTREAM_TOOL_ERROR`, saying the outcome is unknown |
| OmniLink lost the broker during the call | `OUTCOME_UNKNOWN` |

**Audit.** OmniLink records each call as it does now. The broker keeps its own log: time,
client, action, outcome and the service's status code. Neither holds a credential, an entry
name or a response body.

## What this protects, and what it does not

| Threat | Protected? |
| --- | --- |
| A password in a conversation, a model provider's logs or OmniLink's logs | Yes |
| A tricked agent using a credential somewhere else | Yes: destinations are fixed |
| A tricked agent running an action it was granted | **No.** Grant few actions, and use prompts or rate limits for risky ones |
| A service that returns its own credential in a changed form | Partly: the allowlist limits it |
| A program running as the vault owner's user, or as root | **No** |

The last row matters most. KeePassXC's socket and the broker's association file belong to
the owner's account. **An agent with a shell on that account can bypass the broker** and ask
KeePassXC directly, and so can an OmniLink client granted shell tools for that machine.

To make the boundary real:

- do not grant shell or file tools on the KeePassXC machine to clients that should only use
  actions, and run local agents under another OS user, without `sudo`;
- or keep credentials for unattended use in OmniLink Vault, on a machine agents have no
  shell on.

One KeePassXC database can serve both people and agents. The association covers the whole
database, so the broker's own action list is what limits agents to certain entries.

## Which store for which credential

| | KeePassXC and the broker | OmniLink Vault |
| --- | --- | --- |
| Works with nobody present | No: needs an unlocked desktop session | Yes |
| A person can approve each use | Yes | Yes for agents' vault operations; not for injected credentials |
| People edit it in an application they know | Yes | Dashboard or command line |
| Best for | Personal accounts, occasional actions | Services and scheduled work |

Moving a service from one to the other changes its registration and grants, not the way
agents ask for actions.

## Steps and gates

Each gate must pass in full before the next step starts.

| Step | Work | Gate |
| --- | --- | --- |
| K0 | A KeePassXC client: socket, association, one exact lookup | Tested against real KeePassXC with a throwaway database: locked, closed, prompt unanswered, prompt refused, two entries for one URL |
| K1 | The broker with a test service | A known credential never appears in any result, error or log, including when the service echoes it, redirects, fails or times out |
| K2 | Behind OmniLink in principal mode | Two clients with different grants; a revoked client; a changed action; a restart of each part |
| K3 | One real, low-risk, read-only service | The owner's review after a period of normal use |

## Decisions for the maintainer

| | Question | Recommendation |
| --- | --- | --- |
| KB-1 | A separate broker, or a credential source in the gateway? | A separate broker |
| KB-2 | HTTPS actions only in version 1? | Yes |
| KB-3 | Should the broker be able to create or change entries? | No. People do that in KeePassXC |
| KB-4 | Write a new KeePassXC client, or fix an existing one? | A new, small one. It needs only association and lookup |
| KB-5 | Ask the owner on every use, or allow remembering? | Keep asking for entries that `mutating` actions use; the owner chooses for the rest |
| KB-6 | Which service first? | One read-only action |
| KB-7 | Does the dedicated connectors work come first? | No dependency found. The maintainer sets the order |
