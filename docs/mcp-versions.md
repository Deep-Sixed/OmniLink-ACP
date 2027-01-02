# MCP versions

OmniLink serves clients and calls upstreams with two generations of MCP:

- **Up to 2025-11-25**, a client opens a session with `initialize`.
- **2026-07-28** has no session and no `initialize`. Every request carries its protocol
  version and stands alone.

The two sides are independent. OmniLink answers a client in the version it uses, and calls
each upstream in the version that upstream knows:

| Client | Upstream | Works |
| --- | --- | --- |
| 2025-11-25 | 2025-11-25 | Yes |
| 2025-11-25 | 2026-07-28 | Yes |
| 2026-07-28 | 2025-11-25 | Yes |
| 2026-07-28 | 2026-07-28 | Yes |

Authentication, grants, approvals, guardrails and audit are the same in all four. There is
nothing to configure, and one listener serves both kinds of client at the same address.

## Upstreams

- **Choosing the version.** OmniLink asks with `server/discover` and falls back to
  `initialize`. It remembers, until it restarts, which upstreams need `initialize`, and
  asks again whenever it discovers an upstream's tools or fails to open a connection.
- **A server that ignores unknown requests** delays the first connection by 10 seconds,
  after which OmniLink uses `initialize`. One that ends the connection instead is opened
  a second time, with `initialize`. No tool is requested before the version is known, so
  this never repeats a call.
- **Capability revisions do not depend on the version.** Moving an upstream to 2026-07-28
  does not suspend grants, as long as it declares the same tools.
- **Requests for input.** OmniLink cannot ask a user on an upstream's behalf. A call that a
  2026-07-28 upstream answers with `input_required` fails; it is not recorded as completed.
- **Results that are not objects.** 2026-07-28 allows any JSON value as structured content.
  Clients get such a value as `{"result": value}`, without an output schema, because
  earlier versions accept objects only.

## Cancellation

A cancelled call is cancelled at the upstream. The audit log says how much is known:

| Upstream | How it is told | Recorded |
| --- | --- | --- |
| 2025-11-25, stdio or HTTP with a session | `notifications/cancelled`, then `ping` | `cancellation sent` once the ping is answered |
| 2025-11-25, HTTP without a session | `notifications/cancelled` | `cancellation unconfirmed` |
| 2026-07-28, stdio | `notifications/cancelled`, then `server/discover` | `cancellation sent` once that is answered |
| 2026-07-28, HTTP | The response stream is closed | `cancellation unconfirmed`: the protocol has no acknowledgement |

The call's outcome is `uncertain` in every row, because it may have taken effect before it
was cancelled.

## Limits

`--session-limit` (64 by default) bounds what one principal holds open on each MCP
listener: its sessions, and its sessionless requests in progress, `subscriptions/listen`
streams included. One more gets HTTP 503. Requests inside an open session do not count.
`--session-idle-seconds` ends idle sessions; without a session nothing can be idle.

A 2026-07-28 client that makes many calls at once therefore needs a limit at least that
high, where a 2025-11-25 client makes them all in one session.

## A gateway that stops

A 2025-11-25 client whose call is cut off gets the error `-32000`, "Connection closed", where
earlier versions of OmniLink closed the connection without an answer. **It does not say that the
call did not run.** The [mcpfs bridge](../clients/mcpfs-bridge/README.md) reports the outcome as
unknown.

## Private parts of the SDK

The session limit uses none. These remain, because the SDK offers nothing else, and each has
a test that fails if an upgrade changes it:

- `mcp.client.stdio._create_platform_compatible_process`, to record the processes of stdio
  upstreams, so that one that will not exit is killed;
- `fastmcp.Client._disconnect_timeout`, to bound how long closing a connection takes;
- `httpx2.AsyncHTTPTransport._pool`, to connect only to an address that was checked.

## Planned

Each of these is a milestone of its own. None is part of the support described above.

1. **Tool discovery.** Better search over large catalogues, for every client, on top of the
   `search` calling profile.
2. **Code Mode.** A model writes code that calls several tools. It needs a sandbox with no
   network and no credentials, and every call it makes must pass the same grants,
   approvals and audit as a direct one. See the [draft design](code-mode.md).
3. **Skills over MCP.** Skills served by upstreams are instructions from a third party. They
   need review, pinned content and grants of their own.
4. **Step-up authorization.** Asking for more scope or a fresh sign-in at the call that needs
   it, together with OmniLink's own approvals.
5. **Events.** Deferred until there is a need for them. OmniLink relays no events from
   upstreams.
