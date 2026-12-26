# Errors MCP clients see

When OmniLink ACP refuses a tool call, or the call fails, the MCP client gets a tool
error. Its text is a JSON envelope:

```json
{"error": {"code": "DEVICE_NOT_AVAILABLE",
           "message": "The requested device does not exist or is not available to this client; nothing was sent"}}
```

- **`code`** is stable, so an agent can act on it. It tells the agent what happened
  and, where OmniLink knows, whether the request left the gateway.
- **`message`** is OmniLink's own fixed text for that code, with one exception:
  `UPSTREAM_TOOL_ERROR` carries the upstream tool's own text, after the guardrails, when
  there is any and the upstream's settings allow it: by default, only an upstream given no
  credential (`error_text` in the README). Internal reasons are never passed on. They stay in the audit log.
- Existing messages are kept, so a client that matched on the old text
  (`Tool is not permitted`, `Gateway is busy; retry later`, `Upstream returned a tool error`,
  `Upstream invocation failed`) still finds it.

The table is `ERROR_CODES` in `src/omnilink/front.py`. Every MCP tool error OmniLink
raises comes from it, including errors from the `search` profile's `omnilink_search`
and `omnilink_call`. The A2A facade and vault tools keep their own plain errors, and a
name called directly that is no tool gets the MCP library's plain `Unknown tool: …`.

## Codes

"Not sent" means OmniLink guarantees that the request never reached the upstream, so
the call is safe to retry once the cause is fixed.

| Code | Meaning | Sent? |
| --- | --- | --- |
| `GATEWAY_NOT_READY` | The gateway's configuration is not applied | No |
| `TOOL_NOT_PERMITTED` | The caller may not call this tool, or `omnilink_call` was given a name that is no tool | No |
| `INVALID_ARGUMENTS` | The caller may call the tool, but the arguments do not match its input schema. Input is checked only after authorization, so this never reveals a hidden tool | No |
| `GATEWAY_BUSY` | Too many calls in flight, in total or for this caller | No |
| `DEVICE_NOT_AVAILABLE` | ContextBridge: the named device does not exist or is not in the caller's delegation. The two cases read the same, so devices cannot be enumerated | No |
| `DELEGATION_UNAVAILABLE` | ContextBridge: the caller has no usable delegation for this upstream revision, or its token could not be refreshed | No |
| `CREDENTIAL_UNAVAILABLE` | A principal-mode upstream: the caller has no usable credential | No |
| `UPSTREAM_UNAVAILABLE` | The upstream could not be reached, or refused the session | No |
| `DEADLINE_EXCEEDED` | The call's deadline passed before it was sent | No |
| `NOT_SENT` | Any other failure before sending | No |
| `UPSTREAM_TOOL_ERROR` | The upstream ran the tool and reported an error. The message is the tool's own text, if there is any to show | Yes |
| `UPSTREAM_ERROR_WITHHELD` | The upstream reported an error that a guardrail withheld | Yes |
| `UPSTREAM_HTTP_ERROR` | A REST operation answered with a non-2xx status, named in the message | Yes |
| `UPSTREAM_GRPC_ERROR` | A gRPC method answered with a status, named in the message | Yes |
| `RESULT_INVALID` | The upstream answered, but its result was not accepted: it does not match the output schema, is not valid MCP content, or is a device listing OmniLink does not recognize | Yes |
| `RESULT_TOO_LARGE` | The upstream's result is over the size limit | Yes |
| `RESULT_WITHHELD` | A guardrail withheld the result | Yes |
| `OUTCOME_UNKNOWN` | The call may have reached the upstream, but its outcome is unknown, for example after a deadline or an adapter fault. Check before retrying a call that changes anything | Unknown |
| `UPSTREAM_INVOCATION_FAILED` | Anything else | Unknown |

## What this changes for callers

- **A nonexistent device on a ContextBridge tool.** This used to be
  `Upstream invocation failed`, although OmniLink refused it before anything reached
  ContextBridge. It is now `DEVICE_NOT_AVAILABLE`.
- **Invalid arguments from a caller allowed to call the tool.** These used to be
  `Tool is not permitted`. They are now `INVALID_ARGUMENTS`. A caller who may not call
  the tool still gets `TOOL_NOT_PERMITTED`, whatever its arguments.
- **Timeouts and adapter faults.** These used to be `Upstream invocation failed`. They
  are now `OUTCOME_UNKNOWN`.

## Not changed

- **Which upstream text is shown.** The same tool error text reaches callers as before,
  now as the envelope's `message`.
- **The audit log** records the same reasons as before.
