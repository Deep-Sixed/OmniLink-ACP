# OmniLink ACP

[![Gateway tests](https://github.com/Deep-Sixed/OmniLink-ACP/actions/workflows/ci.yml/badge.svg)](https://github.com/Deep-Sixed/OmniLink-ACP/actions/workflows/ci.yml)

OmniLink is a self-hosted agent control plane. It gives AI clients a single gateway
to tools and services over MCP, A2A, REST and gRPC. Administrators can register
services, grant individual capabilities, review approvals and audit calls.

## Try it locally

Use Linux and Python 3.12–3.14. From this checkout, run

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
omnilink --help
omnilink-admin --help
omnilink --new-client-token
```

Keep the generated bearer token with the client. Put only its SHA-256 digest
in a local `gateway.json`. This example assumes an MCP server is already
listening at the loopback address below and exposes a tool called `search`.

```json
{
  "clients": [
    {"id": "demo", "token_sha256": "<replace with 64 hex digits>", "allow": ["mcp:docs/search"]}
  ],
  "servers": [
    {"namespace": "docs", "transport": "http", "url": "http://127.0.0.1:9100/mcp", "allow_private": true}
  ]
}
```

Start the gateway with `omnilink --config gateway.json --port 8700`.
Connect the client to `http://127.0.0.1:8700/mcp` with its bearer token.
Keep credentials, databases and local configuration out of version control.

An upstream's own tool error text reaches the caller only when the upstream has no
credential to leak. It is withheld for upstreams with a `credential`, principal-mode
credentials, a ContextBridge delegation, a URL query, or stdio `env` or `pass_env`.
Set `"error_text": true` to show it (redact guardrails still apply), or `false` to
withhold it from an upstream whose arguments or files hold a secret.

## Shell access with MCPFS

On Linux, agents and scripts can use [MCPFS](clients/mcpfs-bridge/README.md)
to discover and run OmniLink tools as shell commands. OmniLink checks permissions
and audits each call under the mount's identity.

Install the bridge separately from `omnilink-acp`. For agents that need separate
permissions or audit trails, use a dedicated OS account and OmniLink principal
for each agent. See the [setup and isolation limits](clients/mcpfs-bridge/qualification.md).

## Bulk permissions

In registry mode, open **Capabilities → Bulk permissions**. Choose one target client,
one upstream and an action. Select tools individually or start with a preset.

- **Grant All** selects missing eligible capabilities in the current catalogue. Future
  tools require another review.
- **Clone Permissions** selects the source client's active direct allows bound to
  the current upstream and tool revisions. This is a one-time selection. It preserves
  existing target grants and leaves out denies, credentials, devices and OAuth consent.
  The target may have different restrictions, so compare the reviewed tools carefully.
- For a ContextBridge upstream named `cb`, **Read-only** selects known inspection,
  search and file-reading tools. **Development** adds file changes and process tools,
  including arbitrary command execution. Use these presets only with a trusted
  catalogue and review the metadata. Tool names alone cannot guarantee behavior.
- **Revoke** removes the selected active capability allows by grant ID. It leaves
  the upstream grant in place.

Review the exact list and confirm. A grant can also enable the required upstream.
Suspended permissions still require the usual approval workflow. The dashboard
rechecks the client list and upstream grants before starting. Each request gets its
own authorization and audit checks. Concurrent changes remain possible during the
batch. If a request fails, earlier changes remain in place and the batch stops.
Refresh **Grants** before retrying, especially after a connection failure.

## Development

The [CI workflow](.github/workflows/ci.yml) runs the core, browser, sandbox,
vault and cross-SDK tests on GitHub-hosted Ubuntu machines. It includes the
system dependencies and test commands for each group. The OpenBao helpers
under `deploy/` support integration tests and use example addresses.

`omnilink-admin backup` also copies the active per-client credentials and ContextBridge
delegation tokens beside the backup, in `0700` directories, and `omnilink-admin restore`
puts them back. Keep a backup where only the service user can read it. Vault logins are
not copied; both commands say how many there are.

See the [collaboration contracts](docs/agent-collaboration-contracts.md)
for the versioned JSON schemas. This project is alpha software.

OmniLink ACP was developed in a private repository before its public release in
December 2026. This repository's history begins with that release.

## License

[MIT](LICENSE). The bundled Archivo fonts carry their own
[Open Font License](src/omnilink/dashboard/ARCHIVO-OFL.txt).
