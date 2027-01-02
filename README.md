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
    {"namespace": "docs", "transport": "http", "url": "http://127.0.0.1:9100/mcp", "allow_private": ["127.0.0.1"]}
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

## MCP versions

OmniLink speaks MCP up to 2025-11-25, which has sessions, and 2026-07-28, which has none.
It negotiates with its client and with each upstream separately, so clients and upstreams
of different versions work together. See [MCP versions](docs/mcp-versions.md) for the
details, the limits and what is planned.

## Shell access with MCPFS

On Linux, agents and scripts can use [MCPFS](clients/mcpfs-bridge/README.md)
to discover and run OmniLink tools as shell commands. OmniLink checks permissions
and audits each call under the mount's identity.

Install the bridge separately from `omnilink-acp`. For agents that need separate
permissions or audit trails, use a dedicated OS account and OmniLink principal
for each agent. See the [setup and isolation limits](clients/mcpfs-bridge/qualification.md).

## Secrets with OmniLink Vault

OmniLink can read its upstream credentials from [OpenBao](https://openbao.org) or HashiCorp
Vault, and let agents use the secrets you grant them, with your approval where you ask for
it. It is off by default. See the [setup guide](docs/vault.md).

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
for the versioned JSON schemas, [OAuth clients and redirect URIs](docs/oauth.md)
for remote OAuth configuration, and the
[dedicated connectors design and roadmap](docs/dedicated-connectors.md)
for the planned connector framework and rollout milestones. This project is alpha software.

OmniLink ACP was developed in a private repository before its public release in
December 2026. This repository's history begins with that release.

## License

[MIT](LICENSE). The bundled Archivo fonts carry their own
[Open Font License](src/omnilink/dashboard/ARCHIVO-OFL.txt).
