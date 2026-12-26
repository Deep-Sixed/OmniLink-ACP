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

## Experimental clients

Experimental: use OmniLink from any shell-capable agent or script on Linux, with the same
authorization and auditing.

[`clients/mcpfs-bridge`](clients/mcpfs-bridge/README.md) is a prototype that lets
stdio-only MCP clients, such as mcpfs, use OmniLink. It is not part of the gateway, and
installing `omnilink-acp` does not install it.

## Development

The [CI workflow](.github/workflows/ci.yml) runs the core, browser, sandbox,
vault and cross-SDK tests on GitHub-hosted Ubuntu machines. It includes the
system dependencies and test commands for each group. The OpenBao helpers
under `deploy/` support integration tests and use example addresses.

Mission profiles are reusable, administrator-defined sets of permissions (upstreams,
capabilities and agents bound to reviewed authority, explicit denies, ContextBridge device
limits and scope templates), versioned and assigned to principals, with individual
restrictions and permission mirroring between principals. Every change is planned first, and
one that expands anyone's permissions commits only with the review token of its exact plan;
see [Mission profiles](docs/mission-profiles.md).

See the [collaboration contracts](docs/agent-collaboration-contracts.md)
for the versioned JSON schemas. This project is alpha software.

OmniLink ACP was developed in a private repository before its public release in
December 2026. This repository's history begins with that release.

## License

[MIT](LICENSE). The bundled Archivo fonts carry their own
[Open Font License](src/omnilink/dashboard/ARCHIVO-OFL.txt).
