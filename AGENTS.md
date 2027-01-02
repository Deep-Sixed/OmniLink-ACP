# Working on OmniLink ACP

Instructions for every AI assistant and other contributor.

**Public is where OmniLink is built and managed. Private is where the maintainer operates
their own installation.** This repository is **public**. A separate, private downstream
repository imports its milestones. Nothing flows automatically from downstream to here.

## Where work is recorded

All primary project work is done and recorded here. Default any new work to this repository.

| Here | Downstream only |
|---|---|
| Features, fixes, refactoring and dependency updates | Imported public milestones |
| Architecture and design decisions | Personal infrastructure and customizations |
| Roadmaps, milestones and release management | Production deployment and recovery |
| Project coordination and decision records | Environment-specific configuration |
| Issues, enhancements and bug tracking | Confidential security fixes pending disclosure |
| Testing, qualification and documentation | Private operational records |
| Shared AI assistant instructions and handoffs | |

- The roadmap, release state and decision history are in the
  [project decision record](https://github.com/Deep-Sixed/OmniLink-ACP/issues/46). Read it before touching a release, a tag or a pull
  request it lists, and update it when the maintainer decides something.
- If a record has both kinds of content, put the project part here, without the private
  details, and keep the rest in a separate downstream record. Do not mention here that
  confidential work exists.

## The flow

1. Branch from the latest `main`. One branch and one pull request per change.
2. Run the tests for what you changed, then open a pull request against `main`.
3. The `gateway` workflow must pass: `test-local` and `test-core`, on Python 3.12, 3.13
   and 3.14.
4. The maintainer reviews and merges.
5. For a milestone, the maintainer tags `vX.Y.Z` on `main` and publishes a GitHub Release
   for it. Only a plain `vX.Y.Z` tag is imported downstream. A pre-release uses a suffix,
   such as `v1.2.0-rc.1`, and is not imported.

## Rules

- **Never push to `main`**, and never merge, tag or publish a release unless the maintainer
  asks for it.
- **Never merge with failing, cancelled or missing checks**, and never skip, disable or
  weaken a test to get them green.
- **Everything here is public:** code, tests, branch names, commit messages, pull requests
  and comments. Never include:
  - credentials, tokens or keys, even expired ones;
  - real host, device, domain or user names, addresses or email addresses;
  - production configuration, deployment details, or text copied from a private
    repository.

  Use placeholders such as `desktop`, `workstation`, `alice`, `127.0.0.1` and
  `gateway.example.com`.
- **Never push a branch from a private repository here.** It carries that repository's
  history. Apply only the change itself, on a fresh branch from `main`, and check every
  line first.
- **Security fixes:** do not describe an unfixed vulnerability in a public issue, commit
  or pull request, and do not push a fix for one without the maintainer's go-ahead.
  Pushing any branch makes the problem public, and running gateways may need the fix
  first. Tell the maintainer privately.
- **Database migrations:** never edit a migration in `src/omnilink/core/store.py` that is
  already on `main`, not even its comments. Add a new one.
- Add tests with a change in behaviour, and update the documentation it affects.

## Running the tests

Use Linux and Python 3.12 to 3.14, in a virtual environment:

```sh
python -m pip install -e '.[test,browser]'
python -m playwright install chromium
npm ci --prefix tests/interop --ignore-scripts
python -m venv .venv/legacy
.venv/legacy/bin/python -m pip install -r tests/contextbridge-requirements.txt
OMNILINK_LEGACY_PYTHON="$PWD/.venv/legacy/bin/python" python -m pytest -q
```

The `legacy` environment has the previous MCP SDK. ContextBridge needs it, and it provides
real 2025-11-25 clients and servers. `OMNILINK_TEST_CLIENT=2026-07-28` and
`OMNILINK_TEST_UPSTREAM=legacy` run the same tests with the other MCP version on that side.

Tests that need bubblewrap, OpenBao, Vault, Node, a browser or the `legacy` environment are
skipped when these are missing, so check the skip count before calling a run complete. CI runs
them all; [the workflow](.github/workflows/ci.yml) shows the setup.
