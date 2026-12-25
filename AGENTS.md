# Working on OmniLink ACP: rules for every AI assistant

All general development happens in this repository: features, fixes, refactoring, tests,
documentation and dependency updates. It is **public**. A separate downstream repository
holds the maintainer's own deployment and imports this one's milestones.

## The flow

1. Branch from the latest `main` and open a pull request against `main`.
2. The `gateway` workflow must pass: `test-local` and `test-core`, on Python 3.12, 3.13
   and 3.14.
3. The maintainer reviews and merges.
4. For a milestone, the maintainer tags a commit on `main` as `vX.Y.Z`. The tag is what
   downstream imports, with or without a GitHub Release. Other tags, such as `v1.0.0-rc1`,
   are not imported.

## Rules

- **Never push to `main`**, and never merge, tag or publish a release unless the maintainer
  asks for it.
- **Never merge with failing, cancelled or missing checks**, and never skip or weaken a test
  to get them green.
- **Everything here is public, including branches, commit messages, pull requests and
  comments.** Never include credentials, real host, device or domain names, private
  addresses, accounts, deployment details, or text copied from a private repository. In
  examples use names such as `workstation`, `desktop` and `vault.example.com`.
- **Never push a branch from a private repository here:** it carries that repository's
  history. Apply only the change itself, and check every line first.
- **Do not publish the details of an unfixed vulnerability.** Tell the maintainer privately.
- Add tests with a change in behaviour, and update the documentation it affects.

## Running the tests

```sh
python -m pip install '.[test,browser]'
python -m playwright install chromium
python -m pytest -q
```

Tests that need bubblewrap, OpenBao, Vault or Node are skipped when these are missing. CI
runs them all; `.github/workflows/ci.yml` shows the setup.
