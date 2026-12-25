# Working in this repository

This is **OmniLink ACP**, the public repository. All general development happens here:
features, bug fixes, tests, documentation and dependency updates. The maintainers import
tagged milestones into a separate private repository for their own deployment; nothing in
this repository depends on it, and nothing flows from it to here.

## Where a change goes

| Change | Where |
|---|---|
| Features, bug fixes, shared tests, dependency updates, public docs | here |
| A host's own deployment, runners, credentials or private configuration | not here |

If a task needs any of the second row, say so and stop: do not add it here, even as an
example. Work in the repository you were started in.

## The path to a release

1. Work on a feature branch and open a pull request against `main`.
2. GitHub-hosted CI (`.github/workflows/ci.yml`) must pass: the core, browser, sandbox,
   vault and cross-SDK jobs. Do not skip, disable or quarantine a test to get it green.
3. The owner reviews and merges to `main`.
4. The owner tags a milestone `vX.Y.Z` on `main`. Only the owner creates tags; a tag is
   what the downstream import picks up, so never move or delete one.

Nothing in this repository deploys anything, and no workflow here writes to another
repository.

## Commits and pull requests

- Each pull request does one thing, with its tests; each commit message says why.
- Keep the history mergeable: no force-pushes to `main`, and no rewriting of commits that
  are already on `main` or in a tag.

## Never

- Commit hostnames, IP addresses, device or machine names, account names, credentials,
  tokens, internal URLs or deployment configuration, in code, tests, docs, commit
  messages or pull request text. Tests and examples use reserved names and addresses
  (`example.com`, `127.0.0.1`, `192.0.2.0/24`).
- Refer to private issues, pull requests, documents or reviews.
- Merge to `main`, create a tag or publish a release without the owner's go-ahead, or
  merge while CI is failing.
