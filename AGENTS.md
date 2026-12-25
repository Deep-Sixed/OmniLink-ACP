# Working on OmniLink ACP

Instructions for AI assistants and other contributors.

## This repository is public

General development happens here: features, fixes, tests and routine CI. A separate
private deployment repository takes in tagged milestones from this one. Changes never
flow automatically in the other direction.

Never put any of these in code, tests, commit messages, branch names or pull requests:

- credentials, tokens or keys, including expired ones;
- real host names, addresses, device names, user names or email addresses;
- production configuration, or details of private repositories and deployments.

Use placeholders such as `gateway.example.com`, `127.0.0.1` and `alice`.

## Workflow

1. Branch from the latest `main`. Use one branch and one pull request per change.
2. Run the tests for what you changed, then open a pull request. Do not push to `main`,
   even though a commit that has passed CI could be pushed there.
3. All six CI jobs must pass: `test-core` and `test-local` on Python 3.12, 3.13 and 3.14.
   Never skip, disable or weaken a test to get there.
4. Merge only when the owner asks you to.

The owner decides when a milestone is ready and tags it. Do not create tags or releases
unless asked.

## Security fixes

Do not describe an unfixed vulnerability in a public issue, commit or pull request, and
do not push a fix for one without the owner's go-ahead. Pushing any branch makes the
problem public, and running gateways may need the fix first.

## Tests

Use Linux and Python 3.12 to 3.14, in a virtual environment:

```sh
python -m pip install -e '.[test]'
npm ci --prefix tests/interop --ignore-scripts
python -m pytest -q tests/test_core.py
```

Browser tests also need `.[browser]` and `python -m playwright install chromium`.
Sandbox tests need `bwrap`, and vault tests need the OpenBao and Vault binaries.
Tests that lack a tool they need may be skipped, so check the skip count before
calling a run complete. [The CI workflow](.github/workflows/ci.yml) shows the full setup.

## Database migrations

Never edit a migration in `src/omnilink/core/store.py` that is already on `main`, not
even its comments. Add a new one.
