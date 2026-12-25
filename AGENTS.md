# Working in this repository

This is **OmniLink ACP**, the public repository. All general development happens here:
features, bug fixes, tests, documentation and dependency updates.

## How a change lands

1. Work on a feature branch and open a pull request to `main`.
2. CI (`.github/workflows/ci.yml`, GitHub-hosted) must pass. Run the tests your change
   touches before you push; the CI workflow lists the commands and system dependencies.
3. The owner reviews and merges. Do not merge, approve or push to `main` yourself.
4. The owner marks a milestone by tagging `vX.Y.Z` on `main`. Do not create, move or
   delete tags or releases unless the owner asks.

Nothing here deploys anything. Deployments happen elsewhere, from tagged milestones only.

## Keep it public

Everything in this repository, its history, issues and pull requests is public. Never
add:

- hostnames, IP addresses, device or machine names, account names or paths from a real
  deployment; use `example.com`, `example.test`, `127.0.0.1` and placeholders;
- tokens, keys, passphrases or any other secret, even in tests;
- references to documents, issues or projects that are not in this repository;
- private configuration, or anything copied from a private repository.

If a task needs any of these, it does not belong here: say so and stop.

## Tests

- Add tests with every change, and a regression test with every fix.
- The browser and sandbox tests run in their own CI job. A new test file that drives a
  browser or the stdio sandbox must be added to that job's list **and** to the
  `--ignore` list of the main test job in `ci.yml`.
- Browser tests need Playwright and Chromium. They are skipped without them, unless
  `OMNILINK_REQUIRE_BROWSER=1` is set, which CI does.

## Never

- Skip, disable or weaken a test to make CI pass.
- Rewrite history on `main`, or force-push a branch someone else is working on.
- Weaken a security check (authentication, OAuth redirect validation, sandboxing,
  audit) without the owner asking for it in so many words.
