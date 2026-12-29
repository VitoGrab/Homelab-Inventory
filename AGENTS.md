# Repository instructions

## Working agreement

- This tooling currently has one operator. Prefer small, tested commits directly
  to `main`; do not create a branch or pull request for routine fixes,
  incremental features, documentation or tests.
- A temporary branch is justified for a substantial, risky, experimental or
  long-running change that needs isolation before it is usable, or when the
  operator explicitly requests one. Explain the reason before using a branch
  and merge it once the operator accepts the work. Do not squash/rebase a branch
  whose commits are already pinned by the deployment repository.
- Keep commits focused, preserve existing behavior and run the relevant
  regression tests before publishing. Report failures and untested live cases.
  Do not force-push, rewrite published history or silently discard user changes.
- Write code, comments, commit messages and project documentation in English.
  Use the current repository and private deployment documentation as the
  source of truth; distinguish observed, planned and historical configuration.

## Inventory and power safety

- This is the reusable tooling repository. Keep real deployment configuration,
  host/network identifiers, raw reports, credentials, private scripts and
  runtime state in the private Homelab deployment, not in this repository.
  Use synthetic examples and fixtures here.
- Standard collection and discovery stay read-only with respect to power.
  Separate explicit opt-in and execution are required for power operations.
  Preserve authenticated identity checks, live resource/placement/quorum
  checks, graceful shutdown, original-state restoration and recovery journals.
  No automatic hard stops, force, blind retries or bypassing an unfinished
  recovery journal.
- Document accepted tests and limitations in the relevant stage documentation.
  Do not claim a live test passed on a host, platform or power path that has
  not actually been tested by the operator.

## Deployment synchronization

- The private Homelab repository tracks this repository's `main` as its
  `tools` submodule. The upstream notification and downstream sync workflows
  advance the gitlink automatically. Prefer that workflow rather than manually
  bumping the submodule or instructing the operator to check out feature branches.
- Verify that synchronization succeeds after publication. If it does not, check
  the workflow and explain the blocker; do not silently roll back or replace
  a divergent pin. Normal deployment update: `git pull --ff-only` followed by
  `git submodule update --init`.
