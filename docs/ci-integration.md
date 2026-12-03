# ci integration

## github actions

### using the official action (recommended)

```yaml
name: unsafe-budget

on: [push, pull_request]

jobs:
  unsafe-budget:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: cyberwitchery/unsafe-budget@cae2a755e7dbfa48f96f887b6012bf60d1446f2e # v0.6.0
        with:
          mode: check
```

the action downloads a pre-built release binary for the current runner and
runs `unsafe-budget` directly (no `cargo install` required). pin the action to
a commit. the action installs the release that matches that commit's
`Cargo.toml`, so dependabot updates the action and the binary together by
changing only `uses:`.

inputs:

- `mode`: `scan`, `check`, `update`, or `plugins` (default: `check`)
- `args`: additional cli args, split on whitespace (default: empty)
- `version`: release tag or `latest` (default: the action's package version)
- `repository`: release source repo (default: `cyberwitchery/unsafe-budget`)
- `working-directory`: execution directory (default: `.`)
- `verify`: check the downloaded archive's build provenance with
  `gh attestation verify` before running it (default: `true`). releases up to
  and including v0.5.1 are not attested and need `verify: false`.
- `token`: token for resolving `latest` and verifying attestations
  (default: `github.token`)
- `lock-artifact`: when `check` finds a violation, run `update` and upload the
  new lock under this artifact name (default: `unsafe-budget-lock`, empty
  disables it)

the upload happens only when `update` changed a committed `unsafe-budget.lock`.
a repository without a committed lock, or a caps-mode violation, whose fix is
the config rather than the lock, uploads nothing. the action's `lock` output is
the path of the uploaded lock, empty otherwise.

### accepting a violation

unsafe counts depend on the platform (architecture-specific code in
dependencies), so `unsafe-budget update` on a laptop writes a different lock
than the ci runner checks. on a violation the action keeps the runner's lock
as the `unsafe-budget-lock` artifact. after reviewing the new unsafe, accept it
from a clone of the repository:

```sh
scripts/accept-unsafe.sh <pr>
```

the script, in this repository, prints each changed unit, asks, then commits
the artifact's lock to the pull request's branch and pushes. it needs `gh` and
an `unsafe-budget` binary at least as new as the release that wrote the
artifact's lock, on `PATH` or named by `UNSAFE_BUDGET`: it compares the locks
with `unsafe-budget lock-diff`. it refuses a branch that moved since the
failing run, and refuses a lock whose analyzer or scope differs from the
committed one. a new tool version is shown, not refused.

example with extra flags:

```yaml
- uses: cyberwitchery/unsafe-budget@cae2a755e7dbfa48f96f887b6012bf60d1446f2e # v0.6.0
  with:
    mode: check
    args: --analyzer cargo_geiger --no-deps
```

the `cargo_geiger` analyzer runs `cargo geiger`, so install cargo-geiger in an
earlier step.

### installing via cargo

```yaml
name: unsafe-budget

on: [push, pull_request]

jobs:
  unsafe-budget:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: dtolnay/rust-toolchain@stable

      - name: install unsafe-budget
        run: cargo install unsafe-budget

      - name: check unsafe budget
        run: unsafe-budget check
```

### with baseline update on main

```yaml
name: unsafe-budget

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: dtolnay/rust-toolchain@stable

      - name: install unsafe-budget
        run: cargo install unsafe-budget

      - name: check unsafe budget
        run: unsafe-budget check

  update-baseline:
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: dtolnay/rust-toolchain@stable

      - name: install unsafe-budget
        run: cargo install unsafe-budget

      - name: update baseline
        run: |
          unsafe-budget update
          if [ -n "$(git status --porcelain unsafe-budget.lock)" ]; then
            git config user.name "github-actions[bot]"
            git config user.email "github-actions[bot]@users.noreply.github.com"
            git add unsafe-budget.lock
            git commit -m "chore: update unsafe-budget baseline"
            git push
          fi
```

## gitlab ci

```yaml
unsafe-budget:
  image: rust:latest
  script:
    - cargo install unsafe-budget
    - unsafe-budget check
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

### with baseline update on main

```yaml
stages:
  - check
  - update

unsafe-budget-check:
  stage: check
  image: rust:latest
  script:
    - cargo install unsafe-budget
    - unsafe-budget check

unsafe-budget-update:
  stage: update
  image: rust:latest
  only:
    - main
  script:
    - cargo install unsafe-budget
    - unsafe-budget update
    - |
      if [ -n "$(git status --porcelain unsafe-budget.lock)" ]; then
        git config user.name "GitLab CI"
        git config user.email "ci@gitlab.com"
        git add unsafe-budget.lock
        git commit -m "chore: update unsafe-budget baseline"
        git push "https://gitlab-ci-token:${CI_JOB_TOKEN}@${CI_SERVER_HOST}/${CI_PROJECT_PATH}.git" HEAD:main
      fi
```

## caching

### github actions

```yaml
- uses: Swatinem/rust-cache@v2
```

### gitlab ci

```yaml
unsafe-budget:
  image: rust:latest
  cache:
    key: cargo
    paths:
      - .cargo/
      - target/
  variables:
    CARGO_HOME: $CI_PROJECT_DIR/.cargo
  script:
    - cargo install unsafe-budget
    - unsafe-budget check
```

## exit codes

| code | meaning |
|------|---------|
| 0 | check passed |
| 1 | runtime error |
| 2 | budget violation |

exit code 2 distinguishes budget violations from other errors.

## sarif + github code scanning

upload results to github code scanning for inline annotations on pull requests:

```yaml
name: unsafe-budget sarif

on: [push, pull_request]

jobs:
  unsafe-budget:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: dtolnay/rust-toolchain@stable

      - name: install unsafe-budget
        run: cargo install unsafe-budget

      - name: scan and emit sarif
        run: unsafe-budget scan --format sarif --details > results.sarif

      - name: upload sarif
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

### ingesting sarif from other tools

use the sarif analyzer to apply budget logic to output from any sarif-producing tool:

```yaml
- name: run clippy and produce sarif
  run: cargo clippy --message-format=json -- -W unsafe_code | clippy-sarif > clippy.sarif

- name: check unsafe budget from sarif
  run: unsafe-budget check --analyzer sarif --manifest-path clippy.sarif --sarif-rule unsafe_code
```

without `--sarif-rule` (or `sarif_rules` in the config), every result the tool reports counts as unsafe, so a clippy run charges every lint to the budget.

## tips

- commit `unsafe-budget.lock` to your repository
- run `unsafe-budget update` locally before first ci run
- use `--format json` for machine-readable output
- use `--no-deps` to ignore dependencies
