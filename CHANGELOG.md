# changelog

## Unreleased

- fix: the `rustc_unsafe_lint` analyzer counts unsafe code in a `macro_rules!` macro once per call, and the occurrence's message names the call. previously it counted once however often the macro was called, so `check` passed when a call was added. baselines of a project that has such calls, in its own code or a counted dependency, need `unsafe-budget update`.

## [0.6.1] - 2026-12-05

- add: `lock-diff <old> <new>` compares two locks: it prints the analyzer and scope fields that differ, the tool versions and each unit whose count changed, and exits 0 when the counts match, 3 when they differ and 4 when the analyzer or scope differs. `--name-only` prints only the changed units. `scripts/accept-unsafe.sh` compares the locks with it, so it needs `unsafe-budget` on `PATH` (or `UNSAFE_BUDGET` naming it), at least as new as the release that wrote the artifact's lock. previously the script read the locks with awk, so a lock laid out differently from the committed one was refused as another scope.
- add: `sarif_rules` in the config and `--sarif-rule` (repeatable) choose which rule ids count in sarif from other tools; unset, every result with a location counts as before. unsafe-budget's own sarif is unaffected. the lock records the rules, so `check` warns when they differ from the baseline's. in the library, `ScanOpts` and `Scope` have a new `sarif_rules` field.
- fix: `--config` naming a file that does not exist is an error. previously `scan`, `check`, `update` and `plugins` ran with the default config. in the library, `Config::load` fails on a missing file; `Config::load_from_dir` still returns the defaults when the directory has no `unsafe-budget.toml`.
- the library's plugin discovery searches the directories its caller passes instead of reading `PATH`: `plugin::discover_plugins`, `analyzer::get_analyzer` and `analyzer::list_analyzers` take a search path in `PATH` syntax. the cli still searches `PATH`; a `PATH` that is not valid UTF-8 no longer hides every plugin.
- fix: in the library, the `sarif` analyzer's `language()` is `any`, as `plugins` lists it. previously it was `unknown`. a sarif scan's language still comes from the file's runs.
- fix: the per-unit tables in text output line up the same way: `scan`'s KIND column is 10 wide, as in `check`, where it was 12, and the rule under `check`'s caps-mode table is as wide as the table, where it was one dash longer (refs #125).

## [0.6.0] - 2026-11-13

- **breaking:** `--no-deps` and `include_deps = false` are the one setting that leaves dependencies out, and `--workspace-only` is a hidden alias of `--no-deps`. `--include-deps --workspace-only` is a usage error and a config with `workspace_only = true` fails to load, naming `include_deps = false`; both left dependencies out even with `--include-deps`. a config's `workspace_only = false` is ignored. `check --no-deps` against a lock from `update --workspace-only` no longer warns that the scan scope differs, and existing locks need no `update`. locks record `workspace_only` as the opposite of `include_deps`: 0.5.x reads them, but against a lock that leaves dependencies out its `check` warns that the scan scope differs unless it passes both `--no-deps` and `--workspace-only`. `scope.workspace_only` in `--format json` output and the `UNSAFE_BUDGET_WORKSPACE_ONLY` plugin variable are `true` under `--no-deps` or `include_deps = false`, where they were `false`, and `scope.include_deps` and `UNSAFE_BUDGET_INCLUDE_DEPS` are `false` under `--workspace-only`, where they were `true`. `scripts/accept-unsafe.sh` compares the scope a lock reads as, so it accepts a lock this version writes against a 0.5.x lock with the same scope; a copy of the script from 0.5.4 or earlier refuses the pair when the committed lock leaves dependencies out, unless it was written with both flags.
- fix: `plugins` rejects `--format sarif`. previously it printed the json list.
- add: `plugins --config <path>` reads the plugins' `--info` probe timeout from that file.
- fix: the sarif analyzer fails, naming the file, when a run in unsafe-budget's own SARIF has an `unsafe-budget.units` property that is not a list of units. previously it ignored the property and derived the units from the results' paths, so the SARIF of a `cargo_geiger` or `go_geiger` scan, which has counts but no occurrences, read as 0 unsafe.
- fix: the `rustc_unsafe_lint` analyzer lists a workspace member without unsafe code at 0 when dependencies are included, as it already did under `--no-deps`. existing locks need no `update`: `check` reads a unit missing from the lock as 0.
- fix: errors name the file or command they are about. a config or SARIF input that cannot be read or parsed, and a lock that cannot be read or written, is named by its path, and a command an analyzer runs that cannot start, times out or exits non-zero fails as that analyzer, naming the command and showing its stderr. previously a bad `unsafe-budget.toml` printed only `toml parse error: TOML parse error at line 1, column 9`, a truncated SARIF input `json error: EOF while parsing a list`, and a missing `go` `io error: No such file or directory (os error 2)`.
- the library runs the cli's commands: `pipeline::scan`, `pipeline::check` and `pipeline::update`. `budget::check` subtracts `[[ignore]]` entries and rejects a baseline from another analyzer, so it gives the verdict `check` gives for the same inputs; previously it ignored `[[ignore]]` entries. the renderers write to any `io::Write` (`output::write_scan`, `write_check` and `write_plugins` replace `print_scan`, `print_check` and `print_plugins`), a `CheckResult` carries its per-unit deltas, a `PluginAnalyzer` is built with `PluginAnalyzer::new`, and the `app` and `cli` modules and `analyzer::default_analyzer` are gone.

## [0.5.5] - 2026-11-04

- fix: every command, `plugins` included, rejects a config with `mode = "caps"` and no `[caps]` section, or with a `warnings.threshold` outside 0.0 to 1.0, when it loads it. previously only `check` rejected one, after scanning, so `scan` and `update` accepted it and `update` wrote a lock that `check` then refused.
- fix: sarif output lists results in the same order as the json and text details: unit by unit, then by path (`src/foo/bar.rs` before `src/foo.rs`), line and column. occurrences at the same position now sort by message in every format instead of keeping the analyzer's order.
- fix: `scripts/accept-unsafe.sh` accepts a lock written by a newer unsafe-budget and shows the tool version change. previously the first violation after upgrading the action was refused.
- fix: the `rustc_unsafe_lint` analyzer fails the scan when `cargo check` fails, for example on a compile error or on a warning under `RUSTFLAGS="-D warnings"`. the error shows cargo's stderr, which names the crate that failed to compile but not the compiler's error. previously the scan reported the count of whatever cargo checked before it stopped, so a crate depending on the one that failed counted as 0, `check` passed and `update` wrote that count as the baseline.
- fix: the `rustc_unsafe_lint` analyzer keeps the rustflags cargo reads from `.cargo/config.toml` (`[build]`, `[target.<triple>]` and `[target.'cfg(..)']`), `CARGO_BUILD_RUSTFLAGS` and `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`, and adds `--force-warn=unsafe_code` to them. previously, unless `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` was set, it set `RUSTFLAGS`, which made cargo drop those flags: unsafe code behind a `cfg` they set, such as tokio's `tokio_unstable`, went uncounted, and a crate depending on one that needed them to compile counted as 0. baselines written from such a workspace need `unsafe-budget update`.

## [0.5.4] - 2026-10-28

- add: on a budget violation, the github action runs `update` and uploads the runner's lock as the `unsafe-budget-lock` artifact (`lock-artifact` input, `lock` output). `scripts/accept-unsafe.sh <pr>` commits it to the pull request after review.
- fix: when runs in unsafe-budget's own SARIF record one unit both as `workspace` and as `dep`, the sarif analyzer counts it as workspace code whichever run comes first, and `--workspace-only` and `--no-deps` leave the `dep` run's count and results out of it. previously the last run decided the unit's kind and every run counted: when the dependency's run came last, the member's unsafe counted as the dependency's, so `check` passed a workspace cap the member exceeded and `--workspace-only` dropped the member, and when it came first, `--workspace-only` counted the dependency's unsafe as the member's. baselines holding such a unit need `unsafe-budget update`.

## [0.5.3] - 2026-10-25

- fix: a plugin that reports one unit in several `units` rows has those rows added together, and a `workspace` row makes the unit workspace code, as the `rustc_unsafe_lint` and `cargo_geiger` analyzers do. previously only the unit's last row counted, so a plugin reporting `lodash` as 5 and then 2 scanned as 2 and `check` passed a cap of 6, and under `--workspace-only` or `--no-deps` a workspace unit whose last row was a dependency disappeared. baselines written from such a plugin by earlier versions record only the last row: run `unsafe-budget update` after upgrading.
- fix: the github action defaults to its own package version instead of `latest`. after upgrading the action, omit `version` so dependabot updates the action and binary together. explicit release tags and `version: latest` still work.
- fix: the per-unit table in `scan` and `check` text output lines up with its header. previously every column after KIND sat left of its heading.
- fix: the sarif analyzer recognizes a cargo or go dependency cache by the directories cargo and go write, under any `CARGO_HOME`, `GOPATH` or `GOMODCACHE`, instead of only below `.cargo/` and `go/pkg/mod/`. previously a dependency file under `/usr/local/cargo` (the `CARGO_HOME` of the official `rust` docker images), under a `CARGO_HOME` inside the scanned checkout, or under a custom module cache was a workspace unit named after a directory of its path, which `--workspace-only` and the workspace caps counted. baselines holding such units need `unsafe-budget update`, and `[caps.deps]` or `ignore_units` entries naming them need the new name.
- fix: the `go_geiger` analyzer counts a separate module whose path sits below the main module's, such as a nested module with its own `go.mod`, a major version (`example.com/app/v2`) or a locally replaced module (`=> ../lib` or `=> ./lib`), as a dependency. previously every package at or below a main module's path was workspace code, so such a module counted against workspace caps and under `--workspace-only`. in a monorepo, code under such a local `replace` now leaves the workspace caps and `--workspace-only`. baselines written by earlier versions charge such a module to the workspace: run `unsafe-budget update` after upgrading.
- fix: the sarif analyzer counts a unit that a workspace member shares with a same-named dependency as workspace code whichever of their results comes first, and `--workspace-only` and `--no-deps` leave the dependency's results out of it. previously the unit kept the kind of the first result naming it: when the dependency's result came first, the member's unsafe counted as the dependency's, so `check` passed a workspace cap the member exceeded and `--workspace-only` dropped the member, and when the member's result came first, `--workspace-only` counted the dependency's unsafe as the member's. baselines holding such a unit need `unsafe-budget update`.

## [0.5.2] - 2026-10-14

- fix: the `go_geiger` analyzer reads the tables go-geiger actually prints. previously it looked for `file:line:col` lines, which go-geiger only prints under `--show-code` (and that flag panics under current go), so every go scan read 0 unsafe and `check` could never fail. it now counts each package once, by import path, from the tables' LOCAL PACKAGE column, and counts `unsafe.Pointer` uses (go-geiger's default), not `unsafe.Sizeof`, `Offsetof` or `Alignof` as the docs claimed. a package in a module `go list -m` prints, or below one, is workspace code, so `go` must be on `PATH`. go-geiger's default `--max-depth` of 10 left out deeper dependencies; the analyzer now lifts it. go_geiger units carry no line-level details, and a go-geiger that exits non-zero now fails the scan. baselines written by earlier versions record 0: run `unsafe-budget update` after upgrading.
- fix: the go_geiger analyzer no longer fails with `No such file or directory` when `--manifest-path` is a bare `go.mod`.
- fix: text output prints parse warnings when a scan finds no units.
- fix: `--format sarif` output leaves out an unknown line or column instead of writing it as 0, so it validates against the SARIF 2.1.0 schema: a result whose line is unknown has no `region`, and one whose column is unknown has no `startColumn`. previously a SARIF input result without a region or column, or a plugin occurrence with `line` or `col` 0, was written with `startLine`/`startColumn` 0, which the schema rejects. `--details` text prints such an occurrence as `file` or `file:line` instead of `file:0:0`. JSON output still reports an unknown line or column as 0.
- fix: the `cargo_geiger` analyzer works with real cargo-geiger. previously every scan failed: cargo-geiger rejected `--output-format json` and a virtual workspace root, and no cargo-geiger release since 2021 writes the report shape the analyzer read. it now scans each workspace member and its build-dependencies, counts a dependency shared by several members once, tells members from dependencies with `cargo metadata` (so `--workspace-only` keeps the members), passes each member only the features that apply to it, and warns about packages cargo-geiger has no metrics for. a member's count leaves out uncompiled files and the packages nested in its directory, and the analyzer warns when a build script generates unsafe code in a target directory inside a member. it accepts at most one `--targets` entry.
- fix: a dependency's unit name no longer depends on how its path is spelled. a relative path that starts with `vendor/` is a dependency in sarif scans, named like the same path under `%SRCROOT%`: previously `vendor/github.com/pkg/errors/errors.go` was a workspace unit named `vendor` that `--workspace-only` counted, and `vendor/r-efi/src/vendor/intel/console_control.rs` was named `intel`. the sarif analyzer names a non-go file in a go vendor tree after its package, like the `.go` files beside it, instead of after the first directory below `vendor/`, which merged the cgo and assembly files of every `github.com` module into one unit. a go module cache file is named with go's case encoding undone (`github.com/!burnt!sushi/toml` → `github.com/BurntSushi/toml`), as the same module is when vendored. baselines holding such derived names need `unsafe-budget update`, and `[caps.deps]` or `ignore_units` entries naming them need the new name.
- fix: the sarif analyzer names every unit it classifies as a dependency after that dependency: a go module cache file after its module and a `.go` file under `vendor/` after its package path below the innermost `vendor/`, as the go_geiger analyzer does, any other file under `vendor/` after the directory directly below the first `vendor/`, a cargo git checkout after its workspace member or repository instead of the revision, and a registry file reached through a `uriBaseId` after its crate without the version. a file in the cargo registry, a cargo git checkout or the go module cache is named after that package even when a `vendor` directory sits inside or above it. previously every go module cache dependency in a run collapsed into one unit named after the path's first directory (`home`). baselines holding such derived names need `unsafe-budget update`.
- fix: SARIF output writes artifact locations as valid URI references: a path with a space, `%`, `#`, `?`, non-ASCII or similar characters is percent-encoded, and an absolute path becomes a `file:` URI. plain relative paths such as `src/lib.rs` are unchanged. the sarif analyzer decodes these, and `file://localhost/…`, `file:/…` and windows-drive `file:` URIs, back to the file paths `[[ignore]]` entries match.
- fix: the sarif analyzer names a unit derived from a path after the `src` directory nearest the file, and a cargo registry file after its crate without the version, so a checkout under `~/src` no longer names units after the home directory and registry dependencies are no longer all named `registry`. baselines holding such derived names need `unsafe-budget update`.
- fix: the default `rustc_unsafe_lint` analyzer now counts unsafe code in registry and git dependencies, and code under `#[allow(unsafe_code)]` or `#![allow(unsafe_code)]`. previously cargo's `--cap-lints allow` silenced every such dependency, so `deps_unsafe` was always 0 even with `include_deps = true`, and an allow attribute took code out of the budget without an `[[ignore]]` entry. baselines written by earlier versions under-count: after upgrading, `check` reports the newly visible dependency (and allowed workspace) unsafe as violations until `unsafe-budget update` is re-run. dependency counts depend on the scanning platform, because some crates compile different code per architecture: run `update` on the platform CI runs `check` on.
- fix: the `rustc_unsafe_lint` analyzer adds its lint flag to `CARGO_ENCODED_RUSTFLAGS` when that is set. previously cargo ignored the analyzer's `RUSTFLAGS` in that case, so every unit counted 0.
- the github action verifies the downloaded release archive's build provenance attestation with `gh attestation verify` before running it. releases up to and including v0.5.1 are not attested, so pinning one of them needs `verify: false`.
- fix: the github action no longer expands `mode` and `args` inside its shell script, so an input can no longer inject shell commands. `args` is now split on whitespace; shell quoting inside it is no longer interpreted.
- the github action resolves `version: latest` through an authenticated api call (new `token` input), avoiding anonymous rate limits.
- release binaries and the published crate carry github build provenance and sbom attestations.

## [0.5.1] - 2026-09-06

- fix: re-reading unsafe-budget's own SARIF with `--analyzer sarif` now reproduces the scan it was written from. previously the round-trip re-derived each unit's workspace/dependency kind from file paths (shifting `workspace_unsafe`/`deps_unsafe`, the totals `check` gates on), dropped units that had no occurrences (so a `cargo geiger` scan, which reports counts without occurrences, re-read as zero unsafe and passed any budget), dropped every parse warning (so a scan that could not parse its input re-read as a clean scan), and counted a `check` report's budget violations and warnings as unsafe code. SARIF from other tools is read exactly as before.
- fix: when a timeout is configured, a failed read of an analyzer's or plugin's output is now reported as an error instead of being parsed as if it were that process's complete output. previously the bytes read so far — or nothing at all, if the reader died — were counted as-is, undercounting unsafe occurrences and passing a `check` that should have failed.

## [0.5.0] - 2026-08-08

- fix: `[[ignore]]` entries now subtract ignored occurrences from each unit's reported count instead of recomputing the count from surviving occurrences, which undercounted units whose analyzer reports counts without listing every occurrence (only external plugin analyzers produce these).
- fix: unknown keys in `unsafe-budget.toml` (including inside `[caps]`, `[warnings]`, and `[[ignore]]`) are now a hard parse error instead of being silently ignored, so a typo like `defualt` no longer drops a cap. the `unsafe-budget.lock` baseline still tolerates unknown fields.
- fix: SARIF output now records unit names (`logicalLocations`) and the scanned language (`run.properties`), and the sarif analyzer reads them back, so an emit-then-ingest round-trip keeps both instead of re-deriving units from file paths. SARIF from other tools is read as before.
- fix: the sarif analyzer classifies occurrences under dependency caches (`~/.cargo/registry`, `~/.cargo/git`, `vendor/`, `go/pkg/mod/`) as dependencies, so `--workspace-only`/`--no-deps`, dependency caps, and the `deps_unsafe` total now apply to SARIF scans; previously every SARIF unit counted as workspace.
- fix: `--format json|sarif` always includes per-occurrence details and locations; `--details` now only toggles the text renderer's Details section. previously machine-readable output omitted occurrences unless `--details` was passed.
- fix: SARIF files with multiple runs are counted in full; previously only the first run's results were read.
- fix: `--workspace-only` compiles every workspace member; previously only the current package was built, so unsafe code in sibling members counted as zero.
- add `timeout_secs` (config) and `--timeout` (CLI) to bound the built-in external analyzer subprocesses (`cargo geiger`, `go-geiger`, `cargo check`). on Unix the whole subprocess tree is killed, elsewhere only the direct child. off by default; `--plugin-timeout`/`plugin_timeout_secs` take precedence for plugins.
- fix: a configured timeout also bounds the plugin discovery `--info` probe; a probe exceeding the deadline counts as failed and the plugin's language falls back to `unknown`. previously a hung probe blocked `unsafe-budget plugins`, analyzer auto-selection, and scans.
- fix: plugin output is sanitized at the analyzer boundary: the host overrides `analyzer_id` and `scope`, filters dependency units per `--workspace-only`/`--no-deps`, and recomputes `totals`, matching the built-in analyzers. previously a nonconforming plugin could skew totals and baselines and cause persistent scope-mismatch warnings on `check`.

## [0.4.2] - 2026-07-05

- fix: git, sparse-registry, and alternative/private-registry dependencies are now identified by their real crate name instead of `index.crates.io` or `bar?rev=abc`; previously the wrong name never matched the dependency's baseline/cap entry, so it either escaped enforcement or triggered spurious "new unit" violations.
- `--include-deps` and `--no-deps` now conflict at the CLI level, preventing contradictory invocations that previously had undefined behavior.
- fix: `run_cargo_check` no longer swallows unexpected cargo failures (missing toolchain, linker errors, network failures); any non-zero exit with empty stdout is now an error instead of a silent false-negative.

## [0.4.1] - 2026-06-08

- fix: `caps.default` now applies to workspace crates that have no explicit `[caps.workspace]` entry, instead of silently skipping them from budget checks.
- the `check` command now rejects a baseline created with a different analyzer (e.g. a `rustc_unsafe_lint` baseline checked with `cargo_geiger`), which previously caused false passes/failures from mismatched unit names.
- the `go_geiger` analyzer now warns (via `ParseWarning` in the scan output) on malformed output instead of silently mishandling it: lines with bad line/col numbers or fewer than three colon-delimited parts are skipped, and a fallback to an `"unknown"` package is surfaced.

## [0.4.0] - 2026-05-06

- show individual unsafe occurrences in text output with `--details` (grouped by unit, sorted by file/line/col), matching the detail already available in JSON and SARIF.
- `--details` is now respected by the `check` command, not just `scan`.
- SARIF `budget_violation`/`budget_warning` results now carry file-level locations, so GitHub code scanning points to specific files instead of repo-level alerts; near-budget threshold warnings are also emitted (previously dropped).
- track `all_features`/`no_default_features` in the scan scope, and warn to stderr when a `check` scope differs from the baseline (e.g. `--all-features` used during `update` but not `check`), listing which fields changed.
- fix: SARIF language inference no longer misclassifies tools whose names merely contain "go" (django, errgo) as Go; it now requires a word boundary.
- fix: text output no longer panics when truncating unit names that contain multi-byte characters.
- fix: `[[ignore]]` entries no longer zero out all unit counts for analyzers that produce no line-level occurrences (e.g. `cargo_geiger`).
- fix: a failure to read the current directory is now reported as an error instead of silently falling back to `.`.
- remove `Baseline::get_unit()` (superseded by `unit_map()` in 0.3.0).

## [0.3.0] - 2026-04-17

- add an `[[ignore]]` config table to suppress specific file+line occurrences.
- add `plugin_timeout_secs` (config) and `--plugin-timeout` (CLI) to kill hanging plugin subprocesses.
- fix: the SARIF analyzer no longer collapses every `*/src/*.rs` path into a single `src` unit; it now uses the crate/package directory name.
- fix stale `unsafe-gate` references in the SARIF `information_uri` and the Cargo.toml repository URL.

## [0.2.0] - 2026-02-19

- publish pre-built release binaries for Linux/macOS/Windows on version tags, and ship a CycloneDX SBOM with each release.
- add a GitHub composite action (`uses: cyberwitchery/unsafe-budget@<ref>`) for CI use.
- add optional near-budget threshold warnings (`[warnings].threshold`).
- `Analyzer::id` and `Analyzer::language` now return `&str` instead of `&'static str` (relevant to custom analyzer/plugin authors).

## [0.1.1] - 2026-01-29

- SARIF 2.1.0 output (`--format sarif`) for GitHub Code Scanning and IDE integration.
- built-in SARIF analyzer (`--analyzer sarif`) to ingest `.sarif` files from any static analysis tool.

## [0.1.0] - 2026-01-27

initial release.

- unsafe-code budget gate for CI pipelines, in ratchet mode (baseline comparison) or caps mode (explicit limits).
- built-in analyzers (`rustc_unsafe_lint`, `cargo_geiger`, `go_geiger`) with project-type auto-detection from `Cargo.toml`/`go.mod`, plus a plugin system for custom analyzers (`unsafe-budget-plugin-*`).
- works standalone or as a cargo subcommand (`cargo unsafe-budget`).
- text and JSON output; baseline file (`unsafe-budget.lock`) and configuration via `unsafe-budget.toml`.

[0.6.0]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.5.5...v0.6.0
[0.5.5]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/cyberwitchery/unsafe-budget/releases/tag/v0.3.0
[0.2.0]: https://github.com/cyberwitchery/unsafe-budget/releases/tag/v0.2.0
[0.1.1]: https://github.com/cyberwitchery/unsafe-budget/releases/tag/v0.1.1
[0.1.0]: https://github.com/cyberwitchery/unsafe-budget/releases/tag/v0.1.0
[unreleased]: https://github.com/cyberwitchery/unsafe-budget/compare/v0.6.0...HEAD
