# analyzers

## built-in analyzers

### rustc_unsafe_lint

default analyzer for rust projects.

**backend**: `cargo check --message-format=json -vv` with `--force-warn=unsafe_code` added to the rustflags cargo would pass anyway: to `CARGO_ENCODED_RUSTFLAGS` or `RUSTFLAGS` when one is set, and otherwise to whichever of `build.rustflags` and `target.*.rustflags` in cargo's config applies to each target, which the analyzer learns by first checking a throwaway crate from the same directory

with `--targets`, cargo passes these flags to the named targets' units only, so build scripts, proc-macros and build dependencies are checked without the lint and not counted.

**features**:
- counts `unsafe` usage via compiler diagnostics
- counts unsafe code in registry and git dependencies, and code under `#[allow(unsafe_code)]` (exempt a reviewed occurrence with `[[ignore]]` instead)
- counts unsafe code in a crate's own `macro_rules!` macros once per call, even where the call repeats it with `$(…)*`, at its line in the macro (an `[[ignore]]` entry for that line exempts every call); rustc reports none in code from another crate's macros
- distinguishes workspace vs dependency crates
- provides line-level occurrence details
- no additional tools required

**usage**:
```bash
unsafe-budget scan --analyzer rustc_unsafe_lint
```

### cargo_geiger

alternative rust analyzer using cargo-geiger.

**backend**: `cargo geiger --output-format Json --build-dependencies --manifest-path <member>/Cargo.toml`, once per workspace member

each member gets the `--features` it declares, plus `pkg/feature` entries naming it or one of its dependencies; a feature no member has is an error. cargo-geiger takes one target, so `--targets` accepts at most one.

**features**:
- counts unsafe functions, expressions, impls, traits, methods
- more granular than rustc lint
- distinguishes workspace vs dependency crates (build-dependencies included), and counts a dependency shared by several members once
- counts a path package's compiled code only, minus the packages nested in its directory (members, `cargo vendor` output); cargo-geiger 0.11 lists registry code as unused, so a registry package counts all of its code
- warns about packages cargo-geiger reports no metrics for, and about a target directory inside a member when a build script generated unsafe code there other than `extern` blocks and fn pointer types, which cargo-geiger may count as that member's
- requires `cargo install cargo-geiger`; cargo-geiger 0.11 can't read a `version = 4` `Cargo.lock`, an `edition = "2024"` package or `resolver = "3"`, and panics on git dependencies, build-dependencies included, and on `serde` or `serde_core` 1.0.229

**usage**:
```bash
cargo install cargo-geiger
unsafe-budget scan --analyzer cargo_geiger
```

### go_geiger

analyzer for go projects.

**backend**: `go list -m` and `go list -e -deps ./...`, then `go-geiger --max-depth 1000000 ./...`

**features**:
- counts `unsafe.Pointer` uses, go-geiger's default match filter; `unsafe.Sizeof`, `unsafe.Offsetof` and `unsafe.Alignof` are not counted
- reads go-geiger's per-package tables: one unit per package, counted once however many tables list it
- per-package counts only, no line-level occurrence details
- requires go-geiger and `go` on `PATH`

**workspace vs dependency detection**:
- a package `go list` places in a main module (the main module, or each module of a `go.work` workspace) is workspace code
- every other package is a dependency, even one in a module whose path sits below the main module's (a nested module, or `example.com/app/v2`)
- units are named by import path (`golang.org/x/sys/unix`)

**usage**:
```bash
go install github.com/jlauinger/go-geiger@latest
unsafe-budget scan --analyzer go_geiger
```

**example** (scanning a go project):
```bash
# auto-detects go from go.mod
cd my-go-project
unsafe-budget scan

# explicit analyzer selection
unsafe-budget scan --analyzer go_geiger

# skip dependencies
unsafe-budget scan --analyzer go_geiger --no-deps
```

**example output**:
```
unsafe-budget scan
==================
Analyzer: go_geiger
Language: go

Totals:
  Workspace: 3 unsafe
  Dependencies: 570 unsafe
  Overall: 573 unsafe

Per-unit breakdown:
  UNIT                           KIND           UNSAFE
  ----------------------------------------------------
  golang.org/x/sys/unix          dep               570
  example.com/app/inner          workspace           2
  example.com/app                workspace           1
```

### sarif

language-agnostic analyzer that reads SARIF 2.1.0 files produced by any
static analysis tool.

**backend**: reads a `.sarif` file from disk

**features**:
- ingests SARIF output from any tool (clippy, go-geiger, semgrep, codeql, etc.)
- counts every result with a location from another tool, whatever its rule;
  `--sarif-rule <id>` (repeatable) or `sarif_rules` in the config counts only
  the listed rule ids. unsafe-budget's own sarif always counts only its own rule
- infers language from the SARIF tool driver name
- groups results into units based on file paths
- provides line-level occurrence details from SARIF locations; a location
  without a `region` or `startColumn` has line or column `0` (unknown)
- no external tools required beyond the one that produced the SARIF file

**usage**:
```bash
# first, produce a sarif file with your tool of choice. `unsafe_code` is
# allow-by-default, so turn it on
cargo clippy --message-format=json -- -W unsafe_code | clippy-sarif > results.sarif

# then analyze it with unsafe-budget. clippy-sarif writes rustc lints by name
# (`unsafe_code`) and clippy lints as `clippy::<lint>`; without --sarif-rule,
# every lint clippy reports counts as unsafe
unsafe-budget scan --analyzer sarif --manifest-path results.sarif --sarif-rule unsafe_code

# apply budget checking
unsafe-budget check --analyzer sarif --manifest-path results.sarif --sarif-rule unsafe_code

# output as sarif again (round-trip)
unsafe-budget scan --analyzer sarif --manifest-path results.sarif --format sarif --details
```

**unit grouping**: SARIF written by unsafe-budget records each result's unit
in `logicalLocations` and the full unit list — names, workspace/dependency
kinds and counts — under `run.properties`, so a round-trip reproduces the
original scan's units exactly, including units with no occurrences. it also
reads back the `parse_warning` results, and counts only `unsafe_code` results,
so a `check` report's `budget_violation`/`budget_warning` results are not
mistaken for unsafe code. for any other SARIF the unit is derived from the
artifact's file path. a file in a dependency cache or under `vendor/` is a
dependency, named after that dependency: a cargo registry file after its crate
without the version, as the rust analyzers do
(`…/registry/src/<index>/serde-1.0.200/src/lib.rs` → `serde`); a cargo git
checkout file after the directory before the nearest `src` below the revision,
or else the checkout's repository
(`…/git/checkouts/my_crate-<hash>/<rev>/src/lib.rs` → `my_crate`); a go module
cache file after its module, with go's case encoding undone
(`…/go/pkg/mod/github.com/!burnt!sushi/toml@v1.3.2/decode.go` →
`github.com/BurntSushi/toml`). the caches are recognized under any
`CARGO_HOME`, `GOPATH` or `GOMODCACHE` by the directories cargo and go write:
cargo's `<name>-<16 hex digits>` index and checkout directories, and the
`<module>@<version>` directory, whose module path starts below `pkg/mod`, else
at the first directory from which the rest of the path is a valid go module
path. these caches decide the name even when a `vendor` directory sits inside
or above them. a file in a go vendor tree is
named after its package path below the innermost `vendor/`, as the go_geiger
analyzer does (`vendor/a/vendor/b/x.go` → `b`): that is a `.go` file, or any
file whose directory directly below the first `vendor/` reads as a host name,
as the first element of a go module path does: it holds a dot, its last label
starts with a lower-case letter, and it is not a cargo `-<version>` directory
(`vendor/github.com/mattn/go-sqlite3/sqlite3-binding.c` →
`github.com/mattn/go-sqlite3`, but `vendor/lua5.4/src/lapi.c` → `lua5.4`). a
dotted name such as `three.js` reads as a host name too, so its files are named
after their directories. any other file under `vendor/` is named after
the directory directly below the first `vendor/` (`vendor/serde/src/lib.rs` →
`serde`), so a crate's own `vendor` directory does not rename it. a relative
path that starts with `vendor/` is under `vendor/` too. otherwise the
directory before the `src` component nearest the file names the crate
(`my_crate/src/lib.rs` → `my_crate`), falling back to the first directory
component (`crate_a/lib.rs` → `crate_a`) and to `unknown` for a bare filename.
its count comes from the number of results.

**paths and URIs**: SARIF output writes each path as an RFC 3986 URI
reference: a percent-encoded relative reference for a relative path, a `file:`
URI for an absolute one; a plain path such as `src/lib.rs` is unchanged. on
input, relative references and local `file:` URIs are decoded back to the file
paths `[[ignore]]` entries match. a path relative to a `uriBaseId` stays
relative; the base is resolved through `run.originalUriBaseIds` only to tell
dependency files from workspace files and to name dependency units.

what a round-trip does not carry: `--no-deps` and the other scope flags of the
re-read apply to the recorded units, and the recovered result's `analyzer_id`
is `sarif` rather than the analyzer that produced the file.

**language inference**: SARIF written by unsafe-budget records the language in
`run.properties`, and that value is used directly. otherwise the language is
inferred from the tool driver name: names containing "rust", "cargo", or
"clippy" map to `rust`; names with "go" at a word boundary (`go-geiger`
matches, `django` does not) map to `go`; names containing "gcc" or "clang" map
to `c`; everything else maps to `unknown`.

## auto-detection

when `--analyzer auto` (the default):

1. checks for `go.mod` or `go.sum` → uses `go_geiger`
2. checks for `Cargo.toml` → uses `rustc_unsafe_lint`
3. falls back to `rustc_unsafe_lint`

## external plugins

plugins are executables named `unsafe-budget-plugin-<id>` on PATH. when two
directories on PATH hold a plugin with the same id, the one earlier on PATH is
used. a plugin whose id is a built-in analyzer's (`rustc_unsafe_lint`,
`cargo_geiger`, `go_geiger`, `sarif`) is never run: the built-in wins.

### protocol

the host runs a plugin as `unsafe-budget-plugin-<id> --format json`, so a plugin
must accept that argument. it receives options via environment variables:

| variable | description |
|----------|-------------|
| `UNSAFE_BUDGET_INCLUDE_DEPS` | "true" or "false" |
| `UNSAFE_BUDGET_WORKSPACE_ONLY` | the opposite of `UNSAFE_BUDGET_INCLUDE_DEPS` |
| `UNSAFE_BUDGET_FEATURES` | comma-separated features |
| `UNSAFE_BUDGET_ALL_FEATURES` | "true" or "false" |
| `UNSAFE_BUDGET_NO_DEFAULT_FEATURES` | "true" or "false" |
| `UNSAFE_BUDGET_ALL_TARGETS` | "true" or "false" |
| `UNSAFE_BUDGET_TARGETS` | comma-separated targets |
| `UNSAFE_BUDGET_MANIFEST_PATH` | path to manifest |

plugins output json to stdout:

```json
{
  "tool_version": "1.0.0",
  "analyzer_id": "my_plugin",
  "language": "cpp",
  "scope": { ... },
  "units": [ ... ],
  "totals": { ... },
  "details": [ ... ]
}
```

the host sanitizes this output: `analyzer_id` and `scope` are overwritten with
its own values, units whose `kind` is `dep` are filtered out under `--no-deps`,
rows in `units` that name the same unit are added together (a `workspace` row
makes that unit workspace code), and units are sorted by name. `details` keep
only the entries whose unit survived, sorted, and `totals` are recomputed from
the surviving units. `tool_version`, `language` and `parse_warnings` are kept
as reported. `scope`, `analyzer_id`, and `totals` must still be present for
the JSON to parse.

each `details` entry has a `unit`, a `file`, a 1-indexed `line` and `col`, and
an optional `message`. a `line` or `col` of `0` means the position is unknown:
text output then prints `file` or `file:line`, and SARIF output leaves out the
`region` or its `startColumn`.

### plugin info

plugins can respond to `--info` with:

```json
{
  "language": "cpp"
}
```

this is used by `unsafe-budget plugins` to show the language.

### example plugin

```bash
#!/bin/bash
# unsafe-budget-plugin-example

cat <<EOF
{
  "tool_version": "1.0.0",
  "analyzer_id": "example",
  "language": "example",
  "scope": {
    "workspace_only": false,
    "include_deps": true,
    "features": [],
    "all_targets": false,
    "targets": []
  },
  "units": [],
  "totals": {
    "workspace_unsafe": 0,
    "deps_unsafe": 0,
    "overall_unsafe": 0
  }
}
EOF
```
