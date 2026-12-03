# unsafe-budget

*keeps the unsafety demons out*

an unsafe code budget gate for ci pipelines. tracks unsafe code usage in rust and go projects and fails ci when the budget is exceeded.

## quick start

```bash
# install
cargo install unsafe-budget

# scan current project (auto-detects language)
unsafe-budget scan

# establish baseline
unsafe-budget update

# check against baseline (fails if budget exceeded)
unsafe-budget check
```

github actions can also run via the pre-built binary action:

```yaml
- uses: cyberwitchery/unsafe-budget@cae2a755e7dbfa48f96f887b6012bf60d1446f2e # v0.6.0
  with:
    mode: check
```

the action installs the release that matches the ref it is pinned to, so
dependabot only needs to update `uses:`. `version: latest` or a release tag
overrides it.

## features

- **multi-language**: rust (rustc lint, cargo-geiger) and go (go-geiger)
- **sarif support**: emit SARIF 2.1.0 for github code scanning, or ingest SARIF from any tool
- **auto-detection**: detects project type from `Cargo.toml` or `go.mod`
- **two modes**: ratchet (baseline comparison) or caps (explicit limits)
- **plugin system**: extend with custom analyzers via `unsafe-budget-plugin-*` executables
- **ci-friendly**: deterministic output, json/sarif format, meaningful exit codes

## usage

works both standalone and as a cargo subcommand:

```bash
# standalone
unsafe-budget scan
unsafe-budget check
unsafe-budget update

# cargo plugin
cargo unsafe-budget scan
cargo unsafe-budget check
cargo unsafe-budget update
```

### commands

| command | description |
|---------|-------------|
| `scan` | run analyzers and print results |
| `check` | compare to baseline, exit 2 on violation |
| `update` | write/update baseline from current scan |
| `plugins` | list available analyzers |
| `lock-diff` | compare two locks: exit 3 when unit counts differ, 4 when the analyzer or scope does |

### flags

```bash
unsafe-budget scan --format json          # json output
unsafe-budget scan --format sarif         # sarif output for code scanning
unsafe-budget scan --analyzer cargo_geiger # explicit analyzer
unsafe-budget scan --no-deps              # skip dependencies
unsafe-budget scan --details              # show line-level occurrences
unsafe-budget scan --timeout 300          # bound external analyzer/plugin subprocesses (seconds)
```

## exit codes

| code | meaning |
|------|---------|
| 0 | success (or check passed) |
| 1 | runtime error |
| 2 | budget violation |
| 3 | `lock-diff`: the unit counts differ |
| 4 | `lock-diff`: the analyzer or scope differs |

## configuration

create `unsafe-budget.toml`:

```toml
mode = "ratchet"  # or "caps"
include_deps = true
ignore_units = ["test_crate"]
timeout_secs = 300  # optional: kill hung external analyzers/plugins after N seconds

# ignore specific occurrences by file + line (optional reason for reviewers)
[[ignore]]
file = "src/ffi.rs"
line = 42
reason = "ffi boundary, reviewed 2026-04-12"

[[ignore]]
file = "src/platform/windows.rs"
line = 7

[caps]
default = 100
[caps.workspace]
my_crate = 10

[warnings]
threshold = 0.8
```

## built-in analyzers

| id | language | backend |
|----|----------|---------|
| `rustc_unsafe_lint` | rust | `cargo check -vv` with `--force-warn=unsafe_code` added to the rustflags cargo would use ([details](docs/analyzers.md#rustc_unsafe_lint)) |
| `cargo_geiger` | rust | `cargo-geiger` |
| `go_geiger` | go | `go-geiger` |
| `sarif` | any | reads `.sarif` files |

## library usage

```rust
use std::path::Path;
use unsafe_budget::analyzer::detect_analyzer;
use unsafe_budget::config::Config;
use unsafe_budget::model::ScanOpts;
use unsafe_budget::output::{write_check, Format};
use unsafe_budget::pipeline;

let dir = Path::new(".");
let config = Config::load_from_dir(dir)?;
let opts = ScanOpts {
    include_deps: config.include_deps,
    ..ScanOpts::default()
};
let analyzer = detect_analyzer(&opts)?;

let outcome = pipeline::check(analyzer.as_ref(), &opts, &config, dir)?;
write_check(&mut std::io::stdout(), &outcome.result, Format::Text)?;
```

`pipeline::scan`, `pipeline::check` and `pipeline::update` are the CLI's `scan`, `check` and `update`: for the same analyzer, options, config and lock they give the CLI's result and verdict, `[[ignore]]` entries included. `check` returns how the scan's scope differs from the lock's instead of printing it, and `budget::check` judges a `ScanResult` you already have. Every scan goes through `analyzer::scan`, which applies the CLI's post-run step to any `Analyzer`, your own included: the analyzer's id and the scan's scope, dependency units left out unless included, repeated units added together and totals recomputed. The `output` renderers write text, json or sarif to any `io::Write`.

## documentation

- [getting started](docs/getting-started.md)
- [ci integration](docs/ci-integration.md)
- [architecture](docs/architecture.md)
- [usage guide](docs/usage.md)
- [analyzers](docs/analyzers.md)

## license

MIT
