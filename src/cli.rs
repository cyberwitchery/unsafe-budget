use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use unsafe_budget::output::{Format, PluginsFormat};

#[derive(Parser)]
#[command(name = "unsafe-budget")]
#[command(about = "keeps the unsafety demons out. an unsafe code budget gate for CI pipelines.")]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// run analyzers and print results
    Scan(ScanArgs),

    /// check against baseline/budget, exit non-zero on violation
    Check(ScanArgs),

    /// update baseline from current scan
    Update(ScanArgs),

    /// list available analyzers
    Plugins(PluginsArgs),

    /// compare two locks: analyzer, scope, tool version and per-unit counts
    #[command(
        after_help = "exit codes: 0 the unit counts match, 3 they differ, 4 the analyzer or scope differs, 1 error"
    )]
    LockDiff(LockDiffArgs),
}

#[derive(Args, Clone)]
pub struct ScanArgs {
    /// output format
    #[arg(long, default_value = "text")]
    pub format: Format,

    /// analyzer to use (rustc_unsafe_lint, cargo_geiger, go_geiger, sarif, or auto)
    #[arg(long, default_value = "auto")]
    pub analyzer: String,

    /// include dependencies in scan (default: from config or true)
    #[arg(long, conflicts_with = "no_deps")]
    pub include_deps: bool,

    /// exclude dependencies from scan
    #[arg(long, alias = "workspace-only", overrides_with = "no_deps")]
    pub no_deps: bool,

    /// Cargo features to enable
    #[arg(long, value_delimiter = ',')]
    pub features: Vec<String>,

    /// enable all features
    #[arg(long)]
    pub all_features: bool,

    /// disable default features
    #[arg(long)]
    pub no_default_features: bool,

    /// build all targets
    #[arg(long)]
    pub all_targets: bool,

    /// target triple(s) to build
    #[arg(long, value_delimiter = ',')]
    pub targets: Vec<String>,

    /// path to Cargo.toml, go.mod, or a .sarif file (sarif analyzer)
    #[arg(long)]
    pub manifest_path: Option<PathBuf>,

    /// path to config file (default: unsafe-budget.toml)
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// show detailed occurrences
    #[arg(long)]
    pub details: bool,

    /// timeout in seconds for plugin execution (overrides config)
    #[arg(long)]
    pub plugin_timeout: Option<u64>,

    /// timeout in seconds for external analyzer/plugin subprocesses (overrides
    /// `timeout_secs`; default: no timeout). for plugins, `--plugin-timeout` and
    /// `plugin_timeout_secs` take precedence.
    #[arg(long)]
    pub timeout: Option<u64>,

    /// rule id that counts as unsafe in SARIF from other tools (sarif
    /// analyzer; repeatable; overrides config). default: every result counts
    #[arg(long = "sarif-rule", value_name = "RULE_ID")]
    pub sarif_rules: Vec<String>,
}

#[derive(Args)]
pub struct PluginsArgs {
    /// output format (text or json)
    #[arg(long, default_value = "text")]
    pub format: PluginsFormat,

    /// path to config file (default: unsafe-budget.toml)
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Args)]
pub struct LockDiffArgs {
    /// the lock to compare against, e.g. the committed one
    pub old: PathBuf,

    /// the lock to compare
    pub new: PathBuf,

    /// print only the names of the units whose count differs, one per line
    #[arg(long)]
    pub name_only: bool,
}

/// parse CLI, handling both standalone and cargo plugin invocation.
/// - Standalone: `unsafe-budget scan`
/// - Cargo plugin: `cargo unsafe-budget scan` (cargo passes "unsafe-budget" as first arg)
pub fn parse() -> Cli {
    let mut args: Vec<String> = std::env::args().collect();

    // if invoked as cargo plugin, first arg after binary is "unsafe-budget" - skip it
    if args.len() > 1 && args[1] == "unsafe-budget" {
        args.remove(1);
    }

    Cli::parse_from(args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn test_include_deps_and_no_deps_flags() {
        // flags -> Ok((include_deps, no_deps)), or the parse error
        type Case<'a> = (&'a [&'a str], Result<(bool, bool), ErrorKind>);
        let cases: [Case; 6] = [
            (
                &["--include-deps", "--no-deps"],
                Err(ErrorKind::ArgumentConflict),
            ),
            (&["--include-deps"], Ok((true, false))),
            (&["--no-deps"], Ok((false, true))),
            (
                &["--include-deps", "--workspace-only"],
                Err(ErrorKind::ArgumentConflict),
            ),
            (&["--workspace-only"], Ok((false, true))),
            (&["--no-deps", "--workspace-only"], Ok((false, true))),
        ];
        for (flags, expected) in cases {
            let argv = ["unsafe-budget", "scan"].iter().chain(flags);
            match (Cli::try_parse_from(argv), expected) {
                (Err(e), Err(kind)) => assert_eq!(e.kind(), kind, "{flags:?}"),
                (Ok(cli), Ok(expected)) => match cli.command {
                    Command::Scan(args) => {
                        assert_eq!((args.include_deps, args.no_deps), expected, "{flags:?}")
                    }
                    _ => panic!("expected scan command"),
                },
                (result, _) => panic!("{flags:?}: unexpected {:?}", result.map(|_| ())),
            }
        }
    }

    #[test]
    fn test_plugins_format_has_no_sarif() {
        for (format, expected) in [
            ("text", Ok(())),
            ("JSON", Ok(())),
            ("sarif", Err(ErrorKind::ValueValidation)),
        ] {
            let argv = ["unsafe-budget", "plugins", "--format", format];
            let parsed = Cli::try_parse_from(argv).map(|_| ()).map_err(|e| e.kind());
            assert_eq!(parsed, expected, "{format}");
        }
    }
}
