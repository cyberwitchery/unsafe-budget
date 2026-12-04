//! core data types for unsafe-budget.
//!
//! this module defines the normalized data model that all analyzers produce
//! and the budget engine consumes.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Debug;
use std::path::{Path, PathBuf};

/// scan options passed from cli to analyzers.
///
/// controls what gets scanned and how.
///
/// # example
///
/// ```
/// use unsafe_budget::model::ScanOpts;
///
/// let opts = ScanOpts {
///     include_deps: false,
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone, Default)]
pub struct ScanOpts {
    /// include dependencies in scan results.
    pub include_deps: bool,
    /// cargo features to enable.
    pub features: Vec<String>,
    /// enable all cargo features.
    pub all_features: bool,
    /// disable default cargo features.
    pub no_default_features: bool,
    /// build all targets (lib, bins, tests, etc).
    pub all_targets: bool,
    /// specific target triples to build for.
    pub targets: Vec<String>,
    /// path to Cargo.toml, go.mod, or a .sarif file (sarif analyzer).
    pub manifest_path: Option<PathBuf>,
    /// timeout in seconds for external plugin execution.
    pub plugin_timeout_secs: Option<u64>,
    /// timeout in seconds for the built-in external analyzer subprocesses
    /// (`cargo geiger`, `go-geiger`, `cargo check`). `None` leaves them
    /// unbounded.
    pub analyzer_timeout_secs: Option<u64>,
    /// rule ids that count as unsafe in SARIF from other tools (sarif
    /// analyzer). `None` counts every result that has a location.
    pub sarif_rules: Option<Vec<String>>,
}

impl ScanOpts {
    /// whether units of `kind` are counted: workspace units always, dependencies with `include_deps`.
    pub(crate) fn includes(&self, kind: UnitKind) -> bool {
        self.include_deps || kind == UnitKind::Workspace
    }
}

/// the directory holding `manifest_path` (empty for a bare file name), or the current directory
/// without one.
pub fn project_dir(manifest_path: Option<&Path>) -> Result<PathBuf> {
    match manifest_path.and_then(Path::parent) {
        Some(dir) => Ok(dir.to_path_buf()),
        None => std::env::current_dir().map_err(|e| Error::io("current directory", e)),
    }
}

/// scope captured in results for reproducibility.
///
/// records what options were used for a scan so baselines can be compared
/// with matching scopes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(from = "StoredScope", into = "StoredScope")]
pub struct Scope {
    pub include_deps: bool,
    pub features: Vec<String>,
    /// whether `--all-features` was passed.
    pub all_features: bool,
    /// whether `--no-default-features` was passed.
    pub no_default_features: bool,
    pub all_targets: bool,
    pub targets: Vec<String>,
    pub manifest_path: Option<PathBuf>,
    /// the rule ids counted in SARIF from other tools, sorted, or `None` when every result counts.
    pub sarif_rules: Option<Vec<String>>,
}

/// a stored [`Scope`]: `workspace_only` is written as `!include_deps`, and `true` reads as `include_deps = false`.
#[derive(Serialize, Deserialize)]
struct StoredScope {
    #[serde(default)]
    workspace_only: bool,
    include_deps: bool,
    features: Vec<String>,
    #[serde(default)]
    all_features: bool,
    #[serde(default)]
    no_default_features: bool,
    all_targets: bool,
    targets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sarif_rules: Option<Vec<String>>,
}

impl From<StoredScope> for Scope {
    fn from(stored: StoredScope) -> Self {
        Scope {
            include_deps: stored.include_deps && !stored.workspace_only,
            features: stored.features,
            all_features: stored.all_features,
            no_default_features: stored.no_default_features,
            all_targets: stored.all_targets,
            targets: stored.targets,
            manifest_path: stored.manifest_path,
            sarif_rules: stored.sarif_rules,
        }
    }
}

impl From<Scope> for StoredScope {
    fn from(scope: Scope) -> Self {
        StoredScope {
            workspace_only: !scope.include_deps,
            include_deps: scope.include_deps,
            features: scope.features,
            all_features: scope.all_features,
            no_default_features: scope.no_default_features,
            all_targets: scope.all_targets,
            targets: scope.targets,
            manifest_path: scope.manifest_path,
            sarif_rules: scope.sarif_rules,
        }
    }
}

impl Scope {
    /// compare two scopes and return human-readable descriptions of fields that differ.
    ///
    /// returns an empty vec when both scopes are equal.
    pub fn diff_fields(&self, other: &Scope) -> Vec<String> {
        fn differs<T: PartialEq + Debug>(name: &str, baseline: &T, current: &T) -> Option<String> {
            (baseline != current)
                .then(|| format!("{name}: baseline={baseline:?}, current={current:?}"))
        }
        let Scope {
            include_deps,
            features,
            all_features,
            no_default_features,
            all_targets,
            targets,
            manifest_path,
            sarif_rules,
        } = self;
        [
            differs("include_deps", include_deps, &other.include_deps),
            differs("features", features, &other.features),
            differs("all_features", all_features, &other.all_features),
            differs(
                "no_default_features",
                no_default_features,
                &other.no_default_features,
            ),
            differs("all_targets", all_targets, &other.all_targets),
            differs("targets", targets, &other.targets),
            differs("manifest_path", manifest_path, &other.manifest_path),
            differs("sarif_rules", sarif_rules, &other.sarif_rules),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

impl From<&ScanOpts> for Scope {
    fn from(opts: &ScanOpts) -> Self {
        Scope {
            include_deps: opts.include_deps,
            features: opts.features.clone(),
            all_features: opts.all_features,
            no_default_features: opts.no_default_features,
            all_targets: opts.all_targets,
            targets: opts.targets.clone(),
            manifest_path: opts.manifest_path.clone(),
            sarif_rules: opts.sarif_rules.as_ref().map(|rules| {
                let mut rules = rules.clone();
                rules.sort();
                rules.dedup();
                rules
            }),
        }
    }
}

/// whether a unit is part of the workspace or a dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnitKind {
    /// a crate/package in the current workspace.
    Workspace,
    /// an external dependency.
    Dep,
}

impl std::fmt::Display for UnitKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnitKind::Workspace => f.pad("workspace"),
            UnitKind::Dep => f.pad("dep"),
        }
    }
}

/// a compilation unit (crate, package, or module).
///
/// # example
///
/// ```
/// use unsafe_budget::model::{Unit, UnitKind};
///
/// let unit = Unit {
///     name: "my_crate".into(),
///     kind: UnitKind::Workspace,
///     unsafe_count: 5,
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Unit {
    /// name of the unit (crate name, package name, etc).
    pub name: String,
    /// whether this is a workspace member or dependency.
    pub kind: UnitKind,
    /// number of unsafe occurrences in this unit.
    pub unsafe_count: u64,
}

/// detail for a single unsafe occurrence.
///
/// provides line-level information about where unsafe code was found.
/// occurrences order by unit, file, line, column, then message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Occurrence {
    /// name of the unit containing this occurrence.
    pub unit: String,
    /// file path relative to the project root.
    pub file: PathBuf,
    /// line number (1-indexed), or 0 when unknown.
    pub line: u32,
    /// column number (1-indexed), or 0 when unknown.
    pub col: u32,
    /// optional message describing the unsafe usage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// summary totals for a scan.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Totals {
    /// total unsafe count in workspace crates.
    pub workspace_unsafe: u64,
    /// total unsafe count in dependencies.
    pub deps_unsafe: u64,
    /// overall total (workspace + deps).
    pub overall_unsafe: u64,
}

impl Totals {
    pub fn from_units(units: &[Unit]) -> Self {
        let workspace_unsafe: u64 = units
            .iter()
            .filter(|u| u.kind == UnitKind::Workspace)
            .map(|u| u.unsafe_count)
            .sum();

        let deps_unsafe: u64 = units
            .iter()
            .filter(|u| u.kind == UnitKind::Dep)
            .map(|u| u.unsafe_count)
            .sum();

        Self {
            workspace_unsafe,
            deps_unsafe,
            overall_unsafe: workspace_unsafe + deps_unsafe,
        }
    }
}

/// the main scan result, the normalized output every analyzer produces.
///
/// # example
///
/// ```
/// use unsafe_budget::model::{ScanResult, Scope, Totals, Unit, UnitKind};
///
/// let result = ScanResult {
///     tool_version: "0.1.0".into(),
///     analyzer_id: "rustc_unsafe_lint".into(),
///     language: "rust".into(),
///     scope: Scope {
///         include_deps: true,
///         features: vec![],
///         all_features: false,
///         no_default_features: false,
///         all_targets: false,
///         targets: vec![],
///         manifest_path: None,
///         sarif_rules: None,
///     },
///     units: vec![
///         Unit {
///             name: "my_crate".into(),
///             kind: UnitKind::Workspace,
///             unsafe_count: 5,
///         },
///     ],
///     totals: Totals {
///         workspace_unsafe: 5,
///         deps_unsafe: 0,
///         overall_unsafe: 5,
///     },
///     details: vec![],
///     parse_warnings: vec![],
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    /// version of the tool that produced this result.
    pub tool_version: String,
    /// identifier of the analyzer used.
    pub analyzer_id: String,
    /// programming language analyzed.
    pub language: String,
    /// scan options used.
    pub scope: Scope,
    /// per-unit unsafe counts.
    pub units: Vec<Unit>,
    /// summary totals.
    pub totals: Totals,
    /// optional line-level details.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<Occurrence>,
    /// warnings emitted while parsing analyzer output.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parse_warnings: Vec<ParseWarning>,
}

impl ScanResult {
    /// build a `ScanResult` from pre-aggregated parts.
    ///
    /// sets `tool_version` to this crate's version, computes `totals` from
    /// `units`, and derives `scope` from `opts`.
    pub fn from_parts(
        analyzer_id: impl Into<String>,
        language: impl Into<String>,
        opts: &ScanOpts,
        units: Vec<Unit>,
        details: Vec<Occurrence>,
    ) -> Self {
        let totals = Totals::from_units(&units);
        Self {
            tool_version: env!("CARGO_PKG_VERSION").into(),
            analyzer_id: analyzer_id.into(),
            language: language.into(),
            scope: Scope::from(opts),
            units,
            totals,
            details,
            parse_warnings: Vec::new(),
        }
    }
}

/// a warning emitted during output parsing.
///
/// records when an analyzer encounters a line it cannot fully parse
/// but can safely skip. accumulated in [`ScanResult`] and rendered in
/// text/json/sarif output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParseWarning {
    /// human-readable description of what went wrong.
    pub message: String,
}

/// a budget violation.
///
/// records when a unit exceeds its allowed unsafe count.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Violation {
    /// name of the violating unit.
    pub unit: String,
    /// whether this is a workspace member or dependency.
    pub kind: UnitKind,
    /// the allowed count (from baseline or cap).
    pub baseline: u64,
    /// the actual count found.
    pub actual: u64,
    /// difference (actual - baseline).
    pub delta: i64,
}

/// a budget warning.
///
/// records when a unit is near its configured budget threshold but has not
/// exceeded it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Warning {
    /// name of the warned unit.
    pub unit: String,
    /// whether this is a workspace member or dependency.
    pub kind: UnitKind,
    /// the allowed count (from baseline or cap).
    pub budget: u64,
    /// the actual count found.
    pub actual: u64,
}

/// result of a budget check.
///
/// combines the scan result with any violations found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    /// the scan result that was checked.
    pub scan: ScanResult,
    /// list of violations (empty if passed).
    pub violations: Vec<Violation>,
    /// list of threshold warnings (empty if none configured or triggered).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning>,
    /// each unit's count minus its baseline count; `None` when checked without a baseline.
    #[serde(skip)]
    pub deltas: Option<HashMap<String, i64>>,
    /// whether the check passed (no violations).
    pub passed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_occurrence_order() {
        let occ = |unit: &str, file: &str, line, col, message: Option<&str>| Occurrence {
            unit: unit.into(),
            file: file.into(),
            line,
            col,
            message: message.map(Into::into),
        };
        let cases = [
            (occ("a", "z.rs", 9, 9, None), occ("b", "a.rs", 1, 1, None)),
            (
                occ("u", "src/a/b.rs", 1, 1, None),
                occ("u", "src/a-b.rs", 1, 1, None),
            ),
            (
                occ("u", "src/foo/bar.rs", 1, 1, None),
                occ("u", "src/foo.rs", 1, 1, None),
            ),
            (occ("u", "f.rs", 0, 7, None), occ("u", "f.rs", 1, 0, None)),
            (occ("u", "f.rs", 3, 0, None), occ("u", "f.rs", 3, 1, None)),
            (
                occ("u", "f.rs", 3, 1, None),
                occ("u", "f.rs", 3, 1, Some("a")),
            ),
            (
                occ("u", "f.rs", 3, 1, Some("a")),
                occ("u", "f.rs", 3, 1, Some("b")),
            ),
        ];
        for (earlier, later) in cases {
            assert!(earlier < later, "{earlier:?} should sort before {later:?}");
        }
    }

    #[test]
    fn test_scope_records_sarif_rules_sorted_and_once() {
        let opts = ScanOpts {
            sarif_rules: Some(vec!["b".into(), "a".into(), "b".into()]),
            ..Default::default()
        };
        assert_eq!(
            Scope::from(&opts).sarif_rules,
            Some(vec!["a".to_string(), "b".to_string()])
        );
        assert_eq!(Scope::from(&ScanOpts::default()).sarif_rules, None);
    }

    #[test]
    fn test_scope_from_scan_opts() {
        let opts = ScanOpts {
            include_deps: false,
            features: vec!["feature1".into(), "feature2".into()],
            all_features: true,
            no_default_features: true,
            all_targets: true,
            targets: vec!["x86_64-unknown-linux-gnu".into()],
            manifest_path: Some(PathBuf::from("/path/to/Cargo.toml")),
            ..Default::default()
        };

        let scope = Scope::from(&opts);

        assert!(!scope.include_deps);
        assert_eq!(scope.features, vec!["feature1", "feature2"]);
        assert!(scope.all_features);
        assert!(scope.no_default_features);
        assert!(scope.all_targets);
        assert_eq!(scope.targets, vec!["x86_64-unknown-linux-gnu"]);
        assert_eq!(
            scope.manifest_path,
            Some(PathBuf::from("/path/to/Cargo.toml"))
        );
    }

    #[test]
    fn test_scope_reads_workspace_only_as_excluded_deps_and_writes_it_back() {
        // (workspace_only, include_deps) as an older lock records them -> include_deps
        let cases = [
            ((true, true), false),
            ((true, false), false),
            ((false, false), false),
            ((false, true), true),
        ];
        for ((workspace_only, include_deps), expected) in cases {
            let stored = format!(
                "workspace_only = {workspace_only}\ninclude_deps = {include_deps}\n\
                 features = []\nall_targets = false\ntargets = []\n"
            );
            let scope: Scope = toml::from_str(&stored).unwrap();
            assert_eq!(scope.include_deps, expected, "{stored}");
            let written = toml::to_string(&scope).unwrap();
            let fields = format!(
                "workspace_only = {}\ninclude_deps = {expected}\n",
                !expected
            );
            assert!(written.starts_with(&fields), "{written}");
        }
    }

    #[test]
    fn test_scope_diff_fields_equal() {
        let a = Scope {
            include_deps: true,
            features: vec!["f1".into()],
            all_features: false,
            no_default_features: false,
            all_targets: false,
            targets: vec![],
            manifest_path: None,
            sarif_rules: None,
        };
        assert!(a.diff_fields(&a.clone()).is_empty());
    }

    #[test]
    fn test_scope_diff_fields_all_different() {
        let baseline = Scope {
            include_deps: true,
            features: vec!["f1".into()],
            all_features: false,
            no_default_features: false,
            all_targets: false,
            targets: vec![],
            manifest_path: None,
            sarif_rules: None,
        };
        let current = Scope {
            include_deps: false,
            features: vec!["f1".into(), "f2".into()],
            all_features: true,
            no_default_features: true,
            all_targets: true,
            targets: vec!["aarch64-unknown-linux-gnu".into()],
            manifest_path: Some(PathBuf::from("Cargo.toml")),
            sarif_rules: Some(vec!["unsafe_code".into()]),
        };
        assert_eq!(
            baseline.diff_fields(&current),
            [
                "include_deps: baseline=true, current=false",
                r#"features: baseline=["f1"], current=["f1", "f2"]"#,
                "all_features: baseline=false, current=true",
                "no_default_features: baseline=false, current=true",
                "all_targets: baseline=false, current=true",
                r#"targets: baseline=[], current=["aarch64-unknown-linux-gnu"]"#,
                r#"manifest_path: baseline=None, current=Some("Cargo.toml")"#,
                r#"sarif_rules: baseline=None, current=Some(["unsafe_code"])"#,
            ]
        );
    }

    #[test]
    fn test_project_dir_is_the_manifests_directory_or_the_current_one() {
        let dir = |manifest: Option<&str>| project_dir(manifest.map(Path::new)).unwrap();
        assert_eq!(dir(Some("go.mod")), PathBuf::new());
        assert_eq!(dir(Some("proj/go.mod")), PathBuf::from("proj"));
        assert_eq!(dir(None), std::env::current_dir().unwrap());
    }

    #[test]
    fn test_scope_diff_fields_single_change() {
        let baseline = Scope {
            include_deps: true,
            features: vec!["f1".into()],
            all_features: false,
            no_default_features: false,
            all_targets: false,
            targets: vec![],
            manifest_path: None,
            sarif_rules: None,
        };
        let mut current = baseline.clone();
        current.features = vec![];
        let diffs = baseline.diff_fields(&current);
        assert_eq!(diffs.len(), 1);
        assert!(diffs[0].contains("features"));
        assert!(diffs[0].contains(r#"baseline=["f1"]"#));
        assert!(diffs[0].contains("current=[]"));
    }

    #[test]
    fn test_unit_kind_names() {
        let cases = [(UnitKind::Workspace, "workspace"), (UnitKind::Dep, "dep")];
        for (kind, name) in cases {
            assert_eq!(kind.to_string(), name);
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{name}\""));
            let parsed: UnitKind = serde_json::from_str(&format!("\"{name}\"")).unwrap();
            assert_eq!(parsed, kind);
        }
    }

    #[test]
    fn test_totals_from_units() {
        let unit = |name: &str, kind, unsafe_count| Unit {
            name: name.into(),
            kind,
            unsafe_count,
        };
        let cases = [
            (vec![], (0, 0, 0)),
            (
                vec![
                    unit("crate_a", UnitKind::Workspace, 5),
                    unit("crate_b", UnitKind::Workspace, 3),
                ],
                (8, 0, 8),
            ),
            (
                vec![
                    unit("my_crate", UnitKind::Workspace, 10),
                    unit("libc", UnitKind::Dep, 100),
                    unit("serde", UnitKind::Dep, 5),
                ],
                (10, 105, 115),
            ),
        ];
        for (units, expected) in cases {
            let totals = Totals::from_units(&units);
            assert_eq!(
                (
                    totals.workspace_unsafe,
                    totals.deps_unsafe,
                    totals.overall_unsafe
                ),
                expected,
                "{units:?}"
            );
        }
    }
}
