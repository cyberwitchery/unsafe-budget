use crate::error::{Error, Result};
use crate::model::{ScanResult, Scope, Totals, Unit, UnitKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// budget enforcement mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Ratchet,
    Caps,
}

/// caps configuration for explicit limits.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caps {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub workspace: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub deps: HashMap<String, u64>,
}

/// a single occurrence to ignore when counting unsafe code.
///
/// matches a specific file and line number in the scan output. The `reason`
/// field is optional documentation for reviewers.
///
/// # example (unsafe-budget.toml)
///
/// ```toml
/// [[ignore]]
/// file = "src/ffi.rs"
/// line = 42
/// reason = "ffi boundary, reviewed 2026-04-12"
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IgnoreEntry {
    /// file path relative to the project root.
    pub file: PathBuf,
    /// line number (1-indexed).
    pub line: u32,
    /// optional human-readable reason for the ignore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// warning configuration for near-budget usage.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warnings {
    /// warn when usage reaches this fraction of budget, e.g. 0.8 for 80%.
    pub threshold: f64,
}

/// main configuration from unsafe-budget.toml.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "default_true")]
    pub include_deps: bool,
    /// no longer supported: `false` is ignored and `true` fails [`Config::validate`].
    #[serde(default, skip_serializing)]
    pub workspace_only: Option<bool>,
    #[serde(default)]
    pub ignore_units: Vec<String>,
    /// specific occurrences to exclude from counts.
    ///
    /// each entry matches a file path and line number. Matched occurrences are
    /// removed before budgets are checked, so they do not count toward any unit's
    /// unsafe total.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<IgnoreEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caps: Option<Caps>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Warnings>,
    /// timeout in seconds for external plugin execution.
    ///
    /// when set, plugin subprocesses that exceed this duration are killed and
    /// reported as errors. Prevents hanging plugins from blocking CI pipelines
    /// indefinitely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_timeout_secs: Option<u64>,
    /// timeout in seconds for external analyzer and plugin subprocesses.
    ///
    /// bounds the built-in external analyzers (`cargo geiger`, `go-geiger`,
    /// `cargo check`) as well as plugins. `plugin_timeout_secs` takes
    /// precedence for plugins. unset means no timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// rule ids that count as unsafe in SARIF from other tools.
    ///
    /// applies to the sarif analyzer only. unset counts every result that
    /// has a location; unsafe-budget's own SARIF is always filtered to its
    /// own rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sarif_rules: Option<Vec<String>>,
}

fn default_true() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: Mode::default(),
            include_deps: true,
            workspace_only: None,
            ignore_units: Vec::new(),
            ignore: Vec::new(),
            caps: None,
            warnings: None,
            plugin_timeout_secs: None,
            timeout_secs: None,
            sarif_rules: None,
        }
    }
}

impl Config {
    /// load and validate config from file. a missing file is an error.
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|e| Error::io(path.display(), e))?;
        let config: Config =
            toml::from_str(&content).map_err(|e| Error::toml_parse(path.display(), e))?;
        config.validate()?;
        Ok(config)
    }

    /// reject `workspace_only = true`, caps mode without a `[caps]` section and a
    /// `warnings.threshold` outside 0.0..=1.0.
    pub fn validate(&self) -> Result<()> {
        if self.workspace_only == Some(true) {
            return Err(Error::Config(
                "`workspace_only = true` is no longer supported: use `include_deps = false` to exclude dependencies".into(),
            ));
        }
        if self.mode == Mode::Caps && self.caps.is_none() {
            return Err(Error::Config(
                "caps mode requires [caps] section in config".into(),
            ));
        }
        if let Some(warnings) = &self.warnings {
            if !(0.0..=1.0).contains(&warnings.threshold) {
                return Err(Error::Config(format!(
                    "warnings.threshold must be between 0.0 and 1.0, got {}",
                    warnings.threshold
                )));
            }
        }
        if self.sarif_rules.as_ref().is_some_and(Vec::is_empty) {
            return Err(Error::Config(
                "`sarif_rules` lists no rules: remove it to count every result".into(),
            ));
        }
        Ok(())
    }

    /// load config from `unsafe-budget.toml` in a directory, or return defaults
    /// if there is none.
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let path = dir.join("unsafe-budget.toml");
        if !path.exists() {
            return Ok(Config::default());
        }
        Self::load(&path)
    }
}

/// baseline data from unsafe-budget.lock.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub tool_version: String,
    pub analyzer_id: String,
    pub scope: Scope,
    pub totals: Totals,
    pub units: Vec<BaselineUnit>,
}

/// unit entry in the baseline file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineUnit {
    pub name: String,
    pub kind: UnitKind,
    pub unsafe_count: u64,
}

impl From<&Unit> for BaselineUnit {
    fn from(u: &Unit) -> Self {
        BaselineUnit {
            name: u.name.clone(),
            kind: u.kind,
            unsafe_count: u.unsafe_count,
        }
    }
}

impl Baseline {
    /// the lock `unsafe-budget update` writes for `result`.
    pub fn from_scan(result: &ScanResult) -> Self {
        Baseline {
            tool_version: env!("CARGO_PKG_VERSION").into(),
            analyzer_id: result.analyzer_id.clone(),
            scope: result.scope.clone(),
            totals: result.totals.clone(),
            units: result.units.iter().map(BaselineUnit::from).collect(),
        }
    }

    /// load baseline from file.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(Error::BaselineNotFound {
                path: path.to_path_buf(),
            });
        }
        let content = fs::read_to_string(path).map_err(|e| Error::io(path.display(), e))?;
        let baseline: Baseline = toml::from_str(&content)
            .map_err(|e| Error::Baseline(format!("failed to parse {}: {}", path.display(), e)))?;
        Ok(baseline)
    }

    /// load baseline from the standard location in a directory.
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        Self::load(&dir.join("unsafe-budget.lock"))
    }

    /// write baseline to file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let content =
            toml::to_string_pretty(self).map_err(|e| Error::toml_serialize(path.display(), e))?;
        let header = "# Auto-generated by unsafe-budget. Do not edit manually.\n\n";
        fs::write(path, format!("{}{}", header, content))
            .map_err(|e| Error::io(path.display(), e))?;
        Ok(())
    }

    /// save baseline to the standard location in a directory.
    pub fn save_to_dir(&self, dir: &Path) -> Result<()> {
        self.save(&dir.join("unsafe-budget.lock"))
    }

    /// build a lookup map from unit name to unsafe count.
    pub fn unit_map(&self) -> HashMap<&str, u64> {
        self.units
            .iter()
            .map(|u| (u.name.as_str(), u.unsafe_count))
            .collect()
    }

    /// how `new` differs from this lock. a unit one lock leaves out differs from one at 0.
    pub fn diff(&self, new: &Baseline) -> LockDiff {
        let differs = |old: &str, new: &str| (old != new).then(|| (old.into(), new.into()));
        let (old_units, new_units) = (self.unit_map(), new.unit_map());
        let names: BTreeSet<&str> = old_units.keys().chain(new_units.keys()).copied().collect();
        LockDiff {
            analyzer: differs(&self.analyzer_id, &new.analyzer_id),
            scope: self.scope.diff_fields(&new.scope),
            tool_version: differs(&self.tool_version, &new.tool_version),
            units: names
                .into_iter()
                .filter_map(|name| {
                    let (old, new) = (old_units.get(name).copied(), new_units.get(name).copied());
                    (old != new).then(|| UnitChange {
                        name: name.into(),
                        old,
                        new,
                    })
                })
                .collect(),
        }
    }
}

/// how one lock differs from another: what `unsafe-budget lock-diff` reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockDiff {
    /// the old and the new analyzer id, when they differ.
    pub analyzer: Option<(String, String)>,
    /// how the new scope differs from the old one, one [`Scope::diff_fields`] line each.
    pub scope: Vec<String>,
    /// the old and the new tool version, when they differ.
    pub tool_version: Option<(String, String)>,
    /// the units whose count differs, by name.
    pub units: Vec<UnitChange>,
}

impl LockDiff {
    /// whether the locks come from different analyzers or scopes, so their counts do not compare.
    pub fn is_incomparable(&self) -> bool {
        self.analyzer.is_some() || !self.scope.is_empty()
    }
}

/// a unit whose count differs between two locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitChange {
    pub name: String,
    /// the count in the old lock, `None` when it does not list the unit.
    pub old: Option<u64>,
    /// the count in the new lock, `None` when it does not list the unit.
    pub new: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let config = Config::default();
        assert_eq!(config.mode, Mode::Ratchet);
        assert!(config.include_deps);
        assert!(config.ignore_units.is_empty());
    }

    #[test]
    fn test_config_parse() {
        let toml = r#"
mode = "caps"
include_deps = false
ignore_units = ["foo", "bar"]

[caps]
default = 10

[caps.workspace]
my_crate = 5

[caps.deps]
libc = 100

[warnings]
threshold = 0.8
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.mode, Mode::Caps);
        assert!(!config.include_deps);
        assert_eq!(config.ignore_units, vec!["foo", "bar"]);

        let caps = config.caps.as_ref().unwrap();
        assert_eq!(caps.default, Some(10));
        assert_eq!(caps.workspace.get("my_crate"), Some(&5));
        assert_eq!(caps.deps.get("libc"), Some(&100));
        assert_eq!(config.warnings.as_ref().unwrap().threshold, 0.8);
    }

    #[test]
    fn test_config_ignore_parse() {
        let toml = r#"
[[ignore]]
file = "src/ffi.rs"
line = 42
reason = "ffi boundary"

[[ignore]]
file = "src/platform.rs"
line = 7
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.ignore.len(), 2);

        assert_eq!(
            config.ignore[0].file,
            std::path::PathBuf::from("src/ffi.rs")
        );
        assert_eq!(config.ignore[0].line, 42);
        assert_eq!(config.ignore[0].reason.as_deref(), Some("ffi boundary"));

        assert_eq!(
            config.ignore[1].file,
            std::path::PathBuf::from("src/platform.rs")
        );
        assert_eq!(config.ignore[1].line, 7);
        assert!(config.ignore[1].reason.is_none());
    }

    #[test]
    fn test_baseline_roundtrip() {
        let baseline = Baseline {
            tool_version: "0.1.0".into(),
            analyzer_id: "rustc_unsafe_lint".into(),
            scope: Scope {
                include_deps: true,
                features: vec![],
                all_features: false,
                no_default_features: false,
                all_targets: false,
                targets: vec![],
                manifest_path: None,
                sarif_rules: None,
            },
            totals: Totals {
                workspace_unsafe: 10,
                deps_unsafe: 20,
                overall_unsafe: 30,
            },
            units: vec![
                BaselineUnit {
                    name: "my_crate".into(),
                    kind: UnitKind::Workspace,
                    unsafe_count: 10,
                },
                BaselineUnit {
                    name: "libc".into(),
                    kind: UnitKind::Dep,
                    unsafe_count: 20,
                },
            ],
        };

        let serialized = toml::to_string_pretty(&baseline).unwrap();
        assert_eq!(
            serialized,
            r#"tool_version = "0.1.0"
analyzer_id = "rustc_unsafe_lint"

[scope]
workspace_only = false
include_deps = true
features = []
all_features = false
no_default_features = false
all_targets = false
targets = []

[totals]
workspace_unsafe = 10
deps_unsafe = 20
overall_unsafe = 30

[[units]]
name = "my_crate"
kind = "workspace"
unsafe_count = 10

[[units]]
name = "libc"
kind = "dep"
unsafe_count = 20
"#
        );

        let parsed: Baseline = toml::from_str(&serialized).unwrap();
        assert_eq!(parsed.tool_version, baseline.tool_version);
        assert_eq!(parsed.analyzer_id, baseline.analyzer_id);
        assert_eq!(parsed.scope, baseline.scope);
        assert_eq!(parsed.totals, baseline.totals);
        let units = |b: &Baseline| -> Vec<(String, UnitKind, u64)> {
            b.units
                .iter()
                .map(|u| (u.name.clone(), u.kind, u.unsafe_count))
                .collect()
        };
        assert_eq!(units(&parsed), units(&baseline));
    }

    #[test]
    fn test_baseline_unit_from_unit() {
        use crate::model::Unit;

        let unit = Unit {
            name: "test_crate".into(),
            kind: UnitKind::Workspace,
            unsafe_count: 42,
        };

        let baseline_unit = BaselineUnit::from(&unit);

        assert_eq!(baseline_unit.name, "test_crate");
        assert_eq!(baseline_unit.kind, UnitKind::Workspace);
        assert_eq!(baseline_unit.unsafe_count, 42);
    }

    #[test]
    fn test_config_mode_parse() {
        let ratchet_toml = r#"mode = "ratchet""#;
        let caps_toml = r#"mode = "caps""#;

        let ratchet: Config = toml::from_str(ratchet_toml).unwrap();
        let caps: Config = toml::from_str(caps_toml).unwrap();

        assert_eq!(ratchet.mode, Mode::Ratchet);
        assert_eq!(caps.mode, Mode::Caps);
    }

    #[test]
    fn test_config_load_missing_file_is_an_error() {
        use std::path::Path;
        let err = Config::load(Path::new("/nonexistent/path/config.toml")).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("io error: /nonexistent/path/config.toml: "),
            "{err}"
        );
    }

    #[test]
    fn test_config_load_from_dir_without_config_returns_defaults() {
        let dir = tempfile::TempDir::new().unwrap();
        let config = Config::load_from_dir(dir.path()).unwrap();
        assert_eq!(config.mode, Mode::Ratchet);
    }

    #[test]
    fn test_full_valid_config_parses() {
        let toml = r#"
mode = "ratchet"
include_deps = true
workspace_only = false
ignore_units = ["test_crate"]
plugin_timeout_secs = 30
timeout_secs = 300

[[ignore]]
file = "src/ffi.rs"
line = 42
reason = "ffi boundary"

[caps]
default = 100

[caps.workspace]
my_crate = 10

[caps.deps]
libc = 100

[warnings]
threshold = 0.8
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.plugin_timeout_secs, Some(30));
        assert_eq!(config.timeout_secs, Some(300));
        assert_eq!(config.ignore.len(), 1);
        assert_eq!(config.caps.as_ref().unwrap().deps.get("libc"), Some(&100));
        assert_eq!(config.warnings.as_ref().unwrap().threshold, 0.8);
    }

    #[test]
    fn test_config_load_validates() {
        use tempfile::TempDir;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("unsafe-budget.toml");
        // file -> load error, or None when it loads
        let cases = [
            ("unknown_key = 1", Some("unknown field `unknown_key`")),
            (
                "workspace_only = true",
                Some("use `include_deps = false` to exclude dependencies"),
            ),
            ("workspace_only = false", None),
            (
                "sarif_rules = []",
                Some("`sarif_rules` lists no rules: remove it to count every result"),
            ),
            ("sarif_rules = [\"unsafe_code\"]", None),
            (
                "mode = \"caps\"",
                Some("caps mode requires [caps] section in config"),
            ),
            (
                "warnings.threshold = 5.0",
                Some("between 0.0 and 1.0, got 5"),
            ),
            (
                "warnings.threshold = -0.1",
                Some("between 0.0 and 1.0, got -0.1"),
            ),
            (
                "warnings.threshold = nan",
                Some("between 0.0 and 1.0, got NaN"),
            ),
            ("warnings.threshold = 0.0", None),
            ("warnings.threshold = 1.0", None),
        ];
        for (toml, expected) in cases {
            std::fs::write(&path, toml).unwrap();
            let err = Config::load(&path).err().map(|e| e.to_string());
            match expected {
                Some(msg) => assert!(
                    err.as_ref().is_some_and(|e| e.contains(msg)),
                    "{toml}: {err:?}"
                ),
                None => assert_eq!(err, None, "{toml}"),
            }
        }
    }

    #[test]
    fn test_baseline_tolerates_unknown_field() {
        let baseline = Baseline {
            tool_version: "0.1.0".into(),
            analyzer_id: "test".into(),
            scope: Scope {
                include_deps: true,
                features: vec![],
                all_features: false,
                no_default_features: false,
                all_targets: false,
                targets: vec![],
                manifest_path: None,
                sarif_rules: None,
            },
            totals: Totals::default(),
            units: vec![BaselineUnit {
                name: "my_crate".into(),
                kind: UnitKind::Workspace,
                unsafe_count: 10,
            }],
        };
        let serialized = toml::to_string_pretty(&baseline).unwrap();
        let with_unknown = format!("future_field = \"written by a newer tool\"\n{}", serialized);
        let parsed: Baseline = toml::from_str(&with_unknown).unwrap();
        assert_eq!(parsed.tool_version, "0.1.0");
        assert_eq!(parsed.units.len(), 1);
    }

    #[test]
    fn test_config_rejects_unknown_keys() {
        let cases = [
            ("mode = \"caps\"\nworkspce_only = true\n", "workspce_only"),
            ("[caps]\ndefualt = 10\n", "defualt"),
            (
                "[warnings]\nthreshold = 0.8\nthreshhold = 0.9\n",
                "threshhold",
            ),
            (
                "[[ignore]]\nfile = \"src/ffi.rs\"\nline = 42\nresaon = \"typo\"\n",
                "resaon",
            ),
        ];
        for (toml, key) in cases {
            let err = toml::from_str::<Config>(toml).unwrap_err().to_string();
            assert!(
                err.contains(&format!("unknown field `{key}`")),
                "{key}: {err}"
            );
        }
    }
}
