use crate::analyzer::AnalyzerInfo;
use crate::config::LockDiff;
use crate::model::{
    CheckResult, Occurrence, ParseWarning, ScanResult, Totals, Unit, Violation, Warning,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Display;
use std::io::{self, Write};

/// output format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Format {
    #[default]
    Text,
    Json,
    Sarif,
}

impl std::str::FromStr for Format {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "text" => Ok(Format::Text),
            "json" => Ok(Format::Json),
            "sarif" => Ok(Format::Sarif),
            _ => Err(format!("unknown format: {}", s)),
        }
    }
}

/// output format of the `plugins` list, which has no SARIF form.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PluginsFormat {
    #[default]
    Text,
    Json,
}

impl std::str::FromStr for PluginsFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.parse()? {
            Format::Text => Ok(PluginsFormat::Text),
            Format::Json => Ok(PluginsFormat::Json),
            Format::Sarif => Err("the plugin list has no sarif form; use text or json".into()),
        }
    }
}

/// write a scan result to `out`.
pub fn write_scan(out: &mut impl Write, result: &ScanResult, format: Format) -> io::Result<()> {
    match format {
        Format::Text => print_scan_text(out, result),
        Format::Json => print_json(out, result),
        Format::Sarif => {
            let sarif = crate::sarif::scan_to_sarif(result);
            print_json(out, &sarif)
        }
    }
}

/// write a check result to `out`.
pub fn write_check(out: &mut impl Write, result: &CheckResult, format: Format) -> io::Result<()> {
    match format {
        Format::Text => print_check_text(out, result),
        Format::Json => print_json(out, result),
        Format::Sarif => {
            let sarif = crate::sarif::check_to_sarif(result);
            print_json(out, &sarif)
        }
    }
}

/// write the analyzer list to `out`.
pub fn write_plugins(
    out: &mut impl Write,
    plugins: &[AnalyzerInfo],
    format: PluginsFormat,
) -> io::Result<()> {
    match format {
        PluginsFormat::Text => print_plugins_text(out, plugins),
        PluginsFormat::Json => {
            let list: Vec<_> = plugins
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "id": p.id,
                        "language": p.language,
                        "builtin": p.builtin,
                        "path": p.path.as_ref().map(|p| p.to_string_lossy()),
                    })
                })
                .collect();
            print_json(out, &list)
        }
    }
}

/// write how two locks differ: analyzer and scope fields, tool versions, then each changed unit.
pub fn write_lock_diff(out: &mut impl Write, diff: &LockDiff) -> io::Result<()> {
    if let Some((old, new)) = &diff.analyzer {
        writeln!(out, "analyzer: baseline={old}, current={new}")?;
    }
    for field in &diff.scope {
        writeln!(out, "{field}")?;
    }
    if let Some((old, new)) = &diff.tool_version {
        writeln!(out, "tool version {old} -> {new}")?;
    }
    let count = |count: Option<u64>| count.map_or_else(|| "-".into(), |c| c.to_string());
    for unit in &diff.units {
        writeln!(
            out,
            "{:<30} {:>6} -> {}",
            unit.name,
            count(unit.old),
            count(unit.new)
        )?;
    }
    Ok(())
}

/// write the names of the units whose count differs between two locks, one per line.
pub fn write_lock_diff_names(out: &mut impl Write, diff: &LockDiff) -> io::Result<()> {
    for unit in &diff.units {
        writeln!(out, "{}", unit.name)?;
    }
    Ok(())
}

fn print_json<T: serde::Serialize>(out: &mut impl Write, value: &T) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)?;
    Ok(())
}

const UNIT_WIDTH: usize = 30;
const KIND_WIDTH: usize = 10;
const COLUMN_WIDTH: usize = 8;

/// write the title, underlined, and the analyzer.
fn print_heading(out: &mut impl Write, command: &str, analyzer_id: &str) -> io::Result<()> {
    let title = format!("unsafe-budget {command}");
    writeln!(out, "{title}")?;
    writeln!(out, "{}", "=".repeat(title.len()))?;
    writeln!(out, "Analyzer: {analyzer_id}")
}

fn print_totals(out: &mut impl Write, totals: &Totals) -> io::Result<()> {
    writeln!(out, "Totals:")?;
    writeln!(out, "  Workspace: {} unsafe", totals.workspace_unsafe)?;
    writeln!(out, "  Dependencies: {} unsafe", totals.deps_unsafe)?;
    writeln!(out, "  Overall: {} unsafe", totals.overall_unsafe)?;
    writeln!(out)
}

/// write the per-unit table's title, column names and a rule as wide as its rows.
fn print_unit_header(out: &mut impl Write, columns: &[&str]) -> io::Result<()> {
    writeln!(out, "Per-unit breakdown:")?;
    let names: Vec<&dyn Display> = columns.iter().map(|c| c as &dyn Display).collect();
    print_unit_row(out, "UNIT", &"KIND", &names)?;
    let width = UNIT_WIDTH + 1 + KIND_WIDTH + columns.len() * (1 + COLUMN_WIDTH);
    writeln!(out, "  {}", "-".repeat(width))
}

/// write a per-unit table row: the unit and kind left-aligned, then each column right-aligned.
fn print_unit_row(
    out: &mut impl Write,
    unit: &str,
    kind: &dyn Display,
    columns: &[&dyn Display],
) -> io::Result<()> {
    let unit = truncate(unit, UNIT_WIDTH);
    write!(out, "  {unit:<UNIT_WIDTH$} {kind:<KIND_WIDTH$}")?;
    for column in columns {
        write!(out, " {column:>COLUMN_WIDTH$}")?;
    }
    writeln!(out)
}

fn print_scan_text(out: &mut impl Write, result: &ScanResult) -> io::Result<()> {
    print_heading(out, "scan", &result.analyzer_id)?;
    writeln!(out, "Language: {}", result.language)?;
    writeln!(out)?;
    print_totals(out, &result.totals)?;

    if result.units.is_empty() {
        writeln!(out, "No units found.")?;
        return print_parse_warnings_text(out, &result.parse_warnings);
    }

    // sort by count desc for display
    let mut units: Vec<_> = result.units.iter().collect();
    units.sort_by_key(|unit| display_key(unit));

    print_unit_header(out, &["UNSAFE"])?;
    for unit in units {
        print_unit_row(out, &unit.name, &unit.kind, &[&unit.unsafe_count])?;
    }

    print_details_text(out, &result.details)?;
    print_parse_warnings_text(out, &result.parse_warnings)?;

    Ok(())
}

fn print_check_text(out: &mut impl Write, result: &CheckResult) -> io::Result<()> {
    print_heading(out, "check", &result.scan.analyzer_id)?;
    writeln!(out)?;

    let status = if result.passed { "PASSED" } else { "FAILED" };
    writeln!(out, "Status: {}", status)?;
    writeln!(out)?;

    print_totals(out, &result.scan.totals)?;

    // build violation set for quick lookup
    let violation_set: HashMap<&str, &Violation> = result
        .violations
        .iter()
        .map(|v| (v.unit.as_str(), v))
        .collect();
    let warning_set: HashMap<&str, &Warning> = result
        .warnings
        .iter()
        .map(|w| (w.unit.as_str(), w))
        .collect();

    if result.scan.units.is_empty() {
        writeln!(out, "No units found.")?;
        return print_parse_warnings_text(out, &result.scan.parse_warnings);
    }

    // sort: violations first, then warnings, then others by count desc
    let mut units: Vec<&Unit> = result.scan.units.iter().collect();
    units.sort_by_key(|unit| {
        let name = unit.name.as_str();
        (
            !violation_set.contains_key(name),
            !warning_set.contains_key(name),
            display_key(unit),
        )
    });

    if result.deltas.is_some() {
        print_unit_header(out, &["UNSAFE", "DELTA", "STATUS"])?;
    } else {
        print_unit_header(out, &["UNSAFE", "STATUS"])?;
    }

    for unit in units {
        let is_violation = violation_set.contains_key(unit.name.as_str());
        let is_warning = warning_set.contains_key(unit.name.as_str());
        let status = if is_violation {
            "FAIL"
        } else if is_warning {
            "WARN"
        } else {
            "ok"
        };

        if let Some(deltas) = &result.deltas {
            let delta = format_delta(deltas.get(&unit.name).copied().unwrap_or(0));
            print_unit_row(
                out,
                &unit.name,
                &unit.kind,
                &[&unit.unsafe_count, &delta, &status],
            )?;
        } else {
            print_unit_row(out, &unit.name, &unit.kind, &[&unit.unsafe_count, &status])?;
        }
    }

    if !result.passed {
        writeln!(out)?;
        writeln!(out, "Violations ({}):", result.violations.len())?;
        for v in &result.violations {
            writeln!(
                out,
                "  - {}: {} unsafe (budget: {}, delta: +{})",
                v.unit, v.actual, v.baseline, v.delta
            )?;
        }
    }

    if !result.warnings.is_empty() {
        writeln!(out)?;
        writeln!(out, "Warnings ({}):", result.warnings.len())?;
        for w in &result.warnings {
            let pct = if w.budget == 0 {
                0.0
            } else {
                (w.actual as f64 / w.budget as f64) * 100.0
            };
            writeln!(
                out,
                "  - {}: {} unsafe ({:.0}% of budget {}, remaining: {})",
                w.unit,
                w.actual,
                pct,
                w.budget,
                w.budget.saturating_sub(w.actual)
            )?;
        }
    }

    print_details_text(out, &result.scan.details)?;
    print_parse_warnings_text(out, &result.scan.parse_warnings)?;

    Ok(())
}

fn print_plugins_text(out: &mut impl Write, plugins: &[AnalyzerInfo]) -> io::Result<()> {
    writeln!(out, "Available analyzers:")?;
    writeln!(out)?;

    if plugins.is_empty() {
        writeln!(out, "  (none)")?;
        return Ok(());
    }

    writeln!(out, "  {:<20} {:<12} {:<10} PATH", "ID", "LANGUAGE", "TYPE")?;
    writeln!(out, "  {}", "-".repeat(60))?;

    for p in plugins {
        let typ = if p.builtin { "builtin" } else { "plugin" };
        let path = p
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "  {:<20} {:<12} {:<10} {}",
            p.id, p.language, typ, path
        )?;
    }

    Ok(())
}

/// the order the per-unit tables list units in: most unsafe first, then by name.
fn display_key(unit: &Unit) -> (Reverse<u64>, &str) {
    (Reverse(unit.unsafe_count), &unit.name)
}

fn print_details_text(out: &mut impl Write, details: &[Occurrence]) -> io::Result<()> {
    if details.is_empty() {
        return Ok(());
    }

    // group by unit, sorted by unit name
    let mut by_unit: BTreeMap<&str, Vec<&Occurrence>> = BTreeMap::new();
    for occ in details {
        by_unit.entry(&occ.unit).or_default().push(occ);
    }

    writeln!(out)?;
    writeln!(out, "Details:")?;

    for (unit, mut occs) in by_unit {
        occs.sort();

        writeln!(out, "  {}:", unit)?;
        for occ in occs {
            let loc = match (occ.line, occ.col) {
                (0, _) => occ.file.display().to_string(),
                (line, 0) => format!("{}:{line}", occ.file.display()),
                (line, col) => format!("{}:{line}:{col}", occ.file.display()),
            };
            if let Some(msg) = &occ.message {
                writeln!(out, "    {} — {}", loc, msg)?;
            } else {
                writeln!(out, "    {}", loc)?;
            }
        }
    }

    Ok(())
}

fn print_parse_warnings_text(out: &mut impl Write, warnings: &[ParseWarning]) -> io::Result<()> {
    if warnings.is_empty() {
        return Ok(());
    }

    writeln!(out)?;
    writeln!(out, "Parse warnings ({}):", warnings.len())?;
    for w in warnings {
        writeln!(out, "  - {}", w.message)?;
    }

    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let end = s
            .char_indices()
            .nth(max - 3)
            .map(|(i, _)| i)
            .unwrap_or(s.len());
        format!("{}...", &s[..end])
    }
}

fn format_delta(delta: i64) -> String {
    match delta.cmp(&0) {
        std::cmp::Ordering::Greater => format!("+{}", delta),
        std::cmp::Ordering::Less => format!("{}", delta),
        std::cmp::Ordering::Equal => "0".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Scope, Totals, UnitKind};

    #[test]
    fn test_format_parse() {
        assert_eq!("text".parse::<Format>().unwrap(), Format::Text);
        assert_eq!("json".parse::<Format>().unwrap(), Format::Json);
        assert_eq!("sarif".parse::<Format>().unwrap(), Format::Sarif);
        assert_eq!("TEXT".parse::<Format>().unwrap(), Format::Text);
        assert_eq!("JSON".parse::<Format>().unwrap(), Format::Json);
        assert_eq!("SARIF".parse::<Format>().unwrap(), Format::Sarif);
        assert!("invalid".parse::<Format>().is_err());
    }

    #[test]
    fn test_truncate() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("exactly10!", 10), "exactly10!");
        assert_eq!(truncate("this is a long string", 10), "this is...");
    }

    #[test]
    fn test_truncate_multibyte() {
        // should not panic on multi-byte characters
        assert_eq!(truncate("日本語のパッケージ名", 8), "日本語のパ...");
        assert_eq!(truncate("café_module_long", 10), "café_mo...");
        // fits exactly
        assert_eq!(truncate("café", 10), "café");
    }

    #[test]
    fn test_format_delta() {
        assert_eq!(format_delta(5), "+5");
        assert_eq!(format_delta(-3), "-3");
        assert_eq!(format_delta(0), "0");
    }

    fn make_scan_result() -> ScanResult {
        ScanResult {
            tool_version: "0.1.0".into(),
            analyzer_id: "test".into(),
            language: "rust".into(),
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
            units: vec![
                Unit {
                    name: "my_crate".into(),
                    kind: UnitKind::Workspace,
                    unsafe_count: 10,
                },
                Unit {
                    name: "dep_a".into(),
                    kind: UnitKind::Dep,
                    unsafe_count: 5,
                },
            ],
            totals: Totals {
                workspace_unsafe: 10,
                deps_unsafe: 5,
                overall_unsafe: 15,
            },
            details: vec![],
            parse_warnings: vec![],
        }
    }

    #[test]
    fn test_print_scan_text() {
        let result = make_scan_result();
        let mut buf = Vec::new();
        print_scan_text(&mut buf, &result).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("unsafe-budget scan"));
        assert!(output.contains("Analyzer: test"));
        assert!(output.contains("Language: rust"));
        assert!(output.contains("Workspace: 10 unsafe"));
        assert!(output.contains("Dependencies: 5 unsafe"));
        assert!(output.contains("Overall: 15 unsafe"));
        assert!(output.contains("my_crate"));
        assert!(output.contains("dep_a"));
    }

    #[test]
    fn test_print_scan_and_check_text_without_units_print_parse_warnings() {
        let warning = ParseWarning {
            message: "go-geiger: skipping unexpected output line: x".into(),
        };
        for parse_warnings in [vec![], vec![warning]] {
            let mut scan = make_scan_result();
            scan.units.clear();
            scan.parse_warnings = parse_warnings;
            let with_warnings = !scan.parse_warnings.is_empty();
            let mut scan_buf = Vec::new();
            print_scan_text(&mut scan_buf, &scan).unwrap();
            let check = CheckResult {
                scan,
                violations: vec![],
                warnings: vec![],
                deltas: None,
                passed: true,
            };
            let mut check_buf = Vec::new();
            print_check_text(&mut check_buf, &check).unwrap();

            for buf in [scan_buf, check_buf] {
                let output = String::from_utf8(buf).unwrap();
                assert!(output.contains("No units found"), "{output}");
                assert_eq!(
                    output.contains("Parse warnings (1):"),
                    with_warnings,
                    "{output}"
                );
                assert_eq!(
                    output.contains("go-geiger: skipping unexpected output line: x"),
                    with_warnings,
                    "{output}"
                );
            }
        }
    }

    #[test]
    fn test_print_scan_and_check_text_rows_line_up_with_header() {
        let scan = make_scan_result();
        let mut scan_buf = Vec::new();
        print_scan_text(&mut scan_buf, &scan).unwrap();
        let check = |deltas| {
            let check = CheckResult {
                scan: scan.clone(),
                violations: vec![],
                warnings: vec![],
                deltas,
                passed: true,
            };
            let mut buf = Vec::new();
            print_check_text(&mut buf, &check).unwrap();
            buf
        };
        let deltas = HashMap::from([("my_crate".to_string(), 2), ("dep_a".to_string(), 0)]);

        let cases = [
            (
                scan_buf,
                [
                    "  UNIT                           KIND         UNSAFE",
                    "  my_crate                       workspace        10",
                    "  dep_a                          dep               5",
                ],
            ),
            (
                check(None),
                [
                    "  UNIT                           KIND         UNSAFE   STATUS",
                    "  my_crate                       workspace        10       ok",
                    "  dep_a                          dep               5       ok",
                ],
            ),
            (
                check(Some(deltas)),
                [
                    "  UNIT                           KIND         UNSAFE    DELTA   STATUS",
                    "  my_crate                       workspace        10       +2       ok",
                    "  dep_a                          dep               5        0       ok",
                ],
            ),
        ];
        for (buf, lines) in cases {
            let output = String::from_utf8(buf).unwrap();
            for line in lines {
                assert!(output.lines().any(|l| l == line), "{output}");
            }
            let rule = output.lines().skip_while(|l| *l != lines[0]).nth(1);
            assert_eq!(
                rule,
                Some(format!("  {}", "-".repeat(lines[0].len() - 2)).as_str()),
                "{output}"
            );
        }
    }

    #[test]
    fn test_print_scan_json() {
        let result = make_scan_result();
        let mut buf = Vec::new();
        print_json(&mut buf, &result).unwrap();
        let output = String::from_utf8(buf).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "tool_version": "0.1.0",
                "analyzer_id": "test",
                "language": "rust",
                "scope": {
                    "workspace_only": false,
                    "include_deps": true,
                    "features": [],
                    "all_features": false,
                    "no_default_features": false,
                    "all_targets": false,
                    "targets": []
                },
                "units": [
                    {"name": "my_crate", "kind": "workspace", "unsafe_count": 10},
                    {"name": "dep_a", "kind": "dep", "unsafe_count": 5}
                ],
                "totals": {
                    "workspace_unsafe": 10,
                    "deps_unsafe": 5,
                    "overall_unsafe": 15
                }
            })
        );
    }

    #[test]
    fn test_print_check_text_passed() {
        let scan = make_scan_result();
        let check = CheckResult {
            scan,
            violations: vec![],
            warnings: vec![],
            deltas: None,
            passed: true,
        };

        let mut buf = Vec::new();
        print_check_text(&mut buf, &check).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("Status: PASSED"));
        assert!(output.contains("my_crate"));
        assert!(!output.contains("Violations"));
    }

    #[test]
    fn test_print_check_text_failed() {
        let scan = make_scan_result();
        let check = CheckResult {
            scan,
            violations: vec![Violation {
                unit: "my_crate".into(),
                kind: UnitKind::Workspace,
                baseline: 5,
                actual: 10,
                delta: 5,
            }],
            warnings: vec![],
            deltas: None,
            passed: false,
        };

        let mut buf = Vec::new();
        print_check_text(&mut buf, &check).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("Status: FAILED"));
        assert!(output.contains("Violations (1)"));
        assert!(output.contains("my_crate: 10 unsafe (budget: 5, delta: +5)"));
    }

    #[test]
    fn test_print_check_text_with_warnings() {
        let scan = make_scan_result();
        let check = CheckResult {
            scan,
            violations: vec![],
            warnings: vec![Warning {
                unit: "my_crate".into(),
                kind: UnitKind::Workspace,
                budget: 12,
                actual: 10,
            }],
            deltas: None,
            passed: true,
        };

        let mut buf = Vec::new();
        print_check_text(&mut buf, &check).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("Status: PASSED"));
        assert!(output.contains("Warnings (1):"));
        assert!(
            output
                .lines()
                .any(|l| l == "  - my_crate: 10 unsafe (83% of budget 12, remaining: 2)"),
            "{output}"
        );
        let row = output
            .lines()
            .find(|l| l.trim_start().starts_with("my_crate "))
            .unwrap();
        assert!(row.ends_with("WARN"), "{row}");
    }

    #[test]
    fn test_print_plugins_text() {
        let plugins = vec![
            AnalyzerInfo {
                id: "rustc".into(),
                language: "rust".into(),
                builtin: true,
                path: None,
            },
            AnalyzerInfo {
                id: "custom".into(),
                language: "go".into(),
                builtin: false,
                path: Some("/usr/bin/custom".into()),
            },
        ];

        let mut buf = Vec::new();
        print_plugins_text(&mut buf, &plugins).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("rustc"));
        assert!(output.contains("builtin"));
        assert!(output.contains("custom"));
        assert!(output.contains("plugin"));
        assert!(output.contains("/usr/bin/custom"));
    }

    #[cfg(unix)]
    #[test]
    fn test_write_plugins_json_lists_a_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::OsStr::from_bytes(b"/opt/bad\xff/unsafe-budget-plugin-beta");
        let plugins = [AnalyzerInfo {
            id: "beta".into(),
            language: "beta-lang".into(),
            builtin: false,
            path: Some(path.into()),
        }];
        let mut buf = Vec::new();
        write_plugins(&mut buf, &plugins, PluginsFormat::Json).unwrap();
        let listed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        let lossy = format!(
            "/opt/bad{}/unsafe-budget-plugin-beta",
            char::REPLACEMENT_CHARACTER
        );
        assert_eq!(listed[0]["path"], lossy.as_str());
    }

    #[test]
    fn test_print_plugins_text_empty() {
        let plugins: Vec<AnalyzerInfo> = vec![];
        let mut buf = Vec::new();
        print_plugins_text(&mut buf, &plugins).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("(none)"));
    }

    fn make_occurrences() -> Vec<Occurrence> {
        vec![
            Occurrence {
                unit: "my_crate".into(),
                file: "src/lib.rs".into(),
                line: 10,
                col: 5,
                message: Some("unsafe block".into()),
            },
            Occurrence {
                unit: "my_crate".into(),
                file: "src/lib.rs".into(),
                line: 25,
                col: 9,
                message: Some("unsafe impl".into()),
            },
            Occurrence {
                unit: "dep_a".into(),
                file: "src/ffi.rs".into(),
                line: 3,
                col: 1,
                message: None,
            },
            Occurrence {
                unit: "my_crate".into(),
                file: "src/api.rs".into(),
                line: 42,
                col: 13,
                message: Some("unsafe function call".into()),
            },
        ]
    }

    #[test]
    fn test_print_details_text_empty() {
        let details: Vec<Occurrence> = vec![];
        let mut buf = Vec::new();
        print_details_text(&mut buf, &details).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.is_empty(), "empty details should produce no output");
    }

    #[test]
    fn test_print_scan_text_with_details() {
        let mut result = make_scan_result();
        result.details = make_occurrences();

        let mut buf = Vec::new();
        print_scan_text(&mut buf, &result).unwrap();
        let output = String::from_utf8(buf).unwrap();

        // should still have the normal scan header
        assert!(output.contains("unsafe-budget scan"));
        assert!(output.contains("Per-unit breakdown:"));
        // and also the details section
        assert!(output.contains("Details:"));
        assert!(output.contains("my_crate:"));
        assert!(output.contains("src/lib.rs:10:5 — unsafe block"));
    }

    #[test]
    fn test_print_scan_text_without_details() {
        let result = make_scan_result();
        let mut buf = Vec::new();
        print_scan_text(&mut buf, &result).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(!output.contains("Details:"));
    }

    #[test]
    fn test_print_check_text_with_details() {
        let mut scan = make_scan_result();
        scan.details = make_occurrences();

        let check = CheckResult {
            scan,
            violations: vec![Violation {
                unit: "my_crate".into(),
                kind: UnitKind::Workspace,
                baseline: 5,
                actual: 10,
                delta: 5,
            }],
            warnings: vec![],
            deltas: None,
            passed: false,
        };

        let mut buf = Vec::new();
        print_check_text(&mut buf, &check).unwrap();
        let output = String::from_utf8(buf).unwrap();

        // should have violations AND details
        assert!(output.contains("Violations (1):"));
        assert!(output.contains("Details:"));
        assert!(output.contains("dep_a:"));
        assert!(output.contains("src/ffi.rs:3:1"));
    }

    #[test]
    fn test_print_check_text_without_details() {
        let scan = make_scan_result();
        let check = CheckResult {
            scan,
            violations: vec![],
            warnings: vec![],
            deltas: None,
            passed: true,
        };

        let mut buf = Vec::new();
        print_check_text(&mut buf, &check).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(!output.contains("Details:"));
    }

    #[test]
    fn test_print_details_text_leaves_out_an_unknown_line_or_column() {
        let occ = |line, col, message: &str| Occurrence {
            unit: "my_crate".into(),
            file: "src/lib.rs".into(),
            line,
            col,
            message: Some(message.into()),
        };
        let details = vec![
            occ(7, 3, "known"),
            occ(7, 0, "line only"),
            occ(0, 0, "no position"),
        ];

        let mut buf = Vec::new();
        print_details_text(&mut buf, &details).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(
            output.ends_with(
                "  my_crate:\n    src/lib.rs — no position\n    src/lib.rs:7 — line only\n    src/lib.rs:7:3 — known\n"
            ),
            "{output}"
        );
    }

    #[test]
    fn test_print_parse_warnings_text() {
        let warnings = vec![
            ParseWarning {
                message: "go-geiger: skipping line with unparseable line number: foo:abc:1: x"
                    .into(),
            },
            ParseWarning {
                message: "go-geiger: skipping line with unparseable column number: foo:1:xyz: x"
                    .into(),
            },
        ];

        let mut buf = Vec::new();
        print_parse_warnings_text(&mut buf, &warnings).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("Parse warnings (2):"));
        assert!(output.contains("unparseable line number"));
        assert!(output.contains("unparseable column number"));
    }

    #[test]
    fn test_print_parse_warnings_text_empty() {
        let mut buf = Vec::new();
        print_parse_warnings_text(&mut buf, &[]).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.is_empty());
    }

    #[test]
    fn test_print_scan_text_with_parse_warnings() {
        let mut result = make_scan_result();
        result.parse_warnings = vec![ParseWarning {
            message: "go-geiger: skipping malformed line".into(),
        }];

        let mut buf = Vec::new();
        print_scan_text(&mut buf, &result).unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("Parse warnings (1):"));
        assert!(output.contains("go-geiger: skipping malformed line"));
    }

    #[test]
    fn test_print_scan_json_includes_parse_warnings() {
        let mut result = make_scan_result();
        result.parse_warnings = vec![ParseWarning {
            message: "go-geiger: test warning".into(),
        }];

        let mut buf = Vec::new();
        print_json(&mut buf, &result).unwrap();
        let output = String::from_utf8(buf).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        let warnings = parsed["parse_warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0]["message"], "go-geiger: test warning");
    }

    #[test]
    fn test_print_scan_json_omits_empty_parse_warnings() {
        let result = make_scan_result();

        let mut buf = Vec::new();
        print_json(&mut buf, &result).unwrap();
        let output = String::from_utf8(buf).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert!(parsed.get("parse_warnings").is_none());
    }

    #[test]
    fn test_print_details_text() {
        let single = vec![Occurrence {
            unit: "only_crate".into(),
            file: "src/main.rs".into(),
            line: 1,
            col: 1,
            message: Some("unsafe fn".into()),
        }];
        let tie = |message: Option<&str>| Occurrence {
            unit: "u".into(),
            file: "f.rs".into(),
            line: 1,
            col: 1,
            message: message.map(Into::into),
        };
        // units sorted by name, occurrences by file/line/col/message; no message, no dash.
        let cases = [
            (
                make_occurrences(),
                "\nDetails:\n  dep_a:\n    src/ffi.rs:3:1\n  my_crate:\n    src/api.rs:42:13 — unsafe function call\n    src/lib.rs:10:5 — unsafe block\n    src/lib.rs:25:9 — unsafe impl\n",
            ),
            (single, "\nDetails:\n  only_crate:\n    src/main.rs:1:1 — unsafe fn\n"),
            (
                vec![tie(Some("b")), tie(None), tie(Some("a"))],
                "\nDetails:\n  u:\n    f.rs:1:1\n    f.rs:1:1 — a\n    f.rs:1:1 — b\n",
            ),
        ];
        for (details, expected) in cases {
            let mut buf = Vec::new();
            print_details_text(&mut buf, &details).unwrap();
            assert_eq!(String::from_utf8(buf).unwrap(), expected);
        }
    }
}
