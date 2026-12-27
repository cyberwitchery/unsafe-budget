use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_path() -> PathBuf {
    project_root().join("tests/fixtures/sample_workspace")
}

fn multi_member_fixture_path() -> PathBuf {
    project_root().join("tests/fixtures/multi_member_workspace")
}

#[test]
#[ignore = "runs cargo"]
fn test_scan_sample_workspace() {
    let output = Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
        .arg("scan")
        .arg("--manifest-path")
        .arg(fixture_path().join("Cargo.toml"))
        .arg("--format")
        .arg("json")
        .output()
        .expect("failed to run unsafe-budget");

    assert!(output.status.success(), "scan failed: {:?}", output);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let result: serde_json::Value = serde_json::from_str(&stdout).expect("invalid json output");

    assert_eq!(result["analyzer_id"], "rustc_unsafe_lint");
    assert_eq!(result["language"], "rust");

    assert_eq!(
        unit_counts(&result),
        [("member".to_string(), "workspace".to_string(), 2)]
    );
}

#[test]
#[ignore = "runs cargo"]
fn test_each_scope_scans_and_lists_every_member() {
    for scope in ["--no-deps", "--include-deps"] {
        let output = Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
            .arg("scan")
            .arg("--manifest-path")
            .arg(multi_member_fixture_path().join("Cargo.toml"))
            .arg(scope)
            .arg("--format")
            .arg("json")
            .output()
            .expect("failed to run unsafe-budget");

        assert!(output.status.success(), "scan failed: {:?}", output);

        let stdout = String::from_utf8_lossy(&output.stdout);
        let result: serde_json::Value = serde_json::from_str(&stdout).expect("invalid json output");

        assert_eq!(
            unit_counts(&result),
            [
                ("rootpkg".to_string(), "workspace".to_string(), 0),
                ("sibling".to_string(), "workspace".to_string(), 2),
            ],
            "{scope}"
        );
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to run git");
    assert!(output.status.success(), "git {args:?} failed: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn git_crate(root: &Path, name: &str, lib: &str) -> PathBuf {
    let dir = root.join(name);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    fs::write(dir.join("src/lib.rs"), lib).unwrap();
    git(&dir, &["init", "-q"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);
    dir
}

/// `app` consumes `gitdep` and the `rev`-pinned `revdep` from `file://` git
/// sources, which cargo caps like registry dependencies. `app` and `gitdep` have
/// two unsafe blocks each, one of app's allowed; `revdep` has one.
fn write_capped_dependency_fixture(root: &Path) -> PathBuf {
    let dep = git_crate(
        root,
        "gitdep",
        r#"pub fn one() -> u8 {
    let x = 1u8;
    unsafe { *(&x as *const u8) }
}

pub fn two() -> u8 {
    let x = 2u8;
    unsafe { *(&x as *const u8) }
}
"#,
    );
    let revdep = git_crate(
        root,
        "revdep",
        r#"pub fn three() -> u8 {
    let x = 3u8;
    unsafe { *(&x as *const u8) }
}
"#,
    );
    let rev = git(&revdep, &["rev-parse", "HEAD"]);

    let app = root.join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\ngitdep = {{ git = \"file://{}\" }}\n\
             revdep = {{ git = \"file://{}\", rev = \"{rev}\" }}\n",
            dep.display(),
            revdep.display()
        ),
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        r#"pub fn counted() -> u8 {
    let x = gitdep::one();
    unsafe { *(&x as *const u8) }
}

#[allow(unsafe_code)]
pub fn allowed() -> u8 {
    let x = gitdep::two();
    unsafe { *(&x as *const u8) }
}
"#,
    )
    .unwrap();
    app.join("Cargo.toml")
}

fn unsafe_budget(root: &Path, manifest: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_unsafe-budget"));
    cmd.args(args)
        .arg("--manifest-path")
        .arg(manifest)
        .current_dir(root)
        .env("CARGO_HOME", root.join("cargo-home"));
    cmd
}

fn run_ok(cmd: &mut Command) -> Vec<u8> {
    let output = cmd.output().expect("failed to run unsafe-budget");
    assert!(output.status.success(), "{cmd:?} failed: {output:?}");
    output.stdout
}

fn scan_fixture(root: &Path, manifest: &Path, extra_args: &[&str]) -> serde_json::Value {
    let stdout =
        run_ok(unsafe_budget(root, manifest, &["scan", "--format", "json"]).args(extra_args));
    serde_json::from_slice(&stdout).expect("invalid json output")
}

fn capped_fixture_units() -> Vec<(String, String, u64)> {
    [
        ("app", "workspace", 2),
        ("gitdep", "dep", 2),
        ("revdep", "dep", 1),
    ]
    .into_iter()
    .map(|(name, kind, count)| (name.to_string(), kind.to_string(), count))
    .collect()
}

fn unit_counts(result: &serde_json::Value) -> Vec<(String, String, u64)> {
    result["units"]
        .as_array()
        .expect("units should be array")
        .iter()
        .map(|u| {
            (
                u["name"].as_str().unwrap().to_string(),
                u["kind"].as_str().unwrap().to_string(),
                u["unsafe_count"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
#[ignore = "runs cargo and git"]
fn test_scan_counts_capped_dependency_and_allowed_unsafe() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = write_capped_dependency_fixture(tmp.path());

    for run in ["cold", "warm"] {
        let result = scan_fixture(tmp.path(), &manifest, &[]);
        assert_eq!(unit_counts(&result), capped_fixture_units(), "{run} scan");
        assert_eq!(result["totals"]["workspace_unsafe"], 2, "{run} scan");
        assert_eq!(result["totals"]["deps_unsafe"], 3, "{run} scan");
    }
}

#[test]
#[ignore = "runs cargo and git"]
fn test_rev_bump_passes_check_with_empty_encoded_rustflags() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = write_capped_dependency_fixture(tmp.path());
    let run = |args: &[&str]| {
        run_ok(unsafe_budget(tmp.path(), &manifest, args).env("CARGO_ENCODED_RUSTFLAGS", ""))
    };

    let result: serde_json::Value =
        serde_json::from_slice(&run(&["scan", "--format", "json"])).unwrap();
    assert_eq!(unit_counts(&result), capped_fixture_units());

    run(&["update"]);
    let revdep = tmp.path().join("revdep");
    let old_rev = git(&revdep, &["rev-parse", "HEAD"]);
    git(&revdep, &["commit", "-q", "--allow-empty", "-m", "bump"]);
    let new_rev = git(&revdep, &["rev-parse", "HEAD"]);
    let app_toml = fs::read_to_string(&manifest).unwrap();
    assert!(app_toml.contains(&old_rev), "{app_toml}");
    fs::write(&manifest, app_toml.replace(&old_rev, &new_rev)).unwrap();
    run(&["check"]);
}

#[test]
#[ignore = "runs cargo and git"]
fn test_no_deps_excludes_dependency_units() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = write_capped_dependency_fixture(tmp.path());

    let result = scan_fixture(tmp.path(), &manifest, &["--no-deps"]);
    assert_eq!(
        unit_counts(&result),
        vec![("app".to_string(), "workspace".to_string(), 2)]
    );
    assert_eq!(result["totals"]["deps_unsafe"], 0);
    let details = result["details"]
        .as_array()
        .expect("details should be array");
    assert!(details.iter().all(|d| d["unit"] == "app"), "{details:?}");
}

#[test]
#[ignore = "runs cargo"]
fn test_scan_and_update_fail_when_a_crate_does_not_compile() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("Cargo.toml");
    fs::write(
        &manifest,
        "[package]\nname = \"broken\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::create_dir(tmp.path().join("src")).unwrap();
    fs::write(
        tmp.path().join("src/lib.rs"),
        "pub fn f() -> u8 { missing() }\n",
    )
    .unwrap();

    for command in ["scan", "update"] {
        let output = unsafe_budget(tmp.path(), &manifest, &[command])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{command}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("could not compile `broken`"),
            "{command}: {output:?}"
        );
    }
    assert!(!tmp.path().join("unsafe-budget.lock").exists());
}

#[test]
#[ignore = "runs cargo"]
fn test_scan_keeps_the_rustflags_of_cargo_config() {
    let rustc = Command::new("rustc").arg("-vV").output().unwrap();
    let rustc = String::from_utf8(rustc.stdout).unwrap();
    let host = rustc
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap();
    let target_section = format!("target.{host}");
    // (.cargo/config.toml section, CARGO_BUILD_RUSTFLAGS, extra scan args)
    let cases: [(Option<&str>, Option<&str>, &[&str]); 4] = [
        (Some("build"), None, &[]),
        (Some("target.'cfg(all())'"), None, &[]),
        (Some(&target_section), None, &["--targets", host]),
        (None, Some("--cfg fast_path"), &[]),
    ];
    for (section, build_env, args) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("Cargo.toml");
        fs::write(
            &manifest,
            "[package]\nname = \"fast\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir(tmp.path().join("src")).unwrap();
        fs::write(
            tmp.path().join("src/lib.rs"),
            "pub fn f(p: *const u8) -> u8 {\n    unsafe { *p }\n}\n\n\
             #[cfg(fast_path)]\npub fn g(p: *const u8) -> u8 {\n    unsafe { *p }\n}\n",
        )
        .unwrap();
        if let Some(section) = section {
            fs::create_dir(tmp.path().join(".cargo")).unwrap();
            fs::write(
                tmp.path().join(".cargo/config.toml"),
                format!("[{section}]\nrustflags = [\"--cfg\", \"fast_path\"]\n"),
            )
            .unwrap();
        }

        let mut cmd = unsafe_budget(
            tmp.path(),
            &manifest,
            &[&["scan", "--format", "json"][..], args].concat(),
        );
        cmd.env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("CARGO_BUILD_RUSTFLAGS");
        if let Some(flags) = build_env {
            cmd.env("CARGO_BUILD_RUSTFLAGS", flags);
        }
        let stdout = run_ok(&mut cmd);
        let result: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            result["totals"]["workspace_unsafe"], 2,
            "{section:?} {build_env:?} {args:?}"
        );
    }
}

#[test]
#[ignore = "runs cargo"]
fn test_check_counts_each_call_of_an_unsafe_macro() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("Cargo.toml");
    fs::write(
        &manifest,
        "[package]\nname = \"calls\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::create_dir(tmp.path().join("src")).unwrap();
    let write_body = |body: &str| {
        let lib = format!(
            "macro_rules! read {{\n    ($p:expr) => {{ unsafe {{ *$p }} }};\n}}\n\
             pub fn f(p: *const u8) -> u8 {{ {body} }}\n"
        );
        fs::write(tmp.path().join("src/lib.rs"), lib).unwrap();
    };
    // `--all-targets` compiles the crate twice.
    let check = || {
        let args = ["check", "--all-targets", "--format", "json"];
        let output = unsafe_budget(tmp.path(), &manifest, &args)
            .output()
            .unwrap();
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let count = result["scan"]["totals"]["workspace_unsafe"].as_u64();
        (output.status.code(), count)
    };

    write_body("read!(p)");
    run_ok(&mut unsafe_budget(
        tmp.path(),
        &manifest,
        &["update", "--all-targets"],
    ));
    assert_eq!(check(), (Some(0), Some(1)));

    write_body("read!(p) + read!(p)");
    assert_eq!(check(), (Some(2), Some(2)));

    fs::write(
        tmp.path().join("unsafe-budget.toml"),
        "[[ignore]]\nfile = \"src/lib.rs\"\nline = 2\n",
    )
    .unwrap();
    assert_eq!(check(), (Some(0), Some(0)));
}

#[test]
#[ignore = "runs cargo"]
fn test_scan_probes_rustflags_in_the_target_dir_not_tmpdir() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("Cargo.toml");
    fs::write(
        &manifest,
        "[package]\nname = \"probed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::create_dir(tmp.path().join("src")).unwrap();
    fs::write(tmp.path().join("src/lib.rs"), "").unwrap();
    let not_a_dir = tmp.path().join("not-a-dir");
    fs::write(&not_a_dir, "").unwrap();

    run_ok(
        unsafe_budget(tmp.path(), &manifest, &["scan"])
            .env("TMPDIR", &not_a_dir)
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS"),
    );
    let target: Vec<String> = fs::read_dir(tmp.path().join("target"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(target.contains(&"CACHEDIR.TAG".to_string()), "{target:?}");
    assert!(
        !target.iter().any(|f| f.starts_with("unsafe-budget-probe")),
        "{target:?}"
    );
}

#[cfg(unix)]
fn write_geiger_workspace(root: &Path) -> PathBuf {
    let ws = root.join("ws");
    for (name, manifest) in [
        (
            "alpha",
            "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nextra = []\nmore = []\n",
        ),
        (
            "beta",
            "[package]\nname = \"beta\"\nversion = \"0.2.0\"\nedition = \"2021\"\n\n[dependencies]\na2 = { path = \"../alpha\", package = \"alpha\" }\n",
        ),
    ] {
        fs::create_dir_all(ws.join(name).join("src")).unwrap();
        fs::write(ws.join(name).join("Cargo.toml"), manifest).unwrap();
        fs::write(ws.join(name).join("src/lib.rs"), "").unwrap();
    }
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"alpha\", \"beta\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    ws.join("Cargo.toml")
}

/// a `PATH` whose `cargo-geiger` logs its tab-joined argv and prints the report given for the member directory it scans.
#[cfg(unix)]
fn write_cargo_geiger_stub(root: &Path, reports: &[(&str, PathBuf)]) -> std::ffi::OsString {
    use std::os::unix::fs::PermissionsExt;

    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let cases: String = reports
        .iter()
        .map(|(dir, report)| format!("*/{dir}/Cargo.toml) cat \"{}\" ;;\n", report.display()))
        .collect();
    let stub = bin.join("cargo-geiger");
    fs::write(
        &stub,
        format!(
            r#"#!/bin/sh
(IFS=$(printf '\t'); printf '%s\n' "$*") >> "{log}"
case "$*" in
{cases}*) exit 1 ;;
esac
"#,
            log = root.join("geiger.log").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = vec![bin];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    std::env::join_paths(path).unwrap()
}

#[cfg(unix)]
#[test]
fn test_cargo_geiger_scans_each_member_and_counts_shared_dependencies_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let manifest = write_geiger_workspace(&root);
    let reports = project_root().join("tests/fixtures/cargo_geiger");
    let path = write_cargo_geiger_stub(
        &root,
        &[
            ("alpha", reports.join("alpha.json")),
            ("beta", reports.join("beta.json")),
        ],
    );
    let geiger = |args: &[&str]| {
        let mut cmd = unsafe_budget(
            &root,
            &manifest,
            &["scan", "--analyzer", "cargo_geiger", "--format", "json"],
        );
        cmd.args(args).env("PATH", &path);
        cmd
    };

    let stdout = run_ok(&mut geiger(&["--include-deps", "--features", "extra,more"]));
    let result: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        unit_counts(&result),
        [
            ("alpha", "workspace", 8),
            ("beta", "workspace", 4),
            ("itoa", "dep", 146),
        ]
        .map(|(name, kind, count)| (name.to_string(), kind.to_string(), count))
    );

    let log = fs::read_to_string(root.join("geiger.log")).unwrap();
    let mut calls: Vec<&str> = log.lines().collect();
    calls.sort();
    let alpha = root.join("ws/alpha/Cargo.toml");
    let beta = root.join("ws/beta/Cargo.toml");
    assert_eq!(
        calls,
        [
            format!(
                "geiger\t--output-format\tJson\t--build-dependencies\t--features\textra more\t--manifest-path\t{}",
                alpha.display()
            ),
            format!(
                "geiger\t--output-format\tJson\t--build-dependencies\t--manifest-path\t{}",
                beta.display()
            ),
        ]
    );

    fs::remove_file(root.join("geiger.log")).unwrap();
    run_ok(&mut geiger(&["--features", "extra more"]));
    let log = fs::read_to_string(root.join("geiger.log")).unwrap();
    assert!(
        log.lines().any(|call| call
            == format!(
                "geiger\t--output-format\tJson\t--build-dependencies\t--features\textra more\t--manifest-path\t{}",
                alpha.display()
            )),
        "{log}"
    );

    let stdout = run_ok(&mut geiger(&["--no-deps"]));
    let result: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        unit_counts(&result),
        [("alpha", "workspace", 8), ("beta", "workspace", 4)].map(|(name, kind, count)| (
            name.to_string(),
            kind.to_string(),
            count
        ))
    );

    for (feature, member) in [
        ("alpha/extra", &alpha),
        ("a2/extra", &beta),
        ("a2?/extra", &beta),
    ] {
        fs::remove_file(root.join("geiger.log")).unwrap();
        run_ok(&mut geiger(&["--features", feature]));
        let log = fs::read_to_string(root.join("geiger.log")).unwrap();
        let mut calls: Vec<&str> = log.lines().filter(|c| c.contains("--features")).collect();
        calls.sort();
        assert_eq!(
            calls,
            [format!(
                "geiger\t--output-format\tJson\t--build-dependencies\t--features\t{feature}\t--manifest-path\t{}",
                member.display()
            )],
            "{feature}"
        );
    }

    let output = geiger(&["--features", "nope"]).output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no workspace member has the feature `nope`"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn test_cargo_geiger_subtracts_a_nested_member_and_warns_about_generated_unsafe_code() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let ws = root.join("ws");
    for (dir, manifest) in [
        (
            ws.clone(),
            "[package]\nname = \"rootpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsibling = { path = \"sibling\" }\n\n[workspace]\nmembers = [\"sibling\"]\n",
        ),
        (
            ws.join("sibling"),
            "[package]\nname = \"sibling\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("Cargo.toml"), manifest).unwrap();
        fs::write(dir.join("src/lib.rs"), "").unwrap();
    }
    let reports = project_root().join("tests/fixtures/cargo_geiger");
    let mut report: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(reports.join("multi_member_root_on_sibling.json")).unwrap(),
    )
    .unwrap();
    // rootpkg gains 2 unsafe expressions of its own, sibling 3 in code that isn't compiled
    report["packages"][0]["unsafety"]["used"]["exprs"]["unsafe_"] = 7.into();
    for package in report["packages"].as_array_mut().unwrap() {
        package["unsafety"]["unused"]["exprs"]["unsafe_"] = 3.into();
    }
    let root_report = root.join("rootpkg.json");
    fs::write(&root_report, report.to_string()).unwrap();
    let out = ws.join("target/debug/build/gen-0123/out");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("gen.rs"), "pub unsafe fn f() {}\n").unwrap();
    let path = write_cargo_geiger_stub(
        &root,
        &[
            ("sibling", reports.join("multi_member_sibling.json")),
            ("ws", root_report),
        ],
    );

    let mut cmd = unsafe_budget(
        &root,
        &ws.join("Cargo.toml"),
        &[
            "scan",
            "--analyzer",
            "cargo_geiger",
            "--format",
            "json",
            "--no-deps",
        ],
    );
    cmd.env("PATH", &path)
        .env("CARGO_TARGET_DIR", ws.join("target"));
    let result: serde_json::Value = serde_json::from_slice(&run_ok(&mut cmd)).unwrap();

    assert_eq!(
        unit_counts(&result),
        [("rootpkg", "workspace", 2), ("sibling", "workspace", 5)].map(|(name, kind, count)| (
            name.to_string(),
            kind.to_string(),
            count
        ))
    );
    let warnings = result["parse_warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0]["message"]
            .as_str()
            .unwrap()
            .starts_with(&format!(
                "cargo-geiger: rootpkg may be credited with the unsafe code a build script generated in {};",
                out.join("gen.rs").display()
            )),
        "{warnings:?}"
    );
}

/// a `PATH` whose `go` prints `packages` and whose `go-geiger` prints `table`, each logging its directory and argv.
#[cfg(unix)]
fn write_go_geiger_stub(root: &Path, packages: &[&str], table: &Path) -> std::ffi::OsString {
    use std::os::unix::fs::PermissionsExt;

    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    for (name, output) in [
        ("go", format!("printf '%s\\n' '{}'", packages.join("' '"))),
        ("go-geiger", format!("cat \"{}\"", table.display())),
    ] {
        let stub = bin.join(name);
        let log = root.join("go.log");
        fs::write(
            &stub,
            format!(
                "#!/bin/sh\necho \"$(pwd -P) {name} $*\" >> \"{}\"\n{output}\n",
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut path = vec![bin];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    std::env::join_paths(path).unwrap()
}

#[cfg(unix)]
#[test]
fn test_go_geiger_counts_each_package_of_its_tables_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let project = root.join("mp");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("go.mod"), "module example.com/mp\n\ngo 1.21\n").unwrap();
    let path = write_go_geiger_stub(
        &root,
        &[
            "example.com/mp",
            "example.com/mp/clean",
            "example.com/mp/inner [example.com/mp]",
        ],
        &project_root().join("tests/fixtures/go_geiger/mp.out"),
    );

    let stdout = run_ok(
        unsafe_budget(
            &project,
            Path::new("go.mod"),
            &[
                "scan",
                "--analyzer",
                "go_geiger",
                "--format",
                "json",
                "--include-deps",
            ],
        )
        .env("PATH", &path),
    );
    let result: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        unit_counts(&result),
        [
            ("example.com/dep", "dep", 4),
            ("example.com/mp", "workspace", 1),
            ("example.com/mp/clean", "workspace", 0),
            ("example.com/mp/inner", "workspace", 2),
        ]
        .map(|(name, kind, count)| (name.to_string(), kind.to_string(), count))
    );
    assert_eq!(result["totals"]["overall_unsafe"], 7);
    assert_eq!(result.get("parse_warnings"), None);

    let stdout = run_ok(
        unsafe_budget(
            &root,
            &project.join("go.mod"),
            &["scan", "--analyzer", "go_geiger", "--no-deps"],
        )
        .env("PATH", &path),
    );
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("Overall: 3 unsafe"), "{text}");
    assert!(!text.contains("example.com/dep"), "{text}");

    let calls = format!(
        "{0} go list -m\n{0} go list -e -deps -f {1} ./...\n{0} go-geiger --max-depth 1000000 ./...\n",
        project.display(),
        "{{with .Module}}{{if .Main}}{{$.ImportPath}}{{end}}{{end}}"
    );
    assert_eq!(
        fs::read_to_string(root.join("go.log")).unwrap(),
        calls.repeat(2)
    );
}

#[cfg(unix)]
#[test]
fn test_go_geiger_fails_when_go_list_m_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let path = write_go_geiger_stub(
        &root,
        &[],
        &project_root().join("tests/fixtures/go_geiger/mp.out"),
    );
    fs::write(
        root.join("bin/go"),
        "#!/bin/sh\n[ \"$2\" != -m ] || exit 1\n",
    )
    .unwrap();

    let output = unsafe_budget(
        &root,
        Path::new("go.mod"),
        &["scan", "--analyzer", "go_geiger"],
    )
    .env("PATH", &path)
    .output()
    .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("go list -m failed"),
        "{output:?}"
    );
}

#[test]
fn test_unusable_files_are_named_in_the_error() {
    let sarif = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"results":[]}]}"#;
    let cases = [
        (
            "scan",
            "unsafe-budget.toml",
            Some("mode = [\n"),
            "toml parse error",
        ),
        ("scan", "unsafe-budget.toml", None, "io error"),
        (
            "scan",
            "in.sarif",
            Some(r#"{"version":"2.1.0","runs":["#),
            "json error",
        ),
        ("check", "unsafe-budget.lock", None, "io error"),
        ("update", "unsafe-budget.lock", None, "io error"),
    ];
    for (command, file, contents, kind) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("in.sarif");
        fs::write(&input, sarif).unwrap();
        let path = tmp.path().join(file);
        match contents {
            Some(contents) => fs::write(&path, contents).unwrap(),
            None => fs::create_dir(&path).unwrap(),
        }

        let output = unsafe_budget(tmp.path(), &input, &[command, "--analyzer", "sarif"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{command} {file}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains(&format!("error: {kind}: {}: ", path.display())),
            "{command} {file}: {output:?}"
        );
    }
}

#[test]
fn test_missing_config_path_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("in.sarif");
    fs::write(
        &input,
        r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"results":[]}]}"#,
    )
    .unwrap();
    let config = tmp.path().join("missing.toml");
    let expected = format!("error: io error: {}: ", config.display());
    for command in ["scan", "check", "update"] {
        let output = unsafe_budget(tmp.path(), &input, &[command, "--analyzer", "sarif"])
            .arg("--config")
            .arg(&config)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{command}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&expected),
            "{command}: {output:?}"
        );
    }
    let output = Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
        .args(["plugins", "--config"])
        .arg(&config)
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(!output.status.success(), "plugins: {output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&expected),
        "plugins: {output:?}"
    );
    assert!(!tmp.path().join("unsafe-budget.lock").exists());
}

#[test]
fn test_sarif_output_leaves_out_an_unknown_line_or_column() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("in.sarif");
    fs::write(
        &input,
        r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"results":[
{"ruleId":"x","message":{"text":"no region"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.rs"}}}]},
{"ruleId":"x","message":{"text":"line only"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/b.rs"},"region":{"startLine":7}}}]}
]}]}"#,
    )
    .unwrap();

    let stdout = run_ok(&mut unsafe_budget(
        tmp.path(),
        &input,
        &["scan", "--analyzer", "sarif", "--format", "sarif"],
    ));
    let sarif: serde_json::Value = serde_json::from_slice(&stdout).expect("invalid sarif output");
    let regions: Vec<_> = sarif["runs"][0]["results"]
        .as_array()
        .expect("results should be array")
        .iter()
        .map(|result| {
            let pl = &result["locations"][0]["physicalLocation"];
            (
                pl["artifactLocation"]["uri"].as_str().unwrap(),
                pl.get("region"),
            )
        })
        .collect();
    assert_eq!(
        regions,
        vec![
            ("src/a.rs", None),
            ("src/b.rs", Some(&serde_json::json!({"startLine": 7}))),
        ]
    );

    let stdout = run_ok(&mut unsafe_budget(
        tmp.path(),
        &input,
        &["scan", "--analyzer", "sarif", "--details"],
    ));
    let text = String::from_utf8(stdout).unwrap();
    assert!(
        text.ends_with("  src:\n    src/a.rs — no region\n    src/b.rs:7 — line only\n"),
        "{text}"
    );
}

#[test]
fn test_update_fails_on_an_invalid_config_without_writing_the_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("in.sarif");
    fs::write(
        &input,
        r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"results":[]}]}"#,
    )
    .unwrap();
    fs::write(
        tmp.path().join("unsafe-budget.toml"),
        "[warnings]\nthreshold = 5.0\n",
    )
    .unwrap();

    let output = unsafe_budget(tmp.path(), &input, &["update", "--analyzer", "sarif"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("warnings.threshold must be between 0.0 and 1.0, got 5"),
        "{output:?}"
    );
    assert!(!tmp.path().join("unsafe-budget.lock").exists());
}

#[cfg(unix)]
#[test]
fn test_plugins_config_timeout_bounds_the_info_probe() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let plugin = bin.join("unsafe-budget-plugin-slow");
    fs::write(
        &plugin,
        r#"#!/bin/sh
echo '{"language":"slow"}'
exec sleep 30
"#,
    )
    .unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    // a stub that cannot run also lists as unknown, so a fast one shows the stubs run
    let fast = bin.join("unsafe-budget-plugin-fast");
    fs::write(&fast, "#!/bin/sh\necho '{\"language\":\"fast\"}'\n").unwrap();
    fs::set_permissions(&fast, fs::Permissions::from_mode(0o755)).unwrap();
    let config = tmp.path().join("timeout.toml");
    fs::write(&config, "plugin_timeout_secs = 1\n").unwrap();
    let mut path = vec![bin];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));

    let stdout = run_ok(
        Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
            .args(["plugins", "--format", "json", "--config"])
            .arg(&config)
            .current_dir(tmp.path())
            .env("PATH", std::env::join_paths(path).unwrap()),
    );
    let plugins: Vec<serde_json::Value> = serde_json::from_slice(&stdout).unwrap();
    let language = |id: &str| plugins.iter().find(|p| p["id"] == id).unwrap()["language"].clone();
    assert_eq!(language("fast"), "fast", "{plugins:?}");
    assert_eq!(language("slow"), "unknown", "{plugins:?}");
}

#[cfg(unix)]
#[test]
fn test_scan_runs_the_plugin_named_by_analyzer_from_path() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let plugin = bin.join("unsafe-budget-plugin-demo");
    fs::write(
        &plugin,
        r#"#!/bin/sh
echo '{"tool_version":"1.0.0","analyzer_id":"demo","language":"demo","scope":{"workspace_only":false,"include_deps":true,"features":[],"all_targets":false,"targets":[]},"units":[{"name":"app","kind":"workspace","unsafe_count":3}],"totals":{"workspace_unsafe":3,"deps_unsafe":0,"overall_unsafe":3}}'
"#,
    )
    .unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = vec![bin];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));

    let stdout = run_ok(
        Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
            .args(["scan", "--analyzer", "demo", "--format", "json"])
            .current_dir(tmp.path())
            .env("PATH", std::env::join_paths(path).unwrap()),
    );
    let result: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(result["analyzer_id"], "demo", "{result}");
    assert_eq!(result["totals"]["overall_unsafe"], 3, "{result}");
}

#[cfg(unix)]
#[test]
fn test_a_path_entry_that_is_not_utf8_hides_no_plugin() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let plugin = bin.join("unsafe-budget-plugin-demo");
    fs::write(
        &plugin,
        r#"#!/bin/sh
if [ "$1" = --info ]; then echo '{"language":"demo"}'; exit 0; fi
echo '{"tool_version":"1.0.0","analyzer_id":"demo","language":"demo","scope":{"workspace_only":false,"include_deps":true,"features":[],"all_targets":false,"targets":[]},"units":[{"name":"app","kind":"workspace","unsafe_count":3}],"totals":{"workspace_unsafe":3,"deps_unsafe":0,"overall_unsafe":3}}'
"#,
    )
    .unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    let not_utf8 = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/no/such\xffdir"));
    let mut path = vec![not_utf8, bin];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(path).unwrap();

    let listed = run_ok(
        Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
            .args(["plugins", "--format", "json"])
            .current_dir(tmp.path())
            .env("PATH", &path),
    );
    let listed: Vec<serde_json::Value> = serde_json::from_slice(&listed).unwrap();
    assert!(listed.iter().any(|p| p["id"] == "demo"), "{listed:?}");
    let scanned = run_ok(
        Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
            .args(["scan", "--analyzer", "demo", "--format", "json"])
            .current_dir(tmp.path())
            .env("PATH", &path),
    );
    let scanned: serde_json::Value = serde_json::from_slice(&scanned).unwrap();
    assert_eq!(scanned["totals"]["overall_unsafe"], 3, "{scanned}");
}

const LOCK_SCOPE: &str = "workspace_only = false\ninclude_deps = true\nfeatures = []\nall_features = false\nno_default_features = false\nall_targets = false\ntargets = []\n";

fn lock_file(tool_version: &str, scope: &str, units: &[(&str, u64)]) -> String {
    let mut lock = format!(
        "# Auto-generated by unsafe-budget. Do not edit manually.\n\n\
         tool_version = \"{tool_version}\"\nanalyzer_id = \"rustc_unsafe_lint\"\n\n\
         [scope]\n{scope}\n[totals]\nworkspace_unsafe = 0\ndeps_unsafe = 0\noverall_unsafe = 0\n"
    );
    for (name, count) in units {
        lock += &format!(
            "\n[[units]]\nname = \"{name}\"\nkind = \"workspace\"\nunsafe_count = {count}\n"
        );
    }
    lock
}

fn lock_diff(old: &str, new: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let tmp = tempfile::tempdir().unwrap();
    let (old_path, new_path) = (tmp.path().join("old.lock"), tmp.path().join("new.lock"));
    fs::write(&old_path, old).unwrap();
    fs::write(&new_path, new).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_unsafe-budget"))
        .arg("lock-diff")
        .args(args)
        .arg(&old_path)
        .arg(&new_path)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn changed_unit(name: &str, old: &str, new: &str) -> String {
    format!("{name:<30} {old:>6} -> {new}\n")
}

#[test]
fn test_lock_diff_reports_the_units_whose_count_changed() {
    let lock = |units: &[(&str, u64)]| lock_file("0.6.0", LOCK_SCOPE, units);
    let relaid = r#"analyzer_id="rustc_unsafe_lint"
tool_version   =   "0.6.0"
units = [ { unsafe_count = 5, name = "libc", kind = "workspace" }, { kind = "workspace", name = "app", unsafe_count = 2 } ]
totals = { overall_unsafe = 0, deps_unsafe = 0, workspace_unsafe = 0 }
scope = { targets = [], all_targets = false, no_default_features = false, all_features = false, features = [], include_deps = true, workspace_only = false }
"#;
    let legacy_scope = LOCK_SCOPE.replace("workspace_only = false", "workspace_only = true");
    let no_deps_scope = legacy_scope.replace("include_deps = true", "include_deps = false");
    let both = lock(&[("app", 2), ("libc", 5)]);
    // old lock, new lock -> exit code, output
    let cases = [
        (both.clone(), both.clone(), 0, String::new()),
        (
            both.clone(),
            lock(&[("app", 3), ("libc", 4)]),
            3,
            changed_unit("app", "2", "3") + &changed_unit("libc", "5", "4"),
        ),
        (
            lock(&[("app", 2)]),
            both.clone(),
            3,
            changed_unit("libc", "-", "5"),
        ),
        (
            both.clone(),
            lock(&[("app", 2)]),
            3,
            changed_unit("libc", "5", "-"),
        ),
        (
            lock(&[("app", 0)]),
            lock(&[("lib", 0)]),
            3,
            changed_unit("app", "0", "-") + &changed_unit("lib", "-", "0"),
        ),
        (
            lock_file("0.6.0", &legacy_scope, &[("app", 2)]),
            lock_file("0.6.0", &no_deps_scope, &[("app", 2)]),
            0,
            String::new(),
        ),
        (
            lock_file("0.5.2", LOCK_SCOPE, &[("app", 2)]),
            lock(&[("app", 2)]),
            0,
            "tool version 0.5.2 -> 0.6.0\n".into(),
        ),
        (both.clone(), relaid.into(), 0, String::new()),
    ];
    for (old, new, code, expected) in cases {
        let (status, stdout, stderr) = lock_diff(&old, &new, &[]);
        assert_eq!(
            (status, stdout.as_str(), stderr.as_str()),
            (Some(code), expected.as_str(), ""),
            "{old}\n->\n{new}"
        );
    }
}

#[test]
fn test_lock_diff_names_each_analyzer_or_scope_field_that_differs() {
    let old = lock_file("0.6.0", LOCK_SCOPE, &[("app", 2)]);
    let changed = |from: &str, to: &str| {
        assert!(old.contains(from), "{from}");
        old.replacen(from, to, 1)
    };
    let cases = [
        (
            changed("\"rustc_unsafe_lint\"", "\"cargo_geiger\""),
            "analyzer: baseline=rustc_unsafe_lint, current=cargo_geiger",
        ),
        (
            changed("include_deps = true", "include_deps = false"),
            "include_deps: baseline=true, current=false",
        ),
        (
            changed("features = []", "features = [\"simd\"]"),
            "features: baseline=[], current=[\"simd\"]",
        ),
        (
            changed("all_features = false", "all_features = true"),
            "all_features: baseline=false, current=true",
        ),
        (
            changed("no_default_features = false", "no_default_features = true"),
            "no_default_features: baseline=false, current=true",
        ),
        (
            changed("all_targets = false", "all_targets = true"),
            "all_targets: baseline=false, current=true",
        ),
        (
            changed("targets = []", "targets = [\"wasm32-unknown-unknown\"]"),
            "targets: baseline=[], current=[\"wasm32-unknown-unknown\"]",
        ),
        (
            changed(
                "targets = []\n",
                "targets = []\nmanifest_path = \"sub/Cargo.toml\"\n",
            ),
            "manifest_path: baseline=None, current=Some(\"sub/Cargo.toml\")",
        ),
        (
            changed("targets = []\n", "targets = []\nsarif_rules = [\"r\"]\n"),
            "sarif_rules: baseline=None, current=Some([\"r\"])",
        ),
    ];
    for (new, expected) in cases {
        let (status, stdout, _) = lock_diff(&old, &new, &[]);
        assert_eq!(
            (status, stdout),
            (Some(4), format!("{expected}\n")),
            "{new}"
        );
    }
}

#[test]
fn test_lock_diff_name_only_lists_the_changed_units() {
    let old = lock_file("0.6.0", LOCK_SCOPE, &[("app", 2), ("libc", 5)]);
    let new = lock_file("0.6.0", LOCK_SCOPE, &[("app", 3), ("libc", 5), ("ring", 1)]);
    let (status, stdout, _) = lock_diff(&old, &new, &["--name-only"]);
    assert_eq!((status, stdout.as_str()), (Some(3), "app\nring\n"));
}

#[test]
fn test_lock_diff_refuses_a_lock_from_a_newer_release() {
    let old = lock_file("0.6.0", LOCK_SCOPE, &[("app", 2)]);
    let new = lock_file("99.0.0", LOCK_SCOPE, &[("app", 2)]);
    let (status, stdout, stderr) = lock_diff(&old, &new, &[]);
    assert_eq!((status, stdout.as_str()), (Some(1), ""));
    assert!(
        stderr.contains(&format!(
            "new.lock was written by unsafe-budget 99.0.0, newer than this {}",
            env!("CARGO_PKG_VERSION")
        )),
        "{stderr}"
    );
}
