//! End-to-end self-contained `scry-cli` binary regression tests killing all CLI/main/watch
//! mutants (`foil-scry-1251c88f`, `e5980107`, `536a5a34`, plus the 17 Wave 3 CLI mutants:
//! `032c6cc9`, `17ecadbc`, `2d3dfd66`, `32c998fd`, `47fbf1dd`, `62076080`, `68110548`,
//! `78b40685`, `8de350fd`, `980a7e1f`, `af34fb32`, `b5ca76f2`, `b637170c`, `cacb2fec`,
//! `cdbc57ac`, `f1f2beca`, `f443ae6d`) with zero dependency on the surrounding repo's git history.

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static WHET_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = WHET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-whet-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git_ok(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Scry Whet")
        .env("GIT_AUTHOR_EMAIL", "whet-local")
        .env("GIT_COMMITTER_NAME", "Scry Whet")
        .env("GIT_COMMITTER_EMAIL", "whet-local")
        .output()
        .expect("git command failed to spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Build a self-contained 2-commit workspace git repo with 3 crates (`alpha`, `beta`, `gamma`)
/// and `.scry-wards.toml` (cloisters + vows) inside a tempdir.
fn build_fixture_git_repo(tag: &str) -> TempDirGuard {
    let dir = TempDirGuard::new(tag);
    let root = dir.path();

    git_ok(root, &["init", "-b", "main"]);
    git_ok(root, &["config", "user.name", "Scry Whet"]);
    git_ok(root, &["config", "user.email", "whet-local"]);

    std::fs::create_dir_all(root.join("crates/alpha/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/beta/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/gamma/src")).unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/alpha\", \"crates/beta\", \"crates/gamma\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/alpha/src/lib.rs"),
        "pub fn alpha_fn() -> u32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/beta/src/lib.rs"),
        "pub fn beta_fn() -> u32 { 2 }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/gamma/Cargo.toml"),
        "[package]\nname = \"gamma\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nalpha = { path = \"../alpha\" }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/gamma/src/lib.rs"),
        "pub fn gamma_fn() -> u32 { alpha::alpha_fn() + 3 }\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".scry-wards.toml"),
        r#"[[cloister]]
name = "alpha_tier"
tier = "millenarian"
paths = ["crates/alpha/**"]

[[cloister]]
name = "beta_tier"
tier = "outer"
paths = ["crates/beta/**"]

[[cloister]]
name = "gamma_tier"
tier = "outer"
paths = ["crates/gamma/**"]

[[vow]]
id = "v_match"
source = "alpha"
target = "beta"
kind = "crate"

[[vow]]
id = "v_other"
source = "gamma"
target = "beta"
kind = "crate"
"#,
    )
    .unwrap();

    git_ok(root, &["add", "."]);
    git_ok(root, &["commit", "-m", "initial fixture"]);

    // Commit 2: touch outer crate only so HEAD~1..HEAD diff is non-empty and clean.
    std::fs::write(
        root.join("crates/beta/src/lib.rs"),
        "pub fn beta_fn() -> u32 { 20 }\n",
    )
    .unwrap();
    git_ok(root, &["add", "crates/beta/src/lib.rs"]);
    git_ok(root, &["commit", "-m", "bump beta"]);

    dir
}

#[test]
fn whet_cli_bin_watch_stdin_reads_until_eof_and_exits_cleanly() {
    // Kills foil-scry-1251c88f (run_watch `if n == 0` -> `if n != 0`),
    // plus foil-scry-0b3af966 (`--threshold` eq), foil-scry-c3ddaacb (`--threshold` i+1),
    // and foil-scry-536a5a34 (`if exit_code != 0` -> `== 0`)
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let mut child = Command::new(bin)
        .args(["watch", "--threshold", "0.5"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli watch");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            r#"{{"event":"node","id":"n0","kind":"Root","title":"alpha","tactic":"intro","goal_state":"g0"}}"#
        )
        .unwrap();
    }

    let output = child.wait_with_output().expect("wait scry-cli watch");
    assert_eq!(
        output.status.code(),
        Some(0),
        "scry-cli watch must exit 0 on EOF; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let digest: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("final digest must be valid JSON");
    assert_eq!(
        digest["steps"].as_u64(),
        Some(1),
        "watch must ingest the NDJSON node before EOF break; got {digest}"
    );
}

#[test]
fn whet_cli_bin_main_prints_stdout_and_propagates_nonzero_exit() {
    // Kills foil-scry-e5980107 (`if !out.is_empty()` -> `&& false`)
    // and foil-scry-536a5a34 (`if exit_code != 0` -> `== 0`)
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let ver = Command::new(bin)
        .arg("--version")
        .output()
        .expect("run scry-cli --version");
    assert_eq!(ver.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(
        stdout.trim().starts_with("scry-cli "),
        "main must print non-empty output to stdout; got `{stdout}`"
    );

    // Non-zero exit code (3 = unfathomed for unknown source in pierce) using self-contained fixture repo
    let fixture = build_fixture_git_repo("main-exit");
    let unfathomed = Command::new(bin)
        .args([
            "pierce",
            fixture.path().to_str().unwrap(),
            "--source",
            "definitely_missing_crate_xyz",
            "--target",
            "also_missing_crate_xyz",
            "--commits",
            "2",
        ])
        .output()
        .expect("run scry-cli pierce");
    assert_eq!(
        unfathomed.status.code(),
        Some(3),
        "main must exit with non-zero verdict exit_code=3"
    );
}

#[test]
fn whet_cli_self_contained_kills_poison_pill_and_pierce_arg_mutants() {
    // Kills:
    // - foil-scry-32c998fd (poison-pill `--commits` i+1 -> i+0)
    // - foil-scry-78b40685 (pierce `--before` i+1 -> i+0)
    // - foil-scry-17ecadbc (pierce `--after` i+1 -> i+0)
    // - foil-scry-b637170c (pierce `--vow` i+1 -> i+0)
    // - foil-scry-8de350fd (pierce `--kind ward` v.source == threshold.source -> !=)
    // - foil-scry-cacb2fec (pierce `--kind ward` if !invs.is_empty() -> && false)
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let fixture = build_fixture_git_repo("pierce-pp");
    let repo = fixture.path().to_str().unwrap();

    // 1. dom poison-pill --commits 2 (kills 32c998fd)
    let pp = Command::new(bin)
        .args([
            "dom",
            "poison-pill",
            repo,
            "--source",
            "alpha",
            "--commits",
            "2",
        ])
        .output()
        .expect("run scry-cli dom poison-pill");
    assert_eq!(
        pp.status.code(),
        Some(0),
        "dom poison-pill --commits 2 must exit 0; stderr={}",
        String::from_utf8_lossy(&pp.stderr)
    );
    let pp_json: Value = serde_json::from_slice(&pp.stdout).expect("valid poison-pill JSON");
    assert!(
        pp_json.to_string().contains("alpha"),
        "poison-pill output must reference alpha; got {pp_json}"
    );

    // 2. pierce --before <f1> --after <f2> (kills 78b40685 & 17ecadbc)
    let trace_json = json!({
        "format": "scry-trace/1",
        "title": "eq-trace",
        "status": "proved",
        "nodes": [{ "id": "n0", "title": "claim", "status": "TRUE" }],
        "links": []
    })
    .to_string();
    let before_p = fixture.path().join("before.json");
    let after_p = fixture.path().join("after.json");
    std::fs::write(&before_p, &trace_json).unwrap();
    std::fs::write(&after_p, &trace_json).unwrap();
    let tr = Command::new(bin)
        .args([
            "pierce",
            "--before",
            before_p.to_str().unwrap(),
            "--after",
            after_p.to_str().unwrap(),
        ])
        .output()
        .expect("run scry-cli pierce --before --after");
    assert_eq!(
        tr.status.code(),
        Some(0),
        "pierce --before --after identical traces must exit 0; stderr={}",
        String::from_utf8_lossy(&tr.stderr)
    );
    let tr_json: Value = serde_json::from_slice(&tr.stdout).expect("valid pierce trace JSON");
    assert_eq!(tr_json["verdict"], "clear");

    // 3. pierce --vows .scry-wards.toml --vow v_match (kills b637170c)
    let vow = Command::new(bin)
        .args([
            "pierce",
            repo,
            "--vows",
            ".scry-wards.toml",
            "--vow",
            "v_match",
            "--commits",
            "2",
        ])
        .output()
        .expect("run scry-cli pierce --vow");
    assert_eq!(
        vow.status.code(),
        Some(0),
        "pierce --vow v_match must exit 0; stderr={}",
        String::from_utf8_lossy(&vow.stderr)
    );
    let vow_json: Value = serde_json::from_slice(&vow.stdout).expect("valid vows JSON");
    assert_eq!(vow_json["verdict"], "clear");
    let vows_arr = vow_json["vow_results"]
        .as_array()
        .expect("vow_results array");
    assert_eq!(vows_arr.len(), 1);
    assert_eq!(vows_arr[0]["id"], "v_match");

    // 4. pierce --kind ward attaches matching vow invariants only (kills 8de350fd & cacb2fec)
    let ward = Command::new(bin)
        .args([
            "pierce",
            repo,
            "--source",
            "alpha",
            "--target",
            "beta",
            "--kind",
            "ward",
            "--commits",
            "2",
        ])
        .output()
        .expect("run scry-cli pierce --kind ward");
    assert_eq!(
        ward.status.code(),
        Some(0),
        "pierce --kind ward must exit 0; stderr={}",
        String::from_utf8_lossy(&ward.stderr)
    );
    let ward_json: Value = serde_json::from_slice(&ward.stdout).expect("valid ward JSON");
    assert_eq!(
        ward_json["threshold"]["invariants"],
        json!(["v_match"]),
        "ward threshold must attach only matching source+target vow v_match"
    );
}

#[test]
fn whet_cli_self_contained_kills_dom_repo_check_diff_and_builtins_mutants() {
    // Kills:
    // - foil-scry-032c6cc9 (dom repo `--focus` == -> !=)
    // - foil-scry-b5ca76f2 (dom repo `--focus` i+1 -> i+0)
    // - foil-scry-68110548 (dom repo `--focus-file` == -> !=)
    // - foil-scry-2d3dfd66 (dom repo `--focus-file` i+1 -> i+0)
    // - foil-scry-f1f2beca (dom check-diff `--wards` i+1 -> i+0)
    // - foil-scry-980a7e1f (dom raft tail.is_empty() -> && false)
    // - foil-scry-f443ae6d (dom siege tail.is_empty() -> && false)
    // - foil-scry-47fbf1dd (dom lean tail == ["--demo"] -> !=)
    // - foil-scry-62076080 (dom lean flag == "--erdos" -> !=)
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let fixture = build_fixture_git_repo("dom-repo");
    let repo = fixture.path().to_str().unwrap();

    // 1. dom repo <repo> --commits 2 (positional path without --focus / --focus-file; kills 032c6cc9 & 68110548)
    let r_plain = Command::new(bin)
        .args(["dom", "repo", repo, "--commits", "2"])
        .output()
        .expect("run scry-cli dom repo");
    assert_eq!(
        r_plain.status.code(),
        Some(0),
        "dom repo plain must exit 0; stderr={}",
        String::from_utf8_lossy(&r_plain.stderr)
    );

    // 2. dom repo <repo> --focus alpha --commits 2 (kills 032c6cc9 & b5ca76f2)
    let r_focus = Command::new(bin)
        .args(["dom", "repo", repo, "--focus", "alpha", "--commits", "2"])
        .output()
        .expect("run scry-cli dom repo --focus");
    assert_eq!(
        r_focus.status.code(),
        Some(0),
        "dom repo --focus alpha must exit 0; stderr={}",
        String::from_utf8_lossy(&r_focus.stderr)
    );
    let rf_json: Value = serde_json::from_slice(&r_focus.stdout).expect("valid focus JSON");
    assert_eq!(
        rf_json["focused"]["module"].as_str(),
        Some("crates/alpha"),
        "focused module must be crates/alpha, not --focus; got {rf_json}"
    );

    // 3. dom repo <repo> --focus-file crates/alpha/src/lib.rs --commits 2 (kills 68110548 & 2d3dfd66)
    let r_file = Command::new(bin)
        .args([
            "dom",
            "repo",
            repo,
            "--focus-file",
            "crates/alpha/src/lib.rs",
            "--commits",
            "2",
        ])
        .output()
        .expect("run scry-cli dom repo --focus-file");
    assert_eq!(
        r_file.status.code(),
        Some(0),
        "dom repo --focus-file must exit 0; stderr={}",
        String::from_utf8_lossy(&r_file.stderr)
    );
    let rfile_json: Value = serde_json::from_slice(&r_file.stdout).expect("valid focus-file JSON");
    assert!(
        rfile_json.to_string().contains("crates/alpha/src/lib.rs"),
        "focus-file JSON must reference crates/alpha/src/lib.rs; got {rfile_json}"
    );

    // 4. dom check-diff <repo> --base HEAD~1 --wards .scry-wards.toml --commits 2 (kills f1f2beca)
    let cd = Command::new(bin)
        .args([
            "dom",
            "check-diff",
            repo,
            "--base",
            "HEAD~1",
            "--wards",
            ".scry-wards.toml",
            "--commits",
            "2",
        ])
        .output()
        .expect("run scry-cli dom check-diff --wards");
    assert_eq!(
        cd.status.code(),
        Some(0),
        "dom check-diff --wards must exit 0; stderr={}",
        String::from_utf8_lossy(&cd.stderr)
    );
    let cd_json: Value = serde_json::from_slice(&cd.stdout).expect("valid check-diff JSON");
    assert_eq!(cd_json["ok"], true);

    // 5. dom raft (kills 980a7e1f)
    let raft = Command::new(bin)
        .args(["dom", "raft"])
        .output()
        .expect("run scry-cli dom raft");
    assert_eq!(raft.status.code(), Some(0));
    let raft_json: Value = serde_json::from_slice(&raft.stdout).expect("valid raft JSON");
    assert_eq!(raft_json["format"], "scry-digest/1");

    // 6. dom siege (kills f443ae6d)
    let siege = Command::new(bin)
        .args(["dom", "siege"])
        .output()
        .expect("run scry-cli dom siege");
    assert_eq!(siege.status.code(), Some(0));
    let siege_json: Value = serde_json::from_slice(&siege.stdout).expect("valid siege JSON");
    assert_eq!(siege_json["format"], "scry-digest/1");

    // 7. dom lean --erdos & --demo (kills 47fbf1dd & 62076080)
    let erdos = Command::new(bin)
        .args(["dom", "lean", "--erdos"])
        .output()
        .expect("run scry-cli dom lean --erdos");
    assert_eq!(
        erdos.status.code(),
        Some(0),
        "dom lean --erdos must exit 0; stderr={}",
        String::from_utf8_lossy(&erdos.stderr)
    );
    let erdos_json: Value = serde_json::from_slice(&erdos.stdout).expect("valid erdos JSON");
    assert!(
        !erdos_json["ashby_phase"].is_null(),
        "dom lean --erdos must include ashby_phase (not Euclid --demo)"
    );

    let demo = Command::new(bin)
        .args(["dom", "lean", "--demo"])
        .output()
        .expect("run scry-cli dom lean --demo");
    assert_eq!(demo.status.code(), Some(0));
    let demo_json: Value = serde_json::from_slice(&demo.stdout).expect("valid demo JSON");
    assert!(
        demo_json["ashby_phase"].is_null(),
        "dom lean --demo must return Euclid demo (ashby_phase=null)"
    );
}

#[test]
fn whet_cli_self_contained_kills_watch_sock_mutants() {
    // Kills:
    // - foil-scry-af34fb32 (watch `--sock` == -> !=)
    // - foil-scry-cdbc57ac (watch `--sock` i+1 -> i+0)
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("watch-sock");
    // Pre-create a directory named `--sock` in CWD so if mutant cdbc57ac binds `"--sock"`,
    // UnixListener::bind fails immediately instead of blocking.
    std::fs::create_dir_all(dir.path().join("--sock")).unwrap();

    // 1. Unknown flag must fail with usage (kills af34fb32 where != "--sock" would swallow it)
    let bogus = Command::new(bin)
        .args(["watch", "--bogus-flag", "value"])
        .current_dir(dir.path())
        .output()
        .expect("run scry-cli watch --bogus-flag");
    assert_eq!(bogus.status.code(), Some(2));
    let bogus_err = String::from_utf8_lossy(&bogus.stderr);
    assert!(
        !bogus_err.contains("cannot bind unix socket"),
        "unknown watch flag must fail with usage, not enter --sock branch; stderr={bogus_err}"
    );

    // 2. --sock <missing-parent/test.sock> must attempt to bind the argument at i+1 (kills cdbc57ac & af34fb32)
    let missing_sock = dir.path().join("no_such_subdir").join("whet.sock");
    let sock_out = Command::new(bin)
        .args(["watch", "--sock", missing_sock.to_str().unwrap()])
        .current_dir(dir.path())
        .output()
        .expect("run scry-cli watch --sock");
    assert_eq!(sock_out.status.code(), Some(2));
    let sock_err = String::from_utf8_lossy(&sock_out.stderr);
    assert!(
        sock_err.contains("no_such_subdir") && sock_err.contains("whet.sock"),
        "watch --sock must bind path at i+1, not `--sock`; stderr={sock_err}"
    );
}

#[test]
fn whet_phase11_kills_cloister_mutants() {
    // Kills:
    // - foil-scry-a19e264d (cloister.rs:222 `passed: report.verdict == DivinationVerdict::Clear` -> `!=`)
    // - foil-scry-307b8947 (cloister.rs:304 `seg.is_empty() || seg == "."` -> `!= "."`)
    // - foil-scry-7c61f3f4 (cloister.rs:307 `seg == ".."` -> `!= ".."`)
    // - foil-scry-25cf1cb0 (cloister.rs:365 `if is_relative && !inside_repo` -> `||`)
    // - foil-scry-e7c36fcf (cloister.rs:372 `if !is_relative && !inside_repo` -> `||`)
    use scry_core::{
        normalize_repo_rel_path, pierce_dependency_graph, resolve_wards_path, DivinationVerdict,
        IndexedDependencyGraph, PierceConfig, Threshold, ThresholdKind, VowEvaluation, VowSpec,
    };
    use std::collections::BTreeSet;

    // 1. VowEvaluation::from_pierce: passed == (verdict == Clear) (kills a19e264d)
    let g = IndexedDependencyGraph::from_edges(
        vec!["a".into(), "b".into(), "c".into()],
        &[(0, 1)],
        &[],
    );
    let clear_report = pierce_dependency_graph(
        &g,
        &Threshold::new("a", "c", ThresholdKind::Ward),
        &PierceConfig::default(),
    );
    assert_eq!(clear_report.verdict, DivinationVerdict::Clear);
    let glamour_report = pierce_dependency_graph(
        &g,
        &Threshold::new("a", "b", ThresholdKind::Ward),
        &PierceConfig::default(),
    );
    assert_eq!(glamour_report.verdict, DivinationVerdict::Glamour);

    let vow = VowSpec {
        id: "v-1".into(),
        source: "a".into(),
        target: "c".into(),
        kind: ThresholdKind::Ward,
        max_depth: 16,
        max_nodes: 512,
        max_pins: 8,
        reason: None,
        opaque_modules: BTreeSet::new(),
        require_static_edges: true,
    };
    let eval_clear = VowEvaluation::from_pierce(&vow, &clear_report);
    assert!(eval_clear.passed, "Clear verdict must set passed=true");
    let eval_glamour = VowEvaluation::from_pierce(&vow, &glamour_report);
    assert!(!eval_glamour.passed, "Glamour verdict must set passed=false");

    // 2. normalize_repo_rel_path: `.` and `..` collapsing (kills 307b8947 & 7c61f3f4)
    assert_eq!(
        normalize_repo_rel_path("./crates/core/./src/lib.rs"),
        "crates/core/src/lib.rs"
    );
    assert_eq!(normalize_repo_rel_path("a/b/../c"), "a/c");
    assert_eq!(normalize_repo_rel_path("../escape"), "");

    // 3. resolve_wards_path: relative valid file + absolute inside symlink + escaping symlink
    //    (kills 25cf1cb0 & e7c36fcf)
    let root = TempDirGuard::new("cloister-wards");
    let repo_dir = root.path().join("repo");
    let outside_dir = root.path().join("outside");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let inside_wards = repo_dir.join(".scry-wards.toml");
    std::fs::write(&inside_wards, "# wards\n").unwrap();
    let outside_wards = outside_dir.join("evil.toml");
    std::fs::write(&outside_wards, "# outside\n").unwrap();

    // Valid relative path inside repo must succeed (kills 25cf1cb0: `is_relative || !inside_repo`)
    let rel_ok = resolve_wards_path(&repo_dir, Path::new(".scry-wards.toml"))
        .expect("relative wards path inside repo must succeed");
    assert_eq!(rel_ok.repo_relative.as_deref(), Some(".scry-wards.toml"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // Relative symlink pointing outside repo must fail closed
        let rel_escape = repo_dir.join("escape.toml");
        symlink(&outside_wards, &rel_escape).unwrap();
        assert!(
            resolve_wards_path(&repo_dir, Path::new("escape.toml")).is_err(),
            "relative symlink escaping repo must be rejected"
        );

        // Absolute path to symlink INSIDE repo pointing to file INSIDE repo must succeed
        // (kills e7c36fcf: `!is_relative || !inside_repo` would enter the symlink-reject branch)
        let abs_inside_link = repo_dir.join("alias.toml");
        symlink(&inside_wards, &abs_inside_link).unwrap();
        let abs_ok = resolve_wards_path(&repo_dir, &abs_inside_link)
            .expect("absolute symlink resolving inside repo must succeed");
        assert_eq!(abs_ok.repo_relative.as_deref(), Some(".scry-wards.toml"));

        // Absolute symlink pointing outside repo must fail closed
        let abs_escape_link = repo_dir.join("abs_escape.toml");
        symlink(&outside_wards, &abs_escape_link).unwrap();
        assert!(
            resolve_wards_path(&repo_dir, &abs_escape_link).is_err(),
            "absolute symlink escaping repo must be rejected"
        );
    }
}

#[test]
fn whet_phase11_kills_digest_mutants() {
    // Kills:
    // - foil-scry-6eb6ca9d (digest.rs:61 `.filter(|m| m.loc <= 0)` -> `< 0`)
    // - foil-scry-1d167beb (digest.rs:72 `loc > 0 && loc > 0` -> `||`)
    // - foil-scry-b0802cd5 (digest.rs:76 `if na <= nb` -> `<`, canonical pair ordering coverage)
    // - foil-scry-44c53367 (digest.rs:121 `.filter(|&t2| t2 != from.as_str())` -> `==`)
    // - foil-scry-89aaddf1 (digest.rs:123 `if hop2.len() >= 2` -> `> 2`)
    use scry_core::{digest_repo_json, CommitFrame, Coupling, ModuleKind, ModuleSnapshot, RepoAtlas};
    use std::collections::HashMap;

    let mk_mod = |id: usize, name: &str, loc: i64| ModuleSnapshot {
        id,
        name: name.to_string(),
        kind: ModuleKind::Core,
        loc,
        files: if loc > 0 { 1 } else { 0 },
        churn: 1,
        delta_in_commit: loc,
        touched: false,
        top_files: vec![],
    };

    let atlas = RepoAtlas {
        name: "whet-digest".into(),
        path: ".".into(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "abc1234".into(),
            timestamp: 1,
            subject: "init".into(),
            total_loc: 300,
            added: 300,
            deleted: 0,
            modules: vec![
                mk_mod(0, "extinct_zero", 0),
                mk_mod(1, "zeta_live", 100),
                mk_mod(2, "alpha_live", 100),
                mk_mod(3, "app", 50),
                mk_mod(4, "facade", 50),
                mk_mod(5, "dep1", 10),
                mk_mod(6, "dep2", 10),
            ],
            couplings: vec![
                // Coupling involving extinct module (loc == 0) must be excluded (kills 1d167beb)
                Coupling { a: 0, b: 1, weight: 9 },
                // Coupling between two live modules with na > nb tests canonical (a <= b) ordering
                Coupling { a: 1, b: 2, weight: 5 },
                // Self-coupling with na == nb tests equality boundary (b0802cd5)
                Coupling { a: 2, b: 2, weight: 2 },
            ],
        }],
        static_deps: vec![
            ("app".into(), "facade".into()),
            ("facade".into(), "dep1".into()),
            ("facade".into(), "dep2".into()),
            // Back-edge to `app` must be excluded from hop2 (kills 44c53367),
            // leaving hop2.len() == 2 which must be included (kills 89aaddf1).
            ("facade".into(), "app".into()),
        ],
        file_symbols: HashMap::new(),
        file_co_changes: vec![],
        voronoi_cells: vec![],
        refused_files: Vec::new(),
    };

    let dom = digest_repo_json(&atlas);

    // 1. extinct_lots must include `extinct_zero` with loc == 0 (kills 6eb6ca9d)
    let extinct: Vec<&str> = dom["extinct_lots"]
        .as_array()
        .expect("extinct_lots array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(extinct, vec!["extinct_zero"]);

    // 2. co_change_ghost_arches must exclude coupling with `extinct_zero` (kills 1d167beb)
    //    and canonically order ("alpha_live", "zeta_live")
    let ghosts = dom["co_change_ghost_arches"]
        .as_array()
        .expect("co_change_ghost_arches array");
    assert_eq!(ghosts.len(), 2, "only live-live couplings should appear: {ghosts:?}");
    assert_eq!(ghosts[0]["a"], "alpha_live");
    assert_eq!(ghosts[0]["b"], "zeta_live");
    assert_eq!(ghosts[0]["co_commits"], 5);
    assert_eq!(ghosts[1]["a"], "alpha_live");
    assert_eq!(ghosts[1]["b"], "alpha_live");

    // 3. facade_reexports must emit app -> facade -> [dep1, dep2] (exact len 2, excluding back-edge `app`)
    //    (kills 44c53367 & 89aaddf1)
    let facades = dom["facade_reexports"]
        .as_array()
        .expect("facade_reexports array");
    let app_facade = facades
        .iter()
        .find(|f| f["from"] == "app" && f["via"] == "facade")
        .expect("expected 2-hop facade app -> facade -> [dep1, dep2]");
    assert_eq!(app_facade["targets"], json!(["dep1", "dep2"]));
}

#[test]
fn whet_phase11_kills_divination_mutants() {
    // Kills:
    // - foil-scry-1869e716 (divination.rs:222 `total_static_edges == 0` -> `!= 0`)
    // - foil-scry-e75bb309 (divination.rs:262 `|| source_id.is_some_and(|id| is_opaque[id])` -> `&&`)
    use scry_core::{
        pierce_dependency_graph, DivinationVerdict, IndexedDependencyGraph, PierceConfig,
        Threshold, ThresholdKind,
    };

    // 1. Multi-node graph with 0 static edges -> Unfathomed; with >=1 static edge -> Clear
    //    (kills 1869e716)
    let empty_edges_graph =
        IndexedDependencyGraph::from_edges(vec!["a".into(), "b".into()], &[], &[]);
    let rep_empty = pierce_dependency_graph(
        &empty_edges_graph,
        &Threshold::new("a", "b", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(rep_empty.verdict, DivinationVerdict::Unfathomed);
    assert!(
        rep_empty
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("missing_static_edges")),
        "0-edge multi-node graph must report missing_static_edges"
    );

    let nonempty_edges_graph = IndexedDependencyGraph::from_edges(
        vec!["crates/auth".into(), "crates/db".into(), "crates/ui".into()],
        &[(2, 1)],
        &[],
    );
    let rep_nonempty = pierce_dependency_graph(
        &nonempty_edges_graph,
        &Threshold::new("crates/auth", "crates/db", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(
        rep_nonempty.verdict,
        DivinationVerdict::Clear,
        "graph with static edges must not fail with missing_static_edges"
    );

    // 2. Opaque source matched by resolved node ID (short name `"auth"` in opaque_modules while
    //    threshold.source is `"crates/auth"`, so direct `contains` is false and `is_opaque[id]` is
    //    true) must return Unfathomed (kills e75bb309: `||` -> `&&`).
    let mut cfg = PierceConfig::default();
    cfg.opaque_modules.insert("auth".into());
    let rep_opaque = pierce_dependency_graph(
        &nonempty_edges_graph,
        &Threshold::new("crates/auth", "crates/db", ThresholdKind::Crate),
        &cfg,
    );
    assert_eq!(rep_opaque.verdict, DivinationVerdict::Unfathomed);
    assert!(
        rep_opaque
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("opaque_or_quarantined_module: source `crates/auth`")),
        "source resolved to opaque node via alias must be flagged unfathomed; got {:?}",
        rep_opaque.unfathomed_reasons
    );
}

#[test]
fn whet_phase14_kills_color_federated_and_flight_recorder_mutants() {
    // Kills Tycho Phase 14 mutants:
    // - foil-scry-c1b86853 (color.rs:67 `- 1.291_485_5 * b` -> `- 0.291_485_5 * b`)
    // - foil-scry-cff6fdbe (color.rs:75 `+ 1.707_614_7 * s3` -> `+ 0.707_614_7 * s3`)
    // - foil-scry-fd4f40e6 (color.rs:51 `c <= 0.003_130_8` -> `c < 0.003_130_8`: provably equivalent
    //   after 8-bit u8 quantization since both branches evaluate to ~10.3147 -> 10; boundary covered)
    // - foil-scry-c8a19e6a (federated.rs:96 `|| b.starts_with(...)` -> `&& b.starts_with(...)`)
    // - foil-scry-5aff2bd1 (flight_recorder.rs:77 `prev_sym == Some(...)` -> `!=`)
    // - foil-scry-0fcc82f4 (flight_recorder.rs:86 `accs.len() >= MAX_TRACKED_SYMBOLS` -> `>`)
    // - foil-scry-e470fadb (flight_recorder.rs:100 `entry.cur_streak + 1` -> `+ 0`)
    // - foil-scry-4e84e442 (flight_recorder.rs:114 `a.count >= 2` -> `a.count > 2`)
    // - foil-scry-7a681c07 (flight_recorder.rs:116 `a.max_streak >= 2 || ...` -> `a.max_streak > 2 || ...`)
    use scry_core::{
        compute_revisit_orbital_rings, oklch_to_hex, FederatedAtlas, NyxAgentLock,
        QueryFrontierEvent, RepoAtlas, MAX_TRACKED_SYMBOLS,
    };

    // 1. color.rs: OKLCH blue/yellow + neutral gray exact channel checks
    //    Neutral gray (C=0): l_=m_=s_=0.7 -> l3=m3=s3=0.343; with mutated +0.7076147*s3, blue drops from 0x9e to 0x00!
    let neutral = oklch_to_hex(0.70, 0.0, 0.0);
    let nr = (neutral >> 16) & 0xff;
    let ng = (neutral >> 8) & 0xff;
    let nb = neutral & 0xff;
    assert!(
        nr.abs_diff(nb) <= 1 && ng.abs_diff(nb) <= 1 && nb >= 0x90,
        "neutral OKLCH gray must keep balanced R/G/B channels (kills cff6fdbe); got #{neutral:06x}"
    );

    //    Vivid blue (h=250 deg, sin(250)<0 -> b<0): s_ depends strongly on `- 1.2914855 * b`!
    //    With original -1.2914855*b, blue channel is bright (>0xc0); with -0.2914855*b, blue drops sharply (<0x90).
    let vivid_blue = oklch_to_hex(0.68, 0.16, 250.0);
    let vb = vivid_blue & 0xff;
    let vr = (vivid_blue >> 16) & 0xff;
    assert!(
        vb >= 0xc8 && vb > vr + 0x50,
        "vivid blue OKLCH must preserve strong blue channel via s_=-1.2914855*b (kills c1b86853); got #{vivid_blue:06x}"
    );

    //    Cover sRGB linear-to-gamma knee around c = 0.0031308 (L ≈ 0.0031308^(1/3) ≈ 0.1463).
    let near_knee = oklch_to_hex(0.146_3, 0.0, 0.0);
    assert_eq!(near_knee, 0x0a0a0a, "sRGB knee boundary L=0.1463 quantizes to #0a0a0a");

    // 2. federated.rs: direct path overlap where a == b AND where b is a subpath of a (kills c8a19e6a).
    let mut fed = FederatedAtlas::new();
    let empty_atlas = RepoAtlas {
        name: "repo".to_string(),
        path: "repo".to_string(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
        file_co_changes: Vec::new(),
        file_symbols: Default::default(),
    };
    fed.add_repo("repo-a", empty_atlas).unwrap();
    let locks = vec![
        NyxAgentLock {
            agent_id: "agent-1".into(),
            lock_id: "lock-1".into(),
            repo_key: "repo-a".into(),
            scope_paths: vec!["crates/core".into()],
            expires_at: None,
        },
        NyxAgentLock {
            agent_id: "agent-2".into(),
            lock_id: "lock-2".into(),
            repo_key: "repo-a".into(),
            scope_paths: vec!["crates/core/src/lib.rs".into()],
            expires_at: None,
        },
    ];
    let collisions = fed.detect_lock_collisions(&locks).unwrap();
    assert_eq!(
        collisions.len(),
        1,
        "parent/child lock paths must collide (kills c8a19e6a)"
    );
    assert!(
        !collisions[0].direct_overlaps.is_empty(),
        "expected non-empty direct_overlaps for parent/child locks"
    );

    // 3. flight_recorder.rs: consecutive streak, count == 2 boundary, loop_alert at max_streak == 2,
    //    and exact MAX_TRACKED_SYMBOLS boundary (kills 5aff2bd1, e470fadb, 4e84e442, 7a681c07, 0fcc82f4).
    let ev = |step: usize, sym: &str| QueryFrontierEvent {
        step,
        symbol_id: sym.to_string(),
        action: "query".to_string(),
        status: "ok".to_string(),
    };

    // 3a. Exact count == 2 consecutive streak: [A, A] -> 1 ring, revisit_count=2, max_streak=2, loop_alert=true.
    let rep_streak = compute_revisit_orbital_rings(&[ev(1, "sym_a"), ev(2, "sym_a")], 32);
    assert_eq!(rep_streak.rings.len(), 1, "count == 2 must emit a ring (kills 4e84e442)");
    assert_eq!(rep_streak.rings[0].revisit_count, 2);
    assert_eq!(
        rep_streak.rings[0].max_streak, 2,
        "consecutive pair must yield max_streak == 2 (kills 5aff2bd1, e470fadb)"
    );
    assert!(
        rep_streak.rings[0].loop_alert,
        "max_streak == 2 with count == 2 must trigger loop_alert (kills 7a681c07)"
    );

    // 3b. Non-consecutive count == 2: [A, B, A] -> max_streak == 1, loop_alert == false (kills 5aff2bd1).
    let rep_nonconsec =
        compute_revisit_orbital_rings(&[ev(1, "sym_a"), ev(2, "sym_b"), ev(3, "sym_a")], 32);
    assert_eq!(rep_nonconsec.rings.len(), 1);
    assert_eq!(rep_nonconsec.rings[0].max_streak, 1);
    assert!(!rep_nonconsec.rings[0].loop_alert);

    // 3c. Exact MAX_TRACKED_SYMBOLS + 1 distinct symbols, each visited twice:
    //     With `accs.len() >= MAX_TRACKED_SYMBOLS`, the 4097th symbol enters overflow_accs ->
    //     capped == true and (per bb-r22-0011) its revisit is accurately counted in total_revisits.
    let mut cap_events = Vec::with_capacity((MAX_TRACKED_SYMBOLS + 1) * 2);
    for i in 0..=MAX_TRACKED_SYMBOLS {
        let sym = format!("s_{i:04}");
        cap_events.push(ev(i * 2, &sym));
        cap_events.push(ev(i * 2 + 1, &sym));
    }
    let rep_cap = compute_revisit_orbital_rings(&cap_events, 32);
    assert!(rep_cap.capped, "MAX_TRACKED_SYMBOLS + 1 distinct symbols must set capped=true");
    assert_eq!(
        rep_cap.total_revisits,
        MAX_TRACKED_SYMBOLS + 1,
        "4097th distinct symbol revisit in overflow_accs must be accounted in total_revisits (bb-r22-0011)"
    );
}

#[test]
fn whet_phase23_kills_watch_mutants() {
    // Kills Tycho Phase 23 watch.rs mutants:
    // - foil-scry-4895124b (watch.rs:127 `line.len() > MAX_WATCH_LINE_BYTES` -> `>=`)
    // - foil-scry-e5501f78 (watch.rs:141 `v.get("from").is_some() && v.get("to").is_some()` -> `||`)
    // - foil-scry-318aa554 (watch.rs:143 `v.get("compartment").is_some() && v.get("kind").is_none()` -> `||`)
    // - foil-scry-c935d867 (watch.rs:276 `self.strand.tethers.len() >= MAX_WATCH_LINKS` -> `>`)
    use scry_core::{LiveWatcher, WatchConfig, MAX_WATCH_LINE_BYTES, MAX_WATCH_LINKS};

    // 1. Exact MAX_WATCH_LINE_BYTES boundary (kills 4895124b):
    //    Exact cap must succeed; cap + 1 must fail.
    let mut w_cap = LiveWatcher::new("whet-cap", WatchConfig::default());
    let base = r#"{"event":"meta","title":"ok"}"#;
    let exact_line = format!(
        "{base}{}",
        " ".repeat(MAX_WATCH_LINE_BYTES - base.len())
    );
    assert_eq!(exact_line.len(), MAX_WATCH_LINE_BYTES);
    assert!(
        w_cap.ingest_line(&exact_line).is_ok(),
        "line of exact MAX_WATCH_LINE_BYTES must be accepted (kills 4895124b)"
    );
    let over_line = format!("{exact_line} ");
    assert_eq!(over_line.len(), MAX_WATCH_LINE_BYTES + 1);
    assert!(
        w_cap.ingest_line(&over_line).is_err(),
        "line of MAX_WATCH_LINE_BYTES + 1 must be rejected"
    );

    // 2. Implicit event-type inference when `"event"` is omitted (kills e5501f78 & 318aa554):
    let mut w_ev = LiveWatcher::new("whet-ev", WatchConfig::default());
    // 2a. `"from"` without `"to"` must be classified as `"node"`, not `"link"` (kills e5501f78).
    w_ev.ingest_line(r#"{"id":"n_from","kind":"Auto","from":"meta_only"}"#)
        .expect("node with only `from` must ingest");
    assert_eq!(
        w_ev.strand().nodes.len(),
        1,
        "object with `from` but no `to` must ingest as node, not link (kills e5501f78)"
    );
    // 2b. `"to"` without `"from"` must also be classified as `"node"`, not `"link"`.
    w_ev.ingest_line(r#"{"id":"n_to","kind":"Auto","to":"meta_only"}"#)
        .expect("node with only `to` must ingest");
    assert_eq!(w_ev.strand().nodes.len(), 2);

    // 2c. Bare object with neither `"compartment"` nor `"kind"` must be `"node"`, not `"outpost"` (kills 318aa554).
    w_ev.ingest_line(r#"{"id":"n_bare","title":"bare"}"#)
        .expect("bare object without kind or compartment must ingest as node");
    assert_eq!(
        w_ev.strand().nodes.len(),
        3,
        "object without `compartment` and without `kind` must ingest as node, not outpost (kills 318aa554)"
    );
    assert_eq!(w_ev.strand().outposts.len(), 0);

    // 2d. Object with BOTH `"compartment"` and `"kind"` must be `"node"`, not `"outpost"` (kills 318aa554).
    w_ev.ingest_line(r#"{"id":"n_both","compartment":"Mathlib","kind":"Auto"}"#)
        .expect("object with both compartment and kind must ingest as node");
    assert_eq!(w_ev.strand().nodes.len(), 4);
    assert_eq!(w_ev.strand().outposts.len(), 0);

    // 2e. Object with `"compartment"` and no `"kind"` must be `"outpost"`.
    w_ev.ingest_line(r#"{"id":"op_implicit","compartment":"Mathlib"}"#)
        .expect("object with compartment and no kind must ingest as outpost");
    assert_eq!(w_ev.strand().outposts.len(), 1);

    // 3. Exact MAX_WATCH_LINKS tether cap boundary (kills c935d867):
    //    Ingest MAX_WATCH_LINKS tethers -> not capped, len == MAX_WATCH_LINKS.
    //    Ingest 1 more tether -> capped == true, len stays MAX_WATCH_LINKS (mutated `>` allows MAX_WATCH_LINKS + 1).
    let mut w_teth = LiveWatcher::new("whet-teth", WatchConfig::default());
    w_teth
        .ingest_line(r#"{"event":"outpost","id":"op0","label":"L0","compartment":"Mathlib"}"#)
        .unwrap();
    let chunk = 512usize;
    let chunks = MAX_WATCH_LINKS / chunk;
    assert_eq!(chunks * chunk, MAX_WATCH_LINKS);
    let tethers_chunk: Vec<&str> = vec!["op0"; chunk];
    for i in 0..chunks {
        let line = json!({
            "event": "node",
            "id": format!("t_{i}"),
            "kind": "Auto",
            "tethers": tethers_chunk,
        })
        .to_string();
        w_teth.ingest_line(&line).unwrap();
    }
    assert_eq!(w_teth.strand().tethers.len(), MAX_WATCH_LINKS);
    assert!(
        !w_teth.is_capped(),
        "reaching exact MAX_WATCH_LINKS tethers must not yet trip cap"
    );

    let overflow_line = json!({
        "event": "node",
        "id": "t_overflow",
        "kind": "Auto",
        "tethers": ["op0"],
    })
    .to_string();
    w_teth.ingest_line(&overflow_line).unwrap();
    assert!(
        w_teth.is_capped(),
        "MAX_WATCH_LINKS + 1st tether must set capped=true (kills c935d867)"
    );
    assert_eq!(
        w_teth.strand().tethers.len(),
        MAX_WATCH_LINKS,
        "tethers must stay capped at MAX_WATCH_LINKS, not MAX_WATCH_LINKS + 1 (kills c935d867)"
    );
}

#[test]
fn whet_phase23_kills_divination_mutants() {
    // Kills Tycho Phase 23 divination.rs mutants:
    // - foil-scry-fbec738c (divination.rs:222 `graph.node_names.len() > 1` -> `>= 1`)
    // - foil-scry-43cea012 (divination.rs:345 `(src == dst && nxt == src)` -> `(src != dst && nxt == src)`)
    use scry_core::{
        pierce_dependency_graph, DivinationVerdict, IndexedDependencyGraph, PierceConfig,
        Threshold, ThresholdKind,
    };

    // 1. Single-node graph with 0 static edges and require_static_edges=true must be Clear
    //    (kills fbec738c: `len() >= 1` would wrongly flag `missing_static_edges`).
    let single_node_graph = IndexedDependencyGraph::from_edges(vec!["solo".into()], &[], &[]);
    let rep_solo = pierce_dependency_graph(
        &single_node_graph,
        &Threshold::new("solo", "solo", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(
        rep_solo.verdict,
        DivinationVerdict::Clear,
        "1-node graph with 0 static edges must be Clear, not Unfathomed (kills fbec738c); reasons={:?}",
        rep_solo.unfathomed_reasons
    );
    assert!(rep_solo.unfathomed_reasons.is_empty());

    // 2. Depth-cap back-edge check for src == dst vs src != dst (kills 43cea012):
    //    Graph: a -> b -> a (2-cycle), plus isolated node c.
    let cycle_graph = IndexedDependencyGraph::from_edges(
        vec!["a".into(), "b".into(), "c".into()],
        &[(0, 1), (1, 0)],
        &[],
    );
    let cfg_d1 = PierceConfig {
        max_depth: 1,
        ..PierceConfig::default()
    };

    // 2a. src == dst (`a -> a`) at max_depth=1: at depth 1 on `b`, neighbor `a` is already visited
    //     but `src == dst && nxt == src`, so depth cap must report Unfathomed (mutated `!=` gives Clear).
    let rep_self_cycle = pierce_dependency_graph(
        &cycle_graph,
        &Threshold::new("a", "a", ThresholdKind::Crate),
        &cfg_d1,
    );
    assert_eq!(
        rep_self_cycle.verdict,
        DivinationVerdict::Unfathomed,
        "src == dst cycle back-edge at max_depth=1 must be Unfathomed (kills 43cea012)"
    );
    assert!(
        rep_self_cycle
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("depth_cap_reached")),
        "expected depth_cap_reached for truncated self-cycle; got {:?}",
        rep_self_cycle.unfathomed_reasons
    );

    // 2b. src != dst (`a -> c`) at max_depth=1: at depth 1 on `b`, neighbor `a` is already visited
    //     and cannot reach `c`, so verdict must be Clear (mutated `!=` falsely flags depth_cap_reached).
    let rep_disjoint = pierce_dependency_graph(
        &cycle_graph,
        &Threshold::new("a", "c", ThresholdKind::Crate),
        &cfg_d1,
    );
    assert_eq!(
        rep_disjoint.verdict,
        DivinationVerdict::Clear,
        "src != dst back-edge to visited src at max_depth=1 must stay Clear (kills 43cea012); reasons={:?}",
        rep_disjoint.unfathomed_reasons
    );
    assert!(rep_disjoint.unfathomed_reasons.is_empty());
}

#[test]
fn whet_phase23_kills_lean_search_mutants() {
    // Kills Tycho Phase 23 lean_search.rs mutants:
    // - foil-scry-12a6df2c (lean_search.rs:30 `i + 1 < chars.len()` -> `i + 1 <= chars.len()`)
    // - foil-scry-aa0250cc (lean_search.rs:45 `i + 6 < chars.len()` -> `i + 6 <= chars.len()`)
    use scry_core::normalize_lean_goal;

    // 1. Trailing `?` at end of input (i + 1 == chars.len()) must not panic OOB (kills 12a6df2c).
    assert_eq!(normalize_lean_goal("?"), "?");
    assert_eq!(normalize_lean_goal("⊢ P ?"), "⊢ P ?");
    // Sanity: valid metavariable still collapses.
    assert_eq!(normalize_lean_goal("⊢ P ?m.104"), "⊢ P ?m");

    // 2. Trailing `_uniq.` at exact end of input (i + 6 == chars.len()) must not panic OOB (kills aa0250cc).
    assert_eq!(normalize_lean_goal("_uniq."), "_uniq.");
    assert_eq!(normalize_lean_goal("⊢ h _uniq."), "⊢ h _uniq.");
    // Sanity: valid `_uniq.<digits>` still collapses.
    assert_eq!(normalize_lean_goal("⊢ h _uniq.42"), "⊢ h _uniq._");
}

#[test]
fn whet_phase32_kills_taint_mutants() {
    // Kills Tycho Phase 32 taint.rs mutants:
    // - foil-scry-1d25e7a0 (taint.rs:88 `if tainted || !saw_guard {` -> `if tainted && !saw_guard {`)
    // - foil-scry-3f28bd7b (taint.rs:95 `saw_guard && !tainted` -> `saw_guard || !tainted`)
    use scry_core::taint::{TaintHop, TaintPath, TaintStageKind};

    let hop = |stage: TaintStageKind| TaintHop {
        stage,
        module: "mod_a".into(),
        symbol: "sym_a".into(),
        file: None,
    };

    // 1a. Guard -> Source -> Sink -> Guard: at Sink, `tainted == true && saw_guard == true`.
    //     Original `tainted || !saw_guard` returns false; mutant `tainted && !saw_guard` misses it
    //     and the trailing Guard resets `tainted = false`, falsely returning true (kills 1d25e7a0).
    let retainted_before_sink = TaintPath {
        id: "p1".into(),
        rule: "r1".into(),
        hops: vec![
            hop(TaintStageKind::Guard),
            hop(TaintStageKind::Source),
            hop(TaintStageKind::Sink),
            hop(TaintStageKind::Guard),
        ],
        guarded: true,
        severity: "high".into(),
    };
    assert!(
        !retainted_before_sink.is_effectively_guarded(),
        "re-tainted Sink after earlier Guard must not be effectively guarded (kills 1d25e7a0)"
    );

    // 1b. Sink -> Guard: at Sink, `tainted == false && saw_guard == false`.
    //     Original returns false; mutant `tainted && !saw_guard` continues to Guard and returns true (kills 1d25e7a0).
    let sink_before_guard = TaintPath {
        id: "p2".into(),
        rule: "r1".into(),
        hops: vec![hop(TaintStageKind::Sink), hop(TaintStageKind::Guard)],
        guarded: true,
        severity: "high".into(),
    };
    assert!(
        !sink_before_guard.is_effectively_guarded(),
        "Sink preceding first Guard must not be effectively guarded (kills 1d25e7a0)"
    );

    // 2a. Transform only: `saw_guard == false && tainted == false`.
    //     Original `saw_guard && !tainted` returns false; mutant `saw_guard || !tainted` returns true (kills 3f28bd7b).
    let transform_only = TaintPath {
        id: "p3".into(),
        rule: "r1".into(),
        hops: vec![hop(TaintStageKind::Transform)],
        guarded: true,
        severity: "medium".into(),
    };
    assert!(
        !transform_only.is_effectively_guarded(),
        "path with no Guard hop must not be effectively guarded (kills 3f28bd7b)"
    );

    // 2b. Guard -> Source (trailing unguarded source): `saw_guard == true && tainted == true`.
    //     Original returns false; mutant `saw_guard || !tainted` returns true (kills 3f28bd7b).
    let trailing_source = TaintPath {
        id: "p4".into(),
        rule: "r1".into(),
        hops: vec![hop(TaintStageKind::Guard), hop(TaintStageKind::Source)],
        guarded: true,
        severity: "high".into(),
    };
    assert!(
        !trailing_source.is_effectively_guarded(),
        "trailing Source after Guard must not be effectively guarded (kills 3f28bd7b)"
    );

    // Sanity: properly guarded Source -> Guard -> Sink returns true.
    let properly_guarded = TaintPath {
        id: "p5".into(),
        rule: "r1".into(),
        hops: vec![
            hop(TaintStageKind::Source),
            hop(TaintStageKind::Guard),
            hop(TaintStageKind::Sink),
        ],
        guarded: true,
        severity: "high".into(),
    };
    assert!(properly_guarded.is_effectively_guarded());
}

#[test]
fn whet_phase32_kills_siege_and_raft_mutants() {
    // Kills Tycho Phase 32 siege.rs & raft.rs mutants:
    // - foil-scry-366de4ac (siege.rs:99 `let open_hole = kind == NodeKind::Hole;` -> `!=`)
    // - foil-scry-f9d1a228 (siege.rs:102 `step_num: id as u64 + 1,` -> `+ 0`)
    // - foil-scry-edf0e7db (raft.rs:50 `let open_hole = kind == NodeKind::Hole;` -> `!=`)
    // - foil-scry-5b238c81 (raft.rs:53 `step_num: id as u64 + 1,` -> `+ 0`)
    use scry_core::scene::NodeKind;
    use scry_core::{generate_raft_livelock, generate_siege_active, SiegeConfig};

    let siege = generate_siege_active(&SiegeConfig::default());
    assert!(!siege.nodes.is_empty());
    assert!(
        siege.nodes.iter().any(|n| n.kind != NodeKind::Hole),
        "siege trace must contain non-Hole nodes"
    );
    for node in &siege.nodes {
        assert_eq!(
            node.open_hole,
            node.kind == NodeKind::Hole,
            "siege node {} open_hole must equal (kind == Hole) (kills 366de4ac)",
            node.id
        );
        assert_eq!(
            node.step_num,
            node.id as u64 + 1,
            "siege node {} step_num must be 1-indexed id + 1 (kills f9d1a228)",
            node.id
        );
    }

    let raft = generate_raft_livelock();
    assert!(!raft.nodes.is_empty());
    assert!(
        raft.nodes.iter().any(|n| n.kind != NodeKind::Hole),
        "raft trace must contain non-Hole nodes"
    );
    for node in &raft.nodes {
        assert_eq!(
            node.open_hole,
            node.kind == NodeKind::Hole,
            "raft node {} open_hole must equal (kind == Hole) (kills edf0e7db)",
            node.id
        );
        assert_eq!(
            node.step_num,
            node.id as u64 + 1,
            "raft node {} step_num must be 1-indexed id + 1 (kills 5b238c81)",
            node.id
        );
    }
}

#[test]
fn whet_phase32_kills_flight_recorder_mutants() {
    // Kills Tycho Phase 32 flight_recorder.rs mutant:
    // - foil-scry-9a31ac9a (flight_recorder.rs:84 `let is_consecutive = prev_sym == Some(sym);` -> `!=`)
    // Also exercises the tie boundary for provably equivalent mutant:
    // - foil-scry-61b8073c (flight_recorder.rs:104 `if entry.cur_streak > entry.max_streak` -> `>=`)
    use scry_core::flight_recorder::{compute_revisit_orbital_rings, QueryFrontierEvent};

    let ev = |step: usize, sym: &str| QueryFrontierEvent {
        step,
        symbol_id: sym.into(),
        action: "probe".into(),
        status: "ok".into(),
    };

    // Three consecutive hits on `alpha` must produce max_streak == 3 (mutant `!=` produces 1).
    let report = compute_revisit_orbital_rings(&[ev(1, "alpha"), ev(2, "alpha"), ev(3, "alpha")], 8);
    let alpha = report
        .rings
        .iter()
        .find(|r| r.symbol_id == "alpha")
        .expect("alpha ring must be present");
    assert_eq!(alpha.revisit_count, 3);
    assert_eq!(
        alpha.max_streak, 3,
        "3 consecutive probes must yield max_streak == 3 (kills 9a31ac9a)"
    );

    // Equal-streak tie boundary (`alpha`, `alpha`, `beta`, `alpha`, `alpha`): exercises
    // `entry.cur_streak == entry.max_streak == 2` (equivalent mutant 61b8073c).
    let tie_report = compute_revisit_orbital_rings(
        &[
            ev(1, "alpha"),
            ev(2, "alpha"),
            ev(3, "beta"),
            ev(4, "alpha"),
            ev(5, "alpha"),
        ],
        8,
    );
    let alpha_tie = tie_report
        .rings
        .iter()
        .find(|r| r.symbol_id == "alpha")
        .expect("alpha tie ring must be present");
    assert_eq!(alpha_tie.revisit_count, 4);
    assert_eq!(alpha_tie.max_streak, 2);
}

#[test]
fn whet_phase32_kills_poison_pill_mutants() {
    // Kills Tycho Phase 32 poison_pill.rs mutants:
    // - foil-scry-73565bcb (poison_pill.rs:82 `if from < n && to < n {` -> `from <= n && to < n`)
    // - foil-scry-5bcd64a9 (poison_pill.rs:99 `if a < n && b < n && ...` -> `a <= n && b < n && ...`)
    use scry_core::IndexedDependencyGraph;

    // 1. Exact upper-bound OOB `from == n` in static_deps must be ignored, not panic OOB (kills 73565bcb).
    let g_static = IndexedDependencyGraph::from_edges(
        vec!["alpha".into(), "beta".into()],
        &[(2, 0), (0, 1)],
        &[],
    );
    assert_eq!(g_static.fwd_static[0], vec![1]);
    assert!(g_static.fwd_static[1].is_empty());

    // 2. Exact upper-bound OOB `a == n` in cochanges must be ignored, not panic OOB (kills 5bcd64a9).
    let g_cochange = IndexedDependencyGraph::from_edges(
        vec!["alpha".into(), "beta".into()],
        &[],
        &[(2, 0), (0, 1)],
    );
    assert_eq!(g_cochange.cochange[0], vec![1]);
    assert_eq!(g_cochange.cochange[1], vec![0]);
}

#[test]
fn whet_phase32_kills_persistence_mutants() {
    // Kills Tycho Phase 32 persistence.rs mutants:
    // - foil-scry-5e7d86de (persistence.rs:50 `if self.parent[x] != x {` -> `==`)
    // - foil-scry-0a0edd24 (persistence.rs:59 `if ra == rb {` -> `!=`)
    use scry_core::{compute_beta1_persistence, generate_raft_livelock};

    // Raft livelock trace contains multi-node cyclic links that exercise UnionFind::find and
    // UnionFind::union inside `compute_beta1_persistence`:
    // - Mutating `self.parent[x] != x` to `==` triggers infinite recursion/stack overflow on first root `find`.
    // - Mutating `ra == rb` to `!=` prevents any distinct nodes from unioning, leaving `tree_adj` empty
    //   so no beta_1 persistence loops can be reconstructed.
    let raft = generate_raft_livelock();
    let loops = compute_beta1_persistence(&raft);
    assert!(
        !loops.is_empty(),
        "raft livelock must yield at least one beta1 persistence loop (kills 5e7d86de & 0a0edd24)"
    );
    assert!(
        loops.iter().any(|l| l.vertices.len() >= 3),
        "expected a cycle of >= 3 vertices in raft beta1 persistence loops (kills 0a0edd24)"
    );
}

#[test]
fn whet_phase32_kills_boundary_mutants() {
    // Kills Tycho Phase 32 boundary.rs mutant:
    // - foil-scry-ab735c45 (boundary.rs:47 `let side = if x < mid - dead {` -> `<=`)
    // Also exercises the zero-viewport boundary for provably equivalent mutant:
    // - foil-scry-0e3cb1ac (boundary.rs:39 `viewport_w > 0.0` -> `viewport_w >= 0.0`)
    use scry_core::{BoundaryState, RailSide};

    // 1. Schmitt-trigger deadband left edge: viewport_w = 100.0 => mid = 50.0, dead = 8.0, mid - dead = 42.0.
    //    When previously on Right, landing at exact `x == 42.0` must stay on Right (inside deadband);
    //    mutant `x <= mid - dead` flips it prematurely to Left (kills ab735c45).
    let mut state = BoundaryState::default();
    assert_eq!(state.assign_side(1, 90.0, 100.0), RailSide::Right);
    assert_eq!(
        state.assign_side(1, 42.0, 100.0),
        RailSide::Right,
        "exact deadband left boundary x == mid - dead must retain previous Right side (kills ab735c45)"
    );
    assert_eq!(state.assign_side(1, 41.5, 100.0), RailSide::Left);

    // 2. Zero / negative-zero / non-positive viewport_w boundaries (equivalent mutant 0e3cb1ac).
    let mut zero_state = BoundaryState::default();
    assert_eq!(zero_state.assign_side(2, 0.0, 0.0), RailSide::Left);
    assert_eq!(zero_state.assign_side(3, 0.0, -0.0), RailSide::Left);
    assert_eq!(zero_state.assign_side(4, 1.0, 0.0), RailSide::Right);
    assert_eq!(zero_state.assign_side(5, -1.0, -10.0), RailSide::Left);
}

#[test]
fn whet_phase32_kills_cloister_lapse_petition_mutants() {
    // Kills Tycho Phase 32 cloister.rs, lapse.rs, and petition.rs mutants:
    // - foil-scry-f8904cfc (cloister.rs:46 `(buf.len() as u64) > max_bytes` -> `>=`)
    // - foil-scry-6f38a588 (lapse.rs:29 `fmt == SUMMONR_LAPSE_FORMAT || fmt == SUMMONR_LAPSES_FORMAT` -> `!=`)
    // - foil-scry-56aa9062 (petition.rs:234 `!self.grounded || !self.unverified_quotes.is_empty()` -> `&&`)
    use scry_core::cloister::read_bounded_reader;
    use scry_core::lapse::parse_summonr_lapse_json;
    use scry_core::petition::{AdvisoryBullet, EpistemicStatus};

    // 1. cloister.rs: exact max_bytes payload must succeed; max_bytes + 1 must fail (kills f8904cfc).
    let exact = read_bounded_reader(b"abcd".as_slice(), "exact", 4)
        .expect("payload of exact max_bytes length must be accepted (kills f8904cfc)");
    assert_eq!(exact, "abcd");
    assert!(
        read_bounded_reader(b"abcde".as_slice(), "over", 4).is_err(),
        "payload exceeding max_bytes by 1 must be rejected"
    );

    // 2. lapse.rs: unsupported format must be rejected fail-closed (kills 6f38a588).
    let bogus_lapse = serde_json::json!({
        "format": "bogus-format/1",
        "sim": true,
        "lapse_id": "lapse-1",
        "foil_id": "foil-1",
        "target_symbol": "sym::fn",
        "aspect_digest": "sha256:0000",
        "missed_by": ["guard-a"]
    })
    .to_string();
    assert!(
        parse_summonr_lapse_json(&bogus_lapse).is_err(),
        "unsupported lapse format must fail closed (kills 6f38a588)"
    );
    let valid_lapse = serde_json::json!({
        "format": "summonr-lapse/1",
        "sim": true,
        "lapse_id": "lapse-1",
        "foil_id": "foil-1",
        "target_symbol": "sym::fn",
        "aspect_digest": "sha256:0000",
        "missed_by": ["guard-a"]
    })
    .to_string();
    assert_eq!(parse_summonr_lapse_json(&valid_lapse).unwrap().len(), 1);

    // 3. petition.rs: needs_unverified_badge must be true when EITHER ungrounded OR unverified_quotes non-empty (kills 56aa9062).
    let ungrounded_no_quotes = AdvisoryBullet {
        text: "claim A".into(),
        grounded: false,
        unverified_quotes: vec![],
        tallies: vec![],
        epistemic: EpistemicStatus::Unspecified,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert!(
        ungrounded_no_quotes.needs_unverified_badge(),
        "ungrounded bullet with empty unverified_quotes must need badge (kills 56aa9062)"
    );

    let grounded_with_unverified_quote = AdvisoryBullet {
        text: "claim B".into(),
        grounded: true,
        unverified_quotes: vec!["unpinned quote".into()],
        tallies: vec![],
        epistemic: EpistemicStatus::Unspecified,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert!(
        grounded_with_unverified_quote.needs_unverified_badge(),
        "grounded bullet with non-empty unverified_quotes must need badge (kills 56aa9062)"
    );

    let clean_bullet = AdvisoryBullet {
        text: "claim C".into(),
        grounded: true,
        unverified_quotes: vec![],
        tallies: vec![],
        epistemic: EpistemicStatus::Unspecified,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert!(!clean_bullet.needs_unverified_badge());
}

#[test]
fn whet_phase32_covers_telemetry_and_voronoi_equivalent_boundaries() {
    // Covers boundaries for provably equivalent Tycho Phase 32 mutants:
    // - foil-scry-3d20fc69 (telemetry.rs:63 `if v.is_finite() && v >= 0.0` -> `> 0.0`)
    // - foil-scry-15197fde (voronoi.rs:40 `.min(n * n - 1)` -> `.min(n * n - 0)`)
    use scry_core::telemetry::{build_horizon_telemetry_strip, SbflScore};
    use scry_core::voronoi::hilbert_uv;
    use std::collections::HashMap;

    // 1. telemetry.rs: latency_ms boundary values (0.0, negative, NaN, positive).
    let scores = vec![
        SbflScore {
            node_id: "n0".into(),
            ochiai: 0.5,
            tarantula: 0.5,
            suspiciousness: 0.5,
            rank: 1,
        },
        SbflScore {
            node_id: "n1".into(),
            ochiai: 0.4,
            tarantula: 0.4,
            suspiciousness: 0.4,
            rank: 2,
        },
        SbflScore {
            node_id: "n2".into(),
            ochiai: 0.3,
            tarantula: 0.3,
            suspiciousness: 0.3,
            rank: 3,
        },
        SbflScore {
            node_id: "n3".into(),
            ochiai: 0.2,
            tarantula: 0.2,
            suspiciousness: 0.2,
            rank: 4,
        },
    ];
    let mut latencies = HashMap::new();
    latencies.insert("n0".into(), 0.0);
    latencies.insert("n1".into(), -5.0);
    latencies.insert("n2".into(), f64::NAN);
    latencies.insert("n3".into(), 12.5);

    let strip = build_horizon_telemetry_strip(&scores, &latencies, 8);
    assert_eq!(strip.cells.len(), 4);
    assert_eq!(strip.cells[0].latency_ms, 0.0);
    assert_eq!(strip.cells[1].latency_ms, 0.0);
    assert_eq!(strip.cells[2].latency_ms, 0.0);
    assert_eq!(strip.cells[3].latency_ms, 12.5);

    // 2. voronoi.rs: hilbert_uv upper/lower/non-finite clamp boundaries (always in (0, 1)^2).
    for u in [0.0, 0.999_999, 1.0, 1e9, f64::INFINITY, f64::NAN, -1.0] {
        let [x, y] = hilbert_uv(u);
        assert!(x.is_finite() && (0.0..=1.0).contains(&x), "u={u} x={x}");
        assert!(y.is_finite() && (0.0..=1.0).contains(&y), "u={u} y={y}");
    }
    assert_eq!(hilbert_uv(0.999_999), hilbert_uv(1.0));
}

#[test]
fn whet_phase33_kills_taint_mutants() {
    // Kills Tycho Phase 33 taint.rs mutants:
    // - foil-scry-98ca0382 (taint.rs:164 `if p_key > ex_key || (p_key == ex_key && p.rule < existing.rule)` -> `>=`)
    // - foil-scry-dc9346bd (taint.rs:185 `let capped = ranked.len() > cap_limit;` -> `>=`)
    use scry_core::taint::{project_taint_ribbons, TaintHop, TaintPath, TaintStageKind};
    use scry_core::RepoAtlas;

    let empty_atlas = RepoAtlas {
        name: "repo".into(),
        path: "repo".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
        file_co_changes: Vec::new(),
        file_symbols: Default::default(),
    };

    let make_path = |id: &str, rule: &str| TaintPath {
        id: id.into(),
        rule: rule.into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "mod_a".into(),
                symbol: "src".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "mod_b".into(),
                symbol: "sink".into(),
                file: None,
            },
        ],
        guarded: false,
        severity: "high".into(),
    };

    // 1. Duplicate path.id with identical p_key == ex_key: must keep lexicographically smaller
    //    `rule` ("alpha-rule"), not overwrite with later "zeta-rule" (kills 98ca0382).
    let dedup_overlay = project_taint_ribbons(
        &empty_atlas,
        &[
            make_path("dup-1", "alpha-rule"),
            make_path("dup-1", "zeta-rule"),
        ],
        8,
    );
    assert_eq!(dedup_overlay.ribbons.len(), 1);
    assert_eq!(
        dedup_overlay.ribbons[0].rule, "alpha-rule",
        "equal p_key tie-break must retain smaller rule, not overwrite via >= (kills 98ca0382)"
    );

    // 2. Exact cap_limit boundary: ranked.len() == cap_limit must NOT be marked capped (kills dc9346bd).
    let exact_cap = project_taint_ribbons(
        &empty_atlas,
        &[make_path("p-1", "r1"), make_path("p-2", "r2")],
        2,
    );
    assert_eq!(exact_cap.cap_limit, 2);
    assert_eq!(exact_cap.ribbons.len(), 2);
    assert!(
        !exact_cap.capped,
        "ranked.len() == cap_limit must not set capped=true (kills dc9346bd)"
    );

    let over_cap = project_taint_ribbons(
        &empty_atlas,
        &[
            make_path("p-1", "r1"),
            make_path("p-2", "r2"),
            make_path("p-3", "r3"),
        ],
        2,
    );
    assert!(over_cap.capped);
    assert_eq!(over_cap.ribbons.len(), 2);
}

#[test]
fn whet_phase33_kills_siege_and_raft_mutants() {
    // Kills Tycho Phase 33 siege.rs & raft.rs mutants:
    // - foil-scry-7f73e84e (siege.rs:114 `weight: if kind == NodeKind::Leap || open_hole { 6 } else { 2 }` -> `!=`)
    // - foil-scry-44faa3fe (siege.rs:164 `if i < 3 {` -> `if i <= 3 {`)
    // - foil-scry-aea7dad7 (raft.rs:65 `weight: if kind == NodeKind::Leap || open_hole { 6 } else { 2 }` -> `!=`)
    // - foil-scry-01dc6363 (raft.rs:226 `"stale-leader-1 · OUT (Term 3 < Term 7)"` -> `<=`)
    use scry_core::scene::NodeKind;
    use scry_core::{generate_raft_livelock, generate_siege_active, SiegeConfig};

    let siege = generate_siege_active(&SiegeConfig::default());
    assert!(siege.nodes.iter().any(|n| n.kind == NodeKind::Root));
    assert!(siege.nodes.iter().any(|n| n.kind == NodeKind::Leap));
    for node in &siege.nodes {
        let expected_weight = if node.kind == NodeKind::Leap || node.open_hole {
            6
        } else {
            2
        };
        assert_eq!(
            node.weight, expected_weight,
            "siege node {} ({:?}) weight mismatch (kills 7f73e84e)",
            node.id, node.kind
        );
    }

    let taint_count = siege
        .nodes
        .iter()
        .filter(|n| n.title.starts_with("abstain_if · taint"))
        .count();
    assert_eq!(
        taint_count, 3,
        "Act I intake must sever exact 3 taint advisories for i < 3, not 4 (kills 44faa3fe)"
    );
    let benign_count = siege
        .nodes
        .iter()
        .filter(|n| n.title.starts_with("buffer · benign noise"))
        .count();
    assert_eq!(benign_count, 6);

    let raft = generate_raft_livelock();
    assert!(raft.nodes.iter().any(|n| n.kind == NodeKind::Root));
    assert!(raft.nodes.iter().any(|n| n.kind == NodeKind::Leap));
    for node in &raft.nodes {
        let expected_weight = if node.kind == NodeKind::Leap || node.open_hole {
            6
        } else {
            2
        };
        assert_eq!(
            node.weight, expected_weight,
            "raft node {} ({:?}) weight mismatch (kills aea7dad7)",
            node.id, node.kind
        );
    }
    assert!(
        raft.nodes
            .iter()
            .any(|n| n.title == "stale-leader-1 · OUT (Term 3 < Term 7)"),
        "raft trace must preserve exact strict-inequality title `Term 3 < Term 7` (kills 01dc6363)"
    );
}

#[test]
fn whet_phase33_kills_flight_recorder_mutants() {
    // Kills Tycho Phase 33 flight_recorder.rs mutants:
    // - foil-scry-911b50d8 (flight_recorder.rs:113 `if accs.len() >= MAX_TRACKED_SYMBOLS` -> `>`)
    // - foil-scry-e080b141 (flight_recorder.rs:124 `if Some(candidate.as_str()) == prev_sym` -> `!=`)
    use scry_core::flight_recorder::{
        compute_revisit_orbital_rings, QueryFrontierEvent, MAX_TRACKED_SYMBOLS,
    };

    let ev = |step: usize, sym: String| QueryFrontierEvent {
        step,
        symbol_id: sym,
        action: "read".into(),
        status: "ok".into(),
    };

    // 1. Exact MAX_TRACKED_SYMBOLS cold-eviction boundary (kills 911b50d8):
    //    Insert MAX_TRACKED_SYMBOLS distinct 1-visit symbols `s_0..s_{N-1}`, then `s_N` (evicts `s_0`
    //    under `>=`, keeps `s_0` under `>`), then `s_0` again.
    //    Original: `s_0` was evicted so revisit_count is 1 (0 rings, 0 revisits).
    //    Mutant (`>`): `s_0` stayed in `accs` so it becomes a 2-visit ring!
    let mut events_cap = Vec::with_capacity(MAX_TRACKED_SYMBOLS + 2);
    for i in 0..MAX_TRACKED_SYMBOLS {
        events_cap.push(ev(i, format!("s_{i}")));
    }
    events_cap.push(ev(MAX_TRACKED_SYMBOLS, format!("s_{MAX_TRACKED_SYMBOLS}")));
    events_cap.push(ev(MAX_TRACKED_SYMBOLS + 1, "s_0".into()));

    let rep_cap = compute_revisit_orbital_rings(&events_cap, 8);
    assert!(
        rep_cap.rings.is_empty(),
        "s_0 must be evicted at exact MAX_TRACKED_SYMBOLS boundary before revisit (kills 911b50d8); got {:?}",
        rep_cap.rings
    );
    assert_eq!(rep_cap.total_revisits, 0);

    // 2. prev_sym protection during cold eviction (kills e080b141):
    //    Insert `s_0..s_{N-1}` (so prev_sym == s_{N-1}), then `s_N` (under `==`, evicts `s_0` and
    //    protects `s_{N-1}`; under `!=`, re-queues all others and evicts `s_{N-1}`!), then revisit `s_{N-1}`.
    let last_sym = format!("s_{}", MAX_TRACKED_SYMBOLS - 1);
    let mut events_prev = Vec::with_capacity(MAX_TRACKED_SYMBOLS + 2);
    for i in 0..MAX_TRACKED_SYMBOLS {
        events_prev.push(ev(i, format!("s_{i}")));
    }
    events_prev.push(ev(MAX_TRACKED_SYMBOLS, format!("s_{MAX_TRACKED_SYMBOLS}")));
    events_prev.push(ev(MAX_TRACKED_SYMBOLS + 1, last_sym.clone()));

    let rep_prev = compute_revisit_orbital_rings(&events_prev, 8);
    assert_eq!(
        rep_prev.rings.len(),
        1,
        "prev_sym `{last_sym}` must be protected from cold eviction (kills e080b141)"
    );
    assert_eq!(rep_prev.rings[0].symbol_id, last_sym);
    assert_eq!(rep_prev.rings[0].revisit_count, 2);
}

#[test]
fn whet_phase33_kills_poison_pill_mutants() {
    // Kills Tycho Phase 33 poison_pill.rs mutants:
    // - foil-scry-d9e11e1f (poison_pill.rs:82 `if from < n && to < n {` -> `||`)
    // - foil-scry-d2d5650f (poison_pill.rs:99 `a != b` -> `a == b`)
    use scry_core::IndexedDependencyGraph;

    // 1. One-sided OOB static_deps `(0, n)` and `(n, 0)` must be ignored without panicking (kills d9e11e1f).
    let g_static = IndexedDependencyGraph::from_edges(
        vec!["alpha".into(), "beta".into()],
        &[(0, 2), (2, 0), (0, 1)],
        &[],
    );
    assert_eq!(g_static.fwd_static[0], vec![1]);
    assert!(g_static.fwd_static[1].is_empty());

    // 2. Distinct cochange pair `(0, 1)` must be retained while self-loop `(0, 0)` is excluded (kills d2d5650f).
    let g_cochange = IndexedDependencyGraph::from_edges(
        vec!["alpha".into(), "beta".into()],
        &[],
        &[(0, 1), (0, 0)],
    );
    assert_eq!(
        g_cochange.cochange[0],
        vec![1],
        "distinct cochange edge (0, 1) must be recorded and self-loop (0, 0) dropped (kills d2d5650f)"
    );
    assert_eq!(g_cochange.cochange[1], vec![0]);
}

#[test]
fn whet_phase33_covers_persistence_equivalent_boundaries() {
    // Covers Kruskal UnionFind equal-rank merge boundaries for provably equivalent Phase 33 mutants:
    // - foil-scry-45a349b5 (persistence.rs:62 `if self.rank[ra] < self.rank[rb]` -> `<=`)
    // - foil-scry-9999783e (persistence.rs:64 `} else if self.rank[ra] > self.rank[rb]` -> `>=`)
    // UnionFind is private to persistence.rs and only its boolean `union(e.u, e.v)` result is
    // ever observed, which depends solely on equivalence classes and is mathematically invariant
    // to rank tie-breaking direction.
    use scry_core::{
        compute_beta1_persistence, generate_raft_livelock, generate_siege_active, SiegeConfig,
    };

    let raft_loops = compute_beta1_persistence(&generate_raft_livelock());
    assert!(!raft_loops.is_empty());
    assert!(raft_loops.iter().any(|l| l.vertices.len() >= 3));

    let siege_loops = compute_beta1_persistence(&generate_siege_active(&SiegeConfig::default()));
    assert!(!siege_loops.is_empty());
}

#[test]
fn whet_phase33_kills_boundary_mutants() {
    // Kills Tycho Phase 33 boundary.rs mutants:
    // - foil-scry-46d2633a (boundary.rs:39 `viewport_w.is_finite() && viewport_w > 0.0` -> `||`)
    // - foil-scry-cb8209f9 (boundary.rs:49 `} else if x > mid + dead {` -> `>=`)
    use scry_core::{BoundaryState, RailSide};

    // 1. Negative finite viewport_w and +Inf viewport_w must clamp vw to 0.0 (kills 46d2633a).
    let mut neg_vw = BoundaryState::default();
    assert_eq!(
        neg_vw.assign_side(1, -10.0, -100.0),
        RailSide::Left,
        "negative finite viewport_w must clamp to vw=0 so x=-10.0 maps to Left (kills 46d2633a)"
    );
    assert_eq!(
        neg_vw.assign_side(2, 1.0, f32::INFINITY),
        RailSide::Right,
        "infinite viewport_w must clamp to vw=0 so x=1.0 maps to Right (kills 46d2633a)"
    );

    // 2. Schmitt-trigger deadband right edge: viewport_w = 100.0 => mid = 50.0, dead = 8.0, mid + dead = 58.0.
    //    When previously on Left, landing at exact `x == 58.0` must stay Left; mutant `>=` flips to Right (kills cb8209f9).
    let mut state = BoundaryState::default();
    assert_eq!(state.assign_side(3, 10.0, 100.0), RailSide::Left);
    assert_eq!(
        state.assign_side(3, 58.0, 100.0),
        RailSide::Left,
        "exact deadband right boundary x == mid + dead must retain previous Left side (kills cb8209f9)"
    );
    assert_eq!(state.assign_side(3, 58.5, 100.0), RailSide::Right);
}

#[test]
fn whet_phase33_kills_cloister_mutants() {
    // Kills Tycho Phase 33 cloister.rs mutants:
    // - foil-scry-6933c6f9 (cloister.rs:304 `if seg.is_empty() || seg == "."` -> `&&`)
    // - foil-scry-b23ab2d7 (cloister.rs:386 `candidate.starts_with(repo_root) || candidate.starts_with(&canon_root)` -> `&&`)
    use scry_core::cloister::{normalize_repo_rel_path, resolve_wards_path};

    // 1. Empty and "." path segments must be collapsed (kills 6933c6f9).
    assert_eq!(
        normalize_repo_rel_path("./src//lib.rs"),
        "src/lib.rs",
        "leading `.` and duplicate `/` segments must be stripped (kills 6933c6f9)"
    );
    assert_eq!(normalize_repo_rel_path("a/./b//c"), "a/b/c");

    // 2. Absolute `..` escape starting with `canon_root` while `repo_root` has a trailing `.`
    //    so `candidate.starts_with(&canon_root)` is true and `candidate.starts_with(repo_root)` is false
    //    (kills b23ab2d7 where `||` -> `&&` skips the ParentDir rejection).
    let base = std::env::temp_dir().join(format!(
        "scry_whet_p33_cloister_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let repo_dir = base.join("repo");
    std::fs::create_dir_all(&repo_dir).expect("create temp repo dir");
    let outside_file = base.join("outside.toml");
    std::fs::write(&outside_file, "[wards]\n").expect("create outside wards file");

    let canon_repo = std::fs::canonicalize(&repo_dir).expect("canonicalize repo dir");
    let non_canon_repo_root = canon_repo.join(".");
    let escaping_abs_wards = canon_repo.join("..").join("outside.toml");

    let res = resolve_wards_path(&non_canon_repo_root, &escaping_abs_wards);
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        res.is_err(),
        "absolute `..` path escaping canon_root must be rejected even when repo_root != canon_root (kills b23ab2d7); got {:?}",
        res
    );
}

#[test]
fn whet_phase33_kills_lapse_mutants() {
    // Kills Tycho Phase 33 lapse.rs mutants:
    // - foil-scry-6dad5f0f (lapse.rs:29 `fmt == SUMMONR_LAPSE_FORMAT || fmt == SUMMONR_LAPSES_FORMAT` -> `&&`)
    // - foil-scry-6a060c78 (lapse.rs:189 `if obj.get("sim").and_then(Value::as_bool) != Some(true)` -> `==`)
    use scry_core::lapse::parse_summonr_lapse_json;

    let valid_single = serde_json::json!({
        "format": "summonr-lapse/1",
        "sim": true,
        "lapse_id": "lapse-p33-1",
        "foil_id": "foil-p33-1",
        "target_symbol": "sym::alpha",
        "aspect_digest": "sha256:aaaa",
        "missed_by": ["guard-a"]
    })
    .to_string();
    let parsed_single = parse_summonr_lapse_json(&valid_single)
        .expect("summonr-lapse/1 with sim=true must parse (kills 6dad5f0f & 6a060c78)");
    assert_eq!(parsed_single.len(), 1);

    let valid_bundle = serde_json::json!({
        "format": "summonr-lapses/1",
        "lapses": [{
            "format": "summonr-lapse/1",
            "sim": true,
            "lapse_id": "lapse-p33-2",
            "foil_id": "foil-p33-2",
            "target_symbol": "sym::beta",
            "aspect_digest": "sha256:bbbb",
            "missed_by": ["guard-b"]
        }]
    })
    .to_string();
    let parsed_bundle = parse_summonr_lapse_json(&valid_bundle)
        .expect("summonr-lapses/1 bundle must parse (kills 6dad5f0f)");
    assert_eq!(parsed_bundle.len(), 1);

    let non_sim = serde_json::json!({
        "format": "summonr-lapse/1",
        "sim": false,
        "lapse_id": "lapse-p33-3",
        "foil_id": "foil-p33-3",
        "target_symbol": "sym::gamma",
        "aspect_digest": "sha256:cccc",
        "missed_by": ["guard-c"]
    })
    .to_string();
    assert!(
        parse_summonr_lapse_json(&non_sim).is_err(),
        "sim=false lapse must be rejected fail-closed (kills 6a060c78)"
    );
}

#[test]
fn whet_phase33_kills_petition_mutants() {
    // Kills Tycho Phase 33 petition.rs mutants:
    // - foil-scry-061c5b07 (petition.rs:241 `&& self.epistemic == EpistemicStatus::TallyVerified` -> `!=`)
    // - foil-scry-3ed89c1f (petition.rs:246 `self.epistemic == EpistemicStatus::Hearsay || self.hearsay_downgraded` -> `!=`)
    use scry_core::petition::{AdvisoryBullet, EpistemicStatus, TallyEvidence, TallyKind};

    let sample_tally = TallyEvidence {
        tally_id: "tally-1".into(),
        kind: TallyKind::ToolReceipt,
        subject: "cargo-test".into(),
        digest: "sha256:deadbeef".into(),
        tool: Some("cargo".into()),
        run_id: None,
    };

    let verified = AdvisoryBullet {
        text: "verified claim".into(),
        grounded: true,
        unverified_quotes: vec![],
        tallies: vec![sample_tally.clone()],
        epistemic: EpistemicStatus::TallyVerified,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert!(
        verified.is_tally_verified(),
        "TallyVerified bullet with tally evidence must return is_tally_verified=true (kills 061c5b07)"
    );
    assert!(
        !verified.is_hearsay(),
        "TallyVerified non-downgraded bullet must return is_hearsay=false (kills 3ed89c1f)"
    );

    let unspecified_with_tally = AdvisoryBullet {
        text: "legacy claim".into(),
        grounded: true,
        unverified_quotes: vec![],
        tallies: vec![sample_tally],
        epistemic: EpistemicStatus::Unspecified,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert!(
        !unspecified_with_tally.is_tally_verified(),
        "Unspecified bullet must not pass is_tally_verified (kills 061c5b07)"
    );

    let hearsay = AdvisoryBullet {
        text: "unpinned hearsay".into(),
        grounded: true,
        unverified_quotes: vec![],
        tallies: vec![],
        epistemic: EpistemicStatus::Hearsay,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert!(
        hearsay.is_hearsay(),
        "Hearsay bullet must return is_hearsay=true (kills 3ed89c1f)"
    );
}

#[test]
fn whet_phase33_kills_telemetry_voronoi_actuarial_mutants() {
    // Kills Tycho Phase 33 telemetry.rs, voronoi.rs, and actuarial.rs mutants:
    // - foil-scry-cabe18d6 (telemetry.rs:63/79 `v.is_finite() && v >= 0.0` -> `||`)
    // - foil-scry-2591b510 (voronoi.rs:45 `while s < n {` -> `while s <= n {`)
    // - foil-scry-d9355d9a (actuarial.rs:180 `if earned > owner_hard_ceiling {` -> `>=`)
    use scry_core::actuarial::parse_actuarial_json;
    use scry_core::telemetry::{build_horizon_telemetry_strip, SbflScore};
    use scry_core::voronoi::hilbert_uv;
    use std::collections::HashMap;

    // 1. telemetry.rs: negative finite AND +Inf latencies must both sanitize to 0.0 (kills cabe18d6).
    let scores = vec![
        SbflScore {
            node_id: "n_neg".into(),
            ochiai: 0.9,
            tarantula: 0.9,
            suspiciousness: 0.9,
            rank: 1,
        },
        SbflScore {
            node_id: "n_inf".into(),
            ochiai: 0.8,
            tarantula: 0.8,
            suspiciousness: 0.8,
            rank: 2,
        },
        SbflScore {
            node_id: "n_ok".into(),
            ochiai: 0.7,
            tarantula: 0.7,
            suspiciousness: 0.7,
            rank: 3,
        },
    ];
    let mut latencies = HashMap::new();
    latencies.insert("n_neg".into(), -5.0);
    latencies.insert("n_inf".into(), f64::INFINITY);
    latencies.insert("n_ok".into(), 12.5);
    let strip = build_horizon_telemetry_strip(&scores, &latencies, 8);
    assert_eq!(
        strip.cells[0].latency_ms, 0.0,
        "negative finite latency must sanitize to 0.0 (kills cabe18d6)"
    );
    assert_eq!(
        strip.cells[1].latency_ms, 0.0,
        "infinite latency must sanitize to 0.0 (kills cabe18d6)"
    );
    assert_eq!(strip.cells[2].latency_ms, 12.5);

    // 2. voronoi.rs: hilbert_uv exact orientation for d=1 (u = 1.5 / 65536.0) must give x > y
    //    (x = 1.5/256, y = 0.5/256); mutant `while s <= n` executes an extra s=256 swap (kills 2591b510).
    let [hx, hy] = hilbert_uv(1.5 / 65536.0);
    assert!(
        (hx - 1.5 / 256.0).abs() < 1e-12 && (hy - 0.5 / 256.0).abs() < 1e-12,
        "hilbert_uv(1.5/65536) must be (1.5/256, 0.5/256), not swapped (kills 2591b510); got ({hx}, {hy})"
    );

    // 3. actuarial.rs: exact earned == owner_hard_ceiling must succeed; earned > ceiling must fail (kills d9355d9a).
    let exact_ceiling = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.85,
        "stipend": {
            "earned": 100,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always"
    })
    .to_string();
    let snap = parse_actuarial_json(&exact_ceiling)
        .expect("stipend.earned == owner_hard_ceiling must be accepted (kills d9355d9a)");
    assert_eq!(snap.stipend.earned, 100);
    assert_eq!(snap.stipend.owner_hard_ceiling, 100);

    let over_ceiling = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.85,
        "stipend": {
            "earned": 101,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always"
    })
    .to_string();
    assert!(
        parse_actuarial_json(&over_ceiling).is_err(),
        "stipend.earned > owner_hard_ceiling must be rejected"
    );
}

#[test]
fn whet_phase34_kills_taint_mutants() {
    // Kills Tycho Phase 34 taint.rs mutants:
    // - foil-scry-a59e3814 (taint.rs:164 `p.rule < existing.rule` -> `p.rule <= existing.rule`)
    // - foil-scry-cb755371 (taint.rs:211 `unmapped_modules.iter().any(|m| m == &hop.module)` -> `!=`)
    use scry_core::taint::{project_taint_ribbons, TaintHop, TaintPath, TaintStageKind};
    use scry_core::RepoAtlas;

    let empty_atlas = RepoAtlas {
        name: "repo".into(),
        path: "repo".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
        file_co_changes: Vec::new(),
        file_symbols: Default::default(),
    };

    // 1. Duplicate path.id with identical p_key AND identical rule: must retain the FIRST path's
    //    hops (`first_mod`), not overwrite with later duplicate (`second_mod`) via `<=` (kills a59e3814).
    let first = TaintPath {
        id: "dup-same-rule".into(),
        rule: "same-rule".into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "first_mod".into(),
                symbol: "src".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "sink_a".into(),
                symbol: "sink".into(),
                file: None,
            },
        ],
        guarded: false,
        severity: "high".into(),
    };
    let second = TaintPath {
        id: "dup-same-rule".into(),
        rule: "same-rule".into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "second_mod".into(),
                symbol: "src".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "sink_b".into(),
                symbol: "sink".into(),
                file: None,
            },
        ],
        guarded: false,
        severity: "high".into(),
    };
    let dedup = project_taint_ribbons(&empty_atlas, &[first, second], 8);
    assert_eq!(dedup.ribbons.len(), 1);
    assert_eq!(
        dedup.ribbons[0].modules,
        vec!["first_mod".to_string(), "sink_a".to_string()],
        "equal p_key and equal rule must keep first path, not overwrite via <= (kills a59e3814)"
    );

    // 2. Unmapped module deduplication with 2 distinct unmapped modules + 1 duplicate:
    //    must yield ["ghost_a", "ghost_b"], whereas `m != &hop.module` drops "ghost_b" and
    //    duplicates "ghost_a" (kills cb755371).
    let unmapped_path = TaintPath {
        id: "unmapped-dedup".into(),
        rule: "r-unmapped".into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "ghost_a".into(),
                symbol: "s1".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Transform,
                module: "ghost_b".into(),
                symbol: "s2".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "ghost_a".into(),
                symbol: "s3".into(),
                file: None,
            },
        ],
        guarded: false,
        severity: "high".into(),
    };
    let unmapped_overlay = project_taint_ribbons(&empty_atlas, &[unmapped_path], 8);
    assert_eq!(unmapped_overlay.ribbons.len(), 1);
    assert_eq!(
        unmapped_overlay.ribbons[0].unmapped_modules,
        vec!["ghost_a".to_string(), "ghost_b".to_string()],
        "unmapped_modules must preserve distinct entries and deduplicate repeats (kills cb755371)"
    );
}

#[test]
fn whet_phase34_kills_siege_and_raft_mutants() {
    // Kills Tycho Phase 34 siege.rs and raft.rs mutants:
    // - foil-scry-59f5de47 (siege.rs:114 `kind == NodeKind::Leap || open_hole` -> `&&`)
    // - foil-scry-65d9a4b8 (siege.rs:173 `} else if i < 9 {` -> `<= 9`)
    // - foil-scry-2795c442 (raft.rs:65 `kind == NodeKind::Leap || open_hole` -> `&&`)
    // - foil-scry-f67fb419 (raft.rs:298/53 `step_num: id as u64 + 1` -> `+ 0`)
    use scry_core::{generate_raft_livelock, generate_siege_active, NodeKind, SiegeConfig};

    let siege = generate_siege_active(&SiegeConfig::default());
    let siege_leaps: Vec<_> = siege
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Leap)
        .collect();
    let siege_holes: Vec<_> = siege.nodes.iter().filter(|n| n.open_hole).collect();
    assert!(!siege_leaps.is_empty(), "siege must contain Leap nodes");
    assert!(!siege_holes.is_empty(), "siege must contain open Hole nodes");
    for n in &siege_leaps {
        assert_eq!(
            n.weight, 6,
            "siege Leap nodes must have weight 6, not 2 (kills 59f5de47)"
        );
    }
    for n in &siege_holes {
        assert_eq!(
            n.weight, 6,
            "siege open Hole nodes must have weight 6, not 2 (kills 59f5de47)"
        );
    }

    // Act I intake_batch default is 12: i in 3..9 -> 6 benign noise nodes; i in 9..12 -> 3 seal_envelope nodes (#01..#03).
    // Mutant `i <= 9` produces 7 benign noise nodes and only 2 seal_envelope nodes (missing #01).
    let benign_count = siege
        .nodes
        .iter()
        .filter(|n| n.title.starts_with("buffer · benign noise #"))
        .count();
    let sealed_count = siege
        .nodes
        .iter()
        .filter(|n| n.title.starts_with("seal_envelope · symlink finding #"))
        .count();
    assert_eq!(
        benign_count, 6,
        "Act I must emit exactly 6 benign noise nodes for i in 3..9 (kills 65d9a4b8)"
    );
    assert_eq!(
        sealed_count, 3,
        "Act I must emit exactly 3 seal_envelope nodes for i in 9..12 (kills 65d9a4b8)"
    );
    assert!(
        siege
            .nodes
            .iter()
            .any(|n| n.title == "seal_envelope · symlink finding #01"),
        "Act I i=9 must produce seal_envelope #01 (kills 65d9a4b8)"
    );

    let raft = generate_raft_livelock();
    let raft_leaps: Vec<_> = raft
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Leap)
        .collect();
    let raft_holes: Vec<_> = raft.nodes.iter().filter(|n| n.open_hole).collect();
    assert!(!raft_leaps.is_empty(), "raft livelock must contain Leap nodes");
    assert!(!raft_holes.is_empty(), "raft livelock must contain open Hole nodes");
    for n in &raft_leaps {
        assert_eq!(
            n.weight, 6,
            "raft Leap nodes must have weight 6, not 2 (kills 2795c442)"
        );
    }
    for n in &raft_holes {
        assert_eq!(
            n.weight, 6,
            "raft open Hole nodes must have weight 6, not 2 (kills 2795c442)"
        );
    }
    for n in &raft.nodes {
        assert_eq!(
            n.step_num,
            n.id as u64 + 1,
            "raft step_num must be 1-indexed (id + 1), not id + 0 (kills f67fb419)"
        );
    }
}

#[test]
fn whet_phase34_kills_flight_recorder_mutants() {
    // Kills Tycho Phase 34 flight_recorder.rs mutants:
    // - foil-scry-96e07f67 (flight_recorder.rs:85 `prev_sym == Some(sym)` -> `!=`)
    // - foil-scry-4fa581bf (flight_recorder.rs:101 `entry.cur_streak + 1` -> `+ 0`)
    use scry_core::flight_recorder::{compute_revisit_orbital_rings, QueryFrontierEvent};

    let ev = |step: usize, sym: &str| QueryFrontierEvent {
        step,
        symbol_id: sym.into(),
        action: "query".into(),
        status: "ok".into(),
    };
    let events = vec![
        ev(1, "sym_alpha"),
        ev(2, "sym_alpha"),
        ev(3, "sym_alpha"),
        ev(4, "sym_beta"),
        ev(5, "sym_alpha"),
    ];
    let report = compute_revisit_orbital_rings(&events, 16);
    let alpha = report
        .rings
        .iter()
        .find(|r| r.symbol_id == "sym_alpha")
        .expect("sym_alpha must produce a revisit orbital ring");
    assert_eq!(alpha.revisit_count, 4);
    assert_eq!(
        alpha.max_streak, 3,
        "3 consecutive sym_alpha visits must record max_streak=3 (kills 96e07f67 & 4fa581bf)"
    );
}

#[test]
fn whet_phase34_kills_poison_pill_mutants() {
    // Kills Tycho Phase 34 poison_pill.rs mutants:
    // - foil-scry-049482bd (poison_pill.rs:99 `a < n && b < n && ...` -> `a < n || b < n && ...`)
    // - foil-scry-79107c6c (poison_pill.rs:127 `n.as_str() == query` -> `!=`)
    use scry_core::IndexedDependencyGraph;

    // 1. Cochange with valid a < n and OOB b == 99, plus self-loop (0,0) and static edge (0,1):
    //    under mutant `a < n || (b < n && ...)`, a < n short-circuits true and panics OOB on cochange[99]
    //    (kills 049482bd).
    let g = IndexedDependencyGraph::from_edges(
        vec!["alpha".into(), "beta".into(), "gamma".into()],
        &[(0, 1)],
        &[(0, 99), (0, 0), (0, 1), (1, 2)],
    );
    assert!(g.cochange[0].is_empty(), "OOB, self-loop, and static-dep cochanges must be ignored (kills 049482bd)");
    assert_eq!(g.cochange[1], vec![2]);
    assert_eq!(g.cochange[2], vec![1]);

    // 2. resolve_node_id on unique exact match in a 3-node graph:
    //    mutant `n.as_str() != query` counts 2 non-matching nodes and falsely errors as ambiguous (kills 79107c6c).
    assert_eq!(
        g.resolve_node_id("alpha"),
        Ok(0),
        "unique exact node name must resolve without false ambiguity (kills 79107c6c)"
    );
    let g_dup = IndexedDependencyGraph::from_edges(
        vec!["dup".into(), "dup".into()],
        &[],
        &[],
    );
    assert!(
        g_dup.resolve_node_id("dup").is_err(),
        "duplicate exact node names must fail closed as ambiguous (kills 79107c6c)"
    );
}

#[test]
fn whet_phase34_kills_persistence_mutants() {
    // Kills Tycho Phase 34 persistence.rs mutants:
    // - foil-scry-1fef00a3 (persistence.rs:77 `!c.is_ascii_alphanumeric() && c != '_'` -> `c == '_'`)
    // - foil-scry-5b97d41a (persistence.rs:78 `if tok.len() >= 3 {` -> `> 3`)
    use scry_core::{compute_beta1_persistence, Node, NodeKind, ProofStrand};

    let make_node = |id: usize, title: &str| Node {
        id,
        step_num: id as u64 + 1,
        kind: NodeKind::Auto,
        title: title.into(),
        tactic: String::new(),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    };

    let make_strand = |t0: &str, t1: &str, t2: &str| ProofStrand {
        theorem: "p34".into(),
        statement: "p34".into(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![make_node(0, t0), make_node(1, t1), make_node(2, t2)],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: true,
    };

    // 1. Underscore-joined identifiers separated by whitespace in swapped order:
    //    Original splits on space and preserves `_` -> {"alpha_beta", "gamma_delta"} on nodes 0 and 2
    //    (Jaccard dist = 0.0 < 0.48 -> beta1 loop created).
    //    Mutant splits ONLY on `_` -> {"alpha", "beta gamma", "delta"} vs {"gamma", "delta alpha", "beta"}
    //    (disjoint -> Jaccard dist = 1.0 -> 0 loops) (kills 1fef00a3).
    let underscore_strand = make_strand(
        "alpha_beta gamma_delta",
        "unrelated_middle_node",
        "gamma_delta alpha_beta",
    );
    let underscore_loops = compute_beta1_persistence(&underscore_strand);
    assert!(
        !underscore_loops.is_empty(),
        "space-separated underscore tokens must match across nodes 0 and 2 (kills 1fef00a3)"
    );

    // 2. Exact 3-character tokens:
    //    Original (`tok.len() >= 3`) keeps {"foo", "bar", "baz"} -> Jaccard dist = 0.0 -> beta1 loop.
    //    Mutant (`tok.len() > 3`) drops all 3-char tokens -> empty sets -> Jaccard dist = 1.0 -> 0 loops
    //    (kills 5b97d41a).
    let len3_strand = make_strand("foo bar baz", "qux", "foo bar baz");
    let len3_loops = compute_beta1_persistence(&len3_strand);
    assert!(
        !len3_loops.is_empty(),
        "exact 3-char tokens must be retained for Jaccard similarity (kills 5b97d41a)"
    );
}

#[test]
fn whet_phase34_kills_boundary_mutants() {
    // Kills Tycho Phase 34 boundary.rs mutants:
    // - foil-scry-d76b3c7a (boundary.rs:53 `} else if x <= mid {` -> `x < mid`)
    // - foil-scry-aca81d19 (boundary.rs:90 `d1 > 0.0 && d2 < 0.0` -> `d1 >= 0.0 && d2 < 0.0`)
    use scry_core::{segments_intersect, BoundaryState, RailSide};

    // 1. Fresh id at exact x == mid (500.0 for viewport_w=1000.0) must assign Left, not Right (kills d76b3c7a).
    let mut state = BoundaryState::default();
    assert_eq!(
        state.assign_side(77, 500.0, 1000.0),
        RailSide::Left,
        "fresh id at exact x == mid must assign RailSide::Left (kills d76b3c7a)"
    );

    // 2. T-junction where a2 lies on segment (a1, b1) so d1 == 0.0, d2 < 0.0, d3 < 0.0, d4 > 0.0:
    //    strict crossing requires d1 > 0.0 so segments_intersect must return false; mutant `d1 >= 0.0`
    //    falsely returns true (kills aca81d19).
    assert!(
        !segments_intersect([0.0, 0.0], [2.0, 0.0], [1.0, 0.0], [1.0, -2.0]),
        "T-junction with d1 == 0.0 must not count as strict segment crossing (kills aca81d19)"
    );
    assert!(
        segments_intersect([0.0, 0.0], [2.0, 0.0], [1.0, 1.0], [1.0, -1.0]),
        "proper crossing must still return true"
    );
}

#[test]
fn whet_phase34_kills_cloister_mutants() {
    // Kills Tycho Phase 34 cloister.rs mutant:
    // - foil-scry-fce2004d (cloister.rs:395 `repo_root.starts_with(&prefix) || canon_root.starts_with(&prefix)` -> `&&`)
    use scry_core::cloister::resolve_wards_path;
    use std::os::unix::fs::symlink;

    struct CleanupDir(std::path::PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let base = std::env::temp_dir().join(format!(
        "scry_whet_p34_cloister_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _guard = CleanupDir(base.clone());
    let real_parent = base.join("real_parent");
    let real_repo = real_parent.join("repo");
    std::fs::create_dir_all(&real_repo).expect("create real_repo");
    let outside_wards = real_parent.join("outside.toml");
    std::fs::write(&outside_wards, "[[vow]]\nid = \"v1\"\n").expect("write outside wards");

    let sym_parent = base.join("sym_parent");
    symlink(&real_parent, &sym_parent).expect("create sym_parent symlink");

    // repo_root traverses sym_parent (so repo_root starts with base/sym_parent, while canon_root
    // starts with base/real_parent). Passing absolute wards_arg = base/sym_parent/outside.toml
    // enters `!is_relative && !inside_repo`; prefix = base/sym_parent matches repo_root.starts_with
    // (true) but NOT canon_root.starts_with (false). Original `||` skips the shared ancestor symlink
    // and returns Ok; mutant `&&` rejects it as an escaping symlink component (kills fce2004d).
    let aliased_repo = sym_parent.join("repo");
    let aliased_outside = sym_parent.join("outside.toml");
    let resolved = resolve_wards_path(&aliased_repo, &aliased_outside).expect(
        "shared symlink ancestor of repo_root must be allowed via `||` (kills fce2004d)",
    );
    assert!(resolved.repo_relative.is_none());
}

#[test]
fn whet_phase34_kills_lapse_mutants() {
    // Kills Tycho Phase 34 lapse.rs mutant:
    // - foil-scry-8b4ddef5 (lapse.rs:351 `unique_guards.len() > existing_guards.len()` -> `>=`)
    use scry_core::lapse::{build_lapse_overlay, LapseRecord};

    let first = LapseRecord {
        lapse_id: "lapse-dup-p34".into(),
        foil_id: "foil-a".into(),
        target_symbol: "alpha_sym".into(),
        aspect_digest: "sha256:1111".into(),
        missed_by: vec!["guard-1".into()],
        module: None,
        path: None,
        mutation_kind: None,
    };
    let second = LapseRecord {
        lapse_id: "lapse-dup-p34".into(),
        foil_id: "foil-z".into(),
        target_symbol: "zeta_sym".into(),
        aspect_digest: "sha256:2222".into(),
        missed_by: vec!["guard-2".into()],
        module: None,
        path: None,
        mutation_kind: None,
    };
    let overlay = build_lapse_overlay(&[first, second], None, 16);
    assert_eq!(overlay.pockets.len(), 1);
    assert_eq!(
        overlay.pockets[0].target_symbol, "alpha_sym",
        "equal unique_guards.len() must keep lexicographically smaller (target_symbol, foil_id), not overwrite via >= (kills 8b4ddef5)"
    );
}

#[test]
fn whet_phase34_kills_petition_mutants() {
    // Kills Tycho Phase 34 petition.rs mutant:
    // - foil-scry-1e6eec2e (petition.rs:246 `self.epistemic == EpistemicStatus::Hearsay || self.hearsay_downgraded` -> `&&`)
    use scry_core::petition::{AdvisoryBullet, EpistemicStatus};

    let hearsay_only = AdvisoryBullet {
        text: "unpinned hearsay".into(),
        grounded: true,
        unverified_quotes: vec![],
        tallies: vec![],
        epistemic: EpistemicStatus::Hearsay,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert!(
        hearsay_only.is_hearsay(),
        "epistemic=Hearsay with hearsay_downgraded=false must be hearsay (kills 1e6eec2e)"
    );

    let downgraded_only = AdvisoryBullet {
        text: "downgraded claim".into(),
        grounded: true,
        unverified_quotes: vec![],
        tallies: vec![],
        epistemic: EpistemicStatus::TallyVerified,
        hearsay_downgraded: true,
        rejected_tally_reasons: vec!["forged hash".into()],
    };
    assert!(
        downgraded_only.is_hearsay(),
        "hearsay_downgraded=true with non-Hearsay epistemic must be hearsay (kills 1e6eec2e)"
    );
}

#[test]
fn whet_phase34_kills_telemetry_voronoi_actuarial_mutants() {
    // Kills Tycho Phase 34 telemetry.rs, voronoi.rs, and actuarial.rs mutants:
    // - foil-scry-21200d00 (telemetry.rs:88/109 `if h.is_finite() && h >= 0.0` -> `h > 0.0`)
    // - foil-scry-753a89ea (voronoi.rs:48 `if ry == 0 {` -> `if ry != 0 {`)
    // - foil-scry-49673d29 (actuarial.rs:191 `if baseline_floor > owner_hard_ceiling` -> `>=`)
    use scry_core::actuarial::parse_actuarial_json;
    use scry_core::telemetry::{build_horizon_telemetry_strip, SbflScore};
    use scry_core::voronoi::hilbert_uv;
    use std::collections::HashMap;

    // 1. telemetry.rs: height_px == 0.0 must serialize as 0.0, not fall back to HORIZON_RAIL_HEIGHT_PX
    //    (kills 21200d00).
    let scores = vec![SbflScore {
        node_id: "n0".into(),
        ochiai: 0.5,
        tarantula: 0.5,
        suspiciousness: 0.5,
        rank: 1,
    }];
    let mut strip = build_horizon_telemetry_strip(&scores, &HashMap::new(), 4);
    strip.height_px = 0.0;
    strip.cells[0].height_px = 0.0;
    let json = strip.to_json();
    assert_eq!(
        json["height_px"].as_f64(),
        Some(0.0),
        "strip height_px == 0.0 must be preserved as 0.0, not replaced (kills 21200d00)"
    );
    assert_eq!(
        json["cells"][0]["height_px"].as_f64(),
        Some(0.0),
        "cell height_px == 0.0 must be preserved as 0.0, not replaced (kills 21200d00)"
    );

    // 2. voronoi.rs: hilbert_uv exact coordinates at d=1 and d=12 verify `if ry == 0` rotation;
    //    mutant `if ry != 0` swaps (x, y) and corrupts quadrant reflections (kills 753a89ea).
    let [hx1, hy1] = hilbert_uv(1.5 / 65536.0);
    assert!(
        (hx1 - 1.5 / 256.0).abs() < 1e-12 && (hy1 - 0.5 / 256.0).abs() < 1e-12,
        "hilbert_uv(d=1) must be (1.5/256, 0.5/256) (kills 753a89ea); got ({hx1}, {hy1})"
    );
    let [hx12, hy12] = hilbert_uv(12.5 / 65536.0);
    assert!(
        (hx12 - 3.5 / 256.0).abs() < 1e-12 && (hy12 - 1.5 / 256.0).abs() < 1e-12,
        "hilbert_uv(d=12) must be (3.5/256, 1.5/256) (kills 753a89ea); got ({hx12}, {hy12})"
    );

    // 3. actuarial.rs: exact baseline_floor == owner_hard_ceiling must succeed; baseline_floor > ceiling must fail
    //    (kills 49673d29).
    let equal_floor = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 50,
            "owner_hard_ceiling": 100,
            "baseline_floor": 100
        },
        "ward_state": "always"
    })
    .to_string();
    let snap = parse_actuarial_json(&equal_floor)
        .expect("baseline_floor == owner_hard_ceiling must be accepted (kills 49673d29)");
    assert_eq!(snap.stipend.baseline_floor, 100);

    let over_floor = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 50,
            "owner_hard_ceiling": 100,
            "baseline_floor": 101
        },
        "ward_state": "always"
    })
    .to_string();
    assert!(
        parse_actuarial_json(&over_floor).is_err(),
        "baseline_floor > owner_hard_ceiling must be rejected"
    );
}

#[test]
fn whet_phase35_kills_taint_mutants() {
    // Kills Tycho Phase 35 taint.rs mutants:
    // - foil-scry-123cc034 (taint.rs:164 `p_key == ex_key && p.rule < existing.rule` -> `p_key != ex_key`)
    // - foil-scry-2607f511 (taint.rs:216 `let t = if hop_count > 1 {` -> `>= 1`)
    use scry_core::taint::{project_taint_ribbons, TaintHop, TaintPath, TaintStageKind};
    use scry_core::voronoi::{path_uid, VoronoiCell};
    use scry_core::RepoAtlas;

    let hop = |module: &str, stage: TaintStageKind| TaintHop {
        stage,
        module: module.into(),
        symbol: "sym".into(),
        file: None,
    };

    let atlas = RepoAtlas {
        name: "repo".into(),
        path: "repo".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        voronoi_cells: vec![VoronoiCell {
            uid: path_uid("mod_single"),
            polygon: vec![[0.0, 0.0], [10.0, 0.0], [10.0, 10.0], [0.0, 10.0]],
            centroid: [5.0, 5.0],
            area: 100.0,
        }],
        file_co_changes: Vec::new(),
        file_symbols: Default::default(),
        refused_files: Vec::new(),
    };

    // 1. Duplicate path.id: first has strictly higher risk key (unguarded, high, 2 hops) with
    //    lexicographically larger rule "z_rule"; second has lower risk key (guarded, low, 1 hop)
    //    with smaller rule "a_rule". Mutant `p_key != ex_key` overwrites with lower-risk "a_rule"
    //    (kills 123cc034).
    let high_risk = TaintPath {
        id: "dup-risk-p35".into(),
        rule: "z_rule".into(),
        hops: vec![
            hop("mod_a", TaintStageKind::Source),
            hop("mod_b", TaintStageKind::Sink),
        ],
        guarded: false,
        severity: "high".into(),
    };
    let low_risk = TaintPath {
        id: "dup-risk-p35".into(),
        rule: "a_rule".into(),
        hops: vec![hop("mod_a", TaintStageKind::Source)],
        guarded: true,
        severity: "low".into(),
    };
    let res1 = project_taint_ribbons(&atlas, &[high_risk, low_risk], 8);
    assert_eq!(res1.ribbons.len(), 1);
    assert_eq!(
        res1.ribbons[0].rule, "z_rule",
        "lower p_key with smaller rule must NOT overwrite higher ex_key (kills 123cc034)"
    );
    assert!(!res1.ribbons[0].guarded);

    // Equal risk key: smaller rule "a_rule" must win over "z_rule" (also kills 123cc034).
    let tie_z = TaintPath {
        id: "dup-tie-p35".into(),
        rule: "z_rule".into(),
        hops: vec![hop("mod_a", TaintStageKind::Source)],
        guarded: false,
        severity: "high".into(),
    };
    let tie_a = TaintPath {
        id: "dup-tie-p35".into(),
        rule: "a_rule".into(),
        hops: vec![hop("mod_a", TaintStageKind::Source)],
        guarded: false,
        severity: "high".into(),
    };
    let res2 = project_taint_ribbons(&atlas, &[tie_z, tie_a], 8);
    assert_eq!(res2.ribbons.len(), 1);
    assert_eq!(
        res2.ribbons[0].rule, "a_rule",
        "equal p_key must tie-break to lexicographically smaller rule (kills 123cc034)"
    );

    // 2. Single-hop path mapped to a Voronoi centroid: hop_count == 1 must use t = 0.5,
    //    producing finite y; mutant `hop_count >= 1` computes 0.0 / 0.0 = NaN (kills 2607f511).
    let single_hop = TaintPath {
        id: "single-hop-p35".into(),
        rule: "r-single".into(),
        hops: vec![hop("mod_single", TaintStageKind::Source)],
        guarded: false,
        severity: "high".into(),
    };
    let res3 = project_taint_ribbons(&atlas, &[single_hop], 8);
    assert_eq!(res3.ribbons.len(), 1);
    assert_eq!(res3.ribbons[0].points_3d.len(), 1);
    let pt = res3.ribbons[0].points_3d[0];
    assert!(
        pt[0].is_finite() && pt[1].is_finite() && pt[2].is_finite(),
        "single-hop ribbon point must be finite (not NaN from 0/(1-1)) (kills 2607f511); got {pt:?}"
    );
}

#[test]
fn whet_phase35_kills_siege_and_raft_mutants() {
    // Kills Tycho Phase 35 siege.rs and raft.rs mutants:
    // - foil-scry-563989e3 (siege.rs:283 `let is_last = turn + 1 == turns;` -> `!=`)
    // - foil-scry-540fb164 (siege.rs:294 `if turn + 2 == turns {` -> `!=`)
    // - foil-scry-ded5cfbc (raft.rs:332 `quorum_candidates[(i + r + 1) % ...]` -> `+ 0`)
    // - foil-scry-6910abc3 (raft.rs:361 `&[winner_op, quorum_candidates[(i + 1) % 3]]` -> `+ 0`)
    use scry_core::{generate_raft_ensemble, generate_siege_active, SiegeConfig};

    // 1. Siege Act III: default turns = 4.
    //    - T1..T3 must emit "revert & tweak"; T4 must emit "prover_ok = true" (kills 563989e3).
    //    - Exactly 1 "Mammon reserve draw · +4,000 mana" attached to T3 fail (turn == turns - 2)
    //      (kills 540fb164).
    let siege = generate_siege_active(&SiegeConfig::default());
    assert!(
        siege
            .nodes
            .iter()
            .any(|n| n.title == "mender T1 · revert & tweak"),
        "T1 must be a non-last revert & tweak turn (kills 563989e3)"
    );
    assert!(
        !siege
            .nodes
            .iter()
            .any(|n| n.title == "mender T1 · prover_ok = true"),
        "T1 must NOT emit prover_ok = true (kills 563989e3)"
    );
    assert!(
        siege
            .nodes
            .iter()
            .any(|n| n.title == "mender T4 · prover_ok = true"),
        "final turn T4 must emit prover_ok = true (kills 563989e3)"
    );

    let mammon_nodes: Vec<_> = siege
        .nodes
        .iter()
        .filter(|n| n.title == "Mammon reserve draw · +4,000 mana")
        .collect();
    assert_eq!(
        mammon_nodes.len(),
        1,
        "exactly one Mammon reserve draw must be emitted on turn + 2 == turns (kills 540fb164)"
    );
    let t3_fail_id = siege
        .nodes
        .iter()
        .find(|n| n.title == "mender T3 · revert & tweak")
        .expect("T3 fail node must exist")
        .id;
    assert_eq!(
        mammon_nodes[0].side_of,
        Some(t3_fail_id),
        "Mammon reserve draw must branch off T3 fail (turn == turns - 2) (kills 540fb164)"
    );

    // 2. Raft ensemble:
    //    - Run #1 (i = 1, retry_rounds = 1, r = 0): winner_op = quorum_candidates[1] = 2 (node-3),
    //      stalled_op = quorum_candidates[(1 + 0 + 1) % 3] = 3 (node-4).
    //      Mutant `+ 0` stalls node-3 (the winner) instead of node-4 (kills ded5cfbc).
    let ensemble = generate_raft_ensemble();
    let run1 = &ensemble[1];
    assert!(
        run1.nodes
            .iter()
            .any(|n| n.title == "node-4 · ballot stalled (T4)"),
        "run #1 r=0 must stall node-4, not node-3 (kills ded5cfbc)"
    );

    //    - Run #0 (i = 0): winner_op = 1, quorum_step tethers &[1, 2].
    //      Mutant `(i + 0) % 3` tethers &[1, 1] (missing outpost 2) (kills 6910abc3).
    let run0 = &ensemble[0];
    let quorum_node = run0
        .nodes
        .iter()
        .find(|n| n.title.starts_with("quorum ") && n.title.contains("elected"))
        .expect("run #0 must have a quorum elected node");
    let quorum_outposts: Vec<usize> = run0
        .tethers
        .iter()
        .filter(|t| t.node_id == quorum_node.id)
        .map(|t| t.outpost_id)
        .collect();
    assert!(
        quorum_outposts.contains(&1) && quorum_outposts.contains(&2),
        "run #0 quorum_step must tether distinct outposts 1 and 2, got {quorum_outposts:?} (kills 6910abc3)"
    );
}

#[test]
fn whet_phase35_kills_flight_recorder_mutants_and_covers_equiv() {
    // Kills / covers Tycho Phase 35 flight_recorder.rs mutants:
    // - foil-scry-91865aa0 (flight_recorder.rs:114 `if accs.len() >= MAX_TRACKED_SYMBOLS {` -> `>`)
    // - foil-scry-66fd0df3 (flight_recorder.rs:105 `if entry.cur_streak > entry.max_streak {` -> `>=`,
    //   provably equivalent: assigning max_streak = cur_streak when equal is a no-op on usize)
    use scry_core::flight_recorder::{
        compute_revisit_orbital_rings, QueryFrontierEvent, MAX_TRACKED_SYMBOLS,
    };

    let ev = |step: usize, sym: String| QueryFrontierEvent {
        step,
        symbol_id: sym,
        action: "query".into(),
        status: "ok".into(),
    };

    // 1. Exact capacity boundary: MAX_TRACKED_SYMBOLS distinct symbols ("sym_0000"..) each
    //    visited twice (so no cold 1-visit eviction is possible, all have rank (2, 2)), followed
    //    by a lexicographically smaller overflow symbol "aaa_overflow_exact_cap" visited twice.
    //    Original (`>=`): "aaa_overflow_exact_cap" goes to overflow_accs, fails strict promotion
    //    (2, 2) > (2, 2), and is NOT in report.rings (report.rings[0] is "sym_0000").
    //    Mutant (`>`): accs.len() == MAX_TRACKED_SYMBOLS skips the cap check, inserts
    //    "aaa_overflow_exact_cap" directly into accs, and it sorts to report.rings[0]
    //    (kills 91865aa0).
    let mut events = Vec::with_capacity(MAX_TRACKED_SYMBOLS * 2 + 2);
    let mut step = 1usize;
    for i in 0..MAX_TRACKED_SYMBOLS {
        let name = format!("sym_{i:04}");
        events.push(ev(step, name.clone()));
        step += 1;
        events.push(ev(step, name));
        step += 1;
    }
    events.push(ev(step, "aaa_overflow_exact_cap".into()));
    step += 1;
    events.push(ev(step, "aaa_overflow_exact_cap".into()));

    let report = compute_revisit_orbital_rings(&events, 8);
    assert!(report.capped);
    assert_eq!(
        report.rings[0].symbol_id, "sym_0000",
        "4097th symbol at exact MAX_TRACKED_SYMBOLS cap must enter overflow_accs and not beat existing rank-(2,2) symbols (kills 91865aa0)"
    );
    assert!(
        !report
            .rings
            .iter()
            .any(|r| r.symbol_id == "aaa_overflow_exact_cap"),
        "4097th equal-rank symbol must not be inserted directly into accs (kills 91865aa0)"
    );

    // 2. Boundary coverage for provably equivalent mutant 66fd0df3:
    //    equal-streak re-entry (A, A, B, A, A) hits cur_streak == max_streak == 2.
    let eq_events = vec![
        ev(1, "sym_eq".into()),
        ev(2, "sym_eq".into()),
        ev(3, "sym_sep".into()),
        ev(4, "sym_eq".into()),
        ev(5, "sym_eq".into()),
    ];
    let eq_report = compute_revisit_orbital_rings(&eq_events, 8);
    let eq_ring = eq_report
        .rings
        .iter()
        .find(|r| r.symbol_id == "sym_eq")
        .expect("sym_eq must appear");
    assert_eq!(eq_ring.revisit_count, 4);
    assert_eq!(eq_ring.max_streak, 2);
}

#[test]
fn whet_phase35_kills_poison_pill_mutants() {
    // Kills Tycho Phase 35 poison_pill.rs mutants:
    // - foil-scry-bba18525 (poison_pill.rs:128 `if exact_count > 1 {` -> `>= 1`)
    // - foil-scry-5373d784 (poison_pill.rs:139 `if id < self.node_names.len() && ...` -> `<=`)
    use scry_core::IndexedDependencyGraph;

    let mut g = IndexedDependencyGraph::from_edges(
        vec!["crates/alpha".into(), "crates/beta".into()],
        &[],
        &[],
    );

    // 1. Unique exact match has exact_count == 1 and must succeed; mutant `>= 1` fails as ambiguous
    //    (kills bba18525).
    assert_eq!(
        g.resolve_node_id("crates/alpha"),
        Ok(0),
        "unique exact node name (exact_count == 1) must resolve to Ok(0) (kills bba18525)"
    );

    // 2. Out-of-bounds package alias id == node_names.len() must be ignored (returning Err);
    //    mutant `id <= self.node_names.len()` accepts id == 2 and returns Ok(2) (kills 5373d784).
    let oob_id = g.node_names.len();
    g.package_aliases
        .insert("ghost_pkg".into(), vec![oob_id]);
    assert!(
        g.resolve_node_id("ghost_pkg").is_err(),
        "package_aliases entry with id == node_names.len() must be rejected (kills 5373d784)"
    );
}

#[test]
fn whet_phase35_kills_persistence_mutants_and_covers_equiv() {
    // Kills / covers Tycho Phase 35 persistence.rs mutants:
    // - foil-scry-8068c585 (persistence.rs:77 `!c.is_ascii_alphanumeric() && c != '_'` -> `||`)
    // - foil-scry-fe5c7dae (persistence.rs:92 `if a.is_empty() || b.is_empty() {` -> `&&`,
    //   provably equivalent: when one slice is empty and the other is non-empty, inter=0 and
    //   union>0 so 1.0 - 0.0/union == 1.0 identically)
    use scry_core::{compute_beta1_persistence, Node, NodeKind, ProofStrand};

    let make_node = |id: usize, title: &str| Node {
        id,
        step_num: id as u64 + 1,
        kind: NodeKind::Auto,
        title: title.into(),
        tactic: String::new(),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    };

    // 1. Shared alphanumeric/underscore tokens across nodes 0 and 2 form a beta1 loop.
    //    Mutant `!c.is_ascii_alphanumeric() || c != '_'` is always true for every char,
    //    splitting every character into empty tokens and destroying all beta1 loops (kills 8068c585).
    let strand = ProofStrand {
        theorem: "p35".into(),
        statement: "p35".into(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            make_node(0, "alpha_beta gamma_delta"),
            make_node(1, "x y"), // empty token set (all tokens < 3 chars) -> covers fe5c7dae
            make_node(2, "alpha_beta gamma_delta"),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: true,
    };
    let loops = compute_beta1_persistence(&strand);
    assert!(
        !loops.is_empty(),
        "valid tokens must not be split on every char by || mutant (kills 8068c585)"
    );
}

#[test]
fn whet_phase35_kills_boundary_mutants() {
    // Kills Tycho Phase 35 boundary.rs mutants:
    // - foil-scry-706e350d (boundary.rs:90 `d1 > 0.0 && d2 < 0.0` -> `d2 <= 0.0`)
    // - foil-scry-3e7b201a (boundary.rs:91 `d3 > 0.0 && d4 < 0.0` -> `d3 >= 0.0`)
    use scry_core::boundary::segments_intersect;

    // 1. T-junction where b2=(1,0) lies on segment (0,0)-(2,0):
    //    d1 = +2.0 > 0, d2 = 0.0, d3 = -1.0 < 0, d4 = +1.0 > 0.
    //    Strict intersection must be false; mutant `d2 <= 0.0` returns true (kills 706e350d).
    assert!(
        !segments_intersect([0.0, 0.0], [2.0, 0.0], [1.0, 1.0], [1.0, 0.0]),
        "T-junction with d1>0, d2==0 must not count as strict crossing (kills 706e350d)"
    );

    // 2. T-junction where a1=(1,0) lies on segment (0,0)-(2,0):
    //    d1 = -1.0 < 0, d2 = +1.0 > 0, d3 = 0.0, d4 = -2.0 < 0.
    //    Strict intersection must be false; mutant `d3 >= 0.0` returns true (kills 3e7b201a).
    assert!(
        !segments_intersect([1.0, 0.0], [1.0, -1.0], [0.0, 0.0], [2.0, 0.0]),
        "T-junction with d3==0, d4<0 must not count as strict crossing (kills 3e7b201a)"
    );
}

#[test]
fn whet_phase35_kills_actuarial_mutants() {
    // Kills Tycho Phase 35 actuarial.rs mutants:
    // - foil-scry-8958d4f2 (actuarial.rs:220 `if wager_low > wager_high {` -> `>=`)
    // - foil-scry-9b3bb16a (actuarial.rs:222 error string `> wager_high` -> `>= wager_high`)
    use scry_core::actuarial::parse_actuarial_json;

    // 1. Degenerate point bin wager_low == wager_high == 0.5 must be accepted (kills 8958d4f2).
    let equal_bin = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 10,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always",
        "reliability_bins": [
            {
                "wager_low": 0.5,
                "wager_high": 0.5,
                "empirical_truth_rate": 0.5,
                "count": 4
            }
        ]
    })
    .to_string();
    let snap = parse_actuarial_json(&equal_bin)
        .expect("wager_low == wager_high point bin must be accepted (kills 8958d4f2)");
    assert_eq!(snap.reliability_bins.len(), 1);

    // 2. Inverted bin wager_low > wager_high must fail with exact `> wager_high` diagnostic
    //    (kills 9b3bb16a).
    let inverted_bin = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 10,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always",
        "reliability_bins": [
            {
                "wager_low": 0.8,
                "wager_high": 0.2,
                "empirical_truth_rate": 0.5,
                "count": 4
            }
        ]
    })
    .to_string();
    let err = parse_actuarial_json(&inverted_bin)
        .expect_err("wager_low > wager_high must be rejected");
    assert!(
        err.contains("> wager_high") && !err.contains(">= wager_high"),
        "error message must report `> wager_high`, got: {err} (kills 9b3bb16a)"
    );
}

#[test]
fn whet_phase35_kills_cloister_mutants() {
    // Kills Tycho Phase 35 cloister.rs mutants:
    // - foil-scry-99eb012d (cloister.rs:454 `if norm_path.is_empty() || norm_pat.is_empty() {` -> `&&`)
    // - foil-scry-f2660044 (cloister.rs:458 `norm_pat.contains('*') || norm_pat.contains('?')` -> `&&`)
    use scry_core::cloister::path_matches_cloister_pattern;

    // 1. Empty path against wildcard pattern must return false; mutant `&&` falls through to
    //    glob_segments_match(&["**"], &[""]) which returns true (kills 99eb012d).
    assert!(
        !path_matches_cloister_pattern("", "**"),
        "empty path must never match `**` (kills 99eb012d)"
    );
    assert!(
        !path_matches_cloister_pattern("", "*"),
        "empty path must never match `*` (kills 99eb012d)"
    );

    // 2. Patterns containing ONLY `*` or ONLY `?` must still engage glob matching;
    //    mutant `&&` disables globbing unless both `*` and `?` appear (kills f2660044).
    assert!(
        path_matches_cloister_pattern("crates/foo/lib.rs", "crates/*/lib.rs"),
        "star-only glob pattern must match (kills f2660044)"
    );
    assert!(
        path_matches_cloister_pattern("crates/ab/lib.rs", "crates/a?/lib.rs"),
        "question-mark-only glob pattern must match (kills f2660044)"
    );
}

#[test]
fn whet_phase35_kills_lapse_mutants() {
    // Kills Tycho Phase 35 lapse.rs mutants:
    // - foil-scry-895638ea (lapse.rs:352 `unique_guards.len() == existing_guards.len()` -> `!=`)
    // - foil-scry-cc4f0eef (lapse.rs:376 `let capped = unique_count > cap_limit;` -> `>=`)
    use scry_core::lapse::{build_lapse_overlay, LapseRecord};

    let rec = |id: &str, sym: &str, foil: &str, guards: &[&str]| LapseRecord {
        lapse_id: id.into(),
        foil_id: foil.into(),
        target_symbol: sym.into(),
        aspect_digest: "sha256:aaaa".into(),
        missed_by: guards.iter().map(|s| (*s).to_string()).collect(),
        module: None,
        path: None,
        mutation_kind: None,
    };

    // 1. Duplicate lapse_id: first has 2 guards + larger symbol "zeta_sym"; second has 1 guard
    //    + smaller symbol "alpha_sym". Mutant `!=` overwrites with 1-guard "alpha_sym"
    //    (kills 895638ea).
    let overlay_dup = build_lapse_overlay(
        &[
            rec("dup-p35", "zeta_sym", "foil-2", &["g1", "g2"]),
            rec("dup-p35", "alpha_sym", "foil-1", &["g1"]),
        ],
        None,
        16,
    );
    assert_eq!(overlay_dup.pockets.len(), 1);
    assert_eq!(
        overlay_dup.pockets[0].target_symbol, "zeta_sym",
        "fewer guards with smaller symbol must NOT overwrite more guards (kills 895638ea)"
    );
    assert_eq!(overlay_dup.pockets[0].missed_by.len(), 2);

    // Equal guard count: smaller symbol "alpha_sym" must replace "zeta_sym" (also kills 895638ea).
    let overlay_tie = build_lapse_overlay(
        &[
            rec("tie-p35", "zeta_sym", "foil-2", &["g1"]),
            rec("tie-p35", "alpha_sym", "foil-1", &["g2"]),
        ],
        None,
        16,
    );
    assert_eq!(overlay_tie.pockets.len(), 1);
    assert_eq!(
        overlay_tie.pockets[0].target_symbol, "alpha_sym",
        "equal guard count must tie-break to lexicographically smaller target_symbol (kills 895638ea)"
    );

    // 2. Exact cap boundary: unique_count == cap_limit (2 == 2) must NOT set capped = true;
    //    mutant `>=` sets capped = true (kills cc4f0eef).
    let overlay_exact = build_lapse_overlay(
        &[
            rec("cap-1", "s1", "f1", &["g1"]),
            rec("cap-2", "s2", "f2", &["g1"]),
        ],
        None,
        2,
    );
    assert_eq!(overlay_exact.pockets.len(), 2);
    assert!(
        !overlay_exact.capped,
        "unique_count == cap_limit must have capped=false (kills cc4f0eef)"
    );
}

#[test]
fn whet_phase35_kills_petition_and_voronoi_mutants_and_covers_equiv() {
    // Kills / covers Tycho Phase 35 petition.rs and voronoi.rs mutants:
    // - foil-scry-4f8efabf (petition.rs:265 `self.needs_unverified_badge() && !struck.contains(UNVERIFIED_BADGE)` -> `||`)
    // - foil-scry-82d28e75 (petition.rs:391 `raw.is_empty() || raw.chars().any(char::is_whitespace)` -> `&&`,
    //   provably equivalent: empty string fails len >= 16 and any whitespace char fails is_ascii_hexdigit
    //   or contains(':') after sha256:/blake3: prefix stripping)
    // - foil-scry-a667ba2c (voronoi.rs:49 `if rx == 1 {` -> `if rx != 1 {`)
    use scry_core::petition::{
        is_valid_crypto_digest, AdvisoryBullet, EpistemicStatus, UNVERIFIED_BADGE,
    };
    use scry_core::voronoi::hilbert_uv;

    // 1. petition.rs: grounded hearsay bullet (needs_unverified_badge() == false,
    //    !struck.contains(UNVERIFIED_BADGE) == true) must NOT get [unverified] prepended
    //    (kills 4f8efabf).
    let grounded_hearsay = AdvisoryBullet {
        text: "grounded claim".into(),
        grounded: true,
        unverified_quotes: vec![],
        tallies: vec![],
        epistemic: EpistemicStatus::Hearsay,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    let label = grounded_hearsay.rendered_label();
    assert!(
        !label.contains(UNVERIFIED_BADGE),
        "grounded hearsay bullet must not receive [unverified] badge (kills 4f8efabf); got {label}"
    );
    assert_eq!(label, "[hearsay] ~~grounded claim~~");

    // Ungrounded hearsay bullet whose text already contains [unverified] must not duplicate it
    // (also kills 4f8efabf).
    let already_tagged = AdvisoryBullet {
        text: format!("{UNVERIFIED_BADGE} claim"),
        grounded: false,
        unverified_quotes: vec![],
        tallies: vec![],
        epistemic: EpistemicStatus::Hearsay,
        hearsay_downgraded: false,
        rejected_tally_reasons: vec![],
    };
    assert_eq!(
        already_tagged.rendered_label().matches(UNVERIFIED_BADGE).count(),
        1,
        "already-tagged hearsay bullet must not duplicate [unverified] (kills 4f8efabf)"
    );

    // 2. petition.rs: boundary coverage for provably equivalent mutant 82d28e75.
    assert!(!is_valid_crypto_digest(""));
    assert!(!is_valid_crypto_digest("sha256:0123456789abcdef "));
    assert!(!is_valid_crypto_digest(" 0123456789abcdef"));
    assert!(is_valid_crypto_digest("sha256:0123456789abcdef"));

    // 3. voronoi.rs: hilbert_uv(0.0) has rx == 0 at every level; mutant `if rx != 1` reflects
    //    (x, y) on every s >= 2 level, moving hilbert_uv(0.0) far from (0.5/256, 0.5/256)
    //    (kills a667ba2c).
    let [hx0, hy0] = hilbert_uv(0.0);
    assert!(
        (hx0 - 0.5 / 256.0).abs() < 1e-12 && (hy0 - 0.5 / 256.0).abs() < 1e-12,
        "hilbert_uv(0.0) must be (0.5/256, 0.5/256) (kills a667ba2c); got ({hx0}, {hy0})"
    );
}

#[test]
fn whet_phase36_kills_taint_mutants() {
    // Kills Tycho Phase 36 taint.rs mutants:
    // - foil-scry-6e07cb76 (taint.rs:164 `p_key == ex_key && p.rule < existing.rule` -> `||`)
    // - foil-scry-b31b18cf (taint.rs:217 `i as f32 / (hop_count - 1) as f32` -> `(hop_count - 0)`)
    use scry_core::taint::{project_taint_ribbons, TaintHop, TaintPath, TaintStageKind};
    use scry_core::voronoi::{path_uid, VoronoiCell};
    use scry_core::RepoAtlas;

    let hop = |module: &str, stage: TaintStageKind| TaintHop {
        stage,
        module: module.into(),
        symbol: "sym".into(),
        file: None,
    };

    let atlas = RepoAtlas {
        name: "repo".into(),
        path: "repo".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        voronoi_cells: vec![
            VoronoiCell {
                uid: path_uid("mod_src"),
                polygon: vec![[0.0, 0.0], [10.0, 0.0], [10.0, 10.0], [0.0, 10.0]],
                centroid: [5.0, 5.0],
                area: 100.0,
            },
            VoronoiCell {
                uid: path_uid("mod_sink"),
                polygon: vec![[20.0, 0.0], [30.0, 0.0], [30.0, 10.0], [20.0, 10.0]],
                centroid: [25.0, 5.0],
                area: 100.0,
            },
        ],
        file_co_changes: Vec::new(),
        file_symbols: Default::default(),
        refused_files: Vec::new(),
    };

    // 1. Duplicate path.id: lower p_key with smaller rule must NOT overwrite higher ex_key,
    //    and equal p_key with larger rule must NOT overwrite smaller existing.rule (kills 6e07cb76).
    let high_z = TaintPath {
        id: "dup-p36".into(),
        rule: "z_rule".into(),
        hops: vec![
            hop("mod_src", TaintStageKind::Source),
            hop("mod_sink", TaintStageKind::Sink),
        ],
        guarded: false,
        severity: "critical".into(),
    };
    let low_a = TaintPath {
        id: "dup-p36".into(),
        rule: "a_rule".into(),
        hops: vec![hop("mod_src", TaintStageKind::Source)],
        guarded: true,
        severity: "low".into(),
    };
    let res1 = project_taint_ribbons(&atlas, &[high_z, low_a], 8);
    assert_eq!(res1.ribbons.len(), 1);
    assert_eq!(
        res1.ribbons[0].rule, "z_rule",
        "lower p_key with smaller rule must not overwrite higher ex_key (kills 6e07cb76)"
    );
    assert!(!res1.ribbons[0].guarded);

    let eq_a = TaintPath {
        id: "dup-eq-p36".into(),
        rule: "a_rule".into(),
        hops: vec![hop("mod_src", TaintStageKind::Source)],
        guarded: false,
        severity: "high".into(),
    };
    let eq_z = TaintPath {
        id: "dup-eq-p36".into(),
        rule: "z_rule".into(),
        hops: vec![hop("mod_src", TaintStageKind::Source)],
        guarded: false,
        severity: "high".into(),
    };
    let res2 = project_taint_ribbons(&atlas, &[eq_a, eq_z], 8);
    assert_eq!(res2.ribbons.len(), 1);
    assert_eq!(
        res2.ribbons[0].rule, "a_rule",
        "equal p_key with larger rule must not overwrite smaller existing.rule (kills 6e07cb76)"
    );

    // 2. 2-hop mapped path: hop 0 has t=0.0 (arc_lift=42.0) and hop 1 has t=1/(2-1)=1.0
    //    (arc_lift=42.0), so both endpoints share the same Y elevation.
    //    Mutant `hop_count - 0` gives hop 1 t=0.5 (arc_lift=137.0, +95.0 higher) (kills b31b18cf).
    let two_hop = TaintPath {
        id: "two-hop-p36".into(),
        rule: "r-two".into(),
        hops: vec![
            hop("mod_src", TaintStageKind::Source),
            hop("mod_sink", TaintStageKind::Sink),
        ],
        guarded: false,
        severity: "high".into(),
    };
    let res3 = project_taint_ribbons(&atlas, &[two_hop], 8);
    assert_eq!(res3.ribbons.len(), 1);
    let pts = &res3.ribbons[0].points_3d;
    assert_eq!(pts.len(), 2);
    assert!(
        (pts[1][1] - pts[0][1]).abs() < 1e-3,
        "2-hop ribbon endpoints must sit at equal base arc elevation (t=0 and t=1); got y0={}, y1={} (kills b31b18cf)",
        pts[0][1],
        pts[1][1]
    );
}

#[test]
fn whet_phase36_kills_siege_mutants() {
    // Kills Tycho Phase 36 siege.rs mutants:
    // - foil-scry-537cee5d (siege.rs:283 `let is_last = turn + 1 == turns;` -> `turn + 0 == turns`)
    // - foil-scry-d11803ef (siege.rs:318 `if turns >= 2 {` -> `if turns > 2 {`)
    use scry_core::{generate_siege_active, LinkStyle, SiegeConfig};

    let cfg = SiegeConfig {
        mender_helix_turns: 2,
        ..Default::default()
    };
    let siege = generate_siege_active(&cfg);

    // 1. Last turn (T2 of 2) must emit `prover_ok = true`; mutant `turn + 0 == turns` is never
    //    true for turn in 0..turns (kills 537cee5d).
    assert!(
        siege
            .nodes
            .iter()
            .any(|n| n.title == "mender T2 · prover_ok = true"),
        "final turn T2 must emit prover_ok = true (kills 537cee5d)"
    );

    // 2. Exact boundary turns == 2 must still close the retry return link from T1 fail to T1 start;
    //    mutant `turns > 2` omits this link (kills d11803ef).
    let first_t = siege
        .nodes
        .iter()
        .find(|n| n.title == "mender T1 · propose O_NOFOLLOW patch")
        .expect("T1 start node must exist")
        .id;
    let prev_end = siege
        .nodes
        .iter()
        .find(|n| n.title == "mender T1 · revert & tweak")
        .expect("T1 fail node must exist")
        .id;
    assert!(
        siege
            .links
            .iter()
            .any(|l| l.from == prev_end && l.to == first_t && l.style == LinkStyle::Supports),
        "turns == 2 must emit retry return link prev_end({prev_end}) -> first_t({first_t}) (kills d11803ef)"
    );
}

#[test]
fn whet_phase36_kills_raft_mutants() {
    // Kills Tycho Phase 36 raft.rs mutants:
    // - foil-scry-fa07e0ea (raft.rs:396 `quorum_candidates[(rot + 1) % 3]` -> `(rot + 0) % 3`)
    // - foil-scry-084833cd (raft.rs:426 `if first != last {` -> `if first == last {`)
    use scry_core::{generate_raft_ensemble, LinkStyle};

    let ensemble = generate_raft_ensemble();

    // 1. Vortex #0 (i = 0, rot = 0): c0_op=1 (node-2), c1_op=2 (node-3), c2_op=3 (node-4).
    //    Mutant `(rot + 0) % 3` sets c1_op=1 (node-2), emitting `node-2 · blocks node-2`
    //    instead of `node-2 · blocks node-3` (kills fa07e0ea).
    let v0 = ensemble
        .iter()
        .find(|s| s.theorem == "raft · split-vote vortex #0")
        .expect("vortex #0 must exist");
    assert!(
        v0.nodes.iter().any(|n| n.title == "node-2 · blocks node-3"),
        "vortex #0 must have node-2 blocking node-3 (kills fa07e0ea)"
    );
    assert!(
        v0.nodes.iter().any(|n| n.title == "node-3 · blocks node-4"),
        "vortex #0 must have node-3 blocking node-4 (kills fa07e0ea)"
    );

    // 2. Vortex #0 has helix_turns == 1 (first == last == 1): must NOT emit self-loop 1 -> 1.
    //    Vortex #1 has helix_turns == 2 (first == 1, last == 2): MUST emit Supports link 2 -> 1
    //    (kills 084833cd).
    assert!(
        !v0.links.iter().any(|l| l.from == l.to),
        "1-turn vortex #0 must not emit a self-loop link (kills 084833cd)"
    );
    let v1 = ensemble
        .iter()
        .find(|s| s.theorem == "raft · split-vote vortex #1")
        .expect("vortex #1 must exist");
    assert!(
        v1.links
            .iter()
            .any(|l| l.from == 2 && l.to == 1 && l.style == LinkStyle::Supports),
        "2-turn vortex #1 must emit Supports retry link 2 -> 1 (kills 084833cd)"
    );
}

#[test]
fn whet_phase36_kills_flight_recorder_mutants() {
    // Kills Tycho Phase 36 flight_recorder.rs mutants:
    // - foil-scry-40052af8 (flight_recorder.rs:128 `a.count == 1` -> `a.count != 1`)
    // - foil-scry-ec0f7dd6 (flight_recorder.rs:145 `ov.cur_streak + 1` -> `ov.cur_streak + 0`)
    use scry_core::flight_recorder::{
        compute_revisit_orbital_rings, QueryFrontierEvent, MAX_TRACKED_SYMBOLS,
    };

    let ev = |step: usize, sym: String| QueryFrontierEvent {
        step,
        symbol_id: sym,
        action: "query".into(),
        status: "ok".into(),
    };

    // 1. Hot symbol inserted first (front of single_visit_queue with count == 10), followed by
    //    MAX_TRACKED_SYMBOLS - 1 cold 1-visit symbols and 1 new symbol.
    //    Original (`a.count == 1`): skips sym_hot and evicts a cold 1-visit symbol.
    //    Mutant (`a.count != 1`): immediately evicts sym_hot (kills 40052af8).
    let mut events_cold = Vec::with_capacity(MAX_TRACKED_SYMBOLS + 10);
    let mut step = 1usize;
    for _ in 0..10 {
        events_cold.push(ev(step, "sym_hot_keep".into()));
        step += 1;
    }
    for i in 1..MAX_TRACKED_SYMBOLS {
        events_cold.push(ev(step, format!("cold_{i:04}")));
        step += 1;
    }
    events_cold.push(ev(step, "trigger_evict".into()));

    let rep_cold = compute_revisit_orbital_rings(&events_cold, 8);
    assert!(
        rep_cold
            .rings
            .iter()
            .any(|r| r.symbol_id == "sym_hot_keep" && r.revisit_count == 10),
        "hot symbol with count==10 must not be evicted as cold 1-visit symbol (kills 40052af8)"
    );

    // 2. Fill accs with MAX_TRACKED_SYMBOLS symbols each visited twice non-consecutively
    //    (all rank (2, 1), no 1-visit cold eviction possible), then emit `ov_hot_streak`
    //    twice consecutively so it enters overflow_accs with (2, 2) > (2, 1) and promotes.
    //    Mutant `ov.cur_streak + 0` keeps rank at (2, 1) and never promotes (kills ec0f7dd6).
    let mut events_ov = Vec::with_capacity(MAX_TRACKED_SYMBOLS * 2 + 2);
    step = 1;
    for _pass in 0..2 {
        for i in 0..MAX_TRACKED_SYMBOLS {
            events_ov.push(ev(step, format!("base_{i:04}")));
            step += 1;
        }
    }
    events_ov.push(ev(step, "ov_hot_streak".into()));
    step += 1;
    events_ov.push(ev(step, "ov_hot_streak".into()));

    let rep_ov = compute_revisit_orbital_rings(&events_ov, 8);
    assert!(
        rep_ov
            .rings
            .iter()
            .any(|r| r.symbol_id == "ov_hot_streak" && r.max_streak == 2),
        "consecutive overflow heavy-hitter must increment cur_streak to 2 and promote over (2,1) (kills ec0f7dd6)"
    );
}

#[test]
fn whet_phase36_kills_poison_pill_mutants() {
    // Kills Tycho Phase 36 poison_pill.rs mutants:
    // - foil-scry-e3d7ca8d (poison_pill.rs:139 `id < self.node_names.len() && !matches.contains(&id)` -> `||`)
    // - foil-scry-a8e01ea5 (poison_pill.rs:145 `name.rsplit('/').next() == Some(query)` -> `!=`)
    use scry_core::IndexedDependencyGraph;

    let mut g = IndexedDependencyGraph::from_edges(
        vec!["crates/alpha".into(), "crates/beta".into()],
        &[],
        &[],
    );

    // 1. Duplicate valid id in package_aliases must deduplicate and resolve to Ok(0);
    //    out-of-bounds id must be ignored and return Err. Mutant `||` fails both (kills e3d7ca8d).
    g.package_aliases.insert("dup_alias".into(), vec![0, 0]);
    assert_eq!(
        g.resolve_node_id("dup_alias"),
        Ok(0),
        "duplicate valid alias id must deduplicate to Ok(0) (kills e3d7ca8d)"
    );
    g.package_aliases.insert("oob_alias".into(), vec![99]);
    assert!(
        g.resolve_node_id("oob_alias").is_err(),
        "out-of-bounds alias id must not be accepted via || (kills e3d7ca8d)"
    );

    // 2. Basename lookup `alpha` must resolve to node 0 (`crates/alpha`), not node 1 (`crates/beta`);
    //    mutant `!=` skips `crates/alpha` and matches `crates/beta` (kills a8e01ea5).
    assert_eq!(
        g.resolve_node_id("alpha"),
        Ok(0),
        "basename query `alpha` must resolve to crates/alpha (id 0) (kills a8e01ea5)"
    );
}

#[test]
fn whet_phase36_kills_persistence_mutant_and_covers_equiv() {
    // Kills / covers Tycho Phase 36 persistence.rs mutants:
    // - foil-scry-22e6ed9b (persistence.rs:96 `while i < a.len() && j < b.len() {` -> `i <= a.len()`)
    // - foil-scry-de05d000 (persistence.rs:108 `if union <= 0.0 {` -> `if union < 0.0 {`,
    //   provably equivalent: empty slices return 1.0 at line 92, and inter <= min(a.len(), b.len()),
    //   so union = (a.len() + b.len() - inter) as f32 >= max(a.len(), b.len()) >= 1.0 > 0.0 always)
    use scry_core::{compute_beta1_persistence, Node, NodeKind, ProofStrand};

    let make_node = |id: usize, title: &str| Node {
        id,
        step_num: id as u64 + 1,
        kind: NodeKind::Auto,
        title: title.into(),
        tactic: String::new(),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    };

    // 1. Node 0 has 1 token [0] ("alpha") and node 2 has 2 tokens [0, 2] ("alpha beta").
    //    In jaccard_dist_sorted(&[0], &[0, 2]), i reaches a.len() == 1 while j == 1 < b.len() == 2;
    //    mutant `i <= a.len()` panics with index-out-of-bounds on a[1] (kills 22e6ed9b).
    let strand = ProofStrand {
        theorem: "p36".into(),
        statement: "p36".into(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            make_node(0, "alpha"),
            make_node(1, "middle"),
            make_node(2, "alpha beta"),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: true,
    };
    let _ = compute_beta1_persistence(&strand);

    // 2. Boundary coverage for provably equivalent mutant de05d000 (empty token set vs non-empty).
    let empty_strand = ProofStrand {
        theorem: "p36-empty".into(),
        statement: "p36-empty".into(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![make_node(0, ""), make_node(1, ""), make_node(2, "alpha")],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: true,
    };
    assert!(compute_beta1_persistence(&empty_strand).is_empty());
}

#[test]
fn whet_phase36_kills_boundary_mutants() {
    // Kills Tycho Phase 36 boundary.rs mutants:
    // - foil-scry-96bc252d (boundary.rs:90 `d1 > 0.0 && d2 < 0.0` -> `d1 > 0.0 || d2 < 0.0`)
    // - foil-scry-9e32679c (boundary.rs:91 `d3 > 0.0 && d4 < 0.0` -> `d3 > 0.0 && d4 <= 0.0`)
    use scry_core::boundary::segments_intersect;

    // 1. Disjoint segments where d1=+2 > 0, d2=+4 > 0, d3=+1 > 0, d4=-1 < 0:
    //    mutant `d1 > 0.0 || d2 < 0.0` falsely returns true (kills 96bc252d).
    assert!(
        !segments_intersect([0.0, 0.0], [2.0, 0.0], [1.0, 1.0], [1.0, 2.0]),
        "non-intersecting segments with d1>0, d2>0 must return false (kills 96bc252d)"
    );

    // 2. T-junction where b1=(1,1) lies on (1,0)-(1,2): d1=-1 < 0, d2=+1 > 0, d3=+2 > 0, d4=0.0:
    //    mutant `d4 <= 0.0` falsely returns true (kills 9e32679c).
    assert!(
        !segments_intersect([0.0, 1.0], [1.0, 1.0], [1.0, 0.0], [1.0, 2.0]),
        "T-junction with d3>0, d4==0 must not count as strict crossing (kills 9e32679c)"
    );
}

#[test]
fn whet_phase36_kills_cloister_mutants() {
    // Kills Tycho Phase 36 cloister.rs mutants:
    // - foil-scry-b9ac3bef (cloister.rs:460 `if norm_path == norm_pat {` -> `!=`)
    // - foil-scry-60a8d857 (cloister.rs:477 `vec![vec![false; n + 1]; m + 1]` -> `n + 0`)
    use scry_core::cloister::path_matches_cloister_pattern;

    // 1. Non-glob exact match and non-match (kills b9ac3bef).
    assert!(
        path_matches_cloister_pattern("crates/alpha/src/lib.rs", "crates/alpha/src/lib.rs"),
        "exact non-glob path must match itself (kills b9ac3bef)"
    );
    assert!(
        !path_matches_cloister_pattern("crates/alpha/src/lib.rs", "crates/beta/src/lib.rs"),
        "distinct non-glob paths must not match (kills b9ac3bef)"
    );

    // 2. Glob match traverses j=1..=n and returns dp[m][n]; mutant `n + 0` panics OOB (kills 60a8d857).
    assert!(
        path_matches_cloister_pattern("crates/alpha/src/lib.rs", "crates/*/src/lib.rs"),
        "glob pattern must match across segment wildcard without DP OOB (kills 60a8d857)"
    );
}

#[test]
fn whet_phase36_covers_lapse_equiv_mutants() {
    // Covers Tycho Phase 36 provably equivalent lapse.rs mutants:
    // - foil-scry-12637276 (lapse.rs:490 `|| width <= 0.0` -> `|| width < 0.0`)
    // - foil-scry-fd252e16 (lapse.rs:491 `|| height <= 0.0` -> `|| height < 0.0`)
    // Both are provably equivalent because `project_polyline_clipped` (space.rs:132-133)
    // independently checks `w <= 0.0 || h <= 0.0` and returns `(Vec::new(), 0.0)`, causing
    // `append_lapses_to_scene` to skip every pocket without mutating `scene`.
    use scry_core::lapse::{append_lapses_to_scene, build_lapse_overlay, LapseRecord};
    use scry_core::{Camera, Scene};

    let overlay = build_lapse_overlay(
        &[LapseRecord {
            lapse_id: "lapse-p36".into(),
            foil_id: "foil-p36".into(),
            target_symbol: "sym_p36".into(),
            aspect_digest: "sha256:0123456789abcdef".into(),
            missed_by: vec!["guard_a".into()],
            module: None,
            path: None,
            mutation_kind: None,
        }],
        None,
        8,
    );
    assert_eq!(overlay.pockets.len(), 1);
    let cam = Camera::default();

    let mut scene_w0 = Scene::default();
    append_lapses_to_scene(&mut scene_w0, &overlay, &cam, 0.0, 600.0);
    assert!(scene_w0.items.is_empty(), "width == 0.0 must emit no items");

    let mut scene_h0 = Scene::default();
    append_lapses_to_scene(&mut scene_h0, &overlay, &cam, 800.0, 0.0);
    assert!(scene_h0.items.is_empty(), "height == 0.0 must emit no items");
}

#[test]
fn whet_phase36_kills_petition_and_voronoi_mutants() {
    // Kills Tycho Phase 36 petition.rs and voronoi.rs mutants:
    // - foil-scry-5dfefd5d (petition.rs:403 `hex_part.len() >= 16` -> `> 16`)
    // - foil-scry-ebd1842a (petition.rs:417 `c.is_ascii_alphanumeric() || matches!(...)` -> `&&`)
    // - foil-scry-868c8b10 (voronoi.rs:50 `x = s - 1 - x;` -> `x = s - 0 - x;`)
    use scry_core::petition::{is_valid_crypto_digest, validate_tally_value};
    use scry_core::voronoi::hilbert_uv;

    // 1. Exact 16-hex-char digest must be accepted; mutant `> 16` rejects it (kills 5dfefd5d).
    assert!(
        is_valid_crypto_digest("sha256:0123456789abcdef"),
        "exact 16-hex-char digest must be valid (kills 5dfefd5d)"
    );
    assert!(!is_valid_crypto_digest("sha256:0123456789abcde"));

    // 2. Allowlisted inquest tool receipt with safe path argument `crates/alpha` must pass
    //    `is_safe_inquest_arg_value`; mutant `&&` rejects every non-empty char (kills ebd1842a).
    let tally = serde_json::json!({
        "tally_id": "t-p36-inquest",
        "kind": "tool_receipt",
        "subject": "crates/alpha",
        "digest": "sha256:0123456789abcdef",
        "tool": "scry pierce --source crates/alpha"
    });
    assert!(
        validate_tally_value(&tally).is_ok(),
        "valid tool_receipt with safe inquest arg must pass (kills ebd1842a): {:?}",
        validate_tally_value(&tally)
    );

    // 3. hilbert_uv(3.5 / 65536.0) hits d=3 -> s=1, rx=1, ry=0:
    //    Original: x = 1 - 1 - 0 = 0 -> final (0.5/256, 1.5/256).
    //    Mutant `x = s - 0 - x`: x = 1 -> final (1.5/256, 1.5/256) (kills 868c8b10).
    let [hx, hy] = hilbert_uv(3.5 / 65536.0);
    assert!(
        (hx - 0.5 / 256.0).abs() < 1e-12 && (hy - 1.5 / 256.0).abs() < 1e-12,
        "hilbert_uv(3.5/65536) must be (0.5/256, 1.5/256) (kills 868c8b10); got ({hx}, {hy})"
    );
}

#[test]
fn whet_phase36_kills_federated_and_actuarial_mutants() {
    // Kills Tycho Phase 36 federated.rs and actuarial.rs mutants:
    // - foil-scry-58ac40c2 (federated.rs:180 `if locks.len() > MAX_FEDERATED_LOCKS {` -> `>=`)
    // - foil-scry-bb13d2fc (actuarial.rs:246 `inferred_overconfident || explicit_overconfident` -> `&&`)
    use scry_core::actuarial::parse_actuarial_json;
    use scry_core::federated::{FederatedAtlas, NyxAgentLock, MAX_FEDERATED_LOCKS};
    use scry_core::RepoAtlas;

    // 1. Exact MAX_FEDERATED_LOCKS (256) valid locks must be accepted; mutant `>=` rejects it
    //    (kills 58ac40c2).
    let mut fed = FederatedAtlas::new();
    fed.add_repo(
        "org/p36",
        RepoAtlas {
            name: "p36".into(),
            path: "p36".into(),
            frames: Vec::new(),
            static_deps: Vec::new(),
            voronoi_cells: Vec::new(),
            refused_files: Vec::new(),
            file_co_changes: Vec::new(),
            file_symbols: Default::default(),
        },
    )
    .expect("register repo");
    let exact_locks: Vec<NyxAgentLock> = (0..MAX_FEDERATED_LOCKS)
        .map(|i| NyxAgentLock {
            lock_id: format!("lk-p36-{i}"),
            agent_id: "agent-0".into(),
            repo_key: "org/p36".into(),
            scope_paths: vec!["src/lib.rs".into()],
            expires_at: None,
        })
        .collect();
    let cols = fed
        .detect_lock_collisions_at(&exact_locks, 1_000)
        .expect("exact MAX_FEDERATED_LOCKS must be accepted (kills 58ac40c2)");
    assert!(cols.is_empty());

    // 2. actuarial.rs: bin 0 is mathematically overconfident (inferred=true, explicit=false);
    //    bin 1 is well-calibrated but explicitly marked overconfident (inferred=false, explicit=true).
    //    Both must resolve to `overconfident == true`; mutant `&&` sets both to false (kills bb13d2fc).
    let act_json = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 10,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always",
        "reliability_bins": [
            {
                "wager_low": 0.8,
                "wager_high": 0.9,
                "empirical_truth_rate": 0.5,
                "count": 10,
                "overconfident": false
            },
            {
                "wager_low": 0.4,
                "wager_high": 0.5,
                "empirical_truth_rate": 0.5,
                "count": 10,
                "overconfident": true
            }
        ]
    })
    .to_string();
    let snap = parse_actuarial_json(&act_json).expect("valid actuarial json");
    assert_eq!(snap.reliability_bins.len(), 2);
    assert!(
        snap.reliability_bins[0].overconfident && snap.reliability_bins[1].overconfident,
        "both inferred-only and explicit-only overconfident bins must be flagged true (kills bb13d2fc)"
    );
}

#[test]
fn whet_phase37_kills_taint_mutants() {
    // Kills Tycho Phase 37 taint.rs mutants:
    // - foil-scry-1cc18656 (taint.rs:164 `if p_key > ex_key || (p_key == ex_key && p.rule < existing.rule) {` -> `&&`)
    // - foil-scry-d7faa7ba (taint.rs:261 `|| w <= 0.0` -> `|| w < 0.0`)
    use scry_core::taint::{
        append_taint_ribbons_to_scene, project_taint_ribbons, TaintHop, TaintPath, TaintStageKind,
    };
    use scry_core::{Camera, RepoAtlas, Scene};

    let atlas = RepoAtlas {
        name: "taint-p37".into(),
        path: "taint-p37".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
        file_co_changes: Vec::new(),
        file_symbols: Default::default(),
    };

    // 1. Duplicate path.id where the second entry has strictly higher risk (unguarded + critical
    //    vs guarded + low). On original, p_key > ex_key replaces existing; on mutant `&&`,
    //    `p_key > ex_key && p_key == ex_key` is always false so existing is never replaced
    //    (kills 1cc18656).
    let low_guarded = TaintPath {
        id: "dup-p37".into(),
        rule: "z-rule".into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "src/a.rs".into(),
                symbol: "in".into(),
                file: Some("src/a.rs".into()),
            },
            TaintHop {
                stage: TaintStageKind::Guard,
                module: "src/g.rs".into(),
                symbol: "check".into(),
                file: Some("src/g.rs".into()),
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "src/b.rs".into(),
                symbol: "out".into(),
                file: Some("src/b.rs".into()),
            },
        ],
        guarded: true,
        severity: "low".into(),
    };
    let high_unguarded = TaintPath {
        id: "dup-p37".into(),
        rule: "a-rule".into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "src/a.rs".into(),
                symbol: "in".into(),
                file: Some("src/a.rs".into()),
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "src/b.rs".into(),
                symbol: "out".into(),
                file: Some("src/b.rs".into()),
            },
        ],
        guarded: false,
        severity: "critical".into(),
    };
    let overlay = project_taint_ribbons(&atlas, &[low_guarded, high_unguarded], 16);
    assert_eq!(overlay.ribbons.len(), 1);
    assert_eq!(
        overlay.unguarded_count, 1,
        "higher-risk duplicate taint path must replace earlier guarded entry (kills 1cc18656)"
    );
    assert!(!overlay.ribbons[0].guarded);
    assert_eq!(overlay.ribbons[0].severity, "critical");

    // 2. append_taint_ribbons_to_scene with w == 0.0 and h == 600.0 must return early with an
    //    empty scene; mutant `w < 0.0` falls through to visible_dots projection (where `project`
    //    returns finite fallback [0.0, 300.0, depth=0.0]) and emits Dot/Text drawings into scene
    //    (kills d7faa7ba).
    let mut overlay = overlay;
    overlay.ribbons[0].points_3d = vec![[0.0, 0.0, 0.0], [50.0, 0.0, 0.0]];
    let mut scene = Scene::default();
    let cam = Camera::default();
    append_taint_ribbons_to_scene(&overlay, &mut scene, &cam, 0.0, 600.0);
    assert!(
        scene.items.is_empty(),
        "viewport width == 0.0 must emit zero taint items (kills d7faa7ba); got {}",
        scene.items.len()
    );
}

#[test]
fn whet_phase37_kills_siege_and_raft_mutants() {
    // Kills Tycho Phase 37 siege.rs and raft.rs mutants:
    // - foil-scry-6ab13548 (siege.rs:502 `step_num: qed_id as u64 + 1,` -> `+ 0`)
    // - foil-scry-783b0c48 (siege.rs:530 `step_num: id as u64 + 1,` -> `+ 0`)
    // - foil-scry-272e6337 (raft.rs:499 `let isolated_op = if i % 2 == 0 { 4 } else { 3 };` -> `!= 0`)
    // - foil-scry-acf7dd44 (raft.rs:518 `let probe_term = start_term + p + 1;` -> `+ 0`)
    use scry_core::raft::generate_raft_ensemble;
    use scry_core::siege::{generate_siege_baseline, generate_siege_ensemble, SiegeConfig};
    use scry_core::NodeKind;

    // 1. siege baseline Qed node must have 1-based step_num == id + 1 (kills 6ab13548).
    let cfg = SiegeConfig::default();
    let baseline = generate_siege_baseline(&cfg);
    let qed = baseline.nodes.last().expect("baseline must have Qed node");
    assert_eq!(qed.kind, NodeKind::Qed);
    assert_eq!(
        qed.step_num,
        qed.id as u64 + 1,
        "siege baseline Qed step_num must be id + 1 (kills 6ab13548)"
    );

    // 2. siege ensemble nodes must have 1-based step_num == id + 1 (kills 783b0c48).
    let ensemble = generate_siege_ensemble(&cfg);
    assert!(!ensemble.is_empty());
    for nd in &ensemble[0].nodes {
        assert_eq!(
            nd.step_num,
            nd.id as u64 + 1,
            "siege ensemble node step_num must be id + 1 (kills 783b0c48)"
        );
    }

    // 3 & 4. raft minority partition #0 (i=0, start_term=3) must isolate node-5 (isolated_op=4)
    //        and probe T4 (start_term + 0 + 1) (kills 272e6337 and acf7dd44).
    let raft_runs = generate_raft_ensemble();
    let part0 = raft_runs
        .iter()
        .find(|r| r.theorem == "raft · minority partition #0")
        .expect("minority partition #0 must exist");
    assert!(
        part0.statement.contains("node-5") && part0.nodes[1].title.contains("node-5"),
        "minority partition #0 must isolate node-5 (kills 272e6337); got `{}` / `{}`",
        part0.statement,
        part0.nodes[1].title
    );
    assert!(
        part0.nodes[2].title.contains("T4 RequestVote dropped"),
        "minority partition #0 first probe must be T4 (kills acf7dd44); got `{}`",
        part0.nodes[2].title
    );
}

#[test]
fn whet_phase37_kills_federated_and_actuarial_mutants() {
    // Kills Tycho Phase 37 federated.rs and actuarial.rs mutants:
    // - foil-scry-3c87975a (federated.rs:212 `if lk.scope_paths.len() > MAX_LOCK_SCOPES {` -> `>=`)
    // - foil-scry-a62118e5 (actuarial.rs:267 `(prev.wager_low - curr.wager_low).abs() <= BIN_EPS` -> `<`)
    use scry_core::actuarial::parse_actuarial_json;
    use scry_core::federated::{FederatedAtlas, NyxAgentLock, MAX_LOCK_SCOPES};
    use scry_core::RepoAtlas;

    // 1. Exact MAX_LOCK_SCOPES (128) scope paths on a lock must be accepted; mutant `>=`
    //    rejects it (kills 3c87975a).
    let mut fed = FederatedAtlas::new();
    fed.add_repo(
        "org/p37",
        RepoAtlas {
            name: "p37".into(),
            path: "p37".into(),
            frames: Vec::new(),
            static_deps: Vec::new(),
            voronoi_cells: Vec::new(),
            refused_files: Vec::new(),
            file_co_changes: Vec::new(),
            file_symbols: Default::default(),
        },
    )
    .expect("register repo");
    let exact_scopes: Vec<String> = (0..MAX_LOCK_SCOPES)
        .map(|i| format!("src/mod_{i}.rs"))
        .collect();
    let lock = NyxAgentLock {
        lock_id: "lk-p37-scopes".into(),
        agent_id: "agent-0".into(),
        repo_key: "org/p37".into(),
        scope_paths: exact_scopes,
        expires_at: None,
    };
    let cols = fed
        .detect_lock_collisions_at(&[lock], 1_000)
        .expect("exact MAX_LOCK_SCOPES must be accepted (kills 3c87975a)");
    assert!(cols.is_empty());

    // 2. Two reliability bins [0.0, 1e-12] and [1e-12, 1e-12] have exact
    //    |prev.wager_low - curr.wager_low| == BIN_EPS (1e-12), |wager_high diff| == 0.0 <= BIN_EPS,
    //    and is_overlapping == false (1e-12 + 1e-12 < 1e-12 is false).
    //    Original `<= BIN_EPS` rejects as duplicate; mutant `< BIN_EPS` accepts (kills a62118e5).
    let act_json = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 10,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always",
        "reliability_bins": [
            {
                "wager_low": 0.0,
                "wager_high": 1e-12,
                "empirical_truth_rate": 0.5,
                "count": 5,
                "overconfident": false
            },
            {
                "wager_low": 1e-12,
                "wager_high": 1e-12,
                "empirical_truth_rate": 0.5,
                "count": 5,
                "overconfident": false
            }
        ]
    })
    .to_string();
    let err = parse_actuarial_json(&act_json)
        .expect_err("bins separated by exact BIN_EPS must be rejected as duplicate (kills a62118e5)");
    assert!(
        err.contains("duplicate") || err.contains("overlapping"),
        "unexpected error: {err}"
    );
}

#[test]
fn whet_phase37_kills_flight_recorder_and_covers_equiv() {
    // Kills / covers Tycho Phase 37 flight_recorder.rs mutants:
    // - foil-scry-2b4921b1 (flight_recorder.rs:156 `if overflow_accs.len() >= MAX_OVERFLOW_CANDIDATES {` -> `>`)
    // - foil-scry-9869696a (flight_recorder.rs:149 `if ov.cur_streak > ov.max_streak { ov.max_streak = ov.cur_streak; }` -> `>=`,
    //   provably equivalent: both fields are `usize`, so assigning `max_streak = cur_streak` when
    //   `cur_streak == max_streak` is a pure no-op with identical state)
    use scry_core::flight_recorder::{
        compute_revisit_orbital_rings, QueryFrontierEvent, MAX_TRACKED_SYMBOLS,
    };

    let mut events = Vec::with_capacity(MAX_TRACKED_SYMBOLS * 3 + 200);
    let mut step = 0usize;
    let mut push = |sym: String| {
        events.push(QueryFrontierEvent {
            step,
            symbol_id: sym,
            action: "query".into(),
            status: "ok".into(),
        });
        step += 1;
    };

    // Fill all MAX_TRACKED_SYMBOLS (4096) slots with count=3, max_streak=1 (interleaved).
    for _round in 0..3 {
        for i in 0..MAX_TRACKED_SYMBOLS {
            push(format!("base_{i:04}"));
        }
    }

    // Fill all 64 MAX_OVERFLOW_CANDIDATES slots with count=2, max_streak=1 (interleaved).
    // On round 1 of ov_00..ov_63, each gets count=2, cur_streak=1 == max_streak=1 (covers
    // provably equivalent mutant 9869696a at cur_streak == max_streak).
    // `ov_00` has the smallest key and earliest last_step among the 64 overflow candidates.
    for _round in 0..2 {
        for i in 0..64 {
            push(format!("ov_{i:02}"));
        }
    }

    // Insert 65th distinct overflow candidate `ov_64`:
    // - Original (`>= 64`): evicts weakest overflow candidate `ov_00` (count=2 -> evicted_revisits += 1).
    // - Mutant (`> 64`): skips eviction, keeping `ov_00` at count=2 in overflow_accs.
    push("ov_64".into());

    // Revisit `ov_00` twice more (non-consecutively via `ov_64`):
    // - Original: `ov_00` was evicted, so it restarts at count=1 then count=2 (rank (2,1) <= (3,1),
    //   NOT promoted into `accs`, does NOT appear in `report.rings`).
    // - Mutant: `ov_00` kept count=2, so it reaches count=4 (rank (4,1) > (3,1)) and IS promoted
    //   into `accs` as the top ring with revisit_count=4! (kills 2b4921b1).
    push("ov_00".into());
    push("ov_64".into());
    push("ov_00".into());

    let report = compute_revisit_orbital_rings(&events, 16);
    assert!(
        !report.rings.iter().any(|r| r.symbol_id == "ov_00"),
        "evicted 64th-capacity overflow candidate ov_00 must not retain prior count and promote (kills 2b4921b1)"
    );
}

#[test]
fn whet_phase37_kills_poison_pill_and_persistence_mutants() {
    // Kills Tycho Phase 37 poison_pill.rs and persistence.rs mutants:
    // - foil-scry-e92df7cc (poison_pill.rs:145 `name.rsplit('/').next() == Some(query) && !matches.contains(&id)` -> `||`)
    // - foil-scry-ce35a96d (poison_pill.rs:149 `if matches.len() == 1 {` -> `!= 1`)
    // - foil-scry-f2da9f47 (persistence.rs:96 `while i < a.len() && j < b.len() {` -> `||`)
    // - foil-scry-978f834e (persistence.rs:129 `if parent[root] != usize::MAX {` -> `==`)
    use scry_core::poison_pill::IndexedDependencyGraph;
    use scry_core::{compute_beta1_persistence, Node, NodeKind, ProofStrand};

    // 1 & 2. Basename lookup on 2-node graph ["crates/a/foo.rs", "crates/b/bar.rs"]:
    //        - Query "foo.rs" must uniquely resolve to Ok(0).
    //          * Mutant e92df7cc (`|| !matches.contains(&id)`) matches both nodes -> Err(ambiguous).
    //          * Mutant ce35a96d (`matches.len() != 1`) skips Ok(matches[0]) -> Err(unknown).
    let graph = IndexedDependencyGraph::from_edges(
        vec!["crates/a/foo.rs".into(), "crates/b/bar.rs".into()],
        &[(0, 1)],
        &[],
    );
    assert_eq!(
        graph.resolve_node_id("foo.rs"),
        Ok(0),
        "unique basename `foo.rs` must resolve to node 0 (kills e92df7cc and ce35a96d)"
    );
    assert!(
        graph.resolve_node_id("nonexistent.rs").is_err(),
        "unknown basename must return Err (kills ce35a96d)"
    );

    // 3 & 4. Persistence:
    //        - Nodes with unequal token counts ("alpha" vs "alpha beta") exercise
    //          jaccard_dist_sorted where i exhausts before j; mutant `||` panics OOB (kills f2da9f47).
    //        - Nodes 0 and 2 sharing identical tokens ("alpha beta gamma") create a state-return
    //          candidate (0, 2) with d=0.0 < 0.48, invoking RootedForest::from_adj +
    //          extract_tree_cycle; mutant `parent[root] == usize::MAX` leaves parent uninitialized
    //          and panics OOB (kills 978f834e).
    let make_node = |id: usize, title: &str| Node {
        id,
        step_num: id as u64 + 1,
        kind: NodeKind::Auto,
        title: title.into(),
        tactic: String::new(),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    };
    let strand = ProofStrand {
        theorem: "p37-persist".into(),
        statement: "p37-persist".into(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            make_node(0, "alpha beta gamma"),
            make_node(1, "middle"),
            make_node(2, "alpha beta gamma"),
            make_node(3, "alpha"),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: true,
    };
    let loops = compute_beta1_persistence(&strand);
    assert!(
        !loops.is_empty()
            && loops[0].vertices.len() == 3
            && loops[0].vertices.contains(&1)
            && loops[0].vertices.iter().all(|&v| v < strand.nodes.len()),
        "state-return cycle 0-1-2 must be extracted with valid node IDs via RootedForest (kills f2da9f47 and 978f834e); got {loops:?}"
    );
}

#[test]
fn whet_phase37_kills_cloister_and_lapse_mutants_and_covers_equiv() {
    // Kills / covers Tycho Phase 37 cloister.rs and lapse.rs mutants:
    // - foil-scry-10c62e8f (cloister.rs:480 `if pat[i - 1] == "**" {` -> `!= "**"`)
    // - foil-scry-80fc20a9 (cloister.rs:481 `dp[i][0] = dp[i - 1][0];` -> `dp[i - 0][0]`)
    // - foil-scry-510658c8 (lapse.rs:499 `if pocket.ring_3d.len() < 3 {` -> `<= 3`)
    // - foil-scry-10589df4 (lapse.rs:504 `if strips.is_empty() || !avg_depth.is_finite() {` -> `&&`,
    //   provably equivalent: `project_polyline_clipped` at space.rs:254-256 guarantees `avg_depth`
    //   is always finite, and when `strips.is_empty()` is true line 507's
    //   `strips.iter().max_by_key(...).else { continue }` immediately skips the pocket)
    use scry_core::cloister::path_matches_cloister_pattern;
    use scry_core::lapse::{
        append_lapses_to_scene, LapseOverlay, LapsePocket, LapseVisualKind, LAPSE_DEAD_ZONE_HEX,
    };
    use scry_core::{Camera, Scene};

    // 1 & 2. Leading `**` matching zero segments (`**/lib.rs` vs `lib.rs`) requires
    //        `dp[1][0] = dp[0][0] = true`. Both mutant 10c62e8f (`!= "**"`) and mutant 80fc20a9
    //        (`dp[i - 0][0]`) leave `dp[1][0] = false` so the match fails.
    assert!(
        path_matches_cloister_pattern("lib.rs", "**/lib.rs"),
        "leading `**` must match zero directory segments (kills 10c62e8f and 80fc20a9)"
    );
    assert!(
        !path_matches_cloister_pattern("lib.rs", "foo/lib.rs"),
        "non-wildcard prefix must not match zero segments (kills 10c62e8f)"
    );

    // 3. A LapsePocket with exact 3-vertex ring_3d in front of the camera must be rendered;
    //    mutant `ring_3d.len() <= 3` skips it (kills 510658c8).
    let cam = Camera::default();
    let tri_overlay = LapseOverlay {
        format: "scry-lapse-overlay/1".into(),
        pockets: vec![LapsePocket {
            lapse_id: "lapse-tri".into(),
            foil_id: "foil-tri".into(),
            target_symbol: "tri_sym".into(),
            aspect_digest: "sha256:0123456789abcdef".into(),
            missed_by: vec!["guard_a".into()],
            module: None,
            path: None,
            mutation_kind: None,
            kind: LapseVisualKind::LapseDeadZone,
            color_hex: LAPSE_DEAD_ZONE_HEX,
            hollow: true,
            ring_3d: vec![[0.0, 0.0, 0.0], [50.0, 0.0, 0.0], [25.0, 0.0, 50.0]],
        }],
        total_input_records: 1,
        truncated_count: 0,
        capped: false,
        cap_limit: 8,
    };
    let mut scene = Scene::default();
    append_lapses_to_scene(&mut scene, &tri_overlay, &cam, 800.0, 600.0);
    assert!(
        !scene.items.is_empty(),
        "3-vertex lapse pocket ring must render into scene (kills 510658c8)"
    );

    // 4. Boundary coverage for provably equivalent mutant 10589df4: pocket behind camera
    //    produces empty projected strips and must emit zero scene items.
    let behind_overlay = LapseOverlay {
        format: "scry-lapse-overlay/1".into(),
        pockets: vec![LapsePocket {
            lapse_id: "lapse-behind".into(),
            foil_id: "foil-behind".into(),
            target_symbol: "behind_sym".into(),
            aspect_digest: "sha256:0123456789abcdef".into(),
            missed_by: vec!["guard_a".into()],
            module: None,
            path: None,
            mutation_kind: None,
            kind: LapseVisualKind::LapseDeadZone,
            color_hex: LAPSE_DEAD_ZONE_HEX,
            hollow: true,
            ring_3d: vec![
                [0.0, 0.0, -50_000.0],
                [50.0, 0.0, -50_000.0],
                [25.0, 0.0, -50_050.0],
            ],
        }],
        total_input_records: 1,
        truncated_count: 0,
        capped: false,
        cap_limit: 8,
    };
    let mut empty_scene = Scene::default();
    append_lapses_to_scene(&mut empty_scene, &behind_overlay, &cam, 800.0, 600.0);
    assert!(
        empty_scene.items.is_empty(),
        "behind-camera pocket with empty strips must emit zero items (covers 10589df4)"
    );
}

#[test]
fn whet_phase37_kills_petition_telemetry_voronoi_mutants() {
    // Kills Tycho Phase 37 petition.rs, telemetry.rs, and voronoi.rs mutants:
    // - foil-scry-c2602787 (petition.rs:403 `hex_part.len() >= 16 && hex_part.bytes().all(...)` -> `||`)
    // - foil-scry-39c44d11 (petition.rs:488 `if trimmed == *allowed {` -> `!=`)
    // - foil-scry-2fc4c573 (telemetry.rs:79 `if v.is_finite() && v > 0.0 {` -> `>= 0.0`)
    // - foil-scry-6079f2b6 (voronoi.rs:51 `y = s - 1 - y;` -> `y = s - 0 - y;`)
    use scry_core::petition::{is_valid_crypto_digest, validate_tally_value};
    use scry_core::telemetry::{build_horizon_telemetry_strip, SbflScore};
    use scry_core::voronoi::hilbert_uv;
    use std::collections::HashMap;

    // 1. Short hex digest (<16) and 16-char non-hex digest must both be rejected;
    //    mutant `||` accepts both (kills c2602787).
    assert!(
        !is_valid_crypto_digest("deadbeef"),
        "short 8-char hex digest must be rejected (kills c2602787)"
    );
    assert!(
        !is_valid_crypto_digest("zzzzzzzzzzzzzzzz"),
        "16-char non-hex string must be rejected (kills c2602787)"
    );

    // 2. Disallowed plain tool name in tool_receipt tally must be rejected;
    //    mutant `trimmed != *allowed` returns true for any non-matching tool (kills 39c44d11).
    let bad_tally = serde_json::json!({
        "tally_id": "t-p37-bad-tool",
        "kind": "tool_receipt",
        "subject": "crates/alpha",
        "digest": "sha256:0123456789abcdef",
        "tool": "echo hello"
    });
    assert!(
        validate_tally_value(&bad_tally).is_err(),
        "disallowed inquest tool `echo hello` must be rejected (kills 39c44d11)"
    );

    // 3. Negative zero latency (-0.0) must be canonicalized to +0.0 (positive sign bit);
    //    mutant `v >= 0.0` returns -0.0 unchanged (kills 2fc4c573).
    let scores = vec![SbflScore {
        node_id: "n0".into(),
        ochiai: 0.8,
        tarantula: 0.8,
        suspiciousness: 0.8,
        rank: 1,
    }];
    let mut latencies = HashMap::new();
    latencies.insert("n0".to_string(), -0.0_f64);
    let strip = build_horizon_telemetry_strip(&scores, &latencies, 8);
    assert_eq!(strip.cells.len(), 1);
    assert_eq!(strip.cells[0].latency_ms, 0.0);
    assert!(
        strip.cells[0].latency_ms.is_sign_positive(),
        "negative zero latency must be canonicalized to +0.0 (kills 2fc4c573); got bits {:016x}",
        strip.cells[0].latency_ms.to_bits()
    );

    // 4. hilbert_uv(3.5 / 65536.0) hits d=3 -> s=1, rx=1, ry=0:
    //    Original: y = 1 - 1 - 0 = 0 -> final (0.5/256, 1.5/256).
    //    Mutant `y = s - 0 - y`: y = 1 -> swapped to x=1 -> x+=1 -> (2,0) -> final (0.5/256, 2.5/256)
    //    (kills 6079f2b6).
    let [hx, hy] = hilbert_uv(3.5 / 65536.0);
    assert!(
        (hx - 0.5 / 256.0).abs() < 1e-12 && (hy - 1.5 / 256.0).abs() < 1e-12,
        "hilbert_uv(3.5/65536) must be (0.5/256, 1.5/256) (kills 6079f2b6); got ({hx}, {hy})"
    );
}

#[test]
fn whet_phase38a_kills_taint_and_siege_mutants() {
    // Kills Tycho Phase 38a taint.rs and siege.rs mutants:
    // - foil-scry-ba763fb0 (taint.rs:262 `|| h <= 0.0` -> `|| h < 0.0`)
    // - foil-scry-92eddea9 (taint.rs:280 `if !p[0].is_finite() || !p[1].is_finite() || !p[2].is_finite()` -> `&& ... ||`)
    // - foil-scry-d4985b95 (taint.rs:287 `|| camera.dist + pr.depth < NEAR_CLIP` -> `<= NEAR_CLIP`)
    // - foil-scry-deec83b8 (siege.rs:538 `open_hole: kind == NodeKind::Hole,` -> `!=`)
    use scry_core::scene::{Ink, NodeKind, Scene};
    use scry_core::siege::{generate_siege_ensemble, SiegeConfig};
    use scry_core::space::{Camera, LOOK_Y, NEAR_CLIP};
    use scry_core::taint::{append_taint_ribbons_to_scene, TaintOverlay, TaintRibbon, TaintStageKind};

    let mk_overlay = |pts: Vec<[f32; 3]>| TaintOverlay {
        ribbons: vec![TaintRibbon {
            path_id: "t-p38a".into(),
            rule: "PII_TO_LOG".into(),
            guarded: false,
            severity: "high".into(),
            stages: vec![TaintStageKind::Source],
            modules: vec!["crates/alpha".into()],
            points_3d: pts,
            unmapped_modules: Vec::new(),
            ink: Ink::Ink,
        }],
        unguarded_count: 1,
        total_input_paths: 1,
        capped: false,
        cap_limit: 8,
    };

    // 1. Viewport height h == 0.0 must return early with 0 items (kills ba763fb0).
    let cam = Camera::default();
    let visible_overlay = mk_overlay(vec![[0.0, LOOK_Y, 0.0]]);
    let mut scene_zero_h = Scene::default();
    append_taint_ribbons_to_scene(&visible_overlay, &mut scene_zero_h, &cam, 800.0, 0.0);
    assert!(
        scene_zero_h.items.is_empty(),
        "zero viewport height h=0.0 must emit 0 taint scene items (kills ba763fb0)"
    );

    // 2. Single-point ribbon with NaN x and finite y/z must be skipped (kills 92eddea9:
    //    mutant passes [NaN, 0, 0] to project() which returns finite fallback center and emits 1 item).
    let nan_x_overlay = mk_overlay(vec![[f32::NAN, 0.0, 0.0]]);
    let mut scene_nan_x = Scene::default();
    append_taint_ribbons_to_scene(&nan_x_overlay, &mut scene_nan_x, &cam, 800.0, 600.0);
    assert!(
        scene_nan_x.items.is_empty(),
        "ribbon point with non-finite x and finite y/z must be skipped (kills 92eddea9)"
    );

    // 3. Exact near-clip boundary: Camera { yaw: 0, pitch: 0, dist: NEAR_CLIP } and point
    //    [0.0, LOOK_Y, 0.0] yields pr.depth == 0.0 so camera.dist + pr.depth == NEAR_CLIP.
    //    Original (< NEAR_CLIP) keeps the dot and emits 1 item; mutant (<= NEAR_CLIP) drops it (kills d4985b95).
    let near_cam = Camera {
        yaw: 0.0,
        pitch: 0.0,
        dist: NEAR_CLIP,
    };
    let mut scene_near = Scene::default();
    append_taint_ribbons_to_scene(&visible_overlay, &mut scene_near, &near_cam, 800.0, 600.0);
    assert_eq!(
        scene_near.items.len(),
        1,
        "point at exact camera.dist + pr.depth == NEAR_CLIP must remain visible (kills d4985b95)"
    );

    // 4. Siege ensemble node `open_hole` must match `kind == NodeKind::Hole` (kills deec83b8).
    let runs = generate_siege_ensemble(&SiegeConfig::default());
    assert!(!runs.is_empty());
    let mut saw_non_hole = false;
    for run in &runs {
        for node in &run.nodes {
            if node.kind != NodeKind::Hole {
                saw_non_hole = true;
            }
            assert_eq!(
                node.open_hole,
                node.kind == NodeKind::Hole,
                "node `{}` kind={:?} open_hole mismatch (kills deec83b8)",
                node.title,
                node.kind
            );
        }
    }
    assert!(saw_non_hole);
}

#[test]
fn whet_phase38a_kills_flight_recorder_and_covers_equiv() {
    // Kills Tycho Phase 38a flight_recorder.rs mutant and covers equivalent mutant:
    // - foil-scry-23e2a9e9 (flight_recorder.rs:195 `if candidate_rank > weak_rank` -> `>=`)
    // - foil-scry-b8d965b2 (flight_recorder.rs:184 `candidate_rank > min_r` -> `>=`, provably equivalent)
    use scry_core::flight_recorder::{
        compute_revisit_orbital_rings, QueryFrontierEvent, MAX_TRACKED_SYMBOLS,
    };

    let mut events = Vec::with_capacity(MAX_TRACKED_SYMBOLS * 2 + 4);
    let mut step = 1usize;
    // Fill all MAX_TRACKED_SYMBOLS slots with count=2, max_streak=2 (weak_rank = (2, 2)).
    for i in 0..MAX_TRACKED_SYMBOLS {
        let sym = format!("tracked_{i:04}");
        for _ in 0..2 {
            events.push(QueryFrontierEvent {
                step,
                symbol_id: sym.clone(),
                action: "probe".into(),
                status: "ok".into(),
            });
            step += 1;
        }
    }
    // First visit of `000_ov_tie` caches `min_tracked = Some((2, 2))` while `true_weak_rank == (2, 2)`.
    events.push(QueryFrontierEvent {
        step,
        symbol_id: "000_ov_tie".into(),
        action: "probe".into(),
        status: "ok".into(),
    });
    step += 1;
    // Give every tracked symbol a 3rd (non-consecutive) visit: `true_weak_rank` rises to (3, 2)
    // while `min_tracked` stays cached at `Some((2, 2))`.
    for i in 0..MAX_TRACKED_SYMBOLS {
        events.push(QueryFrontierEvent {
            step,
            symbol_id: format!("tracked_{i:04}"),
            action: "probe".into(),
            status: "ok".into(),
        });
        step += 1;
    }
    // Two consecutive visits of `000_ov_tie` bring it to `candidate_rank = (3, 2)`:
    // - L184: `candidate_rank (3,2) > min_tracked (2,2)` is TRUE, so L195 is reached!
    // - L195: Original `(3,2) > weak_rank (3,2)` is FALSE -> `000_ov_tie` is NOT promoted and
    //   `tracked_0000` is NOT evicted.
    // - L195: Mutant 23e2a9e9 (`>=`) promotes `000_ov_tie` and evicts `tracked_0000`.
    for _ in 0..2 {
        events.push(QueryFrontierEvent {
            step,
            symbol_id: "000_ov_tie".into(),
            action: "probe".into(),
            status: "ok".into(),
        });
        step += 1;
    }
    // Second overflow candidate reaches (3, 2) while `min_tracked == Some((3, 2))` (covers equiv b8d965b2).
    events.push(QueryFrontierEvent {
        step,
        symbol_id: "001_ov_tie2".into(),
        action: "probe".into(),
        status: "ok".into(),
    });
    step += 1;
    events.push(QueryFrontierEvent {
        step,
        symbol_id: "002_ov_sep".into(),
        action: "probe".into(),
        status: "ok".into(),
    });
    step += 1;
    for _ in 0..2 {
        events.push(QueryFrontierEvent {
            step,
            symbol_id: "001_ov_tie2".into(),
            action: "probe".into(),
            status: "ok".into(),
        });
        step += 1;
    }

    let report = compute_revisit_orbital_rings(&events, 32);
    assert!(report.capped);
    assert!(
        report.rings.iter().all(|r| r.symbol_id != "000_ov_tie"),
        "tied overflow candidate (3,2) must not evict tracked symbol (3,2) (kills 23e2a9e9)"
    );
    assert!(
        report.rings.iter().all(|r| r.symbol_id != "001_ov_tie2"),
        "second tied overflow candidate must not evict tracked symbol (covers equiv b8d965b2)"
    );
    assert!(
        report.rings.iter().any(|r| r.symbol_id == "tracked_0000"),
        "lexicographically first tracked_0000 must remain un-evicted on rank tie (kills 23e2a9e9)"
    );
}

#[test]
fn whet_phase38a_kills_poison_pill_persistence_and_covers_equiv() {
    // Kills Tycho Phase 38a poison_pill.rs and persistence.rs mutants:
    // - foil-scry-d755016e (poison_pill.rs:180 `m.id < n` -> `m.id <= n`)
    // - foil-scry-45a4586b (poison_pill.rs:152 `if matches.len() > 1` -> `>= 1`, provably equivalent)
    // - foil-scry-7cb7c713 (persistence.rs:137 `if parent[nxt] == usize::MAX` -> `!=`)
    // - foil-scry-62fb1df3 (persistence.rs:139 `depth[nxt] = depth[cur] + 1;` -> `+ 0`)
    use scry_core::poison_pill::IndexedDependencyGraph;
    use scry_core::repo::{CommitFrame, ModuleKind, ModuleSnapshot, RepoAtlas};
    use scry_core::{compute_beta1_persistence, Node, NodeKind, ProofStrand};
    use std::collections::HashMap;

    // 1. Non-contiguous module ID equal to n (n=1, m.id=1):
    //    Original (`m.id < n`) takes the remapping branch cleanly;
    //    mutant d755016e (`m.id <= n`) panics OOB indexing `seen_contiguous[1]`.
    let atlas = RepoAtlas {
        name: "p38a-atlas".into(),
        path: "p38a-atlas".into(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "0000000".into(),
            timestamp: 0,
            subject: "init".into(),
            total_loc: 10,
            added: 10,
            deleted: 0,
            modules: vec![ModuleSnapshot {
                id: 1,
                name: "crates/only".into(),
                kind: ModuleKind::Core,
                loc: 10,
                files: 1,
                churn: 1,
                delta_in_commit: 10,
                touched: true,
                top_files: Vec::new(),
            }],
            couplings: Vec::new(),
        }],
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };
    let g_atlas = IndexedDependencyGraph::from_atlas(&atlas, 0);
    assert_eq!(
        g_atlas.resolve_node_id("crates/only"),
        Ok(0),
        "module with id == n must remap cleanly to dense id 0 without OOB panic (kills d755016e)"
    );

    // 2. Boundary coverage for provably equivalent mutant 45a4586b (matches.len() == 0, 1, 2).
    let g_ambig = IndexedDependencyGraph::from_edges(
        vec!["crates/a/shared.rs".into(), "crates/b/shared.rs".into()],
        &[],
        &[],
    );
    assert!(g_ambig.resolve_node_id("missing.rs").unwrap_err().contains("unknown"));
    assert!(g_ambig.resolve_node_id("shared.rs").unwrap_err().contains("ambiguous"));

    // 3. Persistence RootedForest: 4-node strand 0-1-2-3 where nodes 1 and 3 share identical
    //    tokens ("alpha beta gamma") so spanning tree is 0-1-2-3 (depths 0,1,2,3) and state-return
    //    edge is (1, 3) across unequal depths 1 vs 3:
    //    - Original extracts tree cycle [1, 2, 3] (len 3, includes node 2).
    //    - Mutant 7cb7c713 (`parent[nxt] != usize::MAX`) enters infinite loop.
    //    - Mutant 62fb1df3 (`depth[cur] + 0`) leaves all depths 0, skips depth alignment, hits root
    //      at node 0 before meeting, and returns fallback [1, 3] (len 2, missing node 2).
    let mk_node = |id: usize, title: &str| Node {
        id,
        step_num: id as u64 + 1,
        kind: NodeKind::Auto,
        title: title.into(),
        tactic: String::new(),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    };
    let strand = ProofStrand {
        theorem: "p38a-persist-depth".into(),
        statement: "p38a-persist-depth".into(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, "zero_unique_prefix"),
            mk_node(1, "alpha beta gamma"),
            mk_node(2, "two_unique_middle"),
            mk_node(3, "alpha beta gamma"),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: true,
    };
    let loops = compute_beta1_persistence(&strand);
    assert!(
        !loops.is_empty(),
        "state-return (1,3) must yield a beta1 cycle (kills 7cb7c713 and 62fb1df3)"
    );
    let cyc = &loops[0].vertices;
    assert!(
        cyc.len() >= 3 && cyc.contains(&1) && cyc.contains(&2) && cyc.contains(&3),
        "tree cycle between unequal depths (1, 3) must traverse node 2 (kills 62fb1df3); got {cyc:?}"
    );
}

#[test]
fn whet_phase38a_kills_actuarial_cloister_lapse_and_covers_equiv() {
    // Kills Tycho Phase 38a actuarial.rs, cloister.rs, and lapse.rs mutants:
    // - foil-scry-dac669ab (actuarial.rs:268 `(prev.wager_high - curr.wager_high).abs() <= BIN_EPS` -> `<`)
    // - foil-scry-a3900e31 (actuarial.rs:269 `curr.wager_low + BIN_EPS < prev.wager_high` -> `<=`)
    // - foil-scry-a9599e70 (cloister.rs:480 `if pat[i - 1] == "**"` -> `pat[i - 0]`)
    // - foil-scry-d8f83b30 (cloister.rs:486 `if pat[i - 1] == "**"` -> `!= "**"`)
    // - foil-scry-33bd7f1a (lapse.rs:515 `Vec::with_capacity(strips.len() + 1)` -> `+ 0`)
    // - foil-scry-cd4dffc1 (lapse.rs:511 `!centre[0].is_finite() || !centre[1].is_finite()` -> `&&`, provably equivalent)
    use scry_core::actuarial::parse_actuarial_json;
    use scry_core::cloister::path_matches_cloister_pattern;
    use scry_core::lapse::{
        append_lapses_to_scene, LapseOverlay, LapsePocket, LapseVisualKind, LAPSE_DEAD_ZONE_HEX,
    };
    use scry_core::scene::Scene;
    use scry_core::space::{Camera, LOOK_Y};

    // 1. Bins [0.0, 0.0] and [0.0, 1e-12]:
    //    wager_low diff = 0.0 <= 1e-12; wager_high diff = 1e-12 == BIN_EPS;
    //    curr.wager_low + BIN_EPS = 1e-12 >= prev.wager_high (0.0) so not overlapping.
    //    Original (<= BIN_EPS) rejects as duplicate; mutant dac669ab (< BIN_EPS) accepts.
    let dup_high_json = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 10,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always",
        "reliability_bins": [
            { "wager_low": 0.0, "wager_high": 0.0, "empirical_truth_rate": 0.5, "count": 5, "overconfident": false },
            { "wager_low": 0.0, "wager_high": 1e-12, "empirical_truth_rate": 0.5, "count": 5, "overconfident": false }
        ]
    });
    assert!(
        parse_actuarial_json(&dup_high_json.to_string()).is_err(),
        "bins [0.0, 0.0] and [0.0, 1e-12] separated by exact BIN_EPS on wager_high must be rejected (kills dac669ab)"
    );

    // 2. Bins [0.0, 1e-12] and [0.0, 0.5]:
    //    Not duplicate (wager_high diff = 0.5 > BIN_EPS).
    //    curr.wager_low + BIN_EPS = 1e-12 == prev.wager_high (1e-12).
    //    Original (< prev.wager_high) accepts; mutant a3900e31 (<= prev.wager_high) rejects.
    let touch_eps_json = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": {
            "earned": 10,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward_state": "always",
        "reliability_bins": [
            { "wager_low": 0.0, "wager_high": 1e-12, "empirical_truth_rate": 0.5, "count": 5, "overconfident": false },
            { "wager_low": 0.0, "wager_high": 0.5, "empirical_truth_rate": 0.5, "count": 5, "overconfident": false }
        ]
    });
    assert!(
        parse_actuarial_json(&touch_eps_json.to_string()).is_ok(),
        "bins [0.0, 1e-12] and [0.0, 0.5] at exact BIN_EPS overlap boundary must be accepted (kills a3900e31)"
    );

    // 3. Cloister glob_segments_match:
    //    - Mutant a9599e70 (`pat[i - 0]`) panics OOB at i == m.
    //    - Mutant d8f83b30 (`pat[i - 1] != "**"`) inverts ** vs literal segments.
    assert!(
        path_matches_cloister_pattern("crates/a/src/lib.rs", "crates/**/*.rs"),
        "crates/**/*.rs must match crates/a/src/lib.rs (kills a9599e70 and d8f83b30)"
    );
    assert!(
        !path_matches_cloister_pattern("crates/a/src/lib.txt", "crates/**/*.rs"),
        "crates/**/*.rs must reject crates/a/src/lib.txt (kills d8f83b30)"
    );

    // 4. Lapse overlay with 1 visible strip (2 drawings: 1 HexPath + 1 Text):
    //    Original Vec::with_capacity(strips.len() + 1) preallocates exact capacity 2 without reallocating;
    //    mutant 33bd7f1a (strips.len() + 0) allocates capacity 1 and reallocates to 4 on the 2nd push.
    //    Also covers finite centre boundary for provably equivalent mutant cd4dffc1.
    let overlay = LapseOverlay {
        format: "scry-lapse-overlay/1".into(),
        pockets: vec![LapsePocket {
            lapse_id: "lapse-p38a".into(),
            foil_id: "foil-p38a".into(),
            target_symbol: "sym_p38a".into(),
            aspect_digest: "sha256:0123456789abcdef".into(),
            missed_by: vec!["guard_a".into()],
            module: None,
            path: None,
            mutation_kind: None,
            kind: LapseVisualKind::LapseDeadZone,
            color_hex: LAPSE_DEAD_ZONE_HEX,
            hollow: true,
            ring_3d: vec![
                [-50.0, LOOK_Y, 0.0],
                [50.0, LOOK_Y, 0.0],
                [0.0, LOOK_Y, 50.0],
            ],
        }],
        total_input_records: 1,
        truncated_count: 0,
        capped: false,
        cap_limit: 8,
    };
    let mut scene = Scene::default();
    append_lapses_to_scene(&mut scene, &overlay, &Camera::default(), 800.0, 600.0);
    assert_eq!(scene.items.len(), 1);
    assert!(scene.items[0].centre[0].is_finite() && scene.items[0].centre[1].is_finite());
    assert_eq!(scene.items[0].drawings.len(), 2);
    assert_eq!(
        scene.items[0].drawings.capacity(),
        2,
        "1-strip lapse item must preallocate exact capacity 2 (strips.len() + 1) without reallocation (kills 33bd7f1a)"
    );
}

#[test]
fn whet_phase38a_kills_petition_telemetry_voronoi_boundary_and_covers_equiv() {
    // Kills Tycho Phase 38a petition.rs, telemetry.rs, voronoi.rs, boundary.rs mutants
    // and covers provably equivalent mutants in voronoi.rs and federated.rs:
    // - foil-scry-e38c31bd (petition.rs:497 `while i < tokens.len()` -> `<=`)
    // - foil-scry-2727450b (petition.rs:501 `if !tok.starts_with("--") || tok == "--"` -> `!= "--"`)
    // - foil-scry-c5e9f550 (telemetry.rs:79 `if v.is_finite() && v > 0.0` -> `||`)
    // - foil-scry-fab3a27b (voronoi.rs:71 `parent_poly.len() < 3` -> `<= 3`)
    // - foil-scry-7d6b2559 (voronoi.rs:75 `!parent_area.is_finite() || ...` -> `&&`, provably equivalent)
    // - foil-scry-092626ae (boundary.rs:120 `if y_min_raw <= y_max_raw` -> `<`)
    // - foil-scry-ad768711 (federated.rs:276 `for j in (i + 1)..` -> `(i + 0)..`, provably equivalent)
    use scry_core::boundary::{layout_rail_temporally_stable, RailLabel};
    use scry_core::federated::{FederatedAtlas, NyxAgentLock};
    use scry_core::petition::validate_tally_value;
    use scry_core::repo::RepoAtlas;
    use scry_core::telemetry::{build_horizon_telemetry_strip, SbflScore};
    use scry_core::voronoi::seed_sites_hilbert;
    use std::collections::HashMap;

    // 1 & 2. Allowed inquest tool with valid long bool flag `--json`:
    //    - Mutant e38c31bd (`while i <= tokens.len()`) panics OOB at `tokens[tokens.len()]`.
    //    - Mutant 2727450b (`tok != "--"`) rejects `--json` and returns Err.
    let ok_flag_tally = serde_json::json!({
        "tally_id": "t-p38a-ok-flag",
        "kind": "tool_receipt",
        "subject": "crates/alpha",
        "digest": "sha256:0123456789abcdef",
        "tool": "leyline deps --json"
    });
    assert!(
        validate_tally_value(&ok_flag_tally).is_ok(),
        "allowed tool with valid --json flag must be accepted (kills e38c31bd and 2727450b)"
    );

    // 3. Negative finite latency (-5.0) and +inf must be clamped to 0.0 (kills c5e9f550:
    //    mutant `v.is_finite() || v > 0.0` preserves -5.0 and +inf).
    let scores = vec![
        SbflScore {
            node_id: "neg".into(),
            ochiai: 0.9,
            tarantula: 0.9,
            suspiciousness: 0.9,
            rank: 1,
        },
        SbflScore {
            node_id: "inf".into(),
            ochiai: 0.5,
            tarantula: 0.5,
            suspiciousness: 0.5,
            rank: 2,
        },
    ];
    let mut latencies = HashMap::new();
    latencies.insert("neg".to_string(), -5.0_f64);
    latencies.insert("inf".to_string(), f64::INFINITY);
    let strip = build_horizon_telemetry_strip(&scores, &latencies, 8);
    assert_eq!(strip.cells.len(), 2);
    assert_eq!(
        strip.cells[0].latency_ms, 0.0,
        "negative latency -5.0 must sanitize to 0.0 (kills c5e9f550)"
    );
    assert_eq!(
        strip.cells[1].latency_ms, 0.0,
        "infinite latency must sanitize to 0.0 (kills c5e9f550)"
    );

    // 4. Triangle parent_poly (len == 3) must seed 1 site (kills fab3a27b: `<= 3` returns empty).
    //    Also covers finite parent_area/centroid boundary for provably equivalent mutant 7d6b2559.
    let tri = [[0.0, 0.0], [10.0, 0.0], [5.0, 10.0]];
    let sites = seed_sites_hilbert(&["crates/alpha".into()], &[1.0], &tri);
    assert_eq!(
        sites.len(),
        1,
        "3-vertex triangle parent_poly must seed 1 PowerSite (kills fab3a27b)"
    );
    assert!(sites[0].pos[0].is_finite() && sites[0].pos[1].is_finite());

    // 5. Boundary coverage for provably equivalent mutant 092626ae (boundary.rs:120
    //    `y_min_raw <= y_max_raw` -> `<`): both inputs are finite; when equal, swapping
    //    produces identical bounds (and signed-zero {-0.0, +0.0} collapses to y_center == 0.0).
    let mut labels = vec![RailLabel {
        id: 1,
        text: "lbl".into(),
        accent_hex: 0xffffff,
        fg_hex: 0xffffff,
        plate_hex: 0x000000,
        anchor_px: [0.0, -10.0],
        y_center: -10.0,
        prev_y: -10.0,
        prev_rank: 0,
        worth: 1.0,
    }];
    layout_rail_temporally_stable(&mut labels, 100.0, -0.0_f32, 0.0_f32, -0.0_f32);
    assert_eq!(labels[0].y_center, 0.0);

    // 6. Boundary coverage for provably equivalent mutant ad768711 (single lock never self-collides).
    let mut fed = FederatedAtlas::new();
    fed.add_repo(
        "scry",
        RepoAtlas {
            name: "scry".into(),
            path: "scry".into(),
            frames: Vec::new(),
            static_deps: Vec::new(),
            file_symbols: HashMap::new(),
            file_co_changes: Vec::new(),
            voronoi_cells: Vec::new(),
            refused_files: Vec::new(),
        },
    )
    .unwrap();
    let single_lock = vec![NyxAgentLock {
        lock_id: "L1".into(),
        agent_id: "agent-a".into(),
        repo_key: "scry".into(),
        scope_paths: vec!["scry-core/src".into()],
        expires_at: None,
    }];
    let collisions = fed.detect_lock_collisions_at(&single_lock, 1_000).unwrap();
    assert!(
        collisions.is_empty(),
        "single agent lock must never self-collide (covers equiv ad768711)"
    );
}




