//! Permanent regression tests for Overnight Campaign Round 3 (Bandit Bob R3 + Diogenes R14 & R16):
//! 1. `scry-wave3-bb-r3-0001`: `dom repo --focus-file` confinement, symlink/FIFO/size bounds.
//! 2. `scry-wave3-bb-r3-0002`: `dom check-diff` TOML-aware `Cargo.toml` `test-support` leak check.
//! 3. `scry-wave3-bb-r3-0003`: `cloister::normalize_repo_rel_path` lexical `..` collapse & escape rejection.
//! 4. `scry-wave3-bb-r3-0004`: `TaintPath::is_effectively_guarded` sequential multi-source taint scan.
//! 5. `scry-wave3-diogenes-0016`: checked-in `.scry-wards.toml` passes `dom check-diff --wards` and `pierce --vows` headlessly.
//! 6. `scry-wave3-diogenes-0017`: 500-node `opposes` cycle in `dom trace` never returns `status="proved"`.

use scry_core::{
    digest_repo_file_json, digest_trace_json, find_cloisters_crossed, find_policy_files_touched,
    index_git_repo, normalize_repo_rel_path, parse_scry_trace_json, parse_wards_toml,
    project_taint_ribbons, scan_cargo_toml_non_dev_test_support_leaks, RepoAtlas, TaintHop,
    TaintPath, TaintStageKind, MAX_INPUT_BYTES,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

fn scry_cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_scry-cli"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "scry-r3-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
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

fn git_cmd(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    git_cmd(repo, &["init", "-q"]);
    git_cmd(repo, &["config", "user.name", "tester"]);
    git_cmd(repo, &["config", "user.email", "tester@example.com"]);
}

// ---------------------------------------------------------------------------
// 1. scry-wave3-bb-r3-0001: `dom repo --focus-file` confinement & bounded read
// ---------------------------------------------------------------------------

#[test]
fn bb_r3_0001_dom_repo_focus_file_confinement_and_bounded_read() {
    let base = TempDirGuard::new("bb-r3-0001");
    let repo = base.path().join("repo");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("secret.rs");
    std::fs::write(&outside_secret, "pub fn host_secret() {}\n").unwrap();

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn ok() -> usize { 42 }\n").unwrap();

    init_git_repo(&repo);
    git_cmd(&repo, &["add", "."]);
    git_cmd(&repo, &["commit", "-q", "-m", "init"]);

    // Oversized file (> MAX_INPUT_BYTES)
    let huge_file = repo.join("src/huge.rs");
    let huge_buf = vec![b'a'; (MAX_INPUT_BYTES as usize) + 16];
    std::fs::write(&huge_file, &huge_buf).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // Leaf symlink escaping repo root
        symlink(&outside_secret, repo.join("src/escape_leaf.rs")).unwrap();
        // Intermediate symlink directory escaping repo root
        symlink(&outside, repo.join("escape_dir")).unwrap();
        // Unattached FIFO (named pipe) inside repo
        let fifo = repo.join("src/pipe.rs");
        let st = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed");
    }

    let atlas = index_git_repo(&repo, 10).expect("index git repo");

    // Valid regular file inside repo succeeds
    let ok = digest_repo_file_json(&atlas, "src/lib.rs").expect("valid focus-file");
    assert_eq!(ok["kind"], "file_house");
    assert_eq!(ok["file"], "src/lib.rs");

    // Reject absolute path
    let abs_err = digest_repo_file_json(&atlas, outside_secret.to_str().unwrap())
        .expect_err("absolute path must be rejected");
    assert!(abs_err.contains("absolute"), "unexpected err: {abs_err}");

    // Reject `..` traversal
    let dotdot_err = digest_repo_file_json(&atlas, "../outside/secret.rs")
        .expect_err(".. traversal must be rejected");
    assert!(dotdot_err.contains(".."), "unexpected err: {dotdot_err}");

    let nested_dotdot_err = digest_repo_file_json(&atlas, "src/../../outside/secret.rs")
        .expect_err("nested .. traversal must be rejected");
    assert!(
        nested_dotdot_err.contains(".."),
        "unexpected err: {nested_dotdot_err}"
    );

    // Reject oversized file
    let huge_err = digest_repo_file_json(&atlas, "src/huge.rs")
        .expect_err("oversized focus-file must be rejected");
    assert!(
        huge_err.contains("exceeds maximum allowed size"),
        "unexpected err: {huge_err}"
    );

    #[cfg(unix)]
    {
        // Reject leaf symlink
        let leaf_err = digest_repo_file_json(&atlas, "src/escape_leaf.rs")
            .expect_err("leaf symlink must be rejected");
        assert!(leaf_err.contains("symlink"), "unexpected err: {leaf_err}");

        // Reject intermediate symlink directory
        let dir_err = digest_repo_file_json(&atlas, "escape_dir/secret.rs")
            .expect_err("intermediate symlink dir must be rejected");
        assert!(dir_err.contains("symlink"), "unexpected err: {dir_err}");

        // Reject unattached FIFO immediately without blocking
        let fifo_err = digest_repo_file_json(&atlas, "src/pipe.rs")
            .expect_err("FIFO must be rejected without hanging");
        assert!(
            fifo_err.contains("not a regular file"),
            "unexpected err: {fifo_err}"
        );
    }

    // Live CLI check: `scry-cli dom repo <repo> --focus-file /etc/hostname` fails with exit 2
    let cli = Command::new(scry_cli_bin())
        .args([
            "dom",
            "repo",
            repo.to_str().unwrap(),
            "--focus-file",
            outside_secret.to_str().unwrap(),
        ])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("run scry-cli");
    assert_eq!(cli.status.code(), Some(2));
}

// ---------------------------------------------------------------------------
// 2. scry-wave3-bb-r3-0002: `dom check-diff` Cargo.toml test-support leaks
// ---------------------------------------------------------------------------

#[test]
fn bb_r3_0002_dom_check_diff_cargo_toml_test_support_leak_bypasses() {
    // Unit-level coverage of all TOML bypass variants
    let cases = [
        (
            "inline_comment_header",
            "[dependencies] # comment\nsummonr-test-support = { path = \"../ts\" }\n",
            true,
        ),
        (
            "subtable_header",
            "[dependencies.summonr-test-support]\npath = \"../ts\"\n",
            true,
        ),
        (
            "build_dependencies",
            "[build-dependencies]\nsummonr-test-support = \"0.1\"\n",
            true,
        ),
        (
            "target_cfg_dependencies",
            "[target.'cfg(unix)'.dependencies]\nsummonr-test-support = { path = \"../ts\" }\n",
            true,
        ),
        (
            "target_cfg_build_dependencies_rename",
            "[target.\"cfg(target_os = \\\"linux\\\")\".build-dependencies]\nhelper = { package = \"Summonr-Test-Support\", path = \"../ts\" }\n",
            true,
        ),
        (
            "workspace_dependencies",
            "[workspace.dependencies]\nsummonr-test-support = { path = \"crates/ts\" }\n",
            true,
        ),
        (
            "multiline_inline_table_rename",
            "[dependencies]\nhelper = {\n  path = \"../ts\",\n  package = 'SUMMONR-TEST-SUPPORT'\n}\n",
            true,
        ),
        (
            "subtable_package_rename",
            "[dependencies.helper]\npackage = \"summonr-test-support\"\nversion = \"0.1\"\n",
            true,
        ),
        (
            "dotted_key_rename",
            "[dependencies]\nhelper.package = \"summonr-test-support\"\n",
            true,
        ),
        (
            "dev_dependencies_allowed",
            "[dev-dependencies]\nsummonr-test-support = { path = \"../ts\" }\n[target.'cfg(unix)'.dev-dependencies]\nsummonr-test-support = \"0.1\"\n",
            false,
        ),
        (
            "comment_only_not_a_leak",
            "[dependencies]\n# never depend on summonr-test-support here\nserde_json = \"1\"\n",
            false,
        ),
    ];

    for (name, manifest, expect_leak) in cases {
        let leaks = scan_cargo_toml_non_dev_test_support_leaks("crates/a/Cargo.toml", manifest);
        assert_eq!(
            !leaks.is_empty(),
            expect_leak,
            "case `{name}`: expected leak={expect_leak}, got {leaks:?}"
        );
    }

    // Live CLI test with inline comment header + nested `panels/x/Cargo.toml`
    let base = TempDirGuard::new("bb-r3-0002");
    let repo = base.path();
    std::fs::create_dir_all(repo.join("crates/a/src")).unwrap();
    std::fs::create_dir_all(repo.join("panels/x/src")).unwrap();

    std::fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/a\", \"panels/x\"]\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
    std::fs::write(
        repo.join("panels/x/Cargo.toml"),
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("panels/x/src/lib.rs"), "pub fn x() {}\n").unwrap();

    init_git_repo(repo);
    git_cmd(repo, &["add", "."]);
    git_cmd(repo, &["commit", "-q", "-m", "base"]);

    // Commit 2: add leaks via inline-comment `[dependencies] # comment` and nested `panels/x/Cargo.toml`
    std::fs::write(
        repo.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies] # comment\nsummonr-test-support = { path = \"../ts\" }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("panels/x/Cargo.toml"),
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[target.'cfg(unix)'.build-dependencies]\nalias = { package = \"Summonr-Test-Support\", path = \"../../ts\" }\n",
    )
    .unwrap();
    git_cmd(repo, &["add", "."]);
    git_cmd(repo, &["commit", "-q", "-m", "leak"]);

    let out = Command::new(scry_cli_bin())
        .args(["dom", "check-diff", repo.to_str().unwrap(), "--base", "HEAD~1"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("run scry-cli dom check-diff");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 on leaks, stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let dom: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(dom["ok"], false);
    let leaks = dom["hard_gates"]["non_dev_test_support_leaks"]
        .as_array()
        .expect("leaks array");
    assert!(
        leaks.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("crates/a/Cargo.toml:"))),
        "missing crates/a leak in {leaks:?}"
    );
    assert!(
        leaks.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("panels/x/Cargo.toml:"))),
        "missing panels/x leak in {leaks:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. scry-wave3-bb-r3-0003: `normalize_repo_rel_path` collapses `..`
// ---------------------------------------------------------------------------

#[test]
fn bb_r3_0003_cloister_normalize_repo_rel_path_collapses_dotdot() {
    assert_eq!(
        normalize_repo_rel_path("outer/../crates/summonr-authority/src/scope.rs"),
        "crates/summonr-authority/src/scope.rs"
    );
    assert_eq!(
        normalize_repo_rel_path("sub/../config/custom-wards.toml"),
        "config/custom-wards.toml"
    );
    assert_eq!(normalize_repo_rel_path("./a/b/../c/./d.rs"), "a/c/d.rs");
    assert_eq!(normalize_repo_rel_path("../outside.rs"), "");
    assert_eq!(normalize_repo_rel_path("a/../../outside.rs"), "");

    let wards = parse_wards_toml(
        r#"
[[cloister]]
name = "authority-core"
tier = "millenarian"
paths = ["crates/summonr-authority/**"]
"#,
    )
    .expect("valid wards toml");

    let crossings = find_cloisters_crossed(
        &wards,
        ["outer/../crates/summonr-authority/src/scope.rs"],
    );
    assert_eq!(crossings.len(), 1);
    assert_eq!(crossings[0].cloister, "authority-core");
    assert_eq!(
        crossings[0].matched_paths,
        vec!["crates/summonr-authority/src/scope.rs".to_string()]
    );

    let policy = find_policy_files_touched(
        ["config/custom-wards.toml", "sub/../.scry-wards.toml"],
        Some("sub/../config/custom-wards.toml"),
    );
    assert_eq!(
        policy,
        vec![
            ".scry-wards.toml".to_string(),
            "config/custom-wards.toml".to_string()
        ]
    );
}

// ---------------------------------------------------------------------------
// 4. scry-wave3-bb-r3-0004: `TaintPath::is_effectively_guarded` multi-source
// ---------------------------------------------------------------------------

fn hop(stage: TaintStageKind, module: &str, symbol: &str) -> TaintHop {
    TaintHop {
        stage,
        module: module.to_string(),
        symbol: symbol.to_string(),
        file: None,
    }
}

#[test]
fn bb_r3_0004_taint_is_effectively_guarded_multiple_sources_and_sinks() {
    let second_source_unguarded = TaintPath {
        id: "tp-src-guard-src-sink".into(),
        rule: "PII_TO_LOG".into(),
        hops: vec![
            hop(TaintStageKind::Source, "auth", "s1"),
            hop(TaintStageKind::Guard, "redact", "g1"),
            hop(TaintStageKind::Source, "auth", "s2"),
            hop(TaintStageKind::Sink, "log", "write"),
        ],
        guarded: true,
        severity: "critical".into(),
    };
    assert!(
        !second_source_unguarded.is_effectively_guarded(),
        "[Source, Guard, Source, Sink] must be unguarded"
    );

    let second_sink_unguarded = TaintPath {
        id: "tp-two-sinks".into(),
        rule: "PII_TO_LOG".into(),
        hops: vec![
            hop(TaintStageKind::Source, "auth", "s1"),
            hop(TaintStageKind::Guard, "redact", "g1"),
            hop(TaintStageKind::Sink, "log", "w1"),
            hop(TaintStageKind::Source, "auth", "s2"),
            hop(TaintStageKind::Sink, "log", "w2"),
        ],
        guarded: true,
        severity: "high".into(),
    };
    assert!(
        !second_sink_unguarded.is_effectively_guarded(),
        "[Source, Guard, Sink, Source, Sink] must be unguarded"
    );

    let both_guarded = TaintPath {
        id: "tp-both-guarded".into(),
        rule: "SAFE_LOG".into(),
        hops: vec![
            hop(TaintStageKind::Source, "auth", "s1"),
            hop(TaintStageKind::Guard, "redact", "g1"),
            hop(TaintStageKind::Sink, "log", "w1"),
            hop(TaintStageKind::Source, "auth", "s2"),
            hop(TaintStageKind::Guard, "redact", "g2"),
            hop(TaintStageKind::Sink, "log", "w2"),
        ],
        guarded: true,
        severity: "low".into(),
    };
    assert!(both_guarded.is_effectively_guarded());

    let explicit_false = TaintPath {
        guarded: false,
        ..both_guarded.clone()
    };
    assert!(!explicit_false.is_effectively_guarded());

    let empty_atlas = RepoAtlas {
        name: "test".into(),
        path: ".".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
        file_symbols: Default::default(),
    };
    let overlay = project_taint_ribbons(
        &empty_atlas,
        &[second_source_unguarded, second_sink_unguarded, both_guarded],
        16,
    );
    assert_eq!(overlay.unguarded_count, 2);
}

// ---------------------------------------------------------------------------
// 5. scry-wave3-diogenes-0016: checked-in `.scry-wards.toml` quickstart parity
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0016_readme_sample_wards_passes_check_diff_and_pierce_headless() {
    let root = repo_root();
    assert!(
        root.join(".scry-wards.toml").is_file(),
        "expected checked-in .scry-wards.toml at repo root"
    );

    let diff_out = Command::new(scry_cli_bin())
        .current_dir(&root)
        .args([
            "dom",
            "check-diff",
            ".",
            "--base",
            "HEAD~1",
            "--wards",
            ".scry-wards.toml",
        ])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("run dom check-diff --wards .scry-wards.toml");
    assert_eq!(
        diff_out.status.code(),
        Some(0),
        "dom check-diff --wards .scry-wards.toml failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&diff_out.stdout),
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&diff_out.stdout).expect("valid diff json");
    assert_eq!(diff_json["ok"], true);
    assert_eq!(diff_json["wards_file"], ".scry-wards.toml");

    let pierce_out = Command::new(scry_cli_bin())
        .current_dir(&root)
        .args(["pierce", ".", "--vows", ".scry-wards.toml"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("run pierce --vows .scry-wards.toml");
    assert_eq!(
        pierce_out.status.code(),
        Some(0),
        "pierce --vows .scry-wards.toml failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&pierce_out.stdout),
        String::from_utf8_lossy(&pierce_out.stderr)
    );
    let pierce_json: Value =
        serde_json::from_slice(&pierce_out.stdout).expect("valid vows json");
    assert_eq!(pierce_json["format"], "scry-vows/1");
    assert_eq!(pierce_json["verdict"], "clear");
    assert_eq!(pierce_json["all_clear"], true);
}

// ---------------------------------------------------------------------------
// 6. scry-wave3-diogenes-0017: 500-node opposes cycle never returns `proved`
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0017_dom_trace_500_node_opposes_cycle_never_proved() {
    let n = 500usize;
    let nodes: Vec<Value> = (0..n)
        .map(|i| {
            json!({
                "id": format!("n{i}"),
                "title": format!("claim_{i}"),
                "truth": "TRUE",
                "act": "ring"
            })
        })
        .collect();
    let links: Vec<Value> = (0..n)
        .map(|i| {
            json!({
                "from": format!("n{i}"),
                "to": format!("n{}", (i + 1) % n),
                "style": "opposes"
            })
        })
        .collect();
    let payload = json!({
        "format": "scry-trace/1",
        "title": "500-node opposes ring",
        "status": "proved",
        "nodes": nodes,
        "links": links,
    })
    .to_string();

    let strand = parse_scry_trace_json("500ring.json", &payload).expect("parse 500-node ring");
    assert_ne!(
        strand.status, "proved",
        "500-node opposes ring must never remain proved in parse_scry_trace_json"
    );

    let dom = digest_trace_json(&strand, None);
    assert_ne!(
        dom["status"], "proved",
        "500-node opposes ring must never return status=proved: {dom}"
    );
    let bays = dom["bays"].as_array().expect("bays array");
    assert!(!bays.is_empty());
    assert!(
        bays.iter().all(|b| b["settled"] == false),
        "all bays in 500-node opposes ring must be unsettled"
    );

    // Live CLI test
    let base = TempDirGuard::new("diogenes-0017");
    let trace_path = base.path().join("adv_500node_opposes_cycle.json");
    std::fs::write(&trace_path, &payload).unwrap();

    let cli = Command::new(scry_cli_bin())
        .args(["dom", "trace", trace_path.to_str().unwrap()])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("run scry-cli dom trace");
    assert_eq!(cli.status.code(), Some(0));
    let cli_dom: Value = serde_json::from_slice(&cli.stdout).expect("valid trace json");
    assert_eq!(cli_dom["status"], "unresolved");
    assert!(
        cli_dom["bays"]
            .as_array()
            .expect("bays")
            .iter()
            .all(|b| b["settled"] == false)
    );

    // Also verify digest_trace_json directly downgrades a raw ProofStrand that claims "proved"
    // when a bay is unsettled (e.g. open hole).
    let mut raw_unsettled = parse_scry_trace_json(
        "unit",
        &json!({
            "format": "scry-trace/1",
            "title": "unsettled-raw",
            "status": "held",
            "nodes": [{ "id": "n0", "title": "open_goal", "kind": "Hole" }],
            "links": []
        })
        .to_string(),
    )
    .expect("parse raw unsettled");
    raw_unsettled.status = "proved".into();
    let raw_dom = digest_trace_json(&raw_unsettled, None);
    assert_eq!(raw_dom["status"], "unresolved");
}

// ---------------------------------------------------------------------------
// 7. scry-wave3-diogenes-0018: duplicate node IDs rejected fail-closed
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0018_dom_trace_rejects_duplicate_node_ids() {
    let payload = json!({
        "format": "scry-trace/1",
        "title": "duplicate node id attack",
        "status": "proved",
        "nodes": [
            { "id": "n0", "title": "claim_ok", "status": "TRUE" },
            { "id": "n0", "title": "claim_bad", "status": "FALSE" }
        ],
        "links": []
    })
    .to_string();

    let err = parse_scry_trace_json("dup.json", &payload)
        .expect_err("duplicate node IDs must fail closed");
    assert!(
        err.contains("duplicate node id"),
        "unexpected error: {err}"
    );

    // Live CLI test: exits 2
    let base = TempDirGuard::new("diogenes-0018");
    let trace_path = base.path().join("dup_node_ids.json");
    std::fs::write(&trace_path, &payload).unwrap();

    let cli = Command::new(scry_cli_bin())
        .args(["dom", "trace", trace_path.to_str().unwrap()])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("run scry-cli dom trace");
    assert_eq!(
        cli.status.code(),
        Some(2),
        "expected exit 2 on duplicate node IDs, stdout={}, stderr={}",
        String::from_utf8_lossy(&cli.stdout),
        String::from_utf8_lossy(&cli.stderr)
    );
}

// ---------------------------------------------------------------------------
// 8. scry-wave3-diogenes-0019: duplicate keys in `.scry-wards.toml` rejected
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0019_wards_toml_rejects_duplicate_keys_everywhere() {
    let dup_other_table = "[cloisters]\ninner = [\"src/lib.rs\"]\ninner = [\"src/other.rs\"]\n";
    let err1 = parse_wards_toml(dup_other_table)
        .expect_err("duplicate key in [cloisters] table must fail closed");
    assert!(err1.contains("duplicate key"), "unexpected error: {err1}");

    let dup_cloister_field = r#"
[[cloister]]
name = "core"
tier = "centenarian"
paths = ["src/a.rs"]
paths = ["src/b.rs"]
"#;
    let err2 = parse_wards_toml(dup_cloister_field)
        .expect_err("duplicate key in [[cloister]] must fail closed");
    assert!(err2.contains("duplicate key"), "unexpected error: {err2}");

    let dup_vow_field = r#"
[[vow]]
id = "v1"
source = "a"
source = "b"
target = "c"
"#;
    let err3 = parse_wards_toml(dup_vow_field)
        .expect_err("duplicate key in [[vow]] must fail closed");
    assert!(err3.contains("duplicate key"), "unexpected error: {err3}");

    let dup_table_header = "[cloisters]\na = \"1\"\n[cloisters]\nb = \"2\"\n";
    let err4 = parse_wards_toml(dup_table_header)
        .expect_err("duplicate [cloisters] table header must fail closed");
    assert!(
        err4.contains("duplicate table header"),
        "unexpected error: {err4}"
    );

    // Live CLI check: `scry-cli dom check-diff` fails closed with exit 2
    let base = TempDirGuard::new("diogenes-0019");
    let wards_path = base.path().join("wards_dup_keys.toml");
    std::fs::write(&wards_path, dup_other_table).unwrap();

    let cli = Command::new(scry_cli_bin())
        .current_dir(repo_root())
        .args([
            "dom",
            "check-diff",
            ".",
            "--base",
            "HEAD",
            "--wards",
            wards_path.to_str().unwrap(),
        ])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("run scry-cli dom check-diff");
    assert_eq!(
        cli.status.code(),
        Some(2),
        "expected exit 2 on duplicate wards keys, stdout={}, stderr={}",
        String::from_utf8_lossy(&cli.stdout),
        String::from_utf8_lossy(&cli.stderr)
    );
}

// ---------------------------------------------------------------------------
// 9. scry-wave3-diogenes-0020: empty & whitespace-only node IDs rejected
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0020_dom_trace_rejects_empty_and_whitespace_node_ids() {
    for bad_id in ["", "   ", "\t\n"] {
        let payload = json!({
            "format": "scry-trace/1",
            "title": "empty id trace",
            "status": "proved",
            "nodes": [
                { "id": bad_id, "title": "claim_0", "status": "TRUE" }
            ],
            "links": []
        })
        .to_string();

        let err = parse_scry_trace_json("empty_id.json", &payload)
            .expect_err("empty/whitespace node ID must fail closed");
        assert!(
            err.contains("empty or whitespace-only id"),
            "unexpected error for {bad_id:?}: {err}"
        );

        let base = TempDirGuard::new("diogenes-0020");
        let trace_path = base.path().join("t_empty_id.json");
        std::fs::write(&trace_path, &payload).unwrap();

        let cli = Command::new(scry_cli_bin())
            .args(["dom", "trace", trace_path.to_str().unwrap()])
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .expect("run scry-cli dom trace");
        assert_eq!(
            cli.status.code(),
            Some(2),
            "expected exit 2 on bad id {bad_id:?}, stdout={}, stderr={}",
            String::from_utf8_lossy(&cli.stdout),
            String::from_utf8_lossy(&cli.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// 10. scry-wave3-diogenes-0021: duplicate vow IDs & ZWSP/BiDi in wards rejected
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0021_wards_toml_rejects_duplicate_vow_ids_and_zwsp_bidi() {
    let dup_vow = r#"
[[vow]]
id = "v1"
source = "a"
target = "b"

[[vow]]
id = "v1"
source = "c"
target = "d"
"#;
    let err_vow = parse_wards_toml(dup_vow).expect_err("duplicate [[vow]] id must fail closed");
    assert!(err_vow.contains("duplicate [[vow]] id"), "unexpected: {err_vow}");

    let dup_vows_plural = r#"
[[vows]]
id = "v1"
source = "a"
target = "b"

[[vows]]
id = "v1"
source = "c"
target = "d"
"#;
    let err_vows = parse_wards_toml(dup_vows_plural)
        .expect_err("duplicate [[vows]] id must fail closed");
    assert!(
        err_vows.contains("duplicate [[vows]] id"),
        "unexpected: {err_vows}"
    );

    let zwsp_wards = "[[cloister]]\nname = \"core\"\ntier = \"centenarian\"\npaths = [\"src/\u{200B}lib.rs\"]\n";
    let err_zwsp = parse_wards_toml(zwsp_wards).expect_err("U+200B in cloister path must fail closed");
    assert!(
        err_zwsp.contains("U+200B"),
        "unexpected error for ZWSP: {err_zwsp}"
    );

    let bidi_wards = "[[cloister]]\nname = \"core\"\ntier = \"centenarian\"\npaths = [\"src/\u{202E}lib.rs\"]\n";
    let err_bidi = parse_wards_toml(bidi_wards).expect_err("U+202E in cloister path must fail closed");
    assert!(
        err_bidi.contains("U+202E"),
        "unexpected error for BiDi: {err_bidi}"
    );

    // Live CLI checks (exit 2)
    let base = TempDirGuard::new("diogenes-0021");
    for (fname, body) in [
        ("wards_dup_vow.toml", dup_vows_plural),
        ("wards_zwsp.toml", zwsp_wards),
    ] {
        let wp = base.path().join(fname);
        std::fs::write(&wp, body).unwrap();
        let cli = Command::new(scry_cli_bin())
            .current_dir(repo_root())
            .args([
                "dom",
                "check-diff",
                ".",
                "--base",
                "HEAD",
                "--wards",
                wp.to_str().unwrap(),
            ])
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .expect("run scry-cli dom check-diff");
        assert_eq!(
            cli.status.code(),
            Some(2),
            "expected exit 2 for {fname}, stdout={}, stderr={}",
            String::from_utf8_lossy(&cli.stdout),
            String::from_utf8_lossy(&cli.stderr)
        );
    }
}
