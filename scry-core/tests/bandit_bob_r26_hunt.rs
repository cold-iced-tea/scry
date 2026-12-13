//! Permanent regression tests for Bandit Bob Round 26 (3 P0s):
//! - `scry-wave3-bb-r26-0010`: `dom check-diff` test-support leak gate must not exempt arbitrary
//!   crate dirs containing `test-support` or nested `target` dirs, and must fail closed on
//!   symlinked crate dirs and non-regular (FIFO) `Cargo.toml` entries.
//! - `scry-wave3-bb-r26-0011`: `fathom_dependency_graph` must record `node_cap_reached` even when
//!   `unfathomed_frontier` is full and must not break before checking Glamour neighbors or
//!   self-loops; `fathom_federated_atlas` must preserve `ThresholdKind::Crate` for intra-repo edges.
//! - `scry-wave3-bb-r26-0012`: `pierce_dependency_graph` must check `next == dst` before hitting
//!   `node_cap_reached` (never downgrading direct crossings to `Unfathomed`) and must detect
//!   self-loops when `depth >= max_depth` (e.g. `max_depth = 0`).

use scry_core::{
    check_diff_repo_with_wards_pretty, fathom_dependency_graph, fathom_federated_atlas,
    parse_git_numstat, pierce_dependency_graph, DivinationVerdict, FathomConfig, FathomDirection,
    FederatedAtlas, IndexedDependencyGraph, PierceConfig, Threshold, ThresholdKind,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-bb-r26-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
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

fn init_git_repo(root: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.name", "Test Bot"]);
    run(&["config", "user.email", "test-bot-local"]);
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "init"]);
}

// ============================================================================
// 1. scry-wave3-bb-r26-0010: dom check-diff test-support leak gate hardening
// ============================================================================

#[test]
fn bb_r26_0010_check_diff_catches_substring_test_support_dir_and_nested_target_dir() {
    let tmp = TempDirGuard::new("substring-and-target");
    let root = tmp.path();

    // Workspace root Cargo.toml
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/api-test-support-bridge\", \"crates/target\", \"crates/test-support\"]\nresolver = \"2\"\n",
    )
    .unwrap();

    // 1. Production crate whose dir name merely contains "test-support" as a substring.
    let bridge = root.join("crates/api-test-support-bridge/src");
    std::fs::create_dir_all(&bridge).unwrap();
    std::fs::write(
        root.join("crates/api-test-support-bridge/Cargo.toml"),
        "[package]\nname = \"api-test-support-bridge\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfoo-test-support = \"0.1\"\n",
    )
    .unwrap();
    std::fs::write(bridge.join("lib.rs"), "pub fn bridge() {}\n").unwrap();

    // 2. Production crate nested inside a directory named `target`.
    let nested_target = root.join("crates/target/src");
    std::fs::create_dir_all(&nested_target).unwrap();
    std::fs::write(
        root.join("crates/target/Cargo.toml"),
        "[package]\nname = \"target-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbar_test_support = \"0.1\"\n",
    )
    .unwrap();
    std::fs::write(nested_target.join("lib.rs"), "pub fn tgt() {}\n").unwrap();

    // 3. Canonical `crates/test-support` crate (exempt from non-dev leak reporting when valid TOML).
    let canonical_ts = root.join("crates/test-support/src");
    std::fs::create_dir_all(&canonical_ts).unwrap();
    std::fs::write(
        root.join("crates/test-support/Cargo.toml"),
        "[package]\nname = \"test-support\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nshared-test-support = \"0.1\"\n",
    )
    .unwrap();
    std::fs::write(canonical_ts.join("lib.rs"), "pub fn helper() {}\n").unwrap();

    // 4. Root `target/` build directory should still be ignored.
    let root_target = root.join("target/debug");
    std::fs::create_dir_all(&root_target).unwrap();
    std::fs::write(
        root_target.join("Cargo.toml"),
        "[dependencies]\nignored-test-support = \"0.1\"\n",
    )
    .unwrap();

    init_git_repo(root);

    let (json_str, ok) = check_diff_repo_with_wards_pretty(root, "HEAD", 10, 8, None)
        .expect("check_diff succeeds");
    assert!(
        !ok,
        "non-dev test-support leaks in substring-named and nested target crates must fail gate: {json_str}"
    );
    let dom: Value = serde_json::from_str(&json_str).expect("valid JSON");
    let leaks: Vec<String> = dom["hard_gates"]["non_dev_test_support_leaks"]
        .as_array()
        .expect("leaks array")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(
        leaks
            .iter()
            .any(|l| l.starts_with("crates/api-test-support-bridge/Cargo.toml:")),
        "must catch leak in crates/api-test-support-bridge: {leaks:?}"
    );
    assert!(
        leaks
            .iter()
            .any(|l| l.starts_with("crates/target/Cargo.toml:")),
        "must catch leak in crates/target: {leaks:?}"
    );
    assert!(
        !leaks
            .iter()
            .any(|l| l.starts_with("crates/test-support/Cargo.toml:")),
        "canonical crates/test-support should remain exempt: {leaks:?}"
    );
    assert!(
        !leaks.iter().any(|l| l.starts_with("target/")),
        "root target/ build dir must remain skipped: {leaks:?}"
    );
}

#[test]
fn bb_r26_0010_canonical_test_support_dir_still_fails_closed_on_malformed_toml() {
    let tmp = TempDirGuard::new("canonical-malformed");
    let root = tmp.path();

    let canonical_ts = root.join("crates/test-support/src");
    std::fs::create_dir_all(&canonical_ts).unwrap();
    std::fs::write(
        root.join("crates/test-support/Cargo.toml"),
        "[package]\nname = \"unterminated\n",
    )
    .unwrap();
    std::fs::write(canonical_ts.join("lib.rs"), "pub fn x() {}\n").unwrap();

    init_git_repo(root);

    let err = check_diff_repo_with_wards_pretty(root, "HEAD", 10, 8, None)
        .expect_err("malformed TOML in crates/test-support must fail closed");
    assert!(
        err.contains("Cargo.toml") || err.contains("unterminated") || err.contains("malformed"),
        "unexpected error: {err}"
    );
}

#[cfg(unix)]
#[test]
fn bb_r26_0010_check_diff_fails_closed_on_symlinked_crate_dir_and_fifo_cargo_toml() {
    use std::os::unix::fs::symlink;

    // 1. Symlinked crate directory inside workspace must fail closed.
    let outside = TempDirGuard::new("outside-crate");
    std::fs::write(
        outside.path().join("Cargo.toml"),
        "[package]\nname = \"sneaky\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfoo-test-support = \"0.1\"\n",
    )
    .unwrap();

    let repo1 = TempDirGuard::new("symlink-dir");
    std::fs::create_dir_all(repo1.path().join("crates")).unwrap();
    std::fs::write(
        repo1.path().join("Cargo.toml"),
        "[workspace]\nmembers = []\n",
    )
    .unwrap();
    init_git_repo(repo1.path());
    symlink(outside.path(), repo1.path().join("crates/linked-crate")).expect("create dir symlink");

    let err_sym = check_diff_repo_with_wards_pretty(repo1.path(), "HEAD", 10, 8, None)
        .expect_err("symlinked crate directory must fail closed");
    assert!(
        err_sym.contains("symlinked directory"),
        "expected symlinked directory error, got: {err_sym}"
    );

    // 2. FIFO Cargo.toml must fail closed immediately without blocking.
    let repo2 = TempDirGuard::new("fifo-manifest");
    std::fs::create_dir_all(repo2.path().join("crates/pipe-crate")).unwrap();
    std::fs::write(
        repo2.path().join("Cargo.toml"),
        "[workspace]\nmembers = []\n",
    )
    .unwrap();
    init_git_repo(repo2.path());

    let fifo_path = repo2.path().join("crates/pipe-crate/Cargo.toml");
    let status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    let err_fifo = check_diff_repo_with_wards_pretty(repo2.path(), "HEAD", 10, 8, None)
        .expect_err("FIFO Cargo.toml must fail closed");
    assert!(
        err_fifo.contains("non-regular Cargo.toml"),
        "expected non-regular Cargo.toml error, got: {err_fifo}"
    );
}

// ============================================================================
// 2. scry-wave3-bb-r26-0011: fathom_dependency_graph & fathom_federated_atlas
// ============================================================================

#[test]
fn bb_r26_0011_fathom_node_cap_checks_glamour_neighbors_self_loops_and_full_frontier() {
    // 1. Direct violating neighbor after benign sibling under max_nodes = 2 MUST be Glamour (exit 1).
    let g_glamour = IndexedDependencyGraph::from_edges(
        vec!["src".into(), "a_benign".into(), "z_bad".into()],
        &[(0, 1), (0, 2)],
        &[],
    );
    let mut violating = BTreeSet::new();
    violating.insert("z_bad".to_string());
    let cfg_glamour = FathomConfig {
        direction: FathomDirection::Forward,
        max_depth: 4,
        max_nodes: 2,
        violating_modules: violating,
        ..Default::default()
    };
    let rep_glamour = fathom_dependency_graph(&g_glamour, "src", &cfg_glamour);
    assert_eq!(
        rep_glamour.verdict,
        DivinationVerdict::Glamour,
        "violating neighbor after node cap must still yield Glamour, got {rep_glamour:?}"
    );
    assert_eq!(rep_glamour.verdict.exit_code(), 1);
    assert!(rep_glamour.glamour_nodes.contains(&"z_bad".to_string()));
    assert!(rep_glamour.visited_count <= cfg_glamour.max_nodes);
    assert!(
        rep_glamour
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("node_cap_reached")),
        "expected node_cap_reached reason alongside Glamour: {:?}",
        rep_glamour.unfathomed_reasons
    );

    // 2. Self-loop sorted after a cap-triggering neighbor MUST still set cycle_detected = true.
    let g_self = IndexedDependencyGraph::from_edges(
        vec!["a_first".into(), "b_capped".into(), "src".into()],
        &[(2, 0), (2, 1), (2, 2)],
        &[],
    );
    let cfg_self = FathomConfig {
        direction: FathomDirection::Forward,
        max_depth: 4,
        max_nodes: 2,
        ..Default::default()
    };
    let rep_self = fathom_dependency_graph(&g_self, "src", &cfg_self);
    assert!(
        rep_self.cycle_detected,
        "self-loop after node_cap_reached neighbor must still be detected"
    );
    assert_eq!(rep_self.verdict, DivinationVerdict::Unfathomed);

    // 3. When unfathomed_frontier is already full (len == max_frontier), node_cap_reached
    //    must STILL be recorded in unfathomed_reasons for subsequent truncated expansions.
    let g_full = IndexedDependencyGraph::from_edges(
        vec![
            "src".into(),
            "a_ok".into(),
            "b_cap1".into(),
            "c_cap2".into(),
            "d_from_a".into(),
        ],
        &[(0, 1), (0, 2), (0, 3), (1, 4)],
        &[],
    );
    let cfg_full = FathomConfig {
        direction: FathomDirection::Forward,
        max_depth: 4,
        max_nodes: 2, // max_frontier = 2; b_cap1 & c_cap2 fill frontier before a_ok expands
        ..Default::default()
    };
    let rep_full = fathom_dependency_graph(&g_full, "src", &cfg_full);
    assert_eq!(rep_full.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(rep_full.unfathomed_frontier.len(), 2);
    assert!(
        rep_full
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("node_cap_reached") && r.contains("`a_ok`")),
        "expected node_cap_reached summary for `a_ok` even with full frontier, got: {:?}",
        rep_full.unfathomed_reasons
    );
}

#[test]
fn bb_r26_0011_fathom_federated_atlas_preserves_crate_thresholds() {
    let raw = "COMMIT|a1|100|init\n50\t0\tcore/src/lib.rs\n40\t0\tapp/src/main.rs\n";
    let mut atlas = parse_git_numstat("fed-repo", ".", raw);
    atlas.static_deps.push(("app".into(), "core".into()));
    let mut fed = FederatedAtlas::new();
    fed.add_repo("org/fed-repo", atlas).expect("add_repo");

    let rep = fathom_federated_atlas(&fed, "org/fed-repo", "core", &FathomConfig::default());
    assert_eq!(rep.verdict, DivinationVerdict::Clear);
    assert!(
        !rep.thresholds_crossed.is_empty(),
        "expected crossed intra-repo threshold"
    );
    assert!(
        rep.thresholds_crossed
            .iter()
            .all(|t| t.kind == ThresholdKind::Crate),
        "intra-repo edges in fathom_federated_atlas must preserve ThresholdKind::Crate, got: {:?}",
        rep.thresholds_crossed
    );
}

// ============================================================================
// 3. scry-wave3-bb-r26-0012: pierce_dependency_graph node cap & max_depth=0
// ============================================================================

#[test]
fn bb_r26_0012_pierce_checks_target_before_node_cap_and_detects_self_loop_at_max_depth_zero() {
    // 1. Direct crossing `src -> dst` after earlier-sorted sibling `src -> a_benign` with max_nodes = 2
    //    MUST return Glamour (exit 1), not Unfathomed (exit 3).
    let g_sib = IndexedDependencyGraph::from_edges(
        vec!["src".into(), "a_benign".into(), "z_dst".into()],
        &[(0, 1), (0, 2)],
        &[],
    );
    let cfg_2 = PierceConfig {
        max_nodes: 2,
        ..Default::default()
    };
    let rep_sib = pierce_dependency_graph(
        &g_sib,
        &Threshold::new("src", "z_dst", ThresholdKind::Crate),
        &cfg_2,
    );
    assert_eq!(
        rep_sib.verdict,
        DivinationVerdict::Glamour,
        "direct 1-hop crossing after sibling must be Glamour under max_nodes=2: {rep_sib:?}"
    );
    assert_eq!(rep_sib.verdict.exit_code(), 1);
    assert_eq!(rep_sib.witness_paths, vec![vec!["src", "z_dst"]]);
    assert_eq!(rep_sib.cut_set, vec!["src -> z_dst"]);
    assert!(rep_sib.nodes_visited <= cfg_2.max_nodes);

    // 2. Direct crossing `src -> dst` with max_nodes = 1 MUST also return Glamour (exit 1).
    let g_direct = IndexedDependencyGraph::from_edges(
        vec!["src".into(), "dst".into()],
        &[(0, 1)],
        &[],
    );
    let cfg_1 = PierceConfig {
        max_nodes: 1,
        ..Default::default()
    };
    let rep_direct = pierce_dependency_graph(
        &g_direct,
        &Threshold::new("src", "dst", ThresholdKind::Crate),
        &cfg_1,
    );
    assert_eq!(rep_direct.verdict, DivinationVerdict::Glamour);
    assert_eq!(rep_direct.witness_paths, vec![vec!["src", "dst"]]);
    assert!(rep_direct.nodes_visited <= cfg_1.max_nodes);

    // 3. 2-hop crossing from an already-queued node (`src -> a -> dst`, with sibling `src -> b`
    //    hitting node_cap_reached) MUST still be discovered as Glamour under max_nodes = 2.
    let g_2hop = IndexedDependencyGraph::from_edges(
        vec!["src".into(), "a".into(), "b".into(), "dst".into()],
        &[(0, 1), (0, 2), (1, 3)],
        &[],
    );
    let rep_2hop = pierce_dependency_graph(
        &g_2hop,
        &Threshold::new("src", "dst", ThresholdKind::Crate),
        &cfg_2,
    );
    assert_eq!(rep_2hop.verdict, DivinationVerdict::Glamour);
    assert_eq!(rep_2hop.witness_paths, vec![vec!["src", "a", "dst"]]);
    assert!(rep_2hop.nodes_visited <= cfg_2.max_nodes);

    // 4. Self-loop `src -> src` queried with `src == dst` and `max_depth = 0` MUST set
    //    `cycle_detected = true` and emit `depth_cap_reached` (`Unfathomed`).
    let g_self = IndexedDependencyGraph::from_edges(vec!["src".into()], &[(0, 0)], &[]);
    let cfg_d0 = PierceConfig {
        max_depth: 0,
        ..Default::default()
    };
    let rep_self_eq = pierce_dependency_graph(
        &g_self,
        &Threshold::new("src", "src", ThresholdKind::Crate),
        &cfg_d0,
    );
    assert!(
        rep_self_eq.cycle_detected,
        "self-loop at max_depth=0 must set cycle_detected=true"
    );
    assert_eq!(rep_self_eq.verdict, DivinationVerdict::Unfathomed);
    assert!(
        rep_self_eq
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("depth_cap_reached")),
        "expected depth_cap_reached at max_depth=0: {:?}",
        rep_self_eq.unfathomed_reasons
    );

    // 5. Self-loop `src -> src` queried with `src != dst` and `max_depth = 0` MUST also set
    //    `cycle_detected = true` while remaining `Clear`.
    let g_self_other = IndexedDependencyGraph::from_edges(
        vec!["src".into(), "other".into()],
        &[(0, 0)],
        &[],
    );
    let rep_self_ne = pierce_dependency_graph(
        &g_self_other,
        &Threshold::new("src", "other", ThresholdKind::Crate),
        &cfg_d0,
    );
    assert!(
        rep_self_ne.cycle_detected,
        "self-loop on src at max_depth=0 must set cycle_detected=true even when src != dst"
    );
    assert_eq!(rep_self_ne.verdict, DivinationVerdict::Clear);
}
