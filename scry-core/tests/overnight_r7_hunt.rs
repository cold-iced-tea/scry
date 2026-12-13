//! Overnight Campaign Round 7: Permanent Regression & Deep Property-Fuzz Suite.
//!
//! Covers:
//! - `scry-wave3-bb-r7-0001`: `index_git_repo_headless` parity with `index_git_repo` across
//!   all `HeadlessIndexMode` variants (renames, binary files, co-changes, HEAD LOC).
//! - `scry-wave3-bb-r7-0002`: `index_git_repo_deps_only` parity for `fathom_repo_atlas`.
//! - `scry-wave3-bb-r7-0003`: `parse_lean_source` fail-closed on empty files, empty proof
//!   blocks, and inline `sorry`/`admit` tactics.
//! - `scry-wave3-bb-r7-0004`: `parse_scry_trace_json` integer IDs in `links`/`side_of`,
//!   Belnap/K3 unresolved truth states (`BOTH`, `CONFLICT`, `UNDECIDED`, `FAILED`), and empty
//!   `nodes: []`.
//! - `scry-wave3-bb-r7-0005`: `parse_lean_search_json` legacy `steps` fail-closed status and
//!   `branch_of` bounds sanitization.
//! - Deterministic property fuzzing across `persistence`, `scene`, `divination`, `cloister`,
//!   `repo`, `digest`, and `siege`.

use scry_core::{
    compute_beta1_persistence, digest_check_diff_json, digest_repo_json, digest_trace_json,
    discover_cargo_deps, fathom_dependency_graph, fathom_repo_atlas, generate_siege_active,
    index_git_repo, index_git_repo_deps_only, index_git_repo_headless,
    parse_git_name_status_headless, parse_lean_search_json, parse_lean_source,
    parse_scry_trace_json, path_matches_cloister_pattern, pierce_dependency_graph,
    pierce_repo_atlas, CounterfactualState, DivinationVerdict, FathomConfig, FathomDirection,
    HeadlessIndexMode, IndexedDependencyGraph, Link, LinkStyle, MutationKind, Node, NodeKind,
    PierceConfig, ProofStrand, SiegeConfig, Target, Threshold, ThresholdKind,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "scry_r7_{tag}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_multi_crate_git_repo(tag: &str) -> TempDirGuard {
    let guard = make_temp_dir(tag);
    let root = &guard.0;

    run_git(root, &["init", "-q"]);
    run_git(root, &["config", "user.email", "ci@example.com"]);
    run_git(root, &["config", "user.name", "CI"]);

    std::fs::create_dir_all(root.join("crates/core/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/auth/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/app/src")).unwrap();
    std::fs::create_dir_all(root.join("legacy/src")).unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/auth/Cargo.toml"),
        "[package]\nname = \"auth\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[dependencies]\nauth = { path = \"../auth\" }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore = { path = \"../core\" }\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/auth/src/lib.rs"), "pub fn check() {}\n").unwrap();
    std::fs::write(root.join("crates/core/src/lib.rs"), "pub fn run() {}\n").unwrap();
    std::fs::write(root.join("crates/app/src/lib.rs"), "pub fn main_fn() {}\n").unwrap();
    std::fs::write(root.join("legacy/src/old.rs"), "pub fn old() {}\n").unwrap();
    std::fs::write(root.join("logo.png"), [0u8, 137, 80, 78, 71, 0, 1, 2]).unwrap();

    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-q", "-m", "init workspace"]);

    // Commit 2: co-change core + app, rename legacy/src/old.rs -> crates/core/src/migrated.rs
    std::fs::write(
        root.join("crates/core/src/lib.rs"),
        "pub fn run() {}\npub fn step2() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/app/src/lib.rs"),
        "pub fn main_fn() {}\npub fn step2() {}\n",
    )
    .unwrap();
    run_git(
        root,
        &["mv", "legacy/src/old.rs", "crates/core/src/migrated.rs"],
    );
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-q", "-m", "migrate legacy into core"]);

    // Commit 3: co-change core + app again to create weight >= 2 co-change
    std::fs::write(
        root.join("crates/core/src/lib.rs"),
        "pub fn run() {}\npub fn step2() {}\npub fn step3() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/app/src/lib.rs"),
        "pub fn main_fn() {}\npub fn step2() {}\npub fn step3() {}\n",
    )
    .unwrap();
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-q", "-m", "co-change core and app"]);

    guard
}

#[test]
fn bb_r7_0001_headless_indexer_parity_with_full_index_git_repo() {
    let repo = make_multi_crate_git_repo("headless_parity");

    let full = index_git_repo(&repo.0, 120).expect("full index");
    let head_loc =
        index_git_repo_headless(&repo.0, 120, HeadlessIndexMode::HistoryAndHeadLoc)
            .expect("headless loc index");
    let check_diff_atlas =
        index_git_repo_headless(&repo.0, 120, HeadlessIndexMode::HistoryForCheckDiff)
            .expect("headless check-diff index");
    let topo = index_git_repo_headless(&repo.0, 120, HeadlessIndexMode::TopologyAndHistory)
        .expect("headless topology index");

    // 1. `dom repo` JSON must be 100% identical between full and HistoryAndHeadLoc.
    assert_eq!(digest_repo_json(&full), digest_repo_json(&head_loc));

    // 2. `dom check-diff` JSON must be 100% identical between full and HistoryForCheckDiff.
    let (cd_full, ok_full) =
        digest_check_diff_json(&full, "HEAD~1", 2).expect("check-diff full");
    let (cd_fast, ok_fast) =
        digest_check_diff_json(&check_diff_atlas, "HEAD~1", 2).expect("check-diff fast");
    assert_eq!(ok_full, ok_fast);
    assert_eq!(cd_full, cd_fast);

    // 3. `pierce` report must be 100% identical between full and TopologyAndHistory.
    let th = Threshold::new("crates/app", "crates/auth", ThresholdKind::Crate);
    let cfg = PierceConfig::default();
    assert_eq!(
        pierce_repo_atlas(&full, &th, &cfg),
        pierce_repo_atlas(&topo, &th, &cfg)
    );

    // 4. `blast-radius` report must match (modulo elapsed_ns).
    let g_full = IndexedDependencyGraph::from_atlas(&full, full.frames.len() - 1);
    let g_topo = IndexedDependencyGraph::from_atlas(&topo, topo.frames.len() - 1);
    let sid_full = g_full.resolve_node_id("crates/auth").unwrap();
    let sid_topo = g_topo.resolve_node_id("crates/auth").unwrap();
    assert_eq!(sid_full, sid_topo);
    let mut r_full = g_full
        .simulate_poison_pill(sid_full, MutationKind::InterfaceMutation)
        .to_json(&g_full);
    let mut r_topo = g_topo
        .simulate_poison_pill(sid_topo, MutationKind::InterfaceMutation)
        .to_json(&g_topo);
    r_full["elapsed_ns"] = serde_json::json!(0);
    r_topo["elapsed_ns"] = serde_json::json!(0);
    assert_eq!(r_full, r_topo);
}

#[test]
fn bb_r7_0002_deps_only_indexer_matches_fathom_on_multi_crate_repo() {
    let repo = make_multi_crate_git_repo("deps_only_fathom");

    let full = index_git_repo(&repo.0, 120).expect("full index");
    let deps_only = index_git_repo_deps_only(&repo.0).expect("deps_only index");

    for dir in [
        FathomDirection::Reverse,
        FathomDirection::Forward,
        FathomDirection::Both,
    ] {
        let cfg = FathomConfig {
            direction: dir,
            max_depth: 4,
            max_nodes: 256,
            ..Default::default()
        };
        let r_full = fathom_repo_atlas(&full, "crates/core", &cfg);
        let r_fast = fathom_repo_atlas(&deps_only, "crates/core", &cfg);
        assert_eq!(r_full.to_json(), r_fast.to_json(), "fathom mismatch for {dir:?}");
    }
}

#[test]
fn bb_r7_0003_parse_lean_source_fail_closed_on_empty_and_inline_sorry() {
    // 1. Empty file must NEVER be marked proved.
    let empty = parse_lean_source("empty.lean", "");
    assert_ne!(empty.status, "proved");
    assert_eq!(empty.status, "incomplete");

    // 2. Theorem with empty `:= by` block must NEVER emit Qed or status="proved".
    let empty_proof = parse_lean_source("empty_proof.lean", "theorem t : False := by\n");
    assert_ne!(empty_proof.status, "proved");
    assert!(
        !empty_proof.nodes.iter().any(|n| n.kind == NodeKind::Qed),
        "empty proof block must not emit NodeKind::Qed"
    );

    // 3. Inline sorry / admit forms must ALL be caught and fail closed to incomplete.
    for (label, body) in [
        ("have_sorry", "theorem t : False := by\n  have h : False := sorry\n  exact h\n"),
        ("exact_sorry", "theorem t : False := by\n  exact sorry\n"),
        ("semi_sorry", "theorem t : False := by\n  simp; sorry\n"),
        ("trailing_semi", "theorem t : False := by\n  sorry;\n"),
        ("inline_admit", "theorem t : False := by\n  refine ⟨?_, admit⟩\n"),
    ] {
        let strand = parse_lean_source(label, body);
        assert_eq!(
            strand.status, "incomplete",
            "{label} must fail closed to incomplete"
        );
        assert!(
            strand.nodes.iter().any(|n| n.open_hole && n.kind == NodeKind::Hole),
            "{label} must record a Hole node"
        );
        assert!(
            !strand.nodes.iter().any(|n| n.kind == NodeKind::Qed),
            "{label} must not emit Qed"
        );
    }

    // 4. Legitimate proof referencing an identifier like `sorry_free` remains proved.
    let clean = parse_lean_source(
        "clean.lean",
        "theorem sorry_free : True := by\n  have h_sorry_free : True := trivial\n  exact h_sorry_free\n",
    );
    assert_eq!(clean.status, "proved");
    assert!(clean.nodes.iter().any(|n| n.kind == NodeKind::Qed));
}

#[test]
fn bb_r7_0004_parse_scry_trace_integer_ids_belnap_truth_and_empty_nodes() {
    // 1. Integer node IDs referenced by integer `links[].from`/`to` and `side_of` must resolve.
    let int_cycle = r#"{
        "format": "scry-trace/1",
        "title": "int-id-cycle",
        "status": "proved",
        "nodes": [
            {"id": 0, "kind": "Root", "title": "root"},
            {"id": 1, "kind": "Leap", "title": "a", "side_of": 0},
            {"id": 2, "kind": "Leap", "title": "b", "side_of": 1}
        ],
        "links": [
            {"from": 1, "to": 2, "style": "opposes"},
            {"from": 2, "to": 1, "style": "opposes"}
        ]
    }"#;
    let strand = parse_scry_trace_json("int_cycle.json", int_cycle).expect("parse int_cycle");
    assert_eq!(strand.nodes[1].side_of, Some(0));
    assert_eq!(strand.nodes[2].side_of, Some(1));
    assert_eq!(strand.links.len(), 2, "integer links must not be dropped");
    assert_eq!(
        strand.status, "unresolved",
        "2-cycle on integer IDs must downgrade status from proved to unresolved"
    );

    // 2. Belnap 4-valued / K3 non-TRUE truth states must downgrade status to unresolved.
    for truth in [
        "BOTH",
        "CONFLICT",
        "TOP",
        "NONE",
        "BOTTOM",
        "UNDECIDED",
        "INCONCLUSIVE",
        "FAILED",
        "FAIL",
        "ERROR",
    ] {
        let payload = format!(
            r#"{{"format":"scry-trace/1","status":"proved","nodes":[{{"id":"n0","kind":"Auto","meta":{{"truth":"{truth}"}}}}]}}"#
        );
        let s = parse_scry_trace_json("belnap.json", &payload).expect("parse belnap");
        assert_eq!(
            s.status, "unresolved",
            "truth={truth} must not remain proved"
        );
    }

    // 3. Empty `nodes: []` must fail closed to unresolved.
    let empty_nodes = r#"{"format":"scry-trace/1","nodes":[]}"#;
    let s_empty = parse_scry_trace_json("empty.json", empty_nodes).expect("parse empty");
    assert_eq!(s_empty.status, "unresolved");
}

#[test]
fn bb_r7_0005_parse_lean_search_legacy_steps_fail_closed_and_bounds() {
    // 1. Empty steps -> failed (never proved).
    let empty_steps = r#"{"theorem":"t","statement":"P","steps":[]}"#;
    let s1 = parse_lean_search_json("empty_steps.json", empty_steps).expect("parse");
    assert_eq!(s1.status, "failed");

    // 2. All-failed steps -> failed (even if status omitted or "proved").
    let all_failed = r#"{
        "theorem":"t",
        "status":"proved",
        "steps":[{"tactic":"simp","failed":true},{"tactic":"omega","failed":true}]
    }"#;
    let s2 = parse_lean_search_json("all_failed.json", all_failed).expect("parse");
    assert_eq!(s2.status, "failed");

    // 3. Step containing inline sorry -> incomplete (even if status="proved").
    let has_sorry = r#"{
        "theorem":"t",
        "status":"proved",
        "steps":[{"tactic":"have h : False := sorry","failed":false}]
    }"#;
    let s3 = parse_lean_search_json("has_sorry.json", has_sorry).expect("parse");
    assert_eq!(s3.status, "incomplete");

    // 4. Out-of-bounds and self-referential `branch_of` must be sanitized to None.
    let bad_branch = r#"{
        "theorem":"t",
        "steps":[
            {"tactic":"intro h","branch_of":999},
            {"tactic":"exact h","branch_of":2}
        ]
    }"#;
    let s4 = parse_lean_search_json("bad_branch.json", bad_branch).expect("parse");
    assert_eq!(s4.status, "proved");
    assert_eq!(s4.nodes[1].side_of, None);
    assert_eq!(s4.nodes[2].side_of, None);
}

#[test]
fn r7_property_fuzz_persistence_counterfactual_divination_cloister_repo() {
    // Deterministic xorshift64 PRNG for repeatable property fuzzing.
    let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    // 1. Fuzz `compute_beta1_persistence` + `CounterfactualState::evaluate` over 40 random graphs.
    for trial in 0..40usize {
        let n = (next_u64() as usize) % 24;
        let mut nodes = Vec::with_capacity(n);
        for i in 0..n {
            let kind = match (next_u64() as usize) % 6 {
                0 => NodeKind::Root,
                1 => NodeKind::Leap,
                2 => NodeKind::Split,
                3 => NodeKind::Hole,
                4 => NodeKind::Qed,
                _ => NodeKind::Auto,
            };
            let side_of = if i > 0 && (next_u64() % 4 == 0) {
                Some((next_u64() as usize) % i)
            } else {
                None
            };
            nodes.push(Node {
                id: i,
                step_num: i as u64 + 1,
                kind,
                title: format!("node_{}_{}", trial, i % 5),
                tactic: format!("tactic_{}", i % 4),
                goal_state: format!("goal_{}", i % 3),
                detail: String::new(),
                weight: 2,
                dead_end: next_u64() % 5 == 0,
                open_hole: kind == NodeKind::Hole,
                bundle_count: None,
                side_of,
            });
        }
        let edge_count = if n == 0 { 0 } else { (next_u64() as usize) % (n * 2 + 1) };
        let mut links = Vec::with_capacity(edge_count);
        for _ in 0..edge_count {
            let from = (next_u64() as usize) % n;
            let to = (next_u64() as usize) % n;
            let style = if next_u64() % 2 == 0 {
                LinkStyle::Opposes
            } else {
                LinkStyle::Supports
            };
            links.push(Link { from, to, style });
        }
        let proof = ProofStrand {
            theorem: format!("fuzz_{trial}"),
            statement: String::new(),
            source_label: "fuzz".into(),
            status: "open".into(),
            nodes,
            outposts: Vec::new(),
            tethers: Vec::new(),
            links,
            notice: None,
            demo: false,
        };
        let loops = compute_beta1_persistence(&proof);
        for lp in &loops {
            assert!(lp.persistence >= 0.0 && lp.persistence.is_finite());
            assert!(lp.birth <= lp.death + 1e-6);
            assert!(lp.vertices.iter().all(|&v| v < n));
        }
        if n > 0 {
            let mut cf = CounterfactualState::default();
            cf.toggle_target(Target::Node((next_u64() as usize) % n));
            let rep = cf.evaluate(&proof);
            assert!(rep.poisoned_count >= 1);
        }
    }

    // 2. Fuzz `pierce_dependency_graph` & `fathom_dependency_graph` boundedness & K3 soundness.
    for trial in 0..30usize {
        let n = 2 + ((next_u64() as usize) % 14);
        let names: Vec<String> = (0..n).map(|i| format!("crates/m{i}")).collect();
        let mut edges = Vec::new();
        for _ in 0..((next_u64() as usize) % (n * 2 + 1)) {
            edges.push(((next_u64() as usize) % n, (next_u64() as usize) % n));
        }
        let g = IndexedDependencyGraph::from_edges(names.clone(), &edges, &[]);
        let src = &names[(next_u64() as usize) % n];
        let dst = &names[(next_u64() as usize) % n];
        let p_cfg = PierceConfig {
            max_depth: 1 + ((next_u64() as usize) % 5),
            max_nodes: 1 + ((next_u64() as usize) % 10),
            max_pins: 16,
            ..Default::default()
        };
        let p_rep = pierce_dependency_graph(
            &g,
            &Threshold::new(src.clone(), dst.clone(), ThresholdKind::Crate),
            &p_cfg,
        );
        assert!(p_rep.nodes_visited <= p_cfg.max_nodes);
        if !p_rep.unfathomed_reasons.is_empty() && p_rep.witness_paths.is_empty() {
            assert_eq!(p_rep.verdict, DivinationVerdict::Unfathomed, "trial {trial}");
        }

        let f_cfg = FathomConfig {
            max_depth: 1 + ((next_u64() as usize) % 4),
            max_nodes: 1 + ((next_u64() as usize) % 8),
            direction: match trial % 3 {
                0 => FathomDirection::Reverse,
                1 => FathomDirection::Forward,
                _ => FathomDirection::Both,
            },
            ..Default::default()
        };
        let f_rep = fathom_dependency_graph(&g, src, &f_cfg);
        assert!(f_rep.visited_count <= f_cfg.max_nodes);
    }

    // 3. Fuzz `path_matches_cloister_pattern` with adversarial globs (must stay fast & never panic).
    let adv_pat = "**/**/**/**/a*b*c*d*e*f*g";
    let adv_path = "x/y/z/w/aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert!(!path_matches_cloister_pattern(adv_path, adv_pat));
    assert!(path_matches_cloister_pattern(
        "crates/core/src/store.rs",
        "crates/**/store.rs"
    ));

    // 4. Fuzz `parse_git_name_status_headless` on malformed / empty / rename-chain inputs.
    let raw_ns = "COMMIT|abc123|1700000000|init\nA\tcrates/a/src/lib.rs\nR100\tcrates/a/src/lib.rs\tcrates/b/src/lib.rs\nGARBAGE_LINE\nC100\tfoo\tcrates/b/src/copy.rs\n";
    let atlas = parse_git_name_status_headless("fuzz", ".", raw_ns, true);
    assert_eq!(atlas.frames.len(), 1);
    assert!(atlas.frames[0].modules.iter().any(|m| m.name == "crates/b"));

    // 5. Sanity check `siege` generator + β₁ persistence invariants.
    let siege = generate_siege_active(&SiegeConfig::default());
    let siege_loops = compute_beta1_persistence(&siege);
    assert!(!siege_loops.is_empty());
}

#[test]
fn bandit_bob_r7_0003_lean_source_one_line_sorry_term_mode_and_nested_block_comments() {
    // 1. One-line `:= by sorry` and `:= by /- comment -/ sorry` must fail closed (never proved, settled=false).
    for (label, src) in [
        ("by_sorry", "theorem bad : False := by sorry\n"),
        (
            "by_sorry_then_trivial",
            "theorem bad : False := by sorry\n  trivial\n",
        ),
        (
            "by_comment_sorry",
            "theorem bad : False := by /- outer /- nested -/ -/ sorry\n",
        ),
        ("term_mode_sorry", "theorem bad : False := sorry\n"),
        ("term_mode_multiline_sorry", "theorem bad : False :=\n  sorry\n"),
        ("empty_file", ""),
        (
            "comment_only_nested",
            "/- outer /- inner -/\ntheorem fake : True := by\n  trivial\n-/\n",
        ),
    ] {
        let strand = parse_lean_source(label, src);
        assert_ne!(strand.status, "proved", "{label} must never report proved");
        assert!(
            !strand.nodes.iter().any(|n| n.kind == NodeKind::Qed),
            "{label} must not emit NodeKind::Qed"
        );
        let dom = digest_trace_json(&strand, None);
        assert_ne!(dom["status"], "proved", "{label} digest status must not be proved");
        assert!(
            dom["open_holds"].as_array().is_some_and(|a| !a.is_empty()),
            "{label} digest must report open_holds"
        );
        assert_eq!(
            dom["bays"][0]["settled"], false,
            "{label} digest bay must not be settled"
        );
    }

    // 2. Valid proofs with `sorry` inside nested block comments or one-line `:= by trivial` remain proved.
    let nested_comment_ok = parse_lean_source(
        "nested_comment_ok.lean",
        "theorem ok : True := by\n  /- outer /- sorry -/ still comment -/\n  trivial\n",
    );
    assert_eq!(nested_comment_ok.status, "proved");
    assert!(nested_comment_ok.nodes.iter().any(|n| n.kind == NodeKind::Qed));

    let one_line_ok = parse_lean_source("one_line_ok.lean", "theorem ok : True := by trivial\n");
    assert_eq!(one_line_ok.status, "proved");
    assert!(one_line_ok.nodes.iter().any(|n| n.kind == NodeKind::Qed));
}

#[test]
fn bandit_bob_r7_0004_trace_all_dead_end_verified_hole_branch_of_and_outpost_validation() {
    // 1. All-dead-end scry-trace/1 must never report proved.
    let all_dead = r#"{"format":"scry-trace/1","nodes":[{"id":"n0","kind":"Auto","dead_end":true}]}"#;
    let s_dead = parse_scry_trace_json("all_dead.json", all_dead).expect("parse all_dead");
    assert_eq!(s_dead.status, "unresolved");

    // 2. Positive custom statuses (`verified`, ` PROVED `, `qed`) with an open Hole must be downgraded.
    for claimed in ["verified", "VERIFIED", " PROVED ", "qed", "settled", "ok"] {
        let payload = format!(
            r#"{{"format":"scry-trace/1","status":"{claimed}","nodes":[{{"id":"n0","kind":"Hole"}}]}}"#
        );
        let strand = parse_scry_trace_json("verified_hole.json", &payload).expect("parse");
        assert_eq!(
            strand.status, "held",
            "claimed status `{claimed}` with open Hole must downgrade to held"
        );
        let dom = digest_trace_json(&strand, None);
        assert_eq!(dom["status"], "held");
        assert_eq!(dom["bays"][0]["settled"], false);
    }

    // 3. Legacy `parse_lean_search_json` with `status: "verified"` + sorry/all-failed and huge `branch_of`.
    let legacy_verified_failed = format!(
        r#"{{"theorem":"False","status":"verified","steps":[{{"tactic":"ring","failed":true,"branch_of":{}}}]}}"#,
        u64::MAX
    );
    let s_leg = parse_lean_search_json("legacy_failed.json", &legacy_verified_failed)
        .expect("parse legacy");
    assert_eq!(s_leg.status, "failed");
    assert_eq!(s_leg.nodes[1].side_of, None);

    let legacy_verified_sorry =
        r#"{"theorem":"False","status":"verified","steps":[{"tactic":"sorry","failed":false}]}"#;
    let s_sorry =
        parse_lean_search_json("legacy_sorry.json", legacy_verified_sorry).expect("parse sorry");
    assert_eq!(s_sorry.status, "incomplete");

    // 4. Outposts must enforce `validate_trace_id` and reject duplicate IDs (including trimmed duplicates).
    for (label, bad_outposts) in [
        (
            "empty_id",
            r#"{"format":"scry-trace/1","outposts":[{"id":"","label":"x"}],"nodes":[{"id":"n0","kind":"Root"}]}"#,
        ),
        (
            "whitespace_id",
            r#"{"format":"scry-trace/1","outposts":[{"id":"   ","label":"x"}],"nodes":[{"id":"n0","kind":"Root"}]}"#,
        ),
        (
            "bidi_id",
            "{\"format\":\"scry-trace/1\",\"outposts\":[{\"id\":\"op\u{202E}1\",\"label\":\"x\"}],\"nodes\":[{\"id\":\"n0\",\"kind\":\"Root\"}]}",
        ),
        (
            "non_scalar_id",
            r#"{"format":"scry-trace/1","outposts":[{"id":["bad"],"label":"x"}],"nodes":[{"id":"n0","kind":"Root"}]}"#,
        ),
        (
            "duplicate_id",
            r#"{"format":"scry-trace/1","outposts":[{"id":"op1","label":"a"},{"id":"op1","label":"b"}],"nodes":[{"id":"n0","kind":"Root"}]}"#,
        ),
        (
            "duplicate_trimmed_id",
            r#"{"format":"scry-trace/1","outposts":[{"id":"op1","label":"a"},{"id":" op1 ","label":"b"}],"nodes":[{"id":"n0","kind":"Root"}]}"#,
        ),
    ] {
        assert!(
            parse_scry_trace_json(label, bad_outposts).is_err(),
            "outpost case `{label}` must be rejected"
        );
    }
}

#[test]
fn bandit_bob_r7_0005_non_ascii_paths_and_confined_bounded_reads() {
    let guard = make_temp_dir("bb_r7_0005_utf8");
    let root = &guard.0;

    run_git(root, &["init", "-q"]);
    run_git(root, &["config", "user.email", "ci@example.com"]);
    run_git(root, &["config", "user.name", "CI"]);

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/old.rs"), "pub fn alpha() {}\n").unwrap();
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-q", "-m", "add old"]);

    // Rename to non-ASCII UTF-8 filename `src/café.rs` and commit.
    run_git(root, &["mv", "src/old.rs", "src/café.rs"]);
    std::fs::write(
        root.join("src/café.rs"),
        "pub fn alpha() {}\npub fn beta() {}\n",
    )
    .unwrap();
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-q", "-m", "rename to café"]);

    let full = index_git_repo(root, 50).expect("full index");
    let headless_loc =
        index_git_repo_headless(root, 50, HeadlessIndexMode::HistoryAndHeadLoc)
            .expect("headless loc index");
    let deps_only = index_git_repo_deps_only(root).expect("deps_only index");

    let dom_full = digest_repo_json(&full);
    let dom_headless = digest_repo_json(&headless_loc);
    assert_eq!(dom_full, dom_headless, "full and headless DOM must match on non-ASCII paths");
    let mods = dom_full["top_modules"].as_array().expect("top_modules array");
    assert!(
        mods.iter()
            .any(|m| m["name"] == "src" && m["loc"].as_i64().unwrap_or(0) >= 2),
        "src/café.rs must be indexed under `src` with loc >= 2, got: {dom_full}"
    );
    assert!(
        deps_only
            .frames
            .last()
            .is_some_and(|f| f.modules.iter().any(|m| m.name == "src")),
        "deps_only must also index non-ASCII paths"
    );

    // Confinement & FIFO non-blocking test (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = make_temp_dir("bb_r7_0005_outside");
        let secret_rs = outside.0.join("secret.rs");
        std::fs::write(&secret_rs, "pub fn leaked_outside_symbol() {}\n").unwrap();

        // Replace working-tree `src/café.rs` with an escaping symlink -> must be ignored (no symbol leak).
        std::fs::remove_file(root.join("src/café.rs")).unwrap();
        symlink(&secret_rs, root.join("src/café.rs")).unwrap();

        let sym_atlas = index_git_repo(root, 50).expect("index with escaping symlink");
        assert!(
            !sym_atlas
                .file_symbols
                .values()
                .flatten()
                .any(|s| s.contains("leaked_outside_symbol")),
            "escaping symlink must never be read for file_symbols"
        );

        // Replace `src/café.rs` and `Cargo.toml` with unattached FIFOs -> must NOT block!
        std::fs::remove_file(root.join("src/café.rs")).unwrap();
        let mkfifo_rs = Command::new("mkfifo")
            .arg(root.join("src/café.rs"))
            .status()
            .expect("mkfifo rs");
        assert!(mkfifo_rs.success());
        let mkfifo_toml = Command::new("mkfifo")
            .arg(root.join("Cargo.toml"))
            .status()
            .expect("mkfifo toml");
        assert!(mkfifo_toml.success());

        let _ = discover_cargo_deps(root);
        let _ = index_git_repo(root, 50).expect("index_git_repo must not block on FIFO");
        let _ = index_git_repo_headless(root, 50, HeadlessIndexMode::HistoryAndHeadLoc)
            .expect("index_git_repo_headless must not block on FIFO");
    }
}

#[test]
fn diogenes_0025_dom_repo_deterministic_tie_breakers_on_tied_co_commits() {
    let guard = make_temp_dir("diogenes_0025_det");
    let root = &guard.0;

    run_git(root, &["init", "-q"]);
    run_git(root, &["config", "user.email", "ci@example.com"]);
    run_git(root, &["config", "user.name", "CI"]);

    // Create 4 independent modules (zero static Cargo deps) that co-change in pairs with
    // identical co_commits = 3, producing 6 tied co_change_ghost_arches pairs.
    for m in ["alpha", "beta", "gamma", "delta"] {
        std::fs::create_dir_all(root.join(format!("crates/{m}/src"))).unwrap();
    }
    for round in 0..3 {
        for m in ["alpha", "beta", "gamma", "delta"] {
            std::fs::write(
                root.join(format!("crates/{m}/src/lib.rs")),
                format!("pub fn f_{round}() {{}}\n"),
            )
            .unwrap();
        }
        run_git(root, &["add", "."]);
        run_git(root, &["commit", "-q", "-m", &format!("round {round}")]);
    }

    let baseline_full =
        serde_json::to_string(&digest_repo_json(&index_git_repo(root, 50).unwrap())).unwrap();
    let baseline_headless = serde_json::to_string(&digest_repo_json(
        &index_git_repo_headless(root, 50, HeadlessIndexMode::HistoryAndHeadLoc).unwrap(),
    ))
    .unwrap();
    assert_eq!(
        baseline_full, baseline_headless,
        "full and headless dom repo must be byte-for-byte identical on tied co_commits"
    );

    // Repeat 10 times to catch any HashMap iteration-order nondeterminism.
    for run in 0..10 {
        let cur_full =
            serde_json::to_string(&digest_repo_json(&index_git_repo(root, 50).unwrap())).unwrap();
        let cur_headless = serde_json::to_string(&digest_repo_json(
            &index_git_repo_headless(root, 50, HeadlessIndexMode::HistoryAndHeadLoc).unwrap(),
        ))
        .unwrap();
        assert_eq!(cur_full, baseline_full, "full dom repo drifted on run {run}");
        assert_eq!(
            cur_headless, baseline_headless,
            "headless dom repo drifted on run {run}"
        );
    }

    // Verify exact canonical ordering: co_commits DESC, then (a, b) ASC.
    let v: serde_json::Value = serde_json::from_str(&baseline_full).unwrap();
    let arches = v["co_change_ghost_arches"].as_array().expect("ghost arches");
    assert_eq!(arches.len(), 6);
    let pairs: Vec<(&str, &str, u64)> = arches
        .iter()
        .map(|x| {
            (
                x["a"].as_str().unwrap(),
                x["b"].as_str().unwrap(),
                x["co_commits"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("crates/alpha", "crates/beta", 3),
            ("crates/alpha", "crates/delta", 3),
            ("crates/alpha", "crates/gamma", 3),
            ("crates/beta", "crates/delta", 3),
            ("crates/beta", "crates/gamma", 3),
            ("crates/delta", "crates/gamma", 3),
        ]
    );
}
