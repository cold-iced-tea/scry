//! Bandit Bob Round 16 P0/P1 regression suite:
//! - `scry-wave3-bb-r16-0001` (P0): `unwrap_summonr_envelope` fails closed on `ok: false` (or any
//!   non-true `ok`) even when `format`/`schema_version` is present alongside it, and
//!   `validate_safe_label` (plus `lean` trace ID validation) rejects `U+2028`, `U+2029`,
//!   `U+061C`, `U+00AD`, and Unicode Tags (`U+E0000..=U+E007F`).
//! - `scry-wave3-bb-r16-0002` (P0): `IndexedDependencyGraph::from_atlas` confines `Cargo.toml`
//!   reads strictly inside the repo root, rejecting `..` traversal, symlinked module dirs,
//!   symlinked `Cargo.toml` files, FIFOs, and oversized manifests.
//! - `scry-wave3-bb-r16-0003` (P1): `compute_beta1_persistence` traces actual forward-reachable
//!   paths for backward `Supports` helices without falsely marking unrelated side-branch nodes,
//!   includes forward `Supports` edges in Tarjan SCC, extracts overlapping cycles in `SCC > 6`
//!   while staying fast on 1,000-node rings, and maps non-sequential `Node.id`s consistently.

use scry_core::actuarial::parse_actuarial_json;
use scry_core::cloister::MAX_INPUT_BYTES;
use scry_core::fault_lines::digest_fault_lines_json;
use scry_core::lapse::parse_summonr_lapse_json;
use scry_core::lean::parse_scry_trace_json;
use scry_core::persistence::compute_beta1_persistence;
use scry_core::petition::parse_petition_brief_json;
use scry_core::poison_pill::IndexedDependencyGraph;
use scry_core::repo::{CommitFrame, ModuleKind, ModuleSnapshot, RepoAtlas};
use scry_core::scene::{Link, LinkStyle, Node, NodeKind, ProofStrand};
use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(prefix: &str) -> std::path::PathBuf {
    let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "scry-bb-r16-{prefix}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(std::path::PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn bb_r16_0001_envelope_ok_false_with_format_and_unicode_format_chars_fail_closed() {
    // 1. Actuarial payload with `ok: false` alongside `format` MUST fail closed.
    let actuarial_ok_false = r#"{
        "ok": false,
        "format": "summonr-actuarial/1",
        "forfeits": [],
        "wards": []
    }"#;
    let err = parse_actuarial_json(actuarial_ok_false)
        .expect_err("ok: false alongside format must fail closed");
    assert!(
        err.contains("ok: false"),
        "expected ok: false error, got: {err}"
    );

    // Non-boolean `ok` alongside `schema_version` MUST also fail closed.
    let actuarial_ok_str = r#"{
        "ok": "true",
        "schema_version": 1,
        "format": "summonr-actuarial/1",
        "forfeits": [],
        "wards": []
    }"#;
    assert!(
        parse_actuarial_json(actuarial_ok_str).is_err(),
        "non-boolean ok alongside schema_version must fail closed"
    );

    // Petition, lapse, and fault_lines envelopes with `ok: false` + `format`/`schema_version`.
    let petition_ok_false = r#"{
        "ok": false,
        "format": "summonr-petition/1",
        "schema_version": 1,
        "id": "pet-1",
        "ritual": "r",
        "run_id": "run-1",
        "reason": "test"
    }"#;
    assert!(parse_petition_brief_json(petition_ok_false).is_err());

    let lapse_ok_false = r#"{
        "ok": false,
        "format": "summonr-lapse/1",
        "lapses": []
    }"#;
    assert!(parse_summonr_lapse_json(lapse_ok_false).is_err());

    let fault_lines_ok_false = r#"{
        "ok": false,
        "format": "summonr-fault-lines/1",
        "tremors": []
    }"#;
    assert!(digest_fault_lines_json(fault_lines_ok_false).is_err());

    // 2. Unicode U+2028, U+2029, U+061C, U+00AD, and Unicode Tags (U+E0000..=U+E007F)
    //    must be rejected in actuarial labels and lean trace IDs.
    for (name, ch) in [
        ("U+2028", '\u{2028}'),
        ("U+2029", '\u{2029}'),
        ("U+061C", '\u{061C}'),
        ("U+00AD", '\u{00AD}'),
        ("U+E0000", '\u{E0000}'),
        ("U+E0001", '\u{E0001}'),
        ("U+E0041", '\u{E0041}'),
        ("U+E007F", '\u{E007F}'),
    ] {
        let payload = serde_json::json!({
            "format": "summonr-actuarial/1",
            "forfeits": [{
                "event_id": format!("ev-{ch}-1"),
                "outcome": "forfeit",
                "reason": "test"
            }],
            "wards": []
        })
        .to_string();
        assert!(
            parse_actuarial_json(&payload).is_err(),
            "actuarial event_id containing {name} must be rejected"
        );

        let trace_payload = serde_json::json!({
            "format": "scry-trace/1",
            "theorem": "t",
            "steps": [{
                "id": format!("step-{ch}"),
                "title": "step",
                "kind": "tactic"
            }]
        })
        .to_string();
        assert!(
            parse_scry_trace_json("test", &trace_payload).is_err(),
            "scry-trace/1 step id containing {name} must be rejected"
        );
    }

    // 3. Live `scry-cli dom actuarial` repro from bandit_bob_r16.jsonl must exit non-zero.
    let tmp = TempDirGuard(make_temp_dir("cli-actuarial"));
    let bad_json = tmp.0.join("bad_actuarial.json");
    let raw = serde_json::json!({
        "ok": false,
        "format": "summonr-actuarial/1",
        "forfeits": [{
            "event_id": "ev\u{2028}\u{061C}\u{E0041}",
            "outcome": "forfeit",
            "reason": "bad\u{2029}line"
        }],
        "wards": []
    })
    .to_string();
    std::fs::write(&bad_json, raw).expect("write bad_actuarial.json");

    let out = Command::new(env!("CARGO_BIN_EXE_scry-cli"))
        .args(["dom", "actuarial", bad_json.to_str().unwrap()])
        .output()
        .expect("run scry-cli dom actuarial");
    assert!(
        !out.status.success(),
        "scry-cli dom actuarial must fail closed on ok:false + U+2028/U+061C/U+E0041; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

fn make_atlas_with_modules(repo_path: &std::path::Path, mod_names: &[&str]) -> RepoAtlas {
    let modules: Vec<ModuleSnapshot> = mod_names
        .iter()
        .enumerate()
        .map(|(id, name)| ModuleSnapshot {
            id,
            name: (*name).to_string(),
            kind: ModuleKind::Core,
            loc: 100,
            files: 1,
            churn: 1,
            delta_in_commit: 100,
            touched: true,
            top_files: Vec::new(),
        })
        .collect();
    RepoAtlas {
        name: "test-repo".to_string(),
        path: repo_path.to_string_lossy().into_owned(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "0000000".to_string(),
            timestamp: 0,
            subject: "init".to_string(),
            total_loc: 100 * mod_names.len() as i64,
            added: 100 * mod_names.len() as i64,
            deleted: 0,
            modules,
            couplings: Vec::new(),
        }],
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    }
}

#[test]
fn bb_r16_0002_poison_pill_from_atlas_confines_cargo_toml_reads() {
    let root_guard = TempDirGuard(make_temp_dir("poison-pill-root"));
    let outside_guard = TempDirGuard(make_temp_dir("poison-pill-outside"));

    // Create a valid workspace root Cargo.toml and a valid in-repo crate.
    std::fs::write(root_guard.0.join("Cargo.toml"), "[workspace]\nmembers = []\n")
        .expect("write root Cargo.toml");

    let legit_dir = root_guard.0.join("crates/legit");
    std::fs::create_dir_all(&legit_dir).expect("create legit dir");
    std::fs::write(
        legit_dir.join("Cargo.toml"),
        "[package]\nname = \"legit-pkg\"\nversion = \"0.1.0\"\n",
    )
    .expect("write legit Cargo.toml");

    // Outside-repo manifest that must NEVER be read via traversal or symlinks.
    let outside_mod = outside_guard.0.join("secret_crate");
    std::fs::create_dir_all(&outside_mod).expect("create outside dir");
    let outside_manifest = outside_mod.join("Cargo.toml");
    std::fs::write(
        &outside_manifest,
        "[package]\nname = \"escaped-secret-pkg\"\nversion = \"0.1.0\"\n",
    )
    .expect("write outside Cargo.toml");

    // Oversized in-repo manifest (> MAX_INPUT_BYTES) must be ignored without OOM.
    let huge_dir = root_guard.0.join("crates/huge");
    std::fs::create_dir_all(&huge_dir).expect("create huge dir");
    let mut huge_content =
        String::from("[package]\nname = \"huge-oversized-pkg\"\nversion = \"0.1.0\"\n# ");
    huge_content.push_str(&"A".repeat((MAX_INPUT_BYTES as usize) + 64));
    std::fs::write(huge_dir.join("Cargo.toml"), huge_content).expect("write huge Cargo.toml");

    let mut mod_names: Vec<String> = vec![
        "crates/legit".to_string(),
        format!(
            "../{}/secret_crate",
            outside_guard.0.file_name().unwrap().to_string_lossy()
        ),
        "crates/huge".to_string(),
    ];

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinked module directory pointing outside the repo.
        let sym_dir = root_guard.0.join("crates/sym_dir");
        symlink(&outside_mod, &sym_dir).expect("create symlinked dir");
        mod_names.push("crates/sym_dir".to_string());

        // Symlinked Cargo.toml pointing outside the repo.
        let sym_file_dir = root_guard.0.join("crates/sym_file");
        std::fs::create_dir_all(&sym_file_dir).expect("create sym_file dir");
        symlink(&outside_manifest, sym_file_dir.join("Cargo.toml"))
            .expect("create symlinked Cargo.toml");
        mod_names.push("crates/sym_file".to_string());

        // FIFO named pipe as Cargo.toml (would hang bare fs::read_to_string forever!).
        let fifo_dir = root_guard.0.join("crates/fifo_mod");
        std::fs::create_dir_all(&fifo_dir).expect("create fifo dir");
        let fifo_path = fifo_dir.join("Cargo.toml");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");
        mod_names.push("crates/fifo_mod".to_string());
    }

    let name_refs: Vec<&str> = mod_names.iter().map(String::as_str).collect();
    let atlas = make_atlas_with_modules(&root_guard.0, &name_refs);

    // Must complete immediately (never hang on FIFO) and only resolve `legit-pkg`.
    let graph = IndexedDependencyGraph::from_atlas(&atlas, 0);
    assert_eq!(
        graph.resolve_node_id("legit-pkg"),
        Ok(0),
        "legitimate confined Cargo.toml alias must resolve"
    );
    assert!(
        graph.resolve_node_id("escaped-secret-pkg").is_err(),
        "traversal/symlink Cargo.toml outside repo must NOT be read"
    );
    assert!(
        graph.resolve_node_id("huge-oversized-pkg").is_err(),
        "oversized Cargo.toml exceeding MAX_INPUT_BYTES must NOT be read"
    );
}

fn mk_node(id: usize, title: &str, goal_state: &str, side_of: Option<usize>) -> Node {
    Node {
        id,
        step_num: id as u64,
        kind: NodeKind::Auto,
        title: title.to_string(),
        tactic: "step".to_string(),
        goal_state: goal_state.to_string(),
        detail: String::new(),
        weight: 1,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of,
    }
}

#[test]
fn bb_r16_0003_persistence_helix_isolation_large_scc_multi_cycle_and_non_sequential_ids() {
    // 1. Backward Supports link (5 -> 2) spanning an unrelated side-branch node 3 that has a
    //    Jaccard state-return loop with node 6: node 3 must NOT be pulled into the helix and
    //    its implicit Jaccard loop must still be detected.
    let shared_goal = "alpha beta gamma delta epsilon zeta eta theta";
    let strand_helix = ProofStrand {
        theorem: "helix-isolation".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            mk_node(0, "s0", "init root zero", None),
            mk_node(1, "s1", "branch parent one", None),
            mk_node(2, "s2", "helix start two", None),
            mk_node(3, "side3", shared_goal, Some(1)), // unrelated side-branch!
            mk_node(4, "s4", "helix middle four", None),
            mk_node(5, "s5", "helix end five", None),
            mk_node(6, "side6", shared_goal, Some(0)), // Jaccard state-return with node 3!
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![Link {
            from: 5,
            to: 2,
            style: LinkStyle::Supports,
        }],
        notice: None,
        demo: false,
    };
    let loops = compute_beta1_persistence(&strand_helix);
    let helix = loops
        .iter()
        .find(|lp| lp.essential && lp.label.contains("helix"))
        .expect("backward Supports helix must be detected");
    assert!(
        !helix.vertices.contains(&3),
        "unrelated side-branch node 3 must NOT be pulled into helix: {:?}",
        helix.vertices
    );
    assert_eq!(helix.vertices, vec![2, 4, 5]);
    assert!(
        loops
            .iter()
            .any(|lp| !lp.essential && lp.vertices.contains(&3) && lp.vertices.contains(&6)),
        "Jaccard state-return loop on unrelated side-branch node 3 must not be suppressed: {loops:?}"
    );

    // 2. Mixed forward/backward Supports cycle must be found via Tarjan SCC (dir_adj includes
    //    forward Supports edges).
    let strand_mixed_supports = ProofStrand {
        theorem: "mixed-supports-scc".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: (0..4)
            .map(|i| mk_node(i, &format!("m{i}"), &format!("unique goal {i}"), None))
            .collect(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 0, to: 1, style: LinkStyle::Supports },
            Link { from: 1, to: 2, style: LinkStyle::Supports },
            Link { from: 2, to: 0, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let mixed_loops = compute_beta1_persistence(&strand_mixed_supports);
    assert!(
        mixed_loops.iter().any(|lp| {
            let mut v = lp.vertices.clone();
            v.sort_unstable();
            lp.essential && v == vec![0, 1, 2]
        }),
        "mixed forward-Supports + Opposes cycle must be detected by Tarjan SCC: {mixed_loops:?}"
    );

    // 3. SCC > 6 containing two overlapping directed cycles: BOTH cycles must be emitted.
    //    Cycle A: 0 -> 1 -> 2 -> 3 -> 0
    //    Cycle B: 2 -> 4 -> 5 -> 6 -> 7 -> 2
    let strand_large_scc = ProofStrand {
        theorem: "large-scc-two-cycles".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: (0..8)
            .map(|i| mk_node(i, &format!("n{i}"), &format!("state {i}"), None))
            .collect(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 0, to: 1, style: LinkStyle::Opposes },
            Link { from: 1, to: 2, style: LinkStyle::Opposes },
            Link { from: 2, to: 3, style: LinkStyle::Opposes },
            Link { from: 3, to: 0, style: LinkStyle::Opposes },
            Link { from: 2, to: 4, style: LinkStyle::Opposes },
            Link { from: 4, to: 5, style: LinkStyle::Opposes },
            Link { from: 5, to: 6, style: LinkStyle::Opposes },
            Link { from: 6, to: 7, style: LinkStyle::Opposes },
            Link { from: 7, to: 2, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let scc_loops = compute_beta1_persistence(&strand_large_scc);
    let essential_sets: Vec<Vec<usize>> = scc_loops
        .iter()
        .filter(|lp| lp.essential)
        .map(|lp| {
            let mut v = lp.vertices.clone();
            v.sort_unstable();
            v
        })
        .collect();
    assert!(
        essential_sets.contains(&vec![0, 1, 2, 3]),
        "Cycle A [0,1,2,3] must be detected in SCC > 6: {essential_sets:?}"
    );
    assert!(
        essential_sets.contains(&vec![2, 4, 5, 6, 7]),
        "Cycle B [2,4,5,6,7] must be detected in SCC > 6: {essential_sets:?}"
    );

    // 4. Non-sequential Node.ids (100, 200, 300, 400): links and side_of must map consistently
    //    to Vec indices `0..n` without out-of-bounds or miswired edges.
    let strand_nonseq = ProofStrand {
        theorem: "non-sequential-ids".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            mk_node(100, "a100", "alpha one hundred", None),
            mk_node(200, "b200", "beta two hundred", None),
            mk_node(300, "c300", "gamma three hundred", Some(100)),
            mk_node(400, "d400", "alpha one hundred", Some(200)),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 100, to: 200, style: LinkStyle::Opposes },
            Link { from: 200, to: 100, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let nonseq_loops = compute_beta1_persistence(&strand_nonseq);
    assert!(
        nonseq_loops.iter().all(|lp| lp.vertices.iter().all(|&v| v < 4)),
        "all emitted vertex indices must be valid Vec indices < n: {nonseq_loops:?}"
    );
    assert!(
        nonseq_loops.iter().any(|lp| {
            let mut v = lp.vertices.clone();
            v.sort_unstable();
            lp.essential && v == vec![0, 1]
        }),
        "cycle on non-sequential Node.ids 100 <-> 200 must map to Vec indices [0, 1]: {nonseq_loops:?}"
    );

    // 5. Performance check: 1,000-node directed ring must stay strictly fast polynomial.
    let n_ring = 1000usize;
    let ring_strand = ProofStrand {
        theorem: "ring-1000".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: (0..n_ring)
            .map(|i| mk_node(i, &format!("r{i}"), &format!("ring node {i}"), None))
            .collect(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: (0..n_ring)
            .map(|i| Link {
                from: i,
                to: (i + 1) % n_ring,
                style: LinkStyle::Opposes,
            })
            .collect(),
        notice: None,
        demo: false,
    };
    let started = std::time::Instant::now();
    let ring_loops = compute_beta1_persistence(&ring_strand);
    let elapsed = started.elapsed();
    assert_eq!(ring_loops.len(), 1, "1,000-node ring must emit 1 cycle");
    assert_eq!(ring_loops[0].vertices.len(), n_ring);
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "1,000-node ring must complete well under 1s, took {elapsed:?}"
    );
}
