//! Overnight Campaign Round 6 regression tests:
//! - Bandit Bob R6 (`scry-wave3-bb-r6-0001..0003`)

use scry_core::chassis::{build_meta_chassis, ControlStratum};
use scry_core::cloister::MAX_INPUT_BYTES;
use scry_core::lean_search::{adapt_lean_and_or_to_scry_trace, parse_lean_and_or_json};
use scry_core::phase::{compute_phase_field, load_ensemble_dir, MAX_ENSEMBLE_FILES};
use scry_core::scene::{Link, LinkStyle, Node, NodeKind, ProofStrand};
use serde_json::json;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-r6-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn minimal_trace_json(title: &str) -> String {
    json!({
        "format": "scry-trace/1",
        "title": title,
        "status": "proved",
        "nodes": [
            {"id": "n0", "kind": "Root", "title": "start"},
            {"id": "n1", "kind": "Qed", "title": "done"}
        ],
        "links": [
            {"from": "n0", "to": "n1", "style": "supports"}
        ]
    })
    .to_string()
}

#[test]
fn bb_r6_0001_load_ensemble_dir_deterministic_bounded_and_fail_closed() {
    // 1. Deterministic sorted ordering.
    let td_order = TempDirGuard::new("order");
    std::fs::write(td_order.path().join("c.json"), minimal_trace_json("run-c")).unwrap();
    std::fs::write(td_order.path().join("a.json"), minimal_trace_json("run-a")).unwrap();
    std::fs::write(td_order.path().join("b.json"), minimal_trace_json("run-b")).unwrap();
    std::fs::write(td_order.path().join("ignore.txt"), "not json").unwrap();

    let runs = load_ensemble_dir(td_order.path()).expect("valid ensemble dir must load");
    let titles: Vec<&str> = runs.iter().map(|r| r.theorem.as_str()).collect();
    assert_eq!(titles, vec!["run-a", "run-b", "run-c"]);

    // 2. Fail closed on corrupt JSON (must not silently swallow).
    let td_corrupt = TempDirGuard::new("corrupt");
    std::fs::write(
        td_corrupt.path().join("ok.json"),
        minimal_trace_json("ok-run"),
    )
    .unwrap();
    std::fs::write(td_corrupt.path().join("bad.json"), "{not valid json").unwrap();
    let err = load_ensemble_dir(td_corrupt.path()).expect_err("corrupt JSON must fail closed");
    assert!(
        err.contains("bad.json") || err.contains("parse"),
        "unexpected error: {err}"
    );

    // 3. Reject oversized file (> MAX_INPUT_BYTES).
    let td_big = TempDirGuard::new("big");
    let big_content = " ".repeat((MAX_INPUT_BYTES as usize) + 16);
    std::fs::write(td_big.path().join("huge.json"), big_content).unwrap();
    let err = load_ensemble_dir(td_big.path()).expect_err("oversized file must fail closed");
    assert!(
        err.contains("exceeds maximum allowed size"),
        "unexpected error: {err}"
    );

    // 4. Enforce MAX_ENSEMBLE_FILES hard cap.
    let td_cap = TempDirGuard::new("cap");
    let sample = minimal_trace_json("cap-run");
    for i in 0..=MAX_ENSEMBLE_FILES {
        std::fs::write(td_cap.path().join(format!("t_{i:04}.json")), &sample).unwrap();
    }
    let err = load_ensemble_dir(td_cap.path()).expect_err("exceeding file cap must fail closed");
    assert!(
        err.contains("exceeds maximum allowed"),
        "unexpected error: {err}"
    );

    // 5. Reject symlinks and FIFOs without blocking (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use std::process::Command;
        use std::sync::mpsc;

        let td_sym = TempDirGuard::new("sym");
        let target = td_order.path().join("a.json");
        symlink(&target, td_sym.path().join("link.json")).unwrap();
        let err = load_ensemble_dir(td_sym.path()).expect_err("symlink .json must be rejected");
        assert!(err.contains("symlink"), "unexpected error: {err}");

        let td_fifo = TempDirGuard::new("fifo");
        let fifo_path = td_fifo.path().join("pipe.json");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success(), "mkfifo failed");

        let dir_clone = td_fifo.path().to_path_buf();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(load_ensemble_dir(&dir_clone));
        });
        let res = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("load_ensemble_dir blocked on unattached FIFO!");
        let err = res.expect_err("FIFO .json must fail closed");
        assert!(err.contains("regular file"), "unexpected error: {err}");
    }
}

fn mk_node(id: usize, title: &str, kind: NodeKind) -> Node {
    Node {
        id,
        step_num: id as u64,
        kind,
        title: title.to_string(),
        tactic: String::new(),
        goal_state: String::new(),
        detail: String::new(),
        weight: 1,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    }
}

#[test]
fn bb_r6_0002_build_meta_chassis_non_contiguous_and_one_based_ids() {
    // 1. 1-based node IDs [1, 2, 3, 4] (node.id == proof.nodes.len() for id=4).
    let mut child = mk_node(3, "side branch", NodeKind::Subgoal);
    child.side_of = Some(2);
    let nodes_1based = vec![
        mk_node(1, "Act1 · root", NodeKind::Root),
        mk_node(2, "Act1 · split", NodeKind::Split),
        child,
        mk_node(4, "Act1 · worker", NodeKind::Auto),
    ];
    let proof_1based = ProofStrand {
        theorem: "one-based".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: nodes_1based,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![Link {
            from: 2,
            to: 4,
            style: LinkStyle::Opposes,
        }],
        notice: None,
        demo: false,
    };
    let visible_1based: HashSet<usize> = [1, 2, 3, 4].into_iter().collect();
    let (bays_1, pos_1) = build_meta_chassis(&proof_1based, &visible_1based, [0.0, 0.0, 0.0]);
    assert_eq!(bays_1.len(), 1);
    assert!(!bays_1[0].is_settled, "Opposes link must unsettle bay");
    for id in [1, 2, 3, 4] {
        assert!(pos_1.contains_key(&id), "missing position for 1-based id {id}");
    }

    // 2. Non-contiguous, out-of-order sparse IDs [10, 42, 100, 7].
    let mut sparse_side = mk_node(7, "dead side", NodeKind::Leap);
    sparse_side.side_of = Some(42);
    sparse_side.dead_end = true;
    let mut sparse_hole = mk_node(100, "open hole", NodeKind::Hole);
    sparse_hole.open_hole = true;

    let proof_sparse = ProofStrand {
        theorem: "sparse-ids".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "held".into(),
        nodes: vec![
            mk_node(10, "Epoch A · root", NodeKind::Root),
            mk_node(42, "Epoch A · worker", NodeKind::Auto),
            sparse_side,
            mk_node(75, "Epoch B · split", NodeKind::Split),
            sparse_hole,
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![Link {
            from: 42,
            to: 10,
            style: LinkStyle::Supports,
        }],
        notice: None,
        demo: false,
    };
    let visible_sparse: HashSet<usize> = [10, 42, 7, 75, 100].into_iter().collect();
    let (bays_s, pos_s) = build_meta_chassis(&proof_sparse, &visible_sparse, [0.0, 0.0, 0.0]);
    assert_eq!(bays_s.len(), 2, "must split into 2 bays at id=75");
    assert!(
        !bays_s[0].is_settled,
        "bay containing dead_end id=7 and backward Supports retry-helix must not be settled"
    );
    assert!(
        !bays_s[1].is_settled,
        "bay containing open_hole id=100 must not be settled"
    );
    assert!(
        (pos_s[&100][1] - ControlStratum::Tribunal.world_y()).abs() < 1e-3,
        "open_hole id=100 must be elevated to Tribunal stratum"
    );
    for id in [10, 42, 7, 75, 100] {
        assert!(pos_s.contains_key(&id), "missing position for sparse id {id}");
    }
}

#[test]
fn bb_r6_0003_lean_search_outcome_classification_and_cycle_detection() {
    // 1. Empty nodes [] with omitted status must NOT report proved / Qed.
    let empty_raw = json!({
        "format": "lean-and-or/1",
        "theorem": "empty_search",
        "nodes": []
    })
    .to_string();
    let empty_adapted = adapt_lean_and_or_to_scry_trace(&empty_raw).unwrap();
    assert_ne!(
        empty_adapted["status"].as_str(),
        Some("proved"),
        "empty search must never default to proved"
    );
    assert_eq!(empty_adapted["status"].as_str(), Some("failed"));
    let empty_strand = parse_lean_and_or_json("empty", &empty_raw).unwrap();
    let empty_field = compute_phase_field(&[empty_strand]);
    assert_eq!(empty_field.qed_runs, 0);

    // 2. All-failed / backtracked tree with 0 qed nodes must NOT report proved / Qed.
    let failed_raw = json!({
        "format": "lean-and-or/1",
        "theorem": "all_failed",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ P",
                "status": "ok"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "tactic",
                "tactic": "simp",
                "goal_before": "⊢ P",
                "goal_after": "error: failed",
                "status": "failed"
            },
            {
                "id": "n2",
                "parent": "n0",
                "kind": "aesop_rule",
                "tactic": "aesop",
                "goal_before": "⊢ P",
                "goal_after": "backtracked",
                "status": "backtracked"
            }
        ]
    })
    .to_string();
    let failed_adapted = adapt_lean_and_or_to_scry_trace(&failed_raw).unwrap();
    assert_eq!(failed_adapted["status"].as_str(), Some("failed"));
    let failed_strand = parse_lean_and_or_json("failed", &failed_raw).unwrap();
    let failed_field = compute_phase_field(&[failed_strand]);
    assert_eq!(failed_field.qed_runs, 0);

    // 3. Open tree (no qed node, no failures) must report "open", not "proved".
    let open_raw = json!({
        "format": "lean-and-or/1",
        "theorem": "still_open",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ P ∧ Q",
                "status": "ok"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "tactic",
                "tactic": "constructor",
                "goal_before": "⊢ P ∧ Q",
                "goal_after": "⊢ P",
                "status": "ok"
            }
        ]
    })
    .to_string();
    let open_adapted = adapt_lean_and_or_to_scry_trace(&open_raw).unwrap();
    assert_eq!(open_adapted["status"].as_str(), Some("open"));
    let open_strand = parse_lean_and_or_json("open", &open_raw).unwrap();
    let open_field = compute_phase_field(&[open_strand]);
    assert_eq!(open_field.qed_runs, 0);

    // 4. Explicit non-dead qed node reports "proved" and Qed.
    let proved_raw = json!({
        "format": "lean-and-or/1",
        "theorem": "actually_proved",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ True",
                "status": "ok"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "qed",
                "tactic": "trivial",
                "goal_before": "⊢ True",
                "goal_after": "no goals",
                "status": "ok"
            }
        ]
    })
    .to_string();
    let proved_adapted = adapt_lean_and_or_to_scry_trace(&proved_raw).unwrap();
    assert_eq!(proved_adapted["status"].as_str(), Some("proved"));
    let proved_strand = parse_lean_and_or_json("proved", &proved_raw).unwrap();
    let proved_field = compute_phase_field(&[proved_strand]);
    assert_eq!(proved_field.qed_runs, 1);

    // 5. 1-step self-loop (u -> u where goal_after == goal_before).
    let self_loop_raw = json!({
        "format": "lean-and-or/1",
        "theorem": "self_loop",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ A",
                "status": "ok"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "tactic",
                "tactic": "id_step",
                "goal_before": "⊢ B ?m.1",
                "goal_after": "⊢ B ?m.2",
                "status": "ok"
            }
        ]
    })
    .to_string();
    let self_loop_adapted = adapt_lean_and_or_to_scry_trace(&self_loop_raw).unwrap();
    assert_eq!(
        self_loop_adapted["status"].as_str(),
        Some("cycling"),
        "1-step self-loop must set status=cycling"
    );
    assert_eq!(
        self_loop_adapted["nodes"][1]["meta"]["cyclic_restatement_to"].as_str(),
        Some("n1")
    );
    assert!(
        self_loop_adapted["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["from"] == "n1" && l["to"] == "n1"),
        "1-step self-loop must emit n1 -> n1 cycle link"
    );

    // 6. Cycle returning to root theorem goal (root -> n1 -> n2 -> root).
    let root_cycle_raw = json!({
        "format": "lean-and-or/1",
        "theorem": "root_cycle",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ x + 0 = ?m.10",
                "status": "ok"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "tactic",
                "tactic": "rw [add_comm]",
                "goal_before": "⊢ x + 0 = ?m.10",
                "goal_after": "⊢ 0 + x = ?m.11",
                "status": "ok"
            },
            {
                "id": "n2",
                "parent": "n1",
                "kind": "tactic",
                "tactic": "rw [add_comm]",
                "goal_before": "⊢ 0 + x = ?m.11",
                "goal_after": "⊢ x + 0 = ?m.99",
                "status": "ok"
            }
        ]
    })
    .to_string();
    let root_cycle_adapted = adapt_lean_and_or_to_scry_trace(&root_cycle_raw).unwrap();
    assert_eq!(
        root_cycle_adapted["status"].as_str(),
        Some("cycling"),
        "cycle returning to root goal must set status=cycling"
    );
    assert_eq!(
        root_cycle_adapted["nodes"][2]["meta"]["cyclic_restatement_to"].as_str(),
        Some("n0")
    );
    assert!(
        root_cycle_adapted["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["from"] == "n2" && l["to"] == "n0"),
        "cycle returning to root must emit n2 -> n0 cycle link"
    );
}
