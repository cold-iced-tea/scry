//! Bandit Bob Round 21 regression tests:
//! - `scry-wave3-bb-r21-0010` (P0): `persistence::backward_supports` acyclic DAG false-helix
//!   prevention, bounded `O(N^2)` Jaccard similarity DoS cap, opposite-orientation directed
//!   cycles preservation, and `Supports` self-loop preservation alongside `Opposes` self-loop.
//! - `scry-wave3-bb-r21-0011` (P0): `phase::classify_outcome` anti-spoofing (`cycling`/`open`
//!   with stray `Qed`, `proved` with zero `Qed`), `load_ensemble_dir` symlink-dir rejection and
//!   total entry cap, and `compute_phase_field` non-zero perimeter finite differences.
//! - `scry-wave3-bb-r21-0012` (P1): `chassis::classify_stratum` whole-word token matching,
//!   `is_settled` handling of `dead_end` and `Supports`-helix bays, `in_opposes` ignoring
//!   invisible/dangling endpoints, multi-level/cross-bay `side_of` placement, and first-wins
//!   duplicate `node.id` consistency.

use scry_core::chassis::{build_meta_chassis, classify_stratum, ControlStratum};
use scry_core::digest::digest_trace_json;
use scry_core::lean::parse_scry_trace_json;
use scry_core::persistence::compute_beta1_persistence;
use scry_core::phase::{
    compute_phase_field, load_ensemble_dir, GRID_H, GRID_W, MAX_ENSEMBLE_DIR_ENTRIES,
};
use scry_core::scene::{Link, LinkStyle, Node, NodeKind, ProofStrand};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

fn mk_node(id: usize, title: &str, kind: NodeKind, side_of: Option<usize>) -> Node {
    Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.into(),
        tactic: String::new(),
        goal_state: format!("unique_goal_{id}"),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of,
    }
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn bb_r21_0010_persistence_acyclic_dag_no_fake_helix_bounded_dos_orientation_and_dual_self_loops() {
    // 1. Live-verified 2-node acyclic DAG: nodes [a, b] with single backward Supports link b -> a
    //    must NOT fabricate an essential beta1 retry-helix cycle.
    let raw_2node = r#"{
        "format": "scry-trace/1",
        "theorem": "acyclic_backward_supports",
        "status": "open",
        "nodes": [
            {"id": "a", "kind": "root", "title": "a"},
            {"id": "b", "kind": "tactic", "title": "b"}
        ],
        "links": [
            {"from": "b", "to": "a", "style": "supports"}
        ]
    }"#;
    let strand_2node = parse_scry_trace_json("acyclic_2node", raw_2node).expect("valid trace");
    let loops_2node = compute_beta1_persistence(&strand_2node);
    assert!(
        loops_2node.is_empty(),
        "2-node acyclic DAG (b -> a Supports) must have zero beta1 loops, got {loops_2node:?}"
    );
    let dom = digest_trace_json(&strand_2node, None);
    assert_eq!(
        dom["beta1_loops"].as_array().map(|a| a.len()),
        Some(0),
        "scry-cli dom trace output must report empty beta1_loops on 2-node acyclic DAG"
    );

    // 2. Sibling side-branches (zero forward path from to_idx to from_idx) must NOT fabricate a helix.
    let strand_side_dag = ProofStrand {
        theorem: "side-dag".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            mk_node(0, "root", NodeKind::Root, None),
            mk_node(1, "branch_a", NodeKind::Subgoal, Some(0)),
            mk_node(2, "branch_b", NodeKind::Subgoal, Some(0)),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![Link {
            from: 2,
            to: 1,
            style: LinkStyle::Supports,
        }],
        notice: None,
        demo: false,
    };
    assert!(
        compute_beta1_persistence(&strand_side_dag).is_empty(),
        "acyclic sibling side-branch backward Supports must not fabricate a helix"
    );

    // 3. Opposite-orientation directed 3-cycles (0->1->2->0 and 0->2->1->0) must BOTH be preserved.
    let strand_dual_orient = ProofStrand {
        theorem: "dual-orient".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "cycling".into(),
        nodes: vec![
            mk_node(0, "n0", NodeKind::Auto, None),
            mk_node(1, "n1", NodeKind::Auto, None),
            mk_node(2, "n2", NodeKind::Auto, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 0, to: 1, style: LinkStyle::Opposes },
            Link { from: 1, to: 2, style: LinkStyle::Opposes },
            Link { from: 2, to: 0, style: LinkStyle::Opposes },
            Link { from: 0, to: 2, style: LinkStyle::Opposes },
            Link { from: 2, to: 1, style: LinkStyle::Opposes },
            Link { from: 1, to: 0, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let orient_loops = compute_beta1_persistence(&strand_dual_orient);
    let three_cycles: Vec<&Vec<usize>> = orient_loops
        .iter()
        .filter(|lp| lp.essential && lp.vertices.len() == 3)
        .map(|lp| &lp.vertices)
        .collect();
    assert!(
        three_cycles.contains(&&vec![0, 1, 2]) && three_cycles.contains(&&vec![0, 2, 1]),
        "both opposite-orientation 3-cycles [0,1,2] and [0,2,1] must be preserved, got {three_cycles:?}"
    );

    // 4. Node with BOTH Opposes and Supports self-loops must emit BOTH essential 1-vertex loops.
    let strand_dual_self = ProofStrand {
        theorem: "dual-self-loop".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "cycling".into(),
        nodes: vec![mk_node(0, "self_node", NodeKind::Auto, None)],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 0, to: 0, style: LinkStyle::Opposes },
            Link { from: 0, to: 0, style: LinkStyle::Supports },
        ],
        notice: None,
        demo: false,
    };
    let self_loops = compute_beta1_persistence(&strand_dual_self);
    assert_eq!(
        self_loops.len(),
        2,
        "both Opposes and Supports self-loops on the same node must be emitted, got {self_loops:?}"
    );
    assert!(
        self_loops.iter().any(|lp| lp.label.contains("1v helix")),
        "Supports self-loop must not be shadowed by Opposes self-loop: {self_loops:?}"
    );
    assert!(
        self_loops.iter().any(|lp| lp.label.contains("→")),
        "Opposes self-loop must also be preserved: {self_loops:?}"
    );

    // 5. Large acyclic trace with identical tokens (worst-case Jaccard) must stay bounded in time.
    let big_n = 2500usize;
    let big_nodes: Vec<Node> = (0..big_n)
        .map(|i| {
            let mut n = mk_node(i, "repeated state alpha beta gamma", NodeKind::Auto, None);
            n.goal_state = "shared goal alpha beta gamma delta".into();
            n
        })
        .collect();
    let big_strand = ProofStrand {
        theorem: "large-acyclic-dos".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: big_nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let t0 = Instant::now();
    let big_loops = compute_beta1_persistence(&big_strand);
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_secs_f64() < 5.0,
        "bounded Jaccard similarity on {big_n}-node trace must finish quickly, took {elapsed:?}"
    );
    assert!(
        big_loops.len() <= 64,
        "implicit loops must remain bounded, got {}",
        big_loops.len()
    );
}

#[test]
fn bb_r21_0011_phase_outcome_anti_spoofing_ensemble_dir_hardening_and_perimeter_cells() {
    // 1. classify_outcome anti-spoofing:
    //    - cycling + stray live Qed -> Quarantine
    //    - open + stray live Qed -> Quarantine
    //    - proved + zero Qed nodes -> Quarantine
    //    - proved + live Qed node -> Qed
    let cycling_stray_qed = ProofStrand {
        theorem: "cycling-stray-qed".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "cycling".into(),
        nodes: vec![
            mk_node(0, "root", NodeKind::Root, None),
            mk_node(1, "stray qed", NodeKind::Qed, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let open_stray_qed = ProofStrand {
        theorem: "open-stray-qed".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            mk_node(0, "root", NodeKind::Root, None),
            mk_node(1, "stray qed", NodeKind::Qed, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let proved_zero_qed = ProofStrand {
        theorem: "proved-zero-qed".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, "root", NodeKind::Root, None),
            mk_node(1, "step", NodeKind::Auto, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let genuine_proved = ProofStrand {
        theorem: "genuine-proved".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, "root", NodeKind::Root, None),
            mk_node(1, "qed", NodeKind::Qed, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };

    let pf_spoof = compute_phase_field(&[cycling_stray_qed, open_stray_qed, proved_zero_qed]);
    assert_eq!(
        pf_spoof.qed_runs, 0,
        "cycling+Qed, open+Qed, and proved-without-Qed must never classify as RunOutcome::Qed"
    );
    assert_eq!(pf_spoof.quarantine_runs, 3);

    let pf_real = compute_phase_field(&[genuine_proved]);
    assert_eq!(pf_real.qed_runs, 1);

    // 2. Perimeter cells (all 80 boundary cells) must compute finite differences instead of zeroing.
    //    Place a Qed trajectory + Opposes link extending out near the world perimeter (`side_of` chain).
    let mut perimeter_nodes = vec![
        mk_node(0, "root", NodeKind::Root, None),
        mk_node(1, "s1", NodeKind::Auto, None),
    ];
    // Chain side_of children out to the +X / +Z perimeter (150 * k, 200 * sign).
    let mut prev = 1usize;
    for id in 2..=6 {
        perimeter_nodes.push(mk_node(id, "rim", NodeKind::Auto, Some(prev)));
        prev = id;
    }
    perimeter_nodes.push(mk_node(7, "qed_rim", NodeKind::Qed, Some(prev)));
    let perimeter_strand = ProofStrand {
        theorem: "perimeter-attractor".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: perimeter_nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 5, to: 6, style: LinkStyle::Opposes },
            Link { from: 6, to: 5, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let pf_rim = compute_phase_field(&[perimeter_strand]);
    let mut perimeter_nonzero_well = 0usize;
    let mut perimeter_nonzero_curl = 0usize;
    for gz in 0..GRID_H {
        for gx in 0..GRID_W {
            if gx == 0 || gx + 1 == GRID_W || gz == 0 || gz + 1 == GRID_H {
                let c = pf_rim.cells[gz * GRID_W + gx];
                assert!(c.well.is_finite() && c.curl.is_finite());
                if c.well > 1e-4 {
                    perimeter_nonzero_well += 1;
                }
                if c.curl.abs() > 1e-4 {
                    perimeter_nonzero_curl += 1;
                }
            }
        }
    }
    assert!(
        perimeter_nonzero_well > 0 && perimeter_nonzero_curl > 0,
        "perimeter cells must compute non-zero well ({perimeter_nonzero_well}) and curl ({perimeter_nonzero_curl})"
    );

    // 3. load_ensemble_dir rejects symlinked directories and bounds total entries before filtering.
    let base = std::env::temp_dir().join(format!(
        "scry-r21-0011-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _guard = TempDirGuard(base.clone());
    let real_dir = base.join("real_dir");
    std::fs::create_dir_all(&real_dir).unwrap();

    #[cfg(unix)]
    {
        let link_dir = base.join("sym_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        let err = load_ensemble_dir(&link_dir).expect_err("symlinked ensemble dir must fail");
        assert!(
            err.contains("symlink"),
            "expected symlink refusal error, got: {err}"
        );
    }

    let flood_dir = base.join("flood_dir");
    std::fs::create_dir_all(&flood_dir).unwrap();
    for i in 0..=MAX_ENSEMBLE_DIR_ENTRIES {
        let p = flood_dir.join(format!("noise_{i:05}.txt"));
        std::fs::File::create(&p).unwrap();
    }
    let flood_err = load_ensemble_dir(&flood_dir)
        .expect_err("directory exceeding MAX_ENSEMBLE_DIR_ENTRIES non-.json files must fail");
    assert!(
        flood_err.contains("entries"),
        "expected directory entry cap error, got: {flood_err}"
    );
}

#[test]
fn bb_r21_0012_chassis_exact_word_stratum_settled_invisible_opposes_multilevel_side_of_and_dup_ids() {
    // 1. Whole-word stratum matching: substring false positives must stay Worker.
    for title in [
        "threshold_check",
        "placeholder",
        "management_api",
        "unsealed_token",
    ] {
        let n = mk_node(0, title, NodeKind::Auto, None);
        assert_eq!(
            classify_stratum(&n, false),
            ControlStratum::Worker,
            "title `{title}` must NOT match substring stratum keywords"
        );
    }
    // Genuine whole-word tokens must still classify accurately.
    assert_eq!(
        classify_stratum(&mk_node(1, "Hold · 3-cycle", NodeKind::Auto, None), false),
        ControlStratum::Tribunal
    );
    assert_eq!(
        classify_stratum(
            &mk_node(2, "seal_envelope · check", NodeKind::Auto, None),
            false
        ),
        ControlStratum::Regulator
    );
    assert_eq!(
        classify_stratum(
            &mk_node(3, "Mammon reserve · +4000 mana", NodeKind::Auto, None),
            false
        ),
        ControlStratum::Regulator
    );

    // 2. is_settled: dead_end and Supports-helix bays must NOT be marked settled.
    let mut dead_node = mk_node(1, "failed step", NodeKind::Auto, None);
    dead_node.dead_end = true;
    let proof_settled = ProofStrand {
        theorem: "settled-checks".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            // Bay 0: has dead_end -> unsettled
            mk_node(0, "root", NodeKind::Root, None),
            dead_node,
            // Bay 1: has backward Supports retry helix (4 -> 3) -> unsettled
            mk_node(2, "split_b1", NodeKind::Split, None),
            mk_node(3, "step_a", NodeKind::Auto, None),
            mk_node(4, "step_b", NodeKind::Auto, None),
            // Bay 2: clean forward Supports only -> settled
            mk_node(5, "split_b2", NodeKind::Split, None),
            mk_node(6, "clean_step", NodeKind::Auto, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 4, to: 3, style: LinkStyle::Supports },
            Link { from: 5, to: 6, style: LinkStyle::Supports },
        ],
        notice: None,
        demo: false,
    };
    let vis_all: HashSet<usize> = (0..7).collect();
    let (bays_s, _) = build_meta_chassis(&proof_settled, &vis_all, [0.0, 0.0, 0.0]);
    assert_eq!(bays_s.len(), 3);
    assert!(!bays_s[0].is_settled, "bay with dead_end must not be settled");
    assert!(
        !bays_s[1].is_settled,
        "bay with backward Supports retry-helix must not be settled"
    );
    assert!(bays_s[2].is_settled, "clean bay must be settled");

    // 3. in_opposes must ignore invisible and dangling endpoints.
    let proof_invis = ProofStrand {
        theorem: "invis-opposes".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            mk_node(0, "alpha", NodeKind::Auto, None),
            mk_node(1, "hidden_peer", NodeKind::Auto, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            // Link to invisible node 1
            Link { from: 0, to: 1, style: LinkStyle::Opposes },
            // Link to dangling node 999
            Link { from: 0, to: 999, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let vis_only_0: HashSet<usize> = [0].into_iter().collect();
    let (bays_i, pos_i) = build_meta_chassis(&proof_invis, &vis_only_0, [0.0, 0.0, 0.0]);
    assert_eq!(bays_i.len(), 1);
    assert!(
        bays_i[0].is_settled,
        "Opposes links to invisible/dangling endpoints must not unsettle bay"
    );
    assert!(
        (pos_i[&0][1] - ControlStratum::Worker.world_y()).abs() < 1e-3,
        "Opposes links to invisible/dangling endpoints must not elevate node 0 to Tribunal"
    );

    // 4. Multi-level out-of-order side_of descendants & cross-bay child placement.
    let proof_tree = ProofStrand {
        theorem: "multilevel-side-of".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            // Bay 0: grandchild (12) appears BEFORE child (11), and cross-bay child (13) has parent in Bay 1 (20)!
            mk_node(10, "bay0_root", NodeKind::Root, None),
            mk_node(12, "grandchild", NodeKind::Subgoal, Some(11)),
            mk_node(11, "child", NodeKind::Subgoal, Some(10)),
            mk_node(13, "cross_bay_child", NodeKind::Subgoal, Some(20)),
            // Bay 1:
            mk_node(20, "bay1_split", NodeKind::Split, None),
            mk_node(21, "bay1_worker", NodeKind::Auto, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let vis_tree: HashSet<usize> = [10, 11, 12, 13, 20, 21].into_iter().collect();
    let (bays_t, pos_t) = build_meta_chassis(&proof_tree, &vis_tree, [0.0, 0.0, 0.0]);
    assert_eq!(bays_t.len(), 2);
    // Grandchild (12) must be offset from child (11), NOT from bay 0 center (where 10 sits).
    let d_12_11 = (pos_t[&12][0] - pos_t[&11][0]).hypot(pos_t[&12][2] - pos_t[&11][2]);
    let d_11_10 = (pos_t[&11][0] - pos_t[&10][0]).hypot(pos_t[&11][2] - pos_t[&10][2]);
    assert!(
        (d_12_11 - d_11_10).abs() < 1e-2 && d_12_11 > 50.0,
        "grandchild (12) must be placed relative to child (11) (d_12_11={d_12_11}, d_11_10={d_11_10})"
    );
    // Cross-bay child (13) must be anchored near its parent (20) in Bay 1, much closer to 20 than to Bay 0 center!
    let d_13_20 = (pos_t[&13][0] - pos_t[&20][0]).hypot(pos_t[&13][2] - pos_t[&20][2]);
    let d_13_b0 = (pos_t[&13][0] - bays_t[0].center_x).hypot(pos_t[&13][2] - bays_t[0].center_z);
    assert!(
        d_13_20 < d_13_b0,
        "cross-bay child (13) must anchor to parent (20) in Bay 1 (d_13_20={d_13_20}, d_13_b0={d_13_b0})"
    );

    // 5. Duplicate node.id entries must consistently use first-wins across all maps.
    let mut dup_second = mk_node(5, "deadlock", NodeKind::Auto, None);
    dup_second.dead_end = true;
    let proof_dup = ProofStrand {
        theorem: "dup-ids".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: vec![
            mk_node(5, "plain worker", NodeKind::Auto, None),
            dup_second,
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let vis_dup: HashSet<usize> = [5].into_iter().collect();
    let (bays_d, pos_d) = build_meta_chassis(&proof_dup, &vis_dup, [0.0, 0.0, 0.0]);
    assert_eq!(bays_d.len(), 1);
    assert!(
        bays_d[0].is_settled,
        "first-wins duplicate node 5 (plain worker, dead_end=false) must keep bay settled"
    );
    assert!(
        (pos_d[&5][1] - ControlStratum::Worker.world_y()).abs() < 1e-3,
        "first-wins duplicate node 5 must classify as Worker, not overwritten by second duplicate's 'deadlock' title"
    );
}
