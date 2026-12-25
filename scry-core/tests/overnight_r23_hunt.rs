//! Overnight Campaign Round 23 (`scry-wave3-r23-fuzz-0001..0006`) regression tests.

use scry_core::federated::{FederatedAtlas, NyxAgentLock};
use scry_core::poison_pill::{IndexedDependencyGraph, MutationKind};
use scry_core::repo::{
    compute_repo_blast_radius, parse_git_numstat, CommitFrame, Coupling, ModuleKind,
    ModuleSnapshot, RepoAtlas,
};
use scry_core::scene::{
    diff_proofs, layout_proof_compare, FoldMode, Frame, LinkStyle, Node, NodeKind, ProofStrand,
    SpineClay,
};
use scry_core::siege::{
    generate_siege_active, generate_siege_baseline, generate_siege_ensemble, SiegeConfig,
};
use scry_core::space::Camera;
use scry_core::voronoi::{polygon_area_centroid, solve_voronoi_level, PowerSite};
use std::collections::HashMap;

fn mk_node(id: usize, kind: NodeKind, title: &str, dead_end: bool, open_hole: bool) -> Node {
    Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.into(),
        tactic: format!("{kind:?}"),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end,
        open_hole,
        bundle_count: None,
        side_of: None,
    }
}

#[test]
fn r23_fuzz_0001_proof_navigation_and_diff_use_node_ids() {
    let proof = ProofStrand {
        theorem: "nonseq".into(),
        statement: String::new(),
        source_label: "primary".into(),
        status: "held".into(),
        nodes: vec![
            mk_node(10, NodeKind::Root, "root", false, false),
            mk_node(20, NodeKind::Leap, "leap-a", true, false),
            mk_node(30, NodeKind::Hole, "hole-a", false, true),
            mk_node(40, NodeKind::Leap, "leap-b", true, false),
            mk_node(50, NodeKind::Hole, "hole-b", false, true),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };

    // Dead-end navigation must advance 20 -> 40 -> 20 (never stuck on 20).
    assert_eq!(proof.next_dead_end_or_tip(None), Some(20));
    assert_eq!(proof.next_dead_end_or_tip(Some(20)), Some(40));
    assert_eq!(proof.next_dead_end_or_tip(Some(40)), Some(20));

    // Hole navigation must advance 30 -> 50 -> 30.
    assert_eq!(proof.next_hole(None), Some(30));
    assert_eq!(proof.next_hole(Some(30)), Some(50));
    assert_eq!(proof.next_hole(Some(50)), Some(30));

    // Leap navigation must advance 20 -> 40 -> 20.
    assert_eq!(proof.next_leap(None), Some(20));
    assert_eq!(proof.next_leap(Some(20)), Some(40));
    assert_eq!(proof.next_leap(Some(40)), Some(20));

    // diff_proofs must emit actual Node.ids (not Vec indices) so layout_proof_compare connects them.
    let mut base = proof.clone();
    base.source_label = "baseline".into();
    base.nodes[2].title = "hole-resolved".into();
    base.nodes[2].open_hole = false;
    base.nodes[2].kind = NodeKind::Auto;
    let diff = diff_proofs(&proof, &base);
    assert_eq!(
        diff.first_divergence.as_ref().map(|(a, b, _)| (*a, *b)),
        Some((30, 30)),
        "first_divergence must report actual Node.ids (30, 30), not Vec indices (2, 2)"
    );

    let frame = Frame {
        w: 1200.0,
        h: 800.0,
        t: 0.0,
        reduced_motion: true,
        fold: FoldMode::Extended,
        time_cursor: None,
        focus_domain: None,
        scan: None,
    };
    let scene = layout_proof_compare(&proof, &base, &diff, &Camera::default(), &frame);
    let has_div_banner = scene.items.iter().any(|it| {
        it.drawings.iter().any(|d| match d {
            scry_core::scene::Drawing::Text { text, .. } => text.starts_with("⚡ "),
            _ => false,
        })
    });
    assert!(
        has_div_banner,
        "layout_proof_compare must match Node.id 30 and emit divergence connector"
    );
}

#[test]
fn r23_fuzz_0002_spine_clay_guards_extreme_world_delta_and_nan() {
    let proof = ProofStrand {
        theorem: "clay".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, NodeKind::Root, "a", false, false),
            mk_node(1, NodeKind::Auto, "b", false, false),
            mk_node(2, NodeKind::Qed, "c", false, false),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };

    let mut clay = SpineClay::default();
    // Extreme finite delta that previously overflowed disp * stiffness to Inf/NaN.
    clay.sculpt_tug(&proof, 1, [1.0e37_f32, -1.0e37_f32, 3.0e38_f32]);
    for _ in 0..10 {
        let _ = clay.step_jelly(0.016);
        for id in 0..3 {
            let off = clay.offset(id);
            assert!(
                off.iter().all(|v| v.is_finite()),
                "clay offset for node {id} became non-finite: {off:?}"
            );
        }
    }

    // Even if target_offsets is manually poisoned with NaN/Inf, step_jelly must heal it.
    clay.target_offsets.insert(0, [f32::NAN, f32::INFINITY, f32::NEG_INFINITY]);
    let _ = clay.step_jelly(0.016);
    assert!(clay.offset(0).iter().all(|v| v.is_finite()));
}

#[test]
fn r23_fuzz_0003_voronoi_separates_coincident_and_nan_sites() {
    let square = [[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]];
    let (parent_area, _) = polygon_area_centroid(&square);

    // Case 1: Three sites with identical positions.
    let mut coincident = vec![
        PowerSite { uid: 1, pos: [50.0, 50.0], weight: 1.0, target_area: parent_area / 3.0 },
        PowerSite { uid: 2, pos: [50.0, 50.0], weight: 1.0, target_area: parent_area / 3.0 },
        PowerSite { uid: 3, pos: [50.0, 50.0], weight: 1.0, target_area: parent_area / 3.0 },
    ];
    let cells = solve_voronoi_level(&square, &mut coincident);
    assert_eq!(cells.len(), 3);
    let total_area: f64 = cells.iter().map(|c| c.area).sum();
    assert!(
        (total_area - parent_area).abs() / parent_area < 0.02,
        "coincident sites must partition parent_poly (got total_area={total_area}, expected={parent_area})"
    );
    assert!(cells.iter().all(|c| c.area > 0.0 && c.area < parent_area * 0.6));

    // Case 2: Multiple NaN positions reset to parent_center must also separate cleanly.
    let mut nan_sites = vec![
        PowerSite { uid: 10, pos: [f64::NAN, f64::NAN], weight: 1.0, target_area: parent_area * 0.5 },
        PowerSite { uid: 20, pos: [f64::INFINITY, 0.0], weight: 1.0, target_area: parent_area * 0.5 },
    ];
    let nan_cells = solve_voronoi_level(&square, &mut nan_sites);
    assert_eq!(nan_cells.len(), 2);
    let nan_total: f64 = nan_cells.iter().map(|c| c.area).sum();
    assert!(
        (nan_total - parent_area).abs() / parent_area < 0.02,
        "NaN-reset sites must partition parent_poly (got {nan_total}, expected {parent_area})"
    );
}

#[test]
fn r23_fuzz_0004_siege_baseline_single_turn_and_ensemble_no_overflow() {
    let cfg = SiegeConfig::default();
    let baseline = generate_siege_baseline(&cfg);
    assert!(
        !baseline.nodes.iter().any(|n| n.title.contains("revert & tweak")),
        "passing siege baseline must not emit failed mender retry turns"
    );
    assert!(
        !baseline.nodes.iter().any(|n| n.title.contains("Mammon reserve draw")),
        "passing siege baseline must not emit Mammon reserve draw Hold"
    );
    assert!(
        baseline.nodes.iter().any(|n| n.title.starts_with("mender T1 · prover_ok = true")),
        "passing siege baseline must label single-turn success as T1, not hardcoded T4"
    );
    // Backward retry Supports link (l.from > l.to) must not exist in single-turn baseline.
    assert!(
        !baseline
            .links
            .iter()
            .any(|l| l.style == LinkStyle::Supports && l.from > l.to),
        "single-turn passing baseline must not contain a backward retry helix link"
    );

    // Active siege with 2 turns must label its passing turn T2 (not hardcoded T4).
    let active2 = generate_siege_active(&SiegeConfig {
        mender_helix_turns: 2,
        ..cfg
    });
    assert!(active2
        .nodes
        .iter()
        .any(|n| n.title == "mender T2 · prover_ok = true"));

    // Extreme ensemble_runs must not overflow `total * 34` or OOM.
    let huge = generate_siege_ensemble(&SiegeConfig {
        ensemble_runs: usize::MAX / 2,
        ..cfg
    });
    assert!(huge.len() >= 8 && huge.len() <= 10_000);
}

#[test]
fn r23_fuzz_0005_federated_canonical_pair_order_and_active_lock_count() {
    let raw = "\
COMMIT|abc1234|1700000000|init
50\t0\tcrates/auth/src/lib.rs
";
    let mut fed = FederatedAtlas::new();
    fed.add_repo("org/demo", parse_git_numstat("demo", ".", raw))
        .unwrap();

    let lk_a = NyxAgentLock {
        lock_id: "lk-alpha".into(),
        agent_id: "agent-a".into(),
        repo_key: "org/demo".into(),
        scope_paths: vec!["crates/auth".into()],
        expires_at: Some(2_000),
    };
    let lk_b = NyxAgentLock {
        lock_id: "lk-beta".into(),
        agent_id: "agent-b".into(),
        repo_key: "org/demo".into(),
        scope_paths: vec!["crates/auth/src/lib.rs".into()],
        expires_at: Some(2_000),
    };
    let lk_expired = NyxAgentLock {
        lock_id: "lk-old".into(),
        agent_id: "agent-c".into(),
        repo_key: "org/demo".into(),
        scope_paths: vec!["crates/auth".into()],
        expires_at: Some(500),
    };

    let c1 = fed
        .detect_lock_collisions_at(&[lk_a.clone(), lk_b.clone()], 1_000)
        .unwrap();
    let c2 = fed
        .detect_lock_collisions_at(&[lk_b.clone(), lk_a.clone()], 1_000)
        .unwrap();
    assert_eq!(
        c1, c2,
        "collision output must be invariant to input lock slice permutation"
    );
    assert_eq!(c1[0].lock_a, "lk-alpha");
    assert_eq!(c1[0].lock_b, "lk-beta");

    let j = fed
        .to_json_at(&[lk_a, lk_b, lk_expired], 1_000)
        .unwrap();
    assert_eq!(
        j["lock_count"].as_u64(),
        Some(2),
        "to_json_at must report active (non-expired) lock_count"
    );
}

#[test]
fn r23_fuzz_0006_poison_pill_and_blast_radius_handle_non_contiguous_module_ids() {
    let mk_mod = |id: usize, name: &str| ModuleSnapshot {
        id,
        name: name.into(),
        kind: ModuleKind::Core,
        loc: 120,
        files: 2,
        churn: 3,
        delta_in_commit: 10,
        touched: true,
        top_files: Vec::new(),
    };
    let atlas = RepoAtlas {
        name: "noncontig".into(),
        path: ".".into(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "abc".into(),
            timestamp: 100,
            subject: "init".into(),
            total_loc: 360,
            added: 360,
            deleted: 0,
            modules: vec![
                mk_mod(10, "crates/core"),
                mk_mod(20, "crates/app"),
                mk_mod(30, "crates/ghost"),
            ],
            couplings: vec![Coupling {
                a: 10,
                b: 30,
                weight: 5,
            }],
        }],
        static_deps: vec![("crates/app".into(), "crates/core".into())],
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };

    // IndexedDependencyGraph::from_atlas must retain all 3 modules, static dep, and co-change ghost.
    let graph = IndexedDependencyGraph::from_atlas(&atlas, 0);
    let core_id = graph
        .resolve_node_id("crates/core")
        .expect("crates/core must not be dropped when m.id >= modules.len()");
    let rep = graph.simulate_poison_pill(core_id, MutationKind::InterfaceMutation);
    let direct: Vec<&str> = rep.direct_static.iter().map(|&id| graph.node_name(id)).collect();
    let ghosts: Vec<&str> = rep.cochange_ghosts.iter().map(|&id| graph.node_name(id)).collect();
    assert_eq!(direct, vec!["crates/app"]);
    assert_eq!(ghosts, vec!["crates/ghost"]);

    // compute_repo_blast_radius must also resolve coupling peer id=30 by m.id (not Vec index 30).
    let br = compute_repo_blast_radius(&atlas, 0, 10);
    assert!(br.direct_static.contains(&20));
    assert!(
        br.cochange_ghosts.contains(&30),
        "compute_repo_blast_radius must find cochange ghost with m.id=30"
    );
}
