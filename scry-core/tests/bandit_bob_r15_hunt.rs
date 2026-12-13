//! Bandit Bob Round 15 P1 regression suite:
//! - `scry-wave3-bb-r15-0001`: `layout_rail_temporally_stable` eliminates non-adjacent
//!   leader-line crossings while preserving monotonicity and temporal stability.
//! - `scry-wave3-bb-r15-0002`: `space::project_poly_target` guards `w <= 0.0 || h <= 0.0`
//!   and `clamp` bounds against panics, and `space::project` guards non-finite inputs.
//! - `scry-wave3-bb-r15-0003`: `compute_revisit_orbital_rings` preserves hot-loop detection
//!   after `MAX_TRACKED_SYMBOLS` saturation, and `compare_rcore_traces` passes
//!   `(baseline, failing)` to `diff_proofs` and preserves duplicate step titles.

use scry_core::boundary::{layout_rail_temporally_stable, segments_intersect, RailLabel};
use scry_core::flight_recorder::{
    compare_rcore_traces, compute_revisit_orbital_rings, QueryFrontierEvent, MAX_TRACKED_SYMBOLS,
};
use scry_core::scene::{diff_proofs, Node, NodeKind, ProofStrand};
use scry_core::space::{project, project_poly_target, Camera, OrbitCamera};

fn mk_label(id: u64, anchor_px: [f32; 2], prev_y: f32, prev_rank: usize) -> RailLabel {
    RailLabel {
        id,
        text: format!("L{id}"),
        accent_hex: 0,
        fg_hex: 0,
        plate_hex: 0,
        anchor_px,
        y_center: 0.0,
        prev_y,
        prev_rank,
        worth: 1.0,
    }
}

fn assert_zero_crossings_and_monotonic(
    labels: &[RailLabel],
    x_rail: f32,
    y_min: f32,
    y_max: f32,
    h_slot: f32,
) {
    let lo = y_min + 0.5 * h_slot;
    let hi = y_max - 0.5 * h_slot;
    for (i, l) in labels.iter().enumerate() {
        assert!(l.y_center.is_finite(), "label[{i}] y_center must be finite");
        assert!(
            l.y_center >= lo - 1e-3 && l.y_center <= hi + 1e-3,
            "label[{i}] y_center={} out of [{lo}, {hi}]",
            l.y_center
        );
        if i > 0 {
            assert!(
                l.y_center >= labels[i - 1].y_center - 1e-4,
                "non-monotonic y_center: {} < {}",
                l.y_center,
                labels[i - 1].y_center
            );
        }
    }
    for i in 0..labels.len() {
        for j in (i + 1)..labels.len() {
            let bi = [x_rail, labels[i].y_center];
            let bj = [x_rail, labels[j].y_center];
            assert!(
                !segments_intersect(labels[i].anchor_px, bi, labels[j].anchor_px, bj),
                "leader crossing remained between ({}, {}) = ({:?}->{:?}) and ({:?}->{:?})",
                i,
                j,
                labels[i].anchor_px,
                bi,
                labels[j].anchor_px,
                bj
            );
        }
    }
}

#[test]
fn bb_r15_0001_layout_rail_eliminates_non_adjacent_crossings_and_preserves_monotonicity() {
    // Exact repro from bandit_bob_r15.jsonl:
    // L0(anchor=[250,138], prev_y=80, rank=0)
    // L1(anchor=[299,131], prev_y=110, rank=1)
    // L2(anchor=[0,134], prev_y=134, rank=2)
    let mut labels = vec![
        mk_label(0, [250.0, 138.0], 80.0, 0),
        mk_label(1, [299.0, 131.0], 110.0, 1),
        mk_label(2, [0.0, 134.0], 134.0, 2),
    ];
    layout_rail_temporally_stable(&mut labels, 300.0, 0.0, 600.0, 20.0);
    assert_zero_crossings_and_monotonic(&labels, 300.0, 0.0, 600.0, 20.0);

    // Temporal stability: calling again with recorded positions produces zero swaps.
    let order_before: Vec<u64> = labels.iter().map(|l| l.id).collect();
    for (rank, lbl) in labels.iter_mut().enumerate() {
        lbl.prev_y = lbl.y_center;
        lbl.prev_rank = rank;
    }
    layout_rail_temporally_stable(&mut labels, 300.0, 0.0, 600.0, 20.0);
    let order_after: Vec<u64> = labels.iter().map(|l| l.id).collect();
    assert_eq!(order_before, order_after, "non-crossing rail must stay temporally stable");
    assert_zero_crossings_and_monotonic(&labels, 300.0, 0.0, 600.0, 20.0);

    // Multi-label left-rail stress case with mixed horizontal distances.
    let mut left_labels = vec![
        mk_label(10, [50.0, 140.0], 80.0, 0),
        mk_label(11, [1.0, 132.0], 105.0, 1),
        mk_label(12, [280.0, 135.0], 135.0, 2),
        mk_label(13, [20.0, 145.0], 160.0, 3),
        mk_label(14, [240.0, 130.0], 190.0, 4),
    ];
    layout_rail_temporally_stable(&mut left_labels, 0.0, 0.0, 600.0, 20.0);
    assert_zero_crossings_and_monotonic(&left_labels, 0.0, 0.0, 600.0, 20.0);
}

#[test]
fn bb_r15_0002_project_poly_target_negative_viewport_and_project_non_finite_guards() {
    let orbit = OrbitCamera::default();
    let tri = [
        [-100.0, -500.0, 0.0],
        [100.0, -500.0, 0.0],
        [0.0, -300.0, 0.0],
    ];

    // Previously panicked inside f32::clamp when w < -8000 or h < -8000 (min > max).
    for (w, h) in [
        (-9000.0_f32, 600.0_f32),
        (800.0, -9000.0),
        (-1e6, -1e6),
        (0.0, 600.0),
        (800.0, 0.0),
        (f32::NAN, 600.0),
        (800.0, f32::INFINITY),
    ] {
        let (pts, depth) = project_poly_target(&orbit, &tri, w, h);
        assert!(pts.is_empty(), "non-positive/non-finite viewport ({w}, {h}) must reject early");
        assert_eq!(depth, 0.0);
    }

    // Valid positive viewport still projects cleanly with finite coordinates.
    let (pts, depth) = project_poly_target(&orbit, &tri, 800.0, 600.0);
    assert_eq!(pts.len(), 3);
    assert!(depth.is_finite());
    assert!(pts.iter().all(|p| p[0].is_finite() && p[1].is_finite()));

    // space::project must never emit NaN/Inf coordinates or finite scale on non-finite inputs.
    let cam = Camera::default();
    for bad_pt in [
        [f32::NAN, 0.0, 0.0],
        [0.0, f32::INFINITY, 0.0],
        [0.0, 0.0, f32::NEG_INFINITY],
        [f32::MAX, f32::MAX, f32::MAX],
    ] {
        let p = project(&cam, bad_pt, 800.0, 600.0);
        assert!(
            p.x.is_finite() && p.y.is_finite() && p.scale.is_finite() && p.depth.is_finite(),
            "project({bad_pt:?}) emitted non-finite output: {p:?}"
        );
        if !bad_pt[0].is_finite() || !bad_pt[1].is_finite() || !bad_pt[2].is_finite() {
            assert_eq!(p.scale, 0.0, "non-finite input must not emit non-zero scale");
        }
    }

    let bad_cam = Camera {
        yaw: f32::NAN,
        pitch: 0.38,
        dist: 2550.0,
    };
    let p_bad_cam = project(&bad_cam, [0.0, 0.0, 0.0], 800.0, 600.0);
    assert!(
        p_bad_cam.x.is_finite()
            && p_bad_cam.y.is_finite()
            && p_bad_cam.scale.is_finite()
            && p_bad_cam.depth.is_finite()
    );
    assert_eq!(p_bad_cam.scale, 0.0);

    let p_bad_vp = project(&cam, [0.0, 0.0, 0.0], f32::NAN, f32::INFINITY);
    assert!(
        p_bad_vp.x.is_finite()
            && p_bad_vp.y.is_finite()
            && p_bad_vp.scale.is_finite()
            && p_bad_vp.depth.is_finite()
    );
    assert_eq!(p_bad_vp.scale, 0.0);

    // Valid finite input still projects normally.
    let p_ok = project(&cam, [10.0, -560.0, 20.0], 800.0, 600.0);
    assert!(p_ok.x.is_finite() && p_ok.y.is_finite() && p_ok.scale > 0.0 && p_ok.depth.is_finite());
}

fn mk_event(step: usize, sym: &str) -> QueryFrontierEvent {
    QueryFrontierEvent {
        step,
        symbol_id: sym.to_string(),
        action: "query".to_string(),
        status: "ok".to_string(),
    }
}

fn mk_node(id: usize, title: &str) -> Node {
    Node {
        id,
        kind: NodeKind::Auto,
        tactic: title.to_string(),
        title: title.to_string(),
        detail: String::new(),
        goal_state: String::new(),
        step_num: id as u64,
        weight: 1,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    }
}

fn mk_strand(label: &str, nodes: Vec<Node>) -> ProofStrand {
    ProofStrand {
        source_label: label.to_string(),
        theorem: format!("thm_{label}"),
        statement: String::new(),
        nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        status: "ok".to_string(),
        notice: None,
        demo: false,
    }
}

#[test]
fn bb_r15_0003_flight_recorder_hot_loop_after_saturation_and_compare_rcore_arg_order() {
    // 1. Exact repro: 4,096 distinct 1-visit symbols followed by a 10,000-step infinite loop.
    let mut events = Vec::with_capacity(MAX_TRACKED_SYMBOLS + 10_000);
    for i in 0..MAX_TRACKED_SYMBOLS {
        events.push(mk_event(i, &format!("cold_{i:04}")));
    }
    for j in 0..10_000 {
        events.push(mk_event(MAX_TRACKED_SYMBOLS + j, "hot_sym"));
    }
    let rep = compute_revisit_orbital_rings(&events, 32);
    // bb-r22-0011: lossless cold 1-visit eviction must not falsely set capped=true.
    assert!(!rep.capped, "lossless cold 1-visit eviction must not falsely report capped=true");
    assert!(!rep.rings.is_empty(), "hot loop after saturation must not be dropped");
    assert_eq!(rep.rings[0].symbol_id, "hot_sym");
    assert_eq!(rep.rings[0].revisit_count, 10_000);
    assert_eq!(rep.rings[0].max_streak, 10_000);
    assert!(rep.rings[0].loop_alert);
    assert_eq!(rep.total_revisits, 9_999);

    // 2. Saturated with 4,096 2-visit symbols, then a 10,000-step hot loop must still promote.
    let mut sat2 = Vec::with_capacity(MAX_TRACKED_SYMBOLS * 2 + 10_000);
    for i in 0..MAX_TRACKED_SYMBOLS {
        let s = format!("warm_{i:04}");
        sat2.push(mk_event(i * 2, &s));
        sat2.push(mk_event(i * 2 + 1, &s));
    }
    for j in 0..10_000 {
        sat2.push(mk_event(MAX_TRACKED_SYMBOLS * 2 + j, "hot_after_warm"));
    }
    let rep2 = compute_revisit_orbital_rings(&sat2, 32);
    assert!(rep2.capped);
    assert_eq!(rep2.rings[0].symbol_id, "hot_after_warm");
    assert_eq!(rep2.rings[0].revisit_count, 10_000);
    assert_eq!(rep2.rings[0].max_streak, 10_000);
    assert!(rep2.rings[0].loop_alert);

    // 3. Alternating non-consecutive revisits after 4,096 1-visit symbols are also preserved.
    let mut alt = Vec::with_capacity(MAX_TRACKED_SYMBOLS + 100);
    for i in 0..MAX_TRACKED_SYMBOLS {
        alt.push(mk_event(i, &format!("oneoff_{i:04}")));
    }
    for j in 0..50 {
        alt.push(mk_event(MAX_TRACKED_SYMBOLS + j * 2, "hot_a"));
        alt.push(mk_event(MAX_TRACKED_SYMBOLS + j * 2 + 1, "hot_b"));
    }
    let rep_alt = compute_revisit_orbital_rings(&alt, 32);
    // bb-r22-0011: lossless cold 1-visit eviction must not falsely set capped=true.
    assert!(!rep_alt.capped);
    assert!(rep_alt.rings.iter().any(|r| r.symbol_id == "hot_a" && r.revisit_count == 50 && r.loop_alert));
    assert!(rep_alt.rings.iter().any(|r| r.symbol_id == "hot_b" && r.revisit_count == 50 && r.loop_alert));

    // 4. compare_rcore_traces passes (baseline, failing) to diff_proofs consistently
    //    and preserves duplicate step titles in baseline_only_titles / failing_only_titles.
    let baseline = mk_strand(
        "baseline_rcore",
        vec![mk_node(0, "intro"), mk_node(1, "base_step")],
    );
    let failing = mk_strand(
        "failing_run",
        vec![
            mk_node(0, "intro"),
            mk_node(1, "fail_step"),
            mk_node(2, "intro"),
            mk_node(3, "intro"),
        ],
    );
    let cmp = compare_rcore_traces(&baseline, &failing);
    let expected_diff = diff_proofs(&baseline, &failing);
    assert_eq!(cmp.diff, expected_diff, "compare_rcore_traces must pass (baseline, failing) to diff_proofs");
    assert_eq!(cmp.first_divergence, Some(1));
    assert_eq!(cmp.shared_prefix_len, 1);
    assert_eq!(
        cmp.diff.first_divergence.as_ref().map(|(_, _, msg)| msg.as_str()),
        Some("`base_step` vs `fail_step`")
    );
    assert_eq!(cmp.baseline_only_titles, vec!["base_step".to_string()]);
    assert_eq!(
        cmp.failing_only_titles,
        vec![
            "fail_step".to_string(),
            "intro".to_string(),
            "intro".to_string(),
        ],
        "duplicate step titles must be preserved via multiset diff"
    );

    // 5. Prefix-only length divergence preserves exact shared_prefix_len.
    let short_base = mk_strand("short", vec![mk_node(0, "a"), mk_node(1, "b")]);
    let long_fail = mk_strand(
        "long",
        vec![mk_node(0, "a"), mk_node(1, "b"), mk_node(2, "c")],
    );
    let cmp_len = compare_rcore_traces(&short_base, &long_fail);
    assert_eq!(cmp_len.shared_prefix_len, 2);
}
