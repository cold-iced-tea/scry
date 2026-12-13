use scry_core::{
    generate_siege_active, generate_siege_baseline, layout_proof, layout_rail_temporally_stable,
    parse_lean_and_or_json, parse_rust_house, parse_scry_trace_json, BoundaryState, Camera,
    Drawing, FoldMode, Frame, Link, LinkStyle, LiveWatcher, Node, NodeKind, ProofStrand,
    RailLabel, RailSide, SiegeConfig, WatchConfig,
};
use std::time::Instant;

fn mk_node(id: usize, kind: NodeKind, title: &str) -> Node {
    Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.to_string(),
        tactic: format!("{kind:?}"),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of: None,
    }
}

#[test]
fn r26_fuzz_0004_layout_proof_dense_opposes_dag_polynomial_and_sanitizes_non_finite_frame() {
    // 1. Dense 24-node acyclic Opposes DAG must complete in milliseconds (no O(d^6) DFS hang).
    let n = 24usize;
    let nodes: Vec<Node> = (0..n)
        .map(|i| mk_node(i, NodeKind::Subgoal, &format!("n{i}")))
        .collect();
    let mut links = Vec::new();
    for i in 0..n {
        for j in (i + 1)..n {
            links.push(Link {
                from: i,
                to: j,
                style: LinkStyle::Opposes,
            });
        }
    }
    let dag_proof = ProofStrand {
        theorem: "dense-opposes-dag".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links,
        notice: None,
        demo: false,
    };
    let cam = Camera::default();
    let frame = Frame {
        w: 1280.0,
        h: 720.0,
        t: 1.0,
        reduced_motion: false,
        fold: FoldMode::Extended,
        time_cursor: None,
        focus_domain: None,
        scan: None,
    };
    let t0 = Instant::now();
    let scene = layout_proof(&dag_proof, &cam, &frame);
    assert!(
        t0.elapsed().as_millis() < 2_000,
        "dense Opposes DAG layout took too long: {:?}",
        t0.elapsed()
    );
    assert!(!scene.items.is_empty());

    // 2. Non-finite frame.t, frame.w, frame.h, scan must not poison any SceneItem or Drawing.
    let small_proof = ProofStrand {
        theorem: "nan-frame".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes: (0..6)
            .map(|i| mk_node(i, NodeKind::Auto, &format!("step-{i}")))
            .collect(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![Link {
            from: 1,
            to: 2,
            style: LinkStyle::Opposes,
        }],
        notice: None,
        demo: false,
    };
    let bad_frame = Frame {
        w: f32::INFINITY,
        h: f32::NAN,
        t: f32::NAN,
        reduced_motion: false,
        fold: FoldMode::Extended,
        time_cursor: None,
        focus_domain: None,
        scan: Some(f32::NAN),
    };
    let bad_scene = layout_proof(&small_proof, &cam, &bad_frame);
    for item in &bad_scene.items {
        assert!(item.alpha.is_finite(), "non-finite item.alpha: {}", item.alpha);
        assert!(item.depth.is_finite(), "non-finite item.depth: {}", item.depth);
        assert!(
            item.centre[0].is_finite() && item.centre[1].is_finite(),
            "non-finite item.centre: {:?}",
            item.centre
        );
        for d in &item.drawings {
            match d {
                Drawing::Path { points, alpha, .. } | Drawing::HexPath { points, alpha, .. } => {
                    assert!(alpha.is_finite(), "non-finite path alpha: {alpha}");
                    for &[x, y] in points {
                        assert!(x.is_finite() && y.is_finite(), "non-finite path point: [{x}, {y}]");
                    }
                }
                Drawing::Keycap { at, size, .. } => {
                    assert!(at[0].is_finite() && at[1].is_finite());
                    assert!(size[0].is_finite() && size[1].is_finite());
                }
                Drawing::Dot { at, radius, .. } => {
                    assert!(at[0].is_finite() && at[1].is_finite() && radius.is_finite());
                }
                Drawing::Text { at, size, .. } => {
                    assert!(at[0].is_finite() && at[1].is_finite() && size.is_finite());
                }
                Drawing::Poly { points, .. } => {
                    for &[x, y] in points {
                        assert!(x.is_finite() && y.is_finite());
                    }
                }
            }
        }
    }
}

#[test]
fn r26_fuzz_0005_live_watcher_detects_supports_cycle_closed_by_forward_edge() {
    // Threshold 0.85 ignores a lone backward Supports edge (helix persistence 0.78)
    // and only fires once a true directed SCC Supports cycle (persistence 0.86 / 0.94) closes.
    let cfg = WatchConfig {
        beta1_threshold: 0.85,
        interrupt_on_hold: true,
    };
    let mut watcher = LiveWatcher::new("out-of-order-supports", cfg);
    assert!(watcher
        .ingest_line(r#"{"event":"node","id":"n0","kind":"Root","title":"start"}"#)
        .unwrap()
        .is_empty());
    assert!(watcher
        .ingest_line(r#"{"event":"node","id":"n1","kind":"Subgoal","title":"mid","side_of":"n0"}"#)
        .unwrap()
        .is_empty());
    assert!(watcher
        .ingest_line(r#"{"event":"node","id":"n2","kind":"Subgoal","title":"end","side_of":"n0"}"#)
        .unwrap()
        .is_empty());

    // Backward Supports edge n2 -> n1 arrives FIRST (0.78 < 0.85, no SCC cycle yet).
    assert!(watcher
        .ingest_line(r#"{"event":"link","from":"n2","to":"n1","style":"supports"}"#)
        .unwrap()
        .is_empty());
    // Closing FORWARD edge n1 -> n2 completes directed SCC cycle n1 <-> n2 (persistence 0.86 >= 0.85)!
    let alerts = watcher
        .ingest_line(r#"{"event":"link","from":"n1","to":"n2","style":"supports"}"#)
        .unwrap();
    assert!(
        alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "LiveWatcher must fire beta1_cycle when a forward Supports edge closes an SCC cycle with an earlier backward Supports edge; got {alerts:?}"
    );
}

#[test]
fn r26_fuzz_0006_parse_scry_trace_preserves_compartment_and_open_hole_flag() {
    let raw = r#"{
        "format": "scry-trace/1",
        "title": "compartment-and-hole",
        "status": "proved",
        "outposts": [
            {"id": "op0", "label": "taint.eml", "compartment": "quarantine"}
        ],
        "nodes": [
            {"id": "n0", "kind": "Root", "title": "root"},
            {"id": "n1", "kind": "Auto", "title": "hidden obligation", "open_hole": true, "tethers": ["op0"]}
        ],
        "links": []
    }"#;
    let strand = parse_scry_trace_json("test.json", raw).expect("valid scry-trace/1");
    assert_eq!(strand.outposts.len(), 1);
    assert_eq!(
        strand.outposts[0].library, "quarantine",
        "outpost compartment must be preserved instead of flattened to 'outpost'"
    );
    assert!(
        strand.nodes[1].open_hole,
        "explicit open_hole: true on non-Hole node must be honored"
    );
    assert_eq!(
        strand.status, "held",
        "trace with open_hole: true must fail closed to 'held' instead of 'proved'"
    );

    // Also verify lean-and-or/1 adapter preserves Mathlib compartments end-to-end.
    let lean_raw = r#"{
        "format": "lean-and-or/1",
        "theorem": "t_comp",
        "nodes": [
            {"id": "n0", "kind": "root", "lemmas": ["Mathlib.Data.Finset.card_product"]},
            {"id": "n1", "parent": "n0", "kind": "qed", "status": "ok"}
        ]
    }"#;
    let lean_strand = parse_lean_and_or_json("lean.json", lean_raw).expect("valid lean-and-or/1");
    assert_eq!(lean_strand.outposts.len(), 1);
    assert_eq!(lean_strand.outposts[0].library, "Mathlib.Data.Finset");
}

#[test]
fn r26_fuzz_0007_house_parser_strips_multiline_double_quoted_strings() {
    let src = r#"
pub fn safe_doc(flag: bool) -> &'static str {
    let text = "line one
    unsafe { panic!(); }
    pub fn phantom_inside_string() { let x = 1; }
    ";
    if flag {
        text
    } else {
        let _a = 1;
        let _b = 2;
        let _c = 3;
        text
    }
}

pub fn real_helper() -> usize {
    42
}
"#;
    let bp = parse_rust_house("src/lib.rs", src);
    let names: Vec<&str> = bp.rooms.iter().map(|r| r.name.as_str()).collect();
    assert!(
        !names.contains(&"phantom_inside_string"),
        "function inside multi-line string must not be parsed as a room: {names:?}"
    );
    let safe_room = bp
        .rooms
        .iter()
        .find(|r| r.name == "safe_doc")
        .expect("safe_doc room must exist");
    assert!(
        !safe_room.has_hazard,
        "unsafe/panic! inside multi-line string must not trigger hazards: {:?}",
        safe_room.hazard_reasons
    );
    assert!(
        names.contains(&"real_helper")
            || bp
                .rooms
                .iter()
                .any(|r| r.folded_names.iter().any(|n| n == "real_helper")),
        "subsequent real function after multi-line string must still be parsed: {names:?}"
    );
}

#[test]
fn r26_fuzz_0008_siege_caps_extreme_intake_batch() {
    let cfg = SiegeConfig {
        intake_batch: usize::MAX,
        ..SiegeConfig::default()
    };
    let active = generate_siege_active(&cfg);
    assert!(
        active.nodes.len() < 1_000,
        "extreme intake_batch must be capped; got {} nodes",
        active.nodes.len()
    );
    let base = generate_siege_baseline(&cfg);
    assert!(
        base.nodes.len() < 1_000,
        "extreme intake_batch baseline must be capped; got {} nodes",
        base.nodes.len()
    );
}

#[test]
fn r26_fuzz_0009_boundary_assign_side_and_y_mid_overflow_guards() {
    let mut state = BoundaryState::default();
    // Negative and non-finite viewport_w / x must not invert deadband or panic.
    let s1 = state.assign_side(1, -50.0, -100.0);
    let s2 = state.assign_side(2, f32::NAN, f32::NAN);
    assert!(matches!(s1, RailSide::Left | RailSide::Right));
    assert!(matches!(s2, RailSide::Left | RailSide::Right));

    // Large finite bounds [2e38, 3e38] must not overflow y_mid to +Inf when sanitizing NaN anchors.
    let mut labels = vec![
        RailLabel {
            id: 1,
            text: "a".into(),
            accent_hex: 0,
            fg_hex: 0,
            plate_hex: 0,
            anchor_px: [f32::NAN, f32::NAN],
            y_center: 0.0,
            prev_y: f32::NAN,
            prev_rank: 0,
            worth: 1.0,
        },
        RailLabel {
            id: 2,
            text: "b".into(),
            accent_hex: 0,
            fg_hex: 0,
            plate_hex: 0,
            anchor_px: [50.0, 2.5e38],
            y_center: 0.0,
            prev_y: 2.5e38,
            prev_rank: 1,
            worth: 1.0,
        },
    ];
    layout_rail_temporally_stable(&mut labels, 100.0, 2.0e38, 3.0e38, 20.0);
    for lbl in &labels {
        assert!(lbl.anchor_px[0].is_finite() && lbl.anchor_px[1].is_finite(), "anchor={:?}", lbl.anchor_px);
        assert!(lbl.prev_y.is_finite(), "prev_y={}", lbl.prev_y);
        assert!(lbl.y_center.is_finite(), "y_center={}", lbl.y_center);
    }
}
