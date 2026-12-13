//! Bandit Bob Round 13 P1 regression suite:
//! - `scry-wave3-bb-r13-0001`: `fault_lines.rs` accepts `aspect: null` (falling back to
//!   subject/module hash), reads `recent_tremors`, and strictly rejects negative/non-integer
//!   `tremor_count` fail-closed.
//! - `scry-wave3-bb-r13-0002`: `taint.rs` clips ribbon polylines against `NEAR_CLIP` with
//!   finiteness guards (no behind-camera spikes or `NaN` in `SceneItem`) and omits/flags
//!   unmapped modules instead of fabricating synthetic circular coordinates.
//! - `scry-wave3-bb-r13-0003`: `phase.rs` excludes `dead_end` `Qed` nodes in `classify_outcome`,
//!   resolves out-of-order `side_of` children via ID lookup in `strand_floor_trajectory`, and
//!   splats `Qed` gravity wells at the actual `Qed` node position in `compute_phase_field`.

use scry_core::fault_lines::{digest_fault_lines_json, parse_leyline_strain_json};
use scry_core::phase::compute_phase_field;
use scry_core::repo::parse_git_numstat;
use scry_core::scene::{Drawing, Link, LinkStyle, Node, NodeKind, ProofStrand, Scene};
use scry_core::space::{Camera, PLAIN_Y};
use scry_core::taint::{
    append_taint_ribbons_to_scene, project_taint_ribbons, TaintHop, TaintOverlay, TaintPath,
    TaintRibbon, TaintStageKind,
};
use scry_core::Ink;
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-bbr13-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mk_node(id: usize, kind: NodeKind, dead_end: bool, side_of: Option<usize>) -> Node {
    Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: format!("n{id}"),
        tactic: format!("{kind:?}"),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of,
    }
}

// ============================================================================
// 1. scry-wave3-bb-r13-0001: fault_lines.rs live leyline strain <dir> interop
// ============================================================================

#[test]
fn bb_r13_0001_fault_lines_aspect_null_recent_tremors_and_strict_tremor_count() {
    // 1. Live `leyline strain <dir> --tremors ... --format json` shape:
    //    `aspect: null` + `recent_tremors: [...]`
    let live_dir_strain = json!({
        "format": "leyline-strain/1",
        "subject": "src",
        "aspect": null,
        "strain": 0.62,
        "trend": "rising",
        "window": 10,
        "tremor_count": 3,
        "top_kind": "retry_pressure",
        "recent_tremors": [
            {
                "kind": "retry_pressure",
                "count": 2,
                "detail": "retry budget near envelope"
            },
            {
                "kind": "latency_spike",
                "summary": "p99 latency drift"
            }
        ]
    })
    .to_string();

    let recs = parse_leyline_strain_json(&live_dir_strain)
        .expect("leyline strain <dir> JSON with aspect:null and recent_tremors must parse");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].module, "src");
    assert!(
        recs[0].aspect_digest.starts_with("subject:"),
        "null aspect should fall back to deterministic subject hash, got: {}",
        recs[0].aspect_digest
    );
    assert_eq!(recs[0].tremors.len(), 2, "recent_tremors must be parsed");
    assert_eq!(recs[0].tremors[0].kind, "retry_pressure");
    assert_eq!(recs[0].tremors[0].count, 2);
    assert_eq!(
        recs[0].tremors[0].summary.as_deref(),
        Some("retry budget near envelope")
    );
    assert_eq!(recs[0].tremors[1].kind, "latency_spike");
    assert_eq!(recs[0].tremors[1].count, 1);
    assert_eq!(
        recs[0].tremors[1].summary.as_deref(),
        Some("p99 latency drift")
    );

    // Digest + live scry-cli dom fault-lines check
    let dom = digest_fault_lines_json(&live_dir_strain).expect("digest fault lines");
    assert_eq!(dom["rendered_count"], 1);
    assert_eq!(dom["fault_lines"][0]["tremors"].as_array().unwrap().len(), 2);

    let tmp = TempDirGuard::new("fault-lines");
    let strain_path = tmp.0.join("strain.json");
    std::fs::write(&strain_path, &live_dir_strain).expect("write strain fixture");
    let cli_out = Command::new(env!("CARGO_BIN_EXE_scry-cli"))
        .args(["dom", "fault-lines"])
        .arg(&strain_path)
        .output()
        .expect("run scry-cli dom fault-lines");
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "scry-cli dom fault-lines must accept live leyline strain <dir> JSON; stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );

    // 2. Fallback to top_kind + valid tremor_count when recent_tremors is absent
    let fallback_valid = json!({
        "format": "leyline-strain/1",
        "subject": "crates/core",
        "aspect": null,
        "strain": 0.45,
        "trend": "steady",
        "top_kind": "retry_pressure",
        "tremor_count": 4
    })
    .to_string();
    let recs_fb = parse_leyline_strain_json(&fallback_valid).expect("valid fallback");
    assert_eq!(recs_fb[0].tremors.len(), 1);
    assert_eq!(recs_fb[0].tremors[0].kind, "retry_pressure");
    assert_eq!(recs_fb[0].tremors[0].count, 4);

    // 3. Strictly reject negative or non-integer tremor_count fail-closed
    for bad_count in [json!(-5), json!(-1), json!(1.5), json!("3"), json!(true)] {
        let bad = json!({
            "format": "leyline-strain/1",
            "subject": "src",
            "aspect": null,
            "strain": 0.5,
            "trend": "rising",
            "top_kind": "retry_pressure",
            "tremor_count": bad_count
        })
        .to_string();
        assert!(
            parse_leyline_strain_json(&bad).is_err(),
            "negative/non-integer tremor_count `{bad_count}` must fail closed"
        );
    }

    // 4. Reject empty string or non-string non-null aspect
    for bad_aspect in [json!(""), json!("   "), json!(123), json!(false)] {
        let bad = json!({
            "format": "leyline-strain/1",
            "subject": "src",
            "aspect": bad_aspect,
            "strain": 0.5,
            "trend": "rising"
        })
        .to_string();
        assert!(
            parse_leyline_strain_json(&bad).is_err(),
            "invalid aspect `{bad_aspect}` must fail closed"
        );
    }
}

// ============================================================================
// 2. scry-wave3-bb-r13-0002: taint.rs clipped projection + unmapped modules
// ============================================================================

#[test]
fn bb_r13_0002_taint_clipped_projection_nan_guards_and_unmapped_modules() {
    let numstat = "\
COMMIT|a1|100|init
120\t0\tscry-core/src/lib.rs
80\t0\tscry/src/main.rs
";
    let atlas = parse_git_numstat("taint-fixture", ".", numstat);

    // 1. Unmapped module hops MUST be omitted from points_3d and flagged in unmapped_modules.
    let partial_unmapped = TaintPath {
        id: "tp-partial".into(),
        rule: "PII_TO_LOG".into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "scry-core".into(),
                symbol: "read_secret".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Transform,
                module: "ghost_unmapped_crate".into(),
                symbol: "encode".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "scry".into(),
                symbol: "log_line".into(),
                file: None,
            },
        ],
        guarded: false,
        severity: "critical".into(),
    };
    let fully_unmapped = TaintPath {
        id: "tp-unmapped".into(),
        rule: "SECRET_LEAK".into(),
        hops: vec![
            TaintHop {
                stage: TaintStageKind::Source,
                module: "phantom_a".into(),
                symbol: "s".into(),
                file: None,
            },
            TaintHop {
                stage: TaintStageKind::Sink,
                module: "phantom_b".into(),
                symbol: "k".into(),
                file: None,
            },
        ],
        guarded: false,
        severity: "high".into(),
    };

    let overlay = project_taint_ribbons(&atlas, &[partial_unmapped, fully_unmapped], 16);
    assert_eq!(overlay.ribbons.len(), 2);
    assert_eq!(overlay.ribbons[0].path_id, "tp-partial");
    assert_eq!(
        overlay.ribbons[0].points_3d.len(),
        2,
        "unmapped hop must not get fabricated synthetic circular coordinates"
    );
    assert_eq!(
        overlay.ribbons[0].unmapped_modules,
        vec!["ghost_unmapped_crate".to_string()]
    );
    assert_eq!(overlay.ribbons[1].path_id, "tp-unmapped");
    assert!(
        overlay.ribbons[1].points_3d.is_empty(),
        "fully unmapped path must have 0 fabricated points_3d"
    );
    assert_eq!(
        overlay.ribbons[1].unmapped_modules,
        vec!["phantom_a".to_string(), "phantom_b".to_string()]
    );

    let dom = overlay.to_json();
    assert_eq!(dom["ribbons"][0]["unmapped"], true);
    assert_eq!(dom["ribbons"][0]["unmapped_modules"], json!(["ghost_unmapped_crate"]));
    assert_eq!(dom["ribbons"][1]["unmapped"], true);
    assert_eq!(dom["ribbons"][1]["points_3d"].as_array().unwrap().len(), 0);

    // Rendering into Scene only emits the ribbon with mapped geometry (1 item, not 2).
    let mut scene = Scene::default();
    append_taint_ribbons_to_scene(&overlay, &mut scene, &Camera::default(), 1200.0, 800.0);
    assert_eq!(scene.items.len(), 1);

    // 2. Behind-camera hop + non-finite vertices must clip cleanly with zero NaN/Inf.
    let cam = Camera {
        yaw: 0.0,
        pitch: 0.0,
        dist: 1000.0,
    };
    let behind_overlay = TaintOverlay {
        ribbons: vec![
            TaintRibbon {
                path_id: "behind-clip".into(),
                rule: "CLIP_TEST".into(),
                guarded: false,
                severity: "critical".into(),
                stages: vec![TaintStageKind::Source, TaintStageKind::Transform, TaintStageKind::Sink],
                modules: vec!["a".into(), "b".into(), "c".into()],
                points_3d: vec![
                    [-100.0, PLAIN_Y + 50.0, 200.0],   // in front (dist = 1200 >= 180)
                    [0.0, PLAIN_Y + 50.0, -2500.0],    // far behind camera (dist = -1500 < 180)
                    [100.0, PLAIN_Y + 50.0, 200.0],    // in front again (dist = 1200 >= 180)
                ],
                unmapped_modules: Vec::new(),
                ink: Ink::Rubric,
            },
            TaintRibbon {
                path_id: "nan-pts".into(),
                rule: "NAN_TEST".into(),
                guarded: false,
                severity: "high".into(),
                stages: vec![TaintStageKind::Source, TaintStageKind::Sink],
                modules: vec!["x".into(), "y".into()],
                points_3d: vec![
                    [f32::NAN, PLAIN_Y, 0.0],
                    [f32::INFINITY, PLAIN_Y, 0.0],
                ],
                unmapped_modules: Vec::new(),
                ink: Ink::Rubric,
            },
        ],
        unguarded_count: 2,
        total_input_paths: 2,
        capped: false,
        cap_limit: 16,
    };

    let mut clipped_scene = Scene::default();
    append_taint_ribbons_to_scene(&behind_overlay, &mut clipped_scene, &cam, 1200.0, 800.0);
    // Only the first ribbon produces visible clipped geometry; the all-NaN ribbon is skipped.
    assert_eq!(clipped_scene.items.len(), 1);
    let item = &clipped_scene.items[0];
    assert!(item.depth.is_finite(), "SceneItem.depth must be finite");
    assert!(
        item.centre[0].is_finite() && item.centre[1].is_finite(),
        "SceneItem.centre must be finite"
    );
    let path_count = item
        .drawings
        .iter()
        .filter(|d| matches!(d, Drawing::Path { .. }))
        .count();
    assert_eq!(
        path_count, 2,
        "behind-camera middle vertex must split polyline into 2 clipped strips"
    );
    let dot_count = item
        .drawings
        .iter()
        .filter(|d| matches!(d, Drawing::Dot { .. }))
        .count();
    assert_eq!(
        dot_count, 2,
        "behind-camera vertex must not emit a dot"
    );
    for d in &item.drawings {
        match d {
            Drawing::Path { points, .. } => {
                for p in points {
                    assert!(p[0].is_finite() && p[1].is_finite());
                }
            }
            Drawing::Dot { at, .. } | Drawing::Text { at, .. } => {
                assert!(at[0].is_finite() && at[1].is_finite());
            }
            _ => {}
        }
    }

    // 3. Non-finite camera or viewport must emit 0 items (never NaN).
    let mut nan_cam_scene = Scene::default();
    let bad_cam = Camera {
        yaw: f32::NAN,
        pitch: 0.3,
        dist: 1500.0,
    };
    append_taint_ribbons_to_scene(&behind_overlay, &mut nan_cam_scene, &bad_cam, 1200.0, 800.0);
    assert!(nan_cam_scene.items.is_empty());

    let mut nan_vp_scene = Scene::default();
    append_taint_ribbons_to_scene(&behind_overlay, &mut nan_vp_scene, &cam, f32::NAN, 800.0);
    assert!(nan_vp_scene.items.is_empty());
}

// ============================================================================
// 3. scry-wave3-bb-r13-0003: phase.rs dead_end Qed, out-of-order side_of, Qed well
// ============================================================================

#[test]
fn bb_r13_0003_phase_dead_end_qed_out_of_order_side_of_and_qed_well_position() {
    // (a) Dead-end Qed node MUST NOT be classified as RunOutcome::Qed.
    for status in ["quarantined", "failed", "open", "proved"] {
        let dead_qed_strand = ProofStrand {
            theorem: format!("dead-qed-{status}"),
            statement: String::new(),
            source_label: "test".into(),
            status: status.into(),
            nodes: vec![
                mk_node(0, NodeKind::Root, false, None),
                mk_node(1, NodeKind::Qed, true, None), // dead_end = true!
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
            notice: None,
            demo: false,
        };
        let pf = compute_phase_field(&[dead_qed_strand]);
        assert_eq!(
            pf.qed_runs, 0,
            "dead_end Qed with status=`{status}` must not be counted as qed_runs"
        );
        assert_eq!(pf.quarantine_runs, 1);
    }

    // (b) Out-of-order `side_of` child appearing BEFORE its parent must anchor at parent,
    //     not snap to [0.0, 0.0]. Compare curl/density around the parent's opposing cycle
    //     in normal order vs reversed child-before-parent order.
    let mk_cycle_strand = |child_first: bool| {
        // Main spine: 0 at (-890, +440), 1 at (0, 0), 2 at (+890, -440).
        // Attach 3 side_of children to node 2 (far corner (+890, -440)) with an Opposes 3-cycle.
        let n0 = mk_node(0, NodeKind::Root, false, None);
        let n1 = mk_node(1, NodeKind::Split, false, None);
        let n2 = mk_node(2, NodeKind::Split, false, None);
        let c1 = mk_node(10, NodeKind::Subgoal, false, Some(2));
        let c2 = mk_node(11, NodeKind::Subgoal, false, Some(2));
        let c3 = mk_node(12, NodeKind::Subgoal, false, Some(2));
        let nodes = if child_first {
            vec![c1, c2, c3, n0, n1, n2]
        } else {
            vec![n0, n1, n2, c1, c2, c3]
        };
        ProofStrand {
            theorem: "side-of-order".into(),
            statement: String::new(),
            source_label: "test".into(),
            status: "held".into(),
            nodes,
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: vec![
                Link { from: 10, to: 11, style: LinkStyle::Opposes },
                Link { from: 11, to: 12, style: LinkStyle::Opposes },
                Link { from: 12, to: 10, style: LinkStyle::Opposes },
            ],
            notice: None,
            demo: false,
        }
    };

    let pf_child_first = compute_phase_field(&[mk_cycle_strand(true)]);
    // Parent node 2 is at (+890, -440), so its side_of children are around x >= +1040, z in [-640, -240].
    // If out-of-order side_of had snapped to [0, 0], density near (+1040, -440) would be near zero!
    let far_density: f32 = pf_child_first
        .cells
        .iter()
        .filter(|c| c.x > 800.0 && c.z < -200.0)
        .map(|c| c.density)
        .sum();
    assert!(
        far_density > 2.0,
        "out-of-order side_of children must anchor near parent (+890,-440), not [0,0]; far_density={far_density}"
    );

    // (c) Proved strand with Qed at node 0 (left corner (-890, +440)) followed by a trailing
    //     main-spine dead-end node at (+890, -440): Qed gravity well must be splatted near
    //     the actual Qed node (-890, +440), NOT at traj.last() (+890, -440).
    let trailing_strand = ProofStrand {
        theorem: "qed-before-trailing".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, NodeKind::Qed, false, None),       // (-890, +440)
            mk_node(1, NodeKind::Auto, true, None),       // (0, 0)
            mk_node(2, NodeKind::Leap, true, None),       // (+890, -440) = traj.last()
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let pf_qed = compute_phase_field(&[trailing_strand]);
    assert_eq!(pf_qed.qed_runs, 1);
    let well_near_qed: f32 = pf_qed
        .cells
        .iter()
        .filter(|c| (c.x - (-890.0)).hypot(c.z - 440.0) < 350.0)
        .map(|c| c.well)
        .fold(0.0_f32, f32::max);
    let well_near_last: f32 = pf_qed
        .cells
        .iter()
        .filter(|c| (c.x - 890.0).hypot(c.z - (-440.0)) < 350.0)
        .map(|c| c.well)
        .fold(0.0_f32, f32::max);
    assert!(
        well_near_qed > well_near_last && well_near_qed > 0.5,
        "Qed gravity well must peak at actual Qed node (-890,+440) rather than traj.last() (+890,-440): near_qed={well_near_qed}, near_last={well_near_last}"
    );
}
