use super::*;
use scry_core::repo::{CommitFrame, ModuleKind, ModuleSnapshot};

#[::core::prelude::v1::test]
fn bb_r14_0003_focus_fly_guards_non_positive_and_non_finite_duration() {
    for bad_dur in [0.0_f32, -0.5, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let anim = FocusFly {
            from_target: [0.0, 0.0, 0.0],
            to_target: [120.0, 40.0, -30.0],
            from_dist: 1200.0,
            to_dist: 620.0,
            started: Instant::now(),
            duration_s: bad_dur,
        };
        let (target, dist, finished) = anim.sample_at(0.1);
        assert!(
            finished,
            "expected immediate completion for duration_s={bad_dur}"
        );
        assert_eq!(target, [120.0, 40.0, -30.0]);
        assert_eq!(dist, 620.0);
        assert!(target.iter().all(|v| v.is_finite()));
        assert!(dist.is_finite());
    }

    // Valid positive duration interpolates smoothly with finite arc lift.
    let valid = FocusFly {
        from_target: [0.0, 0.0, 0.0],
        to_target: [100.0, 0.0, 0.0],
        from_dist: 1000.0,
        to_dist: 600.0,
        started: Instant::now(),
        duration_s: 0.5,
    };
    let (mid_target, mid_dist, mid_done) = valid.sample_at(0.25);
    assert!(!mid_done);
    assert!((mid_target[0] - 50.0).abs() < 1e-4);
    assert!((mid_dist - 980.0).abs() < 1e-4); // midpoint 800 + arc_lift 180
    let (end_target, end_dist, end_done) = valid.sample_at(0.5);
    assert!(end_done);
    assert_eq!(end_target, [100.0, 0.0, 0.0]);
    assert_eq!(end_dist, 600.0);
}

#[::core::prelude::v1::test]
fn bb_r14_0003_horizon_strips_match_modules_by_name_across_commits() {
    let mk_mod = |id: usize, name: &str, churn: u32, delta: i64| ModuleSnapshot {
        id,
        name: name.to_string(),
        kind: ModuleKind::Core,
        loc: 100,
        files: 1,
        churn,
        delta_in_commit: delta,
        touched: true,
        top_files: Vec::new(),
    };

    // Frame 0 has only `crates/beta` at vec index 0 (delta +42).
    // Frame 1 inserts `crates/alpha` at vec index 0 (delta +10) and shifts `crates/beta` to vec index 1 (delta +7).
    let atlas = RepoAtlas {
        name: "churn-test".to_string(),
        path: ".".to_string(),
        frames: vec![
            CommitFrame {
                index: 0,
                hash: "c0".to_string(),
                timestamp: 100,
                subject: "init".to_string(),
                total_loc: 100,
                added: 42,
                deleted: 0,
                modules: vec![mk_mod(0, "crates/beta", 5, 42)],
                couplings: Vec::new(),
            },
            CommitFrame {
                index: 1,
                hash: "c1".to_string(),
                timestamp: 200,
                subject: "reorder".to_string(),
                total_loc: 200,
                added: 17,
                deleted: 0,
                modules: vec![
                    mk_mod(0, "crates/alpha", 3, 10),
                    mk_mod(1, "crates/beta", 9, 7),
                ],
                couplings: Vec::new(),
            },
        ],
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };

    let strips = build_horizon_strips(&atlas, 7);
    assert_eq!(strips.len(), 2);
    // Ranked by churn descending: beta (churn 9) first, alpha (churn 3) second.
    assert_eq!(strips[0].0, 1);
    assert_eq!(strips[0].1, "beta");
    assert_eq!(strips[0].2, vec![42, 7]);
    assert_eq!(strips[1].0, 0);
    assert_eq!(strips[1].1, "alpha");
    assert_eq!(strips[1].2, vec![0, 10]);

    // Empty frames must return empty strips without panicking.
    let empty = RepoAtlas {
        frames: Vec::new(),
        ..atlas
    };
    assert!(build_horizon_strips(&empty, 7).is_empty());
}

#[::core::prelude::v1::test]
fn r19_0002_horizon_scrub_scroll_viewport_and_module_id_guards() {
    // i64::MIN delta must never panic on abs().
    let min_mag = horizon_delta_magnitude(i64::MIN, 180.0);
    assert!(min_mag.is_finite() && min_mag > 0.0);
    assert_eq!(horizon_delta_magnitude(100, 0.0), 0.0);
    assert_eq!(horizon_delta_magnitude(100, f32::NAN), 0.0);

    // Extreme scrub deltas must saturate without overflowing.
    assert_eq!(scrub_commit_index(0, isize::MIN, 5), 0);
    assert_eq!(scrub_commit_index(4, isize::MAX, 5), 4);
    assert_eq!(scrub_commit_index(0, isize::MAX, 0), 0);
    assert_eq!(scrub_commit_index(2, -1, 5), 1);

    // Zero and non-finite scroll deltas must not trigger spurious zoom-out.
    assert_eq!(scroll_zoom_factor(0.0), None);
    assert_eq!(scroll_zoom_factor(-0.0), None);
    assert_eq!(scroll_zoom_factor(f32::NAN), None);
    assert_eq!(scroll_zoom_factor(f32::INFINITY), None);
    assert_eq!(scroll_zoom_factor(1.0), Some(0.88));
    assert_eq!(scroll_zoom_factor(-1.0), Some(1.14));

    // Non-finite or huge viewport dimensions clamp cleanly.
    assert_eq!(sanitize_canvas_dim(f32::NAN, 390.0, 320.0), 320.0);
    assert_eq!(sanitize_canvas_dim(f32::INFINITY, 390.0, 320.0), 320.0);
    assert_eq!(sanitize_canvas_dim(100_000.0, 390.0, 320.0), 16_384.0);
    assert_eq!(sanitize_canvas_dim(1200.0, 390.0, 320.0), 810.0);

    // Non-contiguous module IDs resolve by m.id rather than Vec index.
    let mods = vec![
        ModuleSnapshot {
            id: 7,
            name: "crates/seven".into(),
            kind: ModuleKind::Core,
            loc: 100,
            files: 1,
            churn: 1,
            delta_in_commit: 0,
            touched: false,
            top_files: Vec::new(),
        },
        ModuleSnapshot {
            id: 42,
            name: "crates/fortytwo".into(),
            kind: ModuleKind::Core,
            loc: 200,
            files: 2,
            churn: 2,
            delta_in_commit: 0,
            touched: false,
            top_files: Vec::new(),
        },
    ];
    assert_eq!(
        find_module_by_id(&mods, 42).map(|m| m.name.as_str()),
        Some("crates/fortytwo")
    );
    assert!(find_module_by_id(&mods, 0).is_none());
}

#[::core::prelude::v1::test]
fn r23_fuzz_0009_repo_view_drag_delta_and_focus_fly_guard_non_finite() {
    assert_eq!(finite_drag_delta(f32::NAN, 0.0), None);
    assert_eq!(finite_drag_delta(0.0, f32::NEG_INFINITY), None);
    assert_eq!(finite_drag_delta(f32::MAX, f32::MAX), None);
    let (dx, dy, d) = finite_drag_delta(6.0, 8.0).expect("finite delta");
    assert_eq!((dx, dy), (6.0, 8.0));
    assert!((d - 10.0).abs() < 1e-5);

    // Non-finite FocusFly endpoints/distances must not propagate NaN/Inf into camera state.
    let poisoned = FocusFly {
        from_target: [f32::NAN, 0.0, 0.0],
        to_target: [10.0, 20.0, 30.0],
        from_dist: f32::INFINITY,
        to_dist: 620.0,
        started: Instant::now(),
        duration_s: 0.5,
    };
    let (tgt, dist, done) = poisoned.sample_at(0.1);
    assert!(done);
    assert_eq!(tgt, [10.0, 20.0, 30.0]);
    assert_eq!(dist, 620.0);

    let poisoned_dest = FocusFly {
        from_target: [0.0, 0.0, 0.0],
        to_target: [f32::INFINITY, f32::NAN, 0.0],
        from_dist: 1200.0,
        to_dist: f32::NAN,
        started: Instant::now(),
        duration_s: 0.5,
    };
    let (tgt2, dist2, done2) = poisoned_dest.sample_at(0.1);
    assert!(done2);
    assert!(tgt2.iter().all(|v| v.is_finite()));
    assert!(dist2.is_finite() && dist2 > 0.0);
}

#[::core::prelude::v1::test]
fn r26_fuzz_0010_horizon_bar_height_telemetry_height_and_drag_origin_guards() {
    // Horizon bar height must stay within [0.0, strip_h] even for sub-pixel strip_h < 1.0.
    let h_sub = horizon_bar_height(1.0, 0.5);
    assert!((0.0..=0.5).contains(&h_sub), "got {h_sub}");
    assert_eq!(horizon_bar_height(f32::NAN, 8.0), 0.0);
    assert_eq!(horizon_bar_height(0.5, -2.0), 0.0);

    // Telemetry strip/cell heights sanitize NaN/Inf/negative to HORIZON_RAIL_HEIGHT_PX.
    assert_eq!(sanitize_telemetry_height(f32::NAN), HORIZON_RAIL_HEIGHT_PX);
    assert_eq!(
        sanitize_telemetry_height(f32::INFINITY),
        HORIZON_RAIL_HEIGHT_PX
    );
    assert_eq!(sanitize_telemetry_height(-4.0), HORIZON_RAIL_HEIGHT_PX);
    assert_eq!(sanitize_telemetry_height(0.0), HORIZON_RAIL_HEIGHT_PX);
    assert_eq!(sanitize_telemetry_height(12.0), 12.0);
    assert_eq!(sanitize_telemetry_height(500.0), 64.0);

    // Non-finite drag origin must be rejected so drag state cannot wedge.
    assert!(finite_drag_origin(point(px(f32::NAN), px(10.0))).is_none());
    assert!(finite_drag_origin(point(px(10.0), px(f32::INFINITY))).is_none());
    assert!(finite_drag_origin(point(px(10.0), px(20.0))).is_some());
}

#[::core::prelude::v1::test]
fn r27_fuzz_0011_horizon_breach_dot_and_playhead_clamping() {
    // Breach dot height must never overflow sub-2px strip heights.
    assert_eq!(horizon_breach_dot_height(0.8), 0.8);
    assert_eq!(horizon_breach_dot_height(8.0), 2.0);
    assert_eq!(horizon_breach_dot_height(-1.0), 0.0);
    assert_eq!(horizon_breach_dot_height(f32::NAN), 0.0);

    // Playhead X must stay strictly within [0.0, w] even when cur_idx >= n.
    let x_oob = horizon_playhead_x(99, 4, 100.0);
    assert!(
        (0.0..=100.0).contains(&x_oob),
        "expected [0,100], got {x_oob}"
    );
    assert!((x_oob - 87.5).abs() < 1e-4);
    assert_eq!(horizon_playhead_x(0, 0, 100.0), 0.0);
    assert_eq!(horizon_playhead_x(1, 4, f32::NAN), 0.0);
}
