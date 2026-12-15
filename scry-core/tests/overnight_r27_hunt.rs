//! Overnight Campaign Round 27 (`scry-wave3-r27-fuzz-0001` .. `0010`) regression tests.

use scry_core::graph_math::{holten_bundle_points, MAX_HOLTEN_SAMPLES};
use scry_core::space::{project, project_fly, project_polyline_clipped, Camera, FlyCamera, OrbitCamera};
use scry_core::{
    adapt_lean_and_or_to_scry_trace, digest_check_diff_json, digest_repo_focused_json,
    digest_repo_json, digest_trace_json, layout_repo_atlas, layout_repo_fly,
    layout_repo_vitrification, pierce_traces, solve_voronoi_level, BoundaryState, CommitFrame,
    Coupling, DivinationVerdict, Link, LinkStyle, ModuleKind, ModuleSnapshot, Node, NodeKind,
    Outpost, PierceConfig, PowerSite, ProofStrand, RepoAtlas, RepoFlyFrame, RepoFrame, Tether,
    Threshold, ThresholdKind, VoronoiCell,
};
use std::collections::HashMap;
use std::process::Command;

fn mk_node(id: usize, kind: NodeKind, title: &str, goal_state: &str) -> Node {
    Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.to_string(),
        tactic: format!("{kind:?}"),
        goal_state: goal_state.to_string(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of: None,
    }
}

fn non_contiguous_repo_atlas() -> RepoAtlas {
    let m1 = ModuleSnapshot {
        id: 10,
        name: "crates/alpha".into(),
        kind: ModuleKind::Core,
        loc: 420,
        files: 3,
        churn: 5,
        touched: true,
        delta_in_commit: 12,
        top_files: vec![("crates/alpha/src/lib.rs".into(), 420)],
    };
    let m2 = ModuleSnapshot {
        id: 25,
        name: "crates/beta".into(),
        kind: ModuleKind::Core,
        loc: 280,
        files: 2,
        churn: 3,
        touched: false,
        delta_in_commit: 0,
        top_files: vec![("crates/beta/src/lib.rs".into(), 280)],
    };
    let frame = CommitFrame {
        index: 0,
        hash: "deadbee".into(),
        timestamp: 1_700_000_000,
        subject: "init".into(),
        added: 700,
        deleted: 0,
        total_loc: 700,
        modules: vec![m1, m2],
        couplings: vec![
            Coupling { a: 10, b: 25, weight: 7 },
            Coupling { a: 10, b: 999, weight: 3 },
        ],
    };
    RepoAtlas {
        name: "non-contiguous-repo".into(),
        path: ".".into(),
        frames: vec![frame],
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        voronoi_cells: vec![
            VoronoiCell {
                uid: scry_core::path_uid("crates/alpha"),
                polygon: vec![[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]],
                centroid: [50.0, 50.0],
                area: 10_000.0,
            },
            VoronoiCell {
                uid: scry_core::path_uid("crates/beta"),
                polygon: vec![[100.0, 0.0], [200.0, 0.0], [200.0, 100.0], [100.0, 100.0]],
                centroid: [150.0, 50.0],
                area: 10_000.0,
            },
        ],
        file_co_changes: Vec::new(),
    }
}

#[test]
fn r27_fuzz_0001_holten_bundle_caps_samples_and_avoids_float_overflow() {
    // 1. usize::MAX must not panic on `samples + 1` and must cap to MAX_HOLTEN_SAMPLES + 1.
    let pts = holten_bundle_points(&[[0.0, 0.0, 0.0], [10.0, 20.0, 30.0]], 0.5, usize::MAX);
    assert_eq!(pts.len(), MAX_HOLTEN_SAMPLES + 1);
    assert!(pts.iter().all(|p| p.iter().all(|v| v.is_finite())));

    // 2. Extreme finite coordinates must stay finite (f64 interpolation avoids pn - p0 Inf overflow).
    let extreme = holten_bundle_points(&[[-2.0e38, 0.0, 0.0], [2.0e38, 0.0, 0.0]], 0.5, 4);
    assert_eq!(extreme.len(), 5);
    assert!(extreme.iter().all(|p| p.iter().all(|v| v.is_finite())));

    // 3. Non-finite control points fail closed to empty Vec.
    let poisoned = holten_bundle_points(&[[f32::NAN, 0.0, 0.0], [1.0, 2.0, 3.0]], 0.5, 4);
    assert!(poisoned.is_empty());
}

#[test]
fn r27_fuzz_0002_space_rejects_non_positive_viewport_and_distance_to_avoids_f32_overflow() {
    let cam = Camera::default();
    let p_neg = project(&cam, [0.0, 0.0, 0.0], 800.0, -600.0);
    assert_eq!(p_neg.scale, 0.0);
    assert!(p_neg.x.is_finite() && p_neg.y.is_finite());

    let p_zero = project(&cam, [0.0, 0.0, 0.0], 0.0, 600.0);
    assert_eq!(p_zero.scale, 0.0);

    let (strips, _) =
        project_polyline_clipped(&cam, &[[0.0, 0.0, 0.0], [10.0, 10.0, 0.0]], -100.0, 600.0);
    assert!(strips.is_empty());

    let fly = FlyCamera::default();
    assert!(project_fly(&fly, [0.0, 0.0, 0.0], 800.0, -10.0).is_none());
    assert!(project_fly(&fly, [0.0, 0.0, 0.0], 0.0, 600.0).is_none());

    // Large finite coordinates >= 2e19 must not overflow distance_to to Inf.
    let d_fly = fly.distance_to([2.0e19, 0.0, 0.0]);
    assert!(d_fly.is_finite() && d_fly > 1.0e19, "got {d_fly}");

    let orb = OrbitCamera::default();
    let d_orb = orb.distance_to([2.0e19, 0.0, 0.0]);
    assert!(d_orb.is_finite() && d_orb > 1.0e19, "got {d_orb}");
}

#[test]
fn r27_fuzz_0003_voronoi_recenters_extreme_finite_sites_inside_parent_poly() {
    let square = [[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]];
    let mut sites = vec![
        PowerSite {
            uid: 1,
            pos: [1.0e200, 1.0e200],
            weight: 1.0,
            target_area: 5_000.0,
        },
        PowerSite {
            uid: 2,
            pos: [50.0, 50.0],
            weight: 1.0,
            target_area: 5_000.0,
        },
    ];
    let cells = solve_voronoi_level(&square, &mut sites);
    assert_eq!(cells.len(), 2);
    for c in &cells {
        assert!(c.polygon.len() >= 3, "site {} lost its cell", c.uid);
        assert!(c.area > 1_000.0, "site {} area collapsed to {}", c.uid, c.area);
    }
    let total_area: f64 = cells.iter().map(|c| c.area).sum();
    assert!(
        (total_area - 10_000.0).abs() < 100.0,
        "total area must conserve parent_area (10000), got {total_area}"
    );
}

#[test]
fn r27_fuzz_0004_pierce_traces_strips_truth_prefix_and_rejects_belnap_states() {
    let thr = Threshold::new("a", "b", ThresholdKind::Crate);
    let cfg = PierceConfig::default();

    for (gs, expected) in [
        ("truth = FALSE", DivinationVerdict::Glamour),
        ("truth = BOTH", DivinationVerdict::Glamour),
        ("truth = CONFLICT", DivinationVerdict::Glamour),
        ("truth = ERROR", DivinationVerdict::Glamour),
        ("truth = UNKNOWN", DivinationVerdict::Unfathomed),
        ("truth = UNFATHOMED", DivinationVerdict::Unfathomed),
        ("truth = NONE", DivinationVerdict::Unfathomed),
    ] {
        let strand = ProofStrand {
            theorem: "k3-check".into(),
            statement: String::new(),
            source_label: "test".into(),
            status: "proved".into(),
            nodes: vec![mk_node(0, NodeKind::Auto, "step", gs)],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
            notice: None,
            demo: false,
        };
        let rep = pierce_traces(&strand, &strand, &thr, &cfg);
        assert_eq!(
            rep.verdict, expected,
            "goal_state `{gs}` must yield {expected:?}, got {:?}",
            rep.verdict
        );
    }
}

#[test]
fn r27_fuzz_0005_digest_repo_handles_non_contiguous_module_ids_without_panic() {
    let atlas = non_contiguous_repo_atlas();
    let d = digest_repo_json(&atlas);
    let ghosts = d["co_change_ghost_arches"].as_array().expect("ghosts array");
    assert_eq!(ghosts.len(), 1);
    assert_eq!(ghosts[0]["a"], "crates/alpha");
    assert_eq!(ghosts[0]["b"], "crates/beta");
    assert_eq!(ghosts[0]["co_commits"], 7);

    let df = digest_repo_focused_json(&atlas, Some("crates/alpha"));
    let fghosts = df["focused"]["co_change_ghosts"]
        .as_array()
        .expect("focused ghosts");
    assert_eq!(fghosts.len(), 1);
    assert_eq!(fghosts[0]["peer"], "crates/beta");
}

#[test]
fn r27_fuzz_0006_check_diff_iterative_cycle_dfs_survives_deep_chain() {
    // Run against the current repo (valid git repo for HEAD..HEAD diff) with a 15,000-node
    // synthetic static_deps chain + closing back-edge to prove zero stack overflow.
    let n = 15_000usize;
    let mut static_deps = Vec::with_capacity(n);
    for i in 0..(n - 1) {
        static_deps.push((format!("m{i}"), format!("m{}", i + 1)));
    }
    static_deps.push((format!("m{}", n - 1), "m0".to_string()));
    let mut atlas = non_contiguous_repo_atlas();
    atlas.path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_string_lossy()
        .into_owned();
    atlas.static_deps = static_deps;

    let (val, ok) = digest_check_diff_json(&atlas, "HEAD", 8).expect("check-diff must not overflow");
    assert!(!ok, "15,000-node cycle must fail hard gate");
    let cycles = val["hard_gates"]["crate_cycles"]
        .as_array()
        .expect("crate_cycles");
    assert!(!cycles.is_empty(), "must report the detected cycle");
}

#[test]
fn r27_fuzz_0007_digest_trace_handles_sparse_ids_opposes_cycles_and_belnap_truth() {
    // 1. Non-contiguous node IDs [10, 20] in an Opposes 2-cycle must downgrade status="proved".
    let sparse_cycle = ProofStrand {
        theorem: "sparse-cycle".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(10, NodeKind::Subgoal, "a", ""),
            mk_node(20, NodeKind::Subgoal, "b", ""),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 10, to: 20, style: LinkStyle::Opposes },
            Link { from: 20, to: 10, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let d1 = digest_trace_json(&sparse_cycle, None);
    assert_eq!(d1["status"], "unresolved");

    // 2. Belnap BOTH truth + non-contiguous Outpost.id=7 tethered to a Hole.
    let belnap_and_outpost = ProofStrand {
        theorem: "belnap".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(10, NodeKind::Auto, "conflict-step", "truth = BOTH"),
            mk_node(20, NodeKind::Hole, "open-hold", ""),
        ],
        outposts: vec![Outpost {
            id: 7,
            name: "vault/key.rs".into(),
            library: "security".into(),
            shared_theorems: Vec::new(),
        }],
        tethers: vec![Tether {
            node_id: 20,
            outpost_id: 7,
            dead_end: false,
        }],
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let d2 = digest_trace_json(&belnap_and_outpost, None);
    assert_eq!(d2["status"], "unresolved");
    let holds = d2["open_holds"].as_array().expect("open_holds");
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0]["outposts"][0], "vault/key.rs");
}

#[test]
fn r27_fuzz_0008_repo_layouts_handle_sparse_ids_max_commit_idx_and_nan_frames() {
    let atlas = non_contiguous_repo_atlas();
    let cam = Camera::default();
    let orb = OrbitCamera::default();

    // 1. Valid viewport with non-contiguous module IDs [10, 25] + commit_idx = usize::MAX.
    let s1 = layout_repo_atlas(
        &atlas,
        &cam,
        &RepoFrame {
            w: 1200.0,
            h: 800.0,
            t: 1.0,
            reduced_motion: true,
            commit_idx: usize::MAX,
            scan: None,
        },
    );
    assert!(!s1.items.is_empty());

    let mut bnd = BoundaryState::default();
    let (s2, pos2) = layout_repo_fly(
        &atlas,
        &orb,
        &RepoFlyFrame {
            w: 1200.0,
            h: 800.0,
            t: 1.0,
            reduced_motion: true,
            commit_idx: usize::MAX,
            focused: Some(10),
            camera_moving: false,
            scan: None,
            blast_source: Some(10),
            morph: f32::NAN,
            selected_file: None,
        },
        &mut bnd,
    );
    assert!(!s2.items.is_empty());
    assert!(pos2.contains_key(&10) && pos2.contains_key(&25));

    let mut bnd2 = BoundaryState::default();
    let (s3, pos3) = layout_repo_vitrification(
        &atlas,
        &orb,
        &RepoFlyFrame {
            w: 1200.0,
            h: 800.0,
            t: 1.0,
            reduced_motion: true,
            commit_idx: usize::MAX,
            focused: Some(10),
            camera_moving: false,
            scan: None,
            blast_source: Some(10),
            morph: 0.0,
            selected_file: None,
        },
        &mut bnd2,
    );
    assert!(!s3.items.is_empty());
    assert!(pos3.contains_key(&10) && pos3.contains_key(&25));

    // 2. Non-finite / non-positive viewport dimensions return empty scene safely.
    let s_nan = layout_repo_atlas(
        &atlas,
        &cam,
        &RepoFrame {
            w: f32::NAN,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            commit_idx: 0,
            scan: None,
        },
    );
    assert!(s_nan.items.is_empty());

    let (s_neg, _) = layout_repo_vitrification(
        &atlas,
        &orb,
        &RepoFlyFrame {
            w: -100.0,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            commit_idx: 0,
            focused: None,
            camera_moving: false,
            scan: None,
            blast_source: None,
            morph: 0.0,
            selected_file: None,
        },
        &mut bnd2,
    );
    assert!(s_neg.items.is_empty());
}

#[test]
fn r27_fuzz_0009_lean_and_or_rejects_bad_format_non_object_nodes_and_proved_with_sorry() {
    // 1. Unsupported format must fail closed.
    let bad_fmt = r#"{"format":"wrong/99","nodes":[]}"#;
    assert!(adapt_lean_and_or_to_scry_trace(bad_fmt).is_err());

    // 2. Non-object node entries must fail closed.
    let bad_node = r#"{"format":"lean-and-or/1","nodes":[123]}"#;
    assert!(adapt_lean_and_or_to_scry_trace(bad_node).is_err());

    // 3. status="proved" must be downgraded to "held" when a sorry node is present.
    let sorry_proved = r#"{
        "format": "lean-and-or/1",
        "status": "proved",
        "nodes": [
            {"id": "n0", "kind": "root", "status": "ok"},
            {"id": "n1", "parent": "n0", "kind": "sorry", "status": "sorry"}
        ]
    }"#;
    let adapted = adapt_lean_and_or_to_scry_trace(sorry_proved).expect("valid trace");
    assert_eq!(adapted["status"], "held");
}

#[test]
fn r27_fuzz_0010_scry_cli_pierce_rejects_stray_path_with_traces_and_unused_flags_with_vows() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");

    let out1 = Command::new(bin)
        .args(["pierce", "/stray", "--before", "a.json", "--after", "b.json"])
        .output()
        .expect("run scry-cli");
    assert_eq!(out1.status.code(), Some(2));

    for bad_args in [
        vec!["pierce", ".", "--vows", ".scry-wards.toml", "--max-depth", "2"],
        vec!["pierce", ".", "--vows", ".scry-wards.toml", "--max-nodes", "10"],
        vec!["pierce", ".", "--vows", ".scry-wards.toml", "--opaque", "foo"],
        vec!["pierce", ".", "--vows", ".scry-wards.toml", "--kind", "ward"],
        vec!["pierce", ".", "--vows", ".scry-wards.toml", "--allow-empty-static-edges"],
    ] {
        let out = Command::new(bin)
            .args(&bad_args)
            .output()
            .expect("run scry-cli");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for args {bad_args:?}, got {:?}",
            out.status.code()
        );
    }
}
