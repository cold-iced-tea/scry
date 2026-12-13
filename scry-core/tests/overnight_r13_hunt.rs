//! Overnight Campaign Round 13 regression suite:
//! - Bandit Bob R11 P1s (`scry-wave3-bb-r11-0001..0003`)
//! - Round 13 `space`/`house`/`chassis`/`voronoi` self-fuzz defects (`scry-wave3-r13-fuzz-0001..0004`)

use scry_core::chassis::{build_meta_chassis, ControlStratum};
use scry_core::house::{
    cached_house_cells, seed_house_sites, HouseBlueprint, HouseRoom, RoomKind,
};
use scry_core::scene::{Link, LinkStyle, Node, NodeKind, ProofStrand};
use scry_core::space::{
    project_fly, project_poly_target, project_polyline_clipped, project_target, Camera, FlyCamera,
    OrbitCamera,
};
use scry_core::voronoi::{
    clip_power_cell, path_uid, polygon_area_centroid, seed_sites_hilbert, solve_voronoi_level,
    PowerSite,
};
use std::collections::HashSet;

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

fn mk_proof(nodes: Vec<Node>, links: Vec<Link>) -> ProofStrand {
    ProofStrand {
        theorem: "r13-test".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "open".into(),
        nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links,
        notice: None,
        demo: false,
    }
}

fn mk_room(id: usize, name: &str, wing: &str, kind: RoomKind, loc: usize, fiedler: f32) -> HouseRoom {
    HouseRoom {
        id,
        name: name.to_string(),
        signature: format!("fn {name}()"),
        wing: wing.to_string(),
        kind,
        is_pub: kind == RoomKind::PubDoor,
        line_start: 1 + id * 10,
        line_end: 1 + id * 10 + loc,
        loc,
        branches: 0,
        branch_density: 0.0,
        has_hazard: false,
        hazard_reasons: Vec::new(),
        fan_in: 0,
        fan_out: 0,
        fiedler,
        partition: 1,
        folded_names: Vec::new(),
    }
}

// ============================================================================
// Part 1: Bandit Bob Round 11 (3 P1s)
// ============================================================================

#[test]
fn bb_r11_0001_polyline_clipper_splits_disconnected_segments_and_guards_nan() {
    let cam = Camera::default();
    // Point 0 is in front-left, point 1 is far behind NEAR_CLIP, point 2 is in front-right.
    let pts = [
        [-400.0, 0.0, 0.0],
        [0.0, 0.0, -4000.0],
        [400.0, 0.0, 0.0],
    ];
    let (strips, avg_depth) = project_polyline_clipped(&cam, &pts, 1200.0, 800.0);
    assert_eq!(
        strips.len(),
        2,
        "exiting behind NEAR_CLIP and re-entering must produce 2 separate sub-polylines, not 1 merged strip"
    );
    assert_eq!(strips[0].len(), 2);
    assert_eq!(strips[1].len(), 2);
    assert!(avg_depth.is_finite());
    for strip in &strips {
        for &[x, y] in strip {
            assert!(x.is_finite() && y.is_finite());
        }
    }

    // NaN / Inf coordinates in project_polyline_clipped must never emit NaN/Inf.
    let nan_pts = [
        [-400.0, 0.0, 0.0],
        [f32::NAN, 0.0, 0.0],
        [400.0, 0.0, 0.0],
        [500.0, 0.0, 0.0],
    ];
    let (nan_strips, nan_depth) = project_polyline_clipped(&cam, &nan_pts, 1200.0, 800.0);
    assert!(nan_depth.is_finite());
    assert_eq!(nan_strips.len(), 1, "finite segment after NaN break should still project cleanly");
    for strip in &nan_strips {
        for &[x, y] in strip {
            assert!(x.is_finite() && y.is_finite());
        }
    }

    // Non-finite camera or viewport returns empty cleanly.
    let bad_cam = Camera {
        yaw: f32::NAN,
        ..Camera::default()
    };
    let (empty_strips, empty_depth) = project_polyline_clipped(&bad_cam, &pts, 1200.0, 800.0);
    assert!(empty_strips.is_empty());
    assert_eq!(empty_depth, 0.0);

    // project_poly_target must reject NaN/Inf polygon vertices and non-finite cameras/viewports.
    let orbit = OrbitCamera::default();
    let bad_poly = [
        [0.0, 0.0, 0.0],
        [f32::NAN, 0.0, 100.0],
        [100.0, 0.0, 100.0],
        [100.0, 0.0, 0.0],
    ];
    let (poly_out, poly_depth) = project_poly_target(&orbit, &bad_poly, 1200.0, 800.0);
    assert!(poly_out.is_empty(), "polygon with NaN vertex must be rejected");
    assert_eq!(poly_depth, 0.0);

    let inf_poly = [
        [0.0, 0.0, 0.0],
        [f32::INFINITY, 0.0, 100.0],
        [100.0, 0.0, 100.0],
    ];
    let (inf_out, inf_depth) = project_poly_target(&orbit, &inf_poly, 1200.0, 800.0);
    assert!(inf_out.is_empty(), "polygon with Inf vertex must be rejected");
    assert_eq!(inf_depth, 0.0);
}

#[test]
fn bb_r11_0002_cached_house_cells_invalidates_on_same_count_edits() {
    let inset = [
        [0.0, 0.0],
        [200.0, 0.0],
        [200.0, 200.0],
        [0.0, 200.0],
    ];
    let bp1 = HouseBlueprint {
        rel_path: "src/bb_r11_0002_same_count.rs".into(),
        total_loc: 110,
        wings: vec!["Alpha".into(), "Beta".into()],
        rooms: vec![
            mk_room(0, "fn_alpha", "Alpha", RoomKind::PubDoor, 10, -0.5),
            mk_room(1, "fn_beta", "Beta", RoomKind::Helper, 100, 0.5),
        ],
        hallways: Vec::new(),
        god_rooms: Vec::new(),
        untested_pub_doors: Vec::new(),
        split_seam: None,
    };
    // Same rel_path and same rooms.len() == 2, but renamed and LOC weights inverted!
    let bp2 = HouseBlueprint {
        rel_path: "src/bb_r11_0002_same_count.rs".into(),
        total_loc: 110,
        wings: vec!["Alpha".into(), "Beta".into()],
        rooms: vec![
            mk_room(0, "fn_alpha_renamed", "Alpha", RoomKind::PubDoor, 100, -0.5),
            mk_room(1, "fn_beta_renamed", "Beta", RoomKind::Helper, 10, 0.5),
        ],
        hallways: Vec::new(),
        god_rooms: Vec::new(),
        untested_pub_doors: Vec::new(),
        split_seam: None,
    };

    let c1 = cached_house_cells(&bp1, &inset);
    let c2 = cached_house_cells(&bp2, &inset);
    assert_eq!(c1.len(), 2);
    assert_eq!(c2.len(), 2);

    let uid1_0 = path_uid("src/bb_r11_0002_same_count.rs::Alpha#fn_alpha");
    let uid2_0 = path_uid("src/bb_r11_0002_same_count.rs::Alpha#fn_alpha_renamed");
    assert_eq!(c1[0].uid, uid1_0);
    assert_eq!(c2[0].uid, uid2_0, "same-count rename must invalidate cached room UIDs");
    assert!(
        c2[0].area > c1[0].area * 2.0,
        "same-count LOC resize must invalidate cached Voronoi areas: c1[0]={} c2[0]={}",
        c1[0].area,
        c2[0].area
    );
}

#[test]
fn bb_r11_0003_build_meta_chassis_tracks_all_retry_ranges_by_trace_order() {
    // Part A: Two distinct backward Supports retry loops (3->1 and 7->5).
    let nodes: Vec<Node> = (0..9)
        .map(|i| mk_node(i, &format!("worker-{i}"), NodeKind::Auto))
        .collect();
    let links = vec![
        Link {
            from: 3,
            to: 1,
            style: LinkStyle::Supports,
        },
        Link {
            from: 7,
            to: 5,
            style: LinkStyle::Supports,
        },
    ];
    let proof = mk_proof(nodes, links);
    let visible: HashSet<usize> = (0..9).collect();
    let (_bays, pos) = build_meta_chassis(&proof, &visible, [0.0, 0.0, 0.0]);
    let worker_y = ControlStratum::Worker.world_y();

    // Node 2 is inside first retry loop (1..=3), h_idx=1 -> sin(TAU/5) != 0
    assert!(
        (pos[&2][1] - worker_y).abs() > 10.0,
        "first retry loop must not be overwritten by second retry loop: y2={}",
        pos[&2][1]
    );
    // Node 6 is inside second retry loop (5..=7), h_idx=1 -> sin(TAU/5) != 0
    assert!(
        (pos[&6][1] - worker_y).abs() > 10.0,
        "second retry loop must also trigger helix offset: y6={}",
        pos[&6][1]
    );
    // Node 4 is between the two retry loops -> no helix offset
    assert!(
        (pos[&4][1] - worker_y).abs() < 1e-3,
        "node outside both retry ranges must stay on Worker plane: y4={}",
        pos[&4][1]
    );

    // Part B: Non-monotonic node IDs [100, 5, 50] with a FORWARD Supports link 100 -> 5.
    // Raw numeric comparison (100 > 5) would falsely classify 100 -> 5 as a backward retry loop
    // and falsely include node 50 (since 5 <= 50 <= 100).
    let sparse_nodes = vec![
        mk_node(100, "first", NodeKind::Auto),
        mk_node(5, "second", NodeKind::Auto),
        mk_node(50, "third", NodeKind::Auto),
    ];
    let sparse_links = vec![Link {
        from: 100,
        to: 5,
        style: LinkStyle::Supports,
    }];
    let sparse_proof = mk_proof(sparse_nodes, sparse_links);
    let sparse_vis: HashSet<usize> = [100, 5, 50].into_iter().collect();
    let (_sbays, spos) = build_meta_chassis(&sparse_proof, &sparse_vis, [0.0, 0.0, 0.0]);
    for id in [100, 5, 50] {
        assert!(
            (spos[&id][1] - worker_y).abs() < 1e-3,
            "forward Supports link 100->5 in trace order must not trigger retry helix on node {id}: y={}",
            spos[&id][1]
        );
    }
}

// ============================================================================
// Part 2: Round 13 Self-Fuzz Regression Tests (`scry-wave3-r13-fuzz-0001..0004`)
// ============================================================================

#[test]
fn r13_fuzz_0001_project_fly_and_camera_mutators_guard_nan_inf_and_overflow() {
    let fly = FlyCamera::default();
    assert!(
        project_fly(&fly, [f32::NAN, 0.0, 0.0], 1200.0, 800.0).is_none(),
        "project_fly must return None on NaN point"
    );
    assert!(
        project_fly(&fly, [0.0, 0.0, 0.0], f32::NAN, 800.0).is_none(),
        "project_fly must return None on NaN viewport"
    );
    let orbit = OrbitCamera::default();
    assert!(
        project_target(&orbit, [0.0, f32::INFINITY, 0.0], 1200.0, 800.0).is_none(),
        "project_target must return None on Inf point"
    );

    let mut cam = Camera::default();
    cam.turn(f32::NAN, f32::INFINITY);
    cam.zoom(f32::NAN);
    assert!(cam.yaw.is_finite() && cam.pitch.is_finite() && cam.dist.is_finite());

    let mut fcam = FlyCamera::default();
    fcam.look(f32::NAN, f32::NEG_INFINITY);
    fcam.move_local(f32::NAN, 10.0, 0.0);
    fcam.move_local(f32::MAX, f32::MAX, f32::MAX);
    assert!(
        fcam.yaw.is_finite()
            && fcam.pitch.is_finite()
            && fcam.pos.iter().all(|v| v.is_finite())
    );

    let mut ocam = OrbitCamera::default();
    ocam.turn(f32::NAN, f32::INFINITY);
    ocam.zoom_log(f32::NAN);
    ocam.zoom_log(-2.0);
    ocam.pan_local(f32::NAN, 0.0, 0.0);
    ocam.pan_local(1e38, 1e38, 1e38);
    assert!(
        ocam.yaw.is_finite()
            && ocam.pitch.is_finite()
            && ocam.dist.is_finite()
            && ocam.target.iter().all(|v| v.is_finite()),
        "OrbitCamera must remain finite under NaN/Inf/overflowing pan: {ocam:?}"
    );
}

#[test]
fn r13_fuzz_0002_seed_house_sites_handles_mismatched_test_annex_nan_fiedler_and_bad_poly() {
    let poly = [
        [0.0, 0.0],
        [100.0, 0.0],
        [100.0, 100.0],
        [0.0, 100.0],
    ];
    let bp = HouseBlueprint {
        rel_path: "src/fuzz_house.rs".into(),
        total_loc: 60,
        wings: vec!["CustomWing".into()],
        rooms: vec![
            // RoomKind::TestAnnex with wing != "Test Annex" previously panicked on by_wing["Test Annex"]!
            mk_room(0, "t1", "CustomWing", RoomKind::TestAnnex, 20, f32::NAN),
            mk_room(1, "h1", "CustomWing", RoomKind::Helper, 20, -0.5),
            mk_room(2, "h2", "CustomWing", RoomKind::Helper, 20, f32::NAN),
            mk_room(3, "h3", "CustomWing", RoomKind::Helper, 20, 0.5),
        ],
        hallways: Vec::new(),
        god_rooms: Vec::new(),
        untested_pub_doors: Vec::new(),
        split_seam: None,
    };

    let sites = seed_house_sites(&bp, &poly);
    assert_eq!(sites.len(), 4);
    for s in &sites {
        assert!(
            s.pos[0].is_finite()
                && s.pos[1].is_finite()
                && s.weight.is_finite()
                && s.target_area.is_finite(),
            "all seeded PowerSites must be finite: {s:?}"
        );
    }

    // Non-finite file_poly returns empty instead of NaN sites.
    let bad_poly = [[0.0, 0.0], [f64::NAN, 0.0], [100.0, 100.0]];
    assert!(seed_house_sites(&bp, &bad_poly).is_empty());
}

#[test]
fn r13_fuzz_0003_voronoi_guards_nan_and_extreme_range_polygons() {
    // 1. polygon_area_centroid on NaN and overflowing 1e160 vertices must return finite (0.0, [0.0, 0.0]).
    let (a_nan, c_nan) = polygon_area_centroid(&[[0.0, 0.0], [f64::NAN, 1.0], [1.0, 0.0]]);
    assert!(a_nan.is_finite() && c_nan[0].is_finite() && c_nan[1].is_finite());
    assert_eq!(a_nan, 0.0);

    let (a_big, c_big) = polygon_area_centroid(&[
        [0.0, 0.0],
        [1e160, 0.0],
        [1e160, 1e160],
        [0.0, 1e160],
    ]);
    assert!(a_big.is_finite() && c_big[0].is_finite() && c_big[1].is_finite());

    // 2. clip_power_cell must reject non-finite parent_poly instead of copying NaN into `out`.
    let sites = vec![PowerSite {
        uid: 1,
        pos: [5.0, 5.0],
        weight: 1.0,
        target_area: 10.0,
    }];
    let bad_parent = [[0.0, 0.0], [f64::NAN, 0.0], [10.0, 10.0]];
    let mut out = vec![[1.0, 1.0]];
    let mut scratch = Vec::new();
    let mut order = Vec::new();
    clip_power_cell(0, &sites, &bad_parent, &mut out, &mut scratch, &mut order);
    assert!(out.is_empty(), "clip_power_cell must clear out on non-finite parent_poly");

    // 3. seed_sites_hilbert on extreme finite span [-1e308, 1e308] must not emit Inf/NaN positions.
    let extreme_poly = [[-1e308, 0.0], [1e308, 0.0], [0.0, 1.0]];
    let names = vec!["a".to_string(), "b".to_string()];
    let weights = vec![1.0, 1.0];
    let seeded = seed_sites_hilbert(&names, &weights, &extreme_poly);
    for s in &seeded {
        assert!(s.pos[0].is_finite() && s.pos[1].is_finite());
    }

    // 4. Determinism check on solve_voronoi_level.
    let square = [[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]];
    let mut s1 = seed_sites_hilbert(&names, &[2.0, 3.0], &square);
    let mut s2 = seed_sites_hilbert(&names, &[2.0, 3.0], &square);
    let r1 = solve_voronoi_level(&square, &mut s1);
    let r2 = solve_voronoi_level(&square, &mut s2);
    assert_eq!(r1.len(), r2.len());
    for (c1, c2) in r1.iter().zip(r2.iter()) {
        assert_eq!(c1.uid, c2.uid);
        assert_eq!(c1.area.to_bits(), c2.area.to_bits());
        assert_eq!(c1.polygon, c2.polygon);
    }
}

#[test]
fn r13_fuzz_0004_build_meta_chassis_dedups_duplicate_ids_and_guards_extreme_shift() {
    let mut child = mk_node(2, "side-child", NodeKind::Auto);
    child.side_of = Some(1);
    let nodes = vec![
        mk_node(1, "root", NodeKind::Root),
        mk_node(1, "root-dup", NodeKind::Root),
        child.clone(),
        child,
    ];
    let proof = mk_proof(nodes, Vec::new());
    let visible: HashSet<usize> = [1, 2].into_iter().collect();

    let (bays, pos) = build_meta_chassis(&proof, &visible, [f32::MAX, f32::MAX, f32::MAX]);
    assert_eq!(bays.len(), 1);
    assert_eq!(
        bays[0].nodes,
        vec![1, 2],
        "duplicate node IDs must be deduplicated in EpochBay.nodes"
    );
    assert!(bays[0].center_x.is_finite() && bays[0].center_z.is_finite());
    for (&nid, p) in &pos {
        assert!(
            p[0].is_finite() && p[1].is_finite() && p[2].is_finite(),
            "position for node {nid} must stay finite under extreme shift: {p:?}"
        );
    }

    // Determinism check
    let (bays2, pos2) = build_meta_chassis(&proof, &visible, [10.0, -5.0, 20.0]);
    let (bays3, pos3) = build_meta_chassis(&proof, &visible, [10.0, -5.0, 20.0]);
    assert_eq!(bays2.len(), bays3.len());
    assert_eq!(bays2[0].nodes, bays3[0].nodes);
    assert_eq!(pos2, pos3);
}
