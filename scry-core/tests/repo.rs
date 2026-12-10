use scry_core::{
    hit_scene, index_git_repo, layout_repo_atlas, parse_git_numstat, Camera, RepoFrame, Target,
};
use std::path::Path;

#[test]
fn parses_git_numstat_tracks_growth_deletion_and_coupling() {
    let log = "\
COMMIT|aaa1111|1700000000|feat: initial core and desktop
100\t0\tcrates/summonr-core/src/lib.rs
200\t0\tdesktop/src/main.rs
COMMIT|bbb2222|1700000100|feat: add authority
50\t10\tcrates/summonr-core/src/lib.rs
80\t0\tcrates/summonr-authority/src/lib.rs
COMMIT|ccc3333|1700000200|feat: wire authority into core
20\t5\tcrates/summonr-core/src/lib.rs
15\t0\tcrates/summonr-authority/src/lib.rs
COMMIT|ddd4444|1700000300|chore: remove desktop
0\t200\tdesktop/src/main.rs
";
    let atlas = parse_git_numstat("summonr", ".", log);
    assert_eq!(atlas.frames.len(), 4);

    let last = atlas.frames.last().unwrap();
    let desktop = last.modules.iter().find(|m| m.name == "desktop").unwrap();
    assert_eq!(desktop.loc, 0);
    assert!(desktop.touched);
    assert_eq!(desktop.delta_in_commit, -200);

    // Core + authority were touched together in 2 commits -> coupling edge exists.
    assert!(!last.couplings.is_empty());

    let scene = layout_repo_atlas(
        &atlas,
        &Camera::default(),
        &RepoFrame {
            w: 1200.0,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            commit_idx: 3,
            scan: None,
        },
    );
    let core_id = last
        .modules
        .iter()
        .find(|m| m.name == "crates/summonr-core")
        .unwrap()
        .id;
    let core_item = scene
        .items
        .iter()
        .find(|it| it.target == Some(Target::Node(core_id)))
        .expect("core module drawn");
    assert_eq!(
        hit_scene(&scene, core_item.centre[0], core_item.centre[1]),
        Some(Target::Node(core_id))
    );
}

#[test]
fn indexes_real_scry_repo_itself() {
    let atlas = index_git_repo(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(), 20)
        .expect("index scry repo");
    assert!(!atlas.frames.is_empty());
    assert!(atlas.frames.last().unwrap().total_loc > 0);
}

#[test]
fn fly_camera_forward_and_right_match_screen_axes_at_every_yaw() {
    use scry_core::{project_fly, FlyCamera};
    for &yaw in &[0.0_f32, 0.9, 1.57, -1.57, std::f32::consts::PI] {
        let cam = FlyCamera {
            pos: [100.0, 200.0, 300.0],
            yaw,
            pitch: 0.25,
        };
        let f = cam.forward();
        let r = cam.right();
        let ahead = [
            cam.pos[0] + f[0] * 500.0,
            cam.pos[1] + f[1] * 500.0,
            cam.pos[2] + f[2] * 500.0,
        ];
        let p_ahead = project_fly(&cam, ahead, 1000.0, 800.0).expect("in front");
        assert!((p_ahead.x - 500.0).abs() < 1.0, "yaw={yaw} x={}", p_ahead.x);
        assert!((p_ahead.y - 400.0).abs() < 1.0, "yaw={yaw} y={}", p_ahead.y);

        let ahead_right = [
            ahead[0] + r[0] * 100.0,
            ahead[1] + r[1] * 100.0,
            ahead[2] + r[2] * 100.0,
        ];
        let p_right = project_fly(&cam, ahead_right, 1000.0, 800.0).expect("ahead right");
        assert!(p_right.x > 550.0, "yaw={yaw} right projected to x={}", p_right.x);
    }
}

#[test]
fn oklch_palette_and_graph_math_match_research_spec() {
    use scry_core::{
        condensation_dag_depths, fiedler_vector, fixed_length_particle, holten_bundle_points,
        keycap_patina_colors, PaletteHue,
    };
    // Fresh keycap flips foreground to dark `#090b09`-like ink; stale keeps tinted bright ink.
    let fresh = keycap_patina_colors(PaletteHue::Authority, 1.0);
    let stale = keycap_patina_colors(PaletteHue::Authority, 0.0);
    assert_ne!(fresh.plate_hex, stale.plate_hex);
    assert!(fresh.fg_hex < 0x202020, "fresh plate must stamp dark ink");
    assert!(stale.fg_hex > 0x606060, "stale plate must keep bright tinted ink");

    // Condensation DAG: 2 -> 1 -> 0 (0 is leaf 0.0, 2 is top client 1.0).
    let depths = condensation_dag_depths(3, &[(2, 1), (1, 0)]);
    assert!((depths[0] - 0.0).abs() < 1e-4);
    assert!((depths[1] - 0.5).abs() < 1e-4);
    assert!((depths[2] - 1.0).abs() < 1e-4);

    // Fiedler vector separates two loosely coupled cliques {0,1} and {2,3}.
    let fv = fiedler_vector(4, &[(0, 1, 5.0), (2, 3, 5.0), (1, 2, 0.2)], None);
    assert!(fv[0].signum() == fv[1].signum());
    assert!(fv[2].signum() == fv[3].signum());
    assert_ne!(fv[0].signum(), fv[2].signum());

    // Holten bundling + fixed-length particle preserves exact segment length.
    let pts3 = holten_bundle_points(&[[0.0, 0.0, 0.0], [50.0, 100.0, 0.0], [100.0, 0.0, 0.0]], 0.85, 10);
    assert_eq!(pts3.len(), 11);
    let pts2: Vec<[f32; 2]> = pts3.iter().map(|p| [p[0], p[1]]).collect();
    let seg = fixed_length_particle(&pts2, 0.3, 14.0).expect("particle");
    let len = (seg[1][0] - seg[0][0]).hypot(seg[1][1] - seg[0][1]);
    assert!((len - 14.0).abs() < 2.0, "len={len}");
}

#[test]
fn voronoi_power_diagram_converges_on_skewed_codebase() {
    use scry_core::{polygon_area_centroid, seed_sites_hilbert, solve_voronoi_level};
    let names: Vec<String> = vec![
        "crates/core",
        "crates/authority",
        "crates/proto",
        "crates/ritual",
        "crates/reagents",
        "crates/backend",
        "panels/model",
        "panels/app",
        "src",
        "tests",
        "book",
        "mod_tiny",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let weights = vec![
        15_000.0, 4_200.0, 2_100.0, 1_400.0, 320.0, 500.0, 3_600.0, 3_900.0, 6_600.0, 2_000.0,
        650.0, 80.0,
    ];
    let rect = [[-1000.0, -700.0], [1000.0, -700.0], [1000.0, 700.0], [-1000.0, 700.0]];
    let (parent_area, _) = polygon_area_centroid(&rect);
    let mut sites = seed_sites_hilbert(&names, &weights, &rect);
    let cells = solve_voronoi_level(&rect, &mut sites);
    assert_eq!(cells.len(), names.len());

    let mut l1_err = 0.0;
    for (c, s) in cells.iter().zip(sites.iter()) {
        assert!(c.polygon.len() >= 3, "no empty Voronoi cells");
        assert!(c.area > 0.0);
        l1_err += (c.area - s.target_area).abs();
    }
    let norm_l1 = 0.5 * l1_err / parent_area;
    assert!(norm_l1 < 0.03, "expected tight convergence, got L1={norm_l1}");
}

#[test]
fn boundary_labeling_rail_has_zero_leader_crossings() {
    use scry_core::{layout_rail_temporally_stable, segments_intersect, RailLabel};
    let anchors = [
        [320.0, 520.0],
        [450.0, 120.0],
        [290.0, 310.0],
        [510.0, 480.0],
        [360.0, 190.0],
        [410.0, 305.0],
        [280.0, 600.0],
        [490.0, 220.0],
    ];
    let mut labels: Vec<RailLabel> = anchors
        .iter()
        .enumerate()
        .map(|(i, &a)| RailLabel {
            id: i as u64,
            text: format!("mod-{i}"),
            accent_hex: 0xffffff,
            fg_hex: 0xffffff,
            plate_hex: 0x111111,
            anchor_px: a,
            y_center: a[1],
            prev_y: a[1],
            prev_rank: i,
            worth: 100.0,
        })
        .collect();

    let x_rail = 180.0;
    layout_rail_temporally_stable(&mut labels, x_rail, 40.0, 760.0, 26.0);

    for i in 0..labels.len() {
        for j in (i + 1)..labels.len() {
            assert!(
                !segments_intersect(
                    labels[i].anchor_px,
                    [x_rail, labels[i].y_center],
                    labels[j].anchor_px,
                    [x_rail, labels[j].y_center],
                ),
                "leader crossing between {} and {}",
                labels[i].id,
                labels[j].id
            );
        }
    }
}

#[test]
fn blast_radius_separates_static_transitive_and_hidden_cochange_ghosts() {
    use scry_core::{compute_repo_blast_radius, spectral_v2_v3};

    let log = "\
COMMIT|a1|100|init
50\t0\tcrates/leaf/src/lib.rs
40\t0\tcrates/facade/src/lib.rs
60\t0\tcrates/app/src/main.rs
30\t0\ttests/e2e.rs
COMMIT|b2|200|cochange leaf and tests without static dep
10\t2\tcrates/leaf/src/lib.rs
15\t1\ttests/e2e.rs
";
    let mut atlas = parse_git_numstat("demo", ".", log);
    // app -> facade -> leaf (static Cargo dependencies), while tests co-changes with leaf!
    atlas.static_deps = vec![
        ("crates/app".into(), "crates/facade".into()),
        ("crates/facade".into(), "crates/leaf".into()),
    ];
    let last = atlas.frames.last().unwrap();
    let id_of = |name: &str| last.modules.iter().find(|m| m.name == name).unwrap().id;
    let leaf = id_of("crates/leaf");
    let facade = id_of("crates/facade");
    let app = id_of("crates/app");
    let tests = id_of("tests");

    let rep = compute_repo_blast_radius(&atlas, 1, leaf);
    assert!(rep.direct_static.contains(&facade));
    assert!(rep.transitive_static.contains(&app));
    assert!(rep.cochange_ghosts.contains(&tests));
    assert!(!rep.direct_static.contains(&tests));

    let (v2, v3) = spectral_v2_v3(4, &[(0, 1, 3.0), (1, 2, 3.0), (0, 3, 1.0)]);
    assert_eq!(v2.len(), 4);
    assert_eq!(v3.len(), 4);
    assert!(v3.iter().all(|x| x.is_finite() && x.abs() <= 1.01));
}
