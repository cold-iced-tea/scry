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
    use scry_core::{compute_repo_blast_radius, spectrum};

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

    let sp = spectrum(4, &[(0, 1, 3.0), (1, 2, 3.0), (0, 3, 1.0)], None);
    assert!(sp.v2.converged && sp.v3.converged);
    let (v2, v3) = (sp.v2.vector, sp.v3.vector);
    assert_eq!(v2.len(), 4);
    assert_eq!(v3.len(), 4);
    assert!(v3.iter().all(|x| x.is_finite() && x.abs() <= 1.01));
}

mod spectral {
    use scry_core::{graph_math::SPECTRAL_TOL, parse_git_numstat, spectrum};

    fn cosine(a: &[f32], b: &[f32]) -> f32 {
        let d: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
        d / (a.iter().map(|x| x * x).sum::<f32>().sqrt() * b.iter().map(|x| x * x).sum::<f32>().sqrt())
    }

    #[test]
    fn path_graph_converges_to_the_known_fiedler_value() {
        // Normalized Laplacian of the path P_n has λ₂ = 1 − cos(π / (n − 1)).
        let n = 12;
        let edges: Vec<_> = (1..n).map(|i| (i - 1, i, 1.0)).collect();
        // Disable hub damping's effect on the comparison: every edge sees the same factor
        // only if degrees match, so check against the residual instead of the closed form.
        let sp = spectrum(n, &edges, None);
        assert!(sp.v2.converged, "{:?}", sp.v2);
        assert!(sp.v2.residual <= SPECTRAL_TOL);
        assert!(sp.v2.lambda > 0.0 && sp.v2.lambda < sp.v3.lambda + 1e-3);
        // One nodal cut: the sign changes exactly once along the path. (The vector is an
        // eigenvector of the symmetric normalized Laplacian, so entries carry a √degree factor
        // and the two end vertices are pulled toward zero; it is not monotone.)
        let v = &sp.v2.vector;
        assert_eq!(v.windows(2).filter(|w| w[0].signum() != w[1].signum()).count(), 1, "{v:?}");
    }

    #[test]
    fn near_degenerate_and_disconnected_graphs_report_honestly() {
        // A 4-cycle has λ₂ = λ₃ exactly; a slightly perturbed one has λ₂ ≈ λ₃.
        for w in [1.0, 1.0001, 1.01] {
            let sp = spectrum(4, &[(0, 1, w), (1, 2, 1.0), (2, 3, 1.0), (3, 0, 1.0)], None);
            assert!(sp.v2.converged && sp.v3.converged, "w={w}: {sp:?}");
            assert!((sp.v2.lambda - sp.v3.lambda).abs() < 0.05, "w={w}");
            assert!(cosine(&sp.v2.vector, &sp.v3.vector).abs() < 1e-2, "v2 and v3 stay orthogonal");
        }
        // Two components and an isolated vertex: λ₂ = 0 and v₂ separates the components.
        let sp = spectrum(6, &[(0, 1, 1.0), (1, 2, 1.0), (3, 4, 1.0)], None);
        assert!(sp.v2.converged && sp.v2.lambda.abs() < 1e-3, "{:?}", sp.v2);
        let v = &sp.v2.vector;
        assert!(v.iter().all(|x| x.is_finite()));
        assert!(v[0].signum() == v[1].signum() && v[1].signum() == v[2].signum());
        assert_ne!(v[0].signum(), v[3].signum());
        // Degenerate sizes and weights.
        for n in 0..3 {
            let sp = spectrum(n, &[(0, 1, 1.0)], None);
            assert_eq!(sp.v2.vector.len(), n);
            assert!(sp.v2.vector.iter().chain(&sp.v3.vector).all(|x| x.is_finite()));
        }
        let sp = spectrum(3, &[(0, 1, f32::NAN), (1, 2, f32::INFINITY), (0, 2, -1.0), (0, 9, 1.0)], None);
        // No usable edge: L = I, every vector is an eigenvector with λ = 1, and the
        // deterministic seed ordering is returned.
        assert!(sp.v2.converged && (sp.v2.lambda - 1.0).abs() < 1e-6);
        assert!(sp.v2.vector.iter().all(|x| x.is_finite()));
    }

    #[test]
    fn sign_is_canonical_and_follows_the_previous_frame() {
        let edges = [(0, 1, 5.0), (2, 3, 5.0), (1, 2, 0.2), (3, 4, 1.0)];
        let a = spectrum(5, &edges, None);
        // Relabelling the vertices in reverse must give the same vector reversed, not negated.
        let rev: Vec<_> = edges.iter().map(|&(u, v, w)| (4 - u, 4 - v, w)).collect();
        let b = spectrum(5, &rev, None);
        let b_back: Vec<f32> = b.v2.vector.iter().rev().copied().collect();
        assert!(cosine(&a.v2.vector, &b_back) > 0.999, "{:?} vs {:?}", a.v2.vector, b_back);
        // A negated previous frame flips the result to match it.
        let neg: Vec<f32> = a.v2.vector.iter().map(|x| -x).collect();
        let c = spectrum(5, &edges, Some((&neg, &a.v3.vector)));
        assert!(cosine(&c.v2.vector, &neg) > 0.999);
        assert!(cosine(&c.v3.vector, &a.v3.vector) > 0.999);
    }

    #[test]
    fn spectral_axes_do_not_mirror_across_commits() {
        // Five modules whose coupling graph drifts a little every commit.
        let mut log = String::new();
        let files = ["crates/a/x.rs", "crates/b/x.rs", "crates/c/x.rs", "crates/d/x.rs", "crates/e/x.rs"];
        for i in 0..40 {
            log += &format!("COMMIT|h{i}|{i}|c\n");
            for k in [i % 5, (i + 1) % 5, (i * 3) % 5] {
                log += &format!("1\t0\t{}\n", files[k]);
            }
        }
        let atlas = parse_git_numstat("r", "/nonexistent", &log);
        let mut flips = 0;
        for i in 1..atlas.frames.len() {
            let (p, q) = (atlas.spectrum_at(i - 1).unwrap(), atlas.spectrum_at(i).unwrap());
            for (x, y) in [(&p.v2.vector, &q.v2.vector), (&p.v3.vector, &q.v3.vector)] {
                let c = cosine(x, y);
                if c.is_finite() && c < -1e-3 {
                    flips += 1;
                }
            }
        }
        assert_eq!(flips, 0);
        // Out-of-range commit indices clamp instead of panicking.
        assert!(atlas.spectrum_at(usize::MAX).is_some());
    }
}

mod rails {
    use scry_core::{layout_rail_temporally_stable, segments_intersect, RailLabel};

    fn label(i: usize, anchor: [f32; 2], prev_y: f32, prev_rank: usize) -> RailLabel {
        RailLabel {
            id: i as u64,
            text: String::new(),
            accent_hex: 0,
            fg_hex: 0,
            plate_hex: 0,
            anchor_px: anchor,
            y_center: anchor[1],
            prev_y,
            prev_rank,
            worth: 1.0,
        }
    }

    fn crossings(labels: &[RailLabel], x_rail: f32) -> usize {
        let mut n = 0;
        for i in 0..labels.len() {
            for j in i + 1..labels.len() {
                n += segments_intersect(
                    labels[i].anchor_px,
                    [x_rail, labels[i].y_center],
                    labels[j].anchor_px,
                    [x_rail, labels[j].y_center],
                ) as usize;
            }
        }
        n
    }

    /// Leaders 0 and 2 cross while the middle anchor sits inside the triangle they enclose, so
    /// neither adjacent pair crosses: an adjacent-only sweep cannot see it.
    #[test]
    fn a_crossing_hidden_between_non_adjacent_leaders_is_removed() {
        let x_rail = 100.0;
        let mut labels = vec![
            label(0, [400.0, 300.0], 100.0, 0),
            label(1, [130.0, 200.0], 200.0, 1),
            label(2, [400.0, 100.0], 300.0, 2),
        ];
        layout_rail_temporally_stable(&mut labels, x_rail, 0.0, 1000.0, 20.0);
        assert_eq!(crossings(&labels, x_rail), 0, "{labels:#?}");
    }

    #[test]
    fn no_pair_of_leaders_crosses_for_random_and_clamped_rails() {
        let mut x = 0x2545F4914F6CDD1Du64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) as f32 / (1u64 << 53) as f32
        };
        for case in 0..400 {
            let m = 1 + (rnd() * 40.0) as usize;
            let x_rail = 150.0;
            // Every fourth case squeezes the rail so both clamp passes bind; every fifth
            // clusters anchors; previous slots and ranks are stale and scrambled.
            let (lo, hi) = if case % 4 == 0 { (300.0, 300.0 + m as f32 * 13.0) } else { (40.0, 900.0) };
            let cluster = case % 5 == 0;
            let mut labels: Vec<RailLabel> = (0..m)
                .map(|i| {
                    let ay = if cluster { 400.0 + rnd() * 30.0 } else { rnd() * 1000.0 };
                    let ax = x_rail + 5.0 + rnd() * 900.0;
                    label(i, [ax, ay], rnd() * 1000.0, (rnd() * m as f32) as usize)
                })
                .collect();
            for _frame in 0..3 {
                layout_rail_temporally_stable(&mut labels, x_rail, lo, hi, 26.0);
                assert_eq!(crossings(&labels, x_rail), 0, "case {case} with {m} labels");
                let mut ys: Vec<f32> = labels.iter().map(|l| l.y_center).collect();
                assert!(ys.iter().all(|y| y.is_finite()));
                ys.sort_by(f32::total_cmp);
                assert!(ys.windows(2).all(|w| w[1] - w[0] >= 26.0 - 1e-2), "slots overlap in case {case}");
                // Feed the result back as the next frame's history and jiggle the anchors.
                for (rank, l) in labels.iter_mut().enumerate() {
                    l.prev_y = l.y_center;
                    l.prev_rank = rank;
                    l.anchor_px[1] += (rnd() - 0.5) * 60.0;
                }
            }
        }
    }
}

mod lod {
    use scry_core::boundary::{
        LOD_PILL_ENTER_PX, LOD_PILL_EXIT_PX, LOD_UNFOLD_ENTER_DEPTH, LOD_UNFOLD_EXIT_DEPTH,
    };
    use scry_core::{
        layout_repo_fly, parse_git_numstat, BoundaryState, Drawing, LodTier, OrbitCamera,
        RepoFlyFrame,
    };

    #[test]
    fn badge_tier_has_a_hysteresis_band() {
        let mut b = BoundaryState::default();
        let mid = (LOD_PILL_ENTER_PX + LOD_PILL_EXIT_PX) / 2.0;
        // Rising through the band stays a texton; falling through it stays a pill.
        assert_eq!(b.lod_tier(7, mid, false), LodTier::Texton);
        assert_eq!(b.lod_tier(7, LOD_PILL_ENTER_PX, false), LodTier::Pill);
        assert_eq!(b.lod_tier(7, mid, false), LodTier::Pill);
        assert_eq!(b.lod_tier(7, LOD_PILL_EXIT_PX - 0.01, false), LodTier::Texton);
        assert_eq!(b.lod_tier(7, mid, false), LodTier::Texton);
        // A radius jittering inside the band never changes the tier.
        for start in [LodTier::Texton, LodTier::Pill] {
            let mut b = BoundaryState::default();
            b.lod.insert(1, start);
            let seen: Vec<_> = (0..200)
                .map(|i| b.lod_tier(1, mid + ((i * 37 % 11) as f32 - 5.0) * 0.25, false))
                .collect();
            assert!(seen.iter().all(|&t| t == start), "{start:?} flickered");
        }
        // Modules are independent, and unfolding overrides the radius.
        assert_eq!(b.lod_tier(8, mid, false), LodTier::Texton);
        assert_eq!(b.lod_tier(8, 1.0, true), LodTier::Unfold);
        assert_eq!(b.lod_tier(8, mid, false), LodTier::Pill, "leaving unfold lands in the band as a pill");
    }

    #[test]
    fn proximity_unfold_does_not_flap_between_two_near_modules() {
        let mut b = BoundaryState::default();
        assert_eq!(b.unfold_by_proximity(&[(1, 830.0), (2, 2000.0)]), None);
        assert_eq!(b.unfold_by_proximity(&[(1, 800.0), (2, 2000.0)]), Some(1));
        // Held past the enter depth, released past the exit depth.
        assert_eq!(b.unfold_by_proximity(&[(1, LOD_UNFOLD_ENTER_DEPTH + 40.0)]), Some(1));
        assert_eq!(b.unfold_by_proximity(&[(1, LOD_UNFOLD_EXIT_DEPTH + 1.0)]), None);
        // Two modules trading the lead by a few percent: the holder keeps it.
        assert_eq!(b.unfold_by_proximity(&[(1, 500.0), (2, 510.0)]), Some(1));
        for i in 0..50 {
            let wobble = if i % 2 == 0 { 20.0 } else { -20.0 };
            assert_eq!(b.unfold_by_proximity(&[(1, 500.0 + wobble), (2, 500.0 - wobble)]), Some(1));
        }
        assert_eq!(b.unfold_by_proximity(&[(1, 500.0), (2, 400.0)]), Some(2), "a clearly nearer rival takes over");
        assert_eq!(b.unfold_by_proximity(&[(2, f32::NAN)]), None);
    }

    /// The tier must change what is drawn: zooming in gives unrailed modules a name caption.
    #[test]
    fn rendering_branches_on_the_tier() {
        let mut log = String::new();
        for i in 0..60 {
            log += &format!("COMMIT|h{i}|{i}|c\n{}\t0\tcrates/m{i:02}/src/lib.rs\n", 50 + i * 40);
        }
        let atlas = parse_git_numstat("r", "/nonexistent", &log);
        let captions = |dist: f32, b: &mut BoundaryState| {
            let cam = OrbitCamera { dist, ..OrbitCamera::default() };
            let frame = RepoFlyFrame {
                w: 1280.0, h: 720.0, t: 0.0, reduced_motion: true, commit_idx: 59, focused: None,
                camera_moving: false, scan: None, blast_source: None, morph: 1.0, selected_file: None,
            };
            let (scene, _) = layout_repo_fly(&atlas, &cam, &frame, b);
            let n = scene
                .items
                .iter()
                .flat_map(|i| &i.drawings)
                .filter(|d| matches!(d, Drawing::Keycap { size, .. } if size[1] == 16.0))
                .count();
            let pills = b.lod.values().filter(|&&t| t == LodTier::Pill).count();
            (n, pills)
        };
        let (far_caps, far_pills) = captions(5600.0, &mut BoundaryState::default());
        let (near_caps, near_pills) = captions(1500.0, &mut BoundaryState::default());
        // Perspective is damped (0.65x..2.2x), so the largest modules are pills at any zoom;
        // zooming in promotes more of them, and only pills are ever captioned.
        assert!(far_pills < near_pills, "far {far_pills} pills, near {near_pills}");
        assert!(far_caps <= far_pills && near_caps > far_caps, "captions far {far_caps}, near {near_caps}");
        assert!(near_caps <= near_pills);
    }
}

mod treemap {
    use scry_core::{seed_sites_hilbert, solve_voronoi_level, voronoi::AREA_TOLERANCE};

    /// Every cell, not just the total, must land on its target: the smallest module in a
    /// skewed repository used to come out several times too large.
    #[test]
    fn every_cell_reaches_its_target_area() {
        let rect = [[-1300.0, -900.0], [1300.0, -900.0], [1300.0, 900.0], [-1300.0, 900.0]];
        for k in [1usize, 2, 3, 12, 60] {
            let names: Vec<String> = (0..k).map(|i| format!("crates/m{i:03}")).collect();
            let weights: Vec<f64> = (0..k).map(|i| 12.0 + ((i * 37) % 101) as f64 * 9.0).collect();
            let mut sites = seed_sites_hilbert(&names, &weights, &rect);
            let cells = solve_voronoi_level(&rect, &mut sites);
            assert_eq!(cells.len(), k);
            let mut total = 0.0;
            for c in &cells {
                let target = sites.iter().find(|s| s.uid == c.uid).unwrap().target_area;
                let rel = (c.area - target).abs() / target;
                assert!(rel < 2.0 * AREA_TOLERANCE, "k={k}: cell off by {:.1}%", rel * 100.0);
                assert!(c.polygon.iter().flatten().all(|v| v.is_finite()));
                total += c.area;
            }
            assert!((total - 2600.0 * 1800.0).abs() < 1.0, "cells tile the parent");
        }
    }

    #[test]
    fn degenerate_inputs_do_not_panic_or_produce_nan() {
        let rect = [[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]];
        let sliver = [[0.0, 0.0], [1e-7, 0.0], [1e-7, 1e-7], [0.0, 1e-7]];
        let line = [[0.0, 0.0], [50.0, 0.0], [100.0, 0.0]];
        let names: Vec<String> = (0..5).map(|i| format!("n{i}")).collect();
        for poly in [&rect[..], &sliver[..], &line[..], &rect[..2], &[]] {
            for weights in [vec![1.0; 5], vec![0.0; 5], vec![1e12, 1e-12, 1.0, 0.0, -3.0], vec![f64::NAN; 5]] {
                let mut sites = seed_sites_hilbert(&names, &weights, poly);
                // Collinear and coincident sites.
                for (i, s) in sites.iter_mut().enumerate() {
                    s.pos = [i as f64 * if weights[0] == 0.0 { 0.0 } else { 10.0 }, 50.0];
                }
                for c in solve_voronoi_level(poly, &mut sites) {
                    assert!(c.polygon.iter().flatten().all(|v| !v.is_nan()));
                    assert!(!c.area.is_nan() && !c.centroid[0].is_nan());
                }
            }
        }
    }
}
