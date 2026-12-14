use super::{
    compute_repo_blast_radius, module_ink, ModuleKind, ModuleSnapshot, RepoAtlas, RepoFlyFrame,
    RepoFrame,
};
use crate::boundary::{layout_rail_temporally_stable, BoundaryState, RailLabel, RailSide};
use crate::color::{edge_hex, keycap_patina_colors, PaletteHue};
use crate::graph_math::{
    condensation_dag_depths, fixed_length_particle, holten_bundle_points, spectral_v2_v3,
};
use crate::scene::{Drawing, Font, Ink, Scene, SceneItem, Target};
use crate::space::{project, project_target, Camera, OrbitCamera, LOOK_Y, PLAIN_Y};
use crate::voronoi::VoronoiCell;
use std::collections::HashMap;

/// Architectural layer (0 = horizon/docs/tests, 1 = foundations, 2 = core & authority, 3 = clients/UI).
fn architectural_layer(name: &str, kind: ModuleKind) -> usize {
    let low = name.to_ascii_lowercase();
    if low.contains("panel")
        || low.contains("desktop")
        || low == "src"
        || low.starts_with("src/cli")
    {
        3
    } else if low.contains("core") || low.contains("authority") {
        2
    } else if low.contains("backend")
        || low.contains("reagent")
        || low.contains("ritual")
        || low.contains("proto")
        || kind == ModuleKind::Core
    {
        1
    } else {
        0
    }
}

/// 3D/4D Astronomical Star Map & Constellation layout for a `RepoAtlas`.
///
/// - **Vertical axis (Y):** Architectural layer (Clients -> Core & Authority -> Foundations -> Docs/Tests).
/// - **Magnitude (size & brightness):** Real LOC (`✦` 1st-mag beacons, `✧` 2nd-mag, `·` 3rd-mag dust).
/// - **Constellation lines:** Sparse backbone tracing each module's main files into a clean figure.
/// - **Dependency sightlines:** Real `Cargo.toml` crate dependencies between constellations.
pub fn layout_repo_atlas(atlas: &RepoAtlas, camera: &Camera, frame: &RepoFrame) -> Scene {
    if !frame.w.is_finite()
        || !frame.h.is_finite()
        || frame.w <= 0.0
        || frame.h <= 0.0
        || !frame.t.is_finite()
    {
        return Scene::default();
    }
    let mut items = Vec::new();
    let Some(commit) = atlas
        .frames
        .get(frame.commit_idx.min(atlas.frames.len().saturating_sub(1)))
    else {
        return Scene::default();
    };

    // 0. Delicate engraved celestial graticule (ecliptic ring + 2 faint horizon bands).
    let graticule_alpha = if frame.scan.is_some() { 0.08 } else { 0.22 };
    let mut graticule = Vec::new();
    for &(r, y_off) in &[(1320.0_f32, PLAIN_Y + 40.0), (1180.0, LOOK_Y)] {
        let segs = 64;
        let mut pts = Vec::with_capacity(segs + 1);
        for i in 0..=segs {
            let a = (i as f32 / segs as f32) * std::f32::consts::TAU;
            let p = project(camera, [r * a.cos(), y_off, r * a.sin()], frame.w, frame.h);
            pts.push([p.x, p.y]);
        }
        graticule.push(Drawing::Path {
            points: pts,
            ink: Ink::Rule,
            alpha: 0.7,
            width: 0.85,
            dash: Some([3.0, 6.0]),
        });
    }
    // Subtle left-margin layer markers so architectural height is readable in 1 second.
    let layer_ys = [
        (PLAIN_Y + 130.0, "HORIZON · DOCS & TESTS"),
        (LOOK_Y - 210.0, "FOUNDATIONS"),
        (LOOK_Y + 110.0, "CORE & AUTHORITY"),
        (LOOK_Y + 410.0, "CLIENTS & UI"),
    ];
    for &(ly, label) in &layer_ys {
        let p = project(camera, [-1260.0, ly, 0.0], frame.w, frame.h);
        graticule.push(Drawing::Text {
            at: [p.x, p.y],
            text: label.into(),
            ink: Ink::Faint,
            font: Font::SmallCaps,
            size: 10.0,
            centered: false,
        });
    }
    items.push(SceneItem {
        target: None,
        depth: 10_000.0,
        alpha: graticule_alpha,
        centre: [frame.w * 0.5, frame.h * 0.5],
        hit_radius: 0.0,
        drawings: graticule,
    });

    let max_churn = commit
        .modules
        .iter()
        .map(|m| m.churn)
        .max()
        .unwrap_or(1)
        .max(1);

    // 1. Group modules into their real architectural layers and spread them cleanly across each band.
    let mut layers: [Vec<usize>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for m in &commit.modules {
        let l = architectural_layer(&m.name, m.kind);
        layers[l].push(m.id);
    }

    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    let mut name_to_id: HashMap<String, usize> = HashMap::new();
    let mut mod_by_id: HashMap<usize, &ModuleSnapshot> =
        HashMap::with_capacity(commit.modules.len());
    for m in &commit.modules {
        name_to_id.insert(m.name.clone(), m.id);
        mod_by_id.insert(m.id, m);
    }

    for (layer_idx, mod_ids) in layers.iter().enumerate() {
        let base_y = layer_ys[layer_idx].0;
        let count = mod_ids.len().max(1);
        for (i, &mid) in mod_ids.iter().enumerate() {
            let Some(&m) = mod_by_id.get(&mid) else {
                continue;
            };
            let frac = if count == 1 {
                0.5
            } else {
                i as f32 / (count - 1) as f32
            };
            // Gentle curved arc in X-Z so every constellation has clear sightlines & depth parallax.
            let x = (frac - 0.5) * 1850.0;
            let z = ((frac - 0.5).powi(2) - 0.12) * 1200.0
                + if layer_idx % 2 == 0 { -180.0 } else { 180.0 };
            let y = if m.loc <= 0 {
                PLAIN_Y + 35.0
            } else {
                base_y + ((m.churn as f32 / max_churn as f32) - 0.5) * 70.0
            };
            positions.insert(mid, [x, y, z]);
        }
    }

    // 2. Real static dependency sightlines from Cargo.toml (curved arcs between constellations).
    for (from_name, to_name) in &atlas.static_deps {
        let (Some(&a_id), Some(&b_id)) = (name_to_id.get(from_name), name_to_id.get(to_name))
        else {
            continue;
        };
        let (Some(&pa), Some(&pb)) = (positions.get(&a_id), positions.get(&b_id)) else {
            continue;
        };
        let (Some(&ma), Some(&mb)) = (mod_by_id.get(&a_id), mod_by_id.get(&b_id)) else {
            continue;
        };
        if ma.loc <= 0 || mb.loc <= 0 {
            continue;
        }
        let active = ma.touched || mb.touched;
        let ctrl = [
            (pa[0] + pb[0]) * 0.5,
            (pa[1] + pb[1]) * 0.5 + 75.0,
            (pa[2] + pb[2]) * 0.5 - 120.0,
        ];
        let steps = 10;
        let mut pts = Vec::with_capacity(steps + 1);
        let mut dsum = 0.0;
        for i in 0..=steps {
            let s = i as f32 / steps as f32;
            let inv = 1.0 - s;
            let p = [
                inv * inv * pa[0] + 2.0 * inv * s * ctrl[0] + s * s * pb[0],
                inv * inv * pa[1] + 2.0 * inv * s * ctrl[1] + s * s * pb[1],
                inv * inv * pa[2] + 2.0 * inv * s * ctrl[2] + s * s * pb[2],
            ];
            let proj = project(camera, p, frame.w, frame.h);
            pts.push([proj.x, proj.y]);
            dsum += proj.depth;
        }
        let alpha = if frame.scan.is_some() {
            if active {
                0.88
            } else {
                0.08
            }
        } else if active {
            0.78
        } else {
            0.28
        };
        items.push(SceneItem {
            target: None,
            depth: dsum / (steps + 1) as f32,
            alpha,
            centre: pts[pts.len() / 2],
            hit_radius: 0.0,
            drawings: vec![Drawing::Path {
                points: pts,
                ink: if active {
                    Ink::ApricotBright
                } else {
                    Ink::Violet
                },
                alpha: 0.85,
                width: if active { 1.6 } else { 1.0 },
                dash: if active { None } else { Some([4.0, 5.0]) },
            }],
        });
    }

    // 3. Draw each module as a clean Astronomical Constellation of its real files!
    let golden_angle = 2.399_963_2_f32;
    for m in &commit.modules {
        let pos = positions[&m.id];
        let proj = project(camera, pos, frame.w, frame.h);
        let is_hot = m.touched || (m.churn as f32 / max_churn as f32) > 0.60;
        let alpha = if frame.scan.is_some() {
            if is_hot {
                1.0
            } else {
                0.14
            }
        } else if m.loc <= 0 {
            0.24
        } else {
            0.96
        };

        let spectral = if m.loc <= 0 {
            Ink::Faint
        } else if m.touched {
            if m.delta_in_commit < 0 {
                Ink::Rubric
            } else {
                Ink::ApricotBright
            }
        } else {
            module_ink(m.kind)
        };

        // 3a. Constellation star field (sparse backbone through top 6 stars + faint dust for rest).
        if m.loc > 0 && !m.top_files.is_empty() {
            let mut star_pts: Vec<[f32; 2]> = Vec::new();
            let mut star_drawings: Vec<Drawing> = Vec::new();
            let mut dsum = proj.depth;
            let mut dcount = 1.0_f32;

            for (fi, &(_, floc)) in m.top_files.iter().take(12).enumerate() {
                let a = fi as f32 * golden_angle + (m.id as f32) * 0.7;
                let r = 52.0 + (fi as f32).sqrt() * 58.0;
                let elev = ((fi as f32 * 1.3).sin()) * 65.0;
                let sp = [pos[0] + r * a.cos(), pos[1] + elev, pos[2] + r * a.sin()];
                let sp2 = project(camera, sp, frame.w, frame.h);
                dsum += sp2.depth;
                dcount += 1.0;

                if fi < 6 {
                    star_pts.push([sp2.x, sp2.y]);
                }

                // Magnitude hierarchy: 1st-mag `✦`, 2nd-mag `✧`, 3rd-mag `·` dust.
                if floc >= 1800 {
                    star_drawings.push(Drawing::Dot {
                        at: [sp2.x, sp2.y],
                        radius: 6.5,
                        ink: Ink::VioletDeep,
                    });
                    star_drawings.push(Drawing::Text {
                        at: [sp2.x, sp2.y + 5.0],
                        text: "✦".into(),
                        ink: spectral,
                        font: Font::Mono,
                        size: 13.0,
                        centered: true,
                    });
                } else if floc >= 450 {
                    star_drawings.push(Drawing::Text {
                        at: [sp2.x, sp2.y + 4.0],
                        text: "✧".into(),
                        ink: spectral,
                        font: Font::Mono,
                        size: 10.0,
                        centered: true,
                    });
                } else {
                    star_drawings.push(Drawing::Dot {
                        at: [sp2.x, sp2.y],
                        radius: 1.4,
                        ink: Ink::Dim,
                    });
                }
            }

            // Sparse constellation backbone connecting the alpha hub through the top stars.
            if !star_pts.is_empty() {
                let mut backbone = Vec::with_capacity(star_pts.len() + 1);
                backbone.push([proj.x, proj.y]);
                backbone.extend(star_pts);
                star_drawings.insert(
                    0,
                    Drawing::Path {
                        points: backbone,
                        ink: if m.touched { spectral } else { Ink::Rule },
                        alpha: if m.touched { 0.65 } else { 0.55 },
                        width: 0.9,
                        dash: None,
                    },
                );
            }

            items.push(SceneItem {
                target: None,
                depth: dsum / dcount,
                alpha: alpha * 0.85,
                centre: [proj.x, proj.y],
                hit_radius: 0.0,
                drawings: star_drawings,
            });
        }

        // 3b. Alpha Star (constellation anchor) with crisp small-caps constellation name.
        let mag_r = if m.loc <= 0 {
            4.0
        } else {
            (5.5 + (m.loc as f32).max(1.0).ln() * 1.4).clamp(6.0, 17.0)
        };
        let pulse = if m.touched && !frame.reduced_motion {
            4.5 * (frame.t * 3.0).sin().abs()
        } else {
            0.0
        };
        let mut drawings = vec![
            Drawing::Dot {
                at: [proj.x, proj.y],
                radius: mag_r + 5.0 + pulse,
                ink: if m.touched {
                    if m.delta_in_commit < 0 {
                        Ink::Rubric
                    } else {
                        Ink::Apricot
                    }
                } else {
                    Ink::VioletDeep
                },
            },
            Drawing::Text {
                at: [proj.x, proj.y + 7.0],
                text: if m.loc <= 0 { "·" } else { "✦" }.into(),
                ink: spectral,
                font: Font::Mono,
                size: (mag_r * 1.45).clamp(13.0, 24.0),
                centered: true,
            },
        ];

        let short_name = m.name.rsplit('/').next().unwrap_or(&m.name);
        let label = if m.loc <= 0 {
            format!("{short_name} (extinct)")
        } else if m.loc >= 1000 {
            format!("{short_name} · {:.1}k", m.loc as f32 / 1000.0)
        } else {
            format!("{short_name} · {}", m.loc)
        };
        drawings.push(Drawing::Text {
            at: [proj.x, proj.y - mag_r - 10.0],
            text: label,
            ink: if m.touched { Ink::Ink } else { Ink::Ink2 },
            font: Font::SmallCaps,
            size: 13.0,
            centered: true,
        });

        if m.touched && m.delta_in_commit != 0 {
            drawings.push(Drawing::Text {
                at: [proj.x, proj.y + mag_r + 16.0],
                text: format!("{:+}", m.delta_in_commit),
                ink: if m.delta_in_commit < 0 {
                    Ink::Rubric
                } else {
                    Ink::ApricotBright
                },
                font: Font::Mono,
                size: 11.0,
                centered: true,
            });
        }

        items.push(SceneItem {
            target: Some(Target::Node(m.id)),
            depth: proj.depth,
            alpha,
            centre: [proj.x, proj.y],
            hit_radius: (mag_r + 10.0).max(22.0),
            drawings,
        });
    }

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    Scene { items }
}

pub(super) fn module_palette_hue(name: &str, kind: ModuleKind) -> PaletteHue {
    let low = name.to_ascii_lowercase();
    if low.contains("authority") || low.contains("auth") {
        PaletteHue::Authority
    } else if low.contains("panel")
        || low.contains("desktop")
        || low == "src"
        || low.starts_with("src/cli")
    {
        PaletteHue::Mutating
    } else if low.contains("proto") || low.contains("ritual") || low.contains("backend") {
        PaletteHue::Foundations
    } else if low.contains("reagent") {
        PaletteHue::External
    } else if low.contains("test") {
        PaletteHue::Verified
    } else if kind == ModuleKind::Core {
        PaletteHue::Core
    } else {
        PaletteHue::Neutral
    }
}

pub(super) fn module_texton(kind: ModuleKind) -> &'static str {
    match kind {
        ModuleKind::Core => "■",
        ModuleKind::Authority => "◆",
        ModuleKind::Ui => "▲",
        ModuleKind::Tests => "✚",
        ModuleKind::Docs => "○",
        ModuleKind::Other => "●",
    }
}

/// `scry` v2 Research-Grounded 3D/4D Repository Layout:
/// - **X:** Normalized Graph Laplacian Fiedler vector (`v2`, TF-IDF hub damped).
/// - **Y:** Condensation DAG topological depth (Tarjan SCC, `0.0` leaves -> `1.0` clients).
/// - **Dim 4 + 5:** 6 isoluminant OKLCH hues + dual-polarity opaque Lit-Keycap freshness patina.
/// - **Dim 6 + 7:** Damped screen-space Stevens-corrected (`N=0.70`) keycaps + Julesz textons.
/// - **Dim 8 + 9:** Holten B-spline bundles (`beta = 0.85 -> 0.25`) + fixed-length laminar particles.
/// - **3-Tier Semantic LOD:** `r < 18px` texton only -> `18..56px` pill + files -> `>= 56px` symbols.
pub fn layout_repo_fly(
    atlas: &RepoAtlas,
    camera: &OrbitCamera,
    frame: &RepoFlyFrame,
    boundary: &mut BoundaryState,
) -> (Scene, HashMap<usize, [f32; 3]>) {
    let mut items = Vec::new();
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    if !frame.w.is_finite()
        || !frame.h.is_finite()
        || frame.w <= 0.0
        || frame.h <= 0.0
        || !frame.t.is_finite()
    {
        return (Scene::default(), positions);
    }
    let commit_idx = frame.commit_idx.min(atlas.frames.len().saturating_sub(1));
    let Some(commit) = atlas.frames.get(commit_idx) else {
        return (Scene::default(), positions);
    };
    let n = commit.modules.len();
    if n == 0 {
        return (Scene::default(), positions);
    }

    // 0. Subtle ground reference grid at `PLAIN_Y` (cuts 3D disorientation on 2D monitors).
    let mut grid_drawings = Vec::new();
    let step = 450.0_f32;
    let extent = 1800.0_f32;
    let mut g = -extent;
    while g <= extent {
        let mut pts_x = Vec::new();
        let mut pts_z = Vec::new();
        let mut k = -extent;
        while k <= extent {
            if let Some(p) = project_target(camera, [g, PLAIN_Y, k], frame.w, frame.h) {
                pts_x.push([p.x, p.y]);
            }
            if let Some(p) = project_target(camera, [k, PLAIN_Y, g], frame.w, frame.h) {
                pts_z.push([p.x, p.y]);
            }
            k += step;
        }
        if pts_x.len() >= 2 {
            grid_drawings.push(Drawing::Path {
                points: pts_x,
                ink: Ink::Rule,
                alpha: 0.35,
                width: 0.85,
                dash: None,
            });
        }
        if pts_z.len() >= 2 {
            grid_drawings.push(Drawing::Path {
                points: pts_z,
                ink: Ink::Rule,
                alpha: 0.35,
                width: 0.85,
                dash: None,
            });
        }
        g += step;
    }
    items.push(SceneItem {
        target: None,
        depth: 50_000.0,
        alpha: if frame.scan.is_some() { 0.08 } else { 0.24 },
        centre: [frame.w * 0.5, frame.h * 0.85],
        hit_radius: 0.0,
        drawings: grid_drawings,
    });

    // 1. Compute real Tarjan Condensation-DAG depths (Y) and Fiedler vector (X).
    let mut name_to_id: HashMap<String, usize> = HashMap::new();
    let mut id_to_dense: HashMap<usize, usize> = HashMap::with_capacity(n);
    let mut mod_by_id: HashMap<usize, &ModuleSnapshot> = HashMap::with_capacity(n);
    for (dense, m) in commit.modules.iter().enumerate() {
        name_to_id.insert(m.name.clone(), m.id);
        id_to_dense.insert(m.id, dense);
        mod_by_id.insert(m.id, m);
    }
    let mut dep_edges: Vec<(usize, usize)> = Vec::new();
    let mut dense_dep_edges: Vec<(usize, usize)> = Vec::new();
    let mut weighted_edges: Vec<(usize, usize, f32)> = Vec::new();
    for (from, to) in &atlas.static_deps {
        if let (Some(&u), Some(&v)) = (name_to_id.get(from), name_to_id.get(to)) {
            dep_edges.push((u, v));
            if let (Some(&du), Some(&dv)) = (id_to_dense.get(&u), id_to_dense.get(&v)) {
                dense_dep_edges.push((du, dv));
                weighted_edges.push((du, dv, 3.0));
            }
        }
    }
    for c in &commit.couplings {
        if let (Some(&da), Some(&db)) = (id_to_dense.get(&c.a), id_to_dense.get(&c.b)) {
            weighted_edges.push((da, db, (c.weight as f32).ln().max(0.5)));
        }
    }

    let dag_y = condensation_dag_depths(n, &dense_dep_edges);
    let blast_rep = frame
        .blast_source
        .map(|src| compute_repo_blast_radius(atlas, commit_idx, src));
    let (fiedler_x, spectral_z) = spectral_v2_v3(n, &weighted_edges);
    let morph = if frame.morph.is_finite() {
        frame.morph.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cell_by_uid: HashMap<u64, &VoronoiCell> =
        atlas.voronoi_cells.iter().map(|c| (c.uid, c)).collect();

    // True 3D Spectral Constellation: X = Fiedler v2, Y = DAG Depth, Z = Spectral v3,
    // smoothly morphing up off the Voronoi floor (`morph: 0.0 -> 1.0`) when pressing `M`!
    for (dense, m) in commit.modules.iter().enumerate() {
        let fx = fiedler_x[dense];
        let fz = spectral_z[dense];
        let dy = dag_y[dense];
        // Use architectural fallback if a module has zero static Cargo edges (e.g. `book`, `examples`).
        let y_norm = if dep_edges.iter().any(|&(u, v)| u == m.id || v == m.id) {
            0.22 + dy * 0.78
        } else {
            architectural_layer(&m.name, m.kind) as f32 * 0.25
        };
        let cx_cloud = fx * 1250.0 + ((m.id as f32 * 1.618).sin()) * 90.0;
        let cy_cloud = if m.loc <= 0 {
            PLAIN_Y + 30.0
        } else {
            (PLAIN_Y + 210.0) + y_norm * 920.0
        };
        let cz_cloud = fz * 680.0 + ((m.id as f32 * 2.399).cos()) * 90.0;
        let cell_opt = cell_by_uid
            .get(&crate::voronoi::path_uid(&m.name))
            .copied()
            .or_else(|| atlas.voronoi_cells.get(dense));
        let (x, y, z) = if morph < 0.999 {
            if let Some(vc) = cell_opt {
                let vx = vc.centroid[0] as f32;
                let vy = PLAIN_Y + 60.0;
                let vz = vc.centroid[1] as f32;
                (
                    vx + (cx_cloud - vx) * morph,
                    vy + (cy_cloud - vy) * morph,
                    vz + (cz_cloud - vz) * morph,
                )
            } else {
                (cx_cloud, cy_cloud, cz_cloud)
            }
        } else {
            (cx_cloud, cy_cloud, cz_cloud)
        };
        positions.insert(m.id, [x, y, z]);
    }

    // 1b. Deterministic 12-iteration `(X, Z)` minimum-distance repulsion pass (preserving
    //     exact `Y = DAG Depth`!) so identical-depth leaf crates under a facade open cleanly.
    let ids: Vec<usize> = commit.modules.iter().map(|m| m.id).collect();
    let min_sep = 260.0_f32;
    for _ in 0..12 {
        let mut disp: HashMap<usize, [f32; 2]> = HashMap::new();
        for a_i in 0..ids.len() {
            for b_i in (a_i + 1)..ids.len() {
                let u = ids[a_i];
                let v = ids[b_i];
                let pa = positions[&u];
                let pb = positions[&v];
                if (pa[1] - pb[1]).abs() > 140.0 {
                    continue;
                }
                let dx = pa[0] - pb[0];
                let dz = pa[2] - pb[2];
                let d = dx.hypot(dz).max(1.0);
                if d < min_sep {
                    let push = (min_sep - d) * 0.35;
                    let ux = dx / d;
                    let uz = dz / d;
                    let eu = disp.entry(u).or_insert([0.0, 0.0]);
                    eu[0] += ux * push;
                    eu[1] += uz * push;
                    let ev = disp.entry(v).or_insert([0.0, 0.0]);
                    ev[0] -= ux * push;
                    ev[1] -= uz * push;
                }
            }
        }
        for (id, [dx, dz]) in disp {
            if let Some(p) = positions.get_mut(&id) {
                p[0] += dx;
                p[2] += dz;
            }
        }
    }

    // Compute per-module freshness patina `p in [0, 1]` from how recently it was touched in 4D history.
    let mut last_touched: HashMap<usize, usize> = HashMap::new();
    let window_start = commit_idx.saturating_sub(24);
    for (ci, f) in atlas
        .frames
        .iter()
        .enumerate()
        .take(commit_idx.saturating_add(1))
        .skip(window_start)
    {
        for m in &f.modules {
            if m.touched {
                last_touched.insert(m.id, ci);
            }
        }
    }
    let patina_of = |id: usize| -> f32 {
        match last_touched.get(&id).copied() {
            Some(ci) => {
                let age = commit_idx.saturating_sub(ci) as f32;
                (1.0 - age / 24.0).clamp(0.08, 1.0)
            }
            None => 0.06,
        }
    };

    // 2. Holten B-Spline Dependency Bundles (`beta = 0.85` macro, `0.25` when focused)
    //    + Fixed-Length Laminar Flow Particles (paused when camera is moving!).
    let hub_centroid = [0.0, LOOK_Y + 80.0, 0.0];
    for &(u, v) in &dep_edges {
        let (Some(&pa), Some(&pb)) = (positions.get(&u), positions.get(&v)) else {
            continue;
        };
        let (Some(&ma), Some(&mb)) = (mod_by_id.get(&u), mod_by_id.get(&v)) else {
            continue;
        };
        if ma.loc <= 0 || mb.loc <= 0 {
            continue;
        }
        let is_focused = frame.focused == Some(u) || frame.focused == Some(v);
        let active = ma.touched || mb.touched || is_focused;
        let beta = if is_focused { 0.25 } else { 0.82 };
        let ctrl = [
            pa,
            [
                (pa[0] + hub_centroid[0]) * 0.5,
                (pa[1] + hub_centroid[1]) * 0.5 + 80.0,
                (pa[2] + hub_centroid[2]) * 0.5,
            ],
            [
                (pb[0] + hub_centroid[0]) * 0.5,
                (pb[1] + hub_centroid[1]) * 0.5 + 80.0,
                (pb[2] + hub_centroid[2]) * 0.5,
            ],
            pb,
        ];
        let curve3d = holten_bundle_points(&ctrl, beta, 14);
        let mut pts2d = Vec::new();
        let mut dsum = 0.0;
        for p in curve3d {
            if let Some(proj) = project_target(camera, p, frame.w, frame.h) {
                pts2d.push([proj.x, proj.y]);
                dsum += proj.depth;
            }
        }
        if pts2d.len() < 2 {
            continue;
        }
        let hue = module_palette_hue(&ma.name, ma.kind);
        let blast_hit = blast_rep
            .as_ref()
            .is_some_and(|br| br.contains(u) && br.contains(v));
        let hex = if blast_hit { 0xf2a65a } else { edge_hex(hue) };
        let alpha = if blast_rep.is_some() {
            if blast_hit {
                0.96
            } else {
                0.08
            }
        } else if frame.scan.is_some() {
            if active {
                0.90
            } else {
                0.08
            }
        } else if active {
            0.85
        } else {
            0.30
        };
        let width = if is_focused {
            2.2
        } else if active {
            1.7
        } else {
            1.05
        };
        let mut drawings = vec![Drawing::HexPath {
            points: pts2d.clone(),
            hex,
            alpha: 0.85,
            width,
            dash: None,
        }];

        // Fixed-length laminar particle (strictly 14px!) — paused during camera movement (Rule #3).
        if !frame.reduced_motion && !frame.camera_moving && active {
            let phase = (frame.t * 0.35 + (u as f32) * 0.17).rem_euclid(1.0);
            if let Some([p0, p1]) = fixed_length_particle(&pts2d, phase, 14.0) {
                drawings.push(Drawing::HexPath {
                    points: vec![p0, p1],
                    hex: 0xf4f7ec,
                    alpha: 0.95,
                    width: width + 1.4,
                    dash: None,
                });
            }
        }

        let centre = pts2d[pts2d.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / pts2d.len() as f32,
            alpha,
            centre,
            hit_radius: 0.0,
            drawings,
        });
    }

    // 3. Render each module as an Opaque Lit-Keycap with 3-Tier Semantic LOD
    //    and 2D screen-space AABB collision culling so file cards never pile up!
    let golden_angle = 2.399_963_2_f32;
    let max_loc = commit
        .modules
        .iter()
        .map(|m| m.loc)
        .max()
        .unwrap_or(1)
        .max(1) as f32;

    // Determine which single cluster (if any) earns LOD 2 full file+symbol unfold:
    // either the explicitly focused cluster, or the single closest cluster when zoomed in tightly.
    let nearest_close = commit
        .modules
        .iter()
        .filter(|m| m.loc > 0)
        .filter_map(|m| {
            let p = project_target(camera, positions[&m.id], frame.w, frame.h)?;
            (p.depth < 820.0).then_some((m.id, p.depth))
        })
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(id, _)| id);
    let unfold_id = frame.focused.or(nearest_close);

    // Track occupied 2D screen rects `[x0, y0, x1, y1]` (nearest-first) to cull overlapping labels.
    let mut placed_boxes: Vec<[f32; 4]> = Vec::new();
    let overlaps_any = |boxes: &[[f32; 4]], b: [f32; 4]| -> bool {
        boxes
            .iter()
            .any(|o| b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1])
    };

    // Sort module indices near-to-far so closer keycaps win screen-space real estate.
    let mut projected_mods: Vec<(usize, crate::space::Projected)> = commit
        .modules
        .iter()
        .filter_map(|m| {
            Some((
                m.id,
                project_target(camera, positions[&m.id], frame.w, frame.h)?,
            ))
        })
        .collect();
    projected_mods.sort_by(|a, b| a.1.depth.total_cmp(&b.1.depth));

    for (mid, proj) in &projected_mods {
        let Some(&m) = mod_by_id.get(mid) else {
            continue;
        };
        let pos = positions[&m.id];
        let patina = patina_of(m.id);
        let is_focused = frame.focused == Some(m.id);
        let hue = module_palette_hue(&m.name, m.kind);
        let kc = keycap_patina_colors(hue, if is_focused { 1.0 } else { patina });

        let alpha = if frame.scan.is_some() {
            if m.touched || patina > 0.65 || is_focused {
                1.0
            } else {
                0.16
            }
        } else if m.loc <= 0 {
            0.25
        } else {
            1.0
        };

        // Stevens' inverse area correction (`N = 0.70`) + damped screen-space billboarding so 1/Z
        // perspective never lies about module magnitude.
        let loc_frac = (m.loc.max(1) as f32 / max_loc).clamp(0.02, 1.0);
        let stevens_r = 12.0 + loc_frac.powf(0.45) * 18.0;
        let persp_damped = (proj.scale / 0.42).clamp(0.65, 2.2);
        let r_px = (stevens_r * persp_damped).clamp(11.0, 44.0);

        // LOD 2 = focused (or zoomed-in nearest) cluster; LOD 1 = pill badge; LOD 0 = texton only.
        let _lod = if unfold_id == Some(m.id) {
            2
        } else if r_px >= 16.0 {
            1
        } else {
            0
        };

        // Floor drop-shadow anchor on `PLAIN_Y` (Piringer et al. 2004).
        let mut drawings = Vec::new();
        if m.loc > 0 {
            if let Some(floor_p) =
                project_target(camera, [pos[0], PLAIN_Y, pos[2]], frame.w, frame.h)
            {
                drawings.push(Drawing::Path {
                    points: vec![[proj.x, proj.y], [floor_p.x, floor_p.y]],
                    ink: Ink::Faint,
                    alpha: 0.28,
                    width: 0.85,
                    dash: Some([2.0, 5.0]),
                });
                drawings.push(Drawing::Dot {
                    at: [floor_p.x, floor_p.y],
                    radius: 2.2,
                    ink: Ink::Faint,
                });
            }
        }

        // Transient 3 Hz, low-amplitude oscillation for active commit alert.
        let jiggle_y = if m.touched && !frame.reduced_motion && !frame.camera_moving {
            2.2 * (frame.t * std::f32::consts::TAU * 3.0).sin()
        } else {
            0.0
        };

        // Keep 3D Mapper Cloud vertices as crisp compact Julesz glyph keycaps (`22..32 px`)
        // while routing all full crate labels to the Left/Right PAVA Boundary Rails!
        let side_px = (r_px * 1.15).clamp(20.0, 32.0);
        let (cap_w, cap_h, cap_text, font_sz) = (
            side_px,
            side_px,
            module_texton(m.kind).to_string(),
            (side_px * 0.56).clamp(11.0, 16.0),
        );

        // Reserve this module keycap's screen rect (with 4px margin) so child cards never paint over it.
        let pad = 4.0;
        placed_boxes.push([
            proj.x - cap_w * 0.5 - pad,
            proj.y + jiggle_y - cap_h * 0.5 - pad,
            proj.x + cap_w * 0.5 + pad,
            proj.y + jiggle_y + cap_h * 0.5 + pad,
        ]);

        drawings.push(Drawing::Keycap {
            at: [proj.x, proj.y + jiggle_y],
            size: [cap_w, cap_h],
            plate_hex: kc.plate_hex,
            border_hex: kc.border_hex,
            fg_hex: kc.fg_hex,
            glyph: cap_text,
            font_size: font_sz,
        });

        items.push(SceneItem {
            target: Some(Target::Node(m.id)),
            depth: proj.depth,
            alpha,
            centre: [proj.x, proj.y],
            hit_radius: (cap_w * 0.5).max(22.0),
            drawings,
        });
    }

    // 4. Unfold internal files + symbols ONLY for the single focused / zoomed-in cluster,
    //    with 2D screen-space collision culling so cards and signatures never overlap!
    if let Some(uid) = unfold_id {
        if let Some((_, proj)) = projected_mods.iter().find(|(id, _)| *id == uid) {
            if let Some(&m) = mod_by_id.get(&uid) {
                if m.loc > 0 {
                    let pos = positions[&m.id];
                    let patina = patina_of(m.id);
                    let hue = module_palette_hue(&m.name, m.kind);
                    let f_kc = keycap_patina_colors(hue, (patina * 0.88).max(0.28));
                    let alpha = if frame.scan.is_some() { 1.0 } else { 0.96 };

                    for (fi, (rel_path, floc)) in m.top_files.iter().take(10).enumerate() {
                        let a = fi as f32 * golden_angle + (m.id as f32) * 0.5;
                        let r = 155.0 + (fi as f32).sqrt() * 135.0;
                        let elev = ((fi as f32 * 1.2).sin()) * 110.0;
                        let fpos = [pos[0] + r * a.cos(), pos[1] + elev, pos[2] + r * a.sin()];
                        let Some(fp) = project_target(camera, fpos, frame.w, frame.h) else {
                            continue;
                        };
                        let short = rel_path.rsplit('/').next().unwrap_or(rel_path);
                        let pill = format!("{short} ({floc})");
                        let pw = (pill.len() as f32 * 6.6 + 14.0).clamp(56.0, 195.0);
                        let syms = atlas.file_symbols.get(rel_path);
                        let sym_count = syms.map(|s| s.len().min(3)).unwrap_or(0);
                        let card_h = 22.0 + sym_count as f32 * 12.5;

                        let card_box = [
                            fp.x - pw * 0.5 - 6.0,
                            fp.y - 12.0 - 4.0,
                            fp.x + pw * 0.5 + 6.0,
                            fp.y - 12.0 + card_h + 4.0,
                        ];
                        let pill_only_box = [
                            fp.x - pw * 0.5 - 5.0,
                            fp.y - 14.0,
                            fp.x + pw * 0.5 + 5.0,
                            fp.y + 14.0,
                        ];

                        let mut fdraw = vec![Drawing::Path {
                            points: vec![[proj.x, proj.y], [fp.x, fp.y]],
                            ink: Ink::Rule,
                            alpha: 0.62,
                            width: 0.95,
                            dash: None,
                        }];

                        if !overlaps_any(&placed_boxes, card_box) {
                            placed_boxes.push(card_box);
                            fdraw.push(Drawing::Keycap {
                                at: [fp.x, fp.y],
                                size: [pw, 20.0],
                                plate_hex: f_kc.plate_hex,
                                border_hex: f_kc.border_hex,
                                fg_hex: f_kc.fg_hex,
                                glyph: pill,
                                font_size: 10.0,
                            });
                            if let Some(syms) = syms {
                                for (si, sym) in syms.iter().take(3).enumerate() {
                                    fdraw.push(Drawing::Text {
                                        at: [fp.x, fp.y + 22.0 + (si as f32) * 12.0],
                                        text: sym.clone(),
                                        ink: Ink::Dim,
                                        font: Font::Mono,
                                        size: 9.5,
                                        centered: true,
                                    });
                                }
                            }
                        } else if !overlaps_any(&placed_boxes, pill_only_box) {
                            placed_boxes.push(pill_only_box);
                            fdraw.push(Drawing::Keycap {
                                at: [fp.x, fp.y],
                                size: [pw, 20.0],
                                plate_hex: f_kc.plate_hex,
                                border_hex: f_kc.border_hex,
                                fg_hex: f_kc.fg_hex,
                                glyph: pill,
                                font_size: 10.0,
                            });
                        } else {
                            // Crowded spot: demote to a crisp non-overlapping satellite dot.
                            fdraw.push(Drawing::Keycap {
                                at: [fp.x, fp.y],
                                size: [12.0, 12.0],
                                plate_hex: f_kc.plate_hex,
                                border_hex: f_kc.border_hex,
                                fg_hex: f_kc.fg_hex,
                                glyph: "·".into(),
                                font_size: 9.0,
                            });
                        }

                        items.push(SceneItem {
                            target: None,
                            depth: fp.depth,
                            alpha,
                            centre: [fp.x, fp.y],
                            hit_radius: 0.0,
                            drawings: fdraw,
                        });
                    }
                }
            }
        }
    }

    // 5. Unified Left/Right Temporally Stable PAVA Boundary Labeling Rails in Mapper Cloud!
    let mut left_rail: Vec<RailLabel> = Vec::new();
    let mut right_rail: Vec<RailLabel> = Vec::new();
    let rail_w = 178.0_f32;
    let margin = 14.0_f32;
    let left_edge_x = margin + rail_w;
    let right_edge_x = (frame.w - margin - rail_w).max(left_edge_x + 40.0);

    let mut ranked: Vec<(usize, f32, [f32; 2])> = projected_mods
        .iter()
        .filter_map(|&(mid, proj)| {
            let m = *mod_by_id.get(&mid)?;
            let patina = patina_of(mid);
            let is_focused = frame.focused == Some(mid);
            let mut worth = (m.loc.max(1) as f32).ln() * 14.0 + patina * 140.0;
            if m.touched {
                worth += 420.0;
            }
            if is_focused {
                worth += 1000.0;
            }
            if boundary.prev_rank.contains_key(&(mid as u64)) {
                worth *= 1.15;
            }
            Some((mid, worth, [proj.x, proj.y]))
        })
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));

    let max_per_rail = (((frame.h - 110.0) / 28.0).floor() as usize).clamp(4, 15);
    for (mid, worth, anchor) in ranked {
        let Some(&m) = mod_by_id.get(&mid) else {
            continue;
        };
        let side = boundary.assign_side(mid as u64, anchor[0], frame.w);
        let bucket = match side {
            RailSide::Left => &mut left_rail,
            RailSide::Right => &mut right_rail,
        };
        if bucket.len() >= max_per_rail {
            continue;
        }
        let patina = patina_of(mid);
        let is_focused = frame.focused == Some(mid);
        let hue = module_palette_hue(&m.name, m.kind);
        let kc = keycap_patina_colors(hue, if is_focused { 1.0 } else { patina.max(0.18) });
        let short_name = m.name.rsplit('/').next().unwrap_or(&m.name);
        let loc_tag = if m.loc <= 0 {
            "extinct".into()
        } else if m.loc >= 1000 {
            format!("{:.1}k", m.loc as f32 / 1000.0)
        } else {
            format!("{}", m.loc)
        };
        let text = format!("{} {} · {}", module_texton(m.kind), short_name, loc_tag);
        let prev_y = boundary
            .prev_y
            .get(&(mid as u64))
            .copied()
            .unwrap_or(anchor[1]);
        let prev_rank = boundary
            .prev_rank
            .get(&(mid as u64))
            .copied()
            .unwrap_or(usize::MAX);
        bucket.push(RailLabel {
            id: mid as u64,
            text,
            accent_hex: kc.border_hex,
            fg_hex: kc.fg_hex,
            plate_hex: kc.plate_hex,
            anchor_px: anchor,
            y_center: prev_y,
            prev_y,
            prev_rank,
            worth,
        });
    }
    let y_min = 36.0;
    let y_max = (frame.h - 24.0).max(y_min + 60.0);
    layout_rail_temporally_stable(&mut left_rail, left_edge_x, y_min, y_max, 26.0);
    layout_rail_temporally_stable(&mut right_rail, right_edge_x, y_min, y_max, 26.0);
    boundary.record_rail(&left_rail);
    boundary.record_rail(&right_rail);

    for (labels, is_left) in [(&left_rail, true), (&right_rail, false)] {
        for lbl in labels {
            let rail_x = if is_left { left_edge_x } else { right_edge_x };
            let box_cx = if is_left {
                margin + rail_w * 0.5
            } else {
                frame.w - margin - rail_w * 0.5
            };
            let (item_target, is_focused) = if lbl.id >= 10_000 {
                let fi = (lbl.id - 10_000) as usize;
                (Target::Outpost(fi), frame.selected_file == Some(fi))
            } else {
                (
                    Target::Node(lbl.id as usize),
                    frame.focused == Some(lbl.id as usize),
                )
            };
            items.push(SceneItem {
                target: Some(item_target),
                depth: -1000.0,
                alpha: 1.0,
                centre: [box_cx, lbl.y_center],
                hit_radius: 14.0,
                drawings: vec![
                    Drawing::HexPath {
                        points: vec![lbl.anchor_px, [rail_x, lbl.y_center]],
                        hex: lbl.accent_hex,
                        alpha: if is_focused { 0.95 } else { 0.52 },
                        width: if is_focused { 1.6 } else { 0.95 },
                        dash: None,
                    },
                    Drawing::Keycap {
                        at: [box_cx, lbl.y_center],
                        size: [rail_w, 22.0],
                        plate_hex: lbl.plate_hex,
                        border_hex: lbl.accent_hex,
                        fg_hex: lbl.fg_hex,
                        glyph: lbl.text.clone(),
                        font_size: 10.5,
                    },
                ],
            });
        }
    }

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    (Scene { items }, positions)
}
