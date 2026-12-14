use super::git_numstat::read_repo_confined_string;
use super::layout_atlas::{layout_repo_fly, module_palette_hue, module_texton};
use super::vitrification_overlays::{
    emit_vitrification_arches_and_rails, UnboxedFile, VitrificationOverlayCtx,
};
use super::{compute_repo_blast_radius, ModuleSnapshot, RepoAtlas, RepoFlyFrame};
use crate::boundary::BoundaryState;
use crate::color::{keycap_patina_colors, oklch_to_hex};
use crate::graph_math::{condensation_dag_depths, holten_bundle_points};
use crate::scene::{Drawing, Font, Ink, Scene, SceneItem, Target};
use crate::space::{project_poly_target, project_target, OrbitCamera, PLAIN_Y};
use crate::voronoi::{seed_sites_hilbert, solve_voronoi_level, VoronoiCell};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// `scry` v3 **Vitrification Terrain** Layout:
/// - **2.5D Hilbert-Seeded Power-Diagram Voronoi Floor** (`<1%` area error, 0% commit-scrub reflow).
/// - **95% Dark Basalt Discipline** (`L ∈ [0.13, 0.26], C ≤ 0.025` for quiet code; active churn &
///   focused clusters ignite into high-luminance OKLCH veins).
/// - **Elevated 3D Holten B-Spline Dependency Arches** + **Pulsing Co-Change Ghost Arches**
///   (git co-mutation with zero static import edge).
/// - **Temporally Stable Left/Right Boundary Labeling Rails** (Schmitt-trigger + PAVA + 0 crossings).
pub fn layout_repo_vitrification(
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
    if n == 0 || atlas.voronoi_cells.len() < n {
        return layout_repo_fly(atlas, camera, frame, boundary);
    }

    // 1. Static dependency graph + Condensation DAG depths (boosts prism extrusion height).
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
    let mut static_pairs: HashSet<(usize, usize)> = HashSet::new();
    for (from, to) in &atlas.static_deps {
        if let (Some(&u), Some(&v)) = (name_to_id.get(from), name_to_id.get(to)) {
            dep_edges.push((u, v));
            static_pairs.insert((u.min(v), u.max(v)));
            if let (Some(&du), Some(&dv)) = (id_to_dense.get(&u), id_to_dense.get(&v)) {
                dense_dep_edges.push((du, dv));
            }
        }
    }
    let dag_y = condensation_dag_depths(n, &dense_dep_edges);
    let blast_rep = frame
        .blast_source
        .map(|src| compute_repo_blast_radius(atlas, commit_idx, src));

    // 2. Log-scale freshness patina across the last 24 commits.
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
                let dt = commit_idx.saturating_sub(ci) as f32;
                // Log-time cooling law: fresh = 1.0, decays smoothly over 4 orders of age.
                (1.0 / (1.0 + 0.65 * (1.0 + dt).ln())).clamp(0.06, 1.0)
            }
            None => 0.05,
        }
    };
    let cell_by_uid: HashMap<u64, &VoronoiCell> =
        atlas.voronoi_cells.iter().map(|c| (c.uid, c)).collect();
    let cell_for = |m: &ModuleSnapshot, dense: usize| -> Option<&VoronoiCell> {
        cell_by_uid
            .get(&crate::voronoi::path_uid(&m.name))
            .copied()
            .or_else(|| atlas.voronoi_cells.get(dense))
    };

    // 3. Extruded 2.5D Voronoi Basalt Prisms (+ Recursive Interior Voronoi Unboxing on Focused Crate!).
    let mut prism_tops_2d: HashMap<usize, [f32; 2]> = HashMap::new();
    let mut unboxed_files: Vec<UnboxedFile> = Vec::new();
    for (dense, m) in commit.modules.iter().enumerate() {
        let Some(cell) = cell_for(m, dense) else {
            continue;
        };
        if cell.polygon.len() < 3 {
            continue;
        }
        let patina = patina_of(m.id);
        let is_focused = frame.focused == Some(m.id);
        let is_hot = m.touched || is_focused || patina >= 0.52;
        let hue = module_palette_hue(&m.name, m.kind);
        let hue_deg = hue.hue_deg();

        let height = if m.loc <= 0 {
            4.0_f32 // Extinct fossil lot recessed into the obsidian floor
        } else {
            let base = 26.0 + (m.loc as f32).max(1.0).ln() * 24.0 + dag_y[dense] * 80.0;
            base + if m.touched { 38.0 } else { 0.0 } + if is_focused { 24.0 } else { 0.0 }
        };

        let cx = cell.centroid[0] as f32;
        let cz = cell.centroid[1] as f32;
        let top_3d = [cx, PLAIN_Y + height, cz];
        positions.insert(m.id, top_3d);

        // Inset each Voronoi vertex slightly toward centroid so dark tectonic seams separate lots.
        let inset_factor = 0.94_f32;
        let base_3d: Vec<[f32; 3]> = cell
            .polygon
            .iter()
            .map(|&[vx, vz]| {
                [
                    cx + (vx as f32 - cx) * inset_factor,
                    PLAIN_Y,
                    cz + (vz as f32 - cz) * inset_factor,
                ]
            })
            .collect();
        let top_3d_poly: Vec<[f32; 3]> = base_3d
            .iter()
            .map(|&[wx, _, wz]| [wx, PLAIN_Y + height, wz])
            .collect();
        let (base_pts, base_depth) = project_poly_target(camera, &base_3d, frame.w, frame.h);
        let (top_pts, top_depth) = project_poly_target(camera, &top_3d_poly, frame.w, frame.h);
        let top_proj_opt = project_target(camera, top_3d, frame.w, frame.h);
        if let Some(tp) = top_proj_opt {
            prism_tops_2d.insert(m.id, [tp.x, tp.y]);
        }
        let avg_depth = if !top_pts.is_empty() {
            top_depth
        } else {
            base_depth
        };

        // 95% Dark Basalt Discipline — or high-contrast Pre-Flight Blast-Radius Shockwave!
        let (top_hex, wall_hex, rim_hex, rim_width) = if let Some(ref br) = blast_rep {
            if m.id == br.source_id {
                // Breaking-change epicenter: electric crimson-amber
                (
                    oklch_to_hex(0.46, 0.175, 25.0),
                    oklch_to_hex(0.28, 0.125, 25.0),
                    oklch_to_hex(0.88, 0.180, 35.0),
                    2.8,
                )
            } else if br.direct_static.contains(&m.id) {
                // Direct Cargo reverse-dependent: high-luminance amber
                (
                    oklch_to_hex(0.42, 0.140, 62.0),
                    oklch_to_hex(0.25, 0.095, 62.0),
                    oklch_to_hex(0.86, 0.160, 68.0),
                    2.4,
                )
            } else if br.transitive_static.contains(&m.id) {
                // 2-hop facade reverse-dependent (via umbrella crate like `grep`)
                (
                    oklch_to_hex(0.34, 0.105, 78.0),
                    oklch_to_hex(0.20, 0.065, 78.0),
                    oklch_to_hex(0.76, 0.130, 82.0),
                    1.8,
                )
            } else if br.cochange_ghosts.contains(&m.id) {
                // Hidden Co-Change Ghost Arch blast target (ZERO static Cargo edge!)
                (
                    oklch_to_hex(0.38, 0.145, 325.0),
                    oklch_to_hex(0.22, 0.095, 325.0),
                    oklch_to_hex(0.82, 0.165, 325.0),
                    2.2,
                )
            } else {
                // Unaffected quiet basalt
                (
                    oklch_to_hex(0.15, 0.010, hue_deg),
                    oklch_to_hex(0.12, 0.008, hue_deg),
                    oklch_to_hex(0.23, 0.014, hue_deg),
                    0.8,
                )
            }
        } else if m.loc <= 0 {
            (
                oklch_to_hex(0.145, 0.008, hue_deg),
                oklch_to_hex(0.125, 0.006, hue_deg),
                oklch_to_hex(0.24, 0.014, hue_deg),
                0.9,
            )
        } else if is_focused {
            (
                oklch_to_hex(0.36, 0.090, hue_deg),
                oklch_to_hex(0.22, 0.055, hue_deg),
                oklch_to_hex(0.88, 0.135, hue_deg),
                2.2,
            )
        } else if is_hot {
            (
                oklch_to_hex(0.24 + patina * 0.12, 0.042 + patina * 0.048, hue_deg),
                oklch_to_hex(0.16 + patina * 0.05, 0.028, hue_deg),
                oklch_to_hex(0.68 + patina * 0.16, 0.130, hue_deg),
                1.6,
            )
        } else {
            // Quiet deterministic basalt tile (`L ∈ [0.17, 0.22], C ≤ 0.018`).
            (
                oklch_to_hex(0.18 + patina * 0.05, 0.016, hue_deg),
                oklch_to_hex(0.135, 0.010, hue_deg),
                oklch_to_hex(0.29 + patina * 0.08, 0.025, hue_deg),
                1.0,
            )
        };

        let alpha = if let Some(ref br) = blast_rep {
            if br.contains(m.id) {
                1.0
            } else {
                0.24
            }
        } else if frame.scan.is_some() {
            if is_hot {
                1.0
            } else {
                0.18
            }
        } else if m.loc <= 0 {
            0.55
        } else {
            1.0
        };

        let mut drawings = Vec::new();

        let is_unboxed = is_focused && m.loc > 0 && m.top_files.len() >= 2;

        // Ambient-occluded side walls for extruded height > 8 (sleek low retaining wall when unboxed).
        if is_unboxed {
            let wall_h = 22.0_f32;
            let rim_3d: Vec<[f32; 3]> = base_3d
                .iter()
                .map(|&[wx, _, wz]| [wx, PLAIN_Y + wall_h, wz])
                .collect();
            let k = base_3d.len();
            for i in 0..k {
                let j = (i + 1) % k;
                let (quad, _) = project_poly_target(
                    camera,
                    &[base_3d[i], base_3d[j], rim_3d[j], rim_3d[i]],
                    frame.w,
                    frame.h,
                );
                if quad.len() >= 3 {
                    drawings.push(Drawing::Poly {
                        points: quad,
                        fill_hex: wall_hex,
                        fill_alpha: 0.42,
                        stroke_hex: Some(rim_hex),
                        stroke_alpha: 0.55,
                        stroke_width: 0.9,
                    });
                }
            }
            if base_pts.len() >= 3 {
                drawings.push(Drawing::Poly {
                    points: base_pts.clone(),
                    fill_hex: top_hex,
                    fill_alpha: 0.14,
                    stroke_hex: Some(rim_hex),
                    stroke_alpha: 0.55,
                    stroke_width: 1.4,
                });
            }
            let (rim_pts, _) = project_poly_target(camera, &rim_3d, frame.w, frame.h);
            if rim_pts.len() >= 3 {
                drawings.push(Drawing::Poly {
                    points: rim_pts,
                    fill_hex: top_hex,
                    fill_alpha: 0.0,
                    stroke_hex: Some(rim_hex),
                    stroke_alpha: 0.98,
                    stroke_width: 2.4,
                });
            }
        } else {
            if height > 8.0 {
                let k = base_3d.len();
                for i in 0..k {
                    let j = (i + 1) % k;
                    let (quad_pts, _) = project_poly_target(
                        camera,
                        &[base_3d[i], base_3d[j], top_3d_poly[j], top_3d_poly[i]],
                        frame.w,
                        frame.h,
                    );
                    if quad_pts.len() >= 3 {
                        drawings.push(Drawing::Poly {
                            points: quad_pts,
                            fill_hex: wall_hex,
                            fill_alpha: 0.94,
                            stroke_hex: Some(0x0b0e0b),
                            stroke_alpha: 0.65,
                            stroke_width: 0.7,
                        });
                    }
                }
            }

            // Top Voronoi basalt face.
            if top_pts.len() >= 3 {
                drawings.push(Drawing::Poly {
                    points: top_pts,
                    fill_hex: top_hex,
                    fill_alpha: 0.96,
                    stroke_hex: Some(rim_hex),
                    stroke_alpha: if is_hot { 0.98 } else { 0.72 },
                    stroke_width: rim_width,
                });
            }
        }

        // Pulsing Pre-Flight Blast-Radius Shockwave Ring radiating from the epicenter!
        if let Some(ref br) = blast_rep {
            if m.id == br.source_id && !is_unboxed {
                let wave = if frame.reduced_motion {
                    0.55
                } else {
                    (frame.t * 0.9).fract()
                };
                let r_ring = 90.0 + wave * 340.0;
                let mut ring_pts = Vec::with_capacity(33);
                for s in 0..=32 {
                    let a = (s as f32 / 32.0) * std::f32::consts::TAU;
                    if let Some(pr) = project_target(
                        camera,
                        [
                            cx + r_ring * a.cos(),
                            PLAIN_Y + height + 10.0,
                            cz + r_ring * a.sin(),
                        ],
                        frame.w,
                        frame.h,
                    ) {
                        ring_pts.push([pr.x, pr.y]);
                    }
                }
                if ring_pts.len() >= 3 {
                    drawings.push(Drawing::HexPath {
                        points: ring_pts,
                        hex: 0xff6e57,
                        alpha: (1.0 - wave).clamp(0.12, 0.90),
                        width: 2.2,
                        dash: Some([7.0, 4.0]),
                    });
                }
            }
        }

        // Subtle Julesz texton beacon stamped at the center of active (non-unboxed) prisms.
        if is_hot && m.loc > 0 && !is_unboxed {
            if let Some(top_proj) = top_proj_opt {
                let kc = keycap_patina_colors(hue, if is_focused { 1.0 } else { patina });
                drawings.push(Drawing::Keycap {
                    at: [top_proj.x, top_proj.y],
                    size: [18.0, 18.0],
                    plate_hex: kc.plate_hex,
                    border_hex: kc.border_hex,
                    fg_hex: kc.fg_hex,
                    glyph: module_texton(m.kind).into(),
                    font_size: 11.0,
                });
            }
        }

        if !drawings.is_empty() {
            let centre = top_proj_opt
                .map(|p| [p.x, p.y])
                .unwrap_or([frame.w * 0.5, frame.h * 0.5]);
            items.push(SceneItem {
                target: Some(Target::Node(m.id)),
                depth: if is_unboxed {
                    avg_depth + 40.0
                } else {
                    avg_depth
                },
                alpha,
                centre,
                hit_radius: 34.0,
                drawings,
            });
        }

        // 3b. Recursive Level-2 Voronoi Unboxing inside the focused crate's courtyard!
        if is_unboxed {
            // Clip strictly inside the inset courtyard polygon (`0.84` < `0.94` retaining wall)
            // so even extruded child roofs sit flush inside the pink district perimeter.
            let inset_poly: Vec<[f64; 2]> = cell
                .polygon
                .iter()
                .map(|&[vx, vz]| {
                    [
                        cell.centroid[0] + (vx - cell.centroid[0]) * 0.84,
                        cell.centroid[1] + (vz - cell.centroid[1]) * 0.84,
                    ]
                })
                .collect();
            let files: Vec<(String, i64)> = m.top_files.iter().take(24).cloned().collect();
            let fcells = {
                type FileCellsCache =
                    HashMap<(String, usize, usize), std::sync::Arc<Vec<VoronoiCell>>>;
                static FILE_CELLS: std::sync::OnceLock<std::sync::Mutex<FileCellsCache>> =
                    std::sync::OnceLock::new();
                let key = (atlas.path.clone(), frame.commit_idx, m.id);
                let map = FILE_CELLS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
                let cached = map.lock().ok().and_then(|g| g.get(&key).cloned());
                if let Some(hit) = cached {
                    hit
                } else {
                    let fnames: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
                    let fweights: Vec<f64> = files
                        .iter()
                        .map(|(_, loc)| ((*loc).max(1) as f64).powf(0.75).max(8.0))
                        .collect();
                    let mut fsites = seed_sites_hilbert(&fnames, &fweights, &inset_poly);
                    let solved = std::sync::Arc::new(solve_voronoi_level(&inset_poly, &mut fsites));
                    if let Ok(mut g) = map.lock() {
                        if g.len() > 32 {
                            g.clear();
                        }
                        g.insert(key, std::sync::Arc::clone(&solved));
                    }
                    solved
                }
            };

            // Detect duplicate basenames (e.g. `flags/mod.rs` vs `complete/mod.rs`) to disambiguate.
            let mut base_counts: HashMap<&str, usize> = HashMap::new();
            for (rel_path, _) in &files {
                let base = rel_path.rsplit('/').next().unwrap_or(rel_path.as_str());
                *base_counts.entry(base).or_insert(0) += 1;
            }

            let mut file_tops_3d: HashMap<String, [f32; 3]> = HashMap::new();

            for (fi, (fcell, (rel_path, floc))) in fcells.iter().zip(files.iter()).enumerate() {
                if fcell.polygon.len() < 3 {
                    continue;
                }
                let fcx = fcell.centroid[0] as f32;
                let fcz = fcell.centroid[1] as f32;
                let is_generated = rel_path.ends_with(".zsh")
                    || rel_path.ends_with(".1")
                    || rel_path.contains("defs.rs");
                // Refined relief height so child roofs never lean out past the outer retaining wall.
                let f_h = if is_generated {
                    12.0 // Wide low-relief flagstone for generated tables / completions
                } else {
                    20.0 + (*floc as f32).max(1.0).ln() * 6.5
                };
                let fb3: Vec<[f32; 3]> = fcell
                    .polygon
                    .iter()
                    .map(|&[vx, vz]| {
                        [
                            fcx + (vx as f32 - fcx) * 0.92,
                            PLAIN_Y + 3.0,
                            fcz + (vz as f32 - fcz) * 0.92,
                        ]
                    })
                    .collect();
                let ft3: Vec<[f32; 3]> = fb3
                    .iter()
                    .map(|&[wx, _, wz]| [wx, PLAIN_Y + 3.0 + f_h, wz])
                    .collect();
                let (ft, f_avg_depth) = project_poly_target(camera, &ft3, frame.w, frame.h);
                if ft.len() < 3 {
                    continue;
                }
                let top_world = [fcx, PLAIN_Y + 3.0 + f_h, fcz];
                let f_top_p =
                    project_target(camera, top_world, frame.w, frame.h).unwrap_or_else(|| {
                        let sx = ft.iter().map(|p| p[0]).sum::<f32>() / ft.len() as f32;
                        let sy = ft.iter().map(|p| p[1]).sum::<f32>() / ft.len() as f32;
                        crate::space::Projected {
                            x: sx,
                            y: sy,
                            scale: 1.0,
                            depth: f_avg_depth,
                        }
                    });
                if let Some(stem) = Path::new(rel_path).file_stem().and_then(|s| s.to_str()) {
                    file_tops_3d.insert(stem.to_string(), top_world);
                }
                let f_patina = if is_generated {
                    0.22
                } else {
                    (0.88 - (fi as f32) * 0.03).clamp(0.32, 0.92)
                };
                let f_kc = keycap_patina_colors(hue, f_patina);
                let f_top_hex =
                    oklch_to_hex(0.22 + f_patina * 0.16, 0.04 + f_patina * 0.055, hue_deg);
                let f_wall_hex = oklch_to_hex(0.15, 0.025, hue_deg);
                let mut fdraw = Vec::new();
                let fk = fb3.len();
                for i in 0..fk {
                    let j = (i + 1) % fk;
                    let (q, _) = project_poly_target(
                        camera,
                        &[fb3[i], fb3[j], ft3[j], ft3[i]],
                        frame.w,
                        frame.h,
                    );
                    if q.len() >= 3 {
                        fdraw.push(Drawing::Poly {
                            points: q,
                            fill_hex: f_wall_hex,
                            fill_alpha: 0.94,
                            stroke_hex: Some(0x090b09),
                            stroke_alpha: 0.65,
                            stroke_width: 0.6,
                        });
                    }
                }
                let is_sel_file = frame.selected_file == Some(fi);
                fdraw.push(Drawing::Poly {
                    points: ft,
                    fill_hex: if is_sel_file {
                        oklch_to_hex(0.42, 0.125, hue_deg)
                    } else {
                        f_top_hex
                    },
                    fill_alpha: 0.96,
                    stroke_hex: Some(if is_sel_file {
                        0xf4f7ec
                    } else {
                        f_kc.border_hex
                    }),
                    stroke_alpha: 0.95,
                    stroke_width: if is_sel_file { 2.4 } else { 1.3 },
                });
                items.push(SceneItem {
                    target: Some(Target::Outpost(fi)),
                    depth: if is_sel_file {
                        f_avg_depth + 120.0
                    } else {
                        f_avg_depth - 8.0
                    },
                    alpha: 1.0,
                    centre: [f_top_p.x, f_top_p.y],
                    hit_radius: 26.0,
                    drawings: fdraw,
                });

                // Semantic LOD 2: Peel back the roof of the selected file into a 2.5D House Floorplan!
                if is_sel_file {
                    let house_bp = if rel_path.ends_with(".rs") {
                        crate::house::cached_rust_house(
                            &Path::new(&atlas.path).join(rel_path),
                            rel_path,
                        )
                        .filter(|bp| !bp.rooms.is_empty())
                    } else {
                        None
                    };

                    if let Some(bp) = house_bp {
                        let room_inset: Vec<[f64; 2]> = fcell
                            .polygon
                            .iter()
                            .map(|&[vx, vz]| {
                                [
                                    fcell.centroid[0] + (vx - fcell.centroid[0]) * 0.86,
                                    fcell.centroid[1] + (vz - fcell.centroid[1]) * 0.86,
                                ]
                            })
                            .collect();
                        let rcells = crate::house::cached_house_cells(&bp, &room_inset);
                        let floor_y = PLAIN_Y + 3.0 + f_h + 1.5;
                        let eye = camera.eye();

                        let mut room_tops_3d: HashMap<usize, [f32; 3]> = HashMap::new();
                        let mut room_tops_2d: HashMap<usize, [f32; 2]> = HashMap::new();

                        for (rcell, room) in rcells.iter().zip(bp.rooms.iter()) {
                            if rcell.polygon.len() < 3 {
                                continue;
                            }
                            let rcx = rcell.centroid[0] as f32;
                            let rcz = rcell.centroid[1] as f32;
                            let r_h: f32 = match room.kind {
                                crate::house::RoomKind::TestAnnex => 5.0,
                                crate::house::RoomKind::Closet => 7.0,
                                crate::house::RoomKind::DataVault => {
                                    11.0 + (room.loc as f32).ln_1p() * 3.0
                                }
                                crate::house::RoomKind::PubDoor
                                | crate::house::RoomKind::Helper => {
                                    9.5 + (room.branches as f32).ln_1p() * 11.5
                                }
                            };
                            let (r_top_hex, r_wall_hex, r_rim_hex, r_rim_w) = match room.kind {
                                crate::house::RoomKind::DataVault => (
                                    oklch_to_hex(0.46, 0.095, 205.0),
                                    oklch_to_hex(0.24, 0.055, 205.0),
                                    if room.has_hazard { 0xf25c54 } else { 0x67d4e6 },
                                    if room.has_hazard { 2.2 } else { 1.3 },
                                ),
                                crate::house::RoomKind::PubDoor => (
                                    oklch_to_hex(0.56, 0.135, 65.0),
                                    oklch_to_hex(0.30, 0.085, 65.0),
                                    if room.has_hazard { 0xf25c54 } else { 0xf6c453 },
                                    if room.has_hazard { 2.4 } else { 1.8 },
                                ),
                                crate::house::RoomKind::Helper => (
                                    oklch_to_hex(0.29, 0.032, hue_deg),
                                    oklch_to_hex(0.17, 0.020, hue_deg),
                                    if room.has_hazard {
                                        0xf25c54
                                    } else {
                                        f_kc.border_hex
                                    },
                                    if room.has_hazard { 2.2 } else { 1.0 },
                                ),
                                crate::house::RoomKind::Closet => (
                                    oklch_to_hex(0.22, 0.020, 230.0),
                                    oklch_to_hex(0.14, 0.015, 230.0),
                                    0x5b646b,
                                    0.9,
                                ),
                                crate::house::RoomKind::TestAnnex => (
                                    oklch_to_hex(0.21, 0.045, 265.0),
                                    oklch_to_hex(0.13, 0.030, 265.0),
                                    0x6b729c,
                                    1.0,
                                ),
                            };

                            let rb3: Vec<[f32; 3]> = rcell
                                .polygon
                                .iter()
                                .map(|&[vx, vz]| {
                                    [
                                        rcx + (vx as f32 - rcx) * 0.90,
                                        floor_y,
                                        rcz + (vz as f32 - rcz) * 0.90,
                                    ]
                                })
                                .collect();
                            let rt3: Vec<[f32; 3]> = rb3
                                .iter()
                                .map(|&[wx, _, wz]| [wx, floor_y + r_h, wz])
                                .collect();
                            let (rt, r_avg_depth) =
                                project_poly_target(camera, &rt3, frame.w, frame.h);
                            if rt.len() < 3 {
                                continue;
                            }
                            let top_w = [rcx, floor_y + r_h, rcz];
                            let rp = project_target(camera, top_w, frame.w, frame.h)
                                .unwrap_or_else(|| {
                                    let sx = rt.iter().map(|p| p[0]).sum::<f32>() / rt.len() as f32;
                                    let sy = rt.iter().map(|p| p[1]).sum::<f32>() / rt.len() as f32;
                                    crate::space::Projected {
                                        x: sx,
                                        y: sy,
                                        scale: 1.0,
                                        depth: r_avg_depth,
                                    }
                                });
                            room_tops_3d.insert(room.id, top_w);
                            room_tops_2d.insert(room.id, [rp.x, rp.y]);

                            let mut rdraw = Vec::new();
                            let rk = rb3.len();
                            for i in 0..rk {
                                let j = (i + 1) % rk;
                                // Back-face cull walls facing away from the camera eye (cuts wall polys in half!)
                                let mx = (rb3[i][0] + rb3[j][0]) * 0.5;
                                let mz = (rb3[i][2] + rb3[j][2]) * 0.5;
                                if (mx - rcx) * (eye[0] - mx) + (mz - rcz) * (eye[2] - mz) <= 0.0 {
                                    continue;
                                }
                                let (q, _) = project_poly_target(
                                    camera,
                                    &[rb3[i], rb3[j], rt3[j], rt3[i]],
                                    frame.w,
                                    frame.h,
                                );
                                if q.len() >= 3 {
                                    rdraw.push(Drawing::Poly {
                                        points: q,
                                        fill_hex: r_wall_hex,
                                        fill_alpha: 0.96,
                                        stroke_hex: Some(0x090b09),
                                        stroke_alpha: 0.70,
                                        stroke_width: 0.6,
                                    });
                                }
                            }
                            rdraw.push(Drawing::Poly {
                                points: rt,
                                fill_hex: r_top_hex,
                                fill_alpha: 0.97,
                                stroke_hex: Some(r_rim_hex),
                                stroke_alpha: 0.96,
                                stroke_width: r_rim_w,
                            });
                            let is_god = bp.god_rooms.contains(&room.id);
                            if is_god
                                || matches!(
                                    room.kind,
                                    crate::house::RoomKind::DataVault
                                        | crate::house::RoomKind::PubDoor
                                        | crate::house::RoomKind::TestAnnex
                                )
                            {
                                let short: String = room.name.chars().take(16).collect();
                                rdraw.push(Drawing::Text {
                                    at: [rp.x, rp.y - 2.0],
                                    text: short,
                                    ink: if room.has_hazard {
                                        Ink::Rubric
                                    } else if room.kind == crate::house::RoomKind::PubDoor {
                                        Ink::ApricotBright
                                    } else {
                                        Ink::Ink
                                    },
                                    font: Font::Mono,
                                    size: 8.5,
                                    centered: true,
                                });
                            }
                            items.push(SceneItem {
                                target: Some(Target::Outpost(fi)),
                                depth: r_avg_depth - 18.0,
                                alpha: 1.0,
                                centre: [rp.x, rp.y],
                                hit_radius: 14.0,
                                drawings: rdraw,
                            });
                        }

                        // Interior Hallway Arcs (top 24 highest-signal calls/type refs)
                        let mut hall_draw = Vec::new();
                        for h in bp.hallways.iter().take(24) {
                            let (Some(&a3), Some(&b3)) =
                                (room_tops_3d.get(&h.from), room_tops_3d.get(&h.to))
                            else {
                                continue;
                            };
                            let mid = [
                                (a3[0] + b3[0]) * 0.5,
                                a3[1].max(b3[1]) + 10.0,
                                (a3[2] + b3[2]) * 0.5,
                            ];
                            let (Some(pa), Some(pm), Some(pb)) = (
                                project_target(camera, a3, frame.w, frame.h),
                                project_target(camera, mid, frame.w, frame.h),
                                project_target(camera, b3, frame.w, frame.h),
                            ) else {
                                continue;
                            };
                            let (hex, width, dash) = match h.kind {
                                crate::house::HallwayKind::Call => (0xf6c453, 1.35, None),
                                crate::house::HallwayKind::TypeRef => {
                                    (0x67d4e6, 1.05, Some([3.0, 2.5]))
                                }
                            };
                            hall_draw.push(Drawing::HexPath {
                                points: vec![[pa.x, pa.y], [pm.x, pm.y], [pb.x, pb.y]],
                                hex,
                                alpha: 0.72,
                                width,
                                dash,
                            });
                        }

                        // Etch dashed cyan Fiedler Split Seam between opposite partitions
                        if bp.split_seam.is_some() {
                            for h in &bp.hallways {
                                let pa = bp.rooms[h.from].partition;
                                let pb = bp.rooms[h.to].partition;
                                if pa != 0 && pb != 0 && pa != pb {
                                    if let (Some(&a2), Some(&b2)) =
                                        (room_tops_2d.get(&h.from), room_tops_2d.get(&h.to))
                                    {
                                        let mx = (a2[0] + b2[0]) * 0.5;
                                        let my = (a2[1] + b2[1]) * 0.5;
                                        let dx = b2[0] - a2[0];
                                        let dy = b2[1] - a2[1];
                                        let len = (dx * dx + dy * dy).sqrt().max(1.0);
                                        let nx = -dy / len * 16.0;
                                        let ny = dx / len * 16.0;
                                        hall_draw.push(Drawing::HexPath {
                                            points: vec![[mx - nx, my - ny], [mx + nx, my + ny]],
                                            hex: 0x5ce1e6,
                                            alpha: 0.90,
                                            width: 1.8,
                                            dash: Some([4.5, 3.5]),
                                        });
                                    }
                                }
                            }
                        }

                        if !hall_draw.is_empty() {
                            items.push(SceneItem {
                                target: None,
                                depth: -600.0,
                                alpha: 1.0,
                                centre: [f_top_p.x, f_top_p.y],
                                hit_radius: 0.0,
                                drawings: hall_draw,
                            });
                        }

                        // Dock LOD 2 House Summary Card to the bottom-left corner so it never
                        // blocks the floorplan, and fade it out automatically when zoomed in tight.
                        let card_alpha = ((camera.dist - 220.0) / 140.0).clamp(0.0, 1.0);
                        if card_alpha > 0.04 {
                            let hazard_count = bp.rooms.iter().filter(|r| r.has_hazard).count();
                            let mut summary_lines: Vec<String> = vec![format!(
                                "{} wings · {} rooms · {} hallways · {} hazards",
                                bp.wings.len(),
                                bp.rooms.len(),
                                bp.hallways.len(),
                                hazard_count
                            )];
                            for &gid in bp.god_rooms.iter().take(4) {
                                let r = &bp.rooms[gid];
                                let flag = if r.has_hazard { " [!]" } else { "" };
                                summary_lines.push(format!(
                                    "* {} ({}L · {} br · in:{}){}",
                                    r.name, r.loc, r.branches, r.fan_in, flag
                                ));
                            }
                            if let Some(seam) = &bp.split_seam {
                                summary_lines.push(format!(
                                    "| seam: {} / {} ({} cut of {} edges)",
                                    seam.cluster_a.len(),
                                    seam.cluster_b.len(),
                                    seam.cut_edges,
                                    seam.total_edges
                                ));
                            }
                            let card_w = 282.0_f32;
                            let card_h = 34.0 + summary_lines.len() as f32 * 14.5;
                            let x0 = 18.0_f32;
                            let y0 = (frame.h - card_h - 18.0).max(48.0);
                            let mut card_draw = vec![
                                Drawing::Poly {
                                    points: vec![
                                        [x0, y0],
                                        [x0 + card_w, y0],
                                        [x0 + card_w, y0 + card_h],
                                        [x0, y0 + card_h],
                                    ],
                                    fill_hex: 0x101410,
                                    fill_alpha: 0.92 * card_alpha,
                                    stroke_hex: Some(0x5ce1e6),
                                    stroke_alpha: 0.88 * card_alpha,
                                    stroke_width: 1.4,
                                },
                                Drawing::Text {
                                    at: [x0 + 10.0, y0 + 15.0],
                                    text: format!(
                                        "LOD 2 HOUSE · {} ({} L)",
                                        rel_path.rsplit('/').next().unwrap_or(rel_path),
                                        floc
                                    ),
                                    ink: Ink::ApricotBright,
                                    font: Font::Mono,
                                    size: 10.2,
                                    centered: false,
                                },
                            ];
                            for (si, line) in summary_lines.iter().enumerate() {
                                card_draw.push(Drawing::Text {
                                    at: [x0 + 10.0, y0 + 33.0 + si as f32 * 14.5],
                                    text: line.clone(),
                                    ink: if line.contains("[!]") {
                                        Ink::Rubric
                                    } else if line.starts_with('|') {
                                        Ink::Violet
                                    } else {
                                        Ink::Ink2
                                    },
                                    font: Font::Mono,
                                    size: 9.6,
                                    centered: false,
                                });
                            }
                            items.push(SceneItem {
                                target: Some(Target::Outpost(fi)),
                                depth: -1200.0,
                                alpha: card_alpha,
                                centre: [x0 + card_w * 0.5, y0 + card_h * 0.5],
                                hit_radius: 0.0,
                                drawings: card_draw,
                            });
                        }
                    } else {
                        let card_w = 230.0_f32;
                        let card_h = 48.0_f32;
                        let min_x = (210.0 + card_w * 0.5).min(frame.w * 0.5);
                        let max_x = (frame.w - 210.0 - card_w * 0.5).max(min_x);
                        let cx_card = f_top_p.x.clamp(min_x, max_x);
                        let min_y = (48.0 + card_h * 0.5).min(frame.h * 0.5);
                        let max_y = (frame.h - 48.0 - card_h * 0.5).max(min_y);
                        let cy_card = (f_top_p.y - card_h * 0.5 - 38.0).clamp(min_y, max_y);
                        let x0 = cx_card - card_w * 0.5;
                        let y0 = cy_card - card_h * 0.5;
                        items.push(SceneItem {
                            target: Some(Target::Outpost(fi)),
                            depth: -1200.0,
                            alpha: 1.0,
                            centre: [cx_card, cy_card],
                            hit_radius: 0.0,
                            drawings: vec![
                                Drawing::Poly {
                                    points: vec![
                                        [x0, y0],
                                        [x0 + card_w, y0],
                                        [x0 + card_w, y0 + card_h],
                                        [x0, y0 + card_h],
                                    ],
                                    fill_hex: 0x101410,
                                    fill_alpha: 0.96,
                                    stroke_hex: Some(0xf2a65a),
                                    stroke_alpha: 0.95,
                                    stroke_width: 1.5,
                                },
                                Drawing::Text {
                                    at: [x0 + 10.0, y0 + 16.0],
                                    text: format!(
                                        "LOD 2 · {} ({} L)",
                                        rel_path.rsplit('/').next().unwrap_or(rel_path),
                                        floc
                                    ),
                                    ink: Ink::ApricotBright,
                                    font: Font::Mono,
                                    size: 10.2,
                                    centered: false,
                                },
                                Drawing::Text {
                                    at: [x0 + 10.0, y0 + 34.0],
                                    text: "(data / non-Rust artifact)".into(),
                                    ink: Ink::Dim,
                                    font: Font::Mono,
                                    size: 9.8,
                                    centered: false,
                                },
                            ],
                        });
                    }
                }
                let base = rel_path.rsplit('/').next().unwrap_or(rel_path.as_str());
                let display_name = if base_counts.get(base).copied().unwrap_or(0) > 1 {
                    let parts: Vec<&str> = rel_path.split('/').collect();
                    if parts.len() >= 2 {
                        format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
                    } else {
                        base.to_string()
                    }
                } else {
                    base.to_string()
                };
                unboxed_files.push(UnboxedFile {
                    idx: fi,
                    name: display_name,
                    loc: *floc,
                    anchor: [f_top_p.x, f_top_p.y],
                    plate_hex: f_kc.plate_hex,
                    accent_hex: f_kc.border_hex,
                    fg_hex: f_kc.fg_hex,
                });
            }

            // 3c. Intra-crate `use crate::...` local dependency arches inside the courtyard!
            let root = Path::new(&atlas.path);
            let canon_root = root.canonicalize().ok();
            let mut intra_edges: HashSet<(String, String)> = HashSet::new();
            for (rel_path, _) in &files {
                if !rel_path.ends_with(".rs") {
                    continue;
                }
                let Some(src_stem) = Path::new(rel_path).file_stem().and_then(|s| s.to_str())
                else {
                    continue;
                };
                let Some(src_text) = canon_root.as_deref().and_then(|cr| {
                    read_repo_confined_string(
                        cr,
                        &root.join(rel_path),
                        crate::cloister::MAX_INPUT_BYTES,
                    )
                }) else {
                    continue;
                };
                for line in src_text.lines().take(260) {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("use crate::") {
                        let target_mod = rest
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .next()
                            .unwrap_or("");
                        if !target_mod.is_empty()
                            && target_mod != src_stem
                            && file_tops_3d.contains_key(target_mod)
                        {
                            intra_edges.insert((src_stem.to_string(), target_mod.to_string()));
                        }
                    } else if let Some(rest) = trimmed.strip_prefix("mod ") {
                        let target_mod = rest
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .next()
                            .unwrap_or("");
                        if !target_mod.is_empty()
                            && target_mod != src_stem
                            && file_tops_3d.contains_key(target_mod)
                        {
                            intra_edges.insert((src_stem.to_string(), target_mod.to_string()));
                        }
                    }
                }
            }
            let sel_stem = frame
                .selected_file
                .and_then(|fi| files.get(fi))
                .and_then(|(p, _)| Path::new(p).file_stem().and_then(|s| s.to_str()))
                .map(str::to_string);
            for (from_stem, to_stem) in intra_edges {
                let (Some(&p0), Some(&p1)) =
                    (file_tops_3d.get(&from_stem), file_tops_3d.get(&to_stem))
                else {
                    continue;
                };
                let is_sel_edge = sel_stem
                    .as_deref()
                    .is_some_and(|s| s == from_stem || s == to_stem);
                let span = (p0[0] - p1[0]).hypot(p0[2] - p1[2]);
                let mid = [
                    (p0[0] + p1[0]) * 0.5,
                    p0[1].max(p1[1]) + 28.0 + span * 0.12,
                    (p0[2] + p1[2]) * 0.5,
                ];
                let curve3d = holten_bundle_points(&[p0, mid, mid, p1], 0.55, 10);
                let mut pts2d = Vec::new();
                let mut dsum = 0.0;
                for p in curve3d {
                    if let Some(proj) = project_target(camera, p, frame.w, frame.h) {
                        pts2d.push([proj.x, proj.y]);
                        dsum += proj.depth;
                    }
                }
                if pts2d.len() >= 2 {
                    let centre = pts2d[pts2d.len() / 2];
                    items.push(SceneItem {
                        target: None,
                        depth: dsum / pts2d.len() as f32 - 22.0,
                        alpha: if sel_stem.is_some() && !is_sel_edge {
                            0.25
                        } else {
                            0.88
                        },
                        centre,
                        hit_radius: 0.0,
                        drawings: vec![Drawing::HexPath {
                            points: pts2d,
                            hex: if is_sel_edge { 0xf2a65a } else { 0xe8efe4 },
                            alpha: 0.92,
                            width: if is_sel_edge { 2.4 } else { 1.35 },
                            dash: None,
                        }],
                    });
                }
            }
        }
    }

    emit_vitrification_arches_and_rails(VitrificationOverlayCtx {
        atlas,
        commit,
        commit_idx,
        camera,
        frame,
        boundary,
        items: &mut items,
        positions: &positions,
        mod_by_id: &mod_by_id,
        id_to_dense: &id_to_dense,
        cell_by_uid: &cell_by_uid,
        dep_edges: &dep_edges,
        static_pairs: &static_pairs,
        blast_rep: blast_rep.as_ref(),
        last_touched: &last_touched,
        prism_tops_2d: &prism_tops_2d,
        unboxed_files,
    });

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    (Scene { items }, positions)
}
