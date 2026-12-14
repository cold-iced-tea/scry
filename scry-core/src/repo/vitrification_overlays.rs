use super::layout_atlas::{module_palette_hue, module_texton};
use super::{CommitFrame, ModuleSnapshot, RepoAtlas, RepoBlastReport, RepoFlyFrame};
use crate::boundary::{layout_rail_temporally_stable, BoundaryState, RailLabel, RailSide};
use crate::color::{edge_hex, keycap_patina_colors, PaletteHue};
use crate::graph_math::{fixed_length_particle, holten_bundle_points};
use crate::scene::{Drawing, Ink, SceneItem, Target};
use crate::space::{project_target, OrbitCamera, PLAIN_Y};
use crate::voronoi::VoronoiCell;
use std::collections::{HashMap, HashSet};

pub(super) struct UnboxedFile {
    pub(super) idx: usize,
    pub(super) name: String,
    pub(super) loc: i64,
    pub(super) anchor: [f32; 2],
    pub(super) plate_hex: u32,
    pub(super) accent_hex: u32,
    pub(super) fg_hex: u32,
}

pub(super) struct VitrificationOverlayCtx<'a> {
    pub(super) atlas: &'a RepoAtlas,
    pub(super) commit: &'a CommitFrame,
    pub(super) commit_idx: usize,
    pub(super) camera: &'a OrbitCamera,
    pub(super) frame: &'a RepoFlyFrame,
    pub(super) boundary: &'a mut BoundaryState,
    pub(super) items: &'a mut Vec<SceneItem>,
    pub(super) positions: &'a HashMap<usize, [f32; 3]>,
    pub(super) mod_by_id: &'a HashMap<usize, &'a ModuleSnapshot>,
    pub(super) id_to_dense: &'a HashMap<usize, usize>,
    pub(super) cell_by_uid: &'a HashMap<u64, &'a VoronoiCell>,
    pub(super) dep_edges: &'a [(usize, usize)],
    pub(super) static_pairs: &'a HashSet<(usize, usize)>,
    pub(super) blast_rep: Option<&'a RepoBlastReport>,
    pub(super) last_touched: &'a HashMap<usize, usize>,
    pub(super) prism_tops_2d: &'a HashMap<usize, [f32; 2]>,
    pub(super) unboxed_files: Vec<UnboxedFile>,
}

pub(super) fn emit_vitrification_arches_and_rails(ctx: VitrificationOverlayCtx<'_>) {
    let VitrificationOverlayCtx {
        atlas,
        commit,
        commit_idx,
        camera,
        frame,
        boundary,
        items,
        positions,
        mod_by_id,
        id_to_dense,
        cell_by_uid,
        dep_edges,
        static_pairs,
        blast_rep,
        last_touched,
        prism_tops_2d,
        unboxed_files,
    } = ctx;

    let patina_of = |id: usize| -> f32 {
        match last_touched.get(&id).copied() {
            Some(ci) => {
                let dt = commit_idx.saturating_sub(ci) as f32;
                (1.0 / (1.0 + 0.65 * (1.0 + dt).ln())).clamp(0.06, 1.0)
            }
            None => 0.05,
        }
    };
    let cell_for = |m: &ModuleSnapshot, dense: usize| -> Option<&VoronoiCell> {
        cell_by_uid
            .get(&crate::voronoi::path_uid(&m.name))
            .copied()
            .or_else(|| atlas.voronoi_cells.get(dense))
    };

    // Helper: when a crate is unboxed, terminate macro inter-crate arches cleanly on its
    // outer retaining wall rather than poking into the middle of its interior file seams!
    let unboxed_id = if !unboxed_files.is_empty() {
        frame.focused
    } else {
        None
    };
    let anchor_for = |mid: usize, peer: [f32; 3]| -> [f32; 3] {
        let base = positions[&mid];
        if unboxed_id != Some(mid) {
            return base;
        }
        let Some(cell) = mod_by_id
            .get(&mid)
            .and_then(|m| id_to_dense.get(&mid).and_then(|&d| cell_for(m, d)))
        else {
            return base;
        };
        let cx = cell.centroid[0] as f32;
        let cz = cell.centroid[1] as f32;
        let dx = peer[0] - cx;
        let dz = peer[2] - cz;
        let n = cell.polygon.len();
        let mut best_t = f32::INFINITY;
        for i in 0..n {
            let [x0, z0] = cell.polygon[i];
            let [x1, z1] = cell.polygon[(i + 1) % n];
            let ax = cx + (x0 as f32 - cx) * 0.94;
            let az = cz + (z0 as f32 - cz) * 0.94;
            let bx = cx + (x1 as f32 - cx) * 0.94;
            let bz = cz + (z1 as f32 - cz) * 0.94;
            let ex = bx - ax;
            let ez = bz - az;
            let denom = dx * ez - dz * ex;
            if denom.abs() < 1e-6 {
                continue;
            }
            let t = ((ax - cx) * ez - (az - cz) * ex) / denom;
            let s = ((ax - cx) * dz - (az - cz) * dx) / denom;
            if t > 0.0 && (0.0..=1.0).contains(&s) && t < best_t {
                best_t = t;
            }
        }
        if best_t.is_finite() {
            [cx + dx * best_t, PLAIN_Y + 22.0, cz + dz * best_t]
        } else {
            [cx, PLAIN_Y + 22.0, cz]
        }
    };

    // 4. Elevated 3D Holten B-Spline Dependency Arches over the Voronoi floor.
    let sky_hub = [0.0, PLAIN_Y + 460.0, 0.0];
    for &(u, v) in dep_edges {
        let (Some(&pa_raw), Some(&pb_raw)) = (positions.get(&u), positions.get(&v)) else {
            continue;
        };
        let pa = anchor_for(u, pb_raw);
        let pb = anchor_for(v, pa_raw);
        let (Some(&ma), Some(&mb)) = (mod_by_id.get(&u), mod_by_id.get(&v)) else {
            continue;
        };
        if ma.loc <= 0 || mb.loc <= 0 {
            continue;
        }
        let is_focused = frame.focused == Some(u) || frame.focused == Some(v);
        let active = ma.touched || mb.touched || is_focused;
        let beta = if is_focused { 0.28 } else { 0.80 };
        let span = (pa[0] - pb[0]).hypot(pa[2] - pb[2]);
        let lift = 140.0 + span * 0.14;
        let ctrl = [
            pa,
            [
                (pa[0] + sky_hub[0]) * 0.5,
                pa[1].max(pb[1]) + lift,
                (pa[2] + sky_hub[2]) * 0.5,
            ],
            [
                (pb[0] + sky_hub[0]) * 0.5,
                pa[1].max(pb[1]) + lift,
                (pb[2] + sky_hub[2]) * 0.5,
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
                0.98
            } else {
                0.08
            }
        } else if frame.scan.is_some() {
            if active {
                0.92
            } else {
                0.06
            }
        } else if is_focused {
            0.95
        } else if active {
            0.78
        } else {
            0.22
        };
        let width = if blast_hit {
            2.6
        } else if is_focused {
            2.3
        } else if active {
            1.6
        } else {
            0.95
        };
        let mut drawings = vec![Drawing::HexPath {
            points: pts2d.clone(),
            hex,
            alpha: 0.90,
            width,
            dash: None,
        }];
        if !frame.reduced_motion && !frame.camera_moving && active {
            let phase = (frame.t * 0.34 + (u as f32) * 0.19).rem_euclid(1.0);
            if let Some([p0, p1]) = fixed_length_particle(&pts2d, phase, 14.0) {
                drawings.push(Drawing::HexPath {
                    points: vec![p0, p1],
                    hex: 0xf4f7ec,
                    alpha: 0.95,
                    width: width + 1.3,
                    dash: None,
                });
            }
        }
        let centre = pts2d[pts2d.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / pts2d.len() as f32 - 30.0,
            alpha,
            centre,
            hit_radius: 0.0,
            drawings,
        });
    }

    // 5. Co-Change vs. Static-Import "Ghost Arches" (hidden evolutionary coupling!).
    for c in &commit.couplings {
        let key = (c.a.min(c.b), c.a.max(c.b));
        if static_pairs.contains(&key) {
            continue; // Already explained by a real static import!
        }
        let (Some(&pa_raw), Some(&pb_raw)) = (positions.get(&c.a), positions.get(&c.b)) else {
            continue;
        };
        let pa = anchor_for(c.a, pb_raw);
        let pb = anchor_for(c.b, pa_raw);
        if mod_by_id.get(&c.a).is_none_or(|m| m.loc <= 0)
            || mod_by_id.get(&c.b).is_none_or(|m| m.loc <= 0)
        {
            continue;
        }
        let is_focused = frame.focused == Some(c.a) || frame.focused == Some(c.b);
        let span = (pa[0] - pb[0]).hypot(pa[2] - pb[2]);
        let arch_y = pa[1].max(pb[1]) + 220.0 + span * 0.18;
        let mid = [(pa[0] + pb[0]) * 0.5, arch_y, (pa[2] + pb[2]) * 0.5];
        let ctrl = [pa, mid, mid, pb];
        let curve3d = holten_bundle_points(&ctrl, 0.72, 12);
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
        let pulse = if frame.reduced_motion {
            0.75
        } else {
            0.55 + 0.35 * (frame.t * 2.2 + c.a as f32).sin().abs()
        };
        let ghost_blast = blast_rep.as_ref().is_some_and(|br| {
            (c.a == br.source_id && br.cochange_ghosts.contains(&c.b))
                || (c.b == br.source_id && br.cochange_ghosts.contains(&c.a))
        });
        let alpha = if blast_rep.is_some() {
            if ghost_blast {
                0.98
            } else {
                0.06
            }
        } else if is_focused {
            0.95
        } else if frame.scan.is_some() {
            0.85 * pulse
        } else {
            0.52 * pulse
        };
        let centre = pts2d[pts2d.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / pts2d.len() as f32 - 45.0,
            alpha,
            centre,
            hit_radius: 0.0,
            drawings: vec![Drawing::HexPath {
                points: pts2d,
                hex: if ghost_blast {
                    0xe56be8
                } else {
                    edge_hex(PaletteHue::Core)
                },
                alpha: 1.0,
                width: if ghost_blast {
                    2.6
                } else if is_focused {
                    2.0
                } else {
                    1.3
                },
                dash: Some([6.0, 5.0]),
            }],
        });
    }

    // 6. Temporally Stable Left & Right Boundary Labeling Rails:
    //    - When a crate is unboxed (Focus-Fly), dedicate the rails to its interior `.rs` files!
    //    - Otherwise, display workspace crates cleanly.
    let mut left_rail: Vec<RailLabel> = Vec::new();
    let mut right_rail: Vec<RailLabel> = Vec::new();
    let rail_w = 186.0_f32;
    let margin = 14.0_f32;
    let left_edge_x = margin + rail_w;
    let right_edge_x = (frame.w - margin - rail_w).max(left_edge_x + 40.0);
    let max_per_rail = (((frame.h - 110.0) / 28.0).floor() as usize).clamp(4, 15);

    if !unboxed_files.is_empty() {
        for uf in unboxed_files {
            let key = 10_000_u64 + uf.idx as u64;
            let side = boundary.assign_side(key, uf.anchor[0], frame.w);
            let bucket = match side {
                RailSide::Left => &mut left_rail,
                RailSide::Right => &mut right_rail,
            };
            if bucket.len() >= max_per_rail {
                continue;
            }
            let loc_tag = if uf.loc >= 1000 {
                format!("{:.1}k", uf.loc as f32 / 1000.0)
            } else {
                format!("{}", uf.loc)
            };
            let text = format!("{} · {loc_tag}", uf.name);
            let prev_y = boundary.prev_y.get(&key).copied().unwrap_or(uf.anchor[1]);
            let prev_rank = boundary.prev_rank.get(&key).copied().unwrap_or(uf.idx);
            bucket.push(RailLabel {
                id: key,
                text,
                accent_hex: uf.accent_hex,
                fg_hex: uf.fg_hex,
                plate_hex: uf.plate_hex,
                anchor_px: uf.anchor,
                y_center: prev_y,
                prev_y,
                prev_rank,
                worth: uf.loc as f32,
            });
        }
    } else {
        let mut ranked: Vec<(usize, f32)> = commit
            .modules
            .iter()
            .filter_map(|m| {
                let _ = prism_tops_2d.get(&m.id)?;
                let patina = patina_of(m.id);
                let is_focused = frame.focused == Some(m.id);
                let mut worth = (m.loc.max(1) as f32).ln() * 14.0 + patina * 140.0;
                if m.touched {
                    worth += 420.0;
                }
                if is_focused {
                    worth += 1000.0;
                }
                if m.loc <= 0 {
                    worth = if m.touched { 280.0 } else { 45.0 };
                }
                if boundary.prev_rank.contains_key(&(m.id as u64)) {
                    worth *= 1.15;
                }
                Some((m.id, worth))
            })
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));

        for (mid, worth) in ranked {
            let Some(&m) = mod_by_id.get(&mid) else {
                continue;
            };
            let anchor = prism_tops_2d[&mid];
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
    }

    let y_min = 36.0;
    let y_max = (frame.h - 24.0).max(y_min + 60.0);
    layout_rail_temporally_stable(&mut left_rail, left_edge_x, y_min, y_max, 26.0);
    layout_rail_temporally_stable(&mut right_rail, right_edge_x, y_min, y_max, 26.0);
    boundary.record_rail(&left_rail);
    boundary.record_rail(&right_rail);

    // Emit Boundary Rail badges & guaranteed-non-crossing leader lines in foreground (`depth = -1000`).
    let mut emit_rail = |labels: &[RailLabel], is_left: bool| {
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
                hit_radius: rail_w * 0.45,
                drawings: vec![
                    Drawing::HexPath {
                        points: vec![lbl.anchor_px, [rail_x, lbl.y_center]],
                        hex: lbl.accent_hex,
                        alpha: if is_focused { 0.95 } else { 0.52 },
                        width: if is_focused { 1.6 } else { 0.95 },
                        dash: None,
                    },
                    Drawing::Dot {
                        at: lbl.anchor_px,
                        radius: if is_focused { 3.5 } else { 2.2 },
                        ink: Ink::Ink,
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
    };
    emit_rail(&left_rail, true);
    emit_rail(&right_rail, false);
}
