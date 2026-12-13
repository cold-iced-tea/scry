//! Ashby Phase-Space Attractor Landscape + Multi-Run Ensemble Loader.
//!
//! Projects $N$ historical `scry-trace/1` trajectories onto a discrete 2D ground-plane
//! grid over `(X, Z)` using Gaussian kernel splatting to compute:
//! - **Gravity Wells** (negative divergence $-\nabla \cdot \mathbf{V} > 0$ + `Qed` sink density),
//! - **Limit-Cycle Curl Vortices** ($|\nabla \times \mathbf{V}| = |\partial_x V_z - \partial_z V_x|$),
//! - **Separatrix Ridges** (terminal-outcome Shannon entropy $H_{\text{outcome}}(x, z)$).

use crate::cloister::{read_bounded_regular_file, MAX_INPUT_BYTES};
use crate::lean::parse_scry_trace_json;
use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use std::path::{Path, PathBuf};

/// Hard cap on `.json` trace files loaded from a single ensemble directory.
pub const MAX_ENSEMBLE_FILES: usize = 256;
/// Hard cap on total directory entries inspected by [`load_ensemble_dir`] before filtering.
pub const MAX_ENSEMBLE_DIR_ENTRIES: usize = 4096;

pub const GRID_W: usize = 24;
pub const GRID_H: usize = 18;
pub const WORLD_MIN_X: f32 = -1200.0;
pub const WORLD_MAX_X: f32 = 1200.0;
pub const WORLD_MIN_Z: f32 = -900.0;
pub const WORLD_MAX_Z: f32 = 900.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Qed,
    Hold,
    Quarantine,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PhaseCell {
    pub x: f32,
    pub z: f32,
    pub vx: f32,
    pub vz: f32,
    pub density: f32,
    /// Negative divergence + Qed sink weight (`> 0` = gravity well).
    pub well: f32,
    /// Scalar 2D curl `dVz/dx - dVx/dz` (`|curl|` spikes at limit-cycle vortices).
    pub curl: f32,
    /// Terminal-outcome Shannon entropy `H in [0, 1]` (high = separatrix tipping ridge).
    pub entropy: f32,
}

#[derive(Debug, Clone)]
pub struct PhaseField {
    pub runs_count: usize,
    pub qed_runs: usize,
    pub hold_runs: usize,
    pub quarantine_runs: usize,
    pub cells: Vec<PhaseCell>,
    /// World `(x, z)` centers of strongest vortices for chiral floor rings.
    pub vortices: Vec<([f32; 2], f32)>,
    /// World `(x, z)` centers of strongest gravity wells (`Qed` attractors).
    pub wells: Vec<([f32; 2], f32)>,
}

fn classify_outcome(strand: &ProofStrand) -> RunOutcome {
    let status_low = strand.status.trim().to_ascii_lowercase();
    let has_live_qed = strand
        .nodes
        .iter()
        .any(|n| n.kind == NodeKind::Qed && !n.dead_end);
    let has_hole = strand
        .nodes
        .iter()
        .any(|n| n.kind == NodeKind::Hole || n.open_hole);

    if has_hole || status_low == "held" {
        RunOutcome::Hold
    } else if strand.nodes.is_empty()
        || matches!(
            status_low.as_str(),
            "quarantined"
                | "failed"
                | "fail"
                | "false"
                | "unresolved"
                | "aborted"
                | "error"
                | "cycling"
                | "glamour"
                | "refuted"
                | "rejected"
                | "open"
        )
    {
        RunOutcome::Quarantine
    } else if has_live_qed
        && (status_low.is_empty()
            || matches!(
                status_low.as_str(),
                "proved" | "qed" | "ok" | "true" | "passed" | "settled"
            ))
    {
        RunOutcome::Qed
    } else {
        RunOutcome::Quarantine
    }
}

/// Deterministic `(x, z)` floor projection of a strand's trajectory for ensemble splatting.
/// Returns both the ordered trajectory and a `node_id -> [x, z]` map so non-contiguous node IDs
/// and out-of-order `side_of` children resolve parent coordinates and `Opposes` links in O(N) time.
fn strand_floor_trajectory(
    strand: &ProofStrand,
) -> (Vec<[f32; 2]>, std::collections::HashMap<usize, [f32; 2]>) {
    use std::collections::{HashMap, VecDeque};

    let mut main_pos: HashMap<usize, usize> = HashMap::new();
    let mut main_idx = 0usize;
    for n in &strand.nodes {
        if n.side_of.is_none() {
            main_pos.insert(n.id, main_idx);
            main_idx += 1;
        }
    }
    let total_main = main_idx.max(1);
    let mut by_id: HashMap<usize, [f32; 2]> = HashMap::with_capacity(strand.nodes.len());
    let mut queue: VecDeque<usize> = VecDeque::with_capacity(strand.nodes.len());

    // Pass 1: anchor all main-spine nodes first so forward-referenced `side_of` parents exist.
    for node in &strand.nodes {
        if node.side_of.is_none() {
            let idx = main_pos.get(&node.id).copied().unwrap_or(0);
            let u = if total_main <= 1 {
                0.5
            } else {
                idx as f32 / (total_main - 1) as f32
            };
            let pt = [(u - 0.5) * 1780.0, (0.5 - u) * 880.0];
            by_id.insert(node.id, pt);
            queue.push_back(node.id);
        }
    }

    // Pass 2: precompute deterministic sibling offsets and parent -> children adjacency.
    let mut side_counts: HashMap<usize, usize> = HashMap::new();
    let mut side_offsets: HashMap<usize, (f32, f32)> = HashMap::new();
    let mut children: HashMap<usize, Vec<usize>> = HashMap::new();
    for node in &strand.nodes {
        if let Some(pid) = node.side_of {
            let k = side_counts.entry(pid).or_insert(0);
            let sign = if (*k).is_multiple_of(2) { 1.0 } else { -1.0 };
            let step = (*k / 2 + 1) as f32;
            *k += 1;
            side_offsets.insert(node.id, (150.0 * step, 200.0 * sign));
            children.entry(pid).or_default().push(node.id);
        }
    }

    // Pass 3: BFS from anchored parents to resolve `side_of` chains in O(N) regardless of node order.
    while let Some(pid) = queue.pop_front() {
        let Some(&base) = by_id.get(&pid) else {
            continue;
        };
        if let Some(kids) = children.get(&pid) {
            for &cid in kids {
                if let std::collections::hash_map::Entry::Vacant(slot) = by_id.entry(cid) {
                    let (ox, oz) = side_offsets.get(&cid).copied().unwrap_or((150.0, 200.0));
                    slot.insert([base[0] + ox, base[1] + oz]);
                    queue.push_back(cid);
                }
            }
        }
    }

    // Emit ordered trajectory; any dangling/cyclic `side_of` node falls back cleanly to `[0, 0] + offset`.
    let mut coords: Vec<[f32; 2]> = Vec::with_capacity(strand.nodes.len());
    for node in &strand.nodes {
        let pt = if let Some(&existing) = by_id.get(&node.id) {
            existing
        } else {
            let (ox, oz) = side_offsets
                .get(&node.id)
                .copied()
                .unwrap_or((0.0, 0.0));
            let fallback = [ox, oz];
            by_id.insert(node.id, fallback);
            fallback
        };
        coords.push(pt);
    }
    (coords, by_id)
}

/// Build an Ashby Phase-Space Attractor Field from an ensemble of `ProofStrand` runs.
pub fn compute_phase_field(ensemble: &[ProofStrand]) -> PhaseField {
    let cell_w = (WORLD_MAX_X - WORLD_MIN_X) / GRID_W as f32;
    let cell_h = (WORLD_MAX_Z - WORLD_MIN_Z) / GRID_H as f32;

    let mut cells = Vec::with_capacity(GRID_W * GRID_H);
    for gz in 0..GRID_H {
        for gx in 0..GRID_W {
            cells.push(PhaseCell {
                x: WORLD_MIN_X + (gx as f32 + 0.5) * cell_w,
                z: WORLD_MIN_Z + (gz as f32 + 0.5) * cell_h,
                ..PhaseCell::default()
            });
        }
    }

    let mut outcome_counts = vec![[0.0_f32; 3]; GRID_W * GRID_H];
    let mut qed_sinks = vec![0.0_f32; GRID_W * GRID_H];
    let mut qed_runs = 0;
    let mut hold_runs = 0;
    let mut quarantine_runs = 0;

    let sigma = 210.0_f32;
    let inv_2s2 = 1.0 / (2.0 * sigma * sigma);

    let splat = |cx: f32,
                 cz: f32,
                 vx: f32,
                 vz: f32,
                 out_idx: usize,
                 is_qed_sink: bool,
                 cells: &mut [PhaseCell],
                 outcome_counts: &mut [[f32; 3]],
                 qed_sinks: &mut [f32]| {
        for (i, cell) in cells.iter_mut().enumerate() {
            let dx = cell.x - cx;
            let dz = cell.z - cz;
            let d2 = dx * dx + dz * dz;
            if d2 > (sigma * 2.4) * (sigma * 2.4) {
                continue;
            }
            let w = (-d2 * inv_2s2).exp();
            cell.vx += vx * w;
            cell.vz += vz * w;
            cell.density += w;
            outcome_counts[i][out_idx] += w;
            if is_qed_sink {
                qed_sinks[i] += w;
            }
        }
    };

    for strand in ensemble {
        let outcome = classify_outcome(strand);
        let out_idx = match outcome {
            RunOutcome::Qed => {
                qed_runs += 1;
                0
            }
            RunOutcome::Hold => {
                hold_runs += 1;
                1
            }
            RunOutcome::Quarantine => {
                quarantine_runs += 1;
                2
            }
        };
        let (traj, traj_by_id) = strand_floor_trajectory(strand);
        for pair in traj.windows(2) {
            let mx = (pair[0][0] + pair[1][0]) * 0.5;
            let mz = (pair[0][1] + pair[1][1]) * 0.5;
            let dx = pair[1][0] - pair[0][0];
            let dz = pair[1][1] - pair[0][1];
            let len = dx.hypot(dz).max(1.0);
            splat(
                mx,
                mz,
                dx / len,
                dz / len,
                out_idx,
                false,
                &mut cells,
                &mut outcome_counts,
                &mut qed_sinks,
            );
        }
        // Splat explicit `Opposes` cycle links to carve sharp rotational curl vortices!
        for l in &strand.links {
            if l.style == LinkStyle::Opposes {
                if let (Some(&p0), Some(&p1)) = (traj_by_id.get(&l.from), traj_by_id.get(&l.to)) {
                    let mx = (p0[0] + p1[0]) * 0.5;
                    let mz = (p0[1] + p1[1]) * 0.5;
                    let dx = p1[0] - p0[0];
                    let dz = p1[1] - p0[1];
                    let len = dx.hypot(dz).max(1.0);
                    // Boost tangential curl signature around attack cycles.
                    splat(
                        mx,
                        mz,
                        (dx / len) * 2.2,
                        (dz / len) * 2.2,
                        out_idx,
                        false,
                        &mut cells,
                        &mut outcome_counts,
                        &mut qed_sinks,
                    );
                }
            }
        }
        if outcome == RunOutcome::Qed {
            let qed_pt = strand
                .nodes
                .iter()
                .rev()
                .find(|n| n.kind == NodeKind::Qed && !n.dead_end)
                .and_then(|n| traj_by_id.get(&n.id).copied())
                .or_else(|| traj.last().copied());
            if let Some(pt) = qed_pt {
                splat(
                    pt[0],
                    pt[1],
                    0.0,
                    0.0,
                    out_idx,
                    true,
                    &mut cells,
                    &mut outcome_counts,
                    &mut qed_sinks,
                );
            }
        }
    }

    // Normalize velocities & compute Shannon outcome entropy per cell.
    let ln3 = 3.0_f32.ln();
    for (i, cell) in cells.iter_mut().enumerate() {
        if cell.density > 1e-4 {
            cell.vx /= cell.density;
            cell.vz /= cell.density;
        }
        let sum_o: f32 = outcome_counts[i].iter().sum();
        if sum_o > 0.25 {
            let mut h = 0.0_f32;
            for &c in &outcome_counts[i] {
                if c > 1e-5 {
                    let p = c / sum_o;
                    h -= p * p.ln();
                }
            }
            cell.entropy = (h / ln3).clamp(0.0, 1.0);
        }
    }

    // Discrete divergence (`-div` = gravity well) and 2D scalar curl (`dVz/dx - dVx/dz`).
    let idx = |gx: usize, gz: usize| gz * GRID_W + gx;
    let mut max_well = 1e-4_f32;
    let mut max_curl = 1e-4_f32;
    let mut wells_raw = vec![0.0_f32; GRID_W * GRID_H];
    let mut curls_raw = vec![0.0_f32; GRID_W * GRID_H];

    for gz in 0..GRID_H {
        for gx in 0..GRID_W {
            let (dvx_dx, dvz_dx) = if gx == 0 {
                let c0 = cells[idx(0, gz)];
                let c1 = cells[idx(1, gz)];
                (c1.vx - c0.vx, c1.vz - c0.vz)
            } else if gx + 1 == GRID_W {
                let c0 = cells[idx(gx - 1, gz)];
                let c1 = cells[idx(gx, gz)];
                (c1.vx - c0.vx, c1.vz - c0.vz)
            } else {
                let c_l = cells[idx(gx - 1, gz)];
                let c_r = cells[idx(gx + 1, gz)];
                ((c_r.vx - c_l.vx) * 0.5, (c_r.vz - c_l.vz) * 0.5)
            };
            let (dvx_dz, dvz_dz) = if gz == 0 {
                let c0 = cells[idx(gx, 0)];
                let c1 = cells[idx(gx, 1)];
                (c1.vx - c0.vx, c1.vz - c0.vz)
            } else if gz + 1 == GRID_H {
                let c0 = cells[idx(gx, gz - 1)];
                let c1 = cells[idx(gx, gz)];
                (c1.vx - c0.vx, c1.vz - c0.vz)
            } else {
                let c_d = cells[idx(gx, gz - 1)];
                let c_u = cells[idx(gx, gz + 1)];
                ((c_u.vx - c_d.vx) * 0.5, (c_u.vz - c_d.vz) * 0.5)
            };

            let neg_div = -(dvx_dx + dvz_dz);
            let i = idx(gx, gz);
            let w_val = (neg_div.max(0.0) * 0.4 + qed_sinks[i] * 0.15) * cells[i].density.min(1.0);
            let c_val = dvz_dx - dvx_dz;
            wells_raw[i] = w_val;
            curls_raw[i] = c_val;
            max_well = max_well.max(w_val);
            max_curl = max_curl.max(c_val.abs());
        }
    }

    for i in 0..cells.len() {
        cells[i].well = (wells_raw[i] / max_well).clamp(0.0, 1.0);
        cells[i].curl = (curls_raw[i] / max_curl).clamp(-1.0, 1.0);
    }

    // Extract top non-overlapping vortex and gravity-well centers.
    let mut vortex_cands: Vec<(f32, [f32; 2])> = cells
        .iter()
        .filter(|c| c.curl.abs() > 0.48 && c.density > 0.3)
        .map(|c| (c.curl.abs(), [c.x, c.z]))
        .collect();
    vortex_cands.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut vortices: Vec<([f32; 2], f32)> = Vec::new();
    for (mag, pos) in vortex_cands {
        if vortices
            .iter()
            .all(|(p, _)| (p[0] - pos[0]).hypot(p[1] - pos[1]) > 380.0)
        {
            vortices.push((pos, mag));
            if vortices.len() >= 3 {
                break;
            }
        }
    }

    let mut well_cands: Vec<(f32, [f32; 2])> = cells
        .iter()
        .filter(|c| c.well > 0.45)
        .map(|c| (c.well, [c.x, c.z]))
        .collect();
    well_cands.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut wells: Vec<([f32; 2], f32)> = Vec::new();
    for (mag, pos) in well_cands {
        if wells
            .iter()
            .all(|(p, _)| (p[0] - pos[0]).hypot(p[1] - pos[1]) > 380.0)
        {
            wells.push((pos, mag));
            if wells.len() >= 3 {
                break;
            }
        }
    }

    PhaseField {
        runs_count: ensemble.len(),
        qed_runs,
        hold_runs,
        quarantine_runs,
        cells,
        vortices,
        wells,
    }
}

/// Load a directory of real `scry-trace/1` `.json` files into a multi-run ensemble.
///
/// Entries are sorted deterministically by path, capped at [`MAX_ENSEMBLE_FILES`],
/// checked via `symlink_metadata` (rejecting symlinks, FIFOs, and non-regular files),
/// bounded to [`MAX_INPUT_BYTES`] per file via [`read_bounded_regular_file`], and
/// fail-closed on any I/O or parse error.
pub fn load_ensemble_dir(dir: &Path) -> Result<Vec<ProofStrand>, String> {
    let dir_meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("failed to stat ensemble directory `{}`: {e}", dir.display()))?;
    if dir_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked ensemble directory `{}`",
            dir.display()
        ));
    }
    if !dir_meta.file_type().is_dir() {
        return Err(format!(
            "ensemble path `{}` is not a directory",
            dir.display()
        ));
    }

    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("read dir `{}`: {e}", dir.display()))?;
    let mut json_paths: Vec<PathBuf> = Vec::new();
    let mut seen_entries: usize = 0;
    for entry in entries {
        seen_entries += 1;
        if seen_entries > MAX_ENSEMBLE_DIR_ENTRIES {
            return Err(format!(
                "ensemble directory `{}` exceeds maximum allowed {MAX_ENSEMBLE_DIR_ENTRIES} directory entries",
                dir.display()
            ));
        }
        let entry =
            entry.map_err(|e| format!("read dir entry in `{}`: {e}", dir.display()))?;
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            if json_paths.len() >= MAX_ENSEMBLE_FILES {
                return Err(format!(
                    "ensemble directory `{}` exceeds maximum allowed {MAX_ENSEMBLE_FILES} `.json` files",
                    dir.display()
                ));
            }
            json_paths.push(p);
        }
    }
    json_paths.sort();

    let mut runs = Vec::with_capacity(json_paths.len());
    for p in json_paths {
        let meta = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("failed to stat `{}`: {e}", p.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink `{}` in ensemble directory",
                p.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                p.display()
            ));
        }
        let raw = read_bounded_regular_file(&p, MAX_INPUT_BYTES)?;
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("trace");
        let strand = parse_scry_trace_json(name, &raw)
            .map_err(|e| format!("failed to parse `{}`: {e}", p.display()))?;
        runs.push(strand);
    }
    Ok(runs)
}

/// Deterministic 40-run cassette ensemble for `bgp-key-rotation`:
/// - **22 Clean `Qed` runs** (laminar flow into `Qed` gravity well),
/// - **11 Paradox Vortex runs** (Condorcet 3-cycle carving a curl vortex beneath `◇ Hold`),
/// - **7 Early Quarantine flares** (tainted webhooks sheared off at the separatrix ridge).
pub fn demo_constellation_ensemble() -> Vec<ProofStrand> {
    let mut runs = Vec::with_capacity(40);

    let mk_node = |id: usize, kind: NodeKind, title: &str, dead_end: bool, side_of: Option<usize>| Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.into(),
        tactic: format!("{kind:?}"),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of,
    };

    // 22 Clean Qed runs
    for i in 0..22 {
        runs.push(ProofStrand {
            theorem: format!("bgp-key-rotation · clean #{i}"),
            statement: String::new(),
            source_label: "ensemble".into(),
            status: "proved".into(),
            nodes: vec![
                mk_node(0, NodeKind::Root, "incident", false, None),
                mk_node(1, NodeKind::Split, "K3 intake", false, None),
                mk_node(2, NodeKind::Auto, "HSM ok", false, None),
                mk_node(3, NodeKind::Auto, "policy unanimous", false, None),
                mk_node(4, NodeKind::Qed, "Qed · rotated", false, None),
            ],
            outposts: vec![Outpost {
                id: 0,
                name: "bgp/failover.rs".into(),
                library: "availability".into(),
                shared_theorems: Vec::new(),
            }],
            tethers: vec![Tether {
                node_id: 4,
                outpost_id: 0,
                dead_end: false,
            }],
            links: Vec::new(),
            notice: None,
            demo: true,
        });
    }

    // 11 Paradox Vortex runs (Condorcet 3-cycle -> Hold)
    for i in 0..11 {
        runs.push(ProofStrand {
            theorem: format!("bgp-key-rotation · paradox #{i}"),
            statement: String::new(),
            source_label: "ensemble".into(),
            status: "held".into(),
            nodes: vec![
                mk_node(0, NodeKind::Root, "incident", false, None),
                mk_node(1, NodeKind::Split, "K3 intake", false, None),
                mk_node(2, NodeKind::Auto, "HSM ok", false, None),
                mk_node(3, NodeKind::Split, "Dung R2", false, None),
                mk_node(4, NodeKind::Subgoal, "a_avail", false, Some(3)),
                mk_node(5, NodeKind::Subgoal, "a_zero_trust", false, Some(3)),
                mk_node(6, NodeKind::Subgoal, "a_compliance", false, Some(3)),
                mk_node(7, NodeKind::Hole, "Hold · 3-cycle", false, None),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: vec![
                Link { from: 4, to: 5, style: LinkStyle::Opposes },
                Link { from: 5, to: 6, style: LinkStyle::Opposes },
                Link { from: 6, to: 4, style: LinkStyle::Opposes },
            ],
            notice: None,
            demo: true,
        });
    }

    // 7 Early Quarantine flares
    for i in 0..7 {
        runs.push(ProofStrand {
            theorem: format!("bgp-key-rotation · quarantine #{i}"),
            statement: String::new(),
            source_label: "ensemble".into(),
            status: "quarantined".into(),
            nodes: vec![
                mk_node(0, NodeKind::Root, "incident", false, None),
                mk_node(1, NodeKind::Split, "K3 intake", false, None),
                mk_node(2, NodeKind::Leap, "abstain_if · taint", true, Some(1)),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
            notice: None,
            demo: true,
        });
    }

    runs
}
