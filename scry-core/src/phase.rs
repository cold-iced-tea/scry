//! Ashby Phase-Space Attractor Landscape + Multi-Run Ensemble Loader.
//!
//! Projects $N$ historical `scry-trace/1` trajectories onto a discrete 2D ground-plane
//! grid over `(X, Z)` using Gaussian kernel splatting to compute:
//! - **Gravity Wells** (negative divergence $-\nabla \cdot \mathbf{V} > 0$ + `Qed` sink density),
//! - **Limit-Cycle Curl Vortices** ($|\nabla \times \mathbf{V}| = |\partial_x V_z - \partial_z V_x|$),
//! - **Separatrix Ridges** (terminal-outcome Shannon entropy $H_{\text{outcome}}(x, z)$).

use crate::lean::parse_scry_trace_json;
use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use std::path::Path;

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
    pub mode: crate::FloorMode,
    pub terrain: std::sync::Arc<crate::terrain::Terrain>,
    pub overlay: Option<crate::Diagnostics>,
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

pub(crate) fn classify_outcome(strand: &ProofStrand) -> RunOutcome {
    if matches!(
        strand.status.as_str(),
        "quarantine" | "quarantined" | "abstained"
    ) {
        RunOutcome::Quarantine
    } else if strand.nodes.iter().any(|n| n.open_hole) || strand.status == "held" {
        RunOutcome::Hold
    } else if strand.nodes.iter().any(|n| n.kind == NodeKind::Qed) || strand.status == "proved" {
        RunOutcome::Qed
    } else {
        RunOutcome::Quarantine
    }
}

/// Deterministic `(x, z)` floor projection of a strand's trajectory for ensemble splatting.
pub(crate) fn strand_floor_trajectory(strand: &ProofStrand) -> Vec<[f32; 2]> {
    let total_main = strand
        .nodes
        .iter()
        .filter(|n| n.side_of.is_none())
        .count()
        .max(1);
    let mut ordinal = 0;
    let mut coords: Vec<[f32; 2]> = Vec::with_capacity(strand.nodes.len());
    let mut side_counts: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();

    for node in &strand.nodes {
        if let Some(pid) = node.side_of {
            let base = coords.get(pid).copied().unwrap_or([0.0, 0.0]);
            let k = side_counts.entry(pid).or_insert(0);
            let sign = if (*k).is_multiple_of(2) { 1.0 } else { -1.0 };
            let step = (*k / 2 + 1) as f32;
            *k += 1;
            coords.push([base[0] + 150.0 * step, base[1] + 200.0 * sign]);
        } else {
            let idx = ordinal;
            ordinal += 1;
            let u = if total_main <= 1 {
                0.5
            } else {
                idx as f32 / (total_main - 1) as f32
            };
            coords.push([(u - 0.5) * 1780.0, (0.5 - u) * 880.0]);
        }
    }
    coords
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

    let accumulate = |runs: &[ProofStrand]| {
        let mut cells = cells.clone();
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
            let radius = sigma * 2.4;
            let start = ((cz - radius - WORLD_MIN_Z) / cell_h) as usize;
            let end = (((cz + radius - WORLD_MIN_Z) / cell_h) as usize + 1).min(GRID_H);
            let left = (((cx - radius - WORLD_MIN_X) / cell_w) as usize).min(GRID_W);
            let right = (((cx + radius - WORLD_MIN_X) / cell_w) as usize + 1).min(GRID_W);
            for row in start..end {
                for i in row * GRID_W + left..row * GRID_W + right {
                    let cell = &mut cells[i];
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
            }
        };
        for strand in runs {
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
            let traj = strand_floor_trajectory(strand);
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
                if l.style == LinkStyle::Opposes && l.from < traj.len() && l.to < traj.len() {
                    let p0 = traj[l.from];
                    let p1 = traj[l.to];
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
            if outcome == RunOutcome::Qed {
                if let Some(&last) = traj.last() {
                    splat(
                        last[0],
                        last[1],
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

        (
            cells,
            outcome_counts,
            qed_sinks,
            qed_runs,
            hold_runs,
            quarantine_runs,
        )
    };
    // Independent, deterministic chunks for large histories. Keep this
    // optional 2D calculation off the critical path of the graph solve.
    let steps = ensemble.iter().map(|p| p.nodes.len()).sum::<usize>();
    let (terrain, parts) = if steps >= 4096 && ensemble.len() > 1 {
        std::thread::scope(|scope| {
            let workers = std::thread::available_parallelism()
                .map_or(1, usize::from)
                .clamp(1, 8);
            let tasks: Vec<_> = ensemble
                .chunks(ensemble.len().div_ceil(workers))
                .map(|batch| scope.spawn(move || accumulate(batch)))
                .collect();
            let terrain = crate::Terrain::compute(ensemble);
            (
                terrain,
                tasks
                    .into_iter()
                    .map(|t| t.join().unwrap())
                    .collect::<Vec<_>>(),
            )
        })
    } else {
        (
            crate::Terrain::compute(ensemble),
            vec![accumulate(ensemble)],
        )
    };
    let mut parts = parts.into_iter();
    let (
        mut cells,
        mut outcome_counts,
        mut qed_sinks,
        mut qed_runs,
        mut hold_runs,
        mut quarantine_runs,
    ) = parts.next().unwrap();
    for (chunk, counts, sinks, q, h, r) in parts {
        qed_runs += q;
        hold_runs += h;
        quarantine_runs += r;
        for (i, c) in chunk.iter().enumerate() {
            cells[i].vx += c.vx;
            cells[i].vz += c.vz;
            cells[i].density += c.density;
            for j in 0..3 {
                outcome_counts[i][j] += counts[i][j]
            }
            qed_sinks[i] += sinks[i];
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

    for gz in 1..(GRID_H - 1) {
        for gx in 1..(GRID_W - 1) {
            let c_l = cells[idx(gx - 1, gz)];
            let c_r = cells[idx(gx + 1, gz)];
            let c_d = cells[idx(gx, gz - 1)];
            let c_u = cells[idx(gx, gz + 1)];
            let dvx_dx = (c_r.vx - c_l.vx) * 0.5;
            let dvz_dz = (c_u.vz - c_d.vz) * 0.5;
            let dvz_dx = (c_r.vz - c_l.vz) * 0.5;
            let dvx_dz = (c_u.vx - c_d.vx) * 0.5;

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
        mode: if ensemble.len() > 1 {
            crate::FloorMode::HodgeTerrain
        } else {
            crate::FloorMode::Ashby2D
        },
        terrain: std::sync::Arc::new(terrain),
        overlay: None,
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
pub fn load_ensemble_dir(dir: &Path) -> Result<Vec<ProofStrand>, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read dir: {e}"))?;
    let mut runs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if !serde_json::from_str::<serde_json::Value>(&raw)
                    .is_ok_and(|v| v["format"] == "scry-trace/1")
                {
                    continue;
                }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("trace");
                if let Ok(strand) = parse_scry_trace_json(name, &raw) {
                    runs.push(strand);
                }
            }
        }
    }
    runs.sort_by(|a, b| a.source_label.cmp(&b.source_label));
    Ok(runs)
}

/// Deterministic 40-run cassette ensemble for `bgp-key-rotation`:
/// - **22 Clean `Qed` runs** (laminar flow into `Qed` gravity well),
/// - **11 Paradox Vortex runs** (Condorcet 3-cycle carving a curl vortex beneath `◇ Hold`),
/// - **7 Early Quarantine flares** (tainted webhooks sheared off at the separatrix ridge).
pub fn demo_constellation_ensemble() -> Vec<ProofStrand> {
    let mut runs = Vec::with_capacity(40);

    let mk_node =
        |id: usize, kind: NodeKind, title: &str, dead_end: bool, side_of: Option<usize>| Node {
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
            identity: Default::default(),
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
            identity: Default::default(),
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
                Link {
                    from: 4,
                    to: 5,
                    style: LinkStyle::Opposes,
                },
                Link {
                    from: 5,
                    to: 6,
                    style: LinkStyle::Opposes,
                },
                Link {
                    from: 6,
                    to: 4,
                    style: LinkStyle::Opposes,
                },
            ],
            notice: None,
            demo: true,
        });
    }

    // 7 Early Quarantine flares
    for i in 0..7 {
        runs.push(ProofStrand {
            identity: Default::default(),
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
