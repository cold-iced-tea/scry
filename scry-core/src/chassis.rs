//! **Stratified Quaternary Meta-Chassis** (Herbert Simon Near-Decomposability +
//! Stafford Beer VSM + W. Ross Ashby Regulator Hierarchy).
//!
//! Replaces globular tertiary packing for multi-act traces (`> 20` nodes) with:
//! 1. **Disjoint Epoch Bays (`B_1 .. B_M`)** along a monotonic horizontal macro-spine (`X`)
//!    partitioned at `Split` / bottleneck articulation boundaries so distinct acts never
//!    collide in 3D space even when mutating the same ground-plane files.
//! 2. **4 Quantized Cybernetic Control Strata along `Y`**:
//!    - **Stratum 3 (Crown):** Tribunals, chiral attack rotors, `◇ Hold` airlocks.
//!    - **Stratum 2 (Canopy):** Regulators, PEP rejects, Mammon mana draws, sealed couriers, buffers.
//!    - **Stratum 1 (Deck):** Worker physiology (`each` β-sheet fans, mender α-helices, `abstain_if`).
//!    - **Stratum 0 (Datum):** Voronoi trust compartments & Ashby phase-space floor (`PLAIN_Y`).

use crate::scene::{LinkStyle, Node, NodeKind, ProofStrand};
use crate::space::{LOOK_Y, PLAIN_Y};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlStratum {
    Datum = 0,
    Worker = 1,
    Regulator = 2,
    Tribunal = 3,
}

impl ControlStratum {
    /// World `Y` elevation for each cybernetic stratum (strict vertical separation).
    pub fn world_y(self) -> f32 {
        match self {
            Self::Datum => PLAIN_Y,
            Self::Worker => LOOK_Y - 190.0,
            Self::Regulator => LOOK_Y + 95.0,
            Self::Tribunal => LOOK_Y + 390.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EpochBay {
    pub id: usize,
    pub label: String,
    pub nodes: Vec<usize>,
    pub center_x: f32,
    pub center_z: f32,
    pub tangent: [f32; 2],
    pub normal: [f32; 2],
    pub half_width: f32,
    pub is_settled: bool,
}

/// Classify a node into its cybernetic control stratum using generic graph structure
/// (`NodeKind`, `open_hole`, `links`) plus lightweight title hints when present.
pub fn classify_stratum(node: &Node, in_opposes: bool) -> ControlStratum {
    if node.open_hole || in_opposes || matches!(node.kind, NodeKind::Hole | NodeKind::Qed) {
        return ControlStratum::Tribunal;
    }
    let low = node.title.to_ascii_lowercase();
    if low.contains("tribunal")
        || low.contains("deadlock")
        || low.contains("hold")
        || low.contains("rebase")
        || low.contains("paradox")
    {
        return ControlStratum::Tribunal;
    }
    if low.contains("pep")
        || low.contains("seal")
        || low.contains("courier")
        || low.contains("buffer")
        || low.contains("mana")
        || low.contains("mammon")
        || low.contains("rebut")
        || low.contains("vessel")
        || node.kind == NodeKind::Root
    {
        return ControlStratum::Regulator;
    }
    ControlStratum::Worker
}

/// Partition `proof` into disjoint `EpochBay`s at main-spine `Split` bottlenecks and
/// compute stratified 3D coordinates with local secondary motifs (β-sheet fans,
/// cylindrical α-helices for backward retry loops, and Crown chiral rotors).
pub fn build_meta_chassis(
    proof: &ProofStrand,
    visible_ids: &HashSet<usize>,
    shift: [f32; 3],
) -> (Vec<EpochBay>, HashMap<usize, [f32; 3]>) {
    let mut in_opposes: HashSet<usize> = HashSet::new();
    let mut retry_range: Option<(usize, usize)> = None;
    for l in &proof.links {
        if l.style == LinkStyle::Opposes {
            in_opposes.insert(l.from);
            in_opposes.insert(l.to);
        } else if l.style == LinkStyle::Supports && l.from > l.to {
            retry_range = Some((l.to, l.from));
        }
    }

    // 1. Partition nodes into ordered Epoch Bays at each main-spine `Split` articulation point.
    let mut epochs: Vec<(String, Vec<usize>)> = Vec::new();
    for node in &proof.nodes {
        if !visible_ids.contains(&node.id) {
            continue;
        }
        let starts_new_bay = node.side_of.is_none()
            && node.kind == NodeKind::Split
            && !epochs.is_empty()
            && epochs.last().is_some_and(|(_, ns)| ns.len() >= 2);
        if starts_new_bay || epochs.is_empty() {
            let lbl = node
                .title
                .split('·')
                .next()
                .unwrap_or(&node.title)
                .trim()
                .to_string();
            epochs.push((lbl, vec![node.id]));
        } else if let Some((_, ns)) = epochs.last_mut() {
            ns.push(node.id);
        }
    }

    // 2. Arrange disjoint Epoch Bays along a gentle 110° (`1.9 rad`) amphitheater / horseshoe
    //    arc around the central Voronoi floor so no camera azimuth ever collapses bays end-on!
    let m_bays = epochs.len().max(1);
    let phi_span = if m_bays <= 2 { 0.7_f32 } else { 1.90_f32 }; // ~110 degrees
    let r_arc = (1350.0_f32 + m_bays as f32 * 85.0).clamp(1350.0, 2200.0);
    let z_shift = r_arc * (1.0 - (phi_span * 0.5).cos()) * 0.48;

    let mut bays = Vec::with_capacity(m_bays);
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();

    for (id, (label, nodes)) in epochs.into_iter().enumerate() {
        let frac = if m_bays <= 1 {
            0.5
        } else {
            id as f32 / (m_bays - 1) as f32
        };
        let phi = -0.5 * phi_span + phi_span * frac;
        let cx = r_arc * phi.sin();
        let cz = r_arc * (1.0 - phi.cos()) - z_shift;
        // Local tangent along the horseshoe arc & outward radial normal.
        let tang = [phi.cos(), phi.sin()];
        let norm = [-phi.sin(), phi.cos()];
        let half_w = (140.0 + 36.0 * (nodes.len() as f32).sqrt()).clamp(150.0, 290.0);

        let is_settled = nodes
            .iter()
            .all(|&nid| !proof.nodes[nid].open_hole && !in_opposes.contains(&nid));

        let main_in_bay: Vec<usize> = nodes
            .iter()
            .copied()
            .filter(|&nid| proof.nodes[nid].side_of.is_none())
            .collect();
        let n_main = main_in_bay.len().max(1);

        for (li, &nid) in main_in_bay.iter().enumerate() {
            let node = &proof.nodes[nid];
            let stratum = classify_stratum(node, in_opposes.contains(&nid));
            let base_y = stratum.world_y();
            let u = if n_main <= 1 {
                0.5
            } else {
                li as f32 / (n_main - 1) as f32
            };
            let along = (u - 0.5) * 1.55 * half_w;
            let bx = cx + tang[0] * along;
            let bz = cz + tang[1] * along;

            // Local secondary motif: retry helix coils cleanly inside Stratum 1 along bay normal!
            let (hx, hy, hz) = if let Some((rs, re)) = retry_range {
                if nid >= rs && nid <= re && stratum == ControlStratum::Worker {
                    let h_idx = (nid - rs) as f32;
                    let theta = h_idx * (std::f32::consts::TAU / 5.0);
                    let r_rad = 105.0 * theta.cos();
                    (
                        bx + norm[0] * r_rad,
                        base_y + 68.0 * theta.sin(),
                        bz + norm[1] * r_rad,
                    )
                } else {
                    (bx, base_y, bz)
                }
            } else {
                (bx, base_y, bz)
            };

            positions.insert(nid, [hx + shift[0], hy + shift[1], hz + shift[2]]);
        }

        // Place `side_of` children as a clean planar β-sheet ribcage along the bay's radial normal.
        let mut side_idx_by_parent: HashMap<usize, usize> = HashMap::new();
        for &nid in &nodes {
            let node = &proof.nodes[nid];
            let Some(pid) = node.side_of else {
                continue;
            };
            let ppos = positions.get(&pid).copied().unwrap_or([
                cx + shift[0],
                ControlStratum::Worker.world_y() + shift[1],
                cz + shift[2],
            ]);
            let k = side_idx_by_parent.entry(pid).or_insert(0);
            let idx = *k;
            *k += 1;
            let sign = if idx.is_multiple_of(2) { 1.0 } else { -1.0 };
            let tier = (idx / 2 + 1) as f32;
            let stratum = classify_stratum(node, in_opposes.contains(&nid));
            let y = if node.dead_end {
                stratum.world_y() - 52.0
            } else {
                stratum.world_y() + 26.0 * sign
            };
            let along_off = (tier * 28.0 - 16.0).clamp(-half_w * 0.65, half_w * 0.65);
            let radial_off = sign * (88.0 + tier * 62.0);
            let x = ppos[0] + tang[0] * along_off + norm[0] * radial_off;
            let z = ppos[2] + tang[1] * along_off + norm[1] * radial_off;
            positions.insert(nid, [x, y + shift[1], z]);
        }

        bays.push(EpochBay {
            id,
            label,
            nodes,
            center_x: cx + shift[0],
            center_z: cz + shift[2],
            tangent: tang,
            normal: norm,
            half_width: half_w,
            is_settled,
        });
    }

    (bays, positions)
}
