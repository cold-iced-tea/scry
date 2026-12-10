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

    // 2. Reserve disjoint horizontal footprints `[center_x - half_w, center_x + half_w]` along X.
    let hinge_gap = 120.0_f32;
    let mut raw_bays: Vec<(String, Vec<usize>, f32, f32)> = Vec::with_capacity(epochs.len());
    let mut cursor_x = 0.0_f32;
    for (id, (label, nodes)) in epochs.into_iter().enumerate() {
        let half_w = (145.0 + 42.0 * (nodes.len() as f32).sqrt()).clamp(160.0, 340.0);
        let cx = if id == 0 { 0.0 } else { cursor_x + half_w };
        cursor_x = cx + half_w + hinge_gap;
        raw_bays.push((label, nodes, cx, half_w));
    }

    // Center the whole chassis symmetrically around X = 0.
    let total_span = raw_bays
        .last()
        .map(|(_, _, cx, hw)| cx + hw)
        .unwrap_or(0.0);
    let min_x = raw_bays
        .first()
        .map(|(_, _, cx, hw)| cx - hw)
        .unwrap_or(0.0);
    let offset_x = (min_x + total_span) * 0.5;

    let mut bays = Vec::with_capacity(raw_bays.len());
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();

    for (id, (label, nodes, raw_cx, half_w)) in raw_bays.into_iter().enumerate() {
        let cx = raw_cx - offset_x;
        let is_settled = nodes
            .iter()
            .all(|&nid| !proof.nodes[nid].open_hole && !in_opposes.contains(&nid));

        // Separate main-spine nodes vs. side_of children inside this bay.
        let main_in_bay: Vec<usize> = nodes
            .iter()
            .copied()
            .filter(|&nid| proof.nodes[nid].side_of.is_none())
            .collect();
        let n_main = main_in_bay.len().max(1);

        // Place main nodes monotonically across the bay's X span at their quantized Stratum Y.
        for (li, &nid) in main_in_bay.iter().enumerate() {
            let node = &proof.nodes[nid];
            let stratum = classify_stratum(node, in_opposes.contains(&nid));
            let base_y = stratum.world_y();
            let u = if n_main <= 1 {
                0.5
            } else {
                li as f32 / (n_main - 1) as f32
            };
            let local_x = cx + (u - 0.5) * 1.65 * half_w;

            // Local secondary motif: if inside a backward retry helix, coil cleanly inside Stratum 1!
            let (hx, hy, hz) = if let Some((rs, re)) = retry_range {
                if nid >= rs && nid <= re && stratum == ControlStratum::Worker {
                    let h_idx = (nid - rs) as f32;
                    let theta = h_idx * (std::f32::consts::TAU / 5.0);
                    (
                        local_x,
                        base_y + 72.0 * theta.sin(), // clamped strictly inside Stratum 1 band!
                        115.0 * theta.cos(),
                    )
                } else {
                    (local_x, base_y, 0.0)
                }
            } else {
                (local_x, base_y, 0.0)
            };

            positions.insert(nid, [hx + shift[0], hy + shift[1], hz + shift[2]]);
        }

        // Place `side_of` children as a clean planar β-sheet ribcage inside their bay's Z depth.
        let mut side_idx_by_parent: HashMap<usize, usize> = HashMap::new();
        for &nid in &nodes {
            let node = &proof.nodes[nid];
            let Some(pid) = node.side_of else {
                continue;
            };
            let ppos = positions
                .get(&pid)
                .copied()
                .unwrap_or([cx + shift[0], ControlStratum::Worker.world_y() + shift[1], shift[2]]);
            let k = side_idx_by_parent.entry(pid).or_insert(0);
            let idx = *k;
            *k += 1;
            let sign = if idx.is_multiple_of(2) { 1.0 } else { -1.0 };
            let tier = (idx / 2 + 1) as f32;
            let stratum = classify_stratum(node, in_opposes.contains(&nid));
            let y = if node.dead_end {
                stratum.world_y() - 55.0 // Fray drops cleanly below its stratum
            } else {
                stratum.world_y() + 28.0 * sign
            };
            let x = (ppos[0] + (tier * 36.0 - 20.0).clamp(-half_w * 0.7, half_w * 0.7))
                .clamp(cx - half_w * 0.85 + shift[0], cx + half_w * 0.85 + shift[0]);
            let z = ppos[2] + sign * (95.0 + tier * 68.0);
            positions.insert(nid, [x, y + shift[1], z]);
        }

        bays.push(EpochBay {
            id,
            label,
            nodes,
            center_x: cx + shift[0],
            half_width: half_w,
            is_settled,
        });
    }

    (bays, positions)
}
