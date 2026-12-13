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
use std::collections::{HashMap, HashSet, VecDeque};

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
    let has_word = |targets: &[&str]| {
        low.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| !tok.is_empty() && targets.contains(&tok))
    };
    if has_word(&["tribunal", "deadlock", "hold", "rebase", "paradox"]) {
        return ControlStratum::Tribunal;
    }
    if node.kind == NodeKind::Root
        || has_word(&[
            "pep", "seal", "courier", "buffer", "mana", "mammon", "rebut", "vessel",
        ])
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
    let shift = [
        if shift[0].is_finite() { shift[0] } else { 0.0 },
        if shift[1].is_finite() { shift[1] } else { 0.0 },
        if shift[2].is_finite() { shift[2] } else { 0.0 },
    ];
    // First-wins deduplication across `node_by_id`, `trace_pos`, and epoch partitioning so
    // duplicate `node.id` entries never diverge between maps and bay membership.
    let mut node_by_id: HashMap<usize, &Node> = HashMap::with_capacity(proof.nodes.len());
    let mut trace_pos: HashMap<usize, usize> = HashMap::with_capacity(proof.nodes.len());
    let mut unique_nodes: Vec<&Node> = Vec::with_capacity(proof.nodes.len());
    for (idx, n) in proof.nodes.iter().enumerate() {
        if let std::collections::hash_map::Entry::Vacant(slot) = node_by_id.entry(n.id) {
            slot.insert(n);
            trace_pos.insert(n.id, idx);
            unique_nodes.push(n);
        }
    }

    // Only consider links whose endpoints both exist and are visible so dangling/invisible
    // endpoints never leak into `in_opposes` or fabricate retry-helix ranges.
    let mut in_opposes: HashSet<usize> = HashSet::new();
    let mut retry_ranges: Vec<(usize, usize)> = Vec::new();
    for l in &proof.links {
        if !visible_ids.contains(&l.from)
            || !visible_ids.contains(&l.to)
            || !node_by_id.contains_key(&l.from)
            || !node_by_id.contains_key(&l.to)
        {
            continue;
        }
        if l.style == LinkStyle::Opposes {
            in_opposes.insert(l.from);
            in_opposes.insert(l.to);
        } else if l.style == LinkStyle::Supports {
            if let (Some(&from_pos), Some(&to_pos)) =
                (trace_pos.get(&l.from), trace_pos.get(&l.to))
            {
                if from_pos >= to_pos {
                    retry_ranges.push((to_pos, from_pos));
                }
            }
        }
    }
    retry_ranges.sort_unstable();
    retry_ranges.dedup();

    // 1. Partition nodes into ordered Epoch Bays at each main-spine `Split` articulation point.
    let mut epochs: Vec<(String, Vec<usize>)> = Vec::new();
    for node in unique_nodes {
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

    #[derive(Clone, Copy)]
    struct BayGeom {
        cx: f32,
        cz: f32,
        tang: [f32; 2],
        norm: [f32; 2],
        half_w: f32,
    }
    let mut bays = Vec::with_capacity(m_bays);
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    let mut bay_geom_by_node: HashMap<usize, BayGeom> = HashMap::new();
    let mut ordered_side_nodes: Vec<usize> = Vec::new();
    let mut main_seed_queue: VecDeque<usize> = VecDeque::new();
    let shifted = |base: f32, delta: f32| -> f32 {
        let v = base + delta;
        if v.is_finite() { v } else { base }
    };

    // Pass 1: build all bays and place every main-spine node across all bays first so
    // cross-bay and multi-level `side_of` descendants can resolve their parent coordinates.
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

        let is_settled = nodes.iter().all(|&nid| {
            let node_ok = node_by_id
                .get(&nid)
                .is_none_or(|n| !n.open_hole && n.kind != NodeKind::Hole && !n.dead_end);
            let in_helix = trace_pos
                .get(&nid)
                .is_some_and(|&pos| retry_ranges.iter().any(|&(rs, re)| pos >= rs && pos <= re));
            node_ok && !in_opposes.contains(&nid) && !in_helix
        });

        for &nid in &nodes {
            bay_geom_by_node.insert(
                nid,
                BayGeom {
                    cx,
                    cz,
                    tang,
                    norm,
                    half_w,
                },
            );
            if node_by_id.get(&nid).is_some_and(|n| n.side_of.is_some()) {
                ordered_side_nodes.push(nid);
            }
        }

        let main_in_bay: Vec<usize> = nodes
            .iter()
            .copied()
            .filter(|&nid| node_by_id.get(&nid).is_some_and(|n| n.side_of.is_none()))
            .collect();
        let n_main = main_in_bay.len().max(1);

        for (li, &nid) in main_in_bay.iter().enumerate() {
            let Some(node) = node_by_id.get(&nid).copied() else {
                continue;
            };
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
            let (hx, hy, hz) = if stratum == ControlStratum::Worker {
                if let Some(&pos) = trace_pos.get(&nid) {
                    if let Some(&(rs, _re)) =
                        retry_ranges.iter().find(|&&(rs, re)| pos >= rs && pos <= re)
                    {
                        let h_idx = (pos - rs) as f32;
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
                }
            } else {
                (bx, base_y, bz)
            };

            positions.insert(
                nid,
                [
                    shifted(hx, shift[0]),
                    shifted(hy, shift[1]),
                    shifted(hz, shift[2]),
                ],
            );
            main_seed_queue.push_back(nid);
        }

        bays.push(EpochBay {
            id,
            label,
            nodes,
            center_x: shifted(cx, shift[0]),
            center_z: shifted(cz, shift[2]),
            tangent: tang,
            normal: norm,
            half_width: half_w,
            is_settled,
        });
    }

    // Pass 2: Place `side_of` children (including multi-level descendants and cross-bay children)
    // via BFS from placed parents as a clean planar β-sheet ribcage along the bay's radial normal.
    let mut children_by_parent: HashMap<usize, Vec<usize>> = HashMap::new();
    for &nid in &ordered_side_nodes {
        if let Some(pid) = node_by_id.get(&nid).and_then(|n| n.side_of) {
            children_by_parent.entry(pid).or_default().push(nid);
        }
    }
    let mut side_idx_by_parent: HashMap<usize, usize> = HashMap::new();
    let place_side_node = |nid: usize,
                           pid: usize,
                           positions: &mut HashMap<usize, [f32; 3]>,
                           side_idx_by_parent: &mut HashMap<usize, usize>| {
        let Some(node) = node_by_id.get(&nid).copied() else {
            return;
        };
        let BayGeom {
            cx,
            cz,
            tang,
            norm,
            half_w,
        } = bay_geom_by_node.get(&nid).copied().unwrap_or(BayGeom {
            cx: 0.0,
            cz: 0.0,
            tang: [1.0, 0.0],
            norm: [0.0, 1.0],
            half_w: 150.0,
        });
        let ppos = positions.get(&pid).copied().unwrap_or([
            shifted(cx, shift[0]),
            shifted(ControlStratum::Worker.world_y(), shift[1]),
            shifted(cz, shift[2]),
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
        let raw_x = ppos[0] + tang[0] * along_off + norm[0] * radial_off;
        let raw_z = ppos[2] + tang[1] * along_off + norm[1] * radial_off;
        let x = if raw_x.is_finite() { raw_x } else { ppos[0] };
        let z = if raw_z.is_finite() { raw_z } else { ppos[2] };
        positions.insert(nid, [x, shifted(y, shift[1]), z]);
    };

    while let Some(pid) = main_seed_queue.pop_front() {
        if let Some(kids) = children_by_parent.get(&pid) {
            for &cid in kids {
                if !positions.contains_key(&cid) {
                    place_side_node(cid, pid, &mut positions, &mut side_idx_by_parent);
                    main_seed_queue.push_back(cid);
                }
            }
        }
    }

    // Fallback for any dangling/invisible-parent or cyclic `side_of` chains in deterministic order.
    for &nid in &ordered_side_nodes {
        if !positions.contains_key(&nid) {
            if let Some(pid) = node_by_id.get(&nid).and_then(|n| n.side_of) {
                place_side_node(nid, pid, &mut positions, &mut side_idx_by_parent);
                main_seed_queue.push_back(nid);
                while let Some(cur) = main_seed_queue.pop_front() {
                    if let Some(kids) = children_by_parent.get(&cur) {
                        for &cid in kids {
                            if !positions.contains_key(&cid) {
                                place_side_node(cid, cur, &mut positions, &mut side_idx_by_parent);
                                main_seed_queue.push_back(cid);
                            }
                        }
                    }
                }
            }
        }
    }

    (bays, positions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scene::{Link, Node, NodeKind, ProofStrand};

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

    #[test]
    fn whet_chassis_stratum_elevation_and_classification() {
        // Kills foil-scry-fb7f7c97 (Worker world_y LOOK_Y - 190.0)
        assert!(
            (ControlStratum::Worker.world_y() - (LOOK_Y - 190.0)).abs() < 1e-3,
            "Worker stratum must sit at LOOK_Y - 190.0"
        );
        assert!(ControlStratum::Datum.world_y() < ControlStratum::Worker.world_y());
        assert!(ControlStratum::Worker.world_y() < ControlStratum::Regulator.world_y());
        assert!(ControlStratum::Regulator.world_y() < ControlStratum::Tribunal.world_y());

        // Kills foil-scry-8e44ade5 (open_hole || in_opposes)
        let mut hole_step = mk_node(0, "ordinary step", NodeKind::Auto);
        hole_step.open_hole = true;
        assert_eq!(classify_stratum(&hole_step, false), ControlStratum::Tribunal);
        let plain_step = mk_node(1, "ordinary step", NodeKind::Auto);
        assert_eq!(classify_stratum(&plain_step, true), ControlStratum::Tribunal);

        // Kills foil-scry-99d43328, foil-scry-1e58ee99, foil-scry-544c58c5, foil-scry-09c16b1c
        for kw in ["tribunal", "deadlock", "hold", "rebase", "paradox"] {
            let n = mk_node(2, kw, NodeKind::Auto);
            assert_eq!(
                classify_stratum(&n, false),
                ControlStratum::Tribunal,
                "keyword `{kw}` alone must classify as Tribunal"
            );
        }

        // Kills foil-scry-561e47b4, foil-scry-62ca3be4, foil-scry-5fe7c434,
        // foil-scry-f5a7795b, foil-scry-287722fc, foil-scry-b16c1770, foil-scry-f0fa6060
        for kw in [
            "pep", "seal", "courier", "buffer", "mana", "mammon", "rebut", "vessel",
        ] {
            let n = mk_node(3, kw, NodeKind::Auto);
            assert_eq!(
                classify_stratum(&n, false),
                ControlStratum::Regulator,
                "keyword `{kw}` alone must classify as Regulator"
            );
        }

        // Kills foil-scry-01765f1e (node.kind == NodeKind::Root -> !=)
        let root = mk_node(4, "plain entry", NodeKind::Root);
        assert_eq!(classify_stratum(&root, false), ControlStratum::Regulator);
        assert_eq!(classify_stratum(&plain_step, false), ControlStratum::Worker);
    }

    #[test]
    fn whet_chassis_bay_partition_opposes_and_retry_helix() {
        // Partitioning:
        // 0: Root
        // 1: Split (bay 0 only has 1 node so far -> must NOT split yet; kills L109)
        // 2: Auto  (bay 0 has 2 nodes, not Split -> must NOT split; kills L107, L108)
        // 3: Split (bay 0 has 3 >= 2 nodes and Split -> MUST start bay 1; kills L107, L110)
        // 4: Auto  (in bay 1)
        // 5: Auto  (in bay 1)
        let nodes = vec![
            mk_node(0, "Alpha · root", NodeKind::Root),
            mk_node(1, "Alpha · early split", NodeKind::Split),
            mk_node(2, "Alpha · worker", NodeKind::Auto),
            mk_node(3, "Beta · split", NodeKind::Split),
            mk_node(4, "Beta · worker a", NodeKind::Auto),
            mk_node(5, "Beta · worker b", NodeKind::Auto),
            mk_node(6, "Gamma · split", NodeKind::Split),
            mk_node(7, "Gamma · worker", NodeKind::Auto),
        ];
        // Supports link 0->1, backward Supports retry 5->4 (kills L95), Opposes 1->2 (kills L92),
        // forward Supports 6->7 in clean bay 2
        let links = vec![
            Link {
                from: 0,
                to: 1,
                style: LinkStyle::Supports,
            },
            Link {
                from: 1,
                to: 2,
                style: LinkStyle::Opposes,
            },
            Link {
                from: 5,
                to: 4,
                style: LinkStyle::Supports,
            },
            Link {
                from: 6,
                to: 7,
                style: LinkStyle::Supports,
            },
        ];
        let proof = ProofStrand {
            theorem: "whet-chassis".into(),
            statement: String::new(),
            source_label: "test".into(),
            status: "open".into(),
            nodes,
            outposts: Vec::new(),
            tethers: Vec::new(),
            links,
            notice: None,
            demo: false,
        };
        let visible: HashSet<usize> = (0..8).collect();
        let (bays, positions) = build_meta_chassis(&proof, &visible, [0.0, 0.0, 0.0]);

        assert_eq!(bays.len(), 3, "must partition into exactly 3 epoch bays");
        assert_eq!(bays[0].nodes, vec![0, 1, 2]);
        assert_eq!(bays[1].nodes, vec![3, 4, 5]);
        assert_eq!(bays[2].nodes, vec![6, 7]);

        // Bay 0 has Opposes(1,2) -> not settled; Bay 1 has backward Supports helix (5->4) -> not settled;
        // Bay 2 has only forward Supports (6->7) -> settled (kills L92)
        assert!(!bays[0].is_settled, "bay with Opposes link must not be settled");
        assert!(
            !bays[1].is_settled,
            "bay with backward Supports retry-helix must not be settled"
        );
        assert!(
            bays[2].is_settled,
            "bay with only forward Supports links must be settled"
        );
        assert!(
            (positions[&2][1] - ControlStratum::Tribunal.world_y()).abs() < 1e-3,
            "node in Opposes link must be elevated to Tribunal stratum"
        );

        // Retry helix from Supports(5 -> 4): node 5 has h_idx = 1 -> sin(TAU/5) != 0 (kills L95)
        let y5 = positions[&5][1];
        assert!(
            (y5 - ControlStratum::Worker.world_y()).abs() > 10.0,
            "backward Supports link must trigger retry helix vertical offset, got y={y5}"
        );
    }
}
