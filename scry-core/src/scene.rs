use crate::boundary::{layout_rail_temporally_stable, BoundaryState, RailLabel};
use crate::chassis::{build_meta_chassis, ControlStratum};
use crate::color::{edge_hex, keycap_patina_colors, PaletteHue};
use crate::graph_math::{fixed_length_particle, holten_bundle_points};
use crate::phase::PhaseField;
use crate::space::{project, project_polyline_clipped, Camera, LOOK_Y, PLAIN_Y};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ink {
    Paper,
    Panel,
    Rule,
    Ink,
    Ink2,
    Dim,
    Mute,
    Faint,
    Violet,
    VioletDeep,
    Apricot,
    ApricotBright,
    Rubric,
}

impl Ink {
    pub const fn hex(self) -> u32 {
        match self {
            Self::Paper => 0x090b09,
            Self::Panel => 0x0f130e,
            Self::Rule => 0x333b2a,
            Self::Ink => 0xd6dfbc,
            Self::Ink2 => 0xc3cba9,
            Self::Dim => 0xa0ac8b,
            Self::Mute => 0x7d876b,
            Self::Faint => 0x5d6650,
            Self::Violet => 0xb39cc5,
            Self::VioletDeep => 0x3a3346,
            Self::Apricot => 0xd8a478,
            Self::ApricotBright => 0xffb885,
            Self::Rubric => 0xf49686,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Font {
    Display,
    SmallCaps,
    Mono,
}

#[derive(Debug, Clone)]
pub enum Drawing {
    OpinionStrip {
        at: [f32; 2],
        width: f32,
        masses: [u16; 3],
    },
    Terrain {
        terrain: std::sync::Arc<crate::Terrain>,
        camera: Camera,
        size: [f32; 2],
    },
    Path {
        points: Vec<[f32; 2]>,
        ink: Ink,
        alpha: f32,
        width: f32,
        dash: Option<[f32; 2]>,
    },
    HexPath {
        points: Vec<[f32; 2]>,
        hex: u32,
        alpha: f32,
        width: f32,
        dash: Option<[f32; 2]>,
    },
    /// Filled 2D polygon with optional crisp border stroke (used for 2.5D Voronoi basalt prisms).
    Poly {
        points: Vec<[f32; 2]>,
        fill_hex: u32,
        fill_alpha: f32,
        stroke_hex: Option<u32>,
        stroke_alpha: f32,
        stroke_width: f32,
    },
    Dot {
        at: [f32; 2],
        radius: f32,
        ink: Ink,
    },
    /// Opaque filled character-cell keycap (OKLCH patina shield + 1px border + dual-polarity glyph).
    Keycap {
        at: [f32; 2],
        size: [f32; 2],
        plate_hex: u32,
        border_hex: u32,
        fg_hex: u32,
        glyph: String,
        font_size: f32,
    },
    Text {
        at: [f32; 2],
        text: String,
        ink: Ink,
        font: Font,
        size: f32,
        centered: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Root,
    /// Routine mechanical tactic / deterministic step (tucked into hydrophobic core).
    Auto,
    /// Creative mathematical leap / `have` / model judgement (surface-exposed violet).
    Leap,
    /// Case split / induction / branch (`⑂`).
    Split,
    /// Bundled mechanical tactics (`×N`).
    Bundle,
    /// Subgoal / lemma side-strand.
    Subgoal,
    /// Unproven `sorry` / open goal knot (`◇` apricot hollow).
    Hole,
    /// Final QED / conclusion tip (`∎`).
    Qed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldMode {
    Auto,
    Folded,
    Extended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    Node(usize),
    Outpost(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: usize,
    pub step_num: u64,
    pub kind: NodeKind,
    pub title: String,
    pub tactic: String,
    pub goal_state: String,
    pub detail: String,
    pub weight: u64,
    pub dead_end: bool,
    pub open_hole: bool,
    pub bundle_count: Option<u32>,
    pub side_of: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outpost {
    pub id: usize,
    pub name: String,
    pub library: String,
    pub shared_theorems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tether {
    pub node_id: usize,
    pub outpost_id: usize,
    pub dead_end: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStyle {
    Supports,
    Opposes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub from: usize,
    pub to: usize,
    pub style: LinkStyle,
}

impl TraceIdentity {
    pub fn latched(&self, t: Target) -> bool {
        self.pin_meta
            .get(&t)
            .is_some_and(|m| m["non_resurrecting"] == true)
    }
    pub(crate) fn read_pin(&mut self, t: Target, v: &serde_json::Value) {
        let mut m = serde_json::Map::new();
        for k in [
            "non_resurrecting",
            "epistemic_floor",
            "default_weak",
            "credal_thresholds",
            "opinion",
            "conflict",
            "direction",
            "expired",
            "stale",
            "heartbeat",
        ] {
            if let Some(x) = v.get(k).or_else(|| v["meta"].get(k)) {
                m.insert(k.into(), x.clone());
            }
        }
        if !m.is_empty() {
            self.pin_meta.insert(t, m.into());
        }
    }
}
/// Stable producer IDs live alongside the dense indices used by the viewer.
/// Built-in strands without producer IDs use their step numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceIdentity {
    pub pin_meta: std::collections::BTreeMap<Target, serde_json::Value>,
    pub nodes: Vec<String>,
    pub states: Vec<String>,
    pub outposts: Vec<String>,
    pub ordered: bool,
    /// Nodes the producer marked quarantined, abstained, unverified or pruned.
    pub rejected: Vec<usize>,
    /// `Supports` links `(from, to)` into a rejected node. They are withheld from `links` so a
    /// rejected node justifies nothing, but kept here so its taint can be traced to a source.
    pub rejected_inputs: Vec<(usize, usize)>,
    /// `tactic` and `goal_state` hold producer labels (node kind, truth value) and not state
    /// text, so only `title` describes what a step did. Set for `scry-trace/1` input.
    pub label_fields: bool,
    /// Canonical SHA-256 hex digest of the source `scry-trace/1` JSON (compact, recursively
    /// key-sorted) when parsed via `parse_scry_trace_json`.
    pub source_trace_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofStrand {
    pub identity: TraceIdentity,
    pub theorem: String,
    pub statement: String,
    pub source_label: String,
    pub status: String,
    pub nodes: Vec<Node>,
    pub outposts: Vec<Outpost>,
    pub tethers: Vec<Tether>,
    pub links: Vec<Link>,
    pub notice: Option<String>,
    pub demo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofDiff {
    pub baseline_label: String,
    pub node_delta: i64,
    pub dead_end_delta: i64,
    pub first_divergence: Option<(usize, usize, String)>,
}

#[derive(Debug, Clone)]
pub struct SceneItem {
    pub target: Option<Target>,
    pub depth: f32,
    pub alpha: f32,
    pub centre: [f32; 2],
    pub hit_radius: f32,
    pub drawings: Vec<Drawing>,
}

#[derive(Debug, Clone, Default)]
pub struct Scene {
    pub items: Vec<SceneItem>,
}

/// Counterfactual effect on a node when one or more outposts/nodes are poisoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterfactualEffect {
    Unaffected,
    Poisoned,
    Collapsed,
    Resurrected,
    /// Cycle participant promoted from `UNDECIDED -> IN`, or an open `Hold` shattered into `Qed`!
    Resolved,
}

/// Interactive Poison-Pill counterfactual state (`Alt-Click` or `X` on any outpost/node).
#[derive(Debug, Clone, Default)]
pub struct CounterfactualState {
    pub poisoned_outposts: HashSet<usize>,
    pub poisoned_nodes: HashSet<usize>,
}

/// Result of re-solving the grounded labelling and support circuit with some inputs poisoned
/// (measured 4–6 µs per query on 203–236 nodes, `docs/pressure.md`).
#[derive(Debug, Clone, Default)]
pub struct CounterfactualReport {
    pub node_effects: HashMap<usize, CounterfactualEffect>,
    pub bridge_links: HashSet<(usize, usize)>,
    pub shattered_holds: HashSet<usize>,
    pub poisoned_count: usize,
    pub collapsed_count: usize,
    pub resurrected_count: usize,
    pub resolved_count: usize,
}

impl CounterfactualState {
    pub fn is_active(&self) -> bool {
        !self.poisoned_outposts.is_empty() || !self.poisoned_nodes.is_empty()
    }

    pub fn toggle_target(&mut self, target: Target) {
        match target {
            Target::Outpost(id) => {
                if !self.poisoned_outposts.remove(&id) {
                    self.poisoned_outposts.insert(id);
                }
            }
            Target::Node(id) => {
                if !self.poisoned_nodes.remove(&id) {
                    self.poisoned_nodes.insert(id);
                }
            }
        }
    }

    pub fn clear(&mut self) {
        self.poisoned_outposts.clear();
        self.poisoned_nodes.clear();
    }

    /// Evaluate the Dung grounded extension & support circuit before and after poison injection.
    pub fn evaluate(&self, proof: &ProofStrand) -> CounterfactualReport {
        if !self.is_active() {
            return CounterfactualReport::default();
        }
        // 1. Directly poisoned nodes (explicitly poisoned OR live node tethered to poisoned outpost).
        let mut poisoned: HashSet<usize> = self.poisoned_nodes.clone();
        for t in &proof.tethers {
            if self.poisoned_outposts.contains(&t.outpost_id) && !t.dead_end {
                poisoned.insert(t.node_id);
            }
        }

        let circuit = crate::diagnostics::Circuit::new(proof);
        let base = circuit.solve(&[], &[]);
        let injections: Vec<_> = self
            .poisoned_nodes
            .iter()
            .filter(|&&i| i < proof.nodes.len())
            .map(|&i| (Target::Node(i), u64::MAX, 0))
            .chain(
                self.poisoned_outposts
                    .iter()
                    .filter(|&&o| o < proof.outposts.len())
                    .map(|&o| (Target::Outpost(o), u64::MAX, 0)),
            )
            .collect();
        let now = circuit.solve(&injections, &[]);
        let mut node_effects = HashMap::new();
        let mut shattered_holds = HashSet::new();
        for node in &proof.nodes {
            let id = node.id;
            let effect = if poisoned.contains(&id) {
                CounterfactualEffect::Poisoned
            } else if base[id].yes == 0 && now[id].yes != 0 {
                if node.open_hole {
                    shattered_holds.insert(id);
                }
                if base[id].no != 0 {
                    CounterfactualEffect::Resurrected
                } else {
                    CounterfactualEffect::Resolved
                }
            } else if (base[id].yes != 0 && now[id].yes == 0) || (base[id].no == 0 && now[id].no != 0) {
                CounterfactualEffect::Collapsed
            } else {
                continue;
            };
            node_effects.insert(id, effect);
        }

        // Identify load-bearing bridge links that transmitted the shockwave.
        let mut bridge_links: HashSet<(usize, usize)> = HashSet::new();
        for l in &proof.links {
            if node_effects.contains_key(&l.from) || node_effects.contains_key(&l.to) {
                bridge_links.insert((l.from, l.to));
            }
        }

        let poisoned_count = node_effects
            .values()
            .filter(|&&e| e == CounterfactualEffect::Poisoned)
            .count();
        let collapsed_count = node_effects
            .values()
            .filter(|&&e| e == CounterfactualEffect::Collapsed)
            .count();
        let resurrected_count = node_effects
            .values()
            .filter(|&&e| {
                matches!(
                    e,
                    CounterfactualEffect::Resurrected | CounterfactualEffect::Resolved
                )
            })
            .count();
        let resolved_count = node_effects
            .values()
            .filter(|&&e| e == CounterfactualEffect::Resolved)
            .count();

        CounterfactualReport {
            node_effects,
            bridge_links,
            shattered_holds,
            poisoned_count,
            collapsed_count,
            resurrected_count,
            resolved_count,
        }
    }
}
/// Grabbing any vertebra tugs it in camera-plane 3D space while neighbors follow
/// with a smooth Gaussian falloff and underdamped elastic jelly spring physics.
#[derive(Debug, Clone, Default)]
pub struct SpineClay {
    pub target_offsets: HashMap<usize, [f32; 3]>,
    pub current_offsets: HashMap<usize, [f32; 3]>,
    velocities: HashMap<usize, [f32; 3]>,
}

impl SpineClay {
    pub fn offset(&self, id: usize) -> [f32; 3] {
        self.current_offsets.get(&id).copied().unwrap_or([0.0, 0.0, 0.0])
    }

    pub fn is_empty(&self) -> bool {
        self.target_offsets.is_empty() && self.current_offsets.is_empty()
    }

    /// Tug a single node (`grabbed_id`) by `world_delta`, bending neighboring spine
    /// vertebrae and attached side-strands with a Gaussian clay falloff.
    pub fn sculpt_tug(&mut self, proof: &ProofStrand, grabbed_id: usize, world_delta: [f32; 3]) {
        let Some(grabbed) = proof.nodes.get(grabbed_id) else {
            return;
        };
        let main_ids: Vec<usize> = proof
            .nodes
            .iter()
            .filter(|n| n.side_of.is_none())
            .map(|n| n.id)
            .collect();

        let add_delta = |map: &mut HashMap<usize, [f32; 3]>, id: usize, w: f32| {
            let e = map.entry(id).or_insert([0.0, 0.0, 0.0]);
            e[0] += world_delta[0] * w;
            e[1] += world_delta[1] * w;
            e[2] += world_delta[2] * w;
        };

        if let Some(parent_id) = grabbed.side_of {
            // Pulling a limb/side-strand moves it 100% and gently curves its parent vertebra!
            add_delta(&mut self.target_offsets, grabbed_id, 1.0);
            if let Some(p_pos) = main_ids.iter().position(|&id| id == parent_id) {
                for (i, &mid) in main_ids.iter().enumerate() {
                    let dist = (i as f32 - p_pos as f32).abs();
                    if dist <= 2.0 {
                        let w = 0.34 * (-((dist / 1.4).powi(2))).exp();
                        add_delta(&mut self.target_offsets, mid, w);
                    }
                }
            }
        } else if let Some(g_pos) = main_ids.iter().position(|&id| id == grabbed_id) {
            // Pulling a spine vertebra bends ±5 neighbors like warm clay (sigma = 2.2 hops)
            // and carries attached side-strands along at 72% weight.
            let sigma = 2.2_f32;
            let mut moved_parents: HashMap<usize, f32> = HashMap::new();
            for (i, &mid) in main_ids.iter().enumerate() {
                let dist = (i as f32 - g_pos as f32).abs();
                if dist <= 5.0 {
                    let w = (-((dist / sigma).powi(2))).exp();
                    add_delta(&mut self.target_offsets, mid, w);
                    moved_parents.insert(mid, w);
                }
            }
            for node in &proof.nodes {
                if let Some(pid) = node.side_of {
                    if let Some(&pw) = moved_parents.get(&pid) {
                        add_delta(&mut self.target_offsets, node.id, pw * 0.72);
                    }
                }
            }
        }
    }

    /// Advance underdamped elastic jelly springs (`dt` in seconds).
    /// Returns `true` while any node is still wobbling/settling.
    pub fn step_jelly(&mut self, dt: f32) -> bool {
        let dt = dt.clamp(0.001, 0.04);
        let stiffness = 145.0_f32;
        let damping = 14.2_f32; // ζ ≈ 0.59: soft tactile jelly bounce!

        let mut all_ids: Vec<usize> = self.target_offsets.keys().copied().collect();
        for &id in self.current_offsets.keys() {
            if !all_ids.contains(&id) {
                all_ids.push(id);
            }
        }
        let mut active = false;
        let mut to_prune = Vec::new();
        for id in all_ids {
            let tgt = self.target_offsets.get(&id).copied().unwrap_or([0.0; 3]);
            let cur = self.current_offsets.entry(id).or_insert([0.0; 3]);
            let vel = self.velocities.entry(id).or_insert([0.0; 3]);
            let mut energy = 0.0_f32;
            for axis in 0..3 {
                let disp = tgt[axis] - cur[axis];
                let acc = disp * stiffness - vel[axis] * damping;
                vel[axis] += acc * dt;
                cur[axis] += vel[axis] * dt;
                energy += disp.abs() + vel[axis].abs();
            }
            if energy > 0.25 {
                active = true;
            } else {
                *cur = tgt;
                *vel = [0.0; 3];
                if tgt == [0.0; 3] {
                    to_prune.push(id);
                }
            }
        }
        for id in to_prune {
            self.current_offsets.remove(&id);
            self.velocities.remove(&id);
            self.target_offsets.remove(&id);
        }
        active
    }

    /// Snap target clay back to zero so the spine springs smoothly back to its rest pose.
    pub fn reset(&mut self) {
        self.target_offsets.clear();
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Frame {
    pub w: f32,
    pub h: f32,
    pub t: f32,
    pub reduced_motion: bool,
    pub fold: FoldMode,
    /// 4D time cursor: only reveal nodes with index `<= time_cursor` (`None` = full proof).
    pub time_cursor: Option<usize>,
    /// Domain unfold: unfold ±4 nodes around this node into an open front arc.
    pub focus_domain: Option<usize>,
    /// Scan pulse `0.0..=1.0` lighting leaps, holes, and dead ends.
    pub scan: Option<f32>,
}

impl ProofStrand {
    pub fn is_flagged(node: &Node) -> bool {
        node.dead_end || node.open_hole || node.kind == NodeKind::Leap
    }

    pub fn next_dead_end_or_tip(&self, from: Option<usize>) -> Option<usize> {
        let start = from.map(|i| i + 1).unwrap_or(0);
        self.nodes
            .iter()
            .skip(start)
            .find(|n| n.dead_end)
            .or_else(|| self.nodes.iter().find(|n| n.dead_end))
            .or_else(|| self.nodes.last())
            .map(|n| n.id)
    }

    pub fn next_hole(&self, from: Option<usize>) -> Option<usize> {
        let start = from.map(|i| i + 1).unwrap_or(0);
        self.nodes
            .iter()
            .skip(start)
            .find(|n| n.open_hole || n.kind == NodeKind::Hole)
            .or_else(|| {
                self.nodes
                    .iter()
                    .find(|n| n.open_hole || n.kind == NodeKind::Hole)
            })
            .map(|n| n.id)
    }

    pub fn next_leap(&self, from: Option<usize>) -> Option<usize> {
        let start = from.map(|i| i + 1).unwrap_or(0);
        self.nodes
            .iter()
            .skip(start)
            .find(|n| n.kind == NodeKind::Leap)
            .or_else(|| self.nodes.iter().find(|n| n.kind == NodeKind::Leap))
            .map(|n| n.id)
    }
}

pub fn diff_proofs(primary: &ProofStrand, baseline: &ProofStrand) -> ProofDiff {
    let p_dead = primary.nodes.iter().filter(|n| n.dead_end).count() as i64;
    let b_dead = baseline.nodes.iter().filter(|n| n.dead_end).count() as i64;
    let n = primary.nodes.len().min(baseline.nodes.len());
    let mut first_divergence = None;
    for i in 0..n {
        let a = &primary.nodes[i];
        let b = &baseline.nodes[i];
        if a.tactic != b.tactic || a.dead_end != b.dead_end || a.kind != b.kind {
            first_divergence = Some((i, i, format!("`{}` vs `{}`", a.title, b.title)));
            break;
        }
    }
    if first_divergence.is_none() && primary.nodes.len() != baseline.nodes.len() {
        first_divergence = Some((
            n.min(primary.nodes.len().saturating_sub(1)),
            n.min(baseline.nodes.len().saturating_sub(1)),
            format!("{} steps vs {}", primary.nodes.len(), baseline.nodes.len()),
        ));
    }
    ProofDiff {
        baseline_label: baseline.source_label.clone(),
        node_delta: primary.nodes.len() as i64 - baseline.nodes.len() as i64,
        dead_end_delta: p_dead - b_dead,
        first_divergence,
    }
}

fn node_hue(node: &Node) -> PaletteHue {
    if node.dead_end {
        return PaletteHue::Core;
    }
    match node.kind {
        NodeKind::Root | NodeKind::Qed => PaletteHue::Verified,
        NodeKind::Auto | NodeKind::Bundle => PaletteHue::Neutral,
        NodeKind::Leap => PaletteHue::Authority,
        NodeKind::Split => PaletteHue::Foundations,
        NodeKind::Subgoal => PaletteHue::External,
        NodeKind::Hole => PaletteHue::Mutating,
    }
}

fn node_patina(node: &Node, is_frontier: bool) -> f32 {
    if is_frontier || node.dead_end || node.open_hole {
        1.0
    } else {
        match node.kind {
            NodeKind::Leap | NodeKind::Qed | NodeKind::Root => 0.88,
            NodeKind::Split | NodeKind::Subgoal => 0.68,
            NodeKind::Hole => 0.96,
            NodeKind::Auto | NodeKind::Bundle => 0.24,
        }
    }
}

fn node_ink(node: &Node) -> Ink {
    if node.dead_end {
        return Ink::Rubric;
    }
    match node.kind {
        NodeKind::Root => Ink::Ink,
        NodeKind::Auto | NodeKind::Bundle => Ink::Dim,
        NodeKind::Leap => Ink::Violet,
        NodeKind::Split => Ink::ApricotBright,
        NodeKind::Subgoal => Ink::Ink2,
        NodeKind::Hole => Ink::Apricot,
        NodeKind::Qed => Ink::Ink,
    }
}

pub(crate) fn attack_rings(proof: &ProofStrand, visible: impl Fn(usize) -> bool) -> Vec<Vec<usize>> {
    let mut opp_adj: HashMap<usize, Vec<usize>> = HashMap::new();
    for l in &proof.links {
        if l.style == LinkStyle::Opposes && visible(l.from) && visible(l.to) {
            opp_adj.entry(l.from).or_default().push(l.to);
        }
    }
    let mut opp_starts: Vec<usize> = opp_adj.keys().copied().collect();
    opp_starts.sort_unstable();
    for nexts in opp_adj.values_mut() {
        nexts.sort_unstable();
    }
    let mut cycle_rings: Vec<Vec<usize>> = Vec::new();
    let mut placed_cycle_nodes: HashSet<usize> = HashSet::new();
    for start in opp_starts {
        if placed_cycle_nodes.contains(&start) {
            continue;
        }
        let mut stack: Vec<(usize, Vec<usize>)> = vec![(start, vec![start])];
        let mut found: Option<Vec<usize>> = None;
        while let Some((cur, path)) = stack.pop() {
            if path.len() > 6 {
                continue;
            }
            if let Some(nexts) = opp_adj.get(&cur) {
                for &nxt in nexts {
                    if nxt == start && path.len() >= 2 {
                        found = Some(path.clone());
                        break;
                    } else if !path.contains(&nxt) && !placed_cycle_nodes.contains(&nxt) {
                        let mut p2 = path.clone();
                        p2.push(nxt);
                        stack.push((nxt, p2));
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        if let Some(cyc) = found {
            for &id in &cyc {
                placed_cycle_nodes.insert(id);
            }
            cycle_rings.push(cyc);
        }
    }
    cycle_rings
}

fn node_glyph(node: &Node) -> &'static str {
    if node.dead_end {
        return "✕";
    }
    match node.kind {
        NodeKind::Root => "●",
        NodeKind::Auto => "○",
        NodeKind::Leap => "◆",
        NodeKind::Split => "⑂",
        NodeKind::Bundle => "◉",
        NodeKind::Subgoal => "◈",
        NodeKind::Hole => "◇",
        NodeKind::Qed => "∎",
    }
}

pub fn layout_proof(proof: &ProofStrand, camera: &Camera, frame: &Frame) -> Scene {
    layout_shifted(
        proof,
        camera,
        frame,
        [0.0, 0.0, 0.0],
        1.0,
        true,
        true,
        None,
        None,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn layout_proof_with_clay(
    proof: &ProofStrand,
    camera: &Camera,
    frame: &Frame,
    clay: Option<&SpineClay>,
    counterfactual: Option<&CounterfactualState>,
    boundary: Option<&mut BoundaryState>,
    phase_field: Option<&PhaseField>,
    focused_loop: Option<&[usize]>,
) -> Scene {
    layout_shifted(
        proof,
        camera,
        frame,
        [0.0, 0.0, 0.0],
        1.0,
        true,
        true,
        clay,
        counterfactual,
        boundary,
        phase_field,
        focused_loop,
    )
}

pub fn layout_proof_compare(
    primary: &ProofStrand,
    baseline: &ProofStrand,
    diff: &ProofDiff,
    camera: &Camera,
    frame: &Frame,
) -> Scene {
    let mut scene = layout_shifted(
        primary,
        camera,
        frame,
        [0.0, -40.0, 220.0],
        1.0,
        true,
        true,
        None,
        None,
        None,
        None,
        None,
    );
    let base_scene = layout_shifted(
        baseline,
        camera,
        &Frame {
            focus_domain: None,
            scan: None,
            time_cursor: None,
            ..*frame
        },
        [0.0, 220.0, -340.0],
        0.55,
        false,
        false,
        None,
        None,
        None,
        None,
        None,
    );

    if let Some((p_id, b_id, ref reason)) = diff.first_divergence {
        let p_c = scene
            .items
            .iter()
            .find(|it| it.target == Some(Target::Node(p_id)))
            .map(|it| it.centre);
        let b_c = base_scene
            .items
            .iter()
            .find(|it| it.target == Some(Target::Node(b_id)))
            .map(|it| it.centre);
        if let (Some(pc), Some(bc)) = (p_c, b_c) {
            let mid = [(pc[0] + bc[0]) * 0.5, (pc[1] + bc[1]) * 0.5];
            scene.items.push(SceneItem {
                target: None,
                depth: -1000.0,
                alpha: 0.95,
                centre: mid,
                hit_radius: 0.0,
                drawings: vec![
                    Drawing::Path {
                        points: vec![pc, bc],
                        ink: Ink::ApricotBright,
                        alpha: 0.92,
                        width: 2.0,
                        dash: Some([5.0, 4.0]),
                    },
                    Drawing::Text {
                        at: [mid[0], mid[1] - 10.0],
                        text: format!("⚡ {reason}"),
                        ink: Ink::ApricotBright,
                        font: Font::Mono,
                        size: 11.0,
                        centered: true,
                    },
                ],
            });
        }
    }

    for mut item in base_scene.items {
        item.target = None;
        item.hit_radius = 0.0;
        scene.items.push(item);
    }
    scene.items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    scene
}

#[allow(clippy::too_many_arguments)]
fn layout_shifted(
    proof: &ProofStrand,
    camera: &Camera,
    frame: &Frame,
    shift: [f32; 3],
    alpha_scale: f32,
    draw_shore: bool,
    interactive: bool,
    clay: Option<&SpineClay>,
    counterfactual: Option<&CounterfactualState>,
    mut boundary: Option<&mut BoundaryState>,
    phase_field: Option<&PhaseField>,
    focused_loop: Option<&[usize]>,
) -> Scene {
    let cf_report = counterfactual
        .filter(|c| c.is_active())
        .map(|c| c.evaluate(proof))
        .unwrap_or_default();
    let cf_active = counterfactual.is_some_and(CounterfactualState::is_active);
    let mut items = Vec::new();
    let cutoff = frame
        .time_cursor
        .unwrap_or_else(|| proof.nodes.len().saturating_sub(1));

    let visible_nodes: Vec<&Node> = proof.nodes.iter().filter(|n| n.id <= cutoff).collect();
    let main_ids: Vec<usize> = visible_nodes
        .iter()
        .filter(|n| n.side_of.is_none())
        .map(|n| n.id)
        .collect();
    let n_main = main_ids.len().max(1);
    let total_main = proof.nodes.iter().filter(|n| n.side_of.is_none()).count().max(1);

    let terrain = phase_field
        .filter(|pf| pf.mode == crate::FloorMode::HodgeTerrain)
        .map(|pf| &pf.terrain);
    let floor_y = |x, z| terrain.map_or(PLAIN_Y, |t| t.floor(x, z));
    // 0. 3D reference shore grid.
    if draw_shore {
        let shore_alpha = if frame.scan.is_some() { 0.12 } else { 0.24 };
        let grid_x = [-1200.0_f32, -800.0, -400.0, 0.0, 400.0, 800.0, 1200.0];
        let grid_z = [-900.0_f32, -600.0, -300.0, 0.0, 300.0, 600.0, 900.0];
        let mut shore = Vec::new();
        for &gx in &grid_x {
            let p0 = project(camera, [gx, PLAIN_Y, -900.0], frame.w, frame.h);
            let p1 = project(camera, [gx, PLAIN_Y, 900.0], frame.w, frame.h);
            shore.push(Drawing::Path {
                points: vec![[p0.x, p0.y], [p1.x, p1.y]],
                ink: Ink::Rule,
                alpha: 0.75,
                width: 0.9,
                dash: None,
            });
        }
        for &gz in &grid_z {
            let p0 = project(camera, [-1200.0, PLAIN_Y, gz], frame.w, frame.h);
            let p1 = project(camera, [1200.0, PLAIN_Y, gz], frame.w, frame.h);
            shore.push(Drawing::Path {
                points: vec![[p0.x, p0.y], [p1.x, p1.y]],
                ink: Ink::Rule,
                alpha: 0.75,
                width: 0.9,
                dash: None,
            });
        }
        items.push(SceneItem {
            target: None,
            depth: 10_000.0,
            alpha: shore_alpha,
            centre: [frame.w * 0.5, frame.h * 0.85],
            hit_radius: 0.0,
            drawings: shore,
        });

        // 0b. Ashby Phase-Space Attractor Landscape on `PLAIN_Y` (low-luminance floor field:
        //     gravity wells, chiral curl vortex rings, separatrix entropy ridge, laminar chevrons).
        if let Some(t) = terrain {
            let shore = items.last_mut().unwrap();
            shore.alpha = 1.0;
            shore.drawings = vec![Drawing::Terrain {
                terrain: t.clone(),
                camera: *camera,
                size: [frame.w, frame.h],
            }];
        } else if let Some(pf) = phase_field.filter(|pf| pf.mode == crate::FloorMode::Ashby2D) {
            let mut field_drawings = Vec::new();

            // Gravity Wells (Qed basins): subtle dark emerald-basalt depression rings + inward ticks.
            for &([wx, wz], mag) in &pf.wells {
                for &r in &[140.0_f32, 230.0] {
                    let mut ring = Vec::with_capacity(21);
                    for i in 0..=20 {
                        let a = std::f32::consts::TAU * (i as f32 / 20.0);
                        let p = project(
                            camera,
                            [wx + r * a.cos(), PLAIN_Y, wz + r * a.sin()],
                            frame.w,
                            frame.h,
                        );
                        ring.push([p.x, p.y]);
                    }
                    field_drawings.push(Drawing::HexPath {
                        points: ring,
                        hex: edge_hex(PaletteHue::Verified),
                        alpha: 0.22 * mag,
                        width: 1.0,
                        dash: Some([5.0, 5.0]),
                    });
                }
            }

            // Limit-Cycle Curl Vortices (Hold / 3-cycle paradoxes): concentric chiral floor arcs!
            for &([vx, vz], mag) in &pf.vortices {
                let spin = if frame.reduced_motion { 0.0 } else { frame.t * 0.35 };
                for (ri, &r) in [110.0_f32, 185.0, 260.0].iter().enumerate() {
                    for arc_i in 0..3 {
                        let base_a = spin + arc_i as f32 * (std::f32::consts::TAU / 3.0) + ri as f32 * 0.4;
                        let mut arc = Vec::with_capacity(10);
                        for s in 0..=8 {
                            let a = base_a + (s as f32 / 8.0) * 1.25;
                            let p = project(
                                camera,
                                [vx + r * a.cos(), PLAIN_Y, vz + r * a.sin()],
                                frame.w,
                                frame.h,
                            );
                            arc.push([p.x, p.y]);
                        }
                        field_drawings.push(Drawing::HexPath {
                            points: arc,
                            hex: edge_hex(PaletteHue::Core),
                            alpha: (0.34 - ri as f32 * 0.07) * mag,
                            width: 1.3,
                            dash: None,
                        });
                    }
                }
            }

            // Laminar flow vectors & Separatrix entropy ridges across active cells.
            for cell in &pf.cells {
                if cell.density < 0.28 {
                    continue;
                }
                let speed = cell.vx.hypot(cell.vz);
                if speed > 0.12 {
                    let len = (speed * 58.0).clamp(18.0, 62.0);
                    let ux = cell.vx / speed;
                    let uz = cell.vz / speed;
                    let p0 = project(camera, [cell.x, PLAIN_Y, cell.z], frame.w, frame.h);
                    let p1 = project(
                        camera,
                        [cell.x + ux * len, PLAIN_Y, cell.z + uz * len],
                        frame.w,
                        frame.h,
                    );
                    let is_ridge = cell.entropy > 0.56;
                    let hex = if is_ridge {
                        edge_hex(PaletteHue::Mutating) // Amber separatrix tipping ridge!
                    } else if cell.curl.abs() > 0.45 {
                        edge_hex(PaletteHue::Core)
                    } else if cell.well > 0.40 {
                        edge_hex(PaletteHue::Verified)
                    } else {
                        0x4e5a4a
                    };
                    field_drawings.push(Drawing::HexPath {
                        points: vec![[p0.x, p0.y], [p1.x, p1.y]],
                        hex,
                        alpha: if is_ridge { 0.48 } else { 0.24 },
                        width: if is_ridge { 1.4 } else { 0.9 },
                        dash: if is_ridge { Some([3.0, 3.0]) } else { None },
                    });
                }
            }

            items.push(SceneItem {
                target: None,
                depth: 9_600.0,
                alpha: if frame.scan.is_some() { 0.35 } else { 0.85 } * alpha_scale,
                centre: [frame.w * 0.5, frame.h * 0.85],
                hit_radius: 0.0,
                drawings: field_drawings,
            });
        }
    }

    let use_fold = match frame.fold {
        FoldMode::Auto => total_main > 13,
        FoldMode::Folded => true,
        FoldMode::Extended => false,
    };

    let focus_range: Option<(usize, usize)> = frame.focus_domain.and_then(|fid| {
        let pos = main_ids.iter().position(|&id| id == fid)?;
        Some((pos.saturating_sub(4), (pos + 4).min(n_main.saturating_sub(1))))
    });

    // 1. Position nodes:
    //    - Multi-act traces (`> 20` nodes in Auto/Folded mode): Stratified Quaternary Meta-Chassis
    //      (Disjoint Epoch Bays along X + 4 Cybernetic Control Strata along Y + local α-helices/β-fans).
    //    - Short traces (`<= 20` nodes) or Domain Unfold / Extended: Open catenary / local focus arc.
    let use_chassis = use_fold && focus_range.is_none() && proof.nodes.len() > 20;
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();

    if use_chassis {
        let visible_set: HashSet<usize> = visible_nodes.iter().map(|n| n.id).collect();
        let (bays, chassis_pos) = build_meta_chassis(proof, &visible_set, shift);
        positions = chassis_pos;

        // Render curved amphitheater Bay Floor Plates on `PLAIN_Y` + curved Stratum horizon arcs!
        if draw_shore && !bays.is_empty() {
            let mut chassis_guides = Vec::new();
            for (stratum, tag) in [
                (ControlStratum::Tribunal, "S3 · CROWN"),
                (ControlStratum::Regulator, "S2 · CANOPY"),
                (ControlStratum::Worker, "S1 · DECK"),
            ] {
                let sy = stratum.world_y() + shift[1];
                let arc3d: Vec<[f32; 3]> = bays
                    .iter()
                    .map(|b| {
                        [
                            b.center_x - b.normal[0] * 190.0,
                            sy,
                            b.center_z - b.normal[1] * 190.0,
                        ]
                    })
                    .collect();
                let (pts, _) = project_polyline_clipped(camera, &arc3d, frame.w, frame.h);
                if pts.len() >= 2 {
                    chassis_guides.push(Drawing::HexPath {
                        points: pts.clone(),
                        hex: 0x333b2a,
                        alpha: 0.35,
                        width: 0.85,
                        dash: Some([4.0, 6.0]),
                    });
                    chassis_guides.push(Drawing::Text {
                        at: [pts[0][0] + 44.0, pts[0][1] - 5.0],
                        text: tag.into(),
                        ink: Ink::Faint,
                        font: Font::Mono,
                        size: 9.0,
                        centered: false,
                    });
                }
            }
            for bay in &bays {
                let hw = bay.half_width * 0.92;
                let hd = 195.0_f32;
                let t = bay.tangent;
                let n = bay.normal;
                let corner3d = |s_t: f32, s_n: f32| -> [f32; 3] {
                    [
                        bay.center_x + t[0] * s_t * hw + n[0] * s_n * hd,
                        floor_y(
                            bay.center_x + t[0] * s_t * hw + n[0] * s_n * hd,
                            bay.center_z + t[1] * s_t * hw + n[1] * s_n * hd,
                        ),
                        bay.center_z + t[1] * s_t * hw + n[1] * s_n * hd,
                    ]
                };
                let corners = [
                    project(camera, corner3d(-1.0, -1.0), frame.w, frame.h),
                    project(camera, corner3d(1.0, -1.0), frame.w, frame.h),
                    project(camera, corner3d(1.0, 1.0), frame.w, frame.h),
                    project(camera, corner3d(-1.0, 1.0), frame.w, frame.h),
                ];
                let poly: Vec<[f32; 2]> = corners.iter().map(|p| [p.x, p.y]).collect();
                chassis_guides.push(Drawing::Poly {
                    points: poly,
                    fill_hex: if bay.is_settled { 0x0d120e } else { 0x161210 },
                    fill_alpha: 0.55,
                    stroke_hex: Some(if bay.is_settled { 0x262e22 } else { 0x5c4734 }),
                    stroke_alpha: 0.65,
                    stroke_width: 0.9,
                });
                let lbl_3d = corner3d(0.0, 1.22);
                let lbl_p = project(camera, lbl_3d, frame.w, frame.h);
                chassis_guides.push(Drawing::Text {
                    at: [lbl_p.x, lbl_p.y],
                    text: bay.label.clone(),
                    ink: if bay.is_settled { Ink::Faint } else { Ink::Apricot },
                    font: Font::Mono,
                    size: 9.5,
                    centered: true,
                });
            }
            items.push(SceneItem {
                target: None,
                depth: 9_800.0,
                alpha: if frame.scan.is_some() { 0.25 } else { 0.78 } * alpha_scale,
                centre: [frame.w * 0.5, frame.h * 0.5],
                hit_radius: 0.0,
                drawings: chassis_guides,
            });
        }
    } else {
        for (idx, &node_id) in main_ids.iter().enumerate() {
            let u = if total_main <= 1 {
                0.5
            } else {
                idx as f32 / (total_main - 1) as f32
            };
            let node = &proof.nodes[node_id];
            let sway = if frame.reduced_motion {
                0.0
            } else {
                10.0 * (frame.t * 1.4 + idx as f32 * 0.7).sin()
            };

            let raw = if let Some((fs, fe)) = focus_range {
                if idx >= fs && idx <= fe {
                    let span = (fe - fs).max(1) as f32;
                    let fu = (idx - fs) as f32 / span;
                    [
                        (fu - 0.5) * 1500.0,
                        LOOK_Y + 90.0 - 140.0 * (1.0 - (2.0 * fu - 1.0).powi(2)) + sway,
                        260.0 - (fu - 0.5).abs() * 140.0,
                    ]
                } else {
                    [
                        (u - 0.5) * 1420.0,
                        LOOK_Y + 140.0 - u * 220.0,
                        -480.0 + (0.5 - u) * 320.0,
                    ]
                }
            } else {
                let catenary = -210.0 * (1.0 - (2.0 * u - 1.0).powi(2));
                let hole_sag = if node.open_hole { -120.0 } else { 0.0 };
                [
                    (u - 0.5) * 1780.0,
                    LOOK_Y + 80.0 + catenary + hole_sag + sway,
                    (0.5 - u) * 880.0,
                ]
            };
            positions.insert(node_id, [raw[0] + shift[0], raw[1] + shift[1], raw[2] + shift[2]]);
        }

        // 1b. Side-strands (subgoals & dead-end exploratory branches).
        let mut side_counts: HashMap<usize, usize> = HashMap::new();
        for node in &visible_nodes {
            if let Some(parent_id) = node.side_of {
                let pp = positions.get(&parent_id).copied().unwrap_or([0.0, LOOK_Y, 0.0]);
                let k = side_counts.entry(parent_id).or_insert(0);
                let sign = if (*k).is_multiple_of(2) { 1.0 } else { -1.0 };
                let step = (*k / 2 + 1) as f32;
                *k += 1;
                positions.insert(
                    node.id,
                    [
                        pp[0] + 150.0 * step,
                        pp[1] + 240.0 * sign * step,
                        pp[2] + 200.0 * sign,
                    ],
                );
            }
        }
    }

    // 1c. Detect directed `Opposes` cycles (e.g. Condorcet 3-cycles) and open them into
    //     a tilted equilateral orbital ring physically orbiting the amber `Hole` airlock!
    let cycle_rings = attack_rings(proof, |i| positions.contains_key(&i));
    let cycle_ring: Vec<usize> = cycle_rings.iter().flatten().copied().collect();
    if !cycle_rings.is_empty() {
        let base_hub = visible_nodes
            .iter()
            .rev()
            .find(|n| n.open_hole)
            .and_then(|h| positions.get(&h.id).copied())
            .unwrap_or([0.0, LOOK_Y, 0.0]);
        let n_rings = cycle_rings.len();
        for (ri, ring) in cycle_rings.iter().enumerate() {
            let flank = if n_rings == 1 {
                0.0_f32
            } else {
                ((ri as f32) - (n_rings as f32 - 1.0) * 0.5) * 420.0
            };
            let hub = [
                base_hub[0] + flank,
                if use_chassis {
                    ControlStratum::Tribunal.world_y() + shift[1]
                } else {
                    base_hub[1] + 40.0
                },
                base_hub[2],
            ];
            let r = if ring.len() >= 3 { 225.0_f32 } else { 150.0_f32 };
            let k = ring.len() as f32;
            for (i, &cid) in ring.iter().enumerate() {
                let ang = std::f32::consts::TAU * (i as f32 / k) - std::f32::consts::FRAC_PI_2;
                // Strictly horizontal chiral rotor (parallel to X-Z floor, normal = +Y) so
                // Y stays bounded strictly inside S3 · CROWN and never spikes out the top bezel!
                let lx = r * ang.cos();
                let lz = r * ang.sin();
                positions.insert(cid, [hub[0] + lx, hub[1], hub[2] + lz]);
            }
        }
    }

    // 1d. Apply Spore-style soft-jelly clay sculpt offsets!
    if let Some(clay) = clay {
        for (&id, pos) in positions.iter_mut() {
            let off = clay.offset(id);
            pos[0] += off[0];
            pos[1] += off[1];
            pos[2] += off[2];
        }
    }

    let in_focus = |node_id: usize| -> bool {
        let Some((fs, fe)) = focus_range else {
            return true;
        };
        main_ids
            .iter()
            .position(|&id| id == node_id)
            .is_some_and(|idx| idx >= fs && idx <= fe)
    };

    // Hydrogen-bond struts between adjacent helical turns in folded mode.
    if use_fold && focus_range.is_none() && main_ids.len() > 7 {
        let mut hbonds = Vec::new();
        for i in 0..main_ids.len().saturating_sub(6) {
            if !i.is_multiple_of(2) {
                continue;
            }
            let pa = project(camera, positions[&main_ids[i]], frame.w, frame.h);
            let pb = project(camera, positions[&main_ids[i + 6]], frame.w, frame.h);
            hbonds.push(Drawing::Path {
                points: vec![[pa.x, pa.y], [pb.x, pb.y]],
                ink: Ink::Faint,
                alpha: 0.35,
                width: 0.9,
                dash: Some([2.0, 5.0]),
            });
        }
        items.push(SceneItem {
            target: None,
            depth: 5000.0,
            alpha: if frame.scan.is_some() { 0.15 } else { 0.55 } * alpha_scale,
            centre: [frame.w * 0.5, frame.h * 0.5],
            hit_radius: 0.0,
            drawings: hbonds,
        });
    }

    let scan_alpha = |node: &Node, u_pos: f32| -> f32 {
        let base = if let Some(p) = frame.scan {
            if ProofStrand::is_flagged(node) {
                if frame.reduced_motion || p >= u_pos - 0.08 {
                    1.0
                } else {
                    0.35
                }
            } else {
                0.18
            }
        } else {
            0.94
        };
        let f = if in_focus(node.id) { 1.0 } else { 0.20 };
        base * f * alpha_scale
    };

    // 2. Main cord segments.
    for pair in main_ids.windows(2) {
        let a = &proof.nodes[pair[0]];
        let b = &proof.nodes[pair[1]];
        let pa = positions[&a.id];
        let pb = positions[&b.id];
        let seg_focus = if in_focus(a.id) && in_focus(b.id) {
            1.0
        } else {
            0.18
        };
        let seg_alpha = (if frame.scan.is_some() {
            if ProofStrand::is_flagged(a) || ProofStrand::is_flagged(b) {
                0.95
            } else {
                0.18
            }
        } else {
            0.88
        }) * seg_focus
            * alpha_scale;

        let sag = if a.open_hole || b.open_hole {
            140.0
        } else if use_fold {
            18.0
        } else {
            48.0
        };
        let seg_hue = if b.dead_end || a.dead_end {
            PaletteHue::Core
        } else if b.open_hole || a.open_hole {
            PaletteHue::Mutating
        } else if b.kind == NodeKind::Leap || a.kind == NodeKind::Leap {
            PaletteHue::Authority
        } else if b.kind == NodeKind::Subgoal || b.kind == NodeKind::Split {
            PaletteHue::Foundations
        } else {
            PaletteHue::Neutral
        };
        let seg_hex = edge_hex(seg_hue);
        let width = (1.4 + (b.weight as f32 / 10.0).min(3.0)).clamp(1.4, 4.4);

        let sample = |oy: f32, oz: f32| -> (Vec<[f32; 2]>, f32) {
            let steps = 10;
            let mut pts3 = Vec::with_capacity(steps + 1);
            for i in 0..=steps {
                let s = i as f32 / steps as f32;
                let droop = -sag * 4.0 * s * (1.0 - s);
                pts3.push([
                    pa[0] + (pb[0] - pa[0]) * s,
                    pa[1] + (pb[1] - pa[1]) * s + droop + oy * 4.0 * s * (1.0 - s),
                    pa[2] + (pb[2] - pa[2]) * s + oz * 4.0 * s * (1.0 - s),
                ]);
            }
            project_polyline_clipped(camera, &pts3, frame.w, frame.h)
        };

        let mut drawings = Vec::new();
        let (pts, depth) = sample(0.0, 0.0);
        if pts.len() < 2 {
            continue;
        }
        let centre = pts[pts.len() / 2];

        if b.dead_end {
            for &(oy, oz) in &[(70.0, 42.0), (0.0, 0.0), (-70.0, -42.0)] {
                let (fpts, _) = sample(oy, oz);
                drawings.push(Drawing::HexPath {
                    points: fpts,
                    hex: edge_hex(PaletteHue::Core),
                    alpha: 0.92,
                    width: 1.6,
                    dash: None,
                });
            }
        } else {
            let (gpts, _) = sample(0.0, 0.0);
            drawings.push(Drawing::HexPath {
                points: gpts,
                hex: seg_hex,
                alpha: 0.16,
                width: width + 6.0,
                dash: None,
            });
            drawings.push(Drawing::HexPath {
                points: pts.clone(),
                hex: seg_hex,
                alpha: 0.92,
                width,
                dash: None,
            });
            if !frame.reduced_motion && frame.scan.is_none() {
                let phase = (frame.t * 0.42 + (a.id as f32) * 0.19).rem_euclid(1.0);
                if let Some([p0, p1]) = fixed_length_particle(&pts, phase, 14.0) {
                    drawings.push(Drawing::HexPath {
                        points: vec![p0, p1],
                        hex: 0xf4f7ec,
                        alpha: 0.92,
                        width: width + 1.2,
                        dash: None,
                    });
                }
            }
        }

        items.push(SceneItem {
            target: None,
            depth,
            alpha: seg_alpha,
            centre,
            hit_radius: 0.0,
            drawings,
        });
    }

    // 3. Side-strand braids (subgoals & dead-end search branches).
    for node in &visible_nodes {
        if let Some(pid) = node.side_of {
            let Some(&pa) = positions.get(&pid) else {
                continue;
            };
            let pb = positions[&node.id];
            let p_a = project(camera, pa, frame.w, frame.h);
            let p_b = project(camera, pb, frame.w, frame.h);
            let mid = [
                (pa[0] + pb[0]) * 0.5,
                (pa[1] + pb[1]) * 0.5 + 40.0,
                (pa[2] + pb[2]) * 0.5,
            ];
            let p_m = project(camera, mid, frame.w, frame.h);
            let mut drawings = Vec::new();
            if node.dead_end {
                for &dy in &[-10.0_f32, 0.0, 10.0] {
                    drawings.push(Drawing::Path {
                        points: vec![[p_a.x, p_a.y], [p_m.x, p_m.y + dy], [p_b.x, p_b.y + dy * 1.4]],
                        ink: Ink::Rubric,
                        alpha: 0.85,
                        width: 1.3,
                        dash: Some([4.0, 3.0]),
                    });
                }
            } else {
                drawings.push(Drawing::Path {
                    points: vec![[p_a.x, p_a.y], [p_m.x, p_m.y], [p_b.x, p_b.y]],
                    ink: node_ink(node),
                    alpha: 0.85,
                    width: 1.6,
                    dash: None,
                });
            }
            items.push(SceneItem {
                target: None,
                depth: p_m.depth,
                alpha: scan_alpha(node, 0.5),
                centre: [p_m.x, p_m.y],
                hit_radius: 0.0,
                drawings,
            });
        }
    }

    // 3b. Cross-strand generic links (`supports` / `opposes` — e.g. Dung mutual-attack cycles).
    use crate::game_prov::ApuMoveKind::{Delaying, PrimaryWinning, SecondaryWinning};
    let focus_moves = frame.focus_domain.filter(|&i| i < proof.nodes.len()).map(|i| {
        crate::game_prov::Game::new(proof)
            .paths(i, true)
            .into_iter()
            .map(|(a, b, k)| ((b, a), k))
            .collect::<std::collections::BTreeMap<_, _>>()
    });
    let hold_details = crate::diagnostics::hold_details(proof);
    for link in &proof.links {
        let (Some(&pa), Some(&pb)) = (positions.get(&link.from), positions.get(&link.to)) else {
            continue;
        };
        let movement = focus_moves
            .as_ref()
            .and_then(|m| m.get(&(link.from, link.to)))
            .copied();
        if focus_moves.is_some() && movement.is_none() {
            continue;
        }
        let is_mutual = proof
            .links
            .iter()
            .any(|other| other.from == link.to && other.to == link.from);
        let bow_sign = if is_mutual && link.from > link.to {
            -1.0_f32
        } else {
            1.0_f32
        };
        let lift = match link.style {
            LinkStyle::Opposes => 115.0 * bow_sign,
            LinkStyle::Supports => 80.0 * bow_sign,
        };
        let lift = match movement {
            Some(PrimaryWinning) => 0.,
            Some(Delaying) => -75.,
            _ => lift,
        };
        let z_bow = if movement == Some(PrimaryWinning) {
            0.
        } else if is_mutual {
            55.0 * bow_sign
        } else {
            20.0
        };
        let steps = 12;
        let mut pts = Vec::with_capacity(steps + 1);
        let mut dsum = 0.0;
        for i in 0..=steps {
            let s = i as f32 / steps as f32;
            let arch = 4.0 * s * (1.0 - s);
            let p = [
                pa[0] + (pb[0] - pa[0]) * s,
                pa[1] + (pb[1] - pa[1]) * s + lift * arch,
                pa[2] + (pb[2] - pa[2]) * s + z_bow * arch,
            ];
            let proj = project(camera, p, frame.w, frame.h);
            pts.push([proj.x, proj.y]);
            dsum += proj.depth;
        }
        let is_bridge = cf_active && cf_report.bridge_links.contains(&(link.from, link.to));
        let from_eff = cf_report
            .node_effects
            .get(&link.from)
            .copied()
            .unwrap_or(CounterfactualEffect::Unaffected);
        let to_eff = cf_report
            .node_effects
            .get(&link.to)
            .copied()
            .unwrap_or(CounterfactualEffect::Unaffected);
        let shattered_arc = cf_active
            && link.style == LinkStyle::Opposes
            && matches!(
                from_eff,
                CounterfactualEffect::Poisoned | CounterfactualEffect::Collapsed
            );
        let winning_arc = cf_active
            && from_eff == CounterfactualEffect::Resolved
            && (to_eff == CounterfactualEffect::Collapsed || to_eff == CounterfactualEffect::Resolved);
        let hex = if winning_arc {
            0x4be39a // Emerald winning resolution / defeat arc!
        } else if shattered_arc {
            0x4b554b // Ghosted shattered cycle segment
        } else if is_bridge {
            0xffb885 // High-luminance amber counterfactual shockwave bridge!
        } else {
            match link.style {
                LinkStyle::Opposes => edge_hex(PaletteHue::Core),
                LinkStyle::Supports => edge_hex(PaletteHue::Verified),
            }
        };
        let pulse = if frame.reduced_motion {
            0.9
        } else {
            // Calm, deliberate breathing glow (0.85 rad/s — never strobes or blurs!).
            0.74 + 0.24 * (frame.t * 0.85 + link.from as f32 * 0.6).sin().abs()
        };
        let mut drawings = vec![
            // Depth-jump dark halo underlay (`#090b09`) carves a crisp gap across background arcs!
            Drawing::HexPath {
                points: pts.clone(),
                hex: Ink::Paper.hex(),
                alpha: if shattered_arc { 0.20 } else { 0.94 },
                width: if winning_arc || is_bridge {
                    7.4
                } else {
                    match link.style {
                        LinkStyle::Opposes => 6.4,
                        LinkStyle::Supports => 5.4,
                    }
                },
                dash: None,
            },
            Drawing::HexPath {
                points: pts.clone(),
                hex,
                alpha: if shattered_arc {
                    0.20
                } else if winning_arc || is_bridge {
                    1.0
                } else {
                    match link.style {
                        LinkStyle::Opposes => pulse,
                        LinkStyle::Supports => 0.88,
                    }
                },
                width: if shattered_arc {
                    1.1
                } else if winning_arc || is_bridge {
                    3.2
                } else {
                    match link.style {
                        LinkStyle::Opposes => 2.5,
                        LinkStyle::Supports => 1.8,
                    }
                },
                dash: if shattered_arc {
                    Some([2.0, 6.0])
                } else if winning_arc {
                    None
                } else {
                    match link.style {
                        LinkStyle::Opposes => Some([7.0, 4.0]),
                        LinkStyle::Supports => None,
                    }
                },
            },
        ];
        // Directional chevron arrowhead at `s = 0.62` so directed 3-cycles read unmistakably!
        let tip_i = (steps * 62 / 100).clamp(1, steps);
        let tip = pts[tip_i];
        let prev = pts[tip_i - 1];
        let dx = tip[0] - prev[0];
        let dy = tip[1] - prev[1];
        let dlen = dx.hypot(dy).max(1e-4);
        let ux = dx / dlen;
        let uy = dy / dlen;
        let head_len = 9.5_f32;
        let spread = 0.48_f32; // ~27 deg
        let wing = |sgn: f32| -> [f32; 2] {
            let cs = spread.cos();
            let sn = sgn * spread.sin();
            let rx = ux * cs - uy * sn;
            let ry = ux * sn + uy * cs;
            [tip[0] - rx * head_len, tip[1] - ry * head_len]
        };
        drawings.push(Drawing::HexPath {
            points: vec![wing(1.0), tip, wing(-1.0)],
            hex,
            alpha: 0.96,
            width: 2.2,
            dash: None,
        });
        if !frame.reduced_motion {
            // Slow, legible 0.18 cycles/s laminar pulse so each directed claim is easy to follow.
            let phase = (frame.t * 0.18 + link.from as f32 * 0.29).rem_euclid(1.0);
            if let Some([p0, p1]) = fixed_length_particle(&pts, phase, 14.0) {
                drawings.push(Drawing::HexPath {
                    points: vec![p0, p1],
                    hex: 0xf4f7ec,
                    alpha: 0.92,
                    width: 2.6,
                    dash: None,
                });
            }
        }
        if let Some(kind) = movement {
            let (width, alpha) = match kind {
                PrimaryWinning => (2.6, 1.),
                SecondaryWinning => (0.7, 0.23),
                Delaying => (1.3, 0.48),
                _ => (1.7, 0.75),
            };
            drawings.truncate(3);
            for (i, draw) in drawings.iter_mut().enumerate() {
                if let Drawing::HexPath {
                    width: w,
                    alpha: a,
                    dash,
                    ..
                } = draw
                {
                    *w = if i == 0 { width + 4. } else { width };
                    *a = alpha;
                    if kind != crate::game_prov::ApuMoveKind::Drawing {
                        *dash = None
                    }
                }
            }
        }
        let centre = pts[pts.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / (steps + 1) as f32 - 20.0,
            alpha: alpha_scale,
            centre,
            hit_radius: 0.0,
            drawings,
        });
    }

    // 4. Outposts + bundled drop-tethers (Holten-style straightening, β = 0.78) + Δz halos.
    let mut outpost_pos: HashMap<usize, [f32; 3]> = HashMap::new();
    let mut comp_sums: HashMap<&str, ([f32; 3], usize)> = HashMap::new();
    for (idx, outpost) in proof.outposts.iter().enumerate() {
        let Some(anchor_tether) = proof
            .tethers
            .iter()
            .find(|t| t.outpost_id == outpost.id && positions.contains_key(&t.node_id))
        else {
            continue;
        };
        let anchor = positions[&anchor_tether.node_id];
        let side = if idx.is_multiple_of(2) { 1.0 } else { -1.0 };
        let pos = [
            anchor[0] + 100.0 * side,
            (anchor[1] - 400.0).max(PLAIN_Y + 90.0)
                + (floor_y(anchor[0] + 100.0 * side, anchor[2] + 500.0 * side) - PLAIN_Y),
            anchor[2] + 500.0 * side,
        ];
        outpost_pos.insert(outpost.id, pos);
        let entry = comp_sums.entry(outpost.library.as_str()).or_insert(([0.0; 3], 0));
        entry.0[0] += pos[0];
        entry.0[1] += pos[1];
        entry.0[2] += pos[2];
        entry.1 += 1;
    }
    if let Some(audit) = phase_field.and_then(|f| f.overlay.as_ref()) {
        let mut marks = vec![];
        let foot = |t: Target| {
            let pos = match t {
                Target::Node(i) => positions.get(&i),
                Target::Outpost(i) => outpost_pos.get(&i),
            }?;
            Some([pos[0], floor_y(pos[0], pos[2]), pos[2]])
        };
        let mut drawn = HashSet::new();
        let mut strut = |from, to, ink, width| {
            if !drawn.insert((from, to)) {
                return;
            }
            let (Some(a), Some(b)) = (foot(from), foot(to)) else {
                return;
            };
            let line: Vec<_> = (0..=48)
                .map(|i| {
                    let u = i as f32 / 48.0;
                    let x = a[0] + (b[0] - a[0]) * u;
                    let z = a[2] + (b[2] - a[2]) * u;
                    [x, floor_y(x, z), z]
                })
                .collect();
            let (points, _) = project_polyline_clipped(camera, &line, frame.w, frame.h);
            let p = project(camera, a, frame.w, frame.h);
            marks.push(Drawing::Path {
                points,
                ink,
                alpha: 0.8,
                width,
                dash: Some([5., 3.]),
            });
            marks.push(Drawing::Dot {
                at: [p.x, p.y],
                radius: 3.0 * width,
                ink,
            });
        };
        // A cycle arc can also be a resurrection path. Paint the
        // resolution only once, with priority over the hazard stroke.
        for (gate, product) in &audit.hold_tie_breakers {
            for fix in product.atoms() {
                let (a, b) = match *fix {
                    crate::Resolution::Pin(i) => (i, *gate),
                    crate::Resolution::Edge(i, j) => (i, j),
                };
                strut(Target::Node(a), Target::Node(b), Ink::Violet, 1.3);
            }
        }
        for (v, product) in &audit.keystones {
            for &t in product.atoms() {
                strut(t, Target::Node(*v), Ink::Apricot, 1.4);
            }
        }
        for (t, live) in &audit.resurrection_hazards {
            for &v in live {
                strut(*t, Target::Node(v), Ink::Rubric, 1.9);
            }
        }
        items.push(SceneItem {
            target: None,
            depth: 9000.,
            alpha: alpha_scale,
            centre: [0., 0.],
            hit_radius: 0.,
            drawings: marks,
        });
    }

    let comp_hubs: HashMap<&str, [f32; 3]> = comp_sums
        .into_iter()
        .map(|(k, (s, c))| {
            let inv = 1.0 / c.max(1) as f32;
            (
                k,
                [s[0] * inv, (s[1] * inv + 190.0).max(PLAIN_Y + 220.0), s[2] * inv],
            )
        })
        .collect();

    for tether in &proof.tethers {
        let (Some(&pa), Some(&pb)) = (
            positions.get(&tether.node_id),
            outpost_pos.get(&tether.outpost_id),
        ) else {
            continue;
        };
        let outpost = &proof.outposts[tether.outpost_id];
        let is_poisoned_outpost =
            counterfactual.is_some_and(|c| c.poisoned_outposts.contains(&tether.outpost_id));
        let in_loop = focused_loop.is_some_and(|lp| lp.contains(&tether.node_id));
        let near_frontier = cutoff.saturating_sub(tether.node_id) <= 6;
        let is_active_tether = is_poisoned_outpost
            || in_loop
            || tether.dead_end
            || (focus_range.is_some() && in_focus(tether.node_id))
            || (focus_range.is_none() && (proof.outposts.len() <= 6 || near_frontier));

        // Route outpost tethers via a low S0 "Floor Bus" (`y_bus = PLAIN_Y + 75.0`):
        // drop vertically inside the node's own bay, glide along the floor bus to the
        // compartment hub, and land cleanly on the pad — zero mid-air diagonal spiderweb!
        let y_bus = PLAIN_Y + 75.0;
        let hub = comp_hubs.get(outpost.library.as_str()).copied().unwrap_or([
            (pa[0] + pb[0]) * 0.5,
            y_bus,
            (pa[2] + pb[2]) * 0.5,
        ]);
        let drop_pt = [pa[0], y_bus, pa[2]];
        let bus_hub = [hub[0], y_bus, hub[2]];
        let curve3d = holten_bundle_points(&[pa, drop_pt, bus_hub, pb], 0.88, 10);
        let (pts2d, avg_depth) = project_polyline_clipped(camera, &curve3d, frame.w, frame.h);
        if pts2d.len() < 2 {
            continue;
        }
        let alpha = if is_poisoned_outpost || in_loop || tether.dead_end {
            0.85 * alpha_scale
        } else if is_active_tether {
            0.22 * alpha_scale
        } else {
            0.12 * alpha_scale
        };
        let mut drawings = Vec::new();
        // 2px `#090b09` depth-jump halo behind active drop-cords so crossings stay crisp!
        if is_active_tether {
            drawings.push(Drawing::HexPath {
                points: pts2d.clone(),
                hex: Ink::Paper.hex(),
                alpha: 0.90,
                width: 4.4,
                dash: None,
            });
        }
        drawings.push(Drawing::Path {
            points: pts2d.clone(),
            ink: if tether.dead_end || is_poisoned_outpost {
                Ink::Rubric
            } else {
                Ink::Apricot
            },
            alpha: 0.85,
            width: if is_active_tether { 1.35 } else { 0.95 },
            dash: if tether.dead_end { Some([4.0, 4.0]) } else { None },
        });
        items.push(SceneItem {
            target: None,
            depth: avg_depth,
            alpha,
            centre: pts2d[pts2d.len() / 2],
            hit_radius: 0.0,
            drawings,
        });
    }

    // Rank floor outposts by Visual Worth when > 6 outposts exist so only Top-4 non-overlapping
    // outposts show full labels while others show compact compartment sigils (`F1`, `Q2`, `L1`).
    let dense_outposts = proof.outposts.len() > 6;
    let mut outpost_vw: Vec<(usize, f32)> = proof
        .outposts
        .iter()
        .filter(|o| outpost_pos.contains_key(&o.id))
        .map(|o| {
            let mut vw = proof.tethers.iter().filter(|t| t.outpost_id == o.id).count() as f32 * 10.0;
            if counterfactual.is_some_and(|c| c.poisoned_outposts.contains(&o.id)) {
                vw += 1000.0;
            }
            if focused_loop.is_some_and(|lp| {
                proof
                    .tethers
                    .iter()
                    .any(|t| t.outpost_id == o.id && lp.contains(&t.node_id))
            }) {
                vw += 500.0;
            }
            (o.id, vw)
        })
        .collect();
    outpost_vw.sort_by(|a, b| b.1.total_cmp(&a.1));
    // Seed screen-space occupancy with all projected 3D spine glyph rects (padded 6 px)
    // so full floor outpost strings never collide behind S1/S2/S3 glyphs!
    let mut placed_outpost_labels: Vec<[f32; 4]> = visible_nodes
        .iter()
        .filter_map(|n| {
            let p = project(camera, *positions.get(&n.id)?, frame.w, frame.h);
            Some([p.x - 20.0, p.y - 20.0, p.x + 20.0, p.y + 20.0])
        })
        .collect();
    let mut full_label_outposts: HashSet<usize> = HashSet::new();
    for &(oid, _) in outpost_vw.iter().take(if dense_outposts { 4 } else { 64 }) {
        let pos = outpost_pos[&oid];
        let proj = project(camera, pos, frame.w, frame.h);
        let box_rect = [proj.x - 95.0, proj.y - 26.0, proj.x + 95.0, proj.y + 30.0];
        let collides = placed_outpost_labels
            .iter()
            .any(|b| box_rect[0] < b[2] && box_rect[2] > b[0] && box_rect[1] < b[3] && box_rect[3] > b[1]);
        if !collides {
            placed_outpost_labels.push(box_rect);
            full_label_outposts.insert(oid);
        }
    }

    let mut comp_sigil_idx: HashMap<&str, usize> = HashMap::new();
    let blockers = crate::polarity::blockers(proof);
    for outpost in &proof.outposts {
        let Some(&pos) = outpost_pos.get(&outpost.id) else {
            continue;
        };
        let sig_num = {
            let c = comp_sigil_idx.entry(outpost.library.as_str()).or_insert(0);
            *c += 1;
            *c
        };
        let sig_char = outpost.library.chars().next().unwrap_or('O').to_ascii_uppercase();
        let proj = project(camera, pos, frame.w, frame.h);
        let floor = project(
            camera,
            [pos[0], floor_y(pos[0], pos[2]), pos[2]],
            frame.w,
            frame.h,
        );
        let is_poisoned_outpost = counterfactual.is_some_and(|c| c.poisoned_outposts.contains(&outpost.id));
        let is_quarantine = is_poisoned_outpost
            || outpost.library.eq_ignore_ascii_case("quarantine")
            || outpost.name.to_ascii_lowercase().contains("taint");
        let pad_r = if is_quarantine { 155.0_f32 } else { 115.0_f32 };
        let slices = if terrain.is_some() { 16 } else { 1 };
        let ward_pts: Vec<_> = (0..4 * slices)
            .map(|i| {
                let u = 2.0 * (i % slices) as f32 / slices as f32 - 1.0;
                let (dx, dz) = match i / slices {
                    0 => (u, -1.0),
                    1 => (1.0, u),
                    2 => (-u, 1.0),
                    _ => (-1.0, -u),
                };
                let (x, z) = (pos[0] + pad_r * dx, pos[2] + pad_r * dz);
                let p = project(camera, [x, floor_y(x, z), z], frame.w, frame.h);
                [p.x, p.y]
            })
            .collect();
        let mut ward_closed = ward_pts.clone();
        ward_closed.push(ward_pts[0]);

        let short_name = if outpost.name.len() <= 28 {
            outpost.name.as_str()
        } else {
            outpost.name.rsplit('/').next().unwrap_or(&outpost.name)
        };
        let label_text = if is_poisoned_outpost {
            format!("☠ POISONED [{}] {short_name}", outpost.library)
        } else if full_label_outposts.contains(&outpost.id) {
            format!("[{}] {short_name}", outpost.library)
        } else {
            format!("{sig_char}{sig_num}")
        };

        let mut drawings = vec![
            Drawing::Poly {
                points: ward_pts,
                fill_hex: if is_quarantine { 0x1e1111 } else { 0x101511 },
                fill_alpha: if is_quarantine { 0.82 } else { 0.62 },
                stroke_hex: if is_quarantine { None } else { Some(0x333b2a) },
                stroke_alpha: 0.72,
                stroke_width: 1.0,
            },
            Drawing::HexPath {
                points: ward_closed,
                hex: if is_quarantine {
                    edge_hex(PaletteHue::Core)
                } else {
                    0x333b2a
                },
                alpha: if is_quarantine { 0.85 } else { 0.40 },
                width: if is_quarantine { 1.6 } else { 0.8 },
                dash: if is_quarantine { Some([6.0, 4.0]) } else { None },
            },
            Drawing::Path {
                points: vec![[proj.x, proj.y], [floor.x, floor.y]],
                ink: if is_quarantine { Ink::Rubric } else { Ink::Faint },
                alpha: if is_quarantine { 0.72 } else { 0.45 },
                width: 1.0,
                dash: Some([2.0, 4.0]),
            },
            Drawing::Dot {
                at: [floor.x, floor.y],
                radius: 2.2,
                ink: Ink::Faint,
            },
            Drawing::Dot {
                at: [proj.x, proj.y],
                radius: 10.0,
                ink: Ink::VioletDeep,
            },
            Drawing::Dot {
                at: [proj.x, proj.y],
                radius: 4.5,
                ink: Ink::Apricot,
            },
            Drawing::Text {
                at: [
                    proj.x,
                    if is_quarantine {
                        proj.y + 24.0
                    } else {
                        proj.y - 16.0
                    },
                ],
                text: label_text,
                ink: if is_poisoned_outpost {
                    Ink::ApricotBright
                } else if !dense_outposts || full_label_outposts.contains(&outpost.id) {
                    Ink::Ink2
                } else {
                    Ink::Faint
                },
                font: Font::Mono,
                size: if !dense_outposts || full_label_outposts.contains(&outpost.id) {
                    11.0
                } else {
                    9.5
                },
                centered: true,
            },
        ];
        let target = Target::Outpost(outpost.id);
        if let Some(m) = proof.identity.pin_meta.get(&target) {
            opinion_strip(m, [proj.x, proj.y + 12.], 28., &mut drawings);
            let down = m["direction"] == "U-" || proof.identity.latched(target);
            if down || m["direction"] == "U+" {
                drawings.push(Drawing::Text {
                    at: [proj.x + 20., proj.y],
                    text: if down { "▼" } else { "▲" }.into(),
                    ink: Ink::ApricotBright,
                    font: Font::Mono,
                    size: 11.,
                    centered: true,
                });
            }
        }
        if let Some(&latched) = blockers.get(&target) {
            let points = (0..=48)
                .map(|i| {
                    let a = std::f32::consts::TAU * i as f32 / 48.;
                    let r = if latched && i % 4 == 1 { 15. } else { 12. };
                    [proj.x + r * a.cos(), proj.y + r * a.sin()]
                })
                .collect();
            drawings.push(Drawing::Path {
                points,
                ink: if latched { Ink::ApricotBright } else { Ink::Rubric },
                alpha: if latched || frame.reduced_motion {
                    0.9
                } else {
                    0.7 + 0.25 * frame.t.sin()
                },
                width: 1.6,
                dash: None,
            });
        }
        if !outpost.shared_theorems.is_empty() {
            drawings.push(Drawing::Text {
                at: [proj.x, proj.y + 33.0],
                text: format!("+ {} linked theorem(s)", outpost.shared_theorems.len()),
                ink: Ink::Faint,
                font: Font::Mono,
                size: 10.0,
                centered: true,
            });
        }
        items.push(SceneItem {
            target: Some(Target::Outpost(outpost.id)),
            depth: proj.depth,
            alpha: (if frame.scan.is_some() { 0.7 } else { 0.9 }) * alpha_scale,
            centre: [proj.x, proj.y],
            hit_radius: if interactive { 20.0 } else { 0.0 },
            drawings,
        });
    }

    // 5. Render each visible node as a compact inline Opaque OKLCH Keycap (zero midground
    //    pill overlap!) and route full untruncated titles to Left/Right PAVA Boundary Rails!
    let frontier_id = visible_nodes.last().map(|n| n.id);
    let mut left_rail: Vec<RailLabel> = Vec::new();
    let mut right_rail: Vec<RailLabel> = Vec::new();
    let use_rails = interactive && frame.w >= 760.0 && visible_nodes.len() >= 4;

    for node in &visible_nodes {
        let pos = positions[&node.id];
        let proj = project(camera, pos, frame.w, frame.h);
        let u_pos = node.id as f32 / proof.nodes.len().max(1) as f32;
        let cf_eff = cf_report
            .node_effects
            .get(&node.id)
            .copied()
            .unwrap_or(CounterfactualEffect::Unaffected);
        let in_focused_loop = focused_loop.is_some_and(|lp| lp.contains(&node.id));
        let alpha = if in_focused_loop || node.open_hole {
            1.0
        } else {
            match cf_eff {
                CounterfactualEffect::Poisoned | CounterfactualEffect::Collapsed => 0.52,
                CounterfactualEffect::Resurrected | CounterfactualEffect::Resolved => 1.0,
                CounterfactualEffect::Unaffected => scan_alpha(node, u_pos),
            }
        };
        let is_frontier = frame.time_cursor.is_some() && Some(node.id) == frontier_id;
        let hue = node_hue(node);
        // Log-scale Oklch afterlife cooling across long traces: recent steps glow at peak
        // dual-polarity contrast while early Act I steps cool into warm readable embers.
        let age = cutoff.saturating_sub(node.id) as f32;
        let cool = if proof.nodes.len() > 25 {
            (1.0 / (1.0 + 0.45 * (1.0 + age * 0.14).ln())).clamp(0.32, 1.0)
        } else {
            1.0
        };
        let mut kc = keycap_patina_colors(hue, (node_patina(node, is_frontier) * cool).clamp(0.18, 1.0));
        if in_focused_loop && cf_eff == CounterfactualEffect::Unaffected {
            // Focused β₁ persistence loop lights up in high-contrast orchid/white!
            kc.plate_hex = 0xca85eb;
            kc.border_hex = 0xf4f7ec;
            kc.fg_hex = 0x090b09;
        }
        match cf_eff {
            CounterfactualEffect::Poisoned => {
                // Hollow fractured ghost wireframe!
                kc.plate_hex = 0x0b0d0b;
                kc.border_hex = 0xea8079;
                kc.fg_hex = 0xea8079;
            }
            CounterfactualEffect::Collapsed => {
                // Collapsed thesis / support: hollow amber-rimmed ghost!
                kc.plate_hex = 0x0b0d0b;
                kc.border_hex = 0xffb885;
                kc.fg_hex = 0xffb885;
            }
            CounterfactualEffect::Resurrected => {
                // Defeated objection sprang back to life as IN!
                kc.plate_hex = 0xffb885;
                kc.border_hex = 0xf4f7ec;
                kc.fg_hex = 0x090b09;
            }
            CounterfactualEffect::Resolved => {
                // Paradox shattered! Cycle winner or Hold -> Qed glows emerald!
                kc.plate_hex = 0x4be39a;
                kc.border_hex = 0xf4f7ec;
                kc.fg_hex = 0x090b09;
            }
            CounterfactualEffect::Unaffected => {}
        }
        let mut drawings = Vec::new();

        // When Boundary Rails are active, every 3D vertex stays a crisp 1-char Julesz glyph
        // token (`+`, `×`, `◇`, `●`, `∨`, `○`) — zero duplicate inline pills and zero occlusion
        // of the amber `◇ Hold` gate at the center of the 3-cycle rotor!
        let is_shattered_hold = cf_report.shattered_holds.contains(&node.id);
        let world_glyph = if cf_eff == CounterfactualEffect::Resurrected {
            "↺"
        } else if is_shattered_hold {
            "✦"
        } else {
            node_glyph(node)
        };
        let (cap_w, cap_h, cap_text, font_sz) = if use_rails {
            let side = if node.open_hole || is_frontier { 28.0 } else { 23.0 };
            (
                side,
                side,
                world_glyph.to_string(),
                if node.open_hole { 15.0 } else { 13.0 },
            )
        } else {
            let tag = format!("{world_glyph} {}", node.title);
            let short = if tag.len() > 28 {
                format!("{}…", tag.chars().take(27).collect::<String>())
            } else {
                tag
            };
            let w = (short.len() as f32 * 6.8 + 16.0).clamp(48.0, 210.0);
            (w, 24.0, short, 11.0)
        };

        drawings.push(Drawing::Keycap {
            at: [proj.x, proj.y],
            size: [cap_w, cap_h],
            plate_hex: kc.plate_hex,
            border_hex: kc.border_hex,
            fg_hex: kc.fg_hex,
            glyph: cap_text,
            font_size: font_sz,
        });

        if let Some(m) = proof.identity.pin_meta.get(&Target::Node(node.id)) {
            opinion_strip(m, [proj.x, proj.y + cap_h * 0.5 - 2.], cap_w - 4., &mut drawings);
        }
        if hold_details
            .get(&node.id)
            .is_some_and(|h| h["kind"] == "active_conflict")
        {
            for side in [-1., 1.] {
                let points = (0..=32)
                    .map(|i| {
                        let a = i as f32 * std::f32::consts::PI / 32.;
                        [
                            proj.x + side * (cap_w * 0.5 + 9.) * a.cos(),
                            proj.y + side * ((cap_h * 0.5 + 3.) * a.sin() + 2. * a.cos()),
                        ]
                    })
                    .collect();
                drawings.push(Drawing::Path {
                    points,
                    ink: Ink::Rubric,
                    alpha: 1.,
                    width: 1.8,
                    dash: None,
                });
            }
        }
        items.push(SceneItem {
            target: Some(Target::Node(node.id)),
            depth: proj.depth,
            alpha,
            centre: [proj.x, proj.y],
            hit_radius: if interactive { 26.0 } else { 0.0 },
            drawings,
        });

        if use_rails && alpha > 0.25 {
            let cf_prefix = match cf_eff {
                CounterfactualEffect::Poisoned => "☠ ",
                CounterfactualEffect::Collapsed => "⚡ ",
                CounterfactualEffect::Resurrected => "↑ ",
                CounterfactualEffect::Resolved => "✦ ",
                CounterfactualEffect::Unaffected => "",
            };
            let full_text = if is_shattered_hold {
                "✦ Qed · PARADOX SHATTERED (resolved)".to_string()
            } else if let Some(n) = node.bundle_count {
                format!("{cf_prefix}{} {} ×{n}", node_glyph(node), node.title)
            } else {
                format!("{cf_prefix}{} {}", node_glyph(node), node.title)
            };
            let worth = if node.open_hole {
                10_000.0 // Open human obligations NEVER disappear from Boundary Rails!
            } else if is_frontier {
                1000.0
            } else if cycle_ring.contains(&node.id) || node.dead_end {
                700.0
            } else if matches!(node.kind, NodeKind::Root | NodeKind::Qed | NodeKind::Leap) {
                450.0
            } else {
                200.0
            };
            let prev_y = boundary
                .as_ref()
                .and_then(|b| b.prev_y.get(&(node.id as u64)).copied())
                .unwrap_or(proj.y);
            let prev_rank = boundary
                .as_ref()
                .and_then(|b| b.prev_rank.get(&(node.id as u64)).copied())
                .unwrap_or(node.id);
            let lbl = RailLabel {
                id: node.id as u64,
                text: full_text,
                accent_hex: kc.border_hex,
                fg_hex: kc.fg_hex,
                plate_hex: kc.plate_hex,
                anchor_px: [proj.x, proj.y],
                y_center: prev_y,
                prev_y,
                prev_rank,
                worth,
            };
            let go_left = if let Some(b) = boundary.as_deref_mut() {
                b.assign_side(node.id as u64, proj.x, frame.w) == crate::boundary::RailSide::Left
            } else {
                proj.x <= frame.w * 0.5
            };
            if go_left {
                left_rail.push(lbl);
            } else {
                right_rail.push(lbl);
            }
        }
    }

    if use_rails {
        let rail_w = 268.0_f32.min(frame.w * 0.25);
        let margin = 16.0_f32;
        let max_chars = ((rail_w - 18.0) / 6.2).floor().max(18.0) as usize;
        let left_edge_x = margin + rail_w;
        let right_edge_x = (frame.w - margin - rail_w).max(left_edge_x + 40.0);
        let max_slots = (((frame.h - 90.0) / 26.0).floor() as usize).clamp(4, 14);
        left_rail.sort_by(|a, b| b.worth.total_cmp(&a.worth));
        left_rail.truncate(max_slots);
        right_rail.sort_by(|a, b| b.worth.total_cmp(&a.worth));
        right_rail.truncate(max_slots);

        let y_min = 32.0;
        let y_max = (frame.h - 24.0).max(y_min + 60.0);
        layout_rail_temporally_stable(&mut left_rail, left_edge_x, y_min, y_max, 26.0);
        layout_rail_temporally_stable(&mut right_rail, right_edge_x, y_min, y_max, 26.0);
        if let Some(b) = boundary {
            b.record_rail(&left_rail);
            b.record_rail(&right_rail);
        }

        let mut emit_rail = |labels: &[RailLabel], is_left: bool| {
            for lbl in labels {
                let rail_x = if is_left { left_edge_x } else { right_edge_x };
                let box_cx = if is_left {
                    margin + rail_w * 0.5
                } else {
                    frame.w - margin - rail_w * 0.5
                };
                let fit_text = if lbl.text.chars().count() > max_chars {
                    format!("{}…", lbl.text.chars().take(max_chars - 1).collect::<String>())
                } else {
                    lbl.text.clone()
                };
                items.push(SceneItem {
                    target: Some(Target::Node(lbl.id as usize)),
                    depth: -1000.0,
                    alpha: 1.0,
                    centre: [box_cx, lbl.y_center],
                    hit_radius: 14.0,
                    drawings: vec![
                        Drawing::HexPath {
                            points: vec![lbl.anchor_px, [rail_x, lbl.y_center]],
                            hex: lbl.accent_hex,
                            alpha: 0.52,
                            width: 0.95,
                            dash: None,
                        },
                        Drawing::Keycap {
                            at: [box_cx, lbl.y_center],
                            size: [rail_w, 22.0],
                            plate_hex: lbl.plate_hex,
                            border_hex: lbl.accent_hex,
                            fg_hex: lbl.fg_hex,
                            glyph: fit_text,
                            font_size: 10.0,
                        },
                    ],
                });
            }
        };
        emit_rail(&left_rail, true);
        emit_rail(&right_rail, false);
    }

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    Scene { items }
}

pub fn hit_scene(scene: &Scene, x: f32, y: f32) -> Option<Target> {
    scene
        .items
        .iter()
        .rev()
        .filter_map(|item| {
            let target = item.target?;
            if item.hit_radius <= 0.0 {
                return None;
            }
            let dist = (item.centre[0] - x).hypot(item.centre[1] - y);
            (dist <= item.hit_radius).then_some(target)
        })
        .next()
}

fn opinion_strip(m: &serde_json::Value, at: [f32; 2], width: f32, out: &mut Vec<Drawing>) {
    if let Some(o) = crate::subjective::OpinionQ16::read(m).filter(|o| o.u < 65535) {
        out.push(Drawing::OpinionStrip {
            at,
            width,
            masses: [o.b, o.u, o.d],
        });
    }
}
