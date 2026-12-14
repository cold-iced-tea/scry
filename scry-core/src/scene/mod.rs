mod layout;

pub use layout::{layout_proof, layout_proof_compare, layout_proof_with_clay};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofStrand {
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

/// Result of `<50 µs` Dung grounded-extension + support re-evaluation.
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

        // 2. Build incoming `Opposes` and `Supports` maps.
        let mut attackers: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut participants: HashSet<usize> = HashSet::new();
        for l in &proof.links {
            if l.style == LinkStyle::Opposes {
                attackers.entry(l.to).or_default().push(l.from);
                participants.insert(l.from);
                participants.insert(l.to);
            }
        }

        // Helper: solve Dung grounded extension `(in_set, out_set)` given a disabled set.
        let solve_grounded = |disabled: &HashSet<usize>| -> (HashSet<usize>, HashSet<usize>) {
            let mut in_set: HashSet<usize> = HashSet::new();
            let mut out_set: HashSet<usize> = HashSet::new();
            for &id in &participants {
                if disabled.contains(&id) {
                    out_set.insert(id);
                }
            }
            loop {
                let mut changed = false;
                for &id in &participants {
                    if in_set.contains(&id) || out_set.contains(&id) {
                        continue;
                    }
                    let atks = attackers.get(&id).map(Vec::as_slice).unwrap_or(&[]);
                    if atks.iter().all(|a| out_set.contains(a)) {
                        in_set.insert(id);
                        changed = true;
                    } else if atks.iter().any(|a| in_set.contains(a)) {
                        out_set.insert(id);
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
            (in_set, out_set)
        };

        let empty = HashSet::new();
        let (base_in, base_out) = solve_grounded(&empty);
        let (now_in, now_out) = solve_grounded(&poisoned);

        let mut node_effects: HashMap<usize, CounterfactualEffect> = HashMap::new();
        for &id in &poisoned {
            node_effects.insert(id, CounterfactualEffect::Poisoned);
        }
        for &id in &participants {
            if poisoned.contains(&id) {
                continue;
            }
            let was_undecided = !base_in.contains(&id) && !base_out.contains(&id);
            if was_undecided && now_in.contains(&id) {
                node_effects.insert(id, CounterfactualEffect::Resolved);
            } else if was_undecided && now_out.contains(&id) {
                node_effects.insert(id, CounterfactualEffect::Collapsed);
            } else if base_out.contains(&id) && now_in.contains(&id) {
                node_effects.insert(id, CounterfactualEffect::Resurrected);
            } else if base_in.contains(&id) && (now_out.contains(&id) || !now_in.contains(&id)) {
                node_effects.insert(id, CounterfactualEffect::Collapsed);
            }
        }

        // 2b. Paradox Shatter check: if an open `Hold` gate depended on previously-UNDECIDED
        //     cycle participants and every one of them is now decided (with >=1 `IN` winner),
        //     the chiral rotor shatters and the `Hold` resolves into a live `✦ Qed` state!
        let mut shattered_holds: HashSet<usize> = HashSet::new();
        for n in &proof.nodes {
            if !n.open_hole || poisoned.contains(&n.id) {
                continue;
            }
            let mut cycle_parents: Vec<usize> = proof
                .links
                .iter()
                .filter(|l| l.style == LinkStyle::Supports && l.to == n.id)
                .map(|l| l.from)
                .filter(|p| {
                    participants.contains(p) && !base_in.contains(p) && !base_out.contains(p)
                })
                .collect();
            // Fallback: if the Hold wasn't explicitly linked via `Supports` from each cycle vertex,
            // check if any previously-UNDECIDED cycle participant shares an outpost with this Hold.
            if cycle_parents.is_empty() {
                let hold_ops: HashSet<usize> = proof
                    .tethers
                    .iter()
                    .filter(|t| t.node_id == n.id)
                    .map(|t| t.outpost_id)
                    .collect();
                cycle_parents = participants
                    .iter()
                    .copied()
                    .filter(|p| !base_in.contains(p) && !base_out.contains(p))
                    .filter(|p| {
                        proof
                            .tethers
                            .iter()
                            .any(|t| t.node_id == *p && hold_ops.contains(&t.outpost_id))
                    })
                    .collect();
            }
            if !cycle_parents.is_empty()
                && cycle_parents
                    .iter()
                    .all(|p| now_in.contains(p) || now_out.contains(p))
                && cycle_parents.iter().any(|p| now_in.contains(p))
            {
                shattered_holds.insert(n.id);
                node_effects.insert(n.id, CounterfactualEffect::Resolved);
            }
        }

        // 3. Propagate lost `Supports` edges (skipping shattered Holds that resolved to `Qed`!).
        let mut changed = true;
        while changed {
            changed = false;
            for l in &proof.links {
                if l.style != LinkStyle::Supports {
                    continue;
                }
                if shattered_holds.contains(&l.to) {
                    continue;
                }
                let src_bad = matches!(
                    node_effects.get(&l.from),
                    Some(CounterfactualEffect::Poisoned | CounterfactualEffect::Collapsed)
                );
                if src_bad && !node_effects.contains_key(&l.to) {
                    node_effects.insert(l.to, CounterfactualEffect::Collapsed);
                    changed = true;
                }
            }
        }

        // 4. Identify load-bearing bridge links that transmitted the shockwave.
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
            .filter(|&&e| e == CounterfactualEffect::Resurrected)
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
        self.current_offsets
            .get(&id)
            .copied()
            .unwrap_or([0.0, 0.0, 0.0])
    }

    pub fn is_empty(&self) -> bool {
        self.target_offsets.is_empty() && self.current_offsets.is_empty()
    }

    /// Tug a single node (`grabbed_id`) by `world_delta`, bending neighboring spine
    /// vertebrae and attached side-strands with a Gaussian clay falloff.
    pub fn sculpt_tug(&mut self, proof: &ProofStrand, grabbed_id: usize, world_delta: [f32; 3]) {
        if !world_delta[0].is_finite() || !world_delta[1].is_finite() || !world_delta[2].is_finite()
        {
            return;
        }
        let Some(grabbed) = proof.nodes.iter().find(|n| n.id == grabbed_id) else {
            return;
        };
        let main_ids: Vec<usize> = proof
            .nodes
            .iter()
            .filter(|n| n.side_of.is_none())
            .map(|n| n.id)
            .collect();

        const MAX_CLAY_OFFSET: f32 = 4_000.0;
        let add_delta = |map: &mut HashMap<usize, [f32; 3]>, id: usize, w: f32| {
            let e = map.entry(id).or_insert([0.0, 0.0, 0.0]);
            for axis in 0..3 {
                let step = world_delta[axis] * w;
                if !step.is_finite() {
                    e[axis] = world_delta[axis].signum() * MAX_CLAY_OFFSET;
                } else {
                    let next = e[axis] + step;
                    e[axis] = if next.is_finite() {
                        next.clamp(-MAX_CLAY_OFFSET, MAX_CLAY_OFFSET)
                    } else {
                        next.signum() * MAX_CLAY_OFFSET
                    };
                }
            }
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
        let dt = if dt.is_finite() {
            dt.clamp(0.001, 0.04)
        } else {
            0.016
        };
        let stiffness = 145.0_f32;
        let damping = 14.2_f32; // ζ ≈ 0.59: soft tactile jelly bounce!

        let mut all_ids: Vec<usize> = self.target_offsets.keys().copied().collect();
        for &id in self.current_offsets.keys() {
            if !all_ids.contains(&id) {
                all_ids.push(id);
            }
        }
        const MAX_CLAY_OFFSET: f32 = 4_000.0;
        let mut active = false;
        let mut to_prune = Vec::new();
        for id in all_ids {
            let raw_tgt = self.target_offsets.get(&id).copied().unwrap_or([0.0; 3]);
            let tgt = [
                if raw_tgt[0].is_finite() {
                    raw_tgt[0].clamp(-MAX_CLAY_OFFSET, MAX_CLAY_OFFSET)
                } else {
                    0.0
                },
                if raw_tgt[1].is_finite() {
                    raw_tgt[1].clamp(-MAX_CLAY_OFFSET, MAX_CLAY_OFFSET)
                } else {
                    0.0
                },
                if raw_tgt[2].is_finite() {
                    raw_tgt[2].clamp(-MAX_CLAY_OFFSET, MAX_CLAY_OFFSET)
                } else {
                    0.0
                },
            ];
            if let Some(entry) = self.target_offsets.get_mut(&id) {
                *entry = tgt;
            }
            let cur = self.current_offsets.entry(id).or_insert([0.0; 3]);
            let vel = self.velocities.entry(id).or_insert([0.0; 3]);
            let mut energy = 0.0_f32;
            let mut finite = true;
            for axis in 0..3 {
                if !cur[axis].is_finite() {
                    cur[axis] = tgt[axis];
                }
                if !vel[axis].is_finite() {
                    vel[axis] = 0.0;
                }
                let disp = tgt[axis] - cur[axis];
                let acc = disp * stiffness - vel[axis] * damping;
                let next_vel = vel[axis] + acc * dt;
                let next_cur = cur[axis] + next_vel * dt;
                if !disp.is_finite()
                    || !acc.is_finite()
                    || !next_vel.is_finite()
                    || !next_cur.is_finite()
                {
                    cur[axis] = tgt[axis];
                    vel[axis] = 0.0;
                    finite = false;
                } else {
                    vel[axis] = next_vel;
                    cur[axis] = next_cur.clamp(-MAX_CLAY_OFFSET * 2.0, MAX_CLAY_OFFSET * 2.0);
                    energy += disp.abs() + vel[axis].abs();
                }
            }
            if finite && energy.is_finite() && energy > 0.25 {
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
        let start = from
            .and_then(|fid| self.nodes.iter().position(|n| n.id == fid).map(|p| p + 1))
            .unwrap_or(0);
        self.nodes
            .iter()
            .skip(start)
            .find(|n| n.dead_end)
            .or_else(|| self.nodes.iter().find(|n| n.dead_end))
            .or_else(|| self.nodes.last())
            .map(|n| n.id)
    }

    pub fn next_hole(&self, from: Option<usize>) -> Option<usize> {
        let start = from
            .and_then(|fid| self.nodes.iter().position(|n| n.id == fid).map(|p| p + 1))
            .unwrap_or(0);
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
        let start = from
            .and_then(|fid| self.nodes.iter().position(|n| n.id == fid).map(|p| p + 1))
            .unwrap_or(0);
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
        if a.tactic != b.tactic
            || a.dead_end != b.dead_end
            || a.open_hole != b.open_hole
            || a.kind != b.kind
            || a.title != b.title
            || a.detail != b.detail
            || a.goal_state != b.goal_state
        {
            first_divergence = Some((a.id, b.id, format!("`{}` vs `{}`", a.title, b.title)));
            break;
        }
    }
    if first_divergence.is_none() && primary.nodes.len() != baseline.nodes.len() {
        let p_id = primary
            .nodes
            .get(n)
            .or_else(|| primary.nodes.last())
            .map(|nd| nd.id)
            .unwrap_or(0);
        let b_id = baseline
            .nodes
            .get(n)
            .or_else(|| baseline.nodes.last())
            .map(|nd| nd.id)
            .unwrap_or(0);
        first_divergence = Some((
            p_id,
            b_id,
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
