//! Loop detection for `scry-trace/1` and Lean traces. Two mechanisms, reported together:
//!
//! 1. **Undirected $H_1$ persistence over $\mathbb{Z}_2$** of a weighted flag 2-complex: explicit
//!    links and implicit state-return chords (at most one per step, found in linear time by
//!    [`state_returns`], which also decides whether a repeat is a return or one round of a
//!    planned iteration), 3-clique
//!    triangles weighted by temporal span (two kinds are deliberately left unfilled, so this
//!    is not a full flag complex: any triangle with an `Opposes` edge, and the triangle an
//!    implicit return `u..w` makes with the step between them), a Kruskal forest to find cycle-creating edges, and
//!    $\partial_2$ column reduction restricted to those edges. Only a class born at a return
//!    chord is reported, so every loop from this mechanism contains an implicit return; a
//!    cycle of forward links alone is never one. These loops carry a computed birth and death
//!    and are marked `essential: false`.
//! 2. **Directed feedback cycles**, found by search and *not* by homology (homology over
//!    $\mathbb{Z}_2$ has no orientation): every simple cycle of at most
//!    [`MAX_CYCLE_VERTICES`] vertices through `Opposes` and backward `Supports` links; for
//!    each larger strongly connected component, the shortest cycle through its smallest
//!    vertex (other long cycles in a tangled component are not listed); and the interval
//!    spanned by each backward `Supports` link. These are marked `essential: true`
//!    and their "persistence" is an assigned score per kind ([`SCORE_CYCLE`], [`SCORE_TWO_CYCLE`],
//!    [`SCORE_HELIX`]), not a measured lifetime.
//!
//! Measured cost is reported by the `pressure` example; no latency is promised here.

use crate::scene::{LinkStyle, Node, NodeKind, ProofStrand};
use std::collections::{HashMap, HashSet};

/// Longest directed feedback cycle the bounded search reports.
pub const MAX_CYCLE_VERTICES: usize = 6;
/// Assigned score of a directed cycle on three or more vertices (birth 0.06, death 1).
pub const SCORE_CYCLE: f32 = 0.94;
/// Assigned score of a mutual two-cycle (birth 0.14, death 1).
pub const SCORE_TWO_CYCLE: f32 = 0.86;
/// Assigned score of a backward-`Supports` retry interval (birth 0.22, death 1).
pub const SCORE_HELIX: f32 = 0.78;
/// Most implicit returns one strand contributes; later ones are not looked for.
pub const MAX_IMPLICIT_CHORDS: usize = 4096;
/// How far back from a failed step a non-identical retry of it is looked for.
pub const SIMILAR_WINDOW: usize = 32;
/// How many identical rounds are walked in each direction to find where a repetition ends.
pub const MAX_IDENTICAL_ROUNDS: usize = 64;
/// Most triangles the complex holds, and most candidate triples examined to find them. A
/// strand whose explicit links exceed either is reduced over the triangles found so far.
pub const MAX_TRIANGLES: usize = 200_000;
pub const MAX_TRIANGLE_PROBES: usize = 4_000_000;

fn short_title(proof: &ProofStrand, id: usize) -> &str {
    let t = proof.nodes[id].title.as_str();
    t.split('·').next().unwrap_or(t).trim()
}

/// The essential loop for a directed cycle given as its vertex path.
pub(crate) fn cycle_loop(proof: &ProofStrand, path: &[usize]) -> PersistenceLoop {
    let names: Vec<&str> = path.iter().map(|&id| short_title(proof, id)).collect();
    let persistence = if path.len() >= 3 { SCORE_CYCLE } else { SCORE_TWO_CYCLE };
    PersistenceLoop {
        id: 0,
        birth: 1.0 - persistence,
        death: 1.0,
        persistence,
        label: format!("β₁ ({}v) {}", path.len(), names.join(" → ")),
        vertices: path.to_vec(),
        essential: true,
    }
}

/// The essential loop for a backward `Supports` link `from -> to` (`from > to`).
pub(crate) fn helix_loop(proof: &ProofStrand, from: usize, to: usize) -> PersistenceLoop {
    let vertices: Vec<usize> = (to..=from).collect();
    PersistenceLoop {
        id: 0,
        birth: 1.0 - SCORE_HELIX,
        death: 1.0,
        persistence: SCORE_HELIX,
        label: format!("β₁ ({}v helix) {}", vertices.len(), short_title(proof, to)),
        vertices,
        essential: true,
    }
}

/// Simple directed cycles of at most [`MAX_CYCLE_VERTICES`] vertices that use the edge
/// `from -> to`, each as a vertex path starting at its smallest vertex. Cost depends on the
/// out-degrees near the edge, not on the size of the graph.
pub(crate) fn cycles_through(dir_adj: &[Vec<usize>], from: usize, to: usize) -> Vec<Vec<usize>> {
    let mut out = vec![];
    if from == to || from >= dir_adj.len() || to >= dir_adj.len() {
        return out;
    }
    // Paths `to -> ... -> from`; the new edge closes each into a cycle.
    let mut stack = vec![vec![to]];
    while let Some(path) = stack.pop() {
        let cur = path[path.len() - 1];
        if cur == from {
            let start = (0..path.len()).min_by_key(|&i| path[i]).unwrap_or(0);
            let mut cycle = path[start..].to_vec();
            cycle.extend_from_slice(&path[..start]);
            out.push(cycle);
            continue;
        }
        if path.len() == MAX_CYCLE_VERTICES {
            continue;
        }
        for &nxt in &dir_adj[cur] {
            if nxt < dir_adj.len() && !path.contains(&nxt) {
                let mut longer = path.clone();
                longer.push(nxt);
                stack.push(longer);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct PersistenceLoop {
    pub id: usize,
    pub birth: f32,
    pub death: f32,
    pub persistence: f32,
    pub label: String,
    pub vertices: Vec<usize>,
    pub essential: bool,
}

#[derive(Debug, Clone, Copy)]
struct WeightedEdge {
    u: usize,
    v: usize,
    weight: f32,
    span: usize,
}

#[derive(Debug, Clone)]
struct WeightedTri {
    edges: [usize; 3],
    weight: f32,
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            self.parent[x] = self.find(self.parent[x]);
        }
        self.parent[x]
    }

    fn union(&mut self, a: usize, b: usize) -> bool {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return false;
        }
        if self.rank[ra] < self.rank[rb] {
            self.parent[ra] = rb;
        } else if self.rank[ra] > self.rank[rb] {
            self.parent[rb] = ra;
        } else {
            self.parent[rb] = ra;
            self.rank[ra] += 1;
        }
        true
    }
}

/// Lower-cased ASCII word tokens (three characters or more) of a node's state text: its
/// title, plus `tactic` and `goal_state` unless those only hold producer labels.
fn node_tokens(n: &Node, title_only: bool) -> HashSet<String> {
    let mut set = HashSet::new();
    let fields: &[&String] = if title_only {
        &[&n.title]
    } else {
        &[&n.title, &n.tactic, &n.goal_state]
    };
    for src in fields {
        for tok in src.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            let low = tok.to_ascii_lowercase();
            if low.len() >= 3 {
                set.insert(low);
            }
        }
    }
    set
}

/// Token-set Jaccard distance; `1.0` when either set is empty.
fn jaccard_dist(a: &HashSet<String>, b: &HashSet<String>) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f32;
    1.0 - inter / ((a.len() + b.len()) as f32 - inter)
}

/// One implicit return: step `t` is taken to come back to the earlier step `u`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Chord {
    pub u: usize,
    pub t: usize,
    /// Filtration weight: `0.05` for an identical state, the Jaccard distance otherwise.
    pub weight: f32,
    /// The two steps have the same full state signature.
    pub exact: bool,
}

/// The implicit returns of a strand: at most one per step, at most [`MAX_IMPLICIT_CHORDS`]
/// in all, found in time linear in the strand (plus [`SIMILAR_WINDOW`] set comparisons for a
/// step that follows a failure).
///
/// A step's *state signature* is its title, detail, producer state id and, unless they only
/// hold labels, tactic and goal. Its *template* is the title alone. Root, branch (`Split`),
/// bundle and conclusion nodes are control structure and never end a return; neither do two
/// side notes of one parent.
///
/// Step `t` returns to `u`, the most recent earlier step with the same signature and
/// `t - u >= 2`, when one of these holds:
///
/// 1. a step strictly between them failed (`dead_end`): a retry after a failure;
/// 2. the whole round repeats, signature for signature (`[u, t)` equals `[t, 2t - u)`, or the
///    `t - u` steps ending at `u` equal those ending at `t`): the run is going round without
///    anything changing. Not when the identical rounds are duplicate items in an iteration:
///    the run goes on to other work afterwards, and some step of the round is a template
///    that occurs elsewhere with different state (or the round just before or after has the
///    same templates with different state). A repetition that lasts until an
///    unsuccessful run ends is always reported;
/// 3. neither `u` nor any step between them is an instance of a template that occurs
///    elsewhere with a different signature: a lone return, not one item of an iteration.
///
/// Otherwise the repeat is one round of a planned iteration (a template applied to item
/// after item, with state advancing) and is not a return.
///
/// A step with no identical predecessor, but with a failed step at most [`SIMILAR_WINDOW`]
/// steps back, returns to the most recent step before that failure with the same template,
/// or failing that with token Jaccard distance below `0.48`: a retry with changed input.
/// Not when its template is *iterated* (two consecutive instances differ in state with no
/// failure between them), because then the next instance after a failure is the next item.
///
/// These are rules about what a producer's steps look like, not a theorem. Known misses: a
/// lone return to a step whose template is used elsewhere with other state, or whose
/// interval contains such a step (rule 3); a changed retry of a step
/// whose template is also iterated elsewhere; a run that repeats a round exactly, using a
/// step it also applies elsewhere with other state, and then gets out of it (from the trace
/// alone that is the same as an iteration over duplicate items). Known false alarms: an iteration whose only
/// rounds are two identical ones; an item that fails in an iteration of exactly three.
pub(crate) fn state_returns(proof: &ProofStrand) -> Vec<Chord> {
    let n = proof.nodes.len();
    let labels = proof.identity.label_fields;
    let mut intern: HashMap<String, u32> = HashMap::new();
    let mut titles: HashMap<&str, u32> = HashMap::new();
    let mut sig = Vec::with_capacity(n);
    let mut template = Vec::with_capacity(n);
    for (i, nd) in proof.nodes.iter().enumerate() {
        let mut key = format!("{}\u{1}{}", nd.title, nd.detail);
        if !labels {
            key.push_str(&format!("\u{1}{}\u{1}{}", nd.tactic, nd.goal_state));
        }
        // A producer state id (it defaults to the node id, which says nothing).
        if let (Some(state), Some(id)) = (proof.identity.states.get(i), proof.identity.nodes.get(i)) {
            if state != id {
                key.push('\u{1}');
                key.push_str(state);
            }
        }
        let next = intern.len() as u32;
        sig.push(*intern.entry(key).or_insert(next));
        let next = titles.len() as u32;
        template.push(*titles.entry(nd.title.as_str()).or_insert(next));
    }
    // A template is "varied" when it occurs with more than one signature.
    let mut first_sig: Vec<Option<u32>> = vec![None; titles.len()];
    let mut varied_template = vec![false; titles.len()];
    for i in 0..n {
        match first_sig[template[i] as usize] {
            None => first_sig[template[i] as usize] = Some(sig[i]),
            Some(s) if s != sig[i] => varied_template[template[i] as usize] = true,
            _ => {}
        }
    }
    let failed = |i: usize| proof.nodes[i].dead_end;
    // Prefix counts make "any failed / any varied step in (u, t)" a subtraction.
    let mut failed_before = vec![0u32; n + 1];
    let mut varied_before = vec![0u32; n + 1];
    // Prefix hashes compare two runs of signatures in O(1); a match is then confirmed exactly.
    const BASE: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut hash = vec![0u64; n + 1];
    let mut power = vec![1u64; n + 1];
    for i in 0..n {
        failed_before[i + 1] = failed_before[i] + failed(i) as u32;
        varied_before[i + 1] = varied_before[i] + varied_template[template[i] as usize] as u32;
        hash[i + 1] = hash[i].wrapping_mul(BASE).wrapping_add(sig[i] as u64 + 1);
        power[i + 1] = power[i].wrapping_mul(BASE);
    }
    let same_run = |a: usize, b: usize, len: usize| {
        let h = |x: usize| hash[x + len].wrapping_sub(hash[x].wrapping_mul(power[len]));
        b + len <= n && h(a) == h(b) && sig[a..a + len] == sig[b..b + len]
    };
    let same_templates = |a: usize, b: usize, len: usize| {
        b + len <= n && template[a..a + len] == template[b..b + len]
    };
    // Whether the identical rounds of length `period` starting at `a` are duplicate items
    // inside an iteration and not a run that is stuck: the run goes on to other work, and
    // either some step of the round is a template that occurs elsewhere with different
    // state, or a round just outside the identical ones has the same templates with
    // different state.
    let duplicate_items = |a: usize, period: usize| {
        let (mut left, mut right) = (a, a + 2 * period);
        for _ in 0..MAX_IDENTICAL_ROUNDS {
            if left >= period && same_run(left - period, left, period) {
                left -= period;
            } else {
                break;
            }
        }
        for _ in 0..MAX_IDENTICAL_ROUNDS {
            if same_run(right - period, right, period) {
                right += period;
            } else {
                break;
            }
        }
        // An unsuccessful run that never gets out of the repetition is stuck, whatever its
        // steps: after the identical rounds comes at most a cut-off round, then failed steps
        // and the conclusion.
        let mut end = n;
        while end > right && (failed(end - 1) || proof.nodes[end - 1].kind == NodeKind::Qed) {
            end -= 1;
        }
        let rest = end - right;
        let ended_badly = (end..n).any(failed)
            || !["proved", "returned", "ok"].contains(&proof.status.as_str());
        if ended_badly
            && rest < period
            && sig[right - period..right - period + rest] == sig[right..end]
        {
            return false;
        }
        // Some step of the round is a template the producer also applies with other state.
        varied_before[a + period] > varied_before[a]
            || (left >= period
            && !same_run(left - period, left, period)
            && same_templates(left - period, left, period))
            || (!same_run(right - period, right, period)
                && same_templates(right - period, right, period))
    };
    // A template is "iterated" when two consecutive instances of it differ in state with no
    // failure between them: the producer applies it to item after item.
    let mut iterated_template = vec![false; titles.len()];
    let mut seen_template: Vec<Option<usize>> = vec![None; titles.len()];
    for i in 0..n {
        let k = template[i] as usize;
        if let Some(prev) = seen_template[k] {
            if sig[prev] != sig[i] && failed_before[i] == failed_before[prev + 1] {
                iterated_template[k] = true;
            }
        }
        seen_template[k] = Some(i);
    }
    let ends_return = |i: usize| {
        !matches!(
            proof.nodes[i].kind,
            NodeKind::Root | NodeKind::Split | NodeKind::Bundle | NodeKind::Qed
        )
    };
    let siblings = |a: usize, b: usize| {
        proof.nodes[a].side_of.is_some() && proof.nodes[a].side_of == proof.nodes[b].side_of
    };

    let mut chords = Vec::new();
    let mut last_sig: HashMap<u32, usize> = HashMap::new();
    let mut last_template: HashMap<u32, usize> = HashMap::new();
    let mut previous_template = vec![usize::MAX; n];
    let mut last_failed: Option<usize> = None;
    for t in 0..n {
        if chords.len() >= MAX_IMPLICIT_CHORDS {
            break;
        }
        if ends_return(t) {
            let identical = last_sig
                .get(&sig[t])
                .copied()
                .filter(|&u| t - u >= 2 && !siblings(u, t));
            if let Some(u) = identical {
                let period = t - u;
                let after_failure = failed_before[t] > failed_before[u + 1];
                let stalled = (same_run(u, t, period) && !duplicate_items(u, period))
                    || (u + 1 >= period
                        && same_run(u + 1 - period, u + 1, period)
                        && !duplicate_items(u + 1 - period, period));
                let iteration = varied_before[t] > varied_before[u];
                if after_failure || stalled || !iteration {
                    chords.push(Chord { u, t, weight: 0.05, exact: true });
                }
            } else if let Some(f) = last_failed.filter(|&f| {
                t - f <= SIMILAR_WINDOW
                    && !last_sig.contains_key(&sig[t])
                    && !iterated_template[template[t] as usize]
            }) {
                // The same template before the failure, else the nearest similar step.
                let mut u = last_template.get(&template[t]).copied().unwrap_or(usize::MAX);
                let mut hops = 0;
                while u != usize::MAX && u >= f && hops < SIMILAR_WINDOW {
                    u = previous_template[u];
                    hops += 1;
                }
                let mut found = (u != usize::MAX && u < f && ends_return(u) && !siblings(u, t))
                    .then_some((u, 0.05));
                if found.is_none() {
                    let mine = node_tokens(&proof.nodes[t], labels);
                    for u in (f.saturating_sub(SIMILAR_WINDOW)..f).rev() {
                        if !ends_return(u) || siblings(u, t) || iterated_template[template[u] as usize] {
                            continue;
                        }
                        let d = jaccard_dist(&node_tokens(&proof.nodes[u], labels), &mine);
                        if d < 0.48 {
                            found = Some((u, d.max(0.05)));
                            break;
                        }
                    }
                }
                if let Some((u, weight)) = found.filter(|&(u, _)| t - u >= 2) {
                    chords.push(Chord { u, t, weight, exact: false });
                }
            }
            last_sig.insert(sig[t], t);
        }
        if let Some(prev) = last_template.insert(template[t], t) {
            previous_template[t] = prev;
        }
        if failed(t) {
            last_failed = Some(t);
        }
    }
    chords
}

/// The cycle closed by edge `(u, v)`: the path between them in the Kruskal forest `adj`, found
/// by BFS (O(component size)). It is one representative of its homology class, not
/// necessarily the shortest.
fn extract_tree_cycle(u: usize, v: usize, adj: &[Vec<usize>]) -> Vec<usize> {
    let n = adj.len();
    let mut prev = vec![usize::MAX; n];
    let mut queue = std::collections::VecDeque::new();
    prev[u] = u;
    queue.push_back(u);
    while let Some(cur) = queue.pop_front() {
        if cur == v {
            break;
        }
        for &nxt in &adj[cur] {
            if prev[nxt] == usize::MAX {
                prev[nxt] = cur;
                queue.push_back(nxt);
            }
        }
    }
    if prev[v] == usize::MAX {
        return vec![u, v];
    }
    let mut path = Vec::new();
    let mut cur = v;
    while cur != u {
        path.push(cur);
        cur = prev[cur];
    }
    path.push(u);
    path.reverse();
    path
}

/// Compute dual-source streaming $\beta_1$ persistence pairs for `proof`.
pub fn compute_beta1_persistence(proof: &ProofStrand) -> Vec<PersistenceLoop> {
    let n = proof.nodes.len();
    // Two nodes cannot bound a homology class, but they can still attack each other.
    if n < 2 {
        return Vec::new();
    }
    let w_norm = (1.0 + n as f32).ln().max(1.0);
    let lambda_span = 0.35_f32;
    let eps_max = 0.92_f32;

    // Deduplicated undirected edge table `(min(u,v), max(u,v)) -> best weight`.
    let mut edge_map: HashMap<(usize, usize), f32> = HashMap::new();
    let mut insert_edge = |u: usize, v: usize, w: f32| {
        if u == v || u >= n || v >= n {
            return;
        }
        let key = (u.min(v), u.max(v));
        edge_map
            .entry(key)
            .and_modify(|cur| *cur = cur.min(w))
            .or_insert(w);
    };

    // 1. Causal spine & side_of edges (weight 0.0).
    let main_ids: Vec<usize> = proof
        .nodes
        .iter()
        .filter(|nd| nd.side_of.is_none())
        .map(|nd| nd.id)
        .collect();
    for pair in main_ids.windows(2) {
        insert_edge(pair[0], pair[1], 0.0);
    }
    for nd in &proof.nodes {
        if let Some(pid) = nd.side_of {
            insert_edge(pid, nd.id, 0.02);
        }
    }

    // 2. Explicit structural / attack links (`opposes` enters early at 0.08, `supports` at 0.14).
    let mut opposes_edges: HashSet<(usize, usize)> = HashSet::new();
    for l in &proof.links {
        let w = match l.style {
            LinkStyle::Opposes => {
                opposes_edges.insert((l.from.min(l.to), l.from.max(l.to)));
                0.08
            }
            LinkStyle::Supports => 0.14,
        };
        insert_edge(l.from, l.to, w);
    }

    // 3. Implicit state returns (`state_returns`): at most one chord per step.
    //    A return through one intermediate step is the smallest loop a trace can hold
    //    (A, B, A). A flag complex fills every triangle, so that loop would die at once; its
    //    triangle is left unfilled instead (step 5).
    let structural: HashSet<(usize, usize)> = edge_map.keys().copied().collect();
    let mut return_chords: HashSet<(usize, usize)> = HashSet::new();
    for chord in state_returns(proof) {
        let key = (chord.u, chord.t);
        if structural.contains(&key) {
            continue;
        }
        return_chords.insert(key);
        edge_map
            .entry(key)
            .and_modify(|cur| *cur = cur.min(chord.weight))
            .or_insert(chord.weight);
    }

    // Build sorted edge list (ascending weight, tie-break by smaller temporal span).
    let mut edges: Vec<WeightedEdge> = edge_map
        .iter()
        .map(|(&(u, v), &weight)| WeightedEdge {
            u,
            v,
            weight,
            span: v.saturating_sub(u),
        })
        .collect();
    edges.sort_by(|a, b| {
        a.weight
            .total_cmp(&b.weight)
            .then_with(|| a.span.cmp(&b.span))
            .then_with(|| a.u.cmp(&b.u))
            .then_with(|| a.v.cmp(&b.v))
    });

    let mut edge_idx_map: HashMap<(usize, usize), usize> = HashMap::new();
    let mut nbrs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, e) in edges.iter().enumerate() {
        edge_idx_map.insert((e.u, e.v), idx);
        nbrs[e.u].push(e.v);
        nbrs[e.v].push(e.u);
    }

    // 4. Kruskal Spanning Forest: split edges into tree edges (`beta_0`) and `beta_1` creators!
    let mut uf = UnionFind::new(n);
    let mut is_creator = vec![false; edges.len()];
    let mut tree_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, e) in edges.iter().enumerate() {
        if uf.union(e.u, e.v) {
            tree_adj[e.u].push(e.v);
            tree_adj[e.v].push(e.u);
        } else {
            is_creator[idx] = true;
        }
    }

    // 5. Enumerate 3-clique flag triangles weighted with temporal-span penalty.
    let mut tris: Vec<WeightedTri> = Vec::new();
    let mut probes = 0usize;
    'triangles: for u in 0..n {
        for &v in &nbrs[u] {
            if v <= u {
                continue;
            }
            for &w in &nbrs[v] {
                if w <= v {
                    continue;
                }
                probes += 1;
                if probes > MAX_TRIANGLE_PROBES || tris.len() >= MAX_TRIANGLES {
                    break 'triangles;
                }
                if let (Some(&e_uv), Some(&e_vw), Some(&e_uw)) = (
                    edge_idx_map.get(&(u, v)),
                    edge_idx_map.get(&(v, w)),
                    edge_idx_map.get(&(u, w)),
                ) {
                    // Never fill triangles containing an explicit Dung `Opposes` attack edge:
                    // dialectical opposition cycles are essential β₁ paradoxes, not jitter!
                    let has_opposes = opposes_edges.contains(&(u, v))
                        || opposes_edges.contains(&(v, w))
                        || opposes_edges.contains(&(u, w));
                    if has_opposes {
                        continue;
                    }
                    // Nor the triangle of a return chord `u..w` through the step `v` between
                    // them. Two side notes of one step with the same text are not a return.
                    if return_chords.contains(&(u, w))
                        && structural.contains(&(u, v))
                        && structural.contains(&(v, w))
                    {
                        continue;
                    }
                    let span = w.saturating_sub(u) as f32;
                    let phi = (1.0 + span).ln() / w_norm;
                    let base = edges[e_uv]
                        .weight
                        .max(edges[e_vw].weight)
                        .max(edges[e_uw].weight);
                    let weight = base.max(lambda_span * phi).min(eps_max);
                    tris.push(WeightedTri {
                        edges: [e_uv, e_vw, e_uw],
                        weight,
                    });
                }
            }
        }
    }
    tris.sort_by(|a, b| a.weight.total_cmp(&b.weight));

    // 6. Standard left-to-right Z2 column reduction of ∂₂ restricted to the co-tree
    //    (`is_creator`) edges. No clearing/twist optimisation is applied.
    let mut cols: Vec<Vec<usize>> = Vec::with_capacity(tris.len());
    let mut pivot_owner: HashMap<usize, usize> = HashMap::new();
    let mut killed: HashMap<usize, f32> = HashMap::new();

    for (j, tri) in tris.iter().enumerate() {
        let mut col: Vec<usize> = tri
            .edges
            .iter()
            .copied()
            .filter(|&ei| is_creator[ei])
            .collect();
        col.sort_unstable();

        while let Some(&piv) = col.last() {
            if let Some(&owner_j) = pivot_owner.get(&piv) {
                col = sym_diff_sorted(&col, &cols[owner_j]);
            } else {
                pivot_owner.insert(piv, j);
                killed.insert(piv, tri.weight);
                break;
            }
        }
        cols.push(col);
    }

    // 7. Build directed adjacency (`Opposes` + backward retry `Supports`) to separate
    //    true directed feedback cycles (Condorcet 3-cycles, 2-cycles, and retry helices)
    //    from benign undirected DAG diamonds (e.g. Dung R1 reinstatement), deduplicated!
    let mut dir_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for l in &proof.links {
        if l.from < n && l.to < n {
            if l.style == LinkStyle::Opposes {
                dir_adj[l.from].push(l.to);
            } else if l.from > l.to {
                // Backward `Supports` edge (e.g. retry loop closing turn 3 -> turn 1):
                // add causal spine path `l.to -> ... -> l.from` + back-edge `l.from -> l.to`.
                dir_adj[l.from].push(l.to);
            }
        }
    }

    // Extract canonical directed feedback cycles first:
    // (a) Opposes dialectical cycles (2-cycles p=0.86, 3-cycles p=0.94),
    // (b) Backward retry helices (p=0.78).
    let mut loops = Vec::new();
    let mut seen_sets: HashSet<Vec<usize>> = HashSet::new();
    let mut cycle_nodes: HashSet<usize> = HashSet::new();

    for start in 0..n {
        let mut stack: Vec<(usize, Vec<usize>)> = vec![(start, vec![start])];
        while let Some((cur, path)) = stack.pop() {
            if path.len() > MAX_CYCLE_VERTICES {
                continue;
            }
            for &nxt in &dir_adj[cur] {
                if nxt == start && path.len() >= 2 {
                    let mut canon = path.clone();
                    canon.sort_unstable();
                    if seen_sets.insert(canon) {
                        for &vid in &path {
                            cycle_nodes.insert(vid);
                        }
                        let mut lp = cycle_loop(proof, &path);
                        lp.id = loops.len();
                        loops.push(lp);
                    }
                } else if nxt > start && !path.contains(&nxt) {
                    let mut p2 = path.clone();
                    p2.push(nxt);
                    stack.push((nxt, p2));
                }
            }
        }
    }

    // A strongly connected component larger than the bounded search can cover still holds a
    // directed cycle. Report the shortest one through its smallest vertex (for a plain ring,
    // the ring itself), and keep the undirected pass away from the whole component.
    let (component, count) = crate::graph_math::components(&dir_adj);
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); count];
    for v in 0..n {
        members[component[v]].push(v);
    }
    for group in members.iter().filter(|g| g.len() > MAX_CYCLE_VERTICES) {
        let root = group[0];
        let mut prev = vec![usize::MAX; n];
        let mut queue = std::collections::VecDeque::from([root]);
        let mut last = None;
        'search: while let Some(cur) = queue.pop_front() {
            for &nxt in &dir_adj[cur] {
                if nxt == root {
                    last = Some(cur);
                    break 'search;
                }
                if component[nxt] == component[root] && prev[nxt] == usize::MAX {
                    prev[nxt] = cur;
                    queue.push_back(nxt);
                }
            }
        }
        cycle_nodes.extend(group.iter().copied());
        let Some(mut cur) = last else { continue };
        let mut path = vec![cur];
        while cur != root {
            cur = prev[cur];
            path.push(cur);
        }
        path.reverse();
        let mut canon = path.clone();
        canon.sort_unstable();
        if seen_sets.insert(canon) {
            let mut lp = cycle_loop(proof, &path);
            lp.id = loops.len();
            loops.push(lp);
        }
    }

    // Explicit backward retry-helix links (`l.from > l.to` on `Supports`) -> p = 0.78!
    for l in &proof.links {
        if l.style == LinkStyle::Supports && l.from > l.to && l.from < n {
            let verts: Vec<usize> = (l.to..=l.from).collect();
            let mut canon = verts.clone();
            canon.sort_unstable();
            if seen_sets.insert(canon) {
                for &vid in &verts {
                    cycle_nodes.insert(vid);
                }
                let mut lp = helix_loop(proof, l.from, l.to);
                lp.id = loops.len();
                loops.push(lp);
            }
        }
    }

    // Implicit returns that survive the reduction (skipping any that touch a directed
    // feedback cycle already reported).
    for (ei, e) in edges.iter().enumerate() {
        if !is_creator[ei] {
            continue;
        }
        if cycle_nodes.contains(&e.u) || cycle_nodes.contains(&e.v) {
            continue;
        }
        // Only a return chord can close a loop here. A cycle of forward links alone (a
        // reconverging diamond, an error node pointing at the conclusion) is not feedback.
        if !return_chords.contains(&(e.u, e.v)) {
            continue;
        }
        let birth = e.weight;
        let death = killed.get(&ei).copied().unwrap_or(0.65).max(birth);
        let essential = false;
        let persistence = (death - birth).max(0.0);
        if persistence < 0.02 && !essential {
            continue;
        }
        let vertices = extract_tree_cycle(e.u, e.v, &tree_adj);
        let mut canon = vertices.clone();
        canon.sort_unstable();
        if !seen_sets.insert(canon) {
            continue;
        }
        let u_short = proof.nodes[e.u]
            .title
            .split('·')
            .next()
            .unwrap_or(&proof.nodes[e.u].title)
            .trim();
        let v_short = proof.nodes[e.v]
            .title
            .split('·')
            .next()
            .unwrap_or(&proof.nodes[e.v].title)
            .trim();
        let label = format!("β₁ ({}v) {u_short} ↔ {v_short}", vertices.len());
        loops.push(PersistenceLoop {
            id: loops.len(),
            birth,
            death,
            persistence,
            label,
            vertices,
            essential,
        });
    }

    loops.sort_by(|a, b| {
        b.persistence
            .total_cmp(&a.persistence)
            .then_with(|| a.birth.total_cmp(&b.birth))
    });
    for (i, lp) in loops.iter_mut().enumerate() {
        lp.id = i;
    }
    loops
}

fn sym_diff_sorted(a: &[usize], b: &[usize]) -> Vec<usize> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strand(titles: &[&str]) -> ProofStrand {
        let nodes: Vec<String> = titles
            .iter()
            .enumerate()
            .map(|(i, t)| format!(r#"{{"id":"{i}","title":"{t}"}}"#))
            .collect();
        let doc = format!(r#"{{"format":"scry-trace/1","nodes":[{}]}}"#, nodes.join(","));
        crate::lean::parse_scry_trace_json("t", &doc).unwrap()
    }

    #[test]
    fn at_most_one_chord_per_step_however_often_a_state_repeats() {
        let titles: Vec<&str> = (0..600).map(|i| if i % 2 == 0 { "ping" } else { "pong" }).collect();
        let chords = state_returns(&strand(&titles));
        assert_eq!(chords.len(), 598);
        assert!(chords.iter().all(|c| c.t - c.u == 2 && c.exact));
    }

    #[test]
    fn the_chord_cap_holds() {
        let titles: Vec<&str> = (0..3 * MAX_IMPLICIT_CHORDS).map(|i| if i % 2 == 0 { "a" } else { "b" }).collect();
        assert_eq!(state_returns(&strand(&titles)).len(), MAX_IMPLICIT_CHORDS);
    }
}
