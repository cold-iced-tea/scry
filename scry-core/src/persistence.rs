//! Loop detection for `scry-trace/1` and Lean traces. Two mechanisms, reported together:
//!
//! 1. **Undirected $H_1$ persistence over $\mathbb{Z}_2$** of a weighted flag 2-complex: explicit
//!    links and all-pairs Jaccard state-return edges (so $\Theta(n^2)$ comparisons), 3-clique
//!    triangles weighted by temporal span (two kinds are deliberately left unfilled, so this
//!    is not a full flag complex: any triangle with an `Opposes` edge, and the triangle an
//!    exact state return `u..w` makes with the step between them), a Kruskal forest to find cycle-creating edges, and
//!    $\partial_2$ column reduction restricted to those edges. These loops carry a computed
//!    birth and death and are marked `essential: false`.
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

use crate::scene::{LinkStyle, Node, ProofStrand};
use std::collections::{HashMap, HashSet};

/// Longest directed feedback cycle the bounded search reports.
pub const MAX_CYCLE_VERTICES: usize = 6;
/// Assigned score of a directed cycle on three or more vertices (birth 0.06, death 1).
pub const SCORE_CYCLE: f32 = 0.94;
/// Assigned score of a mutual two-cycle (birth 0.14, death 1).
pub const SCORE_TWO_CYCLE: f32 = 0.86;
/// Assigned score of a backward-`Supports` retry interval (birth 0.22, death 1).
pub const SCORE_HELIX: f32 = 0.78;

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
#[cfg(test)]
fn jaccard_dist(a: &HashSet<String>, b: &HashSet<String>) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f32;
    let union = (a.len() + b.len()) as f32 - inter;
    if union <= 0.0 {
        1.0
    } else {
        1.0 - (inter / union)
    }
}

/// Pairs `(u, t, distance)` with `t - u >= 2` whose token sets are closer than `0.48`.
///
/// Uses an inverted index, so only pairs that share a token are visited: the cost is the sum
/// of squared posting-list lengths, which is still quadratic when every node shares a word
/// but with a small constant instead of a set intersection per pair.
fn state_return_edges(tokens: &[HashSet<String>]) -> Vec<(usize, usize, f32)> {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    let mut postings: Vec<Vec<usize>> = Vec::new();
    let mut shared = vec![0u32; tokens.len()];
    let mut out = Vec::new();
    for (t, set) in tokens.iter().enumerate() {
        let mine: Vec<usize> = set
            .iter()
            .map(|tok| {
                let next = ids.len();
                *ids.entry(tok.as_str()).or_insert_with(|| {
                    postings.push(Vec::new());
                    next
                })
            })
            .collect();
        let mut seen = Vec::new();
        for &k in &mine {
            for &u in &postings[k] {
                if shared[u] == 0 {
                    seen.push(u);
                }
                shared[u] += 1;
            }
        }
        seen.sort_unstable();
        for u in seen {
            let inter = std::mem::take(&mut shared[u]) as f32;
            if u + 2 > t {
                continue;
            }
            let union = (tokens[u].len() + set.len()) as f32 - inter;
            let d = 1.0 - inter / union;
            if d < 0.48 {
                out.push((u, t, d));
            }
        }
        for k in mine {
            postings[k].push(t);
        }
    }
    out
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

    // 3. Implicit state-return edges via Jaccard token similarity (`t - u >= 2`, `d_S < 0.48`).
    //    An exact return (identical token sets) through one intermediate step is the smallest
    //    loop a trace can hold: A, B, A. A flag complex fills every triangle, so
    //    that loop would die at once; its triangle is left unfilled instead (step 5).
    let structural: HashSet<(usize, usize)> = edge_map.keys().copied().collect();
    let mut exact_returns: HashSet<(usize, usize)> = HashSet::new();
    let title_only = proof.identity.label_fields;
    let tokens: Vec<HashSet<String>> = proof
        .nodes
        .iter()
        .map(|nd| node_tokens(nd, title_only))
        .collect();
    for (u, t, d) in state_return_edges(&tokens) {
        if d == 0.0 && !structural.contains(&(u, t)) {
            exact_returns.insert((u, t));
        }
        // `u < t < n` by construction.
        edge_map
            .entry((u, t))
            .and_modify(|cur| *cur = cur.min(d.max(0.05)))
            .or_insert(d.max(0.05));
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
    for u in 0..n {
        for &v in &nbrs[u] {
            if v <= u {
                continue;
            }
            for &w in &nbrs[v] {
                if w <= v {
                    continue;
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
                    // Nor the triangle of an exact return `u..w` through the step `v` between
                    // them. Two side notes of one step with the same text are not a return.
                    if exact_returns.contains(&(u, w))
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

    // Also include genuine implicit state-return retry cycles from Kruskal + twist ∂₂
    // (skipping edges already covered by a canonical directed feedback cycle or DAG diamond).
    for (ei, e) in edges.iter().enumerate() {
        if !is_creator[ei] {
            continue;
        }
        if cycle_nodes.contains(&e.u) || cycle_nodes.contains(&e.v) {
            continue;
        }
        let is_state_return = !opposes_edges.contains(&(e.u, e.v)) && e.weight >= 0.05 && e.span >= 2;
        if !is_state_return {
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

    #[test]
    fn indexed_state_returns_equal_the_all_pairs_scan() {
        let mut seed = 11u64;
        let mut next = |m: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % m
        };
        for n in [0usize, 1, 2, 3, 40, 170] {
            let tokens: Vec<HashSet<String>> = (0..n)
                .map(|_| (0..next(6)).map(|_| format!("tok{}", next(9))).collect())
                .collect();
            let mut brute = Vec::new();
            for t in 2..n {
                for u in 0..t - 1 {
                    let d = jaccard_dist(&tokens[u], &tokens[t]);
                    if d < 0.48 {
                        brute.push((u, t, d));
                    }
                }
            }
            let mut fast = state_return_edges(&tokens);
            fast.sort_by_key(|e| (e.1, e.0));
            assert_eq!(fast, brute, "n = {n}");
        }
    }
}
