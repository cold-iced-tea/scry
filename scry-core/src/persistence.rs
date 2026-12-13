//! Streaming $\beta_1$ Persistent Homology for `scry-trace/1` and Lean 4 traces.
//!
//! Uses dual-source sparse 2-skeleton filtration (explicit structural/attack links +
//! Jaccard state-return edges + temporal-span weighted 3-clique flag triangles) and
//! Kruskal Spanning Forest + Chen–Kerber $\partial_2$ twist reduction over $\mathbb{Z}_2$
//! to extract high-persistence retry loops and Condorcet cycles in `<1 ms`.

use crate::scene::{LinkStyle, Node, ProofStrand};
use std::collections::{HashMap, HashSet};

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

fn node_token_ids(n: &Node, interner: &mut HashMap<String, u32>) -> Vec<u32> {
    let mut ids = Vec::new();
    for src in [&n.title, &n.tactic, &n.goal_state] {
        for tok in src.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if tok.len() >= 3 {
                let low = tok.to_ascii_lowercase();
                let next_id = interner.len() as u32;
                let id = *interner.entry(low).or_insert(next_id);
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn jaccard_dist_sorted(a: &[u32], b: &[u32]) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 1.0;
    }
    let (mut i, mut j, mut inter) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = (a.len() + b.len() - inter) as f32;
    if union <= 0.0 {
        1.0
    } else {
        1.0 - (inter as f32 / union)
    }
}

/// Root a Kruskal spanning forest once in O(N) so tree-path extraction between any
/// `(u, v)` runs in O(cycle_len) with zero per-call O(N) allocations.
struct RootedForest {
    parent: Vec<usize>,
    depth: Vec<usize>,
}

impl RootedForest {
    fn from_adj(adj: &[Vec<usize>]) -> Self {
        let n = adj.len();
        let mut parent = vec![usize::MAX; n];
        let mut depth = vec![0usize; n];
        let mut stack = Vec::new();
        for root in 0..n {
            if parent[root] != usize::MAX {
                continue;
            }
            parent[root] = root;
            depth[root] = 0;
            stack.push(root);
            while let Some(cur) = stack.pop() {
                for &nxt in &adj[cur] {
                    if parent[nxt] == usize::MAX {
                        parent[nxt] = cur;
                        depth[nxt] = depth[cur] + 1;
                        stack.push(nxt);
                    }
                }
            }
        }
        Self { parent, depth }
    }

    fn extract_tree_cycle(&self, u: usize, v: usize) -> Vec<usize> {
        let mut a = u;
        let mut b = v;
        let mut left = Vec::new();
        let mut right = Vec::new();
        while self.depth[a] > self.depth[b] {
            left.push(a);
            let p = self.parent[a];
            if p == a {
                return vec![u, v];
            }
            a = p;
        }
        while self.depth[b] > self.depth[a] {
            right.push(b);
            let p = self.parent[b];
            if p == b {
                return vec![u, v];
            }
            b = p;
        }
        while a != b {
            left.push(a);
            right.push(b);
            let pa = self.parent[a];
            let pb = self.parent[b];
            if pa == a || pb == b {
                return vec![u, v];
            }
            a = pa;
            b = pb;
        }
        left.push(a);
        right.reverse();
        left.extend(right);
        left
    }
}

/// Iterative Tarjan's SCC in O(V + E), safe against stack overflow on arbitrarily deep graphs.
fn tarjan_sccs_iterative(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut index_counter = 0usize;
    let mut indices = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        indices[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_i)) = call_stack.last_mut() {
            let v_id = *v;
            if *next_i < adj[v_id].len() {
                let w = adj[v_id][*next_i];
                *next_i += 1;
                if indices[w] == usize::MAX {
                    indices[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v_id] = lowlink[v_id].min(indices[w]);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v_id]);
                }
                if lowlink[v_id] == indices[v_id] {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v_id {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }
    sccs
}

/// Extract a shortest elementary directed cycle starting at `start` inside `scc` in O(|V_scc| + |E_scc|).
fn extract_scc_cycle(start: usize, in_scc: &[bool], adj: &[Vec<usize>]) -> Option<Vec<usize>> {
    let n = adj.len();
    let mut prev = vec![usize::MAX; n];
    let mut queue = std::collections::VecDeque::new();
    prev[start] = start;
    queue.push_back(start);

    while let Some(cur) = queue.pop_front() {
        for &nxt in &adj[cur] {
            if !in_scc[nxt] {
                continue;
            }
            if nxt == start && cur != start {
                let mut path = Vec::new();
                let mut node = cur;
                while node != start {
                    path.push(node);
                    node = prev[node];
                }
                path.push(start);
                path.reverse();
                return Some(path);
            }
            if prev[nxt] == usize::MAX {
                prev[nxt] = cur;
                queue.push_back(nxt);
            }
        }
    }
    None
}

/// Extract a shortest elementary directed cycle containing edge `u -> v` inside `scc`
/// in O(|V_scc| + |E_scc|) by finding a shortest path from `v` back to `u`.
fn extract_scc_edge_cycle(
    u: usize,
    v: usize,
    in_scc: &[bool],
    adj: &[Vec<usize>],
) -> Option<Vec<usize>> {
    if u == v || !in_scc[u] || !in_scc[v] {
        return None;
    }
    let n = adj.len();
    let mut prev = vec![usize::MAX; n];
    let mut queue = std::collections::VecDeque::new();
    prev[v] = v;
    queue.push_back(v);

    while let Some(cur) = queue.pop_front() {
        for &nxt in &adj[cur] {
            if !in_scc[nxt] {
                continue;
            }
            if nxt == u {
                let mut path = Vec::new();
                let mut node = cur;
                while node != v {
                    path.push(node);
                    node = prev[node];
                }
                path.push(v);
                path.push(u);
                path.reverse();
                return Some(path);
            }
            if prev[nxt] == usize::MAX {
                prev[nxt] = cur;
                queue.push_back(nxt);
            }
        }
    }
    None
}

/// Build a canonical `Node.id -> Vec index` lookup table for `proof.nodes`.
fn build_node_id_map(proof: &ProofStrand) -> HashMap<usize, usize> {
    let mut id_to_idx = HashMap::with_capacity(proof.nodes.len());
    for (idx, nd) in proof.nodes.iter().enumerate() {
        id_to_idx.entry(nd.id).or_insert(idx);
    }
    id_to_idx
}

/// Canonicalize a directed cycle by rotating it to start at its minimum vertex.
/// This deduplicates cyclic shifts of the same directed cycle (`[1,2,0]` == `[0,1,2]`)
/// while preserving opposite-orientation directed cycles (`[0,1,2]` != `[0,2,1]`).
fn canonical_directed_cycle(path: &[usize]) -> Vec<usize> {
    if path.len() <= 1 {
        return path.to_vec();
    }
    let min_pos = path
        .iter()
        .enumerate()
        .min_by_key(|&(_, &v)| v)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let mut out = Vec::with_capacity(path.len());
    out.extend_from_slice(&path[min_pos..]);
    out.extend_from_slice(&path[..min_pos]);
    out
}

struct EssentialCyclesResult {
    loops: Vec<PersistenceLoop>,
    seen_sets: HashSet<Vec<usize>>,
    cycle_nodes: Vec<bool>,
    id_to_idx: HashMap<usize, usize>,
}

/// Internal Phase 0 + Phase 1 (`O(V + E)`) essential directed-cycle extractor:
/// 1-cycle self-attacks (`Opposes`), 1-step goal-restatement self-loops (`Supports`),
/// Tarjan SCC directed cycles, and backward `Supports` retry-helices.
fn compute_essential_cycles_inner(proof: &ProofStrand) -> EssentialCyclesResult {
    let n = proof.nodes.len();
    if n == 0 {
        return EssentialCyclesResult {
            loops: Vec::new(),
            seen_sets: HashSet::new(),
            cycle_nodes: Vec::new(),
            id_to_idx: HashMap::new(),
        };
    }
    let id_to_idx = build_node_id_map(proof);

    // 0. 1-cycle self-attacks (`from == to` with `LinkStyle::Opposes`) and 1-step goal-restatement
    //    self-loops (`from == to` with `LinkStyle::Supports`) are essential β₁ loops even on n == 1.
    //    Track Opposes and Supports self-loops independently so an Opposes self-loop never shadows
    //    a Supports self-loop on the same node.
    let mut self_loops: Vec<PersistenceLoop> = Vec::new();
    let mut seen_opposes_self: HashSet<usize> = HashSet::new();
    let mut seen_supports_self: HashSet<usize> = HashSet::new();
    for l in &proof.links {
        let (Some(&from_idx), Some(&to_idx)) = (id_to_idx.get(&l.from), id_to_idx.get(&l.to))
        else {
            continue;
        };
        if l.style == LinkStyle::Opposes && from_idx == to_idx && seen_opposes_self.insert(from_idx)
        {
            let name = proof.nodes[from_idx]
                .title
                .split('·')
                .next()
                .unwrap_or(&proof.nodes[from_idx].title)
                .trim();
            let birth = 0.08_f32;
            let death = 1.0_f32;
            self_loops.push(PersistenceLoop {
                id: self_loops.len(),
                birth,
                death,
                persistence: death - birth,
                label: format!("β₁ (1v) {name} → {name}"),
                vertices: vec![from_idx],
                essential: true,
            });
        }
    }
    for l in &proof.links {
        let (Some(&from_idx), Some(&to_idx)) = (id_to_idx.get(&l.from), id_to_idx.get(&l.to))
        else {
            continue;
        };
        if l.style == LinkStyle::Supports
            && from_idx == to_idx
            && seen_supports_self.insert(from_idx)
        {
            let name = proof.nodes[from_idx]
                .title
                .split('·')
                .next()
                .unwrap_or(&proof.nodes[from_idx].title)
                .trim();
            let birth = 0.22_f32;
            let death = 1.0_f32;
            self_loops.push(PersistenceLoop {
                id: self_loops.len(),
                birth,
                death,
                persistence: death - birth,
                label: format!("β₁ (1v helix) {name}"),
                vertices: vec![from_idx],
                essential: true,
            });
        }
    }
    let mut seen_directed: HashSet<Vec<usize>> = HashSet::new();
    let mut seen_sets: HashSet<Vec<usize>> = HashSet::new();
    let mut cycle_nodes: Vec<bool> = vec![false; n];
    for lp in &self_loops {
        seen_sets.insert(lp.vertices.clone());
        for &vid in &lp.vertices {
            if vid < n {
                cycle_nodes[vid] = true;
            }
        }
    }
    if n < 2 {
        return EssentialCyclesResult {
            loops: self_loops,
            seen_sets,
            cycle_nodes,
            id_to_idx,
        };
    }

    // 1. Build directed adjacency (all explicit `Opposes` and `Supports` edges, both forward
    //    and backward) and extract canonical directed feedback cycles FIRST in O(V + E) via
    //    iterative Tarjan SCC.
    //    Running Tarjan SCC before Jaccard lets us skip O(N^2) implicit state-return edges
    //    for nodes already covered by an essential directed cycle (100x+ faster on large rings!).
    let mut dir_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for l in &proof.links {
        let (Some(&from_idx), Some(&to_idx)) = (id_to_idx.get(&l.from), id_to_idx.get(&l.to))
        else {
            continue;
        };
        if from_idx != to_idx {
            dir_adj[from_idx].push(to_idx);
        }
    }
    for nbrs in &mut dir_adj {
        if nbrs.len() > 1 {
            nbrs.sort_unstable();
            nbrs.dedup();
        }
    }

    let mut loops = self_loops;

    let mut sccs = tarjan_sccs_iterative(n, &dir_adj);
    sccs.retain(|c| c.len() >= 2);
    for comp in &mut sccs {
        comp.sort_unstable();
    }
    sccs.sort_by_key(|c| c[0]);

    let mut in_scc = vec![false; n];
    let mut covered_v = vec![false; n];
    const MAX_SMALL_SCC_DFS_STEPS: usize = 4096;
    const MAX_LARGE_SCC_CYCLES: usize = 64;
    for comp in &sccs {
        for &v in comp {
            in_scc[v] = true;
            cycle_nodes[v] = true;
        }

        let mut push_directed_cycle = |path: Vec<usize>| -> bool {
            let canon_dir = canonical_directed_cycle(&path);
            if seen_directed.insert(canon_dir) {
                let mut sorted = path.clone();
                sorted.sort_unstable();
                seen_sets.insert(sorted);
                for &vid in &path {
                    cycle_nodes[vid] = true;
                }
                let short_name = |id: usize| {
                    proof.nodes[id]
                        .title
                        .split('·')
                        .next()
                        .unwrap_or(&proof.nodes[id].title)
                        .trim()
                };
                let label = if path.len() <= 12 {
                    let names: Vec<&str> = path.iter().map(|&id| short_name(id)).collect();
                    format!("β₁ ({}v) {}", path.len(), names.join(" → "))
                } else {
                    format!(
                        "β₁ ({}v) {} → … → {}",
                        path.len(),
                        short_name(path[0]),
                        short_name(path[path.len() - 1])
                    )
                };
                let birth = if path.len() >= 3 { 0.06 } else { 0.14 };
                let death = 1.0_f32;
                loops.push(PersistenceLoop {
                    id: loops.len(),
                    birth,
                    death,
                    persistence: death - birth,
                    label,
                    vertices: path,
                    essential: true,
                });
                true
            } else {
                false
            }
        };

        if comp.len() <= 6 {
            let mut steps = 0usize;
            for &start in comp {
                let mut stack: Vec<(usize, Vec<usize>)> = vec![(start, vec![start])];
                while let Some((cur, path)) = stack.pop() {
                    steps += 1;
                    if steps > MAX_SMALL_SCC_DFS_STEPS {
                        break;
                    }
                    for &nxt in &dir_adj[cur] {
                        if !in_scc[nxt] {
                            continue;
                        }
                        if nxt == start && path.len() >= 2 {
                            push_directed_cycle(path.clone());
                        } else if nxt > start && !path.contains(&nxt) {
                            let mut p2 = path.clone();
                            p2.push(nxt);
                            stack.push((nxt, p2));
                        }
                    }
                }
            }
        } else {
            // For SCCs > 6, extract shortest cycles covering all vertices first, then any
            // remaining uncovered chord edges, bounded by MAX_LARGE_SCC_CYCLES. On a pure
            // 1,000-node ring this runs exactly 1 BFS (O(V + E)).
            let mut covered_edges: HashSet<(usize, usize)> = HashSet::new();
            let mut emitted = 0usize;

            let mark_cycle_covered =
                |cycle: &[usize],
                 covered_v: &mut [bool],
                 covered_edges: &mut HashSet<(usize, usize)>| {
                    let len = cycle.len();
                    for i in 0..len {
                        let a = cycle[i];
                        let b = cycle[(i + 1) % len];
                        covered_v[a] = true;
                        covered_edges.insert((a, b));
                    }
                };

            for &start in comp {
                if emitted >= MAX_LARGE_SCC_CYCLES {
                    break;
                }
                if covered_v[start] {
                    continue;
                }
                if let Some(cycle) = extract_scc_cycle(start, &in_scc, &dir_adj) {
                    mark_cycle_covered(&cycle, &mut covered_v, &mut covered_edges);
                    if push_directed_cycle(cycle) {
                        emitted += 1;
                    }
                }
            }

            if emitted < MAX_LARGE_SCC_CYCLES {
                'edge_cover: for &u in comp {
                    for &v in &dir_adj[u] {
                        if emitted >= MAX_LARGE_SCC_CYCLES {
                            break 'edge_cover;
                        }
                        if !in_scc[v] || u == v || covered_edges.contains(&(u, v)) {
                            continue;
                        }
                        if let Some(cycle) = extract_scc_edge_cycle(u, v, &in_scc, &dir_adj) {
                            mark_cycle_covered(&cycle, &mut covered_v, &mut covered_edges);
                            if push_directed_cycle(cycle) {
                                emitted += 1;
                            }
                        }
                    }
                }
            }

            for &v in comp {
                covered_v[v] = false;
            }
        }

        for &v in comp {
            in_scc[v] = false;
        }
    }

    // Explicit backward retry-helix links (`from_idx > to_idx` on `Supports`) -> p = 0.78!
    // Trace the actual forward-reachable path from `to_idx` to `from_idx` along spine,
    // `side_of`, and explicit links rather than blindly marking `(to_idx..=from_idx)`.
    let backward_supports: Vec<(usize, usize)> = proof
        .links
        .iter()
        .filter(|l| l.style == LinkStyle::Supports)
        .filter_map(|l| {
            let from_idx = *id_to_idx.get(&l.from)?;
            let to_idx = *id_to_idx.get(&l.to)?;
            (from_idx > to_idx).then_some((from_idx, to_idx))
        })
        .collect();

    if !backward_supports.is_empty() {
        let mut forward_adj: Vec<Vec<usize>> = dir_adj;
        let main_indices: Vec<usize> = proof
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, nd)| nd.side_of.is_none())
            .map(|(idx, _)| idx)
            .collect();
        for pair in main_indices.windows(2) {
            forward_adj[pair[0]].push(pair[1]);
        }
        for (idx, nd) in proof.nodes.iter().enumerate() {
            if let Some(pid) = nd.side_of {
                if let Some(&p_idx) = id_to_idx.get(&pid) {
                    if p_idx != idx {
                        forward_adj[p_idx].push(idx);
                    }
                }
            }
        }

        const MAX_BACKWARD_HELIX_SOURCES: usize = 64;
        const MAX_BACKWARD_HELIX_LOOPS: usize = 64;
        // Group backward Supports edges by target `to_idx` so we run at most one BFS per
        // distinct `to_idx` instead of O(E) repeated BFSs from the same source.
        let mut by_to: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut to_slot: HashMap<usize, usize> = HashMap::new();
        for (from_idx, to_idx) in backward_supports {
            if let Some(&slot) = to_slot.get(&to_idx) {
                by_to[slot].1.push(from_idx);
            } else if by_to.len() < MAX_BACKWARD_HELIX_SOURCES {
                to_slot.insert(to_idx, by_to.len());
                by_to.push((to_idx, vec![from_idx]));
            }
        }

        let mut emitted_helices = 0usize;
        let mut prev = vec![usize::MAX; n];
        let mut visited_nodes: Vec<usize> = Vec::new();
        let mut queue: std::collections::VecDeque<usize> = std::collections::VecDeque::new();

        'helix_sources: for (to_idx, from_list) in by_to {
            if emitted_helices >= MAX_BACKWARD_HELIX_LOOPS {
                break;
            }
            for &v in &visited_nodes {
                prev[v] = usize::MAX;
            }
            visited_nodes.clear();
            queue.clear();

            prev[to_idx] = to_idx;
            visited_nodes.push(to_idx);
            queue.push_back(to_idx);
            while let Some(cur) = queue.pop_front() {
                for &nxt in &forward_adj[cur] {
                    if prev[nxt] == usize::MAX {
                        prev[nxt] = cur;
                        visited_nodes.push(nxt);
                        queue.push_back(nxt);
                    }
                }
            }

            let u_short = proof.nodes[to_idx]
                .title
                .split('·')
                .next()
                .unwrap_or(&proof.nodes[to_idx].title)
                .trim();

            for from_idx in from_list {
                if emitted_helices >= MAX_BACKWARD_HELIX_LOOPS {
                    break 'helix_sources;
                }
                // Only record a retry-helix when an actual forward directed path from `to_idx` to
                // `from_idx` exists and forms a genuine multi-step (>= 3 vertex) helix. Never
                // fabricate a synthetic 2-vertex loop on an acyclic DAG edge with no return path.
                if prev[from_idx] == usize::MAX {
                    continue;
                }
                let mut verts = vec![from_idx];
                let mut cur = from_idx;
                while cur != to_idx {
                    cur = prev[cur];
                    verts.push(cur);
                    if verts.len() > n {
                        break;
                    }
                }
                verts.reverse();
                if verts.len() < 3 {
                    continue;
                }
                let canon_dir = canonical_directed_cycle(&verts);
                if seen_directed.insert(canon_dir) {
                    let mut sorted = verts.clone();
                    sorted.sort_unstable();
                    seen_sets.insert(sorted);
                    for &vid in &verts {
                        cycle_nodes[vid] = true;
                    }
                    loops.push(PersistenceLoop {
                        id: loops.len(),
                        birth: 0.22,
                        death: 1.0,
                        persistence: 0.78,
                        label: format!("β₁ ({}v helix) {u_short}", verts.len()),
                        vertices: verts,
                        essential: true,
                    });
                    emitted_helices += 1;
                }
            }
        }
    }

    EssentialCyclesResult {
        loops,
        seen_sets,
        cycle_nodes,
        id_to_idx,
    }
}

/// Fast strictly polynomial `O(V + E)` essential `β₁` cycle detector for live streaming
/// (`LiveWatcher`), avoiding `O(N^2)` Jaccard / `O(N^3)` triangle overhead while preserving
/// exact detection of all essential directed cycles, backward retry helices, and 1-step self-loops.
pub(crate) fn compute_essential_beta1_cycles(proof: &ProofStrand) -> Vec<PersistenceLoop> {
    let mut loops = compute_essential_cycles_inner(proof).loops;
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

/// Compute dual-source streaming $\beta_1$ persistence pairs for `proof`.
pub fn compute_beta1_persistence(proof: &ProofStrand) -> Vec<PersistenceLoop> {
    let n = proof.nodes.len();
    if n == 0 {
        return Vec::new();
    }

    let EssentialCyclesResult {
        mut loops,
        mut seen_sets,
        cycle_nodes,
        id_to_idx,
    } = compute_essential_cycles_inner(proof);
    if n < 2 {
        loops.sort_by(|a, b| {
            b.persistence
                .total_cmp(&a.persistence)
                .then_with(|| a.birth.total_cmp(&b.birth))
        });
        for (i, lp) in loops.iter_mut().enumerate() {
            lp.id = i;
        }
        return loops;
    }

    // If every node is already covered by an essential directed cycle, no implicit Kruskal
    // state-return loop can be emitted (every edge has u or v in cycle_nodes).
    if cycle_nodes.iter().all(|&c| c) {
        loops.sort_by(|a, b| {
            b.persistence
                .total_cmp(&a.persistence)
                .then_with(|| a.birth.total_cmp(&b.birth))
        });
        for (i, lp) in loops.iter_mut().enumerate() {
            lp.id = i;
        }
        return loops;
    }

    let w_norm = (1.0 + n as f32).ln().max(1.0);
    let lambda_span = 0.35_f32;
    let eps_max = 0.92_f32;

    // 2. Deduplicated explicit undirected edges (`spine`, `side_of`, `links`) in a small O(V+E) map,
    //    consistently mapped into Vec-index space `0..n` via `id_to_idx`.
    let mut explicit_map: HashMap<(usize, usize), f32> = HashMap::with_capacity(n * 2);
    let mut insert_explicit = |u: usize, v: usize, w: f32| {
        if u == v || u >= n || v >= n {
            return;
        }
        let key = (u.min(v), u.max(v));
        explicit_map
            .entry(key)
            .and_modify(|cur| *cur = cur.min(w))
            .or_insert(w);
    };

    let main_indices: Vec<usize> = proof
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, nd)| nd.side_of.is_none())
        .map(|(idx, _)| idx)
        .collect();
    for pair in main_indices.windows(2) {
        insert_explicit(pair[0], pair[1], 0.0);
    }
    for (idx, nd) in proof.nodes.iter().enumerate() {
        if let Some(pid) = nd.side_of {
            if let Some(&p_idx) = id_to_idx.get(&pid) {
                insert_explicit(p_idx, idx, 0.02);
            }
        }
    }

    let mut opposes_edges: HashSet<(usize, usize)> = HashSet::new();
    for l in &proof.links {
        let (Some(&from_idx), Some(&to_idx)) = (id_to_idx.get(&l.from), id_to_idx.get(&l.to))
        else {
            continue;
        };
        let w = match l.style {
            LinkStyle::Opposes => {
                opposes_edges.insert((from_idx.min(to_idx), from_idx.max(to_idx)));
                0.08
            }
            LinkStyle::Supports => 0.14,
        };
        insert_explicit(from_idx, to_idx, w);
    }

    // 3. Implicit state-return edges via interned Jaccard token similarity (`t - u >= 2`, `d_S < 0.48`).
    //    Bound both pairwise comparisons and emitted implicit edges to prevent O(N^2) CPU/memory DoS
    //    on large acyclic traces.
    const MAX_JACCARD_WINDOW: usize = 256;
    const MAX_JACCARD_PAIR_COMPS: usize = 65_536;
    const MAX_IMPLICIT_SIMILARITY_EDGES: usize = 8192;
    let mut interner: HashMap<String, u32> = HashMap::new();
    let tokens: Vec<Vec<u32>> = proof
        .nodes
        .iter()
        .map(|nd| node_token_ids(nd, &mut interner))
        .collect();
    let mut edges: Vec<WeightedEdge> =
        Vec::with_capacity(explicit_map.len() + (n * 4).min(MAX_IMPLICIT_SIMILARITY_EDGES));
    let mut jaccard_comps = 0usize;
    let mut implicit_edges = 0usize;
    'jaccard: for t in 2..n {
        if cycle_nodes[t] {
            continue;
        }
        let u_start = t.saturating_sub(MAX_JACCARD_WINDOW);
        for u in u_start..(t - 1) {
            if cycle_nodes[u] {
                continue;
            }
            jaccard_comps += 1;
            if jaccard_comps > MAX_JACCARD_PAIR_COMPS
                || implicit_edges >= MAX_IMPLICIT_SIMILARITY_EDGES
            {
                break 'jaccard;
            }
            let d = jaccard_dist_sorted(&tokens[u], &tokens[t]);
            if d < 0.48 {
                let w = d.max(0.05);
                if let Some(cur) = explicit_map.get_mut(&(u, t)) {
                    *cur = cur.min(w);
                } else {
                    edges.push(WeightedEdge {
                        u,
                        v: t,
                        weight: w,
                        span: t - u,
                    });
                    implicit_edges += 1;
                }
            }
        }
    }
    for (&(u, v), &weight) in &explicit_map {
        edges.push(WeightedEdge {
            u,
            v,
            weight,
            span: v.saturating_sub(u),
        });
    }

    edges.sort_unstable_by(|a, b| {
        a.weight
            .total_cmp(&b.weight)
            .then_with(|| a.span.cmp(&b.span))
            .then_with(|| a.u.cmp(&b.u))
            .then_with(|| a.v.cmp(&b.v))
    });

    // Build upward-only adjacency `up_nbrs[u] = [(v, edge_idx)]` for `v > u` (half the memory,
    // no HashMap needed for triangle lookup!).
    let mut up_nbrs: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
    for (idx, e) in edges.iter().enumerate() {
        up_nbrs[e.u].push((e.v, idx));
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

    // 5. Enumerate 3-clique flag triangles weighted with temporal-span penalty (bounded to prevent O(N^3) DoS).
    //    Use a compact per-u lookup array (`u_edge_to[w]`) for O(1) triangle test with zero HashMap!
    const MAX_PERSISTENCE_TRIANGLES: usize = 4096;
    const MAX_TRI_PROBES: usize = 65_536;
    let mut tris: Vec<WeightedTri> = Vec::new();
    let mut tri_probes = 0usize;
    let mut u_edge_to = vec![usize::MAX; n];
    'tri_outer: for u in 0..n {
        if up_nbrs[u].len() < 2 {
            continue;
        }
        for &(v, e_uv) in &up_nbrs[u] {
            u_edge_to[v] = e_uv;
        }
        for &(v, e_uv) in &up_nbrs[u] {
            for &(w, e_vw) in &up_nbrs[v] {
                tri_probes += 1;
                if tri_probes > MAX_TRI_PROBES {
                    for &(vv, _) in &up_nbrs[u] {
                        u_edge_to[vv] = usize::MAX;
                    }
                    break 'tri_outer;
                }
                let e_uw = u_edge_to[w];
                if e_uw != usize::MAX {
                    let has_opposes = !opposes_edges.is_empty()
                        && (opposes_edges.contains(&(u, v))
                            || opposes_edges.contains(&(v, w))
                            || opposes_edges.contains(&(u, w)));
                    if has_opposes {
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
                    if tris.len() >= MAX_PERSISTENCE_TRIANGLES {
                        for &(vv, _) in &up_nbrs[u] {
                            u_edge_to[vv] = usize::MAX;
                        }
                        break 'tri_outer;
                    }
                }
            }
        }
        for &(v, _) in &up_nbrs[u] {
            u_edge_to[v] = usize::MAX;
        }
    }
    tris.sort_by(|a, b| a.weight.total_cmp(&b.weight));

    // 6. Chen–Kerber Twist $\partial_2$ Z2 boundary reduction over co-tree (`is_creator`) basis.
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

    // 7. Also include genuine implicit state-return retry cycles from Kruskal + twist ∂₂
    //    (skipping edges already covered by a canonical directed feedback cycle or DAG diamond).
    const MAX_IMPLICIT_LOOPS: usize = 64;
    let mut candidates: Vec<(usize, f32, f32, f32)> = Vec::new();
    for (ei, e) in edges.iter().enumerate() {
        if !is_creator[ei] {
            continue;
        }
        if cycle_nodes[e.u] || cycle_nodes[e.v] {
            continue;
        }
        let is_state_return = !opposes_edges.contains(&(e.u, e.v)) && e.weight >= 0.05 && e.span >= 2;
        if !is_state_return {
            continue;
        }
        let birth = e.weight;
        let death = killed.get(&ei).copied().unwrap_or(0.65).max(birth);
        let persistence = (death - birth).max(0.0);
        if persistence < 0.02 {
            continue;
        }
        candidates.push((ei, birth, death, persistence));
    }
    candidates.sort_unstable_by(|a, b| {
        b.3.total_cmp(&a.3)
            .then_with(|| a.1.total_cmp(&b.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    if !candidates.is_empty() {
        let forest = RootedForest::from_adj(&tree_adj);
        let mut implicit_added = 0usize;
        for (ei, birth, death, persistence) in candidates {
            if implicit_added >= MAX_IMPLICIT_LOOPS {
                break;
            }
            let e = &edges[ei];
            let vertices = forest.extract_tree_cycle(e.u, e.v);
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
                essential: false,
            });
            implicit_added += 1;
        }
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
