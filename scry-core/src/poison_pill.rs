//! Deliverable #2: Counterfactual Blast-Radius Poison Pills (`<10 us` Early-Cutoff Simulation)
//! & `scry-trace/1` Spore Counterfactual Stress-Testing.
//!
//! Distinguishes:
//! - `MutationKind::InterfaceMutation`: propagates across reverse static dependents using a
//!   visited-set bounded traversal that terminates deterministically on cyclic graphs (Threat 4).
//! - `MutationKind::BodyOnlyMutation`: early cutoff at module boundary (zero static propagation).

use crate::repo::RepoAtlas;
use crate::scene::{CounterfactualState, ProofStrand, Target};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

/// Distinguishes breaking public API/interface edits from private body-only edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationKind {
    /// Public signature / interface change: propagates across static reverse dependents.
    InterfaceMutation,
    /// Private implementation / body-only change: early cutoff at module boundary.
    BodyOnlyMutation,
}

impl MutationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InterfaceMutation => "interface",
            Self::BodyOnlyMutation => "body_only",
        }
    }
}

/// Compact pre-indexed dependency graph for sub-10-microsecond counterfactual poison-pill queries.
#[derive(Debug, Clone)]
pub struct IndexedDependencyGraph {
    pub node_names: Vec<String>,
    pub name_to_id: HashMap<String, usize>,
    /// Reverse static adjacency: `rev_static[v]` = list of nodes `u` that statically depend on `v`.
    pub rev_static: Vec<Vec<usize>>,
    /// Co-change adjacency (undirected): `cochange[v]` = nodes historically co-mutated with `v`
    /// without a direct static edge.
    pub cochange: Vec<Vec<usize>>,
}

/// Deterministic output of a counterfactual poison-pill simulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoisonPillReport {
    pub source_id: usize,
    pub source_name: String,
    pub mutation: MutationKind,
    pub early_cutoff: bool,
    pub direct_static: Vec<usize>,
    pub transitive_static: Vec<usize>,
    pub cochange_ghosts: Vec<usize>,
    pub cycle_detected: bool,
    pub nodes_visited: usize,
    pub elapsed_ns: u64,
}

impl IndexedDependencyGraph {
    /// Build an indexed dependency graph directly from node names, directed dependency edges
    /// `(from_dependent, to_dependency)`, and optional co-change pairs `(a, b)`.
    pub fn from_edges(
        node_names: Vec<String>,
        static_deps: &[(usize, usize)],
        cochanges: &[(usize, usize)],
    ) -> Self {
        let n = node_names.len();
        let mut name_to_id = HashMap::with_capacity(n);
        for (i, name) in node_names.iter().enumerate() {
            name_to_id.insert(name.clone(), i);
        }

        let mut rev_static: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut static_edge_set = std::collections::HashSet::with_capacity(static_deps.len());
        for &(from, to) in static_deps {
            if from < n && to < n {
                rev_static[to].push(from);
                static_edge_set.insert((from.min(to), from.max(to)));
            }
        }
        for adj in &mut rev_static {
            adj.sort_unstable();
            adj.dedup();
        }

        let mut cochange: Vec<Vec<usize>> = vec![Vec::new(); n];
        for &(a, b) in cochanges {
            if a < n && b < n && a != b && !static_edge_set.contains(&(a.min(b), a.max(b))) {
                cochange[a].push(b);
                cochange[b].push(a);
            }
        }
        for adj in &mut cochange {
            adj.sort_unstable();
            adj.dedup();
        }

        Self {
            node_names,
            name_to_id,
            rev_static,
            cochange,
        }
    }

    /// Pre-index a `RepoAtlas` at `commit_idx` into a compact adjacency table.
    pub fn from_atlas(atlas: &RepoAtlas, commit_idx: usize) -> Self {
        let Some(commit) = atlas
            .frames
            .get(commit_idx.min(atlas.frames.len().saturating_sub(1)))
        else {
            return Self::from_edges(Vec::new(), &[], &[]);
        };

        let n = commit.modules.len();
        let mut node_names = vec![String::new(); n];
        let mut name_to_id = HashMap::with_capacity(n);
        for m in &commit.modules {
            if m.id < n {
                node_names[m.id] = m.name.clone();
                name_to_id.insert(m.name.clone(), m.id);
            }
        }

        let mut edges = Vec::with_capacity(atlas.static_deps.len());
        for (from, to) in &atlas.static_deps {
            if let (Some(&u), Some(&v)) = (name_to_id.get(from), name_to_id.get(to)) {
                edges.push((u, v));
            }
        }

        let mut cochanges = Vec::with_capacity(commit.couplings.len());
        for c in &commit.couplings {
            if c.a < n
                && c.b < n
                && commit.modules[c.a].loc > 0
                && commit.modules[c.b].loc > 0
            {
                cochanges.push((c.a, c.b));
            }
        }

        Self::from_edges(node_names, &edges, &cochanges)
    }

    /// Execute a counterfactual poison-pill query on `source_id`.
    ///
    /// - `BodyOnlyMutation`: early cutoff at module boundary (`O(1)`).
    /// - `InterfaceMutation`: visited-set bounded BFS over reverse static dependents (`O(V + E)`),
    ///   terminating deterministically even on cyclic dependency graphs (Threat 4).
    pub fn simulate_poison_pill(
        &self,
        source_id: usize,
        mutation: MutationKind,
    ) -> PoisonPillReport {
        let started = Instant::now();
        let n = self.node_names.len();
        if source_id >= n {
            return PoisonPillReport {
                source_id,
                source_name: String::new(),
                mutation,
                early_cutoff: true,
                direct_static: Vec::new(),
                transitive_static: Vec::new(),
                cochange_ghosts: Vec::new(),
                cycle_detected: false,
                nodes_visited: 0,
                elapsed_ns: started.elapsed().as_nanos() as u64,
            };
        }

        let source_name = self.node_names[source_id].clone();
        if mutation == MutationKind::BodyOnlyMutation {
            return PoisonPillReport {
                source_id,
                source_name,
                mutation,
                early_cutoff: true,
                direct_static: Vec::new(),
                transitive_static: Vec::new(),
                cochange_ghosts: self.cochange[source_id].clone(),
                cycle_detected: false,
                nodes_visited: 1,
                elapsed_ns: started.elapsed().as_nanos() as u64,
            };
        }

        // InterfaceMutation: visited-set bounded BFS (Threat 4: finite termination on cycles).
        let mut visited = vec![false; n];
        visited[source_id] = true;
        let mut nodes_visited = 1usize;
        let mut cycle_detected = false;

        let mut direct_static = Vec::new();
        let mut transitive_static = Vec::new();
        let mut queue: VecDeque<(usize, usize)> = VecDeque::new();

        for &dep in &self.rev_static[source_id] {
            if dep == source_id {
                cycle_detected = true;
                continue;
            }
            if !visited[dep] {
                visited[dep] = true;
                nodes_visited += 1;
                direct_static.push(dep);
                queue.push_back((dep, 1));
            }
        }

        while let Some((curr, depth)) = queue.pop_front() {
            for &next in &self.rev_static[curr] {
                if visited[next] {
                    cycle_detected = true;
                    continue;
                }
                visited[next] = true;
                nodes_visited += 1;
                transitive_static.push(next);
                queue.push_back((next, depth + 1));
            }
        }

        direct_static.sort_unstable();
        transitive_static.sort_unstable();

        let cochange_ghosts: Vec<usize> = self.cochange[source_id]
            .iter()
            .copied()
            .filter(|&p| !visited[p])
            .collect();

        PoisonPillReport {
            source_id,
            source_name,
            mutation,
            early_cutoff: false,
            direct_static,
            transitive_static,
            cochange_ghosts,
            cycle_detected,
            nodes_visited,
            elapsed_ns: started.elapsed().as_nanos() as u64,
        }
    }

    pub fn node_name(&self, id: usize) -> &str {
        self.node_names.get(id).map(String::as_str).unwrap_or("")
    }
}

/// Convenience one-shot helper for simulating a poison pill directly on a `RepoAtlas`.
pub fn simulate_repo_poison_pill(
    atlas: &RepoAtlas,
    commit_idx: usize,
    source_id: usize,
    mutation: MutationKind,
) -> PoisonPillReport {
    let graph = IndexedDependencyGraph::from_atlas(atlas, commit_idx);
    graph.simulate_poison_pill(source_id, mutation)
}

impl PoisonPillReport {
    pub fn to_json(&self, graph: &IndexedDependencyGraph) -> Value {
        let direct: Vec<&str> = self
            .direct_static
            .iter()
            .map(|&id| graph.node_name(id))
            .collect();
        let transitive: Vec<&str> = self
            .transitive_static
            .iter()
            .map(|&id| graph.node_name(id))
            .collect();
        let ghosts: Vec<&str> = self
            .cochange_ghosts
            .iter()
            .map(|&id| graph.node_name(id))
            .collect();
        json!({
            "source_id": self.source_id,
            "source_name": self.source_name,
            "mutation": self.mutation.as_str(),
            "early_cutoff": self.early_cutoff,
            "direct_static": direct,
            "transitive_static": transitive,
            "cochange_ghosts": ghosts,
            "cycle_detected": self.cycle_detected,
            "nodes_visited": self.nodes_visited,
            "elapsed_ns": self.elapsed_ns,
        })
    }
}

/// Result of stress-testing a single `scry-trace/1` outpost/claim with a Spore poison pill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSporeReport {
    pub outpost_id: usize,
    pub outpost_name: String,
    pub library: String,
    pub poisoned_count: usize,
    pub collapsed_count: usize,
    pub resurrected_count: usize,
    pub is_spof: bool,
}

/// Stress-test every outpost/claim in a `scry-trace/1` `ProofStrand` with a Spore poison pill.
pub fn stress_test_trace_claims(proof: &ProofStrand) -> Vec<TraceSporeReport> {
    let mut reports = Vec::with_capacity(proof.outposts.len());
    for op in &proof.outposts {
        let mut cf = CounterfactualState::default();
        cf.toggle_target(Target::Outpost(op.id));
        let rep = cf.evaluate(proof);
        reports.push(TraceSporeReport {
            outpost_id: op.id,
            outpost_name: op.name.clone(),
            library: op.library.clone(),
            poisoned_count: rep.poisoned_count,
            collapsed_count: rep.collapsed_count,
            resurrected_count: rep.resurrected_count,
            is_spof: rep.collapsed_count > 0 || rep.resurrected_count > 0,
        });
    }
    reports.sort_by(|a, b| {
        b.collapsed_count
            .cmp(&a.collapsed_count)
            .then_with(|| b.resurrected_count.cmp(&a.resurrected_count))
            .then_with(|| a.outpost_name.cmp(&b.outpost_name))
    });
    reports
}
