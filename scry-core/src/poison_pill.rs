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
    /// Optional Cargo `[package] name` aliases -> matching module IDs (for unambiguous crate lookup).
    pub package_aliases: HashMap<String, Vec<usize>>,
    /// Forward static adjacency: `fwd_static[u]` = list of nodes `v` that `u` statically depends on.
    pub fwd_static: Vec<Vec<usize>>,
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
            name_to_id.entry(name.clone()).or_insert(i);
        }

        let mut fwd_static: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut rev_static: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut static_edge_set = std::collections::HashSet::with_capacity(static_deps.len());
        for &(from, to) in static_deps {
            if from < n && to < n {
                fwd_static[from].push(to);
                rev_static[to].push(from);
                static_edge_set.insert((from.min(to), from.max(to)));
            }
        }
        for adj in &mut fwd_static {
            adj.sort_unstable();
            adj.dedup();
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
            package_aliases: HashMap::new(),
            fwd_static,
            rev_static,
            cochange,
        }
    }

    /// Resolve a module query by exact path first, then unambiguous Cargo `[package].name` alias
    /// or path basename (e.g. `summonr-core` -> `crates/summonr-core`), failing closed on
    /// ambiguity or missing target.
    pub fn resolve_node_id(&self, query: &str) -> Result<usize, String> {
        if query.is_empty() {
            return Err("unknown module ``".to_string());
        }
        if let Some(&id) = self.name_to_id.get(query) {
            let exact_count = self.node_names.iter().filter(|n| n.as_str() == query).count();
            if exact_count > 1 {
                return Err(format!(
                    "ambiguous module `{query}` appears {exact_count} times in graph"
                ));
            }
            return Ok(id);
        }
        if !query.contains('/') {
            let mut matches: Vec<usize> = Vec::new();
            if let Some(ids) = self.package_aliases.get(query) {
                for &id in ids {
                    if id < self.node_names.len() && !matches.contains(&id) {
                        matches.push(id);
                    }
                }
            }
            for (id, name) in self.node_names.iter().enumerate() {
                if name.rsplit('/').next() == Some(query) && !matches.contains(&id) {
                    matches.push(id);
                }
            }
            if matches.len() == 1 {
                return Ok(matches[0]);
            }
            if matches.len() > 1 {
                let mut names: Vec<&str> = matches
                    .iter()
                    .map(|&id| self.node_name(id))
                    .collect();
                names.sort_unstable();
                return Err(format!(
                    "ambiguous module `{query}` matches multiple paths: {} (specify exact path)",
                    names.join(", ")
                ));
            }
        }
        Err(format!("unknown module `{query}`"))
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
        let mut seen_contiguous = vec![false; n];
        let mut unique_names_check = std::collections::HashSet::with_capacity(n);
        let is_contiguous_unique = commit.modules.iter().all(|m| {
            if m.id < n && !seen_contiguous[m.id] && unique_names_check.insert(m.name.as_str()) {
                seen_contiguous[m.id] = true;
                true
            } else {
                false
            }
        });

        let (node_names, dense_loc, name_to_id, mod_id_to_dense) = if is_contiguous_unique {
            let mut node_names = vec![String::new(); n];
            let mut dense_loc = vec![0i64; n];
            let mut name_to_id = HashMap::with_capacity(n);
            let mut mod_id_to_dense = HashMap::with_capacity(n);
            for m in &commit.modules {
                let dense_id = m.id;
                node_names[dense_id] = m.name.clone();
                dense_loc[dense_id] = m.loc;
                name_to_id.insert(m.name.clone(), dense_id);
                mod_id_to_dense.insert(m.id, dense_id);
            }
            (node_names, dense_loc, name_to_id, mod_id_to_dense)
        } else {
            // Merge/deduplicate duplicate module names instead of silently overwriting
            // `name_to_id` and orphaning earlier nodes.
            let mut node_names = Vec::with_capacity(n);
            let mut dense_loc: Vec<i64> = Vec::with_capacity(n);
            let mut name_to_id: HashMap<String, usize> = HashMap::with_capacity(n);
            let mut mod_id_to_dense = HashMap::with_capacity(n);
            for m in &commit.modules {
                if let Some(&existing_id) = name_to_id.get(&m.name) {
                    dense_loc[existing_id] =
                        dense_loc[existing_id].saturating_add(m.loc.max(0));
                    mod_id_to_dense.insert(m.id, existing_id);
                } else {
                    let dense_id = node_names.len();
                    node_names.push(m.name.clone());
                    dense_loc.push(m.loc);
                    name_to_id.insert(m.name.clone(), dense_id);
                    mod_id_to_dense.insert(m.id, dense_id);
                }
            }
            (node_names, dense_loc, name_to_id, mod_id_to_dense)
        };

        let mut edges = Vec::with_capacity(atlas.static_deps.len());
        for (from, to) in &atlas.static_deps {
            if let (Some(&u), Some(&v)) = (name_to_id.get(from), name_to_id.get(to)) {
                edges.push((u, v));
            }
        }

        let mut cochanges = Vec::with_capacity(commit.couplings.len());
        for c in &commit.couplings {
            if let (Some(&ua), Some(&ub)) = (mod_id_to_dense.get(&c.a), mod_id_to_dense.get(&c.b))
            {
                if dense_loc[ua] > 0 && dense_loc[ub] > 0 {
                    cochanges.push((ua, ub));
                }
            }
        }

        let mut graph = Self::from_edges(node_names, &edges, &cochanges);

        // Populate Cargo `[package] name` aliases strictly confined to `atlas.path`
        // (never climbing to an unrelated parent or CWD git repo via `git rev-parse`).
        let repo_root_str = atlas.path.trim();
        let repo_root = std::path::Path::new(repo_root_str);
        if !repo_root_str.is_empty() && repo_root.is_dir() {
            if let Ok(canon_root) = std::fs::canonicalize(repo_root) {
                for (id, mod_name) in graph.node_names.iter().enumerate() {
                    let Some(text) = read_confined_module_manifest(
                        &canon_root,
                        mod_name,
                        crate::cloister::MAX_INPUT_BYTES,
                    ) else {
                        continue;
                    };
                    let Some(pkg) = crate::repo::parse_cargo_package_name(&text) else {
                        continue;
                    };
                    let valid_pkg = !pkg.is_empty()
                        && !pkg.contains('/')
                        && pkg
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                    if !valid_pkg {
                        continue;
                    }
                    // Reject aliases that collide with another module's exact name or basename
                    // (preventing foreign manifests from triggering Unfathomed ambiguity DoS).
                    let own_basename = mod_name.rsplit('/').next();
                    let collides_exact = graph
                        .name_to_id
                        .get(&pkg)
                        .is_some_and(|&other_id| other_id != id);
                    let collides_other_basename = own_basename != Some(pkg.as_str())
                        && graph
                            .node_names
                            .iter()
                            .enumerate()
                            .any(|(other_id, other_name)| {
                                other_id != id && other_name.rsplit('/').next() == Some(pkg.as_str())
                            });
                    if collides_exact || collides_other_basename {
                        continue;
                    }
                    let entry = graph.package_aliases.entry(pkg).or_default();
                    if !entry.contains(&id) {
                        entry.push(id);
                    }
                }
            }
        }

        graph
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
            let self_loop = self.rev_static[source_id].binary_search(&source_id).is_ok()
                || self.fwd_static[source_id].binary_search(&source_id).is_ok();
            return PoisonPillReport {
                source_id,
                source_name,
                mutation,
                early_cutoff: true,
                direct_static: Vec::new(),
                transitive_static: Vec::new(),
                cochange_ghosts: self.cochange[source_id].clone(),
                cycle_detected: self_loop,
                nodes_visited: 1,
                elapsed_ns: started.elapsed().as_nanos() as u64,
            };
        }

        // InterfaceMutation: visited-set bounded BFS (Threat 4: finite termination on cycles).
        let mut visited = vec![false; n];
        visited[source_id] = true;
        let mut nodes_visited = 1usize;
        let mut cycle_detected = false;
        let mut revisited = false;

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
                if next == curr {
                    cycle_detected = true;
                    continue;
                }
                if visited[next] {
                    revisited = true;
                    continue;
                }
                visited[next] = true;
                nodes_visited += 1;
                transitive_static.push(next);
                queue.push_back((next, depth + 1));
            }
        }

        if !cycle_detected && revisited {
            cycle_detected = subgraph_has_directed_cycle(&visited, &self.rev_static, &[source_id]);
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

/// Read `<canon_root>/<mod_name>/Cargo.toml` strictly confined inside `canon_root`:
/// - Rejects empty/`(root)` names, NUL bytes, absolute paths, and `..` traversal components.
/// - Walks every intermediate directory component and the final `Cargo.toml` via `symlink_metadata`,
///   rejecting any symlink or non-regular file (such as a FIFO or device) before opening.
/// - Confirms canonical containment inside `canon_root` and enforces `max_bytes` via `Read::take`.
fn read_confined_module_manifest(
    canon_root: &std::path::Path,
    mod_name: &str,
    max_bytes: u64,
) -> Option<String> {
    use std::path::{Component, Path};

    if mod_name.is_empty() || mod_name == "(root)" || mod_name.contains('\0') {
        return None;
    }
    let normalized = mod_name.replace('\\', "/");
    let rel_path = Path::new(&normalized);
    if normalized.starts_with('/') || rel_path.is_absolute() {
        return None;
    }

    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if segments.is_empty() {
        return None;
    }

    let mut cur = canon_root.to_path_buf();
    for seg in segments {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
    }
    cur.push("Cargo.toml");
    let leaf_meta = std::fs::symlink_metadata(&cur).ok()?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.file_type().is_file() {
        return None;
    }
    crate::repo::read_repo_confined_string(canon_root, &cur, max_bytes)
}

/// Strictly iterative 3-color DFS checking whether the visited subgraph induced by `visited`
/// along `adj` contains a true directed cycle (distinguishing real cycles from DAG diamonds).
pub(crate) fn subgraph_has_directed_cycle(
    visited: &[bool],
    adj: &[Vec<usize>],
    start_nodes: &[usize],
) -> bool {
    let n = visited.len();
    let mut color = vec![0u8; n];
    let mut stack: Vec<(usize, usize)> = Vec::new();

    let run_from = |start: usize, color: &mut [u8], stack: &mut Vec<(usize, usize)>| -> bool {
        if start >= n || !visited[start] || color[start] != 0 {
            return false;
        }
        color[start] = 1;
        stack.push((start, 0));
        while let Some((u, idx)) = stack.last_mut() {
            let u_val = *u;
            let neighbors = &adj[u_val];
            if *idx < neighbors.len() {
                let v = neighbors[*idx];
                *idx += 1;
                if v >= n || !visited[v] {
                    continue;
                }
                match color[v] {
                    1 => return true,
                    0 => {
                        color[v] = 1;
                        stack.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                color[u_val] = 2;
                stack.pop();
            }
        }
        false
    };

    if start_nodes.is_empty() {
        for start in 0..n {
            if run_from(start, &mut color, &mut stack) {
                return true;
            }
        }
    } else {
        for &start in start_nodes {
            if run_from(start, &mut color, &mut stack) {
                return true;
            }
        }
    }
    false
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
