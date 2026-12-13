//! Wave 3 Pitch #1: Divination & Boundary Inspection (`threshold`, `scry pierce`, `scry fathom`).
//!
//! Implements strict three-valued Kleene ($K_3$) verification semantics:
//! - `DivinationVerdict::Clear` (exit `0`): proven equivalent / boundary invariants hold across
//!   all checked paths with zero concealed cut-sets and zero unresolved regions.
//! - `DivinationVerdict::Glamour` (exit `1`): concrete counterexample, concealed multi-hop
//!   cut-set, or divergence found (returns minimal witness path / cut-set).
//! - `DivinationVerdict::Unfathomed` (exit `3`, distinct from usage error `2`): $K_3$ `UNKNOWN` —
//!   verification could not conclude within deterministic bounds (depth/node/pin cap hit,
//!   missing static edges, unresolved dynamic dispatch, opaque/quarantined module, or unknown
//!   endpoint). **NEVER** collapses `Unfathomed` into `Clear` (Threat 1).
//!
//! All traversals are strictly iterative with hard `max_depth` and `max_nodes` caps so cyclic
//! or large graphs terminate deterministically (Threat 3).

use crate::federated::{normalize_repo_key, FederatedAtlas};
use crate::poison_pill::{subgraph_has_directed_cycle, IndexedDependencyGraph};
use crate::repo::RepoAtlas;
use crate::scene::{diff_proofs, Link, LinkStyle, NodeKind, ProofStrand};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const SCRY_PIERCE_FORMAT: &str = "scry-pierce/1";
pub const SCRY_FATHOM_FORMAT: &str = "scry-fathom/1";

pub const DEFAULT_PIERCE_MAX_DEPTH: usize = 16;
pub const DEFAULT_PIERCE_MAX_NODES: usize = 512;
pub const DEFAULT_FATHOM_MAX_DEPTH: usize = 8;
pub const DEFAULT_FATHOM_MAX_NODES: usize = 256;

/// Hard CLI upper ceilings for `--max-depth` and `--max-nodes` (Threat 3 DoS guard).
pub const MAX_ALLOWED_DEPTH: usize = 256;
pub const MAX_ALLOWED_NODES: usize = 65_536;

/// Kind of architectural or trust boundary crossed by a `Threshold`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ThresholdKind {
    Ward,
    Crate,
    TrustDomain,
    Repo,
}

impl ThresholdKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ward => "ward",
            Self::Crate => "crate",
            Self::TrustDomain => "trust_domain",
            Self::Repo => "repo",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ward" => Ok(Self::Ward),
            "crate" => Ok(Self::Crate),
            "trust_domain" | "trust-domain" | "trustdomain" => Ok(Self::TrustDomain),
            "repo" => Ok(Self::Repo),
            other => Err(format!(
                "invalid threshold kind `{other}` (expected ward|crate|trust_domain|repo)"
            )),
        }
    }
}

/// Explicit boundary crossing between modules, crates, wards, or trust domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threshold {
    pub source: String,
    pub target: String,
    pub kind: ThresholdKind,
    pub invariants: Vec<String>,
    pub cut_set: Vec<String>,
}

impl Threshold {
    pub fn new(
        source: impl Into<String>,
        target: impl Into<String>,
        kind: ThresholdKind,
    ) -> Self {
        Self {
            source: source.into(),
            target: target.into(),
            kind,
            invariants: Vec::new(),
            cut_set: Vec::new(),
        }
    }

    pub fn with_invariants(mut self, invariants: Vec<String>) -> Self {
        self.invariants = invariants;
        self
    }

    pub fn with_cut_set(mut self, cut_set: Vec<String>) -> Self {
        self.cut_set = cut_set;
        self
    }

    pub fn to_json(&self) -> Value {
        json!({
            "source": self.source,
            "target": self.target,
            "kind": self.kind.as_str(),
            "invariants": self.invariants,
            "cut_set": self.cut_set,
        })
    }
}

/// Strict three-valued Kleene ($K_3$) verdict for `scry pierce` and `scry fathom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DivinationVerdict {
    /// Proven equivalent / boundary invariants hold across all checked paths (exit `0`).
    Clear,
    /// Concrete counterexample, concealed cut-set, or divergence found (exit `1`).
    Glamour,
    /// $K_3$ `UNKNOWN`: could not conclude within deterministic bounds (exit `3`).
    Unfathomed,
}

impl DivinationVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Glamour => "glamour",
            Self::Unfathomed => "unfathomed",
        }
    }

    /// Deterministic fail-closed exit code (`0` clear, `1` glamour, `3` unfathomed; `2` is usage error).
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Clear => 0,
            Self::Glamour => 1,
            Self::Unfathomed => 3,
        }
    }
}

/// Configuration and deterministic bounds for `scry pierce`.
#[derive(Debug, Clone)]
pub struct PierceConfig {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_pins: usize,
    pub opaque_modules: BTreeSet<String>,
    pub unresolved_dynamic_nodes: BTreeSet<String>,
    pub require_static_edges: bool,
}

impl Default for PierceConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_PIERCE_MAX_DEPTH,
            max_nodes: DEFAULT_PIERCE_MAX_NODES,
            max_pins: DEFAULT_PIERCE_MAX_NODES,
            opaque_modules: BTreeSet::new(),
            unresolved_dynamic_nodes: BTreeSet::new(),
            require_static_edges: true,
        }
    }
}

/// Deterministic `scry-pierce/1` report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PierceReport {
    pub verdict: DivinationVerdict,
    pub threshold: Threshold,
    pub witness_paths: Vec<Vec<String>>,
    pub cut_set: Vec<String>,
    pub nodes_visited: usize,
    pub max_depth_reached: usize,
    pub cycle_detected: bool,
    pub unfathomed_reasons: Vec<String>,
}

impl PierceReport {
    pub fn to_json(&self) -> Value {
        json!({
            "format": SCRY_PIERCE_FORMAT,
            "verdict": self.verdict.as_str(),
            "exit_code": self.verdict.exit_code(),
            "threshold": self.threshold.to_json(),
            "witness_paths": self.witness_paths,
            "cut_set": self.cut_set,
            "nodes_visited": self.nodes_visited,
            "max_depth_reached": self.max_depth_reached,
            "cycle_detected": self.cycle_detected,
            "unfathomed_reasons": self.unfathomed_reasons,
        })
    }

    pub fn to_json_pretty(&self) -> String {
        let v = self.to_json();
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    }
}

/// Verify whether `threshold.source` has any direct or multi-hop transitive crossing into
/// `threshold.target` over an `IndexedDependencyGraph`.
///
/// - Uses strictly iterative BFS bounded by `cfg.max_depth` and `cfg.max_nodes` (Threat 3).
/// - Catches multi-hop concealed cut-sets and emits minimal witness path + cut-set (Threat 2).
/// - Never launders cap hits, opaque/quarantined modules, unresolved dynamic dispatch, missing
///   endpoints, or missing static edges into `Clear` — always returns `Unfathomed` (Threat 1).
pub fn pierce_dependency_graph(
    graph: &IndexedDependencyGraph,
    threshold: &Threshold,
    cfg: &PierceConfig,
) -> PierceReport {
    let mut unfathomed_reasons: Vec<String> = Vec::new();
    let mut witness_paths: Vec<Vec<String>> = Vec::new();
    let mut cut_set: Vec<String> = Vec::new();
    let mut cycle_detected = false;
    let mut nodes_visited = 0usize;
    let mut max_depth_reached = 0usize;

    let total_static_edges: usize = graph.fwd_static.iter().map(Vec::len).sum();
    if cfg.require_static_edges && graph.node_names.len() > 1 && total_static_edges == 0 {
        unfathomed_reasons.push(
            "missing_static_edges: dependency graph has zero static edges".to_string(),
        );
    }

    let source_id = match graph.resolve_node_id(&threshold.source) {
        Ok(id) => Some(id),
        Err(reason) => {
            unfathomed_reasons.push(format!(
                "unknown_endpoint: source `{}` ({reason})",
                threshold.source
            ));
            None
        }
    };
    let target_id = match graph.resolve_node_id(&threshold.target) {
        Ok(id) => Some(id),
        Err(reason) => {
            unfathomed_reasons.push(format!(
                "unknown_endpoint: target `{}` ({reason})",
                threshold.target
            ));
            None
        }
    };
    let n = graph.node_names.len();
    let mut is_opaque = vec![false; n];
    for name in &cfg.opaque_modules {
        match graph.resolve_node_id(name) {
            Ok(id) => is_opaque[id] = true,
            Err(reason) => {
                unfathomed_reasons.push(format!(
                    "opaque_or_quarantined_module: unresolved `{name}` ({reason})"
                ));
            }
        }
    }
    let mut is_unresolved_dyn = vec![false; n];
    for name in &cfg.unresolved_dynamic_nodes {
        match graph.resolve_node_id(name) {
            Ok(id) => is_unresolved_dyn[id] = true,
            Err(reason) => {
                unfathomed_reasons.push(format!(
                    "unresolved_dynamic_dispatch: unresolved `{name}` ({reason})"
                ));
            }
        }
    }
    if cfg.opaque_modules.contains(&threshold.source)
        || source_id.is_some_and(|id| is_opaque[id])
    {
        unfathomed_reasons.push(format!(
            "opaque_or_quarantined_module: source `{}`",
            threshold.source
        ));
    }
    if cfg.opaque_modules.contains(&threshold.target)
        || target_id.is_some_and(|id| is_opaque[id])
    {
        unfathomed_reasons.push(format!(
            "opaque_or_quarantined_module: target `{}`",
            threshold.target
        ));
    }
    if cfg.unresolved_dynamic_nodes.contains(&threshold.source)
        || source_id.is_some_and(|id| is_unresolved_dyn[id])
    {
        unfathomed_reasons.push(format!(
            "unresolved_dynamic_dispatch: source `{}`",
            threshold.source
        ));
    }
    if cfg.unresolved_dynamic_nodes.contains(&threshold.target)
        || target_id.is_some_and(|id| is_unresolved_dyn[id])
    {
        unfathomed_reasons.push(format!(
            "unresolved_dynamic_dispatch: target `{}`",
            threshold.target
        ));
    }

    if let (Some(src), Some(dst)) = (source_id, target_id) {
        if cfg.max_nodes == 0 {
            unfathomed_reasons.push("node_cap_reached: max_nodes=0".to_string());
        } else if cfg.max_pins == 0 {
            unfathomed_reasons.push("pin_cap_reached: max_pins=0".to_string());
        } else {
            let mut visited = vec![false; n];
            let mut parent: Vec<Option<usize>> = vec![None; n];
            let mut queue: VecDeque<(usize, usize)> = VecDeque::with_capacity(n.min(cfg.max_nodes));

            visited[src] = true;
            nodes_visited = 1;
            queue.push_back((src, 0));

            let mut found_target = false;
            let mut pins_checked = 0usize;
            let mut pin_cap_hit = false;
            let mut revisited = false;
            while let Some((curr, depth)) = queue.pop_front() {
                max_depth_reached = max_depth_reached.max(depth);

                if curr != src && is_opaque[curr] {
                    unfathomed_reasons.push(format!(
                        "opaque_or_quarantined_module: `{}` at depth {depth}",
                        graph.node_name(curr)
                    ));
                    continue;
                }
                if curr != src && is_unresolved_dyn[curr] {
                    unfathomed_reasons.push(format!(
                        "unresolved_dynamic_dispatch: `{}` at depth {depth}",
                        graph.node_name(curr)
                    ));
                    continue;
                }

                let neighbors = &graph.fwd_static[curr];
                if depth >= cfg.max_depth {
                    let mut has_unvisited = false;
                    for &nxt in neighbors {
                        if nxt == curr {
                            cycle_detected = true;
                        }
                        if !visited[nxt] || (src == dst && nxt == src) {
                            has_unvisited = true;
                        } else if nxt != curr {
                            revisited = true;
                        }
                    }
                    if has_unvisited {
                        unfathomed_reasons.push(format!(
                            "depth_cap_reached: max_depth={} at `{}`",
                            cfg.max_depth,
                            graph.node_name(curr)
                        ));
                    }
                    continue;
                }

                let mut recorded_node_cap = false;
                for &next in neighbors {
                    if pins_checked >= cfg.max_pins {
                        unfathomed_reasons.push(format!(
                            "pin_cap_reached: max_pins={} while expanding `{}`",
                            cfg.max_pins,
                            graph.node_name(curr)
                        ));
                        pin_cap_hit = true;
                        break;
                    }
                    pins_checked += 1;

                    // When `src == dst`, any self-loop (`src -> src`) or non-trivial cycle
                    // returning to `src` (`src -> ... -> curr -> src`) is a concrete Glamour
                    // witness with `cycle_detected = true`.
                    if src == dst && next == src {
                        cycle_detected = true;
                        max_depth_reached = max_depth_reached.max(depth + 1);
                        let mut path_ids = Vec::new();
                        let mut cur = Some(curr);
                        while let Some(u) = cur {
                            path_ids.push(u);
                            cur = parent[u];
                        }
                        path_ids.reverse();
                        path_ids.push(src);
                        let path_names: Vec<String> = path_ids
                            .iter()
                            .map(|&id| graph.node_name(id).to_string())
                            .collect();
                        if path_names.len() >= 2 {
                            let prev = &path_names[path_names.len() - 2];
                            let last = &path_names[path_names.len() - 1];
                            cut_set.push(format!("{prev} -> {last}"));
                        }
                        witness_paths.push(path_names);
                        found_target = true;
                        break;
                    }

                    if next == curr {
                        cycle_detected = true;
                        continue;
                    }
                    if visited[next] {
                        revisited = true;
                        continue;
                    }
                    if next == dst {
                        // Reconstruct minimal witness path from src to dst.
                        // Always report a concrete crossing to `dst` even when `max_nodes`
                        // has already been reached by earlier-sorted siblings.
                        if nodes_visited < cfg.max_nodes {
                            visited[next] = true;
                            parent[next] = Some(curr);
                            nodes_visited += 1;
                        }
                        max_depth_reached = max_depth_reached.max(depth + 1);
                        let mut path_ids = Vec::new();
                        let mut cur = Some(curr);
                        while let Some(u) = cur {
                            path_ids.push(u);
                            cur = parent[u];
                        }
                        path_ids.reverse();
                        path_ids.push(dst);
                        let path_names: Vec<String> = path_ids
                            .iter()
                            .map(|&id| graph.node_name(id).to_string())
                            .collect();
                        if path_names.len() >= 2 {
                            let prev = &path_names[path_names.len() - 2];
                            let last = &path_names[path_names.len() - 1];
                            cut_set.push(format!("{prev} -> {last}"));
                        }
                        witness_paths.push(path_names);
                        found_target = true;
                        break;
                    }
                    if nodes_visited >= cfg.max_nodes {
                        if !recorded_node_cap {
                            unfathomed_reasons.push(format!(
                                "node_cap_reached: max_nodes={} while expanding `{}`",
                                cfg.max_nodes,
                                graph.node_name(curr)
                            ));
                            recorded_node_cap = true;
                        }
                        continue;
                    }
                    visited[next] = true;
                    parent[next] = Some(curr);
                    nodes_visited += 1;
                    max_depth_reached = max_depth_reached.max(depth + 1);

                    queue.push_back((next, depth + 1));
                }
                if found_target || pin_cap_hit {
                    break;
                }
            }
            if !cycle_detected && revisited {
                cycle_detected = subgraph_has_directed_cycle(&visited, &graph.fwd_static, &[src]);
            }
        }
    }

    unfathomed_reasons.sort();
    unfathomed_reasons.dedup();
    cut_set.sort();
    cut_set.dedup();

    // Strict K3 verdict: concrete witness => Glamour; else any unfathomed reason => Unfathomed; else Clear.
    let verdict = if !witness_paths.is_empty() {
        DivinationVerdict::Glamour
    } else if !unfathomed_reasons.is_empty() {
        DivinationVerdict::Unfathomed
    } else {
        DivinationVerdict::Clear
    };

    let mut out_threshold = threshold.clone();
    if !cut_set.is_empty() {
        out_threshold.cut_set = cut_set.clone();
    }

    PierceReport {
        verdict,
        threshold: out_threshold,
        witness_paths,
        cut_set,
        nodes_visited,
        max_depth_reached,
        cycle_detected,
        unfathomed_reasons,
    }
}

/// Convenience helper: run `scry pierce` on the latest frame of a `RepoAtlas`.
pub fn pierce_repo_atlas(
    atlas: &RepoAtlas,
    threshold: &Threshold,
    cfg: &PierceConfig,
) -> PierceReport {
    let last_idx = atlas.frames.len().saturating_sub(1);
    let graph = IndexedDependencyGraph::from_atlas(atlas, last_idx);
    pierce_dependency_graph(&graph, threshold, cfg)
}

/// Equivalence verification between two `scry-trace/1` `ProofStrand` states (`before` vs `after`).
///
/// - If node count exceeds `cfg.max_nodes`, returns `Unfathomed` (never `Clear`).
/// - If `diff_proofs` detects added/removed nodes or differing node labels/kinds, returns
///   `Glamour` with concrete witness entries.
/// - Otherwise returns `Clear`.
pub fn pierce_traces(
    before: &ProofStrand,
    after: &ProofStrand,
    threshold: &Threshold,
    cfg: &PierceConfig,
) -> PierceReport {
    let total_nodes = before.nodes.len() + after.nodes.len();
    if cfg.max_nodes == 0 || total_nodes > cfg.max_nodes {
        return PierceReport {
            verdict: DivinationVerdict::Unfathomed,
            threshold: threshold.clone(),
            witness_paths: Vec::new(),
            cut_set: Vec::new(),
            nodes_visited: cfg.max_nodes.min(total_nodes),
            max_depth_reached: 0,
            cycle_detected: false,
            unfathomed_reasons: vec![if cfg.max_nodes == 0 {
                "node_cap_reached: max_nodes=0".to_string()
            } else {
                format!(
                    "node_cap_reached: trace pair has {total_nodes} nodes (max_nodes={})",
                    cfg.max_nodes
                )
            }],
        };
    }

    let diff = diff_proofs(before, after);
    let mut witness_paths: Vec<Vec<String>> = Vec::new();
    let mut cut_set: Vec<String> = Vec::new();
    let mut unfathomed_reasons: Vec<String> = Vec::new();

    if before.theorem != after.theorem {
        witness_paths.push(vec![
            "trace.theorem".into(),
            before.theorem.clone(),
            after.theorem.clone(),
        ]);
        cut_set.push(format!(
            "theorem_mismatch:{}!={}",
            before.theorem, after.theorem
        ));
    }
    if before.statement != after.statement {
        witness_paths.push(vec![
            "trace.statement".into(),
            before.statement.clone(),
            after.statement.clone(),
        ]);
        cut_set.push(format!(
            "statement_mismatch:{}!={}",
            before.statement, after.statement
        ));
    }
    if before.status != after.status {
        witness_paths.push(vec![
            "trace.status".into(),
            before.status.clone(),
            after.status.clone(),
        ]);
        cut_set.push(format!(
            "status_mismatch:{}!={}",
            before.status, after.status
        ));
    }

    if let Some((div_idx, _, ref div_label)) = diff.first_divergence {
        witness_paths.push(vec![
            format!("divergence@{div_idx}"),
            div_label.clone(),
        ]);
        cut_set.push(format!("divergence:{div_idx}:{div_label}"));
    }
    if diff.node_delta != 0 {
        witness_paths.push(vec![
            "node_delta".into(),
            diff.node_delta.to_string(),
        ]);
        cut_set.push(format!("node_delta:{}", diff.node_delta));
    }
    if diff.dead_end_delta != 0 {
        witness_paths.push(vec![
            "dead_end_delta".into(),
            diff.dead_end_delta.to_string(),
        ]);
        cut_set.push(format!("dead_end_delta:{}", diff.dead_end_delta));
    }
    // Check title, kind, open_hole, id, and parent (`side_of`) topology across aligned nodes.
    let min_len = before.nodes.len().min(after.nodes.len());
    for i in 0..min_len {
        let a = &before.nodes[i];
        let b = &after.nodes[i];
        if a.title != b.title || a.kind != b.kind {
            witness_paths.push(vec![
                format!("node[{i}]"),
                a.title.clone(),
                b.title.clone(),
            ]);
            cut_set.push(format!("mismatch:{i}:{}!={}", a.title, b.title));
            break;
        }
        if a.open_hole != b.open_hole {
            witness_paths.push(vec![
                format!("node[{i}].open_hole"),
                a.open_hole.to_string(),
                b.open_hole.to_string(),
            ]);
            cut_set.push(format!("open_hole_mismatch:{i}:{}!={}", a.open_hole, b.open_hole));
            break;
        }
        if a.id != b.id || a.side_of != b.side_of {
            witness_paths.push(vec![
                format!("node[{i}].parent_topology"),
                format!("id={},side_of={:?}", a.id, a.side_of),
                format!("id={},side_of={:?}", b.id, b.side_of),
            ]);
            cut_set.push(format!(
                "parent_topology_mismatch:{i}:({},{:?})!=({},{:?})",
                a.id, a.side_of, b.id, b.side_of
            ));
            break;
        }
        if a.goal_state != b.goal_state {
            witness_paths.push(vec![
                format!("node[{i}].goal_state"),
                a.goal_state.clone(),
                b.goal_state.clone(),
            ]);
            cut_set.push(format!(
                "goal_state_mismatch:{i}:{}!={}",
                a.goal_state, b.goal_state
            ));
            break;
        }
        if a.dead_end != b.dead_end {
            witness_paths.push(vec![
                format!("node[{i}].dead_end"),
                a.dead_end.to_string(),
                b.dead_end.to_string(),
            ]);
            cut_set.push(format!(
                "dead_end_mismatch:{i}:{}!={}",
                a.dead_end, b.dead_end
            ));
            break;
        }
        if a.tactic != b.tactic {
            witness_paths.push(vec![
                format!("node[{i}].tactic"),
                a.tactic.clone(),
                b.tactic.clone(),
            ]);
            cut_set.push(format!(
                "tactic_mismatch:{i}:{}!={}",
                a.tactic, b.tactic
            ));
            break;
        }
        if a.detail != b.detail {
            witness_paths.push(vec![
                format!("node[{i}].detail"),
                a.detail.clone(),
                b.detail.clone(),
            ]);
            cut_set.push(format!(
                "detail_mismatch:{i}:{}!={}",
                a.detail, b.detail
            ));
            break;
        }
    }

    // Compare trace edge (`links`) topology deterministically.
    let link_key = |l: &Link| -> (usize, usize, u8) {
        let s = match l.style {
            LinkStyle::Supports => 0,
            LinkStyle::Opposes => 1,
        };
        (l.from, l.to, s)
    };
    let mut before_links: Vec<(usize, usize, u8)> = before.links.iter().map(link_key).collect();
    let mut after_links: Vec<(usize, usize, u8)> = after.links.iter().map(link_key).collect();
    before_links.sort_unstable();
    after_links.sort_unstable();
    if before_links != after_links {
        witness_paths.push(vec![
            "link_topology_divergence".into(),
            format!("before_links={}", before_links.len()),
            format!("after_links={}", after_links.len()),
        ]);
        cut_set.push(format!(
            "link_topology_mismatch:before({})!=after({})",
            before_links.len(),
            after_links.len()
        ));
    }

    // Compare outposts and tethers deterministically so compartment/tether drift cannot launder into Clear.
    let mut before_outposts: Vec<(usize, &str, &str, &[String])> = before
        .outposts
        .iter()
        .map(|o| {
            (
                o.id,
                o.name.as_str(),
                o.library.as_str(),
                o.shared_theorems.as_slice(),
            )
        })
        .collect();
    let mut after_outposts: Vec<(usize, &str, &str, &[String])> = after
        .outposts
        .iter()
        .map(|o| {
            (
                o.id,
                o.name.as_str(),
                o.library.as_str(),
                o.shared_theorems.as_slice(),
            )
        })
        .collect();
    before_outposts.sort_unstable();
    after_outposts.sort_unstable();
    if before_outposts != after_outposts {
        witness_paths.push(vec![
            "outpost_divergence".into(),
            format!("before_outposts={}", before_outposts.len()),
            format!("after_outposts={}", after_outposts.len()),
        ]);
        cut_set.push(format!(
            "outpost_mismatch:before({})!=after({})",
            before_outposts.len(),
            after_outposts.len()
        ));
    }

    let mut before_tethers: Vec<(usize, usize, bool)> = before
        .tethers
        .iter()
        .map(|t| (t.node_id, t.outpost_id, t.dead_end))
        .collect();
    let mut after_tethers: Vec<(usize, usize, bool)> = after
        .tethers
        .iter()
        .map(|t| (t.node_id, t.outpost_id, t.dead_end))
        .collect();
    before_tethers.sort_unstable();
    after_tethers.sort_unstable();
    if before_tethers != after_tethers {
        witness_paths.push(vec![
            "tether_divergence".into(),
            format!("before_tethers={}", before_tethers.len()),
            format!("after_tethers={}", after_tethers.len()),
        ]);
        cut_set.push(format!(
            "tether_mismatch:before({})!=after({})",
            before_tethers.len(),
            after_tethers.len()
        ));
    }

    // K3 fail-closed: empty traces, failed/unresolved/quarantined statuses, FALSE/UNKNOWN goal
    // states, unresolved Hole / open_hole nodes, or directed Opposes cycles MUST NOT return Clear.
    if before.nodes.is_empty() && after.nodes.is_empty() {
        unfathomed_reasons.push(
            "empty_traces: both before and after traces contain zero nodes".to_string(),
        );
    }

    let mut cycle_detected = false;
    for (side, trace) in [("before", before), ("after", after)] {
        let status_norm = trace.status.trim().to_ascii_lowercase();
        match status_norm.as_str() {
            "proved" | "ok" | "clear" | "verified" | "complete" | "qed" | "passed" | "true" => {}
            "failed" | "fail" | "refuted" | "false" | "glamour" | "error" | "rejected" => {
                witness_paths.push(vec![
                    format!("{side}.status"),
                    trace.status.clone(),
                ]);
                cut_set.push(format!("failed_status:{side}:{}", trace.status));
            }
            _ => {
                unfathomed_reasons.push(format!(
                    "non_clear_status: {side} trace has status `{}`",
                    trace.status
                ));
            }
        }

        for n in &trace.nodes {
            if n.kind == NodeKind::Hole || n.open_hole {
                unfathomed_reasons.push(format!(
                    "unresolved_hole: {side} trace node `{}` (id={}) is an open hole",
                    n.title, n.id
                ));
            }
            let gs_raw = n.goal_state.trim().to_ascii_lowercase();
            let gs_norm = if let Some(rest) = gs_raw.strip_prefix("truth") {
                if let Some(after_eq) = rest.trim_start().strip_prefix('=') {
                    after_eq.trim()
                } else {
                    gs_raw.as_str()
                }
            } else {
                gs_raw.as_str()
            };
            match gs_norm {
                "false" | "glamour" | "refuted" | "failed" | "fail" | "contradicted"
                | "conflict" | "both" | "top" | "error" => {
                    witness_paths.push(vec![
                        format!("{side}.node[{}].goal_state", n.id),
                        n.goal_state.clone(),
                    ]);
                    cut_set.push(format!(
                        "false_goal_state:{side}:{}:{}",
                        n.id, n.goal_state
                    ));
                }
                "unknown" | "unfathomed" | "quarantined" | "unresolved" | "sorry" | "none"
                | "bottom" | "undecided" | "inconclusive" => {
                    unfathomed_reasons.push(format!(
                        "unknown_goal_state: {side} trace node `{}` (id={}) has goal_state `{}`",
                        n.title, n.id, n.goal_state
                    ));
                }
                _ => {}
            }
        }

        if trace_has_opposes_cycle(trace) {
            cycle_detected = true;
            witness_paths.push(vec![
                format!("{side}.opposes_cycle"),
                "directed Opposes cycle detected".to_string(),
            ]);
            cut_set.push(format!("opposes_cycle:{side}"));
        }
    }

    unfathomed_reasons.sort();
    unfathomed_reasons.dedup();
    cut_set.sort();
    cut_set.dedup();

    let verdict = if !witness_paths.is_empty() {
        DivinationVerdict::Glamour
    } else if !unfathomed_reasons.is_empty() {
        DivinationVerdict::Unfathomed
    } else {
        DivinationVerdict::Clear
    };

    let mut out_threshold = threshold.clone();
    if !cut_set.is_empty() {
        out_threshold.cut_set = cut_set.clone();
    }

    PierceReport {
        verdict,
        threshold: out_threshold,
        witness_paths,
        cut_set,
        nodes_visited: total_nodes,
        max_depth_reached: 1,
        cycle_detected,
        unfathomed_reasons,
    }
}

fn trace_has_opposes_cycle(trace: &ProofStrand) -> bool {
    let mut adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for link in &trace.links {
        if link.style == LinkStyle::Opposes {
            if link.from == link.to {
                return true;
            }
            adj.entry(link.from).or_default().push(link.to);
        }
    }
    if adj.is_empty() {
        return false;
    }
    // 0 = unvisited, 1 = on stack, 2 = done
    let mut color: BTreeMap<usize, u8> = BTreeMap::new();
    let starts: Vec<usize> = adj.keys().copied().collect();
    for start in starts {
        if color.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        color.insert(start, 1);
        while let Some((u, idx)) = stack.last_mut() {
            let u_val = *u;
            let next_opt = adj.get(&u_val).and_then(|v| v.get(*idx).copied());
            if let Some(v) = next_opt {
                *idx += 1;
                match color.get(&v).copied().unwrap_or(0) {
                    1 => return true,
                    0 => {
                        color.insert(v, 1);
                        stack.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                color.insert(u_val, 2);
                stack.pop();
            }
        }
    }
    false
}

/// Direction of bounded traversal for `scry fathom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FathomDirection {
    /// Blast-radius traversal along reverse static dependents (who depends on `source`).
    Reverse,
    /// Dependency traversal along forward static dependencies (what `source` depends on).
    Forward,
    /// Both reverse dependents and forward dependencies.
    Both,
}

impl FathomDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reverse => "reverse",
            Self::Forward => "forward",
            Self::Both => "both",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reverse" | "blast" | "dependents" => Ok(Self::Reverse),
            "forward" | "deps" | "dependencies" => Ok(Self::Forward),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "invalid fathom direction `{other}` (expected reverse|forward|both)"
            )),
        }
    }
}

/// Configuration and hard deterministic caps for `scry fathom`.
#[derive(Debug, Clone)]
pub struct FathomConfig {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub direction: FathomDirection,
    pub opaque_modules: BTreeSet<String>,
    pub violating_modules: BTreeSet<String>,
    pub require_static_edges: bool,
}

impl Default for FathomConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_FATHOM_MAX_DEPTH,
            max_nodes: DEFAULT_FATHOM_MAX_NODES,
            direction: FathomDirection::Reverse,
            opaque_modules: BTreeSet::new(),
            violating_modules: BTreeSet::new(),
            require_static_edges: true,
        }
    }
}

/// A single boundary-truncated, opaque, or unexpanded frontier node in `scry fathom`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FathomFrontierEntry {
    pub node: String,
    pub depth: usize,
    pub reason: String,
}

/// Deterministic `scry-fathom/1` bounded traversal report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FathomReport {
    pub verdict: DivinationVerdict,
    pub source: String,
    pub direction: FathomDirection,
    pub max_depth_cap: usize,
    pub max_nodes_cap: usize,
    pub max_depth_reached: usize,
    pub visited_count: usize,
    pub cycle_detected: bool,
    pub clear_nodes: Vec<String>,
    pub glamour_nodes: Vec<String>,
    pub unfathomed_frontier: Vec<FathomFrontierEntry>,
    pub unfathomed_reasons: Vec<String>,
    pub depth_histogram: BTreeMap<usize, usize>,
    pub thresholds_crossed: Vec<Threshold>,
}

impl FathomReport {
    pub fn to_json(&self) -> Value {
        let frontier: Vec<Value> = self
            .unfathomed_frontier
            .iter()
            .map(|f| {
                json!({
                    "node": f.node,
                    "depth": f.depth,
                    "reason": f.reason,
                })
            })
            .collect();
        let thresholds: Vec<Value> = self
            .thresholds_crossed
            .iter()
            .map(Threshold::to_json)
            .collect();
        let depth_stats: BTreeMap<String, usize> = self
            .depth_histogram
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect();

        json!({
            "format": SCRY_FATHOM_FORMAT,
            "verdict": self.verdict.as_str(),
            "exit_code": self.verdict.exit_code(),
            "source": self.source,
            "direction": self.direction.as_str(),
            "bounds": {
                "max_depth": self.max_depth_cap,
                "max_nodes": self.max_nodes_cap,
            },
            "stats": {
                "visited_count": self.visited_count,
                "max_depth_reached": self.max_depth_reached,
                "cycle_detected": self.cycle_detected,
                "depth_histogram": depth_stats,
            },
            "clear_nodes": self.clear_nodes,
            "glamour_nodes": self.glamour_nodes,
            "unfathomed_frontier": frontier,
            "unfathomed_reasons": self.unfathomed_reasons,
            "thresholds_crossed": thresholds,
        })
    }

    pub fn to_json_pretty(&self) -> String {
        let v = self.to_json();
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    }
}

/// Iterative bounded-depth dependency & blast-radius traversal over an `IndexedDependencyGraph`.
///
/// - Never recursive, never unbounded on cyclic graphs (Threat 3).
/// - Distinguishes verified reachable nodes (`clear_nodes`), violating/affected nodes
///   (`glamour_nodes`), and boundary-truncated / opaque / missing-edge regions
///   (`unfathomed_frontier` + `unfathomed_reasons`).
/// - Never launders `Unfathomed` into `Clear` (Threat 1).
pub fn fathom_dependency_graph(
    graph: &IndexedDependencyGraph,
    source: &str,
    cfg: &FathomConfig,
) -> FathomReport {
    let mut clear_nodes: Vec<String> = Vec::new();
    let mut glamour_nodes: Vec<String> = Vec::new();
    let mut unfathomed_frontier: Vec<FathomFrontierEntry> = Vec::new();
    let mut unfathomed_reasons: Vec<String> = Vec::new();
    let mut depth_histogram: BTreeMap<usize, usize> = BTreeMap::new();
    let mut thresholds_crossed: Vec<Threshold> = Vec::new();
    let mut cycle_detected = false;
    let mut visited_count = 0usize;
    let mut max_depth_reached = 0usize;

    let total_static_edges: usize = graph.fwd_static.iter().map(Vec::len).sum();
    if cfg.require_static_edges && graph.node_names.len() > 1 && total_static_edges == 0 {
        unfathomed_reasons.push(
            "missing_static_edges: dependency graph has zero static edges".to_string(),
        );
    }

    let src_id = match graph.resolve_node_id(source) {
        Ok(id) => id,
        Err(reason) => {
            unfathomed_reasons.push(format!(
                "unknown_endpoint: source `{source}` ({reason})"
            ));
            return FathomReport {
                verdict: DivinationVerdict::Unfathomed,
                source: source.to_string(),
                direction: cfg.direction,
                max_depth_cap: cfg.max_depth,
                max_nodes_cap: cfg.max_nodes,
                max_depth_reached: 0,
                visited_count: 0,
                cycle_detected: false,
                clear_nodes,
                glamour_nodes,
                unfathomed_frontier: vec![FathomFrontierEntry {
                    node: source.to_string(),
                    depth: 0,
                    reason: "unknown_endpoint".to_string(),
                }],
                unfathomed_reasons,
                depth_histogram,
                thresholds_crossed,
            };
        }
    };

    if cfg.max_nodes == 0 {
        unfathomed_reasons.push("node_cap_reached: max_nodes=0".to_string());
        unfathomed_frontier.push(FathomFrontierEntry {
            node: source.to_string(),
            depth: 0,
            reason: "node_cap_reached".to_string(),
        });
    } else {
        let n = graph.node_names.len();
        let mut is_opaque = vec![false; n];
        for name in &cfg.opaque_modules {
            match graph.resolve_node_id(name) {
                Ok(id) => is_opaque[id] = true,
                Err(reason) => {
                    unfathomed_reasons.push(format!(
                        "opaque_or_quarantined_module: unresolved `{name}` ({reason})"
                    ));
                }
            }
        }
        let mut is_violating = vec![false; n];
        for name in &cfg.violating_modules {
            match graph.resolve_node_id(name) {
                Ok(id) => is_violating[id] = true,
                Err(reason) => {
                    unfathomed_reasons.push(format!(
                        "violating_module_unresolved: unresolved `{name}` ({reason})"
                    ));
                }
            }
        }

        let mut visited = vec![false; n];
        let mut queue: VecDeque<(usize, usize)> = VecDeque::with_capacity(n.min(cfg.max_nodes));
        visited[src_id] = true;
        visited_count = 1;
        *depth_histogram.entry(0).or_insert(0) += 1;
        queue.push_back((src_id, 0));

        let mut neighbors_buf: Vec<usize> = Vec::new();
        let mut revisited = false;
        let max_frontier = cfg.max_nodes.max(1);

        while let Some((curr, depth)) = queue.pop_front() {
            max_depth_reached = max_depth_reached.max(depth);
            let curr_name = graph.node_name(curr);

            // Glamour takes precedence and MUST NOT be hidden behind opaque_modules.
            if is_violating[curr] {
                glamour_nodes.push(curr_name.to_string());
            }

            if is_opaque[curr] {
                if unfathomed_frontier.len() < max_frontier {
                    unfathomed_frontier.push(FathomFrontierEntry {
                        node: curr_name.to_string(),
                        depth,
                        reason: "opaque_or_quarantined_module".to_string(),
                    });
                }
                unfathomed_reasons.push(format!(
                    "opaque_or_quarantined_module: `{curr_name}` at depth {depth}"
                ));
                continue;
            }

            if !is_violating[curr] {
                clear_nodes.push(curr_name.to_string());
            }

            let neighbors: &[usize] = match cfg.direction {
                FathomDirection::Reverse => &graph.rev_static[curr],
                FathomDirection::Forward => &graph.fwd_static[curr],
                FathomDirection::Both => {
                    neighbors_buf.clear();
                    neighbors_buf.extend_from_slice(&graph.rev_static[curr]);
                    neighbors_buf.extend_from_slice(&graph.fwd_static[curr]);
                    neighbors_buf.sort_unstable();
                    neighbors_buf.dedup();
                    &neighbors_buf
                }
            };

            if depth >= cfg.max_depth {
                let mut recorded_depth_cap = false;
                for &nxt in neighbors {
                    if !visited[nxt] {
                        let nxt_name = graph.node_name(nxt);
                        if unfathomed_frontier.len() < max_frontier {
                            unfathomed_frontier.push(FathomFrontierEntry {
                                node: nxt_name.to_string(),
                                depth: depth + 1,
                                reason: "depth_cap_reached".to_string(),
                            });
                            unfathomed_reasons.push(format!(
                                "depth_cap_reached: max_depth={} truncated `{nxt_name}` from `{curr_name}`",
                                cfg.max_depth
                            ));
                            recorded_depth_cap = true;
                        } else if !recorded_depth_cap {
                            unfathomed_reasons.push(format!(
                                "depth_cap_reached: max_depth={} truncated frontier from `{curr_name}`",
                                cfg.max_depth
                            ));
                            recorded_depth_cap = true;
                        }
                    } else if nxt == curr {
                        cycle_detected = true;
                    } else {
                        revisited = true;
                    }
                }
                continue;
            }

            let mut recorded_node_cap = false;
            for &nxt in neighbors {
                if nxt == curr {
                    cycle_detected = true;
                    continue;
                }
                if visited[nxt] {
                    revisited = true;
                    continue;
                }
                let nxt_name = graph.node_name(nxt);
                if visited_count >= cfg.max_nodes {
                    if is_violating[nxt] {
                        glamour_nodes.push(nxt_name.to_string());
                        thresholds_crossed.push(Threshold::new(
                            curr_name,
                            nxt_name,
                            ThresholdKind::Crate,
                        ));
                        max_depth_reached = max_depth_reached.max(depth + 1);
                    }
                    if unfathomed_frontier.len() < max_frontier {
                        unfathomed_frontier.push(FathomFrontierEntry {
                            node: nxt_name.to_string(),
                            depth: depth + 1,
                            reason: "node_cap_reached".to_string(),
                        });
                        unfathomed_reasons.push(format!(
                            "node_cap_reached: max_nodes={} truncated `{nxt_name}`",
                            cfg.max_nodes
                        ));
                        recorded_node_cap = true;
                    } else if !recorded_node_cap {
                        unfathomed_reasons.push(format!(
                            "node_cap_reached: max_nodes={} truncated frontier from `{curr_name}`",
                            cfg.max_nodes
                        ));
                        recorded_node_cap = true;
                    }
                    continue;
                }

                visited[nxt] = true;
                visited_count += 1;
                let next_depth = depth + 1;
                max_depth_reached = max_depth_reached.max(next_depth);
                *depth_histogram.entry(next_depth).or_insert(0) += 1;
                thresholds_crossed.push(Threshold::new(
                    curr_name,
                    nxt_name,
                    ThresholdKind::Crate,
                ));
                queue.push_back((nxt, next_depth));
            }
        }
        if !cycle_detected && revisited {
            cycle_detected = match cfg.direction {
                FathomDirection::Reverse => {
                    subgraph_has_directed_cycle(&visited, &graph.rev_static, &[src_id])
                }
                FathomDirection::Forward => {
                    subgraph_has_directed_cycle(&visited, &graph.fwd_static, &[src_id])
                }
                FathomDirection::Both => {
                    subgraph_has_directed_cycle(&visited, &graph.fwd_static, &[])
                }
            };
        }
    }

    clear_nodes.sort();
    clear_nodes.dedup();
    glamour_nodes.sort();
    glamour_nodes.dedup();
    unfathomed_reasons.sort();
    unfathomed_reasons.dedup();
    unfathomed_frontier.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| a.node.cmp(&b.node))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    unfathomed_frontier.dedup();

    let verdict = if !glamour_nodes.is_empty() {
        DivinationVerdict::Glamour
    } else if !unfathomed_reasons.is_empty() || !unfathomed_frontier.is_empty() {
        DivinationVerdict::Unfathomed
    } else {
        DivinationVerdict::Clear
    };

    FathomReport {
        verdict,
        source: source.to_string(),
        direction: cfg.direction,
        max_depth_cap: cfg.max_depth,
        max_nodes_cap: cfg.max_nodes,
        max_depth_reached,
        visited_count,
        cycle_detected,
        clear_nodes,
        glamour_nodes,
        unfathomed_frontier,
        unfathomed_reasons,
        depth_histogram,
        thresholds_crossed,
    }
}

/// Convenience helper: run `scry fathom` on the latest frame of a `RepoAtlas`.
pub fn fathom_repo_atlas(
    atlas: &RepoAtlas,
    source: &str,
    cfg: &FathomConfig,
) -> FathomReport {
    let last_idx = atlas.frames.len().saturating_sub(1);
    let graph = IndexedDependencyGraph::from_atlas(atlas, last_idx);
    fathom_dependency_graph(&graph, source, cfg)
}

/// Run `scry fathom` scoped to a canonical repository key inside a `FederatedAtlas`.
pub fn fathom_federated_atlas(
    fed: &FederatedAtlas,
    repo_key: &str,
    source: &str,
    cfg: &FathomConfig,
) -> FathomReport {
    let Ok(norm_key) = normalize_repo_key(repo_key) else {
        return FathomReport {
            verdict: DivinationVerdict::Unfathomed,
            source: source.to_string(),
            direction: cfg.direction,
            max_depth_cap: cfg.max_depth,
            max_nodes_cap: cfg.max_nodes,
            max_depth_reached: 0,
            visited_count: 0,
            cycle_detected: false,
            clear_nodes: Vec::new(),
            glamour_nodes: Vec::new(),
            unfathomed_frontier: vec![FathomFrontierEntry {
                node: repo_key.to_string(),
                depth: 0,
                reason: "invalid_repo_key".to_string(),
            }],
            unfathomed_reasons: vec![format!("invalid_repo_key: `{repo_key}`")],
            depth_histogram: BTreeMap::new(),
            thresholds_crossed: Vec::new(),
        };
    };

    let Some(atlas) = fed.repos.get(&norm_key) else {
        return FathomReport {
            verdict: DivinationVerdict::Unfathomed,
            source: source.to_string(),
            direction: cfg.direction,
            max_depth_cap: cfg.max_depth,
            max_nodes_cap: cfg.max_nodes,
            max_depth_reached: 0,
            visited_count: 0,
            cycle_detected: false,
            clear_nodes: Vec::new(),
            glamour_nodes: Vec::new(),
            unfathomed_frontier: vec![FathomFrontierEntry {
                node: norm_key.clone(),
                depth: 0,
                reason: "unknown_federated_repo".to_string(),
            }],
            unfathomed_reasons: vec![format!(
                "unknown_federated_repo: `{norm_key}` not registered in FederatedAtlas"
            )],
            depth_histogram: BTreeMap::new(),
            thresholds_crossed: Vec::new(),
        };
    };

    // Intra-repo crate dependencies inside a federated repo keep ThresholdKind::Crate.
    fathom_repo_atlas(atlas, source, cfg)
}
