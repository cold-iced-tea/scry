//! Live Streaming `β₁` Circuit Breaker (`scry watch` / `scry-interrupt/1`).
//!
//! Consumes incremental NDJSON step events from `stdin` or a Unix domain socket (`--sock PATH`),
//! updates an in-memory `ProofStrand`, and emits a `scry-interrupt/1` JSON event as soon as the
//! event that completes one of these is ingested:
//! - a directed `β₁` retry/paradox loop crosses `persistence >= threshold`, OR
//! - a `lean-and-or/1` tactic restates a previously seen normalized goal state, OR
//! - an open `Hole` (`K_3 unknown` / `sorry` airlock) halts the spine.
//!
//! Already-fired loops and holds are deduplicated, so each distinct anomaly interrupts once.
//!
//! Cost: each event does work proportional to the cycles it closes, not to the trace so far
//! (measured 0.74–0.81 µs per event over 219–318 events, `docs/pressure.md`). The check is the
//! bounded directed-cycle search of `persistence.rs` (cycles of at most six vertices), so a
//! longer loop is not caught live; the final digest runs the full pass. Interrupt size is not
//! bounded by a token budget: it grows with the loop's vertex list, and with titles unless
//! `strip_titles` is set.

use crate::digest::digest_trace_json;
use crate::persistence::{cycle_loop, cycles_through, helix_loop};
use crate::lean_search::normalize_lean_goal;
use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// Configuration for the live streaming circuit breaker.
#[derive(Debug, Clone, Copy)]
pub struct WatchConfig {
    /// Minimum `β₁` persistence required to trip a loop interrupt (default `0.75`).
    pub beta1_threshold: f32,
    /// Emit an interrupt when an open `Hole` (`Hold` / `sorry`) arrives (default `true`).
    pub interrupt_on_hold: bool,
    /// Payload-free interrupts and final digest: indices and numbers only, no titles, loop
    /// labels or outpost names (default `false`).
    pub strip_titles: bool,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            beta1_threshold: 0.75,
            interrupt_on_hold: true,
            strip_titles: false,
        }
    }
}

/// A `scry-interrupt/1` alert emitted mid-run. It carries step titles and outpost names unless
/// [`WatchConfig::strip_titles`] is set.
#[derive(Debug, Clone)]
pub struct InterruptEvent {
    pub kind: &'static str,
    pub step_index: usize,
    pub payload: Value,
}

/// Incremental topological supervisor for a live streaming agent/prover run.
pub struct LiveWatcher {
    cfg: WatchConfig,
    strand: ProofStrand,
    node_id_by_key: HashMap<String, usize>,
    outpost_id_by_key: HashMap<String, usize>,
    first_seen_goal: HashMap<String, usize>,
    fired_loops: HashSet<Vec<usize>>,
    fired_holds: HashSet<usize>,
    rejected: HashSet<usize>,
    /// `Opposes` links and backward `Supports` links, the graph feedback cycles live in.
    dir_adj: Vec<Vec<usize>>,
    /// How many of `strand.links` / `strand.nodes` the interrupt check has already examined.
    links_seen: usize,
    nodes_seen: usize,
}

impl LiveWatcher {
    pub fn new(title: impl Into<String>, cfg: WatchConfig) -> Self {
        Self {
            cfg,
            strand: ProofStrand {
                identity: Default::default(),
                theorem: title.into(),
                statement: String::new(),
                source_label: "live-stream".into(),
                status: "running".into(),
                nodes: Vec::new(),
                outposts: Vec::new(),
                tethers: Vec::new(),
                links: Vec::new(),
                notice: None,
                demo: false,
            },
            node_id_by_key: HashMap::new(),
            outpost_id_by_key: HashMap::new(),
            first_seen_goal: HashMap::new(),
            fired_loops: HashSet::new(),
            fired_holds: HashSet::new(),
            rejected: HashSet::new(),
            dir_adj: Vec::new(),
            links_seen: 0,
            nodes_seen: 0,
        }
    }

    pub fn strand(&self) -> &ProofStrand {
        &self.strand
    }

    /// Ingest a single NDJSON line (`event: "meta" | "outpost" | "node" | "link"` — or a raw
    /// node object without an explicit `"event"` wrapper) and return any newly tripped
    /// `scry-interrupt/1` alerts.
    pub fn ingest_line(&mut self, line: &str) -> Result<Vec<InterruptEvent>, String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let v: Value = serde_json::from_str(trimmed).map_err(|e| format!("invalid NDJSON: {e}"))?;
        let ev_type = v["event"].as_str().unwrap_or_else(|| {
            if v.get("from").is_some() && v.get("to").is_some() {
                "link"
            } else if v.get("compartment").is_some() && v.get("kind").is_none() {
                "outpost"
            } else {
                "node"
            }
        });

        match ev_type {
            "meta" => {
                if let Some(t) = v["title"].as_str().or_else(|| v["theorem"].as_str()) {
                    self.strand.theorem = t.to_string();
                }
                if let Some(s) = v["statement"].as_str() {
                    self.strand.statement = s.to_string();
                }
                Ok(Vec::new())
            }
            "outpost" => {
                self.ingest_outpost(&v);
                Ok(Vec::new())
            }
            "link" => {
                self.ingest_link(&v);
                Ok(self.check_interrupts())
            }
            _ => {
                self.ingest_node(&v);
                Ok(self.check_interrupts())
            }
        }
    }

    /// Emit the final `scry-digest/1` summary of the observed live stream.
    pub fn final_digest_json(&self) -> Value {
        if self.cfg.strip_titles {
            crate::digest::digest_trace_redacted_json(&self.strand, None)
        } else {
            digest_trace_json(&self.strand, None)
        }
    }

    fn ingest_outpost(&mut self, v: &Value) {
        let oid = self.strand.outposts.len();
        let key = v["id"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| oid.to_string());
        if self.outpost_id_by_key.contains_key(&key) {
            return;
        }
        let label = v["label"]
            .as_str()
            .or_else(|| v["name"].as_str())
            .unwrap_or(&key)
            .to_string();
        let library = v["compartment"]
            .as_str()
            .or_else(|| v["library"].as_str())
            .unwrap_or("outpost")
            .to_string();
        self.strand.identity.outposts.push(key.clone());
        self.outpost_id_by_key.insert(key, oid);
        self.strand.outposts.push(Outpost {
            id: oid,
            name: label,
            library,
            shared_theorems: Vec::new(),
        });
    }

    fn ingest_node(&mut self, v: &Value) {
        let idx = self.strand.nodes.len();
        let key = v["id"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| idx.to_string());
        let raw_kind = v["kind"].as_str().unwrap_or("Auto");
        let status = v["status"].as_str().unwrap_or("ok");
        let rejected = crate::lean::rejected_anchor(v);
        if rejected {
            self.rejected.insert(idx);
            self.strand.identity.rejected.push(idx);
        }
        let dead_end = rejected
            || v["dead_end"].as_bool().unwrap_or(false)
            || matches!(status, "failed" | "backtracked" | "timeout");
        let kind = match raw_kind {
            "Root" | "root" => NodeKind::Root,
            "Leap" | "leap" | "or_choice" => NodeKind::Leap,
            "Split" | "split" | "and_split" => NodeKind::Split,
            "Bundle" | "bundle" => NodeKind::Bundle,
            "Subgoal" | "subgoal" => NodeKind::Subgoal,
            "Hole" | "hole" | "sorry" => NodeKind::Hole,
            "Qed" | "qed" => NodeKind::Qed,
            _ if status == "sorry" => NodeKind::Hole,
            _ => NodeKind::Auto,
        };
        let open_hole =
            !rejected && (kind == NodeKind::Hole || v["open_hole"].as_bool().unwrap_or(false));
        let title = v["title"]
            .as_str()
            .or_else(|| v["tactic"].as_str())
            .unwrap_or(&key)
            .to_string();
        let tactic = v["tactic"].as_str().unwrap_or(raw_kind).to_string();
        let goal_before = v["goal_before"].as_str().unwrap_or("");
        let goal_after = v["goal_after"]
            .as_str()
            .or_else(|| v["goal_state"].as_str())
            .unwrap_or("");
        let detail = v["detail"].as_str().unwrap_or("").to_string();
        let side_of = v["side_of"]
            .as_str()
            .and_then(|s| self.node_id_by_key.get(s).copied());
        let parent_id = v["parent"]
            .as_str()
            .and_then(|s| self.node_id_by_key.get(s).copied());

        // Track tethers to known outposts.
        if let Some(ts) = v["tethers"].as_array() {
            for t in ts {
                if let Some(op_key) = t.as_str() {
                    if let Some(&oid) = self.outpost_id_by_key.get(op_key) {
                        self.strand.tethers.push(Tether {
                            node_id: idx,
                            outpost_id: oid,
                            dead_end,
                        });
                    }
                }
            }
        }

        // Goal-state normalization for live Lean/agent restatement loop detection.
        let norm_before = normalize_lean_goal(goal_before);
        if !norm_before.is_empty() && kind != NodeKind::Root && !dead_end {
            self.first_seen_goal.entry(norm_before).or_insert(idx);
        }
        let norm_after = normalize_lean_goal(goal_after);
        let revisit = if !norm_after.is_empty() && !dead_end && !open_hole && norm_after != "no goals" {
            self.first_seen_goal
                .get(&norm_after)
                .copied()
                .filter(|&orig| orig != idx)
        } else {
            None
        };

        self.strand.identity.ordered = true;
        self.strand.identity.nodes.push(key.clone());
        self.strand.identity.states.push(
            v["state_id"]
                .as_str()
                .or_else(|| v["meta"]["state_id"].as_str())
                .unwrap_or(&key)
                .to_string(),
        );
        self.node_id_by_key.insert(key, idx);
        self.strand.nodes.push(Node {
            id: idx,
            step_num: (idx + 1) as u64,
            kind,
            title,
            tactic,
            goal_state: goal_after.to_string(),
            detail,
            weight: if kind == NodeKind::Leap || open_hole { 6 } else { 2 },
            dead_end,
            open_hole,
            bundle_count: None,
            side_of: side_of.or(if dead_end { parent_id } else { None }),
        });

        // Wire parent -> child `Supports` edge when `parent` is provided.
        if let Some(p) = parent_id {
            if !dead_end {
                self.strand.links.push(Link {
                    from: p,
                    to: idx,
                    style: LinkStyle::Supports,
                });
            }
        }
        // Emit explicit backward cycle edge on goal-state restatement!
        if let Some(orig) = revisit {
            self.strand.links.push(Link {
                from: idx,
                to: orig,
                style: LinkStyle::Supports,
            });
        }
        if rejected {
            return;
        }
        // Optional inline links (`links: [{ to, style }]` or `opposes: [...]`).
        if let Some(opp) = v["opposes"].as_array() {
            for target in opp {
                if let Some(tid) = target
                    .as_str()
                    .and_then(|s| self.node_id_by_key.get(s).copied())
                {
                    if self.rejected.contains(&tid) {
                        continue;
                    }
                    self.strand.links.push(Link {
                        from: idx,
                        to: tid,
                        style: LinkStyle::Opposes,
                    });
                }
            }
        }
    }

    fn ingest_link(&mut self, v: &Value) {
        let from_id = v["from"]
            .as_str()
            .and_then(|s| self.node_id_by_key.get(s).copied())
            .or_else(|| v["from"].as_u64().map(|n| n as usize));
        let to_id = v["to"]
            .as_str()
            .and_then(|s| self.node_id_by_key.get(s).copied())
            .or_else(|| v["to"].as_u64().map(|n| n as usize));
        let (Some(from), Some(to)) = (from_id, to_id) else {
            return;
        };
        let style = match v["style"].as_str().unwrap_or("supports") {
            "opposes" | "Opposes" => LinkStyle::Opposes,
            _ => LinkStyle::Supports,
        };
        if from >= self.strand.nodes.len() || to >= self.strand.nodes.len() {
            return;
        }
        if self.rejected.contains(&to) {
            if style == LinkStyle::Supports && from != to {
                self.strand.identity.rejected_inputs.push((from, to));
            }
            return;
        }
        if style == LinkStyle::Opposes && self.rejected.contains(&from) {
            return;
        }
        self.strand.links.push(Link { from, to, style });
    }

    /// Interrupts caused by what arrived since the last call.
    ///
    /// Only essential loops can trip the breaker, and those are exactly the directed cycles and
    /// backward-`Supports` intervals of `persistence.rs`. A new one can only be closed by a new
    /// link, so each link is examined once, when it arrives: a bounded search for cycles of at
    /// most six vertices through it, plus its retry interval. The work per event depends on
    /// the out-degrees around the new link, not on how long the stream has run. The undirected
    /// homology is not recomputed here; it never produces an essential loop.
    fn check_interrupts(&mut self) -> Vec<InterruptEvent> {
        let mut alerts = Vec::new();
        let n = self.strand.nodes.len();
        let step_index = n.saturating_sub(1);
        self.dir_adj.resize(n, Vec::new());

        let mut found = Vec::new();
        for i in self.links_seen..self.strand.links.len() {
            let l = self.strand.links[i].clone();
            if l.from >= n || l.to >= n || l.from == l.to {
                continue;
            }
            let backward_support = l.style == LinkStyle::Supports && l.from > l.to;
            if l.style != LinkStyle::Opposes && !backward_support {
                continue;
            }
            if !self.dir_adj[l.from].contains(&l.to) {
                self.dir_adj[l.from].push(l.to);
            }
            for path in cycles_through(&self.dir_adj, l.from, l.to) {
                found.push(cycle_loop(&self.strand, &path));
            }
            if backward_support {
                found.push(helix_loop(&self.strand, l.from, l.to));
            }
        }
        self.links_seen = self.strand.links.len();

        for lp in found {
            if lp.persistence < self.cfg.beta1_threshold {
                continue;
            }
            let mut key = lp.vertices.clone();
            key.sort_unstable();
            if self.fired_loops.insert(key) {
                let mut payload = json!({
                    "format": "scry-interrupt/1",
                    "action": "halt_and_pivot",
                    "reason": "beta1_cycle",
                    "step_index": step_index,
                    "persistence": ((lp.persistence as f64) * 100.0).round() / 100.0,
                    "vertices": lp.vertices,
                });
                if !self.cfg.strip_titles {
                    let titles: Vec<&str> = lp
                        .vertices
                        .iter()
                        .filter_map(|&id| self.strand.nodes.get(id).map(|n| n.title.as_str()))
                        .collect();
                    payload["loop_label"] = json!(lp.label);
                    payload["vertex_titles"] = json!(titles);
                }
                alerts.push(InterruptEvent { kind: "beta1_cycle", step_index, payload });
            }
        }

        // Open `Hole` (`Hold` / `sorry` airlock): a node is a Hole from the moment it arrives.
        let first_new = self.nodes_seen.min(n);
        self.nodes_seen = n;
        if self.cfg.interrupt_on_hold {
            for n in &self.strand.nodes[first_new..] {
                if n.open_hole && self.fired_holds.insert(n.id) {
                    let ops: Vec<String> = self
                        .strand
                        .tethers
                        .iter()
                        .filter(|t| t.node_id == n.id)
                        .filter_map(|t| self.strand.outposts.get(t.outpost_id))
                        .map(|o| {
                            if self.cfg.strip_titles {
                                format!("o{}", o.id)
                            } else {
                                o.name.clone()
                            }
                        })
                        .collect();
                    let mut payload = json!({
                        "format": "scry-interrupt/1",
                        "action": "pause_for_permit",
                        "reason": "open_hold",
                        "step_index": step_index,
                        "node_id": n.id,
                        "outposts": ops,
                    });
                    if !self.cfg.strip_titles {
                        payload["title"] = json!(n.title);
                    }
                    alerts.push(InterruptEvent { kind: "open_hold", step_index, payload });
                }
            }
        }

        alerts
    }
}

/// Convert a `ProofStrand` into an NDJSON stream of `meta` / `outpost` / `node` / `link` lines
/// suitable for replaying through `LiveWatcher` or `scry watch`.
pub fn strand_to_ndjson_events(strand: &ProofStrand) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(
        json!({
            "event": "meta",
            "title": strand.theorem,
            "statement": strand.statement,
        })
        .to_string(),
    );
    for op in &strand.outposts {
        lines.push(
            json!({
                "event": "outpost",
                "id": format!("op_{}", op.id),
                "label": op.name,
                "compartment": op.library,
            })
            .to_string(),
        );
    }
    let mut emitted_nodes: HashSet<usize> = HashSet::new();
    for n in &strand.nodes {
        let kind = match n.kind {
            NodeKind::Root => "Root",
            NodeKind::Leap => "Leap",
            NodeKind::Split => "Split",
            NodeKind::Bundle => "Bundle",
            NodeKind::Subgoal => "Subgoal",
            NodeKind::Hole => "Hole",
            NodeKind::Qed => "Qed",
            NodeKind::Auto => "Auto",
        };
        let tethers: Vec<String> = strand
            .tethers
            .iter()
            .filter(|t| t.node_id == n.id)
            .map(|t| format!("op_{}", t.outpost_id))
            .collect();
        let mut obj = json!({
            "event": "node",
            "id": format!("n_{}", n.id),
            "kind": kind,
            "title": n.title,
            "tactic": n.tactic,
            "goal_state": n.goal_state,
            "dead_end": n.dead_end,
            "open_hole": n.open_hole,
            "tethers": tethers,
        });
        if let Some(s) = n.side_of {
            obj["side_of"] = json!(format!("n_{s}"));
        }
        lines.push(obj.to_string());
        emitted_nodes.insert(n.id);

        // Emit any link whose both endpoints are now present!
        for l in &strand.links {
            if (l.from == n.id && emitted_nodes.contains(&l.to))
                || (l.to == n.id && emitted_nodes.contains(&l.from) && l.from != l.to)
            {
                lines.push(
                    json!({
                        "event": "link",
                        "from": format!("n_{}", l.from),
                        "to": format!("n_{}", l.to),
                        "style": match l.style {
                            LinkStyle::Opposes => "opposes",
                            LinkStyle::Supports => "supports",
                        },
                    })
                    .to_string(),
                );
            }
        }
    }
    lines
}
