//! Live Streaming `β₁` Circuit Breaker (`scry watch` / `scry-interrupt/1`).
//!
//! Consumes incremental NDJSON step events from `stdin` or a Unix domain socket (`--sock PATH`),
//! updates an in-memory `ProofStrand` in `<50 µs` per event, and fires a compact `<250`-token
//! `scry-interrupt/1` JSON circuit-breaker event the exact millisecond:
//! - a directed `β₁` retry/paradox loop crosses `persistence >= threshold`, OR
//! - a `lean-and-or/1` tactic restates a previously seen normalized goal state, OR
//! - an open `Hole` (`K_3 unknown` / `sorry` airlock) halts the spine.
//!
//! Deduplicates already-fired loops and holds so an orchestrator receives exactly ONE crisp
//! interrupt per distinct topological anomaly.

use crate::digest::digest_trace_json;
use crate::lean_search::normalize_lean_goal;
use crate::persistence::compute_essential_beta1_cycles;
use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// Hard cap on ingested nodes in `LiveWatcher` to prevent unbounded memory/CPU DoS.
pub const MAX_WATCH_NODES: usize = 512;
/// Hard cap on ingested links (and tethers) in `LiveWatcher`.
pub const MAX_WATCH_LINKS: usize = 2048;
/// Hard cap on ingested outposts in `LiveWatcher`.
pub const MAX_WATCH_OUTPOSTS: usize = 128;
/// Hard cap on per-line NDJSON byte length in `LiveWatcher::ingest_line`.
pub const MAX_WATCH_LINE_BYTES: usize = 65_536;
/// Maximum node count at which `LiveWatcher` runs `O(V + E)` essential `β₁` cycle detection.
pub const MAX_WATCH_BETA1_NODES: usize = MAX_WATCH_NODES;

/// Configuration for the live streaming circuit breaker.
#[derive(Debug, Clone, Copy)]
pub struct WatchConfig {
    /// Minimum `β₁` persistence required to trip a loop interrupt (default `0.75`).
    pub beta1_threshold: f32,
    /// Emit an interrupt when an open `Hole` (`Hold` / `sorry`) arrives (default `true`).
    pub interrupt_on_hold: bool,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            beta1_threshold: 0.75,
            interrupt_on_hold: true,
        }
    }
}

/// A compact, payload-free `scry-interrupt/1` circuit-breaker alert emitted mid-run.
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
    fired_loops: HashSet<(Vec<usize>, bool)>,
    fired_loop_scc: HashMap<usize, usize>,
    next_scc_group: usize,
    pending_links: Vec<(String, String, LinkStyle)>,
    opposes_edges: HashSet<(usize, usize)>,
    fired_holds: HashSet<usize>,
    last_hold_checked_idx: usize,
    last_beta1_link_idx: usize,
    has_backward_link: bool,
    capped: bool,
    emitted_cap_alert: bool,
}

impl LiveWatcher {
    pub fn new(title: impl Into<String>, mut cfg: WatchConfig) -> Self {
        if !cfg.beta1_threshold.is_finite() {
            cfg.beta1_threshold = WatchConfig::default().beta1_threshold;
        } else {
            cfg.beta1_threshold = cfg.beta1_threshold.clamp(0.0, 1.0);
        }
        Self {
            cfg,
            strand: ProofStrand {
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
            fired_loop_scc: HashMap::new(),
            next_scc_group: 0,
            pending_links: Vec::new(),
            opposes_edges: HashSet::new(),
            fired_holds: HashSet::new(),
            last_hold_checked_idx: 0,
            last_beta1_link_idx: 0,
            has_backward_link: false,
            capped: false,
            emitted_cap_alert: false,
        }
    }

    pub fn strand(&self) -> &ProofStrand {
        &self.strand
    }

    /// True if any hard ingestion cap (`MAX_WATCH_NODES`, `MAX_WATCH_LINKS`, `MAX_WATCH_OUTPOSTS`) was reached.
    pub fn is_capped(&self) -> bool {
        self.capped
    }

    fn mark_capped(&mut self, kind: &str) {
        self.capped = true;
        if self.strand.notice.is_none() {
            self.strand.notice = Some(format!(
                "watch cap reached ({kind}): bounded to {MAX_WATCH_NODES} nodes / {MAX_WATCH_LINKS} links / {MAX_WATCH_OUTPOSTS} outposts"
            ));
        }
    }

    /// Ingest a single NDJSON line (`event: "meta" | "outpost" | "node" | "link"` — or a raw
    /// node object without an explicit `"event"` wrapper) and return any newly tripped
    /// `scry-interrupt/1` alerts.
    pub fn ingest_line(&mut self, line: &str) -> Result<Vec<InterruptEvent>, String> {
        if line.len() > MAX_WATCH_LINE_BYTES {
            return Err(format!(
                "NDJSON line exceeds {MAX_WATCH_LINE_BYTES} byte cap"
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let v: Value = serde_json::from_str(trimmed).map_err(|e| format!("invalid NDJSON: {e}"))?;
        if !v.is_object() {
            return Err("NDJSON event must be a JSON object".to_string());
        }
        let ev_type = match v.get("event") {
            Some(ev_val) => match ev_val.as_str() {
                Some(s) => s,
                None => return Err("NDJSON `event` field must be a string".to_string()),
            },
            None => {
                if v.get("from").is_some() && v.get("to").is_some() {
                    "link"
                } else if v.get("compartment").is_some() && v.get("kind").is_none() {
                    "outpost"
                } else {
                    "node"
                }
            }
        };

        match ev_type {
            "meta" => {
                if let Some(t) = v["title"].as_str().or_else(|| v["theorem"].as_str()) {
                    self.strand.theorem = t.to_string();
                }
                if let Some(s) = v["statement"].as_str() {
                    self.strand.statement = s.to_string();
                }
                if let Some(st) = v["status"].as_str() {
                    self.strand.status = st.to_string();
                }
                Ok(Vec::new())
            }
            "outpost" => {
                self.ingest_outpost(&v)?;
                Ok(self.take_cap_alert_if_needed())
            }
            "link" => {
                if self.ingest_link(&v)? {
                    Ok(self.check_interrupts())
                } else {
                    Ok(self.take_cap_alert_if_needed())
                }
            }
            "node" => {
                if self.ingest_node(&v)? {
                    Ok(self.check_interrupts())
                } else {
                    Ok(self.take_cap_alert_if_needed())
                }
            }
            other => Err(format!("unknown NDJSON event type `{other}`")),
        }
    }

    /// Emit the final `scry-digest/1` summary of the observed live stream.
    pub fn final_digest_json(&self) -> Value {
        digest_trace_json(&self.strand, None)
    }

    fn ingest_outpost(&mut self, v: &Value) -> Result<(), String> {
        if self.strand.outposts.len() >= MAX_WATCH_OUTPOSTS {
            self.mark_capped("outposts");
            return Ok(());
        }
        let oid = self.strand.outposts.len();
        let key = match v.get("id") {
            Some(val) => {
                let Some(explicit) = val.as_str() else {
                    return Err("outpost `id` must be a string".to_string());
                };
                if self.outpost_id_by_key.contains_key(explicit) {
                    return Err(format!("duplicate outpost id `{explicit}`"));
                }
                explicit.to_string()
            }
            None => {
                let mut candidate = oid.to_string();
                let mut salt = oid;
                while self.outpost_id_by_key.contains_key(&candidate) {
                    candidate = format!("__auto_op_{salt}");
                    salt = salt.saturating_add(1);
                }
                candidate
            }
        };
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
        self.outpost_id_by_key.insert(key, oid);
        self.strand.outposts.push(Outpost {
            id: oid,
            name: label,
            library,
            shared_theorems: Vec::new(),
        });
        Ok(())
    }

    fn ingest_node(&mut self, v: &Value) -> Result<bool, String> {
        if self.strand.nodes.len() >= MAX_WATCH_NODES {
            self.mark_capped("nodes");
            return Ok(false);
        }
        let idx = self.strand.nodes.len();
        let key = match v.get("id") {
            Some(val) => {
                let Some(explicit) = val.as_str() else {
                    return Err("node `id` must be a string".to_string());
                };
                if self.node_id_by_key.contains_key(explicit) {
                    return Err(format!("duplicate node id `{explicit}`"));
                }
                explicit.to_string()
            }
            None => {
                let mut candidate = idx.to_string();
                let mut salt = idx;
                while self.node_id_by_key.contains_key(&candidate) {
                    candidate = format!("__auto_{salt}");
                    salt = salt.saturating_add(1);
                }
                candidate
            }
        };
        let status = v["status"].as_str().unwrap_or("ok");
        let is_sorry = status == "sorry";
        let dead_end = v["dead_end"].as_bool().unwrap_or(false)
            || matches!(status, "failed" | "backtracked" | "timeout");
        let (raw_kind, parsed_kind) = match v.get("kind") {
            None => {
                if is_sorry {
                    ("Hole", NodeKind::Hole)
                } else {
                    ("Auto", NodeKind::Auto)
                }
            }
            Some(val) => {
                let Some(s) = val.as_str() else {
                    return Err("node `kind` must be a string".to_string());
                };
                let parsed = match s {
                    "Auto" | "auto" => NodeKind::Auto,
                    "tactic" | "aesop_rule" => {
                        if dead_end {
                            NodeKind::Leap
                        } else {
                            NodeKind::Auto
                        }
                    }
                    "Root" | "root" => NodeKind::Root,
                    "Leap" | "leap" | "or_choice" => NodeKind::Leap,
                    "Split" | "split" | "and_split" => NodeKind::Split,
                    "Bundle" | "bundle" => NodeKind::Bundle,
                    "Subgoal" | "subgoal" => NodeKind::Subgoal,
                    "Hole" | "hole" | "sorry" => NodeKind::Hole,
                    "Qed" | "qed" => NodeKind::Qed,
                    other => return Err(format!("unknown node kind `{other}`")),
                };
                (s, parsed)
            }
        };
        let kind = if is_sorry {
            NodeKind::Hole
        } else {
            parsed_kind
        };
        let open_hole =
            is_sorry || kind == NodeKind::Hole || v["open_hole"].as_bool().unwrap_or(false);
        let title = v["title"]
            .as_str()
            .or_else(|| v["label"].as_str())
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

        // Track tethers to known outposts (bounded by MAX_WATCH_LINKS).
        if let Some(ts) = v["tethers"].as_array() {
            for t in ts {
                if self.strand.tethers.len() >= MAX_WATCH_LINKS {
                    self.mark_capped("tethers");
                    break;
                }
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
        // Replayed `ProofStrand` snapshots (`"replay": true`) carry explicit `links` and must not
        // fabricate phantom backward edges when distinct acyclic nodes happen to share `goal_state`.
        let is_replay = v["replay"].as_bool().unwrap_or(false);
        let revisit = if is_replay {
            None
        } else {
            let norm_before = normalize_lean_goal(goal_before);
            let norm_after = normalize_lean_goal(goal_after);
            let active_goal = !dead_end && !open_hole;
            let is_self_restatement =
                kind != NodeKind::Root && !norm_before.is_empty() && norm_before == norm_after;
            if !norm_before.is_empty() && active_goal {
                self.first_seen_goal.entry(norm_before.clone()).or_insert(idx);
            }
            if !norm_after.is_empty() && active_goal && norm_after != "no goals" {
                if kind == NodeKind::Root {
                    self.first_seen_goal.entry(norm_after).or_insert(idx);
                    None
                } else {
                    let found = self.first_seen_goal.get(&norm_after).copied();
                    if found.is_none() {
                        self.first_seen_goal.insert(norm_after, idx);
                    }
                    found.filter(|&orig| orig != idx || is_self_restatement)
                }
            } else {
                None
            }
        };

        self.node_id_by_key.insert(key.clone(), idx);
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
                if self.strand.links.len() < MAX_WATCH_LINKS {
                    self.strand.links.push(Link {
                        from: p,
                        to: idx,
                        style: LinkStyle::Supports,
                    });
                } else {
                    self.mark_capped("links");
                }
            }
        }
        // Emit explicit backward cycle edge on goal-state restatement!
        if let Some(orig) = revisit {
            if self.strand.links.len() < MAX_WATCH_LINKS {
                self.strand.links.push(Link {
                    from: idx,
                    to: orig,
                    style: LinkStyle::Supports,
                });
            } else {
                self.mark_capped("links");
            }
        }
        // Optional inline links (`links: [{ to, style }]` or `opposes: [...]`).
        if let Some(opp) = v["opposes"].as_array() {
            for target in opp {
                if self.strand.links.len() + self.pending_links.len() >= MAX_WATCH_LINKS {
                    self.mark_capped("links");
                    break;
                }
                if let Some(target_key) = target.as_str() {
                    if let Some(&tid) = self.node_id_by_key.get(target_key) {
                        self.opposes_edges.insert((idx, tid));
                        self.strand.links.push(Link {
                            from: idx,
                            to: tid,
                            style: LinkStyle::Opposes,
                        });
                    } else {
                        self.pending_links.push((
                            key.clone(),
                            target_key.to_string(),
                            LinkStyle::Opposes,
                        ));
                    }
                }
            }
        }

        // Materialize any previously buffered out-of-order links whose endpoints now both exist.
        if !self.pending_links.is_empty() {
            let mut remaining = Vec::new();
            let pending = std::mem::take(&mut self.pending_links);
            for (from_k, to_k, style) in pending {
                if let (Some(&from), Some(&to)) = (
                    self.node_id_by_key.get(&from_k),
                    self.node_id_by_key.get(&to_k),
                ) {
                    if self.strand.links.len() < MAX_WATCH_LINKS {
                        if style == LinkStyle::Opposes {
                            self.opposes_edges.insert((from, to));
                        }
                        self.strand.links.push(Link { from, to, style });
                    } else {
                        self.mark_capped("links");
                    }
                } else {
                    remaining.push((from_k, to_k, style));
                }
            }
            self.pending_links = remaining;
        }
        Ok(true)
    }

    fn ingest_link(&mut self, v: &Value) -> Result<bool, String> {
        if self.strand.links.len() + self.pending_links.len() >= MAX_WATCH_LINKS {
            self.mark_capped("links");
            return Ok(false);
        }
        let Some(from_key) = v.get("from").and_then(Value::as_str) else {
            return Err("link `from` must be a string node id".to_string());
        };
        let Some(to_key) = v.get("to").and_then(Value::as_str) else {
            return Err("link `to` must be a string node id".to_string());
        };
        let style = match v.get("style") {
            None => LinkStyle::Supports,
            Some(val) => match val.as_str() {
                Some("supports" | "Supports") => LinkStyle::Supports,
                Some("opposes" | "Opposes") => LinkStyle::Opposes,
                Some(other) => return Err(format!("unknown link style `{other}`")),
                None => return Err("link `style` must be a string".to_string()),
            },
        };
        let (Some(&from), Some(&to)) = (
            self.node_id_by_key.get(from_key),
            self.node_id_by_key.get(to_key),
        ) else {
            self.pending_links
                .push((from_key.to_string(), to_key.to_string(), style));
            return Ok(false);
        };
        if from >= self.strand.nodes.len() || to >= self.strand.nodes.len() {
            return Ok(false);
        }
        if style == LinkStyle::Opposes {
            self.opposes_edges.insert((from, to));
        }
        self.strand.links.push(Link { from, to, style });
        Ok(true)
    }

    fn cycle_has_opposes(&self, vertices: &[usize]) -> bool {
        if self.opposes_edges.is_empty() || vertices.is_empty() {
            return false;
        }
        let len = vertices.len();
        for i in 0..len {
            let u = vertices[i];
            let v = vertices[(i + 1) % len];
            if self.opposes_edges.contains(&(u, v)) {
                return true;
            }
        }
        false
    }

    fn take_cap_alert_if_needed(&mut self) -> Vec<InterruptEvent> {
        if self.capped && !self.emitted_cap_alert {
            self.emitted_cap_alert = true;
            let step_index = self.strand.nodes.len().saturating_sub(1);
            return vec![InterruptEvent {
                kind: "watch_capped",
                step_index,
                payload: json!({
                    "format": "scry-interrupt/1",
                    "action": "warn_capped",
                    "reason": "watch_capped",
                    "step_index": step_index,
                    "capped": true,
                    "notice": self.strand.notice.as_deref().unwrap_or("watch cap reached"),
                }),
            }];
        }
        Vec::new()
    }

    fn check_interrupts(&mut self) -> Vec<InterruptEvent> {
        let mut alerts = Vec::new();
        let n = self.strand.nodes.len();
        let step_index = n.saturating_sub(1);

        // 1. Strictly polynomial `O(V + E)` Streaming Essential `β₁` Cycle Check across the
        //    entire `1..=MAX_WATCH_BETA1_NODES` (`512`) capacity whenever a cycle-capable link
        //    (`Opposes`, 1-step self-loop `from == to`, backward link `from > to` of either style,
        //    or a forward `Supports` link connecting two nodes not already in the same fired loop
        //    component after a backward link is present) arrives.
        let new_links = &self.strand.links[self.last_beta1_link_idx..];
        if new_links.iter().any(|l| l.from >= l.to) {
            self.has_backward_link = true;
        }
        let has_new_cycle_link = new_links.iter().any(|l| {
            let same_fired_group = self
                .fired_loop_scc
                .get(&l.from)
                .is_some_and(|g| self.fired_loop_scc.get(&l.to) == Some(g));
            l.style == LinkStyle::Opposes
                || l.from >= l.to
                || (self.has_backward_link && !same_fired_group)
        });
        self.last_beta1_link_idx = self.strand.links.len();
        if has_new_cycle_link && (1..=MAX_WATCH_BETA1_NODES).contains(&n) {
            let loops = compute_essential_beta1_cycles(&self.strand);
            for lp in loops {
                if !lp.essential || lp.persistence < self.cfg.beta1_threshold {
                    continue;
                }
                let has_opposes = self.cycle_has_opposes(&lp.vertices);
                let mut key = lp.vertices.clone();
                key.sort_unstable();
                if self.fired_loops.insert((key, has_opposes)) {
                    // Merge all vertices of this fired loop into a single component ID so
                    // intra-component forward chords stay O(1) while cross-component bridges
                    // between distinct fired loops still trigger merged-SCC detection.
                    let target_group = lp
                        .vertices
                        .iter()
                        .filter_map(|v| self.fired_loop_scc.get(v).copied())
                        .min()
                        .unwrap_or_else(|| {
                            let g = self.next_scc_group;
                            self.next_scc_group += 1;
                            g
                        });
                    let old_groups: HashSet<usize> = lp
                        .vertices
                        .iter()
                        .filter_map(|v| self.fired_loop_scc.get(v).copied())
                        .filter(|&g| g != target_group)
                        .collect();
                    if !old_groups.is_empty() {
                        for g in self.fired_loop_scc.values_mut() {
                            if old_groups.contains(g) {
                                *g = target_group;
                            }
                        }
                    }
                    for &vid in &lp.vertices {
                        self.fired_loop_scc.insert(vid, target_group);
                    }
                    let titles: Vec<&str> = lp
                        .vertices
                        .iter()
                        .filter_map(|&id| self.strand.nodes.get(id).map(|n| n.title.as_str()))
                        .collect();
                    alerts.push(InterruptEvent {
                        kind: "beta1_cycle",
                        step_index,
                        payload: json!({
                            "format": "scry-interrupt/1",
                            "action": "halt_and_pivot",
                            "reason": "beta1_cycle",
                            "step_index": step_index,
                            "persistence": ((lp.persistence as f64) * 100.0).round() / 100.0,
                            "loop_label": lp.label,
                            "vertices": lp.vertices,
                            "vertex_titles": titles,
                        }),
                    });
                }
            }
        }

        // 2. Open `Hole` (`Hold` / `sorry` airlock) Check (incremental O(1) amortized).
        if self.cfg.interrupt_on_hold && self.last_hold_checked_idx < n {
            for node in &self.strand.nodes[self.last_hold_checked_idx..] {
                if node.open_hole && self.fired_holds.insert(node.id) {
                    let ops: Vec<&str> = self
                        .strand
                        .tethers
                        .iter()
                        .filter(|t| t.node_id == node.id)
                        .filter_map(|t| {
                            self.strand.outposts.get(t.outpost_id).map(|o| o.name.as_str())
                        })
                        .collect();
                    alerts.push(InterruptEvent {
                        kind: "open_hold",
                        step_index,
                        payload: json!({
                            "format": "scry-interrupt/1",
                            "action": "pause_for_permit",
                            "reason": "open_hold",
                            "step_index": step_index,
                            "node_id": node.id,
                            "title": node.title,
                            "outposts": ops,
                        }),
                    });
                }
            }
            self.last_hold_checked_idx = n;
        }

        alerts.extend(self.take_cap_alert_if_needed());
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
            "status": strand.status,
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
            "detail": n.detail,
            "dead_end": n.dead_end,
            "open_hole": n.open_hole,
            "tethers": tethers,
            "replay": true,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bb_r24_0002_sorry_with_explicit_kind_and_lean_and_or_kinds() {
        let mut w = LiveWatcher::new("sorry-kind", WatchConfig::default());

        // 1. Explicit kind="Auto" + status="sorry" must still set Hole/open_hole and fire open_hold.
        let alerts_auto = w
            .ingest_line(r#"{"id":"s1","kind":"Auto","status":"sorry","title":"auto-sorry"}"#)
            .expect("Auto + sorry must ingest");
        assert!(
            alerts_auto.iter().any(|a| a.kind == "open_hold"),
            "explicit kind=Auto with status=sorry must fire open_hold, got {alerts_auto:?}"
        );
        assert_eq!(w.strand().nodes[0].kind, NodeKind::Hole);
        assert!(w.strand().nodes[0].open_hole);

        // 2. lean-and-or/1 kind="tactic" + status="sorry" must be accepted and fire open_hold.
        let alerts_tactic = w
            .ingest_line(r#"{"id":"s2","kind":"tactic","status":"sorry","tactic":"sorry"}"#)
            .expect("lean-and-or/1 tactic + sorry must ingest");
        assert!(
            alerts_tactic.iter().any(|a| a.kind == "open_hold"),
            "kind=tactic with status=sorry must fire open_hold, got {alerts_tactic:?}"
        );
        assert_eq!(w.strand().nodes[1].kind, NodeKind::Hole);
        assert!(w.strand().nodes[1].open_hole);

        // 3. lean-and-or/1 kind="aesop_rule" + status="ok" must be accepted as Auto (not error).
        let alerts_aesop = w
            .ingest_line(r#"{"id":"s3","kind":"aesop_rule","status":"ok","tactic":"omega"}"#)
            .expect("lean-and-or/1 aesop_rule must ingest");
        assert!(alerts_aesop.is_empty());
        assert_eq!(w.strand().nodes[2].kind, NodeKind::Auto);
        assert!(!w.strand().nodes[2].open_hole);
    }

    #[test]
    fn bb_r24_0002_opposes_cycle_not_suppressed_by_earlier_supports_loop() {
        let mut w = LiveWatcher::new("opposes-after-supports", WatchConfig::default());
        assert!(w
            .ingest_line(r#"{"event":"node","id":"a","title":"A"}"#)
            .unwrap()
            .is_empty());
        assert!(w
            .ingest_line(r#"{"event":"node","id":"b","title":"B"}"#)
            .unwrap()
            .is_empty());

        // First: Supports 2-cycle on {a, b}.
        assert!(w
            .ingest_line(r#"{"event":"link","from":"a","to":"b","style":"supports"}"#)
            .unwrap()
            .is_empty());
        let sup_alerts = w
            .ingest_line(r#"{"event":"link","from":"b","to":"a","style":"supports"}"#)
            .unwrap();
        assert_eq!(
            sup_alerts.iter().filter(|a| a.kind == "beta1_cycle").count(),
            1,
            "initial Supports cycle must fire once"
        );

        // Duplicate Supports chord stays deduplicated.
        let dup_sup = w
            .ingest_line(r#"{"event":"link","from":"b","to":"a","style":"supports"}"#)
            .unwrap();
        assert!(dup_sup.is_empty(), "duplicate Supports cycle must stay deduplicated");

        // Now an Opposes link forms an Opposes deadlock cycle on the SAME vertices {a, b}.
        let opp_alerts = w
            .ingest_line(r#"{"event":"link","from":"b","to":"a","style":"opposes"}"#)
            .unwrap();
        assert_eq!(
            opp_alerts.iter().filter(|a| a.kind == "beta1_cycle").count(),
            1,
            "Opposes cycle on vertices previously in a Supports loop must NOT be suppressed"
        );

        // Duplicate Opposes stays deduplicated.
        let dup_opp = w
            .ingest_line(r#"{"event":"link","from":"a","to":"b","style":"opposes"}"#)
            .unwrap();
        assert!(dup_opp.is_empty(), "duplicate Opposes cycle must stay deduplicated");
    }

    #[test]
    fn bb_r24_0002_out_of_order_links_buffered_and_resolved() {
        let mut w = LiveWatcher::new("out-of-order-links", WatchConfig::default());

        // Links arrive BEFORE both nodes exist!
        assert!(w
            .ingest_line(r#"{"event":"link","from":"n0","to":"n1","style":"opposes"}"#)
            .unwrap()
            .is_empty());
        assert!(w
            .ingest_line(r#"{"event":"link","from":"n1","to":"n0","style":"opposes"}"#)
            .unwrap()
            .is_empty());
        assert_eq!(w.strand().links.len(), 0);

        // First node arrives: links still waiting on n1.
        assert!(w
            .ingest_line(r#"{"event":"node","id":"n0","title":"Alpha"}"#)
            .unwrap()
            .is_empty());
        assert_eq!(w.strand().links.len(), 0);

        // Second node arrives: both buffered links materialize and trip beta1_cycle!
        let alerts = w
            .ingest_line(r#"{"event":"node","id":"n1","title":"Beta"}"#)
            .unwrap();
        assert_eq!(w.strand().links.len(), 2, "buffered links must materialize");
        assert!(
            alerts.iter().any(|a| a.kind == "beta1_cycle"),
            "materialized out-of-order opposes cycle must fire beta1_cycle, got {alerts:?}"
        );
    }

    #[test]
    fn bb_r24_0002_strand_replay_preserves_fields_without_phantom_goal_cycles() {
        let strand = ProofStrand {
            theorem: "acyclic_shared_goal".into(),
            statement: "P -> P".into(),
            source_label: "test".into(),
            status: "proved".into(),
            nodes: vec![
                Node {
                    id: 0,
                    step_num: 1,
                    kind: NodeKind::Root,
                    title: "root".into(),
                    tactic: "theorem".into(),
                    goal_state: "⊢ n = n".into(),
                    detail: "root detail".into(),
                    weight: 2,
                    dead_end: false,
                    open_hole: false,
                    bundle_count: None,
                    side_of: None,
                },
                Node {
                    id: 1,
                    step_num: 2,
                    kind: NodeKind::Subgoal,
                    title: "branch_a".into(),
                    tactic: "left".into(),
                    goal_state: "⊢ x = y".into(),
                    detail: "branch a detail".into(),
                    weight: 2,
                    dead_end: false,
                    open_hole: false,
                    bundle_count: None,
                    side_of: None,
                },
                Node {
                    id: 2,
                    step_num: 3,
                    kind: NodeKind::Subgoal,
                    title: "branch_b".into(),
                    tactic: "right".into(),
                    goal_state: "⊢ x = y".into(),
                    detail: "branch b detail".into(),
                    weight: 2,
                    dead_end: false,
                    open_hole: false,
                    bundle_count: None,
                    side_of: None,
                },
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
            notice: None,
            demo: false,
        };

        let mut w = LiveWatcher::new("replay", WatchConfig::default());
        let mut alerts = Vec::new();
        for line in strand_to_ndjson_events(&strand) {
            alerts.extend(w.ingest_line(&line).expect("replay line must ingest"));
        }

        assert!(
            alerts.is_empty(),
            "replaying acyclic strand with shared goal_state must not fire phantom cycles, got {alerts:?}"
        );
        assert!(
            w.strand().links.is_empty(),
            "replaying acyclic strand must not fabricate phantom backward Supports links, got {:?}",
            w.strand().links
        );
        assert_eq!(w.strand().status, "proved");
        assert_eq!(w.strand().nodes[0].detail, "root detail");
        assert_eq!(w.strand().nodes[1].detail, "branch a detail");
        assert_eq!(w.strand().nodes[2].detail, "branch b detail");
        assert_eq!(w.strand().nodes[1].goal_state, "⊢ x = y");
        assert_eq!(w.strand().nodes[2].goal_state, "⊢ x = y");
    }
}
