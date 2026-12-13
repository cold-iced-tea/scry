//! Deliverable #4: Agent Flight Recorder (`query_frontier` Revisit Orbital Rings + `R_core` Compare).
//!
//! Models `query_frontier` revisit orbital rings (loop/streak detection, bounded by
//! `MAX_ORBITAL_RINGS` per Threat 6) and side-by-side comparison between a verified
//! `R_core` baseline trace and a failing trace.

use crate::persistence::compute_essential_beta1_cycles;
use crate::scene::{diff_proofs, LinkStyle, ProofDiff, ProofStrand};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};

/// Hard cap on rendered flight-recorder revisit orbital rings (Threat 6).
pub const MAX_ORBITAL_RINGS: usize = 32;
/// Hard cap on distinct symbols tracked in `compute_revisit_orbital_rings` (prevents unbounded
/// memory growth from high-cardinality `symbol_id` streams).
pub const MAX_TRACKED_SYMBOLS: usize = 4096;
/// Bounded heavy-hitter overflow table for detecting alternating/periodic loops when `accs` is full.
const MAX_OVERFLOW_CANDIDATES: usize = 64;

/// A single agent query event on the `query_frontier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryFrontierEvent {
    pub step: usize,
    pub symbol_id: String,
    pub action: String,
    pub status: String,
}

/// Orbital ring representing repeated revisits / streak loops on a symbol.
#[derive(Debug, Clone, PartialEq)]
pub struct RevisitOrbitalRing {
    pub symbol_id: String,
    pub revisit_count: usize,
    pub max_streak: usize,
    pub first_step: usize,
    pub last_step: usize,
    pub radius: f32,
    pub loop_alert: bool,
}

/// Bounded flight-recorder summary of `query_frontier` revisits.
#[derive(Debug, Clone, PartialEq)]
pub struct FlightRecorderReport {
    pub rings: Vec<RevisitOrbitalRing>,
    pub total_events: usize,
    pub total_revisits: usize,
    pub capped: bool,
    pub cap_limit: usize,
}

/// Compute bounded `query_frontier` revisit orbital rings (loop/streak detection).
pub fn compute_revisit_orbital_rings(
    events: &[QueryFrontierEvent],
    cap: usize,
) -> FlightRecorderReport {
    let cap_limit = cap.min(MAX_ORBITAL_RINGS);

    struct Acc {
        count: usize,
        cur_streak: usize,
        max_streak: usize,
        first_step: usize,
        last_step: usize,
    }

    // Sort events deterministically by `(step, original_index)` so out-of-order
    // streams still detect consecutive streaks accurately.
    let mut ordered: Vec<(usize, &QueryFrontierEvent)> = events.iter().enumerate().collect();
    ordered.sort_by(|(idx_a, a), (idx_b, b)| {
        a.step
            .cmp(&b.step)
            .then_with(|| idx_a.cmp(idx_b))
    });

    let mut accs: BTreeMap<String, Acc> = BTreeMap::new();
    let mut single_visit_queue: VecDeque<String> = VecDeque::new();
    let mut overflow_accs: BTreeMap<String, Acc> = BTreeMap::new();
    let mut evicted_revisits: usize = 0;
    let mut min_tracked: Option<(usize, usize)> = None;
    let mut prev_sym: Option<&str> = None;
    let mut symbols_capped = false;

    for (_, ev) in ordered {
        let sym = ev.symbol_id.as_str();
        let is_consecutive = prev_sym == Some(sym);
        // Reset active streak on previous symbol if it switched, without clearing
        // overflow heavy-hitter candidates (so alternating A, B, A, B loops are detected).
        if !is_consecutive {
            if let Some(prev) = prev_sym {
                if let Some(a) = accs.get_mut(prev) {
                    a.cur_streak = 0;
                } else if let Some(a) = overflow_accs.get_mut(prev) {
                    a.cur_streak = 0;
                }
            }
        }

        if let Some(entry) = accs.get_mut(sym) {
            entry.count += 1;
            entry.cur_streak = if is_consecutive {
                entry.cur_streak + 1
            } else {
                1
            };
            if entry.cur_streak > entry.max_streak {
                entry.max_streak = entry.cur_streak;
            }
            entry.first_step = entry.first_step.min(ev.step);
            entry.last_step = entry.last_step.max(ev.step);
            prev_sym = Some(sym);
            continue;
        }

        if accs.len() >= MAX_TRACKED_SYMBOLS {
            // First try O(1)-amortized eviction of a cold 1-visit symbol so hot loops
            // arriving after 4,096 one-off symbols are never silently dropped.
            // Re-queue `prev_sym` instead of permanently discarding it.
            let mut evicted_cold = false;
            let q_len = single_visit_queue.len();
            for _ in 0..q_len {
                let Some(candidate) = single_visit_queue.pop_front() else {
                    break;
                };
                if Some(candidate.as_str()) == prev_sym {
                    single_visit_queue.push_back(candidate);
                    continue;
                }
                if accs.get(&candidate).is_some_and(|a| a.count == 1) {
                    accs.remove(&candidate);
                    evicted_cold = true;
                    break;
                }
            }

            if !evicted_cold {
                // Only mark symbols_capped when capacity actually overflows without lossless
                // cold 1-visit eviction.
                symbols_capped = true;
                // All tracked symbols already have count >= 2. Track bounded overflow heavy-hitters
                // (preserving alternating/periodic loops) and promote whenever a candidate strictly
                // beats the weakest tracked symbol by `(count, max_streak)`.
                let candidate_rank = if let Some(ov) = overflow_accs.get_mut(sym) {
                    ov.count += 1;
                    ov.cur_streak = if is_consecutive {
                        ov.cur_streak + 1
                    } else {
                        1
                    };
                    if ov.cur_streak > ov.max_streak {
                        ov.max_streak = ov.cur_streak;
                    }
                    ov.first_step = ov.first_step.min(ev.step);
                    ov.last_step = ov.last_step.max(ev.step);
                    (ov.count, ov.max_streak)
                } else {
                    if overflow_accs.len() >= MAX_OVERFLOW_CANDIDATES {
                        if let Some(weak_ov_key) = overflow_accs
                            .iter()
                            .min_by(|(ka, a), (kb, b)| {
                                (a.count, a.max_streak, a.last_step)
                                    .cmp(&(b.count, b.max_streak, b.last_step))
                                    .then_with(|| ka.cmp(kb))
                            })
                            .map(|(k, _)| k.clone())
                        {
                            if let Some(evicted_ov) = overflow_accs.remove(&weak_ov_key) {
                                evicted_revisits += evicted_ov.count.saturating_sub(1);
                            }
                        }
                    }
                    overflow_accs.insert(
                        ev.symbol_id.clone(),
                        Acc {
                            count: 1,
                            cur_streak: 1,
                            max_streak: 1,
                            first_step: ev.step,
                            last_step: ev.step,
                        },
                    );
                    (1, 1)
                };

                let may_promote = min_tracked.is_none_or(|min_r| candidate_rank > min_r);
                if may_promote {
                    let weakest = accs
                        .iter()
                        .min_by(|(ka, a), (kb, b)| {
                            (a.count, a.max_streak)
                                .cmp(&(b.count, b.max_streak))
                                .then_with(|| ka.cmp(kb))
                        })
                        .map(|(k, a)| (k.clone(), (a.count, a.max_streak)));
                    if let Some((weak_key, weak_rank)) = weakest {
                        if candidate_rank > weak_rank {
                            if let Some(promoted) = overflow_accs.remove(sym) {
                                if let Some(evicted) = accs.remove(&weak_key) {
                                    evicted_revisits += evicted.count.saturating_sub(1);
                                }
                                accs.insert(ev.symbol_id.clone(), promoted);
                                min_tracked = None;
                            }
                        } else {
                            min_tracked = Some(weak_rank);
                        }
                    }
                }
                prev_sym = Some(sym);
                continue;
            }
        }

        accs.insert(
            ev.symbol_id.clone(),
            Acc {
                count: 1,
                cur_streak: 1,
                max_streak: 1,
                first_step: ev.step,
                last_step: ev.step,
            },
        );
        single_visit_queue.push_back(ev.symbol_id.clone());
        min_tracked = None;
        prev_sym = Some(sym);
    }

    let mut all_rings: Vec<RevisitOrbitalRing> = accs
        .into_iter()
        .filter(|(_, a)| a.count >= 2)
        .map(|(symbol_id, a)| {
            let loop_alert = a.max_streak >= 2 || a.count >= 3;
            let radius = 18.0 + (a.count as f32).ln().max(0.0) * 14.0 + (a.max_streak as f32) * 3.0;
            RevisitOrbitalRing {
                symbol_id,
                revisit_count: a.count,
                max_streak: a.max_streak,
                first_step: a.first_step,
                last_step: a.last_step,
                radius,
                loop_alert,
            }
        })
        .collect();

    // Deterministic ranking: highest revisit_count, then max_streak, then symbol_id.
    all_rings.sort_by(|a, b| {
        b.revisit_count
            .cmp(&a.revisit_count)
            .then_with(|| b.max_streak.cmp(&a.max_streak))
            .then_with(|| a.symbol_id.cmp(&b.symbol_id))
    });

    let overflow_revisits: usize = overflow_accs
        .values()
        .map(|a| a.count.saturating_sub(1))
        .sum();
    let total_revisits: usize = all_rings.iter().map(|r| r.revisit_count - 1).sum::<usize>()
        + evicted_revisits
        + overflow_revisits;
    let capped = all_rings.len() > cap_limit || symbols_capped;
    all_rings.truncate(cap_limit);

    FlightRecorderReport {
        rings: all_rings,
        total_events: events.len(),
        total_revisits,
        capped,
        cap_limit,
    }
}

fn sanitize_orbital_radius(r: f32) -> f64 {
    let rf = r as f64;
    if !rf.is_finite() || rf < 0.0 {
        return 0.0;
    }
    let scaled = rf * 100.0;
    if scaled.is_finite() {
        let rounded = scaled.round() / 100.0;
        if rounded.is_finite() {
            return rounded;
        }
    }
    rf
}

impl FlightRecorderReport {
    pub fn to_json(&self) -> Value {
        let rings: Vec<Value> = self
            .rings
            .iter()
            .map(|r| {
                json!({
                    "symbol_id": r.symbol_id,
                    "revisit_count": r.revisit_count,
                    "max_streak": r.max_streak,
                    "first_step": r.first_step,
                    "last_step": r.last_step,
                    "radius": sanitize_orbital_radius(r.radius),
                    "loop_alert": r.loop_alert,
                })
            })
            .collect();
        json!({
            "total_events": self.total_events,
            "total_revisits": self.total_revisits,
            "rendered_rings": self.rings.len(),
            "capped": self.capped,
            "cap_limit": self.cap_limit,
            "rings": rings,
        })
    }
}

/// Side-by-side comparison between a verified `R_core` baseline trace and a failing trace.
#[derive(Debug, Clone)]
pub struct RCoreComparison {
    pub baseline_title: String,
    pub failing_title: String,
    pub baseline_status: String,
    pub failing_status: String,
    pub status_changed: bool,
    pub baseline_steps: usize,
    pub failing_steps: usize,
    pub shared_prefix_len: usize,
    pub first_divergence: Option<usize>,
    pub extra_dead_ends: isize,
    pub open_holds_delta: isize,
    pub link_delta: isize,
    pub opposes_link_delta: isize,
    pub beta1_cycle_delta: isize,
    pub failing_beta1_cycles: usize,
    pub outpost_delta: isize,
    pub tether_delta: isize,
    pub structural_divergences: Vec<String>,
    pub baseline_only_titles: Vec<String>,
    pub failing_only_titles: Vec<String>,
    pub diff: ProofDiff,
}

/// Compare a verified `R_core` baseline trace against a failing trace.
pub fn compare_rcore_traces(baseline: &ProofStrand, failing: &ProofStrand) -> RCoreComparison {
    let diff = diff_proofs(baseline, failing);
    let min_len = baseline.nodes.len().min(failing.nodes.len());

    let base_id_to_step: BTreeMap<usize, usize> = baseline
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id, i))
        .collect();
    let fail_id_to_step: BTreeMap<usize, usize> = failing
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id, i))
        .collect();

    let norm_ref = |map: &BTreeMap<usize, usize>, id: usize| -> (bool, usize) {
        match map.get(&id) {
            Some(&step) => (true, step),
            None => (false, id),
        }
    };

    let mut side_of_diverged = false;
    let shared_prefix_len = (0..min_len)
        .take_while(|&i| {
            let a = &baseline.nodes[i];
            let b = &failing.nodes[i];
            let a_side = a.side_of.map(|id| norm_ref(&base_id_to_step, id));
            let b_side = b.side_of.map(|id| norm_ref(&fail_id_to_step, id));
            let same_core = a.tactic == b.tactic
                && a.dead_end == b.dead_end
                && a.open_hole == b.open_hole
                && a.kind == b.kind
                && a.title == b.title
                && a.detail == b.detail
                && a.goal_state == b.goal_state;
            if same_core && a_side != b_side {
                side_of_diverged = true;
            }
            same_core && a_side == b_side
        })
        .count();

    let node_divergence = if shared_prefix_len < baseline.nodes.len()
        || shared_prefix_len < failing.nodes.len()
    {
        Some(shared_prefix_len)
    } else {
        None
    };

    // Compare links (multisets of normalized `(from, to, is_opposes)`).
    type NormLinkKey = ((bool, usize), (bool, usize), bool);
    let mut base_links: BTreeMap<NormLinkKey, usize> = BTreeMap::new();
    for l in &baseline.links {
        let key = (
            norm_ref(&base_id_to_step, l.from),
            norm_ref(&base_id_to_step, l.to),
            l.style == LinkStyle::Opposes,
        );
        *base_links.entry(key).or_insert(0) += 1;
    }
    let mut fail_links: BTreeMap<NormLinkKey, usize> = BTreeMap::new();
    for l in &failing.links {
        let key = (
            norm_ref(&fail_id_to_step, l.from),
            norm_ref(&fail_id_to_step, l.to),
            l.style == LinkStyle::Opposes,
        );
        *fail_links.entry(key).or_insert(0) += 1;
    }
    let links_changed = base_links != fail_links;
    let mut earliest_link_div: Option<usize> = None;
    if links_changed {
        for (key, b_cnt) in &base_links {
            if fail_links.get(key).copied().unwrap_or(0) != *b_cnt {
                let s = match (key.0, key.1) {
                    ((true, u), (true, v)) => u.max(v).min(min_len),
                    ((true, u), _) | (_, (true, u)) => u.min(min_len),
                    _ => min_len,
                };
                earliest_link_div = Some(earliest_link_div.map_or(s, |cur| cur.min(s)));
            }
        }
        for (key, f_cnt) in &fail_links {
            if base_links.get(key).copied().unwrap_or(0) != *f_cnt {
                let s = match (key.0, key.1) {
                    ((true, u), (true, v)) => u.max(v).min(min_len),
                    ((true, u), _) | (_, (true, u)) => u.min(min_len),
                    _ => min_len,
                };
                earliest_link_div = Some(earliest_link_div.map_or(s, |cur| cur.min(s)));
            }
        }
    }

    // Compare outposts (normalized multiset of `(id, name, library, shared_theorems)`).
    type OutpostKey<'a> = (usize, &'a str, &'a str, &'a [String]);
    let mut base_outposts: BTreeMap<OutpostKey<'_>, usize> = BTreeMap::new();
    for o in &baseline.outposts {
        *base_outposts
            .entry((o.id, o.name.as_str(), o.library.as_str(), o.shared_theorems.as_slice()))
            .or_insert(0) += 1;
    }
    let mut fail_outposts: BTreeMap<OutpostKey<'_>, usize> = BTreeMap::new();
    for o in &failing.outposts {
        *fail_outposts
            .entry((o.id, o.name.as_str(), o.library.as_str(), o.shared_theorems.as_slice()))
            .or_insert(0) += 1;
    }
    let outposts_changed = base_outposts != fail_outposts;

    // Compare tethers (normalized multiset of `(node_step, outpost_id, dead_end)`).
    type TetherKey = ((bool, usize), usize, bool);
    let mut base_tethers: BTreeMap<TetherKey, usize> = BTreeMap::new();
    for t in &baseline.tethers {
        let key = (norm_ref(&base_id_to_step, t.node_id), t.outpost_id, t.dead_end);
        *base_tethers.entry(key).or_insert(0) += 1;
    }
    let mut fail_tethers: BTreeMap<TetherKey, usize> = BTreeMap::new();
    for t in &failing.tethers {
        let key = (norm_ref(&fail_id_to_step, t.node_id), t.outpost_id, t.dead_end);
        *fail_tethers.entry(key).or_insert(0) += 1;
    }
    let tethers_changed = base_tethers != fail_tethers;
    let mut earliest_tether_div: Option<usize> = None;
    if tethers_changed {
        for (key, b_cnt) in &base_tethers {
            if fail_tethers.get(key).copied().unwrap_or(0) != *b_cnt {
                let s = if key.0.0 { key.0.1.min(min_len) } else { min_len };
                earliest_tether_div = Some(earliest_tether_div.map_or(s, |cur| cur.min(s)));
            }
        }
        for (key, f_cnt) in &fail_tethers {
            if base_tethers.get(key).copied().unwrap_or(0) != *f_cnt {
                let s = if key.0.0 { key.0.1.min(min_len) } else { min_len };
                earliest_tether_div = Some(earliest_tether_div.map_or(s, |cur| cur.min(s)));
            }
        }
    }

    // Compare trace status and essential beta1 cycles (including Opposes paradox cycles).
    let status_changed = baseline.status != failing.status;
    let base_beta1_cycles = compute_essential_beta1_cycles(baseline).len();
    let failing_beta1_cycles = compute_essential_beta1_cycles(failing).len();
    let beta1_cycle_delta = failing_beta1_cycles as isize - base_beta1_cycles as isize;

    let mut structural_divergences = Vec::new();
    if side_of_diverged {
        structural_divergences.push("side_of".to_string());
    }
    if status_changed {
        structural_divergences.push("status".to_string());
    }
    if links_changed {
        structural_divergences.push("links".to_string());
    }
    if beta1_cycle_delta != 0 {
        structural_divergences.push("beta1_cycles".to_string());
    }
    if outposts_changed {
        structural_divergences.push("outposts".to_string());
    }
    if tethers_changed {
        structural_divergences.push("tethers".to_string());
    }

    let mut first_divergence = node_divergence;
    for candidate in [earliest_link_div, earliest_tether_div].into_iter().flatten() {
        first_divergence = Some(first_divergence.map_or(candidate, |cur| cur.min(candidate)));
    }
    if first_divergence.is_none() && !structural_divergences.is_empty() {
        first_divergence = Some(min_len);
    }

    let mut base_titles: BTreeMap<&str, usize> = BTreeMap::new();
    for n in &baseline.nodes {
        *base_titles.entry(n.title.as_str()).or_insert(0) += 1;
    }
    let mut fail_titles: BTreeMap<&str, usize> = BTreeMap::new();
    for n in &failing.nodes {
        *fail_titles.entry(n.title.as_str()).or_insert(0) += 1;
    }

    let mut baseline_only_titles = Vec::new();
    for (&title, &b_cnt) in &base_titles {
        let f_cnt = fail_titles.get(title).copied().unwrap_or(0);
        for _ in 0..b_cnt.saturating_sub(f_cnt) {
            baseline_only_titles.push(title.to_string());
        }
    }
    let mut failing_only_titles = Vec::new();
    for (&title, &f_cnt) in &fail_titles {
        let b_cnt = base_titles.get(title).copied().unwrap_or(0);
        for _ in 0..f_cnt.saturating_sub(b_cnt) {
            failing_only_titles.push(title.to_string());
        }
    }

    let base_dead = baseline.nodes.iter().filter(|n| n.dead_end).count() as isize;
    let fail_dead = failing.nodes.iter().filter(|n| n.dead_end).count() as isize;
    let base_holds = baseline.nodes.iter().filter(|n| n.open_hole).count() as isize;
    let fail_holds = failing.nodes.iter().filter(|n| n.open_hole).count() as isize;
    let base_opposes = baseline
        .links
        .iter()
        .filter(|l| l.style == LinkStyle::Opposes)
        .count() as isize;
    let fail_opposes = failing
        .links
        .iter()
        .filter(|l| l.style == LinkStyle::Opposes)
        .count() as isize;

    RCoreComparison {
        baseline_title: baseline.theorem.clone(),
        failing_title: failing.theorem.clone(),
        baseline_status: baseline.status.clone(),
        failing_status: failing.status.clone(),
        status_changed,
        baseline_steps: baseline.nodes.len(),
        failing_steps: failing.nodes.len(),
        shared_prefix_len,
        first_divergence,
        extra_dead_ends: fail_dead - base_dead,
        open_holds_delta: fail_holds - base_holds,
        link_delta: failing.links.len() as isize - baseline.links.len() as isize,
        opposes_link_delta: fail_opposes - base_opposes,
        beta1_cycle_delta,
        failing_beta1_cycles,
        outpost_delta: failing.outposts.len() as isize - baseline.outposts.len() as isize,
        tether_delta: failing.tethers.len() as isize - baseline.tethers.len() as isize,
        structural_divergences,
        baseline_only_titles,
        failing_only_titles,
        diff,
    }
}

impl RCoreComparison {
    pub fn to_json(&self) -> Value {
        json!({
            "baseline_title": self.baseline_title,
            "failing_title": self.failing_title,
            "baseline_status": self.baseline_status,
            "failing_status": self.failing_status,
            "status_changed": self.status_changed,
            "baseline_steps": self.baseline_steps,
            "failing_steps": self.failing_steps,
            "shared_prefix_len": self.shared_prefix_len,
            "first_divergence": self.first_divergence,
            "extra_dead_ends": self.extra_dead_ends,
            "open_holds_delta": self.open_holds_delta,
            "link_delta": self.link_delta,
            "opposes_link_delta": self.opposes_link_delta,
            "beta1_cycle_delta": self.beta1_cycle_delta,
            "failing_beta1_cycles": self.failing_beta1_cycles,
            "outpost_delta": self.outpost_delta,
            "tether_delta": self.tether_delta,
            "structural_divergences": self.structural_divergences,
            "baseline_only_titles": self.baseline_only_titles,
            "failing_only_titles": self.failing_only_titles,
        })
    }
}
