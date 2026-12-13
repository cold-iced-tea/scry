//! Deliverable #4: Agent Flight Recorder (`query_frontier` Revisit Orbital Rings + `R_core` Compare).
//!
//! Models `query_frontier` revisit orbital rings (loop/streak detection, bounded by
//! `MAX_ORBITAL_RINGS` per Threat 6) and side-by-side comparison between a verified
//! `R_core` baseline trace and a failing trace.

use crate::scene::{diff_proofs, ProofDiff, ProofStrand};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Hard cap on rendered flight-recorder revisit orbital rings (Threat 6).
pub const MAX_ORBITAL_RINGS: usize = 32;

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

    let mut accs: BTreeMap<String, Acc> = BTreeMap::new();
    let mut prev_sym: Option<&str> = None;

    for ev in events {
        let is_consecutive = prev_sym == Some(ev.symbol_id.as_str());
        // Reset streak on previous symbol if it switched
        if !is_consecutive {
            if let Some(prev) = prev_sym {
                if let Some(a) = accs.get_mut(prev) {
                    a.cur_streak = 0;
                }
            }
        }
        let entry = accs.entry(ev.symbol_id.clone()).or_insert(Acc {
            count: 0,
            cur_streak: 0,
            max_streak: 0,
            first_step: ev.step,
            last_step: ev.step,
        });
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
        prev_sym = Some(ev.symbol_id.as_str());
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

    // Deterministic ranking: highest max_streak, then revisit_count, then symbol_id.
    all_rings.sort_by(|a, b| {
        b.max_streak
            .cmp(&a.max_streak)
            .then_with(|| b.revisit_count.cmp(&a.revisit_count))
            .then_with(|| a.symbol_id.cmp(&b.symbol_id))
    });

    let total_revisits: usize = all_rings.iter().map(|r| r.revisit_count - 1).sum();
    let capped = all_rings.len() > cap_limit;
    all_rings.truncate(cap_limit);

    FlightRecorderReport {
        rings: all_rings,
        total_events: events.len(),
        total_revisits,
        capped,
        cap_limit,
    }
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
                    "radius": ((r.radius as f64) * 100.0).round() / 100.0,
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
    pub baseline_steps: usize,
    pub failing_steps: usize,
    pub shared_prefix_len: usize,
    pub first_divergence: Option<usize>,
    pub extra_dead_ends: isize,
    pub open_holds_delta: isize,
    pub baseline_only_titles: Vec<String>,
    pub failing_only_titles: Vec<String>,
    pub diff: ProofDiff,
}

/// Compare a verified `R_core` baseline trace against a failing trace.
pub fn compare_rcore_traces(baseline: &ProofStrand, failing: &ProofStrand) -> RCoreComparison {
    let diff = diff_proofs(failing, baseline);
    let first_divergence = diff.first_divergence.as_ref().map(|(a, _, _)| *a);
    let shared_prefix_len =
        first_divergence.unwrap_or_else(|| baseline.nodes.len().min(failing.nodes.len()));

    let base_titles: BTreeSet<&str> = baseline.nodes.iter().map(|n| n.title.as_str()).collect();
    let fail_titles: BTreeSet<&str> = failing.nodes.iter().map(|n| n.title.as_str()).collect();

    let baseline_only_titles: Vec<String> = base_titles
        .difference(&fail_titles)
        .map(|s| (*s).to_string())
        .collect();
    let failing_only_titles: Vec<String> = fail_titles
        .difference(&base_titles)
        .map(|s| (*s).to_string())
        .collect();

    let base_dead = baseline.nodes.iter().filter(|n| n.dead_end).count() as isize;
    let fail_dead = failing.nodes.iter().filter(|n| n.dead_end).count() as isize;
    let base_holds = baseline.nodes.iter().filter(|n| n.open_hole).count() as isize;
    let fail_holds = failing.nodes.iter().filter(|n| n.open_hole).count() as isize;

    RCoreComparison {
        baseline_title: baseline.theorem.clone(),
        failing_title: failing.theorem.clone(),
        baseline_steps: baseline.nodes.len(),
        failing_steps: failing.nodes.len(),
        shared_prefix_len,
        first_divergence,
        extra_dead_ends: fail_dead - base_dead,
        open_holds_delta: fail_holds - base_holds,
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
            "baseline_steps": self.baseline_steps,
            "failing_steps": self.failing_steps,
            "shared_prefix_len": self.shared_prefix_len,
            "first_divergence": self.first_divergence,
            "extra_dead_ends": self.extra_dead_ends,
            "open_holds_delta": self.open_holds_delta,
            "baseline_only_titles": self.baseline_only_titles,
            "failing_only_titles": self.failing_only_titles,
        })
    }
}
