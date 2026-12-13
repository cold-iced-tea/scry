//! Deliverable #5: 8 px Horizon Rail Runtime Telemetry + SBFL Suspiciousness Mapping.
//!
//! Provides spectrum-based fault localization (SBFL: Ochiai and Tarantula)
//! suspiciousness score mapping onto repo/trace nodes and builds a compact
//! 8 px horizon rail telemetry strip.

use crate::scene::Ink;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

/// Canonical compact horizon rail height in logical pixels.
pub const HORIZON_RAIL_HEIGHT_PX: f32 = 8.0;

/// Spectrum-Based Fault Localization metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbflMetric {
    Ochiai,
    Tarantula,
}

impl SbflMetric {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ochiai => "ochiai",
            Self::Tarantula => "tarantula",
        }
    }
}

/// Execution spectrum counts for a single repo module or trace node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSpectrum {
    pub node_id: String,
    /// Failed runs/tests covering this node.
    pub ef: u32,
    /// Passed runs/tests covering this node.
    pub ep: u32,
    /// Failed runs/tests NOT covering this node.
    pub nf: u32,
    /// Passed runs/tests NOT covering this node.
    pub np: u32,
}

/// Computed SBFL suspiciousness score for a node.
#[derive(Debug, Clone, PartialEq)]
pub struct SbflScore {
    pub node_id: String,
    pub ochiai: f64,
    pub tarantula: f64,
    pub suspiciousness: f64,
    pub rank: usize,
}

fn canonical_zero_f64(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

fn canonical_zero_f32(v: f32) -> f32 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

fn sanitize_unit_score(v: f64) -> f64 {
    if v.is_finite() {
        canonical_zero_f64(v.clamp(0.0, 1.0))
    } else {
        0.0
    }
}

fn sanitize_latency_ms(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 {
        v
    } else {
        0.0
    }
}

fn round_finite_dp(v: f64, scale: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    let scaled = v * scale;
    let out = if scaled.is_finite() {
        let rounded = scaled.round() / scale;
        if rounded.is_finite() {
            rounded
        } else {
            v
        }
    } else {
        v
    };
    if v > 0.0 && out == 0.0 {
        v
    } else {
        canonical_zero_f64(out)
    }
}

fn sanitize_height_px(h: f32) -> f32 {
    if h.is_finite() && h >= 0.0 {
        canonical_zero_f32(h)
    } else {
        HORIZON_RAIL_HEIGHT_PX
    }
}

fn ochiai_score_u64(ef: u64, ep: u64, nf: u64) -> f64 {
    let ef_f = ef as f64;
    let total_f = ef_f + (nf as f64);
    let covered = ef_f + (ep as f64);
    let denom = (total_f * covered).sqrt();
    if !denom.is_finite() || denom <= 0.0 {
        0.0
    } else {
        sanitize_unit_score(ef_f / denom)
    }
}

fn tarantula_score_u64(ef: u64, ep: u64, nf: u64, np: u64) -> f64 {
    let ef_f = ef as f64;
    let ep_f = ep as f64;
    let total_f = ef_f + (nf as f64);
    let total_p = ep_f + (np as f64);
    let fail_ratio = if total_f > 0.0 { ef_f / total_f } else { 0.0 };
    let pass_ratio = if total_p > 0.0 { ep_f / total_p } else { 0.0 };
    let denom = fail_ratio + pass_ratio;
    if !denom.is_finite() || denom <= 0.0 {
        0.0
    } else {
        sanitize_unit_score(fail_ratio / denom)
    }
}

/// Ochiai suspiciousness: `ef / sqrt((ef + nf) * (ef + ep))`.
pub fn ochiai_score(ef: u32, ep: u32, nf: u32) -> f64 {
    ochiai_score_u64(u64::from(ef), u64::from(ep), u64::from(nf))
}

/// Tarantula suspiciousness: `(ef / (ef + nf)) / ((ef / (ef + nf)) + (ep / (ep + np)))`.
pub fn tarantula_score(ef: u32, ep: u32, nf: u32, np: u32) -> f64 {
    tarantula_score_u64(u64::from(ef), u64::from(ep), u64::from(nf), u64::from(np))
}

/// Rank repo/trace nodes by SBFL suspiciousness (descending, tie-broken by `node_id`).
/// Duplicate `node_id` entries are aggregated deterministically before scoring so each
/// `node_id` appears at most once with a single canonical rank.
pub fn compute_sbfl_scores(spectra: &[NodeSpectrum], metric: SbflMetric) -> Vec<SbflScore> {
    let mut merged: BTreeMap<&str, (u64, u64, u64, u64)> = BTreeMap::new();
    for s in spectra {
        let entry = merged.entry(s.node_id.as_str()).or_insert((0, 0, 0, 0));
        entry.0 = entry.0.saturating_add(u64::from(s.ef));
        entry.1 = entry.1.saturating_add(u64::from(s.ep));
        entry.2 = entry.2.saturating_add(u64::from(s.nf));
        entry.3 = entry.3.saturating_add(u64::from(s.np));
    }

    let mut scores: Vec<SbflScore> = merged
        .into_iter()
        .map(|(node_id, (ef, ep, nf, np))| {
            let ochiai = ochiai_score_u64(ef, ep, nf);
            let tarantula = tarantula_score_u64(ef, ep, nf, np);
            let suspiciousness = match metric {
                SbflMetric::Ochiai => ochiai,
                SbflMetric::Tarantula => tarantula,
            };
            SbflScore {
                node_id: node_id.to_string(),
                ochiai,
                tarantula,
                suspiciousness,
                rank: 0,
            }
        })
        .collect();

    scores.sort_by(|a, b| {
        b.suspiciousness
            .total_cmp(&a.suspiciousness)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    for (i, s) in scores.iter_mut().enumerate() {
        s.rank = i + 1;
    }
    scores
}

/// One cell in the compact 8 px horizon rail telemetry strip.
#[derive(Debug, Clone, PartialEq)]
pub struct HorizonRailCell {
    pub slot: usize,
    pub node_id: String,
    pub suspiciousness: f64,
    pub latency_ms: f64,
    pub height_px: f32,
    pub ink: Ink,
}

/// Compact 8 px horizon rail runtime telemetry strip.
#[derive(Debug, Clone, PartialEq)]
pub struct HorizonTelemetryStrip {
    pub height_px: f32,
    pub cells: Vec<HorizonRailCell>,
    pub max_suspiciousness: f64,
}

fn suspiciousness_ink(score: f64) -> Ink {
    if score >= 0.75 {
        Ink::Rubric
    } else if score >= 0.45 {
        Ink::ApricotBright
    } else if score >= 0.20 {
        Ink::Violet
    } else {
        Ink::Dim
    }
}

/// Build an 8 px horizon rail telemetry strip from SBFL scores and optional node latencies.
///
/// Sorts input scores deterministically (sanitized suspiciousness DESC, then `node_id` ASC)
/// before truncating to `max_cells.min(128)`, and computes `max_suspiciousness` over ALL
/// input scores so truncation or `max_cells == 0` never masks peak fault suspiciousness.
pub fn build_horizon_telemetry_strip(
    scores: &[SbflScore],
    latencies_ms: &HashMap<String, f64>,
    max_cells: usize,
) -> HorizonTelemetryStrip {
    let mut ordered: Vec<(&SbflScore, f64)> = scores
        .iter()
        .map(|s| (s, sanitize_unit_score(s.suspiciousness)))
        .collect();
    ordered.sort_by(|(a, sa), (b, sb)| {
        sb.total_cmp(sa).then_with(|| a.node_id.cmp(&b.node_id))
    });

    let max_suspiciousness = ordered
        .iter()
        .map(|(_, susp)| *susp)
        .fold(0.0_f64, f64::max);

    let limit = max_cells.min(128);
    let cells: Vec<HorizonRailCell> = ordered
        .into_iter()
        .take(limit)
        .enumerate()
        .map(|(slot, (s, susp))| {
            let lat = latencies_ms
                .get(&s.node_id)
                .copied()
                .map(sanitize_latency_ms)
                .unwrap_or(0.0);
            HorizonRailCell {
                slot,
                node_id: s.node_id.clone(),
                suspiciousness: susp,
                latency_ms: lat,
                height_px: HORIZON_RAIL_HEIGHT_PX,
                ink: suspiciousness_ink(susp),
            }
        })
        .collect();

    HorizonTelemetryStrip {
        height_px: HORIZON_RAIL_HEIGHT_PX,
        cells,
        max_suspiciousness: canonical_zero_f64(max_suspiciousness),
    }
}

impl HorizonTelemetryStrip {
    pub fn to_json(&self) -> Value {
        let cells: Vec<Value> = self
            .cells
            .iter()
            .map(|c| {
                let susp = sanitize_unit_score(c.suspiciousness);
                let lat = sanitize_latency_ms(c.latency_ms);
                json!({
                    "slot": c.slot,
                    "node_id": c.node_id,
                    "suspiciousness": round_finite_dp(susp, 1_000_000.0),
                    "latency_ms": round_finite_dp(lat, 100.0),
                    "height_px": sanitize_height_px(c.height_px),
                })
            })
            .collect();
        let max_susp = sanitize_unit_score(self.max_suspiciousness);
        json!({
            "height_px": sanitize_height_px(self.height_px),
            "max_suspiciousness": round_finite_dp(max_susp, 1_000_000.0),
            "cells": cells,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bb_r23_0010_unsorted_scores_and_max_cells_zero_preserve_max_suspiciousness() {
        let mut scores: Vec<SbflScore> = (0..128)
            .map(|i| SbflScore {
                node_id: format!("cold_{i:03}"),
                ochiai: 0.0,
                tarantula: 0.0,
                suspiciousness: 0.0,
                rank: i + 1,
            })
            .collect();
        scores.push(SbflScore {
            node_id: "hot_fault".into(),
            ochiai: 1.0,
            tarantula: 1.0,
            suspiciousness: 1.0,
            rank: 129,
        });

        let latencies = HashMap::new();
        let strip = build_horizon_telemetry_strip(&scores, &latencies, 16);
        assert_eq!(strip.cells.len(), 16);
        assert_eq!(strip.cells[0].node_id, "hot_fault");
        assert_eq!(strip.cells[0].suspiciousness, 1.0);
        assert_eq!(strip.max_suspiciousness, 1.0);

        let zero_strip = build_horizon_telemetry_strip(&scores, &latencies, 0);
        assert!(zero_strip.cells.is_empty());
        assert_eq!(
            zero_strip.max_suspiciousness, 1.0,
            "max_cells=0 must still report max_suspiciousness across all input scores"
        );
    }

    #[test]
    fn bb_r23_0010_compute_sbfl_scores_merges_duplicate_node_ids() {
        let spectra = vec![
            NodeSpectrum {
                node_id: "mod_dup".into(),
                ef: 3,
                ep: 1,
                nf: 2,
                np: 4,
            },
            NodeSpectrum {
                node_id: "mod_other".into(),
                ef: 1,
                ep: 5,
                nf: 4,
                np: 0,
            },
            NodeSpectrum {
                node_id: "mod_dup".into(),
                ef: 2,
                ep: 0,
                nf: 0,
                np: 5,
            },
        ];
        let ranked = compute_sbfl_scores(&spectra, SbflMetric::Ochiai);
        assert_eq!(ranked.len(), 2, "duplicate node_ids must be merged");
        assert_eq!(ranked[0].node_id, "mod_dup");
        assert_eq!(ranked[0].rank, 1);
        assert_eq!(ranked[1].node_id, "mod_other");
        assert_eq!(ranked[1].rank, 2);
        // Merged counts for mod_dup: ef=5, ep=1, nf=2, np=9
        let expected_ochiai = ochiai_score(5, 1, 2);
        assert!((ranked[0].ochiai - expected_ochiai).abs() < 1e-12);
    }

    #[test]
    fn bb_r23_0010_canonicalizes_negative_zero_and_preserves_small_positive_suspiciousness() {
        let strip = HorizonTelemetryStrip {
            height_px: -0.0_f32,
            max_suspiciousness: -0.0_f64,
            cells: vec![
                HorizonRailCell {
                    slot: 0,
                    node_id: "neg_zero".into(),
                    suspiciousness: -0.0_f64,
                    latency_ms: -0.0_f64,
                    height_px: -0.0_f32,
                    ink: Ink::Dim,
                },
                HorizonRailCell {
                    slot: 1,
                    node_id: "tiny_pos".into(),
                    suspiciousness: 0.0004,
                    latency_ms: 0.0,
                    height_px: 8.0,
                    ink: Ink::Dim,
                },
            ],
        };
        let j = strip.to_json();
        let serialized = serde_json::to_string(&j).unwrap();
        assert!(
            !serialized.contains("-0.0"),
            "JSON must never emit IEEE-754 -0.0: {serialized}"
        );
        assert!(
            !j["max_suspiciousness"].as_f64().unwrap().is_sign_negative(),
            "max_suspiciousness must not be -0.0"
        );
        assert!(
            !j["height_px"].as_f64().unwrap().is_sign_negative(),
            "height_px must not be -0.0"
        );
        let c0 = &j["cells"][0];
        assert!(!c0["suspiciousness"].as_f64().unwrap().is_sign_negative());
        assert!(!c0["latency_ms"].as_f64().unwrap().is_sign_negative());
        assert!(!c0["height_px"].as_f64().unwrap().is_sign_negative());
        let c1 = &j["cells"][1];
        assert!(
            (c1["suspiciousness"].as_f64().unwrap() - 0.0004).abs() < 1e-9,
            "small positive suspiciousness 0.0004 must not collapse to 0.0: {c1}"
        );
    }

    #[test]
    fn whet_phase38a_kills_round_finite_dp_neg_zero_mutant() {
        // Kills foil-scry-c6bef81c (telemetry.rs:101 `if v > 0.0 && out == 0.0` -> `>= 0.0`):
        // For v = -0.0, original takes the else branch and canonicalizes to +0.0;
        // mutant evaluates `-0.0 >= 0.0` as true and returns -0.0 with negative sign bit.
        let out = round_finite_dp(-0.0_f64, 100.0);
        assert_eq!(out, 0.0);
        assert!(
            out.is_sign_positive(),
            "round_finite_dp(-0.0, 100.0) must canonicalize to +0.0 (kills c6bef81c); got bits {:016x}",
            out.to_bits()
        );
    }
}
