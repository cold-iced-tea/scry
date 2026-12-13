//! Deliverable #5: 8 px Horizon Rail Runtime Telemetry + SBFL Suspiciousness Mapping.
//!
//! Provides spectrum-based fault localization (SBFL: Ochiai and Tarantula)
//! suspiciousness score mapping onto repo/trace nodes and builds a compact
//! 8 px horizon rail telemetry strip.

use crate::scene::Ink;
use serde_json::{json, Value};
use std::collections::HashMap;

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

/// Ochiai suspiciousness: `ef / sqrt((ef + nf) * (ef + ep))`.
pub fn ochiai_score(ef: u32, ep: u32, nf: u32) -> f64 {
    let ef_f = ef as f64;
    let total_f = (ef + nf) as f64;
    let covered = (ef + ep) as f64;
    let denom = (total_f * covered).sqrt();
    if denom <= 0.0 {
        0.0
    } else {
        (ef_f / denom).clamp(0.0, 1.0)
    }
}

/// Tarantula suspiciousness: `(ef / (ef + nf)) / ((ef / (ef + nf)) + (ep / (ep + np)))`.
pub fn tarantula_score(ef: u32, ep: u32, nf: u32, np: u32) -> f64 {
    let total_f = (ef + nf) as f64;
    let total_p = (ep + np) as f64;
    let fail_ratio = if total_f > 0.0 {
        (ef as f64) / total_f
    } else {
        0.0
    };
    let pass_ratio = if total_p > 0.0 {
        (ep as f64) / total_p
    } else {
        0.0
    };
    let denom = fail_ratio + pass_ratio;
    if denom <= 0.0 {
        0.0
    } else {
        (fail_ratio / denom).clamp(0.0, 1.0)
    }
}

/// Rank repo/trace nodes by SBFL suspiciousness (descending, tie-broken by `node_id`).
pub fn compute_sbfl_scores(spectra: &[NodeSpectrum], metric: SbflMetric) -> Vec<SbflScore> {
    let mut scores: Vec<SbflScore> = spectra
        .iter()
        .map(|s| {
            let ochiai = ochiai_score(s.ef, s.ep, s.nf);
            let tarantula = tarantula_score(s.ef, s.ep, s.nf, s.np);
            let suspiciousness = match metric {
                SbflMetric::Ochiai => ochiai,
                SbflMetric::Tarantula => tarantula,
            };
            SbflScore {
                node_id: s.node_id.clone(),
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
pub fn build_horizon_telemetry_strip(
    scores: &[SbflScore],
    latencies_ms: &HashMap<String, f64>,
    max_cells: usize,
) -> HorizonTelemetryStrip {
    let limit = max_cells.clamp(1, 128);
    let cells: Vec<HorizonRailCell> = scores
        .iter()
        .take(limit)
        .enumerate()
        .map(|(slot, s)| HorizonRailCell {
            slot,
            node_id: s.node_id.clone(),
            suspiciousness: s.suspiciousness,
            latency_ms: latencies_ms.get(&s.node_id).copied().unwrap_or(0.0),
            height_px: HORIZON_RAIL_HEIGHT_PX,
            ink: suspiciousness_ink(s.suspiciousness),
        })
        .collect();

    let max_suspiciousness = cells
        .iter()
        .map(|c| c.suspiciousness)
        .fold(0.0_f64, f64::max);

    HorizonTelemetryStrip {
        height_px: HORIZON_RAIL_HEIGHT_PX,
        cells,
        max_suspiciousness,
    }
}

impl HorizonTelemetryStrip {
    pub fn to_json(&self) -> Value {
        let cells: Vec<Value> = self
            .cells
            .iter()
            .map(|c| {
                json!({
                    "slot": c.slot,
                    "node_id": c.node_id,
                    "suspiciousness": (c.suspiciousness * 1000.0).round() / 1000.0,
                    "latency_ms": (c.latency_ms * 100.0).round() / 100.0,
                    "height_px": c.height_px,
                })
            })
            .collect();
        json!({
            "height_px": self.height_px,
            "max_suspiciousness": (self.max_suspiciousness * 1000.0).round() / 1000.0,
            "cells": cells,
        })
    }
}
