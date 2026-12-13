//! Wave 3 Pitch #5: Governance Cockpit Reliability Curve & `repute`/`stipend` Headroom (`summonr-actuarial/1`).
//!
//! Plain Engineering Twins:
//! - `wager` = optional calibrated confidence stake in `[0.0, 1.0]` (`UNKNOWN` / abstain = zero cost)
//! - `repute` = deterministic actuarial calibration score from verified signed `epitaph`s, `emend`s, and `blot`s
//! - `stipend` = earned `mana` pool headroom (`<= owner_hard_ceiling`) derived from `repute`
//! - `forfeit` = immediate asymmetric penalty slashing `stipend` and snapping `ward` back to `always`
//!
//! Enforces:
//! - Fail-closed rejection of `NaN`, `Inf`, `< 0.0`, or `> 1.0` for `wager`, `repute`, and
//!   `empirical_truth_rate` (P5-T5).
//! - Hard `earned <= owner_hard_ceiling` invariant on `stipend`.
//! - Hard `MAX_RELIABILITY_BINS = 20` cap (and bounded `forfeit` event list).
//! - Explicit `ward = always` snap-back surfacing whenever `ward_snap_back` is true or any `forfeit` exists.
//! - Zero GPUI / windowing dependencies.

use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const SUMMONR_ACTUARIAL_FORMAT: &str = "summonr-actuarial/1";
pub const SCRY_ACTUARIAL_COCKPIT_FORMAT: &str = "scry-actuarial-cockpit/1";

/// Hard cap on reliability curve bins (P5-T5).
pub const MAX_RELIABILITY_BINS: usize = 20;

/// Hard cap on surfaced forfeit events.
pub const MAX_FORFEIT_EVENTS: usize = 64;

/// Earned `mana` pool headroom strictly bounded by `owner_hard_ceiling`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StipendHeadroom {
    pub earned: u64,
    pub owner_hard_ceiling: u64,
    pub baseline_floor: u64,
}

impl StipendHeadroom {
    pub fn headroom_ratio(&self) -> f64 {
        if self.owner_hard_ceiling == 0 {
            0.0
        } else {
            (self.earned as f64 / self.owner_hard_ceiling as f64).clamp(0.0, 1.0)
        }
    }
}

/// Single bin of the actuarial reliability curve (`wager` bin vs empirical truth rate).
#[derive(Debug, Clone, PartialEq)]
pub struct ReliabilityBin {
    pub wager_low: f64,
    pub wager_high: f64,
    pub empirical_truth_rate: f64,
    pub count: u64,
    pub overconfident: bool,
}

impl ReliabilityBin {
    pub fn midpoint(&self) -> f64 {
        (self.wager_low + self.wager_high) * 0.5
    }
}

/// Recorded asymmetric `forfeit` event (high-wager `blot` or owner `emend`).
#[derive(Debug, Clone, PartialEq)]
pub struct ForfeitEvent {
    pub event_id: String,
    pub wager: f64,
    pub outcome: String,
    pub reason: String,
    pub ward_snapped_to: String,
    pub timestamp: Option<String>,
}

/// Validated `summonr-actuarial/1` snapshot for the Governance Cockpit.
#[derive(Debug, Clone, PartialEq)]
pub struct ActuarialSnapshot {
    pub format: String,
    pub repute: f64,
    pub stipend: StipendHeadroom,
    pub ward_state: String,
    pub ward_snap_back: bool,
    pub reliability_bins: Vec<ReliabilityBin>,
    pub total_input_bins: usize,
    pub bins_truncated: usize,
    pub forfeits: Vec<ForfeitEvent>,
    pub total_input_forfeits: usize,
    pub forfeits_truncated: usize,
    pub overconfident_bin_count: usize,
}

/// Strictly validate a probability/calibration float in `[0.0, 1.0]` (rejects `NaN`, `Inf`, `< 0`, `> 1`).
pub fn validate_unit_interval_f64(val: f64, field: &str) -> Result<f64, String> {
    if !val.is_finite() {
        return Err(format!("non-finite `{field}` value `{val}` rejected"));
    }
    if !(0.0..=1.0).contains(&val) {
        return Err(format!(
            "out-of-range `{field}` value `{val}` rejected (must be in [0.0, 1.0])"
        ));
    }
    Ok(val)
}

fn parse_unit_f64(val: &Value, field: &str) -> Result<f64, String> {
    match val {
        Value::Number(n) => {
            let f = n
                .as_f64()
                .ok_or_else(|| format!("non-finite `{field}` number `{n}` rejected"))?;
            validate_unit_interval_f64(f, field)
        }
        Value::String(s) => Err(format!(
            "`{field}` must be a finite number in [0.0, 1.0], got string `{}`",
            s.trim()
        )),
        other => Err(format!(
            "`{field}` must be a finite number in [0.0, 1.0], got `{other}`"
        )),
    }
}

fn resolve_alias_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    primary: &str,
    alias: &str,
) -> Result<Option<&'a Value>, String> {
    match (obj.get(primary), obj.get(alias)) {
        (Some(_), Some(_)) => Err(format!(
            "conflicting alias fields `{primary}` and `{alias}` cannot both be present"
        )),
        (Some(v), None) | (None, Some(v)) => Ok(Some(v)),
        (None, None) => Ok(None),
    }
}

/// Strictly parse a `summonr-actuarial/1` JSON payload (fail-closed on non-finite/out-of-range floats
/// or `earned > owner_hard_ceiling`, and hard-capped at `MAX_RELIABILITY_BINS = 20`).
pub fn parse_actuarial_json(raw: &str) -> Result<ActuarialSnapshot, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid summonr-actuarial/1 JSON: {e}"))?;
    let raw_root = val
        .as_object()
        .ok_or_else(|| "summonr-actuarial/1 root must be a JSON object".to_string())?;
    let root = crate::unwrap_summonr_envelope(raw_root)?;

    let fmt_val = root.get("format").ok_or_else(|| {
        format!("missing required field `format` (expected `{SUMMONR_ACTUARIAL_FORMAT}`)")
    })?;
    match fmt_val.as_str() {
        Some(fmt) if fmt == SUMMONR_ACTUARIAL_FORMAT => {}
        Some(fmt) => {
            return Err(format!(
                "unsupported format `{fmt}`, expected `{SUMMONR_ACTUARIAL_FORMAT}`"
            ));
        }
        None => {
            return Err(format!(
                "`format` must be string `{SUMMONR_ACTUARIAL_FORMAT}`, got `{fmt_val}`"
            ));
        }
    }

    let repute_val = root
        .get("repute")
        .ok_or_else(|| "missing required field `repute`".to_string())?;
    let repute = parse_unit_f64(repute_val, "repute")?;

    let stipend_obj = root
        .get("stipend")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing required object `stipend`".to_string())?;
    let earned = stipend_obj
        .get("earned")
        .and_then(Value::as_u64)
        .ok_or_else(|| "stipend missing non-negative integer `earned`".to_string())?;
    let owner_hard_ceiling = stipend_obj
        .get("owner_hard_ceiling")
        .and_then(Value::as_u64)
        .ok_or_else(|| "stipend missing non-negative integer `owner_hard_ceiling`".to_string())?;
    if earned > owner_hard_ceiling {
        return Err(format!(
            "stipend.earned ({earned}) exceeds stipend.owner_hard_ceiling ({owner_hard_ceiling})"
        ));
    }
    let baseline_floor = match stipend_obj.get("baseline_floor") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_u64().ok_or_else(|| {
            "stipend.baseline_floor must be a non-negative integer".to_string()
        })?,
    };
    if baseline_floor > owner_hard_ceiling {
        return Err(format!(
            "stipend.baseline_floor ({baseline_floor}) exceeds stipend.owner_hard_ceiling ({owner_hard_ceiling})"
        ));
    }

    // Parse reliability curve bins with hard MAX_RELIABILITY_BINS cap.
    let bins_arr = match resolve_alias_field(root, "reliability_bins", "bins")? {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(arr)) => arr.as_slice(),
        Some(_) => return Err("reliability_bins must be an array".to_string()),
    };

    let total_input_bins = bins_arr.len();
    let mut parsed_bins = Vec::with_capacity(total_input_bins);
    for (idx, item) in bins_arr.iter().enumerate() {
        let b = item
            .as_object()
            .ok_or_else(|| format!("reliability_bins[{idx}] must be an object"))?;
        let wager_low = parse_unit_f64(
            b.get("wager_low")
                .ok_or_else(|| format!("reliability_bins[{idx}] missing `wager_low`"))?,
            "wager_low",
        )?;
        let wager_high = parse_unit_f64(
            b.get("wager_high")
                .ok_or_else(|| format!("reliability_bins[{idx}] missing `wager_high`"))?,
            "wager_high",
        )?;
        if wager_low > wager_high {
            return Err(format!(
                "reliability_bins[{idx}] has wager_low ({wager_low}) > wager_high ({wager_high})"
            ));
        }
        let empirical_truth_rate = parse_unit_f64(
            b.get("empirical_truth_rate")
                .ok_or_else(|| format!("reliability_bins[{idx}] missing `empirical_truth_rate`"))?,
            "empirical_truth_rate",
        )?;
        let count = match b.get("count") {
            None | Some(Value::Null) => 0,
            Some(v) => v.as_u64().ok_or_else(|| {
                format!("reliability_bins[{idx}].count must be a non-negative integer")
            })?,
        };
        let inferred_overconfident =
            count > 0 && ((wager_low + wager_high) * 0.5) > empirical_truth_rate + 0.05;
        let explicit_overconfident = match b.get("overconfident") {
            None | Some(Value::Null) => false,
            Some(v) => v.as_bool().ok_or_else(|| {
                format!("reliability_bins[{idx}].overconfident must be a boolean")
            })?,
        };
        // Fail-closed: never allow caller-supplied `overconfident: false` to mask a mathematically
        // overconfident bin, while still honoring explicit `overconfident: true`.
        let overconfident = inferred_overconfident || explicit_overconfident;

        parsed_bins.push(ReliabilityBin {
            wager_low,
            wager_high,
            empirical_truth_rate,
            count,
            overconfident,
        });
    }
    // Reject duplicate or overlapping reliability_bins before truncation
    // (allowing tiny IEEE-754 rounding tolerance at adjacent shared bin boundaries).
    const BIN_EPS: f64 = 1e-12;
    parsed_bins.sort_by(|a, b| {
        a.wager_low
            .total_cmp(&b.wager_low)
            .then_with(|| a.wager_high.total_cmp(&b.wager_high))
    });
    for pair in parsed_bins.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        let is_duplicate = (prev.wager_low - curr.wager_low).abs() <= BIN_EPS
            && (prev.wager_high - curr.wager_high).abs() <= BIN_EPS;
        let is_overlapping = curr.wager_low + BIN_EPS < prev.wager_high;
        if is_duplicate || is_overlapping {
            return Err(format!(
                "overlapping or duplicate reliability_bins [{:.4}, {:.4}] and [{:.4}, {:.4}]",
                prev.wager_low, prev.wager_high, curr.wager_low, curr.wager_high
            ));
        }
    }
    // Count all overconfident bins BEFORE truncating to MAX_RELIABILITY_BINS so high-wager
    // overconfident bins can never be hidden behind low-wager padding.
    let overconfident_bin_count = parsed_bins.iter().filter(|b| b.overconfident).count();
    if parsed_bins.len() > MAX_RELIABILITY_BINS {
        // Prioritize retaining overconfident bins (highest wager first), then fill remaining
        // slots with calibrated bins (lowest wager first), then restore ascending wager order.
        parsed_bins.sort_by(|a, b| {
            b.overconfident
                .cmp(&a.overconfident)
                .then_with(|| {
                    if a.overconfident {
                        b.wager_high
                            .total_cmp(&a.wager_high)
                            .then_with(|| b.wager_low.total_cmp(&a.wager_low))
                    } else {
                        a.wager_low
                            .total_cmp(&b.wager_low)
                            .then_with(|| a.wager_high.total_cmp(&b.wager_high))
                    }
                })
        });
        parsed_bins.truncate(MAX_RELIABILITY_BINS);
    }
    parsed_bins.sort_by(|a, b| {
        a.wager_low
            .total_cmp(&b.wager_low)
            .then_with(|| a.wager_high.total_cmp(&b.wager_high))
    });
    let bins_truncated = total_input_bins.saturating_sub(parsed_bins.len());

    // Parse forfeit events with hard MAX_FORFEIT_EVENTS cap.
    let forfeits_arr = match resolve_alias_field(root, "forfeits", "forfeit_events")? {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(arr)) => arr.as_slice(),
        Some(_) => return Err("forfeits must be an array".to_string()),
    };
    let total_input_forfeits = forfeits_arr.len();
    let mut parsed_forfeits = Vec::with_capacity(total_input_forfeits);
    let mut seen_forfeit_ids: BTreeSet<String> = BTreeSet::new();
    for (idx, item) in forfeits_arr.iter().enumerate() {
        let f = item
            .as_object()
            .ok_or_else(|| format!("forfeits[{idx}] must be an object"))?;
        let wager = parse_unit_f64(
            f.get("wager")
                .ok_or_else(|| format!("forfeits[{idx}] missing `wager`"))?,
            "forfeit.wager",
        )?;
        let event_id = match f.get("event_id").or_else(|| f.get("id")) {
            None | Some(Value::Null) => "forfeit".to_string(),
            Some(Value::String(s)) => {
                crate::validate_safe_label(s, &format!("forfeits[{idx}].event_id"))?;
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(format!("forfeits[{idx}].event_id must not be empty"));
                }
                trimmed.to_string()
            }
            Some(other) => {
                return Err(format!(
                    "forfeits[{idx}].event_id must be a string, got `{other}`"
                ));
            }
        };
        if !seen_forfeit_ids.insert(event_id.clone()) {
            return Err(format!(
                "duplicate forfeit event_id `{event_id}` at forfeits[{idx}]"
            ));
        }
        let outcome = match f.get("outcome") {
            None | Some(Value::Null) => "blot".to_string(),
            Some(Value::String(s)) => {
                crate::validate_safe_label(s, &format!("forfeits[{idx}].outcome"))?;
                s.trim().to_string()
            }
            Some(other) => {
                return Err(format!(
                    "forfeits[{idx}].outcome must be a string, got `{other}`"
                ));
            }
        };
        if !matches!(outcome.as_str(), "blot" | "emend" | "forfeit") {
            return Err(format!(
                "forfeits[{idx}].outcome `{outcome}` is not allowed (expected `blot`, `emend`, or `forfeit`)"
            ));
        }
        let reason = match f.get("reason") {
            None | Some(Value::Null) => "high-wager calibration failure".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => {
                return Err(format!(
                    "forfeits[{idx}].reason must be a string, got `{other}`"
                ));
            }
        };
        crate::validate_safe_label(&reason, &format!("forfeits[{idx}].reason"))?;
        let ward_snapped_to = match f.get("ward_snapped_to") {
            None | Some(Value::Null) => "always".to_string(),
            Some(Value::String(s)) => {
                crate::validate_safe_label(s, &format!("forfeits[{idx}].ward_snapped_to"))?;
                s.trim().to_string()
            }
            Some(other) => {
                return Err(format!(
                    "forfeits[{idx}].ward_snapped_to must be a string, got `{other}`"
                ));
            }
        };
        if ward_snapped_to != "always" {
            return Err(format!(
                "forfeits[{idx}].ward_snapped_to must be `always`, got `{ward_snapped_to}`"
            ));
        }
        let timestamp = match f.get("timestamp") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                crate::validate_safe_label(s, &format!("forfeits[{idx}].timestamp"))?;
                Some(s.clone())
            }
            Some(other) => {
                return Err(format!(
                    "forfeits[{idx}].timestamp must be a string or null, got `{other}`"
                ));
            }
        };
        parsed_forfeits.push(ForfeitEvent {
            event_id,
            wager,
            outcome,
            reason,
            ward_snapped_to,
            timestamp,
        });
    }
    if parsed_forfeits.len() > MAX_FORFEIT_EVENTS {
        // Deterministically retain highest-wager forfeits first before truncating.
        parsed_forfeits.sort_by(|a, b| {
            b.wager
                .total_cmp(&a.wager)
                .then_with(|| a.event_id.cmp(&b.event_id))
                .then_with(|| a.outcome.cmp(&b.outcome))
        });
        parsed_forfeits.truncate(MAX_FORFEIT_EVENTS);
    }
    let forfeits_truncated = total_input_forfeits.saturating_sub(parsed_forfeits.len());

    let explicit_snap = match root.get("ward_snap_back") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| "ward_snap_back must be a boolean".to_string())?,
    };
    let parsed_ward = match resolve_alias_field(root, "ward", "ward_state")? {
        None | Some(Value::Null) => "always".to_string(),
        Some(Value::String(s)) => {
            crate::validate_safe_label(s, "ward")?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err("`ward` must not be empty".to_string());
            }
            if !matches!(trimmed, "always" | "relaxed" | "auto" | "scoped") {
                return Err(format!(
                    "unsupported `ward` mode `{trimmed}` (expected `always`, `relaxed`, `auto`, or `scoped`)"
                ));
            }
            trimmed.to_string()
        }
        Some(other) => {
            return Err(format!("`ward` must be a non-empty string, got `{other}`"));
        }
    };
    let ward_snap_back = explicit_snap || total_input_forfeits > 0;
    let ward_state = if ward_snap_back {
        "always".to_string()
    } else {
        parsed_ward
    };

    Ok(ActuarialSnapshot {
        format: SUMMONR_ACTUARIAL_FORMAT.to_string(),
        repute,
        stipend: StipendHeadroom {
            earned,
            owner_hard_ceiling,
            baseline_floor,
        },
        ward_state,
        ward_snap_back,
        reliability_bins: parsed_bins,
        total_input_bins,
        bins_truncated,
        forfeits: parsed_forfeits,
        total_input_forfeits,
        forfeits_truncated,
        overconfident_bin_count,
    })
}

/// Render the `summonr-actuarial/1` snapshot into a deterministic Governance Cockpit DOM JSON object.
pub fn render_actuarial_cockpit_dom(snap: &ActuarialSnapshot) -> Value {
    let bins_json: Vec<Value> = snap
        .reliability_bins
        .iter()
        .map(|b| {
            json!({
                "wager_low": b.wager_low,
                "wager_high": b.wager_high,
                "wager_midpoint": b.midpoint(),
                "empirical_truth_rate": b.empirical_truth_rate,
                "count": b.count,
                "overconfident": b.overconfident,
                "badge": if b.overconfident { "[overconfident]" } else { "[calibrated]" },
            })
        })
        .collect();

    let forfeits_json: Vec<Value> = snap
        .forfeits
        .iter()
        .map(|f| {
            json!({
                "event_id": f.event_id,
                "wager": f.wager,
                "outcome": f.outcome,
                "reason": f.reason,
                "ward_snapped_to": f.ward_snapped_to,
                "timestamp": f.timestamp,
            })
        })
        .collect();

    json!({
        "format": SCRY_ACTUARIAL_COCKPIT_FORMAT,
        "source_format": snap.format,
        "repute": snap.repute,
        "stipend_headroom": {
            "earned": snap.stipend.earned,
            "owner_hard_ceiling": snap.stipend.owner_hard_ceiling,
            "baseline_floor": snap.stipend.baseline_floor,
            "headroom_ratio": snap.stipend.headroom_ratio(),
            "within_ceiling": snap.stipend.earned <= snap.stipend.owner_hard_ceiling,
        },
        "ward_state": snap.ward_state,
        "ward_snap_back": snap.ward_snap_back,
        "ward_snap_back_notice": if snap.ward_snap_back {
            Value::String("ward = always (snapped back after forfeit)".into())
        } else {
            Value::Null
        },
        "reliability_curve": {
            "cap_limit": MAX_RELIABILITY_BINS,
            "total_input_bins": snap.total_input_bins,
            "rendered_bins": snap.reliability_bins.len(),
            "bins_truncated": snap.bins_truncated,
            "capped": snap.bins_truncated > 0,
            "overconfident_bin_count": snap.overconfident_bin_count,
            "bins": bins_json,
        },
        "forfeits": {
            "cap_limit": MAX_FORFEIT_EVENTS,
            "total_input_forfeits": snap.total_input_forfeits,
            "rendered_forfeits": snap.forfeits.len(),
            "forfeits_truncated": snap.forfeits_truncated,
            "events": forfeits_json,
        },
    })
}

/// Render a compact plain-text Governance Cockpit summary for `repute`, `stipend`, and reliability curve.
pub fn render_actuarial_cockpit_text(snap: &ActuarialSnapshot) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "ACTUARIAL REPUTE={:.3} · STIPEND={}/{} ({:.0}%) · WARD={}{}",
        snap.repute,
        snap.stipend.earned,
        snap.stipend.owner_hard_ceiling,
        snap.stipend.headroom_ratio() * 100.0,
        snap.ward_state,
        if snap.ward_snap_back {
            " [SNAP-BACK]"
        } else {
            ""
        }
    ));
    for b in &snap.reliability_bins {
        let tag = if b.overconfident {
            "[OVERCONFIDENT]"
        } else {
            "[calibrated]"
        };
        lines.push(format!(
            "  BIN [{:.2},{:.2}] truth={:.2} n={} {}",
            b.wager_low, b.wager_high, b.empirical_truth_rate, b.count, tag
        ));
    }
    for f in &snap.forfeits {
        lines.push(format!(
            "  FORFEIT {} wager={:.2} outcome={} -> ward={}: {}",
            f.event_id, f.wager, f.outcome, f.ward_snapped_to, f.reason
        ));
    }
    lines.join("\n")
}

/// Compile a headless `scry-actuarial-cockpit/1` DOM JSON digest from `summonr-actuarial/1` JSON.
pub fn digest_actuarial_json(raw: &str) -> Result<Value, String> {
    let snap = parse_actuarial_json(raw)?;
    Ok(render_actuarial_cockpit_dom(&snap))
}

/// Pretty-printed headless `scry-actuarial-cockpit/1` DOM JSON digest.
pub fn digest_actuarial_pretty(raw: &str) -> Result<String, String> {
    let v = digest_actuarial_json(raw)?;
    Ok(serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whet_actuarial_headroom_format_overconfident_truncation_and_snapback() {
        // Kills foil-scry-c1894c42 (owner_hard_ceiling == 0 -> !=)
        let zero_cap = StipendHeadroom {
            earned: 0,
            owner_hard_ceiling: 0,
            baseline_floor: 0,
        };
        assert_eq!(zero_cap.headroom_ratio(), 0.0);
        let half_cap = StipendHeadroom {
            earned: 50,
            owner_hard_ceiling: 100,
            baseline_floor: 10,
        };
        assert!((half_cap.headroom_ratio() - 0.5).abs() < 1e-9);

        // Kills foil-scry-834381ee (fmt == SUMMONR_ACTUARIAL_FORMAT -> !=)
        let bad_fmt = r#"{"format":"wrong/1","repute":0.8,"stipend":{"earned":10,"owner_hard_ceiling":100}}"#;
        assert!(parse_actuarial_json(bad_fmt).is_err());

        // Kills foil-scry-49f0573c (count > 0 && ... -> ||),
        // foil-scry-8f58fa5d (bins_truncated saturating_sub -> saturating_add),
        // foil-scry-28bb4060 (forfeits_truncated saturating_sub -> saturating_add),
        // foil-scry-65e0ed76 (ward_snap_back explicit_snap || total_input_forfeits > 0 -> &&)
        let valid = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.75,
            "stipend": {"earned": 40, "owner_hard_ceiling": 100},
            "ward": "relaxed",
            "ward_snap_back": false,
            "reliability_bins": [
                {"wager_low": 0.8, "wager_high": 1.0, "empirical_truth_rate": 0.1, "count": 0},
                {"wager_low": 0.4, "wager_high": 0.6, "empirical_truth_rate": 0.5, "count": 5}
            ],
            "forfeits": [
                {"event_id": "f1", "wager": 0.9, "outcome": "blot", "reason": "miss"}
            ]
        }"#;
        let snap = parse_actuarial_json(valid).expect("valid actuarial payload must parse");
        assert_eq!(snap.bins_truncated, 0, "2 bins <= 20 must have 0 truncated");
        assert_eq!(
            snap.forfeits_truncated, 0,
            "1 forfeit <= 64 must have 0 truncated"
        );
        assert_eq!(
            snap.overconfident_bin_count, 0,
            "zero-count bin must not be inferred overconfident"
        );
        assert!(
            snap.ward_snap_back,
            "any forfeit must trigger ward_snap_back even when explicit flag is false"
        );
        assert_eq!(snap.ward_state, "always");

        // Also check explicit ward_snap_back=true with 0 forfeits (kills L290 other branch)
        let explicit_only = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 90, "owner_hard_ceiling": 100},
            "ward": "relaxed",
            "ward_snap_back": true,
            "reliability_bins": [],
            "forfeits": []
        }"#;
        let snap2 = parse_actuarial_json(explicit_only).expect("explicit snap-back must parse");
        assert!(snap2.ward_snap_back);
        assert_eq!(snap2.ward_state, "always");
    }

    #[test]
    fn bb_r17_0002_rejects_missing_format_floor_overflow_dups_bad_ward_and_snapback() {
        // 1. Missing `format` must fail closed.
        let missing_fmt = r#"{"repute":0.9,"stipend":{"earned":10,"owner_hard_ceiling":100}}"#;
        assert!(
            parse_actuarial_json(missing_fmt).is_err(),
            "missing format must fail closed"
        );

        // 2. baseline_floor > owner_hard_ceiling must fail closed (not silently clamped).
        let floor_over = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100, "baseline_floor": 999999}
        }"#;
        assert!(
            parse_actuarial_json(floor_over).is_err(),
            "baseline_floor > owner_hard_ceiling must fail closed"
        );

        // 3. Duplicate or overlapping reliability_bins must fail closed.
        let dup_bins = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100},
            "reliability_bins": [
                {"wager_low": 0.8, "wager_high": 0.9, "empirical_truth_rate": 0.85, "count": 5},
                {"wager_low": 0.8, "wager_high": 0.9, "empirical_truth_rate": 0.85, "count": 5}
            ]
        }"#;
        assert!(parse_actuarial_json(dup_bins).is_err());

        let overlap_bins = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100},
            "reliability_bins": [
                {"wager_low": 0.2, "wager_high": 0.5, "empirical_truth_rate": 0.35, "count": 5},
                {"wager_low": 0.4, "wager_high": 0.7, "empirical_truth_rate": 0.55, "count": 5}
            ]
        }"#;
        assert!(parse_actuarial_json(overlap_bins).is_err());

        // 4. Duplicate forfeit event_ids must fail closed.
        let dup_forfeits = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100},
            "forfeits": [
                {"event_id": "dup1", "wager": 0.9, "outcome": "blot", "ward_snapped_to": "always"},
                {"event_id": "dup1", "wager": 0.8, "outcome": "emend", "ward_snapped_to": "always"}
            ]
        }"#;
        assert!(parse_actuarial_json(dup_forfeits).is_err());

        // 5. Non-allowlisted forfeit outcome (`proved`) and non-`always` ward_snapped_to (`never`) fail closed.
        let bad_outcome = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100},
            "forfeits": [
                {"event_id": "f1", "wager": 0.9, "outcome": "proved", "ward_snapped_to": "always"}
            ]
        }"#;
        assert!(parse_actuarial_json(bad_outcome).is_err());

        let bad_snap_to = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100},
            "forfeits": [
                {"event_id": "f1", "wager": 0.9, "outcome": "blot", "ward_snapped_to": "never"}
            ]
        }"#;
        assert!(parse_actuarial_json(bad_snap_to).is_err());

        // 6. Invalid `ward` (non-string or disallowed mode) must fail closed even when ward_snap_back=true.
        let bad_ward_on_snap = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100},
            "ward": 12345,
            "ward_snap_back": true
        }"#;
        assert!(parse_actuarial_json(bad_ward_on_snap).is_err());

        let bad_ward_mode_on_snap = r#"{
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {"earned": 10, "owner_hard_ceiling": 100},
            "ward": "never",
            "ward_snap_back": true
        }"#;
        assert!(parse_actuarial_json(bad_ward_mode_on_snap).is_err());
    }
}
