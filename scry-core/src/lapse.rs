//! Wave 3 Pitch #7: Salted Adversarial Inoculation — `lapse` Dead-Zone Overlay (`summonr-lapse/1`).
//!
//! Plain Engineering Twins:
//! - `lapse` = guard blind-spot dead-zone pocket (where existing guards failed to catch a synthetic
//!   `foil` mutant)
//!
//! Enforces:
//! - Strict fail-closed parsing of `summonr-lapse/1` JSON (rejects missing/empty required IDs or
//!   invalid format).
//! - Hard `MAX_LAPSE_POCKETS = 64` cap with deterministic sorting before truncation (P7-T5).
//! - Explicit `LapseVisualKind::LapseDeadZone` (`#6366f1` hollow slate/indigo pocket), visually
//!   and semantically distinct from both broken `glamour` (`#e11d48`) and rising-strain amber
//!   `fault`-lines (`#f59e0b`).
//! - Zero GPUI / windowing dependencies.

use crate::fault_lines::{AMBER_FAULT_HEX, GLAMOUR_BROKEN_HEX};
use crate::repo::RepoAtlas;
use crate::scene::{Drawing, Font, Ink, Scene, SceneItem};
use crate::space::{project_polyline_clipped, project_target, Camera, OrbitCamera, PLAIN_Y};
use crate::voronoi::path_uid;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub const SUMMONR_LAPSE_FORMAT: &str = "summonr-lapse/1";
pub const SUMMONR_LAPSES_FORMAT: &str = "summonr-lapses/1";
pub const SCRY_LAPSE_OVERLAY_FORMAT: &str = "scry-lapse-overlay/1";

fn is_supported_lapse_format(fmt: &str) -> bool {
    fmt == SUMMONR_LAPSE_FORMAT || fmt == SUMMONR_LAPSES_FORMAT
}

/// Hard upper bound on rendered/emitted `lapse` dead-zone pockets (P7-T5).
pub const MAX_LAPSE_POCKETS: usize = 64;

/// Hollow slate/indigo color for `lapse` guard blind-spot dead-zone pockets.
/// Distinct from `AMBER_FAULT_HEX` (`#f59e0b`) and `GLAMOUR_BROKEN_HEX` (`#e11d48`).
pub const LAPSE_DEAD_ZONE_HEX: u32 = 0x6366f1;

/// Explicit visual/DOM kind preventing `lapse` conflation with `glamour` or `fault` (P7-T5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LapseVisualKind {
    LapseDeadZone,
}

impl LapseVisualKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LapseDeadZone => "lapse_dead_zone",
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::LapseDeadZone => "[lapse:dead-zone]",
        }
    }

    pub fn color_hex(&self) -> u32 {
        match self {
            Self::LapseDeadZone => LAPSE_DEAD_ZONE_HEX,
        }
    }
}

/// Single parsed `summonr-lapse/1` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LapseRecord {
    pub lapse_id: String,
    pub foil_id: String,
    pub target_symbol: String,
    pub aspect_digest: String,
    pub missed_by: Vec<String>,
    pub module: Option<String>,
    pub path: Option<String>,
    pub mutation_kind: Option<String>,
}

/// Projected `lapse` dead-zone pocket ready for Dark Basalt Terrain rendering and DOM output.
#[derive(Debug, Clone, PartialEq)]
pub struct LapsePocket {
    pub lapse_id: String,
    pub foil_id: String,
    pub target_symbol: String,
    pub aspect_digest: String,
    pub missed_by: Vec<String>,
    pub module: Option<String>,
    pub path: Option<String>,
    pub mutation_kind: Option<String>,
    pub kind: LapseVisualKind,
    pub color_hex: u32,
    pub hollow: bool,
    pub ring_3d: Vec<[f32; 3]>,
}

/// Bounded `scry-lapse-overlay/1` projection with truncation metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct LapseOverlay {
    pub format: String,
    pub pockets: Vec<LapsePocket>,
    pub total_input_records: usize,
    pub truncated_count: usize,
    pub capped: bool,
    pub cap_limit: usize,
}

fn require_non_empty_str(obj: &serde_json::Map<String, Value>, key: &str, idx: usize) -> Result<String, String> {
    match obj.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => {
            let trimmed = s.trim();
            crate::validate_safe_label(trimmed, &format!("lapse[{idx}].{key}"))?;
            Ok(trimmed.to_string())
        }
        Some(Value::String(_)) => Err(format!("lapse[{idx}]: required field `{key}` must be non-empty")),
        Some(_) => Err(format!("lapse[{idx}]: required field `{key}` must be a string")),
        None => Err(format!("lapse[{idx}]: missing required field `{key}`")),
    }
}

fn optional_non_empty_str(obj: &serde_json::Map<String, Value>, key: &str, idx: usize) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => {
            let trimmed = s.trim();
            crate::validate_safe_label(trimmed, &format!("lapse[{idx}].{key}"))?;
            Ok(Some(trimmed.to_string()))
        }
        Some(Value::String(_)) => Err(format!("lapse[{idx}]: optional field `{key}` must not be empty")),
        Some(_) => Err(format!("lapse[{idx}]: optional field `{key}` must be a string")),
    }
}

fn parse_missed_by(obj: &serde_json::Map<String, Value>, idx: usize) -> Result<Vec<String>, String> {
    match obj.get("missed_by") {
        Some(Value::String(s)) if !s.trim().is_empty() => {
            let trimmed = s.trim();
            crate::validate_safe_label(trimmed, &format!("lapse[{idx}].missed_by"))?;
            Ok(vec![trimmed.to_string()])
        }
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            let mut seen = HashSet::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::String(s) if !s.trim().is_empty() => {
                        let trimmed = s.trim();
                        crate::validate_safe_label(trimmed, &format!("lapse[{idx}].missed_by"))?;
                        if seen.insert(trimmed.to_string()) {
                            out.push(trimmed.to_string());
                        }
                    }
                    _ => {
                        return Err(format!(
                            "lapse[{idx}]: `missed_by` array items must be non-empty strings"
                        ));
                    }
                }
            }
            if out.is_empty() {
                return Err(format!("lapse[{idx}]: `missed_by` must not be empty"));
            }
            Ok(out)
        }
        Some(_) => Err(format!(
            "lapse[{idx}]: `missed_by` must be a non-empty string or array of non-empty strings"
        )),
        None => Err(format!("lapse[{idx}]: missing required field `missed_by`")),
    }
}

fn parse_single_lapse_obj(
    obj: &serde_json::Map<String, Value>,
    idx: usize,
) -> Result<LapseRecord, String> {
    if let Some(fmt_val) = obj.get("format") {
        match fmt_val.as_str() {
            Some(fmt) if is_supported_lapse_format(fmt) => {}
            Some(fmt) => {
                return Err(format!(
                    "lapse[{idx}]: unsupported format `{fmt}`, expected `{SUMMONR_LAPSE_FORMAT}` or `{SUMMONR_LAPSES_FORMAT}`"
                ));
            }
            None => {
                return Err(format!(
                    "lapse[{idx}]: invalid `format` field, expected string `{SUMMONR_LAPSE_FORMAT}` or `{SUMMONR_LAPSES_FORMAT}`"
                ));
            }
        }
    }
    if obj.get("sim").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "lapse[{idx}]: required `sim` field must be boolean `true` (refusing non-simulated lapse)"
        ));
    }
    let lapse_id = require_non_empty_str(obj, "lapse_id", idx)?;
    let foil_id = require_non_empty_str(obj, "foil_id", idx)?;
    let target_symbol = require_non_empty_str(obj, "target_symbol", idx)?;
    let aspect_digest = require_non_empty_str(obj, "aspect_digest", idx)?;
    let missed_by = parse_missed_by(obj, idx)?;
    let module = optional_non_empty_str(obj, "module", idx)?;
    let path = optional_non_empty_str(obj, "path", idx)?;
    let mutation_kind = optional_non_empty_str(obj, "mutation_kind", idx)?;

    Ok(LapseRecord {
        lapse_id,
        foil_id,
        target_symbol,
        aspect_digest,
        missed_by,
        module,
        path,
        mutation_kind,
    })
}

fn parse_single_lapse(val: &Value, idx: usize) -> Result<LapseRecord, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("lapse[{idx}] must be a JSON object"))?;
    parse_single_lapse_obj(obj, idx)
}

/// Strictly parse a `summonr-lapse/1` or `summonr-lapses/1` JSON payload (single object, container
/// with `lapses`/`records`, or optional `summonr` `{ "ok": true, "data": { ... } }` envelope).
///
/// Fails closed on unsupported format, missing/empty required IDs, `sim != Some(true)`, or
/// malformed JSON.
pub fn parse_summonr_lapse_json(raw: &str) -> Result<Vec<LapseRecord>, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid summonr-lapse/1 JSON: {e}"))?;

    match &val {
        Value::Object(raw_root) => {
            let root = crate::unwrap_summonr_envelope(raw_root)?;
            if let Some(fmt_val) = root.get("format") {
                match fmt_val.as_str() {
                    Some(fmt) if is_supported_lapse_format(fmt) => {}
                    Some(other) => {
                        return Err(format!(
                            "unsupported format `{other}`, expected `{SUMMONR_LAPSE_FORMAT}` or `{SUMMONR_LAPSES_FORMAT}`"
                        ));
                    }
                    None => {
                        return Err(format!(
                            "invalid `format` field, expected string `{SUMMONR_LAPSE_FORMAT}` or `{SUMMONR_LAPSES_FORMAT}`"
                        ));
                    }
                }
            } else {
                return Err(format!(
                    "missing required `format` field `{SUMMONR_LAPSE_FORMAT}` or `{SUMMONR_LAPSES_FORMAT}`"
                ));
            }

            if let Some(arr_val) = root.get("lapses").or_else(|| root.get("records")) {
                let arr = arr_val.as_array().ok_or_else(|| {
                    "summonr-lapse/1 `lapses`/`records` field must be an array".to_string()
                })?;
                let mut out = Vec::with_capacity(arr.len());
                let mut seen_ids = HashSet::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    let rec = parse_single_lapse(item, idx)?;
                    if !seen_ids.insert(rec.lapse_id.clone()) {
                        return Err(format!(
                            "lapse[{idx}]: duplicate `lapse_id` `{}`",
                            rec.lapse_id
                        ));
                    }
                    out.push(rec);
                }
                Ok(out)
            } else if root.contains_key("lapse_id") {
                Ok(vec![parse_single_lapse_obj(root, 0)?])
            } else {
                Err(
                    "summonr-lapse/1 object must contain `lapses` array or single lapse fields"
                        .to_string(),
                )
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(format!(
                    "summonr-lapse/1 top-level array cannot be empty without a container `format` header (`{SUMMONR_LAPSE_FORMAT}` or `{SUMMONR_LAPSES_FORMAT}`)"
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            let mut seen_ids = HashSet::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let obj = item
                    .as_object()
                    .ok_or_else(|| format!("lapse[{idx}] must be a JSON object"))?;
                if obj.get("format").is_none() {
                    return Err(format!(
                        "lapse[{idx}]: missing required `format` field `{SUMMONR_LAPSE_FORMAT}` or `{SUMMONR_LAPSES_FORMAT}` in top-level array item"
                    ));
                }
                let rec = parse_single_lapse_obj(obj, idx)?;
                if !seen_ids.insert(rec.lapse_id.clone()) {
                    return Err(format!(
                        "lapse[{idx}]: duplicate `lapse_id` `{}`",
                        rec.lapse_id
                    ));
                }
                out.push(rec);
            }
            Ok(out)
        }
        _ => Err("summonr-lapse/1 root must be a JSON object or array".to_string()),
    }
}

/// Build a bounded, deterministic `LapseOverlay` capped at `MAX_LAPSE_POCKETS = 64` (P7-T5).
pub fn build_lapse_overlay(
    records: &[LapseRecord],
    atlas: Option<&RepoAtlas>,
    max_pockets: usize,
) -> LapseOverlay {
    let cap_limit = max_pockets.min(MAX_LAPSE_POCKETS);
    let total_input_records = records.len();

    let mut module_centers: HashMap<String, [f32; 3]> = HashMap::new();
    if let Some(a) = atlas {
        if let Some(frame) = a.frames.last() {
            let n = frame.modules.len().max(1);
            for (idx, m) in frame.modules.iter().enumerate() {
                let angle = (idx as f32 / n as f32) * std::f32::consts::TAU;
                let radius = 140.0 + ((idx % 4) as f32) * 35.0;
                module_centers.insert(
                    m.name.clone(),
                    [angle.cos() * radius, PLAIN_Y + 0.04, angle.sin() * radius],
                );
            }
        }
    }

    // Defense-in-depth: deduplicate `missed_by` per record and deduplicate `lapse_id`s
    // (keeping the entry with the most distinct `missed_by` guards, tie-breaking deterministically)
    // so direct callers passing duplicate records cannot evict genuine multi-guard dead zones.
    let mut dedup_by_id: HashMap<&str, (Vec<String>, &LapseRecord)> =
        HashMap::with_capacity(records.len());
    for rec in records {
        let mut unique_guards: Vec<String> = Vec::with_capacity(rec.missed_by.len());
        let mut seen_guards: HashSet<&str> = HashSet::with_capacity(rec.missed_by.len());
        for g in &rec.missed_by {
            if seen_guards.insert(g.as_str()) {
                unique_guards.push(g.clone());
            }
        }
        match dedup_by_id.get_mut(rec.lapse_id.as_str()) {
            Some((existing_guards, existing_rec)) => {
                if unique_guards.len() > existing_guards.len()
                    || (unique_guards.len() == existing_guards.len()
                        && (&rec.target_symbol, &rec.foil_id)
                            < (&existing_rec.target_symbol, &existing_rec.foil_id))
                {
                    *existing_guards = unique_guards;
                    *existing_rec = rec;
                }
            }
            None => {
                dedup_by_id.insert(rec.lapse_id.as_str(), (unique_guards, rec));
            }
        }
    }

    let mut sorted: Vec<(Vec<String>, &LapseRecord)> = dedup_by_id.into_values().collect();
    sorted.sort_by(|(ga, a), (gb, b)| {
        gb.len()
            .cmp(&ga.len())
            .then_with(|| a.target_symbol.cmp(&b.target_symbol))
            .then_with(|| a.lapse_id.cmp(&b.lapse_id))
            .then_with(|| a.foil_id.cmp(&b.foil_id))
    });

    let unique_count = sorted.len();
    let capped = unique_count > cap_limit;
    sorted.truncate(cap_limit);

    let pockets: Vec<LapsePocket> = sorted
        .into_iter()
        .map(|(missed_by, rec)| {
            let center = rec
                .module
                .as_deref()
                .and_then(|m| module_centers.get(m).copied())
                .unwrap_or_else(|| {
                    let h = path_uid(&format!("{}::{}", rec.target_symbol, rec.aspect_digest));
                    let angle = ((h % 3600) as f32 / 3600.0) * std::f32::consts::TAU;
                    let radius = 90.0 + ((h >> 12) % 140) as f32;
                    [angle.cos() * radius, PLAIN_Y + 0.04, angle.sin() * radius]
                });
            let ring_3d = hollow_hex_ring(center, 18.0);
            LapsePocket {
                lapse_id: rec.lapse_id.clone(),
                foil_id: rec.foil_id.clone(),
                target_symbol: rec.target_symbol.clone(),
                aspect_digest: rec.aspect_digest.clone(),
                missed_by,
                module: rec.module.clone(),
                path: rec.path.clone(),
                mutation_kind: rec.mutation_kind.clone(),
                kind: LapseVisualKind::LapseDeadZone,
                color_hex: LapseVisualKind::LapseDeadZone.color_hex(),
                hollow: true,
                ring_3d,
            }
        })
        .collect();

    let truncated_count = unique_count.saturating_sub(pockets.len());

    LapseOverlay {
        format: SCRY_LAPSE_OVERLAY_FORMAT.to_string(),
        pockets,
        total_input_records,
        truncated_count,
        capped,
        cap_limit,
    }
}

fn hollow_hex_ring(center: [f32; 3], radius: f32) -> Vec<[f32; 3]> {
    let mut ring = Vec::with_capacity(7);
    for i in 0..=6 {
        let theta = (i as f32 / 6.0) * std::f32::consts::TAU;
        ring.push([
            center[0] + theta.cos() * radius,
            center[1],
            center[2] + theta.sin() * radius,
        ]);
    }
    ring
}

impl LapseOverlay {
    pub fn to_json(&self) -> Value {
        let pockets_json: Vec<Value> = self
            .pockets
            .iter()
            .map(|p| {
                json!({
                    "lapse_id": p.lapse_id,
                    "foil_id": p.foil_id,
                    "target_symbol": p.target_symbol,
                    "aspect_digest": p.aspect_digest,
                    "missed_by": p.missed_by,
                    "module": p.module,
                    "path": p.path,
                    "mutation_kind": p.mutation_kind,
                    "visual_kind": p.kind.as_str(),
                    "badge": p.kind.badge(),
                    "color_hex": format!("#{:06x}", p.color_hex),
                    "hollow": p.hollow,
                })
            })
            .collect();

        json!({
            "format": self.format,
            "cap_limit": self.cap_limit,
            "total_input_records": self.total_input_records,
            "rendered_count": self.pockets.len(),
            "truncated_count": self.truncated_count,
            "capped": self.capped,
            "distinct_semantics": {
                "lapse_dead_zone_color": format!("#{:06x}", LAPSE_DEAD_ZONE_HEX),
                "fault_precursor_color": format!("#{:06x}", AMBER_FAULT_HEX),
                "glamour_broken_color": format!("#{:06x}", GLAMOUR_BROKEN_HEX),
            },
            "lapses": pockets_json,
        })
    }

    pub fn to_json_pretty(&self) -> String {
        let v = self.to_json();
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    }
}

/// Project hollow `#6366f1` `lapse` dead-zone pockets onto the Dark Basalt Terrain 3D scene.
pub fn append_lapses_to_scene(
    scene: &mut Scene,
    overlay: &LapseOverlay,
    camera: &Camera,
    width: f32,
    height: f32,
) {
    if !width.is_finite()
        || !height.is_finite()
        || width <= 0.0
        || height <= 0.0
        || !camera.yaw.is_finite()
        || !camera.pitch.is_finite()
        || !camera.dist.is_finite()
    {
        return;
    }
    for pocket in &overlay.pockets {
        if pocket.ring_3d.len() < 3 {
            continue;
        }
        let (strips, avg_depth) =
            project_polyline_clipped(camera, &pocket.ring_3d, width, height);
        if strips.is_empty() || !avg_depth.is_finite() {
            continue;
        }
        let Some(longest) = strips.iter().max_by_key(|s| s.len()) else {
            continue;
        };
        let centre = longest[0];
        if !centre[0].is_finite() || !centre[1].is_finite() {
            continue;
        }
        let label = format!("LAPSE DEAD-ZONE ({})", pocket.target_symbol);
        let mut drawings = Vec::with_capacity(strips.len() + 1);
        for strip in strips {
            if strip.len() >= 2 {
                drawings.push(Drawing::HexPath {
                    points: strip,
                    hex: pocket.color_hex,
                    alpha: 0.90,
                    width: 2.0,
                    dash: Some([4.0, 4.0]),
                });
            }
        }
        drawings.push(Drawing::Text {
            at: [centre[0], centre[1] - 10.0],
            text: label,
            ink: Ink::Ink,
            font: Font::Mono,
            size: 9.0,
            centered: true,
        });
        scene.items.push(SceneItem {
            target: None,
            depth: avg_depth,
            alpha: 0.90,
            centre,
            hit_radius: 0.0,
            drawings,
        });
    }
}

/// Project hollow `#6366f1` `lapse` dead-zone pockets onto the Dark Basalt Terrain `OrbitCamera` scene.
pub fn append_lapses_to_orbit_scene(
    scene: &mut Scene,
    overlay: &LapseOverlay,
    camera: &OrbitCamera,
    width: f32,
    height: f32,
) {
    if !width.is_finite()
        || !height.is_finite()
        || width <= 0.0
        || height <= 0.0
        || !camera.yaw.is_finite()
        || !camera.pitch.is_finite()
        || !camera.dist.is_finite()
        || !camera.target.iter().all(|v| v.is_finite())
    {
        return;
    }
    for pocket in &overlay.pockets {
        let mut pts_2d: Vec<[f32; 2]> = Vec::with_capacity(pocket.ring_3d.len());
        let mut depth_sum = 0.0_f64;
        for &p3 in &pocket.ring_3d {
            if let Some(proj) = project_target(camera, p3, width, height) {
                if proj.x.is_finite() && proj.y.is_finite() && proj.depth.is_finite() {
                    pts_2d.push([proj.x, proj.y]);
                    depth_sum += f64::from(proj.depth);
                }
            }
        }
        if pts_2d.len() < 3 {
            continue;
        }
        let avg_depth = (depth_sum / pts_2d.len() as f64) as f32;
        if !avg_depth.is_finite() {
            continue;
        }
        let centre = pts_2d[0];
        let label = format!("LAPSE DEAD-ZONE ({})", pocket.target_symbol);
        scene.items.push(SceneItem {
            target: None,
            depth: avg_depth,
            alpha: 0.90,
            centre,
            hit_radius: 0.0,
            drawings: vec![
                Drawing::HexPath {
                    points: pts_2d,
                    hex: pocket.color_hex,
                    alpha: 0.90,
                    width: 2.0,
                    dash: Some([4.0, 4.0]),
                },
                Drawing::Text {
                    at: [centre[0], centre[1] - 10.0],
                    text: label,
                    ink: Ink::Ink,
                    font: Font::Mono,
                    size: 9.0,
                    centered: true,
                },
            ],
        });
    }
}

/// Compile a headless `scry-lapse-overlay/1` DOM JSON digest from `summonr-lapse/1` JSON.
pub fn digest_lapses_json(raw: &str) -> Result<Value, String> {
    let records = parse_summonr_lapse_json(raw)?;
    let overlay = build_lapse_overlay(&records, None, MAX_LAPSE_POCKETS);
    Ok(overlay.to_json())
}

/// Pretty-printed headless `scry-lapse-overlay/1` DOM JSON digest.
pub fn digest_lapses_pretty(raw: &str) -> Result<String, String> {
    let v = digest_lapses_json(raw)?;
    Ok(serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()))
}
