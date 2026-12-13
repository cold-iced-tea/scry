//! Deliverable #1: Live Code-to-Claim Voronoi-to-Leyline Logarithmic Zoom.
//!
//! Ingests `leyline` claim statuses (`TRUE`, `FALSE`, `UNKNOWN` / `Glamour`,
//! `DIRTY_SUSPENDED`) onto Voronoi lots/rooms so logarithmic zoom highlights
//! stale, suspended, or unknown claims distinctly on code geography.

use crate::repo::RepoAtlas;
use crate::scene::Ink;
use crate::voronoi::path_uid;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Verification state of a `leyline` semantic claim attached to a code symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeylineClaimStatus {
    True,
    Unknown,
    DirtySuspended,
    False,
}

impl LeylineClaimStatus {
    /// Parse a claim status string (`TRUE`, `FALSE`, `UNKNOWN`, `GLAMOUR`, `DIRTY_SUSPENDED`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TRUE" => Ok(Self::True),
            "FALSE" => Ok(Self::False),
            "UNKNOWN" | "GLAMOUR" => Ok(Self::Unknown),
            "DIRTY_SUSPENDED" | "DIRTY-SUSPENDED" => Ok(Self::DirtySuspended),
            other => Err(format!("unknown leyline claim status: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::True => "TRUE",
            Self::False => "FALSE",
            Self::Unknown => "UNKNOWN",
            Self::DirtySuspended => "DIRTY_SUSPENDED",
        }
    }

    /// Higher rank means higher urgency when aggregating multiple claims on a Voronoi lot.
    pub fn severity_rank(&self) -> u8 {
        match self {
            Self::True => 0,
            Self::Unknown => 1,
            Self::DirtySuspended => 2,
            Self::False => 3,
        }
    }

    /// Whether this claim is stale, suspended, unknown, or falsified and needs distinct highlighting.
    pub fn needs_attention(&self) -> bool {
        !matches!(self, Self::True)
    }

    /// Distinct palette ink for Voronoi lot / room rendering.
    pub fn ink(&self) -> Ink {
        match self {
            Self::True => Ink::Ink2,
            Self::Unknown => Ink::Violet,
            Self::DirtySuspended => Ink::ApricotBright,
            Self::False => Ink::Rubric,
        }
    }
}

/// A single `leyline` claim anchored to a symbol and file path.
#[derive(Debug, Clone, PartialEq)]
pub struct LeylineClaim {
    pub claim_id: String,
    pub symbol_id: String,
    pub file_path: String,
    pub module_hint: Option<String>,
    pub status: LeylineClaimStatus,
    pub confidence: Option<f32>,
}

/// Aggregated claim overlay projected onto a single Voronoi cell / module lot.
#[derive(Debug, Clone, PartialEq)]
pub struct VoronoiClaimOverlay {
    pub module_name: String,
    pub cell_uid: u64,
    pub centroid: [f64; 2],
    pub true_count: usize,
    pub false_count: usize,
    pub unknown_count: usize,
    pub dirty_suspended_count: usize,
    pub dominant_status: LeylineClaimStatus,
    pub highlight_ink: Ink,
    pub needs_attention: bool,
    /// Room-level symbol claims revealed at close logarithmic zoom (`lod >= 2`).
    pub room_claims: Vec<LeylineClaim>,
}

/// Full Voronoi-to-Leyline projection at a given logarithmic camera distance.
#[derive(Debug, Clone, PartialEq)]
pub struct VoronoiClaimProjection {
    pub camera_dist: f32,
    /// Logarithmic zoom tier: `0` = macro lot, `1` = crate neighborhood, `2` = room/symbol LOD.
    pub zoom_lod_tier: u8,
    pub overlays: Vec<VoronoiClaimOverlay>,
    pub total_claims: usize,
    pub attention_lots: usize,
}

/// Compute logarithmic zoom level (`0` macro, `1` mid, `2` room/symbol close-up) from camera distance.
pub fn log_zoom_lod(camera_dist: f32) -> u8 {
    let d = camera_dist.max(1.0);
    let log_d = d.ln();
    // dist <= ~550 (ln ~ 6.31) -> room/symbol LOD 2
    // dist <= ~1400 (ln ~ 7.24) -> neighborhood LOD 1
    // dist > 1400 -> macro Voronoi lot LOD 0
    if log_d <= 6.35 {
        2
    } else if log_d <= 7.25 {
        1
    } else {
        0
    }
}

/// Parse `leyline` claims JSON (accepts either a JSON array or `{"claims": [...]}`).
pub fn ingest_leyline_claims_json(raw: &str) -> Result<Vec<LeylineClaim>, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid leyline claims JSON: {e}"))?;
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val.get("claims").and_then(Value::as_array) {
        a
    } else {
        return Err("expected JSON array or object with `claims` array".to_string());
    };

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("claim[{idx}] must be a JSON object"))?;
        let claim_id = obj
            .get("claim_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("claim[{idx}] missing string `claim_id`"))?
            .to_string();
        let symbol_id = obj
            .get("symbol_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("claim[{idx}] missing string `symbol_id`"))?
            .to_string();
        let file_path = obj
            .get("file_path")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| {
                symbol_id
                    .split_once(':')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default()
            });
        let module_hint = obj
            .get("module")
            .and_then(Value::as_str)
            .map(String::from);
        let status_str = obj
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("claim[{idx}] missing string `status`"))?;
        let status = LeylineClaimStatus::parse(status_str)?;
        let confidence = obj
            .get("confidence")
            .and_then(Value::as_f64)
            .map(|c| c as f32);
        out.push(LeylineClaim {
            claim_id,
            symbol_id,
            file_path,
            module_hint,
            status,
            confidence,
        });
    }
    Ok(out)
}

fn match_claim_to_module(claim: &LeylineClaim, module_names: &[String]) -> String {
    if let Some(hint) = &claim.module_hint {
        if let Some(m) = module_names.iter().find(|m| *m == hint) {
            return m.clone();
        }
    }
    // Longest prefix match on file_path -> module_name
    let mut best: Option<&String> = None;
    for m in module_names {
        if (claim.file_path == *m
            || claim.file_path.starts_with(&format!("{m}/"))
            || claim.symbol_id.starts_with(&format!("{m}/")))
            && best.is_none_or(|b| m.len() > b.len())
        {
            best = Some(m);
        }
    }
    if let Some(m) = best {
        return m.clone();
    }
    claim
        .module_hint
        .clone()
        .or_else(|| {
            claim
                .file_path
                .split('/')
                .next()
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| "root".to_string())
}

/// Project `leyline` claims onto `RepoAtlas` Voronoi cells with logarithmic zoom LOD.
pub fn project_claims_onto_voronoi(
    atlas: &RepoAtlas,
    claims: &[LeylineClaim],
    camera_dist: f32,
) -> VoronoiClaimProjection {
    let zoom_lod_tier = log_zoom_lod(camera_dist);
    let module_names: Vec<String> = atlas
        .frames
        .last()
        .map(|f| f.modules.iter().map(|m| m.name.clone()).collect())
        .unwrap_or_default();

    let cell_by_uid: BTreeMap<u64, [f64; 2]> = atlas
        .voronoi_cells
        .iter()
        .map(|c| (c.uid, c.centroid))
        .collect();

    let mut grouped: BTreeMap<String, Vec<LeylineClaim>> = BTreeMap::new();
    for c in claims {
        let m = match_claim_to_module(c, &module_names);
        grouped.entry(m).or_default().push(c.clone());
    }

    let mut overlays = Vec::with_capacity(grouped.len());
    for (module_name, mut mod_claims) in grouped {
        mod_claims.sort_by(|a, b| {
            b.status
                .severity_rank()
                .cmp(&a.status.severity_rank())
                .then_with(|| a.claim_id.cmp(&b.claim_id))
        });

        let mut true_count = 0;
        let mut false_count = 0;
        let mut unknown_count = 0;
        let mut dirty_suspended_count = 0;
        let mut dominant = LeylineClaimStatus::True;

        for c in &mod_claims {
            match c.status {
                LeylineClaimStatus::True => true_count += 1,
                LeylineClaimStatus::False => false_count += 1,
                LeylineClaimStatus::Unknown => unknown_count += 1,
                LeylineClaimStatus::DirtySuspended => dirty_suspended_count += 1,
            }
            if c.status.severity_rank() > dominant.severity_rank() {
                dominant = c.status;
            }
        }

        let uid = path_uid(&module_name);
        let centroid = cell_by_uid.get(&uid).copied().unwrap_or([0.0, 0.0]);
        let room_claims = if zoom_lod_tier >= 2 {
            mod_claims
        } else {
            Vec::new()
        };

        overlays.push(VoronoiClaimOverlay {
            module_name,
            cell_uid: uid,
            centroid,
            true_count,
            false_count,
            unknown_count,
            dirty_suspended_count,
            dominant_status: dominant,
            highlight_ink: dominant.ink(),
            needs_attention: dominant.needs_attention(),
            room_claims,
        });
    }

    // Deterministic sort: highest severity first, then module name.
    overlays.sort_by(|a, b| {
        b.dominant_status
            .severity_rank()
            .cmp(&a.dominant_status.severity_rank())
            .then_with(|| a.module_name.cmp(&b.module_name))
    });

    let attention_lots = overlays.iter().filter(|o| o.needs_attention).count();
    VoronoiClaimProjection {
        camera_dist,
        zoom_lod_tier,
        overlays,
        total_claims: claims.len(),
        attention_lots,
    }
}

impl VoronoiClaimProjection {
    pub fn to_json(&self) -> Value {
        let lots: Vec<Value> = self
            .overlays
            .iter()
            .map(|o| {
                let rooms: Vec<Value> = o
                    .room_claims
                    .iter()
                    .map(|c| {
                        json!({
                            "claim_id": c.claim_id,
                            "symbol_id": c.symbol_id,
                            "status": c.status.as_str(),
                            "needs_attention": c.status.needs_attention(),
                        })
                    })
                    .collect();
                json!({
                    "module": o.module_name,
                    "cell_uid": o.cell_uid,
                    "centroid": o.centroid,
                    "dominant_status": o.dominant_status.as_str(),
                    "needs_attention": o.needs_attention,
                    "counts": {
                        "TRUE": o.true_count,
                        "FALSE": o.false_count,
                        "UNKNOWN": o.unknown_count,
                        "DIRTY_SUSPENDED": o.dirty_suspended_count,
                    },
                    "room_claims": rooms,
                })
            })
            .collect();
        json!({
            "camera_dist": self.camera_dist,
            "zoom_lod_tier": self.zoom_lod_tier,
            "total_claims": self.total_claims,
            "attention_lots": self.attention_lots,
            "lots": lots,
        })
    }
}
