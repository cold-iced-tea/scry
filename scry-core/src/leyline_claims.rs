//! Deliverable #1: Live Code-to-Claim Voronoi-to-Leyline Logarithmic Zoom.
//!
//! Ingests `leyline` claim statuses (`TRUE`, `FALSE` / `GLAMOUR`, `UNKNOWN`,
//! `DIRTY_SUSPENDED`) onto Voronoi lots/rooms so logarithmic zoom highlights
//! stale, suspended, or unknown claims distinctly on code geography.

use crate::repo::RepoAtlas;
use crate::scene::Ink;
use crate::voronoi::path_uid;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Hard cap on ingested `leyline` claims to prevent unbounded memory growth.
pub const MAX_LEYLINE_CLAIMS: usize = 4096;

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
            "FALSE" | "GLAMOUR" => Ok(Self::False),
            "UNKNOWN" => Ok(Self::Unknown),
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
/// Non-finite distances (`NaN`, `±Inf`) fail conservatively to macro LOD `0`.
pub fn log_zoom_lod(camera_dist: f32) -> u8 {
    if !camera_dist.is_finite() {
        return 0;
    }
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
    let arr = match &val {
        Value::Array(a) => a,
        Value::Object(raw_root) => {
            let root = crate::unwrap_summonr_envelope(raw_root)?;
            root.get("claims")
                .and_then(Value::as_array)
                .ok_or_else(|| "expected JSON array or object with `claims` array".to_string())?
        }
        _ => return Err("expected JSON array or object with `claims` array".to_string()),
    };

    if arr.len() > MAX_LEYLINE_CLAIMS {
        return Err(format!(
            "too many leyline claims: {} exceeds cap {}",
            arr.len(),
            MAX_LEYLINE_CLAIMS
        ));
    }

    let mut out = Vec::with_capacity(arr.len());
    let mut seen_claim_ids: BTreeSet<String> = BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("claim[{idx}] must be a JSON object"))?;
        let raw_claim_id = obj
            .get("claim_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("claim[{idx}] missing string `claim_id`"))?;
        crate::validate_safe_label(raw_claim_id, &format!("claim[{idx}].claim_id"))?;
        let claim_id = raw_claim_id.trim().to_string();
        if claim_id.is_empty() {
            return Err(format!("claim[{idx}] `claim_id` must not be empty"));
        }
        if !seen_claim_ids.insert(claim_id.clone()) {
            return Err(format!(
                "duplicate claim_id `{claim_id}` at claim[{idx}]"
            ));
        }
        let raw_symbol_id = obj
            .get("symbol_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("claim[{idx}] missing string `symbol_id`"))?;
        crate::validate_safe_label(raw_symbol_id, &format!("claim[{idx}].symbol_id"))?;
        let symbol_id = raw_symbol_id.trim().to_string();
        if symbol_id.is_empty() {
            return Err(format!("claim[{idx}] `symbol_id` must not be empty"));
        }
        if has_windows_drive_prefix(&symbol_id) {
            return Err(format!(
                "claim[{idx}] invalid `symbol_id` path: Windows drive path not allowed: `{symbol_id}`"
            ));
        }
        let sym_path_raw = symbol_id
            .split_once(':')
            .map(|(p, _)| p)
            .unwrap_or(&symbol_id);
        let norm_sym_path = if sym_path_raw.trim().is_empty() {
            String::new()
        } else {
            normalize_claim_path(sym_path_raw)
                .map_err(|e| format!("claim[{idx}] invalid `symbol_id` path: {e}"))?
        };
        let file_path = match obj.get("file_path") {
            Some(Value::Null) | None => {
                if norm_sym_path.is_empty() {
                    return Err(format!(
                        "claim[{idx}] missing `file_path` and `symbol_id` has empty path prefix"
                    ));
                }
                norm_sym_path
            }
            Some(v) => {
                let raw_fp = v
                    .as_str()
                    .ok_or_else(|| format!("claim[{idx}] `file_path` must be a string"))?;
                crate::validate_safe_label(raw_fp, &format!("claim[{idx}].file_path"))?;
                if raw_fp.trim().is_empty() {
                    return Err(format!("claim[{idx}] `file_path` must not be empty"));
                }
                normalize_claim_path(raw_fp)
                    .map_err(|e| format!("claim[{idx}] invalid `file_path`: {e}"))?
            }
        };
        let module_hint = match obj.get("module") {
            Some(Value::Null) | None => None,
            Some(v) => {
                let raw_mod = v
                    .as_str()
                    .ok_or_else(|| format!("claim[{idx}] `module` must be a string"))?;
                crate::validate_safe_label(raw_mod, &format!("claim[{idx}].module"))?;
                if raw_mod.trim().is_empty() {
                    return Err(format!("claim[{idx}] `module` must not be empty"));
                }
                let norm = normalize_claim_path(raw_mod)
                    .map_err(|e| format!("claim[{idx}] invalid `module`: {e}"))?;
                Some(norm)
            }
        };
        let status_str = obj
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("claim[{idx}] missing string `status`"))?;
        crate::validate_safe_label(status_str, &format!("claim[{idx}].status"))?;
        let status = LeylineClaimStatus::parse(status_str)?;
        let confidence = match obj.get("confidence") {
            Some(Value::Null) | None => None,
            Some(v) => {
                let c_f64 = v.as_f64().ok_or_else(|| {
                    format!("claim[{idx}] `confidence` must be a finite number in [0.0, 1.0]")
                })?;
                if !c_f64.is_finite() || !(0.0..=1.0).contains(&c_f64) {
                    return Err(format!(
                        "claim[{idx}] `confidence` must be a finite number in [0.0, 1.0], got {c_f64}"
                    ));
                }
                let c_f32 = c_f64 as f32;
                if !c_f32.is_finite() || !(0.0..=1.0).contains(&c_f32) {
                    return Err(format!(
                        "claim[{idx}] `confidence` out of finite f32 [0.0, 1.0] range: {c_f64}"
                    ));
                }
                let canonical = if c_f32 == 0.0 { 0.0 } else { c_f32 };
                Some(canonical)
            }
        };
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

fn has_windows_drive_prefix(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn normalize_claim_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("path contains NUL byte".to_string());
    }
    crate::validate_safe_label(raw, "claim path")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty path not allowed".to_string());
    }
    let replaced = trimmed.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(format!("absolute path not allowed: `{raw}`"));
    }
    if has_windows_drive_prefix(&replaced) {
        return Err(format!("Windows drive path not allowed: `{raw}`"));
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(format!("path traversal escapes root: `{raw}`"));
                }
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return Err(format!("degenerate path `{raw}` collapses to empty"));
    }
    if stack
        .first()
        .is_some_and(|first| has_windows_drive_prefix(first))
    {
        return Err(format!("Windows drive path not allowed: `{raw}`"));
    }
    Ok(stack.join("/"))
}

fn is_root_module_name(m: &str) -> bool {
    let trimmed = m.trim().replace('\\', "/");
    trimmed == "(root)"
        || (!trimmed.is_empty()
            && trimmed.split('/').all(|seg| seg.is_empty() || seg == ".")
            && trimmed.contains('.'))
}

fn sanitize_coord(v: f64) -> f64 {
    if !v.is_finite() || v == 0.0 {
        0.0
    } else {
        v
    }
}

fn sanitize_centroid(c: [f64; 2]) -> [f64; 2] {
    [sanitize_coord(c[0]), sanitize_coord(c[1])]
}

fn sanitize_non_neg_f32(v: f32) -> f32 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        v
    }
}

fn sanitize_confidence(v: f32) -> Option<f32> {
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        None
    } else if v == 0.0 {
        Some(0.0)
    } else {
        Some(v)
    }
}

fn match_path_to_module(path: &str, module_names: &[String]) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let mut best: Option<(&String, usize)> = None;
    for m in module_names {
        if is_root_module_name(m) {
            continue;
        }
        let Ok(nm) = normalize_claim_path(m) else {
            continue;
        };
        if nm.is_empty() {
            continue;
        }
        let prefix = format!("{nm}/");
        if (path == nm || path.starts_with(&prefix))
            && best.is_none_or(|(_, len)| nm.len() > len)
        {
            best = Some((m, nm.len()));
        }
    }
    if let Some((m, _)) = best {
        return Some(m.clone());
    }
    if !path.contains('/') {
        if let Some(root_mod) = module_names.iter().find(|m| is_root_module_name(m)) {
            return Some(root_mod.clone());
        }
    }
    None
}

fn match_claim_to_module(claim: &LeylineClaim, module_names: &[String]) -> String {
    let norm_file = normalize_claim_path(&claim.file_path).unwrap_or_default();
    let sym_path_raw = claim
        .symbol_id
        .split_once(':')
        .map(|(p, _)| p)
        .or_else(|| claim.symbol_id.contains('/').then_some(claim.symbol_id.as_str()));
    let norm_sym_path = sym_path_raw
        .and_then(|p| normalize_claim_path(p).ok())
        .unwrap_or_default();
    let norm_hint = claim
        .module_hint
        .as_deref()
        .and_then(|h| normalize_claim_path(h).ok())
        .filter(|s| !s.is_empty());

    // Strict ownership precedence: explicit `file_path` always wins over `symbol_id` prefixes
    // and advisory `module_hint`, so a longer `symbol_id` prefix or bare symbol name can never
    // hijack Voronoi lot ownership from `file_path`.
    if !norm_file.is_empty() {
        if let Some(m) = match_path_to_module(&norm_file, module_names) {
            return m;
        }
    } else if !norm_sym_path.is_empty() {
        if let Some(m) = match_path_to_module(&norm_sym_path, module_names) {
            return m;
        }
    }
    if let Some(hint) = norm_hint.as_deref() {
        if let Some(m) = module_names
            .iter()
            .find(|m| normalize_claim_path(m).ok().as_deref() == Some(hint))
        {
            return m.clone();
        }
    }
    norm_hint
        .or_else(|| {
            norm_file
                .split('/')
                .next()
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .or_else(|| {
            norm_sym_path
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

    // Deduplicate duplicate claim_ids fail-closed (retaining highest-severity status)
    // in case a direct Rust caller supplies contradictory duplicate claim_ids.
    let mut dedup_claims: BTreeMap<String, LeylineClaim> = BTreeMap::new();
    for c in claims {
        let mut clean = c.clone();
        clean.confidence = clean.confidence.and_then(sanitize_confidence);
        let key = clean.claim_id.trim().to_string();
        match dedup_claims.get_mut(&key) {
            Some(existing) => {
                if clean.status.severity_rank() > existing.status.severity_rank() {
                    *existing = clean;
                }
            }
            None => {
                dedup_claims.insert(key, clean);
            }
        }
    }
    let total_claims = dedup_claims.len();

    let mut grouped: BTreeMap<String, Vec<LeylineClaim>> = BTreeMap::new();
    for c in dedup_claims.into_values() {
        let m = match_claim_to_module(&c, &module_names);
        grouped.entry(m).or_default().push(c);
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
        let centroid = sanitize_centroid(cell_by_uid.get(&uid).copied().unwrap_or([0.0, 0.0]));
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
        camera_dist: sanitize_non_neg_f32(camera_dist),
        zoom_lod_tier,
        overlays,
        total_claims,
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
                    "centroid": sanitize_centroid(o.centroid),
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
            "camera_dist": sanitize_non_neg_f32(self.camera_dist),
            "zoom_lod_tier": self.zoom_lod_tier,
            "total_claims": self.total_claims,
            "attention_lots": self.attention_lots,
            "lots": lots,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::parse_git_numstat;

    fn sample_auth_atlas() -> RepoAtlas {
        let raw = "\
COMMIT|deadbeef|1700000000|init
120\t0\tcrates/auth/src/lib.rs
200\t0\tcrates/core/src/lib.rs
";
        parse_git_numstat("sample", ".", raw)
    }

    #[test]
    fn bb_r5_0001_match_claim_to_module_normalizes_dot_slash_backslashes_and_dotdot() {
        let atlas = sample_auth_atlas();
        let claims = vec![
            LeylineClaim {
                claim_id: "c1".into(),
                symbol_id: "./crates/auth/src/lib.rs:verify".into(),
                file_path: "./crates/auth/src/lib.rs".into(),
                module_hint: None,
                status: LeylineClaimStatus::False,
                confidence: Some(0.9),
            },
            LeylineClaim {
                claim_id: "c2".into(),
                symbol_id: r".\crates\auth\src\..\src\token.rs:check".into(),
                file_path: r".\crates\auth\src\..\src\token.rs".into(),
                module_hint: None,
                status: LeylineClaimStatus::DirtySuspended,
                confidence: Some(0.5),
            },
            LeylineClaim {
                claim_id: "c3".into(),
                symbol_id: "./unlisted/src/lib.rs:foo".into(),
                file_path: "./unlisted/src/lib.rs".into(),
                module_hint: None,
                status: LeylineClaimStatus::Unknown,
                confidence: None,
            },
        ];

        let proj = project_claims_onto_voronoi(&atlas, &claims, 420.0);
        assert!(
            proj.overlays.iter().all(|o| o.module_name != "."),
            "normalized claims must never bucket onto a bogus `.` lot: {:?}",
            proj.overlays
        );
        let auth = proj
            .overlays
            .iter()
            .find(|o| o.module_name == "crates/auth")
            .expect("claims must attach to crates/auth");
        assert_eq!(auth.false_count, 1);
        assert_eq!(auth.dirty_suspended_count, 1);
        assert_eq!(auth.dominant_status, LeylineClaimStatus::False);
        assert!(auth.needs_attention);

        let unlisted = proj
            .overlays
            .iter()
            .find(|o| o.module_name == "unlisted")
            .expect("unmatched ./unlisted path must fall back to `unlisted`, not `.`");
        assert_eq!(unlisted.unknown_count, 1);
    }

    #[test]
    fn bb_r10_0002_rejects_traversal_empty_ids_bad_confidence_and_nan_zoom() {
        // 1. Escaping `..` traversal and absolute paths must fail closed.
        for bad_path in [
            "../../../etc/passwd",
            "../../src/lib.rs",
            "crates/../../etc/passwd",
            "/etc/passwd",
            r"\etc\passwd",
        ] {
            let payload = serde_json::json!([{
                "claim_id": "c1",
                "symbol_id": "crates/auth/src/lib.rs:verify",
                "file_path": bad_path,
                "status": "FALSE"
            }])
            .to_string();
            assert!(
                ingest_leyline_claims_json(&payload).is_err(),
                "expected escaping/absolute file_path `{bad_path}` to be rejected"
            );
        }

        // Escaping `..` in symbol_id path prefix or module hint must also fail closed.
        assert!(ingest_leyline_claims_json(
            r#"[{"claim_id":"c1","symbol_id":"../../src/lib.rs:f","status":"FALSE"}]"#
        )
        .is_err());
        assert!(ingest_leyline_claims_json(
            r#"[{"claim_id":"c1","symbol_id":"src/lib.rs:f","module":"../outside","status":"FALSE"}]"#
        )
        .is_err());

        // 2. Empty or whitespace-only claim_id / symbol_id must fail closed.
        assert!(ingest_leyline_claims_json(
            r#"[{"claim_id":"","symbol_id":"src/lib.rs:f","status":"FALSE"}]"#
        )
        .is_err());
        assert!(ingest_leyline_claims_json(
            r#"[{"claim_id":"   ","symbol_id":"src/lib.rs:f","status":"FALSE"}]"#
        )
        .is_err());
        assert!(ingest_leyline_claims_json(
            r#"[{"claim_id":"c1","symbol_id":"","status":"FALSE"}]"#
        )
        .is_err());
        assert!(ingest_leyline_claims_json(
            r#"[{"claim_id":"c1","symbol_id":"   ","status":"FALSE"}]"#
        )
        .is_err());

        // 3. Confidence outside [0.0, 1.0] or overflowing f32 (1e40 -> Inf) must fail closed.
        for bad_conf in [r#"1e40"#, r#"-0.01"#, r#"1.01"#, r#""0.5""#] {
            let payload = format!(
                r#"[{{"claim_id":"c1","symbol_id":"crates/auth/src/lib.rs:f","status":"FALSE","confidence":{bad_conf}}}]"#
            );
            assert!(
                ingest_leyline_claims_json(&payload).is_err(),
                "expected invalid confidence `{bad_conf}` to be rejected"
            );
        }

        // Valid in-repo `..` normalization and valid confidence in [0.0, 1.0] still succeed.
        let ok_claims = ingest_leyline_claims_json(
            r#"[{"claim_id":"c1","symbol_id":"crates/auth/src/lib.rs:f","file_path":"./crates/auth/src/../src/lib.rs","status":"FALSE","confidence":0.75}]"#,
        )
        .expect("valid claim must succeed");
        assert_eq!(ok_claims[0].file_path, "crates/auth/src/lib.rs");
        assert_eq!(ok_claims[0].confidence, Some(0.75));

        // 4. Non-finite camera distance must map conservatively to macro LOD 0.
        assert_eq!(log_zoom_lod(f32::NAN), 0);
        assert_eq!(log_zoom_lod(f32::INFINITY), 0);
        assert_eq!(log_zoom_lod(f32::NEG_INFINITY), 0);
        let atlas = sample_auth_atlas();
        let proj = project_claims_onto_voronoi(&atlas, &ok_claims, f32::NAN);
        assert_eq!(proj.zoom_lod_tier, 0);
        assert!(proj.overlays.iter().all(|o| o.room_claims.is_empty()));
        assert!(proj.to_json()["camera_dist"].is_f64());
    }

    #[test]
    fn bb_r17_0003_rejects_bidi_drive_dot_collapse_dup_claims_and_module_hint_spoof() {
        // 1. ANSI ESC, BiDi, and ZWSP characters in claim_id / symbol_id / file_path / module fail closed.
        for bad_payload in [
            serde_json::json!([{"claim_id":"c1\x1b[31m","symbol_id":"crates/auth/src/lib.rs:f","status":"FALSE"}]),
            serde_json::json!([{"claim_id":"c1","symbol_id":"crates/auth/src/lib.rs:\u{202E}f","status":"FALSE"}]),
            serde_json::json!([{"claim_id":"c1","symbol_id":"crates/auth/src/lib.rs:f","file_path":"crates/auth/\u{200B}lib.rs","status":"FALSE"}]),
            serde_json::json!([{"claim_id":"c1","symbol_id":"crates/auth/src/lib.rs:f","module":"crates/auth\u{202E}","status":"FALSE"}]),
        ] {
            assert!(
                ingest_leyline_claims_json(&bad_payload.to_string()).is_err(),
                "expected control/BiDi/ZWSP payload to fail closed: {bad_payload}"
            );
        }

        // 2. Windows drive-letter paths and degenerate `.` / `./.` / `a/..` collapse fail closed.
        for bad_path in [
            "C:/etc/passwd",
            r"C:\etc\passwd",
            "./D:/secret.rs",
            "a/../E:/secret.rs",
            ".",
            "./.",
            "a/..",
        ] {
            let fp_payload = serde_json::json!([{
                "claim_id": "c1",
                "symbol_id": "crates/auth/src/lib.rs:verify",
                "file_path": bad_path,
                "status": "FALSE"
            }])
            .to_string();
            assert!(
                ingest_leyline_claims_json(&fp_payload).is_err(),
                "expected bad file_path `{bad_path}` to be rejected"
            );

            let mod_payload = serde_json::json!([{
                "claim_id": "c1",
                "symbol_id": "crates/auth/src/lib.rs:verify",
                "module": bad_path,
                "status": "FALSE"
            }])
            .to_string();
            assert!(
                ingest_leyline_claims_json(&mod_payload).is_err(),
                "expected bad module `{bad_path}` to be rejected"
            );
        }

        // 3. Duplicate / contradictory claim_ids fail closed in ingest_leyline_claims_json.
        let dup_payload = serde_json::json!([
            {"claim_id":"dup-1","symbol_id":"crates/auth/src/lib.rs:verify","status":"TRUE"},
            {"claim_id":"dup-1","symbol_id":"crates/auth/src/lib.rs:verify","status":"FALSE"}
        ])
        .to_string();
        assert!(
            ingest_leyline_claims_json(&dup_payload).is_err(),
            "duplicate claim_id must fail closed"
        );

        // 4. Direct Rust projection also deduplicates duplicate claim_ids fail-closed (keeping FALSE).
        let atlas = sample_auth_atlas();
        let dup_struct_claims = vec![
            LeylineClaim {
                claim_id: "dup-1".into(),
                symbol_id: "crates/auth/src/lib.rs:verify".into(),
                file_path: "crates/auth/src/lib.rs".into(),
                module_hint: None,
                status: LeylineClaimStatus::True,
                confidence: None,
            },
            LeylineClaim {
                claim_id: "dup-1".into(),
                symbol_id: "crates/auth/src/lib.rs:verify".into(),
                file_path: "crates/auth/src/lib.rs".into(),
                module_hint: None,
                status: LeylineClaimStatus::False,
                confidence: None,
            },
        ];
        let dedup_proj = project_claims_onto_voronoi(&atlas, &dup_struct_claims, 420.0);
        assert_eq!(dedup_proj.total_claims, 1);
        let auth_dedup = dedup_proj
            .overlays
            .iter()
            .find(|o| o.module_name == "crates/auth")
            .unwrap();
        assert_eq!(auth_dedup.false_count, 1);
        assert_eq!(auth_dedup.true_count, 0);

        // 5. Advisory module_hint MUST NOT redirect a FALSE claim for crates/auth/src/lib.rs onto crates/core.
        let spoof_claims = ingest_leyline_claims_json(
            r#"[{"claim_id":"c-spoof","symbol_id":"crates/auth/src/lib.rs:verify","file_path":"crates/auth/src/lib.rs","module":"crates/core","status":"FALSE"}]"#,
        )
        .expect("claim with advisory module hint should parse");
        let spoof_proj = project_claims_onto_voronoi(&atlas, &spoof_claims, 420.0);
        let auth_lot = spoof_proj
            .overlays
            .iter()
            .find(|o| o.module_name == "crates/auth")
            .expect("FALSE claim for crates/auth/src/lib.rs must land on crates/auth, not crates/core");
        assert_eq!(auth_lot.false_count, 1);
        assert!(
            spoof_proj
                .overlays
                .iter()
                .all(|o| o.module_name != "crates/core"),
            "spoofed module_hint must not misattribute crates/auth claim to crates/core"
        );
    }

    #[test]
    fn bb_r24_0003_file_path_precedence_root_dot_module_and_float_sanitization() {
        // 1. Longer symbol_id prefix must NOT hijack ownership from explicit file_path.
        let module_names = vec![
            ".".to_string(),
            "crates/auth".to_string(),
            "crates/billing/deep/sub".to_string(),
            "core".to_string(),
        ];
        let hijack_claim = LeylineClaim {
            claim_id: "c-hijack".into(),
            symbol_id: "crates/billing/deep/sub/mod.rs:fn".into(),
            file_path: "crates/auth/src/lib.rs".into(),
            module_hint: None,
            status: LeylineClaimStatus::False,
            confidence: Some(0.9),
        };
        assert_eq!(
            match_claim_to_module(&hijack_claim, &module_names),
            "crates/auth",
            "explicit file_path must take strict precedence over longer symbol_id prefix"
        );

        // 2. Bare symbol_id matching a module name must NOT hijack ownership.
        let bare_sym_with_file = LeylineClaim {
            claim_id: "c-bare".into(),
            symbol_id: "core".into(),
            file_path: "unlisted/src/lib.rs".into(),
            module_hint: None,
            status: LeylineClaimStatus::DirtySuspended,
            confidence: None,
        };
        assert_eq!(
            match_claim_to_module(&bare_sym_with_file, &module_names),
            "unlisted",
            "bare symbol_id matching a module name must not hijack explicit file_path"
        );
        let bare_sym_no_file = LeylineClaim {
            claim_id: "c-bare-empty".into(),
            symbol_id: "core".into(),
            file_path: String::new(),
            module_hint: None,
            status: LeylineClaimStatus::Unknown,
            confidence: None,
        };
        assert_eq!(
            match_claim_to_module(&bare_sym_no_file, &module_names),
            "root",
            "bare symbol_id without ':' or '/' must not match a module directory"
        );

        // 3. Repo-root "." module matches root-level files cleanly.
        let root_file_claim = LeylineClaim {
            claim_id: "c-root".into(),
            symbol_id: "lib.rs:main".into(),
            file_path: "lib.rs".into(),
            module_hint: None,
            status: LeylineClaimStatus::False,
            confidence: Some(1.0),
        };
        assert_eq!(
            match_claim_to_module(&root_file_claim, &module_names),
            ".",
            "root-level file must match repo-root '.' module"
        );

        // 4. confidence = -0.0 canonicalizes to +0.0 (never negative zero).
        let neg_zero_claims = ingest_leyline_claims_json(
            r#"[{"claim_id":"c-nz","symbol_id":"crates/auth/src/lib.rs:f","status":"FALSE","confidence":-0.0}]"#,
        )
        .expect("-0.0 confidence should normalize to +0.0");
        let conf = neg_zero_claims[0].confidence.expect("confidence present");
        assert_eq!(conf.to_bits(), 0.0_f32.to_bits(), "confidence -0.0 must canonicalize to +0.0");

        // 5. Non-finite centroids and negative / -0.0 camera_dist sanitize cleanly in projection & to_json.
        let mut atlas = sample_auth_atlas();
        if let Some(cell) = atlas.voronoi_cells.first_mut() {
            cell.centroid = [f64::NAN, -0.0];
        }
        let proj_neg = project_claims_onto_voronoi(&atlas, &neg_zero_claims, -500.0);
        assert_eq!(proj_neg.camera_dist.to_bits(), 0.0_f32.to_bits());
        let json_neg = proj_neg.to_json();
        assert_eq!(json_neg["camera_dist"].as_f64(), Some(0.0));
        assert!(
            !json_neg["camera_dist"].to_string().starts_with('-'),
            "camera_dist must never serialize as negative or -0.0: {}",
            json_neg["camera_dist"]
        );
        for lot in json_neg["lots"].as_array().unwrap() {
            let centroid = lot["centroid"].as_array().unwrap();
            assert_eq!(centroid.len(), 2);
            for coord in centroid {
                assert!(
                    coord.is_f64(),
                    "centroid coordinate must never serialize as JSON null: {lot}"
                );
                assert!(
                    !coord.to_string().starts_with("-0"),
                    "centroid coordinate must canonicalize -0.0 to +0.0: {lot}"
                );
            }
        }

        // Direct struct construction with NaN/Inf/-0.0 centroid and -0.0 camera_dist also sanitizes in to_json.
        let direct = VoronoiClaimProjection {
            camera_dist: -0.0,
            zoom_lod_tier: 2,
            overlays: vec![VoronoiClaimOverlay {
                module_name: ".".into(),
                cell_uid: path_uid("."),
                centroid: [f64::INFINITY, f64::NAN],
                true_count: 0,
                false_count: 1,
                unknown_count: 0,
                dirty_suspended_count: 0,
                dominant_status: LeylineClaimStatus::False,
                highlight_ink: Ink::Rubric,
                needs_attention: true,
                room_claims: Vec::new(),
            }],
            total_claims: 1,
            attention_lots: 1,
        };
        let direct_json = direct.to_json();
        assert_eq!(direct_json["camera_dist"].to_string(), "0.0");
        assert_eq!(direct_json["lots"][0]["centroid"], serde_json::json!([0.0, 0.0]));
    }
}
