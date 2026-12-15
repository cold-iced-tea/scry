//! Wave 3 Pitch #4: Rising-Strain Amber `fault`-Lines on Dark Basalt Terrain (`leyline-strain/1`).
//!
//! Plain Engineering Twins:
//! - `fault` = rising-strain precursor fault-line on `scry` terrain (precursor stress, distinct from broken `glamour`)
//! - `strain` = rolling precursor stress score bound to `aspect` / symbol hashes
//! - `tremor` = near-miss precursor tag on a passing run (0-mana envelope violation that did not fail the run)
//!
//! Enforces:
//! - Distinct `SeverityKind::FaultPrecursor` (amber) vs `SeverityKind::GlamourBroken` (crimson/broken)
//!   so precursor stress is never conflated with broken failures (P4-T4).
//! - Rejection of non-finite floats (`NaN` / `Inf`) and strict `[0.0, 1.0]` clamping of `strain`.
//! - Hard `MAX_FAULT_LINES = 64` cap with deterministic sorting before truncation.
//! - Zero GPUI / windowing dependencies.

use crate::repo::RepoAtlas;
use crate::scene::{Drawing, Font, Ink, Scene, SceneItem};
use crate::space::{project_polyline_clipped, project_target, Camera, OrbitCamera, PLAIN_Y};
use crate::voronoi::path_uid;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

pub const LEYLINE_STRAIN_FORMAT: &str = "leyline-strain/1";
pub const SCRY_FAULT_LINES_FORMAT: &str = "scry-fault-lines/1";

/// Hard upper bound on rendered/emitted fault-lines to prevent rendering/DOM DoS (P4-T4).
pub const MAX_FAULT_LINES: usize = 64;

/// Maximum raw UTF-8 byte length of an `@aspect` string passed to `marain::decode_aspect_line` (T3).
/// Checked on the untrimmed input before trimming; any longer string bypasses the decoder and
/// falls back to [`AspectKey::Raw`] (with trimmed raw payload).
pub const MAX_ASPECT_DECODE_BYTES: usize = marain::limits::MAX_ASPECT_COMPACT_BYTES;

/// Semantic grouping key for an `@aspect` digest string.
///
/// Valid v0.3 or Marain-1 `@aspect` lines decode to [`AspectKey::Decoded`] and compare
/// by full `AspectDigest` value equality (`sigils`, `taint`, `motifs`, `truncated`).
/// Unparseable or over-cap strings fall back to [`AspectKey::Raw`] (trimmed).
/// A `Decoded` key never equals a `Raw` key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AspectKey {
    Decoded(marain::AspectDigest),
    Raw(String),
}

impl Hash for AspectKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        match self {
            Self::Decoded(d) => {
                let marain::AspectDigest {
                    sigils,
                    taint,
                    motifs,
                    truncated,
                } = d;
                sigils.hash(state);
                taint.hash(state);
                motifs.hash(state);
                truncated.hash(state);
            }
            Self::Raw(s) => s.hash(state),
        }
    }
}

impl PartialOrd for AspectKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AspectKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Decoded(a), Self::Decoded(b)) => {
                let marain::AspectDigest {
                    sigils: a_sigils,
                    taint: a_taint,
                    motifs: a_motifs,
                    truncated: a_truncated,
                } = a;
                let marain::AspectDigest {
                    sigils: b_sigils,
                    taint: b_taint,
                    motifs: b_motifs,
                    truncated: b_truncated,
                } = b;
                a_sigils
                    .cmp(b_sigils)
                    .then_with(|| a_taint.cmp(b_taint))
                    .then_with(|| a_motifs.cmp(b_motifs))
                    .then_with(|| a_truncated.cmp(b_truncated))
            }
            (Self::Decoded(_), Self::Raw(_)) => Ordering::Less,
            (Self::Raw(_), Self::Decoded(_)) => Ordering::Greater,
            (Self::Raw(a), Self::Raw(b)) => a.cmp(b),
        }
    }
}

fn aspect_key_with_decoder<F, E>(s: &str, decode: F) -> AspectKey
where
    F: FnOnce(&str) -> Result<marain::AspectDigest, E>,
{
    let trimmed = s.trim();
    if s.len() <= MAX_ASPECT_DECODE_BYTES {
        if let Ok(digest) = decode(trimmed) {
            return AspectKey::Decoded(digest);
        }
    }
    AspectKey::Raw(trimmed.to_string())
}

/// Decode an `@aspect` digest string into a value-comparable [`AspectKey`].
///
/// - Caps raw untrimmed input length at [`MAX_ASPECT_DECODE_BYTES`] before trimming or
///   invoking the decoder (T3); over-cap strings never reach `marain` and fall back to
///   [`AspectKey::Raw`] (trimmed).
/// - Accepts both v0.3 and Marain-1 `@aspect` lines via [`marain::decode_aspect_line`] (T4).
/// - Falls back to [`AspectKey::Raw`] when decoding fails (T2); decoded and raw keys
///   never compare equal.
pub fn aspect_key(s: &str) -> AspectKey {
    aspect_key_with_decoder(s, |trimmed| {
        assert!(
            s.len() <= MAX_ASPECT_DECODE_BYTES && trimmed.len() <= MAX_ASPECT_DECODE_BYTES,
            "over-cap aspect string (raw {} bytes, trimmed {} bytes > {MAX_ASPECT_DECODE_BYTES}) must not reach marain::decode_aspect_line",
            s.len(),
            trimmed.len()
        );
        marain::decode_aspect_line(trimmed)
    })
}

/// Amber fracture color for rising-strain precursor `fault`-lines (distinct from broken `glamour`).
pub const AMBER_FAULT_HEX: u32 = 0xf59e0b;

/// Crimson/rubric color for broken `glamour` failures (distinct from amber `fault` precursors).
pub const GLAMOUR_BROKEN_HEX: u32 = 0xe11d48;

/// Direction of rolling precursor `strain` over recent passing runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrainTrend {
    Rising,
    Steady,
    Cooling,
}

impl StrainTrend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rising => "rising",
            Self::Steady => "steady",
            Self::Cooling => "cooling",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rising" => Ok(Self::Rising),
            "steady" => Ok(Self::Steady),
            "cooling" => Ok(Self::Cooling),
            other => Err(format!(
                "invalid strain trend `{other}` (expected rising|steady|cooling)"
            )),
        }
    }

    fn sort_priority(&self) -> u8 {
        match self {
            Self::Rising => 3,
            Self::Steady => 2,
            Self::Cooling => 1,
        }
    }
}

/// Explicit severity classification preventing `fault` vs `glamour` conflation (P4-T4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeverityKind {
    /// Rising-strain amber precursor `fault`-line on passing runs (not a failure).
    FaultPrecursor,
    /// Concrete broken `glamour` failure (counterexample or invariant violation).
    GlamourBroken,
}

impl SeverityKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FaultPrecursor => "fault_precursor",
            Self::GlamourBroken => "glamour_broken",
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::FaultPrecursor => "[fault:amber]",
            Self::GlamourBroken => "[glamour:broken]",
        }
    }

    pub fn color_hex(&self) -> u32 {
        match self {
            Self::FaultPrecursor => AMBER_FAULT_HEX,
            Self::GlamourBroken => GLAMOUR_BROKEN_HEX,
        }
    }

    pub fn ink(&self) -> Ink {
        match self {
            Self::FaultPrecursor => Ink::ApricotBright,
            Self::GlamourBroken => Ink::Rubric,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fault" | "fault_precursor" | "precursor" => Ok(Self::FaultPrecursor),
            "glamour" | "glamour_broken" | "broken" => Ok(Self::GlamourBroken),
            other => Err(format!(
                "invalid severity kind `{other}` (expected fault_precursor|glamour_broken)"
            )),
        }
    }

    fn sort_priority(&self) -> u8 {
        match self {
            Self::GlamourBroken => 2,
            Self::FaultPrecursor => 1,
        }
    }
}

/// Summary of near-miss `tremor` precursor tags attached to a `strain` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TremorSummary {
    pub kind: String,
    pub count: u64,
    pub summary: Option<String>,
}

/// Single parsed `leyline-strain/1` record.
#[derive(Debug, Clone, PartialEq)]
pub struct StrainRecord {
    pub aspect_digest: String,
    pub module: String,
    pub file: Option<String>,
    pub symbol: Option<String>,
    pub strain: f64,
    pub trend: StrainTrend,
    pub severity: SeverityKind,
    pub tremors: Vec<TremorSummary>,
}

/// Projected fault-line ready for Dark Basalt Terrain rendering and headless DOM output.
#[derive(Debug, Clone, PartialEq)]
pub struct FaultLine {
    pub id: String,
    pub aspect_digest: String,
    pub module: String,
    pub file: Option<String>,
    pub symbol: Option<String>,
    pub strain: f64,
    pub trend: StrainTrend,
    pub severity: SeverityKind,
    pub color_hex: u32,
    pub ink: Ink,
    pub tremors: Vec<TremorSummary>,
    pub points_3d: Vec<[f32; 3]>,
}

/// Bounded collection of fault-lines capped at `MAX_FAULT_LINES = 64`.
#[derive(Debug, Clone, PartialEq)]
pub struct FaultLineOverlay {
    pub format: String,
    pub fault_lines: Vec<FaultLine>,
    pub total_input_records: usize,
    pub truncated_count: usize,
    pub capped: bool,
    pub cap_limit: usize,
    pub rising_fault_count: usize,
    pub glamour_broken_count: usize,
}

/// Validate a rolling `strain` float: reject `NaN`/`Inf`, clamp finite values to `[0.0, 1.0]`.
pub fn validate_strain_score(val: f64) -> Result<f64, String> {
    if !val.is_finite() {
        return Err(format!("non-finite strain value `{val}` rejected"));
    }
    Ok(val.clamp(0.0, 1.0))
}

fn parse_strain_value(val: &Value) -> Result<f64, String> {
    match val {
        Value::Number(n) => {
            let f = n
                .as_f64()
                .ok_or_else(|| format!("non-finite numeric strain value `{n}` rejected"))?;
            validate_strain_score(f)
        }
        Value::String(s) => {
            let trimmed = s.trim();
            let lower = trimmed.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "nan" | "+nan" | "-nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity"
            ) {
                return Err(format!("non-finite strain string `{trimmed}` rejected"));
            }
            Err(format!("strain must be a finite number, got string `{trimmed}`"))
        }
        other => Err(format!("strain must be a finite number, got `{other}`")),
    }
}

fn parse_tremor_list(val: Option<&Value>) -> Result<Vec<TremorSummary>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| "tremors must be an array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        if let Some(s) = item.as_str() {
            let k = s.trim();
            if k.is_empty() {
                return Err(format!("tremors[{idx}] must not be an empty string"));
            }
            crate::validate_safe_label(k, &format!("tremors[{idx}]"))?;
            out.push(TremorSummary {
                kind: k.to_string(),
                count: 1,
                summary: None,
            });
            continue;
        }
        let obj = item
            .as_object()
            .ok_or_else(|| format!("tremors[{idx}] must be string or object"))?;
        let kind = obj
            .get("kind")
            .or_else(|| obj.get("tag"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("tremors[{idx}] missing non-empty `kind`"))?
            .to_string();
        crate::validate_safe_label(&kind, &format!("tremors[{idx}].kind"))?;
        let count = match obj.get("count") {
            None | Some(Value::Null) => 1,
            Some(v) => v
                .as_u64()
                .ok_or_else(|| format!("tremors[{idx}].count must be a non-negative integer"))?,
        };
        let summary = match obj.get("summary").or_else(|| obj.get("detail")) {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                crate::validate_safe_label(s, &format!("tremors[{idx}].summary"))?;
                Some(s.to_string())
            }
            Some(other) => {
                return Err(format!(
                    "tremors[{idx}].summary must be a string or null, got `{other}`"
                ));
            }
        };
        out.push(TremorSummary {
            kind,
            count,
            summary,
        });
    }
    Ok(out)
}

fn opt_strict_non_empty_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    idx: usize,
) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(other) => Err(format!(
            "record[{idx}]: `{key}` must be a string or null, got `{other}`"
        )),
    }
}

fn parse_single_strain_record(obj: &serde_json::Map<String, Value>, idx: usize) -> Result<StrainRecord, String> {
    let strain_val = obj
        .get("strain")
        .ok_or_else(|| format!("record[{idx}] missing required `strain`"))?;
    let strain = parse_strain_value(strain_val)?;

    let trend_raw = obj
        .get("trend")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("record[{idx}] missing required `trend`"))?;
    let trend = StrainTrend::parse(trend_raw)?;

    let subject = opt_strict_non_empty_str(obj, "subject", idx)?;

    let file_primary = opt_strict_non_empty_str(obj, "file", idx)?;
    let path_alias = opt_strict_non_empty_str(obj, "path", idx)?;
    let file = file_primary.or(path_alias);

    let explicit_symbol = opt_strict_non_empty_str(obj, "symbol", idx)?;
    let symbol = subject.clone().or(explicit_symbol);

    let explicit_module = opt_strict_non_empty_str(obj, "module", idx)?;
    let module = explicit_module
        .or_else(|| {
            file.as_deref().and_then(|p| {
                let first = p.trim_start_matches('/').split('/').next().unwrap_or("");
                (!first.is_empty()).then(|| first.to_string())
            })
        })
        .or_else(|| {
            symbol.as_deref().and_then(|sym| {
                let path_part = sym.trim_start_matches(':').split(':').next().unwrap_or("");
                let first = path_part
                    .trim_start_matches('/')
                    .split('/')
                    .next()
                    .unwrap_or("");
                (!first.is_empty()).then(|| first.to_string())
            })
        })
        .ok_or_else(|| {
            format!("record[{idx}] missing non-empty `subject`, `module`, `file`/`path`, or `symbol`")
        })?;

    let mut explicit_aspect: Option<String> = None;
    for key in ["aspect_digest", "aspect", "symbol_hash"] {
        if let Some(v) = obj.get(key) {
            match v {
                Value::Null => {}
                Value::String(s) => {
                    crate::validate_safe_label(s, &format!("record[{idx}].{key}"))?;
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return Err(format!(
                            "record[{idx}] `{key}` must not be an empty string"
                        ));
                    }
                    if explicit_aspect.is_none() {
                        explicit_aspect = Some(s.clone());
                    }
                }
                other => {
                    return Err(format!(
                        "record[{idx}]: `{key}` must be a string or null, got `{other}`"
                    ));
                }
            }
        }
    }
    let aspect_digest = explicit_aspect.unwrap_or_else(|| {
        let seed = subject.as_deref().unwrap_or(module.as_str());
        format!("subject:{:016x}", path_uid(seed))
    });

    crate::validate_safe_label(&aspect_digest, &format!("record[{idx}].aspect_digest"))?;
    crate::validate_safe_label(&module, &format!("record[{idx}].module"))?;
    if let Some(f) = file.as_deref() {
        crate::validate_safe_label(f, &format!("record[{idx}].file"))?;
    }
    if let Some(sym) = symbol.as_deref() {
        crate::validate_safe_label(sym, &format!("record[{idx}].symbol"))?;
    }

    let severity = match obj.get("severity") {
        None | Some(Value::Null) => SeverityKind::FaultPrecursor,
        Some(Value::String(raw)) => SeverityKind::parse(raw)?,
        Some(other) => {
            return Err(format!(
                "record[{idx}]: `severity` must be a string, got `{other}`"
            ));
        }
    };

    let tremor_count: Option<u64> = match obj.get("tremor_count") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().ok_or_else(|| {
            format!("record[{idx}].tremor_count must be a non-negative integer, got `{v}`")
        })?),
    };

    let tremor_val = ["tremors", "tremor_summaries", "recent_tremors"]
        .into_iter()
        .find_map(|k| obj.get(k).filter(|v| !v.is_null()));
    let mut tremors = parse_tremor_list(tremor_val)?;
    let top_kind = opt_strict_non_empty_str(obj, "top_kind", idx)?;
    if let Some(ref tk) = top_kind {
        crate::validate_safe_label(tk, &format!("record[{idx}].top_kind"))?;
    }
    if tremors.is_empty() {
        if let Some(top_kind) = top_kind {
            let count = tremor_count.unwrap_or(1);
            if count > 0 {
                tremors.push(TremorSummary {
                    kind: top_kind,
                    count,
                    summary: None,
                });
            }
        }
    }

    Ok(StrainRecord {
        aspect_digest,
        module,
        file,
        symbol,
        strain,
        trend,
        severity,
        tremors,
    })
}

/// Strictly parse a `leyline-strain/1` JSON payload into validated `StrainRecord`s.
pub fn parse_leyline_strain_json(raw: &str) -> Result<Vec<StrainRecord>, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid leyline-strain/1 JSON: {e}"))?;
    match &val {
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let obj = item
                    .as_object()
                    .ok_or_else(|| format!("record[{idx}] must be a JSON object"))?;
                out.push(parse_single_strain_record(obj, idx)?);
            }
            Ok(out)
        }
        Value::Object(raw_root) => {
            let root = crate::unwrap_summonr_envelope(raw_root)?;
            if let Some(fmt_val) = root.get("format") {
                match fmt_val.as_str() {
                    Some(fmt) if fmt == LEYLINE_STRAIN_FORMAT => {}
                    Some(fmt) => {
                        return Err(format!(
                            "unsupported format `{fmt}`, expected `{LEYLINE_STRAIN_FORMAT}`"
                        ));
                    }
                    None => {
                        return Err(format!(
                            "`format` must be string `{LEYLINE_STRAIN_FORMAT}`, got `{fmt_val}`"
                        ));
                    }
                }
            }
            if let Some(arr_val) = root
                .get("records")
                .or_else(|| root.get("entries"))
                .or_else(|| root.get("fault_lines"))
                .or_else(|| root.get("aspects"))
            {
                let arr = arr_val
                    .as_array()
                    .ok_or_else(|| "leyline-strain/1 records field must be an array".to_string())?;
                let mut out = Vec::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    let obj = item
                        .as_object()
                        .ok_or_else(|| format!("record[{idx}] must be a JSON object"))?;
                    out.push(parse_single_strain_record(obj, idx)?);
                }
                Ok(out)
            } else {
                Ok(vec![parse_single_strain_record(root, 0)?])
            }
        }
        _ => Err("leyline-strain/1 root must be a JSON object or array".to_string()),
    }
}

/// Build a deterministic, capped `FaultLineOverlay` (`cap.min(MAX_FAULT_LINES)`).
///
/// Groups records by [`aspect_key`] so the same change surface written in v0.3 and
/// Marain-1 forms merges into one fault line while preserving the stored display string.
/// Sorts deterministically by severity priority descending, rising trend first,
/// strain descending, then module & aspect key ascending before truncating.
pub fn build_fault_line_overlay(
    records: &[StrainRecord],
    atlas: Option<&RepoAtlas>,
    cap: usize,
) -> FaultLineOverlay {
    let cap_limit = cap.min(MAX_FAULT_LINES);
    let cell_centroids: HashMap<u64, [f64; 2]> = atlas
        .map(|a| {
            a.voronoi_cells
                .iter()
                .map(|c| (c.uid, c.centroid))
                .collect()
        })
        .unwrap_or_default();

    let sanitize_strain = |s: f64| -> f64 {
        if s.is_finite() {
            s.clamp(0.0, 1.0)
        } else {
            0.0
        }
    };

    struct GroupedRecord<'a> {
        key: AspectKey,
        representative: &'a StrainRecord,
        strain: f64,
        trend: StrainTrend,
        severity: SeverityKind,
        tremors: Vec<TremorSummary>,
        tremor_index: HashMap<(&'a str, Option<&'a str>), usize>,
    }

    impl<'a> GroupedRecord<'a> {
        fn merge_tremors(&mut self, tremors: &'a [TremorSummary]) {
            for t in tremors {
                let key = (t.kind.as_str(), t.summary.as_deref());
                if let Some(&pos) = self.tremor_index.get(&key) {
                    self.tremors[pos].count = self.tremors[pos].count.saturating_add(t.count);
                } else {
                    let pos = self.tremors.len();
                    self.tremor_index.insert(key, pos);
                    self.tremors.push(t.clone());
                }
            }
        }
    }

    let mut group_index: HashMap<AspectKey, usize> = HashMap::with_capacity(records.len());
    let mut grouped: Vec<GroupedRecord<'_>> = Vec::with_capacity(records.len());

    for rec in records {
        let key = aspect_key(&rec.aspect_digest);
        let rec_strain = sanitize_strain(rec.strain);
        let grp = if let Some(&idx) = group_index.get(&key) {
            let grp = &mut grouped[idx];
            let rep_strain = sanitize_strain(grp.representative.strain);
            let rec_beats_rep = rec
                .severity
                .sort_priority()
                .cmp(&grp.representative.severity.sort_priority())
                .then_with(|| {
                    rec.trend
                        .sort_priority()
                        .cmp(&grp.representative.trend.sort_priority())
                })
                .then_with(|| rec_strain.total_cmp(&rep_strain))
                .is_gt();
            if rec_beats_rep {
                grp.representative = rec;
            }
            if rec.severity.sort_priority() > grp.severity.sort_priority() {
                grp.severity = rec.severity;
            }
            if rec.trend.sort_priority() > grp.trend.sort_priority() {
                grp.trend = rec.trend;
            }
            if rec_strain > grp.strain {
                grp.strain = rec_strain;
            }
            grp
        } else {
            let idx = grouped.len();
            group_index.insert(key.clone(), idx);
            grouped.push(GroupedRecord {
                key,
                representative: rec,
                strain: rec_strain,
                trend: rec.trend,
                severity: rec.severity,
                tremors: Vec::new(),
                tremor_index: HashMap::new(),
            });
            &mut grouped[idx]
        };
        grp.merge_tremors(&rec.tremors);
    }

    grouped.sort_by(|a, b| {
        b.severity
            .sort_priority()
            .cmp(&a.severity.sort_priority())
            .then_with(|| b.trend.sort_priority().cmp(&a.trend.sort_priority()))
            .then_with(|| b.strain.total_cmp(&a.strain))
            .then_with(|| a.representative.module.cmp(&b.representative.module))
            .then_with(|| a.key.cmp(&b.key))
    });

    let total_input_records = records.len();
    let total_grouped = grouped.len();
    let capped = total_grouped > cap_limit;
    let rising_fault_count = grouped
        .iter()
        .filter(|r| r.severity == SeverityKind::FaultPrecursor && r.trend == StrainTrend::Rising)
        .count();
    let glamour_broken_count = grouped
        .iter()
        .filter(|r| r.severity == SeverityKind::GlamourBroken)
        .count();

    let mut fault_lines = Vec::with_capacity(total_grouped.min(cap_limit));
    for (idx, grp) in grouped.into_iter().take(cap_limit).enumerate() {
        let strain = grp.strain;
        let rec = grp.representative;
        let uid = path_uid(&rec.module);
        // Jagged amber fracture line across the lot's Dark Basalt surface.
        let span = 38.0 + (strain as f32) * 52.0;
        let lift = PLAIN_Y + 6.0 + (strain as f32) * 14.0;
        let angle = ((uid % 180) as f32).to_radians();
        let dx = angle.cos() * span;
        let dz = angle.sin() * span;
        let max_offset = dx.abs() + dz.abs() + 1.0;
        let [cx, cz] = cell_centroids
            .get(&uid)
            .copied()
            .filter(|c| {
                if !c[0].is_finite() || !c[1].is_finite() {
                    return false;
                }
                let fx = c[0] as f32;
                let fz = c[1] as f32;
                fx.is_finite()
                    && fz.is_finite()
                    && (fx + max_offset).is_finite()
                    && (fx - max_offset).is_finite()
                    && (fz + max_offset).is_finite()
                    && (fz - max_offset).is_finite()
            })
            .unwrap_or_else(|| {
                let angle = ((uid % 360) as f64).to_radians();
                let r = 200.0 + ((idx % 8) as f64) * 35.0;
                [angle.cos() * r, angle.sin() * r]
            });
        let points_3d = vec![
            [cx as f32 - dx, lift, cz as f32 - dz],
            [cx as f32 - dx * 0.25 + dz * 0.18, lift + 4.0, cz as f32 - dz * 0.25 - dx * 0.18],
            [cx as f32 + dx * 0.25 - dz * 0.18, lift + 6.0, cz as f32 + dz * 0.25 + dx * 0.18],
            [cx as f32 + dx, lift, cz as f32 + dz],
        ];

        fault_lines.push(FaultLine {
            id: format!("fault-{:02}-{}", idx + 1, rec.module),
            aspect_digest: rec.aspect_digest.clone(),
            module: rec.module.clone(),
            file: rec.file.clone(),
            symbol: rec.symbol.clone(),
            strain,
            trend: grp.trend,
            severity: grp.severity,
            color_hex: grp.severity.color_hex(),
            ink: grp.severity.ink(),
            tremors: grp.tremors,
            points_3d,
        });
    }

    let truncated_count = total_grouped.saturating_sub(fault_lines.len());

    FaultLineOverlay {
        format: SCRY_FAULT_LINES_FORMAT.to_string(),
        fault_lines,
        total_input_records,
        truncated_count,
        capped,
        cap_limit,
        rising_fault_count,
        glamour_broken_count,
    }
}

impl FaultLineOverlay {
    pub fn to_json(&self) -> Value {
        let lines: Vec<Value> = self
            .fault_lines
            .iter()
            .map(|fl| {
                let tremors: Vec<Value> = fl
                    .tremors
                    .iter()
                    .map(|t| {
                        json!({
                            "kind": t.kind,
                            "count": t.count,
                            "summary": t.summary,
                        })
                    })
                    .collect();
                json!({
                    "id": fl.id,
                    "aspect_digest": fl.aspect_digest,
                    "module": fl.module,
                    "file": fl.file,
                    "symbol": fl.symbol,
                    "strain": fl.strain,
                    "trend": fl.trend.as_str(),
                    "severity": fl.severity.as_str(),
                    "badge": fl.severity.badge(),
                    "color_hex": format!("#{:06x}", fl.color_hex),
                    "tremors": tremors,
                })
            })
            .collect();

        json!({
            "format": self.format,
            "cap_limit": self.cap_limit,
            "total_input_records": self.total_input_records,
            "rendered_count": self.fault_lines.len(),
            "truncated_count": self.truncated_count,
            "capped": self.capped,
            "rising_fault_count": self.rising_fault_count,
            "glamour_broken_count": self.glamour_broken_count,
            "distinct_semantics": {
                "fault_precursor_color": format!("#{:06x}", AMBER_FAULT_HEX),
                "glamour_broken_color": format!("#{:06x}", GLAMOUR_BROKEN_HEX),
            },
            "fault_lines": lines,
        })
    }

    pub fn to_json_pretty(&self) -> String {
        let v = self.to_json();
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    }
}

/// Project rising-strain amber `fault`-lines onto the Dark Basalt Terrain 3D scene.
///
/// Amber `SeverityKind::FaultPrecursor` lines use dashed amber fractures (`AMBER_FAULT_HEX`),
/// visually and semantically distinct from solid crimson `SeverityKind::GlamourBroken` lines.
pub fn append_fault_lines_to_scene(
    scene: &mut Scene,
    overlay: &FaultLineOverlay,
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
    for fl in &overlay.fault_lines {
        if fl.points_3d.len() < 2 {
            continue;
        }
        let (strips, avg_depth) = project_polyline_clipped(camera, &fl.points_3d, width, height);
        if strips.is_empty() || !avg_depth.is_finite() {
            continue;
        }
        let Some(longest) = strips.iter().max_by_key(|s| s.len()) else {
            continue;
        };
        let mid = longest[longest.len() / 2];
        if !mid[0].is_finite() || !mid[1].is_finite() {
            continue;
        }
        let strain = if fl.strain.is_finite() {
            fl.strain.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let (dash, stroke_w, alpha, label) = match fl.severity {
            SeverityKind::FaultPrecursor => (
                Some([6.0, 3.0]),
                2.2 + (strain as f32) * 1.4,
                0.88,
                format!(
                    "FAULT {:.2} {} ({})",
                    strain,
                    match fl.trend {
                        StrainTrend::Rising => "↑",
                        StrainTrend::Steady => "→",
                        StrainTrend::Cooling => "↓",
                    },
                    fl.module
                ),
            ),
            SeverityKind::GlamourBroken => (
                None,
                3.0,
                0.96,
                format!("GLAMOUR BROKEN ({})", fl.module),
            ),
        };

        let mut drawings = Vec::with_capacity(strips.len() + 1);
        for strip in strips {
            if strip.len() >= 2 {
                drawings.push(Drawing::HexPath {
                    points: strip,
                    hex: fl.color_hex,
                    alpha,
                    width: stroke_w,
                    dash,
                });
            }
        }
        drawings.push(Drawing::Text {
            at: [mid[0], mid[1] - 10.0],
            text: label,
            ink: fl.ink,
            font: Font::Mono,
            size: 9.5,
            centered: true,
        });

        scene.items.push(SceneItem {
            target: None,
            depth: avg_depth,
            alpha,
            centre: mid,
            hit_radius: 0.0,
            drawings,
        });
    }
}

/// Project rising-strain amber `fault`-lines onto the Dark Basalt Terrain `OrbitCamera` scene.
pub fn append_fault_lines_to_orbit_scene(
    scene: &mut Scene,
    overlay: &FaultLineOverlay,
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
    for fl in &overlay.fault_lines {
        let mut pts_2d: Vec<[f32; 2]> = Vec::with_capacity(fl.points_3d.len());
        let mut depth_sum = 0.0_f64;
        for &p3 in &fl.points_3d {
            if let Some(proj) = project_target(camera, p3, width, height) {
                if proj.x.is_finite() && proj.y.is_finite() && proj.depth.is_finite() {
                    pts_2d.push([proj.x, proj.y]);
                    depth_sum += f64::from(proj.depth);
                }
            }
        }
        if pts_2d.len() < 2 {
            continue;
        }
        let avg_depth = (depth_sum / pts_2d.len() as f64) as f32;
        if !avg_depth.is_finite() {
            continue;
        }
        let mid = pts_2d[pts_2d.len() / 2];
        let strain = if fl.strain.is_finite() {
            fl.strain.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let (dash, width_px, alpha, label) = match fl.severity {
            SeverityKind::FaultPrecursor => (
                Some([6.0, 3.0]),
                2.2 + (strain as f32) * 1.4,
                0.88,
                format!(
                    "FAULT {:.2} {} ({})",
                    strain,
                    match fl.trend {
                        StrainTrend::Rising => "↑",
                        StrainTrend::Steady => "→",
                        StrainTrend::Cooling => "↓",
                    },
                    fl.module
                ),
            ),
            SeverityKind::GlamourBroken => (
                None,
                3.0,
                0.96,
                format!("GLAMOUR BROKEN ({})", fl.module),
            ),
        };

        scene.items.push(SceneItem {
            target: None,
            depth: avg_depth,
            alpha,
            centre: mid,
            hit_radius: 0.0,
            drawings: vec![
                Drawing::HexPath {
                    points: pts_2d,
                    hex: fl.color_hex,
                    alpha,
                    width: width_px,
                    dash,
                },
                Drawing::Text {
                    at: [mid[0], mid[1] - 10.0],
                    text: label,
                    ink: fl.ink,
                    font: Font::Mono,
                    size: 9.5,
                    centered: true,
                },
            ],
        });
    }
}

/// Compile a headless `scry-fault-lines/1` DOM JSON digest from `leyline-strain/1` JSON.
pub fn digest_fault_lines_json(raw: &str) -> Result<Value, String> {
    let records = parse_leyline_strain_json(raw)?;
    let overlay = build_fault_line_overlay(&records, None, MAX_FAULT_LINES);
    Ok(overlay.to_json())
}

/// Pretty-printed headless `scry-fault-lines/1` DOM JSON digest.
pub fn digest_fault_lines_pretty(raw: &str) -> Result<String, String> {
    let v = digest_fault_lines_json(raw)?;
    Ok(serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{aspect_key_with_decoder, AspectKey, MAX_ASPECT_DECODE_BYTES};

    #[test]
    fn t3_over_cap_input_never_reaches_marain_decoder() {
        let x_len = |target: usize| -> String {
            let payload = "x".repeat(target - 32);
            let s = format!("@aspect sig=[{payload}] taint=[] motif=[]");
            assert_eq!(s.len(), target);
            s
        };

        // At and just below the cap (149, 150 raw bytes), the decoder is invoked and succeeds.
        for len in [MAX_ASPECT_DECODE_BYTES - 1, MAX_ASPECT_DECODE_BYTES] {
            let input = x_len(len);
            let mut calls = 0usize;
            let key = aspect_key_with_decoder(&input, |trimmed| {
                calls += 1;
                assert!(trimmed.len() <= MAX_ASPECT_DECODE_BYTES);
                marain::decode_aspect_line(trimmed)
            });
            assert_eq!(calls, 1, "input of {len} bytes must reach decoder");
            assert!(matches!(key, AspectKey::Decoded(_)));
        }

        // Over-cap inputs (both unpadded and whitespace-padded) must never invoke the decoder.
        let a = "@aspect sig=[a] taint=[] motif=[]";
        let b = "@aspect [a] [] []";
        let c = "@aspect sig=[fn:a] taint=[guard] motif=[01234567]";
        let over_cap_cases = [
            ("unpadded 151 bytes", x_len(MAX_ASPECT_DECODE_BYTES + 1)),
            ("118 spaces + A (151 bytes)", format!("{}{a}", " ".repeat(118))),
            (
                "spaces + C (151 bytes)",
                format!("{}{c}", " ".repeat(151 - c.len())),
            ),
            ("B + 134 spaces (151 bytes)", format!("{b}{}", " ".repeat(134))),
            ("45 U+2003 + B (152 bytes)", format!("{}{b}", "\u{2003}".repeat(45))),
            ("1 MiB hostile", format!("@aspect [{}] [] []", "x".repeat(1_048_576))),
        ];
        for (label, input) in over_cap_cases {
            assert!(
                input.len() > MAX_ASPECT_DECODE_BYTES,
                "{label}: test vector must exceed MAX_ASPECT_DECODE_BYTES"
            );
            let mut calls = 0usize;
            let key = aspect_key_with_decoder(&input, |_trimmed| -> Result<marain::AspectDigest, ()> {
                calls += 1;
                panic!("{label}: over-cap input ({} raw bytes) must never reach decoder", input.len());
            });
            assert_eq!(calls, 0, "{label}: decoder must not be called");
            assert_eq!(key, AspectKey::Raw(input.trim().to_string()), "{label}");
        }
    }
}
