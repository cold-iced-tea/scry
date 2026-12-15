//! `efference-forecast/1` parsing: a closed, strict schema.
//!
//! Every refusal is a usage/input error (exit `2`). Error messages name a field or an index,
//! never the forecast's own text (Threat T6), so a hostile forecast cannot smuggle content into
//! logs or prompts through scry's stderr.

use serde_json::Value;
use std::collections::{BTreeSet, HashSet};

pub const FORECAST_SCHEMA: &str = "efference-forecast/1";
/// `files` holds 1..=64 entries.
pub const MAX_FORECAST_FILES: usize = 64;
/// `invariants` holds 0..=8 entries.
pub const MAX_FORECAST_INVARIANTS: usize = 8;
/// Forecast files larger than this are refused before parsing (T5).
pub const MAX_FORECAST_BYTES: u64 = 64 * 1024;
/// Longest accepted repo-relative path, in bytes.
pub const MAX_FORECAST_PATH_BYTES: usize = 512;
/// Longest accepted `base` rev, in characters.
pub const MAX_FORECAST_BASE_CHARS: usize = 256;
/// JSON nesting deeper than this is refused (T5); the schema itself needs depth 3.
const MAX_JSON_DEPTH: usize = 16;

const TOP_KEYS: [&str; 4] = ["schema_version", "base", "files", "invariants"];
const INVARIANT_KEYS: [&str; 2] = ["kind", "arg"];

/// One closed-enum forecast invariant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForecastInvariant {
    /// No observed change at or under this path prefix (stored without a trailing `/`).
    Untouched(String),
    /// No change to `Cargo.toml`, `Cargo.lock`, `pyproject.toml`, `requirements*.txt` or
    /// `package.json`.
    NoNewDeps,
    /// No added or removed line holding `SCHEMA_VERSION`.
    SchemaUnchanged,
}

impl ForecastInvariant {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Untouched(_) => "untouched",
            Self::NoNewDeps => "no_new_deps",
            Self::SchemaUnchanged => "schema_unchanged",
        }
    }

    pub fn arg(&self) -> Option<&str> {
        match self {
            Self::Untouched(p) => Some(p.as_str()),
            _ => None,
        }
    }

    /// Safe label used in `surprise[]`, e.g. `untouched:docs` or `no_new_deps`.
    pub fn label(&self) -> String {
        match self {
            Self::Untouched(p) => format!("untouched:{p}"),
            other => other.kind_str().to_string(),
        }
    }
}

/// A validated `efference-forecast/1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfferenceForecast {
    pub base: String,
    /// Normalized repo-relative paths (no trailing `/`), in input order, distinct.
    pub files: Vec<String>,
    pub invariants: Vec<ForecastInvariant>,
}

/// Refuse duplicate object keys at any depth (Threat T8).
///
/// `serde_json::Value` silently keeps the last of two equal keys, which would let a forecast
/// say `"files"` twice and have one copy win. This scanner walks the raw text (already known to
/// be valid JSON) and compares keys *after* unescaping, so `"files"` is caught as a
/// duplicate of `"files"`.
pub fn reject_duplicate_json_keys(raw: &str) -> Result<(), String> {
    enum Frame {
        Obj {
            keys: HashSet<String>,
            expect_key: bool,
        },
        Arr,
    }
    let bytes = raw.as_bytes();
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if stack.len() >= MAX_JSON_DEPTH {
                    return Err(format!(
                        "forecast JSON nests deeper than {MAX_JSON_DEPTH} levels"
                    ));
                }
                stack.push(Frame::Obj {
                    keys: HashSet::new(),
                    expect_key: true,
                });
            }
            b'[' => {
                if stack.len() >= MAX_JSON_DEPTH {
                    return Err(format!(
                        "forecast JSON nests deeper than {MAX_JSON_DEPTH} levels"
                    ));
                }
                stack.push(Frame::Arr);
            }
            b'}' | b']' => {
                stack.pop();
            }
            b',' => {
                if let Some(Frame::Obj { expect_key, .. }) = stack.last_mut() {
                    *expect_key = true;
                }
            }
            b':' => {
                if let Some(Frame::Obj { expect_key, .. }) = stack.last_mut() {
                    *expect_key = false;
                }
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err("forecast JSON has an unterminated string".into());
                }
                if let Some(Frame::Obj { keys, expect_key }) = stack.last_mut() {
                    if *expect_key {
                        let key: String = serde_json::from_str(&raw[start..=i])
                            .map_err(|_| "forecast JSON has an invalid object key".to_string())?;
                        if !keys.insert(key) {
                            return Err(format!(
                                "forecast JSON repeats an object key at depth {} (duplicate keys are refused, not merged)",
                                stack.len()
                            ));
                        }
                        *expect_key = false;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

/// Validate one repo-relative forecast path. Returns it without a trailing `/`.
pub(crate) fn validate_forecast_path(
    raw: &str,
    ctx: &str,
    allow_trailing_slash: bool,
) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{ctx}: path must not be empty"));
    }
    if raw.len() > MAX_FORECAST_PATH_BYTES {
        return Err(format!(
            "{ctx}: path exceeds {MAX_FORECAST_PATH_BYTES} bytes"
        ));
    }
    if crate::validate_safe_label(raw, ctx).is_err() {
        return Err(format!("{ctx}: path contains control or BiDi characters"));
    }
    let drive_letter =
        raw.as_bytes().get(1) == Some(&b':') && raw.as_bytes()[0].is_ascii_alphabetic();
    if raw.starts_with('/') || raw.contains('\\') || drive_letter {
        return Err(format!("{ctx}: absolute paths are refused"));
    }
    if raw
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
    {
        return Err(format!("{ctx}: glob characters are refused"));
    }
    let trimmed = if allow_trailing_slash {
        raw.strip_suffix('/').unwrap_or(raw)
    } else {
        raw
    };
    if trimmed.is_empty() {
        return Err(format!("{ctx}: path must not be empty"));
    }
    for seg in trimmed.split('/') {
        match seg {
            "" => return Err(format!("{ctx}: empty path segment is refused")),
            "." => return Err(format!("{ctx}: `.` path segment is refused")),
            ".." => return Err(format!("{ctx}: `..` path segment is refused")),
            _ => {}
        }
    }
    Ok(trimmed.to_string())
}

fn validate_base(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.chars().count() > MAX_FORECAST_BASE_CHARS {
        return Err(format!(
            "base: must be 1..={MAX_FORECAST_BASE_CHARS} characters"
        ));
    }
    if crate::validate_safe_label(raw, "base").is_err()
        || crate::validate_git_base_ref(raw).is_err()
    {
        return Err(
            "base: must be a git rev with no whitespace, control characters, leading `-` or `..`"
                .into(),
        );
    }
    Ok(raw.to_string())
}

fn parse_invariant(val: &Value, idx: usize) -> Result<ForecastInvariant, String> {
    let ctx = format!("invariants[{idx}]");
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx}: must be an object"))?;
    if obj.keys().any(|k| !INVARIANT_KEYS.contains(&k.as_str())) {
        return Err(format!(
            "{ctx}: unknown key (keys are case-sensitive; allowed: kind, arg)"
        ));
    }
    let kind = obj
        .get("kind")
        .ok_or_else(|| format!("{ctx}: missing `kind`"))?
        .as_str()
        .ok_or_else(|| format!("{ctx}.kind: must be a string"))?;
    let arg = match obj.get("arg") {
        None => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(format!("{ctx}.arg: must be a string")),
    };
    match kind {
        "untouched" => {
            let a = arg.ok_or_else(|| format!("{ctx}: `untouched` requires `arg`"))?;
            Ok(ForecastInvariant::Untouched(validate_forecast_path(
                a,
                &format!("{ctx}.arg"),
                true,
            )?))
        }
        "no_new_deps" | "schema_unchanged" => {
            if arg.is_some_and(|a| !a.is_empty()) {
                return Err(format!("{ctx}.arg: must be absent or empty for this kind"));
            }
            Ok(if kind == "no_new_deps" {
                ForecastInvariant::NoNewDeps
            } else {
                ForecastInvariant::SchemaUnchanged
            })
        }
        _ => Err(format!(
            "{ctx}.kind: unknown kind (closed enum: untouched, no_new_deps, schema_unchanged)"
        )),
    }
}

/// Parse and validate a raw `efference-forecast/1` document.
pub fn parse_efference_forecast(raw: &str) -> Result<EfferenceForecast, String> {
    if raw.len() as u64 > MAX_FORECAST_BYTES {
        return Err(format!("forecast exceeds {MAX_FORECAST_BYTES} bytes"));
    }
    let root: Value = serde_json::from_str(raw).map_err(|e| {
        format!(
            "forecast is not valid JSON (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    reject_duplicate_json_keys(raw)?;
    let obj = root
        .as_object()
        .ok_or_else(|| "forecast must be a JSON object".to_string())?;
    if obj.keys().any(|k| !TOP_KEYS.contains(&k.as_str())) {
        return Err(
            "forecast has an unknown key (keys are case-sensitive; allowed: schema_version, base, files, invariants)"
                .into(),
        );
    }
    for key in TOP_KEYS {
        if !obj.contains_key(key) {
            return Err(format!("forecast is missing required key `{key}`"));
        }
    }
    if obj.get("schema_version").and_then(Value::as_str) != Some(FORECAST_SCHEMA) {
        return Err(format!(
            "schema_version: must be exactly `{FORECAST_SCHEMA}`"
        ));
    }
    let base = validate_base(
        obj.get("base")
            .and_then(Value::as_str)
            .ok_or_else(|| "base: must be a string".to_string())?,
    )?;

    let files_val = obj
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "files: must be an array".to_string())?;
    if files_val.is_empty() || files_val.len() > MAX_FORECAST_FILES {
        return Err(format!(
            "files: must hold 1..={MAX_FORECAST_FILES} entries (got {})",
            files_val.len()
        ));
    }
    let mut files = Vec::with_capacity(files_val.len());
    let mut seen = BTreeSet::new();
    for (idx, v) in files_val.iter().enumerate() {
        let ctx = format!("files[{idx}]");
        let s = v
            .as_str()
            .ok_or_else(|| format!("{ctx}: must be a string"))?;
        let p = validate_forecast_path(s, &ctx, false)?;
        if !seen.insert(p.clone()) {
            return Err(format!("{ctx}: duplicate path"));
        }
        files.push(p);
    }

    let inv_val = obj
        .get("invariants")
        .and_then(Value::as_array)
        .ok_or_else(|| "invariants: must be an array".to_string())?;
    if inv_val.len() > MAX_FORECAST_INVARIANTS {
        return Err(format!(
            "invariants: must hold 0..={MAX_FORECAST_INVARIANTS} entries (got {})",
            inv_val.len()
        ));
    }
    let mut invariants = Vec::with_capacity(inv_val.len());
    let mut seen_inv = BTreeSet::new();
    for (idx, v) in inv_val.iter().enumerate() {
        let inv = parse_invariant(v, idx)?;
        if !seen_inv.insert(inv.clone()) {
            return Err(format!("invariants[{idx}]: duplicate invariant"));
        }
        invariants.push(inv);
    }
    Ok(EfferenceForecast {
        base,
        files,
        invariants,
    })
}
