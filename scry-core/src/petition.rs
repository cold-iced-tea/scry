//! Deliverable #6: Bidirectional Petition Governance Cockpit (`petition-brief/1` Advisory Card).
//!
//! Strictly binds to the canonical `petition-brief/1` `layer0`/`layer1` JSON contract
//! shared with `summonr` #8 and `Paracelsus`:
//! - Threat 1 (Advisory-as-Authority spoofing): parser rejects `advisory_only != true` or
//!   `scrubbed != true`; renderer unconditionally displays `ADVISORY ONLY` and never
//!   auto-permits or alters Permit/Deny authority state from Layer 1 text.
//! - Threat 2 (Unverified quote masquerading as grounded): distinct `[unverified]` tag
//!   on any `layer1.pros`/`layer1.cons` bullet with `grounded == false` or non-empty
//!   `unverified_quotes`.
//! - Threat 3 (Fail-closed crash on `advisory_status: "unavailable"`): graceful degradation
//!   rendering full Layer 0 Deterministic Fact Header + explicit `advisory unavailable` notice.

use serde_json::{json, Value};

pub const PETITION_BRIEF_SCHEMA_VERSION: &str = "petition-brief/1";
pub const ADVISORY_ONLY_BADGE: &str = "ADVISORY ONLY";
pub const UNVERIFIED_BADGE: &str = "[unverified]";
pub const TALLY_BADGE: &str = "[tally]";
pub const HEARSAY_BADGE: &str = "[hearsay]";
pub const MAX_PLAIN_PRIMER_CHARS: usize = 280;
pub const MAX_LAYER1_BULLETS: usize = 4;
pub const MAX_OPEN_QUESTIONS: usize = 4;

/// Allowlisted 0-mana read-only deterministic tools permitted inside an `inquest` tribunal.
pub const ALLOWED_INQUEST_TOOLS: &[&str] = &[
    "leyline deps",
    "scry pierce",
    "scry dom check-diff",
    "summonr rehearse",
];

/// Ruling recorded in a prior owner `writ` precedent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritRuling {
    Permit,
    Deny,
    Emend,
}

impl WritRuling {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "permit" => Ok(Self::Permit),
            "deny" => Ok(Self::Deny),
            "emend" => Ok(Self::Emend),
            other => Err(format!(
                "invalid writ ruling `{other}` (expected permit|deny|emend)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Deny => "deny",
            Self::Emend => "emend",
        }
    }
}

/// Prior owner precedent (`writ`) surfaced deterministically in Layer 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritPrecedent {
    pub writ_id: String,
    pub ruling: WritRuling,
    pub aspect_digest: String,
    pub threshold: String,
    pub rationale_summary: String,
    pub petition_id: String,
    pub decided_at: String,
}

/// Kind of hash-pinned primary evidence backing a `tally`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TallyKind {
    LeylineHash,
    SignedEpitaph,
    ToolReceipt,
}

impl TallyKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "leyline_hash" => Ok(Self::LeylineHash),
            "signed_epitaph" => Ok(Self::SignedEpitaph),
            "tool_receipt" => Ok(Self::ToolReceipt),
            other => Err(format!(
                "invalid tally kind `{other}` (expected leyline_hash|signed_epitaph|tool_receipt)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LeylineHash => "leyline_hash",
            Self::SignedEpitaph => "signed_epitaph",
            Self::ToolReceipt => "tool_receipt",
        }
    }
}

/// Validated, hash-pinned primary evidence (`tally`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TallyEvidence {
    pub tally_id: String,
    pub kind: TallyKind,
    pub subject: String,
    pub digest: String,
    pub tool: Option<String>,
    pub run_id: Option<String>,
}

/// Epistemic classification for an advisory bullet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpistemicStatus {
    /// Legacy Wave 2B bullet without explicit `tally`/`hearsay` metadata.
    Unspecified,
    /// Backed by at least one validated hash-pinned `tally` with zero forged tallies.
    TallyVerified,
    /// Unpinned prose claim or downgraded forged `tally` (rendered with `[hearsay]` strike-through).
    Hearsay,
}

impl EpistemicStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::TallyVerified => "tally",
            Self::Hearsay => "hearsay",
        }
    }
}

/// Single deterministic 0-mana read-only tool receipt from an `inquest` tribunal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InquestReceipt {
    pub receipt_id: String,
    pub tool: String,
    pub verdict: String,
    pub digest: String,
    pub summary: String,
    pub read_only: bool,
    pub mana_cost: u64,
    pub verified_tally: bool,
    pub downgrade_reason: Option<String>,
}

/// Bounded 0-mana `inquest` verification tribunal attached to a petition brief.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InquestTribunal {
    pub budget_calls_used: u32,
    pub budget_calls_max: u32,
    pub elapsed_ms: u64,
    pub hearsay_excluded_count: u32,
    pub receipts: Vec<InquestReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryStatus {
    Ok,
    Unavailable,
    Partial,
}

impl AdvisoryStatus {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "ok" => Ok(Self::Ok),
            "unavailable" => Ok(Self::Unavailable),
            "partial" => Ok(Self::Partial),
            other => Err(format!("invalid advisory_status: `{other}`")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unavailable => "unavailable",
            Self::Partial => "partial",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PetitionClaimRef {
    pub claim_id: String,
    pub symbol_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PetitionBlastRadius {
    pub direct_static: Vec<String>,
    pub cochange_ghosts: Vec<String>,
}

/// Deterministic Layer 0 fact header (0-mana S7-redacted facts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PetitionLayer0 {
    pub petition_id: String,
    pub ritual: String,
    pub reagent: String,
    pub action: String,
    pub target_binding: String,
    pub leyline_claims: Vec<PetitionClaimRef>,
    pub blast_radius: PetitionBlastRadius,
    pub taint_paths: Vec<String>,
    pub payload_preview: String,
    pub redaction_count: u64,
    /// Optional additive Pitch #3 `writ` precedents matched by aspect/threshold.
    pub writs: Vec<WritPrecedent>,
}

/// A single Advocate (`pros`) or Skeptic (`cons`) advisory bullet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryBullet {
    pub text: String,
    pub grounded: bool,
    pub unverified_quotes: Vec<String>,
    /// Validated hash-pinned primary evidence (`tally`) backing this bullet.
    pub tallies: Vec<TallyEvidence>,
    /// Epistemic status (`tally`, `hearsay`, or legacy `unspecified`).
    pub epistemic: EpistemicStatus,
    /// True when one or more forged/empty-digest `tally` entries were rejected and downgraded.
    pub hearsay_downgraded: bool,
    /// Exact reasons any forged `tally` entries were rejected.
    pub rejected_tally_reasons: Vec<String>,
}

impl AdvisoryBullet {
    /// True whenever the bullet is ungrounded or carries any unverified quote span (Threat 2).
    pub fn needs_unverified_badge(&self) -> bool {
        !self.grounded || !self.unverified_quotes.is_empty()
    }

    /// True when this bullet is backed by validated hash-pinned `tally` evidence and not downgraded.
    pub fn is_tally_verified(&self) -> bool {
        !self.tallies.is_empty()
            && !self.hearsay_downgraded
            && self.epistemic == EpistemicStatus::TallyVerified
    }

    /// True when this bullet is unpinned `hearsay` or had a forged `tally` downgraded (Threat 4).
    pub fn is_hearsay(&self) -> bool {
        self.epistemic == EpistemicStatus::Hearsay || self.hearsay_downgraded
    }

    /// Distinct epistemic badge (`[tally]`, `[hearsay]`, or `None` for legacy Wave 2B bullets).
    pub fn epistemic_badge(&self) -> Option<&'static str> {
        if self.is_hearsay() {
            Some(HEARSAY_BADGE)
        } else if self.is_tally_verified() {
            Some(TALLY_BADGE)
        } else {
            None
        }
    }

    /// Rendered text guaranteed to carry `[hearsay]` strike-through on downgraded/hearsay claims,
    /// `[unverified]` on ungrounded bullets, or `[tally]` on hash-pinned primary evidence.
    pub fn rendered_label(&self) -> String {
        if self.is_hearsay() {
            let struck = format!("{HEARSAY_BADGE} ~~{}~~", self.text);
            if self.needs_unverified_badge() && !struck.contains(UNVERIFIED_BADGE) {
                format!("{UNVERIFIED_BADGE} {struck}")
            } else {
                struck
            }
        } else if self.needs_unverified_badge() {
            if self.text.contains(UNVERIFIED_BADGE) {
                self.text.clone()
            } else {
                format!("{UNVERIFIED_BADGE} {}", self.text)
            }
        } else if self.is_tally_verified() {
            format!("{TALLY_BADGE} {}", self.text)
        } else {
            self.text.clone()
        }
    }
}

/// Advisory Layer 1 pro/con primer (optional; `null` when Ollama is unavailable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PetitionLayer1 {
    pub plain_primer: String,
    pub pros: Vec<AdvisoryBullet>,
    pub cons: Vec<AdvisoryBullet>,
    pub open_questions: Vec<String>,
    pub advocate_family: String,
    pub skeptic_family: String,
}

/// Canonical `petition-brief/1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PetitionBrief {
    pub schema_version: String,
    pub advisory_only: bool,
    pub scrubbed: bool,
    pub advisory_status: AdvisoryStatus,
    pub layer0: PetitionLayer0,
    pub layer1: Option<PetitionLayer1>,
    /// Optional additive Pitch #3 bounded 0-mana `inquest` tribunal receipts.
    pub inquest: Option<InquestTribunal>,
}

/// Strict parser rejection reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PetitionParseError {
    InvalidJson(String),
    InvalidSchemaVersion(String),
    AdvisoryOnlyRequired,
    ScrubbedRequired,
    MissingField(String),
    InvalidField(String),
}

impl std::fmt::Display for PetitionParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson(e) => write!(f, "invalid petition-brief JSON: {e}"),
            Self::InvalidSchemaVersion(v) => write!(
                f,
                "unsupported schema_version `{v}`, expected `{PETITION_BRIEF_SCHEMA_VERSION}`"
            ),
            Self::AdvisoryOnlyRequired => {
                write!(f, "rejected petition-brief/1: `advisory_only` MUST be true")
            }
            Self::ScrubbedRequired => {
                write!(f, "rejected petition-brief/1: `scrubbed` MUST be true")
            }
            Self::MissingField(k) => write!(f, "missing required field `{k}`"),
            Self::InvalidField(msg) => write!(f, "invalid field: {msg}"),
        }
    }
}

impl std::error::Error for PetitionParseError {}

fn req_str(obj: &serde_json::Map<String, Value>, key: &str) -> Result<String, PetitionParseError> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| PetitionParseError::MissingField(key.to_string()))
}

fn req_safe_label(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<String, PetitionParseError> {
    let s = req_str(obj, key)?;
    crate::validate_safe_label(&s, key).map_err(PetitionParseError::InvalidField)?;
    Ok(s)
}

fn opt_safe_label_vec(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, PetitionParseError> {
    let items = opt_str_vec(obj, key)?;
    for (idx, s) in items.iter().enumerate() {
        crate::validate_safe_label(s, &format!("{key}[{idx}]"))
            .map_err(PetitionParseError::InvalidField)?;
    }
    Ok(items)
}

fn opt_str_vec(obj: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<String>, PetitionParseError> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| PetitionParseError::InvalidField(format!("{key} must contain strings")))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(PetitionParseError::InvalidField(format!("{key} must be an array"))),
    }
}

/// Strictly validate a cryptographic digest string:
/// - No whitespace or prose.
/// - Optional `sha256:` or `blake3:` prefix (rejects unknown prefixes).
/// - At least 16 hexadecimal characters (`0-9a-fA-F`).
pub fn is_valid_crypto_digest(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return false;
    }
    let hex_part = if let Some(rest) = raw.strip_prefix("sha256:") {
        rest
    } else if let Some(rest) = raw.strip_prefix("blake3:") {
        rest
    } else if raw.contains(':') {
        return false;
    } else {
        raw
    };
    hex_part.len() >= 16 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_safe_inquest_arg_value(val: &str) -> bool {
    if val.is_empty()
        || val.starts_with('-')
        || val.starts_with('/')
        || val.starts_with('\\')
        || val.starts_with('~')
        || val.contains("..")
    {
        return false;
    }
    val.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '@' | '~' | '^'))
}

fn allowed_inquest_tool_flags(tool: &str) -> (&'static [&'static str], &'static [&'static str]) {
    // Returns (value_flags, bool_flags) — strict read-only per-tool allowlist.
    // Explicitly excludes all write/output/exec/path-override flags (`--wards`, `--vows`,
    // `--before`, `--after`, `--root`, `--write*`, `--output*`, and all short flags).
    match tool {
        "scry pierce" => (
            &[
                "--source",
                "--target",
                "--kind",
                "--max-depth",
                "--max-nodes",
                "--commits",
                "--opaque",
                "--format",
                "--vow",
            ],
            &["--require-static-edges", "--allow-empty-static-edges"],
        ),
        "scry dom check-diff" => (&["--base", "--commits", "--min-weight", "--format"], &[]),
        "leyline deps" => (
            &[
                "--format",
                "--depth",
                "--max-depth",
                "--direction",
                "--detail",
                "--limit",
            ],
            &["--json", "--reverse", "--forward"],
        ),
        "summonr rehearse" => (&["--ritual", "--format", "--input"], &["--json", "--dry-run"]),
        _ => (&[], &[]),
    }
}

/// Strictly match an inquest receipt `tool` string against `ALLOWED_INQUEST_TOOLS`:
/// - Zero shell metacharacters, quotes, backslashes, control chars, or BiDi/invisible chars.
/// - Exact match to an allowlisted tool, or exact match followed by whitespace and strictly
///   allowlisted read-only long flags and safe relative positional tokens (rejecting all short
///   flags such as `-wf`/`-o/path`, unlisted flags such as `--write-file`/`--wards`/`--vows`,
///   and absolute or `..` path-escape arguments).
fn is_allowed_inquest_tool(raw: &str) -> bool {
    if raw.chars().any(|c| {
        c.is_control()
            || crate::is_invisible_or_bidi_char(c)
            || matches!(
                c,
                ';' | '|'
                    | '&'
                    | '`'
                    | '$'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\n'
                    | '\r'
                    | '\0'
                    | '"'
                    | '\''
                    | '\\'
            )
    }) {
        return false;
    }
    let trimmed = raw.trim();
    for allowed in ALLOWED_INQUEST_TOOLS {
        if trimmed == *allowed {
            return true;
        }
        if let Some(rest) = trimmed.strip_prefix(allowed) {
            if let Some(args) = rest.strip_prefix(' ') {
                let (value_flags, bool_flags) = allowed_inquest_tool_flags(allowed);
                let tokens: Vec<&str> = args.split_whitespace().collect();
                let mut i = 0;
                let mut positional_count = 0usize;
                while i < tokens.len() {
                    let tok = tokens[i];
                    if tok.starts_with('-') {
                        // Reject all short flags (`-w`, `-wf`, `-o/etc/pwn`, etc.) and bare `--`.
                        if !tok.starts_with("--") || tok == "--" {
                            return false;
                        }
                        if let Some((flag, val)) = tok.split_once('=') {
                            let lower_flag = flag.to_ascii_lowercase();
                            if !value_flags.contains(&lower_flag.as_str())
                                || !is_safe_inquest_arg_value(val)
                            {
                                return false;
                            }
                            i += 1;
                        } else {
                            let lower_flag = tok.to_ascii_lowercase();
                            if bool_flags.contains(&lower_flag.as_str()) {
                                i += 1;
                            } else if value_flags.contains(&lower_flag.as_str()) {
                                let Some(val) = tokens.get(i + 1) else {
                                    return false;
                                };
                                if !is_safe_inquest_arg_value(val) {
                                    return false;
                                }
                                i += 2;
                            } else {
                                return false;
                            }
                        }
                    } else {
                        positional_count += 1;
                        if positional_count > 2 || !is_safe_inquest_arg_value(tok) {
                            return false;
                        }
                        i += 1;
                    }
                }
                return true;
            }
        }
    }
    false
}

/// Validate a single `tally` JSON object. Strictly rejects empty/missing/malformed `digest` or
/// missing receipt proof (`tool` required for `tool_receipt`) so `hearsay` can never
/// masquerade as `tally` (Threat 4).
pub fn validate_tally_value(val: &Value) -> Result<TallyEvidence, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "tally entry must be a JSON object".to_string())?;
    let tally_id = obj
        .get("tally_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "tally missing non-empty `tally_id`".to_string())?
        .to_string();
    crate::validate_safe_label(&tally_id, "tally.tally_id")?;
    let kind_str = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "tally missing `kind`".to_string())?;
    let kind = TallyKind::parse(kind_str)?;
    let subject = obj
        .get("subject")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "tally missing non-empty `subject`".to_string())?
        .to_string();
    crate::validate_safe_label(&subject, "tally.subject")?;
    let digest_raw = obj
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| "tally missing `digest` (downgraded to hearsay)".to_string())?;
    if !is_valid_crypto_digest(digest_raw) {
        let safe_digest = crate::sanitize_display_text(digest_raw);
        return Err(format!(
            "tally has malformed cryptographic `digest` `{safe_digest}` (downgraded to hearsay)"
        ));
    }
    let digest = digest_raw.to_string();
    let tool = match obj.get("tool") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                crate::validate_safe_label(trimmed, "tally.tool")?;
                Some(trimmed.to_string())
            }
        }
        Some(other) => {
            return Err(format!(
                "tally `tool` must be a string or null, got `{other}` (downgraded to hearsay)"
            ));
        }
    };
    let run_id = match obj.get("run_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                crate::validate_safe_label(trimmed, "tally.run_id")?;
                Some(trimmed.to_string())
            }
        }
        Some(other) => {
            return Err(format!(
                "tally `run_id` must be a string or null, got `{other}` (downgraded to hearsay)"
            ));
        }
    };

    if kind == TallyKind::ToolReceipt {
        match tool.as_deref() {
            None => {
                return Err(
                    "tool_receipt tally missing non-empty `tool` proof (downgraded to hearsay)"
                        .to_string(),
                );
            }
            Some(t) if !is_allowed_inquest_tool(t) => {
                return Err(format!(
                    "tool_receipt tally uses disallowed tool `{t}` (downgraded to hearsay)"
                ));
            }
            Some(_) => {}
        }
    }
    if kind == TallyKind::SignedEpitaph && run_id.is_none() {
        return Err(
            "signed_epitaph tally missing non-empty `run_id` proof (downgraded to hearsay)"
                .to_string(),
        );
    }

    Ok(TallyEvidence {
        tally_id,
        kind,
        subject,
        digest,
        tool,
        run_id,
    })
}

fn parse_writs(
    l0: &serde_json::Map<String, Value>,
) -> Result<Vec<WritPrecedent>, PetitionParseError> {
    match l0.get("writs") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let w = item.as_object().ok_or_else(|| {
                    PetitionParseError::InvalidField(format!("layer0.writs[{i}] must be object"))
                })?;
                let ruling_str = req_str(w, "ruling")?;
                let ruling = WritRuling::parse(&ruling_str).map_err(PetitionParseError::InvalidField)?;
                out.push(WritPrecedent {
                    writ_id: req_safe_label(w, "writ_id")?,
                    ruling,
                    aspect_digest: req_safe_label(w, "aspect_digest")?,
                    threshold: req_safe_label(w, "threshold")?,
                    rationale_summary: req_safe_label(w, "rationale_summary")?,
                    petition_id: req_safe_label(w, "petition_id")?,
                    decided_at: req_safe_label(w, "decided_at")?,
                });
            }
            Ok(out)
        }
        Some(_) => Err(PetitionParseError::InvalidField(
            "layer0.writs must be array".into(),
        )),
    }
}

fn opt_u32_strict(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<u32, PetitionParseError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                PetitionParseError::InvalidField(format!(
                    "inquest.{key} must be a non-negative integer"
                ))
            })?;
            u32::try_from(n).map_err(|_| {
                PetitionParseError::InvalidField(format!(
                    "inquest.{key} ({n}) exceeds u32::MAX"
                ))
            })
        }
    }
}

fn parse_inquest(val: &Value) -> Result<InquestTribunal, PetitionParseError> {
    let obj = val
        .as_object()
        .ok_or_else(|| PetitionParseError::InvalidField("inquest must be object".into()))?;
    let budget_calls_used = opt_u32_strict(obj, "budget_calls_used")?;
    let budget_calls_max = match obj.get("budget_calls_max") {
        None | Some(Value::Null) => {
            return Err(PetitionParseError::InvalidField(
                "inquest.budget_calls_max is required and cannot be omitted or null".into(),
            ));
        }
        Some(_) => opt_u32_strict(obj, "budget_calls_max")?,
    };
    let elapsed_ms = match obj.get("elapsed_ms") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_u64().ok_or_else(|| {
            PetitionParseError::InvalidField(
                "inquest.elapsed_ms must be a non-negative integer".into(),
            )
        })?,
    };
    let mut hearsay_excluded_count = opt_u32_strict(obj, "hearsay_excluded_count")?;

    let receipts_arr = match obj.get("receipts") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => Some(arr),
        Some(_) => {
            return Err(PetitionParseError::InvalidField(
                "inquest.receipts must be an array".into(),
            ));
        }
    };

    if budget_calls_used > budget_calls_max {
        return Err(PetitionParseError::InvalidField(format!(
            "inquest.budget_calls_used ({budget_calls_used}) exceeds budget_calls_max ({budget_calls_max})"
        )));
    }
    if let Some(arr) = receipts_arr {
        if arr.len() > budget_calls_max as usize {
            return Err(PetitionParseError::InvalidField(format!(
                "inquest.receipts length ({}) exceeds budget_calls_max ({budget_calls_max})",
                arr.len()
            )));
        }
        if (budget_calls_used as usize) < arr.len() {
            return Err(PetitionParseError::InvalidField(format!(
                "inquest.budget_calls_used ({budget_calls_used}) is less than receipts length ({})",
                arr.len()
            )));
        }
    }

    let mut receipts = Vec::new();
    let mut seen_receipt_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(arr) = receipts_arr {
        for (i, item) in arr.iter().enumerate() {
            let r = item.as_object().ok_or_else(|| {
                PetitionParseError::InvalidField(format!("inquest.receipts[{i}] must be object"))
            })?;
            let receipt_id = req_safe_label(r, "receipt_id")?;
            if !seen_receipt_ids.insert(receipt_id.clone()) {
                return Err(PetitionParseError::InvalidField(format!(
                    "duplicate inquest receipt_id `{receipt_id}`"
                )));
            }
            let tool = req_safe_label(r, "tool")?;
            let verdict = req_safe_label(r, "verdict")?;
            let digest = match r.get("digest") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => crate::sanitize_display_text(s),
                Some(other) => {
                    return Err(PetitionParseError::InvalidField(format!(
                        "inquest.receipts[{i}].digest must be a string, got `{other}`"
                    )));
                }
            };
            let summary = match r.get("summary") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => {
                    crate::validate_safe_label(s, &format!("inquest.receipts[{i}].summary"))
                        .map_err(PetitionParseError::InvalidField)?;
                    s.clone()
                }
                Some(other) => {
                    return Err(PetitionParseError::InvalidField(format!(
                        "inquest.receipts[{i}].summary must be a string, got `{other}`"
                    )));
                }
            };
            // Fail-closed: require explicit boolean `read_only == Some(true)`.
            let read_only = r.get("read_only").and_then(Value::as_bool) == Some(true);
            // Fail-closed: omitted, null, non-u64, or non-zero mana_cost is rejected/downgraded.
            let mana_cost_missing =
                !r.contains_key("mana_cost") || matches!(r.get("mana_cost"), Some(Value::Null));
            let mana_cost = match r.get("mana_cost") {
                None | Some(Value::Null) => u64::MAX,
                Some(v) => v.as_u64().unwrap_or(u64::MAX),
            };

            let tool_allowed = is_allowed_inquest_tool(&tool);
            let downgrade_reason = if !is_valid_crypto_digest(&digest) {
                Some("missing_or_malformed_digest_downgraded_to_hearsay".to_string())
            } else if !read_only {
                Some("non_readonly_inquest_receipt_rejected".to_string())
            } else if mana_cost_missing {
                Some("missing_mana_cost_inquest_receipt_rejected".to_string())
            } else if mana_cost != 0 {
                Some(format!("nonzero_mana_cost_inquest_receipt_rejected: mana_cost={mana_cost}"))
            } else if !tool_allowed {
                Some(format!("disallowed_inquest_tool: `{tool}`"))
            } else {
                None
            };
            let verified_tally = downgrade_reason.is_none();
            if !verified_tally {
                hearsay_excluded_count = hearsay_excluded_count.saturating_add(1);
            }

            receipts.push(InquestReceipt {
                receipt_id,
                tool,
                verdict,
                digest,
                summary,
                read_only,
                mana_cost,
                verified_tally,
                downgrade_reason,
            });
        }
    }

    Ok(InquestTribunal {
        budget_calls_used,
        budget_calls_max,
        elapsed_ms,
        hearsay_excluded_count,
        receipts,
    })
}

fn parse_bullets(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Vec<AdvisoryBullet>, PetitionParseError> {
    let arr = obj
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| PetitionParseError::MissingField(format!("layer1.{key}")))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let b = item.as_object().ok_or_else(|| {
            PetitionParseError::InvalidField(format!("layer1.{key}[{idx}] must be an object"))
        })?;
        let text = crate::sanitize_display_text(&req_str(b, "text")?);
        let grounded = b
            .get("grounded")
            .and_then(Value::as_bool)
            .ok_or_else(|| PetitionParseError::MissingField(format!("layer1.{key}[{idx}].grounded")))?;
        let unverified_quotes: Vec<String> = opt_str_vec(b, "unverified_quotes")?
            .into_iter()
            .map(|q| crate::sanitize_display_text(&q))
            .collect();

        let explicit_epistemic_present = b.contains_key("epistemic") && !matches!(b.get("epistemic"), Some(Value::Null));
        let explicit_epistemic_norm: Option<String> = b
            .get("epistemic")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase());
        let explicit_epistemic = explicit_epistemic_norm.as_deref();
        let explicit_hearsay_struck = b
            .get("hearsay_struck")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut valid_tallies: Vec<TallyEvidence> = Vec::new();
        let mut rejected_tally_reasons: Vec<String> = Vec::new();
        let has_tallies_field = b.contains_key("tallies");

        if let Some(tallies_val) = b.get("tallies") {
            let tallies_arr = tallies_val.as_array().ok_or_else(|| {
                PetitionParseError::InvalidField(format!("layer1.{key}[{idx}].tallies must be array"))
            })?;
            for t_val in tallies_arr {
                match validate_tally_value(t_val) {
                    Ok(t) => valid_tallies.push(t),
                    Err(reason) => rejected_tally_reasons.push(reason),
                }
            }
        }

        // Threat 4: forged/malformed-digest tally, unknown epistemic value, or claimed
        // `epistemic: "tally"` with no valid tally MUST be downgraded to `Hearsay`.
        let unknown_epistemic = explicit_epistemic_present
            && !matches!(explicit_epistemic, Some("tally" | "hearsay"));
        if unknown_epistemic {
            let raw_val = crate::sanitize_display_text(explicit_epistemic.unwrap_or("<non-string>"));
            rejected_tally_reasons.push(format!(
                "unknown epistemic value `{raw_val}` (downgraded to hearsay)"
            ));
        }

        let mut hearsay_downgraded = !rejected_tally_reasons.is_empty() || explicit_hearsay_struck;
        let epistemic = if !rejected_tally_reasons.is_empty()
            || explicit_hearsay_struck
            || explicit_epistemic == Some("hearsay")
        {
            EpistemicStatus::Hearsay
        } else if !valid_tallies.is_empty() {
            EpistemicStatus::TallyVerified
        } else if explicit_epistemic == Some("tally") || has_tallies_field {
            hearsay_downgraded = true;
            rejected_tally_reasons.push(
                "claimed tally without any valid hash-pinned receipt (downgraded to hearsay)"
                    .to_string(),
            );
            EpistemicStatus::Hearsay
        } else {
            EpistemicStatus::Unspecified
        };

        out.push(AdvisoryBullet {
            text,
            grounded,
            unverified_quotes,
            tallies: valid_tallies,
            epistemic,
            hearsay_downgraded,
            rejected_tally_reasons,
        });
    }
    Ok(out)
}

/// Strictly parse and validate a canonical `petition-brief/1` JSON payload.
///
/// Enforces Threat 1: rejects any payload where `advisory_only != true` or `scrubbed != true`.
pub fn parse_petition_brief_json(raw: &str) -> Result<PetitionBrief, PetitionParseError> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| PetitionParseError::InvalidJson(e.to_string()))?;
    let raw_root = val
        .as_object()
        .ok_or_else(|| PetitionParseError::InvalidField("root must be a JSON object".into()))?;
    let root = crate::unwrap_summonr_envelope(raw_root)
        .map_err(PetitionParseError::InvalidField)?;

    let schema_version = req_str(root, "schema_version")?;
    if schema_version != PETITION_BRIEF_SCHEMA_VERSION {
        return Err(PetitionParseError::InvalidSchemaVersion(schema_version));
    }

    // Threat 1: MUST reject if advisory_only != true or missing.
    if root.get("advisory_only").and_then(Value::as_bool) != Some(true) {
        return Err(PetitionParseError::AdvisoryOnlyRequired);
    }

    // Threat 1: MUST reject if scrubbed != true or missing.
    if root.get("scrubbed").and_then(Value::as_bool) != Some(true) {
        return Err(PetitionParseError::ScrubbedRequired);
    }

    let status_str = req_str(root, "advisory_status")?;
    let advisory_status =
        AdvisoryStatus::parse(&status_str).map_err(PetitionParseError::InvalidField)?;

    let l0 = root
        .get("layer0")
        .and_then(Value::as_object)
        .ok_or_else(|| PetitionParseError::MissingField("layer0".into()))?;

    let leyline_claims = match l0.get("leyline_claims") {
        None => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut claims = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let c = item.as_object().ok_or_else(|| {
                    PetitionParseError::InvalidField(format!("layer0.leyline_claims[{i}] must be object"))
                })?;
                claims.push(PetitionClaimRef {
                    claim_id: req_safe_label(c, "claim_id")?,
                    symbol_id: req_safe_label(c, "symbol_id")?,
                    status: req_safe_label(c, "status")?,
                });
            }
            claims
        }
        Some(_) => {
            return Err(PetitionParseError::InvalidField(
                "layer0.leyline_claims must be array".into(),
            ))
        }
    };

    let blast_radius = match l0.get("blast_radius") {
        None => PetitionBlastRadius::default(),
        Some(Value::Object(br)) => PetitionBlastRadius {
            direct_static: opt_safe_label_vec(br, "direct_static")?,
            cochange_ghosts: opt_safe_label_vec(br, "cochange_ghosts")?,
        },
        Some(_) => {
            return Err(PetitionParseError::InvalidField(
                "layer0.blast_radius must be object".into(),
            ))
        }
    };

    let redaction_count = match l0.get("redaction_count") {
        None => return Err(PetitionParseError::MissingField("layer0.redaction_count".into())),
        Some(v) => v.as_u64().ok_or_else(|| {
            PetitionParseError::InvalidField(
                "layer0.redaction_count must be a non-negative integer".into(),
            )
        })?,
    };

    let writs = parse_writs(l0)?;

    let layer0 = PetitionLayer0 {
        petition_id: req_safe_label(l0, "petition_id")?,
        ritual: req_safe_label(l0, "ritual")?,
        reagent: req_safe_label(l0, "reagent")?,
        action: req_safe_label(l0, "action")?,
        target_binding: req_safe_label(l0, "target_binding")?,
        leyline_claims,
        blast_radius,
        taint_paths: opt_safe_label_vec(l0, "taint_paths")?,
        payload_preview: crate::sanitize_display_text(&req_str(l0, "payload_preview")?),
        redaction_count,
        writs,
    };

    let mut inquest = match root.get("inquest") {
        None | Some(Value::Null) => match root.get("inquest_receipts") {
            Some(Value::Array(_)) => Some(parse_inquest(&json!({
                "receipts": root.get("inquest_receipts").cloned().unwrap_or(Value::Null)
            }))?),
            None | Some(Value::Null) => None,
            Some(_) => {
                return Err(PetitionParseError::InvalidField(
                    "inquest_receipts must be array".into(),
                ))
            }
        },
        Some(v) => Some(parse_inquest(v)?),
    };

    let layer1 = match root.get("layer1") {
        None | Some(Value::Null) => None,
        Some(Value::Object(l1)) => {
            if inquest.is_none() {
                if let Some(v) = l1.get("inquest").filter(|v| !v.is_null()) {
                    inquest = Some(parse_inquest(v)?);
                }
            }
            let raw_primer = req_str(l1, "plain_primer")?;
            let primer_len = raw_primer.chars().count();
            if primer_len > MAX_PLAIN_PRIMER_CHARS {
                return Err(PetitionParseError::InvalidField(format!(
                    "layer1.plain_primer length ({primer_len}) exceeds max {MAX_PLAIN_PRIMER_CHARS} chars"
                )));
            }
            let plain_primer = crate::sanitize_display_text(&raw_primer);
            let pros = parse_bullets(l1, "pros")?;
            if pros.len() > MAX_LAYER1_BULLETS {
                return Err(PetitionParseError::InvalidField(format!(
                    "layer1.pros length ({}) exceeds max {MAX_LAYER1_BULLETS} items",
                    pros.len()
                )));
            }
            let cons = parse_bullets(l1, "cons")?;
            if cons.len() > MAX_LAYER1_BULLETS {
                return Err(PetitionParseError::InvalidField(format!(
                    "layer1.cons length ({}) exceeds max {MAX_LAYER1_BULLETS} items",
                    cons.len()
                )));
            }
            let open_questions: Vec<String> = opt_str_vec(l1, "open_questions")?
                .into_iter()
                .map(|q| crate::sanitize_display_text(&q))
                .collect();
            if open_questions.len() > MAX_OPEN_QUESTIONS {
                return Err(PetitionParseError::InvalidField(format!(
                    "layer1.open_questions length ({}) exceeds max {MAX_OPEN_QUESTIONS} items",
                    open_questions.len()
                )));
            }
            Some(PetitionLayer1 {
                plain_primer,
                pros,
                cons,
                open_questions,
                advocate_family: req_safe_label(l1, "advocate_family")?,
                skeptic_family: req_safe_label(l1, "skeptic_family")?,
            })
        }
        Some(_) => {
            return Err(PetitionParseError::InvalidField(
                "layer1 must be null or object".into(),
            ))
        }
    };

    if advisory_status == AdvisoryStatus::Ok && layer1.is_none() {
        return Err(PetitionParseError::InvalidField(
            "advisory_status `ok` requires non-null `layer1` object".into(),
        ));
    }

    Ok(PetitionBrief {
        schema_version,
        advisory_only: true,
        scrubbed: true,
        advisory_status,
        layer0,
        layer1,
        inquest,
    })
}

/// Operator authority state, strictly isolated from Layer 1 advisory text (Threat 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityDecision {
    Pending,
    Permitted,
    Denied,
}

impl AuthorityDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Permitted => "PERMITTED",
            Self::Denied => "DENIED",
        }
    }
}

/// Governance Cockpit state binding a validated `PetitionBrief` with isolated Permit/Deny hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PetitionCockpitState {
    pub brief: PetitionBrief,
    decision: AuthorityDecision,
}

impl PetitionCockpitState {
    /// Construct cockpit state from a validated `PetitionBrief`.
    /// Always initializes `decision` to `AuthorityDecision::Pending` — never reads
    /// Layer 1 text to auto-permit or auto-deny (Threat 1).
    pub fn new(brief: PetitionBrief) -> Self {
        Self {
            brief,
            decision: AuthorityDecision::Pending,
        }
    }

    pub fn decision(&self) -> AuthorityDecision {
        self.decision
    }

    /// Explicit human/operator Permit hook (isolated from advisory content).
    pub fn operator_permit(&mut self) {
        self.decision = AuthorityDecision::Permitted;
    }

    /// Explicit human/operator Deny hook (isolated from advisory content).
    pub fn operator_deny(&mut self) {
        self.decision = AuthorityDecision::Denied;
    }

    /// Reset decision back to Pending.
    pub fn operator_reset(&mut self) {
        self.decision = AuthorityDecision::Pending;
    }
}

fn clamp_primer(s: &str) -> String {
    if s.chars().count() <= MAX_PLAIN_PRIMER_CHARS {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(MAX_PLAIN_PRIMER_CHARS - 1).collect();
        out.push('…');
        out
    }
}

/// Render the `petition-brief/1` Governance Cockpit Advisory Card into a headless DOM JSON object.
///
/// Guarantees:
/// - `advisory_badge` is unconditionally `"ADVISORY ONLY"` (Threat 1).
/// - `authority_state` is strictly read from `state.decision()`, never Layer 1 text (Threat 1).
/// - Every `pros`/`cons` bullet with `grounded == false` or non-empty `unverified_quotes`
///   receives `"badge": "[unverified]"` (Threat 2).
/// - When `advisory_status == Unavailable` or `layer1 == None`, renders full Layer 0
///   Deterministic Fact Header + `"advisory_notice": "advisory unavailable"` (Threat 3).
pub fn render_petition_card_dom(state: &PetitionCockpitState) -> Value {
    let b = &state.brief;
    let l0 = &b.layer0;

    let claims_json: Vec<Value> = l0
        .leyline_claims
        .iter()
        .map(|c| {
            json!({
                "claim_id": c.claim_id,
                "symbol_id": c.symbol_id,
                "status": c.status,
            })
        })
        .collect();

    let writs_json: Vec<Value> = l0
        .writs
        .iter()
        .map(|w| {
            json!({
                "writ_id": w.writ_id,
                "ruling": w.ruling.as_str(),
                "aspect_digest": w.aspect_digest,
                "threshold": w.threshold,
                "rationale_summary": crate::sanitize_display_text(&w.rationale_summary),
                "petition_id": w.petition_id,
                "decided_at": w.decided_at,
            })
        })
        .collect();

    let fact_header = json!({
        "petition_id": l0.petition_id,
        "ritual": l0.ritual,
        "reagent": l0.reagent,
        "action": l0.action,
        "target_binding": l0.target_binding,
        "leyline_claims": claims_json,
        "blast_radius": {
            "direct_static": l0.blast_radius.direct_static,
            "cochange_ghosts": l0.blast_radius.cochange_ghosts,
        },
        "taint_paths": l0.taint_paths,
        "payload_preview": crate::sanitize_display_text(&l0.payload_preview),
        "redaction_count": l0.redaction_count,
        "writs": writs_json,
    });

    let advisory_notice: Option<&str> = match (b.advisory_status, &b.layer1) {
        (AdvisoryStatus::Unavailable, _) | (_, None) => Some("advisory unavailable"),
        (AdvisoryStatus::Partial, Some(_)) => Some("advisory partial"),
        (AdvisoryStatus::Ok, Some(_)) => None,
    };

    let layer1_dom = match (b.advisory_status, &b.layer1) {
        (AdvisoryStatus::Unavailable, _) | (_, None) => Value::Null,
        (_, Some(l1)) => {
            let render_bullet = |bullet: &AdvisoryBullet| -> Value {
                let unverified = bullet.needs_unverified_badge();
                let badge = if unverified {
                    Value::String(UNVERIFIED_BADGE.into())
                } else if bullet.is_hearsay() {
                    Value::String(HEARSAY_BADGE.into())
                } else {
                    Value::Null
                };
                let tallies_json: Vec<Value> = bullet
                    .tallies
                    .iter()
                    .map(|t| {
                        json!({
                            "tally_id": t.tally_id,
                            "kind": t.kind.as_str(),
                            "subject": t.subject,
                            "digest": t.digest,
                            "tool": t.tool,
                            "run_id": t.run_id,
                        })
                    })
                    .collect();
                let safe_rejected_reasons: Vec<String> = bullet
                    .rejected_tally_reasons
                    .iter()
                    .map(|r| crate::sanitize_display_text(r))
                    .collect();
                let safe_unverified_quotes: Vec<String> = bullet
                    .unverified_quotes
                    .iter()
                    .map(|q| crate::sanitize_display_text(q))
                    .collect();
                json!({
                    "text": crate::sanitize_display_text(&bullet.text),
                    "rendered_label": crate::sanitize_display_text(&bullet.rendered_label()),
                    "grounded": bullet.grounded,
                    "badge": badge,
                    "epistemic_status": bullet.epistemic.as_str(),
                    "epistemic_badge": bullet.epistemic_badge(),
                    "hearsay_downgraded": bullet.hearsay_downgraded,
                    "rejected_tally_reasons": safe_rejected_reasons,
                    "tallies": tallies_json,
                    "unverified_quotes": safe_unverified_quotes,
                })
            };
            let pros: Vec<Value> = l1.pros.iter().map(render_bullet).collect();
            let cons: Vec<Value> = l1.cons.iter().map(render_bullet).collect();
            let safe_questions: Vec<String> = l1
                .open_questions
                .iter()
                .map(|q| crate::sanitize_display_text(q))
                .collect();
            json!({
                "plain_primer": clamp_primer(&crate::sanitize_display_text(&l1.plain_primer)),
                "case_for": pros,
                "case_against": cons,
                "open_questions": safe_questions,
                "advocate_family": l1.advocate_family,
                "skeptic_family": l1.skeptic_family,
            })
        }
    };

    let inquest_dom = match &b.inquest {
        None => Value::Null,
        Some(inq) => {
            let receipts: Vec<Value> = inq
                .receipts
                .iter()
                .map(|r| {
                    json!({
                        "receipt_id": r.receipt_id,
                        "tool": crate::sanitize_display_text(&r.tool),
                        "verdict": r.verdict,
                        "digest": crate::sanitize_display_text(&r.digest),
                        "summary": crate::sanitize_display_text(&r.summary),
                        "read_only": r.read_only,
                        "mana_cost": r.mana_cost,
                        "verified_tally": r.verified_tally,
                        "badge": if r.verified_tally { TALLY_BADGE } else { HEARSAY_BADGE },
                        "downgrade_reason": r.downgrade_reason.as_deref().map(crate::sanitize_display_text),
                    })
                })
                .collect();
            json!({
                "budget_calls_used": inq.budget_calls_used,
                "budget_calls_max": inq.budget_calls_max,
                "elapsed_ms": inq.elapsed_ms,
                "hearsay_excluded_count": inq.hearsay_excluded_count,
                "receipts": receipts,
            })
        }
    };

    json!({
        "format": "scry-petition-card/1",
        "schema_version": b.schema_version,
        "advisory_badge": ADVISORY_ONLY_BADGE,
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": b.advisory_status.as_str(),
        "advisory_notice": advisory_notice,
        "authority_state": state.decision().as_str(),
        "authority_isolated": true,
        "permit_deny_hooks": {
            "permit_enabled": true,
            "deny_enabled": true,
        },
        "deterministic_fact_header": fact_header,
        "layer1_rendered": !layer1_dom.is_null(),
        "advisory_panel": layer1_dom,
        "inquest_panel": inquest_dom,
    })
}

/// Render a compact plain-text representation of the Petition Governance Cockpit card.
pub fn render_petition_card_text(state: &PetitionCockpitState) -> String {
    let b = &state.brief;
    let l0 = &b.layer0;
    let mut lines = Vec::new();
    lines.push(format!(
        "[{ADVISORY_ONLY_BADGE}] Petition {} · {} ({}) · state={}",
        l0.petition_id,
        l0.action,
        l0.ritual,
        state.decision().as_str()
    ));
    lines.push(format!(
        "reagent={} target={} redactions={} claims={} writs={} direct_blast={} ghosts={} taint={}",
        l0.reagent,
        l0.target_binding,
        l0.redaction_count,
        l0.leyline_claims.len(),
        l0.writs.len(),
        l0.blast_radius.direct_static.len(),
        l0.blast_radius.cochange_ghosts.len(),
        l0.taint_paths.len(),
    ));
    for w in &l0.writs {
        lines.push(format!(
            "WRIT {} [{}] threshold={} aspect={}: {}",
            w.writ_id,
            w.ruling.as_str(),
            w.threshold,
            w.aspect_digest,
            crate::sanitize_display_text(&w.rationale_summary)
        ));
    }
    lines.push(format!(
        "payload_preview: {}",
        crate::sanitize_display_text(&l0.payload_preview)
    ));

    if let Some(inq) = &b.inquest {
        lines.push(format!(
            "INQUEST budget={}/{} elapsed={}ms hearsay_excluded={}",
            inq.budget_calls_used,
            inq.budget_calls_max,
            inq.elapsed_ms,
            inq.hearsay_excluded_count
        ));
        for r in &inq.receipts {
            let badge = if r.verified_tally {
                TALLY_BADGE
            } else {
                HEARSAY_BADGE
            };
            lines.push(format!(
                "  RECEIPT {} {} tool=`{}` verdict={} digest={}",
                r.receipt_id,
                badge,
                crate::sanitize_display_text(&r.tool),
                r.verdict,
                crate::sanitize_display_text(&r.digest)
            ));
        }
    }

    match (b.advisory_status, &b.layer1) {
        (AdvisoryStatus::Unavailable, _) | (_, None) => {
            lines.push("notice: advisory unavailable".to_string());
        }
        (status, Some(l1)) => {
            if status == AdvisoryStatus::Partial {
                lines.push("notice: advisory partial".to_string());
            }
            lines.push(format!(
                "primer: {}",
                clamp_primer(&crate::sanitize_display_text(&l1.plain_primer))
            ));
            lines.push(format!(
                "models: advocate={} skeptic={}",
                l1.advocate_family, l1.skeptic_family
            ));
            for p in &l1.pros {
                lines.push(format!("FOR: {}", crate::sanitize_display_text(&p.rendered_label())));
            }
            for c in &l1.cons {
                lines.push(format!(
                    "AGAINST: {}",
                    crate::sanitize_display_text(&c.rendered_label())
                ));
            }
            for q in &l1.open_questions {
                lines.push(format!("QUESTION: {}", crate::sanitize_display_text(q)));
            }
        }
    }
    lines.join("\n")
}
