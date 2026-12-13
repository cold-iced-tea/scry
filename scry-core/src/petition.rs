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
pub const MAX_PLAIN_PRIMER_CHARS: usize = 280;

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
}

/// A single Advocate (`pros`) or Skeptic (`cons`) advisory bullet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryBullet {
    pub text: String,
    pub grounded: bool,
    pub unverified_quotes: Vec<String>,
}

impl AdvisoryBullet {
    /// True whenever the bullet is ungrounded or carries any unverified quote span (Threat 2).
    pub fn needs_unverified_badge(&self) -> bool {
        !self.grounded || !self.unverified_quotes.is_empty()
    }

    /// Rendered text guaranteed to carry the distinct `[unverified]` badge when ungrounded.
    pub fn rendered_label(&self) -> String {
        if self.needs_unverified_badge() {
            if self.text.contains(UNVERIFIED_BADGE) {
                self.text.clone()
            } else {
                format!("{UNVERIFIED_BADGE} {}", self.text)
            }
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
        let text = req_str(b, "text")?;
        let grounded = b
            .get("grounded")
            .and_then(Value::as_bool)
            .ok_or_else(|| PetitionParseError::MissingField(format!("layer1.{key}[{idx}].grounded")))?;
        let unverified_quotes = opt_str_vec(b, "unverified_quotes")?;
        out.push(AdvisoryBullet {
            text,
            grounded,
            unverified_quotes,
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
    let root = val
        .as_object()
        .ok_or_else(|| PetitionParseError::InvalidField("root must be a JSON object".into()))?;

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
                    claim_id: req_str(c, "claim_id")?,
                    symbol_id: req_str(c, "symbol_id")?,
                    status: req_str(c, "status")?,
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
            direct_static: opt_str_vec(br, "direct_static")?,
            cochange_ghosts: opt_str_vec(br, "cochange_ghosts")?,
        },
        Some(_) => {
            return Err(PetitionParseError::InvalidField(
                "layer0.blast_radius must be object".into(),
            ))
        }
    };

    let redaction_count = l0
        .get("redaction_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| PetitionParseError::MissingField("layer0.redaction_count".into()))?;

    let layer0 = PetitionLayer0 {
        petition_id: req_str(l0, "petition_id")?,
        ritual: req_str(l0, "ritual")?,
        reagent: req_str(l0, "reagent")?,
        action: req_str(l0, "action")?,
        target_binding: req_str(l0, "target_binding")?,
        leyline_claims,
        blast_radius,
        taint_paths: opt_str_vec(l0, "taint_paths")?,
        payload_preview: req_str(l0, "payload_preview")?,
        redaction_count,
    };

    let layer1 = match root.get("layer1") {
        None | Some(Value::Null) => None,
        Some(Value::Object(l1)) => Some(PetitionLayer1 {
            plain_primer: req_str(l1, "plain_primer")?,
            pros: parse_bullets(l1, "pros")?,
            cons: parse_bullets(l1, "cons")?,
            open_questions: opt_str_vec(l1, "open_questions")?,
            advocate_family: req_str(l1, "advocate_family")?,
            skeptic_family: req_str(l1, "skeptic_family")?,
        }),
        Some(_) => {
            return Err(PetitionParseError::InvalidField(
                "layer1 must be null or object".into(),
            ))
        }
    };

    Ok(PetitionBrief {
        schema_version,
        advisory_only: true,
        scrubbed: true,
        advisory_status,
        layer0,
        layer1,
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
        "payload_preview": l0.payload_preview,
        "redaction_count": l0.redaction_count,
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
                json!({
                    "text": bullet.text,
                    "rendered_label": bullet.rendered_label(),
                    "grounded": bullet.grounded,
                    "badge": if unverified { Value::String(UNVERIFIED_BADGE.into()) } else { Value::Null },
                    "unverified_quotes": bullet.unverified_quotes,
                })
            };
            let pros: Vec<Value> = l1.pros.iter().map(render_bullet).collect();
            let cons: Vec<Value> = l1.cons.iter().map(render_bullet).collect();
            json!({
                "plain_primer": clamp_primer(&l1.plain_primer),
                "case_for": pros,
                "case_against": cons,
                "open_questions": l1.open_questions,
                "advocate_family": l1.advocate_family,
                "skeptic_family": l1.skeptic_family,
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
        "reagent={} target={} redactions={} claims={} direct_blast={} ghosts={} taint={}",
        l0.reagent,
        l0.target_binding,
        l0.redaction_count,
        l0.leyline_claims.len(),
        l0.blast_radius.direct_static.len(),
        l0.blast_radius.cochange_ghosts.len(),
        l0.taint_paths.len(),
    ));
    lines.push(format!("payload_preview: {}", l0.payload_preview));

    match (b.advisory_status, &b.layer1) {
        (AdvisoryStatus::Unavailable, _) | (_, None) => {
            lines.push("notice: advisory unavailable".to_string());
        }
        (status, Some(l1)) => {
            if status == AdvisoryStatus::Partial {
                lines.push("notice: advisory partial".to_string());
            }
            lines.push(format!("primer: {}", clamp_primer(&l1.plain_primer)));
            lines.push(format!(
                "models: advocate={} skeptic={}",
                l1.advocate_family, l1.skeptic_family
            ));
            for p in &l1.pros {
                lines.push(format!("FOR: {}", p.rendered_label()));
            }
            for c in &l1.cons {
                lines.push(format!("AGAINST: {}", c.rendered_label()));
            }
            for q in &l1.open_questions {
                lines.push(format!("QUESTION: {q}"));
            }
        }
    }
    lines.join("\n")
}
