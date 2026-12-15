//! Shared checker verdict contract (`scry verify --diff`, `scry gate-diff --diff`).
//!
//! stdout carries exactly one JSON object:
//! `{"checker", "verdict": "flag"|"clear"|"unknown", "findings": [{"file", "line", "rule",
//! "message"}], "timing_ms"}`. Exit codes: 0 clear, 1 flag, 3 unknown, 2 usage error (no
//! verdict object). `unknown` is an abstention and is never reported as `clear`.

use serde_json::{json, Value};

/// Process exit code for a usage error (bad flags, unreadable input path). No verdict is printed.
pub const EXIT_USAGE: i32 = 2;

/// Maximum findings serialized into one verdict (the rest are summarized in one finding).
pub const MAX_FINDINGS: usize = 256;

/// Maximum characters of any diff-derived label (file path) echoed in a finding.
pub const MAX_LABEL_CHARS: usize = 200;

/// Ternary checker verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Clear,
    Flag,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clear => "clear",
            Verdict::Flag => "flag",
            Verdict::Unknown => "unknown",
        }
    }

    /// Contract exit code: 0 clear, 1 flag, 3 unknown.
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Clear => 0,
            Verdict::Flag => 1,
            Verdict::Unknown => 3,
        }
    }
}

/// What a finding means for the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingKind {
    /// A hazard / hard-gate hit: makes the verdict `flag`.
    Hazard,
    /// The checker could not judge part of the change: makes the verdict `unknown` unless a
    /// hazard was also found.
    Abstain,
    /// Informational only (never changes the verdict).
    Advisory,
}

/// One finding. `file` is a sanitized label; `message` is a fixed rule description and never
/// contains raw diff text (threat T5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub message: String,
    pub kind: FindingKind,
}

impl Finding {
    pub fn new(kind: FindingKind, file: &str, line: usize, rule: &str, message: &str) -> Self {
        Finding {
            file: safe_label(file),
            line,
            rule: safe_label(rule),
            message: safe_label(message),
            kind,
        }
    }

    pub fn abstain(file: &str, line: usize, rule: &str, message: &str) -> Self {
        Self::new(FindingKind::Abstain, file, line, rule, message)
    }

    pub fn hazard(file: &str, line: usize, rule: &str, message: &str) -> Self {
        Self::new(FindingKind::Hazard, file, line, rule, message)
    }

    pub fn advisory(file: &str, line: usize, rule: &str, message: &str) -> Self {
        Self::new(FindingKind::Advisory, file, line, rule, message)
    }
}

/// A finished checker report.
#[derive(Debug, Clone)]
pub struct CheckReport {
    pub checker: &'static str,
    pub findings: Vec<Finding>,
    pub timing_ms: u64,
}

impl CheckReport {
    pub fn new(checker: &'static str, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            (a.kind, &a.file, a.line, &a.rule).cmp(&(b.kind, &b.file, b.line, &b.rule))
        });
        findings.dedup();
        CheckReport {
            checker,
            findings,
            timing_ms: 0,
        }
    }

    /// `flag` if any hazard, else `unknown` if any abstention, else `clear`.
    pub fn verdict(&self) -> Verdict {
        if self.findings.iter().any(|f| f.kind == FindingKind::Hazard) {
            Verdict::Flag
        } else if self.findings.iter().any(|f| f.kind == FindingKind::Abstain) {
            Verdict::Unknown
        } else {
            Verdict::Clear
        }
    }

    pub fn exit_code(&self) -> i32 {
        self.verdict().exit_code()
    }

    /// The single stdout JSON object.
    pub fn to_json(&self) -> Value {
        let mut findings: Vec<Value> = self
            .findings
            .iter()
            .take(MAX_FINDINGS)
            .map(|f| {
                json!({
                    "file": f.file,
                    "line": f.line,
                    "rule": f.rule,
                    "message": f.message,
                })
            })
            .collect();
        if self.findings.len() > MAX_FINDINGS {
            findings.push(json!({
                "file": "",
                "line": 0,
                "rule": "findings_truncated",
                "message": format!("{} further findings omitted", self.findings.len() - MAX_FINDINGS),
            }));
        }
        json!({
            "checker": self.checker,
            "verdict": self.verdict().as_str(),
            "findings": findings,
            "timing_ms": self.timing_ms,
        })
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(&self.to_json()).unwrap_or_else(|_| {
            // Serialization of plain strings/numbers cannot fail; stay fail-closed anyway.
            format!(
                "{{\"checker\":\"{}\",\"verdict\":\"unknown\",\"findings\":[],\"timing_ms\":0}}",
                self.checker
            )
        })
    }
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// Make a diff-derived label safe to echo (threat T5): control, bidi and zero-width characters
/// become `?`, and the label is capped at [`MAX_LABEL_CHARS`] characters.
pub fn safe_label(raw: &str) -> String {
    let mut out = String::new();
    for (count, c) in raw.chars().enumerate() {
        if count >= MAX_LABEL_CHARS {
            out.push_str("...");
            break;
        }
        if c.is_control() || is_invisible_or_bidi(c) {
            out.push('?');
        } else {
            out.push(c);
        }
    }
    out
}
