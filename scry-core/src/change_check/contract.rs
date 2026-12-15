//! Shared checker verdict contract (`scry verify --diff`, `scry gate-diff --diff`).
//!
//! stdout carries exactly one JSON object:
//! `{"checker", "verdict": "flag"|"clear"|"unknown", "findings": [{"file", "line", "rule",
//! "message"}], "timing_ms"}`. Exit codes: 0 clear, 1 flag, 3 unknown, 2 usage error (no
//! verdict object). `unknown` is an abstention and is never reported as `clear`.

use serde_json::{json, Value};

/// Process exit code for a usage error (bad flags, unreadable input path). No verdict is printed.
pub const EXIT_USAGE: i32 = 2;

/// Maximum findings serialized into one verdict (the rest are summarized in one finding), and
/// the most findings of one kind a checker collects.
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

/// Per-file scan and post-image evidence entry (Reader interface: C2a, C3a, S13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReport {
    pub path: String,
    pub post_image_sha256: Option<String>,
    pub scanned: bool,
    pub section_count: usize,
}

/// A finished checker report.
#[derive(Debug, Clone)]
pub struct CheckReport {
    pub checker: &'static str,
    pub findings: Vec<Finding>,
    /// Per-file scan and post-image digest inventory (`files` array in JSON output).
    pub files: Vec<FileReport>,
    /// Findings past the per-kind cap that were counted but not collected.
    pub omitted: usize,
    pub timing_ms: u64,
    /// Version of the `git` used for the cross-check (`None` when it did not run).
    pub git_version: Option<String>,
    /// R35: verified 40-hex parent tree SHA-1 (from `--root-manifest` or git `HEAD`).
    pub parent_tree: Option<String>,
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
            files: Vec::new(),
            omitted: 0,
            timing_ms: 0,
            git_version: None,
            parent_tree: None,
        }
    }

    /// Verdict per shared rules V1–V3:
    /// - V1: any root reason (`unsupported_format`, `context_missing`, `root_not_parent`) forces
    ///   `unknown`, whatever else was found.
    /// - V2: D1 `test_path_hit` and D6 `code_include` (build/startup config) force `unknown`.
    /// - Otherwise: `flag` if any hazard, else `unknown` if any abstention, else `clear`.
    pub fn verdict(&self) -> Verdict {
        let forces_unknown = self.findings.iter().any(|f| {
            f.kind == FindingKind::Abstain
                && (matches!(
                    f.rule.as_str(),
                    "unsupported_format"
                        | "context_missing"
                        | "root_not_parent"
                        | "test_path_hit"
                        | "macro_unverified"
                        | "duplicate_section"
                        | "input_too_large"
                        | "parse_disagrees_with_git"
                        | "name_mismatch"
                        | "encoding_unverified"
                ) || (f.rule == "code_include"
                    && (f.message.contains("(D6)")
                        || f.message.contains("(S14)")
                        || f.message.contains("(V3)"))))
        });
        if forces_unknown {
            return Verdict::Unknown;
        }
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
        let further = self.findings.len().saturating_sub(MAX_FINDINGS) + self.omitted;
        if further > 0 {
            findings.push(json!({
                "file": "",
                "line": 0,
                "rule": "findings_truncated",
                "message": format!("{further} further findings omitted"),
            }));
        }
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|fr| {
                json!({
                    "path": safe_label(&fr.path),
                    "post_image_sha256": fr.post_image_sha256,
                    "scanned": fr.scanned,
                    "section_count": fr.section_count,
                })
            })
            .collect();
        let mut reasons: Vec<&str> = Vec::new();
        for f in &self.findings {
            if f.kind == FindingKind::Abstain && !reasons.contains(&f.rule.as_str()) {
                reasons.push(f.rule.as_str());
            }
        }
        let rule_hits: Vec<Value> = self
            .findings
            .iter()
            .filter(|f| {
                f.kind == FindingKind::Hazard
                    || (f.kind == FindingKind::Advisory
                        && matches!(f.rule.as_str(), "corpus_canary_rs" | "corpus_canary_py"))
            })
            .map(|f| {
                json!({
                    "rule_id": f.rule,
                    "path": f.file,
                })
            })
            .collect();
        json!({
            "checker": self.checker,
            "verdict": self.verdict().as_str(),
            "reasons": reasons,
            "findings": findings,
            "files": files,
            "rule_hits": rule_hits,
            "timing_ms": self.timing_ms,
            "git_version": self.git_version,
            "parent_tree": self.parent_tree,
        })
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(&self.to_json()).unwrap_or_else(|_| {
            // Serialization of plain strings/numbers cannot fail; stay fail-closed anyway.
            format!(
                "{{\"checker\":\"{}\",\"verdict\":\"unknown\",\"reasons\":[],\"findings\":[],\"files\":[],\"rule_hits\":[],\"timing_ms\":0,\"git_version\":null}}",
                self.checker
            )
        })
    }
}

/// Unicode format characters (general category `Cf`, Unicode 15.1).
const FORMAT_CHARS: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// True for every code point of general category `Cc` (control), `Cf` (format: bidi, zero-width,
/// soft hyphen, tags), `Zl` (U+2028) and `Zp` (U+2029).
fn is_unsafe_char(c: char) -> bool {
    if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
        return true;
    }
    let v = u32::from(c);
    FORMAT_CHARS.iter().any(|&(lo, hi)| (lo..=hi).contains(&v))
}

/// Make a diff-derived label safe to echo (threat T5): every control, format, line-separator
/// and paragraph-separator character becomes `?`, and the label is capped at
/// [`MAX_LABEL_CHARS`] characters.
pub fn safe_label(raw: &str) -> String {
    let mut out = String::new();
    for (count, c) in raw.chars().enumerate() {
        if count >= MAX_LABEL_CHARS {
            out.push_str("...");
            break;
        }
        out.push(if is_unsafe_char(c) { '?' } else { c });
    }
    out
}

/// As [`safe_label`] without the length cap: for one-line operator messages on stderr.
pub fn safe_text(raw: &str) -> String {
    raw.chars()
        .map(|c| if is_unsafe_char(c) { '?' } else { c })
        .collect()
}

/// Collects findings with at most [`MAX_FINDINGS`] of each kind (threat T4: a diff with a
/// million flagged lines must not build a million findings). Past the cap only a count is
/// kept. Every kind keeps its first findings, so the verdict is the same as with no cap.
#[derive(Debug, Default)]
pub struct FindingSink {
    items: Vec<Finding>,
    files: Vec<FileReport>,
    per_kind: [usize; 3],
    omitted: usize,
}

impl FindingSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_files(&mut self, files: Vec<FileReport>) {
        self.files = files;
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// R15: when `--root` was supplied without a complete-root proof, convert any newly emitted
    /// `context_missing` abstentions (from needing `--root`) into `root_not_parent`.
    pub fn rewrite_context_missing_to_root_not_parent(&mut self, from: usize) {
        for f in self.items.iter_mut().skip(from) {
            if f.kind == FindingKind::Abstain && f.rule == "context_missing" {
                f.rule = "root_not_parent".to_string();
                f.message = "--root is not a complete parent tree (requires clean git work tree or matching --root-manifest) (R15)".to_string();
            }
        }
    }

    pub fn push(&mut self, f: Finding) {
        let k = match f.kind {
            FindingKind::Hazard => 0,
            FindingKind::Abstain => 1,
            FindingKind::Advisory => 2,
        };
        if self.per_kind[k] >= MAX_FINDINGS {
            self.omitted += 1;
            return;
        }
        self.per_kind[k] += 1;
        self.items.push(f);
    }

    pub fn extend(&mut self, it: impl IntoIterator<Item = Finding>) {
        for f in it {
            self.push(f);
        }
    }

    /// V3: suppress any hazard hit inside a file reached through a `code_include` route in this
    /// diff so the route reason produces `unknown`, never `flag`.
    pub fn suppress_routed_hazards(
        &mut self,
        routed_files: &std::collections::HashSet<String>,
        routed_dirs: &[String],
    ) {
        if routed_files.is_empty() && routed_dirs.is_empty() {
            return;
        }
        self.items.retain(|f| {
            if f.kind != FindingKind::Hazard {
                return true;
            }
            let in_routed_file = routed_files.contains(&f.file);
            let in_routed_dir = routed_dirs
                .iter()
                .any(|d| !d.is_empty() && f.file.starts_with(&format!("{d}/")));
            !(in_routed_file || in_routed_dir)
        });
    }

    pub fn into_report(self, checker: &'static str) -> CheckReport {
        let mut r = CheckReport::new(checker, self.items);
        r.files = self.files;
        r.omitted = self.omitted;
        r
    }
}
