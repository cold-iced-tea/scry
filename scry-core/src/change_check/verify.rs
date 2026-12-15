//! `scry verify --diff`: built-in hazard rules over the added lines of a change.

use super::context::ContextRoot;
use super::contract::{CheckReport, Finding};
use super::diff::{
    apply_forward, matches_post_image, parse_unified_diff, split_text_lines, Deadline, FileDiff,
    LineKind, Limits, ParsedDiff,
};
use super::lexer::{code_of_line, squash_ws, Lang, LexState};
use super::rules::{conflict_marker, scan_code_line, RuleHit};

pub const VERIFY_CHECKER: &str = "scry-verify";

/// How scry treats a file, from its path alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileClass {
    Code(Lang),
    /// Docs, config and data text: no code hazards defined; conflict markers still checked.
    Inert,
    /// Opaque binary assets (images, fonts, archives): nothing to scan.
    BinaryAsset,
    /// Source in a language scry has no rules for.
    Unsupported,
}

fn lower_ext(path: &str) -> Option<String> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let (stem, ext) = base.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

pub fn classify_path(path: &str) -> FileClass {
    let base = path.rsplit('/').next().unwrap_or(path);
    let Some(ext) = lower_ext(path) else {
        let inert_names = [
            "LICENSE", "LICENCE", "COPYING", "NOTICE", "README", "CHANGELOG", "AUTHORS",
            "CODEOWNERS", "OWNERS", "VERSION", ".gitignore", ".gitattributes", ".editorconfig",
            ".dockerignore", ".gitmodules", ".mailmap", ".python-version", "py.typed",
        ];
        return if inert_names.iter().any(|n| base.eq_ignore_ascii_case(n)) {
            FileClass::Inert
        } else {
            FileClass::Unsupported
        };
    };
    match ext.as_str() {
        "rs" => FileClass::Code(Lang::Rust),
        "py" | "pyi" | "pyw" => FileClass::Code(Lang::Python),
        "md" | "markdown" | "rst" | "txt" | "adoc" | "toml" | "json" | "jsonl" | "yaml"
        | "yml" | "lock" | "cfg" | "ini" | "csv" | "tsv" | "xml" | "svg" | "license" | "snap"
        | "typed" | "in" | "ron" | "editorconfig" | "gitignore" | "gitattributes" => {
            FileClass::Inert
        }
        "png" | "jpg" | "jpeg" | "gif" | "ico" | "bmp" | "webp" | "woff" | "woff2" | "ttf"
        | "otf" | "eot" | "pdf" | "zip" | "gz" | "tgz" | "tar" | "xz" | "bz2" | "7z" | "whl"
        | "jar" | "so" | "dylib" | "dll" | "exe" | "bin" | "dat" | "db" | "sqlite" | "parquet"
        | "npy" | "npz" | "wasm" | "mp3" | "mp4" | "wav" | "ogg" | "avif" => {
            FileClass::BinaryAsset
        }
        _ => FileClass::Unsupported,
    }
}

/// Test files, where panicking placeholders and debug helpers are acceptable.
pub fn is_test_path(path: &str, lang: Lang) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    let base = comps.last().copied().unwrap_or("");
    let dir_hit = comps[..comps.len().saturating_sub(1)]
        .iter()
        .any(|c| matches!(*c, "tests" | "test" | "testing" | "benches"));
    match lang {
        Lang::Rust => dir_hit || base == "tests.rs" || base == "test.rs" || base.ends_with("_test.rs") || base.ends_with("_tests.rs"),
        Lang::Python => {
            dir_hit
                || base.starts_with("test_")
                || base.ends_with("_test.py")
                || base == "conftest.py"
        }
    }
}

/// A gate file (`scry-gate/*` JSON) added or changed by the diff.
pub fn is_gate_file(file: &FileDiff) -> bool {
    let p = file.path().to_ascii_lowercase();
    if p.ends_with(".scry") || p.ends_with(".scry-gate.json") {
        return true;
    }
    file.added_lines().any(|l| l.text.contains("scry-gate/"))
}

fn section_is_test(section: &str, lang: Lang) -> bool {
    match lang {
        Lang::Rust => {
            section.contains("mod tests")
                || section.contains("mod test ")
                || section.contains("#[cfg(test)]")
                || section.contains("#[test]")
        }
        Lang::Python => {
            let s = squash_ws(section);
            s.starts_with("classTest") || s.starts_with("deftest_") || s.starts_with("asyncdeftest_")
        }
    }
}

/// First line (1-based) of a top-level `#[cfg(test)]` in the post-image, if any.
fn post_image_test_start(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<usize> {
    if file.is_new() || file.symlink {
        return None;
    }
    let root = root?;
    let old = file.old_path.as_deref()?;
    let text = root.read(old)?;
    let post = match apply_forward(&text, file) {
        Some(p) => p,
        None if matches_post_image(&text, file) => text,
        None => return None,
    };
    split_text_lines(&post)
        .iter()
        .position(|l| l.trim() == "#[cfg(test)]")
        .map(|i| i + 1)
}

fn push_hits(out: &mut Vec<Finding>, file: &str, line: usize, hits: &[RuleHit]) {
    for h in hits {
        out.push(Finding::hazard(file, line, h.rule, h.message));
    }
}

/// Scan one code file's added lines. Returns `Err(())` on timeout.
fn scan_code_file(
    file: &FileDiff,
    lang: Lang,
    root: Option<&mut ContextRoot>,
    deadline: &Deadline,
    out: &mut Vec<Finding>,
) -> Result<(), ()> {
    let path = file.path();
    let test_file = is_test_path(path, lang);
    let post_test_start = post_image_test_start(file, root);
    let mut hits: Vec<RuleHit> = Vec::new();
    let mut seen = 0usize;
    for hunk in &file.hunks {
        let mut state = LexState::default();
        let mut in_test_ctx = test_file || section_is_test(&hunk.section, lang);
        for line in &hunk.lines {
            if line.kind == LineKind::Removed {
                continue;
            }
            seen += 1;
            if seen.is_multiple_of(1024) && deadline.expired() {
                return Err(());
            }
            // Threat T6: a bare CR inside a line splits it visually; scan every segment.
            for seg in line.text.split('\r') {
                let code = code_of_line(lang, seg, &mut state);
                if lang == Lang::Rust && (code.contains("#[cfg(test)]") || code.contains("#[test]"))
                {
                    in_test_ctx = true;
                }
                if lang == Lang::Python {
                    let sq = squash_ws(&code);
                    if sq.starts_with("deftest_") || sq.starts_with("classTest") {
                        in_test_ctx = true;
                    }
                }
                if line.kind != LineKind::Added {
                    continue;
                }
                hits.clear();
                if let Some(h) = conflict_marker(seg) {
                    hits.push(h);
                }
                let in_test =
                    in_test_ctx || post_test_start.is_some_and(|t| line.new_no > t);
                scan_code_line(lang, &code, in_test, &mut hits);
                push_hits(out, path, line.new_no, &hits);
            }
        }
    }
    Ok(())
}

fn scan_text_file(file: &FileDiff, out: &mut Vec<Finding>) {
    for line in file.added_lines() {
        for seg in line.text.split('\r') {
            if let Some(h) = conflict_marker(seg) {
                push_hits(out, file.path(), line.new_no, &[h]);
            }
        }
    }
}

/// Judge a parsed diff with the built-in hazard rules.
pub fn verify_parsed(
    parsed: &ParsedDiff,
    mut root: Option<&mut ContextRoot>,
    deadline: &Deadline,
) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for file in &parsed.files {
        if deadline.expired() {
            return vec![Finding::abstain(
                "",
                0,
                "timeout",
                "time budget exhausted before the diff was fully scanned",
            )];
        }
        let path = file.path();
        let class = if file.symlink {
            FileClass::Inert
        } else {
            classify_path(path)
        };
        for a in &file.anomalies {
            if a.is_structural() || class != FileClass::BinaryAsset {
                out.push(Finding::abstain(path, a.line(), a.rule(), a.message()));
            }
        }
        if is_gate_file(file) {
            out.push(Finding::abstain(
                path,
                0,
                "gate_verifier_unavailable",
                "change adds or edits a scry-gate file and this build has no gate verifier",
            ));
        }
        match class {
            FileClass::Code(lang) => {
                if scan_code_file(file, lang, root.as_deref_mut(), deadline, &mut out).is_err() {
                    return vec![Finding::abstain(
                        "",
                        0,
                        "timeout",
                        "time budget exhausted before the diff was fully scanned",
                    )];
                }
            }
            FileClass::Inert | FileClass::BinaryAsset => scan_text_file(file, &mut out),
            FileClass::Unsupported => {
                scan_text_file(file, &mut out);
                if file.has_additions() {
                    out.push(Finding::abstain(
                        path,
                        0,
                        "unsupported_language",
                        "added lines in a language scry has no hazard rules for",
                    ));
                }
            }
        }
    }
    out
}

/// `scry verify --diff`: parse and judge `diff_text`.
pub fn verify_diff(diff_text: &str, root: Option<&mut ContextRoot>, limits: &Limits) -> CheckReport {
    let deadline = Deadline::start(limits);
    let findings = match parse_unified_diff(diff_text, limits, &deadline) {
        Ok(parsed) => verify_parsed(&parsed, root, &deadline),
        Err(abort) => vec![Finding::abstain("", abort.line(), abort.rule(), abort.message())],
    };
    CheckReport::new(VERIFY_CHECKER, findings)
}
