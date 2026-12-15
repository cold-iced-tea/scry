//! `scry verify --diff`: built-in hazard rules over the added lines of a change.

use super::context::{ContextRoot, ReadOutcome};
use super::contract::{CheckReport, Finding, FindingSink};
use super::diff::{
    apply_forward, matches_post_image, parse_unified_diff, split_text_lines, Deadline, FileDiff,
    Hunk, HunkLine, LineKind, Limits, ParsedDiff, Transfer,
};
use super::git_check::cross_check;
use super::lexer::{code_of_line, Lang, LexState};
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

/// Test files, where panicking placeholders and debug helpers are acceptable. The exemption comes
/// from the path alone: never from hunk-header text or markers inside the file, which a diff can
/// forge or which `git apply` does not check.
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
    let named = file.all_names().iter().any(|n| {
        let p = n.to_ascii_lowercase();
        p.ends_with(".scry") || p.ends_with(".scry-gate.json")
    });
    named || file.added_lines().any(|l| l.text.contains("scry-gate/"))
}

/// The classes of every name in a section (`diff --git`, `---`, `+++`, rename/copy), without
/// repeats. A scanner applies all of them, so the strictest class always applies.
pub fn section_classes(file: &FileDiff) -> Vec<FileClass> {
    if file.symlink {
        return vec![FileClass::Inert];
    }
    let mut v: Vec<FileClass> = Vec::new();
    for n in file.all_names() {
        let c = classify_path(n);
        if !v.contains(&c) {
            v.push(c);
        }
    }
    v
}

/// True when every name in the section is a binary asset.
pub fn all_binary_assets(file: &FileDiff) -> bool {
    section_classes(file)
        .iter()
        .all(|c| *c == FileClass::BinaryAsset)
}

/// A test file only if every name in the section is a test path.
fn section_is_test_path(file: &FileDiff, lang: Lang) -> bool {
    file.all_names().iter().all(|n| is_test_path(n, lang))
}

/// Whether a copy or rename brings content that the hunks alone do not show into a place
/// judged more strictly than its source: always for a copy; for a rename, when the class or
/// the test status of the two ends differs.
fn transfer_needs_scan(file: &FileDiff) -> bool {
    let Some(t) = file.transfer else {
        return false;
    };
    if t == Transfer::Copy {
        return true;
    }
    let (Some(from), Some(to)) = (file.names.from.as_deref(), file.names.to.as_deref()) else {
        return true;
    };
    let (cf, ct) = (classify_path(from), classify_path(to));
    if cf != ct {
        return true;
    }
    match ct {
        FileClass::Code(lang) => is_test_path(from, lang) != is_test_path(to, lang),
        _ => false,
    }
}

/// The whole post-image of a copy or rename target as one all-added hunk, read through the
/// confined root: the target itself when the root is the post-change checkout, else the
/// source with the hunks applied. `None` when it cannot be read.
pub fn transfer_post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<FileDiff> {
    let root = root?;
    let from = file.names.from.as_deref()?;
    let to = file.names.to.as_deref()?;
    let post = match root.read_checked(to) {
        ReadOutcome::Text(t) if matches_post_image(&t, file) && !file.hunks.is_empty() => t,
        _ => match root.read_checked(from) {
            ReadOutcome::Text(t) => apply_forward(&t, file)?,
            ReadOutcome::Absent | ReadOutcome::Refused => return None,
        },
    };
    let lines: Vec<HunkLine> = split_text_lines(&post)
        .iter()
        .enumerate()
        .map(|(i, l)| HunkLine {
            kind: LineKind::Added,
            text: (*l).to_string(),
            new_no: i + 1,
            old_no: 0,
        })
        .collect();
    let mut out = file.clone();
    out.anomalies.clear();
    out.hunks = vec![Hunk {
        old_start: 0,
        old_len: 0,
        new_start: 1,
        new_len: lines.len(),
        section: String::new(),
        lines,
    }];
    Some(out)
}

fn push_hits(out: &mut FindingSink, file: &str, line: usize, hits: &[RuleHit]) {
    for h in hits {
        out.push(Finding::hazard(file, line, h.rule, h.message));
    }
}

/// Scan one code file's added lines with one language's rules (conflict markers are scanned
/// once per file by [`scan_text_file`]). Returns `Err(())` on timeout.
fn scan_code_file(
    file: &FileDiff,
    lang: Lang,
    deadline: &Deadline,
    out: &mut FindingSink,
) -> Result<(), ()> {
    let path = file.path();
    let in_test = section_is_test_path(file, lang);
    let mut hits: Vec<RuleHit> = Vec::new();
    let mut seen = 0usize;
    for hunk in &file.hunks {
        let mut state = LexState::default();
        let mut open_string_reported = false;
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
                if line.kind != LineKind::Added {
                    continue;
                }
                hits.clear();
                scan_code_line(lang, &code, in_test, &mut hits);
                push_hits(out, path, line.new_no, &hits);
            }
            // A normal Rust string still open after an added line: the lexer reads what follows
            // as string body, and a misjudged escape there would hide code.
            if line.kind == LineKind::Added
                && lang == Lang::Rust
                && state.in_rust_normal_string()
                && !open_string_reported
            {
                open_string_reported = true;
                out.push(Finding::abstain(
                    path,
                    line.new_no,
                    "string_open_at_line_end",
                    "a string literal is still open at the end of an added line; hunk not fully judged",
                ));
            }
        }
    }
    Ok(())
}

fn scan_text_file(file: &FileDiff, out: &mut FindingSink) {
    for line in file.added_lines() {
        for seg in line.text.split('\r') {
            if let Some(h) = conflict_marker(seg) {
                push_hits(out, file.path(), line.new_no, &[h]);
            }
        }
    }
}

fn timeout() -> Finding {
    Finding::abstain(
        "",
        0,
        "timeout",
        "time budget exhausted before the diff was fully scanned",
    )
}

/// Judge a parsed diff with the built-in hazard rules.
pub fn verify_parsed(
    parsed: &ParsedDiff,
    mut root: Option<&mut ContextRoot>,
    deadline: &Deadline,
) -> FindingSink {
    let mut out = FindingSink::new();
    for a in &parsed.stray {
        out.push(Finding::abstain("", a.line(), a.rule(), a.message()));
    }
    for file in &parsed.files {
        if deadline.expired() {
            let mut t = FindingSink::new();
            t.push(timeout());
            return t;
        }
        let path = file.path();
        let classes = section_classes(file);
        let assets_only = classes.iter().all(|c| *c == FileClass::BinaryAsset);
        for a in &file.anomalies {
            if a.is_structural() || !assets_only {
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
        // A copy, or a rename into a stricter class: the whole post-image counts as added.
        let expanded;
        let file = if transfer_needs_scan(file) && !file.symlink {
            match transfer_post_image(file, root.as_deref_mut()) {
                Some(f) => {
                    expanded = f;
                    &expanded
                }
                None => {
                    out.push(Finding::abstain(
                        path,
                        0,
                        "copy_rename_unscanned",
                        "copy or class-changing rename: the target's content needs --root to scan",
                    ));
                    file
                }
            }
        } else {
            file
        };
        scan_text_file(file, &mut out);
        let mut unsupported = false;
        for class in &classes {
            match class {
                FileClass::Code(lang) => {
                    if scan_code_file(file, *lang, deadline, &mut out).is_err() {
                        let mut t = FindingSink::new();
                        t.push(timeout());
                        return t;
                    }
                }
                FileClass::Inert | FileClass::BinaryAsset => {}
                FileClass::Unsupported => unsupported = true,
            }
        }
        if unsupported && file.has_additions() {
            out.push(Finding::abstain(
                path,
                0,
                "unsupported_language",
                "added lines in a language scry has no hazard rules for",
            ));
        }
    }
    out
}

/// `scry verify --diff`: parse and judge `diff_text`.
pub fn verify_diff(diff_text: &str, root: Option<&mut ContextRoot>, limits: &Limits) -> CheckReport {
    let deadline = Deadline::start(limits);
    match parse_unified_diff(diff_text, limits, &deadline) {
        Ok(parsed) => {
            let mut sink = verify_parsed(&parsed, root, &deadline);
            sink.extend(cross_check(diff_text, &parsed, limits.git, &deadline));
            sink.into_report(VERIFY_CHECKER)
        }
        Err(abort) => CheckReport::new(
            VERIFY_CHECKER,
            vec![Finding::abstain("", abort.line(), abort.rule(), abort.message())],
        ),
    }
}
