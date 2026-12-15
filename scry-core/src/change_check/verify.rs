//! `scry verify --diff`: built-in hazard rules over the added lines of a change.

use super::context::{ContextRoot, ReadOutcome};
use super::contract::{CheckReport, Finding, FindingSink};
use super::diff::{
    apply_forward, matches_post_image, parse_unified_diff, split_text_lines, Deadline, FileDiff,
    Hunk, HunkLine, LineKind, Limits, ParsedDiff, Transfer,
};
use super::git_check::{cross_check, git_version};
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

/// Test files, where panicking placeholders and debug helpers are acceptable. The exemption
/// comes from where the file sits, never from hunk-header text or markers inside the diff, which
/// a diff can forge or which `git apply` does not check.
///
/// - Rust: only a crate-level `tests/`, `benches/` or `examples/` directory, which cargo builds
///   as separate targets: the first path component, or (with `--root`) the component directly
///   under a directory that holds a `Cargo.toml`. A file anywhere else, `src/` included, is
///   exempt only when `--root` shows its parent module declares it as `#[cfg(test)] mod x;`
///   (see [`declared_cfg_test`]).
/// - Python: `test_*.py` and `*_test.py` under a `tests/` or `test/` directory. `conftest.py`
///   and anything in a `testing/` package are always scanned.
/// - A name with an empty, `.` or `..` component is never a test path.
pub fn is_test_path(
    path: &str,
    lang: Lang,
    parsed: Option<&ParsedDiff>,
    mut root: Option<&mut ContextRoot>,
) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    if comps.iter().any(|c| c.is_empty() || *c == "." || *c == "..") {
        return false;
    }
    let base = comps.last().copied().unwrap_or("");
    let dirs = &comps[..comps.len() - 1];
    match lang {
        Lang::Rust => {
            let target_dir = |c: &str| matches!(c, "tests" | "benches" | "examples");
            if dirs.first().is_some_and(|c| target_dir(c)) {
                return true;
            }
            if let Some(r) = root.as_deref_mut() {
                for (i, c) in dirs.iter().enumerate().skip(1) {
                    if target_dir(c) {
                        let manifest = format!("{}/Cargo.toml", dirs[..i].join("/"));
                        if matches!(r.read_checked(&manifest), ReadOutcome::Text(_)) {
                            return true;
                        }
                    }
                }
            }
            match (parsed, root) {
                (Some(p), Some(r)) => declared_cfg_test(path, p, r),
                _ => false,
            }
        }
        Lang::Python => {
            if base == "conftest.py" || dirs.contains(&"testing") {
                return false;
            }
            let named = (base.starts_with("test_") && base.ends_with(".py"))
                || base.ends_with("_test.py");
            named && dirs.iter().any(|c| matches!(*c, "tests" | "test"))
        }
    }
}

/// The parent-module files that could declare the Rust module at `path`, and its module name.
fn rust_parent_candidates(path: &str) -> Option<(String, Vec<String>)> {
    let (dir, base) = path.rsplit_once('/')?;
    let stem = base.strip_suffix(".rs")?;
    let (module, parent_dir) = if stem == "mod" {
        let (pd, m) = dir.rsplit_once('/')?;
        (m, pd)
    } else {
        if matches!(stem, "lib" | "main") {
            return None;
        }
        (stem, dir)
    };
    let mut cands = vec![format!("{parent_dir}.rs"), format!("{parent_dir}/mod.rs")];
    if parent_dir == "src" || parent_dir.ends_with("/src") {
        cands.push(format!("{parent_dir}/lib.rs"));
        cands.push(format!("{parent_dir}/main.rs"));
    }
    Some((module.to_string(), cands))
}

/// True when `--root` shows that the parent module of `path` declares it only as
/// `#[cfg(test)] mod x;` (every `mod x` declaration is test-only, and the parent uses no
/// `#[path]`, `cfg_attr` or `include!`). The parent is read after this diff's own hunks for
/// it, if any.
pub fn declared_cfg_test(path: &str, parsed: &ParsedDiff, root: &mut ContextRoot) -> bool {
    let Some((module, cands)) = rust_parent_candidates(path) else {
        return false;
    };
    let mut found = false;
    for cand in cands {
        let touched = parsed
            .files
            .iter()
            .find(|f| f.all_names().iter().any(|n| *n == cand));
        let text = match touched {
            Some(f) => match verified_post_image(f, Some(&mut *root)) {
                Some(t) if !f.is_deleted() => t,
                _ => continue,
            },
            None => match root.read_checked(&cand) {
                ReadOutcome::Text(t) => t,
                _ => continue,
            },
        };
        let mut st = LexState::default();
        let code: String = split_text_lines(&text)
            .iter()
            .map(|l| code_of_line(Lang::Rust, l, &mut st))
            .collect::<Vec<_>>()
            .join(" ");
        let squashed = squash_ws(&code);
        // `#[path]`, `cfg_attr(.., path = ..)` and `include!` can pull the same file into a
        // non-test build under another name.
        if ["#[path", "cfg_attr", "include!"]
            .iter()
            .any(|t| squashed.contains(t))
        {
            return false;
        }
        let decl_semi = format!("mod{module};");
        let decl_block = format!("mod{module}{{");
        let total = squashed.matches(&decl_semi).count() + squashed.matches(&decl_block).count();
        let gated = ["", "pub", "pub(crate)", "pub(super)"]
            .iter()
            .map(|vis| squashed.matches(&format!("#[cfg(test)]{vis}{decl_semi}")).count())
            .sum::<usize>();
        // Squashing whitespace can glue an identifier onto `mod`; such a match is not a
        // declaration of this module, and a miscount only withholds the exemption.
        if total > 0 {
            if gated != total {
                return false;
            }
            found = true;
        }
    }
    found
}

/// The whole post-image of a file, verified against the hunks: the new file's own lines, the
/// root's copy when it already holds every hunk's new side at its stated position, or the
/// root's copy with the hunks applied. `None` when no verified post-image is available.
pub fn verified_post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<String> {
    if file.is_new() {
        let lines: Vec<&str> = file
            .hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind != LineKind::Removed)
            .map(|l| l.text.as_str())
            .collect();
        return Some(lines.join("\n"));
    }
    let root = root?;
    if let Some(new) = file.new_path.as_deref() {
        if let ReadOutcome::Text(t) = root.read_checked(new) {
            if matches_post_image(&t, file) {
                return Some(t);
            }
        }
    }
    let old = file.old_path.as_deref()?;
    match root.read_checked(old) {
        ReadOutcome::Text(t) => {
            apply_forward(&t, file).filter(|post| matches_post_image(post, file))
        }
        _ => None,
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
    // A clean submodule bump (`Subproject commit <hex>` lines only) holds no file content.
    if file.gitlink {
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
fn section_is_test_path(
    file: &FileDiff,
    lang: Lang,
    parsed: &ParsedDiff,
    mut root: Option<&mut ContextRoot>,
) -> bool {
    file.all_names()
        .iter()
        .all(|n| is_test_path(n, lang, Some(parsed), root.as_deref_mut()))
}

/// Whether a copy or rename brings content that the hunks alone do not show into a place
/// judged more strictly than its source: always for a copy; for a rename, when the class or
/// the test status of the two ends differs.
fn transfer_needs_scan(
    file: &FileDiff,
    parsed: &ParsedDiff,
    mut root: Option<&mut ContextRoot>,
) -> bool {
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
        FileClass::Code(lang) => {
            is_test_path(from, lang, Some(parsed), root.as_deref_mut())
                != is_test_path(to, lang, Some(parsed), root)
        }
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
///
/// The lexer carries string and comment state across lines, as Rust and Python do. With a
/// verified post-image (`post`), it reads the file from line 1, so every added line is lexed in
/// its true state. Without one, a hunk that starts at line 1 is lexed from its first line; any
/// other hunk may start inside a string or comment, so each added line is also scanned raw
/// (strings and comments left in), and a hit under either reading counts.
fn scan_code_file(
    file: &FileDiff,
    lang: Lang,
    in_test: bool,
    post: Option<&str>,
    deadline: &Deadline,
    out: &mut FindingSink,
) -> Result<(), ()> {
    let path = file.path();
    let mut hits: Vec<RuleHit> = Vec::new();
    let mut seen = 0usize;
    let mut tick = || {
        seen += 1;
        if seen.is_multiple_of(1024) && deadline.expired() {
            Err(())
        } else {
            Ok(())
        }
    };
    if let Some(post) = post {
        let last = file.added_lines().map(|l| l.new_no).max().unwrap_or(0);
        let mut st = LexState::default();
        let mut lexed: Vec<Vec<String>> = Vec::with_capacity(last);
        for line in split_text_lines(post).into_iter().take(last) {
            tick()?;
            lexed.push(line.split('\r').map(|seg| code_of_line(lang, seg, &mut st)).collect());
        }
        for line in file.added_lines() {
            tick()?;
            let Some(segs) = line.new_no.checked_sub(1).and_then(|i| lexed.get(i)) else {
                continue;
            };
            for code in segs {
                hits.clear();
                scan_code_line(lang, code, in_test, &mut hits);
                push_hits(out, path, line.new_no, &hits);
            }
        }
        return Ok(());
    }
    for hunk in &file.hunks {
        let mut state = LexState::default();
        let both_readings = hunk.new_start > 1;
        for line in &hunk.lines {
            if line.kind == LineKind::Removed {
                continue;
            }
            tick()?;
            // Threat T6: a bare CR inside a line splits it visually; scan every segment.
            for seg in line.text.split('\r') {
                let code = code_of_line(lang, seg, &mut state);
                if line.kind != LineKind::Added {
                    continue;
                }
                hits.clear();
                scan_code_line(lang, &code, in_test, &mut hits);
                if both_readings {
                    scan_code_line(lang, seg, in_test, &mut hits);
                }
                push_hits(out, path, line.new_no, &hits);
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
        let file = if transfer_needs_scan(file, parsed, root.as_deref_mut()) {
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
        let code_langs: Vec<Lang> = classes
            .iter()
            .filter_map(|c| match c {
                FileClass::Code(l) => Some(*l),
                _ => None,
            })
            .collect();
        // With --root, lex the verified post-image from line 1. A section whose hunks all
        // start at line 1 (a new file, or a copy or rename target expanded to its whole
        // post-image) is already lexed from line 1.
        let post: Option<String> = if !code_langs.is_empty()
            && file.has_additions()
            && file.hunks.iter().any(|h| h.new_start > 1)
        {
            verified_post_image(file, root.as_deref_mut())
        } else {
            None
        };
        for class in &classes {
            match class {
                FileClass::Code(lang) => {
                    let in_test = section_is_test_path(file, *lang, parsed, root.as_deref_mut());
                    if scan_code_file(file, *lang, in_test, post.as_deref(), deadline, &mut out)
                        .is_err()
                    {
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
            let mut report = sink.into_report(VERIFY_CHECKER);
            report.git_version = git_version(limits.git, &deadline);
            report
        }
        Err(abort) => CheckReport::new(
            VERIFY_CHECKER,
            vec![Finding::abstain("", abort.line(), abort.rule(), abort.message())],
        ),
    }
}
