//! `scry verify --diff`: built-in hazard rules over the added lines of a change.

use super::context::{ContextRoot, ReadOutcome};
use super::contract::{CheckReport, Finding, FindingSink};
use super::diff::{
    apply_forward, matches_post_image, parse_unified_diff, split_text_lines, Deadline, FileDiff,
    Hunk, HunkLine, LineKind, Limits, ParsedDiff, Transfer,
};
use super::git_check::{cross_check, git_version};
use super::lexer::{code_of_line, has_token, squash_ws, Lang, LexState};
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

/// Test files, where panicking placeholders and debug helpers would be acceptable. Since round 3
/// (D1) the exemption never makes a hit clear: a hit it would drop is `unknown`
/// (`test_path_hit`), so code reached from production through a test path is never passed. The
/// exemption comes from where the file sits, never from hunk-header text or markers inside the diff, which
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

/// The whole post-image of a file, verified against the hunks: a clean new file's own lines
/// (one `-0,0 +1,N` hunk), the root's copy when it already holds every hunk's new side at its
/// stated position, or the root's copy with the hunks applied. `None` when no verified
/// post-image is available. A new file with any other hunk shape has none: an applier places
/// its lines by offset.
pub fn verified_post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<String> {
    if file.is_new() {
        if !file.is_clean_new() {
            return None;
        }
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
    out.whole_image = true;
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

/// How a reading's hits count toward the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The file lexed from a known start (line 1, or the default state of a hunk): hits flag.
    Primary,
    /// The added text with strings and comments left in: hits flag. Code routes and
    /// non-ASCII are not judged on it (string and comment text is in it).
    Raw,
    /// A hunk lexed from another start state that could be the true one (see
    /// [`LexState::alternate_starts`]): any hit is `unknown` (`lex_state_unverified`).
    Alternate,
}

/// Per-file scanning context.
struct CodeScan<'a> {
    lang: Lang,
    in_test: bool,
    path: &'a str,
    parsed: &'a ParsedDiff,
    out: &'a mut FindingSink,
}

impl CodeScan<'_> {
    fn abstain(&mut self, line: usize, rule: &str, message: &str) {
        self.out.push(Finding::abstain(self.path, line, rule, message));
    }

    /// Judge one reading of one added line segment.
    fn judge(&mut self, line: usize, code: &str, raw: &str, reading: Reading) {
        let mut hits = Vec::new();
        scan_code_line(self.lang, code, false, &mut hits);
        if reading == Reading::Alternate {
            if !hits.is_empty() {
                self.abstain(
                    line,
                    "lex_state_unverified",
                    "a hunk read from another possible string or comment start state has a hit; needs --root",
                );
            }
        } else {
            // A test path never makes a hit clear: a hit that only the test exemption would
            // drop is `unknown` (test_path_hit). Test-weakening rules still flag.
            let mut kept = Vec::new();
            if self.in_test {
                scan_code_line(self.lang, code, true, &mut kept);
            }
            for h in &hits {
                if !self.in_test || kept.contains(h) {
                    self.out.push(Finding::hazard(self.path, line, h.rule, h.message));
                } else {
                    self.abstain(
                        line,
                        "test_path_hit",
                        "hit in a test path or test module; test exemptions never make a hit clear",
                    );
                }
            }
        }
        if reading == Reading::Raw {
            return;
        }
        let (route, non_ascii) = match self.lang {
            Lang::Rust => (
                rust_routes(code, raw).into_iter().any(|(is_path, target)| {
                    !target.is_some_and(|t| route_target_scanned(self.parsed, self.path, &t, is_path))
                }),
                false,
            ),
            Lang::Python => (false, !code.is_ascii()),
        };
        if reading == Reading::Alternate {
            if route || non_ascii {
                self.abstain(
                    line,
                    "lex_state_unverified",
                    "a hunk read from another possible string or comment start state has a hit; needs --root",
                );
            }
            return;
        }
        if route {
            self.abstain(
                line,
                "code_include",
                "#[path] or include! brings in code that is not a .rs file scanned in this diff",
            );
        }
        if non_ascii {
            self.abstain(
                line,
                "python_non_ascii_code",
                "non-ASCII character in Python code outside strings and comments (NFKC identifiers)",
            );
        }
    }
}

/// Code-arrival routes in one lexed Rust reading: `#[path = ..]` (also through `cfg_attr`) and
/// any use of `include!`, `include_str!` or `include_bytes!` (a use, so an alias is caught too).
/// Each comes with its target string when one can be read from `raw`, and whether it is a
/// `#[path]`.
pub fn rust_routes(code: &str, raw: &str) -> Vec<(bool, Option<String>)> {
    let sq = squash_ws(code);
    let mut v = Vec::new();
    if sq.contains("#[path") || sq.contains("#![path") || (sq.contains("cfg_attr") && sq.contains("path="))
    {
        v.push((true, literal_after(raw, "path")));
    }
    for tok in ["include", "include_str", "include_bytes"] {
        if has_token(code, tok) {
            v.push((false, literal_after(raw, tok)));
        }
    }
    v
}

/// The first plain string literal after `tok` in `raw`.
fn literal_after(raw: &str, tok: &str) -> Option<String> {
    let rest = &raw[raw.find(tok)? + tok.len()..];
    let after = &rest[rest.find('"')? + 1..];
    let t = &after[..after.find('"')?];
    (!t.contains('\\') && !t.is_empty()).then(|| t.to_string())
}

/// `base` joined with the relative `rel`, with `.` and `..` resolved. `None` when it leaves
/// the top or `rel` is absolute.
fn join_rel(base: &str, rel: &str) -> Option<String> {
    if rel.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = base.split('/').filter(|c| !c.is_empty()).collect();
    for c in rel.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    Some(parts.join("/"))
}

/// True when a `#[path]` or `include!` target named in `from` resolves to a `.rs` file that
/// this diff adds or changes, so it is scanned as Rust here.
fn route_target_scanned(parsed: &ParsedDiff, from: &str, target: &str, is_path: bool) -> bool {
    if !target.ends_with(".rs") {
        return false;
    }
    let (dir, base) = from.rsplit_once('/').unwrap_or(("", from));
    let mut bases = vec![dir.to_string()];
    if let Some(stem) = base.strip_suffix(".rs") {
        if is_path && !matches!(stem, "mod" | "lib" | "main") {
            bases.push(if dir.is_empty() { stem.to_string() } else { format!("{dir}/{stem}") });
        }
    }
    bases.iter().filter_map(|b| join_rel(b, target)).any(|n| {
        parsed.files.iter().any(|f| {
            !f.is_deleted()
                && f.new_path.as_deref() == Some(n.as_str())
                && section_classes(f).contains(&FileClass::Code(Lang::Rust))
        })
    })
}

/// A section that changes how code reaches the build: any change to a `build.rs`, or a
/// `Cargo.toml` change to a target path (`path =`, `build =`, `[[bin]]`, `[lib]`), to workspace
/// `members`, or to a bare string array element (which may be a `members` entry).
pub fn changes_code_route(file: &FileDiff) -> bool {
    let base = |n: &str| n.rsplit('/').next().unwrap_or(n).to_string();
    let names = file.all_names();
    let changed = || {
        file.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind != LineKind::Context)
    };
    if names.iter().any(|n| base(n) == "build.rs")
        && (changed().next().is_some() || file.transfer.is_some() || file.binary)
    {
        return true;
    }
    names.iter().any(|n| base(n) == "Cargo.toml")
        && changed().any(|l| {
            let sq = squash_ws(&l.text);
            sq.contains("path=")
                || sq.contains("build=")
                || sq.starts_with("[[bin]]")
                || sq.starts_with("[lib]")
                || sq.contains("members")
                || sq.starts_with('"')
        })
}

/// The encoding a Python coding cookie names (`# -*- coding: NAME -*-`), as Python's own
/// `^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)` reads it.
fn python_cookie(line: &str) -> Option<&str> {
    let s = line.trim_start_matches([' ', '\t', '\x0c']).strip_prefix('#')?;
    let (pos, _) = s
        .match_indices("coding")
        .find(|(p, _)| matches!(s.as_bytes().get(p + 6), Some(b':' | b'=')))?;
    let v = s[pos + 7..].trim_start_matches([' ', '\t']);
    let end = v
        .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .unwrap_or(v.len());
    (end > 0).then(|| &v[..end])
}

/// Source encodings that read ASCII text as ASCII.
fn python_cookie_ok(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('_', "-");
    matches!(n.as_str(), "utf-8" | "utf8" | "ascii" | "latin-1" | "iso-8859-1")
}

/// Scan one code file's added lines with one language's rules (conflict markers are scanned
/// once per file by [`scan_text_file`]). Returns `Err(())` on timeout.
///
/// The lexer carries string and comment state across lines, as Rust and Python do. With a
/// verified post-image (`post`), it reads the file from line 1, so every added line is lexed in
/// its true state. A clean new file (one `-0,0 +1,N` hunk) is lexed from its first line. Any
/// other hunk's numbers prove nothing about where it lands, so each hunk is read three ways:
/// from the default state, raw (strings and comments left in), and from every other start
/// state that could be the true one. A hit in the first two flags; a hit only in the third is
/// `unknown` (`lex_state_unverified`).
fn scan_code_file(
    file: &FileDiff,
    scan: &mut CodeScan<'_>,
    post: Option<&str>,
    deadline: &Deadline,
) -> Result<(), ()> {
    let mut seen = 0usize;
    let mut tick = || {
        seen += 1;
        if seen.is_multiple_of(1024) && deadline.expired() {
            Err(())
        } else {
            Ok(())
        }
    };
    let line1 = file.starts_at_line_1();
    if scan.lang == Lang::Python {
        let cookie_lines: Vec<(usize, &str)> = match post {
            Some(p) => split_text_lines(p).into_iter().take(2).enumerate().map(|(i, l)| (i + 1, l)).collect(),
            None => file
                .hunks
                .iter()
                .flat_map(|h| h.lines.iter())
                .filter(|l| l.kind != LineKind::Removed && (!line1 || l.new_no <= 2))
                .map(|l| (l.new_no, l.text.as_str()))
                .collect(),
        };
        for (no, text) in cookie_lines {
            if python_cookie(text).is_some_and(|c| !python_cookie_ok(c)) {
                scan.abstain(
                    no,
                    "python_source_encoding",
                    "Python coding cookie names an encoding that reads the source differently",
                );
            }
        }
    }
    if let Some(post) = post {
        let last = file.added_lines().map(|l| l.new_no).max().unwrap_or(0);
        let mut st = LexState::default();
        let mut lexed: Vec<Vec<String>> = Vec::with_capacity(last);
        for line in split_text_lines(post).into_iter().take(last) {
            tick()?;
            lexed.push(line.split('\r').map(|seg| code_of_line(scan.lang, seg, &mut st)).collect());
        }
        for line in file.added_lines() {
            tick()?;
            let Some(segs) = line.new_no.checked_sub(1).and_then(|i| lexed.get(i)) else {
                scan.abstain(
                    line.new_no,
                    "post_image_line_missing",
                    "added line is not in the verified post-image",
                );
                continue;
            };
            for (code, raw) in segs.iter().zip(line.text.split('\r')) {
                scan.judge(line.new_no, code, raw, Reading::Primary);
            }
        }
        return Ok(());
    }
    for hunk in &file.hunks {
        let texts: Vec<&str> = hunk
            .lines
            .iter()
            .filter(|l| l.kind != LineKind::Removed)
            .map(|l| l.text.as_str())
            .collect();
        let mut starts = vec![(LexState::default(), Reading::Primary)];
        if !line1 {
            match LexState::alternate_starts(scan.lang, &texts) {
                Some(alts) => starts.extend(alts.into_iter().map(|s| (s, Reading::Alternate))),
                None => scan.abstain(
                    hunk.new_start,
                    "lex_state_unverified",
                    "too many possible string or comment start states to read the hunk; needs --root",
                ),
            }
        }
        for (start, reading) in starts {
            let mut state = start;
            for line in &hunk.lines {
                if line.kind == LineKind::Removed {
                    continue;
                }
                tick()?;
                // Threat T6: a bare CR inside a line splits it visually; scan every segment.
                for seg in line.text.split('\r') {
                    let code = code_of_line(scan.lang, seg, &mut state);
                    if line.kind != LineKind::Added {
                        continue;
                    }
                    scan.judge(line.new_no, &code, seg, reading);
                    if reading == Reading::Primary && !line1 {
                        scan.judge(line.new_no, seg, seg, Reading::Raw);
                    }
                }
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
        if changes_code_route(file) {
            out.push(Finding::abstain(
                path,
                0,
                "code_include",
                "change to build.rs or to a Cargo.toml target path or workspace members",
            ));
        }
        // With --root, lex the verified post-image from line 1, whatever the hunk numbers say.
        // A section whose hunks hold the whole file from line 1 (a clean new file, or a copy
        // or rename target expanded to its whole post-image) is already lexed from line 1.
        let post: Option<String> =
            if !code_langs.is_empty() && file.has_additions() && !file.starts_at_line_1() {
                verified_post_image(file, root.as_deref_mut())
            } else {
                None
            };
        for class in &classes {
            match class {
                FileClass::Code(lang) => {
                    let in_test = section_is_test_path(file, *lang, parsed, root.as_deref_mut());
                    let mut scan = CodeScan {
                        lang: *lang,
                        in_test,
                        path,
                        parsed,
                        out: &mut out,
                    };
                    if scan_code_file(file, &mut scan, post.as_deref(), deadline).is_err() {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// R3-H1 layer: an added line the post-image does not hold is `unknown`, never skipped.
    #[test]
    fn post_image_lookup_miss_is_unknown() {
        let d = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -3,1 +3,2 @@\n fn a() {}\n+fn b() {}\n";
        let limits = Limits::default();
        let deadline = Deadline::start(&limits);
        let parsed = parse_unified_diff(d, &limits, &deadline).unwrap();
        let mut out = FindingSink::new();
        let mut scan = CodeScan {
            lang: Lang::Rust,
            in_test: false,
            path: "src/a.rs",
            parsed: &parsed,
            out: &mut out,
        };
        // A post-image two lines long cannot hold line 4.
        scan_code_file(&parsed.files[0], &mut scan, Some("x\ny\n"), &deadline).unwrap();
        let r = out.into_report(VERIFY_CHECKER);
        assert!(
            r.findings.iter().any(|f| f.rule == "post_image_line_missing"),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn python_cookie_reads_like_python() {
        assert_eq!(python_cookie("# -*- coding: utf-7 -*-"), Some("utf-7"));
        assert_eq!(python_cookie("  # vim: set fileencoding=latin-1 :"), Some("latin-1"));
        assert_eq!(python_cookie("x = 1  # coding: utf-7"), None);
        assert!(python_cookie_ok("UTF_8") && !python_cookie_ok("utf-7"));
    }
}
