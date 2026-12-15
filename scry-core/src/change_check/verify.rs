//! `scry verify --diff`: built-in hazard rules over the added lines of a change.
//!
//! Full-context, real-parser contract:
//! - A `clear` verdict requires the complete post-change text of every touched code file,
//!   either from a clean new file (`--- /dev/null`, single `-0,0 +1,N` hunk) or by applying
//!   the diff to `--root` (parent tree, verified by git blob id when `index <old>..<new>` is
//!   present, with exact context and no fuzz).
//! - Without `--root`, any edit to an existing code file is `unknown` (`context_missing`).
//! - Complete post-images are parsed with tree-sitter (`ts_scan`). There is no hand-written
//!   lexer and no dual-reading fallback.

use super::context::{git_blob_sha1, ContextRoot, ReadOutcome};
use super::contract::{CheckReport, Finding, FindingSink};
use super::diff::{
    apply_forward, matches_post_image, parse_unified_diff, split_text_lines, Deadline, FileDiff,
    Hunk, HunkLine, LineKind, Limits, ParsedDiff, Transfer,
};
use super::git_check::{cross_check, git_version};
use super::rules::{conflict_marker, RuleHit};
use super::ts_scan::{
    rust_file_routes, rust_parent_declares_only_cfg_test, scan_python_post_image,
    scan_rust_post_image, Lang, ScanTimeout,
};
use std::collections::BTreeSet;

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

/// Test files, where panicking placeholders and debug helpers would be acceptable. Under D1 the
/// exemption never makes a hit clear: a hit it would drop is `unknown` (`test_path_hit`), so
/// code reached from production through a test path is never passed.
///
/// - Rust: only a crate-level `tests/`, `benches/` or `examples/` directory, which cargo builds
///   as separate targets: the first path component, or (with `--root`) the component directly
///   under a directory that holds a `Cargo.toml`. A file anywhere else, `src/` included, is
///   exempt only when `--root` shows its parent module declares it as `#[cfg(test)] mod x;`
///   (resolved from the parent's tree-sitter syntax tree).
/// - Python: `test_*.py` and `*_test.py` under a `tests/` or `test/` directory. `conftest.py`
///   and anything in a `testing/` package are always scanned.
/// - A name with an empty, `.` or `..` component is never a test path.
pub fn is_test_path(
    path: &str,
    lang: Lang,
    parsed: Option<&ParsedDiff>,
    mut root: Option<&mut ContextRoot>,
    deadline: &Deadline,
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
                (Some(p), Some(r)) => declared_cfg_test(path, p, r, deadline),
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
/// `#[cfg(test)] mod x;` in its tree-sitter syntax tree (with no `#[path]`, `cfg_attr`,
/// `include!` or `macro_rules!`).
pub fn declared_cfg_test(
    path: &str,
    parsed: &ParsedDiff,
    root: &mut ContextRoot,
    deadline: &Deadline,
) -> bool {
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
        if !rust_parent_declares_only_cfg_test(&text, &module, deadline) {
            // If this candidate mentions the module without exclusive #[cfg(test)], fail closed.
            if text.contains(&format!("mod {module}")) || text.contains(&format!("mod\t{module}")) {
                return false;
            }
            continue;
        }
        found = true;
    }
    found
}

/// Outcome of building a complete post-image for a touched file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostImage {
    Verified(String),
    /// No `--root` was provided for an edit to an existing file.
    ContextMissing,
    /// The section has an `index <old>..<new>` header and the `--root` file's git blob id does
    /// not start with `<old>`.
    RootNotParent,
    /// The hunks did not apply cleanly at `old_start` with exact context (no offset, no fuzz).
    PatchDoesNotApply,
}

fn new_file_post_text(file: &FileDiff) -> String {
    let mut s = String::new();
    for line in file
        .hunks
        .iter()
        .flat_map(|h| h.lines.iter())
        .filter(|l| l.kind != LineKind::Removed)
    {
        s.push_str(&line.text);
        s.push('\n');
    }
    s
}

/// Build the complete post-image of `file`:
/// - For a clean new file (`--- /dev/null`, single `-0,0 +1,N` hunk) or an already-expanded
///   `whole_image` transfer: directly from the hunks.
/// - For an existing file: requires `--root` (the parent tree). When `index <old>..<new>` is
///   present, the root file's git blob id must start with `<old>` (`RootNotParent` otherwise).
///   Hunks are applied at exact `old_start` with exact context (`PatchDoesNotApply` otherwise).
pub fn verified_post_image_checked(
    file: &FileDiff,
    root: Option<&mut ContextRoot>,
) -> PostImage {
    if file.whole_image {
        return PostImage::Verified(new_file_post_text(file));
    }
    if file.is_new() {
        return if file.is_clean_new() {
            PostImage::Verified(new_file_post_text(file))
        } else {
            PostImage::PatchDoesNotApply
        };
    }
    let Some(root) = root else {
        return PostImage::ContextMissing;
    };
    let Some(old) = file.old_path.as_deref() else {
        return PostImage::PatchDoesNotApply;
    };
    let ReadOutcome::Text(t) = root.read_checked(old) else {
        return if file.index_blobs.is_some() {
            PostImage::RootNotParent
        } else {
            PostImage::PatchDoesNotApply
        };
    };
    if let Some((old_hex, _)) = &file.index_blobs {
        if !git_blob_sha1(t.as_bytes()).starts_with(old_hex.as_str()) {
            return PostImage::RootNotParent;
        }
    }
    match apply_forward(&t, file).filter(|post| matches_post_image(post, file)) {
        Some(post) => PostImage::Verified(post),
        None => PostImage::PatchDoesNotApply,
    }
}

/// Convenience wrapper returning `Some(post)` only when [`verified_post_image_checked`] yields
/// [`PostImage::Verified`].
pub fn verified_post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<String> {
    match verified_post_image_checked(file, root) {
        PostImage::Verified(s) => Some(s),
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
    deadline: &Deadline,
) -> bool {
    file.all_names()
        .iter()
        .all(|n| is_test_path(n, lang, Some(parsed), root.as_deref_mut(), deadline))
}

/// Whether a copy or rename brings content that the hunks alone do not show into a place
/// judged more strictly than its source: always for a copy; for a rename, when the class or
/// the test status of the two ends differs.
fn transfer_needs_scan(
    file: &FileDiff,
    parsed: &ParsedDiff,
    mut root: Option<&mut ContextRoot>,
    deadline: &Deadline,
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
            is_test_path(from, lang, Some(parsed), root.as_deref_mut(), deadline)
                != is_test_path(to, lang, Some(parsed), root, deadline)
        }
        _ => false,
    }
}

/// The whole post-image of a copy or rename target as one all-added hunk, read through the
/// confined parent `--root` (checked by `index <old>..<new>` blob id when present).
pub fn transfer_post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<FileDiff> {
    let root = root?;
    let from = file.names.from.as_deref()?;
    let ReadOutcome::Text(src) = root.read_checked(from) else {
        return None;
    };
    if let Some((old_hex, _)) = &file.index_blobs {
        if !git_blob_sha1(src.as_bytes()).starts_with(old_hex.as_str()) {
            return None;
        }
    }
    let post = apply_forward(&src, file)?;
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

/// True when a `#[path]` or `include!` target named in `from` resolves to a non-test `.rs`
/// file that this diff adds or changes, so it is scanned as production Rust here.
pub fn route_target_scanned(parsed: &ParsedDiff, from: &str, target: &str, is_path: bool) -> bool {
    if !target.ends_with(".rs") {
        return false;
    }
    let (dir, base) = from.rsplit_once('/').unwrap_or(("", from));
    let mut bases = vec![dir.to_string()];
    if let Some(stem) = base.strip_suffix(".rs") {
        if is_path && !matches!(stem, "mod" | "lib" | "main") {
            bases.push(if dir.is_empty() {
                stem.to_string()
            } else {
                format!("{dir}/{stem}")
            });
        }
    }
    bases.iter().filter_map(|b| join_rel(b, target)).any(|n| {
        // Never exempt a route pointing into a crate-level test/bench/example directory.
        let comps: Vec<&str> = n.split('/').collect();
        if comps.iter().any(|c| matches!(*c, "tests" | "benches" | "examples")) {
            return false;
        }
        parsed.files.iter().any(|f| {
            !f.is_deleted()
                && f.new_path.as_deref() == Some(n.as_str())
                && section_classes(f).contains(&FileClass::Code(Lang::Rust))
        })
    })
}

/// Build configuration files that control what the toolchain compiles or executes (D6).
/// Any change to one of these gives `unknown` (`code_include`) without parsing which keys matter.
pub fn is_build_config_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    let base_lc = base.to_ascii_lowercase();
    if matches!(
        base_lc.as_str(),
        "cargo.toml" | "build.rs" | "pyproject.toml" | "setup.py" | "setup.cfg"
    ) {
        return true;
    }
    if base_lc.starts_with("rust-toolchain") {
        return true;
    }
    if base_lc.ends_with(".pth") && base_lc.len() > 4 {
        return true;
    }
    let stem = base_lc.split('.').next().unwrap_or("");
    if matches!(stem, "sitecustomize" | "usercustomize") {
        return true;
    }
    if path.split('/').any(|c| {
        let lc = c.to_ascii_lowercase();
        lc == "sitecustomize" || lc == "usercustomize"
    }) {
        return true;
    }
    let comps: Vec<&str> = path.split('/').collect();
    comps.len() >= 2
        && comps[comps.len() - 2].eq_ignore_ascii_case(".cargo")
        && base_lc.starts_with("config")
}

/// A section that touches any build-configuration file (D6).
pub fn changes_code_route(file: &FileDiff) -> bool {
    file.all_names().iter().any(|n| is_build_config_path(n))
}

/// True when `path` lies inside a Rust crate's `src/` tree.
fn is_in_rust_src(path: &str) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    comps.len() >= 2 && comps[..comps.len() - 1].contains(&"src")
}

/// The directory containing the `src/` tree and the `src` dir itself.
fn rust_src_roots(path: &str) -> Option<(String, String)> {
    let comps: Vec<&str> = path.split('/').collect();
    let idx = comps[..comps.len().saturating_sub(1)]
        .iter()
        .rposition(|&c| c == "src")?;
    let crate_root = comps[..idx].join("/");
    let src_dir = comps[..=idx].join("/");
    Some((crate_root, src_dir))
}

/// True when `path` lies inside a Python package: with `--root`, an ancestor directory holds
/// `__init__.py`; without `--root`, another file in the same diff is a Python file in the same
/// or an ancestor non-root directory.
fn is_in_python_pkg(
    path: &str,
    parsed: &ParsedDiff,
    root: Option<&mut ContextRoot>,
) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    if comps.len() < 2 {
        return false;
    }
    let dirs = &comps[..comps.len() - 1];
    if let Some(r) = root {
        for i in 1..=dirs.len() {
            let init = format!("{}/__init__.py", dirs[..i].join("/"));
            if matches!(r.read_checked(&init), ReadOutcome::Text(_)) {
                return true;
            }
        }
    }
    for f in &parsed.files {
        if !section_classes(f).contains(&FileClass::Code(Lang::Python)) {
            continue;
        }
        for n in f.all_names() {
            if let Some((py_dir, _)) = n.rsplit_once('/') {
                if !py_dir.is_empty()
                    && (path.starts_with(&format!("{py_dir}/"))
                        || dirs.join("/").starts_with(&format!("{py_dir}/"))
                        || dirs.join("/") == py_dir)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// True ONLY when `--root` proves that no `mod`, `#[path]`, `include*!` or build route reaches
/// the non-code file `target_path` (H5). Any uncertainty returns `false` (`code_reach_unproven`).
fn reachability_disproven_for_path(
    target_path: &str,
    parsed: &ParsedDiff,
    root: &mut ContextRoot,
    deadline: &Deadline,
) -> bool {
    let base = target_path.rsplit('/').next().unwrap_or(target_path);
    if is_in_rust_src(target_path) {
        let Some((crate_root, src_dir)) = rust_src_roots(target_path) else {
            return false;
        };
        let build_rs = if crate_root.is_empty() {
            "build.rs".to_string()
        } else {
            format!("{crate_root}/build.rs")
        };
        if !matches!(root.read_checked(&build_rs), ReadOutcome::Absent) {
            return false;
        }
        let mut manifests = vec![if crate_root.is_empty() {
            "Cargo.toml".to_string()
        } else {
            format!("{crate_root}/Cargo.toml")
        }];
        if !crate_root.is_empty() {
            manifests.push("Cargo.toml".to_string());
        }
        for m in manifests {
            match root.read_checked(&m) {
                ReadOutcome::Text(t) if t.contains(base) => return false,
                ReadOutcome::Absent => {}
                ReadOutcome::Text(_) => {}
                ReadOutcome::Refused => return false,
            }
        }
        for cfg in [".cargo/config", ".cargo/config.toml"] {
            match root.read_checked(cfg) {
                ReadOutcome::Text(t) if t.contains(base) => return false,
                ReadOutcome::Refused => return false,
                _ => {}
            }
        }
        let Some(rs_files) = root.list_files_with_ext(&src_dir, ".rs", 512) else {
            return false;
        };
        for rs in rs_files {
            if deadline.expired() {
                return false;
            }
            let touched = parsed
                .files
                .iter()
                .find(|f| f.all_names().iter().any(|n| *n == rs));
            let text = match touched {
                Some(f) if f.is_deleted() => continue,
                Some(f) => match verified_post_image(f, Some(&mut *root)) {
                    Some(t) => t,
                    None => return false,
                },
                None => match root.read_checked(&rs) {
                    ReadOutcome::Text(t) => t,
                    _ => return false,
                },
            };
            let Some(routes) = rust_file_routes(&text, deadline) else {
                return false;
            };
            for (is_path, target) in routes {
                let Some(t) = target else {
                    return false;
                };
                if t == base || t.ends_with(&format!("/{base}")) {
                    return false;
                }
                let (dir, rs_base) = rs.rsplit_once('/').unwrap_or(("", &rs));
                let mut bases = vec![dir.to_string()];
                if let Some(stem) = rs_base.strip_suffix(".rs") {
                    if is_path && !matches!(stem, "mod" | "lib" | "main") {
                        bases.push(if dir.is_empty() {
                            stem.to_string()
                        } else {
                            format!("{dir}/{stem}")
                        });
                    }
                }
                if bases
                    .iter()
                    .filter_map(|b| join_rel(b, &t))
                    .any(|resolved| resolved == target_path)
                {
                    return false;
                }
            }
        }
        return true;
    }
    if is_in_python_pkg(target_path, parsed, Some(&mut *root)) {
        let pkg_dir = target_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        for cfg in ["pyproject.toml", "setup.py", "setup.cfg"] {
            match root.read_checked(cfg) {
                ReadOutcome::Text(t) if t.contains(base) => return false,
                ReadOutcome::Refused => return false,
                _ => {}
            }
        }
        let Some(py_files) = root.list_files_with_ext(pkg_dir, ".py", 512) else {
            return false;
        };
        for py in py_files {
            match root.read_checked(&py) {
                ReadOutcome::Text(t) if t.contains(base) => return false,
                ReadOutcome::Text(_) => {}
                _ => return false,
            }
        }
        return true;
    }
    true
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
    matches!(
        n.as_str(),
        "utf-8" | "utf8" | "ascii" | "latin-1" | "iso-8859-1"
    )
}

/// Scan one code file using its verified complete post-image and tree-sitter.
#[allow(clippy::too_many_arguments)]
fn scan_code_file(
    file: &FileDiff,
    lang: Lang,
    in_test: bool,
    path: &str,
    parsed: &ParsedDiff,
    post: &str,
    deadline: &Deadline,
    out: &mut FindingSink,
) -> Result<(), ScanTimeout> {
    let post_lines = split_text_lines(post);
    let post_len = post_lines.len();
    let mut added_lines: BTreeSet<usize> = BTreeSet::new();
    let mut touched_lines: BTreeSet<usize> = BTreeSet::new();
    for hunk in &file.hunks {
        for line in &hunk.lines {
            if line.kind == LineKind::Removed {
                continue;
            }
            if line.new_no == 0 || line.new_no > post_len {
                if line.kind == LineKind::Added {
                    out.push(Finding::abstain(
                        path,
                        line.new_no,
                        "post_image_line_missing",
                        "added line is not in the verified post-image",
                    ));
                }
                continue;
            }
            touched_lines.insert(line.new_no);
            if line.kind == LineKind::Added {
                added_lines.insert(line.new_no);
            }
        }
    }
    if lang == Lang::Python {
        for (i, text) in post_lines.iter().take(2).enumerate() {
            if python_cookie(text).is_some_and(|c| !python_cookie_ok(c)) {
                out.push(Finding::abstain(
                    path,
                    i + 1,
                    "python_source_encoding",
                    "Python coding cookie names an encoding that reads the source differently",
                ));
            }
        }
        return scan_python_post_image(post, &added_lines, in_test, path, deadline, out);
    }
    scan_rust_post_image(
        post,
        &added_lines,
        &touched_lines,
        in_test,
        path,
        parsed,
        deadline,
        out,
    )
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
        let file = if transfer_needs_scan(file, parsed, root.as_deref_mut(), deadline) {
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
                "change touches a build configuration file (D6)",
            ));
        }
        if !file.is_deleted() && file.is_symlink() && !code_langs.is_empty() {
            out.push(Finding::abstain(
                path,
                0,
                "code_include",
                "symlink on a code path can point to unscanned content",
            ));
        }
        // H5: a non-code file added or changed inside a Rust crate's src tree or inside a
        // Python package is unknown (`code_reach_unproven`) unless --root proves no mod,
        // #[path], include or build route reaches it.
        let file_touched = !file.is_deleted()
            && (file.has_additions()
                || file.transfer.is_some()
                || file.binary
                || file.hunks.iter().any(|h| !h.lines.is_empty()));
        if file_touched && !file.gitlink && !changes_code_route(file) && code_langs.is_empty() {
            let reach_targets: Vec<&str> = file
                .all_names()
                .into_iter()
                .filter(|n| {
                    is_in_rust_src(n) || is_in_python_pkg(n, parsed, root.as_deref_mut())
                })
                .collect();
            if !reach_targets.is_empty() {
                let disproven = match root.as_deref_mut() {
                    Some(r) => reach_targets
                        .iter()
                        .all(|t| reachability_disproven_for_path(t, parsed, r, deadline)),
                    None => false,
                };
                if !disproven {
                    out.push(Finding::abstain(
                        path,
                        0,
                        "code_reach_unproven",
                        "non-code file added or changed inside a Rust src tree or Python package; cannot prove no mod, #[path], include or build route reaches it",
                    ));
                }
            }
        }

        // Full-context contract: every touched code file with additions needs its complete
        // post-image (clean new file, or parent --root verified by blob id + exact apply).
        let post: Option<String> = if !code_langs.is_empty() && file.has_additions() {
            match verified_post_image_checked(file, root.as_deref_mut()) {
                PostImage::Verified(s) => Some(s),
                PostImage::ContextMissing => {
                    out.push(Finding::abstain(
                        path,
                        0,
                        "context_missing",
                        "edit to an existing code file requires --root (parent tree) to parse the complete post-image",
                    ));
                    None
                }
                PostImage::RootNotParent => {
                    out.push(Finding::abstain(
                        path,
                        0,
                        "root_not_parent",
                        "the --root file's git blob id does not match the diff's index <old> hash",
                    ));
                    None
                }
                PostImage::PatchDoesNotApply => {
                    out.push(Finding::abstain(
                        path,
                        0,
                        "patch_does_not_apply",
                        "hunks did not apply to the --root file at old_start with exact context",
                    ));
                    None
                }
            }
        } else {
            None
        };

        for class in &classes {
            match class {
                FileClass::Code(lang) => {
                    if let Some(post_text) = post.as_deref() {
                        let in_test = section_is_test_path(
                            file,
                            *lang,
                            parsed,
                            root.as_deref_mut(),
                            deadline,
                        );
                        if scan_code_file(
                            file,
                            *lang,
                            in_test,
                            path,
                            parsed,
                            post_text,
                            deadline,
                            &mut out,
                        )
                        .is_err()
                        {
                            let mut t = FindingSink::new();
                            t.push(timeout());
                            return t;
                        }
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
            vec![Finding::abstain(
                "",
                abort.line(),
                abort.rule(),
                abort.message(),
            )],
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
        // A post-image two lines long cannot hold line 4.
        scan_code_file(
            &parsed.files[0],
            Lang::Rust,
            false,
            "src/a.rs",
            &parsed,
            "fn x() {}\nfn y() {}\n",
            &deadline,
            &mut out,
        )
        .unwrap();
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
        assert_eq!(
            python_cookie("  # vim: set fileencoding=latin-1 :"),
            Some("latin-1")
        );
        assert_eq!(python_cookie("x = 1  # coding: utf-7"), None);
        assert!(python_cookie_ok("UTF_8") && !python_cookie_ok("utf-7"));
    }
}
