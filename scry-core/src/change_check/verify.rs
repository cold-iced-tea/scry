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

use super::context::{git_blob_sha1, sha256_hex, ContextRoot, ReadBytesOutcome, ReadOutcome};
use super::contract::{CheckReport, FileReport, Finding, FindingSink};
use super::diff::{
    apply_forward, apply_forward_exact_bytes, matches_post_image, new_file_exact_bytes,
    parse_unified_diff, split_text_lines, Deadline, FileDiff, Hunk, HunkLine, LineKind, Limits,
    ParsedDiff, Transfer,
};
use super::git_check::{cross_check, git_version};
use super::macros::{find_crate_and_workspace_roots, WorkspaceMacroIndex};
use super::rules::{conflict_marker, RuleHit};
use super::ts_scan::{
    rust_file_routes_for_s9, rust_parent_declares_only_cfg_test, scan_python_post_image,
    scan_rust_post_image, Lang, ScanTimeout,
};
use std::collections::{BTreeSet, HashMap, HashSet};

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
        | "jar" | "exe" | "bin" | "dat" | "db" | "sqlite" | "parquet"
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
    /// A new file (`--- /dev/null`) did not have a clean single `-0,0 +1,N` hunk shape (D2).
    NewFileHunkShape,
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

/// Minimum hex prefix length for an `index <old>..<new>` blob id when trusting `--root` (S11).
pub const MIN_INDEX_HEX_LEN: usize = 12;

/// Message emitted for `root_not_parent` (S11).
pub const ROOT_NOT_PARENT_MSG: &str =
    "--root does not match the diff's parent blob (requires an index line with >=12 hex chars or full id; run `git diff --full-index`)";

/// Verify that an existing file's `index <old>..<new>` header has at least 12 hex characters
/// (or full object id) and matches the `--root` file's git blob SHA-1 (S11), returning the raw
/// verified bytes.
fn verify_root_blob_raw(
    file: &FileDiff,
    root: &mut ContextRoot,
) -> Result<Option<Vec<u8>>, PostImage> {
    if file.is_new() || file.whole_image || file.gitlink {
        return Ok(None);
    }
    let Some(old) = file.old_path.as_deref() else {
        return Err(PostImage::PatchDoesNotApply);
    };
    let Some((old_hex, _)) = &file.index_blobs else {
        return Err(PostImage::RootNotParent);
    };
    if old_hex.len() < MIN_INDEX_HEX_LEN {
        return Err(PostImage::RootNotParent);
    }
    match root.read_bytes_checked(old) {
        ReadBytesOutcome::Bytes(bytes) => {
            if !git_blob_sha1(&bytes).starts_with(old_hex.as_str()) {
                return Err(PostImage::RootNotParent);
            }
            Ok(Some(bytes))
        }
        ReadBytesOutcome::Absent | ReadBytesOutcome::Refused => Err(PostImage::RootNotParent),
    }
}

/// Verify that an existing file's `index <old>..<new>` header has at least 12 hex characters
/// (or full object id) and matches the `--root` file's git blob SHA-1 (S11).
/// Returns `Ok(Some(utf8_text))` for a matching text file, `Ok(None)` for a matching binary file
/// or a new/gitlink/whole_image section, and `Err(PostImage::RootNotParent)` on any mismatch,
/// short/missing index id, or refused/missing file.
pub fn verify_root_blob(file: &FileDiff, root: &mut ContextRoot) -> Result<Option<String>, PostImage> {
    match verify_root_blob_raw(file, root)? {
        Some(bytes) => Ok(String::from_utf8(bytes).ok()),
        None => Ok(None),
    }
}

/// Build the complete post-image of `file`:
/// - For a clean new file (`--- /dev/null`, single `-0,0 +1,N` hunk) or an already-expanded
///   `whole_image` transfer: directly from the hunks.
/// - For an existing file: requires `--root` (the parent tree), an `index <old>..<new>` header
///   with at least 12 hex chars (or full id) matching the root file's git blob SHA-1
///   (`RootNotParent` otherwise, S11), and exact hunk application at `old_start` with exact
///   context (`PatchDoesNotApply` otherwise).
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
            PostImage::NewFileHunkShape
        };
    }
    let Some(root) = root else {
        return PostImage::ContextMissing;
    };
    let t = match verify_root_blob(file, root) {
        Ok(Some(text)) => text,
        Ok(None) => return PostImage::PatchDoesNotApply,
        Err(e) => return e,
    };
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
/// confined parent `--root` (checked by `index <old>..<new>` blob id with >=12 hex chars, S11).
pub fn transfer_post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<FileDiff> {
    let root = root?;
    let from = file.names.from.as_deref()?;
    let (old_hex, _) = file.index_blobs.as_ref()?;
    if old_hex.len() < MIN_INDEX_HEX_LEN {
        return None;
    }
    let ReadOutcome::Text(src) = root.read_checked(from) else {
        return None;
    };
    if !git_blob_sha1(src.as_bytes()).starts_with(old_hex.as_str()) {
        return None;
    }
    let post = apply_forward(&src, file)?;
    let lines: Vec<HunkLine> = split_text_lines(&post)
        .iter()
        .enumerate()
        .map(|(i, l)| HunkLine {
            kind: LineKind::Added,
            text: (*l).to_string(),
            had_crlf: false,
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
        no_trailing_newline_old: false,
        no_trailing_newline_new: false,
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
pub(crate) fn join_rel(base: &str, rel: &str) -> Option<String> {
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

/// True when a `#[path]` or `include!` target named in `from` resolves to a clean NEW non-test
/// `.rs` file whose whole post-image is scanned in this diff (S8).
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
            f.is_clean_new()
                && !f.is_symlink()
                && !f.binary
                && !f.gitlink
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
        "cargo.toml" | "cargo.lock" | "build.rs" | "pyproject.toml" | "setup.py" | "setup.cfg"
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

/// Compiled artefact files that carry executable bytecode or native code (S14).
/// Any change to one of these anywhere in the tree (including `__pycache__`) gives `unknown`
/// (`code_include`).
pub fn is_compiled_artefact_path(path: &str) -> bool {
    lower_ext(path).is_some_and(|ext| {
        matches!(
            ext.as_str(),
            "pyc" | "pyo" | "so" | "pyd" | "dylib" | "dll" | "rlib" | "a"
        )
    })
}

/// A section that touches any compiled artefact (S14).
pub fn changes_compiled_artefact(file: &FileDiff) -> bool {
    file.all_names().iter().any(|n| is_compiled_artefact_path(n))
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

/// True when `path` lies inside a Python package (an ancestor directory holds `__init__.py`
/// in `root` or `parsed`).
fn is_in_python_pkg(path: &str, parsed: &ParsedDiff, root: &mut ContextRoot) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    if comps.len() < 2 {
        return false;
    }
    let dirs = &comps[..comps.len() - 1];
    for i in 1..=dirs.len() {
        let init = format!("{}/__init__.py", dirs[..i].join("/"));
        if matches!(root.read_checked(&init), ReadOutcome::Text(_)) {
            return true;
        }
        if parsed
            .files
            .iter()
            .any(|f| !f.is_deleted() && f.all_names().iter().any(|n| *n == init))
        {
            return true;
        }
    }
    false
}

/// Result of checking whether a non-code file is reachable from code under `--root` (S9, V4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReachOutcome {
    /// Proven unreachable from any Rust or Python file under `--root`.
    Disproven,
    /// A known literal `#[path]` or `include*!` route in a `.rs` file names this file (V4 -> `code_include`).
    ProvenRoute,
    /// Reachability cannot be ruled out (`code_reach_unproven`).
    Unproven,
}

/// Check whether `--root` proves a literal route reaches `target_path` (`ProvenRoute` -> V4
/// `code_include`), proves no route reaches it (`Disproven`), or cannot rule out reach
/// (`Unproven` -> `code_reach_unproven`) (S9, V4).
pub(crate) fn check_noncode_reach(
    target_path: &str,
    parsed: &ParsedDiff,
    root: &mut ContextRoot,
    deadline: &Deadline,
) -> ReachOutcome {
    let base = target_path.rsplit('/').next().unwrap_or(target_path);

    // 1. Search EVERY `.rs` file under the root (plus any new `.rs` files in the diff) FIRST so
    //    a proven literal `#[path]` / `include*!` route reports `code_include` (V4).
    let mut unproven = false;
    match root.list_files_with_ext("", ".rs", 2048) {
        Some(mut rs_files) => {
            for f in &parsed.files {
                if !f.is_deleted() && section_classes(f).contains(&FileClass::Code(Lang::Rust)) {
                    if let Some(np) = f.new_path.as_deref() {
                        if !rs_files.iter().any(|x| x == np) {
                            rs_files.push(np.to_string());
                        }
                    }
                }
            }
            for rs in rs_files {
                if deadline.expired() {
                    return ReachOutcome::Unproven;
                }
                let touched = parsed
                    .files
                    .iter()
                    .find(|f| f.all_names().iter().any(|n| *n == rs));
                if touched.is_some_and(|f| f.is_deleted()) {
                    continue;
                }
                let rs_base = rs.rsplit('/').next().unwrap_or(&rs);
                if rs_base.eq_ignore_ascii_case("build.rs") {
                    unproven = true;
                    continue;
                }
                let text = match touched {
                    Some(f) => match verified_post_image(f, Some(&mut *root)) {
                        Some(t) => t,
                        None => {
                            unproven = true;
                            continue;
                        }
                    },
                    None => match root.read_checked(&rs) {
                        ReadOutcome::Text(t) => t,
                        _ => {
                            unproven = true;
                            continue;
                        }
                    },
                };
                let Some(routes) = rust_file_routes_for_s9(&text, deadline) else {
                    unproven = true;
                    continue;
                };
                let (rs_crate_root, _) = find_crate_and_workspace_roots(&rs, root);
                for (is_path, target) in routes {
                    let Some(t) = target else {
                        // S9 addendum: an unresolved route target (macro parameter, concat!,
                        // escapes, absolute path) anywhere under the root makes every changed
                        // non-code file give `code_reach_unproven`.
                        unproven = true;
                        continue;
                    };
                    if t.starts_with('/') || t.contains('\\') {
                        unproven = true;
                        continue;
                    }
                    let (dir, rs_name) = rs.rsplit_once('/').unwrap_or(("", &rs));
                    let mut bases = vec![dir.to_string()];
                    if rs_crate_root != dir {
                        bases.push(rs_crate_root.clone());
                    }
                    if let Some(stem) = rs_name.strip_suffix(".rs") {
                        if is_path && !matches!(stem, "mod" | "lib" | "main") {
                            bases.push(if dir.is_empty() {
                                stem.to_string()
                            } else {
                                format!("{dir}/{stem}")
                            });
                        }
                    }
                    if bases.iter().filter_map(|b| join_rel(b, &t)).any(|resolved| {
                        resolved == target_path
                            || (!resolved.is_empty()
                                && target_path.starts_with(&format!("{resolved}/")))
                            || (resolved.is_empty() && (t == "." || t == "./"))
                    }) {
                        return ReachOutcome::ProvenRoute;
                    }
                    // Basename match without direct relative resolution (e.g. Askama
                    // `#[template(path = "page.html")]` resolving under `templates/`): reach
                    // cannot be ruled out -> `code_reach_unproven`.
                    if t == base || t.ends_with(&format!("/{base}")) {
                        unproven = true;
                    }
                }
            }
        }
        None => unproven = true,
    }
    if unproven {
        return ReachOutcome::Unproven;
    }

    // 2. Non-code files inside a Rust `src/` tree or a Python package cannot be proven unreachable
    //    from dynamic loaders / proc-macros / package resources (S9).
    if is_in_rust_src(target_path) || is_in_python_pkg(target_path, parsed, root) {
        return ReachOutcome::Unproven;
    }

    // 3. Check Cargo manifests and .cargo/config* at root and ancestor directories.
    let mut manifest_paths: Vec<String> = vec!["Cargo.toml".to_string()];
    let comps: Vec<&str> = target_path.split('/').collect();
    if comps.len() >= 2 {
        for i in 1..comps.len() {
            manifest_paths.push(format!("{}/Cargo.toml", comps[..i].join("/")));
        }
    }
    for m in manifest_paths {
        match root.read_checked(&m) {
            ReadOutcome::Text(t) if t.contains(base) => return ReachOutcome::Unproven,
            ReadOutcome::Refused => return ReachOutcome::Unproven,
            _ => {}
        }
    }
    for cfg in [".cargo/config", ".cargo/config.toml"] {
        match root.read_checked(cfg) {
            ReadOutcome::Text(t) if t.contains(base) => return ReachOutcome::Unproven,
            ReadOutcome::Refused => return ReachOutcome::Unproven,
            _ => {}
        }
    }

    // 4. Check Python packaging configs and EVERY `.py` file under the root + touched `.py` post-images (S9).
    for cfg in ["pyproject.toml", "setup.py", "setup.cfg"] {
        match root.read_checked(cfg) {
            ReadOutcome::Text(t) if t.contains(base) => return ReachOutcome::Unproven,
            ReadOutcome::Refused => return ReachOutcome::Unproven,
            _ => {}
        }
    }
    let Some(mut py_files) = root.list_files_with_ext("", ".py", 2048) else {
        return ReachOutcome::Unproven;
    };
    for f in &parsed.files {
        if !f.is_deleted() && section_classes(f).contains(&FileClass::Code(Lang::Python)) {
            if let Some(np) = f.new_path.as_deref() {
                if !py_files.iter().any(|x| x == np) {
                    py_files.push(np.to_string());
                }
            }
        }
    }
    for py in py_files {
        if deadline.expired() {
            return ReachOutcome::Unproven;
        }
        let touched = parsed
            .files
            .iter()
            .find(|f| f.all_names().iter().any(|n| *n == py));
        let text = match touched {
            Some(f) if f.is_deleted() => continue,
            Some(f) => match verified_post_image(f, Some(&mut *root)) {
                Some(t) => t,
                None => return ReachOutcome::Unproven,
            },
            None => match root.read_checked(&py) {
                ReadOutcome::Text(t) => t,
                _ => return ReachOutcome::Unproven,
            },
        };
        if text.contains(base) {
            return ReachOutcome::Unproven;
        }
    }
    ReachOutcome::Disproven
}

/// Split at most the first two lines on universal newlines (`\r\n`, `\r`, `\n`) as CPython does
/// when scanning for a PEP 263 coding cookie (S3).
fn split_universal_first_two(s: &str) -> Vec<&str> {
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    let mut out = Vec::with_capacity(2);
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() && out.len() < 2 {
        if bytes[i] == b'\r' {
            out.push(&s[start..i]);
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            out.push(&s[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if out.len() < 2 && (start < bytes.len() || out.is_empty()) {
        out.push(&s[start..]);
    }
    out
}

/// The encoding a Python coding cookie names (`# -*- coding: NAME -*-`), matching CPython's
/// full PEP 263 regex `^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)` with backtracking across multiple
/// `coding[:=]` occurrences on the same comment line (S3).
fn python_cookie(line: &str) -> Option<&str> {
    let s = line
        .strip_prefix('\u{feff}')
        .unwrap_or(line)
        .trim_start_matches([' ', '\t', '\x0c'])
        .strip_prefix('#')?;
    for (pos, _) in s.match_indices("coding") {
        if !matches!(s.as_bytes().get(pos + 6), Some(b':' | b'=')) {
            continue;
        }
        let v = s[pos + 7..].trim_start_matches([' ', '\t']);
        let end = v
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .unwrap_or(v.len());
        if end > 0 {
            return Some(&v[..end]);
        }
    }
    None
}

/// Source encodings accepted by S3 (matching CPython's tokenizer normalisation):
/// lower-case, `_` to `-`; `utf-8` or a `utf-8-` prefix normalises to `utf-8`; accept a name that
/// normalises to `utf-8`, or exactly `utf8` or `ascii` (any case). Anything else gives `unknown`.
fn python_cookie_ok(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('_', "-");
    n == "utf-8" || n.starts_with("utf-8-") || n == "utf8" || n == "ascii"
}

/// Parse a Rust edition value (literal string or `edition.workspace = true`) to a year.
fn parse_edition_year(val: &toml::Value, root: &mut ContextRoot) -> Option<u32> {
    if let Some(s) = val.as_str() {
        return s.trim().parse::<u32>().ok();
    }
    if val
        .as_table()
        .and_then(|t| t.get("workspace"))
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        let ReadOutcome::Text(ws_text) = root.read_checked("Cargo.toml") else {
            return None;
        };
        let Ok(ws_doc) = toml::from_str::<toml::Value>(&ws_text) else {
            return None;
        };
        return ws_doc
            .get("workspace")
            .and_then(|w| w.get("package"))
            .and_then(|p| p.get("edition"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.trim().parse::<u32>().ok());
    }
    None
}

/// True when a Cargo target section (`[lib]`, `[[bin]]`, `[[test]]`, `[[bench]]`, `[[example]]`)
/// can compile `rel_to_crate` (S4).
fn target_can_compile(
    section: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    rel_to_crate: &str,
) -> bool {
    if let Some(p) = tbl.get("path").and_then(|v| v.as_str()) {
        let norm = p.strip_prefix("./").unwrap_or(p);
        if norm == rel_to_crate {
            return true;
        }
        if let Some((parent, _)) = norm.rsplit_once('/') {
            if !parent.is_empty() && rel_to_crate.starts_with(&format!("{parent}/")) {
                return true;
            }
        }
    }
    match section {
        "lib" | "bin" => rel_to_crate.starts_with("src/") || !rel_to_crate.contains('/'),
        "test" => rel_to_crate.starts_with("tests/"),
        "bench" => rel_to_crate.starts_with("benches/"),
        "example" => rel_to_crate.starts_with("examples/"),
        _ => true,
    }
}

/// Read the crate edition for `path` from `Cargo.toml` in the parent tree (`root`) (S4).
/// Returns `true` only when a `Cargo.toml` for the crate is read from `root` and every target
/// that can compile `path` (`[package]`, `[lib]`, `[[bin]]`, `[[test]]`, `[[bench]]`,
/// `[[example]]`) has edition 2021 or later (using the oldest edition that applies).
fn crate_edition_at_least_2021(path: &str, root: Option<&mut ContextRoot>) -> bool {
    let Some(root) = root else {
        return false;
    };
    let comps: Vec<&str> = path.split('/').collect();
    let dir_count = comps.len().saturating_sub(1);
    for depth in (0..=dir_count).rev() {
        let crate_dir = if depth == 0 {
            String::new()
        } else {
            comps[..depth].join("/")
        };
        let manifest_path = if crate_dir.is_empty() {
            "Cargo.toml".to_string()
        } else {
            format!("{crate_dir}/Cargo.toml")
        };
        let ReadOutcome::Text(text) = root.read_checked(&manifest_path) else {
            continue;
        };
        let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
            return false;
        };
        let Some(pkg) = doc.get("package").and_then(|v| v.as_table()) else {
            continue;
        };
        let pkg_year = match pkg.get("edition") {
            Some(ed) => match parse_edition_year(ed, root) {
                Some(yr) => yr,
                None => return false,
            },
            // Cargo defaults omitted edition to 2015.
            None => 2015,
        };
        let rel_to_crate = if crate_dir.is_empty() {
            path
        } else {
            path.strip_prefix(&format!("{crate_dir}/")).unwrap_or(path)
        };
        let mut oldest = pkg_year;
        if let Some(lib_tbl) = doc.get("lib").and_then(|v| v.as_table()) {
            if target_can_compile("lib", lib_tbl, rel_to_crate) {
                if let Some(ed) = lib_tbl.get("edition") {
                    let Some(yr) = parse_edition_year(ed, root) else {
                        return false;
                    };
                    oldest = oldest.min(yr);
                }
            }
        }
        for section in ["bin", "test", "bench", "example"] {
            if let Some(arr) = doc.get(section).and_then(|v| v.as_array()) {
                for item in arr {
                    let Some(tbl) = item.as_table() else {
                        continue;
                    };
                    if target_can_compile(section, tbl, rel_to_crate) {
                        if let Some(ed) = tbl.get("edition") {
                            let Some(yr) = parse_edition_year(ed, root) else {
                                return false;
                            };
                            oldest = oldest.min(yr);
                        }
                    }
                }
            }
        }
        return oldest >= 2021;
    }
    false
}

/// Scan one code file using its verified complete post-image and tree-sitter.
#[allow(clippy::too_many_arguments)]
fn scan_code_file(
    file: &FileDiff,
    lang: Lang,
    in_test: bool,
    path: &str,
    parsed: &ParsedDiff,
    mut root: Option<&mut ContextRoot>,
    ws_cache: &mut HashMap<String, WorkspaceMacroIndex>,
    routed_files: &mut HashSet<String>,
    routed_dirs: &mut Vec<String>,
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

    // S2: bare CR anywhere in a code post-image gives unknown `encoding_unverified`.
    let has_bare_cr = post.contains('\r');

    if lang == Lang::Python {
        let mut bad_encoding = false;
        // S3: split first two lines on \r\n, \r, \n; full PEP 263 regex; allow only none / utf-8 aliases / ascii.
        for (i, text) in split_universal_first_two(post).iter().enumerate() {
            if python_cookie(text).is_some_and(|c| !python_cookie_ok(c)) {
                out.push(Finding::abstain(
                    path,
                    i + 1,
                    "python_source_encoding",
                    "Python coding cookie names an encoding other than utf-8 or ascii (S3)",
                ));
                bad_encoding = true;
            }
        }
        if has_bare_cr {
            out.push(Finding::abstain(
                path,
                1,
                "encoding_unverified",
                "bare carriage return (CR) in code post-image (S2)",
            ));
            bad_encoding = true;
        }
        // Precedence: encoding reasons come before parse/route/rule hits.
        if bad_encoding {
            return Ok(());
        }
        // S1: any post-image starting (after optional BOM) with `#!` gives parse_error (no suffix exemption).
        let after_bom = post.strip_prefix('\u{feff}').unwrap_or(post);
        if after_bom.starts_with("#!") {
            out.push(Finding::abstain(
                path,
                1,
                "parse_error",
                "code post-image starts with #! (S1)",
            ));
            return Ok(());
        }
        return scan_python_post_image(post, &added_lines, in_test, path, deadline, out);
    }

    // Rust: S2 (bare CR) and S1 (leading #! after optional BOM) before tree-sitter.
    if has_bare_cr {
        out.push(Finding::abstain(
            path,
            1,
            "encoding_unverified",
            "bare carriage return (CR) in code post-image (S2)",
        ));
        return Ok(());
    }
    let after_bom = post.strip_prefix('\u{feff}').unwrap_or(post);
    if after_bom.starts_with("#!") {
        out.push(Finding::abstain(
            path,
            1,
            "parse_error",
            "Rust post-image starts with #! (shebang/inner-attribute ambiguity, S1)",
        ));
        return Ok(());
    }

    let edition_ge_2021 = crate_edition_at_least_2021(path, root.as_deref_mut());
    let ws_key = root.as_deref_mut().map(|r| {
        let (cr, _) = find_crate_and_workspace_roots(path, r);
        if !ws_cache.contains_key(&cr) {
            let idx = WorkspaceMacroIndex::build(path, parsed, r, deadline);
            ws_cache.insert(cr.clone(), idx);
        }
        cr
    });
    let ws_macros = ws_key.as_deref().and_then(|k| ws_cache.get(k));
    scan_rust_post_image(
        post,
        &added_lines,
        &touched_lines,
        in_test,
        path,
        parsed,
        edition_ge_2021,
        ws_macros,
        root.as_deref(),
        routed_files,
        routed_dirs,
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
    root: Option<&mut ContextRoot>,
    deadline: &Deadline,
) -> FindingSink {
    verify_parsed_with_cap(
        parsed,
        root,
        Limits::default().max_total_post_image_bytes,
        deadline,
    )
}

fn verify_parsed_with_cap(
    parsed: &ParsedDiff,
    mut root: Option<&mut ContextRoot>,
    max_total_post_image_bytes: usize,
    deadline: &Deadline,
) -> FindingSink {
    let mut out = FindingSink::new();
    let mut ws_cache: HashMap<String, WorkspaceMacroIndex> = HashMap::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut files_order: Vec<String> = Vec::new();
    let mut files_map: HashMap<String, FileReport> = HashMap::new();
    let mut total_post_bytes: usize = 0;
    let mut routed_files: HashSet<String> = HashSet::new();
    let mut routed_dirs: Vec<String> = Vec::new();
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
        let file_key = path.to_string();
        let is_duplicate_file_entry = if let Some(fr) = files_map.get_mut(&file_key) {
            fr.section_count += 1;
            fr.scanned = false;
            fr.post_image_sha256 = None;
            true
        } else {
            files_order.push(file_key.clone());
            files_map.insert(
                file_key.clone(),
                FileReport {
                    path: file_key.clone(),
                    post_image_sha256: None,
                    scanned: false,
                    section_count: 1,
                },
            );
            false
        };
        // S13: a path that appears in more than one diff section gives unknown `duplicate_section`.
        // Never chain sections.
        let mut section_paths: HashSet<String> = HashSet::new();
        for name in file.all_names() {
            let norm = crate::wards::normalize_rel_path(name);
            if !norm.is_empty() {
                section_paths.insert(norm);
            }
        }
        let mut duplicate_hit = false;
        for sp in &section_paths {
            if seen_paths.contains(sp) {
                duplicate_hit = true;
                out.push(Finding::abstain(
                    sp,
                    0,
                    "duplicate_section",
                    "path appears in more than one diff section; sections are never chained (S13)",
                ));
            }
        }
        seen_paths.extend(section_paths);
        if duplicate_hit || is_duplicate_file_entry {
            if let Some(fr) = files_map.get_mut(&file_key) {
                fr.scanned = false;
                fr.post_image_sha256 = None;
            }
        }
        let classes = section_classes(file);
        let assets_only = classes.iter().all(|c| *c == FileClass::BinaryAsset);
        let code_langs: Vec<Lang> = classes
            .iter()
            .filter_map(|c| match c {
                FileClass::Code(l) => Some(*l),
                _ => None,
            })
            .collect();
        // Precedence: unsupported_format (already returned before verify_parsed) ->
        // root reasons (`root_not_parent`, `context_missing`) -> grammar anomalies &
        // encoding/parse reasons -> route reasons -> rule hits.
        let mut pre_bytes: Option<Vec<u8>> = None;
        let mut pre_text: Option<String> = None;
        if !file.is_new() && !file.whole_image && !file.gitlink {
            if let Some(r) = root.as_deref_mut() {
                match verify_root_blob_raw(file, r) {
                    Ok(Some(bytes)) => {
                        pre_text = String::from_utf8(bytes.clone()).ok();
                        pre_bytes = Some(bytes);
                    }
                    Ok(None) => {}
                    Err(PostImage::RootNotParent) => {
                        out.push(Finding::abstain(
                            path,
                            0,
                            "root_not_parent",
                            ROOT_NOT_PARENT_MSG,
                        ));
                        continue;
                    }
                    Err(_) => {}
                }
            } else if !code_langs.is_empty()
                && !file.is_deleted()
                && (file.has_additions() || file.binary || !file.hunks.is_empty() || file.transfer.is_some())
            {
                out.push(Finding::abstain(
                    path,
                    0,
                    "context_missing",
                    "edit to an existing code file requires --root (parent tree) to parse the complete post-image",
                ));
                continue;
            }
        }
        // Compute C3a exact post-image SHA-256 (matching bytes `git apply` writes) when available
        // (skip symlinks and structurally malformed sections such as mid-hunk EOF markers).
        if !duplicate_hit
            && !is_duplicate_file_entry
            && !file.is_deleted()
            && !file.binary
            && !file.gitlink
            && !file.is_symlink()
            && !file.anomalies.iter().any(|a| a.is_structural())
        {
            let exact_bytes = if file.is_clean_new() {
                Some(new_file_exact_bytes(file))
            } else if let Some(ref pre_b) = pre_bytes {
                apply_forward_exact_bytes(pre_b, file)
            } else {
                None
            };
            if let Some(bytes) = exact_bytes {
                if let Some(fr) = files_map.get_mut(&file_key) {
                    fr.post_image_sha256 = Some(sha256_hex(&bytes));
                }
            }
        }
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
        if file.gitlink {
            // S10: submodule pointer updates (mode 160000) give unknown `code_include`; S11 does
            // not blob-check their commit ids; a rootless run still gives `context_missing` (S12).
            if root.is_none() {
                out.push(Finding::abstain(
                    path,
                    0,
                    "context_missing",
                    "rootless run on submodule pointer (gitlink) change requires --root (S10/S12)",
                ));
            }
            out.push(Finding::abstain(
                path,
                0,
                "code_include",
                "submodule pointer (gitlink) change points to unscanned code (S10)",
            ));
            continue;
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
        let mut unsupported = false;
        scan_text_file(file, &mut out);
        if changes_code_route(file) {
            out.push(Finding::abstain(
                path,
                0,
                "code_include",
                "change touches a build configuration file (D6)",
            ));
        }
        if changes_compiled_artefact(file) {
            out.push(Finding::abstain(
                path,
                0,
                "code_include",
                "change touches a compiled artefact (.pyc/.pyo/.so/.pyd/.dylib/.dll/.rlib/.a) (S14)",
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
        // S1 / D6: executable non-code file (mode 100755) or non-code file starting with `#!`.
        let file_touched = !file.is_deleted()
            && (file.has_additions()
                || file.transfer.is_some()
                || file.binary
                || file.hunks.iter().any(|h| !h.lines.is_empty()));
        if file_touched
            && !file.gitlink
            && !changes_code_route(file)
            && !changes_compiled_artefact(file)
            && code_langs.is_empty()
        {
            let is_exec_mode = file.executable;
            let starts_with_shebang = if let Some(ref pre) = pre_text {
                let post_nc = apply_forward(pre, file).unwrap_or_else(|| pre.clone());
                post_nc
                    .strip_prefix('\u{feff}')
                    .unwrap_or(&post_nc)
                    .starts_with("#!")
            } else {
                file.added_lines().next().is_some_and(|l| {
                    l.new_no == 1
                        && l.text
                            .strip_prefix('\u{feff}')
                            .unwrap_or(&l.text)
                            .starts_with("#!")
                })
            };
            if is_exec_mode || starts_with_shebang {
                out.push(Finding::abstain(
                    path,
                    1,
                    "parse_error",
                    "executable or shebang non-code file cannot be verified (S1)",
                ));
            }
            let reach_targets: Vec<&str> = file.all_names();
            if !reach_targets.is_empty() {
                let mut outcome = ReachOutcome::Disproven;
                match root.as_deref_mut() {
                    Some(r) => {
                        for t in &reach_targets {
                            match check_noncode_reach(t, parsed, r, deadline) {
                                ReachOutcome::ProvenRoute => {
                                    outcome = ReachOutcome::ProvenRoute;
                                    break;
                                }
                                ReachOutcome::Unproven => {
                                    outcome = ReachOutcome::Unproven;
                                }
                                ReachOutcome::Disproven => {}
                            }
                        }
                    }
                    None => outcome = ReachOutcome::Unproven,
                }
                match outcome {
                    ReachOutcome::ProvenRoute => {
                        out.push(Finding::abstain(
                            path,
                            0,
                            "code_include",
                            "non-code file is reached by a literal #[path] or include*! route in the parent tree (V4)",
                        ));
                    }
                    ReachOutcome::Unproven => {
                        out.push(Finding::abstain(
                            path,
                            0,
                            "code_reach_unproven",
                            "non-code file added or changed; cannot prove no Rust or Python route reaches it without --root or when referenced (S9)",
                        ));
                    }
                    ReachOutcome::Disproven => {}
                }
            }
        }

        // Full-context contract: every touched code file with additions needs its complete
        // post-image (clean new file, or parent --root verified by blob id + exact apply).
        let post: Option<String> = if !code_langs.is_empty() && file.has_additions() {
            let post_res = if let Some(ref pre) = pre_text {
                if file.whole_image {
                    PostImage::Verified(new_file_post_text(file))
                } else {
                    match apply_forward(pre, file).filter(|post| matches_post_image(post, file)) {
                        Some(p) => PostImage::Verified(p),
                        None => PostImage::PatchDoesNotApply,
                    }
                }
            } else {
                verified_post_image_checked(file, root.as_deref_mut())
            };
            match post_res {
                PostImage::Verified(s) => {
                    // S13: cap total reconstructed post-image bytes across the diff.
                    total_post_bytes = total_post_bytes.saturating_add(s.len());
                    if total_post_bytes > max_total_post_image_bytes {
                        out.push(Finding::abstain(
                            path,
                            0,
                            "input_too_large",
                            "total post-image bytes across diff exceed cap (S13)",
                        ));
                        None
                    } else {
                        Some(s)
                    }
                }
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
                        ROOT_NOT_PARENT_MSG,
                    ));
                    None
                }
                PostImage::NewFileHunkShape => {
                    out.push(Finding::abstain(
                        path,
                        0,
                        "new_file_hunk_shape",
                        "new file diff must have a single -0,0 +1,N hunk (D2)",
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

        let mut did_scan_code = false;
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
                            root.as_deref_mut(),
                            &mut ws_cache,
                            &mut routed_files,
                            &mut routed_dirs,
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
                        did_scan_code = true;
                    }
                }
                FileClass::Inert | FileClass::BinaryAsset => {}
                FileClass::Unsupported => unsupported = true,
            }
        }
        if !duplicate_hit && !is_duplicate_file_entry {
            let scanned = if !code_langs.is_empty() {
                did_scan_code || (!file.has_additions() && !file.binary)
            } else {
                !unsupported && (!file.binary || assets_only)
            };
            if let Some(fr) = files_map.get_mut(&file_key) {
                fr.scanned = scanned;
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
    // V3: a hit inside a file reached through a structural route gives unknown with the route
    // reason, never flag.
    out.suppress_routed_hazards(&routed_files, &routed_dirs);
    let file_reports: Vec<FileReport> = files_order
        .into_iter()
        .filter_map(|k| files_map.remove(&k))
        .collect();
    out.set_files(file_reports);
    out
}

/// `scry verify --diff`: parse and judge `diff_text`.
pub fn verify_diff(diff_text: &str, root: Option<&mut ContextRoot>, limits: &Limits) -> CheckReport {
    let deadline = Deadline::start(limits);
    match parse_unified_diff(diff_text, limits, &deadline) {
        Ok(parsed) => {
            let mut sink = verify_parsed_with_cap(
                &parsed,
                root,
                limits.max_total_post_image_bytes,
                &deadline,
            );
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
        let mut ws_cache = HashMap::new();
        let mut rf = HashSet::new();
        let mut rd = Vec::new();
        scan_code_file(
            &parsed.files[0],
            Lang::Rust,
            false,
            "src/a.rs",
            &parsed,
            None,
            &mut ws_cache,
            &mut rf,
            &mut rd,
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
        assert_eq!(python_cookie("# coding:, coding=utf-7"), Some("utf-7"));
        assert_eq!(python_cookie("x = 1  # coding: utf-7"), None);
        assert!(python_cookie_ok("UTF_8"));
        assert!(python_cookie_ok("utf-8-sig"));
        assert!(python_cookie_ok("ASCII"));
        assert!(!python_cookie_ok("utf-7"));
        assert!(!python_cookie_ok("latin-1"));
        assert!(!python_cookie_ok("iso-8859-1"));
    }
}
