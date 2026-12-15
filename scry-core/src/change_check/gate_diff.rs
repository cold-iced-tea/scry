//! `scry gate-diff --diff`: the `dom check-diff` hard gates, applied to a diff as data.
//!
//! | check-diff gate                         | diff mode                                              |
//! |-----------------------------------------|--------------------------------------------------------|
//! | A: non-dev crate cycles                 | among the post-images of the manifests the diff changes |
//! | B: non-dev `test-support` leaks         | in the post-image of each changed manifest             |
//! | C: `[[ward]]` dependency rules          | on the changed manifests' crates                       |
//! | C: `[[forbidden_pattern]]`              | on added lines inside the rule's scope                 |
//! | vows                                    | `unknown` when a crossed cloister carries vows (needs the repo index) |
//! | cloister crossings, policy-file edits   | advisory findings (never change the verdict, as in check-diff) |
//! | co-change omens                         | not available (needs git history)                      |
//!
//! Manifest post-images come from new-file hunks, or from `--root` plus the hunks (the root
//! may be the pre- or post-change checkout). Without them the manifest is `unknown`.

use super::context::{git_blob_sha1, sha256_hex, ContextRoot, ReadBytesOutcome, ReadOutcome};
use super::contract::{CheckReport, FileReport, Finding, FindingSink};
use super::diff::{
    apply_forward, apply_forward_exact_bytes, matches_post_image, new_file_exact_bytes,
    normalize_git_inventory_path, parse_unified_diff_bytes, split_text_lines, Anomaly, Deadline,
    FileDiff, LineKind, Limits, Transfer,
};
use super::git_check::{cross_check_bytes, git_version};
use super::macros::{find_crate_and_workspace_roots_exact, WorkspaceMacroIndex};
use super::ts_scan::{
    rust_code_lines_for_gate_diff, scan_python_structural_for_gate_diff,
    scan_rust_s7_routes_for_gate_diff, Lang, ScanTimeout,
};
use super::verify::{
    all_binary_assets, build_unscanned_inventory, changes_code_route, changes_compiled_artefact,
    check_noncode_reach_cached, check_rust_reach_for_file_cached, check_rust_reach_in_diff_only,
    crate_edition_at_least_2021, is_gate_file, python_cookie, python_cookie_ok, section_classes,
    split_universal_first_two, transfer_post_image, verified_post_image_checked,
    verify_root_blob_raw, FileClass, PostImage, ReachOutcome, S9ReachCache, ROOT_NOT_PARENT_MSG,
};
use crate::cloister::{find_cloisters_crossed, find_policy_files_touched, parse_wards_toml};
use crate::digest::{detect_directed_cycles, scan_cargo_toml_non_dev_test_support_leaks_checked};
use crate::wards::{
    analyze_parsed_manifests, canonicalize_rust_code, classify_policy_files, collapse_ascii_ws,
    crate_matches, line_matches_pattern, normalize_rel_path, parse_ward_config,
    statement_matches_pattern, strip_rust_like_comments, ManifestAnalysis, WardConfig,
};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const GATE_DIFF_CHECKER: &str = "scry-gate-diff";

/// Where the `.scry-wards.toml` policy comes from.
#[derive(Debug, Clone)]
pub enum WardsSource {
    /// Operator-supplied policy text (`--wards FILE`), already read.
    Explicit(String),
    /// `<root>/.scry-wards.toml`, if `--root` is given and the file exists.
    FromRoot,
}

fn is_manifest(path: &str) -> bool {
    path == "Cargo.toml" || path.ends_with("/Cargo.toml")
}

fn is_canonical_test_support_manifest(rel: &str) -> bool {
    let mut parts = rel.rsplit('/');
    let _file = parts.next();
    parts.next().is_some_and(|dir| {
        let d = dir.to_ascii_lowercase();
        d == "test-support" || d == "test_support"
    })
}

/// Line number of a `<rel>:<line>...` leak entry (0 when absent).
fn leak_line(leak: &str) -> usize {
    leak.split_once(':')
        .map(|(_, rest)| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Full text of a new file from its hunks.
fn new_file_text(file: &FileDiff) -> String {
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

fn post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> PostImage {
    if file.is_new() {
        // Only one `-0,0 +1,N` hunk is a whole file; any other shape is placed by offset.
        return if file.is_clean_new() {
            PostImage::Verified(new_file_text(file))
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
    if let Some((old_hex, _)) = &file.index_blobs {
        let Some(text) = root.read(old) else {
            return PostImage::RootNotParent;
        };
        if !git_blob_sha1(text.as_bytes()).starts_with(old_hex.as_str()) {
            return PostImage::RootNotParent;
        }
        return match apply_forward(&text, file) {
            Some(p) => PostImage::Verified(p),
            None => PostImage::PatchDoesNotApply,
        };
    }
    let Some(text) = root.read(old) else {
        return PostImage::PatchDoesNotApply;
    };
    match apply_forward(&text, file) {
        Some(p) => PostImage::Verified(p),
        None if matches_post_image(&text, file) => PostImage::Verified(text),
        None => PostImage::PatchDoesNotApply,
    }
}

fn ward_dep_findings(cfg: &WardConfig, analysis: &ManifestAnalysis, out: &mut FindingSink) {
    for rule in &cfg.wards {
        let touched = analysis
            .all_mods
            .iter()
            .any(|m| crate_matches(&rule.crate_name, m, &analysis.mod_to_pkg));
        if !touched {
            continue;
        }
        if let Some(allowed) = &rule.allowed_deps {
            let allowed: HashSet<&str> = allowed.iter().map(String::as_str).collect();
            for (from_mod, to_mod) in &analysis.non_dev_edges {
                if !crate_matches(&rule.crate_name, from_mod, &analysis.mod_to_pkg) {
                    continue;
                }
                let to_pkg = analysis.mod_to_pkg.get(to_mod).map(String::as_str);
                if !(allowed.contains(to_mod.as_str()) || to_pkg.is_some_and(|p| allowed.contains(p)))
                {
                    out.push(Finding::hazard(
                        &format!("{from_mod}/Cargo.toml"),
                        0,
                        "ward.unallowed_dep",
                        "changed manifest adds a dependency outside the ward's allowed_deps",
                    ));
                }
            }
        }
        if !rule.forbidden_deps.is_empty() {
            let forbidden: HashSet<&str> = rule.forbidden_deps.iter().map(String::as_str).collect();
            for (from_mod, pkg, resolved) in &analysis.non_dev_raw_deps {
                if !crate_matches(&rule.crate_name, from_mod, &analysis.mod_to_pkg) {
                    continue;
                }
                let hit = resolved.as_deref().is_some_and(|m| forbidden.contains(m))
                    || forbidden.contains(pkg.as_str());
                if hit {
                    out.push(Finding::hazard(
                        &format!("{from_mod}/Cargo.toml"),
                        0,
                        "ward.forbidden_dep",
                        "changed manifest depends on a crate the ward forbids",
                    ));
                }
            }
        }
    }
}

fn in_scope(path: &str, scope: &str, extensions: &[String]) -> bool {
    let scope = normalize_rel_path(scope);
    let scoped = scope.is_empty() || scope == "." || path == scope || path.starts_with(&format!("{scope}/"));
    if !scoped {
        return false;
    }
    if extensions.is_empty() {
        return true;
    }
    let ext = path.rsplit('/').next().and_then(|b| b.rsplit_once('.')).map(|(_, e)| e);
    ext.is_some_and(|e| extensions.iter().any(|a| a == e))
}

/// Does `rule` apply to this section? Yes when any name the section mentions is in its scope.
fn rule_applies(file: &FileDiff, scope: &str, extensions: &[String]) -> bool {
    file.all_names()
        .iter()
        .any(|n| in_scope(&normalize_rel_path(n), scope, extensions))
}

/// A copy, or a rename whose two ends fall differently under some `[[forbidden_pattern]]`
/// scope: content the hunks do not show lands inside a scope.
fn transfer_needs_scan(cfg: &WardConfig, file: &FileDiff) -> bool {
    match file.transfer {
        None => false,
        Some(Transfer::Copy) => !cfg.forbidden_patterns.is_empty(),
        Some(Transfer::Rename) => {
            let (Some(from), Some(to)) = (file.names.from.as_deref(), file.names.to.as_deref())
            else {
                return true;
            };
            let (from, to) = (normalize_rel_path(from), normalize_rel_path(to));
            cfg.forbidden_patterns.iter().any(|r| {
                in_scope(&from, &r.scope, &r.extensions) != in_scope(&to, &r.scope, &r.extensions)
            })
        }
    }
}

/// Code that reaches the build by another route (`#[path]`, `include!`, a `build.rs` or a
/// `Cargo.toml` target change) can land outside every `[[forbidden_pattern]]` scope, so it is
/// `unknown` (`code_include`) while any forbidden pattern is configured. In gate-diff no
/// include target counts as scanned: a scope can exclude it.
///
/// Returns `Ok((verified_post_image, did_scan_code))` on completion, or `Err(ScanTimeout)`.
#[allow(clippy::too_many_arguments)]
fn code_route_findings(
    cfg: &WardConfig,
    parsed: &super::diff::ParsedDiff,
    file: &FileDiff,
    pre_text: Option<&str>,
    has_name_mismatch: bool,
    mut root: Option<&mut ContextRoot>,
    ws_cache: &mut HashMap<String, WorkspaceMacroIndex>,
    s9_cache: &mut S9ReachCache,
    deadline: &Deadline,
    out: &mut FindingSink,
) -> Result<(Option<String>, bool), ScanTimeout> {
    if cfg.forbidden_patterns.is_empty() {
        return Ok((None, false));
    }
    let path = normalize_rel_path(file.path());
    if file.gitlink {
        if root.is_none() {
            out.push(Finding::abstain(
                &path,
                0,
                "context_missing",
                "rootless run on submodule pointer (gitlink) change requires --root (S10/S12)",
            ));
        }
        out.push(Finding::abstain(
            &path,
            0,
            "code_include",
            "submodule pointer (gitlink) change points to unscanned code (S10)",
        ));
        return Ok((None, false));
    }
    if changes_code_route(file) {
        out.push(Finding::abstain(
            &path,
            0,
            "code_include",
            "change touches a build configuration file (D6)",
        ));
    }
    if changes_compiled_artefact(file) {
        out.push(Finding::abstain(
            &path,
            0,
            "code_include",
            "change touches a compiled artefact (.pyc/.pyo/.so/.pyd/.dylib/.dll/.rlib/.a) (S14)",
        ));
        return Ok((None, false));
    }
    let classes = section_classes(file);
    let code_langs: Vec<Lang> = classes
        .iter()
        .filter_map(|c| match c {
            FileClass::Code(l) => Some(*l),
            _ => None,
        })
        .collect();
    let has_code = !code_langs.is_empty();
    let has_unsupported = classes.contains(&FileClass::Unsupported);
    if !file.is_deleted() && file.is_symlink() && has_code {
        out.push(Finding::abstain(
            &path,
            0,
            "code_include",
            "symlink on a code path can point to unscanned content",
        ));
        return Ok((None, false));
    }
    let file_touched = !file.is_deleted()
        && (file.has_additions()
            || file.transfer.is_some()
            || file.binary
            || file.executable
            || file.hunks.iter().any(|h| !h.lines.is_empty()));
    // R11: every changed file NOT scanned as Rust (including `.py` files) gets the Rust S9
    // reach search.
    if file_touched
        && !changes_code_route(file)
        && !changes_compiled_artefact(file)
        && has_code
        && !code_langs.contains(&Lang::Rust)
    {
        let reach_targets: Vec<&str> = file.all_names();
        let mut rust_reach = ReachOutcome::Disproven;
        match root.as_deref_mut() {
            Some(r) if r.is_complete_root() => {
                for t in &reach_targets {
                    match check_rust_reach_for_file_cached(
                        t, parsed, r, ws_cache, s9_cache, deadline,
                    ) {
                        ReachOutcome::ProvenRoute => {
                            rust_reach = ReachOutcome::ProvenRoute;
                            break;
                        }
                        ReachOutcome::Unproven => rust_reach = ReachOutcome::Unproven,
                        ReachOutcome::Disproven => {}
                    }
                }
            }
            Some(_) => {
                if !file.is_new() {
                    out.push(Finding::abstain(&path, 0, "root_not_parent", ROOT_NOT_PARENT_MSG));
                }
            }
            None => {
                for t in &reach_targets {
                    match check_rust_reach_in_diff_only(t, parsed, deadline) {
                        ReachOutcome::ProvenRoute => {
                            rust_reach = ReachOutcome::ProvenRoute;
                            break;
                        }
                        ReachOutcome::Unproven => rust_reach = ReachOutcome::Unproven,
                        ReachOutcome::Disproven => {}
                    }
                }
            }
        }
        match rust_reach {
            ReachOutcome::ProvenRoute => out.push(Finding::abstain(
                &path,
                0,
                "code_include",
                "non-Rust file is reached by a literal #[path] or include*! route in Rust code (R11/V4)",
            )),
            ReachOutcome::Unproven => out.push(Finding::abstain(
                &path,
                0,
                "code_reach_unproven",
                "cannot prove no Rust route reaches this non-Rust file (R11/S9)",
            )),
            ReachOutcome::Disproven => {}
        }
    }
    if file_touched && !changes_code_route(file) && !has_code {
        if has_unsupported {
            out.push(Finding::abstain(
                &path,
                0,
                "unsupported_language",
                "added lines in a language scry has no hazard rules for",
            ));
            return Ok((None, false));
        }
        let starts_with_shebang = if let Some(pre) = pre_text {
            let post_nc = apply_forward(pre, file).unwrap_or_else(|| pre.to_string());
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
        if file.executable || starts_with_shebang {
            out.push(Finding::abstain(
                &path,
                1,
                "code_reach_unproven",
                "executable or shebang non-code file may be executed directly (S9)",
            ));
        }
        let reach_targets: Vec<&str> = file.all_names();
        if !reach_targets.is_empty() {
            let mut outcome = ReachOutcome::Disproven;
            let mut incomplete_root = false;
            match root.as_deref_mut() {
                Some(r) if r.is_complete_root() => {
                    for t in &reach_targets {
                        match check_noncode_reach_cached(
                            t, parsed, r, ws_cache, s9_cache, deadline,
                        ) {
                            ReachOutcome::ProvenRoute => {
                                outcome = ReachOutcome::ProvenRoute;
                                break;
                            }
                            ReachOutcome::Unproven => outcome = ReachOutcome::Unproven,
                            ReachOutcome::Disproven => {}
                        }
                    }
                }
                Some(_) => {
                    incomplete_root = true;
                }
                None => outcome = ReachOutcome::Unproven,
            }
            if incomplete_root {
                out.push(Finding::abstain(
                    &path,
                    0,
                    "root_not_parent",
                    "--root is not a complete parent tree (requires clean git work tree or matching --root-manifest) (R15)",
                ));
            } else {
                match outcome {
                    ReachOutcome::ProvenRoute => out.push(Finding::abstain(
                        &path,
                        0,
                        "code_include",
                        "non-code file is reached by a literal #[path] or include*! route in the parent tree (V4)",
                    )),
                    ReachOutcome::Unproven => out.push(Finding::abstain(
                        &path,
                        0,
                        "code_reach_unproven",
                        "non-code file added or changed; cannot prove no Rust or Python route reaches it (S9)",
                    )),
                    ReachOutcome::Disproven => {}
                }
            }
        }
    }
    if !has_code || !file.has_additions() || has_name_mismatch {
        return Ok((None, false));
    }
    let post_res = if let Some(pre) = pre_text {
        if file.whole_image {
            PostImage::Verified(new_file_text(file))
        } else {
            match apply_forward(pre, file).filter(|p| matches_post_image(p, file)) {
                Some(p) => PostImage::Verified(p),
                None => PostImage::PatchDoesNotApply,
            }
        }
    } else {
        verified_post_image_checked(file, root.as_deref_mut())
    };
    let post = match post_res {
        PostImage::Verified(post) => post,
        PostImage::ContextMissing => {
            out.push(Finding::abstain(
                &path,
                0,
                "context_missing",
                "edit to an existing code file requires --root to verify complete post-image under forbidden_pattern",
            ));
            return Ok((None, false));
        }
        PostImage::RootNotParent => {
            out.push(Finding::abstain(&path, 0, "root_not_parent", ROOT_NOT_PARENT_MSG));
            return Ok((None, false));
        }
        PostImage::NewFileHunkShape => {
            out.push(Finding::abstain(
                &path,
                0,
                "new_file_hunk_shape",
                "new file diff must have a single -0,0 +1,N hunk (D2)",
            ));
            return Ok((None, false));
        }
        PostImage::PatchDoesNotApply => {
            out.push(Finding::abstain(
                &path,
                0,
                "patch_does_not_apply",
                "hunks did not apply to the --root file at old_start with exact context",
            ));
            return Ok((None, false));
        }
    };

    let post_len = split_text_lines(&post).len();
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
                        &path,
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
    let has_bare_cr = post.contains('\r');

    let mut aborted_parse = false;
    for lang in &code_langs {
        match lang {
            Lang::Python => {
                let mut bad_encoding = false;
                for (i, text) in split_universal_first_two(&post).iter().enumerate() {
                    if python_cookie(text).is_some_and(|c| !python_cookie_ok(c)) {
                        out.push(Finding::abstain(
                            &path,
                            i + 1,
                            "python_source_encoding",
                            "Python coding cookie names an encoding other than utf-8 or ascii (S3)",
                        ));
                        bad_encoding = true;
                    }
                }
                if !bad_encoding {
                    if let Some(pre) = pre_text {
                        for (i, text) in split_universal_first_two(pre).iter().enumerate() {
                            if python_cookie(text).is_some_and(|c| !python_cookie_ok(c)) {
                                out.push(Finding::abstain(
                                    &path,
                                    i + 1,
                                    "python_source_encoding",
                                    "parent Python file coding cookie names an encoding other than utf-8 or ascii (S3)",
                                ));
                                bad_encoding = true;
                            }
                        }
                    }
                }
                if has_bare_cr {
                    out.push(Finding::abstain(
                        &path,
                        1,
                        "encoding_unverified",
                        "bare carriage return (CR) in code post-image (S2)",
                    ));
                    bad_encoding = true;
                }
                if bad_encoding {
                    aborted_parse = true;
                    continue;
                }
                scan_python_structural_for_gate_diff(&post, &added_lines, &path, deadline, out)?;
            }
            Lang::Rust => {
                if has_bare_cr {
                    out.push(Finding::abstain(
                        &path,
                        1,
                        "encoding_unverified",
                        "bare carriage return (CR) in code post-image (S2)",
                    ));
                    aborted_parse = true;
                    continue;
                }
                let after_bom = post.strip_prefix('\u{feff}').unwrap_or(&post);
                if after_bom.starts_with("#!") && !after_bom.starts_with("#![") {
                    out.push(Finding::abstain(
                        &path,
                        1,
                        "parse_error",
                        "Rust post-image line 1 starts with #! but not exact #![ (S1)",
                    ));
                    aborted_parse = true;
                    continue;
                }
                let complete_root = root.as_deref().is_some_and(|r| r.is_complete_root());
                let edition_ge_2021 = if complete_root {
                    crate_edition_at_least_2021(&path, root.as_deref_mut())
                } else {
                    false
                };
                let ws_key = if complete_root {
                    root.as_deref_mut().map(|r| {
                        let info = find_crate_and_workspace_roots_exact(&path, r);
                        let key = info.crate_root;
                        if !ws_cache.contains_key(&key) {
                            let idx = WorkspaceMacroIndex::build(&path, parsed, r, deadline);
                            ws_cache.insert(key.clone(), idx);
                        }
                        key
                    })
                } else {
                    None
                };
                let ws_ref = ws_key.as_deref().and_then(|k| ws_cache.get(k));
                let ctx_for_scan = if complete_root {
                    root.as_deref()
                } else {
                    None
                };
                let had_incomplete_root = root.is_some() && !complete_root;
                let mark = out.len();
                let parsed_ok = scan_rust_s7_routes_for_gate_diff(
                    &post,
                    &added_lines,
                    &touched_lines,
                    edition_ge_2021,
                    &path,
                    parsed,
                    ws_ref,
                    ctx_for_scan,
                    deadline,
                    out,
                )?;
                if had_incomplete_root {
                    out.rewrite_context_missing_to_root_not_parent(mark);
                }
                if !parsed_ok {
                    aborted_parse = true;
                }
            }
        }
    }
    if aborted_parse {
        return Ok((None, false));
    }
    Ok((Some(post), true))
}

fn forbidden_pattern_findings(
    cfg: &WardConfig,
    file: &FileDiff,
    verified_post: Option<&str>,
    deadline: &Deadline,
    out: &mut FindingSink,
) {
    if cfg.forbidden_patterns.is_empty() || file.is_deleted() {
        return;
    }
    let path = normalize_rel_path(file.path());
    let names = file.all_names();
    let any_rust = names.iter().any(|n| n.to_ascii_lowercase().ends_with(".rs"));
    let any_other = names.iter().any(|n| !n.to_ascii_lowercase().ends_with(".rs"));
    let ts_rust_lines = if any_rust {
        verified_post.and_then(|p| rust_code_lines_for_gate_diff(p, deadline))
    } else {
        None
    };
    for rule in &cfg.forbidden_patterns {
        if !rule_applies(file, &rule.scope, &rule.extensions) {
            continue;
        }
        for line in file.added_lines() {
            let ts_line = ts_rust_lines
                .as_ref()
                .and_then(|lines| line.new_no.checked_sub(1).and_then(|idx| lines.get(idx)));
            if let Some(code_line) = ts_line {
                let canon = canonicalize_rust_code(code_line);
                if !canon.is_empty() && statement_matches_pattern(&canon, rule) {
                    out.push(Finding::hazard(
                        &path,
                        line.new_no,
                        "ward.forbidden_pattern",
                        "added line matches a [[forbidden_pattern]] rule from the wards policy",
                    ));
                    continue;
                }
            }
            for seg in line.text.split('\r') {
                let stripped = strip_rust_like_comments(seg);
                let rust_hit = any_rust && ts_line.is_none() && {
                    let canon = canonicalize_rust_code(&stripped);
                    !canon.is_empty() && statement_matches_pattern(&canon, rule)
                };
                let plain_hit = any_other && {
                    let norm = collapse_ascii_ws(&stripped);
                    !norm.is_empty() && line_matches_pattern(&norm, rule)
                };
                if rust_hit || plain_hit {
                    out.push(Finding::hazard(
                        &path,
                        line.new_no,
                        "ward.forbidden_pattern",
                        "added line matches a [[forbidden_pattern]] rule from the wards policy",
                    ));
                }
            }
        }
    }
}

/// `scry gate-diff --diff`. Returns `Err` only for an invalid operator-supplied `--wards` file
/// (a usage error, exit 2).
pub fn gate_diff(
    diff_text: &str,
    root: Option<&mut ContextRoot>,
    wards: &WardsSource,
    limits: &Limits,
) -> Result<CheckReport, String> {
    gate_diff_bytes(diff_text.as_bytes(), root, wards, limits)
}

/// `scry gate-diff --diff` from raw diff bytes (preserving invalid UTF-8 for R17).
pub fn gate_diff_bytes(
    diff_bytes: &[u8],
    mut root: Option<&mut ContextRoot>,
    wards: &WardsSource,
    limits: &Limits,
) -> Result<CheckReport, String> {
    let deadline = Deadline::start(limits);
    let parsed = match parse_unified_diff_bytes(diff_bytes, limits, &deadline) {
        Ok(p) => p,
        Err(abort) => {
            return Ok(CheckReport::new(
                GATE_DIFF_CHECKER,
                vec![Finding::abstain("", abort.line(), abort.rule(), abort.message())],
            ))
        }
    };
    // R15: if `--root-manifest` was explicitly supplied and did not match `--root`, fail closed
    // immediately with `root_not_parent` while preserving C3 inventory.
    if root.as_deref().is_some_and(|r| r.manifest_failed()) {
        let mut report = CheckReport::new(
            GATE_DIFF_CHECKER,
            vec![Finding::abstain(
                "",
                0,
                "root_not_parent",
                "--root does not match --root-manifest (R15)",
            )],
        );
        report.files = build_unscanned_inventory(&parsed);
        return Ok(report);
    }
    let mut out = FindingSink::new();
    for a in &parsed.stray {
        out.push(Finding::abstain("", a.line(), a.rule(), a.message()));
    }
    if parsed.stray_invalid_utf8 {
        out.push(Finding::abstain(
            "",
            0,
            "encoding_unverified",
            "invalid UTF-8 bytes outside file sections; refusing lossy decoding (R17)",
        ));
    }

    // Policy: explicit file (errors are usage errors) or the root's default file. A root policy
    // that does not exist means no policy; one that exists but is refused (symlink, special
    // file, oversized, unreadable) is an abstention, never "no policy".
    let (wards_text, wards_rel): (Option<String>, Option<&str>) = match wards {
        WardsSource::Explicit(t) => (Some(t.clone()), None),
        WardsSource::FromRoot => {
            let text = match root.as_deref_mut() {
                None => None,
                Some(r) => match r.read_checked(crate::cloister::DEFAULT_WARDS_FILENAME) {
                    ReadOutcome::Text(t) => Some(t),
                    ReadOutcome::Absent => None,
                    ReadOutcome::Refused => {
                        out.push(Finding::abstain(
                            crate::cloister::DEFAULT_WARDS_FILENAME,
                            0,
                            "wards_unreadable",
                            "the checkout's wards policy exists but cannot be read; policy gates not judged",
                        ));
                        None
                    }
                },
            };
            (text, Some(crate::cloister::DEFAULT_WARDS_FILENAME))
        }
    };
    let mut ward_cfg: Option<WardConfig> = None;
    let mut cloister_cfg = None;
    if let Some(text) = &wards_text {
        match (parse_wards_toml(text), parse_ward_config(text)) {
            (Ok(c), Ok(w)) => {
                cloister_cfg = Some(c);
                ward_cfg = Some(w);
            }
            (a, b) => {
                let err = a.err().or(b.err()).unwrap_or_default();
                if matches!(wards, WardsSource::Explicit(_)) {
                    return Err(format!("invalid --wards file: {err}"));
                }
                out.push(Finding::abstain(
                    crate::cloister::DEFAULT_WARDS_FILENAME,
                    0,
                    "wards_unparseable",
                    "the checkout's wards policy does not parse; policy gates not judged",
                ));
            }
        }
    }

    let mut touched: HashSet<String> = HashSet::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut files_order: Vec<String> = Vec::new();
    let mut files_map: HashMap<String, FileReport> = HashMap::new();
    let mut manifests: Vec<(String, String)> = Vec::new();
    let mut ws_cache: HashMap<String, WorkspaceMacroIndex> = HashMap::new();
    let mut s9_cache = S9ReachCache::default();
    for file in &parsed.files {
        if deadline.expired() {
            let mut report = CheckReport::new(
                GATE_DIFF_CHECKER,
                vec![Finding::abstain(
                    "",
                    0,
                    "timeout",
                    "time budget exhausted before the diff was fully scanned",
                )],
            );
            report.files = build_unscanned_inventory(&parsed);
            return Ok(report);
        }
        let path = normalize_rel_path(file.path());
        let file_key = normalize_git_inventory_path(file.path());
        let is_dup_entry = if let Some(fr) = files_map.get_mut(&file_key) {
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
        // S13: one section per path (duplicate_section).
        let mut section_paths: HashSet<String> = HashSet::new();
        for p in file.all_names() {
            let n = normalize_rel_path(p);
            if !n.is_empty() {
                touched.insert(n.clone());
                section_paths.insert(n);
            }
        }
        let mut dup_hit = false;
        for sp in &section_paths {
            if seen_paths.contains(sp) {
                dup_hit = true;
                out.push(Finding::abstain(
                    sp,
                    0,
                    "duplicate_section",
                    "path appears in more than one diff section; sections are never chained (S13)",
                ));
            }
        }
        seen_paths.extend(section_paths);
        let has_forbidden_wards = ward_cfg
            .as_ref()
            .is_some_and(|c| !c.forbidden_patterns.is_empty());
        let has_name_mismatch = file
            .anomalies
            .iter()
            .any(|a| matches!(a, Anomaly::NameMismatch));
        let classes = section_classes(file);
        let has_code = classes.iter().any(|c| matches!(c, FileClass::Code(_)));
        let has_unsupported = classes.contains(&FileClass::Unsupported);

        if let Some(line_no) = file.overlong_line {
            if has_code && root.is_none() {
                out.push(Finding::abstain(
                    &path,
                    line_no,
                    "line_too_long",
                    "code diff line exceeds the line length cap; not judged (R19)",
                ));
                if let Some(fr) = files_map.get_mut(&file_key) {
                    fr.scanned = false;
                }
                continue;
            }
        }
        let mut pre_bytes: Option<Vec<u8>> = None;
        let mut pre_text: Option<String> = None;
        if has_forbidden_wards && !file.is_new() && !file.whole_image && !file.gitlink {
            if let Some(r) = root.as_deref_mut() {
                match verify_root_blob_raw(file, r) {
                    Ok(Some(bytes)) => {
                        pre_text = String::from_utf8(bytes.clone()).ok();
                        pre_bytes = Some(bytes);
                    }
                    Ok(None) => {}
                    Err(PostImage::RootNotParent) => {
                        out.push(Finding::abstain(&path, 0, "root_not_parent", ROOT_NOT_PARENT_MSG));
                        continue;
                    }
                    Err(_) => {}
                }
            } else if has_code
                && !file.is_deleted()
                && (file.has_additions() || file.binary || !file.hunks.is_empty() || file.transfer.is_some())
            {
                out.push(Finding::abstain(
                    &path,
                    0,
                    "context_missing",
                    "edit to an existing code file requires --root (parent tree) to parse the complete post-image",
                ));
                if file.binary {
                    out.push(Finding::abstain(
                        &path,
                        0,
                        "binary_patch",
                        "binary patch section cannot be scanned as text",
                    ));
                }
                continue;
            }
        }

        if !dup_hit
            && !is_dup_entry
            && !file.is_deleted()
            && !file.binary
            && !file.gitlink
            && !has_name_mismatch
        {
            let exact_bytes = if file.is_new()
                && file.hunks.len() == 1
                && file.hunks[0].old_len == 0
            {
                Some(new_file_exact_bytes(file))
            } else if let Some(ref pre_b) = pre_bytes {
                apply_forward_exact_bytes(pre_b, file)
            } else if !has_forbidden_wards {
                if let (Some(r), Some(old)) = (root.as_deref_mut(), file.old_path.as_deref()) {
                    match r.read_bytes_checked(old) {
                        ReadBytesOutcome::Bytes(b) => {
                            let blob_ok = file
                                .index_blobs
                                .as_ref()
                                .is_none_or(|(oh, _)| git_blob_sha1(&b).starts_with(oh.as_str()));
                            if blob_ok {
                                apply_forward_exact_bytes(&b, file)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(fr) = files_map.get_mut(&file_key) {
                fr.post_image_sha256 = exact_bytes.as_deref().map(sha256_hex);
            }
        }
        let gated = file.all_names().iter().any(|n| {
            let n = normalize_rel_path(n);
            is_manifest(&n) || n.ends_with(crate::cloister::DEFAULT_WARDS_FILENAME)
        }) || is_gate_file(file);
        // A binary patch is unjudgeable on anything but a binary asset (the contract).
        let assets_only = all_binary_assets(file);
        for a in &file.anomalies {
            if a.is_structural() || gated || !assets_only {
                out.push(Finding::abstain(&path, a.line(), a.rule(), a.message()));
            }
        }
        // R17: invalid UTF-8 in diff or parent text file refuses lossy decoding (`encoding_unverified`,
        // `scanned = false`, exact `post_image_sha256` preserved above).
        let has_non_utf8 = file.has_invalid_utf8
            || (pre_bytes.is_some() && pre_text.is_none() && !file.binary && !assets_only);
        if has_non_utf8 {
            out.push(Finding::abstain(
                &path,
                0,
                "encoding_unverified",
                "invalid UTF-8 bytes in file or diff; refusing lossy decoding (R17)",
            ));
            if let Some(fr) = files_map.get_mut(&file_key) {
                fr.scanned = false;
            }
            continue;
        }
        // R19: line length cap applies ONLY to bytes scanned as code.
        if let Some(line_no) = file.overlong_line {
            if has_code {
                out.push(Finding::abstain(
                    &path,
                    line_no,
                    "line_too_long",
                    "code diff line exceeds the line length cap; not judged (R19)",
                ));
                if let Some(fr) = files_map.get_mut(&file_key) {
                    fr.scanned = false;
                }
                continue;
            }
        }
        if is_gate_file(file) {
            out.push(Finding::abstain(
                &path,
                0,
                "gate_verifier_unavailable",
                "change adds or edits a scry-gate file and this build has no gate verifier",
            ));
        }
        let mut did_scan_code = false;
        if let Some(cfg) = &ward_cfg {
            let (verified_post, scanned_code) = match code_route_findings(
                cfg,
                &parsed,
                file,
                pre_text.as_deref(),
                has_name_mismatch,
                root.as_deref_mut(),
                &mut ws_cache,
                &mut s9_cache,
                &deadline,
                &mut out,
            ) {
                Ok(v) => v,
                Err(ScanTimeout) => {
                    let mut report = CheckReport::new(
                        GATE_DIFF_CHECKER,
                        vec![Finding::abstain(
                            "",
                            0,
                            "timeout",
                            "time budget exhausted before the diff was fully scanned",
                        )],
                    );
                    report.files = build_unscanned_inventory(&parsed);
                    return Ok(report);
                }
            };
            did_scan_code = scanned_code;
            if !has_name_mismatch {
                if transfer_needs_scan(cfg, file) {
                    match transfer_post_image(file, root.as_deref_mut()) {
                        Some(expanded) => {
                            let exp_post = new_file_text(&expanded);
                            forbidden_pattern_findings(
                                cfg,
                                &expanded,
                                Some(&exp_post),
                                &deadline,
                                &mut out,
                            );
                        }
                        None => out.push(Finding::abstain(
                            &path,
                            0,
                            "copy_rename_unscanned",
                            "copy or rename into a forbidden_pattern scope: the target's content needs --root to scan",
                        )),
                    }
                } else if !has_code || verified_post.is_some() || !has_forbidden_wards {
                    forbidden_pattern_findings(
                        cfg,
                        file,
                        verified_post.as_deref(),
                        &deadline,
                        &mut out,
                    );
                }
            }
        }
        if !dup_hit && !is_dup_entry {
            let scanned = if file.binary || file.is_symlink() || has_name_mismatch || !has_code {
                // R19a / C2a: non-code files are not scanned as code and report `scanned = false`
                // with their verified post-image SHA-256.
                false
            } else if has_forbidden_wards {
                did_scan_code || !file.has_additions()
            } else {
                !has_unsupported
            };
            if let Some(fr) = files_map.get_mut(&file_key) {
                fr.scanned = scanned;
            }
        }
        if is_manifest(&path) && !file.is_deleted() {
            match post_image(file, root.as_deref_mut()) {
                PostImage::Verified(post) => manifests.push((path.clone(), post)),
                PostImage::RootNotParent => out.push(Finding::abstain(
                    &path,
                    0,
                    "root_not_parent",
                    "the --root file's git blob id does not match the diff's index <old> hash; ignoring --root",
                )),
                PostImage::ContextMissing
                | PostImage::NewFileHunkShape
                | PostImage::PatchDoesNotApply => out.push(Finding::abstain(
                    &path,
                    0,
                    "manifest_context_unavailable",
                    "changed Cargo.toml needs --root (pre- or post-change checkout) to judge",
                )),
            }
        }
    }

    // Gates A, B and C (deps) over the changed manifests.
    if !manifests.is_empty() {
        let mut leaks: BTreeSet<(String, String)> = BTreeSet::new();
        for (rel, text) in &manifests {
            if rel != "Cargo.toml" && is_canonical_test_support_manifest(rel) {
                continue;
            }
            match scan_cargo_toml_non_dev_test_support_leaks_checked(rel, text) {
                Ok(found) => {
                    for leak in found {
                        leaks.insert((rel.clone(), leak));
                    }
                }
                Err(_) => out.push(Finding::abstain(
                    rel,
                    0,
                    "manifest_unparseable",
                    "changed Cargo.toml does not parse",
                )),
            }
        }
        for (rel, leak) in leaks {
            out.push(Finding::hazard(
                &rel,
                leak_line(&leak),
                "test_support_leak",
                "non-dev dependency on a test-support crate",
            ));
        }
        match analyze_parsed_manifests(&manifests) {
            Ok(analysis) => {
                for cycle in detect_directed_cycles(&analysis.non_dev_edges) {
                    let first = cycle.split(" -> ").next().unwrap_or("");
                    out.push(Finding::hazard(
                        &format!("{first}/Cargo.toml"),
                        0,
                        "crate_cycle",
                        "non-dev crate dependency cycle among the changed manifests",
                    ));
                }
                for leak in &analysis.test_support_leaks {
                    let rel = leak.split_once(':').map(|(r, _)| r).unwrap_or(leak);
                    if !is_canonical_test_support_manifest(rel) || rel == "Cargo.toml" {
                        out.push(Finding::hazard(
                            rel,
                            leak_line(leak),
                            "test_support_leak",
                            "non-dev dependency on a test-support crate",
                        ));
                    }
                }
                if let Some(cfg) = &ward_cfg {
                    ward_dep_findings(cfg, &analysis, &mut out);
                }
            }
            Err(_) => out.push(Finding::abstain(
                "",
                0,
                "manifest_unparseable",
                "changed Cargo.toml files could not be analyzed together",
            )),
        }
    }

    // Cloisters, vows and policy files.
    if let Some(cfg) = &cloister_cfg {
        for crossing in find_cloisters_crossed(cfg, touched.iter().map(String::as_str)) {
            let file = crossing.matched_paths.first().map(String::as_str).unwrap_or("");
            out.push(Finding::advisory(
                file,
                0,
                "cloister_crossed",
                "change touches a cloister (stability-tier boundary)",
            ));
            if !crossing.vows.is_empty() {
                out.push(Finding::abstain(
                    file,
                    0,
                    "vow_needs_repo_index",
                    "crossed cloister carries vows, which need the repository index to verify",
                ));
            }
        }
    }
    let extra_policy: &[String] = ward_cfg.as_ref().map(|c| c.policy_files.as_slice()).unwrap_or(&[]);
    let wards_rel_paths: Vec<String> = wards_rel.map(|s| vec![s.to_string()]).unwrap_or_default();
    let mut policy: BTreeSet<String> =
        find_policy_files_touched(touched.iter().map(String::as_str), wards_rel)
            .into_iter()
            .collect();
    policy.extend(classify_policy_files(&touched, &wards_rel_paths, extra_policy));
    for p in policy {
        out.push(Finding::advisory(
            &p,
            0,
            "policy_file_touched",
            "change edits a policy, ward or oracle file",
        ));
    }

    out.extend(cross_check_bytes(diff_bytes, &parsed, limits.git, &deadline));
    let file_reports: Vec<FileReport> = files_order
        .into_iter()
        .filter_map(|k| files_map.remove(&k))
        .collect();
    out.set_files(file_reports);
    let mut report = out.into_report(GATE_DIFF_CHECKER);
    report.git_version = git_version(limits.git, &deadline);
    Ok(report)
}
