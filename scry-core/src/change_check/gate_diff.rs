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

use super::context::ContextRoot;
use super::contract::{CheckReport, Finding};
use super::diff::{
    apply_forward, matches_post_image, parse_unified_diff, Deadline, FileDiff, LineKind, Limits,
};
use super::verify::is_gate_file;
use crate::cloister::{find_cloisters_crossed, find_policy_files_touched, parse_wards_toml};
use crate::digest::{detect_directed_cycles, scan_cargo_toml_non_dev_test_support_leaks_checked};
use crate::wards::{
    analyze_parsed_manifests, canonicalize_rust_code, classify_policy_files, collapse_ascii_ws,
    crate_matches, line_matches_pattern, normalize_rel_path, parse_ward_config,
    statement_matches_pattern, strip_rust_like_comments, ManifestAnalysis, WardConfig,
};
use std::collections::{BTreeSet, HashSet};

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
    let lines: Vec<&str> = file
        .hunks
        .iter()
        .flat_map(|h| h.lines.iter())
        .filter(|l| l.kind != LineKind::Removed)
        .map(|l| l.text.as_str())
        .collect();
    lines.join("\n")
}

fn post_image(file: &FileDiff, root: Option<&mut ContextRoot>) -> Option<String> {
    if file.is_new() {
        return Some(new_file_text(file));
    }
    let root = root?;
    let old = file.old_path.as_deref()?;
    let text = root.read(old)?;
    match apply_forward(&text, file) {
        Some(p) => Some(p),
        None if matches_post_image(&text, file) => Some(text),
        None => None,
    }
}

fn ward_dep_findings(cfg: &WardConfig, analysis: &ManifestAnalysis, out: &mut Vec<Finding>) {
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

fn forbidden_pattern_findings(cfg: &WardConfig, file: &FileDiff, out: &mut Vec<Finding>) {
    if cfg.forbidden_patterns.is_empty() || file.symlink || file.is_deleted() {
        return;
    }
    let path = normalize_rel_path(file.path());
    let is_rust = path.to_ascii_lowercase().ends_with(".rs");
    for rule in &cfg.forbidden_patterns {
        if !in_scope(&path, &rule.scope, &rule.extensions) {
            continue;
        }
        for line in file.added_lines() {
            for seg in line.text.split('\r') {
                let stripped = strip_rust_like_comments(seg);
                let hit = if is_rust {
                    let canon = canonicalize_rust_code(&stripped);
                    !canon.is_empty() && statement_matches_pattern(&canon, rule)
                } else {
                    let norm = collapse_ascii_ws(&stripped);
                    !norm.is_empty() && line_matches_pattern(&norm, rule)
                };
                if hit {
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
    mut root: Option<&mut ContextRoot>,
    wards: &WardsSource,
    limits: &Limits,
) -> Result<CheckReport, String> {
    let deadline = Deadline::start(limits);
    let parsed = match parse_unified_diff(diff_text, limits, &deadline) {
        Ok(p) => p,
        Err(abort) => {
            return Ok(CheckReport::new(
                GATE_DIFF_CHECKER,
                vec![Finding::abstain("", abort.line(), abort.rule(), abort.message())],
            ))
        }
    };
    let mut out: Vec<Finding> = Vec::new();

    // Policy: explicit file (errors are usage errors) or the root's default file.
    let (wards_text, wards_rel): (Option<String>, Option<&str>) = match wards {
        WardsSource::Explicit(t) => (Some(t.clone()), None),
        WardsSource::FromRoot => (
            root.as_deref_mut()
                .and_then(|r| r.read(crate::cloister::DEFAULT_WARDS_FILENAME)),
            Some(crate::cloister::DEFAULT_WARDS_FILENAME),
        ),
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
    let mut manifests: Vec<(String, String)> = Vec::new();
    for file in &parsed.files {
        if deadline.expired() {
            return Ok(CheckReport::new(
                GATE_DIFF_CHECKER,
                vec![Finding::abstain(
                    "",
                    0,
                    "timeout",
                    "time budget exhausted before the diff was fully scanned",
                )],
            ));
        }
        let path = normalize_rel_path(file.path());
        for p in [file.old_path.as_deref(), file.new_path.as_deref()].into_iter().flatten() {
            let n = normalize_rel_path(p);
            if !n.is_empty() {
                touched.insert(n);
            }
        }
        let gated = is_manifest(&path)
            || path.ends_with(crate::cloister::DEFAULT_WARDS_FILENAME)
            || is_gate_file(file);
        for a in &file.anomalies {
            if a.is_structural() || gated {
                out.push(Finding::abstain(&path, a.line(), a.rule(), a.message()));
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
        if let Some(cfg) = &ward_cfg {
            forbidden_pattern_findings(cfg, file, &mut out);
        }
        if is_manifest(&path) && !file.is_deleted() && !file.symlink {
            match post_image(file, root.as_deref_mut()) {
                Some(post) => manifests.push((path.clone(), post)),
                None => out.push(Finding::abstain(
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

    Ok(CheckReport::new(GATE_DIFF_CHECKER, out))
}
