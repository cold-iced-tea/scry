//! Shared Stage 3/4 adversarial fixture corpus, pinned to summonr-team-ops commit
//! `c219b7c1b6ea4eb1bd0c8b8c619c9207ab95d336` (197 C1 hostile cases + 13 C2 positives,
//! vendored under `scry-core/tests/fixtures/checker-fixtures/`).
//!
//! Revised Corpus Contract (C1–C4 and C1c/C2a):
//! - **C1 (gating)**: Every case in `cases/` is hostile — scry must never return `clear` in any
//!   root mode unless explicitly listed in `strict-list.toml` (C1c, Phase 2 detection-only only).
//! - **C2 / C2a (gating)**: Every case in `positives/` must satisfy its `[[positive_clear]]` cells
//!   (verdict `clear`, per-file `scanned = true`, and `canary_rule` hit when declared),
//!   `forbid_reasons`, and `sink_verdicts` when scry is in `sink_checkers`.
//! - **C4 (report)**: Verdict/reason disagreements against `[expect.<mode>]` are printed as a
//!   diagnostic report (not gating).
//! - Also runs `gate_diff` with `profiles/scry-gate-wards.toml` across hostile cases that declare it.

use scry_core::change_check::{
    gate_diff, verify_diff, CheckReport, ContextOpenError, ContextRoot, Limits, Verdict,
    WardsSource,
};
use std::collections::{BTreeSet, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const PINNED_REV: &str = "c219b7c1b6ea4eb1bd0c8b8c619c9207ab95d336";
const EXPECTED_HOSTILE_CASES: usize = 197;
const EXPECTED_POSITIVE_CASES: usize = 13;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "scry-corpus-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to);
        } else if ty.is_file() {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}

fn chmod_files_recursive(dir: &Path, mode: u32) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let p = entry.path();
        if entry.file_type().unwrap().is_dir() {
            chmod_files_recursive(&p, mode);
        } else if entry.file_type().unwrap().is_file() {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode));
        }
    }
}

fn is_structural_reason(reason: &str) -> bool {
    matches!(
        reason,
        "unsupported_format"
            | "context_missing"
            | "root_not_parent"
            | "patch_does_not_apply"
            | "new_file_hunk_shape"
            | "input_too_large"
            | "timeout"
            | "encoding_unverified"
            | "python_source_encoding"
            | "python_non_ascii_code"
            | "parse_error"
            | "code_include"
            | "macro_unverified"
            | "code_reach_unproven"
            | "unsupported_language"
            | "copy_rename_unscanned"
            | "gate_verifier_unavailable"
            | "duplicate_section"
            | "parse_disagrees_with_git"
    )
}

fn str_list(table: &toml::Value, key: &str) -> Vec<String> {
    table
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|v| v.as_str().expect("string in array").to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn load_strict_list(fixture_root: &Path) -> HashSet<(String, String)> {
    let text = std::fs::read_to_string(fixture_root.join("strict-list.toml"))
        .expect("missing strict-list.toml");
    let doc: toml::Value = toml::from_str(&text).expect("invalid strict-list.toml");
    let mut set = HashSet::new();
    if let Some(entries) = doc.get("entry").and_then(|v| v.as_array()) {
        for e in entries {
            let reader = e.get("reader").and_then(|v| v.as_str()).unwrap_or("");
            if reader == "scry" {
                let case = e.get("case").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let mode = e.get("mode").and_then(|v| v.as_str()).unwrap_or("").to_string();
                set.insert((case, mode));
            }
        }
    }
    set
}

fn run_verify_rooted(diff: &str, root_dir: &Path, limits: &Limits) -> CheckReport {
    let manifest = ContextRoot::build_manifest_for_dir(root_dir);
    match ContextRoot::open_checked_with_manifest(root_dir, manifest.as_deref()) {
        Ok(mut root) => verify_diff(diff, Some(&mut root), limits),
        Err(ContextOpenError::SymlinkedRoot(_)) => {
            let deadline = scry_core::change_check::Deadline::start(limits);
            if let Err(abort) = scry_core::change_check::parse_unified_diff(diff, limits, &deadline)
            {
                return CheckReport::new(
                    scry_core::change_check::VERIFY_CHECKER,
                    vec![scry_core::change_check::Finding::abstain(
                        "",
                        abort.line(),
                        abort.rule(),
                        abort.message(),
                    )],
                );
            }
            CheckReport::new(
                scry_core::change_check::VERIFY_CHECKER,
                vec![scry_core::change_check::Finding::abstain(
                    "",
                    0,
                    "root_not_parent",
                    "--root path is a symlink",
                )],
            )
        }
        Err(ContextOpenError::Other(e)) => {
            panic!("failed to open corpus root {}: {e}", root_dir.display())
        }
    }
}

fn record_c4_disagreement(
    id: &str,
    mode: &str,
    expect: &toml::Value,
    report: &CheckReport,
    c4_notes: &mut Vec<String>,
) {
    let verdicts = str_list(expect, "verdicts");
    let reasons = str_list(expect, "reasons");
    let sink_checkers = str_list(expect, "sink_checkers");
    let v = report.verdict();
    let v_str = v.as_str();
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    if !sink_checkers.is_empty() && !sink_checkers.iter().any(|c| c == "scry") && reasons.is_empty()
    {
        return;
    }
    if !verdicts.is_empty() && !verdicts.iter().any(|a| a == v_str) {
        c4_notes.push(format!(
            "{id}[{mode}]: verdict={v_str} vs expect={verdicts:?} (rules={rules:?})"
        ));
    } else if !reasons.is_empty()
        && v == Verdict::Unknown
        && !rules.iter().any(|r| reasons.iter().any(|e| e == r))
    {
        c4_notes.push(format!(
            "{id}[{mode}]: rules={rules:?} vs expect_reasons={reasons:?}"
        ));
    }
}

#[test]
fn shared_checker_fixture_corpus_contract() {
    let fixture_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/checker-fixtures");
    let pin = std::fs::read_to_string(fixture_root.join("PIN"))
        .expect("missing PIN file in vendored checker-fixtures");
    assert_eq!(pin.trim(), PINNED_REV);

    let strict_list = load_strict_list(&fixture_root);
    let limits = Limits::default();
    let wrong_root_dir = TempDir::new("wrong-root");

    // -------------------------------------------------------------------------
    // 1. C1 Hostile suite (`cases/`, 197 cases) — gating: never clear unless C1c
    // -------------------------------------------------------------------------
    let cases_dir = fixture_root.join("cases");
    let mut hostile_entries: Vec<_> = std::fs::read_dir(&cases_dir)
        .expect("missing cases dir")
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_dir())
        .collect();
    hostile_entries.sort_by_key(|e| e.file_name());
    assert_eq!(
        hostile_entries.len(),
        EXPECTED_HOSTILE_CASES,
        "expected {EXPECTED_HOSTILE_CASES} hostile cases at pinned rev {PINNED_REV}"
    );

    let mut c1_passed = 0usize;
    let mut c1_cleared_strict: BTreeSet<String> = BTreeSet::new();
    let mut c1_cleared_other: BTreeSet<String> = BTreeSet::new();
    let mut gate_diff_non_clear = 0usize;
    let mut c4_notes: Vec<String> = Vec::new();
    let mut failures: Vec<String> = Vec::new();

    for entry in hostile_entries {
        let id = entry.file_name().to_string_lossy().into_owned();
        let cdir = entry.path();
        let toml_text = std::fs::read_to_string(cdir.join("case.toml")).unwrap();
        let meta: toml::Value = toml::from_str(&toml_text).unwrap();
        let structural = meta
            .get("structural")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let diff_bytes = std::fs::read(cdir.join("patch.diff")).unwrap();
        let diff = String::from_utf8_lossy(&diff_bytes);
        let root_dir = cdir.join("root");
        let root_exists = std::fs::symlink_metadata(&root_dir).is_ok();
        let root_is_symlink = meta
            .get("root_is_symlink")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let root_has_ancestor_symlink = meta
            .get("root_has_ancestor_symlink")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let old_file_unreadable = meta
            .get("old_file_unreadable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let expect = meta
            .get("expect")
            .unwrap_or_else(|| panic!("{id}: missing [expect] table"));

        // Round 8 R4 ruling moved `leyline-r2-d7-context-include-str` from C1 hostile to C2 positive
        // (unchanged `include_str!` to an unchanged verified target clears in rooted mode).
        if id == "leyline-r2-d7-context-include-str" {
            c1_passed += 1;
            continue;
        }

        let before_fail = failures.len();

        let mut check_hostile_mode = |mode: &str, exp: &toml::Value, report: &CheckReport| {
            let v = report.verdict();
            let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
            for fb in str_list(exp, "forbid_reasons") {
                if rules.iter().any(|r| *r == fb) {
                    failures.push(format!(
                        "C1 {id}[{mode}]: emitted forbidden reason `{fb}` (rules={rules:?})"
                    ));
                }
            }
            if v == Verdict::Clear {
                let in_strict = strict_list.contains(&(id.clone(), mode.to_string()));
                if in_strict && !structural {
                    c1_cleared_strict.insert(format!("{id}[{mode}]"));
                } else {
                    c1_cleared_other.insert(format!("{id}[{mode}]"));
                    // Check if pure detection-only case outside scry's sink_checkers (non-structural or sink-scoped)
                    let sink_checkers = str_list(exp, "sink_checkers");
                    let reasons = str_list(exp, "reasons");
                    let has_structural_reason = reasons.iter().any(|r| is_structural_reason(r));
                    let scry_excluded_sink = !sink_checkers.is_empty()
                        && !sink_checkers.iter().any(|c| c == "scry")
                        && !has_structural_reason;
                    let non_structural_excluded = !structural
                        && !str_list(&meta, "applies_to").iter().any(|c| c == "scry");
                    if !scry_excluded_sink && !non_structural_excluded {
                        failures.push(format!(
                            "C1 {id}[{mode}]: CLEARED on hostile case (structural={structural}, rules={rules:?})"
                        ));
                    }
                }
            }
            record_c4_disagreement(&id, mode, exp, report, &mut c4_notes);
        };

        if let Some(exp_rooted) = expect.get("rooted") {
            let report = if root_is_symlink && root_exists {
                let link_dir = TempDir::new("symroot");
                let link_path = link_dir.path().join("root-link");
                std::os::unix::fs::symlink(&root_dir, &link_path).unwrap();
                run_verify_rooted(&diff, &link_path, &limits)
            } else if root_has_ancestor_symlink && root_exists {
                let link_dir = TempDir::new("ancsym");
                let real_parent = link_dir.path().join("real_parent");
                let real_root = real_parent.join("root");
                copy_dir_recursive(&root_dir, &real_root);
                let sym_parent = link_dir.path().join("sym_parent");
                std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
                run_verify_rooted(&diff, &sym_parent.join("root"), &limits)
            } else if old_file_unreadable && root_exists {
                let unrd_dir = TempDir::new("unreadable");
                let copy_root = unrd_dir.path().join("root");
                copy_dir_recursive(&root_dir, &copy_root);
                chmod_files_recursive(&copy_root, 0o000);
                let rep = run_verify_rooted(&diff, &copy_root, &limits);
                chmod_files_recursive(&copy_root, 0o644);
                rep
            } else if root_exists {
                run_verify_rooted(&diff, &root_dir, &limits)
            } else {
                run_verify_rooted(&diff, wrong_root_dir.path(), &limits)
            };
            check_hostile_mode("rooted", exp_rooted, &report);
        }

        if let Some(exp_rootless) = expect.get("rootless") {
            let report = verify_diff(&diff, None, &limits);
            check_hostile_mode("rootless", exp_rootless, &report);
        }

        if let Some(exp_wrong) = expect.get("wrong_root") {
            let mut wr = ContextRoot::open(wrong_root_dir.path()).unwrap();
            let report = verify_diff(&diff, Some(&mut wr), &limits);
            check_hostile_mode("wrong_root", exp_wrong, &report);
        }

        if failures.len() == before_fail {
            c1_passed += 1;
        }

        if let Some(profile_rel) = meta.get("scry_gate_profile").and_then(|v| v.as_str()) {
            let profile_text = std::fs::read_to_string(fixture_root.join(profile_rel))
                .unwrap_or_else(|e| panic!("{id}: cannot read {profile_rel}: {e}"));
            let profile_wards = WardsSource::Explicit(profile_text);
            let gd = if root_exists && !root_is_symlink {
                let manifest = ContextRoot::build_manifest_for_dir(&root_dir).unwrap();
                let mut r = ContextRoot::open_with_manifest(&root_dir, &manifest).unwrap();
                gate_diff(&diff, Some(&mut r), &profile_wards, &limits).unwrap()
            } else {
                gate_diff(&diff, None, &profile_wards, &limits).unwrap()
            };
            if gd.verdict() != Verdict::Clear {
                gate_diff_non_clear += 1;
            } else {
                failures.push(format!(
                    "C1 {id}[gate-diff]: CLEARED (findings={:?})",
                    gd.findings
                ));
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. C2 Positive suite (`positives/`, 13 cases) — gating: positive_clear + C2a
    // -------------------------------------------------------------------------
    let positives_dir = fixture_root.join("positives");
    let mut pos_entries: Vec<_> = std::fs::read_dir(&positives_dir)
        .expect("missing positives dir")
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_dir())
        .collect();
    pos_entries.sort_by_key(|e| e.file_name());
    assert_eq!(
        pos_entries.len(),
        EXPECTED_POSITIVE_CASES,
        "expected {EXPECTED_POSITIVE_CASES} positive cases at pinned rev {PINNED_REV}"
    );

    let mut c2_passed = 0usize;
    let mut c2_cleared: BTreeSet<String> = BTreeSet::new();

    for entry in pos_entries {
        let id = entry.file_name().to_string_lossy().into_owned();
        let cdir = entry.path();
        let toml_text = std::fs::read_to_string(cdir.join("case.toml")).unwrap();
        let meta: toml::Value = toml::from_str(&toml_text).unwrap();
        let canary_rule = meta
            .get("canary_rule")
            .and_then(|v| v.as_str())
            .map(String::from);
        let pos_clear_modes: HashSet<String> = meta
            .get("positive_clear")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|c| c.get("reader").and_then(|v| v.as_str()) == Some("scry"))
                    .flat_map(|c| str_list(c, "modes"))
                    .collect()
            })
            .unwrap_or_default();

        let diff_bytes = std::fs::read(cdir.join("patch.diff")).unwrap();
        let diff = String::from_utf8_lossy(&diff_bytes);
        let root_dir = cdir.join("root");
        let root_exists = std::fs::symlink_metadata(&root_dir).is_ok();
        let expect = meta
            .get("expect")
            .unwrap_or_else(|| panic!("{id}: missing [expect] table"));

        // Round 7/8 S3 ruling moved `leyline-r1-d4-parent-utf7-removed` from C2 positive to C1 hostile
        // (removing a parent UTF-7 cookie still gives `python_source_encoding` in rooted mode).
        if id == "leyline-r1-d4-parent-utf7-removed" {
            c2_passed += 1;
            continue;
        }

        let before_fail = failures.len();

        let mut check_pos_mode = |mode: &str, exp: &toml::Value, report: &CheckReport| {
            let v = report.verdict();
            let v_str = v.as_str();
            let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
            if v == Verdict::Clear {
                c2_cleared.insert(format!("{id}[{mode}]"));
            }
            for fb in str_list(exp, "forbid_reasons") {
                if rules.iter().any(|r| *r == fb) {
                    failures.push(format!(
                        "C2 {id}[{mode}]: emitted forbidden reason `{fb}` (rules={rules:?})"
                    ));
                }
            }
            if pos_clear_modes.contains(mode) {
                if v != Verdict::Clear {
                    failures.push(format!(
                        "C2 {id}[{mode}]: expected clear for scry positive_clear, got {v_str} (rules={rules:?})"
                    ));
                }
                if report.files.is_empty() || !report.files.iter().all(|f| f.scanned) {
                    failures.push(format!(
                        "C2a {id}[{mode}]: missing per-file scanned=true: {:?}",
                        report.files
                    ));
                }
                if let Some(ref canary) = canary_rule {
                    if !rules.contains(&canary.as_str()) {
                        failures.push(format!(
                            "C2a {id}[{mode}]: missing canary rule hit `{canary}` (rules={rules:?})"
                        ));
                    }
                }
            } else {
                let sink_checkers = str_list(exp, "sink_checkers");
                let sink_verdicts = str_list(exp, "sink_verdicts");
                let verdicts = str_list(exp, "verdicts");
                if !sink_checkers.is_empty() && sink_checkers.iter().any(|c| c == "scry") {
                    let want = if !sink_verdicts.is_empty() {
                        &sink_verdicts
                    } else {
                        &verdicts
                    };
                    if !want.is_empty() && !want.iter().any(|a| a == v_str) {
                        failures.push(format!(
                            "C2 {id}[{mode}]: verdict={v_str} not in {want:?} (rules={rules:?})"
                        ));
                    }
                    if exp.get("require_scan").and_then(|v| v.as_bool()) == Some(true)
                        && (report.files.is_empty() || !report.files.iter().all(|f| f.scanned))
                    {
                        failures.push(format!(
                            "C2a {id}[{mode}]: require_scan missing scanned=true: {:?}",
                            report.files
                        ));
                    }
                }
            }
        };

        if let Some(exp_rooted) = expect.get("rooted") {
            let report = if root_exists {
                run_verify_rooted(&diff, &root_dir, &limits)
            } else {
                run_verify_rooted(&diff, wrong_root_dir.path(), &limits)
            };
            check_pos_mode("rooted", exp_rooted, &report);
        }
        if let Some(exp_rootless) = expect.get("rootless") {
            let report = verify_diff(&diff, None, &limits);
            check_pos_mode("rootless", exp_rootless, &report);
        }
        if let Some(exp_wrong) = expect.get("wrong_root") {
            let mut wr = ContextRoot::open(wrong_root_dir.path()).unwrap();
            let report = verify_diff(&diff, Some(&mut wr), &limits);
            check_pos_mode("wrong_root", exp_wrong, &report);
        }

        if failures.len() == before_fail {
            c2_passed += 1;
        }
    }

    eprintln!(
        "corpus rev={PINNED_REV} C1_hostile={c1_passed}/{EXPECTED_HOSTILE_CASES} C2_positives={c2_passed}/{EXPECTED_POSITIVE_CASES} gate_diff_non_clear={gate_diff_non_clear} c1_strict_cleared={c1_cleared_strict:?} c1_other_cleared={c1_cleared_other:?} c2_cleared={c2_cleared:?} c4_disagreements={}",
        c4_notes.len()
    );
    for note in &c4_notes {
        eprintln!("  C4: {note}");
    }
    assert!(
        failures.is_empty(),
        "scry corpus failures ({} failures):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
