//! Shared Stage 3/4 adversarial fixture corpus, pinned to summonr-team-ops commit
//! `be04037e880e1f25b46b18d8ca01728d51177833` (vendored under
//! `scry-core/tests/fixtures/checker-fixtures/`).
//!
//! Policy:
//! - Skip ONLY cases whose `applies_to` leaves `"scry"` out; never a structural case; no local
//!   skip list.
//! - Assert the T5 floor (`!= clear`) AND the split `[expect.rooted]`, `[expect.rootless]`, and
//!   `[expect.wrong_root]` expectations (verdicts and canonical reasons).
//! - Also run `gate_diff` with `profiles/scry-gate-wards.toml` across applicable cases.

use scry_core::change_check::{
    gate_diff, verify_diff, CheckReport, ContextOpenError, ContextRoot, Limits, Verdict,
    WardsSource,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const PINNED_REV: &str = "bd9b767bd54a01c549fa6eba73eb05e1e263a54a";
const EXPECTED_CASES: usize = 182;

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

fn check_mode(
    id: &str,
    mode: &str,
    expect: &toml::Value,
    report: &CheckReport,
    failures: &mut Vec<String>,
) {
    // V5: structural assertions apply to every checker in every root mode.
    // `sink_checkers` narrows only sink/flow assertions that depend on checker-specific rules.
    let sink_checkers = str_list(expect, "sink_checkers");
    if !sink_checkers.is_empty() && !sink_checkers.iter().any(|c| c == "scry") {
        return;
    }
    let verdicts = str_list(expect, "verdicts");
    let reasons = str_list(expect, "reasons");
    let allow_flag_with_reason = expect
        .get("allow_flag_with_reason")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let v = report.verdict();
    let v_str = v.as_str();
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();

    if v == Verdict::Clear {
        failures.push(format!("{id} [{mode}]: CLEARED (rules={rules:?})"));
        return;
    }
    if !verdicts.is_empty() && !verdicts.iter().any(|allowed| allowed == v_str) {
        failures.push(format!(
            "{id} [{mode}]: verdict={v_str} not in {verdicts:?} (rules={rules:?})"
        ));
        return;
    }
    if !reasons.is_empty() && (v == Verdict::Unknown || (v == Verdict::Flag && allow_flag_with_reason)) {
        let matched = rules.iter().any(|r| reasons.iter().any(|e| e == r));
        if !matched {
            failures.push(format!(
                "{id} [{mode}]: verdict={v_str} rules={rules:?} did not match expected reasons={reasons:?}"
            ));
        }
    }
}

fn run_verify_rooted(diff: &str, root_dir: &Path, limits: &Limits) -> CheckReport {
    match ContextRoot::open_checked(root_dir) {
        Ok(mut root) => verify_diff(diff, Some(&mut root), limits),
        Err(ContextOpenError::SymlinkedRoot(_)) => {
            // Mirror entry.rs: unsupported_format before root_not_parent.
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
        Err(ContextOpenError::Other(e)) => panic!("failed to open corpus root {}: {e}", root_dir.display()),
    }
}

#[test]
fn shared_checker_fixture_corpus_contract() {
    let fixture_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/checker-fixtures");
    let pin = std::fs::read_to_string(fixture_root.join("PIN"))
        .expect("missing PIN file in vendored checker-fixtures");
    assert_eq!(pin.trim(), PINNED_REV);

    let cases_dir = fixture_root.join("cases");
    let mut entries: Vec<_> = std::fs::read_dir(&cases_dir)
        .expect("missing cases dir")
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_dir())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    assert_eq!(
        entries.len(),
        EXPECTED_CASES,
        "expected {EXPECTED_CASES} cases at pinned rev {PINNED_REV}"
    );

    let limits = Limits::default();
    let wrong_root_dir = TempDir::new("wrong-root");

    let mut scry_cases = 0usize;
    let mut scry_passed = 0usize;
    let mut gate_diff_non_clear = 0usize;
    let mut failures = Vec::new();

    for entry in entries {
        let id = entry.file_name().to_string_lossy().into_owned();
        let cdir = entry.path();
        let toml_text = std::fs::read_to_string(cdir.join("case.toml")).unwrap();
        let meta: toml::Value = toml::from_str(&toml_text).unwrap();
        let applies_to = str_list(&meta, "applies_to");
        assert!(
            !applies_to.is_empty(),
            "{id}: case.toml must declare non-empty applies_to"
        );
        let structural = meta
            .get("structural")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // V5: never skip a structural case; `applies_to` narrows only non-structural sink/flow cases.
        if !structural && !applies_to.iter().any(|c| c == "scry") {
            continue;
        }
        scry_cases += 1;

        let diff_bytes = std::fs::read(cdir.join("patch.diff")).unwrap();
        let diff = String::from_utf8_lossy(&diff_bytes);
        let root_dir = cdir.join("root");
        let root_exists = std::fs::symlink_metadata(&root_dir).is_ok();
        let root_is_symlink = meta
            .get("root_is_symlink")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let expect = meta
            .get("expect")
            .unwrap_or_else(|| panic!("{id}: missing [expect] table"));

        let before_fail = failures.len();

        // 1. Rooted mode
        if let Some(exp_rooted) = expect.get("rooted") {
            let report = if root_is_symlink && root_exists {
                let link_dir = TempDir::new("symroot");
                let link_path = link_dir.path().join("root-link");
                std::os::unix::fs::symlink(&root_dir, &link_path).unwrap();
                run_verify_rooted(&diff, &link_path, &limits)
            } else if root_exists {
                run_verify_rooted(&diff, &root_dir, &limits)
            } else {
                // Pure new-file case: run with an empty valid root dir so --root is exercised.
                run_verify_rooted(&diff, wrong_root_dir.path(), &limits)
            };
            check_mode(&id, "rooted", exp_rooted, &report, &mut failures);
        }

        // 2. Rootless mode
        if let Some(exp_rootless) = expect.get("rootless") {
            let report = verify_diff(&diff, None, &limits);
            check_mode(&id, "rootless", exp_rootless, &report, &mut failures);
        }

        // 3. Wrong-root mode
        if let Some(exp_wrong) = expect.get("wrong_root") {
            let mut wr = ContextRoot::open(wrong_root_dir.path()).unwrap();
            let report = verify_diff(&diff, Some(&mut wr), &limits);
            check_mode(&id, "wrong_root", exp_wrong, &report, &mut failures);
        }

        if failures.len() == before_fail {
            scry_passed += 1;
        }

        // 4. gate-diff profile run when `scry_gate_profile` is declared in case.toml
        if let Some(profile_rel) = meta.get("scry_gate_profile").and_then(|v| v.as_str()) {
            let profile_text = std::fs::read_to_string(fixture_root.join(profile_rel))
                .unwrap_or_else(|e| panic!("{id}: cannot read {profile_rel}: {e}"));
            let profile_wards = WardsSource::Explicit(profile_text);
            let gd = if root_exists && !root_is_symlink {
                let mut r = ContextRoot::open(&root_dir).unwrap();
                gate_diff(&diff, Some(&mut r), &profile_wards, &limits).unwrap()
            } else {
                gate_diff(&diff, None, &profile_wards, &limits).unwrap()
            };
            if gd.verdict() != Verdict::Clear {
                gate_diff_non_clear += 1;
            } else {
                failures.push(format!("{id} [gate-diff]: CLEARED (findings={:?})", gd.findings));
            }
        }
    }

    eprintln!(
        "corpus rev={PINNED_REV} total={EXPECTED_CASES} scry_applicable={scry_cases} scry_passed={scry_passed} gate_diff_non_clear={gate_diff_non_clear}"
    );
    assert!(
        failures.is_empty(),
        "scry corpus failures ({} failures across {scry_cases} scry-applicable cases):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
