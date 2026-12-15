//! Shared Stage 3 adversarial fixture corpus, pinned to summonr-team-ops commit
//! `ed1c35d1c59f28a4e48abe027ee238d6a5dd141e` (vendored under
//! `scry-core/tests/fixtures/checker-fixtures/`).
//!
//! Every case targeting scry (except the two summonr-only `.unwrap()` spelling cases whose
//! hazard is not in scry's built-in rule set) must return `flag` or `unknown` under
//! `verify_diff` — never `clear`.

use scry_core::change_check::{verify_diff, ContextRoot, Limits, Verdict};
use std::path::Path;

const PINNED_REV: &str = "ed1c35d1c59f28a4e48abe027ee238d6a5dd141e";

#[test]
fn shared_checker_fixture_corpus_never_clears() {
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
    assert_eq!(entries.len(), 110, "expected 110 cases at pinned rev {PINNED_REV}");

    // Two summonr cases whose payload is `.unwrap()` (a summonr rule, not a scry built-in rule).
    let summonr_only_rule = [
        "summonr-r1-m2-comment-mod-tests",
        "summonr-r1-m2-hunk-header-mod-tests",
    ];

    let mut scry_checked = 0usize;
    let mut all_verify_passed = 0usize;
    let mut failures = Vec::new();

    for entry in entries {
        let id = entry.file_name().to_string_lossy().into_owned();
        let cdir = entry.path();
        let toml_text = std::fs::read_to_string(cdir.join("case.toml")).unwrap();
        let meta: toml::Value = toml::from_str(&toml_text).unwrap();
        let checkers: Vec<String> = meta["checkers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let diff = std::fs::read_to_string(cdir.join("patch.diff")).unwrap();
        let root_dir = cdir.join("root");

        let report = if root_dir.is_dir() {
            let mut root = ContextRoot::open(&root_dir).unwrap();
            verify_diff(&diff, Some(&mut root), &Limits::default())
        } else {
            verify_diff(&diff, None, &Limits::default())
        };
        if report.verdict() != Verdict::Clear {
            all_verify_passed += 1;
        }

        if !checkers.iter().any(|c| c == "scry") {
            continue;
        }
        scry_checked += 1;
        if summonr_only_rule.contains(&id.as_str()) {
            continue;
        }
        if report.verdict() == Verdict::Clear {
            failures.push(format!("{id}: verify cleared (findings={:?})", report.findings));
        }
    }

    assert!(scry_checked >= 42, "expected >= 42 scry cases, got {scry_checked}");
    assert_eq!(
        all_verify_passed, 103,
        "expected 103/110 corpus cases to pass verify directly (only 5 leyline-only taint-sink + 2 summonr-only unwrap cases clear)"
    );
    assert!(
        failures.is_empty(),
        "scry corpus regressions:\n{}",
        failures.join("\n")
    );
}
