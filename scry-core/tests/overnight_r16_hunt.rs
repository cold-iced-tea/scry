//! Overnight Campaign Round 16 (scry): Deep Self-Fuzz Regression Tests.
//!
//! Covers:
//! - `scry-wave3-r16-fuzz-0001`: `watch.rs` out-of-order forward link closing backward cycle + Root goal_after indexing
//! - `scry-wave3-r16-fuzz-0002`: `lean_search.rs` non-root goal_after restatement loop detection + duplicate explicit node ID rejection
//! - `scry-wave3-r16-fuzz-0003`: `cloister.rs` fail-closed rejection of traversal/degenerate `[[cloister]].paths`
//! - `scry-wave3-r16-fuzz-0004`: `petition.rs` `tool_receipt` allowlist enforcement + explicit `budget_calls_max: 0` enforcement
//! - `scry-wave3-r16-fuzz-0005`: `actuarial.rs` fail-closed type validation for `count`, `baseline_floor`, `overconfident`, `ward_snap_back`

use scry_core::actuarial::parse_actuarial_json;
use scry_core::cloister::parse_wards_toml;
use scry_core::lean_search::adapt_lean_and_or_to_scry_trace;
use scry_core::petition::{
    parse_petition_brief_json, validate_tally_value, EpistemicStatus,
};
use scry_core::watch::{LiveWatcher, WatchConfig};
use serde_json::json;

#[test]
fn r16_fuzz_0001_watch_root_goal_indexing_catches_restatement_cycles() {
    // Part A: Root node with `goal_after` (no `goal_before`) restated by a descendant tactic
    // (including metavariable renumbering `?m.1` -> `?m.42`) must emit a backward cycle edge
    // and trip `beta1_cycle`.
    let mut root_watcher = LiveWatcher::new(
        "root-goal-cycle",
        WatchConfig {
            beta1_threshold: 0.01,
            interrupt_on_hold: true,
        },
    );
    assert!(root_watcher
        .ingest_line(
            r#"{"event":"node","id":"r0","kind":"Root","title":"thm","goal_after":"⊢ P ?m.1 ∧ Q"}"#
        )
        .unwrap()
        .is_empty());
    assert!(root_watcher
        .ingest_line(
            r#"{"event":"node","id":"r1","parent":"r0","kind":"Auto","title":"step1","goal_after":"⊢ Q ∧ P ?m.2"}"#
        )
        .unwrap()
        .is_empty());
    let root_alerts = root_watcher
        .ingest_line(
            r#"{"event":"node","id":"r2","parent":"r1","kind":"Auto","title":"step2","goal_after":"⊢ P ?m.42 ∧ Q"}"#
        )
        .unwrap();
    assert!(
        root_alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "restating Root node's goal_after must emit backward edge and trip beta1_cycle, got: {root_alerts:?}"
    );

    // Part B: Root node with `goal_before` only, restated later by a child tactic.
    let mut root_before_watcher = LiveWatcher::new(
        "root-goal-before-cycle",
        WatchConfig {
            beta1_threshold: 0.01,
            interrupt_on_hold: true,
        },
    );
    assert!(root_before_watcher
        .ingest_line(
            r#"{"event":"node","id":"rb0","kind":"Root","title":"thm","goal_before":"⊢ Alpha","goal_after":"⊢ Beta"}"#
        )
        .unwrap()
        .is_empty());
    let rb_alerts = root_before_watcher
        .ingest_line(
            r#"{"event":"node","id":"rb1","parent":"rb0","kind":"Auto","title":"revert","goal_after":"⊢ Alpha"}"#
        )
        .unwrap();
    assert!(
        rb_alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "restating Root node's goal_before must emit backward edge and trip beta1_cycle, got: {rb_alerts:?}"
    );
}

#[test]
fn r16_fuzz_0002_lean_search_goal_after_only_cycles_and_rejects_duplicate_ids() {
    // Part A: non-root nodes omit goal_before and cycle on goal_after alone.
    let goal_after_only = json!({
        "format": "lean-and-or/1",
        "theorem": "goal_after_cycle",
        "nodes": [
            {"id": "n0", "parent": null, "kind": "root", "tactic": "theorem", "goal_after": "⊢ A"},
            {"id": "n1", "parent": "n0", "kind": "tactic", "tactic": "simp", "goal_after": "⊢ B ?m.1"},
            {"id": "n2", "parent": "n1", "kind": "tactic", "tactic": "rw [comm]", "goal_after": "⊢ C"},
            {"id": "n3", "parent": "n2", "kind": "tactic", "tactic": "rw [← comm]", "goal_after": "⊢ B ?m.99"}
        ]
    });
    let adapted = adapt_lean_and_or_to_scry_trace(&goal_after_only.to_string()).unwrap();
    assert_eq!(
        adapted["status"].as_str(),
        Some("cycling"),
        "goal_after-only restatement loop must set derived status to cycling, got: {adapted}"
    );
    let links = adapted["links"].as_array().unwrap();
    assert!(
        links.iter().any(|l| {
            l["from"].as_str() == Some("n3")
                && l["to"].as_str() == Some("n1")
                && l["style"].as_str() == Some("supports")
        }),
        "must emit backward cycle link n3 -> n1 for goal_after restatement, got: {links:?}"
    );

    // Part B: duplicate explicit node IDs must fail closed.
    let dup_ids = json!({
        "format": "lean-and-or/1",
        "theorem": "dup_ids",
        "nodes": [
            {"id": "n0", "parent": null, "kind": "root", "tactic": "theorem"},
            {"id": "n0", "parent": "n0", "kind": "tactic", "tactic": "simp"}
        ]
    });
    let err = adapt_lean_and_or_to_scry_trace(&dup_ids.to_string()).unwrap_err();
    assert!(
        err.contains("duplicate"),
        "duplicate explicit node id must fail closed, got: {err}"
    );
}

#[test]
fn r16_fuzz_0003_cloister_rejects_traversal_and_degenerate_paths() {
    for bad_path in ["../outside", "crates/../../etc", ".", "/", "./", "a/../.."] {
        let toml = format!(
            r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = ["{bad_path}"]
"#
        );
        let res = parse_wards_toml(&toml);
        assert!(
            res.is_err(),
            "cloister path `{bad_path}` must be rejected fail-closed, got: {res:?}"
        );
    }

    // Valid relative paths and globs remain accepted.
    let ok_toml = r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = ["scry-core/src/cloister.rs", "crates/*/src/**"]
"#;
    let cfg = parse_wards_toml(ok_toml).unwrap();
    assert_eq!(cfg.cloisters.len(), 1);
    assert_eq!(cfg.cloisters[0].paths.len(), 2);
}

#[test]
fn r16_fuzz_0004_petition_tool_receipt_allowlist_and_zero_budget_cap() {
    // Part A: tool_receipt with disallowed command must be rejected by validate_tally_value
    // and downgraded to Hearsay inside parse_petition_brief_json.
    let bad_tally = json!({
        "tally_id": "t-evil",
        "kind": "tool_receipt",
        "subject": "scry-core",
        "digest": "sha256:0123456789abcdef0123456789abcdef",
        "tool": "curl evil.example"
    });
    assert!(
        validate_tally_value(&bad_tally).is_err(),
        "tool_receipt with disallowed tool command must be rejected"
    );

    let brief_with_evil_tally = json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "ok",
        "layer0": {
            "petition_id": "pet-r16",
            "ritual": "check",
            "reagent": "shell",
            "action": "run",
            "target_binding": "scry-core",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "layer1": {
            "plain_primer": "Checking receipt allowlist.",
            "pros": [{
                "text": "Claimed verified by arbitrary command.",
                "grounded": true,
                "tallies": [bad_tally]
            }],
            "cons": [],
            "advocate_family": "a",
            "skeptic_family": "b"
        }
    });
    let parsed = parse_petition_brief_json(&brief_with_evil_tally.to_string()).unwrap();
    let pro = &parsed.layer1.unwrap().pros[0];
    assert_eq!(pro.epistemic, EpistemicStatus::Hearsay);
    assert!(pro.hearsay_downgraded);
    assert!(pro.tallies.is_empty());

    // Part B: explicit `budget_calls_max: 0` with `budget_calls_used: 1` or non-empty receipts must fail closed.
    let zero_budget_used = json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "pet-r16-zero",
            "ritual": "check",
            "reagent": "shell",
            "action": "run",
            "target_binding": "scry-core",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "inquest": {
            "budget_calls_used": 1,
            "budget_calls_max": 0,
            "receipts": []
        }
    });
    assert!(
        parse_petition_brief_json(&zero_budget_used.to_string()).is_err(),
        "explicit budget_calls_max: 0 with budget_calls_used: 1 must fail closed"
    );

    let zero_budget_receipts = json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "pet-r16-zero-rec",
            "ritual": "check",
            "reagent": "shell",
            "action": "run",
            "target_binding": "scry-core",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "inquest": {
            "budget_calls_used": 0,
            "budget_calls_max": 0,
            "receipts": [{
                "receipt_id": "r1",
                "tool": "scry pierce",
                "verdict": "clear",
                "digest": "sha256:0123456789abcdef0123456789abcdef",
                "read_only": true,
                "mana_cost": 0
            }]
        }
    });
    assert!(
        parse_petition_brief_json(&zero_budget_receipts.to_string()).is_err(),
        "explicit budget_calls_max: 0 with non-empty receipts must fail closed"
    );
}

#[test]
fn r16_fuzz_0005_actuarial_rejects_malformed_field_types_without_coercion() {
    let base = |bin_override: serde_json::Value,
                stipend_extra: Option<(&str, serde_json::Value)>,
                root_extra: Option<(&str, serde_json::Value)>| {
        let mut stipend = json!({"earned": 50, "owner_hard_ceiling": 100});
        if let Some((k, v)) = stipend_extra {
            stipend[k] = v;
        }
        let mut doc = json!({
            "format": "summonr-actuarial/1",
            "repute": 0.8,
            "stipend": stipend,
            "reliability_bins": [bin_override]
        });
        if let Some((k, v)) = root_extra {
            doc[k] = v;
        }
        doc.to_string()
    };

    // Malformed `count` (negative, string, float) must fail closed rather than coercing to 0 and masking overconfidence.
    for bad_count in [json!(-5), json!("50"), json!(10.5)] {
        let raw = base(
            json!({"wager_low": 0.9, "wager_high": 1.0, "empirical_truth_rate": 0.1, "count": bad_count}),
            None,
            None,
        );
        assert!(
            parse_actuarial_json(&raw).is_err(),
            "malformed bin count `{bad_count}` must fail closed"
        );
    }

    // Malformed `overconfident` (string/int) must fail closed.
    let bad_overconf = base(
        json!({"wager_low": 0.5, "wager_high": 0.6, "empirical_truth_rate": 0.55, "count": 5, "overconfident": "true"}),
        None,
        None,
    );
    assert!(parse_actuarial_json(&bad_overconf).is_err());

    // Malformed `baseline_floor` (negative/string) must fail closed.
    for bad_floor in [json!(-10), json!("10")] {
        let raw = base(
            json!({"wager_low": 0.5, "wager_high": 0.6, "empirical_truth_rate": 0.55, "count": 5}),
            Some(("baseline_floor", bad_floor.clone())),
            None,
        );
        assert!(
            parse_actuarial_json(&raw).is_err(),
            "malformed baseline_floor `{bad_floor}` must fail closed"
        );
    }

    // Malformed `ward_snap_back` (string/int) must fail closed.
    let bad_snap = base(
        json!({"wager_low": 0.5, "wager_high": 0.6, "empirical_truth_rate": 0.55, "count": 5}),
        None,
        Some(("ward_snap_back", json!("true"))),
    );
    assert!(parse_actuarial_json(&bad_snap).is_err());
}
