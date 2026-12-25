//! Overnight Campaign Round 25 permanent regression tests:
//! - Bandit Bob R18 P0s (`scry-wave3-bb-r18-0010`, `0011`, `0012`)
//! - Self-Fuzz R25 (`scry-wave3-r25-fuzz-0001`..`0005`)

use scry_core::cloister::parse_wards_toml;
use scry_core::digest::{
    check_diff_repo_with_wards_pretty, scan_cargo_toml_non_dev_test_support_leaks,
    scan_cargo_toml_non_dev_test_support_leaks_checked,
};
use scry_core::divination::{
    fathom_dependency_graph, pierce_traces, DivinationVerdict, FathomConfig, FathomDirection,
    PierceConfig, Threshold, ThresholdKind,
};
use scry_core::fault_lines::parse_leyline_strain_json;
use scry_core::lapse::parse_summonr_lapse_json;
use scry_core::petition::{parse_petition_brief_json, validate_tally_value};
use scry_core::poison_pill::IndexedDependencyGraph;
use scry_core::repo::discover_cargo_deps;
use scry_core::scene::{Link, LinkStyle, Node, NodeKind, ProofStrand};
use scry_core::taint::{project_taint_ribbons, TaintHop, TaintPath, TaintStageKind, MAX_TAINT_RIBBONS};
use scry_core::RepoAtlas;
use serde_json::json;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scry-r25-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn init_git_repo(dir: &std::path::Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test-local"]);
    run(&["config", "user.name", "Test User"]);
}

fn git_commit_all(dir: &std::path::Path, msg: &str) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["add", "."]);
    run(&["commit", "-q", "-m", msg]);
}

fn mk_node(id: usize, title: &str, kind: NodeKind, goal_state: &str) -> Node {
    Node {
        id,
        step_num: id as u64,
        kind,
        title: title.to_string(),
        tactic: "simp".to_string(),
        goal_state: goal_state.to_string(),
        detail: "ok".to_string(),
        weight: 1,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    }
}

#[test]
fn bb_r18_0010_cargo_toml_test_support_scanner_catches_escapes_dotted_inline_underscores_ml_and_malformed() {
    // 1. \u0074 and \U00000074 Unicode escapes in package & path
    let unicode_manifest = r#"
[package]
name = "app"
version = "0.1.0"

[dependencies]
leak_u = { package = "foo-\u0074est-support", path = "../foo-\u0074est-support" }
leak_big_u = { package = "bar-\U00000074est-support" }
"#;
    let leaks = scan_cargo_toml_non_dev_test_support_leaks_checked("crates/a/Cargo.toml", unicode_manifest)
        .expect("valid TOML");
    assert_eq!(leaks.len(), 2, "must catch \\uXXXX and \\UXXXXXXXX escapes: {leaks:?}");

    // 2. [workspace] dotted dependencies.* and inline dependencies = { ... }
    let ws_dotted = r#"
[workspace]
members = ["crates/a"]
dependencies.foo-test-support = { path = "crates/foo-test-support" }
"#;
    let leaks = scan_cargo_toml_non_dev_test_support_leaks_checked("Cargo.toml", ws_dotted)
        .expect("valid TOML");
    assert_eq!(leaks.len(), 1, "must catch [workspace] dotted dependencies.*: {leaks:?}");

    // 3. [target.'cfg(unix)'] dotted dependencies.*
    let target_dotted = r#"
[target.'cfg(unix)']
dependencies.foo-test-support = { path = "../foo-test-support" }
"#;
    let leaks = scan_cargo_toml_non_dev_test_support_leaks_checked("crates/a/Cargo.toml", target_dotted)
        .expect("valid TOML");
    assert_eq!(leaks.len(), 1, "must catch [target.'cfg(unix)'] dotted dependencies.*: {leaks:?}");

    // 4. Top-level inline `dependencies = { ... }` and `test_support` underscore alias
    let top_inline = r#"
dependencies = { helper = { package = "foo_test_support", path = '../foo_test_support' } }
"#;
    let leaks = scan_cargo_toml_non_dev_test_support_leaks_checked("crates/a/Cargo.toml", top_inline)
        .expect("valid TOML");
    assert_eq!(leaks.len(), 1, "must catch top-level inline dependencies & test_support: {leaks:?}");

    // 5. Multiline description containing `{` MUST NOT desync delimiter tracking
    let ml_desync = r#"
[package]
name = "app"
description = """
this has an unmatched brace {
and bracket [
"""

[dependencies]
foo_test_support = "0.1"
"#;
    let leaks = scan_cargo_toml_non_dev_test_support_leaks_checked("crates/a/Cargo.toml", ml_desync)
        .expect("valid TOML with multiline string");
    assert_eq!(leaks.len(), 1, "multiline string with {{ must not hide subsequent leaks: {leaks:?}");

    // 6. dev-dependencies remain allowed
    let dev_only = r#"
[dev-dependencies]
foo_test_support = { path = "../foo-test-support" }
"#;
    let leaks = scan_cargo_toml_non_dev_test_support_leaks_checked("crates/a/Cargo.toml", dev_only)
        .expect("valid dev-only TOML");
    assert!(leaks.is_empty(), "dev-dependencies must not trigger leak: {leaks:?}");

    // 7. Malformed TOML fails closed in both checked and legacy APIs
    let malformed = "[dependencies\nfoo = \"unterminated";
    assert!(scan_cargo_toml_non_dev_test_support_leaks_checked("Cargo.toml", malformed).is_err());
    assert!(!scan_cargo_toml_non_dev_test_support_leaks("Cargo.toml", malformed).is_empty());

    // 8. End-to-end check_diff_repo_with_wards_pretty fails closed on malformed Cargo.toml
    let dir = unique_temp_dir("bb18-0010");
    init_git_repo(&dir);
    std::fs::write(dir.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/a\"]\n").unwrap();
    std::fs::create_dir_all(dir.join("crates/a/src")).unwrap();
    std::fs::write(dir.join("crates/a/src/lib.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(
        dir.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nleak = { package = \"foo-\\u0074est-support\" }\n",
    )
    .unwrap();
    git_commit_all(&dir, "init");

    let (json_str, ok) = check_diff_repo_with_wards_pretty(&dir, "HEAD", 5, 1, None)
        .expect("check-diff returns report with leak");
    assert!(!ok, "check-diff must fail gate on \\u0074est-support leak: {json_str}");
    assert!(json_str.contains("crates/a/Cargo.toml:5"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bb_r18_0011_discover_cargo_deps_handles_single_quotes_bin_before_workspace_target_build_deps_and_comments() {
    let dir = unique_temp_dir("bb18-0011");
    // Use nested `member_*/sub` paths so ONLY `[workspace] members = [...]` can discover them
    // (neither top-level scan nor `crates/*` scan sees them).
    std::fs::create_dir_all(dir.join("member_a/sub/src")).unwrap();
    std::fs::create_dir_all(dir.join("member_b/sub/src")).unwrap();
    std::fs::create_dir_all(dir.join("member_c/sub/src")).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();

    // Root Cargo.toml has [[bin]] BEFORE [workspace] members with single quotes and inline # comments
    std::fs::write(
        dir.join("Cargo.toml"),
        r#"
[[bin]]
name = 'root-bin'
path = 'src/main.rs' # inline comment

[workspace]
members = ['member_a/sub', 'member_b/sub', 'member_c/sub'] # single-quoted members
"#,
    )
    .unwrap();

    // Crate a -> b via single-quoted path + misleading features = ['path-utils'] + inline comment
    // Crate a -> c via [target.'cfg(unix)'.build-dependencies.crate-c]
    std::fs::write(
        dir.join("member_a/sub/Cargo.toml"),
        r#"
[package]
name = 'crate-a'
version = '0.1.0'

[dependencies]
b_alias = { features = ['path-utils'], path = '../../member_b/sub' } # path = '../../nonexistent'

[target.'cfg(unix)'.build-dependencies.crate-c]
version = '0.1.0'
"#,
    )
    .unwrap();

    // Crate b -> a via single-quoted package rename
    std::fs::write(
        dir.join("member_b/sub/Cargo.toml"),
        r#"
[package]
name = 'crate-b'
version = '0.1.0'

[dependencies]
a_alias = { package = 'crate-a', version = '0.1.0' }
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("member_c/sub/Cargo.toml"),
        "[package]\nname = 'crate-c'\nversion = '0.1.0'\n",
    )
    .unwrap();

    let edges = discover_cargo_deps(&dir);
    assert!(
        edges.contains(&("member_a".to_string(), "member_b".to_string())),
        "must discover a -> b edge with single quotes & features=['path-utils']: {edges:?}"
    );
    assert!(
        edges.contains(&("member_b".to_string(), "member_a".to_string())),
        "must discover b -> a edge via single-quoted package rename: {edges:?}"
    );
    assert!(
        edges.contains(&("member_a".to_string(), "member_c".to_string())),
        "must discover a -> c edge via [target.'cfg(unix)'.build-dependencies.crate-c]: {edges:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bb_r18_0012_fathom_and_pierce_traces_fail_closed_on_unresolved_violating_opaque_glamour_frontier_cap_and_failed_cycles() {
    // 1. fathom_dependency_graph: unresolved violating_modules -> Unfathomed (never Clear)
    let names = vec!["hub".into(), "n1".into(), "n2".into(), "n3".into(), "n4".into()];
    let edges = vec![(0, 1), (0, 2), (0, 3), (0, 4)];
    let graph = IndexedDependencyGraph::from_edges(names, &edges, &[]);

    let mut cfg = FathomConfig {
        max_depth: 4,
        max_nodes: 16,
        direction: FathomDirection::Forward,
        ..Default::default()
    };
    cfg.violating_modules.insert("does_not_exist".into());
    let rep_unres = fathom_dependency_graph(&graph, "hub", &cfg);
    assert_eq!(rep_unres.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_unres
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("violating_module_unresolved")));

    // 2. fathom_dependency_graph: Glamour is NOT hidden behind opaque_modules
    let mut cfg_both = FathomConfig {
        max_depth: 4,
        max_nodes: 16,
        direction: FathomDirection::Forward,
        ..Default::default()
    };
    cfg_both.opaque_modules.insert("n1".into());
    cfg_both.violating_modules.insert("n1".into());
    let rep_both = fathom_dependency_graph(&graph, "hub", &cfg_both);
    assert_eq!(rep_both.verdict, DivinationVerdict::Glamour);
    assert!(rep_both.glamour_nodes.contains(&"n1".to_string()));

    // 3. fathom_dependency_graph: unfathomed_frontier is bounded by max_nodes on high-degree hub
    let cfg_cap = FathomConfig {
        max_depth: 4,
        max_nodes: 1,
        direction: FathomDirection::Forward,
        ..Default::default()
    };
    let rep_cap = fathom_dependency_graph(&graph, "hub", &cfg_cap);
    assert_eq!(rep_cap.verdict, DivinationVerdict::Unfathomed);
    assert!(
        rep_cap.unfathomed_frontier.len() <= 1,
        "unfathomed_frontier must be bounded by max_nodes=1, got {}",
        rep_cap.unfathomed_frontier.len()
    );

    // 4. pierce_traces: identical failed trace with FALSE nodes and 2-cycle Opposes MUST NOT be Clear
    let failed_cycle = ProofStrand {
        theorem: "cycle_thm".into(),
        statement: "False".into(),
        source_label: "t.json".into(),
        status: "failed".into(),
        nodes: vec![
            mk_node(0, "n0", NodeKind::Root, "FALSE"),
            mk_node(1, "n1", NodeKind::Auto, "FALSE"),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: 0, to: 1, style: LinkStyle::Opposes },
            Link { from: 1, to: 0, style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };
    let th = Threshold::new("before", "after", ThresholdKind::Ward);
    let rep_fc = pierce_traces(&failed_cycle, &failed_cycle, &th, &PierceConfig::default());
    assert_ne!(rep_fc.verdict, DivinationVerdict::Clear);
    assert_eq!(rep_fc.verdict, DivinationVerdict::Glamour);
    assert!(rep_fc.cycle_detected);

    // 5. pierce_traces: per-node dead_end / tactic / detail swaps are caught
    let base = ProofStrand {
        theorem: "ok_thm".into(),
        statement: "True".into(),
        source_label: "t.json".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, "n0", NodeKind::Root, "⊢ True"),
            mk_node(1, "n1", NodeKind::Qed, "no goals"),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![Link { from: 0, to: 1, style: LinkStyle::Supports }],
        notice: None,
        demo: false,
    };
    let mut swapped_dead_end = base.clone();
    swapped_dead_end.nodes[0].dead_end = true;
    swapped_dead_end.nodes[1].dead_end = false;
    let mut base_one_dead = base.clone();
    base_one_dead.nodes[1].dead_end = true;
    // Same aggregate dead_end count (1 == 1), but swapped on different nodes!
    let rep_de = pierce_traces(&base_one_dead, &swapped_dead_end, &th, &PierceConfig::default());
    assert_eq!(rep_de.verdict, DivinationVerdict::Glamour);

    let mut diff_tactic = base.clone();
    diff_tactic.nodes[0].tactic = "omega".into();
    assert_eq!(
        pierce_traces(&base, &diff_tactic, &th, &PierceConfig::default()).verdict,
        DivinationVerdict::Glamour
    );

    let mut diff_detail = base.clone();
    diff_detail.nodes[0].detail = "changed".into();
    assert_eq!(
        pierce_traces(&base, &diff_detail, &th, &PierceConfig::default()).verdict,
        DivinationVerdict::Glamour
    );
}

#[test]
fn r25_fuzz_0001_parse_wards_toml_rejects_single_bracket_cloister_vow_and_decodes_unicode_escapes() {
    let bad_vow = r#"
[vow]
id = "no_leak"
source = "a"
target = "b"
"#;
    assert!(parse_wards_toml(bad_vow).is_err(), "[vow] must fail closed");

    let bad_cloister = r#"
[cloister]
name = "kernel"
tier = "millenarian"
paths = ["src/**"]
"#;
    assert!(
        parse_wards_toml(bad_cloister).is_err(),
        "[cloister] must fail closed"
    );

    let valid_unicode = r#"
[[vow]]
id = "v\u0031"
source = "a"
target = "b"
reason = "\U0000006fk"
"#;
    let cfg = parse_wards_toml(valid_unicode).expect("valid \\uXXXX/\\UXXXXXXXX escapes");
    assert_eq!(cfg.vows[0].id, "v1");
    assert_eq!(cfg.vows[0].reason.as_deref(), Some("ok"));

    let bidi_escape = r#"
[[vow]]
id = "v1"
source = "a"
target = "b"
reason = "bad\u202Ebidi"
"#;
    assert!(
        parse_wards_toml(bidi_escape).is_err(),
        "decoded \\u202E BiDi char must be rejected"
    );
}

#[test]
fn r25_fuzz_0002_fault_lines_rejects_non_string_fields_and_empty_tremor_strings() {
    let bad_module = r#"{"format":"leyline-strain/1","strain":0.5,"trend":"rising","subject":"crates/a:fn","module":12345}"#;
    assert!(parse_leyline_strain_json(bad_module).is_err());

    let bad_file = r#"{"format":"leyline-strain/1","strain":0.5,"trend":"rising","subject":"crates/a:fn","file":["src/lib.rs"]}"#;
    assert!(parse_leyline_strain_json(bad_file).is_err());

    let bad_top_kind = r#"{"format":"leyline-strain/1","strain":0.5,"trend":"rising","subject":"crates/a:fn","top_kind":true}"#;
    assert!(parse_leyline_strain_json(bad_top_kind).is_err());

    let bad_empty_tremor = r#"{"format":"leyline-strain/1","strain":0.5,"trend":"rising","subject":"crates/a:fn","tremors":["   "]}"#;
    assert!(parse_leyline_strain_json(bad_empty_tremor).is_err());
}

#[test]
fn r25_fuzz_0003_petition_rejects_non_string_tally_meta_and_unsafe_writ_or_inquest_labels() {
    let bad_tally_tool = json!({
        "tally_id": "t1",
        "kind": "leyline_hash",
        "subject": "crates/a",
        "digest": "sha256:0123456789abcdef0123456789abcdef",
        "tool": 12345
    });
    assert!(validate_tally_value(&bad_tally_tool).is_err());

    let bad_tally_run = json!({
        "tally_id": "t1",
        "kind": "leyline_hash",
        "subject": "crates/a",
        "digest": "sha256:0123456789abcdef0123456789abcdef",
        "run_id": ["r1"]
    });
    assert!(validate_tally_value(&bad_tally_run).is_err());

    let bad_writ_bidi = json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "p1",
            "ritual": "r1",
            "reagent": "rg1",
            "action": "act",
            "target_binding": "tb",
            "payload_preview": "ok",
            "redaction_count": 0,
            "writs": [{
                "writ_id": "w1",
                "ruling": "permit",
                "aspect_digest": "sha256:0123456789abcdef",
                "threshold": "a->b",
                "rationale_summary": "spoof\u{202E}deny",
                "petition_id": "p0",
                "decided_at": "2026-01-01T00:00:00Z"
            }]
        }
    })
    .to_string();
    assert!(parse_petition_brief_json(&bad_writ_bidi).is_err());

    let bad_inquest_summary = json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "p1",
            "ritual": "r1",
            "reagent": "rg1",
            "action": "act",
            "target_binding": "tb",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "inquest": {
            "budget_calls_used": 1,
            "budget_calls_max": 4,
            "receipts": [{
                "receipt_id": "rec1",
                "tool": "scry pierce",
                "verdict": "clear",
                "digest": "sha256:0123456789abcdef",
                "summary": 999,
                "read_only": true,
                "mana_cost": 0
            }]
        }
    })
    .to_string();
    assert!(parse_petition_brief_json(&bad_inquest_summary).is_err());
}

#[test]
fn r25_fuzz_0004_taint_deduplicates_path_ids_before_cap_truncation() {
    let atlas = RepoAtlas {
        name: "test".into(),
        path: ".".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        file_symbols: std::collections::HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };
    let mut paths = Vec::new();
    for _ in 0..MAX_TAINT_RIBBONS {
        paths.push(TaintPath {
            id: "dup-low".into(),
            rule: "DUP_RULE".into(),
            hops: vec![TaintHop {
                stage: TaintStageKind::Source,
                module: "crates/a".into(),
                symbol: "s".into(),
                file: None,
            }],
            guarded: false,
            severity: "low".into(),
        });
    }
    paths.push(TaintPath {
        id: "real-critical".into(),
        rule: "CRITICAL_LEAK".into(),
        hops: vec![TaintHop {
            stage: TaintStageKind::Source,
            module: "crates/b".into(),
            symbol: "s2".into(),
            file: None,
        }],
        guarded: false,
        severity: "critical".into(),
    });

    let overlay = project_taint_ribbons(&atlas, &paths, MAX_TAINT_RIBBONS);
    assert_eq!(overlay.total_input_paths, MAX_TAINT_RIBBONS + 1);
    assert_eq!(overlay.unguarded_count, 2);
    assert_eq!(overlay.ribbons.len(), 2);
    assert!(!overlay.capped);
    let ids: BTreeSet<&str> = overlay.ribbons.iter().map(|r| r.path_id.as_str()).collect();
    assert!(ids.contains("real-critical"));
    assert!(ids.contains("dup-low"));
}

#[test]
fn r25_fuzz_0005_lapse_top_level_array_requires_format_and_rejects_empty() {
    assert!(parse_summonr_lapse_json("[]").is_err());

    let untyped_arr = r#"[{"sim":true,"lapse_id":"l1","foil_id":"f1","target_symbol":"s","aspect_digest":"d","missed_by":["g"]}]"#;
    assert!(
        parse_summonr_lapse_json(untyped_arr).is_err(),
        "top-level array without format must fail closed"
    );

    let typed_arr = r#"[{"format":"summonr-lapse/1","sim":true,"lapse_id":"l1","foil_id":"f1","target_symbol":"s","aspect_digest":"d","missed_by":["g"]}]"#;
    let parsed = parse_summonr_lapse_json(typed_arr).expect("top-level array with valid format");
    assert_eq!(parsed.len(), 1);
}
