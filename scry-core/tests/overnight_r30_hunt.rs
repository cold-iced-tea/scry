//! Permanent regression tests for Overnight Campaign Round 30 (`scry-wave3-diogenes-0028` and
//! `scry-wave3-r30-fuzz-0001` .. `scry-wave3-r30-fuzz-0011`).

use scry_core::{
    build_fault_line_overlay, check_diff_repo_with_wards_pretty, compute_phase_field,
    compute_repo_blast_radius, digest_petition_brief_json, ingest_leyline_claims_json,
    parse_actuarial_json, parse_petition_brief_json, parse_scry_trace_json, parse_wards_toml,
    render_petition_card_dom, render_petition_card_text, CommitFrame, Coupling,
    InquestReceipt, InquestTribunal, LiveWatcher, ModuleKind, ModuleSnapshot, Node, NodeKind,
    PetitionBrief, PetitionCockpitState, ProofStrand, RepoAtlas, SeverityKind, StrainRecord,
    StrainTrend, VoronoiCell, WatchConfig, WritPrecedent, WritRuling,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-r30-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scry_cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_scry-cli"))
}

#[test]
fn diogenes_0028_petition_sanitizes_c1_csi_osc8_dcs_and_bidi_across_all_rendered_fields() {
    let hostile_primer =
        "ok \u{009B}31mRED safe \u{202E}primer click \x1b]8;;https://example.invalid\x1b\\here\x1b]8;;\x1b\\";
    let hostile_extra =
        "a\x1b[31mb \u{009B}1;32mc \x1bPdcs_secret\x1b\\ \u{0090}c1dcs\u{009C} \x1bXsos\x1b\\ \x1b^pm\x1b\\ \x1b_apc\x1b\\ \u{009D}0;osc\x07 \u{200B}\u{00AD}\u{034F}\u{2800}\u{3164}\u{FE0F}\u{E0041}z";

    let raw = json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "ok",
        "layer0": {
            "petition_id": "pet-r30-0028",
            "ritual": "deploy",
            "reagent": "staging",
            "action": "migrate",
            "target_binding": "db:staging",
            "payload_preview": hostile_extra,
            "redaction_count": 1,
            "writs": [{
                "writ_id": "w1",
                "ruling": "permit",
                "aspect_digest": "sha256:0123456789abcdef",
                "threshold": "ward:db",
                "rationale_summary": "clean rationale",
                "petition_id": "pet-prev",
                "decided_at": "2026-12-13T00:00:00Z"
            }]
        },
        "inquest": {
            "budget_calls_used": 1,
            "budget_calls_max": 2,
            "elapsed_ms": 5,
            "receipts": [{
                "receipt_id": "rcpt-1",
                "tool": "scry pierce",
                "verdict": "clear",
                "digest": "bad\u{009B}31m\u{202E}\x1b]8;;https://example.invalid\x1b\\x",
                "summary": "clean summary",
                "read_only": true,
                "mana_cost": 0
            }]
        },
        "layer1": {
            "plain_primer": hostile_primer,
            "advocate_family": "adv-a",
            "skeptic_family": "skep-b",
            "pros": [{
                "text": hostile_primer,
                "grounded": false,
                "unverified_quotes": [hostile_extra],
                "tallies": [{
                    "tally_id": "t1",
                    "kind": "tool_receipt",
                    "subject": "crates/a",
                    "digest": "bad\u{009B}31m\u{202E}",
                    "tool": "scry pierce"
                }]
            }],
            "cons": [{
                "text": hostile_extra,
                "grounded": true
            }],
            "open_questions": [hostile_primer]
        }
    })
    .to_string();

    let dom = digest_petition_brief_json(&raw).expect("valid petition-brief/1");
    let dom_str = dom.to_string();
    for forbidden in [
        "\u{009B}",
        "\u{001B}",
        "\u{202E}",
        "\u{200B}",
        "\u{00AD}",
        "\u{034F}",
        "\u{2800}",
        "\u{3164}",
        "\u{FE0F}",
        "\u{E0041}",
        "31m",
        "example.invalid",
        "dcs_secret",
        "c1dcs",
    ] {
        assert!(
            !dom_str.contains(forbidden),
            "DOM must not contain `{forbidden:?}`, got: {dom_str}"
        );
    }
    assert_eq!(
        dom["advisory_panel"]["plain_primer"],
        "ok RED safe primer click here"
    );
    assert_eq!(
        dom["advisory_panel"]["case_for"][0]["text"],
        "ok RED safe primer click here"
    );
    assert_eq!(
        dom["advisory_panel"]["open_questions"][0],
        "ok RED safe primer click here"
    );
    assert_eq!(dom["inquest_panel"]["receipts"][0]["digest"], "badx");

    // Defense-in-depth: direct struct construction with raw escapes in writ rationale,
    // receipt tool/summary/downgrade_reason must also be sanitized at render time.
    let mut brief: PetitionBrief = parse_petition_brief_json(&raw).unwrap();
    brief.layer0.writs.push(WritPrecedent {
        writ_id: "w2".into(),
        ruling: WritRuling::Deny,
        aspect_digest: "sha256:0123456789abcdef".into(),
        threshold: "ward:x".into(),
        rationale_summary: hostile_primer.into(),
        petition_id: "p2".into(),
        decided_at: "2026-12-13".into(),
    });
    brief.inquest = Some(InquestTribunal {
        budget_calls_used: 1,
        budget_calls_max: 1,
        elapsed_ms: 1,
        hearsay_excluded_count: 1,
        receipts: vec![InquestReceipt {
            receipt_id: "r2".into(),
            tool: "scry pierce \u{009B}31m\u{202E}".to_string(),
            verdict: "clear".into(),
            digest: hostile_primer.into(),
            summary: hostile_primer.into(),
            read_only: true,
            mana_cost: 0,
            verified_tally: false,
            downgrade_reason: Some(hostile_extra.into()),
        }],
    });
    let state = PetitionCockpitState::new(brief);
    let direct_dom = render_petition_card_dom(&state).to_string();
    let direct_txt = render_petition_card_text(&state);
    for out in [&direct_dom, &direct_txt] {
        assert!(!out.contains('\u{009B}'));
        assert!(!out.contains('\u{001B}'));
        assert!(!out.contains('\u{202E}'));
        assert!(!out.contains("example.invalid"));
        assert!(!out.contains("dcs_secret"));
    }
}

#[test]
fn r30_fuzz_0001_watch_detects_cycle_after_backward_opposes_and_merged_fired_loops() {
    // Case A: backward Opposes edge arrives BEFORE forward Supports edges.
    let mut w1 = LiveWatcher::new("backward-opposes-first", WatchConfig::default());
    assert!(w1.ingest_line(r#"{"event":"node","id":"n0","title":"A"}"#).unwrap().is_empty());
    assert!(w1.ingest_line(r#"{"event":"node","id":"n1","title":"B"}"#).unwrap().is_empty());
    assert!(w1.ingest_line(r#"{"event":"node","id":"n2","title":"C"}"#).unwrap().is_empty());
    // Backward Opposes edge n2 -> n0 (no cycle yet).
    assert!(w1
        .ingest_line(r#"{"event":"link","from":"n2","to":"n0","style":"opposes"}"#)
        .unwrap()
        .is_empty());
    assert!(w1
        .ingest_line(r#"{"event":"link","from":"n0","to":"n1","style":"supports"}"#)
        .unwrap()
        .is_empty());
    let alerts = w1
        .ingest_line(r#"{"event":"link","from":"n1","to":"n2","style":"supports"}"#)
        .unwrap();
    assert!(
        alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "forward Supports completing cycle with prior backward Opposes must fire beta1_cycle"
    );

    // Case B: two already-fired self-loops on sibling side branches (no implicit spine edge
    // between them) bridged by a backward Opposes edge and then a forward Supports edge.
    let mut w2 = LiveWatcher::new("merged-fired-loops", WatchConfig::default());
    assert!(w2.ingest_line(r#"{"event":"node","id":"n0","title":"Root"}"#).unwrap().is_empty());
    assert!(w2
        .ingest_line(r#"{"event":"node","id":"n1","title":"X","side_of":"n0"}"#)
        .unwrap()
        .is_empty());
    assert!(w2
        .ingest_line(r#"{"event":"node","id":"n2","title":"Y","side_of":"n0"}"#)
        .unwrap()
        .is_empty());
    let a1 = w2
        .ingest_line(r#"{"event":"link","from":"n1","to":"n1","style":"supports"}"#)
        .unwrap();
    assert!(a1.iter().any(|a| a.kind == "beta1_cycle"));
    let a2 = w2
        .ingest_line(r#"{"event":"link","from":"n2","to":"n2","style":"supports"}"#)
        .unwrap();
    assert!(a2.iter().any(|a| a.kind == "beta1_cycle"));
    // Backward Opposes link n2 -> n1 (no 2-cycle yet because no path n1 -> n2).
    assert!(w2
        .ingest_line(r#"{"event":"link","from":"n2","to":"n1","style":"opposes"}"#)
        .unwrap()
        .is_empty());
    // Forward Supports link n1 -> n2 bridges {1} and {2} into a 2-node SCC [1, 2].
    let merged = w2
        .ingest_line(r#"{"event":"link","from":"n1","to":"n2","style":"supports"}"#)
        .unwrap();
    assert!(
        merged.iter().any(|a| a.kind == "beta1_cycle"),
        "forward Supports bridging two already-fired loop nodes must fire merged beta1_cycle"
    );
}

#[test]
fn r30_fuzz_0002_actuarial_rejects_conflicting_alias_shadowing() {
    let shadowed_forfeits = json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "ward": "relaxed",
        "stipend": { "earned": 10, "owner_hard_ceiling": 100 },
        "forfeits": null,
        "forfeit_events": [{
            "event_id": "f1",
            "wager": 0.95,
            "outcome": "blot"
        }]
    })
    .to_string();
    assert!(
        parse_actuarial_json(&shadowed_forfeits).is_err(),
        "null forfeits must not silently shadow populated forfeit_events"
    );

    let shadowed_bins = json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "stipend": { "earned": 10, "owner_hard_ceiling": 100 },
        "reliability_bins": [],
        "bins": [{ "wager_low": 0.8, "wager_high": 0.9, "empirical_truth_rate": 0.2, "count": 5 }]
    })
    .to_string();
    assert!(
        parse_actuarial_json(&shadowed_bins).is_err(),
        "empty reliability_bins must not silently shadow populated bins"
    );

    let shadowed_ward = json!({
        "format": "summonr-actuarial/1",
        "repute": 0.9,
        "ward": null,
        "ward_state": "invalid_mode",
        "stipend": { "earned": 10, "owner_hard_ceiling": 100 }
    })
    .to_string();
    assert!(
        parse_actuarial_json(&shadowed_ward).is_err(),
        "null ward must not silently shadow invalid ward_state"
    );
}

#[test]
fn r30_fuzz_0003_fault_lines_nan_strain_does_not_evict_real_and_centroid_no_inf() {
    let mut records = Vec::new();
    for i in 0..64 {
        records.push(StrainRecord {
            aspect_digest: format!("nan-{i:02}"),
            module: format!("crates/nan_{i:02}"),
            file: None,
            symbol: None,
            strain: f64::NAN,
            trend: StrainTrend::Rising,
            severity: SeverityKind::FaultPrecursor,
            tremors: Vec::new(),
        });
    }
    records.push(StrainRecord {
        aspect_digest: "real-critical".into(),
        module: "crates/real_hot".into(),
        file: None,
        symbol: None,
        strain: 1.0,
        trend: StrainTrend::Rising,
        severity: SeverityKind::FaultPrecursor,
        tremors: Vec::new(),
    });

    let atlas = RepoAtlas {
        name: "test".into(),
        path: ".".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        file_co_changes: Vec::new(),
        file_symbols: std::collections::HashMap::new(),
        voronoi_cells: vec![VoronoiCell {
            uid: scry_core::path_uid("crates/real_hot"),
            polygon: Vec::new(),
            area: 100.0,
            centroid: [f32::MAX as f64, f32::MAX as f64],
        }],
        refused_files: Vec::new(),
    };

    let overlay = build_fault_line_overlay(&records, Some(&atlas), 64);
    assert_eq!(overlay.fault_lines.len(), 64);
    assert_eq!(
        overlay.fault_lines[0].aspect_digest, "real-critical",
        "real strain=1.0 fault line must rank first and never be evicted by NaN records"
    );
    for pt in &overlay.fault_lines[0].points_3d {
        assert!(
            pt[0].is_finite() && pt[1].is_finite() && pt[2].is_finite(),
            "points_3d must never overflow to Inf on f32::MAX centroid: {pt:?}"
        );
    }
}

#[test]
fn r30_fuzz_0004_cloister_rejects_unescaped_quote_merging_missing_comma() {
    let bad_toml = r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = ["crates/auth" "crates/billing"]
"#;
    let err = parse_wards_toml(bad_toml)
        .expect_err("missing comma merging two double-quoted strings must fail closed");
    assert!(err.contains("unescaped"), "unexpected error: {err}");
}

#[test]
fn r30_fuzz_0005_cli_loads_extensionless_json_traces_for_dom_and_pierce() {
    let tmp = TempDirGuard::new("extless-trace");
    let before = tmp.0.join("trace_before_noext");
    let after = tmp.0.join("trace_after_noext");
    std::fs::write(
        &before,
        r#"{"format":"scry-trace/1","theorem":"t1","status":"proved","nodes":[{"id":0,"kind":"Root","title":"ok"}],"links":[]}"#,
    )
    .unwrap();
    std::fs::write(
        &after,
        r#"{"format":"scry-trace/1","theorem":"t1","status":"failed","nodes":[{"id":0,"kind":"Root","title":"boom","goal_state":"FALSE"}],"links":[]}"#,
    )
    .unwrap();

    let out = Command::new(scry_cli_bin())
        .args([
            "pierce",
            "--before",
            before.to_str().unwrap(),
            "--after",
            after.to_str().unwrap(),
        ])
        .output()
        .expect("run scry-cli pierce");
    assert_eq!(
        out.status.code(),
        Some(1),
        "extensionless differing/failing scry-trace/1 files must return Glamour (exit 1), got stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let dom_out = Command::new(scry_cli_bin())
        .args(["dom", "trace", after.to_str().unwrap()])
        .output()
        .expect("run scry-cli dom trace");
    assert_eq!(dom_out.status.code(), Some(0));
    let dom_text = String::from_utf8_lossy(&dom_out.stdout);
    assert!(
        dom_text.contains("\"status\": \"failed\""),
        "dom trace on extensionless JSON must parse as scry-trace/1, got: {dom_text}"
    );
}

#[test]
fn r30_fuzz_0006_phase_classify_outcome_guards_hole_empty_and_cycling() {
    let hole_strand = ProofStrand {
        theorem: "hole-flag-false".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: vec![Node {
            id: 0,
            step_num: 1,
            kind: NodeKind::Hole,
            title: "sorry".into(),
            tactic: "sorry".into(),
            goal_state: String::new(),
            detail: String::new(),
            weight: 2,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        }],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let empty_proved = ProofStrand {
        theorem: "empty-proved".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "proved".into(),
        nodes: Vec::new(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let cycling_with_qed = ProofStrand {
        theorem: "cycling-qed".into(),
        statement: String::new(),
        source_label: "test".into(),
        status: "cycling".into(),
        nodes: vec![Node {
            id: 0,
            step_num: 1,
            kind: NodeKind::Qed,
            title: "fake-qed".into(),
            tactic: "qed".into(),
            goal_state: String::new(),
            detail: String::new(),
            weight: 2,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        }],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };

    let pf = compute_phase_field(&[hole_strand, empty_proved, cycling_with_qed]);
    assert_eq!(pf.qed_runs, 0, "none of hole/empty/cycling should count as Qed");
    assert_eq!(pf.hold_runs, 1, "NodeKind::Hole with open_hole=false must classify as Hold");
    assert_eq!(
        pf.quarantine_runs, 2,
        "empty proved and cycling-with-qed must classify as Quarantine"
    );
}

#[test]
fn r30_fuzz_0007_leyline_claims_blocks_windows_drive_colon_orphan_and_ok_false() {
    let win_drive = json!([{
        "claim_id": "c1",
        "symbol_id": "C:/Windows/System32:evil",
        "status": "TRUE"
    }])
    .to_string();
    assert!(
        ingest_leyline_claims_json(&win_drive).is_err(),
        "Windows drive prefix in symbol_id must be rejected"
    );

    let leading_colon = json!([{
        "claim_id": "c2",
        "symbol_id": ":orphan_fn",
        "status": "TRUE"
    }])
    .to_string();
    assert!(
        ingest_leyline_claims_json(&leading_colon).is_err(),
        "leading-colon symbol_id with omitted file_path must not produce empty file_path"
    );

    let ok_false_env = json!({
        "ok": false,
        "claims": [{
            "claim_id": "c3",
            "symbol_id": "crates/a/src/lib.rs:f",
            "status": "TRUE"
        }]
    })
    .to_string();
    assert!(
        ingest_leyline_claims_json(&ok_false_env).is_err(),
        "summonr envelope ok:false must fail closed"
    );

    let ok_true_env = json!({
        "ok": true,
        "data": {
            "claims": [{
                "claim_id": "c4",
                "symbol_id": "crates/a/src/lib.rs:f",
                "status": "TRUE"
            }]
        }
    })
    .to_string();
    let claims = ingest_leyline_claims_json(&ok_true_env).expect("valid ok:true envelope");
    assert_eq!(claims.len(), 1);
}

#[test]
fn r30_fuzz_0008_scry_trace_handles_lowercase_hole_and_goal_state_false() {
    let lower_hole = json!({
        "format": "scry-trace/1",
        "theorem": "lower-hole",
        "status": "proved",
        "nodes": [{ "id": "n0", "kind": "hole", "title": "gap" }],
        "links": []
    })
    .to_string();
    let strand1 = parse_scry_trace_json("test", &lower_hole).expect("parse lower hole");
    assert_eq!(strand1.nodes[0].kind, NodeKind::Hole);
    assert!(strand1.nodes[0].open_hole);
    assert_eq!(strand1.status, "held");

    let false_goal = json!({
        "format": "scry-trace/1",
        "theorem": "false-goal",
        "status": "proved",
        "nodes": [{ "id": "n0", "kind": "Auto", "title": "bad", "goal_state": "FALSE" }],
        "links": []
    })
    .to_string();
    let strand2 = parse_scry_trace_json("test", &false_goal).expect("parse false goal");
    assert_eq!(strand2.nodes[0].goal_state, "FALSE");
    assert_eq!(strand2.status, "unresolved");
}

#[test]
fn r30_fuzz_0010_check_diff_scans_root_cargo_toml_in_test_support_named_checkout() {
    let tmp = TempDirGuard::new("my-test-support-repo");
    let root = &tmp.0;
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfoo-test-support = \"0.1\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci-test-user"][..],
        &["config", "user.name", "ci"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let st = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()
            .expect("git init/commit");
        assert!(st.success(), "git {args:?} failed");
    }

    let (json_out, ok) = check_diff_repo_with_wards_pretty(root, "HEAD", 10, 8, None)
        .expect("check_diff succeeds");
    assert!(
        !ok,
        "root Cargo.toml non-dev test-support leak must fail gate even when checkout dir is named *test-support*: {json_out}"
    );
    assert!(
        json_out.contains("Cargo.toml:7"),
        "expected Cargo.toml:7 leak in output: {json_out}"
    );
}

#[test]
fn r30_fuzz_0011_blast_radius_excludes_self_coupling_and_missing_source_id() {
    let atlas = RepoAtlas {
        name: "demo".into(),
        path: ".".into(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "0000000".into(),
            timestamp: 0,
            subject: "init".into(),
            added: 100,
            deleted: 0,
            total_loc: 100,
            modules: vec![
                ModuleSnapshot {
                    id: 0,
                    name: "crates/a".into(),
                    kind: ModuleKind::Core,
                    loc: 50,
                    files: 1,
                    delta_in_commit: 50,
                    churn: 1,
                    touched: false,
                    top_files: Vec::new(),
                },
                ModuleSnapshot {
                    id: 1,
                    name: "crates/b".into(),
                    kind: ModuleKind::Core,
                    loc: 50,
                    files: 1,
                    delta_in_commit: 50,
                    churn: 1,
                    touched: false,
                    top_files: Vec::new(),
                },
            ],
            couplings: vec![
                Coupling { a: 0, b: 0, weight: 5 },
                Coupling { a: 999, b: 1, weight: 5 },
            ],
        }],
        static_deps: Vec::new(),
        file_co_changes: Vec::new(),
        file_symbols: std::collections::HashMap::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };

    let rep_self = compute_repo_blast_radius(&atlas, 0, 0);
    assert!(
        !rep_self.cochange_ghosts.contains(&0),
        "self-coupling must never insert source_id into cochange_ghosts"
    );

    let rep_missing = compute_repo_blast_radius(&atlas, 0, 999);
    assert!(
        rep_missing.cochange_ghosts.is_empty(),
        "unknown source_id absent from commit.modules must produce empty blast radius"
    );
}
