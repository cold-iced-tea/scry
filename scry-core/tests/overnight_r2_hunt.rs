//! Overnight Campaign Round 2: Regression tests for Diogenes R8 (2 P1) + Bandit Bob R2 (4 P1).

use scry_core::{
    digest_trace_json, fiedler_vector, ingest_leyline_claims_json, parse_leyline_strain_json,
    parse_scry_trace_json, project_taint_ribbons, spectral_v2_v3, Ink, LeylineClaimStatus,
    LiveWatcher, RepoAtlas, TaintHop, TaintPath, TaintStageKind, WatchConfig,
    MAX_WATCH_LINE_BYTES, MAX_WATCH_LINKS, MAX_WATCH_NODES, MAX_WATCH_OUTPOSTS,
};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn run_scry_cli(args: &[&str]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    Command::new(bin)
        .args(args)
        .output()
        .expect("run scry-cli")
}

// ---------------------------------------------------------------------------
// 1. scry-wave3-diogenes-0012: dom trace rejects 2-cycle mutual opposes
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0012_dom_trace_rejects_2_cycle_mutual_opposes() {
    let fixture = repo_root().join("target/test-fixtures/overnight_r2_diogenes_0012");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();

    // 2-node mutual opposes cycle (n0 <-> n1), both marked TRUE, status="proved".
    let trace_2cycle = r#"{
  "format": "scry-trace/1",
  "title": "mutual-opposes-2cycle",
  "status": "proved",
  "nodes": [
    {"id": "n0", "kind": "Root", "title": "claim_a", "meta": {"truth": "TRUE"}},
    {"id": "n1", "kind": "Auto", "title": "claim_b", "meta": {"truth": "TRUE"}}
  ],
  "links": [
    {"from": "n0", "to": "n1", "style": "opposes"},
    {"from": "n1", "to": "n0", "style": "opposes"}
  ]
}"#;

    // Library API check
    let strand = parse_scry_trace_json("t_2cycle.json", trace_2cycle).expect("parse 2-cycle");
    assert_ne!(strand.status, "proved");
    let dom = digest_trace_json(&strand, None);
    assert_eq!(dom["status"], "unresolved");
    assert_eq!(dom["bays"][0]["settled"], false);
    assert!(
        dom["beta1_loops"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["essential"] == true),
        "2-cycle mutual opposes must surface an essential beta1 loop: {dom}"
    );

    // Live CLI check (`scry-cli dom trace`)
    let f_2cycle = fixture.join("t_2cycle.json");
    std::fs::write(&f_2cycle, trace_2cycle).unwrap();
    let out = run_scry_cli(&["dom", "trace", f_2cycle.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_dom: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_ne!(cli_dom["status"], "proved");
    assert_eq!(cli_dom["status"], "unresolved");
    assert_eq!(cli_dom["bays"][0]["settled"], false);

    // 3-node graph with a 2-cycle mutual opposes (n0 <-> n1) plus n2 TRUE must also fail proved/settled
    let trace_3node_2cycle = r#"{
  "format": "scry-trace/1",
  "title": "three-node-with-2cycle",
  "status": "proved",
  "nodes": [
    {"id": "n0", "kind": "Root", "title": "claim_a", "meta": {"truth": "TRUE"}},
    {"id": "n1", "kind": "Auto", "title": "claim_b", "meta": {"truth": "TRUE"}},
    {"id": "n2", "kind": "Qed", "title": "claim_c", "meta": {"truth": "TRUE"}}
  ],
  "links": [
    {"from": "n0", "to": "n1", "style": "opposes"},
    {"from": "n1", "to": "n0", "style": "opposes"}
  ]
}"#;
    let strand3 =
        parse_scry_trace_json("t_3node_2cycle.json", trace_3node_2cycle).expect("parse 3-node");
    let dom3 = digest_trace_json(&strand3, None);
    assert_eq!(dom3["status"], "unresolved");
    assert!(dom3["bays"]
        .as_array()
        .unwrap()
        .iter()
        .all(|b| b["settled"] == false));

    let _ = std::fs::remove_dir_all(&fixture);
}

// ---------------------------------------------------------------------------
// 2. scry-wave3-diogenes-0013: dom fault-lines accepts locked `subject` key
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0013_dom_fault_lines_accepts_locked_subject_key() {
    let fixture = repo_root().join("target/test-fixtures/overnight_r2_diogenes_0013");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();

    // Exact live-pipe leyline-strain/1 payload emitted by `leyline strain --format json`
    // using canonical target key `subject` instead of `symbol`/`file`/`module`.
    let live_strain = r#"{
  "format": "leyline-strain/1",
  "subject": "crate-a/src/lib.rs:a",
  "aspect": "sha256:deadbeef01234567",
  "strain": 0.35,
  "trend": "rising",
  "window": 10,
  "tremor_count": 2,
  "top_kind": "budget_near_miss"
}"#;

    let recs = parse_leyline_strain_json(live_strain).expect("subject key must be accepted");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].module, "crate-a");
    assert_eq!(recs[0].symbol.as_deref(), Some("crate-a/src/lib.rs:a"));
    assert_eq!(recs[0].tremors.len(), 1);
    assert_eq!(recs[0].tremors[0].kind, "budget_near_miss");
    assert_eq!(recs[0].tremors[0].count, 2);

    // Live CLI pipe check: `scry-cli dom fault-lines <file>`
    let strain_file = fixture.join("strain_subject.json");
    std::fs::write(&strain_file, live_strain).unwrap();
    let out = run_scry_cli(&["dom", "fault-lines", strain_file.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "scry-cli dom fault-lines must accept canonical `subject`, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dom: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(dom["rendered_count"], 1);
    assert_eq!(dom["fault_lines"][0]["module"], "crate-a");
    assert_eq!(dom["fault_lines"][0]["symbol"], "crate-a/src/lib.rs:a");

    // Missing all target keys (`subject`, `module`, `file`/`path`, `symbol`) still fails closed.
    let missing_target = r#"{
  "format": "leyline-strain/1",
  "aspect": "sha256:deadbeef01234567",
  "strain": 0.1,
  "trend": "steady"
}"#;
    let err = parse_leyline_strain_json(missing_target).unwrap_err();
    assert!(
        err.contains("subject"),
        "error should mention canonical `subject`: {err}"
    );

    let _ = std::fs::remove_dir_all(&fixture);
}

// ---------------------------------------------------------------------------
// 3. scry-wave3-bb-r2-0001: GLAMOUR maps to False (rank 3, Rubric)
// ---------------------------------------------------------------------------

#[test]
fn bb_r2_0001_leyline_claims_maps_glamour_to_false_rubric() {
    let glamour = LeylineClaimStatus::parse("GLAMOUR").expect("parse GLAMOUR");
    assert_eq!(glamour, LeylineClaimStatus::False);
    assert_eq!(glamour.severity_rank(), 3);
    assert_eq!(glamour.ink(), Ink::Rubric);

    let glamour_mixed = LeylineClaimStatus::parse("Glamour").expect("parse Glamour");
    assert_eq!(glamour_mixed, LeylineClaimStatus::False);

    let unknown = LeylineClaimStatus::parse("UNKNOWN").expect("parse UNKNOWN");
    assert_eq!(unknown, LeylineClaimStatus::Unknown);
    assert_eq!(unknown.severity_rank(), 1);
    assert_eq!(unknown.ink(), Ink::Violet);

    let dirty = LeylineClaimStatus::parse("DIRTY_SUSPENDED").expect("parse DIRTY_SUSPENDED");
    assert!(glamour.severity_rank() > dirty.severity_rank());
    assert!(dirty.severity_rank() > unknown.severity_rank());

    let raw = r#"{"claims":[{"claim_id":"c1","symbol_id":"src/lib.rs:f","status":"GLAMOUR"}]}"#;
    let parsed = ingest_leyline_claims_json(raw).expect("ingest GLAMOUR claim");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].status, LeylineClaimStatus::False);
}

// ---------------------------------------------------------------------------
// 4. scry-wave3-bb-r2-0002: TaintPath::is_effectively_guarded ordering & flag
// ---------------------------------------------------------------------------

fn hop(stage: TaintStageKind, module: &str, symbol: &str) -> TaintHop {
    TaintHop {
        stage,
        module: module.to_string(),
        symbol: symbol.to_string(),
        file: None,
    }
}

#[test]
fn bb_r2_0002_taint_is_effectively_guarded_order_and_explicit_false() {
    // Post-sink Guard (`Source -> Sink -> Guard`) MUST be unguarded even if `guarded: true`.
    let post_sink_true = TaintPath {
        id: "tp-post-sink-true".into(),
        rule: "PII_TO_LOG".into(),
        hops: vec![
            hop(TaintStageKind::Source, "auth", "token"),
            hop(TaintStageKind::Sink, "log", "write"),
            hop(TaintStageKind::Guard, "redact", "mask"),
        ],
        guarded: true,
        severity: "critical".into(),
    };
    assert!(
        !post_sink_true.is_effectively_guarded(),
        "Source -> Sink -> Guard must be unguarded"
    );

    let post_sink_false = TaintPath {
        guarded: false,
        ..post_sink_true.clone()
    };
    assert!(!post_sink_false.is_effectively_guarded());

    // Explicit `guarded: false` MUST NEVER be overridden even when Guard precedes Sink.
    let explicit_false = TaintPath {
        id: "tp-explicit-false".into(),
        rule: "PII_TO_LOG".into(),
        hops: vec![
            hop(TaintStageKind::Source, "auth", "token"),
            hop(TaintStageKind::Guard, "redact", "bypassed_guard"),
            hop(TaintStageKind::Sink, "log", "write"),
        ],
        guarded: false,
        severity: "high".into(),
    };
    assert!(
        !explicit_false.is_effectively_guarded(),
        "explicit guarded=false must never be overridden by a Guard hop"
    );

    // Pre-source Guard (`Guard -> Source -> Sink`) does not guard taint introduced afterwards.
    let pre_source = TaintPath {
        id: "tp-pre-source".into(),
        rule: "PII_TO_LOG".into(),
        hops: vec![
            hop(TaintStageKind::Guard, "redact", "early"),
            hop(TaintStageKind::Source, "auth", "token"),
            hop(TaintStageKind::Sink, "log", "write"),
        ],
        guarded: true,
        severity: "high".into(),
    };
    assert!(!pre_source.is_effectively_guarded());

    // Valid guarded path: `guarded: true` AND `Guard` strictly between `Source` and `Sink`.
    let valid_guarded = TaintPath {
        id: "tp-valid".into(),
        rule: "SAFE_LOG".into(),
        hops: vec![
            hop(TaintStageKind::Source, "auth", "token"),
            hop(TaintStageKind::Transform, "fmt", "format"),
            hop(TaintStageKind::Guard, "redact", "mask"),
            hop(TaintStageKind::Sink, "log", "write"),
        ],
        guarded: true,
        severity: "low".into(),
    };
    assert!(valid_guarded.is_effectively_guarded());

    // Verify `project_taint_ribbons` counts the 3 unguarded paths accurately.
    let empty_atlas = RepoAtlas {
        name: "test".into(),
        path: ".".into(),
        frames: Vec::new(),
        static_deps: Vec::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
        file_symbols: Default::default(),
    };
    let overlay = project_taint_ribbons(
        &empty_atlas,
        &[post_sink_true, explicit_false, pre_source, valid_guarded],
        16,
    );
    assert_eq!(overlay.unguarded_count, 3);
    assert!(!overlay.ribbons[0].guarded);
    assert!(overlay.ribbons[3].guarded);
}

// ---------------------------------------------------------------------------
// 5. scry-wave3-bb-r2-0003: graph_math rejects non-finite edge weights
// ---------------------------------------------------------------------------

#[test]
fn bb_r2_0003_graph_math_rejects_non_finite_edge_weights() {
    let edges = &[
        (0, 1, f32::INFINITY),
        (1, 2, 1.0),
        (2, 3, f32::NAN),
        (0, 3, f32::NEG_INFINITY),
        (0, 2, 2.0),
    ];

    let v2 = fiedler_vector(4, edges, None);
    assert_eq!(v2.len(), 4);
    for (i, &x) in v2.iter().enumerate() {
        assert!(x.is_finite(), "fiedler_vector[{i}] is non-finite: {x}");
        assert!(
            (-1.0001..=1.0001).contains(&x),
            "fiedler_vector[{i}] out of [-1, 1]: {x}"
        );
    }

    let (sv2, sv3) = spectral_v2_v3(4, edges);
    assert_eq!(sv2.len(), 4);
    assert_eq!(sv3.len(), 4);
    for i in 0..4 {
        assert!(sv2[i].is_finite(), "spectral v2[{i}] is non-finite: {}", sv2[i]);
        assert!(sv3[i].is_finite(), "spectral v3[{i}] is non-finite: {}", sv3[i]);
        assert!((-1.0001..=1.0001).contains(&sv2[i]));
        assert!((-1.0001..=1.0001).contains(&sv3[i]));
    }
}

// ---------------------------------------------------------------------------
// 6. scry-wave3-bb-r2-0004: LiveWatcher caps & bounded beta1 persistence
// ---------------------------------------------------------------------------

#[test]
fn bb_r2_0004_live_watcher_enforces_caps_and_bounds_beta1_dos() {
    let mut watcher = LiveWatcher::new("dos-test", WatchConfig::default());

    // Oversized single NDJSON line must be rejected immediately.
    let huge_line = format!("{{\"event\":\"node\",\"title\":\"{}\"}}", "a".repeat(MAX_WATCH_LINE_BYTES + 16));
    assert!(watcher.ingest_line(&huge_line).is_err());

    let start = Instant::now();

    // Flood 300 outposts (> MAX_WATCH_OUTPOSTS)
    for i in 0..300 {
        let line = format!(
            r#"{{"event":"outpost","id":"op_{i}","label":"op_{i}","compartment":"std"}}"#
        );
        watcher.ingest_line(&line).expect("ingest outpost");
    }

    // Flood 5,000 identical-token node events (worst-case O(N^2) Jaccard / O(N^3) clique DoS)
    for i in 0..5_000 {
        let line = format!(
            r#"{{"event":"node","id":"n_{i}","kind":"Auto","title":"same_alpha_beta_gamma","tactic":"simp","goal_state":"goal_alpha_beta_gamma"}}"#
        );
        watcher.ingest_line(&line).expect("ingest node");
    }

    // Flood 3,000 link events (> MAX_WATCH_LINKS)
    for i in 0..3_000 {
        let from = i % MAX_WATCH_NODES;
        let to = (i + 1) % MAX_WATCH_NODES;
        let line = format!(r#"{{"event":"link","from":"n_{from}","to":"n_{to}","style":"supports"}}"#);
        watcher.ingest_line(&line).expect("ingest link");
    }

    let elapsed = start.elapsed();

    assert!(watcher.is_capped(), "watcher must report capped=true on oversized stream");
    assert_eq!(watcher.strand().outposts.len(), MAX_WATCH_OUTPOSTS);
    assert_eq!(watcher.strand().nodes.len(), MAX_WATCH_NODES);
    assert_eq!(watcher.strand().links.len(), MAX_WATCH_LINKS);
    assert!(
        elapsed.as_secs_f64() < 5.0,
        "5,000+ NDJSON events took too long ({:.2}s), persistence DoS not bounded",
        elapsed.as_secs_f64()
    );
}

// ---------------------------------------------------------------------------
// 7. scry-wave3-diogenes-0015: dom trace rejects 1-cycle self-oppose n0 -> n0
// ---------------------------------------------------------------------------

#[test]
fn diogenes_0015_dom_trace_rejects_1_cycle_self_oppose() {
    let fixture = repo_root().join("target/test-fixtures/overnight_r2_diogenes_0015");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();

    for (label, link_key) in [("kind", "kind"), ("style", "style")] {
        let trace_1cycle = format!(
            r#"{{
  "format": "scry-trace/1",
  "title": "self-oppose-1cycle-{label}",
  "status": "proved",
  "nodes": [
    {{"id": "n0", "kind": "Root", "title": "liar_claim", "meta": {{"truth": "TRUE"}}}}
  ],
  "links": [
    {{"from": "n0", "to": "n0", "{link_key}": "opposes"}}
  ]
}}"#
        );

        let strand = parse_scry_trace_json("1cycle_self.json", &trace_1cycle)
            .expect("parse 1-cycle self-oppose");
        assert_ne!(strand.status, "proved", "1-cycle ({label}) must not stay proved");
        let dom = digest_trace_json(&strand, None);
        assert_eq!(dom["status"], "unresolved", "1-cycle ({label}) status: {dom}");
        assert_eq!(dom["bays"][0]["settled"], false, "1-cycle ({label}) settled: {dom}");
        let loops = dom["beta1_loops"].as_array().expect("beta1_loops array");
        assert!(
            !loops.is_empty() && loops.iter().any(|l| l["essential"] == true),
            "1-cycle ({label}) must emit >= 1 essential beta1 loop: {dom}"
        );

        // Live CLI check (`scry-cli dom trace`)
        let f_1cycle = fixture.join(format!("1cycle_self_{label}.json"));
        std::fs::write(&f_1cycle, &trace_1cycle).unwrap();
        let out = run_scry_cli(&["dom", "trace", f_1cycle.to_str().unwrap()]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let cli_dom: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(cli_dom["status"], "unresolved");
        assert_eq!(cli_dom["bays"][0]["settled"], false);
        assert!(
            cli_dom["beta1_loops"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l["essential"] == true),
            "CLI 1-cycle ({label}) must emit >= 1 essential beta1 loop: {cli_dom}"
        );
    }

    // Also verify 2-node graph with a 1-cycle self-oppose on n0
    let trace_2node_self = r#"{
  "format": "scry-trace/1",
  "title": "two-node-self-oppose",
  "status": "proved",
  "nodes": [
    {"id": "n0", "kind": "Root", "title": "liar_claim", "meta": {"truth": "TRUE"}},
    {"id": "n1", "kind": "Qed", "title": "downstream", "meta": {"truth": "TRUE"}}
  ],
  "links": [
    {"from": "n0", "to": "n0", "kind": "opposes"},
    {"from": "n0", "to": "n1", "kind": "supports"}
  ]
}"#;
    let strand2 = parse_scry_trace_json("2node_self.json", trace_2node_self).unwrap();
    let dom2 = digest_trace_json(&strand2, None);
    assert_eq!(dom2["status"], "unresolved");
    assert_eq!(dom2["bays"][0]["settled"], false);
    assert!(
        dom2["beta1_loops"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["essential"] == true),
        "2-node graph with self-oppose must emit >= 1 essential beta1 loop: {dom2}"
    );

    let _ = std::fs::remove_dir_all(&fixture);
}
