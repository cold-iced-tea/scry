//! Overnight Campaign Round 11: Deep Property/Boundary Self-Fuzz & Hardening
//!
//! Covers:
//! - Permanent regression tests for `scry-wave3-r11-fuzz-0001` .. `scry-wave3-r11-fuzz-0005`
//! - Deep property & boundary hardening across `graph_math.rs`, `boundary.rs`, `persistence.rs`,
//!   `voronoi.rs`, `telemetry.rs`, `flight_recorder.rs`, `scene.rs`, `actuarial.rs`,
//!   `fault_lines.rs`, `lapse.rs`, `petition.rs`, `cloister.rs`, `divination.rs`,
//!   `poison_pill.rs`, `lean.rs`, `siege.rs`, and `repo.rs`.

use scry_core::{
    fiedler_vector, fixed_length_particle, parse_leyline_strain_json, parse_petition_brief_json,
    parse_wards_toml, spectral_v2_v3, validate_tally_value, FlightRecorderReport,
    RevisitOrbitalRing,
};
use serde_json::json;

// ============================================================================
// 1. scry-wave3-r11-fuzz-0001: graph_math extreme-weight NaN & particle guards
// ============================================================================

#[test]
fn r11_fuzz_0001_graph_math_extreme_weights_and_particle_non_finite_guards() {
    // Extreme finite weights (f32::MAX / 1e38) must NOT overflow deg/phi0 to Inf -> NaN.
    let huge_edges = vec![
        (0, 1, f32::MAX),
        (1, 2, f32::MAX),
        (2, 3, f32::MAX),
        (0, 2, 1e38_f32),
        (1, 3, 1e38_f32),
    ];
    let v2 = fiedler_vector(4, &huge_edges, None);
    assert_eq!(v2.len(), 4);
    for (i, &val) in v2.iter().enumerate() {
        assert!(
            val.is_finite() && (-1.0..=1.0).contains(&val),
            "fiedler_vector[{i}] must be finite in [-1, 1], got {val}"
        );
    }

    let (sv2, sv3) = spectral_v2_v3(4, &huge_edges);
    assert_eq!(sv2.len(), 4);
    assert_eq!(sv3.len(), 4);
    for (i, (&x, &z)) in sv2.iter().zip(&sv3).enumerate() {
        assert!(
            x.is_finite() && (-1.0..=1.0).contains(&x),
            "spectral_v2_v3 v2[{i}] must be finite in [-1, 1], got {x}"
        );
        assert!(
            z.is_finite() && (-1.0..=1.0).contains(&z),
            "spectral_v2_v3 v3[{i}] must be finite in [-1, 1], got {z}"
        );
    }

    // Subnormal / tiny positive weights must also remain finite and deterministic.
    let tiny_edges = vec![(0, 1, f32::MIN_POSITIVE), (1, 2, f32::MIN_POSITIVE), (2, 3, 1e-40_f32)];
    let (tv2, tv3) = spectral_v2_v3(4, &tiny_edges);
    assert!(tv2.iter().all(|v| v.is_finite() && (-1.0..=1.0).contains(v)));
    assert!(tv3.iter().all(|v| v.is_finite() && (-1.0..=1.0).contains(v)));

    // fixed_length_particle must fail closed (None) on non-finite phase, non-finite/<=0 seg_len_px,
    // or non-finite polyline vertices.
    let line = [[0.0_f32, 0.0], [100.0, 0.0]];
    assert!(fixed_length_particle(&line, f32::NAN, 10.0).is_none());
    assert!(fixed_length_particle(&line, f32::INFINITY, 10.0).is_none());
    assert!(fixed_length_particle(&line, f32::NEG_INFINITY, 10.0).is_none());
    assert!(fixed_length_particle(&line, 0.5, f32::NAN).is_none());
    assert!(fixed_length_particle(&line, 0.5, f32::INFINITY).is_none());
    assert!(fixed_length_particle(&line, 0.5, f32::NEG_INFINITY).is_none());
    assert!(fixed_length_particle(&line, 0.5, 0.0).is_none());
    assert!(fixed_length_particle(&line, 0.5, -10.0).is_none());
    assert!(fixed_length_particle(&[[0.0, 0.0], [f32::NAN, 0.0], [100.0, 0.0]], 0.5, 10.0).is_none());
    assert!(fixed_length_particle(&[[0.0, 0.0], [f32::INFINITY, 0.0]], 0.5, 10.0).is_none());
}

// ============================================================================
// 2. scry-wave3-r11-fuzz-0002: cloister.rs TOML nested-array DoS & control chars
// ============================================================================

#[test]
fn r11_fuzz_0002_wards_toml_rejects_deep_nested_arrays_and_control_chars() {
    // Deeply nested arrays must be rejected cleanly (no unbounded recursion / stack overflow).
    let depth = 64;
    let nested = format!("x = {}{}\n", "[".repeat(depth), "]".repeat(depth));
    let err = parse_wards_toml(&nested).expect_err("deeply nested TOML array must be rejected");
    assert!(
        err.to_ascii_lowercase().contains("nest") || err.to_ascii_lowercase().contains("depth"),
        "expected nesting/depth error, got: {err}"
    );

    // C0/C1 control characters (ANSI ESC, NUL, CR/LF, C1 CSI) must be rejected in string values.
    let esc_toml = "[[cloister]]\nname = \"kernel\u{001b}[31m\"\ntier = \"millenarian\"\npaths = [\"crates/core/**\"]\n";
    assert!(
        parse_wards_toml(esc_toml).is_err(),
        "ANSI ESC control char in cloister name must be rejected"
    );

    let nul_toml = "[[cloister]]\nname = \"kernel\"\ntier = \"millenarian\"\npaths = [\"crates/core\0/**\"]\n";
    assert!(
        parse_wards_toml(nul_toml).is_err(),
        "NUL control char in cloister path must be rejected"
    );

    let newline_escape_toml = "[[vow]]\nid = \"vow\\nspoof\"\nsource = \"a\"\ntarget = \"b\"\n";
    assert!(
        parse_wards_toml(newline_escape_toml).is_err(),
        "escaped newline control char in vow id must be rejected"
    );

    let csi_toml = "[[vow]]\nid = \"vow-csi\"\nsource = \"a\u{009b}31m\"\ntarget = \"b\"\n";
    assert!(
        parse_wards_toml(csi_toml).is_err(),
        "C1 CSI control char in vow source must be rejected"
    );
}

// ============================================================================
// 3. scry-wave3-r11-fuzz-0003: fault_lines.rs top_kind & tremor summary validation
// ============================================================================

#[test]
fn r11_fuzz_0003_fault_lines_rejects_control_and_bidi_in_top_kind_and_summary() {
    let bad_top_kind = json!({
        "format": "leyline-strain/1",
        "records": [{
            "aspect_digest": "sha256:0123456789abcdef0123456789abcdef",
            "module": "crates/core",
            "strain": 0.42,
            "trend": "rising",
            "top_kind": "near_miss\u{001b}[31m",
            "tremor_count": 2
        }]
    })
    .to_string();
    assert!(
        parse_leyline_strain_json(&bad_top_kind).is_err(),
        "ANSI ESC in top_kind must be rejected"
    );

    let bad_top_kind_bidi = json!({
        "format": "leyline-strain/1",
        "records": [{
            "aspect_digest": "sha256:0123456789abcdef0123456789abcdef",
            "module": "crates/core",
            "strain": 0.42,
            "trend": "rising",
            "top_kind": "near\u{202E}miss",
            "tremor_count": 1
        }]
    })
    .to_string();
    assert!(
        parse_leyline_strain_json(&bad_top_kind_bidi).is_err(),
        "BiDi override in top_kind must be rejected"
    );

    let bad_summary = json!({
        "format": "leyline-strain/1",
        "records": [{
            "aspect_digest": "sha256:0123456789abcdef0123456789abcdef",
            "module": "crates/core",
            "strain": 0.42,
            "trend": "rising",
            "tremors": [{
                "kind": "near_miss",
                "count": 1,
                "summary": "envelope\u{001b}[2Jspoof"
            }]
        }]
    })
    .to_string();
    assert!(
        parse_leyline_strain_json(&bad_summary).is_err(),
        "ANSI ESC in tremors[0].summary must be rejected"
    );
}

// ============================================================================
// 4. scry-wave3-r11-fuzz-0004: petition.rs tally metadata & leyline_claims control/BiDi
// ============================================================================

#[test]
fn r11_fuzz_0004_petition_rejects_control_and_bidi_in_tallies_and_leyline_claims() {
    // 1) validate_tally_value must reject control/BiDi in tally_id, subject, tool, run_id.
    for (field, bad_val) in [
        ("tally_id", "t1\u{001b}[31m"),
        ("subject", "crates/core\u{202E}spoof"),
        ("tool", "scry pierce\u{0000}"),
        ("run_id", "run-1\nfake"),
    ] {
        let mut obj = json!({
            "tally_id": "t-ok",
            "kind": "tool_receipt",
            "subject": "crates/core",
            "digest": "sha256:0123456789abcdef0123456789abcdef",
            "tool": "scry pierce",
            "run_id": "run-ok"
        });
        obj[field] = json!(bad_val);
        assert!(
            validate_tally_value(&obj).is_err(),
            "validate_tally_value must reject control/BiDi in `{field}`"
        );
    }

    // 2) parse_petition_brief_json must reject control/BiDi in layer0.leyline_claims fields.
    for (field, bad_val) in [
        ("claim_id", "c1\u{001b}[31m"),
        ("symbol_id", "sym\u{202E}bad"),
        ("status", "verified\r\nFAKE"),
    ] {
        let mut claim = json!({
            "claim_id": "c-ok",
            "symbol_id": "crates/core::fn",
            "status": "verified"
        });
        claim[field] = json!(bad_val);
        let brief = json!({
            "schema_version": "petition-brief/1",
            "advisory_only": true,
            "scrubbed": true,
            "advisory_status": "unavailable",
            "layer0": {
                "petition_id": "pet-1",
                "ritual": "check",
                "reagent": "git",
                "action": "read",
                "target_binding": "crates/core",
                "leyline_claims": [claim],
                "payload_preview": "ok",
                "redaction_count": 0
            }
        })
        .to_string();
        assert!(
            parse_petition_brief_json(&brief).is_err(),
            "parse_petition_brief_json must reject control/BiDi in layer0.leyline_claims[0].{field}"
        );
    }
}

// ============================================================================
// 5. scry-wave3-r11-fuzz-0005: flight_recorder.rs non-finite/negative radius JSON
// ============================================================================

#[test]
fn r11_fuzz_0005_flight_recorder_to_json_sanitizes_non_finite_and_negative_radius() {
    let report = FlightRecorderReport {
        rings: vec![
            RevisitOrbitalRing {
                symbol_id: "sym_nan".to_string(),
                revisit_count: 3,
                max_streak: 2,
                first_step: 1,
                last_step: 4,
                radius: f32::NAN,
                loop_alert: true,
            },
            RevisitOrbitalRing {
                symbol_id: "sym_inf".to_string(),
                revisit_count: 3,
                max_streak: 2,
                first_step: 1,
                last_step: 4,
                radius: f32::INFINITY,
                loop_alert: true,
            },
            RevisitOrbitalRing {
                symbol_id: "sym_neg".to_string(),
                revisit_count: 2,
                max_streak: 1,
                first_step: 1,
                last_step: 3,
                radius: -42.5,
                loop_alert: false,
            },
        ],
        total_events: 8,
        total_revisits: 5,
        capped: false,
        cap_limit: 32,
    };

    let j = report.to_json();
    let rings = j["rings"].as_array().expect("rings array");
    assert_eq!(rings.len(), 3);
    for (i, ring) in rings.iter().enumerate() {
        let r = ring["radius"]
            .as_f64()
            .unwrap_or_else(|| panic!("rings[{i}].radius must be finite JSON number, got {}", ring["radius"]));
        assert!(
            r.is_finite() && r >= 0.0,
            "rings[{i}].radius must be finite and >= 0.0, got {r}"
        );
    }
}

// ============================================================================
// 6. Deep property & boundary hardening across scry-core modules
// ============================================================================

#[test]
fn r11_boundary_telemetry_monotonicity_determinism_and_extreme_counts() {
    use scry_core::{
        build_horizon_telemetry_strip, compute_sbfl_scores, ochiai_score, tarantula_score,
        NodeSpectrum, SbflMetric,
    };
    use std::collections::HashMap;

    // Monotonicity: higher ef (with fixed ep, nf, np) never decreases Ochiai or Tarantula.
    let mut prev_o = 0.0_f64;
    let mut prev_t = 0.0_f64;
    for ef in 0..=20u32 {
        let o = ochiai_score(ef, 5, 20 - ef);
        let t = tarantula_score(ef, 5, 20 - ef, 15);
        assert!(o.is_finite() && (0.0..=1.0).contains(&o));
        assert!(t.is_finite() && (0.0..=1.0).contains(&t));
        assert!(o + 1e-12 >= prev_o, "ochiai must be monotone in ef");
        assert!(t + 1e-12 >= prev_t, "tarantula must be monotone in ef");
        prev_o = o;
        prev_t = t;
    }

    // Zero-count and u32::MAX boundaries never panic or produce NaN.
    assert_eq!(ochiai_score(0, 0, 0), 0.0);
    assert_eq!(tarantula_score(0, 0, 0, 0), 0.0);
    assert!(ochiai_score(u32::MAX, u32::MAX, 0).is_finite());
    assert!(tarantula_score(u32::MAX, 0, u32::MAX, u32::MAX).is_finite());

    // Deterministic tie-breaking by node_id when suspiciousness scores are identical.
    let spectra = vec![
        NodeSpectrum { node_id: "z_mod".into(), ef: 3, ep: 1, nf: 1, np: 3 },
        NodeSpectrum { node_id: "a_mod".into(), ef: 3, ep: 1, nf: 1, np: 3 },
        NodeSpectrum { node_id: "m_mod".into(), ef: 3, ep: 1, nf: 1, np: 3 },
    ];
    let ranked = compute_sbfl_scores(&spectra, SbflMetric::Ochiai);
    let ids: Vec<&str> = ranked.iter().map(|s| s.node_id.as_str()).collect();
    assert_eq!(ids, vec!["a_mod", "m_mod", "z_mod"]);

    // Horizon strip caps at 128 and sanitizes NaN/Inf/negative latencies.
    let mut lats = HashMap::new();
    lats.insert("a_mod".to_string(), f64::NAN);
    lats.insert("m_mod".to_string(), f64::INFINITY);
    lats.insert("z_mod".to_string(), -5.0);
    let strip = build_horizon_telemetry_strip(&ranked, &lats, 9999);
    assert_eq!(strip.cells.len(), 3);
    assert!(strip.cells.iter().all(|c| c.latency_ms == 0.0));
    let j = strip.to_json();
    assert!(j["max_suspiciousness"].as_f64().is_some_and(f64::is_finite));
}

#[test]
fn r11_boundary_flight_recorder_and_scene_diff_determinism() {
    use scry_core::{
        compare_rcore_traces, compute_revisit_orbital_rings, diff_proofs, hit_scene,
        layout_proof, Camera, FoldMode, Frame, Node, NodeKind, ProofStrand, QueryFrontierEvent,
        SpineClay, MAX_ORBITAL_RINGS,
    };

    // Empty events and cap=0 produce empty rings cleanly.
    let empty_rep = compute_revisit_orbital_rings(&[], 0);
    assert!(empty_rep.rings.is_empty());
    assert!(!empty_rep.capped);

    // Unsorted / extreme step numbers (usize::MAX) sort deterministically without overflow.
    let evs = vec![
        QueryFrontierEvent { step: usize::MAX, symbol_id: "x".into(), action: "q".into(), status: "ok".into() },
        QueryFrontierEvent { step: 0, symbol_id: "x".into(), action: "q".into(), status: "ok".into() },
    ];
    let rep = compute_revisit_orbital_rings(&evs, MAX_ORBITAL_RINGS + 50);
    assert_eq!(rep.cap_limit, MAX_ORBITAL_RINGS);
    assert_eq!(rep.rings.len(), 1);
    assert_eq!(rep.rings[0].first_step, 0);
    assert_eq!(rep.rings[0].last_step, usize::MAX);

    // Scene diff_proofs & compare_rcore_traces on empty and diverging traces.
    let mk_node = |id: usize, title: &str, open_hole: bool| Node {
        id,
        step_num: id as u64 + 1,
        kind: if open_hole { NodeKind::Hole } else { NodeKind::Auto },
        title: title.into(),
        tactic: "simp".into(),
        goal_state: String::new(),
        detail: "det".into(),
        weight: 1,
        dead_end: false,
        open_hole,
        bundle_count: None,
        side_of: None,
    };
    let empty_strand = ProofStrand {
        source_label: "empty".into(),
        theorem: "T".into(),
        statement: String::new(),
        nodes: Vec::new(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        status: "ok".into(),
        notice: None,
        demo: false,
    };
    let d_empty = diff_proofs(&empty_strand, &empty_strand);
    assert!(d_empty.first_divergence.is_none());
    let cmp_empty = compare_rcore_traces(&empty_strand, &empty_strand);
    assert_eq!(cmp_empty.shared_prefix_len, 0);

    let s1 = ProofStrand {
        nodes: vec![mk_node(0, "step0", false), mk_node(1, "step1", false)],
        ..empty_strand.clone()
    };
    let s2 = ProofStrand {
        nodes: vec![mk_node(0, "step0", false), mk_node(1, "step1", true)],
        ..empty_strand.clone()
    };
    let cmp = compare_rcore_traces(&s1, &s2);
    assert_eq!(cmp.first_divergence, Some(1));
    assert_eq!(cmp.open_holds_delta, 1);

    // SpineClay ignores non-finite tug deltas and non-finite dt.
    let mut clay = SpineClay::default();
    clay.sculpt_tug(&s1, 0, [f32::NAN, 1.0, 0.0]);
    assert!(clay.is_empty());
    assert!(!clay.step_jelly(f32::NAN));

    // layout_proof & hit_scene on empty strand never panic, even with NaN pointer coords.
    let frame = Frame {
        w: 800.0,
        h: 600.0,
        t: 0.0,
        reduced_motion: true,
        fold: FoldMode::Extended,
        time_cursor: None,
        focus_domain: None,
        scan: None,
    };
    let scene = layout_proof(&empty_strand, &Camera::default(), &frame);
    assert!(hit_scene(&scene, f32::NAN, f32::INFINITY).is_none());
}

#[test]
fn r11_boundary_math_persistence_voronoi_boundary_and_siege() {
    use scry_core::{
        compute_beta1_persistence, condensation_dag_depths, generate_siege_active,
        generate_siege_baseline, hilbert_uv, layout_rail_temporally_stable, polygon_area_centroid,
        seed_sites_hilbert, solve_voronoi_level, BoundaryState, PowerSite, RailLabel, SiegeConfig,
    };

    // condensation_dag_depths: empty, singleton, cycle, out-of-bounds edges.
    assert!(condensation_dag_depths(0, &[]).is_empty());
    assert_eq!(condensation_dag_depths(1, &[(0, 0), (5, 9)]), vec![0.0]);
    let cyc = condensation_dag_depths(3, &[(0, 1), (1, 2), (2, 0)]);
    assert_eq!(cyc, vec![0.0, 0.0, 0.0]);

    // boundary.rs: NaN/Inf anchors and prev_y clamp cleanly to finite rail slots.
    let mut bstate = BoundaryState::default();
    let _ = bstate.assign_side(1, f32::NAN, 800.0);
    let mut labels = vec![
        RailLabel {
            id: 1,
            text: "a".into(),
            accent_hex: 0,
            fg_hex: 0,
            plate_hex: 0,
            anchor_px: [f32::NAN, f32::INFINITY],
            y_center: 0.0,
            prev_y: f32::NEG_INFINITY,
            prev_rank: 0,
            worth: 1.0,
        },
        RailLabel {
            id: 2,
            text: "b".into(),
            accent_hex: 0,
            fg_hex: 0,
            plate_hex: 0,
            anchor_px: [100.0, 120.0],
            y_center: 0.0,
            prev_y: 120.0,
            prev_rank: 1,
            worth: 1.0,
        },
    ];
    layout_rail_temporally_stable(&mut labels, 300.0, 0.0, 600.0, 20.0);
    assert!(labels.iter().all(|l| l.y_center.is_finite()));

    // voronoi.rs: non-finite u, degenerate parent poly, and extreme site weights.
    let huv = hilbert_uv(f64::NAN);
    assert!(huv[0].is_finite() && huv[1].is_finite());
    assert_eq!(polygon_area_centroid(&[]).0, 0.0);
    let unit_sq = [[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]];
    let mut sites = seed_sites_hilbert(
        &["a".into(), "b".into()],
        &[f64::NAN, f64::INFINITY],
        &unit_sq,
    );
    assert_eq!(sites.len(), 2);
    sites[0].weight = f64::INFINITY;
    sites[1].target_area = 1e308;
    let cells = solve_voronoi_level(&unit_sq, &mut sites);
    assert_eq!(cells.len(), 2);
    assert!(cells.iter().all(|c| c.area.is_finite() && c.centroid[0].is_finite()));
    let degenerate_cells = solve_voronoi_level(
        &[[0.0, 0.0], [1.0, 0.0], [2.0, 0.0]],
        &mut [PowerSite { uid: 1, pos: [0.0, 0.0], weight: 1.0, target_area: 1.0 }],
    );
    assert!(degenerate_cells.is_empty());

    // siege.rs + persistence.rs: zero-value SiegeConfig never panics and yields deterministic β₁ loops.
    let zero_cfg = SiegeConfig {
        intake_batch: 0,
        mender_helix_turns: 0,
        tribunal_seats: 0,
        ensemble_runs: 0,
        seed: 0,
    };
    let active = generate_siege_active(&zero_cfg);
    let base = generate_siege_baseline(&zero_cfg);
    let loops_a = compute_beta1_persistence(&active);
    let loops_b = compute_beta1_persistence(&active);
    assert_eq!(loops_a.len(), loops_b.len());
    assert!(!loops_a.is_empty());
    assert!(!base.nodes.is_empty());
}

#[test]
fn r11_boundary_cloister_petition_repo_actuarial_lapse_and_divination() {
    use scry_core::{
        fathom_dependency_graph, normalize_repo_rel_path, parse_actuarial_json,
        parse_git_name_status_headless, parse_git_numstat, parse_summonr_lapse_json,
        path_matches_cloister_pattern, FathomConfig, IndexedDependencyGraph,
    };

    // cloister.rs: traversal escapes collapse to empty and never match; deep nesting rejected even at 4096.
    assert_eq!(normalize_repo_rel_path("../../etc/passwd"), "");
    assert!(!path_matches_cloister_pattern("../../etc/passwd", "**"));
    let huge_nested = format!("x = {}{}\n", "[".repeat(4096), "]".repeat(4096));
    assert!(parse_wards_toml(&huge_nested).is_err());

    // repo.rs: malformed/empty git numstat and name-status lines never panic.
    let parsed_numstat = parse_git_numstat(
        "repo",
        "/tmp/nonexistent",
        "COMMIT|abc123|1700000000|init\nnot_a_num\tnot_a_num\tsrc/lib.rs\n-\t-\tbin.dat\n",
    );
    assert!(parsed_numstat.frames.len() <= 1);
    let parsed_ns = parse_git_name_status_headless(
        "repo",
        "/tmp/nonexistent",
        "COMMIT|abc123|1700000000|init\nR100\told.rs\tnew.rs\nM\tsrc/a.rs\n",
        false,
    );
    assert!(parsed_ns.frames.len() <= 1);

    // actuarial.rs & lapse.rs: reject malformed JSON and non-object roots cleanly.
    assert!(parse_actuarial_json("[]").is_err());
    assert!(parse_actuarial_json("{\"ok\":false,\"data\":{}}").is_err());
    assert!(parse_summonr_lapse_json("42").is_err());
    assert!(parse_summonr_lapse_json("{\"format\":\"summonr-lapse/1\",\"sim\":false}").is_err());

    // divination.rs: fathom on empty graph & cap=0 fails closed as Unfathomed (never Clear).
    let empty_g = IndexedDependencyGraph::from_edges(Vec::new(), &[], &[]);
    let fath = fathom_dependency_graph(&empty_g, "missing", &FathomConfig::default());
    assert_eq!(fath.verdict.as_str(), "unfathomed");
}

