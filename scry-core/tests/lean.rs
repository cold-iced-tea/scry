use scry_core::{
    demo_euclid_ai_search, demo_euclid_human_proof, diff_proofs, hit_scene, layout_proof,
    layout_proof_compare, parse_lean_search_json, parse_lean_source, Camera, FoldMode, Frame,
    NodeKind, Target,
};

#[test]
fn parses_lean_source_bundles_auto_tactics_and_extracts_mathlib_outposts() {
    let src = r#"
theorem demo_thm (n : ℕ) : n + 0 = n := by
  have h1 := Nat.factorial_pos n
  simp
  ring
  omega
  exact Nat.dvd_factorial h1
"#;
    let proof = parse_lean_source("demo.lean", src);
    assert_eq!(proof.theorem, "demo_thm");
    assert_eq!(proof.status, "proved");
    assert!(proof.nodes.iter().any(|n| n.kind == NodeKind::Leap));
    let bundle = proof
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::Bundle)
        .expect("mechanical tactics bundled");
    assert_eq!(bundle.bundle_count, Some(3));
    assert!(proof
        .outposts
        .iter()
        .any(|o| o.name == "Nat.factorial_pos"));
    assert!(proof
        .outposts
        .iter()
        .any(|o| o.name == "Nat.dvd_factorial"));
}

#[test]
fn parses_lean_search_json_with_dead_ends() {
    let raw = r#"{
      "theorem": "sqrt2_irrational",
      "statement": "Irrational (Real.sqrt 2)",
      "steps": [
        { "tactic": "omega", "goal": "failed", "failed": true },
        { "tactic": "have h := Nat.Prime.irreducible", "goal": "ok", "failed": false }
      ]
    }"#;
    let proof = parse_lean_search_json("search.json", raw).unwrap();
    assert_eq!(proof.theorem, "sqrt2_irrational");
    assert!(proof.nodes.iter().any(|n| n.dead_end));
    assert_eq!(proof.outposts.len(), 1);
}

#[test]
fn four_d_time_cursor_grows_scene_and_compare_marks_divergence() {
    let ai = demo_euclid_ai_search();
    let human = demo_euclid_human_proof();
    let cam = Camera::default();

    let early = layout_proof(
        &ai,
        &cam,
        &Frame {
            w: 1200.0,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            fold: FoldMode::Auto,
            time_cursor: Some(3),
            focus_domain: None,
            scan: None,
        },
    );
    let full = layout_proof(
        &ai,
        &cam,
        &Frame {
            w: 1200.0,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            fold: FoldMode::Auto,
            time_cursor: None,
            focus_domain: None,
            scan: None,
        },
    );
    assert!(early.items.len() < full.items.len());

    let root = full
        .items
        .iter()
        .find(|it| it.target == Some(Target::Node(0)))
        .expect("root node");
    assert_eq!(hit_scene(&full, root.centre[0], root.centre[1]), Some(Target::Node(0)));

    let diff = diff_proofs(&ai, &human);
    assert!(diff.dead_end_delta > 0);
    assert!(diff.first_divergence.is_some());
    let cmp = layout_proof_compare(
        &ai,
        &human,
        &diff,
        &cam,
        &Frame {
            w: 1200.0,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            fold: FoldMode::Auto,
            time_cursor: None,
            focus_domain: None,
            scan: None,
        },
    );
    assert!(cmp.items.iter().any(|it| it.depth == -1000.0));
}

#[test]
fn parses_scry_trace_v1_with_quarantine_hole_and_opposing_links() {
    use scry_core::{parse_lean_search_json, LinkStyle, NodeKind};
    let json = r#"{
      "format": "scry-trace/1",
      "title": "foras-tribunal · patch 6ac56b07",
      "outposts": [
        { "id": "op_file_reagent", "label": "crates/summonr-reagents/src/file_reagent.rs" },
        { "id": "op_budget_rs",    "label": "crates/summonr-core/src/mana.rs" },
        { "id": "op_mail_002",     "label": "inbox/002-support.txt (tainted)" }
      ],
      "nodes": [
        { "id": "n_each_split",     "kind": "Split",   "title": "each · triage" },
        { "id": "n_quarantine_002", "kind": "Leap",    "side_of": "n_each_split", "dead_end": true, "title": "abstain_if", "tethers": ["op_mail_002"] },
        { "id": "n_tribunal_split", "kind": "Split",   "title": "tribunal" },
        { "id": "n_arg_sec",        "kind": "Subgoal", "side_of": "n_tribunal_split", "dead_end": false, "title": "a_sec", "tethers": ["op_file_reagent"] },
        { "id": "n_arg_perf",       "kind": "Subgoal", "side_of": "n_tribunal_split", "dead_end": false, "title": "a_perf", "tethers": ["op_budget_rs"] },
        { "id": "n_cycle_hole",     "kind": "Hole",    "side_of": "n_tribunal_split", "dead_end": false, "title": "Hold · unresolved conflict", "tethers": ["op_file_reagent", "op_budget_rs"], "meta": { "truth": "unknown", "reason": "attack_cycle" } }
      ],
      "links": [
        { "from": "n_arg_sec",  "to": "n_arg_perf", "style": "opposes" },
        { "from": "n_arg_perf", "to": "n_arg_sec",  "style": "opposes" }
      ]
    }"#;

    let strand = parse_lean_search_json("tribunal.json", json).expect("parse scry-trace/1");
    assert_eq!(strand.status, "held");
    assert_eq!(strand.outposts.len(), 3);
    assert_eq!(strand.nodes.len(), 6);
    assert_eq!(strand.tethers.len(), 5);
    assert_eq!(strand.links.len(), 2);
    assert!(strand.links.iter().all(|l| l.style == LinkStyle::Opposes));
    assert_eq!(strand.nodes[5].kind, NodeKind::Hole);
    assert!(strand.nodes[5].open_hole);

    let scene = layout_proof(
        &strand,
        &Camera::default(),
        &Frame {
            w: 1200.0,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            fold: FoldMode::Auto,
            time_cursor: None,
            focus_domain: None,
            scan: None,
        },
    );
    assert!(!scene.items.is_empty());
}

#[test]
fn counterfactual_poison_pill_collapses_reinstated_thesis_and_resurrects_objection() {
    use scry_core::{parse_lean_search_json, CounterfactualEffect, CounterfactualState, Target};
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("examples/constellation-paradox.scry-trace.json");
    let raw = std::fs::read_to_string(&path).expect("read constellation-paradox example");
    let strand = parse_lean_search_json("paradox", &raw).expect("parse paradox");

    let hsm_outpost = strand
        .outposts
        .iter()
        .find(|o| o.name.contains("hsm/audit.log"))
        .unwrap()
        .id;
    let metrics_outpost = strand
        .outposts
        .iter()
        .find(|o| o.name.contains("p99.prom"))
        .unwrap()
        .id;
    let false_pos_id = strand
        .nodes
        .iter()
        .find(|n| n.title.starts_with("a_false_pos"))
        .unwrap()
        .id;
    let rotate_id = strand
        .nodes
        .iter()
        .find(|n| n.title.starts_with("a_rotate"))
        .unwrap()
        .id;

    // 1. Poisoning `hsm/audit.log` knocks out `d_hsm_mismatch`, RESURRECTS `a_false_pos`,
    //    and collapses the reinstated thesis `a_rotate`!
    let mut cf = CounterfactualState::default();
    cf.toggle_target(Target::Outpost(hsm_outpost));
    let rep = cf.evaluate(&strand);
    assert_eq!(
        rep.node_effects.get(&false_pos_id),
        Some(&CounterfactualEffect::Resurrected),
        "a_false_pos must resurrect when HSM defeater is poisoned"
    );
    assert!(matches!(
        rep.node_effects.get(&rotate_id),
        Some(CounterfactualEffect::Poisoned | CounterfactualEffect::Collapsed)
    ));
    assert!(!rep.bridge_links.is_empty());

    // 2. Poisoning `metrics/p99.prom` leaves `a_rotate` completely intact!
    let mut cf_safe = CounterfactualState::default();
    cf_safe.toggle_target(Target::Outpost(metrics_outpost));
    let rep_safe = cf_safe.evaluate(&strand);
    assert!(!rep_safe.node_effects.contains_key(&rotate_id));
    assert_eq!(rep_safe.resurrected_count, 0);
}

#[test]
fn beta1_persistence_and_ashby_phase_field_work_on_paradox_and_ensemble() {
    use scry_core::{
        compute_beta1_persistence, compute_phase_field, demo_constellation_ensemble,
        parse_lean_search_json,
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("examples/constellation-paradox.scry-trace.json");
    let raw = std::fs::read_to_string(&path).expect("read constellation-paradox example");
    let strand = parse_lean_search_json("paradox", &raw).expect("parse paradox");

    let loops = compute_beta1_persistence(&strand);
    let essential_loops: Vec<_> = loops.iter().filter(|l| l.essential).collect();
    assert_eq!(
        essential_loops.len(),
        1,
        "must report the single true directed Condorcet 3-cycle (no DAG diamond duplicates), got {essential_loops:?}"
    );
    assert_eq!(essential_loops[0].vertices.len(), 3);
    assert!(
        essential_loops[0].persistence > 0.85,
        "top β₁ loop must tower off diagonal, got {}",
        essential_loops[0].persistence
    );

    let ensemble = demo_constellation_ensemble();
    assert_eq!(ensemble.len(), 40);
    let pf = compute_phase_field(&ensemble);
    assert_eq!(pf.qed_runs, 22);
    assert_eq!(pf.hold_runs, 11);
    assert_eq!(pf.quarantine_runs, 7);
    assert!(!pf.vortices.is_empty(), "must detect curl vortex");
    assert!(!pf.wells.is_empty(), "must detect Qed gravity well");
    assert!(
        pf.cells.iter().any(|c| c.entropy > 0.5),
        "must detect high-entropy separatrix ridge"
    );
}

#[test]
fn lean_and_or_adapter_maps_dead_ends_sorry_holes_and_cyclic_restatements() {
    use scry_core::{
        compute_beta1_persistence, compute_phase_field, digest_trace_with_baseline_json,
        generate_erdos_ensemble, generate_erdos_szekeres_human_baseline, normalize_lean_goal,
        parse_lean_search_json, NodeKind,
    };

    // 1. Metavariable normalization collapses `?m.104` and `?m.219` identically.
    assert_eq!(
        normalize_lean_goal("⊢  L_inc  ?m.104  i  ≤  a"),
        normalize_lean_goal("⊢ L_inc ?m.219 i ≤ a")
    );

    // 2. Parse the standalone `examples/erdos-szekeres.lean-and-or.json` fixture via auto-detect.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("examples/erdos-szekeres.lean-and-or.json");
    let raw = std::fs::read_to_string(&path).expect("read erdos-szekeres fixture");
    let strand = parse_lean_search_json("erdos-szekeres.lean-and-or.json", &raw)
        .expect("adapt lean-and-or/1 JSON");

    // 3 dead-end frays (`induction a`, `aesop` cast fail, `omega` nonlinear fail).
    let dead_ends = strand.nodes.iter().filter(|n| n.dead_end).count();
    assert_eq!(dead_ends, 3, "expected 3 dead-end tactic frays");

    // 1 `sorry` subgoal mapped to `NodeKind::Hole` (`open_hole = true`).
    let holes: Vec<_> = strand.nodes.iter().filter(|n| n.open_hole).collect();
    assert_eq!(holes.len(), 1);
    assert_eq!(holes[0].kind, NodeKind::Hole);

    // Cyclic `simp [Finset.max'_le_iff]` <-> `rw [← Finset.max'_le_iff]` restatement caught by β₁!
    let loops = compute_beta1_persistence(&strand);
    let essential: Vec<_> = loops.iter().filter(|l| l.essential).collect();
    assert!(
        !essential.is_empty(),
        "expected cyclic subgoal restatement to appear as an essential β₁ loop, got {loops:?}"
    );

    // Headless `scry dom` JSON compiles cleanly with Ashby phase + human baseline diff!
    let pf = compute_phase_field(&generate_erdos_ensemble());
    let base = generate_erdos_szekeres_human_baseline();
    let dom = digest_trace_with_baseline_json(&strand, Some(&pf), Some(&base));
    assert_eq!(dom["format"], "scry-digest/1");
    assert_eq!(dom["open_holds"].as_array().unwrap().len(), 1);
    assert!(!dom["beta1_loops"].as_array().unwrap().is_empty());
    assert!(dom["trace_diff"]["diverges_at"].is_array());
}
