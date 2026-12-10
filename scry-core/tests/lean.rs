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
