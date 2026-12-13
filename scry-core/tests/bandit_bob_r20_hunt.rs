//! Regression tests for Bandit Bob Round 20 (scry):
//! - `scry-wave3-bb-r20-0010`: `graph_math` (`holten_bundle_points` caps + `samples=0` + `1e38`/non-finite,
//!   `fiedler_vector`/`spectral_v2_v3` isolated-node `0.0`, multi-edge dedup, non-finite `prev` guard)
//! - `scry-wave3-bb-r20-0011`: `flight_recorder` (alternating `A, B, A, B` loop detection after saturation,
//!   `single_visit_queue` `prev_sym` re-queue, `total_revisits` accounting, `compare_rcore_traces` alignment)
//! - `scry-wave3-bb-r20-0012`: `lean_search` (`!has_qed` proof-spoofing block, closed status enum,
//!   `normalize_lean_goal` preserving `?lhs`/`?rhs`, dangling `opposes` filter, node cap)
//! - Cross-repo invisible/BiDi/Tag alignment (`U+3164`, `U+034F`, `U+FE00..=U+FE0F`, `U+2800`)

use scry_core::flight_recorder::{
    compare_rcore_traces, compute_revisit_orbital_rings, QueryFrontierEvent, MAX_TRACKED_SYMBOLS,
};
use scry_core::graph_math::{
    fiedler_vector, holten_bundle_points, spectral_v2_v3, MAX_HOLTEN_CONTROL_POINTS,
    MAX_HOLTEN_SAMPLES,
};
use scry_core::lean_search::{
    adapt_lean_and_or_to_scry_trace, normalize_lean_goal, parse_lean_and_or_json,
    MAX_LEAN_AND_OR_NODES,
};
use scry_core::scene::{Node, NodeKind, ProofStrand};
use scry_core::{compute_beta1_persistence, parse_wards_toml};
use serde_json::json;

fn mk_event(step: usize, sym: &str) -> QueryFrontierEvent {
    QueryFrontierEvent {
        step,
        symbol_id: sym.to_string(),
        action: "query".to_string(),
        status: "ok".to_string(),
    }
}

fn mk_node(id: usize, title: &str, tactic: &str, goal_state: &str) -> Node {
    Node {
        id,
        step_num: id as u64,
        kind: NodeKind::Auto,
        title: title.to_string(),
        tactic: tactic.to_string(),
        goal_state: goal_state.to_string(),
        detail: String::new(),
        weight: 1,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    }
}

fn mk_strand(theorem: &str, nodes: Vec<Node>) -> ProofStrand {
    ProofStrand {
        theorem: theorem.to_string(),
        statement: String::new(),
        source_label: "test".to_string(),
        status: "open".to_string(),
        nodes,
        links: Vec::new(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        demo: false,
        notice: None,
    }
}

#[test]
fn bb_r20_0010_holten_bundle_caps_samples_zero_overflow_and_fiedler_isolated_prev() {
    // 1. holten_bundle_points: samples == 0 preserves both endpoints cleanly.
    let ctrl = [[0.0_f32, 1.0, 2.0], [5.0, 10.0, 15.0], [10.0, 20.0, 30.0]];
    let zero_pts = holten_bundle_points(&ctrl, 0.8, 0);
    assert_eq!(zero_pts.len(), 2, "samples == 0 must preserve both endpoints");
    assert_eq!(zero_pts[0], ctrl[0]);
    assert_eq!(zero_pts[1], ctrl[2]);

    // 2. holten_bundle_points: usize::MAX samples capped cleanly without panic/OOM.
    let capped_samples = holten_bundle_points(&ctrl, 0.8, usize::MAX);
    assert_eq!(capped_samples.len(), MAX_HOLTEN_SAMPLES + 1);
    assert!(capped_samples.iter().all(|p| p.iter().all(|v| v.is_finite())));

    // 3. holten_bundle_points: huge control.len() (> MAX_HOLTEN_CONTROL_POINTS) stays fast,
    //    finite, and preserves exact start/end endpoints.
    let huge_ctrl: Vec<[f32; 3]> = (0..(MAX_HOLTEN_CONTROL_POINTS * 20))
        .map(|i| [i as f32, (i as f32).sin() * 10.0, 0.0])
        .collect();
    let huge_out = holten_bundle_points(&huge_ctrl, 0.75, 16);
    assert_eq!(huge_out.len(), 17);
    assert!(huge_out.iter().all(|p| p.iter().all(|v| v.is_finite())));
    assert_eq!(huge_out[0], huge_ctrl[0]);
    assert_eq!(*huge_out.last().unwrap(), *huge_ctrl.last().unwrap());

    // 4. holten_bundle_points: 1e38 and f32::MAX stay finite; NaN/Inf fail closed to empty.
    let extreme = holten_bundle_points(
        &[[0.0, 0.0, 0.0], [1e38, 0.0, 0.0], [-1e38, 0.0, 0.0]],
        0.8,
        4,
    );
    assert_eq!(extreme.len(), 5);
    assert!(extreme.iter().all(|p| p.iter().all(|v| v.is_finite())));

    let max_extreme = holten_bundle_points(&[[f32::MAX, -f32::MAX, 0.0], [f32::MAX, f32::MAX, 0.0]], 0.5, 4);
    assert_eq!(max_extreme.len(), 5);
    assert!(max_extreme.iter().all(|p| p.iter().all(|v| v.is_finite())));

    assert!(holten_bundle_points(&[[0.0, f32::NAN, 0.0], [1.0, 1.0, 1.0]], 0.8, 4).is_empty());
    assert!(holten_bundle_points(&[[0.0, f32::INFINITY, 0.0], [1.0, 1.0, 1.0]], 0.8, 4).is_empty());

    // 5. fiedler_vector: isolated node stays strictly at 0.0 (never corrupted by 1e-3 / 1000.0).
    let edges_with_isolated = [(0, 1, 5.0_f32), (2, 3, 5.0), (1, 2, 0.2)];
    let fv_iso = fiedler_vector(5, &edges_with_isolated, None);
    assert_eq!(fv_iso.len(), 5);
    assert_eq!(fv_iso[4], 0.0, "isolated node must remain strictly 0.0");
    assert!(fv_iso.iter().all(|v| v.is_finite() && (-1.0..=1.0).contains(v)));
    // Connected clusters still separate cleanly across 0.
    assert!(fv_iso[0] * fv_iso[3] < 0.0);

    let (sv2, sv3) = spectral_v2_v3(5, &edges_with_isolated);
    assert_eq!(sv2[4], 0.0);
    assert_eq!(sv3[4], 0.0);
    assert!(sv2.iter().all(|v| v.is_finite()));
    assert!(sv3.iter().all(|v| v.is_finite()));

    // 6. fiedler_vector: duplicate multi-edges are deduplicated identically.
    let single_edges = [(0, 1, 5.0_f32), (2, 3, 5.0), (1, 2, 0.2)];
    let multi_edges = [
        (0, 1, 5.0_f32),
        (1, 0, 5.0),
        (0, 1, 5.0),
        (2, 3, 5.0),
        (3, 2, 5.0),
        (1, 2, 0.2),
    ];
    let fv_single = fiedler_vector(4, &single_edges, None);
    let fv_multi = fiedler_vector(4, &multi_edges, None);
    for i in 0..4 {
        assert!(
            (fv_single[i] - fv_multi[i]).abs() < 1e-5,
            "multi-edges must not distort fiedler_vector[{i}]: {} vs {}",
            fv_single[i],
            fv_multi[i]
        );
    }

    // 7. fiedler_vector: non-finite entries in `prev` must not poison Procrustes sign-lock.
    let base = fiedler_vector(4, &single_edges, None);
    let negated_with_nan = [-base[0], f32::NAN, -base[2], f32::INFINITY];
    let locked = fiedler_vector(4, &single_edges, Some(&negated_with_nan));
    assert!(
        locked[0] * base[0] < 0.0 && locked[2] * base[2] < 0.0,
        "non-finite prev entries must be ignored so Procrustes sign-lock still flips sign"
    );
}

#[test]
fn bb_r20_0011_flight_recorder_alternating_loop_after_saturation_and_rcore_alignment() {
    // 1. Saturate accs with 4,096 distinct 2-visit symbols (consecutive pairs -> max_streak=2, count=2),
    //    then feed an alternating 2-symbol loop A, B, A, B, ... (1,000 events).
    let mut events = Vec::with_capacity(MAX_TRACKED_SYMBOLS * 2 + 1_000);
    for i in 0..MAX_TRACKED_SYMBOLS {
        let s = format!("warm_{i:04}");
        events.push(mk_event(i * 2, &s));
        events.push(mk_event(i * 2 + 1, &s));
    }
    let base_step = MAX_TRACKED_SYMBOLS * 2;
    for j in 0..500 {
        events.push(mk_event(base_step + j * 2, "alt_loop_A"));
        events.push(mk_event(base_step + j * 2 + 1, "alt_loop_B"));
    }

    let rep = compute_revisit_orbital_rings(&events, 32);
    assert!(rep.capped, "saturated stream must report capped=true");
    let ring_a = rep
        .rings
        .iter()
        .find(|r| r.symbol_id == "alt_loop_A")
        .expect("alternating loop symbol A must promote into orbital rings");
    let ring_b = rep
        .rings
        .iter()
        .find(|r| r.symbol_id == "alt_loop_B")
        .expect("alternating loop symbol B must promote into orbital rings");
    assert_eq!(ring_a.revisit_count, 500);
    assert_eq!(ring_b.revisit_count, 500);
    assert!(ring_a.loop_alert, "alternating loop A must set loop_alert=true");
    assert!(ring_b.loop_alert, "alternating loop B must set loop_alert=true");
    // total_revisits must include all 4,096 warm symbols' revisits (even the 2 evicted from accs)
    // plus 499 revisits each for A and B = 4,096 + 998.
    assert_eq!(rep.total_revisits, MAX_TRACKED_SYMBOLS + 499 * 2);

    // 2. Also verify saturation with non-consecutive 2-visit symbols followed by alternating A, B.
    let mut nonconsec = Vec::with_capacity(MAX_TRACKED_SYMBOLS * 2 + 200);
    for i in 0..MAX_TRACKED_SYMBOLS {
        nonconsec.push(mk_event(i, &format!("nc_{i:04}")));
    }
    for i in 0..MAX_TRACKED_SYMBOLS {
        nonconsec.push(mk_event(MAX_TRACKED_SYMBOLS + i, &format!("nc_{i:04}")));
    }
    for j in 0..100 {
        nonconsec.push(mk_event(MAX_TRACKED_SYMBOLS * 2 + j * 2, "ping"));
        nonconsec.push(mk_event(MAX_TRACKED_SYMBOLS * 2 + j * 2 + 1, "pong"));
    }
    let rep_nc = compute_revisit_orbital_rings(&nonconsec, 32);
    assert!(rep_nc.rings.iter().any(|r| r.symbol_id == "ping" && r.revisit_count == 100 && r.loop_alert));
    assert!(rep_nc.rings.iter().any(|r| r.symbol_id == "pong" && r.revisit_count == 100 && r.loop_alert));

    // 3. compare_rcore_traces: identical tactic & dead_end at step 0, differing goal_state/title
    //    must align shared_prefix_len == 0 with first_divergence == Some(0).
    let b1 = mk_strand("base", vec![mk_node(10, "step0", "simp", "⊢ x = 0")]);
    let f1 = mk_strand("fail", vec![mk_node(10, "step0", "simp", "⊢ y = 1")]);
    let cmp_goal = compare_rcore_traces(&b1, &f1);
    assert_eq!(cmp_goal.shared_prefix_len, 0);
    assert_eq!(cmp_goal.first_divergence, Some(0));

    let b2 = mk_strand("base", vec![mk_node(10, "title_a", "simp", "⊢ True")]);
    let f2 = mk_strand("fail", vec![mk_node(10, "title_b", "simp", "⊢ True")]);
    let cmp_title = compare_rcore_traces(&b2, &f2);
    assert_eq!(cmp_title.shared_prefix_len, 0);
    assert_eq!(cmp_title.first_divergence, Some(0));

    // Prefix-only length divergence: shared_prefix_len == 1, first_divergence == Some(1) (even with non-0 node IDs).
    let b3 = mk_strand("base", vec![mk_node(42, "step0", "intro", "⊢ P")]);
    let f3 = mk_strand(
        "fail",
        vec![
            mk_node(42, "step0", "intro", "⊢ P"),
            mk_node(99, "step1", "simp", "⊢ Q"),
        ],
    );
    let cmp_len = compare_rcore_traces(&b3, &f3);
    assert_eq!(cmp_len.shared_prefix_len, 1);
    assert_eq!(cmp_len.first_divergence, Some(1));

    // Identical traces: shared_prefix_len == len, first_divergence == None.
    let cmp_eq = compare_rcore_traces(&b3, &b3);
    assert_eq!(cmp_eq.shared_prefix_len, 1);
    assert_eq!(cmp_eq.first_divergence, None);
}

#[test]
fn bb_r20_0012_lean_search_blocks_no_qed_spoofing_and_preserves_distinct_metavars() {
    // 1. status="proved" with 0 QED nodes (!has_qed) must NEVER output "proved" (K3 spoofing block).
    let spoofed = json!({
        "format": "lean-and-or/1",
        "theorem": "prove_false",
        "status": "proved",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ False",
                "status": "open"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "tactic",
                "tactic": "intro",
                "goal_before": "⊢ False",
                "goal_after": "⊢ False ∧ True",
                "status": "open"
            }
        ]
    })
    .to_string();
    let adapted_spoof = adapt_lean_and_or_to_scry_trace(&spoofed).expect("valid JSON");
    assert_eq!(
        adapted_spoof["status"].as_str(),
        Some("open"),
        "caller status=proved without any QED node must downgrade to derived_status=open"
    );

    // 2. Arbitrary prose status outside closed enum falls back to derived_status.
    let prose_status = json!({
        "format": "lean-and-or/1",
        "theorem": "prose_test",
        "status": "trust me totally proved",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ P",
                "status": "open"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "tactic",
                "tactic": "simp",
                "goal_before": "⊢ P",
                "goal_after": "⊢ Q",
                "status": "open"
            }
        ]
    })
    .to_string();
    let adapted_prose = adapt_lean_and_or_to_scry_trace(&prose_status).expect("valid JSON");
    assert_eq!(adapted_prose["status"].as_str(), Some("open"));

    // 3. normalize_lean_goal preserves distinct named metavariables (?lhs vs ?rhs) while still
    //    collapsing numeric ?m.<digits>.
    assert_ne!(
        normalize_lean_goal("⊢ ?lhs = 0"),
        normalize_lean_goal("⊢ ?rhs = 0"),
        "distinct named metavariables ?lhs and ?rhs must not collapse together"
    );
    assert_eq!(
        normalize_lean_goal("⊢ ?m.104 = 0"),
        normalize_lean_goal("⊢ ?m.219 = 0"),
        "numeric metavariables ?m.<digits> must still normalize together"
    );

    // 4. Two distinct open subgoals `⊢ ?lhs = 0` and `⊢ ?rhs = 0` must NOT fabricate a beta1 cycle.
    let metavar_trace = json!({
        "format": "lean-and-or/1",
        "theorem": "two_subgoals",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ ?lhs = 0 ∧ ?rhs = 0",
                "status": "ok"
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "subgoal",
                "tactic": "constructor",
                "goal_before": "⊢ ?lhs = 0 ∧ ?rhs = 0",
                "goal_after": "⊢ ?lhs = 0",
                "status": "open"
            },
            {
                "id": "n2",
                "parent": "n0",
                "kind": "subgoal",
                "tactic": "constructor",
                "goal_before": "⊢ ?lhs = 0 ∧ ?rhs = 0",
                "goal_after": "⊢ ?rhs = 0",
                "status": "open"
            }
        ]
    })
    .to_string();
    let adapted_mv = adapt_lean_and_or_to_scry_trace(&metavar_trace).expect("valid JSON");
    assert_eq!(
        adapted_mv["status"].as_str(),
        Some("open"),
        "distinct ?lhs/?rhs subgoals must not falsely trigger status=cycling"
    );
    let strand_mv = parse_lean_and_or_json("metavar.json", &metavar_trace).expect("parse strand");
    let loops = compute_beta1_persistence(&strand_mv);
    assert!(
        loops.is_empty(),
        "distinct ?lhs/?rhs subgoals must produce 0 beta1 loops, got: {loops:?}"
    );

    // 5. Dangling `opposes` target IDs are filtered out against id_set.
    let dangling_opp = json!({
        "format": "lean-and-or/1",
        "theorem": "dangling_opposes",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "goal_before": "",
                "goal_after": "⊢ P",
                "status": "ok",
                "opposes": ["ghost_node", "n1"]
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "tactic",
                "tactic": "simp",
                "goal_before": "⊢ P",
                "goal_after": "⊢ Q",
                "status": "ok"
            }
        ]
    })
    .to_string();
    let adapted_opp = adapt_lean_and_or_to_scry_trace(&dangling_opp).expect("valid JSON");
    let opp_links: Vec<&str> = adapted_opp["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["style"].as_str() == Some("opposes"))
        .filter_map(|l| l["to"].as_str())
        .collect();
    assert_eq!(opp_links, vec!["n1"], "dangling opposes targets must be filtered out");

    // 6. Node cardinality cap rejects oversized node arrays cleanly.
    let too_many_nodes: Vec<serde_json::Value> = (0..=MAX_LEAN_AND_OR_NODES)
        .map(|i| json!({"id": format!("n{i}"), "kind": "tactic"}))
        .collect();
    let oversized = json!({
        "format": "lean-and-or/1",
        "theorem": "oversized",
        "nodes": too_many_nodes
    })
    .to_string();
    assert!(
        adapt_lean_and_or_to_scry_trace(&oversized).is_err(),
        "node count > MAX_LEAN_AND_OR_NODES must fail closed"
    );
}

#[test]
fn cross_repo_invisible_char_alignment_rejects_hangul_cgj_vs_and_braille_blank_in_wards() {
    for (cp_label, ch) in [
        ("U+3164", '\u{3164}'),
        ("U+034F", '\u{034F}'),
        ("U+FE00", '\u{FE00}'),
        ("U+FE0F", '\u{FE0F}'),
        ("U+2800", '\u{2800}'),
    ] {
        let toml = format!(
            "[[cloister]]\nname = \"ward{ch}name\"\ntier = \"forbidden\"\npaths = [\"src/**\"]\n"
        );
        let err = parse_wards_toml(&toml)
            .expect_err(&format!("{cp_label} must be rejected in wards label"));
        assert!(
            err.contains(cp_label),
            "expected error mentioning {cp_label}, got: {err}"
        );
    }
}
