//! Wave 4 M4a: MDL vitrification stopping law + bounded e-graph vow refinement.

use scry_core::cloister::parse_wards_toml;
use scry_core::egraph::{
    cloister_admission_term, prove_equivalent, prove_refinement, ward_admission_term, EGraph,
    RefinementProof, SaturationLimits, SaturationStatus, VowNode, VowTerm,
};
use scry_core::mdl::{
    evaluate_vitrification, log2_binom, rissanen_int_bits, MdlConfig, MdlVerdict, OverfitReason,
    RuleSpec, VitrificationEvidence,
};
use scry_core::wards::parse_ward_config;
use std::collections::BTreeMap;

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn evidence(n: usize, p: usize, tp: usize, fp: usize, fneg: usize) -> VitrificationEvidence {
    VitrificationEvidence {
        total_cases: n,
        positive_cases: p,
        true_positives: tp,
        false_positives: fp,
        false_negatives: fneg,
    }
}

fn a(name: &str) -> VowTerm {
    VowTerm::atom(name)
}

// ---------------------------------------------------------------- MDL stopping law

#[test]
fn mdl_log2_binom_exact_identities() {
    assert!(close(log2_binom(10, 3), 120f64.log2()));
    assert!(close(log2_binom(20, 10), 184_756f64.log2()));
    for n in 0..40 {
        assert_eq!(log2_binom(n, 0), 0.0);
        assert_eq!(log2_binom(n, n), 0.0);
        for k in 0..=n {
            assert!(
                close(log2_binom(n, k), log2_binom(n, n - k)),
                "symmetry n={n} k={k}"
            );
            if k > 0 && k < n {
                // Pascal's rule in log space: C(n,k) = C(n-1,k-1) + C(n-1,k).
                let lhs = 2f64.powf(log2_binom(n, k));
                let rhs = 2f64.powf(log2_binom(n - 1, k - 1)) + 2f64.powf(log2_binom(n - 1, k));
                assert!((lhs - rhs).abs() / rhs < 1e-9, "pascal n={n} k={k}");
            }
        }
    }
    assert_eq!(log2_binom(3, 4), f64::NEG_INFINITY);
    // Large n stays finite and stable.
    assert!(log2_binom(1_000_000, 500_000).is_finite());
}

#[test]
fn mdl_rissanen_pays_for_every_node() {
    assert!(rissanen_int_bits(2) > rissanen_int_bits(1));
    assert!(rissanen_int_bits(1000) > rissanen_int_bits(10));
    assert!(close(rissanen_int_bits(0), rissanen_int_bits(1)));
}

#[test]
fn mdl_impossible_counts_and_non_finite_inputs_fail_closed() {
    let rule = RuleSpec {
        ast_nodes: 3,
        vocab_size: 4,
        literal_bits: 0.0,
    };
    let cfg = MdlConfig::default();
    for bad in [
        evidence(10, 11, 11, 0, 0),  // P > N
        evidence(20, 10, 9, 0, 0),   // TP + FN != P
        evidence(20, 10, 10, 11, 0), // FP > N - P
        evidence(20, 10, 10, 0, 1),  // TP + FN > P
        evidence(5, 0, 0, 6, 0),     // FP > N
    ] {
        assert!(
            evaluate_vitrification(&rule, &bad, &cfg).is_err(),
            "{bad:?}"
        );
    }
    let ok = evidence(20, 10, 10, 0, 0);
    for bad_rule in [
        RuleSpec {
            ast_nodes: 0,
            vocab_size: 4,
            literal_bits: 0.0,
        },
        RuleSpec {
            ast_nodes: 3,
            vocab_size: 1,
            literal_bits: 0.0,
        },
        RuleSpec {
            ast_nodes: 3,
            vocab_size: 4,
            literal_bits: -1.0,
        },
        RuleSpec {
            ast_nodes: 3,
            vocab_size: 4,
            literal_bits: f64::NAN,
        },
        RuleSpec {
            ast_nodes: 3,
            vocab_size: 4,
            literal_bits: f64::INFINITY,
        },
    ] {
        assert!(
            evaluate_vitrification(&bad_rule, &ok, &cfg).is_err(),
            "{bad_rule:?}"
        );
    }
    for bad_cfg in [
        MdlConfig {
            min_support_cases: 0,
            ..cfg
        },
        MdlConfig {
            max_false_positive_rate: f64::NAN,
            ..cfg
        },
        MdlConfig {
            max_false_positive_rate: 1.5,
            ..cfg
        },
        MdlConfig {
            false_positive_bit_weight: 0.5,
            ..cfg
        },
        MdlConfig {
            false_positive_bit_weight: f64::INFINITY,
            ..cfg
        },
        MdlConfig {
            min_net_gain_bits: -1.0,
            ..cfg
        },
        MdlConfig {
            min_net_gain_bits: f64::NAN,
            ..cfg
        },
    ] {
        assert!(
            evaluate_vitrification(&rule, &ok, &bad_cfg).is_err(),
            "{bad_cfg:?}"
        );
    }
}

/// Exp 14: a compact Gen-2 structural-hygiene rule over 20 cases is promoted; a Gen-4 rule
/// that memorises individual PRs is rejected; a 3-case sample is deferred.
#[test]
fn mdl_exp14_gen2_promotes_gen4_rejects_small_sample_defers() {
    let cfg = MdlConfig::default();
    let data = evidence(20, 10, 10, 0, 0);

    let gen2 = RuleSpec {
        ast_nodes: 3,
        vocab_size: 4,
        literal_bits: 0.0,
    };
    match evaluate_vitrification(&gen2, &data, &cfg).unwrap() {
        MdlVerdict::Promote {
            raw_bits,
            model_bits,
            exception_bits,
            net_gain_bits,
            compression_ratio,
        } => {
            assert!(close(raw_bits, 21f64.log2() + 184_756f64.log2()));
            assert!(close(net_gain_bits, raw_bits - model_bits - exception_bits));
            assert!(
                net_gain_bits > cfg.min_net_gain_bits,
                "gain {net_gain_bits}"
            );
            assert!(compression_ratio > 1.0);
        }
        other => panic!("Gen-2 should promote: {other:?}"),
    }

    // Gen-4: memorises each PR (many nodes, large vocabulary, path/PR literals).
    let gen4 = RuleSpec {
        ast_nodes: 40,
        vocab_size: 64,
        literal_bits: 200.0,
    };
    match evaluate_vitrification(&gen4, &data, &cfg).unwrap() {
        MdlVerdict::RejectOverfit {
            excess_bits,
            reason,
            ..
        } => {
            assert_eq!(reason, OverfitReason::NoCompression);
            assert!(excess_bits > 400.0);
        }
        other => panic!("Gen-4 should be rejected: {other:?}"),
    }

    // Gen-4 that also fires on 3 of 10 clean PRs trips the safety veto even if compact.
    let fp_data = evidence(20, 10, 10, 3, 0);
    match evaluate_vitrification(&gen2, &fp_data, &cfg).unwrap() {
        MdlVerdict::RejectOverfit {
            reason:
                OverfitReason::FalsePositiveVeto {
                    observed_rate,
                    max_rate,
                },
            ..
        } => {
            assert!(close(observed_rate, 0.3));
            assert!(close(max_rate, 0.05));
        }
        other => panic!("FP veto expected: {other:?}"),
    }

    // A single FP is within no veto when the rate is permitted, but the weighted bits still
    // erase the gain, whereas a single FN (unweighted) keeps a positive gain.
    let lenient = MdlConfig {
        max_false_positive_rate: 0.2,
        ..cfg
    };
    assert!(matches!(
        evaluate_vitrification(&gen2, &evidence(20, 10, 10, 1, 0), &lenient).unwrap(),
        MdlVerdict::RejectOverfit {
            reason: OverfitReason::NoCompression,
            ..
        }
    ));
    assert!(
        evaluate_vitrification(&gen2, &evidence(20, 10, 9, 0, 1), &lenient)
            .unwrap()
            .is_promote()
    );

    assert_eq!(
        evaluate_vitrification(&gen2, &evidence(3, 2, 2, 0, 0), &cfg).unwrap(),
        MdlVerdict::DeferInsufficientSupport {
            observed_cases: 3,
            min_required: 10
        }
    );
}

// ---------------------------------------------------------------- e-graph core

#[test]
fn egraph_congruence_closure_propagates_unions() {
    let mut eg = EGraph::new();
    let x = eg.add(VowNode::Atom("a".into()));
    let y = eg.add(VowNode::Atom("b".into()));
    let z = eg.add(VowNode::Atom("c".into()));
    let and_xz = eg.add(VowNode::And(x, z));
    let and_yz = eg.add(VowNode::And(y, z));
    let not_and_xz = eg.add(VowNode::Not(and_xz));
    let not_and_yz = eg.add(VowNode::Not(and_yz));
    // Hash-consing: re-adding the same node returns the same class.
    assert_eq!(eg.add(VowNode::And(x, z)), and_xz);
    assert!(!eg.equivalent(and_xz, and_yz));
    eg.union(x, y);
    eg.rebuild();
    assert!(eg.equivalent(and_xz, and_yz));
    assert!(eg.equivalent(not_and_xz, not_and_yz));
    assert!(!eg.equivalent(x, z));
}

#[test]
fn egraph_saturation_reaches_fixed_point_on_small_terms() {
    let mut eg = EGraph::new();
    let t = eg.add_term(&VowTerm::not(VowTerm::not(a("quarantined"))));
    let q = eg.add_term(&a("quarantined"));
    let report = eg.saturate(SaturationLimits::default());
    assert_eq!(report.status, SaturationStatus::Saturated);
    assert!(eg.equivalent(t, q));
}

#[test]
fn egraph_proves_algebraic_laws() {
    let lim = SaturationLimits::default();
    let (x, y) = (a("touches:src/auth.rs"), a("has_taint:secret"));
    let cases = [
        // De Morgan.
        (
            VowTerm::not(VowTerm::and(x.clone(), y.clone())),
            VowTerm::or(VowTerm::not(x.clone()), VowTerm::not(y.clone())),
        ),
        (
            VowTerm::not(VowTerm::or(x.clone(), y.clone())),
            VowTerm::and(VowTerm::not(x.clone()), VowTerm::not(y.clone())),
        ),
        // Contrapositive.
        (
            VowTerm::implies(x.clone(), y.clone()),
            VowTerm::implies(VowTerm::not(y.clone()), VowTerm::not(x.clone())),
        ),
        // Absorption.
        (
            VowTerm::and(x.clone(), VowTerm::or(x.clone(), y.clone())),
            x.clone(),
        ),
        (
            VowTerm::or(x.clone(), VowTerm::and(x.clone(), y.clone())),
            x.clone(),
        ),
        // Double negation.
        (VowTerm::not(VowTerm::not(x.clone())), x.clone()),
        // Identity / annihilation / complement.
        (VowTerm::and(x.clone(), VowTerm::bool(true)), x.clone()),
        (
            VowTerm::or(x.clone(), VowTerm::not(x.clone())),
            VowTerm::bool(true),
        ),
        (
            VowTerm::and(x.clone(), VowTerm::not(x.clone())),
            VowTerm::bool(false),
        ),
    ];
    for (lhs, rhs) in &cases {
        assert_eq!(
            prove_equivalent(lhs, rhs, lim),
            RefinementProof::ProvedByEGraph,
            "{lhs:?} <=> {rhs:?}"
        );
    }
    assert_eq!(
        prove_refinement(&VowTerm::and(x.clone(), y.clone()), &x, lim),
        RefinementProof::ProvedByEGraph
    );
}

#[test]
fn egraph_refutes_unsound_weakening_with_counterexample() {
    let candidate = VowTerm::or(a("touches_auth"), a("touches_docs"));
    let baseline = a("touches_auth");
    match prove_refinement(&candidate, &baseline, SaturationLimits::default()) {
        RefinementProof::Refuted { counterexample } => {
            let expected: BTreeMap<String, bool> = [
                ("touches_auth".to_string(), false),
                ("touches_docs".to_string(), true),
            ]
            .into();
            assert_eq!(counterexample, expected);
            assert!(candidate.eval(&counterexample));
            assert!(!baseline.eval(&counterexample));
        }
        other => panic!("expected refutation, got {other:?}"),
    }
    // Non-equivalence is refuted too, and a distributive identity the e-graph may not reach
    // is still decided exactly by the semantic fallback.
    assert!(matches!(
        prove_equivalent(&candidate, &baseline, SaturationLimits::default()),
        RefinementProof::Refuted { .. }
    ));
}

#[test]
fn egraph_budget_cap_fails_closed_without_hanging() {
    // 18 atoms: a valid but non-trivial tautology whose proof needs many rewrites.
    let atoms: Vec<VowTerm> = (0..18).map(|i| a(&format!("touches:f{i}"))).collect();
    let conj = VowTerm::all(atoms.clone());
    let last = atoms.last().unwrap().clone();
    // The e-graph proves this in two rounds with the default budget (beyond the semantic
    // fallback's reach), but a single round must not be accepted.
    assert_eq!(
        prove_refinement(&conj, &last, SaturationLimits::default()),
        RefinementProof::ProvedByEGraph
    );
    let tiny = SaturationLimits {
        max_nodes: 64,
        max_classes: 64,
        max_iterations: 1,
        max_semantic_atoms: 16,
    };
    let start = std::time::Instant::now();
    match prove_refinement(&conj, &last, tiny) {
        RefinementProof::UnknownBudgetExceeded { reason } => assert!(reason.contains("atoms")),
        other => panic!("expected fail-closed unknown, got {other:?}"),
    }
    assert!(start.elapsed().as_secs() < 10);

    // Input larger than the node cap is refused up front.
    let cramped = SaturationLimits {
        max_nodes: 16,
        ..tiny
    };
    assert!(matches!(
        prove_refinement(&conj, &last, cramped),
        RefinementProof::UnknownBudgetExceeded { .. }
    ));

    // Directly: tiny limits stop saturation with BudgetExceeded.
    let mut eg = EGraph::new();
    eg.add_term(&VowTerm::any(atoms.clone()));
    let report = eg.saturate(SaturationLimits {
        max_nodes: 50,
        max_classes: 50,
        max_iterations: 100,
        max_semantic_atoms: 0,
    });
    assert!(
        matches!(report.status, SaturationStatus::BudgetExceeded { .. }),
        "{report:?}"
    );
    assert!(
        report.nodes <= 50 && report.classes <= 50,
        "hard caps respected: {report:?}"
    );

    // Zero semantic budget and a single saturation round: no proof, no acceptance.
    let distributive = (
        VowTerm::and(a("x"), VowTerm::or(a("y"), a("z"))),
        VowTerm::or(VowTerm::and(a("x"), a("y")), VowTerm::and(a("x"), a("z"))),
    );
    let none = SaturationLimits {
        max_nodes: 4096,
        max_classes: 4096,
        max_iterations: 0,
        max_semantic_atoms: 0,
    };
    assert!(matches!(
        prove_equivalent(&distributive.0, &distributive.1, none),
        RefinementProof::UnknownBudgetExceeded { .. }
    ));
    // With the default budget the same identity is decided.
    assert!(prove_equivalent(
        &distributive.0,
        &distributive.1,
        SaturationLimits::default()
    )
    .is_proved());
}

/// Deterministic soundness fuzz: whenever the e-graph claims a proof, the truth table agrees.
#[test]
fn egraph_proofs_are_sound_against_truth_tables() {
    let mut seed: u64 = 0x5eed_4a11_c0de_0004;
    let mut next = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    fn gen(next: &mut impl FnMut() -> usize, depth: usize) -> VowTerm {
        let names = ["p", "q", "r", "s"];
        if depth == 0 || next().is_multiple_of(5) {
            return match next() % 6 {
                0 => VowTerm::bool(next().is_multiple_of(2)),
                k => VowTerm::atom(names[k % names.len()]),
            };
        }
        let l = gen(next, depth - 1);
        match next() % 4 {
            0 => VowTerm::not(l),
            1 => VowTerm::and(l, gen(next, depth - 1)),
            2 => VowTerm::or(l, gen(next, depth - 1)),
            _ => VowTerm::implies(l, gen(next, depth - 1)),
        }
    }
    // Small budget keeps the debug-build fuzz fast; soundness does not depend on budget.
    let small = SaturationLimits {
        max_nodes: 256,
        max_classes: 256,
        max_iterations: 8,
        max_semantic_atoms: 16,
    };
    let no_semantic = SaturationLimits {
        max_semantic_atoms: 0,
        ..small
    };
    let all_envs: Vec<BTreeMap<String, bool>> = (0..16u32)
        .map(|m| {
            ["p", "q", "r", "s"]
                .iter()
                .enumerate()
                .map(|(i, n)| (n.to_string(), m & (1 << i) != 0))
                .collect()
        })
        .collect();
    let mut egraph_proofs = 0;
    for _ in 0..200 {
        let (x, y) = (gen(&mut next, 3), gen(&mut next, 3));
        let equiv = all_envs.iter().all(|e| x.eval(e) == y.eval(e));
        let refines = all_envs.iter().all(|e| !x.eval(e) || y.eval(e));
        let pe = prove_equivalent(&x, &y, no_semantic);
        let pr = prove_refinement(&x, &y, no_semantic);
        if pe == RefinementProof::ProvedByEGraph {
            assert!(equiv, "unsound equivalence: {x:?} <=> {y:?}");
            egraph_proofs += 1;
        }
        if pr == RefinementProof::ProvedByEGraph {
            assert!(refines, "unsound refinement: {x:?} => {y:?}");
            egraph_proofs += 1;
        }
        // With the semantic fallback enabled the answer is always exact.
        let full = prove_refinement(&x, &y, small);
        assert_eq!(full.is_proved(), refines, "{x:?} => {y:?}: {full:?}");
        if let RefinementProof::Refuted { counterexample } = full {
            assert!(x.eval(&counterexample) && !y.eval(&counterexample));
        }
    }
    assert!(
        egraph_proofs > 40,
        "e-graph should prove a meaningful share: {egraph_proofs}"
    );
}

// ---------------------------------------------------------------- policy bridge

const BASELINE_WARDS: &str = r#"
[[cloister]]
name = "outer-ui"
tier = "outer"
paths = ["crates/outer/**"]
inward_requires_apert = false

[[cloister]]
name = "kernel-store"
tier = "millenarian"
paths = ["crates/kernel/**"]
inward_requires_apert = true
vows = ["kernel-no-outer"]

[[vow]]
id = "kernel-no-outer"
source = "kernel"
target = "outer"
"#;

#[test]
fn bridge_cloister_policy_refinement_and_weakening() {
    let lim = SaturationLimits::default();
    let baseline = cloister_admission_term(&parse_wards_toml(BASELINE_WARDS).unwrap());

    // Strengthened: a new inward cloister with its own apert requirement.
    let stronger_toml = format!(
        "{BASELINE_WARDS}\n[[cloister]]\nname = \"crypto\"\ntier = \"centenarian\"\npaths = [\"crates/crypto/**\"]\ninward_requires_apert = true\n"
    );
    let stronger = cloister_admission_term(&parse_wards_toml(&stronger_toml).unwrap());
    assert!(prove_refinement(&stronger, &baseline, lim).is_proved());
    // The identical policy refines itself by e-graph alone.
    assert_eq!(
        prove_refinement(&baseline, &baseline, lim),
        RefinementProof::ProvedByEGraph
    );

    // Weakened: kernel-store no longer requires an apert window.
    let weaker_toml = BASELINE_WARDS.replacen(
        "inward_requires_apert = true",
        "inward_requires_apert = false",
        1,
    );
    let weaker = cloister_admission_term(&parse_wards_toml(&weaker_toml).unwrap());
    match prove_refinement(&weaker, &baseline, lim) {
        RefinementProof::Refuted { counterexample } => {
            assert_eq!(
                counterexample.get("crosses_cloister:kernel-store"),
                Some(&true)
            );
            assert_eq!(counterexample.get("apert:kernel-store"), Some(&false));
            assert!(weaker.eval(&counterexample) && !baseline.eval(&counterexample));
        }
        other => panic!("weakened cloister must be refuted: {other:?}"),
    }
}

#[test]
fn bridge_ward_policy_refinement_and_weakening() {
    let lim = SaturationLimits::default();
    let baseline_toml = r#"
[[ward]]
crate = "demo-core"
forbidden_deps = ["gpui", "tokio"]

[[forbidden_pattern]]
scope = "src/main.rs"
contains = "use demo_core::*"
"#;
    let baseline = ward_admission_term(&parse_ward_config(baseline_toml).unwrap());
    // Dropping `tokio` from the forbidden list weakens the policy.
    let weaker =
        ward_admission_term(&parse_ward_config(&baseline_toml.replace(", \"tokio\"", "")).unwrap());
    match prove_refinement(&weaker, &baseline, lim) {
        RefinementProof::Refuted { counterexample } => {
            assert_eq!(
                counterexample.get("forbidden_dep:demo-core->tokio"),
                Some(&true)
            );
        }
        other => panic!("weakened ward must be refuted: {other:?}"),
    }
    // The baseline refines the weaker policy (it forbids strictly more).
    assert!(prove_refinement(&baseline, &weaker, lim).is_proved());
}
