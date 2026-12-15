use scry_core::{dd_arena::*, gate::*, rails::*, ste};
use Formula::*;
#[test]
fn sha() {
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
#[test]
fn worlds() {
    for n in 1..=9 {
        let mut seed = 7u32;
        for _ in 0..3 {
            let mut f = Var(0);
            for i in 0..n {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                f = match seed % 3 {
                    0 => And(vec![f, Var(i)]),
                    1 => Or(vec![f, Not(Box::new(Var(i)))]),
                    _ => Or(vec![
                        And(vec![Var(i), Not(Box::new(f.clone()))]),
                        And(vec![Not(Box::new(Var(i))), f]),
                    ]),
                }
            }
            let g = Gate::single(n, f);
            let mut expect = [0u128; 4];
            for mut j in 0..3usize.pow(n as u32) {
                let pins: Vec<_> = (0..n)
                    .map(|_| {
                        let x = [GAP, FALSE, TRUE][j % 3];
                        j /= 3;
                        x
                    })
                    .collect();
                let v = g.evaluate(&pins).unwrap();
                expect[if v.yes != 0 {
                    0
                } else if v.no != 0 {
                    1
                } else {
                    2
                }] += 1;
            }
            assert_eq!(ste::verify(&g, 4096).unwrap().counts, expect);
            assert_eq!(ste::verify(&g, 0).unwrap().counts, expect);
        }
    }
}
#[test]
fn consensus() {
    for k in 1..=8 {
        let g = Gate::single(
            k,
            And((0..k)
                .map(|i| Or(vec![Var(i), Not(Box::new(Var(i)))]))
                .collect()),
        );
        assert_eq!(g.evaluate(&vec![GAP; k]).unwrap().yes, 0);
        assert_eq!(g.consensus(&vec![GAP; k]).unwrap().yes, !0);
    }
}
#[test]
fn scale() {
    for n in [12, 24, 30, 36, 80] {
        let a = Gate::single(n, And((0..n).map(Var).collect()));
        let b = Gate::single(n, Const(true));
        let diff = diff_gates(&a, &b).unwrap();
        assert_eq!(diff[0][0], 1);
        assert_eq!(diff.iter().flatten().sum::<u128>(), 3u128.pow(n as u32));
    }
}
#[test]
fn dual() {
    let mut d = DdArena::default();
    let a = d.var(0);
    let b = d.var(1);
    let blocked = d.or(a, b);
    let live = d.not(blocked);
    assert_eq!(
        DualPosBoolZdd::primes(&mut d, live, 4).unwrap(),
        vec![vec![1, 3]]
    );
}
#[test]
fn cycles_and_hazards() {
    for n in [3, 4] {
        let g = Gate::new(
            vec![],
            (0..n).map(|i| Not(Box::new(Var((i + 1) % n)))).collect(),
            0,
        )
        .unwrap();
        assert_eq!(ste::verify(&g, 0).unwrap().counts, [0, 0, 1, 0]);
        assert_eq!(g.consensus(&[]).unwrap(), GAP);
    }
    let g = Gate::new(
        ["lease_a", "lease_b"].map(|s| Pin::new(s.into())).to_vec(),
        vec![Not(Box::new(Or(vec![Var(0), Var(1)])))],
        0,
    )
    .unwrap();
    assert_eq!(g.permits(4).unwrap(), vec![vec!["-lease_a", "-lease_b"]]);
    assert_eq!(g.hazards(), ["lease_a", "lease_b"]);
    assert_eq!(g.redundant().unwrap().len(), 0);
    let mut doc = serde_json::to_value(&g).unwrap();
    doc["pins"][0]["id"] = "forged".into();
    assert!(Gate::parse(&serde_json::to_vec(&doc).unwrap()).is_err());
}
#[test]
fn three_way_cut() {
    let p=scry_core::parse_scry_trace_json("3",r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b"},{"id":"c"},{"id":"x"},{"id":"y","kind":"Qed"}],"links":[{"from":"a","to":"x","style":"opposes"},{"from":"b","to":"x","style":"opposes"},{"from":"c","to":"x","style":"opposes"},{"from":"x","to":"y","style":"opposes"}]}"#).unwrap();
    let v = scry_core::query::keystones_with(&p, "y", 3).unwrap();
    assert!(v.to_string().contains(r#"["n0","n1","n2"]"#), "{v}");
}
#[test]
fn parity() {
    let mut fs = vec![];
    let n = 9;
    let mut a = Var(0);
    for i in 1..n {
        fs.push(Or(vec![
            And(vec![a.clone(), Not(Box::new(Var(i)))]),
            And(vec![Not(Box::new(a)), Var(i)]),
        ]));
        a = Var(n + fs.len() - 1);
    }
    let g = Gate::new(Gate::single(n, Const(true)).pins, fs, n - 2).unwrap();
    for cap in [0, 4096] {
        assert_eq!(ste::boolean(&g, cap).unwrap().counts, [256, 256, 0, 0]);
        assert_eq!(
            ste::verify(&g, cap).unwrap().counts,
            [256, 256, 19683 - 512, 0]
        );
    }
}
#[test]
fn conflict_diff_and_hash() {
    let a = Gate::single(1, Var(0));
    let mut p = a.pins.clone();
    p[0].conflict = true;
    let b = Gate::new(p, vec![Var(0)], 0).unwrap();
    assert_eq!(diff_gates(&a, &b).unwrap()[2][3], 1);
    assert_eq!(ste::verify(&b, 4096).unwrap().counts, [1, 1, 0, 1]);
    assert_eq!(
        Gate::parse(&serde_json::to_vec(&a).unwrap())
            .unwrap()
            .gate_hash,
        a.gate_hash
    );
}
#[test]
fn signed_cycle() {
    use scry_core::polarity::*;
    let s = Signs::new(&[vec![(1, false)], vec![(0, true)]], &[vec![0], vec![]], 1);
    assert_eq!(s.at(0, 0), Some(Polarity::Binate));
    assert_eq!(s.at(1, 0), Some(Polarity::Binate));
}
#[test]
fn expiry_cut() {
    let g = Gate::single(3, Or((0..3).map(Var).collect()));
    assert_eq!(g.cuts(4).unwrap(), vec![vec!["p0", "p1", "p2"]]);
    assert!(g.cuts(2).unwrap().is_empty());
}
#[test]
fn trace_crystallization() {
    use scry_core::parse_scry_trace_json;
    let p=parse_scry_trace_json("test",r#"{"format":"scry-trace/1","nodes":[{"id":"bad","meta":{"quote_verified":false}},{"id":"attack","tethers":["lease"]},{"id":"write","dead_end":true,"meta":{"arg_status":"out"}},{"id":"gate","kind":"Hole"}],"outposts":[{"id":"lease","non_resurrecting":true}],"links":[{"from":"bad","to":"write","style":"opposes"},{"from":"attack","to":"write","style":"opposes"},{"from":"write","to":"gate"}]}"#).unwrap();
    let g = crystallize_strand_to_gate(&p).unwrap();
    assert_eq!(g.statements.len(), 3);
    assert_eq!(g.pins.len(), 1);
    assert_eq!(g.evaluate(&[TRUE]).unwrap().no, !0);
    assert_eq!(g.evaluate(&[FALSE]).unwrap().yes, !0);
    assert_eq!(
        g.evaluate(&[g.pins[0].drive(&[], true)]).unwrap().project_k3(),
        (0, 0)
    );
    assert!(g.hazards().is_empty());
}

// =========================================================================
// Independent, deliberately simple reference evaluator (written from scratch)
// =========================================================================
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefVal {
    True,
    False,
    Gap,
    Conflict,
}

impl RefVal {
    fn not(self) -> Self {
        match self {
            RefVal::True => RefVal::False,
            RefVal::False => RefVal::True,
            RefVal::Gap => RefVal::Gap,
            RefVal::Conflict => RefVal::Conflict,
        }
    }
    fn and(self, rhs: Self) -> Self {
        use RefVal::*;
        match (self, rhs) {
            (False, _) | (_, False) => False,
            (True, True) => True,
            (Conflict, _) | (_, Conflict) => Conflict,
            _ => Gap,
        }
    }
    fn or(self, rhs: Self) -> Self {
        self.not().and(rhs.not()).not()
    }
    fn strip_conflict(self) -> Self {
        match self {
            RefVal::Conflict => RefVal::Gap,
            other => other,
        }
    }
    fn outcome_idx(self) -> usize {
        match self {
            RefVal::True => 0,
            RefVal::False => 1,
            RefVal::Gap => 2,
            RefVal::Conflict => 3,
        }
    }
}

fn ref_eval_formula(f: &Formula, env: &[RefVal]) -> RefVal {
    match f {
        Const(true) => RefVal::True,
        Const(false) => RefVal::False,
        Var(i) => env[*i],
        Not(x) => ref_eval_formula(x, env).not(),
        And(xs) => xs
            .iter()
            .fold(RefVal::True, |acc, x| acc.and(ref_eval_formula(x, env))),
        Or(xs) => xs
            .iter()
            .fold(RefVal::False, |acc, x| acc.or(ref_eval_formula(x, env))),
    }
}

fn ref_evaluate_gate(g: &Gate, pin_vals: &[RefVal]) -> RefVal {
    let n = g.pins.len();
    let m = g.statements.len();
    // Phase 1: synchronous least fixed point of K3 truth (no conflict).
    let mut env: Vec<RefVal> = pin_vals
        .iter()
        .map(|v| v.strip_conflict())
        .chain(std::iter::repeat_n(RefVal::Gap, m))
        .collect();
    loop {
        let mut next = env.clone();
        for (i, f) in g.statements.iter().enumerate() {
            next[n + i] = ref_eval_formula(f, &env).strip_conflict();
        }
        if next == env {
            break;
        }
        env = next;
    }
    // Phase 2: synchronous least fixed point of conflict with truth fixed.
    for (i, &pv) in pin_vals.iter().enumerate() {
        env[i] = pv;
    }
    loop {
        let mut next = env.clone();
        for (i, f) in g.statements.iter().enumerate() {
            next[n + i] = ref_eval_formula(f, &env);
        }
        if next == env {
            break;
        }
        env = next;
    }
    env[n + g.target]
}

fn ref_count_worlds(g: &Gate, binary: bool) -> [u128; 4] {
    let n = g.pins.len();
    let radix = if binary { 2usize } else { 3usize };
    let mut counts = [0u128; 4];
    for mut w in 0..radix.pow(n as u32) {
        let mut pins = Vec::with_capacity(n);
        for p in &g.pins {
            let v = if binary {
                let b = w % 2;
                w /= 2;
                if b == 0 {
                    RefVal::False
                } else {
                    RefVal::True
                }
            } else {
                let t = w % 3;
                w /= 3;
                match t {
                    0 => RefVal::False,
                    2 => RefVal::True,
                    _ => {
                        if p.conflict {
                            RefVal::Conflict
                        } else {
                            RefVal::Gap
                        }
                    }
                }
            };
            pins.push(v);
        }
        counts[ref_evaluate_gate(g, &pins).outcome_idx()] += 1;
    }
    counts
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn range(&mut self, bound: usize) -> usize {
        (self.next() >> 16) as usize % bound
    }
    fn coin(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }
}

fn random_gate(rng: &mut Rng, n_pins: usize) -> Gate {
    let mut pins = Vec::with_capacity(n_pins);
    for i in 0..n_pins {
        let mut p = Pin::new(format!("p{i}"));
        p.conflict = rng.coin(1, 3);
        p.non_resurrecting = rng.coin(1, 3);
        pins.push(p);
    }
    let m = 2 + rng.range(6);
    let total_vars = n_pins + m;
    let mut stmts = Vec::with_capacity(m);
    for i in 0..m {
        let kind = rng.range(6);
        let f = match kind {
            // Attack cycle / negation link
            0 => Not(Box::new(Var(if rng.coin(2, 3) {
                n_pins + ((i + 1) % m)
            } else {
                rng.range(total_vars)
            }))),
            // Voter guard over 2-3 variables
            1 => {
                let k = 2 + rng.range(2);
                let vs: Vec<Formula> = (0..k).map(|_| Var(rng.range(total_vars))).collect();
                let mut xs: Vec<Formula> = vs
                    .iter()
                    .map(|v| Or(vec![v.clone(), Not(Box::new(v.clone()))]))
                    .collect();
                xs.push(Or(vs));
                And(xs)
            }
            // Conjunction of literals (including possible cycles & constants)
            2 => {
                let k = 1 + rng.range(3);
                let xs = (0..k)
                    .map(|_| {
                        if rng.coin(1, 8) {
                            Const(rng.coin(1, 2))
                        } else {
                            let v = Var(rng.range(total_vars));
                            if rng.coin(1, 2) {
                                Not(Box::new(v))
                            } else {
                                v
                            }
                        }
                    })
                    .collect();
                And(xs)
            }
            // Disjunction of literals
            3 => {
                let k = 1 + rng.range(3);
                let xs = (0..k)
                    .map(|_| {
                        let v = Var(rng.range(total_vars));
                        if rng.coin(1, 2) {
                            Not(Box::new(v))
                        } else {
                            v
                        }
                    })
                    .collect();
                Or(xs)
            }
            // Constant or pin-masked formula (exercises root shortcuts)
            4 => {
                if rng.coin(1, 3) {
                    Const(rng.coin(1, 2))
                } else {
                    And(vec![Var(rng.range(n_pins)), Var(rng.range(total_vars))])
                }
            }
            // Mixed And/Or with self or neighbor reference
            _ => Or(vec![
                Var(n_pins + ((i + m - 1) % m)),
                And(vec![
                    Var(rng.range(n_pins)),
                    Not(Box::new(Var(rng.range(total_vars)))),
                ]),
            ]),
        };
        stmts.push(f);
    }
    let target = rng.range(m);
    Gate::new(pins, stmts, target).unwrap()
}

#[test]
fn conflict_cycle_convergence_and_engine_agreement() {
    // Case A: 4-statement conflict oscillation gate.
    // Single-phase coupled iteration oscillated forever; two-phase converges
    // and agrees across STE, DD, and reference.
    let mut p0 = Pin::new("p0".into());
    p0.conflict = true;
    let osc = Gate::new(
        vec![p0.clone()],
        vec![
            Var(2),                                  // s0 = s1
            Or(vec![Var(3), And(vec![Var(0), Var(4)])]), // s1 = Or(s2, And(p0, s3))
            Var(1),                                  // s2 = s0
            And(vec![Const(false), Var(1)]),         // s3 = And(false, s0)
        ],
        0,
    )
    .unwrap();
    let expected = ref_count_worlds(&osc, false);
    assert_eq!(expected, [0, 0, 3, 0]);
    assert_eq!(ste::verify(&osc, 4096).unwrap().counts, expected);
    assert_eq!(ste::verify(&osc, 0).unwrap().counts, expected);

    // Case B: 2-statement spurious-conflict gate where index order vs SCC order
    // disagreed under single-phase coupled iteration.
    let spurious = Gate::new(
        vec![p0],
        vec![
            Or(vec![Var(1), And(vec![Var(0), Var(2)])]), // s0 = Or(s0, And(p0, s1))
            Const(false),                                // s1 = false
        ],
        0,
    )
    .unwrap();
    let expected = ref_count_worlds(&spurious, false);
    assert_eq!(expected, [0, 0, 3, 0]);
    assert_eq!(ste::verify(&spurious, 4096).unwrap().counts, expected);
    assert_eq!(ste::verify(&spurious, 0).unwrap().counts, expected);
}

#[test]
fn v2_provenance_and_v1_backwards_compat() {
    // 1. scry-gate/1 remains readable and hash-valid.
    let v1 = Gate::single(2, And(vec![Var(0), Var(1)]));
    assert_eq!(v1.format, "scry-gate/1");
    assert!(v1.provenance.is_none());
    let v1_bytes = serde_json::to_vec(&v1).unwrap();
    assert!(!String::from_utf8_lossy(&v1_bytes).contains("provenance"));
    let v1_parsed = Gate::parse(&v1_bytes).unwrap();
    assert_eq!(v1_parsed.gate_hash, v1.gate_hash);

    // 2. Crystallized gates emit scry-gate/2 with provenance covered by gate_hash.
    let p_hole = scry_core::parse_scry_trace_json(
        "hole",
        r#"{"format":"scry-trace/1","nodes":[{"id":"bad","meta":{"quote_verified":false}},{"id":"ok"},{"id":"h","kind":"Hole"}],"links":[{"from":"bad","to":"h"},{"from":"ok","to":"h"}]}"#,
    )
    .unwrap();
    let g_hole = crystallize_strand_to_gate(&p_hole).unwrap();
    assert_eq!(g_hole.format, "scry-gate/2");
    let prov = g_hole.provenance.as_ref().unwrap();
    assert_eq!(prov.target_selection, TargetSelection::LastRetainedHole);
    assert_eq!(prov.target_node_id, "h");
    assert_eq!(
        prov.rejected_refs_as_false,
        vec![RejectedRef {
            statement: 1,
            node_id: "bad".into(),
            role: "support".into(),
        }]
    );
    // Round-trip parse succeeds.
    let bytes = serde_json::to_vec(&g_hole).unwrap();
    assert_eq!(Gate::parse(&bytes).unwrap().gate_hash, g_hole.gate_hash);

    // Tampering with provenance breaks gate_hash.
    let mut doc = serde_json::to_value(&g_hole).unwrap();
    doc["provenance"]["rejected_refs_as_false"] = serde_json::json!([]);
    assert!(Gate::parse(&serde_json::to_vec(&doc).unwrap()).is_err());

    let mut doc2 = serde_json::to_value(&g_hole).unwrap();
    doc2["provenance"]["target_selection"] = serde_json::json!("last_retained_node");
    assert!(Gate::parse(&serde_json::to_vec(&doc2).unwrap()).is_err());

    // 3. TargetSelection::LastRetainedQed and TargetSelection::LastRetainedNode.
    let p_qed = scry_core::parse_scry_trace_json(
        "qed",
        r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b","kind":"Qed"}],"links":[{"from":"a","to":"b"}]}"#,
    )
    .unwrap();
    assert_eq!(
        crystallize_strand_to_gate(&p_qed)
            .unwrap()
            .provenance
            .unwrap()
            .target_selection,
        TargetSelection::LastRetainedQed
    );

    let p_node = scry_core::parse_scry_trace_json(
        "node",
        r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b"}],"links":[{"from":"a","to":"b"}]}"#,
    )
    .unwrap();
    assert_eq!(
        crystallize_strand_to_gate(&p_node)
            .unwrap()
            .provenance
            .unwrap()
            .target_selection,
        TargetSelection::LastRetainedNode
    );
}

#[test]
fn varied_input_cross_check() {
    let mut rng = Rng(0x5c29_cafe_beef_1234);

    // Part A1: 200 random small gates (1..=6 pins): full 3-way check
    // (STE lane sweep vs DD vs from-scratch reference evaluator), ternary + binary.
    let mut tested_gates = 0usize;
    for idx in 0..200 {
        let n = 1 + (idx % 6);
        let g = random_gate(&mut rng, n);
        let ref_t = ref_count_worlds(&g, false);
        let ste_t = ste::verify(&g, 4096).unwrap().counts;
        let dd_t = ste::verify(&g, 0).unwrap().counts;
        assert_eq!(ste_t, ref_t, "ternary STE != ref on gate {idx} ({g:?})");
        assert_eq!(dd_t, ref_t, "ternary DD != ref on gate {idx} ({g:?})");

        let ref_b = ref_count_worlds(&g, true);
        let ste_b = ste::boolean(&g, 4096).unwrap().counts;
        let dd_b = ste::boolean(&g, 0).unwrap().counts;
        assert_eq!(ste_b, ref_b, "binary STE != ref on gate {idx} ({g:?})");
        assert_eq!(dd_b, ref_b, "binary DD != ref on gate {idx} ({g:?})");
        tested_gates += 1;
    }

    // Part A2: 20 random 7..=10 pin gates: cross-check STE vs DD + spot-check
    // 32 random worlds against the reference evaluator.
    for idx in 0..20 {
        let n = 7 + (idx % 4);
        let g = random_gate(&mut rng, n);
        let ste_t = ste::verify(&g, 4096).unwrap().counts;
        let dd_t = ste::verify(&g, 0).unwrap().counts;
        assert_eq!(ste_t, dd_t, "ternary STE != DD on {n}-pin gate {idx}");
        let ste_b = ste::boolean(&g, 4096).unwrap().counts;
        let dd_b = ste::boolean(&g, 0).unwrap().counts;
        assert_eq!(ste_b, dd_b, "binary STE != DD on {n}-pin gate {idx}");

        for _ in 0..32 {
            let mut ref_pins = Vec::with_capacity(n);
            let mut rail_pins = Vec::with_capacity(n);
            for p in &g.pins {
                match rng.range(3) {
                    0 => {
                        ref_pins.push(RefVal::False);
                        rail_pins.push(FALSE);
                    }
                    2 => {
                        ref_pins.push(RefVal::True);
                        rail_pins.push(TRUE);
                    }
                    _ => {
                        if p.conflict {
                            ref_pins.push(RefVal::Conflict);
                            rail_pins.push(CONFLICT);
                        } else {
                            ref_pins.push(RefVal::Gap);
                            rail_pins.push(GAP);
                        }
                    }
                }
            }
            let r = ref_evaluate_gate(&g, &ref_pins).outcome_idx();
            let v = g.evaluate(&rail_pins).unwrap();
            let got = if v.yes != 0 {
                0
            } else if v.no != 0 {
                1
            } else if v.conflict != 0 {
                3
            } else {
                2
            };
            assert_eq!(got, r, "spot-check mismatch on {n}-pin gate {idx}");
        }
        tested_gates += 1;
    }
    assert_eq!(tested_gates, 220);

    // Part B: Root-shortcut checks with conflict pins (constant true/false & non-constant).
    for c_val in [true, false] {
        let mut p0 = Pin::new("p0".into());
        p0.conflict = true;
        let mut p1 = Pin::new("p1".into());
        p1.conflict = true;
        let g = Gate::new(vec![p0, p1], vec![Const(c_val)], 0).unwrap();
        let ref_t = ref_count_worlds(&g, false);
        assert_eq!(ste::verify(&g, 4096).unwrap().counts, ref_t);
        assert_eq!(ste::verify(&g, 0).unwrap().counts, ref_t);
        let ref_b = ref_count_worlds(&g, true);
        assert_eq!(ste::boolean(&g, 4096).unwrap().counts, ref_b);
        assert_eq!(ste::boolean(&g, 0).unwrap().counts, ref_b);
    }

    // Part C: 60 varied random scry-trace/1 inputs crystallized through
    // crystallize_strand_to_gate (which also runs translation validation) and
    // cross-checked across STE, DD, and the reference evaluator.
    for idx in 0..60 {
        let n_nodes = 3 + rng.range(5);
        let n_outposts = rng.range(3);
        let mut outposts = Vec::new();
        for o in 0..n_outposts {
            let mut obj = serde_json::json!({
                "id": format!("o{o}"),
                "non_resurrecting": rng.coin(1, 2),
            });
            if rng.coin(1, 4) {
                obj["conflict"] = serde_json::json!(true);
            }
            outposts.push(obj);
        }
        let mut nodes = Vec::new();
        for i in 0..n_nodes {
            let mut obj = serde_json::json!({"id": format!("n{i}")});
            if i + 1 == n_nodes {
                let k = rng.range(3);
                if k == 0 {
                    obj["kind"] = serde_json::json!("Qed");
                } else if k == 1 {
                    obj["kind"] = serde_json::json!("Hole");
                }
            } else if rng.coin(1, 7) {
                obj["meta"] = serde_json::json!({"quote_verified": false});
            }
            if n_outposts > 0 && rng.coin(1, 3) {
                obj["tethers"] = serde_json::json!([format!("o{}", rng.range(n_outposts))]);
            }
            nodes.push(obj);
        }
        let mut links = Vec::new();
        let n_links = 2 + rng.range(n_nodes * 2);
        for _ in 0..n_links {
            let a = rng.range(n_nodes);
            let b = rng.range(n_nodes);
            if a == b {
                continue;
            }
            let style = if rng.coin(1, 2) {
                "supports"
            } else {
                "opposes"
            };
            links.push(serde_json::json!({
                "from": format!("n{a}"),
                "to": format!("n{b}"),
                "style": style,
            }));
        }
        let trace = serde_json::json!({
            "format": "scry-trace/1",
            "nodes": nodes,
            "outposts": outposts,
            "links": links,
        });
        let strand = scry_core::parse_scry_trace_json("rand", &trace.to_string()).unwrap();
        let g = crystallize_strand_to_gate(&strand).unwrap();
        assert_eq!(g.format, "scry-gate/2");
        assert!(g.provenance.is_some());
        if g.pins.len() <= 6 {
            let ref_t = ref_count_worlds(&g, false);
            assert_eq!(
                ste::verify(&g, 4096).unwrap().counts,
                ref_t,
                "trace {idx} STE != ref"
            );
            assert_eq!(
                ste::verify(&g, 0).unwrap().counts,
                ref_t,
                "trace {idx} DD != ref"
            );
        } else {
            assert_eq!(
                ste::verify(&g, 4096).unwrap().counts,
                ste::verify(&g, 0).unwrap().counts,
                "trace {idx} STE != DD"
            );
        }
    }
}

// =========================================================================
// Independent brute-force cut-set & prime-implicant computation for fixtures
// =========================================================================
fn brute_force_cuts(g: &Gate, cap: usize) -> Vec<Vec<String>> {
    let n = g.pins.len();
    if ref_evaluate_gate(g, &vec![RefVal::True; n]) != RefVal::True {
        return vec![];
    }
    let mut all_cuts: Vec<u32> = Vec::new();
    for mask in 1u32..(1u32 << n) {
        if (mask.count_ones() as usize) > cap {
            continue;
        }
        let pins: Vec<RefVal> = (0..n)
            .map(|i| {
                if (mask >> i) & 1 != 0 {
                    if g.pins[i].non_resurrecting {
                        RefVal::Gap
                    } else {
                        RefVal::False
                    }
                } else {
                    RefVal::True
                }
            })
            .collect();
        if ref_evaluate_gate(g, &pins) != RefVal::True {
            all_cuts.push(mask);
        }
    }
    // Keep only inclusion-minimal masks.
    let mut minimal = Vec::new();
    for &m in &all_cuts {
        if !all_cuts.iter().any(|&sub| sub != m && (sub & m) == sub) {
            let mut ids: Vec<String> = (0..n)
                .filter(|&i| (m >> i) & 1 != 0)
                .map(|i| g.pins[i].id.clone())
                .collect();
            ids.sort();
            minimal.push(ids);
        }
    }
    minimal.sort();
    minimal
}

fn brute_force_permits(g: &Gate, cap: usize) -> Vec<Vec<String>> {
    let n = g.pins.len();
    // Precompute Boolean truth table via reference evaluator.
    let tt: Vec<bool> = (0..(1usize << n))
        .map(|bits| {
            let pins: Vec<RefVal> = (0..n)
                .map(|i| {
                    if (bits >> i) & 1 != 0 {
                        RefVal::True
                    } else {
                        RefVal::False
                    }
                })
                .collect();
            ref_evaluate_gate(g, &pins) == RefVal::True
        })
        .collect();

    // Each pin in a cube is 0 = don't-care, 1 = +pin, 2 = -pin.
    let mut implicants: Vec<Vec<u8>> = Vec::new();
    for mut code in 0..3usize.pow(n as u32) {
        let mut cube = Vec::with_capacity(n);
        let mut size = 0;
        for _ in 0..n {
            let v = (code % 3) as u8;
            code /= 3;
            if v != 0 {
                size += 1;
            }
            cube.push(v);
        }
        if size > cap {
            continue;
        }
        let ok = (0..(1usize << n)).all(|bits| {
            let matches = (0..n).all(|i| match cube[i] {
                1 => (bits >> i) & 1 == 1,
                2 => (bits >> i) & 1 == 0,
                _ => true,
            });
            !matches || tt[bits]
        });
        if ok {
            implicants.push(cube);
        }
    }
    // Keep only inclusion-minimal (prime) cubes.
    let mut primes = Vec::new();
    for c in &implicants {
        let subsumed = implicants.iter().any(|other| {
            other != c
                && other
                    .iter()
                    .zip(c)
                    .all(|(&o, &x)| o == 0 || o == x)
        });
        if !subsumed {
            let mut names: Vec<String> = (0..n)
                .filter_map(|i| match c[i] {
                    1 => Some(format!("+{}", g.pins[i].id)),
                    2 => Some(format!("-{}", g.pins[i].id)),
                    _ => None,
                })
                .collect();
            names.sort();
            primes.push(names);
        }
    }
    primes.sort();
    primes
}

#[test]
fn cut_set_and_permit_fixtures() {
    // 1. Conjunction: p0 & p1 & p2
    let conj = Gate::single(3, And(vec![Var(0), Var(1), Var(2)]));
    assert_eq!(conj.cuts(4).unwrap(), vec![vec!["p0"], vec!["p1"], vec!["p2"]]);
    assert_eq!(conj.permits(4).unwrap(), vec![vec!["+p0", "+p1", "+p2"]]);

    // 2. Disjunction: p0 | p1 | p2
    let disj = Gate::single(3, Or(vec![Var(0), Var(1), Var(2)]));
    assert_eq!(disj.cuts(4).unwrap(), vec![vec!["p0", "p1", "p2"]]);
    assert_eq!(disj.permits(4).unwrap(), vec![vec!["+p0"], vec!["+p1"], vec!["+p2"]]);

    // 3. 2-of-3 Majority: (p0 & p1) | (p1 & p2) | (p0 & p2)
    let maj = Gate::single(
        3,
        Or(vec![
            And(vec![Var(0), Var(1)]),
            And(vec![Var(1), Var(2)]),
            And(vec![Var(0), Var(2)]),
        ]),
    );
    assert_eq!(
        maj.cuts(4).unwrap(),
        vec![vec!["p0", "p1"], vec!["p0", "p2"], vec!["p1", "p2"]]
    );
    assert_eq!(
        maj.permits(4).unwrap(),
        vec![vec!["+p0", "+p1"], vec!["+p0", "+p2"], vec!["+p1", "+p2"]]
    );

    // 4. Series-parallel: (a | b) & (c | d)
    let sp = Gate::new(
        ["a", "b", "c", "d"].map(|s| Pin::new(s.into())).to_vec(),
        vec![And(vec![Or(vec![Var(0), Var(1)]), Or(vec![Var(2), Var(3)])])],
        0,
    )
    .unwrap();
    assert_eq!(sp.cuts(4).unwrap(), vec![vec!["a", "b"], vec!["c", "d"]]);
    assert_eq!(
        sp.permits(4).unwrap(),
        vec![
            vec!["+a", "+c"],
            vec!["+a", "+d"],
            vec!["+b", "+c"],
            vec!["+b", "+d"],
        ]
    );

    // 5. Blocker with unlatched vs latched pin:
    // 5a. approve & !freeze (all-affirmed does not permit -> empty cuts)
    let blocker = Gate::new(
        ["approve", "freeze"].map(|s| Pin::new(s.into())).to_vec(),
        vec![And(vec![Var(0), Not(Box::new(Var(1)))])],
        0,
    )
    .unwrap();
    assert!(blocker.cuts(4).unwrap().is_empty());
    assert_eq!(blocker.permits(4).unwrap(), vec![vec!["+approve", "-freeze"]]);

    // 5b. a | !b with b unlatched vs latched
    for latched in [false, true] {
        let mut b = Pin::new("b".into());
        b.non_resurrecting = latched;
        let g = Gate::new(
            vec![Pin::new("a".into()), b],
            vec![Or(vec![Var(0), Not(Box::new(Var(1)))])],
            0,
        )
        .unwrap();
        assert_eq!(g.cuts(4).unwrap(), vec![vec!["a"]]);
        assert_eq!(g.permits(4).unwrap(), vec![vec!["+a"], vec!["-b"]]);
    }

    // 6. The Accuracy Mirage (summonr-wave3-tycho-exp39-0001):
    // A gate whose permit relies on a proxy_metric that can be true while
    // real_property is false. permits() must expose ["+proxy_metric"] as
    // sufficient on its own.
    let mirage = Gate::new(
        ["proxy_metric", "real_property", "audit_signed"]
            .map(|s| Pin::new(s.into()))
            .to_vec(),
        vec![Or(vec![Var(0), And(vec![Var(1), Var(2)])])],
        0,
    )
    .unwrap();
    let mirage_permits = mirage.permits(4).unwrap();
    assert!(
        mirage_permits.contains(&vec!["+proxy_metric".to_string()]),
        "Accuracy Mirage: permits() must expose proxy_metric alone: {mirage_permits:?}"
    );
    assert_eq!(
        mirage_permits,
        vec![
            vec!["+audit_signed", "+real_property"],
            vec!["+proxy_metric"],
        ]
    );
    assert_eq!(
        mirage.cuts(4).unwrap(),
        vec![
            vec!["audit_signed", "proxy_metric"],
            vec!["proxy_metric", "real_property"],
        ]
    );

    // 7. Brute-force independent cross-check of cuts() and permits() across 40
    // varied random gates (2..=5 pins, including latched pins, negations, cycles).
    let mut rng = Rng(0xc075_fade_0001_9999);
    for idx in 0..40 {
        let n = 2 + (idx % 4);
        let g = random_gate(&mut rng, n);
        let cap = 4;
        assert_eq!(
            g.cuts(cap).unwrap(),
            brute_force_cuts(&g, cap),
            "cuts mismatch on random gate {idx}"
        );
        assert_eq!(
            g.permits(cap).unwrap(),
            brute_force_permits(&g, cap),
            "permits mismatch on random gate {idx}"
        );
    }
}

fn rehash_gate_json(doc: &mut serde_json::Value) -> Vec<u8> {
    let mut for_hash = doc.clone();
    for_hash.as_object_mut().unwrap().remove("gate_hash");
    let h = canonical_json_hash(&for_hash);
    doc["gate_hash"] = serde_json::Value::String(h);
    serde_json::to_vec(doc).unwrap()
}

#[test]
fn m1_source_trace_digest_and_verify_against_strand() {
    let trace_raw = r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"q","meta":{"quarantined":true}},{"id":"b"},{"id":"g","kind":"Qed"}],"links":[{"from":"a","to":"g"},{"from":"q","to":"b"},{"from":"b","to":"g","style":"opposes"}]}"#;
    let trace_reordered = r#"{
        "links": [
            {"to": "g", "from": "a"},
            {"to": "b", "from": "q"},
            {"style": "opposes", "to": "g", "from": "b"}
        ],
        "nodes": [
            {"id": "a"},
            {"meta": {"quarantined": true}, "id": "q"},
            {"id": "b"},
            {"kind": "Qed", "id": "g"}
        ],
        "format": "scry-trace/1"
    }"#;
    let p = scry_core::parse_scry_trace_json("t", trace_raw).unwrap();
    let p_reordered = scry_core::parse_scry_trace_json("t2", trace_reordered).unwrap();
    let g = crystallize_strand_to_gate(&p).unwrap();

    // Canonical source-trace digest is stored in provenance and invariant to whitespace/key order.
    let expected_digest =
        canonical_json_hash(&serde_json::from_str::<serde_json::Value>(trace_raw).unwrap());
    let prov = g.provenance.as_ref().unwrap();
    assert_eq!(prov.source_trace_digest, expected_digest);
    assert_eq!(source_trace_digest(&p_reordered), expected_digest);

    // Unmodified gate verifies against both the original and key-reordered trace.
    assert!(verify_gate_against_strand(&g, &p).is_ok());
    assert!(verify_gate_against_strand(&g, &p_reordered).is_ok());

    // Tamper statements[2] -> Const(true) and recompute gate_hash (Bandit Bob's t1 attack).
    // Gate::parse succeeds (integrity only), but verify_gate_against_strand must reject it.
    let mut t1_doc = serde_json::to_value(&g).unwrap();
    t1_doc["statements"][2] = serde_json::json!({"Const": true});
    let t1_bytes = rehash_gate_json(&mut t1_doc);
    let t1 = Gate::parse(&t1_bytes).unwrap();
    let err = verify_gate_against_strand(&t1, &p).unwrap_err();
    assert!(
        err.contains("witness world {"),
        "expected translation validation witness error, got: {err}"
    );

    // Rewrite provenance.target_node_id (keeping rejected_refs_as_false valid) and rehash:
    // verify_gate_against_strand must fail.
    let mut prov_doc = serde_json::to_value(&g).unwrap();
    prov_doc["provenance"]["target_node_id"] = serde_json::json!("a");
    let prov_bytes = rehash_gate_json(&mut prov_doc);
    let prov_tampered = Gate::parse(&prov_bytes).unwrap();
    assert!(verify_gate_against_strand(&prov_tampered, &p).is_err());

    // Verifying against a modified trace fails with source trace digest mismatch.
    let other_trace = scry_core::parse_scry_trace_json(
        "other",
        r#"{"format":"scry-trace/1","title":"altered","nodes":[{"id":"a"},{"id":"q","meta":{"quarantined":true}},{"id":"b"},{"id":"g","kind":"Qed"}],"links":[{"from":"a","to":"g"},{"from":"q","to":"b"},{"from":"b","to":"g","style":"opposes"}]}"#,
    )
    .unwrap();
    let err = verify_gate_against_strand(&g, &other_trace).unwrap_err();
    assert!(
        err.contains("source trace digest mismatch"),
        "expected digest mismatch error, got: {err}"
    );

    // Downgrading v2 -> v1 (strip provenance, change format, rehash) fails verify_gate_against_strand.
    let mut v1_doc = serde_json::to_value(&g).unwrap();
    v1_doc["format"] = serde_json::json!("scry-gate/1");
    v1_doc.as_object_mut().unwrap().remove("provenance");
    let v1_bytes = rehash_gate_json(&mut v1_doc);
    let v1 = Gate::parse(&v1_bytes).unwrap();
    let err = verify_gate_against_strand(&v1, &p).unwrap_err();
    assert!(
        err.contains("scry-gate/2"),
        "expected v2 format requirement error, got: {err}"
    );
}

#[test]
fn m1_rewritten_provenance_fails_validate() {
    let trace_raw = r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"q","meta":{"quarantined":true}},{"id":"b"},{"id":"g","kind":"Qed"}],"links":[{"from":"a","to":"g"},{"from":"q","to":"b"},{"from":"b","to":"g","style":"opposes"}]}"#;
    let p = scry_core::parse_scry_trace_json("t", trace_raw).unwrap();
    let g = crystallize_strand_to_gate(&p).unwrap();

    // 1. Bandit Bob's t7: clearing rejected_refs_as_false while statements[1] still has
    // And([Const(false)]) must fail validate even after rehashing.
    let mut t7 = serde_json::to_value(&g).unwrap();
    t7["provenance"]["target_node_id"] = serde_json::json!("a");
    t7["provenance"]["rejected_refs_as_false"] = serde_json::json!([]);
    let err = Gate::parse(&rehash_gate_json(&mut t7)).unwrap_err();
    assert!(
        err.contains("Const(false) count mismatch"),
        "expected Const(false) count mismatch, got: {err}"
    );

    // 2. Changing rejected_refs_as_false role from "support" to "attack" (rehashed) fails validate.
    let mut bad_role = serde_json::to_value(&g).unwrap();
    bad_role["provenance"]["rejected_refs_as_false"][0]["role"] = serde_json::json!("attack");
    assert!(Gate::parse(&rehash_gate_json(&mut bad_role)).is_err());

    // 3. Duplicating a rejected_refs_as_false entry (2 entries for 1 Const(false)) fails validate.
    let mut dup_ref = serde_json::to_value(&g).unwrap();
    let entry = dup_ref["provenance"]["rejected_refs_as_false"][0].clone();
    dup_ref["provenance"]["rejected_refs_as_false"]
        .as_array_mut()
        .unwrap()
        .push(entry);
    assert!(Gate::parse(&rehash_gate_json(&mut dup_ref)).is_err());

    // 4. Changing statements[1] from And([Const(false)]) to And([Const(true)]) while keeping
    // rejected_refs_as_false (rehashed) fails validate.
    let mut flipped_stmt = serde_json::to_value(&g).unwrap();
    flipped_stmt["statements"][1] = serde_json::json!({"And": [{"Const": true}]});
    assert!(Gate::parse(&rehash_gate_json(&mut flipped_stmt)).is_err());

    // 5. Fabricating a rejected_refs_as_false entry on statement 0 (which has no Const(false))
    // fails validate.
    let mut fab_ref = serde_json::to_value(&g).unwrap();
    fab_ref["provenance"]["rejected_refs_as_false"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "statement": 0,
            "node_id": "phantom",
            "role": "support"
        }));
    assert!(Gate::parse(&rehash_gate_json(&mut fab_ref)).is_err());

    // 6. Invalid source_trace_digest (not 64 lowercase hex) fails validate.
    let mut bad_digest = serde_json::to_value(&g).unwrap();
    bad_digest["provenance"]["source_trace_digest"] = serde_json::json!("not-a-sha256");
    assert!(Gate::parse(&rehash_gate_json(&mut bad_digest)).is_err());

    // 7. A trace combining an absent node (top-level Const(false)) and a rejected support
    // (And([Const(false)])) must still validate cleanly.
    let p_combo = scry_core::parse_scry_trace_json(
        "combo",
        r#"{"format":"scry-trace/1","nodes":[{"id":"dead","dead_end":true},{"id":"q","meta":{"quarantined":true}},{"id":"b"},{"id":"g","kind":"Qed"}],"links":[{"from":"q","to":"b"},{"from":"b","to":"g","style":"opposes"},{"from":"dead","to":"g","style":"opposes"}]}"#,
    )
    .unwrap();
    let g_combo = crystallize_strand_to_gate(&p_combo).unwrap();
    assert!(Gate::parse(&serde_json::to_vec(&g_combo).unwrap()).is_ok());
}

#[test]
fn l2_v1_with_provenance_and_v2_without_provenance_rejected() {
    let p = scry_core::parse_scry_trace_json(
        "l2",
        r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"g","kind":"Qed"}],"links":[{"from":"a","to":"g"}]}"#,
    )
    .unwrap();
    let v2 = crystallize_strand_to_gate(&p).unwrap();

    // 1. Negative parse test: v1 header carrying a provenance object (even with valid recomputed
    // gate_hash) must be rejected.
    let mut v1_with_prov = serde_json::to_value(&v2).unwrap();
    v1_with_prov["format"] = serde_json::json!("scry-gate/1");
    let err = Gate::parse(&rehash_gate_json(&mut v1_with_prov)).unwrap_err();
    assert!(
        err.contains("bad gate header"),
        "expected bad gate header error, got: {err}"
    );

    // 2. Negative parse test: v2 header omitting provenance (even rehashed) must be rejected.
    let mut v2_no_prov = serde_json::to_value(&v2).unwrap();
    v2_no_prov.as_object_mut().unwrap().remove("provenance");
    assert!(Gate::parse(&rehash_gate_json(&mut v2_no_prov)).is_err());

    // 3. Unknown format version scry-gate/3 must be rejected.
    let mut v3 = serde_json::to_value(&v2).unwrap();
    v3["format"] = serde_json::json!("scry-gate/3");
    assert!(Gate::parse(&rehash_gate_json(&mut v3)).is_err());

    // 4. Unrehashed v2 -> v1 downgrade (format changed and provenance stripped) fails hash check.
    let mut unrehashed_downgrade = serde_json::to_value(&v2).unwrap();
    unrehashed_downgrade["format"] = serde_json::json!("scry-gate/1");
    unrehashed_downgrade
        .as_object_mut()
        .unwrap()
        .remove("provenance");
    assert!(Gate::parse(&serde_json::to_vec(&unrehashed_downgrade).unwrap()).is_err());
}

#[test]
fn l3_outpost_prefix_collisions_nfc_and_v1_compat() {
    // 1. Outpost named "node:a" no longer collides with node "a" because outposts are prefixed
    // with "outpost:".
    let p_no_collision = scry_core::parse_scry_trace_json(
        "outpost-vs-node",
        r#"{"format":"scry-trace/1","outposts":[{"id":"node:a"}],"nodes":[{"id":"a"},{"id":"x","tethers":["node:a"]},{"id":"g","kind":"Qed"}],"links":[{"from":"a","to":"g"},{"from":"x","to":"g"}]}"#,
    )
    .unwrap();
    let g_ok = crystallize_strand_to_gate(&p_no_collision).unwrap();
    let pin_ids: Vec<&str> = g_ok.pins.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(pin_ids, vec!["outpost:node:a", "node:a"]);

    // 2. Standard outpost pin gets "outpost:" prefix.
    let p_lease = scry_core::parse_scry_trace_json(
        "lease",
        r#"{"format":"scry-trace/1","outposts":[{"id":"lease"}],"nodes":[{"id":"x","tethers":["lease"]},{"id":"g","kind":"Qed"}],"links":[{"from":"x","to":"g"}]}"#,
    )
    .unwrap();
    let g_lease = crystallize_strand_to_gate(&p_lease).unwrap();
    assert_eq!(g_lease.pins[0].id, "outpost:lease");

    // 3. Direct duplicate pin IDs report the colliding ID in the error.
    let dup_err = Gate::new(
        vec![Pin::new("dup_pin".into()), Pin::new("dup_pin".into())],
        vec![Var(0)],
        0,
    )
    .unwrap_err();
    assert!(
        dup_err.contains("dup_pin"),
        "expected colliding pin id in error, got: {dup_err}"
    );

    // 4. Unicode NFC-equivalent pin IDs (NFC "café" vs NFD "cafe\u{0301}") are rejected
    // both during crystallization and in Gate::new / Gate::parse.
    let p_nfc = scry_core::parse_scry_trace_json(
        "nfc",
        "{\"format\":\"scry-trace/1\",\"nodes\":[{\"id\":\"caf\\u00e9\"},{\"id\":\"cafe\\u0301\"},{\"id\":\"g\",\"kind\":\"Qed\"}],\"links\":[{\"from\":\"caf\\u00e9\",\"to\":\"g\"},{\"from\":\"cafe\\u0301\",\"to\":\"g\",\"style\":\"opposes\"}]}",
    )
    .unwrap();
    let nfc_err = crystallize_strand_to_gate(&p_nfc).unwrap_err();
    assert!(
        nfc_err.contains("NFC") && nfc_err.contains("node:caf"),
        "expected NFC collision error naming pins, got: {nfc_err}"
    );

    let p_outpost_nfc = scry_core::parse_scry_trace_json(
        "outpost-nfc",
        "{\"format\":\"scry-trace/1\",\"outposts\":[{\"id\":\"caf\\u00e9\"},{\"id\":\"cafe\\u0301\"}],\"nodes\":[{\"id\":\"x\",\"tethers\":[\"caf\\u00e9\"]},{\"id\":\"y\",\"tethers\":[\"cafe\\u0301\"]},{\"id\":\"g\",\"kind\":\"Qed\"}],\"links\":[{\"from\":\"x\",\"to\":\"g\"},{\"from\":\"y\",\"to\":\"g\"}]}",
    )
    .unwrap();
    let out_nfc_err = crystallize_strand_to_gate(&p_outpost_nfc).unwrap_err();
    assert!(
        out_nfc_err.contains("NFC") && out_nfc_err.contains("outpost:caf"),
        "expected outpost NFC collision error, got: {out_nfc_err}"
    );

    let direct_nfc_err = Gate::new(
        vec![
            Pin::new("caf\u{00e9}".into()),
            Pin::new("cafe\u{0301}".into()),
        ],
        vec![And(vec![Var(0), Not(Box::new(Var(1)))])],
        0,
    )
    .unwrap_err();
    assert!(
        direct_nfc_err.contains("NFC"),
        "expected NFC collision error, got: {direct_nfc_err}"
    );

    // 5. Existing scry-gate/1 files with unprefixed outpost pin IDs remain readable and keep
    // their exact v1 gate_hash unchanged.
    let v1_legacy = Gate::new(vec![Pin::new("lease".into())], vec![Var(0)], 0).unwrap();
    let v1_json = serde_json::to_vec(&v1_legacy).unwrap();
    let v1_parsed = Gate::parse(&v1_json).unwrap();
    assert_eq!(v1_parsed.format, "scry-gate/1");
    assert_eq!(v1_parsed.pins[0].id, "lease");
    assert_eq!(v1_parsed.gate_hash, v1_legacy.gate_hash);
    assert!(v1_parsed.provenance.is_none());
}
