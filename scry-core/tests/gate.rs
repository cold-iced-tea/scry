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
                let v = g.evaluate(&pins);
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
        assert_eq!(g.evaluate(&vec![GAP; k]).yes, 0);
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
    assert_eq!(g.evaluate(&[TRUE]).no, !0);
    assert_eq!(g.evaluate(&[FALSE]).yes, !0);
    assert_eq!(
        g.evaluate(&[g.pins[0].drive(&[], true)]).project_k3(),
        (0, 0)
    );
    assert!(g.hazards().is_empty());
}
