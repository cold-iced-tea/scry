use scry_core::{terrain::projection, *};
use serde_json::json;

fn paradox() -> ProofStrand {
    parse_scry_trace_json(
        "paradox",
        include_str!("../../examples/constellation-paradox.scry-trace.json"),
    )
    .unwrap()
}

#[test]
fn dag_descends_and_has_no_circulation() {
    let runs = demo_constellation_ensemble();
    let field = compute_phase_field(&runs[..22]);
    assert_eq!(field.mode, FloorMode::HodgeTerrain);
    assert_eq!(field.mode.next().next(), FloorMode::Ashby2D);
    let t = &field.terrain;
    assert!(t.cells.iter().all(|s| s.curl_density < 1e-6));
    assert!(t.harmonic_norm < 1e-5);
    let path = projection(&runs[0]);
    for pair in path.windows(2) {
        assert!(t.sample(pair[0]).potential_phi > t.sample(pair[1]).potential_phi);
    }
    let [x, z] = *path.last().unwrap();
    assert!(t.floor(x, z) < PLAIN_Y);
    assert!(!t.sample([-1200., -900.]).active);
}

#[test]
fn condorcet_peak_and_all_minimum_breaks() {
    let p = paradox();
    let t = Terrain::compute(&[p.clone(), p.clone()]);
    let path = projection(&p);
    let center = t.sample(path[14]);
    assert!(center.curl_density > 0.9 && center.height > 0.);
    assert!(t.sample(path[0]).curl_density < 1e-6);
    let d = diagnose(&p);
    assert_eq!(d.hold_tie_breakers.len(), 1);
    let (gate, product) = &d.hold_tie_breakers[0];
    assert_eq!((*gate, product.total_combinations), (14, Some(3)));
    for (i, j) in [(11, 12), (12, 13), (13, 11)] {
        assert!(product.clauses[0]
            .alternatives
            .contains(&vec![Resolution::Edge(i, j)]));
    }
    assert!(d
        .resurrection_hazards
        .contains(&(Target::Outpost(0), vec![6])));
}

#[test]
fn seeded_two_cycle_and_permanently_rejected_anchors() {
    for meta in [
        json!({"quarantined":true}),
        json!({"status":"abstained"}),
        json!({"quote_verified":false}),
        json!({"arg_status":"pruned"}),
    ] {
        let doc = json!({"format":"scry-trace/1","outposts":[{"id":"log"},{"id":"bad"}],
            "nodes":[{"id":"defender","tethers":["log"]},{"id":"out","dead_end":true,"meta":{"arg_status":"out"}},
                     {"id":"other"},{"id":"bad","meta":meta,"tethers":["bad"]}],
            "links":[{"from":"defender","to":"out","style":"opposes"},
                     {"from":"out","to":"other","style":"opposes"},
                     {"from":"other","to":"out","style":"opposes"},
                     {"from":"bad","to":"out","style":"opposes"},
                     {"from":"defender","to":"bad","style":"opposes"}]});
        let p = parse_scry_trace_json("cycle", &doc.to_string()).unwrap();
        assert!(p.nodes[3].dead_end);
        assert!(p.links.iter().all(|l| l.from != 3 && l.to != 3));
        let d = diagnose(&p);
        assert!(d
            .resurrection_hazards
            .iter()
            .all(|(_, live)| !live.contains(&3)));
        // Losing both the external blocker and the competing voter reinstates OUT.
        let mut cf = CounterfactualState::default();
        cf.toggle_target(Target::Outpost(0));
        cf.toggle_target(Target::Node(2));
        let report = cf.evaluate(&p);
        assert!(report.resurrected_count > 0);
        assert_eq!(
            report.node_effects.get(&1),
            Some(&CounterfactualEffect::Resurrected)
        );
        assert!(!report.node_effects.contains_key(&3));
        let mut cycle = p.clone();
        cycle.links.remove(0);
        assert!(diagnose(&cycle)
            .resurrection_hazards
            .contains(&(Target::Node(2), vec![1])));
        let mut contingent = p;
        contingent.links.truncate(1);
        let mut cf = CounterfactualState::default();
        cf.toggle_target(Target::Outpost(0));
        assert_eq!(
            cf.evaluate(&contingent).node_effects.get(&1),
            Some(&CounterfactualEffect::Resurrected)
        );
    }
}

#[test]
fn pair_is_minimal_and_unknown_pins_require_both() {
    let p=parse_scry_trace_json("pair",&json!({"format":"scry-trace/1",
        "outposts":[{"id":"left"},{"id":"right"}],
        "nodes":[{"id":"a","tethers":["left"]},{"id":"b","tethers":["right"]},{"id":"blocker"},{"id":"q","kind":"Qed"},
        {"id":"x","meta":{"truth":"unknown"}},{"id":"y","meta":{"truth":"unknown"}},{"id":"h","kind":"Hole"}],
        "links":[{"from":"a","to":"blocker","style":"opposes"},{"from":"b","to":"blocker","style":"opposes"},
        {"from":"blocker","to":"q","style":"opposes"},{"from":"x","to":"h"},{"from":"y","to":"h"}]}).to_string()).unwrap();
    let d = diagnose(&p);
    let cut = &d.keystones.iter().find(|(v, _)| *v == 3).unwrap().1;
    assert_eq!(cut.clauses.len(), 2);
    assert_eq!(cut.total_combinations, Some(4));
    for i in 0..2 {
        assert!(cut
            .clauses
            .iter()
            .any(|c| c.alternatives.contains(&vec![Target::Node(i)])
                && c.alternatives.contains(&vec![Target::Outpost(i)])));
    }
    assert_eq!(d.hold_tie_breakers.len(), 1);
    let (h, set) = &d.hold_tie_breakers[0];
    assert_eq!(
        (*h, set.clauses.len(), set.total_combinations),
        (6, 2, Some(1))
    );
    assert!(set
        .atoms()
        .eq([Resolution::Pin(4), Resolution::Pin(5)].iter()));
}

#[test]
fn headless_contract() {
    let p = paradox();
    for (dom, compact) in [(true, false), (false, false), (false, true)] {
        let raw = digest::trace_export(&p, None, None, dom, compact, false);
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            v["format"],
            if dom { "scry-dom/1" } else { "scry-digest/1" }
        );
        assert!(v["active_step"]["crossed_separatrix"].is_boolean());
        if !compact {
            assert_eq!(v["step_fields"].as_array().unwrap().len(), 15);
            assert!(v["bays"][0]["potential_phi"].is_number());
        } else {
            assert_eq!(v["diagnostics"]["hold_tie_breakers"]["count"], 3);
        }
    }
}

#[test]
#[ignore = "release timing probe"]
fn timing() {
    let config = SiegeConfig::default();
    for (name, runs, proof) in [
        (
            "siege",
            generate_siege_ensemble(&config),
            generate_siege_active(&config),
        ),
        ("raft", generate_raft_ensemble(), generate_raft_livelock()),
        ("paradox", demo_constellation_ensemble(), paradox()),
    ] {
        let measure = |f: &dyn Fn()| {
            let mut samples: Vec<_> = (0..101)
                .map(|_| {
                    let start = std::time::Instant::now();
                    f();
                    start.elapsed()
                })
                .collect();
            samples.sort_unstable();
            (samples[50], samples[95])
        };
        eprintln!(
            "{name} median/p95 terrain {:?}, audit {:?}, full phase {:?}",
            measure(&|| {
                std::hint::black_box(Terrain::compute(&runs));
            }),
            measure(&|| {
                std::hint::black_box(diagnose(&proof));
            }),
            measure(&|| {
                std::hint::black_box(compute_phase_field(&runs));
            })
        );
    }
}

#[path = "../examples/pressure/fixture.rs"]
mod fixture;

#[test]
fn review_three_permutation_and_layout_invariance() {
    let mut runs = vec![];
    let mut shuffled = vec![];
    let mut seed = 34567u64;
    for i in (0..256).rev() {
        let mut doc = if i == 0 {
            fixture::trace(3, 192, 0, "held")
        } else {
            fixture::trace(
                1 + i % 5,
                72 + i * 17 % 121,
                i,
                ["proved", "held", "quarantined", "proved"][i % 4],
            )
        };
        runs.push(parse_scry_trace_json("a", &doc.to_string()).unwrap());
        let nodes = doc["nodes"].as_array_mut().unwrap();
        for j in (1..nodes.len()).rev() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            nodes.swap(j, (seed >> 16) as usize % (j + 1));
        }
        doc["links"].as_array_mut().unwrap().reverse();
        shuffled.push(parse_scry_trace_json("b", &doc.to_string()).unwrap());
    }
    shuffled[..255].reverse();
    let a = Terrain::compute(&runs);
    let p = shuffled.last().unwrap();
    let mut coords = projection(p);
    for (i, [x, z]) in coords.iter_mut().enumerate() {
        *x += (i * 43 % 237) as f32 - 118.;
        *z += (i * 17 % 129) as f32 - 64.;
    }
    let b = Terrain::interpolate(terrain::Hodge::compute(&shuffled), p, &coords);
    assert!(a
        .cells
        .iter()
        .zip(&b.cells)
        .any(|(s, t)| (s.height - t.height).abs() > 1.));
    let steps = |g: &terrain::Hodge, p: &ProofStrand| {
        p.identity
            .nodes
            .iter()
            .cloned()
            .zip(g.steps(p))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let expected = steps(&a.graph, runs.last().unwrap());
    let actual = steps(&b.graph, p);
    assert_eq!(expected.len(), 209);
    assert!(expected.values().any(|(s, _)| s.curl_density > 0.));
    let mut delta = 0f32;
    for (id, (s, cross)) in expected {
        let (t, moved) = actual[&id];
        assert_eq!(cross, moved);
        delta = delta
            .max((s.potential_phi - t.potential_phi).abs())
            .max((s.curl_density - t.curl_density).abs())
            .max((s.basin_fate_entropy - t.basin_fate_entropy).abs());
    }
    assert!(delta <= 1e-6);
    assert_eq!(a.graph.edges.len(), b.graph.edges.len());
    for (e, f) in a.graph.edges.iter().zip(&b.graph.edges) {
        assert_eq!(
            (&e.from, &e.to, e.crossed_separatrix),
            (&f.from, &f.to, f.crossed_separatrix)
        );
        assert!((e.circulation - f.circulation).abs() <= 1e-6);
    }
    eprintln!(
        "209 nodes, {} transitions, maximum scalar delta {delta}",
        a.graph.edges.len()
    );
}
