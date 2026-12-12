//! Generate a synthetic release-review incident and time the real core passes.
//! cargo run --release -p scry-core --example pressure -- /tmp/scry-pressure
use scry_core::{
    compute_phase_field, diagnose, layout_proof_with_clay, parse_scry_trace_json, Camera, FoldMode,
    Frame, ProofStrand, Resolution, Target,
};
use serde_json::Value;
use std::{fs, hint::black_box, path::PathBuf, time::Instant};

#[path = "pressure/fixture.rs"]
mod fixture;
use fixture::trace;

fn parse(doc: &Value) -> ProofStrand {
    parse_scry_trace_json("pressure", &doc.to_string()).unwrap()
}
fn median_ms<T>(f: impl Fn() -> T) -> f64 {
    let mut times: Vec<_> = (0..7)
        .map(|_| {
            let start = Instant::now();
            let value = black_box(f());
            let ms = start.elapsed().as_secs_f64() * 1000.;
            drop(value);
            ms
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[3]
}
fn main() -> std::io::Result<()> {
    logic_pressure();
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("provide a fresh output directory"),
    );
    fs::create_dir(&dir)?;
    let history = dir.join("history");
    fs::create_dir(&history)?;
    let mut runs = vec![];
    for run in 1..=255 {
        let fate = ["proved", "held", "quarantined", "proved"][run % 4];
        let d = trace(1 + run % 5, 72 + run * 17 % 121, run, fate);
        fs::write(history.join(format!("{run:03}.json")), d.to_string())?;
        runs.push(parse(&d));
    }
    for rings in 1..=12 {
        let d = trace(rings, 192, 0, "held");
        fs::write(
            dir.join(format!("review-{rings}.json")),
            serde_json::to_vec_pretty(&d)?,
        )?;
        let p = parse(&d);
        let audit = diagnose(&p);
        assert_eq!(audit.hold_tie_breakers.len(), 1);
        let (gate, product) = &audit.hold_tie_breakers[0];
        assert_eq!(*gate, p.nodes.len() - 1);
        assert_eq!(product.clauses.len(), rings);
        assert_eq!(product.total_combinations, Some(3u64.pow(rings as u32)));
        let mut unique = std::collections::BTreeSet::new();
        for clause in &product.clauses {
            assert_eq!(clause.alternatives.len(), 3);
            let mut panel = None;
            for set in &clause.alternatives {
                let [Resolution::Edge(a, b)] = set.as_slice() else {
                    panic!("expected one attack")
                };
                let i = (a - 199) / 3;
                assert_eq!(*panel.get_or_insert(i), i);
                assert_eq!(*b, 199 + i * 3 + (a - 199 + 1) % 3);
                assert!(unique.insert((*a, *b)));
            }
        }
        assert_eq!(unique.len(), rings * 3);
        let cut = &audit.keystones.iter().find(|(i, _)| *i == 195).unwrap().1;
        assert_eq!(cut.clauses.len(), 2);
        assert_eq!(cut.total_combinations, Some(4));
        for i in 0..2 {
            assert!(cut.atoms().any(|&t| t == Target::Outpost(i)))
        }
        assert!(audit
            .resurrection_hazards
            .contains(&(Target::Outpost(2), vec![197])));
        assert!(audit
            .resurrection_hazards
            .iter()
            .all(|(_, v)| !v.contains(&198)));
        println!(
            "{rings} panels, {} nodes, {} minimum repairs, median audit {:.3} ms",
            p.nodes.len(),
            product.total_combinations.unwrap(),
            median_ms(|| diagnose(&p))
        );
        layout(&p);
        if rings == 6 {
            runs.push(p);
        }
    }
    // Standalone routines, so every latency quoted in docs and comments has a measurement
    // behind it. Each figure is the median of seven samples; the microsecond ones time a
    // batch of 200 calls per sample.
    println!("standalone routines (release, median of 7):");
    for rings in [1, 6, 12] {
        let p = parse(&trace(rings, 192, 0, "held"));
        let per_call_us = |f: &dyn Fn()| {
            median_ms(|| {
                for _ in 0..200 {
                    f()
                }
            }) * 1000.
                / 200.
        };
        let events = scry_core::strand_to_ndjson_events(&p);
        let stream = || {
            let mut w = scry_core::LiveWatcher::new("bench", scry_core::WatchConfig::default());
            events
                .iter()
                .map(|l| w.ingest_line(l).map_or(0, |a| a.len()))
                .sum::<usize>()
        };
        println!(
            "review-{rings} ({} nodes, {} links): beta1 persistence {:.3} ms, one counterfactual {:.1} us, \
             explain {:.1} us, taint roots {:.1} us, compact digest {:.3} ms, redacted digest {:.3} ms, \
             watch {:.2} us/event over {} events ({} interrupts)",
            p.nodes.len(),
            p.links.len(),
            median_ms(|| scry_core::compute_beta1_persistence(&p)),
            per_call_us(&|| {
                black_box(scry_core::query::counterfactual(&p, &["freeze-lease"]).unwrap());
            }),
            per_call_us(&|| {
                black_box(scry_core::query::explain(&p, "deploy").unwrap());
            }),
            per_call_us(&|| {
                black_box(scry_core::taint_roots(&p));
            }),
            median_ms(|| scry_core::digest::compact_digest(&p, None)),
            median_ms(|| scry_core::digest_trace_redacted_json(&p, None)),
            median_ms(stream) * 1000. / events.len() as f64,
            events.len(),
            stream(),
        );
    }
    // The same routines on a long plain chain, with distinct step titles.
    for n in [250usize, 1000, 4000] {
        let nodes: Vec<Value> = (0..n)
            .map(|i| serde_json::json!({"id": i, "step_num": i, "title": format!("step {i} shard{}", i % 97)}))
            .collect();
        let p = parse(&serde_json::json!({"format":"scry-trace/1","nodes":nodes,"links":[]}));
        println!(
            "chain of {n}: beta1 persistence {:.3} ms, graph + mesh {:.3} ms",
            median_ms(|| scry_core::compute_beta1_persistence(&p)),
            median_ms(|| scry_core::Terrain::compute(std::slice::from_ref(&p))),
        );
    }
    // A planned iteration: one 13-step body repeated, each round on a different item. This
    // is the shape of the real traces that took minutes before returns were bounded.
    for rounds in [45usize, 360] {
        let mut nodes = vec![serde_json::json!({"id": "root", "kind": "Root", "title": "run"})];
        for r in 0..rounds {
            for b in 0..13 {
                let id = nodes.len();
                nodes.push(serde_json::json!({"id": id, "title": format!("op{b} · op"),
                    "detail": format!("data.op{b} item {r} -> {}", r * 31 + b)}));
            }
        }
        let p = parse(&serde_json::json!({"format":"scry-trace/1","nodes":nodes,"links":[]}));
        println!(
            "repeated body {rounds} x 13 ({} nodes): beta1 persistence {:.3} ms ({} loops), compact digest {:.3} ms",
            p.nodes.len(),
            median_ms(|| scry_core::compute_beta1_persistence(&p)),
            scry_core::compute_beta1_persistence(&p).len(),
            median_ms(|| scry_core::digest::compact_digest(&p, None)),
        );
    }
    // Power-diagram treemap and blast radius, the two repository-side latency claims.
    for k in [12usize, 60, 240] {
        let names: Vec<String> = (0..k).map(|i| format!("crates/m{i:03}")).collect();
        let weights: Vec<f64> = (0..k)
            .map(|i| 12.0 + ((i * 37) % 101) as f64 * 9.0)
            .collect();
        let poly = [
            [-1300., -900.],
            [1300., -900.],
            [1300., 900.],
            [-1300., 900.],
        ];
        let solve = || {
            let mut sites = scry_core::seed_sites_hilbert(&names, &weights, &poly);
            scry_core::solve_voronoi_level(&poly, &mut sites)
        };
        // Sites come back in Hilbert order, so match each cell to its target by uid.
        let mut sites = scry_core::seed_sites_hilbert(&names, &weights, &poly);
        let cells = scry_core::solve_voronoi_level(&poly, &mut sites);
        let errs: Vec<(f64, f64)> = cells
            .iter()
            .map(|c| {
                let target = sites
                    .iter()
                    .find(|s| s.uid == c.uid)
                    .map_or(f64::NAN, |s| s.target_area);
                ((c.area - target).abs(), target)
            })
            .collect();
        let l1 = 0.5 * errs.iter().map(|e| e.0).sum::<f64>() / (2600.0 * 1800.0);
        let worst = errs.iter().map(|e| e.0 / e.1).fold(0.0, f64::max);
        let mut log = String::new();
        for i in 0..k {
            log += &format!("COMMIT|h{i}|{i}|c\n5\t0\tcrates/m{i:03}/src/lib.rs\n5\t0\tcrates/m{:03}/src/lib.rs\n", (i * 7 + 1) % k);
        }
        let mut atlas = scry_core::parse_git_numstat("bench", "/nonexistent", &log);
        atlas.static_deps = (1..k)
            .map(|i| (format!("crates/m{i:03}"), format!("crates/m{:03}", i / 2)))
            .collect();
        let blast_us = median_ms(|| {
            for _ in 0..200 {
                black_box(scry_core::compute_repo_blast_radius(&atlas, k - 1, 0));
            }
        }) * 1000.
            / 200.;
        println!(
            "{k} modules: voronoi solve {:.3} ms (normalized L1 area error {:.2}%, worst single cell {:.1}%), blast radius {:.1} us, \
             per-commit spectra for {k} frames {:.3} ms",
            median_ms(solve),
            l1 * 100.,
            worst * 100.,
            blast_us,
            median_ms(|| {
                let fresh = scry_core::parse_git_numstat("bench", "/nonexistent", &log);
                fresh.spectrum_at(0).map(|s| s.v2.iterations)
            }),
        );
    }
    for n in [16, 64, 128, 256] {
        let batch = &runs[runs.len() - n..];
        println!(
            "{n} runs, {} steps, median phase {:.3} ms, graph + mesh {:.3} ms",
            batch.iter().map(|p| p.nodes.len()).sum::<usize>(),
            median_ms(|| compute_phase_field(batch)),
            median_ms(|| scry_core::Terrain::compute(batch))
        );
    }
    Ok(())
}

fn layout(p: &ProofStrand) {
    let mut field = compute_phase_field(std::slice::from_ref(p));
    field.mode = scry_core::FloorMode::HodgeTerrain;
    let frame = Frame {
        w: 1520.,
        h: 984.,
        t: 0.,
        reduced_motion: true,
        fold: FoldMode::Auto,
        time_cursor: None,
        focus_domain: None,
        scan: None,
    };
    for overlay in [false, true] {
        field.overlay = overlay.then(|| diagnose(p));
        let draw = || {
            layout_proof_with_clay(
                p,
                &Camera::default(),
                &frame,
                None,
                None,
                None,
                Some(&field),
                None,
            )
        };
        let scene = draw();
        let dispute_struts = scene
            .items
            .iter()
            .filter(|i| i.depth == 9000.)
            .flat_map(|i| &i.drawings)
            .filter(|d| {
                matches!(
                    d,
                    scry_core::Drawing::Path {
                        ink: scry_core::Ink::Violet,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(
            dispute_struts,
            if overlay { p.nodes.len() - 200 } else { 0 }
        );
        assert!(scene
            .items
            .iter()
            .all(|item| item.centre.iter().all(|v| v.is_finite())));
        println!(
            "Keystones {overlay}, {dispute_struts} dispute struts, {} drawings, median CPU scene layout {:.3} ms",
            scene.items.iter().map(|i| i.drawings.len()).sum::<usize>(),
            median_ms(draw)
        );
    }
}

fn logic_pressure() {
    use scry_core::{
        gate::{diff_gates, Formula::*, Gate},
        rails::*,
        ste,
    };
    let a = PackedRail64 {
        yes: 0xdddddddddddddddd,
        no: 0x2222222222222222,
        can_p: 0xdddddddddddddddd,
        can_d: 0x2222222222222222,
        ..TRUE
    };
    let b = PackedRail64 {
        yes: 0x4444444444444444,
        no: 0x8888888888888888,
        ..CONFLICT
    };
    let b = PackedRail64 {
        conflict: !(b.yes | b.no),
        can_p: !b.no,
        can_d: !b.yes,
        ..b
    };
    let aa = a.project_k3();
    let bb = b.project_k3();
    let plain = median_ms(|| {
        for _ in 0..100000 {
            let (y, n) = black_box(aa);
            let (p, q) = black_box(bb);
            black_box((y & p, n | q));
        }
    });
    let packed = median_ms(|| {
        for _ in 0..100000 {
            black_box(black_box(a).and(black_box(b)));
        }
    });
    println!("100000 AND words two={plain:.5} ms rich={packed:.5} ms");
    for n in [12, 24, 30, 36] {
        let g = Gate::single(n, And((0..n).map(Var).collect()));
        let b = Gate::single(n, And((1..n).map(Var).collect()));
        let result = ste::verify(&g, 32).unwrap();
        assert_eq!(result.counts.iter().sum::<u128>(), 3u128.pow(n as u32));
        let ste_ms = median_ms(|| ste::verify(black_box(&g), 32).unwrap());
        let dd = median_ms(|| ste::verify(black_box(&g), 0).unwrap());
        let diff = median_ms(|| diff_gates(&g, &b).unwrap());
        println!(
            "logic k={n} sweeps={} fallback={} STE={ste_ms:.5} BDD={dd:.5} diff={diff:.5} ms",
            result.sweeps, result.symbolic
        );
    }
    use serde_json::json;
    let mut nodes = vec![];
    let mut links = vec![];
    for i in 0..26 {
        nodes.push(json!({"id":format!("p{i}"),"meta":{"truth":"unknown"}}));
        links.push(json!({"from":format!("p{i}"),"to":if i%2==0{"s"}else{"z"}}));
    }
    nodes.extend([
        json!({"id":"z"}),
        json!({"id":"s"}),
        json!({"id":"h","kind":"Hole"}),
    ]);
    links.extend([
        json!({"from":"s","to":"z","style":"opposes"}),
        json!({"from":"z","to":"s","style":"opposes"}),
        json!({"from":"s","to":"h"}),
    ]);
    let p = parse(&json!({"format":"scry-trace/1","nodes":nodes,"links":links}));
    let solve = || scry_core::query::resolve_hold(&p, "h").unwrap();
    assert_eq!(solve()["total_combinations"], 2);
    println!("coupled 29 BDD+ZDD resolve_hold {:.5} ms", median_ms(solve));
}
