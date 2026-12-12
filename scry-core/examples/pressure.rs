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
