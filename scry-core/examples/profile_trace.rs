//! Time each stage of the trace digest on one `scry-trace/1` file.
//! `cargo run --release -p scry-core --example profile_trace -- FILE`
use std::time::Instant;

fn main() {
    let path = std::env::args().nth(1).expect("usage: profile_trace FILE");
    let raw = std::fs::read_to_string(&path).expect("readable file");
    let t = Instant::now();
    let p = scry_core::lean::parse_scry_trace_json(&path, &raw).expect("valid trace");
    println!("parse {:.1} ms ({} nodes, {} links, {} outposts)", t.elapsed().as_secs_f64() * 1e3, p.nodes.len(), p.links.len(), p.outposts.len());
    let stage = |name: &str, f: &dyn Fn()| {
        let t = Instant::now();
        f();
        println!("{name} {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    };
    stage("beta1 persistence", &|| drop(scry_core::compute_beta1_persistence(&p)));
    stage("diagnose", &|| drop(scry_core::diagnostics::diagnose(&p)));
    stage("taint roots", &|| drop(scry_core::taint_roots(&p)));
    stage("terrain", &|| drop(scry_core::Terrain::compute(std::slice::from_ref(&p))));
    stage("compact digest", &|| drop(scry_core::digest::compact_digest(&p, None)));
    stage("full digest", &|| drop(scry_core::digest_trace_json(&p, None)));
}
