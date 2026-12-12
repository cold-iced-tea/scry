use scry_core::{digest, graph_math, lean, persistence, raft, siege, voronoi::*};
use serde_json::{json, Value};
use std::io::{self, BufRead};
fn process(v: Value) -> Value {
    if v == "fixtures" {
        return Value::Array(
            [
                raft::generate_raft_livelock(),
                siege::generate_siege_active(&Default::default()),
                lean::parse_scry_trace_json("paradox", include_str!("../../examples/constellation-paradox.scry-trace.json")).unwrap(),
                lean::parse_scry_trace_json("kant", include_str!("../../bench/topographic_assays/kant.json")).unwrap(),
            ]
            .iter()
            .map(|p| json!({"titles":p.nodes.iter().map(|n| &n.title).collect::<Vec<_>>(),
            "attacks":p.links.iter().filter(|l|l.style==scry_core::LinkStyle::Opposes).map(|l|[l.from,l.to]).collect::<Vec<_>>()}))
            .collect(),
        );
    }
    if v["names"].is_array() {
        let names: Vec<String> = serde_json::from_value(v["names"].clone()).unwrap();
        let edges = serde_json::from_value::<Vec<(usize, usize, f32)>>(v["edges"].clone()).unwrap();
        let weights: Vec<f64> = serde_json::from_value(v["weights"].clone()).unwrap();
        let poly = [[0., 0.], [1000., 0.], [1000., 1000.], [0., 1000.]];
        let mut sites = seed_sites_hilbert(&names, &weights, &poly);
        let cells = solve_voronoi_level(&poly, &mut sites);
        return json!([
            graph_math::fiedler_vector(names.len(), &edges, None),
            cells.iter().map(|c| &c.polygon).collect::<Vec<_>>()
        ]);
    }
    if let Some(train) = v["fit"].as_array() {
        let runs = train
            .iter()
            .map(|r| lean::parse_scry_trace_json("train", &r.to_string()).unwrap())
            .collect::<Vec<_>>();
        let h = scry_core::Hodge::compute(&runs);
        let fields = h
            .states
            .iter()
            .map(|(k, v)| (k, [v.potential_phi, v.curl_density, v.basin_fate_entropy]))
            .collect::<std::collections::BTreeMap<_, _>>();
        return json!({"states":fields,"crossings":h.edges.iter().filter(|e|e.crossed_separatrix).map(|e|[&e.from,&e.to]).collect::<Vec<_>>()});
    }
    let mut p = lean::parse_scry_trace_json("audit", &v.to_string()).unwrap();
    if v["stream"] == true {
        let mut scores = vec![];
        while !p.nodes.is_empty() {
            scores.push(
                persistence::compute_beta1_persistence(&p)
                    .iter()
                    .map(|l| l.persistence)
                    .fold(0f32, f32::max),
            );
            p.nodes.pop();
            p.links
                .retain(|l| l.from < p.nodes.len() && l.to < p.nodes.len());
        }
        scores.reverse();
        return json!(scores);
    }
    let field = scry_core::compute_phase_field(std::slice::from_ref(&p));
    if v["compact"] == true {
        return digest::compact_digest(&p, Some(&field));
    }
    let mut dom = digest::digest_trace_json(&p, Some(&field));
    dom["format"] = json!("scry-dom/1");
    dom
}
fn main() {
    for line in io::stdin().lock().lines() {
        println!("{}", process(serde_json::from_str(&line.unwrap()).unwrap()));
    }
}
