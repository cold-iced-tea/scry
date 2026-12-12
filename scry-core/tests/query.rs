use scry_core::{parse_scry_trace_json, query, terrain::Hodge};
use serde_json::json;
#[path = "../examples/pressure/fixture.rs"]
mod fixture;

#[test]
fn pressure_queries_retain_the_product_and_distinguish_bad_anchors() {
    for n in [6, 12] {
        let p = parse_scry_trace_json("pressure", &fixture::trace(n, 192, 0, "held").to_string())
            .unwrap();
        let gate = query::resolve_hold(&p, "gate").unwrap();
        assert_eq!(gate["total_combinations"], 3u64.pow(n as u32));
        assert_eq!(gate["clauses"].as_array().unwrap().len(), n);
        let d = query::digest(&p, None);
        let clauses = d["diagnostics"]["hold_tie_breakers"]["examples"][0]["clauses"]
            .as_array()
            .unwrap();
        assert_eq!(clauses.len(), n);
        for (i, c) in clauses.iter().enumerate() {
            let j = 199 + 3 * i;
            assert_eq!(c["cycle"], json!([j, j + 1, j + 2]));
        }
        assert_eq!(
            query::keystones(&p, "accept build").unwrap()["total_combinations"],
            4
        );
        assert_eq!(
            query::explain(&p, "deploy").unwrap()["active_blockers"],
            json!([196])
        );
        assert_eq!(
            query::explain(&p, "195").unwrap()["support"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            query::counterfactual(&p, &["freeze-lease"]).unwrap()["resurrected"],
            json!([197])
        );
        assert_eq!(
            query::counterfactual(&p, &["unsigned-report"]).unwrap()["resurrected"],
            json!([])
        );
        let report = query::counterfactual(&p, &["signer-a", "o1"]).unwrap();
        assert!(report["collapsed"]
            .as_array()
            .unwrap()
            .contains(&json!(195)));
        assert!(query::resurrection_hazards(&p)
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["target"] == "o2" && h["nodes"] == json!([197])));
        assert!(query::resolve_hold(&p, "deploy").is_err());
        assert!(query::counterfactual(&p, &["missing"]).is_err());
    }
}

#[test]
fn connected_disputes_are_not_multiplied() {
    let mut doc = fixture::trace(2, 192, 0, "held");
    doc["links"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from":"review-0-0","to":"review-1-0","style":"opposes"}));
    let p = parse_scry_trace_json("linked", &doc.to_string()).unwrap();
    let result = query::resolve_hold(&p, "gate").unwrap();
    assert_eq!(result["clauses"].as_array().unwrap().len(), 1);
    // Two ways of settling the first triangle make voter 0 IN, breaking the second.
    assert_eq!(result["total_combinations"], 2);
}

#[test]
fn repeated_states_have_an_intrinsic_cycle_and_checkpoint() {
    let p = parse_scry_trace_json(
        "repeat",
        &json!({"format":"scry-trace/1",
        "nodes":[{"id":"start","step_num":0},{"id":"fetch1","step_num":1,"state_id":"fetch"},
        {"id":"check","step_num":2},{"id":"fetch2","step_num":3,"state_id":"fetch"}]})
        .to_string(),
    )
    .unwrap();
    let result = query::detect_cycles(&p);
    assert_eq!(result["suggested_checkpoint"], 0);
    assert_eq!(result["repeated_regions"], json!([[1, 3]]));
    let g = Hodge::compute(&[p]);
    assert_eq!(g.states.len(), 3);
    assert!(g.states["fetch"].curl_density > 0.99);
    assert!(g.states["start"].curl_density < 1e-6);
    assert!(g.harmonic_norm < 1e-6);
}

#[test]
fn fate_entropy_counts_runs_once_and_uses_edges_for_crossings() {
    let mut doc = json!({"format":"scry-trace/1","status":"held","nodes":[{"id":"shared"},{"id":"only"}],
        "links":[{"from":"shared","to":"only"}]});
    let held = parse_scry_trace_json("held", &doc.to_string()).unwrap();
    doc["status"] = json!("proved");
    doc["nodes"][1] = json!({"id":"visit2","state_id":"shared"});
    doc["links"] = json!([]);
    let success = parse_scry_trace_json("ok", &doc.to_string()).unwrap();
    let g = Hodge::compute(&[success, held.clone()]);
    assert!((g.states["shared"].basin_fate_entropy - 2f32.log(3.)).abs() < 1e-6);
    assert!(g.steps(&held)[1].1);
}
