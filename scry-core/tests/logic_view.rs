use scry_core::*;
use serde_json::json;
#[test]
fn unresolved() {
    let p=parse_scry_trace_json("conflict",&json!({"format":"scry-trace/1","nodes":[{"id":"a","meta":{"truth":"unknown","conflict":true,"opinion":[30000,30000,5535]}},{"id":"stop","kind":"Hole"}],"links":[{"from":"a","to":"stop"}]}).to_string()).unwrap();
    let d = digest::compact_digest(&p, None);
    assert_eq!(d["hold_details"][0]["kind"], "active_conflict");
    assert_eq!(
        d["hold_details"][0]["opinions"]["n0"],
        json!([30000, 30000, 5535])
    );
    let scene = layout_proof(
        &p,
        &Camera::default(),
        &Frame {
            w: 1200.,
            h: 900.,
            t: 0.,
            reduced_motion: true,
            fold: FoldMode::Extended,
            time_cursor: None,
            focus_domain: None,
            scan: None,
        },
    );
    assert!(scene
        .items
        .iter()
        .flat_map(|i| &i.drawings)
        .any(|d| matches!(d,Drawing::Path{points,ink:Ink::Rubric,..} if points.len()>20)));
}

#[test]
fn typed_expiry() {
    for latched in [true, false] {
        let mut raw = json!({"format":"scry-trace/1","nodes":[{"id":"block","tethers":["lease"]},{"id":"write","kind":"Qed"}],"outposts":[{"id":"lease","non_resurrecting":latched}],"links":[{"from":"block","to":"write","style":"opposes"}]});
        let p = parse_scry_trace_json("lease", &raw.to_string()).unwrap();
        let d = digest::compact_digest(&p, None);
        assert_eq!(d["diagnostics"]["expiry_hazards"][0]["latched"], latched);
        let g = gate::crystallize_strand_to_gate(&p).unwrap();
        let mut cf = CounterfactualState::default();
        cf.toggle_target(Target::Outpost(0));
        assert_eq!(cf.evaluate(&p).resurrected_count, usize::from(!latched));
        let expired = g.pins[0].drive(&[], true);
        assert_eq!(g.evaluate(&[expired]).unwrap().yes == 0, latched);
        raw["outposts"][0]["heartbeat"] = json!(false);
        let p = parse_scry_trace_json("lease", &raw.to_string()).unwrap();
        assert_eq!(
            query::explain(&p, "write").unwrap()["label"],
            if latched { "UNKNOWN" } else { "IN" }
        );
    }
}
