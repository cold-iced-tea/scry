use scry_core::*;
use serde_json::json;
#[test]
fn all_graphs() {
    for mask in 0..512 {
        let links: Vec<_> = (0..9)
            .filter(|j| mask & (1 << j) != 0)
            .map(|j| json!({"from":(j/3).to_string(),"to":(j%3).to_string(),"style":"opposes"}))
            .collect();
        let mut p=parse_scry_trace_json("g",&json!({"format":"scry-trace/1","nodes":[{"id":"0"},{"id":"1"},{"id":"2"}],"links":links}).to_string()).unwrap();
        let mut state = [0i8; 3];
        for _ in 0..3 {
            let old = state;
            for (i, x) in state.iter_mut().enumerate() {
                *x = (0..3)
                    .filter(|j| mask & (1 << (3 * j + i)) != 0)
                    .map(|j| -old[j])
                    .min()
                    .unwrap_or(1);
            }
        }
        let g = game_prov::Game::new(&p);
        for (i, x) in state.into_iter().enumerate() {
            assert_eq!(g.labels[i], x);
            assert_eq!(g.stage[i] == u32::MAX, x == 0);
            let keep = g.paths(i, false);
            for &(a, b, _) in &keep {
                assert_eq!(state[a], -state[b]);
            }
            let orig = p.links.clone();
            p.links
                .retain(|l| keep.iter().any(|&(a, b, _)| a == l.to && b == l.from));
            assert_eq!(game_prov::Game::new(&p).labels[i], x);
            p.links = orig;
        }
    }
}
#[test]
fn examples() {
    for raw in [
        include_str!("../../examples/constellation-paradox.scry-trace.json"),
        include_str!("../../bench/topographic_assays/kant.json"),
    ] {
        let p = parse_scry_trace_json("fixture", raw).unwrap();
        let g = game_prov::Game::new(&p);
        for i in 0..p.nodes.len() {
            assert!(g.paths(i, false).len() <= g.paths(i, true).len());
        }
    }
}
#[test]
fn secondary() {
    let p=parse_scry_trace_json("backup",r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b"},{"id":"c"},{"id":"d"}],"links":[{"from":"a","to":"b"},{"from":"a","to":"d","style":"opposes"},{"from":"b","to":"d","style":"opposes"}]}"#).unwrap();
    let primary = query::explain(&p, "d").unwrap();
    let actual = query::explain_with(&p, "d", true).unwrap();
    assert_eq!(primary["stage"], 1);
    assert_eq!(primary["primary_moves"].as_array().unwrap().len(), 1);
    assert!(actual["primary_moves"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "w_sc"));
}
