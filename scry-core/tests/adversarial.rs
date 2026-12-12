//! Malformed and degenerate inputs must never panic, hang, or emit non-finite numbers.
use scry_core::{
    compute_beta1_persistence, compute_phase_field, digest::compact_digest, digest_trace_json,
    layout_proof, parse_lean_search_json, parse_scry_trace_json, query, Camera, FoldMode, Frame,
    LiveWatcher, ProofStrand, Terrain, WatchConfig,
};
use serde_json::{json, Value};

fn frame() -> Frame {
    Frame {
        w: 1280.0,
        h: 720.0,
        t: 0.3,
        reduced_motion: false,
        fold: FoldMode::Auto,
        time_cursor: None,
        focus_domain: None,
        scan: Some(0.5),
    }
}

fn finite(v: &Value, at: &str) {
    match v {
        Value::Number(n) => assert!(n.as_f64().is_some_and(f64::is_finite), "non-finite at {at}"),
        Value::Array(a) => a.iter().for_each(|x| finite(x, at)),
        Value::Object(o) => o.iter().for_each(|(k, x)| finite(x, k)),
        // serde_json turns NaN into null; no numeric field may do that.
        Value::Null => assert!(
            !["potential_phi", "curl_density", "basin_fate_entropy", "persistence", "flux"]
                .contains(&at),
            "null number at {at}"
        ),
        _ => {}
    }
}

/// Drive every headless and layout pipeline over one strand.
fn exercise(p: &ProofStrand) {
    let _ = compute_beta1_persistence(p);
    let field = compute_phase_field(std::slice::from_ref(p));
    let ens = compute_phase_field(&[p.clone(), p.clone(), p.clone()]);
    for f in [None, Some(&field), Some(&ens)] {
        finite(&digest_trace_json(p, f), "digest");
        finite(&compact_digest(p, f), "compact");
    }
    let t = Terrain::compute(std::slice::from_ref(p));
    for (x, z) in [(0.0, 0.0), (-1200.0, -900.0), (1200.0, 900.0), (1e9, -1e9), (f32::NAN, 0.0)] {
        let y = t.floor(x, z);
        assert!(y.is_finite(), "floor({x},{z}) = {y}");
    }
    assert!(t.cells.iter().all(|c| c.height.is_finite() && c.potential_phi.is_finite()));
    finite(&query::detect_cycles(p), "cycles");
    finite(&query::resurrection_hazards(p), "hazards");
    for i in 0..p.nodes.len() {
        let id = format!("n{i}");
        let _ = query::explain(p, &id);
        let _ = query::keystones(p, &id);
        let _ = query::resolve_hold(p, &id);
        let _ = query::counterfactual(p, &[&id]);
    }
    for fold in [FoldMode::Auto, FoldMode::Folded, FoldMode::Extended] {
        let mut f = frame();
        f.fold = fold;
        let s = layout_proof(p, &Camera::default(), &f);
        let _ = s.items.len();
        f.time_cursor = Some(0);
        f.focus_domain = Some(0);
        let _ = layout_proof(p, &Camera::default(), &f);
    }
    for (w, h) in [(0.0, 0.0), (1.0, 1.0), (1e6, 1.0)] {
        let mut f = frame();
        f.w = w;
        f.h = h;
        let _ = layout_proof(p, &Camera::default(), &f);
    }
}

fn trace(nodes: Value, links: Value) -> Value {
    json!({"format":"scry-trace/1","title":"t","outposts":[{"id":"o","label":"é∑ outpost","library":"quarantine"}],
           "nodes":nodes,"links":links})
}

#[test]
fn degenerate_traces_survive_every_pipeline() {
    let n = |id: &str| json!({"id":id,"title":id});
    let cases = vec![
        trace(json!([]), json!([])),
        trace(json!([n("a")]), json!([])),
        trace(json!([n("a"), n("b")]), json!([])),
        // self-loops of both styles
        trace(json!([n("a"), n("b"), n("c")]),
              json!([{"from":"a","to":"a","style":"opposes"},{"from":"b","to":"b","style":"supports"}])),
        // dangling links and tethers
        trace(json!([{"id":"a","title":"a","tethers":["nope","o"]}, n("b"), n("c")]),
              json!([{"from":"a","to":"ghost","style":"opposes"},{"from":"ghost","to":"b"}])),
        // side_of cycles: self, mutual, three-ring, and no main node at all
        trace(json!([{"id":"a","title":"a","side_of":"a"}, n("b"), n("c")]), json!([])),
        trace(json!([{"id":"a","title":"a","side_of":"b"},{"id":"b","title":"b","side_of":"a"}, n("c")]), json!([])),
        trace(json!([{"id":"a","title":"a","side_of":"c"},{"id":"b","title":"b","side_of":"a"},
                     {"id":"c","title":"c","side_of":"b"}]), json!([])),
        // forward side_of (parent appears later) and dangling side_of
        trace(json!([{"id":"a","title":"a","side_of":"z"},{"id":"b","title":"b","side_of":"c"}, n("c")]), json!([])),
        // duplicate state ids, all nodes one state
        trace(json!([{"id":"a","state_id":"s"},{"id":"b","state_id":"s"},{"id":"c","state_id":"s"},{"id":"d","state_id":"s"}]),
              json!([{"from":"a","to":"b"},{"from":"b","to":"a"},{"from":"c","to":"d","style":"opposes"}])),
        // support cycle, and support cycle feeding a hole
        trace(json!([n("a"), n("b"), n("c"), {"id":"h","kind":"Hole","title":"h"}]),
              json!([{"from":"a","to":"b"},{"from":"b","to":"c"},{"from":"c","to":"a"},{"from":"c","to":"h"}])),
        // everything rejected
        trace(json!([{"id":"a","meta":{"quarantined":true}},{"id":"b","meta":{"status":"abstained"}},
                     {"id":"c","meta":{"arg_status":"pruned"}}]),
              json!([{"from":"a","to":"b","style":"opposes"},{"from":"b","to":"c","style":"opposes"},{"from":"c","to":"a","style":"opposes"}])),
        // non-ASCII everywhere, long titles, odd step numbers
        trace(json!([{"id":"α","title":"日本語のタイトル — ∀ε>0 ∃δ … 🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪🧪","detail":"é".repeat(400),"step_num":u64::MAX},
                     {"id":"β","title":"ß".repeat(300),"step_num":0,"kind":"Hole","tethers":["o"]},
                     {"id":"γ","title":"","step_num":0,"kind":"Qed"}]),
              json!([{"from":"α","to":"β","style":"opposes"},{"from":"β","to":"α","style":"opposes"}])),
    ];
    for (i, c) in cases.iter().enumerate() {
        let p = parse_scry_trace_json("adv", &c.to_string())
            .unwrap_or_else(|e| panic!("case {i} rejected: {e}"));
        exercise(&p);
    }
}

#[test]
fn lean_search_branch_of_out_of_range_is_harmless() {
    let raw = json!({"theorem":"t","statement":"s","steps":[
        {"tactic":"intro","branch_of":99},{"tactic":"simp","branch_of":0},
        {"tactic":"sorry","kind":"hole","branch_of":1},{"tactic":"exact","branch_of":2}]});
    if let Ok(p) = parse_lean_search_json("adv", &raw.to_string()) {
        exercise(&p);
    }
}

#[test]
fn watcher_survives_hostile_streams() {
    let mut w = LiveWatcher::new("adv", WatchConfig::default());
    let lines = [
        "", "   ", "not json", "[]", "null", "{}", r#"{"event":"node"}"#,
        r#"{"event":"node","id":"a","side_of":"a","parent":"a","title":"ünï"}"#,
        r#"{"event":"node","id":"a","title":"duplicate id"}"#,
        r#"{"event":"link","from":"a","to":"a","style":"opposes"}"#,
        r#"{"event":"link","from":"zz","to":"a"}"#,
        r#"{"event":"node","id":"b","side_of":"a","kind":"Hole","tethers":["missing"]}"#,
        r#"{"event":"node","id":"c","side_of":"b","goal_after":"⊢ x","goal_before":"⊢ x"}"#,
        r#"{"event":"node","id":"d","goal_after":"⊢ x"}"#,
        r#"{"event":"outpost","id":"o"}"#,
        r#"{"event":"meta"}"#,
    ];
    for l in lines {
        let _ = w.ingest_line(l);
    }
    exercise(w.strand());
    finite(&w.final_digest_json(), "final");
}

mod repo_and_house {
    use scry_core::{
        digest_repo_file_json, digest_repo_focused_json, digest_repo_json, layout_repo_fly,
        layout_repo_vitrification, parse_git_numstat, parse_rust_house, query, seed_house_sites,
        solve_voronoi_level, BoundaryState, OrbitCamera, RepoAtlas, RepoFlyFrame,
    };

    fn fly(commit_idx: usize, morph: f32, focused: Option<usize>) -> RepoFlyFrame {
        RepoFlyFrame {
            w: 1280.0,
            h: 720.0,
            t: 1.0,
            reduced_motion: false,
            commit_idx,
            focused,
            camera_moving: false,
            scan: Some(0.4),
            blast_source: focused,
            morph,
            selected_file: Some(0),
        }
    }

    fn exercise(a: &RepoAtlas) {
        let _ = digest_repo_json(a);
        let _ = query::repo_digest(a);
        for m in a.frames.last().map(|f| f.modules.clone()).unwrap_or_default() {
            let _ = digest_repo_focused_json(a, Some(&m.name));
            for (f, _) in &m.top_files {
                let _ = query::blast_radius(a, f);
                let _ = digest_repo_file_json(a, f);
            }
        }
        let n = a.frames.len();
        for idx in [0, n / 2, n.saturating_sub(1), n + 7] {
            for morph in [0.0, 0.5, 1.0, f32::NAN] {
                for focused in [None, Some(0), Some(999)] {
                    let mut b = BoundaryState::default();
                    let cam = OrbitCamera::default();
                    let (s, _) = layout_repo_fly(a, &cam, &fly(idx, morph, focused), &mut b);
                    let _ = s.items.len();
                    let (s, _) = layout_repo_vitrification(a, &cam, &fly(idx, morph, focused), &mut b);
                    let _ = s.items.len();
                }
            }
        }
    }

    #[test]
    fn hostile_git_logs_do_not_panic() {
        let logs = [
            "",
            "garbage\nwith no commits\n1\t2\tfile.rs\n",
            "COMMIT|\nCOMMIT|abc\nCOMMIT|abc|notanumber\nCOMMIT|abc|1|a|b|c|d\n",
            "COMMIT|a|1|only binary\n-\t-\timg.png\n",
            "COMMIT|a|1|spaces and pipes | here\n3\t1\tsrc/my file | odd.rs\n2\t0\tcrates/é ñ/src/日本.rs\n\
             COMMIT|b|2|braces\n1\t1\tsrc/{weird}.rs\n4\t0\t{ => crates/x}/src/a.rs\n0\t0\tsrc/{a => }/b.rs\n\
             0\t0\t{ => }\n0\t0\t => \n0\t0\ta => \n0\t0\t => b\n5\t5\t}{ => \n\
             COMMIT|c|3|huge\n999999999999\t999999999999\tsrc/big.rs\n0\t999999999999\tsrc/big.rs\n\
             COMMIT|d|4|tabs\n1\t1\ta\tb\tc\n1\t\n\t\t\n",
        ];
        for l in logs {
            exercise(&parse_git_numstat("r", "/nonexistent/scry-adversarial", l));
        }
    }

    #[test]
    fn a_path_reused_after_a_rename_is_a_new_file() {
        let log = "COMMIT|a|1|add\n10\t0\tsrc/core/a.rs\n\
                   COMMIT|b|2|move\n0\t0\tsrc/core/a.rs => crates/x/src/a.rs\n\
                   COMMIT|c|3|new file at the old path\n5\t0\tsrc/core/a.rs\n";
        let a = parse_git_numstat("r", "/nonexistent", log);
        let last = a.frames.last().unwrap();
        let loc = |name: &str| last.modules.iter().find(|m| m.name == name).map(|m| m.loc);
        assert_eq!(loc("crates/x"), Some(10), "moved file keeps its ten lines");
        assert_eq!(loc("src/core"), Some(5), "the new file is not folded into the moved one");
        // History before the move still folds into the final name.
        assert_eq!(a.frames[0].modules.iter().find(|m| m.name == "crates/x").map(|m| m.loc), Some(10));
    }

    #[test]
    fn non_ascii_rust_sources_parse_without_slicing_panics() {
        let srcs = [
            "",
            "é",
            "impl",
            "impl<",
            "impl<T> for",
            "pub(",
            "pub(crate",
            "fn é() {}\nstruct Ünï { ñ: u8 }\nimpl Ünï { pub fn 日本(&self) -> u8 { self.ñ } }\n",
            "// 🧪 impl<Ü> Tr<É> for Ñ<Ü> where Ü: Ø {\npub(in crate::é) fn f() { let s = \"}{ é impl for\"; }\n",
            "impl<T> Trait<T> for é::Ñ<T> where T: Sized {\n    fn a(&self) { b(); é(); }\n    fn b(&self) { /* } */ }\n}\n",
            "pub struct A;\nimpl A { pub fn x(&self) {} }\n#[cfg(test)]\nmod t { #[test] fn é() { assert!(true); } }\n}}}}\n{{{{",
            "fn a() {\n\"\u{feff}\u{200b}\"\n}\nfn b() { a() }\npub fn c() { b() }\nenum É { Ä, Ö }\ntrait Ü { fn ü(&self); }\n",
        ];
        let poly = [[0.0, 0.0], [300.0, 0.0], [300.0, 200.0], [0.0, 200.0]];
        for s in srcs {
            let bp = parse_rust_house("src/é.rs", s);
            let mut sites = seed_house_sites(&bp, &poly);
            let cells = solve_voronoi_level(&poly, &mut sites);
            for c in &cells {
                assert!(c.polygon.iter().flatten().all(|v| v.is_finite()));
            }
        }
    }
}

#[test]
fn deep_chains_do_not_overflow_the_stack() {
    // 200k steps in one causal chain: SCC condensation and depth must not recurse per node.
    let n = 200_000;
    let edges: Vec<(usize, usize)> = (1..n).map(|i| (i, i - 1)).collect();
    let d = scry_core::condensation_dag_depths(n, &edges);
    assert_eq!(d[0], 0.0);
    assert_eq!(d[n - 1], 1.0);
    // The Hodge solve is conjugate gradients, O(states) iterations on a path, so keep this one
    // modest: it checks the chain is handled, not that it is fast.
    let nodes: Vec<Value> = (0..3000).map(|i| json!({"id": i, "step_num": i})).collect();
    let p = parse_scry_trace_json("deep", &trace(json!(nodes), json!([])).to_string()).unwrap();
    let t = Terrain::compute(std::slice::from_ref(&p));
    assert!(t.cells.iter().all(|c| c.height.is_finite()));
}

#[test]
fn components_agree_with_reachability() {
    // Mutual reachability is the definition; compare on small random digraphs.
    let mut x = 88172645463325252u64;
    let mut next = move |m: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % m as u64) as usize
    };
    for _ in 0..200 {
        let n = 1 + next(9);
        let edges: Vec<(usize, usize)> = (0..next(2 * n + 1)).map(|_| (next(n), next(n))).collect();
        let mut reach = vec![vec![false; n]; n];
        for i in 0..n {
            reach[i][i] = true;
        }
        for &(a, b) in &edges {
            reach[a][b] = true;
        }
        for k in 0..n {
            for i in 0..n {
                for j in 0..n {
                    reach[i][j] |= reach[i][k] && reach[k][j];
                }
            }
        }
        let d = scry_core::condensation_dag_depths(n, &edges);
        for i in 0..n {
            for j in 0..n {
                if reach[i][j] && reach[j][i] {
                    assert_eq!(d[i], d[j], "same component, different depth: {edges:?}");
                } else if reach[i][j] {
                    assert!(d[i] > d[j], "{i} depends on {j} but is not above it: {edges:?}");
                }
            }
        }
    }
}
