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
        for (i, row) in reach.iter_mut().enumerate() {
            row[i] = true;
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

mod projection {
    use scry_core::space::{project_polyline_clipped, NEAR_CLIP};
    use scry_core::{project, project_fly, project_poly_target, project_target, Camera, FlyCamera, OrbitCamera};

    fn rng(seed: &mut u64) -> f32 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((*seed >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
    }

    /// Geometry on, through and behind the camera plane must never produce a non-finite or
    /// runaway screen coordinate: one such vertex paints a ray across the whole window.
    #[test]
    fn geometry_through_the_near_plane_stays_finite_and_bounded() {
        let (w, h) = (1520.0_f32, 984.0_f32);
        let mut seed = 7u64;
        for case in 0..400 {
            let cam = Camera { yaw: rng(&mut seed) * 3.2, pitch: rng(&mut seed) * 1.5, dist: 200.0 + rng(&mut seed).abs() * 4000.0 };
            let orbit = OrbitCamera { target: [rng(&mut seed) * 900.0, -1200.0, rng(&mut seed) * 900.0], yaw: cam.yaw, pitch: cam.pitch, dist: 5.0 + rng(&mut seed).abs() * 3000.0 };
            // Points scattered far enough to straddle the camera in every direction.
            let pts: Vec<[f32; 3]> = (0..3 + case % 6)
                .map(|_| [rng(&mut seed) * 6000.0, -1250.0 + rng(&mut seed) * 6000.0, rng(&mut seed) * 6000.0])
                .collect();
            let (line, depth) = project_polyline_clipped(&cam, &pts, w, h);
            assert!(depth.is_finite());
            // Clipping to depth >= NEAR_CLIP bounds the magnification at 1.1 h / NEAR_CLIP.
            let reach = 1.1 * h / NEAR_CLIP * 6000.0 * 3.0 + w;
            assert!(line.iter().flatten().all(|v| v.is_finite() && v.abs() <= reach), "case {case}: {line:?}");
            assert!(line.len() <= pts.len() * 2);
            let (poly, depth) = project_poly_target(&orbit, &pts, w, h);
            assert!(depth.is_finite());
            let lim = (w.max(h) * 4.0).max(4000.0);
            assert!(poly.iter().all(|p| (-lim..=w + lim).contains(&p[0]) && (-lim..=h + lim).contains(&p[1])), "case {case}");
            for &p in &pts {
                let q = project(&cam, p, w, h);
                assert!(q.x.is_finite() && q.y.is_finite() && q.scale > 0.0 && q.scale <= 1.1 * h / NEAR_CLIP);
                if let Some(q) = project_target(&orbit, p, w, h) {
                    assert!(q.x.is_finite() && q.y.is_finite() && q.scale.is_finite());
                }
            }
        }
    }

    #[test]
    fn fully_hidden_and_degenerate_shapes_project_to_nothing() {
        let cam = Camera::default();
        let orbit = OrbitCamera::default();
        // Straight behind both cameras.
        let eye = orbit.eye();
        let back = |k: f32| {
            let t = orbit.target;
            [eye[0] + (eye[0] - t[0]) * k, eye[1] + (eye[1] - t[1]) * k, eye[2] + (eye[2] - t[2]) * k]
        };
        let behind = [back(1.0), back(2.0), back(3.0)];
        assert!(project_poly_target(&orbit, &behind, 800.0, 600.0).0.is_empty());
        assert!(behind.iter().all(|&p| project_target(&orbit, p, 800.0, 600.0).is_none()));
        assert!(project_polyline_clipped(&cam, &[], 800.0, 600.0).0.is_empty());
        assert!(project_poly_target(&orbit, &behind[..2], 800.0, 600.0).0.is_empty());
        // A segment lying exactly in the near plane neither divides by zero nor vanishes oddly.
        for pts in [vec![[0.0; 3]], vec![[0.0; 3], [0.0; 3]], vec![[1.0, 2.0, 3.0]; 5]] {
            let (line, d) = project_polyline_clipped(&cam, &pts, 800.0, 600.0);
            assert!(d.is_finite() && line.iter().flatten().all(|v| v.is_finite()));
            let (poly, d) = project_poly_target(&orbit, &pts, 800.0, 600.0);
            assert!(d.is_finite() && poly.iter().flatten().all(|v| v.is_finite()));
        }
        // Non-finite input and a zero-size viewport: no panic, and no NaN leaking from finite input.
        let bad = [[f32::NAN, 0.0, 0.0], [f32::INFINITY, 1.0, -f32::INFINITY], [0.0, 0.0, 0.0]];
        let _ = project_polyline_clipped(&cam, &bad, 800.0, 600.0);
        let _ = project_poly_target(&orbit, &bad, 800.0, 600.0);
        let _ = project_fly(&FlyCamera::default(), bad[0], 0.0, 0.0);
        let (line, _) = project_polyline_clipped(&cam, &[[0.0, -1250.0, 0.0], [300.0, -1250.0, 300.0]], 0.0, 0.0);
        assert!(line.iter().flatten().all(|v| v.is_finite()));
    }
}

mod solver_limits {
    use super::*;
    use scry_core::digest::compact_digest;

    /// `rings` independent three-way disputes, all feeding one open gate.
    fn disputes(rings: usize, reverse_links: bool) -> ProofStrand {
        let mut nodes = vec![json!({"id":"root","kind":"Root"})];
        let mut links = vec![];
        for i in 0..rings {
            for j in 0..3 {
                nodes.push(json!({"id":format!("r{i}-{j}"),"kind":"Subgoal"}));
                links.push(json!({"from":format!("r{i}-{j}"),"to":format!("r{i}-{}",(j+1)%3),"style":"opposes"}));
                links.push(json!({"from":format!("r{i}-{j}"),"to":"gate","style":"supports"}));
            }
        }
        nodes.push(json!({"id":"gate","kind":"Hole"}));
        if reverse_links {
            links.reverse();
        }
        parse_scry_trace_json("t", &trace(json!(nodes), json!(links)).to_string()).unwrap()
    }

    /// 3^41 repairs does not fit in a u64. The count must say so rather than wrap, and every
    /// lane count around the 64-bit word boundary must agree on the structure.
    #[test]
    fn repair_counts_past_u64_are_reported_as_unknown_not_wrapped() {
        for rings in [5, 16, 21, 22, 32, 40, 41, 48, 64, 65] {
            let p = disputes(rings, false);
            let d = scry_core::diagnose(&p);
            assert_eq!(d.hold_tie_breakers.len(), 1, "{rings} rings");
            let (gate, product) = &d.hold_tie_breakers[0];
            assert_eq!(*gate, p.nodes.len() - 1);
            assert_eq!(product.clauses.len(), rings);
            assert!(product.clauses.iter().all(|c| c.alternatives.len() == 3));
            let exact = 3u64.checked_pow(rings as u32);
            assert_eq!(product.total_combinations, exact, "{rings} rings");
            assert_eq!(exact.is_none(), rings >= 41);
            let full = digest_trace_json(&p, None);
            let tie = &full["diagnostics"]["hold_tie_breakers"][0];
            assert_eq!(tie["total_combinations"].as_u64(), exact);
            let compact = compact_digest(&p, None);
            let shown = &compact["diagnostics"]["hold_tie_breakers"]["count"];
            assert_eq!(shown.as_u64(), exact, "compact count for {rings} rings: {shown}");
        }
    }

    #[test]
    fn explanations_do_not_depend_on_call_count_or_link_order() {
        for rings in [1, 7, 23] {
            let (a, b) = (disputes(rings, false), disputes(rings, true));
            for target in ["gate", "r0-0", "r0-2", "root"] {
                let first = scry_core::query::explain(&a, target).unwrap();
                for _ in 0..5 {
                    assert_eq!(scry_core::query::explain(&a, target).unwrap(), first);
                }
                assert_eq!(scry_core::query::explain(&b, target).unwrap(), first, "{target}, {rings} rings");
            }
            assert_eq!(digest_trace_json(&a, None), digest_trace_json(&a, None));
            let ties = |p: &ProofStrand| {
                digest_trace_json(p, None)["diagnostics"]["hold_tie_breakers"].clone()
            };
            assert_eq!(ties(&a), ties(&b), "{rings} rings");
        }
    }
}
