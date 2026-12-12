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
        let hazards = query::resurrection_hazards(&p);
        assert!(hazards["expiry_hazards"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["outpost"] == "o2" && h["revives"] == json!([197])));
        assert!(hazards["reinstatements"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["target"].as_str().unwrap().starts_with('n')));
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

mod compact_and_redaction {
    use scry_core::{
        compute_beta1_persistence, digest::compact_digest, digest::trace_export,
        digest_trace_json, digest_trace_redacted_json, parse_scry_trace_json, taint_roots,
        LiveWatcher, WatchConfig,
    };
    use serde_json::{json, Value};

    /// Every producer string is a unique sentinel, so a leak is a substring match.
    fn sentinel_trace() -> Value {
        json!({"format":"scry-trace/1","title":"SECRET-title","statement":"SECRET-statement",
          "status":"SECRET-status",
          "outposts":[{"id":"SECRET-op-id","label":"SECRET-op-label","library":"SECRET-library"}],
          "nodes":[
            {"id":"SECRET-a","title":"SECRET-ta","detail":"SECRET-da","state_id":"SECRET-sa","tethers":["SECRET-op-id"]},
            {"id":"SECRET-b","title":"SECRET-tb","detail":"SECRET-db","state_id":"SECRET-sb"},
            {"id":"SECRET-c","title":"SECRET-tc","state_id":"SECRET-sc","meta":{"note":"SECRET-meta"}},
            {"id":"SECRET-g","title":"SECRET-tg","meta":{"status":"abstained"}},
            {"id":"SECRET-w","title":"SECRET-tw","state_id":"SECRET-sw"},
            {"id":"SECRET-h","title":"SECRET-th","kind":"Hole","tethers":["SECRET-op-id"]}],
          "links":[
            {"from":"SECRET-a","to":"SECRET-b","style":"opposes"},
            {"from":"SECRET-b","to":"SECRET-c","style":"opposes"},
            {"from":"SECRET-c","to":"SECRET-a","style":"opposes"},
            {"from":"SECRET-a","to":"SECRET-w","style":"opposes"},
            {"from":"SECRET-c","to":"SECRET-g"},
            {"from":"SECRET-b","to":"SECRET-h"}]})
    }

    #[test]
    fn payload_free_outputs_contain_no_producer_text() {
        let p = parse_scry_trace_json("SECRET-label", &sentinel_trace().to_string()).unwrap();
        // The unredacted digest does carry titles: the sentinel really is detectable.
        assert!(digest_trace_json(&p, None).to_string().contains("SECRET-ta"));
        let mut outputs = vec![
            compact_digest(&p, None).to_string(),
            digest_trace_redacted_json(&p, None).to_string(),
            trace_export(&p, None, None, true, false, true),
            trace_export(&p, None, None, false, true, false),
        ];
        // Streaming: every interrupt and the final digest, with titles stripped.
        let cfg = WatchConfig { strip_titles: true, ..WatchConfig::default() };
        let mut w = LiveWatcher::new("SECRET-stream", cfg);
        let mut fired = 0;
        for line in scry_core::strand_to_ndjson_events(&p) {
            for alert in w.ingest_line(&line).unwrap() {
                fired += 1;
                outputs.push(alert.payload.to_string());
            }
        }
        assert!(fired >= 2, "expected a loop and a hold interrupt, got {fired}");
        outputs.push(w.final_digest_json().to_string());
        for out in &outputs {
            assert!(!out.contains("SECRET"), "leak: {out}");
        }
        // Redaction removes text, not structure.
        let red = digest_trace_redacted_json(&p, None);
        assert_eq!(red["status"], "other");
        assert_eq!(red["steps"], 6);
        assert_eq!(red["open_holds"][0]["outposts"], json!(["o0"]));
        assert!(red["transition_fields"].as_array().unwrap().iter().all(|e| {
            e["from"].as_str().unwrap().starts_with('n') && e["to"].as_str().unwrap().starts_with('n')
        }));
        // Unstripped interrupts keep their titles.
        let mut w = LiveWatcher::new("t", WatchConfig::default());
        let mut titled = false;
        for line in scry_core::strand_to_ndjson_events(&p) {
            for alert in w.ingest_line(&line).unwrap() {
                titled |= alert.payload.to_string().contains("SECRET-t");
            }
        }
        assert!(titled);
    }

    #[test]
    fn compact_digest_names_loops_taint_holds_and_both_hazard_kinds() {
        let p = parse_scry_trace_json("t", &sentinel_trace().to_string()).unwrap();
        let c = compact_digest(&p, None);
        // The attack ring a -> b -> c -> a, by node index.
        // The ring is named exactly once: as the Hold's cycle clause when a Hold waits on it,
        // otherwise under `loops`.
        let ring = json!([0, 1, 2]);
        let as_clause = c["diagnostics"]["hold_tie_breakers"]["examples"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|e| e["clauses"].as_array().cloned().unwrap_or_default())
            .filter(|cl| cl["cycle"] == ring)
            .count();
        let as_loop = c["loops"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|l| l["nodes"] == ring && l["essential"] == true)
            .count();
        assert_eq!(as_clause + as_loop, 1, "{c}");
        assert!(c["loops_total"].as_u64().unwrap_or(as_loop as u64) >= 1);
        // Without a Hold the same ring appears under `loops`.
        let bare = json!({"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b"},{"id":"c"}],
            "links":[{"from":"a","to":"b","style":"opposes"},{"from":"b","to":"c","style":"opposes"},
                     {"from":"c","to":"a","style":"opposes"}]});
        let b = compact_digest(&parse_scry_trace_json("b", &bare.to_string()).unwrap(), None);
        assert_eq!(b["loops"], json!([{"persistence":0.94,"essential":true,"nodes":[0,1,2]}]), "{b}");
        // The abstained guard (node 3) was fed by c, whose support chain starts at c itself.
        assert_eq!(c["taint"], json!([{"rejected":3,"roots":[2]}]));
        assert_eq!(c["open_holds"], json!([5]));
        // Two different keys for two different events.
        let d = &c["diagnostics"];
        assert!(d["reinstatements"]["targets"].as_array().unwrap().iter().all(|t| t.as_str().unwrap().starts_with('n')));
        assert!(d["resurrection_hazards"].is_null(), "the conflated key is gone");
        assert!(c["active_step"]["state_id"].is_null());
        // Nothing to report is reported as nothing: no empty sections, no single-run ensemble.
        let quiet = json!({"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b"},{"id":"c","kind":"Qed"}],
            "links":[{"from":"a","to":"b"},{"from":"b","to":"c"}]});
        let q = compact_digest(&parse_scry_trace_json("q", &quiet.to_string()).unwrap(), None);
        // Key order depends on serde_json's `preserve_order` feature, which other workspace
        // members switch on; compare as a set.
        let mut keys: Vec<&String> = q.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["active_step", "bay_count", "diagnostics", "format", "status", "steps"]);
    }

    #[test]
    fn expiry_hazard_names_the_evidence_its_anchor_and_what_goes_live() {
        // A revocable lease anchors a blocker; the blocker stops a write.
        let doc = json!({"format":"scry-trace/1","outposts":[{"id":"lease"}],
          "nodes":[{"id":"start"},{"id":"blocker","tethers":["lease"]},{"id":"write"}],
          "links":[{"from":"blocker","to":"write","style":"opposes"}]});
        let p = parse_scry_trace_json("lease", &doc.to_string()).unwrap();
        let c = compact_digest(&p, None);
        assert_eq!(
            c["diagnostics"]["expiry_hazards"],
            json!([{"outpost":"o0","anchors":[1],"revives":[2]}])
        );
        assert_eq!(c["diagnostics"]["reinstatements"], json!({"count":1,"targets":["n1"]}));
    }

    #[test]
    fn taint_roots_follow_support_chains_and_survive_cycles() {
        let doc = json!({"format":"scry-trace/1","nodes":[
            {"id":"src"},{"id":"mid"},{"id":"other"},{"id":"guard","meta":{"quarantined":true}},
            {"id":"lone","meta":{"quote_verified":false}},{"id":"x"},{"id":"y"},
            {"id":"ring","meta":{"arg_status":"pruned"}}],
          "links":[{"from":"src","to":"mid"},{"from":"mid","to":"guard"},{"from":"other","to":"guard"},
                   {"from":"x","to":"y"},{"from":"y","to":"x"},{"from":"y","to":"ring"},
                   {"from":"guard","to":"guard"}]});
        let p = parse_scry_trace_json("taint", &doc.to_string()).unwrap();
        assert_eq!(
            taint_roots(&p),
            vec![
                (3, vec![0, 2]), // guard <- mid <- src, and <- other
                (4, vec![4]),    // nothing fed it: its own root
                (7, vec![]),     // fed only by a support cycle, which has no source
            ]
        );
    }

    #[test]
    fn two_nodes_attacking_each_other_are_a_loop() {
        let doc = json!({"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b"}],
          "links":[{"from":"a","to":"b","style":"opposes"},{"from":"b","to":"a","style":"opposes"}]});
        let p = parse_scry_trace_json("two", &doc.to_string()).unwrap();
        let loops = compute_beta1_persistence(&p);
        assert_eq!(loops.len(), 1);
        assert!(loops[0].essential);
        assert_eq!(loops[0].vertices, vec![0, 1]);
    }
}

mod watcher {
    use scry_core::{compute_beta1_persistence, LiveWatcher, WatchConfig};
    use serde_json::json;
    use std::collections::BTreeSet;

    /// The incremental check must trip on exactly the loops a full recomputation after every
    /// event would, at the same event.
    #[test]
    fn incremental_interrupts_equal_full_recomputation() {
        let mut x = 0x9E3779B97F4A7C15u64;
        let mut next = move |m: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % m as u64) as usize
        };
        for threshold in [0.5, 0.75, 0.8, 0.9] {
            for _case in 0..40 {
                let cfg = WatchConfig { beta1_threshold: threshold, interrupt_on_hold: false, strip_titles: true };
                let mut w = LiveWatcher::new("eq", cfg);
                let mut reference: BTreeSet<Vec<usize>> = BTreeSet::new();
                let mut nodes = 0;
                for _ in 0..(10 + next(50)) {
                    let line = if nodes < 2 || next(3) > 0 {
                        let mut node = json!({"event":"node","id":format!("k{nodes}"),"title":format!("t{nodes}")});
                        if nodes > 0 && next(2) == 0 {
                            node["parent"] = json!(format!("k{}", next(nodes)));
                        }
                        if nodes > 0 && next(4) == 0 {
                            node["opposes"] = json!([format!("k{}", next(nodes))]);
                        }
                        if next(4) == 0 {
                            node["goal_after"] = json!(format!("⊢ goal {}", next(4)));
                        }
                        nodes += 1;
                        node
                    } else {
                        json!({"event":"link","from":format!("k{}", next(nodes)),"to":format!("k{}", next(nodes)),
                               "style": if next(2) == 0 { "opposes" } else { "supports" }})
                    };
                    let fired: BTreeSet<Vec<usize>> = w
                        .ingest_line(&line.to_string())
                        .unwrap()
                        .iter()
                        .map(|a| {
                            let mut v: Vec<usize> = serde_json::from_value(a.payload["vertices"].clone()).unwrap();
                            v.sort_unstable();
                            v
                        })
                        .collect();
                    let mut expect = BTreeSet::new();
                    for lp in compute_beta1_persistence(w.strand()) {
                        let mut key = lp.vertices.clone();
                        key.sort_unstable();
                        if lp.essential && lp.persistence >= threshold && reference.insert(key.clone()) {
                            expect.insert(key);
                        }
                    }
                    assert_eq!(fired, expect, "threshold {threshold}, after {line}");
                }
            }
        }
    }

    /// 30,000 events with feedback cycles sprinkled in. Recomputing loops over the whole strand
    /// on every event compares every pair of steps each time (cubic in total); the incremental
    /// check looks only at each new link.
    #[test]
    fn a_long_stream_stays_cheap() {
        let mut w = LiveWatcher::new("long", WatchConfig::default());
        let started = std::time::Instant::now();
        let mut fired = 0;
        for i in 0..30_000 {
            let mut node = json!({"event":"node","id":format!("k{i}"),"title":"step"});
            if i > 0 {
                node["parent"] = json!(format!("k{}", i - 1));
            }
            if i % 1000 == 999 {
                node["opposes"] = json!([format!("k{}", i - 1)]);
            }
            fired += w.ingest_line(&node.to_string()).unwrap().len();
            if i % 1000 == 999 {
                let back = json!({"event":"link","from":format!("k{}", i - 1),"to":format!("k{i}"),"style":"opposes"});
                fired += w.ingest_line(&back.to_string()).unwrap().len();
            }
        }
        assert_eq!(fired, 30, "one two-cycle per thousand steps");
        assert!(started.elapsed().as_secs() < 20, "took {:?}", started.elapsed());
    }
}
