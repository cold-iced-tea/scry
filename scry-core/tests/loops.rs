//! Loop detection on shapes the published assay corpus did not contain. Each test here failed
//! before the fix it names (see docs/benchmarks/heldout-assay-1.md).

use scry_core::lean::parse_scry_trace_json;
use scry_core::persistence::{compute_beta1_persistence, PersistenceLoop};
use serde_json::{json, Value};

/// The digest keeps loops that are essential or at least this persistent.
const KEPT: f32 = 0.25;

fn plain(n: usize) -> Vec<Value> {
    (0..n)
        .map(|j| json!({"id": j.to_string(), "title": format!("op{j} shard{j} key{}", j * 7 + 1000)}))
        .collect()
}

fn loops(nodes: Vec<Value>, links: Vec<Value>) -> Vec<PersistenceLoop> {
    let doc = json!({"format": "scry-trace/1", "nodes": nodes, "links": links});
    let strand = parse_scry_trace_json("test", &doc.to_string()).expect("valid trace");
    compute_beta1_persistence(&strand)
        .into_iter()
        .filter(|l| l.essential || l.persistence >= KEPT)
        .collect()
}

fn sorted(l: &PersistenceLoop) -> Vec<usize> {
    let mut v = l.vertices.clone();
    v.sort_unstable();
    v
}

#[test]
fn a_trace_of_distinct_steps_has_no_loop() {
    for n in [3, 20, 66, 150] {
        assert!(loops(plain(n), vec![]).is_empty(), "n = {n}");
    }
}

#[test]
fn an_exact_repeat_is_a_loop_at_every_distance_from_two_up() {
    for n in [20usize, 65, 150] {
        for gap in 2..=12usize {
            for start in [1usize, n / 2 - 6, n - gap - 2] {
                let mut nodes = plain(n);
                nodes[start + gap]["title"] = nodes[start]["title"].clone();
                let found = loops(nodes, vec![]);
                let want: Vec<usize> = (start..=start + gap).collect();
                assert_eq!(
                    found.iter().map(sorted).collect::<Vec<_>>(),
                    vec![want],
                    "n = {n}, gap = {gap}, start = {start}"
                );
            }
        }
    }
}

#[test]
fn an_immediate_repeat_is_a_stutter_not_a_loop() {
    let mut nodes = plain(40);
    nodes[11]["title"] = nodes[10]["title"].clone();
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn producer_labels_do_not_make_unrelated_steps_look_alike() {
    // Two of three title words shared: Jaccard distance 0.5, over the 0.48 threshold. The
    // node kind and the truth label are categories, not state, and must not close the gap.
    for labelled in [false, true] {
        let mut nodes = plain(66);
        nodes[7]["title"] = json!("lookup shard7 key123");
        nodes[18]["title"] = json!("lookup shard18 key123");
        if labelled {
            for node in &mut nodes {
                node["kind"] = json!("Move");
                node["meta"] = json!({"truth": "in"});
            }
        }
        assert!(loops(nodes, vec![]).is_empty(), "labelled = {labelled}");
    }
}

#[test]
fn an_attack_ring_of_any_length_is_reported_once_and_alone() {
    for size in 2..=14usize {
        let n = 60;
        let start = 20;
        let gate = start + size;
        let mut nodes = plain(n);
        nodes[gate]["kind"] = json!("Hole");
        let mut links = vec![];
        for j in start..gate {
            let to = if j + 1 < gate { j + 1 } else { start };
            links.push(json!({"from": j.to_string(), "to": to.to_string(), "style": "opposes"}));
            links.push(json!({"from": j.to_string(), "to": gate.to_string(), "style": "supports"}));
        }
        let found = loops(nodes, links);
        let ring: Vec<usize> = (start..gate).collect();
        assert_eq!(found.len(), 1, "size = {size}: {:?}", found.iter().map(sorted).collect::<Vec<_>>());
        assert_eq!(sorted(&found[0]), ring, "size = {size}");
        assert!(found[0].essential, "size = {size}");
    }
}

#[test]
fn two_side_notes_with_the_same_text_are_not_a_return() {
    let mut nodes = plain(30);
    for side in [11, 13] {
        nodes[side]["title"] = json!("buffer flushed");
        nodes[side]["side_of"] = json!("10");
    }
    assert!(loops(nodes, vec![]).is_empty());
}

// ---- Real-trace shapes (docs/benchmarks/real-traces.md) ---------------------------------

fn step(id: usize, title: &str, detail: &str) -> Value {
    json!({"id": id.to_string(), "title": title, "detail": detail})
}

/// `rounds` runs of a `body`-step template, each step carrying item-specific detail.
fn for_each(rounds: usize, body: usize) -> Vec<Value> {
    let mut nodes = vec![json!({"id": "root", "kind": "Root", "title": "run"})];
    for r in 0..rounds {
        for b in 0..body {
            let id = nodes.len();
            nodes.push(step(id, &format!("op{b} · op"), &format!("data.op{b} item {r} -> {}", r * 31 + b)));
        }
    }
    nodes.push(json!({"id": "end", "kind": "Qed", "title": "Qed · returned"}));
    nodes
}

#[test]
fn planned_iteration_over_items_is_not_a_loop() {
    for (rounds, body) in [(2, 3), (3, 1), (8, 13), (40, 5)] {
        assert!(loops(for_each(rounds, body), vec![]).is_empty(), "{rounds} x {body}");
    }
}

#[test]
fn iteration_stays_quiet_when_some_steps_are_identical_every_round() {
    // One step of the body has the same input and output for every item, and a branch
    // decision recurs: neither is a return while the rest of the body advances.
    let mut nodes = for_each(12, 6);
    for (i, node) in nodes.iter_mut().enumerate() {
        if i >= 1 && (i - 1) % 6 == 2 && node["kind"].is_null() {
            node["detail"] = json!("data.flatten [] -> 0 items");
        }
        if i >= 1 && (i - 1) % 6 == 4 && node["kind"].is_null() {
            *node = json!({"id": i.to_string(), "kind": "Split", "title": "x == 1 · branch.else", "detail": "else selected"});
        }
    }
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn iteration_with_branches_of_different_length_is_not_a_loop() {
    // for item: check; if odd { a; b } else { c }. `check` is identical for every item.
    let mut nodes = vec![json!({"id": "root", "kind": "Root", "title": "run"})];
    for item in 0..9 {
        let n = nodes.len();
        nodes.push(step(n, "check · op", "data.count [] -> 0"));
        let arms: &[&str] = if item % 2 == 1 { &["a · op", "b · op"] } else { &["c · op"] };
        for arm in arms {
            let n = nodes.len();
            nodes.push(step(n, arm, &format!("work on item {item}")));
        }
    }
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn a_round_repeated_exactly_is_a_loop() {
    // A, B, A, B with nothing changing: a deterministic retry.
    let mut nodes = plain(20);
    for (i, title) in [(8, "fetch page"), (9, "parse page"), (10, "fetch page"), (11, "parse page")] {
        nodes[i] = step(i, title, "same input -> same output");
    }
    let found = loops(nodes, vec![]);
    assert!(!found.is_empty());
    assert!(found.iter().all(|l| l.vertices.iter().all(|v| (8..=11).contains(v))), "{:?}", found.iter().map(sorted).collect::<Vec<_>>());
}

#[test]
fn the_same_operation_on_different_inputs_is_not_a_return() {
    let mut nodes = plain(20);
    nodes[5] = step(5, "read · op", "file.read a.rs -> 120 lines");
    nodes[9] = step(9, "read · op", "file.read b.rs -> 40 lines");
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn a_changed_retry_after_a_failure_is_a_loop() {
    let mut nodes = plain(20);
    nodes[5] = step(5, "commit · op", "git.commit msg one");
    nodes[6] = json!({"id": "6", "title": "commit · op.refused", "detail": "hook rejected", "dead_end": true});
    nodes[7] = step(7, "commit · op", "git.commit msg two");
    let found = loops(nodes.clone(), vec![]);
    assert_eq!(found.iter().map(sorted).collect::<Vec<_>>(), vec![vec![5, 6, 7]]);
    // Without the failure between them the two commits are just two commits.
    nodes[6] = step(6, "status · op", "git.status -> clean");
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn forward_links_and_error_shortcuts_never_make_a_loop() {
    // root -> end shortcut, two error nodes opposing the end: the shape of a failed run.
    let mut nodes = plain(6);
    nodes[0]["kind"] = json!("Root");
    for i in [3, 4] {
        nodes[i]["dead_end"] = json!(true);
    }
    nodes[5]["dead_end"] = json!(true);
    let link = |from: usize, to: usize, style: &str| json!({"from": from.to_string(), "to": to.to_string(), "style": style});
    let links = vec![
        link(0, 5, "supports"),
        link(3, 5, "opposes"),
        link(4, 5, "opposes"),
        link(0, 2, "supports"),
        link(1, 4, "supports"),
        link(2, 5, "supports"),
    ];
    assert!(loops(nodes, links).is_empty());
}

#[test]
fn several_children_of_one_kind_are_not_a_loop() {
    let mut nodes = plain(12);
    for (i, node) in nodes.iter_mut().enumerate().skip(4).take(5) {
        *node = json!({"id": i.to_string(), "kind": "Subgoal", "title": "child · scan (returned)", "detail": format!("child run {}", i * 7919)});
    }
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn a_long_repeated_body_is_cheap_and_reports_nothing() {
    // 360 rounds of a 13-step body (4,682 nodes): the shape that took minutes and gigabytes.
    let nodes = for_each(360, 13);
    let doc = json!({"format": "scry-trace/1", "nodes": nodes});
    let strand = parse_scry_trace_json("test", &doc.to_string()).unwrap();
    let start = std::time::Instant::now();
    let found = compute_beta1_persistence(&strand);
    let took = start.elapsed();
    assert!(found.is_empty(), "{} loops", found.len());
    // Unoptimised build on a busy machine; the release figure is in docs/pressure.md.
    assert!(took.as_millis() < 2_000, "{took:?}");
}

#[test]
fn a_failed_run_names_its_failing_step() {
    use scry_core::digest::compact_digest;
    let mut nodes = plain(8);
    nodes[6] = json!({"id": "6", "kind": "Subgoal", "title": "assert · op.refused", "detail": "tests failed", "dead_end": true});
    nodes[7] = json!({"id": "7", "kind": "Subgoal", "title": "invalid", "dead_end": true});
    let links = vec![json!({"from": "6", "to": "7", "style": "opposes"}), json!({"from": "0", "to": "7", "style": "supports"})];
    let doc = json!({"format": "scry-trace/1", "status": "invalid", "nodes": nodes, "links": links});
    let strand = parse_scry_trace_json("test", &doc.to_string()).unwrap();
    let compact = compact_digest(&strand, None);
    assert_eq!(compact["failure"], json!({"step": 6, "after": 5}));
    assert!(compact["loops"].is_null());
    assert!(!compact.to_string().contains("assert"), "compact stays payload-free");
    let full = scry_core::digest_trace_json(&strand, None);
    assert_eq!(full["failure"]["title"], "assert · op.refused");
    // A successful run has no failure section.
    let ok = json!({"format": "scry-trace/1", "status": "proved", "nodes": plain(5)});
    let ok = parse_scry_trace_json("ok", &ok.to_string()).unwrap();
    assert!(compact_digest(&ok, None)["failure"].is_null());
}

#[test]
fn duplicate_items_in_an_iteration_are_not_a_stuck_run() {
    // Items 4 and 5 (and 9, 10, 11) are identical, so whole rounds repeat exactly, but the
    // rounds around them have the same steps on different items.
    let mut nodes = vec![json!({"id": "root", "kind": "Root", "title": "run"})];
    for item in [0, 1, 2, 3, 4, 4, 6, 7, 8, 9, 9, 9, 12] {
        for b in 0..5 {
            let id = nodes.len();
            nodes.push(step(id, &format!("op{b} · op"), &format!("data.op{b} item {item}")));
        }
    }
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn a_failed_item_does_not_turn_the_next_items_into_retries() {
    // Sibling child runs: one fails, the iteration carries on.
    let mut nodes = plain(4);
    for (k, outcome) in ["returned", "returned", "invalid", "returned", "returned", "returned"].iter().enumerate() {
        let id = nodes.len();
        nodes.push(json!({"id": id.to_string(), "kind": "Subgoal", "title": format!("child · scan ({outcome})"),
            "detail": format!("child run {}", k * 7919), "dead_end": *outcome == "invalid"}));
    }
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn a_nested_iteration_over_duplicate_items_is_not_a_stuck_run() {
    // Outer body: prepare, then an inner body (inside, counts, hit) once per hunk. Some
    // items have two or three identical hunks, and nothing around the inner rounds matches.
    let mut nodes = vec![json!({"id": "root", "kind": "Root", "title": "run"})];
    for (item, hunks) in [(0, 1), (1, 2), (2, 3), (3, 1), (4, 2)] {
        let id = nodes.len();
        nodes.push(step(id, "prepare · op", &format!("item {item}")));
        for _ in 0..hunks {
            for name in ["inside", "counts", "hit"] {
                let id = nodes.len();
                nodes.push(step(id, &format!("{name} · op"), &format!("data.{name} item {item}")));
            }
        }
    }
    assert!(loops(nodes, vec![]).is_empty());
}

#[test]
fn a_repetition_that_lasts_until_a_failed_run_ends_is_always_a_loop() {
    // The same tool is used on other inputs earlier, then the run goes round on one input
    // until it is cut off mid-round and fails.
    let mut nodes = vec![json!({"id": "root", "kind": "Root", "title": "run"})];
    for item in 0..4 {
        for name in ["read", "parse"] {
            let id = nodes.len();
            nodes.push(step(id, &format!("{name} · op"), &format!("{name} file{item}")));
        }
    }
    let first = nodes.len();
    for _ in 0..5 {
        for name in ["read", "parse"] {
            let id = nodes.len();
            nodes.push(step(id, &format!("{name} · op"), &format!("{name} file9")));
        }
    }
    let id = nodes.len();
    nodes.push(step(id, "read · op", "read file9"));
    nodes.push(json!({"id": "end", "kind": "Subgoal", "title": "exhausted", "dead_end": true}));
    let found = loops(nodes.clone(), vec![]);
    assert!(!found.is_empty());
    assert!(found.iter().all(|l| l.vertices.iter().all(|&v| v >= first)));
    // The same rounds followed by other successful work are duplicate items.
    nodes.pop();
    nodes.pop();
    for item in 20..23 {
        for name in ["read", "parse"] {
            let id = nodes.len();
            nodes.push(step(id, &format!("{name} · op"), &format!("{name} file{item}")));
        }
    }
    assert!(loops(nodes, vec![]).is_empty());
}

// ---- Keystones: only non-trivial bottlenecks ---------------------------------------------

mod keystones {
    use super::*;
    use scry_core::diagnostics::diagnose;
    use scry_core::digest::compact_digest;

    fn chain(n: usize) -> (Vec<Value>, Vec<Value>) {
        let mut nodes = plain(n);
        nodes[0]["kind"] = json!("Root");
        nodes[n - 1]["kind"] = json!("Qed");
        let links = (1..n)
            .map(|i| json!({"from": (i - 1).to_string(), "to": i.to_string(), "style": "supports"}))
            .collect();
        (nodes, links)
    }

    fn strand(nodes: Vec<Value>, links: Vec<Value>, outposts: Vec<Value>) -> scry_core::ProofStrand {
        let doc = json!({"format": "scry-trace/1", "nodes": nodes, "links": links, "outposts": outposts});
        parse_scry_trace_json("test", &doc.to_string()).unwrap()
    }

    #[test]
    fn a_conflict_free_pipeline_has_no_keystones_and_spends_no_pair_search() {
        // Serial chain, each step with its own outpost; then the long real-trace shape.
        let (mut nodes, links) = chain(40);
        let outposts: Vec<Value> = (0..40).map(|i| json!({"id": format!("tool{i}")})).collect();
        for (i, node) in nodes.iter_mut().enumerate() {
            node["tethers"] = json!([format!("tool{i}")]);
        }
        let p = strand(nodes, links, outposts);
        let d = diagnose(&p);
        assert!(d.keystones.is_empty() && !d.pair_cuts_truncated);
        assert!(compact_digest(&p, None)["diagnostics"]["keystones"].is_null());

        let (nodes, links) = chain(4_700);
        let p = strand(nodes, links, vec![]);
        let start = std::time::Instant::now();
        let d = diagnose(&p);
        assert!(d.keystones.is_empty() && !d.pair_cuts_truncated);
        assert!(start.elapsed().as_millis() < 1_000, "{:?}", start.elapsed());
    }

    #[test]
    fn a_shared_outpost_is_a_keystone_and_the_steps_between_are_not() {
        let (mut nodes, links) = chain(12);
        nodes[3]["tethers"] = json!(["cache"]);
        nodes[8]["tethers"] = json!(["cache"]);
        nodes[5]["tethers"] = json!(["own"]);
        let p = strand(nodes, links, vec![json!({"id": "cache"}), json!({"id": "own"})]);
        let d = diagnose(&p);
        let cuts: Vec<String> = d.keystones.iter().map(|(v, product)| format!("{v}: {product:?}")).collect();
        assert_eq!(d.keystones.len(), 1, "{cuts:?}");
        assert_eq!(d.keystones[0].0, 11);
        let text = cuts.join(" ");
        assert!(text.contains("Outpost(0)") && !text.contains("Outpost(1)") && !text.contains("Node("), "{text}");
    }

    #[test]
    fn rounds_of_one_step_template_are_one_consumer_of_an_outpost() {
        // Twenty rounds of a two-step body; every round's first step uses the same outpost.
        let mut nodes = vec![json!({"id": "0", "kind": "Root", "title": "run"})];
        for round in 0..20 {
            let id = nodes.len();
            nodes.push(json!({"id": id.to_string(), "title": "read · op", "detail": format!("item {round}"), "tethers": ["file.read"]}));
            let id = nodes.len();
            nodes.push(json!({"id": id.to_string(), "title": "count · op", "detail": format!("item {round}")}));
        }
        let end = nodes.len();
        nodes.push(json!({"id": end.to_string(), "kind": "Qed", "title": "Qed"}));
        let links: Vec<Value> = (1..=end)
            .map(|i| json!({"from": (i - 1).to_string(), "to": i.to_string(), "style": "supports"}))
            .collect();
        let p = strand(nodes.clone(), links.clone(), vec![json!({"id": "file.read"})]);
        assert!(diagnose(&p).keystones.is_empty());
        // A second, different step resting on it makes it shared evidence.
        nodes[2]["tethers"] = json!(["file.read"]);
        let p = strand(nodes, links, vec![json!({"id": "file.read"})]);
        let d = diagnose(&p);
        assert_eq!(d.keystones.len(), 1);
        assert!(format!("{:?}", d.keystones[0].1).contains("Outpost(0)"));
    }

    #[test]
    fn a_dispute_and_the_premises_of_its_attack_are_keystones() {
        // 0 -> 1 -> 2 -> ... -> 9 (Qed). Node 12 attacks step 4; node 13, resting on premise
        // 11, attacks 12 and so defends the chain.
        let (mut nodes, mut links) = chain(10);
        for (i, title) in [(10, "spare"), (11, "premise"), (12, "objection"), (13, "rebuttal")] {
            nodes.push(json!({"id": i.to_string(), "title": title}));
        }
        let link = |from: usize, to: usize, style: &str| json!({"from": from.to_string(), "to": to.to_string(), "style": style});
        links.extend([link(12, 4, "opposes"), link(13, 12, "opposes"), link(11, 13, "supports")]);
        let p = strand(nodes, links, vec![]);
        let d = diagnose(&p);
        let qed = d.keystones.iter().find(|(v, _)| *v == 9).expect("the conclusion has keystones");
        let text = format!("{:?}", qed.1);
        // The rebuttal and its premise hold the conclusion up; so do the disputed step and
        // what follows it. The plain steps before the dispute are not listed.
        for wanted in ["Node(13)", "Node(11)", "Node(4)", "Node(6)"] {
            assert!(text.contains(wanted), "{wanted} missing from {text}");
        }
        for plain in ["Node(1)", "Node(2)", "Node(3)", "Node(10)"] {
            assert!(!text.contains(&format!("{plain})")) && !text.contains(&format!("{plain}]")), "{plain} listed in {text}");
        }
    }

    #[test]
    fn asking_about_one_verdict_still_lists_every_cut() {
        let (nodes, links) = chain(8);
        let p = strand(nodes, links, vec![]);
        assert!(diagnose(&p).keystones.is_empty());
        let answer = scry_core::query::keystones(&p, "7").unwrap();
        assert_eq!(answer["total_combinations"], 7, "{answer}");
    }
}
