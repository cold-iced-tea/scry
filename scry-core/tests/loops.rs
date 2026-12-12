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
