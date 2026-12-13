//! Bandit Bob Round 22 regression tests:
//! - `scry-wave3-bb-r22-0011`: `compute_revisit_orbital_rings` counts `overflow_accs` revisits
//!   (both evicted and remaining) without falsely setting `capped` on lossless cold 1-visit
//!   eviction; `compare_rcore_traces` diffs `links`, `status`, `side_of`, `outposts`, `tethers`,
//!   and `Opposes` `β₁` cycles.
//! - `scry-wave3-bb-r22-0012`: `LiveWatcher::ingest_line` rejects unknown event types
//!   (`heartbeat`/`status`/`done`/`metrics`), fails closed on unknown/uppercase/non-string link
//!   `style` (`OPPOSES`) and node `kind`, rejects raw numeric link `from`/`to` indices, and
//!   rejects duplicate or non-string outpost/node IDs.

use scry_core::{
    compare_rcore_traces, compute_revisit_orbital_rings, Link, LinkStyle, LiveWatcher, Node,
    NodeKind, Outpost, ProofStrand, QueryFrontierEvent, Tether, WatchConfig, MAX_TRACKED_SYMBOLS,
};

fn mk_event(step: usize, sym: &str) -> QueryFrontierEvent {
    QueryFrontierEvent {
        step,
        symbol_id: sym.to_string(),
        action: "query".to_string(),
        status: "ok".to_string(),
    }
}

fn mk_node(id: usize, title: &str) -> Node {
    Node {
        id,
        step_num: (id + 1) as u64,
        kind: NodeKind::Auto,
        title: title.to_string(),
        tactic: "simp".to_string(),
        goal_state: format!("⊢ G{id}"),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    }
}

fn mk_strand(title: &str, status: &str, nodes: Vec<Node>) -> ProofStrand {
    ProofStrand {
        theorem: title.to_string(),
        statement: String::new(),
        source_label: "test".to_string(),
        status: status.to_string(),
        nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    }
}

#[test]
fn bb_r22_0011_flight_recorder_overflow_revisits_no_false_cap_and_rcore_structural_diffs() {
    // 1. Lossless cold 1-visit eviction after MAX_TRACKED_SYMBOLS one-offs must NOT set capped=true.
    let mut cold_evict = Vec::with_capacity(MAX_TRACKED_SYMBOLS + 4);
    for i in 0..MAX_TRACKED_SYMBOLS {
        cold_evict.push(mk_event(i, &format!("cold_{i:04}")));
    }
    cold_evict.push(mk_event(MAX_TRACKED_SYMBOLS, "loop_sym"));
    cold_evict.push(mk_event(MAX_TRACKED_SYMBOLS + 1, "loop_sym"));
    cold_evict.push(mk_event(MAX_TRACKED_SYMBOLS + 2, "loop_sym"));
    let rep_cold = compute_revisit_orbital_rings(&cold_evict, 32);
    assert!(
        !rep_cold.capped,
        "lossless cold 1-visit eviction must not falsely set capped=true"
    );
    assert_eq!(rep_cold.rings.len(), 1);
    assert_eq!(rep_cold.rings[0].symbol_id, "loop_sym");
    assert_eq!(rep_cold.rings[0].revisit_count, 3);
    assert_eq!(rep_cold.total_revisits, 2);

    // 2. Overflow table revisits (both remaining in overflow_accs AND evicted from overflow_accs)
    //    must be accurately counted in total_revisits, and capped must be true.
    let extra_overflow = 80usize; // > MAX_OVERFLOW_CANDIDATES (64) so overflow eviction triggers
    let mut sat_events = Vec::with_capacity((MAX_TRACKED_SYMBOLS + extra_overflow) * 2);
    for i in 0..MAX_TRACKED_SYMBOLS {
        let s = format!("warm_{i:04}");
        sat_events.push(mk_event(i * 2, &s));
        sat_events.push(mk_event(i * 2 + 1, &s));
    }
    let base = MAX_TRACKED_SYMBOLS * 2;
    for j in 0..extra_overflow {
        let s = format!("ov_{j:03}");
        sat_events.push(mk_event(base + j * 2, &s));
        sat_events.push(mk_event(base + j * 2 + 1, &s));
    }
    let rep_ov = compute_revisit_orbital_rings(&sat_events, 32);
    assert!(rep_ov.capped, "true overflow after warm saturation must set capped=true");
    assert_eq!(
        rep_ov.total_revisits,
        MAX_TRACKED_SYMBOLS + extra_overflow,
        "total_revisits must include all tracked, remaining-overflow, and evicted-overflow revisits"
    );

    // 3. compare_rcore_traces: identical 3-node sequences where failing adds a 3-node Opposes
    //    beta1 cycle and flips status to 'cycling'.
    let base_nodes = vec![mk_node(0, "s0"), mk_node(1, "s1"), mk_node(2, "s2")];
    let baseline = mk_strand("thm", "proved", base_nodes.clone());
    let mut failing = mk_strand("thm", "cycling", base_nodes.clone());
    failing.links = vec![
        Link {
            from: 0,
            to: 1,
            style: LinkStyle::Opposes,
        },
        Link {
            from: 1,
            to: 2,
            style: LinkStyle::Opposes,
        },
        Link {
            from: 2,
            to: 0,
            style: LinkStyle::Opposes,
        },
    ];
    let cmp_cycle = compare_rcore_traces(&baseline, &failing);
    assert!(
        cmp_cycle.first_divergence.is_some(),
        "Opposes beta1 cycle + status flip must not return first_divergence: None"
    );
    assert!(cmp_cycle.status_changed);
    assert_eq!(cmp_cycle.opposes_link_delta, 3);
    assert!(cmp_cycle.failing_beta1_cycles >= 1);
    assert!(cmp_cycle.beta1_cycle_delta >= 1);
    assert!(cmp_cycle.structural_divergences.contains(&"status".to_string()));
    assert!(cmp_cycle.structural_divergences.contains(&"links".to_string()));
    assert!(cmp_cycle
        .structural_divergences
        .contains(&"beta1_cycles".to_string()));

    // 4. Status-only flip reports divergence.
    let status_fail = mk_strand("thm", "cycling", base_nodes.clone());
    let cmp_status = compare_rcore_traces(&baseline, &status_fail);
    assert_eq!(cmp_status.first_divergence, Some(3));
    assert!(cmp_status.status_changed);
    assert_eq!(cmp_status.structural_divergences, vec!["status".to_string()]);

    // 5. side_of-only difference reports divergence at the exact step.
    let mut side_nodes = base_nodes.clone();
    side_nodes[1].side_of = Some(0);
    let side_fail = mk_strand("thm", "proved", side_nodes);
    let cmp_side = compare_rcore_traces(&baseline, &side_fail);
    assert_eq!(cmp_side.shared_prefix_len, 1);
    assert_eq!(cmp_side.first_divergence, Some(1));
    assert!(cmp_side.structural_divergences.contains(&"side_of".to_string()));

    // 6. Outpost-only difference reports divergence.
    let mut op_fail = mk_strand("thm", "proved", base_nodes.clone());
    op_fail.outposts.push(Outpost {
        id: 0,
        name: "Mathlib".to_string(),
        library: "Mathlib".to_string(),
        shared_theorems: vec!["Nat.add_comm".to_string()],
    });
    let cmp_op = compare_rcore_traces(&baseline, &op_fail);
    assert_eq!(cmp_op.first_divergence, Some(3));
    assert_eq!(cmp_op.outpost_delta, 1);
    assert!(cmp_op.structural_divergences.contains(&"outposts".to_string()));

    // 7. Tether-only difference reports divergence at the tethered step.
    let mut tether_fail = mk_strand("thm", "proved", base_nodes);
    tether_fail.tethers.push(Tether {
        node_id: 1,
        outpost_id: 0,
        dead_end: false,
    });
    let cmp_tether = compare_rcore_traces(&baseline, &tether_fail);
    assert_eq!(cmp_tether.first_divergence, Some(1));
    assert_eq!(cmp_tether.tether_delta, 1);
    assert!(cmp_tether.structural_divergences.contains(&"tethers".to_string()));

    // 8. Identical traces still report first_divergence: None and empty structural_divergences.
    let cmp_same = compare_rcore_traces(&baseline, &baseline);
    assert_eq!(cmp_same.first_divergence, None);
    assert!(cmp_same.structural_divergences.is_empty());
}

#[test]
fn bb_r22_0012_watch_rejects_unknown_events_fail_closed_style_kind_numeric_links_and_dup_outposts() {
    let mut w = LiveWatcher::new(
        "bb-r22-0012",
        WatchConfig {
            beta1_threshold: 0.5,
            interrupt_on_hold: true,
        },
    );

    // 1. Unknown event types must be rejected and NEVER fabricate phantom Auto nodes.
    for bad_ev in [
        r#"{"event":"heartbeat","ts":1}"#,
        r#"{"event":"status","state":"ok"}"#,
        r#"{"event":"done"}"#,
        r#"{"event":"metrics","rss":1024}"#,
        r#"{"event":123}"#,
    ] {
        assert!(
            w.ingest_line(bad_ev).is_err(),
            "unknown/non-string event must fail closed: {bad_ev}"
        );
    }
    assert_eq!(
        w.strand().nodes.len(),
        0,
        "rejected events must not fabricate phantom nodes"
    );

    // 2. Valid nodes ingest cleanly with exact indices [0, 1].
    assert!(w.ingest_line(r#"{"id":"a","label":"A"}"#).unwrap().is_empty());
    assert!(w.ingest_line(r#"{"id":"b","label":"B"}"#).unwrap().is_empty());
    assert_eq!(w.strand().nodes.len(), 2);
    assert_eq!(w.strand().nodes[0].title, "A");
    assert_eq!(w.strand().nodes[1].title, "B");

    // 3. Unknown / uppercase / non-string link styles must fail closed (NOT coerce to Supports).
    for bad_link in [
        r#"{"event":"link","from":"a","to":"b","style":"OPPOSES"}"#,
        r#"{"event":"link","from":"b","to":"a","style":"oppose"}"#,
        r#"{"event":"link","from":"a","to":"b","style":"bogus"}"#,
        r#"{"event":"link","from":"a","to":"b","style":123}"#,
    ] {
        assert!(
            w.ingest_line(bad_link).is_err(),
            "unknown/non-string link style must fail closed: {bad_link}"
        );
    }
    assert_eq!(w.strand().links.len(), 0);

    // 4. Raw numeric from/to indices must NOT bypass string node keys.
    assert!(w
        .ingest_line(r#"{"event":"link","from":0,"to":1,"style":"supports"}"#)
        .is_err());
    assert!(w
        .ingest_line(r#"{"event":"link","from":"a","to":1,"style":"supports"}"#)
        .is_err());
    assert_eq!(w.strand().links.len(), 0);

    // 5. Unknown / non-string node kind and non-string node id must fail closed.
    assert!(w
        .ingest_line(r#"{"event":"node","id":"bad_kind","kind":"UNKNOWN_KIND"}"#)
        .is_err());
    assert!(w
        .ingest_line(r#"{"event":"node","id":"bad_kind2","kind":42}"#)
        .is_err());
    assert!(w.ingest_line(r#"{"event":"node","id":999}"#).is_err());
    assert_eq!(w.strand().nodes.len(), 2);

    // 6. Duplicate outpost IDs and non-string outpost IDs must fail closed (not silently drop/coerce).
    assert!(w
        .ingest_line(r#"{"event":"outpost","id":"op1","compartment":"Mathlib"}"#)
        .is_ok());
    assert!(
        w.ingest_line(r#"{"event":"outpost","id":"op1","compartment":"Mathlib"}"#)
            .is_err(),
        "duplicate outpost id must be rejected rather than silently dropped"
    );
    assert!(
        w.ingest_line(r#"{"event":"outpost","id":123,"compartment":"Mathlib"}"#)
            .is_err(),
        "non-string outpost id must be rejected"
    );
    assert_eq!(w.strand().outposts.len(), 1);

    // 7. Valid canonical "opposes" links still trip the beta1_cycle interrupt cleanly.
    assert!(w
        .ingest_line(r#"{"event":"link","from":"a","to":"b","style":"opposes"}"#)
        .unwrap()
        .is_empty());
    let alerts = w
        .ingest_line(r#"{"event":"link","from":"b","to":"a","style":"opposes"}"#)
        .unwrap();
    assert!(
        alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "canonical opposes 2-cycle must still trip beta1_cycle interrupt"
    );
}
