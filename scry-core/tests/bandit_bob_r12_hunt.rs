//! Bandit Bob Round 12 P1 regression suite:
//! - `scry-wave3-bb-r12-0001`: `watch.rs` cycle detection past 128 nodes, 1-step goal self-loops,
//!   duplicate node key protection, and explicit `watch_capped` alert.
//! - `scry-wave3-bb-r12-0002`: `lean_search.rs` `_uniq.<digits>` metavariable normalization and
//!   two-pass `id_set` preserving out-of-order parent links.
//! - `scry-wave3-bb-r12-0003`: `divination.rs` / `scene.rs` `pierce_traces` & `diff_proofs`
//!   catching `theorem`, `statement`, `status`, `goal_state`, `outposts`, and `tethers` mutations.

use scry_core::divination::{
    pierce_traces, DivinationVerdict, PierceConfig, Threshold, ThresholdKind,
};
use scry_core::lean_search::{adapt_lean_and_or_to_scry_trace, normalize_lean_goal};
use scry_core::scene::{diff_proofs, Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use scry_core::watch::{LiveWatcher, WatchConfig, MAX_WATCH_NODES};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-bbr12-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mk_node(id: usize, title: &str, kind: NodeKind, goal_state: &str) -> Node {
    Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.to_string(),
        tactic: format!("{kind:?}"),
        goal_state: goal_state.to_string(),
        detail: String::new(),
        weight: 2,
        dead_end: false,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of: None,
    }
}

#[test]
fn bb_r12_0001_watch_detects_cycles_past_128_self_loops_and_rejects_dup_keys() {
    // 1. Directed cycle past 128 nodes (n128 -> n129 -> n130 -> n128) MUST still emit beta1_cycle.
    let mut watcher = LiveWatcher::new(
        "cycle-past-128",
        WatchConfig {
            beta1_threshold: 0.01,
            interrupt_on_hold: true,
        },
    );
    for i in 0..131 {
        let line = if i == 0 {
            json!({"event": "node", "id": "n0", "kind": "Root", "title": "n0"}).to_string()
        } else {
            json!({
                "event": "node",
                "id": format!("n{i}"),
                "kind": "Auto",
                "title": format!("n{i}"),
                "parent": format!("n{}", i - 1),
            })
            .to_string()
        };
        watcher.ingest_line(&line).expect("ingest node");
    }
    let alerts = watcher
        .ingest_line(r#"{"event":"link","from":"n130","to":"n128","style":"supports"}"#)
        .expect("ingest closing cycle link");
    assert!(
        alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "expected beta1_cycle interrupt for cycle at nodes 128..=130, got: {alerts:?}"
    );
    let digest = watcher.final_digest_json();
    let loops = digest["beta1_loops"].as_array().expect("beta1_loops array");
    assert!(
        loops.iter().any(|lp| lp["essential"].as_bool() == Some(true)),
        "final digest must report essential beta1 loop past 128 nodes: {digest}"
    );

    // 2. 1-step goal self-loop (goal_before == goal_after == "G1") MUST emit beta1_cycle and appear in beta1_loops.
    let mut w_self = LiveWatcher::new(
        "self-loop-1-step",
        WatchConfig {
            beta1_threshold: 0.01,
            interrupt_on_hold: true,
        },
    );
    w_self
        .ingest_line(r#"{"event":"node","id":"r0","kind":"Root","title":"root"}"#)
        .expect("ingest root");
    let self_alerts = w_self
        .ingest_line(
            r#"{"event":"node","id":"s1","kind":"Auto","title":"noop","parent":"r0","goal_before":"G1","goal_after":"G1"}"#,
        )
        .expect("ingest 1-step self-loop");
    assert!(
        self_alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "1-step goal self-loop must emit beta1_cycle interrupt, got: {self_alerts:?}"
    );
    let self_digest = w_self.final_digest_json();
    let self_loops = self_digest["beta1_loops"]
        .as_array()
        .expect("beta1_loops array");
    assert!(
        self_loops
            .iter()
            .any(|lp| lp["vertices"] == json!([1]) && lp["essential"].as_bool() == Some(true)),
        "1-step self-loop must appear as essential loop in final digest: {self_digest}"
    );

    // 3. Duplicate explicit node key MUST fail closed without overwriting the original node mapping.
    let dup_err = w_self.ingest_line(
        r#"{"event":"node","id":"s1","kind":"Auto","title":"overwrite_attempt","goal_state":"G2"}"#,
    );
    assert!(
        dup_err.is_err(),
        "duplicate explicit node id must be rejected, not silently overwrite"
    );
    assert_eq!(
        w_self.strand().nodes.len(),
        2,
        "rejected duplicate node must not append to strand.nodes"
    );
    assert_eq!(w_self.strand().nodes[1].title, "noop");

    // 4. Hitting MAX_WATCH_NODES MUST emit an explicit watch_capped warning alert and set is_capped().
    let mut w_cap = LiveWatcher::new("cap-warning", WatchConfig::default());
    let mut saw_cap_alert = false;
    for i in 0..=MAX_WATCH_NODES {
        let line = json!({"event": "node", "id": format!("c{i}"), "title": format!("c{i}")})
            .to_string();
        let evs = w_cap.ingest_line(&line).expect("ingest");
        if evs.iter().any(|a| a.kind == "watch_capped") {
            saw_cap_alert = true;
        }
    }
    assert!(w_cap.is_capped());
    assert!(
        saw_cap_alert,
        "reaching MAX_WATCH_NODES must emit an explicit watch_capped interrupt"
    );
}

#[test]
fn bb_r12_0002_lean_search_normalizes_uniq_suffixes_and_preserves_out_of_order_parents() {
    // 1. `_uniq.<digits>` must collapse to `_uniq._` so Lean 4 hygiene-renumbered goals match.
    assert_eq!(
        normalize_lean_goal("h._uniq.1 : Nat ⊢ False"),
        "h._uniq._ : Nat ⊢ False"
    );
    assert_eq!(
        normalize_lean_goal("h._uniq.1 : Nat ⊢ False"),
        normalize_lean_goal("h._uniq.99 : Nat ⊢ False")
    );
    assert_eq!(
        normalize_lean_goal("_uniq.42 : Int ⊢ ?m.104 = ?m.219"),
        "_uniq._ : Int ⊢ ?m = ?m"
    );
    assert_ne!(
        normalize_lean_goal("h._uniq.1 : Nat ⊢ False"),
        normalize_lean_goal("g._uniq.1 : Nat ⊢ False")
    );
    assert_eq!(
        normalize_lean_goal("foo._uniq.abc : Nat"),
        "foo._uniq.abc : Nat"
    );

    // 2. LiveWatcher stream cycling h._uniq.1 -> h._uniq.2 -> h._uniq.99 MUST detect beta1 loop.
    let mut w = LiveWatcher::new(
        "lean-uniq-cycle",
        WatchConfig {
            beta1_threshold: 0.01,
            interrupt_on_hold: true,
        },
    );
    w.ingest_line(r#"{"event":"node","id":"n0","kind":"Auto","title":"s0","goal_before":"h._uniq.1 : Nat ⊢ False","goal_after":"h._uniq.2 : Nat ⊢ True"}"#)
        .expect("n0");
    w.ingest_line(r#"{"event":"node","id":"n1","kind":"Auto","title":"s1","parent":"n0","goal_before":"h._uniq.2 : Nat ⊢ True","goal_after":"h._uniq.3 : Nat ⊢ True ∧ True"}"#)
        .expect("n1");
    let alerts = w
        .ingest_line(r#"{"event":"node","id":"n2","kind":"Auto","title":"s2","parent":"n1","goal_before":"h._uniq.3 : Nat ⊢ True ∧ True","goal_after":"h._uniq.99 : Nat ⊢ False"}"#)
        .expect("n2");
    assert!(
        alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "Lean 4 _uniq.<digits> goal restatement cycle must trip beta1_cycle, got: {alerts:?}"
    );
    let digest = w.final_digest_json();
    assert!(
        !digest["beta1_loops"]
            .as_array()
            .expect("beta1_loops")
            .is_empty(),
        "final digest must report non-empty beta1_loops for _uniq.<digits> cycle: {digest}"
    );

    // 3. Out-of-order lean-and-or/1 trace (child before parent) MUST preserve parent -> child link.
    let out_of_order = json!({
        "format": "lean-and-or/1",
        "theorem": "out_of_order_parent",
        "statement": "⊢ True",
        "nodes": [
            {
                "id": "child",
                "parent": "parent",
                "kind": "tactic",
                "tactic": "trivial",
                "goal_before": "⊢ True",
                "goal_after": "no goals",
                "status": "ok"
            },
            {
                "id": "parent",
                "parent": null,
                "kind": "root",
                "tactic": "theorem",
                "goal_before": "",
                "goal_after": "⊢ True",
                "status": "ok"
            }
        ]
    })
    .to_string();

    let adapted = adapt_lean_and_or_to_scry_trace(&out_of_order).expect("adapt out-of-order");
    let links = adapted["links"].as_array().expect("links array");
    assert!(
        links.iter().any(|l| {
            l["from"].as_str() == Some("parent")
                && l["to"].as_str() == Some("child")
                && l["style"].as_str() == Some("supports")
        }),
        "out-of-order child before parent must preserve parent -> child supports link, got: {links:?}"
    );
}

#[test]
fn bb_r12_0003_pierce_traces_and_diff_proofs_detect_metadata_goal_outpost_tether_mutations() {
    let base = ProofStrand {
        theorem: "auth_invariant".into(),
        statement: "∀ u, authorized u → safe u".into(),
        source_label: "before.json".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, "root", NodeKind::Root, "⊢ Safe"),
            mk_node(1, "qed", NodeKind::Qed, "no goals"),
        ],
        outposts: vec![Outpost {
            id: 0,
            name: "auth_guard".into(),
            library: "security".into(),
            shared_theorems: vec!["guard_ok".into()],
        }],
        tethers: vec![Tether {
            node_id: 1,
            outpost_id: 0,
            dead_end: false,
        }],
        links: vec![Link {
            from: 0,
            to: 1,
            style: LinkStyle::Supports,
        }],
        notice: None,
        demo: false,
    };

    let th = Threshold::new("before", "after", ThresholdKind::Ward);
    let cfg = PierceConfig::default();

    // Baseline identical traces => Clear (exit 0).
    let eq = pierce_traces(&base, &base, &th, &cfg);
    assert_eq!(eq.verdict, DivinationVerdict::Clear);
    assert_eq!(eq.verdict.exit_code(), 0);

    // 1. Mutated theorem => Glamour (exit 1).
    let mut m_thm = base.clone();
    m_thm.theorem = "different_theorem".into();
    let r_thm = pierce_traces(&base, &m_thm, &th, &cfg);
    assert_eq!(r_thm.verdict, DivinationVerdict::Glamour);
    assert!(r_thm.witness_paths.iter().any(|w| w[0] == "trace.theorem"));

    // 2. Mutated statement => Glamour (exit 1).
    let mut m_stmt = base.clone();
    m_stmt.statement = "∀ u, True".into();
    let r_stmt = pierce_traces(&base, &m_stmt, &th, &cfg);
    assert_eq!(r_stmt.verdict, DivinationVerdict::Glamour);
    assert!(r_stmt.witness_paths.iter().any(|w| w[0] == "trace.statement"));

    // 3. Mutated status (proved vs failed) => Glamour (exit 1).
    let mut m_status = base.clone();
    m_status.status = "failed".into();
    let r_status = pierce_traces(&base, &m_status, &th, &cfg);
    assert_eq!(r_status.verdict, DivinationVerdict::Glamour);
    assert!(r_status.witness_paths.iter().any(|w| w[0] == "trace.status"));

    // 4. Mutated node goal_state => Glamour (exit 1) AND diff_proofs detects divergence.
    let mut m_goal = base.clone();
    m_goal.nodes[0].goal_state = "⊢ UNSAFE".into();
    let r_goal = pierce_traces(&base, &m_goal, &th, &cfg);
    assert_eq!(r_goal.verdict, DivinationVerdict::Glamour);
    assert!(
        diff_proofs(&base, &m_goal).first_divergence.is_some(),
        "diff_proofs must report divergence on mutated goal_state"
    );

    // 5. Mutated outposts => Glamour (exit 1).
    let mut m_op = base.clone();
    m_op.outposts[0].name = "evil_bypass".into();
    let r_op = pierce_traces(&base, &m_op, &th, &cfg);
    assert_eq!(r_op.verdict, DivinationVerdict::Glamour);

    // 6. Mutated tethers => Glamour (exit 1).
    let mut m_tether = base.clone();
    m_tether.tethers.clear();
    let r_tether = pierce_traces(&base, &m_tether, &th, &cfg);
    assert_eq!(r_tether.verdict, DivinationVerdict::Glamour);

    // 7. End-to-end CLI repro: `scry-cli pierce --before trace_a.json --after trace_b.json --format json`
    let tmp = TempDirGuard::new("pierce-traces");
    let trace_a = tmp.0.join("trace_a.json");
    let trace_b = tmp.0.join("trace_b.json");
    let doc_a = json!({
        "format": "scry-trace/1",
        "title": "auth_invariant",
        "statement": "⊢ Safe",
        "status": "proved",
        "outposts": [{"id": "op0", "label": "auth_guard", "library": "security"}],
        "nodes": [
            {"id": "n0", "kind": "Root", "title": "root", "tactic": "theorem", "goal_state": "⊢ Safe", "detail": "", "dead_end": false, "tethers": ["op0"]},
            {"id": "n1", "kind": "Qed", "title": "qed", "tactic": "exact h", "goal_state": "no goals", "detail": "", "dead_end": false, "tethers": []}
        ],
        "links": [{"from": "n0", "to": "n1", "style": "supports"}]
    });
    let doc_b = json!({
        "format": "scry-trace/1",
        "title": "bypassed_theorem",
        "statement": "⊢ UNSAFE",
        "status": "failed",
        "outposts": [{"id": "op0", "label": "evil_bypass", "library": "security"}],
        "nodes": [
            {"id": "n0", "kind": "Root", "title": "root", "tactic": "theorem", "goal_state": "⊢ UNSAFE", "detail": "", "dead_end": false, "tethers": []},
            {"id": "n1", "kind": "Qed", "title": "qed", "tactic": "exact h", "goal_state": "no goals", "detail": "", "dead_end": false, "tethers": []}
        ],
        "links": [{"from": "n0", "to": "n1", "style": "supports"}]
    });
    std::fs::write(&trace_a, doc_a.to_string()).expect("write trace_a");
    std::fs::write(&trace_b, doc_b.to_string()).expect("write trace_b");

    let out = Command::new(env!("CARGO_BIN_EXE_scry-cli"))
        .args([
            "pierce",
            "--before",
            trace_a.to_str().unwrap(),
            "--after",
            trace_b.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run scry-cli pierce");
    assert_eq!(
        out.status.code(),
        Some(1),
        "mutated trace pair must exit 1 (glamour), stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value =
        serde_json::from_slice(&out.stdout).expect("scry-cli pierce json output");
    assert_eq!(parsed["verdict"].as_str(), Some("glamour"));
}
