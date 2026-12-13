//! Overnight Campaign Round 4 regression tests:
//! - Bandit Bob R4 (`scry-wave3-bb-r4-0001..0003`)
//! - Diogenes R21 (`scry-wave3-diogenes-0022..0023`)
//! - Round 4 deep self-fuzz & audit regression tests

use scry_core::actuarial::{digest_actuarial_json, parse_actuarial_json};
use scry_core::digest::digest_trace_json;
use scry_core::divination::{pierce_dependency_graph, DivinationVerdict, PierceConfig, Threshold, ThresholdKind};
use scry_core::lean::parse_scry_trace_json;
use scry_core::persistence::compute_beta1_persistence;
use scry_core::poison_pill::IndexedDependencyGraph;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-r4-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scry_cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_scry-cli")
}

#[test]
fn bb_r4_0001_actuarial_overconfident_flag_and_pre_truncation_count() {
    // Repro 1: 20 low-wager calibrated bins + 1 high-wager overconfident bin [0.9, 1.0].
    let mut bins: Vec<Value> = (0..20)
        .map(|i| {
            let low = (i as f64) * 0.01;
            let high = low + 0.01;
            json!({
                "wager_low": low,
                "wager_high": high,
                "empirical_truth_rate": high,
                "count": 10,
                "overconfident": false
            })
        })
        .collect();
    bins.push(json!({
        "wager_low": 0.9,
        "wager_high": 1.0,
        "empirical_truth_rate": 0.1,
        "count": 50,
        "overconfident": true
    }));
    let payload1 = json!({
        "format": "summonr-actuarial/1",
        "repute": 0.8,
        "stipend": {"earned": 50, "owner_hard_ceiling": 100},
        "reliability_bins": bins
    })
    .to_string();

    let snap1 = parse_actuarial_json(&payload1).expect("21-bin payload must parse");
    assert_eq!(snap1.total_input_bins, 21);
    assert_eq!(snap1.reliability_bins.len(), 20);
    assert_eq!(snap1.bins_truncated, 1);
    assert_eq!(
        snap1.overconfident_bin_count, 1,
        "overconfident_bin_count must be computed before truncation"
    );
    assert!(
        snap1.reliability_bins.iter().any(|b| b.overconfident && b.wager_low >= 0.89),
        "high-wager overconfident bin must not be dropped behind low-wager padding"
    );

    // Repro 2: caller spoofs overconfident=false on mathematically overconfident bin [0.9, 1.0].
    let payload2 = json!({
        "format": "summonr-actuarial/1",
        "repute": 0.8,
        "stipend": {"earned": 50, "owner_hard_ceiling": 100},
        "reliability_bins": [{
            "wager_low": 0.9,
            "wager_high": 1.0,
            "empirical_truth_rate": 0.0,
            "count": 100,
            "overconfident": false
        }]
    })
    .to_string();

    let snap2 = parse_actuarial_json(&payload2).expect("spoofed payload must parse");
    assert_eq!(snap2.overconfident_bin_count, 1);
    assert!(snap2.reliability_bins[0].overconfident);
    let dom2 = digest_actuarial_json(&payload2).unwrap();
    assert_eq!(dom2["reliability_curve"]["overconfident_bin_count"], 1);
    assert_eq!(dom2["reliability_curve"]["bins"][0]["badge"], "[overconfident]");
}

#[test]
fn bb_r4_0002_pierce_self_target_cycles_self_loops_and_max_pins_zero() {
    let default_cfg = PierceConfig {
        max_depth: 16,
        max_nodes: 64,
        max_pins: 256,
        opaque_modules: BTreeSet::new(),
        unresolved_dynamic_nodes: BTreeSet::new(),
        require_static_edges: false,
    };

    // 1. Cyclic 2-crate graph: a -> b -> a, queried with src == dst == a -> Glamour.
    let cyclic = IndexedDependencyGraph::from_edges(
        vec!["a".into(), "b".into()],
        &[(0, 1), (1, 0)],
        &[],
    );
    let rep_cycle = pierce_dependency_graph(
        &cyclic,
        &Threshold::new("a", "a", ThresholdKind::Crate),
        &default_cfg,
    );
    assert_eq!(rep_cycle.verdict, DivinationVerdict::Glamour);
    assert!(rep_cycle.cycle_detected);
    assert_eq!(rep_cycle.witness_paths, vec![vec!["a", "b", "a"]]);
    assert_eq!(rep_cycle.cut_set, vec!["b -> a"]);

    // 2. Self-loop: a -> a, queried with src == dst == a -> Glamour.
    let self_loop = IndexedDependencyGraph::from_edges(vec!["a".into()], &[(0, 0)], &[]);
    let rep_self = pierce_dependency_graph(
        &self_loop,
        &Threshold::new("a", "a", ThresholdKind::Crate),
        &default_cfg,
    );
    assert_eq!(rep_self.verdict, DivinationVerdict::Glamour);
    assert!(rep_self.cycle_detected);
    assert_eq!(rep_self.witness_paths, vec![vec!["a", "a"]]);
    assert_eq!(rep_self.cut_set, vec!["a -> a"]);

    // 3. max_pins == 0 on src == dst -> Unfathomed (never Clear).
    let zero_pins_cfg = PierceConfig {
        max_pins: 0,
        ..default_cfg.clone()
    };
    let rep_zero_pins = pierce_dependency_graph(
        &cyclic,
        &Threshold::new("a", "a", ThresholdKind::Crate),
        &zero_pins_cfg,
    );
    assert_eq!(rep_zero_pins.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_zero_pins
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("pin_cap_reached")));

    // 4. Acyclic graph: a -> b, queried with src == dst == a -> Clear (diogenes-0002 preserved).
    let acyclic = IndexedDependencyGraph::from_edges(
        vec!["a".into(), "b".into()],
        &[(0, 1)],
        &[],
    );
    let rep_acyclic = pierce_dependency_graph(
        &acyclic,
        &Threshold::new("a", "a", ThresholdKind::Crate),
        &default_cfg,
    );
    assert_eq!(rep_acyclic.verdict, DivinationVerdict::Clear);
    assert!(!rep_acyclic.cycle_detected);
    assert!(rep_acyclic.witness_paths.is_empty());
}

fn make_opposes_ring_json(n: usize) -> String {
    let nodes: Vec<Value> = (0..n)
        .map(|i| {
            json!({
                "id": format!("n{i}"),
                "title": format!("claim_{i}"),
                "truth": "TRUE"
            })
        })
        .collect();
    let links: Vec<Value> = (0..n)
        .map(|i| {
            json!({
                "from": format!("n{i}"),
                "to": format!("n{}", (i + 1) % n),
                "style": "opposes"
            })
        })
        .collect();
    json!({
        "format": "scry-trace/1",
        "title": format!("opposes-ring-{n}"),
        "status": "proved",
        "nodes": nodes,
        "links": links
    })
    .to_string()
}

#[test]
fn bb_r4_0003_persistence_detects_7_50_500_node_opposes_cycles() {
    for n in [7usize, 50, 500] {
        let raw = make_opposes_ring_json(n);
        let proof = parse_scry_trace_json("ring.json", &raw).expect("ring trace must parse");
        let loops = compute_beta1_persistence(&proof);
        let essential: Vec<_> = loops.iter().filter(|l| l.essential).collect();
        assert!(
            !essential.is_empty(),
            "{n}-node directed Opposes ring must emit an essential beta1 loop"
        );
        assert_eq!(
            essential[0].vertices.len(),
            n,
            "{n}-node ring essential loop must span all {n} vertices"
        );
        assert!(
            (essential[0].persistence - 0.94).abs() < 1e-3,
            "expected persistence ~0.94, got {}",
            essential[0].persistence
        );
    }
}

#[test]
fn diogenes_0022_dom_trace_1000_node_opposes_cycle_fast_and_unresolved() {
    let raw = make_opposes_ring_json(1000);
    let t0 = Instant::now();
    let proof = parse_scry_trace_json("ring1000.json", &raw).expect("1000-node ring must parse");
    let dom = digest_trace_json(&proof, None);
    let elapsed = t0.elapsed();

    assert_eq!(dom["status"], "unresolved");
    let loops = dom["beta1_loops"].as_array().unwrap();
    assert!(!loops.is_empty());
    assert_eq!(loops[0]["essential"], true);
    assert_eq!(loops[0]["vertices"].as_array().unwrap().len(), 1000);
    assert!(
        elapsed.as_millis() < 2000,
        "1000-node ring in debug mode took {}ms (must stay polynomial and fast)",
        elapsed.as_millis()
    );

    // Also verify headless CLI exits 0 with unresolved status.
    let dir = TempDirGuard::new("diogenes-0022");
    let trace_path = dir.path().join("cycle_1000.json");
    std::fs::write(&trace_path, &raw).unwrap();
    let out = Command::new(scry_cli_bin())
        .args(["dom", "trace", trace_path.to_str().unwrap()])
        .output()
        .expect("scry-cli dom trace failed to spawn");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["status"], "unresolved");
}

#[test]
fn diogenes_0023_dom_trace_rejects_zwsp_bom_and_bidi_ids() {
    let dir = TempDirGuard::new("diogenes-0023");
    for (label, bad_id) in [
        ("zwsp", "\u{200B}"),
        ("bom", "\u{FEFF}"),
        ("rlo", "n\u{202E}0"),
        ("wj", "n\u{2060}0"),
    ] {
        let payload = json!({
            "format": "scry-trace/1",
            "title": "invisible-id",
            "status": "proved",
            "nodes": [
                { "id": bad_id, "title": "claim", "status": "TRUE" }
            ],
            "links": []
        })
        .to_string();

        let err = parse_scry_trace_json("bad.json", &payload)
            .expect_err(&format!("{label} node id must be rejected fail-closed"));
        assert!(
            err.contains("invisible/BiDi"),
            "unexpected error for {label}: {err}"
        );

        let trace_path = dir.path().join(format!("bad_{label}.json"));
        std::fs::write(&trace_path, &payload).unwrap();
        let out = Command::new(scry_cli_bin())
            .args(["dom", "trace", trace_path.to_str().unwrap()])
            .output()
            .expect("scry-cli dom trace failed to spawn");
        assert_eq!(
            out.status.code(),
            Some(2),
            "CLI must exit 2 for {label} node id; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Also reject invisible chars in link `from` / `to`.
    let bad_link = json!({
        "format": "scry-trace/1",
        "title": "invisible-link",
        "status": "proved",
        "nodes": [{ "id": "n0", "title": "claim", "status": "TRUE" }],
        "links": [{ "from": "n0", "to": "n\u{200B}0", "style": "opposes" }]
    })
    .to_string();
    assert!(parse_scry_trace_json("bad_link.json", &bad_link).is_err());
}

#[test]
fn r4_fuzz_0001_voronoi_handles_short_weights_and_non_finite_inputs() {
    use scry_core::voronoi::{hilbert_uv, seed_sites_hilbert, solve_voronoi_level};

    let uv_nan = hilbert_uv(f64::NAN);
    assert!(uv_nan[0].is_finite() && uv_nan[1].is_finite());

    let square = [[0.0, 0.0], [10.0, 0.0], [10.0, 10.0], [0.0, 10.0]];
    let names = vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()];

    // Short weights slice must not panic.
    let mut sites = seed_sites_hilbert(&names, &[2.0], &square);
    assert_eq!(sites.len(), 3);
    let cells = solve_voronoi_level(&square, &mut sites);
    assert_eq!(cells.len(), 3);
    for c in &cells {
        assert!(c.area.is_finite() && c.centroid[0].is_finite() && c.centroid[1].is_finite());
        for p in &c.polygon {
            assert!(p[0].is_finite() && p[1].is_finite());
        }
    }

    // Non-finite weights must produce strictly finite Voronoi cells.
    let mut bad_sites = seed_sites_hilbert(&names, &[f64::NAN, f64::INFINITY, -5.0], &square);
    let bad_cells = solve_voronoi_level(&square, &mut bad_sites);
    assert_eq!(bad_cells.len(), 3);
    for c in &bad_cells {
        assert!(c.area.is_finite() && c.centroid[0].is_finite() && c.centroid[1].is_finite());
    }

    // Non-finite parent polygon must safely return empty instead of NaN cells.
    let nan_poly = [[0.0, 0.0], [f64::NAN, 0.0], [10.0, 10.0]];
    assert!(seed_sites_hilbert(&names, &[1.0, 1.0, 1.0], &nan_poly).is_empty());
    assert!(solve_voronoi_level(&nan_poly, &mut bad_sites).is_empty());
}

#[test]
fn r4_fuzz_0002_graph_math_iterative_deep_chain_and_nan_beta() {
    use scry_core::graph_math::{condensation_dag_depths, holten_bundle_points};

    // Deep 30,000-node linear dependency chain must not stack-overflow.
    let n = 30_000usize;
    let edges: Vec<(usize, usize)> = (0..(n - 1)).map(|i| (i + 1, i)).collect();
    let depths = condensation_dag_depths(n, &edges);
    assert_eq!(depths.len(), n);
    assert!((depths[0] - 0.0).abs() < 1e-6);
    assert!((depths[n - 1] - 1.0).abs() < 1e-6);
    assert!(depths.iter().all(|d| d.is_finite()));

    // NaN / Inf beta in holten_bundle_points must still produce finite coordinates.
    let ctrl = [[0.0, 0.0, 0.0], [1.0, 2.0, 3.0], [4.0, 0.0, 0.0]];
    for bad_beta in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let pts = holten_bundle_points(&ctrl, bad_beta, 8);
        assert_eq!(pts.len(), 9);
        assert!(pts.iter().all(|p| p.iter().all(|v| v.is_finite())));
    }
}

#[test]
fn r4_fuzz_0003_watch_self_oppose_1cycle_non_object_and_nan_threshold() {
    use scry_core::watch::{LiveWatcher, WatchConfig};

    // 1. Non-finite threshold falls back cleanly; non-object NDJSON scalars are rejected.
    let mut w = LiveWatcher::new(
        "self-oppose-test",
        WatchConfig {
            beta1_threshold: f32::NAN,
            interrupt_on_hold: true,
        },
    );
    assert!(w.ingest_line("42").is_err(), "scalar JSON line must be rejected");
    assert!(w.ingest_line("[]").is_err(), "array JSON line must be rejected");
    assert_eq!(w.strand().nodes.len(), 0);

    // 2. Single-node self-oppose (n == 1) must fire beta1_cycle interrupt!
    let a1 = w
        .ingest_line(r#"{"event":"node","id":"n0","title":"self_paradox","kind":"Leap"}"#)
        .unwrap();
    assert!(a1.is_empty());
    let a2 = w
        .ingest_line(r#"{"event":"link","from":"n0","to":"n0","style":"opposes"}"#)
        .unwrap();
    assert!(
        a2.iter().any(|ev| ev.kind == "beta1_cycle"),
        "1-node self-oppose must trigger beta1_cycle interrupt; got {a2:?}"
    );
}

#[test]
fn r4_fuzz_0004_cached_rust_house_rejects_fifo_and_oversized_file() {
    use scry_core::house::cached_rust_house;

    let dir = TempDirGuard::new("house-fifo");
    let fifo_path = dir.path().join("trap.rs");
    let mk = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo");
    assert!(mk.success());

    // Must return None immediately without blocking on the unattached FIFO.
    assert!(cached_rust_house(&fifo_path, "trap.rs").is_none());

    // Oversized file (> 4 MiB) must also return None.
    let big_path = dir.path().join("huge.rs");
    let big = vec![b' '; (4 * 1024 * 1024) + 64];
    std::fs::write(&big_path, &big).unwrap();
    assert!(cached_rust_house(&big_path, "huge.rs").is_none());
}
