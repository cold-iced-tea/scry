//! Overnight Campaign Round 1: Seeded Property, Differential & Regression Hunt Suite.
//!
//! Zero external fuzz/RNG dependencies; uses a deterministic SplitMix64 PRNG and runs offline.

use scry_core::{
    build_fault_line_overlay, build_lapse_overlay, digest_trace_json, discover_cargo_deps,
    fathom_dependency_graph, parse_actuarial_json, parse_lean_search_json,
    parse_leyline_strain_json, parse_petition_brief_json, parse_scry_trace_json,
    parse_summonr_lapse_json, parse_wards_toml, path_matches_cloister_pattern,
    pierce_dependency_graph, read_bounded_regular_file, resolve_wards_path, DivinationVerdict,
    FathomConfig, FathomDirection, IndexedDependencyGraph, MutationKind, PierceConfig, Threshold,
    ThresholdKind, MAX_FAULT_LINES, MAX_INPUT_BYTES, MAX_LAPSE_POCKETS, MAX_RELIABILITY_BINS,
};
use serde_json::Value;
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::process::Command;

// ---------------------------------------------------------------------------
// Deterministic SplitMix64 PRNG (zero extra deps)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn gen_bool(&mut self, numerator: u64, denominator: u64) -> bool {
        (self.next_u64() % denominator) < numerator
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn run_scry_cli(args: &[&str]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    Command::new(bin)
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("execute scry-cli")
}

// ---------------------------------------------------------------------------
// Independent Reference Oracles for Differential Testing
// ---------------------------------------------------------------------------

/// Reference shortest-path distance via unbounded BFS on `adj` from `src` to `dst`.
fn ref_shortest_distance(n: usize, adj: &[Vec<usize>], src: usize, dst: usize) -> Option<usize> {
    let mut dist = vec![None; n];
    let mut q = VecDeque::new();
    dist[src] = Some(0);
    q.push_back(src);
    while let Some(u) = q.pop_front() {
        let d = dist[u].unwrap();
        if u == dst {
            return Some(d);
        }
        for &v in &adj[u] {
            if dist[v].is_none() {
                dist[v] = Some(d + 1);
                q.push_back(v);
            }
        }
    }
    None
}

/// Reference reachable set via unbounded BFS on `adj` from `src`.
fn ref_reachable_set(adj: &[Vec<usize>], src: usize) -> BTreeSet<usize> {
    let mut seen = BTreeSet::new();
    let mut q = VecDeque::new();
    seen.insert(src);
    q.push_back(src);
    while let Some(u) = q.pop_front() {
        for &v in &adj[u] {
            if seen.insert(v) {
                q.push_back(v);
            }
        }
    }
    seen
}

/// Reference directed cycle detector over the induced subgraph on `subset` using Kahn's algorithm.
fn ref_subgraph_has_cycle(n: usize, adj: &[Vec<usize>], subset: &BTreeSet<usize>) -> bool {
    let mut indeg = vec![0usize; n];
    for &u in subset {
        for &v in &adj[u] {
            if subset.contains(&v) {
                indeg[v] += 1;
            }
        }
    }
    let mut q: VecDeque<usize> = subset
        .iter()
        .copied()
        .filter(|&u| indeg[u] == 0)
        .collect();
    let mut popped = 0usize;
    while let Some(u) = q.pop_front() {
        popped += 1;
        for &v in &adj[u] {
            if subset.contains(&v) {
                indeg[v] -= 1;
                if indeg[v] == 0 {
                    q.push_back(v);
                }
            }
        }
    }
    popped < subset.len()
}

// ---------------------------------------------------------------------------
// Regression Tests for Catalogued Bugs (Bandit Bob + Hunt + Diogenes R1/R2)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn reject_absolute_wards_intermediate_symlink_escape() {
    let fixture = repo_root().join("target/test-fixtures/overnight_r1_abs_symlink");
    let _ = std::fs::remove_dir_all(&fixture);
    let repo_dir = fixture.join("repo");
    let outside_dir = fixture.join("outside");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let outside_wards = outside_dir.join("wards.toml");
    std::fs::write(
        &outside_wards,
        "[[cloister]]\nname = \"outer\"\ntier = \"outer\"\npaths = [\"src\"]\n",
    )
    .unwrap();

    let link_dir = repo_dir.join("link_dir");
    std::os::unix::fs::symlink(&outside_dir, &link_dir).unwrap();

    // Absolute path traversing an intermediate symlink escaping repo_root MUST fail closed.
    let abs_escape = link_dir.join("wards.toml");
    let err = resolve_wards_path(&repo_dir, &abs_escape)
        .expect_err("absolute path via intermediate escaping symlink must be rejected");
    assert!(
        err.contains("symlink"),
        "expected symlink rejection message, got: {err}"
    );

    // An internal symlink staying INSIDE repo_root is allowed.
    let inside_real = repo_dir.join("real_cfg");
    std::fs::create_dir_all(&inside_real).unwrap();
    let inside_wards = inside_real.join("wards.toml");
    std::fs::write(
        &inside_wards,
        "[[cloister]]\nname = \"inner\"\ntier = \"centenarian\"\npaths = [\"core\"]\n",
    )
    .unwrap();
    let inside_link = repo_dir.join("cfg_link");
    std::os::unix::fs::symlink(&inside_real, &inside_link).unwrap();
    let resolved = resolve_wards_path(&repo_dir, &inside_link.join("wards.toml"))
        .expect("internal symlink staying within repo_root should succeed");
    assert_eq!(resolved.repo_relative.as_deref(), Some("real_cfg/wards.toml"));

    let _ = std::fs::remove_dir_all(&fixture);
}

#[cfg(unix)]
#[test]
fn read_bounded_regular_file_rejects_fifo_without_blocking() {
    let fixture = repo_root().join("target/test-fixtures/overnight_r1_fifo");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();
    let fifo_path = fixture.join("unattached.pipe");

    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(mkfifo_status.success(), "mkfifo must succeed");

    // Run in a worker thread with a strict timeout so a blocking open would fail loudly.
    let (tx, rx) = std::sync::mpsc::channel();
    let p = fifo_path.clone();
    std::thread::spawn(move || {
        let res = read_bounded_regular_file(&p, MAX_INPUT_BYTES);
        let _ = tx.send(res);
    });

    let res = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("read_bounded_regular_file blocked on unattached FIFO!");
    let err = res.expect_err("FIFO must be rejected as non-regular file");
    assert!(
        err.contains("not a regular file"),
        "expected regular-file error, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&fixture);
}

#[test]
fn cloister_toml_parser_rejects_malformed_edge_cases() {
    // 1. Single-quoted string with internal quote / trailing tokens
    let bad_single = r#"
[[cloister]]
name = 'foo' 'bar'
tier = "outer"
paths = ["src"]
"#;
    assert!(
        parse_wards_toml(bad_single).is_err(),
        "malformed single-quoted string must be rejected"
    );

    // 2. Empty elements in arrays (leading / consecutive commas)
    for bad_arr in [
        "[[cloister]]\nname = \"a\"\ntier = \"outer\"\npaths = [,\"src\"]\n",
        "[[cloister]]\nname = \"a\"\ntier = \"outer\"\npaths = [\"src\",,\"lib\"]\n",
        "[[cloister]]\nname = \"a\"\ntier = \"outer\"\npaths = [,,,]\n",
    ] {
        assert!(
            parse_wards_toml(bad_arr).is_err(),
            "array with empty comma element must be rejected: {bad_arr}"
        );
    }

    // 3. Negative intermediate bracket depth on a single line (`] [`)
    let bad_brackets = "[[cloister]]\nname = \"a\"\ntier = \"outer\"\npaths = ] [\n";
    assert!(
        parse_wards_toml(bad_brackets).is_err(),
        "out-of-order brackets must be rejected"
    );

    // 4. Corrupted section header with trailing junk
    let bad_header = "[[cloister]] junk [[vow]]\nname = \"a\"\n";
    assert!(
        parse_wards_toml(bad_header).is_err(),
        "corrupted header must be rejected"
    );

    // 5. Valid edge cases: escaped quotes/backslashes, `#` inside strings, multiline arrays, trailing comma
    let good_toml = r#"
# Top-level comment
[[cloister]]
name = "kernel-core #1" # inline comment
tier = 'millenarian'
paths = [
    "crates/kernel/**", # trailing comment
    "crates/codec/*.rs",
]
vows = ["v-iso"]

[[vow]]
id = "v-iso"
source = "outer"
target = "kernel"
reason = "escaped \"quote\" and \\backslash\\ and #hash"
"#;
    let parsed = parse_wards_toml(good_toml).expect("valid TOML with escapes/comments should parse");
    assert_eq!(parsed.cloisters.len(), 1);
    assert_eq!(parsed.cloisters[0].name, "kernel-core #1");
    assert_eq!(parsed.cloisters[0].paths.len(), 2);
    assert_eq!(
        parsed.vows[0].reason.as_deref(),
        Some("escaped \"quote\" and \\backslash\\ and #hash")
    );
}

#[test]
fn petition_inquest_rejects_u32_truncation_and_negative_budgets() {
    let base_template = |used: &str, max: &str| {
        format!(
            r#"{{
  "schema_version": "petition-brief/1",
  "advisory_only": true,
  "scrubbed": true,
  "advisory_status": "unavailable",
  "layer0": {{
    "petition_id": "p-1",
    "ritual": "r",
    "reagent": "reag",
    "action": "act",
    "target_binding": "tgt",
    "payload_preview": "ok",
    "redaction_count": 0
  }},
  "inquest": {{
    "budget_calls_used": {used},
    "budget_calls_max": {max},
    "receipts": []
  }}
}}"#
        )
    };

    // 2^32 + 1 previously truncated to 1 <= 5 and passed!
    assert!(
        parse_petition_brief_json(&base_template("4294967297", "5")).is_err(),
        "u32 truncation of budget_calls_used must fail closed"
    );
    // 2^32 previously truncated to 0 and disabled budget check!
    assert!(
        parse_petition_brief_json(&base_template("10", "4294967296")).is_err(),
        "u32 truncation of budget_calls_max must fail closed"
    );
    // Negative and non-integer values must fail closed!
    assert!(parse_petition_brief_json(&base_template("-1", "5")).is_err());
    assert!(parse_petition_brief_json(&base_template("\"1\"", "5")).is_err());
    assert!(parse_petition_brief_json(&base_template("1", "-5")).is_err());
    // Valid within-budget passes
    assert!(parse_petition_brief_json(&base_template("2", "5")).is_ok());
}

#[test]
fn lapse_parser_rejects_non_string_item_format_and_non_array_lapses() {
    let bad_item_fmt = r#"[{"format":123,"lapse_id":"l1","foil_id":"f1","target_symbol":"s","aspect_digest":"d","missed_by":["g"]}]"#;
    assert!(
        parse_summonr_lapse_json(bad_item_fmt).is_err(),
        "non-string format in lapse array item must fail closed"
    );

    let bad_lapses_field = r#"{"format":"summonr-lapse/1","lapses":"not-an-array","lapse_id":"l1","foil_id":"f1","target_symbol":"s","aspect_digest":"d","missed_by":["g"]}"#;
    assert!(
        parse_summonr_lapse_json(bad_lapses_field).is_err(),
        "non-array lapses field must fail closed even when lapse_id exists"
    );

    // Boundary cap check: 100 valid records capped at MAX_LAPSE_POCKETS (64)
    let mut records = Vec::new();
    for i in 0..100 {
        records.push(serde_json::json!({
            "sim": true,
            "lapse_id": format!("l-{i:03}"),
            "foil_id": format!("f-{i:03}"),
            "target_symbol": format!("sym_{i}"),
            "aspect_digest": format!("sha256:{i:016x}"),
            "missed_by": ["guard_a"]
        }));
    }
    let payload = serde_json::json!({
        "format": "summonr-lapse/1",
        "lapses": records,
    })
    .to_string();
    let parsed = parse_summonr_lapse_json(&payload).expect("valid 100 lapses");
    let overlay = build_lapse_overlay(&parsed, None, 10_000);
    assert_eq!(overlay.pockets.len(), MAX_LAPSE_POCKETS);
    assert!(overlay.capped);
    assert_eq!(overlay.truncated_count, 36);
}

#[test]
fn fault_lines_parser_rejects_invalid_severity_and_negative_tremor_count() {
    let bad_sev = r#"{"format":"leyline-strain/1","records":[{"aspect":"sha256:aaa","module":"m","strain":0.5,"trend":"rising","severity":123}]}"#;
    assert!(
        parse_leyline_strain_json(bad_sev).is_err(),
        "non-string severity must fail closed"
    );

    let bad_tremor_count = r#"{"format":"leyline-strain/1","records":[{"aspect":"sha256:aaa","module":"m","strain":0.5,"trend":"rising","tremors":[{"kind":"near_miss","count":-5}]}]}"#;
    assert!(
        parse_leyline_strain_json(bad_tremor_count).is_err(),
        "negative tremor count must fail closed"
    );

    // Non-finite strings rejected, huge finite strain clamped to [0.0, 1.0], cap=64 enforced
    for bad in [
        r#"{"format":"leyline-strain/1","records":[{"aspect":"a","module":"m","strain":"NaN","trend":"rising"}]}"#,
        r#"{"format":"leyline-strain/1","records":[{"aspect":"a","module":"m","strain":"Infinity","trend":"rising"}]}"#,
    ] {
        assert!(parse_leyline_strain_json(bad).is_err());
    }
    let mut recs = Vec::new();
    for i in 0..80 {
        recs.push(serde_json::json!({
            "aspect": format!("sha256:{i:016x}"),
            "module": format!("mod_{i}"),
            "strain": (i as f64) * 0.02,
            "trend": "rising"
        }));
    }
    let parsed = parse_leyline_strain_json(
        &serde_json::json!({"format":"leyline-strain/1","records":recs}).to_string(),
    )
    .unwrap();
    let overlay = build_fault_line_overlay(&parsed, None, 999);
    assert_eq!(overlay.fault_lines.len(), MAX_FAULT_LINES);
    assert!(overlay.fault_lines.iter().all(|f| (0.0..=1.0).contains(&f.strain)));
}

#[test]
fn actuarial_ingestion_boundary_fuzzing() {
    // Reject out-of-range repute, earned > ceiling, wager_low > wager_high, NaN/Inf strings
    for bad in [
        r#"{"format":"summonr-actuarial/1","repute":-0.01,"stipend":{"earned":0,"owner_hard_ceiling":10}}"#,
        r#"{"format":"summonr-actuarial/1","repute":1.01,"stipend":{"earned":0,"owner_hard_ceiling":10}}"#,
        r#"{"format":"summonr-actuarial/1","repute":"NaN","stipend":{"earned":0,"owner_hard_ceiling":10}}"#,
        r#"{"format":"summonr-actuarial/1","repute":0.5,"stipend":{"earned":11,"owner_hard_ceiling":10}}"#,
        r#"{"format":"summonr-actuarial/1","repute":0.5,"stipend":{"earned":5,"owner_hard_ceiling":10},"reliability_bins":[{"wager_low":0.8,"wager_high":0.2,"empirical_truth_rate":0.5,"count":3}]}"#,
    ] {
        assert!(parse_actuarial_json(bad).is_err(), "expected rejection for: {bad}");
    }

    // Cap at MAX_RELIABILITY_BINS = 20
    let mut bins = Vec::new();
    for i in 0..35 {
        let low = (i as f64) / 40.0;
        let high = ((i + 1) as f64) / 40.0;
        bins.push(serde_json::json!({
            "wager_low": low,
            "wager_high": high,
            "empirical_truth_rate": low,
            "count": 10
        }));
    }
    let snap = parse_actuarial_json(
        &serde_json::json!({
            "format": "summonr-actuarial/1",
            "repute": 0.85,
            "stipend": {"earned": 80, "owner_hard_ceiling": 100},
            "reliability_bins": bins
        })
        .to_string(),
    )
    .expect("valid actuarial snapshot");
    assert_eq!(snap.reliability_bins.len(), MAX_RELIABILITY_BINS);
    assert_eq!(snap.bins_truncated, 15);
}

#[test]
fn dag_diamond_does_not_report_false_cycle_detected() {
    // Pure acyclic diamond: A -> B, A -> C, B -> D, C -> D
    let nodes = vec!["A".into(), "B".into(), "C".into(), "D".into(), "E".into()];
    let edges = vec![(0, 1), (0, 2), (1, 3), (2, 3)];
    let graph = IndexedDependencyGraph::from_edges(nodes, &edges, &[]);

    let p_rep = pierce_dependency_graph(
        &graph,
        &Threshold::new("A", "E", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(p_rep.verdict, DivinationVerdict::Clear);
    assert!(!p_rep.cycle_detected, "acyclic diamond must not set cycle_detected");

    let f_fwd = fathom_dependency_graph(
        &graph,
        "A",
        &FathomConfig {
            direction: FathomDirection::Forward,
            ..Default::default()
        },
    );
    assert!(!f_fwd.cycle_detected, "fathom forward on DAG diamond must not set cycle_detected");

    let f_rev = fathom_dependency_graph(
        &graph,
        "D",
        &FathomConfig {
            direction: FathomDirection::Reverse,
            ..Default::default()
        },
    );
    assert!(!f_rev.cycle_detected, "fathom reverse on DAG diamond must not set cycle_detected");

    let pill = graph.simulate_poison_pill(3, MutationKind::InterfaceMutation);
    assert!(!pill.cycle_detected, "poison_pill on DAG diamond must not set cycle_detected");
}

#[test]
fn diogenes_0001_blast_radius_workspace_and_table_deps() {
    // 1. Live CLI check on scry workspace itself (root and subdirectory)
    let root = repo_root();
    let out = run_scry_cli(&[
        "query",
        "blast-radius",
        root.to_str().unwrap(),
        "--source",
        "scry-core",
        "--kind",
        "interface",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid blast-radius JSON");
    let direct: Vec<&str> = val["direct_static"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        direct.contains(&"scry"),
        "expected scry in direct_static, got: {direct:?}"
    );

    // 2. Subdirectory invocation inside the git repo still discovers workspace deps
    let subdir = root.join("scry");
    let out_sub = run_scry_cli(&[
        "query",
        "blast-radius",
        subdir.to_str().unwrap(),
        "--source",
        "scry-core",
        "--kind",
        "interface",
    ]);
    assert_eq!(out_sub.status.code(), Some(0));
    let val_sub: Value = serde_json::from_slice(&out_sub.stdout).expect("valid JSON");
    assert!(
        val_sub["direct_static"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "scry"),
        "subdirectory blast-radius must still resolve workspace direct_static"
    );

    // 3. Unit check for `[dependencies.<crate>]` table syntax and `package = "..."` renamed deps
    let fixture = root.join("target/test-fixtures/overnight_r1_table_deps");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(fixture.join("crates/core")).unwrap();
    std::fs::create_dir_all(fixture.join("crates/app")).unwrap();
    std::fs::write(
        fixture.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .unwrap();
    std::fs::write(
        fixture.join("crates/core/Cargo.toml"),
        "[package]\nname = \"my-core\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        fixture.join("crates/app/Cargo.toml"),
        "[package]\nname = \"my-app\"\nversion = \"0.1.0\"\n\n[dependencies.my-core]\nworkspace = true\n",
    )
    .unwrap();
    let deps = discover_cargo_deps(&fixture);
    assert!(
        deps.contains(&("crates/app".to_string(), "crates/core".to_string())),
        "expected table-header workspace dep edge, got: {deps:?}"
    );
    let _ = std::fs::remove_dir_all(&fixture);
}

#[test]
fn diogenes_0002_pierce_self_target_returns_clear_not_glamour() {
    let root = repo_root();
    let out = run_scry_cli(&[
        "pierce",
        root.to_str().unwrap(),
        "--source",
        "scry-core",
        "--target",
        "scry-core",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "self-target pierce must return exit 0 clear, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid pierce JSON");
    assert_eq!(val["verdict"], "clear");

    // Opaque self-target still fails closed as unfathomed (exit 3)
    let out_opaque = run_scry_cli(&[
        "pierce",
        root.to_str().unwrap(),
        "--source",
        "scry-core",
        "--target",
        "scry-core",
        "--opaque",
        "scry-core",
    ]);
    assert_eq!(out_opaque.status.code(), Some(3));
}

#[test]
fn diogenes_0003_dom_trace_rejects_empty_json_object() {
    assert!(parse_lean_search_json("empty.json", "{}").is_err());
    assert!(parse_lean_search_json("arr.json", "[]").is_err());
    assert!(parse_lean_search_json("bad_fmt.json", r#"{"format":"unknown/99"}"#).is_err());

    let fixture = repo_root().join("target/test-fixtures/overnight_r1_empty_trace");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();
    let empty_file = fixture.join("empty_obj.json");
    std::fs::write(&empty_file, "{}").unwrap();

    let out = run_scry_cli(&["dom", "trace", empty_file.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "dom trace on empty {{}} must exit 2, stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    let _ = std::fs::remove_dir_all(&fixture);
}

#[test]
fn diogenes_0004_dom_trace_downgrades_proved_on_essential_cycle_and_unknown_nodes() {
    let raw = r#"{
  "format": "scry-trace/1",
  "title": "disconnected_cyclic",
  "status": "proved",
  "nodes": [
    {"id": "n0", "kind": "Root", "title": "claim_0", "meta": {"truth": "TRUE"}},
    {"id": "n1", "kind": "Auto", "title": "claim_1", "meta": {"truth": "TRUE"}},
    {"id": "n2", "kind": "Auto", "title": "claim_2", "meta": {"truth": "UNKNOWN"}},
    {"id": "n3", "kind": "Auto", "title": "claim_3", "meta": {"truth": "FALSE"}}
  ],
  "links": [
    {"from": "n0", "to": "n1", "style": "opposes"},
    {"from": "n1", "to": "n2", "style": "opposes"},
    {"from": "n2", "to": "n0", "style": "opposes"},
    {"from": "n0", "to": "n0", "style": "opposes"},
    {"from": "n3", "to": "nonexistent_node", "style": "supports"}
  ]
}"#;
    let strand = parse_scry_trace_json("cyclic.json", raw).expect("parse trace");
    assert_ne!(
        strand.status, "proved",
        "trace with UNKNOWN/FALSE/self-attack/dangling links must not be proved"
    );

    let dom = digest_trace_json(&strand, None);
    assert_ne!(dom["status"], "proved");
    let bays = dom["bays"].as_array().expect("bays array");
    assert!(
        bays.iter().all(|b| b["settled"] == false),
        "bays with essential beta1 cycle / UNKNOWN nodes must have settled=false: {dom}"
    );
}

#[test]
fn diogenes_0005_pierce_kind_ward_fails_closed_on_corrupt_wards_toml() {
    let fixture = repo_root().join("target/test-fixtures/overnight_r1_corrupt_ward");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();

    // Minimal git repo with corrupt .scry-wards.toml
    assert!(Command::new("git")
        .arg("-C")
        .arg(&fixture)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    std::fs::write(fixture.join(".scry-wards.toml"), "[[wards\ncorrupt === toml\n").unwrap();
    std::fs::write(fixture.join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&fixture)
        .args([
            "-c",
            "user.name=Alice",
            "-c",
            "user.email=alice@example.invalid",
            "add",
            "."
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&fixture)
        .args([
            "-c",
            "user.name=Alice",
            "-c",
            "user.email=alice@example.invalid",
            "commit",
            "-q",
            "-m",
            "init"
        ])
        .status()
        .unwrap()
        .success());

    let out = run_scry_cli(&[
        "pierce",
        fixture.to_str().unwrap(),
        "--source",
        "a",
        "--target",
        "b",
        "--kind",
        "ward",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "pierce --kind ward must fail closed (exit 2) on corrupt .scry-wards.toml, stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(".scry-wards.toml"),
        "expected wards parse error in stderr, got: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&fixture);
}

// ---------------------------------------------------------------------------
// Seeded Property & Differential Hunt Suite
// ---------------------------------------------------------------------------

#[test]
fn seeded_differential_pierce_vs_reference_reachability() {
    let mut rng = Rng::new(0x5c27_0001_2026_1213);

    for trial in 0..120 {
        let n = 3 + rng.gen_range(16); // 3..18 nodes
        let names: Vec<String> = (0..n).map(|i| format!("m{i}")).collect();
        let mut edges = Vec::new();
        let make_dag = trial % 3 == 0;
        let density_num = 1 + (trial as u64 % 3); // 1/5, 2/5, 3/5
        for u in 0..n {
            for v in 0..n {
                if make_dag && v <= u {
                    continue;
                }
                if rng.gen_bool(density_num, 5) {
                    edges.push((u, v));
                }
            }
        }
        let graph = IndexedDependencyGraph::from_edges(names.clone(), &edges, &[]);
        let src = rng.gen_range(n);
        let dst = rng.gen_range(n);

        // 1. Unbounded config: must match reference reachability and shortest path exactly!
        let cfg = PierceConfig {
            max_depth: 64,
            max_nodes: 256,
            max_pins: 4096,
            opaque_modules: BTreeSet::new(),
            unresolved_dynamic_nodes: BTreeSet::new(),
            require_static_edges: false,
        };
        let rep = pierce_dependency_graph(
            &graph,
            &Threshold::new(&names[src], &names[dst], ThresholdKind::Crate),
            &cfg,
        );
        if src == dst {
            // A non-trivial directed cycle returning to `src` must yield Glamour + cycle_detected;
            // an acyclic self-target (no return path) must yield Clear.
            let has_return_cycle = graph.fwd_static[src].iter().any(|&nxt| {
                nxt == src || ref_shortest_distance(n, &graph.fwd_static, nxt, src).is_some()
            });
            if has_return_cycle {
                assert_eq!(
                    rep.verdict,
                    DivinationVerdict::Glamour,
                    "trial {trial}: cyclic self-target must be Glamour"
                );
                assert!(rep.cycle_detected, "trial {trial}: cyclic self-target must set cycle_detected");
                assert!(!rep.witness_paths.is_empty());
                assert_eq!(rep.witness_paths[0].first().unwrap(), &names[src]);
                assert_eq!(rep.witness_paths[0].last().unwrap(), &names[src]);
            } else {
                assert_eq!(
                    rep.verdict,
                    DivinationVerdict::Clear,
                    "trial {trial}: acyclic self-target must be Clear"
                );
            }
            continue;
        }
        let ref_dist = ref_shortest_distance(n, &graph.fwd_static, src, dst);
        match ref_dist {
            Some(expected_hops) => {
                assert_eq!(
                    rep.verdict,
                    DivinationVerdict::Glamour,
                    "trial {trial}: reachable pair must be Glamour"
                );
                assert!(!rep.witness_paths.is_empty());
                let w = &rep.witness_paths[0];
                assert_eq!(w.len(), expected_hops + 1, "trial {trial}: BFS witness must be shortest");
                assert_eq!(w.first().unwrap(), &names[src]);
                assert_eq!(w.last().unwrap(), &names[dst]);
                // Verify every hop is a real edge in fwd_static
                for pair in w.windows(2) {
                    let u = graph.name_to_id[&pair[0]];
                    let v = graph.name_to_id[&pair[1]];
                    assert!(
                        graph.fwd_static[u].contains(&v),
                        "trial {trial}: witness edge {} -> {} missing",
                        pair[0],
                        pair[1]
                    );
                }
            }
            None => {
                assert_eq!(
                    rep.verdict,
                    DivinationVerdict::Clear,
                    "trial {trial}: unreachable pair must be Clear"
                );
                assert!(rep.witness_paths.is_empty());
                // Also verify cycle_detected against reference Kahn oracle on reachable subgraph!
                let reach = ref_reachable_set(&graph.fwd_static, src);
                let ref_cycle = ref_subgraph_has_cycle(n, &graph.fwd_static, &reach);
                assert_eq!(
                    rep.cycle_detected, ref_cycle,
                    "trial {trial}: cycle_detected mismatch (got {}, ref {ref_cycle})",
                    rep.cycle_detected
                );
            }
        }

        // 2. Tight cap config: NEVER launders a reachable target into Clear!
        let tight_cfg = PierceConfig {
            max_depth: 1,
            max_nodes: 2,
            max_pins: 2,
            opaque_modules: BTreeSet::new(),
            unresolved_dynamic_nodes: BTreeSet::new(),
            require_static_edges: false,
        };
        let tight_rep = pierce_dependency_graph(
            &graph,
            &Threshold::new(&names[src], &names[dst], ThresholdKind::Crate),
            &tight_cfg,
        );
        if ref_dist.is_some() {
            assert_ne!(
                tight_rep.verdict,
                DivinationVerdict::Clear,
                "trial {trial}: tight cap MUST NEVER launder reachable target into Clear"
            );
        }
    }
}

#[test]
fn seeded_differential_fathom_and_poison_pill_vs_reference() {
    let mut rng = Rng::new(0x5c27_0002_2026_1213);

    for trial in 0..80 {
        let n = 3 + rng.gen_range(15);
        let names: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        let mut edges = Vec::new();
        let make_dag = trial % 2 == 0;
        for u in 0..n {
            for v in 0..n {
                if make_dag && v <= u {
                    continue;
                }
                if rng.gen_bool(1, 4) {
                    edges.push((u, v));
                }
            }
        }
        let graph = IndexedDependencyGraph::from_edges(names.clone(), &edges, &[]);
        let src = rng.gen_range(n);

        // 1. Differential fathom (Reverse & Forward)
        for dir in [FathomDirection::Reverse, FathomDirection::Forward] {
            let adj = match dir {
                FathomDirection::Reverse => &graph.rev_static,
                FathomDirection::Forward => &graph.fwd_static,
                FathomDirection::Both => unreachable!(),
            };
            let rep = fathom_dependency_graph(
                &graph,
                &names[src],
                &FathomConfig {
                    max_depth: 64,
                    max_nodes: 256,
                    direction: dir,
                    opaque_modules: BTreeSet::new(),
                    violating_modules: BTreeSet::new(),
                    require_static_edges: false,
                },
            );
            assert_eq!(rep.verdict, DivinationVerdict::Clear);
            let ref_reach = ref_reachable_set(adj, src);
            let got_reach: BTreeSet<usize> = rep
                .clear_nodes
                .iter()
                .map(|nm| graph.name_to_id[nm])
                .collect();
            assert_eq!(got_reach, ref_reach, "trial {trial} ({dir:?}): reachability mismatch");
            let ref_cycle = ref_subgraph_has_cycle(n, adj, &ref_reach);
            assert_eq!(
                rep.cycle_detected, ref_cycle,
                "trial {trial} ({dir:?}): cycle_detected mismatch"
            );
        }

        // 2. Differential poison_pill (InterfaceMutation vs reference reverse reachability)
        let pill = graph.simulate_poison_pill(src, MutationKind::InterfaceMutation);
        let ref_rev = ref_reachable_set(&graph.rev_static, src);
        let mut got_affected: BTreeSet<usize> = BTreeSet::new();
        got_affected.insert(src);
        got_affected.extend(pill.direct_static.iter().copied());
        got_affected.extend(pill.transitive_static.iter().copied());
        assert_eq!(got_affected, ref_rev, "trial {trial}: poison_pill reachability mismatch");
        assert_eq!(
            pill.cycle_detected,
            ref_subgraph_has_cycle(n, &graph.rev_static, &ref_rev),
            "trial {trial}: poison_pill cycle_detected mismatch"
        );

        // BodyOnlyMutation must always early-cutoff with empty direct/transitive
        let body = graph.simulate_poison_pill(src, MutationKind::BodyOnlyMutation);
        assert!(body.early_cutoff);
        assert!(body.direct_static.is_empty());
        assert!(body.transitive_static.is_empty());
    }
}

#[test]
fn seeded_cloister_glob_invariants() {
    // Exact, directory prefix, `*`, `**`, `?`, unicode, leading `./`, Windows backslashes
    assert!(path_matches_cloister_pattern("crates/core/src/lib.rs", "crates/core"));
    assert!(path_matches_cloister_pattern("./crates/core/src/lib.rs", "crates/core/"));
    assert!(path_matches_cloister_pattern(r"crates\core\src\lib.rs", "crates/core/**"));
    assert!(!path_matches_cloister_pattern("crates/core-extra/src/lib.rs", "crates/core"));
    assert!(path_matches_cloister_pattern("crates/a/b/c/mod.rs", "crates/**/mod.rs"));
    assert!(path_matches_cloister_pattern("crates/mod.rs", "crates/**/mod.rs"));
    assert!(path_matches_cloister_pattern("src/v1.rs", "src/v?.rs"));
    assert!(!path_matches_cloister_pattern("src/v10.rs", "src/v?.rs"));
    assert!(path_matches_cloister_pattern("src/αβ.rs", "src/??.rs"));
    assert!(!path_matches_cloister_pattern("", "**"));
    assert!(!path_matches_cloister_pattern("a/b", ""));
    // Never panics on adversarial repeated wildcards
    let many_stars = format!("a/{}/z", vec!["**"; 24].join("/"));
    assert!(path_matches_cloister_pattern("a/b/c/d/e/z", &many_stars));
    assert!(!path_matches_cloister_pattern("a/b/c/d/e/y", &many_stars));
}

#[test]
fn diogenes_0006_and_0007_petition_caps_and_contradictory_status() {
    // 1. Overlong plain_primer (> 280 chars) rejected fail-closed
    let huge_primer = "a".repeat(281);
    let huge_primer_json = serde_json::json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "ok",
        "layer0": {
            "petition_id": "p-cap",
            "ritual": "r",
            "reagent": "reag",
            "action": "act",
            "target_binding": "tgt",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "layer1": {
            "plain_primer": huge_primer,
            "pros": [],
            "cons": [],
            "open_questions": [],
            "advocate_family": "adv",
            "skeptic_family": "skep"
        }
    })
    .to_string();
    assert!(
        parse_petition_brief_json(&huge_primer_json).is_err(),
        "plain_primer > 280 chars must fail closed"
    );

    // 2. Excess pros (> 4 items) rejected fail-closed
    let five_pros: Vec<Value> = (0..5)
        .map(|i| serde_json::json!({"text": format!("pro {i}"), "grounded": true}))
        .collect();
    let huge_pros_json = serde_json::json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "ok",
        "layer0": {
            "petition_id": "p-pros",
            "ritual": "r",
            "reagent": "reag",
            "action": "act",
            "target_binding": "tgt",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "layer1": {
            "plain_primer": "short primer",
            "pros": five_pros,
            "cons": [],
            "open_questions": [],
            "advocate_family": "adv",
            "skeptic_family": "skep"
        }
    })
    .to_string();
    assert!(
        parse_petition_brief_json(&huge_pros_json).is_err(),
        "pros > 4 items must fail closed"
    );

    // 3. Contradictory advisory_status="ok" with layer1=null rejected fail-closed
    let ok_null_l1 = serde_json::json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "ok",
        "layer0": {
            "petition_id": "p-ok-null",
            "ritual": "r",
            "reagent": "reag",
            "action": "act",
            "target_binding": "tgt",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "layer1": null
    })
    .to_string();
    assert!(
        parse_petition_brief_json(&ok_null_l1).is_err(),
        "advisory_status=ok with layer1=null must fail closed"
    );

    // 4. Negative redaction_count=-5 reports InvalidField (not MissingField)
    let neg_redaction = serde_json::json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "p-neg",
            "ritual": "r",
            "reagent": "reag",
            "action": "act",
            "target_binding": "tgt",
            "payload_preview": "ok",
            "redaction_count": -5
        },
        "layer1": null
    })
    .to_string();
    let err = parse_petition_brief_json(&neg_redaction)
        .expect_err("negative redaction_count must fail closed");
    let msg = err.to_string();
    assert!(
        msg.contains("non-negative integer") && !msg.contains("missing required field"),
        "expected invalid non-negative integer error, got: {msg}"
    );
}

#[test]
fn perf_bench_digest_and_divination() {
    use scry_core::{digest_repo_json, CommitFrame, ModuleKind, ModuleSnapshot, RepoAtlas};
    use std::time::Instant;

    // 1. Synthetic 200-module, ~2000-edge RepoAtlas for digest_repo_json (facade O(E^2) hot spot)
    let n_mods = 200usize;
    let mut modules = Vec::with_capacity(n_mods);
    for i in 0..n_mods {
        modules.push(ModuleSnapshot {
            id: i,
            name: format!("crates/m{i:03}"),
            kind: ModuleKind::Core,
            loc: (100 + i * 7) as i64,
            files: 5,
            churn: 12,
            delta_in_commit: 0,
            touched: i % 10 == 0,
            top_files: Vec::new(),
        });
    }
    let mut static_deps = Vec::with_capacity(2000);
    for u in 0..n_mods {
        for step in 1..=10 {
            let v = (u + step * 7) % n_mods;
            if u != v {
                static_deps.push((format!("crates/m{u:03}"), format!("crates/m{v:03}")));
            }
        }
    }
    let atlas = RepoAtlas {
        name: "bench-repo".to_string(),
        path: ".".to_string(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "0000000".to_string(),
            timestamp: 0,
            subject: "bench".to_string(),
            total_loc: 150_000,
            added: 150_000,
            deleted: 0,
            modules,
            couplings: Vec::new(),
        }],
        static_deps,
        file_co_changes: Vec::new(),
        file_symbols: std::collections::HashMap::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };

    let t0 = Instant::now();
    let digest_iters = 20usize;
    let mut facade_count = 0usize;
    for _ in 0..digest_iters {
        let d = digest_repo_json(&atlas);
        facade_count = d["facade_reexports"].as_array().map(Vec::len).unwrap_or(0);
    }
    let digest_us = t0.elapsed().as_micros() as f64 / digest_iters as f64;
    assert!(facade_count > 0);

    // 2. Synthetic 2000-node, ~8000-edge graph for fathom & pierce BFS hot loops
    let n_graph = 2000usize;
    let g_names: Vec<String> = (0..n_graph).map(|i| format!("crates/node_{i:04}")).collect();
    let mut g_edges = Vec::with_capacity(n_graph * 4);
    for u in 0..n_graph {
        for off in [1, 3, 7, 13] {
            let v = u + off;
            if v < n_graph {
                g_edges.push((u, v));
            }
        }
    }
    let graph = IndexedDependencyGraph::from_edges(g_names.clone(), &g_edges, &[]);
    let opaque: BTreeSet<String> = (0..20).map(|i| format!("crates/opaque_{i:02}")).collect();
    let fathom_cfg = FathomConfig {
        max_depth: 32,
        max_nodes: 2048,
        direction: FathomDirection::Forward,
        opaque_modules: opaque.clone(),
        violating_modules: BTreeSet::new(),
        require_static_edges: true,
    };
    let pierce_cfg = PierceConfig {
        max_depth: 32,
        max_nodes: 2048,
        max_pins: 16_384,
        opaque_modules: opaque,
        unresolved_dynamic_nodes: BTreeSet::new(),
        require_static_edges: true,
    };
    let th = Threshold::new("crates/node_0000", "crates/node_1999", ThresholdKind::Crate);

    let t1 = Instant::now();
    let bfs_iters = 100usize;
    let mut visited_sum = 0usize;
    for _ in 0..bfs_iters {
        let f = fathom_dependency_graph(&graph, "crates/node_0000", &fathom_cfg);
        visited_sum += f.visited_count;
    }
    let fathom_us = t1.elapsed().as_micros() as f64 / bfs_iters as f64;
    assert!(visited_sum > 0);

    let t2 = Instant::now();
    let mut p_visited = 0usize;
    for _ in 0..bfs_iters {
        let p = pierce_dependency_graph(&graph, &th, &pierce_cfg);
        p_visited += p.nodes_visited;
    }
    let pierce_us = t2.elapsed().as_micros() as f64 / bfs_iters as f64;
    assert!(p_visited > 0);

    eprintln!(
        "PERF_BENCH digest_repo_json={digest_us:.1}us/iter (facades={facade_count}) | fathom_2k={fathom_us:.1}us/iter | pierce_2k={pierce_us:.1}us/iter"
    );
}

#[test]
fn diogenes_0008_0009_0010_schema_locks_and_sim_true_lapses() {
    let fixture = repo_root().join("target/test-fixtures/overnight_r1_diogenes_r4");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();

    // 1. scry-wave3-diogenes-0008: live leyline-strain/1 locked schema with `strain`, `trend`,
    //    `window`, `tremor_count`, `top_kind` (both single-object and array shapes)
    let strain_single = r#"{
  "format": "leyline-strain/1",
  "aspect": "sha256:0123456789abcdef",
  "symbol": "src/alpha.rs:alpha",
  "strain": 0.42,
  "trend": "rising",
  "window": 10,
  "tremor_count": 3,
  "top_kind": "budget_near_miss"
}"#;
    let strain_file = fixture.join("strain_live.json");
    std::fs::write(&strain_file, strain_single).unwrap();
    let out_strain = run_scry_cli(&["dom", "fault-lines", strain_file.to_str().unwrap()]);
    assert_eq!(
        out_strain.status.code(),
        Some(0),
        "dom fault-lines must accept locked leyline-strain/1 shape, stderr: {}",
        String::from_utf8_lossy(&out_strain.stderr)
    );
    let strain_dom: Value = serde_json::from_slice(&out_strain.stdout).unwrap();
    assert_eq!(strain_dom["rendered_count"], 1);
    assert_eq!(strain_dom["fault_lines"][0]["tremors"][0]["kind"], "budget_near_miss");
    assert_eq!(strain_dom["fault_lines"][0]["tremors"][0]["count"], 3);

    // Array shape with locked `strain` field also parses cleanly
    let strain_arr = format!("[{strain_single}]");
    assert_eq!(parse_leyline_strain_json(&strain_arr).unwrap().len(), 1);

    // 2. scry-wave3-diogenes-0009: live summonr-actuarial/1 locked stipend shape with
    //    earned + owner_hard_ceiling + additive requests/tokens/time_ms
    let actuarial_live = r#"{
  "format": "summonr-actuarial/1",
  "repute": 0.91,
  "stipend": {
    "earned": 75,
    "owner_hard_ceiling": 100,
    "requests": 40,
    "tokens": 120000,
    "time_ms": 15000
  },
  "ward_state": "scoped",
  "reliability_bins": [
    {"wager_low": 0.8, "wager_high": 0.9, "empirical_truth_rate": 0.85, "count": 12}
  ]
}"#;
    let act_file = fixture.join("actuarial_live.json");
    std::fs::write(&act_file, actuarial_live).unwrap();
    let out_act = run_scry_cli(&["dom", "actuarial", act_file.to_str().unwrap()]);
    assert_eq!(
        out_act.status.code(),
        Some(0),
        "dom actuarial must accept locked summonr-actuarial/1 shape, stderr: {}",
        String::from_utf8_lossy(&out_act.stderr)
    );
    let act_dom: Value = serde_json::from_slice(&out_act.stdout).unwrap();
    assert_eq!(act_dom["stipend_headroom"]["earned"], 75);
    assert_eq!(act_dom["stipend_headroom"]["owner_hard_ceiling"], 100);
    assert_eq!(act_dom["stipend_headroom"]["within_ceiling"], true);

    // Still rejects earned > owner_hard_ceiling even when requests/tokens/time_ms are present
    let act_over = actuarial_live.replace("\"earned\": 75", "\"earned\": 101");
    assert!(parse_actuarial_json(&act_over).is_err());

    // 3. scry-wave3-diogenes-0010: dom lapses MUST fail closed when sim=false or sim is missing
    let lapse_sim_false = r#"{
  "format": "summonr-lapse/1",
  "lapses": [
    {
      "sim": false,
      "lapse_id": "l-bad-1",
      "foil_id": "f-1",
      "target_symbol": "auth::verify",
      "aspect_digest": "sha256:0123456789abcdef",
      "missed_by": ["guard_a"]
    }
  ]
}"#;
    let lapse_sim_missing = r#"{
  "format": "summonr-lapse/1",
  "lapses": [
    {
      "lapse_id": "l-bad-2",
      "foil_id": "f-2",
      "target_symbol": "auth::verify",
      "aspect_digest": "sha256:0123456789abcdef",
      "missed_by": ["guard_a"]
    }
  ]
}"#;
    let lapse_sim_true = r#"{
  "format": "summonr-lapse/1",
  "lapses": [
    {
      "sim": true,
      "lapse_id": "l-ok-1",
      "foil_id": "f-3",
      "target_symbol": "auth::verify",
      "aspect_digest": "sha256:0123456789abcdef",
      "missed_by": ["guard_a"]
    }
  ]
}"#;

    let f_false = fixture.join("lapses_sim_false.json");
    let f_missing = fixture.join("lapses_sim_missing.json");
    let f_true = fixture.join("lapses_sim_true.json");
    std::fs::write(&f_false, lapse_sim_false).unwrap();
    std::fs::write(&f_missing, lapse_sim_missing).unwrap();
    std::fs::write(&f_true, lapse_sim_true).unwrap();

    assert_eq!(
        run_scry_cli(&["dom", "lapses", f_false.to_str().unwrap()]).status.code(),
        Some(2),
        "dom lapses must exit 2 when sim=false"
    );
    assert_eq!(
        run_scry_cli(&["dom", "lapses", f_missing.to_str().unwrap()]).status.code(),
        Some(2),
        "dom lapses must exit 2 when sim is missing"
    );
    assert_eq!(
        run_scry_cli(&["dom", "lapses", f_true.to_str().unwrap()]).status.code(),
        Some(0),
        "dom lapses must exit 0 when sim=true"
    );

    let _ = std::fs::remove_dir_all(&fixture);
}

#[test]
fn bandit_bob_r1_0002_and_0003_trace_bounds_and_house_strip_noise() {
    // 1. scry-wave3-bb-r1-0003: escaped backslash before closing quote must not hide .unwrap() hazard
    let src = r#"
pub fn sneaky() -> usize {
    let s = "abc\\";
    let _ = Some(1).unwrap();
    let msg = "αβγ";
    s.len() + msg.len()
}
"#;
    let bp = scry_core::parse_rust_house("src/lib.rs", src);
    let room = bp
        .rooms
        .iter()
        .find(|r| r.name == "sneaky")
        .expect("sneaky room parsed");
    assert!(
        room.has_hazard,
        "sneaky room must detect .unwrap() hazard after escaped-backslash string literal"
    );
    assert!(
        room.hazard_reasons.iter().any(|h| h.contains(".unwrap()")),
        "expected .unwrap() in hazard_reasons, got: {:?}",
        room.hazard_reasons
    );

    // 2. scry-wave3-bb-r1-0002: scry-cli dom trace rejects >4 MiB file and FIFO without hanging
    let fixture = repo_root().join("target/test-fixtures/overnight_r1_bb_trace_bounds");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(&fixture).unwrap();

    let huge_trace = fixture.join("huge.json");
    let big_pad = " ".repeat((MAX_INPUT_BYTES as usize) + 64);
    std::fs::write(&huge_trace, format!("{{\"format\":\"scry-trace/1\",\"nodes\":[],\"pad\":\"{big_pad}\"}}")).unwrap();
    let out_huge = run_scry_cli(&["dom", "trace", huge_trace.to_str().unwrap()]);
    assert_eq!(
        out_huge.status.code(),
        Some(2),
        "dom trace must reject >4 MiB input with exit 2"
    );

    #[cfg(unix)]
    {
        let fifo = fixture.join("trace_pipe.json");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_str = fifo.to_string_lossy().into_owned();
        std::thread::spawn(move || {
            let out = run_scry_cli(&["dom", "trace", &fifo_str]);
            let _ = tx.send(out);
        });
        let out_fifo = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("scry-cli dom trace blocked on unattached FIFO!");
        assert_eq!(out_fifo.status.code(), Some(2));
    }

    let _ = std::fs::remove_dir_all(&fixture);
}

#[test]
fn diogenes_0011_crate_name_lookup_and_ambiguity_fail_closed() {
    // 1. Unit-level unambiguous basename resolution + ambiguity fail-closed
    let graph = IndexedDependencyGraph::from_edges(
        vec![
            "crates/summonr-core".into(),
            "crates/summonr-cli".into(),
            "crates/utils".into(),
            "panels/utils".into(),
        ],
        &[(1, 0), (1, 2)],
        &[],
    );
    assert_eq!(graph.resolve_node_id("summonr-core").unwrap(), 0);
    assert_eq!(graph.resolve_node_id("crates/summonr-core").unwrap(), 0);
    assert_eq!(graph.resolve_node_id("summonr-cli").unwrap(), 1);

    // Ambiguous basename MUST fail closed
    let ambig = graph
        .resolve_node_id("utils")
        .expect_err("ambiguous basename must fail closed");
    assert!(ambig.contains("ambiguous"), "expected ambiguous error, got: {ambig}");
    // Exact path disambiguates cleanly
    assert_eq!(graph.resolve_node_id("crates/utils").unwrap(), 2);
    assert_eq!(graph.resolve_node_id("panels/utils").unwrap(), 3);

    // pierce & fathom resolve unambiguous crate names and fail closed on ambiguity
    let p_hit = pierce_dependency_graph(
        &graph,
        &Threshold::new("summonr-cli", "summonr-core", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(p_hit.verdict, DivinationVerdict::Glamour);

    let p_ambig = pierce_dependency_graph(
        &graph,
        &Threshold::new("summonr-cli", "utils", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(p_ambig.verdict, DivinationVerdict::Unfathomed);

    let f_ok = fathom_dependency_graph(&graph, "summonr-core", &FathomConfig::default());
    assert_eq!(f_ok.verdict, DivinationVerdict::Clear);
    assert!(f_ok.clear_nodes.contains(&"crates/summonr-cli".to_string()));

    let f_ambig = fathom_dependency_graph(&graph, "utils", &FathomConfig::default());
    assert_eq!(f_ambig.verdict, DivinationVerdict::Unfathomed);

    // 2. Live CLI check on synthetic Cargo workspace with crates/* + renamed [package].name
    let fixture = repo_root().join("target/test-fixtures/overnight_r1_diogenes_0011");
    let _ = std::fs::remove_dir_all(&fixture);
    std::fs::create_dir_all(fixture.join("crates/core_dir/src")).unwrap();
    std::fs::create_dir_all(fixture.join("crates/app_dir/src")).unwrap();
    std::fs::write(
        fixture.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .unwrap();
    std::fs::write(
        fixture.join("crates/core_dir/Cargo.toml"),
        "[package]\nname = \"summonr-core\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(fixture.join("crates/core_dir/src/lib.rs"), "pub fn x() {}\n").unwrap();
    std::fs::write(
        fixture.join("crates/app_dir/Cargo.toml"),
        "[package]\nname = \"summonr-cli\"\nversion = \"0.1.0\"\n\n[dependencies]\nsummonr-core = { path = \"../core_dir\" }\n",
    )
    .unwrap();
    std::fs::write(fixture.join("crates/app_dir/src/main.rs"), "fn main() {}\n").unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(&fixture)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&fixture)
        .args([
            "-c",
            "user.name=Alice",
            "-c",
            "user.email=alice@example.invalid",
            "add",
            "."
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&fixture)
        .args([
            "-c",
            "user.name=Alice",
            "-c",
            "user.email=alice@example.invalid",
            "commit",
            "-q",
            "-m",
            "init"
        ])
        .status()
        .unwrap()
        .success());

    let out_br = run_scry_cli(&[
        "query",
        "blast-radius",
        fixture.to_str().unwrap(),
        "--source",
        "summonr-core",
        "--kind",
        "interface",
    ]);
    assert_eq!(
        out_br.status.code(),
        Some(0),
        "blast-radius by Cargo package name must succeed, stderr: {}",
        String::from_utf8_lossy(&out_br.stderr)
    );
    let br_json: Value = serde_json::from_slice(&out_br.stdout).unwrap();
    assert!(br_json["direct_static"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "crates/app_dir"));

    let out_pierce = run_scry_cli(&[
        "pierce",
        fixture.to_str().unwrap(),
        "--source",
        "summonr-cli",
        "--target",
        "summonr-core",
        "--kind",
        "crate",
    ]);
    assert_eq!(out_pierce.status.code(), Some(1));

    let out_fathom = run_scry_cli(&[
        "fathom",
        fixture.to_str().unwrap(),
        "--source",
        "summonr-core",
        "--direction",
        "reverse",
    ]);
    assert_eq!(out_fathom.status.code(), Some(0));

    let _ = std::fs::remove_dir_all(&fixture);
}
