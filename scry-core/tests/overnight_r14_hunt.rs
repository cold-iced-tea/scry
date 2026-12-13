//! Overnight Campaign Round 14 regression suite:
//! - Round 14 self-fuzz defects (`scry-wave3-r14-fuzz-0001..0007`) across
//!   `watch`, `divination`, `cloister`, `scry-cli`, `poison_pill`, `lapse`, and `color`.

use scry_core::cloister::parse_wards_toml;
use scry_core::color::{keycap_patina_colors, oklch_to_hex, PaletteHue};
use scry_core::divination::{
    pierce_traces, DivinationVerdict, PierceConfig, Threshold, ThresholdKind,
};
use scry_core::lapse::{build_lapse_overlay, LapseRecord};
use scry_core::poison_pill::IndexedDependencyGraph;
use scry_core::repo::parse_git_numstat;
use scry_core::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use scry_core::watch::{LiveWatcher, WatchConfig};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-r14-{tag}-{}-{seq}",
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
fn r14_fuzz_0001_watch_indexes_goal_after_and_detects_noop_restatement() {
    // Case A: Stream emits only `goal_state` / `goal_after` (no `goal_before`).
    let mut w = LiveWatcher::new("goal-after-loop", WatchConfig::default());
    w.ingest_line(r#"{"event":"node","id":"n0","kind":"Root","title":"start","goal_state":"|- P"}"#)
        .unwrap();
    w.ingest_line(r#"{"event":"node","id":"n1","kind":"Auto","title":"step1","parent":"n0","goal_state":"|- Q"}"#)
        .unwrap();
    w.ingest_line(r#"{"event":"node","id":"n2","kind":"Auto","title":"step2","parent":"n1","goal_state":"|- Q"}"#)
        .unwrap();

    let has_back_edge = w
        .strand()
        .links
        .iter()
        .any(|l| l.from == 2 && l.to == 1 && l.style == LinkStyle::Supports);
    assert!(
        has_back_edge,
        "goal_state-only restatement must emit backward Supports edge 2 -> 1, got links: {:?}",
        w.strand().links
    );

    // Case B: Single-step no-op tactic where goal_before == goal_after.
    let mut w2 = LiveWatcher::new("noop-self-loop", WatchConfig::default());
    w2.ingest_line(r#"{"event":"node","id":"r0","kind":"Root","title":"root"}"#)
        .unwrap();
    w2.ingest_line(
        r#"{"event":"node","id":"s1","kind":"Auto","title":"noop","parent":"r0","goal_before":"|- P","goal_after":"|- P"}"#,
    )
    .unwrap();
    let has_self_loop = w2
        .strand()
        .links
        .iter()
        .any(|l| l.from == 1 && l.to == 1 && l.style == LinkStyle::Supports);
    assert!(
        has_self_loop,
        "single-step no-op tactic (goal_before == goal_after) must emit self-loop edge 1 -> 1, got links: {:?}",
        w2.strand().links
    );
}

#[test]
fn r14_fuzz_0002_pierce_traces_detects_goal_state_outpost_and_tether_divergence() {
    let base = ProofStrand {
        theorem: "eq-test".into(),
        statement: String::new(),
        source_label: "before".into(),
        status: "proved".into(),
        nodes: vec![
            mk_node(0, "root", NodeKind::Root, "|- x > 0"),
            mk_node(1, "qed", NodeKind::Qed, "no goals"),
        ],
        outposts: vec![Outpost {
            id: 0,
            name: "safe.rs".into(),
            library: "core".into(),
            shared_theorems: Vec::new(),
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

    let threshold = Threshold::new("before", "after", ThresholdKind::Ward);
    let cfg = PierceConfig::default();

    // 1. Divergent goal_state MUST return Glamour, not Clear.
    let mut diff_goal = base.clone();
    diff_goal.nodes[0].goal_state = "|- False".into();
    let rep_goal = pierce_traces(&base, &diff_goal, &threshold, &cfg);
    assert_eq!(
        rep_goal.verdict,
        DivinationVerdict::Glamour,
        "divergent node.goal_state must fail as Glamour, got: {rep_goal:?}"
    );

    // 2. Divergent tethers MUST return Glamour, not Clear.
    let mut diff_tether = base.clone();
    diff_tether.tethers.push(Tether {
        node_id: 0,
        outpost_id: 0,
        dead_end: true,
    });
    let rep_tether = pierce_traces(&base, &diff_tether, &threshold, &cfg);
    assert_eq!(
        rep_tether.verdict,
        DivinationVerdict::Glamour,
        "divergent strand.tethers must fail as Glamour, got: {rep_tether:?}"
    );

    // 3. Divergent outposts MUST return Glamour, not Clear.
    let mut diff_outpost = base.clone();
    diff_outpost.outposts[0].library = "quarantine".into();
    let rep_outpost = pierce_traces(&base, &diff_outpost, &threshold, &cfg);
    assert_eq!(
        rep_outpost.verdict,
        DivinationVerdict::Glamour,
        "divergent strand.outposts must fail as Glamour, got: {rep_outpost:?}"
    );
}

#[test]
fn r14_fuzz_0003_cloister_toml_rejects_empty_array_items_and_bad_int_underscores() {
    let leading_comma = r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = [, "crates/core/**"]
"#;
    assert!(
        parse_wards_toml(leading_comma).is_err(),
        "leading comma in TOML array must be rejected"
    );

    let double_comma = r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = ["crates/core/**", , "crates/net/**"]
"#;
    assert!(
        parse_wards_toml(double_comma).is_err(),
        "consecutive commas in TOML array must be rejected"
    );

    let trailing_comma_valid = r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = ["crates/core/**",]
"#;
    assert!(
        parse_wards_toml(trailing_comma_valid).is_ok(),
        "single trailing comma in TOML array must still be accepted"
    );

    for bad_int in ["_10", "10_", "1__0", "+_10", "-_10"] {
        let toml = format!(
            "[[vow]]\nid = \"v1\"\nsource = \"a\"\ntarget = \"b\"\nmax_depth = {bad_int}\n"
        );
        assert!(
            parse_wards_toml(&toml).is_err(),
            "invalid TOML integer `{bad_int}` must be rejected"
        );
    }

    let valid_int = "[[vow]]\nid = \"v1\"\nsource = \"a\"\ntarget = \"b\"\nmax_depth = 1_6\n";
    let cfg = parse_wards_toml(valid_int).expect("valid underscore int 1_6 must parse");
    assert_eq!(cfg.vows[0].max_depth, 16);
}

#[test]
fn r14_fuzz_0004_cli_rejects_extra_positionals_orphan_vow_and_routes_trace_by_format() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");

    // 1. Extra positional paths must fail with exit code 2 instead of silently overwriting.
    for args in [
        &["dom", "repo", "nonexistent_dir_a", "."][..],
        &["dom", "check-diff", "nonexistent_dir_a", ".", "--base", "HEAD"][..],
        &["pierce", "nonexistent_dir_a", ".", "--source", "scry-core", "--target", "scry"][..],
        &["fathom", "nonexistent_dir_a", ".", "--source", "scry-core"][..],
        &["query", "blast-radius", "nonexistent_dir_a", ".", "--source", "scry-core"][..],
    ] {
        let out = Command::new(bin).args(args).output().expect("run scry-cli");
        assert_eq!(
            out.status.code(),
            Some(2),
            "duplicate positional args {args:?} must exit 2, got {:?} stdout={:?} stderr={:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. `--vow` without `--vows` must fail with exit code 2.
    let out = Command::new(bin)
        .args(["pierce", ".", "--vow", "v1", "--source", "a", "--target", "b"])
        .output()
        .expect("run scry-cli");
    assert_eq!(
        out.status.code(),
        Some(2),
        "`--vow` without `--vows` must exit 2"
    );

    // 3. `dom trace` on a lean-and-or/1 JSON file whose theorem mentions `"scry-trace/1"`
    //    (and uppercase `.JSON` extension) must parse as lean-and-or/1, not fail as scry-trace/1.
    let tmp = TempDirGuard::new("cli-trace");
    let lean_json = tmp.0.join("lean_mentions_scry.JSON");
    std::fs::write(
        &lean_json,
        r#"{
            "format": "lean-and-or/1",
            "theorem": "handles \"scry-trace/1\" payload",
            "statement": "True",
            "nodes": [
                {"id": "n0", "kind": "root", "tactic": "root", "status": "ok"},
                {"id": "n1", "kind": "qed", "parent": "n0", "tactic": "trivial", "status": "proved"}
            ]
        }"#,
    )
    .unwrap();
    let out = Command::new(bin)
        .args(["dom", "trace", lean_json.to_str().unwrap()])
        .output()
        .expect("run scry-cli dom trace");
    assert_eq!(
        out.status.code(),
        Some(0),
        "lean-and-or/1 .JSON mentioning \"scry-trace/1\" must parse cleanly, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert_eq!(parsed["format"].as_str(), Some("scry-digest/1"));
}

#[test]
fn r14_fuzz_0005_poison_pill_exact_package_name_key_and_empty_query_rejection() {
    // 1. resolve_node_id("") must always fail even when a node name is empty or ends with '/'.
    let graph = IndexedDependencyGraph::from_edges(
        vec!["".into(), "crates/a/".into(), "crates/b".into()],
        &[],
        &[],
    );
    assert!(
        graph.resolve_node_id("").is_err(),
        "empty query must never resolve to an empty or trailing-slash node name"
    );

    // 2. Cargo.toml with `namespace = "wrong"` before `name = "real-crate"` and single-quoted name.
    let tmp = TempDirGuard::new("poison-pkg");
    std::fs::create_dir_all(tmp.0.join("crates/alpha/src")).unwrap();
    std::fs::create_dir_all(tmp.0.join("crates/beta/src")).unwrap();
    std::fs::write(
        tmp.0.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/alpha\", \"crates/beta\"]\n",
    )
    .unwrap();
    std::fs::write(
        tmp.0.join("crates/alpha/Cargo.toml"),
        "[package]\nnamespace = \"wrong-alias\"\nname = \"real-alpha\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.0.join("crates/beta/Cargo.toml"),
        "[package]\nname = 'single-quoted-beta'\nversion = '0.1.0'\n",
    )
    .unwrap();

    let raw = "\
COMMIT|abc1234|1700000000|init
10\t0\tcrates/alpha/src/lib.rs
10\t0\tcrates/beta/src/lib.rs
";
    let atlas = parse_git_numstat("pkg-test", tmp.0.to_str().unwrap(), raw);
    let g = IndexedDependencyGraph::from_atlas(&atlas, 0);
    assert!(
        g.resolve_node_id("wrong-alias").is_err(),
        "`namespace` key must not be misparsed as `[package].name`"
    );
    assert!(
        g.resolve_node_id("real-alpha").is_ok(),
        "real `[package].name` after `namespace` must resolve"
    );
    assert!(
        g.resolve_node_id("single-quoted-beta").is_ok(),
        "single-quoted `[package].name` must resolve"
    );
}

#[test]
fn r14_fuzz_0006_lapse_overlay_dedup_does_not_inflate_truncated_count() {
    let mk_rec = |id: &str, sym: &str, guards: &[&str]| LapseRecord {
        lapse_id: id.into(),
        foil_id: format!("foil-{id}"),
        target_symbol: sym.into(),
        aspect_digest: "deadbeef".into(),
        missed_by: guards.iter().map(|s| (*s).to_string()).collect(),
        module: None,
        path: None,
        mutation_kind: None,
    };
    let records = vec![
        mk_rec("L1", "foo", &["g1"]),
        mk_rec("L1", "foo", &["g1", "g2"]), // duplicate lapse_id
        mk_rec("L2", "bar", &["g1"]),
    ];
    let overlay = build_lapse_overlay(&records, None, 64);
    assert!(!overlay.capped, "2 unique pockets <= cap 64 must not be capped");
    assert_eq!(overlay.pockets.len(), 2);
    assert_eq!(
        overlay.truncated_count, 0,
        "deduplicated lapse_ids must not be reported as truncated_count when capped == false"
    );
}

#[test]
fn r14_fuzz_0007_color_guards_non_finite_patina_and_oklch_inputs() {
    let stale = keycap_patina_colors(PaletteHue::Core, 0.0);
    let nan_colors = keycap_patina_colors(PaletteHue::Core, f32::NAN);
    assert_eq!(
        nan_colors, stale,
        "NaN patina must fall back to valid stale-patina colors instead of 0x000000"
    );
    assert_ne!(nan_colors.plate_hex, 0);
    assert_ne!(nan_colors.fg_hex, 0);

    let inf_colors = keycap_patina_colors(PaletteHue::Verified, f32::INFINITY);
    let fresh = keycap_patina_colors(PaletteHue::Verified, 1.0);
    assert_eq!(
        inf_colors,
        keycap_patina_colors(PaletteHue::Verified, 0.0),
        "non-finite +Inf patina must fall back deterministically without producing NaN/black"
    );
    assert_ne!(fresh.plate_hex, 0);

    // Non-finite hue with finite L/C should still produce a valid achromatic gray (C=0), not black.
    let hex_nan_h = oklch_to_hex(0.72, 0.12, f32::NAN);
    assert_ne!(
        hex_nan_h, 0,
        "oklch_to_hex with finite L=0.72 and NaN hue must not collapse to 0x000000"
    );
}
