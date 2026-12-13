//! Overnight Campaign Round 10 permanent regression tests:
//! - scry-wave3-bb-r9-0001: `pierce --kind ward` loads & evaluates `wards.cloisters[*].vows` fail-closed
//! - scry-wave3-bb-r9-0002: `ochiai_score`/`tarantula_score` u32 overflow, `max_cells == 0`, NaN/Inf JSON null
//! - scry-wave3-bb-r9-0003: `compute_revisit_orbital_rings` unsorted steps + bounded `accs`, `compare_rcore_traces`/`diff_proofs` `open_hole`/`title`/`detail`
//! - scry-wave3-diogenes-0026: `dom check-diff --base` git option injection & empty `--base` bypass
//! - scry-wave3-diogenes-0027: `watch --threshold` rejects `-1.0`, `2.0`, `inf`, `-inf`, `NaN` with exit 2

use scry_core::{
    build_horizon_telemetry_strip, compare_rcore_traces, compute_revisit_orbital_rings,
    compute_sbfl_scores, diff_proofs, index_git_repo_deps_only, ochiai_score, parse_wards_toml,
    pierce_ward_with_wards, tarantula_score, validate_git_base_ref, DivinationVerdict,
    HorizonRailCell, HorizonTelemetryStrip, Ink, Node, NodeKind, NodeSpectrum, PierceConfig,
    ProofStrand, QueryFrontierEvent, SbflMetric, SbflScore, Threshold, ThresholdKind,
    MAX_ORBITAL_RINGS, MAX_TRACKED_SYMBOLS,
};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempRepo(PathBuf);

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_temp_git_repo(tag: &str, wards_toml: &str) -> TempRepo {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "scry-r10-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crate_a/src")).unwrap();
    std::fs::create_dir_all(dir.join("crate_b/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crate_a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_b = { path = \"../crate_b\" }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crate_a/src/lib.rs"),
        "pub fn a() -> i32 { crate_b::b() }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crate_b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crate_b/src/lib.rs"), "pub fn b() -> i32 { 42 }\n").unwrap();
    std::fs::write(dir.join(".scry-wards.toml"), wards_toml).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", concat!("test", "@", "example.invalid"))
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", concat!("test", "@", "example.invalid"))
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);
    // Add a second commit so HEAD~1 exists for check-diff tests.
    std::fs::write(dir.join("crate_b/src/lib.rs"), "pub fn b() -> i32 { 43 }\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "second"]);

    TempRepo(dir)
}

fn scry_cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_scry-cli")
}

// ============================================================================
// 1. scry-wave3-bb-r9-0001: pierce --kind ward honors wards.cloisters[*].vows
// ============================================================================

#[test]
fn bb_r9_0001_pierce_ward_surfaces_and_enforces_cloister_vows_fail_closed() {
    // Case A: cloister references an undefined vow -> must surface in invariants AND fail closed (exit 3 / Unfathomed)
    let missing_vow_toml = r#"
[[cloister]]
name = "authority"
tier = "millenarian"
paths = ["crate_b/**"]
vows = ["missing-cloister-vow"]
"#;
    let repo_missing = make_temp_git_repo("bb-r9-0001-missing", missing_vow_toml);
    let out = Command::new(scry_cli_bin())
        .args([
            "pierce",
            repo_missing.0.to_str().unwrap(),
            "--source",
            "crate_b",
            "--target",
            "crate_a",
            "--kind",
            "ward",
        ])
        .output()
        .expect("run scry-cli pierce --kind ward");
    assert_eq!(
        out.status.code(),
        Some(3),
        "missing cloister vow must fail closed with exit 3 (Unfathomed), stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid pierce json");
    assert_eq!(json["verdict"], "unfathomed");
    assert_eq!(
        json["threshold"]["invariants"],
        serde_json::json!(["missing-cloister-vow"])
    );
    let reasons = json["unfathomed_reasons"]
        .as_array()
        .expect("unfathomed_reasons array");
    assert!(
        reasons
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("missing_vow_definition")),
        "expected missing_vow_definition reason, got {:?}",
        reasons
    );

    // Case B: cloister references a defined vow that is violated (crate_a -> crate_b is Glamour),
    // even when querying the otherwise-clear direction crate_b -> crate_a.
    let glamour_vow_toml = r#"
[[cloister]]
name = "authority"
tier = "millenarian"
paths = ["crate_b/**"]
vows = ["no-a-to-b"]

[[vow]]
id = "no-a-to-b"
source = "crate_a"
target = "crate_b"
kind = "ward"
"#;
    let repo_glamour = make_temp_git_repo("bb-r9-0001-glamour", glamour_vow_toml);
    let out_g = Command::new(scry_cli_bin())
        .args([
            "pierce",
            repo_glamour.0.to_str().unwrap(),
            "--source",
            "crate_b",
            "--target",
            "crate_a",
            "--kind",
            "ward",
        ])
        .output()
        .expect("run scry-cli pierce --kind ward glamour");
    assert_eq!(
        out_g.status.code(),
        Some(1),
        "violated cloister vow must fail closed with exit 1 (Glamour)"
    );
    let json_g: serde_json::Value =
        serde_json::from_slice(&out_g.stdout).expect("valid pierce json");
    assert_eq!(json_g["verdict"], "glamour");
    assert_eq!(
        json_g["threshold"]["invariants"],
        serde_json::json!(["no-a-to-b"])
    );

    // Case C: direct library call with unfathomed cloister vow (opaque_modules on vow)
    let unfathomed_vow_toml = r#"
[[cloister]]
name = "authority"
tier = "millenarian"
paths = ["crate_b/**"]
vows = ["opaque-vow"]

[[vow]]
id = "opaque-vow"
source = "crate_b"
target = "crate_a"
kind = "ward"
opaque_modules = ["crate_b"]
"#;
    let wards = parse_wards_toml(unfathomed_vow_toml).unwrap();
    let atlas = index_git_repo_deps_only(&repo_glamour.0).unwrap();
    let threshold = Threshold::new("crate_b", "crate_a", ThresholdKind::Ward);
    let cfg = PierceConfig {
        opaque_modules: BTreeSet::new(),
        unresolved_dynamic_nodes: BTreeSet::new(),
        ..PierceConfig::default()
    };
    let report = pierce_ward_with_wards(&atlas, &threshold, &cfg, &wards);
    assert_eq!(report.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(report.threshold.invariants, vec!["opaque-vow".to_string()]);
}

// ============================================================================
// 2. scry-wave3-bb-r9-0002: telemetry u32 overflow, max_cells=0, NaN/Inf JSON
// ============================================================================

#[test]
fn bb_r9_0002_sbfl_no_u32_overflow_and_telemetry_strip_bounds_and_finite_json() {
    // 1) u32::MAX additions must not overflow or wrap to 0.0
    let o1 = ochiai_score(u32::MAX, 1, 1);
    assert!(o1.is_finite() && o1 > 0.99 && o1 <= 1.0, "o1={o1}");
    let o2 = ochiai_score(u32::MAX, u32::MAX, u32::MAX);
    assert!(o2.is_finite() && (o2 - 0.5).abs() < 1e-6, "o2={o2}");

    let t1 = tarantula_score(u32::MAX, 1, 1, 1);
    assert!(t1.is_finite() && t1 > 0.5 && t1 <= 1.0, "t1={t1}");
    let t2 = tarantula_score(u32::MAX, u32::MAX, u32::MAX, u32::MAX);
    assert!(t2.is_finite() && (t2 - 0.5).abs() < 1e-6, "t2={t2}");

    // 2) max_cells == 0 must return an empty strip (not clamped to 1)
    let scores = compute_sbfl_scores(
        &[
            NodeSpectrum {
                node_id: "mod_a".to_string(),
                ef: 5,
                ep: 1,
                nf: 0,
                np: 4,
            },
            NodeSpectrum {
                node_id: "mod_b".to_string(),
                ef: 2,
                ep: 2,
                nf: 3,
                np: 3,
            },
        ],
        SbflMetric::Ochiai,
    );
    let mut latencies = HashMap::new();
    latencies.insert("mod_a".to_string(), f64::NAN);
    latencies.insert("mod_b".to_string(), f64::INFINITY);

    let empty_strip = build_horizon_telemetry_strip(&scores, &latencies, 0);
    assert!(empty_strip.cells.is_empty(), "max_cells=0 must yield 0 cells");
    assert!(
        (empty_strip.max_suspiciousness - scores[0].suspiciousness).abs() < 1e-12,
        "max_cells=0 must still preserve max_suspiciousness across all input scores"
    );

    // 3) NaN / +Inf / -Inf / negative / huge latencies & scores must never serialize as JSON null
    let bad_scores = vec![
        SbflScore {
            node_id: "nan_node".to_string(),
            ochiai: f64::NAN,
            tarantula: f64::INFINITY,
            suspiciousness: f64::NAN,
            rank: 1,
        },
        SbflScore {
            node_id: "inf_node".to_string(),
            ochiai: f64::INFINITY,
            tarantula: f64::NEG_INFINITY,
            suspiciousness: f64::INFINITY,
            rank: 2,
        },
        SbflScore {
            node_id: "neg_node".to_string(),
            ochiai: -1.0,
            tarantula: -1.0,
            suspiciousness: -0.5,
            rank: 3,
        },
        SbflScore {
            node_id: "huge_node".to_string(),
            ochiai: 0.8,
            tarantula: 0.8,
            suspiciousness: 0.8,
            rank: 4,
        },
    ];
    let mut bad_lat = HashMap::new();
    bad_lat.insert("nan_node".to_string(), f64::NAN);
    bad_lat.insert("inf_node".to_string(), f64::INFINITY);
    bad_lat.insert("neg_node".to_string(), f64::NEG_INFINITY);
    bad_lat.insert("huge_node".to_string(), f64::MAX);

    let strip = build_horizon_telemetry_strip(&bad_scores, &bad_lat, 16);
    let j = strip.to_json();
    assert!(j["height_px"].is_number(), "height_px must not be null");
    assert!(
        j["max_suspiciousness"].is_number(),
        "max_suspiciousness must not be null"
    );
    for cell in j["cells"].as_array().unwrap() {
        assert!(
            cell["suspiciousness"].is_number(),
            "cell suspiciousness must not be null: {cell}"
        );
        assert!(
            cell["latency_ms"].is_number(),
            "cell latency_ms must not be null: {cell}"
        );
        assert!(
            cell["height_px"].is_number(),
            "cell height_px must not be null: {cell}"
        );
    }

    // Also verify directly constructed poisoned HorizonTelemetryStrip::to_json()
    let poisoned = HorizonTelemetryStrip {
        height_px: f32::NAN,
        max_suspiciousness: f64::NAN,
        cells: vec![HorizonRailCell {
            slot: 0,
            node_id: "poison".to_string(),
            suspiciousness: f64::INFINITY,
            latency_ms: f64::NAN,
            height_px: f32::INFINITY,
            ink: Ink::Dim,
        }],
    };
    let pj = poisoned.to_json();
    assert!(pj["height_px"].is_number());
    assert!(pj["max_suspiciousness"].is_number());
    assert!(pj["cells"][0]["suspiciousness"].is_number());
    assert!(pj["cells"][0]["latency_ms"].is_number());
    assert!(pj["cells"][0]["height_px"].is_number());
}

// ============================================================================
// 3. scry-wave3-bb-r9-0003: flight_recorder sorting, bounded accs, diff_proofs
// ============================================================================

fn make_node(id: usize, title: &str, detail: &str, open_hole: bool) -> Node {
    Node {
        id,
        step_num: id as u64,
        kind: NodeKind::Subgoal,
        title: title.to_string(),
        tactic: "simp".to_string(),
        goal_state: "g".to_string(),
        detail: detail.to_string(),
        weight: 1,
        dead_end: false,
        open_hole,
        bundle_count: None,
        side_of: None,
    }
}

fn make_strand(nodes: Vec<Node>) -> ProofStrand {
    ProofStrand {
        theorem: "thm".to_string(),
        statement: "True".to_string(),
        source_label: "test".to_string(),
        status: "proved".to_string(),
        nodes,
        links: Vec::new(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        notice: None,
        demo: false,
    }
}

#[test]
fn bb_r9_0003_unsorted_steps_bounded_accs_and_rcore_open_hole_title_detail() {
    // 1) Unsorted step events: [step=1 sym=A, step=3 sym=B, step=2 sym=A]
    let events = vec![
        QueryFrontierEvent {
            step: 1,
            symbol_id: "sym_a".to_string(),
            action: "deps".to_string(),
            status: "ok".to_string(),
        },
        QueryFrontierEvent {
            step: 3,
            symbol_id: "sym_b".to_string(),
            action: "deps".to_string(),
            status: "ok".to_string(),
        },
        QueryFrontierEvent {
            step: 2,
            symbol_id: "sym_a".to_string(),
            action: "deps".to_string(),
            status: "ok".to_string(),
        },
    ];
    let rep = compute_revisit_orbital_rings(&events, 32);
    assert_eq!(rep.rings.len(), 1);
    assert_eq!(rep.rings[0].symbol_id, "sym_a");
    assert_eq!(rep.rings[0].revisit_count, 2);
    assert_eq!(rep.rings[0].max_streak, 2);
    assert!(rep.rings[0].loop_alert);

    // 2) Bounded accumulators: lossless cold 1-visit eviction does not falsely set capped=true
    //    (bb-r22-0011), whereas exceeding MAX_TRACKED_SYMBOLS with 2-visit symbols sets capped=true.
    let many_events: Vec<QueryFrontierEvent> = (0..(MAX_TRACKED_SYMBOLS + 200))
        .map(|i| QueryFrontierEvent {
            step: i,
            symbol_id: format!("sym_{i}"),
            action: "find".to_string(),
            status: "ok".to_string(),
        })
        .collect();
    let bounded = compute_revisit_orbital_rings(&many_events, 999);
    assert!(
        !bounded.capped,
        "lossless cold 1-visit eviction must not falsely mark capped=true (bb-r22-0011)"
    );
    assert!(bounded.rings.len() <= MAX_ORBITAL_RINGS);

    let mut overflow_events = Vec::with_capacity((MAX_TRACKED_SYMBOLS + 1) * 2);
    for i in 0..=MAX_TRACKED_SYMBOLS {
        let sym = format!("warm_{i}");
        overflow_events.push(QueryFrontierEvent {
            step: i * 2,
            symbol_id: sym.clone(),
            action: "find".to_string(),
            status: "ok".to_string(),
        });
        overflow_events.push(QueryFrontierEvent {
            step: i * 2 + 1,
            symbol_id: sym,
            action: "find".to_string(),
            status: "ok".to_string(),
        });
    }
    let overflowed = compute_revisit_orbital_rings(&overflow_events, 999);
    assert!(
        overflowed.capped,
        "true overflow without lossless cold eviction must mark capped=true"
    );
    assert!(overflowed.rings.len() <= MAX_ORBITAL_RINGS);

    // 3) compare_rcore_traces / diff_proofs detects open_hole, title, and detail divergences
    let base = make_strand(vec![
        make_node(0, "step0", "d0", false),
        make_node(1, "step1", "d1", false),
    ]);
    let diff_hole = make_strand(vec![
        make_node(0, "step0", "d0", false),
        make_node(1, "step1", "d1", true),
    ]);
    let cmp_hole = compare_rcore_traces(&base, &diff_hole);
    assert_eq!(cmp_hole.first_divergence, Some(1));
    assert_eq!(cmp_hole.shared_prefix_len, 1);
    assert_eq!(cmp_hole.open_holds_delta, 1);

    let diff_title = make_strand(vec![
        make_node(0, "step0", "d0", false),
        make_node(1, "step1_changed", "d1", false),
    ]);
    let cmp_title = compare_rcore_traces(&base, &diff_title);
    assert_eq!(cmp_title.first_divergence, Some(1));
    assert_eq!(cmp_title.shared_prefix_len, 1);

    let diff_detail = make_strand(vec![
        make_node(0, "step0", "d0", false),
        make_node(1, "step1", "d1_changed", false),
    ]);
    let cmp_detail = compare_rcore_traces(&base, &diff_detail);
    assert_eq!(cmp_detail.first_divergence, Some(1));
    assert_eq!(cmp_detail.shared_prefix_len, 1);

    // Identical traces still report no divergence
    let d_same = diff_proofs(&base, &base);
    assert_eq!(d_same.first_divergence, None);
}

// ============================================================================
// 4. scry-wave3-diogenes-0026: dom check-diff --base git option injection
// ============================================================================

#[test]
fn diogenes_0026_check_diff_rejects_git_option_injection_and_empty_base() {
    let repo = make_temp_git_repo("diogenes-0026", "");
    let pwn_base = repo.0.join("pwn_target");
    let pwn_with_head = repo.0.join("pwn_target...HEAD");

    // 1) --base --output=<tmp> must fail with exit 2 and create NO file
    let out_inj = Command::new(scry_cli_bin())
        .args([
            "dom",
            "check-diff",
            repo.0.to_str().unwrap(),
            "--base",
            &format!("--output={}", pwn_base.display()),
        ])
        .output()
        .expect("run scry-cli dom check-diff with --output injection");
    assert_eq!(
        out_inj.status.code(),
        Some(2),
        "leading-dash --base must exit 2, stdout={}, stderr={}",
        String::from_utf8_lossy(&out_inj.stdout),
        String::from_utf8_lossy(&out_inj.stderr)
    );
    assert!(
        !pwn_base.exists() && !pwn_with_head.exists(),
        "git option injection must not create any output file"
    );

    // 2) --base "" must fail with exit 2 (no false-green rc=0)
    let out_empty = Command::new(scry_cli_bin())
        .args([
            "dom",
            "check-diff",
            repo.0.to_str().unwrap(),
            "--base",
            "",
        ])
        .output()
        .expect("run scry-cli dom check-diff with empty --base");
    assert_eq!(
        out_empty.status.code(),
        Some(2),
        "empty --base must exit 2, stdout={}, stderr={}",
        String::from_utf8_lossy(&out_empty.stdout),
        String::from_utf8_lossy(&out_empty.stderr)
    );

    // 3) Unit check for validate_git_base_ref edge cases
    for bad in ["", "   ", "--output=/tmp/pwn", "-n", "HEAD..HEAD", "HEAD\0", "HEAD foo"] {
        assert!(
            validate_git_base_ref(bad).is_err(),
            "validate_git_base_ref must reject `{bad:?}`"
        );
    }
    assert!(validate_git_base_ref("HEAD~1").is_ok());

    // 4) Valid --base HEAD~1 still succeeds
    let out_ok = Command::new(scry_cli_bin())
        .args([
            "dom",
            "check-diff",
            repo.0.to_str().unwrap(),
            "--base",
            "HEAD~1",
        ])
        .output()
        .expect("run scry-cli dom check-diff with valid HEAD~1");
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "valid --base HEAD~1 must succeed, stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
}

// ============================================================================
// 5. scry-wave3-diogenes-0027: watch --threshold rejects all 5 invalid values
// ============================================================================

#[test]
fn diogenes_0027_watch_threshold_rejects_all_five_invalid_values() {
    for bad in ["-1.0", "2.0", "inf", "-inf", "NaN"] {
        let mut child = Command::new(scry_cli_bin())
            .args(["watch", "--threshold", bad])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn scry-cli watch");
        drop(child.stdin.take());
        let out = child.wait_with_output().expect("wait scry-cli watch");
        assert_eq!(
            out.status.code(),
            Some(2),
            "watch --threshold {bad} must exit 2, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
