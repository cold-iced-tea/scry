//! Bandit Bob Round 19 P0 regression suite (Overnight Campaign Round 28):
//! - `scry-wave3-bb-r19-0010`: `repo.rs` COMMIT| frame injection, NUL token desync,
//!   3-way swap collapse in rename resolution, ` => ` filename corruption, and
//!   negative/overflowing numstat deltas.
//! - `scry-wave3-bb-r19-0011`: `poison_pill.rs` `git rev-parse` repo escape, duplicate
//!   module names, TOML comment/colliding alias DoS, and self-loop `BodyOnlyMutation`.
//! - `scry-wave3-bb-r19-0012`: `petition.rs` `signed_epitaph` missing/whitespace `run_id`,
//!   omitted `budget_calls_max`, `budget_calls_used < receipts.len()`, omitted `mana_cost`,
//!   duplicate `receipt_id`s, and raw ANSI ESC bytes in `receipt.tool`.

use scry_core::petition::{parse_petition_brief_json, validate_tally_value, EpistemicStatus};
use scry_core::poison_pill::{IndexedDependencyGraph, MutationKind};
use scry_core::repo::{
    index_git_repo, index_git_repo_headless, parse_git_name_status_headless, parse_git_numstat,
    CommitFrame, Coupling, HeadlessIndexMode, ModuleKind, ModuleSnapshot, RepoAtlas,
};
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "scry-bb-r19-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn bb_r19_0010_repo_frame_injection_desync_swap_and_overflow() {
    // 1. Real git repo with a filename starting with `COMMIT|` and filenames containing ` => ` / `{x => y}`.
    let tmp = TempDirGuard::new("0010-git");
    run_git(tmp.path(), &["init", "-q"]);
    run_git(tmp.path(), &["config", "user.email", "scry-test-local"]);
    run_git(tmp.path(), &["config", "user.name", "Test"]);

    let docs_dir = tmp.path().join("docs");
    std::fs::create_dir_all(&docs_dir).unwrap();
    let brace_dir = docs_dir.join("{x => y}");
    std::fs::create_dir_all(&brace_dir).unwrap();

    std::fs::write(tmp.path().join("COMMIT|deadbeef|123|fake"), "line1\nline2\n").unwrap();
    std::fs::write(docs_dir.join("a => b.md"), "hello\n").unwrap();
    std::fs::write(brace_dir.join("note.md"), "world\n").unwrap();
    run_git(tmp.path(), &["add", "."]);
    run_git(tmp.path(), &["commit", "-q", "-m", "initial commit"]);

    let atlas = index_git_repo(tmp.path(), 50).expect("index_git_repo");
    assert_eq!(
        atlas.frames.len(),
        1,
        "COMMIT| filename must not inject a fake commit frame in numstat"
    );
    let head_files: Vec<&str> = atlas.frames[0]
        .modules
        .iter()
        .flat_map(|m| m.top_files.iter().map(|(f, _)| f.as_str()))
        .collect();
    assert!(
        head_files.contains(&"docs/a => b.md"),
        "filename with ' => ' must be preserved intact in -z mode: {head_files:?}"
    );
    assert!(
        head_files.contains(&"docs/{x => y}/note.md"),
        "filename with '{{x => y}}' must be preserved intact in -z mode: {head_files:?}"
    );

    let headless = index_git_repo_headless(tmp.path(), 50, HeadlessIndexMode::HistoryAndHeadLoc)
        .expect("index_git_repo_headless");
    assert_eq!(
        headless.frames.len(),
        1,
        "COMMIT| filename must not inject a fake commit frame in headless name-status"
    );

    // 2. NUL token stream with unexpected token and COMMIT| filename must not desync or forge commits.
    let nul_stream = "\x1eSCRY_COMMIT\x1fabc1234\x1f1700000000\x1finit\0\nUNEXPECTED_TOKEN\0A\0COMMIT|deadbeef|123|fake\0A\0crates/real/src/lib.rs\0";
    let parsed_ns = parse_git_name_status_headless("desync", ".", nul_stream, false);
    assert_eq!(
        parsed_ns.frames.len(),
        1,
        "COMMIT| filename in NUL stream must not forge a second commit"
    );
    assert!(
        parsed_ns.frames[0]
            .modules
            .iter()
            .any(|m| m.name == "crates/real"),
        "unexpected NUL token must not desync and swallow subsequent valid status/path tokens"
    );

    // 3a. Single-commit 3-way swap (a->b, b->c, c->a) must not collapse.
    let swap3_numstat = concat!(
        "\x1eSCRY_COMMIT\x1fc1\x1f100\x1fadd\0\n",
        "10\t0\tcrates/a/src/lib.rs\0",
        "20\t0\tcrates/b/src/lib.rs\0",
        "30\t0\tcrates/c/src/lib.rs\0",
        "\x1eSCRY_COMMIT\x1fc2\x1f200\x1f3way-swap\0\n",
        "0\t0\t\0crates/a/src/lib.rs\0crates/b/src/lib.rs\0",
        "0\t0\t\0crates/b/src/lib.rs\0crates/c/src/lib.rs\0",
        "0\t0\t\0crates/c/src/lib.rs\0crates/a/src/lib.rs\0",
    );
    let swap3 = parse_git_numstat("swap3", ".", swap3_numstat);
    let last = swap3.frames.last().unwrap();
    let loc_of = |name: &str| {
        last.modules
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.loc)
            .unwrap_or(-1)
    };
    assert_eq!(loc_of("crates/b"), 10, "a(10) -> b must preserve 10 LOC");
    assert_eq!(loc_of("crates/c"), 20, "b(20) -> c must preserve 20 LOC");
    assert_eq!(loc_of("crates/a"), 30, "c(30) -> a must preserve 30 LOC");

    // 3b. Two-commit swap via tmp (b->a, a->tmp, then tmp->b) must not collapse.
    let swap_tmp_numstat = concat!(
        "\x1eSCRY_COMMIT\x1fc1\x1f100\x1fadd\0\n",
        "10\t0\tcrates/a/src/lib.rs\0",
        "25\t0\tcrates/b/src/lib.rs\0",
        "\x1eSCRY_COMMIT\x1fc2\x1f200\x1fstep1\0\n",
        "0\t0\t\0crates/b/src/lib.rs\0crates/a/src/lib.rs\0",
        "0\t0\t\0crates/a/src/lib.rs\0crates/tmp/src/lib.rs\0",
        "\x1eSCRY_COMMIT\x1fc3\x1f300\x1fstep2\0\n",
        "0\t0\t\0crates/tmp/src/lib.rs\0crates/b/src/lib.rs\0",
    );
    let swap_tmp = parse_git_numstat("swap-tmp", ".", swap_tmp_numstat);
    let last_tmp = swap_tmp.frames.last().unwrap();
    let loc_tmp = |name: &str| {
        last_tmp
            .modules
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.loc)
            .unwrap_or(-1)
    };
    assert_eq!(loc_tmp("crates/a"), 25, "b(25) -> a must preserve 25 LOC");
    assert_eq!(
        loc_tmp("crates/b"),
        10,
        "a(10) -> tmp -> b must preserve 10 LOC"
    );

    // 3c. Headless name-status 3-way swap must keep all 3 modules distinct.
    let swap3_ns = concat!(
        "\x1eSCRY_COMMIT\x1fc1\x1f100\x1fadd\0\n",
        "A\0crates/a/src/lib.rs\0",
        "A\0crates/b/src/lib.rs\0",
        "A\0crates/c/src/lib.rs\0",
        "\x1eSCRY_COMMIT\x1fc2\x1f200\x1f3way-swap\0\n",
        "R100\0crates/a/src/lib.rs\0crates/b/src/lib.rs\0",
        "R100\0crates/b/src/lib.rs\0crates/c/src/lib.rs\0",
        "R100\0crates/c/src/lib.rs\0crates/a/src/lib.rs\0",
    );
    let swap3_h = parse_git_name_status_headless("swap3-h", ".", swap3_ns, false);
    assert_eq!(
        swap3_h.frames.last().unwrap().modules.len(),
        3,
        "3-way swap in headless name-status must not collapse modules"
    );

    // 4. Negative and overflowing numstat deltas must be rejected/saturated without panic.
    let bad_deltas = format!(
        "COMMIT|c1|100|bad\n\
         -5\t10\tcrates/neg/src/lib.rs\n\
         10\t-3\tcrates/neg2/src/lib.rs\n\
         18446744073709551615\t0\tcrates/u64max/src/lib.rs\n\
         {}\t0\tcrates/sat1/src/lib.rs\n\
         {}\t0\tcrates/sat2/src/lib.rs\n",
        i64::MAX,
        i64::MAX
    );
    let sat_atlas = parse_git_numstat("sat", ".", &bad_deltas);
    let f = &sat_atlas.frames[0];
    assert!(
        !f.modules
            .iter()
            .any(|m| m.name == "crates/neg" || m.name == "crates/neg2" || m.name == "crates/u64max"),
        "negative and >i64::MAX deltas must be rejected"
    );
    assert_eq!(f.added, i64::MAX, "saturating_add must cap at i64::MAX");
    assert_eq!(f.total_loc, i64::MAX, "saturating_add must cap total_loc");
}

#[test]
fn bb_r19_0011_poison_pill_repo_escape_duplicates_aliases_and_self_loop() {
    // 1. Confine from_atlas to atlas.path (no git rev-parse escape into parent repo).
    let outer = TempDirGuard::new("0011-escape");
    run_git(outer.path(), &["init", "-q"]);
    let outer_alpha = outer.path().join("crates").join("alpha");
    std::fs::create_dir_all(&outer_alpha).unwrap();
    std::fs::write(
        outer_alpha.join("Cargo.toml"),
        "[package]\nname = \"outer-secret-crate\"\n",
    )
    .unwrap();
    let nested = outer.path().join("nested_no_cargo");
    std::fs::create_dir_all(&nested).unwrap();

    let make_mod = |id: usize, name: &str, loc: i64| ModuleSnapshot {
        id,
        name: name.to_string(),
        kind: ModuleKind::Core,
        loc,
        files: 1,
        churn: 1,
        delta_in_commit: 0,
        touched: false,
        top_files: Vec::new(),
    };

    let atlas_nested = RepoAtlas {
        name: "nested".into(),
        path: nested.to_string_lossy().into_owned(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "a1".into(),
            timestamp: 100,
            subject: "init".into(),
            total_loc: 50,
            added: 50,
            deleted: 0,
            modules: vec![make_mod(0, "crates/alpha", 50)],
            couplings: Vec::new(),
        }],
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };
    let g_nested = IndexedDependencyGraph::from_atlas(&atlas_nested, 0);
    assert!(
        g_nested.resolve_node_id("outer-secret-crate").is_err(),
        "from_atlas must never escape via git rev-parse to read parent Cargo.toml"
    );

    let mut atlas_empty_path = atlas_nested.clone();
    atlas_empty_path.path = String::new();
    let g_empty = IndexedDependencyGraph::from_atlas(&atlas_empty_path, 0);
    assert!(
        g_empty.package_aliases.is_empty(),
        "empty atlas.path must not read CWD manifests"
    );

    // 2. Duplicate module names in commit.modules must be merged cleanly without orphaning.
    let atlas_dup = RepoAtlas {
        name: "dup".into(),
        path: String::new(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "a1".into(),
            timestamp: 100,
            subject: "init".into(),
            total_loc: 150,
            added: 150,
            deleted: 0,
            modules: vec![
                make_mod(0, "crates/dup", 40),
                make_mod(1, "crates/dup", 60),
                make_mod(2, "crates/dep", 50),
            ],
            couplings: vec![Coupling {
                a: 0,
                b: 2,
                weight: 3,
            }],
        }],
        static_deps: vec![("crates/dep".into(), "crates/dup".into())],
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };
    let g_dup = IndexedDependencyGraph::from_atlas(&atlas_dup, 0);
    assert_eq!(
        g_dup.node_names.len(),
        2,
        "duplicate module names in commit.modules must deduplicate"
    );
    let dup_id = g_dup
        .resolve_node_id("crates/dup")
        .expect("crates/dup resolves");
    let dep_id = g_dup
        .resolve_node_id("crates/dep")
        .expect("crates/dep resolves");
    let rep_dup = g_dup.simulate_poison_pill(dup_id, MutationKind::InterfaceMutation);
    assert_eq!(rep_dup.direct_static, vec![dep_id]);

    // Direct from_edges with duplicate names must fail closed as ambiguous in resolve_node_id.
    let g_raw_dup = IndexedDependencyGraph::from_edges(
        vec!["crates/a".into(), "crates/a".into()],
        &[],
        &[],
    );
    assert!(g_raw_dup.resolve_node_id("crates/a").is_err());

    // 3. TOML inline comment parsing + rejecting slash/colliding crate aliases.
    let ws = TempDirGuard::new("0011-toml");
    let legit_dir = ws.path().join("crates/legit");
    let target_dir = ws.path().join("crates/target");
    let evil_dir = ws.path().join("crates/evil");
    let slash_dir = ws.path().join("crates/slash");
    for d in [&legit_dir, &target_dir, &evil_dir, &slash_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(
        legit_dir.join("Cargo.toml"),
        "[package] # inline comment\nname = \"legit-alias\" # comment\n",
    )
    .unwrap();
    std::fs::write(
        target_dir.join("Cargo.toml"),
        "[package]\nname = \"target\"\n",
    )
    .unwrap();
    std::fs::write(
        evil_dir.join("Cargo.toml"),
        "[package]\nname = \"target\"\n",
    )
    .unwrap();
    std::fs::write(
        slash_dir.join("Cargo.toml"),
        "[package]\nname = \"bad/slash\"\n",
    )
    .unwrap();

    let atlas_ws = RepoAtlas {
        name: "ws".into(),
        path: ws.path().to_string_lossy().into_owned(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "a1".into(),
            timestamp: 100,
            subject: "init".into(),
            total_loc: 40,
            added: 40,
            deleted: 0,
            modules: vec![
                make_mod(0, "crates/legit", 10),
                make_mod(1, "crates/target", 10),
                make_mod(2, "crates/evil", 10),
                make_mod(3, "crates/slash", 10),
            ],
            couplings: Vec::new(),
        }],
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    };
    let g_ws = IndexedDependencyGraph::from_atlas(&atlas_ws, 0);
    assert_eq!(
        g_ws.resolve_node_id("legit-alias").expect("commented [package] alias"),
        0
    );
    assert_eq!(
        g_ws.resolve_node_id("target")
            .expect("colliding foreign alias must not DoS crates/target"),
        1
    );
    assert!(
        !g_ws.package_aliases.contains_key("bad/slash"),
        "slash-containing package alias must be rejected"
    );

    // 4. Self-loop cycle detection on BodyOnlyMutation.
    let g_loop = IndexedDependencyGraph::from_edges(vec!["crates/self".into()], &[(0, 0)], &[]);
    let body_rep = g_loop.simulate_poison_pill(0, MutationKind::BodyOnlyMutation);
    assert!(body_rep.early_cutoff);
    assert!(
        body_rep.cycle_detected,
        "BodyOnlyMutation must detect self-loop cycles"
    );
}

fn valid_petition_base() -> serde_json::Value {
    json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "ok",
        "layer0": {
            "petition_id": "pet-r19-0012",
            "ritual": "demo",
            "reagent": "file.write",
            "action": "write",
            "target_binding": "crates/a/src/lib.rs",
            "leyline_claims": [],
            "blast_radius": {
                "direct_static": [],
                "cochange_ghosts": []
            },
            "taint_paths": [],
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "inquest": {
            "budget_calls_used": 1,
            "budget_calls_max": 4,
            "elapsed_ms": 10,
            "hearsay_excluded_count": 0,
            "receipts": [
                {
                    "receipt_id": "rcpt-1",
                    "tool": "scry pierce",
                    "verdict": "clear",
                    "digest": "sha256:0123456789abcdef",
                    "read_only": true,
                    "mana_cost": 0
                }
            ]
        },
        "layer1": {
            "plain_primer": "Short primer",
            "pros": [
                {
                    "text": "Verified by signed epitaph",
                    "grounded": true,
                    "epistemic": "tally",
                    "tallies": [
                        {
                            "tally_id": "t-1",
                            "kind": "signed_epitaph",
                            "subject": "run-ok",
                            "digest": "sha256:0123456789abcdef",
                            "run_id": "run-42"
                        }
                    ]
                }
            ],
            "cons": [],
            "advocate_family": "a",
            "skeptic_family": "b"
        }
    })
}

#[test]
fn bb_r19_0012_petition_signed_epitaph_budget_mana_dup_and_ansi() {
    // Baseline valid brief passes with verified signed_epitaph tally and verified inquest receipt.
    let base = valid_petition_base();
    let ok = parse_petition_brief_json(&base.to_string()).expect("valid baseline");
    assert_eq!(
        ok.layer1.as_ref().unwrap().pros[0].epistemic,
        EpistemicStatus::TallyVerified
    );
    assert!(ok.inquest.as_ref().unwrap().receipts[0].verified_tally);

    // 1. signed_epitaph missing / null / whitespace run_id must fail validation and downgrade to Hearsay.
    for bad_run_id in [None, Some(json!(null)), Some(json!("   "))] {
        let mut tally = json!({
            "tally_id": "t-bad",
            "kind": "signed_epitaph",
            "subject": "run-bad",
            "digest": "sha256:0123456789abcdef"
        });
        if let Some(v) = bad_run_id {
            tally["run_id"] = v;
        }
        assert!(
            validate_tally_value(&tally).is_err(),
            "signed_epitaph without non-empty run_id must be rejected"
        );
        let mut brief = valid_petition_base();
        brief["layer1"]["pros"][0]["tallies"] = json!([tally]);
        let parsed = parse_petition_brief_json(&brief.to_string()).expect("downgrades to hearsay");
        let bullet = &parsed.layer1.as_ref().unwrap().pros[0];
        assert_eq!(bullet.epistemic, EpistemicStatus::Hearsay);
        assert!(bullet.hearsay_downgraded);
    }

    // 2a. Omitted or null budget_calls_max must fail closed.
    let mut omitted_max = valid_petition_base();
    omitted_max["inquest"]
        .as_object_mut()
        .unwrap()
        .remove("budget_calls_max");
    assert!(
        parse_petition_brief_json(&omitted_max.to_string()).is_err(),
        "omitted budget_calls_max must fail closed"
    );

    let mut null_max = valid_petition_base();
    null_max["inquest"]["budget_calls_max"] = json!(null);
    assert!(
        parse_petition_brief_json(&null_max.to_string()).is_err(),
        "null budget_calls_max must fail closed"
    );

    // 2b. budget_calls_used < receipts.len() must fail closed.
    let mut underreported_used = valid_petition_base();
    underreported_used["inquest"]["budget_calls_used"] = json!(0);
    assert!(
        parse_petition_brief_json(&underreported_used.to_string()).is_err(),
        "budget_calls_used < receipts.len() must fail closed"
    );

    // 3. Omitted or null mana_cost must fail closed (downgraded, not defaulted to 0).
    for omit_mode in [true, false] {
        let mut missing_mana = valid_petition_base();
        let rcpt = missing_mana["inquest"]["receipts"][0]
            .as_object_mut()
            .unwrap();
        if omit_mode {
            rcpt.remove("mana_cost");
        } else {
            rcpt.insert("mana_cost".into(), json!(null));
        }
        let parsed = parse_petition_brief_json(&missing_mana.to_string()).expect("parse brief");
        let inq = parsed.inquest.as_ref().unwrap();
        assert!(
            !inq.receipts[0].verified_tally,
            "omitted/null mana_cost must fail closed"
        );
        assert!(inq.receipts[0]
            .downgrade_reason
            .as_deref()
            .unwrap_or("")
            .contains("missing_mana_cost"));
        assert_eq!(inq.hearsay_excluded_count, 1);
    }

    // 4. Duplicate receipt_ids must fail closed.
    let mut dup_rcpts = valid_petition_base();
    dup_rcpts["inquest"]["budget_calls_used"] = json!(2);
    dup_rcpts["inquest"]["receipts"] = json!([
        {
            "receipt_id": "rcpt-dup",
            "tool": "scry pierce",
            "verdict": "clear",
            "digest": "sha256:0123456789abcdef",
            "read_only": true,
            "mana_cost": 0
        },
        {
            "receipt_id": "rcpt-dup",
            "tool": "scry pierce",
            "verdict": "clear",
            "digest": "sha256:0123456789abcdef",
            "read_only": true,
            "mana_cost": 0
        }
    ]);
    assert!(
        parse_petition_brief_json(&dup_rcpts.to_string()).is_err(),
        "duplicate receipt_id must fail closed"
    );

    // 5. Raw ANSI ESC bytes in receipt.tool must be rejected before storing or echoing.
    let mut ansi_tool = valid_petition_base();
    ansi_tool["inquest"]["receipts"][0]["tool"] = json!("scry pierce \x1b[31mRED\x1b[0m");
    assert!(
        parse_petition_brief_json(&ansi_tool.to_string()).is_err(),
        "raw ANSI ESC bytes in receipt.tool must be rejected"
    );
}
