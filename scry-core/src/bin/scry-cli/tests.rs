use super::*;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|x| (*x).to_string()).collect()
}

fn make_mini_workspace() -> TempDirGuard {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("scry-whet-cli-{}-{}", std::process::id(), seq));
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
    std::fs::write(
        dir.join(".scry-wards.toml"),
        r#"
[[cloister]]
name = "a_tier"
paths = ["crate_a/**"]
tier = "outer"

[[cloister]]
name = "b_tier"
paths = ["crate_b/**"]
tier = "millenarian"

[[vow]]
id = "vow-ab"
source = "crate_a"
target = "crate_b"
kind = "crate"

[[vow]]
id = "vow-ba"
source = "crate_b"
target = "crate_a"
kind = "crate"
"#,
    )
    .unwrap();

    let git = |args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@localhost")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@localhost")
            .status()
            .expect("git command");
        assert!(status.success(), "git {:?} failed", args);
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    TempDirGuard(dir)
}

#[test]
fn whet_cli_parse_poison_pill_args_and_run() {
    // Kills foil-scry-fda15b12, foil-scry-1b1043b5, foil-scry-983a62db,
    // foil-scry-97548fa0, foil-scry-33cf5c3a, foil-scry-32c998fd
    let (path, source, kind, commits) = parse_poison_pill_args(&s(&[
        "repo_dir",
        "--source",
        "crate_b",
        "--kind",
        "body_only",
        "--commits",
        "7",
    ]))
    .expect("valid poison-pill args must parse");
    assert_eq!(path, "repo_dir");
    assert_eq!(source, "crate_b");
    assert_eq!(kind, MutationKind::BodyOnlyMutation);
    assert_eq!(commits, 7);
    assert!(parse_poison_pill_args(&s(&["repo_dir"])).is_err());

    // Kills foil-scry-f2686b2d (last_idx saturating_sub(1) -> saturating_add(1))
    let ws = make_mini_workspace();
    let ws_str = ws.0.to_str().unwrap();
    let (out, code) = dispatch(&s(&[
        "query",
        "blast-radius",
        ws_str,
        "--source",
        "crate_b",
        "--commits",
        "2",
    ]))
    .expect("query blast-radius must succeed");
    assert_eq!(code, 0);
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["source_name"].as_str(), Some("crate_b"));
}

#[test]
fn whet_cli_help_version_and_builtins() {
    // Kills foil-scry-e4466029, foil-scry-f1662ef6
    let (help, code) = dispatch(&s(&["--help"])).unwrap();
    assert_eq!(code, 0);
    assert!(help.contains("USAGE:"));
    let (ver, code) = dispatch(&s(&["--version"])).unwrap();
    assert_eq!(code, 0);
    assert!(ver.starts_with("scry-cli "));

    // Kills foil-scry-980a7e1f (raft), foil-scry-f443ae6d (siege)
    // Also verifies bb-r23-0012: dom raft reports exact 80-run ensemble without double-counting active trace.
    let (raft, code) = dispatch(&s(&["dom", "raft"])).unwrap();
    assert_eq!(code, 0);
    let raft_json: serde_json::Value = serde_json::from_str(&raft).unwrap();
    assert_eq!(raft_json["ashby_phase"]["runs"], 80);
    assert_eq!(raft_json["ashby_phase"]["qed"], 48);
    assert_eq!(raft_json["ashby_phase"]["hold"], 22);
    assert_eq!(raft_json["ashby_phase"]["quarantine"], 10);
    let (siege, code) = dispatch(&s(&["dom", "siege"])).unwrap();
    assert_eq!(code, 0);
    assert!(siege.contains('{'));

    // Kills foil-scry-47fbf1dd (lean --demo), foil-scry-62076080 (lean --erdos)
    let (demo, code) = dispatch(&s(&["dom", "lean", "--demo"])).unwrap();
    assert_eq!(code, 0);
    let (erdos, code) = dispatch(&s(&["dom", "lean", "--erdos"])).unwrap();
    assert_eq!(code, 0);
    assert_ne!(demo, erdos, "--erdos must not alias --demo");
}

#[test]
fn whet_cli_pierce_flags_vows_and_traces() {
    let ws = make_mini_workspace();
    let ws_str = ws.0.to_str().unwrap();

    // Kills foil-scry-9cf3e831 (--source), foil-scry-735ae293 (--target),
    // foil-scry-1b350515 (--kind), foil-scry-848ada74 (--max-depth),
    // foil-scry-6952cfc3 (--max-nodes), foil-scry-892945d0 (--commits),
    // foil-scry-072ce69d (--opaque), foil-scry-94025d75 (--format),
    // foil-scry-3f68a197 (fmt != "json"),
    // foil-scry-21afe644 (kind == Ward), foil-scry-8de350fd (v.source == threshold.source),
    // foil-scry-cacb2fec (!invs.is_empty())
    let (out, code) = dispatch(&s(&[
        "pierce",
        ws_str,
        "--source",
        "crate_b",
        "--target",
        "crate_a",
        "--kind",
        "ward",
        "--max-depth",
        "4",
        "--max-nodes",
        "32",
        "--commits",
        "2",
        "--opaque",
        "crate_b",
        "--format",
        "json",
    ]))
    .expect("pierce with all flags must succeed");
    assert_eq!(
            code, 3,
            "marking source crate_b opaque on non-reachable target must yield unfathomed (exit 3), not clear"
        );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let invs = v["threshold"]["invariants"]
        .as_array()
        .expect("ward threshold must attach matching vow invariants");
    assert_eq!(
        invs,
        &vec![serde_json::json!("vow-ba")],
        "ward pierce must attach only matching vow-ba invariant"
    );

    // Kills foil-scry-fb573b26 (--vows), foil-scry-177c7402 (vow_ids.is_empty())
    let (vows_all, _code) = dispatch(&s(&[
        "pierce",
        ws_str,
        "--vows",
        ".scry-wards.toml",
        "--commits",
        "2",
        "--format",
        "json",
    ]))
    .expect("pierce --vows must succeed");
    let va: serde_json::Value = serde_json::from_str(&vows_all).unwrap();
    assert_eq!(
        va["vow_results"].as_array().map(|a| a.len()),
        Some(2),
        "unfiltered --vows must evaluate all 2 vows"
    );

    // Kills foil-scry-b637170c (--vow)
    let (vows_one, _code) = dispatch(&s(&[
        "pierce",
        ws_str,
        "--vows",
        ".scry-wards.toml",
        "--vow",
        "vow-ba",
        "--commits",
        "2",
    ]))
    .expect("pierce --vows --vow must succeed");
    let vo: serde_json::Value = serde_json::from_str(&vows_one).unwrap();
    let vo_arr = vo["vow_results"].as_array().unwrap();
    assert_eq!(vo_arr.len(), 1);
    assert_eq!(vo_arr[0]["id"].as_str(), Some("vow-ba"));

    // Kills foil-scry-78b40685 (--before), foil-scry-17ecadbc (--after),
    // foil-scry-af22adc6 (before_file.is_some() != after_file.is_some())
    let trace_path = ws.0.join("trace.json");
    std::fs::write(
            &trace_path,
            r#"{"format":"scry-trace/1","theorem":"t","nodes":[{"id":0,"kind":"root","title":"r"}],"links":[]}"#,
        )
        .unwrap();
    let tp = trace_path.to_str().unwrap();
    let (_out, code) = dispatch(&s(&[
        "pierce",
        "--before",
        tp,
        "--after",
        tp,
        "--max-nodes",
        "16",
    ]))
    .expect("pierce --before/--after must succeed");
    assert_eq!(code, 0);
    let half_err = dispatch(&s(&["pierce", "--before", tp])).unwrap_err();
    assert!(half_err.contains("--before") && half_err.contains("--after"));
}

#[test]
fn whet_cli_fathom_flags() {
    let ws = make_mini_workspace();
    let ws_str = ws.0.to_str().unwrap();

    // Kills foil-scry-aee88bea (--source), foil-scry-d2010564 (--direction),
    // foil-scry-b3fff46a (--max-depth), foil-scry-118f5b5b (--max-nodes),
    // foil-scry-5c24b697 (--commits), foil-scry-b7c43dc2 (--opaque),
    // foil-scry-db139734 (--format), foil-scry-35ef0315 (fmt != "json")
    let (out, code) = dispatch(&s(&[
        "fathom",
        ws_str,
        "--source",
        "crate_b",
        "--direction",
        "reverse",
        "--max-depth",
        "4",
        "--max-nodes",
        "32",
        "--commits",
        "2",
        "--opaque",
        "crate_a",
        "--format",
        "json",
    ]))
    .expect("fathom with all flags must succeed");
    assert_eq!(
        code, 3,
        "reverse fathom from crate_b hitting opaque crate_a must return unfathomed (exit 3)"
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["verdict"].as_str(), Some("unfathomed"));
    assert_eq!(
        v["source"].as_str(),
        Some("crate_b"),
        "fathom must record parsed --source crate_b, not --source"
    );
}

#[test]
fn whet_cli_dom_repo_and_check_diff_flags() {
    let ws = make_mini_workspace();
    let ws_str = ws.0.to_str().unwrap();

    // Kills foil-scry-a6d15ed8 (--commits eq), foil-scry-53c72f4e (--commits i+1),
    // foil-scry-032c6cc9 (--focus eq), foil-scry-b5ca76f2 (--focus i+1)
    let (out, code) = dispatch(&s(&[
        "dom",
        "repo",
        ws_str,
        "--commits",
        "2",
        "--focus",
        "crate_a",
    ]))
    .expect("dom repo --commits --focus must succeed");
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v["focused"]["module"].as_str(),
        Some("crate_a"),
        "dom repo --focus must resolve crate_a, not --focus"
    );

    // Kills foil-scry-68110548 (--focus-file eq), foil-scry-2d3dfd66 (--focus-file i+1)
    let (out_f, code_f) = dispatch(&s(&[
        "dom",
        "repo",
        ws_str,
        "--commits",
        "2",
        "--focus-file",
        "crate_a/src/lib.rs",
    ]))
    .expect("dom repo --focus-file must succeed");
    assert_eq!(code_f, 0);
    assert!(out_f.contains("crate_a/src/lib.rs"));

    // Kills foil-scry-41a47423 (--base eq), foil-scry-ea59dc82 (--base i+1),
    // foil-scry-521b9f7d (--commits eq), foil-scry-9fd61db4 (--commits i+1),
    // foil-scry-0295b6d6 (--min-weight eq), foil-scry-0e9445fa (--min-weight i+1),
    // foil-scry-0a402962 (--wards eq), foil-scry-f1f2beca (--wards i+1)
    let (cd_out, _cd_code) = dispatch(&s(&[
        "dom",
        "check-diff",
        ws_str,
        "--base",
        "HEAD",
        "--commits",
        "2",
        "--min-weight",
        "4",
        "--wards",
        ".scry-wards.toml",
    ]))
    .expect("dom check-diff with all flags must succeed");
    let cd: serde_json::Value = serde_json::from_str(&cd_out).unwrap();
    assert_eq!(cd["base"].as_str(), Some("HEAD"));
}

#[test]
fn whet_cli_watch_flag_parsing() {
    // Kills foil-scry-0b3af966 (--threshold eq), foil-scry-c3ddaacb (--threshold i+1),
    // foil-scry-af34fb32 (--sock eq), foil-scry-cdbc57ac (--sock i+1)
    let bad_sock = "/nonexistent_scry_whet_dir_xyz/test.sock";
    let err = dispatch(&s(&["watch", "--threshold", "0.5", "--sock", bad_sock]))
        .expect_err("binding a nonexistent socket dir must fail");
    assert!(
        err.contains(bad_sock),
        "error must reference the parsed --sock path `{bad_sock}`, got: {err}"
    );
}

#[cfg(unix)]
#[test]
fn r19_0009_decode_cli_args_os_rejects_non_utf8_cleanly() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let bad = vec![
        OsString::from("pierce"),
        OsString::from_vec(vec![0xff, 0xfe]),
    ];
    let err = decode_cli_args_os(bad).expect_err("non-UTF-8 arg must return Err, not panic");
    assert!(err.contains("invalid UTF-8"), "got: {err}");
}

#[test]
fn r23_fuzz_0007_cli_rejects_conflicting_flags_empty_values_and_help_trailing_args() {
    // Conflicting pierce mode flags must fail with usage/error instead of silently ignoring flags.
    let err = dispatch(&s(&[
        "pierce",
        ".",
        "--vows",
        ".scry-wards.toml",
        "--source",
        "a",
        "--target",
        "b",
    ]))
    .expect_err("pierce --vows + --source/--target must be rejected");
    assert!(err.contains("--vows"), "got: {err}");

    let err = dispatch(&s(&[
        "pierce", "--before", "a.json", "--after", "b.json", "--source", "a",
    ]))
    .expect_err("pierce --before/--after + --source must be rejected");
    assert!(err.contains("--before/--after"), "got: {err}");

    // Conflicting dom repo --focus + --focus-file must be rejected.
    let err = dispatch(&s(&[
        "dom",
        "repo",
        ".",
        "--focus",
        "scry-core",
        "--focus-file",
        "scry-core/src/lib.rs",
    ]))
    .expect_err("dom repo --focus + --focus-file must be rejected");
    assert!(err.contains("--focus"), "got: {err}");

    // Trailing garbage after `help <cmd>` must be rejected.
    assert!(dispatch(&s(&["help", "pierce", "extra-garbage"])).is_err());
    assert!(dispatch(&s(&["help", "dom", "--bogus"])).is_err());

    // Empty string flag values must be rejected cleanly.
    assert!(dispatch(&s(&["pierce", "--source", "", "--target", "b"])).is_err());
    assert!(dispatch(&s(&["fathom", "--source", ""])).is_err());
    assert!(dispatch(&s(&["query", "blast-radius", "--source", ""])).is_err());
    assert!(dispatch(&s(&["watch", "--sock", ""])).is_err());
}
