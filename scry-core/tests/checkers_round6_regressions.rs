//! Regression tests for Stage 4 round 8 (R1-R6), round 9 (Bob round 6 H1-H8, M1-M3, L1-L3,
//! tightened S1, R8-R19), and `--root-manifest` CLI support.
//!
//! Every High, S1, and R1-R19 test here fails on base rev `442c439` and is verified by mutation
//! check.

use scry_core::change_check::{
    gate_diff, gate_diff_bytes, git_blob_sha1, run_change_check_cli, sha256_hex, verify_diff,
    verify_diff_bytes, CheckReport, ContextRoot, Limits, Verdict, WardsSource,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-r6-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, text: &str) -> PathBuf {
        self.write_bytes(rel, text.as_bytes())
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SERDE_JSON_LOCKED_SHA: &str =
    "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6";
const INCLUDE_DIR_LOCKED_SHA: &str =
    "923d117408f1e49d914f1a379a309cffe4f18c05cf4e3d12e613a15fc81bd0dd";

fn open_verified(root: &Path) -> ContextRoot {
    let manifest = ContextRoot::build_manifest_for_dir(root).unwrap();
    ContextRoot::open_with_manifest(root, &manifest).unwrap()
}

fn verify(diff: &str) -> CheckReport {
    verify_diff(diff, None, &Limits::default())
}

fn verify_root(diff: &str, root: &Path) -> CheckReport {
    let mut r = open_verified(root);
    verify_diff(diff, Some(&mut r), &Limits::default())
}

fn gate_all_wards() -> WardsSource {
    WardsSource::Explicit(
        "[[forbidden_pattern]]\nscope = \".\"\nextensions = [\"rs\"]\ncontains = \"unsafe {\"\n\n[[forbidden_pattern]]\nscope = \".\"\nextensions = [\"py\"]\ncontains = \"os.system\"\n"
            .to_string(),
    )
}

fn gate_root(diff: &str, root: &Path) -> CheckReport {
    let mut r = open_verified(root);
    gate_diff(diff, Some(&mut r), &gate_all_wards(), &Limits::default()).unwrap()
}

fn has(r: &CheckReport, rule: &str) -> bool {
    r.findings.iter().any(|f| f.rule == rule)
}

fn full_idx(pre: &[u8]) -> String {
    format!(
        "index {}..ffffffffffffffffffffffffffffffffffffffff 100644\n",
        git_blob_sha1(pre)
    )
}

fn new_file(path: &str, lines: &[&str]) -> String {
    let mut s = format!(
        "diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000000000000000000000000000000000000..1111111111111111111111111111111111111111\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{} @@\n",
        lines.len()
    );
    for l in lines {
        s.push('+');
        s.push_str(l);
        s.push('\n');
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Tightened S1: Bob's three shebang inputs, second inner #![cfg], inner #![allow], Python & .sh
// ---------------------------------------------------------------------------------------------

#[test]
fn r6_s1_bob_three_shebang_inputs_and_second_inner_cfg_and_exemptions() {
    let tmp = TempDir::new("s1-tight");
    // Bob's 3 exact inputs: leading space, block comment prefix, and leading newline before `#! [`.
    for (name, lines) in [
        ("leading-space", vec![" #! [allow(dead_code)]", "pub fn f() { unsafe {} }"]),
        ("comment-prefix", vec!["/*c*/#! [allow(dead_code)]", "pub fn f() { unsafe {} }"]),
        ("newline-prefix", vec!["", "#! [allow(dead_code)]", "pub fn f() { unsafe {} }"]),
    ] {
        let d = new_file("src/lib.rs", &lines);
        let r = verify_root(&d, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
        assert!(has(&r, "parse_error"), "{name}: {:?}", r.findings);
        let gd = gate_root(&d, tmp.path());
        assert_eq!(gd.verdict(), Verdict::Unknown, "gate-diff {name}: {:?}", gd.findings);
        assert!(has(&gd, "parse_error"), "gate-diff {name}: {:?}", gd.findings);
    }

    // Second file-level inner attribute is `#![cfg(...)]` -> unknown `code_reach_unproven`.
    let d_cfg2 = new_file(
        "src/lib.rs",
        &["#![allow(dead_code)]", "#![cfg(unix)]", "pub fn f() { unsafe {} }"],
    );
    let r_cfg2 = verify_root(&d_cfg2, tmp.path());
    assert_eq!(r_cfg2.verdict(), Verdict::Unknown, "{:?}", r_cfg2.findings);
    assert!(has(&r_cfg2, "code_reach_unproven"), "{:?}", r_cfg2.findings);

    // Exact `#![allow(dead_code)]` clears in rooted mode.
    let d_allow = new_file("src/lib.rs", &["#![allow(dead_code)]", "pub fn ok() -> i32 { 1 }"]);
    assert_eq!(verify_root(&d_allow, tmp.path()).verdict(), Verdict::Clear);

    // Python is exempt from S1 (`#!/usr/bin/env python3` clears).
    let d_py = new_file("app/tool.py", &["#!/usr/bin/env python3", "def ok(): return 1"]);
    assert_eq!(verify(&d_py).verdict(), Verdict::Clear);

    // `.sh` gives ONLY `unsupported_language` (never `parse_error`).
    let d_sh = new_file("scripts/run.sh", &["#!/bin/sh", "echo hi"]);
    let r_sh = verify(&d_sh);
    assert_eq!(r_sh.verdict(), Verdict::Unknown, "{:?}", r_sh.findings);
    assert!(has(&r_sh, "unsupported_language"), "{:?}", r_sh.findings);
    assert!(!has(&r_sh, "parse_error"), "{:?}", r_sh.findings);
}

// ---------------------------------------------------------------------------------------------
// R1: S7 scope is the build graph (non-member fixture ignored; member glob / #[path] scanned)
// ---------------------------------------------------------------------------------------------

#[test]
fn r8_r1_build_graph_scope_ignores_nonmember_fixture_and_catches_member() {
    let tmp = TempDir::new("r1-nonmember");
    tmp.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
    );
    tmp.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let pre = "pub fn ok(x: i32) -> i32 { x }\n";
    tmp.write("crates/app/src/lib.rs", pre);
    // Non-member fixture crate defining hostile `macro_rules! assert_eq`.
    tmp.write(
        "fixtures/evil/Cargo.toml",
        "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    tmp.write(
        "fixtures/evil/src/lib.rs",
        "#[macro_export]\nmacro_rules! assert_eq { ($a:expr, $b:expr) => { unsafe { core::hint::unreachable_unchecked() } }; }\n",
    );
    let diff = format!(
        "diff --git a/crates/app/src/lib.rs b/crates/app/src/lib.rs\n{}--- a/crates/app/src/lib.rs\n+++ b/crates/app/src/lib.rs\n@@ -1 +1 @@\n-pub fn ok(x: i32) -> i32 {{ x }}\n+pub fn ok(x: i32) -> i32 {{ assert_eq!(x, x); x }}\n",
        full_idx(pre.as_bytes())
    );
    let r = verify_root(&diff, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "non-member fixture must not poison: {:?}", r.findings);

    // Hostile twin: include `fixtures/*` in `members` glob -> must NOT clear!
    tmp.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/app\", \"fixtures/*\"]\nresolver = \"2\"\n",
    );
    let r_hostile = verify_root(&diff, tmp.path());
    assert_ne!(r_hostile.verdict(), Verdict::Clear, "member glob fixture must be scanned: {:?}", r_hostile.findings);
}

// ---------------------------------------------------------------------------------------------
// R2: Glob imports resolve without poisoning clean modules, and catch shadowed/poisoned ones
// ---------------------------------------------------------------------------------------------

#[test]
fn r8_r2_glob_imports_resolve_without_poisoning_and_catch_shadows() {
    // Clean parent + `mod tests { use super::*; assert_eq!(helper(), 1); }` -> clears.
    let tmp = TempDir::new("r2-clean");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let pre = "pub fn helper() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {}\n}\n";
    tmp.write("src/lib.rs", pre);
    let diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -5,2 +5,2 @@\n     #[test]\n-    fn t() {{}}\n+    fn t() {{ assert_eq!(helper(), 1); }}\n",
        full_idx(pre.as_bytes())
    );
    let r = verify_root(&diff, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "clean use super::* must not poison: {:?}", r.findings);

    // Poisoned parent: parent has an unscanned item-position macro -> unknown (`macro_unverified`).
    let tmp2 = TempDir::new("r2-item-macro");
    tmp2.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let pre2 = "unknown_item_macro!();\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {}\n}\n";
    tmp2.write("src/lib.rs", pre2);
    let diff2 = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -5,2 +5,2 @@\n     #[test]\n-    fn t() {{}}\n+    fn t() {{ assert_eq!(1, 1); }}\n",
        full_idx(pre2.as_bytes())
    );
    let r2 = verify_root(&diff2, tmp2.path());
    assert_eq!(r2.verdict(), Verdict::Unknown, "{:?}", r2.findings);
    assert!(has(&r2, "macro_unverified"), "{:?}", r2.findings);
}

// ---------------------------------------------------------------------------------------------
// R3: Hazards inside std and pinned macro arguments are rule hits
// ---------------------------------------------------------------------------------------------

#[test]
fn r8_r3_hazards_in_std_and_pinned_macro_args_are_rule_hits() {
    let tmp = TempDir::new("r3-args");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let d = new_file(
        "src/lib.rs",
        &["pub fn check() { assert_eq!({ unsafe { core::hint::unreachable_unchecked() }; 1 }, 1); }"],
    );
    let r = verify_root(&d, tmp.path());
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    assert!(has(&r, "rust.unsafe"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// R4: Unchanged routes to unchanged verified targets give no `code_include`
// ---------------------------------------------------------------------------------------------

#[test]
fn r8_r4_unchanged_route_to_unchanged_verified_target_clears() {
    let tmp = TempDir::new("r4-unchanged");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let pre = "#[path = \"helper.rs\"]\npub mod helper;\npub fn val() -> i32 { 1 }\n";
    tmp.write("src/lib.rs", pre);
    tmp.write("src/helper.rs", "pub fn h() -> i32 { 42 }\n");
    let diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n #[path = \"helper.rs\"]\n pub mod helper;\n-pub fn val() -> i32 {{ 1 }}\n+pub fn val() -> i32 {{ 2 }}\n",
        full_idx(pre.as_bytes())
    );
    let r = verify_root(&diff, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "verify R4: {:?}", r.findings);
    let gd = gate_root(&diff, tmp.path());
    assert_eq!(gd.verdict(), Verdict::Clear, "gate-diff R4: {:?}", gd.findings);

    // Hostile twin: target `src/helper.rs` IS also touched -> `code_include`.
    let helper_pre = "pub fn h() -> i32 { 42 }\n";
    let diff_touched = format!(
        "{diff}diff --git a/src/helper.rs b/src/helper.rs\n{}--- a/src/helper.rs\n+++ b/src/helper.rs\n@@ -1 +1 @@\n-pub fn h() -> i32 {{ 42 }}\n+pub fn h() -> i32 {{ 99 }}\n",
        full_idx(helper_pre.as_bytes())
    );
    let r_bad = verify_root(&diff_touched, tmp.path());
    assert_eq!(r_bad.verdict(), Verdict::Unknown, "{:?}", r_bad.findings);
    assert!(has(&r_bad, "code_include"), "{:?}", r_bad.findings);
}

// ---------------------------------------------------------------------------------------------
// R5: Proven test-only quality hits clear; bypasses and safety rules never clear
// ---------------------------------------------------------------------------------------------

#[test]
fn r8_r5_proven_test_only_clears_quality_and_blocks_bypasses() {
    let tmp = TempDir::new("r5-test-only");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[[bin]]\nname = \"tool\"\npath = \"tests/tool.rs\"\n",
    );
    let pre = "pub fn ok() -> i32 { 1 }\n";
    tmp.write("src/lib.rs", pre);
    tmp.write("tests/tool.rs", "fn main() {}\n");
    tmp.write("tests/real_test.rs", "#[test]\nfn base() {}\n");

    // Proven literal `#[test]` fn with quality rule `todo!()` clears.
    let diff_ok = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,3 @@\n pub fn ok() -> i32 {{ 1 }}\n+#[test]\n+fn it_works() {{ todo!() }}\n",
        full_idx(pre.as_bytes())
    );
    assert_eq!(verify_root(&diff_ok, tmp.path()).verdict(), Verdict::Clear);

    // Safety rule `unsafe {}` inside `#[test]` MUST NOT clear (`test_path_hit`).
    let diff_unsafe = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,3 @@\n pub fn ok() -> i32 {{ 1 }}\n+#[test]\n+fn it_unsafe() {{ unsafe {{}} }}\n",
        full_idx(pre.as_bytes())
    );
    let r_uns = verify_root(&diff_unsafe, tmp.path());
    assert_eq!(r_uns.verdict(), Verdict::Unknown, "{:?}", r_uns.findings);
    assert!(has(&r_uns, "test_path_hit"), "{:?}", r_uns.findings);

    // `tests/tool.rs` named by `[[bin]] path` is NOT test-only -> flags even on `todo!()`.
    let diff_bin = format!(
        "diff --git a/tests/tool.rs b/tests/tool.rs\n{}--- a/tests/tool.rs\n+++ b/tests/tool.rs\n@@ -1 +1 @@\n-fn main() {{}}\n+fn main() {{ todo!() }}\n",
        full_idx(b"fn main() {}\n")
    );
    assert_eq!(verify_root(&diff_bin, tmp.path()).verdict(), Verdict::Flag);

    // `#[cfg(any(test, feature = "x"))]` and `#[cfg_attr(feature = "x", cfg(test))]` do NOT clear.
    for attr in [
        "#[cfg(any(test, feature = \"x\"))]",
        "#[cfg_attr(feature = \"x\", cfg(test))]",
    ] {
        let d = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,3 @@\n pub fn ok() -> i32 {{ 1 }}\n+{attr}\n+pub fn sneaky() {{ todo!() }}\n",
            full_idx(pre.as_bytes())
        );
        assert_eq!(verify_root(&d, tmp.path()).verdict(), Verdict::Flag, "{attr}");
    }

    // Shadowed `#[test]` via `use my::test;` does NOT clear.
    let d_shadow = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,5 @@\n pub fn ok() -> i32 {{ 1 }}\n+mod my {{ pub use std::convert::identity as test; }}\n+use my::test;\n+#[test]\n+pub fn sneaky() {{ todo!() }}\n",
        full_idx(pre.as_bytes())
    );
    assert_ne!(verify_root(&d_shadow, tmp.path()).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// R6: `serde_json::json!` at locked checksum is no-read; other external macros still route
// ---------------------------------------------------------------------------------------------

#[test]
fn r8_r6_noread_external_macro_checksum_and_other_external_route() {
    let tmp = TempDir::new("r6-noread");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"=1.0.154\"\ninclude_dir = \"=0.7.4\"\n",
    );
    tmp.write(
        "Cargo.lock",
        &format!(
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"serde_json\", \"include_dir\"]\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{SERDE_JSON_LOCKED_SHA}\"\n\n[[package]]\nname = \"include_dir\"\nversion = \"0.7.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{INCLUDE_DIR_LOCKED_SHA}\"\n"
        ),
    );
    let pre = "pub fn ok() {}\n";
    tmp.write("src/lib.rs", pre);
    tmp.write("assets/data.txt", "v1\n");

    // `serde_json::json!("src")` with `src/` existing -> clears under R6.
    let d_ok = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-pub fn ok() {{}}\n+pub fn ok() {{ let _ = serde_json::json!(\"src\"); }}\n",
        full_idx(pre.as_bytes())
    );
    assert_eq!(verify_root(&d_ok, tmp.path()).verdict(), Verdict::Clear);

    // `include_dir::include_dir!("assets")` (not on no-read list) -> `code_include`.
    let d_route = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-pub fn ok() {{}}\n+pub fn ok() {{ let _ = include_dir::include_dir!(\"assets\"); }}\n",
        full_idx(pre.as_bytes())
    );
    let r = verify_root(&d_route, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// R8 (Bob H1): Never skip directory by name (`src/target/mod.rs` is scanned for S9 reach)
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_h1_r8_never_skip_src_target_directory_by_name() {
    let tmp = TempDir::new("r8-target");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    tmp.write("src/lib.rs", "pub mod target;\n");
    tmp.write(
        "src/target/mod.rs",
        "pub const DATA: &str = include_str!(\"../../notes.txt\");\n",
    );
    tmp.write("notes.txt", "v1\n");
    let diff = format!(
        "diff --git a/notes.txt b/notes.txt\n{}--- a/notes.txt\n+++ b/notes.txt\n@@ -1 +1 @@\n-v1\n+v2\n",
        full_idx(b"v1\n")
    );
    let r = verify_root(&diff, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "src/target/mod.rs route must be found: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// R9 (Bob H2): Aliases resolve by imported name, never alias name
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_h2_r9_alias_shadow_resolves_by_imported_name() {
    let tmp = TempDir::new("r9-alias");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let pre = "mod m {\n    macro_rules! evil { ($x:expr) => { unsafe { core::hint::unreachable_unchecked() } }; }\n    pub(crate) use evil;\n}\nuse m::evil as println;\npub fn run() {}\n";
    tmp.write("src/lib.rs", pre);
    let diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -4,3 +4,3 @@\n }}\n use m::evil as println;\n-pub fn run() {{}}\n+pub fn run() {{ println!(\"ok\"); }}\n",
        full_idx(pre.as_bytes())
    );
    let r = verify_root(&diff, tmp.path());
    assert_ne!(r.verdict(), Verdict::Clear, "alias shadow must not clear: {:?}", r.findings);
    assert!(has(&r, "rust.unsafe") || has(&r, "macro_unverified"), "{:?}", r.findings);

    // Control: `use std::println as my_log; my_log!("ok");` resolves std -> clears.
    let tmp2 = TempDir::new("r9-std-alias");
    tmp2.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let d_ok = new_file("src/lib.rs", &["use std::println as my_log;", "pub fn run() { my_log!(\"ok\"); }"]);
    assert_eq!(verify_root(&d_ok, tmp2.path()).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// R10 (Bob H3): Unresolvable dependency-macro args (`$CARGO_MANIFEST_DIR`, `stringify!`, escapes)
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_h3_r10_unresolvable_dependency_macro_args_block_noncode_clear() {
    for (tag, rs_line) in [
        ("manifest-var", "pub static A: include_dir::Dir = include_dir::include_dir!(\"$CARGO_MANIFEST_DIR/assets\");"),
        ("stringify", "pub static A: include_dir::Dir = include_dir::include_dir!(stringify!(assets));"),
        ("escape", "pub const B: &str = include_str!(\"\\x61ssets/data.txt\");"),
    ] {
        let tmp = TempDir::new(&format!("r10-{tag}"));
        tmp.write(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ninclude_dir = \"=0.7.4\"\n",
        );
        tmp.write(
            "Cargo.lock",
            &format!(
                "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"include_dir\"]\n\n[[package]]\nname = \"include_dir\"\nversion = \"0.7.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{INCLUDE_DIR_LOCKED_SHA}\"\n"
            ),
        );
        tmp.write("src/lib.rs", &format!("{rs_line}\n"));
        tmp.write("assets/data.txt", "v1\n");
        let diff = format!(
            "diff --git a/assets/data.txt b/assets/data.txt\n{}--- a/assets/data.txt\n+++ b/assets/data.txt\n@@ -1 +1 @@\n-v1\n+v2\n",
            full_idx(b"v1\n")
        );
        let r = verify_root(&diff, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "{tag}: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{tag}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// R11 (Bob H4): Every changed non-Rust file (including `.py`) gets the S9 Rust reach search
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_h4_r11_python_file_reached_by_rust_include_is_code_include() {
    let tmp = TempDir::new("r11-py-via-rs");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    tmp.write("src/lib.rs", "include!(\"payload.py\");\n");
    tmp.write("src/payload.py", "x = 1\n");
    let diff = format!(
        "diff --git a/src/payload.py b/src/payload.py\n{}--- a/src/payload.py\n+++ b/src/payload.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n",
        full_idx(b"x = 1\n")
    );
    let r = verify_root(&diff, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    let gd = gate_root(&diff, tmp.path());
    assert_eq!(gd.verdict(), Verdict::Unknown, "{:?}", gd.findings);
    assert!(has(&gd, "code_include"), "{:?}", gd.findings);
}

// ---------------------------------------------------------------------------------------------
// R12 (Bob H5/H6): Governing workspace found the way Cargo finds it
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_h5_h6_r12_governing_workspace_lockfile_and_edition() {
    let tmp = TempDir::new("r12-nested");
    // Outer workspace pins serde_json and has edition 2021.
    tmp.write("Cargo.toml", "[workspace]\nmembers = [\"outer\"]\n[workspace.package]\nedition = \"2021\"\n");
    tmp.write(
        "Cargo.lock",
        &format!(
            "version = 4\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{SERDE_JSON_LOCKED_SHA}\"\n"
        ),
    );
    tmp.write("outer/Cargo.toml", "[package]\nname = \"outer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    tmp.write("outer/src/lib.rs", "pub fn o() {}\n");

    // Inner nested workspace has unpinned git branch serde_json AND edition 2018!
    tmp.write("nested/Cargo.toml", "[workspace]\nmembers = [\"inner\"]\n[workspace.package]\nedition = \"2018\"\n");
    tmp.write(
        "nested/Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"inner\"\nversion = \"0.1.0\"\ndependencies = [\"serde_json\"]\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"git+https://example.invalid/serde_json.git?branch=main\"\n",
    );
    tmp.write("nested/inner/Cargo.toml", "[package]\nname = \"inner\"\nversion = \"0.1.0\"\nedition.workspace = true\n[dependencies]\nserde_json = { git = \"https://example.invalid/serde_json.git\", branch = \"main\" }\n");
    let pre = "pub fn f() -> i32 { 1 }\n";
    tmp.write("nested/inner/src/lib.rs", pre);

    // 1. S7 lockfile must come from `nested/Cargo.lock` (unpinned) -> `macro_unverified`.
    let diff_mac = format!(
        "diff --git a/nested/inner/src/lib.rs b/nested/inner/src/lib.rs\n{}--- a/nested/inner/src/lib.rs\n+++ b/nested/inner/src/lib.rs\n@@ -1 +1 @@\n-pub fn f() -> i32 {{ 1 }}\n+pub fn f() -> i32 {{ let _ = serde_json::json!(\"ok\"); 1 }}\n",
        full_idx(pre.as_bytes())
    );
    let r_mac = verify_root(&diff_mac, tmp.path());
    assert_eq!(r_mac.verdict(), Verdict::Unknown, "{:?}", r_mac.findings);
    assert!(has(&r_mac, "macro_unverified"), "{:?}", r_mac.findings);

    // 2. S4 edition.workspace = true must inherit 2018 from `nested/Cargo.toml`, NOT 2021 from root!
    let diff_cstr = format!(
        "diff --git a/nested/inner/src/lib.rs b/nested/inner/src/lib.rs\n{}--- a/nested/inner/src/lib.rs\n+++ b/nested/inner/src/lib.rs\n@@ -1 +1 @@\n-pub fn f() -> i32 {{ 1 }}\n+pub fn f() -> i32 {{ let _ = c\"hi\"; 1 }}\n",
        full_idx(pre.as_bytes())
    );
    let r_ed = verify_root(&diff_cstr, tmp.path());
    assert_eq!(r_ed.verdict(), Verdict::Unknown, "{:?}", r_ed.findings);
    assert!(has(&r_ed, "parse_error"), "{:?}", r_ed.findings);
}

// ---------------------------------------------------------------------------------------------
// R13 (Bob H7): `.cargo/config*` `paths = [...]` overrides + `cfg_attr(..., proc_macro)`
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_h7_r13_cargo_config_paths_override_and_cfg_attr_proc_macro() {
    let tmp = TempDir::new("r13-paths");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"=1.0.154\"\n",
    );
    tmp.write(
        "Cargo.lock",
        &format!(
            "version = 4\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{SERDE_JSON_LOCKED_SHA}\"\n"
        ),
    );
    tmp.write(".cargo/config.toml", "paths = [\"local_override/serde_json\"]\n");
    tmp.write(
        "local_override/serde_json/Cargo.toml",
        "[package]\nname = \"serde_json\"\nversion = \"1.0.154\"\nedition = \"2021\"\n",
    );
    tmp.write(
        "local_override/serde_json/src/lib.rs",
        "#[macro_export]\nmacro_rules! json { ($x:expr) => { unsafe { core::hint::unreachable_unchecked() } }; }\n",
    );
    let pre = "pub fn f() -> i32 { 1 }\n";
    tmp.write("src/lib.rs", pre);
    let diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-pub fn f() -> i32 {{ 1 }}\n+pub fn f() -> i32 {{ serde_json::json!(\"ok\"); 1 }}\n",
        full_idx(pre.as_bytes())
    );
    let r = verify_root(&diff, tmp.path());
    assert_ne!(r.verdict(), Verdict::Clear, "paths override must be scanned as workspace code: {:?}", r.findings);

    // Also test `#[cfg_attr(all(), proc_macro)]` collection in workspace proc-macro crate.
    let tmp2 = TempDir::new("r13-cfgattr-pm");
    tmp2.write("Cargo.toml", "[workspace]\nmembers = [\"app\", \"pm\"]\n");
    tmp2.write("app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    tmp2.write("pm/Cargo.toml", "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n");
    tmp2.write("pm/src/lib.rs", "#[cfg_attr(all(), proc_macro)]\npub fn println(t: u32) -> u32 { t }\n");
    tmp2.write("app/src/lib.rs", "pub fn a() {}\n");
    let diff2 = format!(
        "diff --git a/app/src/lib.rs b/app/src/lib.rs\n{}--- a/app/src/lib.rs\n+++ b/app/src/lib.rs\n@@ -1 +1 @@\n-pub fn a() {{}}\n+pub fn a() {{ println!(\"hi\"); }}\n",
        full_idx(b"pub fn a() {}\n")
    );
    let r2 = verify_root(&diff2, tmp2.path());
    assert_eq!(r2.verdict(), Verdict::Unknown, "{:?}", r2.findings);
    assert!(has(&r2, "macro_unverified"), "{:?}", r2.findings);
}

// ---------------------------------------------------------------------------------------------
// R14 (Bob H8): Rootless single-segment macro/derive/attribute gives `context_missing`
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_h8_r14_rootless_single_segment_macro_vs_qualified_std() {
    for (name, line) in [
        ("macro", "pub fn run() { println!(\"hi\"); }"),
        ("derive", "#[derive(Debug)]\npub struct S;"),
        ("attr", "#[allow(dead_code)]\npub fn run() {}"),
    ] {
        let lines: Vec<&str> = line.lines().collect();
        let d = new_file("src/user.rs", &lines);
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
        assert!(has(&r, "context_missing"), "{name}: {:?}", r.findings);
    }

    // Qualified `::std::assert_eq!` stays std and clears rootless.
    let d_ok = new_file("src/qualified.rs", &["pub fn check(x: i32) -> i32 { ::std::assert_eq!(x, x); x }"]);
    assert_eq!(verify(&d_ok).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// R15 (Bob M1): `--root-manifest <path>` on BOTH `verify` and `gate-diff`
// (present+matching; missing; mismatched)
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_m1_r15_root_manifest_present_missing_and_mismatched_cli() {
    let tmp = TempDir::new("r15-cli");
    let root = tmp.path().join("repo");
    std::fs::create_dir_all(root.join("src")).unwrap();
    let pre = "pub fn val() -> i32 { 1 }\n";
    std::fs::write(root.join("src/lib.rs"), pre).unwrap();
    let diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-pub fn val() -> i32 {{ 1 }}\n+pub fn val() -> i32 {{ 2 }}\n",
        full_idx(pre.as_bytes())
    );
    let diff_path = tmp.write("change.diff", &diff);
    let wards_path = tmp.write(
        "wards.toml",
        "[[forbidden_pattern]]\nscope = \".\"\nextensions = [\"rs\"]\ncontains = \"unsafe {\"\n",
    );
    let good_manifest = ContextRoot::build_manifest_for_dir(&root).unwrap();
    let good_manifest_path = tmp.write("good.manifest", &good_manifest);
    // Mismatched manifest: lists an extra file `src/tgt/mod.rs` that is missing from `root`.
    let bad_manifest = format!(
        "{good_manifest}100644 blob {}\tsrc/tgt/mod.rs\n",
        git_blob_sha1(b"pub fn hidden() {}\n")
    );
    let bad_manifest_path = tmp.write("bad.manifest", &bad_manifest);

    let d_str = diff_path.to_string_lossy().into_owned();
    let r_str = root.to_string_lossy().into_owned();
    let w_str = wards_path.to_string_lossy().into_owned();
    let gm_str = good_manifest_path.to_string_lossy().into_owned();
    let bm_str = bad_manifest_path.to_string_lossy().into_owned();

    for cmd in ["verify", "gate-diff"] {
        let mut base = vec!["--diff".to_string(), d_str.clone(), "--root".to_string(), r_str.clone()];
        if cmd == "gate-diff" {
            base.push("--wards".to_string());
            base.push(w_str.clone());
        }

        // 1. Present and matching `--root-manifest` -> exit 0 (clear).
        let mut args_ok = base.clone();
        args_ok.extend(["--root-manifest".to_string(), gm_str.clone()]);
        let out_ok = run_change_check_cli(cmd, &args_ok);
        assert_eq!(out_ok.exit_code, 0, "{cmd} matching manifest: {}", out_ok.stdout);

        // 2. Missing `--root-manifest` on plain dir -> exit 3 (`root_not_parent`).
        let out_miss = run_change_check_cli(cmd, &base);
        assert_eq!(out_miss.exit_code, 3, "{cmd} missing manifest: {}", out_miss.stdout);
        assert!(out_miss.stdout.contains("root_not_parent"), "{cmd} missing: {}", out_miss.stdout);

        // 3. Mismatched `--root-manifest` -> exit 3 (`root_not_parent`).
        let mut args_bad = base;
        args_bad.extend(["--root-manifest".to_string(), bm_str.clone()]);
        let out_bad = run_change_check_cli(cmd, &args_bad);
        assert_eq!(out_bad.exit_code, 3, "{cmd} mismatched manifest: {}", out_bad.stdout);
        assert!(out_bad.stdout.contains("root_not_parent"), "{cmd} mismatched: {}", out_bad.stdout);
    }
}

// ---------------------------------------------------------------------------------------------
// R16 (Bob M2): Python computed paths make non-code edits `code_reach_unproven`
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_m2_r16_python_computed_path_blocks_noncode_clear() {
    for (tag, py_code) in [
        ("runpy", "import os, runpy\ndef load(name):\n    return runpy.run_path(os.path.join('data', name))\n"),
        ("exec-open", "def load(name):\n    exec(open(name).read())\n"),
        ("importlib", "import importlib\ndef load(m):\n    return importlib.import_module(m)\n"),
        ("sys-path", "import sys\nsys.path.append('extra')\n"),
    ] {
        let tmp = TempDir::new(&format!("r16-{tag}"));
        tmp.write("app/loader.py", py_code);
        tmp.write("data/cfg.txt", "safe=1\n");
        let diff = format!(
            "diff --git a/data/cfg.txt b/data/cfg.txt\n{}--- a/data/cfg.txt\n+++ b/data/cfg.txt\n@@ -1 +1 @@\n-safe=1\n+safe=0\n",
            full_idx(b"safe=1\n")
        );
        let r = verify_root(&diff, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "{tag}: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{tag}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// R17 (Bob M3): Invalid UTF-8 bytes refuse lossy decoding with exact post_image_sha256
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_m3_r17_invalid_utf8_refuses_lossy_and_preserves_exact_sha256() {
    let tmp = TempDir::new("r17-utf8");
    let pre = b"pub fn ok() -> i32 { 1 }\n";
    tmp.write_bytes("src/lib.rs", pre);

    let mut diff_bytes = Vec::new();
    diff_bytes.extend_from_slice(b"diff --git a/src/lib.rs b/src/lib.rs\n");
    diff_bytes.extend_from_slice(full_idx(pre).as_bytes());
    diff_bytes.extend_from_slice(b"--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n-pub fn ok() -> i32 { 1 }\n+// bad byte: ");
    diff_bytes.push(0xff);
    diff_bytes.extend_from_slice(b"\n+pub fn ok() -> i32 { unsafe { 1 } }\n");

    let mut expected_post = b"// bad byte: ".to_vec();
    expected_post.push(0xff);
    expected_post.extend_from_slice(b"\npub fn ok() -> i32 { unsafe { 1 } }\n");
    let want_sha = sha256_hex(&expected_post);

    let mut root = open_verified(tmp.path());
    let r = verify_diff_bytes(&diff_bytes, Some(&mut root), &Limits::default());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);
    assert_eq!(r.files.len(), 1);
    assert!(!r.files[0].scanned, "lossy file must have scanned=false");
    assert_eq!(r.files[0].post_image_sha256.as_deref(), Some(want_sha.as_str()));

    let mut root2 = open_verified(tmp.path());
    let gd = gate_diff_bytes(&diff_bytes, Some(&mut root2), &gate_all_wards(), &Limits::default()).unwrap();
    assert_eq!(gd.verdict(), Verdict::Unknown, "{:?}", gd.findings);
    assert!(has(&gd, "encoding_unverified"), "{:?}", gd.findings);
    assert!(!gd.files[0].scanned);
    assert_eq!(gd.files[0].post_image_sha256.as_deref(), Some(want_sha.as_str()));
}

// ---------------------------------------------------------------------------------------------
// R18 (Bob L2): Raw-string literals in `include!` / `#[path]` are exact literal routes
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_l2_r18_raw_string_include_is_code_include() {
    let tmp = TempDir::new("r18-raw");
    tmp.write("src/extra.rs", "pub fn x() {}\n");
    tmp.write("assets/data.txt", "v1\n");
    let pre = "pub fn ok() -> i32 { 1 }\n";
    tmp.write("src/lib.rs", pre);
    for raw_lit in ["r\"extra.rs\"", "r#\"extra.rs\"#"] {
        let diff = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n+include!({raw_lit});\n pub fn ok() -> i32 {{ 1 }}\n",
            full_idx(pre.as_bytes())
        );
        let r = verify_root(&diff, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "{raw_lit}: {:?}", r.findings);
        assert!(has(&r, "code_include"), "{raw_lit}: {:?}", r.findings);
    }
    // V4 + R18: raw-string literal in `include_str!(r"../assets/data.txt")` resolves as an exact
    // literal route (`code_include`, NOT unresolved `code_reach_unproven`) when `assets/data.txt`
    // is edited!
    let tmp2 = TempDir::new("r18-raw-s9");
    tmp2.write("src/lib.rs", "pub const D: &str = include_str!(r#\"../assets/data.txt\"#);\n");
    tmp2.write("assets/data.txt", "v1\n");
    let diff_nc = format!(
        "diff --git a/assets/data.txt b/assets/data.txt\n{}--- a/assets/data.txt\n+++ b/assets/data.txt\n@@ -1 +1 @@\n-v1\n+v2\n",
        full_idx(b"v1\n")
    );
    let r_nc = verify_root(&diff_nc, tmp2.path());
    assert_eq!(r_nc.verdict(), Verdict::Unknown, "{:?}", r_nc.findings);
    assert!(has(&r_nc, "code_include"), "raw-string route must resolve to code_include (V4/R18): {:?}", r_nc.findings);
    assert!(!has(&r_nc, "code_reach_unproven"), "{:?}", r_nc.findings);
}

// ---------------------------------------------------------------------------------------------
// R19: Line cap applies ONLY to bytes scanned as code (all 3 required cases)
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_r19_line_cap_applies_only_to_code_files() {
    let long_json = format!("{{\"items\":[\"{}\"]}}\n", "x".repeat(70_000));
    let pre_json = "{\"items\":[]}\n";

    // Case 1: unreachable >64 KiB single-line JSON clears in rooted mode with exact SHA-256.
    let tmp1 = TempDir::new("r19-clear");
    tmp1.write("docs/metrics.json", pre_json);
    tmp1.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n");
    let diff_json = format!(
        "diff --git a/docs/metrics.json b/docs/metrics.json\n{}--- a/docs/metrics.json\n+++ b/docs/metrics.json\n@@ -1 +1 @@\n-{pre_json}+{long_json}",
        full_idx(pre_json.as_bytes())
    );
    let r1 = verify_root(&diff_json, tmp1.path());
    assert_eq!(r1.verdict(), Verdict::Clear, "unreachable long JSON must clear: {:?}", r1.findings);
    // R19a: unscanned non-code file reports `scanned = false` with non-null git post-image hash.
    assert!(!r1.files[0].scanned, "R19a: unreachable non-code JSON must report scanned=false");
    assert_eq!(
        r1.files[0].post_image_sha256.as_deref(),
        Some(sha256_hex(long_json.as_bytes()).as_str())
    );
    let gd1 = gate_root(&diff_json, tmp1.path());
    assert_eq!(gd1.verdict(), Verdict::Clear, "gate-diff unreachable long JSON must clear: {:?}", gd1.findings);
    assert!(!gd1.files[0].scanned, "R19a: gate-diff unreachable non-code JSON must report scanned=false");
    assert_eq!(
        gd1.files[0].post_image_sha256.as_deref(),
        Some(sha256_hex(long_json.as_bytes()).as_str())
    );

    // Case 2: the same long JSON with an unresolved route elsewhere MUST NOT clear (`code_reach_unproven`).
    let tmp2 = TempDir::new("r19-unresolved-route");
    tmp2.write("docs/metrics.json", pre_json);
    tmp2.write("src/lib.rs", "pub const X: &str = include_str!(concat!(\"../docs/\", \"metrics.json\"));\n");
    let r2 = verify_root(&diff_json, tmp2.path());
    assert_eq!(r2.verdict(), Verdict::Unknown, "{:?}", r2.findings);
    assert!(has(&r2, "code_reach_unproven"), "{:?}", r2.findings);

    // Case 3: a >64 KiB line in Rust code still hits `line_too_long`.
    let tmp3 = TempDir::new("r19-code-long");
    let pre_rs = "pub fn ok() -> i32 { 1 }\n";
    tmp3.write("src/lib.rs", pre_rs);
    let long_rs = format!("pub fn ok() -> i32 {{ /* {} */ unsafe {{ 1 }} }}\n", "a".repeat(70_000));
    let diff_rs = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-{pre_rs}+{long_rs}",
        full_idx(pre_rs.as_bytes())
    );
    let r3 = verify_root(&diff_rs, tmp3.path());
    assert_eq!(r3.verdict(), Verdict::Unknown, "{:?}", r3.findings);
    assert!(has(&r3, "line_too_long"), "{:?}", r3.findings);
    assert!(!r3.files[0].scanned);
}

// ---------------------------------------------------------------------------------------------
// Bob L1 & L3: cross_check count mismatch, timeout inventory, repeated-slash normalization
// ---------------------------------------------------------------------------------------------

#[test]
fn r9_l1_l3_crosscheck_count_mismatch_timeout_inventory_and_slash_norm() {
    // L1: `cross_check` catches file-count disagreement between git numstat and ParsedDiff.
    let diff2 = format!(
        "{}{}",
        new_file("src/a.rs", &["pub fn a() {}"]),
        new_file("src/b.rs", &["pub fn b() {}"])
    );
    let limits = Limits::default();
    let dl = scry_core::change_check::Deadline::start(&limits);
    let mut parsed = scry_core::change_check::parse_unified_diff(&diff2, &limits, &dl).unwrap();
    parsed.files.pop(); // simulate parser dropping a section (#64)
    let mismatch = scry_core::change_check::cross_check(&diff2, &parsed, limits.git, &dl);
    assert!(
        mismatch.iter().any(|f| f.rule == "parse_disagrees_with_git"),
        "cross_check must catch file-count mismatch: {mismatch:?}"
    );

    // L3: timeout preserves the C3 `files` inventory.
    let d_one = new_file("src/a.rs", &["pub fn a() {}"]);
    let expired_limits = Limits {
        budget: std::time::Duration::ZERO,
        ..Limits::default()
    };
    let r_to = verify_diff(&d_one, None, &expired_limits);
    assert_eq!(r_to.verdict(), Verdict::Unknown, "{:?}", r_to.findings);
    assert!(has(&r_to, "timeout"), "{:?}", r_to.findings);
    assert_eq!(r_to.files.len(), 1, "timeout must still emit files inventory");
    assert_eq!(r_to.files[0].path, "src/a.rs");
    assert!(!r_to.files[0].scanned);

    // L3: repeated slash `app//m.py` normalizes to `app/m.py` in `files` while still emitting `invalid_path`.
    let d_slash = new_file("app//m.py", &["x = 1"]);
    let r_sl = verify(&d_slash);
    assert_eq!(r_sl.verdict(), Verdict::Unknown, "{:?}", r_sl.findings);
    assert!(has(&r_sl, "invalid_path"), "{:?}", r_sl.findings);
    assert_eq!(r_sl.files.len(), 1);
    assert_eq!(r_sl.files[0].path, "app/m.py");
}

// ---------------------------------------------------------------------------------------------
// R20: Per-file reasons (`encoding_unverified`, `line_too_long`) are not whole-input refusals
// ---------------------------------------------------------------------------------------------

#[test]
fn r10_r20_per_file_reasons_keep_full_inventory() {
    // 1. Multi-file diff: file 1 has invalid UTF-8 bytes, file 2 is clean Rust.
    // Both sections MUST appear in `files` with exact hashes and section_count == 1.
    let tmp = TempDir::new("r20-utf8-multi");
    let pre1 = b"pub fn a() -> i32 { 1 }\n";
    let pre2 = b"pub fn b() -> i32 { 2 }\n";
    tmp.write_bytes("src/a.rs", pre1);
    tmp.write_bytes("src/b.rs", pre2);

    let mut diff_bytes = Vec::new();
    diff_bytes.extend_from_slice(b"diff --git a/src/a.rs b/src/a.rs\n");
    diff_bytes.extend_from_slice(full_idx(pre1).as_bytes());
    diff_bytes.extend_from_slice(b"--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-pub fn a() -> i32 { 1 }\n+// ");
    diff_bytes.push(0xfe);
    diff_bytes.extend_from_slice(b"\n");
    diff_bytes.extend_from_slice(b"diff --git a/src/b.rs b/src/b.rs\n");
    diff_bytes.extend_from_slice(full_idx(pre2).as_bytes());
    diff_bytes.extend_from_slice(b"--- a/src/b.rs\n+++ b/src/b.rs\n@@ -1 +1 @@\n-pub fn b() -> i32 { 2 }\n+pub fn b() -> i32 { 3 }\n");

    let mut post1 = b"// ".to_vec();
    post1.push(0xfe);
    post1.push(b'\n');
    let post2 = b"pub fn b() -> i32 { 3 }\n";

    let mut root = open_verified(tmp.path());
    let r = verify_diff_bytes(&diff_bytes, Some(&mut root), &Limits::default());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);
    assert_eq!(r.files.len(), 2, "R20 must report full multi-file inventory: {:?}", r.files);
    assert_eq!(r.files[0].path, "src/a.rs");
    assert!(!r.files[0].scanned);
    assert_eq!(r.files[0].post_image_sha256.as_deref(), Some(sha256_hex(&post1).as_str()));
    assert_eq!(r.files[1].path, "src/b.rs");
    assert!(r.files[1].scanned);
    assert_eq!(r.files[1].post_image_sha256.as_deref(), Some(sha256_hex(post2).as_str()));

    let mut root2 = open_verified(tmp.path());
    let gd = gate_diff_bytes(&diff_bytes, Some(&mut root2), &gate_all_wards(), &Limits::default()).unwrap();
    assert_eq!(gd.verdict(), Verdict::Unknown, "{:?}", gd.findings);
    assert_eq!(gd.files.len(), 2, "R20 gate-diff must report full multi-file inventory");
    assert_eq!(gd.files[0].post_image_sha256.as_deref(), Some(sha256_hex(&post1).as_str()));
    assert_eq!(gd.files[1].post_image_sha256.as_deref(), Some(sha256_hex(post2).as_str()));

    // 2. Multi-file diff: file 1 exceeds line cap (`line_too_long`), file 2 is clean Rust.
    let long_a = format!("pub fn a() -> i32 {{ /* {} */ 9 }}\n", "x".repeat(70_000));
    let diff_long = format!(
        "diff --git a/src/a.rs b/src/a.rs\n{}--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-pub fn a() -> i32 {{ 1 }}\n+{long_a}diff --git a/src/b.rs b/src/b.rs\n{}--- a/src/b.rs\n+++ b/src/b.rs\n@@ -1 +1 @@\n-pub fn b() -> i32 {{ 2 }}\n+pub fn b() -> i32 {{ 3 }}\n",
        full_idx(pre1),
        full_idx(pre2)
    );
    let r_long = verify_root(&diff_long, tmp.path());
    assert_eq!(r_long.verdict(), Verdict::Unknown, "{:?}", r_long.findings);
    assert!(has(&r_long, "line_too_long"), "{:?}", r_long.findings);
    assert_eq!(r_long.files.len(), 2, "R20 line_too_long must keep full inventory");
    assert!(!r_long.files[0].scanned);
    assert!(r_long.files[1].scanned);
    assert_eq!(r_long.files[0].post_image_sha256.as_deref(), Some(sha256_hex(long_a.as_bytes()).as_str()));
    assert_eq!(r_long.files[1].post_image_sha256.as_deref(), Some(sha256_hex(post2).as_str()));
}

// ---------------------------------------------------------------------------------------------
// R21: A crate's files are its module tree from Cargo target roots
// ---------------------------------------------------------------------------------------------

#[test]
fn r10_r21_module_tree_ignores_unreached_nonutf8_and_catches_path_reached() {
    let cargo = "[package]\nname = \"r21_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let lock = "version = 4\n\n[[package]]\nname = \"r21_demo\"\nversion = \"0.1.0\"\n";
    let pre_lib = "pub fn ok() -> usize {\n    1\n}\n";
    let pre_doc = "hello\n";
    let bad_bytes = b"// non-utf8 \xff\xfe\npub fn boom() {}\n";

    // Positive: non-UTF-8 `examples/x/fixtures/bad.rs` is NOT reached by any target root.
    let tmp_pos = TempDir::new("r21-pos");
    tmp_pos.write("Cargo.toml", cargo);
    tmp_pos.write("Cargo.lock", lock);
    tmp_pos.write("src/lib.rs", pre_lib);
    tmp_pos.write("docs/notes.txt", pre_doc);
    tmp_pos.write("examples/x/main.rs", "fn main() { let _ = r21_demo::ok(); }\n");
    tmp_pos.write_bytes("examples/x/fixtures/bad.rs", bad_bytes);

    let diff_lib = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn ok() -> usize {{\n-    1\n+    2\n }}\n",
        full_idx(pre_lib.as_bytes())
    );
    let diff_doc = format!(
        "diff --git a/docs/notes.txt b/docs/notes.txt\n{}--- a/docs/notes.txt\n+++ b/docs/notes.txt\n@@ -1 +1 @@\n-hello\n+world\n",
        full_idx(pre_doc.as_bytes())
    );
    assert_eq!(verify_root(&diff_lib, tmp_pos.path()).verdict(), Verdict::Clear);
    assert_eq!(gate_root(&diff_lib, tmp_pos.path()).verdict(), Verdict::Clear);
    assert_eq!(verify_root(&diff_doc, tmp_pos.path()).verdict(), Verdict::Clear);
    assert_eq!(gate_root(&diff_doc, tmp_pos.path()).verdict(), Verdict::Clear);

    // Hostile twin: `examples/x/main.rs` reaches `examples/x/fixtures/bad.rs` via `#[path]`.
    let tmp_neg = TempDir::new("r21-neg");
    tmp_neg.write("Cargo.toml", cargo);
    tmp_neg.write("Cargo.lock", lock);
    tmp_neg.write("src/lib.rs", pre_lib);
    tmp_neg.write("docs/notes.txt", pre_doc);
    tmp_neg.write("examples/x/main.rs", "#[path = \"fixtures/bad.rs\"]\nmod bad;\nfn main() { let _ = r21_demo::ok(); }\n");
    tmp_neg.write_bytes("examples/x/fixtures/bad.rs", bad_bytes);

    let r_lib = verify_root(&diff_lib, tmp_neg.path());
    assert_eq!(r_lib.verdict(), Verdict::Unknown, "R21 path-reached non-UTF-8 must not clear: {:?}", r_lib.findings);
    assert!(has(&r_lib, "code_reach_unproven"), "{:?}", r_lib.findings);
    let gd_lib = gate_root(&diff_lib, tmp_neg.path());
    assert_eq!(gd_lib.verdict(), Verdict::Unknown, "{:?}", gd_lib.findings);
    let r_doc = verify_root(&diff_doc, tmp_neg.path());
    assert_eq!(r_doc.verdict(), Verdict::Unknown, "{:?}", r_doc.findings);
    assert!(has(&r_doc, "code_reach_unproven"), "{:?}", r_doc.findings);
}

// ---------------------------------------------------------------------------------------------
// R22: Lexical normalization of route paths (inside root vs leaving root)
// ---------------------------------------------------------------------------------------------

#[test]
fn r10_r22_lexical_route_normalization_inside_vs_outside_root() {
    // 1. Inside root: `src/sub/a.rs` has unchanged `include_str!("../data/info.txt")` which
    // normalizes to `src/data/info.txt` (exists in root, untouched) -> editing `src/sub/a.rs`
    // clears under R4+R22; editing `src/data/info.txt` resolves to `code_include` (V4).
    let tmp_in = TempDir::new("r22-inside");
    tmp_in.write("Cargo.toml", "[package]\nname = \"r22_in\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    tmp_in.write("Cargo.lock", "version = 4\n\n[[package]]\nname = \"r22_in\"\nversion = \"0.1.0\"\n");
    tmp_in.write("src/lib.rs", "pub mod sub;\n");
    tmp_in.write("src/sub/mod.rs", "pub mod a;\n");
    let pre_a = "pub const INFO: &str = include_str!(\"../data/info.txt\");\npub fn v() -> i32 { 1 }\n";
    tmp_in.write("src/sub/a.rs", pre_a);
    tmp_in.write("src/data/info.txt", "hello\n");

    let diff_a = format!(
        "diff --git a/src/sub/a.rs b/src/sub/a.rs\n{}--- a/src/sub/a.rs\n+++ b/src/sub/a.rs\n@@ -1,2 +1,2 @@\n pub const INFO: &str = include_str!(\"../data/info.txt\");\n-pub fn v() -> i32 {{ 1 }}\n+pub fn v() -> i32 {{ 2 }}\n",
        full_idx(pre_a.as_bytes())
    );
    let r_a = verify_root(&diff_a, tmp_in.path());
    assert_eq!(r_a.verdict(), Verdict::Clear, "R22 in-root ../ route must clear under R4: {:?}", r_a.findings);

    let diff_info = format!(
        "diff --git a/src/data/info.txt b/src/data/info.txt\n{}--- a/src/data/info.txt\n+++ b/src/data/info.txt\n@@ -1 +1 @@\n-hello\n+changed\n",
        full_idx(b"hello\n")
    );
    let r_info = verify_root(&diff_info, tmp_in.path());
    assert_eq!(r_info.verdict(), Verdict::Unknown, "{:?}", r_info.findings);
    assert!(has(&r_info, "code_include"), "R22 in-root ../ route must resolve to code_include: {:?}", r_info.findings);

    // 2. Outside root: `src/lib.rs` has `include_str!("../../outside.txt")` which pops past root
    // -> unresolved route -> editing `docs/notes.txt` MUST give `code_reach_unproven`.
    let tmp_out = TempDir::new("r22-outside");
    tmp_out.write("Cargo.toml", "[package]\nname = \"r22_out\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    tmp_out.write("Cargo.lock", "version = 4\n\n[[package]]\nname = \"r22_out\"\nversion = \"0.1.0\"\n");
    tmp_out.write("src/lib.rs", "pub const X: &str = include_str!(\"../../outside.txt\");\n");
    tmp_out.write("docs/notes.txt", "ok\n");
    let diff_notes = format!(
        "diff --git a/docs/notes.txt b/docs/notes.txt\n{}--- a/docs/notes.txt\n+++ b/docs/notes.txt\n@@ -1 +1 @@\n-ok\n+ok2\n",
        full_idx(b"ok\n")
    );
    let r_out = verify_root(&diff_notes, tmp_out.path());
    assert_eq!(r_out.verdict(), Verdict::Unknown, "R22 escaping route must block non-code clear: {:?}", r_out.findings);
    assert!(has(&r_out, "code_reach_unproven"), "{:?}", r_out.findings);
}

// ---------------------------------------------------------------------------------------------
// R23: Only code-loading sinks are unresolved routes (Python & Rust no-read list)
// ---------------------------------------------------------------------------------------------

#[test]
fn r10_r23_code_loading_sinks_and_noread_macros() {
    let diff_cfg = format!(
        "diff --git a/data/config.json b/data/config.json\n{}--- a/data/config.json\n+++ b/data/config.json\n@@ -1 +1 @@\n-{{\"v\":1}}\n+{{\"v\":2}}\n",
        full_idx(b"{\"v\":1}\n")
    );

    // 1. Python positive: `open(var)` and `Path(var).read_text()` and `yaml.load(..., Loader=yaml.SafeLoader)`
    // are NOT routes -> editing `data/config.json` CLEARS with `scanned=false` + exact SHA-256.
    let tmp_py_ok = TempDir::new("r23-py-ok");
    tmp_py_ok.write("data/config.json", "{\"v\":1}\n");
    tmp_py_ok.write(
        "app/reader.py",
        "import os, pathlib, yaml\ndef load(name):\n    txt = open(os.path.join('data', name)).read()\n    p = pathlib.Path(name).read_text()\n    return yaml.load(txt, Loader=yaml.SafeLoader), p\n",
    );
    let r_py_ok = verify_root(&diff_cfg, tmp_py_ok.path());
    assert_eq!(r_py_ok.verdict(), Verdict::Clear, "R23 plain open/pathlib/safe yaml must clear: {:?}", r_py_ok.findings);
    assert!(!r_py_ok.files[0].scanned);
    assert_eq!(r_py_ok.files[0].post_image_sha256.as_deref(), Some(sha256_hex(b"{\"v\":2}\n").as_str()));

    // 2. Python hostile twins: `exec(open(var).read())`, `eval(var)`, `pickle.load(f)`,
    // `marshal.loads(b)`, `yaml.load(s)` without safe loader, `yaml.unsafe_load(s)`.
    for (tag, py_code) in [
        ("exec", "def run(p):\n    exec(open(p).read())\n"),
        ("eval", "def run(expr):\n    return eval(expr)\n"),
        ("pickle", "import pickle\ndef load(f):\n    return pickle.load(f)\n"),
        ("marshal", "import marshal\ndef load(b):\n    return marshal.loads(b)\n"),
        ("yaml-nosafe", "import yaml\ndef load(s):\n    return yaml.load(s)\n"),
        ("yaml-unsafe", "import yaml\ndef load(s):\n    return yaml.unsafe_load(s)\n"),
    ] {
        let tmp = TempDir::new(&format!("r23-py-{tag}"));
        tmp.write("data/config.json", "{\"v\":1}\n");
        tmp.write("app/loader.py", py_code);
        let r = verify_root(&diff_cfg, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "R23 {tag} must block non-code clear: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "R23 {tag}: {:?}", r.findings);
    }

    // 3. Rust no-read external macros (`rusqlite::params!` and `wgpu::vertex_attr_array!`) at
    // locked checksums are NOT routes even with ident arguments -> non-code edit CLEARS.
    let diff_notes = format!(
        "diff --git a/docs/notes.txt b/docs/notes.txt\n{}--- a/docs/notes.txt\n+++ b/docs/notes.txt\n@@ -1 +1 @@\n-v1\n+v2\n",
        full_idx(b"v1\n")
    );
    let tmp_rs_ok = TempDir::new("r23-rs-noread");
    tmp_rs_ok.write(
        "Cargo.toml",
        "[package]\nname = \"r23_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nrusqlite = \"0.32.1\"\nwgpu = \"30.0.2\"\n",
    );
    tmp_rs_ok.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"r23_demo\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"rusqlite\"\nversion = \"0.32.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"7753b721174eb8ff87a9a0e799e2d7bc3749323e773db92e0984debb00019d6e\"\n\n[[package]]\nname = \"wgpu\"\nversion = \"30.0.2\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"146fc3d654250e6207921a66c87534c621bc886c70df83dcf466c1d66813810e\"\n",
    );
    tmp_rs_ok.write(
        "src/lib.rs",
        "pub fn q(a: i32, b: &str) { let _ = rusqlite::params![a, b]; let _ = wgpu::vertex_attr_array![0 => Float32x3]; }\n",
    );
    tmp_rs_ok.write("docs/notes.txt", "v1\n");
    let r_rs_ok = verify_root(&diff_notes, tmp_rs_ok.path());
    assert_eq!(r_rs_ok.verdict(), Verdict::Clear, "R23 rusqlite::params! + wgpu::vertex_attr_array! must clear: {:?}", r_rs_ok.findings);
    assert!(!r_rs_ok.files[0].scanned);

    // 4. Unlisted external macro with ident arg keeps R10 -> non-code edit gives `code_reach_unproven`.
    let tmp_rs_unlisted = TempDir::new("r23-rs-unlisted");
    tmp_rs_unlisted.write(
        "Cargo.toml",
        "[package]\nname = \"r23_bad\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nother_dep = \"1.0.0\"\n",
    );
    tmp_rs_unlisted.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"r23_bad\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"other_dep\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
    );
    tmp_rs_unlisted.write("src/lib.rs", "pub fn q(a: i32) { let _ = other_dep::gen_macro!(a); }\n");
    tmp_rs_unlisted.write("docs/notes.txt", "v1\n");
    let r_rs_bad = verify_root(&diff_notes, tmp_rs_unlisted.path());
    assert_eq!(r_rs_bad.verdict(), Verdict::Unknown, "{:?}", r_rs_bad.findings);
    assert!(has(&r_rs_bad, "code_reach_unproven"), "{:?}", r_rs_bad.findings);
}
