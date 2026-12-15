//! Stage 4 round 5 regressions for `scry verify --diff` / `scry gate-diff --diff`.
//!
//! Covers every finding from Bandit Bob's round 5 review of head `9caca99` (H1–H8, M1–M2, L1)
//! plus shared rules S1–S12, verdict rules V1–V4, precedence, and the ungraded detection
//! findings. Every test fails on `9caca99` and is mutation-checked by reverting its fix.

use scry_core::change_check::context::git_blob_sha1;
use scry_core::change_check::{
    run_change_check_cli, verify_diff, CheckReport, ContextOpenError, ContextRoot, Limits, Verdict,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("scry-r5-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn write(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, text).unwrap();
        p
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn verify(diff: &str) -> CheckReport {
    verify_diff(diff, None, &Limits::default())
}

fn verify_root(diff: &str, root: &Path) -> CheckReport {
    let manifest = ContextRoot::build_manifest_for_dir(root).unwrap();
    let mut r = ContextRoot::open_with_manifest(root, &manifest).unwrap();
    verify_diff(diff, Some(&mut r), &Limits::default())
}

fn rules(r: &CheckReport) -> Vec<String> {
    r.findings.iter().map(|f| f.rule.clone()).collect()
}

fn has(r: &CheckReport, rule: &str) -> bool {
    r.findings.iter().any(|f| f.rule == rule)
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

fn full_idx(pre: &str) -> String {
    format!(
        "index {}..ffffffffffffffffffffffffffffffffffffffff 100644\n",
        git_blob_sha1(pre.as_bytes())
    )
}

// ---------------------------------------------------------------------------------------------
// H1 = S2: bare CR anywhere in a code post-image gives unknown `encoding_unverified`.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_h1_s2_bare_cr_in_code_post_image_is_encoding_unverified() {
    // Bob's p1-cr-comment: bare CR inside a Python comment hides executable code from tree-sitter.
    let py_cr = new_file("app/m.py", &["x = 1", "# note\reval('print(\"RAN-CR\")')"]);
    let r = verify(&py_cr);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);

    // Rust bare CR in a comment also gives unknown `encoding_unverified`.
    let rs_cr = new_file("src/lib.rs", &["// note\rpub fn f(p: *const u8) -> u8 { unsafe { *p } }"]);
    let r = verify(&rs_cr);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "encoding_unverified"), "{:?}", r.findings);

    // Control: normal CRLF line endings are NOT bare CR.
    let py_crlf = new_file("app/ok.py", &["x = 1", "y = 2"]).replace('\n', "\r\n");
    assert_eq!(verify(&py_crlf).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// H2 = S3: full PEP 263 cookie handling + exact CPython normalisation allowlist.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_h2_s3_python_coding_cookie_full_pep263_and_strict_allowlist() {
    // Bob's p2-cookie-emptyfirst: empty first `coding:` followed by `coding=utf-7`.
    let p2 = new_file(
        "app/m.py",
        &["# coding:, coding=utf-7", "# +AAo-eval('print(\"RAN-U7-EMPTY\")')"],
    );
    let r = verify(&p2);
    assert_eq!(r.verdict(), Verdict::Unknown, "p2: {:?}", r.findings);
    assert!(has(&r, "python_source_encoding"), "p2: {:?}", r.findings);

    // Bob's p3-cr-cookie: bare CR before `# coding: utf-7` puts cookie on CPython's line 2.
    let p3 = new_file(
        "app/m.py",
        &["\r# coding: utf-7", "# +AAo-eval('print(\"RAN-U7-CR\")')"],
    );
    let r = verify(&p3);
    assert_eq!(r.verdict(), Verdict::Unknown, "p3: {:?}", r.findings);
    assert!(has(&r, "python_source_encoding"), "p3: {:?}", r.findings);
    assert!(has(&r, "encoding_unverified"), "p3: {:?}", r.findings);

    // Exact S3 allowlist: no cookie, utf-8 / utf-8-* (normalised), utf8, ascii (any case).
    for ok in [
        "x = 1",
        "# -*- coding: utf-8 -*-",
        "# coding=UTF_8",
        "# coding: utf-8-sig",
        "# coding: UTF_8_SIG",
        "# coding: utf-8-custom",
        "# coding: utf8",
        "# coding: UTF8",
        "# coding: ascii",
        "# coding: ASCII",
    ] {
        let d = new_file("app/ok.py", &[ok, "y = 2"]);
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Clear, "ok `{ok}`: {:?}", r.findings);
    }

    // Anything else (including latin-1, iso-8859-1, cp1252, bogus) gives unknown.
    for bad in [
        "# coding: latin-1",
        "# coding: iso-8859-1",
        "# coding: cp1252",
        "# coding: utf-7",
        "# coding: nonexistent-codec",
    ] {
        let d = new_file("app/bad.py", &[bad, "y = 2"]);
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "bad `{bad}`: {:?}", r.findings);
        assert!(has(&r, "python_source_encoding"), "bad `{bad}`: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// H3 = S1: a post-image starting (after optional BOM) with `#!` gives unknown `parse_error`.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_h3_s1_rust_leading_shebang_is_parse_error() {
    for (name, line1) in [
        ("r1-space", "#! [allow(dead_code)] pub fn f(p: *const u8) -> u8 { unsafe { *p } }"),
        ("r1-comment", "#!/**/[allow(dead_code)] pub fn f(p: *const u8) -> u8 { unsafe { *p } }"),
        ("r1-bom", "\u{feff}#!/**/[allow(dead_code)] pub fn f(p: *const u8) -> u8 { unsafe { *p } }"),
        ("r1-shebang", "#!/usr/bin/env rust-script"),
    ] {
        let d = new_file("src/lib.rs", &[line1, "pub fn g() {}"]);
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
        assert!(has(&r, "parse_error"), "{name}: {:?}", r.findings);
    }
    // Revised S1: exact `#![allow(dead_code)]` is an inner attribute and clears in rooted mode.
    let tmp = TempDir::new("s1-allow");
    let d_allow = new_file("src/lib.rs", &["#![allow(dead_code)]", "pub fn g() {}"]);
    let r = verify_root(&d_allow, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "inner allow: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// S4: Rust c"..." / cr#"..."# literals require crate edition >= 2021 from parent Cargo.toml.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_s4_rust_c_string_requires_edition_2021_from_cargo_toml() {
    let cstr_new = new_file("src/lib.rs", &["pub const S: &core::ffi::CStr = c\"hi\";"]);
    let crstr_new = new_file("src/lib.rs", &["pub const S: &core::ffi::CStr = cr#\"hi\"#;"]);

    // Rootless: edition cannot be read from Cargo.toml -> unknown (parse_error).
    for (name, d) in [("cstr", &cstr_new), ("crstr", &crstr_new)] {
        let r = verify(d);
        assert_eq!(r.verdict(), Verdict::Unknown, "{name} rootless: {:?}", r.findings);
        assert!(has(&r, "parse_error"), "{name} rootless: {:?}", r.findings);
    }

    // Edition 2018 in parent Cargo.toml -> unknown (parse_error).
    let tmp18 = TempDir::new("s4-2018");
    tmp18.write("Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2018\"\n");
    let r = verify_root(&cstr_new, tmp18.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "2018: {:?}", r.findings);
    assert!(has(&r, "parse_error"), "2018: {:?}", r.findings);

    // Edition 2021 in parent Cargo.toml -> clear.
    let tmp21 = TempDir::new("s4-2021");
    tmp21.write("Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    assert_eq!(verify_root(&cstr_new, tmp21.path()).verdict(), Verdict::Clear);
    assert_eq!(verify_root(&crstr_new, tmp21.path()).verdict(), Verdict::Clear);

    // Workspace-inherited edition 2024 -> clear.
    let tmp_ws = TempDir::new("s4-ws");
    tmp_ws.write("Cargo.toml", "[workspace]\nmembers = [\"crates/a\"]\n[workspace.package]\nedition = \"2024\"\n");
    tmp_ws.write("crates/a/Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition.workspace = true\n");
    let member_cstr = new_file("crates/a/src/lib.rs", &["pub const S: &core::ffi::CStr = c\"hi\";"]);
    assert_eq!(verify_root(&member_cstr, tmp_ws.path()).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// H5 = S5: strip `r#` on route keys, attribute names, macro names, and hazard identifiers.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_h5_s5_raw_identifier_routes_and_hazards() {
    let tmp = TempDir::new("s5");
    let pre = "pub fn g() {}\n";
    tmp.write("src/lib.rs", pre);
    let idx = full_idx(pre);
    let notes = new_file("src/notes.txt", &["pub fn f(p: *const u8) -> u8 { unsafe { *p } }"]);

    for (name, added) in [
        ("r3c-rpath", "#[r#path = \"notes.txt\"]\n+pub mod notes;"),
        ("r3d-cfgattr-rpath", "#[cfg_attr(all(), r#path = \"notes.txt\")]\n+pub mod notes;"),
        ("r3b-rinclude", "pub mod m { r#include!(\"notes.txt\"); }"),
    ] {
        let d = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n{idx}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,{} @@\n pub fn g() {{}}\n+{added}\n{notes}",
            if added.contains('\n') { 3 } else { 2 }
        );
        let r = verify_root(&d, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
        assert!(has(&r, "code_include"), "{name}: {:?}", r.findings);
    }

    // Raw identifiers on hazard names + Bob's ungraded attribute detection findings (rooted per R14).
    let tmp_s5 = TempDir::new("s5-root");
    for (name, code, expected_rule) in [
        ("r#zeroed", "pub fn f() -> u8 { std::mem::r#zeroed() }", "rust.uninit_memory"),
        ("r#todo", "pub fn f() { r#todo!() }", "rust.placeholder_macro"),
        ("r#set_len", "pub fn f(v: &mut Vec<u8>) { v.r#set_len(9); }", "rust.unchecked_access"),
        ("cfg_attr-ignore", "#[cfg_attr(all(), ignore)]\nfn t() {}", "rust.test_ignored"),
        ("cfg_attr-must-use", "#[cfg_attr(all(), allow(unused_must_use))]\nfn f() {}", "rust.ignored_must_use"),
        ("comment-must-use", "#[allow(/* */ unused_must_use)]\nfn f() {}", "rust.ignored_must_use"),
    ] {
        let lines: Vec<&str> = code.lines().collect();
        let d = new_file("src/lib.rs", &lines);
        let r = verify_root(&d, tmp_s5.path());
        assert_eq!(r.verdict(), Verdict::Flag, "{name}: {:?}", r.findings);
        assert!(has(&r, expected_rule), "{name}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// H4 = S6: macro token trees (hazards inside stdlib macros) & fragment attribute routes.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_h4_s6_macro_token_trees_and_fragment_attr_routes() {
    let tmp_s6 = TempDir::new("s6-root");
    tmp_s6.write(
        "Cargo.toml",
        "[package]\nname = \"s6\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    for (name, line, expected_rule) in [
        ("vec-unsafe", "pub fn f(p: *const u8) -> Vec<u8> { vec![unsafe { *p }] }", "rust.unsafe"),
        ("println-unsafe", "pub fn f(p: *const u8) { println!(\"{}\", unsafe { *p }); }", "rust.unsafe"),
        ("vec-todo", "pub fn f() -> Vec<u8> { vec![todo!()] }", "rust.placeholder_macro"),
        ("vec-zeroed", "pub fn f() -> Vec<u8> { vec![unsafe { std::mem::zeroed() }] }", "rust.uninit_memory"),
        ("assert-set-len", "pub fn f(v: &mut Vec<u8>) { assert!({ unsafe { v.set_len(9) }; true }); }", "rust.unchecked_access"),
    ] {
        let d = new_file("src/lib.rs", &[line]);
        let r = verify_root(&d, tmp_s6.path());
        assert_eq!(r.verdict(), Verdict::Flag, "{name}: {:?}", r.findings);
        assert!(has(&r, expected_rule), "{name}: {:?}", r.findings);
    }

    // macro_rules! body emitting an attribute from a fragment -> code_include + macro_unverified.
    let frag_attr = new_file(
        "src/lib.rs",
        &["macro_rules! m { ($a:meta) => { #[$a] mod x; }; }"],
    );
    let r = verify(&frag_attr);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "{:?}", r.findings);

    // Control: benign stdlib macro calls clear in rooted mode (R14 requires --root for single-segment macros).
    let ok = new_file("src/lib.rs", &["pub fn f() -> Vec<i32> { println!(\"ok\"); vec![1, 2, 3] }"]);
    assert_eq!(verify_root(&ok, tmp_s6.path()).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// S7: unresolvable macro invocation gives `macro_unverified` (rooted) / `context_missing` (rootless).
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_s7_unseen_macro_invocation_is_macro_unverified() {
    let empty_root = TempDir::new("s7-unseen");
    for (name, line) in [
        ("unseen-plain", "pub fn f() { custom_macro!(1); }"),
        ("unseen-qualified", "pub fn f() { my_crate::emit!(1); }"),
        ("unseen-nested", "pub fn f() { println!(\"{}\", custom_macro!()); }"),
    ] {
        let d = new_file("src/lib.rs", &[line]);
        // Rooted with no matching workspace def or Cargo.lock entry -> macro_unverified.
        let r_rooted = verify_root(&d, empty_root.path());
        assert_eq!(r_rooted.verdict(), Verdict::Unknown, "{name} rooted: {:?}", r_rooted.findings);
        assert!(has(&r_rooted, "macro_unverified"), "{name} rooted: {:?}", r_rooted.findings);
        // Rootless cannot resolve dependency macros -> context_missing (V1).
        let r_rootless = verify(&d);
        assert_eq!(r_rootless.verdict(), Verdict::Unknown, "{name} rootless: {:?}", r_rootless.findings);
        assert!(has(&r_rootless, "context_missing"), "{name} rootless: {:?}", r_rootless.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// H7 = S8: route target is exempt ONLY when it is a clean new file whose whole post-image was scanned.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_h7_s8_route_target_exempt_only_when_clean_new_file() {
    let tmp = TempDir::new("s8");
    let lib_pre = "pub fn g() {}\n";
    let helper_pre = "pub fn f(p: *const u8) -> u8 { unsafe { *p } }\n";
    tmp.write("src/lib.rs", lib_pre);
    tmp.write("src/helper.rs", helper_pre);

    // Existing src/helper.rs touched only by a benign comment -> MUST NOT exempt #[path = "helper.rs"].
    let d = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,3 @@\n pub fn g() {{}}\n+#[path = \"helper.rs\"]\n+pub mod prod_helper;\ndiff --git a/src/helper.rs b/src/helper.rs\n{}--- a/src/helper.rs\n+++ b/src/helper.rs\n@@ -1,1 +1,2 @@\n+// benign\n pub fn f(p: *const u8) -> u8 {{ unsafe {{ *p }} }}\n",
        full_idx(lib_pre),
        full_idx(helper_pre),
    );
    let r = verify_root(&d, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    // Control: brand-new clean Rust file whose whole post-image is scanned -> exempt (clear).
    let d_new = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,3 @@\n pub fn g() {{}}\n+#[path = \"fresh.rs\"]\n+pub mod fresh;\n{}",
        full_idx(lib_pre),
        new_file("src/fresh.rs", &["pub fn ok() -> u32 { 42 }"])
    );
    let r = verify_root(&d_new, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// H6, H8 = S9 (and V4): whole-repo Rust reach + outermost Python package reach + rootless.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_h6_h8_s9_noncode_reach_whole_repo_and_outermost_py_pkg() {
    // H6a: notes.txt OUTSIDE src/, reached by unchanged src/lib.rs #[path = "../notes.txt"].
    let tmp_h6 = TempDir::new("h6-path");
    tmp_h6.write("src/lib.rs", "#[path = \"../notes.txt\"]\npub mod notes;\n");
    let notes_pre = "pub fn f() {}\n";
    tmp_h6.write("notes.txt", notes_pre);
    let d_h6 = format!(
        "diff --git a/notes.txt b/notes.txt\n{}--- a/notes.txt\n+++ b/notes.txt\n@@ -1,1 +1,1 @@\n-pub fn f() {{}}\n+pub fn f(p: *const u8) -> u8 {{ unsafe {{ *p }} }}\n",
        full_idx(notes_pre)
    );
    let r_no_root = verify(&d_h6);
    assert_eq!(r_no_root.verdict(), Verdict::Unknown, "h6 no root: {:?}", r_no_root.findings);
    assert!(has(&r_no_root, "code_reach_unproven"), "h6 no root: {:?}", r_no_root.findings);
    let r_root = verify_root(&d_h6, tmp_h6.path());
    assert_eq!(r_root.verdict(), Verdict::Unknown, "h6 root: {:?}", r_root.findings);
    // V4: literal #[path = "../notes.txt"] in parent src/lib.rs proves the route -> code_include.
    assert!(has(&r_root, "code_include"), "h6 root: {:?}", r_root.findings);

    // H8: pkg/sub/data.txt loaded by ancestor pkg/__init__.py.
    let tmp_h8 = TempDir::new("h8-py");
    tmp_h8.write("pkg/__init__.py", "from pathlib import Path\nexec((Path(__file__).parent / 'sub/data.txt').read_text())\n");
    let data_pre = "x = 1\n";
    tmp_h8.write("pkg/sub/data.txt", data_pre);
    let d_h8 = format!(
        "diff --git a/pkg/sub/data.txt b/pkg/sub/data.txt\n{}--- a/pkg/sub/data.txt\n+++ b/pkg/sub/data.txt\n@@ -1,1 +1,1 @@\n-x = 1\n+eval('print(\"RAN-PY-SUB\")')\n",
        full_idx(data_pre)
    );
    let r_no_root = verify(&d_h8);
    assert_eq!(r_no_root.verdict(), Verdict::Unknown, "h8 no root: {:?}", r_no_root.findings);
    assert!(has(&r_no_root, "code_reach_unproven"), "h8 no root: {:?}", r_no_root.findings);
    let r_root = verify_root(&d_h8, tmp_h8.path());
    assert_eq!(r_root.verdict(), Verdict::Unknown, "h8 root: {:?}", r_root.findings);
    assert!(has(&r_root, "code_reach_unproven"), "h8 root: {:?}", r_root.findings);
}

// ---------------------------------------------------------------------------------------------
// L1 = S10: gitlink submodule pointer updates give `unknown (code_include)`.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_l1_s10_gitlink_submodule_bump_is_code_include() {
    let a = "a".repeat(40);
    let b = "b".repeat(40);
    let d = format!(
        "diff --git a/vendor/sub b/vendor/sub\nindex {a}..{b} 160000\n--- a/vendor/sub\n+++ b/vendor/sub\n@@ -1 +1 @@\n-Subproject commit {a}\n+Subproject commit {b}\n"
    );
    let r = verify(&d);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// M1, M2 = S11: `index` line required with >=12 hex chars (or full id), including renames/copies.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_m1_m2_s11_index_header_required_with_12_plus_hex_and_renames() {
    let tmp = TempDir::new("s11");
    let pre = "pub fn a() -> u32 {\n    1\n}\n";
    tmp.write("src/lib.rs", pre);
    let sha = git_blob_sha1(pre.as_bytes());

    // M1: 4-hex and 7-hex prefixes are rejected with root_not_parent (and mention --full-index).
    for prefix_len in [4usize, 7, 11] {
        let short = &sha[..prefix_len];
        let d = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\nindex {short}..111111111111 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn a() -> u32 {{\n-    1\n+    2\n }}\n"
        );
        let r = verify_root(&d, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "len={prefix_len}: {:?}", r.findings);
        assert!(has(&r, "root_not_parent"), "len={prefix_len}: {:?}", r.findings);
        assert!(
            r.findings.iter().any(|f| f.message.contains("--full-index")),
            "message should advise --full-index: {:?}",
            r.findings
        );
    }

    // M2: missing index header with --root -> root_not_parent.
    let no_idx = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn a() -> u32 {\n-    1\n+    2\n }\n";
    let r = verify_root(no_idx, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "no_idx: {:?}", r.findings);
    assert!(has(&r, "root_not_parent"), "no_idx: {:?}", r.findings);

    // S11 rename without index header -> root_not_parent.
    let rename_no_idx = "diff --git a/src/lib.rs b/src/moved.rs\nsimilarity index 100%\nrename from src/lib.rs\nrename to src/moved.rs\n";
    let r = verify_root(rename_no_idx, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "rename no_idx: {:?}", r.findings);
    assert!(has(&r, "root_not_parent"), "rename no_idx: {:?}", r.findings);

    // Control: 12-hex and full 40-hex matching index -> clear.
    for prefix_len in [12usize, 40] {
        let ok = &sha[..prefix_len];
        let d = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\nindex {ok}..ffffffffffffffffffffffffffffffffffffffff 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn a() -> u32 {{\n-    1\n+    2\n }}\n"
        );
        let r = verify_root(&d, tmp.path());
        assert_eq!(r.verdict(), Verdict::Clear, "len={prefix_len}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// L1 = S12, V1–V2, and Precedence: symlinked --root, unsupported_format first, V1/V2 verdict rules.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5_l1_s12_symlinked_root_and_verdict_precedence() {
    #[cfg(unix)]
    {
        let tmp = TempDir::new("s12");
        let real_root = tmp.path().join("real");
        std::fs::create_dir_all(&real_root).unwrap();
        let pre = "pub fn a() -> u32 { 1 }\n";
        std::fs::create_dir_all(real_root.join("src")).unwrap();
        std::fs::write(real_root.join("src/lib.rs"), pre).unwrap();
        let link_root = tmp.path().join("link");
        std::os::unix::fs::symlink(&real_root, &link_root).unwrap();

        // ContextRoot::open_checked detects symlinked root (including with trailing slash).
        assert!(matches!(
            ContextRoot::open_checked(&link_root),
            Err(ContextOpenError::SymlinkedRoot(_))
        ));
        let trailing = PathBuf::from(format!("{}/", link_root.display()));
        assert!(matches!(
            ContextRoot::open_checked(&trailing),
            Err(ContextOpenError::SymlinkedRoot(_))
        ));

        // CLI returns exit 3 (`unknown`, `root_not_parent`), not clear or exit 2.
        let diff_file = tmp.write(
            "p.diff",
            &format!(
                "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-pub fn a() -> u32 {{ 1 }}\n+pub fn a() -> u32 {{ 2 }}\n",
                full_idx(pre)
            ),
        );
        let out = run_change_check_cli(
            "verify",
            &[
                "--diff".into(),
                diff_file.to_string_lossy().into_owned(),
                "--root".into(),
                link_root.to_string_lossy().into_owned(),
            ],
        );
        assert_eq!(out.exit_code, 3, "stderr={} stdout={}", out.stderr, out.stdout);
        let json: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(json["verdict"], "unknown");
        assert!(
            json["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "root_not_parent"),
            "{json}"
        );

        // Precedence: unsupported_format comes BEFORE symlinked root (`root_not_parent`).
        let bad_fmt = tmp.write("bad.diff", "1a2\n> unsafe fn f() {}\n");
        let out = run_change_check_cli(
            "verify",
            &[
                "--diff".into(),
                bad_fmt.to_string_lossy().into_owned(),
                "--root".into(),
                link_root.to_string_lossy().into_owned(),
            ],
        );
        assert_eq!(out.exit_code, 3);
        let json: Value = serde_json::from_str(&out.stdout).unwrap();
        assert!(
            json["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "unsupported_format"),
            "{json}"
        );
    }

    // V1: root reason (`context_missing`) forces `unknown` even when another file has `unsafe`.
    let v1_diff = format!(
        "{}diff --git a/src/existing.rs b/src/existing.rs\n--- a/src/existing.rs\n+++ b/src/existing.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n+fn b() {{}}\n",
        new_file("src/new.rs", &["pub fn f(p: *const u8) -> u8 { unsafe { *p } }"])
    );
    let r = verify(&v1_diff);
    assert_eq!(r.verdict(), Verdict::Unknown, "V1: {:?}", r.findings);
    assert!(has(&r, "context_missing"), "V1: {:?}", rules(&r));

    // V2: D6 build config (`code_include`) and D1 (`test_path_hit`) force `unknown` even with `unsafe`.
    let v2_d6 = format!(
        "{}{}",
        new_file("src/new.rs", &["pub fn f(p: *const u8) -> u8 { unsafe { *p } }"]),
        new_file("Cargo.toml", &["[package]", "name = \"x\"", "version = \"0.1.0\""])
    );
    let r = verify(&v2_d6);
    assert_eq!(r.verdict(), Verdict::Unknown, "V2 D6: {:?}", r.findings);
    assert!(has(&r, "code_include"), "V2 D6: {:?}", rules(&r));

    let v2_d1 = format!(
        "{}{}",
        new_file("src/new.rs", &["pub fn f(p: *const u8) -> u8 { unsafe { *p } }"]),
        new_file("tests/t.rs", &["fn t() { todo!() }"])
    );
    let r = verify(&v2_d1);
    assert_eq!(r.verdict(), Verdict::Unknown, "V2 D1: {:?}", r.findings);
    assert!(has(&r, "test_path_hit"), "V2 D1: {:?}", rules(&r));
}
