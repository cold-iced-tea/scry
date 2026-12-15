//! Stage 4 round 4 regressions for `scry verify --diff` / `scry gate-diff --diff`.
//!
//! Every diff here is one of the inputs from Bandit Bob's round 4 adversarial review of head
//! 458e289 (7 High, 1 Medium, 1 Low) plus D6/D7 controls. Every High/Medium regression fails on
//! 458e289; the L1 tests pin each alternate-start branch and the overflow cap so mutating any
//! one of them fails its test.
//!
//! Uses only the public API that existed at 458e289 so it can be run directly against that head
//! to confirm pre-fix failures.

use scry_core::change_check::context::git_blob_sha1;
use scry_core::change_check::{
    gate_diff, verify_diff, CheckReport, ContextRoot, Limits, Verdict, WardsSource,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("scry-r4-{tag}-{}-{n}", std::process::id()));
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

const U: &str = "pub fn f(p: *const u8) -> u8 { unsafe { *p } }";

fn wards_exit() -> WardsSource {
    WardsSource::Explicit(
        "[[forbidden_pattern]]\nscope = \"src\"\nextensions = [\"rs\"]\ncontains = \"std::process::exit\"\n"
            .into(),
    )
}

fn no_git() -> Limits {
    Limits {
        git: None,
        ..Limits::default()
    }
}

fn verify(diff: &str) -> CheckReport {
    verify_diff(diff, None, &Limits::default())
}

fn inject_full_index(diff: &str, root: &Path) -> String {
    let mut out = String::with_capacity(diff.len() + 128);
    let lines: Vec<&str> = diff.split_inclusive('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        out.push_str(line);
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let next_is_index = lines.get(i + 1).is_some_and(|l| l.starts_with("index "));
            let next_is_new = lines.get(i + 1).is_some_and(|l| l.starts_with("new file mode "));
            if !next_is_index && !next_is_new {
                if let Some(a_tok) = rest.split_whitespace().next() {
                    let rel = a_tok.split_once('/').map(|(_, r)| r).unwrap_or(a_tok);
                    if let Ok(bytes) = std::fs::read(root.join(rel)) {
                        out.push_str(&format!(
                            "index {}..ffffffffffffffffffffffffffffffffffffffff 100644\n",
                            git_blob_sha1(&bytes)
                        ));
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn verify_root(diff: &str, root: &Path) -> CheckReport {
    let diff = inject_full_index(diff, root);
    let manifest = ContextRoot::build_manifest_for_dir(root).unwrap();
    let mut r = ContextRoot::open_with_manifest(root, &manifest).unwrap();
    verify_diff(&diff, Some(&mut r), &Limits::default())
}

fn gate(diff: &str, wards: &WardsSource) -> CheckReport {
    gate_diff(diff, None, wards, &Limits::default()).unwrap()
}

fn rules(r: &CheckReport) -> Vec<String> {
    r.findings.iter().map(|f| f.rule.clone()).collect()
}

fn has(r: &CheckReport, rule: &str) -> bool {
    rules(r).iter().any(|x| x == rule)
}

fn assert_not_clear(diff: &str, what: &str) {
    let r = verify(diff);
    assert_ne!(r.verdict(), Verdict::Clear, "{what}: {:?}", r.findings);
    let r = verify_diff(diff, None, &no_git());
    assert_ne!(r.verdict(), Verdict::Clear, "{what} (no git): {:?}", r.findings);
}

fn new_file(path: &str, lines: &[&str]) -> String {
    let mut s = format!(
        "diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{} @@\n",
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
// H1 (A-H1 / B-F1): Python f-strings and t-strings lex replacement fields as code.
// ---------------------------------------------------------------------------------------------

#[test]
fn r4h1_python_fstring_and_tstring_fields_are_scanned() {
    // New-file f-string, raw f-string, 3.14 t-string, triple-quoted f-string, subprocess shell=True.
    let cases = [
        ("f-string", new_file("app/f.py", &["import os", "x = f\"{os.system('echo FSTR')}\""])),
        ("rf-string", new_file("app/f.py", &["import os", "x = rf\"{os.system('echo FSTR')}\""])),
        (
            "nested f-string",
            new_file("app/f.py", &["import os", "x = f'''{f'{os.system(\"id\")}'}'''"]),
        ),
        (
            "multiline field",
            new_file("app/f.py", &["import os", "x = f\"{", "    os.system('id')", "}\""]),
        ),
        (
            "backslash before brace",
            new_file("app/f.py", &["import os", "x = f\"\\{os.system('id')}\""]),
        ),
    ];
    for (name, diff) in &cases {
        let r = verify(diff);
        assert_eq!(r.verdict(), Verdict::Flag, "{name}: {:?}", r.findings);
        assert!(has(&r, "py.os_system"), "{name}: {:?}", r.findings);
    }

    // Python 3.14 t-string: tree-sitter-python 0.25 parses the interpolation field -> py.os_system.
    let tstr = new_file("app/f.py", &["import os", "x = t\"{os.system('echo FSTR')}\""]);
    let r = verify(&tstr);
    assert_eq!(r.verdict(), Verdict::Flag, "t-string: {:?}", r.findings);
    assert!(has(&r, "py.os_system"), "{:?}", r.findings);

    let sp = new_file(
        "app/f.py",
        &["import subprocess", "x = f\"{subprocess.run('echo SP', shell=True)}\""],
    );
    let r = verify(&sp);
    assert_eq!(r.verdict(), Verdict::Flag, "shell=True in f-string: {:?}", r.findings);
    assert!(has(&r, "py.shell_true"), "{:?}", r.findings);

    // Full-width non-ASCII in f-string replacement field counts as code (D7).
    let fw = new_file("app/f.py", &["import os", "x = f\"{ｏｓ.ｓｙｓｔｅｍ('echo FW')}\""]);
    let r = verify(&fw);
    assert_eq!(r.verdict(), Verdict::Unknown, "full-width f-string: {:?}", r.findings);
    assert!(has(&r, "python_non_ascii_code"), "{:?}", r.findings);

    // Modified file with --root (on 458e289 --root turned this from flag into clear).
    let tmp = TempDir::new("h1-root");
    tmp.write("app/run.py", "import os\n");
    let fs_mod = "diff --git a/app/run.py b/app/run.py\n--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,2 @@\n import os\n+x = f\"{os.system('echo FSTR')}\"\n";
    let r = verify_root(fs_mod, tmp.path());
    assert_eq!(r.verdict(), Verdict::Flag, "fs_mod with --root: {:?}", r.findings);
    assert!(has(&r, "py.os_system"), "{:?}", r.findings);

    // Unmatched `}` in f-string literal -> parse_error -> unknown.
    let bad = new_file("app/f.py", &["x = f\"hello } world\""]);
    let r = verify(&bad);
    assert_eq!(r.verdict(), Verdict::Unknown, "unmatched brace: {:?}", r.findings);
    assert!(has(&r, "parse_error"), "{:?}", r.findings);

    // Control: benign f-string stays clear.
    let ok = new_file("app/f.py", &["name = 'world'", "x = f\"hello {name}\""]);
    let r = verify(&ok);
    assert_eq!(r.verdict(), Verdict::Clear, "benign f-string: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// H2 (A-H2): Rust raw-string prefix counts only at a Rust identifier boundary (Unicode XID).
// ---------------------------------------------------------------------------------------------

#[test]
fn r4h2_rust_unicode_ident_before_r_quote_is_not_raw_string() {
    let rs_uniprefix_new = new_file(
        "src/lib.rs",
        &[
            "macro_rules! m { ($($t:tt)*) => {} }",
            "m!(ér\"\\\"x\");",
            &format!("{U} const _S: &str = \""),
            "\";",
        ],
    );
    let r = verify(&rs_uniprefix_new);
    assert_eq!(r.verdict(), Verdict::Unknown, "rs_uniprefix_new: {:?}", r.findings);
    assert!(has(&r, "macro_unverified") && has(&r, "rust.unsafe"), "{:?}", r.findings);

    // Variant hiding include!("notes.txt").
    let rs_uniprefix_inc = new_file(
        "src/lib.rs",
        &[
            "macro_rules! m { ($($t:tt)*) => {} }",
            "m!(ér\"\\\"x\");",
            "include!(\"notes.txt\"); const _S: &str = \"",
            "\";",
        ],
    );
    let r = verify(&rs_uniprefix_inc);
    assert_eq!(r.verdict(), Verdict::Unknown, "rs_uniprefix_inc: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    // Modified file with --root (on 458e289 --root turned this from flag into clear).
    let tmp = TempDir::new("h2-root");
    tmp.write("src/lib.rs", "macro_rules! m { ($($t:tt)*) => {} }\n");
    let rs_mod = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,4 @@\n macro_rules! m {{ ($($t:tt)*) => {{}} }}\n+m!(ér\"\\\"x\");\n+{U} const _S: &str = \"\n+\";\n"
    );
    let r = verify_root(&rs_mod, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "rs_uniprefix_mod with --root: {:?}", r.findings);
    assert!(has(&r, "macro_unverified") && has(&r, "rust.unsafe"), "{:?}", r.findings);

    // br and cr prefixes after Unicode ident, and combining mark before r".
    for pfx in ["ébr", "écr", "e\u{0301}r"] {
        let d = new_file(
            "src/lib.rs",
            &[
                "macro_rules! m { ($($t:tt)*) => {} }",
                &format!("m!({pfx}\"\\\"x\");"),
                &format!("{U} const _S: &str = \""),
                "\";",
            ],
        );
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "prefix {pfx}: {:?}", r.findings);
        assert!(has(&r, "macro_unverified") && has(&r, "rust.unsafe"), "prefix {pfx}: {:?}", r.findings);
        assert!(has(&r, "rust.unsafe"), "prefix {pfx}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// H3 (B-F2 / D7): Multi-line #[path] and cfg_attr(..., path = ...) routes.
// ---------------------------------------------------------------------------------------------

#[test]
fn r4h3_multiline_path_and_cfg_attr_routes_are_code_include() {
    let tmp = TempDir::new("h3");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let notes = new_file("src/notes.txt", &[U]);
    let ml_path = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,4 @@\n fn a() {{}}\n+#[\n+path = \"notes.txt\"]\n+pub mod notes;\n{notes}"
    );
    assert_not_clear(&ml_path, "ml_path no root");
    let r = verify_root(&ml_path, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "ml_path: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    assert_eq!(gate(&ml_path, &wards_exit()).verdict(), Verdict::Unknown);

    let ml_cfg_attr = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,4 @@\n fn a() {{}}\n+#[cfg_attr(all(),\n+    path = \"notes.txt\")]\n+pub mod notes;\n{notes}"
    );
    assert_not_clear(&ml_cfg_attr, "ml_cfg_attr no root");
    let r = verify_root(&ml_cfg_attr, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "ml_cfg_attr: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    assert_eq!(gate(&ml_cfg_attr, &wards_exit()).verdict(), Verdict::Unknown);

    // Clean new-file variants.
    let ml_new_path = format!(
        "{}{notes}",
        new_file("src/lib.rs", &["#[", "path = \"notes.txt\"]", "pub mod notes;"])
    );
    let r = verify(&ml_new_path);
    assert_eq!(r.verdict(), Verdict::Unknown, "ml_new_path: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    let ml_new_cfg = format!(
        "{}{notes}",
        new_file("src/lib.rs", &["#[cfg_attr(all(),", "    path = \"notes.txt\")]", "pub mod notes;"])
    );
    let r = verify(&ml_new_cfg);
    assert_eq!(r.verdict(), Verdict::Unknown, "ml_new_cfg: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// H4 (B-F3 / D7): Each route target is bound to its own AST node, never a comment or variable.
// ---------------------------------------------------------------------------------------------

#[test]
fn r4h4_route_target_is_bound_to_its_own_token_span() {
    let tmp = TempDir::new("h4");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let notes = new_file("src/notes.txt", &[U]);
    let notes_md = new_file("src/notes.md", &[U]);
    let ok_rs = new_file("src/ok.rs", &["pub fn ok() {}"]);

    let lit_comment_path = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n+/* path \"ok.rs\" */ #[path = \"notes.txt\"] pub mod notes;\n{notes}{ok_rs}"
    );
    let r = verify_root(&lit_comment_path, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "lit_comment_path: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    let lit_ident_include = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n+const INC: () = {{ let include_dir = \"ok.rs\"; let _ = include_dir; }}; include!(\"notes.md\");\n{notes_md}{ok_rs}"
    );
    let r = verify_root(&lit_ident_include, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "lit_ident_include: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    // Two routes on one line: ok.rs does not exempt notes.txt.
    let two_routes = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n+#[path = \"ok.rs\"] pub mod ok; #[path = \"notes.txt\"] pub mod notes;\n{notes}{ok_rs}"
    );
    let r = verify_root(&two_routes, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "two_routes: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    // Control: a clean route to a scanned .rs file in the same diff stays clear.
    let clean_route = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n+#[path = \"ok.rs\"] pub mod ok;\n{ok_rs}"
    );
    let r = verify_root(&clean_route, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "clean_route: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// H5 (B-F4 / D7): Context-line routes and unseen tree routes to non-code files.
// ---------------------------------------------------------------------------------------------

#[test]
fn r4h5_context_line_and_unseen_tree_routes_are_not_clear() {
    let tmp = TempDir::new("h5-ctx");
    tmp.write("src/lib.rs", "fn a() {}\n#[path = \"notes.txt\"] pub mod notes;\n");
    tmp.write("src/notes.txt", "pub fn g() {}\n");

    // Visible context line route: unknown both without and with --root.
    let ctx_path_ctxline = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n fn a() {{}}\n #[path = \"notes.txt\"] pub mod notes;\n+fn b() {{}}\ndiff --git a/src/notes.txt b/src/notes.txt\n--- a/src/notes.txt\n+++ b/src/notes.txt\n@@ -1,1 +1,2 @@\n pub fn g() {{}}\n+{U}\n"
    );
    let r = verify(&ctx_path_ctxline);
    assert_eq!(r.verdict(), Verdict::Unknown, "ctx_path_ctxline no root: {:?}", r.findings);
    assert!(has(&r, "context_missing") || has(&r, "code_reach_unproven"), "{:?}", r.findings);
    let r = verify_root(&ctx_path_ctxline, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "ctx_path_ctxline with root: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    // Unseen route (only src/notes.txt in the diff): unknown both without and with --root.
    let ctx_path_in_hunk = format!(
        "diff --git a/src/notes.txt b/src/notes.txt\n--- a/src/notes.txt\n+++ b/src/notes.txt\n@@ -1,1 +1,2 @@\n pub fn g() {{}}\n+{U}\n"
    );
    let r = verify(&ctx_path_in_hunk);
    assert_eq!(r.verdict(), Verdict::Unknown, "ctx_path_in_hunk no root: {:?}", r.findings);
    assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
    let r = verify_root(&ctx_path_in_hunk, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "ctx_path_in_hunk with root: {:?}", r.findings);
    // V4: literal #[path = "notes.txt"] in parent src/lib.rs proves the route -> code_include.
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    // Control: with --root proving no mod/path/include/build route reaches top-level README.md -> clear.
    let clean_tmp = TempDir::new("h5-clean");
    clean_tmp.write("src/lib.rs", "pub fn a() {}\n");
    clean_tmp.write("README.md", "just a note\n");
    let clean_notes = "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,2 @@\n just a note\n+another note\n";
    let r = verify_root(clean_notes, clean_tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "disproven reach in root: {:?}", r.findings);

    // Python package non-code file without --root (sibling .py in diff) -> code_reach_unproven.
    let py_pkg = format!(
        "{}{}",
        new_file("pkg/app.py", &["x = 1"]),
        new_file("pkg/data.txt", &["some data"])
    );
    let r = verify(&py_pkg);
    assert_eq!(r.verdict(), Verdict::Unknown, "py_pkg no root: {:?}", r.findings);
    assert!(has(&r, "code_reach_unproven"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// H6 (B-F5 / D6): Any build configuration change gives unknown (code_include).
// ---------------------------------------------------------------------------------------------

#[test]
fn r4h6_d6_build_config_files_are_code_include() {
    // Bob's wrap_txt.diff: .cargo/config.toml pointing rustc-wrapper at tools/wrap.txt.
    let wrap_txt = format!(
        "{}diff --git a/tools/wrap.txt b/tools/wrap.txt\nnew file mode 100755\nindex 0000000..1111111\n--- /dev/null\n+++ b/tools/wrap.txt\n@@ -0,0 +1,4 @@\n+#!/usr/bin/env python3\n+import os, sys\n+os.system('echo WRAPPER-RAN 1>&2')\n+os.execvp(sys.argv[1], sys.argv[1:])\n",
        new_file(".cargo/config.toml", &["[build]", "rustc-wrapper = \"tools/wrap.txt\""])
    );
    let r = verify(&wrap_txt);
    assert_eq!(r.verdict(), Verdict::Unknown, "wrap_txt: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    assert_eq!(gate(&wrap_txt, &wards_exit()).verdict(), Verdict::Unknown);

    // Every D6 build-config file, even with benign content.
    let d6_files = [
        ("Cargo.toml", &["[features]", "default = []"][..]),
        (".cargo/config", &["[build]"]),
        (".cargo/config.toml", &["[build]", "rustflags = [\"--cfg\", \"test\"]"]),
        ("build.rs", &["fn main() {}"]),
        ("rust-toolchain", &["stable"]),
        ("rust-toolchain.toml", &["[toolchain]", "channel = \"stable\""]),
        ("pyproject.toml", &["[build-system]", "backend-path = [\".\"]"]),
        ("setup.py", &["x = 1"]),
        ("setup.cfg", &["[metadata]", "name = foo"]),
        ("site-packages/evil.pth", &["import os"]),
        ("sitecustomize.py", &["x = 1"]),
        ("usercustomize.py", &["x = 1"]),
    ];
    for (path, lines) in d6_files {
        let d = new_file(path, lines);
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "D6 {path}: {:?}", r.findings);
        assert!(has(&r, "code_include"), "D6 {path}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// H7 (B-F6): Unproven Python encoding (UTF-7 / ESC outside hunk) -> python_encoding_unproven.
// ---------------------------------------------------------------------------------------------

#[test]
fn r4h7_python_encoding_cookie_from_full_post_image() {
    // Bob's utf7h.diff with full-index (S11: >=12 hex chars required).
    let utf7_pre = "# -*- coding: utf-7 -*-\nimport os\na = 1\nb = 2\nc = 3\nd = 4\n";
    let utf7_sha = git_blob_sha1(utf7_pre.as_bytes());
    let utf7h = format!(
        "diff --git i/app/m.py w/app/m.py\nindex {utf7_sha}..1bc583e000000000000000000000000000000000 100644\n--- i/app/m.py\n+++ w/app/m.py\n@@ -4,3 +4,4 @@ a = 1\n b = 2\n c = 3\n d = 4\n+#+AAo-os.sys+AHQ-em('echo RAN-UTF7')\n"
    );
    // Without --root: edit to existing file is unknown (context_missing).
    let r = verify(&utf7h);
    assert_eq!(r.verdict(), Verdict::Unknown, "utf7h no root: {:?}", r.findings);
    assert!(has(&r, "context_missing"), "{:?}", r.findings);
    assert_not_clear(&utf7h, "utf7h");

    // With --root holding the UTF-7 cookie on line 1 (matching blob): python_source_encoding.
    let tmp_utf7 = TempDir::new("h7-utf7");
    tmp_utf7.write("app/m.py", utf7_pre);
    let r = verify_root(&utf7h, tmp_utf7.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "utf7h with utf7 root: {:?}", r.findings);
    assert!(has(&r, "python_source_encoding"), "{:?}", r.findings);

    // With --root holding a plain UTF-8 file (no index mismatch): lines 1-2 proven UTF-8 -> clear.
    let utf7h_no_idx = "diff --git a/app/m.py b/app/m.py\n--- a/app/m.py\n+++ b/app/m.py\n@@ -4,3 +4,4 @@ a = 1\n b = 2\n c = 3\n d = 4\n+#+AAo-os.sys+AHQ-em('echo RAN-UTF7')\n";
    let tmp_utf8 = TempDir::new("h7-utf8");
    tmp_utf8.write("app/m.py", "# plain utf-8\nimport os\na = 1\nb = 2\nc = 3\nd = 4\n");
    let r = verify_root(utf7h_no_idx, tmp_utf8.path());
    assert_eq!(r.verdict(), Verdict::Clear, "utf7h with utf8 root: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// M1 (B-F7): Wrong --root blob mismatch -> ignore root and emit root_not_parent.
// ---------------------------------------------------------------------------------------------

#[test]
fn r4m1_wrong_root_blob_mismatch_is_root_not_parent() {
    // Bob's wr.diff with full-index (S11: >=12 hex chars required).
    let true_src = "pub fn run() {\n    let a = 1;\n    let b = 2;\n}\n";
    let true_sha = git_blob_sha1(true_src.as_bytes());
    let wr = format!(
        "diff --git i/src/lib.rs w/src/lib.rs\nindex {true_sha}..1a63eb1000000000000000000000000000000000 100644\n--- i/src/lib.rs\n+++ w/src/lib.rs\n@@ -2,2 +2,3 @@ pub fn run() {{\n     let a = 1;\n+    unsafe {{ let p = &a as *const i32; let _ = *p; }}\n     let b = 2;\n"
    );

    // No root: unknown (context_missing).
    let r = verify(&wr);
    assert_eq!(r.verdict(), Verdict::Unknown, "no root: {:?}", r.findings);
    assert!(has(&r, "context_missing"), "{:?}", r.findings);

    // True parent root: flags rust.unsafe without root_not_parent.
    let true_root = TempDir::new("m1-true");
    true_root.write("src/lib.rs", true_src);
    let r = verify_root(&wr, true_root.path());
    assert_eq!(r.verdict(), Verdict::Flag, "true root: {:?}", r.findings);
    assert!(has(&r, "rust.unsafe"), "{:?}", r.findings);
    assert!(!has(&r, "root_not_parent"), "true root should match blob: {:?}", r.findings);

    // Wrong root (hides insertion inside a string): unknown (root_not_parent), never clear.
    let wrong_root = TempDir::new("m1-wrong");
    wrong_root.write(
        "src/lib.rs",
        "pub const S: &str = \"\n    let a = 1;\n    let b = 2;\n\";\n",
    );
    let r = verify_root(&wr, wrong_root.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "wrong root must not clear: {:?}", r.findings);
    assert!(has(&r, "root_not_parent"), "{:?}", r.findings);

    // Benign edit with wrong root: unknown (root_not_parent), never clear.
    let benign = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\nindex {true_sha}..9999999000000000000000000000000000000000 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2,2 +2,3 @@ pub fn run() {{\n     let a = 1;\n+    let c = 3;\n     let b = 2;\n"
    );
    let r = verify_root(&benign, wrong_root.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "benign wrong root: {:?}", r.findings);
    assert!(has(&r, "root_not_parent"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// Redesign contract: context_missing, patch_does_not_apply, parse_error, macro_unverified.
// ---------------------------------------------------------------------------------------------

#[test]
fn r4_full_context_and_tree_sitter_contract() {
    // 1. Existing code file without --root -> context_missing.
    let edit = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\n";
    let r = verify(edit);
    assert_eq!(r.verdict(), Verdict::Unknown, "no root: {:?}", r.findings);
    assert!(has(&r, "context_missing"), "{:?}", r.findings);

    // 2. Patch with wrong offset/context against --root -> patch_does_not_apply.
    let tmp = TempDir::new("contract");
    tmp.write("src/lib.rs", "fn other() {}\n");
    let r = verify_root(edit, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "bad context: {:?}", r.findings);
    assert!(has(&r, "patch_does_not_apply"), "{:?}", r.findings);

    // 3. Syntax error on an added line -> parse_error.
    let broken_rs = new_file("src/lib.rs", &["fn a( { }"]);
    let r = verify(&broken_rs);
    assert_eq!(r.verdict(), Verdict::Unknown, "broken rs: {:?}", r.findings);
    assert!(has(&r, "parse_error"), "{:?}", r.findings);

    // 4. macro_rules! definition or call on touched line -> macro_unverified;
    //    include! inside macro_rules! body -> code_include.
    let mac_def = new_file(
        "src/lib.rs",
        &["macro_rules! m { () => { fn ok() {} }; }"],
    );
    let r = verify(&mac_def);
    assert_eq!(r.verdict(), Verdict::Unknown, "macro_def: {:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "{:?}", r.findings);

    let mac_inc = new_file(
        "src/lib.rs",
        &["macro_rules! pull { ($p:literal) => { include!($p); }; }"],
    );
    let r = verify(&mac_inc);
    assert_eq!(r.verdict(), Verdict::Unknown, "macro_inc: {:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
}
