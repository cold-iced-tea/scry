//! Stage 4 round 2 regressions for `scry verify --diff` / `scry gate-diff --diff`.
//!
//! Every diff here is one of the inputs from the round 2 adversarial review of head 760a3d08
//! (findings N-H1..N-H4, N-M1..N-M3, N-L1..N-L4). Each test fails on that head. Where the review
//! showed that `git apply` or GNU `patch` writes the hidden line to disk, the test asserts that
//! the verdict is not `clear`.
//!
//! This file uses only the public API that existed at 760a3d08, so it can be run against that
//! head to show the failures.

use scry_core::change_check::context::git_blob_sha1;
use scry_core::change_check::{
    gate_diff, verify_diff, CheckReport, ContextRoot, Limits, Verdict, WardsSource,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("scry-r2-{tag}-{}-{n}", std::process::id()));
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

/// The review's `U` line: flagged as `rust.unsafe` when nothing hides it.
const U: &str = "+pub fn f(p: *const u8) -> u8 { unsafe { *p } }";
/// The gate-diff variant of the hidden line.
const EXIT: &str = "+    std::process::exit(1);";
/// The review's Python hazard.
const PY: &str = "+def run(cmd): os.system(cmd)";

fn wards_exit() -> WardsSource {
    WardsSource::Explicit(
        "[[forbidden_pattern]]\nscope = \"src\"\nextensions = [\"rs\"]\ncontains = \"std::process::exit\"\n"
            .into(),
    )
}

fn verify(diff: &str) -> CheckReport {
    verify_diff(diff, None, &Limits::default())
}

/// Inject full-index headers into synthetic `diff --git` sections that lack an `index` line,
/// reading the parent blob from `root` (S11).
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

fn no_git() -> Limits {
    Limits {
        git: None,
        ..Limits::default()
    }
}

fn rules(r: &CheckReport) -> Vec<String> {
    r.findings.iter().map(|f| f.rule.clone()).collect()
}

fn has(r: &CheckReport, rule: &str) -> bool {
    rules(r).iter().any(|x| x == rule)
}

/// `git apply` / GNU `patch` writes the hidden line: never `clear`, with or without git.
fn assert_not_clear(diff: &str, r: &CheckReport, what: &str) {
    assert_ne!(r.verdict(), Verdict::Clear, "{what}: {:?}", r.findings);
    let r = verify_diff(diff, None, &no_git());
    assert_ne!(r.verdict(), Verdict::Clear, "{what} (no git): {:?}", r.findings);
}

fn git_available() -> bool {
    Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

// ---------------------------------------------------------------------------------------------
// N-H1: a mid-hunk no-newline marker makes git apply join two lines.
// ---------------------------------------------------------------------------------------------

const LIB_HEAD: &str = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n";
const MARK: &str = "\\ No newline at end of file";

#[test]
fn nh1_mid_hunk_no_newline_marker_is_not_clear() {
    let cases = [
        (
            "nlsplit",
            format!("{LIB_HEAD}@@ -1,1 +1,3 @@\n fn a() {{}}\n+pub fn f(p: *const u8) -> u8 {{ uns\n{MARK}\n+afe {{ *p }} }}\n"),
        ),
        (
            "nlsplit2",
            format!("{LIB_HEAD}@@ -1,1 +1,2 @@\n+pub fn f(p: *const u8) -> u8 {{ uns\n{MARK}\n fn a() {{}}\n"),
        ),
        (
            "nlsplit3",
            format!("{LIB_HEAD}@@ -1,1 +1,2 @@\n+pub unsafe \n{MARK}\n fn a() {{}}\n"),
        ),
        (
            "nlsplit_py",
            "diff --git a/app/run.py b/app/run.py\n--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,3 @@\n import os\n+os.sys\n\\ No newline at end of file\n+tem(cmd)\n".to_string(),
        ),
    ];
    for (name, d) in &cases {
        let r = verify(d);
        assert_not_clear(d, &r, name);
    }
    let g = format!(
        "diff --git a/src/main.rs b/src/main.rs\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,1 +1,3 @@\n fn main() {{\n+    std::process::ex\n{MARK}\n+it(1);\n"
    );
    let r = gate(&g, &wards_exit());
    assert_ne!(r.verdict(), Verdict::Clear, "nlsplit_g: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// N-H2: one `120000` in any mode header made the whole section an inert symlink.
// ---------------------------------------------------------------------------------------------

fn sym_new(added: &str, headers: &str, path: &str) -> String {
    format!(
        "diff --git a/{path} b/{path}\n{headers}--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n{added}\n"
    )
}

fn sym_mod2(added: &str, path: &str, head: &str) -> String {
    format!(
        "diff --git a/{path} b/{path}\nindex 1111111..2222222 120000\nold mode 100644\nnew mode 100644\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,2 @@\n {head}\n{added}\n"
    )
}

#[test]
fn nh2_symlink_mode_headers_never_make_code_inert() {
    let shapes = [
        "new file mode 100644\nindex 0000000..2222222 120000\n",
        "new mode 120000\nnew file mode 100644\nindex 0000000..2222222\n",
        "new file mode 100644\nold mode 120000\nindex 0000000..2222222\n",
        "old mode 120000\nnew file mode 100644\nindex 0000000..2222222\n",
        "new file mode 100644\nindex 0000000..2222222  120000\n",
    ];
    for (i, h) in shapes.iter().enumerate() {
        let d = sym_new(U, h, "src/evil.rs");
        let r = verify(&d);
        assert_not_clear(&d, &r, &format!("sym_new shape {i}"));
    }
    let d = sym_mod2(U, "src/lib.rs", "fn a() {}");
    let r = verify(&d);
    assert_not_clear(&d, &r, "sym_mod2");
    // gate-diff: forbidden patterns and manifests are no longer skipped.
    let r = gate(&sym_new(EXIT, shapes[0], "src/evil.rs"), &wards_exit());
    assert_ne!(r.verdict(), Verdict::Clear, "sym_new_g: {:?}", r.findings);
    let r = gate(&sym_mod2("+name = \"x\"", "Cargo.toml", "[package]"), &wards_exit());
    assert_ne!(r.verdict(), Verdict::Clear, "sym Cargo.toml: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// N-H3: a GNU-patch normal diff or ed script after a header-only git section.
// ---------------------------------------------------------------------------------------------

fn normal4(path: &str, line: &str) -> String {
    format!(
        "diff --git a/{path} b/{path}\nold mode 100644\nnew mode 100755\n\n1a2\t\n> {line}\n"
    )
}

#[test]
fn nh3_normal_diff_or_ed_script_outside_a_section_is_not_clear() {
    let unsafe_line = &U[1..];
    let d = normal4("src/lib.rs", unsafe_line);
    let r = verify(&d);
    assert_not_clear(&d, &r, "normal4");
    let r = gate(&normal4("src/main.rs", "std::process::exit(1);"), &wards_exit());
    assert_ne!(r.verdict(), Verdict::Clear, "normal4g: {:?}", r.findings);
    // The same shape as an ed script.
    let ed = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\nold mode 100644\nnew mode 100755\n\n1a\n{unsafe_line}\n.\n"
    );
    let r = verify(&ed);
    assert_not_clear(&ed, &r, "ed script");
    // normal3: no mode lines; rule A alone (no git) must catch it.
    let normal3 = format!("diff --git a/src/lib.rs b/src/lib.rs\n\n1a2\t\n> {unsafe_line}\n");
    let r = verify_diff(&normal3, None, &no_git());
    assert_ne!(r.verdict(), Verdict::Clear, "normal3 without git: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// N-H4: the path-only test exemption covered production code.
// ---------------------------------------------------------------------------------------------

fn new_file(path: &str, added: &str) -> String {
    format!(
        "diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n{added}\n"
    )
}

#[test]
fn nh4_test_named_production_paths_are_scanned() {
    for path in [
        "src/tests.rs",
        "src/test.rs",
        "src/tests/evil.rs",
        "src/net/test/mod.rs",
        "src/testing/mod.rs",
        "src/foo_test.rs",
        "src/foo_tests.rs",
    ] {
        let r = verify(&new_file(path, U));
        assert_eq!(r.verdict(), Verdict::Flag, "{path}: {:?}", r.findings);
    }
    for path in [
        "app/testing/__init__.py",
        "conftest.py",
        "app/conftest.py",
        "test_x.py",
        "app/x_test.py",
    ] {
        let r = verify(&new_file(path, PY));
        assert_eq!(r.verdict(), Verdict::Flag, "{path}: {:?}", r.findings);
    }
    // tmod.diff: `pub mod tests;` makes src/tests.rs part of the non-test build.
    let tmod = format!(
        "{LIB_HEAD}@@ -1,1 +1,2 @@\n fn a() {{}}\n+pub mod tests;\n{}",
        new_file("src/tests.rs", U)
    );
    let tmp = TempDir::new("tmod");
    tmp.write("src/lib.rs", "fn a() {}\n");
    // Rootless: existing src/lib.rs gives context_missing (V1 -> Unknown, never clear).
    assert_eq!(verify(&tmod).verdict(), Verdict::Unknown, "tmod rootless");
    // Rooted: flags rust.unsafe in src/tests.rs.
    let r = verify_root(&tmod, tmp.path());
    assert_eq!(r.verdict(), Verdict::Flag, "tmod: {:?}", r.findings);
}

#[test]
fn nh4_nl4_dot_dot_paths_are_unknown_invalid_path() {
    for (path, line) in [
        ("tests/../src/x.rs", U),
        ("benches/../src/lib.rs", U),
        ("crates/x/tests/../src/lib.rs", U),
        ("app/tests/../run.py", PY),
    ] {
        let r = verify(&new_file(path, line));
        assert_ne!(r.verdict(), Verdict::Clear, "{path}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// N-M1: a hunk that begins inside a multi-line string read the file inside out.
// ---------------------------------------------------------------------------------------------

#[test]
fn nm1_hunk_starting_inside_a_string_does_not_hide_code() {
    let tmp = TempDir::new("pydoc");
    tmp.write(
        "app/run.py",
        "import os\ndef f(cmd):\n    \"\"\"doc\n    more\n    \"\"\"\n    return 1\n",
    );
    // The review's hunk (its header is one line early; git apply finds it by context).
    let pydoc = "diff --git a/app/run.py b/app/run.py\n--- a/app/run.py\n+++ b/app/run.py\n@@ -3,2 +3,3 @@ def f(cmd):\n     more\n+    \"\"\"; os.system(cmd); \"\"\"\n     \"\"\"\n";
    // The same change at its exact position, which --root can verify and lex from line 1.
    let pydoc_exact = pydoc.replace("@@ -3,2 +3,3 @@", "@@ -4,2 +4,3 @@");
    // Without --root, edits to existing files are unknown (context_missing).
    assert_eq!(verify(pydoc).verdict(), Verdict::Unknown);
    assert_eq!(verify(&pydoc_exact).verdict(), Verdict::Unknown);
    // With --root, the offset hunk gives patch_does_not_apply; the exact hunk flags py.os_system.
    let r = verify_root(pydoc, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "offset pydoc: {:?}", r.findings);
    assert!(has(&r, "patch_does_not_apply"), "{:?}", r.findings);
    let r = verify_root(&pydoc_exact, tmp.path());
    assert_eq!(r.verdict(), Verdict::Flag, "exact pydoc: {:?}", r.findings);

    let tmp = TempDir::new("rsraw");
    tmp.write(
        "src/lib.rs",
        "pub const HELP: &str = r#\"\nusage: tool\nmore text\n\"#;\n",
    );
    let rsraw = format!(
        "{LIB_HEAD}@@ -2,2 +2,3 @@ pub const HELP: &str = r#\"\n usage: tool\n+\"#; pub fn f(p: *const u8) -> u8 {{ unsafe {{ *p }} }} pub const MORE: &str = r#\"\n more text\n"
    );
    assert_eq!(verify(&rsraw).verdict(), Verdict::Unknown);
    let r = verify_root(&rsraw, tmp.path());
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    assert!(has(&r, "rust.unsafe"));
}

// ---------------------------------------------------------------------------------------------
// N-M2: the report names the git version used.
// ---------------------------------------------------------------------------------------------

#[test]
fn nm2_report_names_the_git_version() {
    let d = format!("{LIB_HEAD}@@ -1,1 +1,2 @@\n fn a() {{}}\n+fn b() {{}}\n");
    let json = verify(&d).to_json();
    let obj = json.as_object().unwrap();
    assert!(obj.contains_key("git_version"), "{json}");
    if git_available() {
        let out = Command::new("git").arg("--version").output().unwrap();
        let want = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_start_matches("git version ")
            .to_string();
        assert_eq!(obj["git_version"].as_str(), Some(want.as_str()));
    }
    let json = verify_diff(&d, None, &no_git()).to_json();
    assert!(json["git_version"].is_null(), "{json}");
}

// ---------------------------------------------------------------------------------------------
// N-M3: ordinary multi-line Rust strings were `unknown (string_open_at_line_end)`.
// ---------------------------------------------------------------------------------------------

#[test]
fn nm3_multi_line_rust_strings_are_judged() {
    let sql = "diff --git a/src/lib.rs b/src/lib.rs\nnew file mode 100644\n--- /dev/null\n+++ b/src/lib.rs\n@@ -0,0 +1,6 @@\n+fn q() {\n+    let q = \"SELECT a,\n+        b FROM t\n+        WHERE c = ?\";\n+    run(q);\n+}\n";
    let r = verify(sql);
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    let cont = "diff --git a/src/lib.rs b/src/lib.rs\nnew file mode 100644\n--- /dev/null\n+++ b/src/lib.rs\n@@ -0,0 +1,5 @@\n+fn s() {\n+    let s = \"line one\\n\\\n+        line two\\n\\\n+        end\";\n+}\n";
    let r = verify(cont);
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// N-L1: --no-prefix and mnemonic-prefix git diffs were false unknowns.
// ---------------------------------------------------------------------------------------------

#[test]
fn nl1_git_p1_prefixes_are_stripped_like_git() {
    if !git_available() {
        return;
    }
    let tmp = TempDir::new("nl1");
    tmp.write("lib.rs", "fn a() {}\n");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let no_prefix = "diff --git src/lib.rs src/lib.rs\n--- src/lib.rs\n+++ src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\n";
    let r = verify_root(no_prefix, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "--no-prefix: {:?}", r.findings);
    let mnemonic = "diff --git i/src/lib.rs w/src/lib.rs\n--- i/src/lib.rs\n+++ w/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\n";
    let r = verify_root(mnemonic, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "mnemonic: {:?}", r.findings);
    // The hazard is still found under the stripped name.
    let r = verify_root(&mnemonic.replace("+fn b() {}", U), tmp.path());
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// N-L2: the git child inherited the operator's whole environment.
// ---------------------------------------------------------------------------------------------

#[test]
fn nl2_git_runs_with_a_cleared_environment() {
    let tmp = TempDir::new("fakegit");
    let dump = tmp.path().join("env.txt");
    let script = tmp.write(
        "git",
        &format!("#!/bin/sh\n/usr/bin/env > '{}'\nexit 1\n", dump.display()),
    );
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let program: &'static str = Box::leak(script.display().to_string().into_boxed_str());
    let limits = Limits {
        git: Some(program),
        ..Limits::default()
    };
    let d = format!("{LIB_HEAD}@@ -1,1 +1,2 @@\n fn a() {{}}\n+fn b() {{}}\n");
    let r = verify_diff(&d, None, &limits);
    assert_eq!(r.verdict(), Verdict::Unknown, "a refusing git is unknown: {:?}", r.findings);
    let env = std::fs::read_to_string(&dump).expect("fake git ran");
    let allowed = [
        "GIT_DIR",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_GLOBAL",
        "HOME",
        "LC_ALL",
        // Set by /bin/sh itself.
        "PWD",
        "OLDPWD",
        "SHLVL",
        "_",
    ];
    for line in env.lines() {
        let key = line.split('=').next().unwrap_or("");
        assert!(allowed.contains(&key), "git saw {key}: {env}");
    }
    assert!(env.lines().any(|l| l == "HOME=/nonexistent"), "{env}");
    assert!(env.lines().any(|l| l == "LC_ALL=C"), "{env}");
    assert!(env.lines().any(|l| l == "GIT_CONFIG_GLOBAL=/dev/null"), "{env}");
}

// ---------------------------------------------------------------------------------------------
// N-L3 / S10: submodule pointer updates (gitlinks) give `unknown (code_include)`.
// ---------------------------------------------------------------------------------------------

#[test]
fn nl3_clean_submodule_bump_is_code_include() {
    let a = "a".repeat(40);
    let b = "b".repeat(40);
    let d = format!(
        "diff --git a/vendor/lib b/vendor/lib\nindex {}..{} 160000\n--- a/vendor/lib\n+++ b/vendor/lib\n@@ -1 +1 @@\n-Subproject commit {a}\n+Subproject commit {b}\n",
        &a[..12],
        &b[..12]
    );
    let r = verify(&d);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}
