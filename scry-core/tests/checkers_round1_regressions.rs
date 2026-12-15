//! Stage 4 round 1 regressions for `scry verify --diff` / `scry gate-diff --diff`.
//!
//! Every diff here is one of the failing inputs from the adversarial review of head 175ae8bf
//! (findings H1..H7, M1..M4, L1..L4). Each test failed on that head. Where the review showed that
//! `git apply` or GNU `patch` writes the hidden line to disk, the test also asserts that the
//! verdict is not `clear`.
//!
//! This file uses only the public API that existed at 175ae8bf, so it can be run against that
//! head to show the failures.

use scry_core::change_check::context::git_blob_sha1;
use scry_core::change_check::{
    gate_diff, run_change_check_cli, safe_label, verify_diff, CheckReport, ContextRoot, Limits,
    Verdict, WardsSource,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("scry-r1-{tag}-{}-{n}", std::process::id()));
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

fn wards_exit() -> WardsSource {
    WardsSource::Explicit(
        "[[forbidden_pattern]]\nscope = \"src\"\nextensions = [\"rs\"]\ncontains = \"std::process::exit\"\n"
            .into(),
    )
}

fn full_idx(content: &str) -> String {
    format!(
        "index {}..ffffffffffffffffffffffffffffffffffffffff 100644\n",
        git_blob_sha1(content.as_bytes())
    )
}

fn verify(diff: &str) -> CheckReport {
    verify_diff(diff, None, &Limits::default())
}

fn gate(diff: &str, wards: &WardsSource) -> CheckReport {
    gate_diff(diff, None, wards, &Limits::default()).unwrap()
}

fn rules(r: &CheckReport) -> Vec<String> {
    r.findings.iter().map(|f| f.rule.clone()).collect()
}

/// `git apply` / GNU `patch` writes the hidden line: never `clear`.
fn assert_not_clear(r: &CheckReport, what: &str) {
    assert_ne!(r.verdict(), Verdict::Clear, "{what}: {:?}", r.findings);
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_string()).collect()
}

// ---------------------------------------------------------------------------------------------
// H1: a GIT binary patch on an asset swallowed every later traditional patch.
// ---------------------------------------------------------------------------------------------

fn binswallow2(added: &str) -> String {
    format!(
        "diff --git i/logo.png w/logo.png\nnew file mode 100644\nindex 0000000000000000000000000000000000000000..d0463d47f174d7552cc8f1f10d3f1fdc31908ed7\nGIT binary patch\nliteral 7\nOcmeAS@N;KiWC8#POaXEL\n\nliteral 0\nHcmV?d00001\n\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n{added}\n"
    )
}

#[test]
fn h1_binary_payload_does_not_swallow_a_following_patch() {
    // git apply: "Applied patch logo.png cleanly. Applied patch src/lib.rs cleanly."
    let r = verify(&binswallow2(U));
    assert_not_clear(&r, "verify binswallow2");
    let tmp = TempDir::new("h1");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = verify_diff(&binswallow2(U), Some(&mut root), &Limits::default());
    assert_not_clear(&r, "verify binswallow2 with root");
    // Traditional section after binary payload has no index header -> root_not_parent (S11), never clear.
    assert!(
        rules(&r).contains(&"root_not_parent".to_string()) || rules(&r).contains(&"rust.unsafe".to_string()),
        "{:?}",
        r.findings
    );
    let r = gate(&binswallow2(EXIT), &wards_exit());
    assert_not_clear(&r, "gate-diff binswallow2");
}

// ---------------------------------------------------------------------------------------------
// H2: extended git headers after the hunks re-judged an already-parsed file.
// ---------------------------------------------------------------------------------------------

fn trailing_header(added: &str, trailer: &str) -> String {
    format!(
        "diff --git a/src/lib.rs b/src/lib.rs\nindex 1111111..2222222 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n{added}\n{trailer}\n"
    )
}

#[test]
fn h2_extended_header_after_hunks_is_not_clear() {
    // git apply ignores the trailer and writes the line into a regular src/lib.rs.
    let r = verify(&trailing_header(U, "new mode 120000"));
    assert_not_clear(&r, "verify symafter");
    for trailer in [
        "new mode 120000",
        "deleted file mode 100644",
        "index 1111111..2222222 120000",
    ] {
        let r = gate(&trailing_header(EXIT, trailer), &wards_exit());
        assert_not_clear(&r, &format!("gate-diff trailer {trailer}"));
    }
}

// ---------------------------------------------------------------------------------------------
// H3: files were judged by the `+++` name alone.
// ---------------------------------------------------------------------------------------------

fn namemix(added: &str) -> String {
    format!("--- a/src/lib.rs\n+++ b/src/lib.md\n@@ -1,1 +1,2 @@\n fn a() {{}}\n{added}\n")
}
fn gitmix(added: &str) -> String {
    format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.md\n@@ -1,1 +1,2 @@\n fn a() {{}}\n{added}\n"
    )
}
fn twoplus_trad(added: &str) -> String {
    format!(
        "--- a/src/lib.rs\n+++ b/src/lib.md\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {{}}\n{added}\n"
    )
}

#[test]
fn h3_inconsistent_names_in_a_section_are_not_clear() {
    // GNU patch -p1 writes the line into src/lib.rs for all three.
    for (name, d) in [
        ("namemix", namemix(U)),
        ("gitmix", gitmix(U)),
        ("twoplus_trad", twoplus_trad(U)),
    ] {
        assert_not_clear(&verify(&d), &format!("verify {name}"));
    }
    for (name, d) in [
        ("namemix", namemix(EXIT)),
        ("gitmix", gitmix(EXIT)),
        ("twoplus_trad", twoplus_trad(EXIT)),
    ] {
        assert_not_clear(&gate(&d, &wards_exit()), &format!("gate-diff {name}"));
    }
}

// ---------------------------------------------------------------------------------------------
// H4: combined diffs (`diff --cc`, `@@@`) read as clear.
// ---------------------------------------------------------------------------------------------

fn combined2() -> String {
    format!(
        "diff --cc src/lib.rs\nindex 1111111,2222222..3333333\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@@ -1,1 -1,1 +1,2 @@@\n  fn a() {{}}\n+{U}\n"
    )
}

#[test]
fn h4_combined_diff_is_unknown() {
    let plain = "diff --git a/src/ok.rs b/src/ok.rs\nindex 1111111..2222222 100644\n--- a/src/ok.rs\n+++ b/src/ok.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\n";
    for (name, d) in [
        ("combined2", combined2()),
        ("combined", format!("{plain}{}", combined2())),
        ("combined_word", combined2().replace("diff --cc", "diff --combined")),
    ] {
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "verify {name}: {:?}", r.findings);
        let r = gate(&d, &WardsSource::FromRoot);
        assert_eq!(r.verdict(), Verdict::Unknown, "gate-diff {name}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// H5: a copy or class-changing rename brought in content that was never scanned.
// ---------------------------------------------------------------------------------------------

fn copy2(word: &str) -> String {
    format!(
        "diff --git a/docs/snippet.md b/src/evil.rs\nsimilarity index 100%\n{word} from docs/snippet.md\n{word} to src/evil.rs\n"
    )
}

#[test]
fn h5_copy_or_class_changing_rename_is_scanned_or_unknown() {
    // git apply: "Applied patch docs/snippet.md => src/evil.rs cleanly".
    for word in ["copy", "rename"] {
        let r = verify(&copy2(word));
        assert_eq!(r.verdict(), Verdict::Unknown, "{word} without --root: {:?}", r.findings);
        // With a root holding the source, the post-image is scanned as added.
        let tmp = TempDir::new("h5");
        let body = format!("{}\n", &U[1..]);
        tmp.write("docs/snippet.md", &body);
        let idx = full_idx(&body);
        let d_idx = copy2(word).replace("similarity index", &format!("{idx}similarity index"));
        let mut root = ContextRoot::open(tmp.path()).unwrap();
        let r = verify_diff(&d_idx, Some(&mut root), &Limits::default());
        assert_eq!(r.verdict(), Verdict::Flag, "{word} with --root: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// H6: hunk-header section text switched off the unsafe and placeholder rules.
// ---------------------------------------------------------------------------------------------

#[test]
fn h6_hunk_section_text_never_grants_a_test_exemption() {
    let d = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@ mod tests\n fn a() {{}}\n{U}\n"
    );
    assert_not_clear(&verify(&d), "h6 no root");
    let idx = full_idx("fn a() {}\n");
    let d_idx = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{idx}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@ mod tests\n fn a() {{}}\n{U}\n"
    );
    let tmp = TempDir::new("h6");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = verify_diff(&d_idx, Some(&mut root), &Limits::default());
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// H7: a root wards policy that exists but cannot be read was treated as "no policy".
// ---------------------------------------------------------------------------------------------

const G_BASE: &str = "diff --git a/src/main.rs b/src/main.rs\nindex 1111111..2222222 100644\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,1 +1,2 @@\n fn main() {\n+    std::process::exit(1);\n";
const POLICY: &str =
    "[[forbidden_pattern]]\nscope = \"src\"\nextensions = [\"rs\"]\ncontains = \"std::process::exit\"\n";

#[test]
fn h7_unreadable_root_wards_policy_is_unknown() {
    // Control: a plain policy file flags when --root holds the matching parent blob.
    let tmp = TempDir::new("h7plain");
    let main_pre = "fn main() {\n}\n";
    tmp.write(".scry-wards.toml", POLICY);
    tmp.write("src/main.rs", main_pre);
    let g_base = format!(
        "diff --git a/src/main.rs b/src/main.rs\n{}--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,1 +1,2 @@\n fn main() {{\n+    std::process::exit(1);\n",
        full_idx(main_pre)
    );
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = gate_diff(&g_base, Some(&mut root), &WardsSource::FromRoot, &Limits::default()).unwrap();
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);

    // Oversized policy (over the 4 MiB context cap).
    let tmp = TempDir::new("h7big");
    let mut big = "# pad\n".repeat(9 * 1024 * 1024 / 6);
    big.push_str(POLICY);
    tmp.write(".scry-wards.toml", &big);
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = gate_diff(G_BASE, Some(&mut root), &WardsSource::FromRoot, &Limits::default()).unwrap();
    assert_eq!(r.verdict(), Verdict::Unknown, "oversized: {:?}", r.findings);

    // Symlinked policy inside the same root.
    #[cfg(unix)]
    {
        let tmp = TempDir::new("h7link");
        tmp.write("real-wards.toml", POLICY);
        std::os::unix::fs::symlink("real-wards.toml", tmp.path().join(".scry-wards.toml")).unwrap();
        let mut root = ContextRoot::open(tmp.path()).unwrap();
        let r = gate_diff(G_BASE, Some(&mut root), &WardsSource::FromRoot, &Limits::default())
            .unwrap();
        assert_eq!(r.verdict(), Verdict::Unknown, "symlink: {:?}", r.findings);
    }

    // A directory in place of the policy is refused too.
    let tmp = TempDir::new("h7dir");
    std::fs::create_dir_all(tmp.path().join(".scry-wards.toml")).unwrap();
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = gate_diff(G_BASE, Some(&mut root), &WardsSource::FromRoot, &Limits::default()).unwrap();
    assert_eq!(r.verdict(), Verdict::Unknown, "directory: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// M1: the Rust lexer desynced on `cr"..."` and hid the following lines.
// ---------------------------------------------------------------------------------------------

#[test]
fn m1_rust_c_string_raw_literal_does_not_hide_lines() {
    let d = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,4 @@\n fn a() {{}}\n+pub const P: &core::ffi::CStr = cr\"C:\\\";\n{U}\n+pub const Q: &str = \"\";\n"
    );
    assert_not_clear(&verify(&d), "cstr no root");
    let tmp = TempDir::new("m1");
    tmp.write("Cargo.toml", "[package]\nname = \"m1\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let idx = full_idx("fn a() {}\n");
    let d_idx = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{idx}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,4 @@\n fn a() {{}}\n+pub const P: &core::ffi::CStr = cr\"C:\\\";\n{U}\n+pub const Q: &str = \"\";\n"
    );
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = verify_diff(&d_idx, Some(&mut root), &Limits::default());
    assert_not_clear(&r, "cstr");
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// M2: the Python lexer ignored backslash continuation inside a single-quoted string.
// ---------------------------------------------------------------------------------------------

#[test]
fn m2_python_backslash_continued_string_does_not_hide_code() {
    let d = "diff --git a/app/run.py b/app/run.py\n--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,3 @@\n import os\n+x = \"abc\\\n+\"; os.system(cmd)\n";
    assert_not_clear(&verify(d), "m2 no root");
    let tmp = TempDir::new("m2");
    tmp.write("app/run.py", "import os\n");
    let idx = full_idx("import os\n");
    let d_idx = format!("diff --git a/app/run.py b/app/run.py\n{idx}--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,3 @@\n import os\n+x = \"abc\\\n+\"; os.system(cmd)\n");
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = verify_diff(&d_idx, Some(&mut root), &Limits::default());
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
    assert!(rules(&r).contains(&"py.os_system".to_string()), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// M3: the test exemption was sticky and switched on by ordinary added code.
// ---------------------------------------------------------------------------------------------

#[test]
fn m3_added_test_markers_do_not_exempt_later_code() {
    let tmp0 = TempDir::new("m3a");
    tmp0.write("src/lib.rs", "fn a() {}\n");
    tmp0.write("app/run.py", "import os\n");

    let rs_idx = full_idx("fn a() {}\n");
    let py_idx = full_idx("import os\n");
    let cfgtest = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{rs_idx}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,4 @@\n fn a() {{}}\n+#[cfg(test)]\n+use std::fmt;\n{U}\n"
    );
    let mut root = ContextRoot::open(tmp0.path()).unwrap();
    let r = verify_diff(&cfgtest, Some(&mut root), &Limits::default());
    assert_eq!(r.verdict(), Verdict::Flag, "cfgtest: {:?}", r.findings);

    let pytest = format!(
        "diff --git a/app/run.py b/app/run.py\n{py_idx}--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,3 @@\n import os\n+def test_smoke(): pass\n+def run(cmd): os.system(cmd)\n"
    );
    let mut root = ContextRoot::open(tmp0.path()).unwrap();
    let r = verify_diff(&pytest, Some(&mut root), &Limits::default());
    assert_eq!(r.verdict(), Verdict::Flag, "pytest: {:?}", r.findings);

    // --root post-image with a bare `#[cfg(test)]` line above the change.
    let tmp = TempDir::new("m3");
    let pre = "#[cfg(test)]\nfn a() {}\n";
    tmp.write("src/lib.rs", pre);
    let pre_idx = full_idx(pre);
    let d = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{pre_idx}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2,1 +2,2 @@\n fn a() {{}}\n{U}\n"
    );
    let mut root = ContextRoot::open(tmp.path()).unwrap();
    let r = verify_diff(&d, Some(&mut root), &Limits::default());
    assert_eq!(r.verdict(), Verdict::Flag, "root cfg(test): {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// M4: gate-diff ignored a binary patch on a code file.
// ---------------------------------------------------------------------------------------------

#[test]
fn m4_gate_diff_binary_patch_on_code_is_unknown() {
    let g_bin = "diff --git a/src/main.rs b/src/main.rs\nindex 1111111..2222222 100644\nGIT binary patch\nliteral 12\nTcmZ?l2+4pKNQ%Jr0\n\nliteral 0\nHcmV?d00001\n\n";
    let r = gate(g_bin, &wards_exit());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(rules(&r).contains(&"binary_patch".to_string()));
}

// ---------------------------------------------------------------------------------------------
// L1..L4
// ---------------------------------------------------------------------------------------------

#[test]
fn l1_help_is_honoured_only_as_the_sole_argument() {
    let tmp = TempDir::new("l1");
    let f = tmp.write("x.diff", &namemix("+fn ok() {}"));
    let f = f.to_str().unwrap();
    for args in [
        s(&["--diff", f, "-h"]),
        s(&["--diff", f, "--help"]),
        s(&["--diff", "-h"]),
        s(&["-h", "--diff", f]),
    ] {
        let out = run_change_check_cli("verify", &args);
        assert_eq!(out.exit_code, 2, "{args:?}: {}", out.stdout);
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    for h in ["-h", "--help"] {
        let out = run_change_check_cli("verify", &s(&[h]));
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.contains("USAGE"));
    }
}

#[test]
fn l2_safe_label_replaces_every_format_and_separator_character() {
    for c in [
        '\u{2028}', '\u{2029}', '\u{00AD}', '\u{2060}', '\u{2061}', '\u{2064}', '\u{061C}',
        '\u{180E}', '\u{FFF9}', '\u{E0001}', '\u{206F}', '\u{0600}',
    ] {
        let got = safe_label(&format!("a{c}b"));
        assert_eq!(got, "a?b", "U+{:04X}", c as u32);
    }
    assert_eq!(safe_label("src/caf\u{e9}.rs"), "src/caf\u{e9}.rs");
}

#[test]
fn l3_usage_errors_sanitize_diff_and_root_values() {
    let out = run_change_check_cli("verify", &s(&["--diff", "x\u{1b}[31m\u{2028}"]));
    assert_eq!(out.exit_code, 2);
    assert!(!out.stderr.contains('\u{1b}'), "{:?}", out.stderr);
    assert!(!out.stderr.contains('\u{2028}'), "{:?}", out.stderr);
    let tmp = TempDir::new("l3");
    let f = tmp.write("x.diff", "--- a/x.md\n+++ b/x.md\n@@ -1,0 +1,1 @@\n+hi\n");
    let out = run_change_check_cli(
        "verify",
        &s(&["--diff", f.to_str().unwrap(), "--root", "/nonexistent\u{1b}[31m"]),
    );
    assert_eq!(out.exit_code, 2);
    assert!(!out.stderr.contains('\u{1b}'), "{:?}", out.stderr);
}

#[test]
fn l4_findings_past_the_cap_are_counted_not_collected() {
    let n = 5000;
    let mut d = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/src/lib.rs\n@@ -0,0 +1,{n} @@\n"
    );
    for _ in 0..n {
        d.push_str(U);
        d.push('\n');
    }
    let r = verify(&d);
    assert_eq!(r.verdict(), Verdict::Flag);
    assert!(r.findings.len() <= 1024, "collected {} findings", r.findings.len());
    let v: Value = r.to_json();
    let arr = v["findings"].as_array().unwrap();
    let last = arr.last().unwrap();
    assert_eq!(last["rule"], "findings_truncated");
    let omitted: usize = last["message"]
        .as_str()
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(arr.len() - 1 + omitted, n, "kept + omitted must account for every hit");
}
