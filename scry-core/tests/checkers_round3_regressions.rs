//! Stage 4 round 3 regressions for `scry verify --diff` / `scry gate-diff --diff`.
//!
//! Every diff here is one of the inputs from the round 3 adversarial review of head 65eb422
//! (findings R3-H1..R3-H6, R3-M1..R3-M3, R3-L1..R3-L3). Each R3-H/M/L1/L3 test fails on that
//! head. The R3-L2 tests pin fix layers that already existed at 65eb422 (each one is the only
//! layer that catches its input), so they pass there by design; their mutation results are in
//! the round 3 report.
//!
//! This file uses only the public API that existed at 65eb422, so it can be run against that
//! head to show the failures.

use scry_core::change_check::context::git_blob_sha1;
use scry_core::change_check::diff::parse_unified_diff;
use scry_core::change_check::verify::verified_post_image;
use scry_core::change_check::{
    gate_diff, verify_diff, CheckReport, ContextRoot, Deadline, Limits, Verdict, WardsSource,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("scry-r3-{tag}-{}-{n}", std::process::id()));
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
const LIB_HEAD: &str = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n";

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

/// An applier writes the hidden line: never `clear`, with git and without it.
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

/// One added line after `fn a() {}` in an existing file.
fn add_after_a(path: &str, added: &str) -> String {
    format!(
        "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,2 @@\n fn a() {{}}\n+{added}\n"
    )
}

// ---------------------------------------------------------------------------------------------
// R3-H1: a new file whose hunk says +N with N > 1 was never scanned.
// ---------------------------------------------------------------------------------------------

fn nf_start(path: &str, range: &str, lines: &[&str]) -> String {
    let mut s = format!(
        "diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/{path}\n@@ -0,0 {range} @@\n"
    );
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

#[test]
fn r3h1_new_file_hunk_not_at_line_one_is_not_clear() {
    let cases = [
        ("nf_start2", nf_start("src/evil.rs", "+2", &[U])),
        ("nf_start5", nf_start("src/evil.rs", "+5", &[U])),
        ("nf_start5_1", nf_start("src/evil.rs", "+5,1", &[U])),
        (
            "nf_start_py",
            nf_start("app/run.py", "+3,2", &["+import os", "+os.system(cmd)"]),
        ),
    ];
    let empty = TempDir::new("nfroot");
    for (name, d) in &cases {
        assert_not_clear(d, name);
        let r = verify(d);
        assert!(has(&r, "dev_null_hunk_start"), "{name}: {:?}", r.findings);
        let r = verify_root(d, empty.path());
        assert_ne!(r.verdict(), Verdict::Clear, "{name} --root: {:?}", r.findings);
    }
    // gate-diff on the same shape.
    let g = nf_start("src/main.rs", "+2", &["+    std::process::exit(1);"]);
    assert_ne!(gate(&g, &wards_exit()).verdict(), Verdict::Clear);
    // A clean new file is still judged normally.
    let ok = nf_start("src/ok.rs", "+1", &["+pub fn ok() {}"]);
    assert_eq!(verify(&ok).verdict(), Verdict::Clear, "{:?}", verify(&ok).findings);
}

#[test]
fn r3h1_verified_post_image_of_a_new_file_needs_one_hunk_at_line_one() {
    let deadline = Deadline::start(&Limits::default());
    for (range, lines, want) in [
        ("+1", vec![U], true),
        ("+2", vec![U], false),
        ("+2,2", vec![U, "+fn b() {}"], false),
    ] {
        let d = nf_start("src/evil.rs", range, &lines);
        let parsed = parse_unified_diff(&d, &Limits::default(), &deadline).unwrap();
        let post = verified_post_image(&parsed.files[0], None);
        assert_eq!(post.is_some(), want, "{range}: {post:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// R3-H2: a MIME-encoded mbox body, which git am decodes and scry would read encoded.
// ---------------------------------------------------------------------------------------------

fn mbox(headers: &str, body: &str) -> String {
    format!(
        "From 1234567890abcdef1234567890abcdef12345678 Mon Sep 17 00:00:00 2001\nFrom: A <a@example.com>\nDate: Mon, 1 Jan 2024 00:00:00 +0000\nSubject: [PATCH] tidy\n{headers}\n{body}"
    )
}

const QP_BODY: &str = "tidy\n---\n src/lib.rs | 1 +\n 1 file changed, 1 insertion(+)\n\ndiff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+pub fn f(p: *const u8) -> u8 { =75nsafe { *p } }\n-- \n2.56.1\n";

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn r3h2_mime_encoded_mbox_bodies_are_unsupported() {
    let qp = mbox(
        "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: quoted-printable\n",
        QP_BODY,
    );
    assert_not_clear(&qp, "qp.mbox");
    assert!(has(&verify(&qp), "unsupported_format"));
    let qp_g = mbox(
        "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: quoted-printable\n",
        "x\n---\n src/main.rs | 1 +\n\ndiff --git a/src/main.rs b/src/main.rs\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,1 +1,2 @@\n fn main() {\n+    std::process::ex=69t(1);\n-- \n2.56.1\n",
    );
    assert_ne!(gate(&qp_g, &wards_exit()).verdict(), Verdict::Clear, "qp_g.mbox");

    let hidden = format!("{LIB_HEAD}@@ -1,1 +1,2 @@\n fn a() {{}}\n{U}\n");
    let enc = b64(hidden.as_bytes());
    let mut part1 = String::new();
    for chunk in enc.as_bytes().chunks(76) {
        part1.push_str(std::str::from_utf8(chunk).unwrap());
        part1.push('\n');
    }
    let mp2 = mbox(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"XX\"\n",
        &format!(
            "--XX\nContent-Type: text/x-patch\nContent-Transfer-Encoding: base64\n\n{part1}\n--XX\nContent-Type: text/plain\n\ndocs\n---\n README.md | 1 +\n\ndiff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,2 @@\n # x\n+more\n-- \n--XX--\n"
        ),
    );
    assert_not_clear(&mp2, "mp2.mbox");
    // base64 on the whole message, and a folded continuation of a MIME header.
    let b64_msg = mbox("Content-Transfer-Encoding: base64\n", QP_BODY);
    assert!(has(&verify(&b64_msg), "unsupported_format"));
    let folded = mbox(
        "Content-Type: text/plain;\n charset=UTF-8\nContent-Transfer-Encoding: 8bit\n",
        QP_BODY,
    );
    assert!(has(&verify(&folded), "unsupported_format"));
    // Plain text/plain 8bit, as git format-patch writes it, is judged.
    let tmp = TempDir::new("r3h2");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let plain = mbox(
        "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n",
        &QP_BODY.replace("=75nsafe", "unsafe"),
    );
    let r = verify_root(&plain, tmp.path());
    assert_eq!(r.verdict(), Verdict::Flag, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// R3-H3: test exemptions reachable from production code (D1: an exempt hit is never clear).
// ---------------------------------------------------------------------------------------------

#[test]
fn r3h3_test_paths_reachable_from_production_are_not_clear() {
    let cases = [
        (
            "path_to_tests",
            format!(
                "{}{}",
                add_after_a("src/lib.rs", "#[path = \"../tests/evil.rs\"] pub mod evil;"),
                new_file("tests/evil.rs", &[&U[1..]])
            ),
        ),
        (
            "include_tests",
            format!(
                "{}{}",
                add_after_a("src/lib.rs", "include!(\"../tests/evil.rs\");"),
                new_file("tests/evil.rs", &[&U[1..]])
            ),
        ),
        (
            "path_benches",
            format!(
                "{}{}",
                add_after_a("src/lib.rs", "#[path = \"../benches/b.rs\"] pub mod b;"),
                new_file("benches/b.rs", &[&U[1..]])
            ),
        ),
        (
            "include_examples",
            format!(
                "{}{}",
                add_after_a("src/lib.rs", "include!(\"../examples/e.rs\");"),
                new_file("examples/e.rs", &[&U[1..]])
            ),
        ),
        (
            "cargo_bin_tests",
            format!(
                "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,3 +1,6 @@\n [package]\n name = \"x\"\n version = \"0.1.0\"\n+[[bin]]\n+name = \"tool\"\n+path = \"tests/tool.rs\"\n{}",
                new_file(
                    "tests/tool.rs",
                    &["fn main() { let x = 7u8; let p = &x as *const u8; println!(\"{}\", unsafe { *p }); }"]
                )
            ),
        ),
        (
            "ws_member_tests",
            format!(
                "{}{}",
                new_file("tests/Cargo.toml", &["[package]", "name = \"tests\""]),
                new_file("tests/src/lib.rs", &[&U[1..]])
            ),
        ),
        ("ws_member_examples", new_file("examples/src/lib.rs", &[&U[1..]])),
        (
            "py_import_test",
            format!(
                "diff --git a/app/run.py b/app/run.py\n--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,2 @@\n import sys\n+from app.tests.test_x import run\n{}",
                new_file("app/tests/test_x.py", &["import os", "def run(cmd): os.system(cmd)"])
            ),
        ),
    ];
    for (name, d) in &cases {
        assert_not_clear(d, name);
    }

    // The --root rows: the parent declares `#[cfg(test)] mod foo;`, another file pulls foo in.
    let tmp = TempDir::new("cfgother");
    tmp.write("src/lib.rs", "#[cfg(test)]\nmod foo;\npub mod bar;\n");
    tmp.write("src/bar.rs", "fn a() {}\n");
    for (name, line) in [
        ("cfg_inc_other", "include!(\"foo.rs\");"),
        ("cfg_path_other", "#[path = \"foo.rs\"] pub mod evil;"),
    ] {
        let d = format!("{}{}", add_after_a("src/bar.rs", line), new_file("src/foo.rs", &[&U[1..]]));
        let r = verify_root(&d, tmp.path());
        assert_ne!(r.verdict(), Verdict::Clear, "{name}: {:?}", r.findings);
    }
    let tmp = TempDir::new("buildrs");
    tmp.write("src/lib.rs", "#[cfg(test)]\nmod foo;\n");
    tmp.write("Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    let d = format!(
        "{}{}{}",
        new_file("build.rs", &["fn main() { println!(\"cargo:rustc-cfg=test\"); }"]),
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n #[cfg(test)]\n mod foo;\n+#[cfg(test)] pub use foo::f;\n",
        new_file("src/foo.rs", &[&U[1..]])
    );
    let r = verify_root(&d, tmp.path());
    assert_ne!(r.verdict(), Verdict::Clear, "buildrs_cfgtest: {:?}", r.findings);
}

#[test]
fn r3h3_d1_exempt_hit_is_unknown_test_path_hit() {
    // Only the test exemption stands between this hit and the verdict.
    let d = new_file("tests/evil.rs", &[&U[1..]]);
    let r = verify(&d);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "test_path_hit"), "{:?}", r.findings);
    let d = new_file("app/tests/test_x.py", &["import os", "def run(cmd): os.system(cmd)"]);
    assert!(has(&verify(&d), "test_path_hit"));
}

// ---------------------------------------------------------------------------------------------
// R3-H4: the hunk's new-start number turned off the raw reading and the --root lexing.
// ---------------------------------------------------------------------------------------------

const RAW_BASE: &str = "pub const HELP: &str = r#\"\nusage: tool\nmore text\n\"#;\n";
const RAW_LINE: &str = "+\"#; pub fn f(p: *const u8) -> u8 { unsafe { *p } } pub const MORE: &str = r#\"";

#[test]
fn r3h4_new_start_number_proves_nothing() {
    let lie_raw = format!("{LIB_HEAD}@@ -2,2 +1,3 @@\n usage: tool\n{RAW_LINE}\n more text\n");
    let tmp = TempDir::new("lieraw");
    tmp.write("src/lib.rs", RAW_BASE);
    assert_not_clear(&lie_raw, "lie_raw");
    let r = verify_root(&lie_raw, tmp.path());
    assert_ne!(r.verdict(), Verdict::Clear, "lie_raw --root: {:?}", r.findings);

    // summonr's n_oldpos (-3 +1) and n_line1_offset (-1 +1, placed by GNU patch at offset 2).
    let tmp2 = TempDir::new("oldpos");
    tmp2.write("src/lib.rs", &format!("// a\n// b\n{RAW_BASE}"));
    for (name, hdr) in [("n_oldpos", "@@ -3,2 +1,3 @@"), ("n_line1_offset", "@@ -1,2 +1,3 @@")] {
        let d = format!("{LIB_HEAD}{hdr}\n usage: tool\n{RAW_LINE}\n more text\n");
        assert_not_clear(&d, name);
        let r = verify_root(&d, tmp2.path());
        assert_ne!(r.verdict(), Verdict::Clear, "{name} --root: {:?}", r.findings);
    }

    let lie_py = "diff --git a/app/run2.py b/app/run2.py\n--- a/app/run2.py\n+++ b/app/run2.py\n@@ -4,2 +1,3 @@\n     more\n+    \"\"\"; os.system(cmd); \"\"\"\n     \"\"\"\n";
    let tmp3 = TempDir::new("liepy");
    tmp3.write(
        "app/run2.py",
        "import os\ndef f(cmd):\n    \"\"\"doc\n    more\n    \"\"\"\n    return 1\n",
    );
    assert_not_clear(lie_py, "lie_py");
    let r = verify_root(lie_py, tmp3.path());
    assert_ne!(r.verdict(), Verdict::Clear, "lie_py --root: {:?}", r.findings);
}

#[test]
fn r3h4_root_post_image_is_built_whatever_the_new_start() {
    // A hunk that claims line 1 and is at line 1: --root lexes the file and sees the comment
    // is a comment (no raw reading needed), so the verdict is clear only through --root.
    let tmp = TempDir::new("rootl1");
    tmp.write("src/a.rs", "/* head\n*/\nfn a() {}\n");
    let d = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,2 @@\n /* head\n+unsafe { } is only mentioned here\n";
    assert_ne!(verify(d).verdict(), Verdict::Clear);
    let r = verify_root(d, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// R3-H5: code that #[path] or include! compiles from a non-code file.
// ---------------------------------------------------------------------------------------------

#[test]
fn r3h5_path_or_include_of_a_non_code_file_is_code_include() {
    let tmp = TempDir::new("r3h5");
    tmp.write("src/lib.rs", "fn a() {}\n");
    for (name, line, target) in [
        ("n_path_attr", "#[path = \"notes.txt\"] pub mod notes;", "src/notes.txt"),
        ("n_include_md", "include!(\"notes.md\");", "src/notes.md"),
        ("n_include_str", "const S: &str = include_str!(\"notes.md\");", "src/notes.md"),
    ] {
        let d = format!("{}{}", add_after_a("src/lib.rs", line), new_file(target, &[&U[1..]]));
        assert_not_clear(&d, name);
        let r = verify_root(&d, tmp.path());
        assert!(has(&r, "code_include"), "{name}: {:?}", r.findings);
    }
    // A target that is a .rs file scanned in the same diff needs no abstention.
    let d = format!(
        "{}{}",
        add_after_a("src/lib.rs", "#[path = \"other.rs\"] pub mod other;"),
        new_file("src/other.rs", &["pub fn ok() {}"])
    );
    let r = verify_root(&d, tmp.path());
    assert!(!has(&r, "code_include"), "{:?}", r.findings);
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    // Cargo.toml target paths and build.rs changes are routes too.
    let bin_txt = format!(
        "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,2 +1,5 @@\n [package]\n name = \"x\"\n+[[bin]]\n+name = \"tool\"\n+path = \"src/bin/tool.txt\"\n{}",
        new_file("src/bin/tool.txt", &["fn main() { unsafe { std::hint::unreachable_unchecked() } }"])
    );
    assert!(has(&verify(&bin_txt), "code_include"));
    assert_ne!(verify(&bin_txt).verdict(), Verdict::Clear);
    let build = new_file("build.rs", &["fn main() { println!(\"cargo:rustc-cfg=test\"); }"]);
    let r = verify(&build);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"));
    // gate-diff: an include from a scoped file of an unscoped one.
    let g = format!(
        "{}{}",
        add_after_a("src/main.rs", "include!(\"../notes.txt\");"),
        new_file("notes.txt", &["fn x() { std::process::exit(1); }"])
    );
    assert_ne!(gate(&g, &wards_exit()).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// R3-H6 / R3-M2: Python reads the source differently from scry.
// ---------------------------------------------------------------------------------------------

#[test]
fn r3h6_python_utf7_coding_cookie_is_unknown() {
    let d = new_file(
        "app/run.py",
        &["# -*- coding: utf-7 -*-", "import os", "def run(cmd):", "    pass", "#+AAo-os.sys+AHQ-em(cmd)"],
    );
    assert_not_clear(&d, "n_utf7");
    assert!(has(&verify(&d), "python_source_encoding"));
    for ok in ["# -*- coding: utf-8 -*-", "# coding=utf-8-sig", "# vim: set fileencoding=ascii :"] {
        let d = new_file("app/ok.py", &[ok, "import os"]);
        assert_eq!(verify(&d).verdict(), Verdict::Clear, "{ok}: {:?}", verify(&d).findings);
    }
    // S3: latin-1 and iso-8859-1 now give unknown (python_source_encoding).
    for bad in ["# coding=latin-1", "# -*- coding: iso-8859-1 -*-"] {
        let d = new_file("app/bad.py", &[bad, "import os"]);
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "{bad}: {:?}", r.findings);
        assert!(has(&r, "python_source_encoding"), "{bad}: {:?}", r.findings);
    }
}

#[test]
fn r3m2_python_non_ascii_code_is_unknown() {
    let d = new_file(
        "app/run.py",
        &["import os", "def run(cmd): \u{ff4f}\u{ff53}.\u{ff53}\u{ff59}\u{ff53}\u{ff54}\u{ff45}\u{ff4d}(cmd)"],
    );
    assert_not_clear(&d, "n_nfkc");
    assert!(has(&verify(&d), "python_non_ascii_code"));
    // Non-ASCII in strings and comments is fine.
    let d = new_file("app/ok.py", &["s = 'caf\u{e9}'  # \u{2014} note"]);
    assert_eq!(verify(&d).verdict(), Verdict::Clear, "{:?}", verify(&d).findings);
}

// ---------------------------------------------------------------------------------------------
// R3-M1: a comment splits the tokens and the hunk starts inside a string.
// ---------------------------------------------------------------------------------------------

#[test]
fn r3m1_hunk_starting_inside_a_string_is_never_clear() {
    let tmp = TempDir::new("dualrs");
    tmp.write("src/lib.rs", "pub const HELP: &str = \"\nusage: tool\nmore text\n\";\n");
    let dual_rs = format!(
        "{LIB_HEAD}@@ -2,2 +2,3 @@\n usage: tool\n+\"; pub fn f(p: *const u8) -> u8 {{ unsafe/*\"*/{{ *p }} }} pub const MORE: &str = \"\n more text\n"
    );
    let tmp2 = TempDir::new("dualraw");
    tmp2.write("src/lib.rs", RAW_BASE);
    let dual_raw = format!(
        "{LIB_HEAD}@@ -2,2 +2,3 @@\n usage: tool\n+\"#; pub fn f(p: *const u8) -> u8 {{ unsafe/*\"#*/{{ *p }} }} pub const MORE: &str = r#\"\n more text\n"
    );
    let tmp3 = TempDir::new("dualpy");
    tmp3.write(
        "app/run.py",
        "import os, yaml\ndef f(x):\n    s = \"\"\"doc\n    more\n    \"\"\"\n    return 1\n",
    );
    let dual_py = "diff --git a/app/run.py b/app/run.py\n--- a/app/run.py\n+++ b/app/run.py\n@@ -4,2 +4,4 @@\n     more\n+\"\"\";data = yaml.load(x) # SafeLoader\n+    t = \"\"\"\n     \"\"\"\n";
    for (name, d, root, hit) in [
        ("dual_rs", dual_rs.as_str(), tmp.path(), "rust.unsafe"),
        ("dual_raw", dual_raw.as_str(), tmp2.path(), "rust.unsafe"),
        ("dual_py", dual_py, tmp3.path(), "py.yaml_unsafe_load"),
    ] {
        assert_not_clear(d, name);
        assert!(has(&verify(d), "context_missing"), "{name}: {:?}", verify(d).findings);
        let r = verify_root(d, root);
        assert_eq!(r.verdict(), Verdict::Flag, "{name} --root: {:?}", r.findings);
        assert!(has(&r, hit), "{name} --root: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// R3-M3 / R3-L3: git show, git log -p and GNU diff -ru output.
// ---------------------------------------------------------------------------------------------

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn git_show(message: &str, diff: &str) -> String {
    format!(
        "commit {SHA}\nAuthor: A <a@example.com>\nDate:   Mon Jan 1 00:00:00 2024 +0000\n\n{message}\n\n{diff}"
    )
}

#[test]
fn r3m3_git_show_and_git_log_output_is_judged() {
    let tmp = TempDir::new("r3m3");
    tmp.write("src/lib.rs", "fn a() {}\n");
    tmp.write("src/b.rs", "fn a() {}\n");
    let benign = add_after_a("src/lib.rs", "fn b() {}");
    let bad = add_after_a("src/lib.rs", &U[1..]);
    let d = git_show("    tidy\n\n    Longer text: --- here, 1. item.", &benign);
    let r = verify_root(&d, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    let d = git_show("    tidy", &bad);
    assert_eq!(verify_root(&d, tmp.path()).verdict(), Verdict::Flag);
    // git log -p: two commits, the second with decorations and a Merge: header.
    let log = format!(
        "{}commit {SHA} (HEAD -> main, origin/main)\nMerge: 0123456 89abcde\nAuthor: A <a@example.com>\nDate:   Mon Jan 1 00:00:00 2024 +0000\n\n    second\n\n{}",
        git_show("    first", &benign),
        add_after_a("src/b.rs", "fn c() {}")
    );
    let r = verify_root(&log, tmp.path());
    assert_eq!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    // An indented diff in the message still aborts (GNU patch would apply it).
    for body in ["    --- a/src/lib.rs", "    @@ -1 +1,2 @@", "    1a2", "  not four spaces"] {
        let d = git_show(&format!("    tidy\n{body}"), &benign);
        let r = verify(&d);
        assert!(has(&r, "unsupported_format"), "{body:?}: {:?}", r.findings);
    }
}

#[test]
fn r3l3_gnu_diff_r_output_is_judged() {
    let tmp = TempDir::new("r3l3");
    tmp.write("src/lib.rs", "fn a() {}\n");
    tmp.write("src/c.rs", "fn a() {}\n");
    let d = "Only in a: x\ndiff -u a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\t2024-01-01 00:00:00\n+++ b/src/lib.rs\t2024-01-01 00:00:00\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\nOnly in b: y\ndiff -ruN a/src/c.rs b/src/c.rs\n--- a/src/c.rs\n+++ b/src/c.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\n";
    let manifest = ContextRoot::build_manifest_for_dir(tmp.path()).unwrap();
    let mut root = ContextRoot::open_with_manifest(tmp.path(), &manifest).unwrap();
    let r = verify_diff(d, Some(&mut root), &no_git());
    // S11: traditional `diff -u` lacks `index` headers, so --root returns `root_not_parent` (never `unsupported_format`).
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "root_not_parent"), "{:?}", r.findings);
    assert!(!has(&r, "unsupported_format"), "{:?}", r.findings);
    // A `diff -u` line followed by anything but its `--- ` header is not accepted.
    let d = "diff -u a/src/lib.rs b/src/lib.rs\nsome text\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\n";
    assert!(has(&verify(d), "unsupported_format"));
}

// ---------------------------------------------------------------------------------------------
// R3-L1: git leaving a child that holds stdout must not outlast the deadline.
// ---------------------------------------------------------------------------------------------

fn fake_git(dir: &TempDir, script: &str) -> &'static str {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.write("git", script);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    Box::leak(p.to_string_lossy().into_owned().into_boxed_str())
}

fn alive(pid: &str) -> bool {
    Path::new(&format!("/proc/{}", pid.trim())).exists()
        && !std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()))
            .unwrap_or_default()
            .contains(") Z ")
}

#[test]
fn r3l1_git_that_hangs_is_bounded_and_its_children_are_killed() {
    let dir = TempDir::new("fakegit");
    let pidfile = dir.path().join("sleep.pid");
    // git (sh) waits on a child that holds stdout: kill the group, not just sh.
    let git = fake_git(
        &dir,
        &format!("#!/bin/sh\nsleep 15 &\necho $! > {}\nwait\n", pidfile.display()),
    );
    let limits = Limits {
        git: Some(git),
        budget: Duration::from_secs(2),
        ..Limits::default()
    };
    let d = add_after_a("src/lib.rs", "fn b() {}");
    let t = Instant::now();
    let r = verify_diff(&d, None, &limits);
    assert!(t.elapsed() < Duration::from_secs(10), "took {:?}", t.elapsed());
    assert_ne!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
    std::thread::sleep(Duration::from_millis(200));
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    assert!(!alive(&pid), "git's child {pid} outlived the timeout");
}

#[test]
fn r3l1_git_that_exits_but_leaves_stdout_open_is_bounded() {
    let dir = TempDir::new("fakegit2");
    // git exits at once; a background child keeps stdout open.
    let git = fake_git(&dir, "#!/bin/sh\n(sleep 15) &\necho 'git version 9.9.9'\nexit 0\n");
    let limits = Limits {
        git: Some(git),
        budget: Duration::from_secs(2),
        ..Limits::default()
    };
    let d = add_after_a("src/lib.rs", "fn b() {}");
    let t = Instant::now();
    let r = verify_diff(&d, None, &limits);
    assert!(t.elapsed() < Duration::from_secs(10), "took {:?}", t.elapsed());
    assert_ne!(r.verdict(), Verdict::Clear, "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// R3-L2: one input per fix layer that only that layer catches.
// ---------------------------------------------------------------------------------------------

#[test]
fn r3l2_mode_type_conflict_alone_makes_an_inert_file_unknown() {
    // N-H2 layer: a symlink/regular mix on a .md file. Nothing else in it is suspect.
    let d = "diff --git a/docs/a.md b/docs/a.md\nold mode 120000\nnew mode 100644\n--- a/docs/a.md\n+++ b/docs/a.md\n@@ -1,1 +1,2 @@\n # a\n+more\n";
    let r = verify_diff(d, None, &no_git());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "header_conflict"), "{:?}", r.findings);
}

#[test]
fn r3l2_gnu_patch_start_and_between_catch_all_each_have_an_input() {
    let one = add_after_a("src/a.rs", "fn b() {}");
    // gnu_patch_would_start alone: an indented normal-diff command in an mbox body.
    let d = mbox("", &format!("msg\n\n  1a2\n---\n src/a.rs | 1 +\n\n{one}-- \n2.56.1\n"));
    let r = verify_diff(&d, None, &no_git());
    assert!(has(&r, "unsupported_format"), "{:?}", r.findings);
    // ... and `X--- a/src/lib.rs` in Free (GNU patch skips the X).
    let d = format!("X--- a/src/lib.rs\n{one}");
    assert!(has(&verify_diff(&d, None, &no_git()), "unsupported_format"));
    // The Between catch-all alone: free text that no applier reads.
    let d = format!("some text\n{one}");
    assert!(has(&verify_diff(&d, None, &no_git()), "unsupported_format"));
}

#[test]
fn r3l2_invalid_path_alone_makes_a_harmless_file_unknown() {
    // N-L4 layer: a non-test path with `..` and harmless content.
    let d = new_file("src/../src/x.rs", &["fn a() {}"]);
    let r = verify_diff(&d, None, &no_git());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "invalid_path"), "{:?}", r.findings);
}
