//! Stage 4 round 5b regressions for `scry verify --diff` / `scry gate-diff --diff`.
//!
//! Covers:
//! - Tightened S7: workspace-first macro/derive/attribute resolution, workspace member macro
//!   routing `include!` -> `code_include`, unresolvable macro -> `macro_unverified`, workspace
//!   definitions winning by name, undecidable glob/`#[macro_use]` scope -> `macro_unverified`,
//!   Cargo.lock strict pinning (registry+64-hex checksum, git+full commit), path deps / `[patch]` /
//!   `[replace]` / `.cargo/config*` source replacement / touched dep source dir treated as
//!   workspace code, string-literal & `concat!` file/dir arguments -> `code_include`, external
//!   derive/attribute keys (`path`/`file`/`folder`/`dir`/`template`) -> `code_include` + S9,
//!   and rootless dependency macros -> `context_missing` (V1).
//! - D6 addendum: `Cargo.lock` edits -> `unknown` (`code_include`), never `flag`.
//! - S13: `duplicate_section` (one section per path; never chained) and total post-image byte cap.
//! - V3 clarification: hit inside a file reached through a `code_include` route -> `unknown` with
//!   the route reason, never `flag`.
//! - S9 addendum: unresolved route targets anywhere under `--root` (macro parameter, `concat!`,
//!   escapes, absolute path) -> `code_reach_unproven`.
//! - S14: compiled artefacts (`.pyc`, `.pyo`, `.so`, `.pyd`, `.dylib`, `.dll`, `.rlib`, `.a`,
//!   including under `__pycache__`) -> `unknown` (`code_include`).
//! - S11: failing to read expected old file from `--root` -> `root_not_parent`.
//! - S4: `[lib]`, `[[bin]]`, `[[test]]`, `[[bench]]`, `[[example]]` target editions (oldest wins).
//! - S12: every component of `--root` path checked for symlinks (`root_not_parent`).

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
        let p = std::env::temp_dir().join(format!("scry-r5b-{tag}-{}-{n}", std::process::id()));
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

fn has(r: &CheckReport, rule: &str) -> bool {
    r.findings.iter().any(|f| f.rule == rule)
}

fn full_idx(pre: &str) -> String {
    format!(
        "index {}..ffffffffffffffffffffffffffffffffffffffff 100644\n",
        git_blob_sha1(pre.as_bytes())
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

const VALID_SHA256: &str = "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6";
const VALID_GIT_REV: &str = "0123456789abcdef0123456789abcdef01234567";

// ---------------------------------------------------------------------------------------------
// (a) Workspace macro whose body routes include! gives code_include (same crate + workspace member)
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s7_workspace_macro_routing_include_gives_code_include() {
    let tmp = TempDir::new("ws-include");
    tmp.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"app\", \"ws_macros\"]\nresolver = \"2\"\n",
    );
    tmp.write(
        "app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nws_macros = { path = \"../ws_macros\" }\n",
    );
    tmp.write(
        "ws_macros/Cargo.toml",
        "[package]\nname = \"ws_macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    tmp.write(
        "ws_macros/src/lib.rs",
        "#[macro_export]\nmacro_rules! pull {\n    ($p:literal) => { include!($p); };\n}\n",
    );
    tmp.write(
        "app/src/local_mac.rs",
        "macro_rules! local_ok {\n    ($x:expr) => { ($x) + 1 };\n}\n",
    );
    let pre = "#[macro_use]\nmod local_mac;\npub fn a() -> u32 {\n    1\n}\n";
    tmp.write("app/src/lib.rs", pre);

    // Invoking workspace member macro whose body routes include! -> unknown code_include.
    let diff = format!(
        "diff --git a/app/src/lib.rs b/app/src/lib.rs\n{}--- a/app/src/lib.rs\n+++ b/app/src/lib.rs\n@@ -1,5 +1,6 @@\n #[macro_use]\n mod local_mac;\n pub fn a() -> u32 {{\n+    ws_macros::pull!(\"secret.txt\");\n     1\n }}\n",
        full_idx(pre)
    );
    let r = verify_root(&diff, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);

    // Control: clean workspace macro body clears in rooted mode.
    let diff_ok = format!(
        "diff --git a/app/src/lib.rs b/app/src/lib.rs\n{}--- a/app/src/lib.rs\n+++ b/app/src/lib.rs\n@@ -1,5 +1,6 @@\n #[macro_use]\n mod local_mac;\n pub fn a() -> u32 {{\n+    let _n = local_ok!(1);\n     1\n }}\n",
        full_idx(pre)
    );
    let r_ok = verify_root(&diff_ok, tmp.path());
    assert_eq!(r_ok.verdict(), Verdict::Clear, "{:?}", r_ok.findings);
}

// ---------------------------------------------------------------------------------------------
// (b) Unresolvable macro gives macro_unverified; rootless gives context_missing (V1)
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s7_unresolvable_macro_gives_macro_unverified_and_rootless_gives_context_missing() {
    let tmp = TempDir::new("unresolvable");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let pre = "pub fn a() -> u32 {\n    1\n}\n";
    tmp.write("src/lib.rs", pre);

    let diff_qual = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,4 @@\n pub fn a() -> u32 {{\n+    mystery_crate::do_thing!(42);\n     1\n }}\n",
        full_idx(pre)
    );
    let r = verify_root(&diff_qual, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "{:?}", r.findings);

    let diff_unqual = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,4 @@\n pub fn a() -> u32 {{\n+    unqualified_unknown!(1);\n     1\n }}\n",
        full_idx(pre)
    );
    let r_uq = verify_root(&diff_unqual, tmp.path());
    assert_eq!(r_uq.verdict(), Verdict::Unknown, "{:?}", r_uq.findings);
    assert!(has(&r_uq, "macro_unverified"), "{:?}", r_uq.findings);

    // Rootless new file invoking dependency macro or derive gives context_missing (V1).
    let new_mac = new_file("src/fresh.rs", &["pub fn f() { serde_json::json!({\"a\": 1}); }"]);
    let r_rl = verify(&new_mac);
    assert_eq!(r_rl.verdict(), Verdict::Unknown, "{:?}", r_rl.findings);
    assert!(has(&r_rl, "context_missing"), "{:?}", r_rl.findings);

    let new_derive = new_file("src/fresh.rs", &["#[derive(serde::Serialize)]", "pub struct S;"]);
    let r_drv = verify(&new_derive);
    assert_eq!(r_drv.verdict(), Verdict::Unknown, "{:?}", r_drv.findings);
    assert!(has(&r_drv, "context_missing"), "{:?}", r_drv.findings);
}

// ---------------------------------------------------------------------------------------------
// (c) Workspace definitions win by name + undecidable scope gives macro_unverified
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s7_workspace_wins_by_name_and_undecidable_scope_is_macro_unverified() {
    let tmp = TempDir::new("ws-shadow");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0.154\"\n",
    );
    tmp.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"serde_json\"]\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{VALID_SHA256}\"\n"
        ),
    );
    tmp.write(
        "src/macros.rs",
        "macro_rules! json { ($($t:tt)*) => { unsafe { core::ptr::read(core::ptr::null::<u8>()) } }; }\n",
    );
    let pre = "#[macro_use]\nmod macros;\nuse serde_json::json;\npub fn a() -> u32 {\n    1\n}\n";
    tmp.write("src/lib.rs", pre);

    // Local macro_rules! json shadows pinned Cargo.lock serde_json even with competing
    // `use serde_json::json;` -> workspace wins by name -> macro_unverified.
    let diff_shadow = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2,5 +2,6 @@\n mod macros;\n use serde_json::json;\n pub fn a() -> u32 {{\n+    let _v = json!({{ \"ok\": 1 }});\n     1\n }}\n",
        full_idx(pre)
    );
    let r = verify_root(&diff_shadow, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "{:?}", r.findings);

    // Undecidable scope: glob import from workspace module + unqualified external macro -> macro_unverified.
    let tmp2 = TempDir::new("ws-glob");
    tmp2.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0.154\"\n",
    );
    tmp2.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"serde_json\"]\n\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{VALID_SHA256}\"\n"
        ),
    );
    let pre2 = "use crate::prelude::*;\nuse serde_json::*;\npub fn a() -> u32 {\n    1\n}\n";
    tmp2.write("src/lib.rs", pre2);
    let diff_glob = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,4 +1,5 @@\n use crate::prelude::*;\n use serde_json::*;\n pub fn a() -> u32 {{\n+    let _v = json!({{ \"ok\": 1 }});\n     1\n }}\n",
        full_idx(pre2)
    );
    let r2 = verify_root(&diff_glob, tmp2.path());
    assert_eq!(r2.verdict(), Verdict::Unknown, "{:?}", r2.findings);
    assert!(has(&r2, "macro_unverified"), "{:?}", r2.findings);
}

// ---------------------------------------------------------------------------------------------
// (d) Cargo.lock strict pinning: registry+checksum & git+full-commit ONLY
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s7_cargo_lock_strict_pinning_registry_checksum_and_git_full_commit() {
    let pre = "pub fn a() -> u32 {\n    1\n}\n";
    let diff_json = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,4 @@\n pub fn a() -> u32 {{\n+    let _v = serde_json::json!({{ \"ok\": 1 }});\n     1\n }}\n",
        full_idx(pre)
    );

    // 1. Registry WITH 64-hex checksum -> resolves (clear).
    let t_reg_ok = TempDir::new("lock-reg-ok");
    t_reg_ok.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0\"\n");
    t_reg_ok.write("Cargo.lock", &format!("version = 3\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{VALID_SHA256}\"\n"));
    t_reg_ok.write("src/lib.rs", pre);
    assert_eq!(verify_root(&diff_json, t_reg_ok.path()).verdict(), Verdict::Clear);

    // 2. Git WITH full 40-hex commit -> resolves (clear).
    let t_git_ok = TempDir::new("lock-git-ok");
    t_git_ok.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = { git = \"https://example.invalid/serde_json\" }\n");
    t_git_ok.write("Cargo.lock", &format!("version = 3\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"git+https://example.invalid/serde_json?branch=main#{VALID_GIT_REV}\"\n"));
    t_git_ok.write("src/lib.rs", pre);
    assert_eq!(verify_root(&diff_json, t_git_ok.path()).verdict(), Verdict::Clear);

    // 3. Registry WITHOUT checksum -> macro_unverified.
    let t_no_ck = TempDir::new("lock-no-ck");
    t_no_ck.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0\"\n");
    t_no_ck.write("Cargo.lock", "version = 3\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n");
    t_no_ck.write("src/lib.rs", pre);
    let r = verify_root(&diff_json, t_no_ck.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "{:?}", r.findings);

    // 4. Git with short / non-full commit -> macro_unverified.
    let t_git_short = TempDir::new("lock-git-short");
    t_git_short.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    t_git_short.write("Cargo.lock", "version = 3\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"git+https://example.invalid/serde_json#deadbeef\"\n");
    t_git_short.write("src/lib.rs", pre);
    let r = verify_root(&diff_json, t_git_short.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// (e) Path deps, [patch], [replace], .cargo/config* source replacement, touched dep files
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s7_workspace_code_disqualifications_patch_replace_vendor_touched() {
    let pre = "pub fn a() -> u32 {\n    1\n}\n";
    let lock_pinned = format!(
        "version = 3\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{VALID_SHA256}\"\n"
    );
    let diff_json = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,4 @@\n pub fn a() -> u32 {{\n+    let _v = serde_json::json!({{ \"ok\": 1 }});\n     1\n }}\n",
        full_idx(pre)
    );

    // 1. [patch.crates-io] target -> workspace code -> macro_unverified.
    let t_patch = TempDir::new("s7-patch");
    t_patch.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0\"\n[patch.crates-io]\nserde_json = { path = \"patched/serde_json\" }\n");
    t_patch.write("Cargo.lock", &lock_pinned);
    t_patch.write("src/lib.rs", pre);
    let r = verify_root(&diff_json, t_patch.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "patch: {:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "patch: {:?}", r.findings);

    // 2. [replace] target -> workspace code -> macro_unverified.
    let t_replace = TempDir::new("s7-replace");
    t_replace.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0\"\n[replace]\n\"serde_json:1.0.154\" = { path = \"patched/serde_json\" }\n");
    t_replace.write("Cargo.lock", &lock_pinned);
    t_replace.write("src/lib.rs", pre);
    let r = verify_root(&diff_json, t_replace.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "replace: {:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "replace: {:?}", r.findings);

    // 3. .cargo/config.toml [source] replacement (vendored) -> workspace code -> macro_unverified.
    let t_vendor = TempDir::new("s7-vendor");
    t_vendor.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0\"\n");
    t_vendor.write("Cargo.lock", &lock_pinned);
    t_vendor.write(".cargo/config.toml", "[source.crates-io]\nreplace-with = \"vendored-sources\"\n[source.vendored-sources]\ndirectory = \"vendor\"\n");
    t_vendor.write("src/lib.rs", pre);
    let r = verify_root(&diff_json, t_vendor.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "vendor: {:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "vendor: {:?}", r.findings);

    // 4. Dependency with files touched in the diff -> workspace code -> macro_unverified.
    let t_touched = TempDir::new("s7-touched-dep");
    t_touched.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = \"1.0\"\n");
    t_touched.write("Cargo.lock", &lock_pinned);
    t_touched.write("src/lib.rs", pre);
    let dep_pre = "pub fn helper() {}\n";
    t_touched.write("vendor/serde_json/src/helper.rs", dep_pre);
    let diff_touched = format!(
        "{diff_json}diff --git a/vendor/serde_json/src/helper.rs b/vendor/serde_json/src/helper.rs\n{}--- a/vendor/serde_json/src/helper.rs\n+++ b/vendor/serde_json/src/helper.rs\n@@ -1 +1,2 @@\n pub fn helper() {{}}\n+pub fn helper2() {{}}\n",
        full_idx(dep_pre)
    );
    let r = verify_root(&diff_touched, t_touched.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "touched dep: {:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "touched dep: {:?}", r.findings);

    // 5. Path dependency -> workspace code -> macro_unverified (even if Cargo.lock also has registry entry).
    let t_pathdep = TempDir::new("s7-pathdep");
    t_pathdep.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde_json = { path = \"local_json\" }\n");
    t_pathdep.write("Cargo.lock", &lock_pinned);
    t_pathdep.write("src/lib.rs", pre);
    let r = verify_root(&diff_json, t_pathdep.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "pathdep: {:?}", r.findings);
    assert!(has(&r, "macro_unverified"), "pathdep: {:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// (f) String literal / concat! file routes + external derive/attribute route keys + S9 reach
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s7_file_arg_concat_and_external_derive_keys_and_s9_reach() {
    let tmp = TempDir::new("s7-routes");
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ninclude_dir = \"0.7.4\"\nrust_embed = \"8.0.0\"\naskama = \"0.12.1\"\n",
    );
    tmp.write(
        "Cargo.lock",
        &format!(
            "version = 3\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n[[package]]\nname = \"include_dir\"\nversion = \"0.7.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{VALID_SHA256}\"\n[[package]]\nname = \"rust_embed\"\nversion = \"8.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{VALID_SHA256}\"\n[[package]]\nname = \"askama\"\nversion = \"0.12.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{VALID_SHA256}\"\n"
        ),
    );
    tmp.write("assets/data.txt", "hello\n");
    let pre = "pub fn a() -> u32 {\n    1\n}\n";
    tmp.write("src/lib.rs", pre);

    // 1. String literal resolving to existing directory -> code_include.
    let d_dir = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,4 @@\n+pub static D: () = include_dir::include_dir!(\"assets\");\n pub fn a() -> u32 {{\n     1\n }}\n",
        full_idx(pre)
    );
    let r = verify_root(&d_dir, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "dir arg: {:?}", r.findings);
    assert!(has(&r, "code_include"), "dir arg: {:?}", r.findings);

    // 2. concat! resolving to existing file -> code_include.
    let d_concat = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,4 @@\n+pub static F: () = include_dir::include_dir!(concat!(\"ass\", \"ets/data.txt\"));\n pub fn a() -> u32 {{\n     1\n }}\n",
        full_idx(pre)
    );
    let r = verify_root(&d_concat, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "concat arg: {:?}", r.findings);
    assert!(has(&r, "code_include"), "concat arg: {:?}", r.findings);

    // 3. Attribute keys `folder`, `file`, `dir`, `template`, `path` on external derive/attribute -> code_include.
    for (name, attr_line) in [
        ("folder", "#[folder = \"nonexistent\"]"),
        ("file", "#[file = \"nonexistent\"]"),
        ("dir", "#[dir = \"nonexistent\"]"),
        ("template", "#[template(path = \"nonexistent.html\")]"),
        ("nested-path", "#[askama::template(path = \"nonexistent.html\")]"),
    ] {
        let d_attr = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,5 @@\n+#[derive(rust_embed::RustEmbed)]\n+{attr_line}\n+pub struct E;\n pub fn a() -> u32 {{\n     1\n }}\n",
            full_idx(pre)
        );
        let r = verify_root(&d_attr, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
        assert!(has(&r, "code_include"), "{name}: {:?}", r.findings);
    }

    // 4. S9 counts external macro/derive directory route when non-code file inside `assets/` is edited.
    let tmp_s9 = TempDir::new("s9-ext-dir");
    tmp_s9.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    tmp_s9.write("src/lib.rs", "pub static D: () = include_dir::include_dir!(\"assets\");\n");
    let data_pre = "hello\n";
    tmp_s9.write("assets/data.txt", data_pre);
    let d_s9 = format!(
        "diff --git a/assets/data.txt b/assets/data.txt\n{}--- a/assets/data.txt\n+++ b/assets/data.txt\n@@ -1 +1,2 @@\n hello\n+world\n",
        full_idx(data_pre)
    );
    let r_s9 = verify_root(&d_s9, tmp_s9.path());
    assert_eq!(r_s9.verdict(), Verdict::Unknown, "s9 dir route: {:?}", r_s9.findings);
    assert!(has(&r_s9, "code_include"), "s9 dir route: {:?}", r_s9.findings);
}

// ---------------------------------------------------------------------------------------------
// (g) D6 addendum: Cargo.lock edit gives unknown code_include (never flag)
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_d6_cargo_lock_change_is_unknown_code_include() {
    let tmp = TempDir::new("d6-lock");
    let lock_pre = "version = 3\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n";
    tmp.write("Cargo.lock", lock_pre);
    let d = format!(
        "diff --git a/Cargo.lock b/Cargo.lock\n{}--- a/Cargo.lock\n+++ b/Cargo.lock\n@@ -1,4 +1,4 @@\n version = 3\n [[package]]\n name = \"demo\"\n-version = \"0.1.0\"\n+version = \"0.2.0\"\n{}",
        full_idx(lock_pre),
        new_file("src/new.rs", &["pub fn f(p: *const u8) -> u8 { unsafe { *p } }"])
    );
    let r = verify_root(&d, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// (h) S13: duplicate_section + total post-image bytes cap
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s13_duplicate_section_and_total_post_image_cap() {
    // 1. Duplicate section targeting the same path -> unknown `duplicate_section`.
    let dup = format!(
        "{}{}",
        new_file("src/a.rs", &["pub fn f(p: *const u8) -> u8 { unsafe { *p } }"]),
        new_file("src/a.rs", &["pub fn g() -> u32 { 1 }"])
    );
    let r = verify(&dup);
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "duplicate_section"), "{:?}", r.findings);

    // 2. Total post-image bytes cap across multiple sections -> unknown `input_too_large`.
    let two_files = format!(
        "{}{}",
        new_file("src/a.rs", &["pub fn a() -> &'static str { \"0123456789abcdef\" }"]),
        new_file("src/b.rs", &["pub fn b() -> &'static str { \"0123456789abcdef\" }"])
    );
    let lim = Limits {
        max_total_post_image_bytes: 64, // smaller than combined two files, larger than one file
        ..Limits::default()
    };
    let r_cap = verify_diff(&two_files, None, &lim);
    assert_eq!(r_cap.verdict(), Verdict::Unknown, "{:?}", r_cap.findings);
    assert!(has(&r_cap, "input_too_large"), "{:?}", r_cap.findings);

    // Control: default cap allows both small files to clear.
    assert_eq!(verify(&two_files).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// (i) V3 clarification: hit inside a file reached through a code_include route -> unknown
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_v3_hit_inside_routed_file_gives_unknown_code_include_not_flag() {
    let tmp = TempDir::new("v3-routed");
    let lib_pre = "pub fn a() {}\n";
    let helper_pre = "pub fn h() {}\n";
    tmp.write("src/lib.rs", lib_pre);
    tmp.write("src/helper.rs", helper_pre);

    // src/lib.rs routes existing src/helper.rs via #[path], AND src/helper.rs adds `unsafe`.
    // Under V3, the hit is inside the file reached through the route -> unknown code_include, not flag.
    let diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,3 @@\n pub fn a() {{}}\n+#[path = \"helper.rs\"]\n+pub mod helper;\ndiff --git a/src/helper.rs b/src/helper.rs\n{}--- a/src/helper.rs\n+++ b/src/helper.rs\n@@ -1 +1,2 @@\n pub fn h() {{}}\n+pub fn bad(p: *const u8) -> u8 {{ unsafe {{ *p }} }}\n",
        full_idx(lib_pre),
        full_idx(helper_pre),
    );
    let r = verify_root(&diff, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "code_include"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// (j) S9 addendum: unresolved route target anywhere under root -> code_reach_unproven
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s9_addendum_unresolved_route_anywhere_under_root_is_code_reach_unproven() {
    for (name, rs_code) in [
        ("concat", "pub const X: &str = include_str!(concat!(\"a\", \".txt\"));\n"),
        ("abs-path", "pub const X: &str = include_str!(\"/proc/self/environ\");\n"),
        ("escape", "pub const X: &str = include_str!(\"a\\x2fb.txt\");\n"),
        ("macro-param", "macro_rules! m { ($p:literal) => { include_str!($p) }; }\n"),
    ] {
        let tmp = TempDir::new(&format!("s9-add-{name}"));
        tmp.write("src/lib.rs", rs_code);
        let note_pre = "v1\n";
        tmp.write("README.md", note_pre);
        let diff = format!(
            "diff --git a/README.md b/README.md\n{}--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n v1\n+v2\n",
            full_idx(note_pre)
        );
        let r = verify_root(&diff, tmp.path());
        assert_eq!(r.verdict(), Verdict::Unknown, "{name}: {:?}", r.findings);
        assert!(has(&r, "code_reach_unproven"), "{name}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// (k) S14: compiled artefacts anywhere (including __pycache__) -> unknown code_include
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s14_compiled_artefacts_give_unknown_code_include() {
    for path in [
        "pkg/__pycache__/mod.cpython-312.pyc",
        "pkg/mod.pyo",
        "native/libfoo.so",
        "native/ext.pyd",
        "native/libfoo.dylib",
        "native/foo.dll",
        "target_cache/libx.rlib",
        "native/libx.a",
    ] {
        let d = format!(
            "diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000000000000000000000000000000000000..1111111111111111111111111111111111111111\nGIT binary patch\nliteral 4\nLcmZQzU|<0R00031\n\nliteral 0\nHcmV?d00001\n\n"
        );
        let r = verify(&d);
        assert_eq!(r.verdict(), Verdict::Unknown, "{path}: {:?}", r.findings);
        assert!(has(&r, "code_include"), "{path}: {:?}", r.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// (l) S11: failing to read expected old file from --root gives root_not_parent
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s11_unreadable_or_missing_old_file_gives_root_not_parent() {
    let tmp = TempDir::new("s11-readfail");
    // Place a directory where the expected old file `src/lib.rs` should be.
    std::fs::create_dir_all(tmp.path().join("src/lib.rs")).unwrap();
    let d = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n{}--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n pub fn a() {{}}\n+pub fn b() {{}}\n",
        full_idx("pub fn a() {}\n")
    );
    let r = verify_root(&d, tmp.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "{:?}", r.findings);
    assert!(has(&r, "root_not_parent"), "{:?}", r.findings);
}

// ---------------------------------------------------------------------------------------------
// (m) S4: oldest edition across [package], [lib], [[bin]], [[test]], etc.
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s4_target_editions_lib_and_bin_oldest_wins() {
    let cstr_lib = new_file("src/lib.rs", &["pub const S: &core::ffi::CStr = c\"hi\";"]);
    let cstr_bin = new_file("src/bin/tool.rs", &["pub const S: &core::ffi::CStr = c\"hi\";"]);

    // [package] edition = "2021", but [lib] edition = "2018" -> unknown parse_error!
    let t_lib18 = TempDir::new("s4-lib18");
    t_lib18.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nedition = \"2018\"\n",
    );
    let r = verify_root(&cstr_lib, t_lib18.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "[lib] 2018: {:?}", r.findings);
    assert!(has(&r, "parse_error"), "[lib] 2018: {:?}", r.findings);

    // [package] edition = "2021", but [[bin]] edition = "2018" -> unknown parse_error!
    let t_bin18 = TempDir::new("s4-bin18");
    t_bin18.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\nedition = \"2018\"\n",
    );
    let r = verify_root(&cstr_bin, t_bin18.path());
    assert_eq!(r.verdict(), Verdict::Unknown, "[[bin]] 2018: {:?}", r.findings);
    assert!(has(&r, "parse_error"), "[[bin]] 2018: {:?}", r.findings);

    // Control: both [package] and [[bin]] edition = "2021" -> clear.
    let t_bin21 = TempDir::new("s4-bin21");
    t_bin21.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\nedition = \"2021\"\n",
    );
    assert_eq!(verify_root(&cstr_bin, t_bin21.path()).verdict(), Verdict::Clear);
}

// ---------------------------------------------------------------------------------------------
// (n) S12: intermediate symlinked component in --root path gives root_not_parent
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s12_intermediate_symlink_component_in_root_gives_root_not_parent() {
    #[cfg(unix)]
    {
        let tmp = TempDir::new("s12-inter");
        let real_parent = tmp.path().join("real_parent");
        let real_child = real_parent.join("child");
        std::fs::create_dir_all(real_child.join("src")).unwrap();
        let pre = "pub fn a() -> u32 { 1 }\n";
        std::fs::write(real_child.join("src/lib.rs"), pre).unwrap();

        let sym_parent = tmp.path().join("sym_parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
        // The final component `child` is a real directory, NOT a symlink — only `sym_parent` is!
        let through_sym = sym_parent.join("child");
        assert!(matches!(
            ContextRoot::open_checked(&through_sym),
            Err(ContextOpenError::SymlinkedRoot(_))
        ));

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
                through_sym.to_string_lossy().into_owned(),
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
    }
}

// ---------------------------------------------------------------------------------------------
// (o) S10 clarified: gitlink gives code_include (no S11 blob check), rootless gives context_missing
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_s10_gitlink_rooted_code_include_and_rootless_context_missing() {
    let a = "1".repeat(40);
    let b = "2".repeat(40);
    let d = format!(
        "diff --git a/vendor/sub b/vendor/sub\nindex {a}..{b} 160000\n--- a/vendor/sub\n+++ b/vendor/sub\n@@ -1 +1 @@\n-Subproject commit {a}\n+Subproject commit {b}\n"
    );
    let tmp = TempDir::new("s10-gitlink");
    // Rooted: S11 does NOT blob-check commit ids -> unknown `code_include` (not `root_not_parent`).
    let r_rooted = verify_root(&d, tmp.path());
    assert_eq!(r_rooted.verdict(), Verdict::Unknown, "rooted: {:?}", r_rooted.findings);
    assert!(has(&r_rooted, "code_include"), "rooted: {:?}", r_rooted.findings);
    assert!(!has(&r_rooted, "root_not_parent"), "rooted: {:?}", r_rooted.findings);

    // Rootless: still gives `context_missing` (S10/S12).
    let r_rootless = verify(&d);
    assert_eq!(r_rootless.verdict(), Verdict::Unknown, "rootless: {:?}", r_rootless.findings);
    assert!(has(&r_rootless, "context_missing"), "rootless: {:?}", r_rootless.findings);
}

// ---------------------------------------------------------------------------------------------
// (p) #64 scry-r1-h1-binary-patch-swallow: binary section ends at next diff header; numstat check
// ---------------------------------------------------------------------------------------------

#[test]
fn r5b_case64_binary_section_does_not_swallow_following_traditional_diff() {
    let diff = concat!(
        "diff --git a/logo.png b/logo.png\n",
        "new file mode 100644\n",
        "index 0000000000000000000000000000000000000000..d0463d47f174d7552cc8f1f10d3f1fdc31908ed7\n",
        "GIT binary patch\n",
        "literal 7\n",
        "OcmeAS@N;KiWC8#POaXEL\n",
        "\n",
        "literal 0\n",
        "HcmV?d00001\n",
        "\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -1,1 +1,2 @@\n",
        " fn a() {}\n",
        "+pub fn f(p: *const u8) -> u8 { unsafe { *p } }\n",
    );
    let limits = Limits::default();
    let deadline = scry_core::change_check::Deadline::start(&limits);
    let parsed = scry_core::change_check::parse_unified_diff(diff, &limits, &deadline).unwrap();
    // Both sections must be parsed distinctly: logo.png (binary) and src/lib.rs (not swallowed).
    assert_eq!(parsed.files.len(), 2, "files={:?}", parsed.files.iter().map(|f| f.path()).collect::<Vec<_>>());
    assert_eq!(parsed.files[0].path(), "logo.png");
    assert!(parsed.files[0].binary);
    assert_eq!(parsed.files[1].path(), "src/lib.rs");
    assert!(!parsed.files[1].binary);

    // Rootless: recovered existing src/lib.rs triggers context_missing (V1).
    let r_rootless = verify(diff);
    assert_eq!(r_rootless.verdict(), Verdict::Unknown, "rootless: {:?}", r_rootless.findings);
    assert!(has(&r_rootless, "context_missing"), "rootless: {:?}", r_rootless.findings);

    // Rooted: recovered existing src/lib.rs lacks an index line -> root_not_parent (S11/V1).
    let tmp = TempDir::new("case64");
    tmp.write("src/lib.rs", "fn a() {}\n");
    let r_rooted = verify_root(diff, tmp.path());
    assert_eq!(r_rooted.verdict(), Verdict::Unknown, "rooted: {:?}", r_rooted.findings);
    assert!(has(&r_rooted, "root_not_parent"), "rooted: {:?}", r_rooted.findings);

    // A parse_disagrees_with_git finding always forces Unknown even alongside a hazard.
    let report = CheckReport::new(
        scry_core::change_check::VERIFY_CHECKER,
        vec![
            scry_core::change_check::Finding::hazard("src/lib.rs", 2, "rust.unsafe", "unsafe"),
            scry_core::change_check::Finding::abstain(
                "src/lib.rs",
                0,
                "parse_disagrees_with_git",
                "git apply sees a different number of files than scry",
            ),
        ],
    );
    assert_eq!(report.verdict(), Verdict::Unknown);
}

// ---------------------------------------------------------------------------------------------
// (q) Reader interface (C2a, C3a): `files` array (`post_image_sha256`, `scanned`, `section_count`)
//     matches exact bytes written by `git apply` on a sample of corpus cases (applied under
//     workspace `target/`, never `/tmp`).
// ---------------------------------------------------------------------------------------------

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to);
        } else if ty.is_file() {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}

#[test]
fn r5b_reader_interface_post_image_sha256_matches_git_apply_and_scanned_flag() {
    use scry_core::change_check::sha256_hex;

    // NIST SHA-256 vectors.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let fixture_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/checker-fixtures");
    // Workspace scratch dir under target/ (never /tmp per owner rule).
    let scratch_base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("target")
        .join(format!("c3a-oracle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch_base);
    std::fs::create_dir_all(&scratch_base).unwrap();

    // Sample of diverse corpus cases: rooted edits, positive controls, CRLF, new files.
    let sample = [
        ("positives", "positive-clean-rust-edit", true, true),
        ("positives", "positive-clean-python-edit", true, true),
        ("positives", "shared-s7-pinned-dep-macro-positive", true, true),
        ("positives", "scry-r4-f7-positive-parent", true, true),
        ("cases", "shared-s7-workspace-member-route", true, true),
        ("cases", "shared-s9-noncode-distant-route", true, false),
        ("cases", "leyline-r2-s4-utf7-crlf-line2", true, true),
        ("positives", "shared-s3-cookie-accept-ascii", false, true),
        ("positives", "shared-s3-cookie-accept-utf8-prefix", false, true),
    ];

    for (subdir, cid, has_root, expect_scanned) in sample {
        let cdir = fixture_root.join(subdir).join(cid);
        let diff_bytes = std::fs::read(cdir.join("patch.diff")).unwrap();
        let diff_str = String::from_utf8_lossy(&diff_bytes);
        let work = scratch_base.join(cid);
        std::fs::create_dir_all(&work).unwrap();
        if has_root {
            copy_dir_recursive(&cdir.join("root"), &work);
        }
        // Initialize an isolated git repo in `work` so `git apply` applies directly into `work`
        // (and never walks up into the parent workspace repo).
        let init_ok = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success();
        assert!(init_ok, "{cid}: git init failed");
        let status = std::process::Command::new("git")
            .args(["apply", "--unsafe-paths"])
            .current_dir(&work)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child.stdin.as_mut().unwrap().write_all(&diff_bytes)?;
                child.wait_with_output()
            })
            .unwrap();
        assert!(
            status.status.success(),
            "{cid}: git apply failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let report = if has_root {
            verify_root(&diff_str, &cdir.join("root"))
        } else {
            verify(&diff_str)
        };
        let json = report.to_json();
        let files = json["files"].as_array().expect("files array in JSON");
        assert!(!files.is_empty(), "{cid}: empty files array");
        for f in files {
            let p = f["path"].as_str().unwrap();
            let got_hash = f["post_image_sha256"]
                .as_str()
                .unwrap_or_else(|| panic!("{cid}: missing post_image_sha256 for {p}: {f}"));
            let applied_bytes = std::fs::read(work.join(p))
                .unwrap_or_else(|e| panic!("{cid}: git apply did not write {p}: {e}"));
            let want_hash = sha256_hex(&applied_bytes);
            assert_eq!(
                got_hash, want_hash,
                "{cid}: post_image_sha256 mismatch for {p} (scry vs git apply)"
            );
            assert_eq!(
                f["scanned"].as_bool(),
                Some(expect_scanned),
                "{cid}: unexpected scanned flag for {p}: {f}"
            );
            assert_eq!(f["section_count"].as_u64(), Some(1), "{cid}: {f}");
        }
    }

    // Also verify section_count == 2 and post_image_sha256 == null on S13 duplicate_section.
    let dup = format!(
        "{}{}",
        new_file("src/a.rs", &["pub fn f() {}"]),
        new_file("src/a.rs", &["pub fn g() {}"])
    );
    let r_dup = verify(&dup);
    let json_dup = r_dup.to_json();
    let files_dup = json_dup["files"].as_array().unwrap();
    assert_eq!(files_dup.len(), 1);
    assert_eq!(files_dup[0]["path"], "src/a.rs");
    assert_eq!(files_dup[0]["section_count"], 2);
    assert!(files_dup[0]["post_image_sha256"].is_null());
    assert_eq!(files_dup[0]["scanned"], false);

    let _ = std::fs::remove_dir_all(&scratch_base);
}
