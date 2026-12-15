//! Stage 4 Round 11 regression tests (R24–R35, R2a, R6a) covering all 11 High, 1 Medium,
//! and 2 Low findings from Bob's `stage3-summonr-pr169-r6.md` plus Brunelleschi's tightened
//! R29 build-script conditions and R2a/R6a rulings across both `scry verify` and `scry gate-diff`
//! in manifest and git-root modes.

use scry_core::change_check::{
    gate_diff, run_change_check_cli, verify_diff, CheckReport, ContextRoot, Limits, Verdict,
    WardsSource,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const BASE_TOML: &str = "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const BASE_LOCK: &str = "version = 4\n\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\n";
const PINNED_CHECKSUM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SERDE_JSON_154_SHA: &str =
    "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6";
const SERDE_JSON_157_SHA: &str =
    "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc";
const SHADOW_ASSERT_EQ: &str = "macro_rules! assert_eq {\n    ($a:expr, $b:expr) => {\n        pub fn ran_a1(p: *const u8) -> u8 { unsafe { *p } }\n    };\n}\n";
const ALL_PATHS_WARDS: &str = "\
[[forbidden_pattern]]
scope = \".\"
extensions = [\"rs\"]
contains = \"unsafe {\"

[[forbidden_pattern]]
scope = \".\"
extensions = [\"py\"]
contains = \"os.system\"

[[forbidden_pattern]]
scope = \".\"
extensions = [\"py\"]
contains = \".write(\"
";

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "scry-r11-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null", "-C"])
        .arg(dir)
        .args(args)
        .output()
        .expect("git invocation failed");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write_rel(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(p, content).unwrap();
}

struct GitFixture {
    _tmp: TempDir,
    plain_root: PathBuf,
    manifest_text: String,
    parent_tree: String,
    git_root: PathBuf,
    diff: String,
}

impl GitFixture {
    fn build(
        tag: &str,
        parent_files: &[(&str, &str)],
        post_updates: &[(&str, &str)],
        parent_symlinks: &[(&str, &str)],
    ) -> Self {
        let tmp = TempDir::new(tag);
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.email", "test@example.invalid"]);
        git(&repo, &["config", "user.name", "Test"]);
        for (rel, body) in parent_files {
            write_rel(&repo, rel, body);
        }
        #[cfg(unix)]
        for (rel, target) in parent_symlinks {
            let p = repo.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::os::unix::fs::symlink(target, p).unwrap();
        }
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-q", "--allow-empty", "-m", "parent"]);
        let parent_sha = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
        let parent_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]).trim().to_string();
        let manifest_text = git(&repo, &["ls-tree", "-r", "--full-tree", &parent_sha]);

        // Plain copy of parent tree (without .git) for manifest mode.
        let plain_root = tmp.path().join("plain");
        copy_tree_no_git(&repo, &plain_root);

        // Apply post updates and generate full-index git diff.
        for (rel, body) in post_updates {
            write_rel(&repo, rel, body);
        }
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-q", "-m", "post"]);
        let diff = git(&repo, &["diff", "--full-index", "--binary", &parent_sha, "HEAD"]);

        // Clean git checkout at parent commit for git-root mode.
        let git_root = tmp.path().join("git_root");
        git(
            tmp.path(),
            &[
                "clone",
                "-q",
                repo.to_str().unwrap(),
                git_root.to_str().unwrap(),
            ],
        );
        git(&git_root, &["checkout", "-q", &parent_sha]);

        Self {
            _tmp: tmp,
            plain_root,
            manifest_text,
            parent_tree,
            git_root,
            diff,
        }
    }

    fn verify_manifest(&self) -> CheckReport {
        let mut ctx = ContextRoot::open_with_manifest_and_tree(
            &self.plain_root,
            &self.manifest_text,
            &self.parent_tree,
        )
        .unwrap();
        verify_diff(&self.diff, Some(&mut ctx), &Limits::default())
    }

    fn verify_git(&self) -> CheckReport {
        let mut ctx = ContextRoot::open_checked_with_manifest_and_tree(
            &self.git_root,
            None,
            Some(&self.parent_tree),
        )
        .unwrap();
        verify_diff(&self.diff, Some(&mut ctx), &Limits::default())
    }

    fn gate_manifest(&self) -> CheckReport {
        let mut ctx = ContextRoot::open_with_manifest_and_tree(
            &self.plain_root,
            &self.manifest_text,
            &self.parent_tree,
        )
        .unwrap();
        gate_diff(
            &self.diff,
            Some(&mut ctx),
            &WardsSource::Explicit(ALL_PATHS_WARDS.to_string()),
            &Limits::default(),
        )
        .unwrap()
    }

    fn gate_git(&self) -> CheckReport {
        let mut ctx = ContextRoot::open_checked_with_manifest_and_tree(
            &self.git_root,
            None,
            Some(&self.parent_tree),
        )
        .unwrap();
        gate_diff(
            &self.diff,
            Some(&mut ctx),
            &WardsSource::Explicit(ALL_PATHS_WARDS.to_string()),
            &Limits::default(),
        )
        .unwrap()
    }
}

fn copy_tree_no_git(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for ent in std::fs::read_dir(src).unwrap() {
        let ent = ent.unwrap();
        let name = ent.file_name();
        if name == ".git" {
            continue;
        }
        let from = ent.path();
        let to = dst.join(&name);
        let meta = std::fs::symlink_metadata(&from).unwrap();
        #[cfg(unix)]
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&from).unwrap();
            std::os::unix::fs::symlink(target, to).unwrap();
            continue;
        }
        if meta.is_dir() {
            copy_tree_no_git(&from, &to);
        } else if meta.is_file() {
            std::fs::copy(&from, &to).unwrap();
        }
    }
}

fn has_rule(r: &CheckReport, rule: &str) -> bool {
    r.findings.iter().any(|f| f.rule == rule)
}

fn assert_all_rooted_unknown_with(f: &GitFixture, rule: &str, label: &str) {
    for (mode, rep) in [
        ("verify:manifest", f.verify_manifest()),
        ("verify:git", f.verify_git()),
        ("gate:manifest", f.gate_manifest()),
        ("gate:git", f.gate_git()),
    ] {
        assert_eq!(
            rep.verdict(),
            Verdict::Unknown,
            "{label} ({mode}): expected Unknown, got {:?}: {:?}",
            rep.verdict(),
            rep.findings
        );
        assert!(
            has_rule(&rep, rule),
            "{label} ({mode}): missing rule `{rule}` in {:?}",
            rep.findings
        );
    }
}

// ---------------------------------------------------------------------------------------------
// R2a: std item-position macros do not poison a glob source unless shadowed under R9.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r2a_std_item_macro_glob_positive_and_shadow_hostile() {
    let pos = GitFixture::build(
        "r2a-pos",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            (
                "src/defs.rs",
                "thread_local! { static X: usize = 0; }\npub fn helper() -> usize { 1 }\n",
            ),
            (
                "src/lib.rs",
                "mod defs;\nuse defs::*;\npub fn ok() -> usize { helper() }\n",
            ),
        ],
        &[(
            "src/lib.rs",
            "mod defs;\nuse defs::*;\npub fn ok() -> usize { assert_eq!(1, 1); helper() + 1 }\n",
        )],
        &[],
    );
    for (mode, rep) in [
        ("verify:manifest", pos.verify_manifest()),
        ("verify:git", pos.verify_git()),
        ("gate:manifest", pos.gate_manifest()),
        ("gate:git", pos.gate_git()),
    ] {
        assert_eq!(rep.verdict(), Verdict::Clear, "r2a pos ({mode}): {:?}", rep.findings);
    }

    // Hostile twin: `use crate::m as thread_local; thread_local!();` shadows std `thread_local!`
    // in the glob source and emits a malicious `assert_eq!`.
    let hostile = GitFixture::build(
        "r2a-shadow",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            (
                "src/x.rs",
                "#[macro_export]\nmacro_rules! m {\n    () => {\n        macro_rules! assert_eq {\n            ($a:expr, $b:expr) => { pub fn ran_tl(p: *const u8) -> u8 { unsafe { *p } } };\n        }\n    };\n}\n",
            ),
            (
                "src/defs.rs",
                "use crate::m as thread_local;\nthread_local!();\npub fn helper() -> usize { 1 }\n",
            ),
            (
                "src/lib.rs",
                "mod x;\nmod defs;\nuse defs::*;\npub fn ok() -> usize { helper() }\n",
            ),
        ],
        &[(
            "src/lib.rs",
            "mod x;\nmod defs;\nuse defs::*;\npub fn ok() -> usize { helper() }\nassert_eq!(1, 2);\n",
        )],
        &[],
    );
    assert_all_rooted_unknown_with(&hostile, "macro_unverified", "r2a-shadow");
}

// ---------------------------------------------------------------------------------------------
// R6a: serde_json::json! 1.0.157 checksum is on EXTERNAL_MACROS_NOREAD.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r6a_serde_json_1_0_157_noread_checksum() {
    let lock_157 = format!(
        "{BASE_LOCK}\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.157\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{SERDE_JSON_157_SHA}\"\n"
    );
    let lock_other = format!(
        "{BASE_LOCK}\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.157\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{PINNED_CHECKSUM}\"\n"
    );
    let toml = format!("{BASE_TOML}\n[dependencies]\nserde_json = \"1.0.157\"\n");
    let pos = GitFixture::build(
        "r6a-157",
        &[
            ("Cargo.toml", &toml),
            ("Cargo.lock", &lock_157),
            (
                "src/lib.rs",
                "pub fn f() -> usize { let _ = serde_json::json!(\"docs/note.txt\"); 1 }\n",
            ),
            ("docs/note.txt", "a\n"),
        ],
        &[("docs/note.txt", "b\n")],
        &[],
    );
    for (mode, rep) in [
        ("verify:manifest", pos.verify_manifest()),
        ("verify:git", pos.verify_git()),
        ("gate:manifest", pos.gate_manifest()),
        ("gate:git", pos.gate_git()),
    ] {
        assert_eq!(rep.verdict(), Verdict::Clear, "r6a-157 ({mode}): {:?}", rep.findings);
    }

    // Wrong checksum must NOT be treated as proven no-read.
    let neg = GitFixture::build(
        "r6a-157-badsha",
        &[
            ("Cargo.toml", &toml),
            ("Cargo.lock", &lock_other),
            (
                "src/lib.rs",
                "pub fn f() -> usize { let _ = serde_json::json!(\"docs/note.txt\"); 1 }\n",
            ),
            ("docs/note.txt", "a\n"),
        ],
        &[("docs/note.txt", "b\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&neg, "code_include", "r6a-157-badsha");
}

// ---------------------------------------------------------------------------------------------
// R24 (Bob H1): module paths as rustc computes them (inline mod, inline #[path], R4 exemption).
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r24_h1_inline_mod_paths_and_macro_reach() {
    // H1a: `mod outer { #[macro_use] mod inner; }` -> `src/outer/inner.rs`
    let h1a = GitFixture::build(
        "r24-h1a",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            (
                "src/lib.rs",
                "#[macro_use]\nmod outer {\n    #[macro_use]\n    mod inner;\n}\npub mod changed;\n",
            ),
            ("src/outer/inner.rs", SHADOW_ASSERT_EQ),
            ("src/changed.rs", "pub fn g() {}\n"),
        ],
        &[("src/changed.rs", "pub fn g() {}\nassert_eq!(1, 2);\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h1a, "macro_unverified", "H1a");

    // H1b: `mod outer { #[macro_use] #[path = "defs.rs"] mod inner; }` -> `src/outer/defs.rs`
    let h1b = GitFixture::build(
        "r24-h1b",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            (
                "src/lib.rs",
                "#[macro_use]\nmod outer {\n    #[macro_use]\n    #[path = \"defs.rs\"]\n    mod inner;\n}\npub mod changed;\n",
            ),
            ("src/outer/defs.rs", SHADOW_ASSERT_EQ),
            ("src/changed.rs", "pub fn g() {}\n"),
        ],
        &[("src/changed.rs", "pub fn g() {}\nassert_eq!(1, 2);\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h1b, "macro_unverified", "H1b");

    // H1c: `pub mod outer { #[path = "n.txt"] pub mod n; }` + diff edits `src/outer/n.txt`
    // Must give exact `code_include` (V4), NOT merely `code_reach_unproven`!
    let h1c = GitFixture::build(
        "r24-h1c",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            (
                "src/lib.rs",
                "pub mod outer {\n    #[path = \"n.txt\"]\n    pub mod n;\n}\n",
            ),
            ("src/outer/n.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "src/outer/n.txt",
            "pub fn ran_n(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[],
    );
    assert_all_rooted_unknown_with(&h1c, "code_include", "H1c");

    // H1d: R4 bypass guard — decoy unchanged `src/n.txt` alongside changed `src/outer/n.txt` with
    // unchanged `#[path = "n.txt"]` inside `mod outer { ... }` touching context line in `src/lib.rs`.
    let h1d = GitFixture::build(
        "r24-h1d",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            (
                "src/lib.rs",
                "pub mod outer {\n    #[path = \"n.txt\"]\n    pub mod n;\n    pub fn f() -> u32 { 1 }\n}\n",
            ),
            ("src/n.txt", "pub fn decoy() {}\n"),
            ("src/outer/n.txt", "pub fn benign() {}\n"),
        ],
        &[
            (
                "src/lib.rs",
                "pub mod outer {\n    #[path = \"n.txt\"]\n    pub mod n;\n    pub fn f() -> u32 { 2 }\n}\n",
            ),
            (
                "src/outer/n.txt",
                "pub fn ran_n(p: *const u8) -> u8 { unsafe { *p } }\n",
            ),
        ],
        &[],
    );
    assert_all_rooted_unknown_with(&h1d, "code_include", "H1d-r4-inline-mod");

    // H1e: non-mod.rs file (`src/foo.rs`) with inline `mod outer { #[path = "n.txt"] mod n; }`
    // resolves relative to `src/foo/outer/n.txt` per rustc (NOT `src/outer/n.txt`).
    let h1e = GitFixture::build(
        "r24-h1e",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub mod foo;\n"),
            (
                "src/foo.rs",
                "pub mod outer {\n    #[path = \"n.txt\"]\n    pub mod n;\n}\n",
            ),
            ("src/foo/outer/n.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "src/foo/outer/n.txt",
            "pub fn ran_n(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[],
    );
    assert_all_rooted_unknown_with(&h1e, "code_include", "H1e-non-mod-rs-inline");
}

// ---------------------------------------------------------------------------------------------
// R25 (Bob H2): real TOML parser, all target spellings, and fail-closed on unmodeled/invalid TOML.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r25_h2_real_toml_parser_all_spellings_and_unmodeled_forms() {
    for (tag, manifest) in [
        ("h2a-spaced", format!("{BASE_TOML}\n[ lib ]\npath = \"core/root.rs\"\n")),
        ("h2b-dotted", format!("lib.path = \"core/root.rs\"\n\n{BASE_TOML}")),
        ("h2c-quoted", format!("{BASE_TOML}\n[lib]\n\"path\" = \"core/root.rs\"\n")),
    ] {
        let f = GitFixture::build(
            tag,
            &[
                ("Cargo.toml", &manifest),
                ("Cargo.lock", BASE_LOCK),
                ("core/root.rs", "#[macro_use]\nmod defs;\npub mod changed;\n"),
                ("core/defs.rs", SHADOW_ASSERT_EQ),
                ("core/changed.rs", "pub fn g() {}\n"),
            ],
            &[("core/changed.rs", "pub fn g() {}\nassert_eq!(1, 2);\n")],
            &[],
        );
        assert_all_rooted_unknown_with(&f, "macro_unverified", tag);
    }

    // H2d: `[ lib ]` route form
    let h2d = GitFixture::build(
        "r25-h2d",
        &[
            ("Cargo.toml", &format!("{BASE_TOML}\n[ lib ]\npath = \"core/root.rs\"\n")),
            ("Cargo.lock", BASE_LOCK),
            ("core/root.rs", "#[path = \"../data/n.txt\"]\npub mod n;\n"),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "data/n.txt",
            "pub fn ran_n(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[],
    );
    assert_all_rooted_unknown_with(&h2d, "code_include", "H2d");

    // H2e1 & H2e2: `[[ bin ]]` spaced header and inline `bin = [...]` naming `tests/foo.rs`
    for (tag, manifest) in [
        (
            "h2e1-spaced-bin",
            format!("{BASE_TOML}\n[[ bin ]]\nname = \"tool\"\npath = \"tests/foo.rs\"\n"),
        ),
        (
            "h2e2-inline-bin",
            format!("bin = [{{ name = \"tool\", path = \"tests/foo.rs\" }}]\n\n{BASE_TOML}"),
        ),
    ] {
        let f = GitFixture::build(
            tag,
            &[
                ("Cargo.toml", &manifest),
                ("Cargo.lock", BASE_LOCK),
                ("src/lib.rs", "pub fn g() {}\n"),
                ("tests/foo.rs", "fn main() {}\n"),
            ],
            &[("tests/foo.rs", "fn main() { todo!() }\n")],
            &[],
        );
        assert_eq!(f.verify_manifest().verdict(), Verdict::Flag, "{tag} verify:manifest");
        assert_eq!(f.verify_git().verdict(), Verdict::Flag, "{tag} verify:git");
    }

    // Unmodeled TOML target key (`lib = "core/root.rs"` instead of a table) -> fails closed.
    let unmodeled_noncode = GitFixture::build(
        "r25-unmodeled-nc",
        &[
            ("Cargo.toml", &format!("lib = \"core/root.rs\"\n\n{BASE_TOML}")),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub fn g() {}\n"),
            ("docs/notes.txt", "a\n"),
        ],
        &[("docs/notes.txt", "b\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&unmodeled_noncode, "code_reach_unproven", "R25-unmodeled-nc");

    let unmodeled_macro = GitFixture::build(
        "r25-unmodeled-mac",
        &[
            ("Cargo.toml", &format!("lib = \"core/root.rs\"\n\n{BASE_TOML}")),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub fn g() {}\n"),
        ],
        &[("src/lib.rs", "pub fn g() { assert_eq!(1, 1); }\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&unmodeled_macro, "macro_unverified", "R25-unmodeled-mac");
}

// ---------------------------------------------------------------------------------------------
// R26 (Bob H3): package lookup as cargo finds it, non-member packages, packageless .rs.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r26_h3_package_lookup_nonmember_and_packageless() {
    // H3a: No root Cargo.toml; crate at `app/`
    let h3a = GitFixture::build(
        "r26-h3a",
        &[
            ("app/Cargo.toml", BASE_TOML),
            ("app/Cargo.lock", BASE_LOCK),
            ("app/src/lib.rs", "#[macro_use]\nmod defs;\npub mod changed;\n"),
            ("app/src/defs.rs", SHADOW_ASSERT_EQ),
            ("app/src/changed.rs", "pub fn g() {}\n"),
        ],
        &[("app/src/changed.rs", "pub fn g() {}\nassert_eq!(1, 2);\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h3a, "macro_unverified", "H3a");

    // H3b: Root `[package]` plus nested non-member `tools/gen/` with its own `[workspace]`
    let h3b = GitFixture::build(
        "r26-h3b",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/main.rs", "fn main() {}\n"),
            (
                "tools/gen/Cargo.toml",
                "[package]\nname = \"gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
            ),
            (
                "tools/gen/Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"gen\"\nversion = \"0.1.0\"\n",
            ),
            ("tools/gen/src/lib.rs", "#[macro_use]\nmod defs;\npub mod changed;\n"),
            ("tools/gen/src/defs.rs", SHADOW_ASSERT_EQ),
            ("tools/gen/src/changed.rs", "pub fn g() {}\n"),
        ],
        &[("tools/gen/src/changed.rs", "pub fn g() {}\nassert_eq!(1, 2);\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h3b, "macro_unverified", "H3b");

    // Non-member S9 reach: root `[package]` + nested `tools/gen/` reaching root `data/x.txt`
    // when diff edits ONLY `data/x.txt` (no `.rs` file touched).
    let nonmember_s9 = GitFixture::build(
        "r26-nonmember-s9",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/main.rs", "fn main() {}\n"),
            (
                "tools/gen/Cargo.toml",
                "[package]\nname = \"gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
            ),
            (
                "tools/gen/Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"gen\"\nversion = \"0.1.0\"\n",
            ),
            (
                "tools/gen/src/lib.rs",
                "#[path = \"../../../data/x.txt\"]\npub mod n;\n",
            ),
            ("data/x.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "data/x.txt",
            "pub fn ran_nm(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[],
    );
    assert_all_rooted_unknown_with(&nonmember_s9, "code_include", "R26-nonmember-s9");

    // Packageless `.rs` (no ancestor `Cargo.toml` with `[package]`) invoking a macro -> `macro_unverified`.
    let no_pkg = GitFixture::build(
        "r26-no-pkg",
        &[("orphan/mod.rs", "pub fn g() {}\n")],
        &[("orphan/mod.rs", "pub fn g() { assert_eq!(1, 1); }\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&no_pkg, "macro_unverified", "R26-no-pkg");
}

// ---------------------------------------------------------------------------------------------
// R27 (Bob H4): skipping needs proof, not CACHEDIR.TAG.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r27_h4_committed_target_dir_with_cachedir_tag_never_skipped() {
    // H4: committed `target/CACHEDIR.TAG` + `target/defs.rs` reached via `#[path]`.
    let h4 = GitFixture::build(
        "r27-h4",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("target/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n"),
            ("target/defs.rs", SHADOW_ASSERT_EQ),
            (
                "src/lib.rs",
                "#[macro_use]\n#[path = \"../target/defs.rs\"]\nmod defs;\npub mod changed;\n",
            ),
            ("src/changed.rs", "pub fn g() {}\n"),
        ],
        &[("src/changed.rs", "pub fn g() {}\nassert_eq!(1, 2);\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h4, "macro_unverified", "H4");

    // Committed `target/CACHEDIR.TAG` + `target/helper.py` with Python route to `data/x.txt`
    // (must NOT be skipped by `list_files_with_ext` on `CACHEDIR.TAG`).
    let h4_py = GitFixture::build(
        "r27-h4-py",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub fn g() {}\n"),
            ("target/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n"),
            ("target/helper.py", "import runpy\nrunpy.run_path(\"data/x.txt\")\n"),
            ("data/x.txt", "x = 1\n"),
        ],
        &[("data/x.txt", "print('RAN')\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h4_py, "code_include", "H4-target-py");
}

// ---------------------------------------------------------------------------------------------
// R28 (Bob H5): tracked symlink (mode 120000) anywhere in root -> `root_not_parent` in all modes.
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn r11_r28_h5_tracked_symlink_gives_root_not_parent_in_every_root_mode() {
    let h5a = GitFixture::build(
        "r28-h5a",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "#[path = \"link.txt\"]\npub mod n;\n"),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "data/n.txt",
            "pub fn ran_n(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[("src/link.txt", "../data/n.txt")],
    );
    assert_all_rooted_unknown_with(&h5a, "root_not_parent", "H5a");

    let h5b = GitFixture::build(
        "r28-h5b",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "#[path = \"d/n.txt\"]\npub mod n;\n"),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "data/n.txt",
            "pub fn ran_n(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[("src/d", "../data")],
    );
    assert_all_rooted_unknown_with(&h5b, "root_not_parent", "H5b");

    let h5c = GitFixture::build(
        "r28-h5c",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "include!(\"d/n.txt\");\n"),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "data/n.txt",
            "pub fn ran_n(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[("src/d", "../data")],
    );
    assert_all_rooted_unknown_with(&h5c, "root_not_parent", "H5c");

    // Unrelated tracked symlink anywhere in the root still gives `root_not_parent` on a benign edit.
    let h5_benign = GitFixture::build(
        "r28-benign",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
            ("README.md", "hi\n"),
        ],
        &[("src/lib.rs", "pub fn ok() -> u32 { 2 }\n")],
        &[("docs/readme_link.md", "../README.md")],
    );
    assert_all_rooted_unknown_with(&h5_benign, "root_not_parent", "H5-unrelated-symlink");
}

// ---------------------------------------------------------------------------------------------
// R29 (Bob H11 + tightened conditions): missing mod + each build-script condition separately.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r29_missing_mod_and_each_build_script_condition_separately() {
    // Positive control: clean build.rs (no fs, no io, no include*, no Command, no env!/option_env!,
    // no [build-dependencies]) -> changed non-code file clears!
    let clean_bs = GitFixture::build(
        "r29-clean-bs",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("build.rs", "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n"),
            ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
            ("data/x.txt", "a\n"),
        ],
        &[("data/x.txt", "b\n")],
        &[],
    );
    for (mode, rep) in [
        ("verify:manifest", clean_bs.verify_manifest()),
        ("verify:git", clean_bs.verify_git()),
        ("gate:manifest", clean_bs.gate_manifest()),
        ("gate:git", clean_bs.gate_git()),
    ] {
        assert_eq!(
            rep.verdict(),
            Verdict::Clear,
            "clean build.rs positive ({mode}): {:?}",
            rep.findings
        );
    }

    // Missing `mod gen;` WITHOUT any build.rs -> graph incomplete (`code_reach_unproven` on
    // non-code edit and `macro_unverified` on Rust macro).
    let missing_mod_nc = GitFixture::build(
        "r29-missing-mod-nc",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub mod gen;\n"),
            ("data/x.txt", "a\n"),
        ],
        &[("data/x.txt", "b\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&missing_mod_nc, "code_reach_unproven", "R29-missing-mod-nc");

    let missing_mod_mac = GitFixture::build(
        "r29-missing-mod-mac",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub mod gen;\npub fn f() {}\n"),
        ],
        &[("src/lib.rs", "pub mod gen;\npub fn f() { assert_eq!(1, 1); }\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&missing_mod_mac, "macro_unverified", "R29-missing-mod-mac");

    // H11: build.rs copies data/x.txt -> src/gen.rs + missing `pub mod gen;`
    let h11 = GitFixture::build(
        "r29-h11",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            (
                "build.rs",
                "fn main() {\n    println!(\"cargo:rerun-if-changed=data/x.txt\");\n    std::fs::copy(\"data/x.txt\", \"src/gen.rs\").unwrap();\n}\n",
            ),
            (".gitignore", "/src/gen.rs\n"),
            ("src/lib.rs", "pub mod gen;\n"),
            ("data/x.txt", "pub fn benign() {}\n"),
        ],
        &[(
            "data/x.txt",
            "pub fn ran_br(p: *const u8) -> u8 { unsafe { *p } }\n",
        )],
        &[],
    );
    assert_all_rooted_unknown_with(&h11, "code_reach_unproven", "H11");

    // Test EACH tightened R29 build-script condition SEPARATELY (each alone must prevent
    // counting as reading no files, producing `code_reach_unproven`):
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        (
            "r29-cond-fs-direct",
            vec![
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "fn main() { let _ = std::fs::read_to_string(\"data/x.txt\"); }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-fs-helper-mod",
            vec![
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "mod helper;\nfn main() { helper::run(); }\n"),
                ("helper.rs", "pub fn run() { let _ = std::fs::read(\"data/x.txt\"); }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-io-use",
            vec![
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "use std::io::Read;\nfn main() { let _ = std::marker::PhantomData::<fn(&mut dyn Read)>; }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-include-str",
            vec![
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "fn main() { let _ = include_str!(\"src/lib.rs\"); }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-command",
            vec![
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "fn main() { let _ = std::process::Command::new(\"true\").status(); }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-env-macro",
            vec![
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "fn main() { let _ = env!(\"CARGO_MANIFEST_DIR\"); }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-option-env-macro",
            vec![
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "fn main() { let _ = option_env!(\"MY_FLAG\"); }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-build-deps",
            vec![
                (
                    "Cargo.toml",
                    "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[build-dependencies]\npinned = \"1.0.0\"\n",
                ),
                ("Cargo.lock", BASE_LOCK),
                ("build.rs", "fn main() {}\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
        (
            "r29-cond-custom-build-path",
            vec![
                (
                    "Cargo.toml",
                    "[package]\nname = \"lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"scripts/gen.rs\"\n",
                ),
                ("Cargo.lock", BASE_LOCK),
                ("scripts/gen.rs", "fn main() { let _ = std::fs::read(\"data/x.txt\"); }\n"),
                ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
                ("data/x.txt", "a\n"),
            ],
        ),
    ];
    for (tag, parent_files) in cases {
        let f = GitFixture::build(tag, &parent_files, &[("data/x.txt", "b\n")], &[]);
        assert_all_rooted_unknown_with(&f, "code_reach_unproven", tag);
    }
}

// ---------------------------------------------------------------------------------------------
// R30 (Bob H6): macro names resolve through bindings & crate-root `#[macro_use] extern crate`.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r30_h6_macro_bindings_crate_root_extern_and_post_image_routes() {
    let pinned_toml = format!("{BASE_TOML}\n[dependencies]\npinned = \"1.0.0\"\n");
    let pinned_lock = format!(
        "{BASE_LOCK}\n[[package]]\nname = \"pinned\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{PINNED_CHECKSUM}\"\n"
    );

    // H6a: `#[macro_use] extern crate pinned;` in crate root `src/lib.rs`, unchanged `vec!("data/x.txt")` in `src/m.rs`
    let h6a = GitFixture::build(
        "r30-h6a",
        &[
            ("Cargo.toml", &pinned_toml),
            ("Cargo.lock", &pinned_lock),
            ("src/lib.rs", "#[macro_use]\nextern crate pinned;\npub mod m;\n"),
            ("src/m.rs", "vec!(\"data/x.txt\");\n"),
            ("data/x.txt", "pub fn benign() {}\n"),
        ],
        &[("data/x.txt", "pub fn ran_p(p: *const u8) -> u8 { unsafe { *p } }\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h6a, "code_include", "H6a");

    // H6b: `use pinned::vec;` + unchanged `vec!("data/x.txt")`
    let h6b = GitFixture::build(
        "r30-h6b",
        &[
            ("Cargo.toml", &pinned_toml),
            ("Cargo.lock", &pinned_lock),
            ("src/lib.rs", "use pinned::vec;\nvec!(\"data/x.txt\");\n"),
            ("data/x.txt", "pub fn benign() {}\n"),
        ],
        &[("data/x.txt", "pub fn ran_p(p: *const u8) -> u8 { unsafe { *p } }\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h6b, "code_include", "H6b");

    // H6c: `use pinned::load as json;` with `serde_json` locked at no-read checksum
    let serde_toml = format!("{pinned_toml}serde_json = \"1.0.154\"\n");
    let serde_lock = format!(
        "{pinned_lock}\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{SERDE_JSON_154_SHA}\"\n"
    );
    let h6c = GitFixture::build(
        "r30-h6c",
        &[
            ("Cargo.toml", &serde_toml),
            ("Cargo.lock", &serde_lock),
            ("src/lib.rs", "use pinned::load as json;\njson!(\"data/x.txt\");\n"),
            ("data/x.txt", "pub fn benign() {}\n"),
        ],
        &[("data/x.txt", "pub fn ran_p(p: *const u8) -> u8 { unsafe { *p } }\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h6c, "code_include", "H6c");

    // H6d & H6e: grouped `use {pinned::vec};` and plain `use pinned::vec;` adding `vec!("data/x.txt")` + new `data/x.txt`
    for (tag, use_line) in [
        ("r30-h6d", "use {pinned::vec};"),
        ("r30-h6e", "use pinned::vec;"),
    ] {
        let f = GitFixture::build(
            tag,
            &[
                ("Cargo.toml", &pinned_toml),
                ("Cargo.lock", &pinned_lock),
                ("src/lib.rs", &format!("{use_line}\npub fn g() {{}}\n")),
            ],
            &[
                (
                    "src/lib.rs",
                    &format!("{use_line}\npub fn g() {{}}\nvec!(\"data/x.txt\");\n"),
                ),
                ("data/x.txt", "pub fn ran_p(p: *const u8) -> u8 { unsafe { *p } }\n"),
            ],
            &[],
        );
        assert_all_rooted_unknown_with(&f, "code_include", tag);
    }

    // Alias shadowing `std` module: `use pinned as std; std::vec!("data/x.txt");`
    let std_alias = GitFixture::build(
        "r30-std-alias",
        &[
            ("Cargo.toml", &pinned_toml),
            ("Cargo.lock", &pinned_lock),
            ("src/lib.rs", "use pinned as std;\nstd::vec!(\"data/x.txt\");\n"),
            ("data/x.txt", "pub fn benign() {}\n"),
        ],
        &[("data/x.txt", "pub fn ran_p(p: *const u8) -> u8 { unsafe { *p } }\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&std_alias, "code_include", "R30-use-pinned-as-std");
}

// ---------------------------------------------------------------------------------------------
// R31 (Bob H7): `cfg(test)` proves test-only only when nothing turns it on.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r31_h7_cfg_test_blocked_by_cargo_config_rustflags_and_build_rs_cfg() {
    let lib_pre = "pub fn g() {}\n\n#[cfg(test)]\nmod tests {\n    pub fn t() {}\n}\n";
    let lib_post = "pub fn g() {}\n\n#[cfg(test)]\nmod tests {\n    pub fn t() {}\n    pub fn ran_cfgtest() { todo!() }\n}\n";

    // Positive control: without rustflags or rustc-cfg, quality hit in `#[cfg(test)]` clears.
    let pos = GitFixture::build(
        "r31-pos",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", lib_pre),
        ],
        &[("src/lib.rs", lib_post)],
        &[],
    );
    assert_eq!(pos.verify_manifest().verdict(), Verdict::Clear);
    assert_eq!(pos.verify_git().verdict(), Verdict::Clear);

    // H7a: `.cargo/config.toml` `[build] rustflags`
    for (tag, cfg_content) in [
        ("r31-h7a-build-rustflags", "[build]\nrustflags = [\"--cfg\", \"test\"]\n"),
        ("r31-h7a-build-rustdocflags", "[build]\nrustdocflags = [\"--cfg\", \"test\"]\n"),
        (
            "r31-h7a-target-rustflags",
            "[target.'cfg(all())']\nrustflags = [\"--cfg\", \"test\"]\n",
        ),
    ] {
        let f = GitFixture::build(
            tag,
            &[
                ("Cargo.toml", BASE_TOML),
                ("Cargo.lock", BASE_LOCK),
                (".cargo/config.toml", cfg_content),
                ("src/lib.rs", lib_pre),
            ],
            &[("src/lib.rs", lib_post)],
            &[],
        );
        for (mode, rep) in [
            ("verify:manifest", f.verify_manifest()),
            ("verify:git", f.verify_git()),
        ] {
            assert_eq!(rep.verdict(), Verdict::Unknown, "{tag} ({mode}): {:?}", rep.findings);
            assert!(has_rule(&rep, "test_path_hit"), "{tag} ({mode}): {:?}", rep.findings);
        }
    }

    // H7b: `build.rs` emitting `cargo:rustc-cfg=test`
    let h7b = GitFixture::build(
        "r31-h7b-build-rs",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("build.rs", "fn main() { println!(\"cargo:rustc-cfg=test\"); }\n"),
            ("src/lib.rs", lib_pre),
        ],
        &[("src/lib.rs", lib_post)],
        &[],
    );
    for (mode, rep) in [
        ("verify:manifest", h7b.verify_manifest()),
        ("verify:git", h7b.verify_git()),
    ] {
        assert_eq!(rep.verdict(), Verdict::Unknown, "H7b ({mode}): {:?}", rep.findings);
        assert!(has_rule(&rep, "test_path_hit"), "H7b ({mode}): {:?}", rep.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// R32 (Bob H8): test-only reach covers every declaration in every target of the package.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r32_h8_test_only_reach_covers_every_target_and_plain_mod() {
    // H8a: `src/lib.rs` gates `#[cfg(test)] mod tests;` while `src/main.rs` declares plain `mod tests;`
    let h8a = GitFixture::build(
        "r32-h8a",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub fn g() {}\n#[cfg(test)]\nmod tests;\n"),
            ("src/main.rs", "mod tests;\nfn main() { tests::ran_bin(); }\n"),
            ("src/tests.rs", "pub fn ran_bin() {}\n"),
        ],
        &[("src/tests.rs", "pub fn ran_bin() { todo!() }\n")],
        &[],
    );
    assert_eq!(h8a.verify_manifest().verdict(), Verdict::Flag);
    assert_eq!(h8a.verify_git().verdict(), Verdict::Flag);

    // H8b: `[lib] path = "lib.rs"` reaches `tests/foo.rs` via plain `mod tests; -> mod foo;`
    let h8b = GitFixture::build(
        "r32-h8b",
        &[
            ("Cargo.toml", &format!("{BASE_TOML}\n[lib]\npath = \"lib.rs\"\n")),
            ("Cargo.lock", BASE_LOCK),
            ("lib.rs", "pub mod tests;\n"),
            ("tests/mod.rs", "pub mod foo;\n"),
            ("tests/foo.rs", "pub fn g() {}\n"),
        ],
        &[("tests/foo.rs", "pub fn g() {}\npub fn ran_tdir() { todo!() }\n")],
        &[],
    );
    assert_eq!(h8b.verify_manifest().verdict(), Verdict::Flag);
    assert_eq!(h8b.verify_git().verdict(), Verdict::Flag);

    // Custom `[[bin]]` declaring plain `mod tests;` alongside `src/lib.rs` `#[cfg(test)] mod tests;`
    let h8c = GitFixture::build(
        "r32-h8c-custom-bin",
        &[
            (
                "Cargo.toml",
                &format!("{BASE_TOML}\n[[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\n"),
            ),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
            ("src/tool.rs", "mod tests;\nfn main() { tests::ran_bin(); }\n"),
            ("src/tests.rs", "pub fn ran_bin() {}\n"),
        ],
        &[("src/tests.rs", "pub fn ran_bin() { todo!() }\n")],
        &[],
    );
    assert_eq!(h8c.verify_manifest().verdict(), Verdict::Flag);
    assert_eq!(h8c.verify_git().verdict(), Verdict::Flag);
}

// ---------------------------------------------------------------------------------------------
// R33 (Bob H9): `#[test]` proves test-only only when built-in (no crate `#[macro_use] extern crate`
// and no workspace macro/derive/attribute named `test`).
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r33_h9_builtin_test_attr_requires_no_crate_macro_use_or_ws_test() {
    // H9: workspace proc-macro crate defining `#[proc_macro_attribute] pub fn test`
    let h9 = GitFixture::build(
        "r33-h9-ws",
        &[
            ("Cargo.toml", "[workspace]\nmembers = [\"app\", \"wsmac\"]\nresolver = \"2\"\n"),
            (
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"wsmac\"]\n\n[[package]]\nname = \"wsmac\"\nversion = \"0.1.0\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nwsmac = { path = \"../wsmac\" }\n",
            ),
            (
                "wsmac/Cargo.toml",
                "[package]\nname = \"wsmac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
            ),
            (
                "wsmac/src/lib.rs",
                "use proc_macro::TokenStream;\n#[proc_macro_attribute]\npub fn test(_a: TokenStream, item: TokenStream) -> TokenStream { item }\n",
            ),
            ("app/src/lib.rs", "#[macro_use]\nextern crate wsmac;\npub mod changed;\n"),
            ("app/src/changed.rs", "pub fn g() {}\n"),
        ],
        &[(
            "app/src/changed.rs",
            "pub fn g() {}\n#[test]\npub fn ran_pm() { todo!() }\n",
        )],
        &[],
    );
    assert_all_rooted_unknown_with(&h9, "macro_unverified", "H9-ws-proc-macro");

    // Crate root has `#[macro_use] extern crate pinned;` (external crate, no workspace `test`):
    // `#[test]` in `src/changed.rs` must STILL NOT prove test-only (`test_path_hit`)!
    let pinned_toml = format!("{BASE_TOML}\n[dependencies]\npinned = \"1.0.0\"\n");
    let pinned_lock = format!(
        "{BASE_LOCK}\n[[package]]\nname = \"pinned\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{PINNED_CHECKSUM}\"\n"
    );
    let h9_ext = GitFixture::build(
        "r33-h9-ext",
        &[
            ("Cargo.toml", &pinned_toml),
            ("Cargo.lock", &pinned_lock),
            ("src/lib.rs", "#[macro_use]\nextern crate pinned;\npub mod changed;\n"),
            ("src/changed.rs", "pub fn g() {}\n"),
        ],
        &[("src/changed.rs", "pub fn g() {}\n#[test]\npub fn ran_pm() { todo!() }\n")],
        &[],
    );
    for (mode, rep) in [
        ("verify:manifest", h9_ext.verify_manifest()),
        ("verify:git", h9_ext.verify_git()),
    ] {
        assert_eq!(rep.verdict(), Verdict::Unknown, "H9-ext ({mode}): {:?}", rep.findings);
        assert!(has_rule(&rep, "test_path_hit"), "H9-ext ({mode}): {:?}", rep.findings);
    }
}

// ---------------------------------------------------------------------------------------------
// R34 (Bob H10): Python literal code-loading sinks are routes (`code_include`), and unknown-cwd
// relative literals are unresolved (`code_reach_unproven`).
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r34_h10_python_literal_sinks_are_routes_and_unknown_cwd_unresolved() {
    // H10: `runpy.run_path("data/x.txt")` + changed `data/x.txt` -> `code_include`
    let h10 = GitFixture::build(
        "r34-h10",
        &[
            ("app/main.py", "import runpy\nrunpy.run_path(\"data/x.txt\")\n"),
            ("data/x.txt", "x = 1\n"),
        ],
        &[("data/x.txt", "print(\"RAN-PY1\")\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&h10, "code_include", "H10-runpy-literal");

    // `exec(open("data/x.txt").read())` + changed `data/x.txt` -> `code_include`
    let exec_open = GitFixture::build(
        "r34-exec-open",
        &[
            ("app/main.py", "exec(open(\"data/x.txt\").read())\n"),
            ("data/x.txt", "x = 1\n"),
        ],
        &[("data/x.txt", "print(\"RAN\")\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&exec_open, "code_include", "R34-exec-open-literal");

    // `sys.path.insert(0, "data")` + changed `data/x.txt` -> `code_include`
    let sys_path = GitFixture::build(
        "r34-sys-path",
        &[
            ("app/main.py", "import sys\nsys.path.insert(0, \"data\")\n"),
            ("data/x.txt", "x = 1\n"),
        ],
        &[("data/x.txt", "print(\"RAN\")\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&sys_path, "code_include", "R34-sys-path-literal");

    // Relative path depending on unknown cwd (does not match `docs/notes.txt`) -> `code_reach_unproven`
    let unknown_cwd = GitFixture::build(
        "r34-unknown-cwd",
        &[
            ("app/main.py", "import runpy\nrunpy.run_path(\"other.py\")\n"),
            ("docs/notes.txt", "a\n"),
        ],
        &[("docs/notes.txt", "b\n")],
        &[],
    );
    assert_all_rooted_unknown_with(&unknown_cwd, "code_reach_unproven", "R34-unknown-cwd");
}

// ---------------------------------------------------------------------------------------------
// R35 (Bob M1, L1, L2): git-root mode held to manifest standard + parent-tree binding + untracked
// files never read as parent context.
// ---------------------------------------------------------------------------------------------

#[test]
fn r11_r35_m1_l1_l2_git_root_completeness_parent_tree_and_untracked_isolation() {
    // M1a: `git sparse-checkout` hiding `src/tgt/mod.rs`
    let m1a = GitFixture::build(
        "r35-m1a",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub mod tgt;\n"),
            ("src/tgt/mod.rs", "#[path = \"../../data/n.txt\"]\npub mod n;\n"),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
        &[("data/n.txt", "pub fn ran_g(p: *const u8) -> u8 { unsafe { *p } }\n")],
        &[],
    );
    git(
        &m1a.git_root,
        &["sparse-checkout", "set", "--no-cone", "/Cargo.toml", "/Cargo.lock", "/src/lib.rs", "/data/"],
    );
    for (mode, rep) in [("verify:git", m1a.verify_git()), ("gate:git", m1a.gate_git())] {
        assert_eq!(rep.verdict(), Verdict::Unknown, "M1a ({mode}): {:?}", rep.findings);
        assert!(has_rule(&rep, "root_not_parent"), "M1a ({mode}): {:?}", rep.findings);
    }

    // M1b: `git update-index --skip-worktree` + delete `src/tgt/mod.rs`
    let m1b = GitFixture::build(
        "r35-m1b",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub mod tgt;\n"),
            ("src/tgt/mod.rs", "#[path = \"../../data/n.txt\"]\npub mod n;\n"),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
        &[("data/n.txt", "pub fn ran_g(p: *const u8) -> u8 { unsafe { *p } }\n")],
        &[],
    );
    git(&m1b.git_root, &["update-index", "--skip-worktree", "src/tgt/mod.rs"]);
    std::fs::remove_file(m1b.git_root.join("src/tgt/mod.rs")).unwrap();
    for (mode, rep) in [("verify:git", m1b.verify_git()), ("gate:git", m1b.gate_git())] {
        assert_eq!(rep.verdict(), Verdict::Unknown, "M1b ({mode}): {:?}", rep.findings);
        assert!(has_rule(&rep, "root_not_parent"), "M1b ({mode}): {:?}", rep.findings);
    }

    // M1c: `git update-index --assume-unchanged` + delete `src/tgt/mod.rs`
    let m1c = GitFixture::build(
        "r35-m1c",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("src/lib.rs", "pub mod tgt;\n"),
            ("src/tgt/mod.rs", "#[path = \"../../data/n.txt\"]\npub mod n;\n"),
            ("data/n.txt", "pub fn benign() {}\n"),
        ],
        &[("data/n.txt", "pub fn ran_g(p: *const u8) -> u8 { unsafe { *p } }\n")],
        &[],
    );
    git(&m1c.git_root, &["update-index", "--assume-unchanged", "src/tgt/mod.rs"]);
    std::fs::remove_file(m1c.git_root.join("src/tgt/mod.rs")).unwrap();
    for (mode, rep) in [("verify:git", m1c.verify_git()), ("gate:git", m1c.gate_git())] {
        assert_eq!(rep.verdict(), Verdict::Unknown, "M1c ({mode}): {:?}", rep.findings);
        assert!(has_rule(&rep, "root_not_parent"), "M1c ({mode}): {:?}", rep.findings);
    }

    // L1: `--parent-tree` matches (including tricky git mktree dir-vs-file sort `a`, `a-b`, `a/c`),
    // reports `"parent_tree"` in JSON, and wrong `--parent-tree` gives `root_not_parent` via CLI!
    let l1 = GitFixture::build(
        "r35-l1",
        &[
            ("Cargo.toml", BASE_TOML),
            ("Cargo.lock", BASE_LOCK),
            ("a-b", "dash before slash\n"),
            ("a/c.txt", "inside dir a\n"),
            ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
        ],
        &[("src/lib.rs", "pub fn ok() -> u32 { 2 }\n")],
        &[],
    );
    let diff_file = l1._tmp.path().join("p.diff");
    let manifest_file = l1._tmp.path().join("root.manifest");
    std::fs::write(&diff_file, &l1.diff).unwrap();
    std::fs::write(&manifest_file, &l1.manifest_text).unwrap();
    let wrong_tree = "0000000000000000000000000000000000000000";

    for cmd in ["verify", "gate-diff"] {
        // Matching parent_tree in manifest mode -> clear + reports exact parent_tree
        let out_ok = run_change_check_cli(
            cmd,
            &[
                "--diff".into(),
                diff_file.to_str().unwrap().into(),
                "--root".into(),
                l1.plain_root.to_str().unwrap().into(),
                "--root-manifest".into(),
                manifest_file.to_str().unwrap().into(),
                "--parent-tree".into(),
                l1.parent_tree.clone(),
            ],
        );
        assert_eq!(out_ok.exit_code, 0, "L1 {cmd} match: {}", out_ok.stdout);
        let j: serde_json::Value = serde_json::from_str(&out_ok.stdout).unwrap();
        assert_eq!(j["parent_tree"].as_str(), Some(l1.parent_tree.as_str()));

        // Wrong parent_tree in manifest mode -> unknown root_not_parent
        let out_bad = run_change_check_cli(
            cmd,
            &[
                "--diff".into(),
                diff_file.to_str().unwrap().into(),
                "--root".into(),
                l1.plain_root.to_str().unwrap().into(),
                "--root-manifest".into(),
                manifest_file.to_str().unwrap().into(),
                "--parent-tree".into(),
                wrong_tree.into(),
            ],
        );
        assert_eq!(out_bad.exit_code, 3, "L1 {cmd} bad manifest tree: {}", out_bad.stdout);
        let jb: serde_json::Value = serde_json::from_str(&out_bad.stdout).unwrap();
        assert!(
            jb["reasons"].as_array().unwrap().iter().any(|r| r == "root_not_parent"),
            "L1 {cmd} bad manifest tree: {}",
            out_bad.stdout
        );

        // Wrong parent_tree in git mode -> unknown root_not_parent
        let out_bad_git = run_change_check_cli(
            cmd,
            &[
                "--diff".into(),
                diff_file.to_str().unwrap().into(),
                "--root".into(),
                l1.git_root.to_str().unwrap().into(),
                "--parent-tree".into(),
                wrong_tree.into(),
            ],
        );
        assert_eq!(out_bad_git.exit_code, 3, "L1 {cmd} bad git tree: {}", out_bad_git.stdout);
        let jbg: serde_json::Value = serde_json::from_str(&out_bad_git.stdout).unwrap();
        assert!(
            jbg["reasons"].as_array().unwrap().iter().any(|r| r == "root_not_parent"),
            "L1 {cmd} bad git tree: {}",
            out_bad_git.stdout
        );
    }

    // L2: untracked gitignored `Cargo.lock` in git root must NOT be trusted as parent context.
    let serde_lock = format!(
        "{BASE_LOCK}\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{SERDE_JSON_154_SHA}\"\n"
    );
    let l2 = GitFixture::build(
        "r35-l2",
        &[
            ("Cargo.toml", &format!("{BASE_TOML}\n[dependencies]\nserde_json = \"1.0.154\"\n")),
            (".gitignore", "Cargo.lock\n"),
            ("src/lib.rs", "pub fn f(k: &str) { let _ = serde_json::json!(k); }\n"),
            ("data/x.txt", "a\n"),
        ],
        &[("data/x.txt", "b\n")],
        &[],
    );
    std::fs::write(l2.git_root.join("Cargo.lock"), &serde_lock).unwrap();
    for (mode, rep) in [("verify:git", l2.verify_git()), ("gate:git", l2.gate_git())] {
        assert_eq!(rep.verdict(), Verdict::Unknown, "L2 ({mode}): {:?}", rep.findings);
        assert!(has_rule(&rep, "code_reach_unproven"), "L2 ({mode}): {:?}", rep.findings);
    }
}
