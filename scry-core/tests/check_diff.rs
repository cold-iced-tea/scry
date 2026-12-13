use scry_core::digest::detect_directed_cycles;
use scry_core::wards::{analyze_parsed_manifests, parse_ward_config, resolve_wards_path};
use scry_core::{digest_check_diff_with_options_json, index_git_repo, CheckDiffOptions};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-check-diff-test-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp repo dir");
        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.name", "Test Bot"]);
        run_git(&dir, &["config", "user.email", "test@example.invalid"]);
        Self { path: dir }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write test file");
    }

    fn git(&self, args: &[&str]) {
        run_git(&self.path, args);
    }

    fn commit_all(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-m", msg]);
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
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
fn threat1_working_tree_catches_uncommitted_cycle_and_test_support_leak() {
    let repo = TempRepo::new("threat1");
    repo.write(
        "Cargo.toml",
        r#"[workspace]
resolver = "2"
members = ["crates/alpha", "crates/beta", "crates/demo-test-support"]
"#,
    );
    repo.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2021"

[dependencies]
beta = { path = "../beta" }
"#,
    );
    repo.write("crates/alpha/src/lib.rs", "pub fn alpha() {}\n");
    repo.write(
        "crates/beta/Cargo.toml",
        r#"[package]
name = "beta"
version = "0.1.0"
edition = "2021"
"#,
    );
    repo.write("crates/beta/src/lib.rs", "pub fn beta() {}\n");
    repo.write(
        "crates/demo-test-support/Cargo.toml",
        r#"[package]
name = "demo-test-support"
version = "0.1.0"
edition = "2021"
"#,
    );
    repo.write("crates/demo-test-support/src/lib.rs", "pub fn helper() {}\n");
    repo.commit_all("initial clean workspace");
    repo.git(&["branch", "base"]);

    // Introduce an unstaged crate cycle (beta -> alpha) and a staged test-support leak in alpha,
    // plus an untracked file.
    repo.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2021"

[dependencies]
beta = { path = "../beta" }
demo-test-support = { path = "../demo-test-support" }
"#,
    );
    repo.git(&["add", "crates/alpha/Cargo.toml"]);

    repo.write(
        "crates/beta/Cargo.toml",
        r#"[package]
name = "beta"
version = "0.1.0"
edition = "2021"

[dependencies]
alpha = { path = "../alpha" }
"#,
    );
    repo.write("crates/beta/src/untracked.rs", "pub fn extra() {}\n");

    let atlas = index_git_repo(&repo.path, 50).expect("index repo");

    // Without --working-tree, `<base>...HEAD` alone misses the uncommitted cycle & leak.
    let (head_json, head_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: false,
            wards_path: None,
        },
    )
    .expect("check-diff head mode");
    assert!(head_ok, "HEAD mode should report ok on clean HEAD: {head_json}");
    assert_eq!(head_json["touched_files"], 0);
    assert!(head_json["hard_gates"]["crate_cycles"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(head_json["hard_gates"]["non_dev_test_support_leaks"]
        .as_array()
        .unwrap()
        .is_empty());

    // With --working-tree, both the uncommitted cycle and staged test-support leak are caught,
    // and touched_files unions staged + unstaged + untracked.
    let (wt_json, wt_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: None,
        },
    )
    .expect("check-diff working-tree mode");
    assert!(!wt_ok, "working-tree mode must fail closed: {wt_json}");
    assert_eq!(wt_json["ok"], false);
    assert_eq!(wt_json["working_tree"], true);
    assert_eq!(wt_json["touched_files"], 3);
    let cycles = wt_json["hard_gates"]["crate_cycles"].as_array().unwrap();
    assert!(!cycles.is_empty(), "expected cycle in working tree: {wt_json}");
    let leaks = wt_json["hard_gates"]["non_dev_test_support_leaks"]
        .as_array()
        .unwrap();
    assert!(!leaks.is_empty(), "expected test-support leak in working tree: {wt_json}");
}

#[test]
fn threat3_policy_files_touched_flags_ward_fence_and_oracle_edits() {
    let repo = TempRepo::new("threat3");
    repo.write(
        "Cargo.toml",
        r#"[package]
name = "demo"
version = "0.1.0"
edition = "2021"
"#,
    );
    repo.write("src/main.rs", "fn main() {}\n");
    repo.write("custom-wards.toml", "version = 1\n");
    repo.commit_all("initial");
    repo.git(&["branch", "base"]);

    // Touch only a normal source file first -> policy_files_touched must be empty.
    repo.write("src/main.rs", "fn main() { println!(\"hi\"); }\n");
    let atlas = index_git_repo(&repo.path, 50).expect("index repo");
    let (clean_json, clean_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("custom-wards.toml")),
        },
    )
    .expect("check-diff clean");
    assert!(clean_ok);
    assert!(clean_json["policy_files_touched"]
        .as_array()
        .unwrap()
        .is_empty());

    // Now touch policy files (.scry-wards.toml, custom --wards file, scripts/arch-check.sh, CI workflow).
    repo.write(".scry-wards.toml", "version = 1\n");
    repo.write("custom-wards.toml", "version = 1\n# edited\n");
    repo.write("scripts/arch-check.sh", "#!/usr/bin/env bash\nexit 0\n");
    repo.write(".github/workflows/ci.yml", "name: ci\n");

    let (pol_json, pol_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("custom-wards.toml")),
        },
    )
    .expect("check-diff policy touched");
    assert!(pol_ok);
    let touched_policy: Vec<&str> = pol_json["policy_files_touched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        touched_policy,
        vec![
            ".github/workflows/ci.yml",
            ".scry-wards.toml",
            "custom-wards.toml",
            "scripts/arch-check.sh",
        ]
    );
}

#[test]
fn threat4_toml_aware_test_support_leak_catches_evasions_and_allows_dev_deps() {
    let root_cargo = r#"[workspace]
resolver = "2"
members = [
    "crates/evade-build",
    "crates/evade-target",
    "crates/evade-alias",
    "crates/evade-ws-alias",
    "crates/clean-dev",
    "crates/summonr-test-support",
]

[workspace.dependencies]
ws_disguised = { package = "summonr-test-support", path = "crates/summonr-test-support" }
"#;

    let manifests = vec![
        ("Cargo.toml".to_string(), root_cargo.to_string()),
        (
            "crates/evade-build/Cargo.toml".to_string(),
            r#"[package]
name = "evade-build"
version = "0.1.0"
edition = "2021"

[build-dependencies]
summonr-test-support = { path = "../summonr-test-support" }
"#
            .to_string(),
        ),
        (
            "crates/evade-target/Cargo.toml".to_string(),
            r#"[package]
name = "evade-target"
version = "0.1.0"
edition = "2021"

[target.'cfg(unix)'.dependencies]
summonr-test-support = { path = "../summonr-test-support" }

[target.'cfg(windows)'.build-dependencies]
win_helper = { package = "summonr-test-support", version = "0.1" }
"#
            .to_string(),
        ),
        (
            "crates/evade-alias/Cargo.toml".to_string(),
            r#"[package]
name = "evade-alias"
version = "0.1.0"
edition = "2021"

[dependencies]
alias = { package = "summonr-test-support", version = "0.1" }
"#
            .to_string(),
        ),
        (
            "crates/evade-ws-alias/Cargo.toml".to_string(),
            r#"[package]
name = "evade-ws-alias"
version = "0.1.0"
edition = "2021"

[dependencies]
ws_disguised = { workspace = true }
"#
            .to_string(),
        ),
        (
            "crates/clean-dev/Cargo.toml".to_string(),
            r#"[package]
name = "clean-dev"
version = "0.1.0"
edition = "2021"

[dev-dependencies]
summonr-test-support = { path = "../summonr-test-support" }
alias_dev = { package = "summonr-test-support", version = "0.1" }

[target.'cfg(unix)'.dev-dependencies]
summonr-test-support = { path = "../summonr-test-support" }
"#
            .to_string(),
        ),
        (
            "crates/summonr-test-support/Cargo.toml".to_string(),
            r#"[package]
name = "summonr-test-support"
version = "0.1.0"
edition = "2021"
"#
            .to_string(),
        ),
    ];

    let analysis = analyze_parsed_manifests(&manifests).expect("parse manifests");
    let leaks = &analysis.test_support_leaks;

    assert!(
        leaks.iter().any(|l| l.contains("crates/evade-build/Cargo.toml:build-dependencies:summonr-test-support")),
        "missing build-dependencies leak: {leaks:?}"
    );
    assert!(
        leaks.iter().any(|l| l.contains("crates/evade-target/Cargo.toml:target.cfg(unix).dependencies:summonr-test-support")),
        "missing target cfg(unix) dependencies leak: {leaks:?}"
    );
    assert!(
        leaks.iter().any(|l| l.contains("crates/evade-target/Cargo.toml:target.cfg(windows).build-dependencies:win_helper")),
        "missing target cfg(windows) build-dependencies alias leak: {leaks:?}"
    );
    assert!(
        leaks.iter().any(|l| l.contains("crates/evade-alias/Cargo.toml:dependencies:alias (package=summonr-test-support)")),
        "missing renamed alias leak: {leaks:?}"
    );
    assert!(
        leaks.iter().any(|l| l.contains("crates/evade-ws-alias/Cargo.toml:dependencies:ws_disguised (package=summonr-test-support)")),
        "missing workspace-inherited alias leak: {leaks:?}"
    );
    assert!(
        !leaks.iter().any(|l| l.contains("clean-dev")),
        "dev-dependencies must be exempt: {leaks:?}"
    );
    assert!(
        !leaks.iter().any(|l| l.starts_with("crates/summonr-test-support/")),
        "test-support crate itself must be exempt: {leaks:?}"
    );
    assert_eq!(leaks.len(), 5, "expected exactly 5 leaks, got {leaks:?}");
}

#[test]
fn ward_dag_purity_fails_closed_on_dep_pattern_and_bad_config() {
    let repo = TempRepo::new("wards");
    repo.write(
        "Cargo.toml",
        r#"[workspace]
resolver = "2"
members = [
    "crates/demo-proto",
    "crates/demo-ritual",
    "crates/demo-authority",
    "crates/demo-core",
]

[package]
name = "demo-bin"
version = "0.1.0"
edition = "2021"

[dependencies]
demo-core = { path = "crates/demo-core" }
"#,
    );
    repo.write(
        "crates/demo-proto/Cargo.toml",
        "[package]\nname = \"demo-proto\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("crates/demo-proto/src/lib.rs", "pub struct Msg;\n");
    repo.write(
        "crates/demo-ritual/Cargo.toml",
        "[package]\nname = \"demo-ritual\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("crates/demo-ritual/src/lib.rs", "pub struct Rite;\n");
    repo.write(
        "crates/demo-authority/Cargo.toml",
        r#"[package]
name = "demo-authority"
version = "0.1.0"
edition = "2021"

[dependencies]
demo-proto = { path = "../demo-proto" }
demo-ritual = { path = "../demo-ritual" }

[dev-dependencies]
demo-core = { path = "../demo-core" }
"#,
    );
    repo.write("crates/demo-authority/src/lib.rs", "pub fn check() {}\n");
    repo.write(
        "crates/demo-core/Cargo.toml",
        r#"[package]
name = "demo-core"
version = "0.1.0"
edition = "2021"

[dependencies]
demo-authority = { path = "../demo-authority" }
"#,
    );
    repo.write(
        "crates/demo-core/src/lib.rs",
        "// pub use demo_proto::*;\npub use demo_proto::Msg;\n",
    );
    repo.write(
        "src/main.rs",
        "// do not use demo_core::*\nuse demo_core::Msg;\nfn main() { let _ = Msg; }\n",
    );
    repo.write(
        ".scry-wards.toml",
        r#"version = 1

[[ward]]
crate = "crates/demo-authority"
allowed_deps = ["crates/demo-proto", "crates/demo-ritual"]
reason = "authority ward may depend only on proto and ritual"

[[forbidden_pattern]]
scope = "crates/demo-core"
extensions = ["rs"]
contains_all = ["pub use demo_", "::*"]
reason = "core must not glob-reexport sibling demo_* crates"

[[forbidden_pattern]]
scope = "src/main.rs"
contains = "use demo_core::*"
reason = "main.rs must not glob-import demo_core"
"#,
    );
    repo.commit_all("initial pure ward workspace");
    repo.git(&["branch", "base"]);

    let atlas = index_git_repo(&repo.path, 50).expect("index repo");

    // 1. Clean workspace passes with --wards .scry-wards.toml (dev-dep on demo-core is exempt).
    let (clean_json, clean_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new(".scry-wards.toml")),
        },
    )
    .expect("clean wards check");
    assert!(clean_ok, "expected clean ward check to pass: {clean_json}");
    assert!(clean_json["hard_gates"]["ward_violations"]
        .as_array()
        .unwrap()
        .is_empty());

    // 2. Missing --wards file fails closed with Err.
    let missing_err = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("does-not-exist.toml")),
        },
    );
    assert!(missing_err.is_err(), "missing --wards file must fail closed");

    // 3. Malformed TOML / invalid schema --wards file fails closed with Err.
    repo.write("broken-wards.toml", "version = 1\n[[ward]\nnot valid toml");
    let bad_toml_err = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("broken-wards.toml")),
        },
    );
    assert!(bad_toml_err.is_err(), "malformed --wards TOML must fail closed");
    assert!(parse_ward_config("version = 99\n").is_err());
    assert!(parse_ward_config("unknown_key = true\n").is_err());

    // 4. Introduce forbidden crate dep + forbidden glob re-export + forbidden glob import in working tree.
    repo.write(
        "crates/demo-authority/Cargo.toml",
        r#"[package]
name = "demo-authority"
version = "0.1.0"
edition = "2021"

[dependencies]
demo-proto = { path = "../demo-proto" }
demo-ritual = { path = "../demo-ritual" }
demo-core = { path = "../demo-core" }
"#,
    );
    repo.write(
        "crates/demo-core/src/lib.rs",
        "pub use demo_proto::*;\n",
    );
    repo.write(
        "src/main.rs",
        "use demo_core::*;\nfn main() {}\n",
    );

    let (viol_json, viol_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new(".scry-wards.toml")),
        },
    )
    .expect("ward violations check");
    assert!(!viol_ok, "ward violations must fail closed: {viol_json}");
    assert_eq!(viol_json["ok"], false);
    let violations = viol_json["hard_gates"]["ward_violations"]
        .as_array()
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v["kind"] == "unallowed_dep"
                && v["crate"] == "crates/demo-authority"
                && v["dependency"] == "crates/demo-core"),
        "expected unallowed_dep violation: {violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v["kind"] == "forbidden_pattern"
                && v["file"] == "crates/demo-core/src/lib.rs"),
        "expected forbidden glob-reexport violation: {violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v["kind"] == "forbidden_pattern" && v["file"] == "src/main.rs"),
        "expected forbidden glob-import violation: {violations:?}"
    );

    // 5. Explicit `forbidden_deps` rule fails closed with kind = "forbidden_dep".
    repo.write(
        "forbidden-wards.toml",
        r#"version = 1

[[ward]]
crate = "crates/demo-authority"
forbidden_deps = ["crates/demo-core"]
reason = "authority must never depend on core"
"#,
    );
    let (forb_json, forb_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("forbidden-wards.toml")),
        },
    )
    .expect("forbidden_deps check");
    assert!(!forb_ok, "forbidden_deps must fail closed: {forb_json}");
    let forb_violations = forb_json["hard_gates"]["ward_violations"]
        .as_array()
        .unwrap();
    assert!(
        forb_violations
            .iter()
            .any(|v| v["kind"] == "forbidden_dep"
                && v["crate"] == "crates/demo-authority"
                && v["dependency"] == "crates/demo-core"),
        "expected forbidden_dep violation: {forb_violations:?}"
    );
}

#[test]
fn finding1_rename_evasion_reports_old_and_new_policy_paths() {
    let repo = TempRepo::new("finding1-rename");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/main.rs", "fn main() {}\n");
    repo.write(".scry-wards.toml", "version = 1\n");
    repo.write("scripts/arch-check.sh", "#!/usr/bin/env bash\nexit 0\n");
    repo.commit_all("initial");
    repo.git(&["branch", "base"]);

    fs::create_dir_all(repo.path.join("docs")).expect("create docs dir");
    repo.git(&["mv", ".scry-wards.toml", "docs/moved-wards.txt"]);
    repo.git(&["mv", "scripts/arch-check.sh", "docs/moved-check.txt"]);

    // Staged rename in working-tree mode must capture old policy paths.
    let atlas = index_git_repo(&repo.path, 50).expect("index repo");
    let (wt_json, wt_ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: None,
        },
    )
    .expect("working-tree rename check");
    assert!(wt_ok);
    let wt_pol: Vec<&str> = wt_json["policy_files_touched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        wt_pol.contains(&".scry-wards.toml") && wt_pol.contains(&"scripts/arch-check.sh"),
        "staged git mv must report old policy paths in policy_files_touched: {wt_pol:?}"
    );

    // Committed rename in HEAD mode must also capture old policy paths.
    repo.commit_all("rename policy files");
    let atlas_head = index_git_repo(&repo.path, 50).expect("index repo after commit");
    let (head_json, head_ok) = digest_check_diff_with_options_json(
        &atlas_head,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: false,
            wards_path: None,
        },
    )
    .expect("HEAD rename check");
    assert!(head_ok);
    let head_pol: Vec<&str> = head_json["policy_files_touched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        head_pol.contains(&".scry-wards.toml") && head_pol.contains(&"scripts/arch-check.sh"),
        "committed git mv must report old policy paths in policy_files_touched: {head_pol:?}"
    );
}

#[test]
fn finding2_forbidden_pattern_catches_raw_string_desync_multiline_brace_and_src_target() {
    let repo = TempRepo::new("finding2-patterns");
    repo.write(
        "Cargo.toml",
        r#"[workspace]
resolver = "2"
members = ["crates/demo-core"]
"#,
    );
    repo.write(
        "crates/demo-core/Cargo.toml",
        "[package]\nname = \"demo-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    // 1. Raw-string comment-stripper desync: `r#"/* "#` and `br##"// "quote" /*"##` must not
    //    swallow the following forbidden `use` or desync real comments.
    repo.write(
        "crates/demo-core/src/raw_desync.rs",
        r####"
const A: &str = r#"/* "#;
const B: &[u8] = br##"// "quote" /*"##;
pub use demo_proto::*;
// pub use demo_proto::*;
"####,
    );
    // 2. Multiline, spaced, and braced glob imports.
    repo.write(
        "crates/demo-core/src/multiline.rs",
        r#"
use demo_core::
    *;
use demo_core::{*};
pub use demo_foo :: { * };
pub use demo_bar :: {
    Item,
    *,
};
"#,
    );
    // 3. Nested `src/target/` file MUST be scanned, whereas repo-root `target/` MUST be skipped.
    repo.write(
        "crates/demo-core/src/target/mod.rs",
        "pub use demo_proto::*;\n",
    );
    repo.write("target/ignored.rs", "pub use demo_proto::*;\n");
    repo.write(
        ".scry-wards.toml",
        r#"version = 1

[[forbidden_pattern]]
scope = "crates/demo-core"
extensions = ["rs"]
contains_all = ["pub use demo_", "::*"]
reason = "no glob re-exports"

[[forbidden_pattern]]
scope = "crates/demo-core/src/multiline.rs"
extensions = ["rs"]
contains = "use demo_core::*"
reason = "no demo_core glob imports"

[[forbidden_pattern]]
scope = "."
extensions = ["rs"]
contains = "pub use demo_proto::*"
reason = "repo-root target/ must be skipped while src/target/ is scanned"
"#,
    );
    repo.commit_all("initial");
    repo.git(&["branch", "base"]);

    let atlas = index_git_repo(&repo.path, 50).expect("index repo");
    let (json, ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new(".scry-wards.toml")),
        },
    )
    .expect("evaluate finding2 patterns");
    assert!(!ok, "expected forbidden_pattern violations: {json}");
    let viols = json["hard_gates"]["ward_violations"].as_array().unwrap();

    // Raw string desync caught (and comment line after it NOT falsely flagged).
    let raw_hits: Vec<_> = viols
        .iter()
        .filter(|v| v["file"] == "crates/demo-core/src/raw_desync.rs" && v["scope"] == "crates/demo-core")
        .collect();
    assert_eq!(
        raw_hits.len(),
        1,
        "expected exactly 1 hit in raw_desync.rs, got {raw_hits:?}"
    );

    // Multiline `use demo_core::\n *;` and `use demo_core::{*};` both caught.
    let multi_core_hits: Vec<_> = viols
        .iter()
        .filter(|v| {
            v["file"] == "crates/demo-core/src/multiline.rs"
                && v["scope"] == "crates/demo-core/src/multiline.rs"
        })
        .collect();
    assert_eq!(
        multi_core_hits.len(),
        2,
        "expected multiline + braced demo_core::* hits, got {multi_core_hits:?}"
    );

    // `pub use demo_foo :: { * };` and `pub use demo_bar :: { Item, *, };` both caught.
    let multi_pub_hits: Vec<_> = viols
        .iter()
        .filter(|v| {
            v["file"] == "crates/demo-core/src/multiline.rs" && v["scope"] == "crates/demo-core"
        })
        .collect();
    assert_eq!(
        multi_pub_hits.len(),
        2,
        "expected pub use spaced/braced glob hits, got {multi_pub_hits:?}"
    );

    // `crates/demo-core/src/target/mod.rs` MUST be caught; repo-root `target/ignored.rs` MUST NOT.
    assert!(
        viols
            .iter()
            .any(|v| v["file"] == "crates/demo-core/src/target/mod.rs"),
        "expected src/target/mod.rs to be scanned: {viols:?}"
    );
    assert!(
        !viols.iter().any(|v| v["file"] == "target/ignored.rs"),
        "repo-root target/ must be skipped: {viols:?}"
    );
}

#[cfg(unix)]
#[test]
fn finding3_wards_repo_root_precedence_symlink_containment_and_tier1_oracles() {
    use std::os::unix::fs::symlink;

    let repo = TempRepo::new("finding3-wards");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/main.rs", "fn main() {}\n");
    repo.write(
        "config/real-wards.toml",
        "version = 1\npolicy_files = [\"custom/oracle_runner.py\"]\n",
    );
    symlink(
        repo.path.join("config/real-wards.toml"),
        repo.path.join("link-wards.toml"),
    )
    .expect("create in-repo symlink");
    repo.commit_all("initial");
    repo.git(&["branch", "base"]);

    // 1. Relative `--wards` resolves against `repo_root` (NOT CWD).
    //    `Cargo.toml` exists in both CWD and `repo.path`; resolved path must be inside `repo.path`.
    let resolved_cargo =
        resolve_wards_path(&repo.path, Path::new("Cargo.toml")).expect("resolve Cargo.toml in repo");
    assert_eq!(
        resolved_cargo.path,
        repo.path.join("Cargo.toml").canonicalize().unwrap()
    );
    //    `tests/check_diff.rs` exists in scry-core CWD, NOT in `repo.path` -> must fail closed.
    assert!(
        resolve_wards_path(&repo.path, Path::new("tests/check_diff.rs")).is_err(),
        "relative --wards must not fall back to CWD"
    );

    // 2. Symlink escaping `repo_root` must fail closed.
    let outside_dir = std::env::temp_dir().join(format!(
        "scry-outside-wards-{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&outside_dir);
    let outside_file = outside_dir.join("evil-wards.toml");
    fs::write(&outside_file, "version = 1\n").expect("write outside wards");
    symlink(&outside_file, repo.path.join("escape-wards.toml")).expect("create escape symlink");

    let atlas = index_git_repo(&repo.path, 50).expect("index repo");
    let escape_rel = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("escape-wards.toml")),
        },
    );
    assert!(escape_rel.is_err(), "relative escape symlink must fail closed");
    let escape_abs = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(&repo.path.join("escape-wards.toml")),
        },
    );
    assert!(escape_abs.is_err(), "absolute escape symlink must fail closed");
    let _ = fs::remove_file(repo.path.join("escape-wards.toml"));
    let _ = fs::remove_dir_all(&outside_dir);

    // 3. Lexical + canonical `--wards` tracking + all Tier 1 oracle paths + `policy_files` config.
    repo.write(
        "config/real-wards.toml",
        "version = 1\npolicy_files = [\"custom/oracle_runner.py\"]\n# edited\n",
    );
    let tier1_paths = [
        "scripts/tier1_oracle.py",
        "scripts/test_pre_pr_fence.py",
        "tests/roundtrip.rs",
        "tests/grammar.rs",
        "crates/leyline-core/tests/contract.rs",
        "scry-core/tests/adversarial.rs",
        "scry-core/tests/check_diff.rs",
        "crates/summonr-authority/tests/tier1_authority_oracles.rs",
        "crates/summonr-core/tests/tier1_runtime_oracles.rs",
        "custom/oracle_runner.py",
    ];
    for p in tier1_paths {
        repo.write(p, "// touched\n");
    }

    let (json, ok) = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("link-wards.toml")),
        },
    )
    .expect("check-diff with symlinked wards and tier1 oracles");
    assert!(ok);
    let pol: Vec<&str> = json["policy_files_touched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        pol.contains(&"config/real-wards.toml"),
        "canonical wards target must be tracked in policy_files_touched: {pol:?}"
    );
    for p in tier1_paths {
        assert!(
            pol.contains(&p),
            "expected Tier 1 oracle / policy_files path `{p}` in policy_files_touched: {pol:?}"
        );
    }
    // Also verify lexical path `link-wards.toml` is returned by `resolve_wards_path`.
    let resolved_link =
        resolve_wards_path(&repo.path, Path::new("link-wards.toml")).expect("resolve symlink");
    assert!(resolved_link.rel_paths.contains(&"link-wards.toml".to_string()));
    assert!(resolved_link
        .rel_paths
        .contains(&"config/real-wards.toml".to_string()));
}

#[cfg(unix)]
#[test]
fn finding4_workspace_globs_symlink_path_dep_and_walker_escape_loop() {
    use std::os::unix::fs::symlink;

    // Part A: workspace globs (`crates/*/sub`, `crates/pkg-*`, `.`) + `[workspace.exclude]` +
    // symlink path-dep cycle & ward enforcement.
    let repo = TempRepo::new("finding4-globs-symlinks");
    repo.write(
        "Cargo.toml",
        r#"[workspace]
resolver = "2"
members = [".", "crates/*/sub", "crates/pkg-*"]
exclude = ["crates/ignored"]

[package]
name = "root-pkg"
version = "0.1.0"
edition = "2021"
"#,
    );
    repo.write("src/lib.rs", "pub fn root() {}\n");
    repo.write(
        "crates/nested/sub/Cargo.toml",
        r#"[package]
name = "nested-sub"
version = "0.1.0"
edition = "2021"

[dependencies]
pkg-one = { path = "../../alias-pkg-one" }
"#,
    );
    repo.write("crates/nested/sub/src/lib.rs", "pub fn sub() {}\n");
    repo.write(
        "crates/pkg-one/Cargo.toml",
        r#"[package]
name = "pkg-one"
version = "0.1.0"
edition = "2021"

[dependencies]
nested-sub = { path = "../nested/sub" }
"#,
    );
    repo.write("crates/pkg-one/src/lib.rs", "pub fn one() {}\n");
    // Excluded crate has a test-support leak that must be ignored due to `[workspace.exclude]`.
    repo.write(
        "crates/ignored/Cargo.toml",
        r#"[package]
name = "ignored-crate"
version = "0.1.0"
edition = "2021"

[dependencies]
demo-test-support = "0.1"
"#,
    );
    repo.write(
        ".scry-wards.toml",
        r#"version = 1

[[ward]]
crate = "crates/nested/sub"
forbidden_deps = ["crates/pkg-one"]
reason = "nested/sub must not depend on pkg-one even via symlink path-dep"
"#,
    );
    symlink(
        repo.path.join("crates/pkg-one"),
        repo.path.join("crates/alias-pkg-one"),
    )
    .expect("create symlink path-dep");
    repo.commit_all("initial workspace with glob + symlink path-dep");
    repo.git(&["branch", "base"]);

    let atlas = index_git_repo(&repo.path, 50).expect("index repo");
    for working_tree in [true, false] {
        let (json, ok) = digest_check_diff_with_options_json(
            &atlas,
            "base",
            2,
            &CheckDiffOptions {
                working_tree,
                wards_path: Some(Path::new(".scry-wards.toml")),
            },
        )
        .expect("check-diff glob + symlink path-dep");
        assert!(
            !ok,
            "working_tree={working_tree} must catch cycle + ward violation via symlink path-dep: {json}"
        );
        let cycles = json["hard_gates"]["crate_cycles"].as_array().unwrap();
        assert!(
            !cycles.is_empty(),
            "working_tree={working_tree} expected cycle between nested/sub and pkg-one: {json}"
        );
        let viols = json["hard_gates"]["ward_violations"].as_array().unwrap();
        assert!(
            viols.iter().any(|v| v["kind"] == "forbidden_dep"
                && v["crate"] == "crates/nested/sub"
                && v["dependency"] == "crates/pkg-one"),
            "working_tree={working_tree} expected forbidden_dep via symlink path-dep: {viols:?}"
        );
        let leaks = json["hard_gates"]["non_dev_test_support_leaks"]
            .as_array()
            .unwrap();
        assert!(
            leaks.is_empty(),
            "working_tree={working_tree} excluded crate must not produce leaks: {leaks:?}"
        );
    }

    // Part B: Directory symlink loop in working tree fails closed.
    let loop_repo = TempRepo::new("finding4-loop");
    loop_repo.write(
        "Cargo.toml",
        "[package]\nname = \"loop-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    loop_repo.write("src/lib.rs", "pub fn ok() {}\n");
    loop_repo.write(
        ".scry-wards.toml",
        "version = 1\n[[forbidden_pattern]]\nscope = \"src\"\ncontains = \"forbidden\"\n",
    );
    loop_repo.commit_all("initial");
    loop_repo.git(&["branch", "base"]);
    symlink(loop_repo.path.join("src"), loop_repo.path.join("src/loop_self"))
        .expect("create symlink loop");
    let loop_atlas = index_git_repo(&loop_repo.path, 50).expect("index loop repo");
    let loop_res = digest_check_diff_with_options_json(
        &loop_atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new(".scry-wards.toml")),
        },
    );
    assert!(
        loop_res.is_err(),
        "directory symlink loop must fail closed: {loop_res:?}"
    );

    // Part C: Directory symlink escaping `repo_root` fails closed.
    let esc_repo = TempRepo::new("finding4-escape");
    esc_repo.write(
        "Cargo.toml",
        "[package]\nname = \"esc-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    esc_repo.write("src/lib.rs", "pub fn ok() {}\n");
    esc_repo.write(
        ".scry-wards.toml",
        "version = 1\n[[forbidden_pattern]]\nscope = \"src\"\ncontains = \"forbidden\"\n",
    );
    esc_repo.commit_all("initial");
    esc_repo.git(&["branch", "base"]);
    let outside_dir = std::env::temp_dir().join(format!(
        "scry-escape-dir-{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&outside_dir);
    symlink(&outside_dir, esc_repo.path.join("src/escape_out")).expect("create escape dir symlink");
    let esc_atlas = index_git_repo(&esc_repo.path, 50).expect("index esc repo");
    let esc_res = digest_check_diff_with_options_json(
        &esc_atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new(".scry-wards.toml")),
        },
    );
    assert!(
        esc_res.is_err(),
        "directory symlink escaping repo_root must fail closed: {esc_res:?}"
    );
    let _ = fs::remove_dir_all(&outside_dir);
}

#[test]
fn finding5_read_errors_empty_scope_and_unmatched_rules_fail_closed() {
    // 1. Empty post-normalization scope rejected by `parse_ward_config`.
    for bad_scope in ["./", "/", "///", "\\"] {
        let toml = format!(
            "version = 1\n[[forbidden_pattern]]\nscope = \"{bad_scope}\"\ncontains = \"foo\"\n"
        );
        assert!(
            parse_ward_config(&toml).is_err(),
            "expected scope `{bad_scope}` to be rejected"
        );
    }

    let repo = TempRepo::new("finding5-fail-closed");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn ok() {}\n");
    repo.write(
        "bad-crate-wards.toml",
        "version = 1\n[[ward]]\ncrate = \"crates/does-not-exist\"\nallowed_deps = []\n",
    );
    repo.write(
        "bad-scope-wards.toml",
        "version = 1\n[[forbidden_pattern]]\nscope = \"crates/missing-dir\"\ncontains = \"foo\"\n",
    );
    repo.write(
        "valid-scope-wards.toml",
        "version = 1\n[[forbidden_pattern]]\nscope = \"src\"\ncontains = \"foo\"\n",
    );
    repo.commit_all("initial");
    repo.git(&["branch", "base"]);
    let atlas = index_git_repo(&repo.path, 50).expect("index repo");

    // 2. Unmatched `[[ward]].crate` fails closed.
    let bad_crate = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("bad-crate-wards.toml")),
        },
    );
    assert!(bad_crate.is_err(), "unmatched [[ward]].crate must fail closed");

    // 3. Unmatched `[[forbidden_pattern]].scope` fails closed in both working-tree and HEAD modes.
    for working_tree in [true, false] {
        let bad_scope = digest_check_diff_with_options_json(
            &atlas,
            "base",
            2,
            &CheckDiffOptions {
                working_tree,
                wards_path: Some(Path::new("bad-scope-wards.toml")),
            },
        );
        assert!(
            bad_scope.is_err(),
            "working_tree={working_tree} unmatched [[forbidden_pattern]].scope must fail closed"
        );
    }

    // 4. File read error (invalid UTF-8 bytes) in `collect_scope_files_fs` propagates as Err.
    fs::write(repo.path.join("src/corrupt.rs"), [0xff_u8, 0xfe_u8, 0xfd_u8])
        .expect("write non-utf8 file");
    let read_err = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new("valid-scope-wards.toml")),
        },
    );
    assert!(
        read_err.is_err(),
        "unreadable / non-UTF-8 source file must propagate Err instead of being silently skipped"
    );
}

#[test]
fn finding6_root_cargo_manifest_has_distinct_key_with_bin_in_crates() {
    let manifests = vec![
        (
            "Cargo.toml".to_string(),
            r#"[workspace]
resolver = "2"
members = ["crates/demo-core"]

[package]
name = "root-cli"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "root-cli"
path = "crates/demo-core/src/main.rs"

[dependencies]
demo-core = { path = "crates/demo-core" }
"#
            .to_string(),
        ),
        (
            "crates/demo-core/Cargo.toml".to_string(),
            r#"[package]
name = "demo-core"
version = "0.1.0"
edition = "2021"
"#
            .to_string(),
        ),
    ];

    let analysis = analyze_parsed_manifests(&manifests).expect("parse manifests");
    assert_eq!(
        analysis.mod_to_pkg.get(".").map(String::as_str),
        Some("root-cli"),
        "root Cargo.toml must have distinct canonical key `.`: {:?}",
        analysis.mod_to_pkg
    );
    assert_eq!(
        analysis.mod_to_pkg.get("crates/demo-core").map(String::as_str),
        Some("demo-core"),
        "member crate must retain its own key without collision: {:?}",
        analysis.mod_to_pkg
    );
    assert!(
        analysis
            .non_dev_edges
            .contains(&(".".to_string(), "crates/demo-core".to_string())),
        "root -> member edge must not be lost to key aliasing: {:?}",
        analysis.non_dev_edges
    );
}

#[test]
fn finding7_case_insensitive_test_support_empty_ext_and_iterative_canonical_cycles() {
    // 1. Lowercasing in `is_test_support_ident`.
    let manifests = vec![(
        "crates/app/Cargo.toml".to_string(),
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
Demo-Test-Support = "0.1"
MY_TEST_SUPPORT = "0.1"
"#
        .to_string(),
    )];
    let analysis = analyze_parsed_manifests(&manifests).expect("parse manifests");
    assert_eq!(
        analysis.test_support_leaks.len(),
        2,
        "case-insensitive test-support leaks must be caught: {:?}",
        analysis.test_support_leaks
    );

    // 2. Reject empty extensions after `.` trimming.
    for bad_ext in [".", "...", " . "] {
        let toml = format!(
            "version = 1\n[[forbidden_pattern]]\nscope = \"src\"\nextensions = [\"{bad_ext}\"]\ncontains = \"foo\"\n"
        );
        assert!(
            parse_ward_config(&toml).is_err(),
            "extension `{bad_ext}` must be rejected after dot trimming"
        );
    }

    // 3. Iterative DFS with canonical cycle deduplication (including deep graph without stack overflow).
    let small_edges = vec![
        ("crates/c".to_string(), "crates/a".to_string()),
        ("crates/b".to_string(), "crates/c".to_string()),
        ("crates/a".to_string(), "crates/b".to_string()),
        ("crates/a".to_string(), "crates/b".to_string()),
    ];
    let small_cycles = detect_directed_cycles(&small_edges);
    assert_eq!(
        small_cycles,
        vec!["crates/a -> crates/b -> crates/c -> crates/a".to_string()]
    );

    let depth = 5000usize;
    let mut deep_edges = Vec::with_capacity(depth);
    for i in 0..depth {
        deep_edges.push((
            format!("n{:05}", i),
            format!("n{:05}", (i + 1) % depth),
        ));
    }
    let deep_cycles = detect_directed_cycles(&deep_edges);
    assert_eq!(deep_cycles.len(), 1);
    assert!(deep_cycles[0].starts_with("n00000 -> n00001 -> "));
    assert!(deep_cycles[0].ends_with(" -> n04999 -> n00000"));
}

#[test]
fn unified_wards_file_enforces_ward_rules_and_cloister_vows_together() {
    let repo = TempRepo::new("unified-wards");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/alpha/Cargo.toml",
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("crates/alpha/src/lib.rs", "pub fn alpha() {}\n");
    repo.write(
        "crates/beta/Cargo.toml",
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngamma = { path = \"../gamma\" }\n",
    );
    repo.write("crates/beta/src/lib.rs", "pub fn beta() {}\n");
    repo.write(
        "crates/gamma/Cargo.toml",
        "[package]\nname = \"gamma\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("crates/gamma/src/lib.rs", "pub fn gamma() {}\n");
    // One policy file carrying both the `[[ward]]` schema and the `[[cloister]]` / `[[vow]]` schema.
    repo.write(
        ".scry-wards.toml",
        r#"version = 1

[[ward]]
crate = "crates/alpha"
forbidden_deps = ["crates/beta"]
reason = "alpha must stay independent of beta"

[[cloister]]
name = "alpha-inner"
tier = "centenarian"
paths = ["crates/alpha/**"]
vows = ["alpha-never-reaches-beta"]

[[vow]]
id = "alpha-never-reaches-beta"
source = "crates/alpha"
target = "crates/beta"
kind = "crate"
reason = "alpha must stay independent of beta"
"#,
    );
    repo.commit_all("initial clean workspace");
    repo.git(&["branch", "base"]);

    let opts = |working_tree| CheckDiffOptions {
        working_tree,
        wards_path: Some(Path::new(".scry-wards.toml")),
    };

    let atlas = index_git_repo(&repo.path, 50).expect("index repo");
    let (clean, clean_ok) =
        digest_check_diff_with_options_json(&atlas, "base", 2, &opts(true)).expect("clean run");
    assert!(clean_ok, "clean workspace must pass both schemas: {clean}");
    assert_eq!(clean["hard_gates"]["vows_ok"], true);
    assert!(clean["hard_gates"]["ward_violations"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(clean["cloisters_crossed"].as_array().unwrap().is_empty());

    // Uncommitted edit: alpha gains a forbidden non-dev dependency on beta.
    repo.write(
        "crates/alpha/Cargo.toml",
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbeta = { path = \"../beta\" }\n",
    );

    let (head, head_ok) =
        digest_check_diff_with_options_json(&atlas, "base", 2, &opts(false)).expect("head run");
    assert!(head_ok, "HEAD mode must ignore the uncommitted edit: {head}");

    let (dirty, dirty_ok) =
        digest_check_diff_with_options_json(&atlas, "base", 2, &opts(true)).expect("dirty run");
    assert!(!dirty_ok, "forbidden dep must fail the gate: {dirty}");
    let viols = dirty["hard_gates"]["ward_violations"].as_array().unwrap();
    assert!(
        viols.iter().any(|v| v["kind"] == "forbidden_dep"
            && v["crate"] == "crates/alpha"
            && v["dependency"] == "crates/beta"),
        "expected `[[ward]]` forbidden_dep violation: {viols:?}"
    );
    let crossed = dirty["cloisters_crossed"].as_array().unwrap();
    assert!(
        crossed.iter().any(|c| c["cloister"] == "alpha-inner"),
        "expected `[[cloister]]` crossing for the touched alpha manifest: {crossed:?}"
    );
    assert_eq!(dirty["vow_results"].as_array().unwrap().len(), 1);
}
