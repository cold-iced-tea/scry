#![cfg(unix)]

use scry_core::cloister::{load_wards_file, read_bounded_regular_file, MAX_INPUT_BYTES};
use scry_core::wards::load_ward_config;
use scry_core::{digest_check_diff_with_options_json, index_git_repo, CheckDiffOptions};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "scry-sec-fs-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn read_bounded_regular_file_follows_user_symlink_and_refuses_fifo_and_oversized() {
    let dir = TempDirGuard::new("user-symlink");
    let real = dir.0.join("real.txt");
    std::fs::write(&real, "user-content").unwrap();
    let link = dir.0.join("link.txt");
    symlink(&real, &link).unwrap();

    // User-named symlink to a regular file must succeed.
    assert_eq!(
        read_bounded_regular_file(&link, MAX_INPUT_BYTES).unwrap(),
        "user-content"
    );

    // Symlink to an unattached FIFO must be refused immediately without blocking.
    let fifo = dir.0.join("pipe.fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo")
        .success());
    let fifo_link = dir.0.join("fifo_link.txt");
    symlink(&fifo, &fifo_link).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let fl = fifo_link.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_bounded_regular_file(&fl, MAX_INPUT_BYTES));
    });
    let res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("read_bounded_regular_file blocked on symlinked FIFO");
    assert!(res.is_err(), "symlinked FIFO must be refused");

    // Oversized file through a symlink must still be rejected by size cap.
    let big = dir.0.join("big.txt");
    let big_bytes = vec![b'a'; (MAX_INPUT_BYTES as usize) + 64];
    std::fs::write(&big, &big_bytes).unwrap();
    let big_link = dir.0.join("big_link.txt");
    symlink(&big, &big_link).unwrap();
    let err = read_bounded_regular_file(&big_link, MAX_INPUT_BYTES)
        .expect_err("oversized file via symlink must be rejected");
    assert!(err.contains("exceeds maximum allowed size"), "got: {err}");
}

#[test]
fn load_ward_config_allows_user_symlink_and_refuses_fifo_and_oversized_file() {
    let dir = TempDirGuard::new("ward-cfg");

    // 1. User-named symlink to a valid regular wards file must succeed.
    let real = dir.0.join("real-wards.toml");
    std::fs::write(&real, "version = 1\n").unwrap();
    let link = dir.0.join("link-wards.toml");
    symlink(&real, &link).unwrap();
    assert!(
        load_ward_config(&link).is_ok(),
        "load_ward_config must allow user-named symlink to regular file"
    );

    // 2. Oversized file (> MAX_INPUT_BYTES) must be refused by size cap.
    let big = dir.0.join("big-wards.toml");
    let mut bytes = b"version = 1\n# ".to_vec();
    bytes.resize((MAX_INPUT_BYTES as usize) + 64, b'a');
    std::fs::write(&big, &bytes).unwrap();
    let err = load_ward_config(&big).expect_err("load_ward_config must reject oversized file");
    assert!(
        err.contains("exceeds maximum allowed size"),
        "expected size-cap error, got: {err}"
    );

    // 3. Unattached FIFO must be refused immediately without blocking.
    let fifo = dir.0.join("wards.fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo")
        .success());
    let (tx, rx) = std::sync::mpsc::channel();
    let fifo_clone = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(load_ward_config(&fifo_clone));
    });
    let res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("load_ward_config blocked on unattached FIFO");
    assert!(res.is_err(), "load_ward_config must reject FIFO");
}

#[test]
fn wards_working_tree_scope_scan_caps_file_size_and_refuses_escaping_symlink() {
    let dir = TempDirGuard::new("scope-scan");
    let repo = dir.0.join("repo");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    git(&repo, &["init"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(
        repo.join(".scry-wards.toml"),
        "version = 1\n[[forbidden_pattern]]\nscope = \"src\"\ncontains = \"forbidden\"\n",
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(&repo, &["branch", "base"]);

    // 1. Oversized file in working tree inside scope must fail closed with size cap.
    let mut big_src = b"// ".to_vec();
    big_src.resize((MAX_INPUT_BYTES as usize) + 64, b'x');
    std::fs::write(repo.join("src/huge.rs"), &big_src).unwrap();

    let atlas = index_git_repo(&repo, 10).expect("index repo");
    let res = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new(".scry-wards.toml")),
        },
    );
    assert!(
        res.is_err(),
        "working-tree forbidden_pattern scan must refuse oversized source file"
    );
    let _ = std::fs::remove_file(repo.join("src/huge.rs"));

    // 2. Escaping symlink inside scope must fail closed.
    let outside_rs = outside.join("secret.rs");
    std::fs::write(&outside_rs, "pub fn leaked() {}\n").unwrap();
    let esc_src = repo.join("src/escape.rs");
    symlink(&outside_rs, &esc_src).unwrap();
    let res_sym = digest_check_diff_with_options_json(
        &atlas,
        "base",
        2,
        &CheckDiffOptions {
            working_tree: true,
            wards_path: Some(Path::new(".scry-wards.toml")),
        },
    );
    assert!(
        res_sym.is_err(),
        "working-tree forbidden_pattern scan must refuse escaping symlink"
    );
}

#[test]
fn load_wards_file_concurrent_fifo_and_symlink_swap_never_blocks_or_escapes() {
    let dir = TempDirGuard::new("toctou");
    let repo = dir.0.join("repo");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("secret.toml");
    std::fs::write(
        &outside_secret,
        "[[cloister]]\nname = \"LEAKED_OUTSIDE\"\ntier = \"outer\"\npaths = [\"src\"]\n",
    )
    .unwrap();
    let fifo_src = dir.0.join("swap.fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo_src)
        .status()
        .expect("mkfifo")
        .success());

    let wards = repo.join(".scry-wards.toml");
    let valid_wards = "[[cloister]]\nname = \"inside\"\ntier = \"outer\"\npaths = [\"src\"]\n";
    std::fs::write(&wards, valid_wards).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let repo_bg = repo.clone();
    let outside_bg = outside_secret.clone();
    let fifo_bg = fifo_src.clone();

    let swapper = std::thread::spawn(move || {
        let tmp_reg = repo_bg.join(".tmp-reg");
        let tmp_sym = repo_bg.join(".tmp-sym");
        let target = repo_bg.join(".scry-wards.toml");
        let mut iter = 0u64;
        while !stop_bg.load(Ordering::Relaxed) {
            iter += 1;
            let _ = std::fs::write(&tmp_reg, valid_wards);
            let _ = std::fs::rename(&tmp_reg, &target);
            if iter.is_multiple_of(2) {
                let _ = std::fs::remove_file(&tmp_sym);
                let _ = symlink(&outside_bg, &tmp_sym);
                let _ = std::fs::rename(&tmp_sym, &target);
            } else {
                let _ = std::fs::remove_file(&tmp_sym);
                let _ = symlink(&fifo_bg, &tmp_sym);
                let _ = std::fs::rename(&tmp_sym, &target);
            }
        }
    });

    let (tx, rx) = std::sync::mpsc::channel();
    let repo_fg = repo.clone();
    std::thread::spawn(move || {
        for _ in 0..200 {
            if let Ok((cfg, _)) = load_wards_file(&repo_fg, Path::new(".scry-wards.toml")) {
                for c in &cfg.cloisters {
                    assert_ne!(
                        c.name, "LEAKED_OUTSIDE",
                        "load_wards_file escaped repo root via concurrent symlink swap"
                    );
                }
            }
        }
        let _ = tx.send(());
    });

    rx.recv_timeout(Duration::from_secs(5))
        .expect("load_wards_file hung on concurrent FIFO/symlink swap");
    stop.store(true, Ordering::Relaxed);
    let _ = swapper.join();
}

#[test]
fn repo_indexing_and_dom_repo_identical_across_all_path_forms() {
    use scry_core::{
        digest_repo_json, discover_cargo_deps, index_git_repo_headless, HeadlessIndexMode,
    };
    use serde_json::Value;

    let dir = TempDirGuard::new("path-forms");
    let real_parent = dir.0.join("real_parent");
    let repo = real_parent.join("my_repo");
    let sibling = real_parent.join("sibling");
    std::fs::create_dir_all(repo.join("crates/alpha/src")).unwrap();
    std::fs::create_dir_all(repo.join("crates/beta/src")).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();

    git(&repo, &["init"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);

    std::fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/alpha\", \"crates/beta\"]\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbeta = { path = \"../beta\" }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/alpha/src/lib.rs"),
        "pub fn alpha_one() -> i32 { 1 }\npub fn alpha_two() -> i32 { 2 }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/beta/src/lib.rs"),
        "pub fn beta_one() -> i32 { 3 }\n",
    )
    .unwrap();

    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);

    let sym_parent = dir.0.join("sym_parent");
    symlink(&real_parent, &sym_parent).unwrap();
    let via_sym = sym_parent.join("my_repo");

    let abs_str = repo.to_string_lossy().into_owned();
    let abs_slash = format!("{abs_str}/");
    let via_sym_str = via_sym.to_string_lossy().into_owned();
    let via_sym_slash = format!("{via_sym_str}/");

    let bin = env!("CARGO_BIN_EXE_scry-cli");

    let run_cli = |cwd: &Path, arg: &str| -> Value {
        let out = Command::new(bin)
            .args(["dom", "repo", arg])
            .current_dir(cwd)
            .output()
            .expect("run scry-cli dom repo");
        assert_eq!(
            out.status.code(),
            Some(0),
            "scry-cli dom repo {arg:?} (cwd={}) failed: stderr={}",
            cwd.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "clean repo must not emit refused-file warnings for {arg:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid dom repo json")
    };

    let baseline = run_cli(&real_parent, &abs_str);
    let baseline_loc = baseline["total_loc"].as_i64().unwrap_or(0);
    assert!(
        baseline_loc >= 10,
        "expected non-zero total_loc for baseline, got: {baseline}"
    );
    assert!(
        baseline.get("refused_files").is_none(),
        "clean repo must have no refused_files: {baseline}"
    );
    assert!(
        baseline["extinct_lots"]
            .as_array()
            .is_some_and(|a| a.is_empty()),
        "clean repo must have no extinct_lots: {baseline}"
    );

    let cases: Vec<(&str, &Path, &str)> = vec![
        ("dot", &repo, "."),
        ("rel_dot_slash", &real_parent, "./my_repo"),
        ("rel_dot_slash_trailing", &real_parent, "./my_repo/"),
        ("rel_dot_dot", &sibling, "../my_repo"),
        ("abs_trailing_slash", &real_parent, &abs_slash),
        ("symlinked_parent", &dir.0, &via_sym_str),
        ("symlinked_parent_trailing", &dir.0, &via_sym_slash),
    ];

    for (label, cwd, arg) in &cases {
        let got = run_cli(cwd, arg);
        assert_eq!(
            got, baseline,
            "scry-cli dom repo output differed for case `{label}` (arg={arg:?}, cwd={})",
            cwd.display()
        );
    }

    // Also verify full `index_git_repo`, headless `index_git_repo_headless`, and `discover_cargo_deps`
    // produce identical results for absolute, trailing-slash, and symlinked-parent paths.
    let expected_deps = vec![("crates/alpha".to_string(), "crates/beta".to_string())];
    for p in [
        repo.clone(),
        PathBuf::from(&abs_slash),
        via_sym.clone(),
        PathBuf::from(&via_sym_slash),
    ] {
        assert_eq!(
            discover_cargo_deps(&p),
            expected_deps,
            "discover_cargo_deps failed for {}",
            p.display()
        );
        let full = index_git_repo(&p, 10).expect("index_git_repo");
        assert!(full.refused_files.is_empty());
        assert_eq!(digest_repo_json(&full), baseline);
        let headless =
            index_git_repo_headless(&p, 10, HeadlessIndexMode::HistoryAndHeadLoc)
                .expect("index_git_repo_headless");
        assert!(headless.refused_files.is_empty());
        assert_eq!(digest_repo_json(&headless), baseline);
    }
}

#[test]
fn refused_repository_file_is_reported_not_silently_empty() {
    use scry_core::{digest_repo_json, index_git_repo_headless, HeadlessIndexMode};
    use serde_json::Value;

    let dir = TempDirGuard::new("refused-report");
    let repo = dir.0.join("repo");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("lonely")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    git(&repo, &["init"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"refused-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn good() {}\n").unwrap();
    std::fs::write(repo.join("src/bad_sym.rs"), "pub fn s() {}\n").unwrap();
    std::fs::write(repo.join("src/bad_fifo.rs"), "pub fn f() {}\n").unwrap();
    std::fs::write(repo.join("src/bad_huge.rs"), "pub fn h() {}\n").unwrap();
    std::fs::write(repo.join("lonely/only.rs"), "pub fn alone() {}\n").unwrap();

    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);

    // Replace tracked files with hostile symlink, FIFO, and oversized file.
    let outside_secret = outside.join("secret.rs");
    std::fs::write(&outside_secret, "pub fn leaked() {}\n").unwrap();

    std::fs::remove_file(repo.join("src/bad_sym.rs")).unwrap();
    symlink(&outside_secret, repo.join("src/bad_sym.rs")).unwrap();

    std::fs::remove_file(repo.join("src/bad_fifo.rs")).unwrap();
    assert!(Command::new("mkfifo")
        .arg(repo.join("src/bad_fifo.rs"))
        .status()
        .unwrap()
        .success());

    let mut huge = b"// ".to_vec();
    huge.resize((MAX_INPUT_BYTES as usize) + 64, b'z');
    std::fs::write(repo.join("src/bad_huge.rs"), &huge).unwrap();

    // Replace the sole file in `lonely/` with an escaping symlink.
    std::fs::remove_file(repo.join("lonely/only.rs")).unwrap();
    symlink(&outside_secret, repo.join("lonely/only.rs")).unwrap();

    let expected_refused = [
        "lonely/only.rs",
        "src/bad_fifo.rs",
        "src/bad_huge.rs",
        "src/bad_sym.rs",
    ];

    // 1. Full indexer reports all refused files.
    let full = index_git_repo(&repo, 10).expect("index_git_repo");
    let full_paths: Vec<&str> = full.refused_files.iter().map(|(p, _)| p.as_str()).collect();
    for exp in expected_refused {
        assert!(
            full_paths.contains(&exp),
            "full index_git_repo must report refused file `{exp}`; got: {:?}",
            full.refused_files
        );
    }
    let full_json = digest_repo_json(&full);
    let full_json_paths: Vec<&str> = full_json["refused_files"]
        .as_array()
        .expect("digest_repo_json must include refused_files")
        .iter()
        .filter_map(|v| v["path"].as_str())
        .collect();
    for exp in expected_refused {
        assert!(
            full_json_paths.contains(&exp),
            "digest_repo_json must report `{exp}` in refused_files: {full_json}"
        );
    }

    // 2. Headless indexer reports the exact same refused files.
    let headless = index_git_repo_headless(&repo, 10, HeadlessIndexMode::HistoryAndHeadLoc)
        .expect("index_git_repo_headless");
    let headless_paths: Vec<&str> = headless
        .refused_files
        .iter()
        .map(|(p, _)| p.as_str())
        .collect();
    assert_eq!(headless_paths, full_paths);

    // 3. `scry-cli dom repo` reports refused files both in stdout JSON and on stderr.
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let out = Command::new(bin)
        .args(["dom", "repo", "."])
        .current_dir(&repo)
        .output()
        .expect("run scry-cli dom repo");
    assert_eq!(out.status.code(), Some(0));
    let cli_json: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let stderr = String::from_utf8_lossy(&out.stderr);
    for exp in expected_refused {
        assert!(
            cli_json["refused_files"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v["path"] == exp)),
            "scry-cli stdout JSON must list refused file `{exp}`: {cli_json}"
        );
        assert!(
            stderr.contains(exp),
            "scry-cli stderr must warn user about refused file `{exp}`; stderr={stderr}"
        );
    }
}

#[test]
fn cli_input_file_via_symlink_and_dev_stdin_succeed() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("cli-symlink");
    let trace_dir = dir.0.join("traces");
    let link_dir = dir.0.join("links");
    std::fs::create_dir_all(&trace_dir).unwrap();
    std::fs::create_dir_all(&link_dir).unwrap();

    let trace_json = r#"{
  "format": "scry-trace/1",
  "theorem": "symlink_demo",
  "status": "proved",
  "nodes": [
    { "id": 0, "step": 1, "kind": "Root", "title": "start" },
    { "id": 1, "step": 2, "kind": "Qed", "title": "done" }
  ],
  "links": [{ "from": 0, "to": 1, "style": "Supports" }]
}"#;
    let real_trace = trace_dir.join("trace.json");
    std::fs::write(&real_trace, trace_json).unwrap();
    let latest = link_dir.join("latest.json");
    symlink(&real_trace, &latest).unwrap();

    // 1. User-named CLI symlink (even pointing to another directory) must succeed.
    let out = Command::new(bin)
        .args(["dom", "trace", latest.to_str().unwrap()])
        .output()
        .expect("run scry-cli dom trace latest.json");
    assert_eq!(
        out.status.code(),
        Some(0),
        "scry-cli dom trace on symlinked input file must exit 0; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. `/dev/stdin < trace.json` (which resolves through /dev/stdin -> /proc/self/fd/0 -> trace.json)
    //    must also succeed.
    let stdin_file = std::fs::File::open(&real_trace).expect("open trace.json for stdin");
    let out_stdin = Command::new(bin)
        .args(["dom", "trace", "/dev/stdin"])
        .stdin(stdin_file)
        .output()
        .expect("run scry-cli dom trace /dev/stdin");
    assert_eq!(
        out_stdin.status.code(),
        Some(0),
        "scry-cli dom trace /dev/stdin < trace.json must exit 0; stderr={}",
        String::from_utf8_lossy(&out_stdin.stderr)
    );
}

#[test]
fn in_repo_symlinks_allowed_while_escaping_symlinks_refused() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("in-repo-symlink");
    let repo = dir.0.join("repo");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("common")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    git(&repo, &["init"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"sym-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(repo.join("common/shared.rs"), "pub fn shared() {}\n").unwrap();
    std::fs::write(repo.join("AGENTS.md"), "# agents\n").unwrap();
    symlink("AGENTS.md", repo.join("CLAUDE.md")).unwrap();
    std::fs::write(
        repo.join(".scry-wards.toml"),
        "version = 1\n[[forbidden_pattern]]\nscope = \"src\"\ncontains = \"FORBIDDEN_TOKEN\"\n",
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(&repo, &["branch", "base"]);

    // 1. Source file symlinked to another file inside the same repository must succeed.
    symlink("../common/shared.rs", repo.join("src/shared.rs")).unwrap();
    let out = Command::new(bin)
        .args([
            "dom",
            "check-diff",
            ".",
            "--base",
            "base",
            "--working-tree",
            "--wards",
            ".scry-wards.toml",
        ])
        .current_dir(&repo)
        .output()
        .expect("run scry-cli dom check-diff with in-repo symlink");
    assert_eq!(
        out.status.code(),
        Some(0),
        "dom check-diff must allow in-repo source symlink; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Ordinary tracked in-repo symlink (CLAUDE.md -> AGENTS.md) must not trigger refused_files.
    let dom_out = Command::new(bin)
        .args(["dom", "repo", "."])
        .current_dir(&repo)
        .output()
        .expect("run scry-cli dom repo");
    assert_eq!(dom_out.status.code(), Some(0));
    assert!(
        dom_out.stderr.is_empty(),
        "in-repo tracked symlink must not produce stderr warnings: {}",
        String::from_utf8_lossy(&dom_out.stderr)
    );
    let dom_json: serde_json::Value = serde_json::from_slice(&dom_out.stdout).expect("valid json");
    assert!(
        dom_json.get("refused_files").is_none(),
        "in-repo tracked symlink must not appear in refused_files: {dom_json}"
    );

    // 3. Forbidden pattern in the in-repo symlink target must still be detected (exit 1).
    std::fs::write(
        repo.join("common/shared.rs"),
        "pub fn shared() { let _ = \"FORBIDDEN_TOKEN\"; }\n",
    )
    .unwrap();
    let out_viol = Command::new(bin)
        .args([
            "dom",
            "check-diff",
            ".",
            "--base",
            "base",
            "--working-tree",
            "--wards",
            ".scry-wards.toml",
        ])
        .current_dir(&repo)
        .output()
        .expect("run scry-cli dom check-diff with forbidden pattern via in-repo symlink");
    assert_eq!(
        out_viol.status.code(),
        Some(1),
        "forbidden_pattern must still catch violations inside in-repo symlink target; stderr={}",
        String::from_utf8_lossy(&out_viol.stderr)
    );
    std::fs::write(repo.join("common/shared.rs"), "pub fn shared() {}\n").unwrap();

    // 4. Symlink escaping the repository root must be refused (exit 2).
    let outside_secret = outside.join("secret.rs");
    std::fs::write(&outside_secret, "pub fn leaked() {}\n").unwrap();
    symlink(&outside_secret, repo.join("src/escape.rs")).unwrap();
    let out_esc = Command::new(bin)
        .args([
            "dom",
            "check-diff",
            ".",
            "--base",
            "base",
            "--working-tree",
            "--wards",
            ".scry-wards.toml",
        ])
        .current_dir(&repo)
        .output()
        .expect("run scry-cli dom check-diff with escaping symlink");
    assert_eq!(
        out_esc.status.code(),
        Some(2),
        "escaping symlink must fail closed with exit 2; stderr={}",
        String::from_utf8_lossy(&out_esc.stderr)
    );
}

#[test]
fn dom_repo_skips_tracked_symlinks_directory_links_and_submodules_without_double_counting_or_refusal()
{
    use scry_core::digest_repo_json;
    use serde_json::Value;

    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("ls-tree-symlinks-submod");
    let repo = dir.0.join("repo");
    let subrepo = dir.0.join("subrepo");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("common")).unwrap();
    std::fs::create_dir_all(repo.join("skills")).unwrap();
    std::fs::create_dir_all(&subrepo).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // Prepare a tiny git repository to add as a real mode-160000 submodule.
    git(&subrepo, &["init"]);
    git(&subrepo, &["config", "user.email", "test@example.com"]);
    git(&subrepo, &["config", "user.name", "Test"]);
    std::fs::write(subrepo.join("lib.rs"), "pub fn sub() {}\n").unwrap();
    git(&subrepo, &["add", "."]);
    git(&subrepo, &["commit", "-m", "sub init"]);

    git(&repo, &["init"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);

    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"sym-count\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("AGENTS.md"),
        (0..30).map(|i| format!("line {i}\n")).collect::<String>(),
    )
    .unwrap();
    std::fs::write(
        repo.join("common/shared.rs"),
        (0..20)
            .map(|i| format!("pub fn f{i}() {{}}\n"))
            .collect::<String>(),
    )
    .unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn a() {}\npub fn b() {}\n").unwrap();
    std::fs::write(repo.join("skills/guide.md"), "# guide\nline 2\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "baseline"]);

    let baseline_out = Command::new(bin)
        .args(["dom", "repo", "."])
        .current_dir(&repo)
        .output()
        .expect("baseline dom repo");
    assert_eq!(baseline_out.status.code(), Some(0));
    let baseline_json: Value = serde_json::from_slice(&baseline_out.stdout).expect("valid json");
    let baseline_loc = baseline_json["total_loc"].as_i64().unwrap();
    assert_eq!(baseline_loc, 4 + 30 + 20 + 2 + 2);

    // Now add tracked file symlinks, a tracked directory link, a dangling link, and a submodule.
    symlink("AGENTS.md", repo.join("CLAUDE.md")).unwrap();
    symlink("../common/shared.rs", repo.join("src/shared.rs")).unwrap();
    std::fs::create_dir_all(repo.join(".claude")).unwrap();
    symlink("../skills", repo.join(".claude/skills")).unwrap();
    std::fs::create_dir_all(repo.join("docs")).unwrap();
    symlink("nonexistent.md", repo.join("docs/dangling.md")).unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "add symlinks"]);

    let sub_status = Command::new("git")
        .args([
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            subrepo.to_str().unwrap(),
            "ext/submod",
        ])
        .current_dir(&repo)
        .output()
        .expect("git submodule add");
    assert!(
        sub_status.status.success(),
        "git submodule add failed: {}",
        String::from_utf8_lossy(&sub_status.stderr)
    );
    git(&repo, &["commit", "-m", "add submodule"]);

    // Note: `.gitmodules` is a regular file added by `git submodule add` (3 lines).
    let gitmodules_lines = std::fs::read_to_string(repo.join(".gitmodules"))
        .unwrap()
        .lines()
        .count() as i64;
    let expected_loc = baseline_loc + gitmodules_lines;

    // 1. Headless `scry-cli dom repo .`: no double counting, no refused_files, empty stderr.
    let out = Command::new(bin)
        .args(["dom", "repo", "."])
        .current_dir(&repo)
        .output()
        .expect("dom repo with symlinks and submodule");
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stderr.is_empty(),
        "ordinary tracked symlinks, directory links, dangling links, and submodules must not warn on stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert!(
        json.get("refused_files").is_none(),
        "ordinary tracked symlinks, directory links, and submodules must not appear in refused_files: {json}"
    );
    assert_eq!(
        json["total_loc"].as_i64(),
        Some(expected_loc),
        "tracked symlinks must not double-count target lines: {json}"
    );

    // 2. Full `index_git_repo` must agree identically.
    let full = index_git_repo(&repo, 20).expect("index_git_repo");
    assert!(
        full.refused_files.is_empty(),
        "full index_git_repo must not refuse ordinary links/submodules: {:?}",
        full.refused_files
    );
    let full_json = digest_repo_json(&full);
    assert_eq!(full_json["total_loc"].as_i64(), Some(expected_loc));

    // 3. A tracked symlink escaping the repository root is still reported in refused_files
    //    and never counted in total_loc.
    let outside_secret = outside.join("secret.rs");
    std::fs::write(&outside_secret, "pub fn leaked() {}\n").unwrap();
    symlink(&outside_secret, repo.join("escape_link.rs")).unwrap();
    git(&repo, &["add", "escape_link.rs"]);
    git(&repo, &["commit", "-m", "add escaping symlink"]);

    let esc_out = Command::new(bin)
        .args(["dom", "repo", "."])
        .current_dir(&repo)
        .output()
        .expect("dom repo with escaping tracked symlink");
    assert_eq!(esc_out.status.code(), Some(0));
    let esc_json: Value = serde_json::from_slice(&esc_out.stdout).expect("valid json");
    assert_eq!(esc_json["total_loc"].as_i64(), Some(expected_loc));
    assert!(
        esc_json["refused_files"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v["path"] == "escape_link.rs")),
        "escaping tracked symlink must be reported in refused_files: {esc_json}"
    );
}
