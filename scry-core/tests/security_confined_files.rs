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
fn read_bounded_regular_file_refuses_symlinks_without_following() {
    let dir = TempDirGuard::new("nofollow");
    let real = dir.0.join("real.txt");
    std::fs::write(&real, "secret-content").unwrap();
    let link = dir.0.join("link.txt");
    symlink(&real, &link).unwrap();

    let err = read_bounded_regular_file(&link, MAX_INPUT_BYTES)
        .expect_err("read_bounded_regular_file must refuse symlinks without following");
    assert!(
        !err.is_empty(),
        "expected non-empty error for symlink rejection"
    );
}

#[test]
fn load_ward_config_refuses_symlink_fifo_and_oversized_file() {
    let dir = TempDirGuard::new("ward-cfg");

    // 1. Symlink must be refused without following.
    let real = dir.0.join("real-wards.toml");
    std::fs::write(&real, "version = 1\n").unwrap();
    let link = dir.0.join("link-wards.toml");
    symlink(&real, &link).unwrap();
    assert!(
        load_ward_config(&link).is_err(),
        "load_ward_config must refuse symlink"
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
fn wards_working_tree_scope_scan_caps_file_size_and_refuses_fifo() {
    let dir = TempDirGuard::new("scope-scan");
    let repo = dir.0.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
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

    // Oversized file in working tree inside scope must fail closed with size cap.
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

    // Symlinked file in working tree inside scope must not be followed by the loader.
    let sym_src = repo.join("src/alias.rs");
    symlink(repo.join("src/lib.rs"), &sym_src).unwrap();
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
        "working-tree forbidden_pattern scan must refuse symlinked source file without following"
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
