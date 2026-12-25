#![cfg(unix)]

use scry_core::MAX_WATCH_LINE_BYTES;
use serde_json::Value;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "scry-sec-watch-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn watch_sock_refuses_active_socket_symlink_and_non_private_stale_socket() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("refuse-cli");

    // 1. Active listening socket (even with 0600 perms) must NOT be unlinked or replaced.
    let active_sock = dir.0.join("active.sock");
    let listener = UnixListener::bind(&active_sock).expect("bind active listener");
    std::fs::set_permissions(&active_sock, std::fs::Permissions::from_mode(0o600)).unwrap();

    let out = Command::new(bin)
        .args(["watch", "--sock", active_sock.to_str().unwrap()])
        .output()
        .expect("run scry-cli watch on active socket");
    assert_eq!(
        out.status.code(),
        Some(2),
        "watch --sock must refuse active socket; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Original listener must still be reachable at the socket path.
    assert!(
        UnixStream::connect(&active_sock).is_ok(),
        "active socket must remain intact and reachable"
    );
    drop(listener);

    // 2. Symlink pointing to a regular file must NOT be unlinked or followed.
    let target = dir.0.join("precious.txt");
    std::fs::write(&target, "keep-me").unwrap();
    let link_sock = dir.0.join("link.sock");
    std::os::unix::fs::symlink(&target, &link_sock).unwrap();

    let out = Command::new(bin)
        .args(["watch", "--sock", link_sock.to_str().unwrap()])
        .output()
        .expect("run scry-cli watch on symlink");
    assert_eq!(out.status.code(), Some(2));
    assert!(link_sock.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep-me");

    // 3. Stale socket with group/other permission bits (not our own 0600 socket) must be refused.
    let wide_stale = dir.0.join("wide-stale.sock");
    {
        let _l = UnixListener::bind(&wide_stale).expect("bind wide socket");
        std::fs::set_permissions(&wide_stale, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let out = Command::new(bin)
        .args(["watch", "--sock", wide_stale.to_str().unwrap()])
        .output()
        .expect("run scry-cli watch on non-private stale socket");
    assert_eq!(
        out.status.code(),
        Some(2),
        "watch --sock must refuse stale socket with non-0600 perms; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(wide_stale.symlink_metadata().is_ok());
}

#[test]
fn watch_sock_replaces_own_stale_socket_caps_lines_and_bounds_slow_drip_peer() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("slowdrip-cli");
    let sock_path = dir.0.join("watch.sock");

    // Pre-create our own stale 0600 socket (listener dropped).
    {
        let _l = UnixListener::bind(&sock_path).expect("bind stale own socket");
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let child = Command::new(bin)
        .args(["watch", "--sock", sock_path.to_str().unwrap()])
        .env("SCRY_WATCH_CLIENT_TIMEOUT_MS", "200")
        .env("SCRY_WATCH_CLIENT_MAX_LIFETIME_MS", "300")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli watch --sock");

    // Wait until listener accepts connections (stale socket replaced).
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut trickle = loop {
        match UnixStream::connect(&sock_path) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("watcher did not bind over own stale socket: {e}"),
        }
    };

    // Trickle 1 byte every 40ms (< 200ms idle timeout) so only the connection lifetime limit stops it.
    let stop_trickle = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_trickle);
    let trickle_thread = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if trickle.write_all(b" ").is_err() {
                break;
            }
            let _ = trickle.flush();
            std::thread::sleep(Duration::from_millis(40));
        }
    });

    // Wait past the 300ms max lifetime, then connect a healthy peer sending an oversized line
    // followed by a valid node event.
    std::thread::sleep(Duration::from_millis(450));
    {
        let mut healthy = UnixStream::connect(&sock_path).expect("connect healthy peer");
        let huge = vec![b'x'; MAX_WATCH_LINE_BYTES + 256];
        healthy.write_all(&huge).unwrap();
        healthy.write_all(b"\n").unwrap();
        healthy
            .write_all(b"{\"event\":\"node\",\"id\":\"n0\",\"kind\":\"Root\",\"title\":\"ok\"}\n")
            .unwrap();
        healthy.flush().unwrap();
    }
    std::thread::sleep(Duration::from_millis(120));
    stop_trickle.store(true, Ordering::Relaxed);
    let _ = trickle_thread.join();

    let pid = child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap()
        .success());
    let out = child.wait_with_output().expect("wait watch child");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!sock_path.exists(), "socket must be removed on SIGTERM");

    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect();
    assert!(
        lines
            .iter()
            .any(|v| v["action"] == "warn_ingest_error" && v["reason"] == "client_timeout"),
        "expected client_timeout for slow-drip peer, got: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|v| v["action"] == "warn_ingest_error" && v["reason"] == "line_too_large"),
        "expected line_too_large for oversized line, got: {lines:?}"
    );
    let final_digest = lines.last().expect("final digest");
    assert_eq!(final_digest["steps"].as_u64(), Some(1));
}
