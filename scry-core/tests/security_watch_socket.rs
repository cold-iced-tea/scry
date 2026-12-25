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

#[test]
fn watch_sock_handles_relative_trailing_slash_and_symlinked_parent_paths() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("path-forms");

    let real_parent = dir.0.join("real");
    let sub = real_parent.join("sub");
    let sibling = real_parent.join("sibling");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o700)).unwrap();

    let sym_parent = dir.0.join("sym");
    std::os::unix::fs::symlink(&sub, &sym_parent).unwrap();

    // 1. Trailing slash, `.`, and `..` must be rejected cleanly with exit 2 without leaving staging dirs.
    for bad in [
        format!("{}/", sub.display()),
        format!("{}/watch.sock/", sub.display()),
        "./sub/".to_string(),
        ".".to_string(),
        "..".to_string(),
        "./sub/.".to_string(),
    ] {
        let out = Command::new(bin)
            .args(["watch", "--sock", &bad])
            .current_dir(&real_parent)
            .output()
            .expect("run scry-cli watch with invalid dir socket path");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for invalid socket path `{bad}`; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Helper that verifies binding, serving a client, 0600 mode, and SIGTERM cleanup for a path form
    //    (both fresh bind and replacing our own stale 0600 socket).
    let check_sock_form = |label: &str, cwd: &std::path::Path, sock_arg: &str, real_sock: &std::path::Path| {
        for pass in ["fresh", "replace_own_stale"] {
            if pass == "replace_own_stale" {
                let _stale = UnixListener::bind(real_sock).expect("create stale socket");
                std::fs::set_permissions(real_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
            }

            let child = Command::new(bin)
                .args(["watch", "--sock", sock_arg])
                .current_dir(cwd)
                .env("SCRY_WATCH_CLIENT_TIMEOUT_MS", "200")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| panic!("spawn watch ({label}/{pass}): {e}"));

            let deadline = Instant::now() + Duration::from_secs(3);
            let mut client = loop {
                match UnixStream::connect(real_sock) {
                    Ok(s) => break s,
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => panic!("watch ({label}/{pass}) did not listen at {}: {e}", real_sock.display()),
                }
            };

            let mode = std::fs::symlink_metadata(real_sock)
                .expect("stat sock")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "socket mode must be 0600 for {label}/{pass}");

            client
                .write_all(b"{\"event\":\"node\",\"id\":\"n0\",\"kind\":\"Root\",\"title\":\"ok\"}\n")
                .unwrap();
            client.flush().unwrap();
            drop(client);
            std::thread::sleep(Duration::from_millis(80));

            let pid = child.id().to_string();
            assert!(Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .unwrap()
                .success());
            let out = child.wait_with_output().expect("wait child");
            assert_eq!(
                out.status.code(),
                Some(0),
                "watch ({label}/{pass}) failed on SIGTERM; stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !real_sock.exists(),
                "socket must be unlinked on SIGTERM for {label}/{pass}"
            );
            let stdout = String::from_utf8(out.stdout).unwrap();
            let final_digest: Value =
                serde_json::from_str(stdout.lines().last().expect("digest line"))
                    .expect("valid digest json");
            assert_eq!(
                final_digest["steps"].as_u64(),
                Some(1),
                "watch ({label}/{pass}) must ingest event: {final_digest}"
            );
        }
    };

    let real_sock = sub.join("w.sock");
    let abs_sock = real_sock.to_string_lossy().into_owned();
    let sym_sock = sym_parent.join("w.sock").to_string_lossy().into_owned();

    check_sock_form("abs", &real_parent, &abs_sock, &real_sock);
    check_sock_form("bare_rel", &sub, "w.sock", &real_sock);
    check_sock_form("dot_slash", &sub, "./w.sock", &real_sock);
    check_sock_form("rel_subdir", &real_parent, "./sub/w.sock", &real_sock);
    check_sock_form("rel_parent", &sibling, "../sub/w.sock", &real_sock);
    check_sock_form("symlinked_parent", &dir.0, &sym_sock, &real_sock);
}

#[test]
fn watch_sock_steady_client_completing_lines_is_not_cut_off() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("steady-client");
    let sock_path = dir.0.join("watch.sock");

    // Idle timeout is 150ms. Under the previous 4x total-connection-lifetime cap (600ms),
    // a steady client sending 1 valid line every 80ms for 10 lines (~800ms) was cut off.
    let child = Command::new(bin)
        .args(["watch", "--sock", sock_path.to_str().unwrap()])
        .env("SCRY_WATCH_CLIENT_TIMEOUT_MS", "150")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli watch --sock");

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut client = loop {
        match UnixStream::connect(&sock_path) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("watch did not listen: {e}"),
        }
    };

    for i in 0..10 {
        let msg = format!(
            "{{\"event\":\"node\",\"id\":\"n{i}\",\"kind\":\"Subgoal\",\"title\":\"step {i}\"}}\n"
        );
        client
            .write_all(msg.as_bytes())
            .unwrap_or_else(|e| panic!("steady client cut off on event {i}: {e}"));
        client.flush().unwrap();
        std::thread::sleep(Duration::from_millis(80));
    }
    drop(client);
    std::thread::sleep(Duration::from_millis(100));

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

    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect();
    assert!(
        !lines
            .iter()
            .any(|v| v["action"] == "warn_ingest_error" && v["reason"] == "client_timeout"),
        "steady client must not trigger client_timeout, got: {lines:?}"
    );
    let final_digest = lines.last().expect("final digest");
    assert_eq!(
        final_digest["steps"].as_u64(),
        Some(10),
        "all 10 steady events must be ingested: {final_digest}"
    );
}

#[test]
fn watch_sock_replaces_own_stale_socket_in_sticky_tmp_dir_but_refuses_active() {
    struct FileGuard(PathBuf);
    impl Drop for FileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let sock_path = PathBuf::from(format!("/tmp/scry-sticky-test-{}.sock", std::process::id()));
    let _guard = FileGuard(sock_path.clone());
    let _ = std::fs::remove_file(&sock_path);

    // 1. Active socket in /tmp must still be refused.
    let active_listener = UnixListener::bind(&sock_path).expect("bind active listener in /tmp");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let active_out = Command::new(bin)
        .args(["watch", "--sock", sock_path.to_str().unwrap()])
        .output()
        .expect("run watch on active /tmp socket");
    assert_eq!(
        active_out.status.code(),
        Some(2),
        "active socket in /tmp must be refused; stderr={}",
        String::from_utf8_lossy(&active_out.stderr)
    );
    assert!(UnixStream::connect(&sock_path).is_ok());

    // 2. Drop the listener to simulate a crashed watcher leaving our own 0600 stale socket in /tmp.
    drop(active_listener);

    let child = Command::new(bin)
        .args(["watch", "--sock", sock_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn watch over own stale /tmp socket");

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut client = loop {
        match UnixStream::connect(&sock_path) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = Command::new("kill")
                    .args(["-TERM", &child.id().to_string()])
                    .status();
                let out = child.wait_with_output().unwrap();
                panic!(
                    "watch did not replace own stale socket in /tmp: {e}; stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    };
    client
        .write_all(b"{\"event\":\"node\",\"id\":\"n0\",\"kind\":\"Root\",\"title\":\"ok\"}\n")
        .unwrap();
    client.flush().unwrap();
    drop(client);
    std::thread::sleep(Duration::from_millis(100));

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
    assert!(!sock_path.exists(), "socket must be unlinked on SIGTERM");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let final_digest: Value =
        serde_json::from_str(stdout.lines().last().expect("digest")).expect("valid json");
    assert_eq!(final_digest["steps"].as_u64(), Some(1));
}

#[test]
fn watch_sock_stops_promptly_on_sigterm_and_sigint_while_client_is_sending() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("sig-while-sending");

    for sig in ["-TERM", "-INT"] {
        let sock_path = dir.0.join(format!("watch{sig}.sock"));
        let mut child = Command::new(bin)
            .args(["watch", "--sock", sock_path.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn scry-cli watch --sock");

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut client = loop {
            match UnixStream::connect(&sock_path) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("watch did not listen for {sig}: {e}"),
            }
        };

        let stop_client = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_client);
        let sender = std::thread::spawn(move || {
            let mut i = 0u64;
            while !stop_clone.load(Ordering::Relaxed) {
                let msg = format!(
                    "{{\"event\":\"node\",\"id\":\"n{i}\",\"kind\":\"Subgoal\",\"title\":\"s{i}\"}}\n"
                );
                if client.write_all(msg.as_bytes()).is_err() {
                    break;
                }
                let _ = client.flush();
                i += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
        });

        // Let a couple of valid events flow, then signal the watcher while the client keeps sending.
        std::thread::sleep(Duration::from_millis(160));
        let pid = child.id().to_string();
        assert!(Command::new("kill")
            .args([sig, &pid])
            .status()
            .unwrap()
            .success());

        // Watcher must exit cleanly within 2 seconds even while the client keeps sending.
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        let exited = loop {
            match child.try_wait().expect("try_wait") {
                Some(status) => break Some(status),
                None if Instant::now() < wait_deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                None => break None,
            }
        };

        stop_client.store(true, Ordering::Relaxed);
        let _ = sender.join();

        if exited.is_none() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("scry-cli watch ignored {sig} while a client was actively sending");
        }
        let status = exited.unwrap();
        assert_eq!(status.code(), Some(0), "watch must exit 0 on {sig}");
        assert!(
            !sock_path.exists(),
            "socket must be unlinked on {sig} shutdown"
        );
    }
}
