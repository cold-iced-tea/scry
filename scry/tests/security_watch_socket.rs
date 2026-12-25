#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "scry-gui-sec-watch-{prefix}-{}-{n}",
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
fn scry_watch_sock_refuses_active_socket_and_times_out_silent_peer() {
    let bin = env!("CARGO_BIN_EXE_scry");
    let dir = TempDirGuard::new("gui");

    // 1. Active listening socket must be refused and left intact.
    let active_sock = dir.0.join("active.sock");
    let listener = UnixListener::bind(&active_sock).expect("bind active socket");
    std::fs::set_permissions(&active_sock, std::fs::Permissions::from_mode(0o600)).unwrap();

    let out = Command::new(bin)
        .args(["watch", "--sock", active_sock.to_str().unwrap()])
        .output()
        .expect("run scry watch on active socket");
    assert!(
        !out.status.success(),
        "scry watch --sock must refuse active socket; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("refusing to replace active unix socket"),
        "expected active socket refusal message, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(UnixStream::connect(&active_sock).is_ok());
    drop(listener);

    // 2. Silent peer must time out instead of blocking subsequent healthy peer forever,
    //    and SIGTERM must cleanly emit final digest and unlink the socket.
    let sock_path = dir.0.join("watch.sock");
    let child = Command::new(bin)
        .args(["watch", "--sock", sock_path.to_str().unwrap()])
        .env("SCRY_WATCH_CLIENT_TIMEOUT_MS", "150")
        .env("SCRY_WATCH_CLIENT_MAX_LIFETIME_MS", "300")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry watch --sock");

    let deadline = Instant::now() + Duration::from_secs(3);
    while !sock_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock_path.exists(), "scry watch socket was not created");

    let mode = std::fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "scry watch socket must be mode 0600");

    // Connect a completely silent peer and hold it open.
    let _silent = UnixStream::connect(&sock_path).expect("connect silent peer");
    std::thread::sleep(Duration::from_millis(260));

    // Connect a healthy peer after silent peer should have timed out.
    {
        let mut healthy = UnixStream::connect(&sock_path).expect("connect healthy peer");
        healthy
            .write_all(b"{\"event\":\"node\",\"id\":\"n0\",\"kind\":\"Root\",\"title\":\"ok\"}\n")
            .unwrap();
        healthy.flush().unwrap();
    }
    std::thread::sleep(Duration::from_millis(120));

    let pid = child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap()
        .success());
    let out = child.wait_with_output().expect("wait scry watch");
    assert_eq!(
        out.status.code(),
        Some(0),
        "scry watch --sock must exit 0 on SIGTERM; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!sock_path.exists(), "scry watch socket must be unlinked on SIGTERM");

    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"warn_ingest_error\"") && l.contains("\"client_timeout\"")),
        "expected client_timeout alert, got: {lines:?}"
    );
    let final_digest = lines.last().expect("final digest");
    assert!(
        final_digest.contains("\"steps\":1") || final_digest.contains("\"steps\": 1"),
        "expected final digest with steps=1, got: {final_digest}"
    );
}

#[test]
fn scry_watch_sock_stops_promptly_on_sigterm_and_sigint_while_client_is_sending() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let bin = env!("CARGO_BIN_EXE_scry");
    let dir = TempDirGuard::new("gui-sig-while-sending");

    for sig in ["-TERM", "-INT"] {
        let sock_path = dir.0.join(format!("watch{sig}.sock"));
        let mut child = Command::new(bin)
            .args(["watch", "--sock", sock_path.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn scry watch --sock");

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut client = loop {
            match UnixStream::connect(&sock_path) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("scry watch did not listen for {sig}: {e}"),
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

        std::thread::sleep(Duration::from_millis(160));
        let pid = child.id().to_string();
        assert!(Command::new("kill")
            .args([sig, &pid])
            .status()
            .unwrap()
            .success());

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
            panic!("scry watch ignored {sig} while a client was actively sending");
        }
        let status = exited.unwrap();
        assert_eq!(status.code(), Some(0), "scry watch must exit 0 on {sig}");
        assert!(
            !sock_path.exists(),
            "socket must be unlinked on {sig} shutdown"
        );
    }
}
