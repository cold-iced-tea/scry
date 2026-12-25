//! Hardened NDJSON watch runner shared by `scry-cli watch` and `scry watch`.
//!
//! Security properties:
//! - Unix domain sockets are staged inside a freshly created `0700` staging directory,
//!   restricted to `0600` before publication, and published atomically via `hard_link`
//!   (never `rename`, so an existing path cannot be silently overwritten).
//! - Pre-existing paths are refused unless verified to be our own stale private (`0600`,
//!   same-UID, `ConnectionRefused`) socket inside a user-owned, non-world-writable parent.
//! - Each line is strictly capped at [`MAX_WATCH_LINE_BYTES`] with O(1)-memory draining of
//!   oversized lines.
//! - Each socket peer is bounded by an idle read timeout and a per-unfinished-line
//!   deadline (reset whenever a valid NDJSON event completes), so a steady client can
//!   stay connected indefinitely while neither a silent peer nor a slow-drip peer can
//!   block the watcher.

use crate::watch::{LiveWatcher, WatchConfig, MAX_WATCH_LINE_BYTES};
use std::io::{BufRead, Read, Write};
use std::time::{Duration, Instant};

const DEFAULT_WATCH_CLIENT_TIMEOUT_MS: u64 = 5_000;
const MIN_WATCH_CLIENT_TIMEOUT_MS: u64 = 50;
const MAX_WATCH_CLIENT_TIMEOUT_MS: u64 = 300_000;

const MIN_WATCH_LINE_TIMEOUT_MS: u64 = 50;
const MAX_WATCH_LINE_TIMEOUT_MS: u64 = 600_000;

fn watch_client_read_timeout() -> Duration {
    let ms = std::env::var("SCRY_WATCH_CLIENT_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(MIN_WATCH_CLIENT_TIMEOUT_MS, MAX_WATCH_CLIENT_TIMEOUT_MS))
        .unwrap_or(DEFAULT_WATCH_CLIENT_TIMEOUT_MS);
    Duration::from_millis(ms)
}

fn watch_client_line_timeout(idle_timeout: Duration) -> Duration {
    if let Some(ms) = std::env::var("SCRY_WATCH_LINE_TIMEOUT_MS")
        .ok()
        .or_else(|| std::env::var("SCRY_WATCH_CLIENT_MAX_LIFETIME_MS").ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        return Duration::from_millis(
            ms.clamp(MIN_WATCH_LINE_TIMEOUT_MS, MAX_WATCH_LINE_TIMEOUT_MS),
        );
    }
    idle_timeout
        .saturating_mul(2)
        .clamp(Duration::from_millis(200), Duration::from_secs(30))
}

fn watch_ingest_error_payload(reason: &str, detail: &str) -> serde_json::Value {
    serde_json::json!({
        "format": "scry-interrupt/1",
        "action": "warn_ingest_error",
        "reason": reason,
        "detail": crate::sanitize_display_text(detail),
    })
}

fn emit_watch_json_line(stdout: &mut std::io::StdoutLock<'_>, line: &str) -> Result<bool, String> {
    if let Err(e) = writeln!(stdout, "{line}").and_then(|_| stdout.flush()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            return Ok(true);
        }
        return Err(format!("stdout write error: {e}"));
    }
    Ok(false)
}

#[cfg(unix)]
mod unix_watch {
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    pub static WATCH_SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
    static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        fn geteuid() -> u32;
    }

    fn current_euid() -> u32 {
        // SAFETY: POSIX `geteuid()` is thread-safe, takes no arguments, and has no UB.
        unsafe { geteuid() }
    }

    extern "C" fn handle_watch_shutdown_signal(_sig: i32) {
        WATCH_SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    pub fn install_shutdown_handlers() {
        WATCH_SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
        // SAFETY: `handle_watch_shutdown_signal` only performs an async-signal-safe atomic store.
        unsafe {
            signal(SIGINT, handle_watch_shutdown_signal);
            signal(SIGTERM, handle_watch_shutdown_signal);
        }
    }

    pub struct SocketCleanupGuard {
        path: PathBuf,
        dev: u64,
        ino: u64,
    }

    impl Drop for SocketCleanupGuard {
        fn drop(&mut self) {
            if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
                if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino
                {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
    }

    struct StageDirGuard {
        dir: PathBuf,
        sock: PathBuf,
    }

    impl Drop for StageDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.sock);
            let _ = std::fs::remove_dir(&self.dir);
        }
    }

    /// Wrapper around `UnixStream` enforcing both an idle per-read timeout and a
    /// per-unfinished-line deadline (reset after each completed valid NDJSON event).
    pub struct DeadlineStream {
        inner: UnixStream,
        idle_timeout: Duration,
        line_timeout: Duration,
        line_deadline: Instant,
    }

    impl DeadlineStream {
        pub fn new(inner: UnixStream, idle_timeout: Duration, line_timeout: Duration) -> Self {
            Self {
                inner,
                idle_timeout,
                line_timeout,
                line_deadline: Instant::now() + line_timeout,
            }
        }

        pub fn line_deadline(&self) -> Instant {
            self.line_deadline
        }

        pub fn reset_line_deadline(&mut self) {
            self.line_deadline = Instant::now() + self.line_timeout;
        }
    }

    impl Read for DeadlineStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let now = Instant::now();
            if now >= self.line_deadline {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "watch client line completion deadline exceeded",
                ));
            }
            let remaining = self.line_deadline.saturating_duration_since(now);
            let next_timeout = self
                .idle_timeout
                .min(remaining)
                .max(Duration::from_millis(1));
            self.inner.set_read_timeout(Some(next_timeout))?;
            self.inner.read(buf)
        }
    }

    fn verify_and_remove_own_stale_socket(
        sock_pb: &Path,
        parent_dir: &Path,
        sock_path: &str,
    ) -> Result<(), String> {
        let meta = std::fs::symlink_metadata(sock_pb)
            .map_err(|e| format!("cannot inspect unix socket path `{sock_path}`: {e}"))?;
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to unlink non-socket path `{sock_path}` (existing path is not a unix socket)"
            ));
        }

        let euid = current_euid();
        if meta.uid() != euid {
            return Err(format!(
                "refusing to replace unix socket `{sock_path}` (owned by another user)"
            ));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(format!(
                "refusing to replace unix socket `{sock_path}` (permissions wider than 0600; not our own private socket)"
            ));
        }

        let parent_meta = std::fs::metadata(parent_dir)
            .map_err(|e| format!("cannot inspect parent directory for `{sock_path}`: {e}"))?;
        let parent_mode = parent_meta.permissions().mode();
        let safe_parent = (parent_meta.uid() == euid && (parent_mode & 0o002) == 0)
            || (parent_mode & 0o1000) != 0;
        if !safe_parent {
            return Err(format!(
                "refusing to replace existing unix socket `{sock_path}` in non-private world-writable directory; remove it manually with `rm` if stale"
            ));
        }

        match UnixStream::connect(sock_pb) {
            Ok(_) => {
                return Err(format!(
                    "refusing to replace active unix socket `{sock_path}` (listener is running)"
                ));
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {}
            Err(e) => {
                return Err(format!(
                    "refusing to replace unix socket `{sock_path}` (could not verify stale state: {e})"
                ));
            }
        }

        // Re-verify inode identity immediately before unlinking.
        let recheck = std::fs::symlink_metadata(sock_pb)
            .map_err(|e| format!("cannot re-inspect unix socket path `{sock_path}`: {e}"))?;
        if !recheck.file_type().is_socket()
            || recheck.dev() != meta.dev()
            || recheck.ino() != meta.ino()
        {
            return Err(format!(
                "refusing to unlink `{sock_path}` (path changed during inspection)"
            ));
        }
        std::fs::remove_file(sock_pb)
            .map_err(|e| format!("cannot remove stale unix socket {sock_path}: {e}"))
    }

    /// Bind a Unix domain socket inside a freshly created `0700` staging directory,
    /// restrict the socket to `0600` before it is visible, and publish it atomically via
    /// `hard_link` so an existing path can never be overwritten. Only our own verified
    /// stale `0600` socket inside a private/user-owned parent directory may be replaced.
    pub fn bind_private_unix_socket(
        sock_path: &str,
    ) -> Result<(UnixListener, SocketCleanupGuard), String> {
        if sock_path.ends_with('/') || sock_path.ends_with(std::path::MAIN_SEPARATOR) {
            return Err(format!(
                "invalid unix socket path `{sock_path}` (path ends with a directory separator)"
            ));
        }
        let sock_pb = Path::new(sock_path);
        let Some(file_name) = sock_pb.file_name() else {
            return Err(format!(
                "invalid unix socket path `{sock_path}` (must name a socket file, not a directory)"
            ));
        };
        if matches!(
            sock_pb.components().next_back(),
            Some(std::path::Component::CurDir | std::path::Component::ParentDir)
        ) {
            return Err(format!(
                "invalid unix socket path `{sock_path}` (must name a socket file, not a directory)"
            ));
        }
        let parent_dir = sock_pb
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        // Quick fail-fast check if path already exists and is obviously non-socket before staging.
        if let Ok(meta) = std::fs::symlink_metadata(sock_pb) {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to unlink non-socket path `{sock_path}` (existing path is not a unix socket)"
                ));
            }
        }

        let cleanup_path = std::fs::canonicalize(parent_dir)
            .map(|p| p.join(file_name))
            .unwrap_or_else(|_| sock_pb.to_path_buf());

        let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stage_name = format!(".s{:x}-{:x}", std::process::id(), seq);
        let stage_dir = parent_dir.join(stage_name);

        let mut dir_builder = std::fs::DirBuilder::new();
        dir_builder.mode(0o700);
        dir_builder.create(&stage_dir).map_err(|e| {
            format!("cannot bind unix socket {sock_path}: failed to create 0700 staging dir: {e}")
        })?;
        let staged_sock = stage_dir.join("s");
        let _stage_guard = StageDirGuard {
            dir: stage_dir.clone(),
            sock: staged_sock.clone(),
        };

        std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |e| format!("cannot set 0700 permissions on staging dir for {sock_path}: {e}"),
        )?;

        #[cfg(target_os = "linux")]
        let listener = {
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::AsRawFd;
            if staged_sock.as_os_str().as_bytes().len() >= 100 {
                let stage_fd = std::fs::File::open(&stage_dir).map_err(|e| {
                    format!("cannot open staging dir for unix socket {sock_path}: {e}")
                })?;
                let fd_sock = format!("/proc/self/fd/{}/s", stage_fd.as_raw_fd());
                UnixListener::bind(&fd_sock)
                    .map_err(|e| format!("cannot bind unix socket {sock_path}: {e}"))?
            } else {
                UnixListener::bind(&staged_sock)
                    .map_err(|e| format!("cannot bind unix socket {sock_path}: {e}"))?
            }
        };
        #[cfg(not(target_os = "linux"))]
        let listener = UnixListener::bind(&staged_sock)
            .map_err(|e| format!("cannot bind unix socket {sock_path}: {e}"))?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot set 0600 permissions on unix socket {sock_path}: {e}"))?;
        let staged_meta = std::fs::symlink_metadata(&staged_sock)
            .map_err(|e| format!("cannot inspect staged unix socket {sock_path}: {e}"))?;

        match std::fs::hard_link(&staged_sock, sock_pb) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                verify_and_remove_own_stale_socket(sock_pb, parent_dir, sock_path)?;
                std::fs::hard_link(&staged_sock, sock_pb)
                    .map_err(|e| format!("cannot publish unix socket {sock_path}: {e}"))?;
            }
            Err(e) => {
                return Err(format!("cannot publish unix socket {sock_path}: {e}"));
            }
        }

        Ok((
            listener,
            SocketCleanupGuard {
                path: cleanup_path,
                dev: staged_meta.dev(),
                ino: staged_meta.ino(),
            },
        ))
    }
}

trait WatchBufRead: BufRead {
    fn line_deadline(&self) -> Option<Instant> {
        None
    }

    fn reset_line_deadline(&mut self) {}
}

impl WatchBufRead for std::io::StdinLock<'_> {}

#[cfg(unix)]
impl WatchBufRead for std::io::BufReader<unix_watch::DeadlineStream> {
    fn line_deadline(&self) -> Option<Instant> {
        Some(self.get_ref().line_deadline())
    }

    fn reset_line_deadline(&mut self) {
        self.get_mut().reset_line_deadline();
    }
}

fn process_watch_reader<R: WatchBufRead>(
    reader: &mut R,
    is_socket: bool,
    watcher: &mut LiveWatcher,
    stdout: &mut std::io::StdoutLock<'_>,
) -> Result<bool, String> {
    let mut buf: Vec<u8> = Vec::new();
    let cap = (MAX_WATCH_LINE_BYTES + 1) as u64;
    loop {
        if let Some(dl) = reader.line_deadline() {
            if Instant::now() >= dl {
                let alert = watch_ingest_error_payload(
                    "client_timeout",
                    "watch client line completion deadline exceeded",
                );
                return emit_watch_json_line(stdout, &alert.to_string());
            }
        }
        buf.clear();
        let n = match (&mut *reader).take(cap).read_until(b'\n', &mut buf) {
            Ok(n) => n,
            Err(e)
                if is_socket
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
            {
                let alert =
                    watch_ingest_error_payload("client_timeout", "watch client read timed out");
                return emit_watch_json_line(stdout, &alert.to_string());
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                #[cfg(unix)]
                if unix_watch::WATCH_SHUTDOWN_REQUESTED
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Ok(false);
                }
                continue;
            }
            Err(e) => return Err(format!("read error: {e}")),
        };
        if n == 0 {
            break;
        }
        if buf.len() > MAX_WATCH_LINE_BYTES {
            // Drain the remainder of this oversized line up to '\n' or EOF with O(1) memory.
            if !buf.ends_with(b"\n") {
                loop {
                    let avail = match reader.fill_buf() {
                        Ok(avail) => avail,
                        Err(e)
                            if is_socket
                                && matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::TimedOut
                                ) =>
                        {
                            let alert = watch_ingest_error_payload(
                                "client_timeout",
                                "watch client timed out while draining oversized line",
                            );
                            return emit_watch_json_line(stdout, &alert.to_string());
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(format!("read error: {e}")),
                    };
                    if avail.is_empty() {
                        break;
                    }
                    if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                        reader.consume(pos + 1);
                        break;
                    }
                    let len = avail.len();
                    reader.consume(len);
                }
            }
            let alert = watch_ingest_error_payload(
                "line_too_large",
                &format!("NDJSON line exceeds {MAX_WATCH_LINE_BYTES} byte cap"),
            );
            if emit_watch_json_line(stdout, &alert.to_string())? {
                return Ok(true);
            }
            continue;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            let alert =
                watch_ingest_error_payload("invalid_utf8", "NDJSON line is not valid UTF-8");
            if emit_watch_json_line(stdout, &alert.to_string())? {
                return Ok(true);
            }
            continue;
        };
        match watcher.ingest_line(line) {
            Ok(alerts) => {
                if !line.trim().is_empty() {
                    reader.reset_line_deadline();
                }
                for alert in alerts {
                    if emit_watch_json_line(stdout, &alert.payload.to_string())? {
                        return Ok(true);
                    }
                }
            }
            Err(err) => {
                let alert = watch_ingest_error_payload("malformed_event", &err);
                if emit_watch_json_line(stdout, &alert.to_string())? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Run the headless NDJSON live watcher over stdin or a Unix domain socket (`--sock`).
pub fn run_watch_cli(threshold: f32, sock: Option<&str>) -> Result<(), String> {
    let cfg = WatchConfig {
        beta1_threshold: threshold,
        interrupt_on_hold: true,
    };
    let mut watcher = LiveWatcher::new("live-stream", cfg);
    let mut stdout = std::io::stdout().lock();

    if let Some(sock_path) = sock {
        #[cfg(unix)]
        {
            unix_watch::install_shutdown_handlers();
            let (listener, _sock_guard) = unix_watch::bind_private_unix_socket(sock_path)?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("cannot configure unix socket {sock_path}: {e}"))?;
            let client_timeout = watch_client_read_timeout();
            let line_timeout = watch_client_line_timeout(client_timeout);

            loop {
                if unix_watch::WATCH_SHUTDOWN_REQUESTED.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let _ = stream.set_nonblocking(false);
                        let bounded = unix_watch::DeadlineStream::new(
                            stream,
                            client_timeout,
                            line_timeout,
                        );
                        let mut reader = std::io::BufReader::new(bounded);
                        if process_watch_reader(&mut reader, true, &mut watcher, &mut stdout)? {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Err(e) => return Err(format!("socket accept error: {e}")),
                }
            }
            let _ = emit_watch_json_line(&mut stdout, &watcher.final_digest_json().to_string())?;
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err("unix domain sockets are only supported on unix targets".into());
        }
    } else {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let _ = process_watch_reader(&mut reader, false, &mut watcher, &mut stdout)?;
        let _ = emit_watch_json_line(&mut stdout, &watcher.final_digest_json().to_string())?;
    }
    Ok(())
}
