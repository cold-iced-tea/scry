//! Safe, descriptor-confined regular-file opening without check-then-open races.
//!
//! Security properties:
//! - On Unix, opens files directly with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (never
//!   following leaf symlinks and never blocking on unattached FIFOs or special devices),
//!   then validates `fstat` (`file.metadata().file_type().is_file()`) and reads from that
//!   exact same descriptor with a hard `max_bytes` cap.
//! - For repository-confined reads, opens a directory descriptor for `canon_root` and
//!   walks every path component via `openat` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
//!   for intermediate directories and `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` for the leaf,
//!   eliminating pathname-to-open TOCTOU escapes and intermediate-symlink traversal.

use crate::cloister::read_bounded_reader;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Outcome of a confined regular-file read distinguishing benign absence (`NotFound`)
/// from a security/type/size refusal (`Refused`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfinedReadError {
    /// Target path does not exist on disk (e.g., deleted in working tree).
    NotFound(String),
    /// Target path was refused (symlink, non-regular file, oversized, escaping path, or I/O error).
    Refused(String),
}

impl ConfinedReadError {
    pub fn message(&self) -> &str {
        match self {
            Self::NotFound(m) | Self::Refused(m) => m,
        }
    }

    pub fn into_message(self) -> String {
        match self {
            Self::NotFound(m) | Self::Refused(m) => m,
        }
    }
}

impl fmt::Display for ConfinedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[cfg(unix)]
mod unix_open {
    use super::ConfinedReadError;
    use std::ffi::{c_char, c_int, CString};
    use std::fs::{File, OpenOptions};
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::{Component, Path};

    const O_RDONLY: c_int = 0;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    const O_NONBLOCK: c_int = 0o4000;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    const O_DIRECTORY: c_int = 0o200000;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    const O_NOFOLLOW: c_int = 0o400000;
    #[cfg(target_os = "linux")]
    const O_CLOEXEC: c_int = 0o2000000;

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const O_NONBLOCK: c_int = 0o4000;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const O_DIRECTORY: c_int = 0o40000;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const O_NOFOLLOW: c_int = 0o100000;

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "aarch64",
            target_arch = "arm"
        ))
    ))]
    const O_NONBLOCK: c_int = 0o4000;
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "aarch64",
            target_arch = "arm"
        ))
    ))]
    const O_DIRECTORY: c_int = 0o200000;
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "aarch64",
            target_arch = "arm"
        ))
    ))]
    const O_NOFOLLOW: c_int = 0o400000;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_NONBLOCK: c_int = 0x0004;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_DIRECTORY: c_int = 0x100000;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_CLOEXEC: c_int = 0x1000000;

    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    const O_NONBLOCK: c_int = 0x0004;
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    const O_DIRECTORY: c_int = 0x20000;
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    const O_CLOEXEC: c_int = 0x100000;

    #[cfg(target_os = "openbsd")]
    const O_NONBLOCK: c_int = 0x0004;
    #[cfg(target_os = "openbsd")]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_os = "openbsd")]
    const O_DIRECTORY: c_int = 0x20000;
    #[cfg(target_os = "openbsd")]
    const O_CLOEXEC: c_int = 0x10000;

    #[cfg(target_os = "netbsd")]
    const O_NONBLOCK: c_int = 0x0004;
    #[cfg(target_os = "netbsd")]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_os = "netbsd")]
    const O_DIRECTORY: c_int = 0x200000;
    #[cfg(target_os = "netbsd")]
    const O_CLOEXEC: c_int = 0x400000;

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const O_NONBLOCK: c_int = 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const O_NOFOLLOW: c_int = 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const O_DIRECTORY: c_int = 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const O_CLOEXEC: c_int = 0;

    extern "C" {
        fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    }

    fn verify_regular_fd(file: File, label: &str) -> Result<File, ConfinedReadError> {
        let meta = file
            .metadata()
            .map_err(|e| ConfinedReadError::Refused(format!("failed to stat `{label}`: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(ConfinedReadError::Refused(format!(
                "`{label}` is not a regular file (refusing special file or directory)"
            )));
        }
        Ok(file)
    }

    /// Open `path` directly with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and verify via `fstat`
    /// that the opened descriptor refers to a regular file.
    pub fn open_regular_nofollow_nonblock(path: &Path) -> Result<File, String> {
        let label = path.display().to_string();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("failed to open `{label}`: {e}"))?;
        verify_regular_fd(file, &label).map_err(ConfinedReadError::into_message)
    }

    /// Open `rel_path` strictly beneath `root_dir` by opening a directory descriptor for
    /// `root_dir` and walking each component via `openat` with `O_NOFOLLOW`.
    pub fn open_confined_regular(
        root_dir: &Path,
        rel_path: &Path,
    ) -> Result<File, ConfinedReadError> {
        let mut segments: Vec<CString> = Vec::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => {
                    let c = CString::new(seg.as_bytes()).map_err(|_| {
                        ConfinedReadError::Refused(format!(
                            "invalid NUL byte in relative path `{}`",
                            rel_path.display()
                        ))
                    })?;
                    segments.push(c);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(ConfinedReadError::Refused(format!(
                        "relative path `{}` escapes repository root",
                        rel_path.display()
                    )));
                }
            }
        }
        if segments.is_empty() {
            return Err(ConfinedReadError::Refused(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                rel_path.display()
            )));
        }

        let mut cur_dir = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_CLOEXEC)
            .open(root_dir)
            .map_err(|e| {
                ConfinedReadError::Refused(format!(
                    "failed to open root directory `{}`: {e}",
                    root_dir.display()
                ))
            })?;

        let label = rel_path.display().to_string();
        let last_idx = segments.len() - 1;
        for seg in &segments[..last_idx] {
            // SAFETY: `cur_dir.as_raw_fd()` is a live open directory fd and `seg.as_ptr()` is a
            // valid NUL-terminated C string.
            let fd = unsafe {
                openat(
                    cur_dir.as_raw_fd(),
                    seg.as_ptr(),
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::NotFound {
                    return Err(ConfinedReadError::NotFound(format!(
                        "`{label}` not found: {err}"
                    )));
                }
                return Err(ConfinedReadError::Refused(format!(
                    "failed to traverse `{label}` without symlinks: {err}"
                )));
            }
            // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
            cur_dir = unsafe { File::from_raw_fd(fd) };
        }

        let leaf = &segments[last_idx];
        // SAFETY: `cur_dir.as_raw_fd()` is a live open directory fd and `leaf.as_ptr()` is a
        // valid NUL-terminated C string.
        let leaf_fd = unsafe {
            openat(
                cur_dir.as_raw_fd(),
                leaf.as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            )
        };
        if leaf_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::NotFound {
                return Err(ConfinedReadError::NotFound(format!(
                    "`{label}` not found: {err}"
                )));
            }
            return Err(ConfinedReadError::Refused(format!(
                "failed to open `{label}` without symlinks: {err}"
            )));
        }
        // SAFETY: `leaf_fd` was just returned by `openat` and is uniquely owned here.
        let file = unsafe { File::from_raw_fd(leaf_fd) };
        verify_regular_fd(file, &label)
    }
}

#[cfg(not(unix))]
mod unix_open {
    use super::ConfinedReadError;
    use std::fs::File;
    use std::io::ErrorKind;
    use std::path::{Component, Path};

    pub fn open_regular_nofollow_nonblock(path: &Path) -> Result<File, String> {
        let sym = std::fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if sym.file_type().is_symlink() || !sym.file_type().is_file() {
            return Err(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                path.display()
            ));
        }
        let file = File::open(path)
            .map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                path.display()
            ));
        }
        Ok(file)
    }

    pub fn open_confined_regular(
        root_dir: &Path,
        rel_path: &Path,
    ) -> Result<File, ConfinedReadError> {
        let mut cur = root_dir.to_path_buf();
        let mut count = 0usize;
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => {
                    cur.push(seg);
                    count += 1;
                    let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                        if e.kind() == ErrorKind::NotFound {
                            ConfinedReadError::NotFound(format!(
                                "`{}` not found: {e}",
                                rel_path.display()
                            ))
                        } else {
                            ConfinedReadError::Refused(format!(
                                "failed to stat `{}`: {e}",
                                rel_path.display()
                            ))
                        }
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(ConfinedReadError::Refused(format!(
                            "refusing symlink component in `{}`",
                            rel_path.display()
                        )));
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(ConfinedReadError::Refused(format!(
                        "relative path `{}` escapes repository root",
                        rel_path.display()
                    )));
                }
            }
        }
        if count == 0 {
            return Err(ConfinedReadError::Refused(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                rel_path.display()
            )));
        }
        open_regular_nofollow_nonblock(&cur).map_err(ConfinedReadError::Refused)
    }
}

fn read_regular_fd_bytes(
    file: File,
    label: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, ConfinedReadError> {
    let meta = file
        .metadata()
        .map_err(|e| ConfinedReadError::Refused(format!("failed to stat `{label}`: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(ConfinedReadError::Refused(format!(
            "`{label}` is not a regular file (refusing special file or directory)"
        )));
    }
    if meta.len() > max_bytes {
        return Err(ConfinedReadError::Refused(format!(
            "`{label}` exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    let cap = meta.len().min(max_bytes) as usize;
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ConfinedReadError::Refused(format!("failed to read `{label}`: {e}")))?;
    if (buf.len() as u64) > max_bytes {
        return Err(ConfinedReadError::Refused(format!(
            "`{label}` exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

/// Open `path` without following a leaf symlink or blocking on FIFOs/devices, verify that the
/// opened descriptor is a regular file, and read up to `max_bytes` UTF-8 bytes from that same fd.
pub fn read_regular_file_nofollow_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file = unix_open::open_regular_nofollow_nonblock(path)?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "`{}` exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        ));
    }
    read_bounded_reader(file, &path.display().to_string(), max_bytes)
}

/// Open `rel_path` strictly inside `root_dir` via component-wise `openat` (`O_NOFOLLOW`),
/// verify regular-file type on the opened fd, and read up to `max_bytes` bytes from that same fd,
/// distinguishing missing files (`NotFound`) from refused files (`Refused`).
pub fn read_confined_regular_bytes_checked(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, ConfinedReadError> {
    let file = unix_open::open_confined_regular(root_dir, rel_path)?;
    read_regular_fd_bytes(file, &rel_path.display().to_string(), max_bytes)
}

/// UTF-8 wrapper around [`read_confined_regular_bytes_checked`].
pub fn read_confined_regular_string_checked(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<String, ConfinedReadError> {
    let bytes = read_confined_regular_bytes_checked(root_dir, rel_path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| {
        ConfinedReadError::Refused(format!("`{}` is not valid UTF-8: {e}", rel_path.display()))
    })
}

/// String-error wrapper around [`read_confined_regular_bytes_checked`].
pub fn read_confined_regular_string(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<String, String> {
    read_confined_regular_string_checked(root_dir, rel_path, max_bytes)
        .map_err(ConfinedReadError::into_message)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "scry-safe-fs-unit-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn confined_open_rejects_intermediate_and_leaf_symlinks_fifo_and_oversized() {
        let dir = TempDir::new("confined");
        let repo = dir.0.join("repo");
        let real_sub = repo.join("real_sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        let real_file = real_sub.join("ok.rs");
        std::fs::write(&real_file, "fn ok() {}\n").unwrap();
        let canon_root = std::fs::canonicalize(&repo).unwrap();

        // 1. Valid regular file succeeds.
        assert_eq!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("real_sub/ok.rs"), 1024),
            Ok(b"fn ok() {}\n".to_vec())
        );

        // 2. Missing file returns NotFound (distinct from Refused).
        assert!(matches!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("real_sub/missing.rs"), 1024),
            Err(ConfinedReadError::NotFound(_))
        ));

        // 3. Intermediate directory symlink inside repo is Refused without following.
        let sym_sub = repo.join("sym_sub");
        symlink(&real_sub, &sym_sub).unwrap();
        assert!(matches!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("sym_sub/ok.rs"), 1024),
            Err(ConfinedReadError::Refused(_))
        ));

        // 4. Leaf symlink inside repo is Refused without following.
        let sym_leaf = real_sub.join("link.rs");
        symlink(&real_file, &sym_leaf).unwrap();
        assert!(matches!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("real_sub/link.rs"), 1024),
            Err(ConfinedReadError::Refused(_))
        ));

        // 5. Oversized file is Refused.
        assert!(matches!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("real_sub/ok.rs"), 4),
            Err(ConfinedReadError::Refused(_))
        ));

        // 6. Parent traversal is Refused.
        assert!(matches!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("../repo/real_sub/ok.rs"), 1024),
            Err(ConfinedReadError::Refused(_))
        ));

        // 7. Unattached FIFO is Refused immediately without blocking.
        let fifo = real_sub.join("pipe.rs");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        let cr = canon_root.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_confined_regular_bytes_checked(
                &cr,
                Path::new("real_sub/pipe.rs"),
                1024,
            ));
        });
        let got = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("confined open blocked on FIFO");
        assert!(matches!(got, Err(ConfinedReadError::Refused(_))));
    }
}
