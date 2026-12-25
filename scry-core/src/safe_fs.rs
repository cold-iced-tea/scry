//! Safe, descriptor-confined regular-file opening without check-then-open races.
//!
//! Security properties:
//! - For user-named CLI input files, opens directly with `O_NONBLOCK | O_CLOEXEC` (following
//!   user-specified symlinks such as `latest.json` or `/dev/stdin` without blocking on FIFOs
//!   or special devices), validates regular-file type via `fstat`, and reads from that same
//!   descriptor under a hard `max_bytes` cap.
//! - For repository-confined reads, opens a directory descriptor for `canon_root` and walks
//!   every path component via `openat` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` for
//!   intermediate directories and `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` for the leaf, then
//!   validates `fstat` regular-file type and reads from that same descriptor under `max_bytes`.
//! - When in-repository symlinks are permitted, resolves a symlink target once, verifies the
//!   canonical target stays strictly inside `canon_root` (refusing any escaping link), and
//!   then opens that canonical symlink-free relative path via the same `openat(O_NOFOLLOW)`
//!   directory-descriptor walk.

use crate::cloister::read_bounded_reader;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path};

/// Outcome of a confined regular-file read distinguishing benign absence (`NotFound`)
/// from a security/type/size refusal (`Refused`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfinedReadError {
    /// Target path does not exist on disk (e.g., deleted in working tree).
    NotFound(String),
    /// Target path was refused (escaping symlink, non-regular file, oversized, or I/O error).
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

enum OpenStepError {
    NotFound(String),
    Symlink(String),
    Refused(String),
}

impl OpenStepError {
    fn into_confined(self) -> ConfinedReadError {
        match self {
            Self::NotFound(m) => ConfinedReadError::NotFound(m),
            Self::Symlink(m) | Self::Refused(m) => ConfinedReadError::Refused(m),
        }
    }
}

fn validate_strict_relative(rel_path: &Path) -> Result<usize, ConfinedReadError> {
    let mut count = 0usize;
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => count += 1,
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
    Ok(count)
}

#[cfg(unix)]
mod unix_open {
    use super::OpenStepError;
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

    fn is_nofollow_symlink_errno(err: &std::io::Error) -> bool {
        #[cfg(target_os = "linux")]
        {
            // ELOOP = 40 (and ENOTDIR = 20 can occur on O_DIRECTORY | O_NOFOLLOW on some kernels).
            matches!(err.raw_os_error(), Some(40 | 20))
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "openbsd"))]
        {
            // ELOOP = 62, ENOTDIR = 20
            matches!(err.raw_os_error(), Some(62 | 20))
        }
        #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
        {
            // EMLINK = 31, ELOOP = 62, ENOTDIR = 20
            matches!(err.raw_os_error(), Some(31 | 62 | 20))
        }
        #[cfg(target_os = "netbsd")]
        {
            // EFTYPE = 79, ELOOP = 62, ENOTDIR = 20
            matches!(err.raw_os_error(), Some(79 | 62 | 20))
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd"
        )))]
        {
            let _ = err;
            false
        }
    }

    extern "C" {
        fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    }

    fn verify_regular_fd(file: File, label: &str) -> Result<File, OpenStepError> {
        let meta = file
            .metadata()
            .map_err(|e| OpenStepError::Refused(format!("failed to stat `{label}`: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(OpenStepError::Refused(format!(
                "`{label}` is not a regular file (refusing special file or directory)"
            )));
        }
        Ok(file)
    }

    /// Open a user-named file with `O_NONBLOCK | O_CLOEXEC` (following symlinks such as
    /// `latest.json` or `/dev/stdin`, without blocking on FIFOs/devices) and verify `fstat`
    /// regular-file type on that same descriptor.
    pub fn open_regular_nonblock(path: &Path) -> Result<File, String> {
        let label = path.display().to_string();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK | O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("failed to open `{label}`: {e}"))?;
        verify_regular_fd(file, &label).map_err(|e| e.into_confined().into_message())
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
        verify_regular_fd(file, &label).map_err(|e| e.into_confined().into_message())
    }

    /// Open `rel_path` strictly beneath `root_dir` by opening a directory descriptor for
    /// `root_dir` and walking each component via `openat` with `O_NOFOLLOW`.
    pub fn open_confined_regular_nofollow(
        root_dir: &Path,
        rel_path: &Path,
    ) -> Result<File, OpenStepError> {
        let mut segments: Vec<CString> = Vec::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => {
                    let c = CString::new(seg.as_bytes()).map_err(|_| {
                        OpenStepError::Refused(format!(
                            "invalid NUL byte in relative path `{}`",
                            rel_path.display()
                        ))
                    })?;
                    segments.push(c);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(OpenStepError::Refused(format!(
                        "relative path `{}` escapes repository root",
                        rel_path.display()
                    )));
                }
            }
        }
        if segments.is_empty() {
            return Err(OpenStepError::Refused(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                rel_path.display()
            )));
        }

        let mut cur_dir = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_CLOEXEC)
            .open(root_dir)
            .map_err(|e| {
                OpenStepError::Refused(format!(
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
                    return Err(OpenStepError::NotFound(format!(
                        "`{label}` not found: {err}"
                    )));
                }
                if is_nofollow_symlink_errno(&err) {
                    return Err(OpenStepError::Symlink(format!(
                        "failed to traverse `{label}` without symlinks: {err}"
                    )));
                }
                return Err(OpenStepError::Refused(format!(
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
                return Err(OpenStepError::NotFound(format!(
                    "`{label}` not found: {err}"
                )));
            }
            if is_nofollow_symlink_errno(&err) {
                return Err(OpenStepError::Symlink(format!(
                    "failed to open `{label}` without symlinks: {err}"
                )));
            }
            return Err(OpenStepError::Refused(format!(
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
    use super::OpenStepError;
    use std::fs::File;
    use std::io::ErrorKind;
    use std::path::{Component, Path};

    pub fn open_regular_nonblock(path: &Path) -> Result<File, String> {
        let pre = std::fs::metadata(path)
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if !pre.file_type().is_file() {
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

    pub fn open_regular_nofollow_nonblock(path: &Path) -> Result<File, String> {
        let sym = std::fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if sym.file_type().is_symlink() || !sym.file_type().is_file() {
            return Err(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                path.display()
            ));
        }
        open_regular_nonblock(path)
    }

    pub fn open_confined_regular_nofollow(
        root_dir: &Path,
        rel_path: &Path,
    ) -> Result<File, OpenStepError> {
        let mut cur = root_dir.to_path_buf();
        let mut count = 0usize;
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => {
                    cur.push(seg);
                    count += 1;
                    let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                        if e.kind() == ErrorKind::NotFound {
                            OpenStepError::NotFound(format!(
                                "`{}` not found: {e}",
                                rel_path.display()
                            ))
                        } else {
                            OpenStepError::Refused(format!(
                                "failed to stat `{}`: {e}",
                                rel_path.display()
                            ))
                        }
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(OpenStepError::Symlink(format!(
                            "refusing symlink component in `{}`",
                            rel_path.display()
                        )));
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(OpenStepError::Refused(format!(
                        "relative path `{}` escapes repository root",
                        rel_path.display()
                    )));
                }
            }
        }
        if count == 0 {
            return Err(OpenStepError::Refused(format!(
                "`{}` is not a regular file (refusing special file or directory)",
                rel_path.display()
            )));
        }
        open_regular_nofollow_nonblock(&cur).map_err(OpenStepError::Refused)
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

/// Open a user-named file with `O_NONBLOCK | O_CLOEXEC` (following symlinks such as
/// `latest.json` or `/dev/stdin`, without blocking on FIFOs/devices), verify regular-file
/// type on the opened descriptor, and read up to `max_bytes` UTF-8 bytes from that same fd.
pub fn read_regular_file_nonblock_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file = unix_open::open_regular_nonblock(path)?;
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
/// refusing any symlink component, verifying regular-file type on the opened fd, and reading
/// up to `max_bytes` bytes from that same fd.
pub fn read_confined_regular_bytes_checked(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, ConfinedReadError> {
    let file = unix_open::open_confined_regular_nofollow(root_dir, rel_path)
        .map_err(OpenStepError::into_confined)?;
    read_regular_fd_bytes(file, &rel_path.display().to_string(), max_bytes)
}

/// String-error wrapper around strict no-symlink [`read_confined_regular_bytes_checked`].
pub fn read_confined_regular_string(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<String, String> {
    let bytes = read_confined_regular_bytes_checked(root_dir, rel_path, max_bytes)
        .map_err(ConfinedReadError::into_message)?;
    String::from_utf8(bytes)
        .map_err(|e| format!("`{}` is not valid UTF-8: {e}", rel_path.display()))
}

/// Open `rel_path` inside `canon_root`, allowing symlinks whose canonical target stays strictly
/// inside `canon_root` (then opening the resolved symlink-free relative path via `openat` with
/// `O_NOFOLLOW | O_NONBLOCK`), while refusing escaping symlinks, FIFOs/special files, and
/// oversized files.
pub fn read_confined_in_repo_bytes_checked(
    canon_root: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, ConfinedReadError> {
    validate_strict_relative(rel_path)?;
    match unix_open::open_confined_regular_nofollow(canon_root, rel_path) {
        Ok(file) => read_regular_fd_bytes(file, &rel_path.display().to_string(), max_bytes),
        Err(OpenStepError::NotFound(m)) => Err(ConfinedReadError::NotFound(m)),
        Err(OpenStepError::Refused(m)) => Err(ConfinedReadError::Refused(m)),
        Err(OpenStepError::Symlink(_)) => {
            let candidate = canon_root.join(rel_path);
            let canon_target = std::fs::canonicalize(&candidate).map_err(|e| {
                ConfinedReadError::Refused(format!(
                    "failed to resolve symlink `{}` inside repository: {e}",
                    rel_path.display()
                ))
            })?;
            let Ok(resolved_rel) = canon_target.strip_prefix(canon_root) else {
                return Err(ConfinedReadError::Refused(format!(
                    "symlink `{}` escapes repository root",
                    rel_path.display()
                )));
            };
            let file = unix_open::open_confined_regular_nofollow(canon_root, resolved_rel)
                .map_err(OpenStepError::into_confined)?;
            read_regular_fd_bytes(file, &rel_path.display().to_string(), max_bytes)
        }
    }
}

/// UTF-8 wrapper around [`read_confined_in_repo_bytes_checked`].
pub fn read_confined_in_repo_string_checked(
    canon_root: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<String, ConfinedReadError> {
    let bytes = read_confined_in_repo_bytes_checked(canon_root, rel_path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| {
        ConfinedReadError::Refused(format!("`{}` is not valid UTF-8: {e}", rel_path.display()))
    })
}

/// String-error wrapper around [`read_confined_in_repo_string_checked`].
pub fn read_confined_in_repo_string(
    canon_root: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<String, String> {
    read_confined_in_repo_string_checked(canon_root, rel_path, max_bytes)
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
    fn confined_open_distinguishes_strict_nofollow_in_repo_symlink_and_escaping_symlink() {
        let dir = TempDir::new("confined");
        let repo = dir.0.join("repo");
        let outside = dir.0.join("outside");
        let real_sub = repo.join("real_sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let real_file = real_sub.join("ok.rs");
        std::fs::write(&real_file, "fn ok() {}\n").unwrap();
        let outside_file = outside.join("secret.rs");
        std::fs::write(&outside_file, "fn secret() {}\n").unwrap();
        let canon_root = std::fs::canonicalize(&repo).unwrap();

        // 1. Valid regular file succeeds under both strict and in-repo openers.
        assert_eq!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("real_sub/ok.rs"), 1024),
            Ok(b"fn ok() {}\n".to_vec())
        );
        assert_eq!(
            read_confined_in_repo_bytes_checked(&canon_root, Path::new("real_sub/ok.rs"), 1024),
            Ok(b"fn ok() {}\n".to_vec())
        );

        // 2. Missing file returns NotFound (distinct from Refused).
        assert!(matches!(
            read_confined_in_repo_bytes_checked(&canon_root, Path::new("real_sub/missing.rs"), 1024),
            Err(ConfinedReadError::NotFound(_))
        ));

        // 3. In-repo intermediate & leaf symlinks: strict opener refuses them; in-repo opener allows them.
        let sym_sub = repo.join("sym_sub");
        symlink(&real_sub, &sym_sub).unwrap();
        let sym_leaf = real_sub.join("link.rs");
        symlink(&real_file, &sym_leaf).unwrap();

        assert!(matches!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("sym_sub/ok.rs"), 1024),
            Err(ConfinedReadError::Refused(_))
        ));
        assert!(matches!(
            read_confined_regular_bytes_checked(&canon_root, Path::new("real_sub/link.rs"), 1024),
            Err(ConfinedReadError::Refused(_))
        ));
        assert_eq!(
            read_confined_in_repo_bytes_checked(&canon_root, Path::new("sym_sub/ok.rs"), 1024),
            Ok(b"fn ok() {}\n".to_vec())
        );
        assert_eq!(
            read_confined_in_repo_bytes_checked(&canon_root, Path::new("real_sub/link.rs"), 1024),
            Ok(b"fn ok() {}\n".to_vec())
        );

        // 4. Escaping symlinks (intermediate or leaf) are Refused by BOTH openers.
        let esc_dir = repo.join("esc_dir");
        symlink(&outside, &esc_dir).unwrap();
        let esc_leaf = real_sub.join("esc.rs");
        symlink(&outside_file, &esc_leaf).unwrap();
        assert!(matches!(
            read_confined_in_repo_bytes_checked(&canon_root, Path::new("esc_dir/secret.rs"), 1024),
            Err(ConfinedReadError::Refused(_))
        ));
        assert!(matches!(
            read_confined_in_repo_bytes_checked(&canon_root, Path::new("real_sub/esc.rs"), 1024),
            Err(ConfinedReadError::Refused(_))
        ));

        // 5. Oversized file & parent traversal are Refused.
        assert!(matches!(
            read_confined_in_repo_bytes_checked(&canon_root, Path::new("real_sub/ok.rs"), 4),
            Err(ConfinedReadError::Refused(_))
        ));
        assert!(matches!(
            read_confined_in_repo_bytes_checked(
                &canon_root,
                Path::new("../repo/real_sub/ok.rs"),
                1024
            ),
            Err(ConfinedReadError::Refused(_))
        ));

        // 6. Unattached FIFO (direct or via in-repo symlink) is Refused immediately without blocking.
        let fifo = real_sub.join("pipe.rs");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let fifo_link = real_sub.join("pipe_link.rs");
        symlink(&fifo, &fifo_link).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let cr = canon_root.clone();
        std::thread::spawn(move || {
            let r1 = read_confined_in_repo_bytes_checked(&cr, Path::new("real_sub/pipe.rs"), 1024);
            let r2 =
                read_confined_in_repo_bytes_checked(&cr, Path::new("real_sub/pipe_link.rs"), 1024);
            let _ = tx.send((r1, r2));
        });
        let (r1, r2) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("confined open blocked on FIFO");
        assert!(matches!(r1, Err(ConfinedReadError::Refused(_))));
        assert!(matches!(r2, Err(ConfinedReadError::Refused(_))));
    }
}
