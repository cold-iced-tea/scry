//! Read-only, confined context reads from an optional checkout root (threat T3).
//!
//! A diff path is untrusted data. It is read from the root only when it is a plain relative
//! path (no `..`, no absolute or drive prefix, no control characters, no backslashes), every
//! component under the root is a real directory or regular file (never a symlink), the file is
//! a regular file under the size cap, and its canonical path stays under the canonical root.
//! Only files the diff names are ever read.

use std::path::{Component, Path, PathBuf};

/// Size cap for one context file.
pub const MAX_CONTEXT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Validate a diff path as a confined relative path. `None` means "treat as data only".
pub fn safe_rel_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 4096 {
        return None;
    }
    if raw.chars().any(|c| c.is_control() || c == '\\' || c == ':') {
        return None;
    }
    if raw.starts_with('/') || raw.starts_with('~') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_str()?),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// A confined reader over one checkout root. Records every file it actually read.
#[derive(Debug)]
pub struct ContextRoot {
    canon_root: PathBuf,
    reads: Vec<String>,
}

impl ContextRoot {
    /// Open a root. The root must be an existing directory.
    pub fn open(root: &Path) -> Result<Self, String> {
        let canon_root = std::fs::canonicalize(root)
            .map_err(|e| format!("cannot open --root `{}`: {e}", root.display()))?;
        if !canon_root.is_dir() {
            return Err(format!("--root `{}` is not a directory", root.display()));
        }
        Ok(ContextRoot {
            canon_root,
            reads: Vec::new(),
        })
    }

    /// Repo-relative paths this root has read (audit trail for tests).
    pub fn reads(&self) -> &[String] {
        &self.reads
    }

    /// Read a file the diff names. `None` for any unsafe, missing, special, symlinked, or
    /// oversized path — the caller then treats context as unavailable.
    pub fn read(&mut self, diff_path: &str) -> Option<String> {
        match self.read_checked(diff_path) {
            ReadOutcome::Text(t) => Some(t),
            ReadOutcome::Absent | ReadOutcome::Refused => None,
        }
    }

    /// As [`ContextRoot::read`], telling a file that does not exist apart from one that exists
    /// but was refused (symlink, special file, oversized, unreadable, unsafe path).
    pub fn read_checked(&mut self, diff_path: &str) -> ReadOutcome {
        let Some(rel) = safe_rel_path(diff_path) else {
            return ReadOutcome::Refused;
        };
        let mut cur = self.canon_root.clone();
        let comps: Vec<&str> = rel.split('/').collect();
        for (i, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ReadOutcome::Absent,
                Err(_) => return ReadOutcome::Refused,
            };
            if meta.file_type().is_symlink() {
                return ReadOutcome::Refused;
            }
            let last = i + 1 == comps.len();
            if last && !meta.is_file() {
                return ReadOutcome::Refused;
            }
            if !last && !meta.is_dir() {
                return ReadOutcome::Refused;
            }
        }
        let Ok(canon) = std::fs::canonicalize(&cur) else {
            return ReadOutcome::Refused;
        };
        if !canon.starts_with(&self.canon_root) {
            return ReadOutcome::Refused;
        }
        match crate::cloister::read_bounded_regular_file(&canon, MAX_CONTEXT_FILE_BYTES) {
            Ok(text) => {
                self.reads.push(rel);
                ReadOutcome::Text(text)
            }
            Err(_) => ReadOutcome::Refused,
        }
    }
}

/// Outcome of one confined read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    Text(String),
    /// No such file under the root.
    Absent,
    /// The file exists (or the path is unsafe) but was not read.
    Refused,
}
