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
        let rel = safe_rel_path(diff_path)?;
        let mut cur = self.canon_root.clone();
        let comps: Vec<&str> = rel.split('/').collect();
        for (i, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let meta = std::fs::symlink_metadata(&cur).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            let last = i + 1 == comps.len();
            if last && !meta.is_file() {
                return None;
            }
            if !last && !meta.is_dir() {
                return None;
            }
        }
        let canon = std::fs::canonicalize(&cur).ok()?;
        if !canon.starts_with(&self.canon_root) {
            return None;
        }
        let text =
            crate::cloister::read_bounded_regular_file(&canon, MAX_CONTEXT_FILE_BYTES).ok()?;
        self.reads.push(rel);
        Some(text)
    }
}
