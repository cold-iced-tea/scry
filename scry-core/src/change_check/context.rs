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
    /// R15 root completeness proof via `--root-manifest`:
    /// `Some(true)` = verified exact match, `Some(false)` = manifest mismatch/error, `None` = no manifest given.
    manifest_verified: Option<bool>,
    /// True when `<canon_root>/.git` exists (git work tree).
    is_git_repo: bool,
    /// Cached result of `git status --porcelain=v1 --untracked-files=no` for git work trees.
    git_clean_verified: std::cell::Cell<Option<bool>>,
}

/// Error opening a [`ContextRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextOpenError {
    /// The `--root` path itself is a symlink (S12: `root_not_parent`, exit 3).
    SymlinkedRoot(String),
    /// Any other open failure (missing path, not a directory, permissions: usage error, exit 2).
    Other(String),
}

impl std::fmt::Display for ContextOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContextOpenError::SymlinkedRoot(s) | ContextOpenError::Other(s) => f.write_str(s),
        }
    }
}

/// Strip trailing `/` (except for `"/"` itself) so `symlink_metadata` inspects the path itself
/// rather than following a symlinked directory on Linux.
fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() && raw.starts_with('/') {
        PathBuf::from("/")
    } else if trimmed.len() == raw.len() {
        path.to_path_buf()
    } else {
        PathBuf::from(trimmed)
    }
}

impl ContextRoot {
    /// Open a root, distinguishing a symlinked `--root` (any symlinked component, S12 ->
    /// `root_not_parent`) from other filesystem errors (usage error).
    pub fn open_checked(root: &Path) -> Result<Self, ContextOpenError> {
        let probe = strip_trailing_slashes(root);
        let full_probe = if probe.is_absolute() {
            probe.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&probe))
                .unwrap_or_else(|_| probe.clone())
        };
        let mut cur = PathBuf::new();
        for comp in full_probe.components() {
            cur.push(comp);
            if matches!(comp, Component::RootDir | Component::Prefix(_)) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                ContextOpenError::Other(format!("cannot open --root `{}`: {e}", root.display()))
            })?;
            if meta.file_type().is_symlink() {
                return Err(ContextOpenError::SymlinkedRoot(format!(
                    "--root `{}` traverses a symlink at `{}`",
                    root.display(),
                    cur.display()
                )));
            }
        }
        let canon_root = std::fs::canonicalize(&probe).map_err(|e| {
            ContextOpenError::Other(format!("cannot open --root `{}`: {e}", root.display()))
        })?;
        if !canon_root.is_dir() {
            return Err(ContextOpenError::Other(format!(
                "--root `{}` is not a directory",
                root.display()
            )));
        }
        let is_git_repo = canon_root.join(".git").exists();
        Ok(ContextRoot {
            canon_root,
            reads: Vec::new(),
            manifest_verified: None,
            is_git_repo,
            git_clean_verified: std::cell::Cell::new(None),
        })
    }

    /// Open a root (plain directory or git checkout) and verify it against an R15 root manifest
    /// (`git ls-tree -r --full-tree` output text).
    pub fn open_checked_with_manifest(
        root: &Path,
        manifest_text: Option<&str>,
    ) -> Result<Self, ContextOpenError> {
        let mut ctx = Self::open_checked(root)?;
        if let Some(text) = manifest_text {
            ctx.verify_manifest_text(text);
        }
        Ok(ctx)
    }

    /// Open a root. The root must be an existing non-symlink directory.
    pub fn open(root: &Path) -> Result<Self, String> {
        Self::open_checked(root).map_err(|e| e.to_string())
    }

    /// Open a root with an R15 manifest text (for CLI / tests).
    pub fn open_with_manifest(root: &Path, manifest_text: &str) -> Result<Self, String> {
        Self::open_checked_with_manifest(root, Some(manifest_text)).map_err(|e| e.to_string())
    }

    /// Verify every entry in an R15 `git ls-tree -r --full-tree` manifest against `self.canon_root`
    /// file by file (mode/type, git blob SHA-1, and no extra/missing files).
    pub fn verify_manifest_text(&mut self, text: &str) -> bool {
        let ok = verify_root_against_manifest(&self.canon_root, text);
        self.manifest_verified = Some(ok);
        ok
    }

    /// True if an explicit `--root-manifest` was provided and FAILED verification (R15).
    pub fn manifest_failed(&self) -> bool {
        self.manifest_verified == Some(false)
    }

    /// True if an explicit `--root-manifest` was provided.
    pub fn has_manifest(&self) -> bool {
        self.manifest_verified.is_some()
    }

    /// R15: true iff the root is proven to be the complete parent tree — either via a verified
    /// `--root-manifest` or a clean git work tree (`git status --porcelain=v1 --untracked-files=no`
    /// empty).
    pub fn is_complete_root(&self) -> bool {
        if let Some(ok) = self.manifest_verified {
            return ok;
        }
        if !self.is_git_repo {
            return false;
        }
        if let Some(clean) = self.git_clean_verified.get() {
            return clean;
        }
        let clean = std::process::Command::new("git")
            .arg("-C")
            .arg(&self.canon_root)
            .args(["status", "--porcelain=v1", "--untracked-files=no"])
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.is_empty());
        self.git_clean_verified.set(Some(clean));
        clean
    }

    /// Verify that `rel_path`'s git blob in `HEAD` matches `old_hex` when this root is a git
    /// work tree (R15). Returns `true` for non-git roots (covered by manifest + S11).
    pub fn verify_head_blob(&self, rel_path: &str, old_hex: &str) -> bool {
        if !self.is_git_repo || self.manifest_verified == Some(true) {
            return true;
        }
        let Some(rel) = safe_rel_path(rel_path) else {
            return false;
        };
        let spec = format!("HEAD:{rel}");
        std::process::Command::new("git")
            .arg("-C")
            .arg(&self.canon_root)
            .args(["rev-parse", "--verify", &spec])
            .output()
            .is_ok_and(|out| {
                if !out.status.success() {
                    return false;
                }
                let oid = String::from_utf8_lossy(&out.stdout).trim().to_ascii_lowercase();
                oid.len() >= 40 && oid.starts_with(old_hex)
            })
    }

    /// Generate an R15 `git ls-tree -r --full-tree` manifest string for `root` (for tests).
    pub fn build_manifest_for_dir(root: &Path) -> Option<String> {
        let canon = std::fs::canonicalize(root).ok()?;
        let mut entries: Vec<(String, String)> = Vec::new();
        let mut stack = vec![(canon.clone(), String::new())];
        while let Some((dir, prefix)) = stack.pop() {
            for ent in std::fs::read_dir(&dir).ok()? {
                let ent = ent.ok()?;
                let name = ent.file_name();
                let name_str = name.to_str()?;
                let p = ent.path();
                let meta = std::fs::symlink_metadata(&p).ok()?;
                let rel = if prefix.is_empty() {
                    name_str.to_string()
                } else {
                    format!("{prefix}/{name_str}")
                };
                if meta.file_type().is_symlink() {
                    let target = std::fs::read_link(&p).ok()?;
                    let oid = git_blob_sha1(target.to_string_lossy().as_bytes());
                    entries.push((rel.clone(), format!("120000 blob {oid}\t{rel}")));
                } else if meta.is_dir() {
                    if prefix.is_empty() && name_str == ".git" {
                        continue;
                    }
                    stack.push((p, rel));
                } else if meta.is_file() {
                    let bytes = std::fs::read(&p).ok()?;
                    let oid = git_blob_sha1(&bytes);
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        if meta.permissions().mode() & 0o111 != 0 {
                            "100755"
                        } else {
                            "100644"
                        }
                    };
                    #[cfg(not(unix))]
                    let mode = "100644";
                    entries.push((rel.clone(), format!("{mode} blob {oid}\t{rel}")));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = String::new();
        for (_, line) in entries {
            out.push_str(&line);
            out.push('\n');
        }
        Some(out)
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

    /// Confined raw-byte read of a file under `--root`, bounded by [`MAX_CONTEXT_FILE_BYTES`].
    /// Used for git blob SHA-1 verification (S11) so binary files can also be verified.
    pub fn read_bytes_checked(&mut self, diff_path: &str) -> ReadBytesOutcome {
        use std::io::Read;
        let Some(rel) = safe_rel_path(diff_path) else {
            return ReadBytesOutcome::Refused;
        };
        let mut cur = self.canon_root.clone();
        let comps: Vec<&str> = rel.split('/').collect();
        for (i, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return ReadBytesOutcome::Absent;
                }
                Err(_) => return ReadBytesOutcome::Refused,
            };
            if meta.file_type().is_symlink() {
                return ReadBytesOutcome::Refused;
            }
            let last = i + 1 == comps.len();
            if last && !meta.is_file() {
                return ReadBytesOutcome::Refused;
            }
            if !last && !meta.is_dir() {
                return ReadBytesOutcome::Refused;
            }
        }
        let Ok(canon) = std::fs::canonicalize(&cur) else {
            return ReadBytesOutcome::Refused;
        };
        if !canon.starts_with(&self.canon_root) {
            return ReadBytesOutcome::Refused;
        }
        let Ok(meta) = std::fs::metadata(&canon) else {
            return ReadBytesOutcome::Refused;
        };
        if !meta.is_file() || meta.len() > MAX_CONTEXT_FILE_BYTES {
            return ReadBytesOutcome::Refused;
        }
        let Ok(file) = std::fs::File::open(&canon) else {
            return ReadBytesOutcome::Refused;
        };
        let mut buf = Vec::new();
        if file
            .take(MAX_CONTEXT_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            return ReadBytesOutcome::Refused;
        }
        if buf.len() as u64 > MAX_CONTEXT_FILE_BYTES {
            return ReadBytesOutcome::Refused;
        }
        self.reads.push(rel);
        ReadBytesOutcome::Bytes(buf)
    }

    /// Confined recursive listing of regular files ending with `ext` (e.g. `".rs"`) under
    /// `rel_dir` (`""` for the root itself). Returns `None` on any symlink, unreadable entry,
    /// path escape, or if more than `max_files` matching files exist, so callers fail closed.
    pub fn list_files_with_ext(&self, rel_dir: &str, ext: &str, max_files: usize) -> Option<Vec<String>> {
        let start = if rel_dir.is_empty() {
            self.canon_root.clone()
        } else {
            let rel = safe_rel_path(rel_dir)?;
            let mut cur = self.canon_root.clone();
            for comp in rel.split('/') {
                cur.push(comp);
                let meta = std::fs::symlink_metadata(&cur).ok()?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return None;
                }
            }
            let canon = std::fs::canonicalize(&cur).ok()?;
            if !canon.starts_with(&self.canon_root) {
                return None;
            }
            canon
        };
        let mut out = Vec::new();
        let mut stack = vec![(start, rel_dir.to_string())];
        let mut visited_dirs = 0usize;
        while let Some((dir_path, rel_prefix)) = stack.pop() {
            visited_dirs += 1;
            if visited_dirs > max_files * 2 + 64 {
                return None;
            }
            let entries = std::fs::read_dir(&dir_path).ok()?;
            for entry in entries {
                let entry = entry.ok()?;
                let name = entry.file_name();
                let name_str = name.to_str()?;
                let child_path = entry.path();
                let meta = std::fs::symlink_metadata(&child_path).ok()?;
                if meta.file_type().is_symlink() {
                    return None;
                }
                let child_rel = if rel_prefix.is_empty() {
                    name_str.to_string()
                } else {
                    format!("{rel_prefix}/{name_str}")
                };
                if meta.is_dir() {
                    // R8: never skip a directory by name. Skip only top-level `.git` repo
                    // metadata and proven Cargo build output `target/` dirs next to a Cargo.toml.
                    if rel_prefix.is_empty()
                        && name_str == ".git"
                        && (child_path.join("HEAD").is_file() || child_path.is_file())
                    {
                        continue;
                    }
                    if name_str == "target"
                        && is_proven_cargo_build_target_dir(&self.canon_root, &rel_prefix, &dir_path, &child_path)
                    {
                        continue;
                    }
                    stack.push((child_path, child_rel));
                } else if meta.is_file() && name_str.ends_with(ext) {
                    if out.len() >= max_files {
                        return None;
                    }
                    out.push(child_rel);
                }
            }
        }
        out.sort();
        Some(out)
    }

    /// R21: Confined shallow listing of Cargo auto-discovered target roots under `rel_dir`
    /// (`<rel_dir>/*.rs` and `<rel_dir>/*/main.rs` only). Never recurses into deeper fixture
    /// directories such as `examples/x/fixtures/`.
    /// Returns `Some(vec![])` when `rel_dir` does not exist; returns `None` on symlinks, path
    /// escapes, or unreadable directory entries (fail closed).
    pub fn list_cargo_target_rs(&self, rel_dir: &str) -> Option<Vec<String>> {
        let rel = safe_rel_path(rel_dir)?;
        let mut cur = self.canon_root.clone();
        for comp in rel.split('/') {
            cur.push(comp);
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
                Err(_) => return None,
            };
            if meta.file_type().is_symlink() {
                return None;
            }
            if !meta.is_dir() {
                return Some(Vec::new());
            }
        }
        let canon = std::fs::canonicalize(&cur).ok()?;
        if !canon.starts_with(&self.canon_root) {
            return None;
        }
        let entries = std::fs::read_dir(&canon).ok()?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let name_str = name.to_str()?;
            let child_path = entry.path();
            let meta = std::fs::symlink_metadata(&child_path).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            if meta.is_file() && name_str.ends_with(".rs") {
                out.push(format!("{rel}/{name_str}"));
            } else if meta.is_dir() {
                let main_path = child_path.join("main.rs");
                match std::fs::symlink_metadata(&main_path) {
                    Ok(m) => {
                        if m.file_type().is_symlink() {
                            return None;
                        }
                        if m.is_file() {
                            out.push(format!("{rel}/{name_str}/main.rs"));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        }
        out.sort();
        Some(out)
    }

    /// Confined check for whether `rel_path` (empty string `""` = the root directory itself)
    /// exists as a regular file or directory under `self.canon_root`.
    /// Returns `true` if it exists OR if a symlink/unreadable component is encountered (fail closed).
    /// Returns `false` when `rel_path` is syntactically unsafe or definitely does not exist.
    pub fn exists_file_or_dir(&self, rel_path: &str) -> bool {
        if rel_path.is_empty() {
            return true;
        }
        let Some(rel) = safe_rel_path(rel_path) else {
            return false;
        };
        let mut cur = self.canon_root.clone();
        let comps: Vec<&str> = rel.split('/').collect();
        for (i, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
                Err(_) => return true, // fail closed on unreadable entry
            };
            if meta.file_type().is_symlink() {
                return true; // fail closed on symlink
            }
            let last = i + 1 == comps.len();
            if !last && !meta.is_dir() {
                return false;
            }
        }
        let Ok(canon) = std::fs::canonicalize(&cur) else {
            return true;
        };
        if !canon.starts_with(&self.canon_root) {
            return true;
        }
        canon.is_file() || canon.is_dir()
    }

    /// Confined check that `rel_path` exists as a regular non-symlink file under `self.canon_root`.
    /// Returns `false` if missing, symlinked, directory, or unreadable.
    pub fn exists_regular_file(&self, rel_path: &str) -> bool {
        let Some(rel) = safe_rel_path(rel_path) else {
            return false;
        };
        let mut cur = self.canon_root.clone();
        let comps: Vec<&str> = rel.split('/').collect();
        for (i, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                return false;
            };
            if meta.file_type().is_symlink() {
                return false;
            }
            let last = i + 1 == comps.len();
            if last && !meta.is_file() {
                return false;
            }
            if !last && !meta.is_dir() {
                return false;
            }
        }
        std::fs::canonicalize(&cur)
            .is_ok_and(|canon| canon.starts_with(&self.canon_root) && canon.is_file())
    }
}

/// R8: a `target/` directory may be skipped ONLY when proven to be a Cargo build output:
/// sibling `Cargo.toml` exists, no `[build] target-dir` override in `.cargo/config*` points
/// elsewhere, `CACHEDIR.TAG` (written by Cargo) is present, and it contains no `mod.rs`/`lib.rs`/`main.rs`.
fn is_proven_cargo_build_target_dir(
    canon_root: &Path,
    parent_rel: &str,
    parent_dir: &Path,
    target_dir: &Path,
) -> bool {
    if !parent_dir.join("Cargo.toml").is_file() {
        return false;
    }
    if !target_dir.join("CACHEDIR.TAG").is_file() {
        return false;
    }
    if target_dir.join("mod.rs").exists()
        || target_dir.join("lib.rs").exists()
        || target_dir.join("main.rs").exists()
    {
        return false;
    }
    // Check `.cargo/config` and `.cargo/config.toml` from `parent_rel` up to `canon_root` for
    // `[build] target-dir`. If set (pointing elsewhere) or unreadable, do NOT skip.
    let mut dirs: Vec<PathBuf> = vec![canon_root.to_path_buf()];
    if !parent_rel.is_empty() {
        let mut cur = canon_root.to_path_buf();
        for comp in parent_rel.split('/') {
            cur.push(comp);
            dirs.push(cur.clone());
        }
    }
    for d in dirs {
        for cfg in [".cargo/config", ".cargo/config.toml"] {
            let p = d.join(cfg);
            if p.exists() {
                let Ok(text) = std::fs::read_to_string(&p) else {
                    return false;
                };
                let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
                    return false;
                };
                if doc
                    .get("build")
                    .and_then(|b| b.get("target-dir"))
                    .is_some()
                {
                    return false;
                }
            }
        }
    }
    true
}

/// R15: verify `canon_root` file-for-file against a `git ls-tree -r --full-tree` manifest.
fn verify_root_against_manifest(canon_root: &Path, manifest_text: &str) -> bool {
    use std::collections::HashMap;
    use std::io::Read;

    let mut expected: HashMap<String, (String, String, String)> = HashMap::new();
    for raw_line in manifest_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((meta_part, raw_path)) = line.split_once('\t') else {
            return false;
        };
        let mut parts = meta_part.split_whitespace();
        let (Some(mode), Some(obj_type), Some(oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if oid.len() < 40 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let decoded_path = if raw_path.starts_with('"') {
            match super::diff::unquote_c_path(raw_path) {
                Some(p) => p,
                None => return false,
            }
        } else {
            raw_path.to_string()
        };
        let Some(rel) = safe_rel_path(&decoded_path) else {
            return false;
        };
        if expected
            .insert(
                rel,
                (
                    mode.to_string(),
                    obj_type.to_string(),
                    oid.to_ascii_lowercase(),
                ),
            )
            .is_some()
        {
            return false;
        }
    }

    // 1. Check every manifest entry exists under `canon_root` with matching type & git blob SHA-1.
    for (rel, (mode, obj_type, oid)) in &expected {
        if mode == "160000" || obj_type == "commit" {
            // Gitlink (submodule commit pointer): not a blob in the worktree.
            continue;
        }
        let mut cur = canon_root.to_path_buf();
        let comps: Vec<&str> = rel.split('/').collect();
        for (i, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                return false;
            };
            let last = i + 1 == comps.len();
            if !last {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return false;
                }
            } else if mode == "120000" {
                if !meta.file_type().is_symlink() {
                    return false;
                }
                let Ok(target) = std::fs::read_link(&cur) else {
                    return false;
                };
                if git_blob_sha1(target.to_string_lossy().as_bytes()) != *oid {
                    return false;
                }
            } else {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return false;
                }
                if meta.len() > MAX_CONTEXT_FILE_BYTES {
                    return false;
                }
                let Ok(file) = std::fs::File::open(&cur) else {
                    return false;
                };
                let mut buf = Vec::new();
                if file
                    .take(MAX_CONTEXT_FILE_BYTES.saturating_add(1))
                    .read_to_end(&mut buf)
                    .is_err()
                {
                    return false;
                }
                if buf.len() as u64 > MAX_CONTEXT_FILE_BYTES {
                    return false;
                }
                if git_blob_sha1(&buf) != *oid {
                    return false;
                }
            }
        }
    }

    // 2. Check no extra files exist in `canon_root` outside the manifest (skipping only top-level
    //    `.git` metadata and gitlink directories listed in the manifest).
    let gitlink_dirs: Vec<String> = expected
        .iter()
        .filter(|(_, (m, t, _))| m == "160000" || t == "commit")
        .map(|(p, _)| p.clone())
        .collect();
    let mut stack = vec![(canon_root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return false;
        };
        for ent in entries {
            let Ok(ent) = ent else {
                return false;
            };
            let name = ent.file_name();
            let Some(name_str) = name.to_str() else {
                return false;
            };
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                return false;
            };
            let rel = if prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{prefix}/{name_str}")
            };
            if meta.file_type().is_symlink() {
                if !expected.contains_key(&rel) {
                    return false;
                }
            } else if meta.is_dir() {
                if prefix.is_empty() && name_str == ".git" {
                    continue;
                }
                if gitlink_dirs.iter().any(|g| g == &rel) {
                    continue;
                }
                stack.push((p, rel));
            } else if meta.is_file() && !expected.contains_key(&rel) {
                return false;
            }
        }
    }
    true
}

/// Compute the 40-hex-character git blob SHA-1 for `bytes` (`SHA1("blob <len>\0" + bytes)`).
pub fn git_blob_sha1(bytes: &[u8]) -> String {
    let header = format!("blob {}\0", bytes.len());
    let mut h = Sha1::new();
    h.update(header.as_bytes());
    h.update(bytes);
    h.finalize_hex()
}

/// Compute the 64-hex-character lowercase SHA-256 digest for `bytes` (C3a post-image oracle).
pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(bytes.len() + 72);
    padded.extend_from_slice(bytes);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut hex = String::with_capacity(64);
    for word in state {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let zeros = [0u8; 64];
        if self.buf_len > 56 {
            self.update(&zeros[..64 - self.buf_len]);
        }
        self.update(&zeros[..56 - self.buf_len]);
        self.update(&bit_len.to_be_bytes());
        let mut hex = String::with_capacity(40);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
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

/// Outcome of one confined raw-byte read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadBytesOutcome {
    Bytes(Vec<u8>),
    /// No such file under the root.
    Absent,
    /// The file exists (or the path is unsafe) but was not read.
    Refused,
}
