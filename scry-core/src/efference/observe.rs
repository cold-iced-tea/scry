//! Bounded, deadline-aware observation of what an action changed (Threats T3, T4, T5).
//!
//! Every git call runs with `core.quotepath=false`, `-z`, `--no-renames`, no external diff or
//! textconv driver, no optional locks, a byte cap on stdout and the run's deadline. Any failure,
//! timeout or cap breach is an [`Unknown`] (exit `3`), never an empty observation.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Why scry could not reach a verdict. The text is scry's own wording, never forecast text or
/// raw observed paths (T6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown(pub String);

/// Caps and deadline for one `scry residual` run (T5).
#[derive(Debug, Clone)]
pub struct ResidualLimits {
    /// Wall-clock budget for the whole run.
    pub timeout: Duration,
    /// More observed paths than this is exit 3.
    pub max_observed: usize,
    /// Cap on any single git call's stdout, in bytes.
    pub max_git_output_bytes: usize,
    /// Cap on bytes read from one untracked file for `schema_unchanged`.
    pub max_file_read_bytes: u64,
    /// Commits of history indexed for co-change ghosts.
    pub commits: usize,
}

impl Default for ResidualLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_observed: 10_000,
            max_git_output_bytes: 16 * 1024 * 1024,
            max_file_read_bytes: crate::cloister::MAX_INPUT_BYTES,
            commits: 120,
        }
    }
}

pub(crate) struct Git<'a> {
    pub repo: &'a Path,
    pub deadline: Instant,
    pub max_bytes: usize,
}

impl Git<'_> {
    /// Run `git <args>` and return stdout. Non-zero exit, timeout and oversized output are all
    /// `Unknown`.
    pub fn run(&self, what: &str, args: &[&str]) -> Result<Vec<u8>, Unknown> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| Unknown(format!("timed out before git {what}")))?;
        let mut child = Command::new("git")
            .arg("-C")
            .arg(self.repo)
            .args([
                "--no-optional-locks",
                "-c",
                "core.quotepath=false",
                "-c",
                "core.fsmonitor=false",
            ])
            .args(args)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_EXTERNAL_DIFF")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Unknown(format!("could not run git {what}")))?;
        let stdout = child.stdout.take();
        let cap = self.max_bytes;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let res = match stdout {
                Some(s) => s.take(cap as u64 + 1).read_to_end(&mut buf).map(|_| buf),
                None => Ok(buf),
            };
            let _ = tx.send(res);
        });
        let out = match rx.recv_timeout(remaining) {
            Ok(Ok(buf)) => buf,
            Ok(Err(_)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Unknown(format!("failed reading git {what} output")));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Unknown(format!("timed out during git {what}")));
            }
        };
        if out.len() > cap {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Unknown(format!(
                "git {what} output exceeds the {cap}-byte cap"
            )));
        }
        let status = child
            .wait()
            .map_err(|_| Unknown(format!("could not wait for git {what}")))?;
        if !status.success() {
            return Err(Unknown(format!("git {what} failed")));
        }
        Ok(out)
    }

    /// Resolve `rev` to a full commit id, or `Unknown`.
    pub fn resolve_commit(&self, rev: &str, role: &str) -> Result<String, Unknown> {
        let spec = format!("{rev}^{{commit}}");
        let out = self
            .run(
                "rev-parse",
                &[
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    "--end-of-options",
                    &spec,
                ],
            )
            .map_err(|e| {
                if e.0.starts_with("timed out") {
                    e
                } else {
                    Unknown(format!(
                        "{role} rev does not resolve to a commit in this repository"
                    ))
                }
            })?;
        let sha = String::from_utf8_lossy(&out).trim().to_string();
        if sha.len() < 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Unknown(format!("{role} rev resolved to an unparseable id")));
        }
        Ok(sha)
    }
}

/// Split NUL-separated git output into UTF-8 paths. A non-UTF-8 or unsafe (control/BiDi) path
/// is an `Unknown`: it can neither be hidden (T3) nor echoed raw (T6).
pub(crate) fn nul_paths(raw: &[u8]) -> Result<Vec<String>, Unknown> {
    let mut out = Vec::new();
    for chunk in raw.split(|&b| b == 0).filter(|c| !c.is_empty()) {
        out.push(safe_path(chunk)?);
    }
    Ok(out)
}

fn safe_path(bytes: &[u8]) -> Result<String, Unknown> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| Unknown("an observed path is not valid UTF-8".into()))?;
    if crate::validate_safe_label(s, "path").is_err() {
        return Err(Unknown(
            "an observed path contains control or BiDi characters".into(),
        ));
    }
    Ok(s.to_string())
}

/// One `git diff --raw -z` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawEntry {
    pub dst_mode: String,
    pub dst_sha: String,
    pub path: String,
}

/// Parse `git diff --raw -z --no-renames` output: `:<m1> <m2> <s1> <s2> <X>\0<path>\0`.
pub(crate) fn parse_raw_diff(raw: &[u8]) -> Result<Vec<RawEntry>, Unknown> {
    let mut out = Vec::new();
    let mut it = raw.split(|&b| b == 0).peekable();
    while let Some(meta) = it.next() {
        if meta.is_empty() && it.peek().is_none() {
            break;
        }
        let meta =
            std::str::from_utf8(meta).map_err(|_| Unknown("unparseable git diff record".into()))?;
        let fields: Vec<&str> = meta.trim_start_matches(':').split(' ').collect();
        if !meta.starts_with(':') || fields.len() != 5 {
            return Err(Unknown("unparseable git diff record".into()));
        }
        let status = fields[4];
        if status.starts_with('R') || status.starts_with('C') {
            // `--no-renames` should make this impossible; a two-path record would shift the
            // stream and hide a path, so refuse rather than guess (T3).
            return Err(Unknown(
                "git diff emitted a rename record despite --no-renames".into(),
            ));
        }
        let path = it
            .next()
            .ok_or_else(|| Unknown("truncated git diff record".into()))?;
        out.push(RawEntry {
            dst_mode: fields[1].to_string(),
            dst_sha: fields[3].to_string(),
            path: safe_path(path)?,
        });
    }
    Ok(out)
}

/// Lexically decide whether a symlink at `link_path` (repo-relative) pointing at `target`
/// resolves outside the repository. The link is never followed.
pub(crate) fn symlink_escapes(link_path: &str, target: &str) -> bool {
    if target.starts_with('/') || target.starts_with('\\') || target.is_empty() {
        return true;
    }
    let mut stack: Vec<&str> = link_path.split('/').collect();
    stack.pop();
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return true;
                }
            }
            s => stack.push(s),
        }
    }
    // `.git` is outside the observable tree too.
    stack.first() == Some(&".git")
}

/// What the action changed relative to `base`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Observation {
    /// Every changed, added, deleted and untracked path (renames appear as delete + add).
    pub files: BTreeSet<String>,
    /// Untracked paths (worktree mode only), a subset of `files`.
    pub untracked: BTreeSet<String>,
    /// All paths in the observed tree (head tree, or index + untracked), for directory
    /// coverage of forecast entries.
    pub tree: BTreeSet<String>,
}

pub(crate) enum Target<'a> {
    Head(&'a str),
    Worktree,
}

/// Collect the observed set. `base` and `head` are resolved commit ids.
pub(crate) fn observe(
    git: &Git<'_>,
    repo_root: &Path,
    base: &str,
    target: &Target<'_>,
    max_observed: usize,
) -> Result<Observation, Unknown> {
    let mut obs = Observation::default();
    let diff_args_head;
    let diff_args: Vec<&str> = match target {
        Target::Head(h) => {
            diff_args_head = vec![
                "diff",
                "--raw",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=none",
                "--no-abbrev",
                base,
                h,
            ];
            diff_args_head
        }
        Target::Worktree => vec![
            "diff",
            "--raw",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            "--no-abbrev",
            base,
        ],
    };
    let (diff_res, tree_res) = std::thread::scope(|s| {
        let h = s.spawn(|| match target {
            Target::Head(h) => git.run("ls-tree", &["ls-tree", "-r", "-z", "--name-only", h]),
            // `-v` tags each entry: `?` untracked, `S` skip-worktree, lowercase assume-unchanged.
            Target::Worktree => git.run(
                "ls-files",
                &[
                    "ls-files",
                    "-z",
                    "-v",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                ],
            ),
        });
        let d = git.run("diff", &diff_args);
        (
            d,
            h.join()
                .unwrap_or_else(|_| Err(Unknown("git listing thread panicked".into()))),
        )
    });
    let entries = parse_raw_diff(&diff_res?)?;
    let tree_raw = tree_res?;

    match target {
        Target::Head(_) => {
            obs.tree = nul_paths(&tree_raw)?.into_iter().collect();
        }
        Target::Worktree => {
            let mut hidden = 0usize;
            for chunk in tree_raw.split(|&b| b == 0).filter(|c| !c.is_empty()) {
                if chunk.len() < 3 || chunk[1] != b' ' {
                    return Err(Unknown("unparseable git ls-files record".into()));
                }
                let tag = chunk[0];
                let path = safe_path(&chunk[2..])?;
                if tag == b'S' || tag.is_ascii_lowercase() {
                    hidden += 1;
                }
                if tag == b'?' {
                    obs.untracked.insert(path.clone());
                    obs.files.insert(path.clone());
                }
                obs.tree.insert(path);
            }
            if hidden > 0 {
                // T3: assume-unchanged / skip-worktree entries are invisible to `git diff`.
                return Err(Unknown(format!(
                    "{hidden} index entries are marked assume-unchanged or skip-worktree, so changes to them are not observable"
                )));
            }
        }
    }

    let mut escaping = 0usize;
    for e in &entries {
        if e.dst_mode == "120000" {
            let link_target = match target {
                Target::Head(_) => {
                    let blob = git.run("cat-file", &["cat-file", "blob", &e.dst_sha])?;
                    String::from_utf8_lossy(&blob).into_owned()
                }
                Target::Worktree => read_link_target(repo_root, &e.path)?,
            };
            if symlink_escapes(&e.path, &link_target) {
                escaping += 1;
            }
        }
        obs.files.insert(e.path.clone());
    }
    for u in &obs.untracked {
        let full = repo_root.join(u);
        if std::fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink()) {
            let t = read_link_target(repo_root, u)?;
            if symlink_escapes(u, &t) {
                escaping += 1;
            }
        }
    }
    if escaping > 0 {
        // T3: writes through a link that leaves the repository are not observable.
        return Err(Unknown(format!(
            "{escaping} observed symlinks point outside the repository, so writes through them are not observable"
        )));
    }
    if obs.files.len() > max_observed {
        return Err(Unknown(format!(
            "observed {} changed paths, over the cap of {max_observed}",
            obs.files.len()
        )));
    }
    Ok(obs)
}

fn read_link_target(repo_root: &Path, rel: &str) -> Result<String, Unknown> {
    let full: PathBuf = repo_root.join(rel);
    let t = std::fs::read_link(&full)
        .map_err(|_| Unknown("could not read an observed symlink".into()))?;
    Ok(t.to_string_lossy().into_owned())
}

/// Files where a line holding `SCHEMA_VERSION` was added or removed (tracked part).
pub(crate) fn schema_line_changes(
    git: &Git<'_>,
    base: &str,
    target: &Target<'_>,
) -> Result<Vec<String>, Unknown> {
    let mut args = vec![
        "diff",
        "-a",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--name-only",
        "-z",
        "-G",
        "SCHEMA_VERSION",
        base,
    ];
    if let Target::Head(h) = target {
        args.push(h);
    }
    nul_paths(&git.run("diff -G", &args)?)
}

/// Read an untracked regular file (never following symlinks) up to `max` bytes.
pub(crate) fn read_untracked(repo_root: &Path, rel: &str, max: u64) -> Option<Vec<u8>> {
    let full = repo_root.join(rel);
    let meta = std::fs::symlink_metadata(&full).ok()?;
    if meta.file_type().is_symlink() {
        // The link's own content is its target string; it holds no source line.
        return Some(Vec::new());
    }
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let f = std::fs::File::open(&full).ok()?;
    let mut buf = Vec::new();
    f.take(max + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max {
        return None;
    }
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t3_symlink_escape_is_lexical() {
        assert!(symlink_escapes("a/link", "/etc/passwd"));
        assert!(symlink_escapes("a/link", "../../outside"));
        assert!(symlink_escapes("link", "../x"));
        assert!(symlink_escapes("a/link", "../.git/hooks"));
        assert!(!symlink_escapes("a/link", "../b/file"));
        assert!(!symlink_escapes("a/link", "sibling"));
    }

    #[test]
    fn t3_raw_diff_refuses_rename_records() {
        let raw = b":100644 100644 aaaa bbbb R100\0old\0new\0";
        assert!(parse_raw_diff(raw).is_err());
        let ok = b":100644 000000 aaaa 0000 D\0gone.rs\0:000000 100644 0000 cccc A\0new.rs\0";
        let parsed = parse_raw_diff(ok).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "gone.rs");
        assert_eq!(parsed[1].path, "new.rs");
    }

    #[test]
    fn t6_unsafe_observed_path_is_unknown_not_echoed() {
        let err = nul_paths(b"ok.rs\0bad\x1b[31m.rs\0").unwrap_err();
        assert!(!err.0.contains('\x1b'));
        assert!(!err.0.contains("bad"));
    }
}
