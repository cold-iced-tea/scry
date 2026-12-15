//! Cross-check scry's parse against `git apply --numstat` (threat T6).
//!
//! scry must never read a diff more loosely than the tools that apply it. When `git` is on
//! PATH, the diff is fed to `git apply --numstat -z` (read-only: no `--apply`, no `--index`,
//! run with `GIT_DIR` pointing nowhere so no repository is found or touched) and git's per-file
//! paths and added/removed counts are compared with scry's own. Any disagreement, or git
//! refusing the diff, is an abstention (`parse_disagrees_with_git`). Without git the check is
//! skipped and the skip is recorded as an advisory finding (`git_crosscheck_skipped`).

use super::contract::Finding;
use super::diff::{Deadline, ParsedDiff};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const RULE_DISAGREES: &str = "parse_disagrees_with_git";
pub const RULE_SKIPPED: &str = "git_crosscheck_skipped";

/// One `git apply --numstat -z` record: `None` counts are git's `-` (binary).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NumstatEntry {
    added: Option<usize>,
    removed: Option<usize>,
    path: String,
}

fn parse_numstat_z(out: &[u8]) -> Option<Vec<NumstatEntry>> {
    let mut v = Vec::new();
    for rec in out.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(rec);
        let mut parts = text.splitn(3, '\t');
        let a = parts.next()?;
        let r = parts.next()?;
        let path = parts.next()?.to_string();
        let num = |s: &str| -> Option<Option<usize>> {
            if s == "-" {
                Some(None)
            } else {
                s.parse::<usize>().ok().map(Some)
            }
        };
        v.push(NumstatEntry {
            added: num(a)?,
            removed: num(r)?,
            path,
        });
    }
    Some(v)
}

fn scry_entries(parsed: &ParsedDiff) -> Vec<NumstatEntry> {
    parsed
        .files
        .iter()
        .map(|f| {
            let (a, r) = f.line_counts();
            let (added, removed) = if f.binary { (None, None) } else { (Some(a), Some(r)) };
            NumstatEntry {
                added,
                removed,
                path: f
                    .new_path
                    .clone()
                    .or_else(|| f.old_path.clone())
                    .unwrap_or_default(),
            }
        })
        .collect()
}

enum GitRun {
    /// git exited 0 with this stdout.
    Ok(Vec<u8>),
    /// git ran and refused the diff.
    Refused,
    /// git could not be started (not on PATH).
    Missing,
    Timeout,
}

fn run_git_numstat(program: &str, diff_text: &str, deadline: &Deadline) -> GitRun {
    let child = Command::new(program)
        .args(["apply", "--numstat", "-z", "-"])
        .current_dir(std::path::Path::new("/"))
        // No repository: git apply then behaves like `patch` and reads nothing but stdin.
        .env("GIT_DIR", "/nonexistent/scry-no-repository")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(_) => return GitRun::Missing,
    };
    let mut stdin = child.stdin.take();
    let input = diff_text.as_bytes().to_vec();
    let writer = std::thread::spawn(move || {
        if let Some(s) = stdin.as_mut() {
            // git may stop reading early when it refuses the diff; a broken pipe is fine.
            let _ = s.write_all(&input);
        }
        drop(stdin);
    });
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {}
            Err(_) => break None,
        }
        if deadline.expired() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            let _ = reader.join();
            return GitRun::Timeout;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let _ = writer.join();
    let out = reader.join().unwrap_or_default();
    match status {
        Some(st) if st.success() => GitRun::Ok(out),
        _ => GitRun::Refused,
    }
}

/// Compare scry's parse with git's. Returns the findings to add (none when they agree).
pub fn cross_check(
    diff_text: &str,
    parsed: &ParsedDiff,
    git: Option<&str>,
    deadline: &Deadline,
) -> Vec<Finding> {
    let skipped = |why: &str| {
        vec![Finding::advisory("", 0, RULE_SKIPPED, why)]
    };
    let Some(program) = git else {
        return skipped("git cross-check disabled; the parse was not compared with git apply");
    };
    let disagree = |why: &str| vec![Finding::abstain("", 0, RULE_DISAGREES, why)];
    match run_git_numstat(program, diff_text, deadline) {
        GitRun::Missing => {
            skipped("git not found on PATH; the parse was not compared with git apply")
        }
        GitRun::Timeout => vec![Finding::abstain(
            "",
            0,
            "timeout",
            "time budget exhausted before the diff was fully scanned",
        )],
        GitRun::Refused => disagree("git apply refuses this diff; scry's reading cannot be trusted"),
        GitRun::Ok(out) => {
            let Some(theirs) = parse_numstat_z(&out) else {
                return disagree("git apply --numstat output could not be read");
            };
            let ours = scry_entries(parsed);
            if theirs.len() != ours.len() {
                return disagree("git apply sees a different number of files than scry");
            }
            for (t, o) in theirs.iter().zip(&ours) {
                if t.path != o.path {
                    return vec![Finding::abstain(
                        &o.path,
                        0,
                        RULE_DISAGREES,
                        "git apply patches a different path than scry read",
                    )];
                }
                if t.added != o.added || t.removed != o.removed {
                    return vec![Finding::abstain(
                        &o.path,
                        0,
                        RULE_DISAGREES,
                        "git apply counts different added or removed lines than scry",
                    )];
                }
            }
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numstat_z_records_parse() {
        let v = parse_numstat_z(b"1\t0\tsrc/a b.rs\0-\t-\tlogo.png\0").unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].path, "src/a b.rs");
        assert_eq!(v[1].added, None);
        assert!(parse_numstat_z(b"x\t0\tp\0").is_none());
    }
}
