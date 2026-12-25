use super::cargo_deps::discover_cargo_deps_with_refused;
use super::git_numstat::{
    check_tracked_symlink_escape, is_copy_status, is_rename_status, is_single_path_status,
    parse_commit_frame_header, parse_git_ls_tree_z, COMMIT_FRAME_SENTINEL, GIT_COMMIT_FORMAT_ARG,
};
use super::{classify_module, module_for_path, CommitFrame, Coupling, ModuleSnapshot, RepoAtlas};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::process::Command;

/// Indexing profile for headless CLI commands (`scry-cli`) that do not render the 4D Voronoi
/// floor, per-commit timeline scrubbing, or close-up `file_symbols` AST cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadlessIndexMode {
    /// Latest-frame module history, co-change couplings, static Cargo deps, and HEAD presence
    /// (`loc = 1` if present in HEAD, `0` if extinct). Skips `--numstat` blob diffs, HEAD file
    /// LOC reads, `file_co_changes`, Voronoi, and `file_symbols`. Ideal for `pierce` and
    /// `query blast-radius`.
    TopologyAndHistory,
    /// Same as `TopologyAndHistory` plus HEAD-filtered `file_co_changes` for `dom check-diff`
    /// co-change omens. Skips `--numstat` blob diffs, HEAD file LOC reads, Voronoi, and
    /// `file_symbols`.
    HistoryForCheckDiff,
    /// Latest-frame module history, co-change couplings, `file_co_changes`, static Cargo deps,
    /// and exact HEAD LOC / `top_files` (read concurrently with `git log --name-status -M`).
    /// Skips `--numstat` blob diffs, intermediate frame cloning, Voronoi, and `file_symbols`.
    /// Ideal for `dom repo`.
    HistoryAndHeadLoc,
}

fn is_likely_binary_ext(path: &str) -> bool {
    let Some(ext) = path.rsplit('.').next() else {
        return false;
    };
    if ext.len() == path.len() {
        return false;
    }
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "ico"
            | "icns"
            | "ttf"
            | "otf"
            | "woff"
            | "woff2"
            | "pdf"
            | "zip"
            | "gz"
            | "tar"
            | "xz"
            | "zst"
            | "bz2"
            | "7z"
            | "wasm"
            | "bin"
            | "so"
            | "dylib"
            | "dll"
            | "exe"
            | "o"
            | "a"
            | "rlib"
            | "mp3"
            | "mp4"
            | "wav"
            | "ogg"
            | "flac"
            | "mov"
            | "avi"
            | "sqlite"
            | "db"
            | "pyc"
            | "class"
    )
}

fn parse_name_status_line(line: &str) -> Option<(Option<String>, String)> {
    let mut cols = line.split('\t');
    let status = cols.next()?;
    if status.starts_with('R') {
        let old_p = cols.next()?.trim();
        let new_p = cols.next()?.trim();
        if old_p.is_empty() || new_p.is_empty() {
            return None;
        }
        Some((Some(old_p.to_string()), new_p.to_string()))
    } else if status.starts_with('C') {
        let _old_p = cols.next()?;
        let new_p = cols.next()?.trim();
        if new_p.is_empty() {
            return None;
        }
        Some((None, new_p.to_string()))
    } else {
        let path = cols.next()?.trim();
        if path.is_empty() {
            return None;
        }
        Some((None, path.to_string()))
    }
}

/// Fast headless parser for `git log --name-status -M --reverse --format=COMMIT|%h|%at|%s`.
///
/// Produces the exact same module IDs, churn, latest-commit `touched` flags, module couplings,
/// and (when `compute_file_co_changes` is true) `file_co_changes` as `parse_git_numstat`,
/// without running blob-level `--numstat` diffs, cloning intermediate per-commit snapshots, or
/// solving the Voronoi floor.
struct RawHeadlessCommit {
    hash: String,
    timestamp: i64,
    subject: String,
    changes: Vec<(Option<String>, String)>,
}

fn parse_raw_name_status_commits(raw: &str) -> Vec<RawHeadlessCommit> {
    let strict_sentinel = raw.contains(COMMIT_FRAME_SENTINEL);
    let mut raw_commits: Vec<RawHeadlessCommit> = Vec::new();
    if raw.contains('\0') {
        let mut toks = raw.split('\0');
        while let Some(raw_tok) = toks.next() {
            let tok = raw_tok.strip_prefix('\n').unwrap_or(raw_tok);
            if tok.is_empty() {
                continue;
            }
            if let Some((hash, timestamp, subject)) =
                parse_commit_frame_header(tok, strict_sentinel)
            {
                raw_commits.push(RawHeadlessCommit {
                    hash,
                    timestamp,
                    subject,
                    changes: Vec::new(),
                });
            } else if let Some(cur) = raw_commits.last_mut() {
                let (old_opt, new_path) = if is_rename_status(tok) {
                    let Some(old_p) = toks.next() else {
                        break;
                    };
                    let Some(new_p) = toks.next() else {
                        break;
                    };
                    if old_p.is_empty() || new_p.is_empty() {
                        continue;
                    }
                    (Some(old_p.to_string()), new_p.to_string())
                } else if is_copy_status(tok) {
                    let Some(_old_p) = toks.next() else {
                        break;
                    };
                    let Some(new_p) = toks.next() else {
                        break;
                    };
                    if new_p.is_empty() {
                        continue;
                    }
                    (None, new_p.to_string())
                } else if is_single_path_status(tok) {
                    let Some(path) = toks.next() else {
                        break;
                    };
                    if path.is_empty() {
                        continue;
                    }
                    (None, path.to_string())
                } else {
                    // Fail closed on unexpected NUL tokens without consuming the next token.
                    continue;
                };
                if new_path.ends_with("Cargo.lock")
                    || new_path.ends_with("package-lock.json")
                    || is_likely_binary_ext(&new_path)
                {
                    continue;
                }
                cur.changes.push((old_opt, new_path));
            }
        }
    } else {
        for line in raw.lines() {
            if let Some((hash, timestamp, subject)) =
                parse_commit_frame_header(line, strict_sentinel)
            {
                raw_commits.push(RawHeadlessCommit {
                    hash,
                    timestamp,
                    subject,
                    changes: Vec::new(),
                });
            } else if let Some(cur) = raw_commits.last_mut() {
                if line.is_empty() {
                    continue;
                }
                let Some((old_opt, new_path)) = parse_name_status_line(line) else {
                    continue;
                };
                if new_path.ends_with("Cargo.lock")
                    || new_path.ends_with("package-lock.json")
                    || is_likely_binary_ext(&new_path)
                {
                    continue;
                }
                cur.changes.push((old_opt, new_path));
            }
        }
    }
    raw_commits
}

pub fn parse_git_name_status_headless(
    name: &str,
    path: &str,
    raw: &str,
    compute_file_co_changes: bool,
) -> RepoAtlas {
    let raw_commits = parse_raw_name_status_commits(raw);
    build_headless_atlas_from_commits(name, path, raw_commits, compute_file_co_changes)
}

fn build_headless_atlas_from_commits(
    name: &str,
    path: &str,
    mut raw_commits: Vec<RawHeadlessCommit>,
    compute_file_co_changes: bool,
) -> RepoAtlas {
    if raw_commits.is_empty() {
        return RepoAtlas {
            name: name.to_string(),
            path: path.to_string(),
            frames: Vec::new(),
            static_deps: Vec::new(),
            file_symbols: HashMap::new(),
            file_co_changes: Vec::new(),
            voronoi_cells: Vec::new(),
            refused_files: Vec::new(),
        };
    }

    // Resolve renames in a single O(total_changes) backward pass using simultaneous per-commit
    // snapshots, identical to `parse_git_numstat`, so multi-way swaps never collapse.
    let mut final_of: HashMap<String, String> = HashMap::new();
    for c in raw_commits.iter_mut().rev() {
        let mut commit_renames: Vec<(String, String)> = Vec::new();
        for (old_opt, new_path) in &mut c.changes {
            if let Some(old_p) = old_opt.as_ref() {
                if old_p != new_path {
                    commit_renames.push((old_p.clone(), new_path.clone()));
                }
            }
            if let Some(mapped) = final_of.get(new_path.as_str()) {
                *new_path = mapped.clone();
            }
        }
        if !commit_renames.is_empty() {
            let updates: Vec<(String, String)> = commit_renames
                .into_iter()
                .map(|(old_p, new_p)| {
                    let dest = final_of.get(new_p.as_str()).cloned().unwrap_or(new_p);
                    (old_p, dest)
                })
                .collect();
            for (old_p, dest) in updates {
                if old_p == dest {
                    final_of.remove(&old_p);
                } else {
                    final_of.insert(old_p, dest);
                }
            }
        }
    }

    // Assign stable IDs to every canonical module in chronological first-seen order.
    let mut mod_ids: HashMap<String, usize> = HashMap::new();
    let mut id_to_name: Vec<String> = Vec::new();
    for c in &raw_commits {
        for (_, canonical) in &c.changes {
            let m = module_for_path(canonical);
            if !mod_ids.contains_key(&m) {
                let id = id_to_name.len();
                mod_ids.insert(m.clone(), id);
                id_to_name.push(m);
            }
        }
    }

    let total_commits = raw_commits.len();
    let mut mod_churn: Vec<u32> = vec![0; id_to_name.len()];
    let mut pair_weights: HashMap<(usize, usize), u32> = HashMap::new();
    let mut file_ids: HashMap<String, u32> = HashMap::new();
    let mut id_to_file: Vec<String> = Vec::new();
    let mut file_pair_weights: HashMap<(u32, u32), u32> = HashMap::new();
    let mut touched_in_last: HashSet<usize> = HashSet::new();
    let mut frames: Vec<CommitFrame> = Vec::with_capacity(total_commits);

    for (idx, c) in raw_commits.into_iter().enumerate() {
        let is_last = idx + 1 == total_commits;
        let mut touched_ids: Vec<usize> = Vec::new();
        let mut touched_file_ids: Vec<u32> = Vec::new();

        for (_, canonical) in c.changes {
            let mid = mod_ids[&module_for_path(&canonical)];
            touched_ids.push(mid);
            if compute_file_co_changes {
                let fid = if let Some(&existing) = file_ids.get(&canonical) {
                    existing
                } else {
                    let next = id_to_file.len() as u32;
                    id_to_file.push(canonical.clone());
                    file_ids.insert(canonical, next);
                    next
                };
                touched_file_ids.push(fid);
            }
        }

        if compute_file_co_changes {
            touched_file_ids.sort_unstable();
            touched_file_ids.dedup();
            if touched_file_ids.len() <= 40 {
                for i in 0..touched_file_ids.len() {
                    let a = touched_file_ids[i];
                    for &b in &touched_file_ids[(i + 1)..] {
                        let e = file_pair_weights.entry((a, b)).or_insert(0);
                        *e = e.saturating_add(1);
                    }
                }
            }
        }

        touched_ids.sort_unstable();
        touched_ids.dedup();
        for &mid in &touched_ids {
            mod_churn[mid] = mod_churn[mid].saturating_add(1);
            if is_last {
                touched_in_last.insert(mid);
            }
        }
        for i in 0..touched_ids.len() {
            for j in (i + 1)..touched_ids.len() {
                let key = (touched_ids[i], touched_ids[j]);
                let e = pair_weights.entry(key).or_insert(0);
                *e = e.saturating_add(1);
            }
        }

        if !is_last {
            frames.push(CommitFrame {
                index: idx,
                hash: c.hash,
                timestamp: c.timestamp,
                subject: c.subject,
                total_loc: 0,
                added: 0,
                deleted: 0,
                modules: Vec::new(),
                couplings: Vec::new(),
            });
        } else {
            let modules: Vec<ModuleSnapshot> = id_to_name
                .iter()
                .enumerate()
                .map(|(mid, mname)| ModuleSnapshot {
                    id: mid,
                    name: mname.clone(),
                    kind: classify_module(mname),
                    loc: 0,
                    files: 0,
                    churn: mod_churn[mid],
                    delta_in_commit: 0,
                    touched: touched_in_last.contains(&mid),
                    top_files: Vec::new(),
                })
                .collect();

            let mut couplings: Vec<Coupling> = pair_weights
                .iter()
                .filter(|(_, &w)| w >= 2)
                .map(|(&(a, b), &weight)| Coupling { a, b, weight })
                .collect();
            couplings.sort_by(|x, y| {
                y.weight
                    .cmp(&x.weight)
                    .then_with(|| id_to_name[x.a].cmp(&id_to_name[y.a]))
                    .then_with(|| id_to_name[x.b].cmp(&id_to_name[y.b]))
            });
            couplings.truncate(24);

            frames.push(CommitFrame {
                index: idx,
                hash: c.hash,
                timestamp: c.timestamp,
                subject: c.subject,
                total_loc: 0,
                added: 0,
                deleted: 0,
                modules,
                couplings,
            });
        }
    }

    let mut file_co_changes: Vec<(String, String, u32)> = if compute_file_co_changes {
        let mut v: Vec<(String, String, u32)> = file_pair_weights
            .into_iter()
            .filter(|(_, w)| *w >= 2)
            .map(|((a, b), w)| {
                let fa = &id_to_file[a as usize];
                let fb = &id_to_file[b as usize];
                if fa <= fb {
                    (fa.clone(), fb.clone(), w)
                } else {
                    (fb.clone(), fa.clone(), w)
                }
            })
            .collect();
        v.sort_by(|x, y| {
            y.2.cmp(&x.2)
                .then_with(|| x.0.cmp(&y.0))
                .then_with(|| x.1.cmp(&y.1))
        });
        v.truncate(500);
        v
    } else {
        Vec::new()
    };
    file_co_changes.shrink_to_fit();

    RepoAtlas {
        name: name.to_string(),
        path: path.to_string(),
        frames,
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes,
        voronoi_cells: Vec::new(),
        refused_files: Vec::new(),
    }
}

/// Fetch commit history with `-c core.quotepath=false`, `-M`, and `-z`, parallelizing
/// `git diff-tree --stdin` round-robin across worker processes for larger histories so
/// clustered bulk-rename commits execute concurrently while preserving 100% identical
/// chronological commit order and rename detection.
fn fetch_git_name_status_commits(
    repo_path: &Path,
    max_commits: usize,
) -> Result<Vec<RawHeadlessCommit>, String> {
    let limit = format!("-n{}", max_commits.max(1));
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 12);

    // Pre-spawn `git diff-tree --stdin` workers concurrently with `git rev-list` so process
    // fork/exec and git startup overlap with rev-list traversal.
    let prespawn = max_commits >= 16;
    let (rev_res, mut prespawned) = if prespawn {
        use std::process::Stdio;
        let rev_child = Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .args(["rev-list", &limit, "--reverse", "HEAD"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut children = Vec::with_capacity(workers);
        for _ in 0..workers {
            let child = Command::new("git")
                .arg("-C")
                .arg(repo_path)
                .args([
                    "-c",
                    "core.quotepath=false",
                    "diff-tree",
                    "--stdin",
                    "--always",
                    "--root",
                    "-r",
                    "--name-status",
                    "-M",
                    "-z",
                    "--abbrev=7",
                    GIT_COMMIT_FORMAT_ARG,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok();
            children.push(child);
        }
        let rev_out = rev_child
            .and_then(|c| c.wait_with_output())
            .map_err(|e| format!("failed to run git rev-list: {e}"));
        (rev_out, children)
    } else {
        let rev_out = Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .args(["rev-list", &limit, "--reverse", "HEAD"])
            .output()
            .map_err(|e| format!("failed to run git rev-list: {e}"));
        (rev_out, Vec::new())
    };

    let cleanup_prespawned = |children: &mut Vec<Option<std::process::Child>>| {
        for mut child in children.drain(..).flatten() {
            drop(child.stdin.take());
            let _ = child.wait();
        }
    };

    let rev_out = match rev_res {
        Ok(o) => o,
        Err(e) => {
            cleanup_prespawned(&mut prespawned);
            return Err(e);
        }
    };
    if !rev_out.status.success() {
        cleanup_prespawned(&mut prespawned);
        let err = String::from_utf8_lossy(&rev_out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git rev-list exited with {}", rev_out.status)
        } else {
            err
        });
    }
    let shas: Vec<&str> = std::str::from_utf8(&rev_out.stdout)
        .unwrap_or("")
        .lines()
        .filter(|s| !s.is_empty())
        .collect();
    if shas.is_empty() {
        cleanup_prespawned(&mut prespawned);
        return Ok(Vec::new());
    }

    if shas.len() >= 16 && prespawned.len() == workers {
        let mut buckets: Vec<Vec<&str>> = vec![Vec::new(); workers];
        for (idx, &sha) in shas.iter().enumerate() {
            buckets[idx % workers].push(sha);
        }
        let bucket_results: Vec<Option<Vec<RawHeadlessCommit>>> = std::thread::scope(|s| {
            let handles: Vec<_> = buckets
                .iter()
                .zip(prespawned.drain(..))
                .map(|(bucket, child_opt)| {
                    s.spawn(move || -> Option<Vec<RawHeadlessCommit>> {
                        let mut child = child_opt?;
                        if bucket.is_empty() {
                            drop(child.stdin.take());
                            let _ = child.wait();
                            return Some(Vec::new());
                        }
                        use std::io::Write;
                        if let Some(mut stdin) = child.stdin.take() {
                            let mut payload = String::with_capacity(bucket.len() * 41);
                            for sha in bucket {
                                payload.push_str(sha);
                                payload.push('\n');
                            }
                            stdin.write_all(payload.as_bytes()).ok()?;
                        }
                        let out = child.wait_with_output().ok()?;
                        if !out.status.success() {
                            return None;
                        }
                        let raw = String::from_utf8_lossy(&out.stdout);
                        let parsed = parse_raw_name_status_commits(&raw);
                        if parsed.len() == bucket.len() {
                            Some(parsed)
                        } else {
                            None
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().ok().flatten())
                .collect()
        });

        if bucket_results.iter().all(Option::is_some) {
            let mut ordered: Vec<Option<RawHeadlessCommit>> =
                (0..shas.len()).map(|_| None).collect();
            for (w, opt_vec) in bucket_results.into_iter().enumerate() {
                if let Some(vec) = opt_vec {
                    for (j, commit) in vec.into_iter().enumerate() {
                        let slot = j * workers + w;
                        if slot < ordered.len() {
                            ordered[slot] = Some(commit);
                        }
                    }
                }
            }
            if ordered.iter().all(Option::is_some) {
                return Ok(ordered.into_iter().flatten().collect());
            }
        }
    } else {
        cleanup_prespawned(&mut prespawned);
    }

    // Fallback for tiny repos (<16 commits) or unexpected diff-tree mismatch.
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args([
            "-c",
            "core.quotepath=false",
            "log",
            &limit,
            "--name-status",
            "-M",
            "-z",
            "--reverse",
            GIT_COMMIT_FORMAT_ARG,
        ])
        .output()
        .map_err(|e| format!("failed to run git log: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git log exited with {}", out.status)
        } else {
            err
        });
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    Ok(parse_raw_name_status_commits(&raw))
}

/// Fast headless Git repository indexer for `scry-cli`.
///
/// Runs parallel round-robin `git diff-tree --stdin --name-status -M` (avoiding single-threaded
/// blob-level rename bottlenecks), `git rev-parse` with `discover_cargo_deps`, and
/// `git ls-tree HEAD` (with optional HEAD LOC counting) concurrently via `std::thread::scope`.
pub fn index_git_repo_headless(
    repo_path: &Path,
    max_commits: usize,
    mode: HeadlessIndexMode,
) -> Result<RepoAtlas, String> {
    let need_head_loc = mode == HeadlessIndexMode::HistoryAndHeadLoc;
    let need_file_co_changes = mode != HeadlessIndexMode::TopologyAndHistory;

    type HeadLocMap = HashMap<String, Vec<(String, i64)>>;

    let canon_root = repo_path.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize repository root `{}`: {e}",
            repo_path.display()
        )
    })?;
    let canon_root_ref = canon_root.as_path();

    let (commits_res, (static_deps, mut refused_files), head_data) = std::thread::scope(|s| {
        let h_deps = s.spawn(|| {
            let deps_root = if repo_path.join(".git").exists() {
                repo_path.to_path_buf()
            } else {
                Command::new("git")
                    .arg("-C")
                    .arg(repo_path)
                    .args(["rev-parse", "--show-toplevel"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| std::path::PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| repo_path.to_path_buf())
            };
            discover_cargo_deps_with_refused(&deps_root)
        });

        type HeadLocWithRefused = (HeadLocMap, Vec<(String, String)>);
        type HeadTreeScan = (HashSet<String>, Option<HeadLocWithRefused>);

        let h_ls =
            s.spawn(|| -> Option<HeadTreeScan> {
                if mode == HeadlessIndexMode::HistoryForCheckDiff {
                    return None;
                }
                let ls_out = Command::new("git")
                    .arg("-C")
                    .arg(repo_path)
                    .args(["-c", "core.quotepath=false", "ls-tree", "-r", "-z", "HEAD"])
                    .output()
                    .ok()?;
                if !ls_out.status.success() {
                    return None;
                }
                let head_tree = parse_git_ls_tree_z(&ls_out.stdout);
                let loc_map = if need_head_loc {
                    let mut by_mod: HeadLocMap = HashMap::new();
                    let mut loc_refused: Vec<(String, String)> = Vec::new();
                    let symlinks_ref = &head_tree.symlinks;
                    let submodules_ref = &head_tree.submodules;
                    let candidates: Vec<&str> = head_tree
                        .all_files
                        .iter()
                        .map(String::as_str)
                        .filter(|p| !p.ends_with("Cargo.lock") && !p.ends_with("package-lock.json"))
                        .collect();
                    let loc_workers = 4usize.min(candidates.len().max(1));
                    let chunk_size = candidates.len().div_ceil(loc_workers).max(1);
                    let partials: Vec<(HeadLocMap, Vec<(String, String)>)> =
                        std::thread::scope(|ls| {
                            let handles: Vec<_> = candidates
                                .chunks(chunk_size)
                                .map(|chunk| {
                                    ls.spawn(move || {
                                        let mut local: HeadLocMap = HashMap::new();
                                        let mut local_refused: Vec<(String, String)> = Vec::new();
                                        for &p in chunk {
                                            if submodules_ref.contains(p) {
                                                continue;
                                            }
                                            if symlinks_ref.contains(p) {
                                                if let Some(reason) =
                                                    check_tracked_symlink_escape(canon_root_ref, p)
                                                {
                                                    local_refused.push((p.to_string(), reason));
                                                }
                                                continue;
                                            }
                                            let bytes = match crate::safe_fs::read_confined_regular_bytes_checked(
                                                canon_root_ref,
                                                Path::new(p),
                                                crate::cloister::MAX_INPUT_BYTES,
                                            ) {
                                                Ok(b) => b,
                                                Err(crate::safe_fs::ConfinedReadError::NotFound(_)) => continue,
                                                Err(crate::safe_fs::ConfinedReadError::Refused(reason)) => {
                                                    local_refused.push((p.to_string(), reason));
                                                    continue;
                                                }
                                            };
                                            if bytes.contains(&0) {
                                                continue;
                                            }
                                            let lines = bytes
                                                .iter()
                                                .filter(|&&b| b == b'\n')
                                                .count()
                                                as i64;
                                            local
                                                .entry(module_for_path(p))
                                                .or_default()
                                                .push((p.to_string(), lines.max(1)));
                                        }
                                        (local, local_refused)
                                    })
                                })
                                .collect();
                            handles.into_iter().filter_map(|h| h.join().ok()).collect()
                        });
                    for (partial, mut part_refused) in partials {
                        for (m, mut entries) in partial {
                            by_mod.entry(m).or_default().append(&mut entries);
                        }
                        loc_refused.append(&mut part_refused);
                    }
                    Some((by_mod, loc_refused))
                } else {
                    None
                };
                Some((head_tree.all_files, loc_map))
            });

        let commits = fetch_git_name_status_commits(repo_path, max_commits);

        (
            commits,
            h_deps.join().unwrap_or_default(),
            h_ls.join().ok().flatten(),
        )
    });

    let raw_commits = commits_res?;
    let name = canon_root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| repo_path.display().to_string());

    let mut atlas = build_headless_atlas_from_commits(
        &name,
        &repo_path.display().to_string(),
        raw_commits,
        need_file_co_changes,
    );
    if atlas.frames.is_empty() {
        return Err("no commits found in repository".into());
    }
    atlas.static_deps = static_deps;

    if let Some((head_files, loc_map_opt)) = head_data {
        if let Some(latest) = atlas.frames.last_mut() {
            if let Some((mut by_mod, mut loc_refused)) = loc_map_opt {
                refused_files.append(&mut loc_refused);
                let mut total_loc = 0_i64;
                for m in &mut latest.modules {
                    if let Some(mut sorted) = by_mod.remove(&m.name) {
                        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        m.files = sorted.len() as u32;
                        m.loc = sorted.iter().map(|(_, l)| *l).sum();
                        sorted.truncate(24);
                        m.top_files = sorted;
                    } else {
                        m.loc = 0;
                        m.files = 0;
                        m.top_files.clear();
                    }
                    total_loc += m.loc;
                }
                latest.total_loc = total_loc;
            } else {
                // Lightweight HEAD presence check (no file reads): mark modules with any
                // non-lockfile, non-binary HEAD file as alive (`loc > 0`).
                let mut files_by_mod: HashMap<String, u32> = HashMap::new();
                for p in &head_files {
                    if !p.ends_with("Cargo.lock")
                        && !p.ends_with("package-lock.json")
                        && !is_likely_binary_ext(p)
                    {
                        *files_by_mod.entry(module_for_path(p)).or_insert(0) += 1;
                    }
                }
                for m in &mut latest.modules {
                    if let Some(&cnt) = files_by_mod.get(&m.name) {
                        m.files = cnt;
                        m.loc = cnt as i64;
                    } else {
                        m.files = 0;
                        m.loc = 0;
                    }
                }
            }
        }
        if need_file_co_changes {
            atlas
                .file_co_changes
                .retain(|(a, b, _)| head_files.contains(a) && head_files.contains(b));
        }
    }

    refused_files.sort();
    refused_files.dedup();
    atlas.refused_files = refused_files;
    Ok(atlas)
}

/// Ultra-lightweight dependency-only `RepoAtlas` builder (zero `git log`, zero HEAD file reads,
/// zero Voronoi, zero `file_symbols`). Uses only `git rev-parse --show-toplevel`,
/// `git ls-tree -r --name-only HEAD`, and `discover_cargo_deps`.
///
/// Ideal for pure static dependency traversals like `scry-cli fathom`.
pub fn index_git_repo_deps_only(repo_path: &Path) -> Result<RepoAtlas, String> {
    let ((static_deps, refused_files), ls_res) = std::thread::scope(|s| {
        let h_deps = s.spawn(|| {
            let deps_root = Command::new("git")
                .arg("-C")
                .arg(repo_path)
                .args(["rev-parse", "--show-toplevel"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| std::path::PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| repo_path.to_path_buf());
            discover_cargo_deps_with_refused(&deps_root)
        });
        let ls_out = Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .args([
                "-c",
                "core.quotepath=false",
                "ls-tree",
                "-r",
                "-z",
                "--name-only",
                "HEAD",
            ])
            .output();
        (h_deps.join().unwrap_or_default(), ls_out)
    });

    let ls_out = ls_res.map_err(|e| format!("failed to run git ls-tree: {e}"))?;
    if !ls_out.status.success() {
        let err = String::from_utf8_lossy(&ls_out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git ls-tree exited with {}", ls_out.status)
        } else {
            err
        });
    }

    let mut mod_counts: BTreeMap<String, u32> = BTreeMap::new();
    for raw_entry in ls_out.stdout.split(|&b| b == 0) {
        if raw_entry.is_empty() {
            continue;
        }
        let p = String::from_utf8_lossy(raw_entry);
        if p.ends_with("Cargo.lock") || p.ends_with("package-lock.json") {
            continue;
        }
        *mod_counts.entry(module_for_path(&p)).or_insert(0) += 1;
    }
    for (from, to) in &static_deps {
        mod_counts.entry(from.clone()).or_insert(1);
        mod_counts.entry(to.clone()).or_insert(1);
    }

    let modules: Vec<ModuleSnapshot> = mod_counts
        .into_iter()
        .enumerate()
        .map(|(id, (mname, files))| ModuleSnapshot {
            id,
            kind: classify_module(&mname),
            name: mname,
            loc: files.max(1) as i64,
            files,
            churn: 0,
            delta_in_commit: 0,
            touched: false,
            top_files: Vec::new(),
        })
        .collect();

    let name = repo_path
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| repo_path.display().to_string());

    let frame = CommitFrame {
        index: 0,
        hash: "HEAD".to_string(),
        timestamp: 0,
        subject: String::new(),
        total_loc: modules.iter().map(|m| m.loc).sum(),
        added: 0,
        deleted: 0,
        modules,
        couplings: Vec::new(),
    };

    Ok(RepoAtlas {
        name,
        path: repo_path.display().to_string(),
        frames: vec![frame],
        static_deps,
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: Vec::new(),
        refused_files,
    })
}
