use super::cargo_deps::discover_cargo_deps_with_refused;
use super::{classify_module, module_for_path, CommitFrame, Coupling, ModuleSnapshot, RepoAtlas};
use crate::voronoi::{seed_sites_hilbert, solve_voronoi_level};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::process::Command;

/// Unambiguous NUL-safe commit frame sentinel (ASCII RS + marker + ASCII US) used by all
/// `git log` / `git diff-tree` invocations so filenames starting with `COMMIT|` cannot forge
/// commit boundaries.
pub(super) const COMMIT_FRAME_SENTINEL: &str = "\x1eSCRY_COMMIT\x1f";
pub(super) const GIT_COMMIT_FORMAT_ARG: &str = "--format=%x1eSCRY_COMMIT%x1f%h%x1f%at%x1f%s";

pub(super) fn parse_commit_frame_header(
    tok: &str,
    strict_sentinel: bool,
) -> Option<(String, i64, String)> {
    if let Some(rest) = tok.strip_prefix(COMMIT_FRAME_SENTINEL) {
        let mut parts = rest.splitn(3, '\x1f');
        let hash = parts.next().unwrap_or("").to_string();
        let timestamp = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let subject = parts.next().unwrap_or("").to_string();
        return Some((hash, timestamp, subject));
    }
    if !strict_sentinel {
        if let Some(rest) = tok.strip_prefix("COMMIT|") {
            let mut parts = rest.splitn(3, '|');
            let hash = parts.next().unwrap_or("").to_string();
            let timestamp = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let subject = parts.next().unwrap_or("").to_string();
            return Some((hash, timestamp, subject));
        }
    }
    None
}

pub(super) fn is_rename_status(tok: &str) -> bool {
    let b = tok.as_bytes();
    (2..=4).contains(&b.len()) && b[0] == b'R' && b[1..].iter().all(|c| c.is_ascii_digit())
}

pub(super) fn is_copy_status(tok: &str) -> bool {
    let b = tok.as_bytes();
    (2..=4).contains(&b.len()) && b[0] == b'C' && b[1..].iter().all(|c| c.is_ascii_digit())
}

pub(super) fn is_single_path_status(tok: &str) -> bool {
    matches!(tok, "A" | "M" | "D" | "T" | "U" | "X" | "B")
}

/// Parse git `--numstat -M` path specs (non-NUL legacy mode only; `-z` mode supplies exact
/// NUL-delimited old/new paths directly without heuristic splitting):
/// - `old/path.rs => new/path.rs`
/// - `prefix/{old => new}/suffix.rs` (including empty side `{ => crates/x}/src/a.rs`)
/// - plain `path/to/file.rs`
fn parse_numstat_rename(raw: &str) -> (Option<String>, String) {
    if let (Some(lbrace), Some(rbrace)) = (raw.find('{'), raw.rfind('}')) {
        if lbrace < rbrace {
            let prefix = &raw[..lbrace];
            let suffix = &raw[rbrace + 1..];
            let inside = &raw[lbrace + 1..rbrace];
            let valid_boundaries = (prefix.is_empty() || prefix.ends_with('/'))
                && (suffix.is_empty() || suffix.starts_with('/'));
            if valid_boundaries
                && !inside.contains('{')
                && !inside.contains('}')
                && inside.matches(" => ").count() == 1
            {
                if let Some((old_mid, new_mid)) = inside.split_once(" => ") {
                    if old_mid != new_mid && (!old_mid.is_empty() || !new_mid.is_empty()) {
                        let join = |mid: &str| {
                            let s = format!("{prefix}{mid}{suffix}");
                            s.replace("//", "/").trim_start_matches('/').to_string()
                        };
                        return (Some(join(old_mid)), join(new_mid));
                    }
                }
            }
        }
    }
    if !raw.contains('{') && !raw.contains('}') && raw.matches(" => ").count() == 1 {
        if let Some((old_p, new_p)) = raw.split_once(" => ") {
            let old_t = old_p.trim();
            let new_t = new_p.trim();
            if !old_t.is_empty() && !new_t.is_empty() && old_t != new_t {
                return (Some(old_t.to_string()), new_t.to_string());
            }
        }
    }
    (None, raw.to_string())
}

/// Parse `git log --numstat -M --reverse --format=...` output into a 4D `RepoAtlas`.
pub fn parse_git_numstat(name: &str, path: &str, raw: &str) -> RepoAtlas {
    struct RawCommit {
        hash: String,
        timestamp: i64,
        subject: String,
        changes: Vec<(Option<String>, String, i64, i64)>,
    }

    let strict_sentinel = raw.contains(COMMIT_FRAME_SENTINEL);
    let mut raw_commits: Vec<RawCommit> = Vec::new();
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
                raw_commits.push(RawCommit {
                    hash,
                    timestamp,
                    subject,
                    changes: Vec::new(),
                });
            } else if let Some(cur) = raw_commits.last_mut() {
                let mut cols = tok.splitn(3, '\t');
                let (Some(a), Some(d), Some(file)) = (cols.next(), cols.next(), cols.next()) else {
                    continue;
                };
                let is_binary = a == "-" && d == "-";
                let parsed_counts = if is_binary {
                    None
                } else {
                    match (a.parse::<u64>(), d.parse::<u64>()) {
                        (Ok(av), Ok(dv)) => match (i64::try_from(av), i64::try_from(dv)) {
                            (Ok(ai), Ok(di)) => Some((ai, di)),
                            _ => None,
                        },
                        _ => None,
                    }
                };
                if !is_binary && parsed_counts.is_none() {
                    // Invalid/negative/overflowing numstat token: fail closed without consuming
                    // any subsequent NUL tokens.
                    continue;
                }
                let (old_opt, new_path) = if file.is_empty() {
                    let Some(old_p) = toks.next() else {
                        break;
                    };
                    let Some(new_p) = toks.next() else {
                        break;
                    };
                    (Some(old_p.to_string()), new_p.to_string())
                } else {
                    (None, file.to_string())
                };
                let Some((added, deleted)) = parsed_counts else {
                    continue;
                };
                if new_path.ends_with("Cargo.lock") || new_path.ends_with("package-lock.json") {
                    continue;
                }
                cur.changes.push((old_opt, new_path, added, deleted));
            }
        }
    } else {
        for line in raw.lines() {
            if let Some((hash, timestamp, subject)) =
                parse_commit_frame_header(line, strict_sentinel)
            {
                raw_commits.push(RawCommit {
                    hash,
                    timestamp,
                    subject,
                    changes: Vec::new(),
                });
            } else if let Some(cur) = raw_commits.last_mut() {
                let mut cols = line.split('\t');
                let (Some(a), Some(d), Some(file)) = (cols.next(), cols.next(), cols.next()) else {
                    continue;
                };
                // Skip binary files (`-\t-\t...`) and reject negative or overflowing deltas.
                let (Ok(added_u), Ok(deleted_u)) = (a.parse::<u64>(), d.parse::<u64>()) else {
                    continue;
                };
                let (Ok(added), Ok(deleted)) = (i64::try_from(added_u), i64::try_from(deleted_u))
                else {
                    continue;
                };
                let (old_opt, new_path) = parse_numstat_rename(file);
                // Skip lockfiles so LOC reflects real source/docs.
                if new_path.ends_with("Cargo.lock") || new_path.ends_with("package-lock.json") {
                    continue;
                }
                cur.changes.push((old_opt, new_path, added, deleted));
            }
        }
    }

    // Resolve renames in a single O(total_changes) backward pass using simultaneous per-commit
    // snapshots so multi-way swaps (e.g. `a->b, b->c, c->a` or `a->tmp, b->a, tmp->b`) never
    // collapse and pre-split churn folds accurately into the final HEAD path.
    let mut final_of: HashMap<String, String> = HashMap::new();
    for c in raw_commits.iter_mut().rev() {
        let mut commit_renames: Vec<(String, String)> = Vec::new();
        for (old_opt, new_path, _, _) in &mut c.changes {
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

    // Assign stable IDs to every canonical module encountered across history.
    let mut mod_ids: BTreeMap<String, usize> = BTreeMap::new();
    for c in &raw_commits {
        for (_, canonical, _, _) in &c.changes {
            let m = module_for_path(canonical);
            if !mod_ids.contains_key(&m) {
                let id = mod_ids.len();
                mod_ids.insert(m, id);
            }
        }
    }
    let id_to_name: Vec<String> = {
        let mut v = vec![String::new(); mod_ids.len()];
        for (k, id) in &mod_ids {
            v[*id] = k.clone();
        }
        v
    };

    let mut file_loc: HashMap<String, i64> = HashMap::new();
    let mut mod_churn: Vec<u32> = vec![0; id_to_name.len()];
    let mut pair_weights: HashMap<(usize, usize), u32> = HashMap::new();
    let mut file_pair_weights: HashMap<(String, String), u32> = HashMap::new();
    let mut frames: Vec<CommitFrame> = Vec::with_capacity(raw_commits.len());

    for (idx, c) in raw_commits.into_iter().enumerate() {
        let mut commit_added = 0_i64;
        let mut commit_deleted = 0_i64;
        let mut mod_delta: HashMap<usize, i64> = HashMap::new();
        let mut touched_files: Vec<String> = Vec::new();

        for (_, canonical, added, deleted) in c.changes {
            commit_added = commit_added.saturating_add(added);
            commit_deleted = commit_deleted.saturating_add(deleted);
            let entry = file_loc.entry(canonical.clone()).or_insert(0);
            *entry = entry.saturating_add(added).saturating_sub(deleted).max(0);
            let mid = mod_ids[&module_for_path(&canonical)];
            let delta = added.saturating_sub(deleted);
            let m_entry = mod_delta.entry(mid).or_insert(0);
            *m_entry = m_entry.saturating_add(delta);
            touched_files.push(canonical);
        }
        touched_files.sort();
        touched_files.dedup();
        // Skip mega-commits (>40 files, e.g. repo-wide renames/format passes) for file-level co-change signal.
        if touched_files.len() <= 40 {
            for i in 0..touched_files.len() {
                for j in (i + 1)..touched_files.len() {
                    let key = (touched_files[i].clone(), touched_files[j].clone());
                    let e = file_pair_weights.entry(key).or_insert(0);
                    *e = e.saturating_add(1);
                }
            }
        }

        let mut touched_ids: Vec<usize> = mod_delta.keys().copied().collect();
        touched_ids.sort_unstable();
        for &mid in &touched_ids {
            mod_churn[mid] = mod_churn[mid].saturating_add(1);
        }
        // Record co-change coupling between modules touched in the same commit.
        for i in 0..touched_ids.len() {
            for j in (i + 1)..touched_ids.len() {
                let key = (touched_ids[i], touched_ids[j]);
                let e = pair_weights.entry(key).or_insert(0);
                *e = e.saturating_add(1);
            }
        }

        // Aggregate per-module LOC and top files at this point in time.
        let mut mod_files: Vec<Vec<(String, i64)>> = vec![Vec::new(); id_to_name.len()];
        let mut mod_loc: Vec<i64> = vec![0; id_to_name.len()];
        for (file, &loc) in &file_loc {
            if loc <= 0 {
                continue;
            }
            let mid = mod_ids[&module_for_path(file)];
            mod_loc[mid] = mod_loc[mid].saturating_add(loc);
            mod_files[mid].push((file.clone(), loc));
        }

        let mut modules = Vec::with_capacity(id_to_name.len());
        let mut total_loc = 0_i64;
        for (mid, mname) in id_to_name.iter().enumerate() {
            let loc = mod_loc[mid];
            total_loc = total_loc.saturating_add(loc);
            let mut top = std::mem::take(&mut mod_files[mid]);
            top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let files = top.len() as u32;
            top.truncate(24);
            modules.push(ModuleSnapshot {
                id: mid,
                name: mname.clone(),
                kind: classify_module(mname),
                loc,
                files,
                churn: mod_churn[mid],
                delta_in_commit: mod_delta.get(&mid).copied().unwrap_or(0),
                touched: mod_delta.contains_key(&mid),
                top_files: top,
            });
        }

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
            total_loc,
            added: commit_added,
            deleted: commit_deleted,
            modules,
            couplings,
        });
    }

    // Precompute deterministic Hilbert-seeded Power-Diagram Voronoi floor using each module's
    // peak LOC across history so scrubbing across commits has 0% layout reflow and deleted
    // modules remain visible in place as darkened disused lots.
    let mut peak_loc = vec![0.0_f64; id_to_name.len()];
    for f in &frames {
        for m in &f.modules {
            if m.id < peak_loc.len() {
                peak_loc[m.id] = peak_loc[m.id].max((m.loc.max(0) as f64).powf(0.82));
            }
        }
    }
    for w in &mut peak_loc {
        if *w < 12.0 {
            *w = 12.0;
        }
    }
    let floor_rect = [
        [-1300.0, -900.0],
        [1300.0, -900.0],
        [1300.0, 900.0],
        [-1300.0, 900.0],
    ];
    let mut sites = seed_sites_hilbert(&id_to_name, &peak_loc, &floor_rect);
    let voronoi_cells = solve_voronoi_level(&floor_rect, &mut sites);

    let mut file_co_changes: Vec<(String, String, u32)> = file_pair_weights
        .into_iter()
        .filter(|(_, w)| *w >= 2)
        .map(|((a, b), w)| (a, b, w))
        .collect();
    file_co_changes.sort_by(|x, y| {
        y.2.cmp(&x.2)
            .then_with(|| x.0.cmp(&y.0))
            .then_with(|| x.1.cmp(&y.1))
    });
    file_co_changes.truncate(500);

    RepoAtlas {
        name: name.to_string(),
        path: path.to_string(),
        frames,
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes,
        voronoi_cells,
        refused_files: Vec::new(),
    }
}

pub(super) struct HeadTreeEntries {
    pub all_files: HashSet<String>,
    pub symlinks: HashSet<String>,
    pub submodules: HashSet<String>,
}

/// Parse NUL-terminated `git ls-tree -r -z HEAD` output (`<mode> <type> <oid>\t<path>\0`),
/// separating tracked symlinks (`120000`) and git submodules (`160000`) from regular blobs.
pub(super) fn parse_git_ls_tree_z(stdout: &[u8]) -> HeadTreeEntries {
    let mut all_files = HashSet::new();
    let mut symlinks = HashSet::new();
    let mut submodules = HashSet::new();
    for entry in stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = &entry[..tab_pos];
        let path = String::from_utf8_lossy(&entry[tab_pos + 1..]).into_owned();
        if path.is_empty() {
            continue;
        }
        let mode = meta.split(|&b| b == b' ').next().unwrap_or(b"");
        if mode == b"120000" {
            symlinks.insert(path.clone());
        } else if mode == b"160000" {
            submodules.insert(path.clone());
        }
        all_files.insert(path);
    }
    HeadTreeEntries {
        all_files,
        symlinks,
        submodules,
    }
}

/// Check whether a tracked symlink (`mode 120000`) resolves outside `canon_root`.
/// In-repository file/directory symlinks and dangling symlinks return `None` (skipped silently).
pub(super) fn check_tracked_symlink_escape(canon_root: &Path, rel: &str) -> Option<String> {
    let candidate = canon_root.join(rel);
    match std::fs::canonicalize(&candidate) {
        Ok(target) if !target.starts_with(canon_root) => {
            Some(format!("symlink `{rel}` escapes repository root"))
        }
        _ => None,
    }
}

pub(super) fn scan_file_symbols(
    canon_root: &Path,
    latest: &CommitFrame,
) -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    for m in &latest.modules {
        for (rel, _) in m.top_files.iter().take(12) {
            if !rel.ends_with(".rs") {
                continue;
            }
            let text = match crate::safe_fs::read_confined_regular_string(
                canon_root,
                Path::new(rel),
                crate::cloister::MAX_INPUT_BYTES,
            ) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let mut syms = Vec::new();
            for line in text.lines() {
                let t = line.trim();
                for prefix in ["pub fn ", "pub struct ", "pub enum ", "pub trait ", "fn "] {
                    if let Some(rest) = t.strip_prefix(prefix) {
                        let name = rest
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .next()
                            .unwrap_or("");
                        if !name.is_empty() && name != "new" && !syms.iter().any(|s| s == name) {
                            let tag = if prefix.contains("struct") {
                                format!("struct {name}")
                            } else if prefix.contains("enum") {
                                format!("enum {name}")
                            } else if prefix.contains("trait") {
                                format!("trait {name}")
                            } else {
                                format!("fn {name}()")
                            };
                            syms.push(tag);
                            break;
                        }
                    }
                }
                if syms.len() >= 5 {
                    break;
                }
            }
            if !syms.is_empty() {
                map.insert(rel.clone(), syms);
            }
        }
    }
    map
}

/// Index a real local Git repository into a 4D `RepoAtlas` (last `max_commits` commits).
pub fn index_git_repo(repo_path: &Path, max_commits: usize) -> Result<RepoAtlas, String> {
    let limit = format!("-n{}", max_commits.max(1));
    // Run the 3 independent read-only git queries concurrently via std::thread::scope.
    let (log_res, toplevel_res, ls_res) = std::thread::scope(|s| {
        let h_top = s.spawn(|| {
            Command::new("git")
                .arg("-C")
                .arg(repo_path)
                .args(["rev-parse", "--show-toplevel"])
                .output()
        });
        let h_ls = s.spawn(|| {
            Command::new("git")
                .arg("-C")
                .arg(repo_path)
                .args(["-c", "core.quotepath=false", "ls-tree", "-r", "-z", "HEAD"])
                .output()
        });
        let log_out = Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .args([
                "-c",
                "core.quotepath=false",
                "log",
                &limit,
                "--numstat",
                "-M",
                "-z",
                "--reverse",
                GIT_COMMIT_FORMAT_ARG,
            ])
            .output();
        (log_out, h_top.join().ok(), h_ls.join().ok())
    });

    let out = log_res.map_err(|e| format!("failed to run git log: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git log exited with {}", out.status)
        } else {
            err
        });
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let name = repo_path
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| repo_path.display().to_string());
    let mut atlas = parse_git_numstat(&name, &repo_path.display().to_string(), &raw);
    if atlas.frames.is_empty() {
        return Err("no commits found in repository".into());
    }
    let deps_root = toplevel_res
        .and_then(Result::ok)
        .filter(|o| o.status.success())
        .map(|o| std::path::PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| repo_path.to_path_buf());
    let canon_root = repo_path.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize repository root `{}`: {e}",
            repo_path.display()
        )
    })?;
    let (static_deps, mut refused_files) = discover_cargo_deps_with_refused(&deps_root);
    atlas.static_deps = static_deps;
    // Hard invariant: only files present in HEAD may contribute to the latest frame's
    // active `top_modules` / `top_files`. Deleted paths belong strictly in `extinct_lots`.
    if let Some(Ok(ls_out)) = ls_res {
        if ls_out.status.success() {
            let head_tree = parse_git_ls_tree_z(&ls_out.stdout);
            let head_files = &head_tree.all_files;
            if let Some(latest) = atlas.frames.last_mut() {
                // Group HEAD files by module once in O(F) instead of O(M * F).
                let mut files_by_mod: HashMap<String, Vec<&String>> = HashMap::new();
                for p in head_files {
                    if !p.ends_with("Cargo.lock") && !p.ends_with("package-lock.json") {
                        files_by_mod.entry(module_for_path(p)).or_default().push(p);
                    }
                }
                let mut total_loc = 0_i64;
                for m in &mut latest.modules {
                    m.top_files.retain(|(p, _)| head_files.contains(p));
                    // Recompute actual HEAD LOC/file count for modules present in HEAD.
                    let head_mod_files: Vec<(String, i64)> = files_by_mod
                        .get(&m.name)
                        .map(|paths| {
                            let mut kept = Vec::new();
                            for p in paths {
                                if head_tree.submodules.contains(p.as_str()) {
                                    continue;
                                }
                                if head_tree.symlinks.contains(p.as_str()) {
                                    if let Some(reason) =
                                        check_tracked_symlink_escape(&canon_root, p.as_str())
                                    {
                                        refused_files.push(((*p).clone(), reason));
                                    }
                                    continue;
                                }
                                let bytes = match crate::safe_fs::read_confined_regular_bytes_checked(
                                    &canon_root,
                                    Path::new(p.as_str()),
                                    crate::cloister::MAX_INPUT_BYTES,
                                ) {
                                    Ok(b) => b,
                                    Err(crate::safe_fs::ConfinedReadError::NotFound(_)) => continue,
                                    Err(crate::safe_fs::ConfinedReadError::Refused(reason)) => {
                                        refused_files.push(((*p).clone(), reason));
                                        continue;
                                    }
                                };
                                if bytes.contains(&0) {
                                    continue;
                                }
                                let lines =
                                    bytes.iter().filter(|&&b| b == b'\n').count() as i64;
                                kept.push(((*p).clone(), lines.max(1)));
                            }
                            kept
                        })
                        .unwrap_or_default();
                    if head_mod_files.is_empty() {
                        m.loc = 0;
                        m.files = 0;
                        m.top_files.clear();
                    } else {
                        let mut sorted = head_mod_files;
                        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        m.files = sorted.len() as u32;
                        m.loc = sorted.iter().map(|(_, l)| *l).sum();
                        sorted.truncate(24);
                        m.top_files = sorted;
                    }
                    total_loc += m.loc;
                }
                latest.total_loc = total_loc;
            }
            atlas
                .file_co_changes
                .retain(|(a, b, _)| head_files.contains(a) && head_files.contains(b));
        }
    }
    if let Some(latest) = atlas.frames.last() {
        atlas.file_symbols = scan_file_symbols(&canon_root, latest);
    }
    refused_files.sort();
    refused_files.dedup();
    atlas.refused_files = refused_files;
    Ok(atlas)
}
