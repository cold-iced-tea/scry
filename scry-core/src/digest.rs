//! Headless, payload-free topological digest compiler (`scry digest --json`).
//!
//! Compresses a 100k-LOC repository or multi-act execution trace into a compact
//! `<400`-token JSON summary for LLM agents and coordinator daemons — zero display,
//! zero GPU, and zero confidential payload leakage.

use crate::chassis::build_meta_chassis;
use crate::persistence::compute_beta1_persistence;
use crate::phase::PhaseField;
use crate::repo::RepoAtlas;
use crate::scene::{diff_proofs, CounterfactualState, ProofStrand, Target};
use crate::wards::{
    analyze_cargo_manifests, classify_policy_files, evaluate_wards, normalize_rel_path,
    parse_ward_config, resolve_wards_path, WardConfig, WardViolation,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

/// Compile a compact, payload-free `scry-digest/1` JSON summary of a 4D Git repository.
pub fn digest_repo_json(atlas: &RepoAtlas) -> Value {
    digest_repo_focused_json(atlas, None)
}

/// Compile a `scry-digest/1` JSON summary of a 4D Git repository, optionally unboxing a single
/// focused crate (`--focus crates/core`) into its interior files and `use crate::` edges.
pub fn digest_repo_focused_json(atlas: &RepoAtlas, focus: Option<&str>) -> Value {
    let Some(last) = atlas.frames.last() else {
        return json!({ "format": "scry-digest/1", "kind": "repo", "name": atlas.name, "empty": true });
    };

    let mut id_by_name: HashMap<&str, usize> = HashMap::new();
    let mut mod_by_id: HashMap<usize, &crate::repo::ModuleSnapshot> =
        HashMap::with_capacity(last.modules.len());
    for m in &last.modules {
        id_by_name.insert(m.name.as_str(), m.id);
        mod_by_id.insert(m.id, m);
    }

    let mut static_pairs: HashSet<(usize, usize)> = HashSet::new();
    for (from, to) in &atlas.static_deps {
        if let (Some(&u), Some(&v)) = (id_by_name.get(from.as_str()), id_by_name.get(to.as_str())) {
            static_pairs.insert((u.min(v), u.max(v)));
        }
    }

    // Top 8 modules by LOC (deterministic tie-break by module name ASC)
    let mut top_mods: Vec<_> = last.modules.iter().filter(|m| m.loc > 0).collect();
    top_mods.sort_by(|a, b| b.loc.cmp(&a.loc).then_with(|| a.name.cmp(&b.name)));
    let modules_json: Vec<Value> = top_mods
        .iter()
        .take(8)
        .map(|m| {
            json!({
                "name": m.name,
                "loc": m.loc,
                "files": m.files,
                "churn": m.churn,
                "touched_latest": m.touched,
            })
        })
        .collect();

    // Extinct lots (deleted in git history), deterministically sorted
    let mut extinct: Vec<&str> = last
        .modules
        .iter()
        .filter(|m| m.loc <= 0)
        .map(|m| m.name.as_str())
        .collect();
    extinct.sort_unstable();

    // Co-Change Ghost Arches: git co-mutations with ZERO static Cargo import edge!
    // Deterministically sorted by co_commits DESC, then (a, b) ASC.
    let mut ghost_candidates: Vec<(&str, &str, u32)> = last
        .couplings
        .iter()
        .filter(|c| !static_pairs.contains(&(c.a.min(c.b), c.a.max(c.b))))
        .filter_map(|c| {
            let ma = mod_by_id.get(&c.a)?;
            let mb = mod_by_id.get(&c.b)?;
            if ma.loc <= 0 || mb.loc <= 0 {
                return None;
            }
            let na = ma.name.as_str();
            let nb = mb.name.as_str();
            let (a, b) = if na <= nb { (na, nb) } else { (nb, na) };
            Some((a, b, c.weight))
        })
        .collect();
    ghost_candidates.sort_by(|x, y| {
        y.2.cmp(&x.2)
            .then_with(|| x.0.cmp(y.0))
            .then_with(|| x.1.cmp(y.1))
    });
    let ghost_arches: Vec<Value> = ghost_candidates
        .into_iter()
        .take(6)
        .map(|(a, b, co_commits)| {
            json!({
                "a": a,
                "b": b,
                "co_commits": co_commits,
            })
        })
        .collect();

    // 2-hop facade re-exports (e.g. `crates/core -> crates/grep -> [...]`) — O(E log E) indexed.
    let mut adj_by_src: HashMap<&str, Vec<&str>> = HashMap::new();
    for (from, to) in &atlas.static_deps {
        adj_by_src
            .entry(from.as_str())
            .or_default()
            .push(to.as_str());
    }
    for targets in adj_by_src.values_mut() {
        targets.sort_unstable();
        targets.dedup();
    }
    let mut facades: Vec<Value> = Vec::new();
    let mut seen_facades: HashSet<(&str, &str)> = HashSet::with_capacity(atlas.static_deps.len());
    for (from, to) in &atlas.static_deps {
        if !seen_facades.insert((from.as_str(), to.as_str())) {
            continue;
        }
        let Some(nexts) = adj_by_src.get(to.as_str()) else {
            continue;
        };
        let hop2: Vec<&str> = nexts
            .iter()
            .copied()
            .filter(|&t2| t2 != from.as_str())
            .collect();
        if hop2.len() >= 2 {
            facades.push(json!({
                "from": from,
                "via": to,
                "targets": hop2,
            }));
        }
    }

    let focused_json = focus.and_then(|q| {
        let m = last
            .modules
            .iter()
            .find(|m| m.name == q || m.name.ends_with(&format!("/{q}")))?;
        let files: Vec<(String, i64)> = m.top_files.iter().take(12).cloned().collect();
        let mut base_counts: HashMap<&str, usize> = HashMap::new();
        for (p, _) in &files {
            let b = p.rsplit('/').next().unwrap_or(p.as_str());
            *base_counts.entry(b).or_insert(0) += 1;
        }
        let stems: HashSet<&str> = files
            .iter()
            .filter_map(|(p, _)| Path::new(p).file_stem().and_then(|s| s.to_str()))
            .collect();
        let root = Path::new(&atlas.path);
        let canon_root = root.canonicalize().ok();
        let mut intra: Vec<String> = Vec::new();
        for (p, _) in &files {
            if !p.ends_with(".rs") {
                continue;
            }
            let Some(src_stem) = Path::new(p).file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(text) = canon_root.as_deref().and_then(|cr| {
                crate::repo::read_repo_confined_string(
                    cr,
                    &root.join(p),
                    crate::cloister::MAX_INPUT_BYTES,
                )
            }) {
                for line in text.lines().take(260) {
                    let t = line.trim();
                    let target = t
                        .strip_prefix("use crate::")
                        .or_else(|| t.strip_prefix("mod "))
                        .and_then(|r| {
                            r.split(|c: char| !c.is_alphanumeric() && c != '_').next()
                        })
                        .unwrap_or("");
                    if !target.is_empty() && target != src_stem && stems.contains(target) {
                        intra.push(format!("{src_stem} -> {target}"));
                    }
                }
            }
        }
        intra.sort_unstable();
        intra.dedup();
        let top_files: Vec<Value> = files
            .iter()
            .map(|(p, loc)| {
                let base = p.rsplit('/').next().unwrap_or(p.as_str());
                let name = if base_counts.get(base).copied().unwrap_or(0) > 1 {
                    let parts: Vec<&str> = p.split('/').collect();
                    if parts.len() >= 2 {
                        format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
                    } else {
                        base.to_string()
                    }
                } else {
                    base.to_string()
                };
                json!({ "file": name, "loc": loc })
            })
            .collect();
        let direct_deps: Vec<&str> = atlas
            .static_deps
            .iter()
            .filter(|(f, _)| f == &m.name)
            .map(|(_, t)| t.as_str())
            .collect();
        let mut focused_ghost_candidates: Vec<(&str, u32)> = last
            .couplings
            .iter()
            .filter(|c| c.a == m.id || c.b == m.id)
            .filter(|c| !static_pairs.contains(&(c.a.min(c.b), c.a.max(c.b))))
            .filter_map(|c| {
                let ma = mod_by_id.get(&c.a)?;
                let mb = mod_by_id.get(&c.b)?;
                if ma.loc <= 0 || mb.loc <= 0 {
                    return None;
                }
                let peer = if c.a == m.id {
                    mb.name.as_str()
                } else {
                    ma.name.as_str()
                };
                Some((peer, c.weight))
            })
            .collect();
        focused_ghost_candidates.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(y.0)));
        let focused_ghosts: Vec<Value> = focused_ghost_candidates
            .into_iter()
            .take(6)
            .map(|(peer, co_commits)| json!({ "peer": peer, "co_commits": co_commits }))
            .collect();
        let focused_file_set: HashSet<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
        let file_co_changes: Vec<Value> = atlas
            .file_co_changes
            .iter()
            .filter(|(a, b, _)| focused_file_set.contains(a.as_str()) || focused_file_set.contains(b.as_str()))
            .take(18)
            .map(|(a, b, w)| json!({ "a": a, "b": b, "co_commits": w }))
            .collect();
        Some(json!({
            "module": m.name,
            "loc": m.loc,
            "files_total": m.files,
            "churn": m.churn,
            "direct_deps": direct_deps,
            "co_change_ghosts": focused_ghosts,
            "top_files": top_files,
            "intra_crate_uses": intra,
            "file_co_changes": file_co_changes,
        }))
    });

    let mut out = json!({
        "format": "scry-digest/1",
        "kind": "repo",
        "name": atlas.name,
        "commits_indexed": atlas.frames.len(),
        "total_loc": last.total_loc,
        "top_modules": modules_json,
        "extinct_lots": extinct,
        "co_change_ghost_arches": ghost_arches,
        "facade_reexports": facades,
    });
    if let Some(f) = focused_json {
        out["focused"] = f;
    }
    out
}

/// Options controlling `scry dom check-diff` evaluation.
#[derive(Debug, Clone, Default)]
pub struct CheckDiffOptions<'a> {
    /// Union `<base>...HEAD` with staged, unstaged, and untracked non-ignored files,
    /// and read Cargo manifests / source files from the current working tree.
    pub working_tree: bool,
    /// Optional path to a declarative `.scry-wards.toml` policy file (`[[ward]]` /
    /// `[[forbidden_pattern]]` Ward DAG purity plus `[[cloister]]` / `[[vow]]` invariants).
    pub wards_path: Option<&'a Path>,
}

/// Evaluate hard architectural gates (crate cycles, non-dev `test-support` leaks,
/// optional declarative Ward DAG purity, `.scry-wards.toml` `[[cloister]]` crossings,
/// `[[vow]]` invariants, and policy-laundering detection) and soft co-change omens
/// (`u not in delta`, ranked by `sum_{t in delta} co_commits(t, u)` for arches with
/// `weight >= min_weight`) for `git diff --name-only <base>...HEAD`.
/// Returns `(json, ok)` where `ok == false` signals a hard-gate or `vow` failure (exit 1).
pub fn digest_check_diff_json(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
) -> Result<(Value, bool), String> {
    digest_check_diff_with_options_json(atlas, base_ref, min_weight, &CheckDiffOptions::default())
}

/// Validate a user-supplied `--base` git ref before invoking `git rev-parse` / `git diff`.
///
/// Rejects empty/whitespace-only refs, leading `-` (git option injection such as
/// `--output=...`), ASCII whitespace/control/NUL characters, and range operators (`..`).
pub fn validate_git_base_ref(base_ref: &str) -> Result<&str, String> {
    if base_ref.is_empty() || base_ref.trim().is_empty() {
        return Err("invalid --base ref: must not be empty".to_string());
    }
    if base_ref.starts_with('-') {
        return Err(format!(
            "invalid --base ref `{base_ref}`: leading `-` is rejected to prevent git option injection"
        ));
    }
    if base_ref
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "invalid --base ref `{base_ref}`: whitespace and control characters are not allowed"
        ));
    }
    if base_ref.contains("..") {
        return Err(format!(
            "invalid --base ref `{base_ref}`: range operator `..` is not allowed in base ref"
        ));
    }
    Ok(base_ref)
}

fn is_canonical_test_support_dir(dir_name: &str) -> bool {
    let lower = dir_name.to_ascii_lowercase();
    lower == "test-support" || lower == "test_support"
}

/// Scan every Cargo manifest in the working tree for non-dev `test-support` leaks (always walking
/// the filesystem so hostile layouts fail closed). Without `--working-tree`, a leaking manifest is
/// re-scanned at its committed `HEAD` content so uncommitted edits never trip the `HEAD` gate.
fn collect_check_diff_test_support_leaks(
    repo_root: &Path,
    working_tree: bool,
) -> Result<Vec<String>, String> {
    let mut leaks_out: Vec<String> = Vec::new();
    for (cargo, rel) in collect_repo_cargo_manifests(repo_root)? {
        let dir_name = cargo
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let text = crate::cloister::read_bounded_regular_file(
            &cargo,
            crate::cloister::MAX_INPUT_BYTES,
        )
        .map_err(|e| format!("failed to read `{rel}` for test-support scan: {e}"))?;
        let mut leaks = scan_cargo_toml_non_dev_test_support_leaks_checked(&rel, &text)?;
        if rel != "Cargo.toml" && is_canonical_test_support_dir(dir_name) {
            continue;
        }
        if !working_tree && !leaks.is_empty() {
            leaks = match git_show_head_manifest(repo_root, &rel) {
                Some(head_text) if head_text == text => leaks,
                Some(head_text) => {
                    scan_cargo_toml_non_dev_test_support_leaks_checked(&rel, &head_text)?
                }
                None => Vec::new(),
            };
        }
        leaks_out.append(&mut leaks);
    }
    Ok(leaks_out)
}

/// Read a manifest's committed `HEAD` content (`None` when it is not tracked at `HEAD`).
fn git_show_head_manifest(repo_root: &Path, rel: &str) -> Option<String> {
    let spec = format!("HEAD:./{rel}");
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", "--end-of-options", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn collect_check_diff_git_touched(
    repo_root: &Path,
    base_ref: &str,
) -> Result<HashSet<String>, String> {
    // 0. Resolve `--base` to a verified commit SHA via `git rev-parse --verify --end-of-options`
    //    so untrusted refs can never inject git flags or bypass diff resolution.
    let rev_spec = format!("{base_ref}^{{commit}}");
    let rev_out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", "--end-of-options", &rev_spec])
        .output()
        .map_err(|e| format!("failed to run git rev-parse: {e}"))?;
    if !rev_out.status.success() {
        return Err(format!(
            "invalid --base ref `{base_ref}`: {}",
            String::from_utf8_lossy(&rev_out.stderr).trim()
        ));
    }
    let resolved_sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();
    if !(resolved_sha.len() == 40 || resolved_sha.len() == 64)
        || !resolved_sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "invalid --base ref `{base_ref}`: rev-parse did not return a commit SHA"
        ));
    }

    // 1. Touched files delta from `git -c core.quotepath=false diff --name-only --no-renames -z --end-of-options <sha>...HEAD`.
    //    `--no-renames` ensures `git mv .scry-wards.toml` or moving an inner cloister file puts
    //    BOTH source and destination paths in `touched`; `-z` splits on NUL bytes safely.
    let diff_spec = format!("{resolved_sha}...HEAD");
    let diff_out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            "--end-of-options",
            &diff_spec,
        ])
        .output()
        .map_err(|e| format!("failed to run git diff: {e}"))?;
    if diff_out.status.success() {
        Ok(diff_out
            .stdout
            .split(|&b| b == 0)
            .filter(|slice| !slice.is_empty())
            .map(|slice| String::from_utf8_lossy(slice).into_owned())
            .collect())
    } else {
        Err(format!(
            "git diff --name-only --no-renames -z {diff_spec} failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        ))
    }
}

/// Evaluate `scry dom check-diff` with an optional `--wards <file>` path (resolved safely against
/// `repo_root`, rejecting escaping symlinks).
pub fn digest_check_diff_with_wards_json(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
    wards_path: Option<&Path>,
) -> Result<(Value, bool), String> {
    let opts = CheckDiffOptions {
        working_tree: false,
        wards_path,
    };
    digest_check_diff_with_options_json(atlas, base_ref, min_weight, &opts)
}

/// Evaluate `scry dom check-diff` with explicit [`CheckDiffOptions`] (`--working-tree` and/or
/// `--wards <file>`, resolved safely against `repo_root`, rejecting escaping symlinks).
pub fn digest_check_diff_with_options_json(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
    opts: &CheckDiffOptions<'_>,
) -> Result<(Value, bool), String> {
    let base_ref = validate_git_base_ref(base_ref)?;
    let repo_root = Path::new(&atlas.path);

    // 0+1 & 3 concurrently: resolve `--base` via `git rev-parse` + `git diff` while scanning
    // workspace Cargo.toml manifests for non-dev `test-support` leaks (Hard gate B).
    let (touched_res, leaks_res) = std::thread::scope(|s| {
        let h_leaks =
            s.spawn(|| collect_check_diff_test_support_leaks(repo_root, opts.working_tree));
        let git_res = collect_check_diff_touched(repo_root, base_ref, opts.working_tree);
        let leaks_res = h_leaks
            .join()
            .unwrap_or_else(|_| Err("test-support manifest scan worker thread panicked".to_string()));
        (git_res, leaks_res)
    });
    let touched = touched_res?;
    let test_support_leaks = leaks_res?;
    digest_check_diff_with_precomputed(
        atlas,
        base_ref,
        min_weight,
        opts,
        touched,
        test_support_leaks,
    )
}

/// Index a git repo and run `scry dom check-diff` concurrently (`index_git_repo_headless`,
/// `git rev-parse` + `git diff`, and Cargo.toml `test-support` leak scanning all overlap in
/// `std::thread::scope`), producing byte-identical JSON to `digest_check_diff_with_wards_pretty`.
pub fn check_diff_repo_with_wards_pretty(
    repo_root: &Path,
    base_ref: &str,
    commits: usize,
    min_weight: u32,
    wards_path: Option<&Path>,
) -> Result<(String, bool), String> {
    let opts = CheckDiffOptions {
        working_tree: false,
        wards_path,
    };
    check_diff_repo_with_options_pretty(repo_root, base_ref, commits, min_weight, &opts)
}

/// Index a git repo and run `scry dom check-diff` concurrently with explicit
/// [`CheckDiffOptions`] (`--working-tree` and/or `--wards <file>`), producing byte-identical
/// JSON to `digest_check_diff_with_options_pretty`.
pub fn check_diff_repo_with_options_pretty(
    repo_root: &Path,
    base_ref: &str,
    commits: usize,
    min_weight: u32,
    opts: &CheckDiffOptions<'_>,
) -> Result<(String, bool), String> {
    let base_ref = validate_git_base_ref(base_ref)?;
    let working_tree = opts.working_tree;
    let (atlas_res, touched_res, leaks_res) = std::thread::scope(|s| {
        let h_git = s.spawn(move || collect_check_diff_touched(repo_root, base_ref, working_tree));
        let h_leaks =
            s.spawn(move || collect_check_diff_test_support_leaks(repo_root, working_tree));
        let atlas_res = crate::repo::index_git_repo_headless(
            repo_root,
            commits,
            crate::repo::HeadlessIndexMode::HistoryForCheckDiff,
        );
        let touched_res = h_git
            .join()
            .unwrap_or_else(|_| Err("git diff worker thread panicked".to_string()));
        let leaks_res = h_leaks
            .join()
            .unwrap_or_else(|_| Err("test-support manifest scan worker thread panicked".to_string()));
        (atlas_res, touched_res, leaks_res)
    });
    let atlas = atlas_res?;
    let touched = touched_res?;
    let test_support_leaks = leaks_res?;
    let (v, ok) = digest_check_diff_with_precomputed(
        &atlas,
        base_ref,
        min_weight,
        opts,
        touched,
        test_support_leaks,
    )?;
    let s = serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into());
    Ok((s, ok))
}

fn digest_check_diff_with_precomputed(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
    opts: &CheckDiffOptions<'_>,
    touched: HashSet<String>,
    mut test_support_leaks: Vec<String>,
) -> Result<(Value, bool), String> {
    let repo_root = Path::new(&atlas.path);

    // 2. Hard gate A: zero directed crate-level cycles in `atlas.static_deps`.
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (u, v) in &atlas.static_deps {
        adj.entry(u.as_str()).or_default().push(v.as_str());
    }
    for list in adj.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    let mut color: HashMap<&str, u8> = HashMap::new();
    let mut cycles: Vec<String> = Vec::new();
    let mut nodes: Vec<&str> = adj.keys().copied().collect();
    nodes.sort_unstable();
    let mut dfs_stack: Vec<(&str, usize)> = Vec::new();
    let mut path_stack: Vec<&str> = Vec::new();
    for start in nodes {
        if color.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        color.insert(start, 1);
        path_stack.push(start);
        dfs_stack.push((start, 0));
        while let Some((u, next_i)) = dfs_stack.last_mut() {
            let u_name = *u;
            let next_v = adj.get(u_name).and_then(|nbrs| nbrs.get(*next_i).copied());
            if let Some(v) = next_v {
                *next_i += 1;
                match color.get(v).copied().unwrap_or(0) {
                    1 => {
                        if let Some(pos) = path_stack.iter().position(|&x| x == v) {
                            let mut path: Vec<&str> = path_stack[pos..].to_vec();
                            path.push(v);
                            cycles.push(path.join(" -> "));
                        }
                    }
                    0 => {
                        color.insert(v, 1);
                        path_stack.push(v);
                        dfs_stack.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                dfs_stack.pop();
                path_stack.pop();
                color.insert(u_name, 2);
            }
        }
    }

    // 3. Hard gate B (`test_support_leaks`) was computed concurrently above.

    // 3b. TOML-aware manifest analysis (from working tree when `--working-tree`, else `HEAD`):
    //     unions non-dev crate cycles and non-dev `test-support` leaks into hard gates A and B.
    //     The manifest analysis is authoritative for crates it covers, so an `atlas.static_deps`
    //     cycle made up solely of analyzed crates (e.g. dev-only or uncommitted edges without
    //     `--working-tree`) defers to the analysis verdict.
    let analysis = analyze_cargo_manifests(repo_root, opts.working_tree)?;
    cycles.retain(|cycle| {
        !cycle
            .split(" -> ")
            .all(|node| analysis.all_mods.contains(node))
    });
    let mut seen_cycle_keys: HashSet<String> =
        cycles.iter().map(|c| canonical_cycle_key(c)).collect();
    for cycle in detect_directed_cycles(&analysis.non_dev_edges) {
        if seen_cycle_keys.insert(canonical_cycle_key(&cycle)) {
            cycles.push(cycle);
        }
    }
    //     Crates listed in the root `[workspace].exclude` are outside the gated workspace.
    let ws_excludes = crate::wards::workspace_exclude_patterns(repo_root, opts.working_tree);
    if !ws_excludes.is_empty() {
        test_support_leaks.retain(|leak| {
            leak.split_once("/Cargo.toml:").is_none_or(|(dir, _)| {
                !crate::wards::is_manifest_dir_excluded(dir, &ws_excludes)
            })
        });
    }
    for leak in &analysis.test_support_leaks {
        if !test_support_leaks.contains(leak) {
            test_support_leaks.push(leak.clone());
        }
    }

    // 4. Soft Co-Change Advisory    // 8. Soft Co-Change Advisory (omens): untouched files u ∉ Δ with co_commits >= min_weight.
    let mut scores: HashMap<&str, u32> = HashMap::new();
    let mut drivers: HashMap<&str, Vec<(&str, u32)>> = HashMap::new();
    for (a, b, w) in &atlas.file_co_changes {
        if *w < min_weight {
            continue;
        }
        let a_in = touched.contains(a);
        let b_in = touched.contains(b);
        if a_in && !b_in {
            *scores.entry(b.as_str()).or_insert(0) += *w;
            drivers.entry(b.as_str()).or_default().push((a.as_str(), *w));
        } else if b_in && !a_in {
            *scores.entry(a.as_str()).or_insert(0) += *w;
            drivers.entry(a.as_str()).or_default().push((b.as_str(), *w));
        }
    }
    let mut ranked: Vec<(&str, u32)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    ranked.truncate(8);
    let omens: Vec<Value> = ranked
        .into_iter()
        .map(|(file, score)| {
            let mut drv = drivers.remove(file).unwrap_or_default();
            drv.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            drv.truncate(4);
            let drv_json: Vec<Value> = drv
                .into_iter()
                .map(|(t, w)| json!({ "touched": t, "co_commits": w }))
                .collect();
            json!({
                "file": file,
                "score": score,
                "drivers": drv_json,
            })
        })
        .collect();

    // 5. Pitch #6: Optional `.scry-wards.toml` (`[[cloister]]` crossings, `[[vow]]` verification,
    //    and `policy_files_touched` policy-laundering detection).
    let wards_arg: Option<&Path> = match opts.wards_path {
        Some(wp) => Some(wp),
        None => {
            let default_wards = repo_root.join(crate::cloister::DEFAULT_WARDS_FILENAME);
            if std::fs::symlink_metadata(&default_wards).is_ok() {
                Some(Path::new(crate::cloister::DEFAULT_WARDS_FILENAME))
            } else {
                None
            }
        }
    };
    // The policy file is read exactly once and strictly parsed by both the `[[cloister]]` /
    // `[[vow]]` parser and the `[[ward]]` / `[[forbidden_pattern]]` parser (fail closed).
    let mut ward_config: Option<WardConfig> = None;
    let mut wards_rel_paths: Vec<String> = Vec::new();
    let loaded_wards = match wards_arg {
        Some(wp) => {
            let resolved = crate::cloister::resolve_wards_path(repo_root, wp)?;
            let raw = crate::cloister::read_bounded_regular_file(
                &resolved.canonical_path,
                crate::cloister::MAX_INPUT_BYTES,
            )
            .map_err(|e| format!("failed to read wards file: {e}"))?;
            let cfg = crate::cloister::parse_wards_toml(&raw)?;
            ward_config = Some(parse_ward_config(&raw).map_err(|e| {
                format!("invalid wards file {}: {e}", resolved.canonical_path.display())
            })?);
            if let Some(rel) = &resolved.repo_relative {
                wards_rel_paths.push(rel.clone());
            }
            if let Ok(legacy) = resolve_wards_path(repo_root, wp) {
                for rel in legacy.rel_paths {
                    if !wards_rel_paths.contains(&rel) {
                        wards_rel_paths.push(rel);
                    }
                }
            }
            Some((cfg, resolved))
        }
        None => None,
    };

    // 5b. Hard gate C: declarative Ward DAG purity & forbidden source patterns.
    let ward_violations: Vec<WardViolation> = match ward_config.as_ref() {
        Some(cfg) => evaluate_wards(repo_root, opts.working_tree, cfg, &analysis)?,
        None => Vec::new(),
    };
    let ward_violations_json: Vec<Value> =
        ward_violations.iter().map(WardViolation::to_json).collect();

    let extra_wards_rel = loaded_wards
        .as_ref()
        .and_then(|(_, resolved)| resolved.repo_relative.as_deref());
    // Policy / oracle laundering signal: union of both policy-file classifiers.
    let extra_policy_files: &[String] = ward_config
        .as_ref()
        .map(|cfg| cfg.policy_files.as_slice())
        .unwrap_or(&[]);
    let mut policy_set: BTreeSet<String> = crate::cloister::find_policy_files_touched(
        touched.iter().map(String::as_str),
        extra_wards_rel,
    )
    .into_iter()
    .collect();
    policy_set.extend(classify_policy_files(
        &touched,
        &wards_rel_paths,
        extra_policy_files,
    ));
    let policy_files_touched: Vec<String> = policy_set.into_iter().collect();

    let (cloisters_crossed, vow_results, vows_ok, wards_file_json) =
        if let Some((wards_cfg, resolved)) = &loaded_wards {
            let crossings = crate::cloister::find_cloisters_crossed(
                wards_cfg,
                touched.iter().map(String::as_str),
            );
            // Collect all declared vows plus any vow IDs referenced by crossed cloisters (so
            // undefined vow IDs referenced by a crossed cloister fail closed as `unfathomed`).
            let mut vow_ids: BTreeSet<String> = wards_cfg
                .vows
                .iter()
                .map(|v| v.id.clone())
                .collect();
            for crossing in &crossings {
                for vid in &crossing.vows {
                    vow_ids.insert(vid.clone());
                }
            }
            let vows_report = if vow_ids.is_empty() {
                None
            } else {
                Some(crate::cloister::evaluate_vows_on_atlas(
                    atlas,
                    wards_cfg,
                    Some(&vow_ids),
                ))
            };
            let (vow_json, v_ok) = match vows_report {
                Some(rep) => (
                    rep.vow_results
                        .iter()
                        .map(crate::cloister::VowEvaluation::to_json)
                        .collect::<Vec<_>>(),
                    rep.all_clear,
                ),
                None => (Vec::new(), true),
            };
            let crossings_json: Vec<Value> = crossings
                .iter()
                .map(crate::cloister::CloisterCrossing::to_json)
                .collect();
            let wf = resolved
                .repo_relative
                .clone()
                .unwrap_or_else(|| resolved.canonical_path.display().to_string());
            (crossings_json, vow_json, v_ok, Value::String(wf))
        } else {
            (Vec::new(), Vec::new(), true, Value::Null)
        };

    let ok = cycles.is_empty()
        && test_support_leaks.is_empty()
        && ward_violations.is_empty()
        && vows_ok;
    let out = json!({
        "format": "scry-check-diff/1",
        "repo": atlas.name,
        "base": base_ref,
        "working_tree": opts.working_tree,
        "commits_indexed": atlas.frames.len(),
        "touched_files": touched.len(),
        "min_weight": min_weight,
        "ok": ok,
        "wards_file": wards_file_json,
        "hard_gates": {
            "crate_cycles": cycles,
            "non_dev_test_support_leaks": test_support_leaks,
            "ward_violations": ward_violations_json,
            "vows_ok": vows_ok,
        },
        "cloisters_crossed": cloisters_crossed,
        "vow_results": vow_results,
        "policy_files_touched": policy_files_touched,
        "omens": omens,
    });
    Ok((out, ok))
}

fn collect_check_diff_touched(
    repo_root: &Path,
    base_ref: &str,
    working_tree: bool,
) -> Result<HashSet<String>, String> {
    let mut touched = collect_check_diff_git_touched(repo_root, base_ref)?;
    if working_tree {
        touched.extend(run_git_file_list(
            repo_root,
            &["diff", "--cached", "--no-renames", "--name-only", "-z"],
        )?);
        touched.extend(run_git_file_list(
            repo_root,
            &["diff", "--no-renames", "--name-only", "-z"],
        )?);
        touched.extend(run_git_file_list(
            repo_root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )?);
    }
    Ok(touched)
}

/// Rotation-invariant key for an `a -> b -> a` cycle string (smallest node first).
fn canonical_cycle_key(cycle: &str) -> String {
    let mut parts: Vec<&str> = cycle.split(" -> ").collect();
    if parts.len() > 1 && parts.first() == parts.last() {
        parts.pop();
    }
    let min_pos = parts
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| a.cmp(b))
        .map(|(i, _)| i)
        .unwrap_or(0);
    parts.rotate_left(min_pos);
    parts.join(" -> ")
}

fn run_git_file_list(repo_root: &Path, args: &[&str]) -> Result<HashSet<String>, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["-c", "core.quotepath=false"])
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| normalize_rel_path(&String::from_utf8_lossy(chunk)))
        .filter(|s| !s.is_empty())
        .collect())
}

/// Detect directed cycles iteratively with canonical rotation deduplication.
pub fn detect_directed_cycles(edges: &[(String, String)]) -> Vec<String> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (u, v) in edges {
        adj.entry(u.as_str()).or_default().push(v.as_str());
    }
    for list in adj.values_mut() {
        list.sort_unstable();
        list.dedup();
    }

    let mut nodes: Vec<&str> = adj.keys().copied().collect();
    nodes.sort_unstable();

    let mut color: HashMap<&str, u8> = HashMap::new();
    let mut cycles_set: BTreeSet<String> = BTreeSet::new();
    let mut path_stack: Vec<&str> = Vec::new();
    let mut frames: Vec<(&str, usize)> = Vec::new();

    for start in nodes {
        if color.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        color.insert(start, 1);
        path_stack.push(start);
        frames.push((start, 0));

        while let Some((u, next_idx)) = frames.last_mut() {
            let u = *u;
            let idx = *next_idx;
            let neighbor = adj.get(u).and_then(|list| list.get(idx)).copied();
            if let Some(v) = neighbor {
                *next_idx += 1;
                match color.get(v).copied().unwrap_or(0) {
                    1 => {
                        if let Some(pos) = path_stack.iter().position(|&x| x == v) {
                            let cycle_slice = &path_stack[pos..];
                            if let Some((min_pos, _)) = cycle_slice
                                .iter()
                                .enumerate()
                                .min_by(|(_, a), (_, b)| a.cmp(b))
                            {
                                let mut canonical: Vec<&str> =
                                    Vec::with_capacity(cycle_slice.len() + 1);
                                canonical.extend_from_slice(&cycle_slice[min_pos..]);
                                canonical.extend_from_slice(&cycle_slice[..min_pos]);
                                canonical.push(cycle_slice[min_pos]);
                                cycles_set.insert(canonical.join(" -> "));
                            }
                        }
                    }
                    0 => {
                        color.insert(v, 1);
                        path_stack.push(v);
                        frames.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                frames.pop();
                path_stack.pop();
                color.insert(u, 2);
            }
        }
    }

    cycles_set.into_iter().collect()
}

/// Render `scry dom check-diff` as pretty JSON plus `(json_str, ok)`.
pub fn digest_check_diff_pretty(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
) -> Result<(String, bool), String> {
    digest_check_diff_with_options_pretty(atlas, base_ref, min_weight, &CheckDiffOptions::default())
}

/// Render `scry dom check-diff --wards <file>` as pretty JSON plus `(json_str, ok)`.
pub fn digest_check_diff_with_wards_pretty(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
    wards_path: Option<&Path>,
) -> Result<(String, bool), String> {
    let opts = CheckDiffOptions {
        working_tree: false,
        wards_path,
    };
    digest_check_diff_with_options_pretty(atlas, base_ref, min_weight, &opts)
}

/// Render `scry dom check-diff` with explicit [`CheckDiffOptions`] as pretty JSON plus `(json_str, ok)`.
pub fn digest_check_diff_with_options_pretty(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
    opts: &CheckDiffOptions<'_>,
) -> Result<(String, bool), String> {
    let (v, ok) = digest_check_diff_with_options_json(atlas, base_ref, min_weight, opts)?;
    let s = serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into());
    Ok((s, ok))
}

/// LOD 2 "House Floorplan" DOM digest for a single Rust file inside a repository:
/// emits wings, rooms (with area/branch/hazard metrics and folded boilerplate closets),
/// intra-file call/type hallways, god_rooms, untested_pub_doors, and the Fiedler min-cut
/// `suggested_split_seam`.
pub fn digest_repo_file_json(atlas: &RepoAtlas, rel_path: &str) -> Result<Value, String> {
    let (canon_file, norm_rel) = resolve_confined_repo_file(Path::new(&atlas.path), rel_path)?;
    let src = crate::cloister::read_bounded_regular_file(
        &canon_file,
        crate::cloister::MAX_INPUT_BYTES,
    )
    .map_err(|e| format!("read `{norm_rel}`: {e}"))?;
    let bp = crate::house::parse_rust_house(&norm_rel, &src);

    let rooms_json: Vec<Value> = bp
        .rooms
        .iter()
        .map(|r| {
            let mut obj = json!({
                "id": r.id,
                "name": r.name,
                "wing": r.wing,
                "kind": r.kind.as_str(),
                "is_pub": r.is_pub,
                "lines": [r.line_start, r.line_end],
                "loc": r.loc,
                "branches": r.branches,
                "branch_density": ((r.branch_density as f64) * 100.0).round() / 100.0,
                "fan_in": r.fan_in,
                "fan_out": r.fan_out,
                "fiedler": ((r.fiedler as f64) * 1000.0).round() / 1000.0,
                "partition": r.partition,
                "has_hazard": r.has_hazard,
                "hazards": r.hazard_reasons,
            });
            if !r.folded_names.is_empty() {
                obj["folded_names"] = json!(r.folded_names);
            }
            obj
        })
        .collect();

    let hallways_json: Vec<Value> = bp
        .hallways
        .iter()
        .map(|h| {
            json!({
                "from": bp.rooms[h.from].name,
                "to": bp.rooms[h.to].name,
                "kind": h.kind.as_str(),
            })
        })
        .collect();

    let god_rooms_json: Vec<Value> = bp
        .god_rooms
        .iter()
        .map(|&gid| {
            let r = &bp.rooms[gid];
            json!({
                "name": r.name,
                "wing": r.wing,
                "loc": r.loc,
                "branches": r.branches,
                "fan_in": r.fan_in,
                "has_hazard": r.has_hazard,
                "score": (r.fan_in + 1) * (r.branches + 1),
            })
        })
        .collect();

    let split_json = bp.split_seam.as_ref().map(|s| {
        json!({
            "cluster_a": s.cluster_a,
            "cluster_b": s.cluster_b,
            "cross_seam_symbols": s.cross_seam_symbols,
            "cut_edges": s.cut_edges,
            "total_edges": s.total_edges,
        })
    });

    Ok(json!({
        "format": "scry-digest/1",
        "kind": "file_house",
        "repo": atlas.name,
        "file": bp.rel_path,
        "loc": bp.total_loc,
        "wings": bp.wings,
        "rooms": rooms_json,
        "hallways": hallways_json,
        "god_rooms": god_rooms_json,
        "untested_pub_doors": bp.untested_pub_doors,
        "suggested_split_seam": split_json,
    }))
}

/// Render `scry dom repo --focus-file` as pretty JSON.
pub fn digest_repo_file_pretty(atlas: &RepoAtlas, rel_path: &str) -> Result<String, String> {
    let v = digest_repo_file_json(atlas, rel_path)?;
    Ok(serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into()))
}

/// Detect any directed `Opposes` cycle of arbitrary length over arbitrary (possibly non-contiguous)
/// `Node::id`s via iterative 3-color DFS in O(V + E) time.
fn has_directed_opposes_cycle_any_ids(links: &[crate::scene::Link]) -> bool {
    let mut adj: std::collections::BTreeMap<usize, Vec<usize>> = std::collections::BTreeMap::new();
    for l in links {
        if l.style == crate::scene::LinkStyle::Opposes {
            if l.from == l.to {
                return true;
            }
            adj.entry(l.from).or_default().push(l.to);
        }
    }
    if adj.is_empty() {
        return false;
    }
    let mut color: std::collections::BTreeMap<usize, u8> = std::collections::BTreeMap::new();
    let starts: Vec<usize> = adj.keys().copied().collect();
    for start in starts {
        if color.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        color.insert(start, 1);
        while let Some((u, idx)) = stack.last_mut() {
            let u_val = *u;
            let next_opt = adj.get(&u_val).and_then(|v| v.get(*idx).copied());
            if let Some(v) = next_opt {
                *idx += 1;
                match color.get(&v).copied().unwrap_or(0) {
                    1 => return true,
                    0 => {
                        color.insert(v, 1);
                        stack.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                color.insert(u_val, 2);
                stack.pop();
            }
        }
    }
    false
}

/// Compile a compact, payload-free `scry-digest/1` JSON summary of an execution/proof trace,
/// including Macro Epoch Bays, essential $\beta_1$ cycles, open `Hold` obligations,
/// automatic Counterfactual SPOF audit across all outposts, and Ashby basin counts.
pub fn digest_trace_json(proof: &ProofStrand, phase_field: Option<&PhaseField>) -> Value {
    digest_trace_with_baseline_json(proof, phase_field, None)
}

/// Compile a `scry-digest/1` JSON summary with optional Ghost Baseline `trace_diff`.
pub fn digest_trace_with_baseline_json(
    proof: &ProofStrand,
    phase_field: Option<&PhaseField>,
    baseline: Option<&ProofStrand>,
) -> Value {
    let visible_ids: HashSet<usize> = proof.nodes.iter().map(|n| n.id).collect();
    let (bays, _) = build_meta_chassis(proof, &visible_ids, [0.0, 0.0, 0.0]);
    let loops = compute_beta1_persistence(proof);
    let essential_vertices: HashSet<usize> = loops
        .iter()
        .filter(|l| l.essential)
        .flat_map(|l| l.vertices.iter().copied())
        .collect();
    let mut has_essential_cycle = loops.iter().any(|l| l.essential);
    // Detect ANY directed `Opposes` cycle of arbitrary length over arbitrary (even non-contiguous)
    // `Node::id`s via iterative 3-color DFS in O(V + E) time so large or sparse-ID attack rings
    // never bypass soundness.
    if has_directed_opposes_cycle_any_ids(&proof.links) {
        has_essential_cycle = true;
    }
    let unresolved_node_ids: HashSet<usize> = proof
        .nodes
        .iter()
        .filter(|n| {
            let gs_raw = n.goal_state.trim().to_ascii_uppercase();
            let gs_truth = if let Some(rest) = gs_raw.strip_prefix("TRUTH") {
                if let Some(after_eq) = rest.trim_start().strip_prefix('=') {
                    after_eq.trim()
                } else {
                    gs_raw.as_str()
                }
            } else {
                gs_raw.as_str()
            };
            n.open_hole
                || n.kind == crate::scene::NodeKind::Hole
                || crate::lean::is_unresolved_belnap_or_k3_truth(gs_truth)
        })
        .map(|n| n.id)
        .collect();
    let has_unresolved = has_essential_cycle || !unresolved_node_ids.is_empty();

    let bays_json: Vec<Value> = bays
        .iter()
        .map(|b| {
            let bay_has_unresolved = b.nodes.iter().any(|nid| {
                essential_vertices.contains(nid) || unresolved_node_ids.contains(nid)
            });
            json!({
                "id": format!("act-{}", b.id + 1),
                "label": b.label,
                "steps": b.nodes.len(),
                "settled": b.is_settled && !has_essential_cycle && !bay_has_unresolved,
            })
        })
        .collect();

    let loops_json: Vec<Value> = loops
        .iter()
        .filter(|l| l.essential || l.persistence >= 0.25)
        .take(6)
        .enumerate()
        .map(|(i, l)| {
            json!({
                "id": format!("L{}", i + 1),
                "label": l.label,
                "birth": ((l.birth as f64) * 100.0).round() / 100.0,
                "death": ((l.death as f64) * 100.0).round() / 100.0,
                "persistence": ((l.persistence as f64) * 100.0).round() / 100.0,
                "essential": l.essential,
                "vertices": l.vertices,
            })
        })
        .collect();

    let outpost_by_id: HashMap<usize, &str> = proof
        .outposts
        .iter()
        .map(|o| (o.id, o.name.as_str()))
        .collect();
    let holds_json: Vec<Value> = proof
        .nodes
        .iter()
        .filter(|n| n.open_hole)
        .enumerate()
        .map(|(i, n)| {
            let ops: Vec<&str> = proof
                .tethers
                .iter()
                .filter(|t| t.node_id == n.id)
                .filter_map(|t| outpost_by_id.get(&t.outpost_id).copied())
                .collect();
            json!({
                "id": format!("H{}", i + 1),
                "node_id": n.id,
                "title": n.title,
                "outposts": ops,
            })
        })
        .collect();

    // Automatic <50 µs Counterfactual SPOF audit across every outpost!
    let mut spofs: Vec<Value> = Vec::new();
    for op in &proof.outposts {
        let mut cf = CounterfactualState::default();
        cf.toggle_target(Target::Outpost(op.id));
        let rep = cf.evaluate(proof);
        if rep.collapsed_count > 0 || rep.resurrected_count > 0 {
            spofs.push(json!({
                "outpost": op.name,
                "compartment": op.library,
                "poisoned": rep.poisoned_count,
                "collapsed": rep.collapsed_count,
                "resurrected": rep.resurrected_count,
            }));
        }
    }

    let ashby_json = phase_field.map(|pf| {
        json!({
            "runs": pf.runs_count,
            "qed": pf.qed_runs,
            "hold": pf.hold_runs,
            "quarantine": pf.quarantine_runs,
            "vortices": pf.vortices.len(),
            "gravity_wells": pf.wells.len(),
        })
    });

    let diff_json = baseline.map(|base| {
        let d = diff_proofs(proof, base);
        json!({
            "diverges_at": d.first_divergence,
            "delta_steps": (proof.nodes.len() as isize) - (base.nodes.len() as isize),
        })
    });

    let any_bay_unsettled = bays_json
        .iter()
        .any(|b| b.get("settled").and_then(Value::as_bool) == Some(false));
    let sound_to_prove =
        !has_unresolved && !any_bay_unsettled && loops_json.is_empty() && holds_json.is_empty();
    let effective_status = if crate::lean::is_positive_proof_status(&proof.status) && !sound_to_prove {
        "unresolved"
    } else {
        proof.status.as_str()
    };

    let mut out = json!({
        "format": "scry-digest/1",
        "kind": "trace",
        "title": proof.theorem,
        "status": effective_status,
        "steps": proof.nodes.len(),
        "dead_ends": proof.nodes.iter().filter(|n| n.dead_end).count(),
        "bays": bays_json,
        "beta1_loops": loops_json,
        "open_holds": holds_json,
        "counterfactual_spofs": spofs,
        "ashby_phase": ashby_json,
    });
    if let Some(d) = diff_json {
        out["trace_diff"] = d;
    }
    out
}

/// Pretty-printed `scry-digest/1` JSON string for a 4D Git repository (optionally focused on one crate).
pub fn digest_repo_pretty(atlas: &RepoAtlas, focus: Option<&str>) -> String {
    serde_json::to_string_pretty(&digest_repo_focused_json(atlas, focus))
        .unwrap_or_else(|_| "{}".into())
}

/// Pretty-printed `scry-digest/1` JSON string for an execution trace / proof strand.
pub fn digest_trace_pretty(
    proof: &ProofStrand,
    phase_field: Option<&PhaseField>,
    baseline: Option<&ProofStrand>,
) -> String {
    serde_json::to_string_pretty(&digest_trace_with_baseline_json(proof, phase_field, baseline))
        .unwrap_or_else(|_| "{}".into())
}

/// Compile a headless Petition Governance Cockpit DOM JSON card from raw `petition-brief/1` JSON.
pub fn digest_petition_brief_json(raw: &str) -> Result<Value, String> {
    let brief = crate::petition::parse_petition_brief_json(raw).map_err(|e| e.to_string())?;
    let state = crate::petition::PetitionCockpitState::new(brief);
    Ok(crate::petition::render_petition_card_dom(&state))
}

/// Pretty-printed headless Petition Governance Cockpit DOM JSON card from raw `petition-brief/1`.
pub fn digest_petition_brief_pretty(raw: &str) -> Result<String, String> {
    let v = digest_petition_brief_json(raw)?;
    Ok(serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into()))
}

// ---------------------------------------------------------------------------
// Confined `--focus-file` resolution & TOML-aware Cargo.toml leak scanner
// ---------------------------------------------------------------------------

/// Resolve a `--focus-file` path strictly inside `repo_root`:
/// - Rejects empty paths, absolute paths, `..` traversal, and NUL bytes.
/// - Walks every component from the canonicalized `repo_root` via `symlink_metadata`,
///   rejecting any intermediate or leaf symlink as well as non-regular files (FIFOs, dirs).
/// - Confirms the canonical target remains inside `canon_root`.
fn resolve_confined_repo_file(
    repo_root: &Path,
    raw_rel: &str,
) -> Result<(std::path::PathBuf, String), String> {
    use std::path::{Component, PathBuf};

    let trimmed = raw_rel.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("focus-file path must be a non-empty relative path inside repo".to_string());
    }
    let normalized_slashes = trimmed.replace('\\', "/");
    let rel_path = Path::new(&normalized_slashes);
    if rel_path.is_absolute() || normalized_slashes.starts_with('/') {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: absolute paths are not allowed"
        ));
    }

    let mut clean_segments: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                clean_segments.push(seg.to_string_lossy().into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "focus-file `{raw_rel}` rejected: `..` path traversal escapes repo root"
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "focus-file `{raw_rel}` rejected: absolute paths are not allowed"
                ));
            }
        }
    }
    if clean_segments.is_empty() {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: path resolves to repository root"
        ));
    }

    let canon_root = std::fs::canonicalize(repo_root)
        .map_err(|e| format!("failed to canonicalize repo root `{}`: {e}", repo_root.display()))?;

    let mut cur = PathBuf::from(&canon_root);
    let mut leaf_meta = None;
    for (idx, seg) in clean_segments.iter().enumerate() {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|e| format!("focus-file `{raw_rel}` not accessible: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "focus-file `{raw_rel}` rejected: symlink component `{}` is not allowed",
                clean_segments[..=idx].join("/")
            ));
        }
        if idx + 1 == clean_segments.len() {
            leaf_meta = Some(meta);
        }
    }

    let Some(meta) = leaf_meta else {
        return Err(format!("focus-file `{raw_rel}` not found"));
    };
    if !meta.is_file() {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: not a regular file (refusing directory or special file)"
        ));
    }

    let canon_target = std::fs::canonicalize(&cur)
        .map_err(|e| format!("failed to resolve focus-file `{raw_rel}`: {e}"))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: resolves outside repository root"
        ));
    }

    let norm_rel = clean_segments.join("/");
    Ok((canon_target, norm_rel))
}

fn contains_test_support(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("test-support") || lower.contains("test_support")
}

/// Recursively discover all regular `Cargo.toml` manifests inside `repo_root`, skipping
/// `.git`, root `target`, and `node_modules`, with deterministic ordering.
/// Fails closed on unreadable directories, symlinked `Cargo.toml` or symlinked directories,
/// non-regular (FIFO/device) `Cargo.toml` entries, or exceeding depth/count caps.
fn collect_repo_cargo_manifests(
    repo_root: &Path,
) -> Result<Vec<(std::path::PathBuf, String)>, String> {
    const MAX_WALK_DEPTH: usize = 16;
    const MAX_MANIFESTS: usize = 2048;

    let canon_root = std::fs::canonicalize(repo_root)
        .map_err(|e| format!("failed to canonicalize repo root `{}`: {e}", repo_root.display()))?;
    let mut manifests: Vec<(std::path::PathBuf, String)> = Vec::new();
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(canon_root.clone(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("failed to read directory `{}` during Cargo.toml scan: {e}", dir.display()))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                format!(
                    "failed to inspect directory entry in `{}` during Cargo.toml scan: {e}",
                    dir.display()
                )
            })?;
            let ft = entry.file_type().map_err(|e| {
                format!(
                    "failed to stat `{}` during Cargo.toml scan: {e}",
                    entry.path().display()
                )
            })?;
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == "Cargo.toml" {
                if ft.is_symlink() {
                    return Err(format!(
                        "refusing symlinked Cargo.toml manifest `{}` during test-support scan",
                        path.display()
                    ));
                }
                if !ft.is_file() {
                    return Err(format!(
                        "refusing non-regular Cargo.toml entry `{}` during test-support scan",
                        path.display()
                    ));
                }
                if manifests.len() >= MAX_MANIFESTS {
                    return Err(format!(
                        "Cargo.toml scan exceeded maximum manifest count ({MAX_MANIFESTS})"
                    ));
                }
                let canon = std::fs::canonicalize(&path).map_err(|e| {
                    format!(
                        "failed to canonicalize Cargo.toml `{}`: {e}",
                        path.display()
                    )
                })?;
                if !canon.starts_with(&canon_root) {
                    return Err(format!(
                        "Cargo.toml `{}` resolved outside repository root",
                        path.display()
                    ));
                }
                let rel = canon.strip_prefix(&canon_root).map_err(|e| {
                    format!(
                        "failed to relativize Cargo.toml `{}`: {e}",
                        path.display()
                    )
                })?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                manifests.push((canon, rel_str));
                continue;
            }
            if ft.is_symlink() {
                if (depth == 0 && name_str.as_ref() == "target")
                    || matches!(
                        name_str.as_ref(),
                        ".git" | "node_modules" | ".cargo" | ".hg" | ".svn"
                    )
                {
                    continue;
                }
                match std::fs::metadata(&path) {
                    Ok(meta) if meta.is_dir() => {
                        // In-repo directory aliases are skipped (their real target is walked
                        // directly); only symlinks escaping the repository root fail closed.
                        if std::fs::canonicalize(&path)
                            .is_ok_and(|canon| canon.starts_with(&canon_root))
                        {
                            continue;
                        }
                        return Err(format!(
                            "refusing symlinked directory `{}` during Cargo.toml scan",
                            path.display()
                        ));
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(format!(
                            "refusing unresolvable symlink `{}` during Cargo.toml scan: {e}",
                            path.display()
                        ));
                    }
                }
            }
            if ft.is_dir() {
                if (depth == 0 && name_str.as_ref() == "target")
                    || matches!(
                        name_str.as_ref(),
                        ".git" | "node_modules" | ".cargo" | ".hg" | ".svn"
                    )
                {
                    continue;
                }
                if depth >= MAX_WALK_DEPTH {
                    return Err(format!(
                        "Cargo.toml scan exceeded maximum directory depth ({MAX_WALK_DEPTH}) at `{}`",
                        path.display()
                    ));
                }
                stack.push((path, depth + 1));
            }
        }
    }

    manifests.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(manifests)
}

/// Scan a `Cargo.toml` manifest with a zero-dependency TOML-aware parser and return
/// `<rel_path>:<line>` entries for any non-dev dependency referencing `test-support`
/// or `test_support` (case-insensitive) via `[dependencies]`, `[build-dependencies]`,
/// `[workspace.dependencies]`, `[target.<cfg>.dependencies]`, `[target.<cfg>.build-dependencies]`,
/// parent-table dotted keys, subtables, multiline inline tables, Unicode escapes, or
/// `package`/`path` renames. Fails closed on malformed TOML.
pub fn scan_cargo_toml_non_dev_test_support_leaks_checked(
    rel_path: &str,
    text: &str,
) -> Result<Vec<String>, String> {
    let mut leaks: Vec<String> = Vec::new();
    let mut section_path: Vec<String> = Vec::new();

    let mut stmt_buf = String::new();
    let mut stmt_start_line: usize = 0;
    let mut brace_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = scan_toml_line_tracking_ml(
            rel_path,
            line_no,
            raw_line,
            &mut in_ml_basic,
            &mut in_ml_literal,
            &mut brace_depth,
            &mut bracket_depth,
        )?;
        let trimmed = cleaned.trim();

        if stmt_buf.is_empty() {
            if trimmed.is_empty() {
                continue;
            }
            stmt_start_line = line_no;
            stmt_buf.push_str(trimmed);
        } else {
            stmt_buf.push('\n');
            stmt_buf.push_str(&cleaned);
        }

        if !in_ml_basic && !in_ml_literal && brace_depth == 0 && bracket_depth == 0 {
            process_cargo_toml_statement(
                rel_path,
                stmt_start_line,
                &stmt_buf,
                &mut section_path,
                &mut leaks,
            )?;
            stmt_buf.clear();
        }
    }

    if in_ml_basic || in_ml_literal {
        return Err(format!(
            "malformed TOML in `{rel_path}`: unterminated multiline string literal"
        ));
    }
    if brace_depth != 0 || bracket_depth != 0 {
        return Err(format!(
            "malformed TOML in `{rel_path}`: unclosed delimiter (braces={brace_depth}, brackets={bracket_depth})"
        ));
    }
    if !stmt_buf.is_empty() {
        process_cargo_toml_statement(
            rel_path,
            stmt_start_line,
            &stmt_buf,
            &mut section_path,
            &mut leaks,
        )?;
    }

    Ok(leaks)
}

/// Legacy infallible wrapper over `scan_cargo_toml_non_dev_test_support_leaks_checked`.
/// Fails closed by returning a synthetic leak marker if `text` is malformed TOML.
pub fn scan_cargo_toml_non_dev_test_support_leaks(rel_path: &str, text: &str) -> Vec<String> {
    match scan_cargo_toml_non_dev_test_support_leaks_checked(rel_path, text) {
        Ok(leaks) => leaks,
        Err(err) => vec![format!("{rel_path}:1 ({err})")],
    }
}

fn scan_toml_line_tracking_ml(
    rel_path: &str,
    line_no: usize,
    line: &str,
    in_ml_basic: &mut bool,
    in_ml_literal: &mut bool,
    brace_depth: &mut i32,
    bracket_depth: &mut i32,
) -> Result<String, String> {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;

    while i < bytes.len() {
        if *in_ml_basic {
            if escaped {
                escaped = false;
                let ch = line[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == b'\\' {
                escaped = true;
                out.push('\\');
                i += 1;
                continue;
            }
            if line[i..].starts_with("\"\"\"") {
                let mut q = 0usize;
                while i + q < bytes.len() && bytes[i + q] == b'"' {
                    q += 1;
                }
                if q > 5 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: excessive quotes in multiline basic string"
                    ));
                }
                *in_ml_basic = false;
                out.push_str(&line[i..i + q]);
                i += q;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if *in_ml_literal {
            if line[i..].starts_with("'''") {
                let mut q = 0usize;
                while i + q < bytes.len() && bytes[i + q] == b'\'' {
                    q += 1;
                }
                if q > 5 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: excessive quotes in multiline literal string"
                    ));
                }
                *in_ml_literal = false;
                out.push_str(&line[i..i + q]);
                i += q;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_basic {
            if escaped {
                escaped = false;
                let ch = line[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == b'\\' {
                escaped = true;
                out.push('\\');
                i += 1;
                continue;
            }
            if bytes[i] == b'"' {
                in_basic = false;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'#' {
            break;
        }
        if line[i..].starts_with("\"\"\"") {
            *in_ml_basic = true;
            out.push_str("\"\"\"");
            i += 3;
            continue;
        }
        if line[i..].starts_with("'''") {
            *in_ml_literal = true;
            out.push_str("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'"' {
            in_basic = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            in_literal = true;
            out.push('\'');
            i += 1;
            continue;
        }
        match bytes[i] {
            b'{' => *brace_depth += 1,
            b'}' => {
                *brace_depth -= 1;
                if *brace_depth < 0 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: unmatched `}}`"
                    ));
                }
            }
            b'[' => *bracket_depth += 1,
            b']' => {
                *bracket_depth -= 1;
                if *bracket_depth < 0 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: unmatched `]`"
                    ));
                }
            }
            _ => {}
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if in_basic || in_literal {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: unterminated string literal"
        ));
    }

    Ok(out)
}

fn push_leak_once(leaks: &mut Vec<String>, rel_path: &str, line_no: usize) {
    let entry = format!("{rel_path}:{line_no}");
    if leaks.last().map(String::as_str) != Some(entry.as_str()) {
        leaks.push(entry);
    }
}

/// Extract `(dep_name, rest_fields)` if `path` refers to a non-dev Cargo dependency entry.
fn non_dev_dep_components(path: &[String]) -> Option<(&str, &[String])> {
    let refs: Vec<&str> = path.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["dependencies", _, ..] | ["build-dependencies", _, ..] => {
            Some((path[1].as_str(), &path[2..]))
        }
        ["workspace", "dependencies", _, ..] => Some((path[2].as_str(), &path[3..])),
        ["target", _, "dependencies", _, ..] | ["target", _, "build-dependencies", _, ..] => {
            Some((path[3].as_str(), &path[4..]))
        }
        _ => None,
    }
}

fn process_cargo_toml_statement(
    rel_path: &str,
    line_no: usize,
    raw_stmt: &str,
    section_path: &mut Vec<String>,
    leaks: &mut Vec<String>,
) -> Result<(), String> {
    let stmt = raw_stmt.trim();
    if stmt.is_empty() {
        return Ok(());
    }

    if stmt.starts_with("[[") {
        if !stmt.ends_with("]]") || stmt.len() < 4 {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: unclosed array-of-tables header"
            ));
        }
        let header_inner = &stmt[2..stmt.len() - 2];
        let keys = parse_toml_dotted_keys_checked(rel_path, line_no, header_inner)?;
        if keys.is_empty() {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: empty array-of-tables header"
            ));
        }
        *section_path = vec!["__array_table__".to_string()];
        return Ok(());
    }

    if stmt.starts_with('[') {
        if !stmt.ends_with(']') || stmt.len() < 2 {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: unclosed table header"
            ));
        }
        let header_inner = &stmt[1..stmt.len() - 1];
        let keys = parse_toml_dotted_keys_checked(rel_path, line_no, header_inner)?;
        if keys.is_empty() {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: empty table header"
            ));
        }
        if let Some((dep, _)) = non_dev_dep_components(&keys) {
            if contains_test_support(dep) {
                push_leak_once(leaks, rel_path, line_no);
            }
        }
        *section_path = keys;
        return Ok(());
    }

    let Some((lhs, rhs)) = split_toml_kv(stmt) else {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: expected `key = value`"
        ));
    };
    let lhs_keys = parse_toml_dotted_keys_checked(rel_path, line_no, lhs)?;
    if lhs_keys.is_empty() {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: empty key before `=`"
        ));
    }

    let mut full_keys = Vec::with_capacity(section_path.len() + lhs_keys.len());
    full_keys.extend(section_path.iter().cloned());
    full_keys.extend(lhs_keys);

    check_toml_kv_entry(rel_path, line_no, &full_keys, rhs, leaks, 0)
}

fn check_toml_kv_entry(
    rel_path: &str,
    line_no: usize,
    full_keys: &[String],
    rhs: &str,
    leaks: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    const MAX_INLINE_TABLE_DEPTH: usize = 16;
    if depth > MAX_INLINE_TABLE_DEPTH {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: inline table nesting exceeds {MAX_INLINE_TABLE_DEPTH}"
        ));
    }

    if let Some((dep, rest)) = non_dev_dep_components(full_keys) {
        if contains_test_support(dep) {
            push_leak_once(leaks, rel_path, line_no);
        }
        if let Some(field) = rest.first() {
            if matches!(field.as_str(), "package" | "path")
                && toml_value_contains_test_support_checked(rel_path, line_no, rhs)?
            {
                push_leak_once(leaks, rel_path, line_no);
            }
            return Ok(());
        }
    }

    let trimmed = rhs.trim();
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        for item in split_toml_top_level(inner, ',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((k, v)) = split_toml_kv(item) else {
                return Err(format!(
                    "malformed TOML in `{rel_path}:{line_no}`: invalid inline table entry"
                ));
            };
            let k_keys = parse_toml_dotted_keys_checked(rel_path, line_no, k)?;
            if k_keys.is_empty() {
                return Err(format!(
                    "malformed TOML in `{rel_path}:{line_no}`: empty inline table key"
                ));
            }
            let mut child_keys = Vec::with_capacity(full_keys.len() + k_keys.len());
            child_keys.extend(full_keys.iter().cloned());
            child_keys.extend(k_keys);
            check_toml_kv_entry(rel_path, line_no, &child_keys, v, leaks, depth + 1)?;
        }
    } else if non_dev_dep_components(full_keys).is_some() {
        // Validate string escapes on non-dev dependency values so malformed escapes fail closed.
        let _ = unquote_toml_string_checked(rel_path, line_no, trimmed)?;
    }

    Ok(())
}

fn split_toml_kv(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_ml_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if s[i..].starts_with("\"\"\"") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'"' {
                    q += 1;
                }
                in_ml_basic = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_ml_literal {
            if s[i..].starts_with("'''") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'\'' {
                    q += 1;
                }
                in_ml_literal = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if bytes[i] == b'"' {
                in_basic = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if s[i..].starts_with("\"\"\"") {
            in_ml_basic = true;
            i += 3;
            continue;
        }
        if s[i..].starts_with("'''") {
            in_ml_literal = true;
            i += 3;
            continue;
        }
        match bytes[i] {
            b'"' => {
                in_basic = true;
                i += 1;
            }
            b'\'' => {
                in_literal = true;
                i += 1;
            }
            b'=' => return Some((&s[..i], &s[i + 1..])),
            _ => i += s[i..].chars().next().unwrap().len_utf8(),
        }
    }
    None
}

fn split_toml_top_level(s: &str, sep: char) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    let mut brace_depth = 0i32;
    let mut bracket_depth = 0i32;

    while i < bytes.len() {
        if in_ml_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if s[i..].starts_with("\"\"\"") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'"' {
                    q += 1;
                }
                in_ml_basic = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_ml_literal {
            if s[i..].starts_with("'''") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'\'' {
                    q += 1;
                }
                in_ml_literal = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if bytes[i] == b'"' {
                in_basic = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if s[i..].starts_with("\"\"\"") {
            in_ml_basic = true;
            i += 3;
            continue;
        }
        if s[i..].starts_with("'''") {
            in_ml_literal = true;
            i += 3;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        match ch {
            '"' => in_basic = true,
            '\'' => in_literal = true,
            '{' => brace_depth += 1,
            '}' => brace_depth -= 1,
            '[' => bracket_depth += 1,
            ']' => bracket_depth -= 1,
            c if c == sep && brace_depth == 0 && bracket_depth == 0 => {
                parts.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    parts.push(&s[start..]);
    parts
}

fn parse_toml_dotted_keys_checked(
    rel_path: &str,
    line_no: usize,
    raw: &str,
) -> Result<Vec<String>, String> {
    let mut keys = Vec::new();
    for seg in split_toml_top_level(raw, '.') {
        let seg = seg.trim();
        if seg.is_empty() {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: empty dotted key segment"
            ));
        }
        keys.push(unquote_toml_string_checked(rel_path, line_no, seg)?);
    }
    Ok(keys)
}

fn unquote_toml_string_checked(
    rel_path: &str,
    line_no: usize,
    raw: &str,
) -> Result<String, String> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix("\"\"\"").and_then(|s| s.strip_suffix("\"\"\"")) {
        let inner = inner
            .strip_prefix("\r\n")
            .or_else(|| inner.strip_prefix('\n'))
            .unwrap_or(inner);
        return unescape_toml_basic_checked(rel_path, line_no, inner, true);
    }
    if let Some(inner) = t.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")) {
        let inner = inner
            .strip_prefix("\r\n")
            .or_else(|| inner.strip_prefix('\n'))
            .unwrap_or(inner);
        return Ok(inner.to_string());
    }
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return unescape_toml_basic_checked(rel_path, line_no, inner, false);
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    Ok(t.to_string())
}

fn unescape_toml_basic_checked(
    rel_path: &str,
    line_no: usize,
    s: &str,
    is_multiline: bool,
) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        match chars.next() {
                            Some(h) if h.is_ascii_hexdigit() => hex.push(h),
                            _ => {
                                return Err(format!(
                                    "malformed TOML in `{rel_path}:{line_no}`: invalid \\uXXXX escape"
                                ));
                            }
                        }
                    }
                    let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                        format!("malformed TOML in `{rel_path}:{line_no}`: invalid \\u{hex}")
                    })?;
                    let decoded = char::from_u32(cp).ok_or_else(|| {
                        format!(
                            "malformed TOML in `{rel_path}:{line_no}`: invalid Unicode scalar \\u{hex}"
                        )
                    })?;
                    out.push(decoded);
                }
                Some('U') => {
                    let mut hex = String::with_capacity(8);
                    for _ in 0..8 {
                        match chars.next() {
                            Some(h) if h.is_ascii_hexdigit() => hex.push(h),
                            _ => {
                                return Err(format!(
                                    "malformed TOML in `{rel_path}:{line_no}`: invalid \\UXXXXXXXX escape"
                                ));
                            }
                        }
                    }
                    let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                        format!("malformed TOML in `{rel_path}:{line_no}`: invalid \\U{hex}")
                    })?;
                    let decoded = char::from_u32(cp).ok_or_else(|| {
                        format!(
                            "malformed TOML in `{rel_path}:{line_no}`: invalid Unicode scalar \\U{hex}"
                        )
                    })?;
                    out.push(decoded);
                }
                Some(ws) if is_multiline && matches!(ws, ' ' | '\t' | '\n' | '\r') => {
                    // TOML multiline line-ending backslash trims trailing horizontal whitespace + newline + leading whitespace.
                    let mut saw_newline = matches!(ws, '\n' | '\r');
                    while let Some(&next) = chars.peek() {
                        if matches!(next, '\n' | '\r') {
                            saw_newline = true;
                            chars.next();
                        } else if matches!(next, ' ' | '\t') {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if !saw_newline {
                        return Err(format!(
                            "malformed TOML in `{rel_path}:{line_no}`: invalid line-ending backslash"
                        ));
                    }
                }
                Some(other) => {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: invalid escape `\\{other}`"
                    ));
                }
                None => {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: trailing backslash in string"
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn toml_value_contains_test_support_checked(
    rel_path: &str,
    line_no: usize,
    raw: &str,
) -> Result<bool, String> {
    Ok(contains_test_support(&unquote_toml_string_checked(
        rel_path, line_no, raw,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::parse_git_numstat;

    #[test]
    fn bb_r10_0003_focused_co_change_ghosts_filter_extinct_and_sort_deterministically() {
        // 1. Co-commit crates/a with crates/extinct 3 times, then delete crates/extinct (loc == 0).
        // 2. Also co-commit crates/a with 7 live peers (p1..p7) with varied weights and ties so
        //    we verify both `loc > 0` filtering AND `co_commits DESC, peer ASC` before `.take(6)`.
        let mut raw = String::new();
        // Initial creation of crates/a, crates/extinct, and 7 live peers (p1..p7)
        raw.push_str(
            "\
COMMIT|c001|1700000001|init
100\t0\tcrates/a/src/lib.rs
100\t0\tcrates/extinct/src/lib.rs
50\t0\tcrates/p1/src/lib.rs
50\t0\tcrates/p2/src/lib.rs
50\t0\tcrates/p3/src/lib.rs
50\t0\tcrates/p4/src/lib.rs
50\t0\tcrates/p5/src/lib.rs
50\t0\tcrates/p6/src/lib.rs
50\t0\tcrates/p7/src/lib.rs
",
        );
        // 3 more co-commits between crates/a and crates/extinct (weight 4 total)
        for i in 2..=4 {
            raw.push_str(&format!(
                "COMMIT|c00{i}|170000000{i}|extinct_co\n5\t0\tcrates/a/src/lib.rs\n5\t0\tcrates/extinct/src/lib.rs\n"
            ));
        }
        // Delete crates/extinct completely (net loc == 0, extinct)
        raw.push_str("COMMIT|c005|1700000005|delete_extinct\n0\t115\tcrates/extinct/src/lib.rs\n");

        // Give crates/p7 weight 6 (highest), crates/p6 weight 5, crates/p5 weight 4,
        // crates/p4 & crates/p3 tied at weight 3, crates/p2 weight 2, crates/p1 weight 1 (dropped by take(6)).
        let extra_commits: [(&str, usize); 6] = [
            ("crates/p7/src/lib.rs", 5),
            ("crates/p6/src/lib.rs", 4),
            ("crates/p5/src/lib.rs", 3),
            ("crates/p4/src/lib.rs", 2),
            ("crates/p3/src/lib.rs", 2),
            ("crates/p2/src/lib.rs", 1),
        ];
        let mut seq = 10_usize;
        for (file, n) in extra_commits {
            for _ in 0..n {
                seq += 1;
                raw.push_str(&format!(
                    "COMMIT|c{seq:03}|1700000{seq:03}|co\n1\t0\tcrates/a/src/lib.rs\n1\t0\t{file}\n"
                ));
            }
        }

        let atlas = parse_git_numstat("bb_r10_0003", ".", &raw);
        let digest = digest_repo_focused_json(&atlas, Some("crates/a"));

        let extinct = digest["extinct_lots"].as_array().expect("extinct_lots array");
        assert!(
            extinct.iter().any(|v| v.as_str() == Some("crates/extinct")),
            "crates/extinct must be in extinct_lots"
        );

        let ghosts = digest["focused"]["co_change_ghosts"]
            .as_array()
            .expect("focused.co_change_ghosts array");
        assert_eq!(ghosts.len(), 6, "must keep top 6 live couplings");
        assert!(
            ghosts
                .iter()
                .all(|g| g["peer"].as_str() != Some("crates/extinct")),
            "extinct module must never leak into focused.co_change_ghosts: {ghosts:?}"
        );

        let pairs: Vec<(&str, u64)> = ghosts
            .iter()
            .map(|g| (g["peer"].as_str().unwrap(), g["co_commits"].as_u64().unwrap()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("crates/p7", 6),
                ("crates/p6", 5),
                ("crates/p5", 4),
                ("crates/p3", 3),
                ("crates/p4", 3),
                ("crates/p2", 2),
            ],
            "focused.co_change_ghosts must be sorted by co_commits DESC, peer ASC before take(6)"
        );
    }
}
