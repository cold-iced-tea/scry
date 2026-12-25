use super::toml_scan::{
    collect_repo_cargo_manifests, scan_cargo_toml_non_dev_test_support_leaks_checked,
};
use crate::repo::RepoAtlas;
use crate::wards::{
    analyze_cargo_manifests, classify_policy_files, evaluate_wards, normalize_rel_path,
    parse_ward_config, resolve_wards_path, WardConfig, WardViolation,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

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
    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        format!(
            "failed to canonicalize repo root `{}`: {e}",
            repo_root.display()
        )
    })?;
    let mut leaks_out: Vec<String> = Vec::new();
    for (cargo, rel) in collect_repo_cargo_manifests(repo_root)? {
        let dir_name = cargo
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let text = crate::safe_fs::read_confined_regular_string(
            &canon_root,
            Path::new(&rel),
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
        let leaks_res = h_leaks.join().unwrap_or_else(|_| {
            Err("test-support manifest scan worker thread panicked".to_string())
        });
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
        let leaks_res = h_leaks.join().unwrap_or_else(|_| {
            Err("test-support manifest scan worker thread panicked".to_string())
        });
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
            leak.split_once("/Cargo.toml:")
                .is_none_or(|(dir, _)| !crate::wards::is_manifest_dir_excluded(dir, &ws_excludes))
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
            drivers
                .entry(b.as_str())
                .or_default()
                .push((a.as_str(), *w));
        } else if b_in && !a_in {
            *scores.entry(a.as_str()).or_insert(0) += *w;
            drivers
                .entry(a.as_str())
                .or_default()
                .push((b.as_str(), *w));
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
            let (raw, resolved) = crate::cloister::load_wards_raw(repo_root, wp)?;
            let cfg = crate::cloister::parse_wards_toml(&raw)?;
            ward_config = Some(parse_ward_config(&raw).map_err(|e| {
                format!(
                    "invalid wards file {}: {e}",
                    resolved.canonical_path.display()
                )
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
            let mut vow_ids: BTreeSet<String> =
                wards_cfg.vows.iter().map(|v| v.id.clone()).collect();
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

    let ok =
        cycles.is_empty() && test_support_leaks.is_empty() && ward_violations.is_empty() && vows_ok;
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
