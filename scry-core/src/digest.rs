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
    analyze_cargo_manifests, classify_policy_files, evaluate_wards, load_ward_config,
    normalize_rel_path, resolve_wards_path, WardViolation,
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
    for m in &last.modules {
        id_by_name.insert(m.name.as_str(), m.id);
    }

    let mut static_pairs: HashSet<(usize, usize)> = HashSet::new();
    for (from, to) in &atlas.static_deps {
        if let (Some(&u), Some(&v)) = (id_by_name.get(from.as_str()), id_by_name.get(to.as_str())) {
            static_pairs.insert((u.min(v), u.max(v)));
        }
    }

    // Top 8 modules by LOC
    let mut top_mods: Vec<_> = last.modules.iter().filter(|m| m.loc > 0).collect();
    top_mods.sort_by_key(|m| std::cmp::Reverse(m.loc));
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

    // Extinct lots (deleted in git history)
    let extinct: Vec<&str> = last
        .modules
        .iter()
        .filter(|m| m.loc <= 0)
        .map(|m| m.name.as_str())
        .collect();

    // Co-Change Ghost Arches: git co-mutations with ZERO static Cargo import edge!
    let ghost_arches: Vec<Value> = last
        .couplings
        .iter()
        .filter(|c| !static_pairs.contains(&(c.a.min(c.b), c.a.max(c.b))))
        .filter(|c| last.modules[c.a].loc > 0 && last.modules[c.b].loc > 0)
        .take(6)
        .map(|c| {
            json!({
                "a": last.modules[c.a].name,
                "b": last.modules[c.b].name,
                "co_commits": c.weight,
            })
        })
        .collect();

    // 2-hop facade re-exports (e.g. `crates/core -> crates/grep -> [...]`)
    let mut facades: Vec<Value> = Vec::new();
    let mut seen_facades: HashSet<(&str, &str)> = HashSet::new();
    for (from, to) in &atlas.static_deps {
        if !seen_facades.insert((from.as_str(), to.as_str())) {
            continue;
        }
        let mut hop2: Vec<&str> = atlas
            .static_deps
            .iter()
            .filter(|(f2, t2)| f2 == to && t2 != from)
            .map(|(_, t2)| t2.as_str())
            .collect();
        hop2.sort_unstable();
        hop2.dedup();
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
        let mut intra: Vec<String> = Vec::new();
        for (p, _) in &files {
            if !p.ends_with(".rs") {
                continue;
            }
            let Some(src_stem) = Path::new(p).file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Ok(text) = std::fs::read_to_string(root.join(p)) {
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
        let focused_ghosts: Vec<Value> = last
            .couplings
            .iter()
            .filter(|c| c.a == m.id || c.b == m.id)
            .filter(|c| !static_pairs.contains(&(c.a.min(c.b), c.a.max(c.b))))
            .take(6)
            .map(|c| {
                let peer = if c.a == m.id {
                    &last.modules[c.b].name
                } else {
                    &last.modules[c.a].name
                };
                json!({ "peer": peer, "co_commits": c.weight })
            })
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
    /// Optional path to a declarative `.scry-wards.toml` Ward DAG purity policy file.
    pub wards_path: Option<&'a Path>,
}

/// Evaluate hard architectural gates (crate cycles, non-dev `test-support` leaks,
/// optional declarative Ward DAG purity) and soft co-change omens (`u not in delta`,
/// ranked by `sum_{t in delta} co_commits(t, u)` for arches with `weight >= min_weight`)
/// for `git diff --name-only <base>...HEAD`.
/// Returns `(json, ok)` where `ok == false` signals a hard-gate failure (exit 1).
pub fn digest_check_diff_json(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
) -> Result<(Value, bool), String> {
    digest_check_diff_with_options_json(atlas, base_ref, min_weight, &CheckDiffOptions::default())
}

/// Evaluate `scry dom check-diff` with explicit [`CheckDiffOptions`].
pub fn digest_check_diff_with_options_json(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
    opts: &CheckDiffOptions<'_>,
) -> Result<(Value, bool), String> {
    let repo_root = Path::new(&atlas.path);

    // 1. Touched files delta: `<base>...HEAD`, optionally unioned with staged, unstaged,
    //    and untracked non-ignored files when `--working-tree` is enabled.
    let touched = collect_touched_files(repo_root, base_ref, opts.working_tree)?;

    // 2. Load optional `--wards <file>` policy (fail closed on missing/unreadable/invalid TOML).
    let (ward_config, wards_rel_paths) = match opts.wards_path {
        Some(path_arg) => {
            let resolved = resolve_wards_path(repo_root, path_arg)?;
            let cfg = load_ward_config(&resolved.path)?;
            (Some(cfg), resolved.rel_paths)
        }
        None => (None, Vec::new()),
    };

    // 3. TOML-aware manifest analysis (from working tree when `--working-tree`, else `HEAD`).
    let analysis = analyze_cargo_manifests(repo_root, opts.working_tree)?;

    // 4. Hard gate A: zero directed non-dev crate-level cycles.
    let cycles = detect_directed_cycles(&analysis.non_dev_edges);

    // 5. Hard gate B: TOML-aware non-dev `test-support` leaks.
    let test_support_leaks = analysis.test_support_leaks.clone();

    // 6. Hard gate C: optional declarative Ward DAG purity & forbidden source patterns.
    let ward_violations: Vec<WardViolation> = match ward_config.as_ref() {
        Some(cfg) => evaluate_wards(repo_root, opts.working_tree, cfg, &analysis)?,
        None => Vec::new(),
    };
    let ward_violations_json: Vec<Value> = ward_violations.iter().map(WardViolation::to_json).collect();

    // 7. Policy / oracle laundering signal (Threat 3).
    let extra_policy_files: &[String] = ward_config
        .as_ref()
        .map(|cfg| cfg.policy_files.as_slice())
        .unwrap_or(&[]);
    let policy_files_touched =
        classify_policy_files(&touched, &wards_rel_paths, extra_policy_files);

    // 8. Soft Co-Change Advisory (omens): untouched files u ∉ Δ with co_commits >= min_weight.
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

    let ok = cycles.is_empty() && test_support_leaks.is_empty() && ward_violations.is_empty();
    let wards_file_json = opts
        .wards_path
        .map(|p| json!(p.to_string_lossy()))
        .unwrap_or(Value::Null);
    let out = json!({
        "format": "scry-check-diff/1",
        "repo": atlas.name,
        "base": base_ref,
        "working_tree": opts.working_tree,
        "wards_file": wards_file_json,
        "commits_indexed": atlas.frames.len(),
        "touched_files": touched.len(),
        "min_weight": min_weight,
        "ok": ok,
        "hard_gates": {
            "crate_cycles": cycles,
            "non_dev_test_support_leaks": test_support_leaks,
            "ward_violations": ward_violations_json,
        },
        "policy_files_touched": policy_files_touched,
        "omens": omens,
    });
    Ok((out, ok))
}

fn collect_touched_files(
    repo_root: &Path,
    base_ref: &str,
    working_tree: bool,
) -> Result<HashSet<String>, String> {
    let diff_spec = format!("{base_ref}...HEAD");
    let mut touched = run_git_file_list(
        repo_root,
        &["diff", "--no-renames", "--name-only", "-z", &diff_spec],
    )?;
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
    let norm = rel_path.trim_start_matches("./");
    let full = std::path::Path::new(&atlas.path).join(norm);
    let src = std::fs::read_to_string(&full)
        .map_err(|e| format!("read {}: {e}", full.display()))?;
    let bp = crate::house::parse_rust_house(norm, &src);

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
    let bays_json: Vec<Value> = bays
        .iter()
        .map(|b| {
            json!({
                "id": format!("act-{}", b.id + 1),
                "label": b.label,
                "steps": b.nodes.len(),
                "settled": b.is_settled,
            })
        })
        .collect();

    let loops = compute_beta1_persistence(proof);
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
                .filter_map(|t| proof.outposts.get(t.outpost_id).map(|o| o.name.as_str()))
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

    let mut out = json!({
        "format": "scry-digest/1",
        "kind": "trace",
        "title": proof.theorem,
        "status": proof.status,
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
