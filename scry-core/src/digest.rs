//! Headless topological digest compiler (`scry digest --json`).
//!
//! "Payload-free" below has one meaning: no producer-supplied text (titles, tactics, goal
//! states, outpost names, state IDs) appears in the output; nodes are referred to by index.
//! That holds for the compact digest and for anything built with `redacted = true`, and is
//! tested. The default full digest is *not* payload-free: it carries titles and state IDs.
//!
//! Full trace exports preserve every step and diagnosis. The compact trace
//! digest samples the first bays and interventions for a short overview.

use crate::chassis::build_meta_chassis;
use crate::persistence::compute_beta1_persistence;
use crate::phase::PhaseField;
use crate::repo::RepoAtlas;
use crate::scene::{diff_proofs, CounterfactualState, ProofStrand, Target};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Compile a `scry-digest/1` JSON summary of a Git repository. It contains module and file
/// paths, so it is not payload-free.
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
                        .and_then(|r| r.split(|c: char| !c.is_alphanumeric() && c != '_').next())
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
            .filter(|(a, b, _)| {
                focused_file_set.contains(a.as_str()) || focused_file_set.contains(b.as_str())
            })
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

/// The cycle gate reads `atlas.static_deps` only: a cycle that closes through a
/// `[dev-dependencies]` edge is legal in Cargo and is not reported.
///
/// Evaluate hard architectural gates (crate cycles, non-dev `test-support` leaks)
/// and soft co-change omens (`u not in delta`, ranked by `sum_{t in delta} co_commits(t, u)`
/// for arches with `weight >= min_weight`) for `git diff --name-only <base>...HEAD`.
/// Returns `(json, ok)` where `ok == false` signals a hard-gate failure (exit 1).
pub fn digest_check_diff_json(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
) -> Result<(Value, bool), String> {
    let repo_root = Path::new(&atlas.path);

    // 1. Touched files delta from `git diff --name-only <base>...HEAD` (falling back to working tree).
    let diff_spec = format!("{base_ref}...HEAD");
    let diff_out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["-c", "core.quotePath=false", "diff", "--name-only", &diff_spec])
        .output()
        .map_err(|e| format!("failed to run git diff: {e}"))?;
    let touched: HashSet<String> = if diff_out.status.success() {
        String::from_utf8_lossy(&diff_out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    } else {
        return Err(format!(
            "git diff --name-only {diff_spec} failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        ));
    };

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
    fn dfs_cycle<'a>(
        u: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        color: &mut HashMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
        cycles: &mut Vec<String>,
    ) {
        color.insert(u, 1);
        stack.push(u);
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                match color.get(v).copied().unwrap_or(0) {
                    1 => {
                        if let Some(pos) = stack.iter().position(|&x| x == v) {
                            let mut path: Vec<&str> = stack[pos..].to_vec();
                            path.push(v);
                            cycles.push(path.join(" -> "));
                        }
                    }
                    0 => dfs_cycle(v, adj, color, stack, cycles),
                    _ => {}
                }
            }
        }
        stack.pop();
        color.insert(u, 2);
    }
    let mut nodes: Vec<&str> = adj.keys().copied().collect();
    nodes.sort_unstable();
    let mut stack = Vec::new();
    for n in nodes {
        if color.get(n).copied().unwrap_or(0) == 0 {
            dfs_cycle(n, &adj, &mut color, &mut stack, &mut cycles);
        }
    }

    // 3. Hard gate B: no `test-support` crate or feature in a table that ships. Dev tables
    //    are exempt; build and target-specific tables are not.
    let mut test_support_leaks: Vec<String> = Vec::new();
    for (key, cargo) in crate::repo::cargo_manifests(repo_root) {
        if key.contains("test-support") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&cargo) else {
            continue;
        };
        let mut ships = false;
        for (idx, line) in text.lines().enumerate() {
            let s = line.trim();
            let hit = if s.starts_with('[') {
                let parsed = crate::repo::dep_section(s);
                ships = parsed.is_some_and(|(kind, _)| kind != crate::repo::DepKind::Dev);
                ships
                    && parsed
                        .and_then(|p| p.1)
                        .is_some_and(|name| name.contains("test-support"))
            } else {
                ships && !s.starts_with('#') && s.contains("test-support")
            };
            if hit {
                let rel = cargo
                    .strip_prefix(repo_root)
                    .unwrap_or(&cargo)
                    .display()
                    .to_string();
                test_support_leaks.push(format!("{rel}:{}", idx + 1));
            }
        }
    }

    // 4. Soft co-change advisory, from the same ranking `scry query blast-radius` uses.
    let omens: Vec<Value> = crate::repo::rank_co_changes(atlas, &touched, min_weight)
        .into_iter()
        .take(8)
        .map(|o| {
            let drivers: Vec<Value> = o
                .drivers
                .iter()
                .take(4)
                .map(|(t, w)| json!({ "touched": t, "co_commits": w }))
                .collect();
            json!({ "file": o.file, "score": o.score, "drivers": drivers })
        })
        .collect();

    let ok = cycles.is_empty() && test_support_leaks.is_empty();
    let out = json!({
        "format": "scry-check-diff/1",
        "repo": atlas.name,
        "base": base_ref,
        "commits_indexed": atlas.frames.len(),
        "touched_files": touched.len(),
        "min_weight": min_weight,
        "ok": ok,
        "hard_gates": {
            "crate_cycles": cycles,
            "non_dev_test_support_leaks": test_support_leaks,
        },
        "omens": omens,
    });
    Ok((out, ok))
}

/// Render `scry dom check-diff` as pretty JSON plus `(json_str, ok)`.
pub fn digest_check_diff_pretty(
    atlas: &RepoAtlas,
    base_ref: &str,
    min_weight: u32,
) -> Result<(String, bool), String> {
    let (v, ok) = digest_check_diff_json(atlas, base_ref, min_weight)?;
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
    let src = std::fs::read_to_string(&full).map_err(|e| format!("read {}: {e}", full.display()))?;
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

/// Compile a `scry-digest/1` JSON summary of an execution/proof trace (titles included unless
/// redacted),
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
    trace_json(proof, phase_field, baseline, false, false)
}

/// The full digest with every producer-supplied string removed: no titles, labels, state
/// IDs, outpost names or compartments. Nodes, outposts and states are named by index only
/// (`n3`, `o1`), and `status` is passed through only when it is one of [`KNOWN_STATUSES`].
pub fn digest_trace_redacted_json(proof: &ProofStrand, phase_field: Option<&PhaseField>) -> Value {
    trace_json(proof, phase_field, None, false, true)
}

/// The compact digest. Always payload-free: it is built from the redacted digest, so it
/// carries indices, numbers, booleans and a whitelisted status, never producer text.
pub fn compact_digest(proof: &ProofStrand, field: Option<&PhaseField>) -> Value {
    compact_trace(&trace_json(proof, field, None, true, true))
}

/// Status words that reveal no payload. Anything else is reported as `"other"` when redacting.
/// Statuses that do not call for a `failure` section: the run succeeded, is still going, or
/// is waiting on a Hold (reported under `open_holds`).
pub const UNFAILED_STATUSES: [&str; 5] = ["proved", "returned", "ok", "held", "running"];

/// Where an unsuccessful run failed, as node indices: `step` is the first failed step
/// (`dead_end`) with an `Opposes` link to the last node, else the first failed step before
/// the last node, else the last node itself; `after` is the nearest earlier step that did
/// not fail; `failed_steps` counts failed steps other than the last node. Present when the
/// status is not one of [`UNFAILED_STATUSES`] or the last node is a failed step.
pub fn failure_json(proof: &ProofStrand) -> Option<Value> {
    let last = proof.nodes.len().checked_sub(1)?;
    let unsuccessful = !UNFAILED_STATUSES.contains(&proof.status.as_str());
    if !unsuccessful && !proof.nodes[last].dead_end {
        return None;
    }
    let failed: Vec<usize> = (0..last).filter(|&i| proof.nodes[i].dead_end).collect();
    let blames_end = |i: &usize| {
        proof
            .links
            .iter()
            .any(|l| l.style == crate::scene::LinkStyle::Opposes && l.from == *i && l.to == last)
    };
    let step = failed
        .iter()
        .copied()
        .find(blames_end)
        .or(failed.first().copied())
        .unwrap_or(last);
    let mut out = json!({"step": step});
    if let Some(after) = (0..step).rev().find(|&i| !proof.nodes[i].dead_end) {
        out["after"] = json!(after);
    }
    if failed.len() > 1 {
        out["failed_steps"] = json!(failed.len());
    }
    Some(out)
}

pub const KNOWN_STATUSES: [&str; 10] = [
    "proved",
    "held",
    "running",
    "quarantine",
    "quarantined",
    "abstained",
    "failed",
    "refuted",
    "error",
    "timeout",
];

fn trace_json(
    proof: &ProofStrand,
    phase_field: Option<&PhaseField>,
    baseline: Option<&ProofStrand>,
    brief: bool,
    redacted: bool,
) -> Value {
    let visible_ids: HashSet<usize> = proof.nodes.iter().map(|n| n.id).collect();
    let (bays, _) = build_meta_chassis(proof, &visible_ids, [0.0, 0.0, 0.0]);
    let fallback;
    let terrain = if let Some(f) = phase_field {
        f.terrain.as_ref()
    } else {
        fallback = crate::Terrain::compute(std::slice::from_ref(proof));
        &fallback
    };
    let round = |x: f32| (x as f64 * 1000.).round() / 1000. + 0.;
    let samples: Vec<_> = terrain
        .graph
        .steps(proof)
        .into_iter()
        .enumerate()
        .map(|(i, (s, crossed))| {
            let mut step = json!({"node_id":i, "potential_phi":round(s.potential_phi),
                "curl_density":round(s.curl_density), "basin_fate_entropy":round(s.basin_fate_entropy),
                "crossed_separatrix":crossed});
            if !redacted {
                step["state_id"] = json!(crate::terrain::state_key(proof, i));
            }
            step
        })
        .collect();
    let bays_json: Vec<Value> = bays
        .iter()
        .map(|b| {
            let mut bay = json!({
                "id": format!("act-{}", b.id + 1),
                "steps": b.nodes.len(),
                "settled": b.is_settled,
            });
            if !redacted {
                bay["label"] = json!(b.label);
            }
            bay.as_object_mut()
                .unwrap()
                .extend(region(&samples, &b.nodes).as_object().unwrap().clone());
            bay
        })
        .collect();

    let loops = compute_beta1_persistence(proof);
    let loops_json: Vec<Value> = loops
        .iter()
        .filter(|l| l.essential || l.persistence >= 0.25)
        .take(6)
        .enumerate()
        .map(|(i, l)| {
            let mut lp = json!({
                "id": format!("L{}", i + 1),
                "birth": ((l.birth as f64) * 100.0).round() / 100.0,
                "death": ((l.death as f64) * 100.0).round() / 100.0,
                "persistence": ((l.persistence as f64) * 100.0).round() / 100.0,
                "essential": l.essential,
                "vertices": l.vertices,
            });
            if !redacted {
                lp["label"] = json!(l.label);
            }
            lp
        })
        .collect();

    let details = crate::diagnostics::hold_details(proof);
    let holds_json: Vec<Value> = proof
        .nodes
        .iter()
        .filter(|n| n.open_hole)
        .enumerate()
        .map(|(i, n)| {
            let ops: Vec<String> = proof
                .tethers
                .iter()
                .filter(|t| t.node_id == n.id)
                .filter_map(|t| proof.outposts.get(t.outpost_id))
                .map(|o| {
                    if redacted {
                        format!("o{}", o.id)
                    } else {
                        o.name.clone()
                    }
                })
                .collect();
            let mut hold = json!({"id": format!("H{}", i + 1), "node_id": n.id, "outposts": ops});
            if let Some(detail) = details.get(&n.id) {
                hold["kind"] = detail["kind"].clone();
                if !detail["opinions"].is_null() {
                    hold["opinions"] = detail["opinions"].clone();
                }
            }
            if !redacted {
                hold["title"] = json!(n.title);
            }
            hold
        })
        .collect();

    // Automatic <50 µs Counterfactual SPOF audit across every outpost!
    let mut spofs: Vec<Value> = Vec::new();
    for op in proof.outposts.iter().filter(|_| !brief) {
        let mut cf = CounterfactualState::default();
        cf.toggle_target(Target::Outpost(op.id));
        let rep = cf.evaluate(proof);
        if rep.collapsed_count > 0 || rep.resurrected_count > 0 {
            let mut spof = json!({
                "outpost": if redacted { format!("o{}", op.id) } else { op.name.clone() },
                "poisoned": rep.poisoned_count,
                "collapsed": rep.collapsed_count,
                "resurrected": rep.resurrected_count,
            });
            if !redacted {
                spof["compartment"] = json!(op.library);
            }
            spofs.push(spof);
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

    let taint: Vec<Value> = crate::taint_roots(proof)
        .into_iter()
        .map(|(rejected, roots)| json!({"rejected": rejected, "roots": roots}))
        .collect();
    let status = if !redacted || KNOWN_STATUSES.contains(&proof.status.as_str()) {
        proof.status.as_str()
    } else {
        "other"
    };
    let mut out = json!({
        "format": "scry-digest/1",
        "kind": "trace",
        "status": status,
        "steps": proof.nodes.len(),
        "dead_ends": proof.nodes.iter().filter(|n| n.dead_end).count(),
        "bays": bays_json,
        "active_step": samples.last(),
        "step_fields": samples,
        "diagnostics": diagnostics_json(proof),
        "beta1_loops": loops_json,
        "taint_roots": taint,
        "open_holds": holds_json,
        "counterfactual_spofs": spofs,
        "ashby_phase": ashby_json,
    });
    if !redacted {
        out["title"] = json!(proof.theorem);
    }
    if let Some(mut failure) = failure_json(proof) {
        if !redacted {
            if let Some(step) = failure["step"].as_u64() {
                failure["title"] = json!(proof.nodes[step as usize].title);
            }
        }
        out["failure"] = failure;
    }
    if !brief {
        // Redacted, a state is named by the first node that carries it (`n4`), or `s?` when it
        // only occurs in other runs of the ensemble.
        let mut first: std::collections::HashMap<String, usize> = Default::default();
        for i in (0..proof.nodes.len()).rev() {
            first.insert(crate::terrain::state_key(proof, i).into_owned(), i);
        }
        let name = |state: &str| -> Value {
            if !redacted {
                json!(state)
            } else {
                first.get(state).map_or(json!("s?"), |i| json!(format!("n{i}")))
            }
        };
        out["transition_fields"] = Value::Array(
            terrain
                .graph
                .edges
                .iter()
                .map(|e| {
                    json!({
                        "from":name(&e.from),"to":name(&e.to),"flux":e.flux,
                        "curl_magnitude":e.circulation.abs(),
                        "harmonic":e.harmonic,"crossed_separatrix":e.crossed_separatrix
                    })
                })
                .collect(),
        );
    }
    if let Some(d) = diff_json {
        out["trace_diff"] = d;
    }
    out
}

/// Pretty-printed `scry-digest/1` JSON string for a 4D Git repository (optionally focused on one crate).
pub fn digest_repo_pretty(atlas: &RepoAtlas, focus: Option<&str>) -> String {
    serde_json::to_string_pretty(&digest_repo_focused_json(atlas, focus)).unwrap_or_else(|_| "{}".into())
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

fn diagnostics_json(proof: &ProofStrand) -> Value {
    encode_diagnostics(proof, &crate::diagnose(proof))
}

/// Serialize an audit. Resurrection hazards are split by what has to happen for the blocked
/// node to go live, because the two are easily conflated and call for different responses:
///
/// - `reinstatements`: defeating **node** `target` reinstates `revives`. This is ordinary
///   dialectics, an argument coming back once its attacker falls.
/// - `expiry_hazards`: losing **evidence** `outpost` (revoked, expired, stale) makes `revives`
///   go live with nobody arguing for it. `anchors` are the nodes resting on that evidence.
pub(crate) fn encode_diagnostics(proof: &ProofStrand, d: &crate::Diagnostics) -> Value {
    use crate::diagnostics::Product;
    fn clauses<T>(p: &Product<T>, encode: impl Fn(&T) -> Value) -> Vec<Value> {
        p.clauses
            .iter()
            .map(|c| {
                let alternatives: Vec<_> = c
                    .alternatives
                    .iter()
                    .map(|set| set.iter().map(&encode).collect::<Vec<_>>())
                    .collect();
                json!({"alternatives":alternatives})
            })
            .collect()
    }

    let id = |t: &Target| match t {
        Target::Node(i) => json!(format!("n{i}")),
        Target::Outpost(i) => json!(format!("o{i}")),
    };
    let cuts: Vec<_> = d
        .keystones
        .iter()
        .map(|(i, p)| json!({"verdict":i,"total_combinations":p.total_combinations,"clauses":clauses(p,id)}))
        .collect();
    let mut reinstatements = vec![];
    let mut expiry = vec![];
    for (t, live) in &d.resurrection_hazards {
        match *t {
            Target::Node(_) => reinstatements.push(json!({"target":id(t),"revives":live})),
            Target::Outpost(o) => {
                let mut anchors: Vec<usize> = proof
                    .tethers
                    .iter()
                    .filter(|x| x.outpost_id == o && !x.dead_end && x.node_id < proof.nodes.len())
                    .map(|x| x.node_id)
                    .collect();
                anchors.sort_unstable();
                anchors.dedup();
                expiry.push(json!({"outpost":id(t),"anchors":anchors,"revives":live}))
            }
        }
    }
    if !proof.identity.pin_meta.is_empty() {
        for entry in &mut expiry {
            entry["latched"] = json!(false);
        }
        for (t, latched) in crate::polarity::blockers(proof) {
            if expiry.iter().any(|e| e["outpost"] == id(&t)) {
                continue;
            }
            match t {
                Target::Outpost(o) => {
                    let anchors: Vec<_> = proof
                        .tethers
                        .iter()
                        .filter(|a| a.outpost_id == o && !a.dead_end)
                        .map(|a| a.node_id)
                        .collect();
                    expiry.push(json!({"outpost":id(&t),"anchors":anchors,"revives":[],"latched":latched,"static":true}));
                }
                Target::Node(_) if proof.identity.pin_meta.contains_key(&t) => expiry
                    .push(json!({"pin":id(&t),"anchors":[],"revives":[],"latched":latched,"static":true})),
                _ => {}
            }
        }
    }
    let fix = |r: &crate::Resolution| match r {
        crate::Resolution::Pin(i) => json!({"pin":i}),
        crate::Resolution::Edge(a, b) => json!({"edge":[a,b]}),
    };
    let ties: Vec<_> = d
        .hold_tie_breakers
        .iter()
        .map(|(i, p)| {
            let mut tie =
                json!({"hold":i,"total_combinations":p.total_combinations,"clauses":clauses(p,fix)});
            if d.search_truncated.contains(i) {
                // One verified repair, not every minimum-size one: the search hit its budget.
                tie["truncated"] = json!(true);
            }
            tie
        })
        .collect();
    let unresolved: Vec<_> = d
        .search_truncated
        .iter()
        .filter(|g| !d.hold_tie_breakers.iter().any(|(i, _)| i == *g))
        .collect();
    let mut out = json!({"keystones":cuts,"reinstatements":reinstatements,"expiry_hazards":expiry,
        "hold_tie_breakers":ties});
    if !unresolved.is_empty() {
        out["hold_search_gave_up"] = json!(unresolved);
    }
    if d.pair_cuts_truncated {
        out["keystone_pairs_truncated"] = json!(true);
    }
    out
}

// In the compact dialect a cycle [a,b,c] means remove one of a→b,b→c,c→a.
// Other clauses keep explicit sets so no independence is implied by truncation.
fn compact_clause(clause: &Value) -> Value {
    let sets = clause["alternatives"].as_array().unwrap();
    let mut edges = std::collections::BTreeMap::new();
    for set in sets {
        if set.as_array().unwrap().len() != 1 || !set[0]["edge"].is_array() {
            return clause.clone();
        }
        let e = &set[0]["edge"];
        edges.insert(e[0].as_u64().unwrap(), e[1].as_u64().unwrap());
    }
    let start = *edges.keys().next().unwrap();
    let mut v = start;
    let mut ring = vec![];
    while let Some(next) = edges.remove(&v) {
        ring.push(v);
        v = next;
    }
    if v == start && ring.len() == sets.len() {
        json!({"cycle":ring})
    } else {
        clause.clone()
    }
}

/// Reduce a redacted digest to the compact form.
///
/// Kept, because each is the answer to a diagnostic question that the counts alone cannot
/// give: which nodes form a loop, where a rejected value came from, which Holds are open,
/// what one more lost piece of evidence would let through, and how to break a deadlock.
pub(crate) fn compact_trace(out: &Value) -> Value {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let d = &out["diagnostics"];
    let ties = list(&d["hold_tie_breakers"]);
    let mut examples = vec![];
    let mut bytes = 0;
    for gate in &ties {
        let clauses: Vec<_> = list(&gate["clauses"]).iter().map(compact_clause).collect();
        let mut item =
            json!({"hold":gate["hold"],"total_combinations":gate["total_combinations"],"clauses":clauses});
        if gate["truncated"] == true {
            item["truncated"] = json!(true);
        }
        if bytes + item.to_string().len() > 350 {
            item = json!({"hold":gate["hold"],"total_combinations":gate["total_combinations"],"query":"resolve-hold"});
        }
        bytes += item.to_string().len();
        if bytes > 350 {
            break;
        }
        examples.push(item);
    }
    let cuts = list(&d["keystones"]);
    let reinstatements = list(&d["reinstatements"]);
    let expiry = list(&d["expiry_hazards"]);
    let total = |items: &[Value]| {
        items
            .iter()
            .map(|v| v["total_combinations"].as_u64())
            .try_fold(0u64, |n, x| n.checked_add(x?))
    };
    // A long run of consecutive nodes is written as its two ends.
    let nodes = |ids: &Value| -> (&'static str, Value) {
        let v: Vec<u64> = list(ids).iter().filter_map(Value::as_u64).collect();
        if v.len() > 4 && v.windows(2).all(|w| w[1] == w[0] + 1) {
            ("span", json!([v[0], v[v.len() - 1]]))
        } else if v.len() > 12 {
            ("first_nodes", json!(v[..12]))
        } else {
            ("nodes", json!(v))
        }
    };
    // A loop already spelled out as a `cycle` clause of a Hold is not listed a second time;
    // it still counts toward `loops_total`.
    let sorted = |ids: &Value| {
        let mut v: Vec<u64> = list(ids).iter().filter_map(Value::as_u64).collect();
        v.sort_unstable();
        v
    };
    let shown_cycles: Vec<Vec<u64>> = examples
        .iter()
        .flat_map(|e| list(&e["clauses"]))
        .filter(|c| c["cycle"].is_array())
        .map(|c| sorted(&c["cycle"]))
        .collect();
    let loops: Vec<Value> = list(&out["beta1_loops"])
        .iter()
        .filter(|l| !shown_cycles.contains(&sorted(&l["vertices"])))
        .take(3)
        .map(|l| {
            let (key, ids) = nodes(&l["vertices"]);
            json!({"persistence": l["persistence"], "essential": l["essential"], key: ids})
        })
        .collect();
    let holds: Vec<Value> = list(&out["open_holds"])
        .iter()
        .map(|h| h["node_id"].clone())
        .collect();
    let taint = list(&out["taint_roots"]);
    let mut active = out["active_step"].clone();
    if let Some(a) = active.as_object_mut() {
        a.remove("state_id");
    }
    // A section with nothing in it is left out: an absent key means "none". A `*_total` key
    // appears only when the list beside it was cut short.
    let mut summary = json!({"format":out["format"],"status":out["status"],"steps":out["steps"],
        "active_step":active,"bay_count":list(&out["bays"]).len()});
    let mut put = |key: &str, shown: Vec<Value>, total: usize| {
        if total > shown.len() {
            summary[format!("{key}_total")] = json!(total);
        }
        if !shown.is_empty() {
            summary[key] = Value::Array(shown);
        }
    };
    put("loops", loops, list(&out["beta1_loops"]).len());
    put("open_holds", holds.iter().take(6).cloned().collect(), holds.len());
    put("taint", taint.iter().take(3).cloned().collect(), taint.len());
    let rich: Vec<Value> = list(&out["open_holds"])
        .into_iter()
        .filter(|h| !h["kind"].is_null())
        .take(6)
        .map(|h| {
            let mut item = json!({"node_id":h["node_id"],"kind":h["kind"]});
            if let Some(values) = h["opinions"].as_object() {
                item["opinions"] = Value::Object(
                    values
                        .iter()
                        .take(4)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                );
            }
            item
        })
        .collect();
    if !rich.is_empty() {
        summary["hold_details"] = json!(rich);
    }
    if out["failure"].is_object() {
        let mut failure = out["failure"].clone();
        if let Some(f) = failure.as_object_mut() {
            f.remove("title");
        }
        summary["failure"] = failure;
    }
    let mut diagnostics = json!({});
    if !cuts.is_empty() {
        diagnostics["keystones"] = json!({"count":total(&cuts),
            "verdicts":cuts.iter().take(6).map(|x|&x["verdict"]).collect::<Vec<_>>()});
    }
    if !reinstatements.is_empty() {
        diagnostics["reinstatements"] = json!({"count":reinstatements.len(),
            "targets":reinstatements.iter().take(3).map(|x|&x["target"]).collect::<Vec<_>>()});
    }
    if !expiry.is_empty() {
        diagnostics["expiry_hazards"] = json!(expiry.iter().take(2).collect::<Vec<_>>());
        if expiry.len() > 2 {
            diagnostics["expiry_hazards_total"] = json!(expiry.len());
        }
    }
    if !ties.is_empty() {
        diagnostics["hold_tie_breakers"] =
            json!({"count":total(&ties),"gates":ties.len(),"examples":examples});
    }
    if !d["hold_search_gave_up"].is_null() {
        diagnostics["hold_search_gave_up"] = d["hold_search_gave_up"].clone();
    }
    if d["keystone_pairs_truncated"] == true {
        diagnostics["keystone_pairs_truncated"] = json!(true);
    }
    summary["diagnostics"] = diagnostics;
    // Ensemble fields say something only when there is an ensemble.
    if out["ashby_phase"]["runs"].as_u64().is_some_and(|runs| runs > 1) {
        summary["ashby_phase"] = out["ashby_phase"].clone();
        if bytes < 150 {
            summary["bays"] = Value::Array(
                list(&out["bays"])
                    .iter()
                    .take(6)
                    .map(|b| {
                        json!([
                            b["potential_phi"],
                            b["curl_density"],
                            b["basin_fate_entropy"],
                            b["crossed_separatrix"]
                        ])
                    })
                    .collect(),
            );
        }
    }
    summary
}

fn region(steps: &[Value], ids: &[usize]) -> Value {
    let mut peak = 0f64;
    let mut entropy = 0f64;
    let mut phi = 0f64;
    let mut crossed = false;
    for &i in ids {
        peak = peak.max(steps[i]["curl_density"].as_f64().unwrap());
        entropy = entropy.max(steps[i]["basin_fate_entropy"].as_f64().unwrap());
        phi += steps[i]["potential_phi"].as_f64().unwrap();
        crossed |= steps[i]["crossed_separatrix"] == true;
    }
    json!({"potential_phi":(phi*1000./ids.len().max(1) as f64).round()/1000.,
        "curl_density":peak,"basin_fate_entropy":entropy,"crossed_separatrix":crossed})
}

/// Serialize a trace for the CLI. `compact` is always payload-free; `redacted` strips producer
/// text from the full digest or DOM as well.
pub fn trace_export(
    proof: &ProofStrand,
    field: Option<&PhaseField>,
    base: Option<&ProofStrand>,
    dom: bool,
    compact: bool,
    redacted: bool,
) -> String {
    if compact {
        return compact_digest(proof, field).to_string();
    }
    let mut out = trace_json(proof, field, base, false, redacted);
    if dom {
        out["format"] = json!("scry-dom/1")
    }

    serde_json::to_string_pretty(&out).unwrap()
}
