//! Headless, payload-free topological digest compiler (`scry digest --json`).
//!
//! Compresses a 100k-LOC repository or multi-act execution trace into a compact
//! `<400`-token JSON summary for LLM agents and coordinator daemons — zero display,
//! zero GPU, and zero confidential payload leakage.

mod check_diff;
mod toml_scan;

pub use check_diff::{
    check_diff_repo_with_options_pretty, check_diff_repo_with_wards_pretty, detect_directed_cycles,
    digest_check_diff_json, digest_check_diff_pretty, digest_check_diff_with_options_json,
    digest_check_diff_with_options_pretty, digest_check_diff_with_wards_json,
    digest_check_diff_with_wards_pretty, validate_git_base_ref, CheckDiffOptions,
};
pub use toml_scan::{
    scan_cargo_toml_non_dev_test_support_leaks, scan_cargo_toml_non_dev_test_support_leaks_checked,
};

use toml_scan::resolve_confined_repo_file;

use crate::chassis::build_meta_chassis;
use crate::persistence::compute_beta1_persistence;
use crate::phase::PhaseField;
use crate::repo::RepoAtlas;
use crate::scene::{diff_proofs, CounterfactualState, ProofStrand, Target};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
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

    let mut extra_refused: Vec<(String, String)> = Vec::new();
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
            if let Some(cr) = canon_root.as_deref() {
                match crate::safe_fs::read_confined_in_repo_string_checked(
                    cr,
                    Path::new(p),
                    crate::cloister::MAX_INPUT_BYTES,
                ) {
                    Ok(text) => {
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
                    Err(crate::safe_fs::ConfinedReadError::NotFound(_)) => {}
                    Err(crate::safe_fs::ConfinedReadError::Refused(reason)) => {
                        extra_refused.push((p.clone(), reason));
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
    let mut refused = atlas.refused_files.clone();
    refused.extend(extra_refused);
    refused.sort();
    refused.dedup();
    if !refused.is_empty() {
        out["refused_files"] = json!(refused
            .into_iter()
            .map(|(path, reason)| json!({ "path": path, "reason": reason }))
            .collect::<Vec<_>>());
    }
    out
}

/// LOD 2 "House Floorplan" DOM digest for a single Rust file inside a repository:
/// emits wings, rooms (with area/branch/hazard metrics and folded boilerplate closets),
/// intra-file call/type hallways, god_rooms, untested_pub_doors, and the Fiedler min-cut
/// `suggested_split_seam`.
pub fn digest_repo_file_json(atlas: &RepoAtlas, rel_path: &str) -> Result<Value, String> {
    let repo_root = Path::new(&atlas.path);
    let (_canon_file, norm_rel) = resolve_confined_repo_file(repo_root, rel_path)?;
    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        format!(
            "failed to canonicalize repo root `{}`: {e}",
            repo_root.display()
        )
    })?;
    let src = crate::safe_fs::read_confined_regular_string(
        &canon_root,
        Path::new(&norm_rel),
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

    let bays_json: Vec<Value> =
        bays.iter()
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
    let effective_status =
        if crate::lean::is_positive_proof_status(&proof.status) && !sound_to_prove {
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
    serde_json::to_string_pretty(&digest_trace_with_baseline_json(
        proof,
        phase_field,
        baseline,
    ))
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

#[cfg(test)]
mod tests;
