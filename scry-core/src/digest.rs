//! Headless, payload-free topological digest compiler (`scry digest --json`).
//!
//! Compresses a 100k-LOC repository or multi-act execution trace into a compact
//! `<400`-token JSON summary for LLM agents and coordinator daemons — zero display,
//! zero GPU, and zero confidential payload leakage.

use crate::chassis::build_meta_chassis;
use crate::persistence::compute_beta1_persistence;
use crate::phase::PhaseField;
use crate::repo::RepoAtlas;
use crate::scene::{CounterfactualState, ProofStrand, Target};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// Compile a compact, payload-free `scry-digest/1` JSON summary of a 4D Git repository.
pub fn digest_repo_json(atlas: &RepoAtlas) -> Value {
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

    json!({
        "format": "scry-digest/1",
        "kind": "repo",
        "name": atlas.name,
        "commits_indexed": atlas.frames.len(),
        "total_loc": last.total_loc,
        "top_modules": modules_json,
        "extinct_lots": extinct,
        "co_change_ghost_arches": ghost_arches,
        "facade_reexports": facades,
    })
}

/// Compile a compact, payload-free `scry-digest/1` JSON summary of an execution/proof trace,
/// including Macro Epoch Bays, essential $\beta_1$ cycles, open `Hold` obligations,
/// automatic Counterfactual SPOF audit across all outposts, and Ashby basin counts.
pub fn digest_trace_json(proof: &ProofStrand, phase_field: Option<&PhaseField>) -> Value {
    let visible_ids: HashSet<usize> = proof.nodes.iter().map(|n| n.id).collect();
    let (bays, _) = build_meta_chassis(proof, &visible_ids, [0.0, 0.0, 0.0]);
    let bays_json: Vec<Value> = bays
        .iter()
        .map(|b| {
            json!({
                "bay": b.id + 1,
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
        .map(|l| {
            json!({
                "label": l.label,
                "birth": (l.birth * 100.0).round() / 100.0,
                "death": (l.death * 100.0).round() / 100.0,
                "persistence": (l.persistence * 100.0).round() / 100.0,
                "essential": l.essential,
                "vertices": l.vertices,
            })
        })
        .collect();

    let holds_json: Vec<Value> = proof
        .nodes
        .iter()
        .filter(|n| n.open_hole)
        .map(|n| {
            let ops: Vec<&str> = proof
                .tethers
                .iter()
                .filter(|t| t.node_id == n.id)
                .filter_map(|t| proof.outposts.get(t.outpost_id).map(|o| o.name.as_str()))
                .collect();
            json!({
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

    json!({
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
    })
}

/// Pretty-printed `scry-digest/1` JSON string for a 4D Git repository.
pub fn digest_repo_pretty(atlas: &RepoAtlas) -> String {
    serde_json::to_string_pretty(&digest_repo_json(atlas)).unwrap_or_else(|_| "{}".into())
}

/// Pretty-printed `scry-digest/1` JSON string for an execution trace / proof strand.
pub fn digest_trace_pretty(proof: &ProofStrand, phase_field: Option<&PhaseField>) -> String {
    serde_json::to_string_pretty(&digest_trace_json(proof, phase_field))
        .unwrap_or_else(|_| "{}".into())
}
