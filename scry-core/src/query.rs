//! Read-only operations over parsed traces and repository snapshots.
//! All IDs in results are dense node indices or qualified n / o indices.
use crate::{
    diagnostics::{audit, Circuit, Label, Scope},
    digest, Diagnostics, PhaseField, ProofStrand, RepoAtlas, Target,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};

fn lookup(p: &ProofStrand, id: &str, only_node: bool) -> Result<Target, String> {
    let id = id.trim();
    if id.is_empty() {
        return Err("empty target".into());
    }
    let node = |n| {
        if n < p.nodes.len() {
            Ok(Target::Node(n))
        } else {
            Err(format!("unknown node {id}"))
        }
    };
    let post = |n| {
        if !only_node && n < p.outposts.len() {
            Ok(Target::Outpost(n))
        } else {
            Err(format!("unknown outpost {id}"))
        }
    };
    if let Some(n) = id
        .strip_prefix('n')
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n < p.nodes.len())
    {
        return node(n);
    }
    if !only_node {
        if let Some(n) = id
            .strip_prefix('o')
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n < p.outposts.len())
        {
            return post(n);
        }
    }
    let ni = p
        .identity
        .nodes
        .iter()
        .position(|s| s == id.strip_prefix("node:").unwrap_or(id));
    let oi = p
        .identity
        .outposts
        .iter()
        .position(|s| s == id.strip_prefix("outpost:").unwrap_or(id));
    if !only_node && ni.is_some() && oi.is_some() {
        return Err("ambiguous ID, use node: or outpost:".into());
    }
    if let Some(i) = ni {
        return node(i);
    }
    if let Some(i) = oi.filter(|_| !only_node) {
        return post(i);
    }
    if let Ok(i) = id.parse::<usize>() {
        return node(i);
    }
    Err(format!("unknown target {id}"))
}
fn node(p: &ProofStrand, id: &str) -> Result<usize, String> {
    match lookup(p, id, true)? {
        Target::Node(i) => Ok(i),
        _ => Err("node required".into()),
    }
}
fn label(s: Label) -> &'static str {
    if s.yes != 0 {
        "IN"
    } else if s.no != 0 {
        "OUT"
    } else {
        "UNKNOWN"
    }
}
pub fn digest(p: &ProofStrand, field: Option<&PhaseField>) -> Value {
    digest::compact_digest(p, field)
}

pub fn explain(p: &ProofStrand, target: &str) -> Result<Value, String> {
    explain_with(p, target, false)
}
pub fn explain_with(
    p: &ProofStrand,
    target: &str,
    include_secondary: bool,
) -> Result<Value, String> {
    let i = node(p, target)?;
    let game = crate::game_prov::Game::new(p);
    let mut nodes = BTreeSet::from([i]);
    let moves: Vec<_> = game
        .paths(i, include_secondary)
        .into_iter()
        .map(|(a, b, k)| {
            nodes.insert(b);
            json!({"from":a,"to":b,"kind":k.code(),"stage":game.stage[a],"to_stage":game.stage[b]})
        })
        .collect();
    let stages: Vec<_> = nodes
        .into_iter()
        .map(|v| json!({"node":v,"stage":game.stage[v]}))
        .collect();
    let c = Circuit::new(p);
    let base = c.solve(&[], &[]);
    let mut upstream = BTreeSet::new();
    let mut pending = vec![i];
    let mut blockers = BTreeSet::new();
    let mut unresolved = BTreeSet::new();
    while let Some(v) = pending.pop() {
        if !upstream.insert(v) {
            continue;
        }
        for &a in &c.attacks[v] {
            if base[a].yes != 0 {
                blockers.insert(a);
            }
            if base[a].yes | base[a].no == 0 {
                unresolved.insert(a);
            }
            // Keep a grounded defense as a potential support witness.
            if base[a].no != 0 {
                pending.extend(c.attacks[a].iter().filter(|&&d| base[d].yes != 0));
            }
        }
        for &j in c.supports[v].iter().chain(&c.voters[v]) {
            if base[j].yes | base[j].no == 0 {
                unresolved.insert(j);
            }
            if base[j].no != 0 {
                blockers.insert(j);
            }
            pending.push(j);
        }
    }
    upstream.remove(&i);
    // For IN, greedily withhold upstream facts (unknown, never false)
    // until each remaining support is necessary for this witness.
    if base[i].yes != 0 {
        let mut withheld = vec![];
        upstream.retain(|&j| {
            if base[j].yes == 0 {
                return false;
            }
            withheld.push((Target::Node(j), 0, u64::MAX));
            if c.solve(&withheld, &[])[i].yes != 0 {
                false
            } else {
                withheld.pop();
                true
            }
        });
    } else {
        upstream.retain(|&j| base[j].yes != 0)
    }
    let anchors: BTreeSet<_> = p
        .tethers
        .iter()
        .filter(|t| !t.dead_end && (t.node_id == i || upstream.contains(&t.node_id)))
        .map(|t| format!("o{}", t.outpost_id))
        .collect();
    Ok(
        json!({"primary_moves":moves,"stages":stages,"stage":game.stage[i],"target":i,"state_id":crate::terrain::state_key(p,i),"label":label(base[i]),"support":upstream,"outposts":anchors,"active_blockers":blockers,"unknown":unresolved}),
    )
}

pub fn counterfactual(p: &ProofStrand, poison: &[&str]) -> Result<Value, String> {
    if poison.is_empty() {
        return Err("at least one target required".into());
    }
    let injections = poison
        .iter()
        .map(|id| lookup(p, id, false).map(|t| (t, u64::MAX, 0)))
        .collect::<Result<Vec<_>, _>>()?;
    let c = Circuit::new(p);
    let before = c.solve(&[], &[]);
    let after = c.solve(&injections, &[]);
    let mut collapsed = vec![];
    let mut survived = vec![];
    let mut resurrected = vec![];
    for i in 0..after.len() {
        match (before[i].yes != 0, after[i].yes != 0) {
            (true, false) => collapsed.push(i),
            (true, true) => survived.push(i),
            (false, true) => resurrected.push(i),
            _ => {}
        }
    }
    Ok(json!({"collapsed":collapsed,"survived":survived,"resurrected":resurrected}))
}

pub fn keystones(p: &ProofStrand, target: &str) -> Result<Value, String> {
    let i = node(p, target)?;
    keystones_at(p, i, 4)
}
pub fn keystones_with(p: &ProofStrand, target: &str, cap: usize) -> Result<Value, String> {
    keystones_at(p, node(p, target)?, cap)
}
fn keystones_at(p: &ProofStrand, i: usize, cap: usize) -> Result<Value, String> {
    if cap == 0 {
        return Err("cut size must be positive".into());
    }
    let mut d = Diagnostics::default();
    let c = Circuit::new(p);
    if cap == 2 {
        d = audit(p, Scope::Cuts(i));
    } else if c.solve(&[], &[])[i].yes != 0 {
        let mut reached = BTreeSet::new();
        let mut stack = vec![i];
        while let Some(j) = stack.pop() {
            if reached.insert(j) {
                stack.extend(&c.supports[j]);
                stack.extend(&c.attacks[j]);
                stack.extend(&c.voters[j]);
            }
        }
        let mut targets: Vec<_> = c
            .tethers
            .iter()
            .enumerate()
            .filter_map(|(o, ns)| {
                ns.iter()
                    .any(|j| reached.contains(j))
                    .then_some(Target::Outpost(o))
            })
            .collect();
        targets.extend(
            reached
                .into_iter()
                .filter(|&j| j != i && !p.nodes[j].open_hole && !c.absent[j])
                .map(Target::Node),
        );
        if !targets.is_empty() {
            let sets = crate::gate::interventions(&c, &[], &targets, &[i], cap)?;
            let mut cuts: Vec<Vec<_>> = sets
                .into_iter()
                .map(|set| set.into_iter().map(|k| targets[k / 2]).collect())
                .collect();
            cuts.sort_by_key(Vec::len);
            let mut minimal: Vec<Vec<_>> = vec![];
            for cut in cuts {
                if !minimal.iter().any(|s| s.iter().all(|t| cut.contains(t))) {
                    minimal.push(cut)
                }
            }
            if !minimal.is_empty() {
                d.keystones.push((i, crate::diagnostics::cuts(minimal)))
            }
        }
    }
    let mut result = digest::encode_diagnostics(p, &d);
    Ok(result["keystones"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap_or_else(|| json!({"verdict":i,"clauses":[],"total_combinations":0})))
}
pub fn resurrection_hazards(p: &ProofStrand) -> Value {
    let mut d = digest::encode_diagnostics(p, &audit(p, Scope::Hazards));
    json!({"reinstatements": d["reinstatements"].take(), "expiry_hazards": d["expiry_hazards"].take()})
}
pub fn resolve_hold(p: &ProofStrand, gate: &str) -> Result<Value, String> {
    let i = node(p, gate)?;
    if !p.nodes[i].open_hole {
        return Err(format!("node {i} is not a Hold"));
    }
    let c = Circuit::new(p);
    let base = c.solve(&[], &[]);
    let mut d = Diagnostics::default();
    c.ties(i, &base, &mut d);
    Ok(digest::encode_diagnostics(p, &d)["hold_tie_breakers"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap_or_else(|| json!({"hold":i,"clauses":[],"total_combinations":0})))
}

pub fn detect_cycles(p: &ProofStrand) -> Value {
    let loops = crate::compute_beta1_persistence(p);
    let mut groups = BTreeMap::new();
    for n in &p.nodes {
        let state = crate::terrain::state_key(p, n.id);
        groups.entry(state).or_insert_with(Vec::new).push(n.id);
    }
    let mut repeated: Vec<_> = groups.into_values().filter(|v| v.len() > 1).collect();
    // An attack ring is a dispute, not evidence that an operation ran twice.
    for l in &p.links {
        if l.style == crate::LinkStyle::Supports && l.from > l.to {
            repeated.push((l.to..=l.from).collect());
        }
    }
    let checkpoint = repeated
        .iter()
        .flatten()
        .min()
        .copied()
        .or_else(|| {
            loops
                .iter()
                .filter(|l| l.essential)
                .flat_map(|l| &l.vertices)
                .min()
                .copied()
        })
        .and_then(|i| i.checked_sub(1));
    let loops: Vec<_> = loops
        .into_iter()
        .map(|l| {
            json!({
                "vertices":l.vertices,"birth":l.birth,"death":l.death,
                "persistence":l.persistence,"essential":l.essential
            })
        })
        .collect();
    for r in &mut repeated {
        r.sort_unstable();
        r.dedup()
    }
    repeated.sort();
    repeated.dedup();
    json!({"beta1_loops":loops,"repeated_regions":repeated,"suggested_checkpoint":checkpoint})
}

pub fn blast_radius(atlas: &RepoAtlas, file: &str) -> Result<Value, String> {
    let path = std::path::Path::new(file);
    if path
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
        || !std::path::Path::new(&atlas.path).join(path).is_file()
    {
        return Err("expected a repository-relative file".into());
    }
    let frame = atlas.frames.last().ok_or("empty repository")?;
    let name = crate::repo::module_for_path(file);
    let m = frame
        .modules
        .iter()
        .find(|m| m.name == name)
        .ok_or("module absent from indexed history")?;
    let r = crate::compute_repo_blast_radius(atlas, atlas.frames.len() - 1, m.id);
    let names = |ids: &HashSet<usize>| {
        frame
            .modules
            .iter()
            .filter(|m| ids.contains(&m.id))
            .map(|m| &m.name)
            .collect::<BTreeSet<_>>()
    };
    let cochange: Vec<_> =
        crate::repo::rank_co_changes(atlas, &HashSet::from([file.to_string()]), 1)
            .into_iter()
            .map(|o| (o.file, o.score))
            .collect();
    Ok(
        json!({"file":file,"module":name,"commits":atlas.frames.len(),"direct_static":names(&r.direct_static),
        "transitive_static":names(&r.transitive_static),"dev_dependents":names(&r.dev_dependents),"cochange_ghosts":names(&r.cochange_ghosts),"file_co_changes":cochange}),
    )
}

pub fn repo_digest(atlas: &RepoAtlas) -> Value {
    let mut modules: Vec<_> = atlas
        .frames
        .last()
        .into_iter()
        .flat_map(|f| f.modules.iter())
        .filter(|m| m.loc > 0)
        .collect();
    modules.sort_by_key(|m| (std::cmp::Reverse(m.churn), &m.name));
    let top: Vec<_> = modules
        .iter()
        .take(8)
        .map(|m| json!({"module":m.name,"loc":m.loc,"churn":m.churn}))
        .collect();
    json!({"format":"scry-digest/1","kind":"repo","name":atlas.name,"commits_indexed":atlas.frames.len(),"modules":modules.len(),"top_modules":top})
}
