//! Deliverable #7: Federated Multi-Repo Atlases & `nyx-agent-lock` Territory/Blast-Radius
//! Collision Overlay.
//!
//! Composes multiple `RepoAtlas` instances into a federated multi-repo atlas and overlays
//! `nyx-agent-lock` active territory scopes to detect cross-agent blast-radius collisions
//! deterministically.
//!
//! Enforces canonical/lexical path normalization on lock scopes and federated repo keys so
//! relative `..` or unnormalized slashes cannot evade collision detection (Threat 5).

use crate::poison_pill::{IndexedDependencyGraph, MutationKind};
use crate::repo::RepoAtlas;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical/lexical path normalization for lock scopes and federated repo keys (Threat 5).
///
/// - Converts `\` to `/`
/// - Collapses repeated slashes `//`
/// - Removes `.` segments
/// - Resolves `..` lexically; rejects any path that escapes above root (`../...`)
/// - Rejects empty paths or paths containing NUL bytes
pub fn normalize_canonical_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("path contains NUL byte".to_string());
    }
    let replaced = raw.trim().replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(format!("path traversal escapes root: `{raw}`"));
                }
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return Err(format!("empty canonical path from `{raw}`"));
    }
    Ok(stack.join("/"))
}

/// Canonical normalization for federated repository keys (Threat 5).
pub fn normalize_repo_key(raw: &str) -> Result<String, String> {
    normalize_canonical_path(raw)
}

/// Active `nyx-agent-lock` territory scope declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NyxAgentLock {
    pub lock_id: String,
    pub agent_id: String,
    pub repo_key: String,
    pub scope_paths: Vec<String>,
    pub expires_at: Option<u64>,
}

/// Detected cross-agent territory or blast-radius collision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerritoryCollision {
    pub repo_key: String,
    pub agent_a: String,
    pub agent_b: String,
    pub lock_a: String,
    pub lock_b: String,
    pub direct_overlaps: Vec<String>,
    pub blast_overlap_modules: Vec<String>,
}

/// Federated multi-repo atlas keyed by canonical repository keys.
#[derive(Debug, Clone, Default)]
pub struct FederatedAtlas {
    pub repos: BTreeMap<String, RepoAtlas>,
}

fn paths_overlap(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"))
}

fn module_matches_scope(module_name: &str, canonical_scope: &str) -> bool {
    if let Ok(norm_mod) = normalize_canonical_path(module_name) {
        paths_overlap(&norm_mod, canonical_scope)
    } else {
        paths_overlap(module_name, canonical_scope)
    }
}

impl FederatedAtlas {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a `RepoAtlas` under a canonically normalized repository key.
    pub fn add_repo(&mut self, repo_key: &str, atlas: RepoAtlas) -> Result<String, String> {
        let key = normalize_repo_key(repo_key)?;
        self.repos.insert(key.clone(), atlas);
        Ok(key)
    }

    /// Overlay `nyx-agent-lock` territory scopes and deterministically detect direct and
    /// blast-radius collisions across different agents.
    pub fn detect_lock_collisions(
        &self,
        locks: &[NyxAgentLock],
    ) -> Result<Vec<TerritoryCollision>, String> {
        struct NormalizedLock {
            lock_id: String,
            agent_id: String,
            repo_key: String,
            scopes: Vec<String>,
        }

        let mut norm_locks = Vec::with_capacity(locks.len());
        for lk in locks {
            let repo_key = normalize_repo_key(&lk.repo_key)?;
            let mut scopes = Vec::with_capacity(lk.scope_paths.len());
            for s in &lk.scope_paths {
                scopes.push(normalize_canonical_path(s)?);
            }
            scopes.sort();
            scopes.dedup();
            norm_locks.push(NormalizedLock {
                lock_id: lk.lock_id.clone(),
                agent_id: lk.agent_id.clone(),
                repo_key,
                scopes,
            });
        }

        // Pre-index each repo's dependency graph once.
        let mut graphs: BTreeMap<String, IndexedDependencyGraph> = BTreeMap::new();
        for (k, atlas) in &self.repos {
            let last_idx = atlas.frames.len().saturating_sub(1);
            graphs.insert(k.clone(), IndexedDependencyGraph::from_atlas(atlas, last_idx));
        }

        // Precompute blast-radius impacted modules per normalized lock.
        let mut lock_blast_modules: Vec<BTreeSet<String>> = Vec::with_capacity(norm_locks.len());
        for nl in &norm_locks {
            let mut impacted = BTreeSet::new();
            if let Some(graph) = graphs.get(&nl.repo_key) {
                for (id, mod_name) in graph.node_names.iter().enumerate() {
                    if nl
                        .scopes
                        .iter()
                        .any(|sc| module_matches_scope(mod_name, sc))
                    {
                        impacted.insert(mod_name.clone());
                        let rep = graph.simulate_poison_pill(id, MutationKind::InterfaceMutation);
                        for dep in rep.direct_static.into_iter().chain(rep.transitive_static) {
                            impacted.insert(graph.node_name(dep).to_string());
                        }
                    }
                }
            }
            lock_blast_modules.push(impacted);
        }

        let mut collisions = Vec::new();
        for i in 0..norm_locks.len() {
            for j in (i + 1)..norm_locks.len() {
                let a = &norm_locks[i];
                let b = &norm_locks[j];
                if a.repo_key != b.repo_key || a.agent_id == b.agent_id {
                    continue;
                }

                let mut direct_overlaps = BTreeSet::new();
                for sa in &a.scopes {
                    for sb in &b.scopes {
                        if paths_overlap(sa, sb) {
                            let narrower = if sa.len() >= sb.len() { sa } else { sb };
                            direct_overlaps.insert(narrower.clone());
                        }
                    }
                }

                let blast_overlap_modules: Vec<String> = lock_blast_modules[i]
                    .intersection(&lock_blast_modules[j])
                    .cloned()
                    .collect();

                if !direct_overlaps.is_empty() || !blast_overlap_modules.is_empty() {
                    collisions.push(TerritoryCollision {
                        repo_key: a.repo_key.clone(),
                        agent_a: a.agent_id.clone(),
                        agent_b: b.agent_id.clone(),
                        lock_a: a.lock_id.clone(),
                        lock_b: b.lock_id.clone(),
                        direct_overlaps: direct_overlaps.into_iter().collect(),
                        blast_overlap_modules,
                    });
                }
            }
        }

        collisions.sort_by(|a, b| {
            a.repo_key
                .cmp(&b.repo_key)
                .then_with(|| a.lock_a.cmp(&b.lock_a))
                .then_with(|| a.lock_b.cmp(&b.lock_b))
        });
        Ok(collisions)
    }

    /// Emit deterministic federated atlas + `nyx-agent-lock` collision overlay JSON.
    pub fn to_json(&self, locks: &[NyxAgentLock]) -> Result<Value, String> {
        let collisions = self.detect_lock_collisions(locks)?;
        let repos_json: Vec<Value> = self
            .repos
            .iter()
            .map(|(k, atlas)| {
                let modules = atlas.frames.last().map(|f| f.modules.len()).unwrap_or(0);
                let total_loc = atlas.frames.last().map(|f| f.total_loc).unwrap_or(0);
                json!({
                    "repo_key": k,
                    "name": atlas.name,
                    "modules": modules,
                    "total_loc": total_loc,
                    "commits_indexed": atlas.frames.len(),
                })
            })
            .collect();
        let collisions_json: Vec<Value> = collisions
            .iter()
            .map(|c| {
                json!({
                    "repo_key": c.repo_key,
                    "agent_a": c.agent_a,
                    "agent_b": c.agent_b,
                    "lock_a": c.lock_a,
                    "lock_b": c.lock_b,
                    "direct_overlaps": c.direct_overlaps,
                    "blast_overlap_modules": c.blast_overlap_modules,
                })
            })
            .collect();
        Ok(json!({
            "format": "scry-federated/1",
            "repo_count": self.repos.len(),
            "lock_count": locks.len(),
            "collision_count": collisions.len(),
            "repos": repos_json,
            "collisions": collisions_json,
        }))
    }
}
