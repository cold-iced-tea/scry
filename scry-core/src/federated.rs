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

fn has_windows_drive_prefix(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Canonical/lexical path normalization for lock scopes and federated repo keys (Threat 5).
///
/// - Rejects C0/C1 control characters (including NUL, ANSI ESC, CR/LF) and Unicode BiDi/ZWSP chars
/// - Converts `\` to `/`
/// - Rejects absolute paths starting with `/` (or `\`) and Windows drive-letter paths (`C:/...`, `C:\...`)
/// - Collapses repeated slashes `//`
/// - Removes `.` segments (preserving `"."` for repo-root scope)
/// - Resolves `..` lexically; rejects any path that escapes above root (`../...`)
/// - Rejects empty paths
pub fn normalize_canonical_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("path contains NUL byte".to_string());
    }
    crate::validate_safe_label(raw, "canonical path")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("empty canonical path from `{raw}`"));
    }
    let replaced = trimmed.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(format!("absolute path not allowed: `{raw}`"));
    }
    if has_windows_drive_prefix(&replaced) {
        return Err(format!("Windows drive path not allowed: `{raw}`"));
    }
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
        return Ok(".".to_string());
    }
    if stack
        .first()
        .is_some_and(|first| has_windows_drive_prefix(first))
    {
        return Err(format!("Windows drive path not allowed: `{raw}`"));
    }
    Ok(stack.join("/"))
}

/// Canonical normalization for federated repository keys (Threat 5).
pub fn normalize_repo_key(raw: &str) -> Result<String, String> {
    let norm = normalize_canonical_path(raw)?;
    if norm == "." {
        return Err(format!("empty repository key from `{raw}`"));
    }
    Ok(norm)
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

/// Hard cap on the number of locks evaluated in a single collision check (DoS guard).
pub const MAX_FEDERATED_LOCKS: usize = 256;

/// Hard cap on the number of scope paths declared by a single lock (DoS guard).
pub const MAX_LOCK_SCOPES: usize = 128;

fn is_path_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn paths_overlap(a: &str, b: &str) -> bool {
    a == "."
        || b == "."
        || a == b
        || is_path_prefix(a, b)
        || is_path_prefix(b, a)
}

fn current_unix_secs_from(now: std::time::SystemTime) -> Result<u64, String> {
    now.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock predates UNIX_EPOCH: {e}"))
}

fn current_unix_secs() -> Result<u64, String> {
    current_unix_secs_from(std::time::SystemTime::now())
}

fn module_matches_scope(module_name: &str, canonical_scope: &str) -> bool {
    match normalize_canonical_path(module_name) {
        Ok(norm_mod) => paths_overlap(&norm_mod, canonical_scope),
        Err(_) => false,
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
    /// blast-radius collisions across different agents relative to the current UNIX timestamp.
    pub fn detect_lock_collisions(
        &self,
        locks: &[NyxAgentLock],
    ) -> Result<Vec<TerritoryCollision>, String> {
        self.detect_lock_collisions_at(locks, current_unix_secs()?)
    }

    /// Overlay `nyx-agent-lock` territory scopes and deterministically detect direct and
    /// blast-radius collisions across different agents at an explicit UNIX timestamp (`now_unix_secs`).
    ///
    /// Locks with `expires_at <= Some(now_unix_secs)` are treated as expired and excluded.
    pub fn detect_lock_collisions_at(
        &self,
        locks: &[NyxAgentLock],
        now_unix_secs: u64,
    ) -> Result<Vec<TerritoryCollision>, String> {
        struct NormalizedLock {
            lock_id: String,
            agent_id: String,
            repo_key: String,
            scopes: Vec<String>,
        }

        if locks.len() > MAX_FEDERATED_LOCKS {
            return Err(format!(
                "lock count {} exceeds maximum allowed ({MAX_FEDERATED_LOCKS})",
                locks.len()
            ));
        }

        let mut seen_lock_ids = BTreeSet::new();
        let mut norm_locks = Vec::with_capacity(locks.len());
        for lk in locks {
            let lock_id = lk.lock_id.trim();
            if lock_id.is_empty() {
                return Err("lock has empty lock_id".to_string());
            }
            crate::validate_safe_label(lock_id, "lock_id")?;
            if !seen_lock_ids.insert(lock_id.to_string()) {
                return Err(format!("duplicate lock_id `{lock_id}`"));
            }
            let agent_id = lk.agent_id.trim();
            if agent_id.is_empty() {
                return Err(format!("lock `{lock_id}` has empty agent_id"));
            }
            crate::validate_safe_label(agent_id, &format!("lock `{lock_id}` agent_id"))?;
            let repo_key = normalize_repo_key(&lk.repo_key)?;
            if !self.repos.contains_key(&repo_key) {
                return Err(format!(
                    "lock `{lock_id}` references unregistered repo_key `{repo_key}`"
                ));
            }
            if lk.scope_paths.is_empty() {
                return Err(format!("lock `{lock_id}` has empty scope_paths"));
            }
            if lk.scope_paths.len() > MAX_LOCK_SCOPES {
                return Err(format!(
                    "lock `{lock_id}` scope_paths count {} exceeds maximum allowed ({MAX_LOCK_SCOPES})",
                    lk.scope_paths.len()
                ));
            }
            let mut scopes = Vec::with_capacity(lk.scope_paths.len());
            for s in &lk.scope_paths {
                scopes.push(normalize_canonical_path(s)?);
            }
            if lk.expires_at.is_some_and(|exp| exp <= now_unix_secs) {
                continue;
            }
            scopes.sort();
            scopes.dedup();
            norm_locks.push(NormalizedLock {
                lock_id: lock_id.to_string(),
                agent_id: agent_id.to_string(),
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

        // Precompute blast-radius impacted modules per normalized lock (including co-change ghosts),
        // failing closed on invalid/traversal/ANSI module names.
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
                        if let Ok(norm_mod) = normalize_canonical_path(mod_name) {
                            impacted.insert(norm_mod);
                        }
                        let rep = graph.simulate_poison_pill(id, MutationKind::InterfaceMutation);
                        for dep in rep
                            .direct_static
                            .into_iter()
                            .chain(rep.transitive_static)
                            .chain(rep.cochange_ghosts)
                        {
                            if let Ok(norm_dep) = normalize_canonical_path(graph.node_name(dep)) {
                                impacted.insert(norm_dep);
                            }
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
                            let narrower = if sa == "." {
                                sb
                            } else if sb == "." || sa.len() >= sb.len() {
                                sa
                            } else {
                                sb
                            };
                            direct_overlaps.insert(narrower.clone());
                        }
                    }
                }

                let blast_overlap_modules: Vec<String> = lock_blast_modules[i]
                    .intersection(&lock_blast_modules[j])
                    .cloned()
                    .collect();

                if !direct_overlaps.is_empty() || !blast_overlap_modules.is_empty() {
                    let (first, second) = if (&a.lock_id, &a.agent_id) <= (&b.lock_id, &b.agent_id) {
                        (a, b)
                    } else {
                        (b, a)
                    };
                    collisions.push(TerritoryCollision {
                        repo_key: first.repo_key.clone(),
                        agent_a: first.agent_id.clone(),
                        agent_b: second.agent_id.clone(),
                        lock_a: first.lock_id.clone(),
                        lock_b: second.lock_id.clone(),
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
                .then_with(|| a.agent_a.cmp(&b.agent_a))
                .then_with(|| a.agent_b.cmp(&b.agent_b))
        });
        Ok(collisions)
    }

    /// Emit deterministic federated atlas + `nyx-agent-lock` collision overlay JSON.
    pub fn to_json(&self, locks: &[NyxAgentLock]) -> Result<Value, String> {
        self.to_json_at(locks, current_unix_secs()?)
    }

    /// Emit deterministic federated atlas + `nyx-agent-lock` collision overlay JSON
    /// evaluated at an explicit UNIX timestamp (`now_unix_secs`).
    pub fn to_json_at(&self, locks: &[NyxAgentLock], now_unix_secs: u64) -> Result<Value, String> {
        let collisions = self.detect_lock_collisions_at(locks, now_unix_secs)?;
        let active_lock_count = locks
            .iter()
            .filter(|lk| !lk.expires_at.is_some_and(|exp| exp <= now_unix_secs))
            .count();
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
            "lock_count": active_lock_count,
            "collision_count": collisions.len(),
            "repos": repos_json,
            "collisions": collisions_json,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::parse_git_numstat;

    fn sample_repo_atlas() -> RepoAtlas {
        let raw = "\
COMMIT|abc1234|1700000000|init
50\t0\ta/src/lib.rs
100\t0\tcrates/auth/src/lib.rs
";
        parse_git_numstat("demo", ".", raw)
    }

    #[test]
    fn bb_r5_0002_expired_locks_are_excluded() {
        let mut fed = FederatedAtlas::new();
        fed.add_repo("org/demo", sample_repo_atlas()).unwrap();

        let locks = vec![
            NyxAgentLock {
                lock_id: "lk-expired-zero".into(),
                agent_id: "agent-1".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: Some(0),
            },
            NyxAgentLock {
                lock_id: "lk-active".into(),
                agent_id: "agent-2".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: Some(u64::MAX),
            },
        ];
        assert!(
            fed.detect_lock_collisions(&locks).unwrap().is_empty(),
            "expired lock (expires_at=Some(0)) must not trigger collision"
        );

        let timed_locks = vec![
            NyxAgentLock {
                lock_id: "lk-t1".into(),
                agent_id: "agent-1".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: Some(1_000),
            },
            NyxAgentLock {
                lock_id: "lk-t2".into(),
                agent_id: "agent-2".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: Some(2_000),
            },
        ];
        assert_eq!(
            fed.detect_lock_collisions_at(&timed_locks, 999).unwrap().len(),
            1,
            "both locks active before expiry"
        );
        assert!(
            fed.detect_lock_collisions_at(&timed_locks, 1_000).unwrap().is_empty(),
            "lock at exact expiry timestamp must be excluded"
        );
    }

    #[test]
    fn bb_r5_0002_trimmed_agent_id_prevents_self_collision() {
        let mut fed = FederatedAtlas::new();
        fed.add_repo("org/demo", sample_repo_atlas()).unwrap();

        let same_agent_locks = vec![
            NyxAgentLock {
                lock_id: "lk-1".into(),
                agent_id: "agent-1".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: None,
            },
            NyxAgentLock {
                lock_id: "lk-2".into(),
                agent_id: "  agent-1\t".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth/src/lib.rs".into()],
                expires_at: None,
            },
        ];
        assert!(
            fed.detect_lock_collisions(&same_agent_locks)
                .unwrap()
                .is_empty(),
            "whitespace-padded same agent_id must not self-collide"
        );

        let cross_agent_locks = vec![
            NyxAgentLock {
                lock_id: "lk-1".into(),
                agent_id: " agent-1 ".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: None,
            },
            NyxAgentLock {
                lock_id: "lk-2".into(),
                agent_id: " agent-2 ".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: None,
            },
        ];
        let cols = fed.detect_lock_collisions(&cross_agent_locks).unwrap();
        assert_eq!(cols.len(), 1);
        assert_eq!(cols[0].agent_a, "agent-1");
        assert_eq!(cols[0].agent_b, "agent-2");
    }

    #[test]
    fn bb_r5_0002_repo_root_dot_scope_and_absolute_path_rejection() {
        assert_eq!(normalize_canonical_path(".").unwrap(), ".");
        assert_eq!(normalize_canonical_path("./").unwrap(), ".");
        assert!(normalize_canonical_path("/etc/passwd").is_err());
        assert!(normalize_canonical_path(r"\etc\passwd").is_err());
        assert!(normalize_repo_key(".").is_err());

        let mut fed = FederatedAtlas::new();
        fed.add_repo("org/demo", sample_repo_atlas()).unwrap();

        let locks = vec![
            NyxAgentLock {
                lock_id: "lk-root".into(),
                agent_id: "agent-1".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec![".".into()],
                expires_at: None,
            },
            NyxAgentLock {
                lock_id: "lk-sub".into(),
                agent_id: "agent-2".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["a".into(), "crates/auth".into()],
                expires_at: None,
            },
        ];
        let cols = fed.detect_lock_collisions(&locks).unwrap();
        assert_eq!(cols.len(), 1);
        assert_eq!(cols[0].direct_overlaps, vec!["a", "crates/auth"]);
        assert!(cols[0].blast_overlap_modules.contains(&"a".to_string()));
        assert!(cols[0]
            .blast_overlap_modules
            .contains(&"crates/auth".to_string()));
    }

    #[test]
    fn bb_r17_0001_rejects_windows_drive_bidi_unregistered_repo_expired_invalid_and_clock_skew() {
        // 1. Windows drive-letter paths and control/BiDi/ZWSP chars must be rejected.
        for bad in [
            "C:/etc/passwd",
            r"C:\etc\passwd",
            "c:relative/path",
            "./D:/secret",
            "a/../E:/secret",
            "crates/auth\x1b[31m",
            "crates/auth\u{202E}txt",
            "crates/auth\u{200B}zero",
            "crates/auth\nnext",
        ] {
            assert!(
                normalize_canonical_path(bad).is_err(),
                "expected normalize_canonical_path to reject `{bad}`"
            );
            assert!(
                normalize_repo_key(bad).is_err(),
                "expected normalize_repo_key to reject `{bad}`"
            );
        }

        let mut fed = FederatedAtlas::new();
        fed.add_repo("org/demo", sample_repo_atlas()).unwrap();

        // 2. Unregistered repo_key fails closed.
        let unreg = vec![NyxAgentLock {
            lock_id: "lk-unreg".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/unknown".into(),
            scope_paths: vec!["crates/auth".into()],
            expires_at: None,
        }];
        assert!(
            fed.detect_lock_collisions_at(&unreg, 1_000).is_err(),
            "unregistered repo_key must fail closed"
        );

        // 3. Empty scope_paths and blank/poisoned lock_id fail closed.
        let empty_scopes = vec![NyxAgentLock {
            lock_id: "lk-empty".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/demo".into(),
            scope_paths: vec![],
            expires_at: None,
        }];
        assert!(fed.detect_lock_collisions_at(&empty_scopes, 1_000).is_err());

        let blank_lock_id = vec![NyxAgentLock {
            lock_id: "   ".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/demo".into(),
            scope_paths: vec!["crates/auth".into()],
            expires_at: None,
        }];
        assert!(fed.detect_lock_collisions_at(&blank_lock_id, 1_000).is_err());

        let bidi_lock_id = vec![NyxAgentLock {
            lock_id: "lk-\u{202E}spoof".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/demo".into(),
            scope_paths: vec!["crates/auth".into()],
            expires_at: None,
        }];
        assert!(fed.detect_lock_collisions_at(&bidi_lock_id, 1_000).is_err());

        // 4. Invalid fields on an EXPIRED lock must still fail closed (validated before expiry filter).
        let expired_bad_path = vec![NyxAgentLock {
            lock_id: "lk-exp-bad".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/demo".into(),
            scope_paths: vec!["C:/etc/passwd".into()],
            expires_at: Some(10),
        }];
        assert!(
            fed.detect_lock_collisions_at(&expired_bad_path, 1_000)
                .is_err(),
            "expired lock with invalid scope_paths must still be rejected"
        );

        let expired_unreg = vec![NyxAgentLock {
            lock_id: "lk-exp-unreg".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/missing".into(),
            scope_paths: vec!["crates/auth".into()],
            expires_at: Some(10),
        }];
        assert!(
            fed.detect_lock_collisions_at(&expired_unreg, 1_000).is_err(),
            "expired lock with unregistered repo_key must still be rejected"
        );

        // 5. Pre-epoch system clock must fail closed rather than falling back to 0.
        let pre_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert!(
            current_unix_secs_from(pre_epoch).is_err(),
            "pre-epoch SystemTime must return Err instead of 0"
        );
    }

    #[test]
    fn bb_r23_0011_module_matches_scope_fails_closed_on_invalid_traversal_and_ansi() {
        for bad in [
            "../escape",
            "src/a\x1b[31m",
            "/etc/passwd",
            "C:/windows/system32",
            "src/\u{202E}spoof",
        ] {
            assert!(
                !module_matches_scope(bad, "."),
                "module_matches_scope must fail closed on invalid module `{bad}`"
            );
            assert!(
                !module_matches_scope(bad, "src"),
                "module_matches_scope must fail closed on invalid module `{bad}`"
            );
        }

        // Verify poisoned module names in a RepoAtlas never leak into blast_overlap_modules.
        let mut atlas = sample_repo_atlas();
        if let Some(frame) = atlas.frames.last_mut() {
            let template = frame.modules[0].clone();
            let next_id = frame.modules.len();
            let mut m1 = template.clone();
            m1.id = next_id;
            m1.name = "../escape".into();
            frame.modules.push(m1);
            let mut m2 = template;
            m2.id = next_id + 1;
            m2.name = "src/a\x1b[31m".into();
            frame.modules.push(m2);
        }
        let mut fed = FederatedAtlas::new();
        fed.add_repo("org/demo", atlas).unwrap();
        let locks = vec![
            NyxAgentLock {
                lock_id: "lk-1".into(),
                agent_id: "agent-1".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec![".".into()],
                expires_at: None,
            },
            NyxAgentLock {
                lock_id: "lk-2".into(),
                agent_id: "agent-2".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec![".".into()],
                expires_at: None,
            },
        ];
        let cols = fed.detect_lock_collisions_at(&locks, 1_000).unwrap();
        assert_eq!(cols.len(), 1);
        assert!(
            cols[0]
                .blast_overlap_modules
                .iter()
                .all(|m| !m.contains("..") && !m.contains('\x1b')),
            "invalid/traversal/ANSI module names must never leak into blast_overlap_modules: {:?}",
            cols[0].blast_overlap_modules
        );
    }

    #[test]
    fn bb_r23_0011_rejects_duplicate_lock_ids_and_bounds_lock_and_scope_counts() {
        let mut fed = FederatedAtlas::new();
        fed.add_repo("org/demo", sample_repo_atlas()).unwrap();

        // 1. Duplicate lock_id across different agents must fail closed.
        let dup_locks = vec![
            NyxAgentLock {
                lock_id: "lk-dup".into(),
                agent_id: "agent-1".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: None,
            },
            NyxAgentLock {
                lock_id: " lk-dup ".into(),
                agent_id: "agent-2".into(),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: None,
            },
        ];
        let err = fed.detect_lock_collisions_at(&dup_locks, 1_000).unwrap_err();
        assert!(err.contains("duplicate lock_id"), "unexpected err: {err}");

        // 2. Exceeding MAX_FEDERATED_LOCKS fails closed immediately.
        let too_many_locks: Vec<NyxAgentLock> = (0..=MAX_FEDERATED_LOCKS)
            .map(|i| NyxAgentLock {
                lock_id: format!("lk-{i}"),
                agent_id: format!("agent-{i}"),
                repo_key: "org/demo".into(),
                scope_paths: vec!["crates/auth".into()],
                expires_at: None,
            })
            .collect();
        assert!(fed.detect_lock_collisions_at(&too_many_locks, 1_000).is_err());

        // 3. Exceeding MAX_LOCK_SCOPES fails closed immediately.
        let too_many_scopes: Vec<String> = (0..=MAX_LOCK_SCOPES)
            .map(|i| format!("crates/mod_{i}"))
            .collect();
        let wide_lock = vec![NyxAgentLock {
            lock_id: "lk-wide".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/demo".into(),
            scope_paths: too_many_scopes,
            expires_at: None,
        }];
        assert!(fed.detect_lock_collisions_at(&wide_lock, 1_000).is_err());
    }

    #[test]
    fn bb_r23_0011_includes_cochange_blast_overlap_and_deterministic_ordering() {
        let raw = "\
COMMIT|c1|1700000001|cochange-1
10\t0\tmod_a/src/lib.rs
10\t0\tmod_b/src/lib.rs
COMMIT|c2|1700000002|cochange-2
10\t0\tmod_a/src/lib.rs
10\t0\tmod_b/src/lib.rs
";
        let atlas = parse_git_numstat("cochange-demo", ".", raw);
        let mut fed = FederatedAtlas::new();
        fed.add_repo("org/co", atlas).unwrap();

        let lk_a = NyxAgentLock {
            lock_id: "lk-a".into(),
            agent_id: "agent-1".into(),
            repo_key: "org/co".into(),
            scope_paths: vec!["mod_a".into()],
            expires_at: None,
        };
        let lk_b = NyxAgentLock {
            lock_id: "lk-b".into(),
            agent_id: "agent-2".into(),
            repo_key: "org/co".into(),
            scope_paths: vec!["mod_b".into()],
            expires_at: None,
        };

        let c_ab = fed
            .detect_lock_collisions_at(&[lk_a.clone(), lk_b.clone()], 1_000)
            .unwrap();
        let c_ba = fed
            .detect_lock_collisions_at(&[lk_b, lk_a], 1_000)
            .unwrap();
        assert_eq!(c_ab, c_ba, "collision results must be permutation-invariant");
        assert_eq!(c_ab.len(), 1);
        assert!(c_ab[0].direct_overlaps.is_empty());
        assert!(
            c_ab[0].blast_overlap_modules.contains(&"mod_a".to_string())
                && c_ab[0].blast_overlap_modules.contains(&"mod_b".to_string()),
            "co-change coupled modules must surface in blast_overlap_modules: {:?}",
            c_ab[0].blast_overlap_modules
        );
    }
}
