//! Wave 3 Pitch #6: Anathem Concent Clock-Rate Isolation (`cloister` & `vow` in `.scry-wards.toml`).
//!
//! Plain Engineering Twins:
//! - `cloister` = stability-tier code boundary in `.scry-wards.toml` (outer daily-churn tier vs
//!   inner slow-clock kernel/crypto/codec/`SCHEMA_VERSION` tiers)
//! - `vow` = cross-cycle structural/behavioral invariant verified `clear` by `scry pierce`
//!
//! Enforces:
//! - Backward-compatible optional `[[cloister]]` and `[[vow]]` sections in `.scry-wards.toml`
//!   parsed with a zero-dependency deterministic TOML parser (0 GPUI deps, offline-only).
//! - Fail-closed `vow` verification: a `vow` passes ONLY when `scry pierce` returns `clear`
//!   (exit `0`); both `glamour` (exit `1`) and `unfathomed` (exit `3`) fail closed (P6-T3).
//! - Policy-laundering detection (`policy_files_touched`) and symlink-safe `--wards` resolution
//!   that resolves relative paths against `repo_root` and rejects escaping symlinks (P6-T5).

use crate::divination::{
    pierce_dependency_graph, DivinationVerdict, PierceConfig, PierceReport, Threshold,
    ThresholdKind, DEFAULT_PIERCE_MAX_DEPTH, DEFAULT_PIERCE_MAX_NODES, MAX_ALLOWED_DEPTH,
    MAX_ALLOWED_NODES,
};
use crate::poison_pill::IndexedDependencyGraph;
use crate::repo::RepoAtlas;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_WARDS_FILENAME: &str = ".scry-wards.toml";
pub const SCRY_VOWS_FORMAT: &str = "scry-vows/1";
/// Hard upper bound (4 MiB) on `--wards` and `dom` JSON input files to prevent OOM DoS.
pub const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;

/// Read a UTF-8 stream safely via `Read::take(max_bytes + 1)`, failing closed on oversized
/// or non-UTF-8 inputs.
pub fn read_bounded_reader<R: std::io::Read>(
    reader: R,
    label: &str,
    max_bytes: u64,
) -> Result<String, String> {
    use std::io::Read;
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read `{label}`: {e}"))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "`{label}` exceeds maximum allowed size of {max_bytes} bytes"
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("`{label}` is not valid UTF-8: {e}"))
}

/// Read a user-named UTF-8 input file safely via a single nonblocking open
/// (`O_NONBLOCK | O_CLOEXEC` on Unix, following symlinks such as `latest.json` or `/dev/stdin`
/// without blocking on FIFOs/devices), post-open `fstat` regular-file check, and
/// `Read::take(max_bytes + 1)` on that same descriptor, failing closed on special files,
/// directories, or oversized inputs.
pub fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    crate::safe_fs::read_regular_file_nonblock_bounded(path, max_bytes)
}

/// Stability tier for an Anathem Concent `cloister` boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CloisterTier {
    /// Daily-churn outer surface (UI, docs, scripts).
    Outer,
    /// Slow-clock 10-cycle boundary.
    Decennarian,
    /// Slower-clock 100-cycle boundary (codecs, core stores).
    Centenarian,
    /// Slowest-clock 1000-cycle kernel/crypto/`SCHEMA_VERSION` boundary.
    Millenarian,
}

impl CloisterTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Outer => "outer",
            Self::Decennarian => "decennarian",
            Self::Centenarian => "centenarian",
            Self::Millenarian => "millenarian",
        }
    }

    pub fn default_clock_rank(&self) -> u32 {
        match self {
            Self::Outer => 0,
            Self::Decennarian => 1,
            Self::Centenarian => 2,
            Self::Millenarian => 3,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "outer" => Ok(Self::Outer),
            "decennarian" => Ok(Self::Decennarian),
            "centenarian" => Ok(Self::Centenarian),
            "millenarian" => Ok(Self::Millenarian),
            other => Err(format!(
                "invalid cloister tier `{other}` (expected outer|decennarian|centenarian|millenarian)"
            )),
        }
    }

    pub fn from_clock_rank(rank: u32) -> Self {
        match rank {
            0 => Self::Outer,
            1 => Self::Decennarian,
            2 => Self::Centenarian,
            _ => Self::Millenarian,
        }
    }
}

/// Stability-tier code boundary (`[[cloister]]`) declared in `.scry-wards.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloisterSpec {
    pub name: String,
    pub tier: CloisterTier,
    pub clock_rank: u32,
    pub paths: Vec<String>,
    pub inward_requires_apert: bool,
    pub vows: Vec<String>,
}

impl CloisterSpec {
    /// Returns true if this cloister is an inward stability boundary requiring an `apert` window.
    pub fn is_inward(&self) -> bool {
        self.inward_requires_apert
    }
}

/// Cross-cycle structural/behavioral invariant (`[[vow]]`) verified `clear` by `scry pierce`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VowSpec {
    pub id: String,
    pub source: String,
    pub target: String,
    pub kind: ThresholdKind,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_pins: usize,
    pub reason: Option<String>,
    pub opaque_modules: BTreeSet<String>,
    pub require_static_edges: bool,
}

/// Parsed `.scry-wards.toml` configuration (backward-compatible with v1 files).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WardsConfig {
    pub cloisters: Vec<CloisterSpec>,
    pub vows: Vec<VowSpec>,
}

/// Record of an inward `[[cloister]]` touched by a diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloisterCrossing {
    pub cloister: String,
    pub tier: CloisterTier,
    pub clock_rank: u32,
    pub inward_requires_apert: bool,
    pub matched_paths: Vec<String>,
    pub vows: Vec<String>,
}

impl CloisterCrossing {
    pub fn to_json(&self) -> Value {
        json!({
            "cloister": self.cloister,
            "tier": self.tier.as_str(),
            "clock_rank": self.clock_rank,
            "inward_requires_apert": self.inward_requires_apert,
            "matched_paths": self.matched_paths,
            "vows": self.vows,
        })
    }
}

/// Evaluation result for a single `[[vow]]` verified via `scry pierce`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VowEvaluation {
    pub id: String,
    pub source: String,
    pub target: String,
    pub kind: ThresholdKind,
    pub reason: Option<String>,
    pub verdict: DivinationVerdict,
    pub passed: bool,
    pub witness_paths: Vec<Vec<String>>,
    pub cut_set: Vec<String>,
    pub unfathomed_reasons: Vec<String>,
}

impl VowEvaluation {
    pub fn from_pierce(vow: &VowSpec, report: &PierceReport) -> Self {
        Self {
            id: vow.id.clone(),
            source: vow.source.clone(),
            target: vow.target.clone(),
            kind: vow.kind,
            reason: vow.reason.clone(),
            verdict: report.verdict,
            passed: report.verdict == DivinationVerdict::Clear,
            witness_paths: report.witness_paths.clone(),
            cut_set: report.cut_set.clone(),
            unfathomed_reasons: report.unfathomed_reasons.clone(),
        }
    }

    pub fn missing_vow(id: &str) -> Self {
        Self {
            id: id.to_string(),
            source: String::new(),
            target: String::new(),
            kind: ThresholdKind::Ward,
            reason: None,
            verdict: DivinationVerdict::Unfathomed,
            passed: false,
            witness_paths: Vec::new(),
            cut_set: Vec::new(),
            unfathomed_reasons: vec![format!(
                "missing_vow_definition: cloister references undefined vow `{id}`"
            )],
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "source": self.source,
            "target": self.target,
            "kind": self.kind.as_str(),
            "reason": self.reason,
            "verdict": self.verdict.as_str(),
            "exit_code": self.verdict.exit_code(),
            "passed": self.passed,
            "witness_paths": self.witness_paths,
            "cut_set": self.cut_set,
            "unfathomed_reasons": self.unfathomed_reasons,
        })
    }
}

/// Aggregate result of verifying a set of `[[vow]]`s with `scry pierce`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VowsReport {
    pub verdict: DivinationVerdict,
    pub all_clear: bool,
    pub unfathomed_reasons: Vec<String>,
    pub vow_results: Vec<VowEvaluation>,
}

impl VowsReport {
    pub fn to_json(&self) -> Value {
        json!({
            "format": SCRY_VOWS_FORMAT,
            "verdict": self.verdict.as_str(),
            "exit_code": self.verdict.exit_code(),
            "all_clear": self.all_clear,
            "vow_count": self.vow_results.len(),
            "unfathomed_reasons": self.unfathomed_reasons,
            "vow_results": self.vow_results.iter().map(VowEvaluation::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn to_json_pretty(&self) -> String {
        let v = self.to_json();
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    }
}

/// Resolved wards file location with optional repo-relative normalized path for `policy_files_touched`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWardsPath {
    pub canonical_path: PathBuf,
    pub repo_relative: Option<String>,
}

/// Normalize a repository-relative path to forward slashes, lexically collapsing `.` and `..`
/// segments. Returns an empty string if the path escapes above the repository root.
pub fn normalize_repo_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return String::new();
            }
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

/// Resolve a `--wards <file>` path safely against `repo_root`, rejecting escaping symlinks and
/// parent-directory escapes (P6-T5).
///
/// - Relative paths are resolved against `repo_root` and MUST canonicalize inside `repo_root`
///   (both `..` escapes and symlinks pointing outside `repo_root` are rejected).
/// - Absolute paths are rejected if they are symlinks resolving outside `repo_root`.
pub fn resolve_wards_path(
    repo_root: &Path,
    wards_arg: &Path,
) -> Result<ResolvedWardsPath, String> {
    let canon_root = std::fs::canonicalize(repo_root)
        .map_err(|e| format!("failed to canonicalize repo root `{}`: {e}", repo_root.display()))?;

    let is_relative = wards_arg.is_relative();
    if is_relative {
        for comp in wards_arg.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(format!(
                    "wards path `{}` escapes repository root (`..` traversal rejected)",
                    wards_arg.display()
                ));
            }
        }
    }

    let candidate = if is_relative {
        repo_root.join(wards_arg)
    } else {
        wards_arg.to_path_buf()
    };

    let meta = std::fs::symlink_metadata(&candidate).map_err(|e| {
        format!(
            "wards file `{}` not accessible: {e}",
            candidate.display()
        )
    })?;

    // Check every ancestor component inside `repo_root` for relative paths as well as the leaf.
    let canon_target = std::fs::canonicalize(&candidate).map_err(|e| {
        format!(
            "failed to resolve wards file `{}`: {e}",
            candidate.display()
        )
    })?;

    let inside_repo = canon_target.starts_with(&canon_root);
    if is_relative && !inside_repo {
        return Err(format!(
            "wards path `{}` resolves outside repository root `{}` (escaping symlink rejected)",
            wards_arg.display(),
            canon_root.display()
        ));
    }
    if !is_relative && !inside_repo {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "wards symlink `{}` resolves outside repository root `{}` (escaping symlink rejected)",
                wards_arg.display(),
                canon_root.display()
            ));
        }
        // Also reject any intermediate symlink component (excluding shared system ancestors
        // of `repo_root` / `canon_root`, e.g. `/var` on platforms where `/var -> /private/var`)
        // as well as `..` parent traversal escaping out of `repo_root`.
        let mut prefix = PathBuf::new();
        for comp in candidate.components() {
            if matches!(comp, Component::ParentDir)
                && (candidate.starts_with(repo_root) || candidate.starts_with(&canon_root))
            {
                return Err(format!(
                    "wards path `{}` escapes repository root `{}` (`..` traversal rejected)",
                    wards_arg.display(),
                    canon_root.display()
                ));
            }
            prefix.push(comp.as_os_str());
            if repo_root.starts_with(&prefix) || canon_root.starts_with(&prefix) {
                continue;
            }
            if let Ok(pmeta) = std::fs::symlink_metadata(&prefix) {
                if pmeta.file_type().is_symlink() {
                    return Err(format!(
                        "wards path `{}` traverses escaping symlink component `{}` outside repository root `{}`",
                        wards_arg.display(),
                        prefix.display(),
                        canon_root.display()
                    ));
                }
            }
        }
    }

    if !canon_target.is_file() {
        return Err(format!(
            "wards path `{}` is not a regular file",
            canon_target.display()
        ));
    }

    let repo_relative = if inside_repo {
        canon_target
            .strip_prefix(&canon_root)
            .ok()
            .map(|p| normalize_repo_rel_path(&p.to_string_lossy()))
    } else {
        None
    };

    Ok(ResolvedWardsPath {
        canonical_path: canon_target,
        repo_relative,
    })
}

/// Resolve and read a `.scry-wards.toml` file safely against `repo_root` without following
/// symlinks at open time or blocking on special files. When the resolved wards file lies
/// inside `repo_root`, opens it relative to `repo_root`'s directory descriptor via `openat`
/// (`O_NOFOLLOW | O_NONBLOCK`).
pub(crate) fn load_wards_raw(
    repo_root: &Path,
    wards_arg: &Path,
) -> Result<(String, ResolvedWardsPath), String> {
    let resolved = resolve_wards_path(repo_root, wards_arg)?;
    let raw = if let Some(rel) = resolved.repo_relative.as_deref() {
        let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
            format!(
                "failed to canonicalize repo root `{}`: {e}",
                repo_root.display()
            )
        })?;
        crate::safe_fs::read_confined_regular_string(&canon_root, Path::new(rel), MAX_INPUT_BYTES)
            .map_err(|e| format!("failed to read wards file: {e}"))?
    } else {
        crate::safe_fs::read_regular_file_nofollow_bounded(
            &resolved.canonical_path,
            MAX_INPUT_BYTES,
        )
        .map_err(|e| format!("failed to read wards file: {e}"))?
    };
    Ok((raw, resolved))
}

/// Load and parse a `.scry-wards.toml` file safely against `repo_root`.
pub fn load_wards_file(
    repo_root: &Path,
    wards_arg: &Path,
) -> Result<(WardsConfig, ResolvedWardsPath), String> {
    let (raw, resolved) = load_wards_raw(repo_root, wards_arg)?;
    let cfg = parse_wards_toml(&raw)?;
    Ok((cfg, resolved))
}

/// Match a normalized repository-relative file path against a `[[cloister]]` glob/prefix pattern.
///
/// Supports:
/// - Exact path match (`crates/summonr-core/src/store.rs`)
/// - Directory prefix match (`crates/summonr-authority` or `crates/summonr-authority/`)
/// - Glob wildcards (`*` within a path segment, `**` across path segments, `?` single char)
pub fn path_matches_cloister_pattern(path: &str, pattern: &str) -> bool {
    let norm_path = normalize_repo_rel_path(path);
    let norm_pat = normalize_repo_rel_path(pattern);
    if norm_path.is_empty() || norm_pat.is_empty() {
        return false;
    }

    let has_glob = norm_pat.contains('*') || norm_pat.contains('?');
    if !has_glob {
        if norm_path == norm_pat {
            return true;
        }
        return norm_path
            .strip_prefix(&norm_pat)
            .is_some_and(|rest| rest.starts_with('/'));
    }

    let path_segs: Vec<&str> = norm_path.split('/').collect();
    let pat_segs: Vec<&str> = norm_pat.split('/').collect();
    glob_segments_match(&pat_segs, &path_segs)
}

fn glob_segments_match(pat: &[&str], path: &[&str]) -> bool {
    // Iterative DP over (pat_idx, path_idx) to guarantee O(P * S) deterministic termination.
    let m = pat.len();
    let n = path.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if pat[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        for j in 1..=n {
            if pat[i - 1] == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if dp[i - 1][j - 1] && glob_single_segment_match(pat[i - 1], path[j - 1]) {
                dp[i][j] = true;
            }
        }
    }
    dp[m][n]
}

fn glob_single_segment_match(pat: &str, seg: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = seg.chars().collect();
    let (m, n) = (p.len(), s.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        for j in 1..=n {
            if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '?' || p[i - 1] == s[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[m][n]
}

/// Compute all inward `[[cloister]]` crossings for a set of touched file paths.
pub fn find_cloisters_crossed<'a>(
    wards: &WardsConfig,
    touched_paths: impl IntoIterator<Item = &'a str>,
) -> Vec<CloisterCrossing> {
    let touched_norm: Vec<String> = touched_paths
        .into_iter()
        .map(normalize_repo_rel_path)
        .filter(|s| !s.is_empty())
        .collect();

    let mut crossings = Vec::new();
    for cloister in &wards.cloisters {
        if !cloister.is_inward() {
            continue;
        }
        let mut matched: BTreeSet<String> = BTreeSet::new();
        for t in &touched_norm {
            if cloister
                .paths
                .iter()
                .any(|pat| path_matches_cloister_pattern(t, pat))
            {
                matched.insert(t.clone());
            }
        }
        if !matched.is_empty() {
            crossings.push(CloisterCrossing {
                cloister: cloister.name.clone(),
                tier: cloister.tier,
                clock_rank: cloister.clock_rank,
                inward_requires_apert: cloister.inward_requires_apert,
                matched_paths: matched.into_iter().collect(),
                vows: cloister.vows.clone(),
            });
        }
    }
    crossings.sort_by(|a, b| {
        b.clock_rank
            .cmp(&a.clock_rank)
            .then_with(|| a.cloister.cmp(&b.cloister))
    });
    crossings
}

/// Detect policy files touched in a diff (always flags `.scry-wards.toml` plus any configured
/// repo-relative `--wards` file path).
pub fn find_policy_files_touched<'a>(
    touched_paths: impl IntoIterator<Item = &'a str>,
    extra_wards_rel_path: Option<&str>,
) -> Vec<String> {
    let extra_norm = extra_wards_rel_path
        .map(normalize_repo_rel_path)
        .filter(|s| !s.is_empty());

    let mut flagged: BTreeSet<String> = BTreeSet::new();
    for raw in touched_paths {
        let norm = normalize_repo_rel_path(raw);
        if norm.is_empty() {
            continue;
        }
        let is_default_wards = norm == DEFAULT_WARDS_FILENAME
            || norm.ends_with(&format!("/{DEFAULT_WARDS_FILENAME}"));
        let is_explicit_wards = extra_norm.as_deref().is_some_and(|e| e == norm);
        if is_default_wards || is_explicit_wards {
            flagged.insert(norm);
        }
    }
    flagged.into_iter().collect()
}

/// Evaluate `[[vow]]` invariants against an `IndexedDependencyGraph` via `scry pierce`.
///
/// Fail-closed: a `vow` passes ONLY when `scry pierce` returns `DivinationVerdict::Clear` (exit 0).
/// Both `Glamour` (exit 1) and `Unfathomed` (exit 3) fail closed.
pub fn evaluate_vows_on_graph(
    graph: &IndexedDependencyGraph,
    wards: &WardsConfig,
    filter_ids: Option<&BTreeSet<String>>,
) -> VowsReport {
    let vow_map: BTreeMap<&str, &VowSpec> =
        wards.vows.iter().map(|v| (v.id.as_str(), v)).collect();

    let mut results = Vec::new();
    match filter_ids {
        Some(ids) => {
            for id in ids {
                if let Some(vow) = vow_map.get(id.as_str()) {
                    results.push(evaluate_single_vow(graph, vow));
                } else {
                    results.push(VowEvaluation::missing_vow(id));
                }
            }
        }
        None => {
            // Union declared `wards.vows` IDs with all `wards.cloisters[*].vows` IDs so
            // undefined cloister-referenced vows fail closed as `missing_vow` (`Unfathomed`).
            let mut all_ids: BTreeSet<&str> = wards.vows.iter().map(|v| v.id.as_str()).collect();
            for cloister in &wards.cloisters {
                for vid in &cloister.vows {
                    all_ids.insert(vid.as_str());
                }
            }
            for id in all_ids {
                if let Some(vow) = vow_map.get(id) {
                    results.push(evaluate_single_vow(graph, vow));
                } else {
                    results.push(VowEvaluation::missing_vow(id));
                }
            }
        }
    }

    let mut has_glamour = false;
    let mut has_unfathomed = false;
    for r in &results {
        match r.verdict {
            DivinationVerdict::Clear => {}
            DivinationVerdict::Glamour => has_glamour = true,
            DivinationVerdict::Unfathomed => has_unfathomed = true,
        }
    }
    let mut unfathomed_reasons = Vec::new();
    let verdict = if results.is_empty() {
        unfathomed_reasons.push(
            "no_vows_defined: wards config defines zero vows to verify".to_string(),
        );
        DivinationVerdict::Unfathomed
    } else if has_glamour {
        DivinationVerdict::Glamour
    } else if has_unfathomed {
        DivinationVerdict::Unfathomed
    } else {
        DivinationVerdict::Clear
    };

    VowsReport {
        verdict,
        all_clear: verdict == DivinationVerdict::Clear,
        unfathomed_reasons,
        vow_results: results,
    }
}

/// Evaluate `[[vow]]` invariants against the latest commit of a `RepoAtlas`.
pub fn evaluate_vows_on_atlas(
    atlas: &RepoAtlas,
    wards: &WardsConfig,
    filter_ids: Option<&BTreeSet<String>>,
) -> VowsReport {
    let last_idx = atlas.frames.len().saturating_sub(1);
    let graph = IndexedDependencyGraph::from_atlas(atlas, last_idx);
    evaluate_vows_on_graph(&graph, wards, filter_ids)
}

fn evaluate_single_vow(graph: &IndexedDependencyGraph, vow: &VowSpec) -> VowEvaluation {
    let threshold = Threshold::new(&vow.source, &vow.target, vow.kind);
    let cfg = PierceConfig {
        max_depth: vow.max_depth,
        max_nodes: vow.max_nodes,
        max_pins: vow.max_pins,
        opaque_modules: vow.opaque_modules.clone(),
        unresolved_dynamic_nodes: BTreeSet::new(),
        require_static_edges: vow.require_static_edges,
    };
    let report = pierce_dependency_graph(graph, &threshold, &cfg);
    VowEvaluation::from_pierce(vow, &report)
}

fn cloister_matches_endpoint(cloister: &CloisterSpec, endpoint: &str) -> bool {
    let norm_ep = normalize_repo_rel_path(endpoint);
    if norm_ep.is_empty() {
        return false;
    }
    if cloister.name == endpoint || cloister.name == norm_ep {
        return true;
    }
    cloister.paths.iter().any(|pat| {
        if path_matches_cloister_pattern(&norm_ep, pat) {
            return true;
        }
        let norm_pat = normalize_repo_rel_path(pat);
        norm_pat
            .strip_prefix(&norm_ep)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Run `pierce` for a `ThresholdKind::Ward` crossing against a `RepoAtlas` using `.scry-wards.toml`.
///
/// Unions top-level `wards.vows` matching `(threshold.source, threshold.target)` with all
/// `wards.cloisters[*].vows` attached to cloisters matching `threshold.source` or
/// `threshold.target`, attaches them to `threshold.invariants`, and evaluates every attached
/// cloister vow fail-closed (missing vow definitions -> `Unfathomed`, violated vows -> `Glamour`,
/// unfathomed vows -> `Unfathomed`).
pub fn pierce_ward_with_wards(
    atlas: &RepoAtlas,
    threshold: &Threshold,
    cfg: &PierceConfig,
    wards: &WardsConfig,
) -> PierceReport {
    let vow_map: BTreeMap<&str, &VowSpec> =
        wards.vows.iter().map(|v| (v.id.as_str(), v)).collect();

    let mut invariants: BTreeSet<String> = wards
        .vows
        .iter()
        .filter(|v| v.source == threshold.source && v.target == threshold.target)
        .map(|v| v.id.clone())
        .collect();

    let mut cloister_vows: BTreeSet<String> = BTreeSet::new();
    for cloister in &wards.cloisters {
        let touches_cloister = cloister_matches_endpoint(cloister, &threshold.source)
            || cloister_matches_endpoint(cloister, &threshold.target);
        if touches_cloister {
            for vid in &cloister.vows {
                invariants.insert(vid.clone());
                cloister_vows.insert(vid.clone());
            }
        }
    }

    let mut effective_threshold = threshold.clone();
    if !invariants.is_empty() {
        effective_threshold =
            effective_threshold.with_invariants(invariants.into_iter().collect());
    }

    let last_idx = atlas.frames.len().saturating_sub(1);
    let graph = IndexedDependencyGraph::from_atlas(atlas, last_idx);
    let mut report = pierce_dependency_graph(&graph, &effective_threshold, cfg);

    if !cloister_vows.is_empty() {
        let mut saw_glamour = report.verdict == DivinationVerdict::Glamour;
        let mut saw_unfathomed = report.verdict == DivinationVerdict::Unfathomed;
        let mut seen_cut: BTreeSet<String> = report.cut_set.iter().cloned().collect();

        for vid in &cloister_vows {
            match vow_map.get(vid.as_str()) {
                None => {
                    saw_unfathomed = true;
                    report.unfathomed_reasons.push(format!(
                        "missing_vow_definition: cloister references undefined vow `{vid}`"
                    ));
                }
                Some(vow) => {
                    let eval = evaluate_single_vow(&graph, vow);
                    match eval.verdict {
                        DivinationVerdict::Clear => {}
                        DivinationVerdict::Glamour => {
                            saw_glamour = true;
                            for wp in eval.witness_paths {
                                if !report.witness_paths.contains(&wp) {
                                    report.witness_paths.push(wp);
                                }
                            }
                            for cut in eval.cut_set {
                                if seen_cut.insert(cut.clone()) {
                                    report.cut_set.push(cut);
                                }
                            }
                        }
                        DivinationVerdict::Unfathomed => {
                            saw_unfathomed = true;
                            for reason in eval.unfathomed_reasons {
                                report
                                    .unfathomed_reasons
                                    .push(format!("cloister_vow[{vid}]: {reason}"));
                            }
                        }
                    }
                }
            }
        }

        report.verdict = if saw_glamour {
            DivinationVerdict::Glamour
        } else if saw_unfathomed {
            DivinationVerdict::Unfathomed
        } else {
            DivinationVerdict::Clear
        };
    }

    report
}

// ---------------------------------------------------------------------------
// Minimal deterministic TOML parser for `.scry-wards.toml` (zero extra deps)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum TomlValue {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<TomlValue>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveSection {
    TopLevel,
    Cloister,
    Vow,
    Other,
}

/// Parse `.scry-wards.toml` with optional backward-compatible `[[cloister]]` and `[[vow]]` tables.
///
/// Fails closed on malformed syntax, missing required fields, duplicate IDs, invalid tiers/kinds,
/// or bounds exceeding `MAX_ALLOWED_DEPTH` / `MAX_ALLOWED_NODES`.
pub fn parse_wards_toml(raw: &str) -> Result<WardsConfig, String> {
    let mut section = ActiveSection::TopLevel;
    let mut current_array_name: Option<String> = None;
    let mut current_fields: BTreeMap<String, TomlValue> = BTreeMap::new();
    let mut seen_keys_in_section: BTreeSet<String> = BTreeSet::new();
    let mut seen_single_tables: BTreeSet<String> = BTreeSet::new();
    let mut seen_other_array_ids: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cloister_tables: Vec<BTreeMap<String, TomlValue>> = Vec::new();
    let mut vow_tables: Vec<BTreeMap<String, TomlValue>> = Vec::new();

    let logical_lines = collect_logical_lines(raw)?;
    for (line_no, line) in logical_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("[[") {
            if !trimmed.ends_with("]]") {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: malformed array-of-tables header `{trimmed}`"
                ));
            }
            flush_section(section, &mut current_fields, &mut cloister_tables, &mut vow_tables);
            seen_keys_in_section.clear();
            let name = trimmed[2..trimmed.len() - 2].trim();
            if name.is_empty() || name.contains('[') || name.contains(']') {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: malformed array-of-tables header `{trimmed}`"
                ));
            }
            current_array_name = Some(name.to_string());
            section = match name {
                "cloister" => ActiveSection::Cloister,
                "vow" => ActiveSection::Vow,
                _ => ActiveSection::Other,
            };
            continue;
        }
        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: malformed table header `{trimmed}`"
                ));
            }
            flush_section(section, &mut current_fields, &mut cloister_tables, &mut vow_tables);
            seen_keys_in_section.clear();
            current_array_name = None;
            let name = trimmed[1..trimmed.len() - 1].trim();
            if name.is_empty() || name.contains('[') || name.contains(']') {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: malformed table header `{trimmed}`"
                ));
            }
            if matches!(name, "cloister" | "vow") {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: `[{name}]` must be declared as array-of-tables `[[{name}]]` (single-bracket header rejected)"
                ));
            }
            if !seen_single_tables.insert(name.to_string()) {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: duplicate table header `[{name}]`"
                ));
            }
            section = ActiveSection::Other;
            continue;
        }

        let (key, val_raw) = split_key_value(trimmed).ok_or_else(|| {
            format!(".scry-wards.toml line {line_no}: expected `key = value`, got `{trimmed}`")
        })?;
        let key = key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!(
                ".scry-wards.toml line {line_no}: invalid key `{key}`"
            ));
        }
        let parsed = parse_toml_value(val_raw.trim(), line_no)?;
        reject_invisible_chars_in_toml_value(&parsed, line_no)?;
        if !seen_keys_in_section.insert(key.to_string()) {
            return Err(format!(
                ".scry-wards.toml line {line_no}: duplicate key `{key}` in section"
            ));
        }
        if section == ActiveSection::Other && key == "id" {
            if let (Some(arr_name), TomlValue::Str(id_val)) = (&current_array_name, &parsed) {
                let norm_id = id_val.trim().to_string();
                if !norm_id.is_empty()
                    && !seen_other_array_ids
                        .entry(arr_name.clone())
                        .or_default()
                        .insert(norm_id.clone())
                {
                    return Err(format!(
                        ".scry-wards.toml line {line_no}: duplicate [[{arr_name}]] id `{norm_id}`"
                    ));
                }
            }
        }
        if matches!(section, ActiveSection::Cloister | ActiveSection::Vow) {
            current_fields.insert(key.to_string(), parsed);
        }
    }
    flush_section(section, &mut current_fields, &mut cloister_tables, &mut vow_tables);

    let mut cloisters = Vec::with_capacity(cloister_tables.len());
    let mut seen_cloisters: BTreeSet<String> = BTreeSet::new();
    for (idx, tbl) in cloister_tables.into_iter().enumerate() {
        let spec = build_cloister_spec(idx, &tbl)?;
        if !seen_cloisters.insert(spec.name.clone()) {
            return Err(format!(
                "duplicate [[cloister]] name/id `{}`",
                spec.name
            ));
        }
        cloisters.push(spec);
    }

    let mut vows = Vec::with_capacity(vow_tables.len());
    let mut seen_vows: BTreeSet<String> = BTreeSet::new();
    for (idx, tbl) in vow_tables.into_iter().enumerate() {
        let spec = build_vow_spec(idx, &tbl)?;
        if !seen_vows.insert(spec.id.clone()) {
            return Err(format!("duplicate [[vow]] id `{}`", spec.id));
        }
        vows.push(spec);
    }

    Ok(WardsConfig { cloisters, vows })
}

const MAX_TOML_ARRAY_DEPTH: i32 = 16;

fn reject_invisible_chars_in_toml_value(val: &TomlValue, line_no: usize) -> Result<(), String> {
    match val {
        TomlValue::Str(s) => {
            if let Some(bad) = s
                .chars()
                .find(|&c| c.is_control() || crate::is_invisible_or_bidi_char(c))
            {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: disallowed control/BiDi character U+{:04X} rejected",
                    bad as u32
                ));
            }
            Ok(())
        }
        TomlValue::Array(items) => {
            for item in items {
                reject_invisible_chars_in_toml_value(item, line_no)?;
            }
            Ok(())
        }
        TomlValue::Int(_) | TomlValue::Bool(_) => Ok(()),
    }
}

fn flush_section(
    section: ActiveSection,
    fields: &mut BTreeMap<String, TomlValue>,
    cloisters: &mut Vec<BTreeMap<String, TomlValue>>,
    vows: &mut Vec<BTreeMap<String, TomlValue>>,
) {
    let taken = std::mem::take(fields);
    match section {
        ActiveSection::Cloister => cloisters.push(taken),
        ActiveSection::Vow => vows.push(taken),
        ActiveSection::TopLevel | ActiveSection::Other => {}
    }
}

/// Strip comments outside strings and join multi-line `[ ... ]` arrays into single logical lines.
fn collect_logical_lines(raw: &str) -> Result<Vec<(usize, String)>, String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0usize;
    let mut bracket_depth: i32 = 0;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_toml_comment(raw_line, line_no)?;
        let trimmed = stripped.trim();
        if bracket_depth == 0 && trimmed.is_empty() {
            continue;
        }
        if buf.is_empty() {
            start_line = line_no;
        } else {
            buf.push(' ');
        }
        buf.push_str(trimmed);
        update_bracket_depth(trimmed, &mut bracket_depth, line_no)?;
        if bracket_depth == 0 {
            out.push((start_line, std::mem::take(&mut buf)));
        }
    }
    if bracket_depth != 0 {
        return Err(format!(
            ".scry-wards.toml line {start_line}: unclosed `[` array"
        ));
    }
    Ok(out)
}

fn strip_toml_comment(line: &str, line_no: usize) -> Result<String, String> {
    let mut out = String::with_capacity(line.len());
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for ch in line.chars() {
        if in_double {
            out.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            out.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '#' {
            break;
        } else {
            if ch == '"' {
                in_double = true;
            } else if ch == '\'' {
                in_single = true;
            }
            out.push(ch);
        }
    }
    if in_double || in_single {
        return Err(format!(
            ".scry-wards.toml line {line_no}: unclosed string literal"
        ));
    }
    Ok(out)
}

fn update_bracket_depth(line: &str, depth: &mut i32, line_no: usize) -> Result<(), String> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for ch in line.chars() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => {
                    *depth += 1;
                    if *depth > MAX_TOML_ARRAY_DEPTH {
                        return Err(format!(
                            ".scry-wards.toml line {line_no}: array nesting depth exceeds maximum {MAX_TOML_ARRAY_DEPTH}"
                        ));
                    }
                }
                ']' => {
                    *depth -= 1;
                    if *depth < 0 {
                        return Err(format!(
                            ".scry-wards.toml line {line_no}: unexpected closing `]`"
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '=' => return Some((&line[..idx], &line[idx + 1..])),
                _ => {}
            }
        }
    }
    None
}

fn parse_toml_value(raw: &str, line_no: usize) -> Result<TomlValue, String> {
    parse_toml_value_bounded(raw, line_no, 0)
}

fn parse_toml_value_bounded(raw: &str, line_no: usize, depth: i32) -> Result<TomlValue, String> {
    if depth > MAX_TOML_ARRAY_DEPTH {
        return Err(format!(
            ".scry-wards.toml line {line_no}: array nesting depth exceeds maximum {MAX_TOML_ARRAY_DEPTH}"
        ));
    }
    if raw.is_empty() {
        return Err(format!(".scry-wards.toml line {line_no}: missing value"));
    }
    if raw == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if raw.starts_with('"') {
        return parse_double_quoted_str(raw, line_no).map(TomlValue::Str);
    }
    if raw.starts_with('\'') {
        if raw.len() >= 2 && raw.ends_with('\'') {
            let inner = &raw[1..raw.len() - 1];
            if inner.contains('\'') {
                return Err(format!(
                    ".scry-wards.toml line {line_no}: unexpected `'` inside single-quoted string `{raw}`"
                ));
            }
            return Ok(TomlValue::Str(inner.to_string()));
        }
        return Err(format!(
            ".scry-wards.toml line {line_no}: malformed single-quoted string `{raw}`"
        ));
    }
    if raw.starts_with('[') {
        if !raw.ends_with(']') {
            return Err(format!(
                ".scry-wards.toml line {line_no}: unclosed array `{raw}`"
            ));
        }
        if depth >= MAX_TOML_ARRAY_DEPTH {
            return Err(format!(
                ".scry-wards.toml line {line_no}: array nesting depth exceeds maximum {MAX_TOML_ARRAY_DEPTH}"
            ));
        }
        let inner = raw[1..raw.len() - 1].trim();
        if inner.is_empty() {
            return Ok(TomlValue::Array(Vec::new()));
        }
        let items = split_toml_array_items(inner, line_no)?;
        let item_count = items.len();
        let mut parsed = Vec::with_capacity(item_count);
        for (idx, item) in items.into_iter().enumerate() {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                // Allow a single trailing comma (e.g. `["a", "b",]`), but reject leading
                // or consecutive commas (e.g. `[, "a"]` or `["a", , "b"]`).
                if idx + 1 == item_count && !parsed.is_empty() {
                    continue;
                }
                return Err(format!(
                    ".scry-wards.toml line {line_no}: empty array element in `{raw}`"
                ));
            }
            parsed.push(parse_toml_value_bounded(trimmed, line_no, depth + 1)?);
        }
        return Ok(TomlValue::Array(parsed));
    }
    if is_valid_toml_int_syntax(raw) {
        let clean_int = raw.replace('_', "");
        if let Ok(n) = clean_int.parse::<i64>() {
            return Ok(TomlValue::Int(n));
        }
    }
    Err(format!(
        ".scry-wards.toml line {line_no}: unsupported or malformed value `{raw}`"
    ))
}

fn is_valid_toml_int_syntax(raw: &str) -> bool {
    let digits = raw
        .strip_prefix('+')
        .or_else(|| raw.strip_prefix('-'))
        .unwrap_or(raw);
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return false;
    }
    let mut prev_underscore = false;
    for b in digits.bytes() {
        if b == b'_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else if b.is_ascii_digit() {
            prev_underscore = false;
        } else {
            return false;
        }
    }
    true
}

fn parse_double_quoted_str(raw: &str, line_no: usize) -> Result<String, String> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(format!(
            ".scry-wards.toml line {line_no}: malformed string `{raw}`"
        ));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Err(format!(
                ".scry-wards.toml line {line_no}: unexpected unescaped `\"` inside double-quoted string `{raw}`"
            ));
        }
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
                                    ".scry-wards.toml line {line_no}: invalid \\uXXXX escape"
                                ));
                            }
                        }
                    }
                    let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                        format!(".scry-wards.toml line {line_no}: invalid \\u{hex} escape")
                    })?;
                    let decoded = char::from_u32(cp).ok_or_else(|| {
                        format!(
                            ".scry-wards.toml line {line_no}: invalid Unicode scalar \\u{hex}"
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
                                    ".scry-wards.toml line {line_no}: invalid \\UXXXXXXXX escape"
                                ));
                            }
                        }
                    }
                    let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                        format!(".scry-wards.toml line {line_no}: invalid \\U{hex} escape")
                    })?;
                    let decoded = char::from_u32(cp).ok_or_else(|| {
                        format!(
                            ".scry-wards.toml line {line_no}: invalid Unicode scalar \\U{hex}"
                        )
                    })?;
                    out.push(decoded);
                }
                Some(other) => {
                    return Err(format!(
                        ".scry-wards.toml line {line_no}: invalid escape `\\{other}`"
                    ));
                }
                None => {
                    return Err(format!(
                        ".scry-wards.toml line {line_no}: trailing backslash in string"
                    ));
                }
            }
        } else if ch == '"' {
            return Err(format!(
                ".scry-wards.toml line {line_no}: unexpected unescaped `\"` in string `{raw}`"
            ));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn split_toml_array_items(inner: &str, line_no: usize) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    let mut depth = 0i32;

    for ch in inner.chars() {
        if in_double {
            cur.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    cur.push(ch);
                }
                '\'' => {
                    in_single = true;
                    cur.push(ch);
                }
                '[' => {
                    depth += 1;
                    cur.push(ch);
                }
                ']' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(format!(
                            ".scry-wards.toml line {line_no}: unmatched `]` in array"
                        ));
                    }
                    cur.push(ch);
                }
                ',' if depth == 0 => {
                    if cur.trim().is_empty() {
                        return Err(format!(
                            ".scry-wards.toml line {line_no}: empty element in array"
                        ));
                    }
                    items.push(std::mem::take(&mut cur));
                }
                _ => cur.push(ch),
            }
        }
    }
    if depth != 0 {
        return Err(format!(
            ".scry-wards.toml line {line_no}: unclosed `[` in array"
        ));
    }
    if !cur.trim().is_empty() {
        items.push(cur);
    }
    Ok(items)
}

fn expect_str<'a>(
    tbl: &'a BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, String> {
    match tbl.get(key) {
        Some(TomlValue::Str(s)) if !s.trim().is_empty() => Ok(s.as_str()),
        Some(TomlValue::Str(_)) => Err(format!("{ctx}: `{key}` must be non-empty")),
        Some(_) => Err(format!("{ctx}: `{key}` must be a string")),
        None => Err(format!("{ctx}: missing required field `{key}`")),
    }
}

fn optional_str<'a>(
    tbl: &'a BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
) -> Result<Option<&'a str>, String> {
    match tbl.get(key) {
        Some(TomlValue::Str(s)) if !s.trim().is_empty() => Ok(Some(s.as_str())),
        Some(TomlValue::Str(_)) => Err(format!("{ctx}: `{key}` must be non-empty")),
        Some(_) => Err(format!("{ctx}: `{key}` must be a string")),
        None => Ok(None),
    }
}

fn optional_bool(
    tbl: &BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
) -> Result<Option<bool>, String> {
    match tbl.get(key) {
        Some(TomlValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("{ctx}: `{key}` must be a boolean")),
        None => Ok(None),
    }
}

fn optional_usize(
    tbl: &BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
) -> Result<Option<usize>, String> {
    match tbl.get(key) {
        Some(TomlValue::Int(n)) if *n >= 0 => usize::try_from(*n)
            .map(Some)
            .map_err(|_| format!("{ctx}: `{key}` integer out of range")),
        Some(TomlValue::Int(n)) => Err(format!("{ctx}: `{key}` must be non-negative, got {n}")),
        Some(_) => Err(format!("{ctx}: `{key}` must be a non-negative integer")),
        None => Ok(None),
    }
}

fn parse_str_array(
    tbl: &BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
    required: bool,
) -> Result<Vec<String>, String> {
    match tbl.get(key) {
        Some(TomlValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    TomlValue::Str(s) if !s.trim().is_empty() => out.push(s.trim().to_string()),
                    _ => {
                        return Err(format!(
                            "{ctx}: `{key}` must be an array of non-empty strings"
                        ));
                    }
                }
            }
            if required && out.is_empty() {
                return Err(format!("{ctx}: `{key}` must not be empty"));
            }
            Ok(out)
        }
        Some(_) => Err(format!("{ctx}: `{key}` must be an array of strings")),
        None if required => Err(format!("{ctx}: missing required array `{key}`")),
        None => Ok(Vec::new()),
    }
}

const ALLOWED_CLOISTER_KEYS: &[&str] = &[
    "name",
    "id",
    "tier",
    "clock_rank",
    "paths",
    "inward_requires_apert",
    "vows",
];

const ALLOWED_VOW_KEYS: &[&str] = &[
    "id",
    "source",
    "target",
    "kind",
    "max_depth",
    "max_nodes",
    "max_pins",
    "reason",
    "opaque_modules",
    "require_static_edges",
];

fn reject_unknown_keys(
    tbl: &BTreeMap<String, TomlValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in tbl.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown key `{key}`"));
        }
    }
    Ok(())
}

fn build_cloister_spec(
    idx: usize,
    tbl: &BTreeMap<String, TomlValue>,
) -> Result<CloisterSpec, String> {
    let ctx = format!("[[cloister]][{idx}]");
    reject_unknown_keys(tbl, ALLOWED_CLOISTER_KEYS, &ctx)?;
    let name = match (optional_str(tbl, "name", &ctx)?, optional_str(tbl, "id", &ctx)?) {
        (Some(n), _) => n.trim().to_string(),
        (None, Some(id)) => id.trim().to_string(),
        (None, None) => return Err(format!("{ctx}: missing required field `name` or `id`")),
    };

    let tier_opt = optional_str(tbl, "tier", &ctx)?
        .map(CloisterTier::parse)
        .transpose()?;
    let rank_opt = optional_usize(tbl, "clock_rank", &ctx)?
        .map(|r| u32::try_from(r).map_err(|_| format!("{ctx}: `clock_rank` out of range")))
        .transpose()?;

    let (tier, clock_rank) = match (tier_opt, rank_opt) {
        (Some(t), Some(r)) => (t, r),
        (Some(t), None) => (t, t.default_clock_rank()),
        (None, Some(r)) => (CloisterTier::from_clock_rank(r), r),
        (None, None) => {
            return Err(format!(
                "{ctx}: must specify `tier` (outer|decennarian|centenarian|millenarian) or `clock_rank`"
            ));
        }
    };

    let paths = parse_str_array(tbl, "paths", &ctx, true)?;
    for p in &paths {
        let replaced = p.replace('\\', "/");
        if replaced.split('/').any(|seg| seg == "..") || normalize_repo_rel_path(p).is_empty() {
            return Err(format!(
                "{ctx}: invalid `paths` entry `{p}` (must be a non-empty repo-relative path without `..` traversal)"
            ));
        }
    }
    let inward_requires_apert =
        optional_bool(tbl, "inward_requires_apert", &ctx)?.unwrap_or(clock_rank > 0);
    let vows = parse_str_array(tbl, "vows", &ctx, false)?;

    Ok(CloisterSpec {
        name,
        tier,
        clock_rank,
        paths,
        inward_requires_apert,
        vows,
    })
}

fn build_vow_spec(idx: usize, tbl: &BTreeMap<String, TomlValue>) -> Result<VowSpec, String> {
    let ctx = format!("[[vow]][{idx}]");
    reject_unknown_keys(tbl, ALLOWED_VOW_KEYS, &ctx)?;
    let id = expect_str(tbl, "id", &ctx)?.trim().to_string();
    let source = expect_str(tbl, "source", &ctx)?.trim().to_string();
    let target = expect_str(tbl, "target", &ctx)?.trim().to_string();
    let kind = match optional_str(tbl, "kind", &ctx)? {
        Some(raw) => ThresholdKind::parse(raw)?,
        None => ThresholdKind::Crate,
    };

    let max_depth = optional_usize(tbl, "max_depth", &ctx)?.unwrap_or(DEFAULT_PIERCE_MAX_DEPTH);
    if max_depth > MAX_ALLOWED_DEPTH {
        return Err(format!(
            "{ctx}: `max_depth` ({max_depth}) exceeds hard ceiling {MAX_ALLOWED_DEPTH}"
        ));
    }
    let max_nodes = optional_usize(tbl, "max_nodes", &ctx)?.unwrap_or(DEFAULT_PIERCE_MAX_NODES);
    if max_nodes > MAX_ALLOWED_NODES {
        return Err(format!(
            "{ctx}: `max_nodes` ({max_nodes}) exceeds hard ceiling {MAX_ALLOWED_NODES}"
        ));
    }
    let max_pins = optional_usize(tbl, "max_pins", &ctx)?.unwrap_or(max_nodes);
    if max_pins > MAX_ALLOWED_NODES {
        return Err(format!(
            "{ctx}: `max_pins` ({max_pins}) exceeds hard ceiling {MAX_ALLOWED_NODES}"
        ));
    }

    let reason = optional_str(tbl, "reason", &ctx)?.map(str::to_string);
    let opaque_modules: BTreeSet<String> = parse_str_array(tbl, "opaque_modules", &ctx, false)?
        .into_iter()
        .collect();
    let require_static_edges = optional_bool(tbl, "require_static_edges", &ctx)?.unwrap_or(true);

    Ok(VowSpec {
        id,
        source,
        target,
        kind,
        max_depth,
        max_nodes,
        max_pins,
        reason,
        opaque_modules,
        require_static_edges,
    })
}
