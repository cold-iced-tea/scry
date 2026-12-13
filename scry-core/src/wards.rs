//! Declarative Ward DAG purity, TOML-aware Cargo manifest inspection, and policy file tracking.

use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Parsed `.scry-wards.toml` policy configuration.
#[derive(Debug, Clone)]
pub struct WardConfig {
    pub version: u32,
    pub policy_files: Vec<String>,
    pub wards: Vec<CrateWardRule>,
    pub forbidden_patterns: Vec<ForbiddenPatternRule>,
}

/// Per-crate non-dev dependency policy rule (`[[ward]]`).
#[derive(Debug, Clone)]
pub struct CrateWardRule {
    pub crate_name: String,
    pub allowed_deps: Option<Vec<String>>,
    pub forbidden_deps: Vec<String>,
    pub reason: Option<String>,
}

/// Forbidden source-code pattern rule (`[[forbidden_pattern]]`).
#[derive(Debug, Clone)]
pub struct ForbiddenPatternRule {
    pub scope: String,
    pub extensions: Vec<String>,
    pub contains: Option<String>,
    pub contains_all: Vec<String>,
    pub reason: Option<String>,
}

/// Structured violation emitted in `hard_gates.ward_violations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WardViolation {
    UnallowedDep {
        crate_name: String,
        dependency: String,
        reason: Option<String>,
    },
    ForbiddenDep {
        crate_name: String,
        dependency: String,
        reason: Option<String>,
    },
    ForbiddenPattern {
        scope: String,
        file: String,
        line: usize,
        pattern: String,
        excerpt: String,
        reason: Option<String>,
    },
}

impl WardViolation {
    pub fn to_json(&self) -> Value {
        match self {
            WardViolation::UnallowedDep {
                crate_name,
                dependency,
                reason,
            } => {
                let mut obj = json!({
                    "kind": "unallowed_dep",
                    "crate": crate_name,
                    "dependency": dependency,
                });
                if let Some(r) = reason {
                    obj["reason"] = json!(r);
                }
                obj
            }
            WardViolation::ForbiddenDep {
                crate_name,
                dependency,
                reason,
            } => {
                let mut obj = json!({
                    "kind": "forbidden_dep",
                    "crate": crate_name,
                    "dependency": dependency,
                });
                if let Some(r) = reason {
                    obj["reason"] = json!(r);
                }
                obj
            }
            WardViolation::ForbiddenPattern {
                scope,
                file,
                line,
                pattern,
                excerpt,
                reason,
            } => {
                let mut obj = json!({
                    "kind": "forbidden_pattern",
                    "scope": scope,
                    "file": file,
                    "line": line,
                    "pattern": pattern,
                    "excerpt": excerpt,
                });
                if let Some(r) = reason {
                    obj["reason"] = json!(r);
                }
                obj
            }
        }
    }

    fn sort_key(&self) -> (u8, &str, &str, usize, &str) {
        match self {
            WardViolation::UnallowedDep {
                crate_name,
                dependency,
                ..
            } => (0, crate_name.as_str(), dependency.as_str(), 0, ""),
            WardViolation::ForbiddenDep {
                crate_name,
                dependency,
                ..
            } => (1, crate_name.as_str(), dependency.as_str(), 0, ""),
            WardViolation::ForbiddenPattern {
                file,
                line,
                pattern,
                scope,
                ..
            } => (2, file.as_str(), scope.as_str(), *line, pattern.as_str()),
        }
    }
}

/// Result of TOML-aware analysis of all Cargo manifests in a repository snapshot.
#[derive(Debug, Clone, Default)]
pub struct ManifestAnalysis {
    /// Non-dev workspace-internal crate dependency edges `(from_mod, to_mod)`.
    pub non_dev_edges: Vec<(String, String)>,
    /// All non-dev dependencies `(from_mod, effective_pkg_name, resolved_workspace_mod)`.
    pub non_dev_raw_deps: Vec<(String, String, Option<String>)>,
    /// Map from normalized module key (e.g. `crates/foo`) to Cargo `[package].name`.
    pub mod_to_pkg: HashMap<String, String>,
    /// All discovered manifest module keys (including root `.` and virtual manifests).
    pub all_mods: BTreeSet<String>,
    /// Non-dev `test-support` leaks found across all Cargo manifests.
    pub test_support_leaks: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct WorkspaceDepSpec {
    package: Option<String>,
    path: Option<String>,
}

/// Resolved `--wards` policy path together with all repo-relative aliases (lexical and canonical).
#[derive(Debug, Clone)]
pub struct ResolvedWardsPath {
    pub path: PathBuf,
    pub rel_paths: Vec<String>,
}

/// Resolve a `--wards <path>` argument against `repo_root` (never CWD-first for relative paths),
/// rejecting symlinks escaping `repo_root`, and returning both lexical and canonical repo-relative
/// paths for `policy_files_touched` tracking.
pub fn resolve_wards_path(
    repo_root: &Path,
    wards_arg: &Path,
) -> Result<ResolvedWardsPath, String> {
    let root_c = repo_root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize repo root {}: {e}", repo_root.display()))?;

    let mut rel_set: BTreeSet<String> = BTreeSet::new();

    if wards_arg.is_relative() {
        let candidate = repo_root.join(wards_arg);
        std::fs::symlink_metadata(&candidate).map_err(|_| {
            format!(
                "wards policy file not found in repository: {}",
                wards_arg.display()
            )
        })?;
        let target_c = candidate.canonicalize().map_err(|e| {
            format!(
                "failed to resolve wards policy file {}: {e}",
                wards_arg.display()
            )
        })?;
        if !target_c.starts_with(&root_c) {
            return Err(format!(
                "wards policy path escapes repository root: {}",
                wards_arg.display()
            ));
        }
        if !target_c.is_file() {
            return Err(format!(
                "wards policy path is not a regular file: {}",
                wards_arg.display()
            ));
        }
        if let Ok(stripped) = target_c.strip_prefix(&root_c) {
            let canon_rel = normalize_rel_path(&stripped.to_string_lossy());
            if !canon_rel.is_empty() {
                rel_set.insert(canon_rel);
            }
        }
        if let Some(lex_rel) = lexical_normalize(wards_arg) {
            if !lex_rel.is_empty() {
                rel_set.insert(lex_rel);
            }
        }
        return Ok(ResolvedWardsPath {
            path: target_c,
            rel_paths: rel_set.into_iter().collect(),
        });
    }

    let meta = std::fs::symlink_metadata(wards_arg).map_err(|_| {
        format!(
            "wards policy file not found: {}",
            wards_arg.display()
        )
    })?;
    let target_c = wards_arg.canonicalize().map_err(|e| {
        format!(
            "failed to resolve wards policy file {}: {e}",
            wards_arg.display()
        )
    })?;
    let lexically_in_repo =
        wards_arg.starts_with(repo_root) || wards_arg.starts_with(&root_c);
    if !target_c.starts_with(&root_c) && (meta.file_type().is_symlink() || lexically_in_repo) {
        return Err(format!(
            "wards policy symlink escapes repository root: {}",
            wards_arg.display()
        ));
    }
    if !target_c.is_file() {
        return Err(format!(
            "wards policy path is not a regular file: {}",
            wards_arg.display()
        ));
    }
    if let Ok(stripped) = target_c.strip_prefix(&root_c) {
        let canon_rel = normalize_rel_path(&stripped.to_string_lossy());
        if !canon_rel.is_empty() {
            rel_set.insert(canon_rel);
        }
    }
    if let Ok(stripped) = wards_arg
        .strip_prefix(repo_root)
        .or_else(|_| wards_arg.strip_prefix(&root_c))
    {
        if let Some(lex_rel) = lexical_normalize(stripped) {
            if !lex_rel.is_empty() {
                rel_set.insert(lex_rel);
            }
        }
    }
    Ok(ResolvedWardsPath {
        path: target_c,
        rel_paths: rel_set.into_iter().collect(),
    })
}

/// Read and strictly parse a `.scry-wards.toml` policy file. Fails closed on I/O, TOML, or schema errors.
pub fn load_ward_config(path: &Path) -> Result<WardConfig, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read wards file {}: {e}", path.display()))?;
    parse_ward_config(&text).map_err(|e| format!("invalid wards file {}: {e}", path.display()))
}

/// Strictly parse `.scry-wards.toml` text. `[[cloister]]` and `[[vow]]` tables are accepted here
/// and validated by `crate::cloister::parse_wards_toml`.
pub fn parse_ward_config(text: &str) -> Result<WardConfig, String> {
    let root: toml::Table =
        toml::from_str(text).map_err(|e| format!("TOML parse error: {e}"))?;

    for key in root.keys() {
        if !matches!(
            key.as_str(),
            "version" | "policy_files" | "ward" | "forbidden_pattern" | "cloister" | "vow"
        ) {
            return Err(format!("unknown top-level key `{key}`"));
        }
    }

    let version = match root.get("version") {
        None => 1,
        Some(toml::Value::Integer(1)) => 1,
        Some(other) => {
            return Err(format!("unsupported `version` value {other}; expected 1"));
        }
    };

    let mut policy_files = Vec::new();
    if let Some(val) = root.get("policy_files") {
        let raw_list = parse_string_array(val, "policy_files", true)?;
        for (idx, raw) in raw_list.into_iter().enumerate() {
            if raw.starts_with('/') || raw.starts_with('\\') {
                return Err(format!(
                    "`policy_files[{idx}]` must be a relative path inside the repo, got `{raw}`"
                ));
            }
            let norm = normalize_rel_path(&raw);
            if norm.is_empty() || norm.starts_with('/') || norm.split('/').any(|seg| seg == "..") {
                return Err(format!(
                    "`policy_files[{idx}]` must be a non-empty relative path inside the repo, got `{raw}`"
                ));
            }
            policy_files.push(norm);
        }
    }

    let mut wards = Vec::new();
    if let Some(val) = root.get("ward") {
        let arr = val
            .as_array()
            .ok_or_else(|| "`ward` must be an array of tables (`[[ward]]`)".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            let tbl = item
                .as_table()
                .ok_or_else(|| format!("`ward[{idx}]` must be a table"))?;
            for k in tbl.keys() {
                if !matches!(
                    k.as_str(),
                    "crate" | "allowed_deps" | "forbidden_deps" | "reason"
                ) {
                    return Err(format!("unknown key `{k}` in `ward[{idx}]`"));
                }
            }
            let crate_raw = parse_non_empty_string(tbl, "crate", &format!("ward[{idx}]"))?;
            let crate_name = normalize_rel_path(&crate_raw);
            if crate_name.is_empty() {
                return Err(format!(
                    "`ward[{idx}].crate` must not be empty after normalization, got `{crate_raw}`"
                ));
            }
            let allowed_deps = match tbl.get("allowed_deps") {
                None => None,
                Some(v) => Some(parse_string_array(
                    v,
                    &format!("ward[{idx}].allowed_deps"),
                    true,
                )?),
            };
            let forbidden_deps = match tbl.get("forbidden_deps") {
                None => Vec::new(),
                Some(v) => parse_string_array(v, &format!("ward[{idx}].forbidden_deps"), true)?,
            };
            if allowed_deps.is_none() && forbidden_deps.is_empty() {
                return Err(format!(
                    "`ward[{idx}]` for `{crate_name}` must specify `allowed_deps` and/or non-empty `forbidden_deps`"
                ));
            }
            let reason = parse_optional_string(tbl, "reason", &format!("ward[{idx}]"))?;
            wards.push(CrateWardRule {
                crate_name,
                allowed_deps: allowed_deps
                    .map(|list| list.into_iter().map(|s| normalize_rel_path(&s)).collect()),
                forbidden_deps: forbidden_deps
                    .into_iter()
                    .map(|s| normalize_rel_path(&s))
                    .collect(),
                reason,
            });
        }
    }

    let mut forbidden_patterns = Vec::new();
    if let Some(val) = root.get("forbidden_pattern") {
        let arr = val.as_array().ok_or_else(|| {
            "`forbidden_pattern` must be an array of tables (`[[forbidden_pattern]]`)".to_string()
        })?;
        for (idx, item) in arr.iter().enumerate() {
            let tbl = item
                .as_table()
                .ok_or_else(|| format!("`forbidden_pattern[{idx}]` must be a table"))?;
            for k in tbl.keys() {
                if !matches!(
                    k.as_str(),
                    "scope" | "extensions" | "contains" | "contains_all" | "reason"
                ) {
                    return Err(format!("unknown key `{k}` in `forbidden_pattern[{idx}]`"));
                }
            }
            let scope_raw =
                parse_non_empty_string(tbl, "scope", &format!("forbidden_pattern[{idx}]"))?;
            if scope_raw.starts_with('/') || scope_raw.starts_with('\\') {
                return Err(format!(
                    "`forbidden_pattern[{idx}].scope` must be a relative path inside the repo, got `{scope_raw}`"
                ));
            }
            let scope = normalize_rel_path(&scope_raw);
            if scope.is_empty() || scope.starts_with('/') || scope.split('/').any(|seg| seg == "..")
            {
                return Err(format!(
                    "`forbidden_pattern[{idx}].scope` must be a non-empty relative path inside the repo, got `{scope_raw}`"
                ));
            }
            let extensions = match tbl.get("extensions") {
                None => vec!["rs".to_string()],
                Some(v) => {
                    let raw_exts = parse_string_array(
                        v,
                        &format!("forbidden_pattern[{idx}].extensions"),
                        false,
                    )?;
                    let mut exts = Vec::with_capacity(raw_exts.len());
                    for (ext_idx, raw_ext) in raw_exts.into_iter().enumerate() {
                        let trimmed = raw_ext.trim_start_matches('.');
                        if trimmed.is_empty() {
                            return Err(format!(
                                "`forbidden_pattern[{idx}].extensions[{ext_idx}]` must not be empty after trimming leading dots"
                            ));
                        }
                        exts.push(trimmed.to_string());
                    }
                    exts
                }
            };
            let contains =
                parse_optional_string(tbl, "contains", &format!("forbidden_pattern[{idx}]"))?;
            let contains_all = match tbl.get("contains_all") {
                None => Vec::new(),
                Some(v) => parse_string_array(
                    v,
                    &format!("forbidden_pattern[{idx}].contains_all"),
                    false,
                )?,
            };
            if contains.is_none() && contains_all.is_empty() {
                return Err(format!(
                    "`forbidden_pattern[{idx}]` must specify `contains` and/or non-empty `contains_all`"
                ));
            }
            let reason =
                parse_optional_string(tbl, "reason", &format!("forbidden_pattern[{idx}]"))?;
            forbidden_patterns.push(ForbiddenPatternRule {
                scope,
                extensions,
                contains,
                contains_all,
                reason,
            });
        }
    }

    Ok(WardConfig {
        version,
        policy_files,
        wards,
        forbidden_patterns,
    })
}

fn parse_non_empty_string(tbl: &toml::Table, key: &str, ctx: &str) -> Result<String, String> {
    let val = tbl
        .get(key)
        .ok_or_else(|| format!("missing required key `{key}` in `{ctx}`"))?;
    let s = val
        .as_str()
        .ok_or_else(|| format!("`{ctx}.{key}` must be a string"))?
        .trim();
    if s.is_empty() {
        return Err(format!("`{ctx}.{key}` must not be empty"));
    }
    Ok(s.to_string())
}

fn parse_optional_string(
    tbl: &toml::Table,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, String> {
    match tbl.get(key) {
        None => Ok(None),
        Some(val) => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("`{ctx}.{key}` must be a string"))?
                .trim();
            if s.is_empty() {
                return Err(format!("`{ctx}.{key}` must not be empty when provided"));
            }
            Ok(Some(s.to_string()))
        }
    }
}

fn parse_string_array(
    val: &toml::Value,
    ctx: &str,
    allow_empty: bool,
) -> Result<Vec<String>, String> {
    let arr = val
        .as_array()
        .ok_or_else(|| format!("`{ctx}` must be an array of strings"))?;
    if !allow_empty && arr.is_empty() {
        return Err(format!("`{ctx}` must not be empty"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| format!("`{ctx}[{i}]` must be a string"))?
            .trim();
        if s.is_empty() {
            return Err(format!("`{ctx}[{i}]` must not be empty"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

/// Normalize a repo-relative path to forward slashes without leading `./` or trailing `/`.
pub fn normalize_rel_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    let stripped = replaced.trim_start_matches("./").trim_end_matches('/');
    stripped.to_string()
}

/// Normalize a relative path lexically (resolving `.` and `..`) without hitting the filesystem.
fn lexical_normalize(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

/// Analyze all Cargo manifests in either the current working tree (`working_tree == true`)
/// or `HEAD` (`working_tree == false`) using TOML-aware parsing.
pub fn analyze_cargo_manifests(
    repo_root: &Path,
    working_tree: bool,
) -> Result<ManifestAnalysis, String> {
    if working_tree {
        let raw_manifests = collect_working_tree_manifests(repo_root)?;
        analyze_parsed_manifests_with_root(&raw_manifests, Some(repo_root))
    } else {
        let raw_manifests = collect_head_manifests(repo_root)?;
        analyze_parsed_manifests_with_root(&raw_manifests, None)
    }
}

/// Root `[workspace].exclude` patterns of the repository snapshot (working tree when
/// `working_tree`, else `HEAD`); empty when the root manifest is absent or has none.
pub(crate) fn workspace_exclude_patterns(repo_root: &Path, working_tree: bool) -> Vec<String> {
    let text = if working_tree {
        std::fs::read_to_string(repo_root.join("Cargo.toml")).ok()
    } else {
        git_show_head(repo_root, "Cargo.toml").ok()
    };
    text.map(|t| extract_workspace_excludes(&t)).unwrap_or_default()
}

/// Whether a repo-relative manifest directory is covered by `[workspace].exclude` patterns.
pub(crate) fn is_manifest_dir_excluded(manifest_dir: &str, excludes: &[String]) -> bool {
    is_dir_excluded(manifest_dir, excludes)
}

fn normalize_workspace_pattern(pat: &str) -> String {
    let norm = normalize_rel_path(pat);
    if norm == "." {
        String::new()
    } else {
        norm
    }
}

fn extract_workspace_excludes(root_cargo_text: &str) -> Vec<String> {
    let Ok(tbl) = toml::from_str::<toml::Table>(root_cargo_text) else {
        return Vec::new();
    };
    let Some(excludes) = tbl
        .get("workspace")
        .and_then(|w| w.get("exclude"))
        .and_then(|e| e.as_array())
    else {
        return Vec::new();
    };
    excludes
        .iter()
        .filter_map(|v| v.as_str())
        .map(normalize_workspace_pattern)
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_dir_excluded(manifest_dir: &str, excludes: &[String]) -> bool {
    if manifest_dir.is_empty() {
        return false;
    }
    excludes.iter().any(|excl| {
        glob_match(excl, manifest_dir)
            || (!excl.contains('*')
                && !excl.contains('?')
                && manifest_dir.starts_with(&format!("{excl}/")))
    })
}

/// General glob matcher supporting `*` (within segment), `**` (zero or more segments), and `?`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pat_segs: Vec<&str> = if pattern.is_empty() {
        Vec::new()
    } else {
        pattern.split('/').collect()
    };
    let text_segs: Vec<&str> = if text.is_empty() {
        Vec::new()
    } else {
        text.split('/').collect()
    };
    glob_match_segments(&pat_segs, &text_segs)
}

fn glob_match_segments(pat: &[&str], text: &[&str]) -> bool {
    let m = pat.len();
    let n = text.len();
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
            } else if dp[i - 1][j - 1] && segment_glob_match(pat[i - 1], text[j - 1]) {
                dp[i][j] = true;
            }
        }
    }
    dp[m][n]
}

fn segment_glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (m, n) = (p.len(), t.len());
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
            } else if p[i - 1] == '?' || p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[m][n]
}

fn collect_working_tree_manifests(repo_root: &Path) -> Result<Vec<(String, String)>, String> {
    let root_c = repo_root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize repo root {}: {e}", repo_root.display()))?;

    let mut discovered: BTreeSet<String> = BTreeSet::new();
    let mut active_ancestors: HashSet<DirId> = HashSet::new();
    let mut visited_dirs: HashSet<DirId> = HashSet::new();
    walk_dir_safe(
        &root_c,
        &root_c,
        &mut active_ancestors,
        &mut visited_dirs,
        &mut |rel_file| {
            if rel_file == "Cargo.toml" || rel_file.ends_with("/Cargo.toml") {
                discovered.insert(rel_file);
            }
        },
    )?;

    let mut root_text_cache: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    if discovered.contains("Cargo.toml") {
        let text = std::fs::read_to_string(root_c.join("Cargo.toml"))
            .map_err(|e| format!("failed to read Cargo.toml: {e}"))?;
        excludes = extract_workspace_excludes(&text);
        root_text_cache = Some(text);
    }

    let mut out = Vec::with_capacity(discovered.len());
    for rel in discovered {
        if rel == "Cargo.toml" {
            if let Some(cached) = root_text_cache.take() {
                out.push((rel, cached));
                continue;
            }
        } else {
            let dir = rel.strip_suffix("/Cargo.toml").unwrap_or("");
            if is_dir_excluded(dir, &excludes) {
                continue;
            }
        }
        let full = root_c.join(&rel);
        let text = std::fs::read_to_string(&full)
            .map_err(|e| format!("failed to read {rel}: {e}"))?;
        out.push((rel, text));
    }
    Ok(out)
}

fn collect_head_manifests(repo_root: &Path) -> Result<Vec<(String, String)>, String> {
    let head_files = git_ls_tree_head(repo_root)?;
    let mut discovered: BTreeSet<String> = BTreeSet::new();
    for f in &head_files {
        if f.starts_with("target/") {
            continue;
        }
        if f == "Cargo.toml" || f.ends_with("/Cargo.toml") {
            discovered.insert(f.clone());
        }
    }

    let mut root_text_cache: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    if discovered.contains("Cargo.toml") {
        let text = git_show_head(repo_root, "Cargo.toml")?;
        excludes = extract_workspace_excludes(&text);
        root_text_cache = Some(text);
    }

    let mut out = Vec::with_capacity(discovered.len());
    for rel in discovered {
        if rel == "Cargo.toml" {
            if let Some(cached) = root_text_cache.take() {
                out.push((rel, cached));
                continue;
            }
        } else {
            let dir = rel.strip_suffix("/Cargo.toml").unwrap_or("");
            if is_dir_excluded(dir, &excludes) {
                continue;
            }
        }
        let text = git_show_head(repo_root, &rel)?;
        out.push((rel, text));
    }
    Ok(out)
}

fn git_ls_tree_head(repo_root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            "HEAD",
        ])
        .output()
        .map_err(|e| format!("failed to run git ls-tree HEAD: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-tree HEAD failed: {}",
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

fn git_show_head(repo_root: &Path, rel_path: &str) -> Result<String, String> {
    let spec = format!("HEAD:{rel_path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", &spec])
        .output()
        .map_err(|e| format!("failed to run git show {spec}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git show {spec} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Pure TOML-aware analyzer over `(rel_toml_path, toml_text)` pairs.
pub fn analyze_parsed_manifests(
    manifests: &[(String, String)],
) -> Result<ManifestAnalysis, String> {
    analyze_parsed_manifests_with_root(manifests, None)
}

fn analyze_parsed_manifests_with_root(
    manifests: &[(String, String)],
    repo_root: Option<&Path>,
) -> Result<ManifestAnalysis, String> {
    struct ParsedManifest {
        rel_path: String,
        mod_key: String,
        pkg_name: Option<String>,
        table: toml::Table,
    }

    let root_c = match repo_root {
        Some(root) => Some(
            root.canonicalize()
                .map_err(|e| format!("failed to canonicalize repo root {}: {e}", root.display()))?,
        ),
        None => None,
    };

    let mut parsed: Vec<ParsedManifest> = Vec::with_capacity(manifests.len());
    let mut pkg_to_mod: HashMap<String, String> = HashMap::new();
    let mut mod_to_pkg: HashMap<String, String> = HashMap::new();
    let mut dir_to_mod: HashMap<String, String> = HashMap::new();
    let mut all_mods: BTreeSet<String> = BTreeSet::new();
    let mut workspace_deps: HashMap<String, WorkspaceDepSpec> = HashMap::new();

    for (rel_path, text) in manifests {
        let table: toml::Table = toml::from_str(text)
            .map_err(|e| format!("invalid TOML in {rel_path}: {e}"))?;

        if rel_path == "Cargo.toml" {
            if let Some(ws_deps) = table
                .get("workspace")
                .and_then(|w| w.get("dependencies"))
                .and_then(|d| d.as_table())
            {
                for (dep_key, dep_val) in ws_deps {
                    let mut spec = WorkspaceDepSpec::default();
                    if let Some(dt) = dep_val.as_table() {
                        spec.package = dt
                            .get("package")
                            .and_then(|v| v.as_str())
                            .map(String::from);
                        spec.path = dt.get("path").and_then(|v| v.as_str()).map(String::from);
                    }
                    workspace_deps.insert(dep_key.clone(), spec);
                }
            }
        }

        let mod_key = derive_mod_key(rel_path);
        all_mods.insert(mod_key.clone());
        let pkg_name = table
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(String::from);

        if let Some(ref pkg) = pkg_name {
            pkg_to_mod.insert(pkg.clone(), mod_key.clone());
            mod_to_pkg.insert(mod_key.clone(), pkg.clone());
        }
        if let Some(dir_name) = mod_key.rsplit('/').next() {
            if dir_name != "." && !dir_name.is_empty() {
                pkg_to_mod
                    .entry(dir_name.to_string())
                    .or_insert_with(|| mod_key.clone());
            }
        }
        let manifest_dir = rel_path
            .strip_suffix("/Cargo.toml")
            .unwrap_or("")
            .to_string();
        dir_to_mod.insert(manifest_dir, mod_key.clone());

        parsed.push(ParsedManifest {
            rel_path: rel_path.clone(),
            mod_key,
            pkg_name,
            table,
        });
    }

    let mut edges_set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut raw_deps: Vec<(String, String, Option<String>)> = Vec::new();
    let mut leaks_set: BTreeSet<String> = BTreeSet::new();

    for m in &parsed {
        let is_test_support_crate = is_test_support_ident(&m.mod_key)
            || m.pkg_name
                .as_deref()
                .map(is_test_support_ident)
                .unwrap_or(false);

        let manifest_dir = m
            .rel_path
            .strip_suffix("/Cargo.toml")
            .map(Path::new)
            .unwrap_or_else(|| Path::new(""));

        let mut sections: Vec<(String, &toml::Table)> = Vec::new();
        if let Some(deps) = m.table.get("dependencies").and_then(|v| v.as_table()) {
            sections.push(("dependencies".to_string(), deps));
        }
        if let Some(bdeps) = m.table.get("build-dependencies").and_then(|v| v.as_table()) {
            sections.push(("build-dependencies".to_string(), bdeps));
        }
        if let Some(targets) = m.table.get("target").and_then(|v| v.as_table()) {
            for (cfg, target_val) in targets {
                if let Some(target_tbl) = target_val.as_table() {
                    if let Some(tdeps) = target_tbl.get("dependencies").and_then(|v| v.as_table()) {
                        sections.push((format!("target.{cfg}.dependencies"), tdeps));
                    }
                    if let Some(tbdeps) = target_tbl
                        .get("build-dependencies")
                        .and_then(|v| v.as_table())
                    {
                        sections.push((format!("target.{cfg}.build-dependencies"), tbdeps));
                    }
                }
            }
        }

        for (section_name, deps_tbl) in sections {
            for (dep_key, dep_val) in deps_tbl {
                let (explicit_pkg, explicit_path, uses_workspace) = match dep_val.as_table() {
                    Some(dt) => (
                        dt.get("package").and_then(|v| v.as_str()).map(String::from),
                        dt.get("path").and_then(|v| v.as_str()).map(String::from),
                        dt.get("workspace")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    ),
                    None => (None, None, false),
                };

                let ws_spec = if uses_workspace {
                    workspace_deps.get(dep_key)
                } else {
                    None
                };

                let effective_pkg = explicit_pkg
                    .as_deref()
                    .or_else(|| ws_spec.and_then(|w| w.package.as_deref()))
                    .unwrap_or(dep_key.as_str())
                    .to_string();

                let effective_path = explicit_path
                    .as_deref()
                    .map(|p| (manifest_dir, p))
                    .or_else(|| {
                        ws_spec
                            .and_then(|w| w.path.as_deref())
                            .map(|p| (Path::new(""), p))
                    });

                // Threat 4: non-dev test-support leak check.
                if !is_test_support_crate {
                    let path_is_ts = effective_path
                        .map(|(_, p)| is_test_support_ident(p))
                        .unwrap_or(false);
                    if is_test_support_ident(dep_key)
                        || is_test_support_ident(&effective_pkg)
                        || path_is_ts
                    {
                        let detail = if effective_pkg != *dep_key {
                            format!(
                                "{}:{section_name}:{dep_key} (package={effective_pkg})",
                                m.rel_path
                            )
                        } else {
                            format!("{}:{section_name}:{dep_key}", m.rel_path)
                        };
                        leaks_set.insert(detail);
                    }
                }

                // Resolve workspace-internal crate target.
                // 1. Canonicalize working-tree path-dep inside repo_root (catches symlink path-deps).
                // 2. Try lexical normalization against dir_to_mod.
                // 3. Fall back to pkg_to_mod whenever dir_to_mod misses.
                // 4. Only as a last resort use raw lexical norm_dir.
                let mut resolved_target: Option<String> = None;
                let mut lexical_fallback: Option<String> = None;

                if let Some((base_dir, rel_p)) = effective_path {
                    if let Some(ref root_canon) = root_c {
                        let joined = root_canon.join(base_dir).join(rel_p);
                        if std::fs::symlink_metadata(&joined).is_ok() {
                            let target_c = joined.canonicalize().map_err(|e| {
                                format!(
                                    "failed to resolve path dependency `{rel_p}` in {}: {e}",
                                    m.rel_path
                                )
                            })?;
                            if !target_c.starts_with(root_canon) {
                                return Err(format!(
                                    "path dependency `{rel_p}` in {} escapes repository root",
                                    m.rel_path
                                ));
                            }
                            if let Ok(stripped) = target_c.strip_prefix(root_canon) {
                                let canon_dir = normalize_rel_path(&stripped.to_string_lossy());
                                if let Some(target_mod) = dir_to_mod.get(&canon_dir) {
                                    resolved_target = Some(target_mod.clone());
                                }
                            }
                        }
                    }

                    if let Some(norm_dir) = lexical_normalize(&base_dir.join(rel_p)) {
                        if resolved_target.is_none() {
                            if let Some(target_mod) = dir_to_mod.get(&norm_dir) {
                                resolved_target = Some(target_mod.clone());
                            }
                        }
                        if !norm_dir.is_empty() {
                            lexical_fallback = Some(norm_dir);
                        }
                    }
                }
                if resolved_target.is_none() {
                    resolved_target = pkg_to_mod
                        .get(&effective_pkg)
                        .or_else(|| pkg_to_mod.get(dep_key))
                        .cloned();
                }
                if resolved_target.is_none() {
                    resolved_target = lexical_fallback;
                }

                if let Some(ref target_mod) = resolved_target {
                    if target_mod != &m.mod_key {
                        edges_set.insert((m.mod_key.clone(), target_mod.clone()));
                    }
                }
                raw_deps.push((m.mod_key.clone(), effective_pkg, resolved_target));
            }
        }
    }

    Ok(ManifestAnalysis {
        non_dev_edges: edges_set.into_iter().collect(),
        non_dev_raw_deps: raw_deps,
        mod_to_pkg,
        all_mods,
        test_support_leaks: leaks_set.into_iter().collect(),
    })
}

fn derive_mod_key(rel_path: &str) -> String {
    if rel_path == "Cargo.toml" {
        return ".".to_string();
    }
    normalize_rel_path(rel_path.strip_suffix("/Cargo.toml").unwrap_or(rel_path))
}

fn is_test_support_ident(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("test-support") || lower.contains("test_support")
}

/// Evaluate all `[[ward]]` and `[[forbidden_pattern]]` rules against the repository snapshot.
pub fn evaluate_wards(
    repo_root: &Path,
    working_tree: bool,
    config: &WardConfig,
    analysis: &ManifestAnalysis,
) -> Result<Vec<WardViolation>, String> {
    let mut violations: Vec<WardViolation> = Vec::new();

    // 1. Evaluate per-crate non-dev dependency rules.
    for rule in &config.wards {
        let matches_any_manifest = analysis
            .all_mods
            .iter()
            .any(|m| crate_matches(&rule.crate_name, m, &analysis.mod_to_pkg));
        if !matches_any_manifest {
            return Err(format!(
                "ward rule targets unknown crate `{}` (no matching Cargo manifest found)",
                rule.crate_name
            ));
        }

        if let Some(ref allowed) = rule.allowed_deps {
            let allowed_set: HashSet<&str> = allowed.iter().map(String::as_str).collect();
            for (from_mod, to_mod) in &analysis.non_dev_edges {
                if !crate_matches(&rule.crate_name, from_mod, &analysis.mod_to_pkg) {
                    continue;
                }
                let to_pkg = analysis.mod_to_pkg.get(to_mod).map(String::as_str);
                let is_allowed = allowed_set.contains(to_mod.as_str())
                    || to_pkg.map(|p| allowed_set.contains(p)).unwrap_or(false);
                if !is_allowed {
                    violations.push(WardViolation::UnallowedDep {
                        crate_name: from_mod.clone(),
                        dependency: to_mod.clone(),
                        reason: rule.reason.clone(),
                    });
                }
            }
        }

        if !rule.forbidden_deps.is_empty() {
            let forbidden_set: HashSet<&str> =
                rule.forbidden_deps.iter().map(String::as_str).collect();
            let mut reported: HashSet<(String, String)> = HashSet::new();
            for (from_mod, pkg_name, resolved_mod) in &analysis.non_dev_raw_deps {
                if !crate_matches(&rule.crate_name, from_mod, &analysis.mod_to_pkg) {
                    continue;
                }
                let matched_dep = resolved_mod
                    .as_deref()
                    .filter(|m| forbidden_set.contains(*m))
                    .or_else(|| {
                        if forbidden_set.contains(pkg_name.as_str()) {
                            Some(resolved_mod.as_deref().unwrap_or(pkg_name.as_str()))
                        } else {
                            None
                        }
                    });
                if let Some(dep) = matched_dep {
                    if reported.insert((from_mod.clone(), dep.to_string())) {
                        violations.push(WardViolation::ForbiddenDep {
                            crate_name: from_mod.clone(),
                            dependency: dep.to_string(),
                            reason: rule.reason.clone(),
                        });
                    }
                }
            }
        }
    }

    // 2. Evaluate forbidden source pattern rules.
    if !config.forbidden_patterns.is_empty() {
        let head_files_cache = if !working_tree {
            Some(git_ls_tree_head(repo_root)?)
        } else {
            None
        };

        for rule in &config.forbidden_patterns {
            let files = if working_tree {
                collect_scope_files_fs(repo_root, &rule.scope, &rule.extensions)?
            } else {
                collect_scope_files_head(
                    repo_root,
                    head_files_cache.as_deref().unwrap_or(&[]),
                    &rule.scope,
                    &rule.extensions,
                )?
            };

            let pattern_label = format_pattern_label(rule);
            for (rel_file, content) in files {
                let is_rust = Path::new(&rel_file)
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("rs"))
                    .unwrap_or(false);
                let stripped = strip_rust_like_comments(&content);

                if is_rust {
                    for (start_line, stmt) in split_rust_statements(&stripped) {
                        let canon = canonicalize_rust_code(&stmt);
                        if canon.is_empty() {
                            continue;
                        }
                        let glob_canon = collapse_glob_braces(&canon);
                        if statement_matches_pattern(&canon, rule)
                            || statement_matches_pattern(&glob_canon, rule)
                        {
                            let raw_excerpt = content
                                .lines()
                                .nth(start_line.saturating_sub(1))
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            violations.push(WardViolation::ForbiddenPattern {
                                scope: rule.scope.clone(),
                                file: rel_file.clone(),
                                line: start_line,
                                pattern: pattern_label.clone(),
                                excerpt: raw_excerpt,
                                reason: rule.reason.clone(),
                            });
                        }
                    }
                } else {
                    for (idx, line) in stripped.lines().enumerate() {
                        let norm = collapse_ascii_ws(line);
                        if norm.is_empty() {
                            continue;
                        }
                        if line_matches_pattern(&norm, rule) {
                            let raw_excerpt = content
                                .lines()
                                .nth(idx)
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            violations.push(WardViolation::ForbiddenPattern {
                                scope: rule.scope.clone(),
                                file: rel_file.clone(),
                                line: idx + 1,
                                pattern: pattern_label.clone(),
                                excerpt: raw_excerpt,
                                reason: rule.reason.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    violations.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    violations.dedup();
    Ok(violations)
}

fn crate_matches(rule_crate: &str, mod_key: &str, mod_to_pkg: &HashMap<String, String>) -> bool {
    if rule_crate == mod_key {
        return true;
    }
    if let Some(pkg) = mod_to_pkg.get(mod_key) {
        if rule_crate == pkg {
            return true;
        }
    }
    false
}

fn format_pattern_label(rule: &ForbiddenPatternRule) -> String {
    match (&rule.contains, rule.contains_all.is_empty()) {
        (Some(c), true) => c.clone(),
        (None, false) => rule.contains_all.join("*"),
        (Some(c), false) => format!("{c} && {}", rule.contains_all.join("*")),
        (None, true) => String::new(),
    }
}

fn statement_matches_pattern(canon_stmt: &str, rule: &ForbiddenPatternRule) -> bool {
    if let Some(ref c) = rule.contains {
        let nc = canonicalize_rust_code(c);
        if !canon_stmt.contains(&nc) {
            return false;
        }
    }
    if !rule.contains_all.is_empty() {
        let mut cursor = 0usize;
        for part in &rule.contains_all {
            let np = canonicalize_rust_code(part);
            if let Some(pos) = canon_stmt[cursor..].find(&np) {
                cursor += pos + np.len();
            } else {
                return false;
            }
        }
    }
    true
}

fn line_matches_pattern(norm_line: &str, rule: &ForbiddenPatternRule) -> bool {
    if let Some(ref c) = rule.contains {
        let nc = collapse_ascii_ws(c);
        if !norm_line.contains(&nc) {
            return false;
        }
    }
    if !rule.contains_all.is_empty() {
        let mut cursor = 0usize;
        for part in &rule.contains_all {
            let np = collapse_ascii_ws(part);
            if let Some(pos) = norm_line[cursor..].find(&np) {
                cursor += pos + np.len();
            } else {
                return false;
            }
        }
    }
    true
}

fn collapse_ascii_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Canonicalize whitespace and delimiters in a comment-stripped Rust statement/pattern so that
/// multiline `use foo::\n *;`, `use foo :: { * };`, and `pub use foo::{*};` normalize cleanly.
fn canonicalize_rust_code(s: &str) -> String {
    let mut out = collapse_ascii_ws(s);
    loop {
        let next = out
            .replace(" ::", "::")
            .replace(":: ", "::")
            .replace("{ ", "{")
            .replace(" }", "}")
            .replace(" ,", ",")
            .replace(", ", ",")
            .replace(" ;", ";");
        if next == out {
            break;
        }
        out = next;
    }
    out.replace("::{*}", "::*")
}

/// Collapse `::{..., *, ...}` glob-in-brace import trees to `::*` (recursing into nested groups)
/// so `use foo::{Bar, *};` or `use foo::{sub::{*}};` is caught by `::*` patterns.
fn collapse_glob_braces(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':' && bytes[i + 2] == b'{'
        {
            let mut depth = 1usize;
            let mut j = i + 3;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                let inner = &s[i + 3..j - 1];
                if has_top_level_glob_item(inner) {
                    out.push_str("::*");
                } else {
                    out.push_str("::{");
                    out.push_str(&collapse_glob_braces(inner));
                    out.push('}');
                }
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn has_top_level_glob_item(inner: &str) -> bool {
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if inner[start..idx].trim() == "*" {
                    return true;
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    inner[start..].trim() == "*"
}

/// Split comment-stripped Rust source into `(start_line_1based, statement)` chunks, keeping
/// multiline statements and `use ...::{ ... };` brace trees intact.
fn split_rust_statements(stripped: &str) -> Vec<(usize, String)> {
    let bytes = stripped.as_bytes();
    let mut stmts: Vec<(usize, String)> = Vec::new();
    let mut buf = String::new();
    let mut start_line: Option<usize> = None;
    let mut cur_line = 1usize;
    let mut i = 0usize;
    let mut use_brace_depth = 0usize;
    let mut attr_bracket_depth = 0usize;
    let mut in_attr = false;

    let flush = |buf: &mut String,
                 start_line: &mut Option<usize>,
                 stmts: &mut Vec<(usize, String)>| {
        if let Some(line) = start_line.take() {
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                stmts.push((line, std::mem::take(buf)));
            } else {
                buf.clear();
            }
        } else {
            buf.clear();
        }
    };

    while i < bytes.len() {
        if let Some(end) = try_consume_raw_string(bytes, i) {
            if start_line.is_none() {
                start_line = Some(cur_line);
            }
            let slice = &stripped[i..end];
            cur_line += slice.bytes().filter(|&b| b == b'\n').count();
            buf.push_str(slice);
            i = end;
            continue;
        }

        if bytes[i] == b'"' {
            if start_line.is_none() {
                start_line = Some(cur_line);
            }
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        cur_line += 1;
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    cur_line += 1;
                }
                let is_quote = bytes[i] == b'"';
                i += 1;
                if is_quote {
                    break;
                }
            }
            buf.push_str(&stripped[start..i]);
            continue;
        }

        if i + 2 < bytes.len() && bytes[i] == b'\'' && bytes[i + 1] == b'"' && bytes[i + 2] == b'\''
        {
            if start_line.is_none() {
                start_line = Some(cur_line);
            }
            buf.push_str("'\"'");
            i += 3;
            continue;
        }
        if i + 3 < bytes.len()
            && bytes[i] == b'\''
            && bytes[i + 1] == b'\\'
            && bytes[i + 2] == b'"'
            && bytes[i + 3] == b'\''
        {
            if start_line.is_none() {
                start_line = Some(cur_line);
            }
            buf.push_str("'\\\"'");
            i += 4;
            continue;
        }

        let ch = stripped[i..].chars().next().unwrap();
        if ch == '\n' {
            cur_line += 1;
            buf.push('\n');
            i += 1;
            continue;
        }

        if !ch.is_ascii_whitespace() && start_line.is_none() {
            start_line = Some(cur_line);
            if ch == '#' {
                in_attr = true;
            }
        }

        if in_attr {
            buf.push(ch);
            if ch == '[' {
                attr_bracket_depth += 1;
            } else if ch == ']' {
                attr_bracket_depth = attr_bracket_depth.saturating_sub(1);
                if attr_bracket_depth == 0 {
                    in_attr = false;
                    flush(&mut buf, &mut start_line, &mut stmts);
                }
            }
            i += ch.len_utf8();
            continue;
        }

        match ch {
            ';' => {
                buf.push(';');
                use_brace_depth = 0;
                flush(&mut buf, &mut start_line, &mut stmts);
            }
            '{' => {
                let ends_with_path_sep = buf.trim_end().ends_with("::");
                if use_brace_depth > 0 || ends_with_path_sep {
                    use_brace_depth += 1;
                    buf.push('{');
                } else {
                    buf.push('{');
                    flush(&mut buf, &mut start_line, &mut stmts);
                }
            }
            '}' => {
                if use_brace_depth > 0 {
                    use_brace_depth -= 1;
                    buf.push('}');
                } else {
                    flush(&mut buf, &mut start_line, &mut stmts);
                }
            }
            _ => {
                buf.push(ch);
            }
        }
        i += ch.len_utf8();
    }

    flush(&mut buf, &mut start_line, &mut stmts);
    stmts
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// If `bytes[i..]` begins a Rust raw string (`r#*"..."#*`, `br#*"..."#*`, `cr#*"..."#*`),
/// return the byte index immediately after its closing `"#*`.
fn try_consume_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_ident_continue(bytes[i - 1]) {
        return None;
    }
    let prefix_len = if i + 1 < bytes.len()
        && (bytes[i] == b'b' || bytes[i] == b'c')
        && bytes[i + 1] == b'r'
    {
        2
    } else if bytes[i] == b'r' {
        1
    } else {
        return None;
    };

    let mut pos = i + prefix_len;
    let mut hashes = 0usize;
    while pos < bytes.len() && bytes[pos] == b'#' {
        hashes += 1;
        pos += 1;
    }
    if pos >= bytes.len() || bytes[pos] != b'"' {
        return None;
    }
    pos += 1; // skip opening '"'

    while pos < bytes.len() {
        if bytes[pos] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && pos + 1 + matched < bytes.len() && bytes[pos + 1 + matched] == b'#'
            {
                matched += 1;
            }
            if matched == hashes {
                return Some(pos + 1 + hashes);
            }
        }
        pos += 1;
    }
    // Unterminated raw string: consume to EOF so it cannot desync comment state.
    Some(bytes.len())
}

/// Strip `//` line comments and `/* ... */` block comments outside normal and raw string literals,
/// preserving newline positions so reported line numbers remain exact.
fn strip_rust_like_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut block_depth = 0usize;
    let mut block_had_newline = false;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                if block_depth == 0 && !block_had_newline {
                    out.push(' ');
                }
            } else if bytes[i] == b'\n' {
                out.push('\n');
                block_had_newline = true;
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }

        if in_string {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                i += ch.len_utf8();
                let next_ch = src[i..].chars().next().unwrap();
                out.push(next_ch);
                i += next_ch.len_utf8();
            } else {
                if ch == '"' {
                    in_string = false;
                }
                i += ch.len_utf8();
            }
            continue;
        }

        if let Some(end) = try_consume_raw_string(bytes, i) {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            block_had_newline = false;
            i += 2;
            continue;
        }

        if i + 2 < bytes.len() && bytes[i] == b'\'' && bytes[i + 1] == b'"' && bytes[i + 2] == b'\''
        {
            out.push_str("'\"'");
            i += 3;
            continue;
        }
        if i + 3 < bytes.len()
            && bytes[i] == b'\''
            && bytes[i + 1] == b'\\'
            && bytes[i + 2] == b'"'
            && bytes[i + 3] == b'\''
        {
            out.push_str("'\\\"'");
            i += 4;
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        if ch == '"' {
            in_string = true;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DirId {
    #[cfg(unix)]
    dev_ino: (u64, u64),
    #[cfg(not(unix))]
    path: PathBuf,
}

#[cfg(unix)]
fn dir_id_for(canon_dir: &Path) -> Result<DirId, String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(canon_dir)
        .map_err(|e| format!("failed to stat directory {}: {e}", canon_dir.display()))?;
    Ok(DirId {
        dev_ino: (meta.dev(), meta.ino()),
    })
}

#[cfg(not(unix))]
fn dir_id_for(canon_dir: &Path) -> Result<DirId, String> {
    Ok(DirId {
        path: canon_dir.to_path_buf(),
    })
}

/// Safely walk a directory tree under `root_c`, guarding against symlink escapes outside `root_c`
/// and directory symlink loops via visited-inode tracking. Skips `.git` everywhere and skips
/// `target` ONLY at the repository root (`root_c/target`).
fn walk_dir_safe<F>(
    root_c: &Path,
    dir: &Path,
    active_ancestors: &mut HashSet<DirId>,
    visited_dirs: &mut HashSet<DirId>,
    on_file: &mut F,
) -> Result<(), String>
where
    F: FnMut(String),
{
    let dir_c = dir
        .canonicalize()
        .map_err(|e| format!("failed to resolve directory {}: {e}", dir.display()))?;
    if !dir_c.starts_with(root_c) {
        return Err(format!(
            "directory escapes repository root: {}",
            dir.display()
        ));
    }
    let id = dir_id_for(&dir_c)?;
    if !active_ancestors.insert(id.clone()) {
        return Err(format!(
            "directory symlink loop detected at {}",
            dir.display()
        ));
    }
    if !visited_dirs.insert(id.clone()) {
        active_ancestors.remove(&id);
        return Ok(());
    }

    let entries =
        std::fs::read_dir(&dir_c).map_err(|e| format!("failed to read {}: {e}", dir_c.display()))?;
    let mut child_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir_c.display()))?;
        child_paths.push(entry.path());
    }
    child_paths.sort();

    let is_repo_root_dir = dir_c == root_c;
    let mut walk_result = Ok(());

    for path in child_paths {
        let Some(name) = path.file_name() else {
            continue;
        };
        let name_str = name.to_string_lossy();
        if name_str == ".git" || (is_repo_root_dir && name_str == "target") {
            continue;
        }

        let sym_meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                walk_result = Err(format!("failed to inspect {}: {e}", path.display()));
                break;
            }
        };

        if sym_meta.file_type().is_symlink() {
            let target_c = match path.canonicalize() {
                Ok(c) => c,
                Err(e) => {
                    walk_result = Err(format!("failed to resolve symlink {}: {e}", path.display()));
                    break;
                }
            };
            if !target_c.starts_with(root_c) {
                walk_result = Err(format!(
                    "symlink escapes repository root: {}",
                    path.display()
                ));
                break;
            }
            if target_c.is_dir() {
                if let Err(e) = walk_dir_safe(root_c, &path, active_ancestors, visited_dirs, on_file)
                {
                    walk_result = Err(e);
                    break;
                }
            } else if target_c.is_file() {
                if let Ok(stripped) = path.strip_prefix(root_c) {
                    on_file(normalize_rel_path(&stripped.to_string_lossy()));
                }
            }
        } else if sym_meta.is_dir() {
            if let Err(e) = walk_dir_safe(root_c, &path, active_ancestors, visited_dirs, on_file) {
                walk_result = Err(e);
                break;
            }
        } else if sym_meta.is_file() {
            if let Ok(stripped) = path.strip_prefix(root_c) {
                on_file(normalize_rel_path(&stripped.to_string_lossy()));
            }
        }
    }

    active_ancestors.remove(&id);
    walk_result
}

fn collect_scope_files_fs(
    repo_root: &Path,
    scope: &str,
    extensions: &[String],
) -> Result<Vec<(String, String)>, String> {
    let root_c = repo_root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize repo root {}: {e}", repo_root.display()))?;
    let target = root_c.join(scope);
    std::fs::symlink_metadata(&target).map_err(|_| {
        format!("forbidden_pattern scope does not exist: `{scope}`")
    })?;
    let target_c = target.canonicalize().map_err(|e| {
        format!("failed to resolve forbidden_pattern scope `{scope}`: {e}")
    })?;
    if !target_c.starts_with(&root_c) {
        return Err(format!(
            "forbidden_pattern scope escapes repository root: `{scope}`"
        ));
    }

    let mut rel_files: BTreeSet<String> = BTreeSet::new();
    if target_c.is_file() {
        rel_files.insert(normalize_rel_path(scope));
    } else if target_c.is_dir() {
        let mut active_ancestors: HashSet<DirId> = HashSet::new();
        let mut visited_dirs: HashSet<DirId> = HashSet::new();
        walk_dir_safe(
            &root_c,
            &target_c,
            &mut active_ancestors,
            &mut visited_dirs,
            &mut |rel_file| {
                if has_allowed_extension(Path::new(&rel_file), extensions) {
                    rel_files.insert(rel_file);
                }
            },
        )?;
    } else {
        return Err(format!(
            "forbidden_pattern scope is neither a file nor a directory: `{scope}`"
        ));
    }

    let mut out = Vec::with_capacity(rel_files.len());
    for rel in rel_files {
        let full = root_c.join(&rel);
        let text = std::fs::read_to_string(&full)
            .map_err(|e| format!("failed to read {rel}: {e}"))?;
        out.push((rel, text));
    }
    Ok(out)
}

fn collect_scope_files_head(
    repo_root: &Path,
    head_files: &[String],
    scope: &str,
    extensions: &[String],
) -> Result<Vec<(String, String)>, String> {
    let dir_prefix = format!("{scope}/");
    let mut scope_exists_in_head = false;
    let mut matched: BTreeSet<String> = BTreeSet::new();
    for f in head_files {
        if f == scope {
            scope_exists_in_head = true;
            matched.insert(f.clone());
        } else if scope == "." {
            scope_exists_in_head = true;
            if !f.starts_with("target/") && has_allowed_extension(Path::new(f), extensions) {
                matched.insert(f.clone());
            }
        } else if f.starts_with(&dir_prefix) {
            scope_exists_in_head = true;
            if has_allowed_extension(Path::new(f), extensions) {
                matched.insert(f.clone());
            }
        }
    }
    if !scope_exists_in_head {
        return Err(format!(
            "forbidden_pattern scope `{scope}` matches no path in HEAD"
        ));
    }
    let mut out = Vec::with_capacity(matched.len());
    for rel in matched {
        let text = git_show_head(repo_root, &rel)?;
        out.push((rel, text));
    }
    Ok(out)
}

fn has_allowed_extension(path: &Path, extensions: &[String]) -> bool {
    if extensions.is_empty() {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    extensions.iter().any(|allowed| allowed == ext)
}

/// Classify touched files that define ward, fence, or Tier 1 oracle policies (Threat 3).
pub fn classify_policy_files(
    touched: &HashSet<String>,
    wards_rel_paths: &[String],
    extra_policy_files: &[String],
) -> Vec<String> {
    let norm_wards: HashSet<String> = wards_rel_paths
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();
    let norm_extras: HashSet<String> = extra_policy_files
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();

    let mut policy: BTreeSet<String> = BTreeSet::new();
    for file in touched {
        let norm = normalize_rel_path(file);
        if is_policy_file(&norm, &norm_wards, &norm_extras) {
            policy.insert(norm);
        }
    }
    policy.into_iter().collect()
}

fn is_policy_file(
    norm_path: &str,
    wards_rel_set: &HashSet<String>,
    extra_policy_files: &HashSet<String>,
) -> bool {
    if wards_rel_set.contains(norm_path) || extra_policy_files.contains(norm_path) {
        return true;
    }
    let basename = norm_path.rsplit('/').next().unwrap_or(norm_path);
    if matches!(basename, ".scry-wards.toml" | "scry-wards.toml") {
        return true;
    }
    if matches!(
        norm_path,
        "scripts/arch-check.sh"
            | "scripts/check_crate_boundaries.py"
            | "scripts/check_authority.py"
            | "scripts/check_offline.py"
            | "scripts/check_jobs.py"
            | "scripts/check_stdlib.py"
            | "scripts/check_reliquary.py"
            | "scripts/check_rites.py"
            | "scripts/parity.py"
            | "scripts/tier1_oracle.py"
            | "scripts/test_pre_pr_fence.py"
            | "tests/roundtrip.rs"
            | "tests/grammar.rs"
            | "crates/leyline-core/tests/contract.rs"
            | "scry-core/tests/adversarial.rs"
            | "scry-core/tests/check_diff.rs"
            | "crates/summonr-authority/tests/tier1_authority_oracles.rs"
            | "crates/summonr-core/tests/tier1_runtime_oracles.rs"
    ) {
        return true;
    }
    if norm_path.starts_with(".github/workflows/") || norm_path.starts_with(".github/actions/") {
        return true;
    }
    false
}
