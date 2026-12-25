//! Declarative Ward DAG purity, TOML-aware Cargo manifest inspection, and policy file tracking.

mod scan;

pub use scan::classify_policy_files;
use scan::{
    canonicalize_rust_code, collapse_ascii_ws, collapse_glob_braces, collect_scope_files_fs,
    collect_scope_files_head, crate_matches, format_pattern_label, line_matches_pattern,
    split_rust_statements, statement_matches_pattern, strip_rust_like_comments, walk_dir_safe,
    DirId,
};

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
pub fn resolve_wards_path(repo_root: &Path, wards_arg: &Path) -> Result<ResolvedWardsPath, String> {
    let root_c = repo_root.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize repo root {}: {e}",
            repo_root.display()
        )
    })?;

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

    let meta = std::fs::symlink_metadata(wards_arg)
        .map_err(|_| format!("wards policy file not found: {}", wards_arg.display()))?;
    let target_c = wards_arg.canonicalize().map_err(|e| {
        format!(
            "failed to resolve wards policy file {}: {e}",
            wards_arg.display()
        )
    })?;
    let lexically_in_repo = wards_arg.starts_with(repo_root) || wards_arg.starts_with(&root_c);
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

/// Read and strictly parse a `.scry-wards.toml` policy file. Fails closed on symlinks,
/// special files, oversized inputs, I/O, TOML, or schema errors.
pub fn load_ward_config(path: &Path) -> Result<WardConfig, String> {
    let text =
        crate::cloister::read_bounded_regular_file(path, crate::cloister::MAX_INPUT_BYTES)
            .map_err(|e| format!("failed to read wards file {}: {e}", path.display()))?;
    parse_ward_config(&text).map_err(|e| format!("invalid wards file {}: {e}", path.display()))
}

/// Strictly parse `.scry-wards.toml` text. `[[cloister]]` and `[[vow]]` tables are accepted here
/// and validated by `crate::cloister::parse_wards_toml`.
pub fn parse_ward_config(text: &str) -> Result<WardConfig, String> {
    let root: toml::Table = toml::from_str(text).map_err(|e| format!("TOML parse error: {e}"))?;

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
                Some(v) => {
                    parse_string_array(v, &format!("forbidden_pattern[{idx}].contains_all"), false)?
                }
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
        repo_root.canonicalize().ok().and_then(|root_c| {
            crate::safe_fs::read_confined_regular_string(
                &root_c,
                Path::new("Cargo.toml"),
                crate::cloister::MAX_INPUT_BYTES,
            )
            .ok()
        })
    } else {
        git_show_head(repo_root, "Cargo.toml").ok()
    };
    text.map(|t| extract_workspace_excludes(&t))
        .unwrap_or_default()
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
    let root_c = repo_root.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize repo root {}: {e}",
            repo_root.display()
        )
    })?;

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
        let text = crate::safe_fs::read_confined_regular_string(
            &root_c,
            Path::new("Cargo.toml"),
            crate::cloister::MAX_INPUT_BYTES,
        )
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
        let text = crate::safe_fs::read_confined_regular_string(
            &root_c,
            Path::new(&rel),
            crate::cloister::MAX_INPUT_BYTES,
        )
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
        let table: toml::Table =
            toml::from_str(text).map_err(|e| format!("invalid TOML in {rel_path}: {e}"))?;

        if rel_path == "Cargo.toml" {
            if let Some(ws_deps) = table
                .get("workspace")
                .and_then(|w| w.get("dependencies"))
                .and_then(|d| d.as_table())
            {
                for (dep_key, dep_val) in ws_deps {
                    let mut spec = WorkspaceDepSpec::default();
                    if let Some(dt) = dep_val.as_table() {
                        spec.package = dt.get("package").and_then(|v| v.as_str()).map(String::from);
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

                let effective_path =
                    explicit_path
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
                            let raw_excerpt =
                                content.lines().nth(idx).unwrap_or("").trim().to_string();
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
