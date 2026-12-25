use super::module_for_path;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Strip a TOML `#` comment outside single- or double-quoted strings.
fn strip_toml_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_basic = false;
            }
        } else if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
            }
        } else {
            match bytes[i] {
                b'"' => in_basic = true,
                b'\'' => in_literal = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn unescape_toml_basic_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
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
                    let hex: String = chars.by_ref().take(4).collect();
                    if hex.len() == 4 {
                        if let Some(decoded) =
                            u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                        {
                            out.push(decoded);
                            continue;
                        }
                    }
                    out.push_str("\\u");
                    out.push_str(&hex);
                }
                Some('U') => {
                    let hex: String = chars.by_ref().take(8).collect();
                    if hex.len() == 8 {
                        if let Some(decoded) =
                            u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                        {
                            out.push(decoded);
                            continue;
                        }
                    }
                    out.push_str("\\U");
                    out.push_str(&hex);
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse `[package].name` (or top-level `package.name`) from a `Cargo.toml` document using
/// comment-aware, escape-aware TOML parsing.
pub(crate) fn parse_cargo_package_name(text: &str) -> Option<String> {
    let mut section_path: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = strip_toml_inline_comment(line).trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("[[") {
            section_path = vec!["__array_table__".to_string()];
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section_path = parse_toml_dotted_keys_repo(&t[1..t.len() - 1]);
            continue;
        }
        if let Some((lhs, rhs)) = split_toml_kv_repo(t) {
            let lhs_keys = parse_toml_dotted_keys_repo(lhs);
            let is_pkg_name = (section_path.len() == 1
                && section_path[0] == "package"
                && lhs_keys.len() == 1
                && lhs_keys[0] == "name")
                || (section_path.is_empty()
                    && lhs_keys.len() == 2
                    && lhs_keys[0] == "package"
                    && lhs_keys[1] == "name");
            if is_pkg_name {
                return parse_toml_string_token(rhs);
            }
        }
    }
    None
}

fn parse_toml_string_token(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(unescape_toml_basic_str(inner));
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.to_string());
    }
    None
}

fn split_toml_kv_repo(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_basic = false;
            }
        } else if in_literal {
            if b == b'\'' {
                in_literal = false;
            }
        } else {
            match b {
                b'"' => in_basic = true,
                b'\'' => in_literal = true,
                b'=' => return Some((&s[..i], &s[i + 1..])),
                _ => {}
            }
        }
    }
    None
}

fn split_toml_top_level_repo(s: &str, sep: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    let mut brace_depth = 0i32;
    let mut bracket_depth = 0i32;

    for (i, &b) in bytes.iter().enumerate() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_basic = false;
            }
        } else if in_literal {
            if b == b'\'' {
                in_literal = false;
            }
        } else {
            match b {
                b'"' => in_basic = true,
                b'\'' => in_literal = true,
                b'{' => brace_depth += 1,
                b'}' => brace_depth -= 1,
                b'[' => bracket_depth += 1,
                b']' => bracket_depth -= 1,
                c if c == sep && brace_depth == 0 && bracket_depth == 0 => {
                    parts.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    parts.push(&s[start..]);
    parts
}

fn parse_toml_dotted_keys_repo(raw: &str) -> Vec<String> {
    split_toml_top_level_repo(raw, b'.')
        .into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|seg| parse_toml_string_token(seg).unwrap_or_else(|| seg.to_string()))
        .collect()
}

/// Extract all single- or double-quoted TOML string literals from `s` (comments must already be stripped).
fn extract_toml_string_literals(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    out.push(unescape_toml_basic_str(&s[start..i]));
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if bytes[i] == b'\'' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            if i < bytes.len() {
                out.push(s[start..i].to_string());
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// If `path` is a runtime dependency path (excluding `[dev-dependencies]`, `[target.*.dev-dependencies]`,
/// and `[workspace.dependencies]`), return `Some((dep_name, rest_fields))`.
fn runtime_dep_components(path: &[String]) -> Option<(&str, &[String])> {
    let refs: Vec<&str> = path.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["dependencies", _, ..] | ["build-dependencies", _, ..] => {
            Some((path[1].as_str(), &path[2..]))
        }
        ["target", _, "dependencies", _, ..] | ["target", _, "build-dependencies", _, ..] => {
            Some((path[3].as_str(), &path[4..]))
        }
        _ => None,
    }
}

fn update_repo_toml_braces(line: &str, brace_depth: &mut i32, bracket_depth: &mut i32) {
    let bytes = line.as_bytes();
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for &b in bytes {
        if in_basic {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_basic = false;
            }
        } else if in_literal {
            if b == b'\'' {
                in_literal = false;
            }
        } else {
            match b {
                b'"' => in_basic = true,
                b'\'' => in_literal = true,
                b'{' => *brace_depth += 1,
                b'}' => *brace_depth -= 1,
                b'[' => *bracket_depth += 1,
                b']' => *bracket_depth -= 1,
                _ => {}
            }
        }
    }
}

fn resolve_dep_path_to_mod(toml_dir: &Path, canon_root: &Path, rel: &str) -> Option<String> {
    let joined = toml_dir.join(rel);
    let target_c = joined.canonicalize().ok()?;
    let stripped = target_c.strip_prefix(canon_root).ok()?;
    let s = stripped.to_string_lossy().replace('\\', "/");
    let candidate = module_for_path(&format!("{s}/lib.rs"));
    (candidate != "(root)").then_some(candidate)
}

#[allow(clippy::too_many_arguments)]
fn collect_runtime_dep_edges_for_kv(
    from_mod: &str,
    toml_dir: &Path,
    canon_root: &Path,
    pkg_to_mod: &HashMap<String, String>,
    full_keys: &[String],
    rhs: &str,
    edges: &mut Vec<(String, String)>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }

    let mut push_edge = |target_mod: String| {
        if target_mod != from_mod && !edges.iter().any(|e| e.0 == from_mod && e.1 == target_mod) {
            edges.push((from_mod.to_string(), target_mod));
        }
    };

    if let Some((dep, rest)) = runtime_dep_components(full_keys) {
        let trimmed_rhs = rhs.trim();
        if let Some(field) = rest.first() {
            let resolved = match field.as_str() {
                "path" => parse_toml_string_token(trimmed_rhs)
                    .and_then(|rel| resolve_dep_path_to_mod(toml_dir, canon_root, &rel)),
                "package" => parse_toml_string_token(trimmed_rhs)
                    .and_then(|pkg_name| pkg_to_mod.get(&pkg_name).cloned()),
                _ => None,
            };
            if let Some(target_mod) = resolved {
                push_edge(target_mod);
            }
            return;
        }

        if let Some(inner) = trimmed_rhs
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
        {
            let mut path_val: Option<String> = None;
            let mut pkg_val: Option<String> = None;
            for item in split_toml_top_level_repo(inner, b',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                if let Some((k, v)) = split_toml_kv_repo(item) {
                    let k_keys = parse_toml_dotted_keys_repo(k);
                    if k_keys.len() == 1 {
                        match k_keys[0].as_str() {
                            "path" => path_val = parse_toml_string_token(v),
                            "package" => pkg_val = parse_toml_string_token(v),
                            _ => {}
                        }
                    }
                }
            }
            let mut resolved_target = path_val
                .as_deref()
                .and_then(|rel| resolve_dep_path_to_mod(toml_dir, canon_root, rel));
            if resolved_target.is_none() {
                if let Some(ref pkg_name) = pkg_val {
                    resolved_target = pkg_to_mod.get(pkg_name).cloned();
                }
            }
            if resolved_target.is_none() {
                resolved_target = pkg_to_mod.get(dep).cloned();
            }
            if let Some(target_mod) = resolved_target {
                push_edge(target_mod);
            }
            return;
        }

        if let Some(target_mod) = pkg_to_mod.get(dep) {
            push_edge(target_mod.clone());
        }
        return;
    }

    // Handle parent-table inline tables such as top-level `dependencies = { b = { path = '../b' } }`
    // or `[target.'cfg(unix)']` -> `dependencies = { ... }`.
    let trimmed_rhs = rhs.trim();
    if let Some(inner) = trimmed_rhs
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
    {
        for item in split_toml_top_level_repo(inner, b',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if let Some((k, v)) = split_toml_kv_repo(item) {
                let k_keys = parse_toml_dotted_keys_repo(k);
                if k_keys.is_empty() {
                    continue;
                }
                let mut child_keys = Vec::with_capacity(full_keys.len() + k_keys.len());
                child_keys.extend(full_keys.iter().cloned());
                child_keys.extend(k_keys);
                collect_runtime_dep_edges_for_kv(
                    from_mod,
                    toml_dir,
                    canon_root,
                    pkg_to_mod,
                    &child_keys,
                    v,
                    edges,
                    depth + 1,
                );
            }
        }
    }
}

/// Scan `Cargo.toml` manifests in a workspace to extract real crate-to-crate dependency edges,
/// resolving `[workspace] members = [...]`, root-level crate directories, `crates/*` / `panels/*`,
/// `[package] name = "..."`, relative `{ path = "../..." }` dependencies, and root
/// `[[bin]] path = "crates/<dir>/..."` targets (e.g. `ripgrep`).
///
/// Strictly rejects any manifest whose canonical path escapes `repo_path` and excludes
/// `[dev-dependencies]` (including `[target.*.dev-dependencies]`) and `[workspace.dependencies]`.
pub(crate) type RefusedFileList = Vec<(String, String)>;
pub(crate) type CargoDepsDiscovery = (Vec<(String, String)>, RefusedFileList);

/// Discover static workspace/crate Cargo dependencies and record any manifests refused
/// by confinement, regular-file, or size-cap checks.
pub(crate) fn discover_cargo_deps_with_refused(repo_path: &Path) -> CargoDepsDiscovery {
    let mut manifests: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_manifests: HashSet<PathBuf> = HashSet::new();
    let mut refused: Vec<(String, String)> = Vec::new();
    let Ok(canon_root) = repo_path.canonicalize() else {
        return (Vec::new(), Vec::new());
    };

    let mut push_manifest = |mod_key: String, rel_path: PathBuf| {
        if seen_manifests.insert(rel_path.clone()) {
            manifests.push((mod_key, rel_path));
        }
    };

    let mut workspace_members: Vec<String> = Vec::new();
    match crate::safe_fs::read_confined_in_repo_string_checked(
        &canon_root,
        Path::new("Cargo.toml"),
        crate::cloister::MAX_INPUT_BYTES,
    ) {
        Ok(text) => {
            let mut root_owner = "src".to_string();
            let mut found_root_owner = false;
            {
                let mut in_bin = false;
                let mut in_workspace = false;
                let mut in_members_array = false;
                for line in text.lines() {
                    let t = strip_toml_inline_comment(line).trim();
                    if t.is_empty() {
                        continue;
                    }
                    if t.starts_with("[[") && t.ends_with("]]") {
                        let inner = t[2..t.len() - 2].trim();
                        in_bin = inner == "bin";
                        in_workspace = false;
                        in_members_array = false;
                    } else if t.starts_with('[') && t.ends_with(']') {
                        let keys = parse_toml_dotted_keys_repo(&t[1..t.len() - 1]);
                        in_workspace = keys.len() == 1 && keys[0] == "workspace";
                        in_bin = false;
                        in_members_array = false;
                    } else if in_bin && !found_root_owner {
                        if let Some((lhs, rhs)) = split_toml_kv_repo(t) {
                            if lhs.trim() == "path" {
                                if let Some(val) = parse_toml_string_token(rhs) {
                                    let m = module_for_path(&val);
                                    if m != "(root)" {
                                        root_owner = m;
                                        found_root_owner = true;
                                    }
                                }
                            }
                        }
                    } else if in_workspace {
                        let slice_to_scan = if !in_members_array {
                            if let Some((lhs, rhs)) = split_toml_kv_repo(t) {
                                if lhs.trim() == "members" {
                                    in_members_array = true;
                                    rhs
                                } else {
                                    ""
                                }
                            } else {
                                ""
                            }
                        } else {
                            t
                        };
                        if in_members_array {
                            workspace_members.extend(extract_toml_string_literals(slice_to_scan));
                            if slice_to_scan.contains(']') {
                                in_members_array = false;
                            }
                        }
                    }
                }
            }
            push_manifest(root_owner, PathBuf::from("Cargo.toml"));
        }
        Err(crate::safe_fs::ConfinedReadError::NotFound(_)) => {}
        Err(crate::safe_fs::ConfinedReadError::Refused(reason)) => {
            refused.push(("Cargo.toml".to_string(), reason));
        }
    }

    // 1. Explicitly declared `[workspace] members = [...]` (including `dir/*` globs).
    for member in &workspace_members {
        let trimmed = member.trim().trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        if let Some(prefix) = trimmed.strip_suffix("/*") {
            let dir = canon_root.join(prefix);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let rel = PathBuf::from(format!("{prefix}/{name}/Cargo.toml"));
                    if std::fs::symlink_metadata(canon_root.join(&rel)).is_ok() {
                        let mod_key = module_for_path(&format!("{prefix}/{name}/lib.rs"));
                        if mod_key != "(root)" {
                            push_manifest(mod_key, rel);
                        }
                    }
                }
            }
        } else {
            let rel = PathBuf::from(format!("{trimmed}/Cargo.toml"));
            if std::fs::symlink_metadata(canon_root.join(&rel)).is_ok() {
                let mod_key = module_for_path(&format!("{trimmed}/lib.rs"));
                if mod_key != "(root)" {
                    push_manifest(mod_key, rel);
                }
            }
        }
    }

    // 2. Top-level workspace member directories (e.g. `scry/`, `scry-core/`).
    if let Ok(entries) = std::fs::read_dir(&canon_root) {
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if file_name.starts_with('.') || matches!(file_name.as_str(), "target" | "node_modules")
            {
                continue;
            }
            let rel = PathBuf::from(format!("{file_name}/Cargo.toml"));
            if std::fs::symlink_metadata(canon_root.join(&rel)).is_ok() {
                let mod_key = module_for_path(&format!("{file_name}/lib.rs"));
                if mod_key != "(root)" {
                    push_manifest(mod_key, rel);
                }
            }
        }
    }

    // 3. Conventional nested workspace directories (`crates/*`, `panels/*`).
    for parent in ["crates", "panels"] {
        let dir = canon_root.join(parent);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let rel = PathBuf::from(format!("{parent}/{name}/Cargo.toml"));
                if std::fs::symlink_metadata(canon_root.join(&rel)).is_ok() {
                    push_manifest(format!("{parent}/{name}"), rel);
                }
            }
        }
    }

    // Read each discovered manifest once via descriptor-confined openat (`O_NOFOLLOW | O_NONBLOCK`).
    let mut loaded_manifests: Vec<(String, PathBuf, String)> = Vec::new();
    for (mod_key, rel_path) in manifests {
        match crate::safe_fs::read_confined_in_repo_string_checked(
            &canon_root,
            &rel_path,
            crate::cloister::MAX_INPUT_BYTES,
        ) {
            Ok(text) => loaded_manifests.push((mod_key, rel_path, text)),
            Err(crate::safe_fs::ConfinedReadError::NotFound(_)) => {}
            Err(crate::safe_fs::ConfinedReadError::Refused(reason)) => {
                refused.push((rel_path.to_string_lossy().replace('\\', "/"), reason));
            }
        }
    }

    // Build lookup from crate package name (both dir name and `[package] name = "..."`) -> module key.
    let mut pkg_to_mod: HashMap<String, String> = HashMap::new();
    for (mod_key, _rel_path, text) in &loaded_manifests {
        if let Some(pkg) = mod_key.rsplit('/').next() {
            pkg_to_mod.insert(pkg.to_string(), mod_key.clone());
        }
        let mut in_pkg = false;
        for line in text.lines() {
            let t = strip_toml_inline_comment(line).trim();
            if t.is_empty() {
                continue;
            }
            if t.starts_with('[') && t.ends_with(']') && !t.starts_with("[[") {
                let keys = parse_toml_dotted_keys_repo(&t[1..t.len() - 1]);
                in_pkg = keys.len() == 1 && keys[0] == "package";
            } else if t.starts_with("[[") {
                in_pkg = false;
            } else if in_pkg {
                if let Some((lhs, rhs)) = split_toml_kv_repo(t) {
                    if lhs.trim() == "name" {
                        if let Some(pkg_name) = parse_toml_string_token(rhs) {
                            pkg_to_mod.insert(pkg_name, mod_key.clone());
                        }
                        break;
                    }
                }
            }
        }
    }

    let mut edges = Vec::new();
    for (from_mod, rel_path, text) in &loaded_manifests {
        let abs_toml = canon_root.join(rel_path);
        let toml_dir = abs_toml.parent().unwrap_or(&canon_root);
        let mut section_path: Vec<String> = Vec::new();
        let mut stmt_buf = String::new();
        let mut brace_depth = 0i32;
        let mut bracket_depth = 0i32;

        let process_stmt =
            |stmt: &str, section_path: &mut Vec<String>, edges: &mut Vec<(String, String)>| {
                let trimmed = stmt.trim();
                if trimmed.is_empty() {
                    return;
                }
                if trimmed.starts_with("[[") {
                    *section_path = vec!["__array_table__".to_string()];
                    return;
                }
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    let keys = parse_toml_dotted_keys_repo(&trimmed[1..trimmed.len() - 1]);
                    if let Some((dep, _)) = runtime_dep_components(&keys) {
                        if let Some(target_mod) = pkg_to_mod.get(dep) {
                            if target_mod != from_mod
                                && !edges.iter().any(|e| e.0 == *from_mod && e.1 == *target_mod)
                            {
                                edges.push((from_mod.clone(), target_mod.clone()));
                            }
                        }
                    }
                    *section_path = keys;
                    return;
                }
                if let Some((lhs, rhs)) = split_toml_kv_repo(trimmed) {
                    let lhs_keys = parse_toml_dotted_keys_repo(lhs);
                    if lhs_keys.is_empty() {
                        return;
                    }
                    let mut full_keys = Vec::with_capacity(section_path.len() + lhs_keys.len());
                    full_keys.extend(section_path.iter().cloned());
                    full_keys.extend(lhs_keys);
                    collect_runtime_dep_edges_for_kv(
                        from_mod,
                        toml_dir,
                        &canon_root,
                        &pkg_to_mod,
                        &full_keys,
                        rhs,
                        edges,
                        0,
                    );
                }
            };

        for line in text.lines() {
            let cleaned = strip_toml_inline_comment(line);
            let trimmed = cleaned.trim();
            if stmt_buf.is_empty() {
                if trimmed.is_empty() {
                    continue;
                }
                stmt_buf.push_str(trimmed);
            } else {
                stmt_buf.push(' ');
                stmt_buf.push_str(trimmed);
            }
            update_repo_toml_braces(cleaned, &mut brace_depth, &mut bracket_depth);
            if brace_depth <= 0 && bracket_depth <= 0 {
                brace_depth = 0;
                bracket_depth = 0;
                process_stmt(&stmt_buf, &mut section_path, &mut edges);
                stmt_buf.clear();
            }
        }
        if !stmt_buf.is_empty() {
            process_stmt(&stmt_buf, &mut section_path, &mut edges);
        }
    }
    edges.sort();
    edges.dedup();
    refused.sort();
    refused.dedup();
    (edges, refused)
}

pub fn discover_cargo_deps(repo_path: &Path) -> Vec<(String, String)> {
    discover_cargo_deps_with_refused(repo_path).0
}
