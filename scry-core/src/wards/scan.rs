use super::{git_show_head, normalize_rel_path, ForbiddenPatternRule};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(super) fn crate_matches(
    rule_crate: &str,
    mod_key: &str,
    mod_to_pkg: &HashMap<String, String>,
) -> bool {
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

pub(super) fn format_pattern_label(rule: &ForbiddenPatternRule) -> String {
    match (&rule.contains, rule.contains_all.is_empty()) {
        (Some(c), true) => c.clone(),
        (None, false) => rule.contains_all.join("*"),
        (Some(c), false) => format!("{c} && {}", rule.contains_all.join("*")),
        (None, true) => String::new(),
    }
}

pub(super) fn statement_matches_pattern(canon_stmt: &str, rule: &ForbiddenPatternRule) -> bool {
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

pub(super) fn line_matches_pattern(norm_line: &str, rule: &ForbiddenPatternRule) -> bool {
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

pub(super) fn collapse_ascii_ws(s: &str) -> String {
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
pub(super) fn canonicalize_rust_code(s: &str) -> String {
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
pub(super) fn collapse_glob_braces(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':' && bytes[i + 2] == b'{' {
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
pub(super) fn split_rust_statements(stripped: &str) -> Vec<(usize, String)> {
    let bytes = stripped.as_bytes();
    let mut stmts: Vec<(usize, String)> = Vec::new();
    let mut buf = String::new();
    let mut start_line: Option<usize> = None;
    let mut cur_line = 1usize;
    let mut i = 0usize;
    let mut use_brace_depth = 0usize;
    let mut attr_bracket_depth = 0usize;
    let mut in_attr = false;

    let flush =
        |buf: &mut String, start_line: &mut Option<usize>, stmts: &mut Vec<(usize, String)>| {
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
    let prefix_len =
        if i + 1 < bytes.len() && (bytes[i] == b'b' || bytes[i] == b'c') && bytes[i + 1] == b'r' {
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
            while matched < hashes
                && pos + 1 + matched < bytes.len()
                && bytes[pos + 1 + matched] == b'#'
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
pub(super) fn strip_rust_like_comments(src: &str) -> String {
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
pub(super) struct DirId {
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
pub(super) fn walk_dir_safe<F>(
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

    let entries = std::fs::read_dir(&dir_c)
        .map_err(|e| format!("failed to read {}: {e}", dir_c.display()))?;
    let mut child_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("failed to read entry in {}: {e}", dir_c.display()))?;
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
                if let Err(e) =
                    walk_dir_safe(root_c, &path, active_ancestors, visited_dirs, on_file)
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

pub(super) fn collect_scope_files_fs(
    repo_root: &Path,
    scope: &str,
    extensions: &[String],
) -> Result<Vec<(String, String)>, String> {
    let root_c = repo_root.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize repo root {}: {e}",
            repo_root.display()
        )
    })?;
    let target = root_c.join(scope);
    std::fs::symlink_metadata(&target)
        .map_err(|_| format!("forbidden_pattern scope does not exist: `{scope}`"))?;
    let target_c = target
        .canonicalize()
        .map_err(|e| format!("failed to resolve forbidden_pattern scope `{scope}`: {e}"))?;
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
        let text = crate::safe_fs::read_confined_in_repo_string(
            &root_c,
            Path::new(&rel),
            crate::cloister::MAX_INPUT_BYTES,
        )
        .map_err(|e| format!("failed to read {rel}: {e}"))?;
        out.push((rel, text));
    }
    Ok(out)
}

pub(super) fn collect_scope_files_head(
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
    let norm_set = |paths: &[String]| -> HashSet<String> {
        paths
            .iter()
            .map(|p| normalize_rel_path(p))
            .filter(|p| !p.is_empty())
            .collect()
    };
    let (norm_wards, norm_extras) = (norm_set(wards_rel_paths), norm_set(extra_policy_files));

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
