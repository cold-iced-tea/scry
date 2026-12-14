use std::path::Path;

/// Resolve a `--focus-file` path strictly inside `repo_root`:
/// - Rejects empty paths, absolute paths, `..` traversal, and NUL bytes.
/// - Walks every component from the canonicalized `repo_root` via `symlink_metadata`,
///   rejecting any intermediate or leaf symlink as well as non-regular files (FIFOs, dirs).
/// - Confirms the canonical target remains inside `canon_root`.
pub(super) fn resolve_confined_repo_file(
    repo_root: &Path,
    raw_rel: &str,
) -> Result<(std::path::PathBuf, String), String> {
    use std::path::{Component, PathBuf};

    let trimmed = raw_rel.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("focus-file path must be a non-empty relative path inside repo".to_string());
    }
    let normalized_slashes = trimmed.replace('\\', "/");
    let rel_path = Path::new(&normalized_slashes);
    if rel_path.is_absolute() || normalized_slashes.starts_with('/') {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: absolute paths are not allowed"
        ));
    }

    let mut clean_segments: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                clean_segments.push(seg.to_string_lossy().into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "focus-file `{raw_rel}` rejected: `..` path traversal escapes repo root"
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "focus-file `{raw_rel}` rejected: absolute paths are not allowed"
                ));
            }
        }
    }
    if clean_segments.is_empty() {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: path resolves to repository root"
        ));
    }

    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        format!(
            "failed to canonicalize repo root `{}`: {e}",
            repo_root.display()
        )
    })?;

    let mut cur = PathBuf::from(&canon_root);
    let mut leaf_meta = None;
    for (idx, seg) in clean_segments.iter().enumerate() {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|e| format!("focus-file `{raw_rel}` not accessible: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "focus-file `{raw_rel}` rejected: symlink component `{}` is not allowed",
                clean_segments[..=idx].join("/")
            ));
        }
        if idx + 1 == clean_segments.len() {
            leaf_meta = Some(meta);
        }
    }

    let Some(meta) = leaf_meta else {
        return Err(format!("focus-file `{raw_rel}` not found"));
    };
    if !meta.is_file() {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: not a regular file (refusing directory or special file)"
        ));
    }

    let canon_target = std::fs::canonicalize(&cur)
        .map_err(|e| format!("failed to resolve focus-file `{raw_rel}`: {e}"))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!(
            "focus-file `{raw_rel}` rejected: resolves outside repository root"
        ));
    }

    let norm_rel = clean_segments.join("/");
    Ok((canon_target, norm_rel))
}

fn contains_test_support(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("test-support") || lower.contains("test_support")
}

/// Recursively discover all regular `Cargo.toml` manifests inside `repo_root`, skipping
/// `.git`, root `target`, and `node_modules`, with deterministic ordering.
/// Fails closed on unreadable directories, symlinked `Cargo.toml` or symlinked directories,
/// non-regular (FIFO/device) `Cargo.toml` entries, or exceeding depth/count caps.
pub(super) fn collect_repo_cargo_manifests(
    repo_root: &Path,
) -> Result<Vec<(std::path::PathBuf, String)>, String> {
    const MAX_WALK_DEPTH: usize = 16;
    const MAX_MANIFESTS: usize = 2048;

    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        format!(
            "failed to canonicalize repo root `{}`: {e}",
            repo_root.display()
        )
    })?;
    let mut manifests: Vec<(std::path::PathBuf, String)> = Vec::new();
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(canon_root.clone(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            format!(
                "failed to read directory `{}` during Cargo.toml scan: {e}",
                dir.display()
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                format!(
                    "failed to inspect directory entry in `{}` during Cargo.toml scan: {e}",
                    dir.display()
                )
            })?;
            let ft = entry.file_type().map_err(|e| {
                format!(
                    "failed to stat `{}` during Cargo.toml scan: {e}",
                    entry.path().display()
                )
            })?;
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == "Cargo.toml" {
                if ft.is_symlink() {
                    return Err(format!(
                        "refusing symlinked Cargo.toml manifest `{}` during test-support scan",
                        path.display()
                    ));
                }
                if !ft.is_file() {
                    return Err(format!(
                        "refusing non-regular Cargo.toml entry `{}` during test-support scan",
                        path.display()
                    ));
                }
                if manifests.len() >= MAX_MANIFESTS {
                    return Err(format!(
                        "Cargo.toml scan exceeded maximum manifest count ({MAX_MANIFESTS})"
                    ));
                }
                let canon = std::fs::canonicalize(&path).map_err(|e| {
                    format!(
                        "failed to canonicalize Cargo.toml `{}`: {e}",
                        path.display()
                    )
                })?;
                if !canon.starts_with(&canon_root) {
                    return Err(format!(
                        "Cargo.toml `{}` resolved outside repository root",
                        path.display()
                    ));
                }
                let rel = canon.strip_prefix(&canon_root).map_err(|e| {
                    format!("failed to relativize Cargo.toml `{}`: {e}", path.display())
                })?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                manifests.push((canon, rel_str));
                continue;
            }
            if ft.is_symlink() {
                if (depth == 0 && name_str.as_ref() == "target")
                    || matches!(
                        name_str.as_ref(),
                        ".git" | "node_modules" | ".cargo" | ".hg" | ".svn"
                    )
                {
                    continue;
                }
                match std::fs::metadata(&path) {
                    Ok(meta) if meta.is_dir() => {
                        // In-repo directory aliases are skipped (their real target is walked
                        // directly); only symlinks escaping the repository root fail closed.
                        if std::fs::canonicalize(&path)
                            .is_ok_and(|canon| canon.starts_with(&canon_root))
                        {
                            continue;
                        }
                        return Err(format!(
                            "refusing symlinked directory `{}` during Cargo.toml scan",
                            path.display()
                        ));
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(format!(
                            "refusing unresolvable symlink `{}` during Cargo.toml scan: {e}",
                            path.display()
                        ));
                    }
                }
            }
            if ft.is_dir() {
                if (depth == 0 && name_str.as_ref() == "target")
                    || matches!(
                        name_str.as_ref(),
                        ".git" | "node_modules" | ".cargo" | ".hg" | ".svn"
                    )
                {
                    continue;
                }
                if depth >= MAX_WALK_DEPTH {
                    return Err(format!(
                        "Cargo.toml scan exceeded maximum directory depth ({MAX_WALK_DEPTH}) at `{}`",
                        path.display()
                    ));
                }
                stack.push((path, depth + 1));
            }
        }
    }

    manifests.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(manifests)
}

/// Scan a `Cargo.toml` manifest with a zero-dependency TOML-aware parser and return
/// `<rel_path>:<line>` entries for any non-dev dependency referencing `test-support`
/// or `test_support` (case-insensitive) via `[dependencies]`, `[build-dependencies]`,
/// `[workspace.dependencies]`, `[target.<cfg>.dependencies]`, `[target.<cfg>.build-dependencies]`,
/// parent-table dotted keys, subtables, multiline inline tables, Unicode escapes, or
/// `package`/`path` renames. Fails closed on malformed TOML.
pub fn scan_cargo_toml_non_dev_test_support_leaks_checked(
    rel_path: &str,
    text: &str,
) -> Result<Vec<String>, String> {
    let mut leaks: Vec<String> = Vec::new();
    let mut section_path: Vec<String> = Vec::new();

    let mut stmt_buf = String::new();
    let mut stmt_start_line: usize = 0;
    let mut brace_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = scan_toml_line_tracking_ml(
            rel_path,
            line_no,
            raw_line,
            &mut in_ml_basic,
            &mut in_ml_literal,
            &mut brace_depth,
            &mut bracket_depth,
        )?;
        let trimmed = cleaned.trim();

        if stmt_buf.is_empty() {
            if trimmed.is_empty() {
                continue;
            }
            stmt_start_line = line_no;
            stmt_buf.push_str(trimmed);
        } else {
            stmt_buf.push('\n');
            stmt_buf.push_str(&cleaned);
        }

        if !in_ml_basic && !in_ml_literal && brace_depth == 0 && bracket_depth == 0 {
            process_cargo_toml_statement(
                rel_path,
                stmt_start_line,
                &stmt_buf,
                &mut section_path,
                &mut leaks,
            )?;
            stmt_buf.clear();
        }
    }

    if in_ml_basic || in_ml_literal {
        return Err(format!(
            "malformed TOML in `{rel_path}`: unterminated multiline string literal"
        ));
    }
    if brace_depth != 0 || bracket_depth != 0 {
        return Err(format!(
            "malformed TOML in `{rel_path}`: unclosed delimiter (braces={brace_depth}, brackets={bracket_depth})"
        ));
    }
    if !stmt_buf.is_empty() {
        process_cargo_toml_statement(
            rel_path,
            stmt_start_line,
            &stmt_buf,
            &mut section_path,
            &mut leaks,
        )?;
    }

    Ok(leaks)
}

/// Legacy infallible wrapper over `scan_cargo_toml_non_dev_test_support_leaks_checked`.
/// Fails closed by returning a synthetic leak marker if `text` is malformed TOML.
pub fn scan_cargo_toml_non_dev_test_support_leaks(rel_path: &str, text: &str) -> Vec<String> {
    match scan_cargo_toml_non_dev_test_support_leaks_checked(rel_path, text) {
        Ok(leaks) => leaks,
        Err(err) => vec![format!("{rel_path}:1 ({err})")],
    }
}

fn scan_toml_line_tracking_ml(
    rel_path: &str,
    line_no: usize,
    line: &str,
    in_ml_basic: &mut bool,
    in_ml_literal: &mut bool,
    brace_depth: &mut i32,
    bracket_depth: &mut i32,
) -> Result<String, String> {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;

    while i < bytes.len() {
        if *in_ml_basic {
            if escaped {
                escaped = false;
                let ch = line[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == b'\\' {
                escaped = true;
                out.push('\\');
                i += 1;
                continue;
            }
            if line[i..].starts_with("\"\"\"") {
                let mut q = 0usize;
                while i + q < bytes.len() && bytes[i + q] == b'"' {
                    q += 1;
                }
                if q > 5 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: excessive quotes in multiline basic string"
                    ));
                }
                *in_ml_basic = false;
                out.push_str(&line[i..i + q]);
                i += q;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if *in_ml_literal {
            if line[i..].starts_with("'''") {
                let mut q = 0usize;
                while i + q < bytes.len() && bytes[i + q] == b'\'' {
                    q += 1;
                }
                if q > 5 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: excessive quotes in multiline literal string"
                    ));
                }
                *in_ml_literal = false;
                out.push_str(&line[i..i + q]);
                i += q;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_basic {
            if escaped {
                escaped = false;
                let ch = line[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == b'\\' {
                escaped = true;
                out.push('\\');
                i += 1;
                continue;
            }
            if bytes[i] == b'"' {
                in_basic = false;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
            }
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'#' {
            break;
        }
        if line[i..].starts_with("\"\"\"") {
            *in_ml_basic = true;
            out.push_str("\"\"\"");
            i += 3;
            continue;
        }
        if line[i..].starts_with("'''") {
            *in_ml_literal = true;
            out.push_str("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'"' {
            in_basic = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            in_literal = true;
            out.push('\'');
            i += 1;
            continue;
        }
        match bytes[i] {
            b'{' => *brace_depth += 1,
            b'}' => {
                *brace_depth -= 1;
                if *brace_depth < 0 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: unmatched `}}`"
                    ));
                }
            }
            b'[' => *bracket_depth += 1,
            b']' => {
                *bracket_depth -= 1;
                if *bracket_depth < 0 {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: unmatched `]`"
                    ));
                }
            }
            _ => {}
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if in_basic || in_literal {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: unterminated string literal"
        ));
    }

    Ok(out)
}

fn push_leak_once(leaks: &mut Vec<String>, rel_path: &str, line_no: usize) {
    let entry = format!("{rel_path}:{line_no}");
    if leaks.last().map(String::as_str) != Some(entry.as_str()) {
        leaks.push(entry);
    }
}

/// Extract `(dep_name, rest_fields)` if `path` refers to a non-dev Cargo dependency entry.
fn non_dev_dep_components(path: &[String]) -> Option<(&str, &[String])> {
    let refs: Vec<&str> = path.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["dependencies", _, ..] | ["build-dependencies", _, ..] => {
            Some((path[1].as_str(), &path[2..]))
        }
        ["workspace", "dependencies", _, ..] => Some((path[2].as_str(), &path[3..])),
        ["target", _, "dependencies", _, ..] | ["target", _, "build-dependencies", _, ..] => {
            Some((path[3].as_str(), &path[4..]))
        }
        _ => None,
    }
}

fn process_cargo_toml_statement(
    rel_path: &str,
    line_no: usize,
    raw_stmt: &str,
    section_path: &mut Vec<String>,
    leaks: &mut Vec<String>,
) -> Result<(), String> {
    let stmt = raw_stmt.trim();
    if stmt.is_empty() {
        return Ok(());
    }

    if stmt.starts_with("[[") {
        if !stmt.ends_with("]]") || stmt.len() < 4 {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: unclosed array-of-tables header"
            ));
        }
        let header_inner = &stmt[2..stmt.len() - 2];
        let keys = parse_toml_dotted_keys_checked(rel_path, line_no, header_inner)?;
        if keys.is_empty() {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: empty array-of-tables header"
            ));
        }
        *section_path = vec!["__array_table__".to_string()];
        return Ok(());
    }

    if stmt.starts_with('[') {
        if !stmt.ends_with(']') || stmt.len() < 2 {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: unclosed table header"
            ));
        }
        let header_inner = &stmt[1..stmt.len() - 1];
        let keys = parse_toml_dotted_keys_checked(rel_path, line_no, header_inner)?;
        if keys.is_empty() {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: empty table header"
            ));
        }
        if let Some((dep, _)) = non_dev_dep_components(&keys) {
            if contains_test_support(dep) {
                push_leak_once(leaks, rel_path, line_no);
            }
        }
        *section_path = keys;
        return Ok(());
    }

    let Some((lhs, rhs)) = split_toml_kv(stmt) else {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: expected `key = value`"
        ));
    };
    let lhs_keys = parse_toml_dotted_keys_checked(rel_path, line_no, lhs)?;
    if lhs_keys.is_empty() {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: empty key before `=`"
        ));
    }

    let mut full_keys = Vec::with_capacity(section_path.len() + lhs_keys.len());
    full_keys.extend(section_path.iter().cloned());
    full_keys.extend(lhs_keys);

    check_toml_kv_entry(rel_path, line_no, &full_keys, rhs, leaks, 0)
}

fn check_toml_kv_entry(
    rel_path: &str,
    line_no: usize,
    full_keys: &[String],
    rhs: &str,
    leaks: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    const MAX_INLINE_TABLE_DEPTH: usize = 16;
    if depth > MAX_INLINE_TABLE_DEPTH {
        return Err(format!(
            "malformed TOML in `{rel_path}:{line_no}`: inline table nesting exceeds {MAX_INLINE_TABLE_DEPTH}"
        ));
    }

    if let Some((dep, rest)) = non_dev_dep_components(full_keys) {
        if contains_test_support(dep) {
            push_leak_once(leaks, rel_path, line_no);
        }
        if let Some(field) = rest.first() {
            if matches!(field.as_str(), "package" | "path")
                && toml_value_contains_test_support_checked(rel_path, line_no, rhs)?
            {
                push_leak_once(leaks, rel_path, line_no);
            }
            return Ok(());
        }
    }

    let trimmed = rhs.trim();
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        for item in split_toml_top_level(inner, ',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((k, v)) = split_toml_kv(item) else {
                return Err(format!(
                    "malformed TOML in `{rel_path}:{line_no}`: invalid inline table entry"
                ));
            };
            let k_keys = parse_toml_dotted_keys_checked(rel_path, line_no, k)?;
            if k_keys.is_empty() {
                return Err(format!(
                    "malformed TOML in `{rel_path}:{line_no}`: empty inline table key"
                ));
            }
            let mut child_keys = Vec::with_capacity(full_keys.len() + k_keys.len());
            child_keys.extend(full_keys.iter().cloned());
            child_keys.extend(k_keys);
            check_toml_kv_entry(rel_path, line_no, &child_keys, v, leaks, depth + 1)?;
        }
    } else if non_dev_dep_components(full_keys).is_some() {
        // Validate string escapes on non-dev dependency values so malformed escapes fail closed.
        let _ = unquote_toml_string_checked(rel_path, line_no, trimmed)?;
    }

    Ok(())
}

fn split_toml_kv(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_ml_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if s[i..].starts_with("\"\"\"") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'"' {
                    q += 1;
                }
                in_ml_basic = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_ml_literal {
            if s[i..].starts_with("'''") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'\'' {
                    q += 1;
                }
                in_ml_literal = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if bytes[i] == b'"' {
                in_basic = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if s[i..].starts_with("\"\"\"") {
            in_ml_basic = true;
            i += 3;
            continue;
        }
        if s[i..].starts_with("'''") {
            in_ml_literal = true;
            i += 3;
            continue;
        }
        match bytes[i] {
            b'"' => {
                in_basic = true;
                i += 1;
            }
            b'\'' => {
                in_literal = true;
                i += 1;
            }
            b'=' => return Some((&s[..i], &s[i + 1..])),
            _ => i += s[i..].chars().next().unwrap().len_utf8(),
        }
    }
    None
}

fn split_toml_top_level(s: &str, sep: char) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    let mut brace_depth = 0i32;
    let mut bracket_depth = 0i32;

    while i < bytes.len() {
        if in_ml_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if s[i..].starts_with("\"\"\"") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'"' {
                    q += 1;
                }
                in_ml_basic = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_ml_literal {
            if s[i..].starts_with("'''") {
                let mut q = 0;
                while i + q < bytes.len() && bytes[i + q] == b'\'' {
                    q += 1;
                }
                in_ml_literal = false;
                i += q;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_basic {
            if escaped {
                escaped = false;
                i += s[i..].chars().next().unwrap().len_utf8();
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if bytes[i] == b'"' {
                in_basic = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
                i += 1;
            } else {
                i += s[i..].chars().next().unwrap().len_utf8();
            }
            continue;
        }
        if s[i..].starts_with("\"\"\"") {
            in_ml_basic = true;
            i += 3;
            continue;
        }
        if s[i..].starts_with("'''") {
            in_ml_literal = true;
            i += 3;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        match ch {
            '"' => in_basic = true,
            '\'' => in_literal = true,
            '{' => brace_depth += 1,
            '}' => brace_depth -= 1,
            '[' => bracket_depth += 1,
            ']' => bracket_depth -= 1,
            c if c == sep && brace_depth == 0 && bracket_depth == 0 => {
                parts.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    parts.push(&s[start..]);
    parts
}

fn parse_toml_dotted_keys_checked(
    rel_path: &str,
    line_no: usize,
    raw: &str,
) -> Result<Vec<String>, String> {
    let mut keys = Vec::new();
    for seg in split_toml_top_level(raw, '.') {
        let seg = seg.trim();
        if seg.is_empty() {
            return Err(format!(
                "malformed TOML in `{rel_path}:{line_no}`: empty dotted key segment"
            ));
        }
        keys.push(unquote_toml_string_checked(rel_path, line_no, seg)?);
    }
    Ok(keys)
}

fn unquote_toml_string_checked(
    rel_path: &str,
    line_no: usize,
    raw: &str,
) -> Result<String, String> {
    let t = raw.trim();
    if let Some(inner) = t
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
    {
        let inner = inner
            .strip_prefix("\r\n")
            .or_else(|| inner.strip_prefix('\n'))
            .unwrap_or(inner);
        return unescape_toml_basic_checked(rel_path, line_no, inner, true);
    }
    if let Some(inner) = t.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")) {
        let inner = inner
            .strip_prefix("\r\n")
            .or_else(|| inner.strip_prefix('\n'))
            .unwrap_or(inner);
        return Ok(inner.to_string());
    }
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return unescape_toml_basic_checked(rel_path, line_no, inner, false);
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    Ok(t.to_string())
}

fn unescape_toml_basic_checked(
    rel_path: &str,
    line_no: usize,
    s: &str,
    is_multiline: bool,
) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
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
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        match chars.next() {
                            Some(h) if h.is_ascii_hexdigit() => hex.push(h),
                            _ => {
                                return Err(format!(
                                    "malformed TOML in `{rel_path}:{line_no}`: invalid \\uXXXX escape"
                                ));
                            }
                        }
                    }
                    let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                        format!("malformed TOML in `{rel_path}:{line_no}`: invalid \\u{hex}")
                    })?;
                    let decoded = char::from_u32(cp).ok_or_else(|| {
                        format!(
                            "malformed TOML in `{rel_path}:{line_no}`: invalid Unicode scalar \\u{hex}"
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
                                    "malformed TOML in `{rel_path}:{line_no}`: invalid \\UXXXXXXXX escape"
                                ));
                            }
                        }
                    }
                    let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                        format!("malformed TOML in `{rel_path}:{line_no}`: invalid \\U{hex}")
                    })?;
                    let decoded = char::from_u32(cp).ok_or_else(|| {
                        format!(
                            "malformed TOML in `{rel_path}:{line_no}`: invalid Unicode scalar \\U{hex}"
                        )
                    })?;
                    out.push(decoded);
                }
                Some(ws) if is_multiline && matches!(ws, ' ' | '\t' | '\n' | '\r') => {
                    // TOML multiline line-ending backslash trims trailing horizontal whitespace + newline + leading whitespace.
                    let mut saw_newline = matches!(ws, '\n' | '\r');
                    while let Some(&next) = chars.peek() {
                        if matches!(next, '\n' | '\r') {
                            saw_newline = true;
                            chars.next();
                        } else if matches!(next, ' ' | '\t') {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if !saw_newline {
                        return Err(format!(
                            "malformed TOML in `{rel_path}:{line_no}`: invalid line-ending backslash"
                        ));
                    }
                }
                Some(other) => {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: invalid escape `\\{other}`"
                    ));
                }
                None => {
                    return Err(format!(
                        "malformed TOML in `{rel_path}:{line_no}`: trailing backslash in string"
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn toml_value_contains_test_support_checked(
    rel_path: &str,
    line_no: usize,
    raw: &str,
) -> Result<bool, String> {
    Ok(contains_test_support(&unquote_toml_string_checked(
        rel_path, line_no, raw,
    )?))
}
