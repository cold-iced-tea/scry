//! S7 macro, derive, and attribute resolution over the parent tree (`--root`) and governing
//! `Cargo.lock`.
//!
//! Tightened S7 contract:
//! 1. **Workspace first.** Collect `macro_rules!` and `#[proc_macro*]` definitions crate-wide
//!    across workspace members from `--root` (plus touched post-images) and scan `macro_rules!`
//!    bodies under S6. Workspace definitions win by name. Undecidable scope gives
//!    `macro_unverified`.
//! 2. **External only when truly pinned.** A dependency in the governing `Cargo.lock` counts as
//!    external ONLY when listed with `source = "registry+..."` + 64-hex SHA-256 `checksum`, or
//!    `source = "git+...#<full 40/64-hex commit>"`. Workspace members, path dependencies,
//!    `[patch]`/`[replace]` targets, `.cargo/config*` source replacements, and dependencies with
//!    files touched in the diff are all workspace code (never external).
//! 3. **Arguments that name files are routes.** For external macros/derives/attributes (and
//!    workspace macros that forward to external macros), any string literal argument (including
//!    inside `concat!`) that resolves to an existing file or directory relative to the crate root
//!    or invoking file gives `code_include`, as do attribute keys `path`, `file`, `folder`, `dir`,
//!    or `template` on an external derive or attribute. Under S9, these invocations are routes too.
//! 4. **Rootless runs** cannot resolve dependency macros and give `context_missing` under V1.

use super::context::{ContextRoot, ReadOutcome};
use super::diff::{Deadline, ParsedDiff};
use super::ts_scan::{
    collect_macro_def_hazards, collect_macro_def_nested_calls, macro_def_has_route, parse_tree,
    strip_raw_ident, Lang,
};
use super::verify::{classify_path, join_rel, verified_post_image, FileClass};
use std::collections::{HashMap, HashSet, VecDeque};
use tree_sitter::Node;

/// Normalize a Cargo package name to its Rust crate identifier (`-` -> `_`).
pub fn norm_crate_name(name: &str) -> String {
    name.trim().replace('-', "_")
}

/// Attribute keys on external derives/attributes that act as file/directory routes (S7/S9).
pub fn is_external_route_attr_key(ident: &str) -> bool {
    matches!(
        strip_raw_ident(ident),
        "path" | "file" | "folder" | "dir" | "template"
    )
}

/// True when `name` is a safe built-in `std`/`core`/`alloc` macro (S7).
/// Note: `include*!` are routes (`code_include`), `todo!`/`unimplemented!`/`dbg!` are hazards,
/// and `asm!`/`global_asm!`/`naked_asm!` are intentionally excluded (fail closed).
pub fn is_safe_stdlib_macro(mac_path: &str) -> bool {
    let cleaned: String = mac_path.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let trimmed = cleaned.strip_prefix("::").unwrap_or(&cleaned);
    let segs: Vec<&str> = trimmed.split("::").map(strip_raw_ident).collect();
    let name = match segs.as_slice() {
        [n] => *n,
        [prefix, n] if matches!(*prefix, "std" | "core" | "alloc") => *n,
        [prefix, "mem", n] if matches!(*prefix, "std" | "core") && *n == "offset_of" => *n,
        [prefix, "arch", n] if matches!(*prefix, "std" | "core") && n.starts_with("is_") && n.ends_with("_feature_detected") => {
            return true;
        }
        [prefix, "pin", "pin"] if matches!(*prefix, "std" | "core") => return true,
        _ => return false,
    };
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "format"
            | "format_args"
            | "format_args_nl"
            | "write"
            | "writeln"
            | "vec"
            | "panic"
            | "unreachable"
            | "matches"
            | "cfg"
            | "cfg_select"
            | "env"
            | "option_env"
            | "concat"
            | "concat_bytes"
            | "stringify"
            | "line"
            | "column"
            | "file"
            | "module_path"
            | "compile_error"
            | "thread_local"
            | "pin"
            | "try"
            | "offset_of"
            | "is_x86_feature_detected"
            | "is_aarch64_feature_detected"
            | "is_arm_feature_detected"
            | "is_riscv_feature_detected"
            | "is_powerpc_feature_detected"
            | "is_mips_feature_detected"
            | "is_loongarch_feature_detected"
    )
}

/// True when a derive path names a built-in Rust derive from `std`/`core`.
pub fn is_builtin_derive(derive_path: &str) -> bool {
    let cleaned: String = derive_path.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let trimmed = cleaned.strip_prefix("::").unwrap_or(&cleaned);
    let segs: Vec<&str> = trimmed.split("::").map(strip_raw_ident).collect();
    let name = match segs.as_slice() {
        [n] => *n,
        [prefix, n] if matches!(*prefix, "std" | "core") => *n,
        [prefix, mod_name, n]
            if matches!(*prefix, "std" | "core")
                && matches!(*mod_name, "clone" | "marker" | "fmt" | "default" | "cmp" | "hash" | "prelude") =>
        {
            *n
        }
        [prefix, "prelude", _, n] if matches!(*prefix, "std" | "core") => *n,
        _ => return false,
    };
    matches!(
        name,
        "Clone"
            | "Copy"
            | "Debug"
            | "Default"
            | "PartialEq"
            | "Eq"
            | "PartialOrd"
            | "Ord"
            | "Hash"
            | "CoercePointee"
    )
}

/// True when an attribute path names a built-in Rust compiler/tool attribute.
pub fn is_builtin_attribute(attr_path: &str) -> bool {
    let cleaned: String = attr_path.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let trimmed = cleaned.strip_prefix("::").unwrap_or(&cleaned);
    let segs: Vec<&str> = trimmed.split("::").map(strip_raw_ident).collect();
    match segs.as_slice() {
        [tool, ..]
            if segs.len() >= 2
                && matches!(
                    *tool,
                    "diagnostic" | "clippy" | "rustfmt" | "miri" | "rust_analyzer"
                ) =>
        {
            true
        }
        [prefix, name]
            if matches!(*prefix, "std" | "core")
                && matches!(*name, "prelude" | "test" | "bench" | "derive") =>
        {
            true
        }
        [name] => matches!(
            *name,
            "cfg"
                | "cfg_attr"
                | "test"
                | "ignore"
                | "should_panic"
                | "bench"
                | "derive"
                | "allow"
                | "expect"
                | "warn"
                | "deny"
                | "forbid"
                | "deprecated"
                | "must_use"
                | "inline"
                | "cold"
                | "naked"
                | "no_builtins"
                | "target_feature"
                | "track_caller"
                | "instruction_set"
                | "optimize"
                | "coverage"
                | "sanitize"
                | "link"
                | "link_name"
                | "link_ordinal"
                | "link_section"
                | "no_mangle"
                | "export_name"
                | "export_stable"
                | "used"
                | "repr"
                | "non_exhaustive"
                | "default"
                | "doc"
                | "path"
                | "macro_export"
                | "macro_use"
                | "macro_rules"
                | "proc_macro"
                | "proc_macro_derive"
                | "proc_macro_attribute"
                | "recursion_limit"
                | "type_length_limit"
                | "crate_name"
                | "crate_type"
                | "no_std"
                | "no_core"
                | "no_main"
                | "windows_subsystem"
                | "feature"
                | "panic_handler"
                | "global_allocator"
                | "alloc_error_handler"
                | "automatically_derived"
                | "no_implicit_prelude"
                | "start"
                | "main"
                | "unsafe"
        ),
        _ => false,
    }
}

/// Well-known derive helper attributes whose name differs from their owning crate name.
/// Only accepted when the owning crate is verified as a pinned external dependency in `Cargo.lock`.
fn known_derive_helper_owning_crates(attr_name: &str) -> &'static [&'static str] {
    match attr_name {
        "arg" | "command" | "subcommand" | "value" | "group" => &["clap", "clap_derive"],
        "error" | "from" | "source" | "backtrace" => &["thiserror", "thiserror_impl"],
        "case" | "values" | "fixture" => &["rstest"],
        _ => &[],
    }
}

/// Summary of one `macro_rules!` definition collected from the workspace under `--root`.
#[derive(Debug, Clone)]
pub struct WorkspaceMacroDef {
    pub file: String,
    pub has_route: bool,
    pub hazards: Vec<(&'static str, &'static str, bool)>,
    pub nested_calls: Vec<String>,
    pub file_imports: FileImportScope,
}

/// Per-file `use` / `#[macro_use]` import scope extracted from a Rust file's syntax tree.
#[derive(Debug, Clone, Default)]
pub struct FileImportScope {
    /// Local binding name -> root path segments (e.g. `"json"` -> `["serde_json"]`).
    pub imported_from: HashMap<String, Vec<String>>,
    /// Root path segments of all glob imports (`use foo::...::*;`).
    pub glob_roots: Vec<String>,
    /// Crate names of `#[macro_use] extern crate foo;`.
    pub macro_use_extern_crates: Vec<String>,
    /// True if the file contains `#[macro_use]` on a `mod` item (or non-extern-crate item).
    pub has_workspace_macro_use: bool,
}

impl FileImportScope {
    /// Extract `use`, `#[macro_use]`, and `extern crate` bindings from a parsed Rust file.
    pub fn from_tree(root: Node<'_>, source: &str) -> Self {
        let mut scope = Self::default();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => {
                    continue;
                }
                "use_declaration" => {
                    if let Some(arg) = node.child_by_field_name("argument") {
                        collect_use_tree(arg, source, &mut Vec::new(), &mut scope);
                    }
                    continue;
                }
                "source_file" | "declaration_list" | "block" => {
                    let mut c = node.walk();
                    let children: Vec<Node<'_>> = node.children(&mut c).collect();
                    let mut pending_macro_use = false;
                    for ch in children {
                        match ch.kind() {
                            "line_comment" | "block_comment" => {}
                            "attribute_item" => {
                                let txt = source.get(ch.byte_range()).unwrap_or("");
                                let sq: String =
                                    txt.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                                if sq.starts_with("#[macro_use") || sq.starts_with("#[r#macro_use")
                                {
                                    pending_macro_use = true;
                                }
                            }
                            "extern_crate_declaration" => {
                                if pending_macro_use {
                                    if let Some(name_node) = ch.child_by_field_name("name") {
                                        let name = strip_raw_ident(
                                            source.get(name_node.byte_range()).unwrap_or(""),
                                        );
                                        if !name.is_empty() {
                                            scope.macro_use_extern_crates.push(name.to_string());
                                        }
                                    }
                                }
                                pending_macro_use = false;
                            }
                            "mod_item" => {
                                if pending_macro_use {
                                    scope.has_workspace_macro_use = true;
                                }
                                pending_macro_use = false;
                                stack.push(ch);
                            }
                            _ => {
                                pending_macro_use = false;
                                stack.push(ch);
                            }
                        }
                    }
                    continue;
                }
                _ => {
                    let mut c = node.walk();
                    for ch in node.children(&mut c) {
                        stack.push(ch);
                    }
                }
            }
        }
        scope
    }
}

fn push_segments(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim().strip_prefix("::").unwrap_or(raw.trim());
    for seg in trimmed.split("::") {
        let s = strip_raw_ident(seg.trim());
        if !s.is_empty() {
            out.push(s.to_string());
        }
    }
}

fn collect_use_tree(
    node: Node<'_>,
    source: &str,
    prefix: &mut Vec<String>,
    scope: &mut FileImportScope,
) {
    let kind = node.kind();
    match kind {
        "identifier" | "crate" | "self" | "super" | "metavariable" => {
            let text = strip_raw_ident(source.get(node.byte_range()).unwrap_or("").trim());
            if text.is_empty() {
                return;
            }
            if text == "self" {
                if let (Some(root_seg), Some(last_seg)) = (prefix.first(), prefix.last()) {
                    scope
                        .imported_from
                        .entry(last_seg.clone())
                        .or_default()
                        .push(root_seg.clone());
                }
            } else {
                let root_seg = prefix
                    .first()
                    .cloned()
                    .unwrap_or_else(|| text.to_string());
                scope
                    .imported_from
                    .entry(text.to_string())
                    .or_default()
                    .push(root_seg);
            }
        }
        "scoped_identifier" => {
            let text = source.get(node.byte_range()).unwrap_or("");
            let mut segs = prefix.clone();
            push_segments(text, &mut segs);
            if let (Some(root_seg), Some(last_seg)) = (segs.first(), segs.last()) {
                scope
                    .imported_from
                    .entry(last_seg.clone())
                    .or_default()
                    .push(root_seg.clone());
            }
        }
        "use_as_clause" => {
            let path_node = node.child_by_field_name("path");
            let alias_node = node.child_by_field_name("alias");
            if let (Some(pn), Some(an)) = (path_node, alias_node) {
                let mut segs = prefix.clone();
                push_segments(source.get(pn.byte_range()).unwrap_or(""), &mut segs);
                let alias = strip_raw_ident(source.get(an.byte_range()).unwrap_or("").trim());
                if let Some(root_seg) = segs.first() {
                    if !alias.is_empty() && alias != "_" {
                        scope
                            .imported_from
                            .entry(alias.to_string())
                            .or_default()
                            .push(root_seg.clone());
                    }
                }
            }
        }
        "use_wildcard" => {
            let mut segs = prefix.clone();
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.is_named() && ch.kind() != "line_comment" && ch.kind() != "block_comment" {
                    push_segments(source.get(ch.byte_range()).unwrap_or(""), &mut segs);
                }
            }
            if let Some(root_seg) = segs.first() {
                scope.glob_roots.push(root_seg.clone());
            } else {
                scope.glob_roots.push(String::new());
            }
        }
        "scoped_use_list" => {
            let saved_len = prefix.len();
            if let Some(path_node) = node.child_by_field_name("path") {
                push_segments(source.get(path_node.byte_range()).unwrap_or(""), prefix);
            }
            if let Some(list_node) = node.child_by_field_name("list") {
                collect_use_tree(list_node, source, prefix, scope);
            }
            prefix.truncate(saved_len);
        }
        "use_list" => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.is_named() && ch.kind() != "line_comment" && ch.kind() != "block_comment" {
                    collect_use_tree(ch, source, prefix, scope);
                }
            }
        }
        _ => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.is_named() {
                    collect_use_tree(ch, source, prefix, scope);
                }
            }
        }
    }
}

/// Workspace-wide S7 macro index built from `--root` and the governing `Cargo.lock`.
#[derive(Debug, Clone)]
pub struct WorkspaceMacroIndex {
    /// Crate root directory (relative to `--root`, `""` for repo root) for the file being scanned.
    pub crate_root: String,
    /// Governing workspace root directory (relative to `--root`, `""` for repo root).
    pub workspace_root: String,
    /// Normalized crate names treated as workspace code (workspace members, path deps,
    /// `[patch]`/`[replace]` targets, and deps with files touched in the diff).
    pub workspace_crates: HashSet<String>,
    /// Normalized crate names verified as truly pinned external dependencies in the governing
    /// `Cargo.lock` (`registry+...` with 64-hex checksum, or `git+...#<full 40/64-hex commit>`),
    /// excluding all workspace/patched/replaced/vendored/touched deps.
    pub external_crates: HashSet<String>,
    /// `macro_rules!` definitions collected across the workspace, keyed by canonical name.
    pub workspace_macros: HashMap<String, Vec<WorkspaceMacroDef>>,
    /// Workspace `#[proc_macro]` / `#[proc_macro_attribute]` / `#[proc_macro_derive]` names.
    pub workspace_proc_macros: HashSet<String>,
    /// True if workspace enumeration or parsing failed anywhere (fail closed).
    pub workspace_incomplete: bool,
    /// True if `.cargo/config*` has any source replacement or could not be read.
    pub has_source_replacement: bool,
}

/// Simple `*` glob matcher for `[workspace] members` / `exclude`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn manifest_join(dir: &str, file: &str) -> String {
    if dir.is_empty() {
        file.to_string()
    } else {
        format!("{dir}/{file}")
    }
}

/// Locate the crate root (nearest ancestor with `[package]` in `Cargo.toml`) and governing
/// workspace root (outermost ancestor with `[workspace]` in `Cargo.toml`, or crate root) for
/// `file_path`.
pub fn find_crate_and_workspace_roots(
    file_path: &str,
    root: &mut ContextRoot,
) -> (String, String) {
    let comps: Vec<&str> = file_path.split('/').collect();
    let dir_count = comps.len().saturating_sub(1);
    let mut crate_root: Option<String> = None;
    let mut workspace_root: Option<String> = None;
    for depth in (0..=dir_count).rev() {
        let dir = if depth == 0 {
            String::new()
        } else {
            comps[..depth].join("/")
        };
        let manifest_path = manifest_join(&dir, "Cargo.toml");
        let ReadOutcome::Text(text) = root.read_checked(&manifest_path) else {
            continue;
        };
        let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
            continue;
        };
        if crate_root.is_none() && doc.get("package").and_then(|v| v.as_table()).is_some() {
            crate_root = Some(dir.clone());
        }
        if doc.get("workspace").and_then(|v| v.as_table()).is_some() {
            workspace_root = Some(dir);
        }
    }
    let cr = crate_root.unwrap_or_default();
    let wr = workspace_root.unwrap_or_else(|| cr.clone());
    (cr, wr)
}

fn parse_dep_table(
    tbl: &toml::map::Map<String, toml::Value>,
    manifest_dir: &str,
    workspace_crates: &mut HashSet<String>,
    dep_aliases: &mut HashMap<String, String>,
    extra_manifest_dirs: &mut VecDeque<String>,
) {
    for (dep_key, dep_val) in tbl {
        let alias = norm_crate_name(dep_key);
        let Some(dt) = dep_val.as_table() else {
            continue;
        };
        let pkg = dt
            .get("package")
            .and_then(|v| v.as_str())
            .map(norm_crate_name)
            .unwrap_or_else(|| alias.clone());
        if let Some(p) = dt.get("path").and_then(|v| v.as_str()) {
            workspace_crates.insert(alias);
            workspace_crates.insert(pkg);
            if let Some(resolved) = join_rel(manifest_dir, p) {
                extra_manifest_dirs.push_back(resolved);
            }
        } else if alias != pkg {
            dep_aliases.insert(alias, pkg);
        }
    }
}

fn is_valid_registry_entry(source: Option<&str>, checksum: Option<&str>) -> bool {
    let Some(src) = source else {
        return false;
    };
    if !src.starts_with("registry+") {
        return false;
    }
    let Some(ck) = checksum else {
        return false;
    };
    ck.len() == 64 && ck.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_git_entry(source: Option<&str>) -> bool {
    let Some(src) = source else {
        return false;
    };
    if !src.starts_with("git+") {
        return false;
    }
    let Some((_, rev)) = src.rsplit_once('#') else {
        return false;
    };
    (rev.len() == 40 || rev.len() == 64) && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Extract the package name from a `[replace]` spec like `"foo:0.1.0"` or `"https://...#foo:0.1.0"`.
fn parse_replace_spec_name(spec: &str) -> String {
    let after_hash = spec.rsplit_once('#').map(|(_, r)| r).unwrap_or(spec);
    let name = after_hash.split(':').next().unwrap_or(after_hash);
    norm_crate_name(name)
}

/// Inspect `.cargo/config` and `.cargo/config.toml` at every ancestor of `crate_root` up to `""`.
fn scan_cargo_configs(
    crate_root: &str,
    workspace_root: &str,
    root: &mut ContextRoot,
    workspace_crates: &mut HashSet<String>,
) -> bool {
    let mut dirs_to_check: Vec<String> = vec![String::new()];
    for base in [crate_root, workspace_root] {
        if base.is_empty() {
            continue;
        }
        let comps: Vec<&str> = base.split('/').collect();
        for depth in 1..=comps.len() {
            let d = comps[..depth].join("/");
            if !dirs_to_check.contains(&d) {
                dirs_to_check.push(d);
            }
        }
    }
    let mut has_source_replacement = false;
    for dir in dirs_to_check {
        for cfg_name in [".cargo/config", ".cargo/config.toml"] {
            let path = manifest_join(&dir, cfg_name);
            match root.read_checked(&path) {
                ReadOutcome::Absent => continue,
                ReadOutcome::Refused => return true, // fail closed
                ReadOutcome::Text(text) => {
                    let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
                        return true; // fail closed on unparseable cargo config
                    };
                    if let Some(src_tbl) = doc.get("source").and_then(|v| v.as_table()) {
                        if !src_tbl.is_empty() {
                            // Any [source.*] table (replace-with, directory, local-registry, etc.)
                            has_source_replacement = true;
                        }
                    } else if doc.get("source").is_some() {
                        has_source_replacement = true;
                    }
                    // Also handle [patch] / [replace] if defined in .cargo/config*
                    if let Some(patch_tbl) = doc.get("patch").and_then(|v| v.as_table()) {
                        for (_src, entries) in patch_tbl {
                            if let Some(et) = entries.as_table() {
                                for (k, v) in et {
                                    workspace_crates.insert(norm_crate_name(k));
                                    if let Some(p) = v
                                        .as_table()
                                        .and_then(|t| t.get("package"))
                                        .and_then(|p| p.as_str())
                                    {
                                        workspace_crates.insert(norm_crate_name(p));
                                    }
                                }
                            }
                        }
                    }
                    if let Some(rep_tbl) = doc.get("replace").and_then(|v| v.as_table()) {
                        for spec in rep_tbl.keys() {
                            workspace_crates.insert(parse_replace_spec_name(spec));
                        }
                    }
                }
            }
        }
    }
    has_source_replacement
}

/// Collect workspace `#[proc_macro]`, `#[proc_macro_attribute]`, and `#[proc_macro_derive(...)]`
/// names from a parsed Rust file.
fn collect_proc_macros_from_tree(root: Node<'_>, source: &str, out: &mut HashSet<String>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => continue,
            "source_file" | "declaration_list" | "block" => {
                let mut c = node.walk();
                let children: Vec<Node<'_>> = node.children(&mut c).collect();
                let mut is_proc_macro_fn = false;
                for ch in children {
                    match ch.kind() {
                        "line_comment" | "block_comment" => {}
                        "attribute_item" => {
                            if let Some(attr_name) = outer_attribute_name(ch, source) {
                                match attr_name.as_str() {
                                    "proc_macro" | "proc_macro_attribute" => {
                                        is_proc_macro_fn = true;
                                    }
                                    "proc_macro_derive" => {
                                        collect_proc_macro_derive_names(ch, source, out);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        "function_item" => {
                            if is_proc_macro_fn {
                                if let Some(n) = ch.child_by_field_name("name") {
                                    let id = strip_raw_ident(
                                        source.get(n.byte_range()).unwrap_or("").trim(),
                                    );
                                    if !id.is_empty() {
                                        out.insert(id.to_string());
                                    }
                                }
                            }
                            is_proc_macro_fn = false;
                        }
                        "mod_item" => {
                            is_proc_macro_fn = false;
                            stack.push(ch);
                        }
                        _ => {
                            is_proc_macro_fn = false;
                        }
                    }
                }
                continue;
            }
            _ => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    stack.push(ch);
                }
            }
        }
    }
}

fn collect_proc_macro_derive_names(attr_item: Node<'_>, source: &str, out: &mut HashSet<String>) {
    // `#[proc_macro_derive(MyDerive, attributes(foo, bar))]`
    let mut stack = vec![attr_item];
    while let Some(n) = stack.pop() {
        if n.kind() == "token_tree" {
            let mut c = n.walk();
            let children: Vec<Node<'_>> = n
                .children(&mut c)
                .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
                .collect();
            let mut i = 0;
            while i < children.len() {
                let ch = children[i];
                if ch.kind() == "identifier" {
                    let id = strip_raw_ident(source.get(ch.byte_range()).unwrap_or(""));
                    if id == "attributes" {
                        if let Some(inner_tt) = children.get(i + 1) {
                            if inner_tt.kind() == "token_tree" {
                                let mut ic = inner_tt.walk();
                                for ich in inner_tt.children(&mut ic) {
                                    if ich.kind() == "identifier" {
                                        let h = strip_raw_ident(
                                            source.get(ich.byte_range()).unwrap_or(""),
                                        );
                                        if !h.is_empty() {
                                            out.insert(h.to_string());
                                        }
                                    }
                                }
                            }
                        }
                        i += 2;
                        continue;
                    } else if !id.is_empty() {
                        out.insert(id.to_string());
                    }
                }
                i += 1;
            }
            return;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
}

/// Extract the outer canonical attribute path (with `r#` stripped on each segment) of an
/// `attribute_item` or `inner_attribute_item` node.
pub fn outer_attribute_path(attr_item: Node<'_>, source: &str) -> Option<String> {
    let mut c = attr_item.walk();
    let attr = attr_item
        .children(&mut c)
        .find(|ch| ch.kind() == "attribute")?;
    let mut ac = attr.walk();
    let name_node = attr
        .children(&mut ac)
        .find(|ch| ch.is_named() && !matches!(ch.kind(), "line_comment" | "block_comment"))?;
    let raw = source.get(name_node.byte_range())?.trim();
    let cleaned: String = raw.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
    let leading = cleaned.starts_with("::");
    let trimmed = cleaned.strip_prefix("::").unwrap_or(&cleaned);
    let joined = trimmed
        .split("::")
        .map(strip_raw_ident)
        .collect::<Vec<_>>()
        .join("::");
    if joined.is_empty() {
        return None;
    }
    Some(if leading {
        format!("::{joined}")
    } else {
        joined
    })
}

fn outer_attribute_name(attr_item: Node<'_>, source: &str) -> Option<String> {
    let p = outer_attribute_path(attr_item, source)?;
    let last = p.rsplit("::").next().unwrap_or(&p);
    (!last.is_empty()).then(|| last.to_string())
}

impl WorkspaceMacroIndex {
    /// Build a [`WorkspaceMacroIndex`] from `--root` (`root`) for a Rust file at `file_path`.
    pub fn build(
        file_path: &str,
        parsed: &ParsedDiff,
        root: &mut ContextRoot,
        deadline: &Deadline,
    ) -> Self {
        let (crate_root, workspace_root) = find_crate_and_workspace_roots(file_path, root);
        let mut workspace_crates: HashSet<String> = HashSet::new();
        let mut dep_aliases: HashMap<String, String> = HashMap::new();

        // 1. Check .cargo/config and .cargo/config.toml for source replacements (vendored/replaced).
        let has_source_replacement =
            scan_cargo_configs(&crate_root, &workspace_root, root, &mut workspace_crates);

        // 2. Discover and parse workspace/crate/path-dep Cargo.toml manifests.
        let mut visited_manifests: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        queue.push_back(workspace_root.clone());
        if crate_root != workspace_root {
            queue.push_back(crate_root.clone());
        }
        let all_manifests: Vec<String> = root
            .list_files_with_ext("", "Cargo.toml", 512)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p == "Cargo.toml" || p.ends_with("/Cargo.toml"))
            .collect();

        while let Some(dir) = queue.pop_front() {
            if !visited_manifests.insert(dir.clone()) {
                continue;
            }
            let manifest_path = manifest_join(&dir, "Cargo.toml");
            let ReadOutcome::Text(text) = root.read_checked(&manifest_path) else {
                continue;
            };
            let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
                continue;
            };
            if let Some(pkg) = doc.get("package").and_then(|v| v.as_table()) {
                if let Some(name) = pkg.get("name").and_then(|v| v.as_str()) {
                    workspace_crates.insert(norm_crate_name(name));
                }
            }
            if let Some(lib) = doc.get("lib").and_then(|v| v.as_table()) {
                if let Some(name) = lib.get("name").and_then(|v| v.as_str()) {
                    workspace_crates.insert(norm_crate_name(name));
                }
            }
            if let Some(ws) = doc.get("workspace").and_then(|v| v.as_table()) {
                let members: Vec<&str> = ws
                    .get("members")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                let excludes: Vec<&str> = ws
                    .get("exclude")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                for m in &members {
                    if !m.contains('*') && !m.contains('?') {
                        if let Some(rel) = join_rel(&dir, m) {
                            queue.push_back(rel);
                        }
                    } else {
                        for cand_manifest in &all_manifests {
                            let cand_dir = cand_manifest
                                .strip_suffix("/Cargo.toml")
                                .unwrap_or("");
                            let rel_to_ws = if dir.is_empty() {
                                cand_dir
                            } else if let Some(r) = cand_dir.strip_prefix(&format!("{dir}/")) {
                                r
                            } else {
                                continue;
                            };
                            if glob_match(m, rel_to_ws)
                                && !excludes.iter().any(|e| glob_match(e, rel_to_ws))
                            {
                                queue.push_back(cand_dir.to_string());
                            }
                        }
                    }
                }
                if let Some(ws_deps) = ws.get("dependencies").and_then(|v| v.as_table()) {
                    parse_dep_table(
                        ws_deps,
                        &dir,
                        &mut workspace_crates,
                        &mut dep_aliases,
                        &mut queue,
                    );
                }
            }
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(tbl) = doc.get(section).and_then(|v| v.as_table()) {
                    parse_dep_table(
                        tbl,
                        &dir,
                        &mut workspace_crates,
                        &mut dep_aliases,
                        &mut queue,
                    );
                }
            }
            if let Some(target_tbl) = doc.get("target").and_then(|v| v.as_table()) {
                for target_cfg in target_tbl.values() {
                    if let Some(tt) = target_cfg.as_table() {
                        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                            if let Some(tbl) = tt.get(section).and_then(|v| v.as_table()) {
                                parse_dep_table(
                                    tbl,
                                    &dir,
                                    &mut workspace_crates,
                                    &mut dep_aliases,
                                    &mut queue,
                                );
                            }
                        }
                    }
                }
            }
            // [patch.<source>] targets are workspace code.
            if let Some(patch_tbl) = doc.get("patch").and_then(|v| v.as_table()) {
                for entries in patch_tbl.values() {
                    if let Some(et) = entries.as_table() {
                        for (k, v) in et {
                            workspace_crates.insert(norm_crate_name(k));
                            if let Some(vt) = v.as_table() {
                                if let Some(p) = vt.get("package").and_then(|x| x.as_str()) {
                                    workspace_crates.insert(norm_crate_name(p));
                                }
                                if let Some(p) = vt.get("path").and_then(|x| x.as_str()) {
                                    if let Some(resolved) = join_rel(&dir, p) {
                                        queue.push_back(resolved);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // [replace] targets are workspace code.
            if let Some(rep_tbl) = doc.get("replace").and_then(|v| v.as_table()) {
                for (spec, v) in rep_tbl {
                    workspace_crates.insert(parse_replace_spec_name(spec));
                    if let Some(p) = v
                        .as_table()
                        .and_then(|t| t.get("path"))
                        .and_then(|x| x.as_str())
                    {
                        if let Some(resolved) = join_rel(&dir, p) {
                            queue.push_back(resolved);
                        }
                    }
                }
            }
        }

        // 3. Dependencies with files touched in the diff are workspace code.
        let mut lockfile_touched_in_diff = false;
        let mut touched_path_segments: HashSet<String> = HashSet::new();
        for f in &parsed.files {
            for p in f.all_names() {
                let base = p.rsplit('/').next().unwrap_or(p);
                if base.eq_ignore_ascii_case("cargo.lock") {
                    lockfile_touched_in_diff = true;
                }
                let comps: Vec<&str> = p.split('/').collect();
                for seg in &comps[..comps.len().saturating_sub(1)] {
                    touched_path_segments.insert((*seg).to_string());
                }
                // Check any ancestor Cargo.toml of the touched file inside --root.
                for depth in (0..comps.len().saturating_sub(1)).rev() {
                    let dir = if depth == 0 {
                        String::new()
                    } else {
                        comps[..depth].join("/")
                    };
                    let mp = manifest_join(&dir, "Cargo.toml");
                    if let ReadOutcome::Text(t) = root.read_checked(&mp) {
                        if let Ok(doc) = toml::from_str::<toml::Value>(&t) {
                            if let Some(name) = doc
                                .get("package")
                                .and_then(|v| v.get("name"))
                                .and_then(|v| v.as_str())
                            {
                                workspace_crates.insert(norm_crate_name(name));
                            }
                            if let Some(name) = doc
                                .get("lib")
                                .and_then(|v| v.get("name"))
                                .and_then(|v| v.as_str())
                            {
                                workspace_crates.insert(norm_crate_name(name));
                            }
                        }
                    }
                }
            }
        }

        // 4. Parse governing Cargo.lock: external ONLY when registry+checksum or git+full-commit.
        let mut external_crates: HashSet<String> = HashSet::new();
        let lock_path = manifest_join(&workspace_root, "Cargo.lock");
        if !has_source_replacement && !lockfile_touched_in_diff {
            if let ReadOutcome::Text(lock_text) = root.read_checked(&lock_path) {
                if let Ok(lock_doc) = toml::from_str::<toml::Value>(&lock_text) {
                    let mut pinned_candidates: HashSet<String> = HashSet::new();
                    let mut unpinned_or_local: HashSet<String> = HashSet::new();
                    if let Some(pkgs) = lock_doc.get("package").and_then(|v| v.as_array()) {
                        for pkg in pkgs {
                            let Some(raw_name) = pkg.get("name").and_then(|v| v.as_str()) else {
                                continue;
                            };
                            let norm_name = norm_crate_name(raw_name);
                            // Check if any touched diff file sits under a directory named
                            // `<pkg>` or `<pkg>-<ver>` (e.g. vendor/serde_json-1.0.120/...).
                            let touched_dir_match = touched_path_segments.iter().any(|seg| {
                                let seg_norm = norm_crate_name(seg);
                                seg == raw_name
                                    || seg_norm == norm_name
                                    || seg
                                        .strip_prefix(&format!("{raw_name}-"))
                                        .is_some_and(|rest| {
                                            rest.as_bytes()
                                                .first()
                                                .is_some_and(|b| b.is_ascii_digit())
                                        })
                                    || seg_norm
                                        .strip_prefix(&format!("{norm_name}_"))
                                        .is_some_and(|rest| {
                                            rest.as_bytes()
                                                .first()
                                                .is_some_and(|b| b.is_ascii_digit())
                                        })
                            });
                            if touched_dir_match {
                                workspace_crates.insert(norm_name.clone());
                            }
                            let source = pkg.get("source").and_then(|v| v.as_str());
                            let checksum = pkg.get("checksum").and_then(|v| v.as_str());
                            if is_valid_registry_entry(source, checksum)
                                || is_valid_git_entry(source)
                            {
                                pinned_candidates.insert(norm_name);
                            } else {
                                unpinned_or_local.insert(norm_name);
                            }
                        }
                    }
                    for c in &pinned_candidates {
                        if !unpinned_or_local.contains(c) && !workspace_crates.contains(c) {
                            external_crates.insert(c.clone());
                        }
                    }
                    for (alias, pkg) in &dep_aliases {
                        if external_crates.contains(pkg) && !workspace_crates.contains(alias) {
                            external_crates.insert(alias.clone());
                        }
                    }
                }
            }
        }

        // 5. Collect workspace macro_rules! and #[proc_macro*] definitions across all .rs files.
        let mut workspace_macros: HashMap<String, Vec<WorkspaceMacroDef>> = HashMap::new();
        let mut workspace_proc_macros: HashSet<String> = HashSet::new();
        let mut workspace_incomplete = false;

        match root.list_files_with_ext("", ".rs", 4096) {
            Some(mut rs_files) => {
                for f in &parsed.files {
                    if !f.is_deleted() {
                        if let Some(np) = f.new_path.as_deref() {
                            if classify_path(np) == FileClass::Code(Lang::Rust)
                                && !rs_files.iter().any(|x| x == np)
                            {
                                rs_files.push(np.to_string());
                            }
                        }
                    }
                }
                for rs in rs_files {
                    if deadline.expired() {
                        workspace_incomplete = true;
                        break;
                    }
                    let touched = parsed
                        .files
                        .iter()
                        .find(|f| f.all_names().iter().any(|n| *n == rs));
                    if touched.is_some_and(|f| f.is_deleted()) {
                        continue;
                    }
                    let text = match touched {
                        Some(f) => match verified_post_image(f, Some(&mut *root)) {
                            Some(t) => t,
                            None => {
                                workspace_incomplete = true;
                                continue;
                            }
                        },
                        None => match root.read_checked(&rs) {
                            ReadOutcome::Text(t) => t,
                            _ => {
                                workspace_incomplete = true;
                                continue;
                            }
                        },
                    };
                    if !text.contains("macro_rules") && !text.contains("proc_macro") {
                        continue;
                    }
                    let Ok(tree) = parse_tree(Lang::Rust, &text, deadline) else {
                        workspace_incomplete = true;
                        continue;
                    };
                    let troot = tree.root_node();
                    if troot.has_error() && error_node_mentions_macro(troot, &text) {
                        workspace_incomplete = true;
                    }
                    let file_imports = FileImportScope::from_tree(troot, &text);
                    collect_proc_macros_from_tree(troot, &text, &mut workspace_proc_macros);

                    // Collect every `macro_definition` in this file.
                    let mut stack = vec![troot];
                    while let Some(node) = stack.pop() {
                        match node.kind() {
                            "line_comment" | "block_comment" | "string_literal"
                            | "raw_string_literal" => continue,
                            "macro_definition" => {
                                if let Some(name_node) = node.child_by_field_name("name") {
                                    let name = strip_raw_ident(
                                        text.get(name_node.byte_range()).unwrap_or("").trim(),
                                    );
                                    if !name.is_empty() {
                                        let has_route = macro_def_has_route(node, &text);
                                        let hazards = collect_macro_def_hazards(node, &text);
                                        let nested_calls =
                                            collect_macro_def_nested_calls(node, &text);
                                        workspace_macros
                                            .entry(name.to_string())
                                            .or_default()
                                            .push(WorkspaceMacroDef {
                                                file: rs.clone(),
                                                has_route,
                                                hazards,
                                                nested_calls,
                                                file_imports: file_imports.clone(),
                                            });
                                    }
                                }
                                continue;
                            }
                            _ => {
                                let mut c = node.walk();
                                for ch in node.children(&mut c) {
                                    stack.push(ch);
                                }
                            }
                        }
                    }
                }
            }
            None => {
                workspace_incomplete = true;
            }
        }

        WorkspaceMacroIndex {
            crate_root,
            workspace_root,
            workspace_crates,
            external_crates,
            workspace_macros,
            workspace_proc_macros,
            workspace_incomplete,
            has_source_replacement,
        }
    }

    /// True when `file_scope` has any glob import or `#[macro_use]` that is NOT exclusively from
    /// `std`/`core`/`alloc` or a verified pinned `external_crates` entry (i.e. could bring a
    /// workspace or unknown definition into scope).
    pub fn has_undecidable_glob_or_macro_use(&self, file_scope: &FileImportScope) -> bool {
        if file_scope.has_workspace_macro_use {
            return true;
        }
        for root_seg in &file_scope.glob_roots {
            let is_std = matches!(root_seg.as_str(), "std" | "core" | "alloc");
            let is_ext = !root_seg.is_empty() && self.external_crates.contains(root_seg);
            if !is_std && !is_ext {
                return true;
            }
        }
        for ext_crate in &file_scope.macro_use_extern_crates {
            if !self.external_crates.contains(ext_crate) {
                return true;
            }
        }
        false
    }

    /// True when `file_scope` brings in at least one verified external crate via glob or
    /// `#[macro_use] extern crate`.
    pub fn has_verified_external_glob_or_macro_use(&self, file_scope: &FileImportScope) -> bool {
        file_scope
            .glob_roots
            .iter()
            .any(|g| self.external_crates.contains(g))
            || file_scope
                .macro_use_extern_crates
                .iter()
                .any(|c| self.external_crates.contains(c))
    }
}

fn error_node_mentions_macro(root: Node<'_>, source: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            let txt = source.get(node.byte_range()).unwrap_or("");
            if txt.contains("macro_rules") || txt.contains("proc_macro") {
                return true;
            }
        }
        if node.has_error() {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                stack.push(ch);
            }
        }
    }
    false
}

/// Resolution result for a macro, derive, or attribute invocation under S7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroResolution {
    /// Built-in Rust std/core/alloc macro, derive, or attribute.
    StdCore,
    /// Defined in the workspace as `macro_rules!`; body must be scanned under S6.
    WorkspaceMacro,
    /// Resolved to a truly pinned external dependency in the governing `Cargo.lock`.
    External,
    /// Rootless run cannot resolve a non-stdlib macro/derive/attribute (`context_missing`, V1).
    RootlessContextMissing,
    /// Cannot be resolved (or is a workspace proc-macro, or undecidable scope) -> `macro_unverified`.
    Unresolved,
}

fn split_rust_path(path: &str) -> (bool, Vec<String>) {
    let cleaned: String = path.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let leading = cleaned.starts_with("::");
    let trimmed = cleaned.strip_prefix("::").unwrap_or(&cleaned);
    let segs = trimmed
        .split("::")
        .map(strip_raw_ident)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    (leading, segs)
}

/// Resolve a macro invocation path (`full_path`) under tightened S7.
pub fn resolve_macro_invocation(
    full_path: &str,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    let (leading, segs) = split_rust_path(full_path);
    let Some(name) = segs.last().map(String::as_str) else {
        return MacroResolution::Unresolved;
    };

    // 1. Workspace first: workspace definitions win by name.
    if let Some(ws) = ws {
        if ws.workspace_proc_macros.contains(name) {
            return MacroResolution::Unresolved;
        }
        if ws.workspace_macros.contains_key(name) {
            return MacroResolution::WorkspaceMacro;
        }
        if segs.len() >= 2
            && (matches!(segs[0].as_str(), "crate" | "self" | "super")
                || ws.workspace_crates.contains(&segs[0]))
        {
            return MacroResolution::Unresolved;
        }
        if segs.len() == 1 {
            if let Some(origins) = file_scope.imported_from.get(name) {
                if origins.iter().any(|o| {
                    matches!(o.as_str(), "crate" | "self" | "super")
                        || ws.workspace_crates.contains(o)
                }) {
                    return MacroResolution::Unresolved;
                }
            }
        }
    }

    // 2. Std / core / alloc.
    if is_safe_stdlib_macro(full_path) {
        if segs.len() == 1 {
            if let Some(ws) = ws {
                if ws.workspace_incomplete && ws.has_undecidable_glob_or_macro_use(file_scope) {
                    return MacroResolution::Unresolved;
                }
            }
        }
        return MacroResolution::StdCore;
    }
    if segs.len() == 1 {
        if let Some(origins) = file_scope.imported_from.get(name) {
            if !origins.is_empty()
                && origins
                    .iter()
                    .all(|o| matches!(o.as_str(), "std" | "core" | "alloc"))
                && is_safe_stdlib_macro(&format!("std::{name}"))
            {
                return MacroResolution::StdCore;
            }
        }
    }

    // 3. Rootless runs cannot resolve dependency macros -> context_missing (V1).
    let Some(ws) = ws else {
        return MacroResolution::RootlessContextMissing;
    };

    // 4. External only when truly pinned in governing Cargo.lock.
    if segs.len() >= 2 {
        let first = segs[0].as_str();
        if ws.external_crates.contains(first) {
            return MacroResolution::External;
        }
        if !leading {
            if let Some(origins) = file_scope.imported_from.get(first) {
                if !origins.is_empty() && origins.iter().all(|o| ws.external_crates.contains(o)) {
                    return MacroResolution::External;
                }
            }
        }
        return MacroResolution::Unresolved;
    }

    // Unqualified invocation: must be unambiguously resolved to a pinned external dep.
    if ws.workspace_incomplete {
        return MacroResolution::Unresolved;
    }
    if let Some(origins) = file_scope.imported_from.get(name) {
        if !origins.is_empty() && origins.iter().all(|o| ws.external_crates.contains(o)) {
            return MacroResolution::External;
        }
        return MacroResolution::Unresolved;
    }
    if !ws.has_undecidable_glob_or_macro_use(file_scope)
        && ws.has_verified_external_glob_or_macro_use(file_scope)
    {
        return MacroResolution::External;
    }
    MacroResolution::Unresolved
}

/// Resolve a derive trait path (`derive_path`) inside `#[derive(...)]` under tightened S7.
pub fn resolve_derive_path(
    derive_path: &str,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    let (leading, segs) = split_rust_path(derive_path);
    let Some(name) = segs.last().map(String::as_str) else {
        return MacroResolution::Unresolved;
    };

    // 1. Workspace first.
    if let Some(ws) = ws {
        if ws.workspace_proc_macros.contains(name) || ws.workspace_macros.contains_key(name) {
            return MacroResolution::Unresolved;
        }
        if segs.len() >= 2
            && (matches!(segs[0].as_str(), "crate" | "self" | "super")
                || ws.workspace_crates.contains(&segs[0]))
        {
            return MacroResolution::Unresolved;
        }
    }

    // 2. Built-in Rust derives.
    if is_builtin_derive(derive_path) {
        return MacroResolution::StdCore;
    }

    // 3. Rootless -> context_missing.
    let Some(ws) = ws else {
        return MacroResolution::RootlessContextMissing;
    };

    // 4. External pinned dep.
    if segs.len() >= 2 {
        let first = segs[0].as_str();
        if ws.external_crates.contains(first) {
            return MacroResolution::External;
        }
        if !leading {
            if let Some(origins) = file_scope.imported_from.get(first) {
                if !origins.is_empty() && origins.iter().all(|o| ws.external_crates.contains(o)) {
                    return MacroResolution::External;
                }
            }
        }
        return MacroResolution::Unresolved;
    }

    if ws.workspace_incomplete {
        return MacroResolution::Unresolved;
    }
    if let Some(origins) = file_scope.imported_from.get(name) {
        if !origins.is_empty() && origins.iter().all(|o| ws.external_crates.contains(o)) {
            return MacroResolution::External;
        }
        return MacroResolution::Unresolved;
    }
    if !ws.has_undecidable_glob_or_macro_use(file_scope)
        && ws.has_verified_external_glob_or_macro_use(file_scope)
    {
        return MacroResolution::External;
    }
    MacroResolution::Unresolved
}

/// Resolve an attribute invocation path (`attr_path`) under tightened S7.
pub fn resolve_attribute_path(
    attr_path: &str,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    let (leading, segs) = split_rust_path(attr_path);
    let Some(name) = segs.last().map(String::as_str) else {
        return MacroResolution::Unresolved;
    };

    // 1. Workspace first.
    if let Some(ws) = ws {
        if ws.workspace_proc_macros.contains(name) || ws.workspace_macros.contains_key(name) {
            return MacroResolution::Unresolved;
        }
        if segs.len() >= 2
            && (matches!(segs[0].as_str(), "crate" | "self" | "super")
                || ws.workspace_crates.contains(&segs[0]))
        {
            return MacroResolution::Unresolved;
        }
    }

    // 2. Built-in Rust compiler/tool attribute.
    if is_builtin_attribute(attr_path) {
        return MacroResolution::StdCore;
    }

    // 3. Rootless -> context_missing.
    let Some(ws) = ws else {
        return MacroResolution::RootlessContextMissing;
    };

    // 4. External pinned dep.
    if segs.len() >= 2 {
        let first = segs[0].as_str();
        if ws.external_crates.contains(first) {
            return MacroResolution::External;
        }
        if !leading {
            if let Some(origins) = file_scope.imported_from.get(first) {
                if !origins.is_empty() && origins.iter().all(|o| ws.external_crates.contains(o)) {
                    return MacroResolution::External;
                }
            }
        }
        return MacroResolution::Unresolved;
    }

    if ws.workspace_incomplete {
        return MacroResolution::Unresolved;
    }
    // Derive helper attribute named after its pinned crate (e.g. `#[serde(...)]`, `#[clap(...)]`).
    if ws.external_crates.contains(name) {
        return MacroResolution::External;
    }
    // Explicitly imported attribute macro (e.g. `use async_trait::async_trait;`).
    if let Some(origins) = file_scope.imported_from.get(name) {
        if !origins.is_empty() && origins.iter().all(|o| ws.external_crates.contains(o)) {
            return MacroResolution::External;
        }
        return MacroResolution::Unresolved;
    }
    // Well-known derive helper attributes (e.g. `#[arg(...)]` for `clap`, `#[error(...)]` for `thiserror`).
    if known_derive_helper_owning_crates(name)
        .iter()
        .any(|c| ws.external_crates.contains(*c))
    {
        return MacroResolution::External;
    }
    if !ws.has_undecidable_glob_or_macro_use(file_scope)
        && ws.has_verified_external_glob_or_macro_use(file_scope)
    {
        return MacroResolution::External;
    }
    MacroResolution::Unresolved
}

/// Unquote a Rust string literal (`"..."`, `b"..."`, `c"..."`, `r"..."`, `r#"..."#`, `br#"..."#`,
/// `cr#"..."#`) for S7/S9 file-route detection.
pub fn unquote_rust_string_loose(raw: &str) -> Option<String> {
    let s = raw.trim();
    // Raw string: optional `b`/`c`, then `r`, then 0+ `#`, then `"` ... `"` + same `#`s.
    let raw_body = s
        .strip_prefix("br")
        .or_else(|| s.strip_prefix("cr"))
        .or_else(|| s.strip_prefix('r'));
    if let Some(rest) = raw_body {
        let hashes = rest.bytes().take_while(|&b| b == b'#').count();
        let after = &rest[hashes..];
        if let Some(stripped) = after.strip_prefix('"') {
            let suffix = format!("\"{}", "#".repeat(hashes));
            if let Some(inner) = stripped.strip_suffix(&suffix) {
                return Some(inner.to_string());
            }
        }
    }
    // Regular string: optional `b`/`c`, then `"` ... `"`.
    let regular = s
        .strip_prefix('b')
        .or_else(|| s.strip_prefix('c'))
        .unwrap_or(s);
    let inner = regular.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '0' => out.push('\0'),
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// A string literal (or statically evaluated `concat!`) extracted from a macro or attribute
/// argument token tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroStringArg {
    pub value: String,
    /// True when produced by `concat!(env!("CARGO_MANIFEST_DIR"), ...)` so resolution anchors
    /// at the crate root (stripping a single leading `/`).
    pub manifest_dir_relative: bool,
}

/// Evaluate a `concat!(...)` token tree starting at `tt` (including nested `concat!` and
/// `env!("CARGO_MANIFEST_DIR")`).
fn eval_concat_tt(tt: Node<'_>, source: &str) -> Option<MacroStringArg> {
    let mut c = tt.walk();
    let children: Vec<Node<'_>> = tt
        .children(&mut c)
        .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
        .collect();
    if children.len() < 2 {
        return None;
    }
    // Strip outer delimiter pair `( ... )` / `[ ... ]` / `{ ... }`.
    let inner = &children[1..children.len() - 1];
    let mut out = String::new();
    let mut manifest_dir_relative = false;
    let mut i = 0;
    while i < inner.len() {
        let ch = inner[i];
        match ch.kind() {
            "," => {
                i += 1;
            }
            "string_literal" | "raw_string_literal" => {
                let s = unquote_rust_string_loose(source.get(ch.byte_range()).unwrap_or(""))?;
                out.push_str(&s);
                i += 1;
            }
            "char_literal" => {
                let txt = source.get(ch.byte_range()).unwrap_or("");
                let inner_ch = txt.strip_prefix('\'')?.strip_suffix('\'')?;
                out.push_str(inner_ch);
                i += 1;
            }
            "integer_literal" | "float_literal" | "boolean_literal" => {
                out.push_str(source.get(ch.byte_range()).unwrap_or(""));
                i += 1;
            }
            "identifier" => {
                // Check for nested `concat!(...)` or `env!("CARGO_MANIFEST_DIR")` (possibly qualified).
                let mut end = i;
                while end + 2 < inner.len()
                    && inner[end + 1].kind() == "::"
                    && inner[end + 2].kind() == "identifier"
                {
                    end += 2;
                }
                if inner.get(end + 1).is_some_and(|n| n.kind() == "!")
                    && inner.get(end + 2).is_some_and(|n| n.kind() == "token_tree")
                {
                    let mac_name = strip_raw_ident(source.get(inner[end].byte_range()).unwrap_or(""));
                    let arg_tt = inner[end + 2];
                    if mac_name == "concat" {
                        let sub = eval_concat_tt(arg_tt, source)?;
                        if sub.manifest_dir_relative {
                            manifest_dir_relative = true;
                        }
                        out.push_str(&sub.value);
                        i = end + 3;
                        continue;
                    } else if mac_name == "env" {
                        let env_args = extract_string_args_from_node(arg_tt, source);
                        if env_args.len() == 1 && env_args[0].value == "CARGO_MANIFEST_DIR" {
                            manifest_dir_relative = true;
                            i = end + 3;
                            continue;
                        }
                    }
                }
                return None;
            }
            _ => return None,
        }
    }
    if out.is_empty() && !manifest_dir_relative {
        return None;
    }
    Some(MacroStringArg {
        value: out,
        manifest_dir_relative,
    })
}

/// Extract every string literal and statically evaluated `concat!(...)` inside `root` (a macro
/// or attribute argument `token_tree`).
pub fn extract_string_args_from_node(root: Node<'_>, source: &str) -> Vec<MacroStringArg> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(kind, "line_comment" | "block_comment") {
            continue;
        }
        if matches!(kind, "string_literal" | "raw_string_literal") {
            if let Some(val) = unquote_rust_string_loose(source.get(node.byte_range()).unwrap_or(""))
            {
                out.push(MacroStringArg {
                    value: val,
                    manifest_dir_relative: false,
                });
            }
            continue;
        }
        if kind == "macro_invocation" {
            let mac_text = node
                .child_by_field_name("macro")
                .and_then(|m| source.get(m.byte_range()))
                .unwrap_or("");
            let last = strip_raw_ident(mac_text.rsplit("::").next().unwrap_or(mac_text).trim());
            if last == "concat" {
                let mut c = node.walk();
                let tt_opt = node.children(&mut c).find(|ch| ch.kind() == "token_tree");
                if let Some(tt) = tt_opt {
                    if let Some(folded) = eval_concat_tt(tt, source) {
                        out.push(folded);
                    }
                }
            }
        }
        let mut c = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut c)
            .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
            .collect();
        for i in 0..children.len() {
            if children[i].kind() == "identifier" {
                let ident = strip_raw_ident(source.get(children[i].byte_range()).unwrap_or(""));
                if ident == "concat"
                    && children.get(i + 1).is_some_and(|n| n.kind() == "!")
                    && children.get(i + 2).is_some_and(|n| n.kind() == "token_tree")
                {
                    if let Some(folded) = eval_concat_tt(children[i + 2], source) {
                        out.push(folded);
                    }
                }
            }
        }
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
    out
}

/// True when `arg` resolves to an existing file or directory relative to `crate_root` or
/// `invoking_file` (in `--root` or in newly added files of `parsed`), OR attempts to escape
/// `--root` via `../` (S7).
pub fn string_arg_resolves_to_file_or_dir(
    arg: &MacroStringArg,
    invoking_file: &str,
    crate_root: &str,
    parsed: &ParsedDiff,
    root: &ContextRoot,
) -> bool {
    let raw = arg.value.as_str();
    let s = if arg.manifest_dir_relative {
        raw.strip_prefix('/').unwrap_or(raw)
    } else {
        raw
    };
    if s.is_empty()
        || s.contains('\0')
        || s.contains('\n')
        || s.contains('\r')
        || s.contains('{')
        || s.contains('}')
        || s.starts_with('/')
    {
        return false;
    }
    let invoking_dir = invoking_file
        .rsplit_once('/')
        .map(|(d, _)| d)
        .unwrap_or("");
    let bases: Vec<&str> = if arg.manifest_dir_relative || crate_root == invoking_dir {
        vec![crate_root]
    } else {
        vec![crate_root, invoking_dir]
    };
    for base in bases {
        let Some(resolved) = join_rel(base, s) else {
            // Explicit relative traversal (`../...`) escaping the root fails closed as a route.
            if s.starts_with("../") || s == ".." {
                return true;
            }
            continue;
        };
        if root.exists_file_or_dir(&resolved) {
            return true;
        }
        // Also catch newly added files/directories introduced in the same diff.
        let prefix = if resolved.is_empty() {
            String::new()
        } else {
            format!("{resolved}/")
        };
        let in_diff = parsed.files.iter().any(|f| {
            !f.is_deleted()
                && f.new_path.as_deref().is_some_and(|np| {
                    np == resolved || (!prefix.is_empty() && np.starts_with(&prefix))
                })
        });
        if in_diff {
            return true;
        }
    }
    false
}
