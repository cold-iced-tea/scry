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
    plain_rust_string_literal, strip_raw_ident, Lang,
};
use super::verify::{classify_path, join_rel, verified_post_image, FileClass};
use std::collections::{HashMap, HashSet, VecDeque};
use tree_sitter::Node;

/// R6 / R6a / R23: pinned external declarative macros audited at an exact `Cargo.lock` checksum
/// whose bodies never expand to `include*!` or proc macros (`external-macros-noread.tsv`).
pub const EXTERNAL_MACROS_NOREAD: &[(&str, &str, &str)] = &[
    (
        "serde_json",
        "json",
        "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6",
    ),
    (
        "serde_json",
        "json",
        "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc",
    ),
    (
        "rusqlite",
        "params",
        "7753b721174eb8ff87a9a0e799e2d7bc3749323e773db92e0984debb00019d6e",
    ),
    (
        "wgpu",
        "vertex_attr_array",
        "146fc3d654250e6207921a66c87534c621bc886c70df83dcf466c1d66813810e",
    ),
];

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
    pub emits_macro_def: bool,
    pub hazards: Vec<(&'static str, &'static str, bool)>,
    pub nested_calls: Vec<String>,
    pub file_imports: FileImportScope,
}

/// R2: Summary of one Rust module (file or inline `mod`) for non-poisoning glob resolution.
#[derive(Debug, Clone, Default)]
pub struct ModuleSummary {
    /// Names of `macro_rules!`, `macro`, or `#[proc_macro*]` defined directly in this module.
    pub defined_macros: HashSet<String>,
    /// All `use` bindings in this module: local name -> full imported paths.
    pub reexports: HashMap<String, Vec<Vec<String>>>,
    /// All glob imports (`use <path>::*;`) in this module.
    pub globs: Vec<Vec<String>>,
    /// Item-position macro invocations in this module (resolved after workspace_macros built).
    pub item_macros: Vec<String>,
    /// True once resolved: at least one item-position macro could emit a definition.
    pub has_unscanned_item_macro: bool,
    /// True if `#[macro_use]` appears on a `mod` or non-external `extern crate` in this module.
    pub has_macro_use: bool,
    /// True if `include!(...)` appears in this module.
    pub has_include: bool,
    /// True if this module is declared under `#[cfg(...)]` / `#[cfg_attr(..., cfg(...))]`.
    pub is_cfg_gated: bool,
}

/// Per-file `use` / `#[macro_use]` import scope extracted from a Rust file's syntax tree.
#[derive(Debug, Clone, Default)]
pub struct FileImportScope {
    /// R9: Local binding name -> full imported path segments (e.g. `use m::evil as println;` ->
    /// `"println"` -> `[["m", "evil"]]`).
    pub imported_paths: HashMap<String, Vec<Vec<String>>>,
    /// R2: Glob imports paired with the inline module path where the `use ...::*;` appeared.
    pub scoped_globs: Vec<(Vec<String>, Vec<String>)>,
    /// Root path segments of all glob imports (`use foo::...::*;`).
    pub glob_roots: Vec<String>,
    /// Crate names of `#[macro_use] extern crate foo;`.
    pub macro_use_extern_crates: Vec<String>,
    /// True if the file contains `#[macro_use]` on a `mod` item (or non-extern-crate item).
    pub has_workspace_macro_use: bool,
    /// R5: Names locally defined or imported in this file (used to detect `test` shadowing).
    pub locally_defined_names: HashSet<String>,
}

impl FileImportScope {
    /// Extract `use`, `#[macro_use]`, `extern crate`, and local item names from a parsed Rust file.
    pub fn from_tree(root: Node<'_>, source: &str) -> Self {
        let mut scope = Self::default();
        let mut mod_stack: Vec<String> = Vec::new();
        collect_scope_walk(root, source, &mut mod_stack, &mut scope);
        for k in scope.imported_paths.keys() {
            scope.locally_defined_names.insert(k.clone());
        }
        scope
    }
}

fn collect_scope_walk(
    node: Node<'_>,
    source: &str,
    mod_stack: &mut Vec<String>,
    scope: &mut FileImportScope,
) {
    match node.kind() {
        "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => {}
        "use_declaration" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                collect_use_tree(arg, source, &mut Vec::new(), mod_stack, scope);
            }
        }
        "function_item"
        | "struct_item"
        | "enum_item"
        | "union_item"
        | "trait_item"
        | "type_item"
        | "const_item"
        | "static_item"
        | "macro_definition" => {
            if let Some(n) = node.child_by_field_name("name") {
                let id = strip_raw_ident(source.get(n.byte_range()).unwrap_or("").trim());
                if !id.is_empty() {
                    scope.locally_defined_names.insert(id.to_string());
                }
            }
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                collect_scope_walk(ch, source, mod_stack, scope);
            }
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
                        if sq.starts_with("#[macro_use") || sq.starts_with("#[r#macro_use") {
                            pending_macro_use = true;
                        }
                    }
                    "extern_crate_declaration" => {
                        if let Some(name_node) = ch.child_by_field_name("name") {
                            let name = strip_raw_ident(
                                source.get(name_node.byte_range()).unwrap_or("").trim(),
                            );
                            if !name.is_empty() {
                                scope.locally_defined_names.insert(name.to_string());
                                if pending_macro_use {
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
                        let mod_name = ch
                            .child_by_field_name("name")
                            .and_then(|n| source.get(n.byte_range()))
                            .map(|s| strip_raw_ident(s.trim()).to_string())
                            .unwrap_or_default();
                        if !mod_name.is_empty() {
                            scope.locally_defined_names.insert(mod_name.clone());
                        }
                        if !mod_name.is_empty() && ch.child_by_field_name("body").is_some() {
                            mod_stack.push(mod_name);
                            let mut mc = ch.walk();
                            for mch in ch.children(&mut mc) {
                                collect_scope_walk(mch, source, mod_stack, scope);
                            }
                            mod_stack.pop();
                        }
                    }
                    _ => {
                        pending_macro_use = false;
                        collect_scope_walk(ch, source, mod_stack, scope);
                    }
                }
            }
        }
        _ => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                collect_scope_walk(ch, source, mod_stack, scope);
            }
        }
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
    mod_stack: &[String],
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
                if let Some(last_seg) = prefix.last().cloned() {
                    scope
                        .imported_paths
                        .entry(last_seg)
                        .or_default()
                        .push(prefix.clone());
                }
            } else {
                let mut full = prefix.clone();
                full.push(text.to_string());
                scope
                    .imported_paths
                    .entry(text.to_string())
                    .or_default()
                    .push(full);
            }
        }
        "scoped_identifier" => {
            let text = source.get(node.byte_range()).unwrap_or("");
            let mut segs = prefix.clone();
            push_segments(text, &mut segs);
            if let Some(last_seg) = segs.last().cloned() {
                scope
                    .imported_paths
                    .entry(last_seg)
                    .or_default()
                    .push(segs);
            }
        }
        "use_as_clause" => {
            let path_node = node.child_by_field_name("path");
            let alias_node = node.child_by_field_name("alias");
            if let (Some(pn), Some(an)) = (path_node, alias_node) {
                let mut segs = prefix.clone();
                push_segments(source.get(pn.byte_range()).unwrap_or(""), &mut segs);
                let alias = strip_raw_ident(source.get(an.byte_range()).unwrap_or("").trim());
                if !segs.is_empty() && !alias.is_empty() && alias != "_" {
                    scope
                        .imported_paths
                        .entry(alias.to_string())
                        .or_default()
                        .push(segs);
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
            scope.scoped_globs.push((mod_stack.to_vec(), segs));
        }
        "scoped_use_list" => {
            let saved_len = prefix.len();
            if let Some(path_node) = node.child_by_field_name("path") {
                push_segments(source.get(path_node.byte_range()).unwrap_or(""), prefix);
            }
            if let Some(list_node) = node.child_by_field_name("list") {
                collect_use_tree(list_node, source, prefix, mod_stack, scope);
            }
            prefix.truncate(saved_len);
        }
        "use_list" => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.is_named() && ch.kind() != "line_comment" && ch.kind() != "block_comment" {
                    collect_use_tree(ch, source, prefix, mod_stack, scope);
                }
            }
        }
        _ => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.is_named() {
                    collect_use_tree(ch, source, prefix, mod_stack, scope);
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
    /// `[patch]`/`[replace]` targets, `.cargo/config*` `paths`, and deps with files touched in diff).
    pub workspace_crates: HashSet<String>,
    /// Normalized crate names verified as truly pinned external dependencies in the governing
    /// `Cargo.lock` (`registry+...` with 64-hex checksum, or `git+...#<full 40/64-hex commit>`),
    /// excluding all workspace/patched/replaced/vendored/touched deps.
    pub external_crates: HashSet<String>,
    /// R6: Lockfile SHA-256 checksums per normalized crate name in governing `Cargo.lock`.
    pub external_checksums: HashMap<String, HashSet<String>>,
    /// R6: Dep-alias mapping (alias -> canonical normalized package name).
    pub dep_aliases: HashMap<String, String>,
    /// `macro_rules!` definitions collected across the build-graph crates, keyed by canonical name.
    pub workspace_macros: HashMap<String, Vec<WorkspaceMacroDef>>,
    /// Workspace `#[proc_macro]` / `#[proc_macro_attribute]` / `#[proc_macro_derive]` names.
    pub workspace_proc_macros: HashSet<String>,
    /// R2: Per-module summaries `(crate_dir, mod_path)` for non-poisoning glob resolution.
    pub modules: HashMap<(String, Vec<String>), ModuleSummary>,
    /// R2: Normalized workspace crate name -> crate root directory.
    pub crate_name_to_dir: HashMap<String, String>,
    /// R2: File path (relative to `--root`) -> `(crate_dir, mod_path)`.
    pub file_to_mod_key: HashMap<String, (String, Vec<String>)>,
    /// True if workspace enumeration, R12 workspace discovery, or build-graph parsing failed
    /// anywhere (fail closed).
    pub workspace_incomplete: bool,
    /// R21: True if a `.rs` file reached in the crate's build-graph module tree failed to read
    /// (e.g. non-UTF-8 / unreadable / symlink) or failed to parse.
    pub build_graph_unreadable: bool,
    /// True if `.cargo/config*` has any source replacement or could not be read.
    pub has_source_replacement: bool,
    /// R30 / R33: `#[macro_use] extern crate <c>;` declarations found in any target root of
    /// `self.crate_root` (crate-wide macro prelude).
    pub crate_root_macro_use_extern_crates: Vec<String>,
    /// R31: True if `.cargo/config*` sets `rustflags`/`rustdocflags` (or `[env]` rustflags) OR
    /// the package's build script may emit `rustc-cfg` (or config/build script is unreadable).
    pub cfg_test_may_be_enabled: bool,
    /// All package directories indexed into this workspace snapshot (used for O(1) cross-crate
    /// retargeting within the same governing workspace).
    pub(crate) package_dirs: HashSet<String>,
    /// Per-crate `#[macro_use] extern crate` lists collected across the workspace.
    pub(crate) crate_root_macro_use_by_crate: HashMap<String, Vec<String>>,
    /// True if `.cargo/config*` sets any rustflags/rustdocflags.
    pub(crate) cargo_config_sets_rustflags: bool,
    /// Per-crate R31 `may_emit_rustc_cfg` result from `analyze_package_build_script`.
    pub(crate) pkg_build_script_emits_cfg: HashMap<String, bool>,
    /// True if a `.cargo/config*` existed strictly between `crate_root` and `workspace_root`
    /// (prevents sharing this crate's config-specific index with sibling crates).
    pub(crate) has_local_cargo_config: bool,
}

/// R12 / R26: Result of exact Cargo crate + governing workspace discovery.
#[derive(Debug, Clone)]
pub struct CrateWorkspaceInfo {
    pub crate_root: String,
    pub workspace_root: String,
    /// R26: true iff an ancestor `Cargo.toml` with `[package]` was found for the file.
    pub has_package: bool,
    pub undecidable: bool,
}

/// Simple `*` / `?` glob matcher for `[workspace] members` / `exclude`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pat_clean = pattern.trim().trim_start_matches("./").trim_end_matches('/');
    let txt_clean = text.trim().trim_start_matches("./").trim_end_matches('/');
    let p: Vec<char> = pat_clean.chars().collect();
    let t: Vec<char> = txt_clean.chars().collect();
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

fn pattern_has_unsupported_glob(pattern: &str) -> bool {
    pattern.contains('[') || pattern.contains(']') || pattern.contains('{') || pattern.contains('}')
}

fn manifest_join(dir: &str, file: &str) -> String {
    if dir.is_empty() {
        file.to_string()
    } else {
        format!("{dir}/{file}")
    }
}

fn rel_under_dir<'a>(dir: &str, path: &'a str) -> Option<&'a str> {
    if dir.is_empty() {
        Some(path)
    } else if path == dir {
        Some("")
    } else {
        path.strip_prefix(&format!("{dir}/"))
    }
}

fn exclude_matches(excludes: &[&str], rel: &str) -> bool {
    excludes.iter().any(|&e| {
        let ec = e.trim().trim_start_matches("./").trim_end_matches('/');
        !ec.is_empty()
            && (glob_match(ec, rel)
                || rel.starts_with(&format!("{ec}/")))
    })
}

/// Check if a `[workspace]` manifest at `ws_dir` covers `crate_root` under Cargo's rules:
/// its `members` (or path dependencies when `[package]` is also present) cover `crate_root`
/// and `exclude` does not. Returns `Some(true)` if covered, `Some(false)` if not covered,
/// `None` if undecidable (unsupported glob syntax).
fn workspace_covers_crate(
    ws_doc: &toml::Value,
    ws_dir: &str,
    crate_root: &str,
) -> Option<bool> {
    let ws = ws_doc.get("workspace")?.as_table()?;
    let rel = rel_under_dir(ws_dir, crate_root)?;
    let excludes: Vec<&str> = ws
        .get("exclude")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    if excludes.iter().any(|e| pattern_has_unsupported_glob(e)) {
        return None;
    }
    if !rel.is_empty() && exclude_matches(&excludes, rel) {
        return Some(false);
    }
    if rel.is_empty() {
        return Some(true);
    }
    let members: Vec<&str> = ws
        .get("members")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    if members.iter().any(|m| pattern_has_unsupported_glob(m)) {
        return None;
    }
    if members.iter().any(|m| glob_match(m, rel)) {
        return Some(true);
    }
    // Cargo also treats direct path dependencies of a root package/workspace as implicit members
    // unless excluded.
    let mut dep_tables: Vec<&toml::map::Map<String, toml::Value>> = Vec::new();
    for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(t) = ws_doc.get(sec).and_then(|v| v.as_table()) {
            dep_tables.push(t);
        }
    }
    if let Some(t) = ws.get("dependencies").and_then(|v| v.as_table()) {
        dep_tables.push(t);
    }
    for tbl in dep_tables {
        for val in tbl.values() {
            if let Some(p) = val.as_table().and_then(|t| t.get("path")).and_then(|x| x.as_str()) {
                if let Some(resolved) = join_rel(ws_dir, p) {
                    if resolved == crate_root {
                        return Some(true);
                    }
                }
            }
        }
    }
    Some(false)
}

/// R12: Locate the crate root and governing workspace root the way Cargo finds it:
/// 1. Nearest ancestor `Cargo.toml` with `[package]` is `crate_root`.
/// 2. If `package.workspace` is set, resolve that manifest (undecidable if missing/invalid).
/// 3. Else if `<crate_root>/Cargo.toml` itself has `[workspace]`, governing workspace is `crate_root`.
/// 4. Else walk outer ancestors from nearest to root; the nearest `[workspace]` whose `members`
///    cover `crate_root` and whose `exclude` does not is the governing workspace.
/// 5. Otherwise `crate_root` is its own standalone workspace.
pub fn find_crate_and_workspace_roots_exact(
    file_path: &str,
    root: &mut ContextRoot,
) -> CrateWorkspaceInfo {
    let comps: Vec<&str> = file_path.split('/').collect();
    let dir_count = comps.len().saturating_sub(1);
    let mut crate_root: Option<String> = None;
    let mut crate_doc: Option<toml::Value> = None;
    let mut undecidable = false;

    for depth in (0..=dir_count).rev() {
        let dir = if depth == 0 {
            String::new()
        } else {
            comps[..depth].join("/")
        };
        let manifest_path = manifest_join(&dir, "Cargo.toml");
        match root.read_checked(&manifest_path) {
            ReadOutcome::Absent => continue,
            ReadOutcome::Refused => {
                undecidable = true;
                continue;
            }
            ReadOutcome::Text(text) => {
                let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
                    undecidable = true;
                    continue;
                };
                if doc.get("package").and_then(|v| v.as_table()).is_some() {
                    crate_root = Some(dir);
                    crate_doc = Some(doc);
                    break;
                }
            }
        }
    }

    let Some(cr) = crate_root else {
        // Fallback when no `[package]` manifest was found (e.g. virtual root or non-Cargo layout):
        // check nearest ancestor `[workspace]` if any.
        for depth in (0..=dir_count).rev() {
            let dir = if depth == 0 {
                String::new()
            } else {
                comps[..depth].join("/")
            };
            let manifest_path = manifest_join(&dir, "Cargo.toml");
            if let ReadOutcome::Text(text) = root.read_checked(&manifest_path) {
                if let Ok(doc) = toml::from_str::<toml::Value>(&text) {
                    if doc.get("workspace").and_then(|v| v.as_table()).is_some() {
                        return CrateWorkspaceInfo {
                            crate_root: dir.clone(),
                            workspace_root: dir,
                            has_package: false,
                            undecidable,
                        };
                    }
                } else {
                    undecidable = true;
                }
            }
        }
        return CrateWorkspaceInfo {
            crate_root: String::new(),
            workspace_root: String::new(),
            has_package: false,
            undecidable,
        };
    };

    let doc = crate_doc.expect("crate_doc set with crate_root");
    // Step 2: explicit `package.workspace`.
    if let Some(ws_rel) = doc
        .get("package")
        .and_then(|v| v.as_table())
        .and_then(|p| p.get("workspace"))
        .and_then(|w| w.as_str())
    {
        if let Some(ws_dir) = join_rel(&cr, ws_rel) {
            let ws_manifest = manifest_join(&ws_dir, "Cargo.toml");
            if let ReadOutcome::Text(t) = root.read_checked(&ws_manifest) {
                if let Ok(ws_doc) = toml::from_str::<toml::Value>(&t) {
                    if ws_doc.get("workspace").and_then(|v| v.as_table()).is_some() {
                        return CrateWorkspaceInfo {
                            crate_root: cr,
                            workspace_root: ws_dir,
                            has_package: true,
                            undecidable,
                        };
                    }
                }
            }
        }
        return CrateWorkspaceInfo {
            crate_root: cr.clone(),
            workspace_root: cr,
            has_package: true,
            undecidable: true,
        };
    }

    // Step 3: crate's own manifest defines `[workspace]`.
    if doc.get("workspace").and_then(|v| v.as_table()).is_some() {
        return CrateWorkspaceInfo {
            crate_root: cr.clone(),
            workspace_root: cr,
            has_package: true,
            undecidable,
        };
    }

    // Step 4: nearest strictly-outer ancestor `[workspace]` covering `cr` and not excluding it.
    if !cr.is_empty() {
        let cr_comps: Vec<&str> = cr.split('/').collect();
        for depth in (0..cr_comps.len()).rev() {
            let anc = if depth == 0 {
                String::new()
            } else {
                cr_comps[..depth].join("/")
            };
            let mp = manifest_join(&anc, "Cargo.toml");
            match root.read_checked(&mp) {
                ReadOutcome::Absent => continue,
                ReadOutcome::Refused => {
                    undecidable = true;
                    continue;
                }
                ReadOutcome::Text(text) => {
                    let Ok(anc_doc) = toml::from_str::<toml::Value>(&text) else {
                        undecidable = true;
                        continue;
                    };
                    if anc_doc.get("workspace").and_then(|v| v.as_table()).is_none() {
                        continue;
                    }
                    match workspace_covers_crate(&anc_doc, &anc, &cr) {
                        Some(true) => {
                            return CrateWorkspaceInfo {
                                crate_root: cr,
                                workspace_root: anc,
                                has_package: true,
                                undecidable,
                            };
                        }
                        Some(false) => {
                            // Does not cover (or excludes) this crate; keep checking outer ancestors.
                        }
                        None => {
                            undecidable = true;
                        }
                    }
                }
            }
        }
    }

    // Step 5: standalone crate.
    CrateWorkspaceInfo {
        crate_root: cr.clone(),
        workspace_root: cr,
        has_package: true,
        undecidable,
    }
}

/// Locate the crate root and governing workspace root (convenience tuple wrapper over R12).
pub fn find_crate_and_workspace_roots(
    file_path: &str,
    root: &mut ContextRoot,
) -> (String, String) {
    let info = find_crate_and_workspace_roots_exact(file_path, root);
    (info.crate_root, info.workspace_root)
}

/// R25: Validate that target, workspace, and dependency keys in a parsed `Cargo.toml` are in forms
/// the reader models; any unmodeled form (e.g. non-string `path`, non-array `bin`, non-table `lib`,
/// non-string/non-table dependency value) returns `false` so the build graph fails closed.
pub(crate) fn validate_manifest_model(doc: &toml::Value) -> bool {
    let Some(root_tbl) = doc.as_table() else {
        return false;
    };
    if let Some(pkg_val) = root_tbl.get("package") {
        let Some(pkg) = pkg_val.as_table() else {
            return false;
        };
        if let Some(b) = pkg.get("build") {
            if !b.is_bool() && !b.is_str() {
                return false;
            }
        }
        for auto_k in ["autolib", "autobins", "autoexamples", "autotests", "autobenches"] {
            if let Some(v) = pkg.get(auto_k) {
                if !v.is_bool() {
                    return false;
                }
            }
        }
        if let Some(ws_ref) = pkg.get("workspace") {
            if !ws_ref.is_str() {
                return false;
            }
        }
    }
    if let Some(lib_val) = root_tbl.get("lib") {
        let Some(lib) = lib_val.as_table() else {
            return false;
        };
        if let Some(p) = lib.get("path") {
            if !p.is_str() {
                return false;
            }
        }
        if let Some(n) = lib.get("name") {
            if !n.is_str() {
                return false;
            }
        }
    }
    for arr_key in ["bin", "example", "test", "bench"] {
        if let Some(val) = root_tbl.get(arr_key) {
            let Some(arr) = val.as_array() else {
                return false;
            };
            for item in arr {
                let Some(tbl) = item.as_table() else {
                    return false;
                };
                if let Some(p) = tbl.get("path") {
                    if !p.is_str() {
                        return false;
                    }
                }
                if let Some(n) = tbl.get("name") {
                    if !n.is_str() {
                        return false;
                    }
                }
            }
        }
    }
    let check_dep_tbl = |v: &toml::Value| -> bool {
        let Some(tbl) = v.as_table() else {
            return false;
        };
        for dep_val in tbl.values() {
            if dep_val.is_str() {
                continue;
            }
            let Some(dt) = dep_val.as_table() else {
                return false;
            };
            if let Some(p) = dt.get("path") {
                if !p.is_str() {
                    return false;
                }
            }
            if let Some(pkg) = dt.get("package") {
                if !pkg.is_str() {
                    return false;
                }
            }
        }
        true
    };
    for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(v) = root_tbl.get(sec) {
            if !check_dep_tbl(v) {
                return false;
            }
        }
    }
    if let Some(ws_val) = root_tbl.get("workspace") {
        let Some(ws) = ws_val.as_table() else {
            return false;
        };
        for list_k in ["members", "exclude"] {
            if let Some(v) = ws.get(list_k) {
                let Some(arr) = v.as_array() else {
                    return false;
                };
                if !arr.iter().all(|x| x.is_str()) {
                    return false;
                }
            }
        }
        if let Some(v) = ws.get("dependencies") {
            if !check_dep_tbl(v) {
                return false;
            }
        }
    }
    if let Some(target_val) = root_tbl.get("target") {
        let Some(target_tbl) = target_val.as_table() else {
            return false;
        };
        for cfg_val in target_tbl.values() {
            let Some(ct) = cfg_val.as_table() else {
                return false;
            };
            for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(v) = ct.get(sec) {
                    if !check_dep_tbl(v) {
                        return false;
                    }
                }
            }
        }
    }
    if let Some(patch_val) = root_tbl.get("patch") {
        let Some(patch_tbl) = patch_val.as_table() else {
            return false;
        };
        for entries in patch_tbl.values() {
            if !check_dep_tbl(entries) {
                return false;
            }
        }
    }
    if let Some(rep_val) = root_tbl.get("replace") {
        if !check_dep_tbl(rep_val) {
            return false;
        }
    }
    true
}

fn parse_dep_table(
    tbl: &toml::map::Map<String, toml::Value>,
    manifest_dir: &str,
    workspace_crates: &mut HashSet<String>,
    dep_aliases: &mut HashMap<String, String>,
    extra_manifest_dirs: &mut VecDeque<String>,
) -> bool {
    let mut ok = true;
    for (dep_key, dep_val) in tbl {
        let alias = norm_crate_name(dep_key);
        if dep_val.is_str() {
            continue;
        }
        let Some(dt) = dep_val.as_table() else {
            ok = false;
            continue;
        };
        let pkg = dt
            .get("package")
            .and_then(|v| v.as_str())
            .map(norm_crate_name)
            .unwrap_or_else(|| alias.clone());
        if let Some(path_val) = dt.get("path") {
            let Some(p) = path_val.as_str() else {
                ok = false;
                continue;
            };
            workspace_crates.insert(alias);
            workspace_crates.insert(pkg);
            if let Some(resolved) = join_rel(manifest_dir, p) {
                extra_manifest_dirs.push_back(resolved);
            } else {
                ok = false;
            }
        } else if alias != pkg {
            dep_aliases.insert(alias, pkg);
        }
    }
    ok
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

/// True when any directory strictly below `workspace_root` along the path to `crate_root`
/// contains `.cargo/config` or `.cargo/config.toml`.
fn has_cargo_config_below(crate_root: &str, workspace_root: &str, root: &ContextRoot) -> bool {
    if crate_root == workspace_root || crate_root.is_empty() {
        return false;
    }
    let comps: Vec<&str> = crate_root.split('/').collect();
    let ws_depth = if workspace_root.is_empty() {
        0
    } else {
        workspace_root.split('/').count()
    };
    for depth in (ws_depth + 1)..=comps.len() {
        let d = comps[..depth].join("/");
        for name in [".cargo/config.toml", ".cargo/config"] {
            let p = manifest_join(&d, name);
            if root.exists_file_or_dir(&p) {
                return true;
            }
        }
    }
    false
}

/// Inspect `.cargo/config` and `.cargo/config.toml` at every ancestor of `crate_root` and
/// `workspace_root` up to `""`. Returns `(has_source_replacement, config_incomplete, sets_rustflags)`.
/// R13: also collects `paths = [...]` override directories into `extra_path_dirs`.
/// R31: `sets_rustflags` is true if any config sets `rustflags`, `rustdocflags`,
/// `build.rustflags`, `build.rustdocflags`, `target.*.rustflags`, `target.*.rustdocflags`, or
/// `[env]` `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`/`RUSTDOCFLAGS`/`CARGO_TARGET_*_RUSTFLAGS`, or
/// cannot be read/parsed.
fn scan_cargo_configs(
    crate_root: &str,
    workspace_root: &str,
    root: &mut ContextRoot,
    workspace_crates: &mut HashSet<String>,
    extra_path_dirs: &mut VecDeque<String>,
) -> (bool, bool, bool) {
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
    let mut config_incomplete = false;
    let mut sets_rustflags = false;
    for dir in dirs_to_check {
        for cfg_name in [".cargo/config", ".cargo/config.toml"] {
            let path = manifest_join(&dir, cfg_name);
            match root.read_checked(&path) {
                ReadOutcome::Absent => continue,
                ReadOutcome::Refused => return (true, true, true), // fail closed
                ReadOutcome::Text(text) => {
                    let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
                        return (true, true, true); // fail closed on unparseable cargo config
                    };
                    // R31: detect any rustflags / rustdocflags setting in `.cargo/config*`.
                    if doc.get("rustflags").is_some() || doc.get("rustdocflags").is_some() {
                        sets_rustflags = true;
                    }
                    if let Some(build_val) = doc.get("build") {
                        match build_val.as_table() {
                            Some(bt) => {
                                if bt.get("rustflags").is_some()
                                    || bt.get("rustdocflags").is_some()
                                {
                                    sets_rustflags = true;
                                }
                            }
                            None => sets_rustflags = true,
                        }
                    }
                    if let Some(target_val) = doc.get("target") {
                        match target_val.as_table() {
                            Some(tt) => {
                                for entry in tt.values() {
                                    match entry.as_table() {
                                        Some(et) => {
                                            if et.get("rustflags").is_some()
                                                || et.get("rustdocflags").is_some()
                                            {
                                                sets_rustflags = true;
                                            }
                                        }
                                        None => sets_rustflags = true,
                                    }
                                }
                            }
                            None => sets_rustflags = true,
                        }
                    }
                    if let Some(env_tbl) = doc.get("env").and_then(|v| v.as_table()) {
                        for k in env_tbl.keys() {
                            let ku = k.to_ascii_uppercase();
                            if matches!(
                                ku.as_str(),
                                "RUSTFLAGS"
                                    | "CARGO_ENCODED_RUSTFLAGS"
                                    | "RUSTDOCFLAGS"
                                    | "CARGO_ENCODED_RUSTDOCFLAGS"
                                    | "CARGO_BUILD_RUSTFLAGS"
                                    | "CARGO_BUILD_RUSTDOCFLAGS"
                            ) || (ku.starts_with("CARGO_TARGET_") && ku.ends_with("_RUSTFLAGS"))
                            {
                                sets_rustflags = true;
                            }
                        }
                    }
                    if let Some(src_tbl) = doc.get("source").and_then(|v| v.as_table()) {
                        if !src_tbl.is_empty() {
                            // Any [source.*] table (replace-with, directory, local-registry, etc.)
                            has_source_replacement = true;
                        }
                    } else if doc.get("source").is_some() {
                        has_source_replacement = true;
                    }
                    // R13: `paths = [...]` overrides are workspace code.
                    if let Some(paths_val) = doc.get("paths") {
                        if let Some(arr) = paths_val.as_array() {
                            for entry in arr {
                                let Some(p) = entry.as_str() else {
                                    config_incomplete = true;
                                    continue;
                                };
                                // Cargo resolves relative `paths` relative to the config's parent dir
                                // (i.e. `dir`, the parent of `.cargo/`).
                                if let Some(resolved) = join_rel(&dir, p) {
                                    extra_path_dirs.push_back(resolved);
                                } else {
                                    // Escapes root or absolute path -> fail closed (macro_unverified).
                                    config_incomplete = true;
                                    has_source_replacement = true;
                                }
                            }
                        } else {
                            config_incomplete = true;
                            has_source_replacement = true;
                        }
                    }
                    // Also handle [patch] / [replace] if defined in .cargo/config*
                    if let Some(patch_tbl) = doc.get("patch").and_then(|v| v.as_table()) {
                        for (_src, entries) in patch_tbl {
                            if let Some(et) = entries.as_table() {
                                for (k, v) in et {
                                    workspace_crates.insert(norm_crate_name(k));
                                    if let Some(vt) = v.as_table() {
                                        if let Some(p) =
                                            vt.get("package").and_then(|p| p.as_str())
                                        {
                                            workspace_crates.insert(norm_crate_name(p));
                                        }
                                        if let Some(p) = vt.get("path").and_then(|p| p.as_str()) {
                                            if let Some(resolved) = join_rel(&dir, p) {
                                                extra_path_dirs.push_back(resolved);
                                            } else {
                                                config_incomplete = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(rep_tbl) = doc.get("replace").and_then(|v| v.as_table()) {
                        for (spec, v) in rep_tbl {
                            workspace_crates.insert(parse_replace_spec_name(spec));
                            if let Some(p) = v
                                .as_table()
                                .and_then(|t| t.get("path"))
                                .and_then(|p| p.as_str())
                            {
                                if let Some(resolved) = join_rel(&dir, p) {
                                    extra_path_dirs.push_back(resolved);
                                } else {
                                    config_incomplete = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (has_source_replacement, config_incomplete, sets_rustflags)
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
                                    "cfg_attr" => {
                                        // R13 / H7: also inspect #[cfg_attr(..., proc_macro*)]
                                        if collect_cfg_attr_proc_macros(ch, source, out) {
                                            is_proc_macro_fn = true;
                                        }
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

/// R13 / H7: detect `proc_macro`, `proc_macro_attribute`, or `proc_macro_derive(...)` inside
/// `#[cfg_attr(pred, ...)]`. Returns `true` if `proc_macro` or `proc_macro_attribute` is present.
fn collect_cfg_attr_proc_macros(
    attr_item: Node<'_>,
    source: &str,
    out: &mut HashSet<String>,
) -> bool {
    let mut is_proc_fn = false;
    let mut stack = vec![attr_item];
    while let Some(n) = stack.pop() {
        if n.kind() == "token_tree" {
            let mut c = n.walk();
            let children: Vec<Node<'_>> = n
                .children(&mut c)
                .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
                .collect();
            let mut seen_comma = false;
            let mut i = 0;
            while i < children.len() {
                let ch = children[i];
                if ch.kind() == "," {
                    seen_comma = true;
                    i += 1;
                    continue;
                }
                if seen_comma && ch.kind() == "identifier" {
                    let id = strip_raw_ident(source.get(ch.byte_range()).unwrap_or(""));
                    match id {
                        "proc_macro" | "proc_macro_attribute" => {
                            is_proc_fn = true;
                        }
                        "proc_macro_derive" => {
                            if let Some(tt) = children.get(i + 1) {
                                if tt.kind() == "token_tree" {
                                    collect_proc_macro_derive_names(*tt, source, out);
                                }
                            }
                        }
                        "cfg_attr" => {
                            if let Some(tt) = children.get(i + 1) {
                                if tt.kind() == "token_tree"
                                    && collect_cfg_attr_proc_macros(*tt, source, out)
                                {
                                    is_proc_fn = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            return is_proc_fn;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
    is_proc_fn
}

/// Extract explicit target `.rs` paths declared in `[lib]`, `[[bin]]`, `[[test]]`, `[[example]]`,
/// `[[bench]]`, or `package.build` of a Cargo manifest (for R1 build-graph scope).
/// True when `rel_path` exists in the post-image (either added/modified in `parsed` or present
/// under `root` and not deleted by `parsed`). Fails closed (`true`) if `root` hits a symlink or
/// unreadable path so the subsequent `read_checked` marks the scan incomplete.
fn file_exists_in_post(rel_path: &str, parsed: &ParsedDiff, root: &ContextRoot) -> bool {
    if let Some(f) = parsed
        .files
        .iter()
        .find(|f| f.all_names().contains(&rel_path))
    {
        return !f.is_deleted() && f.new_path.as_deref() == Some(rel_path);
    }
    root.exists_file_or_dir(rel_path)
}

/// R21 / R25: Discover all Cargo target roots for a package directory `dir` whose `Cargo.toml`
/// parsed into `doc`. Returns `(path, is_explicit, is_test_target)` tuples, or `None` if the
/// manifest is unmodeled or target discovery hits a symlink, path escape, or unreadable directory
/// (fail closed).
///
/// A target is marked `is_test_target = true` ONLY when it is a `[[test]]` / auto-discovered
/// `tests/` target AND is NOT also a non-test target (`[lib]`, `[[bin]]`, `[[example]]`,
/// `[[bench]]`, `build`).
fn collect_package_target_roots_classified(
    doc: &toml::Value,
    dir: &str,
    parsed: &ParsedDiff,
    root: &ContextRoot,
) -> Option<Vec<(String, bool, bool)>> {
    if !validate_manifest_model(doc) {
        return None;
    }
    let mut non_test: Vec<(String, bool)> = Vec::new();
    let mut non_test_set: HashSet<String> = HashSet::new();
    let mut push_non_test = |p: String, explicit: bool| {
        if non_test_set.insert(p.clone()) {
            non_test.push((p, explicit));
        }
    };
    let mut test_only: Vec<(String, bool)> = Vec::new();
    let mut test_only_set: HashSet<String> = HashSet::new();
    let mut push_test = |p: String, explicit: bool| {
        if test_only_set.insert(p.clone()) {
            test_only.push((p, explicit));
        }
    };

    let pkg = doc.get("package").and_then(|v| v.as_table());
    let pkg_name = pkg.and_then(|p| p.get("name")).and_then(|v| v.as_str());
    let autolib = pkg
        .and_then(|p| p.get("autolib"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let autobins = pkg
        .and_then(|p| p.get("autobins"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let autoexamples = pkg
        .and_then(|p| p.get("autoexamples"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let autotests = pkg
        .and_then(|p| p.get("autotests"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let autobenches = pkg
        .and_then(|p| p.get("autobenches"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    // 1. Build script (`package.build` = string, or default `build.rs` unless `build = false`).
    match pkg.and_then(|p| p.get("build")) {
        Some(toml::Value::Boolean(false)) => {}
        Some(toml::Value::String(s)) => {
            let p = join_rel(dir, s)?;
            push_non_test(p, true);
        }
        _ => {
            let b = manifest_join(dir, "build.rs");
            if file_exists_in_post(&b, parsed, root) {
                push_non_test(b, false);
            }
        }
    }

    // 2. `[lib]`: explicit `path` or default `src/lib.rs` (when `autolib` or `[lib]` present).
    if let Some(lib_path) = doc
        .get("lib")
        .and_then(|v| v.get("path"))
        .and_then(|v| v.as_str())
    {
        let p = join_rel(dir, lib_path)?;
        push_non_test(p, true);
    } else if autolib || doc.get("lib").is_some() {
        let lib_rs = manifest_join(dir, "src/lib.rs");
        if file_exists_in_post(&lib_rs, parsed, root) {
            push_non_test(lib_rs, false);
        }
    }

    // 3. Explicit `[[bin]]`, `[[example]]`, `[[test]]`, `[[bench]]` entries.
    for (arr_key, default_sub, is_test_sec) in [
        ("bin", "src/bin", false),
        ("example", "examples", false),
        ("bench", "benches", false),
        ("test", "tests", true),
    ] {
        if let Some(arr) = doc.get(arr_key).and_then(|v| v.as_array()) {
            for entry in arr {
                let mut add_target = |p: String| {
                    if is_test_sec {
                        push_test(p, true);
                    } else {
                        push_non_test(p, true);
                    }
                };
                if let Some(tp) = entry.get("path").and_then(|v| v.as_str()) {
                    let p = join_rel(dir, tp)?;
                    add_target(p);
                } else if let Some(name) = entry.get("name").and_then(|v| v.as_str()) {
                    let c1 = manifest_join(dir, &format!("{default_sub}/{name}.rs"));
                    if file_exists_in_post(&c1, parsed, root) {
                        add_target(c1);
                    }
                    let c2 = manifest_join(dir, &format!("{default_sub}/{name}/main.rs"));
                    if file_exists_in_post(&c2, parsed, root) {
                        add_target(c2);
                    }
                    if arr_key == "bin" && pkg_name == Some(name) {
                        let c3 = manifest_join(dir, "src/main.rs");
                        if file_exists_in_post(&c3, parsed, root) {
                            add_target(c3);
                        }
                    }
                }
            }
        }
    }

    // Helper: collect newly added auto-discovered targets from `parsed` matching
    // `<sub_rel>/*.rs` or `<sub_rel>/*/main.rs`.
    let collect_diff_auto_targets = |sub_rel: &str, out: &mut Vec<String>| {
        let prefix = format!("{sub_rel}/");
        for f in &parsed.files {
            if f.is_deleted() {
                continue;
            }
            if let Some(np) = f.new_path.as_deref() {
                if let Some(rest) = np.strip_prefix(&prefix) {
                    let is_direct_rs = !rest.contains('/') && rest.ends_with(".rs");
                    let is_sub_main = rest
                        .split_once('/')
                        .is_some_and(|(a, b)| !a.is_empty() && b == "main.rs");
                    if is_direct_rs || is_sub_main {
                        out.push(np.to_string());
                    }
                }
            }
        }
    };

    // 4. Auto-discovered targets (shallow depth <= 2, never recursing into fixture subdirs).
    if autobins {
        let main_rs = manifest_join(dir, "src/main.rs");
        if file_exists_in_post(&main_rs, parsed, root) {
            push_non_test(main_rs, false);
        }
        let bin_dir = manifest_join(dir, "src/bin");
        let mut found = root.list_cargo_target_rs(&bin_dir)?;
        collect_diff_auto_targets(&bin_dir, &mut found);
        for p in found {
            push_non_test(p, false);
        }
    }
    for (enabled, sub_name, is_test_sec) in [
        (autoexamples, "examples", false),
        (autobenches, "benches", false),
        (autotests, "tests", true),
    ] {
        if enabled {
            let sub_rel = manifest_join(dir, sub_name);
            let mut found = root.list_cargo_target_rs(&sub_rel)?;
            collect_diff_auto_targets(&sub_rel, &mut found);
            for p in found {
                if is_test_sec {
                    push_test(p, false);
                } else {
                    push_non_test(p, false);
                }
            }
        }
    }

    let mut out: Vec<(String, bool, bool)> = Vec::new();
    for (p, explicit) in non_test {
        out.push((p, explicit, false));
    }
    for (p, explicit) in test_only {
        if !non_test_set.contains(&p) {
            out.push((p, explicit, true));
        }
    }
    Some(out)
}

/// R21 / R25: Discover all Cargo target roots for a package directory `dir` whose `Cargo.toml`
/// parsed into `doc`. Returns `(path, is_explicit)` pairs, or `None` if unmodeled or unreadable.
fn collect_package_target_roots(
    doc: &toml::Value,
    dir: &str,
    parsed: &ParsedDiff,
    root: &ContextRoot,
) -> Option<Vec<(String, bool)>> {
    Some(
        collect_package_target_roots_classified(doc, dir, parsed, root)?
            .into_iter()
            .map(|(p, exp, _)| (p, exp))
            .collect(),
    )
}

/// Map a `.rs` file path inside `crate_dir` to its Rust module path (e.g. `src/lib.rs` -> `[]`,
/// `src/foo/mod.rs` -> `["foo"]`, `src/foo/bar.rs` -> `["foo", "bar"]`).
fn file_path_to_mod_path(file_path: &str, crate_dir: &str) -> Vec<String> {
    let rel = rel_under_dir(crate_dir, file_path).unwrap_or(file_path);
    let under_src = rel.strip_prefix("src/").unwrap_or(rel);
    if matches!(under_src, "lib.rs" | "main.rs") {
        return Vec::new();
    }
    let stripped = under_src
        .strip_suffix("/mod.rs")
        .or_else(|| under_src.strip_suffix(".rs"))
        .unwrap_or(under_src);
    if stripped.is_empty() {
        Vec::new()
    } else {
        stripped.split('/').map(String::from).collect()
    }
}

/// Extract `#[path = "..."]` / `#[cfg_attr(..., path = "...")]` literal values from an attribute
/// node. Returns `Vec<Option<String>>` where `None` means a `path = ...` attribute whose value is
/// not a plain string literal (unresolved).
fn extract_attr_path_literals(attr_node: Node<'_>, source: &str) -> Vec<Option<String>> {
    let mut out = Vec::new();
    let mut stack = vec![attr_node];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" => continue,
            "attribute" => {
                let mut c = node.walk();
                let children: Vec<Node<'_>> = node.children(&mut c).collect();
                let first_named = children.iter().find(|ch| {
                    ch.is_named() && !matches!(ch.kind(), "line_comment" | "block_comment")
                });
                if let Some(nn) = first_named {
                    let raw = source.get(nn.byte_range()).unwrap_or("");
                    let last = strip_raw_ident(raw.rsplit("::").next().unwrap_or(raw).trim());
                    if last == "path" {
                        let target = children
                            .iter()
                            .position(|ch| ch.kind() == "=")
                            .and_then(|eq_idx| {
                                children[eq_idx + 1..].iter().find(|ch| {
                                    ch.is_named()
                                        && !matches!(ch.kind(), "line_comment" | "block_comment")
                                })
                            })
                            .and_then(|val| plain_rust_string_literal(*val, source));
                        out.push(target);
                        continue;
                    }
                }
                for ch in children.into_iter().rev() {
                    stack.push(ch);
                }
            }
            "token_tree" => {
                let mut c = node.walk();
                let children: Vec<Node<'_>> = node
                    .children(&mut c)
                    .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
                    .collect();
                for i in 0..children.len() {
                    if children[i].kind() == "identifier"
                        && strip_raw_ident(
                            source.get(children[i].byte_range()).unwrap_or("").trim(),
                        ) == "path"
                        && children.get(i + 1).is_some_and(|ch| ch.kind() == "=")
                    {
                        let target = children
                            .get(i + 2)
                            .and_then(|val| plain_rust_string_literal(*val, source));
                        out.push(target);
                    }
                }
                for ch in children.into_iter().rev() {
                    if ch.kind() == "token_tree" {
                        stack.push(ch);
                    }
                }
            }
            _ => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    stack.push(ch);
                }
            }
        }
    }
    out
}

/// R21 / R22: Collect all child files reached from a parsed Rust file via `mod foo;`,
/// `#[path = "..."]`, `#[cfg_attr(..., path = "...")]`, and `include!("...")`, following Cargo's
/// module directory rules and lexical path normalization.
/// Returns `(child_paths, has_unresolved_route)`.
fn collect_rust_module_children(
    root_node: Node<'_>,
    source: &str,
    file_path: &str,
    is_target_root: bool,
    parsed: &ParsedDiff,
    root: &ContextRoot,
) -> (Vec<String>, bool) {
    let (file_dir, fname) = file_path.rsplit_once('/').unwrap_or(("", file_path));
    let initial_mod_dir = if is_target_root
        || matches!(fname, "lib.rs" | "main.rs" | "mod.rs" | "build.rs")
    {
        file_dir.to_string()
    } else if let Some(stem) = fname.strip_suffix(".rs") {
        if file_dir.is_empty() {
            stem.to_string()
        } else {
            format!("{file_dir}/{stem}")
        }
    } else {
        file_dir.to_string()
    };

    let mut targets = Vec::new();
    let mut unresolved = false;

    #[allow(clippy::too_many_arguments)]
    fn walk_container(
        container: Node<'_>,
        source: &str,
        file_dir: &str,
        mod_dir: &str,
        in_inline_mod: bool,
        parsed: &ParsedDiff,
        root: &ContextRoot,
        targets: &mut Vec<String>,
        unresolved: &mut bool,
    ) {
        // Per the Rust Reference, `#[path = "..."]` NOT inside an inline module block resolves
        // relative to `file_dir` (the directory containing the source file); inside an inline
        // `mod { ... }` block it resolves relative to `mod_dir`. Plain `mod foo;` always uses
        // `mod_dir`.
        let path_attr_base = if in_inline_mod { mod_dir } else { file_dir };
        let mut cursor = container.walk();
        let children: Vec<Node<'_>> = container.children(&mut cursor).collect();
        let mut pending_path_attrs: Vec<Option<String>> = Vec::new();

        for child in children {
            match child.kind() {
                "line_comment" | "block_comment" | "macro_definition" => continue,
                "attribute_item" => {
                    pending_path_attrs.extend(extract_attr_path_literals(child, source));
                    // Also check for `include!` inside attributes (e.g. `#[doc = include!(...)]`).
                    walk_expr_for_includes_and_mods(
                        child,
                        source,
                        file_dir,
                        mod_dir,
                        in_inline_mod,
                        parsed,
                        root,
                        targets,
                        unresolved,
                    );
                }
                "inner_attribute_item" => {
                    for p in extract_attr_path_literals(child, source) {
                        if let Some(rel) = p {
                            if let Some(resolved) = join_rel(path_attr_base, &rel) {
                                targets.push(resolved);
                            } else {
                                *unresolved = true;
                            }
                        } else {
                            *unresolved = true;
                        }
                    }
                    walk_expr_for_includes_and_mods(
                        child,
                        source,
                        file_dir,
                        mod_dir,
                        in_inline_mod,
                        parsed,
                        root,
                        targets,
                        unresolved,
                    );
                }
                "mod_item" => {
                    let path_attrs = std::mem::take(&mut pending_path_attrs);
                    let mod_name = child
                        .child_by_field_name("name")
                        .and_then(|n| source.get(n.byte_range()))
                        .map(|s| strip_raw_ident(s.trim()))
                        .unwrap_or("");
                    let body = child.child_by_field_name("body");
                    if let Some(body_node) = body {
                        // Inline `mod name { ... }`
                        if !path_attrs.is_empty() {
                            for p in path_attrs {
                                if let Some(rel) = p {
                                    if let Some(sub_dir) = join_rel(path_attr_base, &rel) {
                                        walk_container(
                                            body_node, source, file_dir, &sub_dir, true, parsed,
                                            root, targets, unresolved,
                                        );
                                    } else {
                                        *unresolved = true;
                                    }
                                } else {
                                    *unresolved = true;
                                }
                            }
                        } else {
                            let sub_dir = if mod_dir.is_empty() {
                                mod_name.to_string()
                            } else {
                                format!("{mod_dir}/{mod_name}")
                            };
                            walk_container(
                                body_node, source, file_dir, &sub_dir, true, parsed, root,
                                targets, unresolved,
                            );
                        }
                    } else if !path_attrs.is_empty() {
                        // External `#[path = "..."] mod name;`
                        for p in path_attrs {
                            if let Some(rel) = p {
                                if let Some(resolved) = join_rel(path_attr_base, &rel) {
                                    targets.push(resolved);
                                } else {
                                    *unresolved = true;
                                }
                            } else {
                                *unresolved = true;
                            }
                        }
                    } else if !mod_name.is_empty() {
                        // External `mod name;` without `#[path]` -> `<mod_dir>/<name>.rs` or
                        // `<mod_dir>/<name>/mod.rs`.
                        let c1 = if mod_dir.is_empty() {
                            format!("{mod_name}.rs")
                        } else {
                            format!("{mod_dir}/{mod_name}.rs")
                        };
                        let c2 = if mod_dir.is_empty() {
                            format!("{mod_name}/mod.rs")
                        } else {
                            format!("{mod_dir}/{mod_name}/mod.rs")
                        };
                        let has_c1 = file_exists_in_post(&c1, parsed, root);
                        let has_c2 = file_exists_in_post(&c2, parsed, root);
                        if has_c1 {
                            targets.push(c1);
                        }
                        if has_c2 {
                            targets.push(c2);
                        }
                        // R29: a `mod x;` in a build-graph file whose target file is missing from
                        // the parent tree makes the build graph incomplete.
                        if !has_c1 && !has_c2 {
                            *unresolved = true;
                        }
                    }
                }
                _ => {
                    // Any non-mod item preceded by `#[path]` (unusual, e.g. macro attr) still
                    // resolves its path targets conservatively.
                    for p in pending_path_attrs.drain(..) {
                        if let Some(rel) = p {
                            if let Some(resolved) = join_rel(path_attr_base, &rel) {
                                targets.push(resolved);
                            } else {
                                *unresolved = true;
                            }
                        } else {
                            *unresolved = true;
                        }
                    }
                    walk_expr_for_includes_and_mods(
                        child,
                        source,
                        file_dir,
                        mod_dir,
                        in_inline_mod,
                        parsed,
                        root,
                        targets,
                        unresolved,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_expr_for_includes_and_mods(
        start: Node<'_>,
        source: &str,
        file_dir: &str,
        mod_dir: &str,
        in_inline_mod: bool,
        parsed: &ParsedDiff,
        root: &ContextRoot,
        targets: &mut Vec<String>,
        unresolved: &mut bool,
    ) {
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
                | "macro_definition" => {
                    continue
                }
                "block" => {
                    walk_container(
                        node,
                        source,
                        file_dir,
                        mod_dir,
                        in_inline_mod,
                        parsed,
                        root,
                        targets,
                        unresolved,
                    );
                }
                "macro_invocation" => {
                    if let Some(mn) = node.child_by_field_name("macro") {
                        let raw = source.get(mn.byte_range()).unwrap_or("");
                        let last = strip_raw_ident(raw.rsplit("::").next().unwrap_or(raw).trim());
                        if last == "include" {
                            let mut c = node.walk();
                            let tt_opt = node.children(&mut c).find(|ch| ch.kind() == "token_tree");
                            let mut resolved_one = false;
                            if let Some(tt) = tt_opt {
                                let mut tc = tt.walk();
                                let inner: Vec<Node<'_>> = tt
                                    .children(&mut tc)
                                    .filter(|ch| {
                                        ch.is_named()
                                            && !matches!(
                                                ch.kind(),
                                                "line_comment" | "block_comment"
                                            )
                                    })
                                    .collect();
                                if inner.len() == 1 {
                                    if let Some(rel) = plain_rust_string_literal(inner[0], source) {
                                        if let Some(resolved) = join_rel(file_dir, &rel) {
                                            targets.push(resolved);
                                            resolved_one = true;
                                        }
                                    }
                                }
                            }
                            if !resolved_one {
                                *unresolved = true;
                            }
                            continue;
                        }
                    }
                    let mut c = node.walk();
                    for ch in node.children(&mut c) {
                        stack.push(ch);
                    }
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

    walk_container(
        root_node,
        source,
        file_dir,
        &initial_mod_dir,
        false,
        parsed,
        root,
        &mut targets,
        &mut unresolved,
    );
    (targets, unresolved)
}

/// True if a `macro_definition` body contains tokens that could emit a nested `macro_rules!` or
/// `macro` definition.
fn macro_def_emits_macro_def(def_node: Node<'_>, source: &str) -> bool {
    let mut stack = Vec::new();
    let mut c = def_node.walk();
    for ch in def_node.children(&mut c) {
        if ch.kind() == "macro_rule" {
            stack.push(ch);
        }
    }
    while let Some(node) = stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => continue,
            "identifier" => {
                let id = strip_raw_ident(source.get(node.byte_range()).unwrap_or("").trim());
                if id == "macro_rules" || id == "macro" {
                    return true;
                }
            }
            _ => {
                let mut nc = node.walk();
                for ch in node.children(&mut nc) {
                    stack.push(ch);
                }
            }
        }
    }
    false
}

/// R2: Extract `ModuleSummary` entries for a Rust file and every inline `mod foo { ... }` inside it.
fn collect_module_summaries(
    root: Node<'_>,
    source: &str,
    crate_dir: &str,
    base_mod: &[String],
    out: &mut HashMap<(String, Vec<String>), ModuleSummary>,
) {
    let mut cur_mod = base_mod.to_vec();
    collect_module_block(root, source, crate_dir, &mut cur_mod, out);
}

fn attr_is_cfg_or_cfg_attr(attr_item: Node<'_>, source: &str) -> bool {
    if let Some(p) = outer_attribute_path(attr_item, source) {
        let last = p.rsplit("::").next().unwrap_or(&p);
        return matches!(last, "cfg" | "cfg_attr");
    }
    false
}

fn collect_module_block(
    container: Node<'_>,
    source: &str,
    crate_dir: &str,
    cur_mod: &mut Vec<String>,
    out: &mut HashMap<(String, Vec<String>), ModuleSummary>,
) {
    let key = (crate_dir.to_string(), cur_mod.clone());
    out.entry(key.clone()).or_default();

    let mut c = container.walk();
    let children: Vec<Node<'_>> = container.children(&mut c).collect();
    let mut pending_macro_use = false;
    let mut pending_cfg = false;
    let mut pending_proc_macro_fn = false;

    for ch in children {
        match ch.kind() {
            "line_comment" | "block_comment" => {}
            "attribute_item" => {
                if let Some(attr_name) = outer_attribute_name(ch, source) {
                    match attr_name.as_str() {
                        "macro_use" => pending_macro_use = true,
                        "cfg" | "cfg_attr" => {
                            pending_cfg = true;
                            if attr_name == "cfg_attr" {
                                let summary = out.entry(key.clone()).or_default();
                                if collect_cfg_attr_proc_macros(
                                    ch,
                                    source,
                                    &mut summary.defined_macros,
                                ) {
                                    pending_proc_macro_fn = true;
                                }
                            }
                        }
                        "proc_macro" | "proc_macro_attribute" => pending_proc_macro_fn = true,
                        "proc_macro_derive" => {
                            let summary = out.entry(key.clone()).or_default();
                            collect_proc_macro_derive_names(
                                ch,
                                source,
                                &mut summary.defined_macros,
                            );
                        }
                        _ => {}
                    }
                }
            }
            "inner_attribute_item" => {
                if attr_is_cfg_or_cfg_attr(ch, source) {
                    out.entry(key.clone()).or_default().is_cfg_gated = true;
                }
            }
            "use_declaration" => {
                let mut tmp = FileImportScope::default();
                if let Some(arg) = ch.child_by_field_name("argument") {
                    collect_use_tree(arg, source, &mut Vec::new(), &[], &mut tmp);
                }
                let summary = out.entry(key.clone()).or_default();
                for (k, v) in tmp.imported_paths {
                    summary.reexports.entry(k).or_default().extend(v);
                }
                for (_, g) in tmp.scoped_globs {
                    summary.globs.push(g);
                }
                pending_macro_use = false;
                pending_cfg = false;
                pending_proc_macro_fn = false;
            }
            "macro_definition" => {
                if let Some(name_node) = ch.child_by_field_name("name") {
                    let name = strip_raw_ident(
                        source.get(name_node.byte_range()).unwrap_or("").trim(),
                    );
                    if !name.is_empty() {
                        out.entry(key.clone())
                            .or_default()
                            .defined_macros
                            .insert(name.to_string());
                    }
                }
                pending_macro_use = false;
                pending_cfg = false;
                pending_proc_macro_fn = false;
            }
            "function_item" => {
                if pending_proc_macro_fn {
                    if let Some(n) = ch.child_by_field_name("name") {
                        let id = strip_raw_ident(
                            source.get(n.byte_range()).unwrap_or("").trim(),
                        );
                        if !id.is_empty() {
                            out.entry(key.clone())
                                .or_default()
                                .defined_macros
                                .insert(id.to_string());
                        }
                    }
                }
                pending_macro_use = false;
                pending_cfg = false;
                pending_proc_macro_fn = false;
            }
            "extern_crate_declaration" => {
                if pending_macro_use {
                    out.entry(key.clone()).or_default().has_macro_use = true;
                }
                pending_macro_use = false;
                pending_cfg = false;
                pending_proc_macro_fn = false;
            }
            "mod_item" => {
                if pending_macro_use {
                    out.entry(key.clone()).or_default().has_macro_use = true;
                }
                let mod_name = ch
                    .child_by_field_name("name")
                    .and_then(|n| source.get(n.byte_range()))
                    .map(|s| strip_raw_ident(s.trim()).to_string())
                    .unwrap_or_default();
                let is_cfg = pending_cfg;
                pending_macro_use = false;
                pending_cfg = false;
                pending_proc_macro_fn = false;
                if !mod_name.is_empty() {
                    cur_mod.push(mod_name);
                    let child_key = (crate_dir.to_string(), cur_mod.clone());
                    if is_cfg {
                        out.entry(child_key).or_default().is_cfg_gated = true;
                    }
                    if let Some(body) = ch.child_by_field_name("body") {
                        collect_module_block(body, source, crate_dir, cur_mod, out);
                    }
                    cur_mod.pop();
                }
            }
            "macro_invocation" | "expression_statement" => {
                let mac_node = if ch.kind() == "macro_invocation" {
                    Some(ch)
                } else {
                    let mut ec = ch.walk();
                    let found = ch.children(&mut ec).find(|n| n.kind() == "macro_invocation");
                    found
                };
                if let Some(m) = mac_node {
                    if let Some(mn) = m.child_by_field_name("macro") {
                        let raw = source.get(mn.byte_range()).unwrap_or("").trim();
                        let last = strip_raw_ident(raw.rsplit("::").next().unwrap_or(raw));
                        let summary = out.entry(key.clone()).or_default();
                        if last == "include" {
                            summary.has_include = true;
                        } else if !raw.is_empty() {
                            summary.item_macros.push(raw.to_string());
                        }
                    }
                }
                pending_macro_use = false;
                pending_cfg = false;
                pending_proc_macro_fn = false;
            }
            _ => {
                pending_macro_use = false;
                pending_cfg = false;
                pending_proc_macro_fn = false;
            }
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
    /// Implements R1 (build-graph scope), R2 (module summaries for glob resolution), R6 (lockfile
    /// checksum tracking), R12 (exact Cargo governing workspace), and R13 (`.cargo/config*` paths).
    pub fn build(
        file_path: &str,
        parsed: &ParsedDiff,
        root: &mut ContextRoot,
        deadline: &Deadline,
    ) -> Self {
        let info = find_crate_and_workspace_roots_exact(file_path, root);
        let crate_root = info.crate_root;
        let workspace_root = info.workspace_root;
        // R26: a touched `.rs` file with no ancestor `Cargo.toml` `[package]` gives `macro_unverified`.
        let mut workspace_incomplete = info.undecidable || (!file_path.is_empty() && !info.has_package);

        let mut workspace_crates: HashSet<String> = HashSet::new();
        let mut crate_name_to_dir: HashMap<String, String> = HashMap::new();
        let mut dep_aliases: HashMap<String, String> = HashMap::new();
        let mut extra_path_dirs: VecDeque<String> = VecDeque::new();

        // 1. Check .cargo/config and .cargo/config.toml for source replacements, R13 `paths`,
        //    and R31 `rustflags` / `rustdocflags`.
        let (has_source_replacement, config_incomplete, config_sets_rustflags) = scan_cargo_configs(
            &crate_root,
            &workspace_root,
            root,
            &mut workspace_crates,
            &mut extra_path_dirs,
        );
        if config_incomplete {
            workspace_incomplete = true;
        }
        let mut cfg_test_may_be_enabled = config_sets_rustflags;

        // 2. Discover and parse build-graph Cargo.toml manifests (R1 + R12 + R13).
        let mut visited_manifests: HashSet<String> = HashSet::new();
        let mut package_dirs: HashSet<String> = HashSet::new();
        let mut package_docs: HashMap<String, toml::Value> = HashMap::new();
        let mut workspace_excludes: Vec<(String, Vec<String>)> = Vec::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        queue.push_back(workspace_root.clone());
        if crate_root != workspace_root {
            queue.push_back(crate_root.clone());
        }
        while let Some(p) = extra_path_dirs.pop_front() {
            queue.push_back(p);
        }
        let all_manifests_opt = root.list_files_with_ext("", "Cargo.toml", 512);
        let all_manifests: Vec<String> = match all_manifests_opt {
            Some(list) => list
                .into_iter()
                .filter(|p| p == "Cargo.toml" || p.ends_with("/Cargo.toml"))
                .collect(),
            None => {
                workspace_incomplete = true;
                Vec::new()
            }
        };
        let all_manifest_dirs: HashSet<String> = all_manifests
            .iter()
            .map(|m| m.strip_suffix("/Cargo.toml").unwrap_or("").to_string())
            .collect();

        while let Some(dir) = queue.pop_front() {
            if !visited_manifests.insert(dir.clone()) {
                continue;
            }
            let manifest_path = manifest_join(&dir, "Cargo.toml");
            let text = match root.read_checked(&manifest_path) {
                ReadOutcome::Text(t) => t,
                ReadOutcome::Absent => {
                    // If this directory was explicitly queued as a member/path-dep/override (not
                    // just a repo with no Cargo.toml at all), missing manifest fails closed (R1).
                    if !all_manifests.is_empty() {
                        workspace_incomplete = true;
                    }
                    continue;
                }
                ReadOutcome::Refused => {
                    workspace_incomplete = true;
                    continue;
                }
            };
            let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
                workspace_incomplete = true;
                if dir == crate_root {
                    cfg_test_may_be_enabled = true;
                }
                continue;
            };
            // R25: unmodeled target or dependency keys make the build graph incomplete.
            if !validate_manifest_model(&doc) {
                workspace_incomplete = true;
                if dir == crate_root {
                    cfg_test_may_be_enabled = true;
                }
            }
            if let Some(pkg) = doc.get("package").and_then(|v| v.as_table()) {
                package_dirs.insert(dir.clone());
                package_docs.insert(dir.clone(), doc.clone());
                if let Some(name) = pkg.get("name").and_then(|v| v.as_str()) {
                    let norm = norm_crate_name(name);
                    workspace_crates.insert(norm.clone());
                    crate_name_to_dir.insert(norm, dir.clone());
                }
            }
            if let Some(lib) = doc.get("lib").and_then(|v| v.as_table()) {
                if let Some(name) = lib.get("name").and_then(|v| v.as_str()) {
                    let norm = norm_crate_name(name);
                    workspace_crates.insert(norm.clone());
                    crate_name_to_dir.insert(norm, dir.clone());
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
                if !excludes.is_empty() {
                    workspace_excludes.push((
                        dir.clone(),
                        excludes.iter().map(|s| (*s).to_string()).collect(),
                    ));
                }
                if members.iter().any(|m| pattern_has_unsupported_glob(m))
                    || excludes.iter().any(|e| pattern_has_unsupported_glob(e))
                {
                    workspace_incomplete = true;
                }
                for m in &members {
                    if !m.contains('*') && !m.contains('?') {
                        if let Some(rel) = join_rel(&dir, m) {
                            let rel_to_ws = rel_under_dir(&dir, &rel).unwrap_or(&rel);
                            if !exclude_matches(&excludes, rel_to_ws) {
                                queue.push_back(rel);
                            }
                        } else {
                            workspace_incomplete = true;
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
                            if glob_match(m, rel_to_ws) && !exclude_matches(&excludes, rel_to_ws) {
                                queue.push_back(cand_dir.to_string());
                            }
                        }
                    }
                }
                if let Some(ws_deps) = ws.get("dependencies").and_then(|v| v.as_table()) {
                    if !parse_dep_table(
                        ws_deps,
                        &dir,
                        &mut workspace_crates,
                        &mut dep_aliases,
                        &mut queue,
                    ) {
                        workspace_incomplete = true;
                    }
                }
            }
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(tbl) = doc.get(section).and_then(|v| v.as_table()) {
                    if !parse_dep_table(
                        tbl,
                        &dir,
                        &mut workspace_crates,
                        &mut dep_aliases,
                        &mut queue,
                    ) {
                        workspace_incomplete = true;
                    }
                }
            }
            if let Some(target_tbl) = doc.get("target").and_then(|v| v.as_table()) {
                for target_cfg in target_tbl.values() {
                    if let Some(tt) = target_cfg.as_table() {
                        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                            if let Some(tbl) = tt.get(section).and_then(|v| v.as_table()) {
                                if !parse_dep_table(
                                    tbl,
                                    &dir,
                                    &mut workspace_crates,
                                    &mut dep_aliases,
                                    &mut queue,
                                ) {
                                    workspace_incomplete = true;
                                }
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
                                    } else {
                                        workspace_incomplete = true;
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
                        } else {
                            workspace_incomplete = true;
                        }
                    }
                }
            }
        }
        if package_dirs.is_empty() && all_manifests.is_empty() {
            package_dirs.insert(crate_root.clone());
        }
        // R31: compute per-package `may_emit_rustc_cfg` across indexed workspace packages so
        // sibling crates in the same workspace can retarget this index in O(1).
        let mut pkg_build_script_emits_cfg: HashMap<String, bool> = HashMap::new();
        for (pkg_dir, pkg_doc) in &package_docs {
            let bs = analyze_package_build_script(pkg_dir, pkg_doc, parsed, root, deadline);
            pkg_build_script_emits_cfg.insert(pkg_dir.clone(), bs.may_emit_rustc_cfg);
        }
        if let Some(&emits) = pkg_build_script_emits_cfg.get(&crate_root) {
            if emits {
                cfg_test_may_be_enabled = true;
            }
        } else if !all_manifests.is_empty() {
            cfg_test_may_be_enabled = true;
        }
        let has_local_cargo_config = has_cargo_config_below(&crate_root, &workspace_root, root);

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
        let mut external_checksums: HashMap<String, HashSet<String>> = HashMap::new();
        let lock_path = manifest_join(&workspace_root, "Cargo.lock");
        if !has_source_replacement && !lockfile_touched_in_diff && !info.undecidable {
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
                            if is_valid_registry_entry(source, checksum) {
                                pinned_candidates.insert(norm_name.clone());
                                if let Some(ck) = checksum {
                                    external_checksums
                                        .entry(norm_name)
                                        .or_default()
                                        .insert(ck.to_ascii_lowercase());
                                }
                            } else if is_valid_git_entry(source) {
                                pinned_candidates.insert(norm_name.clone());
                                // Git deps have no registry checksum; insert empty sentinel so
                                // they never match EXTERNAL_MACROS_NOREAD.
                                external_checksums.entry(norm_name).or_default().insert(String::new());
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

        // 5. R1: Collect workspace macro_rules!, #[proc_macro*], and R2 ModuleSummaries ONLY from
        // crates in the governing workspace's build graph + files reached by literal routes.
        let mut workspace_macros: HashMap<String, Vec<WorkspaceMacroDef>> = HashMap::new();
        let mut workspace_proc_macros: HashSet<String> = HashSet::new();
        let mut modules: HashMap<(String, Vec<String>), ModuleSummary> = HashMap::new();
        let mut file_to_mod_key: HashMap<String, (String, Vec<String>)> = HashMap::new();

        // Helper: find the nearest ancestor Cargo.toml directory for a file path.
        let nearest_manifest_dir = |p: &str| -> Option<String> {
            let comps: Vec<&str> = p.split('/').collect();
            for depth in (0..comps.len()).rev() {
                let d = if depth == 0 {
                    String::new()
                } else {
                    comps[..depth].join("/")
                };
                if all_manifest_dirs.contains(&d) {
                    return Some(d);
                }
            }
            None
        };

        let mut rs_queue: VecDeque<(String, String, bool)> = VecDeque::new(); // (owner_crate_dir, rs_path, is_target_root)
        let mut seen_rs: HashSet<String> = HashSet::new();
        let mut build_graph_unreadable = false;
        let mut crate_root_macro_use_by_crate: HashMap<String, Vec<String>> = HashMap::new();

        let mut sorted_pkg_dirs: Vec<String> = package_dirs.iter().cloned().collect();
        sorted_pkg_dirs.sort();
        if all_manifests.is_empty() {
            // Non-Cargo minimal repo (no Cargo.toml anywhere): enumerate all `.rs` files under root.
            match root.list_files_with_ext("", ".rs", 4096) {
                Some(files) => {
                    for rs in files {
                        if seen_rs.insert(rs.clone()) {
                            rs_queue.push_back((crate_root.clone(), rs, true));
                        }
                    }
                }
                None => workspace_incomplete = true,
            }
        } else {
            // R21: each build-graph crate contributes ONLY the files reached from its Cargo target
            // roots (auto-discovered and explicit), following `mod`, `#[path]`, and `include!`.
            for pkg_dir in &sorted_pkg_dirs {
                let Some(doc) = package_docs.get(pkg_dir) else {
                    workspace_incomplete = true;
                    continue;
                };
                match collect_package_target_roots(doc, pkg_dir, parsed, root) {
                    Some(target_roots) => {
                        for (rs, is_explicit) in target_roots {
                            if !is_explicit {
                                if let Some(owner) = nearest_manifest_dir(&rs) {
                                    if owner != *pkg_dir {
                                        continue;
                                    }
                                }
                                let excluded = workspace_excludes.iter().any(|(ws_d, excls)| {
                                    rel_under_dir(ws_d, &rs).is_some_and(|rel| {
                                        let refs: Vec<&str> =
                                            excls.iter().map(String::as_str).collect();
                                        exclude_matches(&refs, rel)
                                    })
                                });
                                if excluded {
                                    continue;
                                }
                            }
                            if seen_rs.insert(rs.clone()) {
                                rs_queue.push_back((pkg_dir.clone(), rs, true));
                            }
                        }
                    }
                    None => {
                        workspace_incomplete = true;
                        build_graph_unreadable = true;
                    }
                }
            }
        }
        // Always include the target file being verified if it is a `.rs` file in the diff.
        if !file_path.is_empty() && classify_path(file_path) == FileClass::Code(Lang::Rust) {
            let owner = if all_manifest_dirs.is_empty() {
                crate_root.clone()
            } else {
                nearest_manifest_dir(file_path).unwrap_or_else(|| crate_root.clone())
            };
            if seen_rs.insert(file_path.to_string()) {
                rs_queue.push_back((owner, file_path.to_string(), false));
            }
        }

        // BFS over build-graph target roots + files reached via `mod`, `#[path]`, and `include!`.
        while let Some((owner_dir, rs, is_target_root)) = rs_queue.pop_front() {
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
                    ReadOutcome::Refused => {
                        workspace_incomplete = true;
                        build_graph_unreadable = true;
                        continue;
                    }
                    ReadOutcome::Absent => {
                        workspace_incomplete = true;
                        continue;
                    }
                },
            };
            let Ok(tree) = parse_tree(Lang::Rust, &text, deadline) else {
                workspace_incomplete = true;
                build_graph_unreadable = true;
                continue;
            };
            let troot = tree.root_node();
            if troot.has_error() && error_node_mentions_macro(troot, &text) {
                workspace_incomplete = true;
            }

            // R21: enqueue files reached via `mod`, `#[path]`, and `include!` from this file.
            let (route_targets, has_unresolved_route) =
                collect_rust_module_children(troot, &text, &rs, is_target_root, parsed, root);
            if has_unresolved_route {
                workspace_incomplete = true;
            }
            for tgt in route_targets {
                if seen_rs.insert(tgt.clone()) {
                    rs_queue.push_back((owner_dir.clone(), tgt, false));
                }
            }

            // R2: record module summaries for this file and inline mods.
            let mod_path = file_path_to_mod_path(&rs, &owner_dir);
            file_to_mod_key.insert(rs.clone(), (owner_dir.clone(), mod_path.clone()));
            collect_module_summaries(troot, &text, &owner_dir, &mod_path, &mut modules);

            // R30 / R33: collect crate-root `#[macro_use] extern crate <c>;` bindings even when the
            // target root contains no `macro_rules!` or `proc_macro` definitions.
            let need_imports = is_target_root
                || text.contains("macro_rules")
                || text.contains("proc_macro")
                || text.contains("macro_use");
            if !need_imports {
                continue;
            }
            let file_imports = FileImportScope::from_tree(troot, &text);
            if is_target_root && !file_imports.macro_use_extern_crates.is_empty() {
                let entry = crate_root_macro_use_by_crate
                    .entry(owner_dir.clone())
                    .or_default();
                for c in &file_imports.macro_use_extern_crates {
                    if !entry.contains(c) {
                        entry.push(c.clone());
                    }
                }
            }
            if !text.contains("macro_rules") && !text.contains("proc_macro") {
                continue;
            }
            collect_proc_macros_from_tree(troot, &text, &mut workspace_proc_macros);

            // Collect every `macro_definition` in this file.
            let mut stack = vec![troot];
            while let Some(node) = stack.pop() {
                match node.kind() {
                    "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => {
                        continue
                    }
                    "macro_definition" => {
                        if let Some(name_node) = node.child_by_field_name("name") {
                            let name = strip_raw_ident(
                                text.get(name_node.byte_range()).unwrap_or("").trim(),
                            );
                            if !name.is_empty() {
                                let has_route = macro_def_has_route(node, &text);
                                let emits_macro_def = macro_def_emits_macro_def(node, &text);
                                let hazards = collect_macro_def_hazards(node, &text);
                                let nested_calls = collect_macro_def_nested_calls(node, &text);
                                workspace_macros
                                    .entry(name.to_string())
                                    .or_default()
                                    .push(WorkspaceMacroDef {
                                        file: rs.clone(),
                                        has_route,
                                        emits_macro_def,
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

        // Finalize R2 / R2a `has_unscanned_item_macro` on each module summary now that
        // `workspace_macros` and crate-root `#[macro_use] extern crate` are populated.
        for ((mod_crate_dir, _), summary) in modules.iter_mut() {
            let crate_has_macro_use_extern = crate_root_macro_use_by_crate
                .get(mod_crate_dir)
                .is_some_and(|v| !v.is_empty());
            for item_mac in &summary.item_macros {
                let (leading, segs) = split_rust_path(item_mac);
                let last = segs.last().map(String::as_str).unwrap_or("");
                if matches!(last, "include" | "include_str" | "include_bytes") {
                    summary.has_unscanned_item_macro = true;
                    break;
                }
                // R2a: item-position std/core macro (other than include*) does NOT poison a glob
                // source ONLY when it resolves to std under R9 (no shadowing `use`, workspace def,
                // or crate-root `#[macro_use] extern crate`).
                let resolves_to_std = is_safe_stdlib_macro(item_mac)
                    && if leading && segs.len() >= 2 && matches!(segs[0].as_str(), "std" | "core" | "alloc") {
                        true
                    } else if segs.len() >= 2 && matches!(segs[0].as_str(), "std" | "core" | "alloc") {
                        !summary.reexports.contains_key(&segs[0])
                            && !summary.defined_macros.contains(&segs[0])
                            && !workspace_crates.contains(&segs[0])
                    } else if segs.len() == 1 {
                        !crate_has_macro_use_extern
                            && !workspace_macros.contains_key(last)
                            && !workspace_proc_macros.contains(last)
                            && !summary.defined_macros.contains(last)
                            && match summary.reexports.get(last) {
                                None => true,
                                Some(paths) => !paths.is_empty()
                                    && paths.iter().all(|rp| {
                                        rp.first().is_some_and(|r| {
                                            matches!(r.as_str(), "std" | "core" | "alloc")
                                        }) && is_safe_stdlib_macro(&rp.join("::"))
                                    }),
                            }
                    } else {
                        false
                    };
                if resolves_to_std {
                    continue;
                }
                // Scanned workspace macro whose body emits no macro definitions (following R9 alias).
                let target_ws_name: Option<&str> = if segs.len() == 1 {
                    match summary.reexports.get(last) {
                        Some(paths) if paths.len() == 1 => {
                            let rp = &paths[0];
                            let orig = rp.last().map(String::as_str).unwrap_or("");
                            if workspace_proc_macros.contains(orig) {
                                None
                            } else {
                                Some(orig)
                            }
                        }
                        Some(_) => None,
                        None => Some(last),
                    }
                } else {
                    Some(last)
                };
                if let Some(ws_name) = target_ws_name {
                    if !workspace_proc_macros.contains(ws_name) {
                        if let Some(defs) = workspace_macros.get(ws_name) {
                            if !defs.is_empty()
                                && defs.iter().all(|d| !d.emits_macro_def && !d.has_route)
                            {
                                continue;
                            }
                        }
                    }
                }
                summary.has_unscanned_item_macro = true;
                break;
            }
        }

        let crate_root_macro_use_extern_crates = crate_root_macro_use_by_crate
            .get(&crate_root)
            .cloned()
            .unwrap_or_default();

        WorkspaceMacroIndex {
            crate_root,
            workspace_root,
            workspace_crates,
            external_crates,
            external_checksums,
            dep_aliases,
            workspace_macros,
            workspace_proc_macros,
            modules,
            crate_name_to_dir,
            file_to_mod_key,
            workspace_incomplete,
            build_graph_unreadable,
            has_source_replacement,
            crate_root_macro_use_extern_crates,
            cfg_test_may_be_enabled,
            package_dirs,
            crate_root_macro_use_by_crate,
            cargo_config_sets_rustflags: config_sets_rustflags,
            pkg_build_script_emits_cfg,
            has_local_cargo_config,
        }
    }

    /// Reuse an already-built `WorkspaceMacroIndex` from `ws_cache` for another crate in the same
    /// governing workspace (O(1) instead of re-parsing the whole workspace per crate), falling back
    /// to [`WorkspaceMacroIndex::build`] when no compatible workspace index is cached or when the
    /// crate has its own `.cargo/config*`.
    pub fn ensure_cached(
        ws_cache: &mut HashMap<String, WorkspaceMacroIndex>,
        file_path: &str,
        parsed: &ParsedDiff,
        root: &mut ContextRoot,
        deadline: &Deadline,
    ) -> String {
        let info = find_crate_and_workspace_roots_exact(file_path, root);
        let cr = info.crate_root.clone();
        if ws_cache.contains_key(&cr) {
            return cr;
        }
        if info.has_package
            && !info.undecidable
            && !has_cargo_config_below(&cr, &info.workspace_root, root)
        {
            if let Some(retargeted) = ws_cache.values().find_map(|existing| {
                if existing.workspace_root == info.workspace_root
                    && !existing.has_local_cargo_config
                    && existing.package_dirs.contains(&cr)
                {
                    let mut view = existing.clone();
                    view.crate_root = cr.clone();
                    view.crate_root_macro_use_extern_crates = existing
                        .crate_root_macro_use_by_crate
                        .get(&cr)
                        .cloned()
                        .unwrap_or_default();
                    view.cfg_test_may_be_enabled = existing.cargo_config_sets_rustflags
                        || existing
                            .pkg_build_script_emits_cfg
                            .get(&cr)
                            .copied()
                            .unwrap_or(true);
                    Some(view)
                } else {
                    None
                }
            }) {
                ws_cache.insert(cr.clone(), retargeted);
                return cr;
            }
        }
        let idx = WorkspaceMacroIndex::build(file_path, parsed, root, deadline);
        ws_cache.insert(cr.clone(), idx);
        cr
    }

    /// R6: True when `full_path` (resolved through `file_scope` aliases) names a pinned external
    /// macro on [`EXTERNAL_MACROS_NOREAD`] whose `Cargo.lock` checksum(s) all match the audited
    /// entry.
    pub fn is_noread_external_macro(
        &self,
        full_path: &str,
        file_scope: &FileImportScope,
    ) -> bool {
        let (_, segs) = split_rust_path(full_path);
        let Some((crate_name, mac_name)) =
            self.resolve_external_crate_and_item(&segs, file_scope)
        else {
            return false;
        };
        let canonical_crate = self
            .dep_aliases
            .get(&crate_name)
            .map(String::as_str)
            .unwrap_or(crate_name.as_str());
        if !self.external_crates.contains(&crate_name)
            && !self.external_crates.contains(canonical_crate)
        {
            return false;
        }
        let Some(checksums) = self.external_checksums.get(canonical_crate) else {
            return false;
        };
        if checksums.is_empty() {
            return false;
        }
        checksums.iter().all(|ck| {
            !ck.is_empty()
                && EXTERNAL_MACROS_NOREAD.iter().any(|&(c, m, hash)| {
                    c == canonical_crate && m == mac_name && hash.eq_ignore_ascii_case(ck)
                })
        })
    }

    /// Resolve `(crate_name, original_item_name)` for an external macro invocation, following R9
    /// `use` aliases.
    fn resolve_external_crate_and_item(
        &self,
        segs: &[String],
        file_scope: &FileImportScope,
    ) -> Option<(String, String)> {
        if segs.len() >= 2 {
            let first = &segs[0];
            let item = segs.last()?.clone();
            if self.external_crates.contains(first) {
                return Some((first.clone(), item));
            }
            if let Some(paths) = file_scope.imported_paths.get(first) {
                if paths.len() == 1 {
                    let root_seg = paths[0].first()?;
                    if self.external_crates.contains(root_seg) {
                        return Some((root_seg.clone(), item));
                    }
                }
            }
            return None;
        }
        let name = segs.first()?;
        if let Some(paths) = file_scope.imported_paths.get(name) {
            if paths.len() == 1 && paths[0].len() >= 2 {
                let root_seg = paths[0].first()?;
                let orig_item = paths[0].last()?;
                if self.external_crates.contains(root_seg) {
                    return Some((root_seg.clone(), orig_item.clone()));
                }
            }
        }
        None
    }

    /// R2: Resolve a single-segment `name` across every glob import in `file_scope` (at
    /// `calling_file` / `enclosing_mod`).
    pub fn resolve_name_through_globs(
        &self,
        calling_file: &str,
        enclosing_mod: &[String],
        file_scope: &FileImportScope,
        name: &str,
    ) -> GlobOutcome {
        if file_scope.has_workspace_macro_use {
            return GlobOutcome::Unverified;
        }
        for ext_crate in file_scope
            .macro_use_extern_crates
            .iter()
            .chain(self.crate_root_macro_use_extern_crates.iter())
        {
            if !self.external_crates.contains(ext_crate) {
                return GlobOutcome::Unverified;
            }
        }
        let base_key = self
            .file_to_mod_key
            .get(calling_file)
            .cloned()
            .unwrap_or_else(|| {
                (
                    self.crate_root.clone(),
                    file_path_to_mod_path(calling_file, &self.crate_root),
                )
            });

        let mut saw_external_glob = false;
        let mut saw_shadow = false;
        for (glob_inline_mod, glob_segs) in &file_scope.scoped_globs {
            // Only globs visible from `enclosing_mod` (in the same inline mod or an ancestor mod).
            if !enclosing_mod.starts_with(glob_inline_mod.as_slice()) {
                continue;
            }
            let Some(first) = glob_segs.first().map(String::as_str) else {
                return GlobOutcome::Unverified;
            };
            if matches!(first, "std" | "core" | "alloc") {
                continue;
            }
            if self.external_crates.contains(first) {
                saw_external_glob = true;
                continue;
            }
            // Workspace / relative glob: resolve target module and walk transitively.
            let mut caller_mod = base_key.1.clone();
            caller_mod.extend(glob_inline_mod.iter().cloned());
            let mut visited: HashSet<(String, Vec<String>)> = HashSet::new();
            match self.check_glob_target(&base_key.0, &caller_mod, glob_segs, name, &mut visited) {
                GlobOutcome::Clean => {}
                GlobOutcome::External => saw_external_glob = true,
                GlobOutcome::WorkspaceShadow => saw_shadow = true,
                GlobOutcome::Unverified => return GlobOutcome::Unverified,
            }
        }
        if saw_shadow {
            return GlobOutcome::WorkspaceShadow;
        }
        if saw_external_glob {
            GlobOutcome::External
        } else {
            GlobOutcome::Clean
        }
    }

    fn resolve_mod_target(
        &self,
        caller_crate: &str,
        caller_mod: &[String],
        segs: &[String],
    ) -> Option<(String, Vec<String>)> {
        let first = segs.first()?.as_str();
        match first {
            "crate" => Some((caller_crate.to_string(), segs[1..].to_vec())),
            "self" => {
                let mut m = caller_mod.to_vec();
                m.extend(segs[1..].iter().cloned());
                Some((caller_crate.to_string(), m))
            }
            "super" => {
                let mut m = caller_mod.to_vec();
                let mut i = 0;
                while i < segs.len() && segs[i] == "super" {
                    m.pop()?;
                    i += 1;
                }
                m.extend(segs[i..].iter().cloned());
                Some((caller_crate.to_string(), m))
            }
            _ => {
                if let Some(cdir) = self.crate_name_to_dir.get(first) {
                    return Some((cdir.clone(), segs[1..].to_vec()));
                }
                // Relative submodule path inside `caller_mod`.
                let mut m = caller_mod.to_vec();
                m.extend(segs.iter().cloned());
                let key = (caller_crate.to_string(), m);
                if self.modules.contains_key(&key) {
                    return Some(key);
                }
                // Crate-root module path (2015 style or root-level `mod`).
                let root_key = (caller_crate.to_string(), segs.to_vec());
                if self.modules.contains_key(&root_key) {
                    return Some(root_key);
                }
                None
            }
        }
    }

    fn check_glob_target(
        &self,
        caller_crate: &str,
        caller_mod: &[String],
        glob_segs: &[String],
        name: &str,
        visited: &mut HashSet<(String, Vec<String>)>,
    ) -> GlobOutcome {
        let Some(first) = glob_segs.first().map(String::as_str) else {
            return GlobOutcome::Unverified;
        };
        if matches!(first, "std" | "core" | "alloc") {
            return GlobOutcome::Clean;
        }
        if self.external_crates.contains(first) {
            return GlobOutcome::External;
        }
        let Some(target_key) = self.resolve_mod_target(caller_crate, caller_mod, glob_segs) else {
            return GlobOutcome::Unverified;
        };
        if !visited.insert(target_key.clone()) {
            return GlobOutcome::Clean;
        }
        let Some(summary) = self.modules.get(&target_key) else {
            return GlobOutcome::Unverified;
        };
        if summary.is_cfg_gated
            || summary.has_macro_use
            || summary.has_include
            || summary.has_unscanned_item_macro
        {
            return GlobOutcome::Unverified;
        }
        if summary.defined_macros.contains(name) {
            return GlobOutcome::WorkspaceShadow;
        }
        if let Some(reexport_paths) = summary.reexports.get(name) {
            for rp in reexport_paths {
                let first_seg = rp.first().map(String::as_str).unwrap_or("");
                let orig_item = rp.last().map(String::as_str).unwrap_or("");
                if matches!(first_seg, "std" | "core" | "alloc") && orig_item == name {
                    continue;
                }
                // Any non-std re-export of `name` (or aliased re-export) shadows `name` (R2 + R9).
                return GlobOutcome::WorkspaceShadow;
            }
        }
        let mut saw_ext = false;
        for nested_glob in &summary.globs {
            match self.check_glob_target(&target_key.0, &target_key.1, nested_glob, name, visited)
            {
                GlobOutcome::Clean => {}
                GlobOutcome::External => saw_ext = true,
                GlobOutcome::WorkspaceShadow => return GlobOutcome::WorkspaceShadow,
                GlobOutcome::Unverified => return GlobOutcome::Unverified,
            }
        }
        if saw_ext {
            GlobOutcome::External
        } else {
            GlobOutcome::Clean
        }
    }

    /// True when `file_scope` (or the crate root) brings in at least one verified external crate
    /// via glob or `#[macro_use] extern crate`.
    pub fn has_verified_external_glob_or_macro_use(&self, file_scope: &FileImportScope) -> bool {
        file_scope
            .glob_roots
            .iter()
            .any(|g| self.external_crates.contains(g))
            || file_scope
                .macro_use_extern_crates
                .iter()
                .chain(self.crate_root_macro_use_extern_crates.iter())
                .any(|c| self.external_crates.contains(c))
    }
}

/// R2: Result of resolving a name through a module's glob imports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobOutcome {
    /// No glob defines or re-exports `name`, and no glob module is poisoned.
    Clean,
    /// Only verified external-crate globs may bring `name` (does not shadow std).
    External,
    /// A workspace module in the glob chain defines or re-exports `name`.
    WorkspaceShadow,
    /// A module in the glob chain is missing, cfg-gated, has `#[macro_use]`, `include!`,
    /// or an unscanned item-position macro -> `macro_unverified`.
    Unverified,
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

/// Resolve a macro invocation path (`full_path`) under S7 + R2 + R9 + R14.
pub fn resolve_macro_invocation(
    full_path: &str,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    resolve_macro_invocation_in_mod(full_path, "", &[], file_scope, ws)
}

/// Resolve a macro invocation path at `(calling_file, enclosing_mod)` under S7 + R2 + R9 + R14.
pub fn resolve_macro_invocation_in_mod(
    full_path: &str,
    calling_file: &str,
    enclosing_mod: &[String],
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    let (leading, segs) = split_rust_path(full_path);
    let Some(name) = segs.last().map(String::as_str) else {
        return MacroResolution::Unresolved;
    };

    // R14: in a rootless run, ONLY `::std::`, `::core::`, `::alloc::` paths stay std.
    // Any single-segment or relative path gives `context_missing`.
    if ws.is_none() {
        if leading
            && segs.len() >= 2
            && matches!(segs[0].as_str(), "std" | "core" | "alloc")
            && is_safe_stdlib_macro(full_path)
        {
            return MacroResolution::StdCore;
        }
        return MacroResolution::RootlessContextMissing;
    }
    let ws = ws.expect("checked above");

    // 1. Workspace first: workspace definitions win by name (R1 build-graph set).
    if !(leading && segs.len() >= 2 && matches!(segs[0].as_str(), "std" | "core" | "alloc")) {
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
    }

    // R9: explicit `use a::b as name` resolves by imported path `a::b`, NEVER by `name`.
    if !leading && segs.len() == 1 {
        if let Some(paths) = file_scope.imported_paths.get(name) {
            if !paths.is_empty() {
                let mut saw_std = false;
                let mut saw_ws = false;
                let mut saw_ext = false;
                for imported in paths {
                    let Some(root_seg) = imported.first().map(String::as_str) else {
                        return MacroResolution::Unresolved;
                    };
                    let orig_item = imported.last().map(String::as_str).unwrap_or("");
                    let joined = imported.join("::");
                    if matches!(root_seg, "std" | "core" | "alloc")
                        && is_safe_stdlib_macro(&joined)
                    {
                        saw_std = true;
                    } else if matches!(root_seg, "crate" | "self" | "super")
                        || ws.workspace_crates.contains(root_seg)
                    {
                        if ws.workspace_proc_macros.contains(orig_item) {
                            return MacroResolution::Unresolved;
                        }
                        if ws.workspace_macros.contains_key(orig_item) {
                            saw_ws = true;
                        } else {
                            return MacroResolution::Unresolved;
                        }
                    } else if ws.external_crates.contains(root_seg) {
                        saw_ext = true;
                    } else {
                        // Local module alias (e.g. `use m::evil as println;`): workspace code!
                        if ws.workspace_proc_macros.contains(orig_item) {
                            return MacroResolution::Unresolved;
                        }
                        if ws.workspace_macros.contains_key(orig_item) {
                            saw_ws = true;
                        } else {
                            return MacroResolution::Unresolved;
                        }
                    }
                }
                if saw_ws {
                    return MacroResolution::WorkspaceMacro;
                }
                if saw_ext && !saw_std {
                    return MacroResolution::External;
                }
                if saw_std && !saw_ext {
                    return MacroResolution::StdCore;
                }
                return MacroResolution::Unresolved;
            }
        }
    }

    // 2. Qualified `std`/`core`/`alloc` path (not shadowable when leading `::` or not a local alias).
    if segs.len() >= 2
        && is_safe_stdlib_macro(full_path)
        && (leading || !file_scope.imported_paths.contains_key(&segs[0]))
    {
        return MacroResolution::StdCore;
    }

    // 3. Single-segment std macro: resolve through crate-root/file `#[macro_use] extern crate`
    //    (R30) and globs (R2) without poisoning.
    if segs.len() == 1 && is_safe_stdlib_macro(full_path) {
        if ws.workspace_incomplete {
            // Even when incomplete, only fail if a glob/macro_use could shadow it OR workspace
            // build graph couldn't be enumerated (which could hide a #[macro_export] macro).
            return MacroResolution::Unresolved;
        }
        // R30: `#[macro_use] extern crate <c>;` in the crate root (or file) brings all of `<c>`'s
        // `#[macro_export]` macros into the macro prelude, shadowing std prelude macros like `vec!`.
        let mut has_pinned_macro_use_extern = false;
        for ext_crate in file_scope
            .macro_use_extern_crates
            .iter()
            .chain(ws.crate_root_macro_use_extern_crates.iter())
        {
            if ws.external_crates.contains(ext_crate) {
                has_pinned_macro_use_extern = true;
            } else {
                return MacroResolution::Unresolved;
            }
        }
        if has_pinned_macro_use_extern {
            return MacroResolution::External;
        }
        match ws.resolve_name_through_globs(calling_file, enclosing_mod, file_scope, name) {
            GlobOutcome::Clean | GlobOutcome::External => return MacroResolution::StdCore,
            GlobOutcome::WorkspaceShadow => {
                if ws.workspace_macros.contains_key(name) {
                    return MacroResolution::WorkspaceMacro;
                }
                return MacroResolution::Unresolved;
            }
            GlobOutcome::Unverified => return MacroResolution::Unresolved,
        }
    }

    // 4. External only when truly pinned in governing Cargo.lock.
    if segs.len() >= 2 {
        let first = segs[0].as_str();
        if ws.external_crates.contains(first) {
            return MacroResolution::External;
        }
        if !leading {
            if let Some(paths) = file_scope.imported_paths.get(first) {
                if !paths.is_empty()
                    && paths.iter().all(|p| {
                        p.first()
                            .is_some_and(|r| ws.external_crates.contains(r))
                    })
                {
                    return MacroResolution::External;
                }
            }
        }
        return MacroResolution::Unresolved;
    }

    // Unqualified non-std invocation: must resolve through globs/macro_use to a pinned external dep.
    if ws.workspace_incomplete {
        return MacroResolution::Unresolved;
    }
    match ws.resolve_name_through_globs(calling_file, enclosing_mod, file_scope, name) {
        GlobOutcome::External => MacroResolution::External,
        GlobOutcome::Clean if ws.has_verified_external_glob_or_macro_use(file_scope) => {
            MacroResolution::External
        }
        GlobOutcome::WorkspaceShadow => {
            if ws.workspace_macros.contains_key(name) {
                MacroResolution::WorkspaceMacro
            } else {
                MacroResolution::Unresolved
            }
        }
        _ => MacroResolution::Unresolved,
    }
}

/// Resolve a derive trait path (`derive_path`) inside `#[derive(...)]` under S7 + R2 + R9 + R14.
pub fn resolve_derive_path(
    derive_path: &str,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    resolve_derive_path_in_mod(derive_path, "", &[], file_scope, ws)
}

pub fn resolve_derive_path_in_mod(
    derive_path: &str,
    calling_file: &str,
    enclosing_mod: &[String],
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    let (leading, segs) = split_rust_path(derive_path);
    let Some(name) = segs.last().map(String::as_str) else {
        return MacroResolution::Unresolved;
    };

    // R14: rootless only allows `::std::`, `::core::`, `::alloc::`.
    if ws.is_none() {
        if leading
            && segs.len() >= 2
            && matches!(segs[0].as_str(), "std" | "core" | "alloc")
            && is_builtin_derive(derive_path)
        {
            return MacroResolution::StdCore;
        }
        return MacroResolution::RootlessContextMissing;
    }
    let ws = ws.expect("checked above");

    // R9: explicit `use a::b as name` resolves by imported path `a::b`, NEVER by `name`.
    if !leading && segs.len() == 1 {
        if let Some(paths) = file_scope.imported_paths.get(name) {
            if !paths.is_empty() {
                if paths.iter().all(|p| {
                    p.first()
                        .is_some_and(|r| matches!(r.as_str(), "std" | "core" | "alloc"))
                        && is_builtin_derive(&p.join("::"))
                }) {
                    return MacroResolution::StdCore;
                }
                if paths.iter().all(|p| {
                    p.first().is_some_and(|r| ws.external_crates.contains(r))
                }) {
                    return MacroResolution::External;
                }
                return MacroResolution::Unresolved;
            }
        }
    }

    // 1. Workspace first.
    if !(leading && segs.len() >= 2 && matches!(segs[0].as_str(), "std" | "core" | "alloc")) {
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

    // 2. Built-in Rust derives (checking R2 globs for single-segment derives).
    if is_builtin_derive(derive_path) {
        if segs.len() == 1 {
            if ws.workspace_incomplete {
                return MacroResolution::Unresolved;
            }
            match ws.resolve_name_through_globs(calling_file, enclosing_mod, file_scope, name) {
                GlobOutcome::Clean | GlobOutcome::External => return MacroResolution::StdCore,
                GlobOutcome::WorkspaceShadow | GlobOutcome::Unverified => {
                    return MacroResolution::Unresolved;
                }
            }
        }
        return MacroResolution::StdCore;
    }

    // 3. External pinned dep.
    if segs.len() >= 2 {
        let first = segs[0].as_str();
        if ws.external_crates.contains(first) {
            return MacroResolution::External;
        }
        if !leading {
            if let Some(paths) = file_scope.imported_paths.get(first) {
                if !paths.is_empty()
                    && paths.iter().all(|p| {
                        p.first()
                            .is_some_and(|r| ws.external_crates.contains(r))
                    })
                {
                    return MacroResolution::External;
                }
            }
        }
        return MacroResolution::Unresolved;
    }

    if ws.workspace_incomplete {
        return MacroResolution::Unresolved;
    }
    match ws.resolve_name_through_globs(calling_file, enclosing_mod, file_scope, name) {
        GlobOutcome::External => MacroResolution::External,
        GlobOutcome::Clean if ws.has_verified_external_glob_or_macro_use(file_scope) => {
            MacroResolution::External
        }
        _ => MacroResolution::Unresolved,
    }
}

/// Resolve an attribute invocation path (`attr_path`) under S7 + R2 + R9 + R14.
pub fn resolve_attribute_path(
    attr_path: &str,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    resolve_attribute_path_in_mod(attr_path, "", &[], file_scope, ws)
}

pub fn resolve_attribute_path_in_mod(
    attr_path: &str,
    calling_file: &str,
    enclosing_mod: &[String],
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> MacroResolution {
    let (leading, segs) = split_rust_path(attr_path);
    let Some(name) = segs.last().map(String::as_str) else {
        return MacroResolution::Unresolved;
    };

    // R14: rootless only allows `::std::`, `::core::`, `::alloc::` (and compiler tool attrs
    // like `clippy::...` are not single-segment; single-segment attrs give `context_missing`).
    if ws.is_none() {
        if leading
            && segs.len() >= 2
            && matches!(segs[0].as_str(), "std" | "core" | "alloc")
            && is_builtin_attribute(attr_path)
        {
            return MacroResolution::StdCore;
        }
        return MacroResolution::RootlessContextMissing;
    }
    let ws = ws.expect("checked above");

    // R9: explicit `use a::b as name` resolves by imported path `a::b`, NEVER by `name`.
    if !leading && segs.len() == 1 {
        if let Some(paths) = file_scope.imported_paths.get(name) {
            if !paths.is_empty() {
                if paths.iter().all(|p| {
                    p.first()
                        .is_some_and(|r| matches!(r.as_str(), "std" | "core" | "alloc"))
                        && is_builtin_attribute(&p.join("::"))
                }) {
                    return MacroResolution::StdCore;
                }
                if paths.iter().all(|p| {
                    p.first().is_some_and(|r| ws.external_crates.contains(r))
                }) {
                    return MacroResolution::External;
                }
                return MacroResolution::Unresolved;
            }
        }
    }

    // 1. Workspace first.
    if !(leading && segs.len() >= 2 && matches!(segs[0].as_str(), "std" | "core" | "alloc")) {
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
        if segs.len() == 1 {
            // Check if a glob or crate-root `#[macro_use] extern crate` could shadow a built-in
            // attribute (like `#[test]`) (R2 / R33).
            if matches!(name, "test" | "bench" | "derive") {
                if ws.workspace_incomplete {
                    return MacroResolution::Unresolved;
                }
                for ext_crate in file_scope
                    .macro_use_extern_crates
                    .iter()
                    .chain(ws.crate_root_macro_use_extern_crates.iter())
                {
                    if !ws.external_crates.contains(ext_crate) {
                        return MacroResolution::Unresolved;
                    }
                }
                match ws.resolve_name_through_globs(calling_file, enclosing_mod, file_scope, name) {
                    GlobOutcome::Clean | GlobOutcome::External => {}
                    GlobOutcome::WorkspaceShadow | GlobOutcome::Unverified => {
                        return MacroResolution::Unresolved;
                    }
                }
            }
        }
        return MacroResolution::StdCore;
    }

    // 3. External pinned dep.
    if segs.len() >= 2 {
        let first = segs[0].as_str();
        if ws.external_crates.contains(first) {
            return MacroResolution::External;
        }
        if !leading {
            if let Some(paths) = file_scope.imported_paths.get(first) {
                if !paths.is_empty()
                    && paths.iter().all(|p| {
                        p.first()
                            .is_some_and(|r| ws.external_crates.contains(r))
                    })
                {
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
    // Well-known derive helper attributes (e.g. `#[arg(...)]` for `clap`, `#[error(...)]` for `thiserror`).
    if known_derive_helper_owning_crates(name)
        .iter()
        .any(|c| ws.external_crates.contains(*c))
    {
        return MacroResolution::External;
    }
    match ws.resolve_name_through_globs(calling_file, enclosing_mod, file_scope, name) {
        GlobOutcome::External => MacroResolution::External,
        GlobOutcome::Clean if ws.has_verified_external_glob_or_macro_use(file_scope) => {
            MacroResolution::External
        }
        _ => MacroResolution::Unresolved,
    }
}

/// R10: True when an external macro's argument `token_tree` (not on [`EXTERNAL_MACROS_NOREAD`])
/// contains any argument that is not an exact plain string literal:
/// - an identifier / expression / `stringify!` / `concat!` / `env!`
/// - a regular string literal with an escape sequence (`\`)
/// - a string literal containing `$VAR` (such as `$CARGO_MANIFEST_DIR`)
///
/// Used by S9 (any unresolved external-macro route makes changed non-code files `code_reach_unproven`).
pub fn external_macro_args_has_unresolved_route(tt: Node<'_>, source: &str) -> bool {
    let mut c = tt.walk();
    let children: Vec<Node<'_>> = tt
        .children(&mut c)
        .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
        .collect();
    if children.len() < 2 {
        return false;
    }
    // Strip outer delimiter pair `( ... )` / `[ ... ]` / `{ ... }`.
    let inner = &children[1..children.len() - 1];
    if inner.is_empty() {
        return false;
    }
    let mut stack: Vec<Node<'_>> = inner.to_vec();
    while let Some(node) = stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" | "," | ";" => continue,
            "raw_string_literal" => {
                // R18: raw strings have no escapes; check for `$VAR` interpolation per R10.
                let raw = source.get(node.byte_range()).unwrap_or("");
                if let Some(val) = unquote_rust_string_loose(raw) {
                    if val.contains('$') {
                        return true;
                    }
                } else {
                    return true;
                }
            }
            "string_literal" => {
                // R10: any escape sequence (`\`) or `$VAR` in a regular string literal is unresolved.
                let raw = source.get(node.byte_range()).unwrap_or("");
                let stripped = raw
                    .trim()
                    .strip_prefix('b')
                    .or_else(|| raw.trim().strip_prefix('c'))
                    .unwrap_or(raw.trim());
                let Some(body) = stripped.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                else {
                    return true;
                };
                if body.contains('\\') || body.contains('$') {
                    return true;
                }
            }
            "integer_literal" | "float_literal" | "boolean_literal" | "char_literal" => continue,
            _ => {
                // Any identifier, macro invocation (`stringify!`, `concat!`, `env!`), nested
                // expression, etc. is not an exact plain string literal (R10).
                return true;
            }
        }
    }
    false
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
    let (s, is_manifest_rel) = if let Some(rest) = raw.strip_prefix("$CARGO_MANIFEST_DIR/") {
        (rest, true)
    } else if raw == "$CARGO_MANIFEST_DIR" {
        ("", true)
    } else if arg.manifest_dir_relative {
        (raw.strip_prefix('/').unwrap_or(raw), true)
    } else {
        (raw, false)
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
    let bases: Vec<&str> = if is_manifest_rel || crate_root == invoking_dir {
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

/// R29 / R31: Summary of a Cargo package's build script (`package.build` or default `build.rs`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BuildScriptReport {
    pub has_build_script: bool,
    /// R29: true unless the build script is proven to read no files.
    pub may_read_files: bool,
    /// R31: true if the build script may emit `rustc-cfg`.
    pub may_emit_rustc_cfg: bool,
}

fn build_script_ast_may_read_files(root: Node<'_>, source: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" | "char_literal"
        ) {
            continue;
        }
        match kind {
            "macro_definition" => return true,
            "use_declaration" => {
                let txt = source.get(node.byte_range()).unwrap_or("");
                let mut tmp = FileImportScope::default();
                if let Some(arg) = node.child_by_field_name("argument") {
                    collect_use_tree(arg, source, &mut Vec::new(), &[], &mut tmp);
                }
                for paths in tmp.imported_paths.values() {
                    for segs in paths {
                        if segs.iter().any(|s| {
                            matches!(
                                s.as_str(),
                                "fs"
                                    | "io"
                                    | "process"
                                    | "Command"
                                    | "File"
                                    | "OpenOptions"
                                    | "BufReader"
                                    | "BufWriter"
                                    | "ReadDir"
                                    | "DirBuilder"
                                    | "include"
                                    | "include_str"
                                    | "include_bytes"
                                    | "env"
                                    | "option_env"
                            )
                        }) {
                            return true;
                        }
                    }
                }
                for (_, gsegs) in &tmp.scoped_globs {
                    if gsegs
                        .iter()
                        .any(|s| matches!(s.as_str(), "fs" | "io" | "process" | "env"))
                    {
                        return true;
                    }
                }
                if txt.contains("include") && (txt.contains("include_str") || txt.contains("include_bytes")) {
                    return true;
                }
            }
            "macro_invocation" => {
                let raw = node
                    .child_by_field_name("macro")
                    .and_then(|m| source.get(m.byte_range()))
                    .unwrap_or("");
                let (_, segs) = split_rust_path(raw);
                let last = segs.last().map(String::as_str).unwrap_or("");
                if matches!(
                    last,
                    "include" | "include_str" | "include_bytes" | "env" | "option_env"
                ) {
                    return true;
                }
                if !is_safe_stdlib_macro(raw) {
                    return true;
                }
                // Inspect token_tree for nested `env!`, `option_env!`, `include*!`, `fs`, `io`, `Command`.
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    stack.push(ch);
                }
                continue;
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                let raw = source.get(node.byte_range()).unwrap_or("");
                let (_, segs) = split_rust_path(raw);
                if segs.iter().any(|s| {
                    matches!(
                        s.as_str(),
                        "fs"
                            | "io"
                            | "process"
                            | "Command"
                            | "File"
                            | "OpenOptions"
                            | "BufReader"
                            | "BufWriter"
                            | "ReadDir"
                            | "DirBuilder"
                    )
                }) {
                    return true;
                }
            }
            "identifier" | "type_identifier" => {
                let id = strip_raw_ident(source.get(node.byte_range()).unwrap_or("").trim());
                if matches!(
                    id,
                    "Command"
                        | "File"
                        | "OpenOptions"
                        | "BufReader"
                        | "BufWriter"
                        | "ReadDir"
                        | "DirBuilder"
                ) {
                    return true;
                }
                // Catch `env!` / `option_env!` / `include*!` nested inside a macro `token_tree`.
                if matches!(
                    id,
                    "include" | "include_str" | "include_bytes" | "env" | "option_env"
                ) && node.next_sibling().is_some_and(|n| n.kind() == "!")
                {
                    return true;
                }
            }
            _ => {}
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    false
}

fn build_script_ast_may_emit_rustc_cfg(root: Node<'_>, source: &str) -> bool {
    if source.contains("rustc-cfg") {
        return true;
    }
    // Check string literals & tokens outside comments for `rustc-cfg` or split `rustc` + `cfg`.
    let mut saw_rustc = false;
    let mut saw_cfg = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(kind, "line_comment" | "block_comment") {
            continue;
        }
        if kind == "macro_definition" {
            return true;
        }
        if kind == "macro_invocation" {
            let raw = node
                .child_by_field_name("macro")
                .and_then(|m| source.get(m.byte_range()))
                .unwrap_or("");
            if !is_safe_stdlib_macro(raw) {
                return true;
            }
        }
        if matches!(kind, "string_literal" | "raw_string_literal") {
            let txt = source.get(node.byte_range()).unwrap_or("");
            if txt.contains("rustc-cfg") {
                return true;
            }
            if txt.contains("rustc") {
                saw_rustc = true;
            }
            if txt.contains("cfg") {
                saw_cfg = true;
            }
            continue;
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    saw_rustc && saw_cfg
}

/// R29 / R31: Analyze a package's build script and its ENTIRE module tree (following `mod`,
/// `#[path]`, and `include!`), plus `[build-dependencies]`.
pub(crate) fn analyze_package_build_script(
    pkg_dir: &str,
    doc: &toml::Value,
    parsed: &ParsedDiff,
    root: &mut ContextRoot,
    deadline: &Deadline,
) -> BuildScriptReport {
    let pkg = doc.get("package").and_then(|v| v.as_table());
    let build_script_path = match pkg.and_then(|p| p.get("build")) {
        Some(toml::Value::Boolean(false)) => return BuildScriptReport::default(),
        Some(toml::Value::String(s)) => match join_rel(pkg_dir, s) {
            Some(p) => p,
            None => {
                return BuildScriptReport {
                    has_build_script: true,
                    may_read_files: true,
                    may_emit_rustc_cfg: true,
                };
            }
        },
        Some(toml::Value::Boolean(true)) | None => {
            let b = manifest_join(pkg_dir, "build.rs");
            if file_exists_in_post(&b, parsed, root) {
                b
            } else {
                return BuildScriptReport::default();
            }
        }
        Some(_) => {
            return BuildScriptReport {
                has_build_script: true,
                may_read_files: true,
                may_emit_rustc_cfg: true,
            };
        }
    };

    // Check `[build-dependencies]` and `[target.*.build-dependencies]`.
    let mut has_build_deps = match doc.get("build-dependencies") {
        None => false,
        Some(v) => match v.as_table() {
            Some(t) => !t.is_empty(),
            None => true,
        },
    };
    if !has_build_deps {
        if let Some(target_tbl) = doc.get("target").and_then(|v| v.as_table()) {
            for cfg in target_tbl.values() {
                if let Some(bd) = cfg.as_table().and_then(|t| t.get("build-dependencies")) {
                    if bd.as_table().is_none_or(|t| !t.is_empty()) {
                        has_build_deps = true;
                        break;
                    }
                }
            }
        }
    }

    let mut may_read_files = has_build_deps;
    let mut may_emit_rustc_cfg = has_build_deps;

    let mut queue: VecDeque<(String, bool)> = VecDeque::new();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(build_script_path.clone());
    queue.push_back((build_script_path, true));

    while let Some((rs, is_target_root)) = queue.pop_front() {
        if deadline.expired() {
            return BuildScriptReport {
                has_build_script: true,
                may_read_files: true,
                may_emit_rustc_cfg: true,
            };
        }
        let touched = parsed
            .files
            .iter()
            .find(|f| f.all_names().iter().any(|n| *n == rs));
        if touched.is_some_and(|f| f.is_deleted()) {
            may_read_files = true;
            may_emit_rustc_cfg = true;
            continue;
        }
        let text = match touched {
            Some(f) => match verified_post_image(f, Some(&mut *root)) {
                Some(t) => t,
                None => {
                    may_read_files = true;
                    may_emit_rustc_cfg = true;
                    continue;
                }
            },
            None => match root.read_checked(&rs) {
                ReadOutcome::Text(t) => t,
                _ => {
                    may_read_files = true;
                    may_emit_rustc_cfg = true;
                    continue;
                }
            },
        };
        let Ok(tree) = parse_tree(Lang::Rust, &text, deadline) else {
            may_read_files = true;
            may_emit_rustc_cfg = true;
            continue;
        };
        let troot = tree.root_node();
        if troot.has_error() {
            may_read_files = true;
            may_emit_rustc_cfg = true;
        }
        if build_script_ast_may_read_files(troot, &text) {
            may_read_files = true;
        }
        if build_script_ast_may_emit_rustc_cfg(troot, &text) {
            may_emit_rustc_cfg = true;
        }
        let (children, has_unresolved) =
            collect_rust_module_children(troot, &text, &rs, is_target_root, parsed, root);
        if has_unresolved {
            may_read_files = true;
            may_emit_rustc_cfg = true;
        }
        for ch in children {
            if seen.insert(ch.clone()) {
                queue.push_back((ch, false));
            }
        }
    }

    BuildScriptReport {
        has_build_script: true,
        may_read_files,
        may_emit_rustc_cfg,
    }
}

/// R32: Cached result of a package's complete module-tree reachability BFS.
#[derive(Debug, Clone)]
pub(crate) struct PackageModuleReach {
    pub non_test_reached: HashSet<String>,
    pub test_only_reached: HashSet<String>,
}

impl PackageModuleReach {
    pub fn is_proven_test_only(&self, target_path: &str) -> bool {
        !self.non_test_reached.contains(target_path)
            && self.test_only_reached.contains(target_path)
    }
}

/// R32 (using R24-R26 and R31): Compute complete non-test vs test-only module-tree reachability
/// for a Cargo package `pkg_dir`. Returns `None` if manifest/module resolution is incomplete.
pub(crate) fn compute_package_module_reach(
    pkg_dir: &str,
    parsed: &ParsedDiff,
    root: &mut ContextRoot,
    cfg_test_may_be_enabled: bool,
    deadline: &Deadline,
) -> Option<PackageModuleReach> {
    let manifest_path = manifest_join(pkg_dir, "Cargo.toml");
    let ReadOutcome::Text(manifest_text) = root.read_checked(&manifest_path) else {
        return None;
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&manifest_text) else {
        return None;
    };
    let target_roots = collect_package_target_roots_classified(&doc, pkg_dir, parsed, root)?;

    let mut non_test_reached: HashSet<String> = HashSet::new();
    let mut test_only_reached: HashSet<String> = HashSet::new();
    let mut visited: HashSet<(String, bool)> = HashSet::new();
    let mut queue: VecDeque<(String, bool, bool)> = VecDeque::new(); // (rs, is_target_root, via_test_only)

    for (rs, _is_explicit, is_test_target) in target_roots {
        if is_test_target {
            test_only_reached.insert(rs.clone());
        } else {
            non_test_reached.insert(rs.clone());
        }
        if visited.insert((rs.clone(), is_test_target)) {
            queue.push_back((rs, true, is_test_target));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_mod_reach(
        container: Node<'_>,
        source: &str,
        file_dir: &str,
        mod_dir: &str,
        in_inline_mod: bool,
        via_test_only: bool,
        cfg_test_may_be_enabled: bool,
        parsed: &ParsedDiff,
        root: &ContextRoot,
        out_children: &mut Vec<(String, bool)>,
        incomplete: &mut bool,
    ) {
        let path_attr_base = if in_inline_mod { mod_dir } else { file_dir };
        let mut cursor = container.walk();
        let children: Vec<Node<'_>> = container.children(&mut cursor).collect();
        let mut pending_path_attrs: Vec<Option<String>> = Vec::new();
        let mut pending_literal_cfg_test = false;
        let mut pending_has_cfg_attr = false;

        for child in children {
            match child.kind() {
                "line_comment" | "block_comment" | "macro_definition" => continue,
                "attribute_item" => {
                    pending_path_attrs.extend(extract_attr_path_literals(child, source));
                    let sq: String = source
                        .get(child.byte_range())
                        .unwrap_or("")
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    if (sq == "#[cfg(test)]" || sq == "#[r#cfg(test)]") && !cfg_test_may_be_enabled
                    {
                        pending_literal_cfg_test = true;
                    }
                    if sq.contains("cfg_attr") {
                        pending_has_cfg_attr = true;
                    }
                }
                "mod_item" => {
                    let path_attrs = std::mem::take(&mut pending_path_attrs);
                    let item_test_only = via_test_only
                        || (pending_literal_cfg_test && !pending_has_cfg_attr);
                    pending_literal_cfg_test = false;
                    pending_has_cfg_attr = false;

                    let mod_name = child
                        .child_by_field_name("name")
                        .and_then(|n| source.get(n.byte_range()))
                        .map(|s| strip_raw_ident(s.trim()))
                        .unwrap_or("");
                    if let Some(body_node) = child.child_by_field_name("body") {
                        if !path_attrs.is_empty() {
                            for p in path_attrs {
                                if let Some(rel) = p {
                                    if let Some(sub_dir) = join_rel(path_attr_base, &rel) {
                                        walk_mod_reach(
                                            body_node,
                                            source,
                                            file_dir,
                                            &sub_dir,
                                            true,
                                            item_test_only,
                                            cfg_test_may_be_enabled,
                                            parsed,
                                            root,
                                            out_children,
                                            incomplete,
                                        );
                                    } else {
                                        *incomplete = true;
                                    }
                                } else {
                                    *incomplete = true;
                                }
                            }
                        } else {
                            let sub_dir = if mod_dir.is_empty() {
                                mod_name.to_string()
                            } else {
                                format!("{mod_dir}/{mod_name}")
                            };
                            walk_mod_reach(
                                body_node,
                                source,
                                file_dir,
                                &sub_dir,
                                true,
                                item_test_only,
                                cfg_test_may_be_enabled,
                                parsed,
                                root,
                                out_children,
                                incomplete,
                            );
                        }
                    } else if !path_attrs.is_empty() {
                        for p in path_attrs {
                            if let Some(rel) = p {
                                if let Some(resolved) = join_rel(path_attr_base, &rel) {
                                    out_children.push((resolved, item_test_only));
                                } else {
                                    *incomplete = true;
                                }
                            } else {
                                *incomplete = true;
                            }
                        }
                    } else if !mod_name.is_empty() {
                        let c1 = if mod_dir.is_empty() {
                            format!("{mod_name}.rs")
                        } else {
                            format!("{mod_dir}/{mod_name}.rs")
                        };
                        let c2 = if mod_dir.is_empty() {
                            format!("{mod_name}/mod.rs")
                        } else {
                            format!("{mod_dir}/{mod_name}/mod.rs")
                        };
                        let has_c1 = file_exists_in_post(&c1, parsed, root);
                        let has_c2 = file_exists_in_post(&c2, parsed, root);
                        if has_c1 {
                            out_children.push((c1, item_test_only));
                        }
                        if has_c2 {
                            out_children.push((c2, item_test_only));
                        }
                        if !has_c1 && !has_c2 {
                            *incomplete = true;
                        }
                    }
                }
                _ => {
                    let item_test_only = via_test_only
                        || (pending_literal_cfg_test && !pending_has_cfg_attr);
                    pending_literal_cfg_test = false;
                    pending_has_cfg_attr = false;
                    for p in pending_path_attrs.drain(..) {
                        if let Some(rel) = p {
                            if let Some(resolved) = join_rel(path_attr_base, &rel) {
                                out_children.push((resolved, item_test_only));
                            } else {
                                *incomplete = true;
                            }
                        } else {
                            *incomplete = true;
                        }
                    }
                    // Also follow `include!("...")` and `mod` inside blocks.
                    let mut estack = vec![child];
                    while let Some(en) = estack.pop() {
                        match en.kind() {
                            "line_comment" | "block_comment" | "string_literal"
                            | "raw_string_literal" | "macro_definition" => continue,
                            "block" => {
                                walk_mod_reach(
                                    en,
                                    source,
                                    file_dir,
                                    mod_dir,
                                    in_inline_mod,
                                    item_test_only,
                                    cfg_test_may_be_enabled,
                                    parsed,
                                    root,
                                    out_children,
                                    incomplete,
                                );
                            }
                            "macro_invocation" => {
                                if let Some(mn) = en.child_by_field_name("macro") {
                                    let raw = source.get(mn.byte_range()).unwrap_or("");
                                    let last =
                                        strip_raw_ident(raw.rsplit("::").next().unwrap_or(raw).trim());
                                    if last == "include" {
                                        let mut c = en.walk();
                                        let tt_opt =
                                            en.children(&mut c).find(|x| x.kind() == "token_tree");
                                        let mut resolved_one = false;
                                        if let Some(tt) = tt_opt {
                                            let mut tc = tt.walk();
                                            let inner: Vec<Node<'_>> = tt
                                                .children(&mut tc)
                                                .filter(|x| {
                                                    x.is_named()
                                                        && !matches!(
                                                            x.kind(),
                                                            "line_comment" | "block_comment"
                                                        )
                                                })
                                                .collect();
                                            if inner.len() == 1 {
                                                if let Some(rel) =
                                                    plain_rust_string_literal(inner[0], source)
                                                {
                                                    if let Some(resolved) = join_rel(file_dir, &rel) {
                                                        out_children.push((resolved, item_test_only));
                                                        resolved_one = true;
                                                    }
                                                }
                                            }
                                        }
                                        if !resolved_one {
                                            *incomplete = true;
                                        }
                                        continue;
                                    }
                                }
                                let mut c = en.walk();
                                for ch in en.children(&mut c) {
                                    estack.push(ch);
                                }
                            }
                            _ => {
                                let mut c = en.walk();
                                for ch in en.children(&mut c) {
                                    estack.push(ch);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut incomplete = false;
    while let Some((rs, is_target_root, via_test_only)) = queue.pop_front() {
        if deadline.expired() {
            return None;
        }
        let touched = parsed
            .files
            .iter()
            .find(|f| f.all_names().iter().any(|n| *n == rs));
        if touched.is_some_and(|f| f.is_deleted()) {
            continue;
        }
        let text = match touched {
            Some(f) => verified_post_image(f, Some(&mut *root))?,
            None => match root.read_checked(&rs) {
                ReadOutcome::Text(t) => t,
                _ => return None,
            },
        };
        let Ok(tree) = parse_tree(Lang::Rust, &text, deadline) else {
            return None;
        };
        let troot = tree.root_node();
        if troot.has_error() {
            return None;
        }
        let (file_dir, fname) = rs.rsplit_once('/').unwrap_or(("", rs.as_str()));
        let initial_mod_dir = if is_target_root
            || matches!(fname, "lib.rs" | "main.rs" | "mod.rs" | "build.rs")
        {
            file_dir.to_string()
        } else if let Some(stem) = fname.strip_suffix(".rs") {
            if file_dir.is_empty() {
                stem.to_string()
            } else {
                format!("{file_dir}/{stem}")
            }
        } else {
            file_dir.to_string()
        };
        let mut children: Vec<(String, bool)> = Vec::new();
        walk_mod_reach(
            troot,
            &text,
            file_dir,
            &initial_mod_dir,
            false,
            via_test_only,
            cfg_test_may_be_enabled,
            parsed,
            root,
            &mut children,
            &mut incomplete,
        );
        if incomplete {
            return None;
        }
        for (child_path, child_test_only) in children {
            if child_test_only {
                test_only_reached.insert(child_path.clone());
            } else {
                non_test_reached.insert(child_path.clone());
            }
            if visited.insert((child_path.clone(), child_test_only)) {
                queue.push_back((child_path, false, child_test_only));
            }
        }
    }

    Some(PackageModuleReach {
        non_test_reached,
        test_only_reached,
    })
}

/// R1 / R21 / R26 / R29: Result of walking every Cargo package's build-graph module tree under
/// `--root` for repository-wide S9 reachability.
#[derive(Debug, Default)]
pub(crate) struct RepoBuildGraph {
    /// `(rs_path, is_target_root)` for every `.rs` file reached in the build graph(s).
    pub rs_files: Vec<(String, bool)>,
    /// True if any manifest, target root, module target, or file read/parse failed (fail closed).
    pub incomplete: bool,
    /// R29: `(pkg_dir, may_read_files)` for every package with a build script that may read files.
    pub pkg_build_script_reads: Vec<(String, bool)>,
}

/// R1 / R21 / R25 / R26 / R29: Collect every `.rs` file in the repository's Cargo build-graph
/// module tree(s) (including non-member packages like `tools/gen/`), plus any non-deleted touched
/// `.rs` files in `parsed`, and analyze each package's build script under R29.
pub(crate) fn collect_repo_build_graph(
    parsed: &ParsedDiff,
    root: &mut ContextRoot,
    deadline: &Deadline,
) -> RepoBuildGraph {
    let mut incomplete = false;
    let all_manifests: Vec<String> = match root.list_files_with_ext("", "Cargo.toml", 512) {
        Some(list) => list
            .into_iter()
            .filter(|p| p == "Cargo.toml" || p.ends_with("/Cargo.toml"))
            .collect(),
        None => {
            return RepoBuildGraph {
                incomplete: true,
                ..Default::default()
            };
        }
    };

    if all_manifests.is_empty() {
        let mut rs_files: Vec<(String, bool)> = match root.list_files_with_ext("", ".rs", 2048) {
            Some(f) => f.into_iter().map(|p| (p, true)).collect(),
            None => {
                return RepoBuildGraph {
                    incomplete: true,
                    ..Default::default()
                };
            }
        };
        for f in &parsed.files {
            if !f.is_deleted() {
                if let Some(np) = f.new_path.as_deref() {
                    if classify_path(np) == FileClass::Code(Lang::Rust)
                        && !rs_files.iter().any(|(x, _)| x == np)
                    {
                        rs_files.push((np.to_string(), false));
                    }
                }
            }
        }
        return RepoBuildGraph {
            rs_files,
            incomplete: false,
            pkg_build_script_reads: Vec::new(),
        };
    }

    let all_manifest_dirs: HashSet<String> = all_manifests
        .iter()
        .map(|m| m.strip_suffix("/Cargo.toml").unwrap_or("").to_string())
        .collect();

    let nearest_manifest_dir = |p: &str| -> Option<String> {
        let comps: Vec<&str> = p.split('/').collect();
        for depth in (0..comps.len()).rev() {
            let d = if depth == 0 {
                String::new()
            } else {
                comps[..depth].join("/")
            };
            if all_manifest_dirs.contains(&d) {
                return Some(d);
            }
        }
        None
    };

    let mut queue: VecDeque<String> = VecDeque::new();
    let mut dummy_ws_crates: HashSet<String> = HashSet::new();
    let mut dummy_aliases: HashMap<String, String> = HashMap::new();
    let mut extra_path_dirs: VecDeque<String> = VecDeque::new();

    // R26: seed EVERY manifest directory in the repo so non-member packages (e.g. `tools/gen/`)
    // also contribute their own target roots to the S9 reach search.
    let mut sorted_manifest_dirs: Vec<String> = all_manifest_dirs.iter().cloned().collect();
    sorted_manifest_dirs.sort();
    for d in sorted_manifest_dirs {
        let (_, cfg_inc, _) = scan_cargo_configs(
            &d,
            &d,
            root,
            &mut dummy_ws_crates,
            &mut extra_path_dirs,
        );
        if cfg_inc {
            incomplete = true;
        }
        queue.push_back(d);
    }
    // Also seed the governing workspace of any touched `.rs` file in `parsed`.
    for f in &parsed.files {
        if !f.is_deleted() {
            if let Some(np) = f.new_path.as_deref() {
                if classify_path(np) == FileClass::Code(Lang::Rust) {
                    let info = find_crate_and_workspace_roots_exact(np, root);
                    if info.undecidable {
                        incomplete = true;
                    }
                    queue.push_back(info.workspace_root);
                    if !info.crate_root.is_empty() {
                        queue.push_back(info.crate_root);
                    }
                }
            }
        }
    }
    while let Some(p) = extra_path_dirs.pop_front() {
        queue.push_back(p);
    }

    let mut visited_manifests: HashSet<String> = HashSet::new();
    let mut package_dirs: HashSet<String> = HashSet::new();
    let mut package_docs: HashMap<String, toml::Value> = HashMap::new();
    let mut workspace_excludes: Vec<(String, Vec<String>)> = Vec::new();

    while let Some(dir) = queue.pop_front() {
        if deadline.expired() {
            return RepoBuildGraph {
                incomplete: true,
                ..Default::default()
            };
        }
        if !visited_manifests.insert(dir.clone()) {
            continue;
        }
        let manifest_path = manifest_join(&dir, "Cargo.toml");
        let text = match root.read_checked(&manifest_path) {
            ReadOutcome::Text(t) => t,
            ReadOutcome::Absent | ReadOutcome::Refused => {
                incomplete = true;
                continue;
            }
        };
        let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
            incomplete = true;
            continue;
        };
        if !validate_manifest_model(&doc) {
            incomplete = true;
        }
        if doc.get("package").and_then(|v| v.as_table()).is_some() {
            package_dirs.insert(dir.clone());
            package_docs.insert(dir.clone(), doc.clone());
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
            if !excludes.is_empty() {
                workspace_excludes.push((
                    dir.clone(),
                    excludes.iter().map(|s| (*s).to_string()).collect(),
                ));
            }
            if members.iter().any(|m| pattern_has_unsupported_glob(m))
                || excludes.iter().any(|e| pattern_has_unsupported_glob(e))
            {
                incomplete = true;
            }
            for m in &members {
                if !m.contains('*') && !m.contains('?') {
                    if let Some(rel) = join_rel(&dir, m) {
                        let rel_to_ws = rel_under_dir(&dir, &rel).unwrap_or(&rel);
                        if !exclude_matches(&excludes, rel_to_ws) {
                            queue.push_back(rel);
                        }
                    } else {
                        incomplete = true;
                    }
                } else {
                    for cand_manifest in &all_manifests {
                        let cand_dir = cand_manifest.strip_suffix("/Cargo.toml").unwrap_or("");
                        let rel_to_ws = if dir.is_empty() {
                            cand_dir
                        } else if let Some(r) = cand_dir.strip_prefix(&format!("{dir}/")) {
                            r
                        } else {
                            continue;
                        };
                        if !rel_to_ws.is_empty()
                            && glob_match(m, rel_to_ws)
                            && !exclude_matches(&excludes, rel_to_ws)
                        {
                            queue.push_back(cand_dir.to_string());
                        }
                    }
                }
            }
            if let Some(ws_deps) = ws.get("dependencies").and_then(|v| v.as_table()) {
                if !parse_dep_table(
                    ws_deps,
                    &dir,
                    &mut dummy_ws_crates,
                    &mut dummy_aliases,
                    &mut queue,
                ) {
                    incomplete = true;
                }
            }
        }
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(tbl) = doc.get(section).and_then(|v| v.as_table()) {
                if !parse_dep_table(
                    tbl,
                    &dir,
                    &mut dummy_ws_crates,
                    &mut dummy_aliases,
                    &mut queue,
                ) {
                    incomplete = true;
                }
            }
        }
        if let Some(target_tbl) = doc.get("target").and_then(|v| v.as_table()) {
            for target_cfg in target_tbl.values() {
                if let Some(tt) = target_cfg.as_table() {
                    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        if let Some(tbl) = tt.get(section).and_then(|v| v.as_table()) {
                            if !parse_dep_table(
                                tbl,
                                &dir,
                                &mut dummy_ws_crates,
                                &mut dummy_aliases,
                                &mut queue,
                            ) {
                                incomplete = true;
                            }
                        }
                    }
                }
            }
        }
        if let Some(patch_tbl) = doc.get("patch").and_then(|v| v.as_table()) {
            for entries in patch_tbl.values() {
                if let Some(et) = entries.as_table() {
                    for v in et.values() {
                        if let Some(p) = v
                            .as_table()
                            .and_then(|t| t.get("path"))
                            .and_then(|x| x.as_str())
                        {
                            if let Some(resolved) = join_rel(&dir, p) {
                                queue.push_back(resolved);
                            } else {
                                incomplete = true;
                            }
                        }
                    }
                }
            }
        }
        if let Some(rep_tbl) = doc.get("replace").and_then(|v| v.as_table()) {
            for v in rep_tbl.values() {
                if let Some(p) = v
                    .as_table()
                    .and_then(|t| t.get("path"))
                    .and_then(|x| x.as_str())
                {
                    if let Some(resolved) = join_rel(&dir, p) {
                        queue.push_back(resolved);
                    } else {
                        incomplete = true;
                    }
                }
            }
        }
    }

    let mut rs_queue: VecDeque<(String, bool)> = VecDeque::new();
    let mut seen_rs: HashSet<String> = HashSet::new();
    let mut visited_out: Vec<(String, bool)> = Vec::new();
    let mut pkg_build_script_reads: Vec<(String, bool)> = Vec::new();

    let mut sorted_pkg_dirs: Vec<String> = package_dirs.into_iter().collect();
    sorted_pkg_dirs.sort();
    for pkg_dir in &sorted_pkg_dirs {
        let Some(doc) = package_docs.get(pkg_dir) else {
            incomplete = true;
            continue;
        };
        // R29: analyze each package's build script (if any) across its whole module tree.
        let bs = analyze_package_build_script(pkg_dir, doc, parsed, root, deadline);
        if bs.has_build_script {
            pkg_build_script_reads.push((pkg_dir.clone(), bs.may_read_files));
        }
        match collect_package_target_roots(doc, pkg_dir, parsed, root) {
            Some(target_roots) => {
                for (rs, is_explicit) in target_roots {
                    if !is_explicit {
                        if let Some(owner) = nearest_manifest_dir(&rs) {
                            if owner != *pkg_dir {
                                continue;
                            }
                        }
                        let excluded = workspace_excludes.iter().any(|(ws_d, excls)| {
                            rel_under_dir(ws_d, &rs).is_some_and(|rel| {
                                let refs: Vec<&str> = excls.iter().map(String::as_str).collect();
                                exclude_matches(&refs, rel)
                            })
                        });
                        if excluded {
                            continue;
                        }
                    }
                    if seen_rs.insert(rs.clone()) {
                        rs_queue.push_back((rs, true));
                    }
                }
            }
            None => incomplete = true,
        }
    }
    // Always include non-deleted touched `.rs` files in `parsed`.
    for f in &parsed.files {
        if !f.is_deleted() {
            if let Some(np) = f.new_path.as_deref() {
                if classify_path(np) == FileClass::Code(Lang::Rust)
                    && seen_rs.insert(np.to_string())
                {
                    rs_queue.push_back((np.to_string(), false));
                }
            }
        }
    }

    while let Some((rs, is_target_root)) = rs_queue.pop_front() {
        if deadline.expired() {
            return RepoBuildGraph {
                rs_files: visited_out,
                incomplete: true,
                pkg_build_script_reads,
            };
        }
        let touched = parsed
            .files
            .iter()
            .find(|f| f.all_names().iter().any(|n| *n == rs));
        if touched.is_some_and(|f| f.is_deleted()) {
            continue;
        }
        visited_out.push((rs.clone(), is_target_root));
        let text = match touched {
            Some(f) => match verified_post_image(f, Some(&mut *root)) {
                Some(t) => t,
                None => {
                    incomplete = true;
                    continue;
                }
            },
            None => match root.read_checked(&rs) {
                ReadOutcome::Text(t) => t,
                _ => {
                    incomplete = true;
                    continue;
                }
            },
        };
        let Ok(tree) = parse_tree(Lang::Rust, &text, deadline) else {
            incomplete = true;
            continue;
        };
        let troot = tree.root_node();
        if troot.has_error() {
            incomplete = true;
        }
        let (children, has_unresolved) =
            collect_rust_module_children(troot, &text, &rs, is_target_root, parsed, root);
        if has_unresolved {
            incomplete = true;
        }
        for child in children {
            if seen_rs.insert(child.clone()) {
                rs_queue.push_back((child, false));
            }
        }
    }

    RepoBuildGraph {
        rs_files: visited_out,
        incomplete,
        pkg_build_script_reads,
    }
}
