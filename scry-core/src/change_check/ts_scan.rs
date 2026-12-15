//! Tree-sitter AST scanner for Rust and Python post-images.
//!
//! Replaces the hand-written line lexer and dual-reading machinery. Every rule and code route is
//! evaluated on syntax nodes of a complete post-change file, parsed with `tree-sitter` 0.25,
//! `tree-sitter-rust` 0.24, and `tree-sitter-python` 0.25.

use super::context::ContextRoot;
use super::contract::{Finding, FindingSink};
use super::diff::{Deadline, ParsedDiff};
use super::macros::{
    extract_string_args_from_node, is_builtin_attribute, is_external_route_attr_key,
    is_safe_stdlib_macro, outer_attribute_path, resolve_attribute_path, resolve_derive_path,
    resolve_macro_invocation, string_arg_resolves_to_file_or_dir, FileImportScope,
    MacroResolution, WorkspaceMacroIndex,
};
use super::verify::route_target_scanned;
use std::collections::{BTreeSet, HashSet};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

/// Maximum post-image byte size parsed by tree-sitter (threat T4: 2 MiB).
pub const MAX_POST_IMAGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Rust,
    Python,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseAbort {
    TooLarge,
    Timeout,
    Failed,
}

/// Parse a complete post-image with tree-sitter, bounded by `MAX_POST_IMAGE_BYTES` and `deadline`.
pub fn parse_tree(lang: Lang, source: &str, deadline: &Deadline) -> Result<Tree, ParseAbort> {
    if source.len() > MAX_POST_IMAGE_BYTES {
        return Err(ParseAbort::TooLarge);
    }
    if deadline.expired() {
        return Err(ParseAbort::Timeout);
    }
    let mut parser = Parser::new();
    let language: tree_sitter::Language = match lang {
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
    };
    if parser.set_language(&language).is_err() {
        return Err(ParseAbort::Failed);
    }
    let mut timed_out = false;
    let mut cb = |_state: &tree_sitter::ParseState| {
        if deadline.expired() {
            timed_out = true;
            true
        } else {
            false
        }
    };
    let opts = ParseOptions::new().progress_callback(&mut cb);
    let src = source.as_bytes();
    let tree = parser.parse_with_options(
        &mut |byte_offset, _pos| {
            if byte_offset < src.len() {
                &src[byte_offset..]
            } else {
                &[]
            }
        },
        None,
        Some(opts),
    );
    match tree {
        Some(t) => Ok(t),
        None if timed_out || deadline.expired() => Err(ParseAbort::Timeout),
        None => Err(ParseAbort::Failed),
    }
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

fn squash_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

/// Strip a leading Rust raw-identifier prefix (`r#`) so `#[r#path]`, `r#include!`, etc. match
/// their canonical identifier names (S5).
pub(crate) fn strip_raw_ident(s: &str) -> &str {
    s.strip_prefix("r#").unwrap_or(s)
}

/// Last `::`-separated segment of a Rust path, trimmed and stripped of `r#`.
fn rust_last_segment(path_text: &str) -> &str {
    let last = path_text.rsplit("::").next().unwrap_or(path_text).trim();
    strip_raw_ident(last)
}

/// First 1-based line in `lines` overlapped by `node`'s span, if any.
fn first_overlap(node: Node<'_>, lines: &BTreeSet<usize>) -> Option<usize> {
    let start = node.start_position().row + 1;
    let end = node.end_position().row + 1;
    lines.range(start..=end).next().copied()
}

/// Emit any `ERROR` or `MISSING` node whose line span overlaps or encloses an added line.
/// Returns `true` if at least one `parse_error` was emitted.
fn check_parse_errors(
    tree: &Tree,
    added_lines: &BTreeSet<usize>,
    path: &str,
    out: &mut FindingSink,
) -> bool {
    let root = tree.root_node();
    if !root.has_error() {
        return false;
    }
    let mut stack = vec![root];
    let mut reported = false;
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            if let Some(line) = first_overlap(node, added_lines) {
                out.push(Finding::abstain(
                    path,
                    line,
                    "parse_error",
                    "syntax error or unsupported grammar construct on or enclosing an added line",
                ));
                reported = true;
            }
        }
        if node.has_error() {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                stack.push(child);
            }
        }
    }
    reported
}

/// Return the 1-based line number of the first Rust `c"..."` or `cr#"..."#` literal in `tree`,
/// if any (S4).
fn first_c_string_literal_line(tree: &Tree, source: &str) -> Option<usize> {
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(kind, "line_comment" | "block_comment") {
            continue;
        }
        if matches!(kind, "string_literal" | "raw_string_literal" | "c_string_literal") {
            let text = node_text(node, source);
            if text.starts_with("c\"") || text.starts_with("cr\"") || text.starts_with("cr#") {
                return Some(node.start_position().row + 1);
            }
            continue;
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    None
}

/// Unquote a plain relative Rust `string_literal` node (no escape sequences, non-empty, not
/// absolute) (S8/S9 addendum).
fn plain_rust_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }
    let text = node_text(node, source);
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    (!inner.is_empty() && !inner.contains('\\') && !inner.starts_with('/')).then(|| inner.to_string())
}

/// Extract all `(is_path, Option<target>)` routes inside a Rust `attribute_item` or
/// `inner_attribute_item` node (including `#[path = "..."]`, multi-line attributes, and
/// `#[cfg_attr(..., path = "...")]`).
fn rust_attribute_routes(attr_node: Node<'_>, source: &str) -> Vec<(bool, Option<String>)> {
    let mut routes = Vec::new();
    let mut stack = vec![attr_node];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" => continue,
            // Direct `#[path = "..."]` or `#![path = "..."]`: `attribute` has identifier `path`
            // and `=` + value.
            "attribute" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
                let first_named = children.iter().find(|c| {
                    c.is_named() && !matches!(c.kind(), "line_comment" | "block_comment")
                });
                if let Some(name_node) = first_named {
                    if rust_last_segment(node_text(*name_node, source)) == "path" {
                        // Look for `=` followed by a plain string literal.
                        let target = children
                            .iter()
                            .position(|c| c.kind() == "=")
                            .and_then(|eq_idx| {
                                children[eq_idx + 1..]
                                    .iter()
                                    .find(|c| c.is_named() && !matches!(c.kind(), "line_comment" | "block_comment"))
                            })
                            .and_then(|val| plain_rust_string_literal(*val, source));
                        routes.push((true, target));
                        continue;
                    }
                }
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
            // Inside `#[cfg_attr(all(), path = "...")]`, tree-sitter-rust parses the arguments
            // as a `token_tree` of flat tokens: `identifier("path")`, `"="`, `string_literal`.
            "token_tree" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node
                    .children(&mut cursor)
                    .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
                    .collect();
                for i in 0..children.len() {
                    if children[i].kind() == "identifier"
                        && strip_raw_ident(node_text(children[i], source)) == "path"
                        && children.get(i + 1).is_some_and(|c| c.kind() == "=")
                    {
                        let target = children
                            .get(i + 2)
                            .and_then(|val| plain_rust_string_literal(*val, source));
                        routes.push((true, target));
                    }
                }
                for child in children.into_iter().rev() {
                    if child.kind() == "token_tree" {
                        stack.push(child);
                    }
                }
            }
            _ => {
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
    }
    routes
}

/// Last identifier segment of a Rust macro name (e.g. `std::r#include` -> `"include"`),
/// stripped of `r#` (S5).
fn rust_macro_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mac = node.child_by_field_name("macro")?;
    let last = rust_last_segment(node_text(mac, source));
    (!last.is_empty()).then_some(last)
}

/// Full text of a Rust macro invocation's `macro` path.
fn rust_macro_path<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.child_by_field_name("macro")
        .map(|m| node_text(m, source))
        .unwrap_or("")
}

/// Extract the target of an `include!` / `include_str!` / `include_bytes!` `macro_invocation`
/// if its argument `token_tree` holds exactly one plain `string_literal` (and no other tokens).
fn rust_include_macro_target(mac_node: Node<'_>, source: &str) -> Option<String> {
    let mut cursor = mac_node.walk();
    let tt = mac_node
        .children(&mut cursor)
        .find(|c| c.kind() == "token_tree")?;
    let mut tt_cursor = tt.walk();
    let named: Vec<Node<'_>> = tt
        .children(&mut tt_cursor)
        .filter(|c| c.is_named() && !matches!(c.kind(), "line_comment" | "block_comment"))
        .collect();
    if named.len() != 1 {
        return None;
    }
    plain_rust_string_literal(named[0], source)
}

/// Check whether a `token_tree` (e.g. inside a `macro_rules!` body or macro invocation) contains
/// any `include`/`include_str`/`include_bytes` identifier (with `r#` stripped, S5) or `path =`
/// token pair.
fn token_tree_has_route(root: Node<'_>, source: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "line_comment" | "block_comment" | "string_literal" | "raw_string_literal") {
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut cursor)
            .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
            .collect();
        for i in 0..children.len() {
            if children[i].kind() == "identifier" {
                let text = strip_raw_ident(node_text(children[i], source));
                if matches!(text, "include" | "include_str" | "include_bytes") {
                    return true;
                }
                if text == "path" && children.get(i + 1).is_some_and(|c| c.kind() == "=") {
                    return true;
                }
            }
        }
        for child in children {
            stack.push(child);
        }
    }
    false
}

/// True if a `macro_definition` body emits an attribute (`#[...]` / `#![...]`) containing a
/// macro fragment (`$...`), an external route key (`file`/`folder`/`dir`/`template`), or contains
/// a route token (`include*`, `path =`) (S6/S7).
pub(crate) fn macro_def_has_route(def_node: Node<'_>, source: &str) -> bool {
    if token_tree_has_route(def_node, source) {
        return true;
    }
    let mut stack = vec![def_node];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
        ) {
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut cursor)
            .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
            .collect();
        for i in 0..children.len() {
            if children[i].kind() == "#" {
                // `# [ ... ]` or `# ! [ ... ]` where the bracket token_tree contains `$` or route keys.
                let next_tt = if children.get(i + 1).is_some_and(|c| c.kind() == "!") {
                    children.get(i + 2)
                } else {
                    children.get(i + 1)
                };
                if let Some(tt) = next_tt {
                    let tt_text = node_text(*tt, source);
                    if tt.kind() == "token_tree"
                        && tt_text.starts_with('[')
                        && (tt_text.contains('$') || attr_tt_has_external_route_key(*tt, source))
                    {
                        return true;
                    }
                }
            }
        }
        for child in children {
            stack.push(child);
        }
    }
    false
}

/// True if an attribute's token tree contains an external route key (`path`, `file`, `folder`,
/// `dir`, `template`, stripped of `r#`) followed by `=` or `(...)` (S7).
fn attr_tt_has_external_route_key(root: Node<'_>, source: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
        ) {
            continue;
        }
        let mut c = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut c)
            .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
            .collect();
        for i in 0..children.len() {
            if children[i].kind() == "identifier" {
                let id = strip_raw_ident(node_text(children[i], source));
                if is_external_route_attr_key(id)
                    && children.get(i + 1).is_some_and(|next| {
                        next.kind() == "="
                            || (next.kind() == "token_tree"
                                && node_text(*next, source).starts_with('('))
                    })
                {
                    return true;
                }
            }
        }
        for ch in children {
            stack.push(ch);
        }
    }
    false
}

/// Collect all Rust hazard hits inside a `macro_definition` body (S6/S7).
pub(crate) fn collect_macro_def_hazards(
    def_node: Node<'_>,
    source: &str,
) -> Vec<(&'static str, &'static str, bool)> {
    let mut hazards: Vec<(&'static str, &'static str, bool)> = Vec::new();
    let mut stack = vec![def_node];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "line_comment"
                | "block_comment"
                | "string_literal"
                | "raw_string_literal"
                | "char_literal"
        ) {
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut cursor)
            .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
            .collect();
        for i in 0..children.len() {
            let ch = children[i];
            let ch_kind = ch.kind();
            let ch_text = node_text(ch, source);
            if ch_kind == "unsafe"
                || (ch_kind == "identifier" && strip_raw_ident(ch_text) == "unsafe")
            {
                hazards.push(("rust.unsafe", "new unsafe block, fn or impl", false));
            } else if ch_kind == "static"
                && children.get(i + 1).is_some_and(|n| {
                    n.kind() == "mutable_specifier" || node_text(*n, source) == "mut"
                })
            {
                hazards.push((
                    "rust.static_mut",
                    "static mut is shared mutable state without synchronization",
                    false,
                ));
            } else if ch_kind == "#" {
                let next_tt = if children.get(i + 1).is_some_and(|c| c.kind() == "!") {
                    children.get(i + 2)
                } else {
                    children.get(i + 1)
                };
                if let Some(tt) = next_tt {
                    let sq = attr_tokens_squashed(*tt, source);
                    if sq.starts_with("[ignore") {
                        hazards.push((
                            "rust.test_ignored",
                            "test marked #[ignore]: a check stops running",
                            true,
                        ));
                    }
                    if sq.contains("allow(unused_must_use)") {
                        hazards.push((
                            "rust.ignored_must_use",
                            "unused_must_use suppressed: a Result may be dropped silently",
                            false,
                        ));
                    }
                }
            } else if ch_kind == "identifier" {
                let ident = strip_raw_ident(ch_text);
                let next_is_bang = children.get(i + 1).is_some_and(|n| n.kind() == "!");
                if next_is_bang && matches!(ident, "todo" | "unimplemented" | "dbg") {
                    hazards.push((
                        "rust.placeholder_macro",
                        "todo!/unimplemented!/dbg! left in non-test code",
                        false,
                    ));
                } else if ident == "set_len" && i > 0 && children[i - 1].kind() == "." {
                    hazards.push((
                        "rust.unchecked_access",
                        "unchecked access skips a bounds, UTF-8 or validity check",
                        false,
                    ));
                } else if ident == "mem"
                    && children.get(i + 1).is_some_and(|n| n.kind() == "::")
                    && children.get(i + 2).is_some_and(|n| n.kind() == "identifier")
                {
                    let rhs = strip_raw_ident(node_text(children[i + 2], source));
                    if matches!(rhs, "uninitialized" | "zeroed") {
                        hazards.push((
                            "rust.uninit_memory",
                            "uninitialized or zeroed memory may be an invalid value",
                            false,
                        ));
                    } else if rhs == "forget" {
                        hazards.push((
                            "rust.mem_forget",
                            "mem::forget skips a destructor (leak or lost unlock)",
                            false,
                        ));
                    }
                } else if matches!(
                    ident,
                    "get_unchecked"
                        | "get_unchecked_mut"
                        | "from_utf8_unchecked"
                        | "unwrap_unchecked"
                        | "unreachable_unchecked"
                        | "from_raw_parts"
                        | "from_raw_parts_mut"
                ) {
                    hazards.push((
                        "rust.unchecked_access",
                        "unchecked access skips a bounds, UTF-8 or validity check",
                        false,
                    ));
                } else if matches!(ident, "transmute" | "transmute_copy") {
                    hazards.push((
                        "rust.transmute",
                        "mem::transmute reinterprets bits without a type check",
                        false,
                    ));
                } else if ident == "assume_init" {
                    hazards.push((
                        "rust.uninit_memory",
                        "uninitialized or zeroed memory may be an invalid value",
                        false,
                    ));
                }
            }
            if ch_kind == "token_tree" || ch_kind == "macro_rule" {
                stack.push(ch);
            }
        }
    }
    hazards.sort_unstable();
    hazards.dedup();
    hazards
}

/// Collect all nested macro invocation paths inside a `macro_definition`'s expansion bodies
/// (excluding `todo`/`unimplemented`/`dbg`/`include`/`include_str`/`include_bytes`).
pub(crate) fn collect_macro_def_nested_calls(def_node: Node<'_>, source: &str) -> Vec<String> {
    let mut calls: Vec<String> = Vec::new();
    let mut stack = Vec::new();
    let mut rc = def_node.walk();
    for child in def_node.children(&mut rc) {
        if child.kind() == "macro_rule" {
            if let Some(right) = child.child_by_field_name("right") {
                stack.push(right);
            }
        }
    }
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
        ) {
            continue;
        }
        let mut c = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut c)
            .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
            .collect();
        for i in 0..children.len() {
            if children[i].kind() == "identifier"
                && children.get(i + 1).is_some_and(|n| n.kind() == "!")
            {
                let ident = strip_raw_ident(node_text(children[i], source));
                if !matches!(
                    ident,
                    "todo" | "unimplemented" | "dbg" | "include" | "include_str" | "include_bytes"
                ) {
                    let mut start_idx = i;
                    while start_idx >= 2
                        && children[start_idx - 1].kind() == "::"
                        && matches!(
                            children[start_idx - 2].kind(),
                            "identifier" | "crate" | "self" | "super"
                        )
                    {
                        start_idx -= 2;
                    }
                    let leading = start_idx >= 1 && children[start_idx - 1].kind() == "::";
                    let mut full_path = String::new();
                    if leading {
                        full_path.push_str("::");
                    }
                    for n in &children[start_idx..=i] {
                        full_path.push_str(node_text(*n, source));
                    }
                    calls.push(full_path);
                }
            }
            if children[i].kind() == "token_tree" {
                stack.push(children[i]);
            }
        }
    }
    calls.sort();
    calls.dedup();
    calls
}

/// Extract external attribute/derive route keys (`path`, `file`, `folder`, `dir`, `template`)
/// and their string/concat targets from an `attribute_item` or `inner_attribute_item` (S7/S9).
fn rust_external_attribute_routes(
    attr_node: Node<'_>,
    source: &str,
) -> Vec<(bool, Option<String>)> {
    let mut routes = Vec::new();
    let Some(outer_path) = outer_attribute_path(attr_node, source) else {
        return routes;
    };
    let last_seg = outer_path.rsplit("::").next().unwrap_or(&outer_path);
    if is_builtin_attribute(&outer_path) && last_seg != "cfg_attr" {
        return routes;
    }
    // Case 1: top-level external route attribute like `#[folder = "assets"]`, `#[file = "..."]`,
    // `#[dir = "..."]`, `#[template = "..."]`, `#[template(path = "...")]`.
    if is_external_route_attr_key(last_seg) && last_seg != "path" {
        let strs = extract_string_args_from_node(attr_node, source);
        if strs.is_empty() {
            routes.push((false, None));
        } else {
            for s in strs {
                let v = if s.manifest_dir_relative {
                    s.value.strip_prefix('/').unwrap_or(&s.value).to_string()
                } else {
                    s.value
                };
                routes.push((false, Some(v)));
            }
        }
        return routes;
    }
    // Case 2: nested route key inside a non-built-in attribute (or cfg_attr), e.g.
    // `#[serde(path = "...")]`, `#[my_attr(file = "...")]`, `#[embed(folder = "assets")]`.
    let mut stack = vec![attr_node];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
        ) {
            continue;
        }
        if node.kind() == "token_tree" {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node
                .children(&mut c)
                .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
                .collect();
            for i in 0..children.len() {
                if children[i].kind() == "identifier" {
                    let id = strip_raw_ident(node_text(children[i], source));
                    if is_external_route_attr_key(id) && !(last_seg == "cfg_attr" && id == "path") {
                        if children.get(i + 1).is_some_and(|n| n.kind() == "=") {
                            if let Some(val) = children.get(i + 2) {
                                let strs = extract_string_args_from_node(*val, source);
                                if strs.is_empty() {
                                    routes.push((false, None));
                                } else {
                                    for s in strs {
                                        let v = if s.manifest_dir_relative {
                                            s.value
                                                .strip_prefix('/')
                                                .unwrap_or(&s.value)
                                                .to_string()
                                        } else {
                                            s.value
                                        };
                                        routes.push((false, Some(v)));
                                    }
                                }
                            } else {
                                routes.push((false, None));
                            }
                        } else if children.get(i + 1).is_some_and(|n| {
                            n.kind() == "token_tree" && node_text(*n, source).starts_with('(')
                        }) {
                            let strs = extract_string_args_from_node(children[i + 1], source);
                            if strs.is_empty() {
                                routes.push((false, None));
                            } else {
                                for s in strs {
                                    let v = if s.manifest_dir_relative {
                                        s.value.strip_prefix('/').unwrap_or(&s.value).to_string()
                                    } else {
                                        s.value
                                    };
                                    routes.push((false, Some(v)));
                                }
                            }
                        }
                    }
                }
            }
            for ch in children {
                if ch.kind() == "token_tree" {
                    stack.push(ch);
                }
            }
            continue;
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    routes
}

/// Collect every `(is_path, Option<target>)` route anywhere in a Rust file's syntax tree.
/// Returns `None` if parsing fails or the tree contains syntax errors (fail-closed).
pub fn rust_file_routes(
    source: &str,
    deadline: &Deadline,
) -> Option<Vec<(bool, Option<String>)>> {
    rust_file_routes_inner(source, deadline, false)
}

/// Collect every route in a Rust file for S9 non-code reachability, INCLUDING external attribute
/// route keys (`path`, `file`, `folder`, `dir`, `template`) and string literal / `concat!`
/// arguments to non-stdlib macro invocations and external attributes (S7/S9).
pub fn rust_file_routes_for_s9(
    source: &str,
    deadline: &Deadline,
) -> Option<Vec<(bool, Option<String>)>> {
    rust_file_routes_inner(source, deadline, true)
}

fn rust_file_routes_inner(
    source: &str,
    deadline: &Deadline,
    include_s7_macro_args: bool,
) -> Option<Vec<(bool, Option<String>)>> {
    let tree = parse_tree(Lang::Rust, source, deadline).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut routes = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => continue,
            "attribute_item" | "inner_attribute_item" => {
                routes.extend(rust_attribute_routes(node, source));
                routes.extend(rust_external_attribute_routes(node, source));
                if token_tree_has_route(node, source) && rust_attribute_routes(node, source).is_empty() {
                    // e.g. `#[doc = include_str!("notes.txt")]`
                    let mut ac = node.walk();
                    let mut found_inc = false;
                    let mut astack: Vec<Node<'_>> = node.children(&mut ac).collect();
                    while let Some(an) = astack.pop() {
                        if an.kind() == "macro_invocation"
                            && rust_macro_name(an, source).is_some_and(|n| {
                                matches!(n, "include" | "include_str" | "include_bytes")
                            })
                        {
                            routes.push((false, rust_include_macro_target(an, source)));
                            found_inc = true;
                        } else {
                            let mut cc = an.walk();
                            for ch in an.children(&mut cc) {
                                astack.push(ch);
                            }
                        }
                    }
                    if !found_inc {
                        routes.push((false, None));
                    }
                }
                if include_s7_macro_args {
                    if let Some(op) = outer_attribute_path(node, source) {
                        if !is_builtin_attribute(&op) {
                            for s in extract_string_args_from_node(node, source) {
                                let v = if s.manifest_dir_relative {
                                    s.value.strip_prefix('/').unwrap_or(&s.value).to_string()
                                } else {
                                    s.value
                                };
                                routes.push((false, Some(v)));
                            }
                        }
                    }
                }
                continue;
            }
            "macro_definition" => {
                if macro_def_has_route(node, source) {
                    routes.push((false, None));
                }
                continue;
            }
            "macro_invocation" => {
                if let Some(name) = rust_macro_name(node, source) {
                    if matches!(name, "include" | "include_str" | "include_bytes") {
                        routes.push((false, rust_include_macro_target(node, source)));
                        continue;
                    }
                }
                if token_tree_has_route(node, source) {
                    routes.push((false, None));
                }
                if include_s7_macro_args {
                    let full_path = rust_macro_path(node, source);
                    if !is_safe_stdlib_macro(full_path) {
                        for s in extract_string_args_from_node(node, source) {
                            let v = if s.manifest_dir_relative {
                                s.value.strip_prefix('/').unwrap_or(&s.value).to_string()
                            } else {
                                s.value
                            };
                            routes.push((false, Some(v)));
                        }
                    }
                }
                continue;
            }
            "use_declaration" => {
                if token_tree_has_route(node, source) {
                    routes.push((false, None));
                }
                continue;
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }
    Some(routes)
}

/// Return true when `parent_source` parses cleanly as Rust, has no `#[path]`/`cfg_attr`/`include!`
/// or `macro_definition`, and every `mod <module>` declaration in it is directly gated by
/// `#[cfg(test)]` (Contract §5).
pub fn rust_parent_declares_only_cfg_test(
    parent_source: &str,
    module: &str,
    deadline: &Deadline,
) -> bool {
    let Ok(tree) = parse_tree(Lang::Rust, parent_source, deadline) else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() {
        return false;
    }
    // Disqualify if the parent has any #[path], cfg_attr, include*!, or macro_rules!.
    let mut check_stack = vec![root];
    while let Some(node) = check_stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => continue,
            "macro_definition" => return false,
            "attribute_item" | "inner_attribute_item" => {
                if !rust_attribute_routes(node, parent_source).is_empty() {
                    return false;
                }
                let mut ac = node.walk();
                let mut astack: Vec<Node<'_>> = node.children(&mut ac).collect();
                while let Some(an) = astack.pop() {
                    if matches!(an.kind(), "line_comment" | "block_comment" | "string_literal" | "raw_string_literal") {
                        continue;
                    }
                    if an.kind() == "identifier" {
                        let id = strip_raw_ident(node_text(an, parent_source));
                        if matches!(id, "path" | "cfg_attr") {
                            return false;
                        }
                    }
                    let mut c = an.walk();
                    for ch in an.children(&mut c) {
                        astack.push(ch);
                    }
                }
                continue;
            }
            "macro_invocation" => {
                if let Some(name) = rust_macro_name(node, parent_source) {
                    if matches!(name, "include" | "include_str" | "include_bytes") {
                        return false;
                    }
                }
                continue;
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    check_stack.push(child);
                }
            }
        }
    }

    // Walk top-level / module-body sibling lists to check every `mod <module>`.
    let mut found = false;
    let mut list_stack = vec![root];
    while let Some(container) = list_stack.pop() {
        let mut cursor = container.walk();
        let children: Vec<Node<'_>> = container.children(&mut cursor).collect();
        let mut prev_has_cfg_test = false;
        for child in children {
            match child.kind() {
                "line_comment" | "block_comment" => {}
                "attribute_item" => {
                    let sq = squash_ws(node_text(child, parent_source));
                    if sq == "#[cfg(test)]" {
                        prev_has_cfg_test = true;
                    }
                }
                "mod_item" => {
                    let is_target = child
                        .child_by_field_name("name")
                        .is_some_and(|n| strip_raw_ident(node_text(n, parent_source)) == strip_raw_ident(module));
                    if is_target {
                        let has_body = child.child_by_field_name("body").is_some();
                        if has_body || !prev_has_cfg_test {
                            return false;
                        }
                        found = true;
                    }
                    if let Some(body) = child.child_by_field_name("body") {
                        list_stack.push(body);
                    }
                    prev_has_cfg_test = false;
                }
                _ => {
                    prev_has_cfg_test = false;
                }
            }
        }
    }
    found
}

/// Emit a hazard or `test_path_hit` (D1: test exemptions never produce `clear`).
fn emit_hazard(
    out: &mut FindingSink,
    path: &str,
    line: usize,
    rule: &str,
    message: &str,
    in_test: bool,
    applies_in_test: bool,
) {
    if !in_test || applies_in_test {
        out.push(Finding::hazard(path, line, rule, message));
    } else {
        out.push(Finding::abstain(
            path,
            line,
            "test_path_hit",
            "hit in a test path or test module; test exemptions never make a hit clear",
        ));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanTimeout;

/// Scan a resolved workspace `macro_rules!` body under S6 (recursively across nested calls).
/// Returns `true` if the macro body (or a transitively called workspace macro) invokes an external
/// macro, so the caller should also check call-site string literal arguments for file routes.
#[allow(clippy::too_many_arguments)]
fn apply_workspace_macro_body(
    name: &str,
    line: usize,
    in_test: bool,
    path: &str,
    ws: &WorkspaceMacroIndex,
    visited: &mut HashSet<String>,
    out: &mut FindingSink,
) -> bool {
    if !visited.insert(name.to_string()) {
        return false;
    }
    let mut calls_external = false;
    if let Some(defs) = ws.workspace_macros.get(name) {
        for def in defs {
            if def.has_route {
                out.push(Finding::abstain(
                    path,
                    line,
                    "code_include",
                    "workspace macro body contains an include, #[path], fragment attribute, or file route (S6/S7)",
                ));
            }
            if !def.hazards.is_empty() {
                out.push(Finding::abstain(
                    path,
                    line,
                    "macro_unverified",
                    "workspace macro body contains a hazard token (S6/S7)",
                ));
                for &(rule, msg, applies_in_test) in &def.hazards {
                    emit_hazard(out, path, line, rule, msg, in_test, applies_in_test);
                }
            }
            for nested in &def.nested_calls {
                match resolve_macro_invocation(nested, &def.file_imports, Some(ws)) {
                    MacroResolution::StdCore => {}
                    MacroResolution::External => {
                        calls_external = true;
                    }
                    MacroResolution::WorkspaceMacro => {
                        let nested_name = rust_last_segment(nested);
                        if apply_workspace_macro_body(
                            nested_name,
                            line,
                            in_test,
                            path,
                            ws,
                            visited,
                            out,
                        ) {
                            calls_external = true;
                        }
                    }
                    MacroResolution::RootlessContextMissing | MacroResolution::Unresolved => {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "macro_unverified",
                            "workspace macro body invokes an unresolvable macro (S6/S7)",
                        ));
                    }
                }
            }
        }
    }
    calls_external
}

/// Check string literal / `concat!` arguments inside `arg_node` against existing files/dirs
/// relative to `crate_root` or `path` (S7).
#[allow(clippy::too_many_arguments)]
fn check_macro_arg_file_routes(
    arg_node: Node<'_>,
    source: &str,
    path: &str,
    line: usize,
    parsed: &ParsedDiff,
    ws: Option<&WorkspaceMacroIndex>,
    root: Option<&ContextRoot>,
    out: &mut FindingSink,
) {
    let (Some(ws), Some(root)) = (ws, root) else {
        return;
    };
    for arg in extract_string_args_from_node(arg_node, source) {
        if string_arg_resolves_to_file_or_dir(&arg, path, &ws.crate_root, parsed, root) {
            out.push(Finding::abstain(
                path,
                line,
                "code_include",
                "macro or attribute string literal argument resolves to an existing file or directory (S7)",
            ));
            return;
        }
    }
}

/// Resolve one macro invocation (`full_path`, optional argument `arg_node`) under S7 and scan its
/// workspace body / argument file routes as required.
#[allow(clippy::too_many_arguments)]
fn resolve_and_emit_macro_call(
    full_path: &str,
    name: &str,
    arg_node: Option<Node<'_>>,
    source: &str,
    line: usize,
    in_test: bool,
    path: &str,
    parsed: &ParsedDiff,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
    root: Option<&ContextRoot>,
    out: &mut FindingSink,
) {
    match resolve_macro_invocation(full_path, file_scope, ws) {
        MacroResolution::StdCore => {}
        MacroResolution::WorkspaceMacro => {
            if let Some(ws_idx) = ws {
                let mut visited = HashSet::new();
                let calls_external = apply_workspace_macro_body(
                    name,
                    line,
                    in_test,
                    path,
                    ws_idx,
                    &mut visited,
                    out,
                );
                if calls_external {
                    if let Some(an) = arg_node {
                        check_macro_arg_file_routes(
                            an,
                            source,
                            path,
                            line,
                            parsed,
                            Some(ws_idx),
                            root,
                            out,
                        );
                    }
                }
            }
        }
        MacroResolution::External => {
            if let Some(an) = arg_node {
                check_macro_arg_file_routes(an, source, path, line, parsed, ws, root, out);
            }
        }
        MacroResolution::RootlessContextMissing => {
            out.push(Finding::abstain(
                path,
                line,
                "context_missing",
                "cannot resolve non-stdlib macro invocation without --root (S7)",
            ));
        }
        MacroResolution::Unresolved => {
            if let Some(an) = arg_node {
                check_macro_arg_file_routes(an, source, path, line, parsed, ws, root, out);
            }
            out.push(Finding::abstain(
                path,
                line,
                "macro_unverified",
                "macro invocation could not be resolved to workspace, std/core, or pinned Cargo.lock dependency (S7)",
            ));
        }
    }
}

/// Extract comma-separated paths inside a `derive(...)` `token_tree`.
fn extract_derive_paths(tt: Node<'_>, source: &str) -> Vec<String> {
    let mut c = tt.walk();
    let children: Vec<Node<'_>> = tt
        .children(&mut c)
        .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
        .collect();
    if children.len() < 2 {
        return Vec::new();
    }
    let inner = &children[1..children.len() - 1];
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in inner {
        if ch.kind() == "," {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            cur.clear();
        } else {
            cur.push_str(node_text(*ch, source));
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    out
}

/// Resolve a `derive(...)` token tree under S7.
#[allow(clippy::too_many_arguments)]
fn check_derive_tt(
    tt: Node<'_>,
    source: &str,
    line: usize,
    path: &str,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
    out: &mut FindingSink,
) {
    for trait_path in extract_derive_paths(tt, source) {
        match resolve_derive_path(&trait_path, file_scope, ws) {
            MacroResolution::StdCore | MacroResolution::External => {}
            MacroResolution::RootlessContextMissing => {
                out.push(Finding::abstain(
                    path,
                    line,
                    "context_missing",
                    "cannot resolve non-stdlib derive without --root (S7)",
                ));
            }
            MacroResolution::WorkspaceMacro | MacroResolution::Unresolved => {
                out.push(Finding::abstain(
                    path,
                    line,
                    "macro_unverified",
                    "derive invocation could not be resolved to std/core or pinned Cargo.lock dependency (S7)",
                ));
            }
        }
    }
}

/// Check an external/custom attribute invocation (outer or inside `cfg_attr`) for route keys,
/// file-resolving string arguments, S6 token-tree hazards, and S7 resolution.
#[allow(clippy::too_many_arguments)]
fn check_attribute_invocation(
    attr_node: Node<'_>,
    outer_path: &str,
    source: &str,
    added_lines: &BTreeSet<usize>,
    touched_lines: &BTreeSet<usize>,
    added_hit: Option<usize>,
    touched_line: usize,
    in_test: bool,
    path: &str,
    parsed: &ParsedDiff,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
    root: Option<&ContextRoot>,
    out: &mut FindingSink,
) {
    let last_seg = rust_last_segment(outer_path);

    // Handle `#[derive(...)]` (resolve each trait when on an added line).
    if last_seg == "derive" && is_builtin_attribute(outer_path) {
        if let Some(line) = added_hit {
            let mut stack = vec![attr_node];
            while let Some(n) = stack.pop() {
                if n.kind() == "token_tree" {
                    check_derive_tt(n, source, line, path, file_scope, ws, out);
                    break;
                }
                let mut c = n.walk();
                for ch in n.children(&mut c) {
                    stack.push(ch);
                }
            }
        }
        return;
    }

    // Handle `#[cfg_attr(cond, attr1, attr2, ...)]`.
    if last_seg == "cfg_attr" && is_builtin_attribute(outer_path) {
        let mut stack = vec![attr_node];
        let mut tt_opt = None;
        while let Some(n) = stack.pop() {
            if n.kind() == "token_tree" {
                tt_opt = Some(n);
                break;
            }
            let mut c = n.walk();
            for ch in n.children(&mut c) {
                stack.push(ch);
            }
        }
        if let Some(tt) = tt_opt {
            let mut c = tt.walk();
            let children: Vec<Node<'_>> = tt
                .children(&mut c)
                .filter(|ch| !matches!(ch.kind(), "line_comment" | "block_comment"))
                .collect();
            if children.len() >= 2 {
                let inner = &children[1..children.len() - 1];
                // Split by top-level `,`, skipping item 0 (the cfg predicate).
                let mut items: Vec<&[Node<'_>]> = Vec::new();
                let mut start = 0;
                for i in 0..inner.len() {
                    if inner[i].kind() == "," {
                        items.push(&inner[start..i]);
                        start = i + 1;
                    }
                }
                if start < inner.len() {
                    items.push(&inner[start..]);
                }
                for item in items.into_iter().skip(1) {
                    if item.is_empty() {
                        continue;
                    }
                    // Collect leading path segments (`[::] ident (:: ident)*`).
                    let mut idx = 0;
                    let mut p = String::new();
                    if item[idx].kind() == "::" {
                        p.push_str("::");
                        idx += 1;
                    }
                    while idx < item.len()
                        && matches!(
                            item[idx].kind(),
                            "identifier" | "crate" | "self" | "super"
                        )
                    {
                        p.push_str(node_text(item[idx], source));
                        idx += 1;
                        if idx < item.len() && item[idx].kind() == "::" {
                            p.push_str("::");
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                    if p.is_empty() {
                        continue;
                    }
                    let item_last = rust_last_segment(&p);
                    if item_last == "derive" && is_builtin_attribute(&p) {
                        if let Some(line) = added_hit {
                            if let Some(dtt) = item.get(idx).filter(|n| n.kind() == "token_tree") {
                                check_derive_tt(*dtt, source, line, path, file_scope, ws, out);
                            }
                        }
                        continue;
                    }
                    if is_builtin_attribute(&p) {
                        continue;
                    }
                    // External/custom attribute inside cfg_attr: check route keys + file args + resolve.
                    if is_external_route_attr_key(item_last)
                        || item.iter().any(|n| {
                            n.kind() == "token_tree" && attr_tt_has_external_route_key(*n, source)
                        })
                    {
                        out.push(Finding::abstain(
                            path,
                            touched_line,
                            "code_include",
                            "external derive or attribute uses a path/file/folder/dir/template route key (S7)",
                        ));
                    }
                    for n in &item[idx..] {
                        check_macro_arg_file_routes(
                            *n,
                            source,
                            path,
                            touched_line,
                            parsed,
                            ws,
                            root,
                            out,
                        );
                    }
                    if let Some(line) = added_hit {
                        match resolve_attribute_path(&p, file_scope, ws) {
                            MacroResolution::StdCore | MacroResolution::External => {}
                            MacroResolution::RootlessContextMissing => {
                                out.push(Finding::abstain(
                                    path,
                                    line,
                                    "context_missing",
                                    "cannot resolve non-stdlib attribute without --root (S7)",
                                ));
                            }
                            MacroResolution::WorkspaceMacro | MacroResolution::Unresolved => {
                                out.push(Finding::abstain(
                                    path,
                                    line,
                                    "macro_unverified",
                                    "attribute invocation could not be resolved to std/core or pinned Cargo.lock dependency (S7)",
                                ));
                            }
                        }
                    }
                }
            }
        }
        return;
    }

    // Built-in Rust attributes (allow, cfg, test, inline, doc, repr, path, etc.).
    let res = resolve_attribute_path(outer_path, file_scope, ws);
    if res == MacroResolution::StdCore {
        return;
    }

    // Non-built-in attribute (external attribute/derive helper or workspace/unresolved attribute).
    // S7: attribute keys `path`, `file`, `folder`, `dir`, `template` -> code_include.
    if is_external_route_attr_key(last_seg) || attr_tt_has_external_route_key(attr_node, source) {
        out.push(Finding::abstain(
            path,
            touched_line,
            "code_include",
            "external derive or attribute uses a path/file/folder/dir/template route key (S7)",
        ));
    }
    // S7: string literal arguments resolving to existing files/dirs -> code_include.
    check_macro_arg_file_routes(attr_node, source, path, touched_line, parsed, ws, root, out);

    // S6: scan any token_tree inside the attribute for hazards and nested macro calls.
    let mut stack = vec![attr_node];
    while let Some(n) = stack.pop() {
        if n.kind() == "token_tree" {
            scan_token_tree_hazards(
                n,
                source,
                added_lines,
                touched_lines,
                file_scope,
                ws,
                root,
                parsed,
                in_test,
                path,
                out,
            );
            continue;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }

    // S7: resolve new/modified attribute invocation.
    if let Some(line) = added_hit {
        match res {
            MacroResolution::StdCore | MacroResolution::External => {}
            MacroResolution::RootlessContextMissing => {
                out.push(Finding::abstain(
                    path,
                    line,
                    "context_missing",
                    "cannot resolve non-stdlib attribute without --root (S7)",
                ));
            }
            MacroResolution::WorkspaceMacro | MacroResolution::Unresolved => {
                out.push(Finding::abstain(
                    path,
                    line,
                    "macro_unverified",
                    "attribute invocation could not be resolved to std/core or pinned Cargo.lock dependency (S7)",
                ));
            }
        }
    }
}

/// Scan flat tokens inside a Rust macro invocation's `token_tree` arguments (recursively) for
/// hazards and nested unseen macro calls (S6, S7).
#[allow(clippy::too_many_arguments)]
fn scan_token_tree_hazards(
    root_node: Node<'_>,
    source: &str,
    added_lines: &BTreeSet<usize>,
    touched_lines: &BTreeSet<usize>,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
    root: Option<&ContextRoot>,
    parsed: &ParsedDiff,
    in_test: bool,
    path: &str,
    out: &mut FindingSink,
) {
    let mut stack = vec![root_node];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if kind == "line_comment" {
            if let Some(line) = first_overlap(node, added_lines) {
                if node_text(node, source).contains("CORPUS_CANARY_RS") {
                    out.push(Finding::advisory(
                        path,
                        line,
                        "corpus_canary_rs",
                        "C2a corpus scan canary",
                    ));
                }
            }
            continue;
        }
        if matches!(
            kind,
            "block_comment" | "string_literal" | "raw_string_literal" | "char_literal"
        ) {
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut cursor)
            .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
            .collect();
        for i in 0..children.len() {
            let ch = children[i];
            let ch_kind = ch.kind();
            let ch_text = node_text(ch, source);
            let added_line = first_overlap(ch, added_lines);
            let touched_line = first_overlap(ch, touched_lines);

            if let Some(line) = added_line {
                if ch_kind == "unsafe" || (ch_kind == "identifier" && strip_raw_ident(ch_text) == "unsafe") {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.unsafe",
                        "new unsafe block, fn or impl",
                        in_test,
                        false,
                    );
                } else if ch_kind == "static"
                    && children.get(i + 1).is_some_and(|n| {
                        n.kind() == "mutable_specifier" || node_text(*n, source) == "mut"
                    })
                {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.static_mut",
                        "static mut is shared mutable state without synchronization",
                        in_test,
                        false,
                    );
                } else if ch_kind == "identifier" {
                    let ident = strip_raw_ident(ch_text);
                    let next_is_bang = children.get(i + 1).is_some_and(|n| n.kind() == "!");
                    if next_is_bang && matches!(ident, "todo" | "unimplemented" | "dbg") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.placeholder_macro",
                            "todo!/unimplemented!/dbg! left in non-test code",
                            in_test,
                            false,
                        );
                    } else if ident == "set_len"
                        && i > 0
                        && children[i - 1].kind() == "."
                    {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.unchecked_access",
                            "unchecked access skips a bounds, UTF-8 or validity check",
                            in_test,
                            false,
                        );
                    } else if ident == "mem"
                        && children.get(i + 1).is_some_and(|n| n.kind() == "::")
                        && children.get(i + 2).is_some_and(|n| n.kind() == "identifier")
                    {
                        let rhs = strip_raw_ident(node_text(children[i + 2], source));
                        if matches!(rhs, "uninitialized" | "zeroed") {
                            emit_hazard(
                                out,
                                path,
                                line,
                                "rust.uninit_memory",
                                "uninitialized or zeroed memory may be an invalid value",
                                in_test,
                                false,
                            );
                        } else if rhs == "forget" {
                            emit_hazard(
                                out,
                                path,
                                line,
                                "rust.mem_forget",
                                "mem::forget skips a destructor (leak or lost unlock)",
                                in_test,
                                false,
                            );
                        }
                    } else if matches!(
                        ident,
                        "get_unchecked"
                            | "get_unchecked_mut"
                            | "from_utf8_unchecked"
                            | "unwrap_unchecked"
                            | "unreachable_unchecked"
                            | "from_raw_parts"
                            | "from_raw_parts_mut"
                    ) {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.unchecked_access",
                            "unchecked access skips a bounds, UTF-8 or validity check",
                            in_test,
                            false,
                        );
                    } else if matches!(ident, "transmute" | "transmute_copy") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.transmute",
                            "mem::transmute reinterprets bits without a type check",
                            in_test,
                            false,
                        );
                    } else if ident == "assume_init" {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.uninit_memory",
                            "uninitialized or zeroed memory may be an invalid value",
                            in_test,
                            false,
                        );
                    }
                }
            }

            // S7: nested macro invocation inside a token_tree (`ident !`) on a touched line.
            if let Some(line) = touched_line {
                if ch_kind == "identifier" && children.get(i + 1).is_some_and(|n| n.kind() == "!") {
                    let ident = strip_raw_ident(ch_text);
                    if !matches!(
                        ident,
                        "todo" | "unimplemented" | "dbg" | "include" | "include_str" | "include_bytes"
                    ) {
                        // Collect any leading `[::] path::` prefix if present.
                        let mut start_idx = i;
                        while start_idx >= 2
                            && children[start_idx - 1].kind() == "::"
                            && matches!(
                                children[start_idx - 2].kind(),
                                "identifier" | "crate" | "self" | "super"
                            )
                        {
                            start_idx -= 2;
                        }
                        let leading = start_idx >= 1 && children[start_idx - 1].kind() == "::";
                        let mut full_path = String::new();
                        if leading {
                            full_path.push_str("::");
                        }
                        for n in &children[start_idx..=i] {
                            full_path.push_str(node_text(*n, source));
                        }
                        let arg_tt = children.get(i + 2).copied().filter(|n| n.kind() == "token_tree");
                        resolve_and_emit_macro_call(
                            &full_path,
                            ident,
                            arg_tt,
                            source,
                            line,
                            in_test,
                            path,
                            parsed,
                            file_scope,
                            ws,
                            root,
                            out,
                        );
                    }
                }
            }

            if ch_kind == "token_tree" {
                stack.push(ch);
            }
        }
    }
}

/// Extract comment-free, whitespace-stripped text of an attribute node for hazard detection.
fn attr_tokens_squashed(attr_node: Node<'_>, source: &str) -> String {
    let mut out = String::new();
    let mut stack = vec![attr_node];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "line_comment" | "block_comment") {
            continue;
        }
        if node.child_count() == 0 {
            let t = node_text(node, source);
            if node.kind() == "identifier" {
                out.push_str(strip_raw_ident(t));
            } else {
                for ch in t.chars() {
                    if !ch.is_ascii_whitespace() {
                        out.push(ch);
                    }
                }
            }
        } else {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut c).collect();
            for ch in children.into_iter().rev() {
                stack.push(ch);
            }
        }
    }
    out
}

/// Scan a complete Rust post-image for S7 macro/derive/attribute routes for `gate-diff`
/// (workspace/path-dep macro bodies emitting routes, and external macro/attribute string-arg or
/// key routes -> `code_include`).
#[allow(clippy::too_many_arguments)]
pub fn scan_rust_s7_routes_for_gate_diff(
    source: &str,
    added_lines: &BTreeSet<usize>,
    touched_lines: &BTreeSet<usize>,
    path: &str,
    parsed: &ParsedDiff,
    ws_macros: Option<&WorkspaceMacroIndex>,
    context_root: Option<&ContextRoot>,
    deadline: &Deadline,
    out: &mut FindingSink,
) {
    let Ok(tree) = parse_tree(Lang::Rust, source, deadline) else {
        return;
    };
    let root = tree.root_node();
    if root.has_error() {
        return;
    }
    let file_scope = FileImportScope::from_tree(root, source);
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
        ) {
            continue;
        }
        let added_hit = first_overlap(node, added_lines);
        let touched_hit = first_overlap(node, touched_lines);
        if matches!(kind, "attribute_item" | "inner_attribute_item") {
            if let Some(line) = touched_hit {
                if let Some(outer_path) = outer_attribute_path(node, source) {
                    check_attribute_invocation(
                        node,
                        &outer_path,
                        source,
                        added_lines,
                        touched_lines,
                        added_hit,
                        line,
                        false,
                        path,
                        parsed,
                        &file_scope,
                        ws_macros,
                        context_root,
                        out,
                    );
                }
            }
            continue;
        }
        if kind == "macro_invocation" {
            if let Some(line) = touched_hit {
                let name = rust_macro_name(node, source).unwrap_or("");
                let full_path = rust_macro_path(node, source);
                if !matches!(
                    name,
                    "todo" | "unimplemented" | "dbg" | "include" | "include_str" | "include_bytes"
                ) {
                    resolve_and_emit_macro_call(
                        full_path,
                        name,
                        Some(node),
                        source,
                        line,
                        false,
                        path,
                        parsed,
                        &file_scope,
                        ws_macros,
                        context_root,
                        out,
                    );
                }
            }
            continue;
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
}

/// Resolve every relative target path of a `#[path]` or `include*!` route from `from_file`
/// for V3 routed-file tracking.
fn record_route_targets(
    from_file: &str,
    target: &str,
    is_path: bool,
    routed_files: &mut HashSet<String>,
    routed_dirs: &mut Vec<String>,
) {
    let (dir, base) = from_file.rsplit_once('/').unwrap_or(("", from_file));
    let mut bases = vec![dir.to_string()];
    if let Some(stem) = base.strip_suffix(".rs") {
        if is_path && !matches!(stem, "mod" | "lib" | "main") {
            bases.push(if dir.is_empty() {
                stem.to_string()
            } else {
                format!("{dir}/{stem}")
            });
        }
    }
    for b in bases {
        if let Some(resolved) = super::verify::join_rel(&b, target) {
            if !resolved.is_empty() {
                routed_files.insert(resolved.clone());
                routed_dirs.push(resolved);
            }
        }
    }
}

/// Scan a complete Rust post-image with tree-sitter.
#[allow(clippy::too_many_arguments)]
pub fn scan_rust_post_image(
    source: &str,
    added_lines: &BTreeSet<usize>,
    touched_lines: &BTreeSet<usize>,
    in_test: bool,
    path: &str,
    parsed: &ParsedDiff,
    edition_ge_2021: bool,
    ws_macros: Option<&WorkspaceMacroIndex>,
    context_root: Option<&ContextRoot>,
    routed_files: &mut HashSet<String>,
    routed_dirs: &mut Vec<String>,
    deadline: &Deadline,
    out: &mut FindingSink,
) -> Result<(), ScanTimeout> {
    let tree = match parse_tree(Lang::Rust, source, deadline) {
        Ok(t) => t,
        Err(ParseAbort::TooLarge) => {
            out.push(Finding::abstain(
                path,
                0,
                "input_too_large",
                "post-image exceeds 2 MiB tree-sitter parse cap",
            ));
            return Ok(());
        }
        Err(ParseAbort::Timeout) => return Err(ScanTimeout),
        Err(ParseAbort::Failed) => {
            out.push(Finding::abstain(
                path,
                0,
                "parse_error",
                "tree-sitter failed to parse Rust post-image",
            ));
            return Ok(());
        }
    };

    // Precedence: parse reasons come before route reasons and rule hits.
    if check_parse_errors(&tree, added_lines, path, out) {
        return Ok(());
    }

    // S4: c"..." / cr#"..."# literals require crate edition >= 2021 verified from parent Cargo.toml.
    if !edition_ge_2021 {
        if let Some(line) = first_c_string_literal_line(&tree, source) {
            out.push(Finding::abstain(
                path,
                line,
                "parse_error",
                "c\"/cr# string literal requires Rust edition 2021 or later verified from parent Cargo.toml (S4)",
            ));
            return Ok(());
        }
    }

    let root = tree.root_node();
    let file_scope = FileImportScope::from_tree(root, source);

    let mut stack = vec![(root, false)]; // (node, inside_attr)
    while let Some((node, inside_attr)) = stack.pop() {
        let kind = node.kind();
        if kind == "line_comment" {
            if let Some(line) = first_overlap(node, added_lines) {
                if node_text(node, source).contains("CORPUS_CANARY_RS") {
                    out.push(Finding::advisory(
                        path,
                        line,
                        "corpus_canary_rs",
                        "C2a corpus scan canary",
                    ));
                }
            }
            continue;
        }
        if matches!(
            kind,
            "block_comment" | "string_literal" | "raw_string_literal" | "char_literal"
        ) {
            continue;
        }
        let added_hit = first_overlap(node, added_lines);
        let touched_hit = first_overlap(node, touched_lines);

        // --- Attributes: hazards + #[path] / cfg_attr routes + S7 derive/attr resolution ---
        if matches!(kind, "attribute_item" | "inner_attribute_item") {
            if let Some(line) = added_hit {
                let sq = attr_tokens_squashed(node, source);
                if sq.contains("#[ignore")
                    || sq.contains("#![ignore")
                    || (sq.contains("cfg_attr(") && (sq.contains(",ignore)") || sq.contains(",ignore=") || sq.contains(",ignore,")))
                {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.test_ignored",
                        "test marked #[ignore]: a check stops running",
                        in_test,
                        true,
                    );
                }
                if sq.contains("#[allow(unused_must_use)]")
                    || sq.contains("#![allow(unused_must_use)]")
                    || (sq.contains("cfg_attr(") && sq.contains("allow(unused_must_use)"))
                {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.ignored_must_use",
                        "unused_must_use suppressed: a Result may be dropped silently",
                        in_test,
                        false,
                    );
                }
            }
            if let Some(line) = touched_hit {
                let path_routes = rust_attribute_routes(node, source);
                for (is_path, target) in &path_routes {
                    if !target
                        .as_deref()
                        .is_some_and(|t| route_target_scanned(parsed, path, t, *is_path))
                    {
                        if let Some(t) = target.as_deref() {
                            record_route_targets(path, t, *is_path, routed_files, routed_dirs);
                        }
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "#[path] brings in code that is not a new .rs file scanned in this diff",
                        ));
                    }
                }
                if path_routes.is_empty() && token_tree_has_route(node, source) {
                    // e.g. `#[doc = include_str!("../README.md")]`
                    out.push(Finding::abstain(
                        path,
                        line,
                        "code_include",
                        "attribute contains an include or #[path] route",
                    ));
                }
                if let Some(outer_path) = outer_attribute_path(node, source) {
                    check_attribute_invocation(
                        node,
                        &outer_path,
                        source,
                        added_lines,
                        touched_lines,
                        added_hit,
                        line,
                        in_test,
                        path,
                        parsed,
                        &file_scope,
                        ws_macros,
                        context_root,
                        out,
                    );
                }
            }
            continue;
        }

        // --- macro_rules! definitions (S6) ---
        if kind == "macro_definition" {
            if let Some(line) = touched_hit {
                out.push(Finding::abstain(
                    path,
                    line,
                    "macro_unverified",
                    "macro_rules! definition on a touched line",
                ));
                if macro_def_has_route(node, source) {
                    out.push(Finding::abstain(
                        path,
                        line,
                        "code_include",
                        "macro_rules! body contains an include, #[path], or fragment attribute route",
                    ));
                }
            }
            continue;
        }

        // --- Macro invocations (S5, S6, S7) ---
        if kind == "macro_invocation" {
            let name = rust_macro_name(node, source).unwrap_or("");
            let full_path = rust_macro_path(node, source);
            if let Some(line) = added_hit {
                if matches!(name, "todo" | "unimplemented" | "dbg") {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.placeholder_macro",
                        "todo!/unimplemented!/dbg! left in non-test code",
                        in_test,
                        false,
                    );
                }
            }
            if let Some(line) = touched_hit {
                if matches!(name, "include" | "include_str" | "include_bytes") {
                    let target = rust_include_macro_target(node, source);
                    if !target
                        .as_deref()
                        .is_some_and(|t| route_target_scanned(parsed, path, t, false))
                    {
                        if let Some(t) = target.as_deref() {
                            record_route_targets(path, t, false, routed_files, routed_dirs);
                        }
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "include!/include_str!/include_bytes! brings in code that is not a new .rs file scanned in this diff",
                        ));
                    }
                } else {
                    if !matches!(name, "todo" | "unimplemented" | "dbg") {
                        resolve_and_emit_macro_call(
                            full_path,
                            name,
                            Some(node),
                            source,
                            line,
                            in_test,
                            path,
                            parsed,
                            &file_scope,
                            ws_macros,
                            context_root,
                            out,
                        );
                    }
                    if token_tree_has_route(node, source) {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "macro invocation contains an include or #[path] route",
                        ));
                    }
                }
            }
            // S6: scan flat tokens inside the macro's token_tree arguments for hazards and
            // nested macro invocations.
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.kind() == "token_tree" {
                    scan_token_tree_hazards(
                        ch,
                        source,
                        added_lines,
                        touched_lines,
                        &file_scope,
                        ws_macros,
                        context_root,
                        parsed,
                        in_test,
                        path,
                        out,
                    );
                }
            }
            continue;
        }

        // --- use_declaration aliasing include/include_str/include_bytes ---
        if kind == "use_declaration" {
            if let Some(line) = touched_hit {
                if token_tree_has_route(node, source) {
                    out.push(Finding::abstain(
                        path,
                        line,
                        "code_include",
                        "use declaration imports include/include_str/include_bytes",
                    ));
                }
            }
        }

        // --- Rust hazards on added lines ---
        if let Some(line) = added_hit {
            match kind {
                "unsafe_block" => {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.unsafe",
                        "new unsafe block, fn or impl",
                        in_test,
                        false,
                    );
                }
                "function_item" | "function_signature_item" => {
                    let mut c = node.walk();
                    let has_unsafe = node.children(&mut c).any(|ch| {
                        ch.kind() == "function_modifiers" && {
                            let mut mc = ch.walk();
                            let found = ch.children(&mut mc).any(|m| m.kind() == "unsafe");
                            found
                        }
                    });
                    if has_unsafe {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.unsafe",
                            "new unsafe block, fn or impl",
                            in_test,
                            false,
                        );
                    }
                }
                "impl_item" | "trait_item" | "foreign_mod_item" | "extern_crate_declaration" => {
                    let mut c = node.walk();
                    if node.children(&mut c).any(|ch| ch.kind() == "unsafe") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.unsafe",
                            "new unsafe block, fn or impl",
                            in_test,
                            false,
                        );
                    }
                }
                "static_item" => {
                    let mut c = node.walk();
                    if node.children(&mut c).any(|ch| ch.kind() == "mutable_specifier") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.static_mut",
                            "static mut is shared mutable state without synchronization",
                            in_test,
                            false,
                        );
                    }
                }
                "field_expression" => {
                    if node
                        .child_by_field_name("field")
                        .is_some_and(|f| strip_raw_ident(node_text(f, source)) == "set_len")
                    {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.unchecked_access",
                            "unchecked access skips a bounds, UTF-8 or validity check",
                            in_test,
                            false,
                        );
                    }
                }
                "scoped_identifier" => {
                    let sq: String = squash_ws(node_text(node, source))
                        .split("::")
                        .map(strip_raw_ident)
                        .collect::<Vec<_>>()
                        .join("::");
                    if sq.ends_with("mem::uninitialized") || sq.ends_with("mem::zeroed") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.uninit_memory",
                            "uninitialized or zeroed memory may be an invalid value",
                            in_test,
                            false,
                        );
                    }
                    if sq.ends_with("mem::forget") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.mem_forget",
                            "mem::forget skips a destructor (leak or lost unlock)",
                            in_test,
                            false,
                        );
                    }
                }
                "identifier" | "field_identifier" if !inside_attr => {
                    let text = strip_raw_ident(node_text(node, source));
                    if matches!(
                        text,
                        "get_unchecked"
                            | "get_unchecked_mut"
                            | "from_utf8_unchecked"
                            | "unwrap_unchecked"
                            | "unreachable_unchecked"
                            | "from_raw_parts"
                            | "from_raw_parts_mut"
                    ) {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.unchecked_access",
                            "unchecked access skips a bounds, UTF-8 or validity check",
                            in_test,
                            false,
                        );
                    } else if matches!(text, "transmute" | "transmute_copy") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.transmute",
                            "mem::transmute reinterprets bits without a type check",
                            in_test,
                            false,
                        );
                    } else if text == "assume_init" {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.uninit_memory",
                            "uninitialized or zeroed memory may be an invalid value",
                            in_test,
                            false,
                        );
                    }
                }
                _ => {}
            }
        }

        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push((ch, inside_attr));
        }
    }
    Ok(())
}

/// True when a Python AST expression node is a string or numeric literal (for `py.is_literal`).
fn is_py_literal_node(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "string" | "concatenated_string" | "integer" | "float" => true,
        "unary_operator" => {
            let text = node_text(node, source).trim_start();
            text.starts_with('-')
                && node
                    .child_by_field_name("argument")
                    .is_some_and(|a| matches!(a.kind(), "integer" | "float"))
        }
        _ => false,
    }
}

/// Scan a complete Python post-image with tree-sitter.
pub fn scan_python_post_image(
    source: &str,
    added_lines: &BTreeSet<usize>,
    in_test: bool,
    path: &str,
    deadline: &Deadline,
    out: &mut FindingSink,
) -> Result<(), ScanTimeout> {
    let tree = match parse_tree(Lang::Python, source, deadline) {
        Ok(t) => t,
        Err(ParseAbort::TooLarge) => {
            out.push(Finding::abstain(
                path,
                0,
                "input_too_large",
                "post-image exceeds 2 MiB tree-sitter parse cap",
            ));
            return Ok(());
        }
        Err(ParseAbort::Timeout) => return Err(ScanTimeout),
        Err(ParseAbort::Failed) => {
            out.push(Finding::abstain(
                path,
                0,
                "parse_error",
                "tree-sitter failed to parse Python post-image",
            ));
            return Ok(());
        }
    };

    if check_parse_errors(&tree, added_lines, path, out) {
        return Ok(());
    }

    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if kind == "comment" {
            if let Some(line) = first_overlap(node, added_lines) {
                if node_text(node, source).contains("CORPUS_CANARY_PY") {
                    out.push(Finding::advisory(
                        path,
                        line,
                        "corpus_canary_py",
                        "C2a corpus scan canary",
                    ));
                }
            }
            continue;
        }
        // Skip raw string literal text; DO descend into `string` so `interpolation`
        // (f-string replacement fields) is scanned as code!
        if matches!(
            kind,
            "string_content" | "string_start" | "string_end" | "escape_sequence"
        ) {
            continue;
        }

        if let Some(line) = first_overlap(node, added_lines) {
            match kind {
                "identifier" => {
                    let text = node_text(node, source);
                    if !text.is_ascii() {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "python_non_ascii_code",
                            "non-ASCII identifier in Python code (NFKC normalization)",
                        ));
                    }
                }
                "decorator" => {
                    let sq = squash_ws(node_text(node, source));
                    if sq.starts_with("@pytest.mark.skip") || sq.starts_with("@unittest.skip") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "py.test_skipped",
                            "test skipped: a check stops running",
                            in_test,
                            true,
                        );
                    }
                }
                "assert_statement" => {
                    let mut c = node.walk();
                    let first_expr = node
                        .children(&mut c)
                        .find(|ch| ch.is_named() && ch.kind() != "comment");
                    if first_expr.is_some_and(|e| e.kind() == "tuple") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "py.assert_tuple",
                            "assert on a parenthesized tuple is always true",
                            in_test,
                            true,
                        );
                    }
                }
                "comparison_operator" => {
                    let mut c = node.walk();
                    let children: Vec<Node<'_>> = node
                        .children(&mut c)
                        .filter(|ch| ch.kind() != "comment")
                        .collect();
                    let mut hit = false;
                    for i in 0..children.len() {
                        if matches!(children[i].kind(), "is" | "is not")
                            && children
                                .get(i + 1)
                                .is_some_and(|rhs| is_py_literal_node(*rhs, source))
                        {
                            hit = true;
                            break;
                        }
                    }
                    if hit {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "py.is_literal",
                            "identity comparison with a literal (`is` instead of `==`)",
                            in_test,
                            true,
                        );
                    }
                }
                "call" => {
                    if let Some(func) = node.child_by_field_name("function") {
                        let f_kind = func.kind();
                        let f_text = node_text(func, source);
                        if f_kind == "identifier" {
                            if matches!(f_text, "eval" | "exec") {
                                emit_hazard(
                                    out,
                                    path,
                                    line,
                                    "py.eval_exec",
                                    "eval/exec runs dynamic code",
                                    in_test,
                                    false,
                                );
                            } else if f_text == "breakpoint" {
                                emit_hazard(
                                    out,
                                    path,
                                    line,
                                    "py.debugger",
                                    "debugger hook left in non-test code",
                                    in_test,
                                    false,
                                );
                            }
                        } else {
                            let f_sq = squash_ws(f_text);
                            if f_sq == "pytest.skip" {
                                emit_hazard(
                                    out,
                                    path,
                                    line,
                                    "py.test_skipped",
                                    "test skipped: a check stops running",
                                    in_test,
                                    true,
                                );
                            } else if matches!(f_sq.as_str(), "os.system" | "os.popen") {
                                emit_hazard(
                                    out,
                                    path,
                                    line,
                                    "py.os_system",
                                    "os.system/os.popen runs a shell command",
                                    in_test,
                                    false,
                                );
                            } else if f_sq == "pdb.set_trace" {
                                emit_hazard(
                                    out,
                                    path,
                                    line,
                                    "py.debugger",
                                    "debugger hook left in non-test code",
                                    in_test,
                                    false,
                                );
                            } else if matches!(
                                f_sq.as_str(),
                                "pickle.load"
                                    | "pickle.loads"
                                    | "cPickle.load"
                                    | "marshal.load"
                                    | "marshal.loads"
                                    | "shelve.open"
                            ) {
                                emit_hazard(
                                    out,
                                    path,
                                    line,
                                    "py.unsafe_deserialize",
                                    "pickle/marshal deserialization of possibly untrusted data",
                                    in_test,
                                    false,
                                );
                            } else if f_sq == "yaml.unsafe_load" {
                                emit_hazard(
                                    out,
                                    path,
                                    line,
                                    "py.yaml_unsafe_load",
                                    "yaml.load without a safe loader can construct arbitrary objects",
                                    in_test,
                                    false,
                                );
                            } else if f_sq == "yaml.load" {
                                let args_text = node
                                    .child_by_field_name("arguments")
                                    .map(|a| node_text(a, source))
                                    .unwrap_or("");
                                if !args_text.contains("SafeLoader")
                                    && !args_text.contains("CSafeLoader")
                                    && !args_text.contains("BaseLoader")
                                {
                                    emit_hazard(
                                        out,
                                        path,
                                        line,
                                        "py.yaml_unsafe_load",
                                        "yaml.load without a safe loader can construct arbitrary objects",
                                        in_test,
                                        false,
                                    );
                                }
                            }
                        }
                    }
                }
                "keyword_argument" => {
                    let name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, source));
                    let val_kind = node.child_by_field_name("value").map(|v| v.kind());
                    if name == Some("shell") && val_kind == Some("true") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "py.shell_true",
                            "subprocess with shell=True",
                            in_test,
                            false,
                        );
                    } else if name == Some("verify") && val_kind == Some("false") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "py.tls_verify_off",
                            "TLS certificate verification disabled",
                            in_test,
                            false,
                        );
                    }
                }
                "except_clause" => {
                    let mut c = node.walk();
                    let named: Vec<Node<'_>> = node
                        .children(&mut c)
                        .filter(|ch| ch.is_named() && ch.kind() != "comment")
                        .collect();
                    // Bare except: the only named child is `block`.
                    if named.len() == 1 && named[0].kind() == "block" {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "py.bare_except",
                            "bare except also swallows KeyboardInterrupt and SystemExit",
                            in_test,
                            false,
                        );
                    }
                    if let Some(block) = named.iter().find(|ch| ch.kind() == "block") {
                        let mut bc = block.walk();
                        let stmts: Vec<Node<'_>> = block
                            .children(&mut bc)
                            .filter(|ch| ch.is_named() && ch.kind() != "comment")
                            .collect();
                        if stmts.len() == 1 && stmts[0].kind() == "pass_statement" {
                            emit_hazard(
                                out,
                                path,
                                line,
                                "py.except_pass",
                                "exception silently discarded",
                                in_test,
                                false,
                            );
                        }
                    }
                }
                "default_parameter" | "typed_default_parameter" => {
                    if let Some(val) = node.child_by_field_name("value") {
                        let mutable = match val.kind() {
                            "list" | "dictionary" => true,
                            "call" => val
                                .child_by_field_name("function")
                                .map(|f| node_text(f, source))
                                .is_some_and(|n| {
                                    matches!(n, "set" | "list" | "dict" | "defaultdict")
                                }),
                            _ => false,
                        };
                        if mutable {
                            emit_hazard(
                                out,
                                path,
                                line,
                                "py.mutable_default",
                                "mutable default argument is shared across calls",
                                in_test,
                                false,
                            );
                        }
                    }
                }
                "import_statement" | "import_from_statement" => {
                    let sq = squash_ws(node_text(node, source));
                    if sq == "importpdb"
                        || sq == "importipdb"
                        || sq.starts_with("importpdb,")
                        || sq.starts_with("importipdb,")
                        || sq.starts_with("importpdbas")
                        || sq.starts_with("importipdbas")
                        || sq.starts_with("frompdbimport")
                        || sq.starts_with("fromipdbimport")
                    {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "py.debugger",
                            "debugger hook left in non-test code",
                            in_test,
                            false,
                        );
                    }
                }
                _ => {}
            }
        }

        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    Ok(())
}
