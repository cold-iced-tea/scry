//! Tree-sitter AST scanner for Rust and Python post-images.
//!
//! Replaces the hand-written line lexer and dual-reading machinery. Every rule and code route is
//! evaluated on syntax nodes of a complete post-change file, parsed with `tree-sitter` 0.25,
//! `tree-sitter-rust` 0.24, and `tree-sitter-python` 0.25.

use super::context::ContextRoot;
use super::contract::{Finding, FindingSink};
use super::diff::{Deadline, ParsedDiff};
use super::macros::{
    external_macro_args_has_unresolved_route, extract_string_args_from_node, is_builtin_attribute,
    is_external_route_attr_key, is_safe_stdlib_macro, outer_attribute_path,
    resolve_attribute_path_in_mod, resolve_derive_path_in_mod, resolve_macro_invocation_in_mod,
    string_arg_resolves_to_file_or_dir, unquote_rust_string_loose, FileImportScope,
    MacroResolution, WorkspaceMacroIndex,
};
use super::verify::route_target_scanned;
use std::collections::{BTreeSet, HashMap, HashSet};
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

/// Unquote a plain relative Rust `string_literal` or `raw_string_literal` node (no escape
/// sequences in regular strings, non-empty, not absolute) (S8/S9 addendum + R18).
pub(crate) fn plain_rust_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "string_literal" => {
            let text = node_text(node, source);
            let inner = text.strip_prefix('"')?.strip_suffix('"')?;
            (!inner.is_empty() && !inner.contains('\\') && !inner.starts_with('/'))
                .then(|| inner.to_string())
        }
        "raw_string_literal" => {
            // R18: `r"..."` and `r#"..."#` are exact literals (not byte/c raw strings).
            let text = node_text(node, source).trim();
            if !text.starts_with('r') {
                return None;
            }
            let inner = unquote_rust_string_loose(text)?;
            (!inner.is_empty() && !inner.starts_with('/')).then_some(inner)
        }
        _ => None,
    }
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
/// R24 / R30: One route extracted from a Rust file for S9 non-code reachability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S9RustRoute {
    /// Exact repo-relative path resolved by rustc/Cargo rules (`#[path]` with R24 inline-mod
    /// base directory, or `include*!` relative to file dir).
    ResolvedPath(String),
    /// String literal argument to a non-std/non-noread macro or external attribute; matched
    /// relative to both the invoking file's dir and its crate root (S7 / R30).
    MacroStringArg(String),
    /// Unresolved route (non-literal `#[path]`/`include*!`, path leaving root, or R10
    /// non-literal argument to an external macro) -> `code_reach_unproven`.
    Unresolved,
}

/// R24: Compute rustc's initial module directory for `file_path`:
/// - `file_dir` when `is_target_root` or filename is `lib.rs`, `main.rs`, `mod.rs`, or `build.rs`;
/// - `file_dir + "/" + stem` otherwise.
pub(crate) fn rustc_initial_mod_dir(file_path: &str, is_target_root: bool) -> (String, String) {
    let (file_dir, fname) = file_path.rsplit_once('/').unwrap_or(("", file_path));
    let mod_dir = if is_target_root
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
    (file_dir.to_string(), mod_dir)
}

/// Return every `#[path]` and `include*!` route in a Rust file (for legacy callers).
/// Returns `None` if parsing fails or the tree contains syntax errors (fail-closed).
pub fn rust_file_routes(
    source: &str,
    deadline: &Deadline,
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
    Some(routes)
}

/// Collect every route in a Rust file for S9 non-code reachability, with exact R24 module-path
/// tracking (`mod` / inline `mod` / `#[path]` on inline `mod`), R30 macro binding resolution
/// (including crate-root `#[macro_use] extern crate`), R6 no-read macro exemptions, and R10
/// unresolvable dependency-macro arguments.
pub fn rust_file_routes_for_s9_with_ws(
    source: &str,
    calling_file: &str,
    is_target_root: bool,
    ws_macros: Option<&WorkspaceMacroIndex>,
    deadline: &Deadline,
) -> Option<Vec<S9RustRoute>> {
    let tree = parse_tree(Lang::Rust, source, deadline).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let file_scope = FileImportScope::from_tree(root, source);
    let (file_dir, initial_mod_dir) = rustc_initial_mod_dir(calling_file, is_target_root);
    let mut routes: Vec<S9RustRoute> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn walk_s9_container(
        container: Node<'_>,
        source: &str,
        calling_file: &str,
        file_dir: &str,
        mod_dir: &str,
        in_inline_mod: bool,
        cur_mod: &[String],
        file_scope: &FileImportScope,
        ws_macros: Option<&WorkspaceMacroIndex>,
        routes: &mut Vec<S9RustRoute>,
    ) {
        let path_attr_base = if in_inline_mod { mod_dir } else { file_dir };
        let mut c = container.walk();
        let children: Vec<Node<'_>> = container.children(&mut c).collect();
        let mut pending_path_attrs: Vec<Option<String>> = Vec::new();

        for ch in children {
            match ch.kind() {
                "line_comment" | "block_comment" => continue,
                "attribute_item" => {
                    let attr_routes = rust_attribute_routes(ch, source);
                    for (is_path, tgt) in &attr_routes {
                        if *is_path {
                            pending_path_attrs.push(tgt.clone());
                        } else if let Some(t) = tgt {
                            if let Some(resolved) = super::verify::join_rel(file_dir, t) {
                                routes.push(S9RustRoute::ResolvedPath(resolved));
                            } else {
                                routes.push(S9RustRoute::Unresolved);
                            }
                        } else {
                            routes.push(S9RustRoute::Unresolved);
                        }
                    }
                    collect_attr_extra_s9_routes(
                        ch,
                        source,
                        file_dir,
                        &attr_routes,
                        routes,
                    );
                }
                "inner_attribute_item" => {
                    let attr_routes = rust_attribute_routes(ch, source);
                    for (is_path, tgt) in &attr_routes {
                        let base = if *is_path { path_attr_base } else { file_dir };
                        if let Some(t) = tgt {
                            if let Some(resolved) = super::verify::join_rel(base, t) {
                                routes.push(S9RustRoute::ResolvedPath(resolved));
                            } else {
                                routes.push(S9RustRoute::Unresolved);
                            }
                        } else {
                            routes.push(S9RustRoute::Unresolved);
                        }
                    }
                    collect_attr_extra_s9_routes(
                        ch,
                        source,
                        file_dir,
                        &attr_routes,
                        routes,
                    );
                }
                "mod_item" => {
                    let path_attrs = std::mem::take(&mut pending_path_attrs);
                    let mod_name = ch
                        .child_by_field_name("name")
                        .and_then(|n| source.get(n.byte_range()))
                        .map(|s| strip_raw_ident(s.trim()))
                        .unwrap_or("");
                    if let Some(body) = ch.child_by_field_name("body") {
                        let mut next_mod = cur_mod.to_vec();
                        if !mod_name.is_empty() {
                            next_mod.push(mod_name.to_string());
                        }
                        if !path_attrs.is_empty() {
                            for p in path_attrs {
                                if let Some(rel) = p {
                                    if let Some(sub_dir) = super::verify::join_rel(path_attr_base, &rel) {
                                        walk_s9_container(
                                            body,
                                            source,
                                            calling_file,
                                            file_dir,
                                            &sub_dir,
                                            true,
                                            &next_mod,
                                            file_scope,
                                            ws_macros,
                                            routes,
                                        );
                                    } else {
                                        routes.push(S9RustRoute::Unresolved);
                                    }
                                } else {
                                    routes.push(S9RustRoute::Unresolved);
                                }
                            }
                        } else {
                            let sub_dir = if mod_dir.is_empty() {
                                mod_name.to_string()
                            } else {
                                format!("{mod_dir}/{mod_name}")
                            };
                            walk_s9_container(
                                body,
                                source,
                                calling_file,
                                file_dir,
                                &sub_dir,
                                true,
                                &next_mod,
                                file_scope,
                                ws_macros,
                                routes,
                            );
                        }
                    } else {
                        for p in path_attrs {
                            if let Some(rel) = p {
                                if let Some(resolved) = super::verify::join_rel(path_attr_base, &rel) {
                                    routes.push(S9RustRoute::ResolvedPath(resolved));
                                } else {
                                    routes.push(S9RustRoute::Unresolved);
                                }
                            } else {
                                routes.push(S9RustRoute::Unresolved);
                            }
                        }
                    }
                }
                _ => {
                    for p in pending_path_attrs.drain(..) {
                        if let Some(rel) = p {
                            if let Some(resolved) = super::verify::join_rel(path_attr_base, &rel) {
                                routes.push(S9RustRoute::ResolvedPath(resolved));
                            } else {
                                routes.push(S9RustRoute::Unresolved);
                            }
                        } else {
                            routes.push(S9RustRoute::Unresolved);
                        }
                    }
                    walk_s9_expr(
                        ch,
                        source,
                        calling_file,
                        file_dir,
                        mod_dir,
                        in_inline_mod,
                        cur_mod,
                        file_scope,
                        ws_macros,
                        routes,
                    );
                }
            }
        }
    }

    fn collect_attr_extra_s9_routes(
        node: Node<'_>,
        source: &str,
        file_dir: &str,
        attr_routes: &[(bool, Option<String>)],
        routes: &mut Vec<S9RustRoute>,
    ) {
        for (_is_path, tgt) in rust_external_attribute_routes(node, source) {
            match tgt {
                Some(t) => routes.push(S9RustRoute::MacroStringArg(t)),
                None => routes.push(S9RustRoute::Unresolved),
            }
        }
        if token_tree_has_route(node, source) && attr_routes.is_empty() {
            let mut ac = node.walk();
            let mut found_inc = false;
            let mut astack: Vec<Node<'_>> = node.children(&mut ac).collect();
            while let Some(an) = astack.pop() {
                if an.kind() == "macro_invocation"
                    && rust_macro_name(an, source)
                        .is_some_and(|n| matches!(n, "include" | "include_str" | "include_bytes"))
                {
                    match rust_include_macro_target(an, source) {
                        Some(t) => {
                            if let Some(resolved) = super::verify::join_rel(file_dir, &t) {
                                routes.push(S9RustRoute::ResolvedPath(resolved));
                            } else {
                                routes.push(S9RustRoute::Unresolved);
                            }
                        }
                        None => routes.push(S9RustRoute::Unresolved),
                    }
                    found_inc = true;
                } else {
                    let mut cc = an.walk();
                    for ch in an.children(&mut cc) {
                        astack.push(ch);
                    }
                }
            }
            if !found_inc {
                routes.push(S9RustRoute::Unresolved);
            }
        }
        if let Some(op) = outer_attribute_path(node, source) {
            if !is_builtin_attribute(&op) {
                for s in extract_string_args_from_node(node, source) {
                    let v = if s.manifest_dir_relative {
                        s.value.strip_prefix('/').unwrap_or(&s.value).to_string()
                    } else {
                        s.value
                    };
                    routes.push(S9RustRoute::MacroStringArg(v));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_s9_expr(
        start: Node<'_>,
        source: &str,
        calling_file: &str,
        file_dir: &str,
        mod_dir: &str,
        in_inline_mod: bool,
        cur_mod: &[String],
        file_scope: &FileImportScope,
        ws_macros: Option<&WorkspaceMacroIndex>,
        routes: &mut Vec<S9RustRoute>,
    ) {
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" => {
                    continue
                }
                "block" => {
                    walk_s9_container(
                        node,
                        source,
                        calling_file,
                        file_dir,
                        mod_dir,
                        in_inline_mod,
                        cur_mod,
                        file_scope,
                        ws_macros,
                        routes,
                    );
                }
                "attribute_item" | "inner_attribute_item" => {
                    let path_attr_base = if in_inline_mod { mod_dir } else { file_dir };
                    let attr_routes = rust_attribute_routes(node, source);
                    for (is_path, tgt) in &attr_routes {
                        let base = if *is_path { path_attr_base } else { file_dir };
                        match tgt {
                            Some(t) => {
                                if let Some(resolved) = super::verify::join_rel(base, t) {
                                    routes.push(S9RustRoute::ResolvedPath(resolved));
                                } else {
                                    routes.push(S9RustRoute::Unresolved);
                                }
                            }
                            None => routes.push(S9RustRoute::Unresolved),
                        }
                    }
                    collect_attr_extra_s9_routes(node, source, file_dir, &attr_routes, routes);
                }
                "macro_definition" => {
                    if macro_def_has_route(node, source) {
                        routes.push(S9RustRoute::Unresolved);
                    }
                }
                "macro_invocation" => {
                    if let Some(name) = rust_macro_name(node, source) {
                        if matches!(name, "include" | "include_str" | "include_bytes") {
                            match rust_include_macro_target(node, source) {
                                Some(t) => {
                                    if let Some(resolved) = super::verify::join_rel(file_dir, &t) {
                                        routes.push(S9RustRoute::ResolvedPath(resolved));
                                    } else {
                                        routes.push(S9RustRoute::Unresolved);
                                    }
                                }
                                None => routes.push(S9RustRoute::Unresolved),
                            }
                            continue;
                        }
                    }
                    if token_tree_has_route(node, source) {
                        routes.push(S9RustRoute::Unresolved);
                    }
                    let full_path = rust_macro_path(node, source);
                    // R30: resolve macro through syntax-tree `use` bindings and crate-root
                    // `#[macro_use] extern crate`, NEVER by spelling alone.
                    let resolution = resolve_macro_invocation_in_mod(
                        full_path,
                        calling_file,
                        cur_mod,
                        file_scope,
                        ws_macros,
                    );
                    let is_safe_non_route = match resolution {
                        MacroResolution::StdCore => true,
                        MacroResolution::External => {
                            ws_macros.is_some_and(|ws| ws.is_noread_external_macro(full_path, file_scope))
                        }
                        MacroResolution::WorkspaceMacro => {
                            // Workspace macro_rules!: safe only if none of its definitions have a
                            // route or call non-std macros.
                            ws_macros.is_some_and(|ws| {
                                let target = resolve_workspace_macro_target_name(full_path, file_scope);
                                ws.workspace_macros.get(target).is_some_and(|defs| {
                                    !defs.is_empty()
                                        && defs.iter().all(|d| {
                                            !d.has_route
                                                && d.nested_calls
                                                    .iter()
                                                    .all(|nc| is_safe_stdlib_macro(nc))
                                        })
                                })
                            })
                        }
                        MacroResolution::Unresolved | MacroResolution::RootlessContextMissing => {
                            false
                        }
                    };
                    if !is_safe_non_route {
                        let mut c = node.walk();
                        let tt_opt = node.children(&mut c).find(|ch| ch.kind() == "token_tree");
                        if let Some(tt) = tt_opt {
                            if external_macro_args_has_unresolved_route(tt, source) {
                                routes.push(S9RustRoute::Unresolved);
                            }
                        }
                        for s in extract_string_args_from_node(node, source) {
                            let v = if s.manifest_dir_relative {
                                s.value.strip_prefix('/').unwrap_or(&s.value).to_string()
                            } else {
                                s.value
                            };
                            routes.push(S9RustRoute::MacroStringArg(v));
                        }
                    }
                }
                "use_declaration" => {
                    if token_tree_has_route(node, source) {
                        routes.push(S9RustRoute::Unresolved);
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

    walk_s9_container(
        root,
        source,
        calling_file,
        &file_dir,
        &initial_mod_dir,
        false,
        &[],
        &file_scope,
        ws_macros,
        &mut routes,
    );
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

/// Emit a hazard, `test_path_hit` (D1), or clear for quality rules in proven test-only code (R5).
/// Safety/sink rules (`is_quality_rule == false`) NEVER clear in test code (D1).
#[allow(clippy::too_many_arguments)]
fn emit_hazard_r5(
    out: &mut FindingSink,
    path: &str,
    line: usize,
    rule: &str,
    message: &str,
    in_test: bool,
    in_proven_test: bool,
    applies_in_test: bool,
    is_quality_rule: bool,
) {
    if in_proven_test && is_quality_rule && !applies_in_test {
        // R5: quality-rule hits in proven test-only code clear.
        return;
    }
    if (!in_test && !in_proven_test) || applies_in_test {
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

/// Emit a hazard or `test_path_hit` (D1: safety/sink rules never produce `clear` in test code).
fn emit_hazard(
    out: &mut FindingSink,
    path: &str,
    line: usize,
    rule: &str,
    message: &str,
    in_test: bool,
    applies_in_test: bool,
) {
    emit_hazard_r5(
        out,
        path,
        line,
        rule,
        message,
        in_test,
        false,
        applies_in_test,
        false,
    );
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
                match resolve_macro_invocation_in_mod(
                    nested,
                    &def.file,
                    &[],
                    &def.file_imports,
                    Some(ws),
                ) {
                    MacroResolution::StdCore => {}
                    MacroResolution::External => {
                        if !ws.is_noread_external_macro(nested, &def.file_imports) {
                            calls_external = true;
                        }
                    }
                    MacroResolution::WorkspaceMacro => {
                        let nested_name = resolve_workspace_macro_target_name(nested, &def.file_imports);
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

/// R9: Resolve the original workspace macro name for an invocation (following `use m::evil as println`).
fn resolve_workspace_macro_target_name<'a>(
    full_path: &'a str,
    file_scope: &'a FileImportScope,
) -> &'a str {
    let trimmed = full_path.trim();
    if !trimmed.contains("::") {
        let local = strip_raw_ident(trimmed);
        if let Some(paths) = file_scope.imported_paths.get(local) {
            if let Some(orig) = paths.first().and_then(|p| p.last()) {
                return orig.as_str();
            }
        }
        return local;
    }
    rust_last_segment(trimmed)
}

/// Resolve one macro invocation (`full_path`, optional argument `arg_node`) under S7 + R2 + R6 + R9 + R14
/// and scan its workspace body / argument file routes as required.
#[allow(clippy::too_many_arguments)]
fn resolve_and_emit_macro_call(
    full_path: &str,
    _name: &str,
    arg_node: Option<Node<'_>>,
    source: &str,
    line: usize,
    in_test: bool,
    path: &str,
    enclosing_mod: &[String],
    parsed: &ParsedDiff,
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
    root: Option<&ContextRoot>,
    out: &mut FindingSink,
) {
    match resolve_macro_invocation_in_mod(full_path, path, enclosing_mod, file_scope, ws) {
        MacroResolution::StdCore => {}
        MacroResolution::WorkspaceMacro => {
            if let Some(ws_idx) = ws {
                let target_name = resolve_workspace_macro_target_name(full_path, file_scope);
                let mut visited = HashSet::new();
                let calls_external = apply_workspace_macro_body(
                    target_name,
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
            // R6: pinned external macros on `external-macros-noread.tsv` (e.g. `serde_json::json!`
            // at locked checksum) read no files, so their literal arguments are not routes.
            let is_noread = ws.is_some_and(|w| w.is_noread_external_macro(full_path, file_scope));
            if !is_noread {
                if let Some(an) = arg_node {
                    check_macro_arg_file_routes(an, source, path, line, parsed, ws, root, out);
                }
            }
        }
        MacroResolution::RootlessContextMissing => {
            out.push(Finding::abstain(
                path,
                line,
                "context_missing",
                "cannot resolve macro invocation without --root (S7/R14)",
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

/// Resolve a `derive(...)` token tree under S7 + R2 + R9 + R14.
#[allow(clippy::too_many_arguments)]
fn check_derive_tt(
    tt: Node<'_>,
    source: &str,
    line: usize,
    path: &str,
    enclosing_mod: &[String],
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
    out: &mut FindingSink,
) {
    for trait_path in extract_derive_paths(tt, source) {
        match resolve_derive_path_in_mod(&trait_path, path, enclosing_mod, file_scope, ws) {
            MacroResolution::StdCore | MacroResolution::External => {}
            MacroResolution::RootlessContextMissing => {
                out.push(Finding::abstain(
                    path,
                    line,
                    "context_missing",
                    "cannot resolve derive without --root (S7/R14)",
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
/// file-resolving string arguments, S6 token-tree hazards, and S7/R2/R9/R14 resolution.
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
    in_proven_test: bool,
    path: &str,
    enclosing_mod: &[String],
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
                    check_derive_tt(n, source, line, path, enclosing_mod, file_scope, ws, out);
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
                                check_derive_tt(
                                    *dtt,
                                    source,
                                    line,
                                    path,
                                    enclosing_mod,
                                    file_scope,
                                    ws,
                                    out,
                                );
                            }
                        }
                        continue;
                    }
                    let item_res =
                        resolve_attribute_path_in_mod(&p, path, enclosing_mod, file_scope, ws);
                    if item_res == MacroResolution::StdCore {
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
                        match item_res {
                            MacroResolution::StdCore | MacroResolution::External => {}
                            MacroResolution::RootlessContextMissing => {
                                out.push(Finding::abstain(
                                    path,
                                    line,
                                    "context_missing",
                                    "cannot resolve attribute without --root (S7/R14)",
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
    let res = resolve_attribute_path_in_mod(outer_path, path, enclosing_mod, file_scope, ws);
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
                in_proven_test,
                path,
                enclosing_mod,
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
                    "cannot resolve attribute without --root (S7/R14)",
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
/// hazards and nested unseen macro calls (S6, S7, R3, R5).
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
    in_proven_test: bool,
    path: &str,
    enclosing_mod: &[String],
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
                        emit_hazard_r5(
                            out,
                            path,
                            line,
                            "rust.placeholder_macro",
                            "todo!/unimplemented!/dbg! left in non-test code",
                            in_test,
                            in_proven_test,
                            false,
                            true,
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
                            enclosing_mod,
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

/// Tightened S1 (Rust only; Bob round 6):
/// - Walk EVERY node in the syntax tree (not only row 0 or direct children of root: ` #! [`,
///   `/*c*/#! [`, and `\n#! [` all yield a `shebang` node). If ANY `shebang` node exists, emit
///   `parse_error` and stop scanning.
/// - If ANY file-level `inner_attribute_item` (`#![...]`, not only the first) is `cfg` or
///   `cfg_attr`, emit `code_reach_unproven` because whether the file compiles cannot be decided.
fn check_rust_s1_tree(tree: &Tree, source: &str, path: &str, out: &mut FindingSink) -> bool {
    let root = tree.root_node();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "shebang" {
            out.push(Finding::abstain(
                path,
                node.start_position().row + 1,
                "parse_error",
                "tree-sitter produced a shebang node in Rust post-image (S1)",
            ));
            return true;
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    let mut cursor = root.walk();
    let mut found_cfg = false;
    for child in root.children(&mut cursor) {
        if child.kind() == "inner_attribute_item" {
            if let Some(outer_path) = outer_attribute_path(child, source) {
                let last = rust_last_segment(&outer_path);
                if matches!(last, "cfg" | "cfg_attr") {
                    out.push(Finding::abstain(
                        path,
                        child.start_position().row + 1,
                        "code_reach_unproven",
                        "file-level #![cfg]/#![cfg_attr] inner attribute; whether the file compiles cannot be decided (S1)",
                    ));
                    found_cfg = true;
                }
            }
        }
    }
    found_cfg
}

/// R22: Resolve a route literal relative to the directory Cargo/rustc uses (the invoking file's
/// directory for `include*!` and top-level `#[path]`), normalizing `.` and `..` lexically.
/// Returns `Some(normalized)` when the result stays inside the root, or `None` when the literal
/// is absolute, contains backslashes, or leaves the root via `..`.
pub(crate) fn resolve_cargo_route(from_file: &str, target: &str, _is_path: bool) -> Option<String> {
    if target.is_empty() || target.starts_with('/') || target.contains('\\') {
        return None;
    }
    let (dir, _base) = from_file.rsplit_once('/').unwrap_or(("", from_file));
    super::verify::join_rel(dir, target)
}

/// R4 / R22 / R24: True when an unchanged `#[path]` or `include*!` route targets a plain relative
/// literal that lexically normalizes inside the root relative to `base_dir` (rustc's module dir
/// for `#[path]` inside inline modules, or the file's dir for `include*!` / top-level `#[path]`),
/// exists as a regular file in a complete parent root, and is NOT touched anywhere in `parsed`.
fn is_unchanged_verified_route_in_base(
    parsed: &ParsedDiff,
    base_dir: &str,
    target: &str,
    context_root: Option<&ContextRoot>,
) -> bool {
    let Some(root) = context_root else {
        return false;
    };
    if !root.is_complete_root() {
        return false;
    }
    if target.is_empty() || target.starts_with('/') || target.contains('\\') {
        return false;
    }
    let Some(resolved) = super::verify::join_rel(base_dir, target) else {
        return false;
    };
    if resolved.is_empty() {
        return false;
    }
    if parsed
        .files
        .iter()
        .any(|f| f.all_names().iter().any(|n| *n == resolved))
    {
        return false;
    }
    root.exists_regular_file(&resolved)
}

/// R4 / R22: Convenience wrapper using `from_file`'s directory as base (for `include*!`).
fn is_unchanged_verified_route(
    parsed: &ParsedDiff,
    from_file: &str,
    target: &str,
    _is_path: bool,
    context_root: Option<&ContextRoot>,
) -> bool {
    let (dir, _) = from_file.rsplit_once('/').unwrap_or(("", from_file));
    is_unchanged_verified_route_in_base(parsed, dir, target, context_root)
}

/// Check if an attribute node (e.g. `#[doc = include_str!("...")]`) has ONLY unchanged verified
/// `include*!` routes under R4.
fn unchanged_attr_routes_all_verified(
    attr_node: Node<'_>,
    source: &str,
    from_file: &str,
    parsed: &ParsedDiff,
    context_root: Option<&ContextRoot>,
) -> bool {
    let mut found_inc = false;
    let mut stack = vec![attr_node];
    while let Some(node) = stack.pop() {
        if node.kind() == "macro_invocation" {
            if let Some(name) = rust_macro_name(node, source) {
                if matches!(name, "include" | "include_str" | "include_bytes") {
                    found_inc = true;
                    let Some(t) = rust_include_macro_target(node, source) else {
                        return false;
                    };
                    if !is_unchanged_verified_route(parsed, from_file, &t, false, context_root) {
                        return false;
                    }
                    continue;
                }
            }
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    found_inc
}

/// R5 / R31 / R33: Check whether an outer `attribute_item` is a literal test attribute
/// (`#[cfg(test)]` or `#[test]` on a fn) even when R31/R33 blocks proving it test-only.
fn attr_is_literal_test_marker(attr_node: Node<'_>, source: &str, for_fn: bool) -> bool {
    let sq = attr_tokens_squashed(attr_node, source);
    if sq == "#[cfg(test)]" || sq == "#[r#cfg(test)]" {
        return true;
    }
    for_fn && sq == "#[test]"
}

/// R5 / R31 / R33: Check whether an outer `attribute_item` proves test-only compilation:
/// - literal `#[cfg(test)]` (NOT `cfg_attr`, NOT `cfg(any(test, ...))`), ONLY when R31 holds
///   (no `.cargo/config*` `rustflags`/`rustdocflags`, no build script emitting `rustc-cfg`), OR
/// - literal `#[test]` on a `function_item` ONLY when R33 holds (crate root has no
///   `#[macro_use] extern crate`, workspace defines no macro/derive/attribute named `test`, and
///   nothing binds `test` locally), OR
/// - pinned external `#[<ext>::test]` attribute on a `function_item`.
fn attr_proves_test_only(
    attr_node: Node<'_>,
    source: &str,
    for_fn: bool,
    path: &str,
    enclosing_mod: &[String],
    file_scope: &FileImportScope,
    ws: Option<&WorkspaceMacroIndex>,
) -> bool {
    let sq = attr_tokens_squashed(attr_node, source);
    if sq == "#[cfg(test)]" || sq == "#[r#cfg(test)]" {
        // R31: `cfg(test)` proves test-only ONLY when nothing turns it on (`.cargo/config*`
        // rustflags/rustdocflags or a build script emitting `rustc-cfg`).
        return ws.is_some_and(|w| !w.cfg_test_may_be_enabled);
    }
    if !for_fn {
        return false;
    }
    if sq == "#[test]" || sq == "#[::core::prelude::v1::test]" || sq == "#[::std::prelude::v1::test]"
    {
        if sq == "#[test]" {
            // R33: `#[test]` must be the built-in: no local binding, no `#[macro_use] extern crate`
            // in the file or crate root, no workspace macro/derive/attribute named `test`.
            if file_scope.locally_defined_names.contains("test")
                || file_scope.imported_paths.contains_key("test")
                || !file_scope.macro_use_extern_crates.is_empty()
            {
                return false;
            }
            if let Some(w) = ws {
                if w.workspace_incomplete
                    || !w.crate_root_macro_use_extern_crates.is_empty()
                    || w.workspace_macros.contains_key("test")
                    || w.workspace_proc_macros.contains("test")
                {
                    return false;
                }
                if resolve_attribute_path_in_mod("test", path, enclosing_mod, file_scope, Some(w))
                    != MacroResolution::StdCore
                {
                    return false;
                }
            } else {
                // Rootless: R14 forbids assuming single-segment #[test] is unshadowed.
                return false;
            }
        }
        return true;
    }
    // Pinned external `#[tokio::test]`-style attribute.
    if let Some(outer_path) = outer_attribute_path(attr_node, source) {
        if outer_path.contains("::")
            && rust_last_segment(&outer_path) == "test"
            && resolve_attribute_path_in_mod(&outer_path, path, enclosing_mod, file_scope, ws)
                == MacroResolution::External
        {
            return true;
        }
    }
    false
}

/// Produce a per-line code-only view of a Rust post-image for `gate-diff` `[[forbidden_pattern]]`
/// matching: comments and string/char literals are blanked to spaces while preserving `\n` so
/// line numbers match 1:1 and multiline string exits / inline block comments (`unsafe/*"*/{`)
/// cannot disguise added code.
pub fn rust_code_lines_for_gate_diff(source: &str, deadline: &Deadline) -> Option<Vec<String>> {
    let tree = parse_tree(Lang::Rust, source, deadline).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut buf = source.as_bytes().to_vec();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
            | "char_literal" => {
                let r = node.byte_range();
                if r.end <= buf.len() {
                    for b in &mut buf[r] {
                        if *b != b'\n' && *b != b'\r' {
                            *b = b' ';
                        }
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
    let cleaned = String::from_utf8(buf).ok()?;
    Some(
        super::diff::split_text_lines(&cleaned)
            .into_iter()
            .map(str::to_string)
            .collect(),
    )
}

/// Scan a complete Rust post-image for S1/S4/S6/S7 structural checks and C2a canary for `gate-diff`.
/// Returns `Ok(true)` when the file parsed cleanly past S1/S4 and can be pattern-scanned,
/// or `Ok(false)` when S1/S4/parse_error/input_too_large aborted scanning.
#[allow(clippy::too_many_arguments)]
pub fn scan_rust_s7_routes_for_gate_diff(
    source: &str,
    added_lines: &BTreeSet<usize>,
    touched_lines: &BTreeSet<usize>,
    edition_ge_2021: bool,
    path: &str,
    parsed: &ParsedDiff,
    ws_macros: Option<&WorkspaceMacroIndex>,
    context_root: Option<&ContextRoot>,
    deadline: &Deadline,
    out: &mut FindingSink,
) -> Result<bool, ScanTimeout> {
    let tree = match parse_tree(Lang::Rust, source, deadline) {
        Ok(t) => t,
        Err(ParseAbort::TooLarge) => {
            out.push(Finding::abstain(
                path,
                0,
                "input_too_large",
                "post-image exceeds 2 MiB tree-sitter parse cap",
            ));
            return Ok(false);
        }
        Err(ParseAbort::Timeout) => return Err(ScanTimeout),
        Err(ParseAbort::Failed) => {
            out.push(Finding::abstain(
                path,
                0,
                "parse_error",
                "tree-sitter failed to parse Rust post-image",
            ));
            return Ok(false);
        }
    };
    if check_rust_s1_tree(&tree, source, path, out) {
        return Ok(false);
    }
    if check_parse_errors(&tree, added_lines, path, out) {
        return Ok(false);
    }
    if !edition_ge_2021 {
        if let Some(line) = first_c_string_literal_line(&tree, source) {
            out.push(Finding::abstain(
                path,
                line,
                "parse_error",
                "c\"/cr# string literal requires Rust edition 2021 or later verified from parent Cargo.toml (S4)",
            ));
            return Ok(false);
        }
    }
    if ws_macros.is_some_and(|w| w.build_graph_unreadable) {
        out.push(Finding::abstain(
            path,
            0,
            "code_reach_unproven",
            "a build-graph Rust file reached from Cargo target roots could not be read or parsed (R21)",
        ));
    }
    let root = tree.root_node();
    let file_scope = FileImportScope::from_tree(root, source);
    let (file_dir, initial_mod_dir) = rustc_initial_mod_dir(path, false);
    // Stack item: (node, cur_mod, mod_dir, in_inline_mod)
    let mut stack: Vec<(Node<'_>, Vec<String>, String, bool)> =
        vec![(root, Vec::new(), initial_mod_dir, false)];
    while let Some((node, cur_mod, mod_dir, in_inline_mod)) = stack.pop() {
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
        let path_attr_base = if in_inline_mod {
            mod_dir.as_str()
        } else {
            file_dir.as_str()
        };
        if matches!(kind, "attribute_item" | "inner_attribute_item") {
            if let Some(line) = touched_hit {
                let path_routes = rust_attribute_routes(node, source);
                for (is_path, target) in &path_routes {
                    let route_base = if *is_path {
                        path_attr_base
                    } else {
                        file_dir.as_str()
                    };
                    let exempt_r4 = added_hit.is_none()
                        && target.as_deref().is_some_and(|t| {
                            is_unchanged_verified_route_in_base(parsed, route_base, t, context_root)
                        });
                    if !exempt_r4
                        && !target
                            .as_deref()
                            .is_some_and(|t| route_target_scanned(parsed, path, t, *is_path))
                    {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "#[path] brings in code that is not a new .rs file scanned in this diff",
                        ));
                    }
                }
                if path_routes.is_empty() && token_tree_has_route(node, source) {
                    let exempt_r4 = added_hit.is_none()
                        && unchanged_attr_routes_all_verified(
                            node,
                            source,
                            path,
                            parsed,
                            context_root,
                        );
                    if !exempt_r4 {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "attribute contains an include or #[path] route",
                        ));
                    }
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
                        false,
                        false,
                        path,
                        &cur_mod,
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
        if kind == "macro_invocation" {
            if let Some(line) = touched_hit {
                let name = rust_macro_name(node, source).unwrap_or("");
                let full_path = rust_macro_path(node, source);
                if matches!(name, "include" | "include_str" | "include_bytes") {
                    let target = rust_include_macro_target(node, source);
                    let exempt_r4 = added_hit.is_none()
                        && target.as_deref().is_some_and(|t| {
                            is_unchanged_verified_route(parsed, path, t, false, context_root)
                        });
                    if !exempt_r4
                        && !target
                            .as_deref()
                            .is_some_and(|t| route_target_scanned(parsed, path, t, false))
                    {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "include!/include_str!/include_bytes! brings in code that is not a new .rs file scanned in this diff",
                        ));
                    }
                } else if !matches!(name, "todo" | "unimplemented" | "dbg") {
                    resolve_and_emit_macro_call(
                        full_path,
                        name,
                        Some(node),
                        source,
                        line,
                        false,
                        path,
                        &cur_mod,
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
        if matches!(kind, "source_file" | "declaration_list" | "block") {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut c).collect();
            let mut pending_inline_path: Option<String> = None;
            let mut to_push: Vec<(Node<'_>, Vec<String>, String, bool)> = Vec::new();
            for ch in children {
                match ch.kind() {
                    "line_comment" | "block_comment" => {
                        to_push.push((ch, cur_mod.clone(), mod_dir.clone(), in_inline_mod));
                    }
                    "attribute_item" => {
                        for (is_p, tgt) in rust_attribute_routes(ch, source) {
                            if is_p {
                                if let Some(rel) = tgt {
                                    pending_inline_path =
                                        super::verify::join_rel(path_attr_base, &rel);
                                }
                            }
                        }
                        to_push.push((ch, cur_mod.clone(), mod_dir.clone(), in_inline_mod));
                    }
                    "mod_item" if ch.child_by_field_name("body").is_some() => {
                        let inline_path = pending_inline_path.take();
                        let mut next_mod = cur_mod.clone();
                        let mod_name = ch
                            .child_by_field_name("name")
                            .map(|n| strip_raw_ident(node_text(n, source).trim()))
                            .unwrap_or("");
                        if !mod_name.is_empty() {
                            next_mod.push(mod_name.to_string());
                        }
                        let next_mod_dir = if let Some(ip) = inline_path {
                            ip
                        } else if mod_dir.is_empty() {
                            mod_name.to_string()
                        } else {
                            format!("{mod_dir}/{mod_name}")
                        };
                        to_push.push((ch, next_mod, next_mod_dir, true));
                    }
                    _ => {
                        pending_inline_path = None;
                        to_push.push((ch, cur_mod.clone(), mod_dir.clone(), in_inline_mod));
                    }
                }
            }
            for item in to_push.into_iter().rev() {
                stack.push(item);
            }
        } else {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut c).collect();
            for ch in children.into_iter().rev() {
                stack.push((ch, cur_mod.clone(), mod_dir.clone(), in_inline_mod));
            }
        }
    }
    Ok(true)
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
    in_proven_test_file: bool,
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

    // Precedence: S1 shebang / parse reasons come before route reasons and rule hits.
    if check_rust_s1_tree(&tree, source, path, out) {
        return Ok(());
    }
    if check_parse_errors(&tree, added_lines, path, out) {
        return Ok(());
    }

    // R21: if any `.rs` file reached in the crate's build-graph module tree failed to read or
    // parse (e.g. non-UTF-8 fixture reached via `#[path]`), fail closed.
    if ws_macros.is_some_and(|w| w.build_graph_unreadable) {
        out.push(Finding::abstain(
            path,
            0,
            "code_reach_unproven",
            "a build-graph Rust file reached from Cargo target roots could not be read or parsed (R21)",
        ));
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
    let (file_dir, initial_mod_dir) = rustc_initial_mod_dir(path, false);

    // Stack item: (node, inside_attr, in_test_scope, in_proven_test, enclosing_inline_mod, mod_dir, in_inline_mod)
    type RustScanFrame<'a> = (Node<'a>, bool, bool, bool, Vec<String>, String, bool);
    let mut stack: Vec<RustScanFrame<'_>> =
        vec![(root, false, in_test, in_proven_test_file, Vec::new(), initial_mod_dir, false)];
    while let Some((node, inside_attr, in_test_scope, in_proven_test, cur_mod, mod_dir, in_inline_mod)) = stack.pop() {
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
        let path_attr_base = if in_inline_mod {
            mod_dir.as_str()
        } else {
            file_dir.as_str()
        };

        // --- Attributes: hazards + #[path] / cfg_attr routes + S7 derive/attr resolution ---
        if matches!(kind, "attribute_item" | "inner_attribute_item") {
            if let Some(line) = added_hit {
                let sq = attr_tokens_squashed(node, source);
                if sq.contains("#[ignore")
                    || sq.contains("#![ignore")
                    || (sq.contains("cfg_attr(")
                        && (sq.contains(",ignore)")
                            || sq.contains(",ignore=")
                            || sq.contains(",ignore,")))
                {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.test_ignored",
                        "test marked #[ignore]: a check stops running",
                        in_test_scope,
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
                        in_test_scope || in_proven_test,
                        false,
                    );
                }
            }
            if let Some(line) = touched_hit {
                let path_routes = rust_attribute_routes(node, source);
                for (is_path, target) in &path_routes {
                    let route_base = if *is_path {
                        path_attr_base
                    } else {
                        file_dir.as_str()
                    };
                    let exempt_r4 = added_hit.is_none()
                        && target.as_deref().is_some_and(|t| {
                            is_unchanged_verified_route_in_base(parsed, route_base, t, context_root)
                        });
                    if !exempt_r4
                        && !target
                            .as_deref()
                            .is_some_and(|t| route_target_scanned(parsed, path, t, *is_path))
                    {
                        if let Some(t) = target.as_deref() {
                            if let Some(resolved) = super::verify::join_rel(route_base, t) {
                                if !resolved.is_empty() {
                                    routed_files.insert(resolved.clone());
                                    routed_dirs.push(resolved);
                                }
                            }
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
                    let exempt_r4 = added_hit.is_none()
                        && unchanged_attr_routes_all_verified(
                            node,
                            source,
                            path,
                            parsed,
                            context_root,
                        );
                    if !exempt_r4 {
                        // e.g. `#[doc = include_str!("../README.md")]`
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "attribute contains an include or #[path] route",
                        ));
                    }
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
                        in_test_scope,
                        in_proven_test,
                        path,
                        &cur_mod,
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

        // --- Macro invocations (S5, S6, S7, R2, R3, R4, R5, R6, R9, R14) ---
        if kind == "macro_invocation" {
            let name = rust_macro_name(node, source).unwrap_or("");
            let full_path = rust_macro_path(node, source);
            if let Some(line) = added_hit {
                if matches!(name, "todo" | "unimplemented" | "dbg") {
                    emit_hazard_r5(
                        out,
                        path,
                        line,
                        "rust.placeholder_macro",
                        "todo!/unimplemented!/dbg! left in non-test code",
                        in_test_scope,
                        in_proven_test,
                        false,
                        true,
                    );
                }
            }
            if let Some(line) = touched_hit {
                if matches!(name, "include" | "include_str" | "include_bytes") {
                    let target = rust_include_macro_target(node, source);
                    let exempt_r4 = added_hit.is_none()
                        && target.as_deref().is_some_and(|t| {
                            is_unchanged_verified_route(parsed, path, t, false, context_root)
                        });
                    if !exempt_r4
                        && !target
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
                            in_test_scope || in_proven_test,
                            path,
                            &cur_mod,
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
            // S6 + R3: scan flat tokens inside the macro's token_tree arguments for hazards and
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
                        in_test_scope,
                        in_proven_test,
                        path,
                        &cur_mod,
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
        let eff_in_test = in_test_scope || in_proven_test;
        if let Some(line) = added_hit {
            match kind {
                "unsafe_block" => {
                    emit_hazard(
                        out,
                        path,
                        line,
                        "rust.unsafe",
                        "new unsafe block, fn or impl",
                        eff_in_test,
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
                            eff_in_test,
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
                            eff_in_test,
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
                            eff_in_test,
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
                            eff_in_test,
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
                            eff_in_test,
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
                            eff_in_test,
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
                            eff_in_test,
                            false,
                        );
                    } else if matches!(text, "transmute" | "transmute_copy") {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.transmute",
                            "mem::transmute reinterprets bits without a type check",
                            eff_in_test,
                            false,
                        );
                    } else if text == "assume_init" {
                        emit_hazard(
                            out,
                            path,
                            line,
                            "rust.uninit_memory",
                            "uninitialized or zeroed memory may be an invalid value",
                            eff_in_test,
                            false,
                        );
                    }
                }
                _ => {}
            }
        }

        // Propagate R5 / R31 / R33 `in_test_scope` and `in_proven_test` across sibling
        // `attribute_item` -> item lists, and push inline `mod <name> { ... }` (with R24
        // `mod_dir` and inline `#[path]`) for R2 glob resolution and R24 route resolution.
        if matches!(kind, "source_file" | "declaration_list" | "block") {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut c).collect();
            let mut pending_attrs: Vec<Node<'_>> = Vec::new();
            let mut pending_inline_path: Option<String> = None;
            let mut to_push: Vec<RustScanFrame<'_>> = Vec::new();
            for ch in children {
                match ch.kind() {
                    "line_comment" | "block_comment" => {
                        to_push.push((
                            ch,
                            inside_attr,
                            in_test_scope,
                            in_proven_test,
                            cur_mod.clone(),
                            mod_dir.clone(),
                            in_inline_mod,
                        ));
                    }
                    "attribute_item" => {
                        for (is_p, tgt) in rust_attribute_routes(ch, source) {
                            if is_p {
                                if let Some(rel) = tgt {
                                    pending_inline_path =
                                        super::verify::join_rel(path_attr_base, &rel);
                                }
                            }
                        }
                        pending_attrs.push(ch);
                        to_push.push((
                            ch,
                            inside_attr,
                            in_test_scope,
                            in_proven_test,
                            cur_mod.clone(),
                            mod_dir.clone(),
                            in_inline_mod,
                        ));
                    }
                    _ => {
                        let is_fn = ch.kind() == "function_item";
                        let item_proven_test = in_proven_test
                            || pending_attrs.iter().any(|&a| {
                                attr_proves_test_only(
                                    a,
                                    source,
                                    is_fn,
                                    path,
                                    &cur_mod,
                                    &file_scope,
                                    ws_macros,
                                )
                            });
                        let item_in_test = in_test_scope
                            || item_proven_test
                            || pending_attrs
                                .iter()
                                .any(|&a| attr_is_literal_test_marker(a, source, is_fn));
                        pending_attrs.clear();
                        let inline_path = pending_inline_path.take();
                        let (child_mod, child_mod_dir, child_in_inline) =
                            if ch.kind() == "mod_item" && ch.child_by_field_name("body").is_some() {
                                let mut m = cur_mod.clone();
                                let mod_name = ch
                                    .child_by_field_name("name")
                                    .map(|n| strip_raw_ident(node_text(n, source).trim()))
                                    .unwrap_or("");
                                if !mod_name.is_empty() {
                                    m.push(mod_name.to_string());
                                }
                                let next_dir = if let Some(ip) = inline_path {
                                    ip
                                } else if mod_dir.is_empty() {
                                    mod_name.to_string()
                                } else {
                                    format!("{mod_dir}/{mod_name}")
                                };
                                (m, next_dir, true)
                            } else {
                                (cur_mod.clone(), mod_dir.clone(), in_inline_mod)
                            };
                        to_push.push((
                            ch,
                            inside_attr,
                            item_in_test,
                            item_proven_test,
                            child_mod,
                            child_mod_dir,
                            child_in_inline,
                        ));
                    }
                }
            }
            for item in to_push.into_iter().rev() {
                stack.push(item);
            }
        } else {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut c).collect();
            for ch in children.into_iter().rev() {
                stack.push((
                    ch,
                    inside_attr,
                    in_test_scope,
                    in_proven_test,
                    cur_mod.clone(),
                    mod_dir.clone(),
                    in_inline_mod,
                ));
            }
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

/// True when a Python `string` node uses a Python 3.14 PEP 750 t-string prefix (`t"`, `rt"`, `tr"`, etc.).
fn is_py_tstring_node(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "string" {
        return false;
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "string_start" {
            let prefix = node_text(ch, source).trim_end_matches(['"', '\'']);
            return prefix.contains(['t', 'T']);
        }
    }
    false
}

/// True when a Python `import_statement` or `import_from_statement` imports from a top-level
/// `tests` package (e.g. `from tests.test_helpers import dump` or `import tests.foo`).
fn py_imports_from_tests(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "import_from_statement" => node
            .child_by_field_name("module_name")
            .is_some_and(|m| {
                let t = node_text(m, source).trim();
                t == "tests" || t.starts_with("tests.")
            }),
        "import_statement" => {
            let mut c = node.walk();
            let found = node.children(&mut c).any(|ch| {
                let name_node = if ch.kind() == "aliased_import" {
                    ch.child_by_field_name("name")
                } else if ch.kind() == "dotted_name" {
                    Some(ch)
                } else {
                    None
                };
                name_node.is_some_and(|m| {
                    let t = node_text(m, source).trim();
                    t == "tests" || t.starts_with("tests.")
                })
            });
            found
        }
        _ => false,
    }
}

/// Scan a complete Python post-image for structural checks (parse errors, NFKC non-ASCII
/// identifiers, Python 3.14 t-strings) and C2a canary for `gate-diff`.
pub fn scan_python_structural_for_gate_diff(
    source: &str,
    added_lines: &BTreeSet<usize>,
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
        if matches!(
            kind,
            "string_content" | "string_start" | "string_end" | "escape_sequence"
        ) {
            continue;
        }
        if let Some(line) = first_overlap(node, added_lines) {
            if kind == "string" && is_py_tstring_node(node, source) {
                out.push(Finding::abstain(
                    path,
                    line,
                    "parse_error",
                    "Python 3.14 t-string literal requires Python 3.14 semantics (S4)",
                ));
            } else if kind == "identifier" {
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
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    Ok(())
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
                "string" if is_py_tstring_node(node, source) => {
                    out.push(Finding::abstain(
                        path,
                        line,
                        "parse_error",
                        "Python 3.14 t-string literal requires Python 3.14 semantics (S4)",
                    ));
                }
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
                    if !in_test && py_imports_from_tests(node, source) {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "test_path_hit",
                            "production Python file imports from tests/ module (D1)",
                        ));
                    }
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

/// True when a Python AST expression node is a pure non-interpolated string literal
/// (no f-string / t-string interpolation).
fn is_plain_py_string_literal(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "string" => {
            if is_py_tstring_node(node, source) {
                return false;
            }
            let mut c = node.walk();
            let has_interp = node.children(&mut c).any(|ch| ch.kind() == "interpolation");
            !has_interp
        }
        "concatenated_string" => {
            let mut c = node.walk();
            let all_plain = node
                .children(&mut c)
                .filter(|ch| ch.is_named() && ch.kind() != "comment")
                .all(|ch| is_plain_py_string_literal(ch, source));
            all_plain
        }
        _ => false,
    }
}

/// Unquote a plain Python string literal (or concatenated plain string literals) without
/// interpolation. Returns `None` if it is an f-string/t-string or contains an unmodeled escape.
fn extract_py_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "string" => {
            if is_py_tstring_node(node, source) {
                return None;
            }
            let mut c = node.walk();
            if node.children(&mut c).any(|ch| ch.kind() == "interpolation") {
                return None;
            }
            let raw = node_text(node, source).trim();
            let mut idx = 0;
            let bytes = raw.as_bytes();
            let mut is_raw = false;
            while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
                let ch = bytes[idx].to_ascii_lowercase();
                if ch == b'r' {
                    is_raw = true;
                } else if !matches!(ch, b'b' | b'u') {
                    return None;
                }
                idx += 1;
            }
            let rest = &raw[idx..];
            let inner = if let Some(s) = rest
                .strip_prefix("\"\"\"")
                .and_then(|x| x.strip_suffix("\"\"\""))
            {
                s
            } else if let Some(s) = rest
                .strip_prefix("'''")
                .and_then(|x| x.strip_suffix("'''"))
            {
                s
            } else if let Some(s) = rest.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
                s
            } else {
                rest.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))?
            };
            if is_raw {
                return Some(inner.to_string());
            }
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    match chars.next()? {
                        '\\' => out.push('\\'),
                        '\'' => out.push('\''),
                        '"' => out.push('"'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '0' => out.push('\0'),
                        _ => return None,
                    }
                } else {
                    out.push(ch);
                }
            }
            Some(out)
        }
        "concatenated_string" => {
            let mut out = String::new();
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.is_named() && ch.kind() != "comment" {
                    out.push_str(&extract_py_string_literal(ch, source)?);
                }
            }
            Some(out)
        }
        _ => None,
    }
}

/// R34: Recognize `open(<path>, ...).read()` / `io.open(<path>).read()` / `builtins.open(<path>).read()`
/// / `Path(<path>).read_text()` / `pathlib.Path(<path>).read_bytes()`.
/// Returns `Some(Some(lit))` when `<path>` is a plain string literal, `Some(None)` when it is a
/// non-literal path, or `None` when `node` is not an opened-file read expression.
fn extract_py_opened_file_literal(node: Node<'_>, source: &str) -> Option<Option<String>> {
    if node.kind() != "call" {
        return None;
    }
    let func = node.child_by_field_name("function")?;
    if func.kind() != "attribute" {
        return None;
    }
    let attr = func
        .child_by_field_name("attribute")
        .map(|n| node_text(n, source).trim())
        .unwrap_or("");
    if !matches!(attr, "read" | "read_text" | "read_bytes") {
        return None;
    }
    let obj = func.child_by_field_name("object")?;
    if obj.kind() != "call" {
        return None;
    }
    let inner_fn = obj.child_by_field_name("function")?;
    let inner_sq = squash_ws(node_text(inner_fn, source));
    let is_open_or_path = matches!(
        inner_sq.as_str(),
        "open" | "io.open" | "builtins.open" | "Path" | "pathlib.Path"
    );
    if !is_open_or_path {
        return None;
    }
    let args = obj.child_by_field_name("arguments")?;
    let mut ac = args.walk();
    let first = args
        .children(&mut ac)
        .find(|ch| ch.is_named() && ch.kind() != "comment")?;
    let val_node = if first.kind() == "keyword_argument" {
        first.child_by_field_name("value")?
    } else {
        first
    };
    Some(extract_py_string_literal(val_node, source))
}

/// R34: Resolve a literal path string against the invoking Python file's directory, its package
/// roots, and the repo root. Returns `(candidate_repo_paths, depends_on_unknown_cwd)`.
fn resolve_py_literal_candidates(
    lit: &str,
    py_file: &str,
    pkg_roots: &[String],
) -> (Vec<String>, bool) {
    if lit.is_empty() || lit.starts_with('/') || lit.contains('\\') {
        return (Vec::new(), true);
    }
    let mut cands: Vec<String> = Vec::new();
    let invoking_dir = py_file.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut bases: Vec<&str> = vec![invoking_dir, ""];
    for pr in pkg_roots {
        if !bases.contains(&pr.as_str()) {
            bases.push(pr.as_str());
        }
    }
    for base in bases {
        if let Some(resolved) = super::verify::join_rel(base, lit) {
            if !cands.contains(&resolved) {
                cands.push(resolved);
            }
        }
    }
    // Relative paths in CPython also depend on runtime cwd, which is unknown.
    (cands, true)
}

/// R34: Python code-loading route analysis for one `.py` file.
#[derive(Debug, Default)]
pub struct PyRouteAnalysis {
    /// Exact repo-relative file paths resolved from literal arguments to Python code-loading sinks
    /// (against invoking file dir, package roots, and repo root) -> match gives `code_include`.
    pub literal_targets: Vec<String>,
    /// Repo-relative directories added to `sys.path` via literal arguments -> any changed file
    /// inside one gives `code_include`.
    pub literal_dirs: Vec<String>,
    /// True when any code-loading sink has a non-literal argument, an unknown-cwd relative path,
    /// or a parse error -> gives `code_reach_unproven`.
    pub has_unresolved_route: bool,
}

/// R23 + R34: Extract literal code-loading routes AND unresolved dynamic routes from a Python
/// file. Plain data reads (`open`, `io.open`, `builtins.open`, `pathlib`) are NOT routes.
pub fn python_file_code_loading_routes(
    source: &str,
    py_file: &str,
    pkg_roots: &[String],
    deadline: &Deadline,
) -> PyRouteAnalysis {
    let mut out = PyRouteAnalysis::default();
    let Ok(tree) = parse_tree(Lang::Python, source, deadline) else {
        out.has_unresolved_route = true;
        return out;
    };
    let root = tree.root_node();
    if root.has_error() {
        out.has_unresolved_route = true;
        return out;
    }

    let mut dynamic_aliases: HashMap<String, String> = HashMap::new();
    let mut sys_aliases: HashSet<String> = HashSet::from(["sys".to_string()]);
    let mut builtins_aliases: HashSet<String> = HashSet::from(["builtins".to_string()]);
    let mut mod_aliases: HashSet<String> = HashSet::from([
        "runpy".to_string(),
        "importlib".to_string(),
        "zipimport".to_string(),
        "pkgutil".to_string(),
    ]);
    let mut pickle_mod_aliases: HashSet<String> =
        HashSet::from(["pickle".to_string(), "_pickle".to_string(), "marshal".to_string()]);
    let mut pickle_fn_aliases: HashSet<String> = HashSet::new();
    let mut yaml_mod_aliases: HashSet<String> = HashSet::from(["yaml".to_string()]);
    let mut yaml_load_aliases: HashSet<String> = HashSet::new();
    let mut yaml_unsafe_aliases: HashSet<String> = HashSet::new();

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "comment" | "string" => continue,
            "import_statement" => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    if ch.kind() == "aliased_import" {
                        let name = ch
                            .child_by_field_name("name")
                            .map(|n| node_text(n, source).trim())
                            .unwrap_or("");
                        let alias = ch
                            .child_by_field_name("alias")
                            .map(|n| node_text(n, source).trim())
                            .unwrap_or("");
                        if alias.is_empty() {
                            continue;
                        }
                        let top = name.split('.').next().unwrap_or("");
                        if name == "sys" {
                            sys_aliases.insert(alias.to_string());
                        } else if name == "builtins" {
                            builtins_aliases.insert(alias.to_string());
                        } else if matches!(top, "runpy" | "importlib" | "zipimport" | "pkgutil") {
                            mod_aliases.insert(alias.to_string());
                        } else if matches!(top, "pickle" | "_pickle" | "marshal") {
                            pickle_mod_aliases.insert(alias.to_string());
                        } else if top == "yaml" {
                            yaml_mod_aliases.insert(alias.to_string());
                        }
                    }
                }
            }
            "import_from_statement" => {
                let mod_name = node
                    .child_by_field_name("module_name")
                    .map(|n| node_text(n, source).trim())
                    .unwrap_or("");
                let top = mod_name.split('.').next().unwrap_or("");
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    let (orig, local) = if ch.kind() == "dotted_name"
                        && Some(ch) != node.child_by_field_name("module_name")
                    {
                        let id = node_text(ch, source).trim();
                        (id, id)
                    } else if ch.kind() == "aliased_import" {
                        let n = ch
                            .child_by_field_name("name")
                            .map(|x| node_text(x, source).trim())
                            .unwrap_or("");
                        let a = ch
                            .child_by_field_name("alias")
                            .map(|x| node_text(x, source).trim())
                            .unwrap_or("");
                        (n, a)
                    } else {
                        continue;
                    };
                    if local.is_empty() {
                        continue;
                    }
                    if matches!(top, "runpy" | "importlib" | "zipimport" | "pkgutil")
                        || (top == "builtins"
                            && matches!(orig, "exec" | "eval" | "compile" | "__import__"))
                    {
                        dynamic_aliases.insert(local.to_string(), format!("{top}.{orig}"));
                    } else if matches!(top, "pickle" | "_pickle" | "marshal")
                        && matches!(orig, "load" | "loads" | "Unpickler")
                    {
                        pickle_fn_aliases.insert(local.to_string());
                    } else if top == "yaml" {
                        if matches!(orig, "load" | "load_all") {
                            yaml_load_aliases.insert(local.to_string());
                        } else if matches!(orig, "unsafe_load" | "unsafe_load_all") {
                            yaml_unsafe_aliases.insert(local.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }

    let yaml_has_safe_loader = |arg_exprs: &[Node<'_>], source: &str| -> bool {
        let is_safe_loader_expr = |val: Node<'_>| -> bool {
            let v = squash_ws(node_text(val, source));
            let last = v.rsplit('.').next().unwrap_or(&v);
            matches!(last, "SafeLoader" | "CSafeLoader" | "BaseLoader" | "CBaseLoader")
        };
        for a in arg_exprs {
            if a.kind() == "keyword_argument" {
                let kname = a
                    .child_by_field_name("name")
                    .map(|n| node_text(n, source))
                    .unwrap_or("");
                if kname == "Loader" {
                    return a
                        .child_by_field_name("value")
                        .is_some_and(is_safe_loader_expr);
                }
            }
        }
        let pos: Vec<Node<'_>> = arg_exprs
            .iter()
            .copied()
            .filter(|a| a.kind() != "keyword_argument")
            .collect();
        pos.get(1).copied().is_some_and(is_safe_loader_expr)
    };

    let record_file_lit = |lit: &str, out: &mut PyRouteAnalysis| {
        let (cands, dep_cwd) = resolve_py_literal_candidates(lit, py_file, pkg_roots);
        for c in cands {
            if !out.literal_targets.contains(&c) {
                out.literal_targets.push(c);
            }
        }
        if dep_cwd {
            out.has_unresolved_route = true;
        }
    };
    let record_dir_lit = |lit: &str, out: &mut PyRouteAnalysis| {
        let (cands, dep_cwd) = resolve_py_literal_candidates(lit, py_file, pkg_roots);
        for c in cands {
            if !out.literal_dirs.contains(&c) {
                out.literal_dirs.push(c);
            }
        }
        if dep_cwd {
            out.has_unresolved_route = true;
        }
    };
    let record_module_lit = |mod_lit: &str, out: &mut PyRouteAnalysis| {
        let slash = mod_lit.trim().replace('.', "/");
        if slash.is_empty() || slash.starts_with('/') {
            out.has_unresolved_route = true;
            return;
        }
        record_file_lit(&format!("{slash}.py"), out);
        record_file_lit(&format!("{slash}/__init__.py"), out);
    };

    let collect_string_literals_in = |n: Node<'_>, out_lits: &mut Vec<String>| {
        let mut s = vec![n];
        while let Some(cur) = s.pop() {
            if matches!(cur.kind(), "string" | "concatenated_string") {
                if let Some(lit) = extract_py_string_literal(cur, source) {
                    out_lits.push(lit);
                }
                continue;
            }
            let mut c = cur.walk();
            for ch in cur.children(&mut c) {
                s.push(ch);
            }
        }
    };

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "comment" | "string_content" | "string_start" | "string_end" | "escape_sequence"
        ) {
            continue;
        }
        if matches!(kind, "assignment" | "augmented_assignment") {
            if let Some(lhs) = node.child_by_field_name("left") {
                let lhs_sq = squash_ws(node_text(lhs, source));
                if sys_aliases.iter().any(|s| {
                    lhs_sq == format!("{s}.path") || lhs_sq.starts_with(&format!("{s}.path["))
                }) {
                    out.has_unresolved_route = true;
                    if let Some(rhs) = node.child_by_field_name("right") {
                        let mut lits = Vec::new();
                        collect_string_literals_in(rhs, &mut lits);
                        for l in lits {
                            record_dir_lit(&l, &mut out);
                        }
                    }
                }
            }
        }
        if kind == "call" {
            if let Some(func) = node.child_by_field_name("function") {
                let f_sq = squash_ws(node_text(func, source));
                if sys_aliases
                    .iter()
                    .any(|s| f_sq.starts_with(&format!("{s}.path.")))
                {
                    out.has_unresolved_route = true;
                    if let Some(args_node) = node.child_by_field_name("arguments") {
                        let mut lits = Vec::new();
                        collect_string_literals_in(args_node, &mut lits);
                        for l in lits {
                            record_dir_lit(&l, &mut out);
                        }
                    }
                    continue;
                }
                let is_yaml_unsafe = yaml_unsafe_aliases.contains(&f_sq)
                    || yaml_mod_aliases.iter().any(|y| {
                        f_sq == format!("{y}.unsafe_load") || f_sq == format!("{y}.unsafe_load_all")
                    });
                if is_yaml_unsafe {
                    out.has_unresolved_route = true;
                    continue;
                }
                let is_yaml_load = yaml_load_aliases.contains(&f_sq)
                    || yaml_mod_aliases.iter().any(|y| {
                        f_sq == format!("{y}.load") || f_sq == format!("{y}.load_all")
                    });
                if is_yaml_load {
                    if let Some(args_node) = node.child_by_field_name("arguments") {
                        let mut ac = args_node.walk();
                        let arg_exprs: Vec<Node<'_>> = args_node
                            .children(&mut ac)
                            .filter(|ch| ch.is_named() && ch.kind() != "comment")
                            .collect();
                        if !yaml_has_safe_loader(&arg_exprs, source) {
                            out.has_unresolved_route = true;
                        }
                    } else {
                        out.has_unresolved_route = true;
                    }
                    continue;
                }
                let is_pickle_or_marshal = pickle_fn_aliases.contains(&f_sq)
                    || pickle_mod_aliases.iter().any(|m| {
                        f_sq == format!("{m}.load")
                            || f_sq == format!("{m}.loads")
                            || f_sq == format!("{m}.Unpickler")
                    });
                let is_exec_eval_compile = matches!(f_sq.as_str(), "exec" | "eval" | "compile")
                    || builtins_aliases.iter().any(|b| {
                        f_sq == format!("{b}.exec")
                            || f_sq == format!("{b}.eval")
                            || f_sq == format!("{b}.compile")
                    })
                    || dynamic_aliases
                        .get(&f_sq)
                        .is_some_and(|t| matches!(t.as_str(), "builtins.exec" | "builtins.eval" | "builtins.compile"));
                let is_dunder_import = f_sq == "__import__"
                    || builtins_aliases
                        .iter()
                        .any(|b| f_sq == format!("{b}.__import__"))
                    || dynamic_aliases
                        .get(&f_sq)
                        .is_some_and(|t| t == "builtins.__import__");
                let is_mod_loader = dynamic_aliases.contains_key(&f_sq)
                    || mod_aliases
                        .iter()
                        .any(|m| f_sq.starts_with(&format!("{m}.")));
                if is_exec_eval_compile || is_dunder_import || is_pickle_or_marshal || is_mod_loader {
                    let Some(args_node) = node.child_by_field_name("arguments") else {
                        out.has_unresolved_route = true;
                        continue;
                    };
                    let mut ac = args_node.walk();
                    let arg_exprs: Vec<Node<'_>> = args_node
                        .children(&mut ac)
                        .filter(|ch| ch.is_named() && ch.kind() != "comment")
                        .collect();
                    if arg_exprs.is_empty() {
                        out.has_unresolved_route = true;
                        continue;
                    }
                    if is_exec_eval_compile {
                        // `exec(open("data/x.txt").read())` -> literal route (R34).
                        if let Some(opened) = extract_py_opened_file_literal(arg_exprs[0], source) {
                            match opened {
                                Some(lit) => record_file_lit(&lit, &mut out),
                                None => out.has_unresolved_route = true,
                            }
                        } else if !is_plain_py_string_literal(arg_exprs[0], source) {
                            out.has_unresolved_route = true;
                        }
                    } else if is_pickle_or_marshal {
                        if let Some(opened) = extract_py_opened_file_literal(arg_exprs[0], source) {
                            match opened {
                                Some(lit) => record_file_lit(&lit, &mut out),
                                None => out.has_unresolved_route = true,
                            }
                        } else {
                            out.has_unresolved_route = true;
                        }
                    } else {
                        // runpy.*, importlib.*, __import__, zipimport.*, pkgutil.*
                        let canonical = dynamic_aliases
                            .get(&f_sq)
                            .map(String::as_str)
                            .unwrap_or(f_sq.as_str());
                        let is_module_name_sink = is_dunder_import
                            || canonical.ends_with(".run_module")
                            || canonical.ends_with(".import_module");
                        let mut saw_lit_arg = false;
                        for a in &arg_exprs {
                            let val_node = if a.kind() == "keyword_argument" {
                                let kname = a
                                    .child_by_field_name("name")
                                    .map(|n| node_text(n, source))
                                    .unwrap_or("");
                                if !matches!(
                                    kname,
                                    "file"
                                        | "path"
                                        | "filename"
                                        | "name"
                                        | "source"
                                        | "module"
                                        | "path_name"
                                        | "location"
                                        | "mod_name"
                                ) {
                                    continue;
                                }
                                let Some(v) = a.child_by_field_name("value") else {
                                    out.has_unresolved_route = true;
                                    continue;
                                };
                                v
                            } else {
                                *a
                            };
                            if let Some(lit) = extract_py_string_literal(val_node, source) {
                                saw_lit_arg = true;
                                if is_module_name_sink {
                                    record_module_lit(&lit, &mut out);
                                } else {
                                    record_file_lit(&lit, &mut out);
                                }
                            } else {
                                out.has_unresolved_route = true;
                            }
                        }
                        if !saw_lit_arg {
                            out.has_unresolved_route = true;
                        }
                    }
                }
            }
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
    out
}
