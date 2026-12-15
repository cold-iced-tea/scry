//! Tree-sitter AST scanner for Rust and Python post-images.
//!
//! Replaces the hand-written line lexer and dual-reading machinery. Every rule and code route is
//! evaluated on syntax nodes of a complete post-change file, parsed with `tree-sitter` 0.25,
//! `tree-sitter-rust` 0.24, and `tree-sitter-python` 0.25.

use super::contract::{Finding, FindingSink};
use super::diff::{Deadline, ParsedDiff};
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
fn strip_raw_ident(s: &str) -> &str {
    s.strip_prefix("r#").unwrap_or(s)
}

/// Last `::`-separated segment of a Rust path, trimmed and stripped of `r#`.
fn rust_last_segment(path_text: &str) -> &str {
    let last = path_text.rsplit("::").next().unwrap_or(path_text).trim();
    strip_raw_ident(last)
}

/// True when a Rust macro path refers to a safe standard-library macro (S7).
/// Unqualified names or `std::`/`core::`/`alloc::`-prefixed names in this allowlist do not
/// trigger `macro_unverified` (though their token trees are still scanned for hazards and routes
/// under S6).
fn is_safe_stdlib_macro(mac_path: &str) -> bool {
    let cleaned = squash_ws(mac_path);
    let trimmed = cleaned.strip_prefix("::").unwrap_or(&cleaned);
    let segs: Vec<&str> = trimmed.split("::").map(strip_raw_ident).collect();
    let name = match segs.as_slice() {
        [n] => *n,
        [prefix, n] if matches!(*prefix, "std" | "core" | "alloc") => *n,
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
            | "write"
            | "writeln"
            | "vec"
            | "panic"
            | "unreachable"
            | "matches"
            | "cfg"
            | "env"
            | "option_env"
            | "concat"
            | "stringify"
            | "line"
            | "column"
            | "file"
            | "module_path"
            | "compile_error"
            | "thread_local"
            | "pin"
    )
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

/// Unquote a plain Rust `string_literal` node (no escape sequences, non-empty).
fn plain_rust_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }
    let text = node_text(node, source);
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    (!inner.is_empty() && !inner.contains('\\')).then(|| inner.to_string())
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
/// macro fragment (`$...`) or contains a route token (`include*`, `path =`) (S6).
fn macro_def_has_route(def_node: Node<'_>, source: &str) -> bool {
    if token_tree_has_route(def_node, source) {
        return true;
    }
    let mut stack = vec![def_node];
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
            if children[i].kind() == "#" {
                // `# [ ... ]` or `# ! [ ... ]` where the bracket token_tree contains `$`
                let next_tt = if children.get(i + 1).is_some_and(|c| c.kind() == "!") {
                    children.get(i + 2)
                } else {
                    children.get(i + 1)
                };
                if let Some(tt) = next_tt {
                    let tt_text = node_text(*tt, source);
                    if tt.kind() == "token_tree" && tt_text.starts_with('[') && tt_text.contains('$') {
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

/// Collect every `(is_path, Option<target>)` route anywhere in a Rust file's syntax tree.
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

/// Scan flat tokens inside a Rust macro invocation's `token_tree` arguments (recursively) for
/// hazards and nested unseen macro calls (S6, S7).
#[allow(clippy::too_many_arguments)]
fn scan_token_tree_hazards(
    root: Node<'_>,
    source: &str,
    added_lines: &BTreeSet<usize>,
    touched_lines: &BTreeSet<usize>,
    macro_def_names: &HashSet<String>,
    in_test: bool,
    path: &str,
    out: &mut FindingSink,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" | "char_literal"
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
                        // Collect any leading `path::` prefix if present.
                        let mut start_idx = i;
                        while start_idx >= 2
                            && children[start_idx - 1].kind() == "::"
                            && children[start_idx - 2].kind() == "identifier"
                        {
                            start_idx -= 2;
                        }
                        let full_path: String = children[start_idx..=i]
                            .iter()
                            .map(|n| node_text(*n, source))
                            .collect();
                        if macro_def_names.contains(ident) || !is_safe_stdlib_macro(&full_path) {
                            out.push(Finding::abstain(
                                path,
                                line,
                                "macro_unverified",
                                "nested macro invocation not in the standard library",
                            ));
                        }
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
    // Collect names of all `macro_rules!` definitions in the file (stripped of r#).
    let mut macro_def_names: HashSet<String> = HashSet::new();
    {
        let mut s = vec![root];
        while let Some(n) = s.pop() {
            if n.kind() == "macro_definition" {
                if let Some(name) = n.child_by_field_name("name") {
                    macro_def_names.insert(strip_raw_ident(node_text(name, source)).to_string());
                }
            } else if !matches!(n.kind(), "line_comment" | "block_comment" | "string_literal" | "raw_string_literal") {
                let mut c = n.walk();
                for ch in n.children(&mut c) {
                    s.push(ch);
                }
            }
        }
    }

    let mut stack = vec![(root, false)]; // (node, inside_attr)
    while let Some((node, inside_attr)) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal" | "char_literal"
        ) {
            continue;
        }
        let added_hit = first_overlap(node, added_lines);
        let touched_hit = first_overlap(node, touched_lines);

        // --- Attributes: hazards + #[path] / cfg_attr routes ---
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
                for (is_path, target) in rust_attribute_routes(node, source) {
                    if !target
                        .is_some_and(|t| route_target_scanned(parsed, path, &t, is_path))
                    {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "#[path] brings in code that is not a new .rs file scanned in this diff",
                        ));
                    }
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
                        .is_some_and(|t| route_target_scanned(parsed, path, &t, false))
                    {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "code_include",
                            "include!/include_str!/include_bytes! brings in code that is not a new .rs file scanned in this diff",
                        ));
                    }
                } else {
                    // S7: any macro not in the standard library (or defined in this file) -> macro_unverified.
                    if !matches!(name, "todo" | "unimplemented" | "dbg")
                        && (macro_def_names.contains(name) || !is_safe_stdlib_macro(full_path))
                    {
                        out.push(Finding::abstain(
                            path,
                            line,
                            "macro_unverified",
                            "invocation of a macro not in the standard library (S7)",
                        ));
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
            // nested unseen macro invocations.
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.kind() == "token_tree" {
                    scan_token_tree_hazards(
                        ch,
                        source,
                        added_lines,
                        touched_lines,
                        &macro_def_names,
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
        // Skip comments and raw string literal text; DO descend into `string` so `interpolation`
        // (f-string replacement fields) is scanned as code!
        if matches!(
            kind,
            "comment" | "string_content" | "string_start" | "string_end" | "escape_sequence"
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
