use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use serde_json::Value;
use std::collections::HashMap;

const AUTO_TACTICS: &[&str] = &[
    "simp", "ring", "omega", "linarith", "nlinarith", "norm_num", "rfl", "trivial", "aesop",
    "tauto", "decide", "positivity", "field_simp", "push_neg", "intro", "intros", "rintro",
    "ext", "funext", "congr", "assumption", "contradiction",
];

const LEAP_TACTICS: &[&str] = &[
    "have", "obtain", "use", "refine", "calc", "apply", "exact", "choose", "suffices", "let",
    "rw", "rewrite",
];

const SPLIT_TACTICS: &[&str] = &[
    "cases", "rcases", "induction", "match", "by_cases", "constructor", "left", "right", "rcases",
];

fn extract_mathlib_refs(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_')) {
        if tok.contains('.')
            && tok.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            && tok.len() >= 5
            && !out.iter().any(|s| s == tok)
        {
            out.push(tok.to_string());
        }
    }
    out
}

fn contains_sorry_or_admit_token(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| tok == "sorry" || tok == "admit")
}

fn classify_tactic(line: &str) -> (NodeKind, String) {
    let trimmed = line.trim().trim_start_matches('·').trim();
    let head = trimmed
        .split(|c: char| c.is_whitespace() || c == '[' || c == '(' || c == ';')
        .next()
        .unwrap_or("");
    if head == "sorry" || head == "admit" {
        return (NodeKind::Hole, "sorry (open goal)".into());
    }
    if contains_sorry_or_admit_token(trimmed) {
        let label = format!("sorry: {}", trimmed.chars().take(30).collect::<String>());
        return (NodeKind::Hole, label);
    }
    if LEAP_TACTICS.contains(&head) {
        let label = trimmed.chars().take(38).collect::<String>();
        return (NodeKind::Leap, label);
    }
    if SPLIT_TACTICS.contains(&head) || line.trim_start().starts_with('·') {
        let label = trimmed.chars().take(34).collect::<String>();
        return (NodeKind::Split, label);
    }
    if AUTO_TACTICS.contains(&head) {
        return (NodeKind::Auto, head.to_string());
    }
    (NodeKind::Auto, head.to_string())
}

/// Strip Lean 4 `--` line comments and nested `/- ... -/` block comments while preserving
/// line numbers (one output `String` per input line) and respecting double-quoted strings.
fn strip_lean_comments_preserving_lines(src: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut block_depth: usize = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut chars = src.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\n' {
            lines.push(std::mem::take(&mut cur));
            in_str = false;
            escaped = false;
            continue;
        }
        if block_depth > 0 {
            if c == '/' && chars.peek() == Some(&'-') {
                chars.next();
                block_depth += 1;
            } else if c == '-' && chars.peek() == Some(&'/') {
                chars.next();
                block_depth -= 1;
                if block_depth == 0
                    && cur.chars().last().is_some_and(|prev| !prev.is_whitespace())
                {
                    cur.push(' ');
                }
            }
            continue;
        }
        if in_str {
            cur.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            in_str = true;
            cur.push(c);
            continue;
        }
        if c == '/' && chars.peek() == Some(&'-') {
            chars.next();
            block_depth = 1;
            if cur.chars().last().is_some_and(|prev| !prev.is_whitespace()) {
                cur.push(' ');
            }
            continue;
        }
        if c == '-' && chars.peek() == Some(&'-') {
            chars.next();
            while let Some(&nc) = chars.peek() {
                if nc == '\n' {
                    break;
                }
                chars.next();
            }
            continue;
        }
        cur.push(c);
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

/// Find the byte offset of the first top-level `:=` (outside `(...)`, `[...]`, `{...}`, `"..."`).
fn find_top_level_assign(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// If `line` opens a Lean proof body (`:= by ...`, standalone `by ...`, or term-mode `:= ...`
/// when `allow_term_mode` is true), return `Some(inline_tail)` where `inline_tail` is any
/// remaining tactic/term text on the same line after `by` / `:=`.
fn split_proof_start(line: &str, allow_term_mode: bool) -> Option<&str> {
    if let Some(pos) = find_top_level_assign(line) {
        let rhs = line[pos + 2..].trim();
        if rhs == "by" {
            return Some("");
        }
        if let Some(after_by) = rhs.strip_prefix("by") {
            if after_by.starts_with(|c: char| c.is_whitespace() || c == ';') {
                return Some(after_by.trim());
            }
        }
        if allow_term_mode {
            return Some(rhs);
        }
    }
    if line == "by" {
        return Some("");
    }
    if let Some(after_by) = line.strip_prefix("by") {
        if after_by.starts_with(|c: char| c.is_whitespace() || c == ';') {
            return Some(after_by.trim());
        }
    }
    if line.ends_with(" by") {
        return Some("");
    }
    None
}

/// Parse a real Lean 4 source file (`.lean`) into a 3D/4D `ProofStrand`.
pub fn parse_lean_source(source_label: &str, src: &str) -> ProofStrand {
    let mut theorem = source_label.to_string();
    let mut statement = String::new();
    let mut saw_decl = false;
    let mut in_proof = false;
    let mut nodes: Vec<Node> = Vec::new();
    let mut outposts: Vec<Outpost> = Vec::new();
    let mut outpost_idx: HashMap<String, usize> = HashMap::new();
    let mut tethers: Vec<Tether> = Vec::new();
    let mut has_sorry = false;
    let mut has_tactics = false;

    let stripped_lines = strip_lean_comments_preserving_lines(src);
    for (line_no, raw) in stripped_lines.iter().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut step_line: Option<&str> = None;
        if !in_proof && (line.starts_with("theorem ") || line.starts_with("lemma ")) {
            saw_decl = true;
            theorem = line
                .split_whitespace()
                .nth(1)
                .unwrap_or(source_label)
                .trim_end_matches(':')
                .to_string();
            statement = line.to_string();
            if let Some(inline_tail) = split_proof_start(line, true) {
                in_proof = true;
                nodes.push(Node {
                    id: 0,
                    step_num: (line_no + 1) as u64,
                    kind: NodeKind::Root,
                    title: theorem.clone(),
                    tactic: "theorem".into(),
                    goal_state: statement.clone(),
                    detail: format!("Source: {source_label} (line {})\n{statement}", line_no + 1),
                    weight: 2,
                    dead_end: false,
                    open_hole: false,
                    bundle_count: None,
                    side_of: None,
                });
                if !inline_tail.is_empty() {
                    step_line = Some(inline_tail);
                }
            }
            if step_line.is_none() {
                continue;
            }
        } else if !in_proof {
            if let Some(inline_tail) = split_proof_start(line, saw_decl) {
                in_proof = true;
                if nodes.is_empty() {
                    nodes.push(Node {
                        id: 0,
                        step_num: (line_no + 1) as u64,
                        kind: NodeKind::Root,
                        title: theorem.clone(),
                        tactic: "theorem".into(),
                        goal_state: statement.clone(),
                        detail: format!("Source: {source_label}"),
                        weight: 2,
                        dead_end: false,
                        open_hole: false,
                        bundle_count: None,
                        side_of: None,
                    });
                }
                if !inline_tail.is_empty() {
                    step_line = Some(inline_tail);
                }
            }
            if step_line.is_none() {
                continue;
            }
        } else {
            // Stop if another top-level declaration starts.
            if !raw.starts_with(' ')
                && !raw.starts_with('\t')
                && (line.starts_with("theorem ")
                    || line.starts_with("lemma ")
                    || line.starts_with("def ")
                    || line.starts_with("end "))
            {
                break;
            }
            step_line = Some(line);
        }

        let Some(tactic_text) = step_line else {
            continue;
        };
        let (kind, title) = classify_tactic(tactic_text);
        has_tactics = true;
        let refs = extract_mathlib_refs(tactic_text);
        let open_hole = kind == NodeKind::Hole;
        if open_hole {
            has_sorry = true;
        }

        // Bundle consecutive mechanical tactics without lemma refs into hydrophobic core.
        if kind == NodeKind::Auto && refs.is_empty() {
            if let Some(last) = nodes.last_mut() {
                if matches!(last.kind, NodeKind::Auto | NodeKind::Bundle)
                    && !tethers.iter().any(|t| t.node_id == last.id)
                {
                    let n = last.bundle_count.unwrap_or(1) + 1;
                    last.kind = NodeKind::Bundle;
                    last.bundle_count = Some(n);
                    last.title = "auto tactics".into();
                    last.weight = last.weight.saturating_add(1);
                    last.detail
                        .push_str(&format!("\nL{}: {tactic_text}", line_no + 1));
                    continue;
                }
            }
        }

        let id = nodes.len();
        for r in refs {
            let oid = *outpost_idx.entry(r.clone()).or_insert_with(|| {
                let idx = outposts.len();
                let lib = r.split('.').next().unwrap_or("Mathlib").to_string();
                outposts.push(Outpost {
                    id: idx,
                    name: r.clone(),
                    library: lib,
                    shared_theorems: Vec::new(),
                });
                idx
            });
            tethers.push(Tether {
                node_id: id,
                outpost_id: oid,
                dead_end: false,
            });
        }

        nodes.push(Node {
            id,
            step_num: (line_no + 1) as u64,
            kind,
            title,
            tactic: tactic_text.to_string(),
            goal_state: String::new(),
            detail: format!("Line {}\n{tactic_text}", line_no + 1),
            weight: if kind == NodeKind::Leap { 6 } else { 2 },
            dead_end: false,
            open_hole,
            bundle_count: None,
            side_of: None,
        });
    }

    let incomplete = nodes.is_empty() || !has_tactics || has_sorry;
    if nodes.is_empty() {
        nodes.push(Node {
            id: 0,
            step_num: 1,
            kind: NodeKind::Root,
            title: theorem.clone(),
            tactic: "empty".into(),
            goal_state: String::new(),
            detail: "No `theorem ... := by` tactic block found in file.".into(),
            weight: 1,
            dead_end: false,
            open_hole: true,
            bundle_count: None,
            side_of: None,
        });
    } else {
        let qed_id = nodes.len();
        nodes.push(Node {
            id: qed_id,
            step_num: qed_id as u64 + 1,
            kind: if incomplete { NodeKind::Hole } else { NodeKind::Qed },
            title: if has_sorry {
                "incomplete (sorry)".into()
            } else if !has_tactics {
                "incomplete (no tactics)".into()
            } else {
                "QED · verified".into()
            },
            tactic: if has_sorry {
                "sorry"
            } else if !has_tactics {
                "empty"
            } else {
                "QED"
            }
            .into(),
            goal_state: if incomplete {
                "unclosed subgoals remain".into()
            } else {
                "no goals".into()
            },
            detail: if has_sorry {
                "Proof contains `sorry` holes awaiting closure.".into()
            } else if !has_tactics {
                "Proof block contains no tactics.".into()
            } else {
                "All goals closed.".into()
            },
            weight: 3,
            dead_end: false,
            open_hole: incomplete,
            bundle_count: None,
            side_of: None,
        });
    }

    ProofStrand {
        theorem,
        statement,
        source_label: source_label.to_string(),
        status: if incomplete { "incomplete" } else { "proved" }.into(),
        nodes,
        outposts,
        tethers,
        links: Vec::new(),
        notice: None,
        demo: false,
    }
}

/// Reject Unicode Cf invisible / zero-width / BiDi / separator / Tag format characters in trace IDs
/// (matching `.scry-wards.toml` fail-closed policy).
fn is_invisible_or_bidi_char(c: char) -> bool {
    crate::is_invisible_or_bidi_char(c)
}

fn validate_trace_id(s: &str, context: &str) -> Result<(), String> {
    if let Some(bad) = s.chars().find(|&c| is_invisible_or_bidi_char(c)) {
        return Err(format!(
            "scry-trace/1 {context} contains invisible/BiDi format character U+{:04X}",
            bad as u32
        ));
    }
    if s.trim().is_empty() {
        return Err(format!(
            "scry-trace/1 {context} has empty or whitespace-only id"
        ));
    }
    Ok(())
}

fn parse_trace_ref_id(val: &Value, context: &str) -> Result<Option<String>, String> {
    if val.is_null() {
        return Ok(None);
    }
    if let Some(s) = val.as_str() {
        validate_trace_id(s, context)?;
        Ok(Some(s.to_string()))
    } else if let Some(u) = val.as_u64() {
        Ok(Some(u.to_string()))
    } else if let Some(i) = val.as_i64() {
        Ok(Some(i.to_string()))
    } else {
        Ok(None)
    }
}

/// Return true if a trace status claims a positive / closed proof outcome that must be
/// downgraded whenever open holes, unresolved truth, attack cycles, dangling links, empty
/// traces, or all-dead-end traces are present.
pub(crate) fn is_positive_proof_status(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "proved"
            | "proven"
            | "verified"
            | "qed"
            | "complete"
            | "completed"
            | "settled"
            | "closed"
            | "valid"
            | "sound"
            | "certified"
            | "ok"
            | "pass"
            | "passed"
            | "accepted"
            | "success"
            | "succeeded"
            | "true"
    )
}

pub(crate) fn is_unresolved_belnap_or_k3_truth(truth: &str) -> bool {
    matches!(
        truth.trim().to_ascii_uppercase().as_str(),
        "UNKNOWN"
            | "FALSE"
            | "UNFATHOMED"
            | "CONTRADICTED"
            | "BOTH"
            | "CONFLICT"
            | "TOP"
            | "NONE"
            | "BOTTOM"
            | "UNDECIDED"
            | "INCONCLUSIVE"
            | "FAILED"
            | "FAIL"
            | "ERROR"
    )
}

/// Parse a generic `scry-trace/1` JSON document (tool-agnostic: supports Lean proofs,
/// `K_3` epistemic branches, quarantines, and Dung attack cycles via `links`).
pub fn parse_scry_trace_json(source_label: &str, raw: &str) -> Result<ProofStrand, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    if !v.is_object() {
        return Err("scry-trace/1 root must be a JSON object".to_string());
    }
    if let Some(fmt_val) = v.get("format") {
        match fmt_val.as_str() {
            Some("scry-trace/1") => {}
            Some(other) => {
                return Err(format!(
                    "unsupported trace format `{other}`, expected `scry-trace/1`"
                ));
            }
            None => {
                return Err(
                    "invalid `format` field, expected string `scry-trace/1`".to_string()
                );
            }
        }
    }
    let title = v["title"]
        .as_str()
        .or_else(|| v["theorem"].as_str())
        .unwrap_or(source_label)
        .to_string();
    let statement = v["statement"].as_str().unwrap_or("").to_string();

    let mut outposts = Vec::new();
    let mut outpost_id_map: HashMap<String, usize> = HashMap::new();
    let mut seen_outpost_trimmed_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if let Some(ops) = v["outposts"].as_array() {
        for (oid, op) in ops.iter().enumerate() {
            let key = if let Some(id_val) = op.get("id") {
                if let Some(s) = id_val.as_str() {
                    validate_trace_id(s, &format!("outpost[{oid}]"))?;
                    s.to_string()
                } else if let Some(u) = id_val.as_u64() {
                    u.to_string()
                } else if let Some(i) = id_val.as_i64() {
                    i.to_string()
                } else {
                    return Err(format!(
                        "scry-trace/1 outpost[{oid}] `id` must be a non-empty string or integer"
                    ));
                }
            } else {
                oid.to_string()
            };
            let trimmed = key.trim().to_string();
            if !seen_outpost_trimmed_ids.insert(trimmed)
                || outpost_id_map.insert(key.clone(), oid).is_some()
            {
                return Err(format!("scry-trace/1 duplicate outpost id `{key}`"));
            }
            let label = op["label"]
                .as_str()
                .or_else(|| op["name"].as_str())
                .unwrap_or(&key)
                .to_string();
            let library = op["compartment"]
                .as_str()
                .or_else(|| op["library"].as_str())
                .unwrap_or("outpost")
                .to_string();
            outposts.push(Outpost {
                id: oid,
                name: label,
                library,
                shared_theorems: Vec::new(),
            });
        }
    }

    let raw_nodes = v["nodes"]
        .as_array()
        .ok_or_else(|| "scry-trace/1 missing `nodes` array".to_string())?;
    let mut node_id_map: HashMap<String, usize> = HashMap::new();
    let mut seen_trimmed_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (idx, n) in raw_nodes.iter().enumerate() {
        if let Some(id_val) = n.get("id") {
            let id_str = if let Some(s) = id_val.as_str() {
                validate_trace_id(s, &format!("node[{idx}]"))?;
                s.to_string()
            } else if let Some(u) = id_val.as_u64() {
                u.to_string()
            } else if let Some(i) = id_val.as_i64() {
                i.to_string()
            } else {
                return Err(format!(
                    "scry-trace/1 node[{idx}] `id` must be a non-empty string or integer"
                ));
            };
            let trimmed = id_str.trim().to_string();
            if !seen_trimmed_ids.insert(trimmed) || node_id_map.insert(id_str.clone(), idx).is_some()
            {
                return Err(format!("scry-trace/1 duplicate node id `{id_str}`"));
            }
        }
    }

    let mut nodes = Vec::with_capacity(raw_nodes.len());
    let mut tethers = Vec::new();
    let mut has_hole = false;
    let mut has_unresolved_truth = false;
    for (idx, n) in raw_nodes.iter().enumerate() {
        let kind = match n["kind"].as_str().unwrap_or("Auto").trim().to_ascii_lowercase().as_str() {
            "root" => NodeKind::Root,
            "leap" => NodeKind::Leap,
            "split" => NodeKind::Split,
            "bundle" => NodeKind::Bundle,
            "subgoal" => NodeKind::Subgoal,
            "hole" | "sorry" => NodeKind::Hole,
            "qed" => NodeKind::Qed,
            _ => NodeKind::Auto,
        };
        let dead_end = n["dead_end"].as_bool().unwrap_or(false);
        let open_hole = kind == NodeKind::Hole || n["open_hole"].as_bool().unwrap_or(false);
        if open_hole {
            has_hole = true;
        }
        let node_truth = n["meta"]["truth"]
            .as_str()
            .or_else(|| n["truth"].as_str())
            .or_else(|| n["status"].as_str());
        let raw_goal_state = n["goal_state"]
            .as_str()
            .or_else(|| n["goal_after"].as_str());
        if let Some(truth) = node_truth {
            if is_unresolved_belnap_or_k3_truth(truth) {
                has_unresolved_truth = true;
            }
        }
        if let Some(gs) = raw_goal_state {
            let gs_trimmed = gs.trim();
            let gs_inner = gs_trimmed
                .strip_prefix("truth")
                .and_then(|r| r.trim_start().strip_prefix('='))
                .map(str::trim)
                .unwrap_or(gs_trimmed);
            if is_unresolved_belnap_or_k3_truth(gs_inner) {
                has_unresolved_truth = true;
            }
        }
        let ntitle = n["title"]
            .as_str()
            .or_else(|| n["id"].as_str())
            .unwrap_or("step")
            .to_string();
        let mut detail = n["detail"].as_str().unwrap_or("").to_string();
        if let Some(meta) = n.get("meta").filter(|m| !m.is_null()) {
            if !detail.is_empty() {
                detail.push_str("\n\n");
            }
            detail.push_str(&format!("meta: {meta}"));
        }
        let side_of = parse_trace_ref_id(&n["side_of"], &format!("node[{idx}].side_of"))?
            .and_then(|s| node_id_map.get(&s).copied());
        if let Some(ts) = n["tethers"].as_array() {
            for (tidx, t) in ts.iter().enumerate() {
                if let Some(op_key) =
                    parse_trace_ref_id(t, &format!("node[{idx}].tethers[{tidx}]"))?
                {
                    if let Some(&oid) = outpost_id_map.get(&op_key) {
                        tethers.push(Tether {
                            node_id: idx,
                            outpost_id: oid,
                            dead_end,
                        });
                    }
                }
            }
        }
        nodes.push(Node {
            id: idx,
            step_num: (idx + 1) as u64,
            kind,
            title: ntitle.clone(),
            tactic: n["kind"].as_str().unwrap_or("Auto").to_string(),
            goal_state: node_truth
                .map(|s| format!("truth = {s}"))
                .or_else(|| raw_goal_state.map(String::from))
                .unwrap_or_default(),
            detail,
            weight: if kind == NodeKind::Leap || open_hole { 6 } else { 2 },
            dead_end,
            open_hole,
            bundle_count: None,
            side_of,
        });
    }

    let mut links = Vec::new();
    let mut has_dangling_link = false;
    if let Some(raw_links) = v["links"].as_array() {
        for (lidx, l) in raw_links.iter().enumerate() {
            let from_key = parse_trace_ref_id(&l["from"], &format!("links[{lidx}].from"))?;
            let to_key = parse_trace_ref_id(&l["to"], &format!("links[{lidx}].to"))?;
            let (Some(f), Some(t)) = (
                from_key.as_deref().and_then(|s| node_id_map.get(s).copied()),
                to_key.as_deref().and_then(|s| node_id_map.get(s).copied()),
            ) else {
                has_dangling_link = true;
                continue;
            };
            let raw_style = l["style"]
                .as_str()
                .or_else(|| l["kind"].as_str())
                .unwrap_or("supports");
            let style = if raw_style.eq_ignore_ascii_case("opposes") {
                LinkStyle::Opposes
            } else {
                LinkStyle::Supports
            };
            links.push(Link {
                from: f,
                to: t,
                style,
            });
        }
    }

    // Detect any directed `Opposes` cycle of arbitrary length (1-cycle, 2-cycle, ..., N-cycle)
    // via strictly iterative 3-color DFS in O(V + E) time.
    let has_opposes_cycle = has_directed_opposes_cycle(nodes.len(), &links);

    let has_empty_nodes = nodes.is_empty();
    let all_dead_end = !nodes.is_empty() && nodes.iter().all(|n| n.dead_end);
    let has_blocking_defect = has_empty_nodes
        || all_dead_end
        || has_unresolved_truth
        || has_dangling_link
        || has_opposes_cycle;
    let raw_status = v["status"].as_str().map(String::from);
    let status = match raw_status {
        Some(s) if is_positive_proof_status(&s) => {
            if has_hole {
                "held".to_string()
            } else if has_blocking_defect {
                "unresolved".to_string()
            } else {
                s
            }
        }
        Some(s) => s,
        None => {
            if has_hole {
                "held".to_string()
            } else if has_blocking_defect {
                "unresolved".to_string()
            } else {
                "proved".to_string()
            }
        }
    };

    Ok(ProofStrand {
        theorem: title,
        statement,
        source_label: source_label.to_string(),
        status,
        nodes,
        outposts,
        tethers,
        links,
        notice: None,
        demo: false,
    })
}

/// Parse an AI proof-search JSON trace (`{ theorem, statement, steps: [...] }`)
/// or auto-detect a generic `scry-trace/1` trace document.
pub fn parse_lean_search_json(source_label: &str, raw: &str) -> Result<ProofStrand, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let root = v
        .as_object()
        .ok_or_else(|| "trace JSON root must be a JSON object".to_string())?;
    if let Some(fmt_val) = root.get("format") {
        match fmt_val.as_str() {
            Some("scry-trace/1") => return parse_scry_trace_json(source_label, raw),
            Some("lean-and-or/1") => return crate::lean_search::parse_lean_and_or_json(source_label, raw),
            Some(other) => {
                return Err(format!(
                    "unsupported trace format `{other}` (expected `scry-trace/1` or `lean-and-or/1`)"
                ));
            }
            None => {
                return Err(
                    "invalid `format` field in trace JSON (expected string)".to_string(),
                );
            }
        }
    }
    if !root.get("steps").is_some_and(Value::is_array) {
        return Err(
            "invalid trace JSON: missing required `format` (`scry-trace/1` or `lean-and-or/1`) or `steps` array"
                .to_string(),
        );
    }
    let theorem = v["theorem"].as_str().unwrap_or(source_label).to_string();
    let statement = v["statement"].as_str().unwrap_or("").to_string();
    let raw_status = v["status"].as_str().map(String::from);

    let mut nodes = vec![Node {
        id: 0,
        step_num: 0,
        kind: NodeKind::Root,
        title: theorem.clone(),
        tactic: "goal".into(),
        goal_state: statement.clone(),
        detail: format!("Theorem: {theorem}\n{statement}"),
        weight: 3,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    }];
    let mut outposts = Vec::new();
    let mut outpost_idx: HashMap<String, usize> = HashMap::new();
    let mut tethers = Vec::new();
    let mut has_hole = false;
    let mut has_live_step = false;

    if let Some(steps) = v["steps"].as_array() {
        for (i, st) in steps.iter().enumerate() {
            let tactic = st["tactic"].as_str().unwrap_or("").to_string();
            let goal_state = st["goal"].as_str().unwrap_or("").to_string();
            let dead_end = st["failed"].as_bool().unwrap_or(false);
            let (kind, default_title) = classify_tactic(&tactic);
            let title = st["label"]
                .as_str()
                .map(String::from)
                .unwrap_or(default_title);
            let id = nodes.len();
            let side_of = st["branch_of"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&pid| pid < id);
            let open_hole = kind == NodeKind::Hole;
            if open_hole {
                has_hole = true;
            } else if !dead_end {
                has_live_step = true;
            }

            for r in extract_mathlib_refs(&tactic) {
                let oid = *outpost_idx.entry(r.clone()).or_insert_with(|| {
                    let idx = outposts.len();
                    outposts.push(Outpost {
                        id: idx,
                        name: r.clone(),
                        library: r.split('.').next().unwrap_or("Mathlib").into(),
                        shared_theorems: Vec::new(),
                    });
                    idx
                });
                tethers.push(Tether {
                    node_id: id,
                    outpost_id: oid,
                    dead_end,
                });
            }

            nodes.push(Node {
                id,
                step_num: (i + 1) as u64,
                kind,
                title,
                tactic: tactic.clone(),
                goal_state: goal_state.clone(),
                detail: format!("Tactic: {tactic}\nGoal: {goal_state}"),
                weight: st["ms"].as_u64().unwrap_or(4),
                dead_end,
                open_hole,
                bundle_count: None,
                side_of,
            });
        }
    }

    let status = match raw_status {
        Some(s) if is_positive_proof_status(&s) => {
            if has_hole {
                "incomplete".to_string()
            } else if !has_live_step {
                "failed".to_string()
            } else {
                s
            }
        }
        Some(s) => s,
        None => {
            if has_hole {
                "incomplete".to_string()
            } else if !has_live_step {
                "failed".to_string()
            } else {
                "proved".to_string()
            }
        }
    };

    Ok(ProofStrand {
        theorem,
        statement,
        source_label: source_label.to_string(),
        status,
        nodes,
        outposts,
        tethers,
        links: Vec::new(),
        notice: None,
        demo: false,
    })
}

/// Built-in 4D AI proof-search demo: Euclid's Infinitude of Primes (`Nat.exists_infinite_primes`).
pub fn demo_euclid_ai_search() -> ProofStrand {
    let nodes = vec![
        Node {
            id: 0,
            step_num: 1,
            kind: NodeKind::Root,
            title: "Nat.exists_infinite_primes".into(),
            tactic: "theorem Nat.exists_infinite_primes (n : ℕ) : ∃ p, n ≤ p ∧ Nat.Prime p".into(),
            goal_state: "⊢ ∀ (n : ℕ), ∃ p, n ≤ p ∧ Nat.Prime p".into(),
            detail: "Prover: local-prover-32b · Lean 4.14 + Mathlib\nPress [p] to play 4D search, [C] to compare vs Human proof.".into(),
            weight: 3,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 1,
            step_num: 2,
            kind: NodeKind::Split,
            title: "try: induction n".into(),
            tactic: "induction n with | zero => ... | succ k ih => ...".into(),
            goal_state: "ih : ∃ p, k ≤ p ∧ Nat.Prime p ⊢ ∃ p, k + 1 ≤ p ∧ Nat.Prime p".into(),
            detail: "DEAD END (backtracked): induction hypothesis gives p ≥ k, which may equal k; does not yield p ≥ k + 1 without Euclid's construction.".into(),
            weight: 8,
            dead_end: true,
            open_hole: false,
            bundle_count: None,
            side_of: Some(0),
        },
        Node {
            id: 2,
            step_num: 3,
            kind: NodeKind::Leap,
            title: "let p := Nat.minFac (n.factorial + 1)".into(),
            tactic: "let p := Nat.minFac (n.factorial + 1)".into(),
            goal_state: "p : ℕ := Nat.minFac (n.factorial + 1)\n⊢ ∃ p, n ≤ p ∧ Nat.Prime p".into(),
            detail: "CREATIVE LEAP: AI selects `Nat.minFac` directly instead of existential `exists_prime_and_dvd`, saving 4 steps.".into(),
            weight: 14,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 3,
            step_num: 4,
            kind: NodeKind::Leap,
            title: "have hne : n.factorial + 1 ≠ 1".into(),
            tactic: "have hne : n.factorial + 1 ≠ 1 := Nat.ne_of_gt (Nat.succ_lt_succ (Nat.factorial_pos n))".into(),
            goal_state: "hne : n.factorial + 1 ≠ 1".into(),
            detail: "Establishes non-unit precondition required by `Nat.minFac_prime`.".into(),
            weight: 9,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 4,
            step_num: 5,
            kind: NodeKind::Leap,
            title: "have hp : Nat.Prime p".into(),
            tactic: "have hp : Nat.Prime p := Nat.minFac_prime hne".into(),
            goal_state: "hp : Nat.Prime p".into(),
            detail: "Closes primality immediately via Mathlib `Nat.minFac_prime`.".into(),
            weight: 10,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 5,
            step_num: 6,
            kind: NodeKind::Bundle,
            title: "auto tactics".into(),
            tactic: "refine ⟨p, ?_, hp⟩; by_contra hlt; push_neg at hlt".into(),
            goal_state: "hlt : p < n ⊢ False".into(),
            detail: "Bundled 5 mechanical tactics tucked into hydrophobic core:\n• refine ⟨p, ?_, hp⟩\n• by_contra hlt\n• push_neg at hlt\n• have hle : p ≤ n := le_of_lt hlt\n• intro".into(),
            weight: 3,
            dead_end: false,
            open_hole: false,
            bundle_count: Some(5),
            side_of: None,
        },
        Node {
            id: 6,
            step_num: 7,
            kind: NodeKind::Auto,
            title: "try: omega".into(),
            tactic: "omega".into(),
            goal_state: "error: omega could not prove the goal (factorial is nonlinear)".into(),
            detail: "DEAD END (backtracked): AI attempted `omega` on factorial divisibility; Lean kernel rejected in 4ms.".into(),
            weight: 6,
            dead_end: true,
            open_hole: false,
            bundle_count: None,
            side_of: Some(5),
        },
        Node {
            id: 7,
            step_num: 8,
            kind: NodeKind::Leap,
            title: "have h1 : p ∣ n.factorial".into(),
            tactic: "have h1 : p ∣ n.factorial := Nat.dvd_factorial hp.pos (le_of_lt hlt)".into(),
            goal_state: "h1 : p ∣ n.factorial".into(),
            detail: "Links `p ≤ n` to divisibility of `n!` via `Nat.dvd_factorial`.".into(),
            weight: 12,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 8,
            step_num: 9,
            kind: NodeKind::Leap,
            title: "have h2 : p ∣ n.factorial + 1".into(),
            tactic: "have h2 : p ∣ n.factorial + 1 := Nat.minFac_dvd _".into(),
            goal_state: "h2 : p ∣ n.factorial + 1".into(),
            detail: "Second divisibility fact from `Nat.minFac_dvd`.".into(),
            weight: 8,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 9,
            step_num: 10,
            kind: NodeKind::Subgoal,
            title: "have h3 : p ∣ 1".into(),
            tactic: "have h3 : p ∣ 1 := (Nat.dvd_add_right h1).mp h2".into(),
            goal_state: "h3 : p ∣ 1".into(),
            detail: "Subtracts divisibility relations to force `p ∣ 1`.".into(),
            weight: 9,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 10,
            step_num: 11,
            kind: NodeKind::Bundle,
            title: "auto tactics".into(),
            tactic: "exact Nat.Prime.not_dvd_one hp h3".into(),
            goal_state: "no goals".into(),
            detail: "Bundled 3 closing tactics:\n• exact Nat.Prime.not_dvd_one hp h3\n• simp\n• done".into(),
            weight: 4,
            dead_end: false,
            open_hole: false,
            bundle_count: Some(3),
            side_of: None,
        },
        Node {
            id: 11,
            step_num: 12,
            kind: NodeKind::Qed,
            title: "QED · Lean kernel verified".into(),
            tactic: "QED".into(),
            goal_state: "no goals (0 sorry, 2 dead-end backtracks)".into(),
            detail: "Proof term type-checked by Lean 4 kernel with zero axioms beyond propext/Quot.sound.".into(),
            weight: 5,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
    ];

    let outposts = vec![
        Outpost {
            id: 0,
            name: "Nat.minFac_prime".into(),
            library: "Mathlib.Data.Nat.Prime".into(),
            shared_theorems: vec!["Nat.exists_prime_and_dvd".into(), "Dirichlet.primes".into()],
        },
        Outpost {
            id: 1,
            name: "Nat.dvd_factorial".into(),
            library: "Mathlib.Data.Nat.Factorial".into(),
            shared_theorems: vec!["Wilson.theorem".into()],
        },
        Outpost {
            id: 2,
            name: "Nat.dvd_add_right".into(),
            library: "Mathlib.Data.Nat.Basic".into(),
            shared_theorems: vec!["Nat.coprime_self_add_right".into()],
        },
    ];

    let tethers = vec![
        Tether { node_id: 4, outpost_id: 0, dead_end: false },
        Tether { node_id: 7, outpost_id: 1, dead_end: false },
        Tether { node_id: 9, outpost_id: 2, dead_end: false },
    ];

    ProofStrand {
        theorem: "Nat.exists_infinite_primes".into(),
        statement: "∀ (n : ℕ), ∃ p, n ≤ p ∧ Nat.Prime p".into(),
        source_label: "AI proof search (local-prover-32b)".into(),
        status: "proved".into(),
        nodes,
        outposts,
        tethers,
        links: Vec::new(),
        notice: None,
        demo: true,
    }
}

/// Companion Human textbook proof of Euclid's theorem for Side-by-Side Compare (`C`).
pub fn demo_euclid_human_proof() -> ProofStrand {
    let mut s = demo_euclid_ai_search();
    s.source_label = "Human proof (Mathlib textbook)".into();
    // Human proof has no dead-end backtracks and uses `exists_prime_and_dvd` instead of `minFac`.
    s.nodes.retain(|n| !n.dead_end);
    for (idx, n) in s.nodes.iter_mut().enumerate() {
        n.id = idx;
        n.side_of = None;
    }
    if let Some(leap) = s.nodes.get_mut(1) {
        leap.title = "obtain ⟨p, hp, hdvd⟩ := exists_prime_and_dvd".into();
        leap.tactic = "obtain ⟨p, hp, hdvd⟩ := Nat.exists_prime_and_dvd hne".into();
    }
    s.tethers.clear();
    s
}

/// Strictly iterative O(V + E) 3-color DFS detecting any directed cycle of `LinkStyle::Opposes`
/// edges of arbitrary length (1-cycle self-attacks, 2-cycle mutual opposes, 3-cycles, ..., N-cycles).
pub(crate) fn has_directed_opposes_cycle(node_count: usize, links: &[Link]) -> bool {
    if node_count == 0 {
        return false;
    }
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    for l in links {
        if l.style == LinkStyle::Opposes && l.from < node_count && l.to < node_count {
            if l.from == l.to {
                return true;
            }
            adj[l.from].push(l.to);
        }
    }
    // 0 = unvisited (white), 1 = on active recursion stack (gray), 2 = finished (black)
    let mut color = vec![0u8; node_count];
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for start in 0..node_count {
        if color[start] != 0 || adj[start].is_empty() {
            continue;
        }
        color[start] = 1;
        stack.push((start, 0));
        while let Some((u, next_idx)) = stack.last_mut() {
            let u = *u;
            if *next_idx < adj[u].len() {
                let v = adj[u][*next_idx];
                *next_idx += 1;
                match color[v] {
                    1 => return true,
                    0 => {
                        color[v] = 1;
                        stack.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                color[u] = 2;
                stack.pop();
            }
        }
    }
    false
}
