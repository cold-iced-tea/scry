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

fn classify_tactic(line: &str) -> (NodeKind, String) {
    let trimmed = line.trim().trim_start_matches('·').trim();
    let head = trimmed
        .split(|c: char| c.is_whitespace() || c == '[' || c == '(')
        .next()
        .unwrap_or("");
    if head == "sorry" || head == "admit" {
        return (NodeKind::Hole, "sorry (open goal)".into());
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

/// Parse a real Lean 4 source file (`.lean`) into a 3D/4D `ProofStrand`.
pub fn parse_lean_source(source_label: &str, src: &str) -> ProofStrand {
    let mut theorem = source_label.to_string();
    let mut statement = String::new();
    let mut in_proof = false;
    let mut nodes: Vec<Node> = Vec::new();
    let mut outposts: Vec<Outpost> = Vec::new();
    let mut outpost_idx: HashMap<String, usize> = HashMap::new();
    let mut tethers: Vec<Tether> = Vec::new();
    let mut has_sorry = false;

    for (line_no, raw) in src.lines().enumerate() {
        let line = raw.split("--").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if !in_proof && (line.starts_with("theorem ") || line.starts_with("lemma ")) {
            theorem = line
                .split_whitespace()
                .nth(1)
                .unwrap_or(source_label)
                .trim_end_matches(':')
                .to_string();
            statement = line.to_string();
            if line.contains(":= by") || line.ends_with(" by") {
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
            }
            continue;
        }
        if !in_proof {
            if line.contains(":= by") || line == "by" {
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
            }
            continue;
        }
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

        let (kind, title) = classify_tactic(line);
        let refs = extract_mathlib_refs(line);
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
                    last.detail.push_str(&format!("\nL{}: {line}", line_no + 1));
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
            tactic: line.to_string(),
            goal_state: String::new(),
            detail: format!("Line {}\n{line}", line_no + 1),
            weight: if kind == NodeKind::Leap { 6 } else { 2 },
            dead_end: false,
            open_hole,
            bundle_count: None,
            side_of: None,
        });
    }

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
            open_hole: false,
            bundle_count: None,
            side_of: None,
        });
    } else {
        let qed_id = nodes.len();
        nodes.push(Node {
            id: qed_id,
            step_num: qed_id as u64 + 1,
            kind: if has_sorry { NodeKind::Hole } else { NodeKind::Qed },
            title: if has_sorry {
                "incomplete (sorry)".into()
            } else {
                "QED · verified".into()
            },
            tactic: if has_sorry { "sorry" } else { "QED" }.into(),
            goal_state: if has_sorry {
                "unclosed subgoals remain".into()
            } else {
                "no goals".into()
            },
            detail: if has_sorry {
                "Proof contains `sorry` holes awaiting closure.".into()
            } else {
                "All goals closed.".into()
            },
            weight: 3,
            dead_end: false,
            open_hole: has_sorry,
            bundle_count: None,
            side_of: None,
        });
    }

    ProofStrand {
        identity: Default::default(),
        theorem,
        statement,
        source_label: source_label.to_string(),
        status: if has_sorry { "incomplete" } else { "proved" }.into(),
        nodes,
        outposts,
        tethers,
        links: Vec::new(),
        notice: None,
        demo: false,
    }
}

pub(crate) fn rejected_anchor(node: &Value) -> bool {
    let m = &node["meta"];
    m["quarantined"] == true
        || m["status"] == "abstained"
        || m["quote_verified"] == false
        || m["arg_status"] == "pruned"
}

/// Parse a generic `scry-trace/1` JSON document (tool-agnostic: supports Lean proofs,
/// `K_3` epistemic branches, quarantines, and Dung attack cycles via `links`).
pub fn parse_scry_trace_json(source_label: &str, raw: &str) -> Result<ProofStrand, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let title = v["title"]
        .as_str()
        .or_else(|| v["theorem"].as_str())
        .unwrap_or(source_label)
        .to_string();
    let statement = v["statement"].as_str().unwrap_or("").to_string();

    let mut identity = crate::scene::TraceIdentity {
        source_trace_digest: Some(crate::gate::canonical_json_hash(&v)),
        ..Default::default()
    };
    let key = |v: &Value| {
        v.as_str()
            .map(str::to_owned)
            .or_else(|| v.as_i64().map(|id| id.to_string()))
    };
    let mut outposts = Vec::new();
    let mut outpost_id_map: HashMap<String, usize> = HashMap::new();
    if let Some(ops) = v["outposts"].as_array() {
        for op in ops {
            let oid = outposts.len();
            let key = key(&op["id"]).unwrap_or_else(|| oid.to_string());
            let label = op["label"]
                .as_str()
                .or_else(|| op["name"].as_str())
                .unwrap_or(&key)
                .to_string();
            let library = op["library"].as_str().unwrap_or("outpost").to_string();
            identity.read_pin(crate::Target::Outpost(oid),op);
            identity.outposts.push(key.clone());
            if outpost_id_map.insert(key, oid).is_some() {
                return Err("duplicate outpost id".into());
            }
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
    for (idx, n) in raw_nodes.iter().enumerate() {
        let id = key(&n["id"]).unwrap_or_else(|| format!("n{idx}"));
        if node_id_map.insert(id.clone(), idx).is_some() {
            return Err(format!("duplicate node id {id}"));
        }
        identity.states.push(
            key(&n["state_id"])
                .or_else(|| key(&n["meta"]["state_id"]))
                .unwrap_or_else(|| id.clone()),
        );
        identity.read_pin(crate::Target::Node(idx),n);
        identity.nodes.push(id);
    }

    identity.ordered = raw_nodes.iter().all(|n| n["step_num"].is_u64());
    identity.label_fields = true;
    // An OUT attack participant can be reinstated. A rejected anchor
    // cannot participate even if the producer serialized intended attacks.
    let rejected: Vec<_> = raw_nodes.iter().map(rejected_anchor).collect();
    identity.rejected = (0..rejected.len()).filter(|&i| rejected[i]).collect();
    let mut nodes = Vec::with_capacity(raw_nodes.len());
    let mut tethers = Vec::new();
    let mut has_hole = false;
    for (idx, n) in raw_nodes.iter().enumerate() {
        let kind = match n["kind"].as_str().unwrap_or("Auto") {
            "Root" => NodeKind::Root,
            "Leap" => NodeKind::Leap,
            "Split" => NodeKind::Split,
            "Bundle" => NodeKind::Bundle,
            "Subgoal" => NodeKind::Subgoal,
            "Hole" => NodeKind::Hole,
            "Qed" => NodeKind::Qed,
            _ => NodeKind::Auto,
        };
        let dead_end = rejected[idx] || n["dead_end"].as_bool().unwrap_or(false);
        let open_hole = kind == NodeKind::Hole && !rejected[idx];
        if open_hole {
            has_hole = true;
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
        let side_of = key(&n["side_of"]).and_then(|s| node_id_map.get(&s).copied());
        if let Some(ts) = n["tethers"].as_array() {
            for t in ts {
                if let Some(op_key) = key(t) {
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
            step_num: n["step_num"].as_u64().unwrap_or((idx + 1) as u64),
            kind,
            title: ntitle.clone(),
            tactic: n["kind"].as_str().unwrap_or("Auto").to_string(),
            goal_state: n["meta"]["truth"]
                .as_str()
                .map(|s| format!("truth = {s}"))
                .or_else(|| {
                    n["meta"]["arg_status"]
                        .as_str()
                        .map(|s| format!("arg_status = {s}"))
                })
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
    if let Some(raw_links) = v["links"].as_array() {
        for l in raw_links {
            let (Some(f), Some(t)) = (
                key(&l["from"]).and_then(|s| node_id_map.get(&s).copied()),
                key(&l["to"]).and_then(|s| node_id_map.get(&s).copied()),
            ) else {
                continue;
            };
            let style = match l["style"].as_str().unwrap_or("supports") {
                "opposes" => LinkStyle::Opposes,
                _ => LinkStyle::Supports,
            };
            if rejected[t] || (rejected[f] && style == LinkStyle::Opposes) {
                if rejected[t] && style == LinkStyle::Supports && f != t {
                    identity.rejected_inputs.push((f, t));
                }
                continue;
            }
            links.push(Link {
                from: f,
                to: t,
                style,
            });
        }
    }

    // A contingent OUT argument still depends on its own evidence.
    for t in &mut tethers {
        if !rejected[t.node_id] && raw_nodes[t.node_id]["meta"]["arg_status"] == "out" {
            t.dead_end = false;
        }
    }
    Ok(ProofStrand {
        identity,
        theorem: title,
        statement,
        source_label: source_label.to_string(),
        status: v["status"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| if has_hole { "held" } else { "proved" }.into()),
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
    if v["format"].as_str() == Some("scry-trace/1") {
        return parse_scry_trace_json(source_label, raw);
    }
    if v["format"].as_str() == Some("lean-and-or/1") {
        return crate::lean_search::parse_lean_and_or_json(source_label, raw);
    }
    let theorem = v["theorem"].as_str().unwrap_or(source_label).to_string();
    let statement = v["statement"].as_str().unwrap_or("").to_string();
    let status = v["status"].as_str().unwrap_or("proved").to_string();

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
            // A branch can only hang off a step that already exists; a forward, self or
            // out-of-range index would leave every downstream `nodes[side_of]` lookup dangling.
            let side_of = st["branch_of"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n < id);
            let open_hole = kind == NodeKind::Hole;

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

    Ok(ProofStrand {
        identity: Default::default(),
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
        identity: Default::default(),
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
