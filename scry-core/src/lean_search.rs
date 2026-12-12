//! Lean 4 AND-OR Proof Search (`lean-and-or/1`) -> `scry-trace/1` & `ProofStrand` Adapter.
//!
//! Maps an agentic Lean 4 AND-OR proof search DAG (e.g. `aesop` / `simp` / LLM tactic search
//! exported from LeanDojo, Pantograph, or Lean 4 tactic hooks) onto Scry's generic topological
//! primitives:
//! - `and_split` -> `NodeKind::Split` (conjunctive subgoal fan-out)
//! - `or_choice` -> `NodeKind::Leap` (non-deterministic LLM / search leap)
//! - `tactic` / `aesop_rule` (`ok`) -> `NodeKind::Auto` / `NodeKind::Subgoal`
//! - `status: "failed" | "backtracked"` -> `dead_end: true` fray (zero downstream edges)
//! - `kind: "sorry" | status: "sorry"` -> `NodeKind::Hole` (`open_hole: true`, `K_3 unknown` airlock)
//! - Cyclic subgoal restatements (`normalize_lean_goal(goal_after)` revisiting an earlier
//!   `normalize_lean_goal(goal_before)`) -> explicit backward `Supports` / `Opposes` cycle edges so
//!   Scry's streaming `β₁` Persistence Loop Brusher pops every `simp`/`rw` oscillation off the diagonal!
//! - Cited Mathlib lemmas -> floor outposts partitioned by Mathlib library compartment.

use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// Normalize a Lean 4 goal string so metavariable renumbering (`?m.104` vs `?m.219`) and
/// whitespace differences collapse to the same canonical signature for cycle detection.
pub fn normalize_lean_goal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    let mut last_space = true;
    while i < chars.len() {
        let c = chars[i];
        // Collapse `?m.1234` or `_uniq.42` metavariable suffixes to `?m`.
        if c == '?' && i + 1 < chars.len() && chars[i + 1].is_alphabetic() {
            out.push('?');
            out.push('m');
            i += 1;
            while i < chars.len()
                && (chars[i].is_alphanumeric() || chars[i] == '.' || chars[i] == '_')
            {
                i += 1;
            }
            last_space = false;
            continue;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(c);
            last_space = false;
        }
        i += 1;
    }
    out.trim().to_string()
}

/// Extract a clean Mathlib library compartment name from a fully-qualified lemma path,
/// e.g. `"Mathlib.Data.Finset.card_product"` -> `("Mathlib.Data.Finset", "Finset.card_product")`.
fn split_mathlib_lemma(lemma: &str) -> (String, String) {
    let parts: Vec<&str> = lemma.split('.').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        [root, sub, sub2, ..] if parts.len() >= 4 => (
            format!("{root}.{sub}.{sub2}"),
            parts[parts.len() - 2..].join("."),
        ),
        [root, sub, rest @ ..] if !rest.is_empty() => (
            format!("{root}.{sub}"),
            rest.join("."),
        ),
        [root, name] => ((*root).to_string(), (*name).to_string()),
        _ => ("Mathlib".to_string(), lemma.to_string()),
    }
}

/// Convert a `lean-and-or/1` JSON search log into a generic `scry-trace/1` JSON document.
/// This keeps `scry-core`'s trace pipeline 100% tool-agnostic while preserving all Lean 4
/// AND-OR structure, `sorry` airlocks, `aesop`/`simp` dead-ends, and cyclic restatements.
pub fn adapt_lean_and_or_to_scry_trace(raw: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let theorem = v["theorem"].as_str().unwrap_or("lean-theorem");
    let statement = v["statement"].as_str().unwrap_or("");
    let raw_nodes = v["nodes"]
        .as_array()
        .ok_or_else(|| "lean-and-or/1 JSON missing `nodes` array".to_string())?;

    let mut outposts: Vec<Value> = Vec::new();
    let mut outpost_id_by_lemma: HashMap<String, String> = HashMap::new();
    let mut ensure_outpost = |lemma: &str| -> String {
        if let Some(existing) = outpost_id_by_lemma.get(lemma) {
            return existing.clone();
        }
        let (lib, short) = split_mathlib_lemma(lemma);
        let oid = format!("op_{}", outposts.len());
        outposts.push(json!({
            "id": oid,
            "label": short,
            "compartment": lib,
            "tainted": false,
        }));
        outpost_id_by_lemma.insert(lemma.to_string(), oid.clone());
        oid
    };

    // Map normalized goal_before -> first node string id that encountered that goal state.
    let mut first_seen_goal: HashMap<String, String> = HashMap::new();
    let mut id_set: HashSet<String> = HashSet::new();
    let mut scry_nodes: Vec<Value> = Vec::new();
    let mut scry_links: Vec<Value> = Vec::new();
    let mut has_sorry = false;
    let mut detected_cycles: Vec<(String, String)> = Vec::new();

    for (idx, n) in raw_nodes.iter().enumerate() {
        let id = n["id"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("n_{idx}"));
        let parent = n["parent"].as_str().map(String::from);
        let kind_str = n["kind"].as_str().unwrap_or("tactic");
        let status_str = n["status"].as_str().unwrap_or("ok");
        let tactic = n["tactic"].as_str().unwrap_or(kind_str);
        let title = n["title"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| tactic.to_string());
        let goal_before = n["goal_before"].as_str().unwrap_or("");
        let goal_after = n["goal_after"].as_str().unwrap_or("");
        let detail = n["detail"].as_str().unwrap_or("");

        let is_dead = matches!(status_str, "failed" | "backtracked" | "timeout");
        let is_sorry = kind_str == "sorry" || status_str == "sorry";
        if is_sorry {
            has_sorry = true;
        }

        let scry_kind = if is_sorry {
            "Hole"
        } else {
            match kind_str {
                "root" => "Root",
                "and_split" => "Split",
                "or_choice" => "Leap",
                "subgoal" => "Subgoal",
                "qed" => "Qed",
                "aesop_rule" | "tactic" if is_dead => "Leap",
                _ => "Auto",
            }
        };

        // Record goal_before for live cycle detection (ignore empty or root goals).
        let norm_before = normalize_lean_goal(goal_before);
        if !norm_before.is_empty() && kind_str != "root" && !is_dead {
            first_seen_goal.entry(norm_before.clone()).or_insert_with(|| id.clone());
        }

        // Check if `goal_after` restates an earlier ancestor goal -> β₁ persistence loop!
        let norm_after = normalize_lean_goal(goal_after);
        let mut cycle_target: Option<String> = None;
        if !norm_after.is_empty() && !is_dead && !is_sorry && norm_after != "no goals" {
            if let Some(orig_id) = first_seen_goal.get(&norm_after) {
                if orig_id != &id && id_set.contains(orig_id) {
                    cycle_target = Some(orig_id.clone());
                    detected_cycles.push((id.clone(), orig_id.clone()));
                }
            }
        }

        // Collect Mathlib lemma tethers.
        let mut tethers: Vec<String> = Vec::new();
        if let Some(lemmas) = n["lemmas"].as_array() {
            for l in lemmas {
                if let Some(lname) = l.as_str() {
                    tethers.push(ensure_outpost(lname));
                }
            }
        }

        let side_of = if is_dead || kind_str == "subgoal" {
            parent.clone()
        } else {
            None
        };

        let mut meta = json!({
            "lean_kind": kind_str,
            "lean_status": status_str,
        });
        if is_sorry {
            meta["truth"] = json!("unknown");
            meta["reason"] = json!("lean_sorry_obligation");
        }
        if let Some(ref cyc) = cycle_target {
            meta["cyclic_restatement_to"] = json!(cyc);
        }

        let combined_detail = if detail.is_empty() {
            if !goal_after.is_empty() {
                format!("tactic: {tactic}\n⊢ {goal_after}")
            } else {
                format!("tactic: {tactic}")
            }
        } else {
            detail.to_string()
        };

        let mut node_obj = json!({
            "id": id,
            "kind": scry_kind,
            "title": title,
            "tactic": tactic,
            "goal_state": if !goal_after.is_empty() { goal_after } else { goal_before },
            "detail": combined_detail,
            "dead_end": is_dead,
            "tethers": tethers,
            "meta": meta,
        });
        if let Some(ref s) = side_of {
            node_obj["side_of"] = json!(s);
        }
        scry_nodes.push(node_obj);

        // Emit explicit parent -> child `supports` link for non-dead DAG branches so
        // cyclic back-edges form true directed loops in β₁ persistence!
        if let Some(ref p) = parent {
            if !is_dead && id_set.contains(p) {
                scry_links.push(json!({
                    "from": p,
                    "to": id,
                    "style": "supports",
                }));
            }
        }
        // Emit backward cycle return edge whenever a tactic restates an earlier goal state!
        if let Some(orig_id) = cycle_target {
            scry_links.push(json!({
                "from": id,
                "to": orig_id,
                "style": "supports",
            }));
        }

        // Preserve any explicit `opposes` links (e.g. mutually incompatible rewrite rules).
        if let Some(opp) = n["opposes"].as_array() {
            for target in opp {
                if let Some(tid) = target.as_str() {
                    scry_links.push(json!({
                        "from": id,
                        "to": tid,
                        "style": "opposes",
                    }));
                }
            }
        }

        id_set.insert(id);
    }

    let status = v["status"].as_str().unwrap_or(if has_sorry {
        "held"
    } else if !detected_cycles.is_empty() {
        "cycling"
    } else {
        "proved"
    });

    Ok(json!({
        "format": "scry-trace/1",
        "title": theorem,
        "statement": statement,
        "status": status,
        "outposts": outposts,
        "nodes": scry_nodes,
        "links": scry_links,
    }))
}

/// Parse a `lean-and-or/1` JSON trace directly into a `ProofStrand` via `adapt_lean_and_or_to_scry_trace`.
pub fn parse_lean_and_or_json(source_label: &str, raw: &str) -> Result<ProofStrand, String> {
    let adapted = adapt_lean_and_or_to_scry_trace(raw)?;
    let adapted_str = serde_json::to_string(&adapted).map_err(|e| format!("serialize error: {e}"))?;
    crate::lean::parse_scry_trace_json(source_label, &adapted_str)
}

/// Generate the flagship medium-hard Erdős–Szekeres Theorem (`lean-and-or/1` JSON) live trace:
/// - **AND-OR Blueprint DAG**: Pigeonhole label map `φ(i) = (L_inc(i), L_dec(i))` splits into
///   `Branch A` (bounded range `Fin a × Fin b`) and `Branch B` (injectivity contradiction).
/// - **Dead-End Frays**: failed `induction a`, `omega` nonlinear timeout, `aesop` cast mismatch.
/// - **Cyclic Subgoal Restatement (`β₁` loop)**: `simp [max'_le_iff]` ↔ `rw [← Nat.lt_succ_iff]`
///   oscillating 3 turns on the exact same normalized goal state!
/// - **`sorry` Airlock (`◇ Hole`, `K_3 unknown`)**: open obligation `extend_inc_subseq_card`
///   tethered to `[Mathlib.Data.Finset] Finset.max'_mem`.
pub fn demo_erdos_szekeres_lean_and_or_json() -> String {
    let doc = json!({
        "format": "lean-and-or/1",
        "theorem": "erdos_szekeres_monotone_subseq",
        "statement": "∀ {α : Type*} [LinearOrder α] (a b : ℕ) (f : Fin (a * b + 1) → α), (∃ s : Finset (Fin (a * b + 1)), s.card = a + 1 ∧ StrictMonoOn f s) ∨ (∃ t : Finset (Fin (a * b + 1)), t.card = b + 1 ∧ StrictAntiOn f t)",
        "status": "held",
        "nodes": [
            {
                "id": "n0",
                "parent": null,
                "kind": "root",
                "title": "erdos_szekeres_monotone_subseq",
                "tactic": "theorem",
                "goal_before": "",
                "goal_after": "⊢ (∃ s, s.card = a + 1 ∧ StrictMonoOn f s) ∨ (∃ t, t.card = b + 1 ∧ StrictAntiOn f t)",
                "status": "ok",
                "lemmas": ["Mathlib.Order.StrictMono"]
            },
            {
                "id": "n1",
                "parent": "n0",
                "kind": "or_choice",
                "title": "by_contra h · assume neither subseq exists",
                "tactic": "by_contra h; push_neg at h",
                "goal_before": "⊢ (∃ s, s.card = a + 1 ∧ StrictMonoOn f s) ∨ (∃ t, t.card = b + 1 ∧ StrictAntiOn f t)",
                "goal_after": "h : (∀ s, StrictMonoOn f s → s.card ≤ a) ∧ (∀ t, StrictAntiOn f t → t.card ≤ b) ⊢ False",
                "status": "ok",
                "lemmas": ["Mathlib.Tactic.Aesop"]
            },
            {
                "id": "n2",
                "parent": "n0",
                "kind": "or_choice",
                "title": "induction a generalizing f (wrong strategy)",
                "tactic": "induction a generalizing f",
                "goal_before": "⊢ (∃ s, s.card = a + 1 ∧ StrictMonoOn f s) ∨ ...",
                "goal_after": "error: induction hypothesis loses tail monotonicity across Fin ((a+1)*b+1)",
                "status": "failed",
                "lemmas": ["Mathlib.Algebra.Nat.lt_succ_iff"]
            },
            {
                "id": "n3",
                "parent": "n1",
                "kind": "or_choice",
                "title": "let φ(i) := (L_inc f i, L_dec f i)",
                "tactic": "let φ : Fin (a * b + 1) → ℕ × ℕ := fun i => (L_inc f i, L_dec f i)",
                "goal_before": "h : ... ⊢ False",
                "goal_after": "φ : Fin (a * b + 1) → ℕ × ℕ ⊢ False",
                "status": "ok",
                "lemmas": ["Mathlib.Data.Finset.max'_mem"]
            },
            {
                "id": "n4",
                "parent": "n3",
                "kind": "and_split",
                "title": "AND-Split · Pigeonhole on φ : Fin(ab+1) → Fin a × Fin b",
                "tactic": "have ⟨i, j, hij, hφ⟩ := Finset.exists_ne_map_eq_of_card_lt_of_maps_to ...",
                "goal_before": "φ : Fin (a * b + 1) → ℕ × ℕ ⊢ False",
                "goal_after": "2 subgoals: (A) maps_to Fin a × Fin b, (B) φ i = φ j → False",
                "status": "ok",
                "lemmas": ["Mathlib.Order.Finset.exists_ne_map_eq_of_card_lt_of_maps_to", "Mathlib.Data.Finset.card_product"]
            },
            {
                "id": "n5",
                "parent": "n4",
                "kind": "aesop_rule",
                "title": "aesop: simp [Finset.card_product] (cast fail)",
                "tactic": "aesop (simp [Finset.card_product])",
                "goal_before": "⊢ (Finset.univ : Finset (Fin a × Fin b)).card < (Finset.univ : Finset (Fin (a * b + 1))).card",
                "goal_after": "backtracked: Fintype.card coercion mismatch",
                "status": "backtracked",
                "lemmas": ["Mathlib.Tactic.Aesop", "Mathlib.Data.Finset.card_product"]
            },
            {
                "id": "n6",
                "parent": "n4",
                "kind": "tactic",
                "title": "Branch A · prove L_inc f i ≤ a ∧ L_dec f i ≤ b",
                "tactic": "have h_bound : ∀ i, L_inc f i ≤ a ∧ L_dec f i ≤ b",
                "goal_before": "⊢ ∀ i, L_inc f i ≤ a ∧ L_dec f i ≤ b",
                "goal_after": "⊢ L_inc f i ≤ a",
                "status": "ok",
                "lemmas": ["Mathlib.Data.Finset.max'_mem"]
            },
            {
                "id": "n7",
                "parent": "n6",
                "kind": "tactic",
                "title": "loop T1 · simp [Finset.max'_le_iff]",
                "tactic": "simp [Finset.max'_le_iff]",
                "goal_before": "⊢ L_inc f i ≤ a",
                "goal_after": "⊢ ∀ s ∈ inc_ending_at f i, s.card < a + 1",
                "status": "ok",
                "lemmas": ["Mathlib.Tactic.Aesop", "Mathlib.Data.Finset.max'_mem"]
            },
            {
                "id": "n8",
                "parent": "n7",
                "kind": "tactic",
                "title": "loop T2 · rw [Nat.lt_succ_iff]",
                "tactic": "simp only [Nat.lt_succ_iff]",
                "goal_before": "⊢ ∀ s ∈ inc_ending_at f i, s.card < a + 1",
                "goal_after": "⊢ ∀ s ∈ inc_ending_at f i, s.card ≤ a",
                "status": "ok",
                "lemmas": ["Mathlib.Algebra.Nat.lt_succ_iff"]
            },
            {
                "id": "n9",
                "parent": "n8",
                "kind": "tactic",
                "title": "loop T3 · rw [← Finset.max'_le_iff] (cyclic restatement!)",
                "tactic": "rw [← Finset.max'_le_iff]",
                "goal_before": "⊢ ∀ s ∈ inc_ending_at f i, s.card ≤ a",
                "goal_after": "⊢ L_inc f i ≤ a",
                "status": "ok",
                "lemmas": ["Mathlib.Data.Finset.max'_mem"]
            },
            {
                "id": "n10",
                "parent": "n6",
                "kind": "tactic",
                "title": "Branch A closed · exact Finset.max'_le _ _ _ h.1",
                "tactic": "exact ⟨Finset.max'_le _ _ _ h.1, Finset.max'_le _ _ _ h.2⟩",
                "goal_before": "⊢ L_inc f i ≤ a ∧ L_dec f i ≤ b",
                "goal_after": "⊢ (Fin a × Fin b).card < (Fin (a * b + 1)).card",
                "status": "ok",
                "lemmas": ["Mathlib.Data.Finset.max'_mem", "Mathlib.Data.Finset.card_product"]
            },
            {
                "id": "n11",
                "parent": "n10",
                "kind": "aesop_rule",
                "title": "omega (failed on nonlinear a * b + 1)",
                "tactic": "omega",
                "goal_before": "⊢ a * b < a * b + 1",
                "goal_after": "failed: Fintype.card (Fin a × Fin b) not unfolded",
                "status": "failed",
                "lemmas": ["Mathlib.Algebra.omega"]
            },
            {
                "id": "n12",
                "parent": "n10",
                "kind": "tactic",
                "title": "simp [Fintype.card_prod, Fintype.card_fin]; omega",
                "tactic": "simp [Fintype.card_prod, Fintype.card_fin]; omega",
                "goal_before": "⊢ Fintype.card (Fin a × Fin b) < Fintype.card (Fin (a * b + 1))",
                "goal_after": "i j : Fin (a * b + 1), hij : i < j, hφ : φ i = φ j ⊢ False",
                "status": "ok",
                "lemmas": ["Mathlib.Data.Finset.card_product", "Mathlib.Algebra.omega"]
            },
            {
                "id": "n13",
                "parent": "n12",
                "kind": "and_split",
                "title": "Branch B · rcases le_or_gt (f i) (f j) with hle | hgt",
                "tactic": "rcases le_or_gt (f i) (f j) with hle | hgt",
                "goal_before": "i j : Fin (a * b + 1), hij : i < j, hφ : φ i = φ j ⊢ False",
                "goal_after": "2 cases: (B1) f i ≤ f j, (B2) f j < f i",
                "status": "ok",
                "lemmas": ["Mathlib.Order.StrictMono"]
            },
            {
                "id": "n14",
                "parent": "n13",
                "kind": "tactic",
                "title": "Case B2 · f j < f i ⇒ L_dec f j ≥ L_dec f i + 1",
                "tactic": "have : L_dec f i + 1 ≤ L_dec f j := extend_dec_subseq hij hgt; omega",
                "goal_before": "hgt : f j < f i, hφ : φ i = φ j ⊢ False",
                "goal_after": "case B2 closed · no goals",
                "status": "ok",
                "lemmas": ["Mathlib.Order.StrictAnti", "Mathlib.Algebra.omega"]
            },
            {
                "id": "n15",
                "parent": "n13",
                "kind": "sorry",
                "title": "sorry · extend_inc_subseq_card (L_inc f j ≥ L_inc f i + 1)",
                "tactic": "sorry",
                "goal_before": "hle : f i ≤ f j, hij : i < j, hφ : L_inc f i = L_inc f j ⊢ False",
                "goal_after": "sorry: need insert j into witnessing max' Finset without duplicating j",
                "status": "sorry",
                "lemmas": ["Mathlib.Data.Finset.max'_mem", "Mathlib.Data.Finset.mem_image"]
            }
        ]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

/// Build the live Erdős–Szekeres `ProofStrand` directly via the `lean-and-or/1` adapter!
pub fn generate_erdos_szekeres_search() -> ProofStrand {
    let raw = demo_erdos_szekeres_lean_and_or_json();
    let mut p = parse_lean_and_or_json("erdos-szekeres.lean-and-or.json", &raw)
        .expect("builtin erdos-szekeres lean-and-or/1 JSON must parse");
    p.demo = true;
    p
}

/// Clean zero-`sorry`, zero-cycle human proof baseline for Ghost Baseline Compare (`C`).
pub fn generate_erdos_szekeres_human_baseline() -> ProofStrand {
    let nodes = vec![
        Node {
            id: 0,
            step_num: 1,
            kind: NodeKind::Root,
            title: "erdos_szekeres_monotone_subseq".into(),
            tactic: "theorem".into(),
            goal_state: "⊢ (∃ s, s.card = a + 1 ∧ StrictMonoOn f s) ∨ (∃ t, t.card = b + 1 ∧ StrictAntiOn f t)".into(),
            detail: "Clean human Pigeonhole proof (zero sorry, zero simp loops).".into(),
            weight: 2,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 1,
            step_num: 2,
            kind: NodeKind::Leap,
            title: "by_contra h · assume neither subseq exists".into(),
            tactic: "by_contra h; push_neg at h".into(),
            goal_state: "h : bounded lengths ⊢ False".into(),
            detail: "Assume max inc ≤ a and max dec ≤ b.".into(),
            weight: 1,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 2,
            step_num: 3,
            kind: NodeKind::Leap,
            title: "let φ(i) := (L_inc f i, L_dec f i)".into(),
            tactic: "let φ := fun i => (L_inc f i, L_dec f i)".into(),
            goal_state: "φ : Fin (a * b + 1) → Fin a × Fin b".into(),
            detail: "Erdős–Szekeres label pair.".into(),
            weight: 1,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 3,
            step_num: 4,
            kind: NodeKind::Split,
            title: "Pigeonhole · ∃ i < j, φ i = φ j".into(),
            tactic: "Finset.exists_ne_map_eq_of_card_lt_of_maps_to".into(),
            goal_state: "hij : i < j, hφ : φ i = φ j ⊢ False".into(),
            detail: "a * b < a * b + 1 yields collision.".into(),
            weight: 2,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 4,
            step_num: 5,
            kind: NodeKind::Auto,
            title: "Branch A · Finset.max'_le bounds range cleanly".into(),
            tactic: "exact ⟨Finset.max'_le _ _ _ h.1, Finset.max'_le _ _ _ h.2⟩".into(),
            goal_state: "range bounded".into(),
            detail: "Direct proof without simp/rw oscillation.".into(),
            weight: 1,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 5,
            step_num: 6,
            kind: NodeKind::Auto,
            title: "Branch B · insert j extends inc or dec by +1".into(),
            tactic: "Finset.card_insert_of_not_mem; omega".into(),
            goal_state: "L_inc f i < L_inc f j ∨ L_dec f i < L_dec f j".into(),
            detail: "Contradicts φ i = φ j in both cases.".into(),
            weight: 1,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 6,
            step_num: 7,
            kind: NodeKind::Qed,
            title: "Qed · erdos_szekeres_monotone_subseq".into(),
            tactic: "exact absurd hφ (ne_of_lt h_strict)".into(),
            goal_state: "no goals".into(),
            detail: "Zero-sorry complete proof.".into(),
            weight: 2,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
    ];
    let links = vec![
        Link { from: 0, to: 1, style: LinkStyle::Supports },
        Link { from: 1, to: 2, style: LinkStyle::Supports },
        Link { from: 2, to: 3, style: LinkStyle::Supports },
        Link { from: 3, to: 4, style: LinkStyle::Supports },
        Link { from: 4, to: 5, style: LinkStyle::Supports },
        Link { from: 5, to: 6, style: LinkStyle::Supports },
    ];
    let outposts = vec![
        Outpost {
            id: 0,
            name: "Finset.exists_ne_map_eq_of_card_lt_of_maps_to".into(),
            library: "Mathlib.Order".into(),
            shared_theorems: Vec::new(),
        },
        Outpost {
            id: 1,
            name: "Finset.max'_mem".into(),
            library: "Mathlib.Data.Finset".into(),
            shared_theorems: Vec::new(),
        },
    ];
    let tethers = vec![
        Tether { node_id: 3, outpost_id: 0, dead_end: false },
        Tether { node_id: 4, outpost_id: 1, dead_end: false },
    ];
    ProofStrand {
        identity: Default::default(),
        theorem: "erdos_szekeres_monotone_subseq · Human Baseline".into(),
        statement: "Zero-sorry Pigeonhole proof".into(),
        source_label: "human baseline".into(),
        status: "proved".into(),
        nodes,
        outposts,
        tethers,
        links,
        notice: None,
        demo: true,
    }
}

/// 60-run Ashby proof-search ensemble for Erdős–Szekeres (32 Qed, 20 Hold/simp-loop, 8 Backtrack).
pub fn generate_erdos_ensemble() -> Vec<ProofStrand> {
    let base_held = generate_erdos_szekeres_search();
    let base_qed = generate_erdos_szekeres_human_baseline();
    let mut out = Vec::with_capacity(60);
    for i in 0..60 {
        if i < 32 {
            out.push(base_qed.clone());
        } else if i < 52 {
            out.push(base_held.clone());
        } else {
            let mut fail = base_held.clone();
            fail.status = "abstained".into();
            if let Some(last) = fail.nodes.last_mut() {
                last.open_hole = false;
                last.dead_end = true;
            }
            out.push(fail);
        }
    }
    out
}
