# Lean 4 AND-OR Proof Search Adapter (`lean-and-or/1` → `scry-trace/1`)

`scry` ingests agentic Lean 4 proof-search logs (AND-OR blueprint DAGs with `aesop` / `simp` backtracking, compatible with LeanDojo, Pantograph, or Lean 4 tactic hooks) via the pure-Rust adapter in [`scry-core/src/lean_search.rs`](../scry-core/src/lean_search.rs), translating them onto Scry's tool-agnostic `scry-trace/1` primitives with zero Lean-specific rendering hacks.

## 1. Schema Mapping (`lean-and-or/1` → `scry-trace/1`)

| Lean 4 Search Event | `lean-and-or/1` Field | `scry-trace/1` Mapping | Visual & Topological Effect in Scry |
| --- | --- | --- | --- |
| **Root theorem** | `kind: "root"` | `NodeKind::Root` | Spine entry node (`●`) |
| **AND-Split** (conjunctive subgoals) | `kind: "and_split"` | `NodeKind::Split` | Multi-rail fork (`∨`) separating conjunctive subgoals |
| **OR-Choice** (LLM / heuristic tactic) | `kind: "or_choice"` | `NodeKind::Leap` | Violet leap node (`+`) |
| **Deterministic tactic / `aesop` rule** | `kind: "tactic" \| "aesop_rule"`, `status: "ok"` | `NodeKind::Auto` | Cool spine step (`○`) |
| **Tactic failure / `aesop` backtrack** | `status: "failed" \| "backtracked" \| "timeout"` | `dead_end: true`, `side_of: parent` | Coral fray with **zero downstream edges** (`×`) |
| **`sorry` subgoal** | `kind: "sorry" \| status: "sorry"` | `NodeKind::Hole` (`open_hole: true`, `meta.truth: "unknown"`) | Apricot airlock (`◇`) pinned to Boundary Rail (`VW = 10,000`) |
| **Cyclic subgoal restatement** | `normalize_lean_goal(goal_after) == normalize_lean_goal(ancestor.goal_before)` | Backward `Supports` cycle edge + `meta.cyclic_restatement_to` | Pops directly above the $b = d$ diagonal in the **$\beta_1$ Persistence Loop Brusher** |
| **Cited Mathlib lemmas** | `lemmas: ["Mathlib.Data.Finset.max'_mem", ...]` | Ground-plane `Outpost` + S0 floor-bus `Tether` | Partitioned into Mathlib library compartments (`[Mathlib.Order]`, `[Mathlib.Data.Finset]`, `[Mathlib.Tactic.Aesop]`, `[Mathlib.Algebra]`) |

### Goal Normalization for Cycle Detection
Before hashing goal states, `normalize_lean_goal` collapses whitespace and renumbered Lean metavariables (`?m.104`, `?m.219` → `?m`) so `simp` / `rw` ping-pong loops (`L_inc f i ≤ a` → `∀ s, s.card < a + 1` → `∀ s, s.card ≤ a` → `L_inc f i ≤ a`) are caught deterministically as true directed $\beta_1$ cycles rather than missed due to fresh metavariable IDs.

## 2. First Live Trace Target: **Erdős–Szekeres Theorem** (`erdos_szekeres_monotone_subseq`)

> **Statement:** Every sequence of length $ab + 1$ in a linear order contains either a strictly increasing subsequence of length $a + 1$ or a strictly decreasing subsequence of length $b + 1$.

Why this is the ideal first live target:
1. **Universally recognizable Erdős theorem** with a crisp Pigeonhole AND-OR blueprint (`φ(i) = (L_inc(i), L_dec(i))` splits into **Branch A: bounded range** and **Branch B: collision contradiction**).
2. **Exercises every adapter primitive simultaneously**:
   - **3 dead-end frays**: wrong `induction a`, `aesop` `Fintype.card` coercion backtrack, nonlinear `omega` failure.
   - **1 true $\beta_1$ cyclic subgoal restatement**: `simp [Finset.max'_le_iff]` → `simp only [Nat.lt_succ_iff]` → `rw [← Finset.max'_le_iff]` returning to the exact normalized goal `⊢ L_inc f i ≤ a`.
   - **1 `sorry` airlock (`◇ Hole`)**: `extend_inc_subseq_card` tethered to `[Mathlib.Data.Finset] Finset.max'_mem` and `Finset.mem_image`.
   - **Zero-`sorry` Human Ghost Baseline (`C`)**: compares the AI search directly against the clean 7-step Pigeonhole proof.

## 3. Running It
```bash
# Interactive 3D/4D cockpit (press C for Human Ghost Baseline, Space for Scan)
scry lean --erdos
scry lean examples/erdos-szekeres.lean-and-or.json

# Headless <350-token Scene DOM for LLM agents & Lean supervisors
scry dom lean --erdos
scry dom trace examples/erdos-szekeres.lean-and-or.json
```
