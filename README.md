# scry

A deterministic, headless **architectural gate verifier, counterfactual blast-radius simulator, and petition governance cockpit** for codebases and execution traces (`scry-trace/1`, `petition-brief/1`).

Built in pure Rust (`scry-core`) with **zero GPU or windowing dependencies** in its headless CLI target (`scry-cli`), plus an optional native GPUI 3D/4D visual workbench (`scry`).

---

## Headless Verifier & CLI (`scry-cli`)

`scry-cli` compiles from `scry-core` alone (`serde_json` only — zero `gpui`, zero Wayland/X11, zero GPU libraries) so it runs identically on headless Linux CI, agent daemons, and local workstations with `DISPLAY` and `WAYLAND_DISPLAY` unset.

```bash
# Build only the zero-GPUI headless CLI (produces target/debug/scry-cli)
cargo build --offline -p scry-core --bin scry-cli

# Print version (works with DISPLAY/WAYLAND_DISPLAY unset)
target/debug/scry-cli --version

# Boundary divination: verify concealed cut-sets (exit 0=clear, 1=glamour, 3=unfathomed)
target/debug/scry-cli pierce . --source scry-core --target scry --kind crate --format json

# Bounded-depth blast-radius & dependency traversal with K3 unfathomed frontier
target/debug/scry-cli fathom . --source scry-core --direction reverse --max-depth 4 --format json

# Architectural diff gate: crate cycles, non-dev test-support leaks, co-change omens
target/debug/scry-cli dom check-diff . --base origin/main

# Sub-10 us counterfactual blast-radius poison pill (interface vs body_only early cutoff)
target/debug/scry-cli query blast-radius . --source scry-core --kind interface
target/debug/scry-cli query blast-radius . --source scry-core --kind body_only

# Compact payload-free repository or file Floorplan DOM digest
target/debug/scry-cli dom repo . --focus scry-core
target/debug/scry-cli dom repo . --focus-file scry-core/src/repo.rs

# Render and validate the checked-in `petition-brief/1` advisory card sample
target/debug/scry-cli dom petition examples/petition-brief.json

# Render rising-strain amber `fault`-lines from `leyline-strain/1` (cap=64)
target/debug/scry-cli dom fault-lines strain.json

# Render `lapse` guard blind-spot dead-zone pockets from `summonr-lapse/1` (cap=64, #6366f1 hollow)
target/debug/scry-cli dom lapses lapses.json

# Render Governance Cockpit actuarial reliability curve & `repute`/`stipend` headroom (`summonr-actuarial/1`)
target/debug/scry-cli dom actuarial actuarial.json

# Verify the checked-in `.scry-wards.toml` `cloister` crossings, `vow` invariants, and policy-file edits
target/debug/scry-cli dom check-diff . --base HEAD~1 --wards .scry-wards.toml
target/debug/scry-cli pierce . --vows .scry-wards.toml

# Headless live β1 cycle / Hold circuit breaker over NDJSON stdin or Unix socket
target/debug/scry-cli watch --threshold 0.75
```

### Core Capabilities in `scry-core`

- **Boundary Divination (`pierce` — decision-gate probe, `fathom` — depth & blast-radius traversal, `threshold` — boundary crossing):** Models explicit module/crate/ward/trust-domain boundary crossings (`Threshold`) and verifies multi-hop concealed cut-sets (`pierce`) and iterative bounded-depth blast-radius traversals (`fathom`) under strict three-valued Kleene ($K_3$) semantics: `clear` (exit `0`), `glamour` (exit `1`, concrete counterexample/violation found), or `unfathomed` (exit `3`, cap hit / opaque boundary / unresolved edge — never laundered into `clear`; exit `2` for CLI usage/input errors).
- **Architectural Diff Gates & Concent Isolation (`dom check-diff --wards <file>`, `pierce --vows <file>`):** Detects crate dependency cycles, non-dev `test-support` leaks, ranked historical co-change omens missing from the current diff, plus optional backward-compatible `.scry-wards.toml` `cloister` (stability-tier code boundary in `.scry-wards.toml`: `outer | decennarian | centenarian | millenarian` or `clock_rank`) crossings (`cloisters_crossed`), `vow` (cross-cycle structural/behavioral invariant verified `clear` by `scry pierce`, failing closed on both `glamour` exit `1` and `unfathomed` exit `3`) checks (`vow_results`), and `policy_files_touched` (flagging `.scry-wards.toml` / `--wards` edits while resolving relative paths against `repo_root` and rejecting escaping symlinks). The same policy file may also declare `[[ward]]` (per-crate `allowed_deps` / `forbidden_deps`) and `[[forbidden_pattern]]` Ward DAG purity rules reported as `hard_gates.ward_violations`, and `--working-tree` extends every gate to staged, unstaged, and untracked non-ignored files.
- **Counterfactual Blast-Radius Poison Pills (`query blast-radius` / `dom poison-pill`):** Pre-indexed `<10 µs` simulation distinguishing `interface` mutations (visited-set bounded static propagation across workspace reverse dependents, deterministic on cyclic graphs) from `body_only` mutations (early cutoff at module boundary).
- **Petition Governance Cockpit (`dom petition`, `petition-brief/1`):** Strict parser rejecting `advisory_only != true` or `scrubbed != true`, unconditional `ADVISORY ONLY` badge, Layer 0 `writ` (indexed prior owner ruling) precedents, hash-pinned `tally` (hash-pinned primary evidence, `[tally]`) vs strike-through `[hearsay]` epistemic badges (rejecting/downgrading forged or empty-digest tallies), `inquest` (bounded zero-mana tool-backed verification tribunal) receipts, distinct `[unverified]` badges on ungrounded Advocate/Skeptic bullets, graceful fail-open degradation when `advisory_status == "unavailable"` and `layer1 == null`, and isolated Permit/Deny authority hooks.
- **Rising-Strain Amber `fault`-Lines (`dom fault-lines`, `leyline-strain/1`):** Ingests rolling `strain` (rolling precursor stress score in `[0.0, 1.0]`) and `tremor` (near-miss precursor tag on a passing run) summaries into `fault` (rising-strain precursor fault-line) overlays on Dark Basalt Terrain with distinct `SeverityKind::FaultPrecursor` (amber) vs `SeverityKind::GlamourBroken` (crimson failure) semantics, non-finite float rejection, and hard `MAX_FAULT_LINES = 64` cap.
- **Salted Inoculation `lapse` Dead-Zone Overlay (`dom lapses`, `summonr-lapse/1`):** Ingests `lapse` (guard blind-spot dead-zone pocket where existing guards failed to catch a synthetic `foil` mutant) records into `scry-lapse-overlay/1` hollow slate/indigo (`#6366f1`) dead-zone pockets on Dark Basalt Terrain — visually and semantically distinct from both broken `glamour` (`#e11d48`) and rising-strain amber `fault`-lines (`#f59e0b`) — with fail-closed validation and hard `MAX_LAPSE_POCKETS = 64` cap.
- **Actuarial Reliability Curve & `repute`/`stipend` Headroom (`dom actuarial`, `summonr-actuarial/1`):** Renders the Governance Cockpit reliability curve (`wager` = optional calibrated confidence stake in `[0.0, 1.0]`, `UNKNOWN`/abstain = zero cost) vs empirical truth rate, `repute` (deterministic actuarial calibration score from verified signed `epitaph`s, `emend`s, and `blot`s), `stipend` (earned `mana` pool headroom `<= owner_hard_ceiling`), and `forfeit` (immediate asymmetric penalty slashing `stipend` and snapping `ward` back to `always`) with fail-closed range/non-finite rejection and `MAX_RELIABILITY_BINS = 20` cap.
- **Voronoi-to-Leyline Logarithmic Zoom:** Ingests semantic claim statuses (`TRUE`, `FALSE`, `UNKNOWN` — unverified/ambiguous boundary states, `DIRTY_SUSPENDED`) onto Voronoi lots/rooms with logarithmic LOD.
- **Bounded CPG Taint Ribbons & Flight Recorder:** Projects `Source -> Transform -> Guard -> Sink` taint paths (surfacing unguarded paths like `PII_TO_PLAINTEXT_LOG`) and `query_frontier` revisit orbital rings + `R_core` baseline trace comparisons with hard caps (`MAX_TAINT_RIBBONS`, `MAX_ORBITAL_RINGS`).
- **8 px Horizon Rail Telemetry & SBFL:** Ochiai and Tarantula spectrum-based fault localization mapped onto repo/trace nodes.
- **Federated Multi-Repo Atlases & Cross-Agent Lock Collisions:** Composes multi-repo atlases with canonical/lexical path normalization (preventing `..` or unnormalized slash evasion) to detect cross-agent territory lock overlaps (e.g., `nyx-agent-lock` active workspace leases) and blast-radius collisions.

> **Roadmap Gate-Verifier Verbs:** Additional exhaustive decision-gate CLI verbs (`crystallize`, `verify --exhaustive`, `diff`) are tracked on the gate-verifier roadmap alongside the currently wired `pierce`, `fathom`, `dom check-diff`, `query blast-radius`, `dom poison-pill`, `dom petition`, and `watch` commands above.

---

## Optional Visual Instrument: GPUI 3D/4D Workbench (`scry`)

When a graphical display is available, the optional `scry` binary layers a native GPUI 3D/4D instrument on top of `scry-core`:

- **Vitrification Terrain (`scry repo [PATH]`):** Hilbert-seeded Power-Diagram Voronoi floor (`0%` layout reflow across commits), 95% dark basalt OKLCH discipline, 3D Holten B-spline dependency and co-change ghost arches, PAVA boundary labeling rails, 8 px 2-band mirrored horizon rail + SBFL telemetry strip, and interactive Petition Governance Cockpit card.
- **3D/4D Proof & Argumentation Strands (`scry lean [--demo | --erdos | FILE]`):** Visualizes Lean 4 proofs and `scry-trace/1` JSON with Spore soft-jelly spine sculpting, live `<10 µs` counterfactual poison pills, directed attack-cycle orbital rings, and side-by-side Human vs AI compare.

```bash
# Optional GUI workbench (requires WAYLAND_DISPLAY or DISPLAY)
cargo run --release -- repo /path/to/repo
cargo run --release -- lean --demo
```

| Input | Action |
| --- | --- |
| **Drag empty space** | Orbit 3D camera |
| **Drag a 3D node** (`lean`) | Spore soft-jelly clay sculpt |
| **Scroll wheel** | Logarithmic POI zoom |
| **`Alt-Click` or `x`** | Toggle live Counterfactual Poison Pill |
| **`k`** (`repo`) | Toggle `interface` vs `body_only` mutation kind |
| **`Space`** | Fire Scan pulse |
| **`p`** / **`[` `]`** | Play / scrub 4D timeline |
| **`M`** (`repo`) | Toggle Vitrification Terrain / Mapper Cloud |
| **`C`** (`lean`) | Side-by-side Human vs AI Compare |
| **`R`** | Reset camera, clay sculpt, and poison pills |

---

## Workspace Architecture

- `scry-core`: Pure-Rust verification, layout, math, and protocol crate + zero-GPUI `scry-cli` binary (`repo`, `digest`, `divination`, `fault_lines`, `actuarial`, `poison_pill`, `petition`, `leyline_claims`, `taint`, `flight_recorder`, `telemetry`, `federated`, `voronoi`, `boundary`, `graph_math`, `color`, `lean`, `scene`, `watch`).
- `scry`: Optional native GPUI desktop workbench (`main`, `paint`, `repo_view`).
- `docs/`: Perceptual science and architectural research notes.
