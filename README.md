# scry

A deterministic, headless **architectural gate verifier, counterfactual blast-radius simulator, and petition governance cockpit** for codebases and execution traces (`scry-trace/1`, `petition-brief/1`).

Built in pure Rust (`scry-core`) with **zero GPU or windowing dependencies** in its headless CLI target (`scry-cli`), plus an optional native GPUI 3D/4D visual workbench (`scry`).

---

## Headless Verifier & CLI (`scry-cli`)

`scry-cli` compiles from `scry-core` alone (`serde_json` only — zero `gpui`, zero Wayland/X11, zero GPU libraries) so it runs identically on headless Linux CI, agent daemons, and local workstations with `DISPLAY` and `WAYLAND_DISPLAY` unset.

```bash
# Build only the zero-GPUI headless CLI
cargo build --offline -p scry-core --bin scry-cli

# Print version (works with DISPLAY/WAYLAND_DISPLAY unset)
scry-cli --version

# Architectural diff gate: crate cycles, non-dev test-support leaks, co-change omens
scry-cli dom check-diff . --base origin/main

# Sub-10 us counterfactual blast-radius poison pill (interface vs body_only early cutoff)
scry-cli query blast-radius . --source scry-core --kind interface
scry-cli query blast-radius . --source scry-core --kind body_only

# Compact payload-free repository or file Floorplan DOM digest
scry-cli dom repo . --focus scry-core
scry-cli dom repo . --focus-file scry-core/src/repo.rs

# Render and validate a canonical `petition-brief/1` advisory card (fail-open on unavailable)
scry-cli dom petition path/to/petition-brief.json

# Headless live β1 cycle / Hold circuit breaker over NDJSON stdin or Unix socket
scry-cli watch --threshold 0.75
```

### Core Capabilities in `scry-core`

- **Architectural Diff Gates (`dom check-diff`):** Detects crate dependency cycles, non-dev `test-support` leaks, and ranked historical co-change omens missing from the current diff.
- **Counterfactual Blast-Radius Poison Pills (`query blast-radius` / `dom poison-pill`):** Pre-indexed `<10 µs` simulation distinguishing `interface` mutations (visited-set bounded static propagation, deterministic on cyclic graphs) from `body_only` mutations (early cutoff at module boundary).
- **Petition Governance Cockpit (`dom petition`, `petition-brief/1`):** Strict parser rejecting `advisory_only != true` or `scrubbed != true`, unconditional `ADVISORY ONLY` badge, distinct `[unverified]` badges on ungrounded Advocate/Skeptic bullets, graceful fail-open degradation when `advisory_status == "unavailable"` and `layer1 == null`, and isolated Permit/Deny authority hooks.
- **Voronoi-to-Leyline Logarithmic Zoom:** Ingests `leyline` claim statuses (`TRUE`, `FALSE`, `UNKNOWN` / `Glamour`, `DIRTY_SUSPENDED`) onto Voronoi lots/rooms with logarithmic LOD.
- **Bounded CPG Taint Ribbons & Flight Recorder:** Projects `Source -> Transform -> Guard -> Sink` taint paths (surfacing unguarded paths like `PII_TO_PLAINTEXT_LOG`) and `query_frontier` revisit orbital rings + `R_core` baseline trace comparisons with hard caps (`MAX_TAINT_RIBBONS`, `MAX_ORBITAL_RINGS`).
- **8 px Horizon Rail Telemetry & SBFL:** Ochiai and Tarantula spectrum-based fault localization mapped onto repo/trace nodes.
- **Federated Multi-Repo Atlases & `nyx-agent-lock` Collisions:** Canonical/lexical path normalization preventing `..` or unnormalized slash evasion across cross-agent territory and blast-radius overlaps.

> **Roadmap Gate-Verifier Verbs:** Additional exhaustive decision-gate CLI verbs (`crystallize`, `verify --exhaustive`, `diff`) are tracked on the gate-verifier roadmap alongside the currently wired `dom check-diff`, `query blast-radius`, `dom poison-pill`, `dom petition`, and `watch` commands above.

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

- `scry-core`: Pure-Rust verification, layout, math, and protocol crate + zero-GPUI `scry-cli` binary (`repo`, `digest`, `poison_pill`, `petition`, `leyline_claims`, `taint`, `flight_recorder`, `telemetry`, `federated`, `voronoi`, `boundary`, `graph_math`, `color`, `lean`, `scene`, `watch`).
- `scry`: Optional native GPUI desktop workbench (`main`, `paint`, `repo_view`).
- `docs/`: Perceptual science and architectural research notes.
