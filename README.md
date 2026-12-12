# scry

A native Rust + GPUI **3D/4D visualization engine** for large codebases, Lean 4 proofs, and structured execution traces (`scry-trace/1`).

Built from first principles on perceptual science and computational geometry — zero webviews, zero Electron, zero heavy C bindings.

## Modes

### 1. Vitrification Terrain (`scry repo [PATH]`)
Interactive 3D/4D codebase terrain built directly from Git history and workspace manifests:
- **Hilbert-Seeded Power-Diagram Voronoi Floor** (Nocaj & Brandes 2012; Hahn et al. 2014) — solved once from peak size, so cells do not move while scrubbing commits (each cell within 1% of its target area, measured in `docs/pressure.md`); deleted crates stay in place as recessed dark fossils.
- **95% Dark Basalt Discipline (OKLCH)** — quiet deterministic code rests in low-chroma obsidian so active churn, hotspots, and focused crates ignite pre-attentively in `<200 ms`.
- **Elevated 3D Dependency Arches** (Holten-style bundling, drawn as Bézier curves) + **Co-Change Ghost Arches** — highlights pairs of modules that repeatedly co-mutate in Git despite sharing zero static `Cargo.toml` import.
- **Temporally Stable PAVA Boundary Labeling Rails** — non-overlapping labels and an all-pairs uncrossing sweep for leader lines, with hysteresis to damp jitter while orbiting.
- **8 px 2-Band Mirrored Horizon Rail** (Heer, Kong, & Agrawala 2009) — scan the entire 4D commit history of your most active modules in one glance.
- Press `M` to toggle between **Vitrification Terrain** and **Mapper Cloud** (`X` = Normalized Laplacian Fiedler vector, `Y` = Tarjan SCC Condensation DAG depth).

### 2. 3D/4D Proof & Argumentation Strands (`scry lean [--demo | FILE]`)
Visualizes Lean 4 `.lean` proofs, AI proof-search traces, and generic `scry-trace/1` JSON (Strong Kleene $K_3$ `unknown` branches, taint quarantines, and Dung abstract argumentation tribunals):
- **Spore-Style Soft-Jelly Spine Sculpting** — grab and drag any 3D vertebra to bend the spine like warm clay (Gaussian falloff + 60 FPS underdamped spring physics; `R` springs back to rest).
- **Live Counterfactual "Poison-Pill" Shockwaves** — `Alt-Click` or press `x` on any ground-plane outpost or node to poison it and re-solve the Dung grounded extension + support circuit (4–6 µs measured on ~220-node traces, zero LLM calls). Flipped claims fracture into hollow ghost wireframes, defeated objections resurrect in bright amber, and load-bearing bridge edges light up.
- **Directed Attack-Cycle Orbital Rings** — odd/even `opposes` cycles (such as Condorcet 3-cycles) open into an equilateral orbital ring with directional chevron arrowheads around the open `Hole`.
- **14 px 4D Event-Tick Strip** — shows every split, leap, dead end, and open `Hole` across the full timeline.

## Quickstart

```bash
# Visualize any local Git repository as a 4D Vitrification Terrain
cargo run --release -- repo /path/to/your/repo

# Run the built-in 4D Lean 4 Euclid proof-search demo
cargo run --release -- lean --demo

# Run the K3 + Dung Reinstatement + Condorcet 3-Cycle Paradox demo
cargo run --release -- lean examples/constellation-paradox.scry-trace.json
```

## Trace floor and diagnostics

```bash
scry dom trace examples/constellation-paradox.scry-trace.json
scry digest --compact raft
scry lean run.json --ensemble ./history
scry digest trace run.json --ensemble ./history
```

The viewer and headless commands use the same phase field. An explicit directory replaces the built-in history. It loads readable `scry-trace/1` JSON files in filename order and adds the active trace if absent. Ensembles start in Hodge terrain mode. Single runs start in Ashby 2D.

The Hodge solve runs on canonical states before layout. Use stable node IDs across runs, or supply `state_id` (also accepted under `meta`) to group occurrences. Supply `step_num` for chronological transitions. Named traces without explicit chronology use graph links and parent relations. The sparse Laplacian gives potential, the circulation projection uses cycles inside strongly connected components, and residual flow is harmonic. Each run contributes its fate once per visited state. A transition crosses the ridge when it crosses normalized entropy 0.55. The viewer interpolates the results onto the 64×64 mesh and caches an offscreen wgpu readback. Headless queries need no GPU.

Full trace DOM and digest exports include `step_fields`, `transition_fields`, `active_step` (last serialized node), and `bays`. Bay values are mean potential, peak curl, peak entropy and whether any transition crossed the contour. Compact output prioritizes dispute clauses, including up to six bay summaries when space permits.

### Read-only agent queries

```sh
t=examples/pressure/review-12.json
scry query digest "$t"
scry query explain "$t" --target 'accept build'
scry query counterfactual "$t" --poison freeze-lease,signer-a
scry query keystones "$t" --target 'accept build'
scry query resurrection-hazards "$t"   # {"reinstatements": [...], "expiry_hazards": [...]}
scry query resolve-hold "$t" --gate gate
scry query detect-cycles "$t"
scry query blast-radius . --file scry-core/src/scene.rs
```

`scry digest --compact` (and `scry query digest`) is always payload-free: nodes appear by index and no title, tactic, goal state, outpost name or state ID is emitted. It lists persistence loops with their vertices (`nodes`, or `span` for a run of consecutive steps; a loop already spelled out as a Hold's `cycle` clause is not repeated), open Holds, taint roots (the sources feeding each rejected node) and the factored diagnostics; empty sections are omitted, so an absent key means none. Add `--redacted` to `scry dom`, `scry digest` or `scry watch` to strip producer text from the full output and from `scry-interrupt/1` events as well.

Two different things can bring a blocked node back, and they have separate keys. A **reinstatement** is dialectical: defeat this node and the nodes it was blocking are accepted again. An **expiry hazard** is operational: this evidence (for example a lease) can lapse on its own, and when it does the listed `anchors` fall and the `revives` nodes, typically writes, go live.

`scry query blast-radius` and `scry dom check-diff` rank co-changed files with one function: score is the number of commits in which the file changed together with a touched file, summed over touched files, ties broken by path. Commits touching more than 40 files are ignored. Static edges are crate-level, read from Cargo manifests; `[dev-dependencies]` edges are reported separately as `dev_dependents` and do not count toward the cycle gate.

Each command returns one JSON value and calls a function in `scry_core::query`. Trace digests accept `--ensemble DIR`. Repository digests and blast radius accept `--commits N` (default 300). Static dependencies are module-level and historical co-changes also include file pairs. Use `node:ID` or `outpost:ID` for ambiguous producer IDs.

For each gate or verdict, choose one alternative from **every** clause and apply all members of each chosen set. `total_combinations` multiplies the alternative counts and is null on integer overflow. Compact `{"cycle":[a,b,c]}` means withdraw any one of a→b, b→c or c→a. Use `resolve-hold` to inspect large gates in full. Independent disputes stay factored. Coupled disputes can still require combinatorial search.

Run `cargo run --release -p scry-core --example pressure -- /tmp/scry-trial` with a fresh destination to generate review-1 through review-12 and 255 historical runs. See [pressure measurements](docs/pressure.md).

Diagnostic targets use zero-based trace array indices with `o` for outposts and `n` for nodes. A cut removes or stales evidence. A pin resolution confirms an unknown input. An edge resolution withdraws that attack. A contingent OUT argument can return when its defeater loses evidence. Quarantined, abstained, unverified and pruned arguments remain excluded even when a trace includes intended attacks.

## Controls

| Input | Action |
| --- | --- |
| **Drag empty space** | Orbit 3D camera |
| **Drag a 3D node** (`lean`) | Spore soft-jelly clay sculpt |
| **Scroll wheel** | Logarithmic POI zoom |
| **`Alt-Click` or `x`** (`lean`) | Toggle live Counterfactual Poison Pill |
| **`A`** (trace) | Cycle flat, Ashby 2D and Hodge terrain |
| **`K`** (trace) | Show single cuts in amber, resurrection hazards in red and minimum Hold resolutions in violet |
| **`H`** (trace) | Select the next Hold |
| **`Space`** | Fire Scan pulse |
| **`p`** / **`[` `]`** | Play / scrub 4D timeline |
| **`M`** (`repo`) | Toggle Vitrification Terrain / Mapper Cloud |
| **`C`** (`lean`) | Side-by-side Human vs AI Compare |
| **`R`** | Reset camera, clay sculpt, and poison pills |

## Architecture

- `scry-core`: Pure-Rust layout, math, and protocol crate (`voronoi`, `boundary`, `graph_math`, `color`, `repo`, `lean`, `scene`).
- `scry`: Native GPUI desktop application (`main`, `paint`, `repo_view`).
- `docs/`: Perceptual science and architectural research notes (`research-dimensions.md`, `research-architecture.md`, `research-frontiers.md`).
