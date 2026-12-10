# scry

A native Rust + GPUI **3D/4D visualization engine** for large codebases, Lean 4 proofs, and structured execution traces (`scry-trace/1`).

Built from first principles on perceptual science and computational geometry — zero webviews, zero Electron, zero heavy C bindings.

## Modes

### 1. Vitrification Terrain (`scry repo [PATH]`)
Interactive 3D/4D codebase terrain built directly from Git history and workspace manifests:
- **Hilbert-Seeded Power-Diagram Voronoi Floor** (Nocaj & Brandes 2012; Hahn et al. 2014) — `<1%` area error and **0% layout reflow** across 100+ commits; deleted crates stay in place as recessed dark fossils.
- **95% Dark Basalt Discipline (OKLCH)** — quiet deterministic code rests in low-chroma obsidian so active churn, hotspots, and focused crates ignite pre-attentively in `<200 ms`.
- **Elevated 3D Holten B-Spline Dependency Arches** + **Co-Change Ghost Arches** — highlights pairs of modules that repeatedly co-mutate in Git despite sharing zero static `Cargo.toml` import.
- **Temporally Stable PAVA Boundary Labeling Rails** — zero overlapping text and zero leader-line crossings while orbiting.
- **8 px 2-Band Mirrored Horizon Rail** (Heer, Kong, & Agrawala 2009) — scan the entire 4D commit history of your most active modules in one glance.
- Press `M` to toggle between **Vitrification Terrain** and **Mapper Cloud** (`X` = Normalized Laplacian Fiedler vector, `Y` = Tarjan SCC Condensation DAG depth).

### 2. 3D/4D Proof & Argumentation Strands (`scry lean [--demo | FILE]`)
Visualizes Lean 4 `.lean` proofs, AI proof-search traces, and generic `scry-trace/1` JSON (Strong Kleene $K_3$ `unknown` branches, taint quarantines, and Dung abstract argumentation tribunals):
- **Spore-Style Soft-Jelly Spine Sculpting** — grab and drag any 3D vertebra to bend the spine like warm clay (Gaussian falloff + 60 FPS underdamped spring physics; `R` springs back to rest).
- **Live Counterfactual "Poison-Pill" Shockwaves** — `Alt-Click` or press `x` on any ground-plane outpost or node to poison it and re-solve the Dung grounded extension + support circuit in `<10 µs` (zero LLM calls). Flipped claims fracture into hollow ghost wireframes, defeated objections resurrect in bright amber, and load-bearing bridge edges light up.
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

## Controls

| Input | Action |
| --- | --- |
| **Drag empty space** | Orbit 3D camera |
| **Drag a 3D node** (`lean`) | Spore soft-jelly clay sculpt |
| **Scroll wheel** | Logarithmic POI zoom |
| **`Alt-Click` or `x`** (`lean`) | Toggle live Counterfactual Poison Pill |
| **`Space`** | Fire Scan pulse |
| **`p`** / **`[` `]`** | Play / scrub 4D timeline |
| **`M`** (`repo`) | Toggle Vitrification Terrain / Mapper Cloud |
| **`C`** (`lean`) | Side-by-side Human vs AI Compare |
| **`R`** | Reset camera, clay sculpt, and poison pills |

## Architecture

- `scry-core`: Pure-Rust layout, math, and protocol crate (`voronoi`, `boundary`, `graph_math`, `color`, `repo`, `lean`, `scene`).
- `scry`: Native GPUI desktop application (`main`, `paint`, `repo_view`).
- `docs/`: Perceptual science and architectural research notes (`research-dimensions.md`, `research-architecture.md`, `research-frontiers.md`).
