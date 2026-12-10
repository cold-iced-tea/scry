# Scry

**A native Rust + GPUI 3D/4D visualization engine for Lean 4 math proofs, AI proof searches, execution traces, and large codebases.**

Built with character-cell typography, 3D protein-folded strands, interactive 4D playback, and scan pulses — originally spun out of [Summonr](https://github.com/cold-iced-tea/summonr).

## Quickstart

```bash
cargo build --release --locked
./target/release/scry lean --demo
./target/release/scry lean path/to/Theorem.lean
./target/release/scry lean path/to/search_trace.json
./target/release/scry repo /path/to/git/repo --commits 120
```

## Controls

| Key | Action |
|---|---|
| Drag / Shift-drag / Wheel | Orbit, tilt, zoom 3D camera |
| `p` | Play / Pause **4D proof-search playback** |
| `[` / `]` | Scrub 4D time cursor step-by-step |
| `C` | **Compare Human vs. AI proof** side-by-side with `⚡` divergence bridge |
| `Space` / `Q` | **Scan pulse** lighting creative leaps, `sorry` holes, and dead-end frays |
| `Enter` / `Esc` | **Unfold local domain** (±4 steps) / zoom back out |
| `V` | Toggle **Protein-Folded Helix** vs. open **3D Cord** |
| `←` / `→` | Walk tactics in order |
| `F` / `K` / `E` | Jump to dead end / `sorry` hole / creative leap |
| `L` | Toggle flat proof table |
| `R` | Reset camera |
| `q` | Close window |
