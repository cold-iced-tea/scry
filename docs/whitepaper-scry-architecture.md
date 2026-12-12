# Scry: Persistent Homology, Discrete Helmholtz-Hodge Landscapes, and Dual Human–Agent Spatial Projection for Execution Traces and Evolving Codebases

*Technical monograph on the `scry` workspace as it exists on disk.*

**Source state described.** Working tree of `~/Work/scry` on branch `main`, HEAD `39d37ed`, three commits ahead of `origin/main`, with uncommitted modifications to sixteen tracked files (including `scry-core/src/digest.rs`, `phase.rs`, `repo.rs`, `scene.rs`, `watch.rs`) and with `scry-core/src/terrain.rs`, `diagnostics.rs`, `query.rs`, `scry/src/terrain.rs`, `scry/src/terrain.wgsl`, `bench/` and `docs/benchmarks/` present in the tree. Every constant, formula and schema field below was read from those files. Where the code and a commonly stated claim about Scry differ, the code wins and the difference is recorded in the *Fidelity ledger* (Section 0.2) and again in the section it concerns.

**What was and was not verified for this document.**

- Read: all of `scry-core/src/{persistence,phase,terrain,diagnostics,query,graph_math,color,boundary,space,watch}.rs`, `scry/src/{terrain.rs,terrain.wgsl}`, the serializer and repository-analysis parts of `digest.rs`, `repo.rs`, `lean.rs`, `scene.rs`, `voronoi.rs`, `repo_view.rs`, and all files under `docs/`.
- Ran: `cargo test -p scry-core` (31 passed, 1 ignored, 0 failed) and the headless `digest`, `dom` and `watch` commands of the existing release binary on `examples/constellation-paradox.scry-trace.json`.
- Not re-run: `bench/topographic_assays/run --verify`, the `pressure` example, or any timing. All performance numbers are quoted from `docs/pressure.md` and `docs/benchmarks/topographic-assays.md` and are attributed there.

---

## 0. Overview

### 0.1 Architecture in one paragraph

The workspace (`Cargo.toml`) has two crates. `scry-core` is a dependency-light library (its only dependency is `serde_json`; see `scry-core/Cargo.toml`) holding parsers, the homology, Hodge and argumentation solvers, layout, and JSON serializers. `scry` is the desktop application (`gpui-pre` 0.3.12, `wgpu` 30; see `scry/Cargo.toml`). Both an execution trace and a Lean proof are parsed into one intermediate representation, `ProofStrand` (`scry-core/src/scene.rs`): nodes, outposts (evidence anchors), tethers (node→outpost), and typed links (`Supports`, `Opposes`). From that one structure the system derives (a) a `Scene` of 2D drawing primitives painted by GPUI, plus one `wgpu` pass for the terrain floor, and (b) JSON documents (`scry-digest/1`, `scry-dom/1`, `scry-interrupt/1`, `scry-check-diff/1`) for agents. A second pipeline indexes a Git repository into a `RepoAtlas` (`scry-core/src/repo.rs`) and projects it the same two ways.

### 0.2 Fidelity ledger

The following statements are frequently made about Scry. Each is checked against the code.

| Claim | Status in code | Where |
| --- | --- | --- |
| "60+ fps `wgpu` cockpit" | The viewer is a GPUI 2D painter driven by a 16 ms timer. `wgpu` renders only the Hodge terrain floor, offscreen, read back to CPU and cached. No frame rate is measured anywhere in the repository. | `scry/src/main.rs:382`, `scry/src/repo_view.rs:124`, `scry/src/terrain.rs` |
| "~300-token symbolic Scene DOM" | True of the **compact digest** (234 and 290 tokens measured). The document named `scry-dom/1` is the *full* export and measured 41,760–47,608 tokens on the same inputs. | `docs/pressure.md`, `scry-core/src/digest.rs` |
| "100× reduction vs. raw traces" | Not supported. Compact vs. full DOM is 178×. Compact vs. raw span log is 11× (179.3 vs. 1,989.9 mean tokens). | `docs/pressure.md`, `docs/benchmarks/topographic-assays.md` |
| "Directed β₁ persistent homology" | Undirected $\mathbb{Z}_2$ $H_1$ of a flag complex, plus a separate depth-bounded directed-cycle search whose "persistence" values are fixed constants (0.94, 0.86, 0.78). No directed homology theory is implemented. | `scry-core/src/persistence.rs` |
| "$k=12$ nearest state-return edges, $\varepsilon_{\max}=0.45$" | All pairs are compared ($O(n^2)$); the admission threshold is Jaccard distance $<0.48$; `eps_max = 0.92` caps triangle weights. | `scry-core/src/persistence.rs` |
| "< 5 ms" homology | No benchmark of the homology routine exists. The module comment says `<1 ms`; neither figure is measured. | — |
| "Helmholtz-Hodge with $\nabla\times\mathbf{A}$" | A graph Hodge-style split on the state-transition multigraph: gradient by a Poisson solve; a "circulation" part by a second Poisson solve on intra-SCC edges; residual called harmonic. No 2-cells and no vector potential are constructed. | `scry-core/src/terrain.rs` |
| "Morse-Smale separatrix ridges" | No Morse-Smale complex. The ridge is the 0.55 level set of normalized outcome entropy. | `scry-core/src/terrain.rs`, `scry/src/terrain.wgsl` |
| "Provenance semirings" | Not implemented. The evaluator is a 64-lane bit-parallel Strong Kleene grounded labelling. | `scry-core/src/diagnostics.rs` |
| "Incremental … sub-50 µs counterfactuals" | Each counterfactual is a full re-solve from scratch. The only measurement is of the *entire* inverse audit: 24–179 µs on 192-job fixtures. A single counterfactual is not timed in isolation. | `scry-core/src/diagnostics.rs`, `docs/pressure.md` |
| "Minimal cut-sets" | Exact for cardinality 1 and 2 only. Larger cuts are not searched. | `scry-core/src/diagnostics.rs` |
| "Fiedler $\mathbf{v}_2$ × DAG depth" layout | True of the **Mapper Cloud** mode (with $\mathbf{v}_3$ as the third axis). The Voronoi floor is seeded by a Hilbert curve over lexicographic name rank, not by the Fiedler vector. | `scry-core/src/repo.rs`, `scry-core/src/voronoi.rs` |
| "Vitrification metrics ranking modules for zero-mana transmutation" | Not implemented. No such ranking, and no occurrence of "transmut" in either crate's source. | — |
| "van Wijk & Nuij logarithmic Focus-Fly" | A 0.52 s smoothstep interpolation with a parabolic distance lift. Not the optimal zoom-pan path of that paper. | `scry/src/repo_view.rs` |
| "BVH distance-scaled WASD" | Speed scales with distance to the nearest module, found by a linear scan. There is no BVH. | `scry/src/repo_view.rs:114` |
| "3-tier hysteretic semantic LOD" | Three tiers exist. The tier variable is computed and unused (`_lod`); the pill threshold in code is 16 px (documentation says 18 px); there is no hysteresis on the tier. | `scry-core/src/repo.rs` |
| "Payload-free" DOM | The compact digest carries only identifiers and numbers. The full digest/DOM and the interrupts carry titles, labels and outpost names. | `scry-core/src/digest.rs`, `scry-core/src/watch.rs` |
| "Taint flare" detection | No dedicated detector in the serializers. Quarantined/abstained/unverified/pruned nodes are excluded from argumentation at parse time. | `scry-core/src/lean.rs:253` |
| Fiedler sign-lock across commits | `fiedler_vector` accepts a previous vector, but every caller passes `None`. | `scry-core/src/graph_math.rs`, `repo.rs`, `house.rs` |

---

## 1. The Observability and Context-Tax Bottleneck

### 1.1 The problem

A run of an agent, a prover, or a distributed protocol is usually recorded as a linear stream of spans. Two readers suffer differently from its $O(N)$ length. A person scrolls and loses the global shape: a retry loop forty screens long looks like forty screens of progress. A language model pays for every token and its attention is diluted by them; truncating to a tail discards the cause and keeps the symptom. Rendering the stream to pixels and asking a multimodal model to read it back adds a lossy encode–decode step and a rasterization cost before any reasoning starts. *Scry measures the first two effects and does not measure the third; no pixel/OCR baseline exists in this repository.*

### 1.2 The design response

Scry computes structure once, before any rasterization, and projects the same structure twice.

- **One intermediate representation.** `ProofStrand` (`scry-core/src/scene.rs`) is produced by `parse_scry_trace_json`, `parse_lean_source`, `parse_lean_and_or_json` (`scry-core/src/lean.rs`, `lean_search.rs`) or incrementally by `LiveWatcher` (`scry-core/src/watch.rs`).
- **Derived fields.** $\beta_1$ loops (`persistence.rs`), per-state potential, circulation and outcome entropy (`terrain.rs`), grounded labels and repair sets (`diagnostics.rs`).
- **Human projection.** `layout_proof*` and `layout_repo_*` emit `Scene` items that `scry/src/paint.rs` draws through GPUI; `scry/src/terrain.rs` adds the terrain floor.
- **Agent projection.** `scry-core/src/digest.rs` serializes the same fields; `scry-core/src/query.rs` answers eight read-only questions; `scry-core/src/watch.rs` emits interrupts.

The README states the invariant directly: "The viewer and headless commands use the same phase field," and "Headless queries need no GPU."

### 1.3 What the repository measures about the context tax

From `docs/pressure.md` (two 192-job review fixtures with 255 historical runs, `cl100k_base` tokens):

| Fixture | Compact digest tokens | Full DOM tokens | Ratio |
| --- | ---: | ---: | ---: |
| review-6 | 234 | 41,760 | 178× |
| review-12 | 290 | 47,608 | 164× |

From `docs/benchmarks/topographic-assays.md`, Assay 1 (36 synthetic single-fault traces of 20–79 steps):

| View | Mean tokens | Max tokens |
| --- | ---: | ---: |
| raw span log | 1,989.9 | 3,424 |
| last 1,024 tokens | 1,014.8 | 1,024 |
| compact digest | 179.3 | 206 |
| focused DOM projection | 132.5 | 353 |

So the compact digest is about one-eleventh the size of the raw log on that corpus, and the "40k tokens" figure belongs to Scry's own full DOM, not to a raw log. On the one example trace run for this document, the raw `scry-trace/1` file is 6,967 bytes, the full DOM 6,525 bytes and the compact digest 772 bytes: the full DOM is roughly the size of its input, because it adds derived fields while dropping free text.

### 1.4 What the renderer is

`scry/src/terrain.rs` opens with the constraint that shapes it: "GPUI-pre on Linux accepts RenderImage, but has no external texture handle." The floor is therefore rendered to an offscreen `Bgra8UnormSrgb` target with a `Depth32Float` attachment, copied to a buffer, mapped, and handed to GPUI as a `RenderImage`. The result is cached and reused while the terrain pointer, camera and viewport size are unchanged. Everything else on screen — strands, glyphs, arches, labels, rails — is GPUI path and text painting sorted by depth on the CPU. The animation loops wake every 16 ms (`scry/src/main.rs:382`, `scry/src/repo_view.rs:124`), which targets about 60 Hz; achieved frame rate is not instrumented.

---

## 2. Trace Complex Construction and $\beta_1$ Persistence

### 2.1 The `scry-trace/1` contract

Parsed by `parse_scry_trace_json` (`scry-core/src/lean.rs:263`). Fields actually read:

```jsonc
{
  "format": "scry-trace/1",
  "title": "…",            // or "theorem"; defaults to the file label
  "statement": "…",
  "status": "…",           // default: "held" if any open Hole, else "proved"
  "outposts": [{ "id": "…", "label": "…" /* or "name" */, "library": "…" }],
  "nodes": [{
    "id": "…",             // string or integer; default "n{index}"; duplicates are an error
    "kind": "Root|Leap|Split|Bundle|Subgoal|Hole|Qed",   // anything else → Auto
    "title": "…", "detail": "…",
    "state_id": "…",       // also accepted as meta.state_id; default = id
    "step_num": 7,         // if every node has one, the trace is "ordered"
    "side_of": "<node id>",
    "tethers": ["<outpost id>", …],
    "dead_end": false,
    "meta": { "truth": "true|false|unknown", "arg_status": "in|out|pruned",
              "quarantined": false, "status": "abstained", "quote_verified": true }
  }],
  "links": [{ "from": "<node id>", "to": "<node id>", "style": "supports|opposes" }]
}
```

Semantics fixed by the parser:

- **Rejected anchors.** A node is rejected if `meta.quarantined == true`, `meta.status == "abstained"`, `meta.quote_verified == false`, or `meta.arg_status == "pruned"` (`lean.rs:253`). A rejected node becomes a dead end, cannot be an open Hold, and links into it — and its outgoing attacks — are dropped.
- **Run outcome.** `classify_outcome` (`scry-core/src/phase.rs`): status `quarantine|quarantined|abstained` → Quarantine; else any open Hole or status `held` → Hold; else any `Qed` node or status `proved` → Qed; otherwise Quarantine.
- **State identity.** `state_key` (`scry-core/src/terrain.rs`) uses `state_id`, falling back to `step:{step_num}`. Stable `state_id`s across runs are what make an ensemble meaningful.

### 2.2 Filtration

`compute_beta1_persistence` (`scry-core/src/persistence.rs`) builds a weighted simplicial 2-complex on the $n$ nodes. Traces with $n<3$ return no loops. Edges are undirected and deduplicated by taking the minimum weight.

| Edge source | Weight |
| --- | --- |
| Consecutive main-spine nodes (those without `side_of`), in array order | $0$ |
| `side_of` parent–child | $0.02$ |
| Explicit `Opposes` link | $0.08$ |
| Explicit `Supports` link | $0.14$ |
| Implicit state return between $u<t$ with $t-u\ge 2$ and $d_J(u,t)<0.48$ | $\max(d_J, 0.05)$ |

$d_J$ is the Jaccard distance between token sets drawn from each node's `title`, `tactic` and `goal_state`: lower-cased ASCII alphanumeric-or-underscore runs of length at least 3; if either set is empty the distance is 1. The state-return pass compares **all** pairs, so it costs $\Theta(n^2)$ set intersections.

Edges are ordered by (weight, temporal span $v-u$, $u$, $v$), which makes the result deterministic.

Triangles are the 3-cliques of that graph, **excluding any triangle that contains an `Opposes` edge** ("dialectical opposition cycles are essential β₁ paradoxes, not jitter"). A triangle on $u<v<w$ enters at

$$
f(u,v,w)=\min\!\Big(\max\big(f_{uv},f_{vw},f_{uw},\ \lambda\,\phi\big),\ \varepsilon_{\max}\Big),\qquad
\phi=\frac{\ln(1+(w-u))}{\max(1,\ \ln(1+n))},
$$

with $\lambda=0.35$ and $\varepsilon_{\max}=0.92$. The term $\lambda\phi$ is the temporal-span penalty: a triangle spanning many steps fills late, so a long return loop lives longer than a short stutter.

### 2.3 Reduction

1. **Kruskal forest.** A union-find pass over the sorted edges labels each edge as a tree edge (it merges two components, destroying a $\beta_0$ class) or a *creator* (it closes a cycle, creating a $\beta_1$ class).
2. **Boundary reduction over the co-tree.** Each triangle's $\partial_2$ column is restricted to its creator edges, and columns are reduced left to right over $\mathbb{Z}_2$ by symmetric difference of sorted index lists, with the pivot being the largest remaining edge index. When a column acquires an unclaimed pivot $e$, the class born at $e$ dies at that triangle's weight.

Restricting to creator edges is valid because tree edges never bound a 1-cycle on their own; it is the "twist" economy the module comment refers to. The pairing is the standard persistence pairing for $H_1$ of this filtration.

3. **Representative cycle.** For a creator $(u,v)$ the reported vertex ring is the tree path from $u$ to $v$, found by breadth-first search in the Kruskal forest (`extract_tree_cycle`).

Cost. With $m$ edges and $T$ triangles: sorting is $O(m\log m)$; triangle enumeration is $O(\sum_v \deg(v)^2)$; reduction is worst-case $O(T^2\cdot c)$ for column length $c$, and in practice near-linear on sparse traces. The $\Theta(n^2)$ Jaccard pass dominates for long traces of similar steps. **No timing of this routine is recorded in the repository.**

### 2.4 Direction, and what "persistence" means in the output

Homology over $\mathbb{Z}_2$ of an undirected complex cannot tell a feedback cycle from a reconvergent diamond: both are a 1-cycle until something fills them. Scry handles direction outside the homology, in three passes whose results are concatenated and sorted by persistence:

1. **Directed feedback cycles.** A depth-first search on the directed graph of `Opposes` links plus *backward* `Supports` links (`from > to`), from each start vertex, visiting only larger-indexed vertices, and abandoning paths longer than six vertices. Each distinct vertex set found is emitted as `essential: true` with **assigned** values: birth $0.06$ and death $1.0$ (persistence $0.94$) for cycles of three or more vertices; birth $0.14$ (persistence $0.86$) for 2-cycles.
2. **Retry helices.** Every backward `Supports` link $t\to u$ emits the interval of nodes $[u,t]$ as `essential: true` with birth $0.22$, death $1.0$, persistence $0.78$.
3. **Implicit returns from the reduction.** Creator edges that are not `Opposes`, have weight $\ge 0.05$ and span $\ge 2$, and touch no vertex of a cycle already found, are emitted as `essential: false` with birth equal to the edge weight and death equal to the killing triangle's weight — or $0.65$ if the class was never killed. Loops with persistence below $0.02$ are dropped.

Consequences worth stating plainly:

- The numbers $0.94$, $0.86$ and $0.78$ are scores for *kinds* of directed cycle, not measured lifetimes. Only pass 3 reports a computed birth–death pair.
- A reconvergence diamond built from forward `Supports` links has no backward edge and no `Opposes` edge, so passes 1 and 2 ignore it. If it appears at all it is through pass 3, as a non-essential loop with persistence at most $0.65-0.14=0.51$.
- The separation used downstream is therefore the `essential` flag and a threshold: the full digest keeps loops that are essential or have persistence $\ge 0.25$ (at most six); the live watcher interrupts only on essential loops with persistence $\ge 0.75$ (`WatchConfig::default`, `scry-core/src/watch.rs`).
- A Condorcet 3-cycle of `Opposes` links is caught by pass 1, and its triangle is never filled, so it also survives in the homology.

On `examples/constellation-paradox.scry-trace.json` the output is one loop: `β₁ (3v) a_avail → a_zero_trust → a_compliance`, birth 0.06, death 1.0, persistence 0.94, essential, vertices `[11, 12, 13]`.

---

## 3. Multi-Run Phase Space and the Hodge Terrain

Two fields are computed from an ensemble, and they are different objects. `compute_phase_field` (`scry-core/src/phase.rs`) returns both in one `PhaseField`.

### 3.1 Ensemble ingestion

`load_ensemble_dir` reads every `*.json` in a directory whose top-level `format` is `scry-trace/1`, parses each, and sorts by label. The active trace is appended if absent, and is always the **last** run: `Terrain::compute` uses the last run for layout. With more than one run the floor starts in Hodge terrain mode; a single run starts in Ashby 2D (`FloorMode`, `scry-core/src/terrain.rs`). The key `A` cycles Flat → Ashby 2D → Hodge terrain.

### 3.2 The planar Ashby field (legacy)

A $24\times18$ grid over world $x\in[-1200,1200]$, $z\in[-900,900]$ (`GRID_W`, `GRID_H`, `WORLD_*`). Each run is laid on the floor by `strand_floor_trajectory`: main-spine node $i$ of $M$ sits at $u=i/(M-1)$, position $\big((u-\tfrac12)\,1780,\ (\tfrac12-u)\,880\big)$; side branches are offset from their parent by $(150k,\ \pm200)$.

For each consecutive pair of trajectory points, the unit direction is splatted at the midpoint with a Gaussian kernel $w=\exp(-d^2/2\sigma^2)$, $\sigma=210$, truncated at $2.4\sigma$. `Opposes` links are splatted the same way with their direction scaled by $2.2$. A Qed run also splats a sink at its final point. Per cell this accumulates a velocity sum, a density, three outcome weights and a Qed-sink weight. Then:

- velocity is divided by density where density $>10^{-4}$;
- outcome entropy is $H=-\sum_k p_k\ln p_k/\ln 3$ where total outcome weight exceeds $0.25$;
- on interior cells, central differences in grid units give $-\nabla\!\cdot\mathbf{V}$ and the scalar curl $\partial_x V_z-\partial_z V_x$;
- well strength is $\big(0.4\max(-\nabla\!\cdot\mathbf V,0)+0.15\,q\big)\min(\rho,1)$ with $q$ the sink weight and $\rho$ the density;
- wells and curls are normalized by their maxima; up to three vortex centres ($|{\rm curl}|>0.48$, density $>0.3$) and three well centres (well $>0.45$) are kept, at least 380 world units apart.

When the ensemble has at least 4,096 steps and more than one run, the accumulation is split across up to eight scoped threads. This field depends on the layout coordinates and so is not invariant to how a run is drawn. It supplies the `vortices` and `gravity_wells` counts in the digest. `docs/pressure.md` calls it "the legacy Ashby field."

### 3.3 The Hodge solve on canonical states

`Hodge::compute` (`scry-core/src/terrain.rs`) works on a graph, before any layout.

**Complex.** Vertices are distinct state keys across all runs, sorted lexicographically. For each run the transitions are: every explicit link $(\text{from},\text{to})$; every `side_of` edge parent→child; and, if the trace is ordered or has no producer IDs, the chronological spine obtained by sorting main nodes by `step_num`. Transitions are deduplicated per run by node pair and then mapped to states. Each directed state pair $(a,b)$ carries a flux $f_{ab}\in\mathbb{N}$, the number of such transitions over the ensemble. Opposite directions are distinct edges ("Keep parallel edges, in particular both sides of a two-vote digon").

**Gradient part.** Let $B$ be the vertex–edge incidence matrix with $+1$ at the tail. The potential solves

$$
BB^{\top}\varphi = Bf ,
$$

by conjugate gradients from $\varphi=0$, for at most $n$ iterations or until the squared residual falls below $10^{-18}$ of its initial value. Starting from zero selects the zero-mean solution on every connected component (unit test `poisson_preserves_closed_flux_and_separate_gauges`). The gradient flow on edge $a\to b$ is $\varphi_a-\varphi_b$: potential is high at sources and falls along the net flow.

**Circulation part.** Tarjan's algorithm (`graph_math::components`) finds strongly connected components. Let $E_{\rm int}$ be the edges whose endpoints share a component. A second Poisson solve $B_{\rm int}B_{\rm int}^{\top}\psi=B_{\rm int}f$ on those edges alone gives, for $ab\in E_{\rm int}$,

$$
c_{ab}=f_{ab}-(\psi_a-\psi_b),
$$

and $c_{ab}=0$ otherwise. This is the divergence-free part of the flow restricted to each strongly connected component — the projection onto the cycle space of the intra-SCC subgraph, obtained "without constructing a dense face basis or enumerating cycles."

**Residual.** $h_{ab}=f_{ab}-(\varphi_a-\varphi_b)-c_{ab}$, reported per edge as `harmonic`, with $\lVert h\rVert_2$ as `harmonic_norm`.

So the decomposition actually computed is

$$
f=\underbrace{B^{\top}\varphi}_{\text{gradient}}+\underbrace{c}_{\text{intra-SCC circulation}}+\underbrace{h}_{\text{residual}} .
$$

It is a graph analogue of $\mathbf F=-\nabla\Phi+\nabla\times\mathbf A+\mathbf h$, with two differences from the textbook discrete Helmholtz–Hodge decomposition: there are no 2-cells and hence no curl operator $\partial_2^{\top}$ or vector potential, and the three parts are not constructed as mutually orthogonal projections. $B^{\top}\varphi$ is the orthogonal projection of $f$ onto the cut space; $c$ is a projection computed on a subgraph; $h$ is what remains.

**Per-state fields** (`Sample`):

- `potential_phi` $=\varphi_i/\max(1,\max_j|\varphi_j|)$;
- `curl_density` $=\max_{e\ni i}|c_e|\,/\max(1,\max_e|c_e|)$;
- `basin_fate_entropy` $=-\sum_k r_k\log_3 r_k$, where $r_k$ is the fraction of runs visiting the state that ended in fate $k\in\{\text{Qed},\text{Hold},\text{Quarantine}\}$, each run counted once per state.

**Ridge.** A transition `crossed_separatrix` when exactly one of its endpoints has entropy $\ge 0.55$. This threshold is the whole definition of the "separatrix" in code.

**Invariance.** `scry-core/tests/terrain.rs::review_three_permutation_and_layout_invariance` shuffles nodes, reverses links and run order, and jitters floor coordinates; `docs/pressure.md` reports a maximum scalar delta of zero at tolerance $10^{-6}$ over 209 states and 369 transitions, with all crossing flags agreeing.

### 3.4 From graph to mesh

`Terrain::interpolate` is the only pass that sees coordinates. The mesh is $64\times64$ over the same world rectangle (`SIZE`). The active run is laid out by `projection`: the meta-chassis layout (`scry-core/src/chassis.rs`) for traces with more than 20 nodes and more than 13 main nodes, otherwise the diagonal trajectory; attack rings are then placed on circles of radius 225 (three or more members) or 150 around the last open Hold, 420 units apart.

Each node deposits its sample with the compact kernel

$$
w(d)=\max\!\big(0,\ 1-d^2/225^2\big)^3
$$

over a window of $\pm8$ rows and $\pm6$ columns. Each transition deposits linearly interpolated samples every 75 world units or less at weight $0.35$. Live `Qed` nodes also deposit sink mass $s$. Attack rings deposit a signed `spin` equal to their peak curl density times the sign of the ring's polygon area; the comment is explicit that "Chiral markers are a rendering decision. Never feed winding into the solve."

With $m$ the accumulated mass, cell values are the mass-weighted means of $\varphi$ and $H$, curl density is $|{\rm spin}|$, and height is

$$
y = 68\,\tanh\!\Big(\mathrm{fade}\cdot\big(\varphi-1.4\,s/m\big)+H+1.8\,\kappa\Big),\qquad
\mathrm{fade}=1-\operatorname{smoothstep}\!\big((\kappa-0.35)/0.45\big),
$$

with $\kappa$ the curl density. Reading the terms:

- **Gravity wells.** A Qed sink subtracts $1.4$ from the exponent, and low potential lowers it further, so successful terminals sit in depressions below the reference plain `PLAIN_Y = -1250` (`scry-core/src/space.rs`). World $+y$ is up.
- **Ridges.** Entropy enters with coefficient $+1$: states from which runs went on to different fates are raised.
- **Calderas.** Curl enters with $+1.8$ and simultaneously fades out the potential term, so a region of sustained circulation becomes a raised ring whose interior ignores the gradient.

Cells that received no mass are inactive and are not drawn. Cells beside a tether to an outpost whose library is `quarantine` or whose name contains `taint` are cleared, cutting a notch in the floor there.

`Terrain::floor(x,z)` returns the mesh height by barycentric interpolation on the same triangle diagonal the index buffer uses ("Bilinear interpolation would float above a saddle or cut through a ridge"), and returns the plain where any corner is inactive. Strand drop-lines and floor tethers use it so that they land on the displaced surface.

### 3.5 Cost

From `docs/pressure.md` (release build, medians):

| Runs | Steps | Old phase ms | New phase ms | Graph and mesh ms |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 2,478 | 2.645 | 1.083 | 0.460 |
| 64 | 9,540 | 8.354 | 1.038 | 0.752 |
| 128 | 19,126 | 14.861 | 1.602 | 1.156 |
| 256 | 38,254 | 27.135 | 2.477 | 1.900 |

"Phase" includes both the planar field and the terrain; the last column is the Hodge solve and mesh alone.

---

## 4. Grounded Labelling, Counterfactuals, and Inverse Repair Synthesis

All of this lives in `scry-core/src/diagnostics.rs`, is exposed through `scry-core/src/query.rs`, and is reused by the viewer's `CounterfactualState::evaluate` (`scry-core/src/scene.rs`).

### 4.1 The circuit

`Circuit::new` builds, for each node $i$:

- `attacks[i]`: sources of `Opposes` links into $i$;
- `supports[i]`: sources of `Supports` links into $i$;
- `voters[i]`: for an open Hold, the undecided attack-participants it waits on (first those among its supporters, otherwise those sharing an outpost with it);
- `absent[i]`: true for a dead end that is not an attack participant, or a node with `truth = false`;
- `pins[i]`: true for a non-Hold node with `truth = unknown`, and for a Hold with no voters whose supporters are all IN and which is not itself a participant;
- `tethers[o]`: live nodes tethered to outpost $o$.

### 4.2 The evaluator

A label is a pair of 64-bit masks, `yes` and `no`. Bit $k$ of each is one independent *lane*: lane $k$ is IN if `yes` has it, OUT if `no` has it, UNKNOWN if neither. One call to `solve` therefore evaluates up to 64 scenarios at once.

An injection `(target, F, U)` forces the target (a node, or every node tethered to an outpost) OUT on lanes $F$ and *stale* on lanes $U$. Stale means the node may not become IN, yet is not OUT: it "cannot justify either acceptance or rejection." A fix is `Pin(i)` (confirm an unknown input) or `Edge(j,i)` (withdraw the attack $j\to i$).

The solver sweeps all nodes until nothing changes. For node $i$, on its still-pending lanes:

$$
\begin{aligned}
\textit{yes}_i &\leftarrow \lnot\textit{stale}_i\ \wedge\ [\text{pin}_i \Rightarrow \text{fixed}]\ \wedge \bigwedge_{j\in\text{supp}(i)}\textit{yes}_j\ \wedge \bigwedge_{j\in\text{att}(i)}\textit{no}_j\ \wedge\ \big(\text{all voters decided}\wedge\text{some voter IN}\big),\\
\textit{no}_i &\leftarrow \textit{absent}_i\ \vee \bigvee_{j\in\text{supp}(i)}\textit{no}_j\ \vee \bigvee_{j\in\text{att}(i)}\textit{yes}_j\ \vee\ \big(\text{all voters decided}\wedge\text{no voter IN}\big),
\end{aligned}
$$

with withdrawn attack edges skipped and the voter clause applied only where voters exist. A lane is set IN only where `yes` holds and `no` does not; once set, a bit is never cleared.

This is Strong Kleene evaluation — a conjunction is OUT as soon as one conjunct is OUT, IN only when all are IN, otherwise UNKNOWN — iterated to its least fixpoint. On the attack relation alone the rule is exactly Dung's grounded labelling: an argument is IN when all its attackers are OUT, OUT when some attacker is IN, and otherwise undecided. An unbroken odd or even attack cycle with no outside defeat therefore stays UNKNOWN, which is what an open Hold is.

Because bits only turn on, the loop terminates after at most $2\cdot64\cdot n$ productive sweeps; each sweep costs $O(n+|E|)$. There is no incremental update: every query solves from the empty state.

### 4.3 Forward counterfactuals

`query::counterfactual` forces each poisoned target OUT on all lanes, solves before and after, and partitions the nodes:

- `collapsed`: IN before, not IN after;
- `survived`: IN before and after;
- `resurrected`: not IN before, IN after.

Resurrection is the non-monotonic case. Removing evidence can *add* conclusions: if $a$ attacks $b$ and $a$ loses its support, $b$ is reinstated. The viewer's variant distinguishes `Resurrected` (was OUT, now IN) from `Resolved` (was UNKNOWN, now IN — including a Hold that "shatters" into a verdict), and marks every link incident to an affected node as a bridge. In the viewer this is bound to `Alt-Click` and `x`. The full digest runs it once per outpost and lists those with any collapse or resurrection under `counterfactual_spofs`.

### 4.4 Backward synthesis

`audit` computes three things.

**Keystones (cut sets).** For every verdict — an IN node that is a `Qed`, an attack participant, or marked `arg_status = in` — find evidence whose loss removes it.

- *Singles.* For each candidate target $t$, one solve with injection $(t, 1, 2)$: lane 0 makes $t$ false, lane 1 makes it stale. Verdict $v$ is cut by $\{t\}$ if it is not IN on both lanes.
- *Pairs.* For each $a$ and each block of sixteen partners $b$, one solve encodes all four combinations (false/false, false/stale, stale/false, stale/stale) of $(a,b)$ in four lanes per partner. $\{a,b\}$ is recorded if neither element is a single cut and the verdict fails some lane.
- *Factoring.* If the pair family for a verdict is a complete bipartite product, `cuts` rewrites it as a conjunction of two disjunctive clauses ("one from each side"); otherwise it stays one disjunction of explicit sets.

Cut sets of size one and two are exact. **Cut sets of size three or more are not searched.**

**Resurrection hazards.** A target $t$ is a hazard if poisoning it turns some currently blocked node — an open Hold or attack participant that is not IN — to IN on either lane. The output lists the nodes that would come alive.

**Hold tie-breakers.** For an UNKNOWN Hold, `ties` collects everything it transitively waits on that is itself UNKNOWN, condenses that dependency graph into strongly connected components, and treats weakly connected groups of the condensation as independent disputes. Within one dispute the options are pins and intra-component attack edges; the search tries all subsets of size $k=1,2,\dots$ and stops at the first $k$ that yields any settling subset, returning every settling subset of that size. Each dispute becomes one clause; a full repair chooses one alternative from each clause, and `total_combinations` is the product (null on `u64` overflow). A support-only dependency DAG takes a shortcut: every reachable pin is required, with no search.

The factoring is the reason cost stays flat as the number of independent disputes grows. From `docs/pressure.md`, a Hold spanning $k$ independent three-cycles has $3^k$ repairs:

| Independent 3-cycles | Repairs | Old solver ms | New solver ms |
| ---: | ---: | ---: | ---: |
| 1 | 3 | 0.022 | 0.024 |
| 6 | 729 | 23.872 | 0.076 |
| 9 | 19,683 | 7,294.4 (single attempt) | 0.122 |
| 12 | 531,441 | >12,000 (timeout) | 0.179 |

These are medians of seven in-memory evaluations of the **whole** inverse audit on fixtures of 192 jobs. The same document cautions that "Connected disputes may still require exponential local search." Within one coupled dispute the subset search is $O\big(\binom{L}{k}\big)$ solves.

**On the timing claims.** Comments in `scene.rs` say `<50 µs` and the README says `<10 µs` for a single counterfactual. The only measured figures are the audit totals above (24–179 µs). A single counterfactual is two solves and is necessarily cheaper than the audit, but it has not been timed on its own.

### 4.5 The query surface

`scry query <op> <trace>` (`scry/src/query.rs`, each calling one function in `scry_core::query`):

| Operation | Flag | Returns |
| --- | --- | --- |
| `digest` | `[--ensemble DIR]` | compact digest (Section 7.2) |
| `explain` | `--target` | `target`, `state_id`, `label`, `support`, `outposts`, `active_blockers`, `unknown` |
| `counterfactual` | `--poison a,b` | `collapsed`, `survived`, `resurrected` |
| `keystones` | `--target` | `verdict`, `total_combinations`, `clauses` |
| `resurrection-hazards` | — | list of `target`, `resurrected`, `nodes` |
| `resolve-hold` | `--gate` | `hold`, `total_combinations`, `clauses` |
| `detect-cycles` | — | `beta1_loops`, `repeated_regions`, `suggested_checkpoint` |
| `blast-radius <repo>` | `--file`, `[--commits N]` | Section 5.5 |

For an IN target, `explain` shrinks the support set greedily: it withholds each upstream fact (as unknown, never as false) and drops it if the target stays IN, so every remaining support is necessary for that witness. Targets are addressed as `n<index>`, `o<index>`, a producer ID, or `node:ID` / `outpost:ID` when ambiguous.

---

## 5. Evolving Codebase Cartography

### 5.1 Indexing

`index_git_repo` (`scry-core/src/repo.rs:685`) runs

```
git -C <repo> log -n<N> --numstat -M --reverse --format=COMMIT|%h|%at|%s
```

and `parse_git_numstat` turns the output into a `RepoAtlas`: one `CommitFrame` per commit, each holding a `ModuleSnapshot` for every module ever seen. Details that matter:

- **Rename folding.** `-M` rename specs are parsed and every path is resolved through a rename map to one canonical name before any counting, so a renamed file keeps one identity.
- **Modules.** `module_for_path` (`repo.rs:196`) maps `crates/<name>/…` → `crates/<name>`, `panels/<name>/…` → `panels/<name>`, `src/<sub>/<file>` → `src/<sub>`, and otherwise the top-level directory; top-level files are `(root)`. Module IDs are assigned once across the whole history and never change.
- **Size.** File LOC is the running sum of added minus deleted lines, floored at zero. Binary files are skipped. For the latest frame, sizes of surviving files are corrected against `git ls-tree` at HEAD.
- **Co-change.** Two modules touched by the same commit gain one unit of coupling; each frame keeps couplings of weight $\ge2$, the 24 heaviest. File-level pairs are counted the same way, except that commits touching more than 40 files are skipped; pairs of weight $\ge2$ are kept, the 500 heaviest.
- **Static dependencies.** `discover_cargo_deps` reads `Cargo.toml` manifests and yields module-level `(from, to)` edges.

The default history depth is 300 commits (`--commits N`).

### 5.2 The Voronoi floor

**Weights.** Module $i$'s target area is proportional to $\max\big(12,\ (\max_t \mathrm{LOC}_i(t))^{0.82}\big)$ — its *peak* size over the indexed history, sublinearly compressed.

**Seeding.** `seed_sites_hilbert` (`scry-core/src/voronoi.rs`) sorts names lexicographically, maps rank $r$ of $n$ to $u=(r+\tfrac12)/n$, evaluates an order-8 ($256\times256$) Hilbert curve at $u$, and scales the result to 84% of the parent polygon's bounding box about its centroid. Sibling names such as `crates/summonr-*` therefore start adjacent. A 64-bit FNV-1a hash of the name is the cell's stable identifier; it does not determine position.

**Solve.** `solve_voronoi_level` iterates a power diagram, up to 65 times:

1. Each cell is the parent polygon clipped by the half-planes $\mathbf n_{ij}\!\cdot\!\mathbf x\le b_{ij}$ of its power bisectors (Sutherland–Hodgman, neighbours sorted by distance with early pruning).
2. Stop when $\tfrac{1}{2A}\sum_i|A_i-A_i^\ast|<0.005$ and $\max_i|A_i-A_i^\ast|/A_i^\ast<0.01$.
3. Move each site to its cell centroid.
4. Scale each radius $\sqrt{w_i}$ by $\operatorname{clamp}(A_i^\ast/A_i,\ 1-\rho,\ 1+\rho)$ with $\rho=0.35$, halved after iteration 45, and with the square root of the ratio used after iteration 50; then cap the radius at $0.97$ of the distance to the nearest other site.
5. If a cell vanished, reset its weight and cap its neighbours' weights at $0.90$ of their squared distance to it.

The nearest-site search is a double loop, so one iteration is $O(k^2)$ plus clipping. The floor rectangle is $2600\times1800$ world units.

**Spatial stability.** The tessellation is computed **once per atlas**, from peak weights, and stored in `RepoAtlas::voronoi_cells`. Scrubbing the timeline changes extrusion, colour and labels, never cell geometry — zero reflow follows by construction, not from a warm-started re-solve. A module whose current LOC is zero keeps its cell and is drawn as a recessed dark lot labelled `(extinct)`; the repository digest lists these as `extinct_lots`. The corollary limit: re-indexing with a different `--commits`, or after a new module appears, produces a new floor. Nothing carries cell positions from one indexing run to the next.

**Three nested levels.**

| Level | Unit | Source | Solver |
| --- | --- | --- | --- |
| City | module / crate | atlas floor | `solve_voronoi_level` on the floor rectangle |
| Neighbourhood | file (the 24 largest of a focused module) | `ModuleSnapshot::top_files`, weight from file LOC | same solver inside the module's inset polygon |
| House | item "rooms" of one Rust file | `parse_rust_house` (`scry-core/src/house.rs`) | same solver inside the file's cell |

The house analyzer groups each type with its `impl` blocks into a wing, free functions into a utility wing, and `#[cfg(test)]` modules into a test annex; folds trivial accessors under eight lines into a closet; and computes the Fiedler vector of the intra-file call-and-type graph. Rooms with $v_2<0$ and $v_2\ge0$ lie on opposite sides of a `SplitSeam`, offered as a candidate refactoring line. Solved room polygons and parsed blueprints are cached process-wide.

### 5.3 The Mapper Cloud

Pressing `M` morphs each module from its Voronoi centroid to a three-dimensional spectral position (`layout_repo_fly`, `repo.rs:1186`):

- $x = 1250\,v_2$, $z = 680\,v_3$, each plus a small deterministic jitter;
- $y$ rises with $0.22+0.78\,d$, where $d$ is the module's normalized depth in the condensation DAG of static dependencies (`condensation_dag_depths`: Tarjan components, longest path to a leaf, leaves at 0); modules with no static edge fall back to a fixed architectural layer.

$v_2,v_3$ are eigenvectors of the normalized Laplacian $L=I-D^{-1/2}AD^{-1/2}$ of a graph whose edges are static dependencies (weight 3.0) and co-changes (weight $\max(0.5,\ln w)$), each multiplied by a hub damping $1/\ln(\max(\deg u,\deg v)+2)$. `fiedler_vector` (`scry-core/src/graph_math.rs`) uses 64 rounds of power iteration on $D^{-1/2}AD^{-1/2}+I$ deflated against the trivial eigenvector $\sqrt{d_i}$; `spectral_v2_v3` runs 56 more rounds deflated against both. Results are scaled to $[-1,1]$. A 12-round minimum-distance repulsion in the $xz$ plane then separates coincident modules without changing $y$.

Two cautions. Power iteration with a fixed round count converges slowly when $\lambda_2\approx\lambda_3$, and no residual is checked. And the sign-lock argument of `fiedler_vector` is passed `None` by every caller, so the axis can mirror between commits.

### 5.4 Ghost arches

A **co-change ghost arch** joins two living modules that have a co-change coupling and no static dependency in either direction:

$$
\text{Ghost}=\{\{a,b\}\in\text{CoChange}\ :\ \{a,b\}\notin\text{StaticImport},\ \mathrm{LOC}_a>0,\ \mathrm{LOC}_b>0\}.
$$

Static edges are module-level `Cargo.toml` dependencies, so within one crate every file pair is "ghost" by this definition; the file-level list `file_co_changes` is reported separately for that reason. Static dependencies are drawn as raised Holten-style bundles (`holten_bundle_points`: control points pulled toward the chord by $1-\beta$, then evaluated as a Bézier curve by de Casteljau — a Bézier, not a B-spline); ghost arches are drawn dashed and pulsing. The repository digest lists the six heaviest.

### 5.5 Blast radius and diff gates

`compute_repo_blast_radius` (`repo.rs:123`) for a source module returns: direct reverse static dependents; transitive reverse dependents by breadth-first search; and ghost peers — co-change partners with no static pair that are not already in the first two sets. `scry query blast-radius` adds the file's own co-change partners. In the viewer this is `Alt-Click` / `x` on a module.

`scry dom check-diff [--base REF] [--min-weight W]` emits `scry-check-diff/1` for the files changed since `REF`: two hard gates (`crate_cycles`, `non_dev_test_support_leaks`) that set `ok` and the exit status, and ranked *omens* — files not in the diff, ordered by their summed co-commit count with files that are.

### 5.6 Freshness patina

In the terrain layout the patina of a module last touched $\Delta t$ commits before the displayed commit, within a 24-commit window, is

$$
p(\Delta t)=\operatorname{clamp}\!\Big(\frac{1}{1+0.65\,\ln(1+\Delta t)},\ 0.06,\ 1\Big),
$$

and $0.05$ if it was not touched in the window (`repo.rs:1902–1907`). This logarithmic cooling feeds the colour model of Section 6.2.

### 5.7 Not implemented: vitrification ranking

The terrain is named for the idea that stochastic steps cool into deterministic code. The code implements the terrain and the patina. It does **not** compute any per-module score ranking candidates for replacing model steps with deterministic ones, and it reads no model-usage data. `docs/research-frontiers.md` describes that idea as a research direction only.

---

## 6. Perceptual and Rendering Architecture

### 6.1 Background and floor shader

The background colour `#090b09` converts to Oklch $L=0.1463$, $C=0.0055$, $h=145.3°$ (computed for this document), matching the constants $L=0.147$, $C=0.006$, $h=145°$ used throughout `scry-core/src/color.rs` and `scry/src/terrain.wgsl`.

The fragment shader colours the floor entirely by lightness at that fixed chroma and hue. With $a=C\cos h=-0.004915$ and $b=C\sin h=0.003441$ it applies Ottosson's Oklab→linear-sRGB matrices. Lightness is

$$
L=\operatorname{clamp}\big(0.147+0.005\min(\ell,0)+0.001\max(\ell,0)+0.018\max(\text{arc},\text{ridge}),\ 0.105,\ 0.165\big),\qquad \ell=\operatorname{round}(y/8),
$$

so:

- **contours** are 8-unit height bands, darkening five times faster below the plain than they lighten above it — wells read as depth;
- **the ridge line** is drawn where interpolated entropy crosses $0.55$, one screen-space derivative wide (`fwidth`);
- **arcs** appear where $|{\rm spin}|$ exceeds about $0.5$, as a two-lobed pattern in the angle of the spin gradient advanced by $14\cdot{\rm spin}$, giving the circulation a handedness.

The whole floor stays within $L\in[0.105,0.165]$: it is nearly isoluminant with the background and cannot compete with foreground marks. The vertex shader reproduces `scry_core::space::project` (yaw about $y$, pitch about $x$, perspective divide by camera distance plus depth). The pipeline uses reversed depth (`CompareFunction::Greater`, cleared to 0) and 16-bit indices, which the 4,096-vertex mesh fits.

### 6.2 Foreground palette and the lit keycap

Six semantic hues share one lightness (`PaletteHue`, `edge_hex`): Oklch $L=0.72$, $C=0.125$, at $h=25°$ (core), $72°$ (mutating), $148°$ (verified), $202°$ (external), $242°$ (foundations), $312°$ (authority); a neutral at $145°$ with $C=0.015$. Equal lightness means hue carries category without one category looking more important.

Module badges encode freshness in lightness instead (`keycap_patina_colors`). With $q=p^{1.65}$:

$$
L_{\rm plate}=0.24+0.50\,q,\quad C_{\rm plate}=0.048+0.082\,q,\quad L_{\rm border}=0.32+0.58\,q,\quad C_{\rm border}=0.055+0.055\,q .
$$

The ink flips polarity at $L_{\rm plate}>0.54$, i.e. $q>0.6$, $p>0.734$: a fresh plate is bright with dark `#090b09` ink stamped into it; a stale plate is dark with ink at $L_{\rm plate}+0.38$ in the same hue. Text therefore keeps contrast across the whole freshness range, and the eye is drawn to the few bright plates. Chroma is scaled by $0.12$ for the neutral hue. Conversion to sRGB is `oklch_to_hex`.

### 6.3 Label rails

`scry-core/src/boundary.rs` places labels in left and right margin rails with leader lines to their anchors, in four stages:

1. **Side assignment** with a Schmitt trigger: an anchor within $\pm0.08$ of the viewport width of the centre keeps its previous side.
2. **Ordering**: start from last frame's rank; bubble adjacent labels only if the lower anchor is more than 8 px above the upper, or is above it and the leaders would cross.
3. **Positions** by pool-adjacent-violators isotonic regression on $z_k=y_k^\ast-k\,h_{\rm slot}$, where $y_k^\ast=(y_k+3Y_k^{\rm prev})/4$ blends the anchor with last frame's slot; then forward and backward clamps keep one slot of separation inside the rail bounds.
4. **Crossing sweep**: for at most $2m$ passes, any adjacent pair whose leaders intersect swaps labels while keeping the two slot positions.

Stages 1–3 make the layout temporally stable; stage 4 removes crossings between adjacent leaders. The sweep is bounded, and the code asserts termination by a convexity argument in a comment; there is no test that checks zero crossings over all pairs.

### 6.4 Cameras

Three cameras exist in `scry-core/src/space.rs`.

- **`Camera`** (trace view): yaw, pitch $\in[0.10,1.35]$, distance $\in[800,6200]$, orbiting the fixed point `LOOK_Y = -560`. No roll.
- **`OrbitCamera`** (repository view): a movable target with yaw, pitch $\in[-1.45,1.45]$ and distance $\in[140,5600]$. Zoom is multiplicative (`zoom_log`), so each wheel step is proportional to the current distance. Panning is clamped to a sphere of radius 2,600 about the scene centre.
- **`FlyCamera`**: a first-person projection used to implement the orbit projection.

**Focus-fly** (`scry/src/repo_view.rs`): on selecting a module, target and distance are interpolated over 0.52 s with smoothstep easing $s=u^2(3-2u)$, and the distance receives an extra $180\cdot4u(1-u)$ so the camera pulls back mid-flight. With reduced motion it jumps. This borrows the *shape* of van Wijk and Nuij's zoom-out-pan-zoom-in trajectory; it does not compute their optimal path.

**Keyboard flight**: each 16 ms tick moves the target by $\operatorname{clamp}(0.018\,d,\ 4,\ 44)$ world units, $d$ being the distance from the eye to the nearest module (capped at 2,400), times 2.1 with boost. Motion is thus fast in open space and fine near geometry. The nearest module is found by scanning all module positions.

Polygons and polylines are clipped against the near plane before the perspective divide (`project_poly_target`, `project_polyline_clipped`), so close zoom does not drop or explode geometry.

### 6.5 Level of detail

In `layout_repo_fly` a module's badge radius is

$$
r_{\rm px}=\operatorname{clamp}\Big(\big(12+18\,\ell^{0.45}\big)\cdot\operatorname{clamp}(s/0.42,\ 0.65,\ 2.2),\ 11,\ 44\Big),
$$

with $\ell$ the module's share of the largest module's LOC and $s$ its projection scale. The sublinear exponent compensates for the underestimation of area; the damped scale keeps perspective from overwhelming the size encoding.

| Tier | Condition in code | Shown |
| --- | --- | --- |
| 0 | otherwise | one category glyph: `■` core, `◆` authority, `▲` UI, `✚` tests, `○` docs, `●` other |
| 1 | $r_{\rm px}\ge16$ | pill badges for files, culled against already-placed screen rectangles, nearest first |
| 2 | the focused module, else the single nearest module within depth 820 | files and up to three public symbols each; in terrain mode the selected file opens into its house floorplan |

The tier is assigned to a variable named `_lod` that is not read afterwards; what is drawn follows from the same conditions evaluated inline. The function's own doc comment gives thresholds of 18 and 56 px, which the code does not use, and no hysteresis is applied to the tier. Hysteresis does exist elsewhere: in rail side assignment and rail ordering (Section 6.3).

---

## 7. The Agent Projection

### 7.1 Four documents

| `format` | Produced by | Purpose |
| --- | --- | --- |
| `scry-digest/1` (`kind: trace`) | `scry digest trace FILE [--ensemble DIR]` | full structural export |
| `scry-dom/1` | `scry dom trace FILE …` | **the same object** with the `format` string replaced (`trace_export`, `digest.rs`) |
| `scry-digest/1` compact | `scry digest --compact …`, `scry query digest` | the ~300-token summary |
| `scry-digest/1` (`kind: repo`) | `scry digest repo [PATH] [--focus MOD] [--focus-file FILE]` | repository summary |
| `scry-check-diff/1` | `scry dom check-diff` | diff gates and omens |
| `scry-interrupt/1` | `scry watch` | mid-run alerts |

### 7.2 Compact trace digest

Built by `compact_trace` (`scry-core/src/digest.rs`). Actual output for `examples/constellation-paradox.scry-trace.json` against the built-in 40-run demonstration ensemble:

```json
{"format":"scry-digest/1","status":"held","steps":15,
 "active_step":{"node_id":14,"state_id":"n_paradox_hole","potential_phi":-0.016,
                "curl_density":0.0,"basin_fate_entropy":0.0,"crossed_separatrix":false},
 "ashby_phase":{"runs":41,"qed":22,"hold":12,"quarantine":7,"vortices":3,"gravity_wells":1},
 "bay_count":3,
 "diagnostics":{
   "keystones":{"count":3,"verdicts":[7,8]},
   "resurrection_hazards":{"count":8,"targets":["o0","o3","o4"]},
   "hold_tie_breakers":{"count":3,"gates":1,
     "examples":[{"hold":14,"total_combinations":3,"clauses":[{"cycle":[11,12,13]}]}]}},
 "bays":[[-0.0,0.0,0.0,false],[0.004,0.0,0.0,false],[-0.003,0.091,0.0,false]]}
```

Field rules:

- `active_step` is the last serialized node with its three Hodge scalars and crossing flag.
- `keystones.count` and `hold_tie_breakers.count` are **sums of `total_combinations`** (null on overflow), not list lengths; `verdicts` lists at most six; hazard `targets` at most three.
- A clause whose alternatives are single attack edges forming a ring is abbreviated `{"cycle":[a,b,c]}`, meaning "withdraw any one of $a\to b$, $b\to c$, $c\to a$."
- Hold examples are added while their serialized size stays within 350 bytes; an over-budget gate is replaced by `{"hold","total_combinations","query":"resolve-hold"}`, which tells the reader which query returns the rest.
- `bays` — up to six `[mean potential, peak curl, peak entropy, crossed]` rows — is included only when the examples used under 150 bytes.

Persistence loops are not in the compact form. Assay 1 (Section 8.1) shows what that omission costs.

### 7.3 Full trace digest / DOM

Top-level keys emitted by `trace_json`:

| Key | Content |
| --- | --- |
| `format`, `kind`, `title`, `status`, `steps`, `dead_ends` | header |
| `bays` | per act: `id` (`act-N`), `label`, `steps`, `settled`, `potential_phi`, `curl_density`, `basin_fate_entropy`, `crossed_separatrix` |
| `active_step`, `step_fields` | per node: `node_id`, `state_id`, `potential_phi`, `curl_density`, `basin_fate_entropy`, `crossed_separatrix` (three decimals) |
| `transition_fields` | per state transition: `from`, `to`, `flux`, `curl_magnitude`, `harmonic`, `crossed_separatrix` |
| `diagnostics` | `keystones[{verdict,total_combinations,clauses[{alternatives}]}]`, `resurrection_hazards[{target,resurrected,nodes}]`, `hold_tie_breakers[{hold,total_combinations,clauses}]`; fixes are `{"pin":i}` or `{"edge":[a,b]}` |
| `beta1_loops` | up to six: `id` (`L1`…), `label`, `birth`, `death`, `persistence`, `essential`, `vertices` |
| `open_holds` | `id` (`H1`…), `node_id`, `title`, `outposts` |
| `counterfactual_spofs` | per outpost with an effect: `outpost`, `compartment`, `poisoned`, `collapsed`, `resurrected` |
| `ashby_phase` | `runs`, `qed`, `hold`, `quarantine`, `vortices`, `gravity_wells`, or null without an ensemble |
| `trace_diff` | with a baseline: `diverges_at`, `delta_steps` |

### 7.4 Repository digest

`digest_repo_focused_json` emits `format`, `kind: "repo"`, `name`, `commits_indexed`, `total_loc`, `top_modules` (eight largest: `name`, `loc`, `files`, `churn`, `touched_latest`), `extinct_lots`, `co_change_ghost_arches` (six: `a`, `b`, `co_commits`), `facade_reexports` (`from`, `via`, `targets`), and with `--focus` a `focused` object including per-file sizes, co-change peers, `intra_crate_uses` and `file_co_changes`. A file-level form (`digest_repo_file_json`) describes one file's rooms.

### 7.5 How much is confidential text

Supervising a run without reading its payloads is possible to the extent that the output carries structure only. The three levels differ:

- **Compact digest.** Integers, floats, booleans, status, and `state_id` strings. No titles, details, or outpost names. If producers choose opaque state IDs, this is free of payload text.
- **Full digest / DOM.** Adds `title`, bay labels, Hold titles, outpost names, and loop labels built from node titles. It never includes `detail` or `meta`.
- **Interrupts.** Include `loop_label` and `vertex_titles`, or the Hold's `title` and outpost names.

So a supervisor confined to the compact digest and the numeric queries (`counterfactual`, `keystones`, `resolve-hold`, `detect-cycles`) sees loops, crossings, cuts and repairs by index alone. A supervisor reading the DOM or the interrupt stream sees step titles. The module comments call all three "payload-free"; that description is accurate only for the first. Quarantine is represented structurally — rejected nodes drop out of the argumentation — and not as a dedicated "taint" field.

### 7.6 Streaming interrupts

`scry watch [--threshold P] [--sock PATH]` reads NDJSON from standard input or a Unix socket. Events are `meta`, `outpost`, `node` and `link`; an untyped object is classified by its keys. `LiveWatcher::ingest_line` appends to an in-memory `ProofStrand` and re-checks after every node or link.

- **Loop.** Any essential loop with persistence at or above the threshold (default 0.75) that has not fired before emits

```json
{"format":"scry-interrupt/1","action":"halt_and_pivot","reason":"beta1_cycle","step_index":2,
 "persistence":0.94,"loop_label":"β₁ (3v) a → b → c","vertices":[0,1,2],"vertex_titles":["a","b","c"]}
```

  (actual output for three nodes joined by a ring of `opposes` links).
- **Goal restatement.** If a node's normalized resulting goal equals a goal seen earlier, a backward `Supports` link is added. That creates a helix of persistence 0.78, just over the default threshold, so a restated goal trips the same interrupt.
- **Hold.** Each new open Hole emits `{"action":"pause_for_permit","reason":"open_hold","node_id",…,"title","outposts"}` once.

At end of input the watcher prints the full digest of what it saw. Two limits: the persistence computation is repeated in full on each event (the per-event cost grows with the trace, and the `<50 µs` in the module comment is unmeasured), and the watcher only *emits*. Halting the run is the consumer's job; Scry closes no loop by itself.

---

## 8. Empirical Evaluation

Everything in this section is quoted from `docs/benchmarks/topographic-assays.md`, which is generated by `bench/topographic_assays/run`. That report calls itself "an exploratory benchmark on fixtures and real Git histories." It was **not regenerated** for this monograph. The report pins Scry at `39d37ed`; the working tree described here has uncommitted changes on top of that commit.

### 8.1 Reproduction

```sh
# from the Scry root: rebuild the bridge, recompute everything, compare byte for byte
bench/topographic_assays/run --verify

bench/topographic_assays/run --model replay            # reuse recorded model output
bench/topographic_assays/run --model off --retime      # no model; re-measure timings
OLLAMA_MODEL=qwen3:4b bench/topographic_assays/run --model live
bench/topographic_assays/run --repo ~/Work/ripgrep --model replay
```

The runner builds `scry-core`'s `assays` example in release mode as a JSON Lines bridge, then runs Python through `uv` with `tiktoken==0.14.0`, `tree-sitter==0.27.0`, `tree-sitter-rust==0.24.2`. Requirements stated by the report: Cargo, Git, uv, `cl100k_base`, and both pinned histories (Scry itself and `~/Work/summonr` at `30aded7`). The published run used Linux x86-64 and Python 3.14. The receipt manifest's SHA-256 is `225cd0a3b284032e3f4fb60a3b4da2d05b2e2e1201c216219dd108349857ad37`. Regeneration overwrites the report and receipts.

Solver timings in Sections 3.5 and 4.4 come from a different harness:

```sh
cargo run --release -p scry-core --example pressure -- /tmp/scry-trial
cargo test -p scry-core --test terrain review_three_permutation -- --nocapture
```

### 8.2 Assay 1 — trace root cause and resurrection

**Setup.** Seed 723; 36 single-fault traces of 20–79 steps, nine in each of four classes: retry (an exact state repeated), taint chain (external source read through to an `abstain_if` guard), deadlock (a Hold waiting on a directed ring of voters), and lease (a revocable evidence outpost anchoring an attacker that blocks a write). Only the lease class is positive for write resurrection. Four cases adapt the Raft, Siege, constellation-paradox and Kant fixtures; the other 32 are seeded. Ground truth comes from construction.

**Views.** *raw*: every span as sorted compact JSON Lines. *tail*: the last 1,024 tokens. *compact*: the stock compact digest. *focused*: an additional projection of `scry-dom/1` keeping three persistence loops, Holds, six hazards, typed state IDs and sixteen transitions.

**Fixed decoders** (schema-specific recovery programs, not information bounds):

| View | Root EM | Cycle F1 | Revival recall | Revival accuracy | Joint EM | Total tokens | Mean tokens | Max | Bits/token | Build ms | Decode ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| raw | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 71637 | 1989.9 | 3424 | 0.000754 | 0.0638 | 0.0316 |
| tail | 52.8% | 69.4% | 44.4% | 86.1% | 52.8% | 36532 | 1014.8 | 1024 | 0.000792 | 0.3881 | 0.0244 |
| compact | 50.0% | 57.9% | 100.0% | 100.0% | 50.0% | 6456 | 179.3 | 206 | 0.008364 | 0.1960 | 0.0031 |
| focused | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 4769 | 132.5 | 353 | 0.011323 | 0.3275 | 0.0024 |

**Complete tuples recovered out of nine, by fault class:**

| View | Decoder | Retry | Taint | Deadlock | Lease |
| --- | --- | --- | --- | --- | --- |
| raw | oracle | 9 | 9 | 9 | 9 |
| raw | model | 0 | 0 | 0 | 0 |
| tail | oracle | 4 | 4 | 7 | 4 |
| tail | model | 0 | 0 | 0 | 0 |
| compact | oracle | 0 | 0 | 9 | 9 |
| compact | model | 0 | 0 | 0 | 0 |
| focused | oracle | 9 | 9 | 9 | 9 |
| focused | model | 0 | 0 | 0 | 0 |

**A small local model** (`granite3.3:2b`, temperature 0, seed 723, 8,192-token context, at most 128 generated tokens, one JSON schema and one prompt for all views):

| View | Root EM | Cycle F1 | Revival recall | Revival accuracy | Joint EM | Invalid | Input tokens | Median ms | Total s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| raw | 0.0% | 11.2% | 66.7% | 19.4% | 0.0% | 18 | 95297 | 973.9 | 32.30 |
| tail | 5.6% | 11.2% | 100.0% | 27.8% | 0.0% | 2 | 52006 | 798.4 | 25.21 |
| compact | 13.9% | 57.9% | 100.0% | 75.0% | 0.0% | 0 | 13528 | 191.0 | 7.43 |
| focused | 41.7% | 43.2% | 100.0% | 55.6% | 0.0% | 0 | 12055 | 187.0 | 7.61 |

**Reading.**

- The raw log contains everything: a program that knows what to look for recovers all 36 answers from it. The digest's value is not information the log lacks.
- The focused projection keeps full recoverability at one-fifteenth of the tokens. The stock compact digest does not: it recovers deadlocks and leases completely and **no** retry or taint case, because it omits persistence vertices and most state IDs.
- With the 2B model, structured views cut invalid replies from 18 to 0 and raise root accuracy from 0% to 41.7% and cycle F1 from 11.2% to 57.9%. Joint exact match is **0% for every view**: this model never produced a fully correct answer from any representation.

### 8.3 Assay 2 — rolling co-change prediction

**Setup.** First-parent history in order at pinned heads. Warm up on the first 70% of commits; score the first 40 eligible later commits (3–15 touched paths, at least one pre-existing seed). The seed is the touched path with the smallest SHA-256 of parent hash plus path. Predictors see only the parent tree and strictly earlier events; each returns five peers. Renames are folded after scoring. *Hidden* targets are those with no detected direct static adjacency to the seed (tree-sitter `use`/`mod` resolution, symmetric and approximate).

**Methods.** *hop*: static neighbours. *pagerank*: 24-step personalized PageRank, restart 0.15. *churn*: most-touched files. *pairs*: co-touch counts. *ghost*: co-touch counts among hidden peers only. *geometry*: $0.4$ for sharing a Voronoi edge plus $0.25/(1+10\,|\Delta v_2|)$. *scry*: geometry plus $\ln(1+\text{ghost})$. The report states that the last is "an experimental combination of core primitives, not the production CLI ranking."

**summonr** — 288 first-parent commits, 201 warm-up, 53 eligible, 40 evaluated, 128 rename events, 20 unseen target paths:

| Method | Hits | P@5 | R@5 | F1 | Hidden hits | Hidden R@5 | Mean tokens |
| --- | --- | --- | --- | --- | --- | --- | --- |
| hop | 17 | 8.5% | 5.6% | 6.8% | 0/277 | 0.0% | 26.8 |
| pagerank | 22 | 11.0% | 7.3% | 8.7% | 5/277 | 1.8% | 33.3 |
| churn | 39 | 19.5% | 12.9% | 15.5% | 33/277 | 11.9% | 38.1 |
| pairs | 35 | 17.5% | 11.6% | 13.9% | 30/277 | 10.8% | 39.9 |
| ghost | 31 | 15.5% | 10.2% | 12.3% | 31/277 | 11.2% | 37.5 |
| geometry | 18 | 9.0% | 5.9% | 7.2% | 14/277 | 5.1% | 54.4 |
| scry | 40 | 20.0% | 13.2% | 15.9% | 36/277 | 13.0% | 102.7 |

**scry** — 45 first-parent commits, 31 warm-up, 9 eligible, 9 evaluated, 0 renames, 6 unseen target paths:

| Method | Hits | P@5 | R@5 | F1 | Hidden hits | Hidden R@5 | Mean tokens |
| --- | --- | --- | --- | --- | --- | --- | --- |
| hop | 8 | 17.8% | 25.8% | 21.1% | 0/16 | 0.0% | 48.6 |
| pagerank | 10 | 22.2% | 32.3% | 26.3% | 1/16 | 6.2% | 52.6 |
| churn | 16 | 35.6% | 51.6% | 42.1% | 6/16 | 37.5% | 51.0 |
| pairs | 15 | 33.3% | 48.4% | 39.5% | 6/16 | 37.5% | 48.8 |
| ghost | 7 | 15.6% | 22.6% | 18.4% | 7/16 | 43.8% | 41.1 |
| geometry | 7 | 15.6% | 22.6% | 18.4% | 1/16 | 6.2% | 54.0 |
| scry | 10 | 22.2% | 32.3% | 26.3% | 7/16 | 43.8% | 101.6 |

**Reading.**

- Static structure alone finds no hidden co-changes, as it must: hop scores 0 of 277 and 0 of 16.
- History finds them. On summonr the combined scorer is best by one hit over **plain churn** (40 vs. 39; F1 15.9% vs. 15.5%) at 2.7 times the tokens. On Scry's own history churn wins outright (F1 42.1% vs. 26.3%), with nine evaluated commits.
- The geometric term alone is at or below the static baselines on both repositories. The combined scorer's advantage, where it has one, comes from the ghost count.
- The supported conclusion is narrow: *co-change history predicts co-change, including across pairs with no static edge.* These data do not show that the spectral-plus-Voronoi layout adds predictive power beyond the counts it is built from.

### 8.4 Assay 3 — separatrix lead time

**Setup.** Seed 903; 100 synthetic runs cycling Qed, Hold, Quarantine. The first 70 fit the Hodge field; 30 are held out, ten per fate. Lengths are 24–42, 32–50 and 13–24 steps. A shared intake of 8–15 steps precedes six repeating workflow states; the fate's own route is chosen with probability 0.8; three-vote loops occur with probability 0.16, 0.92 and 0.28. Each step costs 2–8 mana. The fit yields 33 states and 7 crossing edges.

**Alarms.** *ceiling*: halt at 30 steps or 150 mana. *ridge*: halt on traversing a training transition that straddles entropy 0.55. *persistence*: halt when a prefix's loop persistence exceeds 0.75. *combined*: ridge, then persistence above 0.75 within three steps. No alarm reads a held-out outcome; each fires at most once, before the terminal step.

| Alarm | Outcome | Runs | Caught | Mean steps saved | Mean mana saved | Qed false halts |
| --- | --- | --- | --- | --- | --- | --- |
| ceiling | all failures | 20 | 10 | 5.85 | 26.95 | 70.0% |
| ceiling | held | 10 | 10 | 11.70 | 53.90 | — |
| ceiling | quarantined | 10 | 0 | 0.00 | 0.00 | — |
| ridge | all failures | 20 | 10 | 13.90 | 66.65 | 10.0% |
| ridge | held | 10 | 10 | 27.80 | 133.30 | — |
| ridge | quarantined | 10 | 0 | 0.00 | 0.00 | — |
| persistence | all failures | 20 | 11 | 11.70 | 55.75 | 20.0% |
| persistence | held | 10 | 9 | 22.70 | 107.70 | — |
| persistence | quarantined | 10 | 2 | 0.70 | 3.80 | — |
| combined | all failures | 20 | 9 | 11.35 | 53.85 | 0.0% |
| combined | held | 10 | 9 | 22.70 | 107.70 | — |
| combined | quarantined | 10 | 0 | 0.00 | 0.00 | — |

**Reading.**

- Against a fixed budget, the ridge alarm catches the same ten held runs 2.4 times earlier (27.8 vs. 11.7 steps saved) while wrongly halting one successful run in ten instead of seven.
- Requiring a persistent loop soon after the crossing removes false halts entirely, at the cost of one held run.
- **Quarantined runs are essentially invisible** to every alarm (2 of 10 at best, saving under one step). They are short and end before any signal forms.
- Savings assume an immediate halt at no cost and ignore work lost on false halts.

### 8.5 Threats to validity

**Construct.**

- Assay 1's faults are injected into fixtures; they are "controlled fixture adaptations and injections, not production incidents." The decoders are hand-written for a known schema, so "100%" means *recoverable by a program that knows the encoding*, not *understood by an agent*.
- The compact decoder's lease recovery "relies on the corpus having only one revocable outpost."
- Bits per token is a plug-in mutual-information estimate between fault class and a four-valued answer shape that merges retries with deadlocks; it is biased at $n=36$ and says nothing about semantic content.
- In Assay 2, "hidden" means no *detected* adjacency. Macros, re-exports, aliases, nested modules and non-Rust imports are missed, so some hidden pairs are statically related.
- Assay 3's generator conditions route and loop probability on the outcome. The report says so: "These outcome-conditioned synthetic distributions intentionally embed signal. They do not establish real-world prediction."

**Internal.**

- The Assay 2 scorer is a benchmark-only combination, not what the CLI ranks by. Filename locality (Hilbert seeding is by name) and disconnected spectra can confound the geometric term.
- Timing columns are medians of seven warm in-process runs including bridge IPC and are replayed separately from the deterministic scores.
- Model outputs are replayed from a cassette keyed by model digest and request hash; live inference can differ.
- The persistence scores for directed cycles are constants (Section 2.4). The 0.75 threshold in Assay 3 therefore selects *kinds* of loop, and its numeric value carries less meaning than it appears to.

**External.**

- One model family at 2B parameters, one prompt, one schema, a 128-token output cap. The report: "single-model results on a known schema, not blind agent trials."
- Two repositories by the same author, both Rust, one with nine evaluated commits. The optional third (ripgrep) was absent from the published run. "Overlapping histories and small samples preclude significance claims."
- No human-subject evaluation of the viewer exists. The perceptual choices in Section 6 follow the literature summarized in `docs/research-architecture.md` and `docs/research-dimensions.md`; their effect in this tool is untested.

**Gaps in the evaluation itself.**

- No measurement of frame rate, of the homology routine, or of a single counterfactual query.
- No comparison against screenshot-plus-vision input, although that contrast motivates the design.
- No test of the label rails' zero-crossing property, and no convergence check on the spectral embedding.

---

## 9. Summary of what is established

1. **One structure, two projections** is real and enforced by code sharing: the viewer and every headless command read the same `ProofStrand`, the same Hodge field and the same circuit.
2. **The Hodge field is layout-invariant** and cheap: under 2 ms for 256 runs and 38,000 steps, unchanged under node, link and run permutation.
3. **Inverse repair synthesis factors independent disputes**, holding the audit under 0.2 ms where enumeration exceeded twelve seconds.
4. **A 130–290-token structural view can preserve what a 2,000-token log contains** for the four fault classes tested — when it includes loop vertices and state IDs. The stock compact digest omits them and loses half the cases.
5. **Entropy-ridge crossings give earlier warning than a fixed budget** on a synthetic ensemble built to contain that signal.
6. **Co-change history predicts co-change across statically unrelated files;** the layout geometry has not been shown to add to that.

Items in the fidelity ledger marked as unimplemented or unmeasured are the honest boundary of the system today.
