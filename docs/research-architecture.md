# Architectural and Perceptual Foundations for a 3D/4D Systems and Trace Visualization Engine in Rust and GPUI

*Saved from Gemini Deep Research synthesis for `scry`.*

---

Building a high-density 3D/4D inspection engine in Rust and GPUI for 100k–500k+ LOC codebases and thousand-step autonomous agent execution traces requires discarding two common failure modes: unconstrained 2D/3D force-directed node-link graphs, which fail to converge and collapse into unreadable hairballs past a few hundred vertices, and static perspective 3D displays, which degrade spatial memory retrieval, introduce perspective foreshortening, and impose severe occlusion costs. Controlled psychophysical experiments demonstrate that 3D views expand comprehensible network size by 2.2× to 10× over 2D for topological path-tracing—provided the engine supplies kinetic depth cues (continuous motion parallax or user orbiting), hemispherical ambient occlusion with depth-jump silhouette halos, shaded 3D tube geometry, and linked 2D orthographic reference planes (ExoVis). Conversely, typography must never be tilted onto 3D perspective surfaces; labels must remain screen-aligned via non-overlapping boundary rails or particle-based leader lines so zero critical state is hidden behind hover tooltips.

Across the temporal fourth dimension, controlled experiments demonstrate that animated playback is 60%–76% faster for high-level presentation yet 51%–82% slower and less accurate than static small multiples or overlaid trend traces during analytical tasks. Consequently, your engine should treat 4D history not as a passive movie player, but as an interactive Space-Time Cube (STC) supporting algebraic slicing, flattening, and multiscale side-by-side trajectory diffing via translucent ghost baselines and explicit correspondence bridges, paired with ultra-compact 6–12 px two-band mirrored horizon strips.

At the rendering layer, upstream GPUI excels as a hybrid immediate/retained 2D UI shell (Scene) backed by CPU-rasterized sprite glyph atlases, but continuous font-size scaling across 3D depth levels severely thrashes standard glyph caches, and upstream GPUI lacks a cross-platform zero-copy 3D viewport primitive. Sustaining high-refresh real-time frame rates (60+ FPS) at 100,000+ nodes requires compositing a shared-device wgpu or direct Metal render target (IOSurface / GpuTextureHandle) that pairs GPU-instanced Multi-Channel Signed Distance Field (MTSDF) character-cell grids for dense monospaced glyphs with Eric Lengyel's Slug GPU Bézier outline algorithm—whose patent was dedicated to the public domain in March 2026—for pixel-accurate vector paths and world-space callouts under arbitrary projective transforms.

## 1. Spatial Folding and Physical Metaphors for Scale

### Hierarchical Edge Bundling and GPU Field Advection
Generic force-directed layouts merge hierarchical inclusion edges $E_I$ and cross-cutting adjacency edges $E_A$ into a uniform spring network, creating dense edge crossings at modest scale. Danny Holten's Hierarchical Edge Bundles (HEB) (IEEE TVCG / InfoVis 2006) decouples structural containment $T = (V, E_I)$ (directory, crate, or compartment hierarchy) from relational calls $G = (V, E_A)$ (imports, RPCs, or capability grants). For any adjacency relation from $P_0$ to $P_{N-1}$, the tree path along $T$ via their Least Common Ancestor $LCA(P_0, P_{N-1})$ forms the control polygon $P_0, P_1, \dots, P_{N-1}$ of an open uniform cubic B-spline (order 4, degree 3, automatically reduced to degree 2 or 1 when $N = 3$ or $2$). Removing the exact $LCA$ vertex from the control polygon prevents sibling-to-sibling dependencies from bowing unnecessarily toward their shared parent. Bundling tightness is governed continuously by $\beta \in [0, 1]$, straightening control points toward the Euclidean line connecting $P_0$ and $P_{N-1}$:

$$P'_i = \beta \cdot P_i + (1 - \beta)\left(P_0 + \frac{i}{N - 1}(P_{N-1} - P_0)\right), \quad i \in \{0, \dots, N - 1\}$$

When rendering directional call gradients (e.g., green caller to red callee), standard alpha blending obscures isolated reverse-direction calls inside thick trunks; Holten, Cornelissen, and van Wijk (2007) resolve this with per-channel minimum blending (`EXT_blend_minmax`), a commutative GPU blend mode that guarantees draw-order independence while making a single contrarian call stand out sharply inside a bundle.

Caserta, Zendra, and Bodenes (VISSOFT 2011) adapted HEB into 3D by laying software artifacts out on a 2D city ground plane and elevating the bundled B-spline control polygons into the third dimension above the buildings. To scale arbitrary bundling past 1M polyline sample sites in real time, CUBu (van der Zwan, Codreanu, Telea) relocates Kernel Density Estimation onto the GPU, isolating density splatting into separate texture planes per authority compartment so unauthorized cross-boundary flows never blend into routine internal bundles.

### Cone Trees and Munzner's H3 Hyperbolic Space
Robertson, Mackinlay, and Card's Cone Trees (SIGCHI 1991) crowd in wide hierarchies because Euclidean circumferences grow only linearly with radius. Tamara Munzner's H3 (IEEE InfoVis 1997) embeds a spanning tree into 3D hyperbolic space inside the Beltrami-Klein unit ball (where hyperbolic geodesics map to straight Euclidean chords), packing child discs onto parental hemispheres in two deterministic passes and running a time-budgeted BFS draw loop (`ActionQueue` / `DrawnQueue`) that culls projections below 1 px.

### Cushion Treemaps, Power-Diagram Voronoi Treemaps, and CodeCity
- **Cushion Treemaps** (van Wijk & van de Wetering, 1999): recursive parabolic shading ridges convey hierarchy without border clutter.
- **Power-Diagram Voronoi Treemaps** (Balzer et al., 2005; Nocaj & Brandes, CGF 2012): $O(n \log n)$ expected time via 3D convex hull, `<1%` area error, deterministic Hilbert-curve initialization locks cell neighborhoods stably across git commits.
- **CodeCity** (Wettel & Lanza, ICSE 2008/2011): 2.5D nested district platforms (nesting depth) + buildings (height = methods, footprint = attributes), deliberately omitting fine internals at macro scale.

### Biological and Physical Folding Metaphors
- **Richardson Ribbon Taxonomy** (1981): $\alpha$-helices (iterative/recursive loops), flat directional $\beta$-strands (public trait interfaces / capability gates), thin ropes (turns/loops). Conserved boilerplate buries inward into an ambient-occluded core; reactive anomalies/taint sinks/LLM fallbacks fold outward onto the lit exterior shell.
- **QuteMol** (Tarini, Cignoni, Montani, IEEE TVCG 2006 / VIS 2021 Test of Time): 2D view-plane procedural quad impostors with analytic fragment normals/depth, hemispherical ambient occlusion darkening buried crevices, and order-independent $\Delta z$ depth-jump silhouette halos.
- **Catenary Tension/Slack** (Ashby + Holten): taut horizontal cords ($s \to 0$) for synchronous blocking calls / hard capability pacts; deeply sagging slack cords ($s \gg 0$) for async queues / buffered findings / fallback branches.

## 2. 4D Visualization: 3D Structure Plus Time

### Space-Time Cubes (STC) & Bach-Dragicevic Operator Taxonomy (EuroVis 2014 / CGF 2016)
- **Time Cutting**: planar slice at $t = t_0$ (instantaneous 2.5D snapshot).
- **Space Cutting**: vertical curved slice unwrapped flat (agent's multi-file causal trajectory).
- **Colored Time Flattening**: long-exposure collapse onto 2D Voronoi floor preserving causal age.
- **Time Juxtaposing**: small-multiples matrix across releases or retry attempts.
- **4D Hyperplane Slicing**: sloped cut showing upstream trigger at $t_1$ adjacent to downstream side-effect at $t_2$.

### Animated Transitions vs. Small Multiples and Horizon Graphs
- Robertson et al. (InfoVis 2008): animation is 60%–76% faster for presentation, but **51%–82% slower and less accurate** than static small multiples or overlaid traces for analysis ("Eyes Beat Memory").
- Heer, Kong, & Agrawala (CHI 2009): **2-band mirrored Horizon Graphs** at **6–12 px** height equal or outperform standard line charts; pair with interactive baseline adjustment and a 1 px pre-attentive breach dot on threshold spikes.

### Log-Scale Afterlife/Decay in Oklch & Zero-Reflow Evolution
$$L(\Delta t) = L_{\text{floor}} + \frac{L_{\text{peak}} - L_{\text{floor}}}{1 + \kappa \ln(1 + \Delta t / \tau_0)}, \quad C(\Delta t) = C_{\text{peak}} \cdot \left(1 + \kappa \ln(1 + \Delta t / \tau_0)\right)^{-\gamma}$$
Compresses 4 orders of temporal age ($\Delta t = 0 \dots 10{,}000$) into one legible range. Combine **EvoStreets** / **Hilbert-seeded Voronoi** floor (zero reflow on commit scrub; deleted files stay as darkened disused lots) with Code Maat hotspot extrusion.

### Side-by-Side 3D Trajectory Comparison (Gleicher et al. 2011; TraceDiff, ICPC 2013)
- Render reference baseline as a low-chroma dashed wireframe (**Ghost Baseline**) and candidate as a solid shaded tube; collapse identical prefixes into a muted spine.
- Branch outward in high-chroma at divergence and span translucent **TraceDiff divergence bridges** linking resynchronization checkpoints.
- **Co-change vs. static-import discrepancy arching**: pairs of modules that co-mutate in git despite zero static import edges rendered as pulsing dashed ghost-arches.

## 3. Semantic Filtering, Focus+Context, and "Scanner" Interactions
- **Sarkar & Brown Graphical Fisheye (CHI 1992)**: radial focus warp + Visual Worth ($VW$) priority sort (resample long edges before warping).
- **ExplorViz** (VISSOFT 2013) + **Ashby Homomorphisms**: progressive semantic unboxing where zoomed-out tiers formally lump micro-states/cycles.
- **3D Magic Lenses** (Viega et al., UIST 1996; Tominski et al., CGF 2017): $(\sigma, \lambda, \bowtie)$ volumetric containment lens $B_c(c, r)$ with Fresnel rim shading + surface decal patch $P_c$.
- **World-Space "Odradek" Discovery Scanner**: reconstruct `PixelWorldPosition` from depth buffer (camera-invariant!), compute `d = length(PixelWorldPosition - PingWorldPosition)`, Sobel edge-detect `floor(d / LineInterval)` for crisp 1 px iso-distance rings, and mask against a GPU predicate bitfield so 95% of benign geometry stays dark monochrome while $\le 1\%$ anomaly targets ignite persistent beacons (VSM System 3* audit pulses + algedonic beams).

## 4. Perceptual Science and Anti-Patterns in 3D InfoVis
- **Cockburn & McKenzie (CHI 2001/2002)**: static monocular 3D gives zero spatial memory gain over 2D and hurts retrieval speed.
- **Ware & Franck (TOG 1996) / Ware & Mitchell (APGV 2005)**: kinetic depth (2.2×) + stereo (3.0×) + shaded 3D tubes (10×, up to 1,000 nodes at <10% error).
- **Tory et al. (TVCG 2006)**: **ExoVis** (central 3D view + linked 2D orthographic wall projections) matches or beats pure 2D and pure 3D.
- **Pre-Attentive Oklch Dark Discipline** (Healey & Enns 2012; Ottosson 2020; Oklch+ 2026): hold 95% of neutral surfaces at $L \in [0.13, 0.28], C \le 0.02$; reserve $L \ge 0.72, C \ge 0.15$ strictly for single-channel semantic alerts (<200 ms pop-out).
- **Reduced Motion**: never degrade to flat ambiguous 3D — compensate with $\Delta z$ silhouette halos, ambient occlusion, ExoVis drop-lines, instant elevation cuts, and static iso-distance contour rings.
- **Zero Hover-Only Data**: Top-$K$ $VW$ screen-aligned plaques + non-overlapping **Boundary Labeling** viewport margin rails (Bekos / Čadík) + pinned GPUI side docks.

## 5. Underrepresented and Cutting-Edge Frontiers
- **TDA Mapper & Persistent Homology ($\beta_0, \beta_1, \beta_2$)**: streaming $\beta_1$ persistence diagram catches multi-turn semantic agent retry loops rising off the diagonal.
- **Space-Filling Curves**: Hilbert curves + **Cantor.dust** 3-tuple phase cubes + **GosperMap** organic fractal continent coastlines.
- **GPU Rendering in Rust + GPUI**: zero-copy shared-device `wgpu`/Metal render target (`GpuTextureHandle` / `IOSurface`) + **MTSDF** single-atlas instanced character cells + public-domain **Slug** GPU Bézier outlines (US Patent 10,373,352 dedicated to public domain March 2026).
- **Live Execution Overlays**: **SynchroVis** (static class footprints + runtime instance floors + thread call arrows; 22% faster, 43% higher correctness) + **ExplorViz** aggregated flux pipes with live time-shift ring buffer.

## Four Concrete Engine Signatures
1. **The Crystallization / Vitrification Terrain**: Hilbert-seeded Power-Diagram Voronoi floor where stochastic LLM steps protrude as bright helical coils and deterministic code forms dark ambient-occluded basalt tiles — watching hot coils cool and vitrify into basalt as rituals crystallize.
2. **Capability Airlock Walls & Findings-Buffer Silos**: Raised Voronoi/Gosper compartment walls pierced by directional $\beta$-ribbon capability ports; `hold: true` petitions halt as glowing amber airlock pillars on the wall projecting onto Boundary Labeling rails.
3. **Linked Betti-1 Persistence Loop Brusher**: Corner GPUI 2D Persistence Diagram monitoring active agent state embeddings; clicking a high-persistence $\beta_1$ loop marker fires a world-space Odradek Sobel scan lighting up the exact cycle + TraceDiff divergence bridges.
4. **Zero-Tilt Hybrid ExoVis Cockpit**: Central 3D/4D Space-Time Cube framed seamlessly by native GPUI 2D orthographic ExoVis rails — left/right Boundary-Labeled Callout Rails + bottom 6–12 px 2-Band Mirrored Horizon Rail.


---

## Implementation Follow-Up Spec (Rust + `wgpu` + GPUI)

### 1. Power-Diagram Voronoi Treemaps with Hilbert Seeding (`<5 ms` in Pure Rust)
- **Seeding (Hahn et al. 2014):** Map canonical path bytes to $u_i \in (0, 1)$, pass through an order-8 ($256 \times 256$) Hilbert curve $H(u_i) \in [0, 1]^2$, affine-scale into parent polygon $\mathcal{P}$'s inscribed box $\mathbf{c}_{\mathcal{P}} + 0.85 R_{\text{in}}(2 H(u_i) - \mathbf{1})$. Warm-start across git commits ($t-1 \to t$) with affine barycentric transfer and $0.5 w_i^{(t-1)}$.
- **Half-Plane Power-Cell Construction:** Expand $\|\mathbf{x}-\mathbf{s}_i\|^2 - w_i \le \|\mathbf{x}-\mathbf{s}_j\|^2 - w_j$ to $\mathbf{n}_{ij} \cdot \mathbf{x} \le b_{ij}$ with $\mathbf{n}_{ij} = \mathbf{s}_j - \mathbf{s}_i$ and $b_{ij} = (\|\mathbf{s}_j\|^2 - \|\mathbf{s}_i\|^2 + w_i - w_j)/2$. Sort $j \neq i$ by ascending power distance and prune when $d_{ij} = (b_{ij} - \mathbf{n}_{ij}\cdot\mathbf{s}_i)/\|\mathbf{n}_{ij}\| > r_{\max}$ (~85% early skip). Clip with Sutherland–Hodgman.
- **Weight & Position Adaptation (Nocaj & Brandes 2012 + Hahn 2014):**
  1. Move $\mathbf{s}_i \leftarrow \mathbf{c}_i$ if $A_i > \varepsilon$.
  2. Damped radius update ($\rho = 0.35$, halved after iter 45): $f_i = \operatorname{clamp}(A_{\text{target}, i} / \max(A_i, \varepsilon), 1-\rho, 1+\rho)$, $r_i^{\text{raw}} = \sqrt{\max(w_i, \varepsilon)} \cdot f_i$.
  3. Non-encirclement clamp ($\gamma = 0.97$): $w_i^{\text{new}} = \max(\varepsilon, \min(r_i^{\text{raw}}, \gamma d_{\min, i})^2)$.
  4. Stop when $E_{\text{area}} = \frac{1}{2A(\mathcal{P})}\sum |A_i - A_{\text{target}, i}| < 0.005$ and $\max_i |A_i - A_{\text{target}, i}|/A_{\text{target}, i} < 0.01$ (or `iter == 65`).

### 2. Streaming $\beta_1$ Loop Persistence & STC Cycle Extraction (`<2 ms` at $N=10{,}000$)
- **Sparse 2-Skeleton Filtration:**
  - Causal spine edges $(t-1, t)$ at weight $0$.
  - $k=12$ nearest prior state-return edges $(u, t)$ up to $\varepsilon_{\max} = 0.45$ weighted by $d_S(u, t)$.
  - 3-clique flag triangles $(u, v, w)$ weighted by $\max(f(u,v), f(v,w), f(u,w), \lambda_{\text{span}} \phi(u,v,w))$ with $\phi = \ln(1 + \max-\min)/\ln(1 + W)$ and $\lambda_{\text{span}} = 0.35$.
- **Kruskal Spanning Forest + Twist $\partial_2$ Reduction:** Union-Find partitions edges into $\beta_0$-destroying tree edges $T$ and positive $\beta_1$ creator edges $E \setminus T$. Reduce sparse $\mathbb{Z}_2$ triangle columns over $E \setminus T$ only; final pivot `i` emits `(birth = f(e_i), death = f(sigma_j), creator_edge = e_i)`.
- **Click-to-Loop Extraction:** Walk `tree_parent` / `tree_depth` in Kruskal forest $T$ from `u` and `v` to `LCA_T(u, v)` in $O(\text{loop\_len})$ to get the exact homologous vertex ring in the 3D Space-Time Cube.

### 3. Zero-Copy `wgpu` Seam in `gpui_wgpu` + Temporally Stable Boundary Labeling
- **Zero-Copy 3D Seam:** Patch `WgpuAtlas::upsert_external_view` (~35 LOC) to register an offscreen `Bgra8Unorm` `TextureView` rendered on GPUI's own `(Arc<wgpu::Device>, Arc<wgpu::Queue>)` with a `Depth32Float` reversed-Z target for QuteMol `@builtin(frag_depth)` + world-space Odradek Sobel post-pass; paint via `window.paint_polychrome_sprite` in standard `DrawOrder`.
- **Temporally Stable Boundary Labeling (4 stages):**
  1. Schmitt-trigger left/right partition with deadband $\delta_x = 0.08 W$.
  2. Visual-Worth top-$K$ admission with $+15\%$ incumbent hysteresis bonus.
  3. Geometry-aware hysteretic bubble pass ($\varepsilon_y = 8\text{ px}$, swap early only if `segments_intersect`).
  4. $O(m)$ PAVA Isotonic Regression on $y_k^* = (y_k^{(t)} + 3 Y_k^{(t-1)})/4$ clamped to $[h_{\text{slot}}/2, H - h_{\text{slot}}/2]$, followed by a guaranteed-terminating crossing sweep preserving monotonic slot positions.
