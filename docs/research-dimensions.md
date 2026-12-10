# Perceptual and Mathematical Limits of High-Dimensional Visualization in Interactive 3D+Time Engines

*(Saved from Gemini Deep Research session for `scry` architecture reference.)*

- **Pre-attentive ceiling:** 1 unique feature in 2D (<250 ms), 2 in parallel across distinct stereo 3D depth planes or Boolean subsetting.
- **Executive & VSTM ceilings:** Quaternary relations (4 interacting variables max, Halford et al. 2005); VSTM $I \times N = C$ (4.4 simple colored marks down to 1.6 complex 3D shaded objects, Alvarez & Cavanagh 2004).
- **Practical simultaneous ceiling:** 6–8 concurrent dimensions (9–10 only as a nearly decomposable hierarchy).
- **Recommended spatial scaffolds:** **PaCMAP** (local + global preservation) and **TDA Mapper** (1-skeleton nerve graph tailored directly to character-cell glyphs + GPU vector splines, exposing cores, $\beta_1$ loops, and flares).
- **Key psychophysical findings:**
  - **Filled glyph backplates + isoluminant hues ($\Delta E \ge 10\text{–}12$)** prevent small-field tritanopia and chromostereopsis.
  - **Vertical (Y) axis** holds highest precision across 3D depths (3.33% MAE vs. 9.41% far horizontal).
  - **Damped screen-space billboard sizing + Stevens' inverse power law ($N = 0.70$)** prevents `1/Z` perspective from corrupting data size.
  - **Luminance patina** (`Rank 1 JND` near white) encodes freshness/data age; disable atmospheric 3D depth fog so Z-depth never mimics staleness.
  - **Holten B-spline bundling ($\beta \approx 0.80\text{–}0.85$)** + **line width** (highest JND among line attributes) + **max-biased sketchiness / dashing** for uncertainty/errors.
  - **Fixed-length laminar edge particles** encode latency/throughput/flow orthogonally with color & width (replaces viewpoint-confounded gravity/catenary sag).
  - **Frozen 3D skeleton + 3D containment lens / scan pulse** preserves Misue's mental map ($\Delta \text{pos} = 0$) for inspecting $D_{10}\dots D_{1000}$.
  - **3 Hz, 0.5°-amplitude transient oscillation (<5s)** for peripheral alerts (~0% miss rate, avoids high-cost banner blindness).
- **Three Runtime Invariants:**
  1. **Quaternary Query Invariant** (no single decision requires integrating >4 variables).
  2. **One-Way Masking Hierarchy** (mute background context; never bury fine glyph/texture beneath unqueried luminance/hue noise).
  3. **Time-Slice Structural Motion Away from Data Motion** (freeze spatial projection during data playback/scanning; pause data animation during staged 3D camera rotations).

---

## Follow-up Implementation Spec (TDA Mapper, Hybrid Camera, OKLCH Keycap Patina)

### 1. TDA Mapper for 100k+ LOC Codebases & Traces
- **2D Bivariate Lens ($f: X \to \mathbb{R}^2$):**
  - **X = Normalized Fiedler Vector ($v_2$)** of $L = I - D^{-1/2} A D^{-1/2}$ (sign-locked across commits via $\text{sign}(v_2(t) \cdot v_2(t-1)) > 0$).
  - **Y = Condensation DAG Topological Depth** (Tarjan SCC -> longest-path depth `0.0` leaves to `1.0` clients/UI).
  - **Never put Git Churn or Eccentricity in $f$**; keep churn on Dim 5 (Luminance Patina).
- **Preimage Clustering:** Leiden/Louvain modularity with TF-IDF hub down-weighting ($w_{uv} \propto 1/\log(\deg(v)+2)$) on discrete AST/dependency graphs; HDBSCAN with promoted noise singletons on embedded execution traces.
- **Temporal Anchoring:** Jaccard cluster matching + inter-slice temporal springs ($\alpha_{\text{pin}} = 0.95$ for unchanged crates $J > 0.85$).

### 2. Hybrid Camera + 3-Tier Hysteretic Semantic LOD
- **Default:** Exocentric Turntable Orbit (`Roll = 0°`, floor drop-shadows at `Y = 0`).
- **Primary Traversal:** Click / fuzzy-finder **van Wijk & Nuij POI Logarithmic Focus-Fly** (450–650ms parabolic arc).
- **Power-User WASD:** Distance-field speed scaling $v(x) = \text{clamp}(c \cdot d_{\text{nearest}}(x), v_{\min}, v_{\max})$ + soft bounding-sphere tether (`2.5×`).
- **3-Tier Hysteretic LOD (15% hysteresis on screen-space radius $r_{\text{px}}$):**
  - **LOD 0 ($r_{\text{px}} < 18$):** Julesz texton (`■ ◆ ● ▲ ✚`) on opaque backplate + Holten B-splines ($\beta = 0.85$), zero multi-char labels.
  - **LOD 1 ($18 \le r_{\text{px}} < 90$):** Module/file subgraph + top-$k$ pill badges with collision culling.
  - **LOD 2 ($r_{\text{px}} \ge 90$ or focused):** Full signature / Lean goal-state card + taut splines ($\beta \to 0.25$).

### 3. Isoluminant Dark-Mode Palette (`#090b09`, OKLCH `L = 0.720`) & Lit-Keycap Patina
- **H1 Core / Goal:** `#EA8079` (25°, coral-vermilion)
- **H2 Mutating / IO / Tactic:** `#CF9540` (72°, amber-gold)
- **H3 Verified / Pure / Lemma:** `#4CB872` (148°, emerald)
- **H4 Async / Network / External:** `#1AB5C4` (202°, cyan-teal)
- **H5 Types / Schema / Invariant:** `#5BA4F2` (242°, cerulean-azure)
- **H6 Macro / Meta / AI Agent:** `#CA85EB` (312°, bichromatic orchid)
- **Opaque backplate (`alpha >= 0.96`) + OKLCH Patina `p_curved = pow(p, 1.65)`:**
  - `L_plate = mix(0.24, 0.74, p_curved)`, `C_plate = mix(0.048, 0.130, p_curved)`
  - `L_border = mix(0.32, 0.90, p_curved)`
  - Dual-polarity foreground ink: `#090b09` stamped into fresh bright keycaps (`L_plate > 0.54`), tinted bright ink (`L = L_plate + 0.38`) on dim stale plates.
