//! Pure-Rust graph math for the Mapper Cloud and edge bundles:
//! - Tarjan SCC condensation + longest-path topological depth (`Y` axis, 0.0 leaves -> 1.0 clients)
//! - `v₂`, `v₃` of the normalized graph Laplacian by deflated power iteration with a measured
//!   residual (`X`, `Z` axes; edges damped by `1 / ln(max degree + 2)`)
//! - Holten-style straightening of a control polygon toward its chord (`beta in [0, 1]`),
//!   evaluated as a Bézier curve by de Casteljau (not a B-spline), + fixed-length particles

/// Tarjan's strongly connected components, iteratively: traces and dependency chains can be
/// hundreds of thousands of nodes deep, far past what the call stack holds.
///
/// Components are numbered in completion order, so every edge between distinct components
/// goes from a higher number to a lower one (sinks first).
pub(crate) fn components(adj: &[Vec<usize>]) -> (Vec<usize>, usize) {
    const UNSEEN: usize = usize::MAX;
    let n = adj.len();
    let mut index = vec![UNSEEN; n];
    let mut lowlink = vec![0; n];
    let mut on_stack = vec![false; n];
    let mut stack = Vec::new();
    let mut comp = vec![0; n];
    let (mut next, mut count) = (0, 0);
    // (vertex, position of the next neighbour to visit)
    let mut work: Vec<(usize, usize)> = Vec::new();
    for root in 0..n {
        if index[root] != UNSEEN {
            continue;
        }
        work.push((root, 0));
        while let Some(&mut (v, ref mut at)) = work.last_mut() {
            if *at == 0 {
                index[v] = next;
                lowlink[v] = next;
                next += 1;
                stack.push(v);
                on_stack[v] = true;
            }
            if let Some(&w) = adj[v].get(*at) {
                *at += 1;
                if w >= n {
                    continue;
                }
                if index[w] == UNSEEN {
                    work.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v] = lowlink[v].min(index[w]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                lowlink[parent] = lowlink[parent].min(lowlink[v]);
            }
            if lowlink[v] == index[v] {
                while let Some(w) = stack.pop() {
                    on_stack[w] = false;
                    comp[w] = count;
                    if w == v {
                        break;
                    }
                }
                count += 1;
            }
        }
    }
    (comp, count)
}

/// Compute normalized Condensation-DAG topological depth for `n` nodes given directed
/// dependency edges `(from, to)` meaning "`from` depends on `to`".
///
/// Leaf primitives (nothing they depend on) get `0.0`; top-level clients/entry points get `1.0`.
pub fn condensation_dag_depths(n: usize, edges: &[(usize, usize)]) -> Vec<f32> {
    if n == 0 {
        return Vec::new();
    }
    let mut adj = vec![Vec::<usize>::new(); n];
    for &(u, v) in edges {
        if u < n && v < n && u != v {
            adj[u].push(v);
        }
    }

    let (comp, c_n) = components(&adj);
    // Build condensation DAG and compute longest-path depth from leaves (out-degree 0).
    let mut dag = vec![Vec::<usize>::new(); c_n];
    for (u, nbrs) in adj.iter().enumerate() {
        let cu = comp[u];
        for &v in nbrs {
            let cv = comp[v];
            if cu != cv && !dag[cu].contains(&cv) {
                dag[cu].push(cv);
            }
        }
    }

    // `components` numbers sinks first, so every successor of `c` is already final.
    let mut memo: Vec<Option<u32>> = vec![None; c_n];
    let mut max_d = 0u32;
    for c in 0..c_n {
        let d = dag[c].iter().map(|&nxt| 1 + memo[nxt].unwrap_or(0)).max().unwrap_or(0);
        memo[c] = Some(d);
        max_d = max_d.max(d);
    }
    let denom = max_d.max(1) as f32;
    (0..n)
        .map(|v| memo[comp[v]].unwrap_or(0) as f32 / denom)
        .collect()
}

/// Iteration cap for one eigenvector. Reaching it is reported, never hidden.
pub const SPECTRAL_MAX_ITERS: usize = 2000;
/// Convergence test: `‖Mv − ρv‖₂ ≤ SPECTRAL_TOL` for unit `v`, `ρ` its Rayleigh quotient.
pub const SPECTRAL_TOL: f32 = 1e-4;

/// One eigenvector estimate and how good it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Eigen {
    /// Scaled so the largest magnitude is `1.0` (all zero when the graph has no such mode).
    pub vector: Vec<f32>,
    /// Rayleigh quotient of the normalized Laplacian `L = I − D^{-1/2} A D^{-1/2}`.
    pub lambda: f32,
    /// `‖Lv − λv‖₂` for the unit vector. Small means "an eigenvector of *some* eigenvalue
    /// near λ": when `λ₂ ≈ λ₃` any unit vector in their span passes, and which one is
    /// returned depends on the deterministic seed.
    pub residual: f32,
    pub iterations: usize,
    pub converged: bool,
}

/// `v₂` and `v₃` of the normalized Laplacian, with their convergence evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Spectrum {
    pub v2: Eigen,
    pub v3: Eigen,
}

struct Normalized {
    adj: Vec<Vec<(usize, f32)>>,
    inv_sqrt_d: Vec<f32>,
    /// Unit vector `∝ √deg`: the trivial eigenvector of `M = D^{-1/2} A D^{-1/2}`.
    phi0: Vec<f32>,
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

impl Normalized {
    /// Symmetrized adjacency with hub damping `w / ln(max(deg_count) + 2)`.
    fn new(n: usize, weighted_edges: &[(usize, usize, f32)]) -> Self {
        let mut deg_count = vec![0usize; n];
        for &(u, v, _) in weighted_edges {
            if u < n && v < n && u != v {
                deg_count[u] += 1;
                deg_count[v] += 1;
            }
        }
        let mut adj = vec![Vec::<(usize, f32)>::new(); n];
        let mut deg = vec![0.0_f32; n];
        for &(u, v, w) in weighted_edges {
            if u < n && v < n && u != v && w > 0.0 && w.is_finite() {
                let eff = w / ((deg_count[u].max(deg_count[v]) as f32) + 2.0).ln();
                adj[u].push((v, eff));
                adj[v].push((u, eff));
                deg[u] += eff;
                deg[v] += eff;
            }
        }
        // An isolated vertex has no row in `M`; give it a zero row rather than a 1/√ε blow-up.
        let inv_sqrt_d: Vec<f32> =
            deg.iter().map(|&d| if d > 0.0 { 1.0 / d.sqrt() } else { 0.0 }).collect();
        let mut phi0: Vec<f32> = deg.iter().map(|&d| d.sqrt()).collect();
        let norm0 = dot(&phi0, &phi0).sqrt();
        if norm0 > 0.0 {
            phi0.iter_mut().for_each(|x| *x /= norm0);
        }
        Self { adj, inv_sqrt_d, phi0 }
    }

    fn apply(&self, v: &[f32]) -> Vec<f32> {
        (0..v.len())
            .map(|i| {
                self.adj[i]
                    .iter()
                    .map(|&(j, w)| w * self.inv_sqrt_d[i] * self.inv_sqrt_d[j] * v[j])
                    .sum()
            })
            .collect()
    }

    /// Power iteration on `M + I` (positive semidefinite, same eigenvectors as `L`), deflated
    /// against `basis`. Stops on the residual test or at [`SPECTRAL_MAX_ITERS`].
    fn eigen(&self, basis: &[&[f32]], mut v: Vec<f32>, prev: Option<&[f32]>) -> Eigen {
        let n = v.len();
        let deflate = |x: &mut [f32]| {
            for b in basis {
                let p = dot(x, b);
                x.iter_mut().zip(*b).for_each(|(xi, bi)| *xi -= p * bi);
            }
        };
        let unit = |x: &mut [f32]| {
            let norm = dot(x, x).sqrt();
            if norm > 1e-12 {
                x.iter_mut().for_each(|xi| *xi /= norm);
                true
            } else {
                false
            }
        };
        deflate(&mut v);
        let mut out = Eigen {
            vector: vec![0.0; n],
            lambda: 0.0,
            residual: 0.0,
            iterations: 0,
            converged: true,
        };
        if !unit(&mut v) {
            return out; // nothing orthogonal to the basis: no such mode
        }
        out.converged = false;
        for it in 1..=SPECTRAL_MAX_ITERS {
            let mut mv = self.apply(&v);
            deflate(&mut mv);
            let rho = dot(&v, &mv);
            let residual = mv.iter().zip(&v).map(|(m, x)| (m - rho * x).powi(2)).sum::<f32>().sqrt();
            out.lambda = 1.0 - rho;
            out.residual = residual;
            out.iterations = it;
            if residual <= SPECTRAL_TOL {
                out.converged = true;
                break;
            }
            // (M + I) v
            mv.iter_mut().zip(&v).for_each(|(m, x)| *m += x);
            if !unit(&mut mv) {
                break;
            }
            v = mv;
        }
        // Sign: follow the previous frame when given, else a canonical anchor (the entry of
        // largest magnitude, lowest index on ties, is positive). An eigenvector's sign is
        // arbitrary, so without this the axis can mirror between commits.
        let flip = match prev.filter(|p| p.len() == n && dot(p, &v).abs() > 1e-6) {
            Some(p) => dot(p, &v) < 0.0,
            None => {
                let mut anchor = 0;
                for i in 1..n {
                    if v[i].abs() > v[anchor].abs() * (1.0 + 1e-4) {
                        anchor = i
                    }
                }
                v[anchor] < 0.0
            }
        };
        let max_abs = v.iter().fold(0.0_f32, |m, x| m.max(x.abs()));
        if max_abs > 0.0 {
            let k = if flip { -1.0 } else { 1.0 } / max_abs;
            v.iter_mut().for_each(|x| *x *= k);
        }
        out.vector = v;
        out
    }
}

/// `v₂` and `v₃` of the normalized graph Laplacian `L = I − D^{-1/2} A D^{-1/2}` by deflated
/// power iteration, each scaled to `[-1, 1]`.
///
/// `prev` is the previous frame's `(v₂, v₃)`. Each vector's sign is chosen to agree with it
/// (a sign lock, not a rotation: when `λ₂ ≈ λ₃` the pair can still rotate within its plane
/// between frames, and no sign choice can undo that).
///
/// On a disconnected graph `λ₂ = 0` and `v₂` separates components rather than cutting one.
pub fn spectrum(
    n: usize,
    weighted_edges: &[(usize, usize, f32)],
    prev: Option<(&[f32], &[f32])>,
) -> Spectrum {
    let g = Normalized::new(n, weighted_edges);
    // Linear ramp: isolated vertices still get a stable order.
    let seed2 = (0..n).map(|i| (i as f32 / (n.max(2) - 1) as f32) * 2.0 - 1.0).collect();
    let v2 = g.eigen(&[&g.phi0], seed2, prev.map(|p| p.0));
    let norm = dot(&v2.vector, &v2.vector).sqrt();
    let phi1: Vec<f32> = v2.vector.iter().map(|x| if norm > 0.0 { x / norm } else { 0.0 }).collect();
    let seed3 = (0..n).map(|i| ((i as f32 + 0.5) * 2.399_963_2).cos()).collect();
    let v3 = g.eigen(&[&g.phi0, &phi1], seed3, prev.map(|p| p.1));
    Spectrum { v2, v3 }
}

/// The Fiedler vector `v₂` alone; see [`spectrum`].
pub fn fiedler_vector(
    n: usize,
    weighted_edges: &[(usize, usize, f32)],
    prev: Option<&[f32]>,
) -> Vec<f32> {
    let g = Normalized::new(n, weighted_edges);
    let seed = (0..n).map(|i| (i as f32 / (n.max(2) - 1) as f32) * 2.0 - 1.0).collect();
    g.eigen(&[&g.phi0], seed, prev).vector
}

/// Holten (2006) spline straightening: interpolates control points toward the straight chord
/// between `p[0]` and `p[last]` using bundling strength `beta in [0.0, 1.0]`.
pub fn holten_bundle_points(control: &[[f32; 3]], beta: f32, samples: usize) -> Vec<[f32; 3]> {
    let n = control.len();
    if n < 2 {
        return control.to_vec();
    }
    let b = beta.clamp(0.0, 1.0);
    let p0 = control[0];
    let pn = control[n - 1];
    let mut adj = Vec::with_capacity(n);
    for (i, &p) in control.iter().enumerate() {
        let t = i as f32 / (n - 1) as f32;
        let line = [
            p0[0] + (pn[0] - p0[0]) * t,
            p0[1] + (pn[1] - p0[1]) * t,
            p0[2] + (pn[2] - p0[2]) * t,
        ];
        adj.push([
            b * p[0] + (1.0 - b) * line[0],
            b * p[1] + (1.0 - b) * line[1],
            b * p[2] + (1.0 - b) * line[2],
        ]);
    }

    // Evaluate smooth de Casteljau curve over the adjusted control polygon.
    let mut out = Vec::with_capacity(samples + 1);
    for s_idx in 0..=samples {
        let s = s_idx as f32 / samples.max(1) as f32;
        let mut pts = adj.clone();
        while pts.len() > 1 {
            for i in 0..(pts.len() - 1) {
                pts[i] = [
                    pts[i][0] + (pts[i + 1][0] - pts[i][0]) * s,
                    pts[i][1] + (pts[i + 1][1] - pts[i][1]) * s,
                    pts[i][2] + (pts[i + 1][2] - pts[i][2]) * s,
                ];
            }
            pts.pop();
        }
        out.push(pts[0]);
    }
    out
}

/// Extract a strictly fixed-length particle segment along a 2D polyline at normalized phase `phase in [0, 1)`.
/// Holding particle length constant guarantees speed composes orthogonally with hue & width (Romat et al. 2019).
pub fn fixed_length_particle(pts: &[[f32; 2]], phase: f32, seg_len_px: f32) -> Option<[[f32; 2]; 2]> {
    if pts.len() < 2 {
        return None;
    }
    let mut cum = Vec::with_capacity(pts.len());
    cum.push(0.0_f32);
    let mut total = 0.0_f32;
    for w in pts.windows(2) {
        total += (w[1][0] - w[0][0]).hypot(w[1][1] - w[0][1]);
        cum.push(total);
    }
    if total < seg_len_px * 1.2 {
        return None;
    }
    let start_d = (phase.rem_euclid(1.0)) * (total - seg_len_px);
    let end_d = start_d + seg_len_px;

    let sample_at = |d: f32| -> [f32; 2] {
        for i in 0..(pts.len() - 1) {
            if d <= cum[i + 1] || i == pts.len() - 2 {
                let span = (cum[i + 1] - cum[i]).max(1e-4);
                let f = ((d - cum[i]) / span).clamp(0.0, 1.0);
                return [
                    pts[i][0] + (pts[i + 1][0] - pts[i][0]) * f,
                    pts[i][1] + (pts[i + 1][1] - pts[i][1]) * f,
                ];
            }
        }
        *pts.last().unwrap()
    };

    Some([sample_at(start_d), sample_at(end_d)])
}
