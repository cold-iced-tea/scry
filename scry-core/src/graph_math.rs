//! Pure-Rust graph topology math for TDA Mapper lenses and Holten B-spline bundling:
//! - Tarjan SCC condensation + longest-path topological depth (`Y` axis, 0.0 leaves -> 1.0 clients)
//! - Normalized Graph Laplacian Fiedler vector `v2` (`X` axis, with TF-IDF hub down-weighting)
//! - Holten cubic B-spline edge bundling (`beta in [0, 1]`) + fixed-length laminar particles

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

/// Compute the Normalized Graph Laplacian Fiedler vector `v2` (2nd smallest eigenvector of
/// `L = I - D^{-1/2} A D^{-1/2}`) with TF-IDF hub down-weighting `w_uv = 1 / ln(deg(v) + 2)`.
///
/// Returns values normalized to `[-1.0, 1.0]`. Passing `prev` enforces Procrustes sign-locking
/// (`dot(v2, prev) >= 0`) so subsystems never mirror-flip across commits.
pub fn fiedler_vector(
    n: usize,
    weighted_edges: &[(usize, usize, f32)],
    prev: Option<&[f32]>,
) -> Vec<f32> {
    if n <= 1 {
        return vec![0.0; n];
    }

    let mut deg_count = vec![0usize; n];
    for &(u, v, _) in weighted_edges {
        if u < n && v < n && u != v {
            deg_count[u] += 1;
            deg_count[v] += 1;
        }
    }

    // Build symmetrized TF-IDF weighted adjacency list.
    let mut adj = vec![Vec::<(usize, f32)>::new(); n];
    let mut deg = vec![0.0_f32; n];
    for &(u, v, w) in weighted_edges {
        if u < n && v < n && u != v && w > 0.0 {
            let hub_damp = 1.0 / ((deg_count[u].max(deg_count[v]) as f32) + 2.0).ln();
            let eff = w * hub_damp;
            adj[u].push((v, eff));
            adj[v].push((u, eff));
            deg[u] += eff;
            deg[v] += eff;
        }
    }

    // Dominant eigenvector of normalized adjacency M = D^{-1/2} A D^{-1/2} is phi_0[i] = sqrt(deg[i]).
    // Second largest eigenvector of M = Fiedler vector v2 of L = I - M!
    // Use shifted power iteration on (M + I) deflated against phi_0.
    let mut phi0: Vec<f32> = deg.iter().map(|&d| d.max(1e-6).sqrt()).collect();
    let norm0: f32 = phi0.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    for x in &mut phi0 {
        *x /= norm0;
    }

    let inv_sqrt_d: Vec<f32> = deg.iter().map(|&d| 1.0 / d.max(1e-6).sqrt()).collect();

    // Deterministic initial guess (spread linearly so isolated nodes still get stable ordering).
    let mut v: Vec<f32> = (0..n)
        .map(|i| (i as f32 / (n - 1) as f32) * 2.0 - 1.0)
        .collect();

    for _ in 0..64 {
        // Deflate against phi0.
        let proj: f32 = v.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        for i in 0..n {
            v[i] -= proj * phi0[i];
        }
        // Apply (M + I) * v.
        let mut next = vec![0.0_f32; n];
        for i in 0..n {
            let mut sum = v[i];
            for &(j, w) in &adj[i] {
                sum += w * inv_sqrt_d[i] * inv_sqrt_d[j] * v[j];
            }
            next[i] = sum;
        }
        // Deflate again and normalize.
        let proj2: f32 = next.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        for i in 0..n {
            next[i] -= proj2 * phi0[i];
        }
        let norm: f32 = next.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm < 1e-6 {
            break;
        }
        for x in &mut next {
            *x /= norm;
        }
        v = next;
    }

    // Procrustes sign lock against previous commit's Fiedler vector.
    if let Some(p) = prev {
        if p.len() == n {
            let dot: f32 = v.iter().zip(p).map(|(a, b)| a * b).sum();
            if dot < 0.0 {
                for x in &mut v {
                    *x = -*x;
                }
            }
        }
    }

    // Scale to [-1.0, 1.0].
    let max_abs = v
        .iter()
        .map(|x| x.abs())
        .fold(0.0_f32, f32::max)
        .max(1e-6);
    for x in &mut v {
        *x /= max_abs;
    }
    v
}

/// Compute both the 2nd (Fiedler `v2`, X-axis) and 3rd (`v3`, Z-axis) eigenvectors of the
/// Normalized Graph Laplacian `L = I - D^{-1/2} A D^{-1/2}`, each scaled to `[-1.0, 1.0]`.
/// Pulling tight leaf clusters apart along `v3` gives `MAPPER CLOUD` true 3D spectral separation.
pub fn spectral_v2_v3(
    n: usize,
    weighted_edges: &[(usize, usize, f32)],
) -> (Vec<f32>, Vec<f32>) {
    let v2 = fiedler_vector(n, weighted_edges, None);
    if n <= 2 {
        return (v2, vec![0.0; n]);
    }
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
        if u < n && v < n && u != v && w > 0.0 {
            let hub_damp = 1.0 / ((deg_count[u].max(deg_count[v]) as f32) + 2.0).ln();
            let eff = w * hub_damp;
            adj[u].push((v, eff));
            adj[v].push((u, eff));
            deg[u] += eff;
            deg[v] += eff;
        }
    }
    let mut phi0: Vec<f32> = deg.iter().map(|&d| d.max(1e-6).sqrt()).collect();
    let norm0 = phi0.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    for x in &mut phi0 {
        *x /= norm0;
    }
    let mut phi1 = v2.clone();
    let dot01: f32 = phi1.iter().zip(&phi0).map(|(a, b)| a * b).sum();
    for i in 0..n {
        phi1[i] -= dot01 * phi0[i];
    }
    let norm1 = phi1.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    for x in &mut phi1 {
        *x /= norm1;
    }
    let inv_sqrt_d: Vec<f32> = deg.iter().map(|&d| 1.0 / d.max(1e-6).sqrt()).collect();

    // Orthogonal deterministic seed (sin wave) deflated against both phi0 and phi1.
    let mut v3: Vec<f32> = (0..n)
        .map(|i| ((i as f32 + 0.5) * 2.399_963_2).cos())
        .collect();
    for _ in 0..56 {
        let p0: f32 = v3.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        let p1: f32 = v3.iter().zip(&phi1).map(|(a, b)| a * b).sum();
        for i in 0..n {
            v3[i] -= p0 * phi0[i] + p1 * phi1[i];
        }
        let mut next = vec![0.0_f32; n];
        for i in 0..n {
            let mut sum = v3[i];
            for &(j, w) in &adj[i] {
                sum += w * inv_sqrt_d[i] * inv_sqrt_d[j] * v3[j];
            }
            next[i] = sum;
        }
        let p0b: f32 = next.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        let p1b: f32 = next.iter().zip(&phi1).map(|(a, b)| a * b).sum();
        for i in 0..n {
            next[i] -= p0b * phi0[i] + p1b * phi1[i];
        }
        let norm = next.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm < 1e-6 {
            break;
        }
        for x in &mut next {
            *x /= norm;
        }
        v3 = next;
    }
    let max_abs = v3
        .iter()
        .map(|x| x.abs())
        .fold(0.0_f32, f32::max)
        .max(1e-6);
    for x in &mut v3 {
        *x /= max_abs;
    }
    (v2, v3)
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
