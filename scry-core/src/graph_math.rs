//! Pure-Rust graph topology math for TDA Mapper lenses and Holten B-spline bundling:
//! - Tarjan SCC condensation + longest-path topological depth (`Y` axis, 0.0 leaves -> 1.0 clients)
//! - Normalized Graph Laplacian Fiedler vector `v2` (`X` axis, with TF-IDF hub down-weighting)
//! - Holten cubic B-spline edge bundling (`beta in [0, 1]`) + fixed-length laminar particles

use std::collections::BTreeMap;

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

    // Iterative Tarjan's strongly connected components (stack-safe on deep chains).
    let mut index_counter = 0usize;
    let mut indices = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut on_stack = vec![false; n];
    let mut comp = vec![0usize; n];
    let mut comp_count = 0usize;
    let mut call_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        indices[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_i)) = call_stack.last_mut() {
            let v_id = *v;
            if *next_i < adj[v_id].len() {
                let w = adj[v_id][*next_i];
                *next_i += 1;
                if indices[w] == usize::MAX {
                    indices[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v_id] = lowlink[v_id].min(indices[w]);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v_id]);
                }
                if lowlink[v_id] == indices[v_id] {
                    let cid = comp_count;
                    comp_count += 1;
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp[w] = cid;
                        if w == v_id {
                            break;
                        }
                    }
                }
            }
        }
    }

    // Build condensation DAG and compute longest-path depth from leaves (out-degree 0) iteratively.
    // Note: Tarjan emits SCCs in reverse topological order (every edge cu -> cv has cu > cv),
    // so iterating c in 0..comp_count computes memo[c] in a single linear pass!
    let c_n = comp_count;
    let mut dag = vec![Vec::<usize>::new(); c_n];
    for (u, nbrs) in adj.iter().enumerate() {
        let cu = comp[u];
        for &v in nbrs {
            let cv = comp[v];
            if cu != cv {
                dag[cu].push(cv);
            }
        }
    }
    for nbrs in &mut dag {
        nbrs.sort_unstable();
        nbrs.dedup();
    }

    let mut memo = vec![0u32; c_n];
    let mut max_d = 0u32;
    for c in 0..c_n {
        let mut best = 0u32;
        for &nxt in &dag[c] {
            best = best.max(1 + memo[nxt]);
        }
        memo[c] = best;
        max_d = max_d.max(best);
    }

    let denom = max_d.max(1) as f32;
    (0..n).map(|v| memo[comp[v]] as f32 / denom).collect()
}

/// Build a deduplicated, symmetrized TF-IDF weighted adjacency list and degree vector.
/// Multi-edges between the same unordered pair `(u, v)` are collapsed by taking the maximum
/// finite positive weight so `deg_count` and `adj` are never inflated by duplicate edges.
fn build_tfidf_adjacency(
    n: usize,
    weighted_edges: &[(usize, usize, f32)],
) -> (Vec<Vec<(usize, f32)>>, Vec<f32>) {
    let mut dedup_edges: BTreeMap<(usize, usize), f32> = BTreeMap::new();
    let mut max_w = 0.0_f32;
    for &(u, v, w) in weighted_edges {
        if u < n && v < n && u != v && w.is_finite() && w > 0.0 {
            let key = if u < v { (u, v) } else { (v, u) };
            let entry = dedup_edges.entry(key).or_insert(0.0);
            if w > *entry {
                *entry = w;
            }
            if w > max_w {
                max_w = w;
            }
        }
    }

    let mut deg_count = vec![0usize; n];
    for &(u, v) in dedup_edges.keys() {
        deg_count[u] += 1;
        deg_count[v] += 1;
    }

    let mut adj = vec![Vec::<(usize, f32)>::new(); n];
    let mut deg = vec![0.0_f32; n];
    if max_w > 0.0 {
        for ((u, v), w) in dedup_edges {
            let hub_damp = 1.0 / ((deg_count[u].max(deg_count[v]) as f32) + 2.0).ln();
            let eff = (w / max_w) * hub_damp;
            adj[u].push((v, eff));
            adj[v].push((u, eff));
            deg[u] += eff;
            deg[v] += eff;
        }
    }
    (adj, deg)
}

/// Compute the Normalized Graph Laplacian Fiedler vector `v2` (2nd smallest eigenvector of
/// `L = I - D^{-1/2} A D^{-1/2}`) with TF-IDF hub down-weighting `w_uv = 1 / ln(deg(v) + 2)`.
///
/// Returns values normalized to `[-1.0, 1.0]`. Isolated nodes (`deg == 0`) remain at `0.0`.
/// Passing `prev` enforces Procrustes sign-locking (`dot(v2, prev) >= 0`) while ignoring
/// non-finite entries in `prev` so subsystems never mirror-flip across commits.
pub fn fiedler_vector(
    n: usize,
    weighted_edges: &[(usize, usize, f32)],
    prev: Option<&[f32]>,
) -> Vec<f32> {
    if n <= 1 {
        return vec![0.0; n];
    }

    let (adj, deg) = build_tfidf_adjacency(n, weighted_edges);

    // Dominant eigenvector of normalized adjacency M = D^{-1/2} A D^{-1/2} is phi_0[i] = sqrt(deg[i]).
    // Isolated nodes (deg[i] == 0.0) get phi0[i] = 0.0 and inv_sqrt_d[i] = 0.0 (never 1000.0).
    let mut phi0: Vec<f32> = deg
        .iter()
        .map(|&d| if d > 0.0 { d.sqrt() } else { 0.0 })
        .collect();
    let norm0: f32 = phi0.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm0 > 0.0 {
        for x in &mut phi0 {
            *x /= norm0;
        }
    }

    let inv_sqrt_d: Vec<f32> = deg
        .iter()
        .map(|&d| if d > 0.0 { 1.0 / d.sqrt() } else { 0.0 })
        .collect();

    // Deterministic initial guess on non-isolated nodes; isolated nodes stay strictly at 0.0.
    let mut v: Vec<f32> = (0..n)
        .map(|i| {
            if deg[i] > 0.0 {
                (i as f32 / (n - 1) as f32) * 2.0 - 1.0
            } else {
                0.0
            }
        })
        .collect();

    for _ in 0..64 {
        // Deflate against phi0.
        let proj: f32 = v.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        for i in 0..n {
            if deg[i] > 0.0 {
                v[i] -= proj * phi0[i];
            } else {
                v[i] = 0.0;
            }
        }
        // Apply (M + I) * v on connected vertices; isolated vertices stay 0.0.
        let mut next = vec![0.0_f32; n];
        for i in 0..n {
            if deg[i] <= 0.0 {
                continue;
            }
            let mut sum = v[i];
            for &(j, w) in &adj[i] {
                sum += w * inv_sqrt_d[i] * inv_sqrt_d[j] * v[j];
            }
            next[i] = sum;
        }
        // Deflate again and normalize.
        let proj2: f32 = next.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        for i in 0..n {
            if deg[i] > 0.0 {
                next[i] -= proj2 * phi0[i];
            } else {
                next[i] = 0.0;
            }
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

    // Procrustes sign lock against previous commit's Fiedler vector (ignoring non-finite entries).
    if let Some(p) = prev {
        if p.len() == n {
            let dot: f64 = v
                .iter()
                .zip(p)
                .filter(|(&a, &b)| a.is_finite() && b.is_finite())
                .map(|(&a, &b)| f64::from(a) * f64::from(b))
                .sum();
            if dot.is_finite() && dot < 0.0 {
                for x in &mut v {
                    *x = -*x;
                }
            }
        }
    }

    // Scale to [-1.0, 1.0].
    let max_abs = v.iter().map(|x| x.abs()).fold(0.0_f32, f32::max);
    if max_abs > 1e-6 {
        for x in &mut v {
            *x /= max_abs;
        }
    }
    for i in 0..n {
        if deg[i] <= 0.0 || !v[i].is_finite() {
            v[i] = 0.0;
        }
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
    let (adj, deg) = build_tfidf_adjacency(n, weighted_edges);

    let mut phi0: Vec<f32> = deg
        .iter()
        .map(|&d| if d > 0.0 { d.sqrt() } else { 0.0 })
        .collect();
    let norm0 = phi0.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm0 > 0.0 {
        for x in &mut phi0 {
            *x /= norm0;
        }
    }
    let mut phi1 = v2.clone();
    let dot01: f32 = phi1.iter().zip(&phi0).map(|(a, b)| a * b).sum();
    for i in 0..n {
        if deg[i] > 0.0 {
            phi1[i] -= dot01 * phi0[i];
        } else {
            phi1[i] = 0.0;
        }
    }
    let norm1 = phi1.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm1 > 0.0 {
        for x in &mut phi1 {
            *x /= norm1;
        }
    }
    let inv_sqrt_d: Vec<f32> = deg
        .iter()
        .map(|&d| if d > 0.0 { 1.0 / d.sqrt() } else { 0.0 })
        .collect();

    // Orthogonal deterministic seed (sin wave) deflated against both phi0 and phi1.
    let mut v3: Vec<f32> = (0..n)
        .map(|i| {
            if deg[i] > 0.0 {
                ((i as f32 + 0.5) * 2.399_963_2).cos()
            } else {
                0.0
            }
        })
        .collect();
    for _ in 0..56 {
        let p0: f32 = v3.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        let p1: f32 = v3.iter().zip(&phi1).map(|(a, b)| a * b).sum();
        for i in 0..n {
            if deg[i] > 0.0 {
                v3[i] -= p0 * phi0[i] + p1 * phi1[i];
            } else {
                v3[i] = 0.0;
            }
        }
        let mut next = vec![0.0_f32; n];
        for i in 0..n {
            if deg[i] <= 0.0 {
                continue;
            }
            let mut sum = v3[i];
            for &(j, w) in &adj[i] {
                sum += w * inv_sqrt_d[i] * inv_sqrt_d[j] * v3[j];
            }
            next[i] = sum;
        }
        let p0b: f32 = next.iter().zip(&phi0).map(|(a, b)| a * b).sum();
        let p1b: f32 = next.iter().zip(&phi1).map(|(a, b)| a * b).sum();
        for i in 0..n {
            if deg[i] > 0.0 {
                next[i] -= p0b * phi0[i] + p1b * phi1[i];
            } else {
                next[i] = 0.0;
            }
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
    let max_abs = v3.iter().map(|x| x.abs()).fold(0.0_f32, f32::max);
    if max_abs > 1e-6 {
        for x in &mut v3 {
            *x /= max_abs;
        }
    }
    for i in 0..n {
        if deg[i] <= 0.0 || !v3[i].is_finite() {
            v3[i] = 0.0;
        }
    }
    (v2, v3)
}

/// Hard upper bound on samples emitted by `holten_bundle_points` (prevents overflow/OOM).
pub const MAX_HOLTEN_SAMPLES: usize = 4_096;
/// Hard upper bound on control points evaluated by `holten_bundle_points` (prevents `O(samples * n^2)` DoS).
pub const MAX_HOLTEN_CONTROL_POINTS: usize = 64;

/// Holten (2006) spline straightening: interpolates control points toward the straight chord
/// between `p[0]` and `p[last]` using bundling strength `beta in [0.0, 1.0]`.
pub fn holten_bundle_points(control: &[[f32; 3]], beta: f32, samples: usize) -> Vec<[f32; 3]> {
    if control
        .iter()
        .any(|p| !p[0].is_finite() || !p[1].is_finite() || !p[2].is_finite())
    {
        return Vec::new();
    }
    let raw_n = control.len();
    if raw_n < 2 {
        return control.to_vec();
    }
    if samples == 0 {
        return vec![control[0], control[raw_n - 1]];
    }
    let samples = samples.min(MAX_HOLTEN_SAMPLES);
    // Cap control polygon cardinality while preserving exact start and end control points.
    let sampled_control: Vec<[f32; 3]>;
    let ctrl: &[[f32; 3]] = if raw_n > MAX_HOLTEN_CONTROL_POINTS {
        sampled_control = (0..MAX_HOLTEN_CONTROL_POINTS)
            .map(|i| {
                let idx = (i * (raw_n - 1)) / (MAX_HOLTEN_CONTROL_POINTS - 1);
                control[idx]
            })
            .collect();
        &sampled_control
    } else {
        control
    };
    let n = ctrl.len();
    let b = if beta.is_finite() {
        f64::from(beta.clamp(0.0, 1.0))
    } else {
        0.0
    };
    let p0 = [
        f64::from(ctrl[0][0]),
        f64::from(ctrl[0][1]),
        f64::from(ctrl[0][2]),
    ];
    let pn = [
        f64::from(ctrl[n - 1][0]),
        f64::from(ctrl[n - 1][1]),
        f64::from(ctrl[n - 1][2]),
    ];
    let mut adj = Vec::with_capacity(n);
    for (i, &p) in ctrl.iter().enumerate() {
        let t = i as f64 / (n - 1) as f64;
        let line = [
            p0[0] + (pn[0] - p0[0]) * t,
            p0[1] + (pn[1] - p0[1]) * t,
            p0[2] + (pn[2] - p0[2]) * t,
        ];
        adj.push([
            b * f64::from(p[0]) + (1.0 - b) * line[0],
            b * f64::from(p[1]) + (1.0 - b) * line[1],
            b * f64::from(p[2]) + (1.0 - b) * line[2],
        ]);
    }

    // Evaluate smooth de Casteljau curve over the adjusted control polygon in f64 so extreme
    // finite coordinates never overflow intermediate differences to Inf/NaN.
    let f32_max = f64::from(f32::MAX);
    let mut out = Vec::with_capacity(samples + 1);
    for s_idx in 0..=samples {
        let s = s_idx as f64 / samples as f64;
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
        out.push([
            pts[0][0].clamp(-f32_max, f32_max) as f32,
            pts[0][1].clamp(-f32_max, f32_max) as f32,
            pts[0][2].clamp(-f32_max, f32_max) as f32,
        ]);
    }
    out
}

/// Extract a strictly fixed-length particle segment along a 2D polyline at normalized phase `phase in [0, 1)`.
/// Holding particle length constant guarantees speed composes orthogonally with hue & width (Romat et al. 2019).
pub fn fixed_length_particle(pts: &[[f32; 2]], phase: f32, seg_len_px: f32) -> Option<[[f32; 2]; 2]> {
    if pts.len() < 2
        || !phase.is_finite()
        || !seg_len_px.is_finite()
        || seg_len_px <= 0.0
        || pts.iter().any(|p| !p[0].is_finite() || !p[1].is_finite())
    {
        return None;
    }
    let mut cum = Vec::with_capacity(pts.len());
    cum.push(0.0_f32);
    let mut total = 0.0_f32;
    for w in pts.windows(2) {
        total += (w[1][0] - w[0][0]).hypot(w[1][1] - w[0][1]);
        cum.push(total);
    }
    if !total.is_finite() || total < seg_len_px * 1.2 {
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
