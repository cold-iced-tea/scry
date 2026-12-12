//! Power-Diagram Voronoi Treemap with deterministic Hilbert-curve seeding
//! (Nocaj & Brandes, CGF 2012; Hahn, Trümper, Moritz, & Döllner, 2014).
//!
//! Uses direct 2D Sutherland–Hodgman half-plane clipping with distance-sorted
//! early pruning (`d_ij > r_max`), no external dependencies, and deterministic output for a
//! given input.
//!
//! Measured (`docs/pressure.md`): every cell within 0.5% of its target area for 12–240
//! sites, in 0.18 ms at 12 sites, 5.5 ms at 60 and 108 ms at 240; about 0.75 s at 600 and
//! 5.7 s at 1,500, still within 1%. Each sweep is quadratic in the site count, and the solve
//! runs once per repository (and once per focused module or file), not per frame. It is an
//! iterative method with a tolerance and an iteration bound, not an exact solver.

#[derive(Debug, Clone, Copy)]
pub struct PowerSite {
    pub uid: u64,
    pub pos: [f64; 2],
    pub weight: f64,
    pub target_area: f64,
}

#[derive(Debug, Clone)]
pub struct VoronoiCell {
    pub uid: u64,
    pub polygon: Vec<[f64; 2]>,
    pub centroid: [f64; 2],
    pub area: f64,
}

/// Deterministic 64-bit FNV-1a hash of a canonical path string.
pub fn path_uid(path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Order-8 (`256 × 256`) discrete Hilbert curve `d -> (x, y)` normalized to `[0, 1]^2`.
pub fn hilbert_uv(u: f64) -> [f64; 2] {
    let n: u32 = 256; // 2^8
    let total = (n * n) as f64;
    let d = ((u.clamp(0.0, 0.999_999) * total) as u32).min(n * n - 1);
    let mut x: u32 = 0;
    let mut y: u32 = 0;
    let mut t = d;
    let mut s: u32 = 1;
    while s < n {
        let rx = 1 & (t / 2);
        let ry = 1 & (t ^ rx);
        if ry == 0 {
            if rx == 1 {
                x = s - 1 - x;
                y = s - 1 - y;
            }
            std::mem::swap(&mut x, &mut y);
        }
        x += s * rx;
        y += s * ry;
        t /= 4;
        s *= 2;
    }
    [(x as f64 + 0.5) / n as f64, (y as f64 + 0.5) / n as f64]
}

/// Seed `sites` deterministically along an order-8 Hilbert curve inside `parent_poly`,
/// sorted lexicographically by `names` so sibling crates/modules stay spatially adjacent.
pub fn seed_sites_hilbert(
    names: &[String],
    weights: &[f64],
    parent_poly: &[[f64; 2]],
) -> Vec<PowerSite> {
    let n = names.len();
    if n == 0 {
        return Vec::new();
    }
    let (parent_area, parent_center) = polygon_area_centroid(parent_poly);
    let (mut min_x, mut max_x, mut min_y, mut max_y) =
        (f64::INFINITY, f64::NEG_INFINITY, f64::INFINITY, f64::NEG_INFINITY);
    for &[x, y] in parent_poly {
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
    }
    let span_x = (max_x - min_x).max(1.0);
    let span_y = (max_y - min_y).max(1.0);

    // Lexicographic rank gives stable Hilbert coordinates where `crates/summonr-*` stay neighbors.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| names[a].cmp(&names[b]));
    let mut rank_of = vec![0usize; n];
    for (r, &idx) in order.iter().enumerate() {
        rank_of[idx] = r;
    }

    let sum_w: f64 = weights.iter().map(|&w| w.max(1e-6)).sum::<f64>().max(1e-6);
    let eps = 1e-6 * parent_area.max(1.0);

    (0..n)
        .map(|i| {
            let u = (rank_of[i] as f64 + 0.5) / n as f64;
            let [hx, hy] = hilbert_uv(u);
            let px = parent_center[0] + (hx - 0.5) * span_x * 0.84;
            let py = parent_center[1] + (hy - 0.5) * span_y * 0.84;
            let target_area = (weights[i].max(1e-6) / sum_w) * parent_area;
            PowerSite {
                uid: path_uid(&names[i]),
                pos: [px, py],
                weight: eps,
                target_area,
            }
        })
        .collect()
}

/// Signed area (positive for CCW) and centroid of a simple 2D polygon.
pub fn polygon_area_centroid(poly: &[[f64; 2]]) -> (f64, [f64; 2]) {
    let n = poly.len();
    if n < 3 {
        return (0.0, [0.0, 0.0]);
    }
    let mut a2 = 0.0_f64;
    let mut cx = 0.0_f64;
    let mut cy = 0.0_f64;
    for i in 0..n {
        let [x0, y0] = poly[i];
        let [x1, y1] = poly[(i + 1) % n];
        let cross = x0 * y1 - x1 * y0;
        a2 += cross;
        cx += (x0 + x1) * cross;
        cy += (y0 + y1) * cross;
    }
    let area = 0.5 * a2.abs();
    if a2.abs() < 1e-12 {
        let sx: f64 = poly.iter().map(|p| p[0]).sum::<f64>() / n as f64;
        let sy: f64 = poly.iter().map(|p| p[1]).sum::<f64>() / n as f64;
        return (0.0, [sx, sy]);
    }
    (area, [cx / (3.0 * a2), cy / (3.0 * a2)])
}

/// Clip a convex polygon against the half-plane `nx * x + ny * y <= b` (Sutherland–Hodgman).
fn clip_half_plane(poly: &[[f64; 2]], nx: f64, ny: f64, b: f64, out: &mut Vec<[f64; 2]>) {
    out.clear();
    let n = poly.len();
    if n < 3 {
        return;
    }
    let mut prev = poly[n - 1];
    let mut prev_d = nx * prev[0] + ny * prev[1] - b;
    for &curr in poly {
        let curr_d = nx * curr[0] + ny * curr[1] - b;
        let prev_in = prev_d <= 1e-11;
        let curr_in = curr_d <= 1e-11;
        if curr_in {
            if !prev_in {
                let t = prev_d / (prev_d - curr_d);
                out.push([
                    prev[0] + t * (curr[0] - prev[0]),
                    prev[1] + t * (curr[1] - prev[1]),
                ]);
            }
            out.push(curr);
        } else if prev_in {
            let t = prev_d / (prev_d - curr_d);
            out.push([
                prev[0] + t * (curr[0] - prev[0]),
                prev[1] + t * (curr[1] - prev[1]),
            ]);
        }
        prev = curr;
        prev_d = curr_d;
    }
}

/// Compute site `idx`'s power cell inside `parent_poly` using distance-sorted half-plane clipping.
pub fn clip_power_cell(
    idx: usize,
    sites: &[PowerSite],
    parent_poly: &[[f64; 2]],
    out: &mut Vec<[f64; 2]>,
    scratch: &mut Vec<[f64; 2]>,
    order_buf: &mut Vec<(f64, usize)>,
) {
    out.clear();
    out.extend_from_slice(parent_poly);
    let si = sites[idx];
    let si_sq = si.pos[0] * si.pos[0] + si.pos[1] * si.pos[1];

    order_buf.clear();
    for (j, sj) in sites.iter().enumerate() {
        if j == idx {
            continue;
        }
        let dx = sj.pos[0] - si.pos[0];
        let dy = sj.pos[1] - si.pos[1];
        let pdist = dx * dx + dy * dy - sj.weight;
        order_buf.push((pdist, j));
    }
    order_buf.sort_by(|a, b| a.0.total_cmp(&b.0));

    let mut r_max = max_vertex_dist(out, si.pos);

    for &(_, j) in order_buf.iter() {
        if out.len() < 3 {
            break;
        }
        let sj = sites[j];
        let nx = sj.pos[0] - si.pos[0];
        let ny = sj.pos[1] - si.pos[1];
        let n_len = nx.hypot(ny);
        if n_len < 1e-12 {
            continue;
        }
        let sj_sq = sj.pos[0] * sj.pos[0] + sj.pos[1] * sj.pos[1];
        let b = 0.5 * (sj_sq - si_sq + si.weight - sj.weight);

        // Fast pruning: if half-plane signed distance from `si.pos` exceeds `r_max`, skip!
        let d_ij = (b - (nx * si.pos[0] + ny * si.pos[1])) / n_len;
        if d_ij > r_max + 1e-9 {
            continue;
        }

        clip_half_plane(out, nx, ny, b, scratch);
        std::mem::swap(out, scratch);
        if out.len() >= 3 {
            r_max = max_vertex_dist(out, si.pos);
        }
    }
}

fn max_vertex_dist(poly: &[[f64; 2]], center: [f64; 2]) -> f64 {
    let mut m = 0.0_f64;
    for &[x, y] in poly {
        let d = (x - center[0]).hypot(y - center[1]);
        if d > m {
            m = d;
        }
    }
    m
}

/// Newton iterations of the weight refinement after the Lloyd pass.
pub const REFINE_ITERS: usize = 40;
/// Bound on refinement work, in cell-pair clips. An iteration costs about `4 k²`, so the
/// iteration count is `min(REFINE_ITERS, max(8, REFINE_WORK / (4 k²)))`: diagrams of more than
/// about a thousand sites get the minimum and may stop short of the tolerance.
pub const REFINE_WORK: usize = 40_000_000;
/// Refinement stops once every cell is within this fraction of its target area.
pub const AREA_TOLERANCE: f64 = 0.01;

/// Clip every cell and return `(Σ|A_i − A_i*|, max_i |A_i − A_i*| / A_i*, min_i A_i / A_i*)`.
fn measure(
    parent_poly: &[[f64; 2]],
    sites: &[PowerSite],
    cells: &mut [Vec<[f64; 2]>],
    areas: &mut [f64],
    scratch: &mut Vec<[f64; 2]>,
    order_buf: &mut Vec<(f64, usize)>,
) -> (f64, f64, f64) {
    let (mut l1, mut worst, mut thinnest) = (0.0_f64, 0.0_f64, f64::INFINITY);
    for i in 0..sites.len() {
        clip_power_cell(i, sites, parent_poly, &mut cells[i], scratch, order_buf);
        areas[i] = polygon_area_centroid(&cells[i]).0;
        let target = sites[i].target_area.max(f64::MIN_POSITIVE);
        l1 += (areas[i] - target).abs();
        worst = worst.max((areas[i] - target).abs() / target);
        thinnest = thinnest.min(areas[i] / target);
    }
    (l1, worst, thinnest)
}

/// Adjust weights, sites fixed, until every cell has its target area.
///
/// The Lloyd pass moves sites and scales positive radii under a cap that stops any site
/// swallowing a neighbour; the same cap stops small cells shrinking and leaves them several
/// times too large. Here the sites stay put and the weights are free reals (a power diagram
/// depends only on weight differences).
///
/// Method: damped Newton on the cell areas, as in semi-discrete optimal transport (Kitagawa,
/// Mérigot & Thibert 2019). With `A(w)` the cell areas, `∂A_i/∂w_j = −|e_ij| / (2 d_ij)` for
/// cells sharing an edge of length `|e_ij|` whose sites are `d_ij` apart, and the diagonal is
/// minus the row sum, so the Jacobian is a weighted graph Laplacian of the cell adjacency.
/// Each iteration solves `L δ = A* − A` by conjugate gradients and takes the largest step
/// `w + 2^{-m} δ` that leaves no cell below half its previous relative area and reduces the
/// total area error. Stops at [`AREA_TOLERANCE`], at the iteration bound, or when no step
/// helps. Convergence is the expected behaviour, not a guarantee of this implementation:
/// degenerate inputs (coincident sites, a zero-area parent) simply stop early.
fn refine_weights(
    parent_poly: &[[f64; 2]],
    sites: &mut [PowerSite],
    cells: &mut [Vec<[f64; 2]>],
    areas: &mut [f64],
    scratch: &mut Vec<[f64; 2]>,
    order_buf: &mut Vec<(f64, usize)>,
) {
    let k = sites.len();
    let parent_area = polygon_area_centroid(parent_poly).0;
    if k < 2 || parent_area.is_nan() || parent_area <= 0.0 || sites.iter().any(|s| !s.target_area.is_finite()) {
        return;
    }
    let dist_sq = |a: &PowerSite, b: &PowerSite| {
        let (dx, dy) = (a.pos[0] - b.pos[0], a.pos[1] - b.pos[1]);
        dx * dx + dy * dy
    };
    let iterations = REFINE_ITERS.min((REFINE_WORK / (4 * k * k)).max(8));
    let (mut l1, mut worst, mut thinnest) = measure(parent_poly, sites, cells, areas, scratch, order_buf);
    for _ in 0..iterations {
        if worst < AREA_TOLERANCE {
            break;
        }
        // An empty cell has no edges and so no Newton direction. Cell `i` is non-empty exactly
        // when its own site lies in it: `w_i > w_j − d_ij²` for every other site.
        if thinnest <= 0.0 {
            let old: Vec<f64> = sites.iter().map(|s| s.weight).collect();
            for i in 0..k {
                if areas[i] > 0.0 {
                    continue;
                }
                let (mut need, mut nearest) = (f64::NEG_INFINITY, f64::INFINITY);
                for j in (0..k).filter(|&j| j != i) {
                    let d2 = dist_sq(&sites[i], &sites[j]);
                    need = need.max(old[j] - d2);
                    nearest = nearest.min(d2);
                }
                if nearest > 0.0 && nearest.is_finite() {
                    sites[i].weight = old[i].max(need + 0.05 * nearest);
                }
            }
            (l1, worst, thinnest) = measure(parent_poly, sites, cells, areas, scratch, order_buf);
            if thinnest <= 0.0 {
                break; // coincident or exterior sites: nothing a weight can separate
            }
            continue;
        }
        // Cell adjacency. On an edge of cell `i` shared with cell `j` the two power distances
        // agree; on an edge of the parent polygon every other site is strictly farther.
        let tol = 1e-9 * parent_area;
        let mut diag = vec![0.0_f64; k];
        let mut off: Vec<(usize, usize, f64)> = Vec::new();
        for i in 0..k {
            let poly = &cells[i];
            for a in 0..poly.len() {
                let b = (a + 1) % poly.len();
                let len = (poly[a][0] - poly[b][0]).hypot(poly[a][1] - poly[b][1]);
                if len * len <= tol {
                    continue;
                }
                let mid = [(poly[a][0] + poly[b][0]) * 0.5, (poly[a][1] + poly[b][1]) * 0.5];
                let power = |s: &PowerSite| {
                    let (dx, dy) = (mid[0] - s.pos[0], mid[1] - s.pos[1]);
                    dx * dx + dy * dy - s.weight
                };
                let own = power(&sites[i]);
                let neighbour = (0..k)
                    .filter(|&j| j != i)
                    .map(|j| (power(&sites[j]) - own, j))
                    .min_by(|x, y| x.0.total_cmp(&y.0));
                if let Some((gap, j)) = neighbour {
                    let d = dist_sq(&sites[i], &sites[j]).sqrt();
                    if gap.abs() <= tol.max(1e-7 * len * d) && d > 0.0 {
                        // Seen from both cells; each side contributes half.
                        let c = 0.25 * len / d;
                        diag[i] += c;
                        diag[j] += c;
                        off.push((i, j, c));
                    }
                }
            }
        }
        let residual: Vec<f64> = (0..k).map(|i| sites[i].target_area - areas[i]).collect();
        let delta = solve_laplacian(&diag, &off, &residual);
        // Backtracking line search.
        let base: Vec<f64> = sites.iter().map(|s| s.weight).collect();
        let mut step = 1.0_f64;
        let mut accepted = false;
        for _ in 0..12 {
            for i in 0..k {
                sites[i].weight = base[i] + step * delta[i];
            }
            let (l1_new, worst_new, thinnest_new) =
                measure(parent_poly, sites, cells, areas, scratch, order_buf);
            if thinnest_new >= 0.5 * thinnest.min(1.0) && l1_new <= (1.0 - 0.25 * step) * l1 {
                (l1, worst, thinnest) = (l1_new, worst_new, thinnest_new);
                accepted = true;
                break;
            }
            step *= 0.5;
        }
        if !accepted {
            for i in 0..k {
                sites[i].weight = base[i];
            }
            measure(parent_poly, sites, cells, areas, scratch, order_buf);
            break;
        }
    }
}

/// Solve `(L + εI) x = r` by Jacobi-preconditioned conjugate gradients, where `L` has diagonal
/// `diag` and off-diagonal entries `-c` for each `(i, j, c)`. The small `ε` makes the system
/// definite (a Laplacian is singular along constants, which do not change a power diagram).
fn solve_laplacian(diag: &[f64], off: &[(usize, usize, f64)], r: &[f64]) -> Vec<f64> {
    let n = diag.len();
    let shift = 1e-9 * diag.iter().sum::<f64>() / n.max(1) as f64 + f64::MIN_POSITIVE;
    let apply = |x: &[f64], y: &mut [f64]| {
        for i in 0..n {
            y[i] = (diag[i] + shift) * x[i];
        }
        for &(i, j, c) in off {
            y[i] -= c * x[j];
            y[j] -= c * x[i];
        }
    };
    let mean = r.iter().sum::<f64>() / n.max(1) as f64;
    let mut res: Vec<f64> = r.iter().map(|v| v - mean).collect();
    let mut x = vec![0.0_f64; n];
    let precond = |v: &[f64]| -> Vec<f64> { (0..n).map(|i| v[i] / (diag[i] + shift)).collect() };
    let mut z = precond(&res);
    let mut p = z.clone();
    let mut rz: f64 = res.iter().zip(&z).map(|(a, b)| a * b).sum();
    let stop = 1e-20 * res.iter().map(|v| v * v).sum::<f64>();
    let mut ap = vec![0.0_f64; n];
    for _ in 0..(4 * n).clamp(8, 400) {
        if rz.is_nan() || rz <= 0.0 || res.iter().map(|v| v * v).sum::<f64>() <= stop {
            break;
        }
        apply(&p, &mut ap);
        let pap: f64 = p.iter().zip(&ap).map(|(a, b)| a * b).sum();
        if pap.is_nan() || pap <= 0.0 {
            break;
        }
        let alpha = rz / pap;
        for i in 0..n {
            x[i] += alpha * p[i];
            res[i] -= alpha * ap[i];
        }
        z = precond(&res);
        let rz_new: f64 = res.iter().zip(&z).map(|(a, b)| a * b).sum();
        let beta = rz_new / rz;
        rz = rz_new;
        for i in 0..n {
            p[i] = z[i] + beta * p[i];
        }
    }
    x
}

/// Solve one level of a power-diagram Voronoi treemap inside `parent_poly`.
///
/// Two passes: up to 65 Lloyd iterations that move sites to their cell centroids while scaling
/// radii, then a damped Newton refinement of the weights alone (`refine_weights`) until every
/// cell is within [`AREA_TOLERANCE`] of its target or the iteration bound is reached. Callers
/// that need the achieved error should compare `VoronoiCell::area` with
/// `PowerSite::target_area`.
///
/// Weights may be negative on return; only their differences are meaningful. Cost is
/// $O(k^2)$ per sweep.
pub fn solve_voronoi_level(parent_poly: &[[f64; 2]], sites: &mut [PowerSite]) -> Vec<VoronoiCell> {
    let (parent_area, _) = polygon_area_centroid(parent_poly);
    if sites.is_empty() || parent_area <= 1e-9 {
        return Vec::new();
    }
    let k = sites.len();
    let eps = 1e-8 * parent_area;
    let rho = 0.35_f64;
    let max_iters = 65;

    let mut cells: Vec<Vec<[f64; 2]>> = vec![Vec::with_capacity(16); k];
    let mut areas = vec![0.0_f64; k];
    let mut centroids = vec![[0.0_f64; 2]; k];
    let mut scratch = Vec::with_capacity(24);
    let mut order_buf = Vec::with_capacity(k);

    for iter in 0..max_iters {
        let mut l1_err = 0.0_f64;
        let mut max_rel_err = 0.0_f64;

        for i in 0..k {
            clip_power_cell(
                i,
                sites,
                parent_poly,
                &mut cells[i],
                &mut scratch,
                &mut order_buf,
            );
            let (area, centroid) = polygon_area_centroid(&cells[i]);
            areas[i] = area;
            centroids[i] = centroid;
            let diff = (area - sites[i].target_area).abs();
            l1_err += diff;
            max_rel_err = max_rel_err.max(diff / sites[i].target_area.max(eps));
        }

        if 0.5 * l1_err / parent_area < 0.005 && max_rel_err < 0.01 {
            break;
        }

        // 1. Move sites to current cell centroids (Lloyd relaxation).
        for i in 0..k {
            if areas[i] > eps {
                sites[i].pos = centroids[i];
            }
        }

        // 2. Damped multiplicative radius update with Hahn non-encirclement clamp (`0.97 * d_min`).
        let damp = if iter > 45 { 0.5 * rho } else { rho };
        for i in 0..k {
            let ratio = (sites[i].target_area / areas[i].max(eps)).clamp(1.0 - damp, 1.0 + damp);
            let scale = if iter > 50 { ratio.sqrt() } else { ratio };
            let r_raw = sites[i].weight.max(eps).sqrt() * scale;

            let mut d_min_sq = f64::INFINITY;
            for j in 0..k {
                if i != j {
                    let dx = sites[i].pos[0] - sites[j].pos[0];
                    let dy = sites[i].pos[1] - sites[j].pos[1];
                    d_min_sq = d_min_sq.min(dx * dx + dy * dy);
                }
            }
            let r_cap = 0.97 * d_min_sq.sqrt();
            sites[i].weight = r_raw.min(r_cap).powi(2).max(eps);

            // Empty-cell recovery: cap enclosing neighbor weights if cell vanished.
            if areas[i] <= eps {
                sites[i].weight = eps;
                for j in 0..k {
                    if i != j {
                        let dx = sites[i].pos[0] - sites[j].pos[0];
                        let dy = sites[i].pos[1] - sites[j].pos[1];
                        let cap = 0.90 * (dx * dx + dy * dy);
                        if sites[j].weight > cap {
                            sites[j].weight = cap.max(eps);
                        }
                    }
                }
            }
        }
    }

    refine_weights(parent_poly, sites, &mut cells, &mut areas, &mut scratch, &mut order_buf);

    // Final clip so returned polygons match the final converged weights & centroids exactly.
    (0..k)
        .map(|i| {
            clip_power_cell(
                i,
                sites,
                parent_poly,
                &mut cells[i],
                &mut scratch,
                &mut order_buf,
            );
            let (area, centroid) = polygon_area_centroid(&cells[i]);
            VoronoiCell {
                uid: sites[i].uid,
                polygon: std::mem::take(&mut cells[i]),
                centroid: if area > eps { centroid } else { sites[i].pos },
                area,
            }
        })
        .collect()
}
