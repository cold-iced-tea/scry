//! Power-Diagram Voronoi Treemap with deterministic Hilbert-curve seeding
//! (Nocaj & Brandes, CGF 2012; Hahn, Trümper, Moritz, & Döllner, 2014).
//!
//! Uses direct 2D Sutherland–Hodgman half-plane clipping with distance-sorted
//! early pruning (`d_ij > r_max`), no external dependencies, and deterministic output for a
//! given input.
//!
//! Measured (`docs/pressure.md`): every cell within 1.0–1.5% of its target area for 12–240
//! sites, in 0.27 ms at 12 sites, 9 ms at 60 and 660 ms at 240. The solve is quadratic per
//! sweep and is run once per repository, not per frame. It is an iterative heuristic with a
//! tolerance and an iteration cap, not an exact capacity-constrained solver.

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

/// Weight-refinement sweeps after the Lloyd pass.
pub const REFINE_ITERS: usize = 400;
/// Refinement stops once every cell is within this fraction of its target area.
pub const AREA_TOLERANCE: f64 = 0.01;

/// Solve one level of a power-diagram Voronoi treemap inside `parent_poly`.
///
/// Two passes: up to 65 Lloyd iterations that move sites to their cell centroids while scaling
/// radii, then up to [`REFINE_ITERS`] sweeps that adjust weights alone until every cell is
/// within [`AREA_TOLERANCE`] of its target. Convergence is not guaranteed for every input
/// (coincident sites, a parent polygon thinner than a cell); callers that need the achieved
/// error should compare `VoronoiCell::area` with `PowerSite::target_area`.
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

    // Refinement with the sites held still. The pass above moves sites and scales positive
    // radii, capped so no site swallows a neighbour; that cap is also what stops a small cell
    // from shrinking, and it leaves the smallest cells several times too large. A power
    // diagram depends only on weight *differences*, so here weights are free reals and each
    // moves against its own area error: raising `w_i` by `δ` pushes every bisector of cell `i`
    // outward by `δ / (2 d_ij)`, so its area grows by about `δ · perimeter / (2 d)`. That is a
    // damped Jacobi step on the convex capacity objective (Aurenhammer, Hoffmann & Aronov
    // 1998), whose minimum has every cell at exactly its target area.
    let nearest: Vec<f64> = (0..k)
        .map(|i| {
            (0..k)
                .filter(|&j| j != i)
                .map(|j| {
                    (sites[i].pos[0] - sites[j].pos[0]).hypot(sites[i].pos[1] - sites[j].pos[1])
                })
                .fold(f64::INFINITY, f64::min)
        })
        .collect();
    for _ in 0..REFINE_ITERS {
        if k < 2 {
            break;
        }
        let mut max_rel_err = 0.0_f64;
        for i in 0..k {
            clip_power_cell(i, sites, parent_poly, &mut cells[i], &mut scratch, &mut order_buf);
            areas[i] = polygon_area_centroid(&cells[i]).0;
            max_rel_err = max_rel_err
                .max((areas[i] - sites[i].target_area).abs() / sites[i].target_area.max(eps));
        }
        if max_rel_err < AREA_TOLERANCE {
            break;
        }
        for i in 0..k {
            let d = nearest[i];
            if !d.is_finite() || d <= 0.0 {
                continue; // coincident sites: nothing a weight can separate
            }
            let poly = &cells[i];
            let perimeter: f64 = (0..poly.len())
                .map(|a| {
                    let b = (a + 1) % poly.len();
                    (poly[a][0] - poly[b][0]).hypot(poly[a][1] - poly[b][1])
                })
                .sum();
            let step = 0.6 * (sites[i].target_area - areas[i]) * 2.0 * d / perimeter.max(d);
            sites[i].weight += step.clamp(-0.5 * d * d, 0.5 * d * d);
        }
    }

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
