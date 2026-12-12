//! Temporally Stable Boundary Labeling for interactive 3D orbiting
//! (Bekos et al. 2006/2007; Bobák, Čmolík, & Čadík hysteresis model).
//!
//! Guarantees zero leader-line crossings and smooth, non-jittering label rails
//! via Schmitt-trigger left/right rail partitioning, geometry-aware hysteretic
//! bubble-sorting, $O(m)$ Pool-Adjacent-Violators (PAVA) isotonic regression,
//! and a guaranteed-terminating crossing sweep.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailSide {
    Left,
    Right,
}

#[derive(Debug, Clone)]
pub struct RailLabel {
    pub id: u64,
    pub text: String,
    pub accent_hex: u32,
    pub fg_hex: u32,
    pub plate_hex: u32,
    pub anchor_px: [f32; 2],
    pub y_center: f32,
    pub prev_y: f32,
    pub prev_rank: usize,
    pub worth: f32,
}

#[derive(Debug, Clone, Default)]
pub struct BoundaryState {
    pub sides: std::collections::HashMap<u64, RailSide>,
    pub prev_y: std::collections::HashMap<u64, f32>,
    pub prev_rank: std::collections::HashMap<u64, usize>,
}

impl BoundaryState {
    /// Schmitt-trigger left/right rail assignment with `±0.08 * viewport_w` deadband.
    pub fn assign_side(&mut self, id: u64, x: f32, viewport_w: f32) -> RailSide {
        let mid = viewport_w * 0.5;
        let dead = viewport_w * 0.08;
        let side = if x < mid - dead {
            RailSide::Left
        } else if x > mid + dead {
            RailSide::Right
        } else if let Some(&prev) = self.sides.get(&id) {
            prev
        } else if x <= mid {
            RailSide::Left
        } else {
            RailSide::Right
        };
        self.sides.insert(id, side);
        side
    }

    pub fn record_rail(&mut self, labels: &[RailLabel]) {
        for (rank, lbl) in labels.iter().enumerate() {
            self.prev_y.insert(lbl.id, lbl.y_center);
            self.prev_rank.insert(lbl.id, rank);
        }
    }
}

pub fn segments_intersect(a1: [f32; 2], b1: [f32; 2], a2: [f32; 2], b2: [f32; 2]) -> bool {
    let cross = |o: [f32; 2], p: [f32; 2], q: [f32; 2]| {
        (p[0] - o[0]) * (q[1] - o[1]) - (p[1] - o[1]) * (q[0] - o[0])
    };
    let d1 = cross(a1, b1, a2);
    let d2 = cross(a1, b1, b2);
    let d3 = cross(a2, b2, a1);
    let d4 = cross(a2, b2, b1);
    ((d1 > 0.0 && d2 < 0.0) || (d1 < 0.0 && d2 > 0.0))
        && ((d3 > 0.0 && d4 < 0.0) || (d3 < 0.0 && d4 > 0.0))
}

/// Place labels on one rail: hysteretic ordering, $O(m)$ pool-adjacent-violators isotonic
/// regression for the slot positions, then an all-pairs uncrossing pass.
///
/// On return no two leaders properly intersect (tested over all pairs). Leaders that only
/// touch, or overlap collinearly, are not counted as crossings by [`segments_intersect`].
/// Labels come back sorted by slot position. The uncrossing pass is $O(m^2)$ per sweep.
pub fn layout_rail_temporally_stable(
    labels: &mut [RailLabel],
    x_rail: f32,
    y_min_bound: f32,
    y_max_bound: f32,
    h_slot: f32,
) {
    if labels.is_empty() {
        return;
    }
    let eps_y = 8.0_f32;
    let mu_temp = 3.0_f32;

    // 1. Sort by previous rank, breaking ties by current anchor y.
    labels.sort_by(|a, b| {
        a.prev_rank
            .cmp(&b.prev_rank)
            .then_with(|| a.anchor_px[1].total_cmp(&b.anchor_px[1]))
    });

    // 2. Geometry-aware hysteretic bubble pass.
    for _ in 0..labels.len() {
        let mut swapped = false;
        for i in 0..labels.len() - 1 {
            let yi = labels[i].anchor_px[1];
            let yj = labels[i + 1].anchor_px[1];
            let bi = [x_rail, labels[i].prev_y];
            let bj = [x_rail, labels[i + 1].prev_y.max(labels[i].prev_y + h_slot)];
            let would_cross =
                segments_intersect(labels[i].anchor_px, bi, labels[i + 1].anchor_px, bj);

            if yj < yi - eps_y || (yj < yi && would_cross) {
                labels.swap(i, i + 1);
                swapped = true;
            }
        }
        if !swapped {
            break;
        }
    }

    // 3. O(m) PAVA Isotonic Regression on `z_k = Y_k - k * h_slot`.
    struct Block {
        sum_z: f32,
        weight: f32,
        start: usize,
        end: usize,
    }
    let mut blocks: Vec<Block> = Vec::with_capacity(labels.len());

    for (k, lbl) in labels.iter().enumerate() {
        let y_target = (lbl.anchor_px[1] + mu_temp * lbl.prev_y) / (1.0 + mu_temp);
        let z_k = y_target - (k as f32) * h_slot;
        blocks.push(Block {
            sum_z: z_k,
            weight: 1.0,
            start: k,
            end: k,
        });
        while blocks.len() >= 2 {
            let n = blocks.len();
            if blocks[n - 2].sum_z / blocks[n - 2].weight
                > blocks[n - 1].sum_z / blocks[n - 1].weight
            {
                let top = blocks.pop().unwrap();
                let prev = blocks.last_mut().unwrap();
                prev.sum_z += top.sum_z;
                prev.weight += top.weight;
                prev.end = top.end;
            } else {
                break;
            }
        }
    }

    for blk in &blocks {
        let z_mean = blk.sum_z / blk.weight;
        for (k, lbl) in labels
            .iter_mut()
            .enumerate()
            .take(blk.end + 1)
            .skip(blk.start)
        {
            lbl.y_center = z_mean + (k as f32) * h_slot;
        }
    }

    // Clamp inside `[y_min_bound + h_slot/2, y_max_bound - h_slot/2]`.
    let mut min_y = y_min_bound + 0.5 * h_slot;
    for lbl in labels.iter_mut() {
        lbl.y_center = lbl.y_center.max(min_y);
        min_y = lbl.y_center + h_slot;
    }
    let mut max_y = y_max_bound - 0.5 * h_slot;
    for lbl in labels.iter_mut().rev() {
        lbl.y_center = lbl.y_center.min(max_y);
        max_y = lbl.y_center - h_slot;
    }

    // 4. Uncross every pair, not only neighbours. Two leaders can cross while the label
    //    between them stays clear of both (its anchor inside the triangle they enclose), and
    //    clamping against the rail bounds produces exactly that. Exchanging the slots of a
    //    properly crossing pair strictly shortens the total leader length (triangle
    //    inequality), so the loop cannot cycle; the pass cap only guards float ties.
    let m = labels.len();
    for _ in 0..m * m + 1 {
        let mut crossed = false;
        for i in 0..m {
            for j in i + 1..m {
                let bi = [x_rail, labels[i].y_center];
                let bj = [x_rail, labels[j].y_center];
                if segments_intersect(labels[i].anchor_px, bi, labels[j].anchor_px, bj) {
                    let (yi, yj) = (labels[i].y_center, labels[j].y_center);
                    labels.swap(i, j);
                    labels[i].y_center = yi;
                    labels[j].y_center = yj;
                    crossed = true;
                }
            }
        }
        if !crossed {
            break;
        }
    }
}
