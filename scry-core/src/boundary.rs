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
        let vw = if viewport_w.is_finite() && viewport_w > 0.0 {
            viewport_w
        } else {
            0.0
        };
        let mid = vw * 0.5;
        let dead = vw * 0.08;
        let x = if x.is_finite() { x } else { mid };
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
    if !a1[0].is_finite()
        || !a1[1].is_finite()
        || !b1[0].is_finite()
        || !b1[1].is_finite()
        || !a2[0].is_finite()
        || !a2[1].is_finite()
        || !b2[0].is_finite()
        || !b2[1].is_finite()
    {
        return false;
    }
    let cross = |o: [f32; 2], p: [f32; 2], q: [f32; 2]| -> f64 {
        (p[0] as f64 - o[0] as f64) * (q[1] as f64 - o[1] as f64)
            - (p[1] as f64 - o[1] as f64) * (q[0] as f64 - o[0] as f64)
    };
    let d1 = cross(a1, b1, a2);
    let d2 = cross(a1, b1, b2);
    let d3 = cross(a2, b2, a1);
    let d4 = cross(a2, b2, b1);
    ((d1 > 0.0 && d2 < 0.0) || (d1 < 0.0 && d2 > 0.0))
        && ((d3 > 0.0 && d4 < 0.0) || (d3 < 0.0 && d4 > 0.0))
}

/// Exact $O(m)$ PAVA Isotonic Regression + guaranteed-zero-crossing sweep.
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
    let mu_temp = 3.0_f64;

    // Sanitize rail geometry parameters so non-finite or inverted bounds never poison layout.
    let x_rail = if x_rail.is_finite() { x_rail } else { 0.0 };
    let y_min_raw = if y_min_bound.is_finite() {
        y_min_bound
    } else {
        0.0
    };
    let y_max_raw = if y_max_bound.is_finite() {
        y_max_bound
    } else {
        y_min_raw
    };
    let (y_min_bound, y_max_bound) = if y_min_raw <= y_max_raw {
        (y_min_raw, y_max_raw)
    } else {
        (y_max_raw, y_min_raw)
    };
    let h_slot = if h_slot.is_finite() && h_slot >= 0.0 {
        h_slot
    } else {
        0.0
    };

    // Allowed center range `[y_lo, y_hi]`. When the rail height is smaller than `h_slot`,
    // collapse cleanly to the rail midpoint so centers remain inside `[y_min_bound, y_max_bound]`.
    let half_slot = (0.5 * f64::from(h_slot))
        .min(0.5 * (f64::from(y_max_bound) - f64::from(y_min_bound))) as f32;
    let y_lo = (f64::from(y_min_bound) + f64::from(half_slot)) as f32;
    let y_hi = ((f64::from(y_max_bound) - f64::from(half_slot)) as f32).max(y_lo);
    let y_mid = ((f64::from(y_lo) + f64::from(y_hi)) * 0.5) as f32;

    // When oversubscribed (`(m - 1) * h_slot > y_hi - y_lo`), compress effective slot spacing
    // so every label remains monotonic and strictly within `[y_lo, y_hi]`.
    let eff_slot = if labels.len() > 1 {
        let span = (f64::from(y_hi) - f64::from(y_lo)).max(0.0);
        f64::from(h_slot).min(span / ((labels.len() - 1) as f64)) as f32
    } else {
        h_slot
    };

    // Sanitize non-finite label inputs (`NaN` / `±Inf`) before sorting, PAVA, and crossing checks.
    for lbl in labels.iter_mut() {
        if !lbl.anchor_px[0].is_finite() {
            lbl.anchor_px[0] = x_rail;
        }
        if !lbl.anchor_px[1].is_finite() {
            lbl.anchor_px[1] = if lbl.prev_y.is_finite() {
                lbl.prev_y.clamp(y_lo, y_hi)
            } else {
                y_mid
            };
        }
        if !lbl.prev_y.is_finite() {
            lbl.prev_y = lbl.anchor_px[1].clamp(y_lo, y_hi);
        }
    }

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
            let bj = [x_rail, labels[i + 1].prev_y.max(labels[i].prev_y + eff_slot)];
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

    // 3. O(m) PAVA Isotonic Regression on `z_k = Y_k - k * eff_slot` in `f64` to avoid overflow.
    struct Block {
        sum_z: f64,
        weight: f64,
        start: usize,
        end: usize,
    }
    let mut blocks: Vec<Block> = Vec::with_capacity(labels.len());
    let eff_slot_f64 = eff_slot as f64;

    for (k, lbl) in labels.iter().enumerate() {
        let y_target = (lbl.anchor_px[1] as f64 + mu_temp * lbl.prev_y as f64) / (1.0 + mu_temp);
        let z_k = y_target - (k as f64) * eff_slot_f64;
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
            let y = (z_mean + (k as f64) * eff_slot_f64) as f32;
            lbl.y_center = if y.is_finite() { y } else { y_mid };
        }
    }

    // Clamp inside `[y_lo, y_hi]` while preserving monotonic ordering even when oversubscribed.
    let mut min_y = y_lo;
    for lbl in labels.iter_mut() {
        lbl.y_center = lbl.y_center.max(min_y).clamp(y_lo, y_hi);
        min_y = (lbl.y_center + eff_slot).min(y_hi);
    }
    let mut max_y = y_hi;
    for lbl in labels.iter_mut().rev() {
        lbl.y_center = lbl.y_center.min(max_y).clamp(y_lo, y_hi);
        max_y = (lbl.y_center - eff_slot).max(y_lo);
    }

    // 4. Final exact all-pairs crossing sweep (convex quadrilateral inequality guarantees
    // every uncrossing swap strictly reduces total Euclidean leader length, so termination is
    // guaranteed while preserving slot `y_center` monotonicity and temporal stability when
    // no crossings exist).
    let max_passes = labels.len().saturating_mul(4).max(8);
    for _ in 0..max_passes {
        let mut crossed = false;
        for i in 0..labels.len() {
            for j in (i + 1)..labels.len() {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_label(id: u64, anchor_px: [f32; 2], prev_y: f32, prev_rank: usize) -> RailLabel {
        RailLabel {
            id,
            text: format!("L{id}"),
            accent_hex: 0,
            fg_hex: 0,
            plate_hex: 0,
            anchor_px,
            y_center: 0.0,
            prev_y,
            prev_rank,
            worth: 1.0,
        }
    }

    #[test]
    fn whet_boundary_empty_pava_and_bubble_pass() {
        // Kills foil-scry-85e0247e (labels.is_empty() && false -> underflow panic)
        let mut empty: Vec<RailLabel> = Vec::new();
        layout_rail_temporally_stable(&mut empty, 300.0, 0.0, 600.0, 20.0);
        assert!(empty.is_empty());

        // Kills foil-scry-e29c4a94 (L100), foil-scry-5c6bc66c (L102),
        // foil-scry-328219b1 (L109), foil-scry-a7cb8b2c (L139),
        // foil-scry-4bf220ce (L157), foil-scry-79b70724 (L179)
        let mut inverted = vec![
            mk_label(10, [100.0, 260.0], 260.0, 0),
            mk_label(20, [100.0, 100.0], 100.0, 1),
        ];
        layout_rail_temporally_stable(&mut inverted, 300.0, 0.0, 600.0, 20.0);
        assert_eq!(inverted[0].id, 20);
        assert_eq!(inverted[1].id, 10);
        assert!((inverted[0].y_center - 100.0).abs() < 1.0);
        assert!((inverted[1].y_center - 260.0).abs() < 1.0);
    }

    #[test]
    fn whet_boundary_hysteretic_crossing_condition() {
        // Kills foil-scry-290fd34d (L104: labels[i+1].prev_y -> labels[i+0].prev_y):
        // yj=100 < yi=104 (within eps_y=8 so yj < yi - eps_y is false).
        // With orig bj=(300, 200), leaders (200,104)->(300,50) and (100,100)->(300,200) do NOT cross
        // so order stays [1, 2]. With mutated bj=(300, 70), they DO cross and swap to [2, 1].
        let mut no_swap = vec![
            mk_label(1, [200.0, 104.0], 50.0, 0),
            mk_label(2, [100.0, 100.0], 200.0, 1),
        ];
        layout_rail_temporally_stable(&mut no_swap, 300.0, 0.0, 600.0, 20.0);
        assert_eq!(no_swap[0].id, 1, "non-crossing pair within eps_y must keep prev_rank");
        assert_eq!(no_swap[1].id, 2);
        assert!(
            (no_swap[0].y_center - 63.5).abs() < 1.0 && (no_swap[1].y_center - 175.0).abs() < 1.0,
            "non-crossing pair must not merge PAVA blocks; got {:?}",
            (no_swap[0].y_center, no_swap[1].y_center)
        );

        // Kills foil-scry-33079197 (L106: labels[i+1].anchor_px -> labels[i+0].anchor_px):
        // yj=100 < yi=104 (within eps_y=8), orig leaders (100,104)->(300,100) and (200,100)->(300,200)
        // DO cross, so step 2 swaps them before PAVA, putting label 2 near y=165..175 or keeping
        // distinct PAVA targets vs unswapped.
        let mut must_swap = vec![
            mk_label(1, [100.0, 104.0], 100.0, 0),
            mk_label(2, [200.0, 100.0], 200.0, 1),
        ];
        layout_rail_temporally_stable(&mut must_swap, 300.0, 0.0, 600.0, 20.0);
        // After swap in step 2: [L2(y_target=175), L1(y_target=101)] -> PAVA merges to mean z=(175+81)/2=128
        // -> y_centers [128, 148] (vs unswapped [101, 175]).
        assert!(
            (must_swap[1].y_center - must_swap[0].y_center - 20.0).abs() < 1.0,
            "hysteretic crossing swap must merge PAVA block; got {:?}",
            (must_swap[0].y_center, must_swap[1].y_center)
        );
    }

    #[test]
    fn whet_boundary_final_crossing_sweep() {
        // Kills foil-scry-24fc3641 (L181), foil-scry-2889c9fe (L182),
        // foil-scry-14dc0e80 (L183), foil-scry-4064a584 (L184), foil-scry-65258d42 (L186):
        // Construct two labels where step 2 does NOT swap (yi=100 < yj=150),
        // yet PAVA places y_center[0]=200 and y_center[1]=220? Wait: we want leaders to cross AFTER PAVA.
        // Label 1: anchor=(200, 100), prev_y=300, prev_rank=0 -> y_target=250.
        // Label 2: anchor=(100, 110), prev_y=100, prev_rank=1 -> y_target=102.5.
        // Wait: yj=110 > yi=100, so step 2 NEVER swaps!
        // PAVA merges [250, 102.5] -> z0=250, z1=82.5 -> mean=166.25 -> y_center = [166.25, 186.25].
        // Leader 1: (200, 100) -> (300, 166.25). Leader 2: (100, 110) -> (300, 186.25).
        // Check crossing: at x=200, L2 is at y=148.125 > 100 (below L1), at x=300 L2 is at 186.25 > 166.25 (still below).
        // Flip anchor_x so L1 is further left and lower y:
        // Label 1: anchor=(100, 100), prev_y=100, prev_rank=0 -> y_target=100.
        // Label 2: anchor=(200, 120), prev_y=400, prev_rank=1 -> y_target=330.
        // Still no crossing because y1<y2 and b1<b2.
        // For leaders to cross with y1 < y2 and b1 < b2:
        // L1=(200, 100)->(300, 200) (slope +1.0), L2=(100, 120)->(300, 220) (slope +0.5):
        // At x=200, L2 is at 170 > 100; at x=300, L2 is at 220 > 200.
        // Instead, make L1=(100, 100)->(300, 300) (slope +1.0) and L2=(200, 150)->(300, 320):
        // At x=200, L1 is at 200 > 150 (L2 is above L1!), at x=300, L1 is at 300 < 320 (L2 is below L1!) -> CROSSES!
        let mut sweep = vec![
            mk_label(1, [100.0, 100.0], 380.0, 0),
            mk_label(2, [200.0, 150.0], 400.0, 1),
        ];
        layout_rail_temporally_stable(&mut sweep, 300.0, 0.0, 600.0, 20.0);

        // Step 4 MUST have swapped ids [2, 1] while keeping y_center[0] < y_center[1]
        assert_eq!(sweep[0].id, 2, "final sweep must swap crossing labels");
        assert_eq!(sweep[1].id, 1);
        assert!(
            sweep[1].y_center >= sweep[0].y_center + 19.5,
            "final sweep must preserve distinct slot y_centers: {:?}",
            (sweep[0].y_center, sweep[1].y_center)
        );
        assert!(
            !segments_intersect(
                sweep[0].anchor_px,
                [300.0, sweep[0].y_center],
                sweep[1].anchor_px,
                [300.0, sweep[1].y_center],
            ),
            "final sweep must leave zero leader crossings"
        );
    }

    #[test]
    fn bb_r10_0001_oversubscribed_rail_stays_within_bounds_and_monotonic() {
        let mut labels: Vec<RailLabel> = (0..10)
            .map(|i| mk_label(i as u64, [50.0, (i as f32) * 10.0], (i as f32) * 10.0, i))
            .collect();
        let y_min = 0.0_f32;
        let y_max = 100.0_f32;
        let h_slot = 20.0_f32;
        layout_rail_temporally_stable(&mut labels, 100.0, y_min, y_max, h_slot);

        let lo = y_min + 0.5 * h_slot;
        let hi = y_max - 0.5 * h_slot;
        for (idx, lbl) in labels.iter().enumerate() {
            assert!(
                lbl.y_center.is_finite(),
                "label[{idx}].y_center must be finite, got {}",
                lbl.y_center
            );
            assert!(
                lbl.y_center >= lo - 1e-4 && lbl.y_center <= hi + 1e-4,
                "label[{idx}].y_center = {} must stay within [{lo}, {hi}]",
                lbl.y_center
            );
            if idx > 0 {
                assert!(
                    lbl.y_center >= labels[idx - 1].y_center,
                    "labels must stay monotonic: {} < {}",
                    lbl.y_center,
                    labels[idx - 1].y_center
                );
            }
        }
    }

    #[test]
    fn bb_r10_0001_non_finite_inputs_do_not_poison_pava_or_crossing_checks() {
        let mut labels = vec![
            mk_label(1, [f32::NAN, f32::NAN], f32::NAN, 0),
            mk_label(2, [50.0, f32::INFINITY], f32::NEG_INFINITY, 1),
            mk_label(3, [f32::NEG_INFINITY, 40.0], f32::NAN, 2),
            mk_label(4, [80.0, 70.0], 70.0, 3),
        ];
        layout_rail_temporally_stable(&mut labels, 100.0, 0.0, 200.0, 20.0);

        for (idx, lbl) in labels.iter().enumerate() {
            assert!(
                lbl.y_center.is_finite()
                    && lbl.anchor_px[0].is_finite()
                    && lbl.anchor_px[1].is_finite()
                    && lbl.prev_y.is_finite(),
                "label[{idx}] must have all finite coordinates after layout: {:?}",
                (lbl.anchor_px, lbl.prev_y, lbl.y_center)
            );
            assert!(
                lbl.y_center >= 10.0 - 1e-4 && lbl.y_center <= 190.0 + 1e-4,
                "label[{idx}].y_center = {} out of [10, 190]",
                lbl.y_center
            );
            if idx > 0 {
                assert!(lbl.y_center >= labels[idx - 1].y_center);
            }
        }
        assert!(!segments_intersect(
            [f32::NAN, 0.0],
            [10.0, 10.0],
            [0.0, 10.0],
            [10.0, 0.0]
        ));
    }
}
