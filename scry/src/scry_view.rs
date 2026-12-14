use crate::paint::{Fonts, render_scene};
use gpui::{prelude::*, *};
use scry_core::{
    BoundaryState, Camera, CounterfactualState, FoldMode, Frame, Ink, Node, NodeKind, Outpost,
    PersistenceLoop, PhaseField, ProofDiff, ProofStrand, Scene, SiegeConfig, SpineClay, Target,
    compute_beta1_persistence, compute_phase_field, demo_constellation_ensemble,
    demo_euclid_human_proof, diff_proofs, generate_erdos_ensemble,
    generate_erdos_szekeres_human_baseline, generate_raft_ensemble, generate_raft_jitter_baseline,
    generate_siege_baseline, generate_siege_ensemble, hit_scene, layout_proof_compare,
    layout_proof_with_clay,
};
use std::rc::Rc;
use std::time::{Duration, Instant};

pub(crate) fn ink_rgba(ink: Ink, alpha: f32) -> Rgba {
    Rgba {
        a: alpha,
        ..rgb(ink.hex())
    }
}

/// Clamp viewport dimension to a finite, bounded canvas size.
pub(crate) fn sanitize_viewport_dim(raw: f32, chrome: f32, min_dim: f32) -> f32 {
    if !raw.is_finite() {
        return min_dim;
    }
    (raw - chrome).clamp(min_dim, 16_384.0)
}

/// Reject non-finite or undersized canvas bounds (guards against NaN/Inf bypassing `<=`).
pub(crate) fn valid_canvas_bounds(w: f32, h: f32, min_w: f32, min_h: f32) -> bool {
    w.is_finite() && h.is_finite() && w > min_w && h > min_h
}

/// Validate a pointer drag origin so non-finite (`NaN`/`Inf`) coordinates never wedge drag state.
pub(crate) fn finite_drag_origin(pos: Point<Pixels>) -> Option<Point<Pixels>> {
    let x: f32 = pos.x.into();
    let y: f32 = pos.y.into();
    if x.is_finite() && y.is_finite() {
        Some(pos)
    } else {
        None
    }
}

/// Validate a pointer drag delta `(dx, dy)` and return `(dx, dy, hypot)` only when strictly finite.
pub(crate) fn finite_drag_delta(dx: f32, dy: f32) -> Option<(f32, f32, f32)> {
    if !dx.is_finite() || !dy.is_finite() {
        return None;
    }
    let dist = dx.hypot(dy);
    if dist.is_finite() {
        Some((dx, dy, dist))
    } else {
        None
    }
}

/// Look up a `Node` strictly by stable `n.id` rather than Vec index.
pub(crate) fn find_node_by_id(nodes: &[Node], id: usize) -> Option<&Node> {
    nodes.iter().find(|n| n.id == id)
}

/// Look up an `Outpost` strictly by stable `o.id` rather than Vec index.
pub(crate) fn find_outpost_by_id(outposts: &[Outpost], id: usize) -> Option<&Outpost> {
    outposts.iter().find(|o| o.id == id)
}

/// Saturating node-selection step; returns `None` when `node_count == 0`.
pub(crate) fn step_node_index(
    current: Option<usize>,
    delta: isize,
    max_idx: usize,
    node_count: usize,
) -> Option<usize> {
    if node_count == 0 {
        return None;
    }
    let clamped_max = max_idx.min(node_count - 1);
    let cur = isize::try_from(current.unwrap_or(0).min(clamped_max)).unwrap_or(isize::MAX);
    let max_i = isize::try_from(clamped_max).unwrap_or(isize::MAX);
    Some(cur.saturating_add(delta).clamp(0, max_i) as usize)
}

/// Saturating 4D scrub cursor; returns `(None, None)` when `node_count == 0`.
pub(crate) fn scrub_4d_cursor(
    current: Option<usize>,
    delta: isize,
    node_count: usize,
) -> (Option<usize>, Option<usize>) {
    if node_count == 0 {
        return (None, None);
    }
    let max_idx = node_count - 1;
    let cur = isize::try_from(current.unwrap_or(max_idx).min(max_idx)).unwrap_or(isize::MAX);
    let max_i = isize::try_from(max_idx).unwrap_or(isize::MAX);
    let next = cur.saturating_add(delta).clamp(0, max_i) as usize;
    let cursor = if next == max_idx { None } else { Some(next) };
    (cursor, Some(next))
}

/// Ordered distinct `Node.id`s for ID-safe 4D playback, scrubbing, and selection stepping.
pub(crate) fn ordered_node_ids(nodes: &[Node]) -> Vec<usize> {
    let mut ids: Vec<usize> = nodes.iter().map(|n| n.id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// ID-aware selection step across visible nodes (`n.id <= cursor` when `time_cursor` is active).
pub(crate) fn step_node_id(
    nodes: &[Node],
    current_id: Option<usize>,
    time_cursor: Option<usize>,
    delta: isize,
) -> Option<usize> {
    let visible: Vec<usize> = ordered_node_ids(nodes)
        .into_iter()
        .filter(|&id| time_cursor.is_none_or(|c| id <= c))
        .collect();
    if visible.is_empty() {
        return None;
    }
    let cur_pos = current_id.and_then(|cid| visible.iter().position(|&id| id == cid));
    let next_pos = step_node_index(cur_pos, delta, visible.len() - 1, visible.len())?;
    visible.get(next_pos).copied()
}

/// ID-aware 4D scrub cursor mapping positions to real `Node.id` values.
pub(crate) fn scrub_4d_node_cursor(
    nodes: &[Node],
    current_cursor: Option<usize>,
    delta: isize,
) -> (Option<usize>, Option<usize>) {
    let ids = ordered_node_ids(nodes);
    if ids.is_empty() {
        return (None, None);
    }
    let cur_pos = current_cursor.map(|c| ids.iter().rposition(|&id| id <= c).unwrap_or(0));
    let (next_pos_opt, sel_pos_opt) = scrub_4d_cursor(cur_pos, delta, ids.len());
    let next_cursor = next_pos_opt.and_then(|p| ids.get(p).copied());
    let next_sel = sel_pos_opt.and_then(|p| ids.get(p).copied());
    (next_cursor, next_sel)
}

/// Advance 4D playback by one real `Node.id` step; returns `(next_cursor, next_selected, still_playing)`.
pub(crate) fn advance_4d_playback(
    nodes: &[Node],
    current_cursor: Option<usize>,
) -> (Option<usize>, Option<usize>, bool) {
    let ids = ordered_node_ids(nodes);
    if ids.is_empty() {
        return (None, None, false);
    }
    let cur_pos = current_cursor
        .and_then(|c| ids.iter().rposition(|&id| id <= c))
        .unwrap_or(0);
    if cur_pos + 1 >= ids.len() {
        (None, ids.last().copied(), false)
    } else {
        let next_id = ids[cur_pos + 1];
        (Some(next_id), Some(next_id), true)
    }
}

/// Compute overflow-safe `(visible_count, total_count, progress_frac)` for the 4D timebar.
pub(crate) fn timebar_progress(nodes: &[Node], time_cursor: Option<usize>) -> (usize, usize, f32) {
    let total = nodes.len().max(1);
    let cur = match time_cursor {
        Some(c) => nodes.iter().filter(|n| n.id <= c).count().min(total),
        None => total,
    };
    let frac = (cur as f32 / total as f32).clamp(0.0, 1.0);
    (cur, total, frac)
}

struct Drag {
    last: Point<Pixels>,
    distance: f32,
    /// If the drag started directly on a 3D node, tug the spine like Spore clay!
    sculpt_node: Option<usize>,
}

pub(crate) struct ScryView {
    proof: ProofStrand,
    pub(crate) compare: Option<(ProofStrand, ProofDiff)>,
    fold: FoldMode,
    focus_domain: Option<usize>,
    flat_table: bool,
    selected: Option<Target>,
    /// 4D playback cursor (`None` = show all steps; `Some(k)` = steps `0..=k`).
    pub(crate) time_cursor: Option<usize>,
    pub(crate) playing_4d: bool,
    last_step_at: Instant,
    reduced_motion: bool,
    camera: Camera,
    clay: SpineClay,
    counterfactual: CounterfactualState,
    boundary: BoundaryState,
    phase_field: PhaseField,
    show_phase: bool,
    beta1_loops: Vec<PersistenceLoop>,
    focused_loop_idx: Option<usize>,
    scene: Rc<Scene>,
    drag: Option<Drag>,
    started_at: Instant,
    scan_started_at: Option<Instant>,
    focus: FocusHandle,
}

impl ScryView {
    pub(crate) fn new(
        proof: ProofStrand,
        reduced_motion: bool,
        start_animator: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let selected = proof.nodes.first().map(|n| Target::Node(n.id));
        let beta1_loops = compute_beta1_persistence(&proof);
        let mut ensemble = if proof.theorem.starts_with("siege-of-hall") {
            generate_siege_ensemble(&SiegeConfig::default())
        } else if proof.theorem.starts_with("raft") {
            generate_raft_ensemble()
        } else if proof.theorem.starts_with("erdos_szekeres") {
            generate_erdos_ensemble()
        } else {
            demo_constellation_ensemble()
        };
        ensemble.push(proof.clone());
        let phase_field = compute_phase_field(&ensemble);
        let view = Self {
            proof,
            compare: None,
            fold: FoldMode::Auto,
            focus_domain: None,
            flat_table: false,
            selected,
            time_cursor: None,
            playing_4d: false,
            last_step_at: Instant::now(),
            reduced_motion,
            camera: Camera::default(),
            clay: SpineClay::default(),
            counterfactual: CounterfactualState::default(),
            boundary: BoundaryState::default(),
            phase_field,
            show_phase: true,
            beta1_loops,
            focused_loop_idx: None,
            scene: Rc::new(Scene::default()),
            drag: None,
            started_at: Instant::now(),
            scan_started_at: None,
            focus,
        };
        if start_animator && !reduced_motion {
            view.start_animator(cx);
        }
        view
    }

    fn start_animator(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(16))
                    .await;
                let ok = this.update(cx, |v, cx| {
                    let mut changed = v.scan_progress().is_some();
                    if v.clay.step_jelly(0.016) {
                        changed = true;
                    }
                    if v.playing_4d && v.last_step_at.elapsed() >= Duration::from_millis(650) {
                        v.last_step_at = Instant::now();
                        let (next_cursor, next_sel, still_playing) =
                            advance_4d_playback(&v.proof.nodes, v.time_cursor);
                        v.time_cursor = next_cursor;
                        if let Some(id) = next_sel {
                            v.selected = Some(Target::Node(id));
                        }
                        v.playing_4d = still_playing;
                        changed = true;
                    }
                    if changed || !v.reduced_motion {
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn scan_progress(&self) -> Option<f32> {
        let start = self.scan_started_at?;
        if self.reduced_motion {
            return Some(1.0);
        }
        let elapsed = start.elapsed().as_secs_f32();
        if elapsed > 4.2 {
            None
        } else {
            Some((elapsed / 1.4).min(1.0))
        }
    }

    pub(crate) fn toggle_play_4d(&mut self) {
        if self.playing_4d {
            self.playing_4d = false;
        } else {
            let ids = ordered_node_ids(&self.proof.nodes);
            if ids.is_empty() {
                self.playing_4d = false;
                self.time_cursor = None;
                self.selected = None;
            } else {
                let first_id = ids[0];
                let last_id = *ids.last().unwrap();
                if self.time_cursor.is_none() || self.time_cursor.is_some_and(|c| c >= last_id) {
                    self.time_cursor = Some(first_id);
                    self.selected = Some(Target::Node(first_id));
                }
                self.playing_4d = true;
                self.last_step_at = Instant::now();
            }
        }
    }

    pub(crate) fn scrub_4d(&mut self, delta: isize) {
        self.playing_4d = false;
        let (cursor, sel) = scrub_4d_node_cursor(&self.proof.nodes, self.time_cursor, delta);
        self.time_cursor = cursor;
        self.selected = sel.map(Target::Node);
    }

    pub(crate) fn toggle_compare(&mut self) {
        if self.compare.is_some() {
            self.compare = None;
        } else {
            let base = if self.proof.theorem.starts_with("siege-of-hall") {
                generate_siege_baseline(&SiegeConfig::default())
            } else if self.proof.theorem.starts_with("raft") {
                generate_raft_jitter_baseline()
            } else if self.proof.theorem.starts_with("erdos_szekeres") {
                generate_erdos_szekeres_human_baseline()
            } else {
                demo_euclid_human_proof()
            };
            let diff = diff_proofs(&self.proof, &base);
            self.compare = Some((base, diff));
        }
    }

    fn toggle_fold(&mut self) {
        let folded = match self.fold {
            FoldMode::Auto => self.proof.nodes.len() > 13,
            FoldMode::Folded => true,
            FoldMode::Extended => false,
        };
        self.fold = if folded {
            FoldMode::Extended
        } else {
            FoldMode::Folded
        };
    }

    fn toggle_focus_domain(&mut self) {
        let Some(Target::Node(id)) = self.selected else {
            self.focus_domain = None;
            return;
        };
        if self.focus_domain == Some(id) {
            self.focus_domain = None;
        } else {
            self.focus_domain = Some(id);
        }
    }

    fn step_selection(&mut self, delta: isize) {
        let cur = match self.selected {
            Some(Target::Node(id)) => Some(id),
            _ => None,
        };
        self.selected =
            step_node_id(&self.proof.nodes, cur, self.time_cursor, delta).map(Target::Node);
    }

    fn begin_drag(&mut self, pos: Point<Pixels>) {
        let Some(valid_pos) = finite_drag_origin(pos) else {
            self.drag = None;
            return;
        };
        let x: f32 = valid_pos.x.into();
        let y: f32 = valid_pos.y.into();
        // Only start Spore clay sculpting when grabbing a 3D vertex directly (not the margin rail).
        let sculpt_node = if self.compare.is_none() {
            match hit_scene(&self.scene, x, y - 52.0) {
                Some(Target::Node(id)) => {
                    // Check if the hit was a 3D vertex (depth > -500) rather than a boundary rail.
                    let is_rail = self.scene.items.iter().any(|it| {
                        it.target == Some(Target::Node(id))
                            && it.depth <= -500.0
                            && (it.centre[0] - x).hypot(it.centre[1] - (y - 52.0)) <= it.hit_radius
                    });
                    if is_rail { None } else { Some(id) }
                }
                _ => None,
            }
        } else {
            None
        };
        self.drag = Some(Drag {
            last: valid_pos,
            distance: 0.0,
            sculpt_node,
        });
    }

    fn drag_to(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(ref mut drag) = self.drag else {
            return;
        };
        let raw_dx: f32 = (ev.position.x - drag.last.x).into();
        let raw_dy: f32 = (ev.position.y - drag.last.y).into();
        let Some((dx, dy, step_dist)) = finite_drag_delta(raw_dx, raw_dy) else {
            return;
        };
        drag.last = ev.position;
        drag.distance += step_dist;
        if let Some(node_id) = drag.sculpt_node {
            // Convert screen drag `(dx, dy)` into exact camera-aligned 3D world delta!
            let cy = self.camera.yaw.cos();
            let sy = self.camera.yaw.sin();
            let cp = self.camera.pitch.cos();
            let sp = self.camera.pitch.sin();
            let right = [cy, 0.0, sy];
            let up = [sy * sp, cp, -cy * sp];
            let scale = (self.camera.dist / 760.0).clamp(0.8, 5.5);
            let world_delta = [
                (right[0] * dx - up[0] * dy) * scale,
                (right[1] * dx - up[1] * dy) * scale,
                (right[2] * dx - up[2] * dy) * scale,
            ];
            self.clay.sculpt_tug(&self.proof, node_id, world_delta);
            self.selected = Some(Target::Node(node_id));
        } else if ev.modifiers.shift {
            self.camera.turn(0.0, dy * 0.008);
        } else {
            self.camera.turn(dx * 0.008, dy * 0.005);
        }
        cx.notify();
    }

    fn finish_drag(&mut self, pos: Point<Pixels>, alt: bool, cx: &mut Context<Self>) {
        let Some(drag) = self.drag.take() else {
            return;
        };
        if drag.distance < 6.0 {
            let x: f32 = pos.x.into();
            let y: f32 = pos.y.into();
            if let Some(hit) = hit_scene(&self.scene, x, y - 52.0) {
                self.selected = Some(hit);
                if alt {
                    self.counterfactual.toggle_target(hit);
                }
                cx.notify();
            }
        }
    }

    fn render_header(&self, fonts: &Fonts) -> impl IntoElement {
        let mode = if self.flat_table {
            "TABLE"
        } else if self.compare.is_some() {
            "GHOST COMPARE"
        } else if self.focus_domain.is_some() {
            "DOMAIN UNFOLD"
        } else if self.fold == FoldMode::Folded
            || (self.fold == FoldMode::Auto && self.proof.nodes.len() > 20)
        {
            "DOMAIN FOLDED"
        } else if self.playing_4d || self.time_cursor.is_some() {
            "4D PLAYBACK"
        } else {
            "3D PROOF"
        };

        div()
            .flex()
            .items_center()
            .justify_between()
            .px_5()
            .py_3()
            .border_b_1()
            .border_color(rgb(Ink::Rule.hex()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .font_family(fonts.display.clone())
                            .text_size(px(22.0))
                            .text_color(rgb(Ink::Ink.hex()))
                            .child(format!("Scry · {}", self.proof.theorem)),
                    )
                    .child(
                        div()
                            .px_2()
                            .py(px(2.0))
                            .rounded_sm()
                            .bg(ink_rgba(Ink::Violet, 0.14))
                            .border_1()
                            .border_color(rgb(Ink::Violet.hex()))
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Violet.hex()))
                            .child(mode),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .text_color(rgb(Ink::Dim.hex()))
                            .child(self.proof.source_label.clone()),
                    ),
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Faint.hex()))
                    .child("p play 4D · [/] scrub · C compare · Space scan · Enter unfold · V fold · L table · q quit"),
            )
    }

    fn render_timebar(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let (cur, total, frac) = timebar_progress(&self.proof.nodes, self.time_cursor);
        let play_label = if self.playing_4d {
            "Pause (p)"
        } else {
            "Play 4D (p)"
        };

        div()
            .h(px(44.0))
            .px_5()
            .border_t_1()
            .border_color(rgb(Ink::Rule.hex()))
            .bg(rgb(Ink::Panel.hex()))
            .flex()
            .items_center()
            .gap_4()
            .child(
                div()
                    .id("btn-play-4d")
                    .cursor_pointer()
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(Ink::Apricot.hex()))
                    .bg(ink_rgba(Ink::Apricot, 0.12))
                    .font_family(fonts.small_caps.clone())
                    .text_size(px(12.0))
                    .text_color(rgb(Ink::Apricot.hex()))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_play_4d();
                        cx.notify();
                    }))
                    .child(play_label),
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Ink2.hex()))
                    .child(format!("4D step {cur}/{total}")),
            )
            .child({
                // 14 px Event-Tick Strip: dead ends (coral), leaps (orchid), splits (cyan),
                // open Hold holes (amber + white top pip), plus playhead cursor.
                let ticks: Rc<Vec<(u32, bool, bool)>> = Rc::new(
                    self.proof
                        .nodes
                        .iter()
                        .map(|n| {
                            let hex = if n.dead_end {
                                0xea8079_u32
                            } else if n.open_hole {
                                0xcf9540_u32
                            } else {
                                match n.kind {
                                    NodeKind::Leap => 0xca85eb_u32,
                                    NodeKind::Split => 0x1ab5c4_u32,
                                    NodeKind::Root | NodeKind::Qed => 0x4cb872_u32,
                                    _ => 0x4c5446_u32,
                                }
                            };
                            (hex, n.dead_end || n.open_hole, n.open_hole)
                        })
                        .collect(),
                );
                div()
                    .flex_1()
                    .h(px(14.0))
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(Ink::Rule.hex()))
                    .overflow_hidden()
                    .child(
                        canvas(
                            |_, _, _| (),
                            move |bounds, _, window, _| {
                                window.paint_quad(fill(bounds, rgb(Ink::Paper.hex())));
                                let w = f32::from(bounds.size.width);
                                let h = f32::from(bounds.size.height);
                                if !valid_canvas_bounds(w, h, 4.0, 2.0) {
                                    return;
                                }
                                // Subtle progress backdrop up to current 4D cursor.
                                window.paint_quad(fill(
                                    Bounds::new(bounds.origin, size(px(w * frac), px(h))),
                                    Rgba {
                                        a: 0.14,
                                        ..rgb(Ink::Violet.hex())
                                    },
                                ));
                                let n = ticks.len().max(1);
                                let slot_w = (w / n as f32).max(2.0);
                                for (i, &(hex, tall, is_hole)) in ticks.iter().enumerate() {
                                    let x = bounds.origin.x + px((i as f32 + 0.5) * (w / n as f32));
                                    let tw = if tall {
                                        (slot_w * 0.42).clamp(3.0, 6.0)
                                    } else {
                                        2.0
                                    };
                                    let th = if tall { h - 2.0 } else { h * 0.55 };
                                    window.paint_quad(fill(
                                        Bounds::new(
                                            point(x - px(tw * 0.5), bounds.origin.y + px(h - th)),
                                            size(px(tw), px(th)),
                                        ),
                                        rgb(hex),
                                    ));
                                    if is_hole {
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(x - px(tw * 0.5), bounds.origin.y),
                                                size(px(tw), px(2.5)),
                                            ),
                                            rgb(0xf4f7ec),
                                        ));
                                    }
                                }
                                // Playhead cursor
                                let cx_pos = bounds.origin.x + px((w * frac).clamp(1.0, w - 2.0));
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(cx_pos, bounds.origin.y),
                                        size(px(2.0), px(h)),
                                    ),
                                    rgb(Ink::ApricotBright.hex()),
                                ));
                            },
                        )
                        .size_full(),
                    )
            })
            .child(
                div()
                    .id("btn-compare")
                    .cursor_pointer()
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .border_1()
                    .border_color(if self.compare.is_some() {
                        rgb(Ink::ApricotBright.hex())
                    } else {
                        rgb(Ink::Rule.hex())
                    })
                    .font_family(fonts.small_caps.clone())
                    .text_size(px(12.0))
                    .text_color(if self.compare.is_some() {
                        rgb(Ink::ApricotBright.hex())
                    } else {
                        rgb(Ink::Dim.hex())
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_compare();
                        cx.notify();
                    }))
                    .child(if self.proof.theorem.starts_with("raft") {
                        "Compare Jitter Baseline (C)"
                    } else if self.proof.theorem.starts_with("siege-of-hall") {
                        "Compare Passing Baseline (C)"
                    } else if self.proof.theorem.starts_with("Nat.") {
                        "Compare Human vs AI (C)"
                    } else {
                        "Compare Ghost Baseline (C)"
                    }),
            )
    }

    fn render_right_rail(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let dead_ends = self.proof.nodes.iter().filter(|n| n.dead_end).count();
        let leaps = self
            .proof
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Leap)
            .count();

        let mut col = div()
            .id("scry-rail")
            .w(px(400.0))
            .h_full()
            .flex()
            .flex_col()
            .overflow_y_scroll()
            .border_l_1()
            .border_color(rgb(Ink::Rule.hex()))
            .bg(rgb(Ink::Panel.hex()))
            .px_5()
            .py_5()
            .gap_5();

        if self.counterfactual.is_active() {
            let rep = self.counterfactual.evaluate(&self.proof);
            let shattered = !rep.shattered_holds.is_empty();
            let banner_border = if shattered {
                rgb(0x4be39a)
            } else {
                rgb(Ink::ApricotBright.hex())
            };
            let banner_bg = if shattered {
                Rgba {
                    a: 0.14,
                    ..rgb(0x4be39a)
                }
            } else {
                ink_rgba(Ink::Apricot, 0.14)
            };
            col = col.child(
                div()
                    .p_3()
                    .rounded_sm()
                    .bg(banner_bg)
                    .border_1()
                    .border_color(banner_border)
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .font_family(fonts.small_caps.clone())
                            .text_size(px(12.0))
                            .text_color(banner_border)
                            .child(if shattered {
                                "✦ PARADOX SHATTERED · Hold → Qed"
                            } else {
                                "⚡ COUNTERFACTUAL SHOCKWAVE ACTIVE"
                            }),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .text_color(rgb(Ink::Ink.hex()))
                            .child(format!(
                                "☠ {} poisoned · ⚡ {} collapsed · ✦ {} resolved · ↑ {} res",
                                rep.poisoned_count,
                                rep.collapsed_count,
                                rep.resolved_count,
                                rep.resurrected_count
                            )),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Dim.hex()))
                            .child("Alt-Click or press [x] on any outpost/node · [r] clears"),
                    ),
            );
        }

        // Selected tactic & Lean goal state
        let mut sel = div()
            .flex()
            .flex_col()
            .gap_2()
            .pb_4()
            .border_b_1()
            .border_color(rgb(Ink::Rule.hex()))
            .child(
                div()
                    .font_family(fonts.small_caps.clone())
                    .text_size(px(12.0))
                    .text_color(rgb(Ink::Violet.hex()))
                    .child("SELECTED STEP"),
            );

        match self.selected {
            Some(Target::Node(id)) => {
                if let Some(n) = find_node_by_id(&self.proof.nodes, id) {
                    sel = sel
                        .child(
                            div()
                                .font_family(fonts.display.clone())
                                .text_size(px(18.0))
                                .text_color(if n.dead_end {
                                    rgb(Ink::Rubric.hex())
                                } else {
                                    rgb(Ink::Ink.hex())
                                })
                                .child(n.title.clone()),
                        )
                        .when(!n.goal_state.is_empty(), |el| {
                            el.child(
                                div()
                                    .p_3()
                                    .bg(rgb(Ink::Paper.hex()))
                                    .border_l_2()
                                    .border_color(rgb(Ink::Apricot.hex()))
                                    .font_family(fonts.mono.clone())
                                    .text_size(px(11.0))
                                    .text_color(rgb(Ink::ApricotBright.hex()))
                                    .child(n.goal_state.clone()),
                            )
                        })
                        .child(
                            div()
                                .p_3()
                                .bg(rgb(Ink::Paper.hex()))
                                .border_l_2()
                                .border_color(rgb(Ink::Violet.hex()))
                                .font_family(fonts.mono.clone())
                                .text_size(px(11.0))
                                .line_height(px(17.0))
                                .text_color(rgb(Ink::Ink2.hex()))
                                .child(n.detail.clone()),
                        );
                }
            }
            Some(Target::Outpost(id)) => {
                if let Some(o) = find_outpost_by_id(&self.proof.outposts, id) {
                    sel = sel
                        .child(
                            div()
                                .font_family(fonts.display.clone())
                                .text_size(px(18.0))
                                .text_color(rgb(Ink::Apricot.hex()))
                                .child(o.name.clone()),
                        )
                        .child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(11.0))
                                .text_color(rgb(Ink::Dim.hex()))
                                .child(format!("library: {}", o.library)),
                        )
                        .when(!o.shared_theorems.is_empty(), |el| {
                            el.child(
                                div()
                                    .font_family(fonts.mono.clone())
                                    .text_size(px(11.0))
                                    .text_color(rgb(Ink::Ink2.hex()))
                                    .child(format!(
                                        "shared with: {}",
                                        o.shared_theorems.join(", ")
                                    )),
                            )
                        });
                }
            }
            None => {
                sel = sel.child(
                    div()
                        .font_family(fonts.display.clone())
                        .text_size(px(14.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(
                            "Click a bead or press ←/→ to inspect Lean tactics and goal states.",
                        ),
                );
            }
        }
        col = col.child(sel);

        // Theorem summary
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pb_4()
                .border_b_1()
                .border_color(rgb(Ink::Rule.hex()))
                .child(
                    div()
                        .font_family(fonts.small_caps.clone())
                        .text_size(px(12.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child("THEOREM"),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(self.proof.statement.clone()),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "status: {} · leaps: {} · dead ends: {} · outposts: {}",
                            self.proof.status,
                            leaps,
                            dead_ends,
                            self.proof.outposts.len()
                        )),
                ),
        );

        // Streaming β₁ Persistence Diagram + Ashby Phase Field summary
        let loops_rc = Rc::new(self.beta1_loops.clone());
        let sel_loop = self.focused_loop_idx;
        let mut tda_box = div()
            .flex()
            .flex_col()
            .gap_2()
            .pb_4()
            .border_b_1()
            .border_color(rgb(Ink::Rule.hex()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_family(fonts.small_caps.clone())
                            .text_size(px(12.0))
                            .text_color(rgb(Ink::Violet.hex()))
                            .child("β₁ PERSISTENCE · LOOP BRUSHER"),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(if self.show_phase {
                                rgb(Ink::Apricot.hex())
                            } else {
                                rgb(Ink::Faint.hex())
                            })
                            .child(if self.show_phase {
                                format!("Ashby {}r (A)", self.phase_field.runs_count)
                            } else {
                                "Ashby off (A)".into()
                            }),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .h(px(124.0))
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(Ink::Rule.hex()))
                    .overflow_hidden()
                    .child(
                        canvas(
                            |_, _, _| (),
                            move |bounds, _, window, _| {
                                window.paint_quad(fill(bounds, rgb(Ink::Paper.hex())));
                                let w = f32::from(bounds.size.width);
                                let h = f32::from(bounds.size.height);
                                if !valid_canvas_bounds(w, h, 16.0, 16.0) {
                                    return;
                                }
                                let pad = 14.0_f32;
                                let iw = w - pad * 2.0;
                                let ih = h - pad * 2.0;
                                // Subtle persistence grid + `b = d` diagonal noise floor.
                                for &frac in &[0.25_f32, 0.5, 0.75] {
                                    let gx = pad + frac * iw;
                                    let gy = h - pad - frac * ih;
                                    let mut gv = PathBuilder::stroke(px(0.8));
                                    gv.move_to(bounds.origin + point(px(gx), px(pad)));
                                    gv.line_to(bounds.origin + point(px(gx), px(h - pad)));
                                    if let Ok(p) = gv.build() {
                                        window.paint_path(
                                            p,
                                            Rgba {
                                                a: 0.20,
                                                ..rgb(Ink::Rule.hex())
                                            },
                                        );
                                    }
                                    let mut gh = PathBuilder::stroke(px(0.8));
                                    gh.move_to(bounds.origin + point(px(pad), px(gy)));
                                    gh.line_to(bounds.origin + point(px(w - pad), px(gy)));
                                    if let Ok(p) = gh.build() {
                                        window.paint_path(
                                            p,
                                            Rgba {
                                                a: 0.20,
                                                ..rgb(Ink::Rule.hex())
                                            },
                                        );
                                    }
                                }
                                let mut diag = PathBuilder::stroke(px(1.2));
                                diag.move_to(bounds.origin + point(px(pad), px(h - pad)));
                                diag.line_to(bounds.origin + point(px(w - pad), px(pad)));
                                if let Ok(path) = diag.build() {
                                    window.paint_path(
                                        path,
                                        Rgba {
                                            a: 0.85,
                                            ..rgb(Ink::Faint.hex())
                                        },
                                    );
                                }
                                // Plot `(birth, death)` persistence points above the diagonal!
                                for (idx, lp) in loops_rc.iter().enumerate() {
                                    let b = if lp.birth.is_finite() {
                                        lp.birth.clamp(0.0, 1.0)
                                    } else {
                                        0.0
                                    };
                                    let d = if lp.death.is_finite() {
                                        lp.death.clamp(0.0, 1.0)
                                    } else {
                                        1.0
                                    };
                                    let px_x = (pad + b * iw).clamp(pad, w - pad);
                                    let px_y = (h - pad - d * ih).clamp(pad, h - pad);
                                    let is_sel = sel_loop == Some(idx);
                                    let r = if is_sel {
                                        7.0
                                    } else if lp.persistence > 0.35 {
                                        5.5
                                    } else {
                                        3.5
                                    };
                                    let col = if is_sel {
                                        0xf4f7ec
                                    } else if lp.essential || lp.persistence > 0.45 {
                                        0xea8079 // High-persistence loop towers in coral!
                                    } else {
                                        0xca85eb
                                    };
                                    // Soft glow ring around towering essential loops.
                                    if lp.persistence > 0.45 || is_sel {
                                        let hr = r + 4.5;
                                        window.paint_quad(
                                            fill(
                                                Bounds::new(
                                                    bounds.origin
                                                        + point(px(px_x - hr), px(px_y - hr)),
                                                    size(px(hr * 2.0), px(hr * 2.0)),
                                                ),
                                                Rgba {
                                                    a: 0.24,
                                                    ..rgb(col)
                                                },
                                            )
                                            .corner_radii(px(hr)),
                                        );
                                    }
                                    window.paint_quad(
                                        fill(
                                            Bounds::new(
                                                bounds.origin + point(px(px_x - r), px(px_y - r)),
                                                size(px(r * 2.0), px(r * 2.0)),
                                            ),
                                            rgb(col),
                                        )
                                        .corner_radii(px(r)),
                                    );
                                }
                            },
                        )
                        .size_full(),
                    ),
            );

        for lp in self.beta1_loops.iter().take(4) {
            let lidx = lp.id;
            let is_sel = self.focused_loop_idx == Some(lidx);
            tda_box = tda_box.child(
                div()
                    .id(SharedString::from(format!("b1-{lidx}")))
                    .cursor_pointer()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(if is_sel {
                        ink_rgba(Ink::Violet, 0.22)
                    } else {
                        rgb(Ink::Paper.hex())
                    })
                    .border_l_2()
                    .border_color(if lp.persistence > 0.45 {
                        rgb(0xea8079)
                    } else {
                        rgb(Ink::Violet.hex())
                    })
                    .font_family(fonts.mono.clone())
                    .text_size(px(10.5))
                    .text_color(rgb(Ink::Ink2.hex()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.focused_loop_idx == Some(lidx) {
                            this.focused_loop_idx = None;
                        } else {
                            this.focused_loop_idx = Some(lidx);
                            this.scan_started_at = Some(Instant::now());
                            if let Some(first_v) = this
                                .beta1_loops
                                .get(lidx)
                                .and_then(|l| l.vertices.first().copied())
                            {
                                this.selected = Some(Target::Node(first_v));
                            }
                        }
                        cx.notify();
                    }))
                    .child(format!("{} · p={:.2}", lp.label, lp.persistence)),
            );
        }

        tda_box = tda_box.child(
            div()
                .font_family(fonts.mono.clone())
                .text_size(px(10.0))
                .text_color(rgb(Ink::Dim.hex()))
                .child(format!(
                    "Ashby floor: {} Qed · {} Hold · {} Quar · {} vortices",
                    self.phase_field.qed_runs,
                    self.phase_field.hold_runs,
                    self.phase_field.quarantine_runs,
                    self.phase_field.vortices.len()
                )),
        );
        col = col.child(tda_box);

        // Compare panel
        if let Some((_, ref diff)) = self.compare {
            let mut cmp = div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .font_family(fonts.small_caps.clone())
                        .text_size(px(12.0))
                        .text_color(rgb(Ink::ApricotBright.hex()))
                        .child("COMPARE · HUMAN vs AI"),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(format!("baseline: {}", diff.baseline_label)),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "delta: {:+} steps · {:+} dead ends",
                            diff.node_delta, diff.dead_end_delta
                        )),
                );
            if let Some((_, _, ref reason)) = diff.first_divergence {
                cmp = cmp.child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::ApricotBright.hex()))
                        .child(format!("⚡ diverges: {reason}")),
                );
            }
            col = col.child(cmp);
        }

        col
    }

    fn render_table(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let mut rows = div()
            .id("scry-table")
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .p_4()
            .gap_1();

        for n in &self.proof.nodes {
            let is_sel = self.selected == Some(Target::Node(n.id));
            let id = n.id;
            rows = rows.child(
                div()
                    .id(SharedString::from(format!("trow-{id}")))
                    .cursor_pointer()
                    .px_3()
                    .py_2()
                    .bg(if is_sel {
                        ink_rgba(Ink::Violet, 0.14)
                    } else {
                        ink_rgba(Ink::Panel, 1.0)
                    })
                    .border_l_2()
                    .border_color(if n.dead_end {
                        rgb(Ink::Rubric.hex())
                    } else if n.kind == NodeKind::Leap {
                        rgb(Ink::Violet.hex())
                    } else {
                        rgb(Ink::Rule.hex())
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected = Some(Target::Node(id));
                        cx.notify();
                    }))
                    .flex()
                    .justify_between()
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(12.0))
                            .text_color(rgb(Ink::Ink.hex()))
                            .child(format!("#{:>2}  {}", n.step_num, n.title)),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .text_color(if n.dead_end {
                                rgb(Ink::Rubric.hex())
                            } else {
                                rgb(Ink::Dim.hex())
                            })
                            .child(if n.dead_end { "DEAD END" } else { "ok" }),
                    ),
            );
        }
        rows
    }
}

impl Render for ScryView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let fonts = cx.global::<Fonts>().clone();
        let vp = window.viewport_size();
        let canvas_w = sanitize_viewport_dim(f32::from(vp.width), 400.0, 320.0);
        let canvas_h = sanitize_viewport_dim(f32::from(vp.height), 96.0, 240.0);

        let frame = Frame {
            w: canvas_w,
            h: canvas_h,
            t: self.started_at.elapsed().as_secs_f32(),
            reduced_motion: self.reduced_motion,
            fold: self.fold,
            time_cursor: self.time_cursor,
            focus_domain: self.focus_domain,
            scan: self.scan_progress(),
        };
        let focused_loop_slice = self
            .focused_loop_idx
            .and_then(|i| self.beta1_loops.get(i))
            .map(|l| l.vertices.as_slice());
        self.scene = Rc::new(if let Some((ref base, ref diff)) = self.compare {
            layout_proof_compare(&self.proof, base, diff, &self.camera, &frame)
        } else {
            layout_proof_with_clay(
                &self.proof,
                &self.camera,
                &frame,
                Some(&self.clay),
                Some(&self.counterfactual),
                Some(&mut self.boundary),
                self.show_phase.then_some(&self.phase_field),
                focused_loop_slice,
            )
        });
        let scene = self.scene.clone();
        let selected = self.selected;

        div()
            .track_focus(&self.focus)
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(Ink::Paper.hex()))
            .text_color(rgb(Ink::Ink.hex()))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                match ev.keystroke.key.as_str() {
                    "q" => {
                        if ev.keystroke.modifiers.shift {
                            this.scan_started_at = Some(Instant::now());
                            cx.notify();
                        } else {
                            window.remove_window();
                        }
                    }
                    "escape" => {
                        if this.focus_domain.is_some() {
                            this.focus_domain = None;
                        } else if this.compare.is_some() {
                            this.compare = None;
                        } else {
                            this.selected = None;
                        }
                        cx.notify();
                    }
                    "space" => {
                        this.scan_started_at = Some(Instant::now());
                        cx.notify();
                    }
                    "p" => {
                        this.toggle_play_4d();
                        cx.notify();
                    }
                    "[" => {
                        this.scrub_4d(-1);
                        cx.notify();
                    }
                    "]" => {
                        this.scrub_4d(1);
                        cx.notify();
                    }
                    "c" => {
                        this.toggle_compare();
                        cx.notify();
                    }
                    "v" => {
                        this.toggle_fold();
                        cx.notify();
                    }
                    "enter" => {
                        this.toggle_focus_domain();
                        cx.notify();
                    }
                    "l" => {
                        this.flat_table = !this.flat_table;
                        cx.notify();
                    }
                    "f" => {
                        let cur = match this.selected {
                            Some(Target::Node(id)) => Some(id),
                            _ => None,
                        };
                        if let Some(id) = this.proof.next_dead_end_or_tip(cur) {
                            this.selected = Some(Target::Node(id));
                            cx.notify();
                        }
                    }
                    "k" => {
                        let cur = match this.selected {
                            Some(Target::Node(id)) => Some(id),
                            _ => None,
                        };
                        if let Some(id) = this.proof.next_hole(cur) {
                            this.selected = Some(Target::Node(id));
                            cx.notify();
                        }
                    }
                    "e" => {
                        let cur = match this.selected {
                            Some(Target::Node(id)) => Some(id),
                            _ => None,
                        };
                        if let Some(id) = this.proof.next_leap(cur) {
                            this.selected = Some(Target::Node(id));
                            cx.notify();
                        }
                    }
                    "left" => {
                        this.step_selection(-1);
                        cx.notify();
                    }
                    "right" => {
                        this.step_selection(1);
                        cx.notify();
                    }
                    "up" => {
                        this.camera.turn(0.0, 0.08);
                        cx.notify();
                    }
                    "down" => {
                        this.camera.turn(0.0, -0.08);
                        cx.notify();
                    }
                    "a" => {
                        this.show_phase = !this.show_phase;
                        cx.notify();
                    }
                    "x" => {
                        if let Some(target) = this.selected {
                            this.counterfactual.toggle_target(target);
                            cx.notify();
                        }
                    }
                    "r" => {
                        this.camera.reset();
                        this.clay.reset();
                        this.counterfactual.clear();
                        this.focused_loop_idx = None;
                        cx.notify();
                    }
                    _ => {}
                }
            }))
            .child(self.render_header(&fonts))
            .child(
                div()
                    .flex_1()
                    .flex()
                    .min_h(px(0.0))
                    .child(if self.flat_table {
                        self.render_table(&fonts, cx).into_any_element()
                    } else {
                        div()
                            .flex_1()
                            .h_full()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex_1()
                                    .relative()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseDownEvent, _, _| {
                                            this.begin_drag(ev.position);
                                        }),
                                    )
                                    .on_mouse_move(cx.listener(
                                        |this, ev: &MouseMoveEvent, _, cx| {
                                            this.drag_to(ev, cx);
                                        },
                                    ))
                                    .on_mouse_up(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseUpEvent, _, cx| {
                                            this.finish_drag(ev.position, ev.modifiers.alt, cx);
                                        }),
                                    )
                                    .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                        let dy = match ev.delta {
                                            ScrollDelta::Lines(p) => p.y * 120.0,
                                            ScrollDelta::Pixels(p) => f32::from(p.y) * 2.0,
                                        };
                                        if dy.is_finite() && dy != 0.0 {
                                            this.camera.zoom(-dy);
                                            cx.notify();
                                        }
                                    }))
                                    .child(render_scene(scene, selected, fonts.clone())),
                            )
                            .child(self.render_timebar(&fonts, cx))
                            .into_any_element()
                    })
                    .child(self.render_right_rail(&fonts, cx)),
            )
    }
}
