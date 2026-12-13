use crate::paint::{render_scene, Fonts};
use gpui::{prelude::*, *};
use scry_core::{
    build_horizon_telemetry_strip, compute_repo_blast_radius, compute_sbfl_scores, hit_scene,
    layout_repo_fly, layout_repo_vitrification, project_claims_onto_voronoi, project_taint_ribbons,
    AdvisoryStatus, BoundaryState, HorizonTelemetryStrip, IndexedDependencyGraph, Ink,
    LeylineClaim, MutationKind, NodeSpectrum, OrbitCamera, PetitionBrief, PetitionCockpitState,
    PoisonPillReport, RepoAtlas, RepoFlyFrame, SbflMetric, Scene, TaintPath, Target,
    VoronoiClaimProjection, ADVISORY_ONLY_BADGE, HORIZON_RAIL_HEIGHT_PX, MAX_TAINT_RIBBONS,
    UNVERIFIED_BADGE,
};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

struct Drag {
    last: Point<Pixels>,
    distance: f32,
}

/// Smooth parabolic POI Focus-Fly transition (van Wijk & Nuij 2003, ~500 ms).
struct FocusFly {
    from_target: [f32; 3],
    to_target: [f32; 3],
    from_dist: f32,
    to_dist: f32,
    started: Instant,
    duration_s: f32,
}

fn ink_rgba(ink: Ink, alpha: f32) -> Rgba {
    Rgba {
        a: alpha,
        ..rgb(ink.hex())
    }
}

pub struct RepoView {
    pub atlas: RepoAtlas,
    pub commit_idx: usize,
    pub playing_4d: bool,
    pub hud_hidden: bool,
    pub selected: Option<usize>,
    pub focused: Option<usize>,
    /// Selected interior file index inside an unboxed crate (unfolds LOD 2 AST Signature Card!).
    pub selected_file: Option<usize>,
    /// Active Pre-Flight Blast-Radius epicenter crate (`Alt-Click` or `X`).
    pub blast_source: Option<usize>,
    /// Counterfactual poison-pill mutation kind (`InterfaceMutation` vs `BodyOnlyMutation`).
    pub mutation_kind: MutationKind,
    /// Ingested `leyline` claims projected onto Voronoi lots/rooms via logarithmic zoom.
    pub leyline_claims: Vec<LeylineClaim>,
    /// Bounded CPG taint paths projected over Voronoi terrain.
    pub taint_paths: Vec<TaintPath>,
    /// Optional 8 px SBFL runtime telemetry strip rendered in the horizon rail.
    pub telemetry_strip: Option<HorizonTelemetryStrip>,
    /// Optional `petition-brief/1` Governance Cockpit card with isolated Permit/Deny hooks.
    pub petition_cockpit: Option<PetitionCockpitState>,
    indexed_graph: IndexedDependencyGraph,
    pub reduced_motion: bool,
    pub terrain_mode: bool,
    /// Smooth `0.0` (Voronoi Terrain) <-> `1.0` (3D Spectral Mapper Cloud) morph factor.
    mode_morph: f32,
    pub camera: OrbitCamera,
    pub scene: Rc<Scene>,
    boundary: BoundaryState,
    module_positions: HashMap<usize, [f32; 3]>,
    focus_fly: Option<FocusFly>,
    held_keys: HashSet<String>,
    boost: bool,
    drag: Option<Drag>,
    started_at: Instant,
    last_step_at: Instant,
    scan_started_at: Option<Instant>,
    focus: FocusHandle,
}

impl RepoView {
    pub fn new(
        atlas: RepoAtlas,
        reduced_motion: bool,
        start_animator: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let commit_idx = atlas.frames.len().saturating_sub(1);
        let selected = atlas
            .frames
            .get(commit_idx)
            .and_then(|f| f.modules.iter().max_by_key(|m| m.loc))
            .map(|m| m.id);
        let camera = OrbitCamera {
            pitch: 0.62,
            dist: 2450.0,
            ..OrbitCamera::default()
        };
        let indexed_graph = IndexedDependencyGraph::from_atlas(&atlas, commit_idx);
        let view = Self {
            atlas,
            commit_idx,
            playing_4d: false,
            hud_hidden: false,
            selected,
            focused: None,
            selected_file: None,
            blast_source: None,
            mutation_kind: MutationKind::InterfaceMutation,
            leyline_claims: Vec::new(),
            taint_paths: Vec::new(),
            telemetry_strip: None,
            petition_cockpit: None,
            indexed_graph,
            reduced_motion,
            terrain_mode: true,
            mode_morph: 0.0,
            camera,
            scene: Rc::new(Scene::default()),
            boundary: BoundaryState::default(),
            module_positions: HashMap::new(),
            focus_fly: None,
            held_keys: HashSet::new(),
            boost: false,
            drag: None,
            started_at: Instant::now(),
            last_step_at: Instant::now(),
            scan_started_at: None,
            focus,
        };
        if start_animator {
            view.start_loop(cx);
        }
        view
    }

    #[allow(dead_code)]
    pub fn set_leyline_claims(&mut self, claims: Vec<LeylineClaim>) {
        self.leyline_claims = claims;
    }

    pub fn project_active_claims(&self) -> VoronoiClaimProjection {
        project_claims_onto_voronoi(&self.atlas, &self.leyline_claims, self.camera.dist)
    }

    #[allow(dead_code)]
    pub fn set_taint_paths(&mut self, paths: Vec<TaintPath>) {
        self.taint_paths = paths;
    }

    #[allow(dead_code)]
    pub fn set_sbfl_spectra(
        &mut self,
        spectra: &[NodeSpectrum],
        metric: SbflMetric,
        latencies_ms: &HashMap<String, f64>,
    ) {
        let scores = compute_sbfl_scores(spectra, metric);
        self.telemetry_strip = Some(build_horizon_telemetry_strip(&scores, latencies_ms, 24));
    }

    #[allow(dead_code)]
    pub fn set_petition_brief(&mut self, brief: PetitionBrief) {
        self.petition_cockpit = Some(PetitionCockpitState::new(brief));
    }

    pub fn toggle_mutation_kind(&mut self) {
        self.mutation_kind = match self.mutation_kind {
            MutationKind::InterfaceMutation => MutationKind::BodyOnlyMutation,
            MutationKind::BodyOnlyMutation => MutationKind::InterfaceMutation,
        };
    }

    pub fn simulate_active_poison_pill(&self) -> Option<PoisonPillReport> {
        let src = self.blast_source.or(self.selected)?;
        Some(
            self.indexed_graph
                .simulate_poison_pill(src, self.mutation_kind),
        )
    }

    fn nearest_module_dist(&self) -> f32 {
        self.module_positions
            .values()
            .map(|&p| self.camera.distance_to(p))
            .fold(2400.0_f32, f32::min)
    }

    fn start_loop(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(16))
                .await;
            let ok = this.update(cx, |v, cx| {
                let mut changed = false;

                // 1. Distance-field speed-scaled WASD + Q/E translation (fast across open space,
                //    automatically micro-precise inside dense module clusters).
                let d_near = v.nearest_module_dist();
                let base_speed = (d_near * 0.018).clamp(4.0, 44.0);
                let speed = if v.boost { base_speed * 2.1 } else { base_speed };
                let mut fwd = 0.0_f32;
                let mut right = 0.0_f32;
                let mut up = 0.0_f32;
                if v.held_keys.contains("w") || v.held_keys.contains("up") {
                    fwd += speed;
                }
                if v.held_keys.contains("s") || v.held_keys.contains("down") {
                    fwd -= speed;
                }
                if v.held_keys.contains("d") || v.held_keys.contains("right") {
                    right += speed;
                }
                if v.held_keys.contains("a") || v.held_keys.contains("left") {
                    right -= speed;
                }
                if v.held_keys.contains("e") {
                    up += speed * 0.8;
                }
                if v.held_keys.contains("q") {
                    up -= speed * 0.8;
                }
                if fwd != 0.0 || right != 0.0 || up != 0.0 {
                    v.focus_fly = None;
                    v.camera.pan_local(fwd, right, up);
                    changed = true;
                }

                // 2. Smooth parabolic POI Focus-Fly transition (~520 ms).
                if let Some(ref anim) = v.focus_fly {
                    let u = (anim.started.elapsed().as_secs_f32() / anim.duration_s).clamp(0.0, 1.0);
                    // Smoothstep easing + subtle parabolic arc pull-out in the middle.
                    let s = u * u * (3.0 - 2.0 * u);
                    let arc_lift = 180.0 * (4.0 * u * (1.0 - u));
                    v.camera.target = [
                        anim.from_target[0] + (anim.to_target[0] - anim.from_target[0]) * s,
                        anim.from_target[1] + (anim.to_target[1] - anim.from_target[1]) * s,
                        anim.from_target[2] + (anim.to_target[2] - anim.from_target[2]) * s,
                    ];
                    v.camera.dist = anim.from_dist + (anim.to_dist - anim.from_dist) * s + arc_lift;
                    if u >= 1.0 {
                        v.camera.target = anim.to_target;
                        v.camera.dist = anim.to_dist;
                        v.focus_fly = None;
                    }
                    changed = true;
                }

                // 2b. Smooth 420ms Voronoi Terrain <-> 3D Spectral Mapper Cloud morph (`M`).
                let target_morph = if v.terrain_mode { 0.0_f32 } else { 1.0_f32 };
                if (v.mode_morph - target_morph).abs() > 0.005 {
                    let step = if v.reduced_motion { 1.0 } else { 0.065 };
                    if v.mode_morph < target_morph {
                        v.mode_morph = (v.mode_morph + step).min(target_morph);
                    } else {
                        v.mode_morph = (v.mode_morph - step).max(target_morph);
                    }
                    changed = true;
                } else if v.mode_morph != target_morph {
                    v.mode_morph = target_morph;
                    changed = true;
                }

                // 3. 4D commit playback (pauses during camera transitions per Time-Slicing Rule #3).
                if v.playing_4d
                    && v.focus_fly.is_none()
                    && v.last_step_at.elapsed() >= Duration::from_millis(420)
                {
                    v.last_step_at = Instant::now();
                    let max_idx = v.atlas.frames.len().saturating_sub(1);
                    if v.commit_idx >= max_idx {
                        v.playing_4d = false;
                    } else {
                        v.commit_idx += 1;
                    }
                    changed = true;
                }

                if changed || v.scan_progress().is_some() || !v.reduced_motion {
                    cx.notify();
                }
            });
            if ok.is_err() {
                break;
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

    pub fn toggle_play_4d(&mut self) {
        if self.playing_4d {
            self.playing_4d = false;
        } else {
            let max_idx = self.atlas.frames.len().saturating_sub(1);
            if self.commit_idx >= max_idx {
                self.commit_idx = 0;
            }
            self.playing_4d = true;
            self.last_step_at = Instant::now();
        }
    }

    pub fn scrub(&mut self, delta: isize) {
        self.playing_4d = false;
        let max_idx = self.atlas.frames.len().saturating_sub(1) as isize;
        self.commit_idx = (self.commit_idx as isize + delta).clamp(0, max_idx) as usize;
    }

    /// van Wijk & Nuij POI Logarithmic Focus-Fly into an orbit anchor around module `id` (LOD 2).
    pub fn focus_fly_to(&mut self, id: usize) {
        let Some(&pos) = self.module_positions.get(&id) else {
            return;
        };
        self.selected = Some(id);
        self.focused = Some(id);
        self.selected_file = None;
        if self.reduced_motion {
            self.camera.target = pos;
            self.camera.dist = 620.0;
            self.focus_fly = None;
        } else {
            self.focus_fly = Some(FocusFly {
                from_target: self.camera.target,
                to_target: pos,
                from_dist: self.camera.dist,
                to_dist: 620.0,
                started: Instant::now(),
                duration_s: 0.52,
            });
        }
    }

    fn begin_drag(&mut self, pos: Point<Pixels>) {
        self.focus_fly = None;
        self.drag = Some(Drag {
            last: pos,
            distance: 0.0,
        });
    }

    fn drag_to(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(ref mut drag) = self.drag else {
            return;
        };
        let dx: f32 = (ev.position.x - drag.last.x).into();
        let dy: f32 = (ev.position.y - drag.last.y).into();
        drag.last = ev.position;
        drag.distance += dx.hypot(dy);
        // Turntable orbit (Roll = 0° strictly enforced).
        self.camera.turn(-dx * 0.0055, dy * 0.0055);
        cx.notify();
    }

    fn finish_drag(&mut self, ev: &MouseUpEvent, cx: &mut Context<Self>) {
        let Some(drag) = self.drag.take() else {
            return;
        };
        if drag.distance < 6.0 {
            let x: f32 = ev.position.x.into();
            let y: f32 = ev.position.y.into();
            let top_off = if self.hud_hidden { 0.0 } else { 52.0 };
            match hit_scene(&self.scene, x, y - top_off) {
                Some(Target::Node(id)) => {
                    if ev.modifiers.alt {
                        self.blast_source = if self.blast_source == Some(id) {
                            None
                        } else {
                            Some(id)
                        };
                        self.selected = Some(id);
                    } else {
                        self.focus_fly_to(id);
                    }
                    cx.notify();
                }
                Some(Target::Outpost(fi)) => {
                    let entering = self.selected_file != Some(fi);
                    self.selected_file = if entering { Some(fi) } else { None };
                    let target_dist = if entering { 480.0 } else { 880.0 };
                    self.focus_fly = Some(FocusFly {
                        from_target: self.camera.target,
                        to_target: self.camera.target,
                        from_dist: self.camera.dist,
                        to_dist: target_dist,
                        started: Instant::now(),
                        duration_s: if self.reduced_motion { 0.01 } else { 0.42 },
                    });
                    cx.notify();
                }
                _ => {}
            }
        }
    }

    fn render_header(&self, fonts: &Fonts) -> impl IntoElement {
        let commit = &self.atlas.frames[self.commit_idx];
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
                            .child(format!("Scry v3 · {}", self.atlas.name)),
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
                            .child(format!(
                                "{} · {:.1}k LOC",
                                if self.terrain_mode { "VITRIFICATION TERRAIN" } else { "MAPPER CLOUD" },
                                commit.total_loc as f32 / 1000.0
                            )),
                    ),
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Faint.hex()))
                    .child("Click Focus-Fly · Alt-Click / X blast-radius · M morph · Space scan · p 4D · R reset"),
            )
    }

    /// 8 px 2-Band Mirrored Horizon Rail (Heer, Kong, & Agrawala, CHI 2009):
    /// Packs the top 7 most active modules across all commits into simultaneous 8 px strips
    /// so the eye scans 4D history in one glance ("Eyes Beat Memory").
    fn render_horizon_rail(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(last) = self.atlas.frames.last() else {
            return div().into_any_element();
        };
        let mut ranked: Vec<(usize, String, u32)> = last
            .modules
            .iter()
            .map(|m| {
                let short = m.name.rsplit('/').next().unwrap_or(&m.name).to_string();
                (m.id, short, m.churn)
            })
            .collect();
        ranked.sort_by_key(|a| std::cmp::Reverse(a.2));
        ranked.truncate(7);

        let total_frames = self.atlas.frames.len().max(1);
        let cur_idx = self.commit_idx;

        let mut strips: Vec<(usize, String, Vec<i64>)> = Vec::with_capacity(ranked.len());
        for (mid, short, _) in ranked {
            let mut series = Vec::with_capacity(total_frames);
            for f in &self.atlas.frames {
                let d = f
                    .modules
                    .get(mid)
                    .map(|m| m.delta_in_commit)
                    .unwrap_or(0);
                series.push(d);
            }
            strips.push((mid, short, series));
        }

        let mut rail = div()
            .px_5()
            .py_1()
            .border_t_1()
            .border_color(rgb(Ink::Rule.hex()))
            .bg(rgb(Ink::Paper.hex()))
            .flex()
            .flex_col()
            .gap(px(2.0));

        for (mid, short, series) in strips {
            let is_sel = self.selected == Some(mid);
            let label_col = if is_sel { Ink::Apricot } else { Ink::Dim };
            let strip_data = Rc::new(series);
            rail = rail.child(
                div()
                    .id(SharedString::from(format!("hz-{mid}")))
                    .cursor_pointer()
                    .h(px(10.0))
                    .flex()
                    .items_center()
                    .gap_2()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.focus_fly_to(mid);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(118.0))
                            .font_family(fonts.mono.clone())
                            .text_size(px(9.0))
                            .text_color(rgb(label_col.hex()))
                            .overflow_hidden()
                            .child(short),
                    )
                    .child(
                        div()
                            .flex_1()
                            .h(px(8.0))
                            .child(canvas(
                                |_, _, _| (),
                                move |bounds, _, window, _| {
                                    window.paint_quad(fill(bounds, rgb(0x0f130e)));
                                    let n = strip_data.len().max(1);
                                    let w = f32::from(bounds.size.width);
                                    let h = f32::from(bounds.size.height);
                                    let col_w = (w / n as f32).max(1.5);
                                    let band_max = 180.0_f32;
                                    for (i, &delta) in strip_data.iter().enumerate() {
                                        if delta == 0 {
                                            continue;
                                        }
                                        let x = bounds.origin.x + px(i as f32 * (w / n as f32));
                                        let mag = (delta.abs() as f32) / band_max;
                                        let (b1_hex, b2_hex) = if delta > 0 {
                                            (0x245a3a_u32, 0x4cb872_u32) // 2-band emerald additions
                                        } else {
                                            (0x6b2f2c_u32, 0xea8079_u32) // 2-band mirrored coral deletions
                                        };
                                        // Band 1
                                        let h1 = (mag.min(1.0) * h).max(1.0);
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(x, bounds.origin.y + px(h - h1)),
                                                size(px(col_w), px(h1)),
                                            ),
                                            rgb(b1_hex),
                                        ));
                                        // Band 2 overflow (layered on top of Band 1)
                                        if mag > 1.0 {
                                            let h2 = ((mag - 1.0).min(1.0) * h).max(1.0);
                                            window.paint_quad(fill(
                                                Bounds::new(
                                                    point(x, bounds.origin.y + px(h - h2)),
                                                    size(px(col_w), px(h2)),
                                                ),
                                                rgb(b2_hex),
                                            ));
                                        }
                                        // 1px pre-attentive breach dot for massive >360 LOC spikes
                                        if mag > 2.0 {
                                            window.paint_quad(fill(
                                                Bounds::new(
                                                    point(x, bounds.origin.y),
                                                    size(px(col_w.max(2.0)), px(2.0)),
                                                ),
                                                rgb(0xf4f7ec),
                                            ));
                                        }
                                    }
                                    // Vertical playhead cursor at `cur_idx`.
                                    let px_x = bounds.origin.x
                                        + px((cur_idx as f32 + 0.5) / n as f32 * w);
                                    window.paint_quad(fill(
                                        Bounds::new(
                                            point(px_x, bounds.origin.y),
                                            size(px(1.5), px(h)),
                                        ),
                                        rgb(Ink::ApricotBright.hex()),
                                    ));
                                },
                            )),
                    ),
            );
        }

        if let Some(strip) = &self.telemetry_strip {
            let mut sbfl_row = div()
                .h(px(HORIZON_RAIL_HEIGHT_PX + 2.0))
                .flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .w(px(118.0))
                        .font_family(fonts.mono.clone())
                        .text_size(px(9.0))
                        .text_color(rgb(Ink::Rubric.hex()))
                        .child(format!("SBFL {:.2}", strip.max_suspiciousness)),
                );
            let mut bars = div()
                .flex_1()
                .h(px(strip.height_px))
                .flex()
                .gap(px(1.0));
            for cell in &strip.cells {
                bars = bars.child(
                    div()
                        .flex_1()
                        .h(px(cell.height_px))
                        .bg(rgb(cell.ink.hex())),
                );
            }
            sbfl_row = sbfl_row.child(bars);
            rail = rail.child(sbfl_row);
        }

        rail.into_any_element()
    }

    fn render_timebar(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let total = self.atlas.frames.len().max(1);
        let cur = self.commit_idx + 1;
        let frac = cur as f32 / total as f32;
        let commit = &self.atlas.frames[self.commit_idx];
        let play_label = if self.playing_4d {
            "Pause (p)"
        } else {
            "Play 4D (p)"
        };

        div()
            .h(px(46.0))
            .px_5()
            .border_t_1()
            .border_color(rgb(Ink::Rule.hex()))
            .bg(rgb(Ink::Panel.hex()))
            .flex()
            .items_center()
            .gap_4()
            .child(
                div()
                    .id("repo-play-4d")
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
                    .child(format!("commit {cur}/{total} · {}", commit.hash)),
            )
            .child(
                div()
                    .flex_1()
                    .h(px(6.0))
                    .rounded_sm()
                    .bg(rgb(Ink::Paper.hex()))
                    .border_1()
                    .border_color(rgb(Ink::Rule.hex()))
                    .child(
                        div()
                            .h_full()
                            .w(relative(frac))
                            .bg(rgb(Ink::Apricot.hex())),
                    ),
            )
            .child(
                div()
                    .max_w(px(340.0))
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Dim.hex()))
                    .child(commit.subject.chars().take(48).collect::<String>()),
            )
    }

    fn render_right_rail(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let commit = &self.atlas.frames[self.commit_idx];
        let mut col = div()
            .id("repo-rail")
            .w(px(390.0))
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

        // 0. Pre-Flight Blast-Radius Forecast Banner (when Alt-Click / X is active!).
        if let Some(src_id) = self.blast_source {
            let rep = compute_repo_blast_radius(&self.atlas, self.commit_idx, src_id);
            let src_name = commit
                .modules
                .get(src_id)
                .map(|m| m.name.as_str())
                .unwrap_or("module");
            col = col.child(
                div()
                    .p_3()
                    .rounded_sm()
                    .bg(ink_rgba(Ink::Rubric, 0.14))
                    .border_1()
                    .border_color(rgb(Ink::ApricotBright.hex()))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .font_family(fonts.small_caps.clone())
                            .text_size(px(12.0))
                            .text_color(rgb(Ink::ApricotBright.hex()))
                            .child(format!("⚡ BLAST-RADIUS · {src_name}")),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .text_color(rgb(Ink::Ink2.hex()))
                            .child(format!(
                                "{} direct static · {} facade 2-hop · {} hidden co-change",
                                rep.direct_static.len(),
                                rep.transitive_static.len(),
                                rep.cochange_ghosts.len()
                            )),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Dim.hex()))
                            .child("Alt-Click another crate or press [X]/[R] to clear"),
                    ),
            );
        }

        // 1. Selected / Focused Module
        let mut mod_box = div()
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
                    .child("FOCUSED CLUSTER"),
            );
        if let Some(m) = self.selected.and_then(|id| commit.modules.get(id)) {
            let mid = m.id;
            mod_box = mod_box
                .child(
                    div()
                        .font_family(fonts.display.clone())
                        .text_size(px(19.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(m.name.clone()),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "{} lines · {} files · {} commits touched",
                            m.loc, m.files, m.churn
                        )),
                )
                .child(
                    div()
                        .id("btn-focus-fly")
                        .cursor_pointer()
                        .px_3()
                        .py_1()
                        .rounded_sm()
                        .border_1()
                        .border_color(rgb(Ink::ApricotBright.hex()))
                        .bg(ink_rgba(Ink::Apricot, 0.14))
                        .font_family(fonts.small_caps.clone())
                        .text_size(px(12.0))
                        .text_color(rgb(Ink::ApricotBright.hex()))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.focus_fly_to(mid);
                            cx.notify();
                        }))
                        .child("Focus-Fly Here (G)"),
                );
            if !m.top_files.is_empty() {
                let mut files_el = div()
                    .p_3()
                    .bg(rgb(Ink::Paper.hex()))
                    .border_l_2()
                    .border_color(rgb(Ink::Violet.hex()))
                    .flex()
                    .flex_col()
                    .gap_1();
                for (fi, (path, loc)) in m.top_files.iter().take(10).enumerate() {
                    let short = path.rsplit('/').next().unwrap_or(path);
                    let is_f_sel = self.focused == Some(mid) && self.selected_file == Some(fi);
                    files_el = files_el.child(
                        div()
                            .id(SharedString::from(format!("file-row-{fi}")))
                            .cursor_pointer()
                            .px_1()
                            .rounded_sm()
                            .when(is_f_sel, |el| el.bg(ink_rgba(Ink::Apricot, 0.18)))
                            .flex()
                            .justify_between()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.focused != Some(mid) {
                                    this.focus_fly_to(mid);
                                }
                                this.selected_file = if this.selected_file == Some(fi) {
                                    None
                                } else {
                                    Some(fi)
                                };
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .text_color(rgb(if is_f_sel {
                                        Ink::ApricotBright.hex()
                                    } else {
                                        Ink::Ink2.hex()
                                    }))
                                    .child(short.to_string()),
                            )
                            .child(div().text_color(rgb(Ink::Dim.hex())).child(format!("{loc} L"))),
                    );
                }
                mod_box = mod_box.child(files_el);
            }
        }
        col = col.child(mod_box);

        // 2. Clickable Cargo.toml dependency jumps
        if let Some(m) = self.selected.and_then(|id| commit.modules.get(id)) {
            let mut deps_box = div()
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
                        .text_color(rgb(Ink::Apricot.hex()))
                        .child("DEPENDENCY EDGES (CLICK TO FLY)"),
                );
            let mut found = 0usize;
            for (from, to) in &self.atlas.static_deps {
                let neighbor_name = if from == &m.name {
                    Some(to)
                } else if to == &m.name {
                    Some(from)
                } else {
                    None
                };
                if let Some(nname) = neighbor_name {
                    if let Some(nm) = commit.modules.iter().find(|x| &x.name == nname) {
                        let target_id = nm.id;
                        let arrow = if from == &m.name { "→" } else { "←" };
                        found += 1;
                        deps_box = deps_box.child(
                            div()
                                .id(SharedString::from(format!("dep-{found}")))
                                .cursor_pointer()
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgb(Ink::Paper.hex()))
                                .border_l_2()
                                .border_color(rgb(Ink::Apricot.hex()))
                                .font_family(fonts.mono.clone())
                                .text_size(px(11.0))
                                .text_color(rgb(Ink::Ink2.hex()))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.focus_fly_to(target_id);
                                    cx.notify();
                                }))
                                .child(format!("{arrow} {}", nm.name)),
                        );
                    }
                }
            }
            // Show 2-hop transitive facade re-exports (e.g. `crates/core -> crates/grep -> printer, searcher, ...`)
            let mut facade_lines: Vec<String> = Vec::new();
            for (from, to) in &self.atlas.static_deps {
                if from == &m.name {
                    let mut hop2: Vec<&str> = self
                        .atlas
                        .static_deps
                        .iter()
                        .filter(|(f2, t2)| f2 == to && t2 != &m.name)
                        .map(|(_, t2)| t2.rsplit('/').next().unwrap_or(t2.as_str()))
                        .collect();
                    hop2.sort_unstable();
                    hop2.dedup();
                    if hop2.len() >= 2 {
                        let via = to.rsplit('/').next().unwrap_or(to.as_str());
                        facade_lines.push(format!("via {via} → {}", hop2.join(", ")));
                    }
                }
            }
            for fl in facade_lines {
                deps_box = deps_box.child(
                    div()
                        .px_2()
                        .py(px(2.0))
                        .font_family(fonts.mono.clone())
                        .text_size(px(10.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(fl),
                );
            }
            if found == 0 {
                deps_box = deps_box.child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Faint.hex()))
                        .child("No Cargo.toml crate dependencies."),
                );
            }
            col = col.child(deps_box);
        }

        // 3. Petition Governance Cockpit (`petition-brief/1` Advisory Card)
        if let Some(cockpit) = &self.petition_cockpit {
            let b = &cockpit.brief;
            let l0 = &b.layer0;
            let mut card = div()
                .flex()
                .flex_col()
                .gap_2()
                .pb_4()
                .border_b_1()
                .border_color(rgb(Ink::Rule.hex()))
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .px_2()
                                .py(px(2.0))
                                .rounded_sm()
                                .bg(rgb(Ink::Rubric.hex()))
                                .font_family(fonts.mono.clone())
                                .text_size(px(10.0))
                                .text_color(rgb(Ink::Paper.hex()))
                                .child(ADVISORY_ONLY_BADGE),
                        )
                        .child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(10.0))
                                .text_color(rgb(Ink::Apricot.hex()))
                                .child(format!("STATE: {}", cockpit.decision().as_str())),
                        ),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(format!(
                            "{} · {} ({} -> {})",
                            l0.petition_id, l0.action, l0.ritual, l0.target_binding
                        )),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(10.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "reagent={} · redactions={} · claims={} · blast={} · taint={}",
                            l0.reagent,
                            l0.redaction_count,
                            l0.leyline_claims.len(),
                            l0.blast_radius.direct_static.len(),
                            l0.taint_paths.len()
                        )),
                )
                .child(
                    div()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(Ink::Paper.hex()))
                        .font_family(fonts.mono.clone())
                        .text_size(px(10.0))
                        .text_color(rgb(Ink::Ink2.hex()))
                        .child(l0.payload_preview.clone()),
                );

            match (b.advisory_status, &b.layer1) {
                (AdvisoryStatus::Unavailable, _) | (_, None) => {
                    card = card.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(Ink::Paper.hex()))
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::ApricotBright.hex()))
                            .child("advisory unavailable"),
                    );
                }
                (status, Some(l1)) => {
                    if status == AdvisoryStatus::Partial {
                        card = card.child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(10.0))
                                .text_color(rgb(Ink::ApricotBright.hex()))
                                .child("advisory partial"),
                        );
                    }
                    card = card
                        .child(
                            div()
                                .font_family(fonts.display.clone())
                                .text_size(px(12.0))
                                .text_color(rgb(Ink::Ink.hex()))
                                .child(l1.plain_primer.clone()),
                        )
                        .child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(9.0))
                                .text_color(rgb(Ink::Faint.hex()))
                                .child(format!(
                                    "advocate={} · skeptic={}",
                                    l1.advocate_family, l1.skeptic_family
                                )),
                        );
                    for p in &l1.pros {
                        let col = if p.needs_unverified_badge() {
                            Ink::ApricotBright
                        } else {
                            Ink::Ink2
                        };
                        card = card.child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(10.0))
                                .text_color(rgb(col.hex()))
                                .child(format!("+ {}", p.rendered_label())),
                        );
                    }
                    for c in &l1.cons {
                        let col = if c.needs_unverified_badge() {
                            Ink::Rubric
                        } else {
                            Ink::Ink2
                        };
                        card = card.child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(10.0))
                                .text_color(rgb(col.hex()))
                                .child(format!("- {}", c.rendered_label())),
                        );
                    }
                    for q in &l1.open_questions {
                        card = card.child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(10.0))
                                .text_color(rgb(Ink::Violet.hex()))
                                .child(format!("? {q}")),
                        );
                    }
                }
            }

            // Isolated Permit / Deny operator hooks (never driven by Layer 1 text).
            card = card.child(
                div()
                    .flex()
                    .gap_2()
                    .pt_1()
                    .child(
                        div()
                            .id("petition-permit-btn")
                            .cursor_pointer()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(Ink::Paper.hex()))
                            .border_1()
                            .border_color(rgb(Ink::Ink2.hex()))
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Ink.hex()))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(c) = &mut this.petition_cockpit {
                                    c.operator_permit();
                                    cx.notify();
                                }
                            }))
                            .child("PERMIT"),
                    )
                    .child(
                        div()
                            .id("petition-deny-btn")
                            .cursor_pointer()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(Ink::Paper.hex()))
                            .border_1()
                            .border_color(rgb(Ink::Rubric.hex()))
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Rubric.hex()))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(c) = &mut this.petition_cockpit {
                                    c.operator_deny();
                                    cx.notify();
                                }
                            }))
                            .child("DENY"),
                    ),
            );
            let _ = UNVERIFIED_BADGE;
            col = col.child(card);
        }

        // 4. Active Poison-Pill, Leyline Claims & Bounded Taint Ribbons summary
        if let Some(pp) = self
            .blast_source
            .and_then(|_| self.simulate_active_poison_pill())
        {
            col = col.child(
                div()
                    .pb_2()
                    .border_b_1()
                    .border_color(rgb(Ink::Rule.hex()))
                    .font_family(fonts.mono.clone())
                    .text_size(px(10.0))
                    .text_color(rgb(Ink::Apricot.hex()))
                    .child(format!(
                        "POISON PILL ({}) · cutoff={} · direct={} · trans={} · {} ns",
                        pp.mutation.as_str(),
                        pp.early_cutoff,
                        pp.direct_static.len(),
                        pp.transitive_static.len(),
                        pp.elapsed_ns
                    )),
            );
        }
        if !self.leyline_claims.is_empty() || !self.taint_paths.is_empty() {
            let claims_proj = self.project_active_claims();
            let taint_overlay =
                project_taint_ribbons(&self.atlas, &self.taint_paths, MAX_TAINT_RIBBONS);
            col = col.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .pb_3()
                    .border_b_1()
                    .border_color(rgb(Ink::Rule.hex()))
                    .font_family(fonts.mono.clone())
                    .text_size(px(10.0))
                    .text_color(rgb(Ink::Dim.hex()))
                    .child(format!(
                        "LEYLINE LOD {} · {} claims ({} attention)",
                        claims_proj.zoom_lod_tier,
                        claims_proj.total_claims,
                        claims_proj.attention_lots
                    ))
                    .child(format!(
                        "TAINT RIBBONS · {} rendered ({} unguarded)",
                        taint_overlay.ribbons.len(),
                        taint_overlay.unguarded_count
                    )),
            );
        }

        // 5. Active 4D Commit + Axis legend
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .font_family(fonts.small_caps.clone())
                        .text_size(px(12.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child("AXES · X=FIEDLER · Y=DAG DEPTH"),
                )
                .child(
                    div()
                        .font_family(fonts.display.clone())
                        .text_size(px(15.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(commit.subject.clone()),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "{} · +{} / -{}",
                            commit.hash, commit.added, commit.deleted
                        )),
                ),
        );

        col
    }
}

impl Render for RepoView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let fonts = cx.global::<Fonts>().clone();
        let vp = window.viewport_size();
        let rail_w = if self.hud_hidden { 0.0 } else { 390.0 };
        let chrome_h = if self.hud_hidden { 0.0 } else { 190.0 };
        let canvas_w = (f32::from(vp.width) - rail_w).max(320.0);
        let canvas_h = (f32::from(vp.height) - chrome_h).max(240.0);

        let camera_moving =
            self.focus_fly.is_some() || self.drag.is_some() || !self.held_keys.is_empty();
        let smooth_morph = self.mode_morph * self.mode_morph * (3.0 - 2.0 * self.mode_morph);
        let frame = RepoFlyFrame {
            w: canvas_w,
            h: canvas_h,
            t: self.started_at.elapsed().as_secs_f32(),
            reduced_motion: self.reduced_motion,
            commit_idx: self.commit_idx,
            focused: self
                .focused
                .or(if self.camera.dist < 1150.0 { self.selected } else { None }),
            camera_moving,
            scan: self.scan_progress(),
            blast_source: self.blast_source,
            morph: smooth_morph,
            selected_file: self.selected_file,
        };
        let (scene, positions) = if smooth_morph <= 0.01 {
            layout_repo_vitrification(&self.atlas, &self.camera, &frame, &mut self.boundary)
        } else {
            layout_repo_fly(&self.atlas, &self.camera, &frame, &mut self.boundary)
        };
        self.scene = Rc::new(scene);
        self.module_positions = positions;
        let scene = self.scene.clone();
        let selected = self.selected.map(Target::Node);

        div()
            .track_focus(&self.focus)
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(Ink::Paper.hex()))
            .text_color(rgb(Ink::Ink.hex()))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                this.boost = ev.keystroke.modifiers.shift;
                let k = ev.keystroke.key.as_str();
                match k {
                    "escape" => {
                        if this.focused.is_some() {
                            this.focused = None;
                            this.focus_fly = None;
                            this.camera.reset();
                            cx.notify();
                        } else {
                            window.remove_window();
                        }
                    }
                    "w" | "a" | "s" | "d" | "q" | "e" | "up" | "down" | "left" | "right" => {
                        this.held_keys.insert(k.to_string());
                    }
                    "space" => {
                        this.scan_started_at = Some(Instant::now());
                        cx.notify();
                    }
                    "g" => {
                        if let Some(id) = this.selected {
                            this.focus_fly_to(id);
                            cx.notify();
                        }
                    }
                    "p" => {
                        this.toggle_play_4d();
                        cx.notify();
                    }
                    "[" => {
                        this.scrub(-1);
                        cx.notify();
                    }
                    "]" => {
                        this.scrub(1);
                        cx.notify();
                    }
                    "h" => {
                        this.hud_hidden = !this.hud_hidden;
                        cx.notify();
                    }
                    "m" => {
                        this.terrain_mode = !this.terrain_mode;
                        cx.notify();
                    }
                    "x" => {
                        if let Some(id) = this.selected {
                            this.blast_source = if this.blast_source == Some(id) {
                                None
                            } else {
                                Some(id)
                            };
                            cx.notify();
                        }
                    }
                    "k" => {
                        this.toggle_mutation_kind();
                        cx.notify();
                    }
                    "r" => {
                        this.focused = None;
                        this.selected_file = None;
                        this.blast_source = None;
                        this.focus_fly = None;
                        this.camera.reset();
                        cx.notify();
                    }
                    _ => {}
                }
            }))
            .on_key_up(cx.listener(|this, ev: &KeyUpEvent, _, _| {
                this.boost = ev.keystroke.modifiers.shift;
                this.held_keys.remove(ev.keystroke.key.as_str());
            }))
            .when(!self.hud_hidden, |el| el.child(self.render_header(&fonts)))
            .child(
                div()
                    .flex_1()
                    .flex()
                    .min_h(px(0.0))
                    .child(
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
                                    .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                                        this.drag_to(ev, cx);
                                    }))
                                    .on_mouse_up(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseUpEvent, _, cx| {
                                            this.finish_drag(ev, cx);
                                        }),
                                    )
                                    .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                        let dy = match ev.delta {
                                            ScrollDelta::Lines(p) => p.y,
                                            ScrollDelta::Pixels(p) => f32::from(p.y) / 40.0,
                                        };
                                        this.focus_fly = None;
                                        // Logarithmic POI zoom (Mackinlay et al. 1990).
                                        let factor = if dy > 0.0 { 0.88 } else { 1.14 };
                                        this.camera.zoom_log(factor);
                                        cx.notify();
                                    }))
                                    .child(render_scene(scene, selected, fonts.clone())),
                            )
                            .when(!self.hud_hidden, |el| {
                                el.child(self.render_horizon_rail(&fonts, cx))
                                    .child(self.render_timebar(&fonts, cx))
                            }),
                    )
                    .when(!self.hud_hidden, |el| {
                        el.child(self.render_right_rail(&fonts, cx))
                    }),
            )
    }
}
