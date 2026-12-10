use crate::paint::{render_scene, Fonts};
use gpui::{prelude::*, *};
use scry_core::{
    hit_scene, layout_repo_fly, Ink, OrbitCamera, RepoAtlas, RepoFlyFrame, Scene, Target,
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
    pub reduced_motion: bool,
    pub camera: OrbitCamera,
    pub scene: Rc<Scene>,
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
        let view = Self {
            atlas,
            commit_idx,
            playing_4d: false,
            hud_hidden: false,
            selected,
            focused: None,
            reduced_motion,
            camera: OrbitCamera::default(),
            scene: Rc::new(Scene::default()),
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

    fn finish_drag(&mut self, pos: Point<Pixels>, cx: &mut Context<Self>) {
        let Some(drag) = self.drag.take() else {
            return;
        };
        if drag.distance < 6.0 {
            let x: f32 = pos.x.into();
            let y: f32 = pos.y.into();
            let top_off = if self.hud_hidden { 0.0 } else { 52.0 };
            if let Some(Target::Node(id)) = hit_scene(&self.scene, x, y - top_off) {
                self.focus_fly_to(id);
                cx.notify();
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
                            .child(format!("Scry v2 · {}", self.atlas.name)),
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
                                "MAPPER · {:.1}k LOC",
                                commit.total_loc as f32 / 1000.0
                            )),
                    ),
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Faint.hex()))
                    .child("Click Focus-Fly · Drag orbit · Wheel log-zoom · WASD/QE pan · Space scan · p 4D · H hud · R reset"),
            )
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
                for (path, loc) in m.top_files.iter().take(8) {
                    let short = path.rsplit('/').next().unwrap_or(path);
                    files_el = files_el.child(
                        div()
                            .flex()
                            .justify_between()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .child(div().text_color(rgb(Ink::Ink2.hex())).child(short.to_string()))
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

        // 3. Active 4D Commit + Axis legend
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
        let chrome_h = if self.hud_hidden { 0.0 } else { 98.0 };
        let canvas_w = (f32::from(vp.width) - rail_w).max(320.0);
        let canvas_h = (f32::from(vp.height) - chrome_h).max(240.0);

        let camera_moving =
            self.focus_fly.is_some() || self.drag.is_some() || !self.held_keys.is_empty();
        let frame = RepoFlyFrame {
            w: canvas_w,
            h: canvas_h,
            t: self.started_at.elapsed().as_secs_f32(),
            reduced_motion: self.reduced_motion,
            commit_idx: self.commit_idx,
            focused: self.focused,
            camera_moving,
            scan: self.scan_progress(),
        };
        let (scene, positions) = layout_repo_fly(&self.atlas, &self.camera, &frame);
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
                    "r" => {
                        this.focused = None;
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
                                            this.finish_drag(ev.position, cx);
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
                                el.child(self.render_timebar(&fonts, cx))
                            }),
                    )
                    .when(!self.hud_hidden, |el| {
                        el.child(self.render_right_rail(&fonts, cx))
                    }),
            )
    }
}
