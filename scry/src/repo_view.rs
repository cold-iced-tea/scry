use crate::paint::{render_scene, Fonts};
use gpui::{prelude::*, *};
use scry_core::{
    hit_scene, layout_repo_fly, FlyCamera, Ink, RepoAtlas, RepoFlyFrame, Scene, Target,
};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

struct Drag {
    last: Point<Pixels>,
    distance: f32,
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
    pub reduced_motion: bool,
    pub camera: FlyCamera,
    pub scene: Rc<Scene>,
    module_positions: HashMap<usize, [f32; 3]>,
    fly_target: Option<[f32; 3]>,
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
            reduced_motion,
            camera: FlyCamera::default(),
            scene: Rc::new(Scene::default()),
            module_positions: HashMap::new(),
            fly_target: None,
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

    fn start_loop(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(16))
                .await;
            let ok = this.update(cx, |v, cx| {
                let mut changed = false;

                // 60fps smooth WASD + Q/E free-flight!
                let speed = if v.boost { 46.0 } else { 20.0 };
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
                    up += speed * 0.85;
                }
                if v.held_keys.contains("q") {
                    up -= speed * 0.85;
                }
                if fwd != 0.0 || right != 0.0 || up != 0.0 {
                    v.fly_target = None;
                    v.camera.move_local(fwd, right, up);
                    changed = true;
                }

                // Smooth zip-line glide toward selected module (`G` or click-to-fly).
                if let Some(target) = v.fly_target {
                    let dx = target[0] - v.camera.pos[0];
                    let dy = target[1] - v.camera.pos[1];
                    let dz = target[2] - v.camera.pos[2];
                    let dist = (dx * dx + dy * dy + dz * dz).sqrt();
                    if dist < 18.0 {
                        v.camera.pos = target;
                        v.fly_target = None;
                    } else {
                        v.camera.pos[0] += dx * 0.10;
                        v.camera.pos[1] += dy * 0.10;
                        v.camera.pos[2] += dz * 0.10;
                    }
                    changed = true;
                }

                // 4D commit playback.
                if v.playing_4d && v.last_step_at.elapsed() >= Duration::from_millis(400) {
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

    pub fn fly_to_module(&mut self, id: usize) {
        let Some(&pos) = self.module_positions.get(&id) else {
            return;
        };
        // Stand ~460 units in front of the module so its files & Rust symbols bloom right around you!
        self.fly_target = Some([pos[0], pos[1] + 55.0, pos[2] + 480.0]);
        self.camera.yaw = 0.0;
        self.camera.pitch = -0.08;
    }

    fn begin_drag(&mut self, pos: Point<Pixels>) {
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
        self.camera.look(-dx * 0.0045, -dy * 0.0045);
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
                let already = self.selected == Some(id);
                self.selected = Some(id);
                if already {
                    self.fly_to_module(id);
                }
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
                            .child(format!("Scry Fly · {}", self.atlas.name)),
                    )
                    .child(
                        div()
                            .px_2()
                            .py(px(2.0))
                            .rounded_sm()
                            .bg(ink_rgba(Ink::Apricot, 0.14))
                            .border_1()
                            .border_color(rgb(Ink::Apricot.hex()))
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Apricot.hex()))
                            .child(format!(
                                "POV · {:.1}k LOC",
                                commit.total_loc as f32 / 1000.0
                            )),
                    ),
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Faint.hex()))
                    .child("WASD fly · Q/E alt · Shift boost · Drag look · G zip-line · Space scan · H hud · Esc quit"),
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

        // 1. Selected Module + Zip-line button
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
                    .child("TARGET ZONE"),
            );
        if let Some(m) = self.selected.and_then(|id| commit.modules.get(id)) {
            let mid = m.id;
            let dist = self
                .module_positions
                .get(&mid)
                .map(|&p| self.camera.distance_to(p) as i32)
                .unwrap_or(0);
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
                            "{} lines · {} files · {}m away",
                            m.loc, m.files, dist
                        )),
                )
                .child(
                    div()
                        .id("btn-zipline")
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
                            this.fly_to_module(mid);
                            cx.notify();
                        }))
                        .child("Zip-Line Here (G)"),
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

        // 2. Outgoing dependencies (clickable zip-line jumps!)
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
                        .child("ZIP-LINE CONNECTIONS"),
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
                                    this.selected = Some(target_id);
                                    this.fly_to_module(target_id);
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

        // 3. Active 4D Commit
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
                        .child("4D COMMIT"),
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

        let frame = RepoFlyFrame {
            w: canvas_w,
            h: canvas_h,
            t: self.started_at.elapsed().as_secs_f32(),
            reduced_motion: self.reduced_motion,
            commit_idx: self.commit_idx,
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
                    "escape" => window.remove_window(),
                    "w" | "a" | "s" | "d" | "q" | "e" | "up" | "down" | "left" | "right" => {
                        this.held_keys.insert(k.to_string());
                    }
                    "space" => {
                        this.scan_started_at = Some(Instant::now());
                        cx.notify();
                    }
                    "g" => {
                        if let Some(id) = this.selected {
                            this.fly_to_module(id);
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
                        this.fly_target = None;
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
                                            ScrollDelta::Lines(p) => p.y * 85.0,
                                            ScrollDelta::Pixels(p) => f32::from(p.y) * 1.6,
                                        };
                                        this.fly_target = None;
                                        this.camera.move_local(dy, 0.0, 0.0);
                                        cx.notify();
                                    }))
                                    .child(render_scene(scene, selected, fonts.clone()))
                                    // Minimalist center reticle for first-person flight orientation
                                    .child(
                                        div()
                                            .absolute()
                                            .inset_0()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(
                                                div()
                                                    .font_family(fonts.mono.clone())
                                                    .text_size(px(14.0))
                                                    .text_color(ink_rgba(Ink::Faint, 0.45))
                                                    .child("+"),
                                            ),
                                    ),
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
