use crate::paint::{render_scene, Fonts};
use gpui::{prelude::*, *};
use scry_core::{
    hit_scene, layout_repo_atlas, Camera, Ink, RepoAtlas, RepoFrame, Scene, Target,
};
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
    pub orbit_cinema: bool,
    pub hud_hidden: bool,
    pub selected: Option<usize>,
    pub reduced_motion: bool,
    pub camera: Camera,
    pub scene: Rc<Scene>,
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
            orbit_cinema: !reduced_motion,
            hud_hidden: false,
            selected,
            reduced_motion,
            camera: Camera {
                yaw: -0.5,
                pitch: 0.42,
                dist: 3050.0,
            },
            scene: Rc::new(Scene::default()),
            drag: None,
            started_at: Instant::now(),
            last_step_at: Instant::now(),
            scan_started_at: None,
            focus,
        };
        if start_animator && !reduced_motion {
            view.start_animator(cx);
        }
        view
    }

    fn start_animator(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(33))
                .await;
            let ok = this.update(cx, |v, cx| {
                if v.orbit_cinema && v.drag.is_none() && !v.reduced_motion {
                    v.camera.turn(0.0045, 0.0);
                }
                if v.playing_4d && v.last_step_at.elapsed() >= Duration::from_millis(380) {
                    v.last_step_at = Instant::now();
                    let max_idx = v.atlas.frames.len().saturating_sub(1);
                    if v.commit_idx >= max_idx {
                        v.playing_4d = false;
                    } else {
                        v.commit_idx += 1;
                    }
                }
                cx.notify();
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
        if ev.modifiers.shift {
            self.camera.turn(0.0, dy * 0.008);
        } else {
            self.camera.turn(dx * 0.008, dy * 0.005);
        }
        cx.notify();
    }

    fn finish_drag(&mut self, pos: Point<Pixels>, cx: &mut Context<Self>) {
        let Some(drag) = self.drag.take() else {
            return;
        };
        if drag.distance < 6.0 {
            let x: f32 = pos.x.into();
            let y: f32 = pos.y.into();
            if let Some(Target::Node(id)) = hit_scene(&self.scene, x, y - 52.0) {
                self.selected = Some(id);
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
                            .child(format!("Scry Atlas · {}", self.atlas.name)),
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
                                "4D · {:.1}k LOC",
                                commit.total_loc as f32 / 1000.0
                            )),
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
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Faint.hex()))
                    .child("p play 4D · [/] scrub · O orbit · H pure art · Space scan · R reset · q quit"),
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

    fn render_right_rail(&self, fonts: &Fonts) -> impl IntoElement {
        let commit = &self.atlas.frames[self.commit_idx];
        let mut col = div()
            .id("repo-rail")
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

        // 1. Active 4D Commit
        col = col.child(
            div()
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
                        .child("4D COMMIT"),
                )
                .child(
                    div()
                        .font_family(fonts.display.clone())
                        .text_size(px(17.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(commit.subject.clone()),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "{} · +{} / -{} · total {} lines",
                            commit.hash, commit.added, commit.deleted, commit.total_loc
                        )),
                ),
        );

        // 2. Selected Module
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
                    .child("SELECTED MODULE"),
            );
        if let Some(m) = self.selected.and_then(|id| commit.modules.get(id)) {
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
                for (path, loc) in &m.top_files {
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
        } else {
            mod_box = mod_box.child(
                div()
                    .font_family(fonts.display.clone())
                    .text_size(px(14.0))
                    .text_color(rgb(Ink::Dim.hex()))
                    .child("Click any module orbit to inspect its files and churn."),
            );
        }
        col = col.child(mod_box);

        // 3. Strongest empirical co-change couplings
        let mut coup_box = div().flex().flex_col().gap_1().child(
            div()
                .font_family(fonts.small_caps.clone())
                .text_size(px(12.0))
                .text_color(rgb(Ink::Dim.hex()))
                .child("CO-CHANGE COUPLING"),
        );
        if commit.couplings.is_empty() {
            coup_box = coup_box.child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Faint.hex()))
                    .child("No repeated module couplings yet at this commit."),
            );
        } else {
            for c in commit.couplings.iter().take(6) {
                let a = &commit.modules[c.a].name;
                let b = &commit.modules[c.b].name;
                coup_box = coup_box.child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Ink2.hex()))
                        .child(format!("{} ↔ {} ({}×)", a, b, c.weight)),
                );
            }
        }
        col = col.child(coup_box);

        col
    }
}

impl Render for RepoView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let fonts = cx.global::<Fonts>().clone();
        let vp = window.viewport_size();
        let rail_w = if self.hud_hidden { 0.0 } else { 400.0 };
        let chrome_h = if self.hud_hidden { 0.0 } else { 98.0 };
        let canvas_w = (f32::from(vp.width) - rail_w).max(320.0);
        let canvas_h = (f32::from(vp.height) - chrome_h).max(240.0);

        let frame = RepoFrame {
            w: canvas_w,
            h: canvas_h,
            t: self.started_at.elapsed().as_secs_f32(),
            reduced_motion: self.reduced_motion,
            commit_idx: self.commit_idx,
            scan: self.scan_progress(),
        };
        self.scene = Rc::new(layout_repo_atlas(&self.atlas, &self.camera, &frame));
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
                match ev.keystroke.key.as_str() {
                    "q" => {
                        if ev.keystroke.modifiers.shift {
                            this.scan_started_at = Some(Instant::now());
                            cx.notify();
                        } else {
                            window.remove_window();
                        }
                    }
                    "space" => {
                        this.scan_started_at = Some(Instant::now());
                        cx.notify();
                    }
                    "p" => {
                        this.toggle_play_4d();
                        cx.notify();
                    }
                    "[" | "left" => {
                        this.scrub(-1);
                        cx.notify();
                    }
                    "]" | "right" => {
                        this.scrub(1);
                        cx.notify();
                    }
                    "home" => {
                        this.playing_4d = false;
                        this.commit_idx = 0;
                        cx.notify();
                    }
                    "end" => {
                        this.playing_4d = false;
                        this.commit_idx = this.atlas.frames.len().saturating_sub(1);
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
                    "o" => {
                        this.orbit_cinema = !this.orbit_cinema;
                        cx.notify();
                    }
                    "h" => {
                        this.hud_hidden = !this.hud_hidden;
                        cx.notify();
                    }
                    "r" => {
                        this.camera = Camera {
                            yaw: -0.5,
                            pitch: 0.42,
                            dist: 3050.0,
                        };
                        cx.notify();
                    }
                    _ => {}
                }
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
                                            ScrollDelta::Lines(p) => p.y * 120.0,
                                            ScrollDelta::Pixels(p) => f32::from(p.y) * 2.0,
                                        };
                                        this.camera.zoom(-dy);
                                        cx.notify();
                                    }))
                                    .child(render_scene(scene, selected, fonts.clone())),
                            )
                            .when(!self.hud_hidden, |el| {
                                el.child(self.render_timebar(&fonts, cx))
                            }),
                    )
                    .when(!self.hud_hidden, |el| {
                        el.child(self.render_right_rail(&fonts))
                    }),
            )
    }
}
