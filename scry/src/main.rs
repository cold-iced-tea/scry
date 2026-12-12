mod terrain;
mod paint;
mod query;
mod repo_view;

use gpui::{prelude::*, *};
use paint::{render_scene, Fonts};
use repo_view::RepoView;
use scry_core::{
    compute_beta1_persistence, compute_phase_field, demo_constellation_ensemble,
    demo_euclid_ai_search, demo_euclid_human_proof, diff_proofs, digest_check_diff_pretty,
    digest_repo_file_pretty, digest_repo_pretty, generate_erdos_ensemble,
    generate_erdos_szekeres_human_baseline, generate_erdos_szekeres_search, generate_raft_ensemble,
    generate_raft_jitter_baseline, generate_raft_livelock, generate_siege_active,
    generate_siege_baseline, generate_siege_ensemble, hit_scene, index_git_repo,
    layout_proof_compare, layout_proof_with_clay, parse_lean_search_json, parse_lean_source,
    BoundaryState, Camera, CounterfactualState, FoldMode, Frame, Ink, LiveWatcher, NodeKind,
    PersistenceLoop, PhaseField, ProofDiff, ProofStrand, Scene, SiegeConfig, SpineClay, Target,
    WatchConfig,
};
use std::borrow::Cow;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

const FONT_IM_FELL: &[u8] = include_bytes!("../../assets/fonts/IMFellEnglish-Regular.ttf");
const FONT_IM_FELL_SC: &[u8] = include_bytes!("../../assets/fonts/IMFellEnglishSC-Regular.ttf");
const FONT_JETBRAINS_MONO: &[u8] = include_bytes!("../../assets/fonts/JetBrainsMono-Regular.ttf");

const USAGE: &str = "usage: scry <query OP TRACE_OR_REPO [OPTIONS] | lean [--demo | --erdos | FILE] [--ensemble DIR] | raft | siege | repo [PATH] [--commits N] | dom|digest [--compact] [--redacted] <repo [PATH] [--commits N] [--focus MOD] [--focus-file FILE] | check-diff [PATH] [--base REF] [--commits N] [--min-weight W] | raft | siege | lean [--erdos] | trace FILE [--ensemble DIR] | FILE> | watch [--threshold P] [--sock PATH] [--redacted]>";

#[derive(Debug, Clone, PartialEq, Eq)]
enum DigestTarget {
    Raft,
    Siege,
    LeanDemo,
    LeanErdos,
    File(String),
}

#[derive(Debug, Clone, PartialEq)]
enum CliMode {
    LeanDemo,
    LeanErdos,
    LeanFile(String),
    Raft,
    Siege,
    Repo { path: String, commits: usize },
    DigestRepo {
        path: String,
        commits: usize,
        focus: Option<String>,
        focus_file: Option<String>,
    },
    CheckDiff {
        path: String,
        base: String,
        commits: usize,
        min_weight: u32,
    },
    DigestTrace(DigestTarget),
    Watch {
        threshold: f32,
        sock: Option<String>,
        redacted: bool,
    },
}

fn parse_repo_args(
    rest: &[String],
) -> Result<(String, usize, Option<String>, Option<String>), String> {
    let mut path = ".".to_string();
    let mut commits = 120usize;
    let mut focus: Option<String> = None;
    let mut focus_file: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "--commits" {
            let Some(val) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                return Err(USAGE.to_string());
            };
            commits = val.max(1);
            i += 2;
        } else if rest[i] == "--focus" {
            let Some(val) = rest.get(i + 1) else {
                return Err(USAGE.to_string());
            };
            focus = Some(val.clone());
            i += 2;
        } else if rest[i] == "--focus-file" {
            let Some(val) = rest.get(i + 1) else {
                return Err(USAGE.to_string());
            };
            focus_file = Some(val.clone());
            i += 2;
        } else if rest[i].starts_with('-') {
            return Err(USAGE.to_string());
        } else {
            path = rest[i].clone();
            i += 1;
        }
    }
    Ok((path, commits, focus, focus_file))
}

fn parse_cli(args: &[String]) -> Result<CliMode, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err(USAGE.to_string());
    };
    match first.as_str() {
        "raft" => Ok(CliMode::Raft),
        "siege" => Ok(CliMode::Siege),
        "lean" => match rest {
            [] => Ok(CliMode::LeanDemo),
            [flag] if flag == "--demo" => Ok(CliMode::LeanDemo),
            [flag] if flag == "--erdos" => Ok(CliMode::LeanErdos),
            [file] if !file.starts_with('-') => Ok(CliMode::LeanFile(file.clone())),
            _ => Err(USAGE.to_string()),
        },
        "repo" => {
            let (path, commits, _, _) = parse_repo_args(rest)?;
            Ok(CliMode::Repo { path, commits })
        }
        "digest" | "dom" => {
            let Some((sub, tail)) = rest.split_first() else {
                return Err(USAGE.to_string());
            };
            match sub.as_str() {
                "repo" => {
                    let (path, commits, focus, focus_file) = parse_repo_args(tail)?;
                    Ok(CliMode::DigestRepo {
                        path,
                        commits,
                        focus,
                        focus_file,
                    })
                }
                "check-diff" => {
                    let mut path = ".".to_string();
                    let mut base = "origin/master".to_string();
                    let mut commits = 300usize;
                    let mut min_weight = 8u32;
                    let mut i = 0;
                    while i < tail.len() {
                        if tail[i] == "--base" {
                            let Some(val) = tail.get(i + 1) else {
                                return Err(USAGE.to_string());
                            };
                            base = val.clone();
                            i += 2;
                        } else if tail[i] == "--commits" {
                            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                                return Err(USAGE.to_string());
                            };
                            commits = val.max(1);
                            i += 2;
                        } else if tail[i] == "--min-weight" {
                            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<u32>().ok()) else {
                                return Err(USAGE.to_string());
                            };
                            min_weight = val.max(1);
                            i += 2;
                        } else if tail[i].starts_with('-') {
                            return Err(USAGE.to_string());
                        } else {
                            path = tail[i].clone();
                            i += 1;
                        }
                    }
                    Ok(CliMode::CheckDiff {
                        path,
                        base,
                        commits,
                        min_weight,
                    })
                }
                "raft" if tail.is_empty() => Ok(CliMode::DigestTrace(DigestTarget::Raft)),
                "siege" if tail.is_empty() => Ok(CliMode::DigestTrace(DigestTarget::Siege)),
                "lean" => match tail {
                    [] => Ok(CliMode::DigestTrace(DigestTarget::LeanDemo)),
                    [flag] if flag == "--demo" => Ok(CliMode::DigestTrace(DigestTarget::LeanDemo)),
                    [flag] if flag == "--erdos" => {
                        Ok(CliMode::DigestTrace(DigestTarget::LeanErdos))
                    }
                    [file] if !file.starts_with('-') => {
                        Ok(CliMode::DigestTrace(DigestTarget::File(file.clone())))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "trace" => match tail {
                    [file] if !file.starts_with('-') => {
                        Ok(CliMode::DigestTrace(DigestTarget::File(file.clone())))
                    }
                    _ => Err(USAGE.to_string()),
                },
                file if !file.starts_with('-') && tail.is_empty() => {
                    Ok(CliMode::DigestTrace(DigestTarget::File(file.to_string())))
                }
                _ => Err(USAGE.to_string()),
            }
        }
        "watch" => {
            let mut threshold = 0.75_f32;
            let mut sock: Option<String> = None;
            let mut redacted = false;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--redacted" {
                    redacted = true;
                    i += 1;
                } else if rest[i] == "--threshold" {
                    let Some(val) = rest.get(i + 1).and_then(|s| s.parse::<f32>().ok()) else {
                        return Err(USAGE.to_string());
                    };
                    threshold = val.clamp(0.05, 1.0);
                    i += 2;
                } else if rest[i] == "--sock" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err(USAGE.to_string());
                    };
                    sock = Some(val.clone());
                    i += 2;
                } else {
                    return Err(USAGE.to_string());
                }
            }
            Ok(CliMode::Watch { threshold, sock, redacted })
        }
        _ => Err(USAGE.to_string()),
    }
}

fn display_available() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
}

fn reduced_motion_enabled() -> bool {
    std::env::var("SCRY_REDUCED_MOTION")
        .or_else(|_| std::env::var("SUMMONR_REDUCED_MOTION"))
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
}

fn register_fonts(cx: &App) -> Fonts {
    let _ = cx.text_system().add_fonts(vec![
        Cow::Borrowed(FONT_IM_FELL),
        Cow::Borrowed(FONT_IM_FELL_SC),
        Cow::Borrowed(FONT_JETBRAINS_MONO),
    ]);
    let installed = cx.text_system().all_font_names();
    let pick = |candidates: &[&str], fallback: &str| -> SharedString {
        candidates
            .iter()
            .find(|name| installed.iter().any(|f| f == *name))
            .copied()
            .unwrap_or(fallback)
            .into()
    };
    Fonts {
        display: pick(&["IM FELL English", "IM Fell English"], "serif"),
        small_caps: pick(
            &[
                "IM FELL English SC",
                "IM Fell English SC",
                "IM FELL English",
            ],
            "serif",
        ),
        mono: pick(
            &[
                "JetBrains Mono",
                "JetBrainsMono Nerd Font",
                "DejaVu Sans Mono",
            ],
            "monospace",
        ),
    }
}

fn ink_rgba(ink: Ink, alpha: f32) -> Rgba {
    Rgba {
        a: alpha,
        ..rgb(ink.hex())
    }
}

struct Drag {
    last: Point<Pixels>,
    distance: f32,
    /// If the drag started directly on a 3D node, tug the spine like Spore clay!
    sculpt_node: Option<usize>,
}

struct ScryView {
    proof: ProofStrand,
    compare: Option<(ProofStrand, ProofDiff)>,
    fold: FoldMode,
    focus_domain: Option<usize>,
    flat_table: bool,
    selected: Option<Target>,
    /// 4D playback cursor (`None` = show all steps; `Some(k)` = steps `0..=k`).
    time_cursor: Option<usize>,
    playing_4d: bool,
    last_step_at: Instant,
    reduced_motion: bool,
    camera: Camera,
    clay: SpineClay,
    counterfactual: CounterfactualState,
    boundary: BoundaryState,
    phase_field: PhaseField,
    beta1_loops: Vec<PersistenceLoop>,
    focused_loop_idx: Option<usize>,
    scene: Rc<Scene>,
    drag: Option<Drag>,
    started_at: Instant,
    scan_started_at: Option<Instant>,
    focus: FocusHandle,
}

fn trace_field(proof: &ProofStrand, ensemble: Option<Vec<ProofStrand>>) -> PhaseField {
    let mut runs = ensemble.unwrap_or_else(|| {
        if proof.theorem.starts_with("siege-of-hall") {
            generate_siege_ensemble(&SiegeConfig::default())
        } else if proof.theorem.starts_with("raft") {
            generate_raft_ensemble()
        } else if proof.theorem.starts_with("erdos_szekeres") {
            generate_erdos_ensemble()
        } else if proof.theorem.starts_with("bgp-key-rotation") {
            demo_constellation_ensemble()
        } else {
            Vec::new()
        }
    });
    if let Some(i) = runs.iter().position(|p| p == proof) { runs.remove(i); }
    runs.push(proof.clone());
    compute_phase_field(&runs)
}

impl ScryView {
    fn new(
        proof: ProofStrand,
        ensemble: Option<Vec<ProofStrand>>,
        reduced_motion: bool,
        start_animator: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let selected = proof.nodes.first().map(|n| Target::Node(n.id));
        let beta1_loops = compute_beta1_persistence(&proof);
        let phase_field = trace_field(&proof, ensemble);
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
        cx.spawn(async move |this, cx| loop {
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
                    let max_idx = v.proof.nodes.len().saturating_sub(1);
                    let cur = v.time_cursor.unwrap_or(0);
                    if cur >= max_idx {
                        v.playing_4d = false;
                        v.time_cursor = None;
                    } else {
                        let next = cur + 1;
                        v.time_cursor = Some(next);
                        v.selected = Some(Target::Node(next));
                    }
                    changed = true;
                }
                if changed || !v.reduced_motion {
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

    fn toggle_play_4d(&mut self) {
        if self.playing_4d {
            self.playing_4d = false;
        } else {
            let max_idx = self.proof.nodes.len().saturating_sub(1);
            if self.time_cursor.is_none() || self.time_cursor == Some(max_idx) {
                self.time_cursor = Some(0);
                self.selected = Some(Target::Node(0));
            }
            self.playing_4d = true;
            self.last_step_at = Instant::now();
        }
    }

    fn scrub_4d(&mut self, delta: isize) {
        self.playing_4d = false;
        let max_idx = self.proof.nodes.len().saturating_sub(1);
        let cur = self.time_cursor.unwrap_or(max_idx) as isize;
        let next = (cur + delta).clamp(0, max_idx as isize) as usize;
        self.time_cursor = if next == max_idx { None } else { Some(next) };
        self.selected = Some(Target::Node(next));
    }

    fn toggle_compare(&mut self) {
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
        let max_idx = self
            .time_cursor
            .unwrap_or_else(|| self.proof.nodes.len().saturating_sub(1));
        let cur = match self.selected {
            Some(Target::Node(id)) => id as isize,
            _ => 0,
        };
        let next = (cur + delta).clamp(0, max_idx as isize) as usize;
        self.selected = Some(Target::Node(next));
    }

    fn begin_drag(&mut self, pos: Point<Pixels>) {
        let x: f32 = pos.x.into();
        let y: f32 = pos.y.into();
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
            last: pos,
            distance: 0.0,
            sculpt_node,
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
        let total = self.proof.nodes.len().max(1);
        let cur = self
            .time_cursor
            .map(|c| c + 1)
            .unwrap_or(total);
        let frac = cur as f32 / total as f32;
        let play_label = if self.playing_4d { "Pause (p)" } else { "Play 4D (p)" };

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
                    .child(canvas(
                        |_, _, _| (),
                        move |bounds, _, window, _| {
                            window.paint_quad(fill(bounds, rgb(Ink::Paper.hex())));
                            let w = f32::from(bounds.size.width);
                            let h = f32::from(bounds.size.height);
                            if w <= 4.0 || h <= 2.0 {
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
                                let tw = if tall { (slot_w * 0.42).clamp(3.0, 6.0) } else { 2.0 };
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
                                Bounds::new(point(cx_pos, bounds.origin.y), size(px(2.0), px(h))),
                                rgb(Ink::ApricotBright.hex()),
                            ));
                        },
                    ).size_full())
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
                if let Some(n) = self.proof.nodes.get(id) {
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
                if let Some(o) = self.proof.outposts.get(id) {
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
                        .child("Click a bead or press ←/→ to inspect Lean tactics and goal states."),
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
                            .rounded_md().px_2().bg(rgb(Ink::Panel.hex()))
                            .text_color(rgb(Ink::Apricot.hex()))
                            .child(format!("A · {:?}", self.phase_field.mode)),
                    ),
            )
            .child(div().rounded_md().px_2().bg(rgb(Ink::Panel.hex()))
                .font_family(fonts.mono.clone()).text_size(px(10.0))
                .text_color(rgb(Ink::Violet.hex()))
                .child(if self.phase_field.overlay.is_some() {
                    "K · Keystones   amber cut / red risk / violet tie"
                } else { "K · Keystones off     H · Next hold" }))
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
                                if w <= 16.0 || h <= 16.0 {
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
                                        window.paint_path(p, Rgba { a: 0.20, ..rgb(Ink::Rule.hex()) });
                                    }
                                    let mut gh = PathBuilder::stroke(px(0.8));
                                    gh.move_to(bounds.origin + point(px(pad), px(gy)));
                                    gh.line_to(bounds.origin + point(px(w - pad), px(gy)));
                                    if let Ok(p) = gh.build() {
                                        window.paint_path(p, Rgba { a: 0.20, ..rgb(Ink::Rule.hex()) });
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
                                    let b = if lp.birth.is_finite() { lp.birth.clamp(0.0, 1.0) } else { 0.0 };
                                    let d = if lp.death.is_finite() { lp.death.clamp(0.0, 1.0) } else { 1.0 };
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
                                                    bounds.origin + point(px(px_x - hr), px(px_y - hr)),
                                                    size(px(hr * 2.0), px(hr * 2.0)),
                                                ),
                                                Rgba { a: 0.24, ..rgb(col) },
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
        let canvas_w = (f32::from(vp.width) - 400.0).max(320.0);
        let canvas_h = (f32::from(vp.height) - 96.0).max(240.0);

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
                Some(&self.phase_field),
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
                        if this.phase_field.overlay.take().is_none() {
                            this.phase_field.overlay = Some(scry_core::diagnose(&this.proof));
                        }
                        cx.notify();
                    }
                    "h" => {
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
                        this.phase_field.mode = this.phase_field.mode.next();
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
                                    .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                                        this.drag_to(ev, cx);
                                    }))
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
                                        this.camera.zoom(-dy);
                                        cx.notify();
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

fn load_proof(mode: &CliMode) -> Result<ProofStrand, String> {
    match mode {
        CliMode::LeanDemo => Ok(demo_euclid_ai_search()),
        CliMode::LeanErdos => Ok(generate_erdos_szekeres_search()),
        CliMode::LeanFile(path) => {
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            let label = Path::new(path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(path);
            if path.ends_with(".json") {
                parse_lean_search_json(label, &text)
            } else {
                Ok(parse_lean_source(label, &text))
            }
        }
        CliMode::Raft => Ok(generate_raft_livelock()),
        CliMode::Siege => Ok(generate_siege_active(&SiegeConfig::default())),
        CliMode::Repo { .. }
        | CliMode::DigestRepo { .. }
        | CliMode::CheckDiff { .. }
        | CliMode::DigestTrace(_)
        | CliMode::Watch { .. } => {
            unreachable!()
        }
    }
}

fn run_headless_digest(mode: &CliMode, dom: bool, compact: bool, redacted: bool, ensemble: Option<Vec<ProofStrand>>) -> Result<(String, bool), String> {
    match mode {
        CliMode::DigestRepo {
            path,
            commits,
            focus,
            focus_file,
        } => {
            let atlas = index_git_repo(Path::new(path), *commits)?;
            if let Some(rel) = focus_file.as_deref() {
                Ok((digest_repo_file_pretty(&atlas, rel)?, true))
            } else {
                Ok((digest_repo_pretty(&atlas, focus.as_deref()), true))
            }
        }
        CliMode::CheckDiff {
            path,
            base,
            commits,
            min_weight,
        } => {
            let atlas = index_git_repo(Path::new(path), *commits)?;
            digest_check_diff_pretty(&atlas, base, *min_weight)
        }
        CliMode::DigestTrace(target) => {
            let (proof, baseline) = match target {
                DigestTarget::Raft => (generate_raft_livelock(), Some(generate_raft_jitter_baseline())),
                DigestTarget::Siege => (
                    generate_siege_active(&SiegeConfig::default()),
                    Some(generate_siege_baseline(&SiegeConfig::default())),
                ),
                DigestTarget::LeanDemo => (demo_euclid_ai_search(), Some(demo_euclid_human_proof())),
                DigestTarget::LeanErdos => (
                    generate_erdos_szekeres_search(),
                    Some(generate_erdos_szekeres_human_baseline()),
                ),
                DigestTarget::File(path) => (load_proof(&CliMode::LeanFile(path.clone()))?, None),
            };
            let pf = trace_field(&proof, ensemble);
            let json = scry_core::digest::trace_export(
                &proof, Some(&pf), baseline.as_ref(), dom, compact, redacted,
            );
            Ok((json, true))
        }
        _ => unreachable!(),
    }
}

fn window_options(title: &str, app_id: &str, cx: &App) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(1440.0), px(900.0)),
            cx,
        ))),
        titlebar: Some(TitlebarOptions {
            title: Some(SharedString::from(title.to_string())),
            ..Default::default()
        }),
        app_id: Some(app_id.to_string()),
        ..Default::default()
    }
}

fn run_headless_watch(threshold: f32, sock: Option<&str>, redacted: bool) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Write};

    let cfg = WatchConfig {
        beta1_threshold: threshold,
        interrupt_on_hold: true,
        strip_titles: redacted,
    };
    let mut watcher = LiveWatcher::new("live-stream", cfg);
    let mut stdout = std::io::stdout().lock();

    let mut process_reader = |reader: &mut dyn BufRead| -> Result<(), String> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("read error: {e}"))?;
            if n == 0 {
                break;
            }
            match watcher.ingest_line(&line) {
                Ok(alerts) => {
                    for alert in alerts {
                        let _ = writeln!(stdout, "{}", alert.payload);
                        let _ = stdout.flush();
                    }
                }
                Err(e) => {
                    eprintln!("scry watch: skipping malformed event: {e}");
                }
            }
        }
        Ok(())
    };

    if let Some(sock_path) = sock {
        let _ = std::fs::remove_file(sock_path);
        let listener = std::os::unix::net::UnixListener::bind(sock_path)
            .map_err(|e| format!("cannot bind unix socket {sock_path}: {e}"))?;
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let mut reader = BufReader::new(s);
                    process_reader(&mut reader)?;
                }
                Err(e) => return Err(format!("socket accept error: {e}")),
            }
        }
    } else {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        process_reader(&mut reader)?;
        let _ = writeln!(stdout, "{}", watcher.final_digest_json());
        let _ = stdout.flush();
    }
    Ok(())
}

mod gates;
fn main() {
    let mut raw_args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(raw_args.first().map(String::as_str),Some("crystallize"|"verify"|"diff")){
        match gates::run(&raw_args) {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("{}",serde_json::json!({"error":error}));
                std::process::exit(2);
            }
        }
        return;
    }
    if raw_args.first().is_some_and(|s|s=="query"){
        match query::run(&raw_args[1..]) {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("{}",serde_json::json!({"error":error}));
                std::process::exit(2);
            }
        }
        return;
    }
    let dom = raw_args.first().is_some_and(|s| s == "dom");
    let compact = raw_args.first().is_some_and(|s| s == "digest")
        && raw_args.iter().any(|s| s == "--compact");
    if compact { raw_args.retain(|s| s != "--compact"); }
    // `--redacted` on a trace digest or DOM strips every producer string (the compact digest
    // is always payload-free). `scry watch --redacted` is parsed with the other watch flags.
    let redacted = matches!(raw_args.first().map(String::as_str), Some("dom" | "digest"))
        && raw_args.iter().any(|s| s == "--redacted");
    if redacted { raw_args.retain(|s| s != "--redacted"); }
    let ensemble = raw_args.iter().position(|s| s == "--ensemble").map(|i| {
        let Some(path) = raw_args.get(i+1) else {
            eprintln!("--ensemble requires a trace directory");
            std::process::exit(2);
        };
        let runs = scry_core::load_ensemble_dir(Path::new(path)).unwrap_or_else(|e| {
            eprintln!("scry: {e}");
            std::process::exit(1);
        });
        if runs.is_empty() {
            eprintln!("No readable traces in {path}");
            std::process::exit(1);
        }
        raw_args.drain(i..=i+1);
        runs
    });
    let mode = match parse_cli(&raw_args) {
        Ok(m) => m,
        Err(usage) => {
            eprintln!("{usage}");
            std::process::exit(2);
        }
    };

    if (compact && !matches!(mode, CliMode::DigestTrace(_)))
        || (ensemble.is_some() && matches!(mode, CliMode::Repo { .. } | CliMode::DigestRepo { .. }
            | CliMode::Watch { .. } | CliMode::CheckDiff { .. })) {
        eprintln!("--compact applies to trace digests and --ensemble to trace commands");
        std::process::exit(2);
    }
    // Headless live streaming β₁ circuit breaker (`scry watch`) runs with ZERO display/GPU.
    if let CliMode::Watch { threshold, sock, redacted } = &mode {
        if let Err(e) = run_headless_watch(*threshold, sock.as_deref(), *redacted) {
            eprintln!("scry: {e}");
            std::process::exit(1);
        }
        return;
    }
    // Headless agent/daemon digest mode runs with ZERO display / Wayland / GPU.
    if matches!(
        mode,
        CliMode::DigestRepo { .. } | CliMode::CheckDiff { .. } | CliMode::DigestTrace(_)
    ) {
        match run_headless_digest(&mode, dom, compact, redacted, ensemble) {
            Ok((json, ok)) => {
                println!("{json}");
                if !ok {
                    std::process::exit(1);
                }
                return;
            }
            Err(e) => {
                eprintln!("scry: {e}");
                std::process::exit(1);
            }
        }
    }

    if !display_available() {
        eprintln!("scry: no graphical display found (neither WAYLAND_DISPLAY nor DISPLAY is set)");
        std::process::exit(1);
    }
    let reduced_motion = reduced_motion_enabled();

    match mode {
        CliMode::Repo { path, commits } => {
            let atlas = match index_git_repo(Path::new(&path), commits) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("scry: {e}");
                    std::process::exit(1);
                }
            };
            let title = format!("Scry Atlas · {}", atlas.name);
            gpui_platform::application().run(move |cx| {
                let fonts = register_fonts(cx);
                cx.set_global(fonts);
                cx.on_window_closed(|cx, _| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();
                if let Err(err) = cx.open_window(window_options(&title, "scry.repo", cx), |w, cx| {
                    cx.new(|cx| RepoView::new(atlas, reduced_motion, true, w, cx))
                }) {
                    eprintln!("scry: failed to open window: {err}");
                    cx.quit();
                    return;
                }
                cx.activate(true);
            });
        }
        other => {
            let proof = match load_proof(&other) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("scry: {e}");
                    std::process::exit(1);
                }
            };
            let title = format!("Scry · {}", proof.theorem);
            gpui_platform::application().run(move |cx| {
                let fonts = register_fonts(cx);
                cx.set_global(fonts);
                cx.on_window_closed(|cx, _| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();
                if let Err(err) = cx.open_window(window_options(&title, "scry.lean", cx), |w, cx| {
                    cx.new(|cx| ScryView::new(proof, ensemble, reduced_motion, true, w, cx))
                }) {
                    eprintln!("scry: failed to open window: {err}");
                    cx.quit();
                    return;
                }
                cx.activate(true);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scry_core::parse_git_numstat;

    #[::core::prelude::v1::test]
    fn cli_parses_lean_and_repo() {
        assert_eq!(parse_cli(&["lean".into()]), Ok(CliMode::LeanDemo));
        assert_eq!(
            parse_cli(&["lean".into(), "--demo".into()]),
            Ok(CliMode::LeanDemo)
        );
        assert_eq!(
            parse_cli(&["lean".into(), "proof.lean".into()]),
            Ok(CliMode::LeanFile("proof.lean".into()))
        );
        assert_eq!(
            parse_cli(&["repo".into(), "/tmp/r".into(), "--commits".into(), "50".into()]),
            Ok(CliMode::Repo {
                path: "/tmp/r".into(),
                commits: 50
            })
        );
        assert_eq!(
            parse_cli(&[
                "dom".into(),
                "repo".into(),
                "/tmp/r".into(),
                "--commits".into(),
                "50".into(),
                "--focus".into(),
                "crates/core".into()
            ]),
            Ok(CliMode::DigestRepo {
                path: "/tmp/r".into(),
                commits: 50,
                focus: Some("crates/core".into()),
                focus_file: None,
            })
        );
        assert_eq!(
            parse_cli(&[
                "dom".into(),
                "check-diff".into(),
                "/tmp/r".into(),
                "--base".into(),
                "origin/master".into(),
                "--min-weight".into(),
                "6".into()
            ]),
            Ok(CliMode::CheckDiff {
                path: "/tmp/r".into(),
                base: "origin/master".into(),
                commits: 300,
                min_weight: 6
            })
        );
        assert_eq!(
            parse_cli(&["digest".into(), "raft".into()]),
            Ok(CliMode::DigestTrace(DigestTarget::Raft))
        );
        assert_eq!(
            parse_cli(&["digest".into(), "siege".into()]),
            Ok(CliMode::DigestTrace(DigestTarget::Siege))
        );
        assert_eq!(
            parse_cli(&["digest".into(), "trace".into(), "run.json".into()]),
            Ok(CliMode::DigestTrace(DigestTarget::File("run.json".into())))
        );
        assert!(parse_cli(&[]).is_err());
    }

    #[::core::prelude::v1::test]
    fn headless_scry_window_plays_4d_and_compares() {
        gpui_platform::headless().run(|cx| {
            let fonts = register_fonts(cx);
            cx.set_global(fonts);
            let proof = demo_euclid_ai_search();
            let win = cx
                .open_window(window_options("Scry", "scry.lean", cx), |w, cx| {
                    cx.new(|cx| ScryView::new(proof, None, true, false, w, cx))
                })
                .expect("open headless scry window");

            win.update(cx, |v, _, _| {
                assert!(v.compare.is_none());
                v.toggle_compare();
                assert!(v.compare.is_some());
                v.toggle_play_4d();
                assert!(v.playing_4d);
                assert_eq!(v.time_cursor, Some(0));
                v.scrub_4d(2);
                assert_eq!(v.time_cursor, Some(2));
            })
            .unwrap();

            cx.spawn(async |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(10))
                    .await;
                cx.update(|cx| cx.quit())
            })
            .detach();
        });
    }

    #[::core::prelude::v1::test]
    fn headless_repo_window_scrubs_commits() {
        gpui_platform::headless().run(|cx| {
            let fonts = register_fonts(cx);
            cx.set_global(fonts);
            let atlas = parse_git_numstat(
                "demo",
                ".",
                "COMMIT|a1|100|init\n50\t0\tsrc/main.rs\nCOMMIT|b2|200|more\n20\t5\tsrc/main.rs\n",
            );
            let win = cx
                .open_window(window_options("Scry Atlas", "scry.repo", cx), |w, cx| {
                    cx.new(|cx| RepoView::new(atlas, true, false, w, cx))
                })
                .expect("open headless repo window");

            win.update(cx, |v, _, _| {
                assert_eq!(v.commit_idx, 1);
                v.scrub(-1);
                assert_eq!(v.commit_idx, 0);
                v.toggle_play_4d();
                assert!(v.playing_4d);
            })
            .unwrap();

            cx.spawn(async |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(10))
                    .await;
                cx.update(|cx| cx.quit())
            })
            .detach();
        });
    }
}
