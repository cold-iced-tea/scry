use crate::paint::{render_scene, Fonts};
use gpui::{prelude::*, *};
use scry_core::{
    append_fault_lines_to_orbit_scene, append_lapses_to_orbit_scene, build_fault_line_overlay,
    build_horizon_telemetry_strip, build_lapse_overlay, compute_repo_blast_radius,
    compute_sbfl_scores, hit_scene, layout_repo_fly, layout_repo_vitrification,
    project_claims_onto_voronoi, project_taint_ribbons, ActuarialSnapshot, AdvisoryStatus,
    BoundaryState, FaultLineOverlay, HorizonTelemetryStrip, IndexedDependencyGraph, Ink,
    LapseOverlay, LapseRecord, LeylineClaim, MutationKind, NodeSpectrum, OrbitCamera,
    PetitionBrief, PetitionCockpitState, PoisonPillReport, RepoAtlas, RepoFlyFrame, SbflMetric,
    Scene, SeverityKind, StrainRecord, TaintPath, Target, VoronoiClaimProjection,
    ADVISORY_ONLY_BADGE, AMBER_FAULT_HEX, GLAMOUR_BROKEN_HEX, HEARSAY_BADGE,
    HORIZON_RAIL_HEIGHT_PX, LAPSE_DEAD_ZONE_HEX, MAX_FAULT_LINES, MAX_LAPSE_POCKETS,
    MAX_TAINT_RIBBONS, TALLY_BADGE, UNVERIFIED_BADGE,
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

impl FocusFly {
    /// Compute normalized progress `u` in `[0.0, 1.0]`.
    /// Non-positive or non-finite `duration_s` completes immediately (`1.0`) to prevent `NaN`/`Inf`.
    fn progress_for(&self, elapsed_s: f32) -> f32 {
        if !self.duration_s.is_finite() || self.duration_s <= 0.0 {
            return 1.0;
        }
        if !elapsed_s.is_finite() || elapsed_s <= 0.0 {
            return 0.0;
        }
        (elapsed_s / self.duration_s).clamp(0.0, 1.0)
    }

    /// Evaluate `(target, dist, finished)` at `elapsed_s`.
    /// Guards non-finite endpoints or distances so `NaN`/`Inf` never poison camera state.
    fn sample_at(&self, elapsed_s: f32) -> ([f32; 3], f32, bool) {
        let safe_to_target = if self.to_target.iter().all(|v| v.is_finite()) {
            self.to_target
        } else {
            [0.0, 0.0, 0.0]
        };
        let safe_to_dist = if self.to_dist.is_finite() && self.to_dist > 0.0 {
            self.to_dist
        } else {
            620.0
        };
        if !self.from_target.iter().all(|v| v.is_finite())
            || !self.to_target.iter().all(|v| v.is_finite())
            || !self.from_dist.is_finite()
            || !self.to_dist.is_finite()
        {
            return (safe_to_target, safe_to_dist, true);
        }
        let u = self.progress_for(elapsed_s);
        if u >= 1.0 {
            return (safe_to_target, safe_to_dist, true);
        }
        let s = u * u * (3.0 - 2.0 * u);
        let arc_lift = 180.0 * (4.0 * u * (1.0 - u));
        let target = [
            self.from_target[0] + (self.to_target[0] - self.from_target[0]) * s,
            self.from_target[1] + (self.to_target[1] - self.from_target[1]) * s,
            self.from_target[2] + (self.to_target[2] - self.from_target[2]) * s,
        ];
        let dist = self.from_dist + (self.to_dist - self.from_dist) * s + arc_lift;
        if target.iter().all(|v| v.is_finite()) && dist.is_finite() {
            (target, dist, false)
        } else {
            (safe_to_target, safe_to_dist, true)
        }
    }
}

/// Build per-module commit delta series for the top `max_strips` most active modules in the latest
/// frame, matching historical frames strictly by canonical module `name` (never raw vec index `id`).
fn build_horizon_strips(atlas: &RepoAtlas, max_strips: usize) -> Vec<(usize, String, Vec<i64>)> {
    let Some(last) = atlas.frames.last() else {
        return Vec::new();
    };
    let mut ranked: Vec<(usize, &str, String, u32)> = last
        .modules
        .iter()
        .map(|m| {
            let short = m.name.rsplit('/').next().unwrap_or(&m.name).to_string();
            (m.id, m.name.as_str(), short, m.churn)
        })
        .collect();
    ranked.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.1.cmp(b.1)));
    ranked.truncate(max_strips);

    let total_frames = atlas.frames.len();
    let name_to_strip: HashMap<&str, usize> = ranked
        .iter()
        .enumerate()
        .map(|(idx, (_, name, _, _))| (*name, idx))
        .collect();

    let mut strips: Vec<(usize, String, Vec<i64>)> = ranked
        .iter()
        .map(|(mid, _, short, _)| (*mid, short.clone(), vec![0_i64; total_frames]))
        .collect();

    for (fi, frame) in atlas.frames.iter().enumerate() {
        for m in &frame.modules {
            if let Some(&strip_idx) = name_to_strip.get(m.name.as_str()) {
                strips[strip_idx].2[fi] = m.delta_in_commit;
            }
        }
    }
    strips
}

fn ink_rgba(ink: Ink, alpha: f32) -> Rgba {
    Rgba {
        a: alpha,
        ..rgb(ink.hex())
    }
}

/// Safely compute horizon-rail band magnitude without overflowing on `i64::MIN`.
fn horizon_delta_magnitude(delta: i64, band_max: f32) -> f32 {
    if !band_max.is_finite() || band_max <= 0.0 {
        return 0.0;
    }
    let mag = (delta.unsigned_abs() as f32) / band_max;
    if mag.is_finite() { mag } else { 0.0 }
}

/// Saturating commit-index scrub that never overflows on extreme `delta` (`isize::MIN`/`MAX`).
fn scrub_commit_index(current: usize, delta: isize, frame_count: usize) -> usize {
    let max_idx = frame_count.saturating_sub(1);
    let cur = isize::try_from(current.min(max_idx)).unwrap_or(isize::MAX);
    let max_i = isize::try_from(max_idx).unwrap_or(isize::MAX);
    cur.saturating_add(delta).clamp(0, max_i) as usize
}

/// Convert vertical scroll delta to logarithmic zoom factor, ignoring zero or non-finite deltas.
fn scroll_zoom_factor(dy: f32) -> Option<f32> {
    if !dy.is_finite() || dy == 0.0 {
        None
    } else if dy > 0.0 {
        Some(0.88)
    } else {
        Some(1.14)
    }
}

/// Clamp viewport dimension to a finite, bounded canvas size.
fn sanitize_canvas_dim(raw: f32, chrome: f32, min_dim: f32) -> f32 {
    if !raw.is_finite() {
        return min_dim;
    }
    (raw - chrome).clamp(min_dim, 16_384.0)
}

/// Look up a module in a frame strictly by stable `m.id` rather than vector index.
fn find_module_by_id(
    modules: &[scry_core::repo::ModuleSnapshot],
    id: usize,
) -> Option<&scry_core::repo::ModuleSnapshot> {
    modules.iter().find(|m| m.id == id)
}

/// Validate a pointer drag delta `(dx, dy)` and return `(dx, dy, hypot)` only when strictly finite.
fn finite_drag_delta(dx: f32, dy: f32) -> Option<(f32, f32, f32)> {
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

/// Validate a pointer drag origin so non-finite (`NaN`/`Inf`) coordinates never wedge drag state.
fn finite_drag_origin(pos: Point<Pixels>) -> Option<Point<Pixels>> {
    let x: f32 = pos.x.into();
    let y: f32 = pos.y.into();
    if x.is_finite() && y.is_finite() {
        Some(pos)
    } else {
        None
    }
}

/// Sanitize a telemetry rail/cell height to a finite positive pixel range.
fn sanitize_telemetry_height(raw: f32) -> f32 {
    if raw.is_finite() && raw > 0.0 {
        raw.clamp(1.0, 64.0)
    } else {
        HORIZON_RAIL_HEIGHT_PX
    }
}

/// Compute a horizon-rail band bar height strictly bounded within `[0.0, strip_h]`.
fn horizon_bar_height(band_frac: f32, strip_h: f32) -> f32 {
    if !band_frac.is_finite() || !strip_h.is_finite() || strip_h <= 0.0 {
        return 0.0;
    }
    let min_bar = 1.0_f32.min(strip_h);
    (band_frac.clamp(0.0, 1.0) * strip_h)
        .max(min_bar)
        .clamp(0.0, strip_h)
}

/// Compute breach-dot height strictly bounded within `[0.0, strip_h]`.
fn horizon_breach_dot_height(strip_h: f32) -> f32 {
    if !strip_h.is_finite() || strip_h <= 0.0 {
        0.0
    } else {
        2.0_f32.min(strip_h)
    }
}

/// Compute playhead X offset strictly bounded within `[0.0, width]` even if `cur_idx >= n`.
fn horizon_playhead_x(cur_idx: usize, n: usize, width: f32) -> f32 {
    if !width.is_finite() || width <= 0.0 || n == 0 {
        return 0.0;
    }
    let clamped_idx = cur_idx.min(n - 1);
    (((clamped_idx as f32) + 0.5) / (n as f32) * width).clamp(0.0, width)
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
    /// Wave 3 Pitch #4: Rising-strain amber `fault`-lines ingested from `leyline-strain/1`.
    pub strain_records: Vec<StrainRecord>,
    /// Wave 3 Pitch #7: `lapse` guard blind-spot dead-zone pockets ingested from `summonr-lapse/1`.
    pub lapse_records: Vec<LapseRecord>,
    /// Wave 3 Pitch #5: Actuarial reliability curve & `repute`/`stipend` headroom snapshot.
    pub actuarial_snapshot: Option<ActuarialSnapshot>,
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
            strain_records: Vec::new(),
            lapse_records: Vec::new(),
            actuarial_snapshot: None,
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

    /// Wave 3 Pitch #4: Ingest `leyline-strain/1` records for amber `fault`-line rendering.
    #[allow(dead_code)]
    pub fn set_strain_records(&mut self, records: Vec<StrainRecord>) {
        self.strain_records = records;
    }

    /// Wave 3 Pitch #4: Project active rising-strain amber `fault`-lines (capped at `MAX_FAULT_LINES = 64`).
    pub fn project_active_fault_lines(&self) -> FaultLineOverlay {
        build_fault_line_overlay(&self.strain_records, Some(&self.atlas), MAX_FAULT_LINES)
    }

    /// Wave 3 Pitch #7: Ingest `summonr-lapse/1` records for `#6366f1` hollow dead-zone pockets.
    #[allow(dead_code)]
    pub fn set_lapse_records(&mut self, records: Vec<LapseRecord>) {
        self.lapse_records = records;
    }

    /// Wave 3 Pitch #7: Project active `lapse` dead-zone pockets (capped at `MAX_LAPSE_POCKETS = 64`).
    pub fn project_active_lapses(&self) -> LapseOverlay {
        build_lapse_overlay(&self.lapse_records, Some(&self.atlas), MAX_LAPSE_POCKETS)
    }

    /// Wave 3 Pitch #5: Ingest `summonr-actuarial/1` snapshot for Governance Cockpit rendering.
    #[allow(dead_code)]
    pub fn set_actuarial_snapshot(&mut self, snap: ActuarialSnapshot) {
        self.actuarial_snapshot = Some(snap);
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
                    let (target, dist, finished) =
                        anim.sample_at(anim.started.elapsed().as_secs_f32());
                    v.camera.target = target;
                    v.camera.dist = dist;
                    if finished {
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
                        v.set_commit_idx(v.commit_idx + 1);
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

    fn set_commit_idx(&mut self, next_idx: usize) {
        let clamped = next_idx.min(self.atlas.frames.len().saturating_sub(1));
        if clamped != self.commit_idx {
            self.commit_idx = clamped;
            self.indexed_graph = IndexedDependencyGraph::from_atlas(&self.atlas, self.commit_idx);
        }
    }

    pub fn toggle_play_4d(&mut self) {
        if self.playing_4d {
            self.playing_4d = false;
        } else {
            let max_idx = self.atlas.frames.len().saturating_sub(1);
            if self.commit_idx >= max_idx {
                self.set_commit_idx(0);
            }
            self.playing_4d = true;
            self.last_step_at = Instant::now();
        }
    }

    pub fn scrub(&mut self, delta: isize) {
        self.playing_4d = false;
        let next = scrub_commit_index(self.commit_idx, delta, self.atlas.frames.len());
        self.set_commit_idx(next);
    }

    /// van Wijk & Nuij POI Logarithmic Focus-Fly into an orbit anchor around module `id` (LOD 2).
    pub fn focus_fly_to(&mut self, id: usize) {
        let Some(&pos) = self.module_positions.get(&id) else {
            return;
        };
        if !pos.iter().all(|v| v.is_finite()) {
            return;
        }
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
        let Some(valid_pos) = finite_drag_origin(pos) else {
            self.drag = None;
            return;
        };
        self.drag = Some(Drag {
            last: valid_pos,
            distance: 0.0,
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
        let total_loc = self
            .atlas
            .frames
            .get(self.commit_idx)
            .map(|c| c.total_loc)
            .unwrap_or(0);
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
                                total_loc as f32 / 1000.0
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
        if self.atlas.frames.is_empty() {
            return div().into_any_element();
        }
        let cur_idx = self.commit_idx;
        let strips = build_horizon_strips(&self.atlas, 7);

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
                                    if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
                                        return;
                                    }
                                    let col_w = (w / n as f32).max(1.5);
                                    let band_max = 180.0_f32;
                                    for (i, &delta) in strip_data.iter().enumerate() {
                                        if delta == 0 {
                                            continue;
                                        }
                                        let x = bounds.origin.x + px(i as f32 * (w / n as f32));
                                        let mag = horizon_delta_magnitude(delta, band_max);
                                        let (b1_hex, b2_hex) = if delta > 0 {
                                            (0x245a3a_u32, 0x4cb872_u32) // 2-band emerald additions
                                        } else {
                                            (0x6b2f2c_u32, 0xea8079_u32) // 2-band mirrored coral deletions
                                        };
                                        // Band 1
                                        let h1 = horizon_bar_height(mag.min(1.0), h);
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(x, bounds.origin.y + px(h - h1)),
                                                size(px(col_w), px(h1)),
                                            ),
                                            rgb(b1_hex),
                                        ));
                                        // Band 2 overflow (layered on top of Band 1)
                                        if mag > 1.0 {
                                            let h2 = horizon_bar_height((mag - 1.0).min(1.0), h);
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
                                            let dot_h = horizon_breach_dot_height(h);
                                            window.paint_quad(fill(
                                                Bounds::new(
                                                    point(x, bounds.origin.y),
                                                    size(px(col_w.max(2.0)), px(dot_h)),
                                                ),
                                                rgb(0xf4f7ec),
                                            ));
                                        }
                                    }
                                    // Vertical playhead cursor at `cur_idx`, clamped inside `[0, w]`.
                                    let px_x = bounds.origin.x
                                        + px(horizon_playhead_x(cur_idx, n, w));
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
            let strip_h = sanitize_telemetry_height(strip.height_px);
            let mut bars = div()
                .flex_1()
                .h(px(strip_h))
                .flex()
                .gap(px(1.0));
            for cell in &strip.cells {
                let cell_h = sanitize_telemetry_height(cell.height_px);
                bars = bars.child(
                    div()
                        .flex_1()
                        .h(px(cell_h))
                        .bg(rgb(cell.ink.hex())),
                );
            }
            sbfl_row = sbfl_row.child(bars);
            rail = rail.child(sbfl_row);
        }

        rail.into_any_element()
    }

    fn render_timebar(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(commit) = self.atlas.frames.get(self.commit_idx) else {
            return div().into_any_element();
        };
        let total = self.atlas.frames.len().max(1);
        let cur = self.commit_idx + 1;
        let frac = cur as f32 / total as f32;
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
            .into_any_element()
    }

    fn render_right_rail(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(commit) = self.atlas.frames.get(self.commit_idx) else {
            return div().into_any_element();
        };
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
            let src_name = find_module_by_id(&commit.modules, src_id)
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
        if let Some(m) = self.selected.and_then(|id| find_module_by_id(&commit.modules, id)) {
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
        if let Some(m) = self.selected.and_then(|id| find_module_by_id(&commit.modules, id)) {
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
                            "reagent={} · redactions={} · claims={} · writs={} · blast={} · taint={}",
                            l0.reagent,
                            l0.redaction_count,
                            l0.leyline_claims.len(),
                            l0.writs.len(),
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

            // Pitch #3: Layer 0 `writ` precedents matched by aspect/threshold.
            for w in &l0.writs {
                card = card.child(
                    div()
                        .px_2()
                        .py(px(2.0))
                        .rounded_sm()
                        .bg(rgb(Ink::Paper.hex()))
                        .font_family(fonts.mono.clone())
                        .text_size(px(9.5))
                        .text_color(rgb(Ink::Violet.hex()))
                        .child(format!(
                            "WRIT {} [{}] {} · {}",
                            w.writ_id,
                            w.ruling.as_str(),
                            w.threshold,
                            w.rationale_summary
                        )),
                );
            }

            // Pitch #3: Bounded 0-mana `inquest` tribunal receipts.
            if let Some(inq) = &b.inquest {
                card = card.child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(9.5))
                        .text_color(rgb(Ink::Apricot.hex()))
                        .child(format!(
                            "INQUEST {}/{} calls · {}ms · hearsay_excluded={}",
                            inq.budget_calls_used,
                            inq.budget_calls_max,
                            inq.elapsed_ms,
                            inq.hearsay_excluded_count
                        )),
                );
                for r in &inq.receipts {
                    let (badge, col) = if r.verified_tally {
                        (TALLY_BADGE, Ink::Ink2)
                    } else {
                        (HEARSAY_BADGE, Ink::Rubric)
                    };
                    card = card.child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(9.5))
                            .text_color(rgb(col.hex()))
                            .child(format!(
                                "{} {} ({}) · {}",
                                badge, r.tool, r.verdict, r.summary
                            )),
                    );
                }
            }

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
                        let col = if p.is_hearsay() {
                            Ink::Rubric
                        } else if p.needs_unverified_badge() {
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
                        let col = if c.is_hearsay() || c.needs_unverified_badge() {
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

        if !self.strain_records.is_empty() {
            let fl_overlay = self.project_active_fault_lines();
            let mut fl_box = div()
                .flex()
                .flex_col()
                .gap_1()
                .pb_3()
                .border_b_1()
                .border_color(rgb(Ink::Rule.hex()))
                .font_family(fonts.mono.clone())
                .text_size(px(10.0))
                .child(
                    div()
                        .text_color(rgb(AMBER_FAULT_HEX))
                        .child(format!(
                            "FAULT-LINES (amber precursor) · {} rising · {} shown/{} (cap {})",
                            fl_overlay.rising_fault_count,
                            fl_overlay.fault_lines.len(),
                            fl_overlay.total_input_records,
                            fl_overlay.cap_limit
                        )),
                );
            if fl_overlay.glamour_broken_count > 0 {
                fl_box = fl_box.child(
                    div()
                        .text_color(rgb(GLAMOUR_BROKEN_HEX))
                        .child(format!(
                            "GLAMOUR BROKEN (distinct failure) · {}",
                            fl_overlay.glamour_broken_count
                        )),
                );
            }
            for fl in fl_overlay.fault_lines.iter().take(4) {
                let color = match fl.severity {
                    SeverityKind::FaultPrecursor => AMBER_FAULT_HEX,
                    SeverityKind::GlamourBroken => GLAMOUR_BROKEN_HEX,
                };
                fl_box = fl_box.child(div().text_color(rgb(color)).child(format!(
                    "{} {} strain={:.2} trend={}",
                    fl.severity.badge(),
                    fl.module,
                    fl.strain,
                    fl.trend.as_str()
                )));
            }
            col = col.child(fl_box);
        }

        if !self.lapse_records.is_empty() {
            let lapse_overlay = self.project_active_lapses();
            let mut lapse_box = div()
                .flex()
                .flex_col()
                .gap_1()
                .pb_3()
                .border_b_1()
                .border_color(rgb(Ink::Rule.hex()))
                .font_family(fonts.mono.clone())
                .text_size(px(10.0))
                .child(
                    div()
                        .text_color(rgb(LAPSE_DEAD_ZONE_HEX))
                        .child(format!(
                            "LAPSE DEAD-ZONES (hollow blind-spots) · {} shown/{} (cap {})",
                            lapse_overlay.pockets.len(),
                            lapse_overlay.total_input_records,
                            lapse_overlay.cap_limit
                        )),
                );
            for pocket in lapse_overlay.pockets.iter().take(4) {
                lapse_box = lapse_box.child(div().text_color(rgb(LAPSE_DEAD_ZONE_HEX)).child(
                    format!(
                        "{} {} foil={} missed_by={}",
                        pocket.kind.badge(),
                        pocket.target_symbol,
                        pocket.foil_id,
                        pocket.missed_by.join(",")
                    ),
                ));
            }
            col = col.child(lapse_box);
        }

        if let Some(ref act) = self.actuarial_snapshot {
            let ward_color = if act.ward_snap_back {
                GLAMOUR_BROKEN_HEX
            } else {
                Ink::Ink.hex()
            };
            let mut act_box = div()
                .flex()
                .flex_col()
                .gap_1()
                .pb_3()
                .border_b_1()
                .border_color(rgb(Ink::Rule.hex()))
                .font_family(fonts.mono.clone())
                .text_size(px(10.0))
                .child(
                    div()
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(format!(
                            "ACTUARIAL REPUTE {:.3} · STIPEND {}/{} ({:.0}%)",
                            act.repute,
                            act.stipend.earned,
                            act.stipend.owner_hard_ceiling,
                            act.stipend.headroom_ratio() * 100.0
                        )),
                )
                .child(div().text_color(rgb(ward_color)).child(format!(
                    "WARD = {}{} · {} overconfident bins · {} forfeits",
                    act.ward_state,
                    if act.ward_snap_back { " (SNAP-BACK)" } else { "" },
                    act.overconfident_bin_count,
                    act.forfeits.len()
                )));
            for b in act.reliability_bins.iter().take(4) {
                let c = if b.overconfident {
                    AMBER_FAULT_HEX
                } else {
                    Ink::Dim.hex()
                };
                act_box = act_box.child(div().text_color(rgb(c)).child(format!(
                    "  [{:.2},{:.2}] truth={:.2} n={}{}",
                    b.wager_low,
                    b.wager_high,
                    b.empirical_truth_rate,
                    b.count,
                    if b.overconfident { " [OVERCONFIDENT]" } else { "" }
                )));
            }
            col = col.child(act_box);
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

        col.into_any_element()
    }
}

impl Render for RepoView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let fonts = cx.global::<Fonts>().clone();
        let vp = window.viewport_size();
        let rail_w = if self.hud_hidden { 0.0 } else { 390.0 };
        let chrome_h = if self.hud_hidden { 0.0 } else { 190.0 };
        let canvas_w = sanitize_canvas_dim(f32::from(vp.width), rail_w, 320.0);
        let canvas_h = sanitize_canvas_dim(f32::from(vp.height), chrome_h, 240.0);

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
        let (mut scene, positions) = if smooth_morph <= 0.01 {
            layout_repo_vitrification(&self.atlas, &self.camera, &frame, &mut self.boundary)
        } else {
            layout_repo_fly(&self.atlas, &self.camera, &frame, &mut self.boundary)
        };
        if !self.strain_records.is_empty() {
            let fl_overlay = self.project_active_fault_lines();
            append_fault_lines_to_orbit_scene(
                &mut scene,
                &fl_overlay,
                &self.camera,
                frame.w,
                frame.h,
            );
        }
        if !self.lapse_records.is_empty() {
            let lapse_overlay = self.project_active_lapses();
            append_lapses_to_orbit_scene(
                &mut scene,
                &lapse_overlay,
                &self.camera,
                frame.w,
                frame.h,
            );
        }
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
                                        if let Some(factor) = scroll_zoom_factor(dy) {
                                            this.focus_fly = None;
                                            // Logarithmic POI zoom (Mackinlay et al. 1990).
                                            this.camera.zoom_log(factor);
                                            cx.notify();
                                        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use scry_core::repo::{CommitFrame, ModuleKind, ModuleSnapshot};

    #[::core::prelude::v1::test]
    fn bb_r14_0003_focus_fly_guards_non_positive_and_non_finite_duration() {
        for bad_dur in [0.0_f32, -0.5, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let anim = FocusFly {
                from_target: [0.0, 0.0, 0.0],
                to_target: [120.0, 40.0, -30.0],
                from_dist: 1200.0,
                to_dist: 620.0,
                started: Instant::now(),
                duration_s: bad_dur,
            };
            let (target, dist, finished) = anim.sample_at(0.1);
            assert!(finished, "expected immediate completion for duration_s={bad_dur}");
            assert_eq!(target, [120.0, 40.0, -30.0]);
            assert_eq!(dist, 620.0);
            assert!(target.iter().all(|v| v.is_finite()));
            assert!(dist.is_finite());
        }

        // Valid positive duration interpolates smoothly with finite arc lift.
        let valid = FocusFly {
            from_target: [0.0, 0.0, 0.0],
            to_target: [100.0, 0.0, 0.0],
            from_dist: 1000.0,
            to_dist: 600.0,
            started: Instant::now(),
            duration_s: 0.5,
        };
        let (mid_target, mid_dist, mid_done) = valid.sample_at(0.25);
        assert!(!mid_done);
        assert!((mid_target[0] - 50.0).abs() < 1e-4);
        assert!((mid_dist - 980.0).abs() < 1e-4); // midpoint 800 + arc_lift 180
        let (end_target, end_dist, end_done) = valid.sample_at(0.5);
        assert!(end_done);
        assert_eq!(end_target, [100.0, 0.0, 0.0]);
        assert_eq!(end_dist, 600.0);
    }

    #[::core::prelude::v1::test]
    fn bb_r14_0003_horizon_strips_match_modules_by_name_across_commits() {
        let mk_mod = |id: usize, name: &str, churn: u32, delta: i64| ModuleSnapshot {
            id,
            name: name.to_string(),
            kind: ModuleKind::Core,
            loc: 100,
            files: 1,
            churn,
            delta_in_commit: delta,
            touched: true,
            top_files: Vec::new(),
        };

        // Frame 0 has only `crates/beta` at vec index 0 (delta +42).
        // Frame 1 inserts `crates/alpha` at vec index 0 (delta +10) and shifts `crates/beta` to vec index 1 (delta +7).
        let atlas = RepoAtlas {
            name: "churn-test".to_string(),
            path: ".".to_string(),
            frames: vec![
                CommitFrame {
                    index: 0,
                    hash: "c0".to_string(),
                    timestamp: 100,
                    subject: "init".to_string(),
                    total_loc: 100,
                    added: 42,
                    deleted: 0,
                    modules: vec![mk_mod(0, "crates/beta", 5, 42)],
                    couplings: Vec::new(),
                },
                CommitFrame {
                    index: 1,
                    hash: "c1".to_string(),
                    timestamp: 200,
                    subject: "reorder".to_string(),
                    total_loc: 200,
                    added: 17,
                    deleted: 0,
                    modules: vec![
                        mk_mod(0, "crates/alpha", 3, 10),
                        mk_mod(1, "crates/beta", 9, 7),
                    ],
                    couplings: Vec::new(),
                },
            ],
            static_deps: Vec::new(),
            file_symbols: HashMap::new(),
            file_co_changes: Vec::new(),
            voronoi_cells: Vec::new(),
        };

        let strips = build_horizon_strips(&atlas, 7);
        assert_eq!(strips.len(), 2);
        // Ranked by churn descending: beta (churn 9) first, alpha (churn 3) second.
        assert_eq!(strips[0].0, 1);
        assert_eq!(strips[0].1, "beta");
        assert_eq!(strips[0].2, vec![42, 7]);
        assert_eq!(strips[1].0, 0);
        assert_eq!(strips[1].1, "alpha");
        assert_eq!(strips[1].2, vec![0, 10]);

        // Empty frames must return empty strips without panicking.
        let empty = RepoAtlas {
            frames: Vec::new(),
            ..atlas
        };
        assert!(build_horizon_strips(&empty, 7).is_empty());
    }

    #[::core::prelude::v1::test]
    fn r19_0002_horizon_scrub_scroll_viewport_and_module_id_guards() {
        // i64::MIN delta must never panic on abs().
        let min_mag = horizon_delta_magnitude(i64::MIN, 180.0);
        assert!(min_mag.is_finite() && min_mag > 0.0);
        assert_eq!(horizon_delta_magnitude(100, 0.0), 0.0);
        assert_eq!(horizon_delta_magnitude(100, f32::NAN), 0.0);

        // Extreme scrub deltas must saturate without overflowing.
        assert_eq!(scrub_commit_index(0, isize::MIN, 5), 0);
        assert_eq!(scrub_commit_index(4, isize::MAX, 5), 4);
        assert_eq!(scrub_commit_index(0, isize::MAX, 0), 0);
        assert_eq!(scrub_commit_index(2, -1, 5), 1);

        // Zero and non-finite scroll deltas must not trigger spurious zoom-out.
        assert_eq!(scroll_zoom_factor(0.0), None);
        assert_eq!(scroll_zoom_factor(-0.0), None);
        assert_eq!(scroll_zoom_factor(f32::NAN), None);
        assert_eq!(scroll_zoom_factor(f32::INFINITY), None);
        assert_eq!(scroll_zoom_factor(1.0), Some(0.88));
        assert_eq!(scroll_zoom_factor(-1.0), Some(1.14));

        // Non-finite or huge viewport dimensions clamp cleanly.
        assert_eq!(sanitize_canvas_dim(f32::NAN, 390.0, 320.0), 320.0);
        assert_eq!(sanitize_canvas_dim(f32::INFINITY, 390.0, 320.0), 320.0);
        assert_eq!(sanitize_canvas_dim(100_000.0, 390.0, 320.0), 16_384.0);
        assert_eq!(sanitize_canvas_dim(1200.0, 390.0, 320.0), 810.0);

        // Non-contiguous module IDs resolve by m.id rather than Vec index.
        let mods = vec![
            ModuleSnapshot {
                id: 7,
                name: "crates/seven".into(),
                kind: ModuleKind::Core,
                loc: 100,
                files: 1,
                churn: 1,
                delta_in_commit: 0,
                touched: false,
                top_files: Vec::new(),
            },
            ModuleSnapshot {
                id: 42,
                name: "crates/fortytwo".into(),
                kind: ModuleKind::Core,
                loc: 200,
                files: 2,
                churn: 2,
                delta_in_commit: 0,
                touched: false,
                top_files: Vec::new(),
            },
        ];
        assert_eq!(
            find_module_by_id(&mods, 42).map(|m| m.name.as_str()),
            Some("crates/fortytwo")
        );
        assert!(find_module_by_id(&mods, 0).is_none());
    }

    #[::core::prelude::v1::test]
    fn r23_fuzz_0009_repo_view_drag_delta_and_focus_fly_guard_non_finite() {
        assert_eq!(finite_drag_delta(f32::NAN, 0.0), None);
        assert_eq!(finite_drag_delta(0.0, f32::NEG_INFINITY), None);
        assert_eq!(finite_drag_delta(f32::MAX, f32::MAX), None);
        let (dx, dy, d) = finite_drag_delta(6.0, 8.0).expect("finite delta");
        assert_eq!((dx, dy), (6.0, 8.0));
        assert!((d - 10.0).abs() < 1e-5);

        // Non-finite FocusFly endpoints/distances must not propagate NaN/Inf into camera state.
        let poisoned = FocusFly {
            from_target: [f32::NAN, 0.0, 0.0],
            to_target: [10.0, 20.0, 30.0],
            from_dist: f32::INFINITY,
            to_dist: 620.0,
            started: Instant::now(),
            duration_s: 0.5,
        };
        let (tgt, dist, done) = poisoned.sample_at(0.1);
        assert!(done);
        assert_eq!(tgt, [10.0, 20.0, 30.0]);
        assert_eq!(dist, 620.0);

        let poisoned_dest = FocusFly {
            from_target: [0.0, 0.0, 0.0],
            to_target: [f32::INFINITY, f32::NAN, 0.0],
            from_dist: 1200.0,
            to_dist: f32::NAN,
            started: Instant::now(),
            duration_s: 0.5,
        };
        let (tgt2, dist2, done2) = poisoned_dest.sample_at(0.1);
        assert!(done2);
        assert!(tgt2.iter().all(|v| v.is_finite()));
        assert!(dist2.is_finite() && dist2 > 0.0);
    }

    #[::core::prelude::v1::test]
    fn r26_fuzz_0010_horizon_bar_height_telemetry_height_and_drag_origin_guards() {
        // Horizon bar height must stay within [0.0, strip_h] even for sub-pixel strip_h < 1.0.
        let h_sub = horizon_bar_height(1.0, 0.5);
        assert!((0.0..=0.5).contains(&h_sub), "got {h_sub}");
        assert_eq!(horizon_bar_height(f32::NAN, 8.0), 0.0);
        assert_eq!(horizon_bar_height(0.5, -2.0), 0.0);

        // Telemetry strip/cell heights sanitize NaN/Inf/negative to HORIZON_RAIL_HEIGHT_PX.
        assert_eq!(sanitize_telemetry_height(f32::NAN), HORIZON_RAIL_HEIGHT_PX);
        assert_eq!(sanitize_telemetry_height(f32::INFINITY), HORIZON_RAIL_HEIGHT_PX);
        assert_eq!(sanitize_telemetry_height(-4.0), HORIZON_RAIL_HEIGHT_PX);
        assert_eq!(sanitize_telemetry_height(0.0), HORIZON_RAIL_HEIGHT_PX);
        assert_eq!(sanitize_telemetry_height(12.0), 12.0);
        assert_eq!(sanitize_telemetry_height(500.0), 64.0);

        // Non-finite drag origin must be rejected so drag state cannot wedge.
        assert!(finite_drag_origin(point(px(f32::NAN), px(10.0))).is_none());
        assert!(finite_drag_origin(point(px(10.0), px(f32::INFINITY))).is_none());
        assert!(finite_drag_origin(point(px(10.0), px(20.0))).is_some());
    }

    #[::core::prelude::v1::test]
    fn r27_fuzz_0011_horizon_breach_dot_and_playhead_clamping() {
        // Breach dot height must never overflow sub-2px strip heights.
        assert_eq!(horizon_breach_dot_height(0.8), 0.8);
        assert_eq!(horizon_breach_dot_height(8.0), 2.0);
        assert_eq!(horizon_breach_dot_height(-1.0), 0.0);
        assert_eq!(horizon_breach_dot_height(f32::NAN), 0.0);

        // Playhead X must stay strictly within [0.0, w] even when cur_idx >= n.
        let x_oob = horizon_playhead_x(99, 4, 100.0);
        assert!((0.0..=100.0).contains(&x_oob), "expected [0,100], got {x_oob}");
        assert!((x_oob - 87.5).abs() < 1e-4);
        assert_eq!(horizon_playhead_x(0, 0, 100.0), 0.0);
        assert_eq!(horizon_playhead_x(1, 4, f32::NAN), 0.0);
    }
}
