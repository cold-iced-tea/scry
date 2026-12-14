mod render;

use crate::scry_view::{
    finite_drag_delta, finite_drag_origin, ink_rgba, sanitize_viewport_dim as sanitize_canvas_dim,
};
use gpui::{prelude::*, *};
use scry_core::{
    ActuarialSnapshot, BoundaryState, FaultLineOverlay, HORIZON_RAIL_HEIGHT_PX,
    HorizonTelemetryStrip, IndexedDependencyGraph, LapseOverlay, LapseRecord, LeylineClaim,
    MAX_FAULT_LINES, MAX_LAPSE_POCKETS, MutationKind, NodeSpectrum, OrbitCamera, PetitionBrief,
    PetitionCockpitState, PoisonPillReport, RepoAtlas, SbflMetric, Scene, StrainRecord, TaintPath,
    Target, VoronoiClaimProjection, build_fault_line_overlay, build_horizon_telemetry_strip,
    build_lapse_overlay, compute_sbfl_scores, hit_scene, project_claims_onto_voronoi,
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

/// Look up a module in a frame strictly by stable `m.id` rather than vector index.
fn find_module_by_id(
    modules: &[scry_core::repo::ModuleSnapshot],
    id: usize,
) -> Option<&scry_core::repo::ModuleSnapshot> {
    modules.iter().find(|m| m.id == id)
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
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(16))
                    .await;
                let ok = this.update(cx, |v, cx| {
                    let mut changed = false;

                    // 1. Distance-field speed-scaled WASD + Q/E translation (fast across open space,
                    //    automatically micro-precise inside dense module clusters).
                    let d_near = v.nearest_module_dist();
                    let base_speed = (d_near * 0.018).clamp(4.0, 44.0);
                    let speed = if v.boost {
                        base_speed * 2.1
                    } else {
                        base_speed
                    };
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
}

#[cfg(test)]
mod tests;
