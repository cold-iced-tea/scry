//! Deliverable #3: 3D/4D Data-Flow & Taint Ribbons over Voronoi Terrain.
//!
//! Projects CPG causal/taint paths (`Source -> Transform -> Guard -> Sink`) as
//! bounded ribbons over Voronoi terrain, surfacing unguarded taint paths
//! (`PII_TO_PLAINTEXT_LOG`, etc.) in both scene geometry and headless DOM digest.
//!
//! Enforces a hard cap (`MAX_TAINT_RIBBONS`) to prevent resource exhaustion (Threat 6).

use crate::repo::RepoAtlas;
use crate::scene::{Drawing, Font, Ink, Scene, SceneItem};
use crate::space::{project, project_polyline_clipped, Camera, NEAR_CLIP, PLAIN_Y};
use crate::voronoi::path_uid;
use serde_json::{json, Value};
use std::collections::HashMap;

/// Hard upper bound on rendered taint ribbons to prevent memory/scene exhaustion (Threat 6).
pub const MAX_TAINT_RIBBONS: usize = 64;

/// CPG causal taint stage aligned with Marain v0.3 #2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaintStageKind {
    Source,
    Transform,
    Guard,
    Sink,
}

impl TaintStageKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Source => "Source",
            Self::Transform => "Transform",
            Self::Guard => "Guard",
            Self::Sink => "Sink",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "source" => Ok(Self::Source),
            "transform" => Ok(Self::Transform),
            "guard" => Ok(Self::Guard),
            "sink" => Ok(Self::Sink),
            other => Err(format!("unknown taint stage: {other}")),
        }
    }
}

/// One hop along a CPG taint path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintHop {
    pub stage: TaintStageKind,
    pub module: String,
    pub symbol: String,
    pub file: Option<String>,
}

/// A CPG data-flow/taint path (`Source -> Transform -> Guard -> Sink`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintPath {
    pub id: String,
    pub rule: String,
    pub hops: Vec<TaintHop>,
    pub guarded: bool,
    pub severity: String,
}

impl TaintPath {
    /// True only when `guarded` is not explicitly `false`, at least one `Guard` hop runs,
    /// every `Source` has a `Guard` strictly between it and any subsequent `Sink` (and no
    /// trailing unguarded `Source` remains), and every `Sink` is preceded by a `Guard`.
    pub fn is_effectively_guarded(&self) -> bool {
        if !self.guarded {
            return false;
        }
        let mut tainted = false;
        let mut saw_guard = false;
        for hop in &self.hops {
            match hop.stage {
                TaintStageKind::Source => {
                    tainted = true;
                }
                TaintStageKind::Guard => {
                    tainted = false;
                    saw_guard = true;
                }
                TaintStageKind::Sink => {
                    if tainted || !saw_guard {
                        return false;
                    }
                }
                TaintStageKind::Transform => {}
            }
        }
        saw_guard && !tainted
    }
}

/// Projected 3D ribbon over Voronoi terrain for a single taint path.
#[derive(Debug, Clone, PartialEq)]
pub struct TaintRibbon {
    pub path_id: String,
    pub rule: String,
    pub guarded: bool,
    pub severity: String,
    pub stages: Vec<TaintStageKind>,
    pub modules: Vec<String>,
    /// 3D world-space arc control points `[x, y, z]` anchored to mapped Voronoi centroids.
    /// Hops whose modules are absent from `RepoAtlas::voronoi_cells` are omitted here and
    /// recorded in `unmapped_modules` instead of fabricating synthetic circular coordinates.
    pub points_3d: Vec<[f32; 3]>,
    /// Modules referenced by hops in this taint path that were absent from `RepoAtlas::voronoi_cells`.
    pub unmapped_modules: Vec<String>,
    pub ink: Ink,
}

/// Bounded collection of projected taint ribbons over a `RepoAtlas`.
#[derive(Debug, Clone, PartialEq)]
pub struct TaintOverlay {
    pub ribbons: Vec<TaintRibbon>,
    pub unguarded_count: usize,
    pub total_input_paths: usize,
    pub capped: bool,
    pub cap_limit: usize,
}

fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Project CPG taint paths onto Voronoi terrain centroids, enforcing `cap.min(MAX_TAINT_RIBBONS)`.
pub fn project_taint_ribbons(atlas: &RepoAtlas, paths: &[TaintPath], cap: usize) -> TaintOverlay {
    let cap_limit = cap.min(MAX_TAINT_RIBBONS);
    let cell_centroids: HashMap<u64, [f64; 2]> = atlas
        .voronoi_cells
        .iter()
        .map(|c| (c.uid, c.centroid))
        .collect();

    // Deduplicate by `path.id` before cap truncation so duplicate entries cannot saturate
    // `MAX_TAINT_RIBBONS` and evict genuine unguarded taint paths or inflate `unguarded_count`.
    // Retain the highest-risk entry per `path.id` (unguarded before guarded, higher severity,
    // more hops) with deterministic tie-breaking.
    let mut dedup_by_id: HashMap<&str, &TaintPath> = HashMap::with_capacity(paths.len());
    for p in paths {
        let p_key = (
            !p.is_effectively_guarded(),
            severity_rank(&p.severity),
            p.hops.len(),
        );
        match dedup_by_id.get_mut(p.id.as_str()) {
            Some(existing) => {
                let ex_key = (
                    !existing.is_effectively_guarded(),
                    severity_rank(&existing.severity),
                    existing.hops.len(),
                );
                if p_key > ex_key || (p_key == ex_key && p.rule < existing.rule) {
                    *existing = p;
                }
            }
            None => {
                dedup_by_id.insert(p.id.as_str(), p);
            }
        }
    }

    let mut ranked: Vec<&TaintPath> = dedup_by_id.into_values().collect();
    // Deterministic ordering: unguarded first, then highest severity, then id.
    ranked.sort_by(|a, b| {
        let a_g = a.is_effectively_guarded();
        let b_g = b.is_effectively_guarded();
        a_g.cmp(&b_g)
            .then_with(|| severity_rank(&b.severity).cmp(&severity_rank(&a.severity)))
            .then_with(|| a.id.cmp(&b.id))
    });

    let unguarded_count = ranked.iter().filter(|p| !p.is_effectively_guarded()).count();
    let capped = ranked.len() > cap_limit;

    let mut ribbons = Vec::with_capacity(ranked.len().min(cap_limit));
    for (ribbon_idx, path) in ranked.into_iter().take(cap_limit).enumerate() {
        let guarded = path.is_effectively_guarded();
        let ink = if guarded { Ink::Violet } else { Ink::Rubric };
        let hop_count = path.hops.len().max(1);
        let mut points_3d = Vec::with_capacity(path.hops.len());
        let mut unmapped_modules = Vec::new();
        let mut stages = Vec::with_capacity(path.hops.len());
        let mut modules = Vec::with_capacity(path.hops.len());

        for (i, hop) in path.hops.iter().enumerate() {
            stages.push(hop.stage);
            modules.push(hop.module.clone());
            let uid = path_uid(&hop.module);
            let Some([cx, cz]) = cell_centroids
                .get(&uid)
                .copied()
                .filter(|c| {
                    c[0].is_finite()
                        && c[1].is_finite()
                        && (c[0] as f32).is_finite()
                        && (c[1] as f32).is_finite()
                })
            else {
                if !unmapped_modules.iter().any(|m| m == &hop.module) {
                    unmapped_modules.push(hop.module.clone());
                }
                continue;
            };
            let t = if hop_count > 1 {
                i as f32 / (hop_count - 1) as f32
            } else {
                0.5
            };
            let arc_lift = 42.0 + 95.0 * (4.0 * t * (1.0 - t)) + (ribbon_idx % 4) as f32 * 8.0;
            points_3d.push([cx as f32, PLAIN_Y + arc_lift, cz as f32]);
        }

        ribbons.push(TaintRibbon {
            path_id: path.id.clone(),
            rule: path.rule.clone(),
            guarded,
            severity: path.severity.clone(),
            stages,
            modules,
            points_3d,
            unmapped_modules,
            ink,
        });
    }

    TaintOverlay {
        ribbons,
        unguarded_count,
        total_input_paths: paths.len(),
        capped,
        cap_limit,
    }
}

/// Append projected taint ribbons into a 2D/3D `Scene` for rendering over Voronoi terrain.
///
/// Uses near-plane-clipped polyline projection and finiteness guards so behind-camera
/// control points and non-finite camera/viewport/vertex values never emit `NaN` or
/// exploded rays into `SceneItem`.
pub fn append_taint_ribbons_to_scene(
    overlay: &TaintOverlay,
    scene: &mut Scene,
    camera: &Camera,
    w: f32,
    h: f32,
) {
    if !w.is_finite()
        || !h.is_finite()
        || w <= 0.0
        || h <= 0.0
        || !camera.yaw.is_finite()
        || !camera.pitch.is_finite()
        || !camera.dist.is_finite()
    {
        return;
    }

    for ribbon in &overlay.ribbons {
        if ribbon.points_3d.is_empty() {
            continue;
        }
        let (strips, strip_avg_depth) =
            project_polyline_clipped(camera, &ribbon.points_3d, w, h);

        let mut visible_dots: Vec<[f32; 2]> = Vec::with_capacity(ribbon.points_3d.len());
        let mut dot_depth_sum = 0.0_f64;
        for &p in &ribbon.points_3d {
            if !p[0].is_finite() || !p[1].is_finite() || !p[2].is_finite() {
                continue;
            }
            let pr = project(camera, p, w, h);
            if !pr.x.is_finite()
                || !pr.y.is_finite()
                || !pr.depth.is_finite()
                || camera.dist + pr.depth < NEAR_CLIP
            {
                continue;
            }
            visible_dots.push([pr.x, pr.y]);
            dot_depth_sum += f64::from(pr.depth);
        }

        if strips.is_empty() && visible_dots.is_empty() {
            continue;
        }

        let avg_depth = if !strips.is_empty() && strip_avg_depth.is_finite() {
            strip_avg_depth
        } else {
            let d = (dot_depth_sum / visible_dots.len() as f64) as f32;
            if !d.is_finite() {
                continue;
            }
            d
        };

        let mid = if let Some(longest) = strips.iter().max_by_key(|s| s.len()) {
            longest[longest.len() / 2]
        } else {
            visible_dots[visible_dots.len() / 2]
        };
        if !mid[0].is_finite() || !mid[1].is_finite() {
            continue;
        }

        let mut drawings = Vec::new();
        for strip in strips {
            if strip.len() >= 2 {
                drawings.push(Drawing::Path {
                    points: strip,
                    ink: ribbon.ink,
                    alpha: if ribbon.guarded { 0.55 } else { 0.92 },
                    width: if ribbon.guarded { 1.6 } else { 2.8 },
                    dash: if ribbon.guarded {
                        Some([6.0, 4.0])
                    } else {
                        None
                    },
                });
            }
        }
        for &pt in &visible_dots {
            drawings.push(Drawing::Dot {
                at: pt,
                radius: if ribbon.guarded { 3.0 } else { 4.2 },
                ink: ribbon.ink,
            });
        }
        drawings.push(Drawing::Text {
            at: [mid[0], mid[1] - 10.0],
            text: if ribbon.guarded {
                format!("{} [guarded]", ribbon.rule)
            } else {
                format!("{} [UNGUARDED]", ribbon.rule)
            },
            ink: ribbon.ink,
            font: Font::Mono,
            size: 10.0,
            centered: true,
        });

        scene.items.push(SceneItem {
            target: None,
            depth: avg_depth,
            alpha: 1.0,
            centre: mid,
            hit_radius: 10.0,
            drawings,
        });
    }
}

impl TaintOverlay {
    /// Emit headless DOM digest JSON for taint ribbons.
    pub fn to_json(&self) -> Value {
        let ribbons_json: Vec<Value> = self
            .ribbons
            .iter()
            .map(|r| {
                let stage_names: Vec<&str> = r.stages.iter().map(TaintStageKind::as_str).collect();
                json!({
                    "path_id": r.path_id,
                    "rule": r.rule,
                    "guarded": r.guarded,
                    "severity": r.severity,
                    "stages": stage_names,
                    "modules": r.modules,
                    "points_3d": r.points_3d,
                    "unmapped": !r.unmapped_modules.is_empty(),
                    "unmapped_modules": r.unmapped_modules,
                })
            })
            .collect();
        json!({
            "rendered_count": self.ribbons.len(),
            "total_input_paths": self.total_input_paths,
            "unguarded_count": self.unguarded_count,
            "capped": self.capped,
            "cap_limit": self.cap_limit,
            "ribbons": ribbons_json,
        })
    }
}
