//! Deliverable #3: 3D/4D Data-Flow & Taint Ribbons over Voronoi Terrain.
//!
//! Projects CPG causal/taint paths (`Source -> Transform -> Guard -> Sink`) as
//! bounded ribbons over Voronoi terrain, surfacing unguarded taint paths
//! (`PII_TO_PLAINTEXT_LOG`, etc.) in both scene geometry and headless DOM digest.
//!
//! Enforces a hard cap (`MAX_TAINT_RIBBONS`) to prevent resource exhaustion (Threat 6).

use crate::repo::RepoAtlas;
use crate::scene::{Drawing, Font, Ink, Scene, SceneItem};
use crate::space::{project, Camera, PLAIN_Y};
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
    /// True if any hop is a `Guard` stage or `guarded` is explicitly set.
    pub fn is_effectively_guarded(&self) -> bool {
        self.guarded || self.hops.iter().any(|h| h.stage == TaintStageKind::Guard)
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
    /// 3D world-space arc control points `[x, y, z]` anchored to Voronoi centroids.
    pub points_3d: Vec<[f32; 3]>,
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

    let mut ranked: Vec<&TaintPath> = paths.iter().collect();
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
        let mut stages = Vec::with_capacity(path.hops.len());
        let mut modules = Vec::with_capacity(path.hops.len());

        for (i, hop) in path.hops.iter().enumerate() {
            let uid = path_uid(&hop.module);
            let [cx, cz] = cell_centroids.get(&uid).copied().unwrap_or_else(|| {
                let angle = ((uid % 360) as f64).to_radians();
                let r = 220.0 + ((i as f64) * 60.0);
                [angle.cos() * r, angle.sin() * r]
            });
            let t = if hop_count > 1 {
                i as f32 / (hop_count - 1) as f32
            } else {
                0.5
            };
            let arc_lift = 42.0 + 95.0 * (4.0 * t * (1.0 - t)) + (ribbon_idx % 4) as f32 * 8.0;
            points_3d.push([cx as f32, PLAIN_Y + arc_lift, cz as f32]);
            stages.push(hop.stage);
            modules.push(hop.module.clone());
        }

        ribbons.push(TaintRibbon {
            path_id: path.id.clone(),
            rule: path.rule.clone(),
            guarded,
            severity: path.severity.clone(),
            stages,
            modules,
            points_3d,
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
pub fn append_taint_ribbons_to_scene(
    overlay: &TaintOverlay,
    scene: &mut Scene,
    camera: &Camera,
    w: f32,
    h: f32,
) {
    for ribbon in &overlay.ribbons {
        if ribbon.points_3d.is_empty() {
            continue;
        }
        let mut pts_2d = Vec::with_capacity(ribbon.points_3d.len());
        let mut depth_sum = 0.0_f32;
        for &p in &ribbon.points_3d {
            let pr = project(camera, p, w, h);
            pts_2d.push([pr.x, pr.y]);
            depth_sum += pr.depth;
        }
        let avg_depth = depth_sum / pts_2d.len() as f32;
        let mid = pts_2d[pts_2d.len() / 2];

        let mut drawings = Vec::new();
        if pts_2d.len() >= 2 {
            drawings.push(Drawing::Path {
                points: pts_2d.clone(),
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
        for &pt in &pts_2d {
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
