mod cargo_deps;
mod git_numstat;
mod headless;
mod layout_atlas;
mod layout_vitrification;
mod vitrification_overlays;

pub use cargo_deps::discover_cargo_deps;
pub(crate) use cargo_deps::parse_cargo_package_name;
pub use git_numstat::{index_git_repo, parse_git_numstat};
pub use headless::{
    index_git_repo_deps_only, index_git_repo_headless, parse_git_name_status_headless,
    HeadlessIndexMode,
};
pub use layout_atlas::{layout_repo_atlas, layout_repo_fly};
pub use layout_vitrification::layout_repo_vitrification;

use crate::scene::Ink;
use crate::voronoi::VoronoiCell;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    Core,
    Authority,
    Ui,
    Tests,
    Docs,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSnapshot {
    pub id: usize,
    pub name: String,
    pub kind: ModuleKind,
    pub loc: i64,
    pub files: u32,
    pub churn: u32,
    pub delta_in_commit: i64,
    pub touched: bool,
    pub top_files: Vec<(String, i64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coupling {
    pub a: usize,
    pub b: usize,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFrame {
    pub index: usize,
    pub hash: String,
    pub timestamp: i64,
    pub subject: String,
    pub total_loc: i64,
    pub added: i64,
    pub deleted: i64,
    pub modules: Vec<ModuleSnapshot>,
    pub couplings: Vec<Coupling>,
}

#[derive(Debug, Clone)]
pub struct RepoAtlas {
    pub name: String,
    pub path: String,
    pub frames: Vec<CommitFrame>,
    /// Real static dependency edges `(from_module_name, to_module_name)` parsed from Cargo.toml.
    pub static_deps: Vec<(String, String)>,
    /// Public symbols (`fn`, `struct`, `enum`) per relative file path for close-up Semantic LOD.
    pub file_symbols: HashMap<String, Vec<String>>,
    /// Top file-to-file co-change pairs `(file_a, file_b, co_commits)` folded across git renames.
    pub file_co_changes: Vec<(String, String, u32)>,
    /// Deterministic Hilbert-seeded Power-Diagram Voronoi floor (zero reflow across all commits!).
    pub voronoi_cells: Vec<VoronoiCell>,
    /// Files refused by confinement, regular-file, or size-cap checks during indexing: `(rel_path, reason)`.
    pub refused_files: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy)]
pub struct RepoFrame {
    pub w: f32,
    pub h: f32,
    pub t: f32,
    pub reduced_motion: bool,
    pub commit_idx: usize,
    pub scan: Option<f32>,
}

#[derive(Debug, Clone, Copy)]
pub struct RepoFlyFrame {
    pub w: f32,
    pub h: f32,
    pub t: f32,
    pub reduced_motion: bool,
    pub commit_idx: usize,
    pub focused: Option<usize>,
    /// Pause edge particles during camera transitions (Time-Slicing Rule #3).
    pub camera_moving: bool,
    pub scan: Option<f32>,
    /// Optional simulated breaking-change source crate (`Alt-Click` / `X`) for Blast-Radius Shockwave!
    pub blast_source: Option<usize>,
    /// Smooth `0.0` (Voronoi floor) -> `1.0` (3D Spectral Mapper Cloud) morph factor when toggling `M`.
    pub morph: f32,
    /// Optional selected interior file index (`0..24`) inside an unboxed crate for LOD 2 AST Card!
    pub selected_file: Option<usize>,
}

/// Pre-Flight Blast-Radius Forecast computed in `<50 µs` when simulating a breaking API change
/// in `source_id` (`Alt-Click` or `X` in `scry repo`).
#[derive(Debug, Clone, Default)]
pub struct RepoBlastReport {
    pub source_id: usize,
    /// Crates with a direct static `Cargo.toml` dependency on `source_id`.
    pub direct_static: HashSet<usize>,
    /// Crates depending on `source_id` transitively (e.g. through a facade like `crates/grep`).
    pub transitive_static: HashSet<usize>,
    /// Crates with ZERO static dependency on `source_id` that historically co-mutated with it!
    pub cochange_ghosts: HashSet<usize>,
}

impl RepoBlastReport {
    pub fn contains(&self, id: usize) -> bool {
        id == self.source_id
            || self.direct_static.contains(&id)
            || self.transitive_static.contains(&id)
            || self.cochange_ghosts.contains(&id)
    }
}

/// Compute the Pre-Flight Blast-Radius Forecast for a breaking change in `source_id`.
pub fn compute_repo_blast_radius(
    atlas: &RepoAtlas,
    commit_idx: usize,
    source_id: usize,
) -> RepoBlastReport {
    let mut rep = RepoBlastReport {
        source_id,
        ..Default::default()
    };
    let Some(commit) = atlas
        .frames
        .get(commit_idx.min(atlas.frames.len().saturating_sub(1)))
    else {
        return rep;
    };
    let mut name_to_id: HashMap<&str, usize> = HashMap::new();
    let mut id_to_loc: HashMap<usize, i64> = HashMap::new();
    for m in &commit.modules {
        name_to_id.insert(m.name.as_str(), m.id);
        id_to_loc.insert(m.id, m.loc);
    }
    if !id_to_loc.contains_key(&source_id) {
        return rep;
    }
    // Reverse static adjacency: `to -> [from]` (who depends on `to`).
    let mut rev_adj: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut static_pairs: HashSet<(usize, usize)> = HashSet::new();
    for (from, to) in &atlas.static_deps {
        if let (Some(&u), Some(&v)) = (name_to_id.get(from.as_str()), name_to_id.get(to.as_str())) {
            rev_adj.entry(v).or_default().push(u);
            static_pairs.insert((u.min(v), u.max(v)));
        }
    }
    // 1. Direct reverse-dependents (1-hop static).
    if let Some(deps) = rev_adj.get(&source_id) {
        for &u in deps {
            if u != source_id {
                rep.direct_static.insert(u);
            }
        }
    }
    // 2. Transitive reverse-dependents (2..4 hops via facades like `crates/grep`).
    let mut frontier: Vec<usize> = rep.direct_static.iter().copied().collect();
    while let Some(curr) = frontier.pop() {
        if let Some(deps) = rev_adj.get(&curr) {
            for &u in deps {
                if u != source_id
                    && !rep.direct_static.contains(&u)
                    && rep.transitive_static.insert(u)
                {
                    frontier.push(u);
                }
            }
        }
    }
    // 3. Hidden Co-Change Ghost targets (zero static edge, but historically co-mutated!).
    for c in &commit.couplings {
        let peer = if c.a == source_id {
            Some(c.b)
        } else if c.b == source_id {
            Some(c.a)
        } else {
            None
        };
        if let Some(p) = peer {
            if p == source_id {
                continue;
            }
            let pair = (source_id.min(p), source_id.max(p));
            if !static_pairs.contains(&pair)
                && !rep.direct_static.contains(&p)
                && !rep.transitive_static.contains(&p)
                && id_to_loc.get(&p).copied().unwrap_or(0) > 0
            {
                rep.cochange_ghosts.insert(p);
            }
        }
    }
    rep
}

pub(super) fn module_for_path(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        ["crates", name, ..] => format!("crates/{name}"),
        ["panels", name, ..] if *name != "Cargo.toml" && *name != "Cargo.lock" => {
            format!("panels/{name}")
        }
        ["src", sub, _, ..] => format!("src/{sub}"),
        ["src", ..] => "src".into(),
        ["desktop", ..] => "desktop".into(),
        ["book", ..] => "book".into(),
        ["examples", ..] => "examples".into(),
        ["tests", ..] => "tests".into(),
        ["scripts", ..] => "scripts".into(),
        [top, _, ..] => (*top).to_string(),
        _ => "(root)".into(),
    }
}

pub(super) fn classify_module(name: &str) -> ModuleKind {
    let low = name.to_ascii_lowercase();
    if low.contains("authority") || low.contains("auth") || low.contains("policy") {
        ModuleKind::Authority
    } else if low.contains("panel") || low.contains("desktop") || low.contains("ui") {
        ModuleKind::Ui
    } else if low.contains("test") {
        ModuleKind::Tests
    } else if low.contains("book") || low.contains("doc") || low.contains("example") {
        ModuleKind::Docs
    } else if low.contains("core")
        || low.contains("backend")
        || low.contains("ritual")
        || low.contains("reagent")
        || low.starts_with("src")
    {
        ModuleKind::Core
    } else {
        ModuleKind::Other
    }
}

pub(super) fn module_ink(kind: ModuleKind) -> Ink {
    match kind {
        ModuleKind::Core => Ink::Ink,
        ModuleKind::Authority => Ink::Violet,
        ModuleKind::Ui => Ink::Apricot,
        ModuleKind::Tests => Ink::Dim,
        ModuleKind::Docs => Ink::Mute,
        ModuleKind::Other => Ink::Ink2,
    }
}
