use crate::boundary::{
    layout_rail_temporally_stable, BoundaryState, LodTier, RailLabel, RailSide,
};
use crate::color::{edge_hex, keycap_patina_colors, oklch_to_hex, PaletteHue};
use crate::graph_math::{
    condensation_dag_depths, fixed_length_particle, holten_bundle_points, spectrum, Spectrum,
};
use crate::scene::{Drawing, Font, Ink, Scene, SceneItem, Target};
use crate::space::{project, project_poly_target, project_target, Camera, OrbitCamera, LOOK_Y, PLAIN_Y};
use crate::voronoi::{seed_sites_hilbert, solve_voronoi_level, VoronoiCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::process::Command;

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

/// Directed dependency edges and weighted undirected edges between module ids.
pub(crate) type MapperEdges = (Vec<(usize, usize)>, Vec<(usize, usize, f32)>);

#[derive(Debug, Clone)]
pub struct RepoAtlas {
    pub name: String,
    pub path: String,
    pub frames: Vec<CommitFrame>,
    /// Static dependency edges `(from_module_name, to_module_name)` from the `[dependencies]`
    /// and `[build-dependencies]` tables of each Cargo.toml (target-specific tables included).
    /// These are crate-level edges; Scry does not resolve `use`/`mod` paths between files.
    pub static_deps: Vec<(String, String)>,
    /// Edges that exist only through `[dev-dependencies]`. Kept apart because Cargo allows a
    /// dev-dependency cycle and because they do not ship in the dependent crate.
    pub dev_deps: Vec<(String, String)>,
    /// Public symbols (`fn`, `struct`, `enum`) per relative file path for close-up Semantic LOD.
    pub file_symbols: HashMap<String, Vec<String>>,
    /// File pairs changed together in at least two commits of at most
    /// [`CO_CHANGE_MAX_COMMIT_FILES`] files, `(file_a, file_b, co_commits)` with `file_a <
    /// file_b`, heaviest first then by path, at most [`CO_CHANGE_MAX_PAIRS`] of them.
    pub file_co_changes: Vec<(String, String, u32)>,
    /// Deterministic Hilbert-seeded Power-Diagram Voronoi floor (zero reflow across all commits!).
    pub voronoi_cells: Vec<VoronoiCell>,
    /// Per-commit `(v₂, v₃)`, filled on first use; see [`RepoAtlas::spectrum_at`].
    pub(crate) spectra: std::sync::OnceLock<Vec<Spectrum>>,
}

impl RepoAtlas {
    /// Static dependencies as module-id pairs, and the weighted graph the Mapper Cloud embeds:
    /// static edges at 3.0 plus this commit's co-change couplings at `max(0.5, ln weight)`.
    pub(crate) fn mapper_edges(
        &self,
        commit: &CommitFrame,
    ) -> MapperEdges {
        let ids: HashMap<&str, usize> =
            commit.modules.iter().map(|m| (m.name.as_str(), m.id)).collect();
        let mut dep_edges = Vec::new();
        let mut weighted = Vec::new();
        for (from, to) in &self.static_deps {
            if let (Some(&u), Some(&v)) = (ids.get(from.as_str()), ids.get(to.as_str())) {
                dep_edges.push((u, v));
                weighted.push((u, v, 3.0));
            }
        }
        for c in &commit.couplings {
            weighted.push((c.a, c.b, (c.weight as f32).ln().max(0.5)));
        }
        (dep_edges, weighted)
    }

    /// `(v₂, v₃)` of the Mapper graph at a commit (index clamped to the last frame).
    ///
    /// Frames are solved once, oldest first, each sign-locked to the one before it and frame 0
    /// to a canonical anchor, so the spectral axes do not mirror while scrubbing the timeline.
    /// Computed from `static_deps` as they are at the first call.
    pub fn spectrum_at(&self, commit_idx: usize) -> Option<&Spectrum> {
        let all = self.spectra.get_or_init(|| {
            let mut out: Vec<Spectrum> = Vec::with_capacity(self.frames.len());
            for frame in &self.frames {
                let (_, weighted) = self.mapper_edges(frame);
                let n = frame.modules.len();
                let prev = out
                    .last()
                    .filter(|p| p.v2.vector.len() == n)
                    .map(|p| (p.v2.vector.as_slice(), p.v3.vector.as_slice()));
                out.push(spectrum(n, &weighted, prev));
            }
            out
        });
        all.get(commit_idx.min(all.len().checked_sub(1)?))
    }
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

/// Which modules a breaking change in `source_id` can reach (`Alt-Click` or `X` in `scry repo`).
/// Reverse reachability over crate-level Cargo edges plus co-change; measured at 1.5–39 µs for
/// 12–240 modules (`docs/pressure.md`).
#[derive(Debug, Clone, Default)]
pub struct RepoBlastReport {
    pub source_id: usize,
    /// Crates with a direct static `Cargo.toml` dependency on `source_id`.
    pub direct_static: HashSet<usize>,
    /// Crates depending on `source_id` transitively (e.g. through a facade like `crates/grep`).
    pub transitive_static: HashSet<usize>,
    /// Crates whose only path to `source_id` or to one of its static dependents is a
    /// `[dev-dependencies]` edge: their tests can break, their shipped code cannot.
    pub dev_dependents: HashSet<usize>,
    /// Crates with no static or dev dependency on `source_id` that changed in the same commits.
    pub cochange_ghosts: HashSet<usize>,
}

impl RepoBlastReport {
    pub fn contains(&self, id: usize) -> bool {
        id == self.source_id
            || self.direct_static.contains(&id)
            || self.transitive_static.contains(&id)
            || self.dev_dependents.contains(&id)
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
    for m in &commit.modules {
        name_to_id.insert(m.name.as_str(), m.id);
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
    // 2b. Dev-only dependents of the source or of anything it reaches.
    for (from, to) in &atlas.dev_deps {
        if let (Some(&u), Some(&v)) = (name_to_id.get(from.as_str()), name_to_id.get(to.as_str())) {
            static_pairs.insert((u.min(v), u.max(v)));
            let hit = v == source_id
                || rep.direct_static.contains(&v)
                || rep.transitive_static.contains(&v);
            if hit
                && u != source_id
                && !rep.direct_static.contains(&u)
                && !rep.transitive_static.contains(&u)
            {
                rep.dev_dependents.insert(u);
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
            let pair = (source_id.min(p), source_id.max(p));
            if !static_pairs.contains(&pair)
                && !rep.direct_static.contains(&p)
                && !rep.transitive_static.contains(&p)
                && !rep.dev_dependents.contains(&p)
                && commit.modules.get(p).is_some_and(|m| m.loc > 0)
            {
                rep.cochange_ghosts.insert(p);
            }
        }
    }
    rep
}

/// Commits touching more files than this (format passes, mass renames) add no file pairs.
pub const CO_CHANGE_MAX_COMMIT_FILES: usize = 40;
/// Upper bound on retained file pairs.
pub const CO_CHANGE_MAX_PAIRS: usize = 20_000;

/// One untouched file that history says tends to change with the touched ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoChangeOmen {
    pub file: String,
    /// Sum over touched files of the commits both changed in.
    pub score: u32,
    /// The touched files behind the score, heaviest first.
    pub drivers: Vec<(String, u32)>,
}

/// The one co-change ranking, shared by `scry query blast-radius` and `scry dom check-diff`.
///
/// For every file `u` outside `touched`, `score(u) = Σ_{t ∈ touched} co_commits(t, u)` over
/// pairs with `co_commits ≥ min_weight`. Order: score descending, then path ascending, so the
/// result is a function of the atlas alone. It is a raw co-occurrence count: no normalisation
/// for how often either file changes, and no static-import signal.
pub fn rank_co_changes(
    atlas: &RepoAtlas,
    touched: &HashSet<String>,
    min_weight: u32,
) -> Vec<CoChangeOmen> {
    let mut by_file: BTreeMap<&str, Vec<(&str, u32)>> = BTreeMap::new();
    for (a, b, w) in &atlas.file_co_changes {
        if *w < min_weight {
            continue;
        }
        match (touched.contains(a), touched.contains(b)) {
            (true, false) => by_file.entry(b).or_default().push((a, *w)),
            (false, true) => by_file.entry(a).or_default().push((b, *w)),
            _ => {}
        }
    }
    let mut out: Vec<CoChangeOmen> = by_file
        .into_iter()
        .map(|(file, mut drivers)| {
            drivers.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(y.0)));
            CoChangeOmen {
                file: file.to_string(),
                score: drivers.iter().map(|d| d.1).sum(),
                drivers: drivers.into_iter().map(|(f, w)| (f.to_string(), w)).collect(),
            }
        })
        .collect();
    out.sort_by(|x, y| y.score.cmp(&x.score).then_with(|| x.file.cmp(&y.file)));
    out
}

pub(crate) fn module_for_path(rel_path: &str) -> String {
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

fn classify_module(name: &str) -> ModuleKind {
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

fn module_ink(kind: ModuleKind) -> Ink {
    match kind {
        ModuleKind::Core => Ink::Ink,
        ModuleKind::Authority => Ink::Violet,
        ModuleKind::Ui => Ink::Apricot,
        ModuleKind::Tests => Ink::Dim,
        ModuleKind::Docs => Ink::Mute,
        ModuleKind::Other => Ink::Ink2,
    }
}

/// Parse git `--numstat -M` path specs:
/// - `old/path.rs => new/path.rs`
/// - `prefix/{old => new}/suffix.rs` (including empty side `{ => crates/x}/src/a.rs`)
/// - plain `path/to/file.rs`
fn parse_numstat_rename(raw: &str) -> (Option<String>, String) {
    if let (Some(lbrace), Some(rbrace)) = (raw.find('{'), raw.rfind('}')) {
        if lbrace < rbrace {
            let inside = &raw[lbrace + 1..rbrace];
            if let Some((old_mid, new_mid)) = inside.split_once(" => ") {
                let prefix = &raw[..lbrace];
                let suffix = &raw[rbrace + 1..];
                let join = |mid: &str| {
                    let s = format!("{prefix}{mid}{suffix}");
                    s.replace("//", "/").trim_start_matches('/').to_string()
                };
                return (Some(join(old_mid)), join(new_mid));
            }
        }
    }
    if let Some((old_p, new_p)) = raw.split_once(" => ") {
        return (Some(old_p.trim().to_string()), new_p.trim().to_string());
    }
    (None, raw.to_string())
}

/// Parse `git log --numstat -M --reverse --format="COMMIT|%h|%at|%s"` output into a 4D `RepoAtlas`.
pub fn parse_git_numstat(name: &str, path: &str, raw: &str) -> RepoAtlas {
    struct RawCommit {
        hash: String,
        timestamp: i64,
        subject: String,
        changes: Vec<(Option<String>, String, i64, i64)>,
    }

    let mut raw_commits: Vec<RawCommit> = Vec::new();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("COMMIT|") {
            let mut parts = rest.splitn(3, '|');
            let hash = parts.next().unwrap_or("").to_string();
            let timestamp = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let subject = parts.next().unwrap_or("").to_string();
            raw_commits.push(RawCommit {
                hash,
                timestamp,
                subject,
                changes: Vec::new(),
            });
        } else if let Some(cur) = raw_commits.last_mut() {
            let mut cols = line.split('\t');
            let (Some(a), Some(d), Some(file)) = (cols.next(), cols.next(), cols.next()) else {
                continue;
            };
            // Skip binary files (`-\t-\t...`).
            let (Ok(added), Ok(deleted)) = (a.parse::<i64>(), d.parse::<i64>()) else {
                continue;
            };
            let (old_opt, new_path) = parse_numstat_rename(file);
            // Skip lockfiles so LOC reflects real source/docs.
            if new_path.ends_with("Cargo.lock") || new_path.ends_with("package-lock.json") {
                continue;
            }
            cur.changes.push((old_opt, new_path, added, deleted));
        }
    }

    // Give every file one identity across renames, assigned in commit order, so pre-split churn
    // (e.g. `src/core/*` -> `crates/summonr-core/src/core/*`) folds into the final path. A path
    // name is only an alias while a file lives there: a file created later at a vacated path is
    // a new file, not more history for the one that moved away.
    {
        let mut live: HashMap<String, usize> = HashMap::new();
        let mut final_name: Vec<String> = Vec::new();
        let mut ids: Vec<Vec<usize>> = Vec::with_capacity(raw_commits.len());
        for c in &raw_commits {
            let mut row = Vec::with_capacity(c.changes.len());
            for (old_opt, new_path, _, _) in &c.changes {
                let moved = old_opt
                    .as_ref()
                    .filter(|old| *old != new_path)
                    .and_then(|old| live.remove(old));
                let id = moved.or_else(|| live.get(new_path).copied()).unwrap_or_else(|| {
                    final_name.push(String::new());
                    final_name.len() - 1
                });
                live.insert(new_path.clone(), id);
                final_name[id].clone_from(new_path);
                row.push(id);
            }
            ids.push(row);
        }
        for (c, row) in raw_commits.iter_mut().zip(ids) {
            for (change, id) in c.changes.iter_mut().zip(row) {
                change.1.clone_from(&final_name[id]);
            }
        }
    }
    let resolve_path = |p: &str| -> String { p.to_string() };

    // Assign stable IDs to every canonical module encountered across history.
    let mut mod_ids: BTreeMap<String, usize> = BTreeMap::new();
    for c in &raw_commits {
        for (_, file, _, _) in &c.changes {
            let canonical = resolve_path(file);
            let m = module_for_path(&canonical);
            if !mod_ids.contains_key(&m) {
                let id = mod_ids.len();
                mod_ids.insert(m, id);
            }
        }
    }
    let id_to_name: Vec<String> = {
        let mut v = vec![String::new(); mod_ids.len()];
        for (k, id) in &mod_ids {
            v[*id] = k.clone();
        }
        v
    };

    let mut file_loc: HashMap<String, i64> = HashMap::new();
    let mut mod_churn: Vec<u32> = vec![0; id_to_name.len()];
    let mut pair_weights: HashMap<(usize, usize), u32> = HashMap::new();
    let mut file_pair_weights: HashMap<(String, String), u32> = HashMap::new();
    let mut frames: Vec<CommitFrame> = Vec::with_capacity(raw_commits.len());

    for (idx, c) in raw_commits.into_iter().enumerate() {
        let mut commit_added = 0_i64;
        let mut commit_deleted = 0_i64;
        let mut mod_delta: HashMap<usize, i64> = HashMap::new();
        let mut touched_files: Vec<String> = Vec::new();

        for (_, file, added, deleted) in c.changes {
            let canonical = resolve_path(&file);
            commit_added += added;
            commit_deleted += deleted;
            let entry = file_loc.entry(canonical.clone()).or_insert(0);
            *entry = (*entry + added - deleted).max(0);
            let mid = mod_ids[&module_for_path(&canonical)];
            *mod_delta.entry(mid).or_insert(0) += added - deleted;
            touched_files.push(canonical);
        }
        touched_files.sort();
        touched_files.dedup();
        // Skip mega-commits (>40 files, e.g. repo-wide renames/format passes) for file-level co-change signal.
        if touched_files.len() <= CO_CHANGE_MAX_COMMIT_FILES {
            for i in 0..touched_files.len() {
                for j in (i + 1)..touched_files.len() {
                    let key = (touched_files[i].clone(), touched_files[j].clone());
                    *file_pair_weights.entry(key).or_insert(0) += 1;
                }
            }
        }

        let mut touched_ids: Vec<usize> = mod_delta.keys().copied().collect();
        touched_ids.sort_unstable();
        for &mid in &touched_ids {
            mod_churn[mid] = mod_churn[mid].saturating_add(1);
        }
        // Record co-change coupling between modules touched in the same commit.
        for i in 0..touched_ids.len() {
            for j in (i + 1)..touched_ids.len() {
                let key = (touched_ids[i], touched_ids[j]);
                *pair_weights.entry(key).or_insert(0) += 1;
            }
        }

        // Aggregate per-module LOC and top files at this point in time.
        let mut mod_files: Vec<Vec<(String, i64)>> = vec![Vec::new(); id_to_name.len()];
        let mut mod_loc: Vec<i64> = vec![0; id_to_name.len()];
        for (file, &loc) in &file_loc {
            if loc <= 0 {
                continue;
            }
            let mid = mod_ids[&module_for_path(file)];
            mod_loc[mid] += loc;
            mod_files[mid].push((file.clone(), loc));
        }

        let mut modules = Vec::with_capacity(id_to_name.len());
        let mut total_loc = 0_i64;
        for (mid, mname) in id_to_name.iter().enumerate() {
            let loc = mod_loc[mid];
            total_loc += loc;
            let mut top = std::mem::take(&mut mod_files[mid]);
            top.sort_by_key(|a| std::cmp::Reverse(a.1));
            let files = top.len() as u32;
            top.truncate(24);
            modules.push(ModuleSnapshot {
                id: mid,
                name: mname.clone(),
                kind: classify_module(mname),
                loc,
                files,
                churn: mod_churn[mid],
                delta_in_commit: mod_delta.get(&mid).copied().unwrap_or(0),
                touched: mod_delta.contains_key(&mid),
                top_files: top,
            });
        }

        let mut couplings: Vec<Coupling> = pair_weights
            .iter()
            .filter(|(_, &w)| w >= 2)
            .map(|(&(a, b), &weight)| Coupling { a, b, weight })
            .collect();
        couplings.sort_by_key(|x| std::cmp::Reverse(x.weight));
        couplings.truncate(24);

        frames.push(CommitFrame {
            index: idx,
            hash: c.hash,
            timestamp: c.timestamp,
            subject: c.subject,
            total_loc,
            added: commit_added,
            deleted: commit_deleted,
            modules,
            couplings,
        });
    }

    // Precompute deterministic Hilbert-seeded Power-Diagram Voronoi floor using each module's
    // peak LOC across history so scrubbing across commits has 0% layout reflow and deleted
    // modules remain visible in place as darkened disused lots.
    let mut peak_loc = vec![0.0_f64; id_to_name.len()];
    for f in &frames {
        for m in &f.modules {
            if m.id < peak_loc.len() {
                peak_loc[m.id] = peak_loc[m.id].max((m.loc.max(0) as f64).powf(0.82));
            }
        }
    }
    for w in &mut peak_loc {
        if *w < 12.0 {
            *w = 12.0;
        }
    }
    let floor_rect = [
        [-1300.0, -900.0],
        [1300.0, -900.0],
        [1300.0, 900.0],
        [-1300.0, 900.0],
    ];
    let mut sites = seed_sites_hilbert(&id_to_name, &peak_loc, &floor_rect);
    let voronoi_cells = solve_voronoi_level(&floor_rect, &mut sites);

    let mut file_co_changes: Vec<(String, String, u32)> = file_pair_weights
        .into_iter()
        .filter(|(_, w)| *w >= 2)
        .map(|((a, b), w)| (a, b, w))
        .collect();
    // The pairs come out of a hash map: without the path tie-break, which pairs survive the
    // cap (and so what `blast-radius` reports) changed from run to run.
    file_co_changes.sort_by(|x, y| y.2.cmp(&x.2).then_with(|| (&x.0, &x.1).cmp(&(&y.0, &y.1))));
    file_co_changes.truncate(CO_CHANGE_MAX_PAIRS);

    RepoAtlas {
        name: name.to_string(),
        path: path.to_string(),
        frames,
        static_deps: Vec::new(),
        dev_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes,
        voronoi_cells,
        spectra: Default::default(),
    }
}

fn scan_file_symbols(repo_path: &Path, latest: &CommitFrame) -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    for m in &latest.modules {
        for (rel, _) in m.top_files.iter().take(12) {
            if !rel.ends_with(".rs") {
                continue;
            }
            let full = repo_path.join(rel);
            let Ok(text) = std::fs::read_to_string(&full) else {
                continue;
            };
            let mut syms = Vec::new();
            for line in text.lines() {
                let t = line.trim();
                for prefix in ["pub fn ", "pub struct ", "pub enum ", "pub trait ", "fn "] {
                    if let Some(rest) = t.strip_prefix(prefix) {
                        let name = rest
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .next()
                            .unwrap_or("");
                        if !name.is_empty() && name != "new" && !syms.iter().any(|s| s == name) {
                            let tag = if prefix.contains("struct") {
                                format!("struct {name}")
                            } else if prefix.contains("enum") {
                                format!("enum {name}")
                            } else if prefix.contains("trait") {
                                format!("trait {name}")
                            } else {
                                format!("fn {name}()")
                            };
                            syms.push(tag);
                            break;
                        }
                    }
                }
                if syms.len() >= 5 {
                    break;
                }
            }
            if !syms.is_empty() {
                map.insert(rel.clone(), syms);
            }
        }
    }
    map
}

/// Scan `Cargo.toml` manifests in a workspace to extract real crate-to-crate dependency edges,
/// resolving both `[package] name = "..."` and relative `{ path = "../..." }` dependencies
/// as well as root `[[bin]] path = "crates/<dir>/..."` targets (e.g. `ripgrep`).
/// Which Cargo table a dependency was declared in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepKind {
    Normal,
    Build,
    Dev,
}

/// Classify a Cargo.toml table header. `[dependencies]`, `[target.'cfg(unix)'.dependencies]`
/// and `[dependencies.foo]` are `Normal` (the last also names the dependency);
/// `[workspace.dependencies]` only declares versions and is not a dependency of any crate.
pub fn dep_section(header: &str) -> Option<(DepKind, Option<&str>)> {
    let inner = header.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.starts_with("workspace.") {
        return None;
    }
    let targeted = inner.starts_with("target.");
    for (token, kind) in [
        ("dev-dependencies", DepKind::Dev),
        ("build-dependencies", DepKind::Build),
        ("dependencies", DepKind::Normal),
    ] {
        let rest = if targeted {
            let dotted = format!(".{token}");
            match inner.rfind(&dotted) {
                // `.dependencies` also ends `.dev-dependencies`; the loop order settles that.
                Some(at) => &inner[at + 1..],
                None => continue,
            }
        } else {
            inner
        };
        if rest == token {
            return Some((kind, None));
        }
        if let Some(name) = rest.strip_prefix(token).and_then(|r| r.strip_prefix('.')) {
            return Some((kind, Some(name.trim().trim_matches(|c| c == '"' || c == '\''))));
        }
    }
    None
}

/// Crate-level dependency edges read from the workspace's manifests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CargoDeps {
    /// `[dependencies]` and `[build-dependencies]`.
    pub normal: Vec<(String, String)>,
    /// `[dev-dependencies]` edges not already in `normal`.
    pub dev: Vec<(String, String)>,
}

/// Manifests Scry knows how to find: the root, member crates directly under it, and
/// `crates/*` and `panels/*`. Returns `(module key, manifest path)`, sorted.
pub(crate) fn cargo_manifests(repo_path: &Path) -> Vec<(String, std::path::PathBuf)> {
    let mut manifests: Vec<(String, std::path::PathBuf)> = Vec::new();
    let root_toml = repo_path.join("Cargo.toml");
    if root_toml.is_file() {
        let mut root_owner = "src".to_string();
        if let Ok(text) = std::fs::read_to_string(&root_toml) {
            let mut in_bin = false;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("[[bin]]") {
                    in_bin = true;
                } else if t.starts_with('[') {
                    in_bin = false;
                } else if in_bin && t.starts_with("path") && t.contains('=') {
                    if let Some(val) = extract_quoted_value(t) {
                        let m = module_for_path(val);
                        if m != "(root)" {
                            root_owner = m;
                            break;
                        }
                    }
                }
            }
        }
        manifests.push((root_owner, root_toml));
    }
    // Workspaces such as Scry also place member crates at the root.
    if let Ok(entries) = std::fs::read_dir(repo_path) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if dir.join("Cargo.toml").is_file() && !dir.is_symlink() {
                let key = entry.file_name().to_string_lossy().into_owned();
                manifests.push((key, dir.join("Cargo.toml")));
            }
        }
    }
    for parent in ["crates", "panels"] {
        let dir = repo_path.join(parent);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let toml = entry.path().join("Cargo.toml");
                if toml.is_file() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    manifests.push((format!("{parent}/{name}"), toml));
                }
            }
        }
    }
    manifests.sort();
    manifests.dedup();
    manifests
}

/// Read crate-level dependency edges with a line scanner (no TOML parser): inline
/// `name = …` entries and `[dependencies.name]` tables, resolved by `path = "…"` when present
/// and otherwise by package or directory name. Multi-line inline tables are not understood.
pub fn discover_cargo_deps(repo_path: &Path) -> CargoDeps {
    let manifests = cargo_manifests(repo_path);

    // Build lookup from crate package name (both dir name and `[package] name = "..."`) -> module key.
    let mut pkg_to_mod: HashMap<String, String> = HashMap::new();
    for (mod_key, toml_path) in &manifests {
        if let Some(pkg) = mod_key.rsplit('/').next() {
            pkg_to_mod.insert(pkg.to_string(), mod_key.clone());
        }
        if let Ok(text) = std::fs::read_to_string(toml_path) {
            let mut in_pkg = false;
            for line in text.lines() {
                let t = line.trim();
                if t == "[package]" {
                    in_pkg = true;
                } else if t.starts_with('[') {
                    in_pkg = false;
                } else if in_pkg && t.starts_with("name") && t.contains('=') {
                    if let Some(pkg_name) = extract_quoted_value(t) {
                        pkg_to_mod.insert(pkg_name.to_string(), mod_key.clone());
                    }
                    break;
                }
            }
        }
    }

    let canon_root = repo_path.canonicalize().ok();
    let mut deps = CargoDeps::default();
    for (from_mod, toml_path) in &manifests {
        let Ok(text) = std::fs::read_to_string(toml_path) else {
            continue;
        };
        let toml_dir = toml_path.parent().unwrap_or(repo_path);
        let by_path = |rel: &str| -> Option<String> {
            let target = toml_dir.join(rel).canonicalize().ok()?;
            let stripped = target.strip_prefix(canon_root.as_ref()?).ok()?;
            let s = stripped.to_string_lossy().replace('\\', "/");
            Some(module_for_path(&format!("{s}/lib.rs"))).filter(|m| m != "(root)")
        };
        let mut found: Vec<(DepKind, String)> = Vec::new();
        // `Some((kind, in_named_table))` while inside a dependency table.
        let mut section: Option<(DepKind, bool)> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') {
                let parsed = dep_section(trimmed);
                section = parsed.map(|(kind, name)| (kind, name.is_some()));
                if let Some((kind, Some(name))) = parsed {
                    if let Some(m) = pkg_to_mod.get(name) {
                        found.push((kind, m.clone()));
                    }
                }
                continue;
            }
            let Some((kind, named_table)) = section else {
                continue;
            };
            let Some((key, value)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim().trim_matches('"');
            if named_table {
                // Attribute lines of `[dependencies.name]`.
                let target = match key {
                    "path" => extract_quoted_value(trimmed).and_then(by_path),
                    "package" => extract_quoted_value(trimmed).and_then(|p| pkg_to_mod.get(p).cloned()),
                    _ => None,
                };
                found.extend(target.map(|m| (kind, m)));
                continue;
            }
            let dep_key = key.split('.').next().unwrap_or(key);
            let attr = |name: &str| {
                value.match_indices(name).find_map(|(at, _)| {
                    let before = value[..at].trim_end();
                    let boundary = before.ends_with('{') || before.ends_with(',');
                    let after = value[at + name.len()..].trim_start();
                    (boundary && after.starts_with('=')).then(|| extract_quoted_value(after)).flatten()
                })
            };
            let target = attr("path")
                .and_then(by_path)
                .or_else(|| attr("package").and_then(|p| pkg_to_mod.get(p).cloned()))
                .or_else(|| pkg_to_mod.get(dep_key).cloned());
            found.extend(target.map(|m| (kind, m)));
        }
        for (kind, target) in &found {
            let edge = (from_mod.clone(), target.clone());
            if target != from_mod && *kind != DepKind::Dev && !deps.normal.contains(&edge) {
                deps.normal.push(edge);
            }
        }
        for (kind, target) in found {
            let edge = (from_mod.clone(), target);
            if edge.1 != *from_mod
                && kind == DepKind::Dev
                && !deps.normal.contains(&edge)
                && !deps.dev.contains(&edge)
            {
                deps.dev.push(edge);
            }
        }
    }
    deps
}

fn extract_quoted_value(s: &str) -> Option<&str> {
    let (_, rhs) = s.split_once('=')?;
    let q1 = rhs.find('"')?;
    let rest = &rhs[q1 + 1..];
    let q2 = rest.find('"')?;
    Some(&rest[..q2])
}

/// Index a real local Git repository into a 4D `RepoAtlas` (last `max_commits` commits).
pub fn index_git_repo(repo_path: &Path, max_commits: usize) -> Result<RepoAtlas, String> {
    let limit = format!("-n{}", max_commits.max(1));
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args([
            // Without this git C-quotes non-ASCII paths (`"caf\303\251.rs"`), which then match
            // neither the working tree nor `ls-tree`.
            "-c",
            "core.quotePath=false",
            "log",
            &limit,
            "--numstat",
            "-M",
            "--reverse",
            "--format=COMMIT|%h|%at|%s",
        ])
        .output()
        .map_err(|e| format!("failed to run git log: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git log exited with {}", out.status)
        } else {
            err
        });
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let name = repo_path
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| repo_path.display().to_string());
    let mut atlas = parse_git_numstat(&name, &repo_path.display().to_string(), &raw);
    if atlas.frames.is_empty() {
        return Err("no commits found in repository".into());
    }
    let deps = discover_cargo_deps(repo_path);
    atlas.static_deps = deps.normal;
    atlas.dev_deps = deps.dev;
    // Hard invariant: only files present in HEAD may contribute to the latest frame's
    // active `top_modules` / `top_files`. Deleted paths belong strictly in `extinct_lots`.
    if let Ok(ls_out) = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["-c", "core.quotePath=false", "ls-tree", "-r", "--name-only", "HEAD"])
        .output()
    {
        if ls_out.status.success() {
            let head_files: HashSet<String> = String::from_utf8_lossy(&ls_out.stdout)
                .lines()
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            if let Some(latest) = atlas.frames.last_mut() {
                let mut total_loc = 0_i64;
                for m in &mut latest.modules {
                    m.top_files.retain(|(p, _)| head_files.contains(p));
                    // Recompute actual HEAD LOC/file count for modules present in HEAD.
                    let head_mod_files: Vec<(String, i64)> = head_files
                        .iter()
                        .filter(|p| module_for_path(p) == m.name)
                        .filter(|p| !p.ends_with("Cargo.lock") && !p.ends_with("package-lock.json"))
                        .filter_map(|p| {
                            let bytes = std::fs::read(repo_path.join(p)).ok()?;
                            if bytes.contains(&0) {
                                return None;
                            }
                            let lines = bytes.iter().filter(|&&b| b == b'\n').count() as i64;
                            Some((p.clone(), lines.max(1)))
                        })
                        .collect();
                    if head_mod_files.is_empty() {
                        m.loc = 0;
                        m.files = 0;
                        m.top_files.clear();
                    } else {
                        let mut sorted = head_mod_files;
                        sorted.sort_by_key(|a| std::cmp::Reverse(a.1));
                        m.files = sorted.len() as u32;
                        m.loc = sorted.iter().map(|(_, l)| *l).sum();
                        sorted.truncate(24);
                        m.top_files = sorted;
                    }
                    total_loc += m.loc;
                }
                latest.total_loc = total_loc;
            }
            atlas
                .file_co_changes
                .retain(|(a, b, _)| head_files.contains(a) && head_files.contains(b));
        }
    }
    if let Some(latest) = atlas.frames.last() {
        atlas.file_symbols = scan_file_symbols(repo_path, latest);
    }
    Ok(atlas)
}

/// Architectural layer (0 = horizon/docs/tests, 1 = foundations, 2 = core & authority, 3 = clients/UI).
fn architectural_layer(name: &str, kind: ModuleKind) -> usize {
    let low = name.to_ascii_lowercase();
    if low.contains("panel")
        || low.contains("desktop")
        || low == "src"
        || low.starts_with("src/cli")
    {
        3
    } else if low.contains("core") || low.contains("authority") {
        2
    } else if low.contains("backend")
        || low.contains("reagent")
        || low.contains("ritual")
        || low.contains("proto")
        || kind == ModuleKind::Core
    {
        1
    } else {
        0
    }
}

/// 3D/4D Astronomical Star Map & Constellation layout for a `RepoAtlas`.
///
/// - **Vertical axis (Y):** Architectural layer (Clients -> Core & Authority -> Foundations -> Docs/Tests).
/// - **Magnitude (size & brightness):** Real LOC (`✦` 1st-mag beacons, `✧` 2nd-mag, `·` 3rd-mag dust).
/// - **Constellation lines:** Sparse backbone tracing each module's main files into a clean figure.
/// - **Dependency sightlines:** Real `Cargo.toml` crate dependencies between constellations.
pub fn layout_repo_atlas(atlas: &RepoAtlas, camera: &Camera, frame: &RepoFrame) -> Scene {
    let mut items = Vec::new();
    let Some(commit) = atlas
        .frames
        .get(frame.commit_idx.min(atlas.frames.len().saturating_sub(1)))
    else {
        return Scene::default();
    };

    // 0. Delicate engraved celestial graticule (ecliptic ring + 2 faint horizon bands).
    let graticule_alpha = if frame.scan.is_some() { 0.08 } else { 0.22 };
    let mut graticule = Vec::new();
    for &(r, y_off) in &[(1320.0_f32, PLAIN_Y + 40.0), (1180.0, LOOK_Y)] {
        let segs = 64;
        let mut pts = Vec::with_capacity(segs + 1);
        for i in 0..=segs {
            let a = (i as f32 / segs as f32) * std::f32::consts::TAU;
            let p = project(camera, [r * a.cos(), y_off, r * a.sin()], frame.w, frame.h);
            pts.push([p.x, p.y]);
        }
        graticule.push(Drawing::Path {
            points: pts,
            ink: Ink::Rule,
            alpha: 0.7,
            width: 0.85,
            dash: Some([3.0, 6.0]),
        });
    }
    // Subtle left-margin layer markers so architectural height is readable in 1 second.
    let layer_ys = [
        (PLAIN_Y + 130.0, "HORIZON · DOCS & TESTS"),
        (LOOK_Y - 210.0, "FOUNDATIONS"),
        (LOOK_Y + 110.0, "CORE & AUTHORITY"),
        (LOOK_Y + 410.0, "CLIENTS & UI"),
    ];
    for &(ly, label) in &layer_ys {
        let p = project(camera, [-1260.0, ly, 0.0], frame.w, frame.h);
        graticule.push(Drawing::Text {
            at: [p.x, p.y],
            text: label.into(),
            ink: Ink::Faint,
            font: Font::SmallCaps,
            size: 10.0,
            centered: false,
        });
    }
    items.push(SceneItem {
        target: None,
        depth: 10_000.0,
        alpha: graticule_alpha,
        centre: [frame.w * 0.5, frame.h * 0.5],
        hit_radius: 0.0,
        drawings: graticule,
    });

    let max_churn = commit.modules.iter().map(|m| m.churn).max().unwrap_or(1).max(1);

    // 1. Group modules into their real architectural layers and spread them cleanly across each band.
    let mut layers: [Vec<usize>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for m in &commit.modules {
        let l = architectural_layer(&m.name, m.kind);
        layers[l].push(m.id);
    }

    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    let mut name_to_id: HashMap<String, usize> = HashMap::new();
    for m in &commit.modules {
        name_to_id.insert(m.name.clone(), m.id);
    }

    for (layer_idx, mod_ids) in layers.iter().enumerate() {
        let base_y = layer_ys[layer_idx].0;
        let count = mod_ids.len().max(1);
        for (i, &mid) in mod_ids.iter().enumerate() {
            let m = &commit.modules[mid];
            let frac = if count == 1 {
                0.5
            } else {
                i as f32 / (count - 1) as f32
            };
            // Gentle curved arc in X-Z so every constellation has clear sightlines & depth parallax.
            let x = (frac - 0.5) * 1850.0;
            let z = ((frac - 0.5).powi(2) - 0.12) * 1200.0
                + if layer_idx % 2 == 0 { -180.0 } else { 180.0 };
            let y = if m.loc <= 0 {
                PLAIN_Y + 35.0
            } else {
                base_y + ((m.churn as f32 / max_churn as f32) - 0.5) * 70.0
            };
            positions.insert(mid, [x, y, z]);
        }
    }

    // 2. Real static dependency sightlines from Cargo.toml (curved arcs between constellations).
    for (from_name, to_name) in &atlas.static_deps {
        let (Some(&a_id), Some(&b_id)) = (name_to_id.get(from_name), name_to_id.get(to_name)) else {
            continue;
        };
        let (Some(&pa), Some(&pb)) = (positions.get(&a_id), positions.get(&b_id)) else {
            continue;
        };
        let ma = &commit.modules[a_id];
        let mb = &commit.modules[b_id];
        if ma.loc <= 0 || mb.loc <= 0 {
            continue;
        }
        let active = ma.touched || mb.touched;
        let ctrl = [
            (pa[0] + pb[0]) * 0.5,
            (pa[1] + pb[1]) * 0.5 + 75.0,
            (pa[2] + pb[2]) * 0.5 - 120.0,
        ];
        let steps = 10;
        let mut pts = Vec::with_capacity(steps + 1);
        let mut dsum = 0.0;
        for i in 0..=steps {
            let s = i as f32 / steps as f32;
            let inv = 1.0 - s;
            let p = [
                inv * inv * pa[0] + 2.0 * inv * s * ctrl[0] + s * s * pb[0],
                inv * inv * pa[1] + 2.0 * inv * s * ctrl[1] + s * s * pb[1],
                inv * inv * pa[2] + 2.0 * inv * s * ctrl[2] + s * s * pb[2],
            ];
            let proj = project(camera, p, frame.w, frame.h);
            pts.push([proj.x, proj.y]);
            dsum += proj.depth;
        }
        let alpha = if frame.scan.is_some() {
            if active { 0.88 } else { 0.08 }
        } else if active {
            0.78
        } else {
            0.28
        };
        items.push(SceneItem {
            target: None,
            depth: dsum / (steps + 1) as f32,
            alpha,
            centre: pts[pts.len() / 2],
            hit_radius: 0.0,
            drawings: vec![Drawing::Path {
                points: pts,
                ink: if active { Ink::ApricotBright } else { Ink::Violet },
                alpha: 0.85,
                width: if active { 1.6 } else { 1.0 },
                dash: if active { None } else { Some([4.0, 5.0]) },
            }],
        });
    }

    // 3. Draw each module as a clean Astronomical Constellation of its real files!
    let golden_angle = 2.399_963_2_f32;
    for m in &commit.modules {
        let pos = positions[&m.id];
        let proj = project(camera, pos, frame.w, frame.h);
        let is_hot = m.touched || (m.churn as f32 / max_churn as f32) > 0.60;
        let alpha = if frame.scan.is_some() {
            if is_hot { 1.0 } else { 0.14 }
        } else if m.loc <= 0 {
            0.24
        } else {
            0.96
        };

        let spectral = if m.loc <= 0 {
            Ink::Faint
        } else if m.touched {
            if m.delta_in_commit < 0 {
                Ink::Rubric
            } else {
                Ink::ApricotBright
            }
        } else {
            module_ink(m.kind)
        };

        // 3a. Constellation star field (sparse backbone through top 6 stars + faint dust for rest).
        if m.loc > 0 && !m.top_files.is_empty() {
            let mut star_pts: Vec<[f32; 2]> = Vec::new();
            let mut star_drawings: Vec<Drawing> = Vec::new();
            let mut dsum = proj.depth;
            let mut dcount = 1.0_f32;

            for (fi, &(_, floc)) in m.top_files.iter().take(12).enumerate() {
                let a = fi as f32 * golden_angle + (m.id as f32) * 0.7;
                let r = 52.0 + (fi as f32).sqrt() * 58.0;
                let elev = ((fi as f32 * 1.3).sin()) * 65.0;
                let sp = [
                    pos[0] + r * a.cos(),
                    pos[1] + elev,
                    pos[2] + r * a.sin(),
                ];
                let sp2 = project(camera, sp, frame.w, frame.h);
                dsum += sp2.depth;
                dcount += 1.0;

                if fi < 6 {
                    star_pts.push([sp2.x, sp2.y]);
                }

                // Magnitude hierarchy: 1st-mag `✦`, 2nd-mag `✧`, 3rd-mag `·` dust.
                if floc >= 1800 {
                    star_drawings.push(Drawing::Dot {
                        at: [sp2.x, sp2.y],
                        radius: 6.5,
                        ink: Ink::VioletDeep,
                    });
                    star_drawings.push(Drawing::Text {
                        at: [sp2.x, sp2.y + 5.0],
                        text: "✦".into(),
                        ink: spectral,
                        font: Font::Mono,
                        size: 13.0,
                        centered: true,
                    });
                } else if floc >= 450 {
                    star_drawings.push(Drawing::Text {
                        at: [sp2.x, sp2.y + 4.0],
                        text: "✧".into(),
                        ink: spectral,
                        font: Font::Mono,
                        size: 10.0,
                        centered: true,
                    });
                } else {
                    star_drawings.push(Drawing::Dot {
                        at: [sp2.x, sp2.y],
                        radius: 1.4,
                        ink: Ink::Dim,
                    });
                }
            }

            // Sparse constellation backbone connecting the alpha hub through the top stars.
            if !star_pts.is_empty() {
                let mut backbone = Vec::with_capacity(star_pts.len() + 1);
                backbone.push([proj.x, proj.y]);
                backbone.extend(star_pts);
                star_drawings.insert(
                    0,
                    Drawing::Path {
                        points: backbone,
                        ink: if m.touched { spectral } else { Ink::Rule },
                        alpha: if m.touched { 0.65 } else { 0.55 },
                        width: 0.9,
                        dash: None,
                    },
                );
            }

            items.push(SceneItem {
                target: None,
                depth: dsum / dcount,
                alpha: alpha * 0.85,
                centre: [proj.x, proj.y],
                hit_radius: 0.0,
                drawings: star_drawings,
            });
        }

        // 3b. Alpha Star (constellation anchor) with crisp small-caps constellation name.
        let mag_r = if m.loc <= 0 {
            4.0
        } else {
            (5.5 + (m.loc as f32).max(1.0).ln() * 1.4).clamp(6.0, 17.0)
        };
        let pulse = if m.touched && !frame.reduced_motion {
            4.5 * (frame.t * 3.0).sin().abs()
        } else {
            0.0
        };
        let mut drawings = vec![
            Drawing::Dot {
                at: [proj.x, proj.y],
                radius: mag_r + 5.0 + pulse,
                ink: if m.touched {
                    if m.delta_in_commit < 0 {
                        Ink::Rubric
                    } else {
                        Ink::Apricot
                    }
                } else {
                    Ink::VioletDeep
                },
            },
            Drawing::Text {
                at: [proj.x, proj.y + 7.0],
                text: if m.loc <= 0 { "·" } else { "✦" }.into(),
                ink: spectral,
                font: Font::Mono,
                size: (mag_r * 1.45).clamp(13.0, 24.0),
                centered: true,
            },
        ];

        let short_name = m.name.rsplit('/').next().unwrap_or(&m.name);
        let label = if m.loc <= 0 {
            format!("{short_name} (extinct)")
        } else if m.loc >= 1000 {
            format!("{short_name} · {:.1}k", m.loc as f32 / 1000.0)
        } else {
            format!("{short_name} · {}", m.loc)
        };
        drawings.push(Drawing::Text {
            at: [proj.x, proj.y - mag_r - 10.0],
            text: label,
            ink: if m.touched { Ink::Ink } else { Ink::Ink2 },
            font: Font::SmallCaps,
            size: 13.0,
            centered: true,
        });

        if m.touched && m.delta_in_commit != 0 {
            drawings.push(Drawing::Text {
                at: [proj.x, proj.y + mag_r + 16.0],
                text: format!("{:+}", m.delta_in_commit),
                ink: if m.delta_in_commit < 0 {
                    Ink::Rubric
                } else {
                    Ink::ApricotBright
                },
                font: Font::Mono,
                size: 11.0,
                centered: true,
            });
        }

        items.push(SceneItem {
            target: Some(Target::Node(m.id)),
            depth: proj.depth,
            alpha,
            centre: [proj.x, proj.y],
            hit_radius: (mag_r + 10.0).max(22.0),
            drawings,
        });
    }

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    Scene { items }
}

fn module_palette_hue(name: &str, kind: ModuleKind) -> PaletteHue {
    let low = name.to_ascii_lowercase();
    if low.contains("authority") || low.contains("auth") {
        PaletteHue::Authority
    } else if low.contains("panel") || low.contains("desktop") || low == "src" || low.starts_with("src/cli") {
        PaletteHue::Mutating
    } else if low.contains("proto") || low.contains("ritual") || low.contains("backend") {
        PaletteHue::Foundations
    } else if low.contains("reagent") {
        PaletteHue::External
    } else if low.contains("test") {
        PaletteHue::Verified
    } else if kind == ModuleKind::Core {
        PaletteHue::Core
    } else {
        PaletteHue::Neutral
    }
}

fn module_texton(kind: ModuleKind) -> &'static str {
    match kind {
        ModuleKind::Core => "■",
        ModuleKind::Authority => "◆",
        ModuleKind::Ui => "▲",
        ModuleKind::Tests => "✚",
        ModuleKind::Docs => "○",
        ModuleKind::Other => "●",
    }
}

/// `scry` v2 Research-Grounded 3D/4D Repository Layout:
/// - **X:** Normalized Graph Laplacian Fiedler vector (`v2`, TF-IDF hub damped).
/// - **Y:** Condensation DAG topological depth (Tarjan SCC, `0.0` leaves -> `1.0` clients).
/// - **Dim 4 + 5:** 6 isoluminant OKLCH hues + dual-polarity opaque Lit-Keycap freshness patina.
/// - **Dim 6 + 7:** Damped screen-space Stevens-corrected (`N=0.70`) keycaps + Julesz textons.
/// - **Dim 8 + 9:** Holten-style bundles drawn as Bézier curves (`beta = 0.85 -> 0.25`) + fixed-length laminar particles.
/// - **3-tier semantic LOD** ([`LodTier`]): glyph only below an 18 px badge radius; a name
///   caption from 18 px (kept down to 15 px once shown) for modules without a rail label;
///   files and symbols for the focused module or the nearest one inside camera depth 820
///   (kept out to 900).
pub fn layout_repo_fly(
    atlas: &RepoAtlas,
    camera: &OrbitCamera,
    frame: &RepoFlyFrame,
    boundary: &mut BoundaryState,
) -> (Scene, HashMap<usize, [f32; 3]>) {
    let mut items = Vec::new();
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    let Some(commit) = atlas
        .frames
        .get(frame.commit_idx.min(atlas.frames.len().saturating_sub(1)))
    else {
        return (Scene::default(), positions);
    };
    let n = commit.modules.len();
    if n == 0 {
        return (Scene::default(), positions);
    }

    // 0. Subtle ground reference grid at `PLAIN_Y` (cuts 3D disorientation on 2D monitors).
    let mut grid_drawings = Vec::new();
    let step = 450.0_f32;
    let extent = 1800.0_f32;
    let mut g = -extent;
    while g <= extent {
        let mut pts_x = Vec::new();
        let mut pts_z = Vec::new();
        let mut k = -extent;
        while k <= extent {
            if let Some(p) = project_target(camera, [g, PLAIN_Y, k], frame.w, frame.h) {
                pts_x.push([p.x, p.y]);
            }
            if let Some(p) = project_target(camera, [k, PLAIN_Y, g], frame.w, frame.h) {
                pts_z.push([p.x, p.y]);
            }
            k += step;
        }
        if pts_x.len() >= 2 {
            grid_drawings.push(Drawing::Path {
                points: pts_x,
                ink: Ink::Rule,
                alpha: 0.35,
                width: 0.85,
                dash: None,
            });
        }
        if pts_z.len() >= 2 {
            grid_drawings.push(Drawing::Path {
                points: pts_z,
                ink: Ink::Rule,
                alpha: 0.35,
                width: 0.85,
                dash: None,
            });
        }
        g += step;
    }
    items.push(SceneItem {
        target: None,
        depth: 50_000.0,
        alpha: if frame.scan.is_some() { 0.08 } else { 0.24 },
        centre: [frame.w * 0.5, frame.h * 0.85],
        hit_radius: 0.0,
        drawings: grid_drawings,
    });

    // 1. Compute real Tarjan Condensation-DAG depths (Y) and Fiedler vector (X).
    let (dep_edges, _) = atlas.mapper_edges(commit);

    let dag_y = condensation_dag_depths(n, &dep_edges);
    let blast_rep = frame
        .blast_source
        .map(|src| compute_repo_blast_radius(atlas, frame.commit_idx, src));
    let zeros = vec![0.0; n];
    let (fiedler_x, spectral_z) = atlas
        .spectrum_at(frame.commit_idx)
        .filter(|sp| sp.v2.vector.len() == n)
        .map_or((&zeros, &zeros), |sp| (&sp.v2.vector, &sp.v3.vector));
    let morph = frame.morph.clamp(0.0, 1.0);

    // True 3D Spectral Constellation: X = Fiedler v2, Y = DAG Depth, Z = Spectral v3,
    // smoothly morphing up off the Voronoi floor (`morph: 0.0 -> 1.0`) when pressing `M`!
    for m in &commit.modules {
        let fx = fiedler_x[m.id];
        let fz = spectral_z[m.id];
        let dy = dag_y[m.id];
        // Use architectural fallback if a module has zero static Cargo edges (e.g. `book`, `examples`).
        let y_norm = if dep_edges.iter().any(|&(u, v)| u == m.id || v == m.id) {
            0.22 + dy * 0.78
        } else {
            architectural_layer(&m.name, m.kind) as f32 * 0.25
        };
        let cx_cloud = fx * 1250.0 + ((m.id as f32 * 1.618).sin()) * 90.0;
        let cy_cloud = if m.loc <= 0 {
            PLAIN_Y + 30.0
        } else {
            (PLAIN_Y + 210.0) + y_norm * 920.0
        };
        let cz_cloud = fz * 680.0 + ((m.id as f32 * 2.399).cos()) * 90.0;
        let (x, y, z) = if morph < 0.999 && m.id < atlas.voronoi_cells.len() {
            let vc = &atlas.voronoi_cells[m.id];
            let vx = vc.centroid[0] as f32;
            let vy = PLAIN_Y + 60.0;
            let vz = vc.centroid[1] as f32;
            (
                vx + (cx_cloud - vx) * morph,
                vy + (cy_cloud - vy) * morph,
                vz + (cz_cloud - vz) * morph,
            )
        } else {
            (cx_cloud, cy_cloud, cz_cloud)
        };
        positions.insert(m.id, [x, y, z]);
    }

    // 1b. Deterministic 12-iteration `(X, Z)` minimum-distance repulsion pass (preserving
    //     exact `Y = DAG Depth`!) so identical-depth leaf crates under a facade open cleanly.
    let ids: Vec<usize> = commit.modules.iter().map(|m| m.id).collect();
    let min_sep = 260.0_f32;
    for _ in 0..12 {
        let mut disp: HashMap<usize, [f32; 2]> = HashMap::new();
        for a_i in 0..ids.len() {
            for b_i in (a_i + 1)..ids.len() {
                let u = ids[a_i];
                let v = ids[b_i];
                let pa = positions[&u];
                let pb = positions[&v];
                if (pa[1] - pb[1]).abs() > 140.0 {
                    continue;
                }
                let dx = pa[0] - pb[0];
                let dz = pa[2] - pb[2];
                let d = dx.hypot(dz).max(1.0);
                if d < min_sep {
                    let push = (min_sep - d) * 0.35;
                    let ux = dx / d;
                    let uz = dz / d;
                    let eu = disp.entry(u).or_insert([0.0, 0.0]);
                    eu[0] += ux * push;
                    eu[1] += uz * push;
                    let ev = disp.entry(v).or_insert([0.0, 0.0]);
                    ev[0] -= ux * push;
                    ev[1] -= uz * push;
                }
            }
        }
        for (id, [dx, dz]) in disp {
            if let Some(p) = positions.get_mut(&id) {
                p[0] += dx;
                p[2] += dz;
            }
        }
    }

    // Compute per-module freshness patina `p in [0, 1]` from how recently it was touched in 4D history.
    let mut last_touched: Vec<Option<usize>> = vec![None; n];
    let window_start = frame.commit_idx.saturating_sub(24);
    for (ci, f) in atlas
        .frames
        .iter()
        .enumerate()
        .take(frame.commit_idx + 1)
        .skip(window_start)
    {
        for m in &f.modules {
            if m.touched && m.id < n {
                last_touched[m.id] = Some(ci);
            }
        }
    }
    let patina_of = |id: usize| -> f32 {
        match last_touched[id] {
            Some(ci) => {
                let age = frame.commit_idx.saturating_sub(ci) as f32;
                (1.0 - age / 24.0).clamp(0.08, 1.0)
            }
            None => 0.06,
        }
    };

    // 2. Holten-style dependency bundles, Bézier (`beta = 0.85` macro, `0.25` when focused)
    //    + Fixed-Length Laminar Flow Particles (paused when camera is moving!).
    let hub_centroid = [0.0, LOOK_Y + 80.0, 0.0];
    for &(u, v) in &dep_edges {
        let (Some(&pa), Some(&pb)) = (positions.get(&u), positions.get(&v)) else {
            continue;
        };
        let ma = &commit.modules[u];
        let mb = &commit.modules[v];
        if ma.loc <= 0 || mb.loc <= 0 {
            continue;
        }
        let is_focused = frame.focused == Some(u) || frame.focused == Some(v);
        let active = ma.touched || mb.touched || is_focused;
        let beta = if is_focused { 0.25 } else { 0.82 };
        let ctrl = [
            pa,
            [
                (pa[0] + hub_centroid[0]) * 0.5,
                (pa[1] + hub_centroid[1]) * 0.5 + 80.0,
                (pa[2] + hub_centroid[2]) * 0.5,
            ],
            [
                (pb[0] + hub_centroid[0]) * 0.5,
                (pb[1] + hub_centroid[1]) * 0.5 + 80.0,
                (pb[2] + hub_centroid[2]) * 0.5,
            ],
            pb,
        ];
        let curve3d = holten_bundle_points(&ctrl, beta, 14);
        let mut pts2d = Vec::new();
        let mut dsum = 0.0;
        for p in curve3d {
            if let Some(proj) = project_target(camera, p, frame.w, frame.h) {
                pts2d.push([proj.x, proj.y]);
                dsum += proj.depth;
            }
        }
        if pts2d.len() < 2 {
            continue;
        }
        let hue = module_palette_hue(&ma.name, ma.kind);
        let blast_hit = blast_rep
            .as_ref()
            .is_some_and(|br| br.contains(u) && br.contains(v));
        let hex = if blast_hit {
            0xf2a65a
        } else {
            edge_hex(hue)
        };
        let alpha = if blast_rep.is_some() {
            if blast_hit { 0.96 } else { 0.08 }
        } else if frame.scan.is_some() {
            if active { 0.90 } else { 0.08 }
        } else if active {
            0.85
        } else {
            0.30
        };
        let width = if is_focused {
            2.2
        } else if active {
            1.7
        } else {
            1.05
        };
        let mut drawings = vec![Drawing::HexPath {
            points: pts2d.clone(),
            hex,
            alpha: 0.85,
            width,
            dash: None,
        }];

        // Fixed-length laminar particle (strictly 14px!) — paused during camera movement (Rule #3).
        if !frame.reduced_motion && !frame.camera_moving && active {
            let phase = (frame.t * 0.35 + (u as f32) * 0.17).rem_euclid(1.0);
            if let Some([p0, p1]) = fixed_length_particle(&pts2d, phase, 14.0) {
                drawings.push(Drawing::HexPath {
                    points: vec![p0, p1],
                    hex: 0xf4f7ec,
                    alpha: 0.95,
                    width: width + 1.4,
                    dash: None,
                });
            }
        }

        let centre = pts2d[pts2d.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / pts2d.len() as f32,
            alpha,
            centre,
            hit_radius: 0.0,
            drawings,
        });
    }

    // 3. Render each module as an Opaque Lit-Keycap with 3-Tier Semantic LOD
    //    and 2D screen-space AABB collision culling so file cards never pile up!
    let golden_angle = 2.399_963_2_f32;
    let max_loc = commit.modules.iter().map(|m| m.loc).max().unwrap_or(1).max(1) as f32;

    // Determine which single cluster (if any) earns LOD 2 full file+symbol unfold:
    // either the explicitly focused cluster, or the single closest cluster when zoomed in tightly.
    let depths: Vec<(usize, f32)> = commit
        .modules
        .iter()
        .filter(|m| m.loc > 0)
        .filter_map(|m| {
            let p = project_target(camera, positions[&m.id], frame.w, frame.h)?;
            Some((m.id, p.depth))
        })
        .collect();
    let nearest_close = boundary.unfold_by_proximity(&depths);
    let unfold_id = frame.focused.or(nearest_close);
    let mut tiers: HashMap<usize, LodTier> = HashMap::new();

    // Track occupied 2D screen rects `[x0, y0, x1, y1]` (nearest-first) to cull overlapping labels.
    let mut placed_boxes: Vec<[f32; 4]> = Vec::new();
    let overlaps_any = |boxes: &[[f32; 4]], b: [f32; 4]| -> bool {
        boxes
            .iter()
            .any(|o| b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1])
    };

    // Sort module indices near-to-far so closer keycaps win screen-space real estate.
    let mut projected_mods: Vec<(usize, crate::space::Projected)> = commit
        .modules
        .iter()
        .filter_map(|m| Some((m.id, project_target(camera, positions[&m.id], frame.w, frame.h)?)))
        .collect();
    projected_mods.sort_by(|a, b| a.1.depth.total_cmp(&b.1.depth));

    for (mid, proj) in &projected_mods {
        let m = &commit.modules[*mid];
        let pos = positions[&m.id];
        let patina = patina_of(m.id);
        let is_focused = frame.focused == Some(m.id);
        let hue = module_palette_hue(&m.name, m.kind);
        let kc = keycap_patina_colors(hue, if is_focused { 1.0 } else { patina });

        let alpha = if frame.scan.is_some() {
            if m.touched || patina > 0.65 || is_focused {
                1.0
            } else {
                0.16
            }
        } else if m.loc <= 0 {
            0.25
        } else {
            1.0
        };

        // Stevens' inverse area correction (`N = 0.70`) + damped screen-space billboarding so 1/Z
        // perspective never lies about module magnitude.
        let loc_frac = (m.loc.max(1) as f32 / max_loc).clamp(0.02, 1.0);
        let stevens_r = 12.0 + loc_frac.powf(0.45) * 18.0;
        let persp_damped = (proj.scale / 0.42).clamp(0.65, 2.2);
        let r_px = (stevens_r * persp_damped).clamp(11.0, 44.0);

        // Tier with per-module hysteresis; captions and the unfold below branch on it.
        tiers.insert(m.id, boundary.lod_tier(m.id as u64, r_px, unfold_id == Some(m.id)));

        // Floor drop-shadow anchor on `PLAIN_Y` (Piringer et al. 2004).
        let mut drawings = Vec::new();
        if m.loc > 0 {
            if let Some(floor_p) =
                project_target(camera, [pos[0], PLAIN_Y, pos[2]], frame.w, frame.h)
            {
                drawings.push(Drawing::Path {
                    points: vec![[proj.x, proj.y], [floor_p.x, floor_p.y]],
                    ink: Ink::Faint,
                    alpha: 0.28,
                    width: 0.85,
                    dash: Some([2.0, 5.0]),
                });
                drawings.push(Drawing::Dot {
                    at: [floor_p.x, floor_p.y],
                    radius: 2.2,
                    ink: Ink::Faint,
                });
            }
        }

        // Transient 3 Hz, low-amplitude oscillation for active commit alert.
        let jiggle_y = if m.touched && !frame.reduced_motion && !frame.camera_moving {
            2.2 * (frame.t * std::f32::consts::TAU * 3.0).sin()
        } else {
            0.0
        };

        // Keep 3D Mapper Cloud vertices as crisp compact Julesz glyph keycaps (`22..32 px`)
        // while routing all full crate labels to the Left/Right PAVA Boundary Rails!
        let side_px = (r_px * 1.15).clamp(20.0, 32.0);
        let (cap_w, cap_h, cap_text, font_sz) = (
            side_px,
            side_px,
            module_texton(m.kind).to_string(),
            (side_px * 0.56).clamp(11.0, 16.0),
        );

        // Reserve this module keycap's screen rect (with 4px margin) so child cards never paint over it.
        let pad = 4.0;
        placed_boxes.push([
            proj.x - cap_w * 0.5 - pad,
            proj.y + jiggle_y - cap_h * 0.5 - pad,
            proj.x + cap_w * 0.5 + pad,
            proj.y + jiggle_y + cap_h * 0.5 + pad,
        ]);

        drawings.push(Drawing::Keycap {
            at: [proj.x, proj.y + jiggle_y],
            size: [cap_w, cap_h],
            plate_hex: kc.plate_hex,
            border_hex: kc.border_hex,
            fg_hex: kc.fg_hex,
            glyph: cap_text,
            font_size: font_sz,
        });

        items.push(SceneItem {
            target: Some(Target::Node(m.id)),
            depth: proj.depth,
            alpha,
            centre: [proj.x, proj.y],
            hit_radius: (cap_w * 0.5).max(22.0),
            drawings,
        });
    }

    // 4. Unfold internal files + symbols ONLY for the single focused / zoomed-in cluster,
    //    with 2D screen-space collision culling so cards and signatures never overlap!
    if let Some(uid) = unfold_id {
        if let Some((_, proj)) = projected_mods.iter().find(|(id, _)| *id == uid) {
            let m = &commit.modules[uid];
            if m.loc > 0 {
                let pos = positions[&m.id];
                let patina = patina_of(m.id);
                let hue = module_palette_hue(&m.name, m.kind);
                let f_kc = keycap_patina_colors(hue, (patina * 0.88).max(0.28));
                let alpha = if frame.scan.is_some() { 1.0 } else { 0.96 };

                for (fi, (rel_path, floc)) in m.top_files.iter().take(10).enumerate() {
                    let a = fi as f32 * golden_angle + (m.id as f32) * 0.5;
                    let r = 155.0 + (fi as f32).sqrt() * 135.0;
                    let elev = ((fi as f32 * 1.2).sin()) * 110.0;
                    let fpos = [pos[0] + r * a.cos(), pos[1] + elev, pos[2] + r * a.sin()];
                    let Some(fp) = project_target(camera, fpos, frame.w, frame.h) else {
                        continue;
                    };
                    let short = rel_path.rsplit('/').next().unwrap_or(rel_path);
                    let pill = format!("{short} ({floc})");
                    let pw = (pill.len() as f32 * 6.6 + 14.0).clamp(56.0, 195.0);
                    let syms = atlas.file_symbols.get(rel_path);
                    let sym_count = syms.map(|s| s.len().min(3)).unwrap_or(0);
                    let card_h = 22.0 + sym_count as f32 * 12.5;

                    let card_box = [
                        fp.x - pw * 0.5 - 6.0,
                        fp.y - 12.0 - 4.0,
                        fp.x + pw * 0.5 + 6.0,
                        fp.y - 12.0 + card_h + 4.0,
                    ];
                    let pill_only_box = [
                        fp.x - pw * 0.5 - 5.0,
                        fp.y - 14.0,
                        fp.x + pw * 0.5 + 5.0,
                        fp.y + 14.0,
                    ];

                    let mut fdraw = vec![Drawing::Path {
                        points: vec![[proj.x, proj.y], [fp.x, fp.y]],
                        ink: Ink::Rule,
                        alpha: 0.62,
                        width: 0.95,
                        dash: None,
                    }];

                    if !overlaps_any(&placed_boxes, card_box) {
                        placed_boxes.push(card_box);
                        fdraw.push(Drawing::Keycap {
                            at: [fp.x, fp.y],
                            size: [pw, 20.0],
                            plate_hex: f_kc.plate_hex,
                            border_hex: f_kc.border_hex,
                            fg_hex: f_kc.fg_hex,
                            glyph: pill,
                            font_size: 10.0,
                        });
                        if let Some(syms) = syms {
                            for (si, sym) in syms.iter().take(3).enumerate() {
                                fdraw.push(Drawing::Text {
                                    at: [fp.x, fp.y + 22.0 + (si as f32) * 12.0],
                                    text: sym.clone(),
                                    ink: Ink::Dim,
                                    font: Font::Mono,
                                    size: 9.5,
                                    centered: true,
                                });
                            }
                        }
                    } else if !overlaps_any(&placed_boxes, pill_only_box) {
                        placed_boxes.push(pill_only_box);
                        fdraw.push(Drawing::Keycap {
                            at: [fp.x, fp.y],
                            size: [pw, 20.0],
                            plate_hex: f_kc.plate_hex,
                            border_hex: f_kc.border_hex,
                            fg_hex: f_kc.fg_hex,
                            glyph: pill,
                            font_size: 10.0,
                        });
                    } else {
                        // Crowded spot: demote to a crisp non-overlapping satellite dot.
                        fdraw.push(Drawing::Keycap {
                            at: [fp.x, fp.y],
                            size: [12.0, 12.0],
                            plate_hex: f_kc.plate_hex,
                            border_hex: f_kc.border_hex,
                            fg_hex: f_kc.fg_hex,
                            glyph: "·".into(),
                            font_size: 9.0,
                        });
                    }

                    items.push(SceneItem {
                        target: None,
                        depth: fp.depth,
                        alpha,
                        centre: [fp.x, fp.y],
                        hit_radius: 0.0,
                        drawings: fdraw,
                    });
                }
            }
        }
    }

    // 5. Unified Left/Right Temporally Stable PAVA Boundary Labeling Rails in Mapper Cloud!
    let mut left_rail: Vec<RailLabel> = Vec::new();
    let mut right_rail: Vec<RailLabel> = Vec::new();
    let rail_w = 178.0_f32;
    let margin = 14.0_f32;
    let left_edge_x = margin + rail_w;
    let right_edge_x = (frame.w - margin - rail_w).max(left_edge_x + 40.0);

    let mut ranked: Vec<(usize, f32, [f32; 2])> = projected_mods
        .iter()
        .map(|&(mid, proj)| {
            let m = &commit.modules[mid];
            let patina = patina_of(mid);
            let is_focused = frame.focused == Some(mid);
            let mut worth = (m.loc.max(1) as f32).ln() * 14.0 + patina * 140.0;
            if m.touched {
                worth += 420.0;
            }
            if is_focused {
                worth += 1000.0;
            }
            if boundary.prev_rank.contains_key(&(mid as u64)) {
                worth *= 1.15;
            }
            (mid, worth, [proj.x, proj.y])
        })
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));

    let max_per_rail = (((frame.h - 110.0) / 28.0).floor() as usize).clamp(4, 15);
    for (mid, worth, anchor) in ranked {
        let m = &commit.modules[mid];
        let side = boundary.assign_side(mid as u64, anchor[0], frame.w);
        let bucket = match side {
            RailSide::Left => &mut left_rail,
            RailSide::Right => &mut right_rail,
        };
        if bucket.len() >= max_per_rail {
            continue;
        }
        let patina = patina_of(mid);
        let is_focused = frame.focused == Some(mid);
        let hue = module_palette_hue(&m.name, m.kind);
        let kc = keycap_patina_colors(hue, if is_focused { 1.0 } else { patina.max(0.18) });
        let short_name = m.name.rsplit('/').next().unwrap_or(&m.name);
        let loc_tag = if m.loc <= 0 {
            "extinct".into()
        } else if m.loc >= 1000 {
            format!("{:.1}k", m.loc as f32 / 1000.0)
        } else {
            format!("{}", m.loc)
        };
        let text = format!("{} {} · {}", module_texton(m.kind), short_name, loc_tag);
        let prev_y = boundary.prev_y.get(&(mid as u64)).copied().unwrap_or(anchor[1]);
        let prev_rank = boundary.prev_rank.get(&(mid as u64)).copied().unwrap_or(usize::MAX);
        bucket.push(RailLabel {
            id: mid as u64,
            text,
            accent_hex: kc.border_hex,
            fg_hex: kc.fg_hex,
            plate_hex: kc.plate_hex,
            anchor_px: anchor,
            y_center: prev_y,
            prev_y,
            prev_rank,
            worth,
        });
    }
    let y_min = 36.0;
    let y_max = (frame.h - 24.0).max(y_min + 60.0);
    layout_rail_temporally_stable(&mut left_rail, left_edge_x, y_min, y_max, 26.0);
    layout_rail_temporally_stable(&mut right_rail, right_edge_x, y_min, y_max, 26.0);
    boundary.record_rail(&left_rail);
    boundary.record_rail(&right_rail);

    // Pill tier: a module large enough on screen that lost the contest for a rail slot gets
    // its name as a caption under the keycap. Texton-tier modules stay glyph-only.
    let railed: HashSet<u64> = left_rail.iter().chain(&right_rail).map(|l| l.id).collect();
    for &(mid, proj) in &projected_mods {
        if tiers.get(&mid) != Some(&LodTier::Pill) || railed.contains(&(mid as u64)) {
            continue;
        }
        let m = &commit.modules[mid];
        let short_name = m.name.rsplit('/').next().unwrap_or(&m.name);
        let w = short_name.chars().count() as f32 * 6.4 + 14.0;
        let at = [proj.x, proj.y + 26.0];
        let rect = [at[0] - w * 0.5, at[1] - 8.0, at[0] + w * 0.5, at[1] + 8.0];
        if overlaps_any(&placed_boxes, rect) {
            continue;
        }
        placed_boxes.push(rect);
        let kc = keycap_patina_colors(module_palette_hue(&m.name, m.kind), patina_of(mid).max(0.18));
        items.push(SceneItem {
            target: Some(Target::Node(mid)),
            depth: proj.depth - 1.0,
            alpha: if m.loc <= 0 { 0.25 } else { 0.92 },
            centre: at,
            hit_radius: 0.0,
            drawings: vec![Drawing::Keycap {
                at,
                size: [w, 16.0],
                plate_hex: kc.plate_hex,
                border_hex: kc.border_hex,
                fg_hex: kc.fg_hex,
                glyph: short_name.to_string(),
                font_size: 9.5,
            }],
        });
    }

    for (labels, is_left) in [(&left_rail, true), (&right_rail, false)] {
        for lbl in labels {
            let rail_x = if is_left { left_edge_x } else { right_edge_x };
            let box_cx = if is_left {
                margin + rail_w * 0.5
            } else {
                frame.w - margin - rail_w * 0.5
            };
            let (item_target, is_focused) = if lbl.id >= 10_000 {
                let fi = (lbl.id - 10_000) as usize;
                (Target::Outpost(fi), frame.selected_file == Some(fi))
            } else {
                (Target::Node(lbl.id as usize), frame.focused == Some(lbl.id as usize))
            };
            items.push(SceneItem {
                target: Some(item_target),
                depth: -1000.0,
                alpha: 1.0,
                centre: [box_cx, lbl.y_center],
                hit_radius: 14.0,
                drawings: vec![
                    Drawing::HexPath {
                        points: vec![lbl.anchor_px, [rail_x, lbl.y_center]],
                        hex: lbl.accent_hex,
                        alpha: if is_focused { 0.95 } else { 0.52 },
                        width: if is_focused { 1.6 } else { 0.95 },
                        dash: None,
                    },
                    Drawing::Keycap {
                        at: [box_cx, lbl.y_center],
                        size: [rail_w, 22.0],
                        plate_hex: lbl.plate_hex,
                        border_hex: lbl.accent_hex,
                        fg_hex: lbl.fg_hex,
                        glyph: lbl.text.clone(),
                        font_size: 10.5,
                    },
                ],
            });
        }
    }

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    (Scene { items }, positions)
}

/// `scry` v3 **Vitrification Terrain** Layout:
/// - **2.5D Hilbert-seeded power-diagram Voronoi floor**, solved once from peak LOC, so cells
///   do not move when scrubbing commits (cells within about 1–1.5% of target area, measured).
/// - **95% Dark Basalt Discipline** (`L ∈ [0.13, 0.26], C ≤ 0.025` for quiet code; active churn &
///   focused clusters ignite into high-luminance OKLCH veins).
/// - **Elevated 3D dependency arches** (Holten-style, Bézier) + **pulsing co-change ghost arches**
///   (git co-mutation with zero static import edge).
/// - **Temporally Stable Left/Right Boundary Labeling Rails** (Schmitt-trigger + PAVA + 0 crossings).
pub fn layout_repo_vitrification(
    atlas: &RepoAtlas,
    camera: &OrbitCamera,
    frame: &RepoFlyFrame,
    boundary: &mut BoundaryState,
) -> (Scene, HashMap<usize, [f32; 3]>) {
    let mut items = Vec::new();
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    let Some(commit) = atlas
        .frames
        .get(frame.commit_idx.min(atlas.frames.len().saturating_sub(1)))
    else {
        return (Scene::default(), positions);
    };
    let n = commit.modules.len();
    if n == 0 || atlas.voronoi_cells.len() < n {
        return layout_repo_fly(atlas, camera, frame, boundary);
    }

    // 1. Static dependency graph + Condensation DAG depths (boosts prism extrusion height).
    let mut name_to_id: HashMap<String, usize> = HashMap::new();
    for m in &commit.modules {
        name_to_id.insert(m.name.clone(), m.id);
    }
    let mut dep_edges: Vec<(usize, usize)> = Vec::new();
    let mut static_pairs: HashSet<(usize, usize)> = HashSet::new();
    for (from, to) in &atlas.static_deps {
        if let (Some(&u), Some(&v)) = (name_to_id.get(from), name_to_id.get(to)) {
            dep_edges.push((u, v));
            static_pairs.insert((u.min(v), u.max(v)));
        }
    }
    let dag_y = condensation_dag_depths(n, &dep_edges);
    let blast_rep = frame
        .blast_source
        .map(|src| compute_repo_blast_radius(atlas, frame.commit_idx, src));

    // 2. Log-scale freshness patina across the last 24 commits.
    let mut last_touched: Vec<Option<usize>> = vec![None; n];
    let window_start = frame.commit_idx.saturating_sub(24);
    for (ci, f) in atlas
        .frames
        .iter()
        .enumerate()
        .take(frame.commit_idx + 1)
        .skip(window_start)
    {
        for m in &f.modules {
            if m.touched && m.id < n {
                last_touched[m.id] = Some(ci);
            }
        }
    }
    let patina_of = |id: usize| -> f32 {
        match last_touched[id] {
            Some(ci) => {
                let dt = frame.commit_idx.saturating_sub(ci) as f32;
                // Log-time cooling law: fresh = 1.0, decays smoothly over 4 orders of age.
                (1.0 / (1.0 + 0.65 * (1.0 + dt).ln())).clamp(0.06, 1.0)
            }
            None => 0.05,
        }
    };

    // 3. Extruded 2.5D Voronoi Basalt Prisms (+ Recursive Interior Voronoi Unboxing on Focused Crate!).
    struct UnboxedFile {
        idx: usize,
        name: String,
        loc: i64,
        anchor: [f32; 2],
        plate_hex: u32,
        accent_hex: u32,
        fg_hex: u32,
    }
    let mut prism_tops_2d: HashMap<usize, [f32; 2]> = HashMap::new();
    let mut unboxed_files: Vec<UnboxedFile> = Vec::new();
    for m in &commit.modules {
        let cell = &atlas.voronoi_cells[m.id];
        if cell.polygon.len() < 3 {
            continue;
        }
        let patina = patina_of(m.id);
        let is_focused = frame.focused == Some(m.id);
        let is_hot = m.touched || is_focused || patina >= 0.52;
        let hue = module_palette_hue(&m.name, m.kind);
        let hue_deg = hue.hue_deg();

        let height = if m.loc <= 0 {
            4.0_f32 // Extinct fossil lot recessed into the obsidian floor
        } else {
            let base = 26.0 + (m.loc as f32).max(1.0).ln() * 24.0 + dag_y[m.id] * 80.0;
            base + if m.touched { 38.0 } else { 0.0 } + if is_focused { 24.0 } else { 0.0 }
        };

        let cx = cell.centroid[0] as f32;
        let cz = cell.centroid[1] as f32;
        let top_3d = [cx, PLAIN_Y + height, cz];
        positions.insert(m.id, top_3d);

        // Inset each Voronoi vertex slightly toward centroid so dark tectonic seams separate lots.
        let inset_factor = 0.94_f32;
        let base_3d: Vec<[f32; 3]> = cell
            .polygon
            .iter()
            .map(|&[vx, vz]| {
                [
                    cx + (vx as f32 - cx) * inset_factor,
                    PLAIN_Y,
                    cz + (vz as f32 - cz) * inset_factor,
                ]
            })
            .collect();
        let top_3d_poly: Vec<[f32; 3]> = base_3d
            .iter()
            .map(|&[wx, _, wz]| [wx, PLAIN_Y + height, wz])
            .collect();
        let (base_pts, base_depth) = project_poly_target(camera, &base_3d, frame.w, frame.h);
        let (top_pts, top_depth) = project_poly_target(camera, &top_3d_poly, frame.w, frame.h);
        let top_proj_opt = project_target(camera, top_3d, frame.w, frame.h);
        if let Some(tp) = top_proj_opt {
            prism_tops_2d.insert(m.id, [tp.x, tp.y]);
        }
        let avg_depth = if !top_pts.is_empty() {
            top_depth
        } else {
            base_depth
        };

        // 95% Dark Basalt Discipline — or high-contrast Pre-Flight Blast-Radius Shockwave!
        let (top_hex, wall_hex, rim_hex, rim_width) = if let Some(ref br) = blast_rep {
            if m.id == br.source_id {
                // Breaking-change epicenter: electric crimson-amber
                (
                    oklch_to_hex(0.46, 0.175, 25.0),
                    oklch_to_hex(0.28, 0.125, 25.0),
                    oklch_to_hex(0.88, 0.180, 35.0),
                    2.8,
                )
            } else if br.direct_static.contains(&m.id) {
                // Direct Cargo reverse-dependent: high-luminance amber
                (
                    oklch_to_hex(0.42, 0.140, 62.0),
                    oklch_to_hex(0.25, 0.095, 62.0),
                    oklch_to_hex(0.86, 0.160, 68.0),
                    2.4,
                )
            } else if br.transitive_static.contains(&m.id) {
                // 2-hop facade reverse-dependent (via umbrella crate like `grep`)
                (
                    oklch_to_hex(0.34, 0.105, 78.0),
                    oklch_to_hex(0.20, 0.065, 78.0),
                    oklch_to_hex(0.76, 0.130, 82.0),
                    1.8,
                )
            } else if br.cochange_ghosts.contains(&m.id) {
                // Hidden Co-Change Ghost Arch blast target (ZERO static Cargo edge!)
                (
                    oklch_to_hex(0.38, 0.145, 325.0),
                    oklch_to_hex(0.22, 0.095, 325.0),
                    oklch_to_hex(0.82, 0.165, 325.0),
                    2.2,
                )
            } else {
                // Unaffected quiet basalt
                (
                    oklch_to_hex(0.15, 0.010, hue_deg),
                    oklch_to_hex(0.12, 0.008, hue_deg),
                    oklch_to_hex(0.23, 0.014, hue_deg),
                    0.8,
                )
            }
        } else if m.loc <= 0 {
            (
                oklch_to_hex(0.145, 0.008, hue_deg),
                oklch_to_hex(0.125, 0.006, hue_deg),
                oklch_to_hex(0.24, 0.014, hue_deg),
                0.9,
            )
        } else if is_focused {
            (
                oklch_to_hex(0.36, 0.090, hue_deg),
                oklch_to_hex(0.22, 0.055, hue_deg),
                oklch_to_hex(0.88, 0.135, hue_deg),
                2.2,
            )
        } else if is_hot {
            (
                oklch_to_hex(0.24 + patina * 0.12, 0.042 + patina * 0.048, hue_deg),
                oklch_to_hex(0.16 + patina * 0.05, 0.028, hue_deg),
                oklch_to_hex(0.68 + patina * 0.16, 0.130, hue_deg),
                1.6,
            )
        } else {
            // Quiet deterministic basalt tile (`L ∈ [0.17, 0.22], C ≤ 0.018`).
            (
                oklch_to_hex(0.18 + patina * 0.05, 0.016, hue_deg),
                oklch_to_hex(0.135, 0.010, hue_deg),
                oklch_to_hex(0.29 + patina * 0.08, 0.025, hue_deg),
                1.0,
            )
        };

        let alpha = if let Some(ref br) = blast_rep {
            if br.contains(m.id) {
                1.0
            } else {
                0.24
            }
        } else if frame.scan.is_some() {
            if is_hot {
                1.0
            } else {
                0.18
            }
        } else if m.loc <= 0 {
            0.55
        } else {
            1.0
        };

        let mut drawings = Vec::new();

        let is_unboxed = is_focused && m.loc > 0 && m.top_files.len() >= 2;

        // Ambient-occluded side walls for extruded height > 8 (sleek low retaining wall when unboxed).
        if is_unboxed {
            let wall_h = 22.0_f32;
            let rim_3d: Vec<[f32; 3]> = base_3d
                .iter()
                .map(|&[wx, _, wz]| [wx, PLAIN_Y + wall_h, wz])
                .collect();
            let k = base_3d.len();
            for i in 0..k {
                let j = (i + 1) % k;
                let (quad, _) = project_poly_target(
                    camera,
                    &[base_3d[i], base_3d[j], rim_3d[j], rim_3d[i]],
                    frame.w,
                    frame.h,
                );
                if quad.len() >= 3 {
                    drawings.push(Drawing::Poly {
                        points: quad,
                        fill_hex: wall_hex,
                        fill_alpha: 0.42,
                        stroke_hex: Some(rim_hex),
                        stroke_alpha: 0.55,
                        stroke_width: 0.9,
                    });
                }
            }
            if base_pts.len() >= 3 {
                drawings.push(Drawing::Poly {
                    points: base_pts.clone(),
                    fill_hex: top_hex,
                    fill_alpha: 0.14,
                    stroke_hex: Some(rim_hex),
                    stroke_alpha: 0.55,
                    stroke_width: 1.4,
                });
            }
            let (rim_pts, _) = project_poly_target(camera, &rim_3d, frame.w, frame.h);
            if rim_pts.len() >= 3 {
                drawings.push(Drawing::Poly {
                    points: rim_pts,
                    fill_hex: top_hex,
                    fill_alpha: 0.0,
                    stroke_hex: Some(rim_hex),
                    stroke_alpha: 0.98,
                    stroke_width: 2.4,
                });
            }
        } else {
            if height > 8.0 {
                let k = base_3d.len();
                for i in 0..k {
                    let j = (i + 1) % k;
                    let (quad_pts, _) = project_poly_target(
                        camera,
                        &[base_3d[i], base_3d[j], top_3d_poly[j], top_3d_poly[i]],
                        frame.w,
                        frame.h,
                    );
                    if quad_pts.len() >= 3 {
                        drawings.push(Drawing::Poly {
                            points: quad_pts,
                            fill_hex: wall_hex,
                            fill_alpha: 0.94,
                            stroke_hex: Some(0x0b0e0b),
                            stroke_alpha: 0.65,
                            stroke_width: 0.7,
                        });
                    }
                }
            }

            // Top Voronoi basalt face.
            if top_pts.len() >= 3 {
                drawings.push(Drawing::Poly {
                    points: top_pts,
                    fill_hex: top_hex,
                    fill_alpha: 0.96,
                    stroke_hex: Some(rim_hex),
                    stroke_alpha: if is_hot { 0.98 } else { 0.72 },
                    stroke_width: rim_width,
                });
            }
        }

        // Pulsing Pre-Flight Blast-Radius Shockwave Ring radiating from the epicenter!
        if let Some(ref br) = blast_rep {
            if m.id == br.source_id && !is_unboxed {
                let wave = if frame.reduced_motion {
                    0.55
                } else {
                    (frame.t * 0.9).fract()
                };
                let r_ring = 90.0 + wave * 340.0;
                let mut ring_pts = Vec::with_capacity(33);
                for s in 0..=32 {
                    let a = (s as f32 / 32.0) * std::f32::consts::TAU;
                    if let Some(pr) = project_target(
                        camera,
                        [cx + r_ring * a.cos(), PLAIN_Y + height + 10.0, cz + r_ring * a.sin()],
                        frame.w,
                        frame.h,
                    ) {
                        ring_pts.push([pr.x, pr.y]);
                    }
                }
                if ring_pts.len() >= 3 {
                    drawings.push(Drawing::HexPath {
                        points: ring_pts,
                        hex: 0xff6e57,
                        alpha: (1.0 - wave).clamp(0.12, 0.90),
                        width: 2.2,
                        dash: Some([7.0, 4.0]),
                    });
                }
            }
        }

        // Subtle Julesz texton beacon stamped at the center of active (non-unboxed) prisms.
        if is_hot && m.loc > 0 && !is_unboxed {
            if let Some(top_proj) = top_proj_opt {
                let kc = keycap_patina_colors(hue, if is_focused { 1.0 } else { patina });
                drawings.push(Drawing::Keycap {
                    at: [top_proj.x, top_proj.y],
                    size: [18.0, 18.0],
                    plate_hex: kc.plate_hex,
                    border_hex: kc.border_hex,
                    fg_hex: kc.fg_hex,
                    glyph: module_texton(m.kind).into(),
                    font_size: 11.0,
                });
            }
        }

        if !drawings.is_empty() {
            let centre = top_proj_opt
                .map(|p| [p.x, p.y])
                .unwrap_or([frame.w * 0.5, frame.h * 0.5]);
            items.push(SceneItem {
                target: Some(Target::Node(m.id)),
                depth: if is_unboxed { avg_depth + 40.0 } else { avg_depth },
                alpha,
                centre,
                hit_radius: 34.0,
                drawings,
            });
        }

        // 3b. Recursive Level-2 Voronoi Unboxing inside the focused crate's courtyard!
        if is_unboxed {
            // Clip strictly inside the inset courtyard polygon (`0.84` < `0.94` retaining wall)
            // so even extruded child roofs sit flush inside the pink district perimeter.
            let inset_poly: Vec<[f64; 2]> = cell
                .polygon
                .iter()
                .map(|&[vx, vz]| {
                    [
                        cell.centroid[0] + (vx - cell.centroid[0]) * 0.84,
                        cell.centroid[1] + (vz - cell.centroid[1]) * 0.84,
                    ]
                })
                .collect();
            let files: Vec<(String, i64)> = m.top_files.iter().take(24).cloned().collect();
            let fcells = {
                type FileCells = HashMap<(String, usize, usize), std::sync::Arc<Vec<VoronoiCell>>>;
                static FILE_CELLS: std::sync::OnceLock<std::sync::Mutex<FileCells>> =
                    std::sync::OnceLock::new();
                let key = (atlas.path.clone(), frame.commit_idx, m.id);
                let map = FILE_CELLS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
                let cached = map.lock().ok().and_then(|g| g.get(&key).cloned());
                if let Some(hit) = cached {
                    hit
                } else {
                    let fnames: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
                    let fweights: Vec<f64> = files
                        .iter()
                        .map(|(_, loc)| ((*loc).max(1) as f64).powf(0.75).max(8.0))
                        .collect();
                    let mut fsites = seed_sites_hilbert(&fnames, &fweights, &inset_poly);
                    let solved = std::sync::Arc::new(solve_voronoi_level(&inset_poly, &mut fsites));
                    if let Ok(mut g) = map.lock() {
                        if g.len() > 32 {
                            g.clear();
                        }
                        g.insert(key, std::sync::Arc::clone(&solved));
                    }
                    solved
                }
            };

            // Detect duplicate basenames (e.g. `flags/mod.rs` vs `complete/mod.rs`) to disambiguate.
            let mut base_counts: HashMap<&str, usize> = HashMap::new();
            for (rel_path, _) in &files {
                let base = rel_path.rsplit('/').next().unwrap_or(rel_path.as_str());
                *base_counts.entry(base).or_insert(0) += 1;
            }

            let mut file_tops_3d: HashMap<String, [f32; 3]> = HashMap::new();

            for (fi, (fcell, (rel_path, floc))) in fcells.iter().zip(files.iter()).enumerate() {
                if fcell.polygon.len() < 3 {
                    continue;
                }
                let fcx = fcell.centroid[0] as f32;
                let fcz = fcell.centroid[1] as f32;
                let is_generated = rel_path.ends_with(".zsh")
                    || rel_path.ends_with(".1")
                    || rel_path.contains("defs.rs");
                // Refined relief height so child roofs never lean out past the outer retaining wall.
                let f_h = if is_generated {
                    12.0 // Wide low-relief flagstone for generated tables / completions
                } else {
                    20.0 + (*floc as f32).max(1.0).ln() * 6.5
                };
                let fb3: Vec<[f32; 3]> = fcell
                    .polygon
                    .iter()
                    .map(|&[vx, vz]| {
                        [
                            fcx + (vx as f32 - fcx) * 0.92,
                            PLAIN_Y + 3.0,
                            fcz + (vz as f32 - fcz) * 0.92,
                        ]
                    })
                    .collect();
                let ft3: Vec<[f32; 3]> = fb3
                    .iter()
                    .map(|&[wx, _, wz]| [wx, PLAIN_Y + 3.0 + f_h, wz])
                    .collect();
                let (ft, f_avg_depth) = project_poly_target(camera, &ft3, frame.w, frame.h);
                if ft.len() < 3 {
                    continue;
                }
                let top_world = [fcx, PLAIN_Y + 3.0 + f_h, fcz];
                let f_top_p = project_target(camera, top_world, frame.w, frame.h).unwrap_or_else(|| {
                    let sx = ft.iter().map(|p| p[0]).sum::<f32>() / ft.len() as f32;
                    let sy = ft.iter().map(|p| p[1]).sum::<f32>() / ft.len() as f32;
                    crate::space::Projected {
                        x: sx,
                        y: sy,
                        scale: 1.0,
                        depth: f_avg_depth,
                    }
                });
                if let Some(stem) = Path::new(rel_path).file_stem().and_then(|s| s.to_str()) {
                    file_tops_3d.insert(stem.to_string(), top_world);
                }
                let f_patina = if is_generated {
                    0.22
                } else {
                    (0.88 - (fi as f32) * 0.03).clamp(0.32, 0.92)
                };
                let f_kc = keycap_patina_colors(hue, f_patina);
                let f_top_hex = oklch_to_hex(0.22 + f_patina * 0.16, 0.04 + f_patina * 0.055, hue_deg);
                let f_wall_hex = oklch_to_hex(0.15, 0.025, hue_deg);
                let mut fdraw = Vec::new();
                let fk = fb3.len();
                for i in 0..fk {
                    let j = (i + 1) % fk;
                    let (q, _) =
                        project_poly_target(camera, &[fb3[i], fb3[j], ft3[j], ft3[i]], frame.w, frame.h);
                    if q.len() >= 3 {
                        fdraw.push(Drawing::Poly {
                            points: q,
                            fill_hex: f_wall_hex,
                            fill_alpha: 0.94,
                            stroke_hex: Some(0x090b09),
                            stroke_alpha: 0.65,
                            stroke_width: 0.6,
                        });
                    }
                }
                let is_sel_file = frame.selected_file == Some(fi);
                fdraw.push(Drawing::Poly {
                    points: ft,
                    fill_hex: if is_sel_file {
                        oklch_to_hex(0.42, 0.125, hue_deg)
                    } else {
                        f_top_hex
                    },
                    fill_alpha: 0.96,
                    stroke_hex: Some(if is_sel_file { 0xf4f7ec } else { f_kc.border_hex }),
                    stroke_alpha: 0.95,
                    stroke_width: if is_sel_file { 2.4 } else { 1.3 },
                });
                items.push(SceneItem {
                    target: Some(Target::Outpost(fi)),
                    depth: if is_sel_file {
                        f_avg_depth + 120.0
                    } else {
                        f_avg_depth - 8.0
                    },
                    alpha: 1.0,
                    centre: [f_top_p.x, f_top_p.y],
                    hit_radius: 26.0,
                    drawings: fdraw,
                });

                // Semantic LOD 2: Peel back the roof of the selected file into a 2.5D House Floorplan!
                if is_sel_file {
                    let house_bp = if rel_path.ends_with(".rs") {
                        crate::house::cached_rust_house(
                            &Path::new(&atlas.path).join(rel_path),
                            rel_path,
                        )
                        .filter(|bp| !bp.rooms.is_empty())
                    } else {
                        None
                    };

                    if let Some(bp) = house_bp {
                        let room_inset: Vec<[f64; 2]> = fcell
                            .polygon
                            .iter()
                            .map(|&[vx, vz]| {
                                [
                                    fcell.centroid[0] + (vx - fcell.centroid[0]) * 0.86,
                                    fcell.centroid[1] + (vz - fcell.centroid[1]) * 0.86,
                                ]
                            })
                            .collect();
                        let rcells = crate::house::cached_house_cells(&bp, &room_inset);
                        let floor_y = PLAIN_Y + 3.0 + f_h + 1.5;
                        let eye = camera.eye();

                        let mut room_tops_3d: HashMap<usize, [f32; 3]> = HashMap::new();
                        let mut room_tops_2d: HashMap<usize, [f32; 2]> = HashMap::new();

                        for (rcell, room) in rcells.iter().zip(bp.rooms.iter()) {
                            if rcell.polygon.len() < 3 {
                                continue;
                            }
                            let rcx = rcell.centroid[0] as f32;
                            let rcz = rcell.centroid[1] as f32;
                            let r_h: f32 = match room.kind {
                                crate::house::RoomKind::TestAnnex => 5.0,
                                crate::house::RoomKind::Closet => 7.0,
                                crate::house::RoomKind::DataVault => {
                                    11.0 + (room.loc as f32).ln_1p() * 3.0
                                }
                                crate::house::RoomKind::PubDoor | crate::house::RoomKind::Helper => {
                                    9.5 + (room.branches as f32).ln_1p() * 11.5
                                }
                            };
                            let (r_top_hex, r_wall_hex, r_rim_hex, r_rim_w) = match room.kind {
                                crate::house::RoomKind::DataVault => (
                                    oklch_to_hex(0.46, 0.095, 205.0),
                                    oklch_to_hex(0.24, 0.055, 205.0),
                                    if room.has_hazard { 0xf25c54 } else { 0x67d4e6 },
                                    if room.has_hazard { 2.2 } else { 1.3 },
                                ),
                                crate::house::RoomKind::PubDoor => (
                                    oklch_to_hex(0.56, 0.135, 65.0),
                                    oklch_to_hex(0.30, 0.085, 65.0),
                                    if room.has_hazard { 0xf25c54 } else { 0xf6c453 },
                                    if room.has_hazard { 2.4 } else { 1.8 },
                                ),
                                crate::house::RoomKind::Helper => (
                                    oklch_to_hex(0.29, 0.032, hue_deg),
                                    oklch_to_hex(0.17, 0.020, hue_deg),
                                    if room.has_hazard { 0xf25c54 } else { f_kc.border_hex },
                                    if room.has_hazard { 2.2 } else { 1.0 },
                                ),
                                crate::house::RoomKind::Closet => (
                                    oklch_to_hex(0.22, 0.020, 230.0),
                                    oklch_to_hex(0.14, 0.015, 230.0),
                                    0x5b646b,
                                    0.9,
                                ),
                                crate::house::RoomKind::TestAnnex => (
                                    oklch_to_hex(0.21, 0.045, 265.0),
                                    oklch_to_hex(0.13, 0.030, 265.0),
                                    0x6b729c,
                                    1.0,
                                ),
                            };

                            let rb3: Vec<[f32; 3]> = rcell
                                .polygon
                                .iter()
                                .map(|&[vx, vz]| {
                                    [
                                        rcx + (vx as f32 - rcx) * 0.90,
                                        floor_y,
                                        rcz + (vz as f32 - rcz) * 0.90,
                                    ]
                                })
                                .collect();
                            let rt3: Vec<[f32; 3]> = rb3
                                .iter()
                                .map(|&[wx, _, wz]| [wx, floor_y + r_h, wz])
                                .collect();
                            let (rt, r_avg_depth) =
                                project_poly_target(camera, &rt3, frame.w, frame.h);
                            if rt.len() < 3 {
                                continue;
                            }
                            let top_w = [rcx, floor_y + r_h, rcz];
                            let rp = project_target(camera, top_w, frame.w, frame.h).unwrap_or_else(|| {
                                let sx = rt.iter().map(|p| p[0]).sum::<f32>() / rt.len() as f32;
                                let sy = rt.iter().map(|p| p[1]).sum::<f32>() / rt.len() as f32;
                                crate::space::Projected {
                                    x: sx,
                                    y: sy,
                                    scale: 1.0,
                                    depth: r_avg_depth,
                                }
                            });
                            room_tops_3d.insert(room.id, top_w);
                            room_tops_2d.insert(room.id, [rp.x, rp.y]);

                            let mut rdraw = Vec::new();
                            let rk = rb3.len();
                            for i in 0..rk {
                                let j = (i + 1) % rk;
                                // Back-face cull walls facing away from the camera eye (cuts wall polys in half!)
                                let mx = (rb3[i][0] + rb3[j][0]) * 0.5;
                                let mz = (rb3[i][2] + rb3[j][2]) * 0.5;
                                if (mx - rcx) * (eye[0] - mx) + (mz - rcz) * (eye[2] - mz) <= 0.0 {
                                    continue;
                                }
                                let (q, _) = project_poly_target(
                                    camera,
                                    &[rb3[i], rb3[j], rt3[j], rt3[i]],
                                    frame.w,
                                    frame.h,
                                );
                                if q.len() >= 3 {
                                    rdraw.push(Drawing::Poly {
                                        points: q,
                                        fill_hex: r_wall_hex,
                                        fill_alpha: 0.96,
                                        stroke_hex: Some(0x090b09),
                                        stroke_alpha: 0.70,
                                        stroke_width: 0.6,
                                    });
                                }
                            }
                            rdraw.push(Drawing::Poly {
                                points: rt,
                                fill_hex: r_top_hex,
                                fill_alpha: 0.97,
                                stroke_hex: Some(r_rim_hex),
                                stroke_alpha: 0.96,
                                stroke_width: r_rim_w,
                            });
                            let is_god = bp.god_rooms.contains(&room.id);
                            if is_god
                                || matches!(
                                    room.kind,
                                    crate::house::RoomKind::DataVault
                                        | crate::house::RoomKind::PubDoor
                                        | crate::house::RoomKind::TestAnnex
                                )
                            {
                                let short: String = room.name.chars().take(16).collect();
                                rdraw.push(Drawing::Text {
                                    at: [rp.x, rp.y - 2.0],
                                    text: short,
                                    ink: if room.has_hazard {
                                        Ink::Rubric
                                    } else if room.kind == crate::house::RoomKind::PubDoor {
                                        Ink::ApricotBright
                                    } else {
                                        Ink::Ink
                                    },
                                    font: Font::Mono,
                                    size: 8.5,
                                    centered: true,
                                });
                            }
                            items.push(SceneItem {
                                target: Some(Target::Outpost(fi)),
                                depth: r_avg_depth - 18.0,
                                alpha: 1.0,
                                centre: [rp.x, rp.y],
                                hit_radius: 14.0,
                                drawings: rdraw,
                            });
                        }

                        // Interior Hallway Arcs (top 24 highest-signal calls/type refs)
                        let mut hall_draw = Vec::new();
                        for h in bp.hallways.iter().take(24) {
                            let (Some(&a3), Some(&b3)) =
                                (room_tops_3d.get(&h.from), room_tops_3d.get(&h.to))
                            else {
                                continue;
                            };
                            let mid = [
                                (a3[0] + b3[0]) * 0.5,
                                a3[1].max(b3[1]) + 10.0,
                                (a3[2] + b3[2]) * 0.5,
                            ];
                            let (Some(pa), Some(pm), Some(pb)) = (
                                project_target(camera, a3, frame.w, frame.h),
                                project_target(camera, mid, frame.w, frame.h),
                                project_target(camera, b3, frame.w, frame.h),
                            ) else {
                                continue;
                            };
                            let (hex, width, dash) = match h.kind {
                                crate::house::HallwayKind::Call => (0xf6c453, 1.35, None),
                                crate::house::HallwayKind::TypeRef => {
                                    (0x67d4e6, 1.05, Some([3.0, 2.5]))
                                }
                            };
                            hall_draw.push(Drawing::HexPath {
                                points: vec![[pa.x, pa.y], [pm.x, pm.y], [pb.x, pb.y]],
                                hex,
                                alpha: 0.72,
                                width,
                                dash,
                            });
                        }

                        // Etch dashed cyan Fiedler Split Seam between opposite partitions
                        if bp.split_seam.is_some() {
                            for h in &bp.hallways {
                                let pa = bp.rooms[h.from].partition;
                                let pb = bp.rooms[h.to].partition;
                                if pa != 0 && pb != 0 && pa != pb {
                                    if let (Some(&a2), Some(&b2)) =
                                        (room_tops_2d.get(&h.from), room_tops_2d.get(&h.to))
                                    {
                                        let mx = (a2[0] + b2[0]) * 0.5;
                                        let my = (a2[1] + b2[1]) * 0.5;
                                        let dx = b2[0] - a2[0];
                                        let dy = b2[1] - a2[1];
                                        let len = (dx * dx + dy * dy).sqrt().max(1.0);
                                        let nx = -dy / len * 16.0;
                                        let ny = dx / len * 16.0;
                                        hall_draw.push(Drawing::HexPath {
                                            points: vec![[mx - nx, my - ny], [mx + nx, my + ny]],
                                            hex: 0x5ce1e6,
                                            alpha: 0.90,
                                            width: 1.8,
                                            dash: Some([4.5, 3.5]),
                                        });
                                    }
                                }
                            }
                        }

                        if !hall_draw.is_empty() {
                            items.push(SceneItem {
                                target: None,
                                depth: -600.0,
                                alpha: 1.0,
                                centre: [f_top_p.x, f_top_p.y],
                                hit_radius: 0.0,
                                drawings: hall_draw,
                            });
                        }

                        // Dock LOD 2 House Summary Card to the bottom-left corner so it never
                        // blocks the floorplan, and fade it out automatically when zoomed in tight.
                        let card_alpha = ((camera.dist - 220.0) / 140.0).clamp(0.0, 1.0);
                        if card_alpha > 0.04 {
                            let hazard_count = bp.rooms.iter().filter(|r| r.has_hazard).count();
                            let mut summary_lines: Vec<String> = vec![format!(
                                "{} wings · {} rooms · {} hallways · {} hazards",
                                bp.wings.len(),
                                bp.rooms.len(),
                                bp.hallways.len(),
                                hazard_count
                            )];
                            for &gid in bp.god_rooms.iter().take(4) {
                                let r = &bp.rooms[gid];
                                let flag = if r.has_hazard { " [!]" } else { "" };
                                summary_lines.push(format!(
                                    "* {} ({}L · {} br · in:{}){}",
                                    r.name, r.loc, r.branches, r.fan_in, flag
                                ));
                            }
                            if let Some(seam) = &bp.split_seam {
                                summary_lines.push(format!(
                                    "| seam: {} / {} ({} cut of {} edges)",
                                    seam.cluster_a.len(),
                                    seam.cluster_b.len(),
                                    seam.cut_edges,
                                    seam.total_edges
                                ));
                            }
                            let card_w = 282.0_f32;
                            let card_h = 34.0 + summary_lines.len() as f32 * 14.5;
                            let x0 = 18.0_f32;
                            let y0 = (frame.h - card_h - 18.0).max(48.0);
                            let mut card_draw = vec![
                                Drawing::Poly {
                                    points: vec![
                                        [x0, y0],
                                        [x0 + card_w, y0],
                                        [x0 + card_w, y0 + card_h],
                                        [x0, y0 + card_h],
                                    ],
                                    fill_hex: 0x101410,
                                    fill_alpha: 0.92 * card_alpha,
                                    stroke_hex: Some(0x5ce1e6),
                                    stroke_alpha: 0.88 * card_alpha,
                                    stroke_width: 1.4,
                                },
                                Drawing::Text {
                                    at: [x0 + 10.0, y0 + 15.0],
                                    text: format!(
                                        "LOD 2 HOUSE · {} ({} L)",
                                        rel_path.rsplit('/').next().unwrap_or(rel_path),
                                        floc
                                    ),
                                    ink: Ink::ApricotBright,
                                    font: Font::Mono,
                                    size: 10.2,
                                    centered: false,
                                },
                            ];
                            for (si, line) in summary_lines.iter().enumerate() {
                                card_draw.push(Drawing::Text {
                                    at: [x0 + 10.0, y0 + 33.0 + si as f32 * 14.5],
                                    text: line.clone(),
                                    ink: if line.contains("[!]") {
                                        Ink::Rubric
                                    } else if line.starts_with('|') {
                                        Ink::Violet
                                    } else {
                                        Ink::Ink2
                                    },
                                    font: Font::Mono,
                                    size: 9.6,
                                    centered: false,
                                });
                            }
                            items.push(SceneItem {
                                target: Some(Target::Outpost(fi)),
                                depth: -1200.0,
                                alpha: card_alpha,
                                centre: [x0 + card_w * 0.5, y0 + card_h * 0.5],
                                hit_radius: 0.0,
                                drawings: card_draw,
                            });
                        }
                    } else {
                        let card_w = 230.0_f32;
                        let card_h = 48.0_f32;
                        let min_x = (210.0 + card_w * 0.5).min(frame.w * 0.5);
                        let max_x = (frame.w - 210.0 - card_w * 0.5).max(min_x);
                        let cx_card = f_top_p.x.clamp(min_x, max_x);
                        let min_y = (48.0 + card_h * 0.5).min(frame.h * 0.5);
                        let max_y = (frame.h - 48.0 - card_h * 0.5).max(min_y);
                        let cy_card = (f_top_p.y - card_h * 0.5 - 38.0).clamp(min_y, max_y);
                        let x0 = cx_card - card_w * 0.5;
                        let y0 = cy_card - card_h * 0.5;
                        items.push(SceneItem {
                            target: Some(Target::Outpost(fi)),
                            depth: -1200.0,
                            alpha: 1.0,
                            centre: [cx_card, cy_card],
                            hit_radius: 0.0,
                            drawings: vec![
                                Drawing::Poly {
                                    points: vec![
                                        [x0, y0],
                                        [x0 + card_w, y0],
                                        [x0 + card_w, y0 + card_h],
                                        [x0, y0 + card_h],
                                    ],
                                    fill_hex: 0x101410,
                                    fill_alpha: 0.96,
                                    stroke_hex: Some(0xf2a65a),
                                    stroke_alpha: 0.95,
                                    stroke_width: 1.5,
                                },
                                Drawing::Text {
                                    at: [x0 + 10.0, y0 + 16.0],
                                    text: format!(
                                        "LOD 2 · {} ({} L)",
                                        rel_path.rsplit('/').next().unwrap_or(rel_path),
                                        floc
                                    ),
                                    ink: Ink::ApricotBright,
                                    font: Font::Mono,
                                    size: 10.2,
                                    centered: false,
                                },
                                Drawing::Text {
                                    at: [x0 + 10.0, y0 + 34.0],
                                    text: "(data / non-Rust artifact)".into(),
                                    ink: Ink::Dim,
                                    font: Font::Mono,
                                    size: 9.8,
                                    centered: false,
                                },
                            ],
                        });
                    }
                }
                let base = rel_path.rsplit('/').next().unwrap_or(rel_path.as_str());
                let display_name = if base_counts.get(base).copied().unwrap_or(0) > 1 {
                    let parts: Vec<&str> = rel_path.split('/').collect();
                    if parts.len() >= 2 {
                        format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
                    } else {
                        base.to_string()
                    }
                } else {
                    base.to_string()
                };
                unboxed_files.push(UnboxedFile {
                    idx: fi,
                    name: display_name,
                    loc: *floc,
                    anchor: [f_top_p.x, f_top_p.y],
                    plate_hex: f_kc.plate_hex,
                    accent_hex: f_kc.border_hex,
                    fg_hex: f_kc.fg_hex,
                });
            }

            // 3c. Intra-crate `use crate::...` local dependency arches inside the courtyard!
            let root = Path::new(&atlas.path);
            let mut intra_edges: HashSet<(String, String)> = HashSet::new();
            for (rel_path, _) in &files {
                if !rel_path.ends_with(".rs") {
                    continue;
                }
                let Some(src_stem) = Path::new(rel_path).file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Ok(src_text) = std::fs::read_to_string(root.join(rel_path)) else {
                    continue;
                };
                for line in src_text.lines().take(260) {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("use crate::") {
                        let target_mod = rest
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .next()
                            .unwrap_or("");
                        if !target_mod.is_empty()
                            && target_mod != src_stem
                            && file_tops_3d.contains_key(target_mod)
                        {
                            intra_edges.insert((src_stem.to_string(), target_mod.to_string()));
                        }
                    } else if let Some(rest) = trimmed.strip_prefix("mod ") {
                        let target_mod = rest
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .next()
                            .unwrap_or("");
                        if !target_mod.is_empty()
                            && target_mod != src_stem
                            && file_tops_3d.contains_key(target_mod)
                        {
                            intra_edges.insert((src_stem.to_string(), target_mod.to_string()));
                        }
                    }
                }
            }
            let sel_stem = frame
                .selected_file
                .and_then(|fi| files.get(fi))
                .and_then(|(p, _)| Path::new(p).file_stem().and_then(|s| s.to_str()))
                .map(str::to_string);
            for (from_stem, to_stem) in intra_edges {
                let (Some(&p0), Some(&p1)) = (file_tops_3d.get(&from_stem), file_tops_3d.get(&to_stem)) else {
                    continue;
                };
                let is_sel_edge = sel_stem
                    .as_deref()
                    .is_some_and(|s| s == from_stem || s == to_stem);
                let span = (p0[0] - p1[0]).hypot(p0[2] - p1[2]);
                let mid = [(p0[0] + p1[0]) * 0.5, p0[1].max(p1[1]) + 28.0 + span * 0.12, (p0[2] + p1[2]) * 0.5];
                let curve3d = holten_bundle_points(&[p0, mid, mid, p1], 0.55, 10);
                let mut pts2d = Vec::new();
                let mut dsum = 0.0;
                for p in curve3d {
                    if let Some(proj) = project_target(camera, p, frame.w, frame.h) {
                        pts2d.push([proj.x, proj.y]);
                        dsum += proj.depth;
                    }
                }
                if pts2d.len() >= 2 {
                    let centre = pts2d[pts2d.len() / 2];
                    items.push(SceneItem {
                        target: None,
                        depth: dsum / pts2d.len() as f32 - 22.0,
                        alpha: if sel_stem.is_some() && !is_sel_edge { 0.25 } else { 0.88 },
                        centre,
                        hit_radius: 0.0,
                        drawings: vec![Drawing::HexPath {
                            points: pts2d,
                            hex: if is_sel_edge { 0xf2a65a } else { 0xe8efe4 },
                            alpha: 0.92,
                            width: if is_sel_edge { 2.4 } else { 1.35 },
                            dash: None,
                        }],
                    });
                }
            }
        }
    }

    // Helper: when a crate is unboxed, terminate macro inter-crate arches cleanly on its
    // outer retaining wall rather than poking into the middle of its interior file seams!
    let unboxed_id = if !unboxed_files.is_empty() {
        frame.focused
    } else {
        None
    };
    let anchor_for = |mid: usize, peer: [f32; 3]| -> [f32; 3] {
        let base = positions[&mid];
        if unboxed_id != Some(mid) {
            return base;
        }
        let cell = &atlas.voronoi_cells[mid];
        let cx = cell.centroid[0] as f32;
        let cz = cell.centroid[1] as f32;
        let dx = peer[0] - cx;
        let dz = peer[2] - cz;
        let n = cell.polygon.len();
        let mut best_t = f32::INFINITY;
        for i in 0..n {
            let [x0, z0] = cell.polygon[i];
            let [x1, z1] = cell.polygon[(i + 1) % n];
            let ax = cx + (x0 as f32 - cx) * 0.94;
            let az = cz + (z0 as f32 - cz) * 0.94;
            let bx = cx + (x1 as f32 - cx) * 0.94;
            let bz = cz + (z1 as f32 - cz) * 0.94;
            let ex = bx - ax;
            let ez = bz - az;
            let denom = dx * ez - dz * ex;
            if denom.abs() < 1e-6 {
                continue;
            }
            let t = ((ax - cx) * ez - (az - cz) * ex) / denom;
            let s = ((ax - cx) * dz - (az - cz) * dx) / denom;
            if t > 0.0 && (0.0..=1.0).contains(&s) && t < best_t {
                best_t = t;
            }
        }
        if best_t.is_finite() {
            [cx + dx * best_t, PLAIN_Y + 22.0, cz + dz * best_t]
        } else {
            [cx, PLAIN_Y + 22.0, cz]
        }
    };

    // 4. Elevated 3D dependency arches (Holten-style, Bézier) over the Voronoi floor.
    let sky_hub = [0.0, PLAIN_Y + 460.0, 0.0];
    for &(u, v) in &dep_edges {
        let (Some(&pa_raw), Some(&pb_raw)) = (positions.get(&u), positions.get(&v)) else {
            continue;
        };
        let pa = anchor_for(u, pb_raw);
        let pb = anchor_for(v, pa_raw);
        let ma = &commit.modules[u];
        let mb = &commit.modules[v];
        if ma.loc <= 0 || mb.loc <= 0 {
            continue;
        }
        let is_focused = frame.focused == Some(u) || frame.focused == Some(v);
        let active = ma.touched || mb.touched || is_focused;
        let beta = if is_focused { 0.28 } else { 0.80 };
        let span = (pa[0] - pb[0]).hypot(pa[2] - pb[2]);
        let lift = 140.0 + span * 0.14;
        let ctrl = [
            pa,
            [
                (pa[0] + sky_hub[0]) * 0.5,
                pa[1].max(pb[1]) + lift,
                (pa[2] + sky_hub[2]) * 0.5,
            ],
            [
                (pb[0] + sky_hub[0]) * 0.5,
                pa[1].max(pb[1]) + lift,
                (pb[2] + sky_hub[2]) * 0.5,
            ],
            pb,
        ];
        let curve3d = holten_bundle_points(&ctrl, beta, 14);
        let mut pts2d = Vec::new();
        let mut dsum = 0.0;
        for p in curve3d {
            if let Some(proj) = project_target(camera, p, frame.w, frame.h) {
                pts2d.push([proj.x, proj.y]);
                dsum += proj.depth;
            }
        }
        if pts2d.len() < 2 {
            continue;
        }
        let hue = module_palette_hue(&ma.name, ma.kind);
        let blast_hit = blast_rep
            .as_ref()
            .is_some_and(|br| br.contains(u) && br.contains(v));
        let hex = if blast_hit {
            0xf2a65a
        } else {
            edge_hex(hue)
        };
        let alpha = if blast_rep.is_some() {
            if blast_hit { 0.98 } else { 0.08 }
        } else if frame.scan.is_some() {
            if active { 0.92 } else { 0.06 }
        } else if is_focused {
            0.95
        } else if active {
            0.78
        } else {
            0.22
        };
        let width = if blast_hit {
            2.6
        } else if is_focused {
            2.3
        } else if active {
            1.6
        } else {
            0.95
        };
        let mut drawings = vec![Drawing::HexPath {
            points: pts2d.clone(),
            hex,
            alpha: 0.90,
            width,
            dash: None,
        }];
        if !frame.reduced_motion && !frame.camera_moving && active {
            let phase = (frame.t * 0.34 + (u as f32) * 0.19).rem_euclid(1.0);
            if let Some([p0, p1]) = fixed_length_particle(&pts2d, phase, 14.0) {
                drawings.push(Drawing::HexPath {
                    points: vec![p0, p1],
                    hex: 0xf4f7ec,
                    alpha: 0.95,
                    width: width + 1.3,
                    dash: None,
                });
            }
        }
        let centre = pts2d[pts2d.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / pts2d.len() as f32 - 30.0,
            alpha,
            centre,
            hit_radius: 0.0,
            drawings,
        });
    }

    // 5. Co-Change vs. Static-Import "Ghost Arches" (hidden evolutionary coupling!).
    for c in &commit.couplings {
        let key = (c.a.min(c.b), c.a.max(c.b));
        if static_pairs.contains(&key) {
            continue; // Already explained by a real static import!
        }
        let (Some(&pa_raw), Some(&pb_raw)) = (positions.get(&c.a), positions.get(&c.b)) else {
            continue;
        };
        let pa = anchor_for(c.a, pb_raw);
        let pb = anchor_for(c.b, pa_raw);
        if commit.modules[c.a].loc <= 0 || commit.modules[c.b].loc <= 0 {
            continue;
        }
        let is_focused = frame.focused == Some(c.a) || frame.focused == Some(c.b);
        let span = (pa[0] - pb[0]).hypot(pa[2] - pb[2]);
        let arch_y = pa[1].max(pb[1]) + 220.0 + span * 0.18;
        let mid = [(pa[0] + pb[0]) * 0.5, arch_y, (pa[2] + pb[2]) * 0.5];
        let ctrl = [pa, mid, mid, pb];
        let curve3d = holten_bundle_points(&ctrl, 0.72, 12);
        let mut pts2d = Vec::new();
        let mut dsum = 0.0;
        for p in curve3d {
            if let Some(proj) = project_target(camera, p, frame.w, frame.h) {
                pts2d.push([proj.x, proj.y]);
                dsum += proj.depth;
            }
        }
        if pts2d.len() < 2 {
            continue;
        }
        let pulse = if frame.reduced_motion {
            0.75
        } else {
            0.55 + 0.35 * (frame.t * 2.2 + c.a as f32).sin().abs()
        };
        let ghost_blast = blast_rep.as_ref().is_some_and(|br| {
            (c.a == br.source_id && br.cochange_ghosts.contains(&c.b))
                || (c.b == br.source_id && br.cochange_ghosts.contains(&c.a))
        });
        let alpha = if blast_rep.is_some() {
            if ghost_blast { 0.98 } else { 0.06 }
        } else if is_focused {
            0.95
        } else if frame.scan.is_some() {
            0.85 * pulse
        } else {
            0.52 * pulse
        };
        let centre = pts2d[pts2d.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / pts2d.len() as f32 - 45.0,
            alpha,
            centre,
            hit_radius: 0.0,
            drawings: vec![Drawing::HexPath {
                points: pts2d,
                hex: if ghost_blast { 0xe56be8 } else { edge_hex(PaletteHue::Core) },
                alpha: 1.0,
                width: if ghost_blast { 2.6 } else if is_focused { 2.0 } else { 1.3 },
                dash: Some([6.0, 5.0]),
            }],
        });
    }

    // 6. Temporally Stable Left & Right Boundary Labeling Rails:
    //    - When a crate is unboxed (Focus-Fly), dedicate the rails to its interior `.rs` files!
    //    - Otherwise, display workspace crates cleanly.
    let mut left_rail: Vec<RailLabel> = Vec::new();
    let mut right_rail: Vec<RailLabel> = Vec::new();
    let rail_w = 186.0_f32;
    let margin = 14.0_f32;
    let left_edge_x = margin + rail_w;
    let right_edge_x = (frame.w - margin - rail_w).max(left_edge_x + 40.0);
    let max_per_rail = (((frame.h - 110.0) / 28.0).floor() as usize).clamp(4, 15);

    if !unboxed_files.is_empty() {
        for uf in unboxed_files {
            let key = 10_000_u64 + uf.idx as u64;
            let side = boundary.assign_side(key, uf.anchor[0], frame.w);
            let bucket = match side {
                RailSide::Left => &mut left_rail,
                RailSide::Right => &mut right_rail,
            };
            if bucket.len() >= max_per_rail {
                continue;
            }
            let loc_tag = if uf.loc >= 1000 {
                format!("{:.1}k", uf.loc as f32 / 1000.0)
            } else {
                format!("{}", uf.loc)
            };
            let text = format!("{} · {loc_tag}", uf.name);
            let prev_y = boundary.prev_y.get(&key).copied().unwrap_or(uf.anchor[1]);
            let prev_rank = boundary.prev_rank.get(&key).copied().unwrap_or(uf.idx);
            bucket.push(RailLabel {
                id: key,
                text,
                accent_hex: uf.accent_hex,
                fg_hex: uf.fg_hex,
                plate_hex: uf.plate_hex,
                anchor_px: uf.anchor,
                y_center: prev_y,
                prev_y,
                prev_rank,
                worth: uf.loc as f32,
            });
        }
    } else {
        let mut ranked: Vec<(usize, f32)> = commit
            .modules
            .iter()
            .filter_map(|m| {
                let _ = prism_tops_2d.get(&m.id)?;
                let patina = patina_of(m.id);
                let is_focused = frame.focused == Some(m.id);
                let mut worth = (m.loc.max(1) as f32).ln() * 14.0 + patina * 140.0;
                if m.touched {
                    worth += 420.0;
                }
                if is_focused {
                    worth += 1000.0;
                }
                if m.loc <= 0 {
                    worth = if m.touched { 280.0 } else { 45.0 };
                }
                if boundary.prev_rank.contains_key(&(m.id as u64)) {
                    worth *= 1.15;
                }
                Some((m.id, worth))
            })
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));

        for (mid, worth) in ranked {
            let m = &commit.modules[mid];
            let anchor = prism_tops_2d[&mid];
            let side = boundary.assign_side(mid as u64, anchor[0], frame.w);
            let bucket = match side {
                RailSide::Left => &mut left_rail,
                RailSide::Right => &mut right_rail,
            };
            if bucket.len() >= max_per_rail {
                continue;
            }
            let patina = patina_of(mid);
            let is_focused = frame.focused == Some(mid);
            let hue = module_palette_hue(&m.name, m.kind);
            let kc = keycap_patina_colors(hue, if is_focused { 1.0 } else { patina.max(0.18) });
            let short_name = m.name.rsplit('/').next().unwrap_or(&m.name);
            let loc_tag = if m.loc <= 0 {
                "extinct".into()
            } else if m.loc >= 1000 {
                format!("{:.1}k", m.loc as f32 / 1000.0)
            } else {
                format!("{}", m.loc)
            };
            let text = format!("{} {} · {}", module_texton(m.kind), short_name, loc_tag);
            let prev_y = boundary.prev_y.get(&(mid as u64)).copied().unwrap_or(anchor[1]);
            let prev_rank = boundary
                .prev_rank
                .get(&(mid as u64))
                .copied()
                .unwrap_or(usize::MAX);
            bucket.push(RailLabel {
                id: mid as u64,
                text,
                accent_hex: kc.border_hex,
                fg_hex: kc.fg_hex,
                plate_hex: kc.plate_hex,
                anchor_px: anchor,
                y_center: prev_y,
                prev_y,
                prev_rank,
                worth,
            });
        }
    }

    let y_min = 36.0;
    let y_max = (frame.h - 24.0).max(y_min + 60.0);
    layout_rail_temporally_stable(&mut left_rail, left_edge_x, y_min, y_max, 26.0);
    layout_rail_temporally_stable(&mut right_rail, right_edge_x, y_min, y_max, 26.0);
    boundary.record_rail(&left_rail);
    boundary.record_rail(&right_rail);

    // Emit boundary-rail badges and uncrossed leader lines in foreground (`depth = -1000`).
    let mut emit_rail = |labels: &[RailLabel], is_left: bool| {
        for lbl in labels {
            let rail_x = if is_left { left_edge_x } else { right_edge_x };
            let box_cx = if is_left {
                margin + rail_w * 0.5
            } else {
                frame.w - margin - rail_w * 0.5
            };
            let (item_target, is_focused) = if lbl.id >= 10_000 {
                let fi = (lbl.id - 10_000) as usize;
                (Target::Outpost(fi), frame.selected_file == Some(fi))
            } else {
                (Target::Node(lbl.id as usize), frame.focused == Some(lbl.id as usize))
            };
            items.push(SceneItem {
                target: Some(item_target),
                depth: -1000.0,
                alpha: 1.0,
                centre: [box_cx, lbl.y_center],
                hit_radius: rail_w * 0.45,
                drawings: vec![
                    Drawing::HexPath {
                        points: vec![lbl.anchor_px, [rail_x, lbl.y_center]],
                        hex: lbl.accent_hex,
                        alpha: if is_focused { 0.95 } else { 0.52 },
                        width: if is_focused { 1.6 } else { 0.95 },
                        dash: None,
                    },
                    Drawing::Dot {
                        at: lbl.anchor_px,
                        radius: if is_focused { 3.5 } else { 2.2 },
                        ink: Ink::Ink,
                    },
                    Drawing::Keycap {
                        at: [box_cx, lbl.y_center],
                        size: [rail_w, 22.0],
                        plate_hex: lbl.plate_hex,
                        border_hex: lbl.accent_hex,
                        fg_hex: lbl.fg_hex,
                        glyph: lbl.text.clone(),
                        font_size: 10.5,
                    },
                ],
            });
        }
    };
    emit_rail(&left_rail, true);
    emit_rail(&right_rail, false);

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    (Scene { items }, positions)
}
