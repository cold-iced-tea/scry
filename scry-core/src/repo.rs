use crate::scene::{Drawing, Font, Ink, Scene, SceneItem, Target};
use crate::space::{project, project_fly, Camera, FlyCamera, LOOK_Y, PLAIN_Y};
use std::collections::{BTreeMap, HashMap};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoAtlas {
    pub name: String,
    pub path: String,
    pub frames: Vec<CommitFrame>,
    /// Real static dependency edges `(from_module_name, to_module_name)` parsed from Cargo.toml.
    pub static_deps: Vec<(String, String)>,
    /// Public symbols (`fn`, `struct`, `enum`) per relative file path for close-up Semantic LOD.
    pub file_symbols: HashMap<String, Vec<String>>,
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
    pub scan: Option<f32>,
}

fn module_for_path(rel_path: &str) -> String {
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

/// Parse `git log --numstat --reverse --format="COMMIT|%h|%at|%s"` output into a 4D `RepoAtlas`.
pub fn parse_git_numstat(name: &str, path: &str, raw: &str) -> RepoAtlas {
    struct RawCommit {
        hash: String,
        timestamp: i64,
        subject: String,
        changes: Vec<(String, i64, i64)>,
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
            // Skip lockfiles so LOC reflects real source/docs.
            if file.ends_with("Cargo.lock") || file.ends_with("package-lock.json") {
                continue;
            }
            cur.changes.push((file.to_string(), added, deleted));
        }
    }

    // Assign stable IDs to every module encountered across history.
    let mut mod_ids: BTreeMap<String, usize> = BTreeMap::new();
    for c in &raw_commits {
        for (file, _, _) in &c.changes {
            let m = module_for_path(file);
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
    let mut frames: Vec<CommitFrame> = Vec::with_capacity(raw_commits.len());

    for (idx, c) in raw_commits.into_iter().enumerate() {
        let mut commit_added = 0_i64;
        let mut commit_deleted = 0_i64;
        let mut mod_delta: HashMap<usize, i64> = HashMap::new();

        for (file, added, deleted) in c.changes {
            commit_added += added;
            commit_deleted += deleted;
            let entry = file_loc.entry(file.clone()).or_insert(0);
            *entry = (*entry + added - deleted).max(0);
            let mid = mod_ids[&module_for_path(&file)];
            *mod_delta.entry(mid).or_insert(0) += added - deleted;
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

    RepoAtlas {
        name: name.to_string(),
        path: path.to_string(),
        frames,
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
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

/// Scan `Cargo.toml` manifests in a workspace to extract real crate-to-crate dependency edges.
fn discover_cargo_deps(repo_path: &Path) -> Vec<(String, String)> {
    let mut manifests: Vec<(String, std::path::PathBuf)> = Vec::new();
    let root_toml = repo_path.join("Cargo.toml");
    if root_toml.is_file() {
        manifests.push(("src".into(), root_toml));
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

    // Build lookup from crate package name -> module key (e.g., "summonr-core" -> "crates/summonr-core").
    let mut pkg_to_mod: HashMap<String, String> = HashMap::new();
    for (mod_key, _) in &manifests {
        if let Some(pkg) = mod_key.rsplit('/').next() {
            pkg_to_mod.insert(pkg.to_string(), mod_key.clone());
        }
    }

    let mut edges = Vec::new();
    for (from_mod, toml_path) in &manifests {
        let Ok(text) = std::fs::read_to_string(toml_path) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || !trimmed.contains('=') {
                continue;
            }
            let dep_key = trimmed.split('=').next().unwrap_or("").trim();
            if let Some(target_mod) = pkg_to_mod.get(dep_key) {
                if target_mod != from_mod && !edges.iter().any(|e| e == &(from_mod.clone(), target_mod.clone())) {
                    edges.push((from_mod.clone(), target_mod.clone()));
                }
            }
        }
    }
    edges
}

/// Index a real local Git repository into a 4D `RepoAtlas` (last `max_commits` commits).
pub fn index_git_repo(repo_path: &Path, max_commits: usize) -> Result<RepoAtlas, String> {
    let limit = format!("-n{}", max_commits.max(1));
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args([
            "log",
            &limit,
            "--numstat",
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
    atlas.static_deps = discover_cargo_deps(repo_path);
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

/// First-person free-fly 3D/4D layout with Semantic Level-of-Detail (LOD):
/// - Far (`dist > 1450`): clean architectural crate beacons & dependency zip-lines.
/// - Mid (`dist <= 1450`): real source files bloom around the crate with filenames.
/// - Close (`dist <= 750`): real `pub fn` / `struct` symbols materialize around nearby files.
///
/// Returns `(Scene, module_world_positions)` so the viewer can smoothly zip-line to any module.
pub fn layout_repo_fly(
    atlas: &RepoAtlas,
    camera: &FlyCamera,
    frame: &RepoFlyFrame,
) -> (Scene, HashMap<usize, [f32; 3]>) {
    let mut items = Vec::new();
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    let Some(commit) = atlas
        .frames
        .get(frame.commit_idx.min(atlas.frames.len().saturating_sub(1)))
    else {
        return (Scene::default(), positions);
    };

    // 0. Horizon terrain grid below (`PLAIN_Y`) so flying has strong speed & altitude cues.
    let mut grid_drawings = Vec::new();
    let step = 400.0_f32;
    let extent = 2400.0_f32;
    let mut gx = -extent;
    while gx <= extent {
        let mut pts = Vec::new();
        let mut gz = -extent;
        while gz <= extent {
            if let Some(p) = project_fly(camera, [gx, PLAIN_Y, gz], frame.w, frame.h) {
                pts.push([p.x, p.y]);
            } else if pts.len() >= 2 {
                grid_drawings.push(Drawing::Path {
                    points: std::mem::take(&mut pts),
                    ink: Ink::Rule,
                    alpha: 0.45,
                    width: 0.85,
                    dash: None,
                });
            } else {
                pts.clear();
            }
            gz += step;
        }
        if pts.len() >= 2 {
            grid_drawings.push(Drawing::Path {
                points: pts,
                ink: Ink::Rule,
                alpha: 0.45,
                width: 0.85,
                dash: None,
            });
        }
        gx += step;
    }
    let mut gz = -extent;
    while gz <= extent {
        let mut pts = Vec::new();
        let mut gx2 = -extent;
        while gx2 <= extent {
            if let Some(p) = project_fly(camera, [gx2, PLAIN_Y, gz], frame.w, frame.h) {
                pts.push([p.x, p.y]);
            } else if pts.len() >= 2 {
                grid_drawings.push(Drawing::Path {
                    points: std::mem::take(&mut pts),
                    ink: Ink::Rule,
                    alpha: 0.45,
                    width: 0.85,
                    dash: None,
                });
            } else {
                pts.clear();
            }
            gx2 += step;
        }
        if pts.len() >= 2 {
            grid_drawings.push(Drawing::Path {
                points: pts,
                ink: Ink::Rule,
                alpha: 0.45,
                width: 0.85,
                dash: None,
            });
        }
        gz += step;
    }
    items.push(SceneItem {
        target: None,
        depth: 50_000.0,
        alpha: if frame.scan.is_some() { 0.10 } else { 0.28 },
        centre: [frame.w * 0.5, frame.h * 0.85],
        hit_radius: 0.0,
        drawings: grid_drawings,
    });

    // 1. Place crates in spacious 3D architectural zones (generous room to fly between & inside them!).
    let layer_ys = [
        PLAIN_Y + 180.0, // Horizon · docs & tests
        LOOK_Y - 140.0,  // Foundations
        LOOK_Y + 180.0,  // Core & authority
        LOOK_Y + 500.0,  // Clients & UI
    ];
    let mut layers: [Vec<usize>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let mut name_to_id: HashMap<String, usize> = HashMap::new();
    for m in &commit.modules {
        layers[architectural_layer(&m.name, m.kind)].push(m.id);
        name_to_id.insert(m.name.clone(), m.id);
    }

    let max_churn = commit.modules.iter().map(|m| m.churn).max().unwrap_or(1).max(1);
    for (layer_idx, mod_ids) in layers.iter().enumerate() {
        let base_y = layer_ys[layer_idx];
        let count = mod_ids.len().max(1);
        for (i, &mid) in mod_ids.iter().enumerate() {
            let m = &commit.modules[mid];
            let frac = if count == 1 {
                0.5
            } else {
                i as f32 / (count - 1) as f32
            };
            let x = (frac - 0.5) * 2600.0;
            let z = ((frac - 0.5).powi(2) - 0.15) * 1400.0
                + if layer_idx.is_multiple_of(2) { -320.0 } else { 320.0 };
            let y = if m.loc <= 0 {
                PLAIN_Y + 45.0
            } else {
                base_y + ((m.churn as f32 / max_churn as f32) - 0.5) * 90.0
            };
            positions.insert(mid, [x, y, z]);
        }
    }

    // 2. Real Cargo.toml dependency zip-line cables between crates.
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
            (pa[1] + pb[1]) * 0.5 + 110.0,
            (pa[2] + pb[2]) * 0.5 - 120.0,
        ];
        let steps = 16;
        let mut pts = Vec::new();
        let mut dsum = 0.0;
        for i in 0..=steps {
            let s = i as f32 / steps as f32;
            let inv = 1.0 - s;
            let p = [
                inv * inv * pa[0] + 2.0 * inv * s * ctrl[0] + s * s * pb[0],
                inv * inv * pa[1] + 2.0 * inv * s * ctrl[1] + s * s * pb[1],
                inv * inv * pa[2] + 2.0 * inv * s * ctrl[2] + s * s * pb[2],
            ];
            if let Some(proj) = project_fly(camera, p, frame.w, frame.h) {
                pts.push([proj.x, proj.y]);
                dsum += proj.depth;
            }
        }
        if pts.len() < 2 {
            continue;
        }
        let alpha = if frame.scan.is_some() {
            if active { 0.9 } else { 0.12 }
        } else if active {
            0.85
        } else {
            0.35
        };
        let centre = pts[pts.len() / 2];
        items.push(SceneItem {
            target: None,
            depth: dsum / pts.len() as f32,
            alpha,
            centre,
            hit_radius: 0.0,
            drawings: vec![Drawing::Path {
                points: pts,
                ink: if active { Ink::ApricotBright } else { Ink::Violet },
                alpha: 0.85,
                width: if active { 2.0 } else { 1.1 },
                dash: if active { None } else { Some([5.0, 5.0]) },
            }],
        });
    }

    // 3. Render each module with distance-driven Semantic LOD!
    let golden_angle = 2.399_963_2_f32;
    for m in &commit.modules {
        let pos = positions[&m.id];
        let dist = camera.distance_to(pos);
        let is_hot = m.touched || (m.churn as f32 / max_churn as f32) > 0.60;
        let alpha = if frame.scan.is_some() {
            if is_hot { 1.0 } else { 0.15 }
        } else if m.loc <= 0 {
            0.26
        } else {
            0.96
        };
        let spectral = if m.loc <= 0 {
            Ink::Faint
        } else if m.touched {
            if m.delta_in_commit < 0 { Ink::Rubric } else { Ink::ApricotBright }
        } else {
            module_ink(m.kind)
        };

        // 3a. Semantic LOD Tier 2 & 3: As you fly inside `dist <= 1650`, real files materialize around you!
        if m.loc > 0 && dist <= 1650.0 {
            let lod_alpha = ((1650.0 - dist) / 500.0).clamp(0.15, 1.0) * alpha;
            let show_file_names = dist <= 1250.0;
            let show_symbols = dist <= 780.0;

            for (fi, (rel_path, floc)) in m.top_files.iter().take(16).enumerate() {
                let a = fi as f32 * golden_angle + (m.id as f32) * 0.7;
                let r = 95.0 + (fi as f32).sqrt() * 88.0;
                let elev = ((fi as f32 * 1.1).sin()) * 110.0;
                let fpos = [pos[0] + r * a.cos(), pos[1] + elev, pos[2] + r * a.sin()];
                let Some(fp) = project_fly(camera, fpos, frame.w, frame.h) else {
                    continue;
                };
                let mut fdraw = Vec::new();
                if let Some(hub_p) = project_fly(camera, pos, frame.w, frame.h) {
                    fdraw.push(Drawing::Path {
                        points: vec![[hub_p.x, hub_p.y], [fp.x, fp.y]],
                        ink: Ink::Rule,
                        alpha: 0.6,
                        width: 0.9,
                        dash: None,
                    });
                }
                let star_sz = ((10.0 + (*floc as f32).max(1.0).ln() * 1.1) * (fp.scale / 0.85))
                    .clamp(8.0, 22.0);
                fdraw.push(Drawing::Text {
                    at: [fp.x, fp.y + star_sz * 0.35],
                    text: if *floc >= 1200 { "✦" } else { "✧" }.into(),
                    ink: if *floc >= 1500 { Ink::Violet } else { spectral },
                    font: Font::Mono,
                    size: star_sz,
                    centered: true,
                });
                if show_file_names {
                    let short = rel_path.rsplit('/').next().unwrap_or(rel_path);
                    fdraw.push(Drawing::Text {
                        at: [fp.x, fp.y - star_sz * 0.65],
                        text: format!("{short} ({floc})"),
                        ink: Ink::Ink,
                        font: Font::Mono,
                        size: 11.0,
                        centered: true,
                    });
                }
                // Semantic LOD Tier 3: Close-up real Rust `pub fn` / `struct` landmarks!
                if show_symbols {
                    if let Some(syms) = atlas.file_symbols.get(rel_path) {
                        for (si, sym) in syms.iter().take(4).enumerate() {
                            fdraw.push(Drawing::Text {
                                at: [fp.x, fp.y + 16.0 + (si as f32) * 13.0],
                                text: sym.clone(),
                                ink: Ink::Dim,
                                font: Font::Mono,
                                size: 10.0,
                                centered: true,
                            });
                        }
                    }
                }
                items.push(SceneItem {
                    target: None,
                    depth: fp.depth,
                    alpha: lod_alpha,
                    centre: [fp.x, fp.y],
                    hit_radius: 0.0,
                    drawings: fdraw,
                });
            }
        }

        // 3b. Module beacon (always visible in front of camera).
        let Some(proj) = project_fly(camera, pos, frame.w, frame.h) else {
            continue;
        };
        let mag_r = (6.5 + (m.loc as f32).max(1.0).ln() * 1.4).clamp(6.0, 22.0);
        let pulse = if m.touched && !frame.reduced_motion {
            4.5 * (frame.t * 3.0).sin().abs()
        } else {
            0.0
        };
        let mut drawings = Vec::new();
        if let Some(floor_p) = project_fly(camera, [pos[0], PLAIN_Y, pos[2]], frame.w, frame.h) {
            drawings.push(Drawing::Path {
                points: vec![[proj.x, proj.y], [floor_p.x, floor_p.y]],
                ink: Ink::Faint,
                alpha: 0.35,
                width: 0.9,
                dash: Some([2.0, 5.0]),
            });
        }
        drawings.push(Drawing::Dot {
            at: [proj.x, proj.y],
            radius: mag_r + 5.0 + pulse,
            ink: if m.touched {
                if m.delta_in_commit < 0 { Ink::Rubric } else { Ink::Apricot }
            } else {
                Ink::VioletDeep
            },
        });
        drawings.push(Drawing::Text {
            at: [proj.x, proj.y + 7.0],
            text: if m.loc <= 0 { "·" } else { "✦" }.into(),
            ink: spectral,
            font: Font::Mono,
            size: (mag_r * 1.5).clamp(14.0, 26.0),
            centered: true,
        });
        let short_name = m.name.rsplit('/').next().unwrap_or(&m.name);
        let label = if m.loc <= 0 {
            format!("{short_name} (extinct)")
        } else if m.loc >= 1000 {
            format!("{short_name} · {:.1}k", m.loc as f32 / 1000.0)
        } else {
            format!("{short_name} · {}", m.loc)
        };
        drawings.push(Drawing::Text {
            at: [proj.x, proj.y - mag_r - 12.0],
            text: label,
            ink: if m.touched { Ink::Ink } else { Ink::Ink2 },
            font: Font::SmallCaps,
            size: 13.0,
            centered: true,
        });

        items.push(SceneItem {
            target: Some(Target::Node(m.id)),
            depth: proj.depth,
            alpha,
            centre: [proj.x, proj.y],
            hit_radius: (mag_r + 12.0).max(24.0),
            drawings,
        });
    }

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    (Scene { items }, positions)
}
