use crate::scene::{Drawing, Font, Ink, Scene, SceneItem, Target};
use crate::space::{project, Camera, LOOK_Y, PLAIN_Y};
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
            top.truncate(6);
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
    }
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
    let atlas = parse_git_numstat(&name, &repo_path.display().to_string(), &raw);
    if atlas.frames.is_empty() {
        return Err("no commits found in repository".into());
    }
    Ok(atlas)
}

/// 3D/4D Constellation layout for a `RepoAtlas` at `frame.commit_idx`.
pub fn layout_repo_atlas(atlas: &RepoAtlas, camera: &Camera, frame: &RepoFrame) -> Scene {
    let mut items = Vec::new();
    let Some(commit) = atlas
        .frames
        .get(frame.commit_idx.min(atlas.frames.len().saturating_sub(1)))
    else {
        return Scene::default();
    };

    // 0. 3D reference shore grid (deleted/zero-LOC modules rest here as graveyard embers).
    let shore_alpha = if frame.scan.is_some() { 0.12 } else { 0.24 };
    let grid_x = [-1200.0_f32, -800.0, -400.0, 0.0, 400.0, 800.0, 1200.0];
    let grid_z = [-900.0_f32, -600.0, -300.0, 0.0, 300.0, 600.0, 900.0];
    let mut shore = Vec::new();
    for &gx in &grid_x {
        let p0 = project(camera, [gx, PLAIN_Y, -900.0], frame.w, frame.h);
        let p1 = project(camera, [gx, PLAIN_Y, 900.0], frame.w, frame.h);
        shore.push(Drawing::Path {
            points: vec![[p0.x, p0.y], [p1.x, p1.y]],
            ink: Ink::Rule,
            alpha: 0.75,
            width: 0.9,
            dash: None,
        });
    }
    for &gz in &grid_z {
        let p0 = project(camera, [-1200.0, PLAIN_Y, gz], frame.w, frame.h);
        let p1 = project(camera, [1200.0, PLAIN_Y, gz], frame.w, frame.h);
        shore.push(Drawing::Path {
            points: vec![[p0.x, p0.y], [p1.x, p1.y]],
            ink: Ink::Rule,
            alpha: 0.75,
            width: 0.9,
            dash: None,
        });
    }
    items.push(SceneItem {
        target: None,
        depth: 10_000.0,
        alpha: shore_alpha,
        centre: [frame.w * 0.5, frame.h * 0.85],
        hit_radius: 0.0,
        drawings: shore,
    });

    let max_churn = commit.modules.iter().map(|m| m.churn).max().unwrap_or(1).max(1);
    let n_mods = commit.modules.len().max(1);

    // 1. Place each module on a 3D orbital constellation (core inward, docs/other outward,
    //    height lifted by churn, deleted/empty modules resting on PLAIN_Y).
    let mut positions: HashMap<usize, [f32; 3]> = HashMap::new();
    for (idx, m) in commit.modules.iter().enumerate() {
        let ang = (idx as f32 / n_mods as f32) * std::f32::consts::TAU
            + if frame.reduced_motion {
                0.0
            } else {
                frame.t * 0.04
            };
        let orbit_r = match m.kind {
            ModuleKind::Core => 420.0,
            ModuleKind::Authority => 620.0,
            ModuleKind::Ui => 780.0,
            ModuleKind::Tests => 920.0,
            ModuleKind::Docs | ModuleKind::Other => 1060.0,
        };
        let x = orbit_r * ang.cos();
        let z = orbit_r * ang.sin();
        let y = if m.loc <= 0 {
            PLAIN_Y + 12.0 // Removed/empty module rests on the graveyard shore!
        } else {
            let churn_lift = (m.churn as f32 / max_churn as f32) * 340.0;
            LOOK_Y - 80.0 + churn_lift
        };
        positions.insert(m.id, [x, y, z]);
    }

    // 2. Draw co-change coupling tethers between modules.
    for c in &commit.couplings {
        let (Some(&pa), Some(&pb)) = (positions.get(&c.a), positions.get(&c.b)) else {
            continue;
        };
        let ma = &commit.modules[c.a];
        let mb = &commit.modules[c.b];
        if ma.loc <= 0 || mb.loc <= 0 {
            continue;
        }
        let active_edge = ma.touched && mb.touched;
        let p_a = project(camera, pa, frame.w, frame.h);
        let p_b = project(camera, pb, frame.w, frame.h);
        let width = (0.9 + (c.weight as f32).ln().max(0.0) * 0.9).clamp(0.9, 3.6);
        let alpha = if frame.scan.is_some() {
            if active_edge { 0.9 } else { 0.14 }
        } else if active_edge {
            0.9
        } else {
            0.35
        };
        items.push(SceneItem {
            target: None,
            depth: (p_a.depth + p_b.depth) * 0.5,
            alpha,
            centre: [(p_a.x + p_b.x) * 0.5, (p_a.y + p_b.y) * 0.5],
            hit_radius: 0.0,
            drawings: vec![Drawing::Path {
                points: vec![[p_a.x, p_a.y], [p_b.x, p_b.y]],
                ink: if active_edge { Ink::ApricotBright } else { Ink::Violet },
                alpha: 0.85,
                width,
                dash: if active_edge { None } else { Some([4.0, 4.0]) },
            }],
        });
    }

    // 3. Draw each module body (drop-tether to shore, LOC-scaled halo, glyph, label, commit diff).
    for m in &commit.modules {
        let pos = positions[&m.id];
        let proj = project(camera, pos, frame.w, frame.h);
        let floor = project(camera, [pos[0], PLAIN_Y, pos[2]], frame.w, frame.h);
        let is_hot = m.touched || (m.churn as f32 / max_churn as f32) > 0.65;
        let alpha = if frame.scan.is_some() {
            if is_hot { 1.0 } else { 0.18 }
        } else if m.loc <= 0 {
            0.38
        } else {
            0.94
        };

        let loc_radius = if m.loc <= 0 {
            5.0
        } else {
            (5.5 + ((m.loc as f32).max(1.0).ln() * 2.1)).clamp(6.0, 26.0)
        };
        let ink = if m.loc <= 0 {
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

        let mut drawings = Vec::new();
        if m.loc > 0 {
            drawings.push(Drawing::Path {
                points: vec![[proj.x, proj.y], [floor.x, floor.y]],
                ink: Ink::Faint,
                alpha: 0.4,
                width: 1.0,
                dash: Some([2.0, 4.0]),
            });
            drawings.push(Drawing::Dot {
                at: [floor.x, floor.y],
                radius: 2.0,
                ink: Ink::Faint,
            });
        }

        // Soft halo scaled by log(LOC), pulsing when touched in the current 4D commit.
        let pulse = if m.touched && !frame.reduced_motion {
            4.0 * (frame.t * 3.0).sin().abs()
        } else {
            0.0
        };
        drawings.push(Drawing::Dot {
            at: [proj.x, proj.y],
            radius: loc_radius + 5.0 + pulse,
            ink: if m.touched {
                if m.delta_in_commit < 0 {
                    Ink::Rubric
                } else {
                    Ink::Apricot
                }
            } else {
                Ink::VioletDeep
            },
        });
        drawings.push(Drawing::Dot {
            at: [proj.x, proj.y],
            radius: loc_radius * 0.52,
            ink,
        });

        let label = if m.loc <= 0 {
            format!("{} (0)", m.name)
        } else if m.loc >= 1000 {
            format!("{} · {:.1}k", m.name, m.loc as f32 / 1000.0)
        } else {
            format!("{} · {}", m.name, m.loc)
        };
        drawings.push(Drawing::Text {
            at: [proj.x, proj.y - loc_radius - 8.0],
            text: label,
            ink: if m.touched { Ink::Ink } else { Ink::Ink2 },
            font: Font::Mono,
            size: 11.0,
            centered: true,
        });

        if m.touched && m.delta_in_commit != 0 {
            drawings.push(Drawing::Text {
                at: [proj.x, proj.y + loc_radius + 14.0],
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
            hit_radius: (loc_radius + 8.0).max(20.0),
            drawings,
        });
    }

    items.sort_by(|a, b| b.depth.total_cmp(&a.depth));
    Scene { items }
}
