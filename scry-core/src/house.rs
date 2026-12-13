//! LOD 2 "House Floorplan" analyzer for a single Rust source file.
//!
//! Turns a monolithic `.rs` file into an architectural floorplan:
//! - **Wings:** groups each `struct`/`enum`/`trait` ("Data Vault") with its
//!   `impl Type` / `impl Trait for Type` methods, free functions into `"Utility"`,
//!   and `#[cfg(test)] mod ...` into a recessed `"Test Annex"`.
//! - **Boilerplate Closets:** folds trivial `<8 LOC` zero-branch, hazard-free
//!   accessors/setters per wing into a single compact summary room.
//! - **Circulation Seeding:** places `pub` entrypoints along the outer perimeter
//!   wall (amber front doors), private helpers inward sorted by the 1D Fiedler
//!   vector of the intra-file call+type graph, and `Test Annex` along the back wall.
//! - **Fiedler Split Seam:** partitions non-test rooms by `v_2 < 0` vs `v_2 >= 0`
//!   to surface the natural refactor fault line and exact cross-seam symbols.

use crate::graph_math::fiedler_vector;
use crate::voronoi::{path_uid, polygon_area_centroid, solve_voronoi_level, PowerSite, VoronoiCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

type HouseCellsCache = HashMap<(String, usize, u64), Arc<Vec<VoronoiCell>>>;
type HouseBlueprintCache = HashMap<(String, u64), Arc<HouseBlueprint>>;

/// Process-wide cache of solved LOD 2 room Voronoi polygons so 60 FPS orbiting
/// performs zero iterative Voronoi solves.
pub fn cached_house_cells(
    bp: &HouseBlueprint,
    room_inset: &[[f64; 2]],
) -> Arc<Vec<VoronoiCell>> {
    static CELLS: OnceLock<Mutex<HouseCellsCache>> = OnceLock::new();
    let mut ph: u64 = 0xcbf2_9ce4_8422_2325;
    for &[x, z] in room_inset {
        ph ^= (x.to_bits() >> 12) ^ (z.to_bits() >> 12);
        ph = ph.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let key = (bp.rel_path.clone(), bp.rooms.len(), ph);
    let map = CELLS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock() {
        if let Some(hit) = guard.get(&key) {
            return Arc::clone(hit);
        }
    }
    let mut rsites = seed_house_sites(bp, room_inset);
    let solved = Arc::new(solve_voronoi_level(room_inset, &mut rsites));
    if let Ok(mut guard) = map.lock() {
        if guard.len() > 32 {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&solved));
    }
    solved
}

/// Process-wide cache of parsed `HouseBlueprint`s keyed by `(full_path, byte_len)`
/// so 60 FPS camera orbiting does zero disk I/O and zero re-parsing.
pub fn cached_rust_house(full_path: &std::path::Path, rel_path: &str) -> Option<Arc<HouseBlueprint>> {
    static CACHE: OnceLock<Mutex<HouseBlueprintCache>> = OnceLock::new();
    let meta = std::fs::metadata(full_path).ok()?;
    let key = (full_path.display().to_string(), meta.len());
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock() {
        if let Some(hit) = guard.get(&key) {
            return Some(Arc::clone(hit));
        }
    }
    let txt = std::fs::read_to_string(full_path).ok()?;
    let bp = Arc::new(parse_rust_house(rel_path, &txt));
    if let Ok(mut guard) = map.lock() {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&bp));
    }
    Some(bp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomKind {
    DataVault,
    PubDoor,
    Helper,
    Closet,
    TestAnnex,
}

impl RoomKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RoomKind::DataVault => "data_vault",
            RoomKind::PubDoor => "pub_door",
            RoomKind::Helper => "helper",
            RoomKind::Closet => "closet",
            RoomKind::TestAnnex => "test_annex",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HouseRoom {
    pub id: usize,
    pub name: String,
    pub signature: String,
    pub wing: String,
    pub kind: RoomKind,
    pub is_pub: bool,
    pub line_start: usize,
    pub line_end: usize,
    pub loc: usize,
    pub branches: usize,
    pub branch_density: f32,
    pub has_hazard: bool,
    pub hazard_reasons: Vec<&'static str>,
    pub fan_in: usize,
    pub fan_out: usize,
    pub fiedler: f32,
    pub partition: i8, // -1 (cluster A), +1 (cluster B), 0 (test annex)
    pub folded_names: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HallwayKind {
    Call,
    TypeRef,
}

impl HallwayKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HallwayKind::Call => "call",
            HallwayKind::TypeRef => "type_ref",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Hallway {
    pub from: usize,
    pub to: usize,
    pub kind: HallwayKind,
}

#[derive(Debug, Clone)]
pub struct SplitSeam {
    pub cluster_a: Vec<String>,
    pub cluster_b: Vec<String>,
    pub cross_seam_symbols: Vec<String>,
    pub cut_edges: usize,
    pub total_edges: usize,
}

#[derive(Debug, Clone)]
pub struct HouseBlueprint {
    pub rel_path: String,
    pub total_loc: usize,
    pub wings: Vec<String>,
    pub rooms: Vec<HouseRoom>,
    pub hallways: Vec<Hallway>,
    pub god_rooms: Vec<usize>,
    pub untested_pub_doors: Vec<String>,
    pub split_seam: Option<SplitSeam>,
}

#[derive(Debug, Clone)]
struct RawItem {
    name: String,
    signature: String,
    wing: String,
    kind: RoomKind,
    is_pub: bool,
    line_start: usize,
    line_end: usize,
    body: String,
}

/// Strip `//` line comments and double-quoted string literals from a single line
/// so brace counting and keyword/hazard scanning never misfire on strings/comments.
fn strip_line_noise(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
            out.push(' ');
            i += 1;
            continue;
        }
        if !in_str {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}

fn count_braces(clean: &str) -> (i32, i32) {
    let mut open = 0i32;
    let mut close = 0i32;
    for b in clean.bytes() {
        if b == b'{' {
            open += 1;
        } else if b == b'}' {
            close += 1;
        }
    }
    (open, close)
}

fn extract_ident_after(s: &str, kw: &str) -> Option<String> {
    let pos = s.find(kw)?;
    let rest = s[pos + kw.len()..].trim_start();
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() {
        None
    } else {
        Some(ident)
    }
}

fn extract_impl_target(header: &str) -> String {
    // Handle `impl<T> Trait<U> for TargetType<T> where ...` and `impl<T> TargetType<T> {`
    let before_where = header.split(" where ").next().unwrap_or(header);
    let before_brace = before_where.split('{').next().unwrap_or(before_where).trim();
    let target_part = if let Some(idx) = before_brace.find(" for ") {
        &before_brace[idx + 5..]
    } else if let Some(idx) = before_brace.find("impl") {
        let mut rest = before_brace[idx + 4..].trim_start();
        // Skip generic `<...>` after `impl`
        if rest.starts_with('<') {
            let mut depth = 0i32;
            let mut end_idx = 0;
            for (ci, ch) in rest.char_indices() {
                if ch == '<' {
                    depth += 1;
                } else if ch == '>' {
                    depth -= 1;
                    if depth == 0 {
                        end_idx = ci + 1;
                        break;
                    }
                }
            }
            if end_idx > 0 {
                rest = rest[end_idx..].trim_start();
            }
        }
        rest
    } else {
        before_brace
    };
    let clean = target_part
        .split('<')
        .next()
        .unwrap_or(target_part)
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim();
    let last_seg = clean.rsplit("::").next().unwrap_or(clean);
    let ident: String = last_seg
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() {
        "Utility".to_string()
    } else {
        ident
    }
}

fn is_pub_decl(t: &str) -> bool {
    t.starts_with("pub ") && !t.starts_with("pub(")
}

fn strip_vis_and_qualifiers(t: &str) -> &str {
    let mut s = t.trim();
    if let Some(rest) = s.strip_prefix("pub") {
        let rest = rest.trim_start();
        if rest.starts_with('(') {
            if let Some(end) = rest.find(')') {
                s = rest[end + 1..].trim_start();
            }
        } else {
            s = rest;
        }
    }
    for kw in ["default ", "const ", "async ", "unsafe ", "extern \"C\" "] {
        if let Some(rest) = s.strip_prefix(kw) {
            s = rest.trim_start();
        }
    }
    s
}

fn scan_raw_items(src: &str) -> Vec<RawItem> {
    let lines: Vec<&str> = src.lines().collect();
    let mut items: Vec<RawItem> = Vec::new();
    let mut depth: i32 = 0;
    let mut current_impl: Option<(String, i32)> = None; // (wing_name, body_depth)
    let mut active_item: Option<(RawItem, i32)> = None; // (item, end_depth_threshold)
    let mut pending_cfg_test = false;

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let clean = strip_line_noise(raw_line);
        let t = clean.trim();
        let (open, close) = count_braces(&clean);

        if let Some((mut item, target_depth)) = active_item.take() {
            item.body.push_str(&clean);
            item.body.push('\n');
            depth += open - close;
            if depth <= target_depth {
                item.line_end = line_no;
                items.push(item);
            } else {
                active_item = Some((item, target_depth));
            }
            if let Some((_, impl_d)) = &current_impl {
                if depth < *impl_d {
                    current_impl = None;
                }
            }
            continue;
        }

        if t.contains("#[cfg(test)]") {
            pending_cfg_test = true;
            depth += open - close;
            continue;
        }

        // Top-level (`depth == 0`) or direct method inside an `impl` block (`depth == impl_d`).
        let in_impl_top = current_impl.as_ref().is_some_and(|(_, d)| depth == *d);
        if depth == 0 || in_impl_top {
            let is_pub = is_pub_decl(t);
            let stripped = strip_vis_and_qualifiers(t);

            if depth == 0 && (pending_cfg_test && stripped.starts_with("mod ")) {
                let name = extract_ident_after(stripped, "mod ").unwrap_or_else(|| "tests".into());
                let sig = t.split('{').next().unwrap_or(t).trim().to_string();
                let mut item = RawItem {
                    name: format!("mod {name}"),
                    signature: sig,
                    wing: "Test Annex".into(),
                    kind: RoomKind::TestAnnex,
                    is_pub: false,
                    line_start: line_no,
                    line_end: line_no,
                    body: format!("{clean}\n"),
                };
                pending_cfg_test = false;
                let prev_depth = depth;
                depth += open - close;
                if open > close {
                    active_item = Some((item, prev_depth));
                } else {
                    item.line_end = line_no;
                    items.push(item);
                }
                continue;
            }

            if depth == 0 && stripped.starts_with("impl") && (stripped.starts_with("impl ") || stripped.starts_with("impl<")) {
                pending_cfg_test = false;
                let wing = extract_impl_target(t);
                let prev_depth = depth;
                depth += open - close;
                if depth > prev_depth {
                    current_impl = Some((wing, depth));
                }
                continue;
            }

            if depth == 0
                && (stripped.starts_with("struct ")
                    || stripped.starts_with("enum ")
                    || stripped.starts_with("trait "))
            {
                pending_cfg_test = false;
                let kw = if stripped.starts_with("struct ") {
                    "struct "
                } else if stripped.starts_with("enum ") {
                    "enum "
                } else {
                    "trait "
                };
                if let Some(name) = extract_ident_after(stripped, kw) {
                    let sig = t.split('{').next().unwrap_or(t).trim().to_string();
                    let mut item = RawItem {
                        wing: name.clone(),
                        name,
                        signature: sig,
                        kind: RoomKind::DataVault,
                        is_pub,
                        line_start: line_no,
                        line_end: line_no,
                        body: format!("{clean}\n"),
                    };
                    let prev_depth = depth;
                    depth += open - close;
                    if open > close {
                        active_item = Some((item, prev_depth));
                    } else if !t.ends_with(';') {
                        // Multi-line header before `{` — keep simple: record single-line or wait
                        item.line_end = line_no;
                        items.push(item);
                    } else {
                        item.line_end = line_no;
                        items.push(item);
                    }
                    continue;
                }
            }

            if stripped.starts_with("fn ") {
                if let Some(name) = extract_ident_after(stripped, "fn ") {
                    let wing = current_impl
                        .as_ref()
                        .map(|(w, _)| w.clone())
                        .unwrap_or_else(|| "Utility".into());
                    let kind = if pending_cfg_test {
                        RoomKind::TestAnnex
                    } else if is_pub {
                        RoomKind::PubDoor
                    } else {
                        RoomKind::Helper
                    };
                    let wing = if kind == RoomKind::TestAnnex {
                        "Test Annex".into()
                    } else {
                        wing
                    };
                    pending_cfg_test = false;
                    let sig = t.split('{').next().unwrap_or(t).trim().to_string();
                    let mut item = RawItem {
                        name,
                        signature: sig,
                        wing,
                        kind,
                        is_pub,
                        line_start: line_no,
                        line_end: line_no,
                        body: format!("{clean}\n"),
                    };
                    let prev_depth = depth;
                    depth += open - close;
                    if open > close {
                        active_item = Some((item, prev_depth));
                    } else if !t.ends_with(';') {
                        // Multi-line fn signature: capture until its `{` opens and closes.
                        // Look ahead up to 12 lines for `{` without advancing outer loop; simple fallback:
                        let mut end_l = line_no;
                        let mut b_depth = 0i32;
                        let mut saw_open = false;
                        for (off, &nl) in lines.iter().enumerate().skip(idx + 1) {
                            let nc = strip_line_noise(nl);
                            let (no, nc_c) = count_braces(&nc);
                            if no > 0 {
                                saw_open = true;
                            }
                            b_depth += no - nc_c;
                            if saw_open && b_depth <= 0 {
                                end_l = off + 1;
                                break;
                            }
                            if !saw_open && nc.trim().ends_with(';') {
                                end_l = off + 1;
                                break;
                            }
                        }
                        if end_l > line_no {
                            // Let normal brace tracking consume it by keeping active_item if `{` is on next lines
                            // Simpler: record body slice directly and skip via active_item only when `{` was on this line.
                            item.line_end = end_l;
                            for &nl in &lines[idx + 1..end_l] {
                                item.body.push_str(&strip_line_noise(nl));
                                item.body.push('\n');
                            }
                        }
                        items.push(item);
                    } else {
                        item.line_end = line_no;
                        items.push(item);
                    }
                    continue;
                }
            }
        }

        if !t.is_empty() && !t.starts_with('#') {
            pending_cfg_test = false;
        }
        depth += open - close;
        if let Some((_, impl_d)) = &current_impl {
            if depth < *impl_d {
                current_impl = None;
            }
        }
    }

    if let Some((mut item, _)) = active_item {
        item.line_end = lines.len();
        items.push(item);
    }
    items
}

fn count_branches(body: &str) -> usize {
    let mut count = 0usize;
    for line in body.lines() {
        let t = line.trim();
        for kw in ["if ", "match ", "for ", "while ", "loop ", "loop{"] {
            count += t.matches(kw).count();
        }
        count += t.matches("=>").count();
        count += t.matches('?').count();
    }
    count
}

fn scan_hazards(body: &str, is_test: bool) -> Vec<&'static str> {
    if is_test {
        return Vec::new();
    }
    let mut out = Vec::new();
    if body.contains("unsafe ") || body.contains("unsafe{") {
        out.push("unsafe");
    }
    if body.contains(".unwrap()") {
        out.push(".unwrap()");
    }
    if body.contains(".expect(") {
        out.push(".expect(");
    }
    out
}

fn extract_identifiers(body: &str) -> (HashSet<String>, HashSet<String>) {
    // Returns (all_identifiers, called_identifiers_before_paren)
    let mut idents = HashSet::new();
    let mut calls = HashSet::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &body[start..i];
            if tok.len() >= 2 {
                idents.insert(tok.to_string());
                // Check if followed by `(` or `::<...>( `
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    calls.insert(tok.to_string());
                }
            }
        } else {
            i += 1;
        }
    }
    (idents, calls)
}

/// Analyze a single Rust source file into a structured LOD 2 `HouseBlueprint`.
pub fn parse_rust_house(rel_path: &str, src: &str) -> HouseBlueprint {
    let total_loc = src.lines().count();
    let raw_items = scan_raw_items(src);

    // Separate boilerplate candidates (<8 LOC, 0 branches, non-test, no hazard, fn only)
    // and fold them into one compact Closet per wing.
    let mut rooms: Vec<HouseRoom> = Vec::new();
    let mut room_bodies: Vec<(HashSet<String>, HashSet<String>)> = Vec::new();
    let mut closets_by_wing: BTreeMap<String, Vec<RawItem>> = BTreeMap::new();
    let mut test_annex_bodies: Vec<String> = Vec::new();

    for raw in raw_items {
        let loc = raw.line_end.saturating_sub(raw.line_start) + 1;
        let is_test = raw.kind == RoomKind::TestAnnex;
        if is_test {
            test_annex_bodies.push(raw.body.clone());
        }
        let branches = count_branches(&raw.body);
        let hazards = scan_hazards(&raw.body, is_test);
        let is_boilerplate = matches!(raw.kind, RoomKind::PubDoor | RoomKind::Helper)
            && loc < 8
            && branches == 0
            && hazards.is_empty();
        if is_boilerplate {
            closets_by_wing.entry(raw.wing.clone()).or_default().push(raw);
            continue;
        }
        let id = rooms.len();
        let (idents, calls) = extract_identifiers(&raw.body);
        room_bodies.push((idents, calls));
        rooms.push(HouseRoom {
            id,
            name: raw.name,
            signature: raw.signature,
            wing: raw.wing,
            kind: raw.kind,
            is_pub: raw.is_pub,
            line_start: raw.line_start,
            line_end: raw.line_end,
            loc,
            branches,
            branch_density: branches as f32 / (loc as f32).max(1.0),
            has_hazard: !hazards.is_empty(),
            hazard_reasons: hazards,
            fan_in: 0,
            fan_out: 0,
            fiedler: 0.0,
            partition: 0,
            folded_names: Vec::new(),
        });
    }

    // Emit one compact Boilerplate Closet per wing that had >= 2 trivial accessors
    // (or keep a single trivial item as a normal room if it's the only one).
    for (wing, items) in closets_by_wing {
        if items.len() == 1 {
            let raw = items.into_iter().next().unwrap();
            let loc = raw.line_end.saturating_sub(raw.line_start) + 1;
            let id = rooms.len();
            room_bodies.push(extract_identifiers(&raw.body));
            rooms.push(HouseRoom {
                id,
                name: raw.name,
                signature: raw.signature,
                wing: raw.wing,
                kind: raw.kind,
                is_pub: raw.is_pub,
                line_start: raw.line_start,
                line_end: raw.line_end,
                loc,
                branches: 0,
                branch_density: 0.0,
                has_hazard: false,
                hazard_reasons: Vec::new(),
                fan_in: 0,
                fan_out: 0,
                fiedler: 0.0,
                partition: 0,
                folded_names: Vec::new(),
            });
        } else {
            let count = items.len();
            let total_c_loc: usize = items
                .iter()
                .map(|r| r.line_end.saturating_sub(r.line_start) + 1)
                .sum();
            let line_start = items.iter().map(|r| r.line_start).min().unwrap_or(1);
            let line_end = items.iter().map(|r| r.line_end).max().unwrap_or(line_start);
            let folded_names: Vec<String> = items.iter().map(|r| r.name.clone()).collect();
            let mut combined_idents = HashSet::new();
            let mut combined_calls = HashSet::new();
            for r in &items {
                let (id_s, c_s) = extract_identifiers(&r.body);
                combined_idents.extend(id_s);
                combined_calls.extend(c_s);
            }
            let id = rooms.len();
            room_bodies.push((combined_idents, combined_calls));
            rooms.push(HouseRoom {
                id,
                name: format!("×{count} accessors"),
                signature: format!("{wing} · ×{count} trivial accessors/setters"),
                wing,
                kind: RoomKind::Closet,
                is_pub: items.iter().any(|r| r.is_pub),
                line_start,
                line_end,
                loc: total_c_loc,
                branches: 0,
                branch_density: 0.0,
                has_hazard: false,
                hazard_reasons: Vec::new(),
                fan_in: 0,
                fan_out: 0,
                fiedler: 0.0,
                partition: 0,
                folded_names,
            });
        }
    }

    // Build intra-file call & type-reference hallways among non-test rooms (deterministic BTreeMap order).
    let mut name_to_room: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for r in &rooms {
        if r.kind != RoomKind::TestAnnex && r.kind != RoomKind::Closet {
            name_to_room.entry(r.name.as_str()).or_default().push(r.id);
        }
    }

    let mut hallways: Vec<Hallway> = Vec::new();
    let mut seen_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    for u in 0..rooms.len() {
        if rooms[u].kind == RoomKind::TestAnnex {
            continue;
        }
        let (ref idents, ref calls) = room_bodies[u];
        for (target_name, target_ids) in &name_to_room {
            for &v in target_ids {
                if u == v {
                    continue;
                }
                let kind = if rooms[v].kind == RoomKind::DataVault {
                    if idents.contains(*target_name) {
                        Some(HallwayKind::TypeRef)
                    } else {
                        None
                    }
                } else if calls.contains(*target_name) {
                    Some(HallwayKind::Call)
                } else {
                    None
                };
                if let Some(hk) = kind {
                    if seen_edges.insert((u, v)) {
                        hallways.push(Hallway { from: u, to: v, kind: hk });
                    }
                }
            }
        }
    }
    for h in &hallways {
        rooms[h.from].fan_out += 1;
        rooms[h.to].fan_in += 1;
    }
    // Sort hallways deterministically: Calls first, then by combined room importance, then `(from, to)`.
    hallways.sort_by(|a, b| {
        let ka = if a.kind == HallwayKind::Call { 0 } else { 1 };
        let kb = if b.kind == HallwayKind::Call { 0 } else { 1 };
        let sa = rooms[a.from].branches + rooms[a.to].fan_in;
        let sb = rooms[b.from].branches + rooms[b.to].fan_in;
        ka.cmp(&kb)
            .then_with(|| sb.cmp(&sa))
            .then_with(|| a.from.cmp(&b.from))
            .then_with(|| a.to.cmp(&b.to))
    });

    // Fiedler 1D ordering & min-cut split seam over non-test rooms.
    let runtime_ids: Vec<usize> = rooms
        .iter()
        .filter(|r| r.kind != RoomKind::TestAnnex)
        .map(|r| r.id)
        .collect();
    let split_seam = if runtime_ids.len() >= 4 {
        let mut idx_map: HashMap<usize, usize> = HashMap::new();
        for (local, &rid) in runtime_ids.iter().enumerate() {
            idx_map.insert(rid, local);
        }
        let n = runtime_ids.len();
        let mut weighted_edges: Vec<(usize, usize, f32)> = Vec::new();
        for h in &hallways {
            if let (Some(&a), Some(&b)) = (idx_map.get(&h.from), idx_map.get(&h.to)) {
                let w = match h.kind {
                    HallwayKind::Call => 2.0,
                    HallwayKind::TypeRef => 1.0,
                };
                weighted_edges.push((a, b, w));
            }
        }
        // Subtle same-wing cohesion so DataVault + its impl methods cluster naturally.
        for i in 0..n {
            for j in (i + 1)..n {
                if rooms[runtime_ids[i]].wing == rooms[runtime_ids[j]].wing
                    && rooms[runtime_ids[i]].wing != "Utility"
                {
                    weighted_edges.push((i, j, 0.75));
                }
            }
        }
        let mut v2 = fiedler_vector(n, &weighted_edges, None);
        if v2.iter().find(|&&x| x.abs() > 1e-6).is_some_and(|&x| x < 0.0) {
            for x in &mut v2 {
                *x = -*x;
            }
        }
        for (local, &rid) in runtime_ids.iter().enumerate() {
            let val = v2.get(local).copied().unwrap_or(0.0);
            rooms[rid].fiedler = val;
            rooms[rid].partition = if val < 0.0 { -1 } else { 1 };
        }

        let mut cluster_a = Vec::new();
        let mut cluster_b = Vec::new();
        for &rid in &runtime_ids {
            if rooms[rid].partition < 0 {
                cluster_a.push(rooms[rid].name.clone());
            } else {
                cluster_b.push(rooms[rid].name.clone());
            }
        }
        let mut cross_syms = BTreeSet::new();
        let mut cut_edges = 0usize;
        for h in &hallways {
            let pa = rooms[h.from].partition;
            let pb = rooms[h.to].partition;
            if pa != 0 && pb != 0 && pa != pb {
                cut_edges += 1;
                cross_syms.insert(rooms[h.to].name.clone());
            }
        }
        if !cluster_a.is_empty() && !cluster_b.is_empty() {
            Some(SplitSeam {
                cluster_a,
                cluster_b,
                cross_seam_symbols: cross_syms.into_iter().collect(),
                cut_edges,
                total_edges: hallways.len(),
            })
        } else {
            None
        }
    } else {
        None
    };

    // God rooms: high `(fan_in + 1) * (branches + 1)` among non-test rooms.
    let mut god_candidates: Vec<(usize, usize)> = rooms
        .iter()
        .filter(|r| {
            r.kind != RoomKind::TestAnnex
                && r.kind != RoomKind::Closet
                && (r.branches >= 4 || r.loc >= 60)
        })
        .map(|r| (r.id, (r.fan_in + 1) * (r.branches + 1) + r.loc / 10))
        .collect();
    god_candidates.sort_by_key(|a| std::cmp::Reverse(a.1));
    let god_rooms: Vec<usize> = god_candidates.into_iter().take(5).map(|(id, _)| id).collect();

    // Untested pub doors: `pub fn` whose name never appears in any Test Annex body.
    let combined_test_text = test_annex_bodies.join("\n");
    let untested_pub_doors: Vec<String> = rooms
        .iter()
        .filter(|r| r.kind == RoomKind::PubDoor && !combined_test_text.contains(r.name.as_str()))
        .map(|r| r.name.clone())
        .collect();

    let wings: Vec<String> = rooms
        .iter()
        .map(|r| r.wing.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    HouseBlueprint {
        rel_path: rel_path.to_string(),
        total_loc,
        wings,
        rooms,
        hallways,
        god_rooms,
        untested_pub_doors,
        split_seam,
    }
}

/// Architectural circulation seeding inside a file's polygon:
/// - `pub` front doors along the outer perimeter wall (`r = 0.78`), grouped by wing.
/// - Private helpers & closets inward (`r = 0.36..0.56`), ordered by `(wing, fiedler)`.
/// - `Test Annex` tucked along the back wall (`-Z` edge), capped at <=18% of floor area.
/// - Area weight = `LOC^0.75`.
pub fn seed_house_sites(bp: &HouseBlueprint, file_poly: &[[f64; 2]]) -> Vec<PowerSite> {
    if bp.rooms.is_empty() || file_poly.len() < 3 {
        return Vec::new();
    }
    let (parent_area, center) = polygon_area_centroid(file_poly);
    let (mut min_x, mut max_x, mut min_z, mut max_z) =
        (f64::INFINITY, f64::NEG_INFINITY, f64::INFINITY, f64::NEG_INFINITY);
    for &[x, z] in file_poly {
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_z = min_z.min(z);
        max_z = max_z.max(z);
    }
    let rx = ((max_x - min_x) * 0.45).max(4.0);
    let rz = ((max_z - min_z) * 0.45).max(4.0);

    // Wing angular sectors (excluding Test Annex which always sits at the back wall).
    let runtime_wings: Vec<&String> = bp
        .wings
        .iter()
        .filter(|w| w.as_str() != "Test Annex")
        .collect();
    let wing_idx: HashMap<&str, usize> = runtime_wings
        .iter()
        .enumerate()
        .map(|(i, w)| (w.as_str(), i))
        .collect();
    let n_wings = runtime_wings.len().max(1);

    // Raw area weights: LOC^0.75, capping Test Annex total share to 18%.
    let mut weights: Vec<f64> = bp
        .rooms
        .iter()
        .map(|r| (r.loc.max(1) as f64).powf(0.75).max(4.0))
        .collect();
    let runtime_sum: f64 = bp
        .rooms
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kind != RoomKind::TestAnnex)
        .map(|(i, _)| weights[i])
        .sum::<f64>()
        .max(1.0);
    let test_sum: f64 = bp
        .rooms
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kind == RoomKind::TestAnnex)
        .map(|(i, _)| weights[i])
        .sum();
    let max_test = runtime_sum * 0.22;
    if test_sum > max_test && test_sum > 0.0 {
        let scale = max_test / test_sum;
        for (i, r) in bp.rooms.iter().enumerate() {
            if r.kind == RoomKind::TestAnnex {
                weights[i] *= scale;
            }
        }
    }
    let total_w: f64 = weights.iter().sum::<f64>().max(1e-6);
    let eps = 1e-6 * parent_area.max(1.0);

    // Group room indices by wing for tidy within-wing angular ordering by Fiedler value.
    let mut by_wing: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, r) in bp.rooms.iter().enumerate() {
        by_wing.entry(r.wing.as_str()).or_default().push(i);
    }
    for list in by_wing.values_mut() {
        list.sort_by(|&a, &b| {
            bp.rooms[a]
                .fiedler
                .partial_cmp(&bp.rooms[b].fiedler)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| bp.rooms[a].name.cmp(&bp.rooms[b].name))
        });
    }

    let mut sites = Vec::with_capacity(bp.rooms.len());
    for (i, r) in bp.rooms.iter().enumerate() {
        let pos = if r.kind == RoomKind::TestAnnex {
            let group = &by_wing["Test Annex"];
            let rank = group.iter().position(|&x| x == i).unwrap_or(0);
            let frac = (rank as f64 + 0.5) / (group.len().max(1) as f64);
            [
                center[0] + (frac - 0.5) * rx * 1.15,
                center[1] - rz * 0.78,
            ]
        } else {
            let wi = *wing_idx.get(r.wing.as_str()).unwrap_or(&0);
            let group = &by_wing[r.wing.as_str()];
            let rank = group.iter().position(|&x| x == i).unwrap_or(0);
            let has_annex = by_wing.contains_key("Test Annex");
            let span = if has_annex {
                std::f64::consts::TAU * 0.78
            } else {
                std::f64::consts::TAU
            };
            let sector = span / n_wings as f64;
            let base_angle = -std::f64::consts::FRAC_PI_2 + 0.35 + wi as f64 * sector;
            let local_frac = (rank as f64 + 0.5) / (group.len().max(1) as f64);
            let angle = base_angle + (local_frac - 0.5) * sector * 0.85;
            let radius = match r.kind {
                RoomKind::PubDoor => 0.78,
                RoomKind::DataVault if r.is_pub => 0.72,
                RoomKind::DataVault => 0.42,
                RoomKind::Helper => 0.44 + (r.fiedler as f64 * 0.14).clamp(-0.14, 0.14),
                RoomKind::Closet => 0.28,
                RoomKind::TestAnnex => 0.78,
            };
            [
                center[0] + angle.cos() * rx * radius,
                center[1] + angle.sin() * rz * radius,
            ]
        };

        sites.push(PowerSite {
            uid: path_uid(&format!("{}::{}#{}", bp.rel_path, r.wing, r.name)),
            pos,
            weight: eps,
            target_area: (weights[i] / total_w) * parent_area,
        });
    }
    sites
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_wings_folds_boilerplate_and_detects_hazards_and_seam() {
        let src = r#"
pub struct Engine {
    pub count: usize,
}

impl Engine {
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn set_count(&mut self, c: usize) {
        self.count = c;
    }

    pub fn run_pipeline(&self, x: usize) -> usize {
        if x > 10 {
            match x {
                11 => self.helper_a(x),
                _ => self.helper_b(x),
            }
        } else {
            self.helper_a(0)
        }
    }

    fn helper_a(&self, n: usize) -> usize {
        let v: Option<usize> = Some(n);
        if n > 0 { v.unwrap() } else { 0 }
    }

    fn helper_b(&self, n: usize) -> usize {
        for _ in 0..n {
            if n == 2 { return 2; }
        }
        1
    }
}

pub fn standalone_entry() -> usize {
    let e = Engine { count: 1 };
    e.run_pipeline(12)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_pipeline() {
        let e = Engine { count: 0 };
        assert_eq!(e.run_pipeline(1).unwrap_or(0), 0);
    }
}
"#;
        let bp = parse_rust_house("crates/core/src/engine.rs", src);
        assert!(bp.wings.iter().any(|w| w == "Engine"), "{:?}", bp.wings);
        assert!(bp.wings.iter().any(|w| w == "Test Annex"), "{:?}", bp.wings);
        // Trivial `count` + `set_count` folded into one Closet room
        assert!(
            bp.rooms.iter().any(|r| r.kind == RoomKind::Closet && r.folded_names.len() == 2),
            "{:?}",
            bp.rooms
        );
        // `helper_a` flagged with `.unwrap()` hazard
        let ha = bp.rooms.iter().find(|r| r.name == "helper_a").unwrap();
        assert!(ha.has_hazard && ha.hazard_reasons.contains(&".unwrap()"));
        // `run_pipeline` calls `helper_a` and `helper_b`
        assert!(bp.hallways.iter().any(|h| h.kind == HallwayKind::Call));
        // `standalone_entry` is not mentioned in tests
        assert!(bp.untested_pub_doors.iter().any(|s| s == "standalone_entry"));
        // Split seam computed
        assert!(bp.split_seam.is_some());
    }
}
