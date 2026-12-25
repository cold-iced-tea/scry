//! Overnight Campaign Round 19 regression & property-fuzz tests (`scry-wave3-r19-fuzz-0004`..`0009`).

use scry_core::repo::{CommitFrame, ModuleKind, ModuleSnapshot, RepoAtlas};
use scry_core::voronoi::{path_uid, VoronoiCell};
use scry_core::{
    append_fault_lines_to_orbit_scene, append_fault_lines_to_scene, append_lapses_to_orbit_scene,
    append_lapses_to_scene, build_fault_line_overlay, build_lapse_overlay, parse_actuarial_json,
    parse_petition_brief_json, project_taint_ribbons, Camera, Drawing, FaultLine,
    FaultLineOverlay, LapseOverlay, LapsePocket, LapseRecord, LapseVisualKind, OrbitCamera, Scene,
    SeverityKind, StrainRecord, StrainTrend, TaintHop, TaintPath, TaintStageKind,
    MAX_FAULT_LINES, MAX_FORFEIT_EVENTS, MAX_LAPSE_POCKETS, MAX_TAINT_RIBBONS,
};
use std::collections::HashMap;

fn assert_scene_all_finite(scene: &Scene) {
    for item in &scene.items {
        assert!(item.depth.is_finite(), "non-finite SceneItem depth: {}", item.depth);
        assert!(item.alpha.is_finite(), "non-finite SceneItem alpha: {}", item.alpha);
        assert!(
            item.centre[0].is_finite() && item.centre[1].is_finite(),
            "non-finite SceneItem centre: {:?}",
            item.centre
        );
        for d in &item.drawings {
            match d {
                Drawing::Path { points, width, alpha, .. }
                | Drawing::HexPath { points, width, alpha, .. } => {
                    assert!(width.is_finite() && *width > 0.0, "bad width: {width}");
                    assert!(alpha.is_finite(), "bad alpha: {alpha}");
                    for &[x, y] in points {
                        assert!(x.is_finite() && y.is_finite(), "non-finite path point: [{x}, {y}]");
                    }
                }
                Drawing::Text { at, size, .. } => {
                    assert!(at[0].is_finite() && at[1].is_finite(), "non-finite text pos: {at:?}");
                    assert!(size.is_finite() && *size > 0.0, "bad text size: {size}");
                }
                Drawing::Dot { at, radius, .. } => {
                    assert!(at[0].is_finite() && at[1].is_finite(), "non-finite dot pos: {at:?}");
                    assert!(radius.is_finite() && *radius > 0.0, "bad dot radius: {radius}");
                }
                Drawing::Poly { points, .. } => {
                    for &[x, y] in points {
                        assert!(x.is_finite() && y.is_finite(), "non-finite poly point: [{x}, {y}]");
                    }
                }
                Drawing::Keycap { at, size, font_size, .. } => {
                    assert!(at[0].is_finite() && at[1].is_finite());
                    assert!(size[0].is_finite() && size[1].is_finite());
                    assert!(font_size.is_finite() && *font_size > 0.0);
                }
            }
        }
    }
}

fn atlas_with_extreme_centroid(mod_name: &str, centroid: [f64; 2]) -> RepoAtlas {
    RepoAtlas {
        name: "extreme".into(),
        path: ".".into(),
        frames: vec![CommitFrame {
            index: 0,
            hash: "abc1234".into(),
            timestamp: 1,
            subject: "init".into(),
            total_loc: 100,
            added: 100,
            deleted: 0,
            modules: vec![ModuleSnapshot {
                id: 0,
                name: mod_name.into(),
                kind: ModuleKind::Core,
                loc: 100,
                files: 1,
                churn: 1,
                delta_in_commit: 100,
                touched: true,
                top_files: Vec::new(),
            }],
            couplings: Vec::new(),
        }],
        static_deps: Vec::new(),
        file_symbols: HashMap::new(),
        file_co_changes: Vec::new(),
        voronoi_cells: vec![VoronoiCell {
            uid: path_uid(mod_name),
            polygon: Vec::new(),
            centroid,
            area: 10.0,
        }],
        refused_files: Vec::new(),
    }
}

#[test]
fn r19_0004_fault_lines_scene_and_overlay_reject_non_finite_and_behind_camera() {
    let atlas = atlas_with_extreme_centroid("crates/core", [1.0e300, -1.0e300]);
    let rec = StrainRecord {
        aspect_digest: "sha256:0123456789abcdef".into(),
        module: "crates/core".into(),
        file: None,
        symbol: None,
        strain: f64::NAN,
        trend: StrainTrend::Rising,
        severity: SeverityKind::FaultPrecursor,
        tremors: Vec::new(),
    };
    let overlay = build_fault_line_overlay(&[rec], Some(&atlas), MAX_FAULT_LINES);
    assert_eq!(overlay.fault_lines.len(), 1);
    assert!(overlay.fault_lines[0].strain.is_finite());
    assert!(overlay.fault_lines[0]
        .points_3d
        .iter()
        .all(|p| p.iter().all(|v| v.is_finite())));

    // Non-finite viewports and cameras must emit zero SceneItems.
    let mut scene = Scene::default();
    let bad_cam = Camera {
        yaw: f32::NAN,
        pitch: 0.3,
        dist: 1200.0,
    };
    append_fault_lines_to_scene(&mut scene, &overlay, &bad_cam, 800.0, 600.0);
    append_fault_lines_to_scene(&mut scene, &overlay, &Camera::default(), f32::NAN, 600.0);
    append_fault_lines_to_scene(&mut scene, &overlay, &Camera::default(), 800.0, 0.0);
    let bad_orbit = OrbitCamera {
        target: [f32::INFINITY, 0.0, 0.0],
        ..OrbitCamera::default()
    };
    append_fault_lines_to_orbit_scene(&mut scene, &overlay, &bad_orbit, 800.0, 600.0);
    append_fault_lines_to_orbit_scene(&mut scene, &overlay, &OrbitCamera::default(), 800.0, f32::INFINITY);
    assert!(scene.items.is_empty());

    // Behind-camera + poisoned vertices must clip cleanly without emitting non-finite items.
    let poisoned = FaultLineOverlay {
        format: "scry-fault-lines/1".into(),
        fault_lines: vec![FaultLine {
            id: "f1".into(),
            aspect_digest: "sha256:0123456789abcdef".into(),
            module: "crates/core".into(),
            file: None,
            symbol: None,
            strain: f64::INFINITY,
            trend: StrainTrend::Rising,
            severity: SeverityKind::FaultPrecursor,
            color_hex: 0xf59e0b,
            ink: scry_core::Ink::ApricotBright,
            tremors: Vec::new(),
            points_3d: vec![
                [0.0, 0.0, -10_000.0],
                [f32::NAN, 0.0, 0.0],
                [50.0, -560.0, 0.0],
                [120.0, -560.0, 0.0],
            ],
        }],
        total_input_records: 1,
        truncated_count: 0,
        capped: false,
        cap_limit: 64,
        rising_fault_count: 1,
        glamour_broken_count: 0,
    };
    append_fault_lines_to_scene(&mut scene, &poisoned, &Camera::default(), 800.0, 600.0);
    append_fault_lines_to_orbit_scene(&mut scene, &poisoned, &OrbitCamera::default(), 800.0, 600.0);
    assert_scene_all_finite(&scene);
}

#[test]
fn r19_0005_lapses_scene_rejects_non_finite_and_clips_behind_camera() {
    let rec = LapseRecord {
        lapse_id: "lap-1".into(),
        foil_id: "foil-1".into(),
        target_symbol: "core::check".into(),
        aspect_digest: "sha256:0123456789abcdef".into(),
        missed_by: vec!["guard-a".into()],
        module: Some("crates/core".into()),
        path: None,
        mutation_kind: None,
    };
    let overlay = build_lapse_overlay(&[rec], None, MAX_LAPSE_POCKETS);

    let mut scene = Scene::default();
    let bad_cam = Camera {
        yaw: 0.0,
        pitch: f32::INFINITY,
        dist: 1200.0,
    };
    append_lapses_to_scene(&mut scene, &overlay, &bad_cam, 800.0, 600.0);
    append_lapses_to_scene(&mut scene, &overlay, &Camera::default(), 0.0, 600.0);
    append_lapses_to_scene(&mut scene, &overlay, &Camera::default(), 800.0, f32::NAN);
    let bad_orbit = OrbitCamera {
        dist: f32::NAN,
        ..OrbitCamera::default()
    };
    append_lapses_to_orbit_scene(&mut scene, &overlay, &bad_orbit, 800.0, 600.0);
    append_lapses_to_orbit_scene(&mut scene, &overlay, &OrbitCamera::default(), -10.0, 600.0);
    assert!(scene.items.is_empty());

    let poisoned = LapseOverlay {
        format: "scry-lapse-overlay/1".into(),
        pockets: vec![LapsePocket {
            lapse_id: "lap-bad".into(),
            foil_id: "foil-bad".into(),
            target_symbol: "core::bad".into(),
            aspect_digest: "sha256:0123456789abcdef".into(),
            missed_by: vec!["guard-a".into()],
            module: None,
            path: None,
            mutation_kind: None,
            kind: LapseVisualKind::LapseDeadZone,
            color_hex: 0x6366f1,
            hollow: true,
            ring_3d: vec![
                [f32::NAN, 0.0, 0.0],
                [0.0, -560.0, 0.0],
                [30.0, -560.0, 0.0],
                [15.0, -560.0, 30.0],
            ],
        }],
        total_input_records: 1,
        truncated_count: 0,
        capped: false,
        cap_limit: 64,
    };
    append_lapses_to_scene(&mut scene, &poisoned, &Camera::default(), 800.0, 600.0);
    append_lapses_to_orbit_scene(&mut scene, &poisoned, &OrbitCamera::default(), 800.0, 600.0);
    assert_scene_all_finite(&scene);
}

#[test]
fn r19_0006_taint_ribbons_treat_f32_overflowing_f64_centroids_as_unmapped() {
    let atlas = atlas_with_extreme_centroid("crates/huge", [1.0e300, -1.0e300]);
    let path = TaintPath {
        id: "tp-huge".into(),
        rule: "PII_TO_LOG".into(),
        hops: vec![TaintHop {
            stage: TaintStageKind::Source,
            module: "crates/huge".into(),
            symbol: "secret".into(),
            file: None,
        }],
        guarded: false,
        severity: "high".into(),
    };
    let overlay = project_taint_ribbons(&atlas, &[path], MAX_TAINT_RIBBONS);
    assert_eq!(overlay.ribbons.len(), 1);
    let r = &overlay.ribbons[0];
    assert!(
        r.points_3d.is_empty(),
        "f64 centroid overflowing f32::MAX must not emit Inf into points_3d: {:?}",
        r.points_3d
    );
    assert_eq!(r.unmapped_modules, vec!["crates/huge".to_string()]);
    let json = overlay.to_json();
    assert_eq!(json["ribbons"][0]["unmapped"].as_bool(), Some(true));
}

#[test]
fn r19_0007_actuarial_validates_all_forfeits_sorts_by_wager_and_rejects_bad_ward() {
    // 1. Poisoned label at forfeit index 64 (beyond MAX_FORFEIT_EVENTS) must be rejected.
    let mut forfeits = Vec::new();
    for i in 0..MAX_FORFEIT_EVENTS {
        forfeits.push(serde_json::json!({
            "event_id": format!("f-{i:03}"),
            "wager": 0.25,
            "outcome": "blot",
        }));
    }
    forfeits.push(serde_json::json!({
        "event_id": "bad\u{202E}id",
        "wager": 0.99,
        "outcome": "blot",
    }));
    let payload_bad = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.5,
        "stipend": { "earned": 10, "owner_hard_ceiling": 100 },
        "forfeits": forfeits,
    });
    let err = parse_actuarial_json(&payload_bad.to_string())
        .expect_err("forfeit past cap with BiDi label must be rejected");
    assert!(err.contains("forfeits[64].event_id"), "got: {err}");

    // 2. High-wager forfeit at index 64 must be retained ahead of low-wager forfeits after deterministic sort.
    let mut forfeits_ok = Vec::new();
    for i in 0..MAX_FORFEIT_EVENTS {
        forfeits_ok.push(serde_json::json!({
            "event_id": format!("low-{i:03}"),
            "wager": 0.20,
            "outcome": "blot",
        }));
    }
    forfeits_ok.push(serde_json::json!({
        "event_id": "critical-tail",
        "wager": 0.95,
        "outcome": "blot",
    }));
    let payload_ok = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.5,
        "stipend": { "earned": 10, "owner_hard_ceiling": 100 },
        "forfeits": forfeits_ok,
    });
    let snap = parse_actuarial_json(&payload_ok.to_string()).expect("valid actuarial payload");
    assert_eq!(snap.forfeits.len(), MAX_FORFEIT_EVENTS);
    assert_eq!(snap.forfeits[0].event_id, "critical-tail");
    assert_eq!(snap.forfeits[0].wager, 0.95);

    // 3. Non-string and empty `ward` must fail closed.
    let bad_ward_type = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.8,
        "stipend": { "earned": 10, "owner_hard_ceiling": 100 },
        "ward": 123,
    });
    assert!(parse_actuarial_json(&bad_ward_type.to_string()).is_err());

    let empty_ward = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.8,
        "stipend": { "earned": 10, "owner_hard_ceiling": 100 },
        "ward": "   ",
    });
    assert!(parse_actuarial_json(&empty_ward.to_string()).is_err());
}

#[test]
fn r19_0008_petition_rejects_bidi_and_control_chars_in_families_taint_and_blast_radius() {
    let base = || {
        serde_json::json!({
            "schema_version": "petition-brief/1",
            "advisory_only": true,
            "scrubbed": true,
            "advisory_status": "ok",
            "layer0": {
                "petition_id": "pet-1",
                "ritual": "deploy",
                "reagent": "cfg",
                "action": "apply",
                "target_binding": "staging",
                "blast_radius": {
                    "direct_static": ["scry-core"],
                    "cochange_ghosts": ["scry"]
                },
                "taint_paths": ["tp-1"],
                "payload_preview": "safe preview",
                "redaction_count": 0
            },
            "layer1": {
                "plain_primer": "Safe primer.",
                "pros": [{ "text": "clean", "grounded": true }],
                "cons": [],
                "open_questions": [],
                "advocate_family": "gemma",
                "skeptic_family": "llama"
            }
        })
    };

    let mut v1 = base();
    v1["layer1"]["advocate_family"] = serde_json::json!("gemma\u{202E}evil");
    assert!(parse_petition_brief_json(&v1.to_string()).is_err());

    let mut v2 = base();
    v2["layer1"]["skeptic_family"] = serde_json::json!("llama\x1b[31m");
    assert!(parse_petition_brief_json(&v2.to_string()).is_err());

    let mut v3 = base();
    v3["layer0"]["taint_paths"] = serde_json::json!(["tp\u{202E}1"]);
    assert!(parse_petition_brief_json(&v3.to_string()).is_err());

    let mut v4 = base();
    v4["layer0"]["blast_radius"]["direct_static"] = serde_json::json!(["mod\x00evil"]);
    assert!(parse_petition_brief_json(&v4.to_string()).is_err());

    // Clean baseline succeeds.
    assert!(parse_petition_brief_json(&base().to_string()).is_ok());
}

#[cfg(unix)]
#[test]
fn r19_0009_scry_cli_exits_code_2_without_panicking_on_non_utf8_argv() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let bad_arg = OsString::from_vec(vec![0xff, 0xfe]);
    let out = Command::new(bin)
        .arg(&bad_arg)
        .output()
        .expect("spawn scry-cli");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit code 2 (not panic 101), stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid UTF-8"), "got stderr: {stderr}");
}
