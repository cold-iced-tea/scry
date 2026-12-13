use scry_core::{
    build_lapse_overlay, build_meta_chassis, clip_power_cell, compute_phase_field, diff_proofs,
    digest_petition_brief_json, layout_proof, layout_proof_with_clay, parse_actuarial_json,
    parse_leyline_strain_json, parse_petition_brief_json, parse_summonr_lapse_json,
    seed_sites_hilbert, solve_voronoi_level, Camera, FoldMode, Frame, LapseRecord, Link, LinkStyle,
    Node, NodeKind, Outpost, PowerSite, ProofStrand, SpineClay, Target, Tether, HEARSAY_BADGE,
    MAX_LAPSE_POCKETS, MAX_WATCH_LINE_BYTES, TALLY_BADGE,
};
use std::collections::HashSet;
use std::io::Write;
use std::process::{Command, Stdio};

fn mk_node(id: usize, kind: NodeKind, side_of: Option<usize>) -> Node {
    Node {
        id,
        step_num: id as u64,
        kind,
        title: format!("n-{id}"),
        tactic: format!("tac-{id}"),
        goal_state: String::new(),
        detail: String::new(),
        weight: 1,
        dead_end: false,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of,
    }
}

fn default_frame() -> Frame {
    Frame {
        w: 1280.0,
        h: 720.0,
        t: 0.0,
        reduced_motion: true,
        fold: FoldMode::Auto,
        time_cursor: None,
        focus_domain: None,
        scan: None,
    }
}

#[test]
fn r8_0001_scene_non_contiguous_ids_overflow_and_clay_nan() {
    // 1. Non-contiguous node IDs and outpost IDs must neither be dropped nor panic.
    let proof = ProofStrand {
        theorem: "non-contiguous".into(),
        statement: String::new(),
        source_label: "r8".into(),
        status: "open".into(),
        nodes: vec![
            mk_node(10, NodeKind::Root, None),
            mk_node(25, NodeKind::Split, None),
            mk_node(42, NodeKind::Subgoal, Some(25)),
            mk_node(100, NodeKind::Hole, None),
        ],
        outposts: vec![Outpost {
            id: 50,
            name: "core/auth.rs".into(),
            library: "core".into(),
            shared_theorems: Vec::new(),
        }],
        tethers: vec![Tether {
            node_id: 10,
            outpost_id: 50,
            dead_end: false,
        }],
        links: vec![Link {
            from: 10,
            to: 25,
            style: LinkStyle::Supports,
        }],
        notice: None,
        demo: false,
    };

    let cam = Camera::default();
    let frame = default_frame();
    let scene = layout_proof(&proof, &cam, &frame);
    let rendered_nodes: HashSet<usize> = scene
        .items
        .iter()
        .filter_map(|it| match it.target {
            Some(Target::Node(id)) => Some(id),
            _ => None,
        })
        .collect();
    assert!(
        rendered_nodes.contains(&10)
            && rendered_nodes.contains(&25)
            && rendered_nodes.contains(&42)
            && rendered_nodes.contains(&100),
        "all non-contiguous nodes must be rendered when time_cursor is None, got {rendered_nodes:?}"
    );
    assert!(
        scene
            .items
            .iter()
            .any(|it| it.target == Some(Target::Outpost(50))),
        "non-contiguous outpost id 50 must be rendered"
    );

    // Also test Extended mode + focus_domain on non-contiguous IDs.
    let mut ext_frame = default_frame();
    ext_frame.fold = FoldMode::Extended;
    ext_frame.focus_domain = Some(25);
    ext_frame.time_cursor = Some(100);
    let _ext_scene = layout_proof(&proof, &cam, &ext_frame);

    // 2. next_* must not overflow on Some(usize::MAX).
    assert_eq!(proof.next_hole(Some(usize::MAX)), Some(100));
    assert_eq!(proof.next_dead_end_or_tip(Some(usize::MAX)), Some(100));
    assert_eq!(proof.next_leap(Some(usize::MAX)), None);

    // 3. SpineClay must locate non-contiguous grabbed_id and reject NaN/Inf deltas and dt.
    let mut clay = SpineClay::default();
    clay.sculpt_tug(&proof, 10, [10.0, 0.0, 0.0]);
    assert!(
        clay.target_offsets.contains_key(&10),
        "sculpt_tug must find non-contiguous node id 10"
    );
    clay.sculpt_tug(&proof, 10, [f32::NAN, f32::INFINITY, 0.0]);
    let off = clay.target_offsets[&10];
    assert!(
        off.iter().all(|v| v.is_finite()),
        "sculpt_tug must ignore non-finite world_delta, got {off:?}"
    );
    let _active = clay.step_jelly(f32::NAN);
    assert!(
        clay.offset(10).iter().all(|v| v.is_finite()),
        "step_jelly(NaN) must never produce NaN offsets"
    );
    let _clay_scene = layout_proof_with_clay(&proof, &cam, &frame, Some(&clay), None, None, None, None);

    // 4. Empty & 1-node & 5,000-node graphs must not panic and must stay finite.
    let empty = ProofStrand {
        theorem: "empty".into(),
        statement: String::new(),
        source_label: "r8".into(),
        status: "failed".into(),
        nodes: Vec::new(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let _ = layout_proof(&empty, &cam, &frame);
    let _ = diff_proofs(&empty, &proof);

    let big_nodes: Vec<Node> = (0..5000)
        .map(|i| mk_node(i * 3 + 7, if i % 50 == 0 { NodeKind::Split } else { NodeKind::Auto }, None))
        .collect();
    let big_links: Vec<Link> = (0..4999)
        .map(|i| Link {
            from: i * 3 + 7,
            to: (i + 1) * 3 + 7,
            style: LinkStyle::Supports,
        })
        .collect();
    let big_proof = ProofStrand {
        theorem: "big-5k".into(),
        statement: String::new(),
        source_label: "r8".into(),
        status: "open".into(),
        nodes: big_nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: big_links,
        notice: None,
        demo: false,
    };
    let big_scene = layout_proof(&big_proof, &cam, &frame);
    assert!(!big_scene.items.is_empty());

    // 5. build_meta_chassis with NaN shift must remain finite.
    let vis: HashSet<usize> = proof.nodes.iter().map(|n| n.id).collect();
    let (_bays, pos) = build_meta_chassis(&proof, &vis, [f32::NAN, f32::INFINITY, 0.0]);
    for p in pos.values() {
        assert!(p.iter().all(|v| v.is_finite()), "chassis pos must be finite: {p:?}");
    }
}

#[test]
fn r8_0002_voronoi_extreme_weights_oob_and_nan_safety() {
    let square = [[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]];

    // 1. Out-of-bounds idx in clip_power_cell must not panic.
    let sites = vec![PowerSite {
        uid: 1,
        pos: [50.0, 50.0],
        weight: 1.0,
        target_area: 10_000.0,
    }];
    let mut out = Vec::new();
    let mut scratch = Vec::new();
    let mut order = Vec::new();
    clip_power_cell(99, &sites, &square, &mut out, &mut scratch, &mut order);
    assert!(out.is_empty(), "oob idx must yield empty polygon without panic");

    // 2. Extreme finite weights in seed_sites_hilbert must not overflow sum_w to Inf -> target_area=0.
    let names = vec!["alpha".to_string(), "beta".to_string()];
    let seeded = seed_sites_hilbert(&names, &[1e308, 1e308], &square);
    assert_eq!(seeded.len(), 2);
    for s in &seeded {
        assert!(
            s.target_area.is_finite() && s.target_area > 4000.0,
            "extreme finite weights must normalize to ~5000 each, got {}",
            s.target_area
        );
    }

    // 3. Extreme finite weights and target_area in solve_voronoi_level must produce finite cells.
    let mut extreme_sites = vec![
        PowerSite {
            uid: 1,
            pos: [25.0, 50.0],
            weight: 1e308,
            target_area: 1e308,
        },
        PowerSite {
            uid: 2,
            pos: [75.0, 50.0],
            weight: 1e308,
            target_area: 1e308,
        },
    ];
    let cells = solve_voronoi_level(&square, &mut extreme_sites);
    assert_eq!(cells.len(), 2);
    for c in &cells {
        assert!(c.area.is_finite() && c.area > 0.0, "cell area must be finite positive, got {}", c.area);
        assert!(c.centroid[0].is_finite() && c.centroid[1].is_finite());
        assert!(c.polygon.len() >= 3);
        for p in &c.polygon {
            assert!(p[0].is_finite() && p[1].is_finite());
        }
    }

    // 4. NaN/Inf/subnormal sites and 1-node site must remain finite.
    let mut weird_sites = vec![
        PowerSite {
            uid: 10,
            pos: [f64::NAN, f64::INFINITY],
            weight: f64::NAN,
            target_area: f64::MIN_POSITIVE,
        },
        PowerSite {
            uid: 20,
            pos: [30.0, 70.0],
            weight: f64::NEG_INFINITY,
            target_area: f64::INFINITY,
        },
    ];
    let weird_cells = solve_voronoi_level(&square, &mut weird_sites);
    assert_eq!(weird_cells.len(), 2);
    for c in &weird_cells {
        assert!(c.area.is_finite());
        assert!(c.centroid[0].is_finite() && c.centroid[1].is_finite());
    }
}

#[test]
fn r8_0003_phase_non_contiguous_ids_and_large_graph() {
    // Contiguous vs non-contiguous identical 3-cycle paradox must produce identical phase fields!
    let mk_paradox = |ids: [usize; 5]| ProofStrand {
        theorem: "paradox".into(),
        statement: String::new(),
        source_label: "r8".into(),
        status: "held".into(),
        nodes: vec![
            mk_node(ids[0], NodeKind::Root, None),
            mk_node(ids[1], NodeKind::Subgoal, Some(ids[0])),
            mk_node(ids[2], NodeKind::Subgoal, Some(ids[0])),
            mk_node(ids[3], NodeKind::Subgoal, Some(ids[0])),
            mk_node(ids[4], NodeKind::Hole, None),
        ],
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: vec![
            Link { from: ids[1], to: ids[2], style: LinkStyle::Opposes },
            Link { from: ids[2], to: ids[3], style: LinkStyle::Opposes },
            Link { from: ids[3], to: ids[1], style: LinkStyle::Opposes },
        ],
        notice: None,
        demo: false,
    };

    let pf_contig = compute_phase_field(&[mk_paradox([0, 1, 2, 3, 4])]);
    let pf_sparse = compute_phase_field(&[mk_paradox([100, 200, 300, 400, 500])]);

    let max_diff = pf_contig
        .cells
        .iter()
        .zip(pf_sparse.cells.iter())
        .map(|(a, b)| (a.vx - b.vx).abs().max((a.vz - b.vz).abs()).max((a.curl - b.curl).abs()))
        .fold(0.0_f32, f32::max);
    assert!(
        max_diff < 1e-4,
        "non-contiguous node IDs must yield identical phase field to contiguous IDs, max_diff={max_diff}"
    );

    // 5,000-node graph must complete rapidly with all finite cells.
    let big = ProofStrand {
        theorem: "big-phase".into(),
        statement: String::new(),
        source_label: "r8".into(),
        status: "proved".into(),
        nodes: (0..5000).map(|i| mk_node(i * 10, NodeKind::Auto, None)).collect(),
        outposts: Vec::new(),
        tethers: Vec::new(),
        links: Vec::new(),
        notice: None,
        demo: false,
    };
    let pf_big = compute_phase_field(&[big]);
    assert!(pf_big.cells.iter().all(|c| c.vx.is_finite() && c.vz.is_finite() && c.curl.is_finite()));
}

#[test]
fn r8_0004_control_bidi_labels_and_fault_lines_empty_module() {
    // 1. actuarial.rs: reject ANSI ESC and BiDi RLO in ward and forfeit event_id.
    let bad_actuarial_ward = r#"{
        "format": "summonr-actuarial/1",
        "repute": 0.8,
        "stipend": {"earned": 10, "owner_hard_ceiling": 100},
        "ward": "relaxed\u202esyawla"
    }"#;
    assert!(
        parse_actuarial_json(bad_actuarial_ward).is_err(),
        "actuarial ward with BiDi override must be rejected"
    );

    let bad_actuarial_esc = r#"{
        "format": "summonr-actuarial/1",
        "repute": 0.8,
        "stipend": {"earned": 10, "owner_hard_ceiling": 100},
        "forfeits": [{"event_id": "\u001b[31mspoof", "wager": 0.9, "outcome": "blot"}]
    }"#;
    assert!(
        parse_actuarial_json(bad_actuarial_esc).is_err(),
        "actuarial forfeit event_id with ANSI ESC must be rejected"
    );

    // 2. lapse.rs: reject BiDi and ANSI ESC in lapse_id and target_symbol.
    let bad_lapse_bidi = r#"{
        "format": "summonr-lapse/1",
        "sim": true,
        "lapse_id": "lapse-\u202e1",
        "foil_id": "foil-1",
        "target_symbol": "foo::bar",
        "aspect_digest": "sha256:0123456789abcdef",
        "missed_by": ["guard-a"]
    }"#;
    assert!(
        parse_summonr_lapse_json(bad_lapse_bidi).is_err(),
        "lapse_id with BiDi override must be rejected"
    );
    let bad_lapse_ctrl = r#"{
        "format": "summonr-lapse/1",
        "sim": true,
        "lapse_id": "lapse-1",
        "foil_id": "foil-1",
        "target_symbol": "foo\u001b[2Jbar",
        "aspect_digest": "sha256:0123456789abcdef",
        "missed_by": ["guard-a"]
    }"#;
    assert!(
        parse_summonr_lapse_json(bad_lapse_ctrl).is_err(),
        "target_symbol with ANSI ESC must be rejected"
    );

    // 3. fault_lines.rs: leading-slash file must not derive empty module="", and BiDi/control rejected.
    let leading_slash = r#"{
        "format": "leyline-strain/1",
        "aspect": "sha256:0123456789abcdef",
        "file": "/crates/core/src/lib.rs",
        "strain": 0.7,
        "trend": "rising"
    }"#;
    let recs = parse_leyline_strain_json(leading_slash).expect("leading-slash file should parse");
    assert_eq!(recs[0].module, "crates", "leading slash must not produce empty module");

    let slash_only = r#"{
        "format": "leyline-strain/1",
        "aspect": "sha256:0123456789abcdef",
        "file": "///",
        "strain": 0.7,
        "trend": "rising"
    }"#;
    assert!(
        parse_leyline_strain_json(slash_only).is_err(),
        "slash-only file deriving empty module must fail closed"
    );

    let bad_strain_bidi = r#"{
        "format": "leyline-strain/1",
        "aspect": "sha256:0123456789abcdef",
        "module": "core\u202e",
        "strain": 0.5,
        "trend": "rising"
    }"#;
    assert!(
        parse_leyline_strain_json(bad_strain_bidi).is_err(),
        "fault_lines module with BiDi must be rejected"
    );

    // 4. petition.rs: reject control/BiDi in petition_id and inquest.receipts.tool.
    let bad_petition = r#"{
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "pet-1\r\nFAKE",
            "ritual": "deploy",
            "reagent": "prod",
            "action": "apply",
            "target_binding": "us-east",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "layer1": null
    }"#;
    assert!(
        parse_petition_brief_json(bad_petition).is_err(),
        "petition_id with CR/LF control chars must be rejected"
    );

    let bad_inquest_tool_bidi = r#"{
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "pet-1",
            "ritual": "deploy",
            "reagent": "prod",
            "action": "apply",
            "target_binding": "us-east",
            "payload_preview": "ok",
            "redaction_count": 0
        },
        "inquest": {
            "budget_calls_used": 1,
            "budget_calls_max": 4,
            "receipts": [{
                "receipt_id": "r1",
                "tool": "scry pierce \u202e",
                "verdict": "clear",
                "digest": "sha256:0123456789abcdef",
                "read_only": true,
                "mana_cost": 0
            }]
        },
        "layer1": null
    }"#;
    let parsed = parse_petition_brief_json(bad_inquest_tool_bidi);
    assert!(
        parsed.is_err()
            || !parsed
                .as_ref()
                .unwrap()
                .inquest
                .as_ref()
                .unwrap()
                .receipts[0]
                .verified_tally,
        "inquest tool with BiDi override must be rejected or downgraded from verified_tally"
    );
}

#[test]
fn bb_r8_0001_lapse_dedup_and_strict_format() {
    // 1. Container payload without `format` must fail closed.
    let mut spam_lapses = Vec::new();
    for _ in 0..MAX_LAPSE_POCKETS {
        spam_lapses.push(serde_json::json!({
            "sim": true,
            "lapse_id": "dup-id",
            "foil_id": "foil-dup",
            "target_symbol": "spam::sym",
            "aspect_digest": "sha256:0000000000000000",
            "missed_by": ["g", "g", "g", "g", "g"]
        }));
    }
    spam_lapses.push(serde_json::json!({
        "sim": true,
        "lapse_id": "real-multi-guard",
        "foil_id": "foil-real",
        "target_symbol": "real::sym",
        "aspect_digest": "sha256:1111111111111111",
        "missed_by": ["guard_a", "guard_b", "guard_c", "guard_d"]
    }));
    let missing_fmt = serde_json::json!({ "lapses": spam_lapses }).to_string();
    assert!(
        parse_summonr_lapse_json(&missing_fmt).is_err(),
        "container payload omitting `format` must be rejected"
    );

    // 2. Duplicate `lapse_id`s with valid `format` must fail closed.
    let with_fmt_dups = serde_json::json!({
        "format": "summonr-lapse/1",
        "lapses": spam_lapses
    })
    .to_string();
    assert!(
        parse_summonr_lapse_json(&with_fmt_dups).is_err(),
        "duplicate lapse_ids in container payload must be rejected"
    );

    // 3. `parse_missed_by` deduplicates duplicate guard names so single-guard spam cannot
    //    outrank genuine multi-guard dead zones.
    let dedup_guards_json = serde_json::json!({
        "format": "summonr-lapse/1",
        "lapses": [
            {
                "sim": true,
                "lapse_id": "single-guard-inflated",
                "foil_id": "foil-1",
                "target_symbol": "a::spam",
                "aspect_digest": "sha256:aaaaaaaaaaaaaaaa",
                "missed_by": ["g", "g", "g", "g", "g"]
            },
            {
                "sim": true,
                "lapse_id": "real-multi-guard",
                "foil_id": "foil-2",
                "target_symbol": "z::real",
                "aspect_digest": "sha256:bbbbbbbbbbbbbbbb",
                "missed_by": ["guard_a", "guard_b", "guard_c", "guard_d", "guard_a"]
            }
        ]
    })
    .to_string();
    let parsed = parse_summonr_lapse_json(&dedup_guards_json).expect("valid distinct lapse_ids");
    assert_eq!(parsed[0].missed_by, vec!["g".to_string()]);
    assert_eq!(
        parsed[1].missed_by,
        vec![
            "guard_a".to_string(),
            "guard_b".to_string(),
            "guard_c".to_string(),
            "guard_d".to_string()
        ]
    );
    let overlay = build_lapse_overlay(&parsed, None, MAX_LAPSE_POCKETS);
    assert_eq!(overlay.pockets[0].lapse_id, "real-multi-guard");
    assert_eq!(overlay.pockets[1].lapse_id, "single-guard-inflated");

    // 4. Direct `build_lapse_overlay` defense-in-depth: 64 duplicate `lapse_id`s with inflated
    //    `missed_by` must never evict `real-multi-guard`.
    let mut direct_records = Vec::new();
    for _ in 0..MAX_LAPSE_POCKETS {
        direct_records.push(LapseRecord {
            lapse_id: "dup-id".into(),
            foil_id: "foil-dup".into(),
            target_symbol: "spam::sym".into(),
            aspect_digest: "sha256:0000000000000000".into(),
            missed_by: vec!["g".into(), "g".into(), "g".into(), "g".into(), "g".into()],
            module: None,
            path: None,
            mutation_kind: None,
        });
    }
    direct_records.push(LapseRecord {
        lapse_id: "real-multi-guard".into(),
        foil_id: "foil-real".into(),
        target_symbol: "real::sym".into(),
        aspect_digest: "sha256:1111111111111111".into(),
        missed_by: vec![
            "guard_a".into(),
            "guard_b".into(),
            "guard_c".into(),
            "guard_d".into(),
        ],
        module: None,
        path: None,
        mutation_kind: None,
    });
    let direct_overlay = build_lapse_overlay(&direct_records, None, MAX_LAPSE_POCKETS);
    assert_eq!(direct_overlay.pockets.len(), 2);
    assert_eq!(direct_overlay.pockets[0].lapse_id, "real-multi-guard");
    assert_eq!(direct_overlay.pockets[1].lapse_id, "dup-id");
    assert_eq!(direct_overlay.pockets[1].missed_by, vec!["g".to_string()]);
}

#[test]
fn bb_r8_0002_watch_sock_file_guard_bounded_line_and_threshold() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");

    // 1. `--threshold` must reject NaN, Inf, -Inf, negative, and > 1.0 with exit 2.
    for bad in ["NaN", "inf", "-inf", "-0.1", "1.5"] {
        let mut child = Command::new(bin)
            .args(["watch", "--threshold", bad])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn scry-cli watch --threshold");
        drop(child.stdin.take());
        let out = child.wait_with_output().expect("wait watch --threshold");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for --threshold {bad}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. `--sock` must NOT unlink an existing regular file (or symlink or dir).
    let tmp_dir = std::env::temp_dir().join(format!("scry-bb-r8-0002-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let precious = tmp_dir.join("precious.txt");
    std::fs::write(&precious, b"important\n").unwrap();

    let out = Command::new(bin)
        .args(["watch", "--sock", precious.to_str().unwrap()])
        .output()
        .expect("run scry-cli watch --sock on regular file");
    assert_eq!(
        out.status.code(),
        Some(2),
        "watch --sock on regular file must fail closed with exit 2; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let content = std::fs::read_to_string(&precious).expect("precious.txt must still exist");
    assert_eq!(content, "important\n", "precious.txt must remain intact");

    // 3. Oversized newline-free stdin line (> MAX_WATCH_LINE_BYTES) is drained in O(1) memory
    //    and followed cleanly by a valid digest on EOF.
    let mut child = Command::new(bin)
        .args(["watch", "--threshold", "0.75"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli watch oversized line");
    {
        let mut stdin = child.stdin.take().unwrap();
        let big = vec![b'x'; MAX_WATCH_LINE_BYTES * 3];
        stdin.write_all(&big).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    let out = child.wait_with_output().expect("wait watch oversized line");
    assert_eq!(
        out.status.code(),
        Some(0),
        "watch must handle oversized line cleanly without OOM; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn bb_r8_0003_petition_inquest_tool_strict_allowlist() {
    let make_brief = |tool: &str| {
        serde_json::json!({
            "schema_version": "petition-brief/1",
            "advisory_only": true,
            "scrubbed": true,
            "advisory_status": "unavailable",
            "layer0": {
                "petition_id": "pet-bb-r8-0003",
                "ritual": "inquest-check",
                "reagent": "scry",
                "action": "fs.read",
                "target_binding": "crates/scry-core",
                "payload_preview": "read-only check",
                "redaction_count": 0
            },
            "inquest": {
                "budget_calls_used": 1,
                "budget_calls_max": 4,
                "receipts": [{
                    "receipt_id": "r-test",
                    "tool": tool,
                    "verdict": "clear",
                    "digest": "sha256:0123456789abcdef",
                    "read_only": true,
                    "mana_cost": 0
                }]
            },
            "layer1": null
        })
        .to_string()
    };

    // Mutating / combined short flags / attached output paths / path-override flags must ALL be downgraded to hearsay.
    for bad_tool in [
        "scry pierce -wf -o/etc/pwn --write-file=/tmp/x --wards /etc/shadow",
        "scry pierce -wf",
        "scry pierce -o/etc/pwn",
        "scry pierce --write-file=/tmp/x",
        "scry pierce --wards /etc/shadow",
        "scry pierce --vows /etc/shadow",
        "scry pierce --source ../etc/passwd",
        "scry pierce --source /etc/passwd",
        "scry dom check-diff --wards /etc/shadow",
        "leyline deps --root /etc",
        "scry pierce --format=json --unknown-flag",
    ] {
        let raw = make_brief(bad_tool);
        let brief = parse_petition_brief_json(&raw).expect("parse brief");
        let inq = brief.inquest.expect("inquest present");
        assert_eq!(
            inq.hearsay_excluded_count, 1,
            "expected `{bad_tool}` to be excluded as hearsay"
        );
        assert!(
            !inq.receipts[0].verified_tally,
            "expected `{bad_tool}` verified_tally=false"
        );
        assert!(inq.receipts[0].downgrade_reason.is_some());
        let dom = digest_petition_brief_json(&raw).expect("digest brief");
        assert_eq!(dom["inquest_panel"]["receipts"][0]["badge"], HEARSAY_BADGE);
    }

    // Legitimate read-only allowlisted invocations remain verified [tally].
    for good_tool in [
        "scry pierce",
        "scry pierce --format json",
        "scry pierce --source crates/a --target crates/b --kind crate --format=json",
        "scry dom check-diff --base HEAD~1 --commits 50",
        "leyline deps src/lib.rs:foo --format marain",
        "summonr rehearse --ritual repo-status --dry-run",
    ] {
        let raw = make_brief(good_tool);
        let brief = parse_petition_brief_json(&raw).expect("parse brief");
        let inq = brief.inquest.expect("inquest present");
        assert_eq!(
            inq.hearsay_excluded_count, 0,
            "expected valid read-only tool `{good_tool}` to remain verified tally"
        );
        assert!(inq.receipts[0].verified_tally);
        assert!(inq.receipts[0].downgrade_reason.is_none());
        let dom = digest_petition_brief_json(&raw).expect("digest brief");
        assert_eq!(dom["inquest_panel"]["receipts"][0]["badge"], TALLY_BADGE);
    }
}
