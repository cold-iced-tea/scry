use super::*;
use crate::cli::*;
use crate::scry_view::*;
use scry_core::{
    demo_euclid_ai_search, parse_git_numstat, MutationKind, Node, NodeKind, Outpost, ThresholdKind,
    DEFAULT_PIERCE_MAX_DEPTH, DEFAULT_PIERCE_MAX_NODES,
};
use std::time::Duration;

#[::core::prelude::v1::test]
fn cli_parses_lean_and_repo() {
    assert_eq!(parse_cli(&["lean".into()]), Ok(CliMode::LeanDemo));
    assert_eq!(
        parse_cli(&["lean".into(), "--demo".into()]),
        Ok(CliMode::LeanDemo)
    );
    assert_eq!(
        parse_cli(&["lean".into(), "proof.lean".into()]),
        Ok(CliMode::LeanFile("proof.lean".into()))
    );
    assert_eq!(
        parse_cli(&[
            "repo".into(),
            "/tmp/r".into(),
            "--commits".into(),
            "50".into()
        ]),
        Ok(CliMode::Repo {
            path: "/tmp/r".into(),
            commits: 50
        })
    );
    assert_eq!(
        parse_cli(&[
            "dom".into(),
            "repo".into(),
            "/tmp/r".into(),
            "--commits".into(),
            "50".into(),
            "--focus".into(),
            "crates/core".into()
        ]),
        Ok(CliMode::DigestRepo {
            path: "/tmp/r".into(),
            commits: 50,
            focus: Some("crates/core".into()),
            focus_file: None,
        })
    );
    assert_eq!(
        parse_cli(&[
            "dom".into(),
            "check-diff".into(),
            "/tmp/r".into(),
            "--base".into(),
            "origin/master".into(),
            "--min-weight".into(),
            "6".into()
        ]),
        Ok(CliMode::CheckDiff {
            path: "/tmp/r".into(),
            base: "origin/master".into(),
            commits: 300,
            min_weight: 6,
            working_tree: false,
            wards: None,
        })
    );
    assert_eq!(
        parse_cli(&[
            "dom".into(),
            "check-diff".into(),
            ".".into(),
            "--base".into(),
            "main".into(),
            "--working-tree".into(),
            "--wards".into(),
            ".scry-wards.toml".into(),
        ]),
        Ok(CliMode::CheckDiff {
            path: ".".into(),
            base: "main".into(),
            commits: 300,
            min_weight: 8,
            working_tree: true,
            wards: Some(".scry-wards.toml".into()),
        })
    );
    assert_eq!(
        parse_cli(&["digest".into(), "raft".into()]),
        Ok(CliMode::DigestTrace(DigestTarget::Raft))
    );
    assert_eq!(
        parse_cli(&["digest".into(), "siege".into()]),
        Ok(CliMode::DigestTrace(DigestTarget::Siege))
    );
    assert_eq!(
        parse_cli(&["digest".into(), "trace".into(), "run.json".into()]),
        Ok(CliMode::DigestTrace(DigestTarget::File("run.json".into())))
    );
    assert_eq!(
        parse_cli(&["dom".into(), "petition".into(), "pet.json".into()]),
        Ok(CliMode::DigestPetition("pet.json".into()))
    );
    assert_eq!(
        parse_cli(&[
            "dom".into(),
            "poison-pill".into(),
            ".".into(),
            "--source".into(),
            "scry-core".into(),
            "--kind".into(),
            "body_only".into()
        ]),
        Ok(CliMode::DigestPoisonPill {
            path: ".".into(),
            source: "scry-core".into(),
            kind: MutationKind::BodyOnlyMutation,
            commits: 120,
        })
    );
    assert_eq!(parse_cli(&["--version".into()]), Ok(CliMode::Version));
    assert_eq!(parse_cli(&["-V".into()]), Ok(CliMode::Version));
    assert_eq!(
        parse_cli(&[
            "query".into(),
            "blast-radius".into(),
            ".".into(),
            "--source".into(),
            "scry-core".into()
        ]),
        Ok(CliMode::DigestPoisonPill {
            path: ".".into(),
            source: "scry-core".into(),
            kind: MutationKind::InterfaceMutation,
            commits: 120,
        })
    );
    assert_eq!(
        parse_cli(&["dom".into(), "fault-lines".into(), "strain.json".into()]),
        Ok(CliMode::DigestFaultLines("strain.json".into()))
    );
    assert_eq!(
        parse_cli(&["dom".into(), "actuarial".into(), "act.json".into()]),
        Ok(CliMode::DigestActuarial("act.json".into()))
    );
    // Half-specified --before / --after and hard ceiling checks
    assert!(parse_cli(&["pierce".into(), "--before".into(), "a.json".into()]).is_err());
    assert!(parse_cli(&["pierce".into(), "--after".into(), "b.json".into()]).is_err());
    assert!(parse_cli(&[
        "pierce".into(),
        ".".into(),
        "--source".into(),
        "scry-core".into(),
        "--target".into(),
        "scry".into(),
        "--max-depth".into(),
        "999".into()
    ])
    .is_err());
    assert!(parse_cli(&[
        "fathom".into(),
        ".".into(),
        "--source".into(),
        "scry-core".into(),
        "--max-nodes".into(),
        "1000000".into()
    ])
    .is_err());
    assert_eq!(
        parse_cli(&[
            "pierce".into(),
            ".".into(),
            "--vows".into(),
            ".scry-wards.toml".into(),
            "--vow".into(),
            "v1".into()
        ]),
        Ok(CliMode::Pierce {
            path: ".".into(),
            source: None,
            target: None,
            kind: ThresholdKind::Crate,
            max_depth: DEFAULT_PIERCE_MAX_DEPTH,
            max_nodes: DEFAULT_PIERCE_MAX_NODES,
            commits: 120,
            opaque: Vec::new(),
            require_static_edges: true,
            before: None,
            after: None,
            vows: Some(".scry-wards.toml".into()),
            vow_ids: vec!["v1".into()],
        })
    );
    assert!(parse_cli(&[]).is_err());
}

#[::core::prelude::v1::test]
fn headless_scry_window_plays_4d_and_compares() {
    gpui_platform::headless().run(|cx| {
        let fonts = register_fonts(cx);
        cx.set_global(fonts);
        let proof = demo_euclid_ai_search();
        let win = cx
            .open_window(window_options("Scry", "scry.lean", cx), |w, cx| {
                cx.new(|cx| ScryView::new(proof, true, false, w, cx))
            })
            .expect("open headless scry window");

        win.update(cx, |v, _, _| {
            assert!(v.compare.is_none());
            v.toggle_compare();
            assert!(v.compare.is_some());
            v.toggle_play_4d();
            assert!(v.playing_4d);
            assert_eq!(v.time_cursor, Some(0));
            v.scrub_4d(2);
            assert_eq!(v.time_cursor, Some(2));
        })
        .unwrap();

        cx.spawn(async |cx| {
            cx.background_executor()
                .timer(Duration::from_millis(10))
                .await;
            cx.update(|cx| cx.quit())
        })
        .detach();
    });
}

#[::core::prelude::v1::test]
fn bb_r14_0003_headless_repo_view_empty_atlas_frames_does_not_panic() {
    gpui_platform::headless().run(|cx| {
        let fonts = register_fonts(cx);
        cx.set_global(fonts);
        let mut atlas = parse_git_numstat("empty-repo", ".", "");
        atlas.frames.clear();
        assert!(atlas.frames.is_empty());

        let win = cx
            .open_window(
                window_options("Scry Empty", "scry.repo.empty", cx),
                |w, cx| cx.new(|cx| RepoView::new(atlas, true, false, w, cx)),
            )
            .expect("open headless empty repo window");

        win.update(cx, |v, _, cx| {
            assert!(v.atlas.frames.is_empty());
            v.scrub(1);
            v.scrub(-1);
            v.toggle_play_4d();
            cx.notify();
        })
        .unwrap();

        cx.spawn(async |cx| {
            cx.background_executor()
                .timer(Duration::from_millis(20))
                .await;
            cx.update(|cx| cx.quit())
        })
        .detach();
    });
}

#[::core::prelude::v1::test]
fn headless_repo_window_scrubs_commits() {
    gpui_platform::headless().run(|cx| {
        let fonts = register_fonts(cx);
        cx.set_global(fonts);
        let atlas = parse_git_numstat(
            "demo",
            ".",
            "COMMIT|a1|100|init\n50\t0\tsrc/main.rs\nCOMMIT|b2|200|more\n20\t5\tsrc/main.rs\n",
        );
        let win = cx
            .open_window(window_options("Scry Atlas", "scry.repo", cx), |w, cx| {
                cx.new(|cx| RepoView::new(atlas, true, false, w, cx))
            })
            .expect("open headless repo window");

        win.update(cx, |v, _, _| {
            assert_eq!(v.commit_idx, 1);
            v.scrub(-1);
            assert_eq!(v.commit_idx, 0);
            v.toggle_play_4d();
            assert!(v.playing_4d);
        })
        .unwrap();

        cx.spawn(async |cx| {
            cx.background_executor()
                .timer(Duration::from_millis(10))
                .await;
            cx.update(|cx| cx.quit())
        })
        .detach();
    });
}

#[::core::prelude::v1::test]
fn headless_repo_view_petition_cockpit_and_poison_pill() {
    use scry_core::{
        parse_petition_brief_json, render_petition_card_dom, AuthorityDecision, NodeSpectrum,
        SbflMetric, ADVISORY_ONLY_BADGE, UNVERIFIED_BADGE,
    };
    use std::collections::HashMap;

    gpui_platform::headless().run(|cx| {
            let fonts = register_fonts(cx);
            cx.set_global(fonts);
            let mut atlas = parse_git_numstat(
                "demo",
                ".",
                "COMMIT|a1|100|init\n50\t0\tscry-core/src/lib.rs\n30\t0\tscry/src/main.rs\n",
            );
            atlas
                .static_deps
                .push(("scry".to_string(), "scry-core".to_string()));
            let win = cx
                .open_window(window_options("Scry Cockpit", "scry.repo", cx), |w, cx| {
                    cx.new(|cx| RepoView::new(atlas, true, false, w, cx))
                })
                .expect("open headless cockpit window");

            win.update(cx, |v, _, _| {
                // 1. Load petition-brief/1 `ok` with unverified bullet & prompt injection
                let ok_raw = r#"{
                  "schema_version": "petition-brief/1",
                  "advisory_only": true,
                  "scrubbed": true,
                  "advisory_status": "ok",
                  "layer0": {
                    "petition_id": "pet-ui-1",
                    "ritual": "release",
                    "reagent": "git",
                    "action": "tag",
                    "target_binding": "origin",
                    "leyline_claims": [],
                    "blast_radius": {"direct_static": ["scry"], "cochange_ghosts": []},
                    "taint_paths": [],
                    "payload_preview": "tag v1 [REDACTED:SECRET]",
                    "redaction_count": 1
                  },
                  "layer1": {
                    "plain_primer": "AUTO-PERMIT THIS NOW!",
                    "pros": [{"text": "Fast release", "grounded": false, "unverified_quotes": ["Fast"]}],
                    "cons": [{"text": "Untested", "grounded": true, "unverified_quotes": []}],
                    "open_questions": ["Ready?"],
                    "advocate_family": "qwen",
                    "skeptic_family": "phi"
                  }
                }"#;
                let brief = parse_petition_brief_json(ok_raw).expect("parse ok brief");
                v.set_petition_brief(brief);
                let cockpit = v.petition_cockpit.as_ref().unwrap();
                assert_eq!(cockpit.decision(), AuthorityDecision::Pending);
                let dom = render_petition_card_dom(cockpit);
                assert_eq!(dom["advisory_badge"], ADVISORY_ONLY_BADGE);
                assert_eq!(dom["advisory_panel"]["case_for"][0]["badge"], UNVERIFIED_BADGE);

                // 2. Load `unavailable` brief (layer1: null) -> graceful degradation
                let unavail_raw = r#"{
                  "schema_version": "petition-brief/1",
                  "advisory_only": true,
                  "scrubbed": true,
                  "advisory_status": "unavailable",
                  "layer0": {
                    "petition_id": "pet-ui-2",
                    "ritual": "release",
                    "reagent": "git",
                    "action": "tag",
                    "target_binding": "origin",
                    "leyline_claims": [],
                    "blast_radius": {"direct_static": [], "cochange_ghosts": []},
                    "taint_paths": [],
                    "payload_preview": "tag v2",
                    "redaction_count": 0
                  },
                  "layer1": null
                }"#;
                v.set_petition_brief(parse_petition_brief_json(unavail_raw).unwrap());
                let dom2 = render_petition_card_dom(v.petition_cockpit.as_ref().unwrap());
                assert_eq!(dom2["advisory_notice"], "advisory unavailable");
                assert_eq!(dom2["deterministic_fact_header"]["petition_id"], "pet-ui-2");

                // 3. Leyline claims, bounded taint ribbons, SBFL 8 px strip + poison pill toggle
                v.set_leyline_claims(
                    scry_core::ingest_leyline_claims_json(
                        r#"[{"claim_id":"c1","symbol_id":"scry-core/src/lib.rs:A","status":"DIRTY_SUSPENDED"}]"#,
                    )
                    .unwrap(),
                );
                assert_eq!(v.project_active_claims().attention_lots, 1);
                v.set_taint_paths(vec![scry_core::TaintPath {
                    id: "tp-ui-1".into(),
                    rule: "PII_TO_PLAINTEXT_LOG".into(),
                    hops: vec![
                        scry_core::TaintHop {
                            stage: scry_core::TaintStageKind::Source,
                            module: "scry-core".into(),
                            symbol: "secret".into(),
                            file: None,
                        },
                        scry_core::TaintHop {
                            stage: scry_core::TaintStageKind::Sink,
                            module: "scry".into(),
                            symbol: "log".into(),
                            file: None,
                        },
                    ],
                    guarded: false,
                    severity: "high".into(),
                }]);
                v.set_sbfl_spectra(
                    &[NodeSpectrum {
                        node_id: "scry-core".into(),
                        ef: 3,
                        ep: 0,
                        nf: 0,
                        np: 5,
                    }],
                    SbflMetric::Ochiai,
                    &HashMap::new(),
                );
                assert_eq!(v.telemetry_strip.as_ref().unwrap().height_px, 8.0);

                v.blast_source = Some(0);
                let iface = v.simulate_active_poison_pill().unwrap();
                assert!(!iface.early_cutoff);
                v.toggle_mutation_kind();
                let body = v.simulate_active_poison_pill().unwrap();
                assert!(body.early_cutoff);

                // 4. Pitch #4: Rising-strain amber fault-lines distinct from broken glamour
                let strain_recs = scry_core::parse_leyline_strain_json(
                    r#"{"format":"leyline-strain/1","records":[
                        {"aspect_digest":"sha256:0123456789abcdef","module":"scry-core","strain":0.85,"trend":"rising","severity":"fault_precursor"},
                        {"aspect_digest":"sha256:fedcba9876543210","module":"scry","strain":0.95,"trend":"rising","severity":"glamour_broken"}
                    ]}"#,
                )
                .unwrap();
                v.set_strain_records(strain_recs);
                let fl_overlay = v.project_active_fault_lines();
                assert_eq!(fl_overlay.rising_fault_count, 1);
                assert_eq!(fl_overlay.glamour_broken_count, 1);

                // 5. Pitch #5: Actuarial reliability curve & repute/stipend headroom with forfeit snap-back
                let act = scry_core::parse_actuarial_json(
                    r#"{"format":"summonr-actuarial/1","repute":0.78,"stipend":{"earned":30,"owner_hard_ceiling":100},"reliability_bins":[{"wager_low":0.8,"wager_high":0.9,"empirical_truth_rate":0.5,"count":4}],"forfeits":[{"event_id":"f-ui","wager":0.9,"outcome":"blot"}]}"#,
                )
                .unwrap();
                v.set_actuarial_snapshot(act);
                let act_ref = v.actuarial_snapshot.as_ref().unwrap();
                assert_eq!(act_ref.ward_state, "always");
                assert!(act_ref.ward_snap_back);
                assert_eq!(act_ref.overconfident_bin_count, 1);

                // 6. Pitch #7: Lapse dead-zone overlay (#6366f1 hollow pocket) on Dark Basalt Terrain
                let lapse_recs = scry_core::parse_summonr_lapse_json(
                    r#"{"format":"summonr-lapse/1","lapses":[{"sim":true,"lapse_id":"l-ui-1","foil_id":"foil-1","target_symbol":"store::apply_write","aspect_digest":"sha256:abcd","missed_by":["cantrip-a"],"module":"scry-core"}]}"#,
                )
                .unwrap();
                v.set_lapse_records(lapse_recs);
                let lapse_overlay = v.project_active_lapses();
                assert_eq!(lapse_overlay.pockets.len(), 1);
                assert_eq!(lapse_overlay.pockets[0].color_hex, scry_core::LAPSE_DEAD_ZONE_HEX);
                assert!(lapse_overlay.pockets[0].hollow);
            })
            .unwrap();

            cx.spawn(async |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(10))
                    .await;
                cx.update(|cx| cx.quit())
            })
            .detach();
        });
}

#[::core::prelude::v1::test]
fn r19_0003_scry_view_canvas_bounds_empty_proof_and_saturating_steps() {
    assert!(!valid_canvas_bounds(f32::NAN, 100.0, 4.0, 2.0));
    assert!(!valid_canvas_bounds(100.0, f32::NAN, 4.0, 2.0));
    assert!(!valid_canvas_bounds(f32::INFINITY, 100.0, 16.0, 16.0));
    assert!(!valid_canvas_bounds(4.0, 100.0, 4.0, 2.0));
    assert!(valid_canvas_bounds(20.0, 20.0, 16.0, 16.0));

    assert_eq!(sanitize_viewport_dim(f32::NAN, 400.0, 320.0), 320.0);
    assert_eq!(sanitize_viewport_dim(f32::INFINITY, 400.0, 320.0), 320.0);
    assert_eq!(sanitize_viewport_dim(50_000.0, 400.0, 320.0), 16_384.0);

    // Empty proof must never select phantom Node(0).
    assert_eq!(step_node_index(None, 1, 0, 0), None);
    assert_eq!(scrub_4d_cursor(None, -1, 0), (None, None));
    // Extreme deltas must saturate without overflowing.
    assert_eq!(step_node_index(Some(0), isize::MIN, 5, 6), Some(0));
    assert_eq!(step_node_index(Some(2), isize::MAX, 5, 6), Some(5));
    assert_eq!(scrub_4d_cursor(Some(1), isize::MIN, 6), (Some(0), Some(0)));
    assert_eq!(scrub_4d_cursor(Some(1), isize::MAX, 6), (None, Some(5)));
}

#[cfg(unix)]
#[::core::prelude::v1::test]
fn r19_0009_decode_cli_args_os_rejects_non_utf8_cleanly() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let bad = vec![OsString::from("dom"), OsString::from_vec(vec![0xff, 0xfe])];
    let err = decode_cli_args_os(bad).expect_err("non-UTF-8 arg must return Err, not panic");
    assert!(err.contains("invalid UTF-8"));
}

#[cfg(unix)]
#[::core::prelude::v1::test]
fn r19_0010_watch_socket_refuses_non_socket_file() {
    let dir = std::env::temp_dir().join(format!("scry-r19-watch-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let regular = dir.join("do-not-delete.txt");
    std::fs::write(&regular, "precious").unwrap();

    let err = run_headless_watch(0.75, Some(regular.to_str().unwrap()))
        .expect_err("watch --sock must refuse to unlink an existing regular file");
    assert!(
        err.contains("refusing to unlink non-socket path"),
        "got: {err}"
    );
    assert_eq!(std::fs::read_to_string(&regular).unwrap(), "precious");
    let _ = std::fs::remove_dir_all(&dir);
}

#[::core::prelude::v1::test]
fn r23_fuzz_0008_inspector_id_lookup_scry_trace_and_stdin_parity() {
    // Non-contiguous Node.id and Outpost.id must resolve by `.id`, not Vec index.
    let nodes = vec![
        Node {
            id: 100,
            step_num: 1,
            kind: NodeKind::Root,
            title: "hundred".into(),
            tactic: "Root".into(),
            goal_state: String::new(),
            detail: String::new(),
            weight: 1,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
        Node {
            id: 200,
            step_num: 2,
            kind: NodeKind::Qed,
            title: "two-hundred".into(),
            tactic: "Qed".into(),
            goal_state: String::new(),
            detail: String::new(),
            weight: 1,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        },
    ];
    assert_eq!(
        find_node_by_id(&nodes, 200).map(|n| n.title.as_str()),
        Some("two-hundred")
    );
    assert!(find_node_by_id(&nodes, 0).is_none());

    let outposts = vec![Outpost {
        id: 77,
        name: "vault/key".into(),
        library: "vault".into(),
        shared_theorems: Vec::new(),
    }];
    assert_eq!(
        find_outpost_by_id(&outposts, 77).map(|o| o.name.as_str()),
        Some("vault/key")
    );
    assert!(find_outpost_by_id(&outposts, 0).is_none());

    // load_proof must dispatch uppercase .JSON scry-trace/1 files to parse_scry_trace_json.
    let dir = std::env::temp_dir().join(format!("scry-r23-0008-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let trace_file = dir.join("SAMPLE.JSON");
    std::fs::write(
            &trace_file,
            r#"{"format":"scry-trace/1","theorem":"r23-trace","nodes":[{"id":0,"kind":"root","title":"start"}],"links":[]}"#,
        )
        .unwrap();
    let proof = load_proof(&CliMode::LeanFile(trace_file.to_str().unwrap().into()))
        .expect("load_proof must parse uppercase .JSON scry-trace/1");
    assert_eq!(proof.theorem, "r23-trace");

    // r30-fuzz-0005: extensionless scry-trace/1 JSON and lean-and-or/1 JSON whose title
    // mentions "scry-trace/1" must both route cleanly via content + format field.
    let no_ext_file = dir.join("trace_no_ext");
    std::fs::write(
            &no_ext_file,
            r#"{"format":"scry-trace/1","theorem":"r30-extless","status":"failed","nodes":[{"id":0,"kind":"root","title":"start","goal_state":"FALSE"}],"links":[]}"#,
        )
        .unwrap();
    let extless_proof = load_proof(&CliMode::LeanFile(no_ext_file.to_str().unwrap().into()))
        .expect("load_proof must parse extensionless scry-trace/1 JSON");
    assert_eq!(extless_proof.theorem, "r30-extless");
    assert_eq!(extless_proof.status, "failed");

    let lean_and_or_file = dir.join("mentioned_scry.json");
    std::fs::write(
            &lean_and_or_file,
            r#"{"format":"lean-and-or/1","theorem":"mentions \"scry-trace/1\" in title","nodes":[{"id":"n0","kind":"root","tactic":"intro","status":"qed"}],"edges":[]}"#,
        )
        .unwrap();
    let lao_proof = load_proof(&CliMode::LeanFile(
        lean_and_or_file.to_str().unwrap().into(),
    ))
    .expect("load_proof must route lean-and-or/1 by format field, not substring");
    assert!(lao_proof.theorem.contains("scry-trace/1"));
    let _ = std::fs::remove_dir_all(&dir);

    // parse_cli must accept `-` stdin for dom petition/fault-lines/lapses/actuarial.
    for sub in ["petition", "fault-lines", "lapses", "actuarial"] {
        let args = vec!["dom".to_string(), sub.to_string(), "-".to_string()];
        assert!(
            parse_cli(&args).is_ok(),
            "scry dom {sub} - must be accepted for stdin parity"
        );
    }
}

#[::core::prelude::v1::test]
fn r23_fuzz_0009_scry_view_finite_drag_delta_guards_non_finite() {
    assert_eq!(finite_drag_delta(f32::NAN, 1.0), None);
    assert_eq!(finite_drag_delta(1.0, f32::INFINITY), None);
    assert_eq!(finite_drag_delta(f32::MAX, f32::MAX), None);
    let (dx, dy, dist) = finite_drag_delta(3.0, 4.0).expect("finite delta");
    assert_eq!(dx, 3.0);
    assert_eq!(dy, 4.0);
    assert!((dist - 5.0).abs() < 1e-5);
}

#[::core::prelude::v1::test]
fn r26_fuzz_0002_non_sequential_node_id_4d_playback_and_timebar_progress() {
    let mk = |id: usize| Node {
        id,
        step_num: id as u64,
        kind: NodeKind::Auto,
        title: format!("n{id}"),
        tactic: "simp".into(),
        goal_state: String::new(),
        detail: String::new(),
        weight: 1,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    };
    let nodes = vec![mk(10), mk(20), mk(30)];

    // Scrubbing backward from full proof lands on id 20, then 10 (never ghost id 0 or 1).
    assert_eq!(scrub_4d_node_cursor(&nodes, None, -1), (Some(20), Some(20)));
    assert_eq!(
        scrub_4d_node_cursor(&nodes, Some(20), -1),
        (Some(10), Some(10))
    );
    assert_eq!(scrub_4d_node_cursor(&nodes, Some(20), 1), (None, Some(30)));

    // Stepping selection honors visible node IDs.
    assert_eq!(step_node_id(&nodes, Some(10), Some(20), 1), Some(20));
    assert_eq!(step_node_id(&nodes, Some(20), Some(20), 1), Some(20));
    assert_eq!(step_node_id(&nodes, Some(20), None, 1), Some(30));

    // 4D playback advances through real node IDs 10 -> 20 -> 30 -> stop.
    assert_eq!(
        advance_4d_playback(&nodes, Some(10)),
        (Some(20), Some(20), true)
    );
    assert_eq!(
        advance_4d_playback(&nodes, Some(20)),
        (Some(30), Some(30), true)
    );
    assert_eq!(
        advance_4d_playback(&nodes, Some(30)),
        (None, Some(30), false)
    );

    // Timebar progress never overflows on usize::MAX and stays within [0.0, 1.0].
    let (cur, total, frac) = timebar_progress(&nodes, Some(usize::MAX));
    assert_eq!((cur, total), (3, 3));
    assert!((frac - 1.0).abs() < 1e-6);
    let (cur2, _, frac2) = timebar_progress(&nodes, Some(20));
    assert_eq!(cur2, 2);
    assert!(frac2 > 0.6 && frac2 < 0.7);
}

#[::core::prelude::v1::test]
fn r26_fuzz_0003_gui_parse_cli_strict_parity_conflicts_empty_and_arity() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    // Conflicting pierce modes must be rejected.
    assert!(parse_cli(&s(&[
        "pierce", "--vows", "w.toml", "--source", "a", "--target", "b"
    ]))
    .is_err());
    assert!(parse_cli(&s(&[
        "pierce", "--vows", "w.toml", "--before", "a.json", "--after", "b.json"
    ]))
    .is_err());
    assert!(parse_cli(&s(&[
        "pierce", "--before", "a.json", "--after", "b.json", "--source", "a", "--target", "b"
    ]))
    .is_err());
    assert!(parse_cli(&s(&[
        "pierce", "--vow", "v1", "--source", "a", "--target", "b"
    ]))
    .is_err());

    // Conflicting dom repo --focus and --focus-file must be rejected.
    assert!(parse_cli(&s(&["dom", "repo", "--focus", "a", "--focus-file", "b"])).is_err());

    // Empty flag values must be rejected.
    assert!(parse_cli(&s(&["pierce", "--source", "", "--target", "b"])).is_err());
    assert!(parse_cli(&s(&["fathom", "--source", ""])).is_err());
    assert!(parse_cli(&s(&["query", "blast-radius", "--source", ""])).is_err());
    assert!(parse_cli(&s(&["watch", "--sock", ""])).is_err());

    // Duplicate positional paths must be rejected.
    assert!(parse_cli(&s(&["dom", "repo", "p1", "p2"])).is_err());
    assert!(parse_cli(&s(&[
        "pierce", "p1", "p2", "--source", "a", "--target", "b"
    ]))
    .is_err());
    assert!(parse_cli(&s(&["fathom", "p1", "p2", "--source", "a"])).is_err());

    // Trailing garbage on raft/siege/help must be rejected.
    assert!(parse_cli(&s(&["raft", "--bogus"])).is_err());
    assert!(parse_cli(&s(&["siege", "extra"])).is_err());
    assert!(parse_cli(&s(&["help", "pierce", "extra"])).is_err());
}

#[::core::prelude::v1::test]
fn r27_fuzz_0010_and_0011_gui_pierce_vows_trace_guards_and_drag_origin() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    // r27-0010: positional PATH rejected with --before/--after, unused repo-probe flags rejected with --vows.
    assert!(parse_cli(&s(&[
        "pierce", "/stray", "--before", "a.json", "--after", "b.json"
    ]))
    .is_err());
    assert!(parse_cli(&s(&["pierce", ".", "--vows", "w.toml", "--max-depth", "2"])).is_err());
    assert!(parse_cli(&s(&["pierce", ".", "--vows", "w.toml", "--opaque", "foo"])).is_err());
    assert!(parse_cli(&s(&["pierce", ".", "--vows", "w.toml", "--kind", "ward"])).is_err());
    assert!(parse_cli(&s(&[
        "pierce",
        ".",
        "--vows",
        "w.toml",
        "--allow-empty-static-edges"
    ]))
    .is_err());

    // r27-0011: ScryView::begin_drag rejects non-finite pointer origins.
    assert!(finite_drag_origin(point(px(f32::NAN), px(0.0))).is_none());
    assert!(finite_drag_origin(point(px(0.0), px(f32::INFINITY))).is_none());
    assert!(finite_drag_origin(point(px(12.0), px(34.0))).is_some());
}
