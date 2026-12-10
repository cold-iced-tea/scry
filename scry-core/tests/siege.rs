use scry_core::{
    compute_beta1_persistence, compute_phase_field, diff_proofs, generate_siege_active,
    generate_siege_baseline, generate_siege_ensemble, layout_proof_compare, layout_proof_with_clay,
    BoundaryState, Camera, CounterfactualState, FoldMode, Frame, SiegeConfig, SpineClay,
};

#[test]
fn siege_of_hall_passes_seven_point_torture_checklist() {
    let cfg = SiegeConfig::default();
    let active = generate_siege_active(&cfg);
    let baseline = generate_siege_baseline(&cfg);
    let ensemble = generate_siege_ensemble(&cfg);

    // 1. 18 outposts across 5 distinct trust compartments.
    assert_eq!(active.outposts.len(), 18);
    let mut comps: Vec<&str> = active.outposts.iter().map(|o| o.library.as_str()).collect();
    comps.sort_unstable();
    comps.dedup();
    assert_eq!(comps.len(), 5, "expected 5 trust compartments, got {comps:?}");

    // 2. Exact β₁ signal-to-noise: 3 true essential loops (3-cycle 0.94, 2-cycle 0.86,
    //    4-turn mender retry helix 0.78) and ZERO DAG diamond false positives!
    let loops = compute_beta1_persistence(&active);
    let essential: Vec<_> = loops.iter().filter(|l| l.essential).collect();
    assert_eq!(
        essential.len(),
        3,
        "expected exactly 3 essential loops (3-cycle, 2-cycle, retry helix), got {essential:?}"
    );
    assert!((essential[0].persistence - 0.94).abs() < 0.02);
    assert!((essential[1].persistence - 0.86).abs() < 0.02);
    assert!((essential[2].persistence - 0.78).abs() < 0.02);

    // 3. 80-run Ashby Phase-Space ensemble extracts vortices, gravity wells, and separatrix.
    assert_eq!(ensemble.len(), 80);
    let pf = compute_phase_field(&ensemble);
    assert_eq!(pf.qed_runs, 34);
    assert_eq!(pf.hold_runs, 34); // 19 mender thrash + 15 tribunal paradox
    assert_eq!(pf.quarantine_runs, 12);
    assert!(!pf.vortices.is_empty());
    assert!(!pf.wells.is_empty());
    assert!(pf.cells.iter().any(|c| c.entropy > 0.5));

    // 4. Full 3D layout + boundary rail saturation renders cleanly without panics.
    let mut boundary = BoundaryState::default();
    let clay = SpineClay::default();
    let cf = CounterfactualState::default();
    let scene = layout_proof_with_clay(
        &active,
        &Camera::default(),
        &Frame {
            w: 1200.0,
            h: 820.0,
            t: 1.0,
            reduced_motion: true,
            fold: FoldMode::Auto,
            time_cursor: None,
            focus_domain: None,
            scan: None,
        },
        Some(&clay),
        Some(&cf),
        Some(&mut boundary),
        Some(&pf),
        Some(&essential[0].vertices),
    );
    assert!(!scene.items.is_empty());

    // 5. Asymmetric Ghost Baseline Compare (active vs shorter passing baseline).
    assert!(active.nodes.len() > baseline.nodes.len());
    let diff = diff_proofs(&active, &baseline);
    assert!(diff.first_divergence.is_some());
    let cmp = layout_proof_compare(
        &active,
        &baseline,
        &diff,
        &Camera::default(),
        &Frame {
            w: 1200.0,
            h: 820.0,
            t: 0.0,
            reduced_motion: true,
            fold: FoldMode::Auto,
            time_cursor: None,
            focus_domain: None,
            scan: None,
        },
    );
    assert!(cmp.items.iter().any(|it| it.depth == -1000.0));
}

#[test]
fn raft_split_vote_demo_detects_livelock_cycle_and_timeout_helix() {
    use scry_core::{
        compute_beta1_persistence, compute_phase_field, generate_raft_ensemble,
        generate_raft_jitter_baseline, generate_raft_livelock,
    };
    let active = generate_raft_livelock();
    let baseline = generate_raft_jitter_baseline();
    let ensemble = generate_raft_ensemble();

    assert_eq!(active.outposts.len(), 5);
    assert!(active.nodes.len() > baseline.nodes.len());

    let loops = compute_beta1_persistence(&active);
    let essential: Vec<_> = loops.iter().filter(|l| l.essential).collect();
    assert_eq!(essential.len(), 2, "expected 3-node split-vote cycle + T4..T6 helix, got {essential:?}");
    assert!((essential[0].persistence - 0.94).abs() < 0.02);
    assert!((essential[1].persistence - 0.78).abs() < 0.02);

    let pf = compute_phase_field(&ensemble);
    assert_eq!(pf.runs_count, 80);
    assert_eq!(pf.qed_runs, 48);
    assert_eq!(pf.hold_runs, 22);
    assert_eq!(pf.quarantine_runs, 10);
    assert!(!pf.vortices.is_empty());
    assert!(!pf.wells.is_empty());

    // Paradox Shatter: Alt-Clicking `node-3` inside the 3-way split-vote cycle breaks symmetry,
    // promotes `node-4` from UNDECIDED -> Resolved (IN), collapses `node-2`, and shatters Hold -> Qed!
    use scry_core::{CounterfactualEffect, Target};
    let mut cf = CounterfactualState::default();
    cf.toggle_target(Target::Node(13)); // node-3 in the 3-cycle [12, 13, 14]
    let rep = cf.evaluate(&active);
    assert_eq!(rep.node_effects.get(&13), Some(&CounterfactualEffect::Poisoned));
    assert_eq!(rep.node_effects.get(&14), Some(&CounterfactualEffect::Resolved));
    assert_eq!(rep.node_effects.get(&12), Some(&CounterfactualEffect::Collapsed));
    assert!(
        rep.shattered_holds.contains(&17),
        "expected Hold (17) to shatter into Qed, got {:?}",
        rep.shattered_holds
    );
}

#[test]
fn scry_digest_emits_compact_payload_free_topology_for_traces_and_repos() {
    use scry_core::{
        digest_repo_json, digest_trace_json, generate_raft_ensemble, generate_raft_livelock,
        parse_git_numstat,
    };

    // 1. Siege trace digest: captures all 3 essential loops, open holds, SPOFs, and Ashby phase.
    let cfg = SiegeConfig::default();
    let siege = generate_siege_active(&cfg);
    let siege_pf = compute_phase_field(&generate_siege_ensemble(&cfg));
    let sj = digest_trace_json(&siege, Some(&siege_pf));
    assert_eq!(sj["format"], "scry-digest/1");
    assert_eq!(sj["kind"], "trace");
    assert_eq!(sj["beta1_loops"].as_array().unwrap().len(), 3);
    assert!(!sj["open_holds"].as_array().unwrap().is_empty());
    assert!(!sj["counterfactual_spofs"].as_array().unwrap().is_empty());
    assert_eq!(sj["ashby_phase"]["runs"], 80);

    // 2. Raft trace digest: captures 3-node split-vote cycle + timeout helix.
    let raft = generate_raft_livelock();
    let raft_pf = compute_phase_field(&generate_raft_ensemble());
    let rj = digest_trace_json(&raft, Some(&raft_pf));
    assert_eq!(rj["format"], "scry-digest/1");
    assert_eq!(rj["beta1_loops"].as_array().unwrap().len(), 2);
    assert_eq!(rj["ashby_phase"]["qed"], 48);

    // 3. Repo digest: surfaces co-change ghost arches with zero static Cargo dependency.
    let atlas = parse_git_numstat(
        "demo",
        ".",
        "COMMIT|a1|100|init\n40\t0\tcrates/alpha/src/lib.rs\n30\t0\tcrates/beta/src/lib.rs\n\
         COMMIT|b2|200|cochange\n10\t2\tcrates/alpha/src/lib.rs\n12\t3\tcrates/beta/src/lib.rs\n",
    );
    let repoj = digest_repo_json(&atlas);
    assert_eq!(repoj["format"], "scry-digest/1");
    assert_eq!(repoj["kind"], "repo");
    assert_eq!(repoj["commits_indexed"], 2);
    assert!(
        !repoj["co_change_ghost_arches"].as_array().unwrap().is_empty(),
        "expected co-change ghost arch between alpha and beta"
    );
}

#[test]
fn live_watch_circuit_breaker_trips_mid_run_on_siege_raft_and_erdos() {
    use scry_core::{
        generate_erdos_szekeres_search, generate_raft_livelock, strand_to_ndjson_events,
        LiveWatcher, WatchConfig,
    };

    // 1. Siege of Hall: streaming replay trips all 3 essential β₁ loops + 3 open holds mid-run!
    let siege = generate_siege_active(&SiegeConfig::default());
    let mut w_siege = LiveWatcher::new("siege", WatchConfig::default());
    let mut siege_alerts = Vec::new();
    for line in strand_to_ndjson_events(&siege) {
        siege_alerts.extend(w_siege.ingest_line(&line).expect("ingest siege event"));
    }
    let loop_alerts: Vec<_> = siege_alerts
        .iter()
        .filter(|a| a.kind == "beta1_cycle")
        .collect();
    let hold_alerts: Vec<_> = siege_alerts
        .iter()
        .filter(|a| a.kind == "open_hold")
        .collect();
    assert_eq!(loop_alerts.len(), 3, "expected 3 β₁ loop interrupts on siege");
    assert_eq!(hold_alerts.len(), 3, "expected 3 open_hold interrupts on siege");
    // The mender retry helix must trip MID-RUN (well before the 62-step end of trace!).
    assert!(
        loop_alerts.iter().any(|a| a.step_index < 40),
        "expected mender helix to trip mid-run before step 40, got {:?}",
        loop_alerts.iter().map(|a| a.step_index).collect::<Vec<_>>()
    );

    // 2. Raft Split-Vote Livelock: trips both timeout helix and 3-way split-vote cycle!
    let raft = generate_raft_livelock();
    let mut w_raft = LiveWatcher::new("raft", WatchConfig::default());
    let mut raft_loops = 0usize;
    for line in strand_to_ndjson_events(&raft) {
        for a in w_raft.ingest_line(&line).expect("ingest raft event") {
            if a.kind == "beta1_cycle" {
                raft_loops += 1;
            }
        }
    }
    assert_eq!(raft_loops, 2, "expected 2 β₁ loop interrupts on raft");

    // 3. Erdős–Szekeres Lean 4 search: trips on cyclic simp/rw restatement + sorry airlock!
    let erdos = generate_erdos_szekeres_search();
    let mut w_erdos = LiveWatcher::new("erdos", WatchConfig::default());
    let mut erdos_alerts = Vec::new();
    for line in strand_to_ndjson_events(&erdos) {
        erdos_alerts.extend(w_erdos.ingest_line(&line).expect("ingest erdos event"));
    }
    assert!(
        erdos_alerts.iter().any(|a| a.kind == "beta1_cycle"),
        "expected β₁ cycle interrupt on Erdős–Szekeres simp/rw loop"
    );
    assert!(
        erdos_alerts.iter().any(|a| a.kind == "open_hold"),
        "expected open_hold interrupt on Erdős–Szekeres sorry airlock"
    );
}
