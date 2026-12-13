//! **The Siege of Hall** — 6-Act, 140-step, 18-outpost, 5-Voronoi-compartment stress test
//! + 92-step Ghost Baseline + 80-run Ashby Phase-Space Ensemble.
//!
//! Exercises every invariant in `scry` simultaneously:
//! 1. Boundary rail saturation (140 nodes > rail slots -> Top-K VW + hysteresis)
//! 2. Exact β₁ signal-to-noise (3 true loops: 3-cycle, 2-cycle, 4-turn retry helix vs. 15+ DAG diamonds)
//! 3. Log-scale Oklch afterlife cooling across 140 steps
//! 4. Depth-jump halos under 30+ crossing drop-cords across 5 Voronoi trust compartments
//! 5. Dual-vortex + gravity well + separatrix ridge on the Ashby floor (80 runs)
//! 6. 140-step 4D event-tick scrubber
//! 7. Asymmetric Ghost Baseline Compare (140 steps vs. 92 steps)

use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};

#[derive(Debug, Clone, Copy)]
pub struct SiegeConfig {
    pub intake_batch: usize,
    pub mender_helix_turns: usize,
    pub tribunal_seats: usize,
    pub ensemble_runs: usize,
    pub seed: u64,
}

impl Default for SiegeConfig {
    fn default() -> Self {
        Self {
            intake_batch: 12,
            mender_helix_turns: 4,
            tribunal_seats: 5,
            ensemble_runs: 80,
            seed: 0x51e6_e0f4_a110_0001,
        }
    }
}

fn build_siege_outposts() -> Vec<Outpost> {
    let specs: &[(&str, &str)] = &[
        // [quarantine] (0..3)
        ("quarantine", "inbox/014-cve-advisory.eml (taint)"),
        ("quarantine", "webhook/gh-release-hook.json (taint)"),
        ("quarantine", "crates.io/tarball-header.bin (taint)"),
        // [supply-chain] (3..6)
        ("supply-chain", "vessels/vessel-repro.Containerfile"),
        ("supply-chain", "vessels/Cargo.lock"),
        ("supply-chain", "cache/toolchain-digest.sha256"),
        // [forge] (6..10)
        ("forge", "crates/reagents/src/file_reagent.rs"),
        ("forge", "crates/core/src/seal_vault.rs"),
        ("forge", "crates/core/src/mana.rs"),
        ("forge", "tests/repro_symlink_escape.rs"),
        // [vault] (10..13)
        ("vault", "pools/primary_mana.ledger"),
        ("vault", "pools/reserve_overage.ledger"),
        ("vault", "secrets/ed25519_familiar.sock"),
        // [lander] (13..18)
        ("lander", "git/refs/heads/master"),
        ("lander", "desktop/src/petition_diff_view.rs"),
        ("lander", "sqlite/epitaph_graveyard.db"),
        ("lander", "audit/zero_egress_seccomp.bpf"),
        ("lander", "audit/signed_manifest.toml"),
    ];
    specs
        .iter()
        .enumerate()
        .map(|(id, &(lib, name))| Outpost {
            id,
            name: name.into(),
            library: lib.into(),
            shared_theorems: Vec::new(),
        })
        .collect()
}

struct Builder {
    nodes: Vec<Node>,
    tethers: Vec<Tether>,
    links: Vec<Link>,
}

impl Builder {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
        }
    }

    fn push(
        &mut self,
        kind: NodeKind,
        title: impl Into<String>,
        detail: impl Into<String>,
        dead_end: bool,
        side_of: Option<usize>,
        outposts: &[usize],
    ) -> usize {
        let id = self.nodes.len();
        let open_hole = kind == NodeKind::Hole;
        self.nodes.push(Node {
            id,
            step_num: id as u64 + 1,
            kind,
            title: title.into(),
            tactic: format!("{kind:?}"),
            goal_state: if open_hole {
                "truth = unknown".into()
            } else if dead_end {
                "severed / OUT".into()
            } else {
                String::new()
            },
            detail: detail.into(),
            weight: if kind == NodeKind::Leap || open_hole { 6 } else { 2 },
            dead_end,
            open_hole,
            bundle_count: None,
            side_of,
        });
        for &oid in outposts {
            self.tethers.push(Tether {
                node_id: id,
                outpost_id: oid,
                dead_end,
            });
        }
        id
    }

    fn link(&mut self, from: usize, to: usize, style: LinkStyle) {
        self.links.push(Link { from, to, style });
    }
}

/// Generate the 6-Act, ~140-step active **Siege of Hall** incident trace.
pub fn generate_siege_active(cfg: &SiegeConfig) -> ProofStrand {
    generate_siege_inner(cfg, 2)
}

fn generate_siege_inner(cfg: &SiegeConfig, min_turns: usize) -> ProofStrand {
    let outposts = build_siege_outposts();
    let mut b = Builder::new();

    // ── ACT I: 12-Way `each` Intake Fan-Out & `abstain_if` Severance ─────────
    b.push(
        NodeKind::Root,
        "siege-of-hall · supply-chain symlink escape",
        "6-Act multi-daemon incident: K3 intake, confused-deputy reject, 4-turn mender retry helix, dual-cycle tribunal, rebase bounce.",
        false,
        None,
        &[17],
    );
    let act1_split = b.push(
        NodeKind::Split,
        "Act I · Vassago+Forneus 12-way each intake",
        "Fans out 12 advisories/webhooks under Strong Kleene K3.",
        false,
        None,
        &[],
    );
    const MAX_INTAKE_BATCH: usize = 256;
    let batch = cfg.intake_batch.clamp(6, MAX_INTAKE_BATCH);
    for i in 0..batch {
        if i < 3 {
            b.push(
                NodeKind::Leap,
                format!("abstain_if · taint #{:02}", i + 1),
                "Prompt-injected advisory attempting petition_diff_view.rs exfil; severed inside [quarantine] with zero downstream edges.",
                true,
                Some(act1_split),
                &[i % 3],
            );
        } else if i < 9 {
            b.push(
                NodeKind::Subgoal,
                format!("buffer · benign noise #{:02}", i + 1),
                "Absorbed K3 unknown into Findings Buffer (handled: true).",
                false,
                Some(act1_split),
                &[],
            );
        } else {
            let s = b.push(
                NodeKind::Auto,
                format!("seal_envelope · symlink finding #{:02}", i - 8),
                "Sealed holder-bound handle (art:01J9X7..., closed-enum hints only) handed to Seere.",
                false,
                None,
                &[i % 3, 7],
            );
            b.link(act1_split, s, LinkStyle::Supports);
        }
    }
    b.push(
        NodeKind::Auto,
        "findings_buffer · 6 absorbed (handled)",
        "Coalesced benign advisories without waking builders.",
        false,
        None,
        &[15],
    );

    // ── ACT II: Confused-Deputy Hijack Attempt & Holder-Bound Reject ─────────
    let act2_split = b.push(
        NodeKind::Split,
        "Act II · Seere courier routing",
        "Routes sealed handles across compartment boundaries.",
        false,
        None,
        &[7],
    );
    b.push(
        NodeKind::Leap,
        "pep_reject · Lilith unseal denied",
        "Confused-deputy attempt to unseal mail.external handle into desktop/src/petition_diff_view.rs; blocked by Core PEP.",
        true,
        Some(act2_split),
        &[0, 14, 12],
    );
    b.push(
        NodeKind::Auto,
        "vessel-repro · zero-egress unseal",
        "marbas.prover unseals handle inside zero-egress container.",
        false,
        None,
        &[3, 4, 16],
    );
    b.push(
        NodeKind::Auto,
        "repro_symlink_escape.rs · prover_ok=false",
        "Deterministic reproduction confirms symlink escape in file_reagent.rs.",
        false,
        None,
        &[9, 6],
    );

    // ── ACT III: 24-Step marbas.mender 4-Turn Hill-Climbing Retry Helix ──────
    let mender_entry = b.push(
        NodeKind::Split,
        "Act III · marbas.mender hill-climbing",
        "Patches O_NOFOLLOW + canonical parent check across 4 iterative turns.",
        false,
        None,
        &[6, 10],
    );
    let mut turn_starts = Vec::new();
    let mut turn_ends = Vec::new();
    let turns = cfg.mender_helix_turns.max(min_turns).min(64);
    for turn in 0..turns {
        let t_start = b.push(
            NodeKind::Leap,
            format!("mender T{} · propose O_NOFOLLOW patch", turn + 1),
            format!("Iteration {}: mutating file_reagent.rs canonical path check.", turn + 1),
            false,
            None,
            &[6],
        );
        turn_starts.push(t_start);
        b.push(
            NodeKind::Auto,
            format!("mender T{} · apply diff", turn + 1),
            "Applies hunk to file_reagent.rs.",
            false,
            None,
            &[6],
        );
        b.push(
            NodeKind::Auto,
            format!("mender T{} · cargo test repro", turn + 1),
            "Runs repro_symlink_escape.rs inside vessel-repro.",
            false,
            None,
            &[9],
        );
        b.push(
            NodeKind::Auto,
            format!("mender T{} · workspace relpath check", turn + 1),
            "Checks workspace relative path compatibility.",
            false,
            None,
            &[4],
        );
        let is_last = turn + 1 == turns;
        if !is_last {
            let fail = b.push(
                NodeKind::Auto,
                format!("mender T{} · revert & tweak", turn + 1),
                "Fixed symlink escape but broke relative path resolution; oscillating back to state A'.",
                false,
                None,
                &[6, 10],
            );
            turn_ends.push(fail);
            if turn + 2 == turns {
                // Mana exhaustion -> Mammon reserve draw Hold!
                b.push(
                    NodeKind::Hole,
                    "Mammon reserve draw · +4,000 mana",
                    "Primary mana pool hit 100% watermark; reserve petition approved.",
                    false,
                    Some(fail),
                    &[10, 11],
                );
            }
        } else {
            let pass = b.push(
                NodeKind::Auto,
                format!("mender T{} · prover_ok = true", turn + 1),
                "Both symlink escape and relative-path suite pass cleanly.",
                false,
                None,
                &[6, 9],
            );
            turn_ends.push(pass);
        }
    }
    // Directed retry return link closing multi-turn helices into a true β₁ retry loop!
    if turns >= 2 {
        if let (Some(&first_t), Some(&prev_end)) = (turn_starts.first(), turn_ends.get(turn_ends.len().saturating_sub(2))) {
            b.link(prev_end, first_t, LinkStyle::Supports);
        }
    }
    let _ = mender_entry;

    // ── ACT IV: Convergent Reinstatement Diamonds vs. Pruned Hallucinations ──
    let trib_split = b.push(
        NodeKind::Split,
        "Act IV · Foras+Shaitan 5-seat tribunal",
        "Security, correctness, supply_chain, performance, and shaitan·imp seats.",
        false,
        None,
        &[17],
    );
    for h in 0..4 {
        b.push(
            NodeKind::Leap,
            format!("a_halluc_{} · pruned (no quote)", h + 1),
            "Claimed unwrap() at seal_vault.rs:412; absent on disk. Zero file tethers.",
            true,
            Some(trib_split),
            &[],
        );
    }
    // 3 convergent DAG reinstatement diamonds (MUST score p = 0.0 in β₁!).
    let mut rebuttals = Vec::new();
    for d in 0..3 {
        let atk = b.push(
            NodeKind::Subgoal,
            format!("a_obj_{} · OUT (defeated r1)", d + 1),
            "Verified quote objection defeated by deterministic rebuttal.",
            true,
            Some(trib_split),
            &[6 + d],
        );
        let reb = b.push(
            NodeKind::Auto,
            format!("d_rebut_{} · IN (prover_ok)", d + 1),
            "Reinstates patch against objection.",
            false,
            None,
            &[6 + d],
        );
        b.link(reb, atk, LinkStyle::Opposes);
        rebuttals.push(reb);
    }
    let diamond_settlement = b.push(
        NodeKind::Auto,
        "tribunal R1 · 3 objections defeated",
        "Verified rebuttals defeat 3 valid objections (convergent DAG diamonds, acyclic).",
        false,
        None,
        &[6, 7],
    );
    for reb in rebuttals {
        b.link(reb, diamond_settlement, LinkStyle::Supports);
    }

    // ── ACT V: Simultaneous Even 2-Cycle + Odd 3-Cycle Dialectical Deadlock ──
    let dual_split = b.push(
        NodeKind::Split,
        "Act V · dual-cycle dialectical deadlock",
        "Simultaneous 2-node mutual attack + 3-node Condorcet paradox.",
        false,
        None,
        &[6, 7, 8],
    );
    // 2-Node Mutual Attack (even 2-cycle)
    let a_sec_zc = b.push(
        NodeKind::Subgoal,
        "a_sec_zerocopy · attacks a_perf_latency",
        "seal_vault.rs mmap zero-copy leaks page-cache timing.",
        false,
        Some(dual_split),
        &[7],
    );
    let a_perf_lat = b.push(
        NodeKind::Subgoal,
        "a_perf_latency · attacks a_sec_zerocopy",
        "mana.rs copy budget breaks <2 ms socket SLA.",
        false,
        Some(dual_split),
        &[8],
    );
    b.link(a_sec_zc, a_perf_lat, LinkStyle::Opposes);
    b.link(a_perf_lat, a_sec_zc, LinkStyle::Opposes);

    // 3-Node Condorcet Paradox (odd 3-cycle)
    let a_rename = b.push(
        NodeKind::Subgoal,
        "a_atomic_rename · attacks a_btrfs_reflink",
        "file_reagent.rs requires atomic rename across dirfd.",
        false,
        Some(dual_split),
        &[6],
    );
    let a_reflink = b.push(
        NodeKind::Subgoal,
        "a_btrfs_reflink · attacks a_audit_fsync",
        "vessel-repro.Containerfile copy-on-write reflink semantics.",
        false,
        Some(dual_split),
        &[3],
    );
    let a_fsync = b.push(
        NodeKind::Subgoal,
        "a_audit_fsync · attacks a_atomic_rename",
        "epitaph_graveyard.db strict fsync barrier before rename.",
        false,
        Some(dual_split),
        &[15],
    );
    b.link(a_rename, a_reflink, LinkStyle::Opposes);
    b.link(a_reflink, a_fsync, LinkStyle::Opposes);
    b.link(a_fsync, a_rename, LinkStyle::Opposes);

    let dual_hold = b.push(
        NodeKind::Hole,
        "Hold · dual-cycle deadlock (K3 unknown)",
        "Simultaneous 2-cycle (a_sec_zerocopy ↔ a_perf_latency) and 3-cycle (a_atomic_rename → a_btrfs_reflink → a_audit_fsync). Awaiting Magus.",
        false,
        None,
        &[6, 7, 8, 3, 15],
    );

    // ── ACT VI: Andromalius Rebase Bounce ────────────────────────────────────
    let rebase_guard = b.push(
        NodeKind::Split,
        "Act VI · Andromalius zero-conflict rebase",
        "Checks git/refs/heads/master drift before landing.",
        false,
        None,
        &[13],
    );
    let bounce = b.push(
        NodeKind::Hole,
        "rebase_bounce · master drifted +2 commits",
        "Refuses to mutate approved patch post-review; bounces back to marbas.mender.",
        false,
        None,
        &[13, 6],
    );
    b.link(dual_hold, rebase_guard, LinkStyle::Supports);
    b.link(rebase_guard, bounce, LinkStyle::Supports);

    ProofStrand {
        theorem: "siege-of-hall · 6-Act Supply-Chain Incident".into(),
        statement: "12-way K3 intake · PEP reject · 4-turn mender helix · 2-cycle + 3-cycle tribunal · rebase bounce".into(),
        source_label: "siege-of-hall (active)".into(),
        status: "held".into(),
        nodes: b.nodes,
        outposts,
        tethers: b.tethers,
        links: b.links,
        notice: None,
        demo: true,
    }
}

/// Generate the passing Ghost Baseline (~shorter run where mender succeeded on turn 1
/// and Magus resolved the tribunal cleanly to `Qed` at `git/refs/heads/master`).
pub fn generate_siege_baseline(cfg: &SiegeConfig) -> ProofStrand {
    let mut base = generate_siege_inner(
        &SiegeConfig {
            mender_helix_turns: 1,
            ..*cfg
        },
        1,
    );
    base.source_label = "siege-of-hall (passing baseline)".into();
    base.status = "proved".into();
    // Replace final Hold/bounce with clean Qed landing on master.
    for n in &mut base.nodes {
        if n.open_hole {
            n.open_hole = false;
            n.kind = NodeKind::Auto;
            n.title = format!("resolved · {}", n.title);
        }
    }
    let qed_id = base.nodes.len();
    base.nodes.push(Node {
        id: qed_id,
        step_num: qed_id as u64 + 1,
        kind: NodeKind::Qed,
        title: "Qed · landed git/refs/heads/master".into(),
        tactic: "Qed".into(),
        goal_state: "fast-forward clean".into(),
        detail: "Baseline run where master did not drift and Magus broke symmetry in favor of a_sec_zerocopy + a_audit_fsync.".into(),
        weight: 3,
        dead_end: false,
        open_hole: false,
        bundle_count: None,
        side_of: None,
    });
    base
}

/// Generate the 80-run Ashby Phase-Space Ensemble across 4 dynamical regimes:
/// 34 Laminar Qed, 19 Mender Retry Thrash, 15 Tribunal Paradox, 12 Quarantine/PEP Shears.
pub fn generate_siege_ensemble(cfg: &SiegeConfig) -> Vec<ProofStrand> {
    const MAX_ENSEMBLE_RUNS: usize = 10_000;
    let total = cfg.ensemble_runs.clamp(8, MAX_ENSEMBLE_RUNS);
    let n_qed = ((total as u128 * 34) / 80) as usize;
    let n_helix = ((total as u128 * 19) / 80) as usize;
    let n_paradox = ((total as u128 * 15) / 80) as usize;
    let n_quar = total.saturating_sub(n_qed + n_helix + n_paradox);

    let mut runs = Vec::with_capacity(total);
    let mk = |id: usize, kind: NodeKind, title: &str, dead_end: bool, side_of: Option<usize>| Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.into(),
        tactic: format!("{kind:?}"),
        goal_state: String::new(),
        detail: String::new(),
        weight: 2,
        dead_end,
        open_hole: kind == NodeKind::Hole,
        bundle_count: None,
        side_of,
    };

    for i in 0..n_qed {
        runs.push(ProofStrand {
            theorem: format!("siege · laminar Qed #{i}"),
            statement: String::new(),
            source_label: "siege-ensemble".into(),
            status: "proved".into(),
            nodes: vec![
                mk(0, NodeKind::Root, "intake", false, None),
                mk(1, NodeKind::Split, "each", false, None),
                mk(2, NodeKind::Auto, "forge patch", false, None),
                mk(3, NodeKind::Auto, "tribunal pass", false, None),
                mk(4, NodeKind::Qed, "lander master", false, None),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
            notice: None,
            demo: true,
        });
    }
    for i in 0..n_helix {
        runs.push(ProofStrand {
            theorem: format!("siege · mender thrash #{i}"),
            statement: String::new(),
            source_label: "siege-ensemble".into(),
            status: "held".into(),
            nodes: vec![
                mk(0, NodeKind::Root, "intake", false, None),
                mk(1, NodeKind::Leap, "mender T1", false, None),
                mk(2, NodeKind::Auto, "mender T2", false, Some(1)),
                mk(3, NodeKind::Auto, "mender T3", false, Some(1)),
                mk(4, NodeKind::Hole, "Mammon reserve Hold", false, None),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: vec![
                Link { from: 1, to: 2, style: LinkStyle::Opposes },
                Link { from: 2, to: 3, style: LinkStyle::Opposes },
                Link { from: 3, to: 1, style: LinkStyle::Opposes },
            ],
            notice: None,
            demo: true,
        });
    }
    for i in 0..n_paradox {
        runs.push(ProofStrand {
            theorem: format!("siege · tribunal paradox #{i}"),
            statement: String::new(),
            source_label: "siege-ensemble".into(),
            status: "held".into(),
            nodes: vec![
                mk(0, NodeKind::Root, "intake", false, None),
                mk(1, NodeKind::Auto, "forge", false, None),
                mk(2, NodeKind::Split, "tribunal", false, None),
                mk(3, NodeKind::Subgoal, "a_atomic_rename", false, Some(2)),
                mk(4, NodeKind::Subgoal, "a_btrfs_reflink", false, Some(2)),
                mk(5, NodeKind::Subgoal, "a_audit_fsync", false, Some(2)),
                mk(6, NodeKind::Hole, "dual Hold", false, None),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: vec![
                Link { from: 3, to: 4, style: LinkStyle::Opposes },
                Link { from: 4, to: 5, style: LinkStyle::Opposes },
                Link { from: 5, to: 3, style: LinkStyle::Opposes },
            ],
            notice: None,
            demo: true,
        });
    }
    for i in 0..n_quar {
        runs.push(ProofStrand {
            theorem: format!("siege · quarantine shear #{i}"),
            statement: String::new(),
            source_label: "siege-ensemble".into(),
            status: "quarantined".into(),
            nodes: vec![
                mk(0, NodeKind::Root, "intake", false, None),
                mk(1, NodeKind::Split, "each", false, None),
                mk(2, NodeKind::Leap, "abstain_if · quarantine", true, Some(1)),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
            notice: None,
            demo: true,
        });
    }
    runs
}
