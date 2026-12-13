//! **Raft Consensus Split-Vote Livelock** — universally recognizable distributed-systems
//! flagship demo for `scry raft`.
//!
//! - **5 Server Outposts:** `node-1/wal.log` .. `node-5/wal.log` across `[quorum]` and `[partition]`.
//! - **Act I (Term 3):** Steady leader heartbeats & log replication.
//! - **Act II (Terms 4 → 6):** Synchronized election timeouts coil into a 3-turn retry helix
//!   (`p = 0.78`) in S1 · DECK + a 3-node split-vote cycle (`node-2 → node-3 → node-4 → node-2`,
//!   `p = 0.94`) in S3 · CROWN orbiting the amber `◇ Hold · Split-Vote Livelock` airlock.
//! - **Act III (Term 7):** Randomized jitter breaks symmetry; majority quorum reinstates a leader.
//! - **80-Run Ashby Ensemble:** 48 jitter-convergent `Qed` runs, 22 split-vote curl vortex runs,
//!   10 minority-partition quarantine flares.

use crate::scene::{Link, LinkStyle, Node, NodeKind, Outpost, ProofStrand, Tether};

fn raft_outposts() -> Vec<Outpost> {
    vec![
        Outpost { id: 0, name: "node-1/wal.log (leader T3)".into(), library: "quorum".into(), shared_theorems: Vec::new() },
        Outpost { id: 1, name: "node-2/wal.log (candidate)".into(), library: "quorum".into(), shared_theorems: Vec::new() },
        Outpost { id: 2, name: "node-3/wal.log (candidate)".into(), library: "quorum".into(), shared_theorems: Vec::new() },
        Outpost { id: 3, name: "node-4/wal.log (candidate)".into(), library: "quorum".into(), shared_theorems: Vec::new() },
        Outpost { id: 4, name: "node-5/wal.log (partitioned)".into(), library: "quarantine".into(), shared_theorems: Vec::new() },
    ]
}

struct RaftBuilder {
    nodes: Vec<Node>,
    tethers: Vec<Tether>,
    links: Vec<Link>,
}

impl RaftBuilder {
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
                "quorum = unknown (no majority)".into()
            } else if dead_end {
                "stale term / rejected".into()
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

/// Active Raft Split-Vote Livelock trace (Terms 3 → 7) with 3-turn synchronized timeout helix,
/// minority partition quarantine, and 3-candidate Condorcet split-vote cycle.
pub fn generate_raft_livelock() -> ProofStrand {
    let outposts = raft_outposts();
    let mut b = RaftBuilder::new();

    // Act I — Term 3 Steady Leader + Partition Onset
    b.push(
        NodeKind::Root,
        "raft-cluster · 5-node consensus (Term 3)",
        "Steady leader node-1 replicating AppendEntries across 5-node Raft cluster.",
        false,
        None,
        &[0],
    );
    let act1_split = b.push(
        NodeKind::Split,
        "Act I · Term 3 heartbeat & partition",
        "Leader node-1 loses connectivity to node-5 while election timers tick.",
        false,
        None,
        &[0],
    );
    b.push(
        NodeKind::Leap,
        "partition · node-5 isolated (minority)",
        "node-5 times out in minority partition; RequestVote cannot reach majority (severed in quarantine).",
        true,
        Some(act1_split),
        &[4],
    );
    b.push(
        NodeKind::Auto,
        "leader-1 · heartbeat timeout (300ms)",
        "node-1 steps down after missed quorum heartbeat window.",
        false,
        None,
        &[0],
    );

    // Act II — Synchronized Timeout Retry Helix (Terms 4 -> 5 -> 6)
    let _act2_split = b.push(
        NodeKind::Split,
        "Act II · synchronized timeout helix (T4–T6)",
        "Identical 300ms election timeouts cause repeated split-vote elections with zero leader.",
        false,
        None,
        &[1, 2, 3],
    );
    let t4_start = b.push(
        NodeKind::Leap,
        "Term 4 · RequestVote broadcast (300ms)",
        "node-2, node-3, node-4 start Term 4 simultaneously; each votes for itself.",
        false,
        None,
        &[1],
    );
    b.push(
        NodeKind::Auto,
        "Term 4 · split 1-1-1 (no majority)",
        "No candidate reaches 3/5 quorum; timers reset identically.",
        false,
        None,
        &[2],
    );
    b.push(
        NodeKind::Leap,
        "Term 5 · RequestVote broadcast (300ms)",
        "Synchronized retry in Term 5 reproduces identical split vote.",
        false,
        None,
        &[2],
    );
    b.push(
        NodeKind::Auto,
        "Term 5 · split 1-1-1 (no majority)",
        "Election thrash continues; client writes stalled.",
        false,
        None,
        &[3],
    );
    b.push(
        NodeKind::Leap,
        "Term 6 · RequestVote broadcast (300ms)",
        "Third consecutive synchronized election timeout.",
        false,
        None,
        &[3],
    );
    let t6_end = b.push(
        NodeKind::Auto,
        "Term 6 · livelock detected",
        "3 consecutive split terms with zero committed log index.",
        false,
        None,
        &[1, 2, 3],
    );
    // Backward retry link closing Terms 4..6 into a β₁ retry helix (p = 0.78)!
    b.link(t6_end, t4_start, LinkStyle::Supports);

    // Act III — 3-Candidate Split-Vote Cycle in S3 · CROWN
    let act3_split = b.push(
        NodeKind::Split,
        "Act III · Term 6 split-vote symmetry",
        "Three equal-log candidates block one another from reaching 3/5 quorum.",
        false,
        None,
        &[1, 2, 3],
    );
    let c_n2 = b.push(
        NodeKind::Subgoal,
        "node-2 · blocks node-3 (Term 6)",
        "node-2 already voted for self in Term 6; rejects node-3 RequestVote.",
        false,
        Some(act3_split),
        &[1],
    );
    let c_n3 = b.push(
        NodeKind::Subgoal,
        "node-3 · blocks node-4 (Term 6)",
        "node-3 already voted for self in Term 6; rejects node-4 RequestVote.",
        false,
        Some(act3_split),
        &[2],
    );
    let c_n4 = b.push(
        NodeKind::Subgoal,
        "node-4 · blocks node-2 (Term 6)",
        "node-4 already voted for self in Term 6; rejects node-2 RequestVote.",
        false,
        Some(act3_split),
        &[3],
    );
    b.link(c_n2, c_n3, LinkStyle::Opposes);
    b.link(c_n3, c_n4, LinkStyle::Opposes);
    b.link(c_n4, c_n2, LinkStyle::Opposes);

    // Stale Term-3 leader objection defeated by Term-7 quorum (reinstatement!)
    let stale_n1 = b.push(
        NodeKind::Subgoal,
        "stale-leader-1 · OUT (Term 3 < Term 7)",
        "Old leader attempts AppendEntries(Term 3); rejected by higher term.",
        true,
        Some(act3_split),
        &[0],
    );
    let jitter_win = b.push(
        NodeKind::Auto,
        "jitter-165ms · node-2 wins Term 7 (3/5)",
        "Randomized election timeout (165ms vs 280ms) breaks symmetry; defeats stale Term-3 leader.",
        false,
        None,
        &[1, 2, 3],
    );
    b.link(jitter_win, stale_n1, LinkStyle::Opposes);

    let hold = b.push(
        NodeKind::Hole,
        "Hold · Split-Vote Livelock (jitter required)",
        "Without randomized election timeouts, symmetric 3-candidate blocking forms an infinite β₁ livelock. Press [C] to compare against randomized-jitter baseline, or Alt-Click node-2 to simulate partition!",
        false,
        None,
        &[1, 2, 3],
    );
    // Anchor the 3-node split-vote cycle directly into the Hold airlock (never the resolved jitter_win).
    b.link(c_n2, hold, LinkStyle::Supports);
    b.link(c_n3, hold, LinkStyle::Supports);
    b.link(c_n4, hold, LinkStyle::Supports);

    ProofStrand {
        theorem: "raft · Split-Vote Election Livelock (5-Node Cluster)".into(),
        statement: "Synchronized timeouts (T4→T6 helix + 3-node split-vote cycle) vs. randomized jitter symmetry break".into(),
        source_label: "raft-split-vote (synchronized)".into(),
        status: "held".into(),
        nodes: b.nodes,
        outposts,
        tethers: b.tethers,
        links: b.links,
        notice: None,
        demo: true,
    }
}

/// Companion Randomized-Jitter Ghost Baseline (`C`): converges in Term 4 with zero livelock!
pub fn generate_raft_jitter_baseline() -> ProofStrand {
    let outposts = raft_outposts();
    let mut b = RaftBuilder::new();
    b.push(NodeKind::Root, "raft-cluster · 5-node consensus (Term 3)", "Steady leader node-1.", false, None, &[0]);
    b.push(NodeKind::Split, "Act I · Term 3 heartbeat & partition", "node-5 partitioned; node-1 steps down.", false, None, &[0]);
    b.push(NodeKind::Auto, "jitter-152ms · node-2 requests Term 4", "Randomized timeout fires 110ms before peers.", false, None, &[1]);
    b.push(NodeKind::Auto, "quorum 4/5 · node-2 elected leader (T4)", "Fast single-round election with zero split vote.", false, None, &[1, 2, 3]);
    b.push(NodeKind::Qed, "Qed · Term 4 leader replicating cleanly", "Committed log index advances with zero livelock.", false, None, &[1]);

    ProofStrand {
        theorem: "raft · Randomized-Jitter Baseline".into(),
        statement: "150–300ms randomized timeouts break symmetry on Term 4".into(),
        source_label: "raft (randomized jitter)".into(),
        status: "proved".into(),
        nodes: b.nodes,
        outposts,
        tethers: b.tethers,
        links: b.links,
        notice: None,
        demo: true,
    }
}

/// 80-run Raft Ashby Phase-Space Ensemble:
/// - **48 Randomized-Jitter `Qed` runs** (varied jitter latencies, convergence terms, leaders, and tethers),
/// - **22 Synchronized-Timeout Split-Vote runs** (varied retry depths, timeout windows, cycle rotations, and Hold anchors),
/// - **10 Minority-Partition Quarantine flares** (varied partition terms, isolated nodes, and dead-end retries).
pub fn generate_raft_ensemble() -> Vec<ProofStrand> {
    let mut runs = Vec::with_capacity(80);
    let quorum_candidates = [1usize, 2, 3];

    // 48 Randomized-Jitter `Qed` runs with varied convergence terms, jitter delays, leaders, and tethers.
    for i in 0..48usize {
        let outposts = raft_outposts();
        let mut b = RaftBuilder::new();
        let winner_op = quorum_candidates[i % quorum_candidates.len()];
        let winner_name = format!("node-{}", winner_op + 1);
        let jitter_ms = 152 + ((i * 19) % 135);
        let retry_rounds = i % 3; // 0, 1, or 2 split rounds before symmetry break
        let quorum_votes = 3 + (i % 3); // 3/5, 4/5, or 5/5

        b.push(
            NodeKind::Root,
            format!("Term 3 · leader-1 heartbeat (run #{i})"),
            "Steady Term 3 replication prior to election timeout.",
            false,
            None,
            &[0],
        );

        let mut last_split: Option<usize> = None;
        for r in 0..retry_rounds {
            let term = 4 + r;
            let sp = b.push(
                NodeKind::Split,
                format!("Term {term} · transient split ({}ms)", 275 + ((i + r * 13) % 35)),
                "Near-simultaneous election timers delay quorum by one term.",
                false,
                None,
                &[1, 2, 3],
            );
            last_split = Some(sp);
            let stalled_op = quorum_candidates[(i + r + 1) % quorum_candidates.len()];
            b.push(
                NodeKind::Subgoal,
                format!("node-{} · ballot stalled (T{term})", stalled_op + 1),
                "Candidate fell short of majority and stepped back.",
                true,
                Some(sp),
                &[stalled_op],
            );
        }

        let win_term = 4 + retry_rounds;
        let win_step = b.push(
            NodeKind::Auto,
            format!("jitter-{jitter_ms}ms · {winner_name} requests T{win_term}"),
            "Randomized election timer fires ahead of peers.",
            false,
            None,
            &[winner_op],
        );
        if let Some(sp) = last_split {
            b.link(sp, win_step, LinkStyle::Supports);
        }
        let quorum_step = b.push(
            NodeKind::Auto,
            format!("quorum {quorum_votes}/5 · {winner_name} elected (T{win_term})"),
            "Majority RequestVote responses received.",
            false,
            None,
            &[winner_op, quorum_candidates[(i + 1) % 3]],
        );
        b.link(win_step, quorum_step, LinkStyle::Supports);
        let qed = b.push(
            NodeKind::Qed,
            format!("Qed · {winner_name} replicating T{win_term}"),
            "Leader reinstated and committed log advances.",
            false,
            None,
            &[winner_op],
        );
        b.link(quorum_step, qed, LinkStyle::Supports);

        runs.push(ProofStrand {
            theorem: format!("raft · jitter Qed #{i}"),
            statement: format!("Randomized jitter {jitter_ms}ms elects {winner_name} in Term {win_term}"),
            source_label: "raft-ensemble".into(),
            status: "proved".into(),
            nodes: b.nodes,
            outposts,
            tethers: b.tethers,
            links: b.links,
            notice: None,
            demo: true,
        });
    }

    // 22 Synchronized-Timeout Split-Vote `Hold` runs with varied retry depth, cycle rotation, and Hold anchors.
    for i in 0..22usize {
        let outposts = raft_outposts();
        let mut b = RaftBuilder::new();
        let sync_ms = 285 + ((i * 7) % 30);
        let helix_turns = 1 + (i % 3); // 1, 2, or 3 synchronized timeout turns
        let rot = i % 3;
        let c0_op = quorum_candidates[rot];
        let c1_op = quorum_candidates[(rot + 1) % 3];
        let c2_op = quorum_candidates[(rot + 2) % 3];

        b.push(
            NodeKind::Root,
            format!("Term 3 · leader-1 timeout (vortex #{i})"),
            "Leader steps down; synchronized timers engage.",
            false,
            None,
            &[0],
        );
        let mut first_turn: Option<usize> = None;
        let mut last_turn: Option<usize> = None;
        for turn in 0..helix_turns {
            let term = 4 + turn;
            let op = quorum_candidates[(rot + turn) % 3];
            let step = b.push(
                NodeKind::Leap,
                format!("Term {term} · sync RequestVote ({sync_ms}ms)"),
                "Candidates broadcast RequestVote in lockstep.",
                false,
                None,
                &[op],
            );
            if first_turn.is_none() {
                first_turn = Some(step);
            }
            last_turn = Some(step);
        }
        if let (Some(first), Some(last)) = (first_turn, last_turn) {
            if first != last {
                b.link(last, first, LinkStyle::Supports);
            }
        }

        let sp = b.push(
            NodeKind::Split,
            format!("sync timeout · Term {} symmetry ({sync_ms}ms)", 4 + helix_turns),
            "Three equal-log candidates deadlock in a 3-way split vote.",
            false,
            None,
            &[c0_op, c1_op, c2_op],
        );
        let n_a = b.push(
            NodeKind::Subgoal,
            format!("node-{} · blocks node-{}", c0_op + 1, c1_op + 1),
            "Voted for self; rejects peer RequestVote.",
            false,
            Some(sp),
            &[c0_op],
        );
        let n_b = b.push(
            NodeKind::Subgoal,
            format!("node-{} · blocks node-{}", c1_op + 1, c2_op + 1),
            "Voted for self; rejects peer RequestVote.",
            false,
            Some(sp),
            &[c1_op],
        );
        let n_c = b.push(
            NodeKind::Subgoal,
            format!("node-{} · blocks node-{}", c2_op + 1, c0_op + 1),
            "Voted for self; rejects peer RequestVote.",
            false,
            Some(sp),
            &[c2_op],
        );
        b.link(n_a, n_b, LinkStyle::Opposes);
        b.link(n_b, n_c, LinkStyle::Opposes);
        b.link(n_c, n_a, LinkStyle::Opposes);

        let hold = b.push(
            NodeKind::Hole,
            format!("Split-Vote Hold ({sync_ms}ms, {helix_turns} turns)"),
            "Symmetric 3-candidate blocking holds election in livelock.",
            false,
            None,
            &[c0_op, c1_op, c2_op],
        );
        b.link(n_a, hold, LinkStyle::Supports);
        b.link(n_b, hold, LinkStyle::Supports);
        b.link(n_c, hold, LinkStyle::Supports);

        runs.push(ProofStrand {
            theorem: format!("raft · split-vote vortex #{i}"),
            statement: format!("Synchronized {sync_ms}ms timeout livelock after {helix_turns} turns"),
            source_label: "raft-ensemble".into(),
            status: "held".into(),
            nodes: b.nodes,
            outposts,
            tethers: b.tethers,
            links: b.links,
            notice: None,
            demo: true,
        });
    }

    // 10 Minority-Partition `Quarantine` flares with varied partition depth and isolated nodes.
    for i in 0..10usize {
        let outposts = raft_outposts();
        let mut b = RaftBuilder::new();
        let start_term = 3 + (i % 4);
        let probes = 1 + (i % 3); // 1, 2, or 3 dead-end minority probes
        let isolated_op = if i % 2 == 0 { 4 } else { 3 };

        b.push(
            NodeKind::Root,
            format!("Term {start_term} · cluster split (quarantine #{i})"),
            "Network partition severs minority servers from quorum.",
            false,
            None,
            &[0],
        );
        let sp = b.push(
            NodeKind::Split,
            format!("partition · node-{} severed (T{start_term})", isolated_op + 1),
            "Minority partition cannot reach 3/5 quorum.",
            false,
            None,
            &[isolated_op],
        );
        for p in 0..probes {
            let probe_term = start_term + p + 1;
            b.push(
                NodeKind::Leap,
                format!("node-{} isolated · T{probe_term} RequestVote dropped", isolated_op + 1),
                "Unreachable quorum rejects minority election attempt.",
                true,
                Some(sp),
                &[isolated_op],
            );
        }

        runs.push(ProofStrand {
            theorem: format!("raft · minority partition #{i}"),
            statement: format!("Minority partition isolates node-{} across {probes} terms", isolated_op + 1),
            source_label: "raft-ensemble".into(),
            status: "quarantined".into(),
            nodes: b.nodes,
            outposts,
            tethers: b.tethers,
            links: b.links,
            notice: None,
            demo: true,
        });
    }

    runs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase::compute_phase_field;
    use std::collections::BTreeSet;

    #[test]
    fn bb_r23_0012_livelock_anchors_split_vote_cycle_into_hold_not_jitter_win() {
        let proof = generate_raft_livelock();
        let hold = proof
            .nodes
            .iter()
            .find(|n| n.kind == NodeKind::Hole)
            .expect("Hold node must exist");
        let jitter = proof
            .nodes
            .iter()
            .find(|n| n.title.contains("jitter-165ms"))
            .expect("jitter_win node must exist");
        let cycle_ids: BTreeSet<usize> = proof
            .nodes
            .iter()
            .filter(|n| n.title.contains("blocks node-"))
            .map(|n| n.id)
            .collect();
        assert_eq!(cycle_ids.len(), 3, "expected 3 split-vote cycle nodes");

        assert!(
            !proof
                .links
                .iter()
                .any(|l| l.from == jitter.id && l.to == hold.id),
            "resolved jitter_win must NOT wire into Hold"
        );
        for cid in &cycle_ids {
            assert!(
                proof
                    .links
                    .iter()
                    .any(|l| l.from == *cid && l.to == hold.id && l.style == LinkStyle::Supports),
                "split-vote cycle node {cid} must anchor into Hold via Supports"
            );
        }
    }

    #[test]
    fn bb_r23_0012_ensemble_has_varied_trajectories_and_populated_outposts_tethers() {
        let ens = generate_raft_ensemble();
        assert_eq!(ens.len(), 80);

        let mut signatures: BTreeSet<Vec<(usize, String, Option<usize>)>> = BTreeSet::new();
        for run in &ens {
            assert!(
                !run.outposts.is_empty(),
                "ensemble run `{}` must populate outposts",
                run.theorem
            );
            assert!(
                !run.tethers.is_empty(),
                "ensemble run `{}` must populate tethers",
                run.theorem
            );
            let sig: Vec<(usize, String, Option<usize>)> = run
                .nodes
                .iter()
                .map(|n| (n.id, n.title.clone(), n.side_of))
                .collect();
            signatures.insert(sig);
        }
        assert!(
            signatures.len() >= 40,
            "80-run ensemble must not collapse onto 3 identical signatures; got {} unique",
            signatures.len()
        );

        let pf = compute_phase_field(&ens);
        assert_eq!(pf.runs_count, 80);
        assert_eq!(pf.qed_runs, 48);
        assert_eq!(pf.hold_runs, 22);
        assert_eq!(pf.quarantine_runs, 10);
        assert!(!pf.vortices.is_empty());
        assert!(!pf.wells.is_empty());
    }
}
