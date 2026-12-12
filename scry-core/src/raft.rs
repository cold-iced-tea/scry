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
    b.link(jitter_win, hold, LinkStyle::Supports);

    ProofStrand {
        identity: Default::default(),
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
        identity: Default::default(),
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
/// - **48 Randomized-Jitter `Qed` runs** (spiral out of vortex into Leader-Elected gravity well),
/// - **22 Synchronized-Timeout Split-Vote runs** (carve rotational curl vortex beneath `◇ Hold`),
/// - **10 Minority-Partition Quarantine flares**.
pub fn generate_raft_ensemble() -> Vec<ProofStrand> {
    let mut runs = Vec::with_capacity(80);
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

    for i in 0..48 {
        runs.push(ProofStrand {
            identity: Default::default(),
            theorem: format!("raft · jitter Qed #{i}"),
            statement: String::new(),
            source_label: "raft-ensemble".into(),
            status: "proved".into(),
            nodes: vec![
                mk(0, NodeKind::Root, "Term 3", false, None),
                mk(1, NodeKind::Auto, "jitter 165ms", false, None),
                mk(2, NodeKind::Auto, "quorum 4/5", false, None),
                mk(3, NodeKind::Qed, "Leader Elected", false, None),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: Vec::new(),
            notice: None,
            demo: true,
        });
    }
    for i in 0..22 {
        runs.push(ProofStrand {
            identity: Default::default(),
            theorem: format!("raft · split-vote vortex #{i}"),
            statement: String::new(),
            source_label: "raft-ensemble".into(),
            status: "held".into(),
            nodes: vec![
                mk(0, NodeKind::Root, "Term 3", false, None),
                mk(1, NodeKind::Split, "sync timeout", false, None),
                mk(2, NodeKind::Subgoal, "node-2", false, Some(1)),
                mk(3, NodeKind::Subgoal, "node-3", false, Some(1)),
                mk(4, NodeKind::Subgoal, "node-4", false, Some(1)),
                mk(5, NodeKind::Hole, "Split-Vote Hold", false, None),
            ],
            outposts: Vec::new(),
            tethers: Vec::new(),
            links: vec![
                Link { from: 2, to: 3, style: LinkStyle::Opposes },
                Link { from: 3, to: 4, style: LinkStyle::Opposes },
                Link { from: 4, to: 2, style: LinkStyle::Opposes },
            ],
            notice: None,
            demo: true,
        });
    }
    for i in 0..10 {
        runs.push(ProofStrand {
            identity: Default::default(),
            theorem: format!("raft · minority partition #{i}"),
            statement: String::new(),
            source_label: "raft-ensemble".into(),
            status: "quarantined".into(),
            nodes: vec![
                mk(0, NodeKind::Root, "Term 3", false, None),
                mk(1, NodeKind::Split, "partition", false, None),
                mk(2, NodeKind::Leap, "node-5 isolated", true, Some(1)),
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
