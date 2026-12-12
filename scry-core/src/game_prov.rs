//! A position challenges acceptance. OUT wins the challenge, IN loses.
//! Support flips the child polarity. Votes form a single all-settled guard.
use crate::{diagnostics::Circuit, ProofStrand};
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApuMoveKind {
    PrimaryWinning,
    SecondaryWinning,
    Delaying,
    Drawing,
    Blunder,
}
use ApuMoveKind::*;
impl ApuMoveKind {
    pub fn code(self) -> &'static str {
        match self {
            PrimaryWinning => "w_pr",
            SecondaryWinning => "w_sc",
            Delaying => "l",
            Drawing => "d",
            Blunder => "b",
        }
    }
    fn classify(x: i8, y: i8, a: u32, b: u32) -> Self {
        match (x, y) {
            (-1, 1) if b.checked_add(1) == Some(a) => PrimaryWinning,
            (-1, 1) => SecondaryWinning,
            (1, -1) => Delaying,
            (0, 0) => Drawing,
            (-1, -1 | 0) | (0, -1) => Blunder,
            _ => {
                debug_assert!(false, "impossible game move {x} -> {y}");
                Blunder
            }
        }
    }
}
pub struct Game {
    pub labels: Vec<i8>,
    pub stage: Vec<u32>,
    edges: Vec<Vec<(usize, ApuMoveKind)>>,
}
impl Game {
    pub fn new(p: &ProofStrand) -> Self {
        let c = Circuit::new(p);
        let mut stage = vec![u32::MAX; p.nodes.len()];
        let labels: Vec<_> = c
            .staged(&mut stage)
            .iter()
            .map(|l| i8::from(l.yes != 0) - i8::from(l.no != 0))
            .collect();
        let mut edges = vec![vec![]; labels.len()];
        for (i, row) in edges.iter_mut().enumerate() {
            for (&j, sign) in c.attacks[i]
                .iter()
                .map(|j| (j, 1))
                .chain(c.supports[i].iter().map(|j| (j, -1)))
            {
                row.push((
                    j,
                    ApuMoveKind::classify(labels[i], labels[j] * sign, stage[i], stage[j]),
                ));
            }
            let votes = &c.voters[i];
            if !votes.is_empty() {
                let last = votes.iter().map(|&j| stage[j]).max().unwrap();
                let result = if last == u32::MAX {
                    0
                } else if votes.iter().any(|&j| labels[j] == 1) {
                    -1
                } else {
                    1
                };
                let kind = ApuMoveKind::classify(labels[i], result, stage[i], last);
                for &j in votes {
                    row.push((
                        j,
                        if kind == Drawing && labels[j] != 0 {
                            Blunder
                        } else {
                            kind
                        },
                    ));
                }
            }
            row.sort_unstable();
            row.dedup();
        }
        Self {
            stage,
            labels,
            edges,
        }
    }
    pub fn paths(&self, root: usize, actual: bool) -> Vec<(usize, usize, ApuMoveKind)> {
        let mut stack = vec![root];
        let mut seen = vec![false; self.edges.len()];
        let mut out = vec![];
        while let Some(i) = stack.pop() {
            if std::mem::replace(&mut seen[i], true) {
                continue;
            }
            for &(j, k) in &self.edges[i] {
                if k != Blunder && (actual || k != SecondaryWinning) {
                    out.push((i, j, k));
                    stack.push(j);
                }
            }
        }
        out
    }
}
