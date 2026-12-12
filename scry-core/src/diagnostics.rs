//! Strong Kleene grounded labelling. Each bit is an independent intervention.
//! Neither bit set means unknown. False removes an attacker, stale cannot
//! justify either acceptance or rejection.
use crate::{LinkStyle, NodeKind, ProofStrand, Target};

// A repair chooses one set from each clause. Each set is conjunctive.
#[derive(Debug, Clone)]
pub struct DisputeClause<T> {
    pub alternatives: Vec<Vec<T>>,
}
#[derive(Debug, Clone)]
pub struct Product<T> {
    pub clauses: Vec<DisputeClause<T>>,
    /// None signals count overflow. The clauses remain exact.
    pub total_combinations: Option<u64>,
}
impl<T> Product<T> {
    fn new(clauses: Vec<DisputeClause<T>>) -> Self {
        let total_combinations = clauses
            .iter()
            .try_fold(1u64, |n, c| n.checked_mul(c.alternatives.len() as u64));
        Self {
            clauses,
            total_combinations,
        }
    }
    pub fn atoms(&self) -> impl Iterator<Item = &T> {
        self.clauses
            .iter()
            .flat_map(|c| c.alternatives.iter().flatten())
    }
}

// Factor a complete bipartite cut family, e.g. (a OR a') AND (b OR b').
// Mixed or incomplete families stay one disjunction of exact local sets.
fn cuts(sets: Vec<Vec<Target>>) -> Product<Target> {
    use std::collections::{BTreeSet, VecDeque};
    if sets.iter().all(|s| s.len() == 2) {
        let mut sides = [BTreeSet::new(), BTreeSet::new()];
        let mut todo = VecDeque::from([(sets[0][0], 0)]);
        while let Some((x, i)) = todo.pop_front() {
            if !sides[i].insert(x) {
                continue;
            }
            for s in &sets {
                if s[0] == x {
                    todo.push_back((s[1], 1 - i))
                }
                if s[1] == x {
                    todo.push_back((s[0], 1 - i))
                }
            }
        }
        if sides[0].is_disjoint(&sides[1])
            && sides[0].len() * sides[1].len() == sets.len()
            && sets
                .iter()
                .all(|s| sides.iter().all(|part| s.iter().any(|t| part.contains(t))))
        {
            return Product::new(
                sides
                    .into_iter()
                    .map(|side| DisputeClause {
                        alternatives: side.into_iter().map(|t| vec![t]).collect(),
                    })
                    .collect(),
            );
        }
    }
    Product::new(vec![DisputeClause { alternatives: sets }])
}

#[derive(Default, Debug, Clone)]
pub struct Diagnostics {
    pub keystones: Vec<(usize, Product<Target>)>,
    pub resurrection_hazards: Vec<(Target, Vec<usize>)>,
    pub hold_tie_breakers: Vec<(usize, Product<Resolution>)>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resolution {
    Pin(usize),
    Edge(usize, usize),
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Label {
    pub yes: u64,
    pub no: u64,
}

pub(crate) struct Circuit {
    pub(crate) attacks: Vec<Vec<usize>>,
    pub(crate) supports: Vec<Vec<usize>>,
    pub(crate) voters: Vec<Vec<usize>>,
    pub participant: Vec<bool>,
    pins: Vec<bool>,
    absent: Vec<bool>,
    pub(crate) tethers: Vec<Vec<usize>>,
}
impl Circuit {
    pub fn new(p: &ProofStrand) -> Self {
        let n = p.nodes.len();
        let mut c = Self {
            attacks: vec![vec![]; n],
            supports: vec![vec![]; n],
            voters: vec![vec![]; n],
            participant: vec![false; n],
            pins: vec![false; n],
            absent: vec![false; n],
            tethers: vec![vec![]; p.outposts.len()],
        };
        for l in &p.links {
            if l.from >= n || l.to >= n {
                continue;
            }
            if l.style == LinkStyle::Opposes {
                c.attacks[l.to].push(l.from);
                c.participant[l.from] = true;
                c.participant[l.to] = true;
            } else {
                c.supports[l.to].push(l.from)
            }
        }
        for t in &p.tethers {
            if !t.dead_end && t.node_id < n && t.outpost_id < c.tethers.len() {
                c.tethers[t.outpost_id].push(t.node_id)
            }
        }
        for a in &p.nodes {
            c.absent[a.id] =
                (a.dead_end && !c.participant[a.id]) || a.goal_state == "truth = false";
            c.pins[a.id] = !a.open_hole && a.goal_state == "truth = unknown";
        }
        // As in the original shatter rule, a Hold waits for undecided
        // participants, first via explicit supports, then via shared evidence.
        let base = c.solve(&[], &[]);
        for h in p.nodes.iter().filter(|a| a.open_hole) {
            let i = h.id;
            let undecided = |j: usize| c.participant[j] && base[j].yes | base[j].no == 0;
            let mut group = vec![];
            c.supports[i].retain(|&j| {
                if undecided(j) {
                    group.push(j);
                    false
                } else {
                    true
                }
            });
            if group.is_empty() {
                for ts in &c.tethers {
                    if ts.contains(&i) {
                        group.extend(ts.iter().copied().filter(|&j| j != i && undecided(j)))
                    }
                }
            }
            c.pins[i] = group.is_empty()
                && c.supports[i].iter().all(|&j| base[j].yes != 0)
                && !c.participant[i];
            c.voters[i] = group;
        }
        c
    }

    // Each injection carries a target, false lanes and unknown lanes.
    pub fn solve(&self, injections: &[(Target, u64, u64)], fixes: &[Resolution]) -> Vec<Label> {
        let mut state = vec![Label::default(); self.pins.len()];
        let mut stale = vec![0; state.len()];
        for &(t, f, u) in injections {
            let mut mark = |j: usize| {
                state[j].no |= f;
                stale[j] |= u;
            };
            match t {
                Target::Node(i) => mark(i),
                Target::Outpost(i) => self.tethers[i].iter().copied().for_each(mark),
            }
        }
        loop {
            let mut changed = false;
            for i in 0..state.len() {
                let pending = !(state[i].yes | state[i].no);
                if pending == 0 {
                    continue;
                }
                let mut yes = !stale[i];
                let mut no = if self.absent[i] { u64::MAX } else { 0 };
                if self.pins[i] && !fixes.contains(&Resolution::Pin(i)) {
                    yes = 0
                }
                for &j in &self.supports[i] {
                    yes &= state[j].yes;
                    no |= state[j].no;
                }
                for &j in &self.attacks[i] {
                    if !fixes.contains(&Resolution::Edge(j, i)) {
                        yes &= state[j].no;
                        no |= state[j].yes;
                    }
                }
                if !self.voters[i].is_empty() {
                    let mut decided = u64::MAX;
                    let mut winner = 0;
                    for &j in &self.voters[i] {
                        decided &= state[j].yes | state[j].no;
                        winner |= state[j].yes;
                    }
                    yes &= decided & winner;
                    no |= decided & !winner;
                }
                state[i].yes |= pending & yes & !no;
                state[i].no |= pending & no;
                changed |= pending & (yes | no) != 0;
            }
            if !changed {
                return state;
            }
        }
    }

    pub(crate) fn ties(&self, gate: usize, base: &[Label], out: &mut Diagnostics) {
        let unknown = |i: usize| base[i].yes | base[i].no == 0;
        if !unknown(gate) {
            return;
        }
        let n = base.len();
        let mut deps = vec![vec![]; n];
        let mut seen = vec![false; n];
        let mut stack = vec![gate];
        while let Some(i) = stack.pop() {
            if seen[i] {
                continue;
            }
            seen[i] = true;
            deps[i].extend(
                self.attacks[i]
                    .iter()
                    .chain(&self.supports[i])
                    .chain(&self.voters[i])
                    .copied()
                    .filter(|&j| unknown(j)),
            );
            stack.extend(&deps[i]);
        }
        let (scc, count) = crate::graph_math::components(&deps);
        // A support-only DAG requires every reachable pin, even through
        // nested conjunctions. Resolving them independently avoids 2^N trials.
        if (0..n)
            .filter(|&i| seen[i])
            .all(|i| self.voters[i].is_empty() && self.attacks[i].iter().all(|&j| !unknown(j)))
        {
            let pins: Vec<_> = (0..n)
                .filter(|&i| seen[i] && self.pins[i])
                .map(Resolution::Pin)
                .collect();
            if !pins.is_empty() && self.solve(&[], &pins)[gate].yes != 0 {
                out.hold_tie_breakers.push((
                    gate,
                    Product::new(
                        pins.into_iter()
                            .map(|pin| DisputeClause {
                                alternatives: vec![vec![pin]],
                            })
                            .collect(),
                    ),
                ));
            }
            return;
        }
        // Remove the aggregation gate only when it requires every voter to
        // settle. An ordinary attacker can short-circuit a conjunction.
        let split = !self.pins[gate]
            && self.attacks[gate].iter().all(|&j| !unknown(j))
            && deps[gate].iter().all(|&j| scc[j] != scc[gate])
            && self.supports[gate]
                .iter()
                .all(|&j| !unknown(j) || self.pins[j] && deps[j].is_empty());
        let mut dag = vec![vec![]; count];
        let mut options = vec![vec![]; count];
        for i in 0..n {
            if !seen[i] || (split && i == gate) {
                continue;
            }
            let a = scc[i];
            if self.pins[i] {
                options[a].push(Resolution::Pin(i))
            }
            for &j in &self.attacks[i] {
                if unknown(j) && scc[j] == a {
                    options[a].push(Resolution::Edge(j, i))
                }
            }
            // Weak components of the condensation DAG are independent.
            // A shared prerequisite joins two disputes into one local search.
            for &j in &deps[i] {
                let b = scc[j];
                if a != b {
                    dag[a].push(b);
                    dag[b].push(a)
                }
            }
        }
        let mut visited = vec![false; count];
        let mut clauses = vec![];
        for &root in if split {
            &deps[gate][..]
        } else {
            std::slice::from_ref(&gate)
        } {
            if visited[scc[root]] {
                continue;
            }
            let mut todo = vec![scc[root]];
            let mut local = vec![];
            let mut group = vec![false; count];
            while let Some(i) = todo.pop() {
                if visited[i] {
                    continue;
                }
                visited[i] = true;
                group[i] = true;
                local.append(&mut options[i]);
                todo.extend(&dag[i]);
            }
            local.sort_unstable();
            local.dedup();
            let required: Vec<_> = deps[gate]
                .iter()
                .copied()
                .filter(|&j| group[scc[j]])
                .collect();
            let settles = |fixes: &[Resolution]| {
                let state = self.solve(&[], fixes);
                let decided = |j: usize| state[j].yes | state[j].no != 0;
                if split {
                    required.iter().all(|&j| decided(j))
                } else {
                    decided(gate)
                }
            };
            let mut alternatives = vec![];
            for k in 1..=local.len() {
                let mut idx: Vec<_> = (0..k).collect();
                loop {
                    let fixes: Vec<_> = idx.iter().map(|&i| local[i]).collect();
                    if settles(&fixes) {
                        alternatives.push(fixes)
                    }
                    let Some(j) = (0..k).rev().find(|&j| idx[j] < local.len() - k + j) else {
                        break;
                    };
                    idx[j] += 1;
                    for l in j + 1..k {
                        idx[l] = idx[l - 1] + 1
                    }
                }
                if !alternatives.is_empty() {
                    break;
                }
            }
            if alternatives.is_empty() {
                return;
            }
            clauses.push(DisputeClause { alternatives });
        }
        if !clauses.is_empty() {
            out.hold_tie_breakers.push((gate, Product::new(clauses)))
        }
    }
}

pub fn diagnose(p: &ProofStrand) -> Diagnostics {
    audit(p, Scope::Full)
}
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Scope {
    Full,
    Cuts(usize),
    Hazards,
}
pub(crate) fn audit(p: &ProofStrand, scope: Scope) -> Diagnostics {
    let c = Circuit::new(p);
    let base = c.solve(&[], &[]);
    let mut out = Diagnostics::default();
    let mut relevant = vec![true; base.len()];
    if let Scope::Cuts(target) = scope {
        relevant.fill(false);
        let mut stack = vec![target];
        while let Some(i) = stack.pop() {
            if relevant[i] {
                continue;
            }
            relevant[i] = true;
            stack.extend(&c.attacks[i]);
            stack.extend(&c.supports[i]);
            stack.extend(&c.voters[i]);
        }
    }
    let mut source = vec![false; base.len()];
    for l in &p.links {
        source[l.from] = true
    }
    for t in &p.tethers {
        if !t.dead_end {
            source[t.node_id] = true
        }
    }
    let mut targets: Vec<_> = p
        .outposts
        .iter()
        .filter(|o| c.tethers[o.id].iter().any(|&j| relevant[j]))
        .map(|o| Target::Outpost(o.id))
        .collect();
    let mut verdicts = vec![];
    let mut blocked = vec![];
    for a in &p.nodes {
        let i = a.id;
        if !relevant[i] || (a.dead_end && !c.participant[i]) {
            continue;
        }
        if scope == Scope::Full && a.open_hole {
            c.ties(i, &base, &mut out)
        }
        if (scope == Scope::Full || scope == Scope::Cuts(i))
            && base[i].yes != 0
            && (a.kind == NodeKind::Qed || c.participant[i] || a.goal_state == "arg_status = in")
        {
            verdicts.push(i)
        }
        if !matches!(scope, Scope::Cuts(_)) && base[i].yes == 0 && (a.open_hole || c.participant[i])
        {
            blocked.push(i)
        }
        if !a.open_hole && (c.participant[i] || source[i]) {
            targets.push(Target::Node(i))
        }
    }
    let mut families = vec![vec![]; base.len()];
    let mut single = vec![vec![false; base.len()]; targets.len()];
    for (a, &t) in targets.iter().enumerate() {
        let labels = c.solve(&[(t, 1, 2)], &[]);
        for &i in &verdicts {
            if t != Target::Node(i) && labels[i].yes & 3 != 3 {
                single[a][i] = true;
                families[i].push(vec![t])
            }
        }
        let live: Vec<_> = blocked
            .iter()
            .copied()
            .filter(|&i| labels[i].yes & 3 != 0)
            .collect();
        if !live.is_empty() {
            out.resurrection_hazards.push((t, live))
        }
    }
    if verdicts.is_empty() {
        return out;
    }
    // Four lanes per pair cover FF, FU, UF, UU.
    for a in 0..targets.len() {
        for b in (a + 1..targets.len()).step_by(16) {
            let end = (b + 16).min(targets.len());
            let mut injections = vec![(targets[a], 0x3333333333333333, 0xcccccccccccccccc)];
            for (k, &t) in targets[b..end].iter().enumerate() {
                injections.push((t, 5 << (4 * k), 10 << (4 * k)))
            }
            let labels = c.solve(&injections, &[]);
            for &i in &verdicts {
                if single[a][i] || targets[a] == Target::Node(i) || labels[i].yes == u64::MAX {
                    continue;
                }
                for j in b..end {
                    if !single[j][i]
                        && targets[j] != Target::Node(i)
                        && (labels[i].yes >> (4 * (j - b))) & 15 != 15
                    {
                        families[i].push(vec![targets[a], targets[j]])
                    }
                }
            }
        }
    }
    for (i, family) in families.into_iter().enumerate() {
        if !family.is_empty() {
            out.keystones.push((i, cuts(family)))
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_survives_every_false_or_stale_intervention() {
        for meta in [
            r#"{"quarantined":true}"#,
            r#"{"status":"abstained"}"#,
            r#"{"arg_status":"pruned"}"#,
            r#"{"quote_verified":false}"#,
        ] {
            let raw = r#"{"format":"scry-trace/1","outposts":[{"id":"anchor"}],
                "nodes":[{"id":"defender","tethers":["anchor"]},{"id":"claim","meta":META}],
                "links":[{"from":"defender","to":"claim","style":"opposes"},
                         {"from":"claim","to":"defender","style":"opposes"}]}"#
                .replace("META", meta);
            let p = crate::parse_scry_trace_json("rejected", &raw).unwrap();
            let c = Circuit::new(&p);
            assert!(!c.participant[1]);
            for a in [(0, 0), (1, 0), (0, 1)] {
                for b in [(0, 0), (1, 0), (0, 1)] {
                    for t in [(0, 0), (1, 0), (0, 1)] {
                        let state = c.solve(
                            &[
                                (Target::Node(0), a.0, a.1),
                                (Target::Node(1), b.0, b.1),
                                (Target::Outpost(0), t.0, t.1),
                            ],
                            &[],
                        );
                        assert_eq!(state[1].no & 1, 1);
                        assert_eq!(state[1].yes & 1, 0);
                    }
                }
            }
        }
    }
}
