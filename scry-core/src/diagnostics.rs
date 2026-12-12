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
impl<T: Ord> Product<T> {
    /// Clauses, their alternatives and each alternative's members are sorted, so the same
    /// trace yields the same product whatever order its links were listed in.
    fn new(mut clauses: Vec<DisputeClause<T>>) -> Self {
        for clause in &mut clauses {
            for set in &mut clause.alternatives {
                set.sort();
            }
            clause.alternatives.sort();
        }
        clauses.sort_by(|a, b| a.alternatives.cmp(&b.alternatives));
        let total_combinations = clauses
            .iter()
            .try_fold(1u64, |n, c| n.checked_mul(c.alternatives.len() as u64));
        Self {
            clauses,
            total_combinations,
        }
    }
}
impl<T> Product<T> {
    pub fn atoms(&self) -> impl Iterator<Item = &T> {
        self.clauses
            .iter()
            .flat_map(|c| c.alternatives.iter().flatten())
    }
}

// Factor a complete bipartite cut family, e.g. (a OR a') AND (b OR b').
// Mixed or incomplete families stay one disjunction of exact local sets.
pub(crate) fn cuts(sets: Vec<Vec<Target>>) -> Product<Target> {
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
    /// Holds exceeding a symbolic arena or output ceiling.
    pub search_truncated: Vec<usize>,
    /// The search for two-element cut sets stopped at [`PAIR_SOLVE_BUDGET`]: every single
    /// cut is listed, but some pairs may be missing.
    pub pair_cuts_truncated: bool,
}
/// Packed solver runs (sixteen pairs each) spent looking for two-element cut sets.
pub const PAIR_SOLVE_BUDGET: usize = 20_000;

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
    pub(crate) pins: Vec<bool>,
    pub(crate) latched: std::collections::BTreeSet<Target>,
    pub(crate) expired: Vec<Target>,
    pub(crate) absent: Vec<bool>,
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
            latched: p
                .identity
                .pin_meta
                .keys()
                .copied()
                .filter(|&t| p.identity.latched(t))
                .collect(),
            expired: p
                .identity
                .pin_meta
                .iter()
                .filter_map(|(&t, m)| {
                    (m["expired"] == true || m["stale"] == true || m["heartbeat"] == false)
                        .then_some(t)
                })
                .collect(),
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
        for (&t, m) in &p.identity.pin_meta {
            use crate::subjective::{observed, K3PinState};
            let Some(value) = observed(m) else { continue };
            let mut apply = |i: usize| match value {
                K3PinState::False => c.absent[i] = true,
                K3PinState::True => {}
                _ => c.pins[i] = true,
            };
            match t {
                Target::Node(j) => apply(j),
                Target::Outpost(o) => c.tethers[o].iter().copied().for_each(apply),
            }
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
            c.pins[i] |= group.is_empty()
                && c.supports[i].iter().all(|&j| base[j].yes != 0)
                && !c.participant[i];
            c.voters[i] = group;
        }
        c
    }

    // Each injection carries a target, false lanes and unknown lanes.
    pub fn solve(&self, injections: &[(Target, u64, u64)], fixes: &[Resolution]) -> Vec<Label> {
        self.fixed::<false>(injections, fixes, &mut [])
    }
    pub(crate) fn staged(&self, stage: &mut [u32]) -> Vec<Label> {
        self.fixed::<true>(&[], &[], stage)
    }
    fn fixed<const WAVES: bool>(
        &self,
        injections: &[(Target, u64, u64)],
        fixes: &[Resolution],
        stage: &mut [u32],
    ) -> Vec<Label> {
        let mut state = vec![Label::default(); self.pins.len()];
        let mut stale = vec![0; state.len()];
        for (t, f, u) in injections
            .iter()
            .copied()
            .chain(self.expired.iter().map(|&t| (t, !0, 0)))
        {
            let (f, u) = if self.latched.contains(&t) {
                (0, u | f)
            } else {
                (f, u)
            };
            let mut mark = |j: usize| {
                state[j].no |= f;
                stale[j] |= u;
            };
            match t {
                Target::Node(i) => mark(i),
                Target::Outpost(i) => self.tethers[i].iter().copied().for_each(mark),
            }
        }
        let mut wave = 0;
        if WAVES {
            for (i, x) in state.iter().enumerate() {
                if x.no != 0 {
                    stage[i] = 0;
                }
            }
        }
        loop {
            let prev = if WAVES { state.clone() } else { Vec::new() };
            let mut changed = false;
            for i in 0..state.len() {
                let read = if WAVES { &prev } else { &state };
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
                    yes &= read[j].yes;
                    no |= read[j].no;
                }
                for &j in &self.attacks[i] {
                    if !fixes.contains(&Resolution::Edge(j, i)) {
                        yes &= read[j].no;
                        no |= read[j].yes;
                    }
                }
                if !self.voters[i].is_empty() {
                    let mut decided = u64::MAX;
                    let mut winner = 0;
                    for &j in &self.voters[i] {
                        decided &= read[j].yes | read[j].no;
                        winner |= read[j].yes;
                    }
                    yes &= decided & winner;
                    no |= decided & !winner;
                }
                state[i].yes |= pending & yes & !no;
                state[i].no |= pending & no;
                if WAVES && (yes | no) != 0 {
                    stage[i] = wave;
                }
                changed |= pending & (yes | no) != 0;
            }
            wave += 1;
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
        let mut truncated = false;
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
            if local.len() > 10 {
                let goals = if split {
                    &required[..]
                } else {
                    std::slice::from_ref(&gate)
                };
                match crate::gate::interventions(self, &local, &[], goals, usize::MAX) {
                    Ok(sets) => {
                        let min = sets.iter().map(Vec::len).min();
                        for set in sets.into_iter().filter(|s| Some(s.len()) == min) {
                            let fixes: Vec<_> = set.into_iter().map(|i| local[i]).collect();
                            debug_assert!(settles(&fixes));
                            alternatives.push(fixes);
                        }
                    }
                    Err(_) => truncated = true,
                }
            } else {
                // Tiny disputes stay on the original two-rail evaluator.
                for k in 1..=local.len() {
                    for mask in 1..1usize << local.len() {
                        if mask.count_ones() as usize != k {
                            continue;
                        }
                        let fixes: Vec<_> = local
                            .iter()
                            .enumerate()
                            .filter_map(|(i, &r)| (mask & (1 << i) != 0).then_some(r))
                            .collect();
                        if settles(&fixes) {
                            alternatives.push(fixes)
                        }
                    }
                    if !alternatives.is_empty() {
                        break;
                    }
                }
            }
            if alternatives.is_empty() {
                if truncated {
                    out.search_truncated.push(gate);
                }
                return;
            }
            clauses.push(DisputeClause { alternatives });
        }
        if truncated {
            out.search_truncated.push(gate);
        }
        if !clauses.is_empty() {
            out.hold_tie_breakers.push((gate, Product::new(clauses)))
        }
    }
}

/// For each rejected node (quarantined, abstained, unverified or pruned), the sources of the
/// support chain that fed it: every ancestor through `Supports` links that itself has no
/// supporting input. A rejected node with no inputs is its own root.
///
/// This is graph reachability over the links the producer declared, nothing more: it names
/// where the rejected value came from, not why it was rejected.
pub fn taint_roots(p: &ProofStrand) -> Vec<(usize, Vec<usize>)> {
    let n = p.nodes.len();
    let mut parents = vec![vec![]; n];
    let supports = p
        .links
        .iter()
        .filter(|l| l.style == LinkStyle::Supports)
        .map(|l| (l.from, l.to));
    for (from, to) in supports.chain(p.identity.rejected_inputs.iter().copied()) {
        if from < n && to < n && from != to {
            parents[to].push(from)
        }
    }
    let mut out = vec![];
    for &t in p.identity.rejected.iter().filter(|&&t| t < n) {
        let mut seen = vec![false; n];
        let mut stack = vec![t];
        let mut roots = vec![];
        while let Some(i) = stack.pop() {
            if std::mem::replace(&mut seen[i], true) {
                continue;
            }
            if parents[i].is_empty() {
                roots.push(i)
            }
            stack.extend(&parents[i]);
        }
        roots.sort_unstable();
        out.push((t, roots))
    }
    out
}
/// Which nodes and outposts are *plain*: their loss can only matter by conjunction, so
/// listing them as keystones says nothing. `Supports` links are conjunctive in this solver
/// (a node holds only if every supporter does), so in a conflict-free pipeline every step is
/// trivially a cut for everything after it.
///
/// A node is not plain when it takes part in a dispute (an `Opposes` endpoint, an open Hold,
/// a gate with voters), depends on such a node through any chain of links, or is a premise
/// of an attack (something an attacking node depends on). An outpost is not plain when it
/// feeds nodes with at least two different step templates (titles) or feeds a node that is
/// not plain. Any number of rounds of one template resting on it, as in a for-each body,
/// count as a single consumer.
///
/// Redundant support paths cannot exist here, because support is conjunctive; the only
/// disjunctions are among a Hold's voters and among the attackers of an attacker, and both
/// are covered by "takes part in a dispute".
/// For each node, the nodes that depend on it.
fn dependents_of<I: Iterator<Item = usize>>(
    n: usize,
    deps: &impl Fn(usize) -> I,
) -> impl Iterator<Item = (usize, Vec<usize>)> {
    let mut out = vec![vec![]; n];
    for i in 0..n {
        for j in deps(i) {
            out[j].push(i);
        }
    }
    out.into_iter().enumerate()
}

fn nontrivial(c: &Circuit, p: &ProofStrand) -> (Vec<bool>, Vec<bool>) {
    let n = c.pins.len();
    let deps = |i: usize| {
        c.supports[i]
            .iter()
            .chain(&c.attacks[i])
            .chain(&c.voters[i])
            .copied()
    };
    let mut dependents = vec![vec![]; n];
    let mut attacker = vec![false; n];
    for (i, list) in dependents_of(n, &deps) {
        dependents[i] = list;
    }
    for &j in c.attacks.iter().flatten() {
        attacker[j] = true;
    }
    let mut marked = vec![false; n];
    // Downstream of a dispute.
    let mut stack: Vec<usize> = (0..n)
        .filter(|&i| c.participant[i] || !c.voters[i].is_empty() || p.nodes[i].open_hole)
        .collect();
    while let Some(i) = stack.pop() {
        if !std::mem::replace(&mut marked[i], true) {
            stack.extend(&dependents[i]);
        }
    }
    // Premises of an attack.
    let mut premise = vec![false; n];
    let mut stack: Vec<usize> = (0..n).filter(|&i| attacker[i]).collect();
    while let Some(i) = stack.pop() {
        if !std::mem::replace(&mut premise[i], true) {
            stack.extend(deps(i));
        }
    }
    let plain_node: Vec<bool> = (0..n).map(|i| !marked[i] && !premise[i]).collect();
    // Rounds of one step template (the same title, item after item) are one consumer.
    let distinct_templates = |nodes: &[usize]| {
        nodes
            .iter()
            .any(|&i| p.nodes[i].title != p.nodes[nodes[0]].title)
    };
    let plain_outpost = c
        .tethers
        .iter()
        .map(|nodes| !distinct_templates(nodes) && nodes.iter().all(|&i| plain_node[i]))
        .collect();
    (plain_node, plain_outpost)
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
    // Indices come from parsers, but `ProofStrand` fields are public: ignore dangling ones
    // exactly as `Circuit::new` does.
    for l in &p.links {
        if l.from < base.len() && l.to < base.len() {
            source[l.from] = true
        }
    }
    for t in &p.tethers {
        if !t.dead_end && t.node_id < base.len() && t.outpost_id < c.tethers.len() {
            source[t.node_id] = true
        }
    }
    // In the full audit a keystone must be a non-trivial bottleneck (`nontrivial`); a query
    // about one verdict (`Scope::Cuts`) is answered with every cut.
    let (plain_node, plain_outpost) = nontrivial(&c, p);
    let listed = |t: Target| match (scope, t) {
        (Scope::Full, Target::Node(i)) => !plain_node[i],
        (Scope::Full, Target::Outpost(o)) => !plain_outpost[o],
        _ => true,
    };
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
            && (matches!(scope, Scope::Cuts(_))
                || a.kind == NodeKind::Qed
                || c.participant[i]
                || a.goal_state == "arg_status = in")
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
    // A hazard needs a blocked node to revive; with none, only listed targets are worth a
    // solver run. With some, every target is tried for hazards and only listed ones can be
    // keystones.
    if blocked.is_empty() {
        targets.retain(|&t| listed(t));
    }
    let mut families = vec![vec![]; base.len()];
    // `single[a][k]`: target `a` alone is a cut for verdict `verdicts[k]`.
    let mut single = vec![vec![false; verdicts.len()]; targets.len()];
    for (a, &t) in targets.iter().enumerate() {
        let labels = c.solve(&[(t, 1, 2)], &[]);
        for (k, &i) in verdicts.iter().enumerate() {
            if t != Target::Node(i) && labels[i].yes & 3 != 3 {
                single[a][k] = true;
                if listed(t) {
                    families[i].push(vec![t])
                }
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
    // Four lanes per pair cover FF, FU, UF, UU. A pair is only minimal for a verdict that
    // neither member cuts alone, so a target that is a single cut for every verdict (each
    // step of a plain support chain, say) takes no part and costs nothing.
    let paired: Vec<usize> = (0..targets.len())
        .filter(|&a| listed(targets[a]) && single[a].iter().any(|&cut| !cut))
        .collect();
    let mut solves = 0;
    'pairs: for (x, &a) in paired.iter().enumerate() {
        for chunk in paired[x + 1..].chunks(16) {
            if solves == PAIR_SOLVE_BUDGET {
                out.pair_cuts_truncated = true;
                break 'pairs;
            }
            solves += 1;
            let mut injections = vec![(targets[a], 0x3333333333333333, 0xcccccccccccccccc)];
            for (k, &j) in chunk.iter().enumerate() {
                injections.push((targets[j], 5 << (4 * k), 10 << (4 * k)))
            }
            let labels = c.solve(&injections, &[]);
            for (v, &i) in verdicts.iter().enumerate() {
                if single[a][v] || targets[a] == Target::Node(i) || labels[i].yes == u64::MAX {
                    continue;
                }
                for (k, &j) in chunk.iter().enumerate() {
                    if !single[j][v]
                        && targets[j] != Target::Node(i)
                        && (labels[i].yes >> (4 * k)) & 15 != 15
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

/// Walk only unresolved dependencies. A settled annihilator stops both
/// the conflict marker and the display of unrelated pin opinions.
pub(crate) fn hold_details(
    p: &ProofStrand,
) -> std::collections::BTreeMap<usize, serde_json::Value> {
    use crate::subjective::{observed, K3PinState, OpinionQ16};
    let mut out = std::collections::BTreeMap::new();
    if p.identity.pin_meta.is_empty() || !p.nodes.iter().any(|a| a.open_hole) {
        return out;
    }
    let c = Circuit::new(p);
    let s = c.solve(&[], &[]);
    for h in p.nodes.iter().filter(|h| h.open_hole) {
        let mut seen = std::collections::BTreeSet::new();
        let mut todo = vec![h.id];
        let mut conflict = false;
        let mut opinions = serde_json::Map::new();
        while let Some(j) = todo.pop() {
            if s[j].yes | s[j].no != 0 || !seen.insert(j) {
                continue;
            }
            todo.extend(&c.attacks[j]);
            todo.extend(&c.supports[j]);
            todo.extend(&c.voters[j]);
            for t in std::iter::once(Target::Node(j)).chain(
                p.tethers
                    .iter()
                    .filter(|t| !t.dead_end && t.node_id == j)
                    .map(|t| Target::Outpost(t.outpost_id)),
            ) {
                let Some(m) = p.identity.pin_meta.get(&t) else {
                    continue;
                };
                let value = observed(m);
                conflict |= value == Some(K3PinState::ActiveConflict);
                if let Some(o) = OpinionQ16::read(m).filter(|_| {
                    matches!(
                        value,
                        Some(K3PinState::EpistemicGap | K3PinState::ActiveConflict)
                    )
                }) {
                    let key = match t {
                        Target::Node(i) => format!("n{i}"),
                        Target::Outpost(i) => format!("o{i}"),
                    };
                    opinions.insert(key, serde_json::json!([o.b, o.d, o.u]));
                }
            }
        }
        let mut detail = serde_json::json!({"node_id":h.id,"kind":if conflict{"active_conflict"}else{"epistemic_gap"}});
        if !opinions.is_empty() {
            detail["opinions"] = opinions.into()
        }
        out.insert(h.id, detail);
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

    /// Deterministic pseudo-random argument graph as a `scry-trace/1` document.
    fn random_trace(seed: u64, n: usize, posts: usize) -> ProofStrand {
        let mut x = seed.wrapping_mul(0x9e3779b97f4a7c15) | 1;
        let mut next = move |m: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % m as u64) as usize
        };
        let outposts: Vec<_> = (0..posts).map(|i| format!(r#"{{"id":"o{i}"}}"#)).collect();
        let mut nodes = vec![];
        let mut links = vec![];
        for i in 0..n {
            let kind = match next(9) {
                0 => "Qed",
                1 => "Hole",
                _ => "Auto",
            };
            let tether = if posts > 0 && next(3) == 0 {
                format!(r#","tethers":["o{}"]"#, next(posts))
            } else {
                String::new()
            };
            nodes.push(format!(r#"{{"id":"x{i}","kind":"{kind}"{tether}}}"#));
            if i > 0 {
                for _ in 0..next(3) {
                    let (j, style) = (next(i), if next(3) == 0 { "opposes" } else { "supports" });
                    links.push(format!(
                        r#"{{"from":"x{j}","to":"x{i}","style":"{style}"}}"#
                    ));
                }
                if next(6) == 0 {
                    links.push(format!(
                        r#"{{"from":"x{i}","to":"x{}","style":"opposes"}}"#,
                        next(i)
                    ));
                }
            }
        }
        let raw = format!(
            r#"{{"format":"scry-trace/1","outposts":[{}],"nodes":[{}],"links":[{}]}}"#,
            outposts.join(","),
            nodes.join(","),
            links.join(",")
        );
        crate::parse_scry_trace_json("random", &raw).unwrap()
    }

    fn expand(p: &Product<Target>) -> std::collections::BTreeSet<Vec<Target>> {
        let mut out = vec![vec![]];
        for c in &p.clauses {
            out = out
                .iter()
                .flat_map(|head: &Vec<Target>| {
                    c.alternatives.iter().map(move |alt| {
                        let mut v = head.clone();
                        v.extend(alt);
                        v.sort();
                        v
                    })
                })
                .collect();
        }
        out.into_iter().collect()
    }

    /// The 16-partners-per-solve packing must agree with one scenario per solve, in particular
    /// when the number of targets is a multiple of 16 or exceeds one 64-lane word.
    #[test]
    fn packed_pair_cuts_match_one_scenario_per_solve() {
        let mut sizes = std::collections::BTreeSet::new();
        let mut pairs = 0;
        for seed in 1..=14u64 {
            let n = 20 + seed as usize * 7;
            let p = random_trace(seed, n, (seed as usize) % 5);
            let c = Circuit::new(&p);
            let base = c.solve(&[], &[]);
            let d = audit(&p, Scope::Full);
            // Recover the candidate list exactly as `audit` builds it.
            let mut source = vec![false; n];
            p.links.iter().for_each(|l| source[l.from] = true); // parser output is in range
            p.tethers
                .iter()
                .filter(|t| !t.dead_end)
                .for_each(|t| source[t.node_id] = true);
            let mut targets: Vec<_> = (0..p.outposts.len())
                .filter(|&o| !c.tethers[o].is_empty())
                .map(Target::Outpost)
                .collect();
            for a in &p.nodes {
                if !(a.dead_end && !c.participant[a.id])
                    && !a.open_hole
                    && (c.participant[a.id] || source[a.id])
                {
                    targets.push(Target::Node(a.id))
                }
            }
            sizes.insert(targets.len());
            // The full audit lists only cuts made of non-trivial bottlenecks.
            let (plain_node, plain_outpost) = nontrivial(&c, &p);
            let listed = |t: &Target| match *t {
                Target::Node(i) => !plain_node[i],
                Target::Outpost(o) => !plain_outpost[o],
            };
            let fails = |i: usize, inj: &[(Target, u64, u64)]| c.solve(inj, &[])[i].yes & 1 == 0;
            for (i, product) in &d.keystones {
                let i = *i;
                assert!(base[i].yes != 0);
                let usable: Vec<_> = targets
                    .iter()
                    .copied()
                    .filter(|&t| t != Target::Node(i))
                    .collect();
                let single: Vec<bool> = usable
                    .iter()
                    .map(|&t| fails(i, &[(t, 1, 0)]) || fails(i, &[(t, 0, 1)]))
                    .collect();
                let mut want = std::collections::BTreeSet::new();
                for (a, &ta) in usable.iter().enumerate() {
                    if single[a] {
                        want.insert(vec![ta]);
                        continue;
                    }
                    for (b, &tb) in usable.iter().enumerate().skip(a + 1) {
                        let modes = [(1, 0), (0, 1)];
                        if !single[b]
                            && modes.iter().any(|&ma| {
                                modes
                                    .iter()
                                    .any(|&mb| fails(i, &[(ta, ma.0, ma.1), (tb, mb.0, mb.1)]))
                            })
                        {
                            let mut v = vec![ta, tb];
                            v.sort();
                            want.insert(v);
                        }
                    }
                }
                want.retain(|cut| cut.iter().all(listed));
                pairs += want.iter().filter(|cut| cut.len() == 2).count();
                assert_eq!(expand(product), want, "seed {seed} verdict {i}");
            }
        }
        assert!(pairs > 0, "no two-element cut was checked");
        assert!(
            sizes.iter().any(|&k| k > 64),
            "no case exceeded one word: {sizes:?}"
        );
        assert!(
            sizes.iter().any(|&k| k % 16 == 1 || k % 16 == 0),
            "{sizes:?}"
        );
    }

    /// A coupled dispute that needs many simultaneous fixes must not enumerate 2^N subsets.
    #[test]
    fn coupled_dispute_search_is_bounded() {
        // `s` and `z` attack each other and each needs thirteen unconfirmed inputs, so the
        // cheapest way to decide the Hold takes fourteen simultaneous fixes out of twenty-eight.
        let pins: Vec<_> = (0..26)
            .map(|i| format!(r#"{{"id":"p{i}","meta":{{"truth":"unknown"}}}}"#))
            .collect();
        let sup: Vec<_> = (0..26)
            .map(|i| {
                format!(
                    r#"{{"from":"p{i}","to":"{}"}}"#,
                    if i % 2 == 0 { "s" } else { "z" }
                )
            })
            .collect();
        let raw = format!(
            r#"{{"format":"scry-trace/1","nodes":[{},{{"id":"z"}},{{"id":"s"}},
                {{"id":"h","kind":"Hole"}}],
               "links":[{},{{"from":"s","to":"z","style":"opposes"}},{{"from":"z","to":"s","style":"opposes"}},
                {{"from":"s","to":"h"}}]}}"#,
            pins.join(","),
            sup.join(",")
        );
        let p = crate::parse_scry_trace_json("coupled", &raw).unwrap();
        let t = std::time::Instant::now();
        let d = audit(&p, Scope::Full);
        assert!(t.elapsed().as_secs() < 5, "search took {:?}", t.elapsed());
        assert!(d.search_truncated.is_empty());
        assert_eq!(d.hold_tie_breakers[0].1.clauses[0].alternatives.len(), 2);
        assert_eq!(d.hold_tie_breakers.len(), 1);
        assert_eq!(
            d.hold_tie_breakers[0].1.clauses[0].alternatives[0].len(),
            14
        );
        // Whatever is reported must really settle the Hold.
        let c = Circuit::new(&p);
        for (gate, product) in &d.hold_tie_breakers {
            let fixes: Vec<_> = product
                .clauses
                .iter()
                .flat_map(|c| c.alternatives[0].clone())
                .collect();
            let s = c.solve(&[], &fixes);
            assert!(s[*gate].yes | s[*gate].no != 0);
        }
    }

    #[test]
    fn out_of_range_links_and_tethers_are_ignored() {
        let mut p = random_trace(3, 12, 2);
        p.links.push(crate::Link {
            from: 999,
            to: 0,
            style: LinkStyle::Opposes,
        });
        p.links.push(crate::Link {
            from: 0,
            to: 999,
            style: LinkStyle::Supports,
        });
        p.tethers.push(crate::Tether {
            node_id: 999,
            outpost_id: 0,
            dead_end: false,
        });
        p.tethers.push(crate::Tether {
            node_id: 0,
            outpost_id: 999,
            dead_end: false,
        });
        let _ = audit(&p, Scope::Full);
    }
}
