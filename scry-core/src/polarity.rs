//! Double the graph by sign. Negative edges swap sheets, so odd cycles
//! automatically collect both polarities. Tarjan numbers sinks first.
use crate::{diagnostics::Circuit, ProofStrand, Target};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Polarity {
    Pos,
    Neg,
    Binate,
}
pub struct Signs {
    bits: Vec<Vec<u64>>,
    component: Vec<usize>,
}
impl Signs {
    pub fn new(deps: &[Vec<(usize, bool)>], pins: &[Vec<usize>], width: usize) -> Self {
        let mut g = vec![vec![]; deps.len() * 2];
        for (i, edges) in deps.iter().enumerate() {
            for &(j, neg) in edges {
                for s in 0..2 {
                    g[2 * i + s].push(2 * j + (s ^ neg as usize));
                }
            }
        }
        let (component, count) = crate::graph_math::components(&g);
        let mut bits = vec![vec![0; width.div_ceil(64)]; count];
        let mut dag = vec![vec![]; count];
        for (i, list) in pins.iter().enumerate() {
            for &p in list {
                bits[component[2 * i]][p / 64] |= 1 << (p % 64);
            }
        }
        for (v, edges) in g.iter().enumerate() {
            let a = component[v];
            for &w in edges {
                let b = component[w];
                if a != b {
                    dag[a].push(b)
                }
            }
        }
        for (i, edges) in dag.iter().enumerate() {
            let (done, rest) = bits.split_at_mut(i);
            for &j in edges {
                for (x, y) in rest[0].iter_mut().zip(&done[j]) {
                    *x |= *y;
                }
            }
        }
        Self { bits, component }
    }
    pub fn at(&self, v: usize, p: usize) -> Option<Polarity> {
        let has = |i: usize| self.bits[self.component[i]][p / 64] & (1 << (p % 64)) != 0;
        match (has(2 * v), has(2 * v + 1)) {
            (true, true) => Some(Polarity::Binate),
            (true, false) => Some(Polarity::Pos),
            (false, true) => Some(Polarity::Neg),
            _ => None,
        }
    }
}
pub fn expiry_hazards(p: &ProofStrand, verdict: usize) -> Vec<(Target, bool)> {
    let c = Circuit::new(p);
    let n = p.nodes.len();
    let mut targets = vec![];
    let mut pins = vec![vec![]; n];
    let mut deps = vec![vec![]; n];
    for i in 0..n {
        for &j in c.supports[i].iter().chain(&c.voters[i]) {
            deps[i].push((j, false))
        }
        for &j in &c.attacks[i] {
            deps[i].push((j, true))
        }
        if deps[i].is_empty() || c.pins[i] || p.identity.pin_meta.contains_key(&Target::Node(i)) {
            pins[i].push(targets.len());
            targets.push(Target::Node(i));
        }
    }
    for (i, ns) in c.tethers.iter().enumerate() {
        for &j in ns {
            pins[j].push(targets.len());
        }
        targets.push(Target::Outpost(i));
    }
    let signs = Signs::new(&deps, &pins, targets.len());
    targets
        .into_iter()
        .enumerate()
        .filter_map(|(i, t)| {
            matches!(signs.at(verdict, i), Some(Polarity::Neg | Polarity::Binate))
                .then_some((t, p.identity.latched(t)))
        })
        .collect()
}

/// Multi-source reverse reachability for the union of all verdicts.
/// Avoid building an all-pairs bit matrix on every viewport frame.
pub(crate) fn blockers(p: &ProofStrand) -> std::collections::BTreeMap<Target, bool> {
    let mut out = std::collections::BTreeMap::new();
    if !p.links.iter().any(|l| l.style == crate::LinkStyle::Opposes) {
        return out;
    }
    let c = Circuit::new(p);
    let mut seen = vec![[false; 2]; p.nodes.len()];
    let mut todo: Vec<_> = p
        .nodes
        .iter()
        .filter(|a| a.open_hole || a.kind == crate::NodeKind::Qed || !c.attacks[a.id].is_empty())
        .map(|a| (a.id, 0usize))
        .collect();
    while let Some((i, s)) = todo.pop() {
        if std::mem::replace(&mut seen[i][s], true) {
            continue;
        }
        todo.extend(c.attacks[i].iter().map(|&j| (j, 1 - s)));
        todo.extend(c.supports[i].iter().chain(&c.voters[i]).map(|&j| (j, s)));
        let t = Target::Node(i);
        if s == 1 && p.identity.pin_meta.contains_key(&t) {
            out.insert(t, p.identity.latched(t));
        }
    }
    for (i, ns) in c.tethers.iter().enumerate() {
        if ns.iter().any(|&j| seen[j][1]) {
            let t = Target::Outpost(i);
            out.insert(t, p.identity.latched(t));
        }
    }
    out
}
