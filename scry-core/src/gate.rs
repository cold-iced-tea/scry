//! Versioned ADF artifacts. Variables index pins followed by statements.
//! Boolean consensus is advisory. Only the strong-Kleene result may authorize.
use crate::{
    dd_arena::*,
    diagnostics::{Circuit, Resolution},
    polarity::{Polarity, Signs},
    rails::*,
    ProofStrand, Target,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Floor {
    Known,
    Believed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub id: String,
    pub epistemic_floor: Floor,
    #[serde(default)]
    pub non_resurrecting: bool,
    pub default_weak: Option<bool>,
    pub credal_thresholds: Option<[u16; 3]>,
    #[serde(default)]
    pub conflict: bool,
}
impl Pin {
    pub fn new(id: String) -> Self {
        Self {
            id,
            epistemic_floor: Floor::Known,
            non_resurrecting: false,
            default_weak: None,
            credal_thresholds: None,
            conflict: false,
        }
    }
    pub fn drive(&self, sources: &[Drive], expired: bool) -> PackedRail64 {
        if expired {
            return if self.non_resurrecting {
                BLOCKER_EXPIRED_LATCHED
            } else {
                FALSE
            };
        }
        if self.epistemic_floor == Floor::Known
            && !sources.iter().any(|d| matches!(d, Drive::Forcing(_)))
        {
            return GAP;
        }
        let mut drivers = sources.to_vec();
        if let Some(v) = self.default_weak {
            drivers.push(Drive::Weak(v))
        }
        resolve(&drivers)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Formula {
    And(Vec<Formula>),
    Or(Vec<Formula>),
    Not(Box<Formula>),
    Var(usize),
    Const(bool),
}
use Formula::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    A,
    B,
    C,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub format: String,
    pub pins: Vec<Pin>,
    pub statements: Vec<Formula>,
    pub target: usize,
    pub tiers: Vec<Tier>,
    pub gate_hash: String,
}
const MASKS: [u64; 6] = [
    0xaaaaaaaaaaaaaaaa,
    0xcccccccccccccccc,
    0xf0f0f0f0f0f0f0f0,
    0xff00ff00ff00ff00,
    0xffff0000ffff0000,
    0xffffffff00000000,
];
impl Formula {
    fn visit(&self, neg: bool, f: &mut impl FnMut(usize, bool)) {
        match self {
            Var(i) => f(*i, neg),
            Not(x) => x.visit(!neg, f),
            And(xs) | Or(xs) => {
                for x in xs {
                    x.visit(neg, f)
                }
            }
            Const(_) => {}
        }
    }
    fn signs(&self) -> BTreeMap<usize, u8> {
        let mut s = BTreeMap::new();
        self.visit(false, &mut |i, n| {
            *s.entry(i).or_insert(0) |= 1 << (n as u8)
        });
        s
    }
    pub fn tier(&self) -> Tier {
        match self.signs().values().filter(|&&x| x == 3).count() {
            0 => Tier::A,
            1..=6 => Tier::B,
            _ => Tier::C,
        }
    }
    fn eval(&self, v: &[PackedRail64], sub: &[usize]) -> PackedRail64 {
        match self {
            Const(true) => TRUE,
            Const(false) => FALSE,
            Var(i) => {
                if let Some(j) = sub.iter().position(|k| k == i) {
                    let m = MASKS[j];
                    PackedRail64 {
                        yes: m,
                        no: !m,
                        can_p: m,
                        can_d: !m,
                        can_na: 0,
                        conflict: 0,
                    }
                } else {
                    v[*i]
                }
            }
            Not(x) => !x.eval(v, sub),
            And(xs) => xs.iter().fold(TRUE, |a, x| a.and(x.eval(v, sub))),
            Or(xs) => xs.iter().fold(FALSE, |a, x| a.or(x.eval(v, sub))),
        }
    }
    fn boolean(&self, d: &mut DdArena, v: &[PackedRail64]) -> Id {
        match self {
            Const(x) => *x as Id,
            Var(i) => {
                if v[*i].yes != 0 {
                    1
                } else if v[*i].no != 0 {
                    0
                } else {
                    d.var(*i)
                }
            }
            Not(x) => {
                let a = x.boolean(d, v);
                d.not(a)
            }
            And(xs) | Or(xs) => {
                let ids = xs.iter().map(|x| x.boolean(d, v)).collect();
                d.join(ids, matches!(self, Or(_)))
            }
        }
    }
    fn gamma(&self, v: &[PackedRail64], binate: &[usize]) -> Result<PackedRail64, String> {
        if binate.is_empty() {
            return Ok(self.eval(v, &[]));
        }
        let mut ids = [0; 6];
        let mut n = 0;
        for &i in binate {
            if v[i].yes | v[i].no == 0 {
                if n == 6 {
                    let mut d = DdArena::default();
                    let a = self.boolean(&mut d, v);
                    d.check()?;
                    return Ok(match a {
                        0 => FALSE,
                        1 => TRUE,
                        _ => GAP,
                    });
                }
                ids[n] = i;
                n += 1;
            }
        }
        let a = self.eval(v, &ids[..n]);
        Ok(if a.yes == !0 {
            TRUE
        } else if a.no == !0 {
            FALSE
        } else {
            GAP
        })
    }
}
impl Gate {
    pub fn single(n: usize, f: Formula) -> Self {
        Self::new(
            (0..n).map(|i| Pin::new(format!("p{i}"))).collect(),
            vec![f],
            0,
        )
        .unwrap()
    }
    pub fn new(pins: Vec<Pin>, statements: Vec<Formula>, target: usize) -> Result<Self, String> {
        let tiers = statements.iter().map(Formula::tier).collect();
        let mut g = Self {
            format: "scry-gate/1".into(),
            pins,
            statements,
            target,
            tiers,
            gate_hash: String::new(),
        };
        g.validate()?;
        g.gate_hash = g.hash();
        Ok(g)
    }
    fn validate(&self) -> Result<(), String> {
        let n = self.pins.len();
        if self.format != "scry-gate/1"
            || self.target >= self.statements.len()
            || self.pins.iter().any(|p| p.id.is_empty())
            || self
                .pins
                .iter()
                .map(|p| &p.id)
                .collect::<BTreeSet<_>>()
                .len()
                != n
        {
            return Err("bad gate header, target or duplicate pin".into());
        }
        if self
            .statements
            .iter()
            .any(|f| f.signs().keys().any(|&i| i >= n + self.statements.len()))
            || self
                .tiers
                .iter()
                .copied()
                .ne(self.statements.iter().map(Formula::tier))
        {
            return Err("invalid gate reference or tier".into());
        }
        Ok(())
    }
    fn hash(&self) -> String {
        let mut v = serde_json::to_value(self).unwrap();
        v.as_object_mut().unwrap().remove("gate_hash");
        v.sort_all_objects();
        sha256(&serde_json::to_vec(&v).unwrap())
    }
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let g: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        g.validate()?;
        if g.hash() != g.gate_hash {
            return Err("gate hash mismatch".into());
        }
        Ok(g)
    }
    pub fn hazards(&self) -> Vec<&str> {
        let n = self.pins.len();
        let mut deps = vec![vec![]; n + self.statements.len()];
        let mut pins = vec![vec![]; deps.len()];
        for (i, x) in pins.iter_mut().take(n).enumerate() {
            x.push(i)
        }
        for (i, f) in self.statements.iter().enumerate() {
            f.visit(false, &mut |j, b| deps[n + i].push((j, b)))
        }
        let s = Signs::new(&deps, &pins, n);
        self.pins
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                (!p.non_resurrecting
                    && matches!(
                        s.at(n + self.target, i),
                        Some(Polarity::Neg | Polarity::Binate)
                    ))
                .then_some(p.id.as_str())
            })
            .collect()
    }
    pub fn fanout(&self) -> Vec<usize> {
        let mut a = vec![0; self.pins.len()];
        for f in &self.statements {
            f.visit(false, &mut |j, _| {
                if j < a.len() {
                    a[j] += 1
                }
            })
        }
        a
    }
    fn groups(&self) -> Vec<Vec<usize>> {
        let n = self.pins.len();
        let adj: Vec<Vec<usize>> = self
            .statements
            .iter()
            .map(|f| f.signs().keys().filter_map(|i| i.checked_sub(n)).collect())
            .collect();
        let (c, k) = crate::graph_math::components(&adj);
        let mut groups = vec![vec![]; k];
        for (i, x) in c.into_iter().enumerate() {
            groups[x].push(i)
        }
        groups
    }
    pub fn evaluate(&self, pins: &[PackedRail64]) -> PackedRail64 {
        let n = self.pins.len();
        assert_eq!(pins.len(), n);
        let mut v = pins.to_vec();
        v.resize(n + self.statements.len(), GAP);
        // D7 hints need not stabilize on recurrences. Only propagate settled
        // information and conflict through the grounded knowledge iteration.
        for _ in 0..=self.statements.len() * 2 {
            let mut changed = false;
            for (i, f) in self.statements.iter().enumerate() {
                let a = f.eval(&v, &[]);
                let old = v[n + i];
                changed |= (a.yes, a.no, a.conflict) != (old.yes, old.no, old.conflict);
                v[n + i] = a;
            }
            if !changed {
                break;
            }
        }
        v[n + self.target]
    }
    /// Scalar consensus on broadcast inputs. The subcube kernel above
    /// instead assigns a different external world to each bit.
    pub fn consensus(&self, pins: &[PackedRail64]) -> Result<PackedRail64, String> {
        let n = self.pins.len();
        if pins.len() != n
            || pins
                .iter()
                .any(|p| ![0, !0].contains(&p.yes) || ![0, !0].contains(&p.no))
        {
            return Err("expected scalar rails".into());
        }
        let b: Vec<Vec<_>> = self
            .statements
            .iter()
            .map(|f| {
                f.signs()
                    .into_iter()
                    .filter_map(|(j, s)| (s == 3).then_some(j))
                    .collect()
            })
            .collect();
        let mut v = pins.to_vec();
        v.resize(n + self.statements.len(), GAP);
        for _ in 0..=self.statements.len() {
            let mut change = false;
            for (i, f) in self.statements.iter().enumerate() {
                let a = f.gamma(&v, &b[i])?;
                change |= a.project_k3() != v[n + i].project_k3();
                v[n + i] = a;
            }
            if !change {
                break;
            }
        }
        Ok(v[n + self.target])
    }
}
pub fn crystallize_strand_to_gate(p: &ProofStrand) -> Result<Gate, String> {
    // A leaf reading is an observation. Never bake a transient denial,
    // expiry or opinion into a reusable formula.
    let mut structure = p.clone();
    structure.identity.pin_meta.clear();
    let mut c = Circuit::new(&structure);
    for list in c
        .supports
        .iter_mut()
        .chain(&mut c.attacks)
        .chain(&mut c.voters)
    {
        list.sort_unstable();
        list.dedup();
    }
    let rejected: BTreeSet<_> = p.identity.rejected.iter().copied().collect();
    let mut pins = vec![];
    let mut inputs = vec![vec![]; p.nodes.len()];
    let mut add = |t: Target, id: String| {
        let mut pin = Pin::new(id);
        if let Some(m) = p.identity.pin_meta.get(&t) {
            pin.non_resurrecting = p.identity.latched(t);
            pin.conflict = crate::subjective::observed(m)
                == Some(crate::subjective::K3PinState::ActiveConflict);
            if m["epistemic_floor"] == "Believed" {
                pin.epistemic_floor = Floor::Believed
            }
            pin.default_weak = m["default_weak"].as_bool();
            pin.credal_thresholds = serde_json::from_value(m["credal_thresholds"].clone()).ok();
        }
        let i = pins.len();
        pins.push(pin);
        Var(i)
    };
    for (o, ns) in c.tethers.iter().enumerate() {
        if ns.iter().any(|i| !rejected.contains(i)) {
            let v = add(
                Target::Outpost(o),
                p.identity
                    .outposts
                    .get(o)
                    .cloned()
                    .unwrap_or_else(|| format!("o{o}")),
            );
            for &j in ns {
                inputs[j].push(v.clone())
            }
        }
    }
    let mut map = BTreeMap::new();
    for a in &p.nodes {
        let i = a.id;
        if rejected.contains(&i) {
            continue;
        }
        map.insert(i, map.len());
        if (c.pins[i] && (inputs[i].is_empty() || a.open_hole || a.goal_state == "truth = unknown"))
            || p.identity.pin_meta.contains_key(&Target::Node(i))
            || (!c.absent[i]
                && inputs[i].is_empty()
                && c.supports[i].is_empty()
                && c.attacks[i].is_empty()
                && c.voters[i].is_empty())
        {
            inputs[i].push(add(
                Target::Node(i),
                format!(
                    "node:{}",
                    p.identity
                        .nodes
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| i.to_string())
                ),
            ))
        }
    }
    let target = p
        .nodes
        .iter()
        .rev()
        .filter(|a| map.contains_key(&a.id))
        .max_by_key(|a| (a.open_hole || a.kind == crate::NodeKind::Qed, a.id))
        .ok_or("no retained statement")?;
    let var = |j: &usize| map.get(j).map_or(Const(false), |i| Var(pins.len() + i));
    let mut formulas = vec![];
    for &i in map.keys() {
        if c.absent[i] {
            formulas.push(Const(false));
            continue;
        }
        let mut xs = std::mem::take(&mut inputs[i]);
        xs.extend(c.supports[i].iter().map(var));
        xs.extend(c.attacks[i].iter().map(|j| Not(Box::new(var(j)))));
        if !c.voters[i].is_empty() {
            let voters: Vec<_> = c.voters[i].iter().map(var).collect();
            for v in &voters {
                xs.push(Or(vec![v.clone(), Not(Box::new(v.clone()))]))
            }
            xs.push(Or(voters));
        }
        formulas.push(And(xs));
    }
    Gate::new(pins, formulas, map[&target.id])
}
pub fn sha256(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0xfc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x6ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut buf = bytes.to_vec();
    buf.push(128);
    while buf.len() % 64 != 56 {
        buf.push(0)
    }
    buf.extend_from_slice(&((bytes.len() as u64) * 8).to_be_bytes());
    for block in buf.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, c) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*c)
        }
        for i in 16..64 {
            let x = w[i - 15];
            let y = w[i - 2];
            let s = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let t = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = s
                .wrapping_add(t)
                .wrapping_add(w[i - 16])
                .wrapping_add(w[i - 7]);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let p = h
                .wrapping_add(s)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let q = t.wrapping_add((a & b) ^ (b & c) ^ (a & c));
            [a, b, c, d, e, f, g, h] = [p.wrapping_add(q), a, b, c, d.wrapping_add(p), e, f, g];
        }
        for (s, x) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(x)
        }
    }
    state.iter().map(|x| format!("{x:08x}")).collect()
}

type Sym = [Id; 3];
impl Formula {
    fn symbolic(&self, d: &mut DdArena, v: &[Sym]) -> Sym {
        match self {
            Const(b) => [*b as Id, (!b) as Id, 0],
            Var(i) => v[*i],
            Not(x) => {
                let [y, n, c] = x.symbolic(d, v);
                [n, y, c]
            }
            And(xs) | Or(xs) => {
                let or = matches!(self, Or(_));
                let args: Vec<_> = xs.iter().map(|x| x.symbolic(d, v)).collect();
                let y = d.join(args.iter().map(|a| a[0]).collect(), or);
                let n = d.join(args.iter().map(|a| a[1]).collect(), !or);
                let c = d.join(args.iter().map(|a| a[2]).collect(), true);
                let open = d.not(if or { y } else { n });
                [y, n, d.and(c, open)]
            }
        }
    }
}
impl Gate {
    fn solve_dd(&self, d: &mut DdArena, mut v: Vec<Sym>) -> Result<Vec<Sym>, String> {
        let n = v.len();
        v.resize(n + self.statements.len(), [0; 3]);
        for group in self.groups() {
            for _ in 0..=2 * group.len() {
                let mut changed = false;
                for &i in &group {
                    let next = self.statements[i].symbolic(d, &v);
                    changed |= v[n + i] != next;
                    v[n + i] = next;
                }
                d.check()?;
                if !changed {
                    break;
                }
            }
        }
        Ok(v)
    }
    pub(crate) fn outputs(&self, d: &mut DdArena, order: &[String]) -> Result<[Id; 4], String> {
        let mut v = vec![];
        for p in &self.pins {
            let i = 2 * order.iter().position(|s| s == &p.id).ok_or("missing pin")?;
            let y = d.var(i);
            let n = d.var(i + 1);
            let both = d.or(y, n);
            let c = if p.conflict { d.not(both) } else { 0 };
            v.push([y, n, c]);
        }
        let [y, n, c] = self.solve_dd(d, v)?[self.pins.len() + self.target];
        let non_gap = d.join(vec![y, n, c], true);
        let u = d.not(non_gap);
        d.check()?;
        Ok([y, n, u, c])
    }
    pub fn order(&self) -> Vec<String> {
        let n = self.pins.len();
        let mut seen = vec![false; n + self.statements.len()];
        let mut ids = vec![];
        let mut todo: Vec<_> = (0..n).rev().collect();
        todo.push(n + self.target);
        while let Some(i) = todo.pop() {
            if std::mem::replace(&mut seen[i], true) {
                continue;
            }
            if i < n {
                ids.push(self.pins[i].id.clone())
            } else {
                self.statements[i - n].visit(false, &mut |j, _| todo.push(j))
            }
        }
        ids
    }
    pub fn redundant(&self) -> Result<Vec<String>, String> {
        let order = self.order();
        let mut d = DdArena::default();
        let out = self.outputs(&mut d, &order)?;
        let mut dead = vec![];
        for (i, name) in order.iter().enumerate() {
            let mut any = 0;
            for root in out {
                let l = d.restrict(root, 2 * i as u32, false);
                let h = d.restrict(root, 2 * i as u32, true);
                let u = d.restrict(l, 2 * i as u32 + 1, false);
                let f = d.restrict(l, 2 * i as u32 + 1, true);
                let t = d.restrict(h, 2 * i as u32 + 1, false);
                let some = d.join(vec![u, f, t], true);
                let all = d.join(vec![u, f, t], false);
                let missing = d.not(all);
                let diff = d.and(some, missing);
                any = d.or(any, diff);
            }
            if d.count(any, order.len())? == 0 {
                dead.push(name.clone())
            }
        }
        Ok(dead)
    }
    /// Minimal expiry sets relative to all pins affirmed. An expired
    /// latched pin is unknown. A cut removes an existing permit.
    pub fn cuts(&self, cap: usize) -> Result<Vec<Vec<String>>, String> {
        if self.evaluate(&vec![TRUE; self.pins.len()]).yes == 0 {
            return Ok(vec![]);
        }
        let mut d = DdArena::default();
        let inputs = self
            .pins
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let lost = d.var(i);
                [d.not(lost), if p.non_resurrecting { 0 } else { lost }, 0]
            })
            .collect();
        let yes = self.solve_dd(&mut d, inputs)?[self.pins.len() + self.target][0];
        let lost = d.not(yes);
        let mut cuts = vec![];
        for set in DualPosBoolZdd::minimal(&mut d, lost, cap)? {
            let mut ids: Vec<_> = set.into_iter().map(|i| self.pins[i].id.clone()).collect();
            ids.sort();
            cuts.push(ids);
        }
        cuts.sort();
        Ok(cuts)
    }
    pub fn permits(&self, cap: usize) -> Result<Vec<Vec<String>>, String> {
        let mut d = DdArena::default();
        let inputs = (0..self.pins.len())
            .map(|i| {
                let x = d.var(i);
                [x, d.not(x), 0]
            })
            .collect();
        let yes = self.solve_dd(&mut d, inputs)?[self.pins.len() + self.target][0];
        let mut sets = DualPosBoolZdd::primes(&mut d, yes, cap)?;
        let mut out = vec![];
        for set in sets.drain(..) {
            let mut names: Vec<_> = set
                .into_iter()
                .map(|i| {
                    format!(
                        "{}{}",
                        if i % 2 == 0 { "+" } else { "-" },
                        self.pins[i / 2].id
                    )
                })
                .collect();
            names.sort();
            out.push(names)
        }
        out.sort();
        Ok(out)
    }
}
pub fn diff_gates(a: &Gate, b: &Gate) -> Result<[[u128; 4]; 4], String> {
    let mut order = a.order();
    for p in &b.pins {
        if !order.contains(&p.id) {
            order.push(p.id.clone())
        }
    }
    let mut d = DdArena::default();
    let x = a.outputs(&mut d, &order)?;
    let y = b.outputs(&mut d, &order)?;
    let mut result = [[0; 4]; 4];
    for (i, r) in result.iter_mut().enumerate() {
        for (j, c) in r.iter_mut().enumerate() {
            let t = d.and(x[i], y[j]);
            *c = d.count(t, order.len())?
        }
    }
    Ok(result)
}

// Compile the same support, vote and attack equations with a Boolean
// switch per intervention. False and stale cuts use disjoint switches.
pub(crate) fn interventions(
    c: &Circuit,
    fixes: &[Resolution],
    targets: &[Target],
    goals: &[usize],
    cap: usize,
) -> Result<Vec<Vec<usize>>, String> {
    let mut d = DdArena::default();
    let n = c.pins.len();
    let mut values = vec![];
    let mut terms = vec![vec![]; n];
    let mut opts = BTreeMap::new();
    for (i, &r) in fixes.iter().enumerate() {
        let x = d.var(i);
        opts.insert(r, Var(values.len()));
        values.push([x, d.not(x), 0]);
    }
    let mut valid = 1;
    for (i, t) in targets.iter().enumerate() {
        let f = d.var(2 * i);
        let u = d.var(2 * i + 1);
        let both = d.and(f, u);
        let ok = d.not(both);
        valid = d.and(valid, ok);
        let lost = d.or(f, u);
        let no = if c.latched.contains(t) { 0 } else { f };
        let v = Var(values.len());
        values.push([d.not(lost), no, 0]);
        match *t {
            Target::Node(j) => terms[j].push(v),
            Target::Outpost(o) => {
                for &j in &c.tethers[o] {
                    terms[j].push(v.clone())
                }
            }
        }
    }
    let gap = Var(values.len());
    values.push([0; 3]);
    for &t in &c.expired {
        let v = if c.latched.contains(&t) {
            gap.clone()
        } else {
            Const(false)
        };
        match t {
            Target::Node(j) => terms[j].push(v),
            Target::Outpost(o) => {
                for &j in &c.tethers[o] {
                    terms[j].push(v.clone())
                }
            }
        }
    }
    let off = values.len();
    let var = |&j: &usize| Var(off + j);
    for (i, xs) in terms.iter_mut().enumerate() {
        if c.absent[i] {
            xs.push(Const(false))
        }
        if c.pins[i] {
            xs.push(Or(vec![
                gap.clone(),
                opts.get(&Resolution::Pin(i))
                    .cloned()
                    .unwrap_or(Const(false)),
            ]))
        }
        xs.extend(c.supports[i].iter().map(var));
        for &j in &c.attacks[i] {
            let a = Not(Box::new(var(&j)));
            xs.push(if let Some(opt) = opts.get(&Resolution::Edge(j, i)) {
                Or(vec![a, opt.clone()])
            } else {
                a
            })
        }
        if !c.voters[i].is_empty() {
            let vs: Vec<_> = c.voters[i].iter().map(var).collect();
            for v in &vs {
                xs.push(Or(vec![v.clone(), Not(Box::new(v.clone()))]))
            }
            xs.push(Or(vs))
        }
    }
    let g = Gate {
        format: String::new(),
        pins: vec![Pin::new(String::new()); off],
        statements: terms.into_iter().map(And).collect(),
        target: 0,
        tiers: vec![],
        gate_hash: String::new(),
    };
    let state = g.solve_dd(&mut d, values)?;
    let mut root = valid;
    for &j in goals {
        let [y, no, _] = state[off + j];
        let ok = if targets.is_empty() {
            d.or(y, no)
        } else {
            d.not(y)
        };
        root = d.and(root, ok);
    }
    DualPosBoolZdd::minimal(&mut d, root, cap)
}
