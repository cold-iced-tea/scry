//! Index 0 is empty/false, 1 is unit/true. BDD and ZDD reduction rules
//! differ, so their unique tables live in distinct arenas.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
pub type Id = u32;
#[derive(Clone, Copy)]
pub struct DdNode {
    var: u32,
    lo: Id,
    hi: Id,
    size: u32,
}
const _: () = assert!(std::mem::size_of::<DdNode>() == 16);
pub struct DdArena {
    nodes: Vec<DdNode>,
    unique: BTreeMap<(u32, Id, Id), Id>,
    cache: BTreeMap<(u8, Id, Id), Id>,
    cap: usize,
    overflow: bool,
}
impl Default for DdArena {
    fn default() -> Self {
        Self::new(1 << 20)
    }
}
impl DdArena {
    pub fn new(cap: usize) -> Self {
        Self {
            nodes: vec![
                DdNode {
                    var: u32::MAX,
                    lo: 0,
                    hi: 0,
                    size: 1
                };
                2
            ],
            unique: BTreeMap::new(),
            cache: BTreeMap::new(),
            cap,
            overflow: false,
        }
    }
    pub fn check(&self) -> Result<(), String> {
        if self.overflow {
            Err("decision diagram node ceiling exceeded".into())
        } else {
            Ok(())
        }
    }
    fn node(&self, i: Id) -> DdNode {
        self.nodes[i as usize]
    }
    fn intern(&mut self, var: u32, lo: Id, hi: Id) -> Id {
        let key = (var, lo, hi);
        if let Some(&i) = self.unique.get(&key) {
            return i;
        }
        if self.nodes.len() >= self.cap {
            self.overflow = true;
            return 0;
        }
        let i = self.nodes.len() as Id;
        let size = self.node(lo).size.saturating_add(self.node(hi).size);
        self.nodes.push(DdNode { var, lo, hi, size });
        self.unique.insert(key, i);
        i
    }
    fn mk(&mut self, v: u32, l: Id, h: Id) -> Id {
        if l == h {
            l
        } else {
            self.intern(v, l, h)
        }
    }
    pub fn var(&mut self, v: usize) -> Id {
        self.mk(v as u32, 0, 1)
    }
    fn split(&self, i: Id, v: u32, z: bool) -> (Id, Id) {
        let n = self.node(i);
        if n.var == v {
            (n.lo, n.hi)
        } else if z {
            (i, 0)
        } else {
            (i, i)
        }
    }
    fn apply(&mut self, op: u8, a: Id, b: Id) -> Id {
        let (a, b) = (a.min(b), a.max(b));
        if a == b {
            return a;
        }
        if a == 0 {
            return if op == 0 { 0 } else { b };
        }
        if a == 1 {
            return if op == 0 { b } else { 1 };
        }
        let key = (op, a, b);
        if let Some(&r) = self.cache.get(&key) {
            return r;
        }
        let v = self.node(a).var.min(self.node(b).var);
        let (l, h) = self.split(a, v, false);
        let (x, y) = self.split(b, v, false);
        let lo = self.apply(op, l, x);
        let hi = self.apply(op, h, y);
        let r = self.mk(v, lo, hi);
        self.cache.insert(key, r);
        r
    }
    pub fn and(&mut self, a: Id, b: Id) -> Id {
        self.apply(0, a, b)
    }
    pub fn or(&mut self, a: Id, b: Id) -> Id {
        self.apply(1, a, b)
    }
    pub fn not(&mut self, a: Id) -> Id {
        if a < 2 {
            return 1 - a;
        }
        let key = (2, a, 0);
        if let Some(&r) = self.cache.get(&key) {
            return r;
        }
        let n = self.node(a);
        let l = self.not(n.lo);
        let h = self.not(n.hi);
        let r = self.mk(n.var, l, h);
        self.cache.insert(key, r);
        r
    }
    pub fn join(&mut self, ids: Vec<Id>, or: bool) -> Id {
        let mut q: BinaryHeap<_> = ids
            .into_iter()
            .map(|i| Reverse((self.node(i).size, i)))
            .collect();
        while let Some(Reverse((_, a))) = q.pop() {
            let Some(Reverse((_, b))) = q.pop() else {
                return a;
            };
            let i = self.apply(or as u8, a, b);
            q.push(Reverse((self.node(i).size, i)));
        }
        u32::from(!or)
    }
    pub fn restrict(&mut self, i: Id, var: u32, value: bool) -> Id {
        let n = self.node(i);
        if n.var > var {
            return i;
        }
        if n.var == var {
            return if value { n.hi } else { n.lo };
        }
        let key = (3 + value as u8, i, var);
        if let Some(&r) = self.cache.get(&key) {
            return r;
        }
        let l = self.restrict(n.lo, var, value);
        let h = self.restrict(n.hi, var, value);
        let r = self.mk(n.var, l, h);
        self.cache.insert(key, r);
        r
    }
    /// Returns one satisfying variable assignment for a non-zero BDD, or `None`
    /// if `i == 0`. Unmentioned variables may take any value (default `false`).
    pub fn witness(&self, mut i: Id) -> Option<Vec<(u32, bool)>> {
        if i == 0 {
            return None;
        }
        let mut out = Vec::new();
        while i >= 2 {
            let n = self.node(i);
            if n.lo != 0 {
                out.push((n.var, false));
                i = n.lo;
            } else {
                out.push((n.var, true));
                i = n.hi;
            }
        }
        Some(out)
    }
    // Integrate validity by taking exactly 00, 01 and 10 at each pin.
    pub fn count(&self, i: Id, pins: usize) -> Result<u128, String> {
        self.check()?;
        if pins > 80 {
            return Err("u128 supports up to 80 ternary pins".into());
        }
        fn walk(d: &DdArena, i: Id, pos: u32, end: u32, m: &mut [Option<u128>]) -> u128 {
            if i < 2 {
                return i as u128 * 3u128.pow(end - pos);
            }
            let k = d.node(i).var / 2;
            let v = if let Some(v) = m[i as usize] {
                v
            } else {
                let (l, h) = d.split(i, k * 2, false);
                let (u, f) = d.split(l, k * 2 + 1, false);
                let (t, _) = d.split(h, k * 2 + 1, false);
                let s = [u, f, t]
                    .into_iter()
                    .map(|j| walk(d, j, k + 1, end, m))
                    .sum();
                m[i as usize] = Some(s);
                s
            };
            v * 3u128.pow(k - pos)
        }
        if i as usize >= self.nodes.len()
            || self.nodes[2..].iter().any(|n| n.var as usize >= pins * 2)
        {
            return Err("diagram exceeds the requested world domain".into());
        }
        Ok(walk(
            self,
            i,
            0,
            pins as u32,
            &mut vec![None; self.nodes.len()],
        ))
    }
}
#[derive(Default)]
pub struct DualPosBoolZdd {
    z: DdArena,
    memo: BTreeMap<(Id, usize, bool), Id>,
}
impl DualPosBoolZdd {
    fn branch(&mut self, v: u32, l: Id, h: Id) -> Id {
        if h == 0 {
            l
        } else {
            self.z.intern(v, l, h)
        }
    }
    // Union or Rauzy without: retain A sets having no B subset.
    fn merge(&mut self, a: Id, b: Id, without: bool) -> Id {
        if b == 0 {
            return a;
        }
        if without && (b == 1 || a == b || a == 0) {
            return 0;
        }
        if !without && (a == b || a == 0) {
            return b;
        }
        let key = (without as u8, a, b);
        if let Some(&r) = self.z.cache.get(&key) {
            return r;
        }
        let v = self.z.node(a).var.min(self.z.node(b).var);
        let (l, h) = self.z.split(a, v, true);
        let (x, y) = self.z.split(b, v, true);
        let lo = self.merge(l, x, without);
        let right = if without { self.merge(x, y, false) } else { y };
        let hi = self.merge(h, right, without);
        let r = self.branch(v, lo, hi);
        self.z.cache.insert(key, r);
        r
    }
    // Consensus cubes omit this variable. Other cubes take exactly one
    // of its two dual tokens, never both. Positive-only mode minimizes
    // sets of interventions with every unselected switch left off.
    fn build(&mut self, d: &mut DdArena, i: Id, cap: usize, dual: bool) -> Id {
        if i < 2 {
            return i;
        }
        if let Some(&r) = self.memo.get(&(i, cap, dual)) {
            return r;
        }
        let n = d.node(i);
        let common = if dual { d.and(n.lo, n.hi) } else { n.lo };
        let base = self.build(d, common, cap, dual);
        let r = if cap == 0 {
            base
        } else {
            let h = self.build(d, n.hi, cap - 1, dual);
            let h = self.merge(h, base, true);
            if dual {
                let l = self.build(d, n.lo, cap - 1, true);
                let l = self.merge(l, base, true);
                let neg = self.branch(2 * n.var + 1, base, l);
                self.branch(2 * n.var, neg, h)
            } else {
                self.branch(n.var, base, h)
            }
        };
        self.memo.insert((i, cap, dual), r);
        r
    }
    fn extract(
        &self,
        i: Id,
        path: &mut Vec<usize>,
        out: &mut Vec<Vec<usize>>,
    ) -> Result<(), String> {
        if i == 1 {
            if out.len() >= self.z.cap {
                return Err("solution output ceiling exceeded".into());
            }
            out.push(path.clone())
        }
        if i < 2 {
            return Ok(());
        }
        let n = self.z.node(i);
        self.extract(n.lo, path, out)?;
        path.push(n.var as usize);
        self.extract(n.hi, path, out)?;
        path.pop();
        Ok(())
    }
    fn solve(d: &mut DdArena, i: Id, cap: usize, dual: bool) -> Result<Vec<Vec<usize>>, String> {
        let mut z = Self::default();
        let root = z.build(d, i, cap, dual);
        z.z.check()?;
        d.check()?;
        let mut sets = vec![];
        z.extract(root, &mut vec![], &mut sets)?;
        sets.sort();
        Ok(sets)
    }
    pub fn primes(d: &mut DdArena, i: Id, cap: usize) -> Result<Vec<Vec<usize>>, String> {
        Self::solve(d, i, cap, true)
    }
    pub fn minimal(d: &mut DdArena, i: Id, cap: usize) -> Result<Vec<Vec<usize>>, String> {
        Self::solve(d, i, cap, false)
    }
}
