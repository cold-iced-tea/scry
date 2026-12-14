//! Bounded pure-Rust e-graph for symbolic vow / ward / cloister policy equivalence.
//!
//! Policies are Boolean formulas over canonical `scry` predicate atoms (`touches:<path>`,
//! `crosses_cloister:<name>`, `has_taint:<label>`, `integrity_at_least:<level>`, `quarantined`,
//! `cycle_free`, `forbidden_pattern:<id>`, ...). [`prove_refinement`] decides whether a candidate
//! policy implies a baseline policy for *every* assignment of the atoms:
//!
//! 1. Equality saturation with sound Boolean rewrites tries to unify `candidate => baseline` with
//!    `true` ([`RefinementProof::ProvedByEGraph`]).
//! 2. Otherwise, when the formula has at most `max_semantic_atoms` atoms, an exact truth-table
//!    check either proves it ([`RefinementProof::ProvedSemantic`]) or returns a concrete
//!    counterexample ([`RefinementProof::Refuted`]).
//! 3. Otherwise the answer is [`RefinementProof::UnknownBudgetExceeded`]: an unproved weakening is
//!    never accepted.
//!
//! Every rewrite is a Boolean identity, so any union the e-graph performs is sound even when the
//! saturation budget runs out; budget exhaustion only costs completeness.

use crate::cloister::WardsConfig;
use crate::wards::WardConfig;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Identifier of an e-class (canonical after [`EGraph::find`]).
pub type EClassId = usize;

/// One e-node: an operator applied to child e-classes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VowNode {
    Const(bool),
    Atom(String),
    Not(EClassId),
    And(EClassId, EClassId),
    Or(EClassId, EClassId),
    Implies(EClassId, EClassId),
}

impl VowNode {
    fn map_children(&self, mut f: impl FnMut(EClassId) -> EClassId) -> Self {
        match self {
            Self::Const(_) | Self::Atom(_) => self.clone(),
            Self::Not(a) => Self::Not(f(*a)),
            Self::And(a, b) => Self::And(f(*a), f(*b)),
            Self::Or(a, b) => Self::Or(f(*a), f(*b)),
            Self::Implies(a, b) => Self::Implies(f(*a), f(*b)),
        }
    }
}

/// Ergonomic tree form of a policy formula.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VowTerm {
    Const(bool),
    Atom(String),
    Not(Box<VowTerm>),
    And(Box<VowTerm>, Box<VowTerm>),
    Or(Box<VowTerm>, Box<VowTerm>),
    Implies(Box<VowTerm>, Box<VowTerm>),
}

impl VowTerm {
    pub fn bool(value: bool) -> Self {
        Self::Const(value)
    }

    pub fn atom(name: impl Into<String>) -> Self {
        Self::Atom(name.into())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn not(t: VowTerm) -> Self {
        Self::Not(Box::new(t))
    }

    pub fn and(a: VowTerm, b: VowTerm) -> Self {
        Self::And(Box::new(a), Box::new(b))
    }

    pub fn or(a: VowTerm, b: VowTerm) -> Self {
        Self::Or(Box::new(a), Box::new(b))
    }

    pub fn implies(a: VowTerm, b: VowTerm) -> Self {
        Self::Implies(Box::new(a), Box::new(b))
    }

    /// Left-folded conjunction; the empty conjunction is `true`.
    pub fn all(terms: impl IntoIterator<Item = VowTerm>) -> Self {
        terms
            .into_iter()
            .reduce(VowTerm::and)
            .unwrap_or(VowTerm::Const(true))
    }

    /// Left-folded disjunction; the empty disjunction is `false`.
    pub fn any(terms: impl IntoIterator<Item = VowTerm>) -> Self {
        terms
            .into_iter()
            .reduce(VowTerm::or)
            .unwrap_or(VowTerm::Const(false))
    }

    /// Sorted, de-duplicated atom names.
    pub fn atoms(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        self.visit(&mut |t| {
            if let VowTerm::Atom(a) = t {
                out.insert(a.clone());
            }
        });
        out
    }

    /// Number of tree nodes.
    pub fn size(&self) -> usize {
        let mut n = 0usize;
        self.visit(&mut |_| n += 1);
        n
    }

    /// Maximum nesting depth (a leaf has depth 1), computed without recursion.
    pub fn depth(&self) -> usize {
        let mut max = 0;
        let mut stack = vec![(self, 1usize)];
        while let Some((t, d)) = stack.pop() {
            max = max.max(d);
            for c in t.children() {
                stack.push((c, d + 1));
            }
        }
        max
    }

    fn children(&self) -> Vec<&VowTerm> {
        match self {
            Self::Const(_) | Self::Atom(_) => Vec::new(),
            Self::Not(a) => vec![a],
            Self::And(a, b) | Self::Or(a, b) | Self::Implies(a, b) => vec![a, b],
        }
    }

    fn visit<'a>(&'a self, f: &mut impl FnMut(&'a VowTerm)) {
        let mut stack = vec![self];
        while let Some(t) = stack.pop() {
            f(t);
            stack.extend(t.children());
        }
    }

    /// Evaluate under `env`; atoms missing from `env` are `false`.
    pub fn eval(&self, env: &BTreeMap<String, bool>) -> bool {
        match self {
            Self::Const(b) => *b,
            Self::Atom(a) => env.get(a).copied().unwrap_or(false),
            Self::Not(a) => !a.eval(env),
            Self::And(a, b) => a.eval(env) && b.eval(env),
            Self::Or(a, b) => a.eval(env) || b.eval(env),
            Self::Implies(a, b) => !a.eval(env) || b.eval(env),
        }
    }
}

/// Hard caps that guarantee [`EGraph::saturate`] terminates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaturationLimits {
    /// Maximum number of distinct e-nodes.
    pub max_nodes: usize,
    /// Maximum number of e-classes.
    pub max_classes: usize,
    /// Maximum number of rewrite-then-rebuild rounds.
    pub max_iterations: usize,
    /// Truth-table fallback is attempted only up to this many atoms (clamped to
    /// [`MAX_SEMANTIC_ATOMS_CEILING`]).
    pub max_semantic_atoms: usize,
}

/// Absolute ceiling on the truth-table fallback (`2^20` assignments).
pub const MAX_SEMANTIC_ATOMS_CEILING: usize = 20;
/// Formulas deeper than this are refused (fail closed) instead of risking stack exhaustion.
pub const MAX_TERM_DEPTH: usize = 512;

impl Default for SaturationLimits {
    fn default() -> Self {
        Self {
            max_nodes: 4096,
            max_classes: 4096,
            max_iterations: 32,
            max_semantic_atoms: 16,
        }
    }
}

/// How a saturation run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaturationStatus {
    /// No rewrite produced anything new: the e-graph is saturated.
    Saturated,
    /// The caller's goal was reached before saturation.
    GoalReached,
    /// A hard cap was hit; the e-graph is sound but possibly incomplete.
    BudgetExceeded { reason: String },
}

/// Statistics from a saturation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaturationReport {
    pub status: SaturationStatus,
    pub iterations: usize,
    pub nodes: usize,
    pub classes: usize,
}

/// Right-hand side of a rewrite, built bottom-up into the e-graph.
enum Rhs {
    Class(EClassId),
    Const(bool),
    Not(Box<Rhs>),
    And(Box<Rhs>, Box<Rhs>),
    Or(Box<Rhs>, Box<Rhs>),
}

/// Rewrite families. Growth families that can blow up combinatorially (AC, distribution) are
/// throttled by an exponential-backoff scheduler so cheap simplifications still get to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    /// Identity, annihilation, idempotence, complement, absorption, (constant/double) negation.
    Simplify,
    ImpliesElim,
    DeMorgan,
    Comm,
    Assoc,
    Distribute,
    Factor,
}

type Match = (Rule, EClassId, Box<Rhs>);

/// Most e-nodes a single rewrite right-hand side can add (`(p op x) dual (p op y)`).
const MAX_RHS_NEW_NODES: usize = 3;
/// Matches a throttled rule may fire in one iteration before it is banned (doubles per ban).
const INITIAL_MATCH_LIMIT: usize = 128;
/// Iterations a throttled rule sits out after exceeding its limit (doubles per ban).
const INITIAL_BAN_LENGTH: usize = 2;

#[derive(Debug, Clone, Copy)]
struct Backoff {
    limit: usize,
    ban_length: usize,
    banned_until: usize,
}

fn c(id: EClassId) -> Box<Rhs> {
    Box::new(Rhs::Class(id))
}

fn not(r: Box<Rhs>) -> Box<Rhs> {
    Box::new(Rhs::Not(r))
}

/// Bounded e-graph with path-compressed union-find and hash-consed e-nodes.
#[derive(Debug, Clone, Default)]
pub struct EGraph {
    parent: Vec<EClassId>,
    memo: HashMap<VowNode, EClassId>,
    num_classes: usize,
}

impl EGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Canonical representative of `id`, compressing the path as it goes.
    pub fn find(&mut self, id: EClassId) -> EClassId {
        let mut root = id;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        let mut cur = id;
        while self.parent[cur] != root {
            let next = self.parent[cur];
            self.parent[cur] = root;
            cur = next;
        }
        root
    }

    /// Number of distinct (canonical) e-nodes.
    pub fn node_count(&self) -> usize {
        self.memo.len()
    }

    /// Number of e-classes.
    pub fn class_count(&self) -> usize {
        self.num_classes
    }

    fn canonicalize(&mut self, node: &VowNode) -> VowNode {
        node.map_children(|ch| self.find(ch))
    }

    /// Insert `node` (hash-consed) and return its e-class.
    pub fn add(&mut self, node: VowNode) -> EClassId {
        let node = self.canonicalize(&node);
        if let Some(&id) = self.memo.get(&node) {
            return self.find(id);
        }
        let id = self.parent.len();
        self.parent.push(id);
        self.num_classes += 1;
        self.memo.insert(node, id);
        id
    }

    /// Insert a whole term and return the e-class of its root.
    pub fn add_term(&mut self, term: &VowTerm) -> EClassId {
        match term {
            VowTerm::Const(b) => self.add(VowNode::Const(*b)),
            VowTerm::Atom(a) => self.add(VowNode::Atom(a.clone())),
            VowTerm::Not(a) => {
                let a = self.add_term(a);
                self.add(VowNode::Not(a))
            }
            VowTerm::And(a, b) => {
                let (a, b) = (self.add_term(a), self.add_term(b));
                self.add(VowNode::And(a, b))
            }
            VowTerm::Or(a, b) => {
                let (a, b) = (self.add_term(a), self.add_term(b));
                self.add(VowNode::Or(a, b))
            }
            VowTerm::Implies(a, b) => {
                let (a, b) = (self.add_term(a), self.add_term(b));
                self.add(VowNode::Implies(a, b))
            }
        }
    }

    /// Merge two e-classes. Returns `true` if they were distinct. Call [`EGraph::rebuild`]
    /// afterwards to restore congruence.
    pub fn union(&mut self, a: EClassId, b: EClassId) -> bool {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra == rb {
            return false;
        }
        let (keep, drop) = if ra < rb { (ra, rb) } else { (rb, ra) };
        self.parent[drop] = keep;
        self.num_classes -= 1;
        true
    }

    /// Whether `a` and `b` are currently in the same e-class.
    pub fn equivalent(&mut self, a: EClassId, b: EClassId) -> bool {
        self.find(a) == self.find(b)
    }

    /// Fixed-point congruence closure: re-canonicalise every e-node and merge classes whose
    /// nodes became identical, until nothing changes.
    pub fn rebuild(&mut self) {
        loop {
            let old = std::mem::take(&mut self.memo);
            let mut merged = false;
            let mut fresh: HashMap<VowNode, EClassId> = HashMap::with_capacity(old.len());
            for (node, id) in old {
                let node = self.canonicalize(&node);
                let id = self.find(id);
                match fresh.get(&node).copied() {
                    Some(other) => merged |= self.union(other, id),
                    None => {
                        fresh.insert(node, id);
                    }
                }
            }
            self.memo = fresh;
            if !merged {
                for id in self.memo.values_mut() {
                    *id = Self::find_root(&self.parent, *id);
                }
                return;
            }
        }
    }

    fn find_root(parent: &[EClassId], mut id: EClassId) -> EClassId {
        while parent[id] != id {
            id = parent[id];
        }
        id
    }

    /// Canonical e-nodes grouped by e-class, in deterministic order.
    fn class_nodes(&mut self) -> BTreeMap<EClassId, Vec<VowNode>> {
        let mut out: BTreeMap<EClassId, Vec<VowNode>> = BTreeMap::new();
        let entries: Vec<(VowNode, EClassId)> =
            self.memo.iter().map(|(n, id)| (n.clone(), *id)).collect();
        for (node, id) in entries {
            let node = self.canonicalize(&node);
            let id = self.find(id);
            out.entry(id).or_default().push(node);
        }
        for nodes in out.values_mut() {
            nodes.sort();
        }
        out
    }

    /// Resolve `rhs` to an existing class without inserting anything.
    fn lookup(&self, rhs: &Rhs) -> Option<EClassId> {
        let root = |id| Self::find_root(&self.parent, id);
        let node = match rhs {
            Rhs::Class(id) => return Some(root(*id)),
            Rhs::Const(b) => VowNode::Const(*b),
            Rhs::Not(a) => VowNode::Not(self.lookup(a)?),
            Rhs::And(a, b) => VowNode::And(self.lookup(a)?, self.lookup(b)?),
            Rhs::Or(a, b) => VowNode::Or(self.lookup(a)?, self.lookup(b)?),
        };
        self.memo.get(&node).map(|&id| root(id))
    }

    fn build(&mut self, rhs: &Rhs) -> EClassId {
        match rhs {
            Rhs::Class(id) => self.find(*id),
            Rhs::Const(b) => self.add(VowNode::Const(*b)),
            Rhs::Not(a) => {
                let a = self.build(a);
                self.add(VowNode::Not(a))
            }
            Rhs::And(a, b) => {
                let (a, b) = (self.build(a), self.build(b));
                self.add(VowNode::And(a, b))
            }
            Rhs::Or(a, b) => {
                let (a, b) = (self.build(a), self.build(b));
                self.add(VowNode::Or(a, b))
            }
        }
    }

    /// Run bounded equality saturation to a fixed point or until a cap is hit.
    pub fn saturate(&mut self, limits: SaturationLimits) -> SaturationReport {
        self.saturate_until(limits, |_| false)
    }

    /// Run bounded equality saturation, stopping early once `goal` holds.
    pub fn saturate_until(
        &mut self,
        limits: SaturationLimits,
        mut goal: impl FnMut(&mut EGraph) -> bool,
    ) -> SaturationReport {
        self.rebuild();
        let mut iterations = 0;
        let fresh = Backoff {
            limit: INITIAL_MATCH_LIMIT,
            ban_length: INITIAL_BAN_LENGTH,
            banned_until: 0,
        };
        let mut backoff: BTreeMap<Rule, Backoff> =
            [Rule::Comm, Rule::Assoc, Rule::Distribute, Rule::Factor]
                .into_iter()
                .map(|r| (r, fresh))
                .collect();
        let mut force_unthrottled = false;
        let status = loop {
            if goal(self) {
                break SaturationStatus::GoalReached;
            }
            if let Some(reason) = self.over_budget(limits) {
                break SaturationStatus::BudgetExceeded { reason };
            }
            if iterations >= limits.max_iterations {
                break SaturationStatus::BudgetExceeded {
                    reason: format!("max_iterations {} reached", limits.max_iterations),
                };
            }
            iterations += 1;
            let mut matches = self.collect_matches(limits);
            // Drop matches whose right-hand side already lives in the target class: they can
            // neither change the graph nor deserve to count against a rule's backoff budget.
            matches.retain(|(_, lhs, rhs)| {
                self.lookup(rhs) != Some(Self::find_root(&self.parent, *lhs))
            });
            let mut throttled_any = false;
            // A round that changed nothing only because rules were banned is followed by one
            // unthrottled round, so `Saturated` always means every rule ran to a fixed point.
            let forced = std::mem::take(&mut force_unthrottled);
            for (rule, bo) in backoff.iter_mut().filter(|_| !forced) {
                let count = matches.iter().filter(|m| m.0 == *rule).count();
                if iterations < bo.banned_until {
                    throttled_any |= count > 0;
                    matches.retain(|m| m.0 != *rule);
                } else if count > bo.limit {
                    throttled_any = true;
                    matches.retain(|m| m.0 != *rule);
                    bo.banned_until = iterations + bo.ban_length;
                    bo.limit = bo.limit.saturating_mul(2);
                    bo.ban_length = bo.ban_length.saturating_mul(2);
                }
            }
            // Simplifications first: they never grow the graph and often close the goal.
            matches.sort_by_key(|m| m.0);
            let before = (self.node_count(), self.class_count());
            let mut changed = false;
            let mut budget_hit = None;
            for (_, lhs, rhs) in &matches {
                // Reserve room for the largest right-hand side so the caps are never exceeded.
                let headroom = SaturationLimits {
                    max_nodes: limits.max_nodes.saturating_sub(MAX_RHS_NEW_NODES),
                    max_classes: limits.max_classes.saturating_sub(MAX_RHS_NEW_NODES),
                    ..limits
                };
                if let Some(reason) = self.over_budget(headroom) {
                    budget_hit = Some(reason);
                    break;
                }
                let id = self.build(rhs);
                changed |= self.union(*lhs, id);
            }
            self.rebuild();
            if let Some(reason) = budget_hit {
                break if goal(self) {
                    SaturationStatus::GoalReached
                } else {
                    SaturationStatus::BudgetExceeded { reason }
                };
            }
            if !changed && before == (self.node_count(), self.class_count()) {
                if throttled_any {
                    force_unthrottled = true;
                    continue;
                }
                break if goal(self) {
                    SaturationStatus::GoalReached
                } else {
                    SaturationStatus::Saturated
                };
            }
        };
        SaturationReport {
            status,
            iterations,
            nodes: self.node_count(),
            classes: self.class_count(),
        }
    }

    fn over_budget(&self, limits: SaturationLimits) -> Option<String> {
        if self.node_count() >= limits.max_nodes {
            return Some(format!(
                "max_nodes {} reached ({} nodes)",
                limits.max_nodes,
                self.node_count()
            ));
        }
        if self.class_count() >= limits.max_classes {
            return Some(format!(
                "max_classes {} reached ({} classes)",
                limits.max_classes,
                self.class_count()
            ));
        }
        None
    }

    /// Match the sound Boolean rewrite suite against every e-node.
    fn collect_matches(&mut self, limits: SaturationLimits) -> Vec<Match> {
        let classes = self.class_nodes();
        let mut leaf_cache: HashMap<(EClassId, bool), BTreeSet<EClassId>> = HashMap::new();
        let distribute = self.node_count().saturating_mul(4) < limits.max_nodes;
        let empty = Vec::new();
        let get = |id: EClassId| classes.get(&id).unwrap_or(&empty);
        let has_const = |id: EClassId, v: bool| get(id).contains(&VowNode::Const(v));
        let has_not_of = |id: EClassId, x: EClassId| get(id).contains(&VowNode::Not(x));
        let t = || Box::new(Rhs::Const(true));
        let f = || Box::new(Rhs::Const(false));
        let mut out: Vec<Match> = Vec::new();

        for (&id, nodes) in &classes {
            for node in nodes {
                match *node {
                    VowNode::Const(_) | VowNode::Atom(_) => {}
                    VowNode::Implies(a, b) => {
                        out.push((Rule::ImpliesElim, id, Box::new(Rhs::Or(not(c(a)), c(b)))))
                    }
                    VowNode::Not(x) => {
                        for inner in get(x) {
                            match *inner {
                                VowNode::Const(v) => {
                                    out.push((Rule::Simplify, id, Box::new(Rhs::Const(!v))))
                                }
                                VowNode::Not(y) => out.push((Rule::Simplify, id, c(y))),
                                VowNode::And(a, b) => out.push((
                                    Rule::DeMorgan,
                                    id,
                                    Box::new(Rhs::Or(not(c(a)), not(c(b)))),
                                )),
                                VowNode::Or(a, b) => out.push((
                                    Rule::DeMorgan,
                                    id,
                                    Box::new(Rhs::And(not(c(a)), not(c(b)))),
                                )),
                                _ => {}
                            }
                        }
                    }
                    VowNode::And(a, b) | VowNode::Or(a, b) => {
                        let is_and = matches!(node, VowNode::And(..));
                        // `unit` is the identity element, `zero` the annihilator.
                        let (unit, zero) = (is_and, !is_and);
                        let mk = |x: Box<Rhs>, y: Box<Rhs>| -> Box<Rhs> {
                            Box::new(if is_and {
                                Rhs::And(x, y)
                            } else {
                                Rhs::Or(x, y)
                            })
                        };
                        let mk_dual = |x: Box<Rhs>, y: Box<Rhs>| -> Box<Rhs> {
                            Box::new(if is_and {
                                Rhs::Or(x, y)
                            } else {
                                Rhs::And(x, y)
                            })
                        };
                        let zero_rhs = || if zero { t() } else { f() };
                        let same_op = |n: &VowNode| -> Option<(EClassId, EClassId)> {
                            match (is_and, n) {
                                (true, VowNode::And(x, y)) | (false, VowNode::Or(x, y)) => {
                                    Some((*x, *y))
                                }
                                _ => None,
                            }
                        };
                        let dual_op = |n: &VowNode| -> Option<(EClassId, EClassId)> {
                            match (is_and, n) {
                                (true, VowNode::Or(x, y)) | (false, VowNode::And(x, y)) => {
                                    Some((*x, *y))
                                }
                                _ => None,
                            }
                        };

                        // Commutativity.
                        out.push((Rule::Comm, id, mk(c(b), c(a))));
                        // Idempotence.
                        if a == b {
                            out.push((Rule::Simplify, id, c(a)));
                        }
                        // Identity and annihilation.
                        for (p, q) in [(a, b), (b, a)] {
                            if has_const(q, unit) {
                                out.push((Rule::Simplify, id, c(p)));
                            }
                            if has_const(q, zero) {
                                out.push((Rule::Simplify, id, zero_rhs()));
                            }
                        }
                        // Complement, generalised through flattened leaves: if some leaf is
                        // `!x` and a leaf `m` of the same op is a dual-op leaf of `x`, then
                        // `!x op m = zero` (e.g. `!(m & k) | m = true`, `!(m | k) & m = false`).
                        if has_not_of(b, a) || has_not_of(a, b) {
                            out.push((Rule::Simplify, id, zero_rhs()));
                        } else {
                            ensure_leaves(&classes, id, is_and, &mut leaf_cache);
                            let duals: Vec<EClassId> = leaf_cache[&(id, is_and)]
                                .iter()
                                .flat_map(|&l| get(l))
                                .filter_map(|n| match *n {
                                    VowNode::Not(x) => Some(x),
                                    _ => None,
                                })
                                .collect();
                            for &x in &duals {
                                ensure_leaves(&classes, x, !is_and, &mut leaf_cache);
                            }
                            let mine = &leaf_cache[&(id, is_and)];
                            let complemented = duals.iter().any(|&x| {
                                leaf_cache[&(x, !is_and)].iter().any(|m| mine.contains(m))
                            });
                            if complemented {
                                out.push((Rule::Simplify, id, zero_rhs()));
                            }
                        }
                        for (p, q) in [(a, b), (b, a)] {
                            for inner in get(q) {
                                // Absorption: a & (a | y) = a, a | (a & y) = a.
                                if let Some((x, y)) = dual_op(inner) {
                                    if x == p || y == p {
                                        out.push((Rule::Simplify, id, c(p)));
                                    }
                                    // Guarded distributivity.
                                    if distribute {
                                        out.push((
                                            Rule::Distribute,
                                            id,
                                            mk_dual(mk(c(p), c(x)), mk(c(p), c(y))),
                                        ));
                                    }
                                }
                            }
                        }
                        // Associativity: (x op y) op b = x op (y op b).
                        for inner in get(a) {
                            if let Some((x, y)) = same_op(inner) {
                                out.push((Rule::Assoc, id, mk(c(x), mk(c(y), c(b)))));
                            }
                        }
                        // Factoring (inverse distributivity, never grows the graph much):
                        // (p dual x) op (p dual y) = p dual (x op y).
                        for left in get(a) {
                            let Some((p1, x1)) = dual_op(left) else {
                                continue;
                            };
                            for right in get(b) {
                                let Some((p2, y2)) = dual_op(right) else {
                                    continue;
                                };
                                for (pa, xa) in [(p1, x1), (x1, p1)] {
                                    for (pb, yb) in [(p2, y2), (y2, p2)] {
                                        if pa == pb {
                                            out.push((
                                                Rule::Factor,
                                                id,
                                                mk_dual(c(pa), mk(c(xa), c(yb))),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

/// Fill `cache` with the flattened operands of `id` under `And` (`is_and`) or `Or`: `id` itself plus every class
/// reachable through same-op e-nodes. Because the op is idempotent, associative and commutative,
/// and every e-node of a class denotes the same value, `id` equals the op applied to this set.
fn ensure_leaves(
    classes: &BTreeMap<EClassId, Vec<VowNode>>,
    id: EClassId,
    is_and: bool,
    cache: &mut HashMap<(EClassId, bool), BTreeSet<EClassId>>,
) {
    if cache.contains_key(&(id, is_and)) {
        return;
    }
    let mut seen = BTreeSet::new();
    let mut stack = vec![id];
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur) {
            continue;
        }
        for node in classes.get(&cur).into_iter().flatten() {
            match (is_and, node) {
                (true, VowNode::And(x, y)) | (false, VowNode::Or(x, y)) => {
                    stack.push(*x);
                    stack.push(*y);
                }
                _ => {}
            }
        }
    }
    cache.insert((id, is_and), seen);
}

/// Result of a symbolic refinement or equivalence check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefinementProof {
    /// Equality saturation unified the goal with `true`.
    ProvedByEGraph,
    /// The exhaustive truth-table check proved the goal.
    ProvedSemantic,
    /// A concrete assignment of every atom under which the goal fails.
    Refuted {
        counterexample: BTreeMap<String, bool>,
    },
    /// Neither the e-graph nor the bounded truth table could decide: fail closed.
    UnknownBudgetExceeded { reason: String },
}

impl RefinementProof {
    /// `true` only for the two proved variants.
    pub fn is_proved(&self) -> bool {
        matches!(self, Self::ProvedByEGraph | Self::ProvedSemantic)
    }
}

/// Equivalence checks share the refinement outcome type.
pub type EquivalenceProof = RefinementProof;

fn check_shape(terms: &[&VowTerm], limits: SaturationLimits) -> Result<(), String> {
    for t in terms {
        if t.depth() > MAX_TERM_DEPTH {
            return Err(format!(
                "term depth exceeds MAX_TERM_DEPTH {MAX_TERM_DEPTH}"
            ));
        }
    }
    let size: usize = terms.iter().map(|t| t.size()).sum();
    if size >= limits.max_nodes {
        return Err(format!(
            "input terms have {size} nodes, at or above max_nodes {}",
            limits.max_nodes
        ));
    }
    Ok(())
}

/// Exhaustive truth-table search for an assignment where `holds` is false.
fn semantic_check(
    terms: &[&VowTerm],
    limits: SaturationLimits,
    holds: impl Fn(&BTreeMap<String, bool>) -> bool,
) -> RefinementProof {
    let atoms: Vec<String> = terms
        .iter()
        .flat_map(|t| t.atoms())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cap = limits.max_semantic_atoms.min(MAX_SEMANTIC_ATOMS_CEILING);
    if atoms.len() > cap {
        return RefinementProof::UnknownBudgetExceeded {
            reason: format!(
                "e-graph did not prove the goal and {} atoms exceed the semantic limit {cap}",
                atoms.len()
            ),
        };
    }
    for mask in 0u64..(1u64 << atoms.len()) {
        let env: BTreeMap<String, bool> = atoms
            .iter()
            .enumerate()
            .map(|(i, a)| (a.clone(), mask & (1 << i) != 0))
            .collect();
        if !holds(&env) {
            return RefinementProof::Refuted {
                counterexample: env,
            };
        }
    }
    RefinementProof::ProvedSemantic
}

/// Prove `candidate => baseline` for every assignment of the atoms.
///
/// Used to validate that a candidate policy (for example a vitrified rule's admission
/// predicate) never admits anything the baseline would refuse.
pub fn prove_refinement(
    candidate: &VowTerm,
    baseline: &VowTerm,
    limits: SaturationLimits,
) -> RefinementProof {
    let terms = [candidate, baseline];
    if let Err(reason) = check_shape(&terms, limits) {
        return RefinementProof::UnknownBudgetExceeded { reason };
    }
    let mut eg = EGraph::new();
    let cand = eg.add_term(candidate);
    let base = eg.add_term(baseline);
    let goal = eg.add(VowNode::Implies(cand, base));
    let truth = eg.add(VowNode::Const(true));
    let report = eg.saturate_until(limits, |g| g.equivalent(goal, truth));
    if report.status == SaturationStatus::GoalReached {
        return RefinementProof::ProvedByEGraph;
    }
    semantic_check(&terms, limits, |env| {
        !candidate.eval(env) || baseline.eval(env)
    })
}

/// Prove `a <=> b` for every assignment of the atoms.
pub fn prove_equivalent(a: &VowTerm, b: &VowTerm, limits: SaturationLimits) -> EquivalenceProof {
    let terms = [a, b];
    if let Err(reason) = check_shape(&terms, limits) {
        return RefinementProof::UnknownBudgetExceeded { reason };
    }
    let mut eg = EGraph::new();
    let ia = eg.add_term(a);
    let ib = eg.add_term(b);
    let report = eg.saturate_until(limits, |g| g.equivalent(ia, ib));
    if report.status == SaturationStatus::GoalReached {
        return RefinementProof::ProvedByEGraph;
    }
    semantic_check(&terms, limits, |env| a.eval(env) == b.eval(env))
}

/// Atom asserting that a change crosses the named `[[cloister]]`.
pub fn crosses_cloister_atom(name: &str) -> VowTerm {
    VowTerm::atom(format!("crosses_cloister:{name}"))
}

/// Atom asserting that an `apert` window is open for the named `[[cloister]]`.
pub fn apert_atom(name: &str) -> VowTerm {
    VowTerm::atom(format!("apert:{name}"))
}

/// Atom asserting that the named `[[vow]]` verified `clear`.
pub fn vow_clear_atom(id: &str) -> VowTerm {
    VowTerm::atom(format!("vow_clear:{id}"))
}

/// Admission predicate of a `.scry-wards.toml` `[[cloister]]`/`[[vow]]` configuration: a change
/// is admitted iff, for every cloister it crosses, an `apert` window is open (when the cloister
/// is inward) and every vow the cloister names verified clear.
pub fn cloister_admission_term(cfg: &WardsConfig) -> VowTerm {
    let mut clauses = Vec::new();
    for cloister in &cfg.cloisters {
        let mut obligations = Vec::new();
        if cloister.inward_requires_apert {
            obligations.push(apert_atom(&cloister.name));
        }
        obligations.extend(cloister.vows.iter().map(|v| vow_clear_atom(v)));
        if !obligations.is_empty() {
            clauses.push(VowTerm::implies(
                crosses_cloister_atom(&cloister.name),
                VowTerm::all(obligations),
            ));
        }
    }
    VowTerm::all(clauses)
}

/// Admission predicate of a `[[ward]]`/`[[forbidden_pattern]]` configuration: a change is
/// admitted iff it adds none of the forbidden dependency edges and matches none of the
/// forbidden patterns. (`allowed_deps` allow-lists are closed-world and are not projected.)
pub fn ward_admission_term(cfg: &WardConfig) -> VowTerm {
    let mut clauses = Vec::new();
    for ward in &cfg.wards {
        for dep in &ward.forbidden_deps {
            clauses.push(VowTerm::not(VowTerm::atom(format!(
                "forbidden_dep:{}->{dep}",
                ward.crate_name
            ))));
        }
    }
    for pat in &cfg.forbidden_patterns {
        let needle = match &pat.contains {
            Some(s) => s.clone(),
            None => pat.contains_all.join("&"),
        };
        clauses.push(VowTerm::not(VowTerm::atom(format!(
            "forbidden_pattern:{}:{needle}",
            pat.scope
        ))));
    }
    VowTerm::all(clauses)
}
