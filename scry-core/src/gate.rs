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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSelection {
    LastRetainedHole,
    LastRetainedQed,
    LastRetainedNode,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectedRef {
    pub statement: usize,
    pub node_id: String,
    pub role: String,
}
/// Self-described crystallization provenance recorded in `scry-gate/2` artifacts.
///
/// NOTE: `gate_hash` is an unkeyed SHA-256 content commitment that provides
/// integrity (tamper detection) only, NOT authenticity. An untrusted producer
/// can rewrite statements or provenance and recompute `gate_hash`. To verify
/// that a `scry-gate/2` artifact faithfully represents a source trace, run
/// `verify_gate_against_strand` (`scry verify FILE --against TRACE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrystallizeProvenance {
    pub source_trace_digest: String,
    pub target_selection: TargetSelection,
    pub target_node_id: String,
    pub rejected_refs_as_false: Vec<RejectedRef>,
}
/// Versioned ADF gate artifact (`scry-gate/1` or `scry-gate/2`).
///
/// `gate_hash` covers the canonical JSON of the artifact (excluding `gate_hash`)
/// and gives integrity only, not authenticity.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub format: String,
    pub pins: Vec<Pin>,
    pub statements: Vec<Formula>,
    pub target: usize,
    pub tiers: Vec<Tier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CrystallizeProvenance>,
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
            provenance: None,
            gate_hash: String::new(),
        };
        g.validate()?;
        g.gate_hash = g.hash();
        Ok(g)
    }
    pub fn new_v2(
        pins: Vec<Pin>,
        statements: Vec<Formula>,
        target: usize,
        provenance: CrystallizeProvenance,
    ) -> Result<Self, String> {
        let tiers = statements.iter().map(Formula::tier).collect();
        let mut g = Self {
            format: "scry-gate/2".into(),
            pins,
            statements,
            target,
            tiers,
            provenance: Some(provenance),
            gate_hash: String::new(),
        };
        g.validate()?;
        g.gate_hash = g.hash();
        Ok(g)
    }
    fn validate(&self) -> Result<(), String> {
        let n = self.pins.len();
        let format_ok = match self.format.as_str() {
            "scry-gate/1" => self.provenance.is_none(),
            "scry-gate/2" => self.provenance.is_some(),
            _ => false,
        };
        if !format_ok {
            return Err(format!(
                "bad gate header or provenance mismatch for format {:?}",
                self.format
            ));
        }
        if self.target >= self.statements.len() {
            return Err(format!(
                "invalid gate target {} (statements: {})",
                self.target,
                self.statements.len()
            ));
        }
        let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc();
        let mut seen_ids = BTreeSet::new();
        let mut seen_nfc: BTreeMap<String, &str> = BTreeMap::new();
        for p in &self.pins {
            if p.id.is_empty() {
                return Err("empty pin id".into());
            }
            if !seen_ids.insert(p.id.as_str()) {
                return Err(format!("duplicate pin id: {:?}", p.id));
            }
            let norm = nfc.normalize(&p.id).into_owned();
            if let Some(&prev) = seen_nfc.get(&norm) {
                return Err(format!(
                    "pin id collision under NFC normalization: {:?} and {:?}",
                    prev, p.id
                ));
            }
            seen_nfc.insert(norm, p.id.as_str());
        }
        if let Some(prov) = &self.provenance {
            validate_provenance(prov, &self.statements)?;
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
    /// Computes the unkeyed SHA-256 content hash over compact, recursively
    /// key-sorted JSON without `gate_hash`. This provides integrity only, not
    /// authenticity; `scry-gate/1` pin IDs are hashed verbatim so existing v1
    /// artifacts remain readable and hash-stable.
    fn hash(&self) -> String {
        let mut v = serde_json::to_value(self).unwrap();
        v.as_object_mut().unwrap().remove("gate_hash");
        canonical_json_hash(&v)
    }
    /// Parses and validates a `scry-gate/1` or `scry-gate/2` artifact.
    ///
    /// Note: checking `gate_hash` verifies integrity only, not authenticity.
    /// Use [`verify_gate_against_strand`] (`scry verify FILE --against TRACE`)
    /// to verify that a `scry-gate/2` file matches a source trace.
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
    /// Evaluates the gate across 64 parallel worlds using two-phase monotone
    /// fixed-point iteration:
    /// 1. Truth `(yes, no)` starts at `GAP` (`0, 0`) and is strictly monotone
    ///    in the K3 knowledge order (`GAP < TRUE`, `GAP < FALSE`), independent
    ///    of `conflict`. Each of the `m = statements.len()` statements settles
    ///    at most once per lane, so `m` rounds suffice and the `(m + 1)`-th
    ///    pass confirms quiescence.
    /// 2. With `(yes, no)` fixed, `conflict` starts at `0` and is strictly
    ///    monotone on `{0 < 1}^m` per lane, so `m` rounds suffice.
    ///
    /// Fails closed with `Err` if either phase still changes on the final pass.
    pub fn evaluate(&self, pins: &[PackedRail64]) -> Result<PackedRail64, String> {
        self.evaluate_bounded(pins, self.statements.len())
    }
    pub(crate) fn evaluate_bounded(
        &self,
        pins: &[PackedRail64],
        max_rounds: usize,
    ) -> Result<PackedRail64, String> {
        let n = self.pins.len();
        if pins.len() != n {
            return Err(format!("expected {n} pins, got {}", pins.len()));
        }
        let mut v = pins.to_vec();
        v.resize(n + self.statements.len(), GAP);
        // Phase 1: settle (yes, no) monotonically from GAP. D7 hints need not
        // stabilize on recurrences.
        let mut converged = false;
        for _ in 0..=max_rounds {
            let mut changed = false;
            for (i, f) in self.statements.iter().enumerate() {
                let mut a = f.eval(&v, &[]);
                a.conflict = 0;
                let old = v[n + i];
                changed |= (a.yes, a.no) != (old.yes, old.no);
                v[n + i] = a;
            }
            if !changed {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err(format!(
                "gate evaluation did not converge within {max_rounds} rounds"
            ));
        }
        // Phase 2: with (yes, no) fixed, propagate conflict monotonically from 0.
        if pins.iter().any(|p| p.conflict != 0) {
            let mut conflict_converged = false;
            for _ in 0..=max_rounds {
                let mut changed = false;
                for (i, f) in self.statements.iter().enumerate() {
                    let a = f.eval(&v, &[]);
                    let old = v[n + i];
                    changed |= a.conflict != old.conflict;
                    v[n + i] = a;
                }
                if !changed {
                    conflict_converged = true;
                    break;
                }
            }
            if !conflict_converged {
                return Err(format!(
                    "gate conflict propagation did not converge within {max_rounds} rounds"
                ));
            }
        }
        Ok(v[n + self.target])
    }
    /// Scalar consensus (Boolean-completion supervaluation) on broadcast inputs.
    /// Each formula's supervaluation operator is monotone in the K3 knowledge
    /// order, so each of the `m = statements.len()` statements can transition
    /// from `GAP` to `TRUE`/`FALSE` at most once; `m` rounds suffice and the
    /// `(m + 1)`-th pass confirms quiescence. Fails closed with `Err` if the
    /// final pass still changes.
    pub fn consensus(&self, pins: &[PackedRail64]) -> Result<PackedRail64, String> {
        self.consensus_bounded(pins, self.statements.len())
    }
    pub(crate) fn consensus_bounded(
        &self,
        pins: &[PackedRail64],
        max_rounds: usize,
    ) -> Result<PackedRail64, String> {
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
        let mut converged = false;
        for _ in 0..=max_rounds {
            let mut change = false;
            for (i, f) in self.statements.iter().enumerate() {
                let a = f.gamma(&v, &b[i])?;
                change |= a.project_k3() != v[n + i].project_k3();
                v[n + i] = a;
            }
            if !change {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err(format!(
                "gate consensus did not converge within {max_rounds} rounds"
            ));
        }
        Ok(v[n + self.target])
    }
}
const VALIDATION_EXHAUSTIVE_PIN_LIMIT: usize = 8;

fn outcome_name(yes: bool, no: bool) -> &'static str {
    if yes {
        "permit"
    } else if no {
        "deny"
    } else {
        "epistemic_gap"
    }
}

fn format_witness(pins: &[Pin], states: &[u8]) -> String {
    pins.iter()
        .zip(states)
        .map(|(p, &s)| {
            let v = match s {
                0 => "false",
                2 => "true",
                _ => "gap",
            };
            format!("{}={v}", p.id)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn validate_gate_against_circuit_exhaustive(
    g: &Gate,
    c: &Circuit,
    pin_targets: &[Target],
    target_node_id: usize,
) -> Result<(), String> {
    let n = g.pins.len();
    let total = 3usize
        .checked_pow(n as u32)
        .ok_or("pin count overflow during exhaustive translation validation")?;
    let fixes: Vec<Resolution> = pin_targets
        .iter()
        .filter_map(|&t| match t {
            Target::Node(i) if c.pins[i] => Some(Resolution::Pin(i)),
            _ => None,
        })
        .collect();
    let mut base = 0usize;
    while base < total {
        let chunk = (total - base).min(64);
        let valid_lanes = if chunk == 64 {
            u64::MAX
        } else {
            (1u64 << chunk) - 1
        };
        let mut gate_pins = vec![
            PackedRail64 {
                yes: 0,
                no: 0,
                conflict: 0,
                can_p: 0,
                can_d: 0,
                can_na: 0,
            };
            n
        ];
        let mut f_masks = vec![0u64; n];
        let mut u_masks = vec![0u64; n];
        for lane in 0..chunk {
            let bit = 1u64 << lane;
            let mut w = base + lane;
            for k in 0..n {
                let s = (w % 3) as u8;
                w /= 3;
                match s {
                    0 => {
                        gate_pins[k].no |= bit;
                        gate_pins[k].can_d |= bit;
                        f_masks[k] |= bit;
                    }
                    2 => {
                        gate_pins[k].yes |= bit;
                        gate_pins[k].can_p |= bit;
                    }
                    _ => {
                        gate_pins[k].can_na |= bit;
                        u_masks[k] |= bit;
                    }
                }
            }
        }
        let gate_out = g.evaluate(&gate_pins)?;
        let injections: Vec<(Target, u64, u64)> = pin_targets
            .iter()
            .enumerate()
            .filter(|&(k, _)| f_masks[k] != 0 || u_masks[k] != 0)
            .map(|(k, &t)| (t, f_masks[k], u_masks[k]))
            .collect();
        let circuit_out = c.solve(&injections, &fixes)[target_node_id];
        let diff = ((gate_out.yes ^ circuit_out.yes) | (gate_out.no ^ circuit_out.no)) & valid_lanes;
        if diff != 0 {
            let lane = diff.trailing_zeros() as usize;
            let mut w = base + lane;
            let mut states = Vec::with_capacity(n);
            for _ in 0..n {
                states.push((w % 3) as u8);
                w /= 3;
            }
            let bit = 1u64 << lane;
            let g_label = outcome_name(gate_out.yes & bit != 0, gate_out.no & bit != 0);
            let c_label = outcome_name(circuit_out.yes & bit != 0, circuit_out.no & bit != 0);
            return Err(format!(
                "crystallize translation validation failed at witness world {{{}}}: gate={g_label}, strand={c_label}",
                format_witness(&g.pins, &states)
            ));
        }
        base += chunk;
    }
    Ok(())
}

fn circuit_solve_dd(
    d: &mut DdArena,
    c: &Circuit,
    pin_targets: &[Target],
    pin_pairs: &[(Id, Id)],
) -> Result<Vec<(Id, Id)>, String> {
    let num_nodes = c.pins.len();
    let mut node_drivers = vec![Vec::<(Id, Id)>::new(); num_nodes];
    let mut fixed_pins = BTreeSet::new();
    for (&t, &pair) in pin_targets.iter().zip(pin_pairs) {
        match t {
            Target::Node(i) => {
                if c.pins[i] {
                    fixed_pins.insert(i);
                }
                node_drivers[i].push(pair);
            }
            Target::Outpost(o) => {
                for &i in &c.tethers[o] {
                    node_drivers[i].push(pair);
                }
            }
        }
    }
    let adj: Vec<Vec<usize>> = (0..num_nodes)
        .map(|i| {
            c.supports[i]
                .iter()
                .chain(&c.attacks[i])
                .chain(&c.voters[i])
                .copied()
                .collect()
        })
        .collect();
    let (comp, k) = crate::graph_math::components(&adj);
    let mut groups = vec![vec![]; k];
    for (i, x) in comp.into_iter().enumerate() {
        groups[x].push(i);
    }
    let mut state = vec![(0u32, 0u32); num_nodes];
    for group in groups {
        let mut converged = false;
        for _ in 0..=2 * group.len() {
            let mut changed = false;
            for &i in &group {
                let next = if c.absent[i] {
                    (0, 1)
                } else {
                    let mut yes = if c.pins[i] && !fixed_pins.contains(&i) {
                        0
                    } else {
                        1
                    };
                    let mut no = 0;
                    for &(py, pn) in &node_drivers[i] {
                        yes = d.and(yes, py);
                        no = d.or(no, pn);
                    }
                    for &j in &c.supports[i] {
                        yes = d.and(yes, state[j].0);
                        no = d.or(no, state[j].1);
                    }
                    for &j in &c.attacks[i] {
                        yes = d.and(yes, state[j].1);
                        no = d.or(no, state[j].0);
                    }
                    if !c.voters[i].is_empty() {
                        let mut decided = 1;
                        let mut winner = 0;
                        for &j in &c.voters[i] {
                            let dj = d.or(state[j].0, state[j].1);
                            decided = d.and(decided, dj);
                            winner = d.or(winner, state[j].0);
                        }
                        let yes_v = d.and(decided, winner);
                        let not_winner = d.not(winner);
                        let no_v = d.and(decided, not_winner);
                        yes = d.and(yes, yes_v);
                        no = d.or(no, no_v);
                    }
                    let not_no = d.not(no);
                    (d.and(yes, not_no), no)
                };
                changed |= state[i] != next;
                state[i] = next;
            }
            d.check()?;
            if !changed {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err("strand circuit DD evaluation did not converge".into());
        }
    }
    Ok(state)
}

pub(crate) fn validate_gate_against_circuit_dd(
    g: &Gate,
    c: &Circuit,
    pin_targets: &[Target],
    target_node_id: usize,
) -> Result<(), String> {
    let mut d = DdArena::default();
    let order = g.order();
    let mut pin_pos = Vec::with_capacity(g.pins.len());
    let mut gate_inputs = Vec::with_capacity(g.pins.len());
    let mut pin_pairs = Vec::with_capacity(g.pins.len());
    let mut valid = 1u32;
    for p in &g.pins {
        let pos = order
            .iter()
            .position(|s| s == &p.id)
            .ok_or("missing pin")?;
        pin_pos.push(pos);
        let y = d.var(2 * pos);
        let n = d.var(2 * pos + 1);
        let both = d.and(y, n);
        let ok = d.not(both);
        valid = d.and(valid, ok);
        gate_inputs.push([y, n, 0]);
        pin_pairs.push((y, n));
    }
    let [gy, gn, _] = g.solve_dd(&mut d, gate_inputs)?[g.pins.len() + g.target];
    let (cy, cn) = circuit_solve_dd(&mut d, c, pin_targets, &pin_pairs)?[target_node_id];
    let xor = |d: &mut DdArena, a: Id, b: Id| {
        let nb = d.not(b);
        let na = d.not(a);
        let l = d.and(a, nb);
        let r = d.and(na, b);
        d.or(l, r)
    };
    let diff_y = xor(&mut d, gy, cy);
    let diff_n = xor(&mut d, gn, cn);
    let diff = d.or(diff_y, diff_n);
    let mismatch = d.and(valid, diff);
    d.check()?;
    if mismatch != 0 {
        let assign: BTreeMap<u32, bool> = d
            .witness(mismatch)
            .ok_or("missing witness for non-zero mismatch BDD")?
            .into_iter()
            .collect();
        let mut states = Vec::with_capacity(g.pins.len());
        let mut rails = Vec::with_capacity(g.pins.len());
        let mut injections = Vec::new();
        let fixes: Vec<Resolution> = pin_targets
            .iter()
            .filter_map(|&t| match t {
                Target::Node(i) if c.pins[i] => Some(Resolution::Pin(i)),
                _ => None,
            })
            .collect();
        for (k, &pos) in pin_pos.iter().enumerate() {
            let yv = assign.get(&(2 * pos as u32)).copied().unwrap_or(false);
            let nv = assign.get(&(2 * pos as u32 + 1)).copied().unwrap_or(false);
            let s = match (yv, nv) {
                (true, false) => {
                    rails.push(TRUE);
                    2
                }
                (false, true) => {
                    rails.push(FALSE);
                    injections.push((pin_targets[k], 1, 0));
                    0
                }
                _ => {
                    rails.push(GAP);
                    injections.push((pin_targets[k], 0, 1));
                    1
                }
            };
            states.push(s);
        }
        let gate_out = g.evaluate(&rails)?;
        let circuit_out = c.solve(&injections, &fixes)[target_node_id];
        let g_label = outcome_name(gate_out.yes & 1 != 0, gate_out.no & 1 != 0);
        let c_label = outcome_name(circuit_out.yes & 1 != 0, circuit_out.no & 1 != 0);
        return Err(format!(
            "crystallize translation validation failed at witness world {{{}}}: gate={g_label}, strand={c_label}",
            format_witness(&g.pins, &states)
        ));
    }
    Ok(())
}

/// Validates that `g` matches `c` at `target_node_id` across all ternary
/// worlds (exhaustively for `<= 8` pins, via decision diagrams above 8 pins).
///
/// Scope: compares only the yes/no rails (permit, deny, and epistemic gap),
/// NOT the `active_conflict` lane, because `diagnostics::Circuit` has no
/// conflict lane and conflict pins come solely from `pin_meta`.
pub(crate) fn validate_gate_against_circuit(
    g: &Gate,
    c: &Circuit,
    pin_targets: &[Target],
    target_node_id: usize,
) -> Result<(), String> {
    if g.pins.len() <= VALIDATION_EXHAUSTIVE_PIN_LIMIT {
        validate_gate_against_circuit_exhaustive(g, c, pin_targets, target_node_id)
    } else {
        validate_gate_against_circuit_dd(g, c, pin_targets, target_node_id)
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn count_const_false(f: &Formula) -> usize {
    match f {
        Const(false) => 1,
        Const(true) | Var(_) => 0,
        Not(x) => count_const_false(x),
        And(xs) | Or(xs) => xs.iter().map(count_const_false).sum(),
    }
}

fn is_voter_false_guard(f: &Formula) -> bool {
    matches!(
        f,
        Or(ys) if ys.len() == 2
            && matches!(ys[0], Const(false))
            && matches!(&ys[1], Not(inner) if matches!(inner.as_ref(), Const(false)))
    )
}

fn validate_provenance(prov: &CrystallizeProvenance, statements: &[Formula]) -> Result<(), String> {
    if !is_sha256_hex(&prov.source_trace_digest) {
        return Err(
            "invalid gate provenance: source_trace_digest must be 64 lowercase hex chars".into(),
        );
    }
    if prov.target_node_id.is_empty() {
        return Err("invalid gate provenance: empty target_node_id".into());
    }
    let mut per_stmt = vec![[0usize; 3]; statements.len()];
    for r in &prov.rejected_refs_as_false {
        if r.statement >= statements.len() || r.node_id.is_empty() {
            return Err("invalid gate provenance: out-of-range statement or empty node_id".into());
        }
        let role_idx = match r.role.as_str() {
            "support" => 0,
            "attack" => 1,
            "voter" => 2,
            _ => return Err(format!("invalid gate provenance: unknown role {:?}", r.role)),
        };
        per_stmt[r.statement][role_idx] += 1;
    }
    for (stmt_idx, (stmt, &[prov_sup, prov_att, prov_vot])) in
        statements.iter().zip(&per_stmt).enumerate()
    {
        match stmt {
            Const(false) => {
                // Top-level Const(false) represents an absent node, not a rejected ref.
                if prov_sup != 0 || prov_att != 0 || prov_vot != 0 {
                    return Err(format!(
                        "invalid gate provenance: statement {stmt_idx} is absent Const(false) but lists rejected_refs_as_false"
                    ));
                }
            }
            And(xs) => {
                let mut sup_false = 0usize;
                let mut att_false = 0usize;
                let mut vot_guard_false = 0usize;
                let mut vot_disj_false = 0usize;
                for x in xs {
                    match x {
                        Const(false) => sup_false += 1,
                        Not(inner) if matches!(inner.as_ref(), Const(false)) => att_false += 1,
                        Or(_) if is_voter_false_guard(x) => vot_guard_false += 1,
                        Or(ys) => {
                            vot_disj_false += ys
                                .iter()
                                .filter(|e| matches!(e, Const(false)))
                                .count();
                        }
                        _ => {}
                    }
                }
                let accounted = sup_false + att_false + 2 * vot_guard_false + vot_disj_false;
                let total = count_const_false(stmt);
                if total != accounted
                    || vot_guard_false != vot_disj_false
                    || prov_sup != sup_false
                    || prov_att != att_false
                    || prov_vot != vot_disj_false
                {
                    return Err(format!(
                        "invalid gate provenance: statement {stmt_idx} Const(false) count mismatch (provenance: support={prov_sup}, attack={prov_att}, voter={prov_vot}; statement: support={sup_false}, attack={att_false}, voter_guard={vot_guard_false}, voter_disj={vot_disj_false}, total={total})"
                    ));
                }
            }
            _ => {
                if prov_sup != 0 || prov_att != 0 || prov_vot != 0 || count_const_false(stmt) != 0 {
                    return Err(format!(
                        "invalid gate provenance: statement {stmt_idx} Const(false) does not match rejected_refs_as_false"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Computes the canonical SHA-256 hex digest of a JSON value (recursively
/// key-sorted, compact UTF-8 JSON).
pub fn canonical_json_hash(v: &serde_json::Value) -> String {
    let mut c = v.clone();
    c.sort_all_objects();
    sha256(&serde_json::to_vec(&c).unwrap())
}

/// Computes the canonical source-trace digest for a `ProofStrand`.
///
/// For traces loaded via `parse_scry_trace_json`, returns the canonical SHA-256
/// digest of the source JSON document. Otherwise hashes a canonical JSON
/// projection of the strand's semantic structure.
pub fn source_trace_digest(p: &ProofStrand) -> String {
    if let Some(d) = &p.identity.source_trace_digest {
        return d.clone();
    }
    let nodes: Vec<_> = p
        .nodes
        .iter()
        .map(|n| {
            serde_json::json!({
                "id": p.identity.nodes.get(n.id).cloned().unwrap_or_else(|| n.id.to_string()),
                "kind": format!("{:?}", n.kind),
                "goal_state": n.goal_state,
                "dead_end": n.dead_end,
                "open_hole": n.open_hole,
            })
        })
        .collect();
    let outposts: Vec<_> = p
        .outposts
        .iter()
        .map(|o| {
            serde_json::json!({
                "id": p.identity.outposts.get(o.id).cloned().unwrap_or_else(|| format!("o{}", o.id)),
                "name": o.name,
                "library": o.library,
            })
        })
        .collect();
    let tethers: Vec<_> = p
        .tethers
        .iter()
        .map(|t| serde_json::json!([t.node_id, t.outpost_id, t.dead_end]))
        .collect();
    let links: Vec<_> = p
        .links
        .iter()
        .map(|l| serde_json::json!([l.from, l.to, format!("{:?}", l.style)]))
        .collect();
    let pin_meta: BTreeMap<String, &serde_json::Value> = p
        .identity
        .pin_meta
        .iter()
        .map(|(t, v)| (format!("{t:?}"), v))
        .collect();
    let doc = serde_json::json!({
        "nodes": nodes,
        "outposts": outposts,
        "tethers": tethers,
        "links": links,
        "rejected": p.identity.rejected,
        "pin_meta": pin_meta,
    });
    canonical_json_hash(&doc)
}

fn crystallize_strand_with_circuit(
    p: &ProofStrand,
) -> Result<(Gate, Circuit, Vec<Target>, usize), String> {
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
    let mut pin_targets = vec![];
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
        pin_targets.push(t);
        Var(i)
    };
    for (o, ns) in c.tethers.iter().enumerate() {
        if ns.iter().any(|i| !rejected.contains(i)) {
            let v = add(
                Target::Outpost(o),
                format!(
                    "outpost:{}",
                    p.identity
                        .outposts
                        .get(o)
                        .cloned()
                        .unwrap_or_else(|| format!("o{o}"))
                ),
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
    let target_selection = if target.open_hole {
        TargetSelection::LastRetainedHole
    } else if target.kind == crate::NodeKind::Qed {
        TargetSelection::LastRetainedQed
    } else {
        TargetSelection::LastRetainedNode
    };
    let target_node_id = p
        .identity
        .nodes
        .get(target.id)
        .cloned()
        .unwrap_or_else(|| target.id.to_string());
    let mut rejected_refs_as_false = Vec::new();
    let pin_count = pins.len();
    let mut var = |stmt_idx: usize, j: &usize, role: &str| -> Formula {
        if let Some(&idx) = map.get(j) {
            Var(pin_count + idx)
        } else {
            rejected_refs_as_false.push(RejectedRef {
                statement: stmt_idx,
                node_id: p
                    .identity
                    .nodes
                    .get(*j)
                    .cloned()
                    .unwrap_or_else(|| j.to_string()),
                role: role.into(),
            });
            Const(false)
        }
    };
    let mut formulas = vec![];
    for &i in map.keys() {
        let stmt_idx = formulas.len();
        if c.absent[i] {
            formulas.push(Const(false));
            continue;
        }
        let mut xs = std::mem::take(&mut inputs[i]);
        for j in &c.supports[i] {
            xs.push(var(stmt_idx, j, "support"));
        }
        for j in &c.attacks[i] {
            xs.push(Not(Box::new(var(stmt_idx, j, "attack"))));
        }
        if !c.voters[i].is_empty() {
            let voters: Vec<_> = c.voters[i]
                .iter()
                .map(|j| var(stmt_idx, j, "voter"))
                .collect();
            for v in &voters {
                xs.push(Or(vec![v.clone(), Not(Box::new(v.clone()))]))
            }
            xs.push(Or(voters));
        }
        formulas.push(And(xs));
    }
    let provenance = CrystallizeProvenance {
        source_trace_digest: source_trace_digest(p),
        target_selection,
        target_node_id,
        rejected_refs_as_false,
    };
    let g = Gate::new_v2(pins, formulas, map[&target.id], provenance)?;
    validate_gate_against_circuit(&g, &c, &pin_targets, target.id)?;
    Ok((g, c, pin_targets, target.id))
}

pub fn crystallize_strand_to_gate(p: &ProofStrand) -> Result<Gate, String> {
    Ok(crystallize_strand_with_circuit(p)?.0)
}

/// Verifies a `scry-gate/2` artifact against its source `ProofStrand`.
///
/// Re-crystallizes the trace, checks the canonical source-trace digest, reruns
/// `validate_gate_against_circuit` on the supplied gate, and fails if the gate
/// differs from the re-crystallized artifact (including v2->v1 downgrades,
/// statement edits, pin metadata changes, or rewritten provenance).
pub fn verify_gate_against_strand(g: &Gate, p: &ProofStrand) -> Result<(), String> {
    if g.format != "scry-gate/2" {
        return Err(format!(
            "cannot verify {:?} gate against trace: expected \"scry-gate/2\"",
            g.format
        ));
    }
    let got_prov = g
        .provenance
        .as_ref()
        .ok_or("gate is missing crystallization provenance")?;
    let (expected, circuit, pin_targets, target_node_id) = crystallize_strand_with_circuit(p)?;
    let expected_prov = expected
        .provenance
        .as_ref()
        .ok_or("re-crystallized gate missing provenance")?;
    if got_prov.source_trace_digest != expected_prov.source_trace_digest {
        return Err(format!(
            "source trace digest mismatch: gate has {}, trace has {}",
            got_prov.source_trace_digest, expected_prov.source_trace_digest
        ));
    }
    if g.pins.len() != expected.pins.len()
        || g.pins
            .iter()
            .zip(&expected.pins)
            .any(|(a, b)| a.id != b.id)
    {
        return Err("gate pins differ from re-crystallized trace".into());
    }
    validate_gate_against_circuit(g, &circuit, &pin_targets, target_node_id)?;
    if got_prov != expected_prov {
        return Err("gate provenance differs from re-crystallized trace".into());
    }
    if g.gate_hash != expected.gate_hash {
        return Err(format!(
            "gate differs from re-crystallized trace (gate_hash {}, expected {})",
            g.gate_hash, expected.gate_hash
        ));
    }
    Ok(())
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
    /// Solves the gate symbolically by SCC using two-phase monotone fixed-point
    /// iteration. Within an SCC of size `k`, all worlds advance pointwise in
    /// parallel:
    /// 1. Truth `(yes, no)` is monotone in the Belnap information lattice
    ///    `(0,0) < {(1,0), (0,1)} < (1,1)` of height 2 per statement (the
    ///    unrestricted BDD domain includes don't-care `(1,1)` assignments),
    ///    so at most `2 * k` rounds suffice and pass `2 * k + 1` confirms quiescence.
    /// 2. With `(yes, no)` fixed, `conflict` is monotone on `{0 < 1}^k` of
    ///    height 1 per statement, so at most `k` rounds suffice.
    ///
    /// Fails closed with `Err` if either phase still changes on the final pass.
    fn solve_dd(&self, d: &mut DdArena, v: Vec<Sym>) -> Result<Vec<Sym>, String> {
        self.solve_dd_bounded(d, v, None)
    }
    pub(crate) fn solve_dd_bounded(
        &self,
        d: &mut DdArena,
        mut v: Vec<Sym>,
        max_rounds: Option<usize>,
    ) -> Result<Vec<Sym>, String> {
        let n = v.len();
        v.resize(n + self.statements.len(), [0; 3]);
        for group in self.groups() {
            let truth_bound = max_rounds.unwrap_or(2 * group.len());
            let mut converged = false;
            for _ in 0..=truth_bound {
                let mut changed = false;
                for &i in &group {
                    let [y, no, _] = self.statements[i].symbolic(d, &v);
                    changed |= (v[n + i][0], v[n + i][1]) != (y, no);
                    v[n + i] = [y, no, 0];
                }
                d.check()?;
                if !changed {
                    converged = true;
                    break;
                }
            }
            if !converged {
                return Err(format!(
                    "symbolic gate evaluation did not converge within {truth_bound} rounds"
                ));
            }
            if v.iter().any(|s| s[2] != 0) {
                let conflict_bound = max_rounds.unwrap_or(group.len());
                let mut conflict_converged = false;
                for _ in 0..=conflict_bound {
                    let mut changed = false;
                    for &i in &group {
                        let next = self.statements[i].symbolic(d, &v);
                        changed |= v[n + i][2] != next[2];
                        v[n + i][2] = next[2];
                    }
                    d.check()?;
                    if !changed {
                        conflict_converged = true;
                        break;
                    }
                }
                if !conflict_converged {
                    return Err(format!(
                        "symbolic conflict propagation did not converge within {conflict_bound} rounds"
                    ));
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
        if self.evaluate(&vec![TRUE; self.pins.len()])?.yes == 0 {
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
        provenance: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn reverse_chain_gate(len: usize, conflict: bool) -> Gate {
        let mut pin = Pin::new("p0".into());
        pin.conflict = conflict;
        let mut stmts = Vec::with_capacity(len);
        for i in 0..len {
            if i + 1 < len {
                stmts.push(Var(1 + i + 1));
            } else {
                stmts.push(Var(0));
            }
        }
        Gate::new(vec![pin], stmts, 0).unwrap()
    }

    #[test]
    fn fail_closed_on_non_convergence_evaluate() {
        let g = reverse_chain_gate(4, false);
        // Propagating TRUE through 4 statements in reverse order requires 4 rounds.
        assert!(g.evaluate_bounded(&[TRUE], 3).is_err());
        assert_eq!(g.evaluate_bounded(&[TRUE], 4).unwrap().yes, !0);

        // Phase 2 (conflict propagation) also fails closed when bound is too tight.
        let gc = reverse_chain_gate(4, true);
        assert!(gc.evaluate_bounded(&[CONFLICT], 3).is_err());
        assert_eq!(gc.evaluate_bounded(&[CONFLICT], 4).unwrap().conflict, !0);
    }

    #[test]
    fn fail_closed_on_non_convergence_solve_dd() {
        // Single 4-statement SCC: s0 = Or(s1, p0), s1 = s2, s2 = s3, s3 = s0.
        // Settling all 4 statements in reverse order takes 4 rounds.
        let mut pin = Pin::new("p0".into());
        pin.conflict = true;
        let g = Gate::new(
            vec![pin],
            vec![
                Or(vec![Var(2), Var(0)]),
                Var(3),
                Var(4),
                Var(1),
            ],
            2,
        )
        .unwrap();
        let make_inputs = |d: &mut DdArena, with_conflict: bool| {
            let y = d.var(0);
            let n = d.var(1);
            let c = if with_conflict {
                let both = d.or(y, n);
                d.not(both)
            } else {
                0
            };
            vec![[y, n, c]]
        };

        let mut d = DdArena::default();
        let v = make_inputs(&mut d, false);
        assert!(g.solve_dd_bounded(&mut d, v, Some(2)).is_err());

        let mut d = DdArena::default();
        let v = make_inputs(&mut d, false);
        assert!(g.solve_dd_bounded(&mut d, v, None).is_ok());

        // Conflict phase in DD also fails closed when bound is too tight:
        // Use a 4-statement SCC where (yes, no) stays GAP (converges in 0 rounds)
        // while conflict takes 4 rounds to propagate from s3 -> s2 -> s1 -> s0.
        let mut p = Pin::new("p0".into());
        p.conflict = true;
        let gc = Gate::new(
            vec![p],
            vec![
                Or(vec![Var(2), And(vec![Var(0), Const(false)])]),
                Var(3),
                Var(4),
                Or(vec![Var(1), Var(0)]),
            ],
            0,
        )
        .unwrap();
        let mut d = DdArena::default();
        let v = vec![[0, 0, d.var(0)]];
        assert!(gc.solve_dd_bounded(&mut d, v, Some(2)).is_err());
        let mut d = DdArena::default();
        let v = vec![[0, 0, d.var(0)]];
        assert!(gc.solve_dd_bounded(&mut d, v, None).is_ok());
    }

    #[test]
    fn fail_closed_on_non_convergence_consensus() {
        let g = reverse_chain_gate(4, false);
        assert!(g.consensus_bounded(&[TRUE], 3).is_err());
        assert_eq!(g.consensus_bounded(&[TRUE], 4).unwrap().yes, !0);
    }

    #[test]
    fn translation_validation_catches_mismatch_exhaustive_and_dd() {
        // Exhaustive path (<= 8 pins):
        let p = crate::parse_scry_trace_json(
            "small",
            r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b"},{"id":"g","kind":"Qed"}],"links":[{"from":"a","to":"g"},{"from":"b","to":"g","style":"opposes"}]}"#,
        )
        .unwrap();
        let mut g = crystallize_strand_to_gate(&p).unwrap();
        let mut structure = p.clone();
        structure.identity.pin_meta.clear();
        let c = Circuit::new(&structure);
        let pin_targets = vec![Target::Node(0), Target::Node(1)];
        assert!(validate_gate_against_circuit_exhaustive(&g, &c, &pin_targets, 2).is_ok());

        // Corrupt the target formula: flip it to Const(true).
        g.statements[g.target] = Const(true);
        let err = validate_gate_against_circuit_exhaustive(&g, &c, &pin_targets, 2).unwrap_err();
        assert!(
            err.contains("witness world {") && err.contains("gate=permit"),
            "unexpected error: {err}"
        );

        // Symbolic DD path (> 8 pins, 10 pins):
        let nodes: Vec<String> = (0..10)
            .map(|i| format!(r#"{{"id":"p{i}"}}"#))
            .chain(std::iter::once(r#"{"id":"g","kind":"Qed"}"#.into()))
            .collect();
        let links: Vec<String> = (0..10)
            .map(|i| format!(r#"{{"from":"p{i}","to":"g"}}"#))
            .collect();
        let raw = format!(
            r#"{{"format":"scry-trace/1","nodes":[{}],"links":[{}]}}"#,
            nodes.join(","),
            links.join(",")
        );
        let p10 = crate::parse_scry_trace_json("ten", &raw).unwrap();
        let mut g10 = crystallize_strand_to_gate(&p10).unwrap();
        assert_eq!(g10.pins.len(), 10);
        let mut s10 = p10.clone();
        s10.identity.pin_meta.clear();
        let c10 = Circuit::new(&s10);
        let pt10: Vec<Target> = (0..10).map(Target::Node).collect();
        assert!(validate_gate_against_circuit_dd(&g10, &c10, &pt10, 10).is_ok());

        // Corrupt target formula to Const(false).
        g10.statements[g10.target] = Const(false);
        let err = validate_gate_against_circuit_dd(&g10, &c10, &pt10, 10).unwrap_err();
        assert!(
            err.contains("witness world {")
                && err.contains("gate=deny")
                && !err.contains("strand=deny"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn crystallize_refuses_inconsistent_rejected_strand() {
        // Construct a ProofStrand where node 0 is listed in identity.rejected
        // yet is NOT marked dead_end, so Circuit::solve treats node 0 as TRUE
        // while crystallize lowers references to node 0 to Const(false).
        // Translation validation must catch the mismatch and refuse to emit.
        let mut p = crate::parse_scry_trace_json(
            "inconsistent",
            r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"b","kind":"Qed"}],"links":[{"from":"a","to":"b"}]}"#,
        )
        .unwrap();
        p.identity.rejected.push(0);
        let err = crystallize_strand_to_gate(&p).unwrap_err();
        assert!(
            err.contains("witness world {") && err.contains("gate=deny") && err.contains("strand=permit"),
            "unexpected error: {err}"
        );
    }
}
