//! Finite binomial opinions. One unit of uncertainty is always reserved.
//! WBF and binomial CCF follow van der Heijden, Kopp & Kargl (2018).
use crate::rails::*;
const Q: u128 = 65535;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct OpinionQ16 {
    pub b: u16,
    pub d: u16,
    pub u: u16,
    pub a: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum K3PinState {
    True,
    False,
    EpistemicGap,
    ActiveConflict,
}
impl K3PinState {
    pub fn rail(self) -> PackedRail64 {
        match self {
            Self::True => TRUE,
            Self::False => FALSE,
            Self::EpistemicGap => GAP,
            Self::ActiveConflict => CONFLICT,
        }
    }
}
impl OpinionQ16 {
    pub fn new(b: u16, d: u16, a: u16) -> Option<Self> {
        let u = 65535u16.checked_sub(b)?.checked_sub(d)?;
        (u != 0).then_some(Self { b, d, u, a })
    }
    pub fn read(m: &serde_json::Value) -> Option<Self> {
        let v = m["opinion"].as_array()?;
        let word = |i: usize| u16::try_from(v.get(i)?.as_u64()?).ok();
        let o = Self::new(word(0)?, word(1)?, word(3).unwrap_or(32768))?;
        (word(2)? == o.u).then_some(o)
    }
    pub fn discount(self, trust_q16: u16) -> Self {
        let scale = |x: u16| (x as u32 * trust_q16 as u32 / 65535) as u16;
        Self::new(scale(self.b), scale(self.d), self.a).unwrap()
    }
    pub fn project_credal(self, t: u16, f: u16, clash: u16) -> K3PinState {
        use K3PinState::*;
        if self.b.min(self.d) > clash {
            ActiveConflict
        } else if t as u32 + (f as u32) < 65535
            || t == 0
            || f == 0
            || self.u == 0
            || self.b as u32 + self.d as u32 + self.u as u32 != 65535
        {
            EpistemicGap
        } else if self.b >= t {
            True
        } else if self.d >= f {
            False
        } else {
            EpistemicGap
        }
    }
}
fn empty() -> OpinionQ16 {
    OpinionQ16::new(0, 0, 32768).unwrap()
}
/// W=2 cancels in the ratio. Q24 guard digits allow even a full
/// addressable slice of eight-byte inputs in the u128 accumulators.
pub fn fuse_wbf_batch(opinions: &[OpinionQ16]) -> OpinionQ16 {
    const S: u128 = 1 << 24;
    let (mut r, mut s, mut mass, mut base) = (0u128, 0u128, 0u128, 0u128);
    for &o in opinions {
        let u = o.u as u128;
        if u == 0 || o.b as u128 + o.d as u128 + u != Q {
            return empty();
        }
        let w = Q - u;
        mass += w;
        base += w * o.a as u128;
        r += w * o.b as u128 * S / u;
        s += w * o.d as u128 * S / u;
    }
    if mass == 0 {
        return opinions.first().copied().unwrap_or_else(empty);
    }
    // Divide by the common mass before multiplying by Q.
    let r = (r + mass / 2) / mass;
    let s = (s + mass / 2) / mass;
    let total = r + s + S;
    let round = |x: u128| ((x * Q + total / 2) / total) as u16;
    let b = round(r);
    let d = round(s).min(65534 - b);
    OpinionQ16::new(b, d, (base / mass) as u16).unwrap()
}
/// The singleton intersections of all residuals are zero by construction
/// (each has a zero minimum). Mixed products go to uncertainty. Rescale
/// all four products together to preserve their ratios for long batches.
pub fn fuse_cross_family_ccf(families: &[OpinionQ16]) -> OpinionQ16 {
    let mut inputs: Vec<_> = families.iter().copied().filter(|o| o.u != 65535).collect();
    if inputs.is_empty() {
        return families.first().copied().unwrap_or_else(empty);
    }
    inputs.sort_unstable();
    if inputs
        .iter()
        .any(|o| o.u == 0 || o.b as u128 + o.d as u128 + o.u as u128 != Q)
    {
        return empty();
    }
    let b = inputs[0].b as u128;
    let d = inputs.iter().map(|o| o.d).min().unwrap() as u128;
    let a = (inputs.iter().map(|o| o.a as u128).sum::<u128>() / inputs.len() as u128) as u16;
    const S: u128 = 1 << 72;
    let (mut x, mut y, mut product, mut mixed, mut common) = (0u128, 0u128, S, S, S);
    for o in inputs {
        let u = o.u as u128;
        let r = o.b as u128 - b;
        let s = o.d as u128 - d;
        x = x * u + product * r;
        y = y * u + product * s;
        product *= u;
        mixed *= r + s;
        common = common * u / Q;
        let shift = x
            .max(y)
            .max(product)
            .max(mixed)
            .max(1)
            .ilog2()
            .saturating_sub(72);
        x >>= shift;
        y >>= shift;
        product >>= shift;
        mixed >>= shift;
    }
    let total = x + y + mixed;
    if total == 0 {
        return OpinionQ16::new(b as u16, d as u16, a).unwrap();
    }
    let rem = (Q - b - d).saturating_sub((common * Q / S).max(1));
    OpinionQ16::new(
        (b + rem * x / total) as u16,
        (d + rem * y / total) as u16,
        a,
    )
    .unwrap()
}
impl crate::gate::Pin {
    /// A heuristic never supplies a mandatory Known attestation.
    pub fn opinion_driver(&self, op: OpinionQ16) -> PackedRail64 {
        let Some([t, f, c]) = self.credal_thresholds else {
            return GAP;
        };
        if self.epistemic_floor == crate::gate::Floor::Known {
            return GAP;
        }
        op.project_credal(t, f, c).rail()
    }
}

/// Optional evidence on a trace pin. A bare heuristic cannot attest Known.
pub(crate) fn observed(m: &serde_json::Value) -> Option<K3PinState> {
    if m["conflict"] == true {
        return Some(K3PinState::ActiveConflict);
    }
    m.get("opinion")?;
    let Some(o) = OpinionQ16::read(m) else {
        return Some(K3PinState::EpistemicGap);
    };
    if m["epistemic_floor"] != "Believed" {
        return Some(K3PinState::EpistemicGap);
    }
    let Some([t, f, c]) = serde_json::from_value::<[u16; 3]>(m["credal_thresholds"].clone()).ok()
    else {
        return Some(K3PinState::EpistemicGap);
    };
    Some(o.project_credal(t, f, c))
}
