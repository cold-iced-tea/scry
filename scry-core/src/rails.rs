//! Word-parallel truth rails. Possibility planes never confer authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackedRail64 {
    pub yes: u64,
    pub no: u64,
    pub conflict: u64,
    pub can_p: u64,
    pub can_d: u64,
    pub can_na: u64,
}
pub const TRUE: PackedRail64 = PackedRail64::possibilities(1);
pub const FALSE: PackedRail64 = PackedRail64::possibilities(2);
pub const GAP: PackedRail64 = PackedRail64::possibilities(4);
pub const CONFLICT: PackedRail64 = PackedRail64 {
    conflict: !0,
    ..PackedRail64::possibilities(3)
};
pub const BLOCKER_EXPIRED_LATCHED: PackedRail64 = PackedRail64::possibilities(6);
const fn mask(x: bool) -> u64 {
    if x {
        !0
    } else {
        0
    }
}
impl PackedRail64 {
    pub const fn possibilities(d: u8) -> Self {
        assert!(d > 0 && d < 8);
        Self {
            yes: mask(d == 1),
            no: mask(d == 2),
            conflict: 0,
            can_p: mask(d & 1 != 0),
            can_d: mask(d & 2 != 0),
            can_na: mask(d & 4 != 0),
        }
    }
    pub fn project_k3(self) -> (u64, u64) {
        let invalid = self.conflict | (self.yes & self.no);
        (self.yes & !invalid, self.no & !invalid)
    }
    pub fn leq_knowledge(self, b: Self) -> bool {
        let (x, y) = self.project_k3();
        let (u, v) = b.project_k3();
        x & !u | y & !v == 0
    }
    pub fn and(self, b: Self) -> Self {
        let a = self;
        Self {
            yes: a.yes & b.yes,
            no: a.no | b.no,
            conflict: a.conflict & !b.no | b.conflict & !a.no,
            can_p: a.can_p & b.can_p,
            can_d: a.can_d | b.can_d,
            can_na: a.can_na & (b.can_p | b.can_na) | b.can_na & (a.can_p | a.can_na),
        }
    }
    pub fn or(self, b: Self) -> Self {
        !((!self).and(!b))
    }
    pub fn fuse_peers(self, b: Self) -> Self {
        let y = self.yes | b.yes;
        let n = self.no | b.no;
        let conflict = self.conflict | b.conflict | y & n;
        Self {
            yes: y & !conflict,
            no: n & !conflict,
            conflict,
            can_p: self.can_p | b.can_p,
            can_d: self.can_d | b.can_d,
            can_na: self.can_na | b.can_na,
        }
    }
}
impl std::ops::Not for PackedRail64 {
    type Output = Self;
    fn not(self) -> Self {
        Self {
            yes: self.no,
            no: self.yes,
            can_p: self.can_d,
            can_d: self.can_p,
            ..self
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drive {
    HighZ,
    Weak(bool),
    Forcing(bool),
    MandatoryUninit,
}
pub fn resolve(drivers: &[Drive]) -> PackedRail64 {
    let mut levels = [0u8; 2];
    for &d in drivers {
        let (i, v) = match d {
            Drive::HighZ => continue,
            Drive::MandatoryUninit => return GAP,
            Drive::Weak(v) => (0, v),
            Drive::Forcing(v) => (1, v),
        };
        levels[i] |= if v { 1 } else { 2 };
    }
    match if levels[1] != 0 { levels[1] } else { levels[0] } {
        1 => TRUE,
        2 => FALSE,
        3 => CONFLICT,
        _ => GAP,
    }
}
