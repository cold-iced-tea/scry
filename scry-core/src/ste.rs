//! Ternary symbolic trajectory exploration, with a bounded frontier.
use crate::{dd_arena::DdArena, gate::Gate, rails::*};
use std::collections::VecDeque;
#[derive(Debug)]
pub struct Report {
    pub counts: [u128; 4],
    pub sweeps: usize,
    pub symbolic: bool,
}
pub fn verify(g: &Gate, cap: usize) -> Result<Report, String> {
    run(g, cap, false)
}
pub fn boolean(g: &Gate, cap: usize) -> Result<Report, String> {
    run(g, cap, true)
}
fn run(g: &Gate, cap: usize, binary: bool) -> Result<Report, String> {
    let radix = if binary { 2u128 } else { 3 };
    let n = g.pins.len();
    if n > 80 {
        return Err("too many ternary pins".into());
    }
    let mut r = Report {
        counts: [0; 4],
        sweeps: 0,
        symbolic: false,
    };
    if cap > 0 {
        let root_pins: Vec<_> = g
            .pins
            .iter()
            .map(|p| if !binary && p.conflict { CONFLICT } else { GAP })
            .collect();
        let root = g.evaluate(&root_pins)?;
        r.sweeps = 1;
        if root.yes != 0 || root.no != 0 {
            r.counts[usize::from(root.no != 0)] = radix.pow(n as u32);
            return Ok(r);
        }
    }
    let fan = g.fanout();
    let mut order: Vec<_> = (0..n).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(fan[i]));
    let mut queue = VecDeque::from([Vec::<u8>::new()]);
    while !queue.is_empty() {
        if r.sweeps >= cap {
            let mut d = DdArena::default();
            let outputs = g.outputs(&mut d, &g.order())?;
            for (i, x) in outputs.into_iter().enumerate() {
                let mut constrained = x;
                if binary {
                    for j in 0..n {
                        let y = d.var(2 * j);
                        let f = d.var(2 * j + 1);
                        let decided = d.or(y, f);
                        constrained = d.and(constrained, decided)
                    }
                }
                r.counts[i] = d.count(constrained, n)?
            }
            r.symbolic = true;
            return Ok(r);
        }
        let mut children = vec![];
        for p in queue.drain(..queue.len().min(if binary { 32 } else { 21 })) {
            if p.len() == n || fan[order[p.len()]] == 0 {
                children.push(p);
                continue;
            }
            for k in 0..3 {
                if binary && k == 1 {
                    continue;
                }
                let mut child = p.clone();
                child.push(k);
                children.push(child)
            }
        }
        let mut pins: Vec<_> = g
            .pins
            .iter()
            .map(|p| if p.conflict { CONFLICT } else { GAP })
            .collect();
        for (lane, p) in children.iter().enumerate() {
            let bit = 1u64 << lane;
            for (j, &k) in p.iter().enumerate() {
                if k == 1 {
                    continue;
                }
                let x = &mut pins[order[j]];
                x.can_na &= !bit;
                x.conflict &= !bit;
                x.can_p &= !bit;
                x.can_d &= !bit;
                if k == 2 {
                    x.yes |= bit;
                    x.can_p |= bit
                } else {
                    x.no |= bit;
                    x.can_d |= bit
                }
            }
        }
        let result = g.evaluate(&pins)?;
        r.sweeps += 1;
        for (lane, p) in children.into_iter().enumerate() {
            let bit = 1u64 << lane;
            let outcome = if result.yes & bit != 0 {
                0
            } else if result.no & bit != 0 {
                1
            } else if p.len() < n && fan[order[p.len()]] > 0 {
                queue.push_back(p);
                continue;
            } else if result.conflict & bit != 0 {
                3
            } else {
                2
            };
            r.counts[outcome] += radix.pow((n - p.len()) as u32)
        }
    }
    Ok(r)
}
