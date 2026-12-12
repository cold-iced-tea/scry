//! Hodge projection on canonical transitions, then interpolation on a 64² grid.
//! Keep parallel edges (in particular both sides of a two-vote digon).
use crate::{build_meta_chassis, phase::*, scene::attack_rings, NodeKind, ProofStrand, PLAIN_Y};
use std::collections::BTreeMap;
pub const SIZE: usize = 64;
const DX: f32 = (WORLD_MAX_X - WORLD_MIN_X) / (SIZE - 1) as f32;
const DZ: f32 = (WORLD_MAX_Z - WORLD_MIN_Z) / (SIZE - 1) as f32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloorMode {
    Flat,
    Ashby2D,
    HodgeTerrain,
}
impl FloorMode {
    pub fn next(self) -> Self {
        match self {
            Self::Flat => Self::Ashby2D,
            Self::Ashby2D => Self::HodgeTerrain,
            Self::HodgeTerrain => Self::Flat,
        }
    }
}
#[derive(Default, Debug, Copy, Clone)]
pub struct Sample {
    pub potential_phi: f32,
    pub curl_density: f32,
    pub basin_fate_entropy: f32,
    pub height: f32,
    pub active: bool,
    pub spin: f32,
}
#[derive(Clone, Debug)]
pub struct Terrain {
    pub graph: Hodge,
    pub cells: Vec<Sample>,
    pub harmonic_norm: f32,
}
pub fn point(i: usize) -> [f32; 2] {
    [
        WORLD_MIN_X + (i % SIZE) as f32 * DX,
        WORLD_MIN_Z + (i / SIZE) as f32 * DZ,
    ]
}
fn grid([x, z]: [f32; 2]) -> [f32; 2] {
    [
        ((x - WORLD_MIN_X) / DX).clamp(0., 63.),
        ((z - WORLD_MIN_Z) / DZ).clamp(0., 63.),
    ]
}
fn index(p: [f32; 2]) -> usize {
    let [x, z] = grid(p);
    z.round() as usize * SIZE + x.round() as usize
}

pub fn projection(p: &ProofStrand) -> Vec<[f32; 2]> {
    let mut coords =
        if p.nodes.len() > 20 && p.nodes.iter().filter(|n| n.side_of.is_none()).count() > 13 {
            let (_, pos) = build_meta_chassis(p, &p.nodes.iter().map(|n| n.id).collect(), [0.; 3]);
            p.nodes
                .iter()
                .map(|n| {
                    let v = pos[&n.id];
                    [v[0], v[2]]
                })
                .collect()
        } else {
            strand_floor_trajectory(p)
        };
    let rings = attack_rings(p, |i| i < coords.len());
    let hub = p
        .nodes
        .iter()
        .rev()
        .find(|n| n.open_hole)
        .map_or([0.; 2], |n| coords[n.id]);
    for (i, ring) in rings.iter().enumerate() {
        let flank = (i as f32 - (rings.len() - 1) as f32 * 0.5) * 420.;
        let r = if ring.len() >= 3 { 225. } else { 150. };
        for (j, &id) in ring.iter().enumerate() {
            let a = std::f32::consts::TAU * j as f32 / ring.len() as f32;
            coords[id] = [hub[0] + flank + r * a.sin(), hub[1] - r * a.cos()]
        }
    }
    coords
}

// B has +1 at the tail. Solve BBᵀ phi = BF by conjugate gradients
// starting at zero (zero-mean gauge on every connected component).
fn poisson(edges: &[(usize, usize, f64)], n: usize) -> Vec<f64> {
    let mut x = vec![0.; n];
    let mut r = x.clone();
    for &(i, j, f) in edges {
        r[i] += f;
        r[j] -= f
    }
    let mut d = r.clone();
    let mut q = x.clone();
    let dot = |a: &[f64], b: &[f64]| a.iter().zip(b).map(|(a, b)| a * b).sum::<f64>();
    let mut rr = dot(&r, &r);
    let tol = rr * 1e-18;
    for _ in 0..n {
        if rr <= tol {
            break;
        }
        q.fill(0.);
        for &(i, j, _) in edges {
            let v = d[i] - d[j];
            q[i] += v;
            q[j] -= v
        }
        let alpha = rr / dot(&d, &q);
        for i in 0..n {
            x[i] += alpha * d[i];
            r[i] -= alpha * q[i]
        }
        let next = dot(&r, &r);
        for i in 0..n {
            d[i] = r[i] + next / rr * d[i]
        }
        rr = next;
    }
    x
}

// An occurrence ID is a fallback when the producer supplies no shared state.
pub fn state_key(p: &ProofStrand, i: usize) -> std::borrow::Cow<'_, str> {
    if let Some(key) = p.identity.states.get(i) {
        key.as_str().into()
    } else {
        format!("step:{}", p.nodes[i].step_num).into()
    }
}

// Explicit graph edges are authoritative. Never infer chronology from the
// array order of a named trace. step_num enables an additional temporal spine.
fn transitions(p: &ProofStrand) -> Vec<(usize, usize)> {
    let mut edges: Vec<_> = p.links.iter().map(|l| (l.from, l.to)).collect();
    let mut main = vec![];
    for n in &p.nodes {
        if let Some(parent) = n.side_of {
            edges.push((parent, n.id))
        } else if p.identity.ordered || p.identity.nodes.is_empty() {
            main.push(n.id)
        }
    }
    main.sort_by_key(|&i| (p.nodes[i].step_num, p.identity.nodes.get(i)));
    edges.extend(main.windows(2).map(|w| (w[0], w[1])));
    edges.sort_unstable();
    edges.dedup();
    edges
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub from: String,
    pub to: String,
    pub flux: f64,
    pub circulation: f64,
    pub harmonic: f64,
    pub crossed_separatrix: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Hodge {
    pub states: BTreeMap<String, Sample>,
    pub edges: Vec<Flow>,
    pub harmonic_norm: f32,
}
impl Hodge {
    pub fn compute(runs: &[ProofStrand]) -> Self {
        use std::collections::HashMap;
        let mut keys = HashMap::new();
        let mut counts = Vec::<[usize; 3]>::new();
        let mut flux = HashMap::new();
        for p in runs {
            let fate = classify_outcome(p) as usize;
            let mut states = Vec::with_capacity(p.nodes.len());
            for n in &p.nodes {
                let key = state_key(p, n.id);
                let i = *keys.entry(key).or_insert_with(|| {
                    counts.push([0; 3]);
                    counts.len() - 1
                });
                states.push(i);
            }
            for (a, b) in transitions(p) {
                *flux.entry((states[a], states[b])).or_insert(0usize) += 1;
            }
            // Repeated visits count once per run for outcome entropy.
            states.sort_unstable();
            states.dedup();
            for i in states {
                counts[i][fate] += 1
            }
        }
        // Canonicalize both vertex and summation order before the solve.
        let mut names: Vec<_> = keys.into_iter().collect();
        names.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let n = names.len();
        let mut rank = vec![0; n];
        for (i, (_, id)) in names.iter().enumerate() {
            rank[*id] = i
        }
        let mut edges: Vec<_> = flux
            .into_iter()
            .map(|((a, b), f)| (rank[a], rank[b], f as f64))
            .collect();
        edges.sort_unstable_by_key(|&(a, b, _)| (a, b));
        let phi = poisson(&edges, n);
        let mut adj = vec![vec![]; n];
        for &(a, b, _) in &edges {
            adj[a].push(b)
        }
        let (scc, _) = crate::graph_math::components(&adj);
        // Fill directed cycles only. Their span is the incidence kernel
        // inside each SCC. A second sparse solve projects onto that kernel
        // without constructing a dense face basis or enumerating cycles.
        let internal: Vec<_> = edges
            .iter()
            .copied()
            .filter(|&(a, b, _)| scc[a] == scc[b])
            .collect();
        let local = poisson(&internal, n);
        let scale = phi.iter().fold(1f64, |s, v| s.max(v.abs()));
        let mut values: Vec<Sample> = names
            .iter()
            .enumerate()
            .map(|(i, (_, id))| {
                let hist = counts[*id];
                let total = hist.iter().sum::<usize>() as f64;
                let entropy = hist
                    .into_iter()
                    .filter(|&k| k != 0)
                    .map(|k| {
                        let r = k as f64 / total;
                        -r * r.log(3.)
                    })
                    .sum::<f64>();
                Sample {
                    active: true,
                    potential_phi: (phi[i] / scale) as f32,
                    basin_fate_entropy: entropy as f32,
                    ..Default::default()
                }
            })
            .collect();
        let mut out = Self::default();
        let mut norm = 0.;
        let mut peak = 0f32;
        for (a, b, f) in edges {
            let curl = if scc[a] == scc[b] {
                f - local[a] + local[b]
            } else {
                0.
            };
            let harmonic = f - phi[a] + phi[b] - curl;
            norm += harmonic * harmonic;
            let crossed =
                (values[a].basin_fate_entropy >= 0.55) != (values[b].basin_fate_entropy >= 0.55);
            for i in [a, b] {
                values[i].curl_density = values[i].curl_density.max(curl.abs() as f32)
            }
            peak = peak.max(curl.abs() as f32);
            out.edges.push(Flow {
                from: names[a].0.to_string(),
                to: names[b].0.to_string(),
                flux: f,
                circulation: curl,
                harmonic,
                crossed_separatrix: crossed,
            });
        }
        for ((key, _), mut v) in names.into_iter().zip(values) {
            v.curl_density /= peak.max(1.);
            out.states.insert(key.into_owned(), v);
        }
        out.harmonic_norm = norm.sqrt() as f32;
        out
    }
    pub fn steps(&self, p: &ProofStrand) -> Vec<(Sample, bool)> {
        let mut samples: Vec<_> = p
            .nodes
            .iter()
            .map(|n| {
                (
                    self.states
                        .get(state_key(p, n.id).as_ref())
                        .copied()
                        .unwrap_or_default(),
                    false,
                )
            })
            .collect();
        for (a, b) in transitions(p) {
            let crossed = (samples[a].0.basin_fate_entropy >= 0.55)
                != (samples[b].0.basin_fate_entropy >= 0.55);
            samples[b].1 |= crossed;
        }
        samples
    }
}

impl Terrain {
    pub fn compute(runs: &[ProofStrand]) -> Self {
        let graph = Hodge::compute(runs);
        if let Some(p) = runs.last() {
            Self::interpolate(graph, p, &projection(p))
        } else {
            Self {
                graph,
                cells: vec![Sample::default(); SIZE * SIZE],
                harmonic_norm: 0.,
            }
        }
    }

    /// Only this pass sees layout coordinates. The last run is the active strand.
    pub fn interpolate(graph: Hodge, p: &ProofStrand, coords: &[[f32; 2]]) -> Self {
        let mut cells = vec![Sample::default(); SIZE * SIZE];
        let mut mass = vec![0f32; SIZE * SIZE];
        let mut sinks = vec![0f32; SIZE * SIZE];
        let mut occupied = vec![false; SIZE * SIZE];
        let steps = graph.steps(p);
        let mut splat = |pos: [f32; 2], sample: Sample, weight: f32, sink: bool, spin: f32| {
            let i = index(pos);
            occupied[i] = true;
            for row in (i / SIZE).saturating_sub(8)..=(i / SIZE + 8).min(SIZE - 1) {
                for col in (i % SIZE).saturating_sub(6)..=(i % SIZE + 6).min(SIZE - 1) {
                    let j = row * SIZE + col;
                    let [x, z] = point(j);
                    let w = (1. - ((pos[0] - x).powi(2) + (pos[1] - z).powi(2)) / 225f32.powi(2))
                        .max(0.)
                        .powi(3);
                    if w == 0. {
                        continue;
                    }
                    let s = &mut cells[j];
                    if spin.abs() * w > s.spin.abs() {
                        s.spin = spin * w
                    }
                    mass[j] += weight * w;
                    s.potential_phi += sample.potential_phi * weight * w;
                    s.basin_fate_entropy += sample.basin_fate_entropy * weight * w;
                    if sink {
                        sinks[j] += weight * w
                    }
                }
            }
        };
        for n in &p.nodes {
            let s = steps[n.id].0;
            splat(
                coords[n.id],
                s,
                1.,
                n.kind == NodeKind::Qed && !n.dead_end,
                s.curl_density,
            );
        }
        for (a, b) in transitions(p) {
            let [x, z] = coords[a];
            let [u, v] = coords[b];
            let count = ((x - u).hypot(z - v) / 75.).ceil() as usize;
            for k in 1..count {
                let r = k as f32 / count as f32;
                let mut s = steps[a].0;
                s.potential_phi += (steps[b].0.potential_phi - s.potential_phi) * r;
                s.basin_fate_entropy += (steps[b].0.basin_fate_entropy - s.basin_fate_entropy) * r;
                splat([x + (u - x) * r, z + (v - z) * r], s, 0.35, false, 0.);
            }
        }
        // Chiral markers are a rendering decision. Never feed winding into the solve.
        for ring in attack_rings(p, |i| i < coords.len()) {
            let mut center = [0.; 2];
            let mut area = 0.;
            let mut peak = 0f32;
            for (&a, &b) in ring.iter().zip(ring.iter().cycle().skip(1)) {
                let [x, z] = coords[a];
                let [u, v] = coords[b];
                area += x * v - u * z;
                peak = peak.max(steps[a].0.curl_density);
                center[0] += x / ring.len() as f32;
                center[1] += z / ring.len() as f32;
            }
            splat(center, Sample::default(), 0., false, peak * area.signum());
        }
        for (i, s) in cells.iter_mut().enumerate() {
            if mass[i] == 0. && s.spin == 0. {
                continue;
            }
            s.active = true;
            s.potential_phi /= mass[i].max(1.);
            s.basin_fate_entropy /= mass[i].max(1.);
            s.curl_density = s.spin.abs();
            let core = ((s.curl_density - 0.35) / 0.45).clamp(0., 1.);
            let fade = 1. - core * core * (3. - 2. * core);
            s.height = 68.
                * (fade * (s.potential_phi - 1.4 * sinks[i] / mass[i].max(1.))
                    + s.basin_fate_entropy
                    + 1.8 * s.curl_density)
                    .tanh();
        }
        for (k, o) in p.outposts.iter().enumerate() {
            if o.library.eq_ignore_ascii_case("quarantine")
                || o.name.to_ascii_lowercase().contains("taint")
            {
                if let Some(t) = p.tethers.iter().find(|t| t.outpost_id == o.id) {
                    let side = if k.is_multiple_of(2) { 1. } else { -1. };
                    let [x, z] = coords[t.node_id];
                    for (j, s) in cells.iter_mut().enumerate() {
                        let [u, v] = point(j);
                        if !occupied[j]
                            && (u - x - 100. * side).abs() < 155.
                            && (v - z - 500. * side).abs() < 155.
                        {
                            *s = Sample::default()
                        }
                    }
                }
            }
        }
        Self {
            cells,
            harmonic_norm: graph.harmonic_norm,
            graph,
        }
    }
    pub fn sample(&self, p: [f32; 2]) -> Sample {
        self.cells[index(p)]
    }
    // Same diagonal as the indexed mesh. Bilinear interpolation would float
    // above a saddle or cut through a ridge.
    pub fn floor(&self, x: f32, z: f32) -> f32 {
        if !(WORLD_MIN_X..=WORLD_MAX_X).contains(&x) || !(WORLD_MIN_Z..=WORLD_MAX_Z).contains(&z) {
            return PLAIN_Y;
        }
        let [u, v] = grid([x, z]);
        let i = (u as usize).min(62);
        let j = (v as usize).min(62);
        let (a, b) = (u - i as f32, v - j as f32);
        let triangle = if a + b <= 1. {
            [0, 1, SIZE]
        } else {
            [1, SIZE, SIZE + 1]
        };
        if !triangle
            .iter()
            .all(|&k| self.cells[j * SIZE + i + k].active)
        {
            return PLAIN_Y;
        }
        let h = |k: usize| self.cells[j * SIZE + i + k].height;
        PLAIN_Y
            + if a + b <= 1. {
                (1. - a - b) * h(0) + a * h(1) + b * h(SIZE)
            } else {
                (a + b - 1.) * h(SIZE + 1) + (1. - a) * h(SIZE) + (1. - b) * h(1)
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn poisson_preserves_closed_flux_and_separate_gauges() {
        let edges = [(0, 1, 2.), (1, 2, 2.), (2, 0, 2.), (3, 4, 5.)];
        let p = poisson(&edges, 6);
        assert_eq!(&p[..3], &[0., 0., 0.]);
        assert!((p[3] - p[4] - 5.).abs() < 1e-10);
        assert_eq!(p[3] + p[4], 0.);
        assert_eq!(p[5], 0.);
    }
}
