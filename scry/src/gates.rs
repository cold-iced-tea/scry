use scry_core::{
    gate::{crystallize_strand_to_gate, diff_gates, verify_gate_against_strand, Gate},
    ste,
};
use serde_json::{json, Value};
use std::fs;
const USAGE: &str =
    "usage: scry crystallize TRACE --out FILE | verify FILE [--exhaustive] [--against TRACE] | diff BEFORE AFTER";
fn load(path: &str) -> Result<Gate, String> {
    Gate::parse(&fs::read(path).map_err(|e| e.to_string())?)
}
fn number(x: u128) -> Value {
    u64::try_from(x)
        .map(Value::from)
        .unwrap_or_else(|_| Value::String(x.to_string()))
}
pub fn run(args: &[String]) -> Result<Value, String> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let labels = ["permit", "deny", "epistemic_gap", "active_conflict"];
    match args.as_slice() {
        ["crystallize", trace, "--out", path] => {
            let raw = fs::read_to_string(trace).map_err(|e| e.to_string())?;
            let p = scry_core::parse_scry_trace_json("policy", &raw)?;
            let g = crystallize_strand_to_gate(&p)?;
            let bytes = serde_json::to_vec_pretty(&g).map_err(|e| e.to_string())?;
            Gate::parse(&bytes)?;
            if trace == path || fs::canonicalize(trace).ok() == fs::canonicalize(path).ok() {
                return Err("output must differ from input".into());
            }
            fs::write(path, bytes).map_err(|e| e.to_string())?;
            Ok(json!({
             "format":g.format,
             "gate_hash":g.gate_hash,
             "pins":g.pins.len(),
             "statements":g.statements.len()}))
        }
        ["verify", file, rest @ ..] => {
            let mut requested_exhaustive = false;
            let mut against: Option<&str> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i] {
                    "--exhaustive" if !requested_exhaustive => {
                        requested_exhaustive = true;
                        i += 1;
                    }
                    "--against" if against.is_none() => {
                        let Some(&trace) = rest.get(i + 1) else {
                            return Err(USAGE.into());
                        };
                        against = Some(trace);
                        i += 2;
                    }
                    _ => return Err(USAGE.into()),
                }
            }
            let g = load(file)?;
            if let Some(trace) = against {
                let raw = fs::read_to_string(trace).map_err(|e| e.to_string())?;
                let p = scry_core::parse_scry_trace_json("policy", &raw)?;
                verify_gate_against_strand(&g, &p)?;
            }
            let r = ste::verify(&g, if requested_exhaustive { 4096 } else { 0 })?;
            let fell_back_to_symbolic = requested_exhaustive && r.symbolic;
            if fell_back_to_symbolic {
                eprintln!(
                    "note: --exhaustive exceeded sweep budget ({} sweeps); fell back to symbolic decision-diagram counting",
                    r.sweeps
                );
            }
            Ok(json!({
             "format":g.format,
             "gate_hash":g.gate_hash,
             "provenance":g.provenance,
             "verified_against_trace": against.is_some(),
             "worlds":number(r.counts.iter().sum()),
             "outcomes":labels,
             "counts":r.counts.map(number),
             "sweeps":r.sweeps,
             "symbolic":r.symbolic,
             "mode": if r.symbolic { "symbolic" } else { "exhaustive" },
             "requested_exhaustive": requested_exhaustive,
             "fell_back_to_symbolic": fell_back_to_symbolic,
             "redundant_pins":g.redundant()?,
             "unlatched_hazards":g.hazards(),
             "conflict_reachable":r.counts[3]!=0}))
        }
        ["diff", old, new] => {
            let a = load(old)?;
            let b = load(new)?;
            let m = diff_gates(&a, &b)?;
            let total = m.iter().flatten().sum::<u128>();
            let unchanged = (0..4).map(|i| m[i][i]).sum::<u128>();
            let before = a.hazards();
            let added: Vec<_> = b
                .hazards()
                .into_iter()
                .filter(|p| !before.contains(p))
                .collect();
            let x = a.cuts(4)?;
            let y = b.cuts(4)?;
            let u = a.permits(4)?;
            let v = b.permits(4)?;
            let delta = |a: &[Vec<String>], b: &[Vec<String>]| {
                a.iter()
                    .filter(|s| b.binary_search(s).is_err())
                    .cloned()
                    .collect::<Vec<_>>()
            };
            Ok(json!({
                "outcomes":labels,
                "transitions":m.map(|r|r.map(number)),
                "changed":number(total-unchanged),
                "worlds":number(total),
                "new_hazards":added,
                "permit_implicants":{
                "max_size":4,
                "added":delta(&v,&u),
                "removed":delta(&u,&v)},
                "cut_sets":{
                "max_size":4,
                "added":delta(&y,&x),
                "removed":delta(&x,&y)}
            }))
        }
        _ => Err(USAGE.into()),
    }
}
