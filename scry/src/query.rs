//! Parse query flags here. The operation implementations live in scry-core.
use super::{load_proof, trace_field, CliMode};
use scry_core::{index_git_repo, query};
use serde_json::Value;
use std::path::Path;
const USAGE:&str="scry query <digest|explain|counterfactual|keystones|resurrection-hazards|resolve-hold|detect-cycles|blast-radius> <trace-or-repo> [--target ID | --gate ID | --poison IDS | --file PATH] [--actual] [--max-cut-size C]";
pub fn run(args: &[String]) -> Result<Value, String> {
    let [op, input, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let actual = op == "explain" && rest.iter().any(|s| s == "--actual");
    let args: Vec<_> = rest
        .iter()
        .filter(|s| !actual || *s != "--actual")
        .cloned()
        .collect();
    if rest.len() - args.len() > 1 {
        return Err(USAGE.into());
    }
    let mut flags = std::collections::BTreeMap::new();
    for pair in args.chunks(2) {
        let [key, value] = pair else {
            return Err(format!("missing value for {}", pair[0]));
        };
        if !key.starts_with("--")
            || value.starts_with("--")
            || flags.insert(key.as_str(), value.as_str()).is_some()
        {
            return Err(format!("invalid or duplicate argument {key}"));
        }
    }
    let required = match op.as_str() {
        "explain" | "keystones" => Some("--target"),
        "counterfactual" => Some("--poison"),
        "resolve-hold" => Some("--gate"),
        "blast-radius" => Some("--file"),
        "digest" | "detect-cycles" | "resurrection-hazards" => None,
        _ => return Err(USAGE.into()),
    };
    let arg = if let Some(key) = required {
        flags.remove(key).ok_or_else(|| format!("missing {key}"))?
    } else {
        ""
    };
    let path = Path::new(input);
    if op == "blast-radius" || op == "digest" && path.is_dir() {
        let commits = flags
            .remove("--commits")
            .unwrap_or("300")
            .parse::<usize>()
            .ok()
            .filter(|&i| i > 0)
            .ok_or("expected a positive commit count")?;
        if !flags.is_empty() {
            return Err(USAGE.into());
        }
        let atlas = index_git_repo(path, commits)?;
        if op == "digest" {
            return Ok(query::repo_digest(&atlas));
        }
        return query::blast_radius(&atlas, arg);
    }
    let cap = if op == "keystones" {
        flags
            .remove("--max-cut-size")
            .unwrap_or("4")
            .parse::<usize>()
            .map_err(|_| "invalid cut size")?
    } else {
        4
    };
    let history = if op == "digest" {
        flags.remove("--ensemble")
    } else {
        None
    };
    if !flags.is_empty() {
        return Err(USAGE.into());
    }
    let mode = match input.as_str() {
        "raft" => CliMode::Raft,
        "siege" => CliMode::Siege,
        "lean" => CliMode::LeanDemo,
        "erdos" => CliMode::LeanErdos,
        _ => CliMode::LeanFile(input.clone()),
    };
    let p = load_proof(&mode)?;
    match op.as_str() {
        "digest" => {
            let runs = history
                .map(|h| scry_core::load_ensemble_dir(Path::new(h)))
                .transpose()?;
            if runs.as_ref().is_some_and(Vec::is_empty) {
                return Err("empty ensemble".into());
            }
            Ok(query::digest(&p, Some(&trace_field(&p, runs))))
        }
        "explain" => query::explain_with(&p, arg, actual),
        "counterfactual" => query::counterfactual(&p, &arg.split(',').collect::<Vec<_>>()),
        "keystones" => query::keystones_with(&p, arg, cap),
        "resurrection-hazards" => Ok(query::resurrection_hazards(&p)),
        "resolve-hold" => query::resolve_hold(&p, arg),
        "detect-cycles" => Ok(query::detect_cycles(&p)),
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn invoke(op: &str, rest: &[&str]) -> Result<Value, String> {
        let mut args = vec![
            op.to_string(),
            format!(
                "{}/../examples/pressure/review-12.json",
                env!("CARGO_MANIFEST_DIR")
            ),
        ];
        args.extend(rest.iter().map(|s| s.to_string()));
        run(&args)
    }

    #[test]
    fn trace_operations_use_one_read_only_dispatch() {
        assert_eq!(
            invoke("digest", &[]).unwrap()["diagnostics"]["hold_tie_breakers"]["count"],
            531441
        );
        assert_eq!(
            invoke("explain", &["--target", "deploy"]).unwrap()["label"],
            "OUT"
        );
        assert_eq!(
            invoke("counterfactual", &["--poison", "freeze-lease,signer-a"]).unwrap()
                ["resurrected"][0],
            197
        );
        assert_eq!(
            invoke("keystones", &["--target", "195"]).unwrap()["total_combinations"],
            4
        );
        assert_eq!(
            invoke("resolve-hold", &["--gate", "gate"]).unwrap()["clauses"]
                .as_array()
                .unwrap()
                .len(),
            12
        );
        let hazards = invoke("resurrection-hazards", &[]).unwrap();
        assert!(!hazards["expiry_hazards"].as_array().unwrap().is_empty());
        assert!(hazards["reinstatements"].is_array());
        assert!(!invoke("detect-cycles", &[]).unwrap()["beta1_loops"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(invoke("resolve-hold", &["--target", "gate"]).is_err());
        assert!(invoke("counterfactual", &["--poison", "unknown"]).is_err());
    }
    #[test]
    fn repository_file_returns_reverse_dependents_and_history() {
        let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let data = run(&[
            "blast-radius".into(),
            repo.clone(),
            "--file".into(),
            "scry-core/src/scene.rs".into(),
        ])
        .unwrap();
        assert!(data["direct_static"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "scry"));
        assert!(data["file_co_changes"].is_array());
        assert!(run(&[
            "blast-radius".into(),
            repo,
            "--file".into(),
            "../Cargo.toml".into()
        ])
        .is_err());
    }
}
