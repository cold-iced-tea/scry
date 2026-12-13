//! Headless `scry-cli` verifier & topological digest binary (ZERO GPUI / windowing deps).
//!
//! Runs on headless Linux CI and agent daemons with `DISPLAY` and `WAYLAND_DISPLAY` unset.

use scry_core::{
    compute_phase_field, demo_euclid_ai_search, demo_euclid_human_proof,
    digest_check_diff_with_options_pretty,
    digest_petition_brief_pretty, digest_repo_file_pretty, digest_repo_pretty, digest_trace_pretty,
    generate_erdos_ensemble, generate_erdos_szekeres_human_baseline,
    generate_erdos_szekeres_search, generate_raft_ensemble, generate_raft_jitter_baseline,
    generate_raft_livelock, generate_siege_active, generate_siege_baseline,
    generate_siege_ensemble, index_git_repo, parse_lean_search_json, parse_lean_source,
    parse_scry_trace_json, IndexedDependencyGraph, LiveWatcher, MutationKind, ProofStrand,
    SiegeConfig, WatchConfig, CheckDiffOptions,
};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

const VERSION: &str = concat!("scry-cli ", env!("CARGO_PKG_VERSION"), " (headless)");
const USAGE: &str = "usage: scry-cli [--help|-h | --version|-V | dom|digest <repo [PATH] [--commits N] [--focus MOD] [--focus-file FILE] | check-diff [PATH] [--base REF] [--commits N] [--min-weight W] [--working-tree] [--wards FILE] | petition FILE | poison-pill [PATH] --source MOD [--kind interface|body_only] [--commits N] | raft | siege | lean [--demo|--erdos|FILE] | trace FILE> | query blast-radius [PATH] --source MOD [--kind interface|body_only] [--commits N] | watch [--threshold F] [--sock PATH]]";

const HELP_MAIN: &str = concat!(
    "scry-cli ",
    env!("CARGO_PKG_VERSION"),
    " (headless)\n\
Deterministic architectural gate verifier, counterfactual blast-radius simulator,\n\
and petition governance cockpit CLI (zero GPUI / windowing dependencies).\n\
\n\
USAGE:\n\
    scry-cli [OPTIONS] <COMMAND>\n\
\n\
COMMANDS:\n\
    dom, digest    Emit structured Floorplan DOM, diff gate, petition, or trace digests\n\
    query          Run counterfactual queries (e.g. `query blast-radius`)\n\
    watch          Stream live beta1 cycle / Hold circuit breaker alerts over NDJSON\n\
    help           Print help for scry-cli or a subcommand\n\
\n\
OPTIONS:\n\
    -h, --help       Print help information\n\
    -V, --version    Print version information\n\
\n\
Run `scry-cli <COMMAND> --help` for subcommand options."
);

const HELP_QUERY: &str = "\
scry-cli query — Run counterfactual dependency and blast-radius queries

USAGE:
    scry-cli query blast-radius [PATH] --source <MOD> [--kind <interface|body_only>] [--commits <N>]

SUBCOMMANDS:
    blast-radius    Simulate <10 us counterfactual poison-pill propagation from a module

OPTIONS:
    --source <MOD>                 Source module/crate name to mutate (required)
    --kind <interface|body_only>   Mutation kind [default: interface]
    --commits <N>                  Number of git commits to index [default: 120]
    -h, --help                     Print help information";

const HELP_DOM: &str = "\
scry-cli dom (alias: digest) — Emit structured architectural and trace digests

USAGE:
    scry-cli dom <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    repo [PATH] [--commits N] [--focus MOD] [--focus-file FILE]
        Emit repository or focused file Floorplan DOM digest
    check-diff [PATH] [--base REF] [--commits N] [--min-weight W] [--working-tree] [--wards FILE]
        Verify crate cycles, non-dev test-support leaks, and co-change omens
    petition <FILE>
        Validate and render a canonical `petition-brief/1` advisory card
    poison-pill [PATH] --source <MOD> [--kind interface|body_only] [--commits N]
        Run counterfactual blast-radius poison-pill simulation
    raft
        Emit Raft livelock trace digest
    siege
        Emit Siege trace digest
    lean [--demo | --erdos | FILE]
        Emit Lean 4 proof or search trace digest
    trace <FILE>
        Emit `scry-trace/1` or Lean search JSON trace digest

OPTIONS:
    -h, --help    Print help information";

const HELP_WATCH: &str = "\
scry-cli watch — Headless live beta1 cycle / Hold circuit breaker

USAGE:
    scry-cli watch [--threshold <F>] [--sock <PATH>]

OPTIONS:
    --threshold <F>    Beta1 threshold in [0.05, 1.0] [default: 0.75]
    --sock <PATH>      Listen on a Unix domain socket instead of stdin
    -h, --help         Print help information";

fn is_help_flag(arg: &str) -> bool {
    matches!(arg, "--help" | "-h")
}

fn has_help_flag(args: &[String]) -> bool {
    args.iter().any(|a| is_help_flag(a))
}

fn load_trace_file(path: &str) -> Result<ProofStrand, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("failed to read `{path}`: {e}"))?;
    if path.ends_with(".json") {
        if raw.contains("\"scry-trace/1\"") {
            parse_scry_trace_json(path, &raw)
        } else {
            parse_lean_search_json(path, &raw)
        }
    } else {
        Ok(parse_lean_source(path, &raw))
    }
}

fn parse_poison_pill_args(tail: &[String]) -> Result<(String, String, MutationKind, usize), String> {
    let mut path = ".".to_string();
    let mut source: Option<String> = None;
    let mut kind = MutationKind::InterfaceMutation;
    let mut commits = 120usize;
    let mut i = 0;
    while i < tail.len() {
        if tail[i] == "--source" {
            let Some(val) = tail.get(i + 1) else {
                return Err(USAGE.to_string());
            };
            source = Some(val.clone());
            i += 2;
        } else if tail[i] == "--kind" {
            let Some(val) = tail.get(i + 1) else {
                return Err(USAGE.to_string());
            };
            kind = match val.as_str() {
                "interface" => MutationKind::InterfaceMutation,
                "body_only" | "body" => MutationKind::BodyOnlyMutation,
                _ => return Err(USAGE.to_string()),
            };
            i += 2;
        } else if tail[i] == "--commits" {
            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                return Err(USAGE.to_string());
            };
            commits = val.max(1);
            i += 2;
        } else if tail[i].starts_with('-') {
            return Err(USAGE.to_string());
        } else {
            path = tail[i].clone();
            i += 1;
        }
    }
    let Some(source) = source else {
        return Err(USAGE.to_string());
    };
    Ok((path, source, kind, commits))
}

fn run_poison_pill(
    path: &str,
    source: &str,
    kind: MutationKind,
    commits: usize,
) -> Result<(String, bool), String> {
    let atlas = index_git_repo(Path::new(path), commits)?;
    let last_idx = atlas.frames.len().saturating_sub(1);
    let graph = IndexedDependencyGraph::from_atlas(&atlas, last_idx);
    let &src_id = graph
        .name_to_id
        .get(source)
        .ok_or_else(|| format!("unknown module `{source}` in repo `{}`", atlas.name))?;
    let report = graph.simulate_poison_pill(src_id, kind);
    let json = report.to_json(&graph);
    Ok((
        serde_json::to_string_pretty(&json).unwrap_or_else(|_| json.to_string()),
        true,
    ))
}

fn run_watch(threshold: f32, sock: Option<&str>) -> Result<(), String> {
    let cfg = WatchConfig {
        beta1_threshold: threshold,
        interrupt_on_hold: true,
    };
    let mut watcher = LiveWatcher::new("live-stream", cfg);
    let mut stdout = std::io::stdout().lock();

    let mut process_reader = |reader: &mut dyn BufRead| -> Result<(), String> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("read error: {e}"))?;
            if n == 0 {
                break;
            }
            if let Ok(alerts) = watcher.ingest_line(&line) {
                for alert in alerts {
                    let _ = writeln!(stdout, "{}", alert.payload);
                    let _ = stdout.flush();
                }
            }
        }
        Ok(())
    };

    if let Some(sock_path) = sock {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(sock_path);
            let listener = std::os::unix::net::UnixListener::bind(sock_path)
                .map_err(|e| format!("cannot bind unix socket {sock_path}: {e}"))?;
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        let mut reader = BufReader::new(s);
                        process_reader(&mut reader)?;
                    }
                    Err(e) => return Err(format!("socket accept error: {e}")),
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err("unix domain sockets are only supported on unix targets".into());
        }
    } else {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        process_reader(&mut reader)?;
        let _ = writeln!(stdout, "{}", watcher.final_digest_json());
        let _ = stdout.flush();
    }
    Ok(())
}

fn dispatch(args: &[String]) -> Result<(String, bool), String> {
    let Some((first, rest)) = args.split_first() else {
        return Err(USAGE.to_string());
    };
    match first.as_str() {
        "--help" | "-h" if rest.is_empty() => Ok((HELP_MAIN.to_string(), true)),
        "help" => match rest.first().map(String::as_str) {
            None => Ok((HELP_MAIN.to_string(), true)),
            Some("query") => Ok((HELP_QUERY.to_string(), true)),
            Some("dom" | "digest") => Ok((HELP_DOM.to_string(), true)),
            Some("watch") => Ok((HELP_WATCH.to_string(), true)),
            _ => Err(USAGE.to_string()),
        },
        "--version" | "-V" if rest.is_empty() => Ok((VERSION.to_string(), true)),
        "query" => {
            if has_help_flag(rest) {
                return Ok((HELP_QUERY.to_string(), true));
            }
            let Some((sub, tail)) = rest.split_first() else {
                return Err(USAGE.to_string());
            };
            match sub.as_str() {
                "blast-radius" => {
                    let (path, source, kind, commits) = parse_poison_pill_args(tail)?;
                    run_poison_pill(&path, &source, kind, commits)
                }
                _ => Err(USAGE.to_string()),
            }
        }
        "dom" | "digest" => {
            if has_help_flag(rest) {
                return Ok((HELP_DOM.to_string(), true));
            }
            let Some((sub, tail)) = rest.split_first() else {
                return Err(USAGE.to_string());
            };
            match sub.as_str() {
                "repo" => {
                    let mut path = ".".to_string();
                    let mut commits = 120usize;
                    let mut focus: Option<String> = None;
                    let mut focus_file: Option<String> = None;
                    let mut i = 0;
                    while i < tail.len() {
                        if tail[i] == "--commits" {
                            commits = tail
                                .get(i + 1)
                                .and_then(|s| s.parse::<usize>().ok())
                                .ok_or_else(|| USAGE.to_string())?
                                .max(1);
                            i += 2;
                        } else if tail[i] == "--focus" {
                            focus = Some(tail.get(i + 1).ok_or_else(|| USAGE.to_string())?.clone());
                            i += 2;
                        } else if tail[i] == "--focus-file" {
                            focus_file =
                                Some(tail.get(i + 1).ok_or_else(|| USAGE.to_string())?.clone());
                            i += 2;
                        } else if tail[i].starts_with('-') {
                            return Err(USAGE.to_string());
                        } else {
                            path = tail[i].clone();
                            i += 1;
                        }
                    }
                    let atlas = index_git_repo(Path::new(&path), commits)?;
                    if let Some(rel) = focus_file.as_deref() {
                        Ok((digest_repo_file_pretty(&atlas, rel)?, true))
                    } else {
                        Ok((digest_repo_pretty(&atlas, focus.as_deref()), true))
                    }
                }
                "check-diff" => {
                    let mut path = ".".to_string();
                    let mut base = "origin/master".to_string();
                    let mut commits = 300usize;
                    let mut min_weight = 8u32;
                    let mut working_tree = false;
                    let mut wards: Option<String> = None;
                    let mut i = 0;
                    while i < tail.len() {
                        if tail[i] == "--base" {
                            base = tail.get(i + 1).ok_or_else(|| USAGE.to_string())?.clone();
                            i += 2;
                        } else if tail[i] == "--commits" {
                            commits = tail
                                .get(i + 1)
                                .and_then(|s| s.parse::<usize>().ok())
                                .ok_or_else(|| USAGE.to_string())?
                                .max(1);
                            i += 2;
                        } else if tail[i] == "--min-weight" {
                            min_weight = tail
                                .get(i + 1)
                                .and_then(|s| s.parse::<u32>().ok())
                                .ok_or_else(|| USAGE.to_string())?
                                .max(1);
                            i += 2;
                        } else if tail[i] == "--working-tree" {
                            working_tree = true;
                            i += 1;
                        } else if tail[i] == "--wards" {
                            wards = Some(tail.get(i + 1).ok_or_else(|| USAGE.to_string())?.clone());
                            i += 2;
                        } else if tail[i].starts_with('-') {
                            return Err(USAGE.to_string());
                        } else {
                            path = tail[i].clone();
                            i += 1;
                        }
                    }
                    let atlas = index_git_repo(Path::new(&path), commits)?;
                    let opts = CheckDiffOptions {
                        working_tree,
                        wards_path: wards.as_deref().map(Path::new),
                    };
                    digest_check_diff_with_options_pretty(&atlas, &base, min_weight, &opts)
                }
                "petition" => match tail {
                    [file] if !file.starts_with('-') => {
                        let raw = std::fs::read_to_string(file)
                            .map_err(|e| format!("failed to read petition brief `{file}`: {e}"))?;
                        Ok((digest_petition_brief_pretty(&raw)?, true))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "poison-pill" => {
                    let (path, source, kind, commits) = parse_poison_pill_args(tail)?;
                    run_poison_pill(&path, &source, kind, commits)
                }
                "raft" if tail.is_empty() => {
                    let proof = generate_raft_livelock();
                    let mut ens = generate_raft_ensemble();
                    ens.push(proof.clone());
                    let pf = compute_phase_field(&ens);
                    let base = generate_raft_jitter_baseline();
                    Ok((digest_trace_pretty(&proof, Some(&pf), Some(&base)), true))
                }
                "siege" if tail.is_empty() => {
                    let cfg = SiegeConfig::default();
                    let proof = generate_siege_active(&cfg);
                    let mut ens = generate_siege_ensemble(&cfg);
                    ens.push(proof.clone());
                    let pf = compute_phase_field(&ens);
                    let base = generate_siege_baseline(&cfg);
                    Ok((digest_trace_pretty(&proof, Some(&pf), Some(&base)), true))
                }
                "lean" => match tail {
                    [] | [..] if tail.is_empty() || tail == ["--demo"] => {
                        let proof = demo_euclid_ai_search();
                        let base = demo_euclid_human_proof();
                        Ok((digest_trace_pretty(&proof, None, Some(&base)), true))
                    }
                    [flag] if flag == "--erdos" => {
                        let proof = generate_erdos_szekeres_search();
                        let mut ens = generate_erdos_ensemble();
                        ens.push(proof.clone());
                        let pf = compute_phase_field(&ens);
                        let base = generate_erdos_szekeres_human_baseline();
                        Ok((digest_trace_pretty(&proof, Some(&pf), Some(&base)), true))
                    }
                    [file] if !file.starts_with('-') => {
                        let proof = load_trace_file(file)?;
                        Ok((digest_trace_pretty(&proof, None, None), true))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "trace" => match tail {
                    [file] if !file.starts_with('-') => {
                        let proof = load_trace_file(file)?;
                        Ok((digest_trace_pretty(&proof, None, None), true))
                    }
                    _ => Err(USAGE.to_string()),
                },
                _ => Err(USAGE.to_string()),
            }
        }
        "watch" => {
            if has_help_flag(rest) {
                return Ok((HELP_WATCH.to_string(), true));
            }
            let mut threshold = 0.75_f32;
            let mut sock: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--threshold" {
                    threshold = rest
                        .get(i + 1)
                        .and_then(|s| s.parse::<f32>().ok())
                        .ok_or_else(|| USAGE.to_string())?
                        .clamp(0.05, 1.0);
                    i += 2;
                } else if rest[i] == "--sock" {
                    sock = Some(rest.get(i + 1).ok_or_else(|| USAGE.to_string())?.clone());
                    i += 2;
                } else {
                    return Err(USAGE.to_string());
                }
            }
            run_watch(threshold, sock.as_deref())?;
            Ok((String::new(), true))
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&raw_args) {
        Ok((out, ok)) => {
            if !out.is_empty() {
                println!("{out}");
            }
            if !ok {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("scry-cli: {e}");
            std::process::exit(2);
        }
    }
}
