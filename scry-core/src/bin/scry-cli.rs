//! Headless `scry-cli` verifier & topological digest binary (ZERO GPUI / windowing deps).
//!
//! Runs on headless Linux CI and agent daemons with `DISPLAY` and `WAYLAND_DISPLAY` unset.

use scry_core::{
    check_diff_repo_with_options_pretty, compute_phase_field, demo_euclid_ai_search,
    demo_euclid_human_proof, digest_actuarial_pretty, digest_fault_lines_pretty,
    digest_lapses_pretty, digest_petition_brief_pretty, digest_repo_file_pretty,
    digest_repo_pretty, digest_trace_pretty, evaluate_vows_on_atlas, fathom_repo_atlas,
    generate_erdos_ensemble, generate_erdos_szekeres_human_baseline,
    generate_erdos_szekeres_search, generate_raft_ensemble, generate_raft_jitter_baseline,
    generate_raft_livelock, generate_siege_active, generate_siege_baseline,
    generate_siege_ensemble, index_git_repo_deps_only, index_git_repo_headless, load_wards_file,
    parse_lean_search_json, parse_lean_source, parse_scry_trace_json, pierce_repo_atlas,
    pierce_traces, pierce_ward_with_wards, read_bounded_reader, read_bounded_regular_file,
    validate_git_base_ref, FathomConfig, FathomDirection, HeadlessIndexMode,
    IndexedDependencyGraph, LiveWatcher, MutationKind, PierceConfig, ProofStrand, SiegeConfig,
    Threshold, ThresholdKind, WatchConfig, CheckDiffOptions, DEFAULT_FATHOM_MAX_DEPTH, DEFAULT_FATHOM_MAX_NODES,
    DEFAULT_PIERCE_MAX_DEPTH, DEFAULT_PIERCE_MAX_NODES, DEFAULT_WARDS_FILENAME, MAX_ALLOWED_DEPTH,
    MAX_ALLOWED_NODES, MAX_INPUT_BYTES, MAX_WATCH_LINE_BYTES,
};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

const VERSION: &str = concat!("scry-cli ", env!("CARGO_PKG_VERSION"), " (headless)");
const USAGE: &str = "usage: scry-cli [--help|-h | --version|-V | pierce [PATH] --source MOD --target MOD [--kind ward|crate|trust_domain|repo] [--max-depth N] [--max-nodes N] [--commits N] [--opaque MOD] [--allow-empty-static-edges] [--format json] | pierce [PATH] --vows WARDS_FILE [--vow ID] [--commits N] [--format json] | pierce --before TRACE_A --after TRACE_B [--max-nodes N] [--format json] | fathom [PATH] --source MOD [--direction reverse|forward|both] [--max-depth N] [--max-nodes N] [--commits N] [--opaque MOD] [--allow-empty-static-edges] [--format json] | dom|digest <repo [PATH] [--commits N] [--focus MOD] [--focus-file FILE] | check-diff [PATH] [--base REF] [--commits N] [--min-weight W] [--working-tree] [--wards FILE] | petition FILE | fault-lines FILE | lapses FILE | actuarial FILE | poison-pill [PATH] --source MOD [--kind interface|body_only] [--commits N] | raft | siege | lean [--demo|--erdos|FILE] | trace FILE> | query blast-radius [PATH] --source MOD [--kind interface|body_only] [--commits N] | watch [--threshold F] [--sock PATH]]";

const HELP_MAIN: &str = concat!(
    "scry-cli ",
    env!("CARGO_PKG_VERSION"),
    " (headless)\n\
Deterministic architectural gate verifier, boundary divination engine, counterfactual\n\
blast-radius simulator, and petition governance cockpit CLI (zero GPUI / windowing deps).\n\
\n\
USAGE:\n\
    scry-cli [OPTIONS] <COMMAND>\n\
\n\
COMMANDS:\n\
    pierce         Decision-gate probe: verify boundary crossings / cut-sets (clear=0 | glamour=1 | unfathomed=3)\n\
    fathom         Depth & blast-radius traversal with K3 unfathomed frontier\n\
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

const HELP_PIERCE: &str = "\
scry-cli pierce (decision-gate probe) — Equivalence & concealed cut-set verification across a threshold (boundary crossing)

USAGE:
    scry-cli pierce [PATH] --source <MOD> --target <MOD> [OPTIONS]
    scry-cli pierce [PATH] --vows <WARDS_FILE> [--vow <ID>] [--commits <N>] [--format json]
    scry-cli pierce --before <TRACE_A> --after <TRACE_B> [--max-nodes <N>] [--format json]

OPTIONS:
    --source <MOD>                          Source module/crate/ward (required for repo mode)
    --target <MOD>                          Target module/crate/ward (required for repo mode)
    --vows <FILE>                           Verify `[[vow]]` invariants from `.scry-wards.toml` (vow = cross-cycle structural/behavioral invariant verified clear by scry pierce)
    --vow <ID>                              Restrict `--vows` verification to a specific vow ID (repeatable)
    --kind <ward|crate|trust_domain|repo>   Threshold (boundary crossing) kind [default: crate]
    --max-depth <N>                         Hard traversal depth cap [default: 16, max: 256]
    --max-nodes <N>                         Hard visited-node cap [default: 512, max: 65536]
    --commits <N>                           Number of git commits to index [default: 120]
    --opaque <MOD>                          Mark a module as opaque/quarantined (repeatable)
    --require-static-edges                  Fail unfathomed if multi-node repo has 0 static edges [default: on]
    --allow-empty-static-edges              Opt out of failing unfathomed on 0-edge synthetic graphs
    --before <FILE>                         Before trace file for trace equivalence check (requires --after)
    --after <FILE>                          After trace file for trace equivalence check (requires --before)
    --format <json>                         Output format [default: json]
    -h, --help                              Print help information

EXIT CODES:
    0    clear (proven equivalent / zero concealed cut-sets)
    1    glamour (concrete witness path or concealed cut-set found)
    2    CLI usage or input error
    3    unfathomed (K3 UNKNOWN: cap hit, opaque module, missing edge, or unknown endpoint)";

const HELP_FATHOM: &str = "\
scry-cli fathom (depth & blast-radius traversal) — Bounded dependency traversal with K3 unfathomed frontier

USAGE:
    scry-cli fathom [PATH] --source <MOD> [OPTIONS]

OPTIONS:
    --source <MOD>                          Starting module/crate name (required)
    --direction <reverse|forward|both>      Traversal direction [default: reverse]
    --max-depth <N>                         Hard traversal depth cap [default: 8, max: 256]
    --max-nodes <N>                         Hard visited-node cap [default: 256, max: 65536]
    --commits <N>                           Number of git commits to index [default: 120]
    --opaque <MOD>                          Mark a module as opaque/quarantined (repeatable)
    --require-static-edges                  Fail unfathomed if multi-node repo has 0 static edges [default: on]
    --allow-empty-static-edges              Opt out of failing unfathomed on 0-edge synthetic graphs
    --format <json>                         Output format [default: json]
    -h, --help                              Print help information

EXIT CODES:
    0    clear (exhaustive traversal completed within bounds)
    1    glamour (violating/affected nodes found)
    2    usage or I/O error
    3    unfathomed (K3 UNKNOWN: depth/node cap hit, opaque frontier, or unknown endpoint)";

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
        Verify crate cycles, non-dev test-support leaks, Ward DAG purity (`[[ward]]` /
        `[[forbidden_pattern]]`), `cloister` crossings, `vow` invariants, policy-file edits,
        and co-change omens (`--working-tree` also gates staged, unstaged, and untracked files)
        (cloister = stability-tier code boundary in .scry-wards.toml;
         vow = cross-cycle structural/behavioral invariant verified clear by scry pierce)
    petition <FILE>
        Validate and render a canonical `petition-brief/1` advisory card (pass `-` for stdin)
    fault-lines <FILE>
        Render rising-strain amber `fault`-lines (`leyline-strain/1`, cap=64; pass `-` for stdin)
        (fault = rising-strain precursor fault-line; strain = rolling precursor stress score;
         tremor = near-miss precursor tag on a passing run)
    lapses <FILE>
        Render `lapse` guard blind-spot dead-zone pockets (`summonr-lapse/1` or `summonr-lapses/1`, cap=64, #6366f1; pass `-` for stdin)
        (lapse = guard blind-spot dead-zone pocket where existing guards failed to catch a synthetic foil mutant)
    actuarial <FILE>
        Render Governance Cockpit reliability curve & `repute`/`stipend` headroom (`summonr-actuarial/1`, max 20 bins; pass `-` for stdin)
        (wager = optional calibrated confidence stake in [0.0, 1.0]; repute = deterministic actuarial
         calibration score; stipend = earned mana pool headroom <= owner_hard_ceiling;
         forfeit = immediate asymmetric penalty slashing stipend and snapping ward back to always)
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

fn require_non_empty_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    let Some(val) = args.get(idx) else {
        return Err(USAGE.to_string());
    };
    if val.is_empty() {
        return Err(format!("{flag} requires a non-empty value"));
    }
    Ok(val.as_str())
}

fn read_dom_input(file: &str, kind: &str) -> Result<String, String> {
    if file == "-" {
        let stdin = std::io::stdin();
        read_bounded_reader(stdin.lock(), "stdin", MAX_INPUT_BYTES)
            .map_err(|e| format!("failed to read {kind} from stdin: {e}"))
    } else {
        read_bounded_regular_file(Path::new(file), MAX_INPUT_BYTES)
            .map_err(|e| format!("failed to read {kind} `{file}`: {e}"))
    }
}

fn load_trace_file(path: &str) -> Result<ProofStrand, String> {
    let raw = read_bounded_regular_file(Path::new(path), MAX_INPUT_BYTES)
        .map_err(|e| format!("failed to read `{path}`: {e}"))?;
    let trimmed = raw.trim_start();
    let is_json = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || trimmed.starts_with('{')
        || trimmed.starts_with('[');
    if is_json {
        let is_scry_trace = serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| v.get("format").and_then(|f| f.as_str()).map(|s| s == "scry-trace/1"))
            .unwrap_or(false);
        if is_scry_trace {
            parse_scry_trace_json(path, &raw)
        } else {
            parse_lean_search_json(path, &raw)
        }
    } else {
        Ok(parse_lean_source(path, &raw))
    }
}

fn parse_poison_pill_args(tail: &[String]) -> Result<(String, String, MutationKind, usize), String> {
    let mut path: Option<String> = None;
    let mut source: Option<String> = None;
    let mut kind = MutationKind::InterfaceMutation;
    let mut commits = 120usize;
    let mut i = 0;
    while i < tail.len() {
        if tail[i] == "--source" {
            let val = require_non_empty_arg(tail, i + 1, "--source")?;
            source = Some(val.to_string());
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
            if path.is_some() {
                return Err(USAGE.to_string());
            }
            path = Some(tail[i].clone());
            i += 1;
        }
    }
    let Some(source) = source else {
        return Err(USAGE.to_string());
    };
    Ok((path.unwrap_or_else(|| ".".to_string()), source, kind, commits))
}

fn run_poison_pill(
    path: &str,
    source: &str,
    kind: MutationKind,
    commits: usize,
) -> Result<(String, i32), String> {
    let atlas = index_git_repo_headless(
        Path::new(path),
        commits,
        HeadlessIndexMode::TopologyAndHistory,
    )?;
    let last_idx = atlas.frames.len().saturating_sub(1);
    let graph = IndexedDependencyGraph::from_atlas(&atlas, last_idx);
    let src_id = graph
        .resolve_node_id(source)
        .map_err(|e| format!("{e} in repo `{}`", atlas.name))?;
    let report = graph.simulate_poison_pill(src_id, kind);
    let json = report.to_json(&graph);
    Ok((
        serde_json::to_string_pretty(&json).unwrap_or_else(|_| json.to_string()),
        0,
    ))
}

fn run_pierce_args(rest: &[String]) -> Result<(String, i32), String> {
    let mut path: Option<String> = None;
    let mut source: Option<String> = None;
    let mut target: Option<String> = None;
    let mut kind = ThresholdKind::Crate;
    let mut kind_set = false;
    let mut max_depth = DEFAULT_PIERCE_MAX_DEPTH;
    let mut max_depth_set = false;
    let mut max_nodes = DEFAULT_PIERCE_MAX_NODES;
    let mut max_nodes_set = false;
    let mut commits = 120usize;
    let mut opaque_modules: BTreeSet<String> = BTreeSet::new();
    let mut require_static_edges = true;
    let mut static_edges_flag_set = false;
    let mut before_file: Option<String> = None;
    let mut after_file: Option<String> = None;
    let mut vows_file: Option<String> = None;
    let mut vow_ids: BTreeSet<String> = BTreeSet::new();
    let mut i = 0;

    while i < rest.len() {
        match rest[i].as_str() {
            "--source" => {
                source = Some(require_non_empty_arg(rest, i + 1, "--source")?.to_string());
                i += 2;
            }
            "--target" => {
                target = Some(require_non_empty_arg(rest, i + 1, "--target")?.to_string());
                i += 2;
            }
            "--kind" => {
                let raw = rest.get(i + 1).ok_or_else(|| USAGE.to_string())?;
                kind = ThresholdKind::parse(raw)?;
                kind_set = true;
                i += 2;
            }
            "--max-depth" => {
                max_depth = rest
                    .get(i + 1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| USAGE.to_string())?;
                if max_depth > MAX_ALLOWED_DEPTH {
                    return Err(format!(
                        "--max-depth {max_depth} exceeds hard ceiling {MAX_ALLOWED_DEPTH}"
                    ));
                }
                max_depth_set = true;
                i += 2;
            }
            "--max-nodes" => {
                max_nodes = rest
                    .get(i + 1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| USAGE.to_string())?;
                if max_nodes > MAX_ALLOWED_NODES {
                    return Err(format!(
                        "--max-nodes {max_nodes} exceeds hard ceiling {MAX_ALLOWED_NODES}"
                    ));
                }
                max_nodes_set = true;
                i += 2;
            }
            "--commits" => {
                commits = rest
                    .get(i + 1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| USAGE.to_string())?
                    .max(1);
                i += 2;
            }
            "--opaque" => {
                opaque_modules.insert(require_non_empty_arg(rest, i + 1, "--opaque")?.to_string());
                i += 2;
            }
            "--require-static-edges" => {
                require_static_edges = true;
                static_edges_flag_set = true;
                i += 1;
            }
            "--allow-empty-static-edges" => {
                require_static_edges = false;
                static_edges_flag_set = true;
                i += 1;
            }
            "--before" => {
                before_file = Some(require_non_empty_arg(rest, i + 1, "--before")?.to_string());
                i += 2;
            }
            "--after" => {
                after_file = Some(require_non_empty_arg(rest, i + 1, "--after")?.to_string());
                i += 2;
            }
            "--vows" => {
                vows_file = Some(require_non_empty_arg(rest, i + 1, "--vows")?.to_string());
                i += 2;
            }
            "--vow" => {
                vow_ids.insert(require_non_empty_arg(rest, i + 1, "--vow")?.to_string());
                i += 2;
            }
            "--format" => {
                let fmt = rest.get(i + 1).ok_or_else(|| USAGE.to_string())?;
                if fmt != "json" {
                    return Err(format!("unsupported --format `{fmt}` (expected json)"));
                }
                i += 2;
            }
            flag if flag.starts_with('-') => return Err(USAGE.to_string()),
            pos => {
                if path.is_some() {
                    return Err(USAGE.to_string());
                }
                path = Some(pos.to_string());
                i += 1;
            }
        }
    }

    if before_file.is_some() != after_file.is_some() {
        return Err("both --before and --after must be specified together".to_string());
    }
    if before_file.is_some() && path.is_some() {
        return Err("positional PATH cannot be combined with --before/--after".to_string());
    }
    if !vow_ids.is_empty() && vows_file.is_none() {
        return Err("--vow requires --vows <WARDS_FILE>".to_string());
    }
    if vows_file.is_some() && before_file.is_some() {
        return Err("--vows cannot be combined with --before/--after".to_string());
    }
    if vows_file.is_some() && (source.is_some() || target.is_some()) {
        return Err("--vows cannot be combined with --source or --target".to_string());
    }
    if vows_file.is_some()
        && (kind_set || max_depth_set || max_nodes_set || !opaque_modules.is_empty() || static_edges_flag_set)
    {
        return Err(
            "--vows cannot be combined with --kind, --max-depth, --max-nodes, --opaque, --require-static-edges, or --allow-empty-static-edges"
                .to_string(),
        );
    }
    if before_file.is_some() && (source.is_some() || target.is_some()) {
        return Err("--before/--after cannot be combined with --source or --target".to_string());
    }
    let path = path.unwrap_or_else(|| ".".to_string());

    let cfg = PierceConfig {
        max_depth,
        max_nodes,
        max_pins: max_nodes,
        opaque_modules,
        unresolved_dynamic_nodes: BTreeSet::new(),
        require_static_edges,
    };

    if let Some(vf) = vows_file.as_deref() {
        let repo_root = Path::new(&path);
        let (wards, _resolved) = load_wards_file(repo_root, Path::new(vf))?;
        let _ = commits;
        let atlas = index_git_repo_deps_only(repo_root)?;
        let filter = if vow_ids.is_empty() {
            None
        } else {
            Some(&vow_ids)
        };
        let vows_report = evaluate_vows_on_atlas(&atlas, &wards, filter);
        let exit_code = vows_report.verdict.exit_code();
        return Ok((vows_report.to_json_pretty(), exit_code));
    }

    let report = if let (Some(bf), Some(af)) = (before_file.as_deref(), after_file.as_deref()) {
        let before = load_trace_file(bf)?;
        let after = load_trace_file(af)?;
        let threshold = Threshold::new(bf, af, kind);
        pierce_traces(&before, &after, &threshold, &cfg)
    } else {
        let Some(src) = source else {
            return Err(USAGE.to_string());
        };
        let Some(dst) = target else {
            return Err(USAGE.to_string());
        };
        let repo_root = Path::new(&path);
        let threshold = Threshold::new(src, dst, kind);
        let wards_for_ward = if kind == ThresholdKind::Ward {
            let default_wards = repo_root.join(DEFAULT_WARDS_FILENAME);
            if std::fs::symlink_metadata(&default_wards).is_ok() {
                Some(load_wards_file(repo_root, Path::new(DEFAULT_WARDS_FILENAME))?.0)
            } else {
                None
            }
        } else {
            None
        };
        let _ = commits;
        let atlas = index_git_repo_deps_only(repo_root)?;
        if let Some(wards) = wards_for_ward {
            pierce_ward_with_wards(&atlas, &threshold, &cfg, &wards)
        } else {
            pierce_repo_atlas(&atlas, &threshold, &cfg)
        }
    };

    let exit_code = report.verdict.exit_code();
    let json = report.to_json();
    let pretty = serde_json::to_string_pretty(&json).unwrap_or_else(|_| json.to_string());
    Ok((pretty, exit_code))
}

fn run_fathom_args(rest: &[String]) -> Result<(String, i32), String> {
    let mut path: Option<String> = None;
    let mut source: Option<String> = None;
    let mut direction = FathomDirection::Reverse;
    let mut max_depth = DEFAULT_FATHOM_MAX_DEPTH;
    let mut max_nodes = DEFAULT_FATHOM_MAX_NODES;
    let mut commits = 120usize;
    let mut opaque_modules: BTreeSet<String> = BTreeSet::new();
    let mut require_static_edges = true;
    let mut i = 0;

    while i < rest.len() {
        match rest[i].as_str() {
            "--source" => {
                source = Some(require_non_empty_arg(rest, i + 1, "--source")?.to_string());
                i += 2;
            }
            "--direction" => {
                let raw = rest.get(i + 1).ok_or_else(|| USAGE.to_string())?;
                direction = FathomDirection::parse(raw)?;
                i += 2;
            }
            "--max-depth" => {
                max_depth = rest
                    .get(i + 1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| USAGE.to_string())?;
                if max_depth > MAX_ALLOWED_DEPTH {
                    return Err(format!(
                        "--max-depth {max_depth} exceeds hard ceiling {MAX_ALLOWED_DEPTH}"
                    ));
                }
                i += 2;
            }
            "--max-nodes" => {
                max_nodes = rest
                    .get(i + 1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| USAGE.to_string())?;
                if max_nodes > MAX_ALLOWED_NODES {
                    return Err(format!(
                        "--max-nodes {max_nodes} exceeds hard ceiling {MAX_ALLOWED_NODES}"
                    ));
                }
                i += 2;
            }
            "--commits" => {
                commits = rest
                    .get(i + 1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| USAGE.to_string())?
                    .max(1);
                i += 2;
            }
            "--opaque" => {
                opaque_modules.insert(require_non_empty_arg(rest, i + 1, "--opaque")?.to_string());
                i += 2;
            }
            "--require-static-edges" => {
                require_static_edges = true;
                i += 1;
            }
            "--allow-empty-static-edges" => {
                require_static_edges = false;
                i += 1;
            }
            "--format" => {
                let fmt = rest.get(i + 1).ok_or_else(|| USAGE.to_string())?;
                if fmt != "json" {
                    return Err(format!("unsupported --format `{fmt}` (expected json)"));
                }
                i += 2;
            }
            flag if flag.starts_with('-') => return Err(USAGE.to_string()),
            pos => {
                if path.is_some() {
                    return Err(USAGE.to_string());
                }
                path = Some(pos.to_string());
                i += 1;
            }
        }
    }

    let path = path.unwrap_or_else(|| ".".to_string());
    let Some(src) = source else {
        return Err(USAGE.to_string());
    };
    let _ = commits;
    let atlas = index_git_repo_deps_only(Path::new(&path))?;
    let cfg = FathomConfig {
        max_depth,
        max_nodes,
        direction,
        opaque_modules,
        violating_modules: BTreeSet::new(),
        require_static_edges,
    };
    let report = fathom_repo_atlas(&atlas, &src, &cfg);
    let exit_code = report.verdict.exit_code();
    let json = report.to_json();
    let pretty = serde_json::to_string_pretty(&json).unwrap_or_else(|_| json.to_string());
    Ok((pretty, exit_code))
}

const DEFAULT_WATCH_CLIENT_TIMEOUT_MS: u64 = 5_000;
const MIN_WATCH_CLIENT_TIMEOUT_MS: u64 = 50;
const MAX_WATCH_CLIENT_TIMEOUT_MS: u64 = 300_000;

fn watch_client_read_timeout() -> std::time::Duration {
    let ms = std::env::var("SCRY_WATCH_CLIENT_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(MIN_WATCH_CLIENT_TIMEOUT_MS, MAX_WATCH_CLIENT_TIMEOUT_MS))
        .unwrap_or(DEFAULT_WATCH_CLIENT_TIMEOUT_MS);
    std::time::Duration::from_millis(ms)
}

fn watch_ingest_error_payload(reason: &str, detail: &str) -> serde_json::Value {
    serde_json::json!({
        "format": "scry-interrupt/1",
        "action": "warn_ingest_error",
        "reason": reason,
        "detail": scry_core::sanitize_display_text(detail),
    })
}

fn emit_watch_json_line(
    stdout: &mut std::io::StdoutLock<'_>,
    line: &str,
) -> Result<bool, String> {
    if let Err(e) = writeln!(stdout, "{line}").and_then(|_| stdout.flush()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            return Ok(true);
        }
        return Err(format!("stdout write error: {e}"));
    }
    Ok(false)
}

#[cfg(unix)]
mod unix_watch {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    pub static WATCH_SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
    static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }

    extern "C" fn handle_watch_shutdown_signal(_sig: i32) {
        WATCH_SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    pub fn install_shutdown_handlers() {
        WATCH_SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
        // SAFETY: `handle_watch_shutdown_signal` only performs an async-signal-safe atomic store.
        unsafe {
            signal(SIGINT, handle_watch_shutdown_signal);
            signal(SIGTERM, handle_watch_shutdown_signal);
        }
    }

    pub struct SocketCleanupGuard(PathBuf);

    impl Drop for SocketCleanupGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct StageDirGuard {
        dir: PathBuf,
        sock: PathBuf,
    }

    impl Drop for StageDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.sock);
            let _ = std::fs::remove_dir(&self.dir);
        }
    }

    /// Bind a Unix domain socket inside a freshly created `0700` staging directory,
    /// restrict the socket to `0600` before it is visible, and atomically rename it
    /// to `sock_path` so there is never a bind-before-chmod race window.
    pub fn bind_private_unix_socket(
        sock_path: &str,
    ) -> Result<(UnixListener, SocketCleanupGuard), String> {
        match std::fs::symlink_metadata(sock_path) {
            Ok(meta) => {
                if meta.file_type().is_socket() {
                    std::fs::remove_file(sock_path).map_err(|e| {
                        format!("cannot remove stale unix socket {sock_path}: {e}")
                    })?;
                } else {
                    return Err(format!(
                        "refusing to unlink non-socket path `{sock_path}` (existing path is not a unix socket)"
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("cannot inspect unix socket path `{sock_path}`: {e}"));
            }
        }

        let sock_pb = Path::new(sock_path);
        let parent_dir = sock_pb
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stage_name = format!(".s{:x}-{:x}", std::process::id(), seq);
        let stage_dir = parent_dir.join(stage_name);

        let mut dir_builder = std::fs::DirBuilder::new();
        dir_builder.mode(0o700);
        dir_builder.create(&stage_dir).map_err(|e| {
            format!("cannot bind unix socket {sock_path}: failed to create 0700 staging dir: {e}")
        })?;
        let staged_sock = stage_dir.join("s");
        let _stage_guard = StageDirGuard {
            dir: stage_dir.clone(),
            sock: staged_sock.clone(),
        };

        std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |e| format!("cannot set 0700 permissions on staging dir for {sock_path}: {e}"),
        )?;

        let listener = UnixListener::bind(&staged_sock)
            .map_err(|e| format!("cannot bind unix socket {sock_path}: {e}"))?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| format!("cannot set 0600 permissions on unix socket {sock_path}: {e}"),
        )?;
        std::fs::rename(&staged_sock, sock_pb)
            .map_err(|e| format!("cannot publish unix socket {sock_path}: {e}"))?;

        Ok((listener, SocketCleanupGuard(sock_pb.to_path_buf())))
    }
}

fn run_watch(threshold: f32, sock: Option<&str>) -> Result<(), String> {
    let cfg = WatchConfig {
        beta1_threshold: threshold,
        interrupt_on_hold: true,
    };
    let mut watcher = LiveWatcher::new("live-stream", cfg);
    let mut stdout = std::io::stdout().lock();

    let mut process_reader = |reader: &mut dyn BufRead, is_socket: bool| -> Result<bool, String> {
        let mut buf: Vec<u8> = Vec::new();
        let cap = (MAX_WATCH_LINE_BYTES + 1) as u64;
        loop {
            buf.clear();
            let n = match (&mut *reader).take(cap).read_until(b'\n', &mut buf) {
                Ok(n) => n,
                Err(e)
                    if is_socket
                        && matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                {
                    let alert = watch_ingest_error_payload(
                        "client_timeout",
                        "watch client read timed out",
                    );
                    let broken = emit_watch_json_line(&mut stdout, &alert.to_string())?;
                    return Ok(broken);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    #[cfg(unix)]
                    if unix_watch::WATCH_SHUTDOWN_REQUESTED
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        return Ok(false);
                    }
                    continue;
                }
                Err(e) => return Err(format!("read error: {e}")),
            };
            if n == 0 {
                break;
            }
            if buf.len() > MAX_WATCH_LINE_BYTES {
                // Drain the remainder of this oversized line up to '\n' or EOF with O(1) memory.
                if !buf.ends_with(b"\n") {
                    loop {
                        let avail = match reader.fill_buf() {
                            Ok(avail) => avail,
                            Err(e)
                                if is_socket
                                    && matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                            {
                                let alert = watch_ingest_error_payload(
                                    "client_timeout",
                                    "watch client timed out while draining oversized line",
                                );
                                let broken = emit_watch_json_line(&mut stdout, &alert.to_string())?;
                                return Ok(broken);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(format!("read error: {e}")),
                        };
                        if avail.is_empty() {
                            break;
                        }
                        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                            reader.consume(pos + 1);
                            break;
                        }
                        let len = avail.len();
                        reader.consume(len);
                    }
                }
                let alert = watch_ingest_error_payload(
                    "line_too_large",
                    &format!("NDJSON line exceeds {MAX_WATCH_LINE_BYTES} byte cap"),
                );
                if emit_watch_json_line(&mut stdout, &alert.to_string())? {
                    return Ok(true);
                }
                continue;
            }
            let Ok(line) = std::str::from_utf8(&buf) else {
                let alert = watch_ingest_error_payload(
                    "invalid_utf8",
                    "NDJSON line is not valid UTF-8",
                );
                if emit_watch_json_line(&mut stdout, &alert.to_string())? {
                    return Ok(true);
                }
                continue;
            };
            match watcher.ingest_line(line) {
                Ok(alerts) => {
                    for alert in alerts {
                        if emit_watch_json_line(&mut stdout, &alert.payload.to_string())? {
                            return Ok(true);
                        }
                    }
                }
                Err(err) => {
                    let alert = watch_ingest_error_payload("malformed_event", &err);
                    if emit_watch_json_line(&mut stdout, &alert.to_string())? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    };

    if let Some(sock_path) = sock {
        #[cfg(unix)]
        {
            unix_watch::install_shutdown_handlers();
            let (listener, _sock_guard) = unix_watch::bind_private_unix_socket(sock_path)?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("cannot configure unix socket {sock_path}: {e}"))?;
            let client_timeout = watch_client_read_timeout();

            loop {
                if unix_watch::WATCH_SHUTDOWN_REQUESTED.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let _ = stream.set_nonblocking(false);
                        stream.set_read_timeout(Some(client_timeout)).map_err(|e| {
                            format!("cannot set read timeout on unix socket client: {e}")
                        })?;
                        let mut reader = BufReader::new(stream);
                        if process_reader(&mut reader, true)? {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Err(e) => return Err(format!("socket accept error: {e}")),
                }
            }
            let _ = emit_watch_json_line(&mut stdout, &watcher.final_digest_json().to_string())?;
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err("unix domain sockets are only supported on unix targets".into());
        }
    } else {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let _ = process_reader(&mut reader, false)?;
        let _ = emit_watch_json_line(&mut stdout, &watcher.final_digest_json().to_string())?;
    }
    Ok(())
}

fn dispatch(args: &[String]) -> Result<(String, i32), String> {
    let Some((first, rest)) = args.split_first() else {
        return Err(USAGE.to_string());
    };
    match first.as_str() {
        "--help" | "-h" if rest.is_empty() => Ok((HELP_MAIN.to_string(), 0)),
        "help" => match rest {
            [] => Ok((HELP_MAIN.to_string(), 0)),
            [cmd] => match cmd.as_str() {
                "pierce" => Ok((HELP_PIERCE.to_string(), 0)),
                "fathom" => Ok((HELP_FATHOM.to_string(), 0)),
                "query" => Ok((HELP_QUERY.to_string(), 0)),
                "dom" | "digest" => Ok((HELP_DOM.to_string(), 0)),
                "watch" => Ok((HELP_WATCH.to_string(), 0)),
                _ => Err(USAGE.to_string()),
            },
            _ => Err(USAGE.to_string()),
        },
        "--version" | "-V" if rest.is_empty() => Ok((VERSION.to_string(), 0)),
        "pierce" => {
            if has_help_flag(rest) {
                return Ok((HELP_PIERCE.to_string(), 0));
            }
            run_pierce_args(rest)
        }
        "fathom" => {
            if has_help_flag(rest) {
                return Ok((HELP_FATHOM.to_string(), 0));
            }
            run_fathom_args(rest)
        }
        "query" => {
            if has_help_flag(rest) {
                return Ok((HELP_QUERY.to_string(), 0));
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
                return Ok((HELP_DOM.to_string(), 0));
            }
            let Some((sub, tail)) = rest.split_first() else {
                return Err(USAGE.to_string());
            };
            match sub.as_str() {
                "repo" => {
                    let mut path: Option<String> = None;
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
                            focus = Some(require_non_empty_arg(tail, i + 1, "--focus")?.to_string());
                            i += 2;
                        } else if tail[i] == "--focus-file" {
                            focus_file = Some(
                                require_non_empty_arg(tail, i + 1, "--focus-file")?.to_string(),
                            );
                            i += 2;
                        } else if tail[i].starts_with('-') {
                            return Err(USAGE.to_string());
                        } else {
                            if path.is_some() {
                                return Err(USAGE.to_string());
                            }
                            path = Some(tail[i].clone());
                            i += 1;
                        }
                    }
                    if focus.is_some() && focus_file.is_some() {
                        return Err("--focus and --focus-file cannot be combined".to_string());
                    }
                    let path = path.unwrap_or_else(|| ".".to_string());
                    let atlas = index_git_repo_headless(
                        Path::new(&path),
                        commits,
                        HeadlessIndexMode::HistoryAndHeadLoc,
                    )?;
                    if let Some(rel) = focus_file.as_deref() {
                        Ok((digest_repo_file_pretty(&atlas, rel)?, 0))
                    } else {
                        Ok((digest_repo_pretty(&atlas, focus.as_deref()), 0))
                    }
                }
                "check-diff" => {
                    let mut path: Option<String> = None;
                    let mut base = "origin/master".to_string();
                    let mut commits = 300usize;
                    let mut min_weight = 8u32;
                    let mut working_tree = false;
                    let mut wards_file: Option<String> = None;
                    let mut i = 0;
                    while i < tail.len() {
                        if tail[i] == "--base" {
                            base = tail.get(i + 1).ok_or_else(|| USAGE.to_string())?.clone();
                            validate_git_base_ref(&base)?;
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
                            wards_file =
                                Some(require_non_empty_arg(tail, i + 1, "--wards")?.to_string());
                            i += 2;
                        } else if tail[i].starts_with('-') {
                            return Err(USAGE.to_string());
                        } else {
                            if path.is_some() {
                                return Err(USAGE.to_string());
                            }
                            path = Some(tail[i].clone());
                            i += 1;
                        }
                    }
                    let path = path.unwrap_or_else(|| ".".to_string());
                    let opts = CheckDiffOptions {
                        working_tree,
                        wards_path: wards_file.as_deref().map(Path::new),
                    };
                    let (out, ok) = check_diff_repo_with_options_pretty(
                        Path::new(&path),
                        &base,
                        commits,
                        min_weight,
                        &opts,
                    )?;
                    Ok((out, if ok { 0 } else { 1 }))
                }
                "petition" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        let raw = read_dom_input(file, "petition brief")?;
                        Ok((digest_petition_brief_pretty(&raw)?, 0))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "fault-lines" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        let raw = read_dom_input(file, "strain file")?;
                        Ok((digest_fault_lines_pretty(&raw)?, 0))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "lapses" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        let raw = read_dom_input(file, "lapse file")?;
                        Ok((digest_lapses_pretty(&raw)?, 0))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "actuarial" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        let raw = read_dom_input(file, "actuarial file")?;
                        Ok((digest_actuarial_pretty(&raw)?, 0))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "poison-pill" => {
                    let (path, source, kind, commits) = parse_poison_pill_args(tail)?;
                    run_poison_pill(&path, &source, kind, commits)
                }
                "raft" if tail.is_empty() => {
                    let proof = generate_raft_livelock();
                    let ens = generate_raft_ensemble();
                    let pf = compute_phase_field(&ens);
                    let base = generate_raft_jitter_baseline();
                    Ok((digest_trace_pretty(&proof, Some(&pf), Some(&base)), 0))
                }
                "siege" if tail.is_empty() => {
                    let cfg = SiegeConfig::default();
                    let proof = generate_siege_active(&cfg);
                    let mut ens = generate_siege_ensemble(&cfg);
                    ens.push(proof.clone());
                    let pf = compute_phase_field(&ens);
                    let base = generate_siege_baseline(&cfg);
                    Ok((digest_trace_pretty(&proof, Some(&pf), Some(&base)), 0))
                }
                "lean" => match tail {
                    [] | [..] if tail.is_empty() || tail == ["--demo"] => {
                        let proof = demo_euclid_ai_search();
                        let base = demo_euclid_human_proof();
                        Ok((digest_trace_pretty(&proof, None, Some(&base)), 0))
                    }
                    [flag] if flag == "--erdos" => {
                        let proof = generate_erdos_szekeres_search();
                        let mut ens = generate_erdos_ensemble();
                        ens.push(proof.clone());
                        let pf = compute_phase_field(&ens);
                        let base = generate_erdos_szekeres_human_baseline();
                        Ok((digest_trace_pretty(&proof, Some(&pf), Some(&base)), 0))
                    }
                    [file] if !file.starts_with('-') => {
                        let proof = load_trace_file(file)?;
                        Ok((digest_trace_pretty(&proof, None, None), 0))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "trace" => match tail {
                    [file] if !file.starts_with('-') => {
                        let proof = load_trace_file(file)?;
                        Ok((digest_trace_pretty(&proof, None, None), 0))
                    }
                    _ => Err(USAGE.to_string()),
                },
                _ => Err(USAGE.to_string()),
            }
        }
        "watch" => {
            if has_help_flag(rest) {
                return Ok((HELP_WATCH.to_string(), 0));
            }
            let mut threshold = 0.75_f32;
            let mut sock: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--threshold" {
                    let raw_val = rest.get(i + 1).ok_or_else(|| USAGE.to_string())?;
                    let parsed = raw_val.parse::<f32>().map_err(|_| {
                        format!(
                            "invalid --threshold `{raw_val}`: expected finite number in [0.0, 1.0]"
                        )
                    })?;
                    if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
                        return Err(format!(
                            "invalid --threshold `{raw_val}`: must be finite and within [0.0, 1.0]"
                        ));
                    }
                    threshold = parsed.clamp(0.05, 1.0);
                    i += 2;
                } else if rest[i] == "--sock" {
                    sock = Some(require_non_empty_arg(rest, i + 1, "--sock")?.to_string());
                    i += 2;
                } else {
                    return Err(USAGE.to_string());
                }
            }
            run_watch(threshold, sock.as_deref())?;
            Ok((String::new(), 0))
        }
        _ => Err(USAGE.to_string()),
    }
}

fn write_stdout_line(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{text}")?;
    out.flush()
}

fn decode_cli_args_os<I: IntoIterator<Item = std::ffi::OsString>>(
    iter: I,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (idx, arg) in iter.into_iter().enumerate() {
        match arg.into_string() {
            Ok(s) => out.push(s),
            Err(_) => {
                return Err(format!("CLI argument #{idx} contains invalid UTF-8"));
            }
        }
    }
    Ok(out)
}

fn main() {
    let raw_args = match decode_cli_args_os(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "scry-cli: {e}");
            std::process::exit(2);
        }
    };
    match dispatch(&raw_args) {
        Ok((out, exit_code)) => {
            if !out.is_empty() {
                if let Err(e) = write_stdout_line(&out) {
                    if e.kind() == std::io::ErrorKind::BrokenPipe {
                        std::process::exit(0);
                    }
                    let _ = writeln!(std::io::stderr(), "scry-cli: failed writing stdout: {e}");
                    std::process::exit(2);
                }
            }
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "scry-cli: {e}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn make_mini_workspace() -> TempDirGuard {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scry-whet-cli-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("crate_a/src")).unwrap();
        std::fs::create_dir_all(dir.join("crate_b/src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("crate_a/Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_b = { path = \"../crate_b\" }\n",
        )
        .unwrap();
        std::fs::write(dir.join("crate_a/src/lib.rs"), "pub fn a() -> i32 { crate_b::b() }\n")
            .unwrap();
        std::fs::write(
            dir.join("crate_b/Cargo.toml"),
            "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("crate_b/src/lib.rs"), "pub fn b() -> i32 { 42 }\n").unwrap();
        std::fs::write(
            dir.join(".scry-wards.toml"),
            r#"
[[cloister]]
name = "a_tier"
paths = ["crate_a/**"]
tier = "outer"

[[cloister]]
name = "b_tier"
paths = ["crate_b/**"]
tier = "millenarian"

[[vow]]
id = "vow-ab"
source = "crate_a"
target = "crate_b"
kind = "crate"

[[vow]]
id = "vow-ba"
source = "crate_b"
target = "crate_a"
kind = "crate"
"#,
        )
        .unwrap();

        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@localhost")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@localhost")
                .status()
                .expect("git command");
            assert!(status.success(), "git {:?} failed", args);
        };
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        TempDirGuard(dir)
    }

    #[test]
    fn whet_cli_parse_poison_pill_args_and_run() {
        // Kills foil-scry-fda15b12, foil-scry-1b1043b5, foil-scry-983a62db,
        // foil-scry-97548fa0, foil-scry-33cf5c3a, foil-scry-32c998fd
        let (path, source, kind, commits) = parse_poison_pill_args(&s(&[
            "repo_dir",
            "--source",
            "crate_b",
            "--kind",
            "body_only",
            "--commits",
            "7",
        ]))
        .expect("valid poison-pill args must parse");
        assert_eq!(path, "repo_dir");
        assert_eq!(source, "crate_b");
        assert_eq!(kind, MutationKind::BodyOnlyMutation);
        assert_eq!(commits, 7);
        assert!(parse_poison_pill_args(&s(&["repo_dir"])).is_err());

        // Kills foil-scry-f2686b2d (last_idx saturating_sub(1) -> saturating_add(1))
        let ws = make_mini_workspace();
        let ws_str = ws.0.to_str().unwrap();
        let (out, code) = dispatch(&s(&[
            "query",
            "blast-radius",
            ws_str,
            "--source",
            "crate_b",
            "--commits",
            "2",
        ]))
        .expect("query blast-radius must succeed");
        assert_eq!(code, 0);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["source_name"].as_str(), Some("crate_b"));
    }

    #[test]
    fn whet_cli_help_version_and_builtins() {
        // Kills foil-scry-e4466029, foil-scry-f1662ef6
        let (help, code) = dispatch(&s(&["--help"])).unwrap();
        assert_eq!(code, 0);
        assert!(help.contains("USAGE:"));
        let (ver, code) = dispatch(&s(&["--version"])).unwrap();
        assert_eq!(code, 0);
        assert!(ver.starts_with("scry-cli "));

        // Kills foil-scry-980a7e1f (raft), foil-scry-f443ae6d (siege)
        // Also verifies bb-r23-0012: dom raft reports exact 80-run ensemble without double-counting active trace.
        let (raft, code) = dispatch(&s(&["dom", "raft"])).unwrap();
        assert_eq!(code, 0);
        let raft_json: serde_json::Value = serde_json::from_str(&raft).unwrap();
        assert_eq!(raft_json["ashby_phase"]["runs"], 80);
        assert_eq!(raft_json["ashby_phase"]["qed"], 48);
        assert_eq!(raft_json["ashby_phase"]["hold"], 22);
        assert_eq!(raft_json["ashby_phase"]["quarantine"], 10);
        let (siege, code) = dispatch(&s(&["dom", "siege"])).unwrap();
        assert_eq!(code, 0);
        assert!(siege.contains('{'));

        // Kills foil-scry-47fbf1dd (lean --demo), foil-scry-62076080 (lean --erdos)
        let (demo, code) = dispatch(&s(&["dom", "lean", "--demo"])).unwrap();
        assert_eq!(code, 0);
        let (erdos, code) = dispatch(&s(&["dom", "lean", "--erdos"])).unwrap();
        assert_eq!(code, 0);
        assert_ne!(demo, erdos, "--erdos must not alias --demo");
    }

    #[test]
    fn whet_cli_pierce_flags_vows_and_traces() {
        let ws = make_mini_workspace();
        let ws_str = ws.0.to_str().unwrap();

        // Kills foil-scry-9cf3e831 (--source), foil-scry-735ae293 (--target),
        // foil-scry-1b350515 (--kind), foil-scry-848ada74 (--max-depth),
        // foil-scry-6952cfc3 (--max-nodes), foil-scry-892945d0 (--commits),
        // foil-scry-072ce69d (--opaque), foil-scry-94025d75 (--format),
        // foil-scry-3f68a197 (fmt != "json"),
        // foil-scry-21afe644 (kind == Ward), foil-scry-8de350fd (v.source == threshold.source),
        // foil-scry-cacb2fec (!invs.is_empty())
        let (out, code) = dispatch(&s(&[
            "pierce",
            ws_str,
            "--source",
            "crate_b",
            "--target",
            "crate_a",
            "--kind",
            "ward",
            "--max-depth",
            "4",
            "--max-nodes",
            "32",
            "--commits",
            "2",
            "--opaque",
            "crate_b",
            "--format",
            "json",
        ]))
        .expect("pierce with all flags must succeed");
        assert_eq!(
            code, 3,
            "marking source crate_b opaque on non-reachable target must yield unfathomed (exit 3), not clear"
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let invs = v["threshold"]["invariants"]
            .as_array()
            .expect("ward threshold must attach matching vow invariants");
        assert_eq!(
            invs,
            &vec![serde_json::json!("vow-ba")],
            "ward pierce must attach only matching vow-ba invariant"
        );

        // Kills foil-scry-fb573b26 (--vows), foil-scry-177c7402 (vow_ids.is_empty())
        let (vows_all, _code) = dispatch(&s(&[
            "pierce",
            ws_str,
            "--vows",
            ".scry-wards.toml",
            "--commits",
            "2",
            "--format",
            "json",
        ]))
        .expect("pierce --vows must succeed");
        let va: serde_json::Value = serde_json::from_str(&vows_all).unwrap();
        assert_eq!(
            va["vow_results"].as_array().map(|a| a.len()),
            Some(2),
            "unfiltered --vows must evaluate all 2 vows"
        );

        // Kills foil-scry-b637170c (--vow)
        let (vows_one, _code) = dispatch(&s(&[
            "pierce",
            ws_str,
            "--vows",
            ".scry-wards.toml",
            "--vow",
            "vow-ba",
            "--commits",
            "2",
        ]))
        .expect("pierce --vows --vow must succeed");
        let vo: serde_json::Value = serde_json::from_str(&vows_one).unwrap();
        let vo_arr = vo["vow_results"].as_array().unwrap();
        assert_eq!(vo_arr.len(), 1);
        assert_eq!(vo_arr[0]["id"].as_str(), Some("vow-ba"));

        // Kills foil-scry-78b40685 (--before), foil-scry-17ecadbc (--after),
        // foil-scry-af22adc6 (before_file.is_some() != after_file.is_some())
        let trace_path = ws.0.join("trace.json");
        std::fs::write(
            &trace_path,
            r#"{"format":"scry-trace/1","theorem":"t","nodes":[{"id":0,"kind":"root","title":"r"}],"links":[]}"#,
        )
        .unwrap();
        let tp = trace_path.to_str().unwrap();
        let (_out, code) =
            dispatch(&s(&["pierce", "--before", tp, "--after", tp, "--max-nodes", "16"]))
                .expect("pierce --before/--after must succeed");
        assert_eq!(code, 0);
        let half_err = dispatch(&s(&["pierce", "--before", tp])).unwrap_err();
        assert!(half_err.contains("--before") && half_err.contains("--after"));
    }

    #[test]
    fn whet_cli_fathom_flags() {
        let ws = make_mini_workspace();
        let ws_str = ws.0.to_str().unwrap();

        // Kills foil-scry-aee88bea (--source), foil-scry-d2010564 (--direction),
        // foil-scry-b3fff46a (--max-depth), foil-scry-118f5b5b (--max-nodes),
        // foil-scry-5c24b697 (--commits), foil-scry-b7c43dc2 (--opaque),
        // foil-scry-db139734 (--format), foil-scry-35ef0315 (fmt != "json")
        let (out, code) = dispatch(&s(&[
            "fathom",
            ws_str,
            "--source",
            "crate_b",
            "--direction",
            "reverse",
            "--max-depth",
            "4",
            "--max-nodes",
            "32",
            "--commits",
            "2",
            "--opaque",
            "crate_a",
            "--format",
            "json",
        ]))
        .expect("fathom with all flags must succeed");
        assert_eq!(
            code, 3,
            "reverse fathom from crate_b hitting opaque crate_a must return unfathomed (exit 3)"
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["verdict"].as_str(), Some("unfathomed"));
        assert_eq!(
            v["source"].as_str(),
            Some("crate_b"),
            "fathom must record parsed --source crate_b, not --source"
        );
    }

    #[test]
    fn whet_cli_dom_repo_and_check_diff_flags() {
        let ws = make_mini_workspace();
        let ws_str = ws.0.to_str().unwrap();

        // Kills foil-scry-a6d15ed8 (--commits eq), foil-scry-53c72f4e (--commits i+1),
        // foil-scry-032c6cc9 (--focus eq), foil-scry-b5ca76f2 (--focus i+1)
        let (out, code) = dispatch(&s(&[
            "dom", "repo", ws_str, "--commits", "2", "--focus", "crate_a",
        ]))
        .expect("dom repo --commits --focus must succeed");
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["focused"]["module"].as_str(),
            Some("crate_a"),
            "dom repo --focus must resolve crate_a, not --focus"
        );

        // Kills foil-scry-68110548 (--focus-file eq), foil-scry-2d3dfd66 (--focus-file i+1)
        let (out_f, code_f) = dispatch(&s(&[
            "dom",
            "repo",
            ws_str,
            "--commits",
            "2",
            "--focus-file",
            "crate_a/src/lib.rs",
        ]))
        .expect("dom repo --focus-file must succeed");
        assert_eq!(code_f, 0);
        assert!(out_f.contains("crate_a/src/lib.rs"));

        // Kills foil-scry-41a47423 (--base eq), foil-scry-ea59dc82 (--base i+1),
        // foil-scry-521b9f7d (--commits eq), foil-scry-9fd61db4 (--commits i+1),
        // foil-scry-0295b6d6 (--min-weight eq), foil-scry-0e9445fa (--min-weight i+1),
        // foil-scry-0a402962 (--wards eq), foil-scry-f1f2beca (--wards i+1)
        let (cd_out, _cd_code) = dispatch(&s(&[
            "dom",
            "check-diff",
            ws_str,
            "--base",
            "HEAD",
            "--commits",
            "2",
            "--min-weight",
            "4",
            "--wards",
            ".scry-wards.toml",
        ]))
        .expect("dom check-diff with all flags must succeed");
        let cd: serde_json::Value = serde_json::from_str(&cd_out).unwrap();
        assert_eq!(cd["base"].as_str(), Some("HEAD"));
    }

    #[test]
    fn whet_cli_watch_flag_parsing() {
        // Kills foil-scry-0b3af966 (--threshold eq), foil-scry-c3ddaacb (--threshold i+1),
        // foil-scry-af34fb32 (--sock eq), foil-scry-cdbc57ac (--sock i+1)
        let bad_sock = "/nonexistent_scry_whet_dir_xyz/test.sock";
        let err = dispatch(&s(&[
            "watch",
            "--threshold",
            "0.5",
            "--sock",
            bad_sock,
        ]))
        .expect_err("binding a nonexistent socket dir must fail");
        assert!(
            err.contains(bad_sock),
            "error must reference the parsed --sock path `{bad_sock}`, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn r19_0009_decode_cli_args_os_rejects_non_utf8_cleanly() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad = vec![OsString::from("pierce"), OsString::from_vec(vec![0xff, 0xfe])];
        let err = decode_cli_args_os(bad).expect_err("non-UTF-8 arg must return Err, not panic");
        assert!(err.contains("invalid UTF-8"), "got: {err}");
    }

    #[test]
    fn r23_fuzz_0007_cli_rejects_conflicting_flags_empty_values_and_help_trailing_args() {
        // Conflicting pierce mode flags must fail with usage/error instead of silently ignoring flags.
        let err = dispatch(&s(&[
            "pierce",
            ".",
            "--vows",
            ".scry-wards.toml",
            "--source",
            "a",
            "--target",
            "b",
        ]))
        .expect_err("pierce --vows + --source/--target must be rejected");
        assert!(err.contains("--vows"), "got: {err}");

        let err = dispatch(&s(&[
            "pierce",
            "--before",
            "a.json",
            "--after",
            "b.json",
            "--source",
            "a",
        ]))
        .expect_err("pierce --before/--after + --source must be rejected");
        assert!(err.contains("--before/--after"), "got: {err}");

        // Conflicting dom repo --focus + --focus-file must be rejected.
        let err = dispatch(&s(&[
            "dom",
            "repo",
            ".",
            "--focus",
            "scry-core",
            "--focus-file",
            "scry-core/src/lib.rs",
        ]))
        .expect_err("dom repo --focus + --focus-file must be rejected");
        assert!(err.contains("--focus"), "got: {err}");

        // Trailing garbage after `help <cmd>` must be rejected.
        assert!(dispatch(&s(&["help", "pierce", "extra-garbage"])).is_err());
        assert!(dispatch(&s(&["help", "dom", "--bogus"])).is_err());

        // Empty string flag values must be rejected cleanly.
        assert!(dispatch(&s(&["pierce", "--source", "", "--target", "b"])).is_err());
        assert!(dispatch(&s(&["fathom", "--source", ""])).is_err());
        assert!(dispatch(&s(&["query", "blast-radius", "--source", ""])).is_err());
        assert!(dispatch(&s(&["watch", "--sock", ""])).is_err());
    }
}
