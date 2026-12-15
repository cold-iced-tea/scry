use scry_core::{
    compute_phase_field, demo_euclid_ai_search, demo_euclid_human_proof, digest_actuarial_pretty,
    digest_check_diff_with_options_pretty, digest_fault_lines_pretty, digest_lapses_pretty,
    digest_petition_brief_pretty, digest_repo_file_pretty, digest_repo_pretty, digest_trace_pretty,
    evaluate_vows_on_atlas, fathom_repo_atlas, generate_erdos_ensemble,
    generate_erdos_szekeres_human_baseline, generate_erdos_szekeres_search, generate_raft_ensemble,
    generate_raft_jitter_baseline, generate_raft_livelock, generate_siege_active,
    generate_siege_baseline, generate_siege_ensemble, index_git_repo, load_wards_file,
    parse_lean_search_json, parse_lean_source, pierce_repo_atlas, pierce_traces,
    pierce_ward_with_wards, read_bounded_reader, read_bounded_regular_file, validate_git_base_ref,
    CheckDiffOptions, FathomConfig, FathomDirection, IndexedDependencyGraph, LiveWatcher,
    MutationKind, PierceConfig, ProofStrand, SiegeConfig, Threshold, ThresholdKind, WatchConfig,
    DEFAULT_FATHOM_MAX_DEPTH, DEFAULT_FATHOM_MAX_NODES, DEFAULT_PIERCE_MAX_DEPTH,
    DEFAULT_PIERCE_MAX_NODES, DEFAULT_WARDS_FILENAME, MAX_ALLOWED_DEPTH, MAX_ALLOWED_NODES,
    MAX_INPUT_BYTES, MAX_WATCH_LINE_BYTES,
};
use std::collections::BTreeSet;
use std::path::Path;

pub(crate) const VERSION: &str = concat!("scry ", env!("CARGO_PKG_VERSION"));
pub(crate) const USAGE: &str = "usage: scry <--help|-h | --version|-V | lean [--demo | --erdos | FILE] | raft | siege | repo [PATH] [--commits N] | query blast-radius [PATH] --source MOD [--kind interface|body_only] [--commits N] | dom|digest <repo [PATH] [--commits N] [--focus MOD] [--focus-file FILE] | check-diff [PATH] [--base REF] [--commits N] [--min-weight W] [--working-tree] [--wards FILE] | petition FILE | fault-lines FILE | lapses FILE | actuarial FILE | poison-pill [PATH] --source MOD [--kind interface|body_only] [--commits N] | raft | siege | lean [--erdos] | trace FILE | FILE> | residual [PATH] --forecast FILE [--head REV|--worktree] [--commits N] [--timeout-ms MS] | watch [--threshold F] [--sock PATH]>";

pub(crate) const HELP_MAIN: &str = concat!(
    "scry ",
    env!("CARGO_PKG_VERSION"),
    "\n\
Architectural gate verifier, boundary divination engine, counterfactual blast-radius\n\
simulator, petition governance cockpit, and GPUI 3D/4D visual workbench.\n\
\n\
USAGE:\n\
    scry [OPTIONS] <COMMAND>\n\
\n\
HEADLESS COMMANDS (no display required):\n\
    pierce         Decision-gate probe: verify boundary crossings / cut-sets (clear=0 | glamour=1 | unfathomed=3)\n\
    fathom         Depth & blast-radius traversal with K3 unfathomed frontier\n\
    dom, digest    Emit structured Floorplan DOM, diff gate, petition, or trace digests\n\
    query          Run counterfactual queries (e.g. `query blast-radius`)\n\
    residual       Predicted-effects check: forecast vs observed change (clear=0 | flagged=1 | unknown=3)\n\
    watch          Stream live beta1 cycle / Hold circuit breaker alerts over NDJSON\n\
    help           Print help for scry or a subcommand\n\
\n\
INTERACTIVE GUI COMMANDS (requires WAYLAND_DISPLAY or DISPLAY):\n\
    repo           Open 3D/4D Vitrification Terrain for a Git repository\n\
    lean           Open 3D/4D Lean 4 proof / scry-trace/1 viewer\n\
    raft           Open Raft livelock interactive trace\n\
    siege          Open Siege interactive trace\n\
\n\
OPTIONS:\n\
    -h, --help       Print help information\n\
    -V, --version    Print version information\n\
\n\
Run `scry <COMMAND> --help` for subcommand options."
);

pub(crate) const HELP_PIERCE: &str = "\
scry pierce (decision-gate probe) — Equivalence & concealed cut-set verification across a threshold (boundary crossing) (clear=0 | glamour=1 | unfathomed=3)

USAGE:
    scry pierce [PATH] --source <MOD> --target <MOD> [--kind ward|crate|trust_domain|repo] [--max-depth N] [--max-nodes N] [--commits N] [--opaque MOD] [--format json]
    scry pierce [PATH] --vows <WARDS_FILE> [--vow <ID>] [--commits N] [--format json]
    scry pierce --before <TRACE_A> --after <TRACE_B> [--max-nodes N] [--format json]";

pub(crate) const HELP_FATHOM: &str = "\
scry fathom (depth & blast-radius traversal) — Bounded dependency traversal with K3 unfathomed frontier

USAGE:
    scry fathom [PATH] --source <MOD> [--direction reverse|forward|both] [--max-depth N] [--max-nodes N] [--commits N] [--opaque MOD] [--format json]";

pub(crate) const HELP_QUERY: &str = "\
scry query — Run counterfactual dependency and blast-radius queries (headless)

USAGE:
    scry query blast-radius [PATH] --source <MOD> [--kind <interface|body_only>] [--commits <N>]

SUBCOMMANDS:
    blast-radius    Simulate <10 us counterfactual poison-pill propagation from a module

OPTIONS:
    --source <MOD>                 Source module/crate name to mutate (required)
    --kind <interface|body_only>   Mutation kind [default: interface]
    --commits <N>                  Number of git commits to index [default: 120]
    -h, --help                     Print help information";

pub(crate) const HELP_DOM: &str = "\
scry dom (alias: digest) — Emit structured architectural and trace digests (headless)

USAGE:
    scry dom <SUBCOMMAND> [OPTIONS]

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
        Validate and render a canonical `petition-brief/1` advisory card
    fault-lines <FILE>
        Render rising-strain amber `fault`-lines (`leyline-strain/1`, cap=64)
        (fault = rising-strain precursor fault-line; strain = rolling precursor stress score;
         tremor = near-miss precursor tag on a passing run)
    lapses <FILE>
        Render `lapse` guard blind-spot dead-zone pockets (`summonr-lapse/1`, cap=64, #6366f1)
        (lapse = guard blind-spot dead-zone pocket where existing guards failed to catch a synthetic foil mutant)
    actuarial <FILE>
        Render Governance Cockpit reliability curve & `repute`/`stipend` headroom (`summonr-actuarial/1`, max 20 bins)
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

pub(crate) const HELP_WATCH: &str = "\
scry watch — Headless live beta1 cycle / Hold circuit breaker

USAGE:
    scry watch [--threshold <F>] [--sock <PATH>]

OPTIONS:
    --threshold <F>    Beta1 threshold in [0.05, 1.0] [default: 0.75]
    --sock <PATH>      Listen on a Unix domain socket instead of stdin
    -h, --help         Print help information";

pub(crate) const HELP_REPO: &str = "\
scry repo — Open interactive 3D/4D Vitrification Terrain for a Git repository

USAGE:
    scry repo [PATH] [--commits <N>]

OPTIONS:
    --commits <N>    Number of git commits to index [default: 120]
    -h, --help       Print help information";

pub(crate) const HELP_LEAN: &str = "\
scry lean — Open interactive 3D/4D Lean 4 proof or scry-trace/1 viewer

USAGE:
    scry lean [--demo | --erdos | <FILE>]

OPTIONS:
    --demo       Load the built-in Euclid proof-search demo (default)
    --erdos      Load the Erdos-Szekeres proof-search ensemble
    -h, --help   Print help information";

pub(crate) const HELP_RAFT: &str = "\
scry raft — Open interactive Raft livelock trace

USAGE:
    scry raft

OPTIONS:
    -h, --help   Print help information";

pub(crate) const HELP_SIEGE: &str = "\
scry siege — Open interactive Siege trace

USAGE:
    scry siege

OPTIONS:
    -h, --help   Print help information";

fn is_help_flag(arg: &str) -> bool {
    matches!(arg, "--help" | "-h")
}

fn has_help_flag(args: &[String]) -> bool {
    args.iter().any(|a| is_help_flag(a))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DigestTarget {
    Raft,
    Siege,
    LeanDemo,
    LeanErdos,
    File(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CliMode {
    Help(&'static str),
    /// `scry residual ...` (arguments parsed by `scry_core::efference::run_residual_cli`).
    Residual(Vec<String>),
    Version,
    LeanDemo,
    LeanErdos,
    LeanFile(String),
    Raft,
    Siege,
    Repo {
        path: String,
        commits: usize,
    },
    DigestRepo {
        path: String,
        commits: usize,
        focus: Option<String>,
        focus_file: Option<String>,
    },
    CheckDiff {
        path: String,
        base: String,
        commits: usize,
        min_weight: u32,
        working_tree: bool,
        wards: Option<String>,
    },
    DigestPetition(String),
    DigestFaultLines(String),
    DigestLapses(String),
    DigestActuarial(String),
    DigestPoisonPill {
        path: String,
        source: String,
        kind: MutationKind,
        commits: usize,
    },
    Pierce {
        path: String,
        source: Option<String>,
        target: Option<String>,
        kind: ThresholdKind,
        max_depth: usize,
        max_nodes: usize,
        commits: usize,
        opaque: Vec<String>,
        require_static_edges: bool,
        before: Option<String>,
        after: Option<String>,
        vows: Option<String>,
        vow_ids: Vec<String>,
    },
    Fathom {
        path: String,
        source: String,
        direction: FathomDirection,
        max_depth: usize,
        max_nodes: usize,
        commits: usize,
        opaque: Vec<String>,
        require_static_edges: bool,
    },
    DigestTrace(DigestTarget),
    Watch {
        threshold: f32,
        sock: Option<String>,
    },
}

fn require_non_empty_arg<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
) -> Result<&'a str, String> {
    let Some(val) = args.get(idx) else {
        return Err(USAGE.to_string());
    };
    if val.is_empty() {
        return Err(format!("{flag} requires a non-empty value"));
    }
    Ok(val.as_str())
}

fn parse_repo_args(
    rest: &[String],
) -> Result<(String, usize, Option<String>, Option<String>), String> {
    let mut path: Option<String> = None;
    let mut commits = 120usize;
    let mut focus: Option<String> = None;
    let mut focus_file: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "--commits" {
            let Some(val) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                return Err(USAGE.to_string());
            };
            commits = val.max(1);
            i += 2;
        } else if rest[i] == "--focus" {
            focus = Some(require_non_empty_arg(rest, i + 1, "--focus")?.to_string());
            i += 2;
        } else if rest[i] == "--focus-file" {
            focus_file = Some(require_non_empty_arg(rest, i + 1, "--focus-file")?.to_string());
            i += 2;
        } else if rest[i].starts_with('-') {
            return Err(USAGE.to_string());
        } else {
            if path.is_some() {
                return Err(USAGE.to_string());
            }
            path = Some(rest[i].clone());
            i += 1;
        }
    }
    if focus.is_some() && focus_file.is_some() {
        return Err("--focus and --focus-file cannot be combined".to_string());
    }
    Ok((
        path.unwrap_or_else(|| ".".to_string()),
        commits,
        focus,
        focus_file,
    ))
}

pub(crate) fn parse_cli(args: &[String]) -> Result<CliMode, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err(USAGE.to_string());
    };
    match first.as_str() {
        "--help" | "-h" if rest.is_empty() => Ok(CliMode::Help(HELP_MAIN)),
        "help" => match rest {
            [] => Ok(CliMode::Help(HELP_MAIN)),
            [cmd] => match cmd.as_str() {
                "pierce" => Ok(CliMode::Help(HELP_PIERCE)),
                "fathom" => Ok(CliMode::Help(HELP_FATHOM)),
                "query" => Ok(CliMode::Help(HELP_QUERY)),
                "dom" | "digest" => Ok(CliMode::Help(HELP_DOM)),
                "watch" => Ok(CliMode::Help(HELP_WATCH)),
                "residual" => Ok(CliMode::Help(scry_core::efference::HELP_RESIDUAL)),
                "repo" => Ok(CliMode::Help(HELP_REPO)),
                "lean" => Ok(CliMode::Help(HELP_LEAN)),
                "raft" => Ok(CliMode::Help(HELP_RAFT)),
                "siege" => Ok(CliMode::Help(HELP_SIEGE)),
                _ => Err(USAGE.to_string()),
            },
            _ => Err(USAGE.to_string()),
        },
        "--version" | "-V" if rest.is_empty() => Ok(CliMode::Version),
        "residual" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(scry_core::efference::HELP_RESIDUAL));
            }
            Ok(CliMode::Residual(rest.to_vec()))
        }
        "pierce" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_PIERCE));
            }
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
            let mut opaque = Vec::new();
            let mut require_static_edges = true;
            let mut static_edges_flag_set = false;
            let mut before: Option<String> = None;
            let mut after: Option<String> = None;
            let mut vows: Option<String> = None;
            let mut vow_ids: Vec<String> = Vec::new();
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
                        opaque.push(require_non_empty_arg(rest, i + 1, "--opaque")?.to_string());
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
                        before = Some(require_non_empty_arg(rest, i + 1, "--before")?.to_string());
                        i += 2;
                    }
                    "--after" => {
                        after = Some(require_non_empty_arg(rest, i + 1, "--after")?.to_string());
                        i += 2;
                    }
                    "--vows" => {
                        vows = Some(require_non_empty_arg(rest, i + 1, "--vows")?.to_string());
                        i += 2;
                    }
                    "--vow" => {
                        vow_ids.push(require_non_empty_arg(rest, i + 1, "--vow")?.to_string());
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
            if before.is_some() != after.is_some() {
                return Err("both --before and --after must be specified together".to_string());
            }
            if before.is_some() && path.is_some() {
                return Err("positional PATH cannot be combined with --before/--after".to_string());
            }
            if !vow_ids.is_empty() && vows.is_none() {
                return Err("--vow requires --vows <WARDS_FILE>".to_string());
            }
            if vows.is_some() && before.is_some() {
                return Err("--vows cannot be combined with --before/--after".to_string());
            }
            if vows.is_some() && (source.is_some() || target.is_some()) {
                return Err("--vows cannot be combined with --source or --target".to_string());
            }
            if vows.is_some()
                && (kind_set
                    || max_depth_set
                    || max_nodes_set
                    || !opaque.is_empty()
                    || static_edges_flag_set)
            {
                return Err(
                    "--vows cannot be combined with --kind, --max-depth, --max-nodes, --opaque, --require-static-edges, or --allow-empty-static-edges"
                        .to_string(),
                );
            }
            if before.is_some() && (source.is_some() || target.is_some()) {
                return Err(
                    "--before/--after cannot be combined with --source or --target".to_string(),
                );
            }
            if before.is_none() && vows.is_none() && (source.is_none() || target.is_none()) {
                return Err(USAGE.to_string());
            }
            Ok(CliMode::Pierce {
                path: path.unwrap_or_else(|| ".".to_string()),
                source,
                target,
                kind,
                max_depth,
                max_nodes,
                commits,
                opaque,
                require_static_edges,
                before,
                after,
                vows,
                vow_ids,
            })
        }
        "fathom" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_FATHOM));
            }
            let mut path: Option<String> = None;
            let mut source: Option<String> = None;
            let mut direction = FathomDirection::Reverse;
            let mut max_depth = DEFAULT_FATHOM_MAX_DEPTH;
            let mut max_nodes = DEFAULT_FATHOM_MAX_NODES;
            let mut commits = 120usize;
            let mut opaque = Vec::new();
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
                        opaque.push(require_non_empty_arg(rest, i + 1, "--opaque")?.to_string());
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
            let Some(source) = source else {
                return Err(USAGE.to_string());
            };
            Ok(CliMode::Fathom {
                path: path.unwrap_or_else(|| ".".to_string()),
                source,
                direction,
                max_depth,
                max_nodes,
                commits,
                opaque,
                require_static_edges,
            })
        }
        "query" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_QUERY));
            }
            let Some((sub, tail)) = rest.split_first() else {
                return Err(USAGE.to_string());
            };
            if sub != "blast-radius" {
                return Err(USAGE.to_string());
            }
            let mut path: Option<String> = None;
            let mut source: Option<String> = None;
            let mut kind = MutationKind::InterfaceMutation;
            let mut commits = 120usize;
            let mut i = 0;
            while i < tail.len() {
                if tail[i] == "--source" {
                    source = Some(require_non_empty_arg(tail, i + 1, "--source")?.to_string());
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
            Ok(CliMode::DigestPoisonPill {
                path: path.unwrap_or_else(|| ".".to_string()),
                source,
                kind,
                commits,
            })
        }
        "raft" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_RAFT));
            }
            if !rest.is_empty() {
                return Err(USAGE.to_string());
            }
            Ok(CliMode::Raft)
        }
        "siege" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_SIEGE));
            }
            if !rest.is_empty() {
                return Err(USAGE.to_string());
            }
            Ok(CliMode::Siege)
        }
        "lean" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_LEAN));
            }
            match rest {
                [] => Ok(CliMode::LeanDemo),
                [flag] if flag == "--demo" => Ok(CliMode::LeanDemo),
                [flag] if flag == "--erdos" => Ok(CliMode::LeanErdos),
                [file] if !file.starts_with('-') => Ok(CliMode::LeanFile(file.clone())),
                _ => Err(USAGE.to_string()),
            }
        }
        "repo" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_REPO));
            }
            let (path, commits, _, _) = parse_repo_args(rest)?;
            Ok(CliMode::Repo { path, commits })
        }
        "digest" | "dom" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_DOM));
            }
            let Some((sub, tail)) = rest.split_first() else {
                return Err(USAGE.to_string());
            };
            match sub.as_str() {
                "repo" => {
                    let (path, commits, focus, focus_file) = parse_repo_args(tail)?;
                    Ok(CliMode::DigestRepo {
                        path,
                        commits,
                        focus,
                        focus_file,
                    })
                }
                "check-diff" => {
                    let mut path: Option<String> = None;
                    let mut base = "origin/master".to_string();
                    let mut commits = 300usize;
                    let mut min_weight = 8u32;
                    let mut working_tree = false;
                    let mut wards: Option<String> = None;
                    let mut i = 0;
                    while i < tail.len() {
                        if tail[i] == "--base" {
                            let Some(val) = tail.get(i + 1) else {
                                return Err(USAGE.to_string());
                            };
                            validate_git_base_ref(val)?;
                            base = val.clone();
                            i += 2;
                        } else if tail[i] == "--commits" {
                            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<usize>().ok())
                            else {
                                return Err(USAGE.to_string());
                            };
                            commits = val.max(1);
                            i += 2;
                        } else if tail[i] == "--min-weight" {
                            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<u32>().ok())
                            else {
                                return Err(USAGE.to_string());
                            };
                            min_weight = val.max(1);
                            i += 2;
                        } else if tail[i] == "--working-tree" {
                            working_tree = true;
                            i += 1;
                        } else if tail[i] == "--wards" {
                            wards =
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
                    Ok(CliMode::CheckDiff {
                        path: path.unwrap_or_else(|| ".".to_string()),
                        base,
                        commits,
                        min_weight,
                        working_tree,
                        wards,
                    })
                }
                "petition" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        Ok(CliMode::DigestPetition(file.clone()))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "fault-lines" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        Ok(CliMode::DigestFaultLines(file.clone()))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "lapses" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        Ok(CliMode::DigestLapses(file.clone()))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "actuarial" => match tail {
                    [file] if file == "-" || !file.starts_with('-') => {
                        Ok(CliMode::DigestActuarial(file.clone()))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "poison-pill" => {
                    let mut path: Option<String> = None;
                    let mut source: Option<String> = None;
                    let mut kind = MutationKind::InterfaceMutation;
                    let mut commits = 120usize;
                    let mut i = 0;
                    while i < tail.len() {
                        if tail[i] == "--source" {
                            source =
                                Some(require_non_empty_arg(tail, i + 1, "--source")?.to_string());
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
                            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<usize>().ok())
                            else {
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
                    Ok(CliMode::DigestPoisonPill {
                        path: path.unwrap_or_else(|| ".".to_string()),
                        source,
                        kind,
                        commits,
                    })
                }
                "raft" if tail.is_empty() => Ok(CliMode::DigestTrace(DigestTarget::Raft)),
                "siege" if tail.is_empty() => Ok(CliMode::DigestTrace(DigestTarget::Siege)),
                "lean" => match tail {
                    [] => Ok(CliMode::DigestTrace(DigestTarget::LeanDemo)),
                    [flag] if flag == "--demo" => Ok(CliMode::DigestTrace(DigestTarget::LeanDemo)),
                    [flag] if flag == "--erdos" => {
                        Ok(CliMode::DigestTrace(DigestTarget::LeanErdos))
                    }
                    [file] if !file.starts_with('-') => {
                        Ok(CliMode::DigestTrace(DigestTarget::File(file.clone())))
                    }
                    _ => Err(USAGE.to_string()),
                },
                "trace" => match tail {
                    [file] if !file.starts_with('-') => {
                        Ok(CliMode::DigestTrace(DigestTarget::File(file.clone())))
                    }
                    _ => Err(USAGE.to_string()),
                },
                file if !file.starts_with('-') && tail.is_empty() => {
                    Ok(CliMode::DigestTrace(DigestTarget::File(file.to_string())))
                }
                _ => Err(USAGE.to_string()),
            }
        }
        "watch" => {
            if has_help_flag(rest) {
                return Ok(CliMode::Help(HELP_WATCH));
            }
            let mut threshold = 0.75_f32;
            let mut sock: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--threshold" {
                    let Some(raw_val) = rest.get(i + 1) else {
                        return Err(USAGE.to_string());
                    };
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
            Ok(CliMode::Watch { threshold, sock })
        }
        _ => Err(USAGE.to_string()),
    }
}

/// Decode OS CLI arguments strictly into UTF-8 strings without panicking on invalid UTF-8.
pub(crate) fn decode_cli_args_os<I: IntoIterator<Item = std::ffi::OsString>>(
    iter: I,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (idx, arg) in iter.into_iter().enumerate() {
        match arg.into_string() {
            Ok(s) => out.push(s),
            Err(_) => {
                return Err(format!("scry: CLI argument #{idx} contains invalid UTF-8"));
            }
        }
    }
    Ok(out)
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

pub(crate) fn load_proof(mode: &CliMode) -> Result<ProofStrand, String> {
    match mode {
        CliMode::LeanDemo => Ok(demo_euclid_ai_search()),
        CliMode::LeanErdos => Ok(generate_erdos_szekeres_search()),
        CliMode::LeanFile(path) => {
            let text = read_bounded_regular_file(Path::new(path), MAX_INPUT_BYTES)
                .map_err(|e| format!("cannot read {path}: {e}"))?;
            let label = Path::new(path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(path);
            let trimmed = text.trim_start();
            let is_json = Path::new(path)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                || trimmed.starts_with('{')
                || trimmed.starts_with('[');
            if is_json {
                parse_lean_search_json(label, &text)
            } else {
                Ok(parse_lean_source(label, &text))
            }
        }
        CliMode::Raft => Ok(generate_raft_livelock()),
        CliMode::Siege => Ok(generate_siege_active(&SiegeConfig::default())),
        CliMode::Help(_)
        | CliMode::Version
        | CliMode::Repo { .. }
        | CliMode::DigestRepo { .. }
        | CliMode::CheckDiff { .. }
        | CliMode::DigestPetition(_)
        | CliMode::DigestFaultLines(_)
        | CliMode::DigestLapses(_)
        | CliMode::DigestActuarial(_)
        | CliMode::DigestPoisonPill { .. }
        | CliMode::Pierce { .. }
        | CliMode::Residual(_)
        | CliMode::Fathom { .. }
        | CliMode::DigestTrace(_)
        | CliMode::Watch { .. } => {
            unreachable!()
        }
    }
}

pub(crate) fn run_headless_digest(mode: &CliMode) -> Result<(String, i32), String> {
    match mode {
        CliMode::DigestRepo {
            path,
            commits,
            focus,
            focus_file,
        } => {
            let atlas = index_git_repo(Path::new(path), *commits)?;
            if let Some(rel) = focus_file.as_deref() {
                Ok((digest_repo_file_pretty(&atlas, rel)?, 0))
            } else {
                Ok((digest_repo_pretty(&atlas, focus.as_deref()), 0))
            }
        }
        CliMode::CheckDiff {
            path,
            base,
            commits,
            min_weight,
            working_tree,
            wards,
        } => {
            let atlas = index_git_repo(Path::new(path), *commits)?;
            let opts = CheckDiffOptions {
                working_tree: *working_tree,
                wards_path: wards.as_deref().map(Path::new),
            };
            let (out, ok) =
                digest_check_diff_with_options_pretty(&atlas, base, *min_weight, &opts)?;
            Ok((out, if ok { 0 } else { 1 }))
        }
        CliMode::DigestPetition(file) => {
            let raw = read_dom_input(file, "petition brief")?;
            let out = digest_petition_brief_pretty(&raw)?;
            Ok((out, 0))
        }
        CliMode::DigestFaultLines(file) => {
            let raw = read_dom_input(file, "strain file")?;
            let out = digest_fault_lines_pretty(&raw)?;
            Ok((out, 0))
        }
        CliMode::DigestLapses(file) => {
            let raw = read_dom_input(file, "lapse file")?;
            let out = digest_lapses_pretty(&raw)?;
            Ok((out, 0))
        }
        CliMode::DigestActuarial(file) => {
            let raw = read_dom_input(file, "actuarial file")?;
            let out = digest_actuarial_pretty(&raw)?;
            Ok((out, 0))
        }
        CliMode::DigestPoisonPill {
            path,
            source,
            kind,
            commits,
        } => {
            let atlas = index_git_repo(Path::new(path), *commits)?;
            let last_idx = atlas.frames.len().saturating_sub(1);
            let graph = IndexedDependencyGraph::from_atlas(&atlas, last_idx);
            let src_id = graph
                .resolve_node_id(source)
                .map_err(|e| format!("{e} in repo `{}`", atlas.name))?;
            let report = graph.simulate_poison_pill(src_id, *kind);
            let json = report.to_json(&graph);
            Ok((json.to_string(), 0))
        }
        CliMode::Residual(args) => scry_core::efference::run_residual_cli(args),
        CliMode::Pierce {
            path,
            source,
            target,
            kind,
            max_depth,
            max_nodes,
            commits,
            opaque,
            require_static_edges,
            before,
            after,
            vows,
            vow_ids,
        } => {
            if let Some(vf) = vows.as_deref() {
                let repo_root = Path::new(path);
                let (wards, _resolved) = load_wards_file(repo_root, Path::new(vf))?;
                let atlas = index_git_repo(repo_root, *commits)?;
                let filter_set: BTreeSet<String> = vow_ids.iter().cloned().collect();
                let filter = if filter_set.is_empty() {
                    None
                } else {
                    Some(&filter_set)
                };
                let vows_report = evaluate_vows_on_atlas(&atlas, &wards, filter);
                let exit = vows_report.verdict.exit_code();
                return Ok((vows_report.to_json_pretty(), exit));
            }
            let cfg = PierceConfig {
                max_depth: *max_depth,
                max_nodes: *max_nodes,
                max_pins: *max_nodes,
                opaque_modules: opaque.iter().cloned().collect::<BTreeSet<_>>(),
                unresolved_dynamic_nodes: BTreeSet::new(),
                require_static_edges: *require_static_edges,
            };
            let report = if let (Some(bf), Some(af)) = (before.as_deref(), after.as_deref()) {
                let b_proof = load_proof(&CliMode::LeanFile(bf.to_string()))?;
                let a_proof = load_proof(&CliMode::LeanFile(af.to_string()))?;
                let threshold = Threshold::new(bf, af, *kind);
                pierce_traces(&b_proof, &a_proof, &threshold, &cfg)
            } else {
                let repo_root = Path::new(path);
                let threshold = Threshold::new(
                    source.as_deref().unwrap_or(""),
                    target.as_deref().unwrap_or(""),
                    *kind,
                );
                let wards_for_ward = if *kind == ThresholdKind::Ward {
                    let default_wards = repo_root.join(DEFAULT_WARDS_FILENAME);
                    if std::fs::symlink_metadata(&default_wards).is_ok() {
                        Some(load_wards_file(repo_root, Path::new(DEFAULT_WARDS_FILENAME))?.0)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let atlas = index_git_repo(repo_root, *commits)?;
                if let Some(wards) = wards_for_ward {
                    pierce_ward_with_wards(&atlas, &threshold, &cfg, &wards)
                } else {
                    pierce_repo_atlas(&atlas, &threshold, &cfg)
                }
            };
            let exit = report.verdict.exit_code();
            Ok((report.to_json_pretty(), exit))
        }
        CliMode::Fathom {
            path,
            source,
            direction,
            max_depth,
            max_nodes,
            commits,
            opaque,
            require_static_edges,
        } => {
            let atlas = index_git_repo(Path::new(path), *commits)?;
            let cfg = FathomConfig {
                max_depth: *max_depth,
                max_nodes: *max_nodes,
                direction: *direction,
                opaque_modules: opaque.iter().cloned().collect::<BTreeSet<_>>(),
                violating_modules: BTreeSet::new(),
                require_static_edges: *require_static_edges,
            };
            let report = fathom_repo_atlas(&atlas, source, &cfg);
            let exit = report.verdict.exit_code();
            Ok((report.to_json_pretty(), exit))
        }
        CliMode::DigestTrace(target) => {
            let (proof, ensemble, baseline) = match target {
                DigestTarget::Raft => (
                    generate_raft_livelock(),
                    Some(generate_raft_ensemble()),
                    Some(generate_raft_jitter_baseline()),
                ),
                DigestTarget::Siege => (
                    generate_siege_active(&SiegeConfig::default()),
                    Some(generate_siege_ensemble(&SiegeConfig::default())),
                    Some(generate_siege_baseline(&SiegeConfig::default())),
                ),
                DigestTarget::LeanDemo => (
                    demo_euclid_ai_search(),
                    None,
                    Some(demo_euclid_human_proof()),
                ),
                DigestTarget::LeanErdos => (
                    generate_erdos_szekeres_search(),
                    Some(generate_erdos_ensemble()),
                    Some(generate_erdos_szekeres_human_baseline()),
                ),
                DigestTarget::File(path) => {
                    let p = load_proof(&CliMode::LeanFile(path.clone()))?;
                    (p, None, None)
                }
            };
            let pf = ensemble.map(|mut ens| {
                if !matches!(target, DigestTarget::Raft) {
                    ens.push(proof.clone());
                }
                compute_phase_field(&ens)
            });
            Ok((
                digest_trace_pretty(&proof, pf.as_ref(), baseline.as_ref()),
                0,
            ))
        }
        _ => unreachable!(),
    }
}

pub(crate) fn run_headless_watch(threshold: f32, sock: Option<&str>) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Write};

    let cfg = WatchConfig {
        beta1_threshold: threshold,
        interrupt_on_hold: true,
    };
    let mut watcher = LiveWatcher::new("live-stream", cfg);
    let mut stdout = std::io::stdout().lock();

    let mut process_reader = |reader: &mut dyn BufRead| -> Result<(), String> {
        use std::io::Read;
        let mut buf: Vec<u8> = Vec::new();
        let cap = (MAX_WATCH_LINE_BYTES + 1) as u64;
        loop {
            buf.clear();
            let n = (&mut *reader)
                .take(cap)
                .read_until(b'\n', &mut buf)
                .map_err(|e| format!("read error: {e}"))?;
            if n == 0 {
                break;
            }
            if buf.len() > MAX_WATCH_LINE_BYTES {
                // Drain remainder of oversized line with O(1) memory.
                if !buf.ends_with(b"\n") {
                    loop {
                        let avail = reader.fill_buf().map_err(|e| format!("read error: {e}"))?;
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
                continue;
            }
            let Ok(line) = std::str::from_utf8(&buf) else {
                continue;
            };
            if let Ok(alerts) = watcher.ingest_line(line) {
                for alert in alerts {
                    if let Err(e) =
                        writeln!(stdout, "{}", alert.payload).and_then(|_| stdout.flush())
                    {
                        if e.kind() == std::io::ErrorKind::BrokenPipe {
                            return Ok(());
                        }
                        return Err(format!("stdout write error: {e}"));
                    }
                }
            }
        }
        Ok(())
    };

    if let Some(sock_path) = sock {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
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
                    return Err(format!(
                        "cannot inspect unix socket path `{sock_path}`: {e}"
                    ));
                }
            }
            let listener = std::os::unix::net::UnixListener::bind(sock_path)
                .map_err(|e| format!("cannot bind unix socket {sock_path}: {e}"))?;
            std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| {
                    let _ = std::fs::remove_file(sock_path);
                    format!("cannot set 0600 permissions on unix socket {sock_path}: {e}")
                },
            )?;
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
        if let Err(e) =
            writeln!(stdout, "{}", watcher.final_digest_json()).and_then(|_| stdout.flush())
        {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(format!("stdout write error: {e}"));
            }
        }
    }
    Ok(())
}

pub(crate) fn write_stdout_line(text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{text}")?;
    out.flush()
}
