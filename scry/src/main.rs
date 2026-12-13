mod paint;
mod repo_view;

use gpui::{prelude::*, *};
use paint::{render_scene, Fonts};
use repo_view::RepoView;
use scry_core::{
    compute_beta1_persistence, compute_phase_field, demo_constellation_ensemble,
    demo_euclid_ai_search, demo_euclid_human_proof, diff_proofs, digest_actuarial_pretty,
    digest_check_diff_with_options_pretty, digest_fault_lines_pretty, digest_lapses_pretty,
    digest_petition_brief_pretty, digest_repo_file_pretty, digest_repo_pretty, digest_trace_pretty,
    evaluate_vows_on_atlas, fathom_repo_atlas, generate_erdos_ensemble,
    generate_erdos_szekeres_human_baseline, generate_erdos_szekeres_search, generate_raft_ensemble,
    generate_raft_jitter_baseline, generate_raft_livelock, generate_siege_active,
    generate_siege_baseline, generate_siege_ensemble, hit_scene, index_git_repo,
    layout_proof_compare, layout_proof_with_clay, load_wards_file, parse_lean_search_json,
    parse_lean_source, pierce_repo_atlas, pierce_traces,
    pierce_ward_with_wards, read_bounded_reader, read_bounded_regular_file, validate_git_base_ref,
    BoundaryState, Camera, CheckDiffOptions, CounterfactualState, FathomConfig, FathomDirection, FoldMode, Frame,
    IndexedDependencyGraph, Ink, LiveWatcher, MutationKind, Node, NodeKind, Outpost,
    PersistenceLoop, PhaseField, PierceConfig, ProofDiff, ProofStrand, Scene, SiegeConfig,
    SpineClay, Target, Threshold, ThresholdKind, WatchConfig, DEFAULT_FATHOM_MAX_DEPTH,
    DEFAULT_FATHOM_MAX_NODES, DEFAULT_PIERCE_MAX_DEPTH, DEFAULT_PIERCE_MAX_NODES,
    DEFAULT_WARDS_FILENAME, MAX_ALLOWED_DEPTH, MAX_ALLOWED_NODES, MAX_INPUT_BYTES,
    MAX_WATCH_LINE_BYTES,
};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

const FONT_IM_FELL: &[u8] = include_bytes!("../../assets/fonts/IMFellEnglish-Regular.ttf");
const FONT_IM_FELL_SC: &[u8] = include_bytes!("../../assets/fonts/IMFellEnglishSC-Regular.ttf");
const FONT_JETBRAINS_MONO: &[u8] = include_bytes!("../../assets/fonts/JetBrainsMono-Regular.ttf");

const VERSION: &str = concat!("scry ", env!("CARGO_PKG_VERSION"));
const USAGE: &str = "usage: scry <--help|-h | --version|-V | lean [--demo | --erdos | FILE] | raft | siege | repo [PATH] [--commits N] | query blast-radius [PATH] --source MOD [--kind interface|body_only] [--commits N] | dom|digest <repo [PATH] [--commits N] [--focus MOD] [--focus-file FILE] | check-diff [PATH] [--base REF] [--commits N] [--min-weight W] [--working-tree] [--wards FILE] | petition FILE | fault-lines FILE | lapses FILE | actuarial FILE | poison-pill [PATH] --source MOD [--kind interface|body_only] [--commits N] | raft | siege | lean [--erdos] | trace FILE | FILE> | watch [--threshold F] [--sock PATH]>";

const HELP_MAIN: &str = concat!(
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

const HELP_PIERCE: &str = "\
scry pierce (decision-gate probe) — Equivalence & concealed cut-set verification across a threshold (boundary crossing) (clear=0 | glamour=1 | unfathomed=3)

USAGE:
    scry pierce [PATH] --source <MOD> --target <MOD> [--kind ward|crate|trust_domain|repo] [--max-depth N] [--max-nodes N] [--commits N] [--opaque MOD] [--format json]
    scry pierce [PATH] --vows <WARDS_FILE> [--vow <ID>] [--commits N] [--format json]
    scry pierce --before <TRACE_A> --after <TRACE_B> [--max-nodes N] [--format json]";

const HELP_FATHOM: &str = "\
scry fathom (depth & blast-radius traversal) — Bounded dependency traversal with K3 unfathomed frontier

USAGE:
    scry fathom [PATH] --source <MOD> [--direction reverse|forward|both] [--max-depth N] [--max-nodes N] [--commits N] [--opaque MOD] [--format json]";

const HELP_QUERY: &str = "\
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

const HELP_DOM: &str = "\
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

const HELP_WATCH: &str = "\
scry watch — Headless live beta1 cycle / Hold circuit breaker

USAGE:
    scry watch [--threshold <F>] [--sock <PATH>]

OPTIONS:
    --threshold <F>    Beta1 threshold in [0.05, 1.0] [default: 0.75]
    --sock <PATH>      Listen on a Unix domain socket instead of stdin
    -h, --help         Print help information";

const HELP_REPO: &str = "\
scry repo — Open interactive 3D/4D Vitrification Terrain for a Git repository

USAGE:
    scry repo [PATH] [--commits <N>]

OPTIONS:
    --commits <N>    Number of git commits to index [default: 120]
    -h, --help       Print help information";

const HELP_LEAN: &str = "\
scry lean — Open interactive 3D/4D Lean 4 proof or scry-trace/1 viewer

USAGE:
    scry lean [--demo | --erdos | <FILE>]

OPTIONS:
    --demo       Load the built-in Euclid proof-search demo (default)
    --erdos      Load the Erdos-Szekeres proof-search ensemble
    -h, --help   Print help information";

const HELP_RAFT: &str = "\
scry raft — Open interactive Raft livelock trace

USAGE:
    scry raft

OPTIONS:
    -h, --help   Print help information";

const HELP_SIEGE: &str = "\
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
enum DigestTarget {
    Raft,
    Siege,
    LeanDemo,
    LeanErdos,
    File(String),
}

#[derive(Debug, Clone, PartialEq)]
enum CliMode {
    Help(&'static str),
    Version,
    LeanDemo,
    LeanErdos,
    LeanFile(String),
    Raft,
    Siege,
    Repo { path: String, commits: usize },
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

fn require_non_empty_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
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
    Ok((path.unwrap_or_else(|| ".".to_string()), commits, focus, focus_file))
}

fn parse_cli(args: &[String]) -> Result<CliMode, String> {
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
                "repo" => Ok(CliMode::Help(HELP_REPO)),
                "lean" => Ok(CliMode::Help(HELP_LEAN)),
                "raft" => Ok(CliMode::Help(HELP_RAFT)),
                "siege" => Ok(CliMode::Help(HELP_SIEGE)),
                _ => Err(USAGE.to_string()),
            },
            _ => Err(USAGE.to_string()),
        },
        "--version" | "-V" if rest.is_empty() => Ok(CliMode::Version),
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
                && (kind_set || max_depth_set || max_nodes_set || !opaque.is_empty() || static_edges_flag_set)
            {
                return Err(
                    "--vows cannot be combined with --kind, --max-depth, --max-nodes, --opaque, --require-static-edges, or --allow-empty-static-edges"
                        .to_string(),
                );
            }
            if before.is_some() && (source.is_some() || target.is_some()) {
                return Err("--before/--after cannot be combined with --source or --target".to_string());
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
                            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                                return Err(USAGE.to_string());
                            };
                            commits = val.max(1);
                            i += 2;
                        } else if tail[i] == "--min-weight" {
                            let Some(val) = tail.get(i + 1).and_then(|s| s.parse::<u32>().ok()) else {
                                return Err(USAGE.to_string());
                            };
                            min_weight = val.max(1);
                            i += 2;
                        } else if tail[i] == "--working-tree" {
                            working_tree = true;
                            i += 1;
                        } else if tail[i] == "--wards" {
                            wards = Some(require_non_empty_arg(tail, i + 1, "--wards")?.to_string());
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

fn display_available() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
}

fn reduced_motion_enabled() -> bool {
    std::env::var("SCRY_REDUCED_MOTION")
        .or_else(|_| std::env::var("SUMMONR_REDUCED_MOTION"))
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
}

fn register_fonts(cx: &App) -> Fonts {
    let _ = cx.text_system().add_fonts(vec![
        Cow::Borrowed(FONT_IM_FELL),
        Cow::Borrowed(FONT_IM_FELL_SC),
        Cow::Borrowed(FONT_JETBRAINS_MONO),
    ]);
    let installed = cx.text_system().all_font_names();
    let pick = |candidates: &[&str], fallback: &str| -> SharedString {
        candidates
            .iter()
            .find(|name| installed.iter().any(|f| f == *name))
            .copied()
            .unwrap_or(fallback)
            .into()
    };
    Fonts {
        display: pick(&["IM FELL English", "IM Fell English"], "serif"),
        small_caps: pick(
            &[
                "IM FELL English SC",
                "IM Fell English SC",
                "IM FELL English",
            ],
            "serif",
        ),
        mono: pick(
            &[
                "JetBrains Mono",
                "JetBrainsMono Nerd Font",
                "DejaVu Sans Mono",
            ],
            "monospace",
        ),
    }
}

fn ink_rgba(ink: Ink, alpha: f32) -> Rgba {
    Rgba {
        a: alpha,
        ..rgb(ink.hex())
    }
}

/// Clamp viewport dimension to a finite, bounded canvas size.
fn sanitize_viewport_dim(raw: f32, chrome: f32, min_dim: f32) -> f32 {
    if !raw.is_finite() {
        return min_dim;
    }
    (raw - chrome).clamp(min_dim, 16_384.0)
}

/// Reject non-finite or undersized canvas bounds (guards against NaN/Inf bypassing `<=`).
fn valid_canvas_bounds(w: f32, h: f32, min_w: f32, min_h: f32) -> bool {
    w.is_finite() && h.is_finite() && w > min_w && h > min_h
}

/// Validate a pointer drag origin so non-finite (`NaN`/`Inf`) coordinates never wedge drag state.
fn finite_drag_origin(pos: Point<Pixels>) -> Option<Point<Pixels>> {
    let x: f32 = pos.x.into();
    let y: f32 = pos.y.into();
    if x.is_finite() && y.is_finite() {
        Some(pos)
    } else {
        None
    }
}

/// Validate a pointer drag delta `(dx, dy)` and return `(dx, dy, hypot)` only when strictly finite.
fn finite_drag_delta(dx: f32, dy: f32) -> Option<(f32, f32, f32)> {
    if !dx.is_finite() || !dy.is_finite() {
        return None;
    }
    let dist = dx.hypot(dy);
    if dist.is_finite() {
        Some((dx, dy, dist))
    } else {
        None
    }
}

/// Look up a `Node` strictly by stable `n.id` rather than Vec index.
fn find_node_by_id(nodes: &[Node], id: usize) -> Option<&Node> {
    nodes.iter().find(|n| n.id == id)
}

/// Look up an `Outpost` strictly by stable `o.id` rather than Vec index.
fn find_outpost_by_id(outposts: &[Outpost], id: usize) -> Option<&Outpost> {
    outposts.iter().find(|o| o.id == id)
}

/// Saturating node-selection step; returns `None` when `node_count == 0`.
fn step_node_index(current: Option<usize>, delta: isize, max_idx: usize, node_count: usize) -> Option<usize> {
    if node_count == 0 {
        return None;
    }
    let clamped_max = max_idx.min(node_count - 1);
    let cur = isize::try_from(current.unwrap_or(0).min(clamped_max)).unwrap_or(isize::MAX);
    let max_i = isize::try_from(clamped_max).unwrap_or(isize::MAX);
    Some(cur.saturating_add(delta).clamp(0, max_i) as usize)
}

/// Saturating 4D scrub cursor; returns `(None, None)` when `node_count == 0`.
fn scrub_4d_cursor(current: Option<usize>, delta: isize, node_count: usize) -> (Option<usize>, Option<usize>) {
    if node_count == 0 {
        return (None, None);
    }
    let max_idx = node_count - 1;
    let cur = isize::try_from(current.unwrap_or(max_idx).min(max_idx)).unwrap_or(isize::MAX);
    let max_i = isize::try_from(max_idx).unwrap_or(isize::MAX);
    let next = cur.saturating_add(delta).clamp(0, max_i) as usize;
    let cursor = if next == max_idx { None } else { Some(next) };
    (cursor, Some(next))
}

/// Ordered distinct `Node.id`s for ID-safe 4D playback, scrubbing, and selection stepping.
fn ordered_node_ids(nodes: &[Node]) -> Vec<usize> {
    let mut ids: Vec<usize> = nodes.iter().map(|n| n.id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// ID-aware selection step across visible nodes (`n.id <= cursor` when `time_cursor` is active).
fn step_node_id(
    nodes: &[Node],
    current_id: Option<usize>,
    time_cursor: Option<usize>,
    delta: isize,
) -> Option<usize> {
    let visible: Vec<usize> = ordered_node_ids(nodes)
        .into_iter()
        .filter(|&id| time_cursor.is_none_or(|c| id <= c))
        .collect();
    if visible.is_empty() {
        return None;
    }
    let cur_pos = current_id.and_then(|cid| visible.iter().position(|&id| id == cid));
    let next_pos = step_node_index(cur_pos, delta, visible.len() - 1, visible.len())?;
    visible.get(next_pos).copied()
}

/// ID-aware 4D scrub cursor mapping positions to real `Node.id` values.
fn scrub_4d_node_cursor(
    nodes: &[Node],
    current_cursor: Option<usize>,
    delta: isize,
) -> (Option<usize>, Option<usize>) {
    let ids = ordered_node_ids(nodes);
    if ids.is_empty() {
        return (None, None);
    }
    let cur_pos = current_cursor.map(|c| {
        ids.iter()
            .rposition(|&id| id <= c)
            .unwrap_or(0)
    });
    let (next_pos_opt, sel_pos_opt) = scrub_4d_cursor(cur_pos, delta, ids.len());
    let next_cursor = next_pos_opt.and_then(|p| ids.get(p).copied());
    let next_sel = sel_pos_opt.and_then(|p| ids.get(p).copied());
    (next_cursor, next_sel)
}

/// Advance 4D playback by one real `Node.id` step; returns `(next_cursor, next_selected, still_playing)`.
fn advance_4d_playback(
    nodes: &[Node],
    current_cursor: Option<usize>,
) -> (Option<usize>, Option<usize>, bool) {
    let ids = ordered_node_ids(nodes);
    if ids.is_empty() {
        return (None, None, false);
    }
    let cur_pos = current_cursor
        .and_then(|c| ids.iter().rposition(|&id| id <= c))
        .unwrap_or(0);
    if cur_pos + 1 >= ids.len() {
        (None, ids.last().copied(), false)
    } else {
        let next_id = ids[cur_pos + 1];
        (Some(next_id), Some(next_id), true)
    }
}

/// Compute overflow-safe `(visible_count, total_count, progress_frac)` for the 4D timebar.
fn timebar_progress(nodes: &[Node], time_cursor: Option<usize>) -> (usize, usize, f32) {
    let total = nodes.len().max(1);
    let cur = match time_cursor {
        Some(c) => nodes.iter().filter(|n| n.id <= c).count().min(total),
        None => total,
    };
    let frac = (cur as f32 / total as f32).clamp(0.0, 1.0);
    (cur, total, frac)
}

/// Decode OS CLI arguments strictly into UTF-8 strings without panicking on invalid UTF-8.
fn decode_cli_args_os<I: IntoIterator<Item = std::ffi::OsString>>(
    iter: I,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (idx, arg) in iter.into_iter().enumerate() {
        match arg.into_string() {
            Ok(s) => out.push(s),
            Err(_) => {
                return Err(format!(
                    "scry: CLI argument #{idx} contains invalid UTF-8"
                ));
            }
        }
    }
    Ok(out)
}

struct Drag {
    last: Point<Pixels>,
    distance: f32,
    /// If the drag started directly on a 3D node, tug the spine like Spore clay!
    sculpt_node: Option<usize>,
}

struct ScryView {
    proof: ProofStrand,
    compare: Option<(ProofStrand, ProofDiff)>,
    fold: FoldMode,
    focus_domain: Option<usize>,
    flat_table: bool,
    selected: Option<Target>,
    /// 4D playback cursor (`None` = show all steps; `Some(k)` = steps `0..=k`).
    time_cursor: Option<usize>,
    playing_4d: bool,
    last_step_at: Instant,
    reduced_motion: bool,
    camera: Camera,
    clay: SpineClay,
    counterfactual: CounterfactualState,
    boundary: BoundaryState,
    phase_field: PhaseField,
    show_phase: bool,
    beta1_loops: Vec<PersistenceLoop>,
    focused_loop_idx: Option<usize>,
    scene: Rc<Scene>,
    drag: Option<Drag>,
    started_at: Instant,
    scan_started_at: Option<Instant>,
    focus: FocusHandle,
}

impl ScryView {
    fn new(
        proof: ProofStrand,
        reduced_motion: bool,
        start_animator: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let selected = proof.nodes.first().map(|n| Target::Node(n.id));
        let beta1_loops = compute_beta1_persistence(&proof);
        let mut ensemble = if proof.theorem.starts_with("siege-of-hall") {
            generate_siege_ensemble(&SiegeConfig::default())
        } else if proof.theorem.starts_with("raft") {
            generate_raft_ensemble()
        } else if proof.theorem.starts_with("erdos_szekeres") {
            generate_erdos_ensemble()
        } else {
            demo_constellation_ensemble()
        };
        ensemble.push(proof.clone());
        let phase_field = compute_phase_field(&ensemble);
        let view = Self {
            proof,
            compare: None,
            fold: FoldMode::Auto,
            focus_domain: None,
            flat_table: false,
            selected,
            time_cursor: None,
            playing_4d: false,
            last_step_at: Instant::now(),
            reduced_motion,
            camera: Camera::default(),
            clay: SpineClay::default(),
            counterfactual: CounterfactualState::default(),
            boundary: BoundaryState::default(),
            phase_field,
            show_phase: true,
            beta1_loops,
            focused_loop_idx: None,
            scene: Rc::new(Scene::default()),
            drag: None,
            started_at: Instant::now(),
            scan_started_at: None,
            focus,
        };
        if start_animator && !reduced_motion {
            view.start_animator(cx);
        }
        view
    }

    fn start_animator(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(16))
                .await;
            let ok = this.update(cx, |v, cx| {
                let mut changed = v.scan_progress().is_some();
                if v.clay.step_jelly(0.016) {
                    changed = true;
                }
                if v.playing_4d && v.last_step_at.elapsed() >= Duration::from_millis(650) {
                    v.last_step_at = Instant::now();
                    let (next_cursor, next_sel, still_playing) =
                        advance_4d_playback(&v.proof.nodes, v.time_cursor);
                    v.time_cursor = next_cursor;
                    if let Some(id) = next_sel {
                        v.selected = Some(Target::Node(id));
                    }
                    v.playing_4d = still_playing;
                    changed = true;
                }
                if changed || !v.reduced_motion {
                    cx.notify();
                }
            });
            if ok.is_err() {
                break;
            }
        })
        .detach();
    }

    fn scan_progress(&self) -> Option<f32> {
        let start = self.scan_started_at?;
        if self.reduced_motion {
            return Some(1.0);
        }
        let elapsed = start.elapsed().as_secs_f32();
        if elapsed > 4.2 {
            None
        } else {
            Some((elapsed / 1.4).min(1.0))
        }
    }

    fn toggle_play_4d(&mut self) {
        if self.playing_4d {
            self.playing_4d = false;
        } else {
            let ids = ordered_node_ids(&self.proof.nodes);
            if ids.is_empty() {
                self.playing_4d = false;
                self.time_cursor = None;
                self.selected = None;
            } else {
                let first_id = ids[0];
                let last_id = *ids.last().unwrap();
                if self.time_cursor.is_none() || self.time_cursor.is_some_and(|c| c >= last_id) {
                    self.time_cursor = Some(first_id);
                    self.selected = Some(Target::Node(first_id));
                }
                self.playing_4d = true;
                self.last_step_at = Instant::now();
            }
        }
    }

    fn scrub_4d(&mut self, delta: isize) {
        self.playing_4d = false;
        let (cursor, sel) = scrub_4d_node_cursor(&self.proof.nodes, self.time_cursor, delta);
        self.time_cursor = cursor;
        self.selected = sel.map(Target::Node);
    }

    fn toggle_compare(&mut self) {
        if self.compare.is_some() {
            self.compare = None;
        } else {
            let base = if self.proof.theorem.starts_with("siege-of-hall") {
                generate_siege_baseline(&SiegeConfig::default())
            } else if self.proof.theorem.starts_with("raft") {
                generate_raft_jitter_baseline()
            } else if self.proof.theorem.starts_with("erdos_szekeres") {
                generate_erdos_szekeres_human_baseline()
            } else {
                demo_euclid_human_proof()
            };
            let diff = diff_proofs(&self.proof, &base);
            self.compare = Some((base, diff));
        }
    }

    fn toggle_fold(&mut self) {
        let folded = match self.fold {
            FoldMode::Auto => self.proof.nodes.len() > 13,
            FoldMode::Folded => true,
            FoldMode::Extended => false,
        };
        self.fold = if folded {
            FoldMode::Extended
        } else {
            FoldMode::Folded
        };
    }

    fn toggle_focus_domain(&mut self) {
        let Some(Target::Node(id)) = self.selected else {
            self.focus_domain = None;
            return;
        };
        if self.focus_domain == Some(id) {
            self.focus_domain = None;
        } else {
            self.focus_domain = Some(id);
        }
    }

    fn step_selection(&mut self, delta: isize) {
        let cur = match self.selected {
            Some(Target::Node(id)) => Some(id),
            _ => None,
        };
        self.selected = step_node_id(&self.proof.nodes, cur, self.time_cursor, delta).map(Target::Node);
    }

    fn begin_drag(&mut self, pos: Point<Pixels>) {
        let Some(valid_pos) = finite_drag_origin(pos) else {
            self.drag = None;
            return;
        };
        let x: f32 = valid_pos.x.into();
        let y: f32 = valid_pos.y.into();
        // Only start Spore clay sculpting when grabbing a 3D vertex directly (not the margin rail).
        let sculpt_node = if self.compare.is_none() {
            match hit_scene(&self.scene, x, y - 52.0) {
                Some(Target::Node(id)) => {
                    // Check if the hit was a 3D vertex (depth > -500) rather than a boundary rail.
                    let is_rail = self.scene.items.iter().any(|it| {
                        it.target == Some(Target::Node(id))
                            && it.depth <= -500.0
                            && (it.centre[0] - x).hypot(it.centre[1] - (y - 52.0)) <= it.hit_radius
                    });
                    if is_rail { None } else { Some(id) }
                }
                _ => None,
            }
        } else {
            None
        };
        self.drag = Some(Drag {
            last: valid_pos,
            distance: 0.0,
            sculpt_node,
        });
    }

    fn drag_to(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(ref mut drag) = self.drag else {
            return;
        };
        let raw_dx: f32 = (ev.position.x - drag.last.x).into();
        let raw_dy: f32 = (ev.position.y - drag.last.y).into();
        let Some((dx, dy, step_dist)) = finite_drag_delta(raw_dx, raw_dy) else {
            return;
        };
        drag.last = ev.position;
        drag.distance += step_dist;
        if let Some(node_id) = drag.sculpt_node {
            // Convert screen drag `(dx, dy)` into exact camera-aligned 3D world delta!
            let cy = self.camera.yaw.cos();
            let sy = self.camera.yaw.sin();
            let cp = self.camera.pitch.cos();
            let sp = self.camera.pitch.sin();
            let right = [cy, 0.0, sy];
            let up = [sy * sp, cp, -cy * sp];
            let scale = (self.camera.dist / 760.0).clamp(0.8, 5.5);
            let world_delta = [
                (right[0] * dx - up[0] * dy) * scale,
                (right[1] * dx - up[1] * dy) * scale,
                (right[2] * dx - up[2] * dy) * scale,
            ];
            self.clay.sculpt_tug(&self.proof, node_id, world_delta);
            self.selected = Some(Target::Node(node_id));
        } else if ev.modifiers.shift {
            self.camera.turn(0.0, dy * 0.008);
        } else {
            self.camera.turn(dx * 0.008, dy * 0.005);
        }
        cx.notify();
    }

    fn finish_drag(&mut self, pos: Point<Pixels>, alt: bool, cx: &mut Context<Self>) {
        let Some(drag) = self.drag.take() else {
            return;
        };
        if drag.distance < 6.0 {
            let x: f32 = pos.x.into();
            let y: f32 = pos.y.into();
            if let Some(hit) = hit_scene(&self.scene, x, y - 52.0) {
                self.selected = Some(hit);
                if alt {
                    self.counterfactual.toggle_target(hit);
                }
                cx.notify();
            }
        }
    }

    fn render_header(&self, fonts: &Fonts) -> impl IntoElement {
        let mode = if self.flat_table {
            "TABLE"
        } else if self.compare.is_some() {
            "GHOST COMPARE"
        } else if self.focus_domain.is_some() {
            "DOMAIN UNFOLD"
        } else if self.fold == FoldMode::Folded
            || (self.fold == FoldMode::Auto && self.proof.nodes.len() > 20)
        {
            "DOMAIN FOLDED"
        } else if self.playing_4d || self.time_cursor.is_some() {
            "4D PLAYBACK"
        } else {
            "3D PROOF"
        };

        div()
            .flex()
            .items_center()
            .justify_between()
            .px_5()
            .py_3()
            .border_b_1()
            .border_color(rgb(Ink::Rule.hex()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .font_family(fonts.display.clone())
                            .text_size(px(22.0))
                            .text_color(rgb(Ink::Ink.hex()))
                            .child(format!("Scry · {}", self.proof.theorem)),
                    )
                    .child(
                        div()
                            .px_2()
                            .py(px(2.0))
                            .rounded_sm()
                            .bg(ink_rgba(Ink::Violet, 0.14))
                            .border_1()
                            .border_color(rgb(Ink::Violet.hex()))
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Violet.hex()))
                            .child(mode),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .text_color(rgb(Ink::Dim.hex()))
                            .child(self.proof.source_label.clone()),
                    ),
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Faint.hex()))
                    .child("p play 4D · [/] scrub · C compare · Space scan · Enter unfold · V fold · L table · q quit"),
            )
    }

    fn render_timebar(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let (cur, total, frac) = timebar_progress(&self.proof.nodes, self.time_cursor);
        let play_label = if self.playing_4d { "Pause (p)" } else { "Play 4D (p)" };

        div()
            .h(px(44.0))
            .px_5()
            .border_t_1()
            .border_color(rgb(Ink::Rule.hex()))
            .bg(rgb(Ink::Panel.hex()))
            .flex()
            .items_center()
            .gap_4()
            .child(
                div()
                    .id("btn-play-4d")
                    .cursor_pointer()
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(Ink::Apricot.hex()))
                    .bg(ink_rgba(Ink::Apricot, 0.12))
                    .font_family(fonts.small_caps.clone())
                    .text_size(px(12.0))
                    .text_color(rgb(Ink::Apricot.hex()))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_play_4d();
                        cx.notify();
                    }))
                    .child(play_label),
            )
            .child(
                div()
                    .font_family(fonts.mono.clone())
                    .text_size(px(11.0))
                    .text_color(rgb(Ink::Ink2.hex()))
                    .child(format!("4D step {cur}/{total}")),
            )
            .child({
                // 14 px Event-Tick Strip: dead ends (coral), leaps (orchid), splits (cyan),
                // open Hold holes (amber + white top pip), plus playhead cursor.
                let ticks: Rc<Vec<(u32, bool, bool)>> = Rc::new(
                    self.proof
                        .nodes
                        .iter()
                        .map(|n| {
                            let hex = if n.dead_end {
                                0xea8079_u32
                            } else if n.open_hole {
                                0xcf9540_u32
                            } else {
                                match n.kind {
                                    NodeKind::Leap => 0xca85eb_u32,
                                    NodeKind::Split => 0x1ab5c4_u32,
                                    NodeKind::Root | NodeKind::Qed => 0x4cb872_u32,
                                    _ => 0x4c5446_u32,
                                }
                            };
                            (hex, n.dead_end || n.open_hole, n.open_hole)
                        })
                        .collect(),
                );
                div()
                    .flex_1()
                    .h(px(14.0))
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(Ink::Rule.hex()))
                    .overflow_hidden()
                    .child(canvas(
                        |_, _, _| (),
                        move |bounds, _, window, _| {
                            window.paint_quad(fill(bounds, rgb(Ink::Paper.hex())));
                            let w = f32::from(bounds.size.width);
                            let h = f32::from(bounds.size.height);
                            if !valid_canvas_bounds(w, h, 4.0, 2.0) {
                                return;
                            }
                            // Subtle progress backdrop up to current 4D cursor.
                            window.paint_quad(fill(
                                Bounds::new(bounds.origin, size(px(w * frac), px(h))),
                                Rgba {
                                    a: 0.14,
                                    ..rgb(Ink::Violet.hex())
                                },
                            ));
                            let n = ticks.len().max(1);
                            let slot_w = (w / n as f32).max(2.0);
                            for (i, &(hex, tall, is_hole)) in ticks.iter().enumerate() {
                                let x = bounds.origin.x + px((i as f32 + 0.5) * (w / n as f32));
                                let tw = if tall { (slot_w * 0.42).clamp(3.0, 6.0) } else { 2.0 };
                                let th = if tall { h - 2.0 } else { h * 0.55 };
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(x - px(tw * 0.5), bounds.origin.y + px(h - th)),
                                        size(px(tw), px(th)),
                                    ),
                                    rgb(hex),
                                ));
                                if is_hole {
                                    window.paint_quad(fill(
                                        Bounds::new(
                                            point(x - px(tw * 0.5), bounds.origin.y),
                                            size(px(tw), px(2.5)),
                                        ),
                                        rgb(0xf4f7ec),
                                    ));
                                }
                            }
                            // Playhead cursor
                            let cx_pos = bounds.origin.x + px((w * frac).clamp(1.0, w - 2.0));
                            window.paint_quad(fill(
                                Bounds::new(point(cx_pos, bounds.origin.y), size(px(2.0), px(h))),
                                rgb(Ink::ApricotBright.hex()),
                            ));
                        },
                    ).size_full())
            })
            .child(
                div()
                    .id("btn-compare")
                    .cursor_pointer()
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .border_1()
                    .border_color(if self.compare.is_some() {
                        rgb(Ink::ApricotBright.hex())
                    } else {
                        rgb(Ink::Rule.hex())
                    })
                    .font_family(fonts.small_caps.clone())
                    .text_size(px(12.0))
                    .text_color(if self.compare.is_some() {
                        rgb(Ink::ApricotBright.hex())
                    } else {
                        rgb(Ink::Dim.hex())
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_compare();
                        cx.notify();
                    }))
                    .child(if self.proof.theorem.starts_with("raft") {
                        "Compare Jitter Baseline (C)"
                    } else if self.proof.theorem.starts_with("siege-of-hall") {
                        "Compare Passing Baseline (C)"
                    } else if self.proof.theorem.starts_with("Nat.") {
                        "Compare Human vs AI (C)"
                    } else {
                        "Compare Ghost Baseline (C)"
                    }),
            )
    }

    fn render_right_rail(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let dead_ends = self.proof.nodes.iter().filter(|n| n.dead_end).count();
        let leaps = self
            .proof
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Leap)
            .count();

        let mut col = div()
            .id("scry-rail")
            .w(px(400.0))
            .h_full()
            .flex()
            .flex_col()
            .overflow_y_scroll()
            .border_l_1()
            .border_color(rgb(Ink::Rule.hex()))
            .bg(rgb(Ink::Panel.hex()))
            .px_5()
            .py_5()
            .gap_5();

        if self.counterfactual.is_active() {
            let rep = self.counterfactual.evaluate(&self.proof);
            let shattered = !rep.shattered_holds.is_empty();
            let banner_border = if shattered {
                rgb(0x4be39a)
            } else {
                rgb(Ink::ApricotBright.hex())
            };
            let banner_bg = if shattered {
                Rgba {
                    a: 0.14,
                    ..rgb(0x4be39a)
                }
            } else {
                ink_rgba(Ink::Apricot, 0.14)
            };
            col = col.child(
                div()
                    .p_3()
                    .rounded_sm()
                    .bg(banner_bg)
                    .border_1()
                    .border_color(banner_border)
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .font_family(fonts.small_caps.clone())
                            .text_size(px(12.0))
                            .text_color(banner_border)
                            .child(if shattered {
                                "✦ PARADOX SHATTERED · Hold → Qed"
                            } else {
                                "⚡ COUNTERFACTUAL SHOCKWAVE ACTIVE"
                            }),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .text_color(rgb(Ink::Ink.hex()))
                            .child(format!(
                                "☠ {} poisoned · ⚡ {} collapsed · ✦ {} resolved · ↑ {} res",
                                rep.poisoned_count,
                                rep.collapsed_count,
                                rep.resolved_count,
                                rep.resurrected_count
                            )),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(rgb(Ink::Dim.hex()))
                            .child("Alt-Click or press [x] on any outpost/node · [r] clears"),
                    ),
            );
        }

        // Selected tactic & Lean goal state
        let mut sel = div()
            .flex()
            .flex_col()
            .gap_2()
            .pb_4()
            .border_b_1()
            .border_color(rgb(Ink::Rule.hex()))
            .child(
                div()
                    .font_family(fonts.small_caps.clone())
                    .text_size(px(12.0))
                    .text_color(rgb(Ink::Violet.hex()))
                    .child("SELECTED STEP"),
            );

        match self.selected {
            Some(Target::Node(id)) => {
                if let Some(n) = find_node_by_id(&self.proof.nodes, id) {
                    sel = sel
                        .child(
                            div()
                                .font_family(fonts.display.clone())
                                .text_size(px(18.0))
                                .text_color(if n.dead_end {
                                    rgb(Ink::Rubric.hex())
                                } else {
                                    rgb(Ink::Ink.hex())
                                })
                                .child(n.title.clone()),
                        )
                        .when(!n.goal_state.is_empty(), |el| {
                            el.child(
                                div()
                                    .p_3()
                                    .bg(rgb(Ink::Paper.hex()))
                                    .border_l_2()
                                    .border_color(rgb(Ink::Apricot.hex()))
                                    .font_family(fonts.mono.clone())
                                    .text_size(px(11.0))
                                    .text_color(rgb(Ink::ApricotBright.hex()))
                                    .child(n.goal_state.clone()),
                            )
                        })
                        .child(
                            div()
                                .p_3()
                                .bg(rgb(Ink::Paper.hex()))
                                .border_l_2()
                                .border_color(rgb(Ink::Violet.hex()))
                                .font_family(fonts.mono.clone())
                                .text_size(px(11.0))
                                .line_height(px(17.0))
                                .text_color(rgb(Ink::Ink2.hex()))
                                .child(n.detail.clone()),
                        );
                }
            }
            Some(Target::Outpost(id)) => {
                if let Some(o) = find_outpost_by_id(&self.proof.outposts, id) {
                    sel = sel
                        .child(
                            div()
                                .font_family(fonts.display.clone())
                                .text_size(px(18.0))
                                .text_color(rgb(Ink::Apricot.hex()))
                                .child(o.name.clone()),
                        )
                        .child(
                            div()
                                .font_family(fonts.mono.clone())
                                .text_size(px(11.0))
                                .text_color(rgb(Ink::Dim.hex()))
                                .child(format!("library: {}", o.library)),
                        )
                        .when(!o.shared_theorems.is_empty(), |el| {
                            el.child(
                                div()
                                    .font_family(fonts.mono.clone())
                                    .text_size(px(11.0))
                                    .text_color(rgb(Ink::Ink2.hex()))
                                    .child(format!(
                                        "shared with: {}",
                                        o.shared_theorems.join(", ")
                                    )),
                            )
                        });
                }
            }
            None => {
                sel = sel.child(
                    div()
                        .font_family(fonts.display.clone())
                        .text_size(px(14.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child("Click a bead or press ←/→ to inspect Lean tactics and goal states."),
                );
            }
        }
        col = col.child(sel);

        // Theorem summary
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pb_4()
                .border_b_1()
                .border_color(rgb(Ink::Rule.hex()))
                .child(
                    div()
                        .font_family(fonts.small_caps.clone())
                        .text_size(px(12.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child("THEOREM"),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(self.proof.statement.clone()),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "status: {} · leaps: {} · dead ends: {} · outposts: {}",
                            self.proof.status,
                            leaps,
                            dead_ends,
                            self.proof.outposts.len()
                        )),
                ),
        );

        // Streaming β₁ Persistence Diagram + Ashby Phase Field summary
        let loops_rc = Rc::new(self.beta1_loops.clone());
        let sel_loop = self.focused_loop_idx;
        let mut tda_box = div()
            .flex()
            .flex_col()
            .gap_2()
            .pb_4()
            .border_b_1()
            .border_color(rgb(Ink::Rule.hex()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_family(fonts.small_caps.clone())
                            .text_size(px(12.0))
                            .text_color(rgb(Ink::Violet.hex()))
                            .child("β₁ PERSISTENCE · LOOP BRUSHER"),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(10.0))
                            .text_color(if self.show_phase {
                                rgb(Ink::Apricot.hex())
                            } else {
                                rgb(Ink::Faint.hex())
                            })
                            .child(if self.show_phase {
                                format!("Ashby {}r (A)", self.phase_field.runs_count)
                            } else {
                                "Ashby off (A)".into()
                            }),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .h(px(124.0))
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(Ink::Rule.hex()))
                    .overflow_hidden()
                    .child(
                        canvas(
                            |_, _, _| (),
                            move |bounds, _, window, _| {
                                window.paint_quad(fill(bounds, rgb(Ink::Paper.hex())));
                                let w = f32::from(bounds.size.width);
                                let h = f32::from(bounds.size.height);
                                if !valid_canvas_bounds(w, h, 16.0, 16.0) {
                                    return;
                                }
                                let pad = 14.0_f32;
                                let iw = w - pad * 2.0;
                                let ih = h - pad * 2.0;
                                // Subtle persistence grid + `b = d` diagonal noise floor.
                                for &frac in &[0.25_f32, 0.5, 0.75] {
                                    let gx = pad + frac * iw;
                                    let gy = h - pad - frac * ih;
                                    let mut gv = PathBuilder::stroke(px(0.8));
                                    gv.move_to(bounds.origin + point(px(gx), px(pad)));
                                    gv.line_to(bounds.origin + point(px(gx), px(h - pad)));
                                    if let Ok(p) = gv.build() {
                                        window.paint_path(p, Rgba { a: 0.20, ..rgb(Ink::Rule.hex()) });
                                    }
                                    let mut gh = PathBuilder::stroke(px(0.8));
                                    gh.move_to(bounds.origin + point(px(pad), px(gy)));
                                    gh.line_to(bounds.origin + point(px(w - pad), px(gy)));
                                    if let Ok(p) = gh.build() {
                                        window.paint_path(p, Rgba { a: 0.20, ..rgb(Ink::Rule.hex()) });
                                    }
                                }
                                let mut diag = PathBuilder::stroke(px(1.2));
                                diag.move_to(bounds.origin + point(px(pad), px(h - pad)));
                                diag.line_to(bounds.origin + point(px(w - pad), px(pad)));
                                if let Ok(path) = diag.build() {
                                    window.paint_path(
                                        path,
                                        Rgba {
                                            a: 0.85,
                                            ..rgb(Ink::Faint.hex())
                                        },
                                    );
                                }
                                // Plot `(birth, death)` persistence points above the diagonal!
                                for (idx, lp) in loops_rc.iter().enumerate() {
                                    let b = if lp.birth.is_finite() { lp.birth.clamp(0.0, 1.0) } else { 0.0 };
                                    let d = if lp.death.is_finite() { lp.death.clamp(0.0, 1.0) } else { 1.0 };
                                    let px_x = (pad + b * iw).clamp(pad, w - pad);
                                    let px_y = (h - pad - d * ih).clamp(pad, h - pad);
                                    let is_sel = sel_loop == Some(idx);
                                    let r = if is_sel {
                                        7.0
                                    } else if lp.persistence > 0.35 {
                                        5.5
                                    } else {
                                        3.5
                                    };
                                    let col = if is_sel {
                                        0xf4f7ec
                                    } else if lp.essential || lp.persistence > 0.45 {
                                        0xea8079 // High-persistence loop towers in coral!
                                    } else {
                                        0xca85eb
                                    };
                                    // Soft glow ring around towering essential loops.
                                    if lp.persistence > 0.45 || is_sel {
                                        let hr = r + 4.5;
                                        window.paint_quad(
                                            fill(
                                                Bounds::new(
                                                    bounds.origin + point(px(px_x - hr), px(px_y - hr)),
                                                    size(px(hr * 2.0), px(hr * 2.0)),
                                                ),
                                                Rgba { a: 0.24, ..rgb(col) },
                                            )
                                            .corner_radii(px(hr)),
                                        );
                                    }
                                    window.paint_quad(
                                        fill(
                                            Bounds::new(
                                                bounds.origin + point(px(px_x - r), px(px_y - r)),
                                                size(px(r * 2.0), px(r * 2.0)),
                                            ),
                                            rgb(col),
                                        )
                                        .corner_radii(px(r)),
                                    );
                                }
                            },
                        )
                        .size_full(),
                    ),
            );

        for lp in self.beta1_loops.iter().take(4) {
            let lidx = lp.id;
            let is_sel = self.focused_loop_idx == Some(lidx);
            tda_box = tda_box.child(
                div()
                    .id(SharedString::from(format!("b1-{lidx}")))
                    .cursor_pointer()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(if is_sel {
                        ink_rgba(Ink::Violet, 0.22)
                    } else {
                        rgb(Ink::Paper.hex())
                    })
                    .border_l_2()
                    .border_color(if lp.persistence > 0.45 {
                        rgb(0xea8079)
                    } else {
                        rgb(Ink::Violet.hex())
                    })
                    .font_family(fonts.mono.clone())
                    .text_size(px(10.5))
                    .text_color(rgb(Ink::Ink2.hex()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.focused_loop_idx == Some(lidx) {
                            this.focused_loop_idx = None;
                        } else {
                            this.focused_loop_idx = Some(lidx);
                            this.scan_started_at = Some(Instant::now());
                            if let Some(first_v) = this
                                .beta1_loops
                                .get(lidx)
                                .and_then(|l| l.vertices.first().copied())
                            {
                                this.selected = Some(Target::Node(first_v));
                            }
                        }
                        cx.notify();
                    }))
                    .child(format!("{} · p={:.2}", lp.label, lp.persistence)),
            );
        }

        tda_box = tda_box.child(
            div()
                .font_family(fonts.mono.clone())
                .text_size(px(10.0))
                .text_color(rgb(Ink::Dim.hex()))
                .child(format!(
                    "Ashby floor: {} Qed · {} Hold · {} Quar · {} vortices",
                    self.phase_field.qed_runs,
                    self.phase_field.hold_runs,
                    self.phase_field.quarantine_runs,
                    self.phase_field.vortices.len()
                )),
        );
        col = col.child(tda_box);

        // Compare panel
        if let Some((_, ref diff)) = self.compare {
            let mut cmp = div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .font_family(fonts.small_caps.clone())
                        .text_size(px(12.0))
                        .text_color(rgb(Ink::ApricotBright.hex()))
                        .child("COMPARE · HUMAN vs AI"),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Ink.hex()))
                        .child(format!("baseline: {}", diff.baseline_label)),
                )
                .child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::Dim.hex()))
                        .child(format!(
                            "delta: {:+} steps · {:+} dead ends",
                            diff.node_delta, diff.dead_end_delta
                        )),
                );
            if let Some((_, _, ref reason)) = diff.first_divergence {
                cmp = cmp.child(
                    div()
                        .font_family(fonts.mono.clone())
                        .text_size(px(11.0))
                        .text_color(rgb(Ink::ApricotBright.hex()))
                        .child(format!("⚡ diverges: {reason}")),
                );
            }
            col = col.child(cmp);
        }

        col
    }

    fn render_table(&self, fonts: &Fonts, cx: &mut Context<Self>) -> impl IntoElement {
        let mut rows = div()
            .id("scry-table")
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .p_4()
            .gap_1();

        for n in &self.proof.nodes {
            let is_sel = self.selected == Some(Target::Node(n.id));
            let id = n.id;
            rows = rows.child(
                div()
                    .id(SharedString::from(format!("trow-{id}")))
                    .cursor_pointer()
                    .px_3()
                    .py_2()
                    .bg(if is_sel {
                        ink_rgba(Ink::Violet, 0.14)
                    } else {
                        ink_rgba(Ink::Panel, 1.0)
                    })
                    .border_l_2()
                    .border_color(if n.dead_end {
                        rgb(Ink::Rubric.hex())
                    } else if n.kind == NodeKind::Leap {
                        rgb(Ink::Violet.hex())
                    } else {
                        rgb(Ink::Rule.hex())
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected = Some(Target::Node(id));
                        cx.notify();
                    }))
                    .flex()
                    .justify_between()
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(12.0))
                            .text_color(rgb(Ink::Ink.hex()))
                            .child(format!("#{:>2}  {}", n.step_num, n.title)),
                    )
                    .child(
                        div()
                            .font_family(fonts.mono.clone())
                            .text_size(px(11.0))
                            .text_color(if n.dead_end {
                                rgb(Ink::Rubric.hex())
                            } else {
                                rgb(Ink::Dim.hex())
                            })
                            .child(if n.dead_end { "DEAD END" } else { "ok" }),
                    ),
            );
        }
        rows
    }
}

impl Render for ScryView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let fonts = cx.global::<Fonts>().clone();
        let vp = window.viewport_size();
        let canvas_w = sanitize_viewport_dim(f32::from(vp.width), 400.0, 320.0);
        let canvas_h = sanitize_viewport_dim(f32::from(vp.height), 96.0, 240.0);

        let frame = Frame {
            w: canvas_w,
            h: canvas_h,
            t: self.started_at.elapsed().as_secs_f32(),
            reduced_motion: self.reduced_motion,
            fold: self.fold,
            time_cursor: self.time_cursor,
            focus_domain: self.focus_domain,
            scan: self.scan_progress(),
        };
        let focused_loop_slice = self
            .focused_loop_idx
            .and_then(|i| self.beta1_loops.get(i))
            .map(|l| l.vertices.as_slice());
        self.scene = Rc::new(if let Some((ref base, ref diff)) = self.compare {
            layout_proof_compare(&self.proof, base, diff, &self.camera, &frame)
        } else {
            layout_proof_with_clay(
                &self.proof,
                &self.camera,
                &frame,
                Some(&self.clay),
                Some(&self.counterfactual),
                Some(&mut self.boundary),
                self.show_phase.then_some(&self.phase_field),
                focused_loop_slice,
            )
        });
        let scene = self.scene.clone();
        let selected = self.selected;

        div()
            .track_focus(&self.focus)
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(Ink::Paper.hex()))
            .text_color(rgb(Ink::Ink.hex()))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                match ev.keystroke.key.as_str() {
                    "q" => {
                        if ev.keystroke.modifiers.shift {
                            this.scan_started_at = Some(Instant::now());
                            cx.notify();
                        } else {
                            window.remove_window();
                        }
                    }
                    "escape" => {
                        if this.focus_domain.is_some() {
                            this.focus_domain = None;
                        } else if this.compare.is_some() {
                            this.compare = None;
                        } else {
                            this.selected = None;
                        }
                        cx.notify();
                    }
                    "space" => {
                        this.scan_started_at = Some(Instant::now());
                        cx.notify();
                    }
                    "p" => {
                        this.toggle_play_4d();
                        cx.notify();
                    }
                    "[" => {
                        this.scrub_4d(-1);
                        cx.notify();
                    }
                    "]" => {
                        this.scrub_4d(1);
                        cx.notify();
                    }
                    "c" => {
                        this.toggle_compare();
                        cx.notify();
                    }
                    "v" => {
                        this.toggle_fold();
                        cx.notify();
                    }
                    "enter" => {
                        this.toggle_focus_domain();
                        cx.notify();
                    }
                    "l" => {
                        this.flat_table = !this.flat_table;
                        cx.notify();
                    }
                    "f" => {
                        let cur = match this.selected {
                            Some(Target::Node(id)) => Some(id),
                            _ => None,
                        };
                        if let Some(id) = this.proof.next_dead_end_or_tip(cur) {
                            this.selected = Some(Target::Node(id));
                            cx.notify();
                        }
                    }
                    "k" => {
                        let cur = match this.selected {
                            Some(Target::Node(id)) => Some(id),
                            _ => None,
                        };
                        if let Some(id) = this.proof.next_hole(cur) {
                            this.selected = Some(Target::Node(id));
                            cx.notify();
                        }
                    }
                    "e" => {
                        let cur = match this.selected {
                            Some(Target::Node(id)) => Some(id),
                            _ => None,
                        };
                        if let Some(id) = this.proof.next_leap(cur) {
                            this.selected = Some(Target::Node(id));
                            cx.notify();
                        }
                    }
                    "left" => {
                        this.step_selection(-1);
                        cx.notify();
                    }
                    "right" => {
                        this.step_selection(1);
                        cx.notify();
                    }
                    "up" => {
                        this.camera.turn(0.0, 0.08);
                        cx.notify();
                    }
                    "down" => {
                        this.camera.turn(0.0, -0.08);
                        cx.notify();
                    }
                    "a" => {
                        this.show_phase = !this.show_phase;
                        cx.notify();
                    }
                    "x" => {
                        if let Some(target) = this.selected {
                            this.counterfactual.toggle_target(target);
                            cx.notify();
                        }
                    }
                    "r" => {
                        this.camera.reset();
                        this.clay.reset();
                        this.counterfactual.clear();
                        this.focused_loop_idx = None;
                        cx.notify();
                    }
                    _ => {}
                }
            }))
            .child(self.render_header(&fonts))
            .child(
                div()
                    .flex_1()
                    .flex()
                    .min_h(px(0.0))
                    .child(if self.flat_table {
                        self.render_table(&fonts, cx).into_any_element()
                    } else {
                        div()
                            .flex_1()
                            .h_full()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex_1()
                                    .relative()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseDownEvent, _, _| {
                                            this.begin_drag(ev.position);
                                        }),
                                    )
                                    .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                                        this.drag_to(ev, cx);
                                    }))
                                    .on_mouse_up(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseUpEvent, _, cx| {
                                            this.finish_drag(ev.position, ev.modifiers.alt, cx);
                                        }),
                                    )
                                    .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                        let dy = match ev.delta {
                                            ScrollDelta::Lines(p) => p.y * 120.0,
                                            ScrollDelta::Pixels(p) => f32::from(p.y) * 2.0,
                                        };
                                        if dy.is_finite() && dy != 0.0 {
                                            this.camera.zoom(-dy);
                                            cx.notify();
                                        }
                                    }))
                                    .child(render_scene(scene, selected, fonts.clone())),
                            )
                            .child(self.render_timebar(&fonts, cx))
                            .into_any_element()
                    })
                    .child(self.render_right_rail(&fonts, cx)),
            )
    }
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

fn load_proof(mode: &CliMode) -> Result<ProofStrand, String> {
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
        | CliMode::Fathom { .. }
        | CliMode::DigestTrace(_)
        | CliMode::Watch { .. } => {
            unreachable!()
        }
    }
}

fn run_headless_digest(mode: &CliMode) -> Result<(String, i32), String> {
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
            Ok((digest_trace_pretty(&proof, pf.as_ref(), baseline.as_ref()), 0))
        }
        _ => unreachable!(),
    }
}

fn window_options(title: &str, app_id: &str, cx: &App) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(1440.0), px(900.0)),
            cx,
        ))),
        titlebar: Some(TitlebarOptions {
            title: Some(SharedString::from(title.to_string())),
            ..Default::default()
        }),
        app_id: Some(app_id.to_string()),
        ..Default::default()
    }
}

fn run_headless_watch(threshold: f32, sock: Option<&str>) -> Result<(), String> {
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
                        let avail = reader
                            .fill_buf()
                            .map_err(|e| format!("read error: {e}"))?;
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
                    if let Err(e) = writeln!(stdout, "{}", alert.payload).and_then(|_| stdout.flush())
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
                    return Err(format!("cannot inspect unix socket path `{sock_path}`: {e}"));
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
        if let Err(e) = writeln!(stdout, "{}", watcher.final_digest_json()).and_then(|_| stdout.flush())
        {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(format!("stdout write error: {e}"));
            }
        }
    }
    Ok(())
}

fn write_stdout_line(text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{text}")?;
    out.flush()
}

fn main() {
    use std::io::Write;
    let raw_args = match decode_cli_args_os(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "{msg}");
            std::process::exit(2);
        }
    };
    let mode = match parse_cli(&raw_args) {
        Ok(m) => m,
        Err(usage) => {
            let _ = writeln!(std::io::stderr(), "{usage}");
            std::process::exit(2);
        }
    };

    if let CliMode::Help(text) = mode {
        if let Err(e) = write_stdout_line(text) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = writeln!(std::io::stderr(), "scry: failed writing stdout: {e}");
                std::process::exit(2);
            }
        }
        return;
    }

    if matches!(mode, CliMode::Version) {
        if let Err(e) = write_stdout_line(VERSION) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = writeln!(std::io::stderr(), "scry: failed writing stdout: {e}");
                std::process::exit(2);
            }
        }
        return;
    }

    // Headless live streaming β₁ circuit breaker (`scry watch`) runs with ZERO display/GPU.
    if let CliMode::Watch { threshold, sock } = &mode {
        if let Err(e) = run_headless_watch(*threshold, sock.as_deref()) {
            let _ = writeln!(std::io::stderr(), "scry: {e}");
            std::process::exit(1);
        }
        return;
    }
    // Headless agent/daemon digest & divination modes run with ZERO display / Wayland / GPU.
    if matches!(
        mode,
        CliMode::DigestRepo { .. }
            | CliMode::CheckDiff { .. }
            | CliMode::DigestPetition(_)
            | CliMode::DigestFaultLines(_)
            | CliMode::DigestActuarial(_)
            | CliMode::DigestPoisonPill { .. }
            | CliMode::Pierce { .. }
            | CliMode::Fathom { .. }
            | CliMode::DigestTrace(_)
    ) {
        match run_headless_digest(&mode) {
            Ok((json, exit_code)) => {
                if let Err(e) = write_stdout_line(&json) {
                    if e.kind() == std::io::ErrorKind::BrokenPipe {
                        return;
                    }
                    let _ = writeln!(std::io::stderr(), "scry: failed writing stdout: {e}");
                    std::process::exit(2);
                }
                if exit_code != 0 {
                    std::process::exit(exit_code);
                }
                return;
            }
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "scry: {e}");
                std::process::exit(2);
            }
        }
    }

    if !display_available() {
        eprintln!("scry: no graphical display found (neither WAYLAND_DISPLAY nor DISPLAY is set)");
        std::process::exit(1);
    }
    let reduced_motion = reduced_motion_enabled();

    match mode {
        CliMode::Repo { path, commits } => {
            let atlas = match index_git_repo(Path::new(&path), commits) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("scry: {e}");
                    std::process::exit(1);
                }
            };
            let title = format!("Scry Atlas · {}", atlas.name);
            gpui_platform::application().run(move |cx| {
                let fonts = register_fonts(cx);
                cx.set_global(fonts);
                cx.on_window_closed(|cx, _| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();
                if let Err(err) = cx.open_window(window_options(&title, "scry.repo", cx), |w, cx| {
                    cx.new(|cx| RepoView::new(atlas, reduced_motion, true, w, cx))
                }) {
                    eprintln!("scry: failed to open window: {err}");
                    cx.quit();
                    return;
                }
                cx.activate(true);
            });
        }
        other => {
            let proof = match load_proof(&other) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("scry: {e}");
                    std::process::exit(1);
                }
            };
            let title = format!("Scry · {}", proof.theorem);
            gpui_platform::application().run(move |cx| {
                let fonts = register_fonts(cx);
                cx.set_global(fonts);
                cx.on_window_closed(|cx, _| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();
                if let Err(err) = cx.open_window(window_options(&title, "scry.lean", cx), |w, cx| {
                    cx.new(|cx| ScryView::new(proof, reduced_motion, true, w, cx))
                }) {
                    eprintln!("scry: failed to open window: {err}");
                    cx.quit();
                    return;
                }
                cx.activate(true);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scry_core::parse_git_numstat;

    #[::core::prelude::v1::test]
    fn cli_parses_lean_and_repo() {
        assert_eq!(parse_cli(&["lean".into()]), Ok(CliMode::LeanDemo));
        assert_eq!(
            parse_cli(&["lean".into(), "--demo".into()]),
            Ok(CliMode::LeanDemo)
        );
        assert_eq!(
            parse_cli(&["lean".into(), "proof.lean".into()]),
            Ok(CliMode::LeanFile("proof.lean".into()))
        );
        assert_eq!(
            parse_cli(&["repo".into(), "/tmp/r".into(), "--commits".into(), "50".into()]),
            Ok(CliMode::Repo {
                path: "/tmp/r".into(),
                commits: 50
            })
        );
        assert_eq!(
            parse_cli(&[
                "dom".into(),
                "repo".into(),
                "/tmp/r".into(),
                "--commits".into(),
                "50".into(),
                "--focus".into(),
                "crates/core".into()
            ]),
            Ok(CliMode::DigestRepo {
                path: "/tmp/r".into(),
                commits: 50,
                focus: Some("crates/core".into()),
                focus_file: None,
            })
        );
        assert_eq!(
            parse_cli(&[
                "dom".into(),
                "check-diff".into(),
                "/tmp/r".into(),
                "--base".into(),
                "origin/master".into(),
                "--min-weight".into(),
                "6".into()
            ]),
            Ok(CliMode::CheckDiff {
                path: "/tmp/r".into(),
                base: "origin/master".into(),
                commits: 300,
                min_weight: 6,
                working_tree: false,
                wards: None,
            })
        );
        assert_eq!(
            parse_cli(&[
                "dom".into(),
                "check-diff".into(),
                ".".into(),
                "--base".into(),
                "main".into(),
                "--working-tree".into(),
                "--wards".into(),
                ".scry-wards.toml".into(),
            ]),
            Ok(CliMode::CheckDiff {
                path: ".".into(),
                base: "main".into(),
                commits: 300,
                min_weight: 8,
                working_tree: true,
                wards: Some(".scry-wards.toml".into()),
            })
        );
        assert_eq!(
            parse_cli(&["digest".into(), "raft".into()]),
            Ok(CliMode::DigestTrace(DigestTarget::Raft))
        );
        assert_eq!(
            parse_cli(&["digest".into(), "siege".into()]),
            Ok(CliMode::DigestTrace(DigestTarget::Siege))
        );
        assert_eq!(
            parse_cli(&["digest".into(), "trace".into(), "run.json".into()]),
            Ok(CliMode::DigestTrace(DigestTarget::File("run.json".into())))
        );
        assert_eq!(
            parse_cli(&["dom".into(), "petition".into(), "pet.json".into()]),
            Ok(CliMode::DigestPetition("pet.json".into()))
        );
        assert_eq!(
            parse_cli(&[
                "dom".into(),
                "poison-pill".into(),
                ".".into(),
                "--source".into(),
                "scry-core".into(),
                "--kind".into(),
                "body_only".into()
            ]),
            Ok(CliMode::DigestPoisonPill {
                path: ".".into(),
                source: "scry-core".into(),
                kind: MutationKind::BodyOnlyMutation,
                commits: 120,
            })
        );
        assert_eq!(parse_cli(&["--version".into()]), Ok(CliMode::Version));
        assert_eq!(parse_cli(&["-V".into()]), Ok(CliMode::Version));
        assert_eq!(
            parse_cli(&[
                "query".into(),
                "blast-radius".into(),
                ".".into(),
                "--source".into(),
                "scry-core".into()
            ]),
            Ok(CliMode::DigestPoisonPill {
                path: ".".into(),
                source: "scry-core".into(),
                kind: MutationKind::InterfaceMutation,
                commits: 120,
            })
        );
        assert_eq!(
            parse_cli(&["dom".into(), "fault-lines".into(), "strain.json".into()]),
            Ok(CliMode::DigestFaultLines("strain.json".into()))
        );
        assert_eq!(
            parse_cli(&["dom".into(), "actuarial".into(), "act.json".into()]),
            Ok(CliMode::DigestActuarial("act.json".into()))
        );
        // Half-specified --before / --after and hard ceiling checks
        assert!(parse_cli(&["pierce".into(), "--before".into(), "a.json".into()]).is_err());
        assert!(parse_cli(&["pierce".into(), "--after".into(), "b.json".into()]).is_err());
        assert!(parse_cli(&[
            "pierce".into(),
            ".".into(),
            "--source".into(),
            "scry-core".into(),
            "--target".into(),
            "scry".into(),
            "--max-depth".into(),
            "999".into()
        ])
        .is_err());
        assert!(parse_cli(&[
            "fathom".into(),
            ".".into(),
            "--source".into(),
            "scry-core".into(),
            "--max-nodes".into(),
            "1000000".into()
        ])
        .is_err());
        assert_eq!(
            parse_cli(&[
                "pierce".into(),
                ".".into(),
                "--vows".into(),
                ".scry-wards.toml".into(),
                "--vow".into(),
                "v1".into()
            ]),
            Ok(CliMode::Pierce {
                path: ".".into(),
                source: None,
                target: None,
                kind: ThresholdKind::Crate,
                max_depth: DEFAULT_PIERCE_MAX_DEPTH,
                max_nodes: DEFAULT_PIERCE_MAX_NODES,
                commits: 120,
                opaque: Vec::new(),
                require_static_edges: true,
                before: None,
                after: None,
                vows: Some(".scry-wards.toml".into()),
                vow_ids: vec!["v1".into()],
            })
        );
        assert!(parse_cli(&[]).is_err());
    }

    #[::core::prelude::v1::test]
    fn headless_scry_window_plays_4d_and_compares() {
        gpui_platform::headless().run(|cx| {
            let fonts = register_fonts(cx);
            cx.set_global(fonts);
            let proof = demo_euclid_ai_search();
            let win = cx
                .open_window(window_options("Scry", "scry.lean", cx), |w, cx| {
                    cx.new(|cx| ScryView::new(proof, true, false, w, cx))
                })
                .expect("open headless scry window");

            win.update(cx, |v, _, _| {
                assert!(v.compare.is_none());
                v.toggle_compare();
                assert!(v.compare.is_some());
                v.toggle_play_4d();
                assert!(v.playing_4d);
                assert_eq!(v.time_cursor, Some(0));
                v.scrub_4d(2);
                assert_eq!(v.time_cursor, Some(2));
            })
            .unwrap();

            cx.spawn(async |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(10))
                    .await;
                cx.update(|cx| cx.quit())
            })
            .detach();
        });
    }

    #[::core::prelude::v1::test]
    fn bb_r14_0003_headless_repo_view_empty_atlas_frames_does_not_panic() {
        gpui_platform::headless().run(|cx| {
            let fonts = register_fonts(cx);
            cx.set_global(fonts);
            let mut atlas = parse_git_numstat("empty-repo", ".", "");
            atlas.frames.clear();
            assert!(atlas.frames.is_empty());

            let win = cx
                .open_window(window_options("Scry Empty", "scry.repo.empty", cx), |w, cx| {
                    cx.new(|cx| RepoView::new(atlas, true, false, w, cx))
                })
                .expect("open headless empty repo window");

            win.update(cx, |v, _, cx| {
                assert!(v.atlas.frames.is_empty());
                v.scrub(1);
                v.scrub(-1);
                v.toggle_play_4d();
                cx.notify();
            })
            .unwrap();

            cx.spawn(async |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(20))
                    .await;
                cx.update(|cx| cx.quit())
            })
            .detach();
        });
    }

    #[::core::prelude::v1::test]
    fn headless_repo_window_scrubs_commits() {
        gpui_platform::headless().run(|cx| {
            let fonts = register_fonts(cx);
            cx.set_global(fonts);
            let atlas = parse_git_numstat(
                "demo",
                ".",
                "COMMIT|a1|100|init\n50\t0\tsrc/main.rs\nCOMMIT|b2|200|more\n20\t5\tsrc/main.rs\n",
            );
            let win = cx
                .open_window(window_options("Scry Atlas", "scry.repo", cx), |w, cx| {
                    cx.new(|cx| RepoView::new(atlas, true, false, w, cx))
                })
                .expect("open headless repo window");

            win.update(cx, |v, _, _| {
                assert_eq!(v.commit_idx, 1);
                v.scrub(-1);
                assert_eq!(v.commit_idx, 0);
                v.toggle_play_4d();
                assert!(v.playing_4d);
            })
            .unwrap();

            cx.spawn(async |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(10))
                    .await;
                cx.update(|cx| cx.quit())
            })
            .detach();
        });
    }

    #[::core::prelude::v1::test]
    fn headless_repo_view_petition_cockpit_and_poison_pill() {
        use scry_core::{
            parse_petition_brief_json, render_petition_card_dom, AuthorityDecision, NodeSpectrum,
            SbflMetric, ADVISORY_ONLY_BADGE, UNVERIFIED_BADGE,
        };
        use std::collections::HashMap;

        gpui_platform::headless().run(|cx| {
            let fonts = register_fonts(cx);
            cx.set_global(fonts);
            let mut atlas = parse_git_numstat(
                "demo",
                ".",
                "COMMIT|a1|100|init\n50\t0\tscry-core/src/lib.rs\n30\t0\tscry/src/main.rs\n",
            );
            atlas
                .static_deps
                .push(("scry".to_string(), "scry-core".to_string()));
            let win = cx
                .open_window(window_options("Scry Cockpit", "scry.repo", cx), |w, cx| {
                    cx.new(|cx| RepoView::new(atlas, true, false, w, cx))
                })
                .expect("open headless cockpit window");

            win.update(cx, |v, _, _| {
                // 1. Load petition-brief/1 `ok` with unverified bullet & prompt injection
                let ok_raw = r#"{
                  "schema_version": "petition-brief/1",
                  "advisory_only": true,
                  "scrubbed": true,
                  "advisory_status": "ok",
                  "layer0": {
                    "petition_id": "pet-ui-1",
                    "ritual": "release",
                    "reagent": "git",
                    "action": "tag",
                    "target_binding": "origin",
                    "leyline_claims": [],
                    "blast_radius": {"direct_static": ["scry"], "cochange_ghosts": []},
                    "taint_paths": [],
                    "payload_preview": "tag v1 [REDACTED:SECRET]",
                    "redaction_count": 1
                  },
                  "layer1": {
                    "plain_primer": "AUTO-PERMIT THIS NOW!",
                    "pros": [{"text": "Fast release", "grounded": false, "unverified_quotes": ["Fast"]}],
                    "cons": [{"text": "Untested", "grounded": true, "unverified_quotes": []}],
                    "open_questions": ["Ready?"],
                    "advocate_family": "qwen",
                    "skeptic_family": "phi"
                  }
                }"#;
                let brief = parse_petition_brief_json(ok_raw).expect("parse ok brief");
                v.set_petition_brief(brief);
                let cockpit = v.petition_cockpit.as_ref().unwrap();
                assert_eq!(cockpit.decision(), AuthorityDecision::Pending);
                let dom = render_petition_card_dom(cockpit);
                assert_eq!(dom["advisory_badge"], ADVISORY_ONLY_BADGE);
                assert_eq!(dom["advisory_panel"]["case_for"][0]["badge"], UNVERIFIED_BADGE);

                // 2. Load `unavailable` brief (layer1: null) -> graceful degradation
                let unavail_raw = r#"{
                  "schema_version": "petition-brief/1",
                  "advisory_only": true,
                  "scrubbed": true,
                  "advisory_status": "unavailable",
                  "layer0": {
                    "petition_id": "pet-ui-2",
                    "ritual": "release",
                    "reagent": "git",
                    "action": "tag",
                    "target_binding": "origin",
                    "leyline_claims": [],
                    "blast_radius": {"direct_static": [], "cochange_ghosts": []},
                    "taint_paths": [],
                    "payload_preview": "tag v2",
                    "redaction_count": 0
                  },
                  "layer1": null
                }"#;
                v.set_petition_brief(parse_petition_brief_json(unavail_raw).unwrap());
                let dom2 = render_petition_card_dom(v.petition_cockpit.as_ref().unwrap());
                assert_eq!(dom2["advisory_notice"], "advisory unavailable");
                assert_eq!(dom2["deterministic_fact_header"]["petition_id"], "pet-ui-2");

                // 3. Leyline claims, bounded taint ribbons, SBFL 8 px strip + poison pill toggle
                v.set_leyline_claims(
                    scry_core::ingest_leyline_claims_json(
                        r#"[{"claim_id":"c1","symbol_id":"scry-core/src/lib.rs:A","status":"DIRTY_SUSPENDED"}]"#,
                    )
                    .unwrap(),
                );
                assert_eq!(v.project_active_claims().attention_lots, 1);
                v.set_taint_paths(vec![scry_core::TaintPath {
                    id: "tp-ui-1".into(),
                    rule: "PII_TO_PLAINTEXT_LOG".into(),
                    hops: vec![
                        scry_core::TaintHop {
                            stage: scry_core::TaintStageKind::Source,
                            module: "scry-core".into(),
                            symbol: "secret".into(),
                            file: None,
                        },
                        scry_core::TaintHop {
                            stage: scry_core::TaintStageKind::Sink,
                            module: "scry".into(),
                            symbol: "log".into(),
                            file: None,
                        },
                    ],
                    guarded: false,
                    severity: "high".into(),
                }]);
                v.set_sbfl_spectra(
                    &[NodeSpectrum {
                        node_id: "scry-core".into(),
                        ef: 3,
                        ep: 0,
                        nf: 0,
                        np: 5,
                    }],
                    SbflMetric::Ochiai,
                    &HashMap::new(),
                );
                assert_eq!(v.telemetry_strip.as_ref().unwrap().height_px, 8.0);

                v.blast_source = Some(0);
                let iface = v.simulate_active_poison_pill().unwrap();
                assert!(!iface.early_cutoff);
                v.toggle_mutation_kind();
                let body = v.simulate_active_poison_pill().unwrap();
                assert!(body.early_cutoff);

                // 4. Pitch #4: Rising-strain amber fault-lines distinct from broken glamour
                let strain_recs = scry_core::parse_leyline_strain_json(
                    r#"{"format":"leyline-strain/1","records":[
                        {"aspect_digest":"sha256:0123456789abcdef","module":"scry-core","strain":0.85,"trend":"rising","severity":"fault_precursor"},
                        {"aspect_digest":"sha256:fedcba9876543210","module":"scry","strain":0.95,"trend":"rising","severity":"glamour_broken"}
                    ]}"#,
                )
                .unwrap();
                v.set_strain_records(strain_recs);
                let fl_overlay = v.project_active_fault_lines();
                assert_eq!(fl_overlay.rising_fault_count, 1);
                assert_eq!(fl_overlay.glamour_broken_count, 1);

                // 5. Pitch #5: Actuarial reliability curve & repute/stipend headroom with forfeit snap-back
                let act = scry_core::parse_actuarial_json(
                    r#"{"format":"summonr-actuarial/1","repute":0.78,"stipend":{"earned":30,"owner_hard_ceiling":100},"reliability_bins":[{"wager_low":0.8,"wager_high":0.9,"empirical_truth_rate":0.5,"count":4}],"forfeits":[{"event_id":"f-ui","wager":0.9,"outcome":"blot"}]}"#,
                )
                .unwrap();
                v.set_actuarial_snapshot(act);
                let act_ref = v.actuarial_snapshot.as_ref().unwrap();
                assert_eq!(act_ref.ward_state, "always");
                assert!(act_ref.ward_snap_back);
                assert_eq!(act_ref.overconfident_bin_count, 1);

                // 6. Pitch #7: Lapse dead-zone overlay (#6366f1 hollow pocket) on Dark Basalt Terrain
                let lapse_recs = scry_core::parse_summonr_lapse_json(
                    r#"{"format":"summonr-lapse/1","lapses":[{"sim":true,"lapse_id":"l-ui-1","foil_id":"foil-1","target_symbol":"store::apply_write","aspect_digest":"sha256:abcd","missed_by":["cantrip-a"],"module":"scry-core"}]}"#,
                )
                .unwrap();
                v.set_lapse_records(lapse_recs);
                let lapse_overlay = v.project_active_lapses();
                assert_eq!(lapse_overlay.pockets.len(), 1);
                assert_eq!(lapse_overlay.pockets[0].color_hex, scry_core::LAPSE_DEAD_ZONE_HEX);
                assert!(lapse_overlay.pockets[0].hollow);
            })
            .unwrap();

            cx.spawn(async |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(10))
                    .await;
                cx.update(|cx| cx.quit())
            })
            .detach();
        });
    }

    #[::core::prelude::v1::test]
    fn r19_0003_scry_view_canvas_bounds_empty_proof_and_saturating_steps() {
        assert!(!valid_canvas_bounds(f32::NAN, 100.0, 4.0, 2.0));
        assert!(!valid_canvas_bounds(100.0, f32::NAN, 4.0, 2.0));
        assert!(!valid_canvas_bounds(f32::INFINITY, 100.0, 16.0, 16.0));
        assert!(!valid_canvas_bounds(4.0, 100.0, 4.0, 2.0));
        assert!(valid_canvas_bounds(20.0, 20.0, 16.0, 16.0));

        assert_eq!(sanitize_viewport_dim(f32::NAN, 400.0, 320.0), 320.0);
        assert_eq!(sanitize_viewport_dim(f32::INFINITY, 400.0, 320.0), 320.0);
        assert_eq!(sanitize_viewport_dim(50_000.0, 400.0, 320.0), 16_384.0);

        // Empty proof must never select phantom Node(0).
        assert_eq!(step_node_index(None, 1, 0, 0), None);
        assert_eq!(scrub_4d_cursor(None, -1, 0), (None, None));
        // Extreme deltas must saturate without overflowing.
        assert_eq!(step_node_index(Some(0), isize::MIN, 5, 6), Some(0));
        assert_eq!(step_node_index(Some(2), isize::MAX, 5, 6), Some(5));
        assert_eq!(scrub_4d_cursor(Some(1), isize::MIN, 6), (Some(0), Some(0)));
        assert_eq!(scrub_4d_cursor(Some(1), isize::MAX, 6), (None, Some(5)));
    }

    #[cfg(unix)]
    #[::core::prelude::v1::test]
    fn r19_0009_decode_cli_args_os_rejects_non_utf8_cleanly() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad = vec![OsString::from("dom"), OsString::from_vec(vec![0xff, 0xfe])];
        let err = decode_cli_args_os(bad).expect_err("non-UTF-8 arg must return Err, not panic");
        assert!(err.contains("invalid UTF-8"));
    }

    #[cfg(unix)]
    #[::core::prelude::v1::test]
    fn r19_0010_watch_socket_refuses_non_socket_file() {
        let dir = std::env::temp_dir().join(format!("scry-r19-watch-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let regular = dir.join("do-not-delete.txt");
        std::fs::write(&regular, "precious").unwrap();

        let err = run_headless_watch(0.75, Some(regular.to_str().unwrap()))
            .expect_err("watch --sock must refuse to unlink an existing regular file");
        assert!(err.contains("refusing to unlink non-socket path"), "got: {err}");
        assert_eq!(std::fs::read_to_string(&regular).unwrap(), "precious");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[::core::prelude::v1::test]
    fn r23_fuzz_0008_inspector_id_lookup_scry_trace_and_stdin_parity() {
        // Non-contiguous Node.id and Outpost.id must resolve by `.id`, not Vec index.
        let nodes = vec![
            Node {
                id: 100,
                step_num: 1,
                kind: NodeKind::Root,
                title: "hundred".into(),
                tactic: "Root".into(),
                goal_state: String::new(),
                detail: String::new(),
                weight: 1,
                dead_end: false,
                open_hole: false,
                bundle_count: None,
                side_of: None,
            },
            Node {
                id: 200,
                step_num: 2,
                kind: NodeKind::Qed,
                title: "two-hundred".into(),
                tactic: "Qed".into(),
                goal_state: String::new(),
                detail: String::new(),
                weight: 1,
                dead_end: false,
                open_hole: false,
                bundle_count: None,
                side_of: None,
            },
        ];
        assert_eq!(
            find_node_by_id(&nodes, 200).map(|n| n.title.as_str()),
            Some("two-hundred")
        );
        assert!(find_node_by_id(&nodes, 0).is_none());

        let outposts = vec![Outpost {
            id: 77,
            name: "vault/key".into(),
            library: "vault".into(),
            shared_theorems: Vec::new(),
        }];
        assert_eq!(
            find_outpost_by_id(&outposts, 77).map(|o| o.name.as_str()),
            Some("vault/key")
        );
        assert!(find_outpost_by_id(&outposts, 0).is_none());

        // load_proof must dispatch uppercase .JSON scry-trace/1 files to parse_scry_trace_json.
        let dir = std::env::temp_dir().join(format!("scry-r23-0008-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let trace_file = dir.join("SAMPLE.JSON");
        std::fs::write(
            &trace_file,
            r#"{"format":"scry-trace/1","theorem":"r23-trace","nodes":[{"id":0,"kind":"root","title":"start"}],"links":[]}"#,
        )
        .unwrap();
        let proof = load_proof(&CliMode::LeanFile(trace_file.to_str().unwrap().into()))
            .expect("load_proof must parse uppercase .JSON scry-trace/1");
        assert_eq!(proof.theorem, "r23-trace");

        // r30-fuzz-0005: extensionless scry-trace/1 JSON and lean-and-or/1 JSON whose title
        // mentions "scry-trace/1" must both route cleanly via content + format field.
        let no_ext_file = dir.join("trace_no_ext");
        std::fs::write(
            &no_ext_file,
            r#"{"format":"scry-trace/1","theorem":"r30-extless","status":"failed","nodes":[{"id":0,"kind":"root","title":"start","goal_state":"FALSE"}],"links":[]}"#,
        )
        .unwrap();
        let extless_proof = load_proof(&CliMode::LeanFile(no_ext_file.to_str().unwrap().into()))
            .expect("load_proof must parse extensionless scry-trace/1 JSON");
        assert_eq!(extless_proof.theorem, "r30-extless");
        assert_eq!(extless_proof.status, "failed");

        let lean_and_or_file = dir.join("mentioned_scry.json");
        std::fs::write(
            &lean_and_or_file,
            r#"{"format":"lean-and-or/1","theorem":"mentions \"scry-trace/1\" in title","nodes":[{"id":"n0","kind":"root","tactic":"intro","status":"qed"}],"edges":[]}"#,
        )
        .unwrap();
        let lao_proof = load_proof(&CliMode::LeanFile(lean_and_or_file.to_str().unwrap().into()))
            .expect("load_proof must route lean-and-or/1 by format field, not substring");
        assert!(lao_proof.theorem.contains("scry-trace/1"));
        let _ = std::fs::remove_dir_all(&dir);

        // parse_cli must accept `-` stdin for dom petition/fault-lines/lapses/actuarial.
        for sub in ["petition", "fault-lines", "lapses", "actuarial"] {
            let args = vec!["dom".to_string(), sub.to_string(), "-".to_string()];
            assert!(
                parse_cli(&args).is_ok(),
                "scry dom {sub} - must be accepted for stdin parity"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn r23_fuzz_0009_scry_view_finite_drag_delta_guards_non_finite() {
        assert_eq!(finite_drag_delta(f32::NAN, 1.0), None);
        assert_eq!(finite_drag_delta(1.0, f32::INFINITY), None);
        assert_eq!(finite_drag_delta(f32::MAX, f32::MAX), None);
        let (dx, dy, dist) = finite_drag_delta(3.0, 4.0).expect("finite delta");
        assert_eq!(dx, 3.0);
        assert_eq!(dy, 4.0);
        assert!((dist - 5.0).abs() < 1e-5);
    }

    #[::core::prelude::v1::test]
    fn r26_fuzz_0002_non_sequential_node_id_4d_playback_and_timebar_progress() {
        let mk = |id: usize| Node {
            id,
            step_num: id as u64,
            kind: NodeKind::Auto,
            title: format!("n{id}"),
            tactic: "simp".into(),
            goal_state: String::new(),
            detail: String::new(),
            weight: 1,
            dead_end: false,
            open_hole: false,
            bundle_count: None,
            side_of: None,
        };
        let nodes = vec![mk(10), mk(20), mk(30)];

        // Scrubbing backward from full proof lands on id 20, then 10 (never ghost id 0 or 1).
        assert_eq!(scrub_4d_node_cursor(&nodes, None, -1), (Some(20), Some(20)));
        assert_eq!(scrub_4d_node_cursor(&nodes, Some(20), -1), (Some(10), Some(10)));
        assert_eq!(scrub_4d_node_cursor(&nodes, Some(20), 1), (None, Some(30)));

        // Stepping selection honors visible node IDs.
        assert_eq!(step_node_id(&nodes, Some(10), Some(20), 1), Some(20));
        assert_eq!(step_node_id(&nodes, Some(20), Some(20), 1), Some(20));
        assert_eq!(step_node_id(&nodes, Some(20), None, 1), Some(30));

        // 4D playback advances through real node IDs 10 -> 20 -> 30 -> stop.
        assert_eq!(advance_4d_playback(&nodes, Some(10)), (Some(20), Some(20), true));
        assert_eq!(advance_4d_playback(&nodes, Some(20)), (Some(30), Some(30), true));
        assert_eq!(advance_4d_playback(&nodes, Some(30)), (None, Some(30), false));

        // Timebar progress never overflows on usize::MAX and stays within [0.0, 1.0].
        let (cur, total, frac) = timebar_progress(&nodes, Some(usize::MAX));
        assert_eq!((cur, total), (3, 3));
        assert!((frac - 1.0).abs() < 1e-6);
        let (cur2, _, frac2) = timebar_progress(&nodes, Some(20));
        assert_eq!(cur2, 2);
        assert!(frac2 > 0.6 && frac2 < 0.7);
    }

    #[::core::prelude::v1::test]
    fn r26_fuzz_0003_gui_parse_cli_strict_parity_conflicts_empty_and_arity() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        // Conflicting pierce modes must be rejected.
        assert!(parse_cli(&s(&["pierce", "--vows", "w.toml", "--source", "a", "--target", "b"])).is_err());
        assert!(parse_cli(&s(&["pierce", "--vows", "w.toml", "--before", "a.json", "--after", "b.json"])).is_err());
        assert!(parse_cli(&s(&["pierce", "--before", "a.json", "--after", "b.json", "--source", "a", "--target", "b"])).is_err());
        assert!(parse_cli(&s(&["pierce", "--vow", "v1", "--source", "a", "--target", "b"])).is_err());

        // Conflicting dom repo --focus and --focus-file must be rejected.
        assert!(parse_cli(&s(&["dom", "repo", "--focus", "a", "--focus-file", "b"])).is_err());

        // Empty flag values must be rejected.
        assert!(parse_cli(&s(&["pierce", "--source", "", "--target", "b"])).is_err());
        assert!(parse_cli(&s(&["fathom", "--source", ""])).is_err());
        assert!(parse_cli(&s(&["query", "blast-radius", "--source", ""])).is_err());
        assert!(parse_cli(&s(&["watch", "--sock", ""])).is_err());

        // Duplicate positional paths must be rejected.
        assert!(parse_cli(&s(&["dom", "repo", "p1", "p2"])).is_err());
        assert!(parse_cli(&s(&["pierce", "p1", "p2", "--source", "a", "--target", "b"])).is_err());
        assert!(parse_cli(&s(&["fathom", "p1", "p2", "--source", "a"])).is_err());

        // Trailing garbage on raft/siege/help must be rejected.
        assert!(parse_cli(&s(&["raft", "--bogus"])).is_err());
        assert!(parse_cli(&s(&["siege", "extra"])).is_err());
        assert!(parse_cli(&s(&["help", "pierce", "extra"])).is_err());
    }

    #[::core::prelude::v1::test]
    fn r27_fuzz_0010_and_0011_gui_pierce_vows_trace_guards_and_drag_origin() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        // r27-0010: positional PATH rejected with --before/--after, unused repo-probe flags rejected with --vows.
        assert!(parse_cli(&s(&["pierce", "/stray", "--before", "a.json", "--after", "b.json"])).is_err());
        assert!(parse_cli(&s(&["pierce", ".", "--vows", "w.toml", "--max-depth", "2"])).is_err());
        assert!(parse_cli(&s(&["pierce", ".", "--vows", "w.toml", "--opaque", "foo"])).is_err());
        assert!(parse_cli(&s(&["pierce", ".", "--vows", "w.toml", "--kind", "ward"])).is_err());
        assert!(parse_cli(&s(&["pierce", ".", "--vows", "w.toml", "--allow-empty-static-edges"])).is_err());

        // r27-0011: ScryView::begin_drag rejects non-finite pointer origins.
        assert!(finite_drag_origin(point(px(f32::NAN), px(0.0))).is_none());
        assert!(finite_drag_origin(point(px(0.0), px(f32::INFINITY))).is_none());
        assert!(finite_drag_origin(point(px(12.0), px(34.0))).is_some());
    }
}
