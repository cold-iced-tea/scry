//! Efference copy (predicted-effects check): `scry residual`.
//!
//! An action declares a *forecast* (`efference-forecast/1`): the files it expects to touch and
//! a few closed-enum invariants. After it runs, `scry residual` compares the forecast with what
//! git observes and reports the *residual* (`efference-residual/1`):
//!
//! - **surprise**: observed files not in the forecast, observed blast-radius nodes outside the
//!   forecast's blast radius, and failed invariants. Any surprise flags (exit `1`).
//! - **slack**: forecast files nothing was observed under. Reported, never flags.
//!
//! Exit codes mirror `scry pierce`: `0` clear, `1` flagged, `3` unknown, `2` usage/input error.
//! Deterministic and offline: no model, no network. Threats closed here (see the tests in
//! `scry-core/tests/wave7_efference_residual.rs`):
//!
//! - **T1 vacuous forecast**: a forecast whose reach covers more than half the indexed nodes,
//!   or more than 64 files, is `vacuous` and exits 1, never 0.
//! - **T3 blinded observation**: `--no-renames` (a `git mv` is a delete plus an add),
//!   `core.quotepath=false` with `-z`, untracked and deleted files, symlinks reported as paths
//!   and never followed; a symlink leaving the repo, an assume-unchanged / skip-worktree entry,
//!   or a non-UTF-8 path forces exit 3.
//! - **T4 fail-open**: every git, index, rev or timeout failure is exit 3 with a reason.
//! - **T5 resource exhaustion**: capped forecast size and lists, capped observed set and git
//!   output, bounded reads, a run deadline; any breach is exit 3 (or 2 for input caps).
//! - **T6 forecast text in logs**: paths are validated safe labels, kinds a closed enum, and
//!   error text never echoes forecast content or unsafe observed paths.
//! - **T8 duplicate keys / case tricks**: duplicate JSON keys (after unescaping) and
//!   wrong-case keys are refused, never merged.

mod forecast;
mod observe;

pub use forecast::{
    parse_efference_forecast, reject_duplicate_json_keys, EfferenceForecast, ForecastInvariant,
    FORECAST_SCHEMA, MAX_FORECAST_BYTES, MAX_FORECAST_FILES, MAX_FORECAST_INVARIANTS,
    MAX_FORECAST_PATH_BYTES,
};
pub use observe::{ResidualLimits, Unknown};

use crate::repo::{compute_repo_blast_radius, module_for_path, RepoAtlas};
use observe::{observe, read_untracked, schema_line_changes, Git, Observation, Target};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const RESIDUAL_SCHEMA: &str = "efference-residual/1";
/// A forecast covering more files than this is vacuous.
pub const VACUOUS_MAX_FILES: usize = 64;
/// Output lists (`surprise`, `slack`, reach) are capped at this many items; totals are exact.
pub const MAX_OUTPUT_ITEMS: usize = 512;
/// Evidence paths per invariant.
pub const MAX_EVIDENCE: usize = 16;
/// Upper bound accepted for `--timeout-ms`.
pub const MAX_TIMEOUT_MS: u64 = 600_000;

pub const HELP_RESIDUAL: &str = "\
scry residual (predicted-effects check) — compare an efference-forecast/1 with what changed (clear=0 | flagged=1 | unknown=3 | usage=2)

USAGE:
    scry residual [PATH] --forecast <FILE> [--head <REV> | --worktree] [--commits <N>] [--timeout-ms <MS>]

OPTIONS:
    --forecast <FILE>   efference-forecast/1 JSON (at most 64 KiB)
    --head <REV>        Observe `git diff base..REV` (committed state)
    --worktree          Observe base against the working tree plus untracked files (default)
    --commits <N>       History indexed for co-change ghosts [default: 120]
    --timeout-ms <MS>   Wall-clock budget; a breach is exit 3 [default: 30000]

OUTPUT:
    Exactly one efference-residual/1 JSON object on stdout for exits 0, 1 and 3 (logs go to
    stderr): surprise, slack, invariants, vacuous, timing_ms {forecast_reach, observed_reach,
    total}. A vacuous forecast (reach over 50% of indexed nodes, or over 64 files) exits 1.";

/// K3 verdict, mirroring `DivinationVerdict` exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidualVerdict {
    Clear,
    Flagged,
    Unknown,
}

impl ResidualVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Flagged => "flagged",
            Self::Unknown => "unknown",
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Clear => 0,
            Self::Flagged => 1,
            Self::Unknown => 3,
        }
    }
}

/// What `scry residual` observes against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResidualTarget {
    Head(String),
    Worktree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SurpriseKind {
    UnforecastFile,
    UnforecastReach,
    InvariantFailed,
}

impl SurpriseKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UnforecastFile => "unforecast_file",
            Self::UnforecastReach => "unforecast_reach",
            Self::InvariantFailed => "invariant_failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantStatus {
    Pass,
    Fail,
    Unknown,
}

impl InvariantStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InvariantResult {
    pub invariant: ForecastInvariant,
    pub status: InvariantStatus,
    pub evidence: Vec<String>,
}

/// An `efference-residual/1` report.
#[derive(Debug, Clone)]
pub struct ResidualReport {
    pub verdict: ResidualVerdict,
    pub mode: &'static str,
    pub base: Option<String>,
    pub head: Option<String>,
    pub vacuous: bool,
    pub vacuous_reason: Option<String>,
    pub surprise: Vec<(SurpriseKind, String)>,
    pub slack: Vec<String>,
    pub invariants: Vec<InvariantResult>,
    pub forecast_reach: BTreeSet<String>,
    pub observed_reach: BTreeSet<String>,
    pub observed_files: usize,
    pub indexed_nodes: usize,
    pub unknown_reasons: Vec<String>,
    pub timing_forecast_reach: Duration,
    pub timing_observed_reach: Duration,
    pub timing_total: Duration,
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1_000_000.0).round() / 1000.0
}

fn capped<T: Clone>(items: &[T]) -> Vec<T> {
    items.iter().take(MAX_OUTPUT_ITEMS).cloned().collect()
}

impl ResidualReport {
    fn unknown(mode: &'static str, reason: String, started: Instant) -> Self {
        Self {
            verdict: ResidualVerdict::Unknown,
            mode,
            base: None,
            head: None,
            vacuous: false,
            vacuous_reason: None,
            surprise: Vec::new(),
            slack: Vec::new(),
            invariants: Vec::new(),
            forecast_reach: BTreeSet::new(),
            observed_reach: BTreeSet::new(),
            observed_files: 0,
            indexed_nodes: 0,
            unknown_reasons: vec![reason],
            timing_forecast_reach: Duration::ZERO,
            timing_observed_reach: Duration::ZERO,
            timing_total: started.elapsed(),
        }
    }

    pub fn to_json(&self) -> Value {
        let surprise: Vec<Value> = capped(&self.surprise)
            .into_iter()
            .map(|(k, l)| json!({"kind": k.as_str(), "label": l}))
            .collect();
        let invariants: Vec<Value> = self
            .invariants
            .iter()
            .map(|r| {
                json!({
                    "kind": r.invariant.kind_str(),
                    "arg": r.invariant.arg(),
                    "status": r.status.as_str(),
                    "evidence": r.evidence.iter().take(MAX_EVIDENCE).collect::<Vec<_>>(),
                })
            })
            .collect();
        let fr: Vec<&String> = self.forecast_reach.iter().take(MAX_OUTPUT_ITEMS).collect();
        let or: Vec<&String> = self.observed_reach.iter().take(MAX_OUTPUT_ITEMS).collect();
        json!({
            "schema_version": RESIDUAL_SCHEMA,
            "verdict": self.verdict.as_str(),
            "exit_code": self.verdict.exit_code(),
            "mode": self.mode,
            "base": self.base,
            "head": self.head,
            "vacuous": self.vacuous,
            "vacuous_reason": self.vacuous_reason,
            "surprise": surprise,
            "surprise_total": self.surprise.len(),
            "slack": capped(&self.slack),
            "slack_total": self.slack.len(),
            "invariants": invariants,
            "forecast_reach": fr,
            "observed_reach": or,
            "observed_files": self.observed_files,
            "indexed_nodes": self.indexed_nodes,
            "unknown_reasons": self.unknown_reasons,
            "timing_ms": {
                "forecast_reach": ms(self.timing_forecast_reach),
                "observed_reach": ms(self.timing_observed_reach),
                "total": ms(self.timing_total),
            },
        })
    }

    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(&self.to_json()).unwrap_or_else(|_| "{}".into())
    }
}

/// Module-level blast-radius graph over the latest indexed frame.
struct ReachGraph {
    atlas: RepoAtlas,
    last: usize,
    name_to_id: HashMap<String, usize>,
    id_to_name: HashMap<usize, String>,
    indexed: BTreeSet<String>,
}

impl ReachGraph {
    fn new(atlas: RepoAtlas) -> Self {
        let last = atlas.frames.len().saturating_sub(1);
        let mut name_to_id = HashMap::new();
        let mut id_to_name = HashMap::new();
        let mut indexed = BTreeSet::new();
        if let Some(frame) = atlas.frames.get(last) {
            for m in &frame.modules {
                name_to_id.insert(m.name.clone(), m.id);
                id_to_name.insert(m.id, m.name.clone());
                if m.loc > 0 {
                    indexed.insert(m.name.clone());
                }
            }
        }
        Self {
            atlas,
            last,
            name_to_id,
            id_to_name,
            indexed,
        }
    }

    /// `blast-radius(files)`: each file's module, its direct static dependents and its
    /// co-change ghosts.
    fn reach<'a>(&self, files: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
        let modules: BTreeSet<String> = files.into_iter().map(|f| module_for_path(f)).collect();
        let mut out = BTreeSet::new();
        for m in modules {
            if let Some(&id) = self.name_to_id.get(&m) {
                let rep = compute_repo_blast_radius(&self.atlas, self.last, id);
                for n in rep.direct_static.iter().chain(rep.cochange_ghosts.iter()) {
                    if let Some(name) = self.id_to_name.get(n) {
                        out.insert(name.clone());
                    }
                }
            }
            out.insert(m);
        }
        out
    }
}

fn covers(entry: &str, path: &str) -> bool {
    path == entry
        || (path.len() > entry.len()
            && path.starts_with(entry)
            && path.as_bytes()[entry.len()] == b'/')
}

fn is_dep_manifest(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "Cargo.toml" | "Cargo.lock" | "pyproject.toml" | "package.json"
    ) || (base.starts_with("requirements") && base.ends_with(".txt"))
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

/// Index stale for `--head`: static deps are read from the working tree, so a manifest that
/// differs between `head` and the working tree makes the graph describe some other state.
fn head_index_is_stale(git: &Git<'_>, head: &str) -> Result<bool, Unknown> {
    let (tracked, untracked) = std::thread::scope(|s| {
        let u = s.spawn(|| {
            git.run(
                "ls-files",
                &["ls-files", "-z", "--others", "--exclude-standard"],
            )
        });
        let t = git.run(
            "diff",
            &[
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                head,
            ],
        );
        (
            t,
            u.join()
                .unwrap_or_else(|_| Err(Unknown("git thread panicked".into()))),
        )
    });
    let is_manifest = |p: &String| p.rsplit('/').next() == Some("Cargo.toml");
    Ok(observe::nul_paths(&tracked?)?.iter().any(is_manifest)
        || observe::nul_paths(&untracked?)?.iter().any(is_manifest))
}

/// Compute the residual of `forecast` against `repo`.
pub fn run_residual(
    repo: &Path,
    forecast: &EfferenceForecast,
    target: &ResidualTarget,
    limits: &ResidualLimits,
) -> ResidualReport {
    let started = Instant::now();
    let deadline = started + limits.timeout;
    let mode = match target {
        ResidualTarget::Head(_) => "head",
        ResidualTarget::Worktree => "worktree",
    };
    match run_residual_inner(repo, forecast, target, limits, started, deadline, mode) {
        Ok(r) => r,
        Err(Unknown(reason)) => ResidualReport::unknown(mode, reason, started),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_residual_inner(
    repo: &Path,
    forecast: &EfferenceForecast,
    target: &ResidualTarget,
    limits: &ResidualLimits,
    started: Instant,
    deadline: Instant,
    mode: &'static str,
) -> Result<ResidualReport, Unknown> {
    let probe = Git {
        repo,
        deadline,
        max_bytes: 64 * 1024,
    };
    let top = probe
        .run("rev-parse", &["rev-parse", "--show-toplevel"])
        .map_err(|e| {
            if e.0.starts_with("timed out") {
                e
            } else {
                Unknown("path is not inside a git repository".into())
            }
        })?;
    let root = PathBuf::from(String::from_utf8_lossy(&top).trim().to_string());
    let git = Git {
        repo: &root,
        deadline,
        max_bytes: limits.max_git_output_bytes,
    };
    let base = git.resolve_commit(&forecast.base, "base")?;
    let head = match target {
        ResidualTarget::Head(h) => Some(git.resolve_commit(h, "head")?),
        ResidualTarget::Worktree => None,
    };

    // Index on its own thread so a wedged index cannot outlive the deadline (T4/T5).
    let index_started = Instant::now();
    let (tx, rx) = mpsc::channel();
    {
        let root = root.clone();
        let commits = limits.commits.max(1);
        std::thread::spawn(move || {
            let res = crate::repo::index_git_repo_headless(
                &root,
                commits,
                crate::repo::HeadlessIndexMode::TopologyAndHistory,
            );
            let _ = tx.send(res);
        });
    }

    let obs_started = Instant::now();
    let obs_target = match &head {
        Some(h) => Target::Head(h.as_str()),
        None => Target::Worktree,
    };
    let (obs_res, stale_res) = std::thread::scope(|s| {
        let stale = s.spawn(|| match &head {
            Some(h) => head_index_is_stale(&git, h),
            None => Ok(false),
        });
        let o = observe(&git, &root, &base, &obs_target, limits.max_observed);
        (
            o,
            stale
                .join()
                .unwrap_or_else(|_| Err(Unknown("stale-check thread panicked".into()))),
        )
    });
    let obs: Observation = obs_res?;
    if stale_res? {
        return Err(Unknown(
            "index is stale: a Cargo.toml differs between --head and the working tree the graph is read from"
                .into(),
        ));
    }
    let invariants = evaluate_invariants(&git, &root, &base, &obs_target, &obs, forecast, limits);
    let obs_elapsed = obs_started.elapsed();

    let atlas = match rx.recv_timeout(remaining(deadline).unwrap_or(Duration::ZERO)) {
        Ok(Ok(a)) => a,
        Ok(Err(_)) => return Err(Unknown("could not index the repository graph".into())),
        Err(_) => return Err(Unknown("timed out indexing the repository graph".into())),
    };
    let graph = ReachGraph::new(atlas);
    if graph.indexed.is_empty() {
        return Err(Unknown("the repository graph has no indexed nodes".into()));
    }

    // Forecast coverage: an entry covers itself and, if it names a directory, every path under it.
    let mut covered: BTreeSet<String> = BTreeSet::new();
    let mut reach_inputs: Vec<String> = Vec::new();
    for entry in &forecast.files {
        let before = covered.len();
        for p in obs.tree.iter().chain(obs.files.iter()) {
            if covers(entry, p) {
                covered.insert(p.clone());
            }
        }
        if covered.len() == before && !obs.tree.contains(entry) && !obs.files.contains(entry) {
            // Not present anywhere yet (a file the action will create): reach by its own path.
            reach_inputs.push(entry.clone());
        }
    }
    reach_inputs.extend(covered.iter().cloned());
    let forecast_reach = graph.reach(reach_inputs.iter());
    let forecast_elapsed = index_started.elapsed();

    let or_started = Instant::now();
    let observed_reach = graph.reach(obs.files.iter());
    let observed_elapsed = obs_elapsed + or_started.elapsed();

    // T1: a forecast that reaches most of the graph forecasts nothing.
    let reach_indexed = forecast_reach.intersection(&graph.indexed).count();
    let total_indexed = graph.indexed.len();
    let covered_files = covered.len().max(forecast.files.len());
    let vacuous_reason = if reach_indexed * 2 > total_indexed {
        Some(format!(
            "forecast reach covers {reach_indexed} of {total_indexed} indexed nodes (more than 50%)"
        ))
    } else if covered_files > VACUOUS_MAX_FILES {
        Some(format!(
            "forecast covers {covered_files} files (more than {VACUOUS_MAX_FILES})"
        ))
    } else {
        None
    };

    let mut surprise: Vec<(SurpriseKind, String)> = Vec::new();
    for f in &obs.files {
        if !forecast.files.iter().any(|e| covers(e, f)) {
            surprise.push((SurpriseKind::UnforecastFile, f.clone()));
        }
    }
    for n in observed_reach.difference(&forecast_reach) {
        surprise.push((SurpriseKind::UnforecastReach, n.clone()));
    }
    let mut unknown_reasons = Vec::new();
    for r in &invariants {
        match r.status {
            InvariantStatus::Fail => {
                surprise.push((SurpriseKind::InvariantFailed, r.invariant.label()))
            }
            InvariantStatus::Unknown => unknown_reasons.push(format!(
                "invariant `{}` could not be evaluated",
                r.invariant.label()
            )),
            InvariantStatus::Pass => {}
        }
    }
    let slack: Vec<String> = forecast
        .files
        .iter()
        .filter(|e| !obs.files.iter().any(|f| covers(e, f)))
        .cloned()
        .collect();

    // K3, as in `pierce`: a concrete witness (or a vacuous forecast) flags; else any unknown
    // is unknown; only a fully evaluated, surprise-free residual is clear.
    let verdict = if !surprise.is_empty() || vacuous_reason.is_some() {
        ResidualVerdict::Flagged
    } else if !unknown_reasons.is_empty() {
        ResidualVerdict::Unknown
    } else {
        ResidualVerdict::Clear
    };
    if remaining(deadline).is_none() {
        return Err(Unknown("timed out computing the residual".into()));
    }
    Ok(ResidualReport {
        verdict,
        mode,
        base: Some(base),
        head,
        vacuous: vacuous_reason.is_some(),
        vacuous_reason,
        surprise,
        slack,
        invariants,
        forecast_reach,
        observed_reach,
        observed_files: obs.files.len(),
        indexed_nodes: total_indexed,
        unknown_reasons,
        timing_forecast_reach: forecast_elapsed,
        timing_observed_reach: observed_elapsed,
        timing_total: started.elapsed(),
    })
}

fn evaluate_invariants(
    git: &Git<'_>,
    root: &Path,
    base: &str,
    target: &Target<'_>,
    obs: &Observation,
    forecast: &EfferenceForecast,
    limits: &ResidualLimits,
) -> Vec<InvariantResult> {
    let mut schema_cache: Option<(InvariantStatus, Vec<String>)> = None;
    forecast
        .invariants
        .iter()
        .map(|inv| {
            let (status, evidence) = match inv {
                ForecastInvariant::Untouched(prefix) => {
                    let ev: Vec<String> = obs
                        .files
                        .iter()
                        .filter(|f| covers(prefix, f))
                        .cloned()
                        .collect();
                    (pass_fail(&ev), ev)
                }
                ForecastInvariant::NoNewDeps => {
                    let ev: Vec<String> = obs
                        .files
                        .iter()
                        .filter(|f| is_dep_manifest(f))
                        .cloned()
                        .collect();
                    (pass_fail(&ev), ev)
                }
                ForecastInvariant::SchemaUnchanged => schema_cache
                    .get_or_insert_with(|| schema_unchanged(git, root, base, target, obs, limits))
                    .clone(),
            };
            InvariantResult {
                invariant: inv.clone(),
                status,
                evidence,
            }
        })
        .collect()
}

fn pass_fail(evidence: &[String]) -> InvariantStatus {
    if evidence.is_empty() {
        InvariantStatus::Pass
    } else {
        InvariantStatus::Fail
    }
}

fn schema_unchanged(
    git: &Git<'_>,
    root: &Path,
    base: &str,
    target: &Target<'_>,
    obs: &Observation,
    limits: &ResidualLimits,
) -> (InvariantStatus, Vec<String>) {
    let Ok(mut ev) = schema_line_changes(git, base, target) else {
        return (InvariantStatus::Unknown, Vec::new());
    };
    for u in &obs.untracked {
        if remaining(git.deadline).is_none() {
            return (InvariantStatus::Unknown, ev);
        }
        match read_untracked(root, u, limits.max_file_read_bytes) {
            Some(bytes) => {
                if bytes.windows(14).any(|w| w == b"SCHEMA_VERSION") {
                    ev.push(u.clone());
                }
            }
            None => return (InvariantStatus::Unknown, ev),
        }
    }
    ev.sort();
    ev.dedup();
    (pass_fail(&ev), ev)
}

/// Parse `scry residual` arguments, run it, and return `(stdout_json, exit_code)`.
/// `Err` is a usage or input error (exit `2`, message for stderr, nothing on stdout).
pub fn run_residual_cli(args: &[String]) -> Result<(String, i32), String> {
    let usage = || format!("usage error.\n\n{HELP_RESIDUAL}");
    let mut path: Option<String> = None;
    let mut forecast_path: Option<String> = None;
    let mut head: Option<String> = None;
    let mut worktree = false;
    let mut limits = ResidualLimits::default();
    let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let value = |i: usize| -> Result<&String, String> {
            args.get(i + 1)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{a} requires a value"))
        };
        if a.starts_with("--") && seen.insert(a, ()).is_some() {
            return Err(format!("{a} given more than once"));
        }
        match a {
            "--forecast" => {
                forecast_path = Some(value(i)?.clone());
                i += 2;
            }
            "--head" => {
                let h = value(i)?;
                crate::validate_git_base_ref(h).map_err(|_| {
                    "--head: must be a git rev with no whitespace, control characters, leading `-` or `..`"
                        .to_string()
                })?;
                head = Some(h.clone());
                i += 2;
            }
            "--worktree" => {
                worktree = true;
                i += 1;
            }
            "--commits" => {
                limits.commits = value(i)?
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=10_000).contains(n))
                    .ok_or_else(|| "--commits must be 1..=10000".to_string())?;
                i += 2;
            }
            "--timeout-ms" => {
                let n = value(i)?
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=MAX_TIMEOUT_MS).contains(n))
                    .ok_or_else(|| format!("--timeout-ms must be 1..={MAX_TIMEOUT_MS}"))?;
                limits.timeout = Duration::from_millis(n);
                i += 2;
            }
            s if s.starts_with('-') => return Err(usage()),
            s => {
                if path.is_some() {
                    return Err(usage());
                }
                path = Some(s.to_string());
                i += 1;
            }
        }
    }
    if head.is_some() && worktree {
        return Err("--head and --worktree are mutually exclusive".into());
    }
    let forecast_path =
        forecast_path.ok_or_else(|| format!("--forecast is required.\n\n{HELP_RESIDUAL}"))?;
    let raw = crate::read_bounded_regular_file(Path::new(&forecast_path), MAX_FORECAST_BYTES)
        .map_err(|e| format!("forecast: {e}"))?;
    let forecast = parse_efference_forecast(&raw).map_err(|e| format!("forecast refused: {e}"))?;
    let target = match head {
        Some(h) => ResidualTarget::Head(h),
        None => ResidualTarget::Worktree,
    };
    let repo = PathBuf::from(path.unwrap_or_else(|| ".".into()));
    let report = run_residual(&repo, &forecast, &target, &limits);
    Ok((report.to_json_pretty(), report.verdict.exit_code()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_is_segment_aware() {
        assert!(covers("docs", "docs/a.md"));
        assert!(covers("docs", "docs"));
        assert!(!covers("doc", "docs/a.md"));
        assert!(!covers("docs/a.md", "docs/a.md.bak"));
    }

    #[test]
    fn dep_manifests() {
        for p in [
            "Cargo.toml",
            "a/Cargo.lock",
            "py/pyproject.toml",
            "requirements-dev.txt",
            "web/package.json",
        ] {
            assert!(is_dep_manifest(p), "{p}");
        }
        assert!(!is_dep_manifest("src/Cargo.rs"));
        assert!(!is_dep_manifest("package.json.bak"));
    }

    #[test]
    fn verdict_exit_codes_mirror_pierce() {
        use crate::divination::DivinationVerdict;
        assert_eq!(
            ResidualVerdict::Clear.exit_code(),
            DivinationVerdict::Clear.exit_code()
        );
        assert_eq!(
            ResidualVerdict::Flagged.exit_code(),
            DivinationVerdict::Glamour.exit_code()
        );
        assert_eq!(
            ResidualVerdict::Unknown.exit_code(),
            DivinationVerdict::Unfathomed.exit_code()
        );
    }
}
