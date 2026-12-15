//! Shared argument layer for `verify` and `gate-diff`, used by both `scry-cli` and `scry`.
//!
//! Every non-usage outcome prints exactly one contract JSON object on stdout and exits with the
//! verdict's code (0 clear, 1 flag, 3 unknown). A usage error prints nothing on stdout, a message
//! on stderr, and exits 2. Logs go to stderr and never contain diff text.

use super::context::{ContextOpenError, ContextRoot};
use super::contract::{safe_label, safe_text, CheckReport, Finding, EXIT_USAGE};
use super::diff::{normalize_git_inventory_path, parse_unified_diff_bytes, Deadline, Limits};
use super::gate_diff::{gate_diff_bytes, WardsSource, GATE_DIFF_CHECKER};
use super::verify::{verify_diff_bytes, VERIFY_CHECKER};
use std::io::Read;
use std::path::Path;
use std::time::Instant;

/// Subcommands this layer handles.
pub const CHANGE_CHECK_COMMANDS: [&str; 2] = ["verify", "gate-diff"];

pub const HELP_VERIFY: &str = "\
scry verify --diff — score a code change with scry's built-in hazard rules

USAGE:
    scry verify --diff <FILE|-> [--root <CHECKOUT>] [--root-manifest <FILE>] [--parent-tree <OID>]

Reads a unified diff as data and applies the built-in Rust and Python hazard rules to the
added lines. A change that adds a scry-gate file is unknown (gate_verifier_unavailable).
--root is an optional read-only checkout used only for the files the diff names.

OUTPUT (stdout, one JSON object):
    {\"checker\", \"verdict\": \"flag\"|\"clear\"|\"unknown\", \"findings\": [{\"file\", \"line\", \"rule\", \"message\"}], \"timing_ms\"}

EXIT CODES:
    0    clear
    1    flag
    2    usage error (no JSON on stdout)
    3    unknown (could not judge: unparseable or laundered diff, unsupported language, caps)";

pub const HELP_GATE_DIFF: &str = "\
scry gate-diff --diff — the dom check-diff hard gates applied to a diff

USAGE:
    scry gate-diff --diff <FILE|-> [--root <CHECKOUT>] [--root-manifest <FILE>] [--parent-tree <OID>] [--wards <FILE>]

Applies check-diff's gates to the change as data: crate cycles and test-support leaks among
the changed Cargo manifests, [[ward]] dependency rules, [[forbidden_pattern]] rules on added
lines, and vows (unknown when a crossed cloister carries vows). Cloister crossings and
policy-file edits are advisory findings. The wards policy is --wards FILE, else
<CHECKOUT>/.scry-wards.toml.

OUTPUT and EXIT CODES: as for `scry verify --diff`.";

/// Captured outcome of one invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

enum Input {
    Bytes(Vec<u8>),
    TooLarge,
}

fn read_diff_input(path: &str, max: usize) -> Result<Input, String> {
    let mut buf: Vec<u8> = Vec::new();
    let limit = (max as u64).saturating_add(1);
    if path == "-" {
        std::io::stdin()
            .lock()
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read diff from stdin: {e}"))?;
    } else {
        let shown = safe_label(path);
        let meta =
            std::fs::metadata(path).map_err(|e| format!("cannot read --diff `{shown}`: {e}"))?;
        if !meta.is_file() {
            return Err(format!("--diff `{shown}` is not a regular file"));
        }
        if meta.len() > max as u64 {
            return Ok(Input::TooLarge);
        }
        std::fs::File::open(path)
            .and_then(|f| f.take(limit).read_to_end(&mut buf))
            .map_err(|e| format!("cannot read --diff `{shown}`: {e}"))?;
    }
    if buf.len() > max {
        return Ok(Input::TooLarge);
    }
    Ok(Input::Bytes(buf))
}

fn usage(cmd: &str, msg: &str) -> CliOutput {
    CliOutput {
        stdout: String::new(),
        // Values echoed here come from argv and the filesystem: sanitize the whole line.
        stderr: safe_text(&format!("scry {cmd}: {msg}")),
        exit_code: EXIT_USAGE,
    }
}

fn finish(cmd: &str, mut report: CheckReport, started: Instant) -> CliOutput {
    report.timing_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let verdict = report.verdict();
    CliOutput {
        stdout: report.to_json_string(),
        stderr: format!(
            "scry {cmd}: verdict={} findings={}",
            verdict.as_str(),
            report.findings.len()
        ),
        exit_code: verdict.exit_code(),
    }
}

/// Run `verify` or `gate-diff` with the given arguments (after the subcommand).
pub fn run_change_check_cli(cmd: &str, args: &[String]) -> CliOutput {
    run_change_check_cli_with_limits(cmd, args, &Limits::default())
}

/// As [`run_change_check_cli`], with explicit caps (tests).
pub fn run_change_check_cli_with_limits(cmd: &str, args: &[String], limits: &Limits) -> CliOutput {
    let started = Instant::now();
    let help = match cmd {
        "verify" => HELP_VERIFY,
        "gate-diff" => HELP_GATE_DIFF,
        _ => return usage(cmd, "unknown change-check command"),
    };
    let is_help = |a: &String| a == "--help" || a == "-h";
    // Help only as the sole argument. Anywhere else it is a usage error, never a silent exit 0
    // that a caller reading only the exit code would take for `clear`.
    if args.len() == 1 && is_help(&args[0]) {
        return CliOutput {
            stdout: help.to_string(),
            stderr: String::new(),
            exit_code: 0,
        };
    }
    let mut diff: Option<&str> = None;
    let mut root: Option<&str> = None;
    let mut root_manifest: Option<&str> = None;
    let mut parent_tree: Option<&str> = None;
    let mut wards: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = args.get(i + 1).map(String::as_str).filter(|v| !v.is_empty());
        let slot = match flag {
            "--diff" => &mut diff,
            "--root" => &mut root,
            "--root-manifest" => &mut root_manifest,
            "--parent-tree" => &mut parent_tree,
            "--wards" if cmd == "gate-diff" => &mut wards,
            _ => return usage(cmd, &format!("unexpected argument `{}`; see --help", crate::change_check::safe_label(flag))),
        };
        let Some(v) = value.filter(|v| *v != "--help" && *v != "-h") else {
            return usage(cmd, &format!("{flag} needs a value"));
        };
        if slot.is_some() {
            return usage(cmd, &format!("{flag} given twice"));
        }
        *slot = Some(v);
        i += 2;
    }
    let Some(diff_path) = diff else {
        return usage(cmd, "--diff FILE is required (use - for stdin)");
    };
    if root_manifest.is_some() && root.is_none() {
        return usage(cmd, "--root-manifest requires --root");
    }
    if parent_tree.is_some() && root.is_none() {
        return usage(cmd, "--parent-tree requires --root");
    }
    let manifest_text = match root_manifest {
        None => None,
        Some(path) => match crate::cloister::read_bounded_regular_file(
            Path::new(path),
            limits.max_input_bytes as u64,
        ) {
            Ok(text) => Some(text),
            Err(e) => return usage(cmd, &format!("cannot read --root-manifest: {e}")),
        },
    };
    let mut symlinked_root = false;
    let mut ctx = match root.map(|r| {
        ContextRoot::open_checked_with_manifest_and_tree(
            Path::new(r),
            manifest_text.as_deref(),
            parent_tree,
        )
    }) {
        None => None,
        Some(Ok(c)) => Some(c),
        Some(Err(ContextOpenError::SymlinkedRoot(_))) => {
            symlinked_root = true;
            None
        }
        Some(Err(ContextOpenError::Other(e))) => return usage(cmd, &e),
    };
    let wards_source = match wards {
        None => WardsSource::FromRoot,
        Some(path) => match crate::cloister::read_bounded_regular_file(
            Path::new(path),
            crate::cloister::MAX_INPUT_BYTES,
        ) {
            Ok(text) => WardsSource::Explicit(text),
            Err(e) => return usage(cmd, &format!("cannot read --wards: {e}")),
        },
    };
    let checker = if cmd == "verify" { VERIFY_CHECKER } else { GATE_DIFF_CHECKER };
    let bytes = match read_diff_input(diff_path, limits.max_input_bytes) {
        Ok(Input::Bytes(b)) => b,
        Ok(Input::TooLarge) => {
            let report = CheckReport::new(
                checker,
                vec![Finding::abstain(
                    "",
                    0,
                    "input_too_large",
                    "diff exceeds the input size cap; not judged",
                )],
            );
            return finish(cmd, report, started);
        }
        Err(e) => return usage(cmd, &e),
    };
    if symlinked_root {
        // Precedence: unsupported_format (and other parse aborts) come before root reasons.
        let deadline = Deadline::start(limits);
        let parsed = match parse_unified_diff_bytes(&bytes, limits, &deadline) {
            Ok(p) => p,
            Err(abort) => {
                let report = CheckReport::new(
                    checker,
                    vec![Finding::abstain(
                        "",
                        abort.line(),
                        abort.rule(),
                        abort.message(),
                    )],
                );
                return finish(cmd, report, started);
            }
        };
        let mut report = CheckReport::new(
            checker,
            vec![Finding::abstain(
                "",
                0,
                "root_not_parent",
                "--root path is a symlink; refusing symlinked root (S12)",
            )],
        );
        // C3: preserve the parsed section inventory even when refusing a symlinked root.
        let mut order: Vec<String> = Vec::new();
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for f in &parsed.files {
            let p = normalize_git_inventory_path(f.path());
            if let Some(c) = counts.get_mut(&p) {
                *c += 1;
            } else {
                order.push(p.clone());
                counts.insert(p, 1);
            }
        }
        report.files = order
            .into_iter()
            .map(|p| super::contract::FileReport {
                section_count: counts[&p],
                path: p,
                post_image_sha256: None,
                scanned: false,
            })
            .collect();
        return finish(cmd, report, started);
    }
    let report = if cmd == "verify" {
        verify_diff_bytes(&bytes, ctx.as_mut(), limits)
    } else {
        match gate_diff_bytes(&bytes, ctx.as_mut(), &wards_source, limits) {
            Ok(r) => r,
            Err(e) => return usage(cmd, &e),
        }
    };
    finish(cmd, report, started)
}
