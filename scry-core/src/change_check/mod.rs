//! Diff-input change checkers on one shared verdict contract (Checkers Phase 1).
//!
//! * [`verify::verify_diff`] — `scry verify --diff FILE [--root DIR]`: scry's built-in hazard
//!   rules over the added lines; a change that adds a `scry-gate/*` file is `unknown`
//!   (`gate_verifier_unavailable`) because this build carries no gate verifier.
//! * [`gate_diff::gate_diff`] — `scry gate-diff --diff FILE [--root DIR] [--wards FILE]`: the
//!   `dom check-diff` hard gates applied to the diff as data.
//!
//! The contract, diff parsing, lexing, rules and confined root reads live here, apart from any
//! binary's CLI wiring; [`entry::run_change_check_cli`] is the thin shared argument layer.

pub mod context;
pub mod contract;
pub mod diff;
pub mod entry;
pub mod gate_diff;
pub mod git_check;
pub mod macros;
pub mod rules;
pub mod ts_scan;
pub mod verify;

pub use context::{
    git_blob_sha1, safe_rel_path, sha256_hex, ContextOpenError, ContextRoot, ReadBytesOutcome,
    ReadOutcome,
};
pub use contract::{
    safe_label, safe_text, CheckReport, FileReport, Finding, FindingKind, FindingSink, Verdict,
    EXIT_USAGE, MAX_FINDINGS,
};
pub use diff::{
    parse_unified_diff, parse_unified_diff_bytes, Abort, Anomaly, Deadline, Limits, ParsedDiff,
};
pub use entry::{run_change_check_cli, CliOutput, CHANGE_CHECK_COMMANDS};
pub use gate_diff::{gate_diff, gate_diff_bytes, WardsSource, GATE_DIFF_CHECKER};
pub use git_check::{cross_check, cross_check_bytes};
pub use verify::{verify_diff, verify_diff_bytes, VERIFY_CHECKER};
