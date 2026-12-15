//! Language-agnostic text rules (conflict markers) and rule hit representation.
//!
//! Rust and Python hazard rules run on tree-sitter syntax trees in [`super::ts_scan`].

/// A hit from one rule on one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleHit {
    pub rule: &'static str,
    pub message: &'static str,
}

/// Language-agnostic rule on the raw added text: leftover merge-conflict markers.
pub fn conflict_marker(raw: &str) -> Option<RuleHit> {
    let is_marker = raw.starts_with("<<<<<<< ")
        || raw == "<<<<<<<"
        || raw.starts_with(">>>>>>> ")
        || raw == ">>>>>>>"
        || raw == "=======";
    is_marker.then_some(RuleHit {
        rule: "conflict_marker",
        message: "added line is a merge-conflict marker",
    })
}
