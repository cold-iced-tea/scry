//! Bandit Bob Round 14 P1 regression suite:
//! - `scry-wave3-bb-r14-0002`: `pierce_dependency_graph` (and `fathom_dependency_graph`) must
//!   fail closed with `DivinationVerdict::Unfathomed` (exit 3) whenever any entry in
//!   `cfg.opaque_modules` or `cfg.unresolved_dynamic_nodes` is unresolved or ambiguous.

use scry_core::divination::{
    fathom_dependency_graph, pierce_dependency_graph, DivinationVerdict, FathomConfig,
    PierceConfig, Threshold, ThresholdKind,
};
use scry_core::poison_pill::IndexedDependencyGraph;
use scry_core::repo::parse_git_numstat;
use std::path::Path;
use std::process::Command;

fn sample_disconnected_graph() -> IndexedDependencyGraph {
    let mut atlas = parse_git_numstat(
        "demo",
        ".",
        "COMMIT|a1|100|init\n\
         20\t0\tcrates/a/foo/src/lib.rs\n\
         20\t0\tcrates/b/foo/src/lib.rs\n\
         20\t0\tcore/src/lib.rs\n\
         20\t0\tapp/src/lib.rs\n",
    );
    // Give at least one static edge so require_static_edges passes, while `core` -> `app` has no path.
    atlas
        .static_deps
        .push(("app".to_string(), "core".to_string()));
    IndexedDependencyGraph::from_atlas(&atlas, 0)
}

#[test]
fn bb_r14_0002_pierce_fails_closed_on_unresolved_and_ambiguous_opaque_and_dynamic() {
    let graph = sample_disconnected_graph();
    let threshold = Threshold::new("core", "app", ThresholdKind::Crate);

    // Baseline without opaque/dynamic entries is Clear.
    let baseline = pierce_dependency_graph(&graph, &threshold, &PierceConfig::default());
    assert_eq!(baseline.verdict, DivinationVerdict::Clear);
    assert!(baseline.unfathomed_reasons.is_empty());

    // 1. Unresolved opaque module -> Unfathomed (exit 3), never Clear.
    let mut cfg_opaque = PierceConfig::default();
    cfg_opaque
        .opaque_modules
        .insert("nonexistent_mod".to_string());
    let rep_opaque = pierce_dependency_graph(&graph, &threshold, &cfg_opaque);
    assert_eq!(rep_opaque.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(rep_opaque.verdict.exit_code(), 3);
    assert!(
        rep_opaque
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("opaque_or_quarantined_module") && r.contains("nonexistent_mod")),
        "expected unresolved opaque reason, got {:?}",
        rep_opaque.unfathomed_reasons
    );

    // 2. Ambiguous opaque module basename (`foo` matches crates/a/foo and crates/b/foo) -> Unfathomed.
    let mut cfg_ambig = PierceConfig::default();
    cfg_ambig.opaque_modules.insert("foo".to_string());
    let rep_ambig = pierce_dependency_graph(&graph, &threshold, &cfg_ambig);
    assert_eq!(rep_ambig.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(rep_ambig.verdict.exit_code(), 3);
    assert!(
        rep_ambig
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("opaque_or_quarantined_module") && r.contains("foo")),
        "expected ambiguous opaque reason, got {:?}",
        rep_ambig.unfathomed_reasons
    );

    // 3. Unresolved dynamic node -> Unfathomed (exit 3), never Clear.
    let mut cfg_dyn = PierceConfig::default();
    cfg_dyn
        .unresolved_dynamic_nodes
        .insert("ghost_dyn".to_string());
    let rep_dyn = pierce_dependency_graph(&graph, &threshold, &cfg_dyn);
    assert_eq!(rep_dyn.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(rep_dyn.verdict.exit_code(), 3);
    assert!(
        rep_dyn
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("unresolved_dynamic_dispatch") && r.contains("ghost_dyn")),
        "expected unresolved dynamic reason, got {:?}",
        rep_dyn.unfathomed_reasons
    );

    // 4. fathom_dependency_graph also fails closed on unresolved opaque module.
    let mut fcfg = FathomConfig::default();
    fcfg.opaque_modules.insert("nonexistent_mod".to_string());
    let frep = fathom_dependency_graph(&graph, "core", &fcfg);
    assert_eq!(frep.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(frep.verdict.exit_code(), 3);
    assert!(
        frep.unfathomed_reasons
            .iter()
            .any(|r| r.contains("opaque_or_quarantined_module") && r.contains("nonexistent_mod")),
        "expected fathom unresolved opaque reason, got {:?}",
        frep.unfathomed_reasons
    );
}

#[test]
fn bb_r14_0002_scry_cli_pierce_opaque_nonexistent_exits_3_unfathomed() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let out = Command::new(env!("CARGO_BIN_EXE_scry-cli"))
        .args([
            "pierce",
            repo_root.to_str().expect("utf8 repo root"),
            "--source",
            "scry-core",
            "--target",
            "scry",
            "--opaque",
            "nonexistent_mod",
            "--format",
            "json",
        ])
        .output()
        .expect("run scry-cli pierce");

    assert_eq!(
        out.status.code(),
        Some(3),
        "expected exit 3 (unfathomed), stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid pierce json");
    assert_eq!(parsed["verdict"], "unfathomed");
    let reasons = parsed["unfathomed_reasons"]
        .as_array()
        .expect("unfathomed_reasons array");
    assert!(
        reasons
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("nonexistent_mod"))),
        "expected nonexistent_mod in unfathomed_reasons: {reasons:?}"
    );
}
