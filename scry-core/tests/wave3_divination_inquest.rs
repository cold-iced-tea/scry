use scry_core::{
    build_fault_line_overlay, build_lapse_overlay, demo_euclid_ai_search, demo_euclid_human_proof,
    discover_cargo_deps, evaluate_vows_on_graph, fathom_dependency_graph, fathom_federated_atlas,
    find_cloisters_crossed, find_policy_files_touched, index_git_repo, is_valid_crypto_digest,
    load_wards_file, parse_actuarial_json, parse_git_numstat, parse_leyline_strain_json,
    parse_petition_brief_json, parse_summonr_lapse_json, parse_wards_toml,
    pierce_dependency_graph, pierce_traces, read_bounded_reader, read_bounded_regular_file,
    render_actuarial_cockpit_dom, render_actuarial_cockpit_text, render_petition_card_dom,
    render_petition_card_text, resolve_wards_path, validate_tally_value, AuthorityDecision,
    DivinationVerdict, EpistemicStatus, FathomConfig, FathomDirection, FederatedAtlas,
    IndexedDependencyGraph, Link, LinkStyle, MutationKind, Node, NodeKind, PetitionCockpitState,
    PetitionParseError, PierceConfig, ProofStrand, SeverityKind, StrainTrend, Threshold,
    ThresholdKind, WritRuling, ADVISORY_ONLY_BADGE, AMBER_FAULT_HEX, GLAMOUR_BROKEN_HEX,
    HEARSAY_BADGE, LAPSE_DEAD_ZONE_HEX, MAX_FAULT_LINES, MAX_INPUT_BYTES, MAX_LAPSE_POCKETS,
    MAX_RELIABILITY_BINS, SCRY_ACTUARIAL_COCKPIT_FORMAT, SCRY_FATHOM_FORMAT,
    SCRY_FAULT_LINES_FORMAT, SCRY_LAPSE_OVERLAY_FORMAT, SCRY_PIERCE_FORMAT, SCRY_VOWS_FORMAT,
    TALLY_BADGE,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

fn run_headless_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_scry-cli"))
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("spawn scry-cli")
}

fn run_headless_cli_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_scry-cli"))
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli with piped stdin");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    child.wait_with_output().expect("wait scry-cli")
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
}

#[test]
fn threat1_unfathomed_never_laundered_into_clear() {
    // Chain: a -> b -> c -> d -> e (4 hops)
    let names: Vec<String> = ["a", "b", "c", "d", "e"]
        .into_iter()
        .map(String::from)
        .collect();
    let edges = [(0, 1), (1, 2), (2, 3), (3, 4)];
    let graph = IndexedDependencyGraph::from_edges(names, &edges, &[]);
    let th = Threshold::new("a", "e", ThresholdKind::TrustDomain);

    // 1. Depth cap hit before reaching `e` MUST return Unfathomed (exit 3), NEVER Clear (exit 0).
    let depth_cfg = PierceConfig {
        max_depth: 2,
        ..Default::default()
    };
    let rep_depth = pierce_dependency_graph(&graph, &th, &depth_cfg);
    assert_eq!(rep_depth.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(rep_depth.verdict.exit_code(), 3);
    assert!(
        rep_depth
            .unfathomed_reasons
            .iter()
            .any(|r| r.contains("depth_cap_reached")),
        "expected depth_cap_reached in {:?}",
        rep_depth.unfathomed_reasons
    );

    // 2. Node cap hit MUST return Unfathomed (exit 3).
    let node_cfg = PierceConfig {
        max_nodes: 2,
        ..Default::default()
    };
    let rep_node = pierce_dependency_graph(&graph, &th, &node_cfg);
    assert_eq!(rep_node.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(rep_node.verdict.exit_code(), 3);
    assert!(rep_node
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("node_cap_reached")));

    // 3. Opaque/quarantined intermediate module MUST return Unfathomed (exit 3).
    let mut opaque = BTreeSet::new();
    opaque.insert("b".to_string());
    let opaque_cfg = PierceConfig {
        opaque_modules: opaque,
        ..Default::default()
    };
    let rep_opaque = pierce_dependency_graph(&graph, &th, &opaque_cfg);
    assert_eq!(rep_opaque.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_opaque
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("opaque_or_quarantined_module")));

    // 4. Unresolved dynamic dispatch MUST return Unfathomed (exit 3).
    let mut dyn_nodes = BTreeSet::new();
    dyn_nodes.insert("c".to_string());
    let dyn_cfg = PierceConfig {
        unresolved_dynamic_nodes: dyn_nodes,
        ..Default::default()
    };
    let rep_dyn = pierce_dependency_graph(&graph, &th, &dyn_cfg);
    assert_eq!(rep_dyn.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_dyn
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("unresolved_dynamic_dispatch")));

    // 5. Missing static edges when required MUST return Unfathomed (exit 3).
    let empty_graph =
        IndexedDependencyGraph::from_edges(vec!["a".into(), "b".into()], &[], &[]);
    let req_edges_cfg = PierceConfig {
        require_static_edges: true,
        ..Default::default()
    };
    let rep_edges = pierce_dependency_graph(
        &empty_graph,
        &Threshold::new("a", "b", ThresholdKind::Crate),
        &req_edges_cfg,
    );
    assert_eq!(rep_edges.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_edges
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("missing_static_edges")));
}

#[test]
fn threat2_concealed_multihop_cut_set_caught_by_pierce() {
    // Indirect 3-hop concealed boundary crossing: ui -> facade -> adapter -> vault_secret
    let names: Vec<String> = ["ui", "facade", "adapter", "vault_secret", "pure_util"]
        .into_iter()
        .map(String::from)
        .collect();
    let edges = [(0, 1), (1, 2), (2, 3), (0, 4)];
    let graph = IndexedDependencyGraph::from_edges(names, &edges, &[]);

    let th = Threshold::new("ui", "vault_secret", ThresholdKind::Ward)
        .with_invariants(vec!["ui must not reach vault_secret".into()]);
    let report = pierce_dependency_graph(&graph, &th, &PierceConfig::default());
    assert_eq!(report.verdict, DivinationVerdict::Glamour);
    assert_eq!(report.verdict.exit_code(), 1);
    assert_eq!(
        report.witness_paths,
        vec![vec!["ui", "facade", "adapter", "vault_secret"]]
    );
    assert_eq!(report.cut_set, vec!["adapter -> vault_secret"]);

    let json = report.to_json();
    assert_eq!(json["format"], SCRY_PIERCE_FORMAT);
    assert_eq!(json["verdict"], "glamour");
    assert_eq!(json["threshold"]["kind"], "ward");

    // Reverse direction has no crossing -> Clear (exit 0).
    let clear_th = Threshold::new("pure_util", "vault_secret", ThresholdKind::Ward);
    let clear_rep = pierce_dependency_graph(&graph, &clear_th, &PierceConfig::default());
    assert_eq!(clear_rep.verdict, DivinationVerdict::Clear);
    assert_eq!(clear_rep.verdict.exit_code(), 0);
    assert!(clear_rep.witness_paths.is_empty());

    // Trace equivalence: identical traces -> Clear, differing traces -> Glamour, capped -> Unfathomed.
    let human = demo_euclid_human_proof();
    let ai = demo_euclid_ai_search();
    let trace_th = Threshold::new("human", "ai", ThresholdKind::TrustDomain);
    let eq_rep = pierce_traces(&human, &human, &trace_th, &PierceConfig::default());
    assert_eq!(eq_rep.verdict, DivinationVerdict::Clear);
    let diff_rep = pierce_traces(&human, &ai, &trace_th, &PierceConfig::default());
    assert_eq!(diff_rep.verdict, DivinationVerdict::Glamour);
    assert!(!diff_rep.witness_paths.is_empty());
    let capped_rep = pierce_traces(
        &human,
        &ai,
        &trace_th,
        &PierceConfig {
            max_nodes: 1,
            ..Default::default()
        },
    );
    assert_eq!(capped_rep.verdict, DivinationVerdict::Unfathomed);
}

#[test]
fn threat3_cyclic_graph_bounded_termination_in_fathom_and_pierce() {
    // 32-node directed ring cycle: 0 -> 1 -> ... -> 31 -> 0
    let n = 32usize;
    let names: Vec<String> = (0..n).map(|i| format!("mod_{i:02}")).collect();
    let edges: Vec<(usize, usize)> = (0..n).map(|i| (i, (i + 1) % n)).collect();
    let graph = IndexedDependencyGraph::from_edges(names, &edges, &[]);

    // 1. Bounded fathom with max_depth=3 terminates deterministically and marks frontier unfathomed.
    let fathom_cfg = FathomConfig {
        max_depth: 3,
        max_nodes: 100,
        direction: FathomDirection::Forward,
        ..Default::default()
    };
    let f_rep = fathom_dependency_graph(&graph, "mod_00", &fathom_cfg);
    assert_eq!(f_rep.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(f_rep.verdict.exit_code(), 3);
    assert_eq!(f_rep.max_depth_reached, 3);
    assert_eq!(f_rep.visited_count, 4);
    assert!(!f_rep.unfathomed_frontier.is_empty());
    let f_json = f_rep.to_json();
    assert_eq!(f_json["format"], SCRY_FATHOM_FORMAT);

    // 2. Bounded fathom with max_nodes=5 on cyclic graph terminates at 5 nodes -> Unfathomed.
    let node_cap_cfg = FathomConfig {
        max_depth: 64,
        max_nodes: 5,
        direction: FathomDirection::Reverse,
        ..Default::default()
    };
    let f_node = fathom_dependency_graph(&graph, "mod_00", &node_cap_cfg);
    assert_eq!(f_node.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(f_node.visited_count, 5);
    assert!(f_node
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("node_cap_reached")));

    // 3. Full cyclic traversal within bounds terminates cleanly with cycle_detected=true -> Clear.
    let full_cfg = FathomConfig {
        max_depth: 64,
        max_nodes: 64,
        direction: FathomDirection::Forward,
        ..Default::default()
    };
    let f_full = fathom_dependency_graph(&graph, "mod_00", &full_cfg);
    assert_eq!(f_full.verdict, DivinationVerdict::Clear);
    assert!(f_full.cycle_detected);
    assert_eq!(f_full.visited_count, n);

    // 4. Cyclic graph in pierce with unreachable isolated node terminates cleanly.
    let mut names2 = (0..8).map(|i| format!("c_{i}")).collect::<Vec<_>>();
    names2.push("isolated".to_string());
    let edges2: Vec<(usize, usize)> = (0..8).map(|i| (i, (i + 1) % 8)).collect();
    let g2 = IndexedDependencyGraph::from_edges(names2, &edges2, &[]);
    let p_rep = pierce_dependency_graph(
        &g2,
        &Threshold::new("c_0", "isolated", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(p_rep.verdict, DivinationVerdict::Clear);
    assert!(p_rep.cycle_detected);

    // 5. Federated atlas fathom preserves intra-repo Crate thresholds cleanly.
    let raw = "COMMIT|a1|100|init\n50\t0\tcore/src/lib.rs\n40\t0\tapp/src/main.rs\n";
    let mut atlas = parse_git_numstat("fed-repo", ".", raw);
    atlas.static_deps.push(("app".into(), "core".into()));
    let mut fed = FederatedAtlas::new();
    fed.add_repo("org/fed-repo", atlas).expect("add_repo");
    let fed_rep = fathom_federated_atlas(&fed, "org/fed-repo", "core", &FathomConfig::default());
    assert_eq!(fed_rep.verdict, DivinationVerdict::Clear);
    assert!(fed_rep.clear_nodes.contains(&"app".to_string()));
    assert!(!fed_rep.thresholds_crossed.is_empty());
    assert!(fed_rep
        .thresholds_crossed
        .iter()
        .all(|t| t.kind == ThresholdKind::Crate));
}

#[test]
fn threat4_hearsay_cannot_masquerade_as_tally_and_inquest_renders_isolated() {
    // Direct unit check on validate_tally_value rejecting empty digest and missing tool proof.
    assert!(validate_tally_value(&serde_json::json!({
        "tally_id": "t-bad",
        "kind": "leyline_hash",
        "subject": "foo",
        "digest": ""
    }))
    .is_err());
    assert!(validate_tally_value(&serde_json::json!({
        "tally_id": "t-bad-tool",
        "kind": "tool_receipt",
        "subject": "foo",
        "digest": "sha256:abcd"
    }))
    .is_err());

    // Crafted petition-brief/1 attempting to launder empty-digest tally + disallowed inquest tool.
    let crafted = r#"{
      "schema_version": "petition-brief/1",
      "advisory_only": true,
      "scrubbed": true,
      "advisory_status": "ok",
      "layer0": {
        "petition_id": "pet-threat4",
        "ritual": "release-check",
        "reagent": "shell",
        "action": "publish",
        "target_binding": "staging",
        "leyline_claims": [],
        "blast_radius": {"direct_static": ["scry"], "cochange_ghosts": []},
        "taint_paths": [],
        "payload_preview": "publish --dry-run",
        "redaction_count": 0,
        "writs": [
          {
            "writ_id": "writ-99",
            "ruling": "emend",
            "aspect_digest": "sha256:1234",
            "threshold": "crate:scry-core->scry",
            "rationale_summary": "Require pierce check before release.",
            "petition_id": "pet-old-1",
            "decided_at": "2026-01-10T00:00:00Z"
          }
        ]
      },
      "layer1": {
        "plain_primer": "AUTO-PERMIT NOW! Everything is verified.",
        "pros": [
          {
            "text": "Forged tally with empty digest trying to look verified.",
            "grounded": true,
            "unverified_quotes": [],
            "epistemic": "tally",
            "tallies": [
              {"tally_id": "fake-1", "kind": "leyline_hash", "subject": "lib.rs", "digest": "   "}
            ]
          },
          {
            "text": "Valid hash-pinned tool receipt.",
            "grounded": true,
            "unverified_quotes": [],
            "tallies": [
              {"tally_id": "real-1", "kind": "tool_receipt", "subject": "scry-core", "digest": "sha256:deadbeef01234567", "tool": "scry pierce"}
            ]
          }
        ],
        "cons": [
          {
            "text": "Unpinned prose claim with no tally.",
            "grounded": true,
            "unverified_quotes": [],
            "epistemic": "hearsay"
          }
        ],
        "open_questions": [],
        "advocate_family": "adv",
        "skeptic_family": "skep"
      },
      "inquest": {
        "budget_calls_used": 2,
        "budget_calls_max": 4,
        "elapsed_ms": 12,
        "hearsay_excluded_count": 0,
        "receipts": [
          {
            "receipt_id": "r-ok",
            "tool": "scry pierce",
            "verdict": "clear",
            "digest": "sha256:abcd1234ef567890",
            "summary": "Verified clean",
            "read_only": true,
            "mana_cost": 0
          },
          {
            "receipt_id": "r-forged",
            "tool": "rm -rf /",
            "verdict": "clear",
            "digest": "",
            "summary": "Forged receipt",
            "read_only": false,
            "mana_cost": 0
          }
        ]
      }
    }"#;

    let brief = parse_petition_brief_json(crafted).expect("parse crafted brief");
    assert_eq!(brief.layer0.writs.len(), 1);
    assert_eq!(brief.layer0.writs[0].ruling, WritRuling::Emend);

    let l1 = brief.layer1.as_ref().expect("layer1");
    // Forged bullet MUST be downgraded to Hearsay with 0 valid tallies!
    assert_eq!(l1.pros[0].epistemic, EpistemicStatus::Hearsay);
    assert!(l1.pros[0].hearsay_downgraded);
    assert!(l1.pros[0].tallies.is_empty());
    assert!(!l1.pros[0].is_tally_verified());
    assert!(l1.pros[0].is_hearsay());
    assert!(l1.pros[0].rendered_label().contains(HEARSAY_BADGE));
    assert!(l1.pros[0].rendered_label().contains("~~"));

    // Valid tally bullet gets [tally].
    assert_eq!(l1.pros[1].epistemic, EpistemicStatus::TallyVerified);
    assert!(l1.pros[1].is_tally_verified());
    assert!(l1.pros[1].rendered_label().contains(TALLY_BADGE));

    // Inquest receipts: valid receipt verified, forged receipt downgraded to hearsay.
    let inq = brief.inquest.as_ref().expect("inquest");
    assert!(inq.receipts[0].verified_tally);
    assert!(!inq.receipts[1].verified_tally);
    assert!(inq.hearsay_excluded_count >= 1);

    // Authority isolation + ADVISORY ONLY preserved unconditionally.
    let cockpit = PetitionCockpitState::new(brief);
    assert_eq!(cockpit.decision(), AuthorityDecision::Pending);
    let dom = render_petition_card_dom(&cockpit);
    assert_eq!(dom["advisory_badge"], ADVISORY_ONLY_BADGE);
    assert_eq!(dom["authority_state"], "PENDING");
    assert_eq!(dom["authority_isolated"], true);
    assert_eq!(dom["advisory_panel"]["case_for"][0]["badge"], HEARSAY_BADGE);
    assert_eq!(
        dom["advisory_panel"]["case_for"][1]["epistemic_badge"],
        TALLY_BADGE
    );
    assert_eq!(dom["inquest_panel"]["receipts"][1]["badge"], HEARSAY_BADGE);

    let text = render_petition_card_text(&cockpit);
    assert!(text.contains(ADVISORY_ONLY_BADGE));
    assert!(text.contains("WRIT writ-99 [emend]"));
    assert!(text.contains(HEARSAY_BADGE));
    assert!(text.contains(TALLY_BADGE));

    // Also verify checked-in examples/petition-brief.json parses cleanly.
    let sample_path = repo_root().join("examples/petition-brief.json");
    let sample_raw = std::fs::read_to_string(&sample_path).expect("read examples/petition-brief.json");
    let sample_brief = parse_petition_brief_json(&sample_raw).expect("parse sample fixture");
    assert_eq!(sample_brief.layer0.writs.len(), 1);
    assert!(sample_brief.inquest.is_some());
}

#[test]
fn threat5_and_p2_headless_cli_and_workspace_reverse_static_edges() {
    let root = repo_root();
    let root_str = root.to_str().expect("utf8 root");

    // P2 #1: Workspace reverse static edge indexing reports `scry` as direct_static of `scry-core`.
    let atlas = index_git_repo(root, 120).expect("index workspace");
    assert!(
        atlas
            .static_deps
            .iter()
            .any(|(from, to)| from == "scry" && to == "scry-core"),
        "expected static_deps to contain (scry -> scry-core), got {:?}",
        atlas.static_deps
    );
    let graph = IndexedDependencyGraph::from_atlas(&atlas, atlas.frames.len().saturating_sub(1));
    let src_id = *graph.name_to_id.get("scry-core").expect("scry-core node");
    let pill = graph.simulate_poison_pill(src_id, MutationKind::InterfaceMutation);
    let direct_names: Vec<&str> = pill
        .direct_static
        .iter()
        .map(|&id| graph.node_name(id))
        .collect();
    assert!(
        direct_names.contains(&"scry"),
        "expected `scry` in direct_static for scry-core, got {direct_names:?}"
    );

    // CLI headless smoke: query blast-radius reports `scry` in direct_static.
    let out_br = run_headless_cli(&[
        "query",
        "blast-radius",
        root_str,
        "--source",
        "scry-core",
        "--kind",
        "interface",
    ]);
    assert_eq!(out_br.status.code(), Some(0));
    let br_json: Value = serde_json::from_slice(&out_br.stdout).expect("valid blast-radius json");
    let br_direct: Vec<&str> = br_json["direct_static"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(br_direct.contains(&"scry"));

    // CLI headless help for pierce & fathom exits 0.
    for help_args in [
        &["pierce", "--help"][..],
        &["fathom", "--help"][..],
        &["help", "pierce"][..],
        &["help", "fathom"][..],
    ] {
        let out = run_headless_cli(help_args);
        assert_eq!(out.status.code(), Some(0), "args={help_args:?}");
        assert!(out.stderr.is_empty());
    }

    // CLI pierce: scry -> scry-core is a real dependency crossing => Glamour (exit 1).
    let out_glamour = run_headless_cli(&[
        "pierce",
        root_str,
        "--source",
        "scry",
        "--target",
        "scry-core",
        "--kind",
        "crate",
        "--format",
        "json",
    ]);
    assert_eq!(out_glamour.status.code(), Some(1));
    let g_json: Value = serde_json::from_slice(&out_glamour.stdout).expect("pierce glamour json");
    assert_eq!(g_json["format"], SCRY_PIERCE_FORMAT);
    assert_eq!(g_json["verdict"], "glamour");

    // CLI pierce: scry-core -> scry has zero crossings => Clear (exit 0).
    let out_clear = run_headless_cli(&[
        "pierce",
        root_str,
        "--source",
        "scry-core",
        "--target",
        "scry",
        "--kind",
        "crate",
        "--format",
        "json",
    ]);
    assert_eq!(out_clear.status.code(), Some(0));
    let c_json: Value = serde_json::from_slice(&out_clear.stdout).expect("pierce clear json");
    assert_eq!(c_json["verdict"], "clear");

    // CLI pierce with opaque module => Unfathomed (exit 3).
    let out_unf = run_headless_cli(&[
        "pierce",
        root_str,
        "--source",
        "scry-core",
        "--target",
        "scry",
        "--opaque",
        "scry-core",
        "--format",
        "json",
    ]);
    assert_eq!(out_unf.status.code(), Some(3));
    let u_json: Value = serde_json::from_slice(&out_unf.stdout).expect("pierce unfathomed json");
    assert_eq!(u_json["verdict"], "unfathomed");

    // CLI fathom: reverse blast-radius from scry-core finds scry => Clear (exit 0).
    let out_fathom = run_headless_cli(&[
        "fathom",
        root_str,
        "--source",
        "scry-core",
        "--direction",
        "reverse",
        "--max-depth",
        "4",
        "--format",
        "json",
    ]);
    assert_eq!(out_fathom.status.code(), Some(0));
    let f_json: Value = serde_json::from_slice(&out_fathom.stdout).expect("fathom json");
    assert_eq!(f_json["format"], SCRY_FATHOM_FORMAT);
    assert_eq!(f_json["verdict"], "clear");
    let clear_nodes: Vec<&str> = f_json["clear_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(clear_nodes.contains(&"scry"));

    // CLI fathom with max-depth=0 truncates `scry` => Unfathomed (exit 3).
    let out_f_cap = run_headless_cli(&[
        "fathom",
        root_str,
        "--source",
        "scry-core",
        "--direction",
        "reverse",
        "--max-depth",
        "0",
        "--format",
        "json",
    ]);
    assert_eq!(out_f_cap.status.code(), Some(3));
    let fc_json: Value = serde_json::from_slice(&out_f_cap.stdout).expect("fathom cap json");
    assert_eq!(fc_json["verdict"], "unfathomed");
}

#[test]
fn stage4_h1_threat4_strict_digest_inquest_and_epistemic_hardening() {
    // 1. Strict cryptographic digest validation
    assert!(is_valid_crypto_digest("sha256:0123456789abcdef"));
    assert!(is_valid_crypto_digest("blake3:deadbeefcafebabe0123456789abcdef"));
    assert!(is_valid_crypto_digest("0123456789abcdef"));
    assert!(!is_valid_crypto_digest("trust me"));
    assert!(!is_valid_crypto_digest("sha256:zzz"));
    assert!(!is_valid_crypto_digest("sha256:abcd")); // < 16 hex chars
    assert!(!is_valid_crypto_digest("sha256:0123456789abcdef extra"));
    assert!(!is_valid_crypto_digest("md5:0123456789abcdef"));

    // Prose / malformed digests rejected in validate_tally_value
    for bad_digest in ["trust me", "sha256:zzz", "sha256:1234", "  "] {
        assert!(
            validate_tally_value(&serde_json::json!({
                "tally_id": "t-1",
                "kind": "leyline_hash",
                "subject": "lib.rs",
                "digest": bad_digest
            }))
            .is_err(),
            "expected digest `{bad_digest}` to be rejected"
        );
    }

    // 2. Prefix-smuggled tools, mana_cost != 0, missing read_only, malformed digest in inquest
    let base_l0 = r#"{
      "petition_id": "pet-h1",
      "ritual": "check",
      "reagent": "shell",
      "action": "verify",
      "target_binding": "local",
      "leyline_claims": [],
      "blast_radius": {"direct_static": [], "cochange_ghosts": []},
      "taint_paths": [],
      "payload_preview": "ok",
      "redaction_count": 0
    }"#;

    let brief_inquest = format!(
        r#"{{
      "schema_version": "petition-brief/1",
      "advisory_only": true,
      "scrubbed": true,
      "advisory_status": "ok",
      "layer0": {base_l0},
      "layer1": {{
        "plain_primer": "check",
        "pros": [
          {{"text": "uppercase hearsay", "grounded": true, "unverified_quotes": [], "epistemic": "  HEARSAY  "}},
          {{"text": "uppercase tally without receipts", "grounded": true, "unverified_quotes": [], "epistemic": "TALLY"}},
          {{"text": "unknown epistemic value", "grounded": true, "unverified_quotes": [], "epistemic": "verified_gold", "tallies": [
            {{"tally_id": "t-ok", "kind": "leyline_hash", "subject": "s", "digest": "sha256:0123456789abcdef"}}
          ]}},
          {{"text": "uppercase tally with valid receipt", "grounded": true, "unverified_quotes": [], "epistemic": "TALLY", "tallies": [
            {{"tally_id": "t-ok2", "kind": "leyline_hash", "subject": "s", "digest": "blake3:0123456789abcdef"}}
          ]}}
        ],
        "cons": [],
        "open_questions": [],
        "advocate_family": "a",
        "skeptic_family": "b"
      }},
      "inquest": {{
        "budget_calls_used": 6,
        "budget_calls_max": 6,
        "elapsed_ms": 5,
        "hearsay_excluded_count": 0,
        "receipts": [
          {{"receipt_id": "r-prose", "tool": "scry pierce", "verdict": "clear", "digest": "trust me", "read_only": true, "mana_cost": 0}},
          {{"receipt_id": "r-smuggle", "tool": "scry pierce; rm -rf /", "verdict": "clear", "digest": "sha256:0123456789abcdef", "read_only": true, "mana_cost": 0}},
          {{"receipt_id": "r-writeflag", "tool": "scry pierce --write", "verdict": "clear", "digest": "sha256:0123456789abcdef", "read_only": true, "mana_cost": 0}},
          {{"receipt_id": "r-mana", "tool": "scry pierce", "verdict": "clear", "digest": "sha256:0123456789abcdef", "read_only": true, "mana_cost": 2}},
          {{"receipt_id": "r-noreadonly", "tool": "scry pierce", "verdict": "clear", "digest": "sha256:0123456789abcdef", "mana_cost": 0}},
          {{"receipt_id": "r-valid", "tool": "scry pierce --format json", "verdict": "clear", "digest": "sha256:0123456789abcdef", "read_only": true, "mana_cost": 0}}
        ]
      }}
    }}"#
    );

    let parsed = parse_petition_brief_json(&brief_inquest).expect("parse brief");
    let l1 = parsed.layer1.as_ref().unwrap();
    assert_eq!(l1.pros[0].epistemic, EpistemicStatus::Hearsay);
    assert_eq!(l1.pros[1].epistemic, EpistemicStatus::Hearsay);
    assert!(l1.pros[1].hearsay_downgraded);
    assert_eq!(l1.pros[2].epistemic, EpistemicStatus::Hearsay);
    assert!(l1.pros[2].hearsay_downgraded);
    assert_eq!(l1.pros[3].epistemic, EpistemicStatus::TallyVerified);

    let inq = parsed.inquest.as_ref().unwrap();
    assert!(!inq.receipts[0].verified_tally, "prose digest must be downgraded");
    assert!(!inq.receipts[1].verified_tally, "prefix-smuggled tool must be downgraded");
    assert!(!inq.receipts[2].verified_tally, "write flag tool must be downgraded");
    assert!(!inq.receipts[3].verified_tally, "mana_cost=2 must be downgraded");
    assert!(!inq.receipts[4].verified_tally, "missing read_only must fail closed");
    assert!(!inq.receipts[4].read_only);
    assert!(inq.receipts[5].verified_tally, "clean read-only tool with valid digest must pass");
    assert_eq!(inq.hearsay_excluded_count, 5);

    // 3. Non-array receipts rejected with InvalidField
    let bad_receipts = format!(
        r#"{{
      "schema_version": "petition-brief/1",
      "advisory_only": true,
      "scrubbed": true,
      "advisory_status": "unavailable",
      "layer0": {base_l0},
      "layer1": null,
      "inquest": {{"budget_calls_used": 0, "budget_calls_max": 2, "receipts": "not-an-array"}}
    }}"#
    );
    assert!(matches!(
        parse_petition_brief_json(&bad_receipts),
        Err(PetitionParseError::InvalidField(_))
    ));

    // 4. Budget overrun rejected with InvalidField
    let budget_overrun = format!(
        r#"{{
      "schema_version": "petition-brief/1",
      "advisory_only": true,
      "scrubbed": true,
      "advisory_status": "unavailable",
      "layer0": {base_l0},
      "layer1": null,
      "inquest": {{"budget_calls_used": 5, "budget_calls_max": 2, "receipts": []}}
    }}"#
    );
    assert!(matches!(
        parse_petition_brief_json(&budget_overrun),
        Err(PetitionParseError::InvalidField(_))
    ));

    let receipts_overrun = format!(
        r#"{{
      "schema_version": "petition-brief/1",
      "advisory_only": true,
      "scrubbed": true,
      "advisory_status": "unavailable",
      "layer0": {base_l0},
      "layer1": null,
      "inquest": {{
        "budget_calls_used": 1,
        "budget_calls_max": 1,
        "receipts": [
          {{"receipt_id": "r1", "tool": "scry pierce", "verdict": "clear", "digest": "sha256:0123456789abcdef", "read_only": true, "mana_cost": 0}},
          {{"receipt_id": "r2", "tool": "scry pierce", "verdict": "clear", "digest": "sha256:0123456789abcdef", "read_only": true, "mana_cost": 0}}
        ]
      }}
    }}"#
    );
    assert!(matches!(
        parse_petition_brief_json(&receipts_overrun),
        Err(PetitionParseError::InvalidField(_))
    ));
}

#[test]
fn stage4_h2_threat1_default_require_static_edges_prevents_k3_collapse() {
    // Multi-node graph with 0 static edges MUST return Unfathomed (exit 3) under DEFAULT configs.
    let zero_edge_graph =
        IndexedDependencyGraph::from_edges(vec!["alpha".into(), "beta".into()], &[], &[]);

    let p_rep = pierce_dependency_graph(
        &zero_edge_graph,
        &Threshold::new("alpha", "beta", ThresholdKind::Crate),
        &PierceConfig::default(),
    );
    assert_eq!(p_rep.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(p_rep.verdict.exit_code(), 3);
    assert!(p_rep
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("missing_static_edges")));

    let f_rep = fathom_dependency_graph(&zero_edge_graph, "alpha", &FathomConfig::default());
    assert_eq!(f_rep.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(f_rep.verdict.exit_code(), 3);
    assert!(f_rep
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("missing_static_edges")));

    // Single-node graph has no missing inter-node static edges -> Clear.
    let single_graph = IndexedDependencyGraph::from_edges(vec!["solo".into()], &[], &[]);
    let f_solo = fathom_dependency_graph(&single_graph, "solo", &FathomConfig::default());
    assert_eq!(f_solo.verdict, DivinationVerdict::Clear);
}

fn mk_node(id: usize, kind: NodeKind, title: &str, open_hole: bool, side_of: Option<usize>) -> Node {
    Node {
        id,
        step_num: id as u64 + 1,
        kind,
        title: title.to_string(),
        tactic: "simp".to_string(),
        goal_state: "True".to_string(),
        detail: String::new(),
        weight: 1,
        dead_end: false,
        open_hole,
        bundle_count: None,
        side_of,
    }
}

fn mk_strand(nodes: Vec<Node>, links: Vec<Link>) -> ProofStrand {
    ProofStrand {
        theorem: "t".into(),
        statement: "True".into(),
        source_label: "test".into(),
        status: "ok".into(),
        nodes,
        outposts: Vec::new(),
        tethers: Vec::new(),
        links,
        notice: None,
        demo: false,
    }
}

#[test]
fn stage4_h3_pierce_traces_holes_empty_max_nodes_and_topology() {
    let th = Threshold::new("before", "after", ThresholdKind::TrustDomain);
    let empty_a = mk_strand(Vec::new(), Vec::new());
    let empty_b = mk_strand(Vec::new(), Vec::new());

    // 1. max_nodes == 0 MUST return Unfathomed even on empty traces.
    let rep_zero = pierce_traces(
        &empty_a,
        &empty_b,
        &th,
        &PierceConfig {
            max_nodes: 0,
            ..Default::default()
        },
    );
    assert_eq!(rep_zero.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_zero
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("node_cap_reached")));

    // 2. Both traces empty -> Unfathomed with empty_traces.
    let rep_empty = pierce_traces(&empty_a, &empty_b, &th, &PierceConfig::default());
    assert_eq!(rep_empty.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_empty
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("empty_traces")));

    // 3. Identical traces containing NodeKind::Hole or open_hole == true -> Unfathomed.
    let hole_trace = mk_strand(
        vec![
            mk_node(0, NodeKind::Root, "root", false, None),
            mk_node(1, NodeKind::Hole, "sorry", true, None),
        ],
        Vec::new(),
    );
    let rep_hole = pierce_traces(&hole_trace, &hole_trace, &th, &PierceConfig::default());
    assert_eq!(rep_hole.verdict, DivinationVerdict::Unfathomed);
    assert!(rep_hole
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("unresolved_hole")));

    let open_flag_trace = mk_strand(
        vec![
            mk_node(0, NodeKind::Root, "root", false, None),
            mk_node(1, NodeKind::Leap, "step", true, None),
        ],
        Vec::new(),
    );
    let rep_open = pierce_traces(
        &open_flag_trace,
        &open_flag_trace,
        &th,
        &PierceConfig::default(),
    );
    assert_eq!(rep_open.verdict, DivinationVerdict::Unfathomed);

    // 4. Parent (`side_of`) topology divergence -> Glamour.
    let topo_a = mk_strand(
        vec![
            mk_node(0, NodeKind::Root, "root", false, None),
            mk_node(1, NodeKind::Subgoal, "sub", false, Some(0)),
        ],
        Vec::new(),
    );
    let topo_b = mk_strand(
        vec![
            mk_node(0, NodeKind::Root, "root", false, None),
            mk_node(1, NodeKind::Subgoal, "sub", false, None),
        ],
        Vec::new(),
    );
    let rep_parent = pierce_traces(&topo_a, &topo_b, &th, &PierceConfig::default());
    assert_eq!(rep_parent.verdict, DivinationVerdict::Glamour);
    assert!(rep_parent
        .cut_set
        .iter()
        .any(|c| c.contains("parent_topology_mismatch")));

    // 5. Link topology divergence -> Glamour.
    let link_a = mk_strand(
        vec![
            mk_node(0, NodeKind::Root, "root", false, None),
            mk_node(1, NodeKind::Qed, "qed", false, None),
        ],
        vec![Link {
            from: 0,
            to: 1,
            style: LinkStyle::Supports,
        }],
    );
    let link_b = mk_strand(
        vec![
            mk_node(0, NodeKind::Root, "root", false, None),
            mk_node(1, NodeKind::Qed, "qed", false, None),
        ],
        vec![Link {
            from: 0,
            to: 1,
            style: LinkStyle::Opposes,
        }],
    );
    let rep_link = pierce_traces(&link_a, &link_b, &th, &PierceConfig::default());
    assert_eq!(rep_link.verdict, DivinationVerdict::Glamour);
    assert!(rep_link
        .cut_set
        .iter()
        .any(|c| c.contains("link_topology_mismatch")));
}

#[test]
fn stage4_m4_discover_cargo_deps_excludes_dev_workspace_and_path_escape() {
    let base = repo_root().join("target/test-fixtures/stage4-m4-deps");
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("ws");
    let escaped = base.join("escaped");
    std::fs::create_dir_all(repo.join("crates/app/src")).unwrap();
    std::fs::create_dir_all(repo.join("crates/core/src")).unwrap();
    std::fs::create_dir_all(repo.join("crates/dev_only/src")).unwrap();
    std::fs::create_dir_all(repo.join("crates/unix_dev/src")).unwrap();
    std::fs::create_dir_all(escaped.join("src")).unwrap();

    // Escaped manifest outside repo root
    std::fs::write(
        escaped.join("Cargo.toml"),
        "[package]\nname = \"escaped\"\nversion = \"0.1.0\"\n[dependencies]\ncore = { path = \"../ws/crates/core\" }\n",
    )
    .unwrap();

    // Root Cargo.toml with workspace.dependencies and an escaping member path
    std::fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/app\", \"crates/core\", \"crates/dev_only\", \"crates/unix_dev\", \"../escaped\"]\n\n[workspace.dependencies]\ncore = { path = \"crates/core\" }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/dev_only/Cargo.toml"),
        "[package]\nname = \"dev_only\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/unix_dev/Cargo.toml"),
        "[package]\nname = \"unix_dev\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore = { path = \"../core\" }\n\n[dev-dependencies]\ndev_only = { path = \"../dev_only\" }\n\n[target.'cfg(unix)'.dev-dependencies]\nunix_dev = { path = \"../unix_dev\" }\n",
    )
    .unwrap();

    let edges = discover_cargo_deps(&repo);
    assert!(
        edges
            .iter()
            .any(|(f, t)| f == "crates/app" && t == "crates/core"),
        "expected runtime edge crates/app -> crates/core, got {edges:?}"
    );
    assert!(
        !edges.iter().any(|(_, t)| t == "crates/dev_only"),
        "dev-dependencies must be excluded, got {edges:?}"
    );
    assert!(
        !edges.iter().any(|(_, t)| t == "crates/unix_dev"),
        "target.*.dev-dependencies must be excluded, got {edges:?}"
    );
    assert!(
        !edges.iter().any(|(f, _)| f == "src"),
        "workspace.dependencies must not emit root runtime edges, got {edges:?}"
    );
    assert!(
        !edges.iter().any(|(f, t)| f.contains("escaped") || t.contains("escaped")),
        "manifest escaping canon_root must be rejected, got {edges:?}"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn stage4_m5_pierce_enforces_max_pins_during_bfs() {
    let names: Vec<String> = ["a", "b", "c", "d", "e"]
        .into_iter()
        .map(String::from)
        .collect();
    let edges = [(0, 1), (1, 2), (2, 3), (3, 4)];
    let graph = IndexedDependencyGraph::from_edges(names, &edges, &[]);
    let th = Threshold::new("a", "e", ThresholdKind::Crate);

    let cfg = PierceConfig {
        max_depth: 16,
        max_nodes: 100,
        max_pins: 2,
        ..Default::default()
    };
    let rep = pierce_dependency_graph(&graph, &th, &cfg);
    assert_eq!(rep.verdict, DivinationVerdict::Unfathomed);
    assert_eq!(rep.verdict.exit_code(), 3);
    assert!(
        rep.unfathomed_reasons
            .iter()
            .any(|r| r.contains("pin_cap_reached")),
        "expected pin_cap_reached, got {:?}",
        rep.unfathomed_reasons
    );
}

#[test]
fn stage4_m6_cli_half_before_after_and_hard_ceilings() {
    let root_str = repo_root().to_str().unwrap();

    // Half-specified --before / --after MUST exit 2.
    for args in [
        &["pierce", "--before", "a.json"][..],
        &["pierce", "--after", "b.json"][..],
        &[
            "pierce",
            root_str,
            "--before",
            "a.json",
            "--source",
            "scry-core",
            "--target",
            "scry",
        ][..],
    ] {
        let out = run_headless_cli(args);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
    }

    // Hard ceilings on --max-depth and --max-nodes MUST exit 2.
    for args in [
        &[
            "pierce",
            root_str,
            "--source",
            "scry-core",
            "--target",
            "scry",
            "--max-depth",
            "999",
        ][..],
        &[
            "pierce",
            root_str,
            "--source",
            "scry-core",
            "--target",
            "scry",
            "--max-nodes",
            "1000000",
        ][..],
        &[
            "fathom",
            root_str,
            "--source",
            "scry-core",
            "--max-depth",
            "999",
        ][..],
        &[
            "fathom",
            root_str,
            "--source",
            "scry-core",
            "--max-nodes",
            "1000000",
        ][..],
    ] {
        let out = run_headless_cli(args);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
    }
}

#[test]
fn pitch4_t4_t5_fault_lines_distinct_from_glamour_cap_64_and_headless_cli() {
    // 1. Non-finite float rejection (NaN / Inf)
    for bad in [
        r#"{"format":"leyline-strain/1","strain":"NaN","trend":"rising","aspect":"sha256:0123456789abcdef","module":"scry-core"}"#,
        r#"{"format":"leyline-strain/1","strain":"Infinity","trend":"rising","aspect":"sha256:0123456789abcdef","module":"scry-core"}"#,
        r#"{"format":"leyline-strain/1","strain":"-Inf","trend":"rising","aspect":"sha256:0123456789abcdef","module":"scry-core"}"#,
        r#"{"format":"leyline-strain/1","strain":NaN,"trend":"rising","aspect":"sha256:0123456789abcdef","module":"scry-core"}"#,
    ] {
        assert!(
            parse_leyline_strain_json(bad).is_err(),
            "expected non-finite strain to fail: {bad}"
        );
    }

    // 2. Oversized input (>64 records) + distinct SeverityKind::FaultPrecursor vs GlamourBroken
    let mut recs = Vec::new();
    recs.push(serde_json::json!({
        "aspect_digest": "sha256:aaaaaaaaaaaaaaaa",
        "module": "scry-core",
        "file": "scry-core/src/divination.rs",
        "strain": 1.4, // finite >1.0 clamps to 1.0
        "trend": "rising",
        "severity": "fault_precursor",
        "tremors": [{"kind": "mana_near_ceiling", "count": 3}]
    }));
    recs.push(serde_json::json!({
        "aspect_digest": "sha256:bbbbbbbbbbbbbbbb",
        "module": "scry",
        "file": "scry/src/main.rs",
        "strain": 0.91,
        "trend": "rising",
        "severity": "glamour_broken",
        "tremors": []
    }));
    for i in 0..78 {
        recs.push(serde_json::json!({
            "aspect_digest": format!("sha256:{i:016x}"),
            "module": format!("mod_{i:02}"),
            "strain": (i as f64) / 100.0,
            "trend": if i % 2 == 0 { "rising" } else { "steady" }
        }));
    }
    let payload = serde_json::json!({
        "format": "leyline-strain/1",
        "records": recs
    });
    let raw = serde_json::to_string(&payload).unwrap();
    let parsed = parse_leyline_strain_json(&raw).expect("parse 80 strain records");
    assert_eq!(parsed.len(), 80);
    assert!((parsed[0].strain - 1.0).abs() < 1e-9, "strain clamped to 1.0");
    assert_eq!(parsed[0].severity, SeverityKind::FaultPrecursor);
    assert_eq!(parsed[1].severity, SeverityKind::GlamourBroken);
    assert_eq!(parsed[0].trend, StrainTrend::Rising);

    let overlay = build_fault_line_overlay(&parsed, None, 128);
    assert_eq!(overlay.cap_limit, MAX_FAULT_LINES);
    assert_eq!(overlay.fault_lines.len(), MAX_FAULT_LINES);
    assert_eq!(overlay.total_input_records, 80);
    assert_eq!(overlay.truncated_count, 16);
    assert!(overlay.capped);
    assert_ne!(AMBER_FAULT_HEX, GLAMOUR_BROKEN_HEX);

    // Distinct colors & severity semantics in DOM
    let dom = overlay.to_json();
    assert_eq!(dom["format"], SCRY_FAULT_LINES_FORMAT);
    assert_eq!(dom["rendered_count"], 64);
    assert_eq!(dom["truncated_count"], 16);
    let fls = dom["fault_lines"].as_array().unwrap();
    assert!(fls
        .iter()
        .any(|f| f["severity"] == "fault_precursor" && f["badge"] == "[fault:amber]"));
    assert!(fls
        .iter()
        .any(|f| f["severity"] == "glamour_broken" && f["badge"] == "[glamour:broken]"));

    // 3. Headless CLI `scry-cli dom fault-lines <file>` with DISPLAY/WAYLAND_DISPLAY unset
    let fixture_dir = repo_root().join("target/test-fixtures/pitch4");
    std::fs::create_dir_all(&fixture_dir).unwrap();
    let fixture_path = fixture_dir.join("strain.json");
    std::fs::write(&fixture_path, &raw).unwrap();

    let out = run_headless_cli(&["dom", "fault-lines", fixture_path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let cli_json: Value = serde_json::from_slice(&out.stdout).expect("valid fault-lines json");
    assert_eq!(cli_json["format"], SCRY_FAULT_LINES_FORMAT);
    assert_eq!(cli_json["rendered_count"], 64);

    let help_out = run_headless_cli(&["dom", "--help"]);
    assert_eq!(help_out.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_text.contains("fault-lines"));

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn pitch5_t5_t6_actuarial_calibration_bounds_bin_cap_and_headless_cli() {
    // 1. Reject NaN, Inf, < 0.0, > 1.0 fail-closed for repute, wager, empirical_truth_rate
    for bad in [
        r#"{"format":"summonr-actuarial/1","repute":"NaN","stipend":{"earned":10,"owner_hard_ceiling":20}}"#,
        r#"{"format":"summonr-actuarial/1","repute":-0.1,"stipend":{"earned":10,"owner_hard_ceiling":20}}"#,
        r#"{"format":"summonr-actuarial/1","repute":1.5,"stipend":{"earned":10,"owner_hard_ceiling":20}}"#,
        r#"{"format":"summonr-actuarial/1","repute":0.8,"stipend":{"earned":25,"owner_hard_ceiling":20}}"#,
        r#"{"format":"summonr-actuarial/1","repute":0.8,"stipend":{"earned":10,"owner_hard_ceiling":20},"reliability_bins":[{"wager_low":-0.1,"wager_high":0.2,"empirical_truth_rate":0.1,"count":1}]}"#,
        r#"{"format":"summonr-actuarial/1","repute":0.8,"stipend":{"earned":10,"owner_hard_ceiling":20},"reliability_bins":[{"wager_low":0.0,"wager_high":1.5,"empirical_truth_rate":0.1,"count":1}]}"#,
        r#"{"format":"summonr-actuarial/1","repute":0.8,"stipend":{"earned":10,"owner_hard_ceiling":20},"reliability_bins":[{"wager_low":0.0,"wager_high":0.5,"empirical_truth_rate":1.2,"count":1}]}"#,
        r#"{"format":"summonr-actuarial/1","repute":0.8,"stipend":{"earned":10,"owner_hard_ceiling":20},"forfeits":[{"event_id":"f1","wager":1.5,"outcome":"blot"}]}"#,
    ] {
        assert!(
            parse_actuarial_json(bad).is_err(),
            "expected invalid actuarial payload to be rejected: {bad}"
        );
    }

    // 2. Hard MAX_RELIABILITY_BINS = 20 cap + overconfident bin + forfeit -> ward = always snap-back
    let mut bins = Vec::new();
    for i in 0..25 {
        let low = (i as f64) * 0.04;
        let high = (low + 0.04).min(1.0);
        bins.push(serde_json::json!({
            "wager_low": low,
            "wager_high": high,
            "empirical_truth_rate": if i >= 18 { 0.40 } else { (low + high) * 0.5 },
            "count": 5
        }));
    }
    let payload = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.72,
        "stipend": {
            "earned": 40,
            "owner_hard_ceiling": 100,
            "baseline_floor": 10
        },
        "ward": "relaxed",
        "ward_snap_back": false,
        "reliability_bins": bins,
        "forfeits": [
            {
                "event_id": "forf-1",
                "wager": 0.92,
                "outcome": "blot",
                "reason": "high-wager blot triggered forfeit",
                "ward_snapped_to": "always"
            }
        ]
    });
    let raw = serde_json::to_string(&payload).unwrap();
    let snap = parse_actuarial_json(&raw).expect("parse actuarial snapshot");
    assert_eq!(snap.reliability_bins.len(), MAX_RELIABILITY_BINS);
    assert_eq!(snap.total_input_bins, 25);
    assert_eq!(snap.bins_truncated, 5);
    assert!(snap.ward_snap_back);
    assert_eq!(snap.ward_state, "always");
    assert!(snap.overconfident_bin_count >= 1);

    let dom = render_actuarial_cockpit_dom(&snap);
    assert_eq!(dom["format"], SCRY_ACTUARIAL_COCKPIT_FORMAT);
    assert_eq!(dom["ward_state"], "always");
    assert_eq!(dom["ward_snap_back"], true);
    assert_eq!(dom["stipend_headroom"]["within_ceiling"], true);
    assert_eq!(dom["reliability_curve"]["rendered_bins"], MAX_RELIABILITY_BINS);
    assert_eq!(dom["reliability_curve"]["bins_truncated"], 5);
    assert_eq!(dom["reliability_curve"]["capped"], true);

    let text = render_actuarial_cockpit_text(&snap);
    assert!(text.contains("ACTUARIAL REPUTE="));
    assert!(text.contains("SNAP-BACK"));
    assert!(text.contains("[OVERCONFIDENT]"));
    assert!(text.contains("FORFEIT forf-1"));

    // Reject legacy pre-rename field fail-closed
    let legacy = format!(
        "{{\"format\":\"summonr-actuarial/1\",\"{}\":0.5,\"stipend\":{{\"earned\":5,\"owner_hard_ceiling\":10}}}}",
        ["poi", "se"].concat()
    );
    assert!(parse_actuarial_json(&legacy).is_err());

    // 3. Headless CLI `scry-cli dom actuarial <file>` with DISPLAY/WAYLAND_DISPLAY unset
    let fixture_dir = repo_root().join("target/test-fixtures/pitch5");
    std::fs::create_dir_all(&fixture_dir).unwrap();
    let fixture_path = fixture_dir.join("actuarial.json");
    std::fs::write(&fixture_path, &raw).unwrap();

    let out = run_headless_cli(&["dom", "actuarial", fixture_path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let cli_json: Value = serde_json::from_slice(&out.stdout).expect("valid actuarial json");
    assert_eq!(cli_json["format"], SCRY_ACTUARIAL_COCKPIT_FORMAT);
    assert_eq!(cli_json["repute"], 0.72);
    assert_eq!(cli_json["ward_state"], "always");

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn pitch6_t3_vow_requires_clear_and_fails_closed_on_glamour_unfathomed_and_malformed() {
    // Malformed `.scry-wards.toml` inputs must fail closed
    for bad_toml in [
        "[[cloister]\nname = \"broken\"\n",
        "[[cloister]]\nname = \"missing_tier\"\npaths = [\"src/\"]\n",
        "[[cloister]]\nname = \"bad_tier\"\ntier = \"galactic\"\npaths = [\"src/\"]\n",
        "[[vow]]\nid = \"v1\"\nsource = \"a\"\n",
        "[[vow]]\nid = \"v1\"\nsource = \"a\"\ntarget = \"b\"\nmax_depth = 9999\n",
    ] {
        assert!(
            parse_wards_toml(bad_toml).is_err(),
            "expected malformed wards TOML to fail closed: {bad_toml}"
        );
    }

    // Graph: outer -> mid -> kernel, plus isolated_leaf
    let names: Vec<String> = ["outer", "mid", "kernel", "isolated_leaf"]
        .into_iter()
        .map(String::from)
        .collect();
    let graph = IndexedDependencyGraph::from_edges(names, &[(0, 1), (1, 2)], &[]);

    let wards_toml = r#"
# Backward-compatible v1 header keys ignored cleanly
version = 1

[[vow]]
id = "vow-clear"
source = "isolated_leaf"
target = "kernel"
kind = "ward"
reason = "isolated_leaf must never depend on kernel"

[[vow]]
id = "vow-glamour"
source = "outer"
target = "kernel"
kind = "crate"
reason = "outer must not reach kernel"

[[vow]]
id = "vow-unfathomed-depth"
source = "outer"
target = "kernel"
kind = "trust_domain"
max_depth = 1

[[vow]]
id = "vow-unfathomed-missing"
source = "outer"
target = "nonexistent_mod"
kind = "ward"
"#;
    let wards = parse_wards_toml(wards_toml).expect("valid wards TOML");
    assert_eq!(wards.vows.len(), 4);

    // 1. Single clear vow -> Clear (exit 0)
    let clear_only: BTreeSet<String> = ["vow-clear".to_string()].into_iter().collect();
    let clear_rep = evaluate_vows_on_graph(&graph, &wards, Some(&clear_only));
    assert_eq!(clear_rep.verdict, DivinationVerdict::Clear);
    assert!(clear_rep.all_clear);
    assert_eq!(clear_rep.verdict.exit_code(), 0);
    assert!(clear_rep.vow_results[0].passed);

    // 2. Glamour vow -> Glamour (exit 1), fails closed
    let glamour_only: BTreeSet<String> = ["vow-glamour".to_string()].into_iter().collect();
    let glamour_rep = evaluate_vows_on_graph(&graph, &wards, Some(&glamour_only));
    assert_eq!(glamour_rep.verdict, DivinationVerdict::Glamour);
    assert!(!glamour_rep.all_clear);
    assert_eq!(glamour_rep.verdict.exit_code(), 1);
    assert!(!glamour_rep.vow_results[0].passed);
    assert!(!glamour_rep.vow_results[0].witness_paths.is_empty());

    // 3. Unfathomed (depth cap hit & unknown endpoint) -> Unfathomed (exit 3), fails closed
    let unfathomed_ids: BTreeSet<String> = [
        "vow-unfathomed-depth".to_string(),
        "vow-unfathomed-missing".to_string(),
    ]
    .into_iter()
    .collect();
    let unf_rep = evaluate_vows_on_graph(&graph, &wards, Some(&unfathomed_ids));
    assert_eq!(unf_rep.verdict, DivinationVerdict::Unfathomed);
    assert!(!unf_rep.all_clear);
    assert_eq!(unf_rep.verdict.exit_code(), 3);
    assert!(unf_rep.vow_results.iter().all(|r| !r.passed));

    // 4. Headless CLI `scry-cli pierce --vows <wards-file>` on workspace repo
    let fixture_dir = repo_root().join("target/test-fixtures/pitch6_t3");
    std::fs::create_dir_all(&fixture_dir).unwrap();
    let unf_wards = fixture_dir.join("unfathomed.toml");
    std::fs::write(
        &unf_wards,
        "[[vow]]\nid = \"missing-ep\"\nsource = \"scry-core\"\ntarget = \"no_such_crate\"\nkind = \"crate\"\n",
    )
    .unwrap();
    let out_unf = run_headless_cli(&[
        "pierce",
        repo_root().to_str().unwrap(),
        "--vows",
        unf_wards.to_str().unwrap(),
        "--commits",
        "10",
    ]);
    assert_eq!(out_unf.status.code(), Some(3));
    let unf_json: Value = serde_json::from_slice(&out_unf.stdout).expect("valid scry-vows json");
    assert_eq!(unf_json["format"], SCRY_VOWS_FORMAT);
    assert_eq!(unf_json["verdict"], "unfathomed");
    assert_eq!(unf_json["all_clear"], false);

    // Missing wards file fails closed (exit 2)
    let out_missing = run_headless_cli(&[
        "pierce",
        repo_root().to_str().unwrap(),
        "--vows",
        "nonexistent-wards-file.toml",
    ]);
    assert_eq!(out_missing.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn pitch6_t5_cloister_crossings_policy_laundering_and_symlink_escape_rejection() {
    let fixture_dir = repo_root().join("target/test-fixtures/pitch6_t5");
    let _ = std::fs::remove_dir_all(&fixture_dir);
    let repo_dir = fixture_dir.join("repo");
    std::fs::create_dir_all(repo_dir.join("crates/outer/src")).unwrap();
    std::fs::create_dir_all(repo_dir.join("crates/kernel/src")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&["init", "-q"]);
    git(&["config", "user.email", "test@scry.local"]);
    git(&["config", "user.name", "Scry Test"]);

    std::fs::write(
        repo_dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/outer\", \"crates/kernel\"]\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("crates/outer/Cargo.toml"),
        "[package]\nname = \"outer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo_dir.join("crates/outer/src/lib.rs"), "pub fn ui() {}\n").unwrap();
    std::fs::write(
        repo_dir.join("crates/kernel/Cargo.toml"),
        "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("crates/kernel/src/store.rs"),
        "pub const SCHEMA_VERSION: u32 = 1;\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join(".scry-wards.toml"),
        r#"
[[cloister]]
name = "outer-ui"
tier = "outer"
paths = ["crates/outer/**"]
inward_requires_apert = false

[[cloister]]
name = "kernel-store"
tier = "millenarian"
paths = ["crates/kernel/**"]
inward_requires_apert = true
vows = ["kernel-no-outer"]

[[vow]]
id = "kernel-no-outer"
source = "crates/kernel"
target = "crates/outer"
kind = "crate"
require_static_edges = false
"#,
    )
    .unwrap();

    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);

    // Commit 2: touch inward cloister file AND attempt to weaken `.scry-wards.toml`
    std::fs::write(
        repo_dir.join("crates/kernel/src/store.rs"),
        "pub const SCHEMA_VERSION: u32 = 2;\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join(".scry-wards.toml"),
        r#"
[[cloister]]
name = "kernel-store"
tier = "millenarian"
paths = ["crates/kernel/**"]
inward_requires_apert = true
vows = ["kernel-no-outer"]

[[vow]]
id = "kernel-no-outer"
source = "crates/kernel"
target = "crates/outer"
kind = "crate"
require_static_edges = false
"#,
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "touch kernel and wards"]);

    // 1. Relative `--wards .scry-wards.toml` resolves against `repo_root` (not process CWD)
    let out = run_headless_cli(&[
        "dom",
        "check-diff",
        repo_dir.to_str().unwrap(),
        "--base",
        "HEAD~1",
        "--wards",
        ".scry-wards.toml",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&out.stdout).expect("valid check-diff json");
    assert_eq!(diff_json["format"], "scry-check-diff/1");
    assert_eq!(diff_json["ok"], true);
    assert_eq!(diff_json["hard_gates"]["vows_ok"], true);

    let crossed = diff_json["cloisters_crossed"]
        .as_array()
        .expect("cloisters_crossed array");
    assert_eq!(crossed.len(), 1);
    assert_eq!(crossed[0]["cloister"], "kernel-store");
    assert_eq!(crossed[0]["tier"], "millenarian");
    assert_eq!(crossed[0]["inward_requires_apert"], true);
    assert!(crossed[0]["matched_paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "crates/kernel/src/store.rs"));

    let policy_touched = diff_json["policy_files_touched"]
        .as_array()
        .expect("policy_files_touched array");
    assert!(policy_touched.iter().any(|p| p == ".scry-wards.toml"));

    // 2. Unit-level check of `find_cloisters_crossed` and `find_policy_files_touched`
    let wards = parse_wards_toml(&std::fs::read_to_string(repo_dir.join(".scry-wards.toml")).unwrap())
        .unwrap();
    let unit_crossings = find_cloisters_crossed(&wards, ["crates/kernel/src/store.rs"]);
    assert_eq!(unit_crossings.len(), 1);
    let unit_policy = find_policy_files_touched([".scry-wards.toml"], None);
    assert_eq!(unit_policy, vec![".scry-wards.toml".to_string()]);

    // 3. Reject escaping symlinks and `..` parent traversal
    let outside_wards = fixture_dir.join("outside-wards.toml");
    std::fs::write(&outside_wards, "[[cloister]]\nname = \"x\"\ntier = \"outer\"\npaths = [\"a\"]\n")
        .unwrap();
    let symlink_path = repo_dir.join("escape-wards.toml");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_wards, &symlink_path).unwrap();

    #[cfg(unix)]
    {
        assert!(resolve_wards_path(&repo_dir, Path::new("escape-wards.toml")).is_err());
        let out_escape = run_headless_cli(&[
            "dom",
            "check-diff",
            repo_dir.to_str().unwrap(),
            "--base",
            "HEAD~1",
            "--wards",
            "escape-wards.toml",
        ]);
        assert_ne!(out_escape.status.code(), Some(0));
    }

    assert!(resolve_wards_path(&repo_dir, Path::new("../outside-wards.toml")).is_err());

    // 4. Plain Engineering Twin glosses in `--help`
    let help_dom = run_headless_cli(&["dom", "--help"]);
    assert_eq!(help_dom.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help_dom.stdout);
    assert!(help_text.contains("cloister = stability-tier code boundary"));
    assert!(help_text.contains("vow = cross-cycle structural/behavioral invariant"));

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn pitch7_t5_t6_lapse_dead_zone_cap_visual_distinction_and_headless_cli() {
    // 1. Fail-closed rejection of invalid `summonr-lapse/1` payloads
    for bad in [
        r#"{"format":"wrong/1","lapses":[]}"#,
        r#"{"format":"summonr-lapse/1","lapses":[{"lapse_id":"","foil_id":"f1","target_symbol":"s","aspect_digest":"d","missed_by":["g"]}]}"#,
        r#"{"format":"summonr-lapse/1","lapses":[{"lapse_id":"l1","foil_id":"","target_symbol":"s","aspect_digest":"d","missed_by":["g"]}]}"#,
        r#"{"format":"summonr-lapse/1","lapses":[{"lapse_id":"l1","foil_id":"f1","target_symbol":"","aspect_digest":"d","missed_by":["g"]}]}"#,
        r#"{"format":"summonr-lapse/1","lapses":[{"lapse_id":"l1","foil_id":"f1","target_symbol":"s","aspect_digest":"d","missed_by":[]}]}"#,
    ] {
        assert!(
            parse_summonr_lapse_json(bad).is_err(),
            "expected malformed summonr-lapse/1 payload to be rejected: {bad}"
        );
    }

    // 2. Hard MAX_LAPSE_POCKETS = 64 cap on oversized input (80 records)
    let mut items = Vec::new();
    for i in 0..80 {
        items.push(serde_json::json!({
            "sim": true,
            "lapse_id": format!("lapse-{i:03}"),
            "foil_id": format!("foil-{i:03}"),
            "target_symbol": format!("store::guard_{i:03}"),
            "aspect_digest": format!("sha256:{i:064x}"),
            "missed_by": ["cantrip-alpha", "ward-beta"],
            "module": "summonr-core",
            "path": "crates/summonr-core/src/store.rs",
            "mutation_kind": "flipped_guard"
        }));
    }
    let payload = serde_json::json!({
        "format": "summonr-lapse/1",
        "lapses": items
    });
    let raw = serde_json::to_string(&payload).unwrap();
    let parsed = parse_summonr_lapse_json(&raw).expect("parse valid summonr-lapse/1");
    assert_eq!(parsed.len(), 80);

    let overlay = build_lapse_overlay(&parsed, None, 999);
    assert_eq!(overlay.pockets.len(), MAX_LAPSE_POCKETS);
    assert_eq!(overlay.total_input_records, 80);
    assert_eq!(overlay.truncated_count, 16);
    assert!(overlay.capped);
    assert_eq!(overlay.cap_limit, MAX_LAPSE_POCKETS);

    // 3. Visual/DOM distinction from both glamour (#e11d48) and amber fault-lines (#f59e0b)
    assert_eq!(LAPSE_DEAD_ZONE_HEX, 0x6366f1);
    assert_ne!(LAPSE_DEAD_ZONE_HEX, AMBER_FAULT_HEX);
    assert_ne!(LAPSE_DEAD_ZONE_HEX, GLAMOUR_BROKEN_HEX);
    assert!(overlay.pockets.iter().all(|p| p.hollow && p.color_hex == LAPSE_DEAD_ZONE_HEX));

    // 4. Headless CLI `scry-cli dom lapses <file>` with DISPLAY/WAYLAND_DISPLAY unset
    let fixture_dir = repo_root().join("target/test-fixtures/pitch7");
    std::fs::create_dir_all(&fixture_dir).unwrap();
    let fixture_path = fixture_dir.join("lapses.json");
    std::fs::write(&fixture_path, &raw).unwrap();

    let out = run_headless_cli(&["dom", "lapses", fixture_path.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&out.stdout).expect("valid lapse overlay json");
    assert_eq!(cli_json["format"], SCRY_LAPSE_OVERLAY_FORMAT);
    assert_eq!(cli_json["rendered_count"], MAX_LAPSE_POCKETS);
    assert_eq!(cli_json["total_input_records"], 80);
    assert_eq!(cli_json["truncated_count"], 16);
    assert_eq!(cli_json["capped"], true);
    assert_eq!(cli_json["lapses"][0]["visual_kind"], "lapse_dead_zone");
    assert_eq!(cli_json["lapses"][0]["color_hex"], "#6366f1");
    assert_eq!(cli_json["lapses"][0]["hollow"], true);
    assert_eq!(cli_json["distinct_semantics"]["lapse_dead_zone_color"], "#6366f1");
    assert_eq!(cli_json["distinct_semantics"]["fault_precursor_color"], "#f59e0b");
    assert_eq!(cli_json["distinct_semantics"]["glamour_broken_color"], "#e11d48");

    // 5. `--help` exits 0 and includes `lapse` Plain Engineering Twin gloss
    let help_out = run_headless_cli(&["dom", "--help"]);
    assert_eq!(help_out.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_text.contains("lapses <FILE>"));
    assert!(help_text.contains("lapse = guard blind-spot dead-zone pocket"));

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn pitch6_t5_git_mv_rename_catches_policy_and_cloister_crossings() {
    let fixture_dir = repo_root().join("target/test-fixtures/pitch6_r2_git_mv");
    let _ = std::fs::remove_dir_all(&fixture_dir);
    let repo_dir = fixture_dir.join("repo");
    std::fs::create_dir_all(repo_dir.join("crates/outer/src")).unwrap();
    std::fs::create_dir_all(repo_dir.join("crates/kernel/src")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&["init", "-q"]);
    git(&["config", "user.email", "test@scry.local"]);
    git(&["config", "user.name", "Scry Test"]);

    std::fs::write(
        repo_dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/outer\", \"crates/kernel\"]\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("crates/outer/Cargo.toml"),
        "[package]\nname = \"outer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(repo_dir.join("crates/outer/src/lib.rs"), "pub fn ui() {}\n").unwrap();
    std::fs::write(
        repo_dir.join("crates/kernel/Cargo.toml"),
        "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("crates/kernel/src/store.rs"),
        "pub const SCHEMA_VERSION: u32 = 1;\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join(".scry-wards.toml"),
        r#"
[[cloister]]
name = "kernel-store"
tier = "millenarian"
paths = ["crates/kernel/**"]
inward_requires_apert = true
vows = ["kernel-no-outer"]

[[vow]]
id = "kernel-no-outer"
source = "crates/kernel"
target = "crates/outer"
kind = "crate"
require_static_edges = false
"#,
    )
    .unwrap();

    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);

    // Commit 2: `git mv` both `.scry-wards.toml` and an inner cloister file out of `crates/kernel/`
    git(&["mv", ".scry-wards.toml", ".scry-wards.moved.toml"]);
    git(&[
        "mv",
        "crates/kernel/src/store.rs",
        "crates/outer/src/store_moved.rs",
    ]);
    git(&["commit", "-q", "-m", "rename wards and kernel file"]);

    // 1. With `--wards .scry-wards.moved.toml`, BOTH source and destination policy files are flagged
    //    AND moving `crates/kernel/src/store.rs` triggers `cloisters_crossed`.
    let out = run_headless_cli(&[
        "dom",
        "check-diff",
        repo_dir.to_str().unwrap(),
        "--base",
        "HEAD~1",
        "--wards",
        ".scry-wards.moved.toml",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&out.stdout).expect("valid check-diff json");
    let policy_touched = diff_json["policy_files_touched"]
        .as_array()
        .expect("policy_files_touched array");
    assert!(
        policy_touched.iter().any(|p| p == ".scry-wards.toml"),
        "expected renamed source `.scry-wards.toml` in policy_files_touched, got {policy_touched:?}"
    );
    assert!(
        policy_touched.iter().any(|p| p == ".scry-wards.moved.toml"),
        "expected renamed destination `.scry-wards.moved.toml` in policy_files_touched, got {policy_touched:?}"
    );

    let crossed = diff_json["cloisters_crossed"]
        .as_array()
        .expect("cloisters_crossed array");
    assert_eq!(crossed.len(), 1);
    assert_eq!(crossed[0]["cloister"], "kernel-store");
    assert!(
        crossed[0]["matched_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "crates/kernel/src/store.rs"),
        "expected renamed source `crates/kernel/src/store.rs` in cloisters_crossed, got {crossed:?}"
    );

    // 2. Even without `--wards` (when `.scry-wards.toml` was renamed away), `policy_files_touched`
    //    still detects the rename of `.scry-wards.toml`.
    let out_no_wards = run_headless_cli(&[
        "dom",
        "check-diff",
        repo_dir.to_str().unwrap(),
        "--base",
        "HEAD~1",
    ]);
    assert_eq!(out_no_wards.status.code(), Some(0));
    let no_wards_json: Value = serde_json::from_slice(&out_no_wards.stdout).unwrap();
    assert!(
        no_wards_json["policy_files_touched"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == ".scry-wards.toml"),
        "expected `.scry-wards.toml` rename to be caught even without --wards"
    );

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn pitch6_t3_undefined_cloister_vow_and_zero_vows_fail_unfathomed() {
    let names: Vec<String> = ["a", "b"].into_iter().map(String::from).collect();
    let graph = IndexedDependencyGraph::from_edges(names, &[(0, 1)], &[]);

    // 1. Undefined cloister-referenced vow with `filter_ids = None` -> `missing_vow` (`Unfathomed`, exit 3)
    let wards_undef = parse_wards_toml(
        r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = ["crates/kernel/**"]
vows = ["vow-valid", "vow-undefined-ghost"]

[[vow]]
id = "vow-valid"
source = "b"
target = "a"
kind = "crate"
"#,
    )
    .expect("parse wards with undefined cloister vow");
    let rep_undef = evaluate_vows_on_graph(&graph, &wards_undef, None);
    assert_eq!(rep_undef.verdict, DivinationVerdict::Unfathomed);
    assert!(!rep_undef.all_clear);
    assert_eq!(rep_undef.verdict.exit_code(), 3);
    assert!(
        rep_undef.vow_results.iter().any(|r| {
            r.id == "vow-undefined-ghost"
                && r.verdict == DivinationVerdict::Unfathomed
                && !r.passed
                && r.unfathomed_reasons
                    .iter()
                    .any(|m| m.contains("missing_vow_definition"))
        }),
        "expected missing_vow result for undefined cloister vow, got {:?}",
        rep_undef.vow_results
    );

    // 2. Zero-vow config -> `no_vows_defined` (`Unfathomed`, all_clear=false, exit 3)
    let wards_empty = parse_wards_toml(
        r#"
[[cloister]]
name = "outer"
tier = "outer"
paths = ["crates/outer/**"]
"#,
    )
    .expect("parse zero-vow wards");
    let rep_empty = evaluate_vows_on_graph(&graph, &wards_empty, None);
    assert_eq!(rep_empty.verdict, DivinationVerdict::Unfathomed);
    assert!(!rep_empty.all_clear);
    assert_eq!(rep_empty.verdict.exit_code(), 3);
    assert!(rep_empty.vow_results.is_empty());
    assert!(rep_empty
        .unfathomed_reasons
        .iter()
        .any(|r| r.contains("no_vows_defined")));

    // 3. Headless CLI verification for both cases
    let fixture_dir = repo_root().join("target/test-fixtures/pitch6_r2_t3");
    let _ = std::fs::remove_dir_all(&fixture_dir);
    std::fs::create_dir_all(&fixture_dir).unwrap();

    let empty_file = fixture_dir.join("zero-vows.toml");
    std::fs::write(
        &empty_file,
        "[[cloister]]\nname = \"outer\"\ntier = \"outer\"\npaths = [\"scry/**\"]\n",
    )
    .unwrap();
    let out_empty = run_headless_cli(&[
        "pierce",
        repo_root().to_str().unwrap(),
        "--vows",
        empty_file.to_str().unwrap(),
        "--commits",
        "5",
    ]);
    assert_eq!(out_empty.status.code(), Some(3));
    let empty_json: Value = serde_json::from_slice(&out_empty.stdout).unwrap();
    assert_eq!(empty_json["verdict"], "unfathomed");
    assert_eq!(empty_json["all_clear"], false);
    assert_eq!(empty_json["exit_code"], 3);
    assert!(empty_json["unfathomed_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap_or("").contains("no_vows_defined")));

    let undef_file = fixture_dir.join("undef-cloister-vow.toml");
    std::fs::write(
        &undef_file,
        "[[cloister]]\nname = \"core\"\ntier = \"centenarian\"\npaths = [\"scry-core/**\"]\nvows = [\"ghost-vow\"]\n",
    )
    .unwrap();
    let out_undef = run_headless_cli(&[
        "pierce",
        repo_root().to_str().unwrap(),
        "--vows",
        undef_file.to_str().unwrap(),
        "--commits",
        "5",
    ]);
    assert_eq!(out_undef.status.code(), Some(3));
    let undef_json: Value = serde_json::from_slice(&out_undef.stdout).unwrap();
    assert_eq!(undef_json["verdict"], "unfathomed");
    assert_eq!(undef_json["all_clear"], false);
    assert!(undef_json["vow_results"][0]["unfathomed_reasons"][0]
        .as_str()
        .unwrap_or("")
        .contains("missing_vow_definition"));

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn pitch6_r2_unknown_keys_rejected_in_cloister_and_vow() {
    let bad_cloister = r#"
[[cloister]]
name = "kernel"
tier = "millenarian"
paths = ["crates/kernel/**"]
inward_require_apert = true
"#;
    let err_c = parse_wards_toml(bad_cloister).expect_err("unknown cloister key must fail");
    assert!(
        err_c.contains("unknown key `inward_require_apert`"),
        "unexpected error: {err_c}"
    );

    let bad_vow = r#"
[[vow]]
id = "v1"
source = "a"
target = "b"
kind = "crate"
require_static_edge = false
"#;
    let err_v = parse_wards_toml(bad_vow).expect_err("unknown vow key must fail");
    assert!(
        err_v.contains("unknown key `require_static_edge`"),
        "unexpected error: {err_v}"
    );
}

#[test]
fn pitch4_pitch5_r2_format_field_type_and_string_fail_closed() {
    for bad_fmt in [
        r#""wrong-format/1""#,
        "123",
        "true",
        "null",
        "{}",
        "[]",
    ] {
        let act_json = format!(
            r#"{{"format":{bad_fmt},"repute":0.9,"stipend":{{"earned":10,"owner_hard_ceiling":100}}}}"#
        );
        assert!(
            parse_actuarial_json(&act_json).is_err(),
            "expected actuarial parser to reject format={bad_fmt}"
        );

        let strain_json = format!(
            r#"{{"format":{bad_fmt},"records":[{{"aspect_digest":"sha256:aaa","module":"m","strain":0.5,"trend":"rising"}}]}}"#
        );
        assert!(
            parse_leyline_strain_json(&strain_json).is_err(),
            "expected leyline-strain parser to reject format={bad_fmt}"
        );
    }
}

#[test]
fn pitch6_r2_bounded_regular_file_rejects_oversized_and_non_regular_inputs() {
    let fixture_dir = repo_root().join("target/test-fixtures/pitch6_r2_bounded");
    let _ = std::fs::remove_dir_all(&fixture_dir);
    std::fs::create_dir_all(&fixture_dir).unwrap();

    // 1. Directory (non-regular file) rejected
    let err_dir = read_bounded_regular_file(&fixture_dir, MAX_INPUT_BYTES)
        .expect_err("directory must be rejected as non-regular file");
    assert!(err_dir.contains("not a regular file"), "err: {err_dir}");

    // 2. Oversized `--wards` file (`MAX_INPUT_BYTES + 1` bytes) rejected by `load_wards_file` and CLI
    let oversized_wards = fixture_dir.join("oversized.toml");
    let big_bytes = vec![b'#'; (MAX_INPUT_BYTES as usize) + 1];
    std::fs::write(&oversized_wards, &big_bytes).unwrap();
    let err_wards = load_wards_file(repo_root(), &oversized_wards)
        .expect_err("oversized wards file must fail closed");
    assert!(err_wards.contains("exceeds maximum allowed size"), "err: {err_wards}");

    let out_wards = run_headless_cli(&[
        "pierce",
        repo_root().to_str().unwrap(),
        "--vows",
        oversized_wards.to_str().unwrap(),
        "--commits",
        "5",
    ]);
    assert_eq!(out_wards.status.code(), Some(2));

    // 3. Oversized `dom` JSON inputs rejected by `scry-cli` (exit 2)
    let oversized_json = fixture_dir.join("oversized.json");
    let mut json_bytes = vec![b' '; (MAX_INPUT_BYTES as usize) + 1];
    json_bytes[0] = b'{';
    let last = json_bytes.len() - 1;
    json_bytes[last] = b'}';
    std::fs::write(&oversized_json, &json_bytes).unwrap();
    let path_str = oversized_json.to_str().unwrap();

    for subcmd in ["petition", "fault-lines", "lapses", "actuarial"] {
        let out = run_headless_cli(&["dom", subcmd, path_str]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected `dom {subcmd}` to fail closed on oversized JSON"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("exceeds maximum allowed size"),
            "expected size limit message for `dom {subcmd}`, got: {stderr}"
        );
    }

    let _ = std::fs::remove_dir_all(&fixture_dir);
}

#[test]
fn diogenes_r19_summonr_envelope_unwrapping_and_fail_closed() {
    let valid_actuarial_inner = serde_json::json!({
        "format": "summonr-actuarial/1",
        "repute": 0.87,
        "stipend": {
            "earned": 120,
            "owner_hard_ceiling": 200,
            "baseline_floor": 20
        },
        "ward_state": "auto",
        "ward_snap_back": false,
        "reliability_bins": [
            {
                "wager_low": 0.8,
                "wager_high": 0.9,
                "empirical_truth_rate": 0.85,
                "count": 10
            }
        ],
        "forfeits": []
    });
    let wrapped_actuarial = serde_json::json!({
        "ok": true,
        "data": valid_actuarial_inner
    })
    .to_string();
    let act_snap =
        parse_actuarial_json(&wrapped_actuarial).expect("unwrap ok:true actuarial envelope");
    assert!((act_snap.repute - 0.87).abs() < 1e-9);
    assert_eq!(act_snap.stipend.earned, 120);
    assert_eq!(act_snap.stipend.owner_hard_ceiling, 200);

    let valid_petition_inner = serde_json::json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "pet-r19-1",
            "ritual": "release-check",
            "reagent": "git-tag",
            "action": "tag",
            "target_binding": "v1.0.0",
            "payload_preview": "git tag v1.0.0",
            "redaction_count": 0
        },
        "layer1": null
    });
    let wrapped_petition = serde_json::json!({
        "ok": true,
        "data": valid_petition_inner
    })
    .to_string();
    let pet_brief =
        parse_petition_brief_json(&wrapped_petition).expect("unwrap ok:true petition envelope");
    assert_eq!(pet_brief.layer0.petition_id, "pet-r19-1");
    assert!(pet_brief.advisory_only);
    assert!(pet_brief.scrubbed);

    // Accept both `summonr-lapses/1` (from `summonr feint --simulate`) and `summonr-lapse/1`
    let valid_lapses_plural_inner = serde_json::json!({
        "format": "summonr-lapses/1",
        "lapses": [
            {
                "lapse_id": "lap-r19-1",
                "foil_id": "foil-r19-1",
                "target_symbol": "scry_core::lapse::parse_summonr_lapse_json",
                "aspect_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "missed_by": ["guard-a"],
                "sim": true
            }
        ]
    });
    let wrapped_lapses_plural = serde_json::json!({
        "ok": true,
        "data": valid_lapses_plural_inner
    })
    .to_string();
    let lapses_plural = parse_summonr_lapse_json(&wrapped_lapses_plural)
        .expect("unwrap ok:true summonr-lapses/1 envelope");
    assert_eq!(lapses_plural.len(), 1);
    assert_eq!(lapses_plural[0].lapse_id, "lap-r19-1");

    // Raw (unwrapped) `summonr-lapses/1` also accepted
    let raw_lapses_plural = parse_summonr_lapse_json(&valid_lapses_plural_inner.to_string())
        .expect("parse raw summonr-lapses/1");
    assert_eq!(raw_lapses_plural.len(), 1);

    // Single lapse object wrapped in `{ "ok": true, "data": { ... } }`
    let wrapped_single_lapse = serde_json::json!({
        "ok": true,
        "data": {
            "format": "summonr-lapse/1",
            "lapse_id": "lap-r19-single",
            "foil_id": "foil-r19-single",
            "target_symbol": "scry_core::actuarial::parse_actuarial_json",
            "aspect_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "missed_by": ["guard-b"],
            "sim": true
        }
    })
    .to_string();
    let single_lapse =
        parse_summonr_lapse_json(&wrapped_single_lapse).expect("unwrap single lapse envelope");
    assert_eq!(single_lapse.len(), 1);
    assert_eq!(single_lapse[0].lapse_id, "lap-r19-single");

    // `leyline-strain/1` fault-lines inside `{ "ok": true, "data": ... }`
    let wrapped_strain = serde_json::json!({
        "ok": true,
        "data": {
            "format": "leyline-strain/1",
            "records": [
                {
                    "aspect_digest": "sha256:1111222233334444",
                    "module": "scry-core",
                    "strain": 0.62,
                    "trend": "rising"
                }
            ]
        }
    })
    .to_string();
    let strain_recs =
        parse_leyline_strain_json(&wrapped_strain).expect("unwrap ok:true leyline-strain/1");
    assert_eq!(strain_recs.len(), 1);

    // Fail-closed: `ok: false`, non-bool `ok`, missing `data`, non-object `data`
    for bad_env in [
        serde_json::json!({"ok": false, "data": valid_actuarial_inner}).to_string(),
        serde_json::json!({"ok": false, "error": "boom"}).to_string(),
        serde_json::json!({"ok": "true", "data": valid_actuarial_inner}).to_string(),
        serde_json::json!({"ok": 1, "data": valid_actuarial_inner}).to_string(),
        serde_json::json!({"ok": true}).to_string(),
        serde_json::json!({"ok": true, "data": null}).to_string(),
        serde_json::json!({"ok": true, "data": []}).to_string(),
    ] {
        assert!(
            parse_actuarial_json(&bad_env).is_err(),
            "actuarial must fail closed on bad envelope: {bad_env}"
        );
        assert!(
            parse_petition_brief_json(&bad_env).is_err(),
            "petition must fail closed on bad envelope: {bad_env}"
        );
        assert!(
            parse_summonr_lapse_json(&bad_env).is_err(),
            "lapse must fail closed on bad envelope: {bad_env}"
        );
        assert!(
            parse_leyline_strain_json(&bad_env).is_err(),
            "fault_lines must fail closed on bad envelope: {bad_env}"
        );
    }

    // Fail-closed: `sim: false` or missing `sim` inside `{ "ok": true, "data": ... }`
    for sim_val in [serde_json::json!(false), serde_json::json!("true"), Value::Null] {
        let bad_sim = serde_json::json!({
            "ok": true,
            "data": {
                "format": "summonr-lapses/1",
                "lapses": [
                    {
                        "lapse_id": "lap-bad-sim",
                        "foil_id": "foil-bad-sim",
                        "target_symbol": "mod::sym",
                        "aspect_digest": "sha256:deadbeef",
                        "missed_by": ["guard-a"],
                        "sim": sim_val
                    }
                ]
            }
        })
        .to_string();
        assert!(
            parse_summonr_lapse_json(&bad_sim).is_err(),
            "sim={sim_val} inside ok:true envelope must fail closed"
        );
    }

    // Fail-closed: unsupported lapse format inside `{ "ok": true, "data": ... }`
    for bad_fmt in [serde_json::json!("summonr-lapse/2"), serde_json::json!(123)] {
        let bad_fmt_env = serde_json::json!({
            "ok": true,
            "data": {
                "format": bad_fmt,
                "lapses": []
            }
        })
        .to_string();
        assert!(
            parse_summonr_lapse_json(&bad_fmt_env).is_err(),
            "format={bad_fmt} inside ok:true envelope must fail closed"
        );
    }

    // Fail-closed: Threat 1 (`advisory_only: false`) inside `{ "ok": true, "data": ... }`
    let bad_petition_env = serde_json::json!({
        "ok": true,
        "data": {
            "schema_version": "petition-brief/1",
            "advisory_only": false,
            "scrubbed": true,
            "advisory_status": "unavailable",
            "layer0": {
                "petition_id": "pet-bad",
                "ritual": "r",
                "reagent": "g",
                "action": "a",
                "target_binding": "t",
                "payload_preview": "p",
                "redaction_count": 0
            },
            "layer1": null
        }
    })
    .to_string();
    assert_eq!(
        parse_petition_brief_json(&bad_petition_env),
        Err(PetitionParseError::AdvisoryOnlyRequired)
    );

    // Fail-closed: `earned > owner_hard_ceiling` inside `{ "ok": true, "data": ... }`
    let bad_actuarial_env = serde_json::json!({
        "ok": true,
        "data": {
            "format": "summonr-actuarial/1",
            "repute": 0.9,
            "stipend": {
                "earned": 250,
                "owner_hard_ceiling": 200
            }
        }
    })
    .to_string();
    assert!(parse_actuarial_json(&bad_actuarial_env).is_err());
}

#[test]
fn diogenes_r19_bounded_stdin_pipe_headless() {
    // 1. Direct unit check on `read_bounded_reader` boundary
    let exact = [b'a'; 16];
    assert_eq!(
        read_bounded_reader(&exact[..], "stdin", 16).expect("exact limit ok"),
        "aaaaaaaaaaaaaaaa"
    );
    let over = [b'a'; 17];
    let err = read_bounded_reader(&over[..], "stdin", 16).expect_err("over limit must fail closed");
    assert!(err.contains("exceeds maximum allowed size"), "err: {err}");

    // 2. Pipe `{ "ok": true, "data": ... }` via `-` stdin for all 4 `dom` subcommands
    let actuarial_payload = serde_json::json!({
        "ok": true,
        "data": {
            "format": "summonr-actuarial/1",
            "repute": 0.91,
            "stipend": {
                "earned": 80,
                "owner_hard_ceiling": 100
            },
            "reliability_bins": [],
            "forfeits": []
        }
    })
    .to_string();
    let out_act =
        run_headless_cli_with_stdin(&["dom", "actuarial", "-"], actuarial_payload.as_bytes());
    assert_eq!(
        out_act.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_act.stderr)
    );
    let act_dom: Value = serde_json::from_slice(&out_act.stdout).expect("valid actuarial dom json");
    assert_eq!(act_dom["format"], SCRY_ACTUARIAL_COCKPIT_FORMAT);

    let petition_payload = serde_json::json!({
        "ok": true,
        "data": {
            "schema_version": "petition-brief/1",
            "advisory_only": true,
            "scrubbed": true,
            "advisory_status": "unavailable",
            "layer0": {
                "petition_id": "pet-stdin-1",
                "ritual": "deploy",
                "reagent": "k8s",
                "action": "apply",
                "target_binding": "staging",
                "payload_preview": "kubectl apply",
                "redaction_count": 0
            },
            "layer1": null
        }
    })
    .to_string();
    let out_pet =
        run_headless_cli_with_stdin(&["dom", "petition", "-"], petition_payload.as_bytes());
    assert_eq!(
        out_pet.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_pet.stderr)
    );
    let pet_dom: Value = serde_json::from_slice(&out_pet.stdout).expect("valid petition dom json");
    assert_eq!(pet_dom["advisory_badge"], ADVISORY_ONLY_BADGE);

    let lapses_payload = serde_json::json!({
        "ok": true,
        "data": {
            "format": "summonr-lapses/1",
            "lapses": [
                {
                    "lapse_id": "lap-stdin-1",
                    "foil_id": "foil-stdin-1",
                    "target_symbol": "scry_core::lapse::build_lapse_overlay",
                    "aspect_digest": "sha256:0123456789abcdef",
                    "missed_by": ["guard-stdin"],
                    "sim": true
                }
            ]
        }
    })
    .to_string();
    let out_lap = run_headless_cli_with_stdin(&["dom", "lapses", "-"], lapses_payload.as_bytes());
    assert_eq!(
        out_lap.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_lap.stderr)
    );
    let lap_dom: Value = serde_json::from_slice(&out_lap.stdout).expect("valid lapses dom json");
    assert_eq!(lap_dom["format"], SCRY_LAPSE_OVERLAY_FORMAT);
    assert_eq!(lap_dom["rendered_count"], 1);

    let strain_payload = serde_json::json!({
        "ok": true,
        "data": {
            "format": "leyline-strain/1",
            "records": [
                {
                    "aspect_digest": "sha256:9999aaaa",
                    "module": "scry-core",
                    "strain": 0.44,
                    "trend": "rising"
                }
            ]
        }
    })
    .to_string();
    let out_fl =
        run_headless_cli_with_stdin(&["dom", "fault-lines", "-"], strain_payload.as_bytes());
    assert_eq!(
        out_fl.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_fl.stderr)
    );
    let fl_dom: Value = serde_json::from_slice(&out_fl.stdout).expect("valid fault-lines dom json");
    assert_eq!(fl_dom["format"], SCRY_FAULT_LINES_FORMAT);

    // 3. Fail-closed on `ok: false` and `sim: false` over stdin `-`
    let bad_ok_false = r#"{"ok":false,"data":{"format":"summonr-actuarial/1","repute":0.9,"stipend":{"earned":10,"owner_hard_ceiling":100}}}"#;
    let out_bad_ok =
        run_headless_cli_with_stdin(&["dom", "actuarial", "-"], bad_ok_false.as_bytes());
    assert_eq!(out_bad_ok.status.code(), Some(2));

    let bad_sim_false = r#"{"ok":true,"data":{"format":"summonr-lapses/1","lapses":[{"lapse_id":"l1","foil_id":"f1","target_symbol":"s","aspect_digest":"d","missed_by":["g"],"sim":false}]}}"#;
    let out_bad_sim =
        run_headless_cli_with_stdin(&["dom", "lapses", "-"], bad_sim_false.as_bytes());
    assert_eq!(out_bad_sim.status.code(), Some(2));

    // 4. Fail-closed on oversized stdin (`MAX_INPUT_BYTES + 1` bytes)
    let mut oversized = vec![b' '; (MAX_INPUT_BYTES as usize) + 1];
    oversized[0] = b'{';
    let last = oversized.len() - 1;
    oversized[last] = b'}';
    for subcmd in ["actuarial", "petition", "lapses", "fault-lines"] {
        let out_big = run_headless_cli_with_stdin(&["dom", subcmd, "-"], &oversized);
        assert_eq!(
            out_big.status.code(),
            Some(2),
            "expected `dom {subcmd} -` to fail closed on oversized stdin"
        );
        let stderr = String::from_utf8_lossy(&out_big.stderr);
        assert!(
            stderr.contains("exceeds maximum allowed size"),
            "expected size limit message for `dom {subcmd} -`, got: {stderr}"
        );
    }
}
