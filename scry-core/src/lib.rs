pub mod actuarial;
pub mod boundary;
pub mod chassis;
pub mod cloister;
pub mod color;
pub mod digest;
pub mod divination;
pub mod egraph;
pub mod fault_lines;
pub mod federated;
pub mod flight_recorder;
pub mod graph_math;
pub mod house;
pub mod lapse;
pub mod lean;
pub mod lean_search;
pub mod leyline_claims;
pub mod mdl;
pub mod persistence;
pub mod petition;
pub mod phase;
pub mod poison_pill;
pub mod raft;
pub mod repo;
pub(crate) mod safe_fs;
pub mod scene;
pub mod siege;
pub mod space;
pub mod taint;
pub mod telemetry;
pub mod voronoi;
pub mod wards;
pub mod watch;
pub mod watch_server;

pub use actuarial::{
    digest_actuarial_json, digest_actuarial_pretty, parse_actuarial_json,
    render_actuarial_cockpit_dom, render_actuarial_cockpit_text, validate_unit_interval_f64,
    ActuarialSnapshot, ForfeitEvent, ReliabilityBin, StipendHeadroom, MAX_FORFEIT_EVENTS,
    MAX_RELIABILITY_BINS, SCRY_ACTUARIAL_COCKPIT_FORMAT, SUMMONR_ACTUARIAL_FORMAT,
};
pub use boundary::{layout_rail_temporally_stable, segments_intersect, BoundaryState, RailLabel, RailSide};
pub use chassis::{build_meta_chassis, classify_stratum, ControlStratum, EpochBay};
pub use cloister::{
    evaluate_vows_on_atlas, evaluate_vows_on_graph, find_cloisters_crossed,
    find_policy_files_touched, load_wards_file, normalize_repo_rel_path, parse_wards_toml,
    path_matches_cloister_pattern, pierce_ward_with_wards, read_bounded_reader,
    read_bounded_regular_file, resolve_wards_path, CloisterCrossing, CloisterSpec, CloisterTier,
    ResolvedWardsPath, VowEvaluation, VowSpec, VowsReport, WardsConfig, DEFAULT_WARDS_FILENAME,
    MAX_INPUT_BYTES, SCRY_VOWS_FORMAT,
};
pub use color::{edge_hex, keycap_patina_colors, oklch_to_hex, KeycapColors, PaletteHue};
pub use digest::{
    check_diff_repo_with_options_pretty, check_diff_repo_with_wards_pretty,
    digest_check_diff_json, digest_check_diff_pretty, digest_check_diff_with_options_json,
    digest_check_diff_with_options_pretty, digest_check_diff_with_wards_json,
    digest_check_diff_with_wards_pretty, digest_petition_brief_json,
    digest_petition_brief_pretty, digest_repo_file_json, digest_repo_file_pretty,
    digest_repo_focused_json, digest_repo_json, digest_repo_pretty, digest_trace_json,
    digest_trace_pretty, digest_trace_with_baseline_json,
    scan_cargo_toml_non_dev_test_support_leaks,
    scan_cargo_toml_non_dev_test_support_leaks_checked, validate_git_base_ref, CheckDiffOptions,
};
pub use divination::{
    fathom_dependency_graph, fathom_federated_atlas, fathom_repo_atlas, pierce_dependency_graph,
    pierce_repo_atlas, pierce_traces, DivinationVerdict, FathomConfig, FathomDirection,
    FathomFrontierEntry, FathomReport, PierceConfig, PierceReport, Threshold, ThresholdKind,
    DEFAULT_FATHOM_MAX_DEPTH, DEFAULT_FATHOM_MAX_NODES, DEFAULT_PIERCE_MAX_DEPTH,
    DEFAULT_PIERCE_MAX_NODES, MAX_ALLOWED_DEPTH, MAX_ALLOWED_NODES, SCRY_FATHOM_FORMAT,
    SCRY_PIERCE_FORMAT,
};
pub use egraph::{
    apert_atom, cloister_admission_term, crosses_cloister_atom, prove_equivalent, prove_refinement,
    vow_clear_atom, ward_admission_term, EClassId, EGraph, EquivalenceProof, RefinementProof,
    SaturationLimits, SaturationReport, SaturationStatus, VowNode, VowTerm,
    MAX_SEMANTIC_ATOMS_CEILING, MAX_TERM_DEPTH,
};
pub use fault_lines::{
    append_fault_lines_to_orbit_scene, append_fault_lines_to_scene, aspect_key,
    build_fault_line_overlay, digest_fault_lines_json, digest_fault_lines_pretty,
    parse_leyline_strain_json, validate_strain_score, AspectKey, FaultLine, FaultLineOverlay,
    SeverityKind, StrainRecord, StrainTrend, TremorSummary, AMBER_FAULT_HEX, GLAMOUR_BROKEN_HEX,
    LEYLINE_STRAIN_FORMAT, MAX_ASPECT_DECODE_BYTES, MAX_FAULT_LINES, SCRY_FAULT_LINES_FORMAT,
};
pub use federated::{
    normalize_canonical_path, normalize_repo_key, FederatedAtlas, NyxAgentLock, TerritoryCollision,
};
pub use flight_recorder::{
    compare_rcore_traces, compute_revisit_orbital_rings, FlightRecorderReport, QueryFrontierEvent,
    RCoreComparison, RevisitOrbitalRing, MAX_ORBITAL_RINGS, MAX_TRACKED_SYMBOLS,
};
pub use mdl::{
    evaluate_vitrification, exception_bits, log2_binom, raw_data_bits, rissanen_int_bits,
    MdlConfig, MdlVerdict, OverfitReason, RuleSpec, VitrificationEvidence,
};
pub use leyline_claims::{
    ingest_leyline_claims_json, log_zoom_lod, project_claims_onto_voronoi, LeylineClaim,
    LeylineClaimStatus, VoronoiClaimOverlay, VoronoiClaimProjection,
};
pub use petition::{
    is_valid_crypto_digest, parse_petition_brief_json, render_petition_card_dom,
    render_petition_card_text, validate_tally_value, AdvisoryBullet, AdvisoryStatus,
    AuthorityDecision, EpistemicStatus, InquestReceipt, InquestTribunal, PetitionBlastRadius,
    PetitionBrief, PetitionClaimRef, PetitionCockpitState, PetitionLayer0, PetitionLayer1,
    PetitionParseError, TallyEvidence, TallyKind, WritPrecedent, WritRuling, ADVISORY_ONLY_BADGE,
    ALLOWED_INQUEST_TOOLS, HEARSAY_BADGE, MAX_PLAIN_PRIMER_CHARS, PETITION_BRIEF_SCHEMA_VERSION,
    TALLY_BADGE, UNVERIFIED_BADGE,
};
pub use poison_pill::{
    simulate_repo_poison_pill, stress_test_trace_claims, IndexedDependencyGraph, MutationKind,
    PoisonPillReport, TraceSporeReport,
};
pub use taint::{
    append_taint_ribbons_to_scene, project_taint_ribbons, TaintHop, TaintOverlay, TaintPath,
    TaintRibbon, TaintStageKind, MAX_TAINT_RIBBONS,
};
pub use telemetry::{
    build_horizon_telemetry_strip, compute_sbfl_scores, ochiai_score, tarantula_score,
    HorizonRailCell, HorizonTelemetryStrip, NodeSpectrum, SbflMetric, SbflScore,
    HORIZON_RAIL_HEIGHT_PX,
};
pub use house::{
    parse_rust_house, seed_house_sites, Hallway, HallwayKind, HouseBlueprint, HouseRoom, RoomKind,
    SplitSeam,
};
pub use lapse::{
    append_lapses_to_orbit_scene, append_lapses_to_scene, build_lapse_overlay, digest_lapses_json,
    digest_lapses_pretty, parse_summonr_lapse_json, LapseOverlay, LapsePocket, LapseRecord,
    LapseVisualKind, LAPSE_DEAD_ZONE_HEX, MAX_LAPSE_POCKETS, SCRY_LAPSE_OVERLAY_FORMAT,
    SUMMONR_LAPSES_FORMAT, SUMMONR_LAPSE_FORMAT,
};
pub use persistence::{compute_beta1_persistence, PersistenceLoop};
pub use phase::{
    compute_phase_field, demo_constellation_ensemble, load_ensemble_dir, PhaseCell, PhaseField,
    RunOutcome,
};
pub use voronoi::{
    clip_power_cell, hilbert_uv, path_uid, polygon_area_centroid, seed_sites_hilbert,
    solve_voronoi_level, PowerSite, VoronoiCell,
};
pub use graph_math::{
    condensation_dag_depths, fiedler_vector, fixed_length_particle, holten_bundle_points,
    spectral_v2_v3,
};
pub use lean::{
    demo_euclid_ai_search, demo_euclid_human_proof, parse_lean_search_json, parse_lean_source,
    parse_scry_trace_json,
};
pub use lean_search::{
    adapt_lean_and_or_to_scry_trace, demo_erdos_szekeres_lean_and_or_json, generate_erdos_ensemble,
    generate_erdos_szekeres_human_baseline, generate_erdos_szekeres_search, normalize_lean_goal,
    parse_lean_and_or_json,
};
pub use raft::{generate_raft_ensemble, generate_raft_jitter_baseline, generate_raft_livelock};
pub use repo::{
    compute_repo_blast_radius, discover_cargo_deps, index_git_repo, index_git_repo_deps_only,
    index_git_repo_headless, layout_repo_atlas, layout_repo_fly, layout_repo_vitrification,
    parse_git_name_status_headless, parse_git_numstat, CommitFrame, Coupling, HeadlessIndexMode,
    ModuleKind, ModuleSnapshot, RepoAtlas, RepoBlastReport, RepoFlyFrame, RepoFrame,
};
pub use scene::{
    diff_proofs, hit_scene, layout_proof, layout_proof_compare, layout_proof_with_clay,
    CounterfactualEffect, CounterfactualReport, CounterfactualState, Drawing, FoldMode, Font,
    Frame, Ink, Link, LinkStyle, Node, NodeKind, Outpost, ProofDiff, ProofStrand, Scene,
    SceneItem, SpineClay, Target, Tether,
};
pub use siege::{
    generate_siege_active, generate_siege_baseline, generate_siege_ensemble, SiegeConfig,
};
pub use space::{
    project, project_fly, project_poly_target, project_target, Camera, FlyCamera, OrbitCamera,
    Projected, LOOK_Y, PLAIN_Y,
};
pub use watch::{
    strand_to_ndjson_events, InterruptEvent, LiveWatcher, WatchConfig, MAX_WATCH_BETA1_NODES,
    MAX_WATCH_LINE_BYTES, MAX_WATCH_LINKS, MAX_WATCH_NODES, MAX_WATCH_OUTPOSTS,
};
pub use watch_server::run_watch_cli;

/// Unwrap an optional `summonr` JSON CLI envelope `{ "ok": true, "data": { ... } }`.
///
/// Whenever the top-level JSON object contains `"ok"`, fails closed unless `"ok"` is strictly
/// `Value::Bool(true)` — even if `"format"` or `"schema_version"` is also present alongside it.
/// When `"ok": true` is present without top-level `"format"` or `"schema_version"`, unwraps
/// `"data"` (failing closed if `"data"` is missing or not a JSON object).
pub(crate) fn unwrap_summonr_envelope(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Result<&serde_json::Map<String, serde_json::Value>, String> {
    if let Some(ok_val) = root.get("ok") {
        match ok_val {
            serde_json::Value::Bool(true) => {}
            serde_json::Value::Bool(false) => {
                return Err(
                    "summonr envelope reported `ok: false` (refusing failed payload)".to_string(),
                );
            }
            other => {
                return Err(format!(
                    "summonr envelope `ok` must be boolean `true`, got `{other}`"
                ));
            }
        }
        if !root.contains_key("format") && !root.contains_key("schema_version") {
            return match root.get("data") {
                Some(serde_json::Value::Object(inner)) => Ok(inner),
                Some(other) => Err(format!(
                    "summonr envelope `data` must be a JSON object, got `{other}`"
                )),
                None => Err("summonr envelope missing required `data` object".to_string()),
            };
        }
    }
    Ok(root)
}

/// Returns true for Unicode invisible / zero-width / BiDi override / line-paragraph separator /
/// soft-hyphen / Arabic Letter Mark / Combining Grapheme Joiner / Hangul & Braille fillers /
/// Variation Selectors / Unicode Tag format characters (aligned across marain, leyline, scry).
pub(crate) fn is_invisible_or_bidi_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x180B..=0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x2800
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

/// Fail-closed validation for single-line identifier/label/ward/tool strings:
/// rejects C0/C1 control characters (`\x00..=\x1F`, `\x7F..=\x9F`, including ANSI ESC and CR/LF)
/// and Unicode invisible / BiDi override / line-paragraph separator / CGJ / Hangul & Braille
/// fillers / Variation Selectors / Tag format characters (`U+00AD`, `U+034F`, `U+061C`,
/// `U+115F..=U+1160`, `U+180B..=U+180E`, `U+200B..=U+200F`, `U+2028..=U+202E`, `U+2060..=U+206F`,
/// `U+2800`, `U+3164`, `U+FE00..=U+FE0F`, `U+FEFF`, `U+FFA0`, `U+FFF9..=U+FFFB`,
/// `U+E0000..=U+E007F`, `U+E0100..=U+E01EF`).
pub(crate) fn validate_safe_label(s: &str, context: &str) -> Result<(), String> {
    if let Some(bad) = s
        .chars()
        .find(|&c| c.is_control() || is_invisible_or_bidi_char(c))
    {
        return Err(format!(
            "{context} contains disallowed control/BiDi character U+{:04X}",
            bad as u32
        ));
    }
    Ok(())
}

const MAX_CSI_BODY_CHARS: usize = 128;
const MAX_ST_STRING_CHARS: usize = 4096;
const MAX_NF_INTERMEDIATE_CHARS: usize = 4;

fn consume_csi_body(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let mut probe = chars.clone();
    let mut consumed = 0usize;
    // ECMA-48 CSI grammar: parameter bytes (0x30..=0x3F)*, then intermediate bytes (0x20..=0x2F)*,
    // then a required final byte (0x40..=0x7E). Never advance on unterminated or malformed bodies.
    while let Some(&c) = probe.peek() {
        let cp = c as u32;
        if (0x30..=0x3F).contains(&cp) {
            probe.next();
            consumed += 1;
            if consumed > MAX_CSI_BODY_CHARS {
                return;
            }
        } else {
            break;
        }
    }
    while let Some(&c) = probe.peek() {
        let cp = c as u32;
        if (0x20..=0x2F).contains(&cp) {
            probe.next();
            consumed += 1;
            if consumed > MAX_CSI_BODY_CHARS {
                return;
            }
        } else {
            break;
        }
    }
    if let Some(&c) = probe.peek() {
        let cp = c as u32;
        if (0x40..=0x7E).contains(&cp) {
            probe.next();
            *chars = probe;
        }
    }
}

fn consume_st_terminated(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    let mut probe = chars.clone();
    let mut scanned = 0usize;
    while let Some(c) = probe.next() {
        if (allow_bel && c == '\x07') || c == '\u{009C}' {
            *chars = probe;
            return;
        }
        if c == '\x1b' {
            if probe.peek() == Some(&'\\') {
                probe.next();
                *chars = probe;
            }
            return;
        }
        if c == '\x18' || c == '\x1A' {
            return;
        }
        scanned += 1;
        if scanned >= MAX_ST_STRING_CHARS {
            return;
        }
    }
}

fn consume_nf_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let mut probe = chars.clone();
    let mut intermediates = 0usize;
    while let Some(&ic) = probe.peek() {
        if (0x20..=0x2F).contains(&(ic as u32)) {
            probe.next();
            intermediates += 1;
            if intermediates > MAX_NF_INTERMEDIATE_CHARS {
                return;
            }
        } else {
            if (0x30..=0x7E).contains(&(ic as u32)) {
                probe.next();
                *chars = probe;
            }
            return;
        }
    }
}

/// Sanitize rendered free-text / display strings by stripping:
/// - 7-bit ANSI CSI (`ESC [ ... final`), 8-bit C1 CSI (`U+009B ... final`),
/// - 7-bit/8-bit OSC (`ESC ] ... BEL/ST`, `U+009D ... BEL/ST`, e.g. OSC-8 hyperlinks),
/// - 7-bit/8-bit DCS/SOS/PM/APC escape sequences (`ESC P/X/^/_ ... ST`, `U+0090/98/9E/9F ... ST`),
/// - other 2-byte/intermediate ESC sequences,
/// - remaining C0/C1 control characters (mapping `\n`, `\r`, `\t`, `\x0B`, `\x0C`, `U+0085`, `U+2028`, `U+2029` to `' '`),
/// - all canonical Unicode invisible / BiDi override / filler / Variation Selector / Tag characters.
///
/// Unterminated or malformed escape sequences strip only their introducer so untrusted input
/// cannot erase subsequent Layer-0 text.
pub fn sanitize_display_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    consume_csi_body(&mut chars);
                }
                Some(']') => {
                    chars.next();
                    consume_st_terminated(&mut chars, true);
                }
                Some('P' | 'X' | '^' | '_') => {
                    chars.next();
                    consume_st_terminated(&mut chars, false);
                }
                Some(nxt) if (0x20..=0x2F).contains(&(nxt as u32)) => {
                    consume_nf_escape(&mut chars);
                }
                Some(nxt) if (0x30..=0x7E).contains(&(nxt as u32)) => {
                    chars.next();
                }
                _ => {}
            },
            '\u{009B}' => consume_csi_body(&mut chars),
            '\u{009D}' => consume_st_terminated(&mut chars, true),
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                consume_st_terminated(&mut chars, false);
            }
            '\n' | '\r' | '\t' | '\x0B' | '\x0C' | '\u{0085}' | '\u{2028}' | '\u{2029}' => {
                out.push(' ')
            }
            ch if ch.is_control() || is_invisible_or_bidi_char(ch) => {}
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{is_invisible_or_bidi_char, validate_safe_label};

    #[test]
    fn invisible_char_alignment_rejects_hangul_cgj_variation_selectors_and_braille_blank() {
        let disallowed: &[(char, &str)] = &[
            ('\u{3164}', "Hangul Filler U+3164"),
            ('\u{034F}', "Combining Grapheme Joiner U+034F"),
            ('\u{FE00}', "Variation Selector-1 U+FE00"),
            ('\u{FE0F}', "Variation Selector-16 U+FE0F"),
            ('\u{2800}', "Braille Pattern Blank U+2800"),
        ];
        for &(ch, label) in disallowed {
            assert!(
                is_invisible_or_bidi_char(ch),
                "{label} must be flagged by is_invisible_or_bidi_char"
            );
            let sample = format!("safe{ch}label");
            let err = validate_safe_label(&sample, "test_label")
                .expect_err(&format!("{label} must be rejected by validate_safe_label"));
            assert!(
                err.contains(&format!("U+{:04X}", ch as u32)),
                "error should report offending codepoint for {label}: {err}"
            );
        }
        // Full U+FE00..=U+FE0F range must be rejected.
        for cp in 0xFE00u32..=0xFE0Fu32 {
            let ch = char::from_u32(cp).unwrap();
            assert!(is_invisible_or_bidi_char(ch));
            assert!(validate_safe_label(&ch.to_string(), "vs").is_err());
        }
        // Normal ASCII/UTF-8 labels remain valid.
        assert!(validate_safe_label("scry-core/src/lib.rs", "path").is_ok());
    }
}
