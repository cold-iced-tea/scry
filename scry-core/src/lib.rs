pub mod boundary;
pub mod chassis;
pub mod color;
pub mod digest;
pub mod federated;
pub mod flight_recorder;
pub mod graph_math;
pub mod house;
pub mod lean;
pub mod lean_search;
pub mod leyline_claims;
pub mod persistence;
pub mod petition;
pub mod phase;
pub mod poison_pill;
pub mod raft;
pub mod repo;
pub mod scene;
pub mod siege;
pub mod space;
pub mod taint;
pub mod telemetry;
pub mod voronoi;
pub mod wards;
pub mod watch;

pub use boundary::{layout_rail_temporally_stable, segments_intersect, BoundaryState, RailLabel, RailSide};
pub use chassis::{build_meta_chassis, classify_stratum, ControlStratum, EpochBay};
pub use color::{edge_hex, keycap_patina_colors, oklch_to_hex, KeycapColors, PaletteHue};
pub use digest::{
    digest_check_diff_json, digest_check_diff_pretty, digest_check_diff_with_options_json,
    digest_check_diff_with_options_pretty, digest_petition_brief_json,
    digest_petition_brief_pretty, digest_repo_file_json, digest_repo_file_pretty,
    digest_repo_focused_json, digest_repo_json, digest_repo_pretty, digest_trace_json,
    digest_trace_pretty, digest_trace_with_baseline_json, CheckDiffOptions,
};
pub use federated::{
    normalize_canonical_path, normalize_repo_key, FederatedAtlas, NyxAgentLock, TerritoryCollision,
};
pub use flight_recorder::{
    compare_rcore_traces, compute_revisit_orbital_rings, FlightRecorderReport, QueryFrontierEvent,
    RCoreComparison, RevisitOrbitalRing, MAX_ORBITAL_RINGS,
};
pub use leyline_claims::{
    ingest_leyline_claims_json, log_zoom_lod, project_claims_onto_voronoi, LeylineClaim,
    LeylineClaimStatus, VoronoiClaimOverlay, VoronoiClaimProjection,
};
pub use petition::{
    parse_petition_brief_json, render_petition_card_dom, render_petition_card_text, AdvisoryBullet,
    AdvisoryStatus, AuthorityDecision, PetitionBlastRadius, PetitionBrief, PetitionClaimRef,
    PetitionCockpitState, PetitionLayer0, PetitionLayer1, PetitionParseError, ADVISORY_ONLY_BADGE,
    MAX_PLAIN_PRIMER_CHARS, PETITION_BRIEF_SCHEMA_VERSION, UNVERIFIED_BADGE,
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
    compute_repo_blast_radius, index_git_repo, layout_repo_atlas, layout_repo_fly,
    layout_repo_vitrification, parse_git_numstat, CommitFrame, Coupling, ModuleKind,
    ModuleSnapshot, RepoAtlas, RepoBlastReport, RepoFlyFrame, RepoFrame,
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
pub use watch::{strand_to_ndjson_events, InterruptEvent, LiveWatcher, WatchConfig};
