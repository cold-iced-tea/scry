pub mod color;
pub mod graph_math;
pub mod lean;
pub mod repo;
pub mod scene;
pub mod space;

pub use color::{edge_hex, keycap_patina_colors, oklch_to_hex, KeycapColors, PaletteHue};
pub use graph_math::{
    condensation_dag_depths, fiedler_vector, fixed_length_particle, holten_bundle_points,
};
pub use lean::{
    demo_euclid_ai_search, demo_euclid_human_proof, parse_lean_search_json, parse_lean_source,
};
pub use repo::{
    index_git_repo, layout_repo_atlas, layout_repo_fly, parse_git_numstat, CommitFrame, Coupling,
    ModuleKind, ModuleSnapshot, RepoAtlas, RepoFlyFrame, RepoFrame,
};
pub use scene::{
    diff_proofs, hit_scene, layout_proof, layout_proof_compare, Drawing, FoldMode, Font, Frame,
    Ink, Node, NodeKind, Outpost, ProofDiff, ProofStrand, Scene, SceneItem, Target, Tether,
};
pub use space::{
    project, project_fly, project_target, Camera, FlyCamera, OrbitCamera, Projected, LOOK_Y,
    PLAIN_Y,
};
