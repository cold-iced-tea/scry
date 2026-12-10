pub mod lean;
pub mod scene;
pub mod space;

pub use lean::{
    demo_euclid_ai_search, demo_euclid_human_proof, parse_lean_search_json, parse_lean_source,
};
pub use scene::{
    diff_proofs, hit_scene, layout_proof, layout_proof_compare, Drawing, FoldMode, Font, Frame,
    Ink, Node, NodeKind, Outpost, ProofDiff, ProofStrand, Scene, SceneItem, Target, Tether,
};
pub use space::{project, Camera, Projected, LOOK_Y, PLAIN_Y};
