use scry_core::{
    hit_scene, index_git_repo, layout_repo_atlas, parse_git_numstat, Camera, RepoFrame, Target,
};
use std::path::Path;

#[test]
fn parses_git_numstat_tracks_growth_deletion_and_coupling() {
    let log = "\
COMMIT|aaa1111|1700000000|feat: initial core and desktop
100\t0\tcrates/summonr-core/src/lib.rs
200\t0\tdesktop/src/main.rs
COMMIT|bbb2222|1700000100|feat: add authority
50\t10\tcrates/summonr-core/src/lib.rs
80\t0\tcrates/summonr-authority/src/lib.rs
COMMIT|ccc3333|1700000200|feat: wire authority into core
20\t5\tcrates/summonr-core/src/lib.rs
15\t0\tcrates/summonr-authority/src/lib.rs
COMMIT|ddd4444|1700000300|chore: remove desktop
0\t200\tdesktop/src/main.rs
";
    let atlas = parse_git_numstat("summonr", ".", log);
    assert_eq!(atlas.frames.len(), 4);

    let last = atlas.frames.last().unwrap();
    let desktop = last.modules.iter().find(|m| m.name == "desktop").unwrap();
    assert_eq!(desktop.loc, 0);
    assert!(desktop.touched);
    assert_eq!(desktop.delta_in_commit, -200);

    // Core + authority were touched together in 2 commits -> coupling edge exists.
    assert!(!last.couplings.is_empty());

    let scene = layout_repo_atlas(
        &atlas,
        &Camera::default(),
        &RepoFrame {
            w: 1200.0,
            h: 800.0,
            t: 0.0,
            reduced_motion: true,
            commit_idx: 3,
            scan: None,
        },
    );
    let core_id = last
        .modules
        .iter()
        .find(|m| m.name == "crates/summonr-core")
        .unwrap()
        .id;
    let core_item = scene
        .items
        .iter()
        .find(|it| it.target == Some(Target::Node(core_id)))
        .expect("core module drawn");
    assert_eq!(
        hit_scene(&scene, core_item.centre[0], core_item.centre[1]),
        Some(Target::Node(core_id))
    );
}

#[test]
fn indexes_real_scry_repo_itself() {
    let atlas = index_git_repo(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(), 20)
        .expect("index scry repo");
    assert!(!atlas.frames.is_empty());
    assert!(atlas.frames.last().unwrap().total_loc > 0);
}
