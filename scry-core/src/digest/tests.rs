use super::*;
use crate::repo::parse_git_numstat;

#[test]
fn bb_r10_0003_focused_co_change_ghosts_filter_extinct_and_sort_deterministically() {
    // 1. Co-commit crates/a with crates/extinct 3 times, then delete crates/extinct (loc == 0).
    // 2. Also co-commit crates/a with 7 live peers (p1..p7) with varied weights and ties so
    //    we verify both `loc > 0` filtering AND `co_commits DESC, peer ASC` before `.take(6)`.
    let mut raw = String::new();
    // Initial creation of crates/a, crates/extinct, and 7 live peers (p1..p7)
    raw.push_str(
        "\
COMMIT|c001|1700000001|init
100\t0\tcrates/a/src/lib.rs
100\t0\tcrates/extinct/src/lib.rs
50\t0\tcrates/p1/src/lib.rs
50\t0\tcrates/p2/src/lib.rs
50\t0\tcrates/p3/src/lib.rs
50\t0\tcrates/p4/src/lib.rs
50\t0\tcrates/p5/src/lib.rs
50\t0\tcrates/p6/src/lib.rs
50\t0\tcrates/p7/src/lib.rs
",
    );
    // 3 more co-commits between crates/a and crates/extinct (weight 4 total)
    for i in 2..=4 {
        raw.push_str(&format!(
                "COMMIT|c00{i}|170000000{i}|extinct_co\n5\t0\tcrates/a/src/lib.rs\n5\t0\tcrates/extinct/src/lib.rs\n"
            ));
    }
    // Delete crates/extinct completely (net loc == 0, extinct)
    raw.push_str("COMMIT|c005|1700000005|delete_extinct\n0\t115\tcrates/extinct/src/lib.rs\n");

    // Give crates/p7 weight 6 (highest), crates/p6 weight 5, crates/p5 weight 4,
    // crates/p4 & crates/p3 tied at weight 3, crates/p2 weight 2, crates/p1 weight 1 (dropped by take(6)).
    let extra_commits: [(&str, usize); 6] = [
        ("crates/p7/src/lib.rs", 5),
        ("crates/p6/src/lib.rs", 4),
        ("crates/p5/src/lib.rs", 3),
        ("crates/p4/src/lib.rs", 2),
        ("crates/p3/src/lib.rs", 2),
        ("crates/p2/src/lib.rs", 1),
    ];
    let mut seq = 10_usize;
    for (file, n) in extra_commits {
        for _ in 0..n {
            seq += 1;
            raw.push_str(&format!(
                "COMMIT|c{seq:03}|1700000{seq:03}|co\n1\t0\tcrates/a/src/lib.rs\n1\t0\t{file}\n"
            ));
        }
    }

    let atlas = parse_git_numstat("bb_r10_0003", ".", &raw);
    let digest = digest_repo_focused_json(&atlas, Some("crates/a"));

    let extinct = digest["extinct_lots"]
        .as_array()
        .expect("extinct_lots array");
    assert!(
        extinct.iter().any(|v| v.as_str() == Some("crates/extinct")),
        "crates/extinct must be in extinct_lots"
    );

    let ghosts = digest["focused"]["co_change_ghosts"]
        .as_array()
        .expect("focused.co_change_ghosts array");
    assert_eq!(ghosts.len(), 6, "must keep top 6 live couplings");
    assert!(
        ghosts
            .iter()
            .all(|g| g["peer"].as_str() != Some("crates/extinct")),
        "extinct module must never leak into focused.co_change_ghosts: {ghosts:?}"
    );

    let pairs: Vec<(&str, u64)> = ghosts
        .iter()
        .map(|g| {
            (
                g["peer"].as_str().unwrap(),
                g["co_commits"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("crates/p7", 6),
            ("crates/p6", 5),
            ("crates/p5", 4),
            ("crates/p3", 3),
            ("crates/p4", 3),
            ("crates/p2", 2),
        ],
        "focused.co_change_ghosts must be sorted by co_commits DESC, peer ASC before take(6)"
    );
}
