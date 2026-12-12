use scry_core::{polarity::*, rails::*, *};
#[test]
fn conservative() {
    let states = [
        TRUE,
        FALSE,
        GAP,
        CONFLICT,
        BLOCKER_EXPIRED_LATCHED,
        !BLOCKER_EXPIRED_LATCHED,
    ];
    for a in states {
        for b in states {
            let (x, y) = a.project_k3();
            let (u, v) = b.project_k3();
            assert_eq!(a.and(b).project_k3(), (x & u, y | v));
            assert_eq!(a.or(b).project_k3(), (x | u, y & v));
            assert_eq!((!a).project_k3(), (y, x));
            for c in [a.and(b), a.or(b), a.fuse_peers(b)] {
                assert_eq!(c.yes & c.no | c.conflict & (c.yes | c.no), 0);
            }
        }
    }
    assert_eq!(GAP.or(CONFLICT).conflict, !0);
    assert_eq!(TRUE.fuse_peers(FALSE).fuse_peers(TRUE).conflict, !0);
}
#[test]
fn powersets() {
    for i in 1..8 {
        for j in 1..8 {
            for k in 1..8 {
                let [a, b, c] = [i, j, k].map(PackedRail64::possibilities);
                assert_eq!(a.and(b), b.and(a));
                assert_eq!(a.or(b), b.or(a));
                assert_eq!(a.and(b).and(c), a.and(b.and(c)));
                assert_eq!(a.or(b).or(c), a.or(b.or(c)));
            }
        }
    }
    assert_eq!(FALSE.and(PackedRail64::possibilities(7)), FALSE)
}
#[test]
fn drivers() {
    use Drive::*;
    let all = [
        HighZ,
        Weak(true),
        Weak(false),
        Forcing(true),
        Forcing(false),
        MandatoryUninit,
    ];
    for a in all {
        for b in all {
            assert_eq!(resolve(&[a, b]), resolve(&[b, a]));
            assert_eq!(resolve(&[a, b, MandatoryUninit]), GAP);
        }
    }
    assert_eq!(resolve(&[Weak(true), Forcing(false)]), FALSE);
    assert_eq!(resolve(&[Weak(true), Weak(false)]), CONFLICT);
    assert_eq!(resolve(&[Forcing(true), Forcing(false)]), CONFLICT);
}
#[test]
fn freeze() {
    for latch in [true, false] {
        let p=parse_scry_trace_json("freeze",&serde_json::json!({"format":"scry-trace/1","nodes":[{"id":"freeze","tethers":["lease"]},{"id":"write"}],"links":[{"from":"freeze","to":"write","style":"opposes"}],"outposts":[{"id":"lease","non_resurrecting":latch}]}).to_string()).unwrap();
        let flags = expiry_hazards(&p, 1);
        assert!(flags.contains(&(Target::Outpost(0), latch)));
        assert_eq!(
            diagnose(&p)
                .resurrection_hazards
                .iter()
                .any(|(t, _)| *t == Target::Outpost(0)),
            !latch
        );
    }
}
