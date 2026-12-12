use scry_core::subjective::*;
#[test]
fn quantized() {
    assert_eq!(std::mem::size_of::<OpinionQ16>(), 8);
    let empty = OpinionQ16::new(0, 0, 65000).unwrap();
    assert_eq!(
        empty.project_credal(40000, 40000, 8000),
        K3PinState::EpistemicGap
    );
    for i in 0..=65534u16 {
        let o = OpinionQ16::new(i, (65534 - i) / 3, 30000).unwrap();
        for n in [1, 5, 20] {
            assert_eq!(fuse_wbf_batch(&vec![o; n]), o)
        }
        assert_eq!(fuse_wbf_batch(&[o, empty]), o);
        assert_eq!(fuse_cross_family_ccf(&[o, empty]), o);
        assert_eq!(o.discount(65535), o);
        let loose = o.project_credal(35000, 34000, 16000).rail();
        let strict = o.project_credal(40000, 44000, 9000).rail();
        assert!(strict.leq_knowledge(loose));
    }
}
#[test]
fn clash() {
    let a = OpinionQ16::new(65534, 0, 30000).unwrap();
    let b = OpinionQ16::new(0, 65534, 30000).unwrap();
    assert!(fuse_cross_family_ccf(&[a, b]).u > 65000);
    assert_eq!(
        fuse_wbf_batch(&[a, b]).project_credal(40000, 40000, 20000),
        K3PinState::ActiveConflict
    );
    assert!(OpinionQ16::new(65535, 1, 0).is_none());
}
