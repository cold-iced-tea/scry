use marain::{encode_aspect_compact, encode_aspect_compact_v1, AspectDigest};
use scry_core::fault_lines::{
    aspect_key, build_fault_line_overlay, digest_fault_lines_json, AspectKey, SeverityKind,
    StrainRecord, StrainTrend, TremorSummary, MAX_ASPECT_DECODE_BYTES, MAX_FAULT_LINES,
};
use serde_json::json;
use std::cmp::Ordering;
use std::collections::HashSet;

fn make_record(
    aspect_digest: String,
    module: &str,
    strain: f64,
    trend: StrainTrend,
    severity: SeverityKind,
    tremors: Vec<TremorSummary>,
) -> StrainRecord {
    StrainRecord {
        aspect_digest,
        module: module.to_string(),
        file: Some(format!("{module}/lib.rs")),
        symbol: Some(format!("{module}::check")),
        strain,
        trend,
        severity,
        tremors,
    }
}

/// T1 (false match): two different surfaces must never decode to equal keys
/// (full value equality on all fields of `AspectDigest`: sigils, taint, motifs, truncated).
#[test]
fn t1_false_match_distinct_aspect_digests_stay_distinct() {
    let sigil_sets: &[&[&str]] = &[
        &[],
        &["fn:verify"],
        &["fn:login"],
        &["fn:verify", "fn:login"],
        &["fn:login", "fn:verify"],
    ];
    let taint_sets: &[&[&str]] = &[&[], &["source"], &["sink"], &["source", "guard"]];
    let motif_sets: &[&[&str]] = &[&[], &["a1b2c3d4"], &["deadbeef"]];
    let trunc_vals = [false, true];

    let mut encoded: Vec<(AspectDigest, String, String)> = Vec::new();
    for sigils in sigil_sets {
        for taint in taint_sets {
            for motifs in motif_sets {
                for &truncated in &trunc_vals {
                    let digest = AspectDigest {
                        sigils: sigils.iter().map(|s| (*s).to_string()).collect(),
                        taint: taint.iter().map(|s| (*s).to_string()).collect(),
                        motifs: motifs.iter().map(|s| (*s).to_string()).collect(),
                        truncated,
                    };
                    if let (Ok(v03), Ok(v1)) = (
                        encode_aspect_compact(&digest),
                        encode_aspect_compact_v1(&digest),
                    ) {
                        encoded.push((digest, v03, v1));
                    }
                }
            }
        }
    }

    assert!(
        encoded.len() >= 40,
        "property sweep must cover many distinct AspectDigests, got {}",
        encoded.len()
    );

    let mut key_set = HashSet::new();
    for (digest, v03, v1) in &encoded {
        let k03 = aspect_key(v03);
        let kv1 = aspect_key(v1);
        assert_eq!(k03, AspectKey::Decoded(digest.clone()));
        assert_eq!(k03, kv1, "same surface in v0.3 and Marain-1 must match");
        assert!(
            key_set.insert(k03),
            "distinct AspectDigest collided in HashSet: {digest:?}"
        );
    }

    for (i, (_, vi_03, vi_v1)) in encoded.iter().enumerate() {
        let ki_03 = aspect_key(vi_03);
        let ki_v1 = aspect_key(vi_v1);
        for (j, (_, vj_03, vj_v1)) in encoded.iter().enumerate().skip(i + 1) {
            let kj_03 = aspect_key(vj_03);
            let kj_v1 = aspect_key(vj_v1);
            assert_ne!(ki_03, kj_03, "distinct digests {i} and {j} matched (v0.3)");
            assert_ne!(ki_v1, kj_v1, "distinct digests {i} and {j} matched (v1)");
            assert_ne!(ki_03, kj_v1, "distinct digests {i} and {j} matched (cross)");
            assert_ne!(
                ki_03.cmp(&kj_03),
                Ordering::Equal,
                "distinct digests {i} and {j} ordered equal"
            );
        }
    }

    // Verify each single-field perturbation produces a separate fault line in overlay.
    let base = AspectDigest {
        sigils: vec!["fn:verify".into()],
        taint: vec!["source".into()],
        motifs: vec!["a1b2c3d4".into()],
        truncated: false,
    };
    let diff_sigils = AspectDigest {
        sigils: vec!["fn:login".into()],
        ..base.clone()
    };
    let diff_taint = AspectDigest {
        taint: vec!["sink".into()],
        ..base.clone()
    };
    let diff_motifs = AspectDigest {
        motifs: vec!["deadbeef".into()],
        ..base.clone()
    };
    let diff_truncated = AspectDigest {
        truncated: true,
        ..base.clone()
    };

    let records = vec![
        make_record(
            encode_aspect_compact(&base).unwrap(),
            "auth",
            0.5,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            encode_aspect_compact_v1(&diff_sigils).unwrap(),
            "auth",
            0.5,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            encode_aspect_compact_v1(&diff_taint).unwrap(),
            "auth",
            0.5,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            encode_aspect_compact_v1(&diff_motifs).unwrap(),
            "auth",
            0.5,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            encode_aspect_compact_v1(&diff_truncated).unwrap(),
            "auth",
            0.5,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
    ];

    let overlay = build_fault_line_overlay(&records, None, MAX_FAULT_LINES);
    assert_eq!(
        overlay.fault_lines.len(),
        5,
        "each single-field AspectDigest difference must remain its own fault line"
    );
}

/// T2 (decoder failure turns into a match): malformed strings fall back to trimmed raw keys,
/// never match a decoded key, and never match other distinct malformed strings.
#[test]
fn t2_decoder_failure_falls_back_to_raw_never_matches_decoded() {
    let valid_digest = AspectDigest {
        sigils: vec!["fn:verify".into()],
        taint: vec!["source".into()],
        motifs: vec!["deadbeef".into()],
        truncated: false,
    };
    let valid_v03 = encode_aspect_compact(&valid_digest).unwrap();
    let valid_v1 = encode_aspect_compact_v1(&valid_digest).unwrap();
    let decoded_key = aspect_key(&valid_v03);
    assert_eq!(decoded_key, aspect_key(&valid_v1));
    assert!(matches!(decoded_key, AspectKey::Decoded(_)));

    let malformed_inputs = [
        "",
        "not-an-aspect",
        "sha256:0123456789abcdef",
        "@aspect",
        "@aspect sigils=fn:verify unknown_field=1",
        "@aspect [fn:verify] [source] [deadbeef] trailing_junk",
        "@aspect [fn:verify]\n@aspect [fn:other]",
        "@strain subj=auth",
    ];

    let mut raw_keys = Vec::new();
    for bad in malformed_inputs {
        let k = aspect_key(bad);
        assert_eq!(
            k,
            AspectKey::Raw(bad.trim().to_string()),
            "malformed input must fall back to Raw(trimmed): {bad:?}"
        );
        assert_ne!(
            k, decoded_key,
            "malformed input must never match a Decoded key: {bad:?}"
        );
        raw_keys.push(k);
    }

    for i in 0..raw_keys.len() {
        for j in (i + 1)..raw_keys.len() {
            assert_ne!(
                raw_keys[i], raw_keys[j],
                "distinct malformed inputs must never match each other"
            );
        }
    }

    // Identical raw strings (modulo outer whitespace) do match each other.
    assert_eq!(
        aspect_key("  sha256:0123456789abcdef  "),
        aspect_key("sha256:0123456789abcdef")
    );

    // Overlay grouping keeps decoded and distinct malformed records separate,
    // while grouping identical raw records together.
    let records = vec![
        make_record(
            valid_v03,
            "auth",
            0.8,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            "@aspect [fn:verify] [source] [deadbeef] trailing_junk".into(),
            "auth",
            0.7,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            "sha256:0123456789abcdef".into(),
            "billing",
            0.4,
            StrainTrend::Steady,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            "  sha256:0123456789abcdef  ".into(),
            "billing",
            0.6,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
    ];

    let overlay = build_fault_line_overlay(&records, None, MAX_FAULT_LINES);
    assert_eq!(overlay.total_input_records, 4);
    assert_eq!(
        overlay.fault_lines.len(),
        3,
        "1 decoded + 1 malformed + 1 grouped raw = 3 fault lines"
    );
}

/// T3 (resource limits): over-cap or huge hostile aspect strings bypass the decoder
/// and are treated as raw keys without panic or excessive work.
#[test]
fn t3_resource_limits_over_cap_aspect_string_treated_as_raw() {
    assert_eq!(MAX_ASPECT_DECODE_BYTES, marain::limits::MAX_ASPECT_COMPACT_BYTES);

    // Just over the byte cap (151 bytes).
    let mut just_over = "@aspect [".to_string();
    while just_over.len() <= MAX_ASPECT_DECODE_BYTES {
        just_over.push('a');
    }
    just_over.push(']');
    assert!(just_over.len() > MAX_ASPECT_DECODE_BYTES);
    assert_eq!(aspect_key(&just_over), AspectKey::Raw(just_over.clone()));

    // Huge hostile 1 MiB payload.
    let huge_hostile = format!("@aspect [{}] [{}] [{}]", "x".repeat(400_000), "[".repeat(300_000), "0".repeat(300_000));
    assert!(huge_hostile.len() > 1_000_000);
    let huge_key = aspect_key(&huge_hostile);
    assert!(matches!(huge_key, AspectKey::Raw(_)));

    // Never matches a decoded key.
    let valid_v1 = encode_aspect_compact_v1(&AspectDigest {
        sigils: vec!["fn:a".into()],
        taint: vec![],
        motifs: vec![],
        truncated: false,
    })
    .unwrap();
    assert_ne!(huge_key, aspect_key(&valid_v1));
    assert_ne!(aspect_key(&just_over), aspect_key(&valid_v1));

    // In overlay, identical over-cap strings group as raw, distinct ones stay separate.
    let other_over = format!("{}z", &just_over[..just_over.len() - 1]);
    let records = vec![
        make_record(
            just_over.clone(),
            "mod_a",
            0.3,
            StrainTrend::Steady,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            just_over,
            "mod_a",
            0.9,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            other_over,
            "mod_b",
            0.5,
            StrainTrend::Steady,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
    ];
    let overlay = build_fault_line_overlay(&records, None, MAX_FAULT_LINES);
    assert_eq!(overlay.total_input_records, 3);
    assert_eq!(overlay.fault_lines.len(), 2);
}

/// T4 (mixed-version store): records for the same surface written in v0.3 and Marain-1
/// group into one fault line in both orders, preserving stored display strings and merging telemetry.
#[test]
fn t4_mixed_version_v03_and_marain1_group_into_single_fault_line() {
    let surface = AspectDigest {
        sigils: vec!["fn:verify".into(), "fn:refresh".into()],
        taint: vec!["source".into(), "guard".into()],
        motifs: vec!["a1b2c3d4".into()],
        truncated: false,
    };
    let v03 = encode_aspect_compact(&surface).expect("encode v0.3");
    let v1 = encode_aspect_compact_v1(&surface).expect("encode Marain-1");
    assert_ne!(
        v03, v1,
        "fixture must exercise genuinely different v0.3 vs Marain-1 wire text"
    );
    assert_eq!(aspect_key(&v03), aspect_key(&v1));

    // Direction 1: v0.3 stored first, Marain-1 record second.
    let dir1_records = vec![
        make_record(
            v03.clone(),
            "crates/auth",
            0.45,
            StrainTrend::Steady,
            SeverityKind::FaultPrecursor,
            vec![TremorSummary {
                kind: "retry_pressure".into(),
                count: 2,
                summary: None,
            }],
        ),
        make_record(
            v1.clone(),
            "crates/auth",
            0.85,
            StrainTrend::Rising,
            SeverityKind::GlamourBroken,
            vec![
                TremorSummary {
                    kind: "retry_pressure".into(),
                    count: 3,
                    summary: None,
                },
                TremorSummary {
                    kind: "latency_spike".into(),
                    count: 1,
                    summary: Some("p99 drift".into()),
                },
            ],
        ),
    ];
    let overlay1 = build_fault_line_overlay(&dir1_records, None, MAX_FAULT_LINES);
    assert_eq!(overlay1.total_input_records, 2);
    assert_eq!(overlay1.fault_lines.len(), 1);
    assert_eq!(overlay1.truncated_count, 0);
    assert!(!overlay1.capped);
    assert_eq!(overlay1.glamour_broken_count, 1);
    assert_eq!(overlay1.rising_fault_count, 0);
    let fl1 = &overlay1.fault_lines[0];
    assert_eq!(fl1.aspect_digest, v1, "stored display string kept verbatim");
    assert!((fl1.strain - 0.85).abs() < 1e-9);
    assert_eq!(fl1.trend, StrainTrend::Rising);
    assert_eq!(fl1.severity, SeverityKind::GlamourBroken);
    assert_eq!(fl1.tremors.len(), 2);
    assert_eq!(fl1.tremors[0].kind, "retry_pressure");
    assert_eq!(fl1.tremors[0].count, 5);
    assert_eq!(fl1.tremors[1].kind, "latency_spike");
    assert_eq!(fl1.tremors[1].count, 1);

    // Direction 2: Marain-1 stored first, v0.3 record second.
    let dir2_records = vec![
        make_record(
            v1.clone(),
            "crates/auth",
            0.40,
            StrainTrend::Cooling,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
        make_record(
            v03.clone(),
            "crates/auth",
            0.75,
            StrainTrend::Rising,
            SeverityKind::FaultPrecursor,
            vec![],
        ),
    ];
    let overlay2 = build_fault_line_overlay(&dir2_records, None, MAX_FAULT_LINES);
    assert_eq!(overlay2.total_input_records, 2);
    assert_eq!(overlay2.fault_lines.len(), 1);
    assert_eq!(overlay2.truncated_count, 0);
    assert!(!overlay2.capped);
    assert_eq!(overlay2.rising_fault_count, 1);
    assert_eq!(
        overlay2.fault_lines[0].aspect_digest, v03,
        "stored display string kept verbatim"
    );
    assert!((overlay2.fault_lines[0].strain - 0.75).abs() < 1e-9);

    // End-to-end JSON digest with mixed v0.3 + Marain-1 + one distinct surface.
    let other_surface = encode_aspect_compact_v1(&AspectDigest {
        sigils: vec!["fn:billing".into()],
        taint: vec!["sink".into()],
        motifs: vec!["cafebabe".into()],
        truncated: true,
    })
    .unwrap();
    let payload = json!({
        "format": "leyline-strain/1",
        "records": [
            {
                "aspect_digest": v03,
                "module": "crates/auth",
                "strain": 0.50,
                "trend": "steady"
            },
            {
                "aspect_digest": v1,
                "module": "crates/auth",
                "strain": 0.90,
                "trend": "rising"
            },
            {
                "aspect_digest": other_surface,
                "module": "crates/billing",
                "strain": 0.30,
                "trend": "cooling"
            }
        ]
    })
    .to_string();
    let dom = digest_fault_lines_json(&payload).expect("digest mixed leyline-strain/1");
    assert_eq!(dom["total_input_records"], 3);
    assert_eq!(dom["rendered_count"], 2);
    assert_eq!(dom["truncated_count"], 0);
    assert_eq!(dom["capped"], false);
}
