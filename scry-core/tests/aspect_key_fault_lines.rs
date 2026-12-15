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

/// M1 regression: a merged fault line must copy module, file, and symbol together
/// from the single winning representative record rather than splicing missing fields
/// from a lower-ranked record.
#[test]
fn m1_merged_line_copies_location_from_representative_only() {
    let rec_high = json!({
        "aspect_digest": "@aspect [a] [] []",
        "module": "m",
        "trend": "steady",
        "strain": 0.7,
        "file": "m/lib.rs",
        "tremors": ["x", "x"]
    });
    let rec_low = json!({
        "aspect_digest": "@aspect sig=[a] taint=[] motif=[]",
        "module": "n",
        "trend": "steady",
        "strain": 0.2,
        "symbol": "n::foo",
        "tremors": ["x"]
    });

    for (label, records) in [
        ("forward", vec![rec_high.clone(), rec_low.clone()]),
        ("reversed", vec![rec_low, rec_high]),
    ] {
        let payload = json!({
            "format": "leyline-strain/1",
            "records": records,
        })
        .to_string();
        let dom = digest_fault_lines_json(&payload).expect("digest fixture");
        let lines = dom["fault_lines"].as_array().expect("fault_lines array");
        assert_eq!(lines.len(), 1, "{label}: expected one merged fault line");
        let fl = &lines[0];
        assert_eq!(fl["module"], "m", "{label}: representative module");
        assert_eq!(fl["file"], "m/lib.rs", "{label}: representative file");
        assert!(
            fl["symbol"].is_null(),
            "{label}: symbol must stay null when representative has none, got {}",
            fl["symbol"]
        );
    }

    // Also check the converse: when a higher-ranked record arrives second with
    // `file: None` and `symbol: Some(...)`, it must not inherit `file` from the earlier loser.
    let records = vec![
        StrainRecord {
            aspect_digest: "@aspect [a] [] []".into(),
            module: "loser".into(),
            file: Some("loser/lib.rs".into()),
            symbol: None,
            strain: 0.2,
            trend: StrainTrend::Steady,
            severity: SeverityKind::FaultPrecursor,
            tremors: vec![],
        },
        StrainRecord {
            aspect_digest: "@aspect sig=[a] taint=[] motif=[]".into(),
            module: "winner".into(),
            file: None,
            symbol: Some("winner::entry".into()),
            strain: 0.8,
            trend: StrainTrend::Rising,
            severity: SeverityKind::FaultPrecursor,
            tremors: vec![],
        },
    ];
    let overlay = build_fault_line_overlay(&records, None, MAX_FAULT_LINES);
    assert_eq!(overlay.fault_lines.len(), 1);
    let fl = &overlay.fault_lines[0];
    assert_eq!(fl.module, "winner");
    assert_eq!(fl.file, None);
    assert_eq!(fl.symbol.as_deref(), Some("winner::entry"));
}

/// M2 regression: merging many distinct tremors into one fault line must be indexed
/// by `(kind, summary)` (non-quadratic) while preserving first-seen order.
#[test]
fn m2_tremor_merge_is_indexed_and_preserves_first_seen_order() {
    let n: usize = 15_000;
    let records: Vec<StrainRecord> = (0..n)
        .map(|i| StrainRecord {
            aspect_digest: "@aspect [a] [] []".into(),
            module: "m".into(),
            file: Some("m/lib.rs".into()),
            symbol: None,
            strain: 0.5,
            trend: StrainTrend::Steady,
            severity: SeverityKind::FaultPrecursor,
            tremors: vec![TremorSummary {
                kind: format!("tremor_{i}"),
                count: 1,
                summary: (i % 2 == 0).then(|| format!("detail_{i}")),
            }],
        })
        .collect();

    let start = std::time::Instant::now();
    let overlay = build_fault_line_overlay(&records, None, MAX_FAULT_LINES);
    let elapsed = start.elapsed();

    assert_eq!(overlay.fault_lines.len(), 1);
    let tremors = &overlay.fault_lines[0].tremors;
    assert_eq!(tremors.len(), n);
    assert_eq!(tremors[0].kind, "tremor_0");
    assert_eq!(tremors[0].summary.as_deref(), Some("detail_0"));
    assert_eq!(tremors[1].kind, "tremor_1");
    assert_eq!(tremors[1].summary, None);
    assert_eq!(tremors[n - 1].kind, format!("tremor_{}", n - 1));
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "merging {n} distinct tremors took {elapsed:?} (expected indexed O(n) merge < 500ms)"
    );
}

/// Low regression: duplicate tremors within the first record must aggregate the same way
/// as subsequent records, so merged tremor counts do not depend on record order.
#[test]
fn low_duplicate_tremors_order_independent() {
    let rec_dup_first = json!({
        "aspect_digest": "@aspect [a] [] []",
        "module": "m",
        "trend": "steady",
        "strain": 0.7,
        "file": "m/lib.rs",
        "tremors": ["x", "x"]
    });
    let rec_single = json!({
        "aspect_digest": "@aspect sig=[a] taint=[] motif=[]",
        "module": "n",
        "trend": "steady",
        "strain": 0.2,
        "symbol": "n::foo",
        "tremors": ["x"]
    });

    for (label, records) in [
        ("forward", vec![rec_dup_first.clone(), rec_single.clone()]),
        ("reversed", vec![rec_single, rec_dup_first]),
    ] {
        let payload = json!({
            "format": "leyline-strain/1",
            "records": records,
        })
        .to_string();
        let dom = digest_fault_lines_json(&payload).expect("digest fixture");
        let tremors = dom["fault_lines"][0]["tremors"]
            .as_array()
            .expect("tremors array");
        assert_eq!(
            tremors.len(),
            1,
            "{label}: duplicate tremors should aggregate into one entry, got {tremors:?}"
        );
        assert_eq!(tremors[0]["kind"], "x", "{label}");
        assert_eq!(tremors[0]["count"], 3, "{label}");
        assert!(tremors[0]["summary"].is_null(), "{label}");
    }

    // Single record with duplicate tremors and saturating count addition.
    let single = vec![StrainRecord {
        aspect_digest: "@aspect [a] [] []".into(),
        module: "m".into(),
        file: None,
        symbol: None,
        strain: 0.5,
        trend: StrainTrend::Steady,
        severity: SeverityKind::FaultPrecursor,
        tremors: vec![
            TremorSummary {
                kind: "x".into(),
                count: u64::MAX,
                summary: None,
            },
            TremorSummary {
                kind: "x".into(),
                count: 5,
                summary: None,
            },
        ],
    }];
    let overlay = build_fault_line_overlay(&single, None, MAX_FAULT_LINES);
    assert_eq!(overlay.fault_lines.len(), 1);
    assert_eq!(overlay.fault_lines[0].tremors.len(), 1);
    assert_eq!(overlay.fault_lines[0].tremors[0].count, u64::MAX);
}

/// Decode-cap parity regression (Summonr PR 172 H2): the byte cap must be enforced on
/// the raw untrimmed `s.len()`, before trimming. Anything over 150 raw bytes stays Raw
/// (with trimmed raw payload), matching Summonr on all four of Bob's mismatch vectors.
#[test]
fn parity_decode_cap_enforced_on_raw_len_before_trim() {
    let a = "@aspect sig=[a] taint=[] motif=[]";
    let b = "@aspect [a] [] []";
    let c = "@aspect sig=[fn:a] taint=[guard] motif=[01234567]";
    assert_eq!(a.len(), 33);
    assert_eq!(b.len(), 17);
    assert_eq!(c.len(), 49);

    let decoded_a = aspect_key(a);
    let decoded_b = aspect_key(b);
    let decoded_c = aspect_key(c);
    assert!(matches!(decoded_a, AspectKey::Decoded(_)));
    assert_eq!(decoded_a, decoded_b);
    assert!(matches!(decoded_c, AspectKey::Decoded(_)));

    // Padded up to 149 or 150 raw bytes still decodes.
    let a_pad_149 = format!("{}{a}", " ".repeat(149 - a.len()));
    let a_pad_150 = format!("{}{a}", " ".repeat(150 - a.len()));
    let b_pad_149 = format!("{b}{}", " ".repeat(149 - b.len()));
    let b_pad_150 = format!("{b}{}", " ".repeat(150 - b.len()));
    assert_eq!(a_pad_149.len(), 149);
    assert_eq!(a_pad_150.len(), 150);
    assert_eq!(b_pad_149.len(), 149);
    assert_eq!(b_pad_150.len(), 150);
    assert_eq!(aspect_key(&a_pad_149), decoded_a);
    assert_eq!(aspect_key(&a_pad_150), decoded_a);
    assert_eq!(aspect_key(&b_pad_149), decoded_b);
    assert_eq!(aspect_key(&b_pad_150), decoded_b);

    // Bob's four parity vectors (> 150 raw bytes, <= 150 trimmed bytes): all must stay Raw(trimmed).
    let vec1 = format!("{}{a}", " ".repeat(118));
    assert_eq!(vec1.len(), 151);
    let vec2 = format!("{}{c}", " ".repeat(151 - c.len()));
    assert_eq!(vec2.len(), 151);
    let vec3 = format!("{b}{}", " ".repeat(134));
    assert_eq!(vec3.len(), 151);
    let vec4 = format!("{}{b}", "\u{2003}".repeat(45));
    assert_eq!(vec4.len(), 152);

    assert_eq!(aspect_key(&vec1), AspectKey::Raw(a.to_string()));
    assert_eq!(aspect_key(&vec2), AspectKey::Raw(c.to_string()));
    assert_eq!(aspect_key(&vec3), AspectKey::Raw(b.to_string()));
    assert_eq!(aspect_key(&vec4), AspectKey::Raw(b.to_string()));

    // None of the four over-cap padded vectors may group with the decoded surface.
    assert_ne!(aspect_key(&vec1), decoded_a);
    assert_ne!(aspect_key(&vec2), decoded_c);
    assert_ne!(aspect_key(&vec3), decoded_a);
    assert_ne!(aspect_key(&vec4), decoded_a);

    // End-to-end JSON digest must also keep over-cap padded digest separate from decoded A.
    let payload = json!({
        "format": "leyline-strain/1",
        "records": [
            {
                "aspect_digest": a,
                "module": "m",
                "strain": 0.6,
                "trend": "steady"
            },
            {
                "aspect_digest": vec3,
                "module": "n",
                "strain": 0.4,
                "trend": "steady"
            }
        ]
    })
    .to_string();
    let dom = digest_fault_lines_json(&payload).expect("digest padded vector");
    assert_eq!(
        dom["rendered_count"], 2,
        "over-cap padded B must not merge with decoded A through JSON digest"
    );
}

/// Control-character refusal regression (Summonr PR 172 M1): digests containing any
/// control character (including NUL, TAB, LF, CR, ESC) must be refused on ingestion
/// rather than stripped into a valid digest, and `B + NUL` stays Raw at `aspect_key`.
#[test]
fn parity_control_char_digest_refused_not_stripped() {
    let b = "@aspect [a] [] []";
    let b_nul = format!("{b}\u{0000}");
    assert_eq!(aspect_key(&b_nul), AspectKey::Raw(b_nul.clone()));
    assert_ne!(aspect_key(&b_nul), aspect_key(b));

    for (label, bad_digest) in [
        ("trailing NUL", format!("{b}\u{0000}")),
        ("leading TAB + trailing LF", format!("\t{b}\n")),
        ("trailing CR", format!("{b}\r")),
        ("embedded ESC", format!("{b}\x1b[31m")),
    ] {
        let payload = json!({
            "format": "leyline-strain/1",
            "records": [
                {
                    "aspect_digest": bad_digest,
                    "module": "m",
                    "strain": 0.5,
                    "trend": "steady"
                }
            ]
        })
        .to_string();
        let err = digest_fault_lines_json(&payload)
            .expect_err(&format!("{label}: digest with control char must be refused"));
        assert!(
            err.contains("control"),
            "{label}: error should mention control character, got: {err}"
        );
    }
}
