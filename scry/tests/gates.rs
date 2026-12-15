use std::process::Command;
#[test]
fn gate_cli() {
    let dir = std::env::temp_dir().join(format!("scry-gate-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let trace = dir.join("t.json");
    let gate = dir.join("p.scry");
    std::fs::write(&trace,r#"{"format":"scry-trace/1","nodes":[{"id":"x"},{"id":"y","kind":"Qed"}],"links":[{"from":"x","to":"y","style":"opposes"}]}"#).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scry"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let t = trace.to_str().unwrap();
    let g = gate.to_str().unwrap();
    let crys = run(&["crystallize", t, "--out", g]);
    assert_eq!(crys["format"], "scry-gate/2");
    let v_exh = run(&["verify", g, "--exhaustive"]);
    assert_eq!(v_exh["format"], "scry-gate/2");
    assert!(v_exh["provenance"].is_object());
    assert_eq!(v_exh["verified_against_trace"], false);
    assert_eq!(v_exh["worlds"], 3);
    assert_eq!(v_exh["mode"], "exhaustive");
    assert_eq!(v_exh["symbolic"], false);
    assert_eq!(v_exh["requested_exhaustive"], true);
    assert_eq!(v_exh["fell_back_to_symbolic"], false);
    let v_sym = run(&["verify", g]);
    assert_eq!(v_sym["format"], "scry-gate/2");
    assert!(v_sym["provenance"].is_object());
    assert_eq!(v_sym["worlds"], 3);
    assert_eq!(v_sym["mode"], "symbolic");
    assert_eq!(v_sym["symbolic"], true);
    assert_eq!(v_sym["requested_exhaustive"], false);
    assert_eq!(v_sym["fell_back_to_symbolic"], false);
    assert_eq!(run(&["diff", g, g])["changed"], 0);
    run(&["query", "explain", t, "--actual", "--target", "y"]);
    run(&[
        "query",
        "keystones",
        t,
        "--target",
        "x",
        "--max-cut-size",
        "3",
    ]);

    // Verify --exhaustive on a 12-pin parity gate that exceeds the 4096-sweep
    // budget and must honestly report symbolic fallback.
    let big_gate = dir.join("parity12.scry");
    {
        use scry_core::gate::{Formula::*, Gate};
        let n = 12;
        let mut fs = vec![];
        let mut a = Var(0);
        for i in 1..n {
            fs.push(Or(vec![
                And(vec![a.clone(), Not(Box::new(Var(i)))]),
                And(vec![Not(Box::new(a)), Var(i)]),
            ]));
            a = Var(n + fs.len() - 1);
        }
        let pg = Gate::new(Gate::single(n, Const(true)).pins, fs, n - 2).unwrap();
        std::fs::write(&big_gate, serde_json::to_vec(&pg).unwrap()).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_scry"))
        .args(["verify", big_gate.to_str().unwrap(), "--exhaustive"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("fell back to symbolic"),
        "expected symbolic fallback note on stderr, got: {stderr}"
    );
    let big_val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(big_val["format"], "scry-gate/1");
    assert!(big_val["provenance"].is_null());
    assert_eq!(big_val["mode"], "symbolic");
    assert_eq!(big_val["symbolic"], true);
    assert_eq!(big_val["requested_exhaustive"], true);
    assert_eq!(big_val["fell_back_to_symbolic"], true);
    assert_eq!(big_val["worlds"], 3u64.pow(12));

    std::fs::remove_file(big_gate).unwrap();
    std::fs::remove_file(trace).unwrap();
    std::fs::remove_file(gate).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

fn rehash_json(doc: &mut serde_json::Value) -> Vec<u8> {
    let mut for_hash = doc.clone();
    for_hash.as_object_mut().unwrap().remove("gate_hash");
    let h = scry_core::gate::canonical_json_hash(&for_hash);
    doc["gate_hash"] = serde_json::Value::String(h);
    serde_json::to_vec_pretty(doc).unwrap()
}

#[test]
fn verify_against_cli_and_l2_format_provenance() {
    let dir = std::env::temp_dir().join(format!(
        "scry-gate-verify-against-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let trace = dir.join("t.json");
    let gate = dir.join("g.scry");
    let t1 = dir.join("t1.scry");
    let t7 = dir.join("t7.scry");
    let downgraded = dir.join("downgraded.scry");

    let trace_raw = r#"{"format":"scry-trace/1","nodes":[{"id":"a"},{"id":"q","meta":{"quarantined":true}},{"id":"b"},{"id":"g","kind":"Qed"}],"links":[{"from":"a","to":"g"},{"from":"q","to":"b"},{"from":"b","to":"g","style":"opposes"}]}"#;
    std::fs::write(&trace, trace_raw).unwrap();

    let t = trace.to_str().unwrap();
    let g = gate.to_str().unwrap();

    let crys_out = Command::new(env!("CARGO_BIN_EXE_scry"))
        .args(["crystallize", t, "--out", g])
        .output()
        .unwrap();
    assert!(
        crys_out.status.success(),
        "{}",
        String::from_utf8_lossy(&crys_out.stderr)
    );

    // 1. Valid crystallized gate verifies against its trace (with and without --exhaustive).
    for args in [
        vec!["verify", g, "--against", t],
        vec!["verify", g, "--against", t, "--exhaustive"],
        vec!["verify", g, "--exhaustive", "--against", t],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scry"))
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(val["format"], "scry-gate/2");
        assert_eq!(val["verified_against_trace"], true);
        assert_eq!(val["counts"], serde_json::json!([1, 1, 1, 0]));
        assert_eq!(val["provenance"]["target_node_id"], "g");
        assert_eq!(
            val["provenance"]["source_trace_digest"],
            scry_core::gate::canonical_json_hash(
                &serde_json::from_str::<serde_json::Value>(trace_raw).unwrap()
            )
        );
    }

    // 2. M1: Tampered gate (statements[2] = Const(true), gate_hash recomputed) fails verify --against.
    let orig_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&gate).unwrap()).unwrap();
    let mut t1_doc = orig_doc.clone();
    t1_doc["statements"][2] = serde_json::json!({"Const": true});
    std::fs::write(&t1, rehash_json(&mut t1_doc)).unwrap();
    let t1_out = Command::new(env!("CARGO_BIN_EXE_scry"))
        .args(["verify", t1.to_str().unwrap(), "--against", t])
        .output()
        .unwrap();
    assert!(
        !t1_out.status.success(),
        "tampered gate t1 must fail verify --against"
    );
    let t1_err = String::from_utf8_lossy(&t1_out.stderr);
    assert!(
        t1_err.contains("witness world"),
        "expected witness world error on stderr, got: {t1_err}"
    );

    // 3. M1: Rewritten provenance (t7: target_node_id="a", rejected_refs_as_false=[], rehashed)
    // fails validate even without --against.
    let mut t7_doc = orig_doc.clone();
    t7_doc["provenance"]["target_node_id"] = serde_json::json!("a");
    t7_doc["provenance"]["rejected_refs_as_false"] = serde_json::json!([]);
    std::fs::write(&t7, rehash_json(&mut t7_doc)).unwrap();
    let t7_out = Command::new(env!("CARGO_BIN_EXE_scry"))
        .args(["verify", t7.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !t7_out.status.success(),
        "rewritten provenance t7 must fail verify"
    );

    // 4. L2: Downgraded v2 -> v1 file visibly reports format="scry-gate/1" and provenance=null on
    // plain verify, and fails verify --against TRACE.
    let mut down_doc = orig_doc;
    down_doc["format"] = serde_json::json!("scry-gate/1");
    down_doc.as_object_mut().unwrap().remove("provenance");
    std::fs::write(&downgraded, rehash_json(&mut down_doc)).unwrap();

    let down_plain = Command::new(env!("CARGO_BIN_EXE_scry"))
        .args(["verify", downgraded.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(down_plain.status.success());
    let down_val: serde_json::Value = serde_json::from_slice(&down_plain.stdout).unwrap();
    assert_eq!(down_val["format"], "scry-gate/1");
    assert!(down_val["provenance"].is_null());
    assert_eq!(down_val["verified_against_trace"], false);

    let down_against = Command::new(env!("CARGO_BIN_EXE_scry"))
        .args(["verify", downgraded.to_str().unwrap(), "--against", t])
        .output()
        .unwrap();
    assert!(
        !down_against.status.success(),
        "downgraded v1 file must fail verify --against"
    );

    for f in [&trace, &gate, &t1, &t7, &downgraded] {
        let _ = std::fs::remove_file(f);
    }
    let _ = std::fs::remove_dir(&dir);
}
