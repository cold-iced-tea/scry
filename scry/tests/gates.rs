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
    assert_eq!(v_exh["worlds"], 3);
    assert_eq!(v_exh["mode"], "exhaustive");
    assert_eq!(v_exh["symbolic"], false);
    assert_eq!(v_exh["requested_exhaustive"], true);
    assert_eq!(v_exh["fell_back_to_symbolic"], false);
    let v_sym = run(&["verify", g]);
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
