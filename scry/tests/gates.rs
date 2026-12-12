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
    run(&["crystallize", t, "--out", g]);
    assert_eq!(run(&["verify", g, "--exhaustive"])["worlds"], 3);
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
    std::fs::remove_file(trace).unwrap();
    std::fs::remove_file(gate).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
