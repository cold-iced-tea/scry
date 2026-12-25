use scry_core::{parse_scry_trace_json, LiveWatcher, WatchConfig, MAX_WATCH_LINE_BYTES};
use std::io::Write;
use std::process::{Command, Stdio};

fn build_deep_raw_value_json(layers: usize, brackets_per_layer: usize) -> String {
    let open = "[".repeat(brackets_per_layer);
    let close = "]".repeat(brackets_per_layer);
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{open}{nested}{close}")
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!("{{\"$serde_json::private::RawValue\":\"{text}\"}}");
    }
    nested
}

#[test]
fn hostile_nested_json_refused_without_aborting_scry_cli() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");

    // 1. Plain deeply nested JSON (> 128 levels) is refused cleanly in-process.
    let plain_deep = format!("{}{}", "[".repeat(512), "]".repeat(512));
    assert!(parse_scry_trace_json("deep", &plain_deep).is_err());
    let mut watcher = LiveWatcher::new("deep", WatchConfig::default());
    assert!(watcher.ingest_line(&plain_deep).is_err());

    // 2. Nested RawValue JSON tested against `scry-cli dom trace` in a subprocess.
    let trace_payload = build_deep_raw_value_json(300, 120);
    let tmp_dir = std::env::temp_dir().join(format!(
        "scry-cli-nested-json-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let trace_file = tmp_dir.join("nested.json");
    std::fs::write(&trace_file, &trace_payload).unwrap();

    let out = Command::new(bin)
        .args(["dom", "trace", trace_file.to_str().unwrap()])
        .output()
        .expect("spawn scry-cli dom trace");
    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert!(
        out.status.code().is_some(),
        "scry-cli dom trace must refuse hostile nested JSON cleanly instead of aborting by signal (status={:?})",
        out.status
    );
    assert!(
        !out.status.success(),
        "scry-cli dom trace must refuse hostile nested JSON"
    );

    // 3. Nested payload under MAX_WATCH_LINE_BYTES via `scry-cli watch` stdin.
    let watch_payload = build_deep_raw_value_json(60, 100);
    assert!(watch_payload.len() < MAX_WATCH_LINE_BYTES);
    let mut child = Command::new(bin)
        .args(["watch", "--threshold", "0.75"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli watch");
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(watch_payload.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    let watch_out = child.wait_with_output().expect("wait scry-cli watch");
    assert_eq!(
        watch_out.status.code(),
        Some(0),
        "scry-cli watch must refuse hostile nested NDJSON without aborting (status={:?}, stderr={})",
        watch_out.status,
        String::from_utf8_lossy(&watch_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&watch_out.stdout);
    assert!(
        stdout.contains("malformed_event"),
        "expected malformed_event alert for hostile nested JSON, got: {stdout}"
    );
}
