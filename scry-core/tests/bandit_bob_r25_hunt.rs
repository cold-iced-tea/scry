//! Permanent regression tests for Bandit Bob Round 25 (3 P0s):
//! - `scry-wave3-bb-r25-0010`: `sanitize_display_text` bounded escape scanning (unterminated OSC/DCS/PM/APC/CSI, VT/FF -> space)
//! - `scry-wave3-bb-r25-0011`: `adapt_lean_and_or_to_scry_trace` sorry/admit tactic detection, case-insensitive kind/status, ID validation, self-parent cycle detection
//! - `scry-wave3-bb-r25-0012`: `scry-cli watch` private 0700-staged 0600 socket bind, RAII unlink + final digest on shutdown, slowloris client read timeout, and structured error alerts on malformed/non-UTF-8/oversized NDJSON

use scry_core::lean_search::{adapt_lean_and_or_to_scry_trace, parse_lean_and_or_json};
use scry_core::sanitize_display_text;
use scry_core::watch::MAX_WATCH_LINE_BYTES;
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from("../target")
            .join(format!("bb-r25-{prefix}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir in target/");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// 1. scry-wave3-bb-r25-0010: sanitize_display_text bounded escape scanning
// ============================================================================

#[test]
fn bb_r25_0010_unterminated_osc_dcs_pm_apc_csi_never_erase_layer0_payload() {
    // Unterminated 7-bit OSC must NOT swallow trailing Layer-0 command preview.
    let osc_unterm = "git status \x1b] && rm -rf /srv/data/important";
    let clean_osc = sanitize_display_text(osc_unterm);
    assert!(
        clean_osc.contains("git status") && clean_osc.contains("&& rm -rf /srv/data/important"),
        "unterminated OSC erased trailing payload: {clean_osc:?}"
    );
    assert!(!clean_osc.contains('\x1b'));

    // Unterminated 8-bit OSC, DCS, SOS, PM, APC (both 7-bit and 8-bit) must preserve trailing text.
    for (label, raw) in [
        ("8-bit OSC", "head \u{009D} tail_payload"),
        ("7-bit DCS", "head \x1bP tail_payload"),
        ("7-bit SOS", "head \x1bX tail_payload"),
        ("7-bit PM", "head \x1b^ tail_payload"),
        ("7-bit APC", "head \x1b_ tail_payload"),
        ("8-bit DCS", "head \u{0090} tail_payload"),
        ("8-bit SOS", "head \u{0098} tail_payload"),
        ("8-bit PM", "head \u{009E} tail_payload"),
        ("8-bit APC", "head \u{009F} tail_payload"),
    ] {
        let out = sanitize_display_text(raw);
        assert!(
            out.contains("head") && out.contains("tail_payload"),
            "{label} erased trailing payload: {out:?}"
        );
    }

    // Properly terminated OSC-8 and DCS/ST sequences MUST still be stripped.
    assert_eq!(
        sanitize_display_text("click \x1b]8;;https://example.invalid\x07here\x1b]8;;\x07"),
        "click here"
    );
    assert_eq!(
        sanitize_display_text("before \x1bPignored_dcs\x1b\\after"),
        "before after"
    );

    // Unterminated / malformed CSI must NOT consume trailing text or the first ASCII letter.
    let bad_csi = "\x1b[0;31 123 errors";
    let clean_csi = sanitize_display_text(bad_csi);
    assert!(
        clean_csi.contains("123 errors"),
        "unterminated CSI ate trailing text: {clean_csi:?}"
    );
    let eof_csi = "ok \x1b[0;31";
    assert_eq!(sanitize_display_text(eof_csi), "ok 0;31");

    // Valid CSI (including intermediate space + final byte) is still stripped cleanly.
    assert_eq!(
        sanitize_display_text("\x1b[0;31m123 errors\x1b[0m"),
        "123 errors"
    );
    assert_eq!(sanitize_display_text("\x1b[2 qok"), "ok");

    // VT (\x0B) and FF (\x0C) must map to spaces so adjacent tokens never merge.
    assert_eq!(sanitize_display_text("alpha\x0Bbeta\x0Cgamma"), "alpha beta gamma");
}

#[test]
fn bb_r25_0010_cli_dom_petition_preserves_payload_after_unterminated_osc() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let brief = json!({
        "schema_version": "petition-brief/1",
        "advisory_only": true,
        "scrubbed": true,
        "advisory_status": "unavailable",
        "layer0": {
            "petition_id": "pet-1",
            "ritual": "demo",
            "reagent": "cmd",
            "action": "run",
            "target_binding": "repo:demo",
            "payload_preview": "git status \u{001b}] && rm -rf /srv/data/important",
            "redaction_count": 0,
            "leyline_claims": [],
            "blast_radius": {
                "direct_count": 1,
                "transitive_count": 1,
                "risk_tier": "low",
                "affected_targets": ["src/main.rs"]
            },
            "taint_paths": [],
            "writs": []
        },
        "layer1": null
    });

    let mut child = Command::new(bin)
        .args(["dom", "petition", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli dom petition");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(brief.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait scry-cli dom petition");
    assert_eq!(
        out.status.code(),
        Some(0),
        "dom petition failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value =
        serde_json::from_slice(&out.stdout).expect("dom petition output must be valid JSON");
    let preview = parsed["deterministic_fact_header"]["payload_preview"]
        .as_str()
        .unwrap_or("");
    assert!(
        preview.contains("&& rm -rf /srv/data/important"),
        "Layer-0 payload_preview must preserve trailing command after unterminated OSC: {preview:?}"
    );
}

// ============================================================================
// 2. scry-wave3-bb-r25-0011: lean_search sorry/admit, case-variants, IDs, cycles
// ============================================================================

#[test]
fn bb_r25_0011_lean_search_never_launders_sorry_admit_or_case_variants_into_proved() {
    let cases = [
        (
            "tactic_sorry",
            json!({
                "format": "lean-and-or/1",
                "theorem": "fake_thm",
                "status": "proved",
                "nodes": [
                    {"id": "n0", "parent": null, "kind": "root", "status": "ok", "tactic": "theorem", "goal_after": "P"},
                    {"id": "n1", "parent": "n0", "kind": "tactic", "status": "ok", "tactic": "sorry", "goal_before": "P", "goal_after": "no goals"},
                    {"id": "n2", "parent": "n1", "kind": "qed", "status": "ok", "tactic": "qed", "goal_after": "no goals"}
                ]
            }),
            "held",
        ),
        (
            "tactic_admit",
            json!({
                "format": "lean-and-or/1",
                "theorem": "fake_admit",
                "status": "proved",
                "nodes": [
                    {"id": "n0", "parent": null, "kind": "root", "status": "ok", "tactic": "theorem", "goal_after": "P"},
                    {"id": "n1", "parent": "n0", "kind": "tactic", "status": "ok", "tactic": "by admit", "goal_before": "P", "goal_after": "no goals"},
                    {"id": "n2", "parent": "n1", "kind": "qed", "status": "ok", "tactic": "qed", "goal_after": "no goals"}
                ]
            }),
            "held",
        ),
        (
            "kind_SORRY_uppercase",
            json!({
                "format": "lean-and-or/1",
                "theorem": "fake_upper_sorry",
                "status": "proved",
                "nodes": [
                    {"id": "n0", "parent": null, "kind": "root", "status": "ok", "tactic": "theorem", "goal_after": "P"},
                    {"id": "n1", "parent": "n0", "kind": "SORRY", "status": "ok", "tactic": "placeholder", "goal_before": "P", "goal_after": "no goals"},
                    {"id": "n2", "parent": "n1", "kind": "qed", "status": "ok", "tactic": "qed", "goal_after": "no goals"}
                ]
            }),
            "held",
        ),
        (
            "status_Sorry_mixed",
            json!({
                "format": "lean-and-or/1",
                "theorem": "fake_mixed_sorry",
                "status": "proved",
                "nodes": [
                    {"id": "n0", "parent": null, "kind": "root", "status": "ok", "tactic": "theorem", "goal_after": "P"},
                    {"id": "n1", "parent": "n0", "kind": "tactic", "status": "Sorry", "tactic": "simp", "goal_before": "P", "goal_after": "no goals"},
                    {"id": "n2", "parent": "n1", "kind": "qed", "status": "ok", "tactic": "qed", "goal_after": "no goals"}
                ]
            }),
            "held",
        ),
        (
            "qed_status_FAILED_uppercase",
            json!({
                "format": "lean-and-or/1",
                "theorem": "fake_failed_qed",
                "status": "proved",
                "nodes": [
                    {"id": "n0", "parent": null, "kind": "root", "status": "ok", "tactic": "theorem", "goal_after": "P"},
                    {"id": "n1", "parent": "n0", "kind": "qed", "status": "FAILED", "tactic": "qed", "goal_before": "P", "goal_after": "no goals"}
                ]
            }),
            "failed",
        ),
        (
            "self_parent_cycle",
            json!({
                "format": "lean-and-or/1",
                "theorem": "self_parent",
                "status": "proved",
                "nodes": [
                    {"id": "n0", "parent": null, "kind": "root", "status": "ok", "tactic": "theorem", "goal_after": "P"},
                    {"id": "n1", "parent": "n1", "kind": "tactic", "status": "ok", "tactic": "simp", "goal_before": "Q", "goal_after": "R"},
                    {"id": "n2", "parent": "n1", "kind": "qed", "status": "ok", "tactic": "qed", "goal_after": "no goals"}
                ]
            }),
            "cycling",
        ),
    ];

    for (label, doc, expected_status) in cases {
        let adapted = adapt_lean_and_or_to_scry_trace(&doc.to_string())
            .unwrap_or_else(|e| panic!("{label}: adapt failed: {e}"));
        assert_eq!(
            adapted["status"].as_str(),
            Some(expected_status),
            "{label}: expected status={expected_status}, got {:?}",
            adapted["status"]
        );
        let strand = parse_lean_and_or_json(label, &doc.to_string())
            .unwrap_or_else(|e| panic!("{label}: parse_lean_and_or_json failed: {e}"));
        assert_ne!(
            strand.status, "proved",
            "{label}: ProofStrand must never be proved"
        );
        if expected_status == "held" {
            let holes = strand
                .nodes
                .iter()
                .filter(|n| n.kind == scry_core::scene::NodeKind::Hole)
                .count();
            assert!(
                holes >= 1,
                "{label}: expected at least 1 Hole node, got {holes}"
            );
        }
        if expected_status == "failed" {
            let dead = strand.nodes.iter().filter(|n| n.dead_end).count();
            assert!(dead >= 1, "{label}: expected dead_end node for FAILED qed");
        }
    }
}

#[test]
fn bb_r25_0011_lean_search_rejects_blank_control_and_non_string_node_ids() {
    for (label, bad_id) in [
        ("empty_id", json!("")),
        ("whitespace_id", json!("   ")),
        ("control_id", json!("n\x1b1")),
        ("bidi_id", json!("n\u{202E}1")),
        ("numeric_id", json!(123)),
        ("bool_id", json!(true)),
    ] {
        let doc = json!({
            "format": "lean-and-or/1",
            "theorem": "bad_id",
            "nodes": [
                {"id": bad_id, "parent": null, "kind": "root", "status": "ok"}
            ]
        });
        assert!(
            adapt_lean_and_or_to_scry_trace(&doc.to_string()).is_err(),
            "{label}: must reject invalid node id"
        );
    }

    for (label, bad_parent) in [
        ("empty_parent", json!("")),
        ("control_parent", json!("n0\n")),
        ("numeric_parent", json!(42)),
    ] {
        let doc = json!({
            "format": "lean-and-or/1",
            "theorem": "bad_parent",
            "nodes": [
                {"id": "n0", "parent": null, "kind": "root", "status": "ok"},
                {"id": "n1", "parent": bad_parent, "kind": "tactic", "status": "ok"}
            ]
        });
        assert!(
            adapt_lean_and_or_to_scry_trace(&doc.to_string()).is_err(),
            "{label}: must reject invalid parent id"
        );
    }
}

#[test]
fn bb_r25_0011_cli_dom_trace_rejects_sorry_laundering_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("lean-trace");
    let trace_path = dir.path().join("sorry_trace.json");
    let doc = json!({
        "format": "lean-and-or/1",
        "theorem": "sorry_launder",
        "status": "proved",
        "nodes": [
            {"id": "n0", "parent": null, "kind": "root", "status": "ok", "tactic": "theorem", "goal_after": "P"},
            {"id": "n1", "parent": "n0", "kind": "tactic", "status": "ok", "tactic": "sorry", "goal_before": "P", "goal_after": "no goals"},
            {"id": "n2", "parent": "n1", "kind": "qed", "status": "ok", "tactic": "qed", "goal_after": "no goals"}
        ]
    });
    std::fs::write(&trace_path, doc.to_string()).unwrap();

    let out = Command::new(bin)
        .args(["dom", "trace", trace_path.to_str().unwrap()])
        .output()
        .expect("run scry-cli dom trace");
    assert_eq!(
        out.status.code(),
        Some(0),
        "dom trace failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid digest JSON");
    assert_ne!(
        parsed["status"].as_str(),
        Some("proved"),
        "scry-cli dom trace must not report status=proved when tactic=sorry: {parsed}"
    );
    assert!(
        parsed["open_holds"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "scry-cli dom trace must report open_holds >= 1: {parsed}"
    );
}

// ============================================================================
// 3. scry-wave3-bb-r25-0012: scry-cli watch socket security, timeouts, NDJSON alerts
// ============================================================================

#[test]
fn bb_r25_0012_watch_emits_structured_alerts_for_malformed_non_utf8_and_oversized_lines() {
    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let mut child = Command::new(bin)
        .args(["watch", "--threshold", "0.75"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli watch");
    {
        let mut stdin = child.stdin.take().unwrap();
        // 1. Malformed JSON
        stdin.write_all(b"{not valid json\n").unwrap();
        // 2. Non-UTF-8 bytes
        stdin.write_all(b"\xff\xfe\xfd\n").unwrap();
        // 3. Oversized line (> MAX_WATCH_LINE_BYTES)
        let huge = vec![b'a'; MAX_WATCH_LINE_BYTES + 128];
        stdin.write_all(&huge).unwrap();
        stdin.write_all(b"\n").unwrap();
        // 4. Valid event after errors
        stdin
            .write_all(b"{\"event\":\"node\",\"id\":\"n0\",\"kind\":\"Root\",\"title\":\"ok\"}\n")
            .unwrap();
    }
    let out = child.wait_with_output().expect("wait scry-cli watch");
    assert_eq!(
        out.status.code(),
        Some(0),
        "watch stdin failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_text = String::from_utf8(out.stdout).expect("stdout must be UTF-8");
    let lines: Vec<Value> = stdout_text
        .lines()
        .map(|l| serde_json::from_str(l).expect("each watch output line must be valid JSON"))
        .collect();

    let reasons: Vec<&str> = lines
        .iter()
        .filter(|v| v["action"] == "warn_ingest_error")
        .filter_map(|v| v["reason"].as_str())
        .collect();
    assert!(
        reasons.contains(&"malformed_event"),
        "expected malformed_event alert, got {lines:?}"
    );
    assert!(
        reasons.contains(&"invalid_utf8"),
        "expected invalid_utf8 alert, got {lines:?}"
    );
    assert!(
        reasons.contains(&"line_too_large"),
        "expected line_too_large alert, got {lines:?}"
    );
    // Final line is the digest containing the valid node.
    let final_digest = lines.last().expect("final digest line");
    assert_eq!(
        final_digest["steps"].as_u64(),
        Some(1),
        "final digest must reflect valid node ingested after errors: {final_digest}"
    );
}

#[cfg(unix)]
#[test]
fn bb_r25_0012_watch_sock_0600_slowloris_timeout_final_digest_and_unlink() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let bin = env!("CARGO_BIN_EXE_scry-cli");
    let dir = TempDirGuard::new("watch-sock-r25");
    let sock_path = dir.path().join("watch.sock");

    let child = Command::new(bin)
        .args(["watch", "--sock", "watch.sock"])
        .current_dir(dir.path())
        .env("SCRY_WATCH_CLIENT_TIMEOUT_MS", "150")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scry-cli watch --sock");

    // Wait for socket to appear (up to 3s).
    let deadline = Instant::now() + Duration::from_secs(3);
    while !sock_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock_path.exists(), "watch socket was not created");

    // 1. Socket permissions must be strictly 0600 and no staging dirs leaked.
    let mode = std::fs::symlink_metadata(&sock_path)
        .expect("stat watch socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "watch socket must be mode 0600, got {mode:o}");
    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(
        entries,
        vec!["watch.sock".to_string()],
        "staging dir must be removed immediately after rename: {entries:?}"
    );

    // 2. Slowloris client: connect, send partial line without '\n', hold connection open.
    let mut slowloris = UnixStream::connect(&sock_path).expect("connect slowloris client");
    slowloris.write_all(b"{\"event\":\"node\"").unwrap();
    slowloris.flush().unwrap();

    // 3. Healthy client connects right after; watcher must time out slowloris (~150ms) and serve healthy client!
    std::thread::sleep(Duration::from_millis(250));
    {
        let mut healthy = UnixStream::connect(&sock_path).expect("connect healthy client");
        healthy
            .write_all(b"{\"event\":\"node\",\"id\":\"n0\",\"kind\":\"Root\",\"title\":\"healthy\"}\n")
            .unwrap();
        healthy.flush().unwrap();
    }
    // Give watcher a moment to finish reading healthy client before SIGTERM.
    std::thread::sleep(Duration::from_millis(100));
    drop(slowloris);

    // 4. Send SIGTERM for clean shutdown -> must emit final digest AND unlink socket!
    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM to scry-cli watch");
    assert!(kill_status.success(), "kill -TERM failed");

    let out = child.wait_with_output().expect("wait scry-cli watch --sock");
    assert_eq!(
        out.status.code(),
        Some(0),
        "watch --sock must exit 0 on SIGTERM; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Socket must be unlinked on shutdown.
    assert!(
        !sock_path.exists(),
        "watch socket must be unlinked on clean shutdown"
    );

    // Output must contain both the client_timeout alert and the final digest with steps == 1.
    let stdout_text = String::from_utf8(out.stdout).expect("stdout must be UTF-8");
    let lines: Vec<Value> = stdout_text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON line from watch --sock"))
        .collect();
    assert!(
        lines
            .iter()
            .any(|v| v["action"] == "warn_ingest_error" && v["reason"] == "client_timeout"),
        "expected client_timeout alert for slowloris client, got {lines:?}"
    );
    let final_digest = lines.last().expect("final digest line in --sock mode");
    assert_eq!(
        final_digest["steps"].as_u64(),
        Some(1),
        "final digest in --sock mode must contain healthy client's node: {final_digest}"
    );
}
