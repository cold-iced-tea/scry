use std::process::Command;

fn run_headless(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_scry"))
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("spawn scry binary")
}

#[test]
fn scry_help_and_version_exit_zero_headless() {
    let cases: &[(&[&str], &str)] = &[
        (&["--help"], "USAGE:"),
        (&["-h"], "USAGE:"),
        (&["help"], "USAGE:"),
        (&["--version"], "scry "),
        (&["-V"], "scry "),
        (&["query", "--help"], "blast-radius"),
        (&["query", "-h"], "blast-radius"),
        (&["query", "blast-radius", "--help"], "blast-radius"),
        (&["help", "query"], "blast-radius"),
        (&["dom", "--help"], "check-diff"),
        (&["dom", "-h"], "check-diff"),
        (&["digest", "--help"], "check-diff"),
        (&["dom", "repo", "--help"], "check-diff"),
        (&["dom", "check-diff", "--help"], "check-diff"),
        (&["help", "dom"], "check-diff"),
        (&["watch", "--help"], "--threshold"),
        (&["repo", "--help"], "--commits"),
        (&["lean", "--help"], "--demo"),
        (&["raft", "--help"], "USAGE:"),
        (&["siege", "--help"], "USAGE:"),
    ];

    for (args, expected_substr) in cases {
        let out = run_headless(args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "scry {args:?} exited with {:?}; stderr={stderr:?}",
            out.status.code()
        );
        assert!(
            !stdout.trim().is_empty(),
            "scry {args:?} produced empty stdout"
        );
        assert!(
            stdout.contains(expected_substr),
            "scry {args:?} stdout missing {expected_substr:?}: {stdout}"
        );
        assert!(
            stderr.is_empty(),
            "scry {args:?} unexpectedly wrote to stderr: {stderr}"
        );
    }
}

#[test]
fn scry_invalid_flag_exits_two() {
    let out = run_headless(&["--definitely-not-a-flag"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&out.stderr).trim().is_empty(),
        "expected usage message on stderr for invalid flag"
    );
}
