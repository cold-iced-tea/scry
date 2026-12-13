use std::process::Command;

fn run_headless(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_scry-cli"))
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("spawn scry-cli binary")
}

#[test]
fn scry_cli_help_and_version_exit_zero_headless() {
    let cases: &[(&[&str], &str)] = &[
        (&["--help"], "USAGE:"),
        (&["-h"], "USAGE:"),
        (&["help"], "USAGE:"),
        (&["--version"], "scry-cli "),
        (&["-V"], "scry-cli "),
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
        (&["watch", "-h"], "--threshold"),
    ];

    for (args, expected_substr) in cases {
        let out = run_headless(args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "scry-cli {args:?} exited with {:?}; stderr={stderr:?}",
            out.status.code()
        );
        assert!(
            !stdout.trim().is_empty(),
            "scry-cli {args:?} produced empty stdout"
        );
        assert!(
            stdout.contains(expected_substr),
            "scry-cli {args:?} stdout missing {expected_substr:?}: {stdout}"
        );
        assert!(
            stderr.is_empty(),
            "scry-cli {args:?} unexpectedly wrote to stderr: {stderr}"
        );
    }
}

#[test]
fn scry_cli_invalid_flag_exits_two() {
    let out = run_headless(&["--definitely-not-a-flag"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&out.stderr).trim().is_empty(),
        "expected usage message on stderr for invalid flag"
    );
}
