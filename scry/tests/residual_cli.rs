//! Tycho's frozen interface for the `scry` binary:
//! `scry residual --forecast FORECAST.json --head COMMIT`, run inside a checkout holding the
//! commit and its parent, prints exactly one JSON object on stdout.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "user.name=scry-test",
            "-c",
            "user.email=scry-test@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write(repo: &Path, rel: &str, body: &str) {
    let p = repo.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

#[test]
fn scry_residual_head_prints_exactly_one_json_object() {
    let repo = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("scry-residual-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo);
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    for m in ["alpha", "beta", "gamma"] {
        write(&repo, &format!("{m}/src/lib.rs"), "pub fn f() {}\n");
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-q", "-m", m]);
    }
    let parent = git(&repo, &["rev-parse", "HEAD"]);
    write(&repo, "alpha/src/lib.rs", "pub fn f() { let _ = 1; }\n");
    git(&repo, &["commit", "-qam", "edit"]);
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    let fc = repo.join("FORECAST.json");
    std::fs::write(
        &fc,
        format!(
            "{{\"schema_version\":\"efference-forecast/1\",\"base\":\"{parent}\",\"files\":[\"beta/src/lib.rs\"],\"invariants\":[]}}"
        ),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scry"))
        .current_dir(&repo)
        .args(["residual", "--forecast", "FORECAST.json", "--head", &commit])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("spawn scry");
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let mut stream = serde_json::Deserializer::from_str(&text).into_iter::<Value>();
    let v = stream.next().unwrap().unwrap();
    assert!(
        stream.next().is_none(),
        "more than one JSON value on stdout"
    );
    assert!(v["surprise"].is_array() && !v["surprise"].as_array().unwrap().is_empty());
    assert!(v["slack"].is_array());
    assert_eq!(v["vacuous"], false);
    for k in ["total", "forecast_reach", "observed_reach"] {
        assert!(v["timing_ms"][k].is_number(), "timing_ms.{k}");
    }
    let _ = std::fs::remove_dir_all(&repo);
}
