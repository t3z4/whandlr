//! Regression tests for the CLI binary: token revoke must not report
//! success for a token that does not exist, and `doctor --json` must
//! print exactly one JSON document on every path.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "whandlr-cli-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run(dir: &PathBuf, json: bool, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_whandlr"));
    command.arg("--data-dir").arg(dir);
    if json {
        command.arg("--json");
    }
    command.args(args);
    command.output().expect("run whandlr")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn parse_single_json(output: &Output) -> serde_json::Value {
    let text = stdout_text(output);
    serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("stdout must be exactly one JSON document ({e}): {text}"))
}

#[test]
fn revoke_of_a_missing_token_fails_honestly() {
    let dir = temp_dir("revoke-ghost");
    let created = run(&dir, false, &["token", "create", "--scope", "admin"]);
    assert!(
        created.status.success(),
        "create: {}",
        stdout_text(&created)
    );
    let raw = stdout_text(&created).trim().to_owned();

    // Json mode: one error envelope, non-zero exit, no revoked claim.
    let ghost = run(&dir, true, &["token", "revoke", "wh_never_existed_123"]);
    assert!(!ghost.status.success(), "ghost revoke must fail");
    let doc = parse_single_json(&ghost);
    assert_eq!(doc["ok"], false, "ghost revoke doc: {doc}");
    let message = doc["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("token not found"), "message: {message}");

    // Plain mode: a clear message on stderr and a non-zero exit.
    let ghost_plain = run(&dir, false, &["token", "revoke", "wh_never_existed_123"]);
    assert!(!ghost_plain.status.success());
    let stderr = String::from_utf8_lossy(&ghost_plain.stderr).into_owned();
    assert!(stderr.contains("token not found"), "stderr: {stderr}");
    assert!(
        !stdout_text(&ghost_plain).contains("token revoked"),
        "plain ghost revoke must not claim success"
    );

    // The real token still revokes exactly as before.
    let real = run(&dir, true, &["token", "revoke", &raw]);
    assert!(real.status.success(), "real revoke: {}", stdout_text(&real));
    let doc = parse_single_json(&real);
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["revoked"], true);
    // And revoking it a second time is a missing token again.
    let twice = run(&dir, true, &["token", "revoke", &raw]);
    assert!(!twice.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_json_prints_one_document_on_failure_and_success() {
    // Failing path: a corrupt store file makes a check fail.
    let dir = temp_dir("doctor-fail");
    std::fs::write(dir.join("whandlr.db"), b"garbage-not-sqlite").expect("plant corrupt db");
    let failed = run(&dir, true, &["doctor"]);
    assert!(!failed.status.success(), "doctor must exit non-zero");
    let doc = parse_single_json(&failed);
    assert_eq!(doc["ok"], false, "failing doctor doc: {doc}");
    let message = doc["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("doctor"), "message: {message}");

    // Plain mode on the same data dir keeps its line output and exit.
    let plain = run(&dir, false, &["doctor"]);
    assert!(!plain.status.success());
    assert!(
        stdout_text(&plain).contains("[fail]"),
        "plain doctor: {}",
        stdout_text(&plain)
    );

    // Passing path: an empty data dir yields one ok document, exit 0.
    let ok_dir = temp_dir("doctor-ok");
    let passed = run(&ok_dir, true, &["doctor"]);
    assert!(
        passed.status.success(),
        "doctor ok path: {}",
        stdout_text(&passed)
    );
    let doc = parse_single_json(&passed);
    assert_eq!(doc["ok"], true);
    assert!(doc["data"]["checks"].is_array());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&ok_dir);
}
