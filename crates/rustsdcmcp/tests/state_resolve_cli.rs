//! `rustsdcmcp state resolve` is reachable from the binary and needs no config.

use std::process::Command;

#[test]
fn state_resolve_refuses_a_wrong_confirmation_from_the_binary() {
    let operation = "99c21bcdbc0ad34940cfdb6ed561dbdb971589534c14cad6a77c66b954b524cb";
    let output = Command::new(env!("CARGO_BIN_EXE_rustsdcmcp"))
        .args([
            "state",
            "resolve",
            "--state-file",
            "/nonexistent/changeset-state.json",
            "--operation-id",
            operation,
            "--disposition",
            "committed",
            "--confirmation",
            "wrong",
        ])
        .output()
        .expect("spawn rustsdcmcp");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("RESOLVED <operation-id> AS"), "{stderr}");
}

#[test]
fn state_resolve_accepts_the_approval_digest_key_file_flag() {
    let operation = "99c21bcdbc0ad34940cfdb6ed561dbdb971589534c14cad6a77c66b954b524cb";
    let output = Command::new(env!("CARGO_BIN_EXE_rustsdcmcp"))
        .args([
            "state",
            "resolve",
            "--state-file",
            "/nonexistent/changeset-state.json",
            "--operation-id",
            operation,
            "--disposition",
            "committed",
            "--confirmation",
            "wrong",
            "--approval-digest-key-file",
            "/nonexistent/approval-digest.key",
        ])
        .output()
        .expect("spawn rustsdcmcp");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    // Clap accepted the flag and the shared runner tried to load the key.
    assert!(stderr.contains("approval digest key"), "{stderr}");
}
