use std::fs;
use std::process::Command;

#[test]
fn blocks_destructive_rm_rf_root() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    let out = Command::new(bin)
        .args(["check", "--", "rm", "-rf", "/"])
        .output()
        .expect("run safesh check");
    assert_eq!(out.status.code(), Some(126));
}

#[test]
fn redacts_secrets_and_logs_verifiable_audit_chain() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    let tmp = std::env::temp_dir().join(format!("safesh-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let audit_log = tmp.join("audit.jsonl");

    let run = Command::new(bin)
        .args([
            "run",
            "--json",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo token=ghp_1234567890abcdefghij1234567890 aws=AKIAIOSFODNN7EXAMPLE",
        ])
        .output()
        .expect("run safesh");

    assert!(run.status.success(), "stderr: {}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(!stdout.contains("ghp_1234567890"));
    assert!(!stdout.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(stdout.contains("[REDACTED:GITHUB_TOKEN]"));
    assert!(stdout.contains("[REDACTED:AWS_KEY]"));

    let verify = Command::new(bin)
        .args(["audit", "verify", "--audit-log", audit_log.to_str().unwrap()])
        .output()
        .expect("verify audit");
    assert!(verify.status.success());

    // Tamper with audit log and confirm verify fails
    let mut contents = fs::read_to_string(&audit_log).unwrap();
    contents = contents.replace("\"allow\"", "\"tampered\"");
    fs::write(&audit_log, contents).unwrap();

    let verify_bad = Command::new(bin)
        .args(["audit", "verify", "--audit-log", audit_log.to_str().unwrap()])
        .output()
        .expect("verify tampered");
    assert!(!verify_bad.status.success());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn hook_command_outputs_valid_claude_code_json() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    let out = Command::new(bin)
        .args(["hook", "--format", "claude-code"])
        .output()
        .expect("run safesh hook");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PreToolUse"));
    assert!(stdout.contains("safesh check"));
}

#[test]
fn allowlist_proxy_blocks_unauthorized_domain() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    let tmp = std::env::temp_dir().join(format!("safesh-proxy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let audit_log = tmp.join("audit.jsonl");

    // Use python3 or curl via HTTP_PROXY injected by safesh --allow-domain crates.io
    let run = Command::new(bin)
        .args([
            "run",
            "--json",
            "--allow-domain",
            "crates.io",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "curl -sS -o /dev/null -w '%{http_code}' -x \"$HTTP_PROXY\" http://evil.example.com || true",
        ])
        .output()
        .expect("run allowlist proxy test");

    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("\"blocked_requests\": 1") || stdout.contains("\"blocked_requests\":1") || stdout.contains("403"),
        "Expected blocked request in output: {stdout}"
    );
    let _ = fs::remove_dir_all(&tmp);
}
