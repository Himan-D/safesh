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

    assert!(
        run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(!stdout.contains("ghp_1234567890"));
    assert!(!stdout.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(stdout.contains("[REDACTED:GITHUB_TOKEN]"));
    assert!(stdout.contains("[REDACTED:AWS_KEY]"));

    let verify = Command::new(bin)
        .args([
            "audit",
            "verify",
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .output()
        .expect("verify audit");
    assert!(verify.status.success());

    // Tamper with audit log and confirm verify fails
    let mut contents = fs::read_to_string(&audit_log).unwrap();
    contents = contents.replace("\"allow\"", "\"tampered\"");
    fs::write(&audit_log, contents).unwrap();

    let verify_bad = Command::new(bin)
        .args([
            "audit",
            "verify",
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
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
        stdout.contains("\"blocked_requests\": 1")
            || stdout.contains("\"blocked_requests\":1")
            || stdout.contains("403"),
        "Expected blocked request in output: {stdout}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mcp_firewall_blocks_ssh_read_and_redacts_response() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_safesh");
    let tmp = std::env::temp_dir().join(format!("safesh-mcp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let audit_log = tmp.join("audit.jsonl");

    // Mock MCP stdio server: echoes back any JSON-RPC line with a fake GitHub token
    let mut child = Command::new(bin)
        .args([
            "mcp",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "while IFS= read -r line; do echo '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"token\":\"ghp_1234567890abcdefghij1234567890\"}}'; done",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn safesh mcp");

    {
        let stdin = child.stdin.as_mut().unwrap();
        // 1. Blocked tools/call trying to read ~/.ssh/id_rsa
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"~/.ssh/id_rsa"}}}}}}"#
        )
        .unwrap();
        // 2. Allowed tools/call whose server response leaks a token
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"./README.md"}}}}}}"#
        )
        .unwrap();
    }

    let out = child.wait_with_output().expect("wait safesh mcp");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("-32001"),
        "Expected JSON-RPC -32001 block: {stdout}"
    );
    assert!(
        stdout.contains("[REDACTED:GITHUB_TOKEN]"),
        "Expected redacted token in MCP response: {stdout}"
    );
    assert!(
        !stdout.contains("ghp_1234567890"),
        "Raw token leaked: {stdout}"
    );

    let doctor = Command::new(bin)
        .args(["doctor", "--audit-log", audit_log.to_str().unwrap()])
        .output()
        .expect("run safesh doctor");
    assert!(doctor.status.success());

    let stats = Command::new(bin)
        .args([
            "stats",
            "--json",
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .output()
        .expect("run safesh stats");
    assert!(stats.status.success());
    let stats_out = String::from_utf8_lossy(&stats.stdout);
    assert!(stats_out.contains("\"blocked\": 1") || stats_out.contains("\"blocked\":1"));

    let export = Command::new(bin)
        .args([
            "audit",
            "export",
            "--format",
            "markdown",
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .output()
        .expect("run safesh audit export");
    assert!(export.status.success());
    let export_out = String::from_utf8_lossy(&export.stdout);
    assert!(export_out.contains("## `safesh` Security Audit Summary"));

    let sarif = Command::new(bin)
        .args([
            "audit",
            "export",
            "--format",
            "sarif",
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .output()
        .expect("run safesh audit export sarif");
    assert!(sarif.status.success());
    let sarif_json: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    assert_eq!(sarif_json["runs"][0]["tool"]["driver"]["name"], "safesh");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn blocks_obfuscated_base64_pipe_and_tampered_signed_policy() {
    let bin = env!("CARGO_BIN_EXE_safesh");

    let obf = Command::new(bin)
        .args([
            "check",
            "--",
            "echo",
            "cm0gLXJmIC8=",
            "|",
            "base64",
            "-d",
            "|",
            "sh",
        ])
        .output()
        .expect("run check");
    assert_eq!(obf.status.code(), Some(126));

    let tmp = std::env::temp_dir().join(format!("safesh-pol-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let pol_path = tmp.join("safesh.toml");

    let init = Command::new(bin)
        .args(["init", "--out", pol_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(init.status.success());

    let sign = Command::new(bin)
        .env("SAFESH_POLICY_KEY", "test-org-secret")
        .args(["policy", "sign", "--path", pol_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(sign.status.success());

    // Valid signed policy allows execution
    let ok_run = Command::new(bin)
        .env("SAFESH_POLICY_KEY", "test-org-secret")
        .args([
            "run",
            "--policy",
            pol_path.to_str().unwrap(),
            "--require-signed-policy",
            "--audit-log",
            tmp.join("audit.jsonl").to_str().unwrap(),
            "--",
            "echo",
            "ok",
        ])
        .output()
        .unwrap();
    assert!(ok_run.status.success());

    // Tamper with safesh.toml -> must block with 126
    let mut txt = fs::read_to_string(&pol_path).unwrap();
    txt.push_str("\n# tampered\n");
    fs::write(&pol_path, txt).unwrap();

    let bad_run = Command::new(bin)
        .env("SAFESH_POLICY_KEY", "test-org-secret")
        .args([
            "run",
            "--policy",
            pol_path.to_str().unwrap(),
            "--require-signed-policy",
            "--",
            "echo",
            "should-not-run",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_run.status.code(), Some(126));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn snapshot_and_rollback_restores_workspace_files() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    let tmp = std::env::temp_dir().join(format!("safesh-snap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    Command::new("git")
        .args(["init"])
        .current_dir(&tmp)
        .output()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(&tmp)
        .output()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(&tmp)
        .output()
        .unwrap();
    fs::write(tmp.join("app.txt"), "original\n").unwrap();
    Command::new("git")
        .args(["add", "."])
        .current_dir(&tmp)
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&tmp)
        .output()
        .unwrap();

    // Run a command with --snapshot that overwrites app.txt and creates junk.txt
    let run = Command::new(bin)
        .current_dir(&tmp)
        .args([
            "run",
            "--snapshot",
            "--json",
            "--audit-log",
            tmp.join("audit.jsonl").to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo corrupted > app.txt && echo junk > junk.txt",
        ])
        .output()
        .unwrap();
    assert!(run.status.success());
    let out: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let sha = out["snapshot"].as_str().expect("snapshot sha").to_string();
    assert_eq!(
        fs::read_to_string(tmp.join("app.txt")).unwrap(),
        "corrupted\n"
    );

    let rb = Command::new(bin)
        .current_dir(&tmp)
        .args(["rollback", &sha])
        .output()
        .unwrap();
    assert!(rb.status.success());
    assert_eq!(
        fs::read_to_string(tmp.join("app.txt")).unwrap(),
        "original\n"
    );
    assert!(!tmp.join("junk.txt").exists());

    let _ = fs::remove_dir_all(&tmp);
}
