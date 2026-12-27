use std::fs;
use std::process::Command;

#[test]
fn blocks_shell_quoting_and_backslash_evasions() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    for evasive in [r#"r""m -rf /"#, r"r''m -rf /", r"r\m -rf /"] {
        let out = Command::new(bin)
            .args(["check", "--", evasive])
            .output()
            .expect("run safesh check");
        assert_eq!(
            out.status.code(),
            Some(126),
            "Failed to block evasion: {evasive}"
        );
    }
}

#[test]
fn custom_redact_pattern_and_entropy_detector_work() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    let tmp = std::env::temp_dir().join(format!("safesh-redact-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let pol_path = tmp.join("safesh.toml");
    fs::write(
        &pol_path,
        r#"[redact]
extra_patterns = ['CORP_SECRET_[A-Z0-9]{8}']
entropy_threshold = 4.2
"#,
    )
    .unwrap();

    let run = Command::new(bin)
        .args([
            "run",
            "--policy",
            pol_path.to_str().unwrap(),
            "--json",
            "--audit-log",
            tmp.join("audit.jsonl").to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo CORP_SECRET_ABCD1234 xK9mP2vQ8nL4zR7wT1yB6cN0",
        ])
        .output()
        .unwrap();
    assert!(run.status.success());
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("[REDACTED:CUSTOM]"), "stdout: {stdout}");
    assert!(
        stdout.contains("[REDACTED:HIGH_ENTROPY]"),
        "stdout: {stdout}"
    );
    assert!(!stdout.contains("CORP_SECRET_ABCD1234"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn shim_command_creates_executable_wrappers() {
    let bin = env!("CARGO_BIN_EXE_safesh");
    let tmp = std::env::temp_dir().join(format!("safesh-shim-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let out = Command::new(bin)
        .args(["shim", "--dir", tmp.to_str().unwrap(), "--bins", "git,curl"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(tmp.join("git").exists());
    let content = fs::read_to_string(tmp.join("git")).unwrap();
    assert!(content.contains("run --strict --"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mcp_blocks_dotenv_and_pem_reads() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_safesh");
    let tmp = std::env::temp_dir().join(format!("safesh-dotenv-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let audit_log = tmp.join("audit.jsonl");

    let mut child = Command::new(bin)
        .args([
            "mcp",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "cat >/dev/null",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":".env.production"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"./certs/server.pem"}}}}}}"#
        )
        .unwrap();
    }

    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(".env"), "Expected .env block: {stdout}");
    assert!(stdout.contains(".pem"), "Expected .pem block: {stdout}");
    let _ = fs::remove_dir_all(&tmp);
}
