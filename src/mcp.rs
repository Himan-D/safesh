use crate::audit;
use crate::policy::{expand_path, Decision, Policy};
use crate::redact::redact_text;
use crate::sandbox::build_sandboxed_command;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::Stdio;
use std::thread;

fn check_mcp_request(req: &Value, policy: &Policy, cwd: &Path) -> Option<String> {
    let method = req.get("method").and_then(|m| m.as_str())?;
    if method != "tools/call" {
        return None;
    }
    let params = req.get("params")?;
    let serialized_args = params.to_string();

    // 1. Check command-style arguments against exec deny_patterns
    if let Ok(Decision::Deny(reason)) = policy.evaluate_command(&serialized_args) {
        return Some(reason);
    }

    // 2. Check for sensitive read paths (e.g. ~/.ssh, ~/.aws, .env, *.pem, id_rsa)
    for raw in &policy.fs.deny_read {
        let expanded = expand_path(raw, cwd);
        let exp_str = expanded.to_string_lossy();
        if serialized_args.contains(raw.as_str()) || serialized_args.contains(exp_str.as_ref()) {
            return Some(format!("Access to protected path '{raw}' denied by policy"));
        }
    }
    let low = serialized_args.to_lowercase();
    for sensitive in [".env", "id_rsa", "id_ed25519", ".pem", "credentials.json"] {
        if low.contains(sensitive) {
            return Some(format!(
                "Access to sensitive file matching '{sensitive}' denied by policy"
            ));
        }
    }
    None
}

pub fn run_mcp_firewall(
    cmd: &[String],
    policy: &Policy,
    cwd: &Path,
    audit_path: &Path,
    strict: bool,
) -> Result<i32, String> {
    let (mut command, _backend) = build_sandboxed_command(cmd, policy, cwd, strict, None)?;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn MCP server: {e}"))?;

    let mut child_stdin = child.stdin.take().ok_or("Failed to open child stdin")?;
    let child_stdout = child.stdout.take().ok_or("Failed to open child stdout")?;
    let child_stderr = child.stderr.take().ok_or("Failed to open child stderr")?;

    // Forward & redact child stderr -> parent stderr
    let err_thread = thread::spawn(move || {
        let mut reader = BufReader::new(child_stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let (redacted, _) = redact_text(&line);
            let _ = std::io::stderr().write_all(redacted.as_bytes());
            let _ = std::io::stderr().flush();
            line.clear();
        }
    });

    // Forward & redact child stdout -> parent stdout
    let audit_out = audit_path.to_path_buf();
    let cwd_out = cwd.to_path_buf();
    let out_thread = thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let (redacted, hits) = redact_text(&line);
            if hits > 0 {
                let _ = audit::append_entry(
                    &audit_out,
                    &cwd_out,
                    "mcp:response",
                    "redacted",
                    "mcp-stdio",
                    0,
                    0,
                    hits,
                );
            }
            let _ = std::io::stdout().write_all(redacted.as_bytes());
            let _ = std::io::stdout().flush();
            line.clear();
        }
    });

    // Read parent stdin (JSON-RPC lines from AI client), enforce policy, forward allowed
    let stdin = std::io::stdin();
    let mut in_reader = BufReader::new(stdin.lock());
    let mut in_line = String::new();
    while in_reader.read_line(&mut in_line).unwrap_or(0) > 0 {
        let trimmed = in_line.trim();
        if !trimmed.is_empty() {
            if let Ok(req) = serde_json::from_str::<Value>(trimmed) {
                if let Some(reason) = check_mcp_request(&req, policy, cwd) {
                    let tool_name = req
                        .pointer("/params/name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let _ = audit::append_entry(
                        audit_path,
                        cwd,
                        &format!("mcp:tools/call:{tool_name}"),
                        "deny",
                        "mcp-stdio",
                        -32001,
                        0,
                        0,
                    );
                    if let Some(id) = req.get("id") {
                        let err_resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32001,
                                "message": format!("[safesh] Blocked MCP tool call '{tool_name}': {reason}")
                            }
                        });
                        let _ = writeln!(std::io::stdout(), "{err_resp}");
                        let _ = std::io::stdout().flush();
                    }
                    in_line.clear();
                    continue;
                }
                if req.get("method").and_then(|m| m.as_str()) == Some("tools/call") {
                    let tool_name = req
                        .pointer("/params/name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let _ = audit::append_entry(
                        audit_path,
                        cwd,
                        &format!("mcp:tools/call:{tool_name}"),
                        "allow",
                        "mcp-stdio",
                        0,
                        0,
                        0,
                    );
                }
            }
        }
        if child_stdin.write_all(in_line.as_bytes()).is_err() || child_stdin.flush().is_err() {
            break;
        }
        in_line.clear();
    }

    drop(child_stdin);
    let status = child.wait().map_err(|e| format!("MCP wait error: {e}"))?;
    let _ = out_thread.join();
    let _ = err_thread.join();
    Ok(status.code().unwrap_or(0))
}
