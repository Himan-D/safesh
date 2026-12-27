mod audit;
mod landlock;
mod mcp;
mod policy;
mod proxy;
mod redact;
mod sandbox;
mod shim;
mod snapshot;

use clap::{Parser, Subcommand};
use policy::{Decision, Policy};
use sandbox::{build_seatbelt_profile, detect_backend, execute_sandboxed, Backend};
use serde_json::json;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "safesh",
    version,
    about = "Zero-trust OS-enforced sandbox, secret-redacting proxy, and hash-chained audit log for AI agents."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command inside the OS sandbox with policy checks, env scrubbing, secret redaction, and audit logging
    Run {
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        allow_net: bool,
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,
        #[arg(long = "rw")]
        extra_rw: Vec<String>,
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        require_signed_policy: bool,
        #[arg(long)]
        snapshot: bool,
        #[arg(long, short = 'y')]
        yes: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Dry-run policy evaluation and print the sandbox profile without executing
    Check {
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        allow_net: bool,
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Generate a ready-to-paste AI agent hook config (e.g. Claude Code PreToolUse)
    Hook {
        #[arg(long, default_value = "claude-code")]
        format: String,
    },
    /// Wrap any stdio MCP server with a JSON-RPC tool-call firewall & secret redactor
    Mcp {
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Restore workspace files to a pre-execution snapshot tree SHA
    Rollback {
        /// Snapshot tree SHA printed by `safesh run --snapshot`
        tree_sha: String,
    },
    /// Generate PATH shims so any agent automatically routes tools through safesh
    Shim {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, value_delimiter = ',', default_value = "git,curl,wget,rm")]
        bins: Vec<String>,
    },
    /// Check OS sandbox backends (bwrap, Landlock, Seatbelt) and audit log integrity
    Doctor {
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Summarize executions, blocked commands, and redacted secrets from the audit log
    Stats {
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a starter safesh.toml in the current directory
    Init {
        #[arg(long, default_value = "safesh.toml")]
        out: PathBuf,
    },
    /// Inspect or cryptographically verify the hash-chained audit log
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Sign or verify safesh.toml so AI agents cannot weaken their own policy
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Write safesh.toml.sig using SAFESH_POLICY_KEY (or --key)
    Sign {
        #[arg(long, default_value = "safesh.toml")]
        path: PathBuf,
        #[arg(long)]
        key: Option<String>,
    },
    /// Verify safesh.toml against safesh.toml.sig
    Verify {
        #[arg(long, default_value = "safesh.toml")]
        path: PathBuf,
        #[arg(long)]
        key: Option<String>,
    },
    /// Pull an org-managed safesh.toml (and optional .sig) from a URL
    Pull {
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "safesh.toml")]
        out: PathBuf,
    },
    /// Show how a policy file differs from built-in zero-trust defaults
    Diff {
        #[arg(long, default_value = "safesh.toml")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuditAction {
    /// Show the last N audit entries
    Tail {
        #[arg(short = 'n', default_value_t = 20)]
        n: usize,
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Verify SHA-256 hash chain integrity of the audit log
    Verify {
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Export audit summary as Markdown (great for CI $GITHUB_STEP_SUMMARY) or JSON
    Export {
        #[arg(long, default_value = "markdown")]
        format: String,
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Ship audit entries to a SIEM / webhook endpoint (HTTP POST JSON)
    Ship {
        #[arg(long)]
        webhook: String,
        #[arg(short = 'n', default_value_t = 100)]
        n: usize,
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
}

fn confirm_prompt(reason: &str, cmd_line: &str) -> bool {
    if !io::stdin().is_terminal() {
        return false;
    }
    eprint!("[safesh] Confirmation required ({reason}) for `{cmd_line}` [y/N]: ");
    let _ = io::stderr().flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return false;
    }
    matches!(input.trim().to_lowercase().as_str(), "y" | "yes")
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    match cli.command {
        Commands::Init { out } => {
            if out.exists() {
                eprintln!("{} already exists.", out.display());
                return ExitCode::from(1);
            }
            if let Err(e) = std::fs::write(&out, Policy::starter_toml()) {
                eprintln!("Failed to write {}: {e}", out.display());
                return ExitCode::from(1);
            }
            println!("✓ Created {}", out.display());
            ExitCode::SUCCESS
        }

        Commands::Hook { format } => {
            if format == "claude-code" {
                let cfg = json!({
                    "hooks": {
                        "PreToolUse": [{
                            "matcher": "Bash",
                            "hooks": [{
                                "type": "command",
                                "command": "safesh check -- \"$CLAUDE_TOOL_INPUT_COMMAND\""
                            }]
                        }]
                    }
                });
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap());
            } else {
                println!("safesh run --strict --json -- <command>");
            }
            ExitCode::SUCCESS
        }

        Commands::Mcp {
            policy: policy_path,
            strict,
            audit_log,
            cmd,
        } => {
            let pol = match Policy::load(policy_path.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Policy error: {e}");
                    return ExitCode::from(2);
                }
            };
            let audit_path = audit_log.unwrap_or_else(audit::default_audit_path);
            match mcp::run_mcp_firewall(&cmd, &pol, &cwd, &audit_path, strict) {
                Ok(code) => ExitCode::from(code as u8),
                Err(e) => {
                    eprintln!("[safesh] MCP firewall error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Rollback { tree_sha } => match snapshot::restore_snapshot(&cwd, &tree_sha) {
            Ok(()) => {
                println!("✓ Rolled back workspace to snapshot {tree_sha}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[safesh] Rollback failed: {e}");
                ExitCode::from(1)
            }
        },

        Commands::Shim { dir, bins } => {
            let shim_dir = dir.unwrap_or_else(shim::default_shim_dir);
            match shim::init_shims(&shim_dir, &bins) {
                Ok(created) => {
                    println!(
                        "✓ Created {} shim(s) in {}: {}",
                        created.len(),
                        shim_dir.display(),
                        created.join(", ")
                    );
                    println!(
                        "Add to your shell or agent env:\n  export PATH=\"{}:$PATH\"",
                        shim_dir.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[safesh] Shim error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Doctor { audit_log } => {
            let backend = detect_backend();
            let audit_path = audit_log.unwrap_or_else(audit::default_audit_path);
            println!("OS:               {}", std::env::consts::OS);
            println!("Active Backend:   {}", backend.as_str());
            if cfg!(target_os = "linux") {
                println!(
                    "Landlock ABI:     {}",
                    landlock::probe_abi()
                        .map(|v| format!("v{v}"))
                        .unwrap_or_else(|| "unavailable".to_string())
                );
            }
            match audit::verify_chain(&audit_path) {
                Ok(n) => println!(
                    "Audit Chain:      OK ({n} entries in {})",
                    audit_path.display()
                ),
                Err(e) => {
                    println!("Audit Chain:      FAILED ({e})");
                    return ExitCode::from(1);
                }
            }
            ExitCode::SUCCESS
        }

        Commands::Stats {
            audit_log,
            json: json_out,
        } => {
            let audit_path = audit_log.unwrap_or_else(audit::default_audit_path);
            let entries = match audit::tail_entries(&audit_path, 100_000) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Audit error: {e}");
                    return ExitCode::from(1);
                }
            };
            let total = entries.len();
            let denied = entries
                .iter()
                .filter(|e| e.decision.contains("deny") || e.decision == "denied")
                .count();
            let redactions: usize = entries.iter().map(|e| e.redactions).sum();
            if json_out {
                println!(
                    "{}",
                    json!({
                        "total_runs": total,
                        "blocked": denied,
                        "redactions": redactions,
                    })
                );
            } else {
                println!("Total Runs:       {total}");
                println!("Blocked / Denied: {denied}");
                println!("Secrets Redacted: {redactions}");
            }
            ExitCode::SUCCESS
        }

        Commands::Check {
            policy: policy_path,
            allow_net,
            allow_domains,
            cmd,
        } => {
            let mut pol = match Policy::load(policy_path.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Policy error: {e}");
                    return ExitCode::from(2);
                }
            };
            if allow_net {
                pol.net.mode = "allow".to_string();
            } else if !allow_domains.is_empty() {
                pol.net.mode = "allowlist".to_string();
                pol.net.allow_domains = allow_domains;
            }
            let cmd_line = cmd.join(" ");
            let decision = match pol.evaluate_command(&cmd_line) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Policy regex error: {e}");
                    return ExitCode::from(2);
                }
            };
            let backend = detect_backend();
            println!("Backend:  {}", backend.as_str());
            println!("Command:  {cmd_line}");
            println!("Decision: {decision:?}");
            println!("Net mode: {}", pol.net.mode);
            if backend == Backend::Seatbelt {
                let proxy_port = if pol.net.mode == "allowlist" {
                    Some(18080)
                } else {
                    None
                };
                println!(
                    "\n--- Generated Seatbelt Profile ---\n{}",
                    build_seatbelt_profile(&pol, &cwd, proxy_port)
                );
            }
            match decision {
                Decision::Deny(_) => ExitCode::from(126),
                _ => ExitCode::SUCCESS,
            }
        }

        Commands::Run {
            policy: policy_path,
            allow_net,
            allow_domains,
            extra_rw,
            allow_env,
            timeout,
            strict,
            require_signed_policy,
            snapshot: do_snapshot,
            yes,
            json: json_out,
            audit_log,
            cmd,
        } => {
            if require_signed_policy {
                let p = policy_path
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("safesh.toml"));
                let sig_path = PathBuf::from(format!("{}.sig", p.display()));
                let key = std::env::var("SAFESH_POLICY_KEY").unwrap_or_default();
                let Ok(expected) = std::fs::read_to_string(&sig_path) else {
                    eprintln!(
                        "[safesh] BLOCKED: Missing policy signature {}",
                        sig_path.display()
                    );
                    return ExitCode::from(126);
                };
                match Policy::verify_digest(&p, &key, &expected) {
                    Ok(true) => {}
                    _ => {
                        eprintln!("[safesh] BLOCKED: Policy signature mismatch on {} (possible tampering)", p.display());
                        return ExitCode::from(126);
                    }
                }
            }
            let mut pol = match Policy::load(policy_path.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Policy error: {e}");
                    return ExitCode::from(2);
                }
            };
            if allow_net {
                pol.net.mode = "allow".to_string();
            } else if !allow_domains.is_empty() {
                pol.net.mode = "allowlist".to_string();
                pol.net.allow_domains = allow_domains;
            }
            for p in extra_rw {
                pol.fs.allow_write.push(p);
            }
            for var in allow_env {
                pol.env.passthrough.push(var);
            }
            if let Some(t) = timeout {
                pol.limits.timeout_secs = t;
            }

            let cmd_line = cmd.join(" ");
            let audit_path = audit_log.unwrap_or_else(audit::default_audit_path);
            let decision = match pol.evaluate_command(&cmd_line) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Policy error: {e}");
                    return ExitCode::from(2);
                }
            };

            let decision_label = match &decision {
                Decision::Deny(reason) => {
                    let _ = audit::append_entry(
                        &audit_path,
                        &cwd,
                        &cmd_line,
                        "deny",
                        detect_backend().as_str(),
                        126,
                        0,
                        0,
                    );
                    if json_out {
                        println!(
                            "{}",
                            json!({"decision": "deny", "reason": reason, "exit_code": 126})
                        );
                    } else {
                        eprintln!("[safesh] BLOCKED: {reason}");
                    }
                    return ExitCode::from(126);
                }
                Decision::Confirm(reason) => {
                    let approved = yes || confirm_prompt(reason, &cmd_line);
                    if !approved {
                        let _ = audit::append_entry(
                            &audit_path,
                            &cwd,
                            &cmd_line,
                            "confirm_denied",
                            detect_backend().as_str(),
                            126,
                            0,
                            0,
                        );
                        if json_out {
                            println!(
                                "{}",
                                json!({"decision": "confirm_denied", "reason": reason, "exit_code": 126})
                            );
                        } else {
                            eprintln!("[safesh] DENIED (confirmation required): {reason}");
                        }
                        return ExitCode::from(126);
                    }
                    "confirm_approved"
                }
                Decision::Allow => "allow",
            };

            let snapshot_sha = if do_snapshot {
                match snapshot::create_snapshot(&cwd) {
                    Ok(sha) => {
                        if !json_out {
                            eprintln!("[safesh] Snapshot saved: {sha} (undo with `safesh rollback {sha}`)");
                        }
                        Some(sha)
                    }
                    Err(e) => {
                        eprintln!("[safesh] Snapshot error: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                None
            };

            match execute_sandboxed(&cmd, &pol, &cwd, strict, !json_out) {
                Ok(res) => {
                    let _ = audit::append_entry(
                        &audit_path,
                        &cwd,
                        &cmd_line,
                        decision_label,
                        res.backend.as_str(),
                        res.exit_code,
                        res.duration_ms,
                        res.redactions,
                    );
                    if json_out {
                        println!(
                            "{}",
                            json!({
                                "decision": decision_label,
                                "backend": res.backend.as_str(),
                                "exit_code": res.exit_code,
                                "timed_out": res.timed_out,
                                "duration_ms": res.duration_ms,
                                "redactions": res.redactions,
                                "blocked_requests": res.blocked_requests,
                                "snapshot": snapshot_sha,
                                "stdout": res.stdout,
                                "stderr": res.stderr,
                            })
                        );
                    } else if res.timed_out {
                        eprintln!(
                            "[safesh] Command timed out after {}s",
                            pol.limits.timeout_secs
                        );
                    }
                    ExitCode::from(res.exit_code as u8)
                }
                Err(e) => {
                    eprintln!("[safesh] Sandbox error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Audit { action } => match action {
            AuditAction::Tail { n, audit_log } => {
                let path = audit_log.unwrap_or_else(audit::default_audit_path);
                match audit::tail_entries(&path, n) {
                    Ok(entries) => {
                        for e in entries {
                            println!(
                                "{} | {:<16} | {:<8} | exit={:<3} | redact={} | {}",
                                e.timestamp,
                                e.decision,
                                e.backend,
                                e.exit_code,
                                e.redactions,
                                e.command
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("Audit error: {e}");
                        ExitCode::from(1)
                    }
                }
            }
            AuditAction::Verify { audit_log } => {
                let path = audit_log.unwrap_or_else(audit::default_audit_path);
                match audit::verify_chain(&path) {
                    Ok(count) => {
                        println!(
                            "✓ Audit chain valid ({count} entries verified in {})",
                            path.display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("✗ Audit verification failed: {e}");
                        ExitCode::from(1)
                    }
                }
            }
            AuditAction::Export { format, audit_log } => {
                let path = audit_log.unwrap_or_else(audit::default_audit_path);
                let entries = match audit::tail_entries(&path, 100_000) {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("Audit error: {e}");
                        return ExitCode::from(1);
                    }
                };
                if format == "json" {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".to_string())
                    );
                } else if format == "sarif" {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&audit::export_sarif(&entries))
                            .unwrap_or_default()
                    );
                } else {
                    let total = entries.len();
                    let denied = entries
                        .iter()
                        .filter(|e| e.decision.contains("deny") || e.decision == "denied")
                        .count();
                    let redactions: usize = entries.iter().map(|e| e.redactions).sum();
                    println!("## `safesh` Security Audit Summary\n");
                    println!("- **Total Executions:** {total}");
                    println!("- **Blocked / Denied:** {denied}");
                    println!("- **Secrets Redacted:** {redactions}\n");
                    if !entries.is_empty() {
                        println!(
                            "| Timestamp | Decision | Backend | Exit | Redactions | Command |"
                        );
                        println!("|---|---|---|---:|---:|---|");
                        for e in entries.iter().rev().take(20) {
                            let cmd = e.command.replace('|', "\\|");
                            println!(
                                "| `{}` | `{}` | `{}` | {} | {} | `{}` |",
                                e.timestamp, e.decision, e.backend, e.exit_code, e.redactions, cmd
                            );
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            AuditAction::Ship {
                webhook,
                n,
                audit_log,
            } => {
                let path = audit_log.unwrap_or_else(audit::default_audit_path);
                let entries = match audit::tail_entries(&path, n) {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("Audit error: {e}");
                        return ExitCode::from(1);
                    }
                };
                let body =
                    json!({ "source": "safesh", "count": entries.len(), "entries": entries })
                        .to_string();
                match shim::http_post_json(&webhook, &body) {
                    Ok(()) => {
                        println!("✓ Shipped {} audit entries to {webhook}", entries.len());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("[safesh] Ship failed: {e}");
                        ExitCode::from(1)
                    }
                }
            }
        },

        Commands::Policy { action } => match action {
            PolicyAction::Sign { path, key } => {
                let k = key
                    .or_else(|| std::env::var("SAFESH_POLICY_KEY").ok())
                    .unwrap_or_default();
                match Policy::policy_digest(&path, &k) {
                    Ok(sig) => {
                        let sig_path = PathBuf::from(format!("{}.sig", path.display()));
                        if let Err(e) = std::fs::write(&sig_path, format!("{sig}\n")) {
                            eprintln!("Failed to write {}: {e}", sig_path.display());
                            return ExitCode::from(1);
                        }
                        println!("✓ Signed {} -> {}", path.display(), sig_path.display());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("Policy sign error: {e}");
                        ExitCode::from(1)
                    }
                }
            }
            PolicyAction::Verify { path, key } => {
                let k = key
                    .or_else(|| std::env::var("SAFESH_POLICY_KEY").ok())
                    .unwrap_or_default();
                let sig_path = PathBuf::from(format!("{}.sig", path.display()));
                let Ok(expected) = std::fs::read_to_string(&sig_path) else {
                    eprintln!("✗ Missing signature {}", sig_path.display());
                    return ExitCode::from(1);
                };
                match Policy::verify_digest(&path, &k, &expected) {
                    Ok(true) => {
                        println!("✓ Policy signature valid for {}", path.display());
                        ExitCode::SUCCESS
                    }
                    Ok(false) => {
                        eprintln!("✗ Policy signature mismatch (tampered!)");
                        ExitCode::from(1)
                    }
                    Err(e) => {
                        eprintln!("Policy verify error: {e}");
                        ExitCode::from(1)
                    }
                }
            }
            PolicyAction::Pull { url, out } => {
                if let Err(e) = shim::http_get_to_file(&url, &out) {
                    eprintln!("[safesh] Policy pull failed: {e}");
                    return ExitCode::from(1);
                }
                let sig_url = format!("{url}.sig");
                let sig_out = PathBuf::from(format!("{}.sig", out.display()));
                let _ = shim::http_get_to_file(&sig_url, &sig_out);
                println!("✓ Pulled policy to {}", out.display());
                ExitCode::SUCCESS
            }
            PolicyAction::Diff { path } => {
                let pol = match Policy::load(Some(&path)) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Policy error: {e}");
                        return ExitCode::from(2);
                    }
                };
                let diffs = pol.diff_from_default();
                if diffs.is_empty() {
                    println!("✓ {} matches built-in zero-trust defaults.", path.display());
                } else {
                    println!(
                        "Policy changes vs. zero-trust defaults ({}):",
                        path.display()
                    );
                    for d in diffs {
                        println!("  ~ {d}");
                    }
                }
                ExitCode::SUCCESS
            }
        },
    }
}
