use crate::landlock;
use crate::policy::{expand_path, Policy, RedactPolicy};
use crate::proxy::{start_allowlist_proxy, ProxyHandle};
use crate::redact::redact_with_policy;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Bwrap,
    Landlock,
    Seatbelt,
    None,
}

impl Backend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Backend::Bwrap => "bwrap",
            Backend::Landlock => "landlock",
            Backend::Seatbelt => "seatbelt",
            Backend::None => "none",
        }
    }
}

pub struct ExecResult {
    pub backend: Backend,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub redactions: usize,
    pub blocked_requests: usize,
    pub duration_ms: u128,
    pub timed_out: bool,
}

fn command_exists(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn detect_backend() -> Backend {
    if cfg!(target_os = "linux") && command_exists("bwrap") {
        Backend::Bwrap
    } else if cfg!(target_os = "linux") && landlock::probe_abi().is_some() {
        Backend::Landlock
    } else if cfg!(target_os = "macos") && command_exists("sandbox-exec") {
        Backend::Seatbelt
    } else {
        Backend::None
    }
}

pub fn build_seatbelt_profile(policy: &Policy, cwd: &Path, proxy_port: Option<u16>) -> String {
    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny file-write*)".to_string(),
    ];

    lines.push("(allow file-write* (literal \"/dev/null\"))".to_string());
    for raw in &policy.fs.allow_write {
        let p = expand_path(raw, cwd);
        let escaped = p.to_string_lossy().replace('"', "\\\"");
        lines.push(format!("(allow file-write* (subpath \"{escaped}\"))"));
    }

    for raw in &policy.fs.deny_read {
        let p = expand_path(raw, cwd);
        let escaped = p.to_string_lossy().replace('"', "\\\"");
        lines.push(format!("(deny file-read* (subpath \"{escaped}\"))"));
    }

    if policy.net.mode == "deny" {
        lines.push("(deny network*)".to_string());
    } else if policy.net.mode == "allowlist" {
        lines.push("(deny network*)".to_string());
        if let Some(port) = proxy_port {
            lines.push(format!(
                "(allow network-outbound (remote ip \"localhost:{port}\"))"
            ));
        }
    }

    lines.join("\n") + "\n"
}

pub fn build_sandboxed_command(
    cmd: &[String],
    policy: &Policy,
    cwd: &Path,
    strict: bool,
    proxy_port: Option<u16>,
) -> Result<(Command, Backend), String> {
    if cmd.is_empty() {
        return Err("No command provided".to_string());
    }
    let backend = detect_backend();
    if strict && backend == Backend::None {
        return Err(
            "Strict mode enabled, but no OS sandbox backend (bwrap on Linux, Landlock, or sandbox-exec on macOS) was found."
                .to_string(),
        );
    }

    let mut command = match backend {
        Backend::Bwrap => {
            let mut c = Command::new("bwrap");
            c.args([
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--die-with-parent",
            ]);
            if policy.net.mode == "deny" {
                c.arg("--unshare-net");
            }
            for raw in &policy.fs.allow_write {
                let p = expand_path(raw, cwd);
                if p.exists() {
                    let s = p.to_string_lossy().to_string();
                    c.args(["--bind", &s, &s]);
                }
            }
            for raw in &policy.fs.deny_read {
                let p = expand_path(raw, cwd);
                if p.exists() {
                    let s = p.to_string_lossy().to_string();
                    c.args(["--tmpfs", &s]);
                }
            }
            c.arg("--");
            c.args(cmd);
            c
        }
        Backend::Landlock => {
            use std::os::unix::process::CommandExt;
            let rw_paths: Vec<PathBuf> = policy
                .fs
                .allow_write
                .iter()
                .map(|r| expand_path(r, cwd))
                .collect();
            let net_mode = policy.net.mode.clone();
            let max_mem = policy.limits.max_memory_mb;
            let max_procs = policy.limits.max_processes;
            let mut c = Command::new(&cmd[0]);
            c.args(&cmd[1..]);
            unsafe {
                c.pre_exec(move || {
                    landlock::apply_rlimits(max_mem, max_procs);
                    landlock::apply_rules(&rw_paths, &net_mode, proxy_port)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))
                });
            }
            c
        }
        Backend::Seatbelt => {
            let profile = build_seatbelt_profile(policy, cwd, proxy_port);
            let mut c = Command::new("sandbox-exec");
            c.args(["-p", &profile]);
            c.args(cmd);
            c
        }
        Backend::None => {
            let mut c = Command::new(&cmd[0]);
            c.args(&cmd[1..]);
            c
        }
    };

    command
        .current_dir(cwd)
        .env_clear()
        .envs(policy.filtered_env());

    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        command
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("https_proxy", &proxy_url);
    }

    Ok((command, backend))
}

pub fn execute_sandboxed(
    cmd: &[String],
    policy: &Policy,
    cwd: &Path,
    strict: bool,
    stream_live: bool,
) -> Result<ExecResult, String> {
    let proxy: Option<ProxyHandle> = if policy.net.mode == "allowlist" {
        Some(start_allowlist_proxy(policy.net.allow_domains.clone())?)
    } else {
        None
    };
    let proxy_port = proxy.as_ref().map(|p| p.port);

    let (mut command, backend) = build_sandboxed_command(cmd, policy, cwd, strict, proxy_port)?;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let start = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|e| format!("Failed to spawn command: {e}"))?;

    let stdout_pipe = child.stdout.take().ok_or("Failed to capture stdout")?;
    let stderr_pipe = child.stderr.take().ok_or("Failed to capture stderr")?;

    let max_bytes = policy.limits.max_output_bytes;
    let redact_pol_out = policy.redact.clone();
    let redact_pol_err = policy.redact.clone();
    let out_handle = std::thread::spawn(move || {
        stream_and_redact(stdout_pipe, max_bytes, stream_live, false, &redact_pol_out)
    });
    let err_handle = std::thread::spawn(move || {
        stream_and_redact(stderr_pipe, max_bytes, stream_live, true, &redact_pol_err)
    });

    let timeout = Duration::from_secs(policy.limits.timeout_secs);
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait().map_err(|e| format!("Wait error: {e}"))? {
            break st;
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
            break child
                .wait()
                .map_err(|e| format!("Wait after kill error: {e}"))?;
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    let (stdout, r1) = out_handle.join().unwrap_or_default();
    let (stderr, r2) = err_handle.join().unwrap_or_default();
    let blocked_requests = proxy
        .as_ref()
        .map(|p| p.blocked_count.load(Ordering::Relaxed))
        .unwrap_or(0);

    Ok(ExecResult {
        backend,
        exit_code: if timed_out {
            124
        } else {
            status.code().unwrap_or(1)
        },
        stdout,
        stderr,
        redactions: r1 + r2,
        blocked_requests,
        duration_ms: start.elapsed().as_millis(),
        timed_out,
    })
}

fn stream_and_redact<R: Read>(
    pipe: R,
    max_bytes: usize,
    stream_live: bool,
    is_stderr: bool,
    redact_policy: &RedactPolicy,
) -> (String, usize) {
    let mut reader = BufReader::new(pipe);
    let mut captured = String::new();
    let mut total_redactions = 0usize;
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let (redacted, hits) = redact_with_policy(&line, redact_policy);
                total_redactions += hits;
                if stream_live {
                    if is_stderr {
                        let _ = std::io::stderr().write_all(redacted.as_bytes());
                        let _ = std::io::stderr().flush();
                    } else {
                        let _ = std::io::stdout().write_all(redacted.as_bytes());
                        let _ = std::io::stdout().flush();
                    }
                }
                if captured.len() < max_bytes {
                    let remaining = max_bytes - captured.len();
                    if redacted.len() <= remaining {
                        captured.push_str(&redacted);
                    } else {
                        captured.push_str(&redacted[..remaining]);
                        captured.push_str("\n[safesh: output truncated at max_output_bytes]\n");
                    }
                }
            }
        }
    }
    (captured, total_redactions)
}
