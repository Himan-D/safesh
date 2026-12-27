# `safesh` Architecture & Design Doc

## Overview
`safesh` is a zero-trust execution boundary for AI coding agents (`Claude Code`, `Codex`, `Cursor`, `Antigravity`) and MCP stdio servers. Every command or tool call passes through five deterministic stages:

1. **Policy Integrity & Evaluation (`src/policy.rs`):**
   - Optional `--require-signed-policy` verifies `safesh.toml` against `safesh.toml.sig` using **RFC 2104 HMAC-SHA256** (`constant_time_eq`) before parsing.
   - `normalize_shell_evasion` strips trivial quote/backslash obfuscation (`r""m`, `r\m`) before evaluating `deny_patterns` and `confirm_patterns`.
2. **OS Kernel Sandbox (`src/sandbox.rs`, `src/landlock.rs`):**
   - **Linux:** `bubblewrap` (`bwrap`) with `--ro-bind / /`, `--unshare-net`, `--die-with-parent`, or pure-syscall **Linux Landlock LSM** (ABI v1–v4) + `setrlimit` (`RLIMIT_AS`, `RLIMIT_NPROC`).
   - **macOS:** Dynamically generated **Seatbelt (`sandbox-exec`)** profile denying writes outside `allow_write`, denying reads to `~/.ssh`/`~/.aws`/`~/.kube`/`~/.gnupg`, and locking network to `deny` or `localhost:<proxy_port>`.
3. **Ephemeral Domain-Allowlist Proxy (`src/proxy.rs`):**
   - Local `127.0.0.1` HTTP/CONNECT proxy enforcing exact and `*.domain` allowlists without suffix-spoof bugs (`evilgithub.com` != `*.github.com`).
4. **Live Streaming Secret Redactor (`src/redact.rs`):**
   - Scrubs sensitive env vars and filters `stdout`/`stderr` line-by-line against built-in token/key regexes, custom `redact.extra_patterns`, and optional **Shannon entropy** thresholds.
5. **MCP Firewall, Snapshots & Audit (`src/mcp.rs`, `src/snapshot.rs`, `src/audit.rs`):**
   - `safesh mcp` runs the MCP server inside the OS sandbox while filtering JSON-RPC `tools/call` arguments.
   - `safesh run --snapshot` captures tracked + untracked files using a temporary `GIT_INDEX_FILE` for non-destructive `safesh rollback`.
   - Every run is appended to `~/.safesh/audit.jsonl` with a **SHA-256 hash chain** (`audit verify`, `audit export --format sarif|markdown|json`, `audit ship --webhook`).
