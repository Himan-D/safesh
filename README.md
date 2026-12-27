# safesh

> **Zero-trust OS-enforced sandbox, streaming secret-redaction proxy, and tamper-evident audit log for AI coding agents.**

[![CI](https://github.com/Himan-D/safesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Himan-D/safesh/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-orange?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](LICENSE)

Autonomous AI agents (`Claude Code`, `Codex`, `Cursor`, `Antigravity`, `OpenCode`) run shell commands on your machine. **`safesh`** sits between the agent and your OS to guarantee four invariants:

1. **OS-Enforced Isolation:** Uses **`bubblewrap` (`bwrap`)** or **Linux Kernel Landlock LSM** (zero-dependency syscall fallback inside Docker/CI!) on Linux, and native **`sandbox-exec` (Seatbelt)** on macOS.
2. **MCP Stdio Firewall Proxy (`safesh mcp`):** Wraps *any* MCP server (`npx`, `python`, `uvx`), intercepts JSON-RPC `tools/call` requests, blocks protected path reads (`~/.ssh`, `~/.aws`) with `-32001`, redacts secrets from responses, and logs every tool call.
3. **Built-In Domain-Allowlist Egress Proxy (`--allow-domain`):** Spins up an ephemeral local HTTP/CONNECT proxy on `127.0.0.1` and locks macOS Seatbelt network to `localhost:<port>`, blocking unauthorized outbound domains with `403`.
4. **Live Streaming Secret Redaction & Env Scrubbing:** Clears `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, etc. from the child environment and redacts leaked tokens/PEM keys **line-by-line in real time** (`[REDACTED:GITHUB_TOKEN]`).
5. **Policy Gate, Hooks & Diagnostics (`safesh.toml`, `hook`, `doctor`, `stats`):** Blocks catastrophic commands, emits a Claude Code `PreToolUse` hook, and maintains a **SHA-256 hash-chained audit log** (`safesh audit verify`).

---

## Install

### One-Line Binary Installer (Linux & macOS)
```bash
curl -fsSL https://raw.githubusercontent.com/Himan-D/safesh/main/scripts/install.sh | bash
```

### Or via Cargo
```bash
cargo install --git https://github.com/Himan-D/safesh.git
```

Or install the companion **Agent Skill** (`SKILL.md`):
```bash
npx skills add Himan-D/safesh
```

---

## Quick Start

```bash
# 1. Generate a starter safesh.toml in your repo
safesh init

# 2. Dry-run policy + inspect generated OS sandbox profile
safesh check -- npm test

# 3. Run inside the OS sandbox (network denied, RW only in . and /tmp, secrets redacted)
safesh run --strict --json -- sh -c "echo token=ghp_1234567890abcdefghij1234567890"

# 4. Allow ONLY specific domains (built-in egress proxy blocks all others)
safesh run --allow-domain crates.io --allow-domain "*.github.com" -- cargo build

# 5. Wrap any MCP stdio server with a JSON-RPC firewall + secret redactor
safesh mcp -- npx -y @modelcontextprotocol/server-filesystem .

# 6. Generate Claude Code PreToolUse hook
safesh hook --format claude-code

# 7. Diagnostics, stats, and cryptographic audit verification
safesh doctor
safesh stats
safesh audit tail -n 10
# 8. Sign safesh.toml so AI agents cannot weaken their own policy
SAFESH_POLICY_KEY="org-secret" safesh policy sign
SAFESH_POLICY_KEY="org-secret" safesh run --require-signed-policy -- npm test

# 9. Snapshot workspace before an agent command and instant-rollback if it breaks
safesh run --snapshot -- npm run codemod
safesh rollback <tree_sha>

# 10. Universal PATH shims (guard git/curl/wget/rm for ANY agent)
safesh shim --bins git,curl,wget,rm

# 11. Team / Enterprise: pull signed org policy & ship audit logs to SIEM
safesh policy pull --url https://security.example.com/safesh.toml
safesh audit ship --webhook https://siem.example.com/ingest
```

---

## Policy (`safesh.toml`)

```toml
[fs]
allow_write = [".", "/tmp"]
deny_read = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.netrc"]

[net]
mode = "deny" # or "allow"

[limits]
timeout_secs = 60
max_output_bytes = 2097152
```

---

## Architecture

```text
AI Agent (Claude Code / Codex / Cursor / MCP Client)
   │
   ▼
┌──────────────────────────────────────────────────────────┐
│  safesh Policy Gate + Signature Check (safesh.toml.sig)  │
└──────────────┬───────────────────────────┬───────────────┘
               │                           │
               ▼                           ▼
   ┌───────────────────────┐   ┌───────────────────────────┐
   │  OS Kernel Sandbox    │   │  Domain-Allowlist Proxy   │
   │  • bwrap / Landlock   │   │  • 127.0.0.1 HTTP/CONNECT │
   │  • macOS Seatbelt     │   │  • 403 on unlisted hosts  │
   └───────────┬───────────┘   └───────────────────────────┘
               │
               ▼ (live line-by-line stdout/stderr)
   ┌───────────────────────┐   ┌───────────────────────────┐
   │  Secret Redactor      │──►│  SHA-256 Hash-Chained Log │
   │  [REDACTED:AWS_KEY]   │   │  ~/.safesh/audit.jsonl    │
   └───────────────────────┘   └───────────────────────────┘
```

## Threat Model

| Attack Vector | How `safesh` Stops It |
|---|---|
| Prompt-injected `rm -rf /`, `base64 -d \| sh`, `nc -e`, `curl -d @file` | Blocked pre-exec with exit `126` |
| Agent reading `~/.ssh`, `~/.aws`, `~/.kube` | Denied at OS sandbox layer + MCP firewall (`-32001`) |
| Leaked API keys / PEM keys in build logs | Redacted in real time (`[REDACTED:*]`) + env scrubbed |
| Unauthorized data exfiltration over HTTP/S | `--allow-domain` proxy blocks unlisted domains (`403`) |
| Agent editing `safesh.toml` to weaken its rules | `safesh policy sign` + `--require-signed-policy` |
| Tampered audit history | `safesh audit verify` checks SHA-256 hash chain |

---

## License

MIT
