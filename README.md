# safesh

> **Zero-trust OS-enforced sandbox, streaming secret-redaction proxy, and tamper-evident audit log for AI coding agents.**

[![CI](https://github.com/Himan-D/safesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Himan-D/safesh/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-orange?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](LICENSE)

Autonomous AI agents (`Claude Code`, `Codex`, `Cursor`, `Antigravity`, `OpenCode`) run shell commands on your machine. **`safesh`** sits between the agent and your OS to guarantee four invariants:

1. **OS-Enforced Isolation:** Uses **`bubblewrap` (`bwrap`)** on Linux (read-only `/`, `--unshare-net`, `--die-with-parent`, `--bind` only on allowed RW paths) and native **`sandbox-exec` (Seatbelt)** on macOS.
2. **Built-In Domain-Allowlist Egress Proxy (`--allow-domain`):** Spins up an ephemeral local HTTP/CONNECT proxy on `127.0.0.1` and locks macOS Seatbelt network to `localhost:<port>`, blocking unauthorized outbound domains with `403` and logging `blocked_requests`.
3. **Live Streaming Secret Redaction & Env Scrubbing:** Clears `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, etc. from the child environment and redacts leaked tokens/PEM keys **line-by-line in real time** (`[REDACTED:GITHUB_TOKEN]`) before the agent sees them.
4. **Destructive-Command Policy Gate (`safesh.toml` + `safesh hook`):** Blocks catastrophic commands (`rm -rf /`, `curl | bash`, `mkfs`), gates high-risk ops (`git push --force`, `terraform destroy`), and emits a ready-to-paste Claude Code `PreToolUse` hook (`safesh hook`).
5. **Tamper-Evident SHA-256 Audit Log:** Logs every execution to `~/.safesh/audit.jsonl` with a cryptographic hash chain (`safesh audit verify`).

---

## Install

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

# 5. Generate Claude Code PreToolUse hook
safesh hook --format claude-code

# 6. Inspect and cryptographically verify the audit log
safesh audit tail -n 10
safesh audit verify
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

## License

MIT
