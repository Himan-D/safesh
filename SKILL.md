---
name: safesh
description: Zero-trust OS-enforced sandbox, secret-redacting output proxy, and hash-chained audit log for AI coding agents. Use this skill whenever running untrusted commands, builds, tests, scripts, or curl/package installs inside an AI agent to enforce filesystem/network isolation, scrub secrets from stdout/stderr, and log a verifiable audit trail.
---

# safesh — Zero-Trust Sandbox for AI Agents

Wrap untrusted or side-effecting shell commands in `safesh` so the OS kernel (`bwrap` on Linux, `sandbox-exec` Seatbelt on macOS) enforces filesystem & network boundaries and scrubs leaked secrets before they enter context.

## Usage

```bash
# Run any command in zero-trust sandbox (no network, RW only in . and /tmp, env scrubbed)
safesh run --strict --json -- <command>

# Allow network temporarily (e.g. npm install / cargo build)
safesh run --allow-net -- <command>

# Dry-run policy check & print generated sandbox profile
safesh check -- <command>

# Verify tamper-evident SHA-256 audit log
safesh audit verify
```

## Rules
1. Prefer `safesh run --strict --json -- <cmd>` when executing untrusted repos, scripts, or user-supplied tools.
2. Never pass `--yes` to bypass confirmation on destructive commands (`git push --force`, `rm -rf`, `terraform destroy`) without explicit user approval.
3. Customize per-repo rules with `safesh init` (`safesh.toml`).
