# Security Policy

## Reporting a Vulnerability
If you discover a sandbox escape, secret-redaction bypass, or policy-verification issue in `safesh`, please open a **GitHub Security Advisory** (`Security -> Advisories -> Report a vulnerability`) rather than a public issue.

## Threat Model & Guarantees
- **What `safesh` protects against:**
  - Accidental or prompt-injected destructive shell commands (`rm -rf /`, `base64 -d | sh`, `curl -d @file`).
  - Unauthorized filesystem writes outside `allow_write` and sensitive credential reads (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`) via OS sandboxing (`bwrap` / Linux Landlock / macOS Seatbelt).
  - Secret leaks in `stdout`/`stderr` or MCP tool responses entering third-party LLM context windows.
  - Agents modifying `safesh.toml` to weaken their own rules (when `--require-signed-policy` is enabled).
- **Out of scope:** Kernel zero-days, physical root access, or unsandboxed runs where `--strict` was omitted and no OS backend was present.
