# Contributing to safesh

Contributions are welcome — especially new secret-redaction patterns, Linux Landlock/seccomp hardening, MCP tool-call rules, and distro packaging.

## Local Development
```bash
cargo test
cargo run -- doctor
cargo run -- check -- ls -la
```

Please include an integration test in `tests/integration.rs` for any new policy rule, redaction pattern, or sandbox flag.
