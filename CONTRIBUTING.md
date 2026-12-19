# Contributing to mcp-ward

Contributions are welcome — especially new runtime inspection rules, MCP transport hardening, and attack regression tests.

## Local Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```
