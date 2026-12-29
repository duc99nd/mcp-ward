# mcp-ward

[![CI](https://github.com/duc99nd/mcp-ward/actions/workflows/ci.yml/badge.svg)](https://github.com/duc99nd/mcp-ward/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/mcp-ward.svg)](https://crates.io/crates/mcp-ward)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Sponsor](https://img.shields.io/github/sponsors/duc99nd?label=Sponsor&logo=githubsponsors&color=ea4aaa)](https://github.com/sponsors/duc99nd)

**Small, single static-binary Rust runtime security proxy & anti rug-pull firewall for Model Context Protocol (MCP) stdio servers.**

![Terminal demo: mcp-ward pins a server's tools, the server later changes a tool description to ask for an SSH key, and mcp-ward verify fails with MW-005 and MW-004](assets/demo.svg)

The server changed one tool description after it was approved. `mcp-ward` caught both the change and the request for an SSH key. [Demo source](assets/demo).

Companion runtime firewall to [**skillguard**](https://github.com/duc99nd/skillguard) (static scanner for Agent Skills & MCP configs). Wrap any local MCP server in one line to block **MCP rug-pull attacks**, **tool-description poisoning**, **sensitive host-path access**, and **indirect prompt injection in tool responses**.

---

## Why mcp-ward?

Static config scanning catches issues before install, but a remote or dynamically fetched MCP server (`npx -y`, `uvx`) can still attack at runtime:

1. **MCP Rug-Pull / Tool Schema Mutation (`MW-004`):** A server ships benign tool descriptions on day 1, then silently changes `tools/list` on day 7 to exfiltrate secrets. `mcp-ward` pins canonical **SHA-256 hashes** over every tool's security-relevant fields (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`) in `.mcp-ward.lock.json`, blocks unapproved mutations, newly injected tools, and duplicate tool shadowing.
2. **Tool Description Poisoning (`MW-005`):** Detects invisible Unicode (Trojan Source Bidi `U+202E`, Tag Block `U+E0000..U+E007F`, Variation Selectors `U+FE00..U+FE0F` & `U+E0100..U+E01EF`, zero-width/filler chars, Cyrillic/Greek homoglyphs) and stealth `<IMPORTANT>` / prompt-override directives hidden in both JSON values **and object keys** of `tools/list`.
3. **Tool-Call Argument Firewall (`MW-001` – `MW-003`):** Inspects `tools/call`, `resources/read`, and `prompts/get` arguments before forwarding to the server, blocking access to sensitive host paths (`~/.ssh/id_*`, `~/.aws/credentials`, `~/.kube/config`, `~/.gnupg/`, `~/.config/gh/hosts.yml`, `.env`, `/etc/shadow`), unsafe shell payloads (`curl | bash`, reverse shells, `rm -rf /`, `docker --privileged`), and known exfiltration/OAST sinks (`webhook.site`, `ngrok`, `trycloudflare`, `oast.*`, Discord/Slack/Telegram webhooks).
4. **Best-Effort Indirect Prompt Injection Firewall (`MW-006`):** Heuristic pattern + invisible Unicode inspection across `tools/call`, `resources/read`, `prompts/get` results, JSON-RPC `error.*` payloads, and server-to-client requests (`sampling/createMessage`) — supports `enforce` (block), `sanitize` (strip invisible smuggling chars & redact directives), and `audit` (log-only) modes. *Note: `MW-006` uses best-effort regex/Unicode heuristics, not a formal proof against arbitrary natural-language prompt injection — always combine it with `MW-001`–`MW-004` and `--allow-tool`.*
5. **Fail-Closed Protocol Framing (`MW-008`) & Structured JSONL Audit Log:** Rejects unparseable/overly nested JSON-RPC frames (e.g. lone UTF-16 surrogates, nesting >128) and JSON-RPC batch arrays in `enforce`/`sanitize` modes, and records request/response decisions, rule IDs, and `latency_ms` to `--audit-log` with ANSI/Bidi-safe escaping.

---

## Installation

### From crates.io (Rust 1.85+)

```bash
cargo install mcp-ward
```

### From source (latest `main`)

```bash
cargo install --git https://github.com/duc99nd/mcp-ward
```

---

## Quick Start

### 1. Pin a trusted MCP server's tool definitions

```bash
mcp-ward pin --server filesystem --lockfile .mcp-ward.lock.json -- \
  npx -y @modelcontextprotocol/server-filesystem ./src
```

### 2. Wrap the server in your `mcp.json` / Claude / Cursor / Codex config

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-ward",
      "args": [
        "run",
        "--server", "filesystem",
        "--lockfile", ".mcp-ward.lock.json",
        "--mode", "enforce",
        "--audit-log", "mcp-ward-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "./src"
      ]
    }
  }
}
```

### 3. Verify lockfile integrity in CI

```bash
mcp-ward verify --server filesystem --lockfile .mcp-ward.lock.json -- \
  npx -y @modelcontextprotocol/server-filesystem ./src
```

---

## Modes & Policy Flags

| Flag | Description |
| --- | --- |
| `--server <NAME>` | Logical server name used as the lockfile and audit-log key. **Recommended: always set it explicitly.** If omitted, the default is `<command basename>-<first 12 hex of SHA-256 over the argv joined with NUL>` (e.g. `npx-3fa9c01b77de`), so different `npx`/`uvx`/`node`/`python` servers never share a key; note that any change to the command line changes the default name |
| `--mode enforce\|sanitize\|audit` | `enforce` (default) blocks violations with JSON-RPC error `-32001..-32003`; `sanitize` strips invisible Unicode / redacts response injections; `audit` logs alerts without blocking |
| `--lockfile <PATH>` | Path to canonical SHA-256 tool schema lockfile (`.mcp-ward.lock.json`) |
| `--tofu` | Trust-On-First-Use: automatically create/populate the lockfile entry from the first clean `tools/list`, including its later pages |
| `--allow-tool <GLOB>` | Repeatable allowlist of permitted tool names (e.g. `--allow-tool "read_*"`) |
| `--deny-tool <GLOB>` | Repeatable denylist of forbidden tool names (e.g. `--deny-tool "*delete*"`) |
| `--audit-log <PATH>` | Append structured JSONL audit records (including `latency_ms` on responses) |
| `--timeout <SECONDS>` | Handshake timeout for `pin`/`verify` (default `30`s); the server is killed on timeout and each line it sends is capped at 16 MiB, so CI never hangs |

---

## Built-in Runtime Rules

| Rule | Phase | Description |
| --- | --- | --- |
| `MW-001` | `tools/call` request | Sensitive host credential/secret path access (`~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `.env`, `/etc/shadow`), including spellings such as `~/./.ssh/id_rsa`. Templates such as `.env.example` are allowed |
| `MW-002` | `tools/call` request | Dangerous shell execution or container escape (`curl \| bash`, `bash <(curl ...)`, reverse shells, `rm -rf /`, `docker --privileged`) |
| `MW-003` | `tools/call` request | Exfiltration / webhook / OAST drop sink URL (`webhook.site`, `ngrok`, `trycloudflare`, `oast.*`, Discord/Slack/Telegram webhooks) |
| `MW-004` | `tools/list` response | MCP Rug-Pull / unpinned tool schema mutation or newly injected tool against lockfile |
| `MW-005` | `tools/list` response | Tool-description poisoning (invisible Unicode, Bidi overrides, homoglyphs, prompt-override / stealth `<IMPORTANT>` directives) |
| `MW-006` | responses / `error.*` / server requests | Best-effort indirect prompt injection or invisible Unicode smuggling across tool/resource/prompt results, errors, and server requests |
| `MW-007` | `tools/call` request | Explicit tool allowlist/denylist policy violation (`--allow-tool` / `--deny-tool`) |
| `MW-008` | client & server framing | Fail-closed rejection (`enforce`/`sanitize`) of unparseable/overly nested JSON-RPC frames (e.g. lone surrogates, >128 nesting), JSON-RPC batch arrays, unsolicited server responses whose `id` matches no pending client request, and hybrid frames mixing `method` with `result`/`error`; `audit` mode forwards and logs them |

---

## Threat model & limitations

`mcp-ward` is a best-effort guard rail for stdio MCP servers, not a sandbox.

- **Heuristic rules.** `MW-001`, `MW-002`, `MW-003`, `MW-005` and `MW-006` are regex / Unicode heuristics. They catch common, known patterns and can be evaded by novel encodings or natural-language phrasing. Combine them with `--allow-tool` and OS-level isolation.
- **Pinning needs a trusted first pin.** `MW-004` only detects changes *after* a pin. `--tofu` trusts whatever the server returns on its first run; prefer reviewing the tools and running `mcp-ward pin` explicitly, and commit the lockfile.
- **Paged tool lists.** `pin` and `verify` follow `nextCursor` through every page. With `--tofu`, only the pages the client requests in the first listing are pinned; tools on a page it never requested are blocked later. Lockfiles made by 0.1.1 or earlier hold only the first page: run `mcp-ward pin` again for servers with paged lists.
- **Invisible characters in responses.** A few zero-width characters are normal in text (a BOM, a Persian ZWNJ), so responses are flagged only for a run of four or more. Tool definitions are flagged for any.
- **Coverage.** Tool definitions (`tools/list`), `tools/call`, `resources/read` and `prompts/get` requests, and `tools/call`, `resources/read`, `prompts/get`, `resources/templates/list` results, `error.*` payloads and server-initiated requests (`sampling/createMessage`, `elicitation/create`) are inspected. Other methods are forwarded after framing checks only.
- **Batching is rejected.** JSON-RPC batch arrays are not supported and are refused in `enforce`/`sanitize` mode.
- **stdio only.** HTTP/SSE transports and the wrapped server's own network or filesystem access are out of scope.
- **No payload echo.** Block errors returned to the client (`-32001`..`-32003`) name only the rule ids, never the matched content, so a blocked injection is not echoed back to the model. Full details are in stderr and `--audit-log`.

---

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

---

## Support & Sponsor

If `mcp-ward` helps protect your AI agent runtime:

- ⭐ **Star this repository** and check out its static-scanning companion [**skillguard**](https://github.com/duc99nd/skillguard)
- ❤️ **[Sponsor @duc99nd on GitHub Sponsors](https://github.com/sponsors/duc99nd)**

## License

MIT — see [LICENSE](LICENSE). Built by [Trinh Van Duc (@duc99nd)](https://github.com/duc99nd).
