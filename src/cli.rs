use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "mcp-ward",
    version,
    about = "Runtime MCP security proxy & anti rug-pull firewall for stdio MCP servers",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyMode {
    /// Block policy violations with JSON-RPC errors (-32001..-32003)
    Enforce,
    /// Block tool-call/rug-pull violations; sanitize invisible Unicode & injections in tool outputs
    Sanitize,
    /// Log security alerts to stderr/audit-log without blocking traffic
    Audit,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Wrap a stdio MCP server with runtime tool-pinning, argument firewall, and response inspection
    Run(RunArgs),
    /// Handshake with an MCP server, inspect tools for poisoning, and pin SHA-256 hashes to a lockfile
    Pin(LockArgs),
    /// Verify a live MCP server's tools against a pinned lockfile (for CI and preflight checks)
    Verify(LockArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Logical server name key in the lockfile and audit log (defaults to wrapped binary name)
    #[arg(long)]
    pub server: Option<String>,

    /// Policy enforcement mode
    #[arg(long, value_enum, default_value_t = PolicyMode::Enforce)]
    pub mode: PolicyMode,

    /// Path to canonical SHA-256 tool lockfile (.mcp-ward.lock.json)
    #[arg(long)]
    pub lockfile: Option<PathBuf>,

    /// Trust-On-First-Use: automatically record tool hashes if server entry is missing from lockfile
    #[arg(long)]
    pub tofu: bool,

    /// Allowlist glob patterns for permitted tool names (repeatable or comma-delimited)
    #[arg(long = "allow-tool", value_delimiter = ',')]
    pub allow_tools: Vec<String>,

    /// Denylist glob patterns for forbidden tool names (repeatable or comma-delimited)
    #[arg(long = "deny-tool", value_delimiter = ',')]
    pub deny_tools: Vec<String>,

    /// Append structured JSONL audit log entries to this file
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Wrapped MCP server command and arguments (after `--`)
    #[arg(required = true, last = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct LockArgs {
    /// Logical server name key in the lockfile (defaults to collision-resistant command key)
    #[arg(long)]
    pub server: Option<String>,

    /// Path to canonical SHA-256 tool lockfile
    #[arg(long, default_value = ".mcp-ward.lock.json")]
    pub lockfile: PathBuf,

    /// Handshake timeout in seconds before aborting pin/verify
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,

    /// Wrapped MCP server command and arguments (after `--`)
    #[arg(required = true, last = true)]
    pub command: Vec<String>,
}
