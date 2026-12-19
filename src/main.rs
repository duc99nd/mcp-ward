use clap::Parser;
use mcp_ward::audit::AuditLogger;
use mcp_ward::cli::{Cli, Command};
use mcp_ward::inspect::{inspect_tool_definition, sanitize_for_display};
use mcp_ward::lockfile::{
    Lockfile, ServerLock, derive_default_server_name, diff_tool_hashes, extract_tool_hashes,
    find_duplicate_tool_names,
};
use mcp_ward::proxy::{ProxyConfig, ProxyEngine, fetch_server_tools_with_timeout, run_stdio_proxy};
use std::process::ExitCode;
use std::time::Duration;

fn default_server_name(command: &[String]) -> String {
    derive_default_server_name(command)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => {
            let server_name = args
                .server
                .unwrap_or_else(|| default_server_name(&args.command));
            let audit = match AuditLogger::open(args.audit_log.as_deref()) {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                    return ExitCode::from(2);
                }
            };
            let config = ProxyConfig {
                server_name,
                mode: args.mode,
                lockfile_path: args.lockfile,
                tofu: args.tofu,
                allow_tools: args.allow_tools,
                deny_tools: args.deny_tools,
            };
            let engine = match ProxyEngine::new(config, audit) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                    return ExitCode::from(2);
                }
            };
            match run_stdio_proxy(engine, &args.command) {
                Ok(code) => ExitCode::from((code & 0xFF) as u8),
                Err(err) => {
                    eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                    ExitCode::from(2)
                }
            }
        }
        Command::Pin(args) => {
            let server_name = args
                .server
                .unwrap_or_else(|| default_server_name(&args.command));
            let timeout = Duration::from_secs(args.timeout.max(1));
            let tools = match fetch_server_tools_with_timeout(&args.command, timeout) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                    return ExitCode::from(2);
                }
            };

            let dupes = find_duplicate_tool_names(&tools);
            if !dupes.is_empty() {
                eprintln!(
                    "[mcp-ward] refused to pin server `{}`: duplicate tool name(s) detected: {}",
                    sanitize_for_display(&server_name),
                    sanitize_for_display(&dupes.join(", "))
                );
                return ExitCode::from(1);
            }

            let mut poison_errors = Vec::new();
            for tool in &tools {
                let name = tool
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<unnamed>");
                poison_errors.extend(inspect_tool_definition(name, tool));
            }
            if !poison_errors.is_empty() {
                eprintln!(
                    "[mcp-ward] refused to pin server `{}`: tool poisoning detected:",
                    sanitize_for_display(&server_name)
                );
                for v in &poison_errors {
                    eprintln!("  [{}] {}", v.rule_id, sanitize_for_display(&v.message));
                }
                return ExitCode::from(1);
            }

            let mut lockfile = match Lockfile::load(&args.lockfile) {
                Ok(Some(lf)) => lf,
                Ok(None) => Lockfile::default(),
                Err(err) => {
                    eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                    return ExitCode::from(2);
                }
            };
            let hashes = extract_tool_hashes(&tools);
            let tool_count = hashes.len();
            lockfile
                .servers
                .insert(server_name.clone(), ServerLock { tools: hashes });

            if let Err(err) = lockfile.save(&args.lockfile) {
                eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                return ExitCode::from(2);
            }

            println!(
                "Pinned {tool_count} tool(s) for `{}` into {}",
                sanitize_for_display(&server_name),
                args.lockfile.display()
            );
            ExitCode::SUCCESS
        }
        Command::Verify(args) => {
            let server_name = args
                .server
                .unwrap_or_else(|| default_server_name(&args.command));
            let lockfile = match Lockfile::load(&args.lockfile) {
                Ok(Some(lf)) => lf,
                Ok(None) => {
                    eprintln!(
                        "[mcp-ward] error: lockfile not found at {}",
                        args.lockfile.display()
                    );
                    return ExitCode::from(2);
                }
                Err(err) => {
                    eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                    return ExitCode::from(2);
                }
            };
            let Some(expected) = lockfile.servers.get(&server_name) else {
                eprintln!(
                    "[mcp-ward] error: server `{}` not found in {}",
                    sanitize_for_display(&server_name),
                    args.lockfile.display()
                );
                return ExitCode::from(1);
            };
            let timeout = Duration::from_secs(args.timeout.max(1));
            let tools = match fetch_server_tools_with_timeout(&args.command, timeout) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("[mcp-ward] error: {}", sanitize_for_display(&err));
                    return ExitCode::from(2);
                }
            };

            let mut failed = false;
            for dupe in find_duplicate_tool_names(&tools) {
                eprintln!(
                    "[mcp-ward] FAIL [MW-004] Duplicate tool name `{}` in tools/list",
                    sanitize_for_display(&dupe)
                );
                failed = true;
            }
            for tool in &tools {
                let name = tool
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<unnamed>");
                for v in inspect_tool_definition(name, tool) {
                    eprintln!(
                        "[mcp-ward] FAIL [{}] {}",
                        v.rule_id,
                        sanitize_for_display(&v.message)
                    );
                    failed = true;
                }
            }
            let actual = extract_tool_hashes(&tools);
            for diff in diff_tool_hashes(expected, &actual) {
                eprintln!("[mcp-ward] FAIL [MW-004] {}", sanitize_for_display(&diff));
                failed = true;
            }

            if failed {
                ExitCode::from(1)
            } else {
                println!(
                    "✓ Verified {} tool(s) for `{}` against {}",
                    actual.len(),
                    sanitize_for_display(&server_name),
                    args.lockfile.display()
                );
                ExitCode::SUCCESS
            }
        }
    }
}
