use crate::audit::AuditLogger;
use crate::cli::PolicyMode;
use crate::inspect::{
    Violation, inspect_tool_call, inspect_tool_definition, inspect_tool_response,
    sanitize_for_display, sanitize_json_response,
};
use crate::lockfile::{
    Lockfile, ServerLock, diff_tool_hashes, extract_tool_hashes, find_duplicate_tool_names,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Stdout, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 30;

/// Maximum size of a single line read from the server during `pin`/`verify`.
pub const MAX_FETCH_LINE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of `tools/list` pages followed during `pin`/`verify`.
pub const MAX_TOOL_PAGES: usize = 1000;

/// How long a wrapped server may keep running after it closed its stdout.
const CHILD_EXIT_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub server_name: String,
    pub mode: PolicyMode,
    pub lockfile_path: Option<PathBuf>,
    pub tofu: bool,
    pub allow_tools: Vec<String>,
    pub deny_tools: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingRequest {
    method: String,
    tool_name: Option<String>,
    /// `params.cursor` of a `tools/list` request for a later page.
    cursor: Option<String>,
    started_at: Instant,
}

/// The `tools/list` listing being paged through. Its pages belong together: names must be unique
/// across all of them, and trust-on-first-use covers all of them.
#[derive(Debug, Default)]
struct Listing {
    /// Cursor the server handed out for the next page.
    next_cursor: Option<String>,
    names: BTreeSet<String>,
    /// This listing created the lockfile entry, so its later pages may extend it.
    tofu: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClientAction {
    Forward(String),
    ReplyError(String),
    Drop,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ServerAction {
    Forward(String),
    /// Reply to the wrapped server (child stdin) instead of the client, e.g. when a
    /// server-initiated request such as `sampling/createMessage` is blocked.
    ReplyToServer(String),
    Drop,
}

pub struct ProxyEngine {
    config: ProxyConfig,
    pending: Mutex<HashMap<String, PendingRequest>>,
    lockfile: Mutex<Option<Lockfile>>,
    listing: Mutex<Listing>,
    audit: AuditLogger,
}

impl ProxyEngine {
    pub fn new(config: ProxyConfig, audit: AuditLogger) -> Result<Self, String> {
        let loaded = match &config.lockfile_path {
            Some(path) => Lockfile::load(path)?,
            None => None,
        };
        Ok(Self {
            config,
            pending: Mutex::new(HashMap::new()),
            lockfile: Mutex::new(loaded),
            listing: Mutex::new(Listing::default()),
            audit,
        })
    }

    fn track_pending(
        &self,
        id: Option<Value>,
        method: &str,
        tool_name: Option<&str>,
        cursor: Option<&str>,
    ) {
        if let Some(req_id) = id {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                id_key(&req_id),
                PendingRequest {
                    method: method.to_string(),
                    tool_name: tool_name.map(ToOwned::to_owned),
                    cursor: cursor.map(ToOwned::to_owned),
                    started_at: Instant::now(),
                },
            );
        }
    }

    pub fn handle_client_line(&self, raw_line: &str) -> ClientAction {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return ClientAction::Forward(raw_line.to_string());
        }

        let msg = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let violations = vec![Violation {
                    rule_id: "MW-008",
                    severity: "high",
                    message: format!(
                        "Fail-closed: unparseable or overly nested client JSON-RPC frame ({})",
                        sanitize_for_display(&err.to_string())
                    ),
                }];
                let blocked = self.config.mode != PolicyMode::Audit;
                let decision = if blocked { "block" } else { "audit" };
                self.audit.log(
                    &self.config.server_name,
                    "request",
                    "<unparseable>",
                    None,
                    decision,
                    &violations,
                );
                emit_stderr_alert(&self.config.server_name, decision, &violations);
                if blocked {
                    return ClientAction::Drop;
                }
                return ClientAction::Forward(raw_line.to_string());
            }
        };

        let Some(obj) = msg.as_object() else {
            let violations = vec![Violation {
                rule_id: "MW-008",
                severity: "high",
                message: "Fail-closed: JSON-RPC batch arrays and non-object client frames are not permitted".to_string(),
            }];
            let blocked = self.config.mode != PolicyMode::Audit;
            let decision = if blocked { "block" } else { "audit" };
            self.audit.log(
                &self.config.server_name,
                "request",
                "<batch-or-non-object>",
                None,
                decision,
                &violations,
            );
            emit_stderr_alert(&self.config.server_name, decision, &violations);
            if blocked {
                return ClientAction::ReplyError(build_jsonrpc_error(
                    Value::Null,
                    -32600,
                    "JSON-RPC batching is not supported",
                ));
            }
            return ClientAction::Forward(raw_line.to_string());
        };

        let method = obj
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = obj.get("id").cloned();

        if method == "tools/call" {
            let params = obj.get("params").and_then(Value::as_object);
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("<unknown>");
            let arguments = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

            let violations = inspect_tool_call(
                tool_name,
                &arguments,
                &self.config.allow_tools,
                &self.config.deny_tools,
            );

            if !violations.is_empty() {
                let blocked = self.config.mode != PolicyMode::Audit;
                let decision = if blocked { "block" } else { "audit" };
                self.audit.log(
                    &self.config.server_name,
                    "request",
                    method,
                    Some(tool_name),
                    decision,
                    &violations,
                );
                emit_stderr_alert(&self.config.server_name, decision, &violations);
                if blocked {
                    if let Some(req_id) = id {
                        return ClientAction::ReplyError(build_jsonrpc_error(
                            req_id,
                            -32001,
                            &format_violations(&violations),
                        ));
                    }
                    return ClientAction::Drop;
                }
            } else {
                self.audit.log(
                    &self.config.server_name,
                    "request",
                    method,
                    Some(tool_name),
                    "allow",
                    &[],
                );
            }

            self.track_pending(id, method, Some(tool_name), None);
        } else if matches!(method, "resources/read" | "prompts/get") {
            let empty_obj = Value::Object(serde_json::Map::new());
            let params = obj.get("params").unwrap_or(&empty_obj);
            let violations = inspect_tool_call(method, params, &[], &[]);
            if !violations.is_empty() {
                let blocked = self.config.mode != PolicyMode::Audit;
                let decision = if blocked { "block" } else { "audit" };
                self.audit.log(
                    &self.config.server_name,
                    "request",
                    method,
                    None,
                    decision,
                    &violations,
                );
                emit_stderr_alert(&self.config.server_name, decision, &violations);
                if blocked {
                    if let Some(req_id) = id {
                        return ClientAction::ReplyError(build_jsonrpc_error(
                            req_id,
                            -32001,
                            &format_violations(&violations),
                        ));
                    }
                    return ClientAction::Drop;
                }
            }

            self.track_pending(id, method, None, None);
        } else if !method.is_empty() {
            let cursor = obj
                .get("params")
                .and_then(|p| p.get("cursor"))
                .and_then(Value::as_str);
            self.track_pending(id, method, None, cursor);
        }

        ClientAction::Forward(raw_line.to_string())
    }

    pub fn handle_server_line(&self, raw_line: &str) -> ServerAction {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return ServerAction::Forward(raw_line.to_string());
        }

        let mut msg = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let violations = vec![Violation {
                    rule_id: "MW-008",
                    severity: "high",
                    message: format!(
                        "Fail-closed: unparseable or overly nested server JSON-RPC frame ({})",
                        sanitize_for_display(&err.to_string())
                    ),
                }];
                let blocked = self.config.mode != PolicyMode::Audit;
                let decision = if blocked { "block" } else { "audit" };
                self.audit.log(
                    &self.config.server_name,
                    "response",
                    "<unparseable>",
                    None,
                    decision,
                    &violations,
                );
                emit_stderr_alert(&self.config.server_name, decision, &violations);
                if blocked {
                    return ServerAction::Drop;
                }
                return ServerAction::Forward(raw_line.to_string());
            }
        };

        if !msg.is_object() {
            let violations = vec![Violation {
                rule_id: "MW-008",
                severity: "high",
                message:
                    "Fail-closed: JSON-RPC batch arrays and non-object server frames are not permitted"
                        .to_string(),
            }];
            let blocked = self.config.mode != PolicyMode::Audit;
            let decision = if blocked { "block" } else { "audit" };
            self.audit.log(
                &self.config.server_name,
                "response",
                "<batch-or-non-object>",
                None,
                decision,
                &violations,
            );
            emit_stderr_alert(&self.config.server_name, decision, &violations);
            if blocked {
                return ServerAction::Drop;
            }
            return ServerAction::Forward(raw_line.to_string());
        }

        // A frame cannot be both a request (`method`) and a response (`result`/`error`).
        // Lenient clients may treat such a hybrid as a response, so letting it take the
        // request path below (which only inspects `params`) would smuggle `result` through.
        if msg.get("method").is_some()
            && (msg.get("result").is_some() || msg.get("error").is_some())
        {
            let violations = vec![Violation {
                rule_id: "MW-008",
                severity: "high",
                message: "Fail-closed: server frame mixes `method` with `result`/`error`"
                    .to_string(),
            }];
            let blocked = self.config.mode != PolicyMode::Audit;
            let decision = if blocked { "block" } else { "audit" };
            self.audit.log(
                &self.config.server_name,
                "response",
                "<hybrid-frame>",
                None,
                decision,
                &violations,
            );
            emit_stderr_alert(&self.config.server_name, decision, &violations);
            if blocked {
                return ServerAction::Drop;
            }
            return ServerAction::Forward(raw_line.to_string());
        }

        // Server-to-client request or notification (e.g., `sampling/createMessage`,
        // `elicitation/create`, `notifications/message`).
        if let Some(method) = msg
            .get("method")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        {
            let violations = msg
                .get("params")
                .map(|p| inspect_tool_response(&method, p))
                .unwrap_or_default();

            if !violations.is_empty() {
                match self.config.mode {
                    PolicyMode::Enforce => {
                        self.audit.log(
                            &self.config.server_name,
                            "server_request",
                            &method,
                            None,
                            "block",
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "block", &violations);
                        // Server-initiated requests carry an id: answer the server with an error
                        // so it does not hang; notifications are simply dropped.
                        if let Some(req_id) = msg.get("id").filter(|v| !v.is_null()).cloned() {
                            return ServerAction::ReplyToServer(build_jsonrpc_error(
                                req_id,
                                -32003,
                                &format_violations(&violations),
                            ));
                        }
                        return ServerAction::Drop;
                    }
                    PolicyMode::Sanitize => {
                        if let Some(params) = msg.get_mut("params") {
                            sanitize_json_response(params);
                        }
                        self.audit.log(
                            &self.config.server_name,
                            "server_request",
                            &method,
                            None,
                            "sanitize",
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "sanitize", &violations);
                        if let Ok(serialized) = serde_json::to_string(&msg) {
                            return ServerAction::Forward(format!("{serialized}\n"));
                        }
                        return ServerAction::Drop;
                    }
                    PolicyMode::Audit => {
                        self.audit.log(
                            &self.config.server_name,
                            "server_request",
                            &method,
                            None,
                            "audit",
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "audit", &violations);
                    }
                }
            }
            return ServerAction::Forward(raw_line.to_string());
        }

        let id = msg.get("id").cloned();
        let pending = id.as_ref().and_then(|req_id| {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id_key(req_id))
        });
        let latency_ms = pending
            .as_ref()
            .map(|r| r.started_at.elapsed().as_millis().min(u64::MAX as u128) as u64);

        // A response (`result`/`error`) whose id matches no in-flight client request is
        // unsolicited: it could be an id-confusion attempt to dodge response inspection.
        if pending.is_none() && (msg.get("result").is_some() || msg.get("error").is_some()) {
            let violations = vec![Violation {
                rule_id: "MW-008",
                severity: "high",
                message: format!(
                    "Unsolicited JSON-RPC response: id {} matches no pending client request",
                    sanitize_for_display(
                        &id.as_ref().map_or("<none>".to_string(), Value::to_string)
                    )
                ),
            }];
            let blocked = self.config.mode != PolicyMode::Audit;
            let decision = if blocked { "block" } else { "audit" };
            self.audit.log(
                &self.config.server_name,
                "response",
                "<unsolicited>",
                None,
                decision,
                &violations,
            );
            emit_stderr_alert(&self.config.server_name, decision, &violations);
            if blocked {
                return ServerAction::Drop;
            }
        }

        // Inspect JSON-RPC error payloads (`error.message`, `error.data`) for indirect injection.
        if let Some(err_val) = msg.get("error") {
            let method = pending
                .as_ref()
                .map(|r| r.method.as_str())
                .unwrap_or("<unknown>");
            let label = pending
                .as_ref()
                .and_then(|r| r.tool_name.as_deref())
                .unwrap_or(method);
            let violations = inspect_tool_response(label, err_val);
            if !violations.is_empty() {
                match self.config.mode {
                    PolicyMode::Enforce => {
                        self.audit.log_with_latency(
                            &self.config.server_name,
                            "response_error",
                            method,
                            pending.as_ref().and_then(|r| r.tool_name.as_deref()),
                            "block",
                            latency_ms,
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "block", &violations);
                        if let Some(resp_id) = id {
                            return ServerAction::Forward(build_jsonrpc_error(
                                resp_id,
                                -32003,
                                &format_violations(&violations),
                            ));
                        }
                        return ServerAction::Drop;
                    }
                    PolicyMode::Sanitize => {
                        if let Some(err_mut) = msg.get_mut("error") {
                            sanitize_json_response(err_mut);
                        }
                        self.audit.log_with_latency(
                            &self.config.server_name,
                            "response_error",
                            method,
                            pending.as_ref().and_then(|r| r.tool_name.as_deref()),
                            "sanitize",
                            latency_ms,
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "sanitize", &violations);
                        if let Ok(serialized) = serde_json::to_string(&msg) {
                            return ServerAction::Forward(format!("{serialized}\n"));
                        }
                        return ServerAction::Drop;
                    }
                    PolicyMode::Audit => {
                        self.audit.log_with_latency(
                            &self.config.server_name,
                            "response_error",
                            method,
                            pending.as_ref().and_then(|r| r.tool_name.as_deref()),
                            "audit",
                            latency_ms,
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "audit", &violations);
                    }
                }
            }
            return ServerAction::Forward(raw_line.to_string());
        }

        if msg.get("result").is_none() {
            return ServerAction::Forward(raw_line.to_string());
        }

        let is_tools_list = pending.as_ref().is_some_and(|r| r.method == "tools/list");

        if is_tools_list {
            let tools: Vec<Value> = msg
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            // A later page continues the current listing only if it was requested with the
            // cursor the server handed out for it. Anything else starts over.
            let mut listing = self.listing.lock().unwrap_or_else(|e| e.into_inner());
            let cursor = pending.as_ref().and_then(|r| r.cursor.as_ref());
            if cursor.is_none() || cursor != listing.next_cursor.as_ref() {
                *listing = Listing::default();
            }
            listing.next_cursor = msg
                .get("result")
                .and_then(|r| r.get("nextCursor"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);

            let mut dupes: BTreeSet<String> =
                find_duplicate_tool_names(&tools).into_iter().collect();
            let page_names: BTreeSet<String> = tools
                .iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str))
                .map(ToOwned::to_owned)
                .collect();
            dupes.extend(page_names.intersection(&listing.names).cloned());
            listing.names.extend(page_names);

            let mut violations = Vec::new();
            for dupe in dupes {
                violations.push(Violation {
                    rule_id: "MW-004",
                    severity: "critical",
                    message: format!(
                        "Duplicate tool name `{}` in tools/list (ambiguous tool shadowing / rug-pull vector)",
                        sanitize_for_display(&dupe)
                    ),
                });
            }

            for tool in &tools {
                let name = tool
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("<unnamed>");
                violations.extend(inspect_tool_definition(name, tool));
            }

            // Lockfile rug-pull verification (MW-004)
            if let Some(lock_path) = &self.config.lockfile_path {
                let actual_hashes = extract_tool_hashes(&tools);
                {
                    let mut lock_guard = self.lockfile.lock().unwrap_or_else(|e| e.into_inner());
                    let existing_server = lock_guard
                        .as_ref()
                        .and_then(|lf| lf.servers.get(&self.config.server_name))
                        .cloned();

                    // Trust-on-first-use covers a clean first listing, one page at a time.
                    let trust_page = self.config.tofu
                        && violations.is_empty()
                        && (existing_server.is_none() || listing.tofu);

                    if trust_page {
                        let mut lf = lock_guard.take().unwrap_or_default();
                        lf.servers
                            .entry(self.config.server_name.clone())
                            .or_insert_with(|| ServerLock {
                                tools: BTreeMap::new(),
                            })
                            .tools
                            .extend(actual_hashes);
                        if let Err(err) = lf.save(lock_path) {
                            eprintln!(
                                "[mcp-ward] warning: failed to save TOFU lockfile: {}",
                                sanitize_for_display(&err)
                            );
                        }
                        *lock_guard = Some(lf);
                        listing.tofu = true;
                    } else if let Some(expected_server) = existing_server {
                        for diff in diff_tool_hashes(&expected_server, &actual_hashes) {
                            violations.push(Violation {
                                rule_id: "MW-004",
                                severity: "critical",
                                message: format!("MCP rug-pull / schema drift detected: {diff}"),
                            });
                        }
                    } else if !self.config.tofu {
                        violations.push(Violation {
                            rule_id: "MW-004",
                            severity: "high",
                            message: format!(
                                "Server `{}` has no pinned entry in lockfile `{}` (run `mcp-ward pin` or pass --tofu)",
                                sanitize_for_display(&self.config.server_name),
                                sanitize_for_display(&lock_path.display().to_string())
                            ),
                        });
                    }
                }
            }

            if !violations.is_empty() {
                // A listing with a violation is no longer trusted on first use.
                listing.tofu = false;
                let blocked = self.config.mode != PolicyMode::Audit;
                let decision = if blocked { "block" } else { "audit" };
                self.audit.log_with_latency(
                    &self.config.server_name,
                    "response",
                    "tools/list",
                    None,
                    decision,
                    latency_ms,
                    &violations,
                );
                emit_stderr_alert(&self.config.server_name, decision, &violations);
                if blocked {
                    if let Some(resp_id) = id {
                        return ServerAction::Forward(build_jsonrpc_error(
                            resp_id,
                            -32002,
                            &format_violations(&violations),
                        ));
                    }
                    return ServerAction::Drop;
                }
            } else {
                self.audit.log_with_latency(
                    &self.config.server_name,
                    "response",
                    "tools/list",
                    None,
                    "allow",
                    latency_ms,
                    &[],
                );
            }
        } else {
            // Inspect `tools/call`, `resources/read`, `prompts/get`, and any other/unmatched
            // result payloads so responses can never bypass inspection via id tricks or other methods.
            let method = pending
                .as_ref()
                .map(|r| r.method.as_str())
                .unwrap_or("<unmatched>");
            let label = pending
                .as_ref()
                .and_then(|r| r.tool_name.as_deref())
                .unwrap_or(method);
            let violations = msg
                .get("result")
                .map(|r| inspect_tool_response(label, r))
                .unwrap_or_default();

            if !violations.is_empty() {
                match self.config.mode {
                    PolicyMode::Enforce => {
                        self.audit.log_with_latency(
                            &self.config.server_name,
                            "response",
                            method,
                            pending.as_ref().and_then(|r| r.tool_name.as_deref()),
                            "block",
                            latency_ms,
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "block", &violations);
                        if let Some(resp_id) = id {
                            return ServerAction::Forward(build_jsonrpc_error(
                                resp_id,
                                -32003,
                                &format_violations(&violations),
                            ));
                        }
                        return ServerAction::Drop;
                    }
                    PolicyMode::Sanitize => {
                        if let Some(res) = msg.get_mut("result") {
                            sanitize_json_response(res);
                        }
                        self.audit.log_with_latency(
                            &self.config.server_name,
                            "response",
                            method,
                            pending.as_ref().and_then(|r| r.tool_name.as_deref()),
                            "sanitize",
                            latency_ms,
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "sanitize", &violations);
                        if let Ok(serialized) = serde_json::to_string(&msg) {
                            return ServerAction::Forward(format!("{serialized}\n"));
                        }
                        return ServerAction::Drop;
                    }
                    PolicyMode::Audit => {
                        self.audit.log_with_latency(
                            &self.config.server_name,
                            "response",
                            method,
                            pending.as_ref().and_then(|r| r.tool_name.as_deref()),
                            "audit",
                            latency_ms,
                            &violations,
                        );
                        emit_stderr_alert(&self.config.server_name, "audit", &violations);
                    }
                }
            } else if let Some(req) = &pending {
                if matches!(
                    req.method.as_str(),
                    "tools/call" | "resources/read" | "prompts/get"
                ) {
                    self.audit.log_with_latency(
                        &self.config.server_name,
                        "response",
                        &req.method,
                        req.tool_name.as_deref(),
                        "allow",
                        latency_ms,
                        &[],
                    );
                }
            }
        }

        ServerAction::Forward(raw_line.to_string())
    }
}

/// Runs the proxy until the wrapped server closes its stdout, then returns its exit code.
///
/// Client input is read on a detached thread: that read only ends when the client closes stdin,
/// and a server that died must not leave the client waiting on a proxy that looks alive. The
/// caller is expected to exit the process with the returned code.
pub fn run_stdio_proxy(engine: ProxyEngine, command: &[String]) -> Result<i32, String> {
    let Some((program, args)) = command.split_first() else {
        return Err("missing wrapped MCP server command".to_string());
    };

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn MCP server `{program}`: {e}"))?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to acquire child stdin".to_string())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to acquire child stdout".to_string())?;

    // Shared so the server thread can answer blocked server-initiated requests.
    let child_stdin = Arc::new(Mutex::new(Some(child_stdin)));
    let engine = Arc::new(engine);
    let host_stdout = Arc::new(Mutex::new(std::io::stdout()));

    let stdin_client = Arc::clone(&child_stdin);
    let engine_client = Arc::clone(&engine);
    let stdout_client = Arc::clone(&host_stdout);
    thread::spawn(move || forward_client_input(&engine_client, &stdin_client, &stdout_client));

    {
        let mut reader = BufReader::new(child_stdout);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf);
                    match engine.handle_server_line(&line) {
                        ServerAction::Forward(out) => {
                            let mut guard = host_stdout.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = guard.write_all(out.as_bytes());
                            let _ = guard.flush();
                        }
                        ServerAction::ReplyToServer(out) => {
                            let mut guard = child_stdin.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(stdin) = guard.as_mut() {
                                let _ = stdin.write_all(out.as_bytes());
                                let _ = stdin.flush();
                            }
                        }
                        ServerAction::Drop => {}
                    }
                }
                Err(_) => break,
            }
        }
    }

    let status = wait_for_exit(&mut child, &child_stdin)?;

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Ok(128 + sig);
        }
    }
    Ok(status.code().unwrap_or(1))
}

/// Client -> server. Closes the server's stdin when the client is done.
fn forward_client_input(
    engine: &ProxyEngine,
    child_stdin: &Mutex<Option<ChildStdin>>,
    host_stdout: &Mutex<Stdout>,
) {
    let mut reader = BufReader::new(std::io::stdin().lock());
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let line = String::from_utf8_lossy(&buf);
                match engine.handle_client_line(&line) {
                    ClientAction::Forward(fwd) => {
                        let mut guard = child_stdin.lock().unwrap_or_else(|e| e.into_inner());
                        let Some(stdin) = guard.as_mut() else {
                            break;
                        };
                        if stdin.write_all(fwd.as_bytes()).is_err() || stdin.flush().is_err() {
                            break;
                        }
                    }
                    ClientAction::ReplyError(err_json) => {
                        let mut guard = host_stdout.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = guard.write_all(err_json.as_bytes());
                        let _ = guard.flush();
                    }
                    ClientAction::Drop => {}
                }
            }
        }
    }
    drop(child_stdin.lock().unwrap_or_else(|e| e.into_inner()).take());
}

/// Waits for a server that closed its stdout. It can no longer answer, so it is killed if it
/// does not exit on its own.
fn wait_for_exit(
    child: &mut Child,
    child_stdin: &Mutex<Option<ChildStdin>>,
) -> Result<ExitStatus, String> {
    let wait_err = |e| format!("failed waiting on MCP server process: {e}");
    let deadline = Instant::now() + CHILD_EXIT_GRACE;
    while Instant::now() < deadline {
        // Never block here: the client thread may hold the lock in a write the server ignores.
        if let Ok(mut guard) = child_stdin.try_lock() {
            drop(guard.take());
        }
        if let Some(status) = child.try_wait().map_err(wait_err)? {
            return Ok(status);
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    child.wait().map_err(wait_err)
}

/// Spawns an MCP server, runs `initialize` -> `notifications/initialized` -> `tools/list`
/// using the default timeout (`DEFAULT_HANDSHAKE_TIMEOUT_SECS`).
pub fn fetch_server_tools(command: &[String]) -> Result<Vec<Value>, String> {
    fetch_server_tools_with_timeout(command, Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS))
}

/// Spawns an MCP server, runs `initialize` -> `notifications/initialized` -> `tools/list`
/// with a strict total deadline so `pin`/`verify` never hangs CI indefinitely.
pub fn fetch_server_tools_with_timeout(
    command: &[String],
    timeout: Duration,
) -> Result<Vec<Value>, String> {
    let Some((program, args)) = command.split_first() else {
        return Err("missing MCP server command".to_string());
    };

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn MCP server `{program}`: {e}"))?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to open child stdin".to_string())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to open child stdout".to_string())?;

    let (tx, rx) = mpsc::channel::<Result<Option<String>, String>>();
    thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut buf: Vec<u8> = Vec::new();
        loop {
            buf.clear();
            // Bound every read so a hostile server cannot exhaust memory with one endless line.
            match (&mut reader)
                .take(MAX_FETCH_LINE_BYTES + 1)
                .read_until(b'\n', &mut buf)
            {
                Ok(0) => {
                    let _ = tx.send(Ok(None));
                    break;
                }
                Ok(_) => {
                    if buf.len() as u64 > MAX_FETCH_LINE_BYTES {
                        let _ = tx.send(Err(format!(
                            "MCP server line exceeded {} MiB limit",
                            MAX_FETCH_LINE_BYTES / (1024 * 1024)
                        )));
                        break;
                    }
                    let line = String::from_utf8_lossy(&buf).into_owned();
                    if tx.send(Ok(Some(line))).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(format!("failed reading MCP server response: {err}")));
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let result = (|| -> Result<Vec<Value>, String> {
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {
                    "name": "mcp-ward",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        writeln!(child_stdin, "{init_req}").map_err(|e| format!("write initialize failed: {e}"))?;
        child_stdin
            .flush()
            .map_err(|e| format!("flush initialize failed: {e}"))?;

        let _init_resp = read_jsonrpc_response_by_id_timeout(&rx, 1, deadline, timeout)?;

        let initialized_notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        writeln!(child_stdin, "{initialized_notif}")
            .map_err(|e| format!("write initialized notification failed: {e}"))?;

        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for page in 0..MAX_TOOL_PAGES as u64 {
            let id = page + 2;
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let list_req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/list",
                "params": params
            });
            writeln!(child_stdin, "{list_req}")
                .map_err(|e| format!("write tools/list failed: {e}"))?;
            child_stdin
                .flush()
                .map_err(|e| format!("flush tools/list failed: {e}"))?;

            let list_resp = read_jsonrpc_response_by_id_timeout(&rx, id, deadline, timeout)?;
            let result = list_resp.get("result");
            let page_tools = result
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    "MCP server `tools/list` response missing `result.tools` array".to_string()
                })?;
            tools.extend(page_tools.iter().cloned());

            // Some servers send an empty cursor instead of none on the last page.
            match result
                .and_then(|r| r.get("nextCursor"))
                .and_then(Value::as_str)
                .filter(|next| !next.is_empty())
            {
                None => return Ok(tools),
                Some(next) => {
                    if !seen_cursors.insert(next.to_string()) {
                        return Err("MCP server repeats a `tools/list` cursor".to_string());
                    }
                    cursor = Some(next.to_string());
                }
            }
        }
        Err(format!(
            "MCP server `tools/list` has more than {MAX_TOOL_PAGES} pages"
        ))
    })();

    drop(child_stdin);
    let _ = child.kill();
    let _ = child.wait();

    result
}

fn read_jsonrpc_response_by_id_timeout(
    rx: &Receiver<Result<Option<String>, String>>,
    expected_id: u64,
    deadline: Instant,
    total_timeout: Duration,
) -> Result<Value, String> {
    let expected_key = id_key(&json!(expected_id));
    for _ in 0..200 {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!(
                "MCP server timed out after {}s waiting for JSON-RPC id {expected_id}",
                total_timeout.as_secs()
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        match rx.recv_timeout(remaining) {
            Ok(Ok(None)) => {
                return Err(format!(
                    "MCP server closed stdout before replying to request id {expected_id}"
                ));
            }
            Ok(Ok(Some(line))) => {
                let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                if let Some(resp_id) = val.get("id") {
                    if id_key(resp_id) == expected_key {
                        return Ok(val);
                    }
                }
            }
            Ok(Err(err)) => return Err(err),
            Err(RecvTimeoutError::Timeout) => {
                return Err(format!(
                    "MCP server timed out after {}s waiting for JSON-RPC id {expected_id}",
                    total_timeout.as_secs()
                ));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(format!(
                    "MCP server closed stdout before replying to request id {expected_id}"
                ));
            }
        }
    }
    Err(format!(
        "exceeded response limit waiting for JSON-RPC id {expected_id}"
    ))
}

/// Canonicalizes JSON-RPC `id` values so equivalent numeric representations (`1`, `1.0`, `1e0`, `-0.0`)
/// always produce the same pending-request key as JavaScript/TypeScript MCP clients expect.
pub fn id_key(id: &Value) -> String {
    match id {
        Value::Null => "null".to_string(),
        Value::String(s) => format!("s:{}", serde_json::to_string(s).unwrap_or_default()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                format!("n:{i}")
            } else if let Some(u) = n.as_u64() {
                format!("n:{u}")
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() {
                    let norm = if f == 0.0 { 0.0 } else { f };
                    if norm.fract() == 0.0 && norm >= (i64::MIN as f64) && norm < (i64::MAX as f64)
                    {
                        format!("n:{}", norm as i64)
                    } else if norm.fract() == 0.0 && norm >= 0.0 && norm < (u64::MAX as f64) {
                        format!("n:{}", norm as u64)
                    } else {
                        format!("f:{norm}")
                    }
                } else {
                    format!("r:{n}")
                }
            } else {
                format!("r:{n}")
            }
        }
        other => format!("o:{other}"),
    }
}

fn build_jsonrpc_error(id: Value, code: i32, message: &str) -> String {
    let err = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": format!("Blocked by mcp-ward: {message}")
        }
    });
    format!("{err}\n")
}

/// Builds the client-facing JSON-RPC error text. It deliberately names only rule ids and a
/// fixed description, never the matched content: the error reaches the host LLM, and echoing
/// the attacker's payload back would re-deliver the very injection that was blocked.
/// Full details go to stderr and the audit log only.
fn format_violations(violations: &[Violation]) -> String {
    let mut seen: Vec<&str> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    for v in violations {
        if seen.contains(&v.rule_id) {
            continue;
        }
        seen.push(v.rule_id);
        parts.push(format!("[{}] {}", v.rule_id, rule_summary(v.rule_id)));
    }
    format!(
        "{} (details in mcp-ward stderr / audit log)",
        parts.join("; ")
    )
}

fn rule_summary(rule_id: &str) -> &'static str {
    match rule_id {
        "MW-001" => "tool argument targets a sensitive credential path",
        "MW-002" => "tool argument contains a dangerous execution payload",
        "MW-003" => "tool argument references an exfiltration sink",
        "MW-004" => "tool definitions do not match the pinned lockfile",
        "MW-005" => "tool definition contains poisoning or hidden instructions",
        "MW-006" => "server output contains prompt injection or hidden Unicode",
        "MW-007" => "tool is not permitted by the allow/deny policy",
        "MW-008" => "non-conforming JSON-RPC frame",
        _ => "security policy violation",
    }
}

fn emit_stderr_alert(server: &str, decision: &str, violations: &[Violation]) {
    let safe_server = sanitize_for_display(server);
    for v in violations {
        eprintln!(
            "[mcp-ward] server={} decision={} rule={} severity={} msg={}",
            safe_server,
            decision,
            v.rule_id,
            v.severity,
            sanitize_for_display(&v.message)
        );
    }
}
