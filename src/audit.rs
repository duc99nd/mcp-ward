use crate::inspect::{Violation, sanitize_for_display};
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
pub struct AuditRecord<'a> {
    pub timestamp_ms: u128,
    pub server: String,
    pub phase: &'a str,
    pub method: &'a str,
    pub tool: Option<String>,
    pub decision: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub violations: &'a [Violation],
}

pub struct AuditLogger {
    file: Option<Mutex<File>>,
}

impl AuditLogger {
    pub fn open(path: Option<&Path>) -> Result<Self, String> {
        let Some(p) = path else {
            return Ok(Self { file: None });
        };
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create audit dir {}: {e}", parent.display()))?;
            }
        }
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .map_err(|e| format!("failed to open audit log {}: {e}", p.display()))?;
        Ok(Self {
            file: Some(Mutex::new(f)),
        })
    }

    pub fn log(
        &self,
        server: &str,
        phase: &str,
        method: &str,
        tool: Option<&str>,
        decision: &str,
        violations: &[Violation],
    ) {
        self.log_with_latency(server, phase, method, tool, decision, None, violations);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_with_latency(
        &self,
        server: &str,
        phase: &str,
        method: &str,
        tool: Option<&str>,
        decision: &str,
        latency_ms: Option<u64>,
        violations: &[Violation],
    ) {
        let Some(mutex) = &self.file else {
            return;
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let record = AuditRecord {
            timestamp_ms: ts,
            server: sanitize_for_display(server),
            phase,
            method,
            tool: tool.map(sanitize_for_display),
            decision,
            latency_ms,
            violations,
        };
        if let Ok(line) = serde_json::to_string(&record) {
            let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}
