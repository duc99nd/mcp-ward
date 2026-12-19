use crate::inspect::sanitize_for_display;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerLock {
    pub tools: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lockfile {
    pub version: u32,
    pub servers: BTreeMap<String, ServerLock>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self {
            version: 1,
            servers: BTreeMap::new(),
        }
    }
}

impl Lockfile {
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read lockfile {}: {e}", path.display()))?;
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse lockfile {}: {e}", path.display()))?;
        for (server, lock) in &parsed.servers {
            for (tool, hash) in &lock.tools {
                if !is_valid_sha256_hex(hash) {
                    return Err(format!(
                        "invalid lockfile {}: tool `{}` of server `{}` has a malformed hash (expected 64 lowercase hex chars)",
                        path.display(),
                        sanitize_for_display(tool),
                        sanitize_for_display(server)
                    ));
                }
            }
        }
        Ok(Some(parsed))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
            }
        }
        let rendered = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize lockfile: {e}"))?;
        let content = format!("{rendered}\n");

        // Atomic write via sibling temporary file + sync + rename so crashes never truncate the lockfile.
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mcp-ward.lock.json");
        let tmp_name = format!(".{file_name}.tmp.{pid}.{nanos}");
        let tmp_path = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => Path::new(&tmp_name).to_path_buf(),
        };

        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to write lockfile {}: {err}",
                path.display()
            ));
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to atomically replace lockfile {}: {err}",
                path.display()
            ));
        }

        Ok(())
    }
}

/// Deterministic canonical JSON string with recursively sorted object keys.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let k_json = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                    let v_json = canonical_json(&map[k]);
                    format!("{k_json}:{v_json}")
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Safe char-boundary prefix helper so malformed/short/non-ASCII lockfile hashes never panic.
fn short_hash(hash: &str) -> String {
    hash.chars().take(12).collect()
}

/// Derives a collision-resistant default logical server name: `<basename>-<12 hex>`, where the
/// suffix is the SHA-256 of the full argv joined with NUL. Every `npx`/`uvx`/`node`/`python`
/// server therefore gets a distinct lockfile key. `--server` remains the recommended override.
pub fn derive_default_server_name(command: &[String]) -> String {
    let exe = command
        .first()
        .and_then(|first| first.rsplit(['/', '\\']).next())
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp-server");
    let digest = sha256_hex(&command.join("\0"));
    let suffix: String = digest.chars().take(12).collect();
    format!("{exe}-{suffix}")
}

/// Computes a canonical SHA-256 digest over a tool's security-relevant fields:
/// `name`, `title`, `description`, `inputSchema`, `outputSchema`, and `annotations`.
pub fn hash_tool_definition(tool: &Value) -> String {
    let mut pinned = Map::new();
    if let Some(obj) = tool.as_object() {
        for key in [
            "name",
            "title",
            "description",
            "inputSchema",
            "outputSchema",
            "annotations",
        ] {
            if let Some(v) = obj.get(key) {
                pinned.insert(key.to_string(), v.clone());
            }
        }
    }
    sha256_hex(&canonical_json(&Value::Object(pinned)))
}

/// Returns sorted unique tool names that appear more than once in a `tools/list` array.
pub fn find_duplicate_tool_names(tools: &[Value]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut dupes = BTreeSet::new();
    for tool in tools {
        if let Some(name) = tool.get("name").and_then(Value::as_str) {
            if !seen.insert(name.to_string()) {
                dupes.insert(name.to_string());
            }
        }
    }
    dupes.into_iter().collect()
}

pub fn extract_tool_hashes(tools: &[Value]) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for tool in tools {
        if let Some(name) = tool.get("name").and_then(Value::as_str) {
            let hash = hash_tool_definition(tool);
            if let Some(prev) = map.get(name) {
                // Never allow a duplicate trailing benign entry to shadow a mutated earlier entry.
                let combined = sha256_hex(&format!("duplicate:{prev}:{hash}"));
                map.insert(name.to_string(), combined);
            } else {
                map.insert(name.to_string(), hash);
            }
        }
    }
    map
}

/// Compares live `tools/list` output against a pinned `ServerLock`.
/// Returns human-readable drift/rug-pull errors when any tool was mutated or newly injected.
pub fn diff_tool_hashes(expected: &ServerLock, actual: &BTreeMap<String, String>) -> Vec<String> {
    let mut diffs = Vec::new();
    for (name, actual_hash) in actual {
        match expected.tools.get(name) {
            None => diffs.push(format!(
                "unexpected unpinned tool `{name}` appeared (sha256:{})",
                short_hash(actual_hash)
            )),
            Some(expected_hash) if expected_hash != actual_hash => diffs.push(format!(
                "tool `{name}` definition mutated (expected {}, got {})",
                short_hash(expected_hash),
                short_hash(actual_hash)
            )),
            Some(_) => {}
        }
    }
    diffs
}
