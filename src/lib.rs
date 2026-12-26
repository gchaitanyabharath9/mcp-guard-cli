#![forbid(unsafe_code)]
//! `mcp-guard-cli`: a deterministic pre-execution policy gate for MCP `tools/call` requests.
//!
//! Decisions depend only on the request bytes and the policy; there is no model call,
//! no network access and no clock. Identical inputs give identical decisions.

pub mod pin;
pub mod sql;
pub mod strict_json;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Lowercase hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAction {
    #[default]
    Deny,
    Allow,
}

/// Per-tool SQL policy: which argument holds the SQL text and which relations it may read.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlRule {
    pub argument: String,
    pub allowed_relations: HashSet<String>,
    /// Functions permitted besides [`sql::ALLOWED_FUNCTIONS`].
    #[serde(default)]
    pub allowed_functions: HashSet<String>,
    /// If set, the only names a query may write after a dot; see [`sql::SqlOptions`].
    #[serde(default)]
    pub allowed_columns: HashSet<String>,
    /// Permit `WITH RECURSIVE`.
    #[serde(default)]
    pub allow_recursive: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Policy {
    #[serde(default)]
    pub default_action: DefaultAction,
    #[serde(default)]
    pub allowed_tools: HashSet<String>,
    #[serde(default)]
    pub blocked_tools: HashSet<String>,
    #[serde(default)]
    pub sql: HashMap<String, SqlRule>,
    /// Approved fingerprints (see `pin::fingerprint`) per tool, checked against `tools/list` results.
    #[serde(default)]
    pub pins: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinsFile {
    pins: HashMap<String, String>,
}

/// Parse YAML into `T` with fail-closed settings: duplicate keys and YAML merge keys (`<<`) are
/// errors, a policy is one document, and a budget sized for policy files bounds nesting depth,
/// node count and alias expansion. Errors are rendered on one line, without source snippets.
fn parse_yaml<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, String> {
    let budget = serde_saphyr::budget! {
        max_depth: 32,
        flow_nesting_limit: 32,
        max_documents: 1,
        max_nodes: 100_000,
        max_events: 200_000,
        max_aliases: 1_000,
        max_anchors: 1_000,
    };
    let opts = serde_saphyr::options! {
        budget: budget,
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        merge_keys: serde_saphyr::MergeKeyPolicy::Error,
        with_snippet: false,
    };
    serde_saphyr::from_str_with_options(s, opts).map_err(|e| e.to_string().replace('\n', " "))
}

impl Policy {
    pub fn from_yaml(s: &str) -> Result<Self, String> {
        parse_yaml(s).map_err(|e| format!("invalid policy: {e}"))
    }

    /// Merge approved fingerprints from a separate `pins:` file (the output of `--print-pins`).
    /// Fails closed: an unknown key, or a pin that disagrees with one already in the policy, is an error.
    pub fn merge_pins_yaml(&mut self, s: &str) -> Result<(), String> {
        let f: PinsFile = parse_yaml(s).map_err(|e| format!("invalid pins file: {e}"))?;
        for (name, hash) in f.pins {
            match self.pins.get(&name) {
                Some(existing) if *existing != hash => {
                    return Err(format!(
                        "pin for '{name}' conflicts with the one in the policy"
                    ));
                }
                _ => {
                    self.pins.insert(name, hash);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub allow: bool,
    pub reason: String,
    pub tool: Option<String>,
    /// SHA-256 of the exact request bytes, so a decision can be tied to its input in an audit log.
    pub request_sha256: String,
}

fn decide(allow: bool, reason: impl Into<String>, tool: Option<String>, sha: String) -> Decision {
    Decision {
        allow,
        reason: reason.into(),
        tool,
        request_sha256: sha,
    }
}

/// Evaluate one raw JSON-RPC request. Non-`tools/call` methods pass through
/// (this gate only guards tool execution).
pub fn evaluate(policy: &Policy, raw: &[u8]) -> Decision {
    let sha = sha256_hex(raw);
    let parsed: Value = match strict_json::from_slice(raw) {
        Ok(v) => v,
        Err(e) => return decide(false, format!("malformed JSON: {e}"), None, sha),
    };
    match &parsed {
        // JSON-RPC batch: every item must be allowed. An empty batch is invalid.
        Value::Array(items) => {
            if items.is_empty() {
                return decide(false, "empty JSON-RPC batch", None, sha);
            }
            for (i, item) in items.iter().enumerate() {
                let d = evaluate_one(policy, item, sha.clone());
                if !d.allow {
                    return decide(false, format!("batch item {i}: {}", d.reason), d.tool, sha);
                }
            }
            decide(
                true,
                format!("batch of {}: all items allowed", items.len()),
                None,
                sha,
            )
        }
        other => evaluate_one(policy, other, sha),
    }
}

fn evaluate_one(policy: &Policy, req: &Value, sha: String) -> Decision {
    if !req.is_object() {
        return decide(false, "not a JSON-RPC message object", None, sha);
    }
    if req.get("method").and_then(Value::as_str) != Some("tools/call") {
        return decide(true, "not a tools/call request", None, sha);
    }
    let Some(tool) = req.pointer("/params/name").and_then(Value::as_str) else {
        return decide(false, "tools/call without params.name", None, sha);
    };
    let tool_s = Some(tool.to_string());

    if policy.blocked_tools.contains(tool) {
        return decide(false, "tool is on the blocklist", tool_s, sha);
    }
    let listed = policy.allowed_tools.contains(tool);
    if !listed && policy.default_action == DefaultAction::Deny {
        return decide(
            false,
            "tool is not on the allowlist (default deny)",
            tool_s,
            sha,
        );
    }

    if let Some(rule) = policy.sql.get(tool) {
        let sql = req
            .pointer("/params/arguments")
            .and_then(|a| a.get(&rule.argument))
            .and_then(Value::as_str);
        let Some(sql) = sql else {
            return decide(
                false,
                format!("missing SQL argument '{}'", rule.argument),
                tool_s,
                sha,
            );
        };
        let options = sql::SqlOptions {
            allowed_functions: Some(&rule.allowed_functions),
            allowed_columns: Some(&rule.allowed_columns),
            allow_recursive: rule.allow_recursive,
        };
        if let Err(why) = sql::validate_read_only_sql_with(sql, &rule.allowed_relations, &options) {
            return decide(false, why, tool_s, sha);
        }
    }
    decide(true, "permitted by policy", tool_s, sha)
}

/// Check a raw `tools/list` JSON-RPC *response* against the policy's pins. Fails closed:
/// malformed input, a response that is not a `tools/list` result, an empty pin set, a tool
/// whose description or schema no longer matches its pin, and a callable tool with no pin
/// are all denied. Tools the policy would deny anyway are not checked.
///
/// Pagination: each response page is checked on its own; the caller must feed every page.
pub fn evaluate_tools_list(policy: &Policy, raw: &[u8]) -> Decision {
    let sha = sha256_hex(raw);
    let v: Value = match strict_json::from_slice(raw) {
        Ok(v) => v,
        Err(e) => return decide(false, format!("malformed JSON: {e}"), None, sha),
    };
    let Some(tools) = v.pointer("/result/tools").and_then(Value::as_array) else {
        return decide(false, "not a tools/list result", None, sha);
    };
    if policy.pins.is_empty() {
        return decide(false, "no pins configured", None, sha);
    }
    let mut problems: Vec<String> = Vec::new();
    for t in tools {
        let Some((name, fp)) = pin::fingerprint(t) else {
            problems.push("tool entry without a string name".to_string());
            continue;
        };
        if policy.blocked_tools.contains(&name) {
            continue;
        }
        let callable =
            policy.allowed_tools.contains(&name) || policy.default_action == DefaultAction::Allow;
        match policy.pins.get(&name) {
            Some(p) if p.eq_ignore_ascii_case(&fp) => {}
            Some(p) => problems.push(format!(
                "'{name}' changed since approval (pinned {p}, got {fp})"
            )),
            None if callable => problems.push(format!("'{name}' is callable but has no pin")),
            None => {}
        }
    }
    if problems.is_empty() {
        decide(true, "all callable tools match their pins", None, sha)
    } else {
        decide(false, problems.join("; "), None, sha)
    }
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn sha256_hex_matches_known_vector() {
        // FIPS 180-2 test vector for "abc".
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
