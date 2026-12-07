#![forbid(unsafe_code)]
//! `mcp-guard-cli`: a deterministic pre-execution policy gate for MCP `tools/call` requests.
//!
//! Decisions depend only on the request bytes and the policy; there is no model call,
//! no network access and no clock. Identical inputs give identical decisions.

pub mod sql;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAction {
    #[default]
    Deny,
    Allow,
}

/// Per-tool SQL policy: which argument holds the SQL text and which relations it may read.
#[derive(Debug, Clone, Deserialize)]
pub struct SqlRule {
    pub argument: String,
    pub allowed_relations: HashSet<String>,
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
}

impl Policy {
    pub fn from_yaml(s: &str) -> Result<Self, String> {
        serde_yaml::from_str(s).map_err(|e| format!("invalid policy: {e}"))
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
    Decision { allow, reason: reason.into(), tool, request_sha256: sha }
}

/// Evaluate one raw JSON-RPC request. Non-`tools/call` methods pass through
/// (this gate only guards tool execution).
pub fn evaluate(policy: &Policy, raw: &[u8]) -> Decision {
    let sha = format!("{:x}", Sha256::digest(raw));
    let req: Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(e) => return decide(false, format!("malformed JSON: {e}"), None, sha),
    };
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
        return decide(false, "tool is not on the allowlist (default deny)", tool_s, sha);
    }

    if let Some(rule) = policy.sql.get(tool) {
        let sql = req
            .pointer("/params/arguments")
            .and_then(|a| a.get(&rule.argument))
            .and_then(Value::as_str);
        let Some(sql) = sql else {
            return decide(false, format!("missing SQL argument '{}'", rule.argument), tool_s, sha);
        };
        if let Err(why) = sql::validate_read_only_sql(sql, &rule.allowed_relations) {
            return decide(false, why, tool_s, sha);
        }
    }
    decide(true, "permitted by policy", tool_s, sha)
}
