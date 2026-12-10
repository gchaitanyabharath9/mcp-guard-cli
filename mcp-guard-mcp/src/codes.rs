//! Adapter-generated reason codes (mapping version 2: adds SQL_TOO_LARGE and
//! SQL_CHECK_UNAVAILABLE for core 0.4.0).
//!
//! The core returns free-text reasons. These codes are derived from that text by exact or
//! prefix match, for machine use only. They are never used to decide allow or deny: the
//! `allow` value always comes from the core's `Decision`. Unknown text maps to `UNMAPPED`.
//! Every mapping has a test in `tests/codes.rs`.
use serde_json::{json, Value};

pub const MAPPING_VERSION: &str = "2";

const EXACT: &[(&str, &str)] = &[
    ("permitted by policy", "ALLOWED_BY_POLICY"),
    ("not a tools/call request", "NOT_A_TOOL_CALL"),
    ("tool is on the blocklist", "TOOL_BLOCKLISTED"),
    (
        "tool is not on the allowlist (default deny)",
        "TOOL_NOT_ALLOWLISTED",
    ),
    ("tools/call without params.name", "MISSING_TOOL_NAME"),
    ("not a JSON-RPC message object", "NOT_JSONRPC_OBJECT"),
    ("empty JSON-RPC batch", "EMPTY_BATCH"),
    (
        "exactly one statement is permitted (stacked statements blocked)",
        "SQL_STACKED_STATEMENTS",
    ),
    ("only SELECT-shaped queries are permitted", "SQL_NOT_SELECT"),
    (
        "query must read at least one allowlisted relation",
        "SQL_NO_RELATION",
    ),
    ("SELECT ... INTO creates a table", "SQL_SELECT_INTO"),
    (
        "locking clauses (FOR UPDATE/SHARE) are not read-only",
        "SQL_LOCKING_CLAUSE",
    ),
    ("all callable tools match their pins", "PINS_ALL_MATCH"),
    ("no pins configured", "PINS_NONE_CONFIGURED"),
    ("not a tools/list result", "NOT_TOOLS_LIST"),
    ("tool entry without a string name", "TOOL_ENTRY_INVALID"),
];

const PREFIX: &[(&str, &str)] = &[
    ("malformed JSON: ", "MALFORMED_JSON"),
    ("missing SQL argument '", "SQL_ARGUMENT_MISSING"),
    ("SQL parse error: ", "SQL_PARSE_ERROR"),
    ("blocked function '", "SQL_BLOCKED_FUNCTION"),
    ("SQL argument exceeds ", "SQL_TOO_LARGE"),
    ("SQL check could not run: ", "SQL_CHECK_UNAVAILABLE"),
];

/// Codes describing malformed input rather than a policy decision about a well-formed call.
const MALFORMED: &[&str] = &[
    "MALFORMED_JSON",
    "NOT_JSONRPC_OBJECT",
    "EMPTY_BATCH",
    "MISSING_TOOL_NAME",
    "NOT_TOOLS_LIST",
    "TOOL_ENTRY_INVALID",
];

#[derive(Debug, Clone, PartialEq)]
pub struct ReasonCode {
    pub code: &'static str,
    /// Set when the core reason was "batch item N: ...".
    pub batch_item: Option<usize>,
}

impl ReasonCode {
    pub fn input_class(&self) -> &'static str {
        if self.code == "UNMAPPED" {
            "unknown"
        } else if MALFORMED.contains(&self.code) {
            "malformed_input"
        } else {
            "policy"
        }
    }

    pub fn to_value(&self) -> Value {
        json!({
            "code": self.code,
            "batch_item": self.batch_item,
            "source": "adapter-generated",
            "mapping_version": MAPPING_VERSION,
            "note": "Derived from the core's reason text for machine use; the decision itself comes only from the core.",
        })
    }
}

fn single(r: &str) -> &'static str {
    if let Some((_, c)) = EXACT.iter().find(|(t, _)| *t == r) {
        return c;
    }
    if let Some((_, c)) = PREFIX.iter().find(|(p, _)| r.starts_with(p)) {
        return c;
    }
    if r.starts_with("relation '") && r.ends_with("' is not allowlisted") {
        return "SQL_RELATION_NOT_ALLOWLISTED";
    }
    if r.starts_with("batch of ") && r.ends_with(": all items allowed") {
        return "ALLOWED_BATCH";
    }
    // tools/list problems are joined with "; " by the core
    if r.contains("; ") {
        return "PIN_PROBLEMS_MULTIPLE";
    }
    if r.starts_with('\'') && r.contains("' changed since approval (pinned ") {
        return "PIN_MISMATCH";
    }
    if r.starts_with('\'') && r.ends_with("' is callable but has no pin") {
        return "PIN_MISSING";
    }
    "UNMAPPED"
}

/// Map a core reason to an adapter-generated code.
pub fn map_reason(reason: &str) -> ReasonCode {
    if let Some(rest) = reason.strip_prefix("batch item ") {
        if let Some((n, inner)) = rest.split_once(": ") {
            if let Ok(i) = n.parse::<usize>() {
                return ReasonCode {
                    code: single(inner),
                    batch_item: Some(i),
                };
            }
        }
    }
    ReasonCode {
        code: single(reason),
        batch_item: None,
    }
}
