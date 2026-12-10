//! Adapter between MCP tools and the existing `mcp-guard-cli` library.
//!
//! Every decision comes from the core (`evaluate`, `evaluate_tools_list`, `Policy::from_yaml`,
//! `Policy::merge_pins_yaml`, `pin::fingerprint`). This crate adds input limits, provenance
//! labels and adapter-generated reason codes. It adds no security semantics and never executes,
//! blocks or forwards the evaluated tool call: the results are advisory.
#![forbid(unsafe_code)]

pub mod bounded;
pub mod codes;
pub mod frame_limit;
pub mod server;

use mcp_guard_cli::{evaluate, evaluate_tools_list, pin, DefaultAction, Policy};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Limits, applied before any parsing in the adapter. The protocol frame limit is enforced by
/// the rmcp transport (`AsyncRwTransport::with_max_line_length`).
pub mod limits {
    /// Largest JSON-RPC frame (one line on stdin) the transport will buffer.
    pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
    /// Largest number of JSON values (`[`, `{`, `,` outside strings, plus 1) per stdin frame.
    pub const MAX_FRAME_VALUES: usize = 65_536;
    /// Deepest array/object nesting per stdin frame. Deeper frames get an error reply tied to
    /// their id; serde_json's own limit (128) would otherwise drop them without any reply.
    pub const MAX_FRAME_DEPTH: usize = 64;
    /// Largest request text, reconstructed request or tool object evaluated.
    pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
    /// Largest policy or pins text accepted by `validate_policy` (YAML parsing cost grows
    /// quadratically with unclosed flow nesting; see THREAT_MODEL.md T-20).
    pub const MAX_POLICY_BYTES: usize = 64 * 1024;
    /// Deepest flow-collection nesting (`[` / `{`) accepted in supplied YAML.
    pub const MAX_YAML_FLOW_DEPTH: usize = 32;
    /// Concurrent tool calls; excess calls are rejected, not queued.
    pub const MAX_INFLIGHT: usize = 8;
    /// Requests read but not yet answered; past this the server stops reading stdin.
    pub const MAX_PENDING_REQUESTS: usize = 32;
    /// Largest serialized tool result.
    pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
}

/// Shown in every result and in the server instructions.
pub const ADVISORY_NOTICE: &str = "Advisory evaluation only. mcp-guard-mcp does not execute, \
block or forward tool calls; acting on this result is up to the client or operator. Runtime \
enforcement requires mcp-guard-cli (or a gateway) placed in the actual call path.";

/// Core reason for a message that is not a `tools/call` request (passed through, allow = true).
const NOT_A_TOOL_CALL_REASON: &str = "not a tools/call request";
pub const PASS_THROUGH_NOTE: &str = "Not a tools/call request (method missing, misspelled or \
miscased, or a batch). The policy engine passes such messages through, so outcome \"allow\" here \
approves no tool call.";
pub const HASH_SCOPE: &str = "decision.request_sha256 is the SHA-256 of the exact request bytes \
that were evaluated. It equals the hash of the client's original message only when \
request_source is client_request_text and those bytes are what the client sends.";

/// The operator's active policy, loaded once at startup and never changed afterwards.
pub struct ActivePolicy {
    pub policy: Policy,
    pub policy_sha256: String,
    pub pins_sha256: Option<String>,
}

impl ActivePolicy {
    /// Load from file contents. Errors are the core's own messages.
    pub fn load(policy_text: &str, pins_text: Option<&str>) -> Result<Self, String> {
        let mut policy = Policy::from_yaml(policy_text)?;
        if let Some(p) = pins_text {
            policy.merge_pins_yaml(p)?;
        }
        Ok(Self {
            policy,
            policy_sha256: sha256_hex(policy_text.as_bytes()),
            pins_sha256: pins_text.map(|p| sha256_hex(p.as_bytes())),
        })
    }
}

/// Adapter failures. None of these carries a decision; they are reported with `isError: true`.
#[derive(Debug, PartialEq)]
pub enum AdapterError {
    /// The tool arguments are unusable (wrong combination, missing name, too large).
    InvalidArguments(String),
    /// Too many tool calls in flight.
    Busy,
    /// The core panicked or another internal failure occurred. Never reported as allow.
    Internal(String),
}

impl AdapterError {
    pub fn to_value(&self) -> Value {
        let (class, msg) = match self {
            AdapterError::InvalidArguments(m) => ("invalid_arguments", m.as_str()),
            AdapterError::Busy => ("busy", "too many tool calls in flight; retry later"),
            AdapterError::Internal(m) => ("internal_error", m.as_str()),
        };
        json!({
            "error_class": class,
            "message": msg,
            "evaluated": false,
            "note": "No decision was made. This is not an allow.",
            "advisory": ADVISORY_NOTICE,
        })
    }
}

pub fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

/// Canonical JSON: object keys sorted, no insignificant whitespace, serde_json string escaping.
/// Used only to build reconstructed requests, so the evaluated bytes do not depend on the
/// key order or whitespace of the client's arguments.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("string serializes"));
                out.push(':');
                write_canonical(&m[*k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).expect("scalar serializes")),
    }
}

/// Run a core call, turning a panic into an internal error (never an allow).
pub fn guarded<T>(f: impl FnOnce() -> T) -> Result<T, AdapterError> {
    catch_unwind(AssertUnwindSafe(f))
        .map_err(|_| AdapterError::Internal("the policy engine failed; no decision".into()))
}

fn decision_view(d: &mcp_guard_cli::Decision) -> Result<Value, AdapterError> {
    let decision = serde_json::to_value(d)
        .map_err(|_| AdapterError::Internal("decision did not serialize".into()))?;
    let rc = codes::map_reason(&d.reason);
    Ok(json!({
        "outcome": if d.allow { "allow" } else { "deny" },
        "decision": decision,
        "reason_code": rc.to_value(),
        "input_class": rc.input_class(),
    }))
}

/// Request text supplied by the client, or a request reconstructed from a tool name and arguments.
pub enum CheckInput {
    RequestText(String),
    ToolCall {
        name: String,
        arguments: Option<Map<String, Value>>,
    },
}

/// MCP-01 check_tool_call: evaluate a proposed call with the active policy. Never executes it.
pub fn check_tool_call(active: &ActivePolicy, input: CheckInput) -> Result<Value, AdapterError> {
    let (bytes, source) = match input {
        CheckInput::RequestText(t) => {
            if t.len() > limits::MAX_REQUEST_BYTES {
                return Err(AdapterError::InvalidArguments(format!(
                    "request is {} bytes; the limit is {}",
                    t.len(),
                    limits::MAX_REQUEST_BYTES
                )));
            }
            (t.into_bytes(), "client_request_text")
        }
        CheckInput::ToolCall { name, arguments } => {
            if name.is_empty() {
                return Err(AdapterError::InvalidArguments(
                    "tool_name must not be empty".into(),
                ));
            }
            let req = json!({
                "jsonrpc": "2.0",
                "id": 0,
                "method": "tools/call",
                "params": {"name": name, "arguments": Value::Object(arguments.unwrap_or_default())},
            });
            let text = canonical_json(&req);
            if text.len() > limits::MAX_REQUEST_BYTES {
                return Err(AdapterError::InvalidArguments(format!(
                    "reconstructed request is {} bytes; the limit is {}",
                    text.len(),
                    limits::MAX_REQUEST_BYTES
                )));
            }
            (
                text.into_bytes(),
                "reconstructed_from_tool_name_and_arguments",
            )
        }
    };
    let d = guarded(|| evaluate(&active.policy, &bytes))?;
    let mut v = decision_view(&d)?;
    let m = v.as_object_mut().expect("object");
    // The core passes through anything that is not a `tools/call` request, with allow = true
    // (audit F-08). Say so explicitly, so the allow cannot be read as approval of a tool call.
    let applies = d.reason != NOT_A_TOOL_CALL_REASON;
    m.insert("applies_to_tool_call".into(), json!(applies));
    if !applies {
        m.insert("note".into(), json!(PASS_THROUGH_NOTE));
    }
    m.insert("request_source".into(), json!(source));
    m.insert("hash_scope".into(), json!(HASH_SCOPE));
    m.insert("policy_sha256".into(), json!(active.policy_sha256));
    m.insert("advisory".into(), json!(ADVISORY_NOTICE));
    Ok(v)
}

/// Deepest `[` / `{` nesting in YAML text, as a cheap check before the parser runs.
///
/// It must never under-count real flow nesting, so it errs towards counting (audit F-02):
/// - a quote opens a quoted scalar only where a scalar can start (line start, or after
///   `[`, `{`, `,`, `: `, `- `, `? `), so an apostrophe inside a plain scalar (`it's`) hides nothing;
/// - quote state ends at each line break, so a quote can hide at most the rest of its own line;
/// - `#` at line start or after a space starts a comment, and quotes inside comments are ignored.
///
/// Brackets inside multi-line quoted scalars are therefore counted; that only makes it stricter.
pub fn yaml_flow_depth(s: &str) -> usize {
    let (mut depth, mut max) = (0usize, 0usize);
    let (mut in_single, mut in_double, mut escaped, mut in_comment) = (false, false, false, false);
    // true where a scalar may begin: line start (after indentation) or after an indicator
    let mut scalar_start = true;
    let mut prev = '\n';
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\n' || c == '\r' {
            (in_single, in_double, escaped, in_comment) = (false, false, false, false);
            scalar_start = true;
            prev = c;
            continue;
        }
        if in_comment {
            continue;
        }
        if in_double {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            prev = c;
            continue;
        }
        if in_single {
            if c == '\'' {
                // `''` is an escaped quote inside a single-quoted scalar
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    in_single = false;
                }
            }
            prev = c;
            continue;
        }
        match c {
            '#' if prev.is_whitespace() => in_comment = true,
            '"' if scalar_start => in_double = true,
            '\'' if scalar_start => in_single = true,
            '[' | '{' => {
                depth += 1;
                max = max.max(depth);
            }
            ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        scalar_start = match c {
            ' ' | '\t' => scalar_start || matches!(prev, ':' | '-' | '?'),
            '[' | '{' | ',' => true,
            _ => false,
        };
        prev = c;
    }
    max
}

fn yaml_input_ok(what: &str, s: &str) -> Result<(), AdapterError> {
    if s.len() > limits::MAX_POLICY_BYTES {
        return Err(AdapterError::InvalidArguments(format!(
            "{what} is {} bytes; the limit is {}",
            s.len(),
            limits::MAX_POLICY_BYTES
        )));
    }
    let depth = yaml_flow_depth(s);
    if depth > limits::MAX_YAML_FLOW_DEPTH {
        return Err(AdapterError::InvalidArguments(format!(
            "{what} has flow nesting depth {depth}; the adapter limit is {} (rejected before parsing)",
            limits::MAX_YAML_FLOW_DEPTH
        )));
    }
    Ok(())
}

/// MCP-02 validate_policy: parse supplied policy text (and optional pins text) with the core
/// parser. The active policy is never read or changed.
pub fn validate_policy(policy_yaml: &str, pins_yaml: Option<&str>) -> Result<Value, AdapterError> {
    yaml_input_ok("policy_yaml", policy_yaml)?;
    if let Some(p) = pins_yaml {
        yaml_input_ok("pins_yaml", p)?;
    }
    let parsed = guarded(|| {
        let mut policy = Policy::from_yaml(policy_yaml).map_err(|e| ("policy", e))?;
        if let Some(p) = pins_yaml {
            policy.merge_pins_yaml(p).map_err(|e| ("pins", e))?;
        }
        Ok::<Policy, (&str, String)>(policy)
    })?;
    let mut v = match parsed {
        Ok(p) => json!({
            "valid": true,
            "summary": {
                "default_action": if p.default_action == DefaultAction::Deny { "deny" } else { "allow" },
                "allowed_tools": p.allowed_tools.len(),
                "blocked_tools": p.blocked_tools.len(),
                "sql_rules": p.sql.len(),
                "pins": p.pins.len(),
            },
        }),
        Err((stage, error)) => json!({"valid": false, "stage": stage, "error": error}),
    };
    let m = v.as_object_mut().expect("object");
    m.insert("active_policy_changed".into(), json!(false));
    m.insert(
        "note".into(),
        json!("Validated with the mcp-guard-cli parser. The server's active policy is unchanged."),
    );
    Ok(v)
}

/// MCP-03 inspect_tool_schema: fingerprint one tools/list entry and check it against the active
/// policy's pins with the core's own tools/list check. Descriptions are hashed, never interpreted.
pub fn inspect_tool_schema(
    active: &ActivePolicy,
    tool: Map<String, Value>,
) -> Result<Value, AdapterError> {
    let tool = Value::Object(tool);
    let size = canonical_json(&tool).len();
    if size > limits::MAX_REQUEST_BYTES {
        return Err(AdapterError::InvalidArguments(format!(
            "tool is {size} bytes; the limit is {}",
            limits::MAX_REQUEST_BYTES
        )));
    }
    let Some((name, fingerprint)) = guarded(|| pin::fingerprint(&tool))? else {
        return Err(AdapterError::InvalidArguments(
            "tool must have a string \"name\"".into(),
        ));
    };
    let p = &active.policy;
    let list_status = if p.blocked_tools.contains(&name) {
        "blocked"
    } else if p.allowed_tools.contains(&name) {
        "allowed"
    } else if p.default_action == DefaultAction::Allow {
        "callable_by_default_allow"
    } else {
        "denied_by_default"
    };
    let pin_status = match p.pins.get(&name) {
        Some(pinned) if pinned.eq_ignore_ascii_case(&fingerprint) => "matches_pin",
        Some(_) => "differs_from_pin",
        None => "no_pin_configured",
    };
    let list = canonical_json(&json!({"jsonrpc":"2.0","id":0,"result":{"tools":[tool]}}));
    let mut d = guarded(|| evaluate_tools_list(p, list.as_bytes()))?;
    // The operator's pinned value is not the client's business: keep the client's own
    // fingerprint, withhold the configured one (security review F5).
    if let Some(pinned) = p.pins.get(&name) {
        d.reason = d.reason.replace(
            &format!("(pinned {pinned}, got "),
            "(pinned value withheld, got ",
        );
    }
    let mut v = decision_view(&d)?;
    let m = v.as_object_mut().expect("object");
    // The list holds one tool whose name is known, so derive pin codes from the exact reasons the
    // core builds for that name. Substring matching on the reason could be steered by a crafted
    // name, e.g. one containing "; " (audit F-06).
    let exact = if d.reason == format!("'{name}' is callable but has no pin") {
        Some("PIN_MISSING")
    } else if d
        .reason
        .starts_with(&format!("'{name}' changed since approval (pinned "))
    {
        Some("PIN_MISMATCH")
    } else {
        None
    };
    if let Some(code) = exact {
        let rc = codes::ReasonCode {
            code,
            batch_item: None,
        };
        m.insert("reason_code".into(), rc.to_value());
        m.insert("input_class".into(), json!(rc.input_class()));
    }
    m.insert("tool_name".into(), json!(name));
    m.insert("fingerprint_sha256".into(), json!(fingerprint));
    m.insert("list_status".into(), json!(list_status));
    m.insert("pin_status".into(), json!(pin_status));
    m.insert(
        "checks_performed".into(),
        json!([
            "SHA-256 fingerprint of name, description and inputSchema (mcp-guard-cli pin format)",
            "comparison with the operator's configured pin for this tool",
            "allow/block list status under the active policy",
            "mcp-guard-cli tools/list pin check on a one-tool list (the decision field)"
        ]),
    );
    m.insert(
        "checks_not_performed".into(),
        json!([
            "semantic or prompt-injection analysis of the description",
            "JSON Schema validity of inputSchema",
            "behaviour of the tool at runtime",
            "fields other than name, description and inputSchema"
        ]),
    );
    m.insert("policy_sha256".into(), json!(active.policy_sha256));
    m.insert("advisory".into(), json!(ADVISORY_NOTICE));
    Ok(v)
}

/// MCP-06 get_guard_status: versions, protocol support, tools and limits. No policy content,
/// paths, counts or environment.
pub fn guard_status(active: &ActivePolicy, protocol_versions: &[String]) -> Value {
    json!({
        "server": {"name": "mcp-guard-mcp", "version": env!("CARGO_PKG_VERSION")},
        "core": {"name": "mcp-guard-cli", "version": mcp_core_version()},
        "mode": "advisory",
        "protocol_versions_supported": protocol_versions,
        "tools": ["check_tool_call", "validate_policy", "inspect_tool_schema", "get_guard_status"],
        "limits": {
            "max_frame_bytes": limits::MAX_FRAME_BYTES,
            "max_frame_depth": limits::MAX_FRAME_DEPTH,
            "max_request_bytes": limits::MAX_REQUEST_BYTES,
            "max_policy_bytes": limits::MAX_POLICY_BYTES,
            "max_yaml_flow_depth": limits::MAX_YAML_FLOW_DEPTH,
            "max_inflight": limits::MAX_INFLIGHT,
            "max_pending_requests": limits::MAX_PENDING_REQUESTS,
            "max_output_bytes": limits::MAX_OUTPUT_BYTES,
        },
        "policy_loaded": true,
        "policy_sha256": active.policy_sha256,
        "pins_file_sha256": active.pins_sha256,
        "reason_code_mapping_version": codes::MAPPING_VERSION,
        "advisory": ADVISORY_NOTICE,
    })
}

/// Version of the core this binary was built against (pinned with `=` in Cargo.toml; a test
/// checks the two agree).
pub fn mcp_core_version() -> &'static str {
    "0.4.0"
}

#[cfg(test)]
mod flow_depth_tests {
    use super::yaml_flow_depth;

    #[test]
    fn counts_plain_nesting_and_ignores_real_quotes_and_comments() {
        assert_eq!(yaml_flow_depth("a: [[b], {c: [d]}]\n"), 3);
        assert_eq!(yaml_flow_depth("a: \"[[[[\"\nb: '[[[['\n"), 0);
        assert_eq!(yaml_flow_depth("a: [x, \"]]\", [y]]\n"), 2);
        assert_eq!(yaml_flow_depth("# [[[[\na: b # {{{{\n"), 0);
        assert_eq!(yaml_flow_depth("a: 'it''s [x]'\n"), 0);
    }

    #[test]
    fn audit_f02_bypasses_are_counted() {
        let deep = "[".repeat(60_000);
        // an apostrophe in a plain scalar used to open a quote that hid everything after it
        assert_eq!(yaml_flow_depth(&format!("a: it's\nb: {deep}")), 60_000);
        // a quote inside a comment did the same
        assert_eq!(yaml_flow_depth(&format!("# \"\nb: {deep}")), 60_000);
        // an unterminated quote hides at most the rest of its own line
        assert_eq!(yaml_flow_depth(&format!("a: \"open\nb: {deep}")), 60_000);
        assert_eq!(yaml_flow_depth(&format!("a: x\"y\nb: {deep}")), 60_000);
    }
}
