//! rmcp server: four advisory tools over stdio. Protocol handling (initialize, version
//! negotiation, tools/list, tools/call, ping, cancellation, lifecycle) is rmcp's.
use crate::{
    check_tool_call, guard_status, inspect_tool_schema, limits, validate_policy, ActivePolicy,
    AdapterError, CheckInput, ADVISORY_NOTICE,
};
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ProtocolVersion, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router, ServerHandler,
};
use schemars::JsonSchema;
use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::{borrow::Cow, sync::Arc};
use tokio::sync::Semaphore;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckToolCallArgs {
    /// Name of the tool the client proposes to call. Use with `arguments`. Do not combine with `request`.
    #[serde(default)]
    pub tool_name: Option<String>,
    /// Arguments of the proposed call (a JSON object). Only with `tool_name`.
    #[serde(default)]
    pub arguments: Option<Map<String, Value>>,
    /// Alternatively, the exact JSON-RPC request text to evaluate byte for byte (a tools/call
    /// message or a batch). Do not combine with `tool_name`.
    #[serde(default)]
    pub request: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidatePolicyArgs {
    /// Policy YAML text to validate (at most 64 KiB). It does not replace the active policy.
    pub policy_yaml: String,
    /// Optional pins YAML text (a `pins:` block), validated together with the policy.
    #[serde(default)]
    pub pins_yaml: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InspectToolSchemaArgs {
    /// One tool entry as it appears in a tools/list result: name, description, inputSchema.
    pub tool: Map<String, Value>,
}

/// Tool arguments with an error message that never contains argument values.
///
/// serde's messages quote the offending value ("invalid type: string \"...\""), and rmcp
/// returns them to the client, which would echo a secret passed in the wrong field (security
/// review F3). The JSON schema is exactly `T`'s.
pub struct Strict<T>(pub T);

impl<'de, T: DeserializeOwned + Named> Deserialize<'de> for Strict<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        serde_json::from_value(v).map(Strict).map_err(|e| {
            let m = e.to_string();
            // "missing field `x`" names one of our own fields; the other messages may quote
            // client keys or values, so only their kind is reported
            let kind = if m.starts_with("missing field `") {
                m.split(',').next().unwrap_or("missing field").to_string()
            } else if m.starts_with("unknown field") {
                "unknown field".to_string()
            } else {
                "a field has the wrong type".to_string()
            };
            serde::de::Error::custom(format!(
                "arguments for {}: {kind}; see the tool's input schema (values are not repeated)",
                T::TOOL
            ))
        })
    }
}

impl<T: JsonSchema> JsonSchema for Strict<T> {
    fn schema_name() -> Cow<'static, str> {
        T::schema_name()
    }
    fn schema_id() -> Cow<'static, str> {
        T::schema_id()
    }
    fn json_schema(g: &mut schemars::SchemaGenerator) -> schemars::Schema {
        T::json_schema(g)
    }
    fn inline_schema() -> bool {
        T::inline_schema()
    }
}

/// The tool a parameter type belongs to, for error messages.
pub trait Named {
    const TOOL: &'static str;
}
impl Named for CheckToolCallArgs {
    const TOOL: &'static str = "check_tool_call";
}
impl Named for ValidatePolicyArgs {
    const TOOL: &'static str = "validate_policy";
}
impl Named for InspectToolSchemaArgs {
    const TOOL: &'static str = "inspect_tool_schema";
}

#[derive(Clone)]
pub struct GuardServer {
    active: Arc<ActivePolicy>,
    inflight: Arc<Semaphore>,
    tool_router: ToolRouter<GuardServer>,
}

fn to_result(r: Result<Value, AdapterError>) -> CallToolResult {
    match r {
        Ok(v) => {
            if v.to_string().len() > limits::MAX_OUTPUT_BYTES {
                CallToolResult::structured_error(
                    AdapterError::Internal("result exceeds the output limit".into()).to_value(),
                )
            } else {
                CallToolResult::structured(v)
            }
        }
        Err(e) => CallToolResult::structured_error(e.to_value()),
    }
}

/// Drops the `$schema` key that schemars puts on every generated schema. MCP makes JSON Schema
/// 2020-12 the default when `$schema` is absent, so spec-following clients see no change, while
/// clients whose validator only knows draft-07 (Gemini CLI 0.21.3 rejected such calls with
/// "no schema with key or ref") can call the tools.
fn without_schema_dialect(mut router: ToolRouter<GuardServer>) -> ToolRouter<GuardServer> {
    fn strip(schema: &Arc<rmcp::model::JsonObject>) -> Arc<rmcp::model::JsonObject> {
        let mut s = (**schema).clone();
        s.remove("$schema");
        Arc::new(s)
    }
    for route in router.map.values_mut() {
        route.attr.input_schema = strip(&route.attr.input_schema);
        if let Some(out) = &route.attr.output_schema {
            route.attr.output_schema = Some(strip(out));
        }
    }
    router
}

pub fn protocol_versions() -> Vec<String> {
    ProtocolVersion::KNOWN_VERSIONS
        .iter()
        .map(|v| v.to_string())
        .collect()
}

#[tool_router(router = tool_router)]
impl GuardServer {
    pub fn new(active: ActivePolicy) -> Self {
        Self::with_inflight_limit(active, limits::MAX_INFLIGHT)
    }

    fn with_inflight_limit(active: ActivePolicy, permits: usize) -> Self {
        Self {
            active: Arc::new(active),
            inflight: Arc::new(Semaphore::new(permits)),
            tool_router: without_schema_dialect(Self::tool_router()),
        }
    }

    /// Run `f` on the blocking pool under the in-flight limit. Excess calls are rejected.
    async fn run<F>(&self, f: F) -> CallToolResult
    where
        F: FnOnce(&ActivePolicy) -> Result<Value, AdapterError> + Send + 'static,
    {
        let Ok(permit) = self.inflight.clone().try_acquire_owned() else {
            return to_result(Err(AdapterError::Busy));
        };
        let active = self.active.clone();
        let r = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f(&active)
        })
        .await
        .unwrap_or_else(|_| Err(AdapterError::Internal("evaluation task failed".into())));
        to_result(r)
    }

    /// ADVISORY. Evaluate a proposed MCP tools/call against the operator's active policy with
    /// mcp-guard-cli and explain the result (core reason text plus an adapter-generated reason
    /// code). It never executes, blocks or forwards the call; the client decides what to do.
    /// Give either tool_name (+ arguments) or the exact request text.
    #[tool(
        name = "check_tool_call",
        annotations(
            title = "Check a proposed tool call (advisory)",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn check_tool_call(
        &self,
        Parameters(Strict(a)): Parameters<Strict<CheckToolCallArgs>>,
    ) -> CallToolResult {
        let input = match (a.request, a.tool_name, a.arguments) {
            (Some(r), None, None) => CheckInput::RequestText(r),
            (None, Some(name), arguments) => CheckInput::ToolCall { name, arguments },
            _ => {
                return to_result(Err(AdapterError::InvalidArguments(
                    "give either `request`, or `tool_name` with optional `arguments`".into(),
                )))
            }
        };
        self.run(move |p| check_tool_call(p, input)).await
    }

    /// ADVISORY. Validate policy YAML (and optional pins YAML) with the mcp-guard-cli parser.
    /// It never changes the server's active policy.
    #[tool(
        name = "validate_policy",
        annotations(
            title = "Validate policy text",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn validate_policy(
        &self,
        Parameters(Strict(a)): Parameters<Strict<ValidatePolicyArgs>>,
    ) -> CallToolResult {
        self.run(move |_| validate_policy(&a.policy_yaml, a.pins_yaml.as_deref()))
            .await
    }

    /// ADVISORY. Fingerprint one tools/list entry (name, description, inputSchema) and compare it
    /// with the active policy's pins and allow/block lists. Descriptions are hashed, not analysed
    /// for prompt injection.
    #[tool(
        name = "inspect_tool_schema",
        annotations(
            title = "Inspect a tool definition against pins (advisory)",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn inspect_tool_schema(
        &self,
        Parameters(Strict(a)): Parameters<Strict<InspectToolSchemaArgs>>,
    ) -> CallToolResult {
        self.run(move |p| inspect_tool_schema(p, a.tool)).await
    }

    /// Report server and core versions, supported protocol versions, tools, limits and the
    /// SHA-256 of the active policy file. No policy content, paths or environment.
    #[tool(
        name = "get_guard_status",
        annotations(
            title = "Server status",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_guard_status(&self) -> CallToolResult {
        to_result(Ok(guard_status(&self.active, &protocol_versions())))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for GuardServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("mcp-guard-mcp", env!("CARGO_PKG_VERSION"))
                    .with_title("mcp-guard: policy checks for MCP tool calls")
                    .with_description(
                        "Checks proposed MCP tool calls against the operator's policy: tool \
                         allowlists, read-only SQL rules, tool pinning. Advisory: it never runs \
                         the tool.",
                    )
                    .with_website_url(env!("CARGO_PKG_REPOSITORY")),
            )
            .with_instructions(format!(
                "{ADVISORY_NOTICE} Tools: check_tool_call, validate_policy, inspect_tool_schema, get_guard_status."
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active() -> ActivePolicy {
        ActivePolicy::load(include_str!("../tests/fixtures/example.yaml"), None).unwrap()
    }

    #[tokio::test]
    async fn calls_over_the_inflight_limit_are_rejected_as_busy_not_allowed() {
        let s = GuardServer::with_inflight_limit(active(), 0);
        let r = s
            .check_tool_call(Parameters(Strict(CheckToolCallArgs {
                tool_name: Some("get_weather".into()),
                arguments: None,
                request: None,
            })))
            .await;
        assert_eq!(r.is_error, Some(true));
        let v = r.structured_content.unwrap();
        assert_eq!(v["error_class"], "busy");
        assert!(v.get("decision").is_none());
    }

    #[tokio::test]
    async fn permits_are_released_after_each_call() {
        let s = GuardServer::with_inflight_limit(active(), 1);
        for _ in 0..3 {
            let r = s
                .check_tool_call(Parameters(Strict(CheckToolCallArgs {
                    tool_name: Some("get_weather".into()),
                    arguments: None,
                    request: None,
                })))
                .await;
            assert_eq!(r.structured_content.unwrap()["decision"]["allow"], true);
        }
    }
}
