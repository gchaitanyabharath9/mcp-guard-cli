// Covers `default_action: allow` (capability C-04), which had no direct test at baseline d1ac55e.
use mcp_guard_cli::{evaluate, Policy};
use serde_json::json;

const POLICY: &str = "
default_action: allow
allowed_tools: [get_weather]
blocked_tools: [exec_shell]
sql:
  query_db:
    argument: query
    allowed_relations: [v_customer_orders]
";

fn call(tool: &str, args: serde_json::Value) -> Vec<u8> {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":args}})
        .to_string()
        .into_bytes()
}

#[test]
fn unlisted_tool_is_allowed_under_default_allow() {
    let p = Policy::from_yaml(POLICY).unwrap();
    let d = evaluate(&p, &call("mystery", json!({})));
    assert!(d.allow, "{}", d.reason);
}

#[test]
fn blocklist_still_wins_under_default_allow() {
    let p = Policy::from_yaml(POLICY).unwrap();
    assert!(!evaluate(&p, &call("exec_shell", json!({}))).allow);
}

#[test]
fn sql_rule_still_applies_to_an_unlisted_tool_under_default_allow() {
    let p = Policy::from_yaml(POLICY).unwrap();
    let ok = call(
        "query_db",
        json!({"query": "SELECT * FROM v_customer_orders"}),
    );
    let bad = call("query_db", json!({"query": "SELECT * FROM users"}));
    assert!(evaluate(&p, &ok).allow);
    assert!(!evaluate(&p, &bad).allow);
}
