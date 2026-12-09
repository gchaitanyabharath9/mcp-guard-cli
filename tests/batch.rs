//! Regression tests: JSON-RPC batches and non-object JSON must not bypass the gate.
use mcp_guard_cli::{evaluate, Policy};

const POLICY: &str =
    "default_action: deny\nallowed_tools: [get_weather]\nblocked_tools: [exec_shell]\n";

fn call(name: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#
    )
}
fn p() -> Policy {
    Policy::from_yaml(POLICY).unwrap()
}

#[test]
fn a_blocked_tool_inside_a_batch_is_denied() {
    let b = format!("[{}, {}]", call("get_weather"), call("exec_shell"));
    let d = evaluate(&p(), b.as_bytes());
    assert!(!d.allow);
    assert!(d.reason.starts_with("batch item 1"), "{}", d.reason);
}

#[test]
fn an_unlisted_tool_alone_in_a_batch_is_denied() {
    let b = format!("[{}]", call("delete_everything"));
    assert!(!evaluate(&p(), b.as_bytes()).allow);
}

#[test]
fn a_batch_of_allowed_calls_is_allowed() {
    let b = format!("[{}, {}]", call("get_weather"), call("get_weather"));
    assert!(evaluate(&p(), b.as_bytes()).allow);
}

#[test]
fn empty_batch_nested_batch_and_bare_values_are_denied() {
    for raw in ["[]", "[[]]", "8", "\"tools/call\"", "null", "true"] {
        assert!(!evaluate(&p(), raw.as_bytes()).allow, "{raw}");
    }
    let nested = format!("[[{}]]", call("get_weather"));
    assert!(!evaluate(&p(), nested.as_bytes()).allow);
}

#[test]
fn other_methods_still_pass_through() {
    let raw = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    assert!(evaluate(&p(), raw).allow);
}
