//! Security review 2026-12-10: duplicate JSON keys (F1) and SQL text echoed in reasons (F3).
use mcp_guard_cli::{evaluate, evaluate_tools_list, Policy};

fn policy() -> Policy {
    Policy::from_yaml(include_str!("../policies/example.yaml")).unwrap()
}

#[test]
fn a_repeated_key_anywhere_in_a_request_is_denied() {
    let p = policy();
    for raw in [
        // a blocked tool hidden behind an allowed one
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_shell","name":"get_weather","arguments":{}}}"#,
        // a write query hidden behind a read query
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"DROP TABLE v_customer_orders","query":"SELECT 1 FROM v_customer_orders"}}}"#,
        // method smuggling: a pass-through method in front of tools/call
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping","params":{"name":"exec_shell"}}"#,
        // inside a batch item
        r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"a":1,"a":2}}}]"#,
    ] {
        let d = evaluate(&p, raw.as_bytes());
        assert!(!d.allow, "{raw}");
        assert!(
            d.reason.starts_with("malformed JSON: duplicate object key"),
            "{}",
            d.reason
        );
    }
}

#[test]
fn a_repeated_key_in_a_tools_list_response_is_denied() {
    let p = Policy::from_yaml(include_str!("../policies/example_pinned.yaml")).unwrap();
    let raw = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"query_db","name":"other","description":"d","inputSchema":{}}]}}"#;
    let d = evaluate_tools_list(&p, raw.as_bytes());
    assert!(!d.allow);
    assert!(d.reason.starts_with("malformed JSON: duplicate object key"));
}

#[test]
fn sql_parse_errors_report_the_position_but_never_the_sql_text() {
    let p = policy();
    for (sql, pos) in [
        (
            "SELECT 1 FROM v_customer_orders 'AKIA-SECRET-TOKEN'",
            "line 1, column 33",
        ),
        ("SELECT 'sk-live-SECRET' FROM", ""), // ends early: no position from the parser
        ("SELECT * FROM v_customer_orders WHERE x = 'pw-SECRET", ""), // unterminated literal
    ] {
        let raw = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"query_db","arguments":{"query":sql}}})
        .to_string();
        let d = evaluate(&p, raw.as_bytes());
        assert!(!d.allow);
        assert!(d.reason.starts_with("SQL parse error: "), "{}", d.reason);
        assert!(d.reason.contains(pos), "{}", d.reason);
        assert!(!d.reason.contains("SECRET"), "{}", d.reason);
    }
}
