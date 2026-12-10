//! Reason-code mapping (adapter-generated, version 1): every core reason maps to a code, and
//! codes never change the allow/deny result.
use mcp_guard_cli::{evaluate, evaluate_tools_list, Policy};
use mcp_guard_mcp::codes::map_reason;
use serde_json::json;

#[test]
fn every_documented_reason_has_its_code() {
    let cases = [
        ("permitted by policy", "ALLOWED_BY_POLICY"),
        ("batch of 3: all items allowed", "ALLOWED_BATCH"),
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
            "malformed JSON: expected value at line 1 column 1",
            "MALFORMED_JSON",
        ),
        ("missing SQL argument 'query'", "SQL_ARGUMENT_MISSING"),
        (
            "SQL parse error: Expected: end of statement",
            "SQL_PARSE_ERROR",
        ),
        (
            "exactly one statement is permitted (stacked statements blocked)",
            "SQL_STACKED_STATEMENTS",
        ),
        ("only SELECT-shaped queries are permitted", "SQL_NOT_SELECT"),
        ("SQL argument exceeds 1048576 bytes", "SQL_TOO_LARGE"),
        (
            "SQL check could not run: checker failed",
            "SQL_CHECK_UNAVAILABLE",
        ),
        ("blocked function 'pg_sleep'", "SQL_BLOCKED_FUNCTION"),
        (
            "query must read at least one allowlisted relation",
            "SQL_NO_RELATION",
        ),
        (
            "relation 'users' is not allowlisted",
            "SQL_RELATION_NOT_ALLOWLISTED",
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
        (
            "'q' changed since approval (pinned aa, got bb)",
            "PIN_MISMATCH",
        ),
        ("'q' is callable but has no pin", "PIN_MISSING"),
        (
            "'q' is callable but has no pin; 'r' is callable but has no pin",
            "PIN_PROBLEMS_MULTIPLE",
        ),
        ("something new in a future core release", "UNMAPPED"),
    ];
    for (reason, code) in cases {
        assert_eq!(map_reason(reason).code, code, "{reason}");
        assert_eq!(map_reason(reason).batch_item, None);
    }
    let b = map_reason("batch item 4: tool is on the blocklist");
    assert_eq!((b.code, b.batch_item), ("TOOL_BLOCKLISTED", Some(4)));
    assert_eq!(map_reason("something new").input_class(), "unknown");
    assert_eq!(
        map_reason("empty JSON-RPC batch").input_class(),
        "malformed_input"
    );
    assert_eq!(
        map_reason("tool is on the blocklist").input_class(),
        "policy"
    );
}

/// Drive the real core over a corpus of inputs and check that every reason it produced maps to a
/// known code. Detects drift if the core's wording changes.
#[test]
fn core_reasons_from_a_corpus_are_all_mapped() {
    let p = Policy::from_yaml(include_str!("fixtures/example.yaml")).unwrap();
    let call = |name: &str, args: serde_json::Value| {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string()
    };
    let sql = |q: &str| call("query_db", json!({"query": q}));
    let mut corpus: Vec<String> = vec![
        call("exec_shell", json!({})),
        call("get_weather", json!({})),
        call("mystery", json!({})),
        call("query_db", json!({})),
        sql("SELECT * FROM v_customer_orders"),
        sql("SELECT * FROM users"),
        sql("SELECT 1; DROP TABLE x"),
        sql("DELETE FROM v_customer_orders"),
        sql("SELECT pg_sleep(1) FROM v_customer_orders"),
        sql("SELECT 1"),
        sql("SELECT * INTO t2 FROM v_customer_orders"),
        sql("SELECT * FROM v_customer_orders FOR UPDATE"),
        sql("SELEC nonsense ((("),
        sql(&"1+".repeat(600_000)),
        "not json".into(),
        "[]".into(),
        "42".into(),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}).to_string(),
        format!(
            "[{},{}]",
            call("get_weather", json!({})),
            call("exec_shell", json!({}))
        ),
        format!(
            "[{},{}]",
            call("get_weather", json!({})),
            call("get_weather", json!({}))
        ),
    ];
    for t in &corpus {
        let d = evaluate(&p, t.as_bytes());
        let rc = map_reason(&d.reason);
        assert_ne!(rc.code, "UNMAPPED", "core reason not mapped: {}", d.reason);
    }
    let pinned = Policy::from_yaml(include_str!("fixtures/example_pinned.yaml")).unwrap();
    corpus = vec![
        include_str!("fixtures/tools_list_approved.json").into(),
        include_str!("fixtures/tools_list_tampered.json").into(),
        json!({"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"no name"}]}}).to_string(),
        json!({"jsonrpc":"2.0","id":1,"result":{}}).to_string(),
        "nope".into(),
    ];
    for t in &corpus {
        for pol in [&p, &pinned] {
            let d = evaluate_tools_list(pol, t.as_bytes());
            assert_ne!(map_reason(&d.reason).code, "UNMAPPED", "{}", d.reason);
        }
    }
}
