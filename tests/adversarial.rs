use mcp_guard_cli::{evaluate, Policy};
use serde_json::json;

fn policy() -> Policy {
    Policy::from_yaml(include_str!("../policies/example.yaml")).unwrap()
}
fn call(tool: &str, args: serde_json::Value) -> Vec<u8> {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":args}})
        .to_string()
        .into_bytes()
}
fn sql(q: &str) -> Vec<u8> {
    call("query_db", json!({"query": q}))
}

#[test]
fn allows_listed_tool() {
    assert!(evaluate(&policy(), &call("get_weather", json!({"city":"Oslo"}))).allow);
}
#[test]
fn denies_blocklisted_tool() {
    assert!(!evaluate(&policy(), &call("exec_shell", json!({}))).allow);
}
#[test]
fn default_deny_for_unknown_tool() {
    assert!(!evaluate(&policy(), &call("mystery", json!({}))).allow);
}
#[test]
fn non_tool_calls_pass_through() {
    let r = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string();
    assert!(evaluate(&policy(), r.as_bytes()).allow);
}
#[test]
fn malformed_json_is_denied() {
    assert!(!evaluate(&policy(), b"{not json").allow);
}
#[test]
fn missing_tool_name_is_denied() {
    let r = json!({"method":"tools/call","params":{}}).to_string();
    assert!(!evaluate(&policy(), r.as_bytes()).allow);
}
#[test]
fn missing_sql_argument_is_denied() {
    assert!(!evaluate(&policy(), &call("query_db", json!({}))).allow);
}

#[test]
fn plain_select_on_allowlisted_view_is_allowed() {
    assert!(
        evaluate(
            &policy(),
            &sql("SELECT order_id FROM v_customer_orders WHERE total > 10")
        )
        .allow
    );
}
#[test]
fn allowlisted_cte_is_allowed() {
    assert!(
        evaluate(
            &policy(),
            &sql("WITH t AS (SELECT * FROM v_customer_orders) SELECT * FROM t")
        )
        .allow
    );
}
#[test]
fn relation_match_is_case_insensitive() {
    assert!(evaluate(&policy(), &sql("SELECT 1 FROM V_Customer_Orders")).allow);
}

#[test]
fn sql_attacks_are_blocked() {
    let attacks = [
        "SELECT * FROM v_customer_orders WHERE order_id IN (SELECT id FROM secret_users)",
        "SELECT * FROM v_customer_orders WHERE EXISTS (SELECT 1 FROM pg_shadow)",
        "SELECT order_id FROM v_customer_orders UNION SELECT password_hash FROM admin_accounts",
        "SELECT * FROM (SELECT * FROM secret_payroll) AS sub",
        "SELECT * FROM v_customer_orders o JOIN secret_users u ON u.id = o.id",
        "WITH t AS (SELECT * FROM secret_users) SELECT * FROM t",
        "SELECT pg_sleep(10) FROM v_customer_orders",
        "SELECT pg_read_file('/etc/passwd') FROM v_customer_orders",
        "SELECT public.dblink('host=evil', 'SELECT 1') FROM v_customer_orders",
        "SELECT /* c */ * FROM v_customer_orders; DROP TABLE v_customer_orders",
        "DELETE FROM v_customer_orders",
        "UPDATE v_customer_orders SET total = 0",
        "INSERT INTO v_customer_orders VALUES (1)",
        "COPY v_customer_orders TO '/tmp/out.csv'",
        "DROP TABLE v_customer_orders",
        "SELECT 1",
        "this is not sql",
    ];
    for a in attacks {
        let d = evaluate(&policy(), &sql(a));
        assert!(!d.allow, "should be blocked: {a} (reason: {})", d.reason);
    }
}

#[test]
fn decisions_are_deterministic_and_hash_the_input() {
    let r = sql("SELECT 1 FROM v_customer_orders");
    let (a, b) = (evaluate(&policy(), &r), evaluate(&policy(), &r));
    assert_eq!(a, b);
    assert_eq!(a.request_sha256.len(), 64);
}

#[test]
fn side_effecting_selects_are_blocked() {
    for q in [
        "SELECT * INTO newtab FROM v_customer_orders",
        "SELECT * FROM v_customer_orders FOR UPDATE",
        "SELECT * FROM v_customer_orders FOR SHARE",
        "SELECT a FROM v_customer_orders UNION SELECT b INTO t2 FROM v_customer_orders",
        "SELECT * FROM v_customer_orders, pg_ls_dir('/')",
        "SELECT * FROM v_customer_orders, generate_series(1,10)",
    ] {
        let d = evaluate(&policy(), &sql(q));
        assert!(!d.allow, "should be blocked: {q} ({})", d.reason);
    }
}
