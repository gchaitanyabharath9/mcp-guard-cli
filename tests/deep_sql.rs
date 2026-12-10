//! Long left-deep expression chains must be evaluated, not crash the process with a stack
//! overflow (audit finding F-01). Each chain kind is parsed in a loop, so the parser's
//! recursion limit does not bound its depth.
use mcp_guard_cli::{evaluate, sql::MAX_SQL_BYTES, Policy};

fn policy() -> Policy {
    Policy::from_yaml(include_str!("../policies/example.yaml")).unwrap()
}

fn call(sql: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "query_db", "arguments": {"query": sql}}
    }))
    .unwrap()
}

#[test]
fn long_operator_chains_are_evaluated_without_stack_overflow() {
    let p = policy();
    let n = 200_000;
    let chains = [
        format!("SELECT {} FROM v_customer_orders", vec!["1"; n].join("+")),
        format!(
            "SELECT 1 FROM v_customer_orders WHERE {}",
            vec!["total=1"; n / 4].join(" AND ")
        ),
        format!(
            "SELECT total{} FROM v_customer_orders",
            "::int".repeat(n / 4)
        ),
        format!("SELECT total{} FROM v_customer_orders", "[1]".repeat(n / 2)),
        format!(
            "SELECT total{} FROM v_customer_orders",
            " IS NULL".repeat(n / 8)
        ),
        vec!["SELECT 1 FROM v_customer_orders"; n / 20].join(" UNION "),
    ];
    for sql in chains {
        assert!(sql.len() <= MAX_SQL_BYTES);
        let d = evaluate(&p, &call(&sql));
        assert!(d.allow, "len {}: {}", sql.len(), d.reason);
    }
}

#[test]
fn long_chain_reaching_a_forbidden_relation_is_still_denied() {
    let sql = format!(
        "SELECT {} FROM v_customer_orders UNION SELECT 1 FROM users",
        vec!["1"; 100_000].join("+")
    );
    let d = evaluate(&policy(), &call(&sql));
    assert!(!d.allow);
    assert_eq!(d.reason, "relation 'users' is not allowlisted");
}

#[test]
fn sql_over_the_size_limit_is_denied_before_parsing() {
    let sql = format!(
        "SELECT {} FROM v_customer_orders",
        "1+".repeat(MAX_SQL_BYTES / 2) + "1"
    );
    let d = evaluate(&policy(), &call(&sql));
    assert!(!d.allow);
    assert_eq!(
        d.reason,
        format!("SQL argument exceeds {MAX_SQL_BYTES} bytes")
    );
}

#[test]
fn short_queries_keep_their_decisions() {
    let p = policy();
    assert!(evaluate(&p, &call("SELECT * FROM v_customer_orders")).allow);
    assert!(!evaluate(&p, &call("SELECT * FROM users")).allow);
}
