//! Which relations a query really reads: quoted names and `WITH` scoping, per PostgreSQL rules.
use mcp_guard_cli::sql::validate_read_only_sql;
use std::collections::HashSet;

fn check(sql: &str) -> Result<Vec<String>, String> {
    let allowed: HashSet<String> = ["v_customer_orders", "public.v_customer_orders"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    validate_read_only_sql(sql, &allowed)
}

fn assert_denied(queries: &[&str]) {
    let let_through: Vec<&&str> = queries.iter().filter(|q| check(q).is_ok()).collect();
    assert!(
        let_through.is_empty(),
        "allowed but must be denied: {let_through:#?}"
    );
}

fn assert_allowed(queries: &[&str]) {
    let blocked: Vec<(&&str, String)> = queries
        .iter()
        .filter_map(|q| check(q).err().map(|e| (q, e)))
        .collect();
    assert!(
        blocked.is_empty(),
        "denied but must be allowed: {blocked:#?}"
    );
}

#[test]
fn a_with_name_does_not_hide_a_table_outside_its_scope() {
    assert_denied(&[
        // declared in a subquery, used for the outer table
        "SELECT * FROM customers WHERE EXISTS (WITH customers AS (SELECT * FROM v_customer_orders) SELECT 1 FROM customers)",
        "SELECT * FROM customers, (WITH customers AS (SELECT * FROM v_customer_orders) SELECT 1 FROM customers) s",
        // a non-recursive WITH body sees the real table of the same name
        "WITH customers AS (SELECT * FROM customers, v_customer_orders) SELECT * FROM customers",
        // an earlier body cannot see a later name
        "WITH a AS (SELECT * FROM customers), customers AS (SELECT * FROM v_customer_orders) SELECT * FROM a",
        // a quoted WITH name is a different name from the unquoted table
        "WITH \"CUSTOMERS\" AS (SELECT * FROM v_customer_orders) SELECT * FROM customers",
    ]);
}

#[test]
fn with_names_still_work_where_postgresql_sees_them() {
    assert_allowed(&[
        "WITH t AS (SELECT * FROM v_customer_orders) SELECT * FROM t",
        "WITH T AS (SELECT * FROM v_customer_orders) SELECT * FROM t",
        "WITH a AS (SELECT * FROM v_customer_orders), b AS (SELECT * FROM a) SELECT * FROM b",
        "WITH t AS (SELECT * FROM v_customer_orders) SELECT * FROM v_customer_orders WHERE EXISTS (SELECT 1 FROM t)",
    ]);
}

#[test]
fn a_quoted_lower_case_name_is_the_same_relation() {
    assert_allowed(&[
        "SELECT * FROM \"v_customer_orders\"",
        "SELECT * FROM public.\"v_customer_orders\"",
        "SELECT * FROM \"public\".\"v_customer_orders\"",
    ]);
}

#[test]
fn other_quoted_names_stay_denied() {
    assert_denied(&[
        "SELECT * FROM \"V_Customer_Orders\"",
        "SELECT * FROM \"public.v_customer_orders\"",
        "SELECT * FROM \"v_customer_orders \"",
        "SELECT * FROM \"customers\"",
    ]);
}

#[test]
fn a_quoted_with_name_is_case_sensitive() {
    assert_denied(&[
        "WITH \"Customers\" AS (SELECT * FROM v_customer_orders) SELECT * FROM \"CUSTOMERS\"",
    ]);
}

#[test]
fn the_table_shorthand_reads_a_relation() {
    assert_denied(&[
        "SELECT * FROM v_customer_orders UNION ALL TABLE customers",
        "SELECT * FROM v_customer_orders WHERE id IN (TABLE customers)",
        "WITH t AS (TABLE customers) SELECT * FROM t, v_customer_orders",
    ]);
}

#[test]
fn a_quoted_function_name_is_still_blocked() {
    assert_denied(&[
        "SELECT \"pg_sleep\"(10) FROM v_customer_orders",
        "SELECT pg_catalog.\"pg_read_file\"('postgresql.conf') FROM v_customer_orders",
        "SELECT \"pg_catalog\".\"pg_ls_dir\"('.') FROM v_customer_orders",
        "SELECT U&\"pg\\005Fsleep\"(10) FROM v_customer_orders",
    ]);
}

#[test]
fn a_write_inside_a_query_is_denied_even_on_an_allowed_relation() {
    assert_denied(&[
        "WITH d AS (DELETE FROM v_customer_orders RETURNING *) SELECT * FROM d",
        "WITH u AS (UPDATE v_customer_orders SET total = 0 RETURNING *) SELECT * FROM u",
        "WITH i AS (INSERT INTO v_customer_orders (id) VALUES (9) RETURNING *) SELECT * FROM i",
        "SELECT * FROM v_customer_orders WHERE id IN (WITH d AS (DELETE FROM v_customer_orders RETURNING id) SELECT id FROM d)",
    ]);
}

#[test]
fn a_function_in_from_is_not_hidden() {
    assert_denied(&[
        "WITH pg_ls_dir AS (SELECT * FROM v_customer_orders) SELECT * FROM pg_ls_dir('.')",
        "SELECT * FROM v_customer_orders, LATERAL pg_ls_dir('.') x",
        "SELECT * FROM v_customer_orders, LATERAL pg_catalog.\"pg_read_file\"('a') x",
        "SELECT * FROM v_customer_orders, LATERAL dblink('h', 'SELECT 1') AS t(x int)",
        "SELECT * FROM v_customer_orders CROSS JOIN LATERAL lo_import('/etc/hostname') x",
    ]);
}

#[test]
fn a_recursive_with_name_is_visible_in_its_own_body_when_permitted() {
    let allowed: HashSet<String> = ["v_customer_orders".to_string()].into();
    let options = mcp_guard_cli::sql::SqlOptions {
        allow_recursive: true,
        ..Default::default()
    };
    let sql = "WITH RECURSIVE t AS (SELECT id FROM v_customer_orders UNION ALL SELECT id FROM t) SELECT * FROM t";
    let read = mcp_guard_cli::sql::validate_read_only_sql_with(sql, &allowed, &options);
    assert_eq!(read, Ok(vec!["v_customer_orders".to_string()]));
}
