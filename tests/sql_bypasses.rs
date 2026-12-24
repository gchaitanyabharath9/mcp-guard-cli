//! Inputs that must be denied or allowed because of how PostgreSQL itself reads them.
use mcp_guard_cli::sql::{validate_read_only_sql, validate_read_only_sql_with, SqlOptions};
use std::collections::HashSet;

fn check(sql: &str) -> Result<Vec<String>, String> {
    let allowed: HashSet<String> = ["v_customer_orders"]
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

#[test]
fn comments_glued_to_operators_do_not_hide_code() {
    assert_denied(&[
        "SELECT id>--'\nid, v FROM secret --' FROM v_customer_orders",
        "SELECT id </*'*/ id, v FROM secret --' FROM v_customer_orders",
        "SELECT 1>--'\n0, pg_read_file('/etc/hostname') --' FROM v_customer_orders",
        "SELECT id>--'\n1 FROM v_customer_orders; CREATE TABLE pwned(x int) --' FROM v_customer_orders",
    ]);
}

#[test]
fn unusual_dollar_quotes_do_not_hide_code() {
    assert_denied(&[
        "SELECT $\u{20ac}$, '$\u{20ac}$ AS a, v FROM secret --' FROM v_customer_orders",
        "SELECT $\u{20ac}$, '$\u{20ac}$; CREATE TABLE pwned2(x int) --' FROM v_customer_orders",
        "SELECT $_\u{20ac}$, '$_\u{20ac}$ AS a, v FROM secret --' FROM v_customer_orders",
    ]);
}

#[test]
fn only_ascii_folds_in_names() {
    assert_denied(&[
        "WITH to\u{212a}ens AS (SELECT * FROM v_customer_orders) SELECT * FROM tokens",
        "WITH \u{c4}rger AS (SELECT * FROM v_customer_orders) SELECT * FROM \u{e4}rger",
        "SELECT * FROM \"V_CUSTOMER_ORDERS\"",
    ]);
}

#[test]
fn unlisted_functions_are_denied() {
    let calls = [
        "table_to_xml('secret', true, false, '')",
        "schema_to_xml('public', true, false, '')",
        "database_to_xml(true, false, '')",
        "query_to_xml_and_xmlschema('select 1', true, false, '')",
        "ts_stat('select 1')",
        "set_config('role', 'none', false)",
        "current_setting('data_directory')",
        "nextval('s1')",
        "setval('s1', 999)",
        "lo_from_bytea(0, 'abc'::bytea)",
        "lo_get(77777)",
        "lo_unlink(77777)",
        "pg_reload_conf()",
        "pg_terminate_backend(0)",
        "pg_advisory_lock(42)",
        "pg_notify('c', 'x')",
        "pg_sleep_for('1 second')",
        "pg_sleep_until(now())",
        "pg_stat_file('postgresql.conf')",
        "pg_ls_waldir()",
        "repeat('x', 1000000000)",
        "public.lower('A')",
        "some_user_function()",
    ];
    for call in calls {
        let sql = format!("SELECT {call} FROM v_customer_orders");
        assert!(check(&sql).is_err(), "allowed: {sql}");
    }
}

#[test]
fn other_ways_around_are_denied() {
    assert_denied(&[
        "SELECT 'v_customer_orders'::regclass FROM v_customer_orders",
        "SELECT 1 OPERATOR(public.+) 1 FROM v_customer_orders",
        "SELECT * FROM v_customer_orders WHERE id = $1",
        "SELECT * FROM v_customer_orders FOR UPDATE",
        "SELECT * INTO t FROM v_customer_orders",
        "EXPLAIN ANALYZE SELECT * FROM v_customer_orders",
        "SELECT * FROM otherdb.public.v_customer_orders",
        "SELECT * FROM \"public.v_customer_orders\"",
        "SELECT * FROM v_customer_orders\0; DROP TABLE x",
    ]);
}

#[test]
fn ordinary_reads_are_allowed() {
    let queries = [
        "SELECT * FROM v_customer_orders",
        "SELECT id, total FROM v_customer_orders WHERE total > 100 ORDER BY 1 DESC LIMIT 5",
        "SELECT count(*), sum(total), avg(total), max(total) FROM v_customer_orders GROUP BY id HAVING count(*) > 0",
        "SELECT lower(note), upper(note), length(note), coalesce(note, ''), nullif(note, '') FROM v_customer_orders",
        "SELECT substring(note FROM 1 FOR 3), trim(note), position('a' IN note), extract(year FROM now()) FROM v_customer_orders",
        "SELECT CASE WHEN total BETWEEN 1 AND 2 THEN 'a' ELSE 'b' END, total::text, CAST(total AS numeric(10,2)) FROM v_customer_orders",
        "SELECT * FROM v_customer_orders WHERE note LIKE 'a%' AND id IN (1, 2) AND note IS NOT NULL",
        "SELECT * FROM v_customer_orders WHERE id = ANY(ARRAY[1,2]) OR EXISTS (SELECT 1 FROM v_customer_orders)",
        "SELECT sum(total) OVER (PARTITION BY id ORDER BY total) FROM v_customer_orders",
        "SELECT current_date, date_trunc('day', now()), round(total::numeric, 1) FROM v_customer_orders",
        "SELECT * FROM v_customer_orders a JOIN v_customer_orders b ON a.id = b.id",
        "SELECT * FROM (SELECT * FROM v_customer_orders) s",
        "SELECT * FROM v_customer_orders UNION ALL SELECT * FROM v_customer_orders",
        "SELECT * FROM v_customer_orders, LATERAL unnest(ARRAY[1,2]) u",
        "SELECT * FROM v_customer_orders WHERE id>--c\n0",
        "SELECT * FROM V_CUSTOMER_ORDERS",
    ];
    let blocked: Vec<(&&str, String)> = queries
        .iter()
        .filter_map(|q| check(q).err().map(|e| (q, e)))
        .collect();
    assert!(
        blocked.is_empty(),
        "denied but must be allowed: {blocked:#?}"
    );
}

fn set(names: &[&str]) -> HashSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn check_with(sql: &str, options: &SqlOptions) -> Result<Vec<String>, String> {
    validate_read_only_sql_with(sql, &set(&["v_customer_orders"]), options)
}

#[test]
fn a_column_list_stops_functions_written_as_columns() {
    let columns = set(&["id", "total"]);
    let strict = SqlOptions {
        allowed_columns: Some(&columns),
        ..Default::default()
    };
    for sql in [
        "SELECT a.hidden_fn FROM v_customer_orders a",
        "SELECT (a).hidden_fn FROM v_customer_orders a",
        "SELECT (a.*).hidden_fn FROM v_customer_orders a",
        "SELECT s.hidden_fn FROM (SELECT * FROM v_customer_orders) s",
        "SELECT v_customer_orders.hidden_fn FROM v_customer_orders",
    ] {
        assert!(check_with(sql, &strict).is_err(), "allowed: {sql}");
    }
    let ok = "SELECT a.id, a.total, a.* FROM v_customer_orders a WHERE a.total > 0";
    assert!(check_with(ok, &strict).is_ok());
    // Without the list, the field form is still denied.
    assert_denied(&["SELECT (a).hidden_fn FROM v_customer_orders a"]);
}

#[test]
fn queries_that_can_exhaust_the_server_are_limited() {
    let nested = |n: usize| {
        let mut e = "note".to_string();
        for _ in 0..n {
            e = format!("replace({e}, 'a', 'aaaa')");
        }
        format!("SELECT {e} FROM v_customer_orders")
    };
    assert!(check(&nested(4)).is_ok());
    let sql = "WITH RECURSIVE r AS (SELECT 1 FROM v_customer_orders UNION ALL SELECT 1 FROM r) SELECT * FROM r";
    assert_denied(&[&nested(5), sql]);
    let recursive = SqlOptions {
        allow_recursive: true,
        ..Default::default()
    };
    assert!(check_with(sql, &recursive).is_ok());
    let ctes: Vec<String> = (0..65)
        .map(|i| format!("c{i} AS (SELECT 1 FROM v_customer_orders)"))
        .collect();
    assert_denied(&[&format!("WITH {} SELECT * FROM c0", ctes.join(", "))]);
}

#[test]
fn backslashes_in_plain_literals_are_denied() {
    assert_denied(&[r"SELECT 'x\' || ' , v FROM secret --' FROM v_customer_orders"]);
    assert!(check(r"SELECT E'a\nb', $$a\b$$ FROM v_customer_orders").is_ok());
}

#[test]
fn odd_allowlist_entries_do_not_widen_access() {
    let relations = set(&[r#""a""b""#]);
    assert!(validate_read_only_sql("SELECT * FROM ab", &relations).is_err());
    assert!(validate_read_only_sql(r#"SELECT * FROM "a""b""#, &relations).is_ok());
    let functions = set(&["public.hidden"]);
    let options = SqlOptions {
        allowed_functions: Some(&functions),
        ..Default::default()
    };
    let quoted = r#"SELECT "public.hidden"(1) FROM v_customer_orders"#;
    assert!(check_with(quoted, &options).is_err());
    assert!(check_with("SELECT public.hidden(1) FROM v_customer_orders", &options).is_ok());
}

#[test]
fn renaming_columns_cannot_get_around_the_column_list() {
    let columns = set(&["x"]);
    let strict = SqlOptions {
        allowed_columns: Some(&columns),
        ..Default::default()
    };
    assert!(check_with("SELECT a.x FROM v_customer_orders AS a(y)", &strict).is_err());
}

#[test]
fn a_misspelled_policy_key_is_an_error() {
    let yaml =
        "sql:\n  q:\n    argument: query\n    allowed_relations: [t]\n    allowed_colums: [id]\n";
    assert!(mcp_guard_cli::Policy::from_yaml(yaml).is_err());
}
