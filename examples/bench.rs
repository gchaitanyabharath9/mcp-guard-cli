//! In-process latency of `evaluate()`. Run: cargo run --release --example bench
use mcp_guard_cli::{evaluate, Policy};
use std::time::Instant;

fn pct(v: &[u128], p: f64) -> f64 {
    v[((v.len() as f64 - 1.0) * p) as usize] as f64 / 1000.0
}

fn main() {
    let policy = Policy::from_yaml(include_str!("../policies/example.yaml")).unwrap();
    let cases: [(&str, Vec<u8>); 3] = [
        ("tool allowlist only", br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Oslo"}}}"#.to_vec()),
        ("allowed SELECT + join", br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT o.order_id, o.total FROM v_customer_orders o WHERE o.total > 10 AND o.region = 'EU' ORDER BY o.total DESC LIMIT 50"}}}"#.to_vec()),
        ("blocked SQL (subquery escape)", br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT * FROM v_customer_orders WHERE order_id IN (SELECT id FROM secret_users)"}}}"#.to_vec()),
    ];
    println!("| case | n | p50 us | p95 us | p99 us |\n|---|---|---|---|---|");
    for (name, req) in cases {
        for _ in 0..2_000 {
            std::hint::black_box(evaluate(&policy, &req));
        }
        let n = 50_000;
        let mut t = Vec::with_capacity(n);
        for _ in 0..n {
            let s = Instant::now();
            std::hint::black_box(evaluate(&policy, &req));
            t.push(s.elapsed().as_nanos());
        }
        t.sort_unstable();
        println!(
            "| {name} | {n} | {:.1} | {:.1} | {:.1} |",
            pct(&t, 0.5),
            pct(&t, 0.95),
            pct(&t, 0.99)
        );
    }
}
