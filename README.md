# mcp-guard-cli

A deterministic, pre-execution policy gate for [Model Context Protocol](https://modelcontextprotocol.io/) `tools/call` requests.

Given a policy file and one JSON-RPC request, it prints an allow/deny decision. There is no model call, no network access and no clock, so identical inputs always produce identical decisions. Every decision carries the SHA-256 of the exact request bytes for audit logging.

## What it checks

| Check | Behaviour |
| :--- | :--- |
| Tool blocklist / allowlist | `blocked_tools` always wins; `default_action: deny` rejects unlisted tools |
| Malformed input | invalid JSON, or `tools/call` without `params.name`, is denied |
| SQL arguments (opt-in per tool) | parsed with [`sqlparser`](https://crates.io/crates/sqlparser) (PostgreSQL dialect); exactly one `SELECT`-shaped statement; every relation (including in subqueries, CTEs, joins, `UNION`) must be allowlisted; `SELECT … INTO` and `FOR UPDATE/SHARE` rejected; a list of file/shell/sleep/remote functions (`pg_read_file`, `dblink`, `pg_sleep`, …) rejected |
| Other JSON-RPC methods | pass through (this gate guards tool execution only) |

## Use

```bash
cargo build --release
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_shell","arguments":{}}}' \
  | ./target/release/mcp-guard-cli --policy policies/example.yaml
# {"allow":false,"reason":"tool is on the blocklist","tool":"exec_shell","request_sha256":"…"}   (exit code 2)
```

Exit codes: `0` allow, `2` deny, `64` usage/config error. As a library: `mcp_guard_cli::evaluate(&policy, request_bytes) -> Decision`.

```yaml
default_action: deny
allowed_tools: [get_weather, query_db]
blocked_tools: [exec_shell, drop_table]
sql:
  query_db:
    argument: query
    allowed_relations: [v_customer_orders]
```

## Tests and measurements

`cargo test`: 13 integration tests, including 23 adversarial SQL strings (subquery/`EXISTS`/`UNION`/derived-table/`JOIN`/CTE escapes, stacked statements, DML/DDL/`COPY`, dangerous functions, `SELECT INTO`, locking clauses).

`cargo run --release --example bench` (Intel i9-13950HX, 32 GB, Windows 11, rustc 1.97.1, 50,000 iterations after warm-up, in-process):

| case | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: |
| tool allowlist only | 1.0 µs | 2.0 µs | 2.6 µs |
| allowed `SELECT` with filter and `ORDER BY` | 12.6 µs | 14.4 µs | 21.4 µs |
| blocked SQL (subquery escape) | 7.1 µs | 8.3 µs | 15.0 µs |

End to end as a separate process (spawn, parse policy, evaluate, exit; PowerShell, n = 200): p50 5.1 ms, p95 5.9 ms, dominated by Windows process creation. The release binary is 4.1 MB. No comparison against other tools is claimed; run the benchmark on your own hardware.

## Limits

- It enforces policy only if your MCP client or gateway routes `tools/call` requests through it.
- It validates SQL *syntax and referenced relations*, not row-level permissions or query cost. Keep database credentials least-privileged as well.
- Only the PostgreSQL dialect is parsed. A statement that fails to parse is denied.
- It does not detect prompt injection in natural language.

## License

Apache-2.0. © Chaitanya Bharath Gopu.
