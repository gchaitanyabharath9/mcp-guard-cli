# mcp-guard-cli

[![ci](https://github.com/gchaitanyabharath9/mcp-guard-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/gchaitanyabharath9/mcp-guard-cli/actions/workflows/ci.yml) [![mcp-server](https://github.com/gchaitanyabharath9/mcp-guard-cli/actions/workflows/mcp-server.yml/badge.svg)](https://github.com/gchaitanyabharath9/mcp-guard-cli/actions/workflows/mcp-server.yml) [![crates.io](https://img.shields.io/crates/v/mcp-guard-cli.svg)](https://crates.io/crates/mcp-guard-cli) [![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Fail-closed policy checks for [Model Context Protocol](https://modelcontextprotocol.io/) tool calls, in Rust.**

Given a policy file and one JSON-RPC request, it prints an allow/deny decision. There is no model call, no network access and no clock, so identical inputs always produce identical decisions. Every decision carries the SHA-256 of the exact request bytes for audit logging.

- **Tool allowlist and blocklist**, deny by default
- **Read-only SQL rules**: one `SELECT`, allowlisted tables and functions only
- **Tool pinning**: a changed tool description or input schema fails closed
- **Strict input**: a repeated JSON key anywhere in a request is denied, so the call checked is the call executed
- **Optional MCP server** ([`mcp-guard-mcp`](mcp-guard-mcp/README.md)): ask the same questions from any MCP client; it never runs the tool
- **Small**: one 4.7 MB binary, no runtime to install; CI on Linux, macOS and Windows

It returns a decision and enforces nothing by itself: the host that runs tools must act on the decision.

## What it checks

| Check | Behaviour |
| :--- | :--- |
| Tool blocklist / allowlist | `blocked_tools` always wins; `default_action: deny` rejects unlisted tools |
| Malformed input | invalid JSON, a JSON value that is not a JSON-RPC object or batch, an empty batch, or `tools/call` without `params.name`, is denied |
| JSON-RPC batches | an array is checked item by item; one denied item denies the whole batch |
| SQL arguments (opt-in per tool) | parsed with PostgreSQL's own parser ([`pg_query`](https://crates.io/crates/pg_query)); exactly one `SELECT` that reads only allowlisted relations; statement forms, functions and cast targets are denied unless listed; see [SQL rules](#sql-rules) |
| Other JSON-RPC methods | pass through (this gate guards tool execution only) |

## Use

Install from crates.io with `cargo install --locked mcp-guard-cli` (`mcp-guard-cli --version` prints the installed version), or build from source:

```bash
cargo build --release
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_shell","arguments":{}}}' \
  | ./target/release/mcp-guard-cli --policy policies/example.yaml
# {"allow":false,"reason":"tool is on the blocklist","tool":"exec_shell","request_sha256":"…"}   (exit code 2)
```

With Docker (`linux/amd64` and `linux/arm64`; static binaries on distroless, non-root, no libc or OpenSSL in the image; the image also contains the optional `mcp-guard-mcp` server, the example policies, and the license texts of every compiled dependency under `/usr/share/doc/mcp-guard-cli/`):

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_shell","arguments":{}}}' \
  | docker run --rm -i -v "$PWD/policies:/work:ro" ghcr.io/gchaitanyabharath9/mcp-guard-cli:0.5.1 --policy /work/example.yaml
```

The MCP server from the same image, as an MCP client config entry:

```json
{"mcpServers":{"guard":{"type":"stdio","command":"docker","args":["run","--rm","-i","-v","/abs/path/policies:/work:ro","--entrypoint","/usr/local/bin/mcp-guard-mcp","ghcr.io/gchaitanyabharath9/mcp-guard-cli:0.5.1","--policy","/work/example.yaml"]}}}
```

The same image is on Docker Hub as [`gopuchaitanyabharath/mcp-guard-cli`](https://hub.docker.com/r/gopuchaitanyabharath/mcp-guard-cli).

Each published image is tested first by [`docker/e2e.sh`](docker/e2e.sh) on both architectures (policy decisions, pinning, the repeated-key case, the MCP handshake, non-root user, license files) and scanned with Trivy; it carries an SBOM and build provenance.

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

## Tool pinning (v0.3.0; `--pins-file` in v0.3.1)

The gate matches `tools/call` by tool name. A server can still change a tool's *description* or *input schema* after you approved it, and the model reads those. Pinning closes that gap for the part the gate can see:

1. Approve a snapshot: `mcp-guard-cli --policy policy.yaml --print-pins tools_list_response.json` prints a `pins:` block (tool name to SHA-256 of the canonical JSON of `name`, `description` and `inputSchema`). Paste it into the policy, or save it to its own file and pass `--pins-file pins.yaml` (merged into the policy; a pin that conflicts with one already in the policy, or an unknown key, is a config error, exit `64`).
2. On every `tools/list` response the server sends: `mcp-guard-cli --policy policy.yaml --tools-list response.json`. Exit `2` (deny) if any callable tool's fingerprint differs from its pin (both hashes are in the reason), if a callable tool has no pin, if the input is malformed, or if no pins are configured. Library: `mcp_guard_cli::evaluate_tools_list`.

Same properties as the call gate: no model call, no network, no clock; identical inputs give identical decisions.

Limits, stated plainly:
- It detects change against an approved snapshot. It does not judge whether the approved description is safe; review it when you pin it.
- The gate must be placed where it sees the `tools/list` response the model sees. This crate checks one message per invocation; wiring it into your proxy or client is yours.
- Each response page is checked on its own. If the server paginates, feed every page.
- `tools/call` requests carry no description, so the call check cannot detect a change by itself; the list check is what does. A server that shows one list to the gate and another to the model defeats it.
- Only `name`, `description` and `inputSchema` are fingerprinted; other fields (annotations, output schema) are not.

## Tests and measurements

`cargo test`: 78 tests. They include the 35 carried over from 0.3.x: 13 adversarial gate tests, including 23 adversarial SQL strings; 5 for batches and non-object JSON; 10 for tool pinning; 4 for `--pins-file`; 3 deterministic robustness tests (they feed 40,000 random and mutated inputs and a 100,000-level nested array and require no panic and a deny for malformed input; this is not a coverage-guided fuzzer) (subquery/`EXISTS`/`UNION`/derived-table/`JOIN`/CTE escapes, stacked statements, DML/DDL/`COPY`, dangerous functions, `SELECT INTO`, locking clauses). Added in 0.4.0: 3 for the default-allow mode, 5 for YAML parsing (malformed and hostile policies, merge keys, accepted shapes, pins files) and 4 for long SQL operator chains (no stack overflow; SQL over 1 MiB denied). After the 2026-12-10 security review: 3 integration tests and 2 unit tests for strict input (a repeated JSON key anywhere in a request or `tools/list` response is denied; SQL parse errors give the position, never the SQL text), and a SHA-256 known-vector unit test.

**The timings below were measured on 0.4.0, before 0.5.0 moved the SQL check to PostgreSQL's own parser. SQL checks on 0.5.x are several times slower than these figures, so neither the SQL timings nor the comparison with Python describes the current release. They have not yet been re-measured on an idle machine.**

`cargo run --release --example bench`, on one machine (Intel i9-13950HX, 32 GB, Windows 11, rustc 1.97.1; 50,000 iterations after warm-up, in-process; median of 5 runs, 0.4.0, 2026-12-10):

| case | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: |
| tool allowlist only | 1.1 µs | 1.2 µs | 1.2 µs |
| allowed `SELECT` with filter and `ORDER BY` | 13.0 µs | 13.9 µs | 17.7 µs |
| blocked SQL (subquery escape) | 7.7 µs | 8.1 µs | 10.9 µs |

The release binary is 4,700,160 bytes (about 4.7 MB; Windows x86_64, 0.5.1). The crate has `#![forbid(unsafe_code)]` and 5 direct dependencies; one of them, `pg_query`, builds PostgreSQL's C parser. Counting distinct crates (name and version, excluding this crate) with `cargo tree -e normal,build`, 90 to 91 are compiled depending on the platform (Windows 91, Linux 91, macOS arm64 90); 44 of them are normal dependencies, the rest build-time only.

### Compared with a Python baseline

`bench/guard_baseline.py` implements comparable rules in idiomatic Python (`sqlglot` for SQL, `hashlib` for the digest; semantics are comparable, not byte-identical). Same three requests on the same one machine, Python 3.14.11 with sqlglot 30.39.0 (median of 3 runs, 2026-12-10):

| case | Rust p50 | Python p50 | ratio |
| :--- | ---: | ---: | ---: |
| tool allowlist only | 1.1 µs | 2.4 µs | 2.2x |
| allowed `SELECT` with filter and `ORDER BY` | 13.0 µs | 245 µs | 19x |
| blocked SQL (subquery escape) | 7.7 µs | 162 µs | 21x |

Process per request, on one machine (`bench/spawn.py`, 30 runs, includes spawn): Rust p50 10.4 ms / peak RSS 6 MB; Python p50 207 ms / peak RSS 35 MB. Reproduce with `python bench/guard_baseline.py` and `python bench/spawn.py` (needs `pip install sqlglot psutil`).

![Rust gate vs Python baseline](docs/img/post1-fig3-bench.png)

## SQL rules

```yaml
sql:
  query_db:
    argument: query
    allowed_relations: [v_customer_orders]
    allowed_functions: []      # permitted besides the built-in list
    allowed_columns: [id, total, note]  # optional; see below
    allow_recursive: false     # WITH RECURSIVE
```

- **Set `allowed_columns` if the database has user-defined functions.** PostgreSQL reads `a.name`
  as `name(a)` when `a` has no column `name`, and a parser cannot tell the two apart. With the list
  set, every name written after a dot must be in it. A function with the same name as a listed
  column can still be called on a row that has no such column. Without the list, any such call gets
  through. In both cases,
  `REVOKE EXECUTE ON FUNCTION ... FROM PUBLIC` for functions the query role should not run.
- **The check does not bound what a query costs, or how much memory it needs.** It limits `replace`/`regexp_replace` to 4 calls
  and `WITH` to 64 entries, and denies `WITH RECURSIVE` by default, but cross joins, `||` and large
  results are still possible. Run queries under server memory limits and a `statement_timeout`; a
  timeout alone may not stop a query that exhausts memory.
- A backslash in a plain `'...'` literal is denied; write `E'...'` or `$$...$$`.
- SQL over 64 KiB is denied.
- Some valid queries are denied, including very long `||` chains and deeply nested subqueries.

## MCP server (optional)

`mcp-guard-mcp/` is a separate, unpublished crate: an MCP stdio server that offers this crate's checks
as advisory tools (`check_tool_call`, `validate_policy`, `inspect_tool_schema`, `get_guard_status`).
It never executes the tool it evaluates and does not sit in the request path. See
[mcp-guard-mcp/README.md](mcp-guard-mcp/README.md).

## Limits

- It enforces policy only if your MCP client or proxy routes `tools/call` requests through it.
- It validates SQL *syntax and referenced relations*, not row-level permissions or query cost. Keep database credentials least-privileged as well: a read-only role that can execute only the functions it needs.
- Only the PostgreSQL dialect is parsed. A statement that fails to parse is denied.
- It does not detect prompt injection in natural language.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Author

Chaitanya Bharath Gopu ([ORCID 0009-0004-2511-3850](https://orcid.org/0009-0004-2511-3850)). To cite this tool, use [CITATION.cff](CITATION.cff).

## License

Apache-2.0. © Chaitanya Bharath Gopu.
