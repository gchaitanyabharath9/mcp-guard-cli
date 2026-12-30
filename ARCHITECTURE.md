# Architecture

A request is checked by the library and a decision is returned. The crate enforces nothing by
itself: the host that runs tools must act on the decision.

## Core crate

| File | Role |
| :--- | :--- |
| `src/main.rs` | CLI: `--policy`, `--pins-file`, `--tools-list`, `--print-pins` |
| `src/lib.rs` | `Policy`, `Decision`, `evaluate` and `evaluate_tools_list` |
| `src/strict_json.rs` | JSON parsing that rejects a repeated object key at any depth |
| `src/sql.rs` | read-only SQL validation on PostgreSQL's parser (`pg_query`) |
| `src/pin.rs` | SHA-256 fingerprint of a tool's name, description and input schema |

## Call flow (`evaluate`)

1. Parse with `strict_json`; a parse error is denied.
2. A batch is checked item by item; one denied item denies the batch.
3. A method other than `tools/call` passes through.
4. The blocklist wins; then the allowlist and `default_action`.
5. If the tool has an SQL rule, the named argument must pass `sql`.

Each decision carries the SHA-256 of the request bytes. There is no model call, network
access or clock.

## MCP server (`mcp-guard-mcp/`)

| File | Role |
| :--- | :--- |
| `src/main.rs` | loads the operator's policy and starts the server |
| `src/server.rs` | four advisory tools over stdio, on `rmcp` |
| `src/lib.rs` | adapter to the core; input limits and provenance labels |
| `src/bounded.rs` | backpressure on the stdio transport |
| `src/frame_limit.rs` | checks each frame before it is parsed |
| `src/codes.rs` | reason codes derived from the core's reason text |

The `allow` value always comes from the core's `Decision`.
