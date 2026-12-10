# mcp-guard-mcp

An optional MCP server for [mcp-guard-cli](https://crates.io/crates/mcp-guard-cli). It lets an MCP
client ask, over stdio, what mcp-guard-cli's policy says about a proposed tool call.

**It is advisory.** The server never executes, blocks or forwards the tool call it evaluates, and it
is not a firewall or an inline gateway. A client or model that receives a "deny" may still go ahead.
For enforcement, put `mcp-guard-cli` itself in the request path.

Status: 0.1.0, not published. `publish = false` in Cargo.toml.

## Tools

| Tool | What it does |
|---|---|
| `check_tool_call` | Evaluates a proposed `tools/call`, given either `tool_name` + `arguments` or the exact `request` text. Returns the core decision verbatim (`allow`, `reason`, `request_sha256`), an `outcome`, and an adapter-generated `reason_code`. `applies_to_tool_call` is `false` (with a `note`) when the text is not a `tools/call` request: the core passes such messages through with `allow`, which approves no tool call |
| `validate_policy` | Parses a candidate policy (and optional pins) with the core and summarises it. It never changes the active policy |
| `inspect_tool_schema` | For one tool definition: SHA-256 fingerprint, position on the allow/block lists, pin status, and the core `tools/list` decision. Descriptions are treated as data and not echoed |
| `get_guard_status` | Versions, mode, limits, and SHA-256 hashes of the active policy and pins file. No paths, no policy content |

All four are read-only and idempotent and make no network calls.

## Install

Requires Rust 1.89 or newer. The server is not on crates.io yet; it needs mcp-guard-cli 0.4.0,
which is also unpublished, so build it from a clone of this repository:

```
cargo install --locked --path mcp-guard-mcp
```

This installs one binary, `mcp-guard-mcp`, into `~/.cargo/bin`. Uninstall with
`cargo uninstall mcp-guard-mcp`, and remove the server's entry from your MCP client configuration.

## Run

```
mcp-guard-mcp --policy policies/example.yaml [--pins-file pins.yaml]
```

The operator chooses the policy when starting the server. Clients cannot pass policy paths,
executables, URLs or commands. If the policy does not load, the server exits with code 64 before
reading any input. Exit codes: 0 after the client closes stdin, 64 usage or configuration error,
70 server error.

Example client entry (Claude Code `--mcp-config` file format):

```json
{"mcpServers":{"guard":{"type":"stdio","command":"mcp-guard-mcp","args":["--policy","/path/to/policy.yaml"]}}}
```

Only this Claude Code example is given. Real-client runs against the 0.4.0 build (2026-12-10):
Claude Code 2.1.319 (protocol 2026-07-28) and Codex CLI 0.162.1 (2025-06-18) each completed five
tool calls, all answered, none an error. Gemini CLI 0.21.3 completed the handshake and listed the
tools earlier; its tool calls are not verified (no Gemini sign-in on the test machine). Logs:
`harness/evidence/clients/`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Exits at once with code 64 | The policy did not load. The reason is on stderr; check the path and run `mcp-guard-cli` with the same policy to see the parse error |
| The client shows no tools | The client did not start the server: use an absolute path for `command` and `--policy`; stdout must carry only JSON-RPC, so do not wrap the binary in a script that prints |
| `busy` errors | More than 8 evaluations at once; retry, or send fewer in parallel |
| A request gets no answer | A frame over 1 MiB or over 65,536 JSON values is dropped; the client gets no answer tied to its id (a frame over 1 MiB may get -32600 if its id comes early). A frame nested deeper than 64 or repeating a JSON key gets a "method not found" error for `$/rejected/nesting_too_deep` or `$/rejected/duplicate_object_key`, tied to its id. Reusing the id of a request still in progress, or of a cancelled request whose late response is not yet written, returns -32600 |
| `outcome: "allow"` with `applies_to_tool_call: false` | The text was not a `tools/call` request, so nothing was approved |

## Results and errors

- **Schema errors** (e.g. an unknown field in tool arguments) are returned by `rmcp` as text-only `isError: true` without `evaluated: false` or `structuredContent`:
  ```json
  {"content":[{"type":"text","text":"failed to deserialize parameters: unknown field `bogus`, expected one of `tool_name`, `arguments`, `request`"}],"isError":true}
  ```
- **Adapter errors** (e.g. empty `tool_name`, oversized argument, or `busy`) carry `evaluated: false` and `structuredContent`:
  ```json
  {"content":[{"type":"text","text":"{\"advisory\":\"...\",\"error_class\":\"invalid_arguments\",\"evaluated\":false,\"message\":\"tool_name must not be empty\",\"note\":\"No decision was made. This is not an allow.\"}"}],"structuredContent":{"error_class":"invalid_arguments","evaluated":false,"message":"tool_name must not be empty"},"isError":true}
  ```
- SQL literals and other argument values are not echoed in results or logs: SQL parse errors give only line and column, and tool-argument errors give only the kind of mismatch (unknown field, missing field, wrong type). The core `reason` can name a refused SQL relation or function. `validate_policy` errors can quote a value from the policy text being validated (for example "unknown variant `x`" for a bad `default_action`), so the client can fix it; that text is the client's own input, returned only to it and never logged. On a pin mismatch the operator's pinned value is withheld; the client's own fingerprint is shown.

- `reason` is the core's own text, unchanged. `reason_code` is generated by this adapter from that
  text (mapping version 2, `source: "adapter-generated"`); unknown reasons map to `UNMAPPED`. Codes
  never decide the outcome.
- `request_sha256` covers the exact bytes that were evaluated. With `request`, those are the client's
  bytes. With `tool_name` + `arguments`, the server evaluates a canonical request (sorted keys, id 0)
  and says so in `request_source`, so the hash is not that of the client's original message.
- An adapter error (bad arguments, size limit, busy, internal failure) comes back as `isError: true`
  with `evaluated: false` and no decision. It is never an allow.
- Note: SQL literals and other argument values are not echoed; `reason` may name a refused relation or function.

## Limits

| Limit | Value |
|---|---|
| JSON-RPC frame | 1 MiB (rmcp answers `-32600` only when `id` and `method` appear in the first 8 KiB; otherwise no reply) |
| JSON-RPC frame values | 65,536 (`[`, `{`, `,` outside strings + 1; larger frames are replaced before parsing with no reply tied to `id`) |
| JSON-RPC frame nesting | 64 levels (deeper frames get an error tied to `id`) |
| repeated JSON keys | none: a frame repeating a key at any depth is not evaluated; it gets an error tied to `id` |
| `request` text or reconstructed request | 256 KiB |
| policy or pins text (`validate_policy` only; not `--policy`) | 64 KiB, YAML flow nesting ≤ 32 |
| concurrent evaluations | 8 |
| requests read but not yet answered | 32 (past this the server stops reading stdin, so `notifications/cancelled` and `ping` are not read until a response is written) |
| result size | 1 MiB |

## Protocol

Built on the official Rust SDK, `rmcp` 3.13.0 (stdio transport). Protocol versions 2024-11-05,
2025-03-26, 2025-06-18, 2025-11-25 and 2026-07-28. Only the `tools` capability is advertised.

## Tests

`cargo test --locked` runs unit tests, adapter tests (parity with the CLI's recorded outputs, hash
provenance, limits, no leakage), subprocess protocol tests against the real binary, and bounded
deterministic fuzzing (`FUZZ_ITERS`, default 3000 per target).

## Licence

Apache-2.0, like mcp-guard-cli.
