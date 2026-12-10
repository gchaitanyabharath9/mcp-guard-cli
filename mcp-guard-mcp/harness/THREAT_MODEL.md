# Threat model: mcp-guard-mcp (optional MCP stdio server)

Version 1, 2026-12-09. Scope: the P0 stdio server only (four advisory tools). The gateway (P1) and remote transport (P2) are out of scope and deferred.

## 1. What the server is, and is not

- **Is:** a local process started by an MCP client over stdio, with a policy chosen by the operator at startup (`--policy`, optional `--pins-file`). It answers four tools by calling the existing `mcp-guard-cli` library (`evaluate`, `evaluate_tools_list`, `Policy::from_yaml`, `Policy::merge_pins_yaml`, `pin::fingerprint`).
- **Is not:** an enforcement point. It never sees, forwards, blocks or executes the client's real tool calls. A model that calls `check_tool_call` and gets a deny can still execute the call; only the client or a gateway in the call path can prevent it. Every tool description, the server instructions and the README say this.

## 2. Assets

| Asset | Why it matters |
|---|---|
| A1 Correctness of the decision returned | A wrong allow misleads the model or operator |
| A2 The active policy (content, path, pins) | Reveals what is allowed; must not be altered or leaked |
| A3 Arguments inside the evaluated call | May contain secrets (tokens, queries, personal data) |
| A4 Host process: memory, CPU, file system, environment | DoS, information disclosure |
| A5 Protocol channel (stdout) | Any non-protocol output breaks the client |
| A6 Published claims and identity of the project | Overclaiming enforcement is a reputational and user-safety risk |

## 3. Trust boundaries and assumptions

- **TB1 Operator to server (startup arguments).** Trusted. The operator picks the policy file. The server reads it once at startup and fails closed: if it can't load, it exits with code 64 and never serves.
- **TB2 MCP client to server (stdin frames, tool arguments).** **Untrusted.** All tool arguments, including text that came from a model or from tool descriptions, are data, never instructions.
- **TB3 Server to MCP client (stdout).** Only protocol messages; diagnostics go to stderr, bounded.
- Local stdio assumption: the client process that spawned the server can already read the operator's files. The server adds no new reach: no file paths, URLs or commands accepted from the client.

## 4. Threats and controls (STRIDE-style, with test IDs)

| ID | Threat | Control | Verification |
|---|---|---|---|
| T-01 | Oversized protocol frame exhausts memory | rmcp `AsyncRwTransport::with_max_line_length(MAX_FRAME = 1 MiB)` and `ValueBoundedRead(MAX_FRAME_VALUES = 65_536)`. rmcp answers `-32600` only when `id` and `method` appear in the first 8 KiB (otherwise no reply); frames over 65,536 JSON values are replaced before parsing with no reply tied to `id` | subprocess test: 2 MiB frame, then the server still answers a ping; `f04_frame_values` |
| T-02 | Unterminated input (no newline) grows the buffer | same line bound applies without a newline | subprocess test: 2 MiB with no newline, then EOF |
| T-03 | Oversized tool argument after a frame that fits | per-argument byte cap (`MAX_ARG = 256 KiB`) checked before any parsing in the adapter | unit and subprocess tests |
| T-04 | Deeply nested JSON causes stack overflow | frame parsing: serde_json recursion limit (128) inside rmcp; core parsing: the same limit (baseline test `deeply_nested_json_is_denied_not_a_crash`) | subprocess test with 10,000-deep nesting in the frame and in the argument |
| T-05 | Many concurrent calls exhaust CPU or memory | semaphore, `MAX_INFLIGHT = 8`, plus at most 8 blocking threads; excess calls get a tool error ("busy"), not a queue. Observed: frames are decoded one at a time on the single-threaded runtime, so with these tools 64 pipelined calls (up to 214 KiB each) were all evaluated in sequence and none reached the limit | subprocess test (64 calls, exactly one answer each); unit tests for the busy branch and permit release (`server.rs`) |
| T-06 | Invalid JSON, invalid request ids, unsupported methods | rmcp protocol handling (parse error / invalid request / method not found); server keeps running | subprocess tests |
| T-07 | Panic in evaluation reported as success | core calls wrapped in `catch_unwind`; a panic becomes an internal tool error, never an allow | unit test with a forced panic hook path |
| T-08 | Evaluation failure presented as allow | adapter errors (bad arguments, size cap, busy, internal) return `isError: true` with no decision object; only the core's own `Decision` can carry `allow: true` | tests per error class |
| T-09 | Client points the server at another policy, file, URL or command (confused deputy) | no tool accepts paths, URLs or commands; the active policy is immutable after startup; `validate_policy` parses supplied text only | schema review and test that `validate_policy` leaves `get_guard_status.policy_sha256` unchanged |
| T-10 | Leakage of policy content, paths or environment | `get_guard_status` returns versions, tool names, limits and the policy SHA-256 only; no path, content, counts or environment | test asserts the absence of the policy path and content in every response |
| T-11 | Secrets in evaluated arguments echoed back or logged | responses never echo arguments or request text; SQL parse errors keep only the position (core 0.4.0, security review F3); tool-argument errors report only the kind of mismatch (`Strict<T>`); the core `reason` can quote a relation or function name from the query (documented); `validate_policy` errors can quote a value from the policy text under validation, returned only to the client that sent it (documented); stderr logs carry no arguments | `tests/stdio.rs` `argument_errors_never_repeat_argument_values`, core `tests/strict_input.rs` |
| T-22 | Parser differential: a repeated JSON key read as the last value here and the first value downstream, so the checked call differs from the executed one | core `strict_json` denies any repeated key; the server's frame reader replaces such frames before rmcp parses them (security review F1) | core `tests/strict_input.rs`, `tests/stdio.rs` `a_frame_with_a_repeated_key_gets_an_error_tied_to_its_id` |
| T-23 | A cancelled id reused at once receives the old request's answer | cancelled ids stay reserved until the late response is written (security review F2) | `tests/stdio.rs` `a_cancelled_id_reused_at_once_never_gets_the_old_answer_alone` |
| T-12 | Prompt injection through tool descriptions passed to `inspect_tool_schema` | descriptions are hashed, never interpreted; output says no semantic or injection analysis is performed | test with an injection string |
| T-13 | Hash misread as the hash of the client's original message | output field `hash_scope` states that the hash covers the evaluated request bytes; `request_source` says whether the bytes were supplied by the client or reconstructed | tests for whitespace, key order, Unicode, batch, reconstruction |
| T-14 | Reason codes drift from core reasons and mislabel a decision | codes are adapter-generated, versioned (`mapping_version`), never used to compute `allow`; unknown reasons map to `UNMAPPED` | test that every reasoned outcome in the corpus maps to a known code, and that `allow` always equals the core's |
| T-15 | Stdout pollution breaks the client | no `println!` in the server; logs go to stderr; tracing is not initialised to stdout | subprocess test: every stdout line parses as JSON-RPC |
| T-16 | Unbounded diagnostics on stderr | stderr messages are fixed strings plus bounded values | review and test |
| T-17 | Shutdown and cancellation leave the process running or corrupt output | EOF on stdin ends the service; `notifications/cancelled` is handled by rmcp; tools are short and synchronous | subprocess tests: EOF exits 0; cancel for an unknown id is ignored |
| T-18 | Supply chain: 108 crates compiled for the server with core 0.4.0 (`cargo tree --locked -e normal,build --prefix none`, distinct name+version, crate itself excluded, Windows host) | exact rmcp pin, committed lockfile, `cargo audit`, license review, no new `unsafe` in our code (`forbid(unsafe_code)`) | `audit_*.txt`, `licenses_*.txt` |
| T-21 | Memory exhaustion by pipelining: rmcp reads frames and spawns one task per request without a bound, and queues responses for a slow reader. Measured: peak working set grew ~6 KB per queued call (80,000 pipelined calls: 479.5 MiB) | `BoundedTransport` (src/bounded.rs): a permit is taken before each frame is read and held by a request until its response is written or it is cancelled; at `MAX_PENDING_REQUESTS = 32` the server stops reading stdin (so `notifications/cancelled` and `ping` are not read until a response is written), keeping the backlog in the client's pipe. Measured after: 9.5 MiB peak at 80,000 | unit tests `stops_reading_at_the_bound_and_resumes_after_a_response_is_written`, `cancellation_and_notifications_return_permits`; subprocess test `error_and_cancel_paths_do_not_leak_backpressure_permits`; PERF.md |
| T-20 | CPU exhaustion through YAML given to `validate_policy`: quadratic/deep flow nesting | `serde-saphyr` budget (`flow_nesting_limit: 32`, `max_nodes: 100_000` in root `src/lib.rs`) plus adapter pre-check (`MAX_POLICY_BYTES = 64 KiB`, quote/comment-aware flow depth ≤ 32, F-02 fixed in `99b4262`). Alias bombs are expanded only until the node budget stops them (100,000 nodes; about the cost of a legitimate 99,000-item policy) | `validate_policy_rejects_oversized_and_deeply_nested_yaml_before_parsing`, `validate_policy_worst_case_within_limits_is_fast`, `yaml_alias_bomb_is_stopped_by_the_node_budget`; core `tests/yaml_parsing.rs` |
| T-19 | Overclaiming in docs and listings (A6) | wording rule: "advisory evaluation", never "firewall", "gateway" or "enforcement" for this server | doc review checklist in the release report |

## 5. Residual risks (accepted for P0, documented)

1. Advisory only: no protection unless the client or operator acts on the result.
2. The core `reason` text can quote identifiers from the evaluated SQL (relation or function names). This is baseline behaviour and is kept verbatim (D2).
3. The core's function check is a denylist (13 names). Unlisted user-defined functions can have side effects. This is inherited from the core.
4. The server trusts the operator's policy file and the local machine.
5. Resolved on branch `cli/yaml-saphyr` (core 0.4.0, serde-saphyr with a policy budget): the core now rejects these inputs in milliseconds. Before that, the core CLI had the same YAML cost if an operator loaded a hostile policy file. Operators are trusted (TB1), so this is recorded as a core finding (STATE.md R-15), not changed here.
6. rmcp and tokio are third-party code covered by audit and pinning, not by our review line by line.
