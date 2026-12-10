# Changelog

## 0.1.0 (unreleased, not published)
- Client compatibility: tool input schemas no longer declare `$schema` (schemars adds the JSON
  Schema 2020-12 URI). MCP makes 2020-12 the default when it is absent. Gemini CLI 0.21.3, whose
  validator only knows draft-07, refused to call `check_tool_call`, `validate_policy` and
  `inspect_tool_schema` ("no schema with key or ref"); it now completes all four tools. Found in
  the real-client run of 2026-12-10; `tools/list` test asserts no schema declares `$schema`.
- Security review 2026-12-10 (all found before any release):
  - F1: a frame repeating a JSON key (rmcp keeps the last value) is not evaluated; it is replaced
    before parsing by a request for `$/rejected/duplicate_object_key` with the same id, so the
    client gets an error tied to its id. Core 0.4.0 also denies such request text.
  - F2: a cancelled request's id stays reserved until rmcp writes its late response (at most
    4,096 ids), so a new request reusing the id can no longer receive the old request's answer.
  - F3: tool-argument errors no longer quote values (`Strict<T>` wrapper); SQL parse errors carry
    only the position (core 0.4.0).
  - F4: frames nested deeper than 64 get an error tied to their id (`$/rejected/nesting_too_deep`);
    before, serde_json's limit of 128 made rmcp drop them with no reply.
  - F5: `inspect_tool_schema` withholds the operator's pinned value on a mismatch.
  - F6: GitHub Actions pinned to commit SHAs; `persist-credentials: false` on checkout.
- MCP stdio server on rmcp 3.13.0 with four advisory tools: `check_tool_call`, `validate_policy`,
  `inspect_tool_schema`, `get_guard_status`.
- Core decisions returned verbatim; adapter-generated reason codes (mapping version 2, adding
  `SQL_TOO_LARGE` and `SQL_CHECK_UNAVAILABLE` for the core 0.4.0 SQL limits).
- A long SQL operator chain no longer kills the server (core 0.4.0 fix; regression test in
  `tests/stdio.rs`).
- Limits: 1 MiB frames, 65,536 JSON values per frame (`ValueBoundedRead` pre-parse stdin limiter, F-04),
  256 KiB requests, 64 KiB policies with YAML flow depth 32, 8 concurrent evaluations,
  32 unanswered requests (backpressure), 1 MiB results.
  - F-04 peak working set (release, Windows; idle 6.3 MiB): `[[0]] * 240000` 152.8 -> 6.8 MiB;
    `[0] * 480000` 97.6 -> 6.8; `[""] * 320000` 73.3 -> 6.9; `[{}] * 240000` 52.8 -> 6.6;
    `[[0]] * 64000` 46.4 -> 6.8; `[[0]] * 32000` (under the limit) 26.8 -> 26.9; 1 MiB string
    10.5 -> 13.9; a 200 MiB line without a newline 13.0 -> 15.5 (lines over 1 MiB are not buffered).
- Fail-closed startup; adapter errors never carry a decision.
- `check_tool_call` results carry `applies_to_tool_call`; pass-through allows for text that is not a
  `tools/call` request say so in a `note` (audit F-08).
- A request whose id is still in progress is answered with -32600 instead of being passed on; before,
  each duplicate held a backpressure permit forever (audit F-03).
- The YAML flow-depth pre-check can no longer be blinded by an apostrophe or a quote in a comment
  (audit F-02).
- Builds against mcp-guard-cli 0.4.0 (serde-saphyr YAML parser); minimum Rust 1.89.
