# Changelog

## 0.4.0 - 2026-12-10

**Upgrade from 0.3.x.** Versions up to 0.3.1 allow a blocked tool or a write query hidden behind a
repeated JSON key, and quote SQL text (including string literals) in parse errors. Both are fixed
here; 0.3.x is no longer supported.
- **YAML parser replaced:** `serde_yaml` 0.9 (deprecated) and its C-translated `unsafe-libyaml`
  (unmaintained, RUSTSEC-2024-0449) are replaced by `serde-saphyr` 3, written in safe Rust.
- **Hostile-policy hardening:** a policy file is parsed with a budget (nesting depth 32, one
  document, at most 100,000 nodes, 200,000 events, 1,000 aliases and 1,000 anchors). A deeply
  nested flow sequence that took about 17 s to reject in 0.3.x (128 KB) is now rejected in under a
  millisecond in-process, and alias bombs are stopped by the 100,000-node budget. Through the CLI, a
  run on the alias-bomb policy takes a median 43.21 ms including process start (10 runs, release
  build, Windows x86_64; exit 64).
- **Behaviour changes (all fail closed):** YAML merge keys (`<<`) are now an explicit error (in 0.3.1,
  top-level `<<` was silently ignored with exit 0); policies deeper than 32 levels or above the budget are rejected.
  Policy and pins error messages (stderr, exit 64) have different wording; exit codes are unchanged.
  Accepted policies parse to the same values as in 0.3.x.
- Minimum Rust raised to 1.89 (`rust-version`), required by `serde-saphyr`.
- Release binary 5,189,632 bytes on Windows x86_64 (0.3.1: 4,224,512); 52 distinct crates compiled on Windows
  (`cargo tree -e normal,build`, this crate excluded; 0.3.1: 42).
- **Security fix (fail-open): repeated JSON keys.** `serde_json` keeps the last value of a repeated
  key, so `{"name":"exec_shell","name":"get_weather"}` was checked, and allowed, as `get_weather`,
  while a downstream parser that keeps the first value would run `exec_shell`. The same worked for
  a SQL argument (`DROP` hidden behind `SELECT`) and for `method`. Requests and `tools/list`
  responses are now parsed by `strict_json`, and a repeated key at any depth is denied
  (`malformed JSON: duplicate object key at line L column C`, exit 2). Affects every earlier version.
- **Security fix (information leak):** SQL parse errors quoted the offending token, which could be
  a string literal holding a secret (`found: 'AKIA...'`). They now give only the position
  (`SQL parse error: invalid syntax at line 1, column 33`). Affects every earlier version.
- **Crash fix (availability):** a long chain of operators, casts, subscripts or `UNION`s in a SQL
  argument (for example `SELECT 1+1+...` of about 20 KB) overflowed the stack and killed the
  process. The chain is parsed in a loop, so the parser's recursion limit did not bound its depth;
  the resulting tree was then walked and dropped recursively. The crash never produced an allow,
  but it ended the CLI run and, in the MCP server, the whole session. SQL arguments over 4 KiB are
  now checked on a dedicated thread whose stack is sized from the input length, and SQL arguments
  over 1 MiB are denied (`SQL argument exceeds 1048576 bytes`, exit 2). Decisions for every other
  input are unchanged. Affects 0.1.0 to 0.3.1.
- `CITATION.cff`: description and version corrected (it described PII redaction, which this tool
  has never done).
- The package is built from an explicit `include` list, so untracked or stray files can no longer be
  published; its contents are unchanged (audit R-02).
- The hostile-YAML timing test checks which parser limit stopped each input and compares cost with a
  maximum-size legitimate policy, instead of a fixed 500 ms bound that failed on loaded machines
  (audit F-11).
- Tests: 47 (adds `default_allow`, `yaml_parsing` and `deep_sql`).

## 0.3.1 - 2026-12-09
- **Security fix (fail-open):** a JSON-RPC batch (a JSON array) was passed through as "not a tools/call request", so a blocked or unlisted tool call inside a batch was allowed, and so was any non-object JSON value (a bare number, string or `null`). Batches are now checked item by item (any denied item denies the batch), and an empty batch, a nested batch or a non-object value is denied. Found by the new robustness test. Affects 0.1.0 to 0.3.0; upgrade if you pass batches through the gate.
- `--pins-file <pins.yaml>`: load pins from a separate file (the output of `--print-pins`); conflicting pins and unknown keys are config errors (exit 64).
- Tests: 35 (adds batch regression tests, `--pins-file` tests and deterministic robustness tests).
- Formatting (`cargo fmt`) and a lint-clean build (`clippy -D warnings`); CI now checks fmt, clippy, an MSRV build and `cargo audit`.
- Declared `rust-version = "1.88"` (the lowest toolchain the locked dependency set builds and tests on).
- `examples/use_pins.rs`: library example for tool pinning.

## 0.3.0 - 2026-12-09
- Tool pinning: `pin::fingerprint` (SHA-256 over canonical JSON of name, description and inputSchema), `evaluate_tools_list`, CLI flags `--tools-list` and `--print-pins`, policy key `pins`.
- Fails closed on malformed or non-list responses, missing pins, changed pins and callable tools without a pin.
- 23 integration tests (13 gate, 10 pinning).

## 0.2.0 - 2026-12-06
- Real implementation: tool allow/block lists, malformed-input denial, AST-based read-only SQL checks (`sqlparser`), `#![forbid(unsafe_code)]`, Python baseline benchmarks.

## 0.1.0 - 2026-12-06
- Initial Apache-2.0 release.
