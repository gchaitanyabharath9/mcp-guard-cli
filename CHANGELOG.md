# Changelog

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
