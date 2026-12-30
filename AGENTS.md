# AGENTS.md

Policy checks for MCP `tools/call` requests: a library and CLI (Rust 1.89 or newer), plus the
optional, separate crate `mcp-guard-mcp/`.

## Build, test, lint

```sh
cargo test --locked --all-targets
cargo build --locked --release
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings

# the MCP server is a separate crate with its own lock file
cd mcp-guard-mcp
cargo test --locked --all-targets
cargo test --locked --release --test fuzz
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings

# container image, then its end-to-end checks
docker build -t mcp-guard-cli:e2e .
bash docker/e2e.sh mcp-guard-cli:e2e linux/amd64
```

## Layout

- `src/`: core library and CLI. `tests/`: integration tests.
- `mcp-guard-mcp/`: MCP stdio server and its tests, fixtures and `harness/` records.
- `policies/`: example policies. `examples/`, `bench/`: examples and benchmarks.
- `docker/`, `Dockerfile`: image build. `.github/workflows/`: CI.

`pg_query` builds PostgreSQL's C parser, so a C toolchain and libclang are needed
(the `Dockerfile` installs `clang-16` and `libclang-16-dev`).

## Scanning

- `cargo audit` (run by CI in both crates).
- CodeQL runs from `.github/workflows/codeql.yml`.

The tools used for the last recorded scan are listed in [SECURITY.md](SECURITY.md).

A clean run shows that no known pattern was found, not that the code has no flaws.

## Rules for AI agents

- The gate fails closed: unknown or malformed input is denied. Do not widen what is allowed
  without a test that shows why.
- The server is advisory: it must not execute, block or forward the call it evaluates.
- Reasons must not echo SQL text.
- Do not delete, weaken or `#[ignore]` an existing test to make a change pass.
- Do not edit `LICENSE`. Do not commit or print secrets.
- Keep LF line endings (`.gitattributes`).
- Put only numbers and claims that a command or file in this repository supports.
- Commit, push, publish or merge only when the maintainer asks.
