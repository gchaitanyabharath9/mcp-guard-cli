# Dependency inventory (2026-12-09)

| Graph | Direct normal | Resolved normal (all targets, unique, excl. root) | Lockfile packages (excl. root) | Source |
|---|---|---|---|---|
| CLI `mcp-guard-cli` (root, baseline = now) | 5 | 36 | 42 | `baseline_tree_core.txt`, root `Cargo.lock` |
| Server `mcp-guard-mcp` (nested, includes the core) | 7 (mcp-guard-cli, rmcp, schemars, serde, serde_json, sha2, tokio) | 94 (includes `mcp-guard-cli` itself) | 107 | `server_tree_combined.txt`, `mcp-guard-mcp/Cargo.lock` |

- The core's 36 dependencies resolve to identical versions in the nested lockfile and the root lockfile (empty diff on 2026-12-09).
- `cargo audit` on the nested lockfile: no vulnerabilities; one warning, RUSTSEC-2024-0449 (`unsafe-libyaml` unmaintained, via the core's `serde_yaml`), already present at baseline. `audit_server.txt`.
- Licenses: all permissive; `licenses_server.txt`.
- MSRV 1.88: `cargo +1.88 check --locked` passes for the nested crate (uuid locked at 1.26.1; 1.29.3 needs rustc 1.89).
- The rmcp-only probe (`rmcp_3.13.0_min_stdio_deps.txt`, 77) understates the server footprint; the combined graph above is the number to quote.
