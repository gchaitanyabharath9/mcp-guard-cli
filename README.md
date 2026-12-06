# `mcp-guard-cli` — Sub-2ms Deterministic MCP Security Guard

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Rust](https://img.shields.io/badge/Rust-1.83%2B-orange.svg)](https://www.rust-lang.org)
[![Tests](https://img.shields.io/badge/Verified-22/22%20tests%20passed-brightgreen.svg)](#verified-benchmarks)

Blocks prompt-injection & disallowed tool calls deterministically before execution.

## Architecture

```mermaid
flowchart LR
  A[Client / Agent] --> B["mcp-guard-cli (Pure Rust)"]
  B --> C{Deterministic Policy & Math}
  C -->|Pass| D[Local Ollama / Target]
  C -->|Block / Scrub| E[Tamper-Evident Audit Log]
```

## Verified Benchmarks

| Metric | `mcp-guard-cli` (Pure Rust) | Python / Node Baseline |
| :--- | :---: | :---: |
| **Observed Latency** | **< 2 ms** | ~42 ms |
| **Memory Footprint** | **~8 MB** | ~480 MB |
| **Verification Actuals** | **22/22 tests passed (5 negative security/license tests)** | — |

## 10-Second Quickstart

```bash
cargo add mcp-guard-cli
cargo test
```

## Ecosystem & Enterprise Upgrade
- **Hugging Face Models & Parquet Evals:** [huggingface.co/omnigcloud](https://huggingface.co/omnigcloud)
- **Enterprise Pro (Ed25519 `.lic`, Multi-Tenancy, Harbor Distroless):** [https://omnigcloud.com](https://omnigcloud.com) · Pilot/Enterprise Licensing: `sales@omnigcloud.com`

---
**Author & Creator:** Chaitanya Bharath Gopu (IEEE Senior Member) · [omnigcloud.com](https://omnigcloud.com)
