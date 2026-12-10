# mcp-guard-cli MCP extension: Phase 0 assessment

Date: 2026-12-09. Governing spec: `requirements-mcp-extension.md` (copied verbatim to `mcp-guard-mcp/harness/requirements-mcp-extension.md`).
Status: **Phase 0 conditionally approved by the owner on 2026-12-09.** Owner decisions D1 to D5 and requirements A to H are recorded in `STATE.md` and **supersede** any conflicting proposal below (in particular ADR-001: Option E replaces Option B). Harness files now live in `mcp-guard-mcp/harness/` (moved from `docs/mcp-extension/`).

## 1. Baseline manifest

| Item | Value | Evidence |
|---|---|---|
| Repository | github.com/gchaitanyabharath9/mcp-guard-cli, branch `main` | fresh clone |
| Baseline commit | `d1ac55eb71288e5b4bae6d70952a3bf4acfafc88` (v0.3.1 + two CI-only commits) | `git rev-parse HEAD` |
| Tags | v0.1.0, v0.2.0, v0.3.0 (yanked on crates.io), v0.3.1 | `git tag` |
| Dirty status | clean | `git status` |
| Local working copy (the owner's separate local clone) | **stale**: at v0.2.0, 6+ commits behind; left untouched | `git log` |
| Repository instructions | no AGENTS.md, CLAUDE.md or SKILLS.md; CONTRIBUTING.md has 110 bytes | file listing |
| Toolchain used | rustc 1.97.1, cargo 1.97.1, x86_64-pc-windows-msvc | `rustc --version` |
| MSRV | 1.88 (`rust-version`, CI `msrv` job) | Cargo.toml, ci.yml |
| Build profile | release: `lto = true`, `codegen-units = 1`, `strip = "symbols"` | Cargo.toml |
| Features | none declared; no workspace | Cargo.toml |
| Source size | 508 lines in `src/`, 436 in `tests/`, 51 in `examples/` | `wc -l` |
| Tests | **35 passed, 0 failed, 0 ignored** (adversarial 13, batch 5, pinning 10, pins_file 4, robustness 3) | `cargo test --all-targets` |
| Lint | `cargo fmt --check` clean; `cargo clippy --all-targets -- -D warnings` clean | console |
| Release binary | **4,224,512 bytes** (Windows x86_64, stripped). Two clean builds gave the same size and different SHA-256s (Windows embeds build metadata), so the hash is not a usable gate on Windows | `ls -l`, `sha256sum` |
| Direct normal deps | 5: serde, serde_json, serde_yaml (0.9, deprecated upstream), sha2, sqlparser 0.64 (visitor) | `cargo tree --depth 1` |
| Transitive deps (resolved, unique, root excluded) | normal: **36** on Windows, **34** on Linux, 36 across all targets; build-only: 6 (42 normal+build on Windows); dev-only 0 | `cargo tree --locked -e normal` / `-e normal,build`, distinct name+version |
| Cargo.lock packages | 42 (excluding the root), unchanged since v0.2.0 | `Cargo.lock` |
| Unsafe | `#![forbid(unsafe_code)]` in lib.rs and main.rs; dependencies not covered | source |
| Platforms in CI | ubuntu-latest, windows-latest (test + release build); MSRV and lint on ubuntu; `cargo audit` | ci.yml |
| Latency baseline (this machine, 3 runs, 50,000 samples each) | allowlist p50 1.1 to 1.2 µs; allowed SQL p50 13.5 to 14.6, p95 21.2 to 23.6, p99 31.2 to 33.5 µs; blocked SQL p50 7.7 to 9.1, p95 12.2 to 13.6, p99 17.9 to 22.3 µs | `mcp-guard-mcp/harness/evidence/bench_baseline_rust.txt` |
| Golden CLI outputs | 20 cases with exact stdout/stderr and exit codes | `mcp-guard-mcp/harness/evidence/golden/GOLDEN.txt` |

**Measurement caveat.** Run-to-run p50 spread is up to 18% (blocked SQL 7.7 to 9.1 µs) on this laptop, and these runs are slower than the 9 December article re-run. The spec's proposed 5% latency budget cannot be verified on this machine. See ADR-001, decision D4.

## 2. Capability traceability matrix (baseline)

Status `BASELINE` means observed working at d1ac55e. The post-change column is filled in at each later gate.

| ID | Existing behaviour | Source / test | Baseline evidence | Post-change | Status |
|---|---|---|---|---|---|
| C-01 | Reads one JSON-RPC message from a file argument or stdin; prints one JSON decision | main.rs | G1 to G13 | | BASELINE |
| C-02 | Blocklist always wins | lib.rs `evaluate`; `denies_blocklisted_tool` | G1 | | BASELINE |
| C-03 | `default_action: deny` rejects unlisted tools | `default_deny_for_unknown_tool` | G3 | | BASELINE |
| C-04 | `default_action: allow` lets unlisted tools through (blocklist still wins) | lib.rs:20, 198 | **no direct test found** | | BASELINE, coverage gap |
| C-05 | SQL rule per tool: exactly one statement, must be a `Query` | sql.rs; `sql_attacks_are_blocked` | G4 | | BASELINE |
| C-06 | Every relation must be allow-listed, including subqueries, CTE bodies, joins and set operations; CTE names exempt; case-insensitive | `allowlisted_cte_is_allowed`, `relation_match_is_case_insensitive` | G5 | | BASELINE |
| C-07 | `SELECT … INTO` and `FOR UPDATE/SHARE` rejected | `side_effecting_selects_are_blocked` | tests | | BASELINE |
| C-08 | 13-name function denylist, including schema-qualified forms | sql.rs:15 | G6 | | BASELINE |
| C-09 | Missing SQL argument is denied | `missing_sql_argument_is_denied` | G7 | | BASELINE |
| C-10 | Malformed JSON, non-object values and an empty batch are denied | `malformed_json_is_denied`, `empty_batch_nested_batch_and_bare_values_are_denied` | G8, G9, G10 | | BASELINE |
| C-11 | `tools/call` without `params.name` is denied | `missing_tool_name_is_denied` | G13 | | BASELINE |
| C-12 | Batches are checked item by item; one denied item denies the batch | tests/batch.rs | G12 | | BASELINE |
| C-13 | Methods other than `tools/call` pass through (allow) | `non_tool_calls_pass_through`, `other_methods_still_pass_through` | G11 | | BASELINE |
| C-14 | Decision carries SHA-256 of the exact request bytes; deterministic | `decisions_are_deterministic_and_hash_the_input` | all G | | BASELINE |
| C-15 | `--tools-list`: check a tools/list response against pins; empty pin set fails closed | tests/pinning.rs | G14, G15, G16 | | BASELINE |
| C-16 | `--print-pins`: print a `pins:` block for allowed tools | main.rs | G17 | | BASELINE |
| C-17 | `--pins-file` merges pins; a conflicting pin is a config error | tests/pins_file.rs | tests | | BASELINE |
| C-18 | Exit codes 0 allow, 2 deny, 64 usage/config error; `--help` exits 0 | main.rs | G18, G19, G20 | | BASELINE |
| C-19 | Decision JSON contract `{allow, reason, tool, request_sha256}`; `reason` is free text (no reason codes) | lib.rs:77 | all G | | BASELINE |
| C-20 | Robustness: random bytes, mutated requests and deep nesting never panic and are denied | tests/robustness.rs | tests | | BASELINE |
| C-21 | Public library API: `evaluate`, `evaluate_tools_list`, `Policy::from_yaml`, `Policy::merge_pins_yaml`, `Decision`, `DefaultAction`, `SqlRule`, `pin::fingerprint`, `sql::validate_read_only_sql`, `sql::DANGEROUS_FUNCTIONS` | lib.rs, pin.rs, sql.rs | compiles; examples use it | | BASELINE |
| C-22 | `#![forbid(unsafe_code)]` | lib.rs, main.rs | source | | BASELINE |
| C-23 | Examples `bench`, `use_pins`; fixtures `tools_list_approved/tampered.json`; policies `example.yaml`, `example_pinned.yaml` | examples/, policies/ | build | | BASELINE |
| C-24 | Python baseline `bench/guard_baseline.py`, `bench/spawn.py` | bench/ | article record | | BASELINE |
| C-25 | CI: test (ubuntu, windows), lint, MSRV 1.88, cargo-audit; dependabot (cargo, actions) | .github/ | workflow files | | BASELINE |
| C-26 | `release.yml`: manual, self-hosted, `cargo test --quiet \|\| true` (cannot fail) | .github/workflows/release.yml | file | | BASELINE, see R-08 |
| C-27 | crates.io package `mcp-guard-cli` 0.3.1; `cargo install mcp-guard-cli` | Cargo.toml, README | crates.io | | BASELINE |
| C-28 | Docs and metadata: README, CHANGELOG, SECURITY, CONTRIBUTING, CITATION.cff, LICENSE, issue/PR templates, docs/img | repo root | files | | BASELINE |

## 3. Findings outside the MCP work (recorded, not changed)

1. **Published dependency claim does not reproduce.** The article and its tables say "41 crates". `Cargo.lock` lists 42 packages; the compiled tree is 36 on Windows and 34 on Linux. I can't reproduce 41 by any count. Suggest rewording as "42 packages in Cargo.lock, 34 to 36 compiled depending on platform". This is the owner's call.
2. **C-04 has no direct test.** `default_action: allow` works by reading the code but has no test. I'd add one in Phase 1 as test-only, adding no semantics.
3. **`release.yml` is a placeholder** that always succeeds (R-08). It is out of scope for this spec, which says to preserve release workflows. I recommend a separate change.
4. **`serde_yaml` 0.9 is deprecated upstream.** The adapter must not add a second YAML parser; it reuses `Policy::from_yaml`.
5. **The local working copy is stale** (v0.2.0). This work uses `C:\tmp\mcp-guard-cli-ext`.

## 4. ADR-001: architecture for the optional MCP server

**Context.** The core is a 36-crate, synchronous, network-free library and binary. The spec requires zero MCP dependencies in the default CLI build, no mandatory async runtime, and an adapter that reuses the core unchanged.

**SDK evaluation (rmcp, the official Rust SDK).** Version 3.13.0, Apache-2.0, MSRV 1.88 (equal to the repo's). Minimal stdio server (`server`, `transport-io`, `macros`, no defaults) plus tokio resolves to **77 crates**, more than double the core's 36, including tokio, futures, schemars, tracing and uuid. List: `mcp-guard-mcp/harness/evidence/rmcp_3.13.0_min_stdio_deps.txt`. The resolved set has not yet been checked against advisories (planned T1.3).

**Options considered.**

| Option | Default CLI impact | Protocol risk | Footprint of server | Verdict |
|---|---|---|---|---|
| A. Cargo feature `mcp` in the existing crate | none if off, but one lockfile and one package; `--all-features` CI paths change | low (rmcp) | 77 crates | rejected: isolation harder to prove, spec prefers a sibling |
| **B. Sibling crate `mcp-guard-mcp` in a workspace, `default-members = ["."]`, built on rmcp** | root build, test and install unchanged; shared `Cargo.lock` gains rmcp entries | low: official SDK tracks protocol revisions | 77 crates, server binary only | **recommended** |
| C. Sibling crate with a hand-written stdio JSON-RPC loop (serde_json only) | same as B; lockfile unchanged | higher: we own negotiation, lifecycle and error conformance | about 36 crates | fallback if the owner weighs footprint over conformance |
| D. Separate repository | none | as B or C | as B or C | viable; loses shared CI and the M8ven listing linkage; heavier to maintain |

**Superseded.** The owner chose **Option E** (see `STATE.md`, ADR-001 addendum). Original proposal, kept for the record: Option B. The core crate's `Cargo.toml` `[dependencies]`, its source files and its public API stay byte-identical. The root manifest gains only a `[workspace]` table with `members = [".", "mcp-guard-mcp"]` and `default-members = ["."]`.

**Consequences to verify in Phase 1 (each a gate, not an assumption):**
- `cargo build`, `cargo test` and `cargo install mcp-guard-cli` from the root behave exactly as at baseline: golden outputs, 35 tests, size and `cargo tree -p mcp-guard-cli` identical.
- `cargo package -p mcp-guard-cli --list` contents unchanged, and the packaged lockfile contains no rmcp entries. A shared workspace lockfile is the main thing to prove here. If it leaks, fall back to D.
- CI: the existing jobs run unchanged. One new isolated job builds and tests `-p mcp-guard-mcp`.
- The server reads the policy path once at startup (a CLI flag on the server binary). Clients can never pass file paths.

## 5. Review of the six proposed tools against the actual core

| ID | Tool | Maps to existing | Gap | Recommendation |
|---|---|---|---|---|
| MCP-01 | check_tool_call | `evaluate(&policy, bytes)`; wraps the supplied call as a `tools/call` request | none | **P0** |
| MCP-02 | validate_policy | `Policy::from_yaml` on supplied text (bounded size); never writes | none | **P0** |
| MCP-03 | inspect_tool_schema | `pin::fingerprint` + `evaluate_tools_list` against the server's configured pins; also reports allow/block status | "supported checks" must be listed explicitly: fingerprint, pin match, allowlist status | **P0** |
| MCP-04 | evaluate_risk | nothing: the core has no risk semantics | would be new semantics, and overlaps with 01 | **defer**; do not advertise |
| MCP-05 | explain_decision | the core returns only a free-text `reason`; no reason codes, no matched-rule list | real reason codes need a core change, which the spec forbids without approval | **fold into 01**: return the existing `reason` verbatim plus an adapter-side stable `reason_code` mapped from known reason prefixes, with `UNMAPPED` as fallback and golden tests per mapping. No separate tool in P0 |
| MCP-06 | get_guard_status | crate version, protocol revision, tool list, policy SHA-256, pin count; never policy content | none | **P0** |

P0 therefore advertises **four tools**: check_tool_call, validate_policy, inspect_tool_schema and get_guard_status.

**Boundary to state in docs and listings.** These are advisory tools. A model calling `check_tool_call` does not stop the client from executing the call. Enforcement exists only through the existing CLI/library placed in the call path, or the future gateway (P1).

## 6. Risks

| ID | Risk | Likelihood / impact | Mitigation | Gate |
|---|---|---|---|---|
| R-01 | Workspace conversion changes root build, install or packaging | M / H | `default-members`, package-list diff, lockfile diff, golden parity | Phase 1 stop condition |
| R-02 | rmcp pulls 77 crates and tokio; supply-chain surface | H / M | isolated crate; `cargo audit` + `cargo deny` on the server; pin exact version | T1.3 |
| R-03 | Advisory tools are misread as enforcement (overclaim) | H / H | documented limitation in tool descriptions, README and listing request | Phase 4 doc review |
| R-04 | Adapter-side reason-code mapping drifts from core reason text | M / M | golden test per mapping; `UNMAPPED` fallback; never invent codes | T2.4 |
| R-05 | Resource exhaustion through large or deeply nested inputs | M / M | size limit before parse (proposed 1 MiB per argument), reuse core nesting limits, bounded output | T3.2 fuzz |
| R-06 | Protocol stdout polluted by logs (breaks clients) | M / M | all diagnostics to stderr; subprocess test asserts every stdout line parses as JSON-RPC | T2.2 |
| R-07 | Latency budget (5%) unmeasurable here (18% run-to-run noise) | H / L | gate on an unchanged core instead; publish raw samples; no new latency claims for the CLI | D4 |
| R-08 | Placeholder `release.yml` always passes | present / M | out of scope; separate change proposed | owner |
| R-09 | Real-client tests: Claude Code 2.1.319, Codex CLI 0.162.1 and Gemini CLI 0.21.3 are installed, but the results depend on their MCP support at those versions | M / M | record exact versions; unsupported cases are marked NOT VERIFIED, never mocked | T3.4 |
| R-10 | Published "41 crates" claim is not reproducible | present / L | owner wording fix (section 3) | owner |

## 7. Implementation plan (P0 only; gateway and remote transport excluded)

Every task follows the loop: smallest change, focused checks, then the full regression gate (G-REG). G-REG = 35/35 baseline tests, fmt and clippy clean, golden parity G1 to G20, root `cargo tree -e normal -p mcp-guard-cli` identical, root release size identical, `src/` and core `[dependencies]` unchanged (`git diff --stat`).

| Task | Scope | Acceptance | Rollback |
|---|---|---|---|
| T1.1 | Add test for C-04 (`default_action: allow`) | test passes at baseline code; 36 tests | revert one test file |
| T1.2 | Add `[workspace]` with `default-members = ["."]`; empty `mcp-guard-mcp` crate depending on the core by path | G-REG; `cargo package -p mcp-guard-cli --list` and the packaged lockfile unchanged | revert commit |
| T1.3 | Add rmcp 3.13.0 (exact pin) + tokio to the server crate only; `cargo audit`; license review | G-REG; core tree unchanged; no advisories, or each one documented | revert commit |
| T2.1 | stdio server: initialize, version negotiation, capabilities (tools only), tools/list, tools/call, ping, shutdown | real subprocess test: handshake, list, call, clean exit | revert |
| T2.2 | stdout hygiene and limits: stderr-only logs, input size cap, output cap | test that every stdout line parses; oversize input yields a protocol error, not a crash | revert |
| T2.3 | Tools MCP-02 and MCP-06 | strict JSON schemas; positive and negative tests; no secrets in output | revert |
| T2.4 | MCP-01 with the reason_code mapping; MCP-03 | decisions equal `evaluate`/`evaluate_tools_list` byte-for-byte on all golden inputs; one golden test per mapped code | revert |
| T3.1 | Error taxonomy: policy denial vs malformed input vs internal error | tests for each class | revert |
| T3.2 | Fuzz (bounded budget) on tool arguments and the protocol boundary | no panics; bounded memory | revert |
| T3.3 | Server benchmarks: startup, per-call latency, memory; raw samples published; no comparison with in-process CLI numbers | evidence files | n/a |
| T3.4 | Real-client end-to-end: Claude Code, Codex CLI, Gemini CLI (installed versions) | transcript and config per client; else NOT VERIFIED | n/a |
| T4.1 | Docs: README optional-MCP section (setup, tools, limits, uninstall), CHANGELOG entry, version proposal | owner review | revert |
| T4.2 | Release-readiness report: every requirement PASS / FAIL / BLOCKED / NOT VERIFIED with an evidence path | owner approval | n/a |

Proposed version: the core stays 0.3.1 (no change). The server crate starts at 0.1.0 and is not published until approved.

## 8. Decisions needed from the owner

- **D1.** Approve ADR-001 option B (workspace sibling crate on rmcp), or choose C (no new dependencies, hand-written protocol) or D (separate repo).
- **D2.** Approve the P0 tool scope: four tools, with MCP-05 folded into MCP-01 and MCP-04 deferred.
- **D3.** Approve the server crate name `mcp-guard-mcp`, or suggest another.
- **D4.** Replace the 5% latency gate for the CLI with an "unchanged core" gate (section 7, G-REG), given the measured 18% noise. Server latency SLOs are to be set after T3.3.
- **D5.** Separately: fix the "41 crates" wording in the published posts, and replace `release.yml`.
- Standing: no push, publish, tag or external listing action without explicit approval.
