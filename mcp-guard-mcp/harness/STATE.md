# Harness state: mcp-guard-cli MCP extension

Persistent state for the loop: read this first when resuming. Updated at every increment.
Workspace `C:\tmp\mcp-guard-cli-ext`, branch `mcp-ext/phase0` (local only). Protected baseline `d1ac55eb71288e5b4bae6d70952a3bf4acfafc88`.
Gate: `bash mcp-guard-mcp/harness/gate.sh` (G-REG v2) from the repo root. The original local repository (the owner's separate local clone) is never modified.

> **Current state (2026-12-10, branch `fix/audit-p2`; supersedes the dated sections below, which
> are kept as the record of each phase).** Core mcp-guard-cli 0.4.0 (serde-saphyr, Rust 1.89), 47 core
> tests; server 63 tests. Post-implementation audit fixes: F-01 (SQL stack overflow), F-02, F-03,
> F-04, F-08, F-11, R-01, R-02, D-01 fixed; R-04 macOS runners added to all three workflows but **no
> workflow has run yet** (needs a push), so Linux and macOS remain unverified. Gate for this branch:
> `gate_p1.sh` (G-P1). Statements below such as "38 tests", "MSRV 1.88", "root manifest unchanged" or
> "decide RUSTSEC" describe the `mcp-ext/phase0` branch only. Open: publish core 0.4.0 before the
> server (R-03), real-client logins for Claude Code and Gemini, a CI run, the 0.3.1 backport decision.

## 1. Owner decisions (2026-12-09; supersede PHASE0.md where they conflict)

| ID | Decision |
|---|---|
| D1 | Official Rust MCP SDK (rmcp), subject to verification. **ADR-001 Option E**: an independently buildable nested crate `mcp-guard-mcp/` with its own Cargo.toml and Cargo.lock; **no workspace conversion**; path dependency on the existing public library; no duplicated engine; no subprocess integration; no handwritten protocol stack. Root Cargo.toml, Cargo.lock and production source are not modified without approval. |
| D2 | Exactly four tools: check_tool_call (with decision explanation folded in), validate_policy, inspect_tool_schema, get_guard_status. evaluate_risk deferred. Core `Decision` and reason text preserved verbatim; adapter reason codes deterministic, documented, tested, marked adapter-generated, `UNMAPPED` for unknown, never used to decide allow/deny. No new security semantics. |
| D3 | Crate and binary `mcp-guard-mcp` (name free on crates.io at 2026-12-09: HTTP 404). CLI stays 0.3.1; server starts at 0.1.0. No publish, tag or release. |
| D4 | Structural regression gates replace the 5% laptop latency gate. Preserve the 35 tests, 28 capabilities, 20 golden cases, CLI arguments and exit codes, public API, five direct dependencies, root dependency graph, root lockfile, production source, package and install contracts, MSRV 1.88. Windows size baseline 4,224,512 bytes; hashes recorded for provenance only. Continue benchmark runs; measure the server separately. |
| D6 | 2026-12-10, owner ("Plan YAML migration", then "upgrade cli", choosing serde-saphyr with Rust 1.89): replace serde_yaml in the core with serde-saphyr 3; version 0.4.0; rust-version 1.89. Done on local branch `cli/yaml-saphyr`, which supersedes D5-D there. Gate: `gate_upgrade.sh` (G-UPG); G-REG v2 is expected to fail on that branch only for the intended differences (`evidence/gate_v2_on_upgrade.txt`). |
| D5 | Independent items: A dependency-count methodology and correction draft; B release.yml remediation in a separate commit; C default_action allow test coverage; D record serde_yaml risk, no migration. |
| A to H | Hash provenance; protocol boundary limits; advisory versus enforcement; configuration isolation; combined dependency verification; package isolation; real-client tests without global config changes; harness and loop discipline. |

## 2. ADR-001 addendum: Option E (accepted)

- **Layout.** `mcp-guard-mcp/` is a standalone package. The root has no `[workspace]`, so Cargo treats the nested package as its own root, and `cargo package` at the root excludes the directory automatically (a subdirectory with its own Cargo.toml is a separate package).
- **Evidence (2026-12-09).** Root `cargo package --list` = the 40 baseline files + `tests/default_allow.rs`; no `mcp-guard-mcp/` path. The packaged `Cargo.lock` and `Cargo.toml.orig` are byte-identical to baseline. The normalized packaged `Cargo.toml` differs only by Cargo's generated `[[test]] name = "default_allow"` entry (a direct consequence of D5-C). G-REG v2 PASS.
- **Dependency on the core.** `mcp-guard-cli = { path = "..", version = "=0.3.1" }`. Development builds use the path; a published package would use the crates.io 0.3.1 release (verified separately, task T4.3).
- **Independent resolution.** The nested lockfile resolves the core's dependencies on its own. Any version differences from the root lockfile are recorded in `evidence/` (task T1.5).
- **Harness location.** All harness files sit in `mcp-guard-mcp/harness/`, excluded from both packages (root by nesting, server by its `include` list).
- **Rejected:** B (workspace; root manifest and lockfile change), C (handwritten protocol; forbidden by D1), D (separate repo).

## 3. Requirements traceability

Status: PASS, FAIL, BLOCKED, NOT VERIFIED, N/A (justified), OPEN (not yet attempted).

| Req | Source | Summary | Status | Evidence |
|---|---|---|---|---|
| R-COMPAT-1 | spec 2 | CLI commands, flags, exit codes, stdout, JSON contract unchanged | PASS (pre-server) | gate_T1.4.txt |
| R-COMPAT-2 | spec 2 | history, license, names, API, CI, release, docs, fixtures preserved | PASS (pre-server) | gate_T1.4.txt |
| R-COMPAT-3 | spec 2, D1 | default build has no MCP deps; root manifest and lockfile unchanged | PASS (pre-server) | gate_T1.4.txt |
| R-COMPAT-4 | spec 2 | adapter around existing APIs; no engine changes | PASS | engine untouched; core APIs called via path dep (gate) |
| R-COMPAT-5 | spec 2 | existing claims tied to the original release | PASS | DEPENDENCY_COUNT.md; RELEASE_READINESS.md |
| R-BASE | spec 3 | baseline frozen and reproducible | PASS | PHASE0.md, evidence/ |
| R-ARCH | spec 4, D1 | rmcp evaluated; ADR recorded | PASS | PHASE0.md, this file |
| R-FR-1 | spec 5 | stdio server: initialize, negotiation, tools capability only, tools/list, tools/call, ping, lifecycle | PASS | tests/stdio.rs lifecycle, negotiation (5 revisions + 2026-07-28 + unknown fallback), ping, EOF |
| R-FR-2 | spec 5, D2 | four tools exactly | PASS | stdio lifecycle test asserts exactly four |
| R-FR-3 | spec 5 | strict schemas, size bounds, deterministic, documented errors, examples, positive and negative tests | PASS | deny_unknown_fields schemas; adapter.rs; stdio invalid-argument tests |
| R-FR-4 | spec 5 | policy denial vs malformed input vs infrastructure error | PASS | input_class + error_class; adapter.rs |
| R-FR-5 | spec 5, D | no execution, paths, shell, network, policy mutation, persistent writes | PASS | no fs/net/exec in src; validate_policy_never_touches_the_active_policy |
| R-SEC-1 | spec 6 | threat model | PASS | THREAT_MODEL.md |
| R-SEC-2 | spec 6, B | limits enforced and verified at transport and argument level | PASS | frame/arg/depth/inflight/pending/output limits; T-21 fix; stdio.rs |
| R-SEC-3 | spec 6 | redaction, no secret logging | PASS | arguments_are_never_echoed; secrets_in_arguments_never_reach_stdout_or_stderr |
| R-SEC-4 | spec 6 | fuzzing with bounded budget | PASS (bounded, not coverage-guided) | tests/fuzz.rs; fuzz_T3.txt |
| R-SEC-5 | spec 6, E | dependency audit, licenses, unsafe, SBOM where feasible | PASS on `cli/yaml-saphyr` (audit and cargo-deny clean); on `mcp-ext/phase0` exception RUSTSEC-2024-0449 | supply_chain_upgrade.txt; sbom_server.json |
| R-HASH | A | hash provenance labelled; tests for whitespace, key order, Unicode, batch, reconstruction | PASS | adapter.rs hash tests |
| R-ADV | C | advisory wording everywhere; no execution; failure never shown as allow | PASS | every_result_carries_the_advisory_notice; README |
| R-CFG | D | operator-selected policy; isolation of status output | PASS | status_exposes_no_policy_content_or_paths; strict schemas |
| R-PKG | F | CLI package, packaged lockfile, install unchanged; independent server build, package, install, resolution | PASS | gate_T4.txt; package_install_T4.3.txt |
| R-NFR-1 | spec 8 | baseline tests 100% passing | PASS | gate_T4.txt (38 tests, 35 baseline) |
| R-NFR-2 | spec 8, D4 | size and dependency gates | PASS | gate_T4.txt |
| R-NFR-3 | spec 8, D4 | CLI benchmark continued; server startup, p50/p95/p99, throughput, memory | PARTLY: server measured; CLI comparison NOT VERIFIED (load) | PERF.md |
| R-NFR-4 | spec 8 | platform and MSRV matrix | PARTLY: Windows + MSRV 1.88 local; Linux/macOS NOT VERIFIED until CI runs | server_tests_T3.txt |
| R-TEST-1 | spec 9 | real stdio subprocess tests | PASS | tests/stdio.rs (15) |
| R-TEST-2 | spec 9, G | Claude Code, Codex CLI, Gemini CLI real tests | PARTLY: Codex PASS; Claude Code, Gemini BLOCKED on login | evidence/clients/CLIENTS.md |
| R-REL-1 | spec 10 | CI preserved; isolated MCP job added | PASS locally; NOT VERIFIED on GitHub | mcp-server.yml, release.yml |
| R-REL-2 | spec 10 | README optional section, CHANGELOG, rollback | PARTLY: nested README + CHANGELOG done, rollback in report; root README section awaits owner approval | RELEASE_READINESS.md |
| R-REL-3 | spec 10 | no publish, tag or push | PASS so far | git log, no remote writes |
| R-D5A | D5-A | dependency-count methodology and correction draft | PASS (draft only, not published) | DEPENDENCY_COUNT.md |
| R-D5B | D5-B | release.yml remediation, separate commit | PASS locally; NOT VERIFIED on GitHub | b2a7391 |
| R-D5C | D5-C | default_action allow coverage | PASS | tests/default_allow.rs, gate_T1.1.txt |
| R-D5D | D5-D | serde_yaml risk recorded, not migrated | PASS | section 4, R-11 |
| R-M8VEN | spec 13 | listing correction only after verified release and owner approval | N/A in P0 (owner action) | |
| R-HARN | spec 11, H | state, ledger, evidence, loop | PASS (ongoing) | this file |

## 4. Risk register (updates PHASE0.md section 6)

| ID | Risk | Status |
|---|---|---|
| R-01 | Workspace conversion changes root contracts | **Closed** by Option E (no workspace) |
| R-02 | Server supply chain (rmcp, tokio; 108 crates compiled with core 0.4.0, counted with `cargo tree --locked -e normal,build --prefix none`, distinct name+version, crate itself excluded, Windows host) | Open: exact pin, lockfile, audit, licenses |
| R-03 | Advisory tools misread as enforcement | Open: wording rule T-19 |
| R-04 | Reason-code drift | Open: tests T-14 |
| R-05 | Resource exhaustion | Open: T-01 to T-05 |
| R-06 | Stdout pollution | Open: T-15 |
| R-07 | Latency budget unmeasurable at 5% on this laptop | Accepted (D4) |
| R-08 | Placeholder release.yml | Open: D5-B |
| R-09 | Real-client behaviour depends on client versions | Open: T3.4 |
| R-10 | "41 crates" claim needed a stated method | Resolved: reproducible as distinct crates across all platforms (33-35 compiled per platform); wording draft in DEPENDENCY_COUNT.md, owner to approve |
| R-11 | serde_yaml 0.9 deprecated; transitive `unsafe-libyaml` unmaintained (RUSTSEC-2024-0449, warning only) | Resolved on `cli/yaml-saphyr` (D6): serde_yaml and unsafe-libyaml removed |
| R-12 | Name confusion: unrelated crate `mcp-guard` ("security gateway") exists on crates.io | Recorded; docs must name this project precisely |
| R-13 | Dependabot may bump `uuid` beyond MSRV 1.88 in the nested lockfile | Open: MSRV CI job for the nested crate |
| R-14 | Nested crate resolves the core's deps independently of the root lockfile | Closed for now: identical versions on 2026-12-09 (T1.5); recheck on every lockfile change |
| R-15 | Core YAML parsing was quadratic in unclosed flow nesting (128 KB: 17 s) | Resolved on `cli/yaml-saphyr` (D6): 63 ms via the CLI, exit 64; adapter limits kept as defence in depth |
| R-16 | rmcp decodes frames sequentially on the current-thread runtime, so the in-flight limit is not reached in practice; busy branch verified by unit test only | Recorded |
| R-17 | Unbounded request/response backlog under pipelining (T-21) | Fixed: BoundedTransport, 32 pending |
| R-18 | Claude Code and Gemini CLI tool calls not exercised: both CLIs lack a valid login on this machine | BLOCKED: owner re-auth (`claude auth login`; Gemini auth method) |
| R-20 | Nested crate tests depended on files outside the crate; README missing | Fixed: fixtures copied into tests/fixtures with a byte-identity test; README added |
| R-21 | mcp-server.yml validated locally (YAML parse, package steps) but never run on GitHub | NOT VERIFIED until pushed by owner |
| R-22 | serde-saphyr is young (first release 2025-09; majors 1.0 Jul, 2.0 Oct, 3.0 Dec 2026) and adds 14 crates; release binary +22% (5,170,688 bytes) | Accepted with D6; pin `=3.0.x` before publishing if churn continues |
| R-23 | Server packaging needs core 0.4.0 on crates.io (packaged lockfile), even with --no-verify | Publish order: core 0.4.0 first, then the server |
| R-24 | Unknown top-level policy keys are silently ignored (a typo like `blocked_tool:` is accepted). Unchanged from 0.3.x, pinned by a test | Open: candidate for a separate fail-closed change, owner decision |
| R-19 | CLI benchmark comparison noisy (shared machine under load) | NOT VERIFIED: rerun on quiet machine |

## 5. Task ledger

| Task | Requirement | Status | Commit |
|---|---|---|---|
| T1.1 default_action allow tests | R-D5C | done | 3fdd24c |
| T1.2/T1.3 workspace + rmcp (Option B) | superseded | reverted | 0388b9b, d41b82d |
| T1.4 Option E layout, harness move, gate v2 | R-PKG, R-COMPAT-3 | done | (this commit) |
| T1.5 nested crate dependency inventory, audit, MSRV, root-vs-nested resolution diff | R-SEC-5, E | done | 6c911fb |
| T2.1 stdio server with limits and fail-closed startup | R-FR-1, R-SEC-2 | done | (T2 commit) |
| T2.2 four tools, reason-code table, hash provenance | R-FR-2..5, R-HASH, R-ADV, R-CFG | done | (T2 commit) |
| T3.1 subprocess protocol and security tests | R-TEST-1, R-SEC-2..3 | done (fuzz pending) | (T2 commit) |
| T3.2 real-client tests | R-TEST-2 | open | |
| T3.3 server and CLI benchmarks | R-NFR-3 | open | |
| T3.4 isolated CI workflow for the nested crate | R-REL-1, R-13 | open | |
| T4.1 release.yml remediation (separate commit) | R-D5B | open | |
| T4.2 dependency-count methodology and correction draft | R-D5A | open | |
| T4.3 server package and install verification | R-PKG | done | (T4.3 commit) |
| T4.4 docs and the release readiness report | R-REL-2, final gate | open | |
