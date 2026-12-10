# MCP Guard CLI — MCP-native extension requirements

**Status:** Proposed implementation specification | **Date:** 2026-12-09

## 1. Mission and scope
Extend the existing Rust CLI with an optional MCP server and, in a separately gated phase, an inline enforcement gateway. Preserve every existing supported capability and repository workflow. This document is a mandate for Antigravity/Codex, not a claim that the repository has been inspected or that proposed features already exist. Do not optimize for directory scores at the expense of security. No automatic publication, external account changes, or production deployment.

## 2. Non-negotiable compatibility contract (P0)
- Preserve existing commands, flags, defaults, exit codes, stdout/stderr, JSON schemas, policy semantics, configuration precedence, environment variables, installation paths and supported platforms. Preserve documented behavior and golden outputs; security fixes that necessarily change behavior require explicit approval and release notes.
- Preserve repository history, license, ownership, existing crate/package names, public APIs, CI workflows, release automation, documentation, benchmarks, fixtures and integration contracts. Never force push, reset, clean, overwrite user changes, disable checks or delete existing features.
- Keep the default CLI build independent of MCP runtime dependencies. Prefer an optional sibling crate/binary or a separate package; use feature flags only if dependency isolation is demonstrated. Do not change default workspace build/install behavior without approval. Preserve lockfile reproducibility and review all lockfile changes.
- Do not alter existing policy engine semantics merely to fit MCP. Use an adapter around existing APIs; extract shared code only if necessary and proven equivalent. No mandatory async runtime, network listener, telemetry, cloud account or new configuration for existing CLI users.
- Existing public performance and security claims must remain tied to their original measured release. Do not claim new results without evidence.

## 3. Phase 0 — discovery and baseline freeze
Read AGENTS.md, CLAUDE.md, SKILLS.md and other repository instructions if present; inspect README, CHANGELOG, manifests, lockfile, source, tests, benchmarks, workflows, release scripts and packaging. Record git HEAD, branch, dirty status, toolchain, target, build profiles, feature graph and supported platform matrix. Never overwrite dirty work. Create an isolated branch/worktree only if consistent with repository instructions.
Inventory all commands, policy rules, input formats, error contracts, security guarantees and known limitations. Record baseline test results, binary sizes (bytes, target and strip settings), direct/transitive dependency counts (normal/build/dev separated), benchmark distributions and raw artifacts. Run existing documented checks unchanged. Capture baseline failures rather than hiding them. If baseline cannot be reproduced, mark BLOCKED and do not assert parity.
Create a capability traceability matrix: ID | existing behavior | source/test | baseline evidence | post-change evidence | status. Include every discovered capability, not only examples in this document. Save evidence without secrets. Establish a baseline commit and compare all later phases against it.

## 4. Target architecture
Existing CLI → existing security core; optional MCP server → narrow adapter → same core; optional future proxy → protocol interception → same core → upstream. Prefer the smallest additive layout compatible with actual repository structure. Proposed names guard-mcp and guard-proxy are illustrative only. Existing CLI must never require either. Keep policy evaluation deterministic and separate from transport, session management and presentation. Evaluate Rust MCP SDK rmcp against supported protocol versions, license, MSRV, advisories, dependency footprint and maintenance; pin a reviewed version. Do not invent SDK APIs. Record architecture decision and alternatives.

## 5. Functional requirements — optional MCP server (P0)
Implement a separately invoked stdio server; no listener by default. Support initialization, protocol negotiation, capability advertisement, tools/list, tools/call, ping and lifecycle/error handling as required by the selected protocol revision. Verify exact requirements against the official specification and SDK documentation during implementation. Advertise only implemented capabilities. Protocol stdout must contain only valid protocol messages; diagnostics go to stderr. No resources, prompts, sampling, elicitation or roots unless separately justified and approved.

| ID | Proposed tool | Contract |
|---|---|---|
| MCP-01 | check_tool_call | Evaluate a supplied proposed call using existing policy semantics; never execute it. |
| MCP-02 | validate_policy | Validate supplied policy content using existing parser; no policy writes. |
| MCP-03 | inspect_tool_schema | Inspect supplied tool schema against supported checks; report unsupported checks explicitly. |
| MCP-04 | evaluate_risk | Return policy-derived indicators only; no invented risk score or ML guarantee. |
| MCP-05 | explain_decision | Explain actual matched rules and reason codes; no fabricated rationale. |
| MCP-06 | get_guard_status | Return version, protocol support and enabled capabilities without sensitive configuration. |

Each tool requires strict input/output schemas, bounded sizes, deterministic results where applicable, documented errors, examples and positive/negative tests. Reuse existing capabilities; if a tool needs new semantics, implement it separately with tests and explicit approval for any core behavior change. Do not advertise unimplemented tools. Distinguish policy denial from malformed input and infrastructure errors. Return structured decisions with policy version/digest, reason codes and applicable limitations; never echo secrets. Treat tool annotations as hints, not security controls. No arbitrary file paths, shell execution, dynamic code, network fetches or policy mutation by default. No persistent audit writes by default unless explicitly configured.

## 6. Security requirements
Threat model untrusted clients, malicious tool descriptions, malformed JSON, prompt injection, schema drift, resource exhaustion, confused deputy, credential leakage, policy tampering and bypass. Treat all model/tool text as untrusted data, never instructions. Apply input size, nesting, concurrency, timeout and output limits before expensive processing; test cancellation and shutdown. Use bounded queues and avoid unbounded buffering. Reject ambiguous or unsupported policy inputs in the new adapter without silently allowing calls. Preserve existing CLI behavior. No secret logging; redact tokens, headers, arguments and environment values. Do not load arbitrary remote policies or follow untrusted URLs. Use least privilege; document local stdio trust assumptions. Audit dependencies, licenses, unsafe code and supply-chain changes; produce SBOM for new release artifacts where feasible. No new unsafe code without review. Fuzz parsers and protocol boundaries with bounded resource budgets. Report residual risks, not absolute security guarantees.

## 7. Optional gateway (P1 — separate approval gate)
Do not begin until P0 is accepted. Gateway must intercept actual client-to-upstream calls, evaluate policy before forwarding, and prevent denied or indeterminate calls from reaching upstream. Default deny on evaluation failure in the gateway only. Define explicit policy for unknown methods, notifications, cancellation, discovery, schema changes, session isolation and upstream failures. Prevent direct bypass within the documented deployment boundary; do not claim enforcement over traffic outside it. Bind decisions to exact request, policy version and relevant tool identity/schema digest; prevent check/use mismatch. Never silently retry non-idempotent calls. Preserve protocol correlation and avoid leaking upstream credentials. Test with instrumented upstream proving denied calls are never received. Initially local stdio; remote Streamable HTTP is a separate milestone with authentication, authorization, Origin validation, TLS, session isolation, SSRF controls, rate limits and protocol conformance. No legacy transport unless justified. No public exposure by default.

## 8. Nonfunctional and regression gates
- 100% of previously passing baseline tests must remain passing; no removed or weakened assertions. Existing failures must be documented and not worsened. Golden CLI behavior must match on supported inputs, excluding approved nondeterministic fields.
- Default CLI normal dependency graph must not gain MCP dependencies; compare resolved features and direct/transitive counts. No unexplained binary size increase. Proposed budget: at most 1% increase in comparable release binary size and at most 5% regression in baseline median/p95/p99 latency, subject to reproducibility and owner approval. These are proposed gates, not existing measurements. Investigate noisy measurements with repeated runs; do not pass on inconclusive evidence.
- Measure server startup, per-call latency, throughput, memory and concurrency independently; publish raw samples, hardware, OS, compiler, build flags, payloads, warmup and sample counts. Do not compare in-process CLI checks to network round trips as equivalent workloads. Set server SLOs after baseline measurement and approval.
- Test supported OS/architecture/MSRV matrix; add new targets only when verified. No hidden network access in default CLI or stdio server. Graceful shutdown and bounded memory under adversarial load.

## 9. Test matrix and verification
Run existing checks first and after each change. Use repository-native commands; candidates include cargo fmt --check, cargo clippy with existing lint policy, cargo test --locked, cargo build --release --locked, cargo tree and feature-specific checks. Do not blindly use --all-features if incompatible combinations exist; document the matrix. Test default CLI, optional MCP build, package/install flows and feature isolation. Add unit, integration, golden, property, fuzz, protocol conformance, malformed input, timeout, concurrency, redaction and dependency regression tests. Test real stdio subprocess with initialization, discovery, calls and shutdown; test actual compatible Claude/Codex/Gemini clients where available, record exact versions and evidence; unavailable clients remain NOT VERIFIED. Mock tests supplement but never substitute for end-to-end evidence. Gateway tests must prove denied traffic does not reach upstream and allowed traffic preserves intended semantics. No live credentials or customer data in fixtures.

## 10. Repository and release protection
Preserve current CI jobs and add isolated MCP jobs only as necessary. Do not weaken branch protections, security scanning or release checks. Review diff, generated artifacts, license notices, package metadata, dependency graph and secret scans. Keep existing README installation instructions intact; add an optional MCP section with setup, tool contracts, limitations and uninstall steps. Add examples for verified clients only. Update CHANGELOG and version according to existing release policy; never rewrite historical entries or change tags. Document migration as optional; existing users need no action. Provide rollback by removing optional component or reverting isolated commits, not destructive history changes. Do not publish crates, tags, GitHub releases or push to main without explicit authorization. Maintain existing release artifact names and checksums for historical releases.

## 11. Harness and loop engineering
Use existing harness if present; otherwise create an additive, ignored or appropriately tracked evidence directory consistent with repo conventions. Maintain requirements traceability, baseline manifest, decisions, task ledger, test evidence, risks and handoff state. No secrets or large raw dumps committed. Loop: discover → plan smallest change → implement → run focused checks → run regression gates → inspect diff → record evidence → proceed. Each task has owner, scope, acceptance criteria, dependencies and rollback. Stop on unexplained baseline regression, security boundary failure, dirty-work conflict, incompatible SDK/MSRV, missing credentials or unresolved architecture decision. Do not endlessly retry; after two unsuccessful repair cycles document blocker and request review. Parallel agents must use isolated worktrees and avoid overlapping files; integrate only after review. Never claim success based on generated code alone.

## 12. Milestones and exit criteria
| Phase | Deliverable | Gate |
|---|---|---|
| 0 | Baseline and inventory | Evidence complete; compatibility contract approved |
| 1 | Minimal adapter and optional build | Existing CLI parity and dependency isolation |
| 2 | MCP stdio and initial tools | Protocol, security and end-to-end tests pass |
| 3 | Hardening, benchmarks and docs | All P0 gates pass; residual risks documented |
| 4 | Release candidate | Owner review; no automatic publication |
| 5 | Optional gateway | Separate approval, threat model and enforcement evidence |
| 6 | Optional remote transport | Separate approval and remote security verification |

## 13. External listing and product claims
After verified release, request accurate M8ven classification and reassessment against exact commit/tag. Do not change architecture just to improve score. Do not claim certification, endorsement, read-only operation, fail-closed enforcement or universal prompt-injection prevention beyond demonstrated boundaries. Advisory MCP tools do not enforce client behavior. Keep third-party listing evidence and correspondence separately; never imply independent adoption from automated indexing. Preserve existing project identity and distinguish optional server from commercial mcp-trust-kit integration. No external outreach or badge insertion without owner approval.

## 14. Final acceptance report (mandatory)
Provide baseline vs final capability matrix, test counts and failures, CLI output parity, dependency graph diff, binary sizes, benchmark distributions, protocol/client compatibility, security findings and residual risks, changed files, commit IDs, build/install commands, rollback instructions, and release readiness verdict. Status each requirement PASS / FAIL / BLOCKED / NOT VERIFIED with evidence path. No blanket PASS if any mandatory gate is unverified. P0 release requires all mandatory P0 gates passed and owner approval; P1/P2 are not prerequisites. Report all deviations and decisions made without explicit guidance.

## 15. Execution instruction
Start with Phase 0 only. Produce the repository-specific baseline and implementation plan before changing production code. Once the baseline is accepted, execute P0 incrementally. Preserve all existing app and repository capabilities. If a requirement conflicts with actual repository constraints, stop and propose the smallest compatible alternative with evidence. Do not silently reinterpret requirements or implement speculative features as if they already exist.
