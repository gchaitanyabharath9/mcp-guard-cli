# Release readiness report: mcp-guard-mcp 0.1.0 (Phases 1-4)

Date 2026-12-09. Workspace `C:\tmp\mcp-guard-cli-ext`, branch `mcp-ext/phase0`, local only.
Protected baseline `d1ac55eb71288e5b4bae6d70952a3bf4acfafc88`. Nothing pushed, published, tagged or
merged. The original local repository was not touched. No global client configuration was changed.

> **Current state (2026-12-10, branch `fix/audit-p2`; supersedes the dated sections below, which
> are kept as the record of each phase).** Core mcp-guard-cli 0.4.0 (serde-saphyr, Rust 1.89), 47 core
> tests; server 63 tests. Post-implementation audit fixes: F-01 (SQL stack overflow), F-02, F-03,
> F-04, F-08, F-11, R-01, R-02, D-01 fixed; R-04 macOS runners added to all three workflows but **no
> workflow has run yet** (needs a push), so Linux and macOS remain unverified. Gate for this branch:
> `gate_p1.sh` (G-P1). Statements below such as "38 tests", "MSRV 1.88", "root manifest unchanged" or
> "decide RUSTSEC" describe the `mcp-ext/phase0` branch only. Open: publish core 0.4.0 before the
> server (R-03), real-client logins for Claude Code and Gemini, a CI run, the 0.3.1 backport decision.

## Verdict
**Not release-ready yet.** The server is complete and verified on Windows. Release needs owner
action on four items: the D5-D advisory decision, client logins for two real-client tests, a CI run
on GitHub (Linux/macOS), and a quiet-machine CLI benchmark. There are no material regressions and no
unresolved security issues of our own.

## Update 2026-12-10: core YAML upgrade (branch `cli/yaml-saphyr`)
The owner chose to migrate the core off serde_yaml (D6). On branch `cli/yaml-saphyr` (from
`mcp-ext/phase0`), mcp-guard-cli becomes 0.4.0 with serde-saphyr 3 and Rust 1.89. This clears the
advisory blocker below: `cargo audit` and `cargo deny` are clean for both crates.

| Check (G-UPG, `evidence/gate_upgrade.txt`) | Result |
|---|---|
| Only intended root files differ; engine (main.rs, sql.rs, pin.rs) and the five baseline test files unchanged | PASS |
| src/lib.rs changes confined to the YAML helper; Cargo.toml changes exactly version, rust-version, YAML dep | PASS |
| fmt, clippy -D warnings; 43 tests pass (35 baseline included); MSRV 1.89 tests | PASS |
| 5 direct deps; sqlparser, sha2, serde_json, serde at baseline versions; serde_yaml and unsafe-libyaml gone | PASS |
| Golden CLI outputs G1-G20 identical (release build and installed binary) | PASS |
| Hostile 128 KB policy: exit 64 in 63 ms (0.3.1: about 17 s) | PASS |
| Root `cargo package --locked` with verification; only the three approved file additions | PASS |
| Server: 55 tests, MSRV 1.89, audit and cargo-deny clean, SBOM regenerated | PASS (`server_tests_upgrade.txt`, `supply_chain_upgrade.txt`) |
| Release binary size | CHANGED by design: 4,224,512 -> 5,170,688 bytes |
| Error wording for invalid policy and pins files (stderr) | CHANGED by design; exit codes unchanged |
| Server packaging | BLOCKED until core 0.4.0 is published (R-23) |
| G-REG v2 on this branch | FAIL as expected, only on the intended differences (`gate_v2_on_upgrade.txt`) |

Still open for release: real-client logins (R-18), GitHub CI on Linux/macOS (R-21), quiet-machine
benchmark (R-19), and now the 0.4.0 benchmark and README table refresh. Publish order: core 0.4.0,
then the server.

Rollback: `git switch mcp-ext/phase0` (0.3.1 state); the upgrade is commit aa6264f plus the server
commit that follows it on `cli/yaml-saphyr`. Nothing is published.

## Gate results (as of 2026-12-09, branch `mcp-ext/phase0`)
| Area | Result | Evidence |
|---|---|---|
| Root Cargo.toml and Cargo.lock byte-identical | PASS | gate_T4.txt |
| Production source, examples, policies, docs, ci.yml, metadata unchanged | PASS | gate_T4.txt |
| Baseline tests: 35 of 35 pass, plus 3 new default_allow tests (38) | PASS | gate_T4.txt |
| 28 capabilities: behaviour covered by unchanged tests + golden cases; C-04 gap closed | PASS | PHASE0.md, tests/default_allow.rs |
| Golden CLI outputs G1-G20 identical (release build and installed binary) | PASS | gate_T4.txt |
| CLI arguments, exit codes, public API | PASS (source unchanged; golden exit codes) | gate_T4.txt |
| 5 direct deps; root dependency tree identical (0.3.1: 36 normal dependencies, root excluded; `cargo tree -e normal`) | PASS | gate_T4.txt |
| Release binary size 4,224,512 bytes (hash recorded, provenance only) | PASS | gate_T4.txt |
| CLI package: no lost files; only approved additions; packaged lockfile and Cargo.toml.orig identical | PASS | gate_T4.txt |
| `cargo install --path .` installs only mcp-guard-cli | PASS | gate_T4.txt |
| MSRV 1.88: root and nested crate | PASS (Windows) | gate, server_tests_T3.txt |
| fmt, clippy -D warnings (root and nested) | PASS | gate, server_tests_T3.txt |
| Server tests: 54 (unit 4, adapter 27, codes 2, fixtures 1, fuzz 5, stdio subprocess 15) | PASS | server_tests_T3.txt |
| Packaged server crate tests run outside the repo | PASS | package_install_T4.3.txt |
| Server `cargo package` verified against crates.io mcp-guard-cli 0.3.1 (source identical ignoring CRLF) | PASS | package_install_T4.3.txt |
| Server install: only mcp-guard-mcp; smoke call; exit 64 without policy | PASS | package_install_T4.3.txt |
| Requirement A, hash provenance | PASS | tests/adapter.rs |
| Requirement B, protocol limits (frame, argument, depth, concurrency, pending backlog, output, EOF, cancel) | PASS | tests/stdio.rs, THREAT_MODEL T-05, T-20, T-21 |
| Requirement C, advisory, never an allow on failure | PASS | tests/adapter.rs, README |
| Requirement D, config isolation, no leakage | PASS | tests/adapter.rs, tests/stdio.rs |
| Requirement E, licences | PASS | supply_chain_T4.txt |
| Requirement E, advisories | **BLOCKED (owner decision)**: RUSTSEC-2024-0449, unsafe-libyaml unmaintained, inherited from the core via serde_yaml, present at baseline; not a vulnerability; not ignored | supply_chain_T4.txt |
| SBOM | PASS (CycloneDX 1.3, 95 components) | sbom_server.json |
| Fuzzing (bounded, deterministic, 3,000 iterations default / 20,000 in CI per target + 2,000 protocol frames) | PASS (not coverage-guided) | fuzz_T3.txt |
| Real client: Codex CLI 0.162.1 | PASS (5 calls end to end) | clients/CLIENTS.md |
| Real client: Claude Code 2.1.319 | **BLOCKED**: handshake and discovery verified; login expired | clients/CLIENTS.md |
| Real client: Gemini CLI 0.21.3 | **BLOCKED**: handshake and discovery verified; no auth configured | clients/CLIENTS.md |
| Server performance and memory | PASS (measured; 9.5 MiB peak at 80,000 pipelined calls) | PERF.md |
| CLI benchmark comparison | **NOT VERIFIED**: machine under load from other services | PERF.md |
| Linux and macOS builds; GitHub workflows | **NOT VERIFIED**: needs a push the owner approves | mcp-server.yml, release.yml |
| release.yml remediation (D5-B) | PASS locally | b2a7391 |
| Dependency count (D5-A) | PASS: "41" reproducible with a stated method; wording draft only | DEPENDENCY_COUNT.md |
| Root README section | NOT APPLICABLE yet: root docs unchanged pending owner approval | — |

## Findings during the work
1. **Memory growth under pipelining (fixed).** rmcp spawns a task per request and queues responses
   without a bound: 80,000 pipelined calls reached a 479.5 MiB peak. `BoundedTransport` caps unanswered
   requests at 32 and holds each permit until the response is written; peak is now 9.5 MiB (T-21).
2. **Quadratic YAML parsing in the core (mitigated in the adapter).** 128 KB of unclosed `[` takes
   17 s in serde_yaml/libyaml. The server caps policy text at 64 KiB and flow depth at 32 (T-20).
   The CLI has the same cost with a hostile policy file; operators are trusted, so it is recorded
   (R-15), not changed.
3. **"41 crates" is reproducible** as distinct crates across all platforms; 33-35 are compiled per
   platform. Draft wording in DEPENDENCY_COUNT.md.
4. The Windows release binary's size is reproducible, its hash is not; hashes are provenance only.

## Commits (on top of the baseline)
8ef63b9 Phase 0 · 3fdd24c default_allow tests and gate · 5ac3d58, 8f179ca Option B (reverted by
d41b82d, 0388b9b) · 36be368 Option E layout · 6c911fb dependency inventory · ef37fa5 server ·
babec50 fuzzing · 9149fba backpressure fix + client and performance evidence · 59b6d1c isolated CI ·
b2a7391 release.yml remediation · f94b3eb dependency count · 94437ff fixtures + README ·
30cfbf7 package and install evidence · (this report's commit)

## Rollback
- Whole extension: delete the `mcp-guard-mcp/` directory and `.github/workflows/mcp-server.yml`. The
  root crate never depended on them (root manifest and lockfile are byte-identical to baseline).
- Single parts: `git revert` the commit concerned. b2a7391 (release.yml) and 3fdd24c (tests) are
  independent of the server and can be kept or reverted on their own.
- Nothing was published, so there is nothing to yank.

## Publish plan (for the owner; none of it has been done)
1. Decide RUSTSEC-2024-0449 under D5-D: accept as a known inherited risk, or plan a YAML parser
   migration in the core first.
2. Re-login Claude Code (`claude auth login`) and set a Gemini auth method; rerun
   `evidence/clients` prompts to finish the real-client matrix.
3. Rerun `examples/bench.rs` on a quiet machine; compare with `bench_baseline_rust.txt`.
4. Push the branch to a private or draft PR; confirm `ci`, `mcp-server` and (manually) `release-check`
   pass on Linux, Windows and macOS runners.
5. Approve or edit the root README section and the "41 crates" wording.
6. Only then: set `publish = true`, check the name (`mcp-guard-mcp` free on crates.io; an unrelated
   `mcp-guard` exists, R-12), `cargo publish --dry-run`, then publish and tag manually.
7. Phases 5 and 6 (and any M8ven listing claim) remain deferred.
