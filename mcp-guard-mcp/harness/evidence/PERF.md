# Performance record (2026-12-09)

Machine: Windows 11, 32 logical CPUs, shared with the owner's own long-running services
(quant-execution-gateway and others were consuming CPU during every run). Results are noisy.

## CLI core (examples/bench.rs, unchanged source)
Baseline (`bench_baseline_rust.txt`) vs candidate (`bench_candidate_rust.txt`, six runs in two sets).
Candidate p50 for "allowed SELECT + join" was 25-34 us against 13.5-14.1 us at baseline, with wide
p95/p99 spread between runs of the same binary. The CLI source, manifest and lockfile are byte-identical
to baseline (G-REG v2), so this is attributed to machine load, but that is not proven:
**comparison NOT VERIFIED.** Rerun on a quiet machine before any performance statement.

## Server (perf_server.txt), python client over pipes, client overhead included
| Measure | Quiet sample, before the backpressure fix | Loaded samples, with the fix |
|---|---|---|
| startup to initialize reply p50 / p95 | 8.4 / 10.6 ms | 19.4-19.9 / 27.6-45.1 ms |
| round trip check_tool_call, sql_allowed p50 / p95 / p99 | 114 / 185 / 255 us | 168-172 / 282-306 / 364-494 us |
| pipelined throughput | 21,596 calls/s | 5,781-24,887 calls/s |
| peak working set, 80,000 pipelined calls | 479.5 MiB (unbounded backlog) | 9.5 MiB |

The memory result is load-independent and is the finding that matters: before `BoundedTransport`
peak memory grew about 6 KB per queued call; after it, it stays under 10 MiB.
