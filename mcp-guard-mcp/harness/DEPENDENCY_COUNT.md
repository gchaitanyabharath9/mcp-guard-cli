# Dependency count: methodology and correction draft (D5-A)

> **Correction (2026-12-10, audit D-03):** the "compiled" figures below use `-e normal` and leave
> out build-time crates, which are also compiled. With `cargo tree --locked --target <t> -e normal,build`
> (distinct name and version, excluding the crate itself), 0.4.0 compiles 52 crates on Windows, 50 on
> Linux and 49 on macOS arm64 (normal only: 44 / 42 / 41). Read the tables below as normal dependencies.


Claim under review: README.md line 68, "41 transitive dependencies", and "41 crates" in the
published blog posts. Measured 2026-12-09 at the protected baseline (root Cargo.lock unchanged).

| Method (root crate excluded) | Count |
|---|---|
| `Cargo.lock` package entries | 42 crate versions |
| distinct crate names in `Cargo.lock` (syn appears as 1.x and 2.x) | **41** |
| `cargo tree -e normal,build --target all`, distinct names | **41** (the lockfile has no dev-only crates) |
| compiled for x86_64-pc-windows-msvc (`-e normal --target ...`) | 35 |
| compiled for x86_64-unknown-linux-gnu | 33 |
| compiled for aarch64-apple-darwin | 33 |
| direct dependencies | 5 |

Finding: "41" is reproducible, as distinct crates across all platforms. It is not the number compiled
on any one machine (33-35). The earlier note in this harness that 41 was "not reproducible" compared it
with per-platform and version counts; that note is superseded by this file.

Reproduce:
```
cargo tree --locked -e normal,build --target all --prefix none | sed 's/ (.*//' | sort -u \
  | grep -v '^mcp-guard-cli ' | sed 's/ v.*//' | sort -u | wc -l          # 41
cargo tree --locked -e normal --target x86_64-unknown-linux-gnu --prefix none --no-dedupe \
  | sed 's/ v[0-9].*//' | sort -u | grep -vc '^mcp-guard-cli$'            # 33
```

## Correction draft (not published; owner decides)
Suggested README wording (root README is unchanged until the owner approves):
> The crate has `#![forbid(unsafe_code)]`, 5 direct dependencies, and 41 crates in its full
> dependency graph across all platforms (33 to 35 are compiled on any one platform).

Suggested blog wording, wherever "41 crates" appears:
> 5 direct dependencies; 41 crates in the full lockfile graph across all platforms, of which 33 to 35
> are compiled on a given platform.

The MCP server is separate and does not change these numbers: its own graph is recorded in
`evidence/DEPENDENCY_INVENTORY.md` (7 direct; 108 crates compiled with core 0.4.0 on Windows, counted with `cargo tree --locked -e normal,build --prefix none`, distinct name+version, crate itself excluded, Windows host).

## After the 0.4.0 YAML upgrade (branch `cli/yaml-saphyr`, 2026-12-10)
| Method (root excluded) | 0.3.1 | 0.4.0 |
|---|---|---|
| distinct crates, all platforms (normal + build) | 41 | 51 |
| crate versions, all platforms | 42 | 52 |
| compiled for Windows / Linux / macOS | 35 / 33 / 33 | 43 / 41 / 40 |
| direct dependencies | 5 | 5 |

Removed: serde_yaml, unsafe-libyaml, indexmap, hashbrown, equivalent, ryu. Added: serde-saphyr,
granit-parser, annotate-snippets, anstyle, arraydeque, core_detect, encoding_rs, encoding_rs_io,
multiversion_no_op, num-traits, scopeguard, simdutf8, smallvec, unicode-width. The README on that
branch already states the 0.4.0 numbers.
