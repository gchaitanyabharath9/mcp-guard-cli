#!/usr/bin/env bash
# G-REG v2 (ADR-001 Option E): regression gate for the existing CLI against baseline d1ac55e.
# Run from the repository root:  bash mcp-guard-mcp/harness/gate.sh
# Exit 0 only if every check passes. Never edit baseline files to make this pass.
set -u
BASE=d1ac55eb71288e5b4bae6d70952a3bf4acfafc88
EV=mcp-guard-mcp/harness/evidence
OUT=${GATE_OUT:-$EV/gate_last.txt}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}
# Root files allowed to differ from baseline, each with its approval:
#   tests/default_allow.rs          new file, D5-C (test-only)
#   .github/workflows/release.yml   D5-B remediation (separate commit)
#   .github/workflows/mcp-server.yml new isolated CI workflow for the nested crate
ALLOWED_PKG_ADDED="tests/default_allow.rs .github/workflows/mcp-server.yml"
ALLOWED_PKG_CHANGED="*./.cargo_vcs_info.json *./.github/workflows/release.yml *./Cargo.toml"
fail=0
say(){ echo "$*" | tee -a "$OUT"; }
check(){ if [ "$2" = 0 ]; then say "PASS  $1"; else say "FAIL  $1"; fail=1; fi; }
: > "$OUT"
say "G-REG v2 run $(date -u +%Y-%m-%dT%H:%M:%SZ) at $(git rev-parse --short HEAD)$(git diff --quiet HEAD || echo ' +uncommitted')"

# 1. root manifest, lockfile, production source and baseline assets byte-identical
git diff --quiet "$BASE" -- Cargo.toml Cargo.lock; check "root Cargo.toml and Cargo.lock byte-identical to baseline" $?
git diff --quiet "$BASE" -- src examples policies bench docs/img README.md CHANGELOG.md SECURITY.md CONTRIBUTING.md CITATION.cff LICENSE .gitignore .gitattributes .github/workflows/ci.yml .github/dependabot.yml .github/ISSUE_TEMPLATE .github/PULL_REQUEST_TEMPLATE.md
check "production source, examples, policies, bench, docs, CI workflow and metadata unchanged" $?
git diff --quiet "$BASE" -- tests/adversarial.rs tests/batch.rs tests/pinning.rs tests/pins_file.rs tests/robustness.rs
check "the five baseline test files unchanged" $?

# 2. lint, exactly as CI runs it
cargo fmt --check >/dev/null 2>&1; check "cargo fmt --check (root)" $?
cargo clippy --locked --all-targets -- -D warnings >/dev/null 2>&1; check "cargo clippy --locked --all-targets -D warnings (root)" $?

# 3. tests, exactly as CI runs it; every baseline test name must pass
cargo test --locked --all-targets > "$EV/.test_out.txt" 2>&1; tr=$?
grep -E '^test .* \.\.\. ok$' "$EV/.test_out.txt" | sed 's/^test \(.*\) \.\.\. ok$/\1/' | sort > "$EV/.tests_now.txt"
missing=$(comm -23 "$EV/baseline_tests.txt" "$EV/.tests_now.txt" | wc -l)
say "      tests passing: $(wc -l < "$EV/.tests_now.txt") (baseline 35); baseline tests missing or failing: $missing"
[ $tr = 0 ] && [ "$missing" = 0 ]; check "cargo test --locked --all-targets: all baseline tests pass" $?

# 4. dependency graph
d=$(cargo tree --locked -e normal --depth 1 --prefix none 2>/dev/null | grep -vc '^mcp-guard-cli')
say "      direct normal dependencies: $d (baseline 5)"
[ "$d" = 5 ]; check "five direct dependencies" $?
cargo tree --locked -e normal --target all --prefix none 2>/dev/null | sed 's/ (\*)//;s/ (proc-macro)//;s/ (.*mcp-guard-cli.*)//' | grep -v '^mcp-guard-cli' | sort -u > "$EV/.tree_now.txt"
diff "$EV/baseline_tree_core.txt" "$EV/.tree_now.txt" > /dev/null; check "root normal dependency tree identical ($(wc -l < "$EV/.tree_now.txt") crates, all targets)" $?

# 5. release binary: size gate, hash recorded for provenance only
cargo build --locked --release >/dev/null 2>&1
B="$CARGO_TARGET_DIR/release/mcp-guard-cli"; [ -f "$B.exe" ] && B="$B.exe"
sz=$(wc -c < "$B" | tr -d ' ')
say "      release size: $sz bytes (baseline 4224512, Windows x86_64); sha256 $(sha256sum "$B" | cut -c1-16)... (provenance only)"
[ "$sz" = 4224512 ]; check "release binary size identical" $?

# 6. golden CLI outputs
G=$EV/golden
argsfor(){ case $1 in 14|15) echo "--policy policies/example_pinned.yaml --tools-list";; 16) echo "--policy policies/example.yaml --tools-list";; 17) echo "--policy policies/example.yaml --print-pins";; 18) echo "--policy nonexistent.yaml";; 19) echo "";; *) echo "--policy policies/example.yaml";; esac; }
golden(){ local bin=$1; echo "# Golden CLI outputs, baseline d1ac55e (v0.3.1 + CI-only commits), release build, Windows x86_64"; echo "# format: case | args | exit | stdout (stderr for exit 64)"
  for i in $(seq 1 19); do a=$(argsfor $i); o=$("$bin" $a "$G/in$i.json" 2>"$EV/.e.txt"); ec=$?; [ $ec = 64 ] && o="STDERR: $(head -1 "$EV/.e.txt")"; echo "G$i | $a | $ec | $o"; done
  "$bin" --help > /dev/null; echo "G20 | --help | $? | (usage text on stdout)"; }
golden "$B" > "$EV/.golden_now.txt" 2>&1
diff "$G/GOLDEN.txt" "$EV/.golden_now.txt" > /dev/null; check "golden CLI outputs G1-G20 identical (release build)" $?

# 7. installation contract: cargo install from the root installs the CLI only, with identical behaviour
R=$(mktemp -d); cargo install --locked --path . --root "$R" >/dev/null 2>&1; ir=$?
IB="$R/bin/mcp-guard-cli"; [ -f "$IB.exe" ] && IB="$IB.exe"
nb=$(ls "$R/bin" 2>/dev/null | wc -l)
golden "$IB" > "$EV/.golden_install.txt" 2>&1
say "      cargo install --path . installed: $(ls "$R/bin" 2>/dev/null | tr '\n' ' ')"
[ $ir = 0 ] && [ "$nb" = 1 ] && diff -q "$G/GOLDEN.txt" "$EV/.golden_install.txt" >/dev/null; check "cargo install --path . installs only mcp-guard-cli, golden outputs identical" $?
rm -rf "$R"

# 8. published package: files, per-file content, packaged lockfile
rm -f "$CARGO_TARGET_DIR"/package/mcp-guard-cli-*.crate
cargo package --locked --no-verify --allow-dirty >/dev/null 2>&1
crate=$(ls "$CARGO_TARGET_DIR"/package/mcp-guard-cli-0.3.1.crate 2>/dev/null)
X=$(mktemp -d); tar -xzf "$crate" -C "$X"; ( cd "$X/mcp-guard-cli-0.3.1" && find . -type f | sort | xargs sha256sum ) > "$EV/.pkg_hashes_now.txt"
sed 's/^[0-9a-f]* \*\.\///' "$EV/.pkg_hashes_now.txt" | sort > "$EV/.pkg_now.txt"
lost=$(comm -23 "$EV/baseline_package_list.txt" "$EV/.pkg_now.txt" | tr '\n' ' ')
added=$(comm -13 "$EV/baseline_package_list.txt" "$EV/.pkg_now.txt" | tr '\n' ' ')
unexpected_add=""; for f in $added; do case " $ALLOWED_PKG_ADDED " in *" $f "*) ;; *) unexpected_add="$unexpected_add $f";; esac; done
changed=$(join -j 2 <(sort -k2 "$EV/baseline_package_hashes.txt") <(sort -k2 "$EV/.pkg_hashes_now.txt") | awk '$2!=$3{print $1}' | tr '\n' ' ')
unexpected_chg=""; for f in $changed; do case " $ALLOWED_PKG_CHANGED " in *" $f "*) ;; *) unexpected_chg="$unexpected_chg $f";; esac; done
say "      package files: $(wc -l < "$EV/.pkg_now.txt") (baseline 40); added: ${added:-none}; changed: ${changed:-none}; lost: ${lost:-none}"
[ -z "$lost" ] && [ -z "$unexpected_add" ] && [ -z "$unexpected_chg" ] && ! grep -q '^mcp-guard-mcp' "$EV/.pkg_now.txt"
check "core package: no lost files, only approved additions/changes, nested crate excluded" $?
# the normalized Cargo.toml may differ only by Cargo's generated [[test]] entry for tests/default_allow.rs (D5-C)
mdiff=$(diff "$EV/baseline_packaged_Cargo.toml" "$X/mcp-guard-cli-0.3.1/Cargo.toml" | grep '^[<>]' | tr '
' '|')
say "      normalized Cargo.toml diff: ${mdiff:-none}"
[ -z "$mdiff" ] || [ "$mdiff" = '> name = "default_allow"|> path = "tests/default_allow.rs"|> |> [[test]]|' ]
check "packaged Cargo.toml differs only by the generated [[test]] entry for default_allow" $?
cmp -s "$X/mcp-guard-cli-0.3.1/Cargo.toml.orig" <(git show "$BASE":Cargo.toml); check "packaged Cargo.toml.orig byte-identical to baseline" $?
cmp -s "$EV/baseline_packaged_Cargo.lock" "$X/mcp-guard-cli-0.3.1/Cargo.lock"; check "packaged Cargo.lock byte-identical to baseline" $?
rm -rf "$X"

rm -f "$EV/.e.txt"
[ $fail = 0 ] && say "G-REG v2: PASS" || say "G-REG v2: FAIL"
exit $fail
