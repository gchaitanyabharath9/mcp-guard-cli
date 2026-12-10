#!/usr/bin/env bash
# G-UPG: gate for the 0.4.0 YAML-parser upgrade (branch cli/yaml-saphyr), against baseline d1ac55e.
# G-REG v2 (gate.sh) stays unchanged and is expected to FAIL on this branch for exactly the
# intended differences (manifest, lockfile, src/lib.rs, binary size). This gate allows only those
# and requires everything else to hold. Never edit baseline files to make this pass.
# Run from the repository root:  bash mcp-guard-mcp/harness/gate_upgrade.sh
set -u
BASE=d1ac55eb71288e5b4bae6d70952a3bf4acfafc88
EV=mcp-guard-mcp/harness/evidence
OUT=${GATE_OUT:-$EV/gate_upgrade_last.txt}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}
VER=0.4.0
fail=0
say(){ echo "$*" | tee -a "$OUT"; }
check(){ if [ "$2" = 0 ]; then say "PASS  $1"; else say "FAIL  $1"; fail=1; fi; }
: > "$OUT"
say "G-UPG run $(date -u +%Y-%m-%dT%H:%M:%SZ) at $(git rev-parse --short HEAD)$(git diff --quiet HEAD || echo ' +uncommitted')"

# 1. only intended root files differ from baseline (nested crate checked by its own suite)
ALLOWED="Cargo.toml Cargo.lock src/lib.rs README.md CHANGELOG.md tests/default_allow.rs tests/yaml_parsing.rs .github/workflows/ci.yml .github/workflows/release.yml .github/workflows/mcp-server.yml"
extra=""; for f in $(git diff --name-only "$BASE" -- . ':!mcp-guard-mcp'; git ls-files --others --exclude-standard -- . ':!mcp-guard-mcp'); do case " $ALLOWED " in *" $f "*) ;; *) extra="$extra $f";; esac; done
say "      unexpected root changes: ${extra:-none}"
[ -z "$extra" ]; check "only intended root files differ from baseline" $?
git diff --quiet "$BASE" -- src/main.rs src/sql.rs src/pin.rs examples policies bench docs/img SECURITY.md CONTRIBUTING.md LICENSE
check "engine (main.rs, sql.rs, pin.rs), examples, policies, bench unchanged" $?
git diff --quiet "$BASE" -- tests/adversarial.rs tests/batch.rs tests/pinning.rs tests/pins_file.rs tests/robustness.rs
check "the five baseline test files unchanged" $?
# lib.rs: evaluate/evaluate_tools_list and types untouched; only the YAML parsing helper changed
ld=$(git diff "$BASE" -- src/lib.rs | grep '^[-+][^-+]' | grep -v -E 'parse_yaml|serde_saphyr|budget|max_|flow_nesting_limit|duplicate_keys|merge_keys|with_snippet|^\+\s*\};?$|^\+\s*let (budget|opts)|^\+\s*///|^\+$|^\+\s*fn parse_yaml|^\+\s*\}$|serde_yaml::from_str|from_str_with_options')
say "      lib.rs lines outside the YAML helper: ${ld:-none}"
[ -z "$ld" ]; check "src/lib.rs changes confined to YAML parsing" $?
md=$(git diff "$BASE" -- Cargo.toml | grep '^[-+][^-+]' | tr '\n' '|')
say "      Cargo.toml diff: $md"
[ "$md" = '-version = "0.3.1"|+version = "0.4.0"|-rust-version = "1.88"|+rust-version = "1.89"|-serde_yaml = "0.9"|+serde-saphyr = { version = "3", default-features = false, features = ["deserialize"] }|' ]
check "Cargo.toml: only version, rust-version and the YAML dependency changed" $?

# 2. lint and tests (stable and MSRV)
cargo fmt --check >/dev/null 2>&1; check "cargo fmt --check" $?
cargo clippy --locked --all-targets -- -D warnings >/dev/null 2>&1; check "cargo clippy -D warnings" $?
cargo test --locked --all-targets > "$EV/.test_out.txt" 2>&1; tr=$?
grep -E '^test .* \.\.\. ok$' "$EV/.test_out.txt" | sed 's/^test \(.*\) \.\.\. ok$/\1/' | sort > "$EV/.tests_now.txt"
missing=$(comm -23 "$EV/baseline_tests.txt" "$EV/.tests_now.txt" | wc -l)
say "      tests passing: $(wc -l < "$EV/.tests_now.txt") (baseline 35); baseline tests missing or failing: $missing"
[ $tr = 0 ] && [ "$missing" = 0 ]; check "all tests pass, every baseline test included" $?
cargo +1.89 test --locked --all-targets >/dev/null 2>&1; check "MSRV 1.89: cargo test --locked --all-targets" $?

# 3. dependencies: five direct; core security crates at baseline versions; YAML crates swapped
d=$(cargo tree --locked -e normal --depth 1 --prefix none 2>/dev/null | grep -vc '^mcp-guard-cli')
[ "$d" = 5 ]; check "five direct dependencies" $?
cargo tree --locked -e normal --target all --prefix none 2>/dev/null | sed 's/ (\*)//;s/ (proc-macro)//;s/ (.*mcp-guard-cli.*)//' | grep -v '^mcp-guard-cli' | sort -u > "$EV/.tree_now.txt"
same=0; for c in sqlparser sha2 serde_json serde; do a=$(grep "^$c v" "$EV/baseline_tree_core.txt"); b=$(grep "^$c v" "$EV/.tree_now.txt"); [ "$a" = "$b" ] || same=1; done
check "sqlparser, sha2, serde_json, serde at baseline versions" $same
say "      removed: $(comm -23 "$EV/baseline_tree_core.txt" "$EV/.tree_now.txt" | tr '\n' ' ')"
say "      added:   $(comm -13 "$EV/baseline_tree_core.txt" "$EV/.tree_now.txt" | tr '\n' ' ')"
! grep -qE '^(serde_yaml|unsafe-libyaml) ' "$EV/.tree_now.txt"; check "serde_yaml and unsafe-libyaml removed" $?
cargo audit > "$EV/.audit.txt" 2>&1; ar=$?
! grep -qE '^(Crate|Warning):' "$EV/.audit.txt" && [ $ar = 0 ]; check "cargo audit: no vulnerabilities and no warnings" $?

# 4. release binary (size changes by design: recorded, not gated)
cargo build --locked --release >/dev/null 2>&1
B="$CARGO_TARGET_DIR/release/mcp-guard-cli"; [ -f "$B.exe" ] && B="$B.exe"
say "      release size: $(wc -c < "$B" | tr -d ' ') bytes (0.3.1 baseline 4224512, Windows x86_64)"

# 5. golden CLI outputs identical
G=$EV/golden
argsfor(){ case $1 in 14|15) echo "--policy policies/example_pinned.yaml --tools-list";; 16) echo "--policy policies/example.yaml --tools-list";; 17) echo "--policy policies/example.yaml --print-pins";; 18) echo "--policy nonexistent.yaml";; 19) echo "";; *) echo "--policy policies/example.yaml";; esac; }
golden(){ local bin=$1; echo "# Golden CLI outputs, baseline d1ac55e (v0.3.1 + CI-only commits), release build, Windows x86_64"; echo "# format: case | args | exit | stdout (stderr for exit 64)"
  for i in $(seq 1 19); do a=$(argsfor $i); o=$("$bin" $a "$G/in$i.json" 2>"$EV/.e.txt"); ec=$?; [ $ec = 64 ] && o="STDERR: $(head -1 "$EV/.e.txt")"; echo "G$i | $a | $ec | $o"; done
  "$bin" --help > /dev/null; echo "G20 | --help | $? | (usage text on stdout)"; }
golden "$B" > "$EV/.golden_now.txt" 2>&1
diff "$G/GOLDEN.txt" "$EV/.golden_now.txt" > /dev/null; check "golden CLI outputs G1-G20 identical" $?

# 6. hostile policy through the real CLI: rejected fast with exit 64
H=$(mktemp); printf 'allowed_tools: %s' "$(head -c 128000 /dev/zero | tr '\0' '[')" > "$H"
t0=$(date +%s%N); echo '{}' | "$B" --policy "$H" >/dev/null 2>&1; ec=$?; t1=$(date +%s%N); ms=$(( (t1-t0)/1000000 ))
say "      128 KB unclosed flow sequence: exit $ec in $ms ms (0.3.1: about 17 s)"
[ $ec = 64 ] && [ $ms -lt 1000 ]; check "hostile policy rejected with exit 64 in under 1 s" $?
rm -f "$H"

# 7. install and package contracts
R=$(mktemp -d); cargo install --locked --path . --root "$R" >/dev/null 2>&1; ir=$?
IB="$R/bin/mcp-guard-cli"; [ -f "$IB.exe" ] && IB="$IB.exe"; nb=$(ls "$R/bin" 2>/dev/null | wc -l)
golden "$IB" > "$EV/.golden_install.txt" 2>&1
[ $ir = 0 ] && [ "$nb" = 1 ] && diff -q "$G/GOLDEN.txt" "$EV/.golden_install.txt" >/dev/null; check "cargo install --path . installs only mcp-guard-cli, golden identical" $?
rm -rf "$R"
rm -f "$CARGO_TARGET_DIR"/package/mcp-guard-cli-*.crate
cargo package --locked --allow-dirty >/dev/null 2>&1; pr=$?
check "cargo package --locked (with verification build)" $pr
X=$(mktemp -d); tar -xzf "$CARGO_TARGET_DIR/package/mcp-guard-cli-$VER.crate" -C "$X" 2>/dev/null
( cd "$X/mcp-guard-cli-$VER" 2>/dev/null && find . -type f | sed 's|^\./||' | sort ) > "$EV/.pkg_now.txt"
lost=$(comm -23 "$EV/baseline_package_list.txt" "$EV/.pkg_now.txt" | tr '\n' ' ')
added=$(comm -13 "$EV/baseline_package_list.txt" "$EV/.pkg_now.txt" | tr '\n' ' ')
say "      package files: $(wc -l < "$EV/.pkg_now.txt") (baseline 40); added: ${added:-none}; lost: ${lost:-none}"
[ -z "$lost" ] && [ "$added" = ".github/workflows/mcp-server.yml tests/default_allow.rs tests/yaml_parsing.rs " ] && ! grep -q '^mcp-guard-mcp' "$EV/.pkg_now.txt"
check "package: no lost files; only the three approved additions; nested crate excluded" $?
rm -rf "$X"

rm -f "$EV/.e.txt" "$EV/.audit.txt"
[ $fail = 0 ] && say "G-UPG: PASS" || say "G-UPG: FAIL"
exit $fail
