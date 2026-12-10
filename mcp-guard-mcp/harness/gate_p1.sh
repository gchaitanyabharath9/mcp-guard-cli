#!/usr/bin/env bash
# G-P1: gate for the audit P1 fixes (branch fix/audit-p1), measured against 86211d0, the commit
# where G-UPG passed. G-UPG itself stays unchanged and is expected to FAIL here only because
# src/sql.rs, CITATION.cff and tests/deep_sql.rs now differ from baseline d1ac55e. This gate
# allows only those changes, plus the F-11 fix to the timing check in tests/yaml_parsing.rs (the
# file's other four tests must stay byte-identical), and requires the rest of the G-UPG contract.
# Security review 2026-12-10 (owner-approved "fix above"): F1 (duplicate JSON keys) and F3 (SQL
# text in reasons) change the core. This gate admits exactly those edits: lib.rs and main.rs may
# only swap `serde_json::from_slice` for `strict_json::from_slice` (plus the module line), sql.rs
# may only replace its parse-error line, and src/strict_json.rs + tests/strict_input.rs are new.
# Golden outputs G1-G20 must still be byte-identical.
# Never edit baseline files to make this pass. Run from the repository root:
#   bash mcp-guard-mcp/harness/gate_p1.sh
set -u
BASE=d1ac55eb71288e5b4bae6d70952a3bf4acfafc88
UPG=86211d0
EV=mcp-guard-mcp/harness/evidence
OUT=${GATE_OUT:-$EV/gate_p1_last.txt}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}
VER=0.4.0
fail=0
say(){ echo "$*" | tee -a "$OUT"; }
check(){ if [ "$2" = 0 ]; then say "PASS  $1"; else say "FAIL  $1"; fail=1; fi; }
: > "$OUT"
say "G-P1 run $(date -u +%Y-%m-%dT%H:%M:%SZ) at $(git rev-parse --short HEAD)$(git diff --quiet HEAD || echo ' +uncommitted')"

# 1. only the intended root files differ from the G-UPG commit
ALLOWED="src/sql.rs src/lib.rs src/main.rs src/strict_json.rs tests/strict_input.rs tests/deep_sql.rs CITATION.cff CHANGELOG.md .github/workflows/ci.yml .github/workflows/release.yml .github/workflows/mcp-server.yml tests/yaml_parsing.rs Cargo.toml README.md SECURITY.md"
extra=""; for f in $(git diff --name-only "$UPG" -- . ':!mcp-guard-mcp'; git ls-files --others --exclude-standard -- . ':!mcp-guard-mcp'); do case " $ALLOWED " in *" $f "*) ;; *) extra="$extra $f";; esac; done
say "      unexpected root changes since $UPG: ${extra:-none}"
[ -z "$extra" ]; check "only intended root files differ from $UPG" $?
git diff --quiet "$UPG" -- Cargo.lock src/pin.rs examples policies bench tests/adversarial.rs tests/batch.rs tests/pinning.rs tests/pins_file.rs tests/robustness.rs tests/default_allow.rs
check "lockfile, pin.rs, examples, policies and earlier tests unchanged" $?
# F1: lib.rs/main.rs change only by parsing requests with the duplicate-key-rejecting parser
lm_rm=$(git diff "$UPG" -- src/lib.rs src/main.rs | grep '^-[^-]' | grep -vc 'serde_json::from_slice(')
lm_add=$(git diff "$UPG" -- src/lib.rs src/main.rs | grep '^+[^+]' | grep -v -E 'strict_json::from_slice\(|^\+pub mod strict_json;$' | wc -l)
lm_n=$(git diff "$UPG" -- src/lib.rs src/main.rs | grep -c '^-[^-]')
say "      lib.rs/main.rs: $lm_n lines replaced, other removals $lm_rm, other additions $lm_add"
[ "$lm_rm" = 0 ] && [ "$lm_add" = 0 ] && [ "$lm_n" = 3 ]; check "lib.rs, main.rs: only the switch to strict_json (F1)" $?
# R-02: Cargo.toml may only gain the package include list (comments, include = [...] lines)
mother=$(git diff "$UPG" -- Cargo.toml | grep '^+[^+]' | grep -v -E '^\+(#|include = \[|    "/|\]$)' | grep -vxF '+keywords = ["mcp", "security", "policy", "sql", "llm"]' | wc -l)
mkw=$(git diff "$UPG" -- Cargo.toml | grep '^-[^-]' | grep -vxcF -e '-keywords = ["mcp", "security", "policy", "sql", "rust"]')
[ "$mkw" = 0 ] && [ "$mother" = 0 ]; check "Cargo.toml: only the include list added and keyword rust -> llm (R-02, listing)" $?
# F-11: only the timing check changed; everything before it (four tests) is identical
diff <(git show "$UPG:tests/yaml_parsing.rs" | sed '/^fn fast/,$d') <(sed '/^\/\/\/ Fastest of five runs/,$d' tests/yaml_parsing.rs) >/dev/null
check "tests/yaml_parsing.rs: only the hostile-input timing check changed (F-11)" $?
removed=$(git diff --ignore-cr-at-eol "$UPG" -- src/sql.rs | grep '^-[^-]' | grep -v -E 'Parser::parse_sql\(&PostgreSqlDialect \{\}, sql\)$|map_err\(\|e\| format!\("SQL parse error: \{e\}"\)\)\?;$' | wc -l)
say "      src/sql.rs lines removed other than the parse-error line (F3): $removed"
[ "$removed" = 0 ]; check "src/sql.rs: additions only apart from the F3 parse-error line" $?

# 2. lint and tests (stable and MSRV)
cargo fmt --check >/dev/null 2>&1; check "cargo fmt --check" $?
cargo clippy --locked --all-targets -- -D warnings >/dev/null 2>&1; check "cargo clippy -D warnings" $?
cargo test --locked --all-targets > "$EV/.test_out.txt" 2>&1; tr=$?
grep -E '^test .* \.\.\. ok$' "$EV/.test_out.txt" | sed 's/^test \(.*\) \.\.\. ok$/\1/' | sort > "$EV/.tests_now.txt"
missing=$(comm -23 "$EV/baseline_tests.txt" "$EV/.tests_now.txt" | wc -l)
say "      tests passing: $(wc -l < "$EV/.tests_now.txt") (baseline 35); baseline tests missing or failing: $missing"
[ $tr = 0 ] && [ "$missing" = 0 ]; check "all tests pass, every baseline test included" $?
cargo +1.89 test --locked --all-targets >/dev/null 2>&1; check "MSRV 1.89: cargo test --locked --all-targets" $?
cargo audit > "$EV/.audit.txt" 2>&1; ar=$?
! grep -qE '^(Crate|Warning):' "$EV/.audit.txt" && [ $ar = 0 ]; check "cargo audit: no vulnerabilities and no warnings" $?

# 3. release binary and golden outputs
cargo build --locked --release >/dev/null 2>&1
B="$CARGO_TARGET_DIR/release/mcp-guard-cli"; [ -f "$B.exe" ] && B="$B.exe"
say "      release size: $(wc -c < "$B" | tr -d ' ') bytes (0.4.0 at $UPG: 5170688, Windows x86_64)"
G=$EV/golden
argsfor(){ case $1 in 14|15) echo "--policy policies/example_pinned.yaml --tools-list";; 16) echo "--policy policies/example.yaml --tools-list";; 17) echo "--policy policies/example.yaml --print-pins";; 18) echo "--policy nonexistent.yaml";; 19) echo "";; *) echo "--policy policies/example.yaml";; esac; }
golden(){ local bin=$1; echo "# Golden CLI outputs, baseline d1ac55e (v0.3.1 + CI-only commits), release build, Windows x86_64"; echo "# format: case | args | exit | stdout (stderr for exit 64)"
  for i in $(seq 1 19); do a=$(argsfor $i); o=$("$bin" $a "$G/in$i.json" 2>"$EV/.e.txt"); ec=$?; [ $ec = 64 ] && o="STDERR: $(head -1 "$EV/.e.txt")"; echo "G$i | $a | $ec | $o"; done
  "$bin" --help > /dev/null; echo "G20 | --help | $? | (usage text on stdout)"; }
golden "$B" > "$EV/.golden_now.txt" 2>&1
diff "$G/GOLDEN.txt" "$EV/.golden_now.txt" > /dev/null; check "golden CLI outputs G1-G20 identical" $?

# 4. F-01 through the real CLI: a long operator chain is evaluated (it used to overflow the
#    1 MiB main-thread stack at 20 KB), and SQL over 1 MiB is denied with exit 2
req(){ printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT %s1 FROM v_customer_orders"}}}' "$(head -c "$1" /dev/zero | tr '\0' '#' | sed 's/#/1+/g')"; }
o=$(req 200000 | "$B" --policy policies/example.yaml 2>/dev/null); ec=$?
say "      200,000-operator chain (about 400 KB): exit $ec, ${o:0:60}"
[ $ec = 0 ] && echo "$o" | grep -q '"allow":true'; check "long operator chain evaluated by the CLI (no stack overflow)" $?
o=$(req 600000 | "$B" --policy policies/example.yaml 2>/dev/null); ec=$?
say "      600,000-operator chain (about 1.2 MB): exit $ec, ${o:0:90}"
[ $ec = 2 ] && echo "$o" | grep -q 'SQL argument exceeds 1048576 bytes'; check "SQL over 1 MiB denied with exit 2" $?

# 5. install and package contracts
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
[ -z "$lost" ] && [ "$added" = ".github/workflows/mcp-server.yml src/strict_json.rs tests/deep_sql.rs tests/default_allow.rs tests/strict_input.rs tests/yaml_parsing.rs " ] && ! grep -q '^mcp-guard-mcp' "$EV/.pkg_now.txt"
check "package: no lost files; only the six approved additions; nested crate excluded" $?
check_name="package: a stray untracked file under docs/ is not packaged (R-02)"
mkdir -p docs/.gate_probe && echo probe > docs/.gate_probe/stray.md
cargo package --list --locked --allow-dirty 2>/dev/null | tr '\\' / | grep -q 'gate_probe'; probe=$?
rm -rf docs/.gate_probe
[ "$probe" = 1 ]; check "$check_name" $?
rm -rf "$X"

rm -f "$EV/.e.txt" "$EV/.audit.txt"
[ $fail = 0 ] && say "G-P1: PASS" || say "G-P1: FAIL"
exit $fail
