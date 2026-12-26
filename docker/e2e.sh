#!/usr/bin/env bash
# End-to-end checks for the container image. Usage: docker/e2e.sh IMAGE [PLATFORM]
set -euo pipefail
img=$1
plat=${2:-linux/amd64}
run() { docker run --rm -i --platform "$plat" "$@"; }
pass=0
ok() { pass=$((pass + 1)); echo "ok $pass - $1"; }
fail() { echo "FAIL - $1" >&2; exit 1; }

# decide WANT_EXIT DESCRIPTION MESSAGE [POLICY [EXTRA DOCKER ARGS...]]
decide() {
  local want=$1 what=$2 msg=$3 pol=${4:-/policies/example.yaml}; shift 4 2>/dev/null || shift 3
  set +e; out=$(printf '%s' "$msg" | docker run --rm -i --platform "$plat" "$@" "$img" --policy "$pol" 2>&1); got=$?; set -e
  [ "$got" -eq "$want" ] || { echo "$out" >&2; fail "$what: exit $got, want $want"; }
  ok "$what (exit $got)"
}
pinned() { # WANT_EXIT DESCRIPTION FILE
  set +e; out=$(docker run --rm --platform "$plat" "$img" --policy /policies/example_pinned.yaml --tools-list "$3" 2>&1); got=$?; set -e
  [ "$got" -eq "$1" ] || { echo "$out" >&2; fail "$2: exit $got, want $1"; }
  ok "$2 (exit $got)"
}
call() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":%s}}' "$1" "$2"; }

# CLI policy decisions on tools/call messages.
decide 2 "blocked tool denied" "$(call exec_shell '{}')"
decide 0 "allowed tool allowed" "$(call get_weather '{"city":"Oslo"}')"
decide 0 "read-only SQL on an allowed view allowed" "$(call query_db '{"query":"SELECT id FROM v_customer_orders"}')"
decide 2 "write SQL denied" "$(call query_db '{"query":"DELETE FROM v_customer_orders"}')"
decide 2 "SQL on a relation outside the allow list denied" "$(call query_db '{"query":"SELECT * FROM users"}')"
decide 2 "repeated JSON key denied (GHSA-j2qx-v39v-r3q9)" '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","name":"exec_shell","arguments":{}}}'

# Tool pinning against the example tools/list responses.
pinned 0 "approved tools list matches pins" /examples/tools_list_approved.json
pinned 2 "tampered tools list denied" /examples/tools_list_tampered.json

# A user policy mounted read-only from the host.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
printf 'default_action: deny\nallowed_tools: [ping]\n' > "$tmp/p.yaml"; chmod 755 "$tmp"; chmod 644 "$tmp/p.yaml"
decide 0 "mounted policy allows ping" "$(call ping '{}')" /work/p.yaml -v "$tmp:/work:ro"
decide 2 "mounted policy denies other tools" "$(call get_weather '{}')" /work/p.yaml -v "$tmp:/work:ro"

# The MCP stdio server answers initialize, tools/list and an advisory check.
mcp_out=$( {
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_tool_call","arguments":{"tool_name":"exec_shell","arguments":{}}}}'
  sleep 3
} | timeout 60 docker run --rm -i --platform "$plat" --entrypoint /usr/local/bin/mcp-guard-mcp "$img" --policy /policies/example.yaml 2>/dev/null || true)
for t in check_tool_call validate_policy inspect_tool_schema get_guard_status; do
  grep -q "\"$t\"" <<<"$mcp_out" || { echo "$mcp_out" >&2; fail "MCP tools/list lacks $t"; }
done
ok "MCP server lists its 4 tools"
grep '"id":3' <<<"$mcp_out" | grep -Eq '\\?"allow\\?": ?false' || { echo "$mcp_out" >&2; fail "MCP check_tool_call did not report allow false"; }
ok "MCP check_tool_call reports exec_shell as not allowed"

# Image properties.
[ "$(docker image inspect -f '{{.Config.User}}' "$img")" = nonroot ] || fail "image user is not nonroot"; ok "runs as nonroot"
[ "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.licenses"}}' "$img")" = Apache-2.0 ] || fail "license label"; ok "license label Apache-2.0"
cid=$(docker create --platform "$plat" "$img"); docker cp "$cid:/usr/share/doc/mcp-guard-cli" "$tmp/doc" >/dev/null; docker rm "$cid" >/dev/null
grep -q "Apache License" "$tmp/doc/LICENSE" || fail "LICENSE missing"
for f in THIRD_PARTY_LICENSES-mcp-guard-cli.txt THIRD_PARTY_LICENSES-mcp-guard-mcp.txt; do
  grep -q "serde" "$tmp/doc/$f" || fail "$f missing or empty"
done
grep -q "PostgreSQL Global Development Group" "$tmp/doc/THIRD_PARTY_NOTICES-libpg_query.txt" || fail "parser notices missing"
ok "LICENSE and third-party license texts present"
echo "size: $(docker image inspect -f '{{.Size}}' "$img") bytes"
echo "all $pass checks passed on $plat"
