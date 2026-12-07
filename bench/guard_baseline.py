"""Python baseline for mcp-guard-cli: same policy, same three requests, sqlglot for SQL.

Comparable semantics (tool allow/deny, single statement, SELECT only, relation allowlist,
no SELECT INTO, no locking clauses, SHA-256 of request bytes). Not byte-identical.
usage: python bench/guard_baseline.py            # in-process latency
       python bench/guard_baseline.py --stdin    # one request from stdin (for spawn timing)
"""
import hashlib, json, statistics, sys, time

import sqlglot
from sqlglot import exp

POLICY = {
    "allowed_tools": {"get_weather", "query_db"},
    "blocked_tools": {"exec_shell", "drop_table"},
    "sql": {"query_db": {"argument": "query", "allowed": {"v_customer_orders"}}},
}


def evaluate(raw: bytes):
    digest = hashlib.sha256(raw).hexdigest()
    try:
        req = json.loads(raw)
        params = req["params"]
        name = params["name"]
    except Exception:
        return False, "malformed", digest
    if name in POLICY["blocked_tools"] or name not in POLICY["allowed_tools"]:
        return False, "tool not allowed", digest
    rule = POLICY["sql"].get(name)
    if rule:
        sql = (params.get("arguments") or {}).get(rule["argument"])
        if not isinstance(sql, str):
            return False, "missing sql", digest
        try:
            stmts = sqlglot.parse(sql, read="postgres")
        except Exception:
            return False, "parse error", digest
        if len(stmts) != 1 or stmts[0] is None:
            return False, "need exactly one statement", digest
        tree = stmts[0]
        if not isinstance(tree, (exp.Select, exp.Union, exp.Subquery)):
            return False, "not a query", digest
        if tree.find(exp.Into) or tree.find(exp.Lock):
            return False, "side effect", digest
        ctes = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}
        for t in tree.find_all(exp.Table):
            if t.name.lower() not in ctes and t.name.lower() not in rule["allowed"]:
                return False, f"relation not allowed: {t.name}", digest
    return True, "ok", digest


CASES = [
    ("tool allowlist only", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Oslo"}}}'),
    ("allowed SELECT + join", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT o.order_id, o.total FROM v_customer_orders o WHERE o.total > 10 AND o.region = \'EU\' ORDER BY o.total DESC LIMIT 50"}}}'),
    ("blocked SQL (subquery escape)", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT * FROM v_customer_orders WHERE order_id IN (SELECT id FROM secret_users)"}}}'),
]

if __name__ == "__main__":
    if "--stdin" in sys.argv:
        ok, why, d = evaluate(sys.stdin.buffer.read())
        print(json.dumps({"allow": ok, "reason": why, "request_sha256": d}))
        sys.exit(0 if ok else 2)
    assert evaluate(CASES[0][1])[0] and evaluate(CASES[1][1])[0] and not evaluate(CASES[2][1])[0]
    print("| case | n | p50 us | p95 us | p99 us |\n|---|---|---|---|---|")
    for name, req in CASES:
        for _ in range(200):
            evaluate(req)
        n, t = 5000, []
        for _ in range(n):
            s = time.perf_counter_ns(); evaluate(req); t.append(time.perf_counter_ns() - s)
        t.sort()
        p = lambda q: t[int((n - 1) * q)] / 1000
        print(f"| {name} | {n} | {p(.5):.1f} | {p(.95):.1f} | {p(.99):.1f} |")
