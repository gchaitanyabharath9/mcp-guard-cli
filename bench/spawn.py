"""Spawn-per-request timing and peak RSS: Rust CLI vs Python script (median of N).
usage: python bench/spawn.py [runs]   (repo root, after cargo build --release)
"""
import os, statistics, subprocess, sys, time
import psutil

runs = int(sys.argv[1]) if len(sys.argv) > 1 else 30
here = os.path.dirname(os.path.abspath(__file__))
exe = os.path.join(here, "..", "target", "release", "mcp-guard-cli" + (".exe" if os.name == "nt" else ""))
pol = os.path.join(here, "..", "policies", "example.yaml")
req = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT o.order_id FROM v_customer_orders o WHERE o.total > 10 LIMIT 50"}}}'


def measure(cmd):
    t = time.perf_counter()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p.stdin.write(req); p.stdin.close()
    ps, peak = psutil.Process(p.pid), 0
    while p.poll() is None:
        try: peak = max(peak, ps.memory_info().rss)
        except psutil.Error: break
        time.sleep(0.001)
    return time.perf_counter() - t, peak / 1e6


for name, cmd in [("rust  ", [exe, "--policy", pol]), ("python", [sys.executable, os.path.join(here, "guard_baseline.py"), "--stdin"])]:
    r = sorted(measure(cmd) for _ in range(runs))
    w = sorted(x[0] for x in r)
    print(f"{name} spawn: p50 {statistics.median(w)*1000:7.1f} ms  p95 {w[int(.95*(runs-1))]*1000:7.1f} ms   peak RSS median {statistics.median(x[1] for x in r):6.1f} MB")
