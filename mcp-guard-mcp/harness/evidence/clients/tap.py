"""Transparent stdio tap: relays bytes between an MCP client and the server, logging both directions."""
import subprocess, sys, threading, time, os
log_path = os.environ.get("TAP_LOG", "C:/tmp/mcp-e2e/tap.log")
srv = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
log = open(log_path, "a", encoding="utf-8")
lock = threading.Lock()
def rec(tag, line):
    with lock:
        log.write(f"{time.strftime('%H:%M:%S')} {tag} {line.decode('utf-8','replace').rstrip()}\n"); log.flush()
def c2s():
    for line in sys.stdin.buffer:
        rec("C->S", line); srv.stdin.write(line); srv.stdin.flush()
    srv.stdin.close()
def s2c():
    for line in srv.stdout:
        rec("S->C", line); sys.stdout.buffer.write(line); sys.stdout.buffer.flush()
def err():
    for line in srv.stderr:
        rec("STDERR", line)
ts = [threading.Thread(target=f, daemon=True) for f in (c2s, s2c, err)]
[t.start() for t in ts]
code = srv.wait(); ts[1].join(2); rec("EXIT", str(code).encode()); sys.exit(code)
