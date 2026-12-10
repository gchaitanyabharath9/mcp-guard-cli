//! Bounded, deterministic mutation fuzzing (fixed seeds, no extra dependencies).
//! Not coverage-guided: it complements, and does not replace, cargo-fuzz/libFuzzer.
//! Budget: FUZZ_ITERS env var (default 3000 per target). Properties checked:
//!  - no panic escapes the adapter; adapter errors never carry a decision;
//!  - `outcome` always equals the core decision; check_tool_call agrees with `evaluate`;
//!  - every input is answered within a time bound; the subprocess stays alive and
//!    every stdout line is JSON-RPC.
use mcp_guard_cli::evaluate;
use mcp_guard_mcp::*;
use serde_json::{json, Map, Value};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn iters() -> usize {
    std::env::var("FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3000)
}

const SEEDS: &[&str] = &[
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT * FROM v_customer_orders WHERE id = 1"}}}"#,
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Oslo"}}}"#,
    r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_shell"}}]"#,
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"WITH x AS (SELECT * FROM v_customer_orders) SELECT * FROM x UNION SELECT * FROM users"}}}"#,
];
const TOKENS: &[&str] = &[
    "{",
    "}",
    "[",
    "]",
    "\"",
    ":",
    ",",
    "\\u0000",
    "\\ud800",
    "SELECT",
    "FROM",
    "pg_sleep(1)",
    ";",
    "--",
    "/*",
    "*/",
    "INTO",
    "FOR UPDATE",
    "exec_shell",
    "query_db",
    "null",
    "1e999",
    "-0",
    "東京",
    "\u{202e}",
];

fn mutate(r: &mut Rng, s: &str) -> Vec<u8> {
    let mut b = s.as_bytes().to_vec();
    for _ in 0..1 + r.below(8) {
        if b.is_empty() {
            b.push(b'{');
        }
        let i = r.below(b.len());
        match r.below(6) {
            0 => b[i] = r.next() as u8,
            1 => {
                b.remove(i);
            }
            2 => {
                let t = TOKENS[r.below(TOKENS.len())].as_bytes();
                b.splice(i..i, t.iter().copied());
            }
            3 => {
                let j = (i + r.below(32)).min(b.len());
                let chunk = b[i..j].to_vec();
                b.splice(j..j, chunk);
            }
            4 => b.truncate(i),
            _ => {
                let j = r.below(b.len());
                b.swap(i, j)
            }
        }
    }
    b
}

fn active() -> ActivePolicy {
    ActivePolicy::load(include_str!("fixtures/example.yaml"), None).unwrap()
}

#[test]
fn fuzz_check_tool_call_request_text() {
    let a = active();
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let start = Instant::now();
    let (mut evaluated, mut adapter_errors) = (0, 0);
    for n in 0..iters() {
        let seed = SEEDS[n % SEEDS.len()];
        let bytes = mutate(&mut r, seed);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let t = Instant::now();
        match check_tool_call(&a, CheckInput::RequestText(text.clone())) {
            Ok(v) => {
                evaluated += 1;
                let core = evaluate(&a.policy, text.as_bytes());
                assert_eq!(v["decision"]["allow"], core.allow, "parity on {text:?}");
                assert_eq!(v["decision"]["reason"], core.reason.as_str());
                assert_eq!(v["outcome"], if core.allow { "allow" } else { "deny" });
            }
            Err(e) => {
                adapter_errors += 1;
                assert!(e.to_value().get("decision").is_none());
            }
        }
        assert!(t.elapsed() < Duration::from_secs(2), "slow input: {text:?}");
    }
    eprintln!(
        "fuzz request_text: {} iters, {evaluated} evaluated, {adapter_errors} adapter errors, {:?}",
        iters(),
        start.elapsed()
    );
}

#[test]
fn fuzz_check_tool_call_reconstructed() {
    let a = active();
    let mut r = Rng(0xD1B5_4A32_D192_ED03);
    for _ in 0..iters() {
        let mut args = Map::new();
        for k in 0..r.below(5) {
            let val = match r.below(4) {
                0 => json!(TOKENS[r.below(TOKENS.len())]),
                1 => json!(r.next()),
                2 => {
                    json!([TOKENS[r.below(TOKENS.len())], null, {"x": TOKENS[r.below(TOKENS.len())]}])
                }
                _ => json!(String::from_utf8_lossy(&mutate(
                    &mut r,
                    "SELECT * FROM v_customer_orders"
                ))),
            };
            args.insert(
                format!("{}{k}", ["query", "city", "q", "\u{0}"][r.below(4)]),
                val,
            );
        }
        let name = [
            "query_db",
            "get_weather",
            "exec_shell",
            "",
            "x\u{202e}",
            "drop_table",
        ][r.below(6)];
        match check_tool_call(
            &a,
            CheckInput::ToolCall {
                name: name.into(),
                arguments: Some(args.clone()),
            },
        ) {
            Ok(v) => {
                let req = canonical_json(
                    &json!({"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":name,"arguments":Value::Object(args)}}),
                );
                let core = evaluate(&a.policy, req.as_bytes());
                assert_eq!(v["decision"]["allow"], core.allow);
                assert_eq!(
                    v["decision"]["request_sha256"],
                    core.request_sha256.as_str()
                );
            }
            Err(e) => assert!(e.to_value().get("decision").is_none()),
        }
    }
}

#[test]
fn fuzz_validate_policy() {
    let mut r = Rng(0x2545_F491_4F6C_DD1D);
    let seeds = [
        include_str!("fixtures/example.yaml"),
        include_str!("fixtures/example_pinned.yaml"),
        "default_action: allow\npins:\n  a: abc\n",
    ];
    let start = Instant::now();
    for n in 0..iters() {
        let y = String::from_utf8_lossy(&mutate(&mut r, seeds[n % seeds.len()])).into_owned();
        let t = Instant::now();
        let res = validate_policy(
            &y,
            if n % 5 == 0 {
                Some("pins:\n  x: 00\n")
            } else {
                None
            },
        );
        if let Ok(v) = res {
            assert_eq!(v["active_policy_changed"], false);
        }
        assert!(t.elapsed() < Duration::from_secs(2), "slow yaml: {y:?}");
    }
    eprintln!(
        "fuzz validate_policy: {} iters in {:?}",
        iters(),
        start.elapsed()
    );
}

#[test]
fn fuzz_inspect_tool_schema() {
    let a = ActivePolicy::load(include_str!("fixtures/example_pinned.yaml"), None).unwrap();
    let mut r = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..iters() {
        let raw = mutate(
            &mut r,
            r#"{"name":"query_db","description":"Run a read-only SQL query","inputSchema":{"type":"object","properties":{"query":{"type":"string"}}}}"#,
        );
        let Ok(Value::Object(tool)) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        match inspect_tool_schema(&a, tool) {
            Ok(v) => assert_eq!(v["fingerprint_sha256"].as_str().unwrap().len(), 64),
            Err(e) => assert!(e.to_value().get("decision").is_none()),
        }
    }
}

/// Protocol boundary: mutated JSON-RPC frames into the real server process.
#[test]
fn fuzz_protocol_frames_against_the_subprocess() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-guard-mcp"))
        .args([
            "--policy",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/example.yaml"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut n = 0usize;
        let mut final_ping = false;
        for l in BufReader::new(stdout).lines() {
            let l = l.unwrap();
            let v: Value =
                serde_json::from_str(&l).unwrap_or_else(|_| panic!("non-JSON stdout: {l}"));
            assert_eq!(v["jsonrpc"], "2.0");
            if v["id"] == 999999 && v.get("result").is_some() {
                final_ping = true;
            }
            n += 1;
        }
        (n, final_ping)
    });
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"f","version":"0"}}});
    writeln!(stdin, "{init}").unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();
    let frames = [
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_tool_call","arguments":{"tool_name":"query_db","arguments":{"query":"SELECT 1 FROM v_customer_orders"}}}}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"validate_policy","arguments":{"policy_yaml":"default_action: deny\n"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"ping"}).to_string(),
    ];
    let mut r = Rng(0xA076_1D64_78BD_642F);
    let n = iters().min(2000);
    for i in 0..n {
        let mut b = mutate(&mut r, &frames[i % frames.len()]);
        b.retain(|c| *c != b'\n');
        b.push(b'\n');
        stdin.write_all(&b).unwrap();
    }
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":999999,"method":"ping"})
    )
    .unwrap();
    drop(stdin);
    let status = child.wait().unwrap();
    let (lines, final_ping) = reader.join().unwrap();
    eprintln!("fuzz protocol: {n} mutated frames, {lines} JSON-RPC lines out, exit {status:?}");
    assert!(status.success(), "server must exit cleanly after EOF");
    assert!(
        final_ping,
        "a valid ping after the fuzzed frames must still be answered"
    );
    assert!(lines >= 2);
}
