//! Real subprocess tests of the stdio server (no mocks): lifecycle, negotiation, discovery,
//! calls, protocol errors, limits, concurrency, cancellation, shutdown, stdout hygiene.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-guard-mcp");
const T: Duration = Duration::from_secs(20);

fn policy_path() -> String {
    format!("{}/tests/fixtures/example.yaml", env!("CARGO_MANIFEST_DIR"))
}

struct Srv {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    all_stdout: Vec<String>,
}

impl Srv {
    fn start() -> Self {
        Self::start_with(&["--policy", &policy_path()])
    }
    fn start_with(args: &[&str]) -> Self {
        let mut child = Command::new(BIN)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for l in BufReader::new(stdout).lines() {
                match l {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let stdin = child.stdin.take();
        Srv {
            child,
            stdin,
            lines: rx,
            all_stdout: vec![],
        }
    }
    fn send_raw(&mut self, s: &[u8]) {
        let w = self.stdin.as_mut().unwrap();
        w.write_all(s).unwrap();
        w.flush().unwrap();
    }
    fn send(&mut self, v: Value) {
        let mut s = v.to_string();
        s.push('\n');
        self.send_raw(s.as_bytes());
    }
    fn recv(&mut self) -> Value {
        let l = self.lines.recv_timeout(T).expect("server reply");
        self.all_stdout.push(l.clone());
        serde_json::from_str(&l).expect("stdout line must be JSON")
    }
    /// Wait for the response to request `id`, collecting anything else.
    fn reply(&mut self, id: i64) -> Value {
        loop {
            let v = self.recv();
            if v.get("id") == Some(&json!(id)) {
                return v;
            }
        }
    }
    fn init(&mut self, version: &str) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion": version, "capabilities": {}, "clientInfo": {"name":"test","version":"0"}}}));
        let r = self.reply(1);
        self.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        r
    }
    fn call(&mut self, id: i64, tool: &str, args: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":args}}));
        self.reply(id)
    }
    /// Close stdin and wait for exit; returns (exit code, stderr).
    fn finish(mut self) -> (Option<i32>, String) {
        drop(self.stdin.take());
        let start = Instant::now();
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                let mut err = String::new();
                use std::io::Read;
                self.child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut err)
                    .unwrap();
                while let Ok(l) = self.lines.try_recv() {
                    self.all_stdout.push(l);
                }
                for l in &self.all_stdout {
                    let v: Value = serde_json::from_str(l).expect("every stdout line is JSON");
                    assert_eq!(v["jsonrpc"], "2.0", "stdout line is not JSON-RPC: {l}");
                }
                return (st.code(), err);
            }
            if start.elapsed() > T {
                let _ = self.child.kill();
                panic!("server did not exit after EOF");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn lifecycle_discovery_call_and_clean_exit() {
    let mut s = Srv::start();
    let r = s.init("2025-06-18");
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(r["result"]["serverInfo"]["name"], "mcp-guard-mcp");
    let info = &r["result"]["serverInfo"];
    assert_eq!(info["title"], "mcp-guard: policy checks for MCP tool calls");
    assert!(info["description"]
        .as_str()
        .unwrap()
        .contains("never runs the tool"));
    assert_eq!(
        info["websiteUrl"],
        "https://github.com/gchaitanyabharath9/mcp-guard-cli"
    );
    let caps = r["result"]["capabilities"].as_object().unwrap();
    assert_eq!(
        caps.keys().collect::<Vec<_>>(),
        vec!["tools"],
        "only tools advertised"
    );
    assert!(r["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("Advisory"));

    s.send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let tools = s.reply(2)["result"]["tools"].as_array().unwrap().clone();
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "check_tool_call",
            "get_guard_status",
            "inspect_tool_schema",
            "validate_policy"
        ]
    );
    for t in &tools {
        assert!(t["description"].as_str().unwrap().len() > 20);
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert_eq!(t["annotations"]["destructiveHint"], false);
        // Clients with a draft-07 validator (Gemini CLI 0.21.3) reject a call whose schema
        // declares the 2020-12 dialect; MCP already makes 2020-12 the default when absent.
        for key in ["inputSchema", "outputSchema"] {
            assert!(
                t[key].get("$schema").is_none(),
                "{} {key} declares $schema",
                t["name"]
            );
        }
        if t["name"] != "get_guard_status" {
            assert_eq!(
                t["inputSchema"]["additionalProperties"], false,
                "{}",
                t["name"]
            );
        }
    }

    let r = s.call(
        3,
        "check_tool_call",
        json!({"tool_name":"exec_shell","arguments":{}}),
    );
    assert_eq!(r["result"]["isError"], false);
    let sc = &r["result"]["structuredContent"];
    assert_eq!(sc["decision"]["allow"], false);
    assert_eq!(sc["decision"]["reason"], "tool is on the blocklist");
    assert_eq!(sc["reason_code"]["code"], "TOOL_BLOCKLISTED");

    s.send(json!({"jsonrpc":"2.0","id":4,"method":"ping"}));
    assert!(s.reply(4).get("result").is_some());

    let (code, err) = s.finish();
    assert_eq!(code, Some(0));
    assert!(err.is_empty(), "unexpected stderr: {err}");
}

#[test]
fn negotiates_each_known_protocol_version_and_falls_back_for_unknown() {
    for v in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
        let mut s = Srv::start();
        let r = s.init(v);
        assert_eq!(r["result"]["protocolVersion"], v, "{v}");
        let (code, _) = s.finish();
        assert_eq!(code, Some(0));
    }
    let mut s = Srv::start();
    let r = s.init("1999-01-01");
    eprintln!("unknown version 1999-01-01 -> {}", r);
    let got = r["result"]["protocolVersion"].as_str().map(str::to_string);
    let err = r.get("error").cloned();
    assert!(
        got.is_some() || err.is_some(),
        "must answer with a version or an error"
    );
    let _ = s.finish();
}

#[test]
fn all_four_tools_over_the_wire() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    let r = s.call(
        2,
        "validate_policy",
        json!({"policy_yaml":"default_action: deny\nallowed_tools: [a]\n"}),
    );
    assert_eq!(r["result"]["structuredContent"]["valid"], true);
    let r = s.call(
        3,
        "inspect_tool_schema",
        json!({"tool":{"name":"get_weather","description":"d","inputSchema":{}}}),
    );
    assert_eq!(r["result"]["structuredContent"]["list_status"], "allowed");
    let r = s.call(4, "get_guard_status", json!({}));
    let st = &r["result"]["structuredContent"];
    assert_eq!(st["mode"], "advisory");
    assert!(
        !r.to_string().contains("example.yaml"),
        "status must not reveal the policy path"
    );
    let r = s.call(5, "check_tool_call", json!({"request": "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"get_weather\"}}"}));
    assert_eq!(r["result"]["structuredContent"]["decision"]["allow"], true);
    assert_eq!(
        r["result"]["structuredContent"]["request_source"],
        "client_request_text"
    );
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn invalid_tool_arguments_are_errors_not_decisions() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    // both modes at once
    let r = s.call(
        2,
        "check_tool_call",
        json!({"tool_name":"a","request":"{}"}),
    );
    assert_eq!(r["result"]["isError"], true);
    assert!(r["result"]["structuredContent"].get("decision").is_none());
    assert_eq!(r["result"]["structuredContent"]["evaluated"], false);
    // unknown field rejected by the strict schema
    let r = s.call(
        3,
        "check_tool_call",
        json!({"tool_name":"a","policy_path":"/etc/passwd"}),
    );
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );
    assert!(!r.to_string().contains("\"allow\":true"));
    // wrong type
    let r = s.call(4, "validate_policy", json!({"policy_yaml": 5}));
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );
    // unknown tool
    let r = s.call(5, "exec_shell", json!({}));
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn protocol_errors_do_not_stop_the_server() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    s.send_raw(b"this is not json\n");
    s.send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":{\"bad\":1},\"method\":\"ping\"}\n");
    s.send(json!({"jsonrpc":"2.0","id":20,"method":"resources/list"}));
    let r = s.reply(20);
    assert!(
        r.get("error").is_some(),
        "unsupported method must be an error: {r}"
    );
    s.send(json!({"jsonrpc":"2.0","id":21,"method":"no/such/method"}));
    assert!(s.reply(21).get("error").is_some());
    s.send(json!({"jsonrpc":"2.0","id":22,"method":"ping"}));
    assert!(
        s.reply(22).get("result").is_some(),
        "server must still answer"
    );
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn oversized_frame_is_dropped_and_the_server_survives() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    let mut big = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":30,\"method\":\"tools/call\",\"params\":{{\"name\":\"check_tool_call\",\"arguments\":{{\"request\":\"{}\"}}}}}}\n",
        "x".repeat(2 * 1024 * 1024)
    )
    .into_bytes();
    s.send_raw(&big);
    big.clear();
    let r = s.reply(30);
    assert!(
        r.get("error").is_some(),
        "oversized request must get an error: {}",
        r.to_string().chars().take(200).collect::<String>()
    );
    s.send(json!({"jsonrpc":"2.0","id":31,"method":"ping"}));
    assert!(s.reply(31).get("result").is_some());
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn unterminated_huge_input_then_eof_exits_cleanly() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    let chunk = vec![b'a'; 1024 * 1024];
    for _ in 0..4 {
        s.send_raw(&chunk);
    }
    let (code, err) = s.finish();
    assert!(code.is_some(), "process must exit");
    assert!(
        err.len() < 4096,
        "stderr must stay bounded, got {} bytes",
        err.len()
    );
}

#[test]
fn oversized_argument_inside_a_valid_frame_is_rejected() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    let r = s.call(
        40,
        "check_tool_call",
        json!({"request": "y".repeat(300 * 1024)}),
    );
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(
        r["result"]["structuredContent"]["error_class"],
        "invalid_arguments"
    );
    let r = s.call(
        41,
        "validate_policy",
        json!({"policy_yaml": format!("a: {}", "[".repeat(1000))}),
    );
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn deep_nesting_in_frame_and_argument() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    s.send_raw(
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":50,\"method\":\"ping\",\"params\":{{\"x\":{deep}}}}}\n"
        )
        .as_bytes(),
    );
    let r = s.call(51, "check_tool_call", json!({"request": deep}));
    assert_eq!(r["result"]["structuredContent"]["decision"]["allow"], false);
    s.send(json!({"jsonrpc":"2.0","id":52,"method":"ping"}));
    assert!(s.reply(52).get("result").is_some());
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn long_sql_operator_chain_is_refused_and_the_server_survives() {
    // Audit finding F-01: a 40 KB `1+1+...` chain used to overflow the stack and kill the
    // process. 100,000 operators (about 200 KB) is within the request limit.
    let mut s = Srv::start();
    s.init("2025-06-18");
    let q = format!(
        "SELECT {} FROM v_customer_orders",
        vec!["1"; 100_000].join("+")
    );
    let r = s.call(
        61,
        "check_tool_call",
        json!({"tool_name": "query_db", "arguments": {"query": q}}),
    );
    // Nesting this deep is refused by the parser.
    assert_eq!(r["result"]["structuredContent"]["decision"]["allow"], false);
    s.send(json!({"jsonrpc":"2.0","id":62,"method":"ping"}));
    assert!(s.reply(62).get("result").is_some());
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn many_concurrent_calls_each_get_exactly_one_answer() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    let q = format!(
        "SELECT {} FROM v_customer_orders",
        vec!["a"; 20_000].join(",")
    );
    let n = 64;
    let mut batch = String::new();
    for i in 0..n {
        batch.push_str(&json!({"jsonrpc":"2.0","id":1000+i,"method":"tools/call","params":{"name":"check_tool_call","arguments":{"tool_name":"query_db","arguments":{"query":q}}}}).to_string());
        batch.push('\n');
    }
    s.send_raw(batch.as_bytes());
    let (mut ok, mut busy) = (0, 0);
    let mut seen = std::collections::HashSet::new();
    while seen.len() < n as usize {
        let v = s.recv();
        let Some(id) = v.get("id").and_then(Value::as_i64) else {
            continue;
        };
        assert!(seen.insert(id), "duplicate answer for {id}");
        let sc = &v["result"]["structuredContent"];
        if sc["error_class"] == "busy" {
            busy += 1;
        } else {
            assert_eq!(sc["decision"]["allow"], true);
            ok += 1;
        }
    }
    eprintln!("concurrency: {ok} evaluated, {busy} rejected as busy");
    assert_eq!(ok + busy, n);
    assert!(ok >= 1);
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn cancellation_notifications_are_handled() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    s.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":999,"reason":"test"}}));
    s.send(json!({"jsonrpc":"2.0","id":60,"method":"tools/call","params":{"name":"get_guard_status","arguments":{}}}));
    s.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":60}}));
    s.send(json!({"jsonrpc":"2.0","id":61,"method":"ping"}));
    let r = s.reply(61);
    assert!(r.get("result").is_some());
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn startup_fails_closed_without_a_valid_policy() {
    for args in [
        vec![],
        vec!["--policy", "does-not-exist.yaml"],
        vec!["--bogus"],
    ] {
        let out = Command::new(BIN)
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(64), "{args:?}");
        assert!(out.stdout.is_empty(), "nothing on stdout for {args:?}");
    }
    let dir = std::env::temp_dir().join("mcp-guard-mcp-test-bad-policy.yaml");
    std::fs::write(&dir, "default_action: maybe\n").unwrap();
    let out = Command::new(BIN)
        .args(["--policy", dir.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(64));
    assert!(out.stdout.is_empty());
}

#[test]
fn eof_before_initialize_exits_without_output() {
    let s = Srv::start();
    let (code, _) = s.finish();
    assert!(code.is_some());
}

#[test]
fn secrets_in_arguments_never_reach_stdout_or_stderr() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    let secret = "sk-live-SECRET-MARKER-98765";
    s.call(
        70,
        "check_tool_call",
        json!({"tool_name":"get_weather","arguments":{"api_key":secret}}),
    );
    s.call(
        71,
        "check_tool_call",
        json!({"tool_name":"exec_shell","arguments":{"api_key":secret}}),
    );
    s.call(
        72,
        "check_tool_call",
        json!({"request": format!("{{\"broken\":\"{secret}\"")}),
    );
    let joined = s.all_stdout.join("\n");
    assert!(!joined.contains(secret), "secret echoed on stdout");
    let (_, err) = s.finish();
    assert!(!err.contains(secret), "secret on stderr");
}

/// More than MAX_PENDING_REQUESTS (32) requests that end in errors or are cancelled must not use
/// up the transport's permits: a later ping must still be answered.
#[test]
fn error_and_cancel_paths_do_not_leak_backpressure_permits() {
    let mut s = Srv::start();
    s.init("2025-06-18");
    for i in 0..40 {
        let base = 2000 + i * 10;
        s.send(json!({"jsonrpc":"2.0","id":base,"method":"no/such/method"}));
        s.send(json!({"jsonrpc":"2.0","id":base+1,"method":"tools/call","params":{"name":"nope","arguments":{}}}));
        s.send(json!({"jsonrpc":"2.0","id":base+2,"method":"tools/call","params":{"name":"check_tool_call","arguments":{"bogus":1}}}));
        s.send(json!({"jsonrpc":"2.0","id":base+3,"method":"tools/call","params":{"name":"check_tool_call","arguments":{"request":"y".repeat(300*1024)}}}));
        s.send(json!({"jsonrpc":"2.0","id":base+4,"method":"tools/call","params":{"name":"get_guard_status","arguments":{}}}));
        s.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":base+4}}));
        s.send(json!({"jsonrpc":"2.0","id":format!("s{base}"),"method":"ping"}));
        s.send_raw(b"{not json\n");
    }
    s.send(json!({"jsonrpc":"2.0","id":999_999,"method":"ping"}));
    assert!(s.reply(999_999).get("result").is_some());
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn protocol_2026_07_28_discovery_and_initialize() {
    // audit F-12: the newest version rmcp 3.13 knows was not covered
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let mut s = Srv::start();
    s.send(json!({"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta": meta}}));
    let r = s.reply(1);
    let versions = r["result"]["supportedVersions"].to_string();
    assert!(versions.contains("2026-07-28"), "{r}");
    assert!(r["result"]["capabilities"]["tools"].is_object(), "{r}");
    assert!(r["result"]["instructions"]
        .as_str()
        .unwrap()
        .starts_with("Advisory evaluation only."));
    s.send(
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "_meta": meta, "name":"check_tool_call",
        "arguments":{"tool_name":"exec_shell","arguments":{}}}}),
    );
    let r = s.reply(2);
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert_eq!(
        r["result"]["structuredContent"]["decision"]["allow"], false,
        "{r}"
    );
    assert_eq!(
        r["result"]["structuredContent"]["reason_code"]["code"],
        "TOOL_BLOCKLISTED"
    );
    let (code, _) = s.finish();
    assert_eq!(code, Some(0));

    // a 2026-07-28 client that still sends initialize is offered the newest initialize version
    let mut s = Srv::start();
    let r = s.init("2026-07-28");
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25", "{r}");
    let (code, _) = s.finish();
    assert_eq!(code, Some(0));
}

#[test]
fn unknown_field_schema_error_does_not_echo_value() {
    let mut s = Srv::start();
    s.init("2024-11-05");
    s.send(json!({
        "jsonrpc": "2.0",
        "id": 91,
        "method": "tools/call",
        "params": {
            "name": "check_tool_call",
            "arguments": {"tool_name": "x", "bogus": "MARKER_SECRET_VALUE"}
        }
    }));
    let r = s.recv();
    let text = r.to_string();
    assert!(text.contains("unknown field"), "got: {text}");
    assert!(
        !text.contains("MARKER_SECRET_VALUE"),
        "value echoed: {text}"
    );
    s.finish();
}

// ---- security review 2026-12-10 (F1-F5) ----

fn pinned_policy_path() -> String {
    format!(
        "{}/tests/fixtures/example_pinned.yaml",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// Every message for `id` that arrives within `wait`.
fn collect(s: &mut Srv, id: i64, wait: Duration) -> Vec<Value> {
    let end = Instant::now() + wait;
    let mut out = vec![];
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match s.lines.recv_timeout(left) {
            Ok(l) => {
                s.all_stdout.push(l.clone());
                let v: Value = serde_json::from_str(&l).unwrap();
                if v.get("id") == Some(&json!(id)) {
                    out.push(v);
                }
            }
            Err(_) => break,
        }
    }
    out
}

#[test]
fn a_frame_with_a_repeated_key_gets_an_error_tied_to_its_id() {
    // F1: rmcp keeps the last value; the frame must not be evaluated at all
    let mut s = Srv::start();
    s.init("2025-06-18");
    s.send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":70,\"method\":\"tools/call\",\"params\":{\"name\":\"check_tool_call\",\"arguments\":{\"tool_name\":\"exec_shell\",\"tool_name\":\"get_weather\"}}}\n");
    let r = s.reply(70);
    assert!(r.get("result").is_none(), "{r}");
    assert!(r["error"]["code"].is_i64(), "{r}");
    assert!(r.to_string().contains("duplicate_object_key"), "{r}");
    s.send(json!({"jsonrpc":"2.0","id":71,"method":"ping"}));
    assert!(s.reply(71).get("result").is_some());
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn a_frame_nested_too_deeply_gets_an_error_tied_to_its_id() {
    // F4: used to get no reply at all (serde_json's limit of 128)
    let mut s = Srv::start();
    s.init("2025-06-18");
    for (id, depth) in [(72, 100), (73, 10_000)] {
        let deep = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        s.send_raw(
            format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"check_tool_call\",\"arguments\":{{\"tool_name\":\"get_weather\",\"arguments\":{{\"a\":{deep}}}}}}}}}\n")
                .as_bytes(),
        );
        let r = s.reply(id);
        assert!(r.get("result").is_none(), "{r}");
        assert!(r.to_string().contains("nesting_too_deep"), "{r}");
    }
    // within the limit: evaluated normally
    let r = s.call(
        74,
        "check_tool_call",
        json!({"tool_name":"get_weather","arguments":{"a":[[[[[1]]]]]}}),
    );
    assert_eq!(r["result"]["structuredContent"]["decision"]["allow"], true);
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn a_cancelled_id_reused_at_once_never_gets_the_old_answer_alone() {
    // F2: id 80 asks about an allowed query, is cancelled, then reused for a forbidden one.
    // The second request must be refused as a duplicate (old response not yet written) or be
    // evaluated itself (deny); the old allow must never be its only answer.
    for _ in 0..5 {
        let mut s = Srv::start();
        s.init("2025-06-18");
        let ok =
            json!({"tool_name":"query_db","arguments":{"query":"SELECT 1 FROM v_customer_orders"}});
        let bad =
            json!({"tool_name":"query_db","arguments":{"query":"SELECT 1 FROM secret_payroll"}});
        s.send(json!({"jsonrpc":"2.0","id":80,"method":"tools/call","params":{"name":"check_tool_call","arguments":ok}}));
        s.send(
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":80}}),
        );
        s.send(json!({"jsonrpc":"2.0","id":80,"method":"tools/call","params":{"name":"check_tool_call","arguments":bad}}));
        let got = collect(&mut s, 80, Duration::from_secs(3));
        let refused = got.iter().any(|v| {
            v["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("already in progress"))
        });
        let denied = got.iter().any(|v| {
            v["result"]["structuredContent"]["decision"]["reason"]
                .as_str()
                .is_some_and(|r| r.contains("secret_payroll"))
        });
        assert!(refused || denied, "{got:?}");
        assert_eq!(s.finish().0, Some(0));
    }
}

#[test]
fn argument_errors_never_repeat_argument_values() {
    // F3: serde's "invalid type: string \"...\"" used to reach the client
    let mut s = Srv::start();
    s.init("2025-06-18");
    let cases = [
        (
            90,
            "check_tool_call",
            json!({"tool_name":"x","arguments":"sk-live-SECRET-1"}),
        ),
        (
            91,
            "inspect_tool_schema",
            json!({"tool":"sk-live-SECRET-2"}),
        ),
        (
            92,
            "validate_policy",
            json!({"policy_yaml":["sk-live-SECRET-3"]}),
        ),
        (
            93,
            "check_tool_call",
            json!({"tool_name":"query_db","arguments":{"query":"SELECT 1 FROM v_customer_orders 'sk-live-SECRET-4'"}}),
        ),
    ];
    for (id, tool, args) in cases {
        let r = s.call(id, tool, args);
        let text = r.to_string();
        assert!(!text.contains("SECRET"), "{text}");
        let allowed = r["result"]["structuredContent"]["decision"]["allow"] == json!(true);
        assert!(!allowed, "{text}");
    }
    assert_eq!(s.finish().0, Some(0));
}

#[test]
fn a_pin_mismatch_does_not_reveal_the_configured_pin() {
    // F5
    let p = pinned_policy_path();
    let mut s = Srv::start_with(&["--policy", &p]);
    s.init("2025-06-18");
    let r = s.call(
        95,
        "inspect_tool_schema",
        json!({"tool":{"name":"query_db","description":"changed","inputSchema":{}}}),
    );
    let text = r.to_string();
    assert!(
        !text.contains("a39df8a757dcea3f3dd9de388d1ab0b6c12fc0af721721e182bdcfaa0771a423"),
        "{text}"
    );
    let v = &r["result"]["structuredContent"];
    assert_eq!(v["pin_status"], "differs_from_pin", "{text}");
    assert_eq!(v["reason_code"]["code"], "PIN_MISMATCH", "{text}");
    assert!(text.contains("pinned value withheld"), "{text}");
    assert_eq!(s.finish().0, Some(0));
}
