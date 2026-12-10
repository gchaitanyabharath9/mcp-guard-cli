//! Integration tests for F-04: pre-parse JSON value limit (`MAX_FRAME_VALUES`).

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-guard-mcp")
}

fn policy_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("policies")
        .join("example.yaml")
}

fn send(stdin: &mut impl Write, msg: &Value) {
    let line = serde_json::to_string(msg).unwrap();
    stdin.write_all(line.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
}

fn read_msg(reader: &mut BufReader<impl std::io::Read>) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "unexpected EOF from server");
    serde_json::from_str(line.trim_end()).unwrap()
}

fn init_session(stdin: &mut impl Write, reader: &mut BufReader<impl std::io::Read>) {
    send(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "f04-test", "version": "0.1"}
            }
        }),
    );
    let resp = read_msg(reader);
    assert_eq!(resp["id"], 1);
    send(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );
}

#[test]
fn oversize_value_frame_is_dropped_and_server_stays_responsive() {
    let mut child = Command::new(bin_path())
        .args(["--policy", policy_path().to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    init_session(&mut stdin, &mut reader);

    // Send a frame with > 65,536 values (70,000 elements).
    let mut big_arr = String::from("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"check_tool_call\",\"arguments\":{\"x\":[");
    for i in 0..70_000 {
        if i > 0 {
            big_arr.push(',');
        }
        big_arr.push('0');
    }
    big_arr.push_str("]}}}\n");
    stdin.write_all(big_arr.as_bytes()).unwrap();
    stdin.flush().unwrap();

    // Server may reply with an error for the rejected frame (id: null), then must answer ping (id: 3).
    send(
        &mut stdin,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
    );
    let mut got_pong = false;
    for _ in 0..2 {
        let msg = read_msg(&mut reader);
        if msg["id"] == 3 {
            assert!(msg.get("result").is_some());
            got_pong = true;
            break;
        }
        assert_eq!(msg["id"], Value::Null);
    }
    assert!(got_pong, "did not receive pong for id 3");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "expected exit 0, got {status}");
}

#[test]
fn legitimate_large_check_tools_list_passes() {
    let mut child = Command::new(bin_path())
        .args(["--policy", policy_path().to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    init_session(&mut stdin, &mut reader);

    // Build a realistic ~214 KiB check_tools_list request (near 256 KiB and well under 65,536 values).
    let mut tools = Vec::new();
    for i in 0..600 {
        tools.push(json!({
            "name": format!("read_record_{i}"),
            "description": "Reads a single database record by primary key with read-only access.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Record identifier"},
                    "table": {"type": "string", "enum": ["users", "orders", "invoices"]},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
                },
                "required": ["id", "table"]
            }
        }));
    }
    let tools_json = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "read_record",
            "arguments": { "schemas": tools }
        }
    }))
    .unwrap();
    assert!(
        tools_json.len() > 80_000 && tools_json.len() < 250_000,
        "unexpected size: {}",
        tools_json.len()
    );

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "check_tool_call",
                "arguments": {
                    "request_text": tools_json
                }
            }
        }),
    );
    let resp = read_msg(&mut reader);
    assert_eq!(resp["id"], 2);
    assert!(
        resp.get("result").is_some(),
        "expected normal result, got: {resp}"
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "expected exit 0, got {status}");
}
