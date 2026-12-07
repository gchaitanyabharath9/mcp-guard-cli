#![forbid(unsafe_code)]
use mcp_guard_cli::{evaluate, Policy};
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "usage: mcp-guard-cli --policy <policy.yaml> [request.json]\n\
Reads one JSON-RPC request (file or stdin), prints a JSON decision.\n\
Exit codes: 0 allow, 2 deny, 64 usage/config error.";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (mut policy_path, mut req_path) = (None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--policy" => policy_path = args.next(),
            "-h" | "--help" => { println!("{USAGE}"); return ExitCode::SUCCESS; }
            _ => req_path = Some(a),
        }
    }
    let Some(policy_path) = policy_path else { eprintln!("{USAGE}"); return ExitCode::from(64) };
    let policy = match std::fs::read_to_string(&policy_path).map_err(|e| e.to_string()).and_then(|s| Policy::from_yaml(&s)) {
        Ok(p) => p,
        Err(e) => { eprintln!("{e}"); return ExitCode::from(64) }
    };
    let mut raw = Vec::new();
    let read = match req_path {
        Some(p) => std::fs::read(p).map(|b| { raw = b; }),
        None => std::io::stdin().read_to_end(&mut raw).map(|_| ()),
    };
    if let Err(e) = read { eprintln!("{e}"); return ExitCode::from(64) }
    let d = evaluate(&policy, &raw);
    println!("{}", serde_json::to_string(&d).expect("decision serializes"));
    if d.allow { ExitCode::SUCCESS } else { ExitCode::from(2) }
}
