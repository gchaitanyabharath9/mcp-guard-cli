#![forbid(unsafe_code)]
use mcp_guard_cli::{evaluate, evaluate_tools_list, pin, Policy};
use serde_json::Value;
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "usage: mcp-guard-cli --policy <policy.yaml> [--pins-file <pins.yaml>] [--tools-list | --print-pins] [message.json]\n\
Reads one JSON-RPC message (file or stdin), prints a JSON decision.\n\
--pins-file   merge approved fingerprints from a separate file (a pins: block, as printed by --print-pins).
\n--tools-list  the input is a tools/list response; check it against the policy's pins.\n\
--print-pins  the input is a trusted tools/list response; print a pins: block for the allowed tools.\n\
-V, --version print the version and exit.\n\
Exit codes: 0 allow, 2 deny, 64 usage/config error.";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (mut policy_path, mut req_path, mut pins_path) = (None, None, None);
    let (mut list_mode, mut print_pins) = (false, false);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--policy" => policy_path = args.next(),
            "--pins-file" => pins_path = args.next(),
            "--tools-list" => list_mode = true,
            "--print-pins" => print_pins = true,
            "-V" | "--version" => {
                println!("mcp-guard-cli {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ => req_path = Some(a),
        }
    }
    let Some(policy_path) = policy_path else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    let mut policy = match std::fs::read_to_string(&policy_path)
        .map_err(|e| e.to_string())
        .and_then(|s| Policy::from_yaml(&s))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(64);
        }
    };
    if let Some(pp) = pins_path {
        if let Err(e) = std::fs::read_to_string(&pp)
            .map_err(|e| e.to_string())
            .and_then(|s| policy.merge_pins_yaml(&s))
        {
            eprintln!("{e}");
            return ExitCode::from(64);
        }
    }
    let mut raw = Vec::new();
    let read = match req_path {
        Some(p) => std::fs::read(p).map(|b| {
            raw = b;
        }),
        None => std::io::stdin().read_to_end(&mut raw).map(|_| ()),
    };
    if let Err(e) = read {
        eprintln!("{e}");
        return ExitCode::from(64);
    }
    if print_pins {
        let v: Value = match mcp_guard_cli::strict_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("malformed JSON: {e}");
                return ExitCode::from(64);
            }
        };
        let Some(tools) = v.pointer("/result/tools").and_then(Value::as_array) else {
            eprintln!("not a tools/list result");
            return ExitCode::from(64);
        };
        let mut rows: Vec<(String, String)> = tools
            .iter()
            .filter_map(pin::fingerprint)
            .filter(|(n, _)| policy.allowed_tools.contains(n) && !policy.blocked_tools.contains(n))
            .collect();
        rows.sort();
        println!("pins:");
        for (n, h) in rows {
            println!("  {n}: {h}");
        }
        return ExitCode::SUCCESS;
    }
    let d = if list_mode {
        evaluate_tools_list(&policy, &raw)
    } else {
        evaluate(&policy, &raw)
    };
    println!(
        "{}",
        serde_json::to_string(&d).expect("decision serializes")
    );
    if d.allow {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}
