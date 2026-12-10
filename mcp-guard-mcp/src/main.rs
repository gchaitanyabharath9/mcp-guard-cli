#![forbid(unsafe_code)]
//! mcp-guard-mcp: optional MCP stdio server for mcp-guard-cli. Advisory only.
use mcp_guard_mcp::{
    bounded::BoundedTransport, frame_limit::ValueBoundedRead, limits, server::GuardServer,
    ActivePolicy,
};
use rmcp::{transport::async_rw::AsyncRwTransport, ServiceExt};
use std::process::ExitCode;

const USAGE: &str = "usage: mcp-guard-mcp --policy <policy.yaml> [--pins-file <pins.yaml>]\n\
Runs an MCP server on stdin/stdout with four advisory tools: check_tool_call, validate_policy,\n\
inspect_tool_schema, get_guard_status. The policy is chosen here by the operator and cannot be\n\
changed by clients. The server does not execute, block or forward tool calls.\n\
Exit codes: 0 after the client closes the session, 64 usage/config error, 70 server error.";

fn main() -> ExitCode {
    // Panics must not print request data or reach stdout.
    std::panic::set_hook(Box::new(|_| {
        eprintln!("mcp-guard-mcp: internal panic (contained)")
    }));

    let mut args = std::env::args().skip(1);
    let (mut policy_path, mut pins_path) = (None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--policy" => policy_path = args.next(),
            "--pins-file" => pins_path = args.next(),
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                eprintln!("mcp-guard-mcp {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("unknown argument\n{USAGE}");
                return ExitCode::from(64);
            }
        }
    }
    let Some(policy_path) = policy_path else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    // Fail closed: no server unless the operator's policy loads.
    let policy_text = match std::fs::read_to_string(&policy_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("mcp-guard-mcp: cannot read policy: {e}");
            return ExitCode::from(64);
        }
    };
    let pins_text = match pins_path.map(std::fs::read_to_string).transpose() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("mcp-guard-mcp: cannot read pins file: {e}");
            return ExitCode::from(64);
        }
    };
    let active = match ActivePolicy::load(&policy_text, pins_text.as_deref()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("mcp-guard-mcp: {e}");
            return ExitCode::from(64);
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(limits::MAX_INFLIGHT)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("mcp-guard-mcp: runtime: {e}");
            return ExitCode::from(70);
        }
    };
    rt.block_on(async move {
        let stdin = ValueBoundedRead::new(
            tokio::io::stdin(),
            limits::MAX_FRAME_VALUES,
            limits::MAX_FRAME_BYTES,
            limits::MAX_FRAME_DEPTH,
        );
        let transport = AsyncRwTransport::new(stdin, tokio::io::stdout())
            .with_max_line_length(limits::MAX_FRAME_BYTES);
        let transport = BoundedTransport::new(transport, limits::MAX_PENDING_REQUESTS);
        match GuardServer::new(active).serve(transport).await {
            Ok(running) => match running.waiting().await {
                Ok(_) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("mcp-guard-mcp: session ended with an error");
                    ExitCode::from(70)
                }
            },
            Err(_) => {
                eprintln!("mcp-guard-mcp: initialization failed");
                ExitCode::from(70)
            }
        }
    })
}
