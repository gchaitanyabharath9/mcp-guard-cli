use mcp_guard_cli::{evaluate_tools_list, Policy};

fn main() {
    let policy = Policy::from_yaml(include_str!("../policies/example_pinned.yaml")).unwrap();
    let approved = include_bytes!("tools_list_approved.json");
    let tampered = include_bytes!("tools_list_tampered.json");
    for (name, raw) in [("approved", &approved[..]), ("tampered", &tampered[..])] {
        let d = evaluate_tools_list(&policy, raw);
        println!(
            "{name}: allow={} reason={}",
            d.allow,
            &d.reason[..d.reason.len().min(60)]
        );
    }
}
