use mcp_guard_cli::{evaluate_tools_list, pin, Policy};
use serde_json::json;

fn tool() -> serde_json::Value {
    json!({"name":"query_db","description":"Run a read-only query","inputSchema":{"type":"object"}})
}
fn list() -> Vec<u8> {
    json!({"jsonrpc":"2.0","id":1,"result":{"tools":[tool()]}})
        .to_string()
        .into_bytes()
}
const BASE: &str = "default_action: deny
allowed_tools: [query_db]
";

#[test]
fn pins_from_a_separate_file_are_enforced() {
    let h = pin::fingerprint(&tool()).unwrap().1;
    let mut p = Policy::from_yaml(BASE).unwrap();
    assert!(
        !evaluate_tools_list(&p, &list()).allow,
        "no pins yet: fail closed"
    );
    p.merge_pins_yaml(&format!(
        "pins:
  query_db: {h}
"
    ))
    .unwrap();
    assert!(evaluate_tools_list(&p, &list()).allow);
}

#[test]
fn a_wrong_pin_in_the_file_denies() {
    let mut p = Policy::from_yaml(BASE).unwrap();
    p.merge_pins_yaml(
        "pins:
  query_db: deadbeef
",
    )
    .unwrap();
    assert!(!evaluate_tools_list(&p, &list()).allow);
}

#[test]
fn conflicting_pin_is_a_config_error() {
    let mut p = Policy::from_yaml(&format!(
        "{BASE}pins:
  query_db: aaaa
"
    ))
    .unwrap();
    assert!(p
        .merge_pins_yaml(
            "pins:
  query_db: bbbb
"
        )
        .is_err());
}

#[test]
fn unknown_keys_and_malformed_files_are_rejected() {
    let mut p = Policy::from_yaml(BASE).unwrap();
    assert!(p
        .merge_pins_yaml(
            "pin:
  query_db: aaaa
"
        )
        .is_err());
    assert!(p.merge_pins_yaml("not: [valid").is_err());
    assert!(p.merge_pins_yaml("").is_err());
}
