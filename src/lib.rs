pub fn check_tool(name: &str) -> bool { !matches!(name, "exec_shell" | "drop_table") }
#[cfg(test)] mod tests { use super::*; #[test] fn t() { assert!(!check_tool("exec_shell")); assert!(check_tool("get_weather")); } }
