//! Policy and pins YAML parsing (serde-saphyr since 0.4.0): fail-closed behaviour and bounded
//! cost on hostile input. These pin the behaviour so a parser change cannot alter it silently.
use mcp_guard_cli::{DefaultAction, Policy};
use std::time::{Duration, Instant};

fn err(y: &str) -> String {
    Policy::from_yaml(y).expect_err(y)
}

#[test]
fn malformed_policies_are_rejected_with_one_line_errors() {
    for y in [
        "allowed_tools: [a]\nallowed_tools: [b]\n", // duplicate key
        "allowed_tools: [a]\n---\nblocked_tools: [b]\n", // two documents
        "- a\n",                                    // not a mapping
        "~\n",                                      // null document
        "default_action: Deny\n",                   // variants are lower-case
        "default_action: maybe\n",
        "sql:\n\tt: {argument: q, allowed_relations: [v]}\n", // tab indentation
        "allowed_tools: [a\n",                                // unclosed flow sequence
    ] {
        let e = err(y);
        assert!(e.starts_with("invalid policy: "), "{e}");
        assert!(!e.contains('\n'), "error must be one line: {e:?}");
    }
}

#[test]
fn yaml_merge_keys_are_rejected() {
    let y = "base: &b {argument: q, allowed_relations: [v]}\nsql:\n  t:\n    <<: *b\n";
    assert!(err(y).contains("merge"), "{}", err(y));
}

#[test]
fn accepted_shapes_are_unchanged_from_0_3() {
    let p = Policy::from_yaml("").unwrap();
    assert_eq!(p.default_action, DefaultAction::Deny);
    assert!(p.allowed_tools.is_empty());
    let p = Policy::from_yaml("allowed_tools: [123, yes, on, \"東京\"]\n").unwrap();
    for t in ["123", "yes", "on", "東京"] {
        assert!(p.allowed_tools.contains(t), "{t}");
    }
    let p = Policy::from_yaml("x: &a [t]\nallowed_tools: *a\n").unwrap();
    assert!(p.allowed_tools.contains("t"));
    let p = Policy::from_yaml("\u{feff}{allowed_tools: [a], default_action: allow}\n").unwrap();
    assert_eq!(p.default_action, DefaultAction::Allow);
    let p = Policy::from_yaml("pins:\n  t: 0123\n").unwrap();
    assert_eq!(p.pins["t"], "0123", "digit-only pin stays a string");
    // unknown top-level keys are still ignored, as in 0.3 (not tightened here)
    assert!(Policy::from_yaml("blocked_tool: [x]\n").is_ok());
}

#[test]
fn pins_file_rules_are_unchanged() {
    let mut p = Policy::from_yaml("allowed_tools: [t]\n").unwrap();
    assert!(p.merge_pins_yaml("").is_err());
    assert!(p.merge_pins_yaml("pins: {}\nextra: 1\n").is_err());
    assert!(
        p.merge_pins_yaml("pins:\n  t: aa\n  t: bb\n").is_err(),
        "duplicate pin key"
    );
    p.merge_pins_yaml("pins:\n  t: aa\n").unwrap();
    let e = p.merge_pins_yaml("pins: [x\n").unwrap_err();
    assert!(
        e.starts_with("invalid pins file: ") && !e.contains('\n'),
        "{e}"
    );
}

/// Fastest of five runs: the minimum is the least sensitive to load from other processes.
fn best_time(y: &str) -> Duration {
    (0..5)
        .map(|_| {
            let t = Instant::now();
            let _ = Policy::from_yaml(y);
            t.elapsed()
        })
        .min()
        .unwrap()
}

/// Hostile input must be stopped by the named parser limit (a fixed amount of work, independent
/// of machine speed), and must cost no more than twice a legitimate policy at the node budget.
/// A fixed wall-clock bound was flaky on loaded machines (audit F-11): the alias bomb does the same
/// work as a 99,000-item policy, about 200 ms in a debug build.
fn fast(y: &str, stopped_by: &str, reference: Duration) {
    let e = Policy::from_yaml(y).expect_err("hostile input must be rejected");
    assert!(e.contains(stopped_by), "expected {stopped_by:?}, got {e}");
    let hostile = best_time(y);
    assert!(
        hostile <= reference * 2,
        "hostile input took {hostile:?}; a 99,000-item policy took {reference:?}"
    );
}

#[test]
fn hostile_policies_are_rejected_quickly() {
    let max_size_policy = format!("allowed_tools: [{}]\n", vec!["l"; 99_000].join(","));
    assert!(Policy::from_yaml(&max_size_policy).is_ok());
    let reference = best_time(&max_size_policy);
    // serde_yaml 0.9 took about 17 s on the first input
    fast(
        &format!("allowed_tools: {}", "[".repeat(128_000)),
        "recursion limit exceeded",
        reference,
    );
    fast(
        &format!("x: {}{}", "[".repeat(10_000), "]".repeat(10_000)),
        "recursion limit exceeded",
        reference,
    );
    fast(
        &(0..2000)
            .map(|i| format!("{}k{i}:\n", " ".repeat(i)))
            .collect::<String>(),
        "Depth { depth: 33 }",
        reference,
    );
    let mut bomb = String::from("a: &a [l,l,l,l,l,l,l,l,l]\n");
    let mut prev = "a".to_string();
    for n in ["b", "c", "d", "e", "f", "g", "h", "i"] {
        bomb.push_str(&format!(
            "{n}: &{n} [*{p},*{p},*{p},*{p},*{p},*{p},*{p},*{p},*{p}]\n",
            p = prev
        ));
        prev = n.into();
    }
    bomb.push_str(&format!("allowed_tools: *{prev}\n"));
    // 9^9 nodes if fully expanded; the node budget stops it after 100,000
    fast(&bomb, "node count 100001 exceeds", reference);
}
