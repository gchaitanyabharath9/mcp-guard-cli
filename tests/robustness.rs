//! Deterministic robustness check: random and mutated inputs must never panic, and anything that is
//! not a well-formed allowed request must be denied (fail closed). Not a substitute for a coverage-guided fuzzer.
use mcp_guard_cli::{evaluate, evaluate_tools_list, Policy};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

const POLICY: &str = "default_action: deny
allowed_tools: [query_db]
blocked_tools: [exec_shell]
sql:
  query_db:
    argument: query
    allowed_relations: [v_customer_orders]
";
const VALID: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"query":"SELECT id FROM v_customer_orders"}}}"#;

#[test]
fn random_bytes_never_panic_and_are_denied() {
    let policy = Policy::from_yaml(POLICY).expect("policy parses");
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..20_000 {
        let len = (rng.next() % 200) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let d = evaluate(&policy, &bytes);
        assert!(!d.allow, "allowed {:?}: {}", bytes, d.reason);
        assert!(!evaluate_tools_list(&policy, &bytes).allow);
    }
}

#[test]
fn mutated_valid_requests_never_panic() {
    let policy = Policy::from_yaml(POLICY).expect("policy parses");
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    for _ in 0..20_000 {
        let mut b = VALID.as_bytes().to_vec();
        for _ in 0..(1 + rng.next() % 4) {
            let i = (rng.next() as usize) % b.len();
            match rng.next() % 3 {
                0 => b[i] = rng.next() as u8,
                1 => {
                    b.remove(i);
                }
                _ => b.insert(i, rng.next() as u8),
            }
            if b.is_empty() {
                b.push(b'{');
            }
        }
        let _ = evaluate(&policy, &b);
        let _ = evaluate_tools_list(&policy, &b);
    }
}

#[test]
fn deeply_nested_json_is_denied_not_a_crash() {
    let policy = Policy::from_yaml(POLICY).expect("policy parses");
    let nested = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(!evaluate(&policy, nested.as_bytes()).allow);
}
