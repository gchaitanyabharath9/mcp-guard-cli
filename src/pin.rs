//! Tool pinning: a fingerprint of what a server *told the model* about a tool.
//!
//! The fingerprint is the SHA-256 of a canonical JSON rendering (object keys sorted,
//! no insignificant whitespace) of `{name, description, inputSchema}`. Any change to the
//! description or schema after approval changes the fingerprint.

use serde_json::Value;
use sha2::{Digest, Sha256};

fn canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("string serializes"));
                out.push(':');
                canonical(&m[*k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).expect("scalar serializes")),
    }
}

/// Fingerprint one entry of a `tools/list` result. Returns `(name, sha256_hex)`,
/// or `None` if the entry has no string `name`.
pub fn fingerprint(tool: &Value) -> Option<(String, String)> {
    let name = tool.get("name")?.as_str()?;
    let mut s = String::new();
    let mut m = serde_json::Map::new();
    m.insert("name".into(), Value::String(name.to_string()));
    m.insert(
        "description".into(),
        tool.get("description").cloned().unwrap_or(Value::Null),
    );
    m.insert(
        "inputSchema".into(),
        tool.get("inputSchema").cloned().unwrap_or(Value::Null),
    );
    canonical(&Value::Object(m), &mut s);
    Some((
        name.to_string(),
        format!("{:x}", Sha256::digest(s.as_bytes())),
    ))
}
