//! JSON parsing that rejects duplicate object keys.
//!
//! `serde_json` keeps the last value of a repeated key. A request such as
//! `{"name":"exec_shell","name":"get_weather"}` would then be checked as `get_weather`, while a
//! downstream parser that keeps the first value would run `exec_shell`. Requests are therefore
//! parsed with this module, and any repeated key, at any depth, is an error (fail closed).
//! Other errors, and the nesting limit, are exactly those of `serde_json::from_slice`.

use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

/// Text of the error for a repeated key. The key itself is not included, so a key that carries
/// a secret is not echoed back.
pub const DUPLICATE_KEY: &str = "duplicate object key";

/// Parse `raw` as JSON, rejecting duplicate object keys at any depth.
pub fn from_slice(raw: &[u8]) -> Result<Value, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(raw);
    let v = StrictSeed.deserialize(&mut de)?;
    de.end()?;
    Ok(v)
}

/// True when `e` was caused by a repeated key rather than a syntax or nesting error.
pub fn is_duplicate_key(e: &serde_json::Error) -> bool {
    e.to_string().starts_with(DUPLICATE_KEY)
}

struct StrictSeed;

impl<'de> DeserializeSeed<'de> for StrictSeed {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        StrictSeed.deserialize(d)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(DUPLICATE_KEY));
            }
            let Strict(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_keys_are_rejected_at_any_depth_without_echoing_the_key() {
        for raw in [
            r#"{"a":1,"a":2}"#,
            r#"{"x":{"secret-key":1,"secret-key":1}}"#,
            r#"[{"k":[{"b":0,"b":0}]}]"#,
        ] {
            let e = from_slice(raw.as_bytes()).unwrap_err();
            assert!(is_duplicate_key(&e), "{raw}: {e}");
            assert!(!e.to_string().contains("secret"), "{e}");
        }
    }

    #[test]
    fn same_values_and_errors_as_serde_json_otherwise() {
        for raw in [
            r#"{"a":1,"b":[true,null,-2,3.5,"s"],"c":{"a":1}}"#,
            r#"{"jsonrpc":"2.0","id":18446744073709551615,"method":"x"}"#,
        ] {
            let ours = from_slice(raw.as_bytes()).unwrap();
            let theirs: Value = serde_json::from_slice(raw.as_bytes()).unwrap();
            assert_eq!(ours, theirs);
        }
        let deep = "[".repeat(200) + &"]".repeat(200);
        for raw in ["{", "{\"a\":1} x", "[1,]", "nul", deep.as_str()] {
            let ours = from_slice(raw.as_bytes()).unwrap_err().to_string();
            let theirs = serde_json::from_slice::<Value>(raw.as_bytes())
                .unwrap_err()
                .to_string();
            assert_eq!(ours, theirs, "{raw:.20}");
        }
    }
}
