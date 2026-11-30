//! RFC 8785 canonical serializer, as restricted by SPEC-01 §1 (`SL-WIRE-006`).
//!
//! For values that pass the SPEC-01 Step 4 scan (no `null`, only `uint53`
//! numbers, no control characters except LF on the allowlisted paths) the
//! output is exactly the Restricted JCS form: sorted keys (UTF-16 code units),
//! no whitespace, literal UTF-8 with only `\"`, `\\` and `\n` escaped,
//! canonical decimal integers.
//!
//! The serializer is total so that it can also encode arbitrary harness values:
//! `null` is written as `null`, raw number tokens verbatim, and other control
//! characters with the RFC 8785 escapes (`\b \t \f \r`, `\u00xx`).

use crate::value::{Number, Value};

/// Canonical JCS bytes of `v`.
pub fn to_jcs(v: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    write_value(v, &mut out);
    out
}

/// Canonical JCS text of `v`.
pub fn to_jcs_string(v: &Value) -> String {
    // The serializer only ever emits valid UTF-8.
    String::from_utf8(to_jcs(v)).expect("JCS output is UTF-8")
}

/// Append the canonical encoding of `v` to `out`.
pub fn write_value(v: &Value, out: &mut Vec<u8>) {
    // Iterative to stay safe on deep harness values.
    enum Item<'a> {
        Val(&'a Value),
        Raw(&'static [u8]),
        Key(&'a str),
    }
    let mut stack: Vec<Item> = vec![Item::Val(v)];
    while let Some(it) = stack.pop() {
        match it {
            Item::Raw(b) => out.extend_from_slice(b),
            Item::Key(k) => {
                write_string(k, out);
                out.push(b':');
            }
            Item::Val(v) => match v {
                Value::Null => out.extend_from_slice(b"null"),
                Value::Bool(true) => out.extend_from_slice(b"true"),
                Value::Bool(false) => out.extend_from_slice(b"false"),
                Value::Number(Number::UInt(n)) => out.extend_from_slice(n.to_string().as_bytes()),
                Value::Number(Number::Raw(s)) => out.extend_from_slice(s.as_bytes()),
                Value::String(s) => write_string(s, out),
                Value::Array(a) => {
                    out.push(b'[');
                    stack.push(Item::Raw(b"]"));
                    for (i, e) in a.iter().enumerate().rev() {
                        stack.push(Item::Val(e));
                        if i > 0 {
                            stack.push(Item::Raw(b","));
                        }
                    }
                }
                Value::Object(m) => {
                    out.push(b'{');
                    stack.push(Item::Raw(b"}"));
                    let entries: Vec<(&String, &Value)> = m.iter().collect();
                    for (i, (k, e)) in entries.into_iter().enumerate().rev() {
                        stack.push(Item::Val(e));
                        stack.push(Item::Key(k));
                        if i > 0 {
                            stack.push(Item::Raw(b","));
                        }
                    }
                }
            },
        }
    }
}

/// Append the RFC 8785 string encoding of `s` (quotes included).
pub fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            b'\n' => Some(b"\\n"),
            0x08 => Some(b"\\b"),
            0x09 => Some(b"\\t"),
            0x0c => Some(b"\\f"),
            0x0d => Some(b"\\r"),
            0x00..=0x1f => None,
            _ => continue,
        };
        out.extend_from_slice(&bytes[start..i]);
        match esc {
            Some(e) => out.extend_from_slice(e),
            None => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0xf) as usize]);
            }
        }
        start = i + 1;
    }
    out.extend_from_slice(&bytes[start..]);
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Map;

    #[test]
    fn basic() {
        let mut m = Map::new();
        m.insert("b", Value::from("x\ny\"z\\"));
        m.insert("a", Value::Array(vec![Value::from(1u64), Value::Bool(true)]));
        assert_eq!(to_jcs_string(&Value::Object(m)), r#"{"a":[1,true],"b":"x\ny\"z\\"}"#);
        assert_eq!(to_jcs_string(&Value::from("\u{1}\t<>&\u{2028}")), "\"\\u0001\\t<>&\u{2028}\"");
    }
}
