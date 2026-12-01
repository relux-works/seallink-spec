use serde_json::{Map, Value};
use std::collections::HashSet;

pub fn jcs(value: &Value) -> Vec<u8> {
    fn write(v: &Value, out: &mut Vec<u8>) {
        match v {
            Value::Object(obj) => {
                let mut pairs: Vec<_> = obj.iter().collect();
                pairs.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                out.push(b'{');
                for (i, (k, w)) in pairs.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, k).expect("Vec writer");
                    out.push(b':');
                    write(w, out);
                }
                out.push(b'}');
            }
            Value::Array(arr) => {
                out.push(b'[');
                for (i, w) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write(w, out);
                }
                out.push(b']');
            }
            _ => serde_json::to_writer(out, v).expect("Vec writer"),
        }
    }
    let mut out = Vec::new();
    write(value, &mut out);
    out
}

type R<T> = Result<T, &'static str>;
struct Parser<'a> {
    input: &'a str,
    offset: usize,
    ijson: bool,
    duplicate: bool,
    bad_string: bool,
    bad_number: bool,
    null: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.offset).copied()
    }
    fn take(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.offset += 1;
            true
        } else {
            false
        }
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.offset += 1;
        }
    }
    fn literal(&mut self, word: &str, v: Value) -> R<Value> {
        if self.input[self.offset..].starts_with(word) {
            self.offset += word.len();
            Ok(v)
        } else {
            Err("WIRE_JSON")
        }
    }
    fn string(&mut self) -> R<(String, Vec<u16>)> {
        if !self.take(b'"') {
            return Err("WIRE_JSON");
        }
        let mut units = Vec::new();
        loop {
            let begin = self.offset;
            while let Some(b) = self.peek() {
                if b < 32 || b == b'\\' || b == b'"' {
                    break;
                }
                self.offset += 1;
            }
            units.extend(self.input[begin..self.offset].encode_utf16());
            if self.take(b'"') {
                break;
            }
            if !self.take(b'\\') {
                return Err("WIRE_JSON");
            }
            let byte = self.peek().ok_or("WIRE_JSON")?;
            self.offset += 1;
            let u = match byte {
                b'"' | b'/' | b'\\' => u16::from(byte),
                b'b' => 8,
                b'f' => 12,
                b't' => 9,
                b'r' => 13,
                b'n' => 10,
                b'u' => {
                    let b = self
                        .input
                        .as_bytes()
                        .get(self.offset..self.offset + 4)
                        .ok_or("WIRE_JSON")?;
                    if !b.iter().all(u8::is_ascii_hexdigit) {
                        return Err("WIRE_JSON");
                    }
                    self.offset += 4;
                    u16::from_str_radix(std::str::from_utf8(b).map_err(|_| "WIRE_JSON")?, 16)
                        .map_err(|_| "WIRE_JSON")?
                }
                _ => return Err("WIRE_JSON"),
            };
            units.push(u);
        }
        let s = String::from_utf16(&units).unwrap_or_else(|_| {
            self.bad_string = true;
            String::from_utf16_lossy(&units)
        });
        if self.ijson
            && s.chars()
                .any(|c| (0xfdd0..=0xfdef).contains(&(c as u32)) || (c as u32 & 0xffff) >= 0xfffe)
        {
            self.bad_string = true;
        }
        Ok((s, units))
    }
    fn number(&mut self) -> R<Value> {
        let start = self.offset;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_digit() || b"+-.eE".contains(&b))
        {
            self.offset += 1;
        }
        let token = &self.input[start..self.offset];
        if self.ijson {
            return match serde_json::from_str::<Value>(token) {
                Ok(n) if n.is_number() && n.as_f64().is_some_and(f64::is_finite) => Ok(n),
                _ => Err("WIRE_JSON"),
            };
        }
        let good = token.len() <= 16
            && token.bytes().all(|b| b.is_ascii_digit())
            && (token == "0" || !token.starts_with('0'));
        if good {
            if let Ok(n) = token.parse::<u64>() {
                if n <= 9_007_199_254_740_991 {
                    return Ok(n.into());
                }
            }
        }
        self.bad_number = true;
        Ok(0.into())
    }
    fn value(&mut self, depth: usize) -> R<Value> {
        self.ws();
        match self.peek().ok_or("WIRE_JSON")? {
            b'{' | b'[' if depth > 16 => Err("WIRE_SIZE"),
            b'{' => {
                self.offset += 1;
                let mut m = Map::new();
                let mut keys = HashSet::new();
                self.ws();
                if !self.take(b'}') {
                    loop {
                        self.ws();
                        let (k, units) = self.string()?;
                        if !keys.insert(units) {
                            self.duplicate = true;
                        }
                        self.ws();
                        if !self.take(b':') {
                            return Err("WIRE_JSON");
                        }
                        m.insert(k, self.value(depth + 1)?);
                        self.ws();
                        if self.take(b'}') {
                            break;
                        }
                        if !self.take(b',') {
                            return Err("WIRE_JSON");
                        }
                    }
                }
                Ok(Value::Object(m))
            }
            b'[' => {
                self.offset += 1;
                let mut a = Vec::new();
                self.ws();
                if !self.take(b']') {
                    loop {
                        a.push(self.value(depth + 1)?);
                        self.ws();
                        if self.take(b']') {
                            break;
                        }
                        if !self.take(b',') {
                            return Err("WIRE_JSON");
                        }
                    }
                }
                Ok(Value::Array(a))
            }
            b'"' => Ok(self.string()?.0.into()),
            b'n' => {
                self.null = true;
                self.literal("null", Value::Null)
            }
            b't' => self.literal("true", true.into()),
            b'f' => self.literal("false", false.into()),
            b'-' | b'+' | b'.' | b'0'..=b'9' => self.number(),
            _ => Err("WIRE_JSON"),
        }
    }
}

#[derive(Clone, Copy)]
enum TextPaths {
    Typed,
    None,
    Clause,
}

fn strings_valid(root: &Value, paths: TextPaths) -> bool {
    fn ok(s: &str, lf: bool) -> bool {
        s.chars().all(|c| (c == '\n' && lf) || !c.is_control())
    }
    fn walk(v: &Value, kind: Option<&str>, payload: bool, at_root: bool, lf: bool) -> bool {
        match v {
            Value::String(s) => ok(s, lf),
            Value::Array(a) => a.iter().all(|x| walk(x, None, false, false, false)),
            Value::Object(obj) => obj.iter().all(|(k, x)| {
                let allow = payload
                    && matches!(
                        (kind, k.as_str()),
                        (Some("seallink-grant/1"), "terms_text")
                            | (Some("seallink-termination/1"), "reason")
                            | (Some("seallink-card/1"), "role")
                            | (Some("ClauseObject"), "text")
                    );
                ok(k, false) && walk(x, kind, at_root && k == "payload", false, allow)
            }),
            _ => true,
        }
    }
    let p = root.get("payload");
    let kind = match paths {
        TextPaths::Typed => p.unwrap_or(root)["type"]
            .as_str()
            .filter(|t| *t != "ClauseObject"),
        TextPaths::None => None,
        TextPaths::Clause => Some("ClauseObject"),
    };
    walk(
        root,
        kind,
        p.is_none(),
        matches!(paths, TextPaths::Typed),
        false,
    )
}

fn read(bytes: &[u8], ijson: bool, paths: TextPaths) -> R<Value> {
    let input = std::str::from_utf8(bytes).map_err(|_| "WIRE_JSON")?;
    if !ijson && (bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}')) {
        return Err("WIRE_JSON");
    }
    let mut p = Parser {
        input,
        offset: 0,
        ijson,
        duplicate: false,
        bad_string: false,
        bad_number: false,
        null: false,
    };
    let value = p.value(1)?;
    if ijson {
        p.ws()
    }
    if p.offset != bytes.len() || !value.is_object() {
        return Err("WIRE_JSON");
    }
    if p.duplicate {
        return Err("WIRE_DUPLICATE");
    }
    if !ijson && p.null {
        return Err("WIRE_VALUE");
    }
    if p.bad_number {
        return Err("WIRE_NUMBER");
    }
    if p.bad_string || (!ijson && !strings_valid(&value, paths)) {
        return Err("WIRE_STRING");
    }
    Ok(value)
}

fn canonical(bytes: &[u8], max: usize, paths: TextPaths) -> R<Value> {
    if bytes.len() > max.min(1_048_576) {
        return Err("WIRE_SIZE");
    }
    let value = read(bytes, false, paths)?;
    if jcs(&value) != bytes {
        return Err("WIRE_NOT_CANONICAL");
    }
    Ok(value)
}

pub(super) fn ijson(bytes: &[u8]) -> Option<Value> {
    read(bytes, true, TextPaths::None).ok()
}

pub fn parse(bytes: &[u8], max: usize) -> R<Value> {
    canonical(bytes, max, TextPaths::Typed)
}
pub fn parse_name_value(bytes: &[u8]) -> R<Value> {
    canonical(bytes, 520, TextPaths::None)
}
pub fn parse_clause(bytes: &[u8]) -> R<Value> {
    let clause = canonical(bytes, 1_048_576, TextPaths::Clause)?;
    if !crate::schema::valid_def("contract.schema.json", "ClauseObject", &clause) {
        return Err("WIRE_MEMBER");
    }
    Ok(clause)
}

#[cfg(test)]
mod paths_tests {
    use super::*;
    #[test]
    fn multiline_paths_depend_on_object_context() {
        let raw = br#"{"terms_text":"a\nb","type":"seallink-grant/1"}"#;
        assert!(parse(raw, 520).is_ok());
        assert_eq!(parse_name_value(raw), Err("WIRE_STRING"));
        let clause = br#"{"text":"a\nb"}"#;
        assert!(parse_clause(clause).is_ok());
        assert!(parse(clause, 520).is_err());
    }
}
