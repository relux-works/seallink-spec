//! SPEC-01 §§1,2,7. Keep lexical, duplicate and semantic errors independent:
//! a later null outranks a bad number, and a duplicate outranks either.
use serde_json::{Map, Value};
use std::collections::HashSet;

pub fn canonical(v: &Value) -> Vec<u8> {
    fn emit(v: &Value, out: &mut Vec<u8>) {
        match v {
            Value::Object(m) => {
                let mut ks: Vec<_> = m.keys().collect();
                ks.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                out.push(b'{');
                for (i, k) in ks.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',')
                    }
                    serde_json::to_writer(&mut *out, k).expect("Vec writer");
                    out.push(b':');
                    emit(&m[k], out);
                }
                out.push(b'}')
            }
            Value::Array(a) => {
                out.push(b'[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(b',')
                    }
                    emit(x, out)
                }
                out.push(b']')
            }
            x => serde_json::to_writer(out, x).expect("Vec writer"),
        }
    }
    let mut o = vec![];
    emit(v, &mut o);
    o
}

struct Scan<'a> {
    s: &'a str,
    i: usize,
    duplicate: bool,
    badnum: bool,
    surrogate: bool,
    null: bool,
    client: bool,
}
impl<'a> Scan<'a> {
    fn peek(&self) -> u8 {
        self.s.as_bytes().get(self.i).copied().unwrap_or(0)
    }
    fn ws(&mut self) {
        while matches!(self.peek(), b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1
        }
    }
    fn string(&mut self) -> Result<(String, Vec<u16>), String> {
        if self.peek() != b'"' {
            return Err("WIRE_JSON".into());
        }
        self.i += 1;
        let mut u = vec![];
        loop {
            let c = self.peek();
            if c < 32 {
                return Err("WIRE_JSON".into());
            }
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.peek();
                    self.i += 1;
                    u.push(match e {
                        b'"' | b'/' | b'\\' => e as u16,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => 10,
                        b'r' => 13,
                        b't' => 9,
                        b'u' => {
                            let b = self
                                .s
                                .as_bytes()
                                .get(self.i..self.i + 4)
                                .ok_or("WIRE_JSON")?;
                            if !b.iter().all(u8::is_ascii_hexdigit) {
                                return Err("WIRE_JSON".into());
                            }
                            let hex = std::str::from_utf8(b).map_err(|_| "WIRE_JSON")?;
                            self.i += 4;
                            u16::from_str_radix(hex, 16).map_err(|_| "WIRE_JSON")?
                        }
                        _ => return Err("WIRE_JSON".into()),
                    })
                }
                32..=127 => u.push(c as u16),
                _ => {
                    self.i -= 1;
                    let c = self.s[self.i..].chars().next().ok_or("WIRE_JSON")?;
                    self.i += c.len_utf8();
                    u.extend_from_slice(c.encode_utf16(&mut [0; 2]));
                }
            }
        }
        let st = String::from_utf16(&u).unwrap_or_else(|_| {
            self.surrogate = true;
            String::from_utf16_lossy(&u)
        });
        Ok((st, u))
    }
    fn value(&mut self, depth: u32) -> Result<Value, String> {
        self.ws();
        let p = self.peek();
        if matches!(p, b'{' | b'[') && depth > if self.client { 64 } else { 16 } {
            return Err("WIRE_SIZE".into());
        }
        match p {
            b'{' => {
                self.i += 1;
                self.ws();
                let mut m = Map::new();
                let mut seen = HashSet::new();
                if self.peek() != b'}' {
                    loop {
                        let (k, u) = self.string()?;
                        if !seen.insert(u) {
                            self.duplicate = true
                        }
                        self.ws();
                        if self.peek() != b':' {
                            return Err("WIRE_JSON".into());
                        }
                        self.i += 1;
                        m.insert(k, self.value(depth + 1)?);
                        self.ws();
                        if self.peek() != b',' {
                            break;
                        }
                        self.i += 1;
                        self.ws();
                    }
                }
                if self.peek() != b'}' {
                    return Err("WIRE_JSON".into());
                }
                self.i += 1;
                Ok(m.into())
            }
            b'[' => {
                self.i += 1;
                self.ws();
                let mut a = vec![];
                if self.peek() != b']' {
                    loop {
                        a.push(self.value(depth + 1)?);
                        self.ws();
                        if self.peek() != b',' {
                            break;
                        }
                        self.i += 1
                    }
                }
                if self.peek() != b']' {
                    return Err("WIRE_JSON".into());
                }
                self.i += 1;
                Ok(a.into())
            }
            b'"' => Ok(self.string()?.0.into()),
            b'n' | b't' | b'f' => {
                let (tok, value) = match p {
                    b'n' => ("null", Value::Null),
                    b't' => ("true", true.into()),
                    _ => ("false", false.into()),
                };
                if !self.s[self.i..].starts_with(tok) {
                    return Err("WIRE_JSON".into());
                }
                self.i += tok.len();
                self.null |= value.is_null();
                Ok(value)
            }
            b'+' | b'-' | b'.' | b'0'..=b'9' => {
                let j = self.i;
                while matches!(self.peek(), b'+' | b'-' | b'.' | b'0'..=b'9' | b'e' | b'E') {
                    self.i += 1
                }
                let s = &self.s[j..self.i];
                if self.client {
                    let n: serde_json::Number = serde_json::from_str(s).map_err(|_| "WIRE_JSON")?;
                    return Ok(n.into());
                }
                if !s.bytes().any(|b| b.is_ascii_digit()) {
                    return Err("WIRE_JSON".into());
                }
                if s.len() <= 16
                    && (s == "0" || !s.starts_with('0'))
                    && s.bytes().all(|c| c.is_ascii_digit())
                {
                    if let Ok(n) = s.parse::<u64>() {
                        if n <= 9_007_199_254_740_991 {
                            return Ok(n.into());
                        }
                    }
                }
                self.badnum = true;
                Ok(0.into())
            }
            _ => Err("WIRE_JSON".into()),
        }
    }
}

fn strings(v: &Value, path: &mut Vec<String>, typ: &str) -> bool {
    let allowed = |s: &str, lf: bool| {
        s.chars()
            .all(|c| (lf && c == '\n') || (c >= ' ' && !('\u{7f}'..='\u{9f}').contains(&c)))
    };
    match v {
        Value::Object(m) => m.iter().all(|(k, x)| {
            path.push(k.clone());
            let ok = allowed(k, false) && strings(x, path, typ);
            path.pop();
            ok
        }),
        Value::Array(a) => {
            path.push("[]".into());
            let ok = a.iter().all(|x| strings(x, path, typ));
            path.pop();
            ok
        }
        Value::String(s) => {
            let field = match typ {
                "seallink-grant/1" => "terms_text",
                "seallink-termination/1" => "reason",
                "seallink-card/1" => "role",
                _ => return allowed(s, false),
            };
            let lf = path.len() == 1 && path[0] == field
                || typ != "seallink-card/1"
                    && path.len() == 2
                    && path[0] == "payload"
                    && path[1] == field;
            allowed(s, lf)
        }
        _ => true,
    }
}

fn scan(bytes: &[u8], client: bool) -> Result<Value, String> {
    if bytes.len() > 1_048_576 {
        return Err("WIRE_SIZE".into());
    }
    let s = std::str::from_utf8(bytes).map_err(|_| "WIRE_JSON")?;
    if !client && (!s.starts_with('{') || !s.ends_with('}')) {
        return Err("WIRE_JSON".into());
    }
    let mut p = Scan {
        s,
        i: 0,
        duplicate: false,
        badnum: false,
        surrogate: false,
        null: false,
        client,
    };
    let v = p.value(1)?;
    if client {
        p.ws()
    }
    if p.i != s.len() || !v.is_object() {
        return Err("WIRE_JSON".into());
    }
    if p.duplicate {
        return Err("WIRE_DUPLICATE".into());
    }
    if client {
        return if p.surrogate {
            Err("WIRE_STRING".into())
        } else {
            Ok(v)
        };
    }
    if p.null {
        return Err("WIRE_VALUE".into());
    }
    if p.badnum {
        return Err("WIRE_NUMBER".into());
    }
    let typ = v
        .pointer("/payload/type")
        .or_else(|| v.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if p.surrogate || !strings(&v, &mut vec![], typ) {
        return Err("WIRE_STRING".into());
    }
    if canonical(&v) != bytes {
        return Err("WIRE_NOT_CANONICAL".into());
    }
    Ok(v)
}
pub fn parse(b: &[u8]) -> Result<Value, String> {
    scan(b, false)
}
pub fn client(b: &[u8]) -> Result<Value, String> {
    scan(b, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    // In a mixed-error object the document-wide precedence does not depend
    // on member order. Surrogate errors are distinct from malformed escapes.
    #[test]
    fn mixed_precedence() {
        for (s, e) in [
            (r#"{"v":01,"n":null}"#, "WIRE_VALUE"),
            (r#"{"n":null,"v":01}"#, "WIRE_VALUE"),
            (r#"{"\u0061":null,"a":2}"#, "WIRE_DUPLICATE"),
            (r#"{"a":"\udc01","b":-1}"#, "WIRE_NUMBER"),
            (r#"{"a":"\udc01"}"#, "WIRE_STRING"),
            (r#"{"a":"\uz001"}"#, "WIRE_JSON"),
        ] {
            assert_eq!(parse(s.as_bytes()).unwrap_err(), e)
        }
        assert_eq!(parse(r#"{"a":"🜅","b":0}"#.as_bytes()).unwrap()["b"], 0);
    }
}
