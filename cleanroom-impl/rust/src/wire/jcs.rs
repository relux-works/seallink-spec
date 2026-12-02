use serde_json::{Map, Value};

// Strings use serde_json's UTF-8 literal escaping. Object order is UTF-16, including nested maps.
pub fn jcs(value: &Value) -> Vec<u8> {
    fn write(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Object(m) => {
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                out.push(b'{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, k).unwrap();
                    out.push(b':');
                    write(&m[k], out);
                }
                out.push(b'}');
            }
            Value::Array(a) => {
                out.push(b'[');
                for (i, elem) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write(elem, out);
                }
                out.push(b']');
            }
            _ => serde_json::to_writer(out, value).unwrap(),
        }
    }
    let mut out = Vec::new();
    write(value, &mut out);
    out
}

type ParseResult<T> = Result<T, &'static str>;
const JSON: &str = "WIRE_JSON";

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    duplicate: bool,
    null: bool,
    number: bool,
    surrogate: bool,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn literal(&mut self, token: &[u8]) -> ParseResult<()> {
        if !self.bytes[self.pos..].starts_with(token) {
            return Err(JSON);
        }
        self.pos += token.len();
        Ok(())
    }
    fn string_units(&mut self) -> ParseResult<Vec<u16>> {
        if !self.eat(b'"') {
            return Err(JSON);
        }
        let mut units = Vec::new();
        loop {
            let start = self.pos;
            while self
                .peek()
                .is_some_and(|b| b >= 0x20 && b != b'"' && b != b'\\')
            {
                self.pos += 1;
            }
            units.extend(
                std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| JSON)?
                    .encode_utf16(),
            );
            if self.eat(b'"') {
                return Ok(units);
            }
            if !self.eat(b'\\') {
                return Err(JSON);
            }
            let escape = self.peek().ok_or(JSON)?;
            self.pos += 1;
            units.push(match escape {
                b'"' | b'\\' | b'/' => escape as u16,
                b'n' => 10,
                b'r' => 13,
                b't' => 9,
                b'b' => 8,
                b'f' => 12,
                b'u' => self.unit()?,
                _ => return Err(JSON),
            });
        }
    }
    fn decoded(&mut self, units: &[u16]) -> String {
        String::from_utf16(units).unwrap_or_else(|_| {
            self.surrogate = true;
            String::from_utf16_lossy(units)
        })
    }
    fn unit(&mut self) -> ParseResult<u16> {
        let hex = self.bytes.get(self.pos..self.pos + 4).ok_or(JSON)?;
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err(JSON);
        }
        self.pos += 4;
        u16::from_str_radix(std::str::from_utf8(hex).map_err(|_| JSON)?, 16).map_err(|_| JSON)
    }
    fn value(&mut self, level: usize) -> ParseResult<Value> {
        self.ws();
        if level > 16 && matches!(self.peek(), Some(b'{' | b'[')) {
            return Err("WIRE_SIZE");
        }
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut m = Map::new();
                let mut seen = std::collections::HashSet::new();
                self.ws();
                if !self.eat(b'}') {
                    loop {
                        self.ws();
                        let units = self.string_units()?;
                        let key = self.decoded(&units);
                        if !seen.insert(units) {
                            self.duplicate = true;
                        }
                        self.ws();
                        if !self.eat(b':') {
                            return Err(JSON);
                        }
                        let value = self.value(level + 1)?;
                        m.insert(key, value);
                        self.ws();
                        if self.eat(b'}') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(JSON);
                        }
                    }
                }
                Ok(Value::Object(m))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut a = Vec::new();
                self.ws();
                if !self.eat(b']') {
                    loop {
                        a.push(self.value(level + 1)?);
                        self.ws();
                        if self.eat(b']') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(JSON);
                        }
                    }
                }
                Ok(Value::Array(a))
            }
            Some(b'"') => {
                let units = self.string_units()?;
                Ok(Value::String(self.decoded(&units)))
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'n') => {
                self.literal(b"null")?;
                self.null = true;
                Ok(Value::Null)
            }
            Some(b'0'..=b'9' | b'+' | b'-' | b'.') => {
                let start = self.pos;
                while matches!(
                    self.peek(),
                    Some(b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E')
                ) {
                    self.pos += 1;
                }
                let token = &self.bytes[start..self.pos];
                let value = if token.len() <= 16
                    && token.iter().all(u8::is_ascii_digit)
                    && (token.len() == 1 || token[0] != b'0')
                {
                    std::str::from_utf8(token)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|n| *n <= 9_007_199_254_740_991)
                } else {
                    None
                };
                if value.is_none() {
                    self.number = true;
                }
                Ok(value.unwrap_or(0).into())
            }
            _ => Err(JSON),
        }
    }
}

fn valid_text(s: &str, lf: bool) -> bool {
    s.chars()
        .all(|c| (lf && c == '\n') || !matches!(c,'\u{0}'..='\u{1f}'|'\u{7f}'..='\u{9f}'))
}

fn valid_strings<'a>(v: &'a Value, lf_path: &[&str], path: &mut Vec<&'a str>) -> bool {
    match v {
        Value::String(s) => valid_text(s, !lf_path.is_empty() && path.as_slice() == lf_path),
        Value::Object(m) => m.iter().all(|(k, v)| {
            path.push(k);
            let valid = valid_text(k, false) && valid_strings(v, lf_path, path);
            path.pop();
            valid
        }),
        Value::Array(a) => {
            path.push("[]");
            let valid = a.iter().all(|v| valid_strings(v, lf_path, path));
            path.pop();
            valid
        }
        _ => true,
    }
}

pub fn parse(raw: &[u8]) -> ParseResult<Value> {
    parse_context(raw, false)
}

pub fn parse_context(raw: &[u8], clause: bool) -> ParseResult<Value> {
    if raw.len() > 1_048_576 {
        return Err("WIRE_SIZE");
    }
    if raw.first() != Some(&b'{') || raw.last() != Some(&b'}') {
        return Err(JSON);
    }
    std::str::from_utf8(raw).map_err(|_| JSON)?;
    let mut reader = Reader {
        bytes: raw,
        pos: 0,
        duplicate: false,
        null: false,
        number: false,
        surrogate: false,
    };
    let value = reader.value(1)?;
    if reader.pos != raw.len() {
        return Err(JSON);
    }
    if reader.duplicate {
        return Err("WIRE_DUPLICATE");
    }
    if reader.null {
        return Err("WIRE_VALUE");
    }
    if reader.number {
        return Err("WIRE_NUMBER");
    }
    let ty = if clause {
        "ClauseObject"
    } else {
        value.get("payload").unwrap_or(&value)["type"]
            .as_str()
            .filter(|ty| *ty != "ClauseObject")
            .unwrap_or("")
    };
    let lf_path: &[&str] = match (ty, value.get("payload").is_some()) {
        ("seallink-grant/1", true) => &["payload", "terms_text"],
        ("seallink-grant/1", false) => &["terms_text"],
        ("seallink-termination/1", true) => &["payload", "reason"],
        ("seallink-termination/1", false) => &["reason"],
        ("seallink-card/1", false) => &["role"],
        ("ClauseObject", false) if clause => &["text"],
        _ => &[],
    };
    if reader.surrogate || !valid_strings(&value, lf_path, &mut Vec::new()) {
        return Err("WIRE_STRING");
    }
    if jcs(&value) != raw {
        return Err("WIRE_NOT_CANONICAL");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parser_preserves_priority_and_raw_utf16_key_identity() {
        assert_eq!(parse(br#"{"a":+1,"b":null}"#), Err("WIRE_VALUE"));
        assert_eq!(parse(br#"{"\u0061":null,"a":0}"#), Err("WIRE_DUPLICATE"));
        assert_eq!(parse(br#"{"\ud800":0,"\ud801":0}"#), Err("WIRE_STRING"));
        assert_eq!(parse(br#"{"\ud800":0,"\uD800":0}"#), Err("WIRE_DUPLICATE"));
        assert_eq!(
            parse(br#"{"text":"A\nB","type":"ClauseObject"}"#),
            Err("WIRE_STRING")
        );
        assert!(parse_context(br#"{"text":"A\nB"}"#, true).is_ok());
    }
}
