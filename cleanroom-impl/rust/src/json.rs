//! JSON value model, a lenient RFC 8259 parser (used only for conformance vector files and
//! `clientDataJSON`), and the Restricted RFC 8785 JCS serializer (SPEC-01 §1).
//!
//! The strict wire parser with SealLink refusal precedence lives in `wire.rs`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

pub type Map = BTreeMap<String, Value>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Non-negative integer token without sign/fraction/exponent that fits in u64.
    Int(u64),
    /// Any other JSON number token (negative, fractional, exponent, or > u64), kept verbatim.
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(Map),
}

pub const MAX_UINT53: u64 = 9_007_199_254_740_991;

impl Value {
    pub fn obj() -> Value {
        Value::Obj(Map::new())
    }
    pub fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_obj(&self) -> Option<&Map> {
        match self {
            Value::Obj(o) => Some(o),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    pub fn is_obj(&self) -> bool {
        matches!(self, Value::Obj(_))
    }
    /// Member lookup; `None` when not an object or key absent.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(o) => o.get(key),
            _ => None,
        }
    }
    /// Member lookup treating JSON `null` as absent (vector files use `null` for "not supplied").
    pub fn opt(&self, key: &str) -> Option<&Value> {
        match self.get(key) {
            Some(Value::Null) | None => None,
            Some(v) => Some(v),
        }
    }
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    pub fn str_at(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str())
    }
    pub fn u64_at(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|v| v.as_u64())
    }
    pub fn bool_at(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(|v| v.as_bool())
    }
    pub fn arr_at(&self, key: &str) -> Option<&Vec<Value>> {
        self.get(key).and_then(|v| v.as_arr())
    }
    /// Path lookup: `a.b.c`.
    pub fn path(&self, p: &str) -> Option<&Value> {
        let mut cur = self;
        for seg in p.split('.') {
            cur = cur.get(seg)?;
        }
        Some(cur)
    }
    pub fn path_str(&self, p: &str) -> Option<&str> {
        self.path(p).and_then(|v| v.as_str())
    }
    pub fn path_u64(&self, p: &str) -> Option<u64> {
        self.path(p).and_then(|v| v.as_u64())
    }
    pub fn set(&mut self, key: &str, v: Value) {
        if let Value::Obj(o) = self {
            o.insert(key.to_string(), v);
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<Value> {
        if let Value::Obj(o) = self {
            o.remove(key)
        } else {
            None
        }
    }
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Int(_) => "integer",
            Value::Num(_) => "number",
            Value::Str(_) => "string",
            Value::Arr(_) => "array",
            Value::Obj(_) => "object",
        }
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Str(s.to_string())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Str(s)
    }
}
impl From<u64> for Value {
    fn from(i: u64) -> Self {
        Value::Int(i)
    }
}
impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

/// Compare two strings by UTF-16 code units (RFC 8785 §3.2.3 key ordering).
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                if x != y {
                    return x.cmp(&y);
                }
            }
        }
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            // Restricted JCS never legitimately carries other control characters (SL-WIRE-005);
            // emit RFC 8785 escapes so the serializer stays total for diagnostic use.
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{09}' => out.extend_from_slice(b"\\t"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Value::Num(s) => out.extend_from_slice(s.as_bytes()),
        Value::Str(s) => write_str(out, s),
        Value::Arr(a) => {
            out.push(b'[');
            for (i, e) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, e);
            }
            out.push(b']');
        }
        Value::Obj(o) => {
            out.push(b'{');
            // BTreeMap iterates in code-point order, which equals UTF-16 order unless a key
            // holds a supplementary-plane character; only re-sort in that case.
            let needs_sort = o.keys().any(|k| k.chars().any(|c| (c as u32) >= 0xE000));
            if needs_sort {
                let mut keys: Vec<&String> = o.keys().collect();
                keys.sort_by(|a, b| cmp_utf16(a, b));
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_str(out, k);
                    out.push(b':');
                    write_value(out, &o[*k]);
                }
            } else {
                for (i, (k, e)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_str(out, k);
                    out.push(b':');
                    write_value(out, e);
                }
            }
            out.push(b'}');
        }
    }
}

/// Restricted RFC 8785 canonical serialization.
pub fn jcs(v: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    write_value(&mut out, v);
    out
}

pub fn jcs_string(v: &Value) -> String {
    String::from_utf8(jcs(v)).expect("jcs output is utf-8")
}

// ---------------------------------------------------------------------------------------------
// Lenient RFC 8259 parser (vector files / clientDataJSON). Not used on the SealLink wire path.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Syntax(usize, &'static str),
    Duplicate(String),
    Depth,
}

pub struct ParseOpts {
    pub reject_duplicates: bool,
    pub max_depth: usize,
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    opts: &'a ParseOpts,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn err<T>(&self, m: &'static str) -> Result<T, ParseError> {
        Err(ParseError::Syntax(self.i, m))
    }
    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.ws();
        if self.i >= self.b.len() {
            return self.err("eof");
        }
        match self.b[self.i] {
            b'{' => {
                if depth + 1 > self.opts.max_depth {
                    return Err(ParseError::Depth);
                }
                self.i += 1;
                let mut m = Map::new();
                self.ws();
                if self.i < self.b.len() && self.b[self.i] == b'}' {
                    self.i += 1;
                    return Ok(Value::Obj(m));
                }
                loop {
                    self.ws();
                    if self.i >= self.b.len() || self.b[self.i] != b'"' {
                        return self.err("expected key");
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.i >= self.b.len() || self.b[self.i] != b':' {
                        return self.err("expected ':'");
                    }
                    self.i += 1;
                    let v = self.value(depth + 1)?;
                    if m.contains_key(&k) && self.opts.reject_duplicates {
                        return Err(ParseError::Duplicate(k));
                    }
                    m.insert(k, v);
                    self.ws();
                    if self.i >= self.b.len() {
                        return self.err("eof in object");
                    }
                    match self.b[self.i] {
                        b',' => {
                            self.i += 1;
                        }
                        b'}' => {
                            self.i += 1;
                            return Ok(Value::Obj(m));
                        }
                        _ => return self.err("expected ',' or '}'"),
                    }
                }
            }
            b'[' => {
                if depth + 1 > self.opts.max_depth {
                    return Err(ParseError::Depth);
                }
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.i < self.b.len() && self.b[self.i] == b']' {
                    self.i += 1;
                    return Ok(Value::Arr(a));
                }
                loop {
                    let v = self.value(depth + 1)?;
                    a.push(v);
                    self.ws();
                    if self.i >= self.b.len() {
                        return self.err("eof in array");
                    }
                    match self.b[self.i] {
                        b',' => {
                            self.i += 1;
                        }
                        b']' => {
                            self.i += 1;
                            return Ok(Value::Arr(a));
                        }
                        _ => return self.err("expected ',' or ']'"),
                    }
                }
            }
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.lit(b"true", Value::Bool(true)),
            b'f' => self.lit(b"false", Value::Bool(false)),
            b'n' => self.lit(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => self.err("unexpected byte"),
        }
    }
    fn lit(&mut self, word: &[u8], v: Value) -> Result<Value, ParseError> {
        if self.b.len() >= self.i + word.len() && &self.b[self.i..self.i + word.len()] == word {
            self.i += word.len();
            Ok(v)
        } else {
            self.err("bad literal")
        }
    }
    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        let ds = self.i;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i == ds {
            return self.err("bad number");
        }
        if self.b[ds] == b'0' && self.i - ds > 1 {
            return self.err("leading zero");
        }
        let mut plain = self.b[start] != b'-';
        if self.i < self.b.len() && self.b[self.i] == b'.' {
            plain = false;
            self.i += 1;
            let fs = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == fs {
                return self.err("bad fraction");
            }
        }
        if self.i < self.b.len() && matches!(self.b[self.i], b'e' | b'E') {
            plain = false;
            self.i += 1;
            if self.i < self.b.len() && matches!(self.b[self.i], b'+' | b'-') {
                self.i += 1;
            }
            let es = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == es {
                return self.err("bad exponent");
            }
        }
        let tok = std::str::from_utf8(&self.b[start..self.i]).unwrap();
        if plain {
            if let Ok(v) = tok.parse::<u64>() {
                return Ok(Value::Int(v));
            }
        }
        Ok(Value::Num(tok.to_string()))
    }
    fn hex4(&mut self) -> Result<u16, ParseError> {
        if self.i + 4 > self.b.len() {
            return self.err("short \\u");
        }
        let mut v: u16 = 0;
        for k in 0..4 {
            let c = self.b[self.i + k];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return self.err("bad \\u"),
            };
            v = (v << 4) | d as u16;
        }
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, ParseError> {
        // self.b[self.i] == '"'
        self.i += 1;
        let mut out = String::new();
        loop {
            if self.i >= self.b.len() {
                return self.err("eof in string");
            }
            let c = self.b[self.i];
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.b.len() {
                        return self.err("eof in escape");
                    }
                    let e = self.b[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            if (0xD800..0xDC00).contains(&u) {
                                if self.i + 2 <= self.b.len()
                                    && self.b[self.i] == b'\\'
                                    && self.b[self.i + 1] == b'u'
                                {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let cp = 0x10000
                                            + (((u as u32) - 0xD800) << 10)
                                            + ((lo as u32) - 0xDC00);
                                        out.push(char::from_u32(cp).unwrap());
                                    } else {
                                        return self.err("unpaired surrogate");
                                    }
                                } else {
                                    return self.err("unpaired surrogate");
                                }
                            } else if (0xDC00..0xE000).contains(&u) {
                                return self.err("unpaired surrogate");
                            } else {
                                out.push(char::from_u32(u as u32).unwrap());
                            }
                        }
                        _ => return self.err("bad escape"),
                    }
                }
                0x00..=0x1f => return self.err("raw control in string"),
                _ => {
                    // copy one UTF-8 scalar (input validated as UTF-8 by caller)
                    let len = utf8_len(c);
                    if self.i + len > self.b.len() {
                        return self.err("truncated utf-8");
                    }
                    match std::str::from_utf8(&self.b[self.i..self.i + len]) {
                        Ok(s) => out.push_str(s),
                        Err(_) => return self.err("bad utf-8"),
                    }
                    self.i += len;
                }
            }
        }
    }
}

pub fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Lenient parse: any RFC 8259 value, last-duplicate-wins unless `reject_duplicates`.
pub fn parse_with(bytes: &[u8], opts: &ParseOpts) -> Result<Value, ParseError> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(ParseError::Syntax(0, "invalid utf-8"));
    }
    let mut p = P { b: bytes, i: 0, opts };
    let v = p.value(0)?;
    p.ws();
    if p.i != bytes.len() {
        return Err(ParseError::Syntax(p.i, "trailing bytes"));
    }
    Ok(v)
}

pub fn parse(bytes: &[u8]) -> Result<Value, ParseError> {
    parse_with(
        bytes,
        &ParseOpts {
            reject_duplicates: false,
            max_depth: 512,
        },
    )
}

pub fn parse_file(path: &std::path::Path) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    parse(&bytes).map_err(|e| format!("{}: {:?}", path.display(), e))
}
