//! Strict RFC 8259 / I-JSON (RFC 7493) parser for WebAuthn `clientDataJSON`.
//!
//! Rejects: invalid UTF-8, a BOM, non-object roots, duplicate member names at any depth
//! (after escape decoding), `NaN`/`Infinity` and any non-RFC-8259 token, unescaped control
//! characters, unpaired surrogates, Unicode noncharacters, trailing bytes, and nesting > 16.

/// Maximum container nesting depth (root object = 1).
// SPEC-GAP SLCRYPTO-G4: no clientDataJSON depth bound is specified; 16 mirrors SL-WIRE-001.
pub const MAX_JSON_DEPTH: usize = 16;

/// A parsed JSON value (numbers are kept as their validated source token).
#[derive(Debug, Clone, PartialEq)]
pub enum JVal {
    /// Object members in source order (names are unique).
    Obj(Vec<(String, JVal)>),
    /// Array.
    Arr(Vec<JVal>),
    /// String (decoded).
    Str(String),
    /// Number token (RFC 8259 grammar).
    Num(String),
    /// `true` / `false`.
    Bool(bool),
    /// `null`.
    Null,
}

impl JVal {
    /// Member lookup on an object value.
    pub fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Parse `bytes` as one strict I-JSON object; `None` on any violation.
pub fn parse_object(bytes: &[u8]) -> Option<JVal> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut p = P { s: text.as_bytes(), i: 0 };
    p.ws();
    if p.peek()? != b'{' {
        return None;
    }
    let v = p.value(1)?;
    p.ws();
    if p.i != p.s.len() {
        return None;
    }
    Some(v)
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        (self.bump()? == c).then_some(())
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn lit(&mut self, word: &[u8]) -> Option<()> {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            Some(())
        } else {
            None
        }
    }

    fn value(&mut self, depth: usize) -> Option<JVal> {
        match self.peek()? {
            b'{' => {
                if depth > MAX_JSON_DEPTH {
                    return None;
                }
                self.i += 1;
                let mut members: Vec<(String, JVal)> = Vec::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.i += 1;
                    return Some(JVal::Obj(members));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    if members.iter().any(|(e, _)| *e == k) {
                        return None; // duplicate member name
                    }
                    self.ws();
                    self.eat(b':')?;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    members.push((k, v));
                    self.ws();
                    match self.bump()? {
                        b',' => continue,
                        b'}' => return Some(JVal::Obj(members)),
                        _ => return None,
                    }
                }
            }
            b'[' => {
                if depth > MAX_JSON_DEPTH {
                    return None;
                }
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.i += 1;
                    return Some(JVal::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.bump()? {
                        b',' => continue,
                        b']' => return Some(JVal::Arr(items)),
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(JVal::Str),
            b't' => self.lit(b"true").map(|_| JVal::Bool(true)),
            b'f' => self.lit(b"false").map(|_| JVal::Bool(false)),
            b'n' => self.lit(b"null").map(|_| JVal::Null),
            b'-' | b'0'..=b'9' => self.number().map(JVal::Num),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.bump()? {
            b'0' => {}
            b'1'..=b'9' => self.digits(),
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !self.bump()?.is_ascii_digit() {
                return None;
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !self.bump()?.is_ascii_digit() {
                return None;
            }
            self.digits();
        }
        String::from_utf8(self.s[start..self.i].to_vec()).ok()
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.bump()?;
            let d = (c as char).to_digit(16)?;
            v = (v << 4) | d;
        }
        Some(v)
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let c = self.bump()?;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let ch = match self.bump()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{08}',
                        b'f' => '\u{0c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xd800..0xdc00).contains(&hi) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return None; // unpaired low surrogate
                            } else {
                                hi
                            };
                            char::from_u32(cp)?
                        }
                        _ => return None,
                    };
                    push_checked(&mut out, ch)?;
                }
                0x00..=0x1f => return None, // unescaped control character
                _ => {
                    // Re-decode one UTF-8 scalar starting at c (input already validated as UTF-8).
                    let start = self.i - 1;
                    let len = utf8_len(c);
                    let end = start + len;
                    let ch = std::str::from_utf8(self.s.get(start..end)?).ok()?.chars().next()?;
                    self.i = end;
                    push_checked(&mut out, ch)?;
                }
            }
        }
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

/// RFC 7493 §2.1: strings MUST NOT contain Unicode noncharacters.
fn push_checked(out: &mut String, ch: char) -> Option<()> {
    let cp = ch as u32;
    // SPEC-GAP SLCRYPTO-G4: I-JSON noncharacter ban applied to clientDataJSON strings.
    if (0xfdd0..=0xfdef).contains(&cp) || (cp & 0xfffe) == 0xfffe {
        return None;
    }
    out.push(ch);
    Some(())
}
