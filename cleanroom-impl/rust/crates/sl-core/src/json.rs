//! Byte-level JSON parsing.
//!
//! Two entry families share one iterative (stack-safe) parser core:
//!
//! * [`parse_wire`] / [`parse_wire_with`]: SPEC-01 §7 **Steps 1–5** (Restricted
//!   RFC 8785 JCS) with the exact refusal codes and precedence:
//!   1. size ceiling (`WIRE_SIZE`);
//!   2. BOM / invalid UTF-8 (`WIRE_JSON`), then the iterative lexical
//!      container-depth scan (`WIRE_SIZE`), then full RFC 8259 syntax
//!      (`WIRE_JSON`; malformed ASCII numeric tokens are *deferred* to 4c);
//!   3. duplicate member names after escape decoding (`WIRE_DUPLICATE`);
//!   4. whole-tree scan in strict order: `null` (`WIRE_VALUE`) > numbers
//!      (`WIRE_NUMBER`) > strings incl. the LF allowlist (`WIRE_STRING`);
//!   5. byte-for-byte canonical round trip (`WIRE_NOT_CANONICAL`).
//! * [`parse_json`]: ordinary strict RFC 8259 / I-JSON parsing for harness
//!   files and embedded JSON (any root, whitespace allowed, exact numbers,
//!   `null` allowed, duplicate names and lone surrogates rejected, no BOM).
//!
//! [`check_value`] applies the Step 4 scan (plus the object-root rule) to an
//! in-memory [`Value`], for inputs that arrive as objects rather than bytes.

use crate::codes;
use crate::jcs;
use crate::value::{cmp_utf16, Map, Number, Value};
use std::fmt;

/// Global pre-parse ceiling (`SL-WIRE-001`): 1 MiB.
pub const MAX_WIRE_BYTES: usize = 1_048_576;
/// Maximum container nesting depth (`SL-WIRE-001`); the root object is depth 1.
pub const MAX_DEPTH: usize = 16;
/// Nesting bound for [`parse_json`] (keeps recursive `Drop` / validation stack-safe).
pub const MAX_LENIENT_DEPTH: usize = 512;

/// A refusal from the wire parser (or a lenient-parse error, code `WIRE_JSON`).
#[derive(Clone, PartialEq, Eq)]
pub struct WireError {
    /// Registered refusal code (`WIRE_SIZE`, `WIRE_JSON`, ...).
    pub code: &'static str,
    /// Human-readable diagnostic (not normative).
    pub detail: String,
}

impl WireError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> WireError {
        WireError { code, detail: detail.into() }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl fmt::Debug for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for WireError {}

/// Which `x-seallink-allow-lf` paths apply (`SL-WIRE-005`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LfContext {
    /// Keyed by root `type` / `payload.type` (the normal wire case):
    /// `seallink-grant/1` `terms_text`, `seallink-termination/1` `reason`
    /// (root or `payload.`), and `seallink-card/1` root `role`.
    #[default]
    Typed,
    /// A standalone `ClauseObject` (no `type` member): LF allowed only in root `text`.
    // SPEC-GAP CORE-G3
    ClauseObject,
    /// No LF exception anywhere.
    None,
}

/// Options for [`parse_wire_with`].
#[derive(Clone, Copy, Debug)]
pub struct WireParseOptions {
    /// Step 1 ceiling in bytes (default [`MAX_WIRE_BYTES`]).
    // SPEC-GAP CORE-G5
    pub max_bytes: usize,
    /// LF allowlist context for Step 4d.
    pub lf: LfContext,
}

impl Default for WireParseOptions {
    fn default() -> Self {
        WireParseOptions { max_bytes: MAX_WIRE_BYTES, lf: LfContext::Typed }
    }
}

/// SPEC-01 §7 Steps 1–5 with default options.
pub fn parse_wire(bytes: &[u8]) -> Result<Value, WireError> {
    parse_wire_with(bytes, &WireParseOptions::default())
}

/// SPEC-01 §7 Steps 1–5. On success the returned value is an object whose
/// canonical JCS bytes equal `bytes`.
pub fn parse_wire_with(bytes: &[u8], opts: &WireParseOptions) -> Result<Value, WireError> {
    // Step 1: pre-parse global size.
    if bytes.len() > opts.max_bytes {
        return Err(WireError::new(codes::WIRE_SIZE, format!("input is {} bytes > ceiling {}", bytes.len(), opts.max_bytes)));
    }
    // Step 2: BOM, UTF-8, lexical depth, syntax.
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(WireError::new(codes::WIRE_JSON, "UTF-8 BOM"));
    }
    if let Err(e) = std::str::from_utf8(bytes) {
        return Err(WireError::new(codes::WIRE_JSON, format!("invalid UTF-8 at byte {}", e.valid_up_to())));
    }
    // SPEC-GAP CORE-G1: depth scan runs after BOM/UTF-8 and before syntax.
    let depth = lexical_max_depth(bytes);
    if depth > MAX_DEPTH {
        return Err(WireError::new(codes::WIRE_SIZE, format!("container depth {depth} > {MAX_DEPTH}")));
    }
    let mut p = Parser::new(bytes, true);
    let root = p.parse_document()?;
    // Step 3: duplicates.
    if let Some(k) = &p.dup_key {
        return Err(WireError::new(codes::WIRE_DUPLICATE, format!("duplicate member name {k:?}")));
    }
    // Step 4: a (depth, done in step 2) > b null > c number > d string.
    if p.saw_null {
        return Err(WireError::new(codes::WIRE_VALUE, "null literal"));
    }
    if let Some(n) = &p.bad_number {
        return Err(WireError::new(codes::WIRE_NUMBER, format!("number token {n:?} is not a uint53")));
    }
    if let Some(s) = &p.bad_string {
        return Err(WireError::new(codes::WIRE_STRING, s.clone()));
    }
    if !p.lf_paths.is_empty() {
        let m = root.as_object().expect("root is an object");
        for path in &p.lf_paths {
            if !lf_allowed(m, opts.lf, path) {
                return Err(WireError::new(codes::WIRE_STRING, format!("LF not permitted at /{}", path.join("/"))));
            }
        }
    }
    // Step 5: canonical round trip.
    let canon = jcs::to_jcs(&root);
    if canon != bytes {
        let at = canon.iter().zip(bytes).position(|(a, b)| a != b).unwrap_or(canon.len().min(bytes.len()));
        return Err(WireError::new(codes::WIRE_NOT_CANONICAL, format!("re-serialization differs at byte {at}")));
    }
    Ok(root)
}

/// Strict RFC 8259 / I-JSON parse (any root value; whitespace permitted; exact
/// numbers; `null` permitted; duplicate member names, lone surrogates, BOM,
/// `NaN`/`Infinity` and raw control characters rejected). Errors use code `WIRE_JSON`.
pub fn parse_json(bytes: &[u8]) -> Result<Value, WireError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(WireError::new(codes::WIRE_JSON, "UTF-8 BOM"));
    }
    if let Err(e) = std::str::from_utf8(bytes) {
        return Err(WireError::new(codes::WIRE_JSON, format!("invalid UTF-8 at byte {}", e.valid_up_to())));
    }
    let mut p = Parser::new(bytes, false);
    let v = p.parse_document()?;
    if let Some(k) = &p.dup_key {
        return Err(WireError::new(codes::WIRE_JSON, format!("duplicate member name {k:?}")));
    }
    Ok(v)
}

/// [`parse_json`] over a `&str`.
pub fn parse_json_str(s: &str) -> Result<Value, WireError> {
    parse_json(s.as_bytes())
}

/// Root `type` (unsigned) or `payload.type` (signed envelope), if a string.
pub fn doc_type(v: &Value) -> Option<&str> {
    v.str_of("type").or_else(|| v.get("payload").and_then(|p| p.str_of("type")))
}

// SPEC-GAP CORE-G3
fn lf_allowed<S: AsRef<str>>(root: &Map, ctx: LfContext, path: &[S]) -> bool {
    const GRANT: &str = "seallink-grant/1";
    const TERM: &str = "seallink-termination/1";
    const CARD: &str = "seallink-card/1";
    let p: Vec<&str> = path.iter().map(|s| s.as_ref()).collect();
    match ctx {
        LfContext::None => false,
        LfContext::ClauseObject => p == ["text"],
        LfContext::Typed => {
            let root_ty = root.get("type").and_then(Value::as_str);
            let pay_ty = root.get("payload").and_then(|v| v.str_of("type"));
            match p.as_slice() {
                ["terms_text"] => root_ty == Some(GRANT),
                ["reason"] => root_ty == Some(TERM),
                ["role"] => root_ty == Some(CARD),
                ["payload", "terms_text"] => pay_ty == Some(GRANT),
                ["payload", "reason"] => pay_ty == Some(TERM),
                _ => false,
            }
        }
    }
}

/// Classify one code point for Step 4d: `Some(true)` = LF, `Some(false)` = other forbidden.
#[inline]
fn forbidden_cp(c: u32) -> Option<bool> {
    if c == 0x0A {
        Some(true)
    } else if c < 0x20 || (0x7F..=0x9F).contains(&c) || (0xD800..=0xDFFF).contains(&c) {
        Some(false)
    } else {
        None
    }
}

/// Step 4d scan of one decoded string: `Err(desc)` on a non-LF forbidden code point,
/// `Ok(true)` if it contains LF, `Ok(false)` if clean.
fn scan_str(s: &str) -> Result<bool, String> {
    let mut lf = false;
    for c in s.chars() {
        match forbidden_cp(c as u32) {
            Some(true) => lf = true,
            Some(false) => return Err(format!("forbidden code point U+{:04X}", c as u32)),
            None => {}
        }
    }
    Ok(lf)
}

/// Maximum container depth found by a string-aware lexical scan (no decoding).
pub fn lexical_max_depth(bytes: &[u8]) -> usize {
    let mut depth = 0usize;
    let mut max = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for &b in bytes {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                max = max.max(depth);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

// ---------------------------------------------------------------------------
// Parser core
// ---------------------------------------------------------------------------

struct DecStr {
    s: String,
    /// WTF-8 bytes when the string holds a lone surrogate (then `s` is lossy).
    wtf8: Option<Vec<u8>>,
}

enum Frame {
    Obj { entries: Vec<(String, Value)>, wtf8_keys: Vec<Option<Vec<u8>>>, key: Option<String> },
    Arr { items: Vec<Value> },
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    restricted: bool,
    stack: Vec<Frame>,
    dup_key: Option<String>,
    saw_null: bool,
    bad_number: Option<String>,
    bad_string: Option<String>,
    lf_paths: Vec<Vec<String>>,
}

fn jerr(msg: impl Into<String>) -> WireError {
    WireError::new(codes::WIRE_JSON, msg)
}

impl<'a> Parser<'a> {
    fn new(b: &'a [u8], restricted: bool) -> Self {
        Parser {
            b,
            i: 0,
            restricted,
            stack: Vec::new(),
            dup_key: None,
            saw_null: false,
            bad_number: None,
            bad_string: None,
            lf_paths: Vec::new(),
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    #[inline]
    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn parse_document(&mut self) -> Result<Value, WireError> {
        if self.restricted {
            match self.peek() {
                Some(b'{') => {}
                Some(c) if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' => return Err(jerr("leading whitespace")),
                None => return Err(jerr("empty input")),
                _ => return Err(jerr("root is not a JSON object")),
            }
        } else {
            self.skip_ws();
        }
        let root = self.parse_value_tree()?;
        if !self.restricted {
            self.skip_ws();
        }
        if self.i != self.b.len() {
            return Err(jerr(format!("trailing bytes at offset {}", self.i)));
        }
        Ok(root)
    }

    /// Iteratively parse one value starting at `self.i`.
    fn parse_value_tree(&mut self) -> Result<Value, WireError> {
        'value: loop {
            self.skip_ws();
            // --- parse a value start ---
            let mut v = match self.peek() {
                None => return Err(jerr("unexpected end of input")),
                Some(b'{') => {
                    self.i += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.i += 1;
                        Value::Object(Map::new())
                    } else {
                        self.check_nesting()?;
                        let (k, w) = self.parse_key()?;
                        self.stack.push(Frame::Obj { entries: Vec::new(), wtf8_keys: vec![], key: Some(k) });
                        if let Some(Frame::Obj { wtf8_keys, .. }) = self.stack.last_mut() {
                            wtf8_keys.push(w);
                        }
                        continue 'value;
                    }
                }
                Some(b'[') => {
                    self.i += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.i += 1;
                        Value::Array(Vec::new())
                    } else {
                        self.check_nesting()?;
                        self.stack.push(Frame::Arr { items: Vec::new() });
                        continue 'value;
                    }
                }
                Some(b'"') => {
                    let d = self.parse_string()?;
                    self.string_value(d)?
                }
                Some(b't') => self.literal(b"true", Value::Bool(true))?,
                Some(b'f') => self.literal(b"false", Value::Bool(false))?,
                Some(b'n') => {
                    let v = self.literal(b"null", Value::Null)?;
                    self.saw_null = true;
                    v
                }
                Some(c) if c == b'-' || c.is_ascii_digit() || (self.restricted && (c == b'+' || c == b'.')) => self.parse_number()?,
                Some(c) => return Err(jerr(format!("unexpected byte 0x{c:02x} at offset {}", self.i))),
            };
            // --- attach v to parents, closing containers as needed ---
            loop {
                let Some(top) = self.stack.last_mut() else {
                    return Ok(v);
                };
                match top {
                    Frame::Arr { items } => {
                        items.push(v);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.i += 1;
                                continue 'value;
                            }
                            Some(b']') => {
                                self.i += 1;
                                let Some(Frame::Arr { items }) = self.stack.pop() else { unreachable!() };
                                v = Value::Array(items);
                            }
                            _ => return Err(jerr(format!("expected ',' or ']' at offset {}", self.i))),
                        }
                    }
                    Frame::Obj { entries, key, .. } => {
                        let k = key.take().expect("pending key");
                        entries.push((k, v));
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.i += 1;
                                self.skip_ws();
                                let (k, w) = self.parse_key()?;
                                if let Some(Frame::Obj { key, wtf8_keys, .. }) = self.stack.last_mut() {
                                    *key = Some(k);
                                    wtf8_keys.push(w);
                                }
                                continue 'value;
                            }
                            Some(b'}') => {
                                self.i += 1;
                                let Some(Frame::Obj { entries, wtf8_keys, .. }) = self.stack.pop() else { unreachable!() };
                                v = Value::Object(self.finish_object(entries, wtf8_keys));
                            }
                            _ => return Err(jerr(format!("expected ',' or '}}' at offset {}", self.i))),
                        }
                    }
                }
            }
        }
    }

    fn check_nesting(&self) -> Result<(), WireError> {
        if self.stack.len() + 1 >= MAX_LENIENT_DEPTH {
            return Err(jerr(format!("nesting deeper than {MAX_LENIENT_DEPTH}")));
        }
        Ok(())
    }

    /// Parse `"key"` and the following `:`.
    fn parse_key(&mut self) -> Result<(String, Option<Vec<u8>>), WireError> {
        if self.peek() != Some(b'"') {
            return Err(jerr(format!("expected member name at offset {}", self.i)));
        }
        let d = self.parse_string()?;
        if self.restricted && self.bad_string.is_none() {
            match d.wtf8 {
                Some(_) => self.bad_string = Some("unpaired surrogate in member name".into()),
                None => match scan_str(&d.s) {
                    Err(e) => self.bad_string = Some(format!("member name: {e}")),
                    Ok(true) => self.bad_string = Some("LF in member name".into()),
                    Ok(false) => {}
                },
            }
        } else if !self.restricted && d.wtf8.is_some() {
            return Err(jerr("unpaired surrogate"));
        }
        self.skip_ws();
        if self.peek() != Some(b':') {
            return Err(jerr(format!("expected ':' at offset {}", self.i)));
        }
        self.i += 1;
        Ok((d.s, d.wtf8))
    }

    /// Step 4d bookkeeping for a string value; returns the `Value`.
    fn string_value(&mut self, d: DecStr) -> Result<Value, WireError> {
        if !self.restricted {
            if d.wtf8.is_some() {
                return Err(jerr("unpaired surrogate"));
            }
            return Ok(Value::String(d.s));
        }
        if self.bad_string.is_none() {
            if d.wtf8.is_some() {
                self.bad_string = Some("unpaired surrogate".into());
            } else {
                match scan_str(&d.s) {
                    Err(e) => self.bad_string = Some(e),
                    Ok(true) => {
                        // Record the key path; only key-only paths of length <= 2 can be allowlisted.
                        let mut path = Vec::new();
                        let mut ok = true;
                        for f in &self.stack {
                            match f {
                                Frame::Obj { key: Some(k), .. } => path.push(k.clone()),
                                _ => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok && path.len() <= 2 {
                            self.lf_paths.push(path);
                        } else {
                            self.bad_string = Some("LF not permitted at this path".into());
                        }
                    }
                    Ok(false) => {}
                }
            }
        }
        Ok(Value::String(d.s))
    }

    // SPEC-GAP CORE-G7: names compare as exact decoded code-unit sequences (lone surrogates kept).
    fn finish_object(&mut self, mut entries: Vec<(String, Value)>, wtf8_keys: Vec<Option<Vec<u8>>>) -> Map {
        let has_lone = wtf8_keys.iter().any(Option::is_some);
        if has_lone {
            // Compare decoded code-point sequences exactly (WTF-8 keeps lone surrogates distinct).
            let mut raw: Vec<Vec<u8>> = entries
                .iter()
                .zip(wtf8_keys.iter())
                .map(|((k, _), w)| w.clone().unwrap_or_else(|| k.as_bytes().to_vec()))
                .collect();
            raw.sort();
            if let Some(w) = raw.windows(2).find(|w| w[0] == w[1]) {
                if self.dup_key.is_none() {
                    self.dup_key = Some(String::from_utf8_lossy(&w[0]).into_owned());
                }
            }
        }
        entries.sort_by(|a, b| cmp_utf16(&a.0, &b.0));
        let mut out: Vec<(String, Value)> = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            if let Some(last) = out.last_mut() {
                if last.0 == k {
                    // With lone surrogates the (lossy) keys may collide spuriously; the exact
                    // WTF-8 comparison above already decided duplicates in that case.
                    if !has_lone && self.dup_key.is_none() {
                        self.dup_key = Some(k.clone());
                    }
                    last.1 = v;
                    continue;
                }
            }
            out.push((k, v));
        }
        Map::from_sorted_unique(out)
    }

    fn literal(&mut self, word: &[u8], v: Value) -> Result<Value, WireError> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(jerr(format!("invalid literal at offset {}", self.i)))
        }
    }

    fn parse_number(&mut self) -> Result<Value, WireError> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == b'+' || c == b'-' || c == b'.' || c == b'e' || c == b'E' {
                self.i += 1;
            } else {
                break;
            }
        }
        let tok = &self.b[start..self.i];
        let tok_s = std::str::from_utf8(tok).expect("ascii");
        let valid = rfc8259_number(tok);
        if !self.restricted {
            if !valid {
                return Err(jerr(format!("malformed number {tok_s:?}")));
            }
            return Ok(Value::Number(Number::from_token(tok_s)));
        }
        // Restricted: anything other than a canonical uint53 is deferred to Step 4c.
        // SPEC-GAP CORE-G2: a "malformed ASCII numeric token" is the maximal run of
        // [0-9+\-.eE] starting at [-+.0-9].
        let uint53 = valid
            && tok.iter().all(u8::is_ascii_digit)
            && tok.len() <= 16
            && (tok.len() == 1 || tok[0] != b'0')
            && tok_s.parse::<u64>().map(|n| n <= Number::MAX_UINT53).unwrap_or(false);
        if uint53 {
            Ok(Value::Number(Number::UInt(tok_s.parse().expect("digits"))))
        } else {
            if self.bad_number.is_none() {
                let shown: String = tok_s.chars().take(40).collect();
                self.bad_number = Some(shown);
            }
            Ok(Value::Number(Number::Raw(tok_s.to_string())))
        }
    }

    fn parse_string(&mut self) -> Result<DecStr, WireError> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        let mut lone = false;
        loop {
            // fast path: copy run of ordinary bytes
            let run_start = self.i;
            while let Some(&c) = self.b.get(self.i) {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.extend_from_slice(&self.b[run_start..self.i]);
            match self.peek() {
                None => return Err(jerr("unterminated string")),
                Some(b'"') => {
                    self.i += 1;
                    break;
                }
                Some(b'\\') => {
                    self.i += 1;
                    let Some(e) = self.peek() else { return Err(jerr("unterminated escape")) };
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            let cp: u32 = if (0xD800..=0xDBFF).contains(&u) {
                                // try to pair with a following \uDC00..\uDFFF
                                if self.b[self.i..].starts_with(b"\\u") {
                                    let save = self.i;
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..=0xDFFF).contains(&lo) {
                                        0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                                    } else {
                                        self.i = save;
                                        lone = true;
                                        u
                                    }
                                } else {
                                    lone = true;
                                    u
                                }
                            } else {
                                if (0xDC00..=0xDFFF).contains(&u) {
                                    lone = true;
                                }
                                u
                            };
                            push_wtf8(&mut out, cp);
                        }
                        c => return Err(jerr(format!("invalid escape '\\{}'", c as char))),
                    }
                }
                // SPEC-GAP CORE-G4: raw U+0000..U+001F is an RFC 8259 syntax error (Step 2).
                Some(c) => return Err(jerr(format!("raw control character 0x{c:02x} in string at offset {}", self.i))),
            }
        }
        if lone {
            let s = String::from_utf8_lossy(&out).into_owned();
            Ok(DecStr { s, wtf8: Some(out) })
        } else {
            Ok(DecStr { s: String::from_utf8(out).map_err(|_| jerr("invalid UTF-8 in string"))?, wtf8: None })
        }
    }

    fn hex4(&mut self) -> Result<u32, WireError> {
        if self.i + 4 > self.b.len() {
            return Err(jerr("truncated \\u escape"));
        }
        let mut v = 0u32;
        for k in 0..4 {
            let c = self.b[self.i + k];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(jerr("invalid \\u escape")),
            };
            v = v * 16 + d as u32;
        }
        self.i += 4;
        Ok(v)
    }
}

fn push_wtf8(out: &mut Vec<u8>, cp: u32) {
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.push(0xC0 | (cp >> 6) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else if cp < 0x10000 {
        out.push(0xE0 | (cp >> 12) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else {
        out.push(0xF0 | (cp >> 18) as u8);
        out.push(0x80 | ((cp >> 12) & 0x3F) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    }
}

/// RFC 8259 `number` grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
pub fn rfc8259_number(t: &[u8]) -> bool {
    let mut i = 0;
    if t.get(i) == Some(&b'-') {
        i += 1;
    }
    match t.get(i) {
        Some(b'0') => i += 1,
        Some(c) if c.is_ascii_digit() => {
            while t.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if t.get(i) == Some(&b'.') {
        i += 1;
        let s = i;
        while t.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == s {
            return false;
        }
    }
    if matches!(t.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(t.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        let s = i;
        while t.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == s {
            return false;
        }
    }
    i == t.len()
}

// ---------------------------------------------------------------------------
// In-memory Step 4 scan
// ---------------------------------------------------------------------------

/// Container depth of `v` (scalars 0, `{}` / `[]` 1, ...), computed iteratively.
pub fn container_depth(v: &Value) -> usize {
    let mut max = 0;
    let mut stack: Vec<(&Value, usize)> = vec![(v, 0)];
    while let Some((v, d)) = stack.pop() {
        match v {
            Value::Array(a) => {
                max = max.max(d + 1);
                stack.extend(a.iter().map(|e| (e, d + 1)));
            }
            Value::Object(m) => {
                max = max.max(d + 1);
                stack.extend(m.values().map(|e| (e, d + 1)));
            }
            _ => {}
        }
    }
    max
}

/// SPEC-01 Step 4 on an in-memory value, in precedence order: object root
/// (`WIRE_JSON`), depth (`WIRE_SIZE`), `null` (`WIRE_VALUE`), non-`uint53` numbers
/// (`WIRE_NUMBER`), forbidden code points / LF outside the allowlist (`WIRE_STRING`).
/// Duplicates cannot exist in a [`Map`].
// SPEC-GAP CORE-G6
pub fn check_value(v: &Value, lf: LfContext) -> Result<(), WireError> {
    let Value::Object(root) = v else {
        return Err(WireError::new(codes::WIRE_JSON, "root is not a JSON object"));
    };
    let d = container_depth(v);
    if d > MAX_DEPTH {
        return Err(WireError::new(codes::WIRE_SIZE, format!("container depth {d} > {MAX_DEPTH}")));
    }
    let mut null = false;
    let mut bad_num: Option<String> = None;
    let mut bad_str: Option<String> = None;
    // (value, key-path if still key-only)
    let mut stack: Vec<(&Value, Option<Vec<&str>>)> = vec![(v, Some(vec![]))];
    while let Some((v, path)) = stack.pop() {
        match v {
            Value::Null => null = true,
            Value::Bool(_) => {}
            Value::Number(n) => {
                if !n.is_uint53() && bad_num.is_none() {
                    bad_num = Some(n.token());
                }
            }
            Value::String(s) => {
                if bad_str.is_none() {
                    match scan_str(s) {
                        Err(e) => bad_str = Some(e),
                        Ok(true) => {
                            let ok = path.as_ref().is_some_and(|p| lf_allowed(root, lf, p));
                            if !ok {
                                bad_str = Some("LF not permitted at this path".into());
                            }
                        }
                        Ok(false) => {}
                    }
                }
            }
            Value::Array(a) => {
                for e in a {
                    stack.push((e, None));
                }
            }
            Value::Object(m) => {
                for (k, e) in m.iter() {
                    if bad_str.is_none() {
                        match scan_str(k) {
                            Err(e) => bad_str = Some(format!("member name: {e}")),
                            Ok(true) => bad_str = Some("LF in member name".into()),
                            Ok(false) => {}
                        }
                    }
                    let p = path.as_ref().map(|p| {
                        let mut p = p.clone();
                        p.push(k.as_str());
                        p
                    });
                    stack.push((e, p));
                }
            }
        }
    }
    if null {
        return Err(WireError::new(codes::WIRE_VALUE, "null value"));
    }
    if let Some(n) = bad_num {
        return Err(WireError::new(codes::WIRE_NUMBER, format!("number {n:?} is not a uint53")));
    }
    if let Some(s) = bad_str {
        return Err(WireError::new(codes::WIRE_STRING, s));
    }
    Ok(())
}

/// [`check_value`] then canonical JCS bytes (the bytes a sender would put on the wire).
pub fn wire_bytes_of(v: &Value, lf: LfContext) -> Result<Vec<u8>, WireError> {
    check_value(v, lf)?;
    Ok(jcs::to_jcs(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(s: &[u8]) -> &'static str {
        match parse_wire(s) {
            Ok(_) => "OK",
            Err(e) => e.code,
        }
    }

    #[test]
    fn steps() {
        assert_eq!(code(br#"{"a":1}"#), "OK");
        assert_eq!(code(br#"{"a":1,"a":2}"#), "WIRE_DUPLICATE");
        assert_eq!(code(b"{\"a\":1,\"\x5cu0061\":2}"), "WIRE_DUPLICATE");
        assert_eq!(code(br#"{"a":"\t","b":null}"#), "WIRE_VALUE");
        assert_eq!(code(br#"{"a":01,"b":tru}"#), "WIRE_JSON");
        assert_eq!(code(br#"{"a":01,"a":1}"#), "WIRE_DUPLICATE");
        assert_eq!(code(br#"{"a":01,"b":null}"#), "WIRE_VALUE");
        assert_eq!(code(br#"{"a":-Infinity}"#), "WIRE_JSON");
        assert_eq!(code(br#"{"a":-}"#), "WIRE_NUMBER");
        assert_eq!(code(br#"{"a":"\ud800"}"#), "WIRE_STRING");
        assert_eq!(code(br#"{"\ud800":1,"\udc00":2}"#), "WIRE_STRING");
        assert_eq!(code(br#"{"\ud800":1,"\ud800":2}"#), "WIRE_DUPLICATE");
        assert_eq!(code(b"{\"a\":\"\x5cud83d\x5cudd12\"}"), "WIRE_NOT_CANONICAL");
        assert_eq!(code("{\"a\":\"\u{1F512}\"}".as_bytes()), "OK");
        assert_eq!(code(br#"{"a":"\/"}"#), "WIRE_NOT_CANONICAL");
        assert_eq!(code(b"{\"a\":\"\x01\"}"), "WIRE_JSON");
        assert_eq!(code(br#"{"a":"x\ny"}"#), "WIRE_STRING");
        assert_eq!(code(br#"{"payload":{"terms_text":"x\ny","type":"seallink-grant/1"}}"#), "OK");
        assert_eq!(code(br#"{"payload":{"reason":"x\ny","type":"seallink-termination/1"}}"#), "OK");
        assert_eq!(code(br#"{"payload":{"reason":"x\ny","type":"seallink-grant/1"}}"#), "WIRE_STRING");
        assert_eq!(code(br#"{"terms_text":"x\ry","type":"seallink-grant/1"}"#), "WIRE_STRING");
        assert_eq!(code(b"{\"a\":1} "), "WIRE_JSON");
        assert_eq!(code(b" {\"a\":1}"), "WIRE_JSON");
        assert_eq!(code(b"{\"a\": 1}"), "WIRE_NOT_CANONICAL");
        assert_eq!(code(b"{\"a\":12345678901234567}"), "WIRE_NUMBER");
        assert_eq!(code(b"{\"a\":9007199254740991}"), "OK");
        assert_eq!(code(b"{\"a\":9007199254740992}"), "WIRE_NUMBER");
        assert_eq!(code(b"{\"a\":\"\x7f\"}"), "WIRE_STRING");
    }

    #[test]
    fn clause_ctx() {
        let o = WireParseOptions { lf: LfContext::ClauseObject, ..Default::default() };
        assert!(parse_wire_with(br#"{"text":"a\nb"}"#, &o).is_ok());
        assert_eq!(parse_wire_with(br#"{"title":"a\nb"}"#, &o).unwrap_err().code, "WIRE_STRING");
    }

    #[test]
    fn lenient() {
        let v = parse_json(b" {\"a\": [1, -2, 3.5e10, null, true], \"b\": \"x\"} ").unwrap();
        assert_eq!(v["a"][1].as_i64(), Some(-2));
        assert_eq!(v["a"][2], Value::Number(Number::Raw("3.5e10".into())));
        assert!(parse_json(b"{\"a\":1,\"a\":2}").is_err());
        assert!(parse_json(b"[NaN]").is_err());
        assert!(parse_json(b"[01]").is_err());
    }

    #[test]
    fn deep_inputs() {
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(parse_json(deep(500).as_bytes()).is_ok());
        assert!(parse_json(deep(100_000).as_bytes()).is_err());
        let w = format!("{{\"a\":{}1{}}}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(parse_wire(w.as_bytes()).unwrap_err().code, "WIRE_SIZE");
    }

    #[test]
    fn value_scan() {
        let v = parse_json(br#"{"a":null,"b":1.5}"#).unwrap();
        assert_eq!(check_value(&v, LfContext::Typed).unwrap_err().code, "WIRE_VALUE");
        let v = parse_json(br#"{"terms_text":"a\nb","type":"seallink-grant/1"}"#).unwrap();
        assert!(check_value(&v, LfContext::Typed).is_ok());
        let v = parse_json(br#"[1]"#).unwrap();
        assert_eq!(check_value(&v, LfContext::Typed).unwrap_err().code, "WIRE_JSON");
    }
}
