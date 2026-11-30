use serde_json::{Map, Number, Value};
use std::cmp::Ordering;
use std::collections::HashSet;

pub const GLOBAL_MAX_BYTES: usize = 1_048_576;
pub const MAX_NESTING_DEPTH: usize = 16;
pub const MAX_UINT53: u64 = 9_007_199_254_740_991;

/// Compare two strings by UTF-16 code units per RFC 8785 §3.2.3.
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Serialize a `serde_json::Value` to Restricted RFC 8785 JCS canonical JSON string.
/// Assumes numbers are unsigned integers (`u64` <= 2^53-1), no `null` values, and strings
/// have no control characters other than `\n` where permitted.
pub fn jcs_encode(val: &Value) -> Result<String, &'static str> {
    let mut out = String::new();
    jcs_write_value(val, &mut out, 0)?;
    Ok(out)
}

fn jcs_write_value(val: &Value, out: &mut String, depth: usize) -> Result<(), &'static str> {
    match val {
        Value::Null => Err("WIRE_VALUE"),
        Value::Bool(b) => {
            out.push_str(if *b { "true" } else { "false" });
            Ok(())
        }
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u > MAX_UINT53 {
                    return Err("WIRE_NUMBER");
                }
                out.push_str(&u.to_string());
                Ok(())
            } else {
                Err("WIRE_NUMBER")
            }
        }
        Value::String(s) => {
            jcs_write_string(s, out);
            Ok(())
        }
        Value::Array(arr) => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err("WIRE_SIZE");
            }
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_write_value(item, out, depth + 1)?;
            }
            out.push(']');
            Ok(())
        }
        Value::Object(map) => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err("WIRE_SIZE");
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| cmp_utf16(a, b));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_write_string(k, out);
                out.push(':');
                jcs_write_value(&map[*k], out, depth + 1)?;
            }
            out.push('}');
            Ok(())
        }
    }
}

pub fn jcs_write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Decoded JSON string preserving unpaired-surrogate flags for Step 4d WIRE_STRING reporting
/// and exact UTF-16 code unit sequence for duplicate-key comparison.
#[derive(Debug, Clone)]
struct RawString {
    utf16: Vec<u16>,
    text: Option<String>,
    has_unpaired_surrogate: bool,
}

#[derive(Debug, Clone)]
enum RawVal {
    Null,
    Bool(bool),
    Uint53(u64),
    BadNumber,
    Str(RawString),
    Array(Vec<RawVal>),
    Object(Vec<(RawString, RawVal)>),
}

enum Frame {
    Array(Vec<RawVal>),
    Object {
        entries: Vec<(RawString, RawVal)>,
        seen_keys: HashSet<Vec<u16>>,
        pending_key: Option<RawString>,
    },
}

/// Parse raw wire bytes through SPEC-01 §7 Steps 1–5.
/// `max_bytes_override`: optional override for Step 1 ceiling (defaults to GLOBAL_MAX_BYTES = 1 MiB).
/// `allow_clause_object_lf`: if true, permits `\n` at root path `["text"]` when parsing a standalone ClauseObject.
pub fn parse_jcs_bytes(
    raw: &[u8],
    max_bytes_override: Option<usize>,
    allow_clause_object_lf: bool,
) -> Result<Value, &'static str> {
    // Step 1: Pre-parse global size
    let ceiling = max_bytes_override.unwrap_or(GLOBAL_MAX_BYTES);
    if raw.len() > ceiling || raw.len() > GLOBAL_MAX_BYTES {
        return Err("WIRE_SIZE");
    }

    // Step 2: Strict UTF-8, no BOM, no leading/trailing bytes, object root, iterative depth <= 16
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("WIRE_JSON");
    }
    let s = std::str::from_utf8(raw).map_err(|_| "WIRE_JSON")?;
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err("WIRE_JSON");
    }
    // No leading or trailing ASCII whitespace
    if bytes[0] != b'{' || bytes[bytes.len() - 1] != b'}' {
        return Err("WIRE_JSON");
    }

    let (root, has_dup_key) = parse_iterative(bytes)?;

    // Step 3: Duplicate member names across entire JSON tree
    if has_dup_key {
        return Err("WIRE_DUPLICATE");
    }

    // Step 4: Whole-tree scan in strict precedence:
    // 4a. depth > 16 -> WIRE_SIZE (already enforced during iterative parse, rechecked)
    // 4b. null anywhere -> WIRE_VALUE
    if tree_has_null(&root) {
        return Err("WIRE_VALUE");
    }
    // 4c. malformed number / float / negative / > 2^53-1 -> WIRE_NUMBER
    if tree_has_bad_number(&root) {
        return Err("WIRE_NUMBER");
    }
    // 4d. forbidden string code points with exact 4-path x-seallink-allow-lf allowlist -> WIRE_STRING
    let root_type = extract_raw_type(&root);
    let mut path: Vec<String> = Vec::new();
    validate_strings(&root, root_type.as_deref(), allow_clause_object_lf, &mut path)?;

    // Convert to serde_json::Value
    let value = raw_to_serde(root)?;

    // Step 5: Restricted RFC 8785 byte-for-byte round-trip -> WIRE_NOT_CANONICAL
    let canonical = jcs_encode(&value)?;
    if canonical.as_bytes() != raw {
        return Err("WIRE_NOT_CANONICAL");
    }

    Ok(value)
}

/// Also check value/number/string rules on an already-parsed serde_json::Value
/// (used by runners that pass JSON objects directly).
pub fn validate_value_jcs_rules(
    val: &Value,
    allow_clause_object_lf: bool,
) -> Result<(), &'static str> {
    if !val.is_object() {
        return Err("WIRE_JSON");
    }
    if serde_max_depth(val, 0) > MAX_NESTING_DEPTH {
        return Err("WIRE_SIZE");
    }
    if serde_has_null(val) {
        return Err("WIRE_VALUE");
    }
    if serde_has_bad_number(val) {
        return Err("WIRE_NUMBER");
    }
    let root_type = extract_serde_type(val);
    let mut path = Vec::new();
    validate_serde_strings(val, root_type.as_deref(), allow_clause_object_lf, &mut path)?;
    Ok(())
}

fn serde_max_depth(val: &Value, cur: usize) -> usize {
    match val {
        Value::Array(a) => {
            let d = cur + 1;
            a.iter().map(|v| serde_max_depth(v, d)).max().unwrap_or(d)
        }
        Value::Object(m) => {
            let d = cur + 1;
            m.values().map(|v| serde_max_depth(v, d)).max().unwrap_or(d)
        }
        _ => cur,
    }
}

fn serde_has_null(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::Array(a) => a.iter().any(serde_has_null),
        Value::Object(m) => m.values().any(serde_has_null),
        _ => false,
    }
}

fn serde_has_bad_number(val: &Value) -> bool {
    match val {
        Value::Number(n) => match n.as_u64() {
            Some(u) => u > MAX_UINT53,
            None => true,
        },
        Value::Array(a) => a.iter().any(serde_has_bad_number),
        Value::Object(m) => m.values().any(serde_has_bad_number),
        _ => false,
    }
}

fn extract_serde_type(val: &Value) -> Option<String> {
    let obj = val.as_object()?;
    if let Some(payload) = obj.get("payload").and_then(|v| v.as_object()) {
        if let Some(t) = payload.get("type").and_then(|v| v.as_str()) {
            return Some(t.to_string());
        }
    }
    obj.get("type").and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn lf_allowed(root_type: Option<&str>, allow_clause_object_lf: bool, path: &[String]) -> bool {
    match root_type {
        Some("seallink-grant/1") => {
            (path.len() == 2 && path[0] == "payload" && path[1] == "terms_text")
                || (path.len() == 1 && path[0] == "terms_text")
        }
        Some("seallink-termination/1") => {
            (path.len() == 2 && path[0] == "payload" && path[1] == "reason")
                || (path.len() == 1 && path[0] == "reason")
        }
        Some("seallink-card/1") => path.len() == 1 && path[0] == "role",
        None if allow_clause_object_lf => path.len() == 1 && path[0] == "text",
        _ => false,
    }
}

fn check_string_chars(s: &str, allow_lf: bool) -> Result<(), &'static str> {
    for ch in s.chars() {
        let cp = ch as u32;
        if cp == 0x0A && allow_lf {
            continue;
        }
        if cp < 0x20 || (0x7F..=0x9F).contains(&cp) {
            return Err("WIRE_STRING");
        }
    }
    Ok(())
}

fn validate_serde_strings(
    val: &Value,
    root_type: Option<&str>,
    allow_clause_object_lf: bool,
    path: &mut Vec<String>,
) -> Result<(), &'static str> {
    match val {
        Value::String(s) => check_string_chars(s, lf_allowed(root_type, allow_clause_object_lf, path)),
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                path.push(i.to_string());
                validate_serde_strings(item, root_type, allow_clause_object_lf, path)?;
                path.pop();
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                // Keys NEVER allow LF
                check_string_chars(k, false)?;
                path.push(k.clone());
                validate_serde_strings(v, root_type, allow_clause_object_lf, path)?;
                path.pop();
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && is_ws(bytes[*i]) {
        *i += 1;
    }
}

fn hex_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'a'..=b'f' => Some((b - b'a' + 10) as u16),
        b'A'..=b'F' => Some((b - b'A' + 10) as u16),
        _ => None,
    }
}

fn parse_hex4(bytes: &[u8], i: &mut usize) -> Result<u16, &'static str> {
    if *i + 4 > bytes.len() {
        return Err("WIRE_JSON");
    }
    let d0 = hex_val(bytes[*i]).ok_or("WIRE_JSON")?;
    let d1 = hex_val(bytes[*i + 1]).ok_or("WIRE_JSON")?;
    let d2 = hex_val(bytes[*i + 2]).ok_or("WIRE_JSON")?;
    let d3 = hex_val(bytes[*i + 3]).ok_or("WIRE_JSON")?;
    *i += 4;
    Ok((d0 << 12) | (d1 << 8) | (d2 << 4) | d3)
}

fn parse_json_string(bytes: &[u8], i: &mut usize) -> Result<RawString, &'static str> {
    if *i >= bytes.len() || bytes[*i] != b'"' {
        return Err("WIRE_JSON");
    }
    *i += 1;
    let mut utf16: Vec<u16> = Vec::new();
    let mut out = String::new();
    let mut has_unpaired = false;

    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'"' {
            *i += 1;
            return Ok(RawString {
                utf16,
                text: if has_unpaired { None } else { Some(out) },
                has_unpaired_surrogate: has_unpaired,
            });
        }
        if b < 0x20 {
            // Raw unescaped control character in JSON string is invalid RFC 8259
            return Err("WIRE_JSON");
        }
        if b == b'\\' {
            *i += 1;
            if *i >= bytes.len() {
                return Err("WIRE_JSON");
            }
            let esc = bytes[*i];
            *i += 1;
            match esc {
                b'"' => {
                    utf16.push(b'"' as u16);
                    out.push('"');
                }
                b'\\' => {
                    utf16.push(b'\\' as u16);
                    out.push('\\');
                }
                b'/' => {
                    utf16.push(b'/' as u16);
                    out.push('/');
                }
                b'b' => {
                    utf16.push(0x08);
                    out.push('\u{0008}');
                }
                b'f' => {
                    utf16.push(0x0C);
                    out.push('\u{000C}');
                }
                b'n' => {
                    utf16.push(0x0A);
                    out.push('\n');
                }
                b'r' => {
                    utf16.push(0x0D);
                    out.push('\r');
                }
                b't' => {
                    utf16.push(0x09);
                    out.push('\t');
                }
                b'u' => {
                    let u1 = parse_hex4(bytes, i)?;
                    if (0xD800..=0xDBFF).contains(&u1) {
                        // High surrogate — check for following \uDC00..DFFF
                        if *i + 6 <= bytes.len() && bytes[*i] == b'\\' && bytes[*i + 1] == b'u' {
                            let saved = *i;
                            *i += 2;
                            if let Ok(u2) = parse_hex4(bytes, i) {
                                if (0xDC00..=0xDFFF).contains(&u2) {
                                    let cp = 0x10000
                                        + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                                    let ch = char::from_u32(cp).ok_or("WIRE_JSON")?;
                                    utf16.push(u1);
                                    utf16.push(u2);
                                    out.push(ch);
                                    continue;
                                }
                            }
                            *i = saved;
                        }
                        utf16.push(u1);
                        has_unpaired = true;
                    } else if (0xDC00..=0xDFFF).contains(&u1) {
                        utf16.push(u1);
                        has_unpaired = true;
                    } else {
                        let ch = char::from_u32(u1 as u32).ok_or("WIRE_JSON")?;
                        utf16.push(u1);
                        out.push(ch);
                    }
                }
                _ => return Err("WIRE_JSON"),
            }
        } else if b < 0x80 {
            utf16.push(b as u16);
            out.push(b as char);
            *i += 1;
        } else {
            // Valid UTF-8 multibyte char (already validated UTF-8 at Step 2)
            let s_rem = std::str::from_utf8(&bytes[*i..]).map_err(|_| "WIRE_JSON")?;
            let ch = s_rem.chars().next().ok_or("WIRE_JSON")?;
            let mut buf = [0u16; 2];
            for u in ch.encode_utf16(&mut buf) {
                utf16.push(*u);
            }
            out.push(ch);
            *i += ch.len_utf8();
        }
    }
    Err("WIRE_JSON")
}

/// Parse a numeric token (either canonical uint53 or malformed/float/negative/overflow number -> BadNumber).
/// Rejects non-JSON tokens like `-Infinity` or `0١` with `WIRE_JSON`.
fn parse_json_number(bytes: &[u8], i: &mut usize) -> Result<RawVal, &'static str> {
    let start = *i;
    while *i < bytes.len() {
        let b = bytes[*i];
        if b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'e' | b'E') {
            *i += 1;
        } else {
            break;
        }
    }
    // Must end at a JSON delimiter or end of input (otherwise e.g. `0١` or `-Infinity` -> WIRE_JSON)
    if *i < bytes.len() && !matches!(bytes[*i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') {
        return Err("WIRE_JSON");
    }
    let tok = &bytes[start..*i];
    if tok.is_empty() {
        return Err("WIRE_JSON");
    }
    // Check malformed-number grammar: ^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]*)?$
    if !is_numeric_like_token(tok) {
        return Err("WIRE_JSON");
    }
    // Check canonical uint53: "0" or [1-9][0-9]{0,15} with value <= MAX_UINT53
    if tok == b"0" {
        return Ok(RawVal::Uint53(0));
    }
    if tok.len() <= 16
        && (b'1'..=b'9').contains(&tok[0])
        && tok.iter().all(|b| b.is_ascii_digit())
    {
        let s = std::str::from_utf8(tok).unwrap();
        if let Ok(v) = s.parse::<u64>() {
            if v <= MAX_UINT53 {
                return Ok(RawVal::Uint53(v));
            }
        }
    }
    Ok(RawVal::BadNumber)
}

fn is_numeric_like_token(tok: &[u8]) -> bool {
    let mut p = 0;
    if p < tok.len() && (tok[p] == b'+' || tok[p] == b'-') {
        p += 1;
    }
    if p >= tok.len() {
        return false;
    }
    if tok[p].is_ascii_digit() {
        while p < tok.len() && tok[p].is_ascii_digit() {
            p += 1;
        }
        if p < tok.len() && tok[p] == b'.' {
            p += 1;
            while p < tok.len() && tok[p].is_ascii_digit() {
                p += 1;
            }
        }
    } else if tok[p] == b'.' {
        p += 1;
        if p >= tok.len() || !tok[p].is_ascii_digit() {
            return false;
        }
        while p < tok.len() && tok[p].is_ascii_digit() {
            p += 1;
        }
    } else {
        return false;
    }
    if p < tok.len() && (tok[p] == b'e' || tok[p] == b'E') {
        p += 1;
        if p < tok.len() && (tok[p] == b'+' || tok[p] == b'-') {
            p += 1;
        }
        while p < tok.len() && tok[p].is_ascii_digit() {
            p += 1;
        }
    }
    p == tok.len()
}

fn parse_iterative(bytes: &[u8]) -> Result<(RawVal, bool), &'static str> {
    let mut i = 0usize;
    let mut stack: Vec<Frame> = Vec::new();
    let mut has_dup = false;

    // Expect root '{'
    if bytes[i] != b'{' {
        return Err("WIRE_JSON");
    }
    i += 1;
    stack.push(Frame::Object {
        entries: Vec::new(),
        seen_keys: HashSet::new(),
        pending_key: None,
    });

    // State machine: `expect_value` means we are positioned where a JSON value (or container end for empty container) goes.
    // Wait: let's make states completely explicit!
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum State {
        ObjKeyOrEnd,
        ObjKeyRequired,
        ObjColon,
        Value,
        ArrValOrEnd,
        AfterValue,
    }

    let mut state = State::ObjKeyOrEnd;
    let finished_root: Option<RawVal>;

    loop {
        skip_ws(bytes, &mut i);
        match state {
            State::ObjKeyOrEnd => {
                if i >= bytes.len() {
                    return Err("WIRE_JSON");
                }
                if bytes[i] == b'}' {
                    i += 1;
                    let val = match stack.pop().unwrap() {
                        Frame::Object { entries, .. } => RawVal::Object(entries),
                        _ => unreachable!(),
                    };
                    if stack.is_empty() {
                        finished_root = Some(val);
                        break;
                    }
                    push_value(&mut stack, val)?;
                    state = State::AfterValue;
                } else {
                    state = State::ObjKeyRequired;
                }
            }
            State::ObjKeyRequired => {
                if i >= bytes.len() || bytes[i] != b'"' {
                    return Err("WIRE_JSON");
                }
                let key = parse_json_string(bytes, &mut i)?;
                match stack.last_mut().unwrap() {
                    Frame::Object {
                        seen_keys,
                        pending_key,
                        ..
                    } => {
                        if !seen_keys.insert(key.utf16.clone()) {
                            has_dup = true;
                        }
                        *pending_key = Some(key);
                    }
                    _ => unreachable!(),
                }
                state = State::ObjColon;
            }
            State::ObjColon => {
                if i >= bytes.len() || bytes[i] != b':' {
                    return Err("WIRE_JSON");
                }
                i += 1;
                state = State::Value;
            }
            State::ArrValOrEnd => {
                if i >= bytes.len() {
                    return Err("WIRE_JSON");
                }
                if bytes[i] == b']' {
                    i += 1;
                    let val = match stack.pop().unwrap() {
                        Frame::Array(items) => RawVal::Array(items),
                        _ => unreachable!(),
                    };
                    if stack.is_empty() {
                        finished_root = Some(val);
                        break;
                    }
                    push_value(&mut stack, val)?;
                    state = State::AfterValue;
                } else {
                    state = State::Value;
                }
            }
            State::Value => {
                if i >= bytes.len() {
                    return Err("WIRE_JSON");
                }
                match bytes[i] {
                    b'{' => {
                        if stack.len() + 1 > MAX_NESTING_DEPTH {
                            return Err("WIRE_SIZE");
                        }
                        i += 1;
                        stack.push(Frame::Object {
                            entries: Vec::new(),
                            seen_keys: HashSet::new(),
                            pending_key: None,
                        });
                        state = State::ObjKeyOrEnd;
                    }
                    b'[' => {
                        if stack.len() + 1 > MAX_NESTING_DEPTH {
                            return Err("WIRE_SIZE");
                        }
                        i += 1;
                        stack.push(Frame::Array(Vec::new()));
                        state = State::ArrValOrEnd;
                    }
                    b'"' => {
                        let rs = parse_json_string(bytes, &mut i)?;
                        push_value(&mut stack, RawVal::Str(rs))?;
                        state = State::AfterValue;
                    }
                    b't' => {
                        if bytes[i..].starts_with(b"true") {
                            i += 4;
                            push_value(&mut stack, RawVal::Bool(true))?;
                            state = State::AfterValue;
                        } else {
                            return Err("WIRE_JSON");
                        }
                    }
                    b'f' => {
                        if bytes[i..].starts_with(b"false") {
                            i += 5;
                            push_value(&mut stack, RawVal::Bool(false))?;
                            state = State::AfterValue;
                        } else {
                            return Err("WIRE_JSON");
                        }
                    }
                    b'n' => {
                        if bytes[i..].starts_with(b"null") {
                            i += 4;
                            push_value(&mut stack, RawVal::Null)?;
                            state = State::AfterValue;
                        } else {
                            return Err("WIRE_JSON");
                        }
                    }
                    b'0'..=b'9' | b'-' | b'+' | b'.' => {
                        let nv = parse_json_number(bytes, &mut i)?;
                        push_value(&mut stack, nv)?;
                        state = State::AfterValue;
                    }
                    _ => return Err("WIRE_JSON"),
                }
            }
            State::AfterValue => {
                if i >= bytes.len() {
                    return Err("WIRE_JSON");
                }
                match stack.last().unwrap() {
                    Frame::Object { .. } => match bytes[i] {
                        b',' => {
                            i += 1;
                            state = State::ObjKeyRequired;
                        }
                        b'}' => {
                            i += 1;
                            let val = match stack.pop().unwrap() {
                                Frame::Object { entries, .. } => RawVal::Object(entries),
                                _ => unreachable!(),
                            };
                            if stack.is_empty() {
                                finished_root = Some(val);
                                break;
                            }
                            push_value(&mut stack, val)?;
                            state = State::AfterValue;
                        }
                        _ => return Err("WIRE_JSON"),
                    },
                    Frame::Array(_) => match bytes[i] {
                        b',' => {
                            i += 1;
                            state = State::Value;
                        }
                        b']' => {
                            i += 1;
                            let val = match stack.pop().unwrap() {
                                Frame::Array(items) => RawVal::Array(items),
                                _ => unreachable!(),
                            };
                            if stack.is_empty() {
                                finished_root = Some(val);
                                break;
                            }
                            push_value(&mut stack, val)?;
                            state = State::AfterValue;
                        }
                        _ => return Err("WIRE_JSON"),
                    },
                }
            }
        }
    }

    if i != bytes.len() {
        return Err("WIRE_JSON");
    }
    Ok((finished_root.ok_or("WIRE_JSON")?, has_dup))
}

fn push_value(stack: &mut [Frame], val: RawVal) -> Result<(), &'static str> {
    match stack.last_mut().ok_or("WIRE_JSON")? {
        Frame::Array(items) => {
            items.push(val);
            Ok(())
        }
        Frame::Object {
            entries,
            pending_key,
            ..
        } => {
            let k = pending_key.take().ok_or("WIRE_JSON")?;
            entries.push((k, val));
            Ok(())
        }
    }
}

fn tree_has_null(v: &RawVal) -> bool {
    match v {
        RawVal::Null => true,
        RawVal::Array(arr) => arr.iter().any(tree_has_null),
        RawVal::Object(entries) => entries.iter().any(|(_, val)| tree_has_null(val)),
        _ => false,
    }
}

fn tree_has_bad_number(v: &RawVal) -> bool {
    match v {
        RawVal::BadNumber => true,
        RawVal::Array(arr) => arr.iter().any(tree_has_bad_number),
        RawVal::Object(entries) => entries.iter().any(|(_, val)| tree_has_bad_number(val)),
        _ => false,
    }
}

fn extract_raw_type(v: &RawVal) -> Option<String> {
    if let RawVal::Object(entries) = v {
        for (k, val) in entries {
            if k.text.as_deref() == Some("payload") {
                if let RawVal::Object(pe) = val {
                    for (pk, pv) in pe {
                        if pk.text.as_deref() == Some("type") {
                            if let RawVal::Str(s) = pv {
                                return s.text.clone();
                            }
                        }
                    }
                }
            }
        }
        for (k, val) in entries {
            if k.text.as_deref() == Some("type") {
                if let RawVal::Str(s) = val {
                    return s.text.clone();
                }
            }
        }
    }
    None
}

fn validate_raw_string(rs: &RawString, allow_lf: bool) -> Result<(), &'static str> {
    if rs.has_unpaired_surrogate {
        return Err("WIRE_STRING");
    }
    let s = rs.text.as_deref().ok_or("WIRE_STRING")?;
    check_string_chars(s, allow_lf)
}

fn validate_strings(
    v: &RawVal,
    root_type: Option<&str>,
    allow_clause_object_lf: bool,
    path: &mut Vec<String>,
) -> Result<(), &'static str> {
    match v {
        RawVal::Str(rs) => {
            validate_raw_string(rs, lf_allowed(root_type, allow_clause_object_lf, path))
        }
        RawVal::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                path.push(idx.to_string());
                validate_strings(item, root_type, allow_clause_object_lf, path)?;
                path.pop();
            }
            Ok(())
        }
        RawVal::Object(entries) => {
            for (k, val) in entries {
                validate_raw_string(k, false)?;
                let ks = k.text.as_ref().unwrap().clone();
                path.push(ks);
                validate_strings(val, root_type, allow_clause_object_lf, path)?;
                path.pop();
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn raw_to_serde(v: RawVal) -> Result<Value, &'static str> {
    match v {
        RawVal::Null => Err("WIRE_VALUE"),
        RawVal::Bool(b) => Ok(Value::Bool(b)),
        RawVal::Uint53(u) => Ok(Value::Number(Number::from(u))),
        RawVal::BadNumber => Err("WIRE_NUMBER"),
        RawVal::Str(rs) => Ok(Value::String(rs.text.ok_or("WIRE_STRING")?)),
        RawVal::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(raw_to_serde(item)?);
            }
            Ok(Value::Array(out))
        }
        RawVal::Object(entries) => {
            let mut map = Map::new();
            for (k, val) in entries {
                map.insert(k.text.ok_or("WIRE_STRING")?, raw_to_serde(val)?);
            }
            Ok(Value::Object(map))
        }
    }
}

/// Strict RFC 8259 / I-JSON parser for WebAuthn `clientDataJSON`:
/// Rejects invalid UTF-8, UTF-8 BOM, duplicate keys at any depth, NaN/Infinity/-Infinity,
/// unpaired surrogates, non-object roots, and trailing bytes.
/// Permits arbitrary valid JSON values (floats, negatives, null, whitespace) since WebAuthn
/// clientDataJSON is produced by browsers/authenticators, NOT SealLink JCS.
pub fn parse_strict_ijson_object(raw: &[u8]) -> Result<Map<String, Value>, &'static str> {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("WIRE_SIGNATURE");
    }
    let s = std::str::from_utf8(raw).map_err(|_| "WIRE_SIGNATURE")?;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    skip_ws(bytes, &mut i);
    if i >= bytes.len() || bytes[i] != b'{' {
        return Err("WIRE_SIGNATURE");
    }
    let val = parse_ijson_val(bytes, &mut i, 0)?;
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err("WIRE_SIGNATURE");
    }
    match val {
        Value::Object(map) => Ok(map),
        _ => Err("WIRE_SIGNATURE"),
    }
}

fn parse_ijson_val(bytes: &[u8], i: &mut usize, depth: usize) -> Result<Value, &'static str> {
    if depth > 64 {
        return Err("WIRE_SIGNATURE");
    }
    skip_ws(bytes, i);
    if *i >= bytes.len() {
        return Err("WIRE_SIGNATURE");
    }
    match bytes[*i] {
        b'{' => {
            *i += 1;
            let mut map = Map::new();
            let mut seen: HashSet<Vec<u16>> = HashSet::new();
            skip_ws(bytes, i);
            if *i < bytes.len() && bytes[*i] == b'}' {
                *i += 1;
                return Ok(Value::Object(map));
            }
            loop {
                skip_ws(bytes, i);
                let rs = parse_json_string(bytes, i).map_err(|_| "WIRE_SIGNATURE")?;
                if rs.has_unpaired_surrogate {
                    return Err("WIRE_SIGNATURE");
                }
                if !seen.insert(rs.utf16) {
                    return Err("WIRE_SIGNATURE");
                }
                let k = rs.text.ok_or("WIRE_SIGNATURE")?;
                skip_ws(bytes, i);
                if *i >= bytes.len() || bytes[*i] != b':' {
                    return Err("WIRE_SIGNATURE");
                }
                *i += 1;
                let v = parse_ijson_val(bytes, i, depth + 1)?;
                map.insert(k, v);
                skip_ws(bytes, i);
                if *i >= bytes.len() {
                    return Err("WIRE_SIGNATURE");
                }
                match bytes[*i] {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        break;
                    }
                    _ => return Err("WIRE_SIGNATURE"),
                }
            }
            Ok(Value::Object(map))
        }
        b'[' => {
            *i += 1;
            let mut arr = Vec::new();
            skip_ws(bytes, i);
            if *i < bytes.len() && bytes[*i] == b']' {
                *i += 1;
                return Ok(Value::Array(arr));
            }
            loop {
                let v = parse_ijson_val(bytes, i, depth + 1)?;
                arr.push(v);
                skip_ws(bytes, i);
                if *i >= bytes.len() {
                    return Err("WIRE_SIGNATURE");
                }
                match bytes[*i] {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        break;
                    }
                    _ => return Err("WIRE_SIGNATURE"),
                }
            }
            Ok(Value::Array(arr))
        }
        b'"' => {
            let rs = parse_json_string(bytes, i).map_err(|_| "WIRE_SIGNATURE")?;
            if rs.has_unpaired_surrogate {
                return Err("WIRE_SIGNATURE");
            }
            Ok(Value::String(rs.text.ok_or("WIRE_SIGNATURE")?))
        }
        b't' => {
            if bytes[*i..].starts_with(b"true") {
                *i += 4;
                Ok(Value::Bool(true))
            } else {
                Err("WIRE_SIGNATURE")
            }
        }
        b'f' => {
            if bytes[*i..].starts_with(b"false") {
                *i += 5;
                Ok(Value::Bool(false))
            } else {
                Err("WIRE_SIGNATURE")
            }
        }
        b'n' => {
            if bytes[*i..].starts_with(b"null") {
                *i += 4;
                Ok(Value::Null)
            } else {
                Err("WIRE_SIGNATURE")
            }
        }
        b'-' | b'0'..=b'9' => {
            let start = *i;
            if bytes[*i] == b'-' {
                *i += 1;
            }
            if *i >= bytes.len() {
                return Err("WIRE_SIGNATURE");
            }
            if bytes[*i] == b'0' {
                *i += 1;
            } else if (b'1'..=b'9').contains(&bytes[*i]) {
                while *i < bytes.len() && bytes[*i].is_ascii_digit() {
                    *i += 1;
                }
            } else {
                return Err("WIRE_SIGNATURE");
            }
            let mut is_float = false;
            if *i < bytes.len() && bytes[*i] == b'.' {
                is_float = true;
                *i += 1;
                if *i >= bytes.len() || !bytes[*i].is_ascii_digit() {
                    return Err("WIRE_SIGNATURE");
                }
                while *i < bytes.len() && bytes[*i].is_ascii_digit() {
                    *i += 1;
                }
            }
            if *i < bytes.len() && (bytes[*i] == b'e' || bytes[*i] == b'E') {
                is_float = true;
                *i += 1;
                if *i < bytes.len() && (bytes[*i] == b'+' || bytes[*i] == b'-') {
                    *i += 1;
                }
                if *i >= bytes.len() || !bytes[*i].is_ascii_digit() {
                    return Err("WIRE_SIGNATURE");
                }
                while *i < bytes.len() && bytes[*i].is_ascii_digit() {
                    *i += 1;
                }
            }
            let tok = std::str::from_utf8(&bytes[start..*i]).map_err(|_| "WIRE_SIGNATURE")?;
            if !is_float {
                if let Ok(v) = tok.parse::<i64>() {
                    return Ok(Value::Number(Number::from(v)));
                }
                if let Ok(v) = tok.parse::<u64>() {
                    return Ok(Value::Number(Number::from(v)));
                }
            }
            let f: f64 = tok.parse().map_err(|_| "WIRE_SIGNATURE")?;
            if !f.is_finite() {
                return Err("WIRE_SIGNATURE");
            }
            Number::from_f64(f)
                .map(Value::Number)
                .ok_or("WIRE_SIGNATURE")
        }
        _ => Err("WIRE_SIGNATURE"),
    }
}
