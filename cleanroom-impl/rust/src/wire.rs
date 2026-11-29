//! Deterministic wire validation pipeline (SPEC-01 §7, SL-WIRE-018), Steps 1–9b.

use crate::crypto::{self, Alg, Fido2Alg, Fido2Ctx};
use crate::hash::{signing_digest, tagged_parts, unhex, H32};
use crate::json::{cmp_utf16, jcs, Map, Value, MAX_UINT53};
use crate::registry::Registry;
use crate::schema::{at_path, Seg, Tag};
use crate::script::{self, Code};
use std::cmp::Ordering;
use std::collections::BTreeSet;

pub const GLOBAL_MAX_BYTES: usize = 1_048_576;
pub const MAX_DEPTH: usize = 16;

#[derive(Clone, Debug, Default)]
pub struct Modules(pub BTreeSet<String>);

impl Modules {
    pub fn core() -> Modules {
        let mut s = BTreeSet::new();
        s.insert("core".to_string());
        Modules(s)
    }
    pub fn from_list(l: &[&str]) -> Modules {
        Modules(l.iter().map(|s| s.to_string()).collect())
    }
    pub fn has(&self, m: &str) -> bool {
        m == "core" || self.0.contains(m)
    }
}

pub struct WireCfg<'a> {
    pub reg: &'a Registry,
    pub modules: &'a Modules,
    pub allowed_fido2_origins: &'a [String],
    /// Overrides the Step 1 global pre-parse ceiling (and caps the Step 7 per-type ceiling).
    pub max_bytes_override: Option<usize>,
    pub expected_type: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub struct Parsed {
    pub value: Value,
    pub type_name: String,
    pub tags: Vec<Tag>,
}

// ---------------------------------------------------------------------------------------------
// Steps 1–5: strict lexical / syntactic layer
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Flags {
    dup: bool,
    null: bool,
    badnum: bool,
    badstr: bool,
    /// Key paths of string VALUES that contain U+000A.
    lf_paths: Vec<Vec<String>>,
}

struct Lx<'a> {
    b: &'a [u8],
    i: usize,
    f: Flags,
    path: Vec<String>,
}

const J: Code = "WIRE_JSON";

impl<'a> Lx<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<Value, Code> {
        self.ws();
        let c = *self.b.get(self.i).ok_or(J)?;
        match c {
            b'{' => {
                self.i += 1;
                let mut m = Map::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Value::Obj(m));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return Err(J);
                    }
                    let (k, had_lf) = self.string()?;
                    if had_lf {
                        self.f.badstr = true; // LF is never permitted in member names
                    }
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return Err(J);
                    }
                    self.i += 1;
                    self.path.push(k.clone());
                    let v = self.value()?;
                    self.path.pop();
                    if m.contains_key(&k) {
                        self.f.dup = true;
                    }
                    m.insert(k, v);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Obj(m));
                        }
                        _ => return Err(J),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Value::Arr(a));
                }
                self.path.push("[]".to_string());
                loop {
                    let v = self.value()?;
                    a.push(v);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            self.path.pop();
                            return Ok(Value::Arr(a));
                        }
                        _ => return Err(J),
                    }
                }
            }
            b'"' => {
                let (s, had_lf) = self.string()?;
                if had_lf {
                    self.f.lf_paths.push(self.path.clone());
                }
                Ok(Value::Str(s))
            }
            b't' => self.lit(b"true", Value::Bool(true)),
            b'f' => self.lit(b"false", Value::Bool(false)),
            b'n' => {
                let v = self.lit(b"null", Value::Null)?;
                self.f.null = true;
                Ok(v)
            }
            b'0'..=b'9' | b'-' | b'+' | b'.' => self.number(),
            _ => Err(J),
        }
    }

    fn lit(&mut self, w: &[u8], v: Value) -> Result<Value, Code> {
        if self.b.len() >= self.i + w.len() && &self.b[self.i..self.i + w.len()] == w {
            self.i += w.len();
            Ok(v)
        } else {
            Err(J)
        }
    }

    /// Numeric-ish token: maximal run over `[0-9+-.eE]`. A run without any ASCII digit is not a
    /// number at all (`-Infinity`, bare `-`) => WIRE_JSON. Anything that is not a canonical
    /// uint53 is a deferred WIRE_NUMBER.
    fn number(&mut self) -> Result<Value, Code> {
        let start = self.i;
        while self.i < self.b.len()
            && matches!(self.b[self.i], b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E')
        {
            self.i += 1;
        }
        let tok = &self.b[start..self.i];
        if !tok.iter().any(|c| c.is_ascii_digit()) {
            return Err(J);
        }
        let canonical = tok.iter().all(|c| c.is_ascii_digit())
            && (tok.len() == 1 || tok[0] != b'0')
            && tok.len() <= 16;
        if canonical {
            let v: u64 = std::str::from_utf8(tok).unwrap().parse().unwrap();
            if v <= MAX_UINT53 {
                return Ok(Value::Int(v));
            }
        }
        self.f.badnum = true;
        Ok(Value::Int(0))
    }

    fn hex4(&mut self) -> Result<u16, Code> {
        if self.i + 4 > self.b.len() {
            return Err(J);
        }
        let mut v: u16 = 0;
        for k in 0..4 {
            let c = self.b[self.i + k];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(J),
            };
            v = (v << 4) | d as u16;
        }
        self.i += 4;
        Ok(v)
    }

    fn push_scalar(&mut self, out: &mut String, cp: u32, had_lf: &mut bool) {
        if cp == 0x0a {
            *had_lf = true;
        } else if cp < 0x20 || (0x7f..=0x9f).contains(&cp) {
            self.f.badstr = true;
        }
        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
    }

    /// Returns (decoded string, contains LF).
    fn string(&mut self) -> Result<(String, bool), Code> {
        self.i += 1;
        let mut out = String::new();
        let mut had_lf = false;
        loop {
            let c = *self.b.get(self.i).ok_or(J)?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok((out, had_lf));
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.b.get(self.i).ok_or(J)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => self.push_scalar(&mut out, 0x08, &mut had_lf),
                        b'f' => self.push_scalar(&mut out, 0x0c, &mut had_lf),
                        b'n' => self.push_scalar(&mut out, 0x0a, &mut had_lf),
                        b'r' => self.push_scalar(&mut out, 0x0d, &mut had_lf),
                        b't' => self.push_scalar(&mut out, 0x09, &mut had_lf),
                        b'u' => {
                            let u = self.hex4()?;
                            if (0xD800..0xDC00).contains(&u) {
                                let save = self.i;
                                let mut paired = false;
                                if self.b.get(self.i) == Some(&b'\\') && self.b.get(self.i + 1) == Some(&b'u') {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let cp = 0x10000 + (((u as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00);
                                        out.push(char::from_u32(cp).unwrap());
                                        paired = true;
                                    } else {
                                        self.i = save;
                                    }
                                }
                                if !paired {
                                    self.f.badstr = true;
                                    out.push('\u{fffd}');
                                }
                            } else if (0xDC00..0xE000).contains(&u) {
                                self.f.badstr = true;
                                out.push('\u{fffd}');
                            } else {
                                self.push_scalar(&mut out, u as u32, &mut had_lf);
                            }
                        }
                        _ => return Err(J),
                    }
                }
                0x00..=0x1f => return Err(J), // unescaped control byte is not RFC 8259 JSON
                _ => {
                    let len = crate::json::utf8_len(c);
                    let s = std::str::from_utf8(&self.b[self.i..self.i + len]).map_err(|_| J)?;
                    let cp = s.chars().next().unwrap() as u32;
                    self.i += len;
                    self.push_scalar(&mut out, cp, &mut had_lf);
                }
            }
        }
    }
}

/// Iterative, string-aware lexical container depth scan (Step 2 / 4a).
fn lexical_depth_exceeds(b: &[u8]) -> bool {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for &c in b {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Root `type` (unsigned) or `payload.type` (signed envelope), without registry lookup.
fn peek_type(v: &Value) -> Option<&str> {
    if let Some(t) = v.get("type") {
        return t.as_str();
    }
    v.get("payload").and_then(|p| p.get("type")).and_then(|t| t.as_str())
}

/// The exact four `x-seallink-allow-lf` paths (SL-WIRE-005).
fn lf_allowed(ty: Option<&str>, path: &[String], clause_ctx: bool) -> bool {
    let p: Vec<&str> = path.iter().map(|s| s.as_str()).collect();
    match ty {
        Some("seallink-grant/1") => p == ["payload", "terms_text"] || p == ["terms_text"],
        Some("seallink-termination/1") => p == ["payload", "reason"] || p == ["reason"],
        Some("seallink-card/1") => p == ["role"],
        None => clause_ctx && p == ["text"],
        _ => false,
    }
}

fn tree_depth_exceeds(v: &Value, depth: usize) -> bool {
    match v {
        Value::Obj(o) => depth + 1 > MAX_DEPTH || o.values().any(|x| tree_depth_exceeds(x, depth + 1)),
        Value::Arr(a) => depth + 1 > MAX_DEPTH || a.iter().any(|x| tree_depth_exceeds(x, depth + 1)),
        _ => false,
    }
}

/// Steps 1–5 on raw bytes. `clause_ctx` enables the standalone `ClauseObject.text` LF path.
pub fn parse_canonical(bytes: &[u8], max_global: usize, clause_ctx: bool) -> Result<Value, Code> {
    // Step 1
    if bytes.len() > max_global {
        return Err("WIRE_SIZE");
    }
    // Step 2
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) || std::str::from_utf8(bytes).is_err() {
        return Err(J);
    }
    if lexical_depth_exceeds(bytes) {
        return Err("WIRE_SIZE");
    }
    if bytes.first() != Some(&b'{') {
        return Err(J);
    }
    let mut lx = Lx {
        b: bytes,
        i: 0,
        f: Flags::default(),
        path: Vec::new(),
    };
    let v = lx.value()?;
    if lx.i != bytes.len() {
        return Err(J);
    }
    // Step 3
    if lx.f.dup {
        return Err("WIRE_DUPLICATE");
    }
    // Step 4
    if lx.f.null {
        return Err("WIRE_VALUE");
    }
    if lx.f.badnum {
        return Err("WIRE_NUMBER");
    }
    if lx.f.badstr {
        return Err("WIRE_STRING");
    }
    let ty = peek_type(&v);
    if lx.f.lf_paths.iter().any(|p| !lf_allowed(ty, p, clause_ctx)) {
        return Err("WIRE_STRING");
    }
    // Step 5
    if jcs(&v) != bytes {
        return Err("WIRE_NOT_CANONICAL");
    }
    Ok(v)
}

/// Step 4 equivalent over an already-decoded tree (object-form presentation).
fn scan_tree(v: &Value, path: &mut Vec<String>, f: &mut Flags) {
    fn chk(s: &str, f: &mut Flags) -> bool {
        let mut lf = false;
        for ch in s.chars() {
            let cp = ch as u32;
            if cp == 0x0a {
                lf = true;
            } else if cp < 0x20 || (0x7f..=0x9f).contains(&cp) {
                f.badstr = true;
            }
        }
        lf
    }
    match v {
        Value::Null => f.null = true,
        Value::Num(_) => f.badnum = true,
        Value::Int(i) => {
            if *i > MAX_UINT53 {
                f.badnum = true;
            }
        }
        Value::Str(s) => {
            if chk(s, f) {
                f.lf_paths.push(path.clone());
            }
        }
        Value::Arr(a) => {
            path.push("[]".to_string());
            for x in a {
                scan_tree(x, path, f);
            }
            path.pop();
        }
        Value::Obj(o) => {
            for (k, x) in o {
                if chk(k, f) {
                    f.badstr = true;
                }
                path.push(k.clone());
                scan_tree(x, path, f);
                path.pop();
            }
        }
        Value::Bool(_) => {}
    }
}

// ---------------------------------------------------------------------------------------------
// Steps 6–9b
// ---------------------------------------------------------------------------------------------

/// Step 6 type identification.
fn identify_type<'v>(v: &'v Value) -> Result<&'v str, Code> {
    if let Some(t) = v.get("type") {
        return t.as_str().ok_or("WIRE_TYPE");
    }
    match v.get("payload") {
        Some(Value::Obj(p)) => p.get("type").and_then(|t| t.as_str()).ok_or("WIRE_TYPE"),
        Some(_) => Err("WIRE_MEMBER"),
        None => Err("WIRE_TYPE"),
    }
}

/// Optional module that owns an object (type or discriminated sub-kind), Step 7b.
pub fn owning_module(reg: &Registry, ty: &str, v: &Value) -> String {
    let p = crate::hash::payload_of(v);
    match ty {
        "seallink-statement/1" => {
            if matches!(p.str_at("statement_kind"), Some("migration-accept") | Some("migration-fence")) {
                return "service-migration".into();
            }
        }
        "seallink-assent/1" => {
            if p.str_at("target_type") == Some("seallink-migration/1") {
                return "service-migration".into();
            }
        }
        "seallink-owner-command/1" => {
            if p.str_at("command") == Some("approve-pii-disclosure") {
                return "federated-screening".into();
            }
        }
        _ => {}
    }
    reg.object_types
        .get(ty)
        .map(|t| t.module.clone())
        .unwrap_or_else(|| "core".into())
}

fn is_opaque_key(doc_type: &str, key: &str, path: &[Seg]) -> bool {
    match key {
        "claim_commitments" | "identity_commitments" | "arguments" | "params" => true,
        "claims" => doc_type == "seallink-credential/1" && path.len() <= 1,
        _ => false,
    }
}

/// Step 9a: any FIDO2 construct in the schema-validated object.
pub fn has_fido2_construct(doc_type: &str, v: &Value) -> bool {
    fn rec(doc_type: &str, v: &Value, path: &mut Vec<Seg>) -> bool {
        match v {
            Value::Obj(o) => {
                for (k, x) in o {
                    match (k.as_str(), x) {
                        ("alg", Value::Str(s)) | ("auth_alg", Value::Str(s))
                            if s == "fido2-es256" || s == "fido2-eddsa" =>
                        {
                            return true
                        }
                        ("presence", Value::Str(s)) | ("min_presence", Value::Str(s))
                            if s == "up" || s == "uv" =>
                        {
                            return true
                        }
                        ("authenticator_data_hex", _) | ("client_data_hex", _) => return true,
                        _ => {}
                    }
                    if is_opaque_key(doc_type, k, path) {
                        continue;
                    }
                    path.push(Seg::Key(k.clone()));
                    let r = rec(doc_type, x, path);
                    path.pop();
                    if r {
                        return true;
                    }
                }
                false
            }
            Value::Arr(a) => a.iter().enumerate().any(|(i, x)| {
                path.push(Seg::Idx(i));
                let r = rec(doc_type, x, path);
                path.pop();
                r
            }),
            _ => false,
        }
    }
    rec(doc_type, v, &mut Vec::new())
}

fn u64s(v: Option<&Value>) -> Option<u128> {
    v.and_then(|x| x.as_str()).and_then(|s| s.parse::<u128>().ok())
}

fn strictly_ascending_u64(a: &[Value]) -> bool {
    a.windows(2).all(|w| match (w[0].as_u64(), w[1].as_u64()) {
        (Some(x), Some(y)) => x < y,
        _ => false,
    })
}

/// `required(E) = max(min, ceil(num * revision_size / den))`.
pub fn quorum_required(q: &Value, revision_size: u64) -> Option<u64> {
    let (num, den, min) = (q.u64_at("num")?, q.u64_at("den")?, q.u64_at("min")?);
    if den == 0 {
        return None;
    }
    Some(min.max((num * revision_size + den - 1) / den))
}

pub const EVENT_CLASSES: [&str; 4] = ["routine_read", "effect_grant", "contract_assent", "custody_change"];

/// SL-ORIG-016 items 1–2 (integer part): quorum bounds/monotonicity and exact slot coverage.
pub fn guardian_integer_invariants(policy: &Value) -> Result<(), Code> {
    const E: Code = "WIRE_INTEGER";
    let rs = policy.u64_at("revision_size").ok_or(E)?;
    if let Some(qm) = policy.get("quorums") {
        let mut prev = 0u64;
        for c in EVENT_CLASSES {
            let q = qm.get(c).ok_or(E)?;
            let (num, den, min) = (
                q.u64_at("num").ok_or(E)?,
                q.u64_at("den").ok_or(E)?,
                q.u64_at("min").ok_or(E)?,
            );
            if !(1 <= num && num <= den && den <= 32) || !(1 <= min && min <= rs) {
                return Err(E);
            }
            let r = quorum_required(q, rs).ok_or(E)?;
            if r < prev {
                return Err(E);
            }
            prev = r;
        }
    }
    if let Some(slots) = policy.arr_at("slots") {
        if slots.len() as u64 != rs {
            return Err(E);
        }
        let mut seen = BTreeSet::new();
        for s in slots {
            let n = s.u64_at("slot").ok_or(E)?;
            if n < 1 || n > rs || !seen.insert(n) {
                return Err(E);
            }
        }
    }
    Ok(())
}

fn pass_integer(ty: &str, v: &Value) -> Result<(), Code> {
    const E: Code = "WIRE_INTEGER";
    let p = crate::hash::payload_of(v);
    match ty {
        "seallink-receipt/1" => {
            if let Some(ss) = p.arr_at("settlements") {
                for s in ss {
                    let (r, st, rl) = (u64s(s.get("reserved")), u64s(s.get("settled")), u64s(s.get("released")));
                    match (r, st, rl) {
                        (Some(r), Some(st), Some(rl)) if r == st + rl => {}
                        _ => return Err(E),
                    }
                }
            }
        }
        "seallink-contract/1" => {
            if let Some(w) = p.get("window") {
                if let (Some(nb), Some(na)) = (w.u64_at("not_before_height"), w.u64_at("not_after_height")) {
                    if na <= nb {
                        return Err(E);
                    }
                }
            }
            if let Some(idx) = p.arr_at("machine_clause_indices") {
                let n = p.arr_at("clause_commitments").map(|a| a.len()).unwrap_or(0) as u64;
                if !strictly_ascending_u64(idx) || idx.iter().any(|i| i.as_u64().map(|x| x >= n).unwrap_or(true)) {
                    return Err(E);
                }
            }
        }
        "seallink-notary/1" => {
            if p.str_at("act_kind") == Some("contract-ruling") {
                if let Some(idx) = p.path("details.disclosed_clause_indices").and_then(|x| x.as_arr()) {
                    if !strictly_ascending_u64(idx) {
                        return Err(E);
                    }
                }
            }
        }
        "seallink-grant/1" => {
            if let (Some(nb), Some(na)) = (p.u64_at("not_before_height"), p.u64_at("not_after_height")) {
                if na <= nb {
                    return Err(E);
                }
                if p.path_str("revocation.mode") == Some("window_only") && na - nb > 12 {
                    return Err(E);
                }
            }
        }
        "seallink-credential/1" => {
            if let (Some(nb), Some(na)) = (p.u64_at("not_before_height"), p.u64_at("not_after_height")) {
                if na <= nb {
                    return Err(E);
                }
            }
        }
        "seallink-origin/1" => {
            if let Some(gp) = p.get("guardian_policy") {
                guardian_integer_invariants(gp)?;
            }
        }
        "seallink-guardian-roster/1" => guardian_integer_invariants(p)?,
        _ => {}
    }
    Ok(())
}

fn valid_port(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 5
        && p.bytes().all(|c| c.is_ascii_digit())
        && !p.starts_with('0')
        && matches!(p.parse::<u32>(), Ok(v) if (1..=65535).contains(&v))
}

/// Split `host[:port]` (bracketed IPv6 aware); `None` if malformed.
fn split_host_port(auth: &str) -> Option<(&str, Option<&str>)> {
    if auth.is_empty() {
        return None;
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &auth[..end + 2];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?;
        return Some((host, Some(port)));
    }
    if auth.contains('[') || auth.contains(']') {
        return None;
    }
    match auth.rfind(':') {
        Some(i) => {
            if auth[..i].contains(':') {
                return None;
            }
            Some((&auth[..i], Some(&auth[i + 1..])))
        }
        None => Some((auth, None)),
    }
}

fn host_is_loopback_or_link_local(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Some(inner) = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        return inner == "::1" || inner.starts_with("fe8") || inner.starts_with("fe9") || inner.starts_with("fea") || inner.starts_with("feb");
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit())) {
        let o: Vec<u32> = parts.iter().filter_map(|p| p.parse().ok()).collect();
        if o.len() == 4 {
            return o[0] == 127 || (o[0] == 169 && o[1] == 254);
        }
    }
    false
}

/// Step 9b.2 per-scheme `LocatorUri` policy against `registry/locator-schemes.json`.
pub fn locator_ok(reg: &Registry, uri: &str) -> bool {
    let (scheme, rest) = match uri.find(':') {
        Some(i) => (&uri[..i], &uri[i + 1..]),
        None => return false,
    };
    if reg.forbidden_schemes.contains(scheme) {
        return false;
    }
    if !reg.allowed_schemes.contains(scheme) {
        return true; // unrecognized future scheme: wire-valid, never auto-fetched
    }
    let authority_of = |rest: &'_ str| -> Option<(String, String)> {
        let r = rest.strip_prefix("//")?;
        let (auth, path) = match r.find('/') {
            Some(i) => (&r[..i], &r[i..]),
            None => (r, ""),
        };
        Some((auth.to_string(), path.to_string()))
    };
    match scheme {
        "https" | "sftp" => {
            let (auth, _path) = match authority_of(rest) {
                Some(x) => x,
                None => return false,
            };
            if auth.contains('@') || auth.contains('?') || auth.contains('#') {
                return false;
            }
            let (host, port) = match split_host_port(&auth) {
                Some(x) => x,
                None => return false,
            };
            if let Some(p) = port {
                if !valid_port(p) {
                    return false;
                }
            }
            !host.is_empty() && !host_is_loopback_or_link_local(host)
        }
        "blossom" => {
            let (auth, path) = match authority_of(rest) {
                Some(x) => x,
                None => return false,
            };
            let (host, port) = match split_host_port(&auth) {
                Some(x) => x,
                None => return false,
            };
            if let Some(p) = port {
                if !valid_port(p) {
                    return false;
                }
            }
            if host.is_empty() || host_is_loopback_or_link_local(host) {
                return false;
            }
            path.len() == 65 && crate::hash::is_hex64(&path[1..])
        }
        "ipfs" => {
            let (auth, _path) = match authority_of(rest) {
                Some(x) => x,
                None => return false,
            };
            !auth.is_empty() && auth.bytes().all(|c| c.is_ascii_alphanumeric())
        }
        "nostr" => {
            ["nevent1", "naddr1", "note1", "npub1", "nprofile1"]
                .iter()
                .any(|p| rest.starts_with(p) && rest.len() > p.len())
                && rest.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9'))
        }
        "magnet" => {
            let q = match rest.strip_prefix('?') {
                Some(q) => q,
                None => return false,
            };
            let mut has_xt = false;
            for kv in q.split('&') {
                let (k, val) = match kv.find('=') {
                    Some(i) => (&kv[..i], &kv[i + 1..]),
                    None => (kv, ""),
                };
                let base = k.split('.').next().unwrap_or(k);
                if matches!(base, "tr" | "ws" | "xs" | "as") || k == "x.pe" {
                    return false;
                }
                if k == "xt" || base == "xt" {
                    if val.starts_with("urn:btmh:") || val.starts_with("urn:btih:") {
                        has_xt = true;
                    } else {
                        return false;
                    }
                }
            }
            has_xt
        }
        "seallink" => {
            let (auth, _path) = match authority_of(rest) {
                Some(x) => x,
                None => return false,
            };
            !auth.is_empty()
        }
        _ => true,
    }
}

fn def_name(tag: &Tag) -> &str {
    tag.def.rsplit('/').next().unwrap_or("")
}

fn pass_key(v: &Value, tags: &[Tag]) -> Result<(), Code> {
    let mut bad = false;
    for t in tags {
        let node = match at_path(v, &t.path) {
            Some(n) => n,
            None => continue,
        };
        let s = match node.as_str() {
            Some(s) => s,
            None => continue,
        };
        let b = unhex(s).unwrap_or_default();
        let ok = match def_name(t) {
            "XOnlyPubkey64" => crypto::xonly_valid(&b),
            "CompressedPubkey66" => crypto::secp_compressed_valid(&b),
            "P256Pubkey66" => crypto::p256_compressed_valid(&b),
            "Ed25519Pubkey64" => crypto::ed25519_pk_valid(&b),
            "X25519Pubkey64" => crypto::x25519_pk_valid(&b),
            _ => true,
        };
        if !ok {
            bad = true;
        }
    }
    if bad {
        Err("WIRE_KEY")
    } else {
        Ok(())
    }
}

fn policy_bounds_ok(pol: &Value) -> bool {
    let m = match pol.u64_at("m") {
        Some(m) => m as usize,
        None => return false,
    };
    let pks = match pol.arr_at("pks") {
        Some(p) => p,
        None => return false,
    };
    if m < 1 || m > pks.len() || pks.len() > 32 {
        return false;
    }
    pks.windows(2).all(|w| match (w[0].as_str(), w[1].as_str()) {
        (Some(a), Some(b)) => a < b,
        _ => false,
    })
}

pub struct SigCtx<'a> {
    pub allowed_fido2_origins: &'a [String],
    /// Require UV on FIDO2 assertions (entry presence == "uv").
    pub require_uv: bool,
}

/// Verify a `SignatureSet` / `DeviceSignatureSet` against `digest` under its own stated policy
/// (rules 1 and 3 of SL-WIRE-013; rule 4 policy binding is the caller's job).
pub fn verify_sigset(sigset: &Value, digest: &H32, ctx: &SigCtx) -> bool {
    let pol = match sigset.get("policy") {
        Some(p) => p,
        None => return false,
    };
    if !policy_bounds_ok(pol) {
        return false;
    }
    let alg = match Alg::from_wire(pol.str_at("alg")) {
        Some(a) => a,
        None => return false,
    };
    let pks: Vec<&str> = pol.arr_at("pks").unwrap().iter().filter_map(|x| x.as_str()).collect();
    let sigs = match sigset.arr_at("sigs") {
        Some(s) => s,
        None => return false,
    };
    let mut last: Option<&str> = None;
    let mut ok_count = 0usize;
    for e in sigs {
        let pk = match e.str_at("pk") {
            Some(p) => p,
            None => return false,
        };
        if let Some(l) = last {
            if pk <= l {
                return false;
            }
        }
        last = Some(pk);
        if !pks.contains(&pk) {
            return false;
        }
        let pkb = match unhex(pk) {
            Some(b) => b,
            None => return false,
        };
        let sig = match e.str_at("sig").and_then(unhex) {
            Some(b) => b,
            None => return false,
        };
        let good = match alg {
            Alg::Bip340 => crypto::bip340_verify(&pkb, digest, &sig),
            Alg::P256 => crypto::p256_verify_prehash(&pkb, digest, &sig),
            Alg::Ed25519 => crypto::ed25519_verify(&pkb, digest, &sig),
            Alg::SshEd25519 => crypto::ssh_ed25519_verify(&pkb, digest, &sig),
            Alg::Fido2Es256 | Alg::Fido2EdDsa => {
                let ad = match e.str_at("authenticator_data_hex").and_then(unhex) {
                    Some(b) => b,
                    None => return false,
                };
                let cd = match e.str_at("client_data_hex").and_then(unhex) {
                    Some(b) => b,
                    None => return false,
                };
                let rp = match pol.str_at("rp_id") {
                    Some(r) => r,
                    None => return false,
                };
                let fctx = Fido2Ctx {
                    rp_id: rp,
                    require_uv: ctx.require_uv,
                    allowed_origins: ctx.allowed_fido2_origins,
                };
                let fa = if alg == Alg::Fido2Es256 { Fido2Alg::Es256 } else { Fido2Alg::EdDsa };
                crypto::fido2_verify(fa, &pkb, digest, &sig, &ad, &cd, &fctx)
            }
        };
        if !good {
            return false;
        }
        ok_count += 1;
    }
    ok_count >= pol.u64_at("m").unwrap_or(u64::MAX) as usize
}

/// Slot-bound guardian approval digest (SL-WIRE-013 rule 5).
pub fn approval_digest(payload_digest: &H32, slot: u32, guardian_name: &str) -> H32 {
    tagged_parts(
        "seallink-guardian-approval/1",
        &[payload_digest, &slot.to_be_bytes(), guardian_name.as_bytes()],
    )
}

fn pass_signature(cfg: &WireCfg, ty: &str, v: &Value, tags: &[Tag]) -> Result<(), Code> {
    const E: Code = "WIRE_SIGNATURE";
    for t in tags {
        if matches!(def_name(t), "ThresholdPolicy" | "DeviceThresholdPolicy") {
            if let Some(p) = at_path(v, &t.path) {
                if !policy_bounds_ok(p) {
                    return Err(E);
                }
            }
        }
    }
    let payload = match v.get("payload") {
        Some(p) if crate::hash::is_envelope(v) => p,
        _ => return Ok(()),
    };
    let digest = signing_digest(payload);
    let sctx = SigCtx {
        allowed_fido2_origins: cfg.allowed_fido2_origins,
        require_uv: false,
    };
    if let Some(ss) = v.get("signatures") {
        if matches!(ty, "seallink-auth-challenge/1" | "seallink-auth-upgrade/1") {
            let alg = ss.path_str("policy.alg");
            if matches!(alg, Some("fido2-es256") | Some("fido2-eddsa"))
                && payload.str_at("rp_id") != ss.path_str("policy.rp_id")
            {
                return Err(E);
            }
        }
        if !verify_sigset(ss, &digest, &sctx) {
            return Err(E);
        }
    }
    if let Some(ga) = v.arr_at("guardian_approvals") {
        let mut last = 0u64;
        for e in ga {
            let slot = e.u64_at("slot").ok_or(E)?;
            if slot <= last {
                return Err(E);
            }
            last = slot;
        }
    }
    Ok(())
}

fn utf16_sorted_strict(a: &[Value]) -> bool {
    a.windows(2).all(|w| match (w[0].as_str(), w[1].as_str()) {
        (Some(x), Some(y)) => cmp_utf16(x, y) == Ordering::Less,
        _ => false,
    })
}

fn pass_constraint(cfg: &WireCfg, v: &Value, tags: &[Tag]) -> Result<(), Code> {
    const E: Code = "WIRE_CONSTRAINT";
    let mut quota_groups: std::collections::BTreeMap<Vec<Seg>, Vec<&Value>> = Default::default();
    for t in tags {
        let node = match at_path(v, &t.path) {
            Some(n) => n,
            None => continue,
        };
        match def_name(t) {
            "ConstraintPredicate" => {
                for op in ["in", "not_in"] {
                    if let Some(a) = node.arr_at(op) {
                        if !utf16_sorted_strict(a) {
                            return Err(E);
                        }
                    }
                }
                if let Some(r) = node.arr_at("range") {
                    match (u64s(r.first()), u64s(r.get(1))) {
                        (Some(lo), Some(hi)) if lo <= hi => {}
                        _ => return Err(E),
                    }
                }
            }
            "Capability" => {
                if let Some(prof) = node.str_at("action").and_then(|a| cfg.reg.action(a)) {
                    if let Some(Value::Obj(w)) = node.get("where") {
                        let allowed = prof.raw.get("allowed_where_predicates");
                        for (arg, pred) in w {
                            let ops = allowed.and_then(|a| a.arr_at(arg));
                            if let Value::Obj(po) = pred {
                                for op in po.keys() {
                                    let ok = ops
                                        .map(|l| l.iter().any(|x| x.as_str() == Some(op.as_str())))
                                        .unwrap_or(false);
                                    if !ok {
                                        return Err(E);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "Quota" => {
                let mut parent = t.path.clone();
                parent.pop();
                quota_groups.entry(parent).or_default().push(node);
            }
            _ => {}
        }
    }
    for (_p, qs) in quota_groups {
        let mut seen = BTreeSet::new();
        for q in qs {
            let key = (
                q.str_at("kind").unwrap_or("").to_string(),
                q.str_at("resource").unwrap_or("").to_string(),
                q.str_at("unit").unwrap_or("").to_string(),
                q.str_at("window").unwrap_or("").to_string(),
            );
            if !seen.insert(key) {
                return Err(E);
            }
        }
    }
    Ok(())
}

fn pass_script(ty: &str, v: &Value, tags: &[Tag]) -> Result<(), Code> {
    const E: Code = "CHAIN_SCRIPT_UNSUPPORTED";
    for t in tags {
        let node = match at_path(v, &t.path) {
            Some(n) => n,
            None => continue,
        };
        match def_name(t) {
            "ScriptPolicy" | "OwnerScriptPolicy" | "ContractSealScriptPolicy" | "P2wpkhScriptPolicy"
            | "SingleUseScriptPolicy" => {
                if script::compile_policy(node).is_err() {
                    return Err(E);
                }
            }
            "BranchKeySpec" => {
                match script::branch_spec(node) {
                    Ok(script::Branch::Multi(_, ks)) => {
                        for i in 0..ks.len() {
                            for j in 0..i {
                                if ks[i][1..] == ks[j][1..] {
                                    return Err(E);
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => return Err(E),
                }
            }
            _ => {}
        }
    }
    if ty == "seallink-tier2-name-history/1" {
        let pols = [
            v.get("cursor_owner_policy"),
            v.path("next_cursor.owner_policy"),
            v.get("final_owner_policy"),
        ];
        for p in pols.into_iter().flatten() {
            if !matches!(p.str_at("kind"), Some("key") | Some("multisig")) {
                return Err(E);
            }
        }
    }
    Ok(())
}

/// Step 8 cross-field structural membership invariants.
fn cross_field(reg: &Registry, ty: &str, v: &Value) -> Result<(), Code> {
    const E: Code = "WIRE_MEMBER";
    let p = crate::hash::payload_of(v);
    match ty {
        "seallink-receipt/1" => {
            if let Some(rc) = p.str_at("refusal_code") {
                if !reg.refusal_codes.contains(rc) {
                    return Err(E);
                }
            }
        }
        "seallink-contract/1" => {
            if let Some(parties) = p.arr_at("parties") {
                let mut seen = BTreeSet::new();
                for x in parties {
                    if let Some(id) = x.str_at("party_id") {
                        if !seen.insert(id) {
                            return Err(E);
                        }
                    }
                }
            }
        }
        "seallink-notary/1" => {
            if p.str_at("act_kind") == Some("contract-ruling")
                && p.str_at("target_sha256") != p.path_str("details.contract_id")
            {
                return Err(E);
            }
        }
        "seallink-journal-entry/1" => {
            // SPEC-GAPS G-019: not listed in SPEC-01 §7 Step 8, required by vector
            // d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse.
            if p.str_at("kind") == Some("settlement") && p.path_str("body.outcome") == Some("uncertain") {
                if let Some(ss) = p.path("body.settlements").and_then(|x| x.as_arr()) {
                    if ss.iter().any(|x| x.str_at("released") != Some("0")) {
                        return Err(E);
                    }
                }
            }
        }
        "seallink-manifest/1" => {
            if let Some(ps) = p.arr_at("providers") {
                let mut seen = BTreeSet::new();
                for x in ps {
                    let k = (x.str_at("service_type").unwrap_or(""), x.str_at("label").unwrap_or(""));
                    if !seen.insert(k) {
                        return Err(E);
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Steps 6–9b over a decoded tree whose canonical byte length is `nbytes`.
fn semantic(cfg: &WireCfg, v: Value, nbytes: usize) -> Result<Parsed, Code> {
    // Step 6
    let ty = identify_type(&v)?.to_string();
    let ot = cfg.reg.object_types.get(&ty).ok_or("WIRE_TYPE")?;
    if let Some(exp) = cfg.expected_type {
        if exp != ty {
            return Err("WIRE_TYPE");
        }
    }
    // Step 7
    let mut limit = ot.max_bytes;
    if let Some(o) = cfg.max_bytes_override {
        limit = limit.min(o);
    }
    if nbytes > limit {
        return Err("WIRE_SIZE");
    }
    // Step 7b
    let module = owning_module(cfg.reg, &ty, &v);
    if !cfg.modules.has(&module) {
        return Err("ACTION_UNSUPPORTED");
    }
    // Step 8
    let tags = cfg.reg.schemas.validate(&ot.schema, &v).map_err(|_| "WIRE_MEMBER")?;
    cross_field(cfg.reg, &ty, &v)?;
    // Step 9a
    if !cfg.modules.has("webauthn-fido2") && has_fido2_construct(&ty, &v) {
        return Err("ACTION_UNSUPPORTED");
    }
    // Step 9b
    pass_integer(&ty, &v)?;
    for t in &tags {
        if def_name(t) == "LocatorUri" {
            if let Some(s) = at_path(&v, &t.path).and_then(|n| n.as_str()) {
                if !locator_ok(cfg.reg, s) {
                    return Err("WIRE_STRING");
                }
            }
        }
    }
    pass_key(&v, &tags)?;
    pass_signature(cfg, &ty, &v, &tags)?;
    pass_constraint(cfg, &v, &tags)?;
    pass_script(&ty, &v, &tags)?;
    Ok(Parsed {
        value: v,
        type_name: ty,
        tags,
    })
}

/// Full Steps 1–9b over raw wire bytes.
pub fn verify_wire_bytes(cfg: &WireCfg, bytes: &[u8]) -> Result<Parsed, Code> {
    let max_global = cfg.max_bytes_override.unwrap_or(GLOBAL_MAX_BYTES);
    let v = parse_canonical(bytes, max_global, false)?;
    semantic(cfg, v, bytes.len())
}

/// Object-form presentation (already-decoded tree): Step 4 scan + Steps 6–9b over `JCS(obj)`.
pub fn verify_object_wire(cfg: &WireCfg, obj: &Value) -> Result<Parsed, Code> {
    if !obj.is_obj() {
        return Err(J);
    }
    if tree_depth_exceeds(obj, 0) {
        return Err("WIRE_SIZE");
    }
    let mut f = Flags::default();
    scan_tree(obj, &mut Vec::new(), &mut f);
    if f.null {
        return Err("WIRE_VALUE");
    }
    if f.badnum {
        return Err("WIRE_NUMBER");
    }
    if f.badstr {
        return Err("WIRE_STRING");
    }
    let ty = peek_type(obj);
    if f.lf_paths.iter().any(|p| !lf_allowed(ty, p, false)) {
        return Err("WIRE_STRING");
    }
    let bytes = jcs(obj);
    if bytes.len() > cfg.max_bytes_override.unwrap_or(GLOBAL_MAX_BYTES) {
        return Err("WIRE_SIZE");
    }
    semantic(cfg, obj.clone(), bytes.len())
}

/// Validate an untyped fragment against an explicit schema reference (Step 4 scan + Step 8 +
/// key/script semantic passes). Used for name values, clause objects, and set entries embedded
/// in presentation bundles.
pub fn verify_fragment(reg: &Registry, schema_ref: &str, obj: &Value) -> Result<Vec<Tag>, Code> {
    let mut f = Flags::default();
    scan_tree(obj, &mut Vec::new(), &mut f);
    if f.null {
        return Err("WIRE_VALUE");
    }
    if f.badnum {
        return Err("WIRE_NUMBER");
    }
    if f.badstr || !f.lf_paths.is_empty() {
        return Err("WIRE_STRING");
    }
    let tags = reg.schemas.validate(schema_ref, obj).map_err(|_| "WIRE_MEMBER")?;
    pass_key(obj, &tags)?;
    for t in &tags {
        if matches!(def_name(t), "ThresholdPolicy" | "DeviceThresholdPolicy") {
            if let Some(p) = at_path(obj, &t.path) {
                if !policy_bounds_ok(p) {
                    return Err("WIRE_SIGNATURE");
                }
            }
        }
    }
    pass_script("", obj, &tags)?;
    Ok(tags)
}
