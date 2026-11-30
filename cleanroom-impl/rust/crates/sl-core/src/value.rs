//! Exact JSON value model.
//!
//! * Numbers never pass through `f64`: a non-negative integer that fits `u64` is
//!   stored as [`Number::UInt`]; every other RFC 8259 number token (negative,
//!   fraction, exponent, or wider than `u64`) is kept verbatim as
//!   [`Number::Raw`].
//! * Objects are a [`Map`] kept sorted in RFC 8785 order (UTF-16 code units)
//!   with unique keys, so iteration order is the canonical JCS order and
//!   serialization is a straight walk.
//! * `Debug` and `Display` both print canonical JCS text.

use std::cmp::Ordering;
use std::fmt;

/// Exact JSON number.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Number {
    /// Non-negative integer `<= u64::MAX` (canonical decimal form).
    UInt(u64),
    /// Any other valid RFC 8259 number token, stored verbatim.
    Raw(String),
}

impl Number {
    /// Largest `uint53` value, `2^53 - 1`.
    pub const MAX_UINT53: u64 = 9_007_199_254_740_991;

    /// Build from a lexical RFC 8259 number token (assumed syntactically valid).
    pub fn from_token(tok: &str) -> Number {
        let b = tok.as_bytes();
        if !b.is_empty() && b.iter().all(|c| c.is_ascii_digit()) && (b.len() == 1 || b[0] != b'0') {
            if let Ok(v) = tok.parse::<u64>() {
                return Number::UInt(v);
            }
        }
        Number::Raw(tok.to_string())
    }

    /// The value as `u64` if it is an exact non-negative integer that fits.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Number::UInt(v) => Some(*v),
            Number::Raw(s) => {
                let d = Decimal::parse(s)?;
                d.to_u128().and_then(|v| u64::try_from(v).ok())
            }
        }
    }

    /// The value as `i64` if it is an exact integer that fits.
    pub fn as_i64(&self) -> Option<i64> {
        self.as_i128().and_then(|v| i64::try_from(v).ok())
    }

    /// The value as `u128` if it is an exact non-negative integer that fits.
    pub fn as_u128(&self) -> Option<u128> {
        match self {
            Number::UInt(v) => Some(*v as u128),
            Number::Raw(s) => Decimal::parse(s)?.to_u128(),
        }
    }

    /// The value as `i128` if it is an exact integer that fits.
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Number::UInt(v) => Some(*v as i128),
            Number::Raw(s) => Decimal::parse(s)?.to_i128(),
        }
    }

    /// `true` iff this is a `uint53` (`0 ..= 2^53-1`) in canonical form.
    pub fn is_uint53(&self) -> bool {
        matches!(self, Number::UInt(v) if *v <= Self::MAX_UINT53)
    }

    /// `true` iff the number is mathematically an integer (JSON Schema `integer`).
    pub fn is_integer(&self) -> bool {
        match self {
            Number::UInt(_) => true,
            Number::Raw(s) => Decimal::parse(s).map(|d| d.is_integer()).unwrap_or(false),
        }
    }

    /// Exact mathematical comparison (`None` only for unparsable raw tokens).
    pub fn cmp_value(&self, other: &Number) -> Option<Ordering> {
        if let (Number::UInt(a), Number::UInt(b)) = (self, other) {
            return Some(a.cmp(b));
        }
        let a = self.decimal()?;
        let b = other.decimal()?;
        Some(a.cmp(&b))
    }

    /// Exact mathematical equality (`1 == 1.0 == 10e-1`).
    pub fn eq_value(&self, other: &Number) -> bool {
        self.cmp_value(other) == Some(Ordering::Equal)
    }

    fn decimal(&self) -> Option<Decimal> {
        match self {
            Number::UInt(v) => Decimal::parse(&v.to_string()),
            Number::Raw(s) => Decimal::parse(s),
        }
    }

    /// The lexical token (canonical decimal for `UInt`).
    pub fn token(&self) -> String {
        match self {
            Number::UInt(v) => v.to_string(),
            Number::Raw(s) => s.clone(),
        }
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Number::UInt(v) => write!(f, "{v}"),
            Number::Raw(s) => f.write_str(s),
        }
    }
}

impl fmt::Debug for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Exact decimal `(-1)^neg * digits * 10^exp` with `digits` stripped of leading
/// and trailing zeros (zero is `digits == ""`). Used only for comparisons.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Decimal {
    neg: bool,
    digits: Vec<u8>,
    exp: i64,
}

impl Decimal {
    fn parse(tok: &str) -> Option<Decimal> {
        let b = tok.as_bytes();
        let mut i = 0;
        let neg = b.first() == Some(&b'-');
        if neg {
            i += 1;
        }
        let mut digits: Vec<u8> = Vec::new();
        let mut exp: i64 = 0;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            digits.push(b[i] - b'0');
            i += 1;
        }
        if i == start {
            return None;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            let fs = i;
            while i < b.len() && b[i].is_ascii_digit() {
                digits.push(b[i] - b'0');
                exp -= 1;
                i += 1;
            }
            if i == fs {
                return None;
            }
        }
        if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
            i += 1;
            let mut eneg = false;
            if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                eneg = b[i] == b'-';
                i += 1;
            }
            let es = i;
            let mut e: i64 = 0;
            while i < b.len() && b[i].is_ascii_digit() {
                e = e.saturating_mul(10).saturating_add((b[i] - b'0') as i64);
                i += 1;
            }
            if i == es {
                return None;
            }
            exp = exp.saturating_add(if eneg { -e } else { e });
        }
        if i != b.len() {
            return None;
        }
        // strip leading zeros
        let lead = digits.iter().take_while(|d| **d == 0).count();
        digits.drain(..lead);
        // strip trailing zeros
        while digits.last() == Some(&0) {
            digits.pop();
            exp = exp.saturating_add(1);
        }
        if digits.is_empty() {
            return Some(Decimal { neg: false, digits, exp: 0 });
        }
        Some(Decimal { neg, digits, exp })
    }

    fn is_integer(&self) -> bool {
        self.digits.is_empty() || self.exp >= 0
    }

    fn to_u128(&self) -> Option<u128> {
        if self.neg || !self.is_integer() {
            return None;
        }
        let mut v: u128 = 0;
        for d in &self.digits {
            v = v.checked_mul(10)?.checked_add(*d as u128)?;
        }
        for _ in 0..self.exp {
            v = v.checked_mul(10)?;
        }
        Some(v)
    }

    fn to_i128(&self) -> Option<i128> {
        let mag = Decimal { neg: false, digits: self.digits.clone(), exp: self.exp }.to_u128()?;
        if self.neg {
            if mag == (i128::MAX as u128) + 1 {
                Some(i128::MIN)
            } else {
                i128::try_from(mag).ok().map(|v| -v)
            }
        } else {
            i128::try_from(mag).ok()
        }
    }

    /// Magnitude order of the leading digit: value in [10^(m-1), 10^m) has m = len + exp.
    fn magnitude(&self) -> i64 {
        self.digits.len() as i64 + self.exp
    }

    fn cmp_abs(&self, other: &Decimal) -> Ordering {
        match (self.digits.is_empty(), other.digits.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        match self.magnitude().cmp(&other.magnitude()) {
            Ordering::Equal => {}
            o => return o,
        }
        let n = self.digits.len().max(other.digits.len());
        for i in 0..n {
            let a = self.digits.get(i).copied().unwrap_or(0);
            let b = other.digits.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.neg, other.neg) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => self.cmp_abs(other),
            (true, true) => other.cmp_abs(self),
        }
    }
}

/// Compare two strings by UTF-16 code units (RFC 8785 §3.2.3 key order;
/// also the order SPEC-01 §6.2 requires for `in` / `not_in` operands).
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() {
        return a.as_bytes().cmp(b.as_bytes());
    }
    let mut ia = a.chars();
    let mut ib = b.chars();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                if x == y {
                    continue;
                }
                let mut bx = [0u16; 2];
                let mut by = [0u16; 2];
                let ux = x.encode_utf16(&mut bx);
                let uy = y.encode_utf16(&mut by);
                return (&*ux).cmp(&*uy);
            }
        }
    }
}

/// JSON object: unique keys kept sorted by UTF-16 code units (canonical order).
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Map {
    entries: Vec<(String, Value)>,
}

impl Map {
    pub fn new() -> Map {
        Map { entries: Vec::new() }
    }

    fn find(&self, key: &str) -> Result<usize, usize> {
        self.entries.binary_search_by(|(k, _)| cmp_utf16(k, key))
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.find(key).ok().map(|i| &self.entries[i].1)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        match self.find(key) {
            Ok(i) => Some(&mut self.entries[i].1),
            Err(_) => None,
        }
    }

    /// `(stored key, value)` for `key`.
    pub fn get_entry(&self, key: &str) -> Option<(&String, &Value)> {
        self.find(key).ok().map(|i| (&self.entries[i].0, &self.entries[i].1))
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.find(key).is_ok()
    }

    /// Insert or replace; returns the previous value.
    pub fn insert(&mut self, key: impl Into<String>, value: Value) -> Option<Value> {
        let key = key.into();
        match self.find(&key) {
            Ok(i) => Some(std::mem::replace(&mut self.entries[i].1, value)),
            Err(i) => {
                self.entries.insert(i, (key, value));
                None
            }
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<Value> {
        match self.find(key) {
            Ok(i) => Some(self.entries.remove(i).1),
            Err(_) => None,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate `(key, value)` in canonical (UTF-16) order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&String, &mut Value)> {
        self.entries.iter_mut().map(|(k, v)| (&*k, v))
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.entries.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl Iterator<Item = &Value> {
        self.entries.iter().map(|(_, v)| v)
    }

    /// Build from already-sorted unique entries (internal fast path).
    pub(crate) fn from_sorted_unique(entries: Vec<(String, Value)>) -> Map {
        Map { entries }
    }

    /// Consume into entries in canonical order.
    pub fn into_entries(self) -> Vec<(String, Value)> {
        self.entries
    }
}

impl FromIterator<(String, Value)> for Map {
    fn from_iter<T: IntoIterator<Item = (String, Value)>>(iter: T) -> Self {
        let mut m = Map::new();
        for (k, v) in iter {
            m.insert(k, v);
        }
        m
    }
}

impl<'a> IntoIterator for &'a Map {
    type Item = (&'a String, &'a Value);
    type IntoIter = std::iter::Map<std::slice::Iter<'a, (String, Value)>, fn(&'a (String, Value)) -> (&'a String, &'a Value)>;
    fn into_iter(self) -> Self::IntoIter {
        fn f<'b>(e: &'b (String, Value)) -> (&'b String, &'b Value) {
            (&e.0, &e.1)
        }
        self.entries.iter().map(f as fn(&'a (String, Value)) -> (&'a String, &'a Value))
    }
}

/// Exact JSON value.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Map),
}

static NULL: Value = Value::Null;

impl Value {
    /// Build an object from `(key, value)` pairs.
    pub fn object<K: Into<String>, I: IntoIterator<Item = (K, Value)>>(pairs: I) -> Value {
        Value::Object(pairs.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// JSON type name: `null`, `boolean`, `integer`, `number`, `string`, `array`, `object`.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(n) if n.is_integer() => "integer",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    pub fn is_object(&self) -> bool {
        matches!(self, Value::Object(_))
    }
    pub fn is_array(&self) -> bool {
        matches!(self, Value::Array(_))
    }
    pub fn is_string(&self) -> bool {
        matches!(self, Value::String(_))
    }
    pub fn is_number(&self) -> bool {
        matches!(self, Value::Number(_))
    }
    pub fn is_bool(&self) -> bool {
        matches!(self, Value::Bool(_))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }
    /// Exact non-negative integer that fits `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_number().and_then(Number::as_u64)
    }
    /// Exact integer that fits `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        self.as_number().and_then(Number::as_i64)
    }
    /// Exact non-negative integer that fits `u128`.
    pub fn as_u128(&self) -> Option<u128> {
        self.as_number().and_then(Number::as_u128)
    }
    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_object_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Object member lookup (`None` for missing key or non-object).
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|m| m.get(key))
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.as_object_mut().and_then(|m| m.get_mut(key))
    }

    /// Array element lookup.
    pub fn at(&self, idx: usize) -> Option<&Value> {
        self.as_array().and_then(|a| a.get(idx))
    }

    /// `true` iff this is an object containing `key`.
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Walk a sequence of object keys.
    pub fn get_path(&self, keys: &[&str]) -> Option<&Value> {
        let mut cur = self;
        for k in keys {
            cur = cur.get(k)?;
        }
        Some(cur)
    }

    /// RFC 6901 JSON Pointer lookup (`""` is the whole value).
    pub fn pointer(&self, ptr: &str) -> Option<&Value> {
        if ptr.is_empty() {
            return Some(self);
        }
        if !ptr.starts_with('/') {
            return None;
        }
        let mut cur = self;
        for raw in ptr[1..].split('/') {
            let tok = raw.replace("~1", "/").replace("~0", "~");
            cur = match cur {
                Value::Object(m) => m.get(&tok)?,
                Value::Array(a) => {
                    if tok.is_empty() || (tok.len() > 1 && tok.starts_with('0')) || !tok.bytes().all(|c| c.is_ascii_digit()) {
                        return None;
                    }
                    a.get(tok.parse::<usize>().ok()?)?
                }
                _ => return None,
            };
        }
        Some(cur)
    }

    /// String member (convenience).
    pub fn str_of(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Value::as_str)
    }
    /// `u64` member (convenience).
    pub fn u64_of(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(Value::as_u64)
    }
    /// Boolean member (convenience).
    pub fn bool_of(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(Value::as_bool)
    }
    /// Array member (convenience; `&[]` when absent or not an array).
    pub fn arr_of(&self, key: &str) -> &[Value] {
        self.get(key).and_then(Value::as_array).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Canonical RFC 8785 JCS bytes (see [`crate::jcs::to_jcs`]).
    pub fn to_jcs(&self) -> Vec<u8> {
        crate::jcs::to_jcs(self)
    }

    /// Canonical RFC 8785 JCS text.
    pub fn to_jcs_string(&self) -> String {
        crate::jcs::to_jcs_string(self)
    }
}

impl std::ops::Index<&str> for Value {
    type Output = Value;
    /// Missing keys / non-objects yield `Null` (never panics).
    fn index(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&NULL)
    }
}

impl std::ops::Index<usize> for Value {
    type Output = Value;
    /// Out-of-range / non-arrays yield `Null` (never panics).
    fn index(&self, idx: usize) -> &Value {
        self.at(idx).unwrap_or(&NULL)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_jcs_string())
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_jcs_string())
    }
}

impl fmt::Debug for Map {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::jcs::to_jcs_string(&Value::Object(self.clone())))
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}
impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Value::Number(Number::UInt(v))
    }
}
impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Value::Number(Number::UInt(v as u64))
    }
}
impl From<usize> for Value {
    fn from(v: usize) -> Self {
        Value::Number(Number::UInt(v as u64))
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        if v >= 0 {
            Value::Number(Number::UInt(v as u64))
        } else {
            Value::Number(Number::Raw(v.to_string()))
        }
    }
}
impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_string())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}
impl From<&String> for Value {
    fn from(s: &String) -> Self {
        Value::String(s.clone())
    }
}
impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::Array(v)
    }
}
impl From<Map> for Value {
    fn from(m: Map) -> Self {
        Value::Object(m)
    }
}
impl From<Number> for Value {
    fn from(n: Number) -> Self {
        Value::Number(n)
    }
}

/// JSON equality with exact numeric comparison (`1 == 1.0`); used by JSON
/// Schema `const` / `enum` / `uniqueItems`.
pub fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.eq_value(y),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_eq(p, q)),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|((ka, va), (kb, vb))| ka == kb && json_eq(va, vb))
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_order() {
        assert_eq!(cmp_utf16("\u{1F512}", "\u{E000}"), Ordering::Less);
        assert_eq!(cmp_utf16("a", "b"), Ordering::Less);
        assert_eq!(cmp_utf16("ab", "a"), Ordering::Greater);
        assert_eq!(cmp_utf16("\u{E000}", "\u{FFFF}"), Ordering::Less);
    }

    #[test]
    fn numbers() {
        assert_eq!(Number::from_token("0"), Number::UInt(0));
        assert_eq!(Number::from_token("18446744073709551615"), Number::UInt(u64::MAX));
        assert_eq!(Number::from_token("18446744073709551616"), Number::Raw("18446744073709551616".into()));
        assert!(Number::from_token("1.0").is_integer());
        assert!(!Number::from_token("1.5").is_integer());
        assert!(Number::from_token("1.0").eq_value(&Number::UInt(1)));
        assert!(Number::from_token("10e-1").eq_value(&Number::UInt(1)));
        assert_eq!(Number::from_token("-1").as_i64(), Some(-1));
        assert_eq!(Number::from_token("-1").cmp_value(&Number::UInt(0)), Some(Ordering::Less));
        assert_eq!(Number::from_token("2.5").cmp_value(&Number::UInt(2)), Some(Ordering::Greater));
        assert_eq!(Number::from_token("-2.5").cmp_value(&Number::from_token("-2")), Some(Ordering::Less));
        assert_eq!(Number::from_token("1e2").as_u64(), Some(100));
    }

    #[test]
    fn map_sorted() {
        let mut m = Map::new();
        m.insert("b", Value::from(1u64));
        m.insert("a", Value::from(2u64));
        m.insert("\u{E000}", Value::Null);
        m.insert("\u{1F512}", Value::Null);
        let keys: Vec<&String> = m.keys().collect();
        assert_eq!(keys, vec!["a", "b", "\u{1F512}", "\u{E000}"]);
        assert_eq!(m.get("a"), Some(&Value::from(2u64)));
        assert!(m.get("\u{E000}").is_some());
    }
}
