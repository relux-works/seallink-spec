//! SPEC-01 §6 Structured Capability and Constraint Algebra (`SL-WIRE-015`..`SL-WIRE-017`,
//! `registry/constraints.json`): the closed 7-predicate lattice, invocation matching and
//! conservative pairwise narrowing (`child <= parent`).
//!
//! * [`Predicate::matches`]: SPEC-01 §6.2 "Invocation Match" column (a missing argument never
//!   matches → `INVOKE_CONSTRAINT_FAILED` at the caller).
//! * [`Predicate::narrows`]: SPEC-01 §6.2 "Conservative Attenuation" column (no syntactic
//!   rewriting: `eq(x)` is NOT narrowed by singleton `in([x])`).
//! * [`Predicate::check_semantics`]: the Step 9b.5 operand rules (`WIRE_CONSTRAINT`).
//! * [`capability_narrows`]: `SL-WIRE-017` universal capability attenuation.

use sl_core::{cmp_utf16, codes, sha256, Value, WireError};
use std::cmp::Ordering;
use std::fmt;

/// The seven predicate operators (`registry/constraints.json` `predicates[].op`).
pub const PREDICATE_OPS: [&str; 7] = ["eq", "in", "not_in", "prefix", "suffix", "range", "hash_eq"];

/// `eq` operand: a string or a boolean (no coercion).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scalar {
    Str(String),
    Bool(bool),
}

/// One `ConstraintPredicate` (`schemas/common.schema.json#/$defs/ConstraintPredicate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    Eq(Scalar),
    In(Vec<String>),
    NotIn(Vec<String>),
    Prefix(String),
    Suffix(String),
    /// `[min, max]` as exact unsigned integers (operands are `uint64_str`).
    Range(u64, u64),
    HashEq([u8; 32]),
}

/// A malformed predicate (shape the closed schema would refuse, `WIRE_MEMBER`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PredicateError(pub String);

impl fmt::Display for PredicateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed ConstraintPredicate: {}", self.0)
    }
}
impl std::error::Error for PredicateError {}

impl From<PredicateError> for WireError {
    fn from(e: PredicateError) -> WireError {
        WireError::new(codes::WIRE_MEMBER, e.to_string())
    }
}

/// Canonical `uint64_str` (`SL-WIRE-008`): `^(0|[1-9][0-9]{0,19})$` and `<= 2^64 - 1`.
pub fn parse_uint64_str(s: &str) -> Option<u64> {
    sl_core::parse_uint64_str(s)
}

fn strings(v: &Value, op: &str) -> Result<Vec<String>, PredicateError> {
    let a = v.as_array().ok_or_else(|| PredicateError(format!("{op} operand must be an array")))?;
    if a.is_empty() {
        return Err(PredicateError(format!("{op} operand must be non-empty")));
    }
    a.iter().map(|e| e.as_str().map(String::from).ok_or_else(|| PredicateError(format!("{op} items must be strings")))).collect()
}

impl Predicate {
    /// Parse a `ConstraintPredicate` object (exactly one known operator member).
    pub fn from_value(v: &Value) -> Result<Predicate, PredicateError> {
        let m = v.as_object().ok_or_else(|| PredicateError("not an object".into()))?;
        if m.len() != 1 {
            return Err(PredicateError(format!("expected exactly one operator, got {}", m.len())));
        }
        let (op, x) = m.iter().next().unwrap();
        Ok(match op.as_str() {
            "eq" => match x {
                Value::String(s) => Predicate::Eq(Scalar::Str(s.clone())),
                Value::Bool(b) => Predicate::Eq(Scalar::Bool(*b)),
                _ => return Err(PredicateError("eq operand must be a string or boolean".into())),
            },
            "in" => Predicate::In(strings(x, "in")?),
            "not_in" => Predicate::NotIn(strings(x, "not_in")?),
            "prefix" | "suffix" => {
                let s = x.as_str().filter(|s| !s.is_empty()).ok_or_else(|| PredicateError(format!("{op} operand must be a non-empty string")))?;
                if op == "prefix" {
                    Predicate::Prefix(s.to_string())
                } else {
                    Predicate::Suffix(s.to_string())
                }
            }
            "range" => {
                let a = x.as_array().filter(|a| a.len() == 2).ok_or_else(|| PredicateError("range operand must be [min, max]".into()))?;
                let b = |e: &Value| e.as_str().and_then(parse_uint64_str).ok_or_else(|| PredicateError("range bounds must be uint64_str".into()));
                Predicate::Range(b(&a[0])?, b(&a[1])?)
            }
            "hash_eq" => {
                let h = x.as_str().filter(|s| sl_core::is_lower_hex(s, 64)).and_then(sl_core::hex32).ok_or_else(|| PredicateError("hash_eq operand must be hex64".into()))?;
                Predicate::HashEq(h)
            }
            other => return Err(PredicateError(format!("unknown operator {other:?}"))),
        })
    }

    /// Operator name.
    pub fn op(&self) -> &'static str {
        match self {
            Predicate::Eq(_) => "eq",
            Predicate::In(_) => "in",
            Predicate::NotIn(_) => "not_in",
            Predicate::Prefix(_) => "prefix",
            Predicate::Suffix(_) => "suffix",
            Predicate::Range(..) => "range",
            Predicate::HashEq(_) => "hash_eq",
        }
    }

    /// Step 9b.5 operand semantics (`WIRE_CONSTRAINT`): `in` / `not_in` strictly ascending in
    /// UTF-16 code units, `range` with `min <= max`.
    pub fn check_semantics(&self) -> Result<(), WireError> {
        match self {
            Predicate::In(s) | Predicate::NotIn(s) => {
                if !s.windows(2).all(|w| cmp_utf16(&w[0], &w[1]) == Ordering::Less) {
                    return Err(WireError::new(codes::WIRE_CONSTRAINT, format!("{} operand not strictly ascending (UTF-16)", self.op())));
                }
            }
            Predicate::Range(a, b) if a > b => {
                return Err(WireError::new(codes::WIRE_CONSTRAINT, format!("range min {a} > max {b}")));
            }
            _ => {}
        }
        Ok(())
    }

    /// Invocation match of argument value `arg` (`None` = argument missing → `false`).
    pub fn matches(&self, arg: Option<&Value>) -> bool {
        let Some(v) = arg else { return false };
        match self {
            Predicate::Eq(Scalar::Str(s)) => v.as_str() == Some(s.as_str()),
            Predicate::Eq(Scalar::Bool(b)) => v.as_bool() == Some(*b),
            Predicate::In(set) => v.as_str().is_some_and(|x| set.iter().any(|e| e == x)),
            Predicate::NotIn(set) => v.as_str().is_some_and(|x| !set.iter().any(|e| e == x)),
            Predicate::Prefix(p) => v.as_str().is_some_and(|x| x.starts_with(p.as_str())),
            Predicate::Suffix(p) => v.as_str().is_some_and(|x| x.ends_with(p.as_str())),
            Predicate::Range(lo, hi) => range_arg(v).is_some_and(|n| *lo <= n && n <= *hi),
            Predicate::HashEq(h) => v.as_str().is_some_and(|x| sha256(x.as_bytes()) == *h),
        }
    }

    /// Conservative attenuation: `self` (child) `<=` `parent`.
    pub fn narrows(&self, parent: &Predicate) -> bool {
        use Predicate::*;
        match parent {
            Eq(p) => matches!(self, Eq(c) if c == p),
            In(ps) => match self {
                In(cs) => cs.iter().all(|c| ps.contains(c)),
                Eq(Scalar::Str(x)) => ps.contains(x),
                _ => false,
            },
            NotIn(ps) => match self {
                NotIn(cs) => ps.iter().all(|p| cs.contains(p)),
                In(cs) => cs.iter().all(|c| !ps.contains(c)),
                Eq(Scalar::Str(x)) => !ps.contains(x),
                _ => false,
            },
            Prefix(p) => match self {
                Prefix(c) => c.starts_with(p.as_str()),
                Eq(Scalar::Str(x)) => x.starts_with(p.as_str()),
                In(cs) => cs.iter().all(|c| c.starts_with(p.as_str())),
                _ => false,
            },
            Suffix(p) => match self {
                Suffix(c) => c.ends_with(p.as_str()),
                Eq(Scalar::Str(x)) => x.ends_with(p.as_str()),
                In(cs) => cs.iter().all(|c| c.ends_with(p.as_str())),
                _ => false,
            },
            Range(lo, hi) => {
                let inside = |s: &str| parse_uint64_str(s).is_some_and(|n| *lo <= n && n <= *hi);
                match self {
                    Range(a, b) => lo <= a && a <= b && b <= hi,
                    Eq(Scalar::Str(x)) => inside(x),
                    In(cs) => cs.iter().all(|c| inside(c)),
                    _ => false,
                }
            }
            HashEq(h) => matches!(self, HashEq(c) if c == h),
        }
    }
}

/// `range` argument value: canonical `uint64_str` or a `uint53` JSON integer (never a boolean).
fn range_arg(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) => parse_uint64_str(s),
        Value::Number(n) if n.is_uint53() => n.as_u64(),
        _ => None,
    }
}

/// [`Predicate::matches`] over JSON.
pub fn predicate_matches(pred: &Value, arg: Option<&Value>) -> Result<bool, PredicateError> {
    Ok(Predicate::from_value(pred)?.matches(arg))
}

/// [`Predicate::narrows`] over JSON (`child <= parent`).
pub fn predicate_narrows(child: &Value, parent: &Value) -> Result<bool, PredicateError> {
    Ok(Predicate::from_value(child)?.narrows(&Predicate::from_value(parent)?))
}

/// Evaluate a capability `where` map (implicit AND; omitted / `{}` = unconstrained) against
/// invocation `arguments`. `Err` = malformed predicate; `Ok(Some(key))` = first failing key
/// (in canonical key order); `Ok(None)` = all match.
pub fn where_first_failure(where_: Option<&Value>, arguments: &Value) -> Result<Option<String>, PredicateError> {
    let Some(w) = where_ else { return Ok(None) };
    let m = w.as_object().ok_or_else(|| PredicateError("where must be an object".into()))?;
    for (k, p) in m.iter() {
        if !Predicate::from_value(p)?.matches(arguments.get(k)) {
            return Ok(Some(k.clone()));
        }
    }
    Ok(None)
}

/// `true` iff every `where` predicate matches `arguments` (malformed predicates never match).
pub fn where_matches(where_: Option<&Value>, arguments: &Value) -> bool {
    matches!(where_first_failure(where_, arguments), Ok(None))
}

/// The `(kind, resource, unit, window)` identity tuple of a `Quota`.
pub fn quota_tuple(q: &Value) -> Option<(&str, &str, &str, &str)> {
    Some((q.str_of("kind")?, q.str_of("resource")?, q.str_of("unit")?, q.str_of("window")?))
}

/// `SL-WIRE-017`: child capability `C` narrows parent capability `P`.
///
/// 1. `C.action == P.action` and `C.target == P.target`;
/// 2. every key of `P.where` is in `C.where` with `C.where[k] <= P.where[k]` (extra keys allowed);
/// 3. every parent quota tuple has a child quota with the same tuple and `int(C.max) <= int(P.max)`,
///    and no child quota reuses a parent `(kind, resource, unit)` under a window the parent does
///    not declare for it (incompatible counting mode).
// SPEC-GAP WIRE-G9: reading of "incompatible window counting mode".
pub fn capability_narrows(child: &Value, parent: &Value) -> bool {
    if child.str_of("action").is_none() || child.str_of("action") != parent.str_of("action") {
        return false;
    }
    if child.str_of("target").is_none() || child.str_of("target") != parent.str_of("target") {
        return false;
    }
    // where
    if let Some(pw) = parent.get("where") {
        let Some(pw) = pw.as_object() else { return false };
        let cw = child.get("where").and_then(Value::as_object);
        for (k, pp) in pw.iter() {
            let Some(cp) = cw.and_then(|m| m.get(k)) else { return false };
            match predicate_narrows(cp, pp) {
                Ok(true) => {}
                _ => return false,
            }
        }
    }
    if let Some(cw) = child.get("where") {
        let Some(cw) = cw.as_object() else { return false };
        if cw.values().any(|p| Predicate::from_value(p).is_err()) {
            return false;
        }
    }
    // quotas
    let pq = parent.arr_of("quotas");
    let cq = child.arr_of("quotas");
    for p in pq {
        let Some(pt) = quota_tuple(p) else { return false };
        let Some(pmax) = p.str_of("max").and_then(parse_uint64_str) else { return false };
        let ok = cq.iter().any(|c| {
            quota_tuple(c) == Some(pt) && c.str_of("max").and_then(parse_uint64_str).is_some_and(|cmax| cmax <= pmax)
        });
        if !ok {
            return false;
        }
    }
    for c in cq {
        let Some((k, r, u, w)) = quota_tuple(c) else { return false };
        let same_triple: Vec<&str> =
            pq.iter().filter_map(quota_tuple).filter(|(pk, pr, pu, _)| (*pk, *pr, *pu) == (k, r, u)).map(|t| t.3).collect();
        if !same_triple.is_empty() && !same_triple.contains(&w) {
            return false;
        }
    }
    true
}

/// `true` iff every child capability narrows at least one parent capability (`SL-WIRE-017`
/// applied over capability lists, `O(|C|·|P|·|W|·|op|)`).
pub fn capabilities_narrow(children: &[Value], parents: &[Value]) -> bool {
    children.iter().all(|c| parents.iter().any(|p| capability_narrows(c, p)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn j(s: &str) -> Value {
        sl_core::parse_json_str(s).unwrap()
    }

    #[test]
    fn matching_and_narrowing() {
        let p = Predicate::from_value(&j(r#"{"range":["100","5000"]}"#)).unwrap();
        assert!(p.matches(Some(&j(r#""5000""#))));
        assert!(p.matches(Some(&j("100"))));
        assert!(!p.matches(Some(&j(r#""05000""#))));
        assert!(!p.matches(Some(&j("true"))));
        assert!(!p.matches(None));
        let eq = Predicate::from_value(&j(r#"{"eq":"Invoices"}"#)).unwrap();
        let single = Predicate::from_value(&j(r#"{"in":["Invoices"]}"#)).unwrap();
        assert!(!single.narrows(&eq));
        assert!(eq.narrows(&single));
        assert!(Predicate::from_value(&j(r#"{"in":["b","a"]}"#)).unwrap().check_semantics().is_err());
        assert!(Predicate::from_value(&j(r#"{"range":["5","4"]}"#)).unwrap().check_semantics().is_err());
        assert!(Predicate::from_value(&j(r#"{"bogus":"x"}"#)).is_err());
    }

    #[test]
    fn capability() {
        let parent = j(r#"{"action":"mail/send","target":"t","where":{"to":{"suffix":"@x.org"}},"quotas":[{"kind":"seallink/count","max":"10","resource":"t","unit":"messages","window":"term"}]}"#);
        let child = j(r#"{"action":"mail/send","target":"t","where":{"to":{"eq":"a@x.org"},"subject":{"prefix":"Re"}},"quotas":[{"kind":"seallink/count","max":"5","resource":"t","unit":"messages","window":"term"}]}"#);
        assert!(capability_narrows(&child, &parent));
        assert!(!capability_narrows(&parent, &child));
        let wider = j(r#"{"action":"mail/send","target":"t","where":{"to":{"eq":"a@x.org"}},"quotas":[{"kind":"seallink/count","max":"11","resource":"t","unit":"messages","window":"term"}]}"#);
        assert!(!capability_narrows(&wider, &parent));
    }
}
