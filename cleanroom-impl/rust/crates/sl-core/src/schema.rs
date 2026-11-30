//! Offline closed Draft 2020-12 validation over `schemas/*.schema.json` and
//! `conformance/schemas/chainview.schema.json`.
//!
//! * All `$ref`s are resolved at load time against each document's `$id`
//!   (no network). Every keyword used by the schemas is checked at load time
//!   against the supported set, so an unsupported keyword is a load error, not
//!   a silent pass.
//! * Supported: `$ref`, `type`, `const`, `enum`, `minLength`, `maxLength`,
//!   `pattern`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`,
//!   `items`, `minItems`, `maxItems`, `uniqueItems`, `contains`, `required`,
//!   `properties`, `patternProperties`, `additionalProperties`,
//!   `unevaluatedProperties`, `propertyNames`, `minProperties`,
//!   `maxProperties`, `dependentRequired`, `allOf`, `anyOf`, `oneOf`, `not`,
//!   `if`/`then`/`else`, boolean schemas; annotation-only keywords are ignored.
//! * `unevaluatedProperties` follows 2020-12 annotation semantics: properties
//!   evaluated by `properties` / `patternProperties` / `additionalProperties`
//!   of the same schema object or of any *successful* in-place subschema
//!   (`$ref`, `allOf`, `anyOf`, `oneOf`, `if`/`then`/`else`).
//! * [`SchemaSet::validate_traced`] additionally returns every `$ref` that was
//!   traversed on the successful evaluation path, with the instance location —
//!   i.e. which `$defs` each value matched (for SPEC-01 Step 9b's
//!   schema-path-driven passes). Refs under `not` and failed branches are dropped.
//! * `pattern` uses ECMA-262 search semantics via the `regex` crate (all
//!   SealLink patterns are ASCII, lookaround-free).

use crate::json::parse_json;
use crate::paths::{repo_root, LoadError};
use crate::registry::Registry;
use crate::value::{json_eq, Map, Value};
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

/// Schema files loaded by [`SchemaSet::load`] (repo-relative); `schemas/*.schema.json` is globbed.
pub const CHAINVIEW_SCHEMA: &str = "conformance/schemas/chainview.schema.json";

const APPLICATOR_KEYWORDS: &[&str] = &[
    "$ref",
    "type",
    "const",
    "enum",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "contains",
    "required",
    "properties",
    "patternProperties",
    "additionalProperties",
    "unevaluatedProperties",
    "propertyNames",
    "minProperties",
    "maxProperties",
    "dependentRequired",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
];
const ANNOTATION_KEYWORDS: &[&str] =
    &["$schema", "$id", "$defs", "$comment", "title", "description", "examples", "default", "deprecated", "readOnly", "writeOnly", "x-seallink-allow-lf"];

/// A resolved schema location: document index + JSON pointer inside it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SchemaLoc {
    pub doc: usize,
    pub pointer: String,
}

/// One loaded schema document.
#[derive(Clone, Debug)]
pub struct SchemaDoc {
    /// Absolute `$id` (no fragment).
    pub id: String,
    /// Repo-relative path, e.g. `schemas/grant.schema.json`.
    pub path: String,
    pub root: Value,
}

/// A validation failure (any failure maps to `WIRE_MEMBER` at Step 8).
#[derive(Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// JSON Pointer of the failing instance location.
    pub instance_path: String,
    /// Absolute keyword location (`<$id>#/<pointer>/<keyword>`).
    pub schema_path: String,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at {:?}: {} [{}]", self.instance_path, self.message, self.schema_path)
    }
}
impl fmt::Debug for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for ValidationError {}

/// A `$ref` traversed on the successful evaluation path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefMatch {
    /// JSON Pointer of the instance value that matched.
    pub instance_path: String,
    /// Absolute target `<$id>#<pointer>`.
    pub target: String,
    /// Target file name (e.g. `common.schema.json`).
    pub file: String,
    /// `$defs` name when the target is `#/$defs/<name>` (e.g. `XOnlyPubkey64`).
    pub def_name: Option<String>,
}

/// All schema documents with resolved references and compiled patterns.
pub struct SchemaSet {
    docs: Vec<SchemaDoc>,
    by_key: HashMap<String, usize>,
    refs: HashMap<(usize, String), SchemaLoc>,
    regexes: HashMap<String, Regex>,
}

impl fmt::Debug for SchemaSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemaSet").field("docs", &self.docs.iter().map(|d| &d.path).collect::<Vec<_>>()).finish()
    }
}

fn split_ref(r: &str) -> (&str, &str) {
    match r.find('#') {
        Some(i) => (&r[..i], &r[i + 1..]),
        None => (r, ""),
    }
}

fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Resolve a relative URI reference against an absolute base (path-only RFC 3986 subset).
fn resolve_uri(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        return base.to_string();
    }
    if rel.contains("://") {
        return rel.to_string();
    }
    let (scheme_host, path) = match base.find("://") {
        Some(i) => {
            let rest = &base[i + 3..];
            let j = rest.find('/').map(|j| i + 3 + j).unwrap_or(base.len());
            (&base[..j], &base[j..])
        }
        None => ("", base),
    };
    let mut segs: Vec<&str> = if rel.starts_with('/') {
        vec![]
    } else {
        let mut v: Vec<&str> = path.split('/').collect();
        v.pop(); // drop the file name
        v
    };
    for s in rel.trim_start_matches('/').split('/') {
        match s {
            "." => {}
            ".." => {
                if segs.len() > 1 {
                    segs.pop();
                }
            }
            s => segs.push(s),
        }
    }
    let mut p = segs.join("/");
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    format!("{scheme_host}{p}")
}

impl SchemaSet {
    /// Load `schemas/*.schema.json` and the chainview schema under `root`.
    pub fn load(root: &Path) -> Result<SchemaSet, LoadError> {
        let mut paths: Vec<String> = Vec::new();
        let dir = root.join("schemas");
        let rd = std::fs::read_dir(&dir).map_err(|e| LoadError(format!("{}: {e}", dir.display())))?;
        for ent in rd {
            let p = ent.map_err(|e| LoadError(e.to_string()))?.path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if name.ends_with(".schema.json") {
                paths.push(format!("schemas/{name}"));
            }
        }
        paths.sort();
        paths.push(CHAINVIEW_SCHEMA.to_string());
        let mut docs = Vec::new();
        for rel in paths {
            let bytes = std::fs::read(root.join(&rel)).map_err(|e| LoadError(format!("{rel}: {e}")))?;
            let v = parse_json(&bytes).map_err(|e| LoadError(format!("{rel}: {e}")))?;
            let id = v.str_of("$id").ok_or_else(|| LoadError(format!("{rel}: missing $id")))?.to_string();
            docs.push(SchemaDoc { id, path: rel, root: v });
        }
        Self::from_docs(docs)
    }

    /// Build from already-parsed documents (each must carry a root `$id`).
    pub fn from_docs(docs: Vec<SchemaDoc>) -> Result<SchemaSet, LoadError> {
        let mut by_key = HashMap::new();
        for (i, d) in docs.iter().enumerate() {
            by_key.insert(d.id.clone(), i);
            by_key.insert(d.path.clone(), i);
            let fname = d.path.rsplit('/').next().unwrap().to_string();
            by_key.entry(fname).or_insert(i);
        }
        let mut set = SchemaSet { docs, by_key, refs: HashMap::new(), regexes: HashMap::new() };
        // Walk every schema position: keyword check, collect $ref and pattern strings.
        let mut problems = Vec::new();
        let mut refs: Vec<(usize, String)> = Vec::new();
        let mut patterns: Vec<String> = Vec::new();
        for (di, d) in set.docs.iter().enumerate() {
            walk_schema(&d.root, &d.path, "", &mut |node, at| {
                let Some(m) = node.as_object() else { return };
                for (k, v) in m.iter() {
                    if !APPLICATOR_KEYWORDS.contains(&k.as_str()) && !ANNOTATION_KEYWORDS.contains(&k.as_str()) {
                        problems.push(format!("{at}: unsupported keyword {k:?}"));
                    }
                    if k == "$ref" {
                        if let Some(r) = v.as_str() {
                            refs.push((di, r.to_string()));
                        }
                    }
                    if k == "pattern" {
                        if let Some(p) = v.as_str() {
                            patterns.push(p.to_string());
                        }
                    }
                    if k == "patternProperties" {
                        if let Some(pm) = v.as_object() {
                            patterns.extend(pm.keys().cloned());
                        }
                    }
                }
            });
        }
        for (di, r) in refs {
            match set.resolve_from(di, &r) {
                Some(loc) => {
                    set.refs.insert((di, r), loc);
                }
                None => problems.push(format!("{}: unresolvable $ref {r:?}", set.docs[di].path)),
            }
        }
        for p in patterns {
            if set.regexes.contains_key(&p) {
                continue;
            }
            match Regex::new(&p) {
                Ok(re) => {
                    set.regexes.insert(p, re);
                }
                Err(e) => problems.push(format!("pattern {p:?}: {e}")),
            }
        }
        if !problems.is_empty() {
            return Err(LoadError(format!("schema load problems:\n  {}", problems.join("\n  "))));
        }
        Ok(set)
    }

    /// All documents.
    pub fn docs(&self) -> &[SchemaDoc] {
        &self.docs
    }

    /// Document by `$id`, repo-relative path, or bare file name.
    pub fn doc(&self, key: &str) -> Option<&SchemaDoc> {
        self.by_key.get(key).map(|i| &self.docs[*i])
    }

    fn resolve_from(&self, doc: usize, r: &str) -> Option<SchemaLoc> {
        let (uri, frag) = split_ref(r);
        let target = if uri.is_empty() {
            doc
        } else {
            let abs = resolve_uri(&self.docs[doc].id, uri);
            *self.by_key.get(&abs).or_else(|| self.by_key.get(uri))?
        };
        let pointer = percent_decode(frag);
        self.docs[target].root.pointer(&pointer)?;
        Some(SchemaLoc { doc: target, pointer })
    }

    /// Resolve an external reference: `schemas/x.schema.json[#ptr]`, `x.schema.json[#ptr]`,
    /// `conformance/schemas/chainview.schema.json[#ptr]`, or an absolute `$id[#ptr]`.
    pub fn resolve(&self, reference: &str) -> Option<SchemaLoc> {
        let (uri, frag) = split_ref(reference);
        let doc = *self.by_key.get(uri)?;
        let pointer = percent_decode(frag);
        self.docs[doc].root.pointer(&pointer)?;
        Some(SchemaLoc { doc, pointer })
    }

    /// Resolve `#/$defs/<def>` inside the document named by `file` (path, name or `$id`).
    pub fn def(&self, file: &str, def: &str) -> Option<SchemaLoc> {
        self.resolve(&format!("{file}#/$defs/{def}"))
    }

    /// Raw schema node at a location.
    pub fn node(&self, loc: &SchemaLoc) -> &Value {
        self.docs[loc.doc].root.pointer(&loc.pointer).expect("valid SchemaLoc")
    }

    /// Raw schema node by reference string.
    pub fn get(&self, reference: &str) -> Option<&Value> {
        self.resolve(reference).map(|l| self.node(&l))
    }

    /// Absolute URI (`<$id>#<pointer>`) of a location.
    pub fn uri_of(&self, loc: &SchemaLoc) -> String {
        format!("{}#{}", self.docs[loc.doc].id, loc.pointer)
    }

    /// Target of a `$ref` string appearing in document `doc`.
    pub fn ref_target(&self, doc: usize, r: &str) -> Option<&SchemaLoc> {
        self.refs.get(&(doc, r.to_string()))
    }

    /// Compiled `pattern` (all patterns in the schemas are precompiled; others compile on demand).
    pub fn regex(&self, pattern: &str) -> Option<Cow<'_, Regex>> {
        match self.regexes.get(pattern) {
            Some(r) => Some(Cow::Borrowed(r)),
            None => Regex::new(pattern).ok().map(Cow::Owned),
        }
    }

    /// Validate `inst` against the schema at `reference`.
    pub fn validate(&self, reference: &str, inst: &Value) -> Result<(), ValidationError> {
        let loc = self.resolve(reference).ok_or_else(|| ValidationError {
            instance_path: String::new(),
            schema_path: reference.to_string(),
            message: "unknown schema reference".into(),
        })?;
        self.validate_at(&loc, inst, false).map(|_| ())
    }

    /// `validate(...).is_ok()`.
    pub fn is_valid(&self, reference: &str, inst: &Value) -> bool {
        self.validate(reference, inst).is_ok()
    }

    /// Validate and return every `$ref` traversed on the successful path.
    pub fn validate_traced(&self, reference: &str, inst: &Value) -> Result<Vec<RefMatch>, ValidationError> {
        let loc = self.resolve(reference).ok_or_else(|| ValidationError {
            instance_path: String::new(),
            schema_path: reference.to_string(),
            message: "unknown schema reference".into(),
        })?;
        self.validate_at(&loc, inst, true)
    }

    /// Validate at a resolved location (`trace` = collect [`RefMatch`]es).
    pub fn validate_at(&self, loc: &SchemaLoc, inst: &Value, trace: bool) -> Result<Vec<RefMatch>, ValidationError> {
        let mut v = Validator { set: self, trace, err: None };
        let mut ann = Ann::default();
        let mut ip: Vec<Seg> = Vec::new();
        let mut sp = SPath { doc: loc.doc, base: loc.pointer.clone(), segs: Vec::new() };
        if v.eval(loc.doc, self.node(loc), inst, &mut ip, &mut sp, &mut ann) {
            Ok(ann.refs)
        } else {
            Err(v.err.unwrap_or(ValidationError { instance_path: String::new(), schema_path: self.uri_of(loc), message: "invalid".into() }))
        }
    }

    /// Validate an object against the schema registered for `type_name` in `registry/object-types.json`.
    pub fn validate_type(&self, reg: &Registry, type_name: &str, inst: &Value) -> Result<(), ValidationError> {
        let t = reg.object_type(type_name).ok_or_else(|| ValidationError {
            instance_path: String::new(),
            schema_path: String::new(),
            message: format!("unregistered type {type_name:?}"),
        })?;
        self.validate(&t.schema, inst)
    }
}

/// Visit every schema position (`f(node, location)`), descending only into subschema slots.
fn walk_schema(node: &Value, path: &str, at: &str, f: &mut dyn FnMut(&Value, &str)) {
    f(node, &format!("{path}#{at}"));
    let Some(m) = node.as_object() else { return };
    for (k, v) in m.iter() {
        let here = format!("{at}/{}", k.replace('~', "~0").replace('/', "~1"));
        match k.as_str() {
            "properties" | "patternProperties" | "$defs" => {
                if let Some(pm) = v.as_object() {
                    for (pk, pv) in pm.iter() {
                        walk_schema(pv, path, &format!("{here}/{}", pk.replace('~', "~0").replace('/', "~1")), f);
                    }
                }
            }
            "allOf" | "anyOf" | "oneOf" => {
                for (i, e) in v.as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
                    walk_schema(e, path, &format!("{here}/{i}"), f);
                }
            }
            "items" | "contains" | "additionalProperties" | "unevaluatedProperties" | "propertyNames" | "not" | "if" | "then" | "else" => {
                walk_schema(v, path, &here, f)
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Seg<'i> {
    Key(&'i str),
    Idx(usize),
}

fn ptr_of(ip: &[Seg]) -> String {
    let mut s = String::new();
    for seg in ip {
        s.push('/');
        match seg {
            Seg::Key(k) => s.push_str(&k.replace('~', "~0").replace('/', "~1")),
            Seg::Idx(i) => s.push_str(&i.to_string()),
        }
    }
    s
}

/// Schema location tracker (only formatted on error).
struct SPath<'s> {
    doc: usize,
    base: String,
    segs: Vec<Cow<'s, str>>,
}

#[derive(Default)]
struct Ann<'i> {
    /// Property names of the *current* instance evaluated so far.
    props: Vec<&'i str>,
    refs: Vec<RefMatch>,
}

impl<'i> Ann<'i> {
    fn merge(&mut self, o: Ann<'i>) {
        self.props.extend(o.props);
        self.refs.extend(o.refs);
    }
}

struct Validator<'s> {
    set: &'s SchemaSet,
    trace: bool,
    err: Option<ValidationError>,
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_bool(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => v.as_number().is_some_and(|n| n.is_integer()),
        _ => false,
    }
}

impl<'s> Validator<'s> {
    fn fail(&mut self, ip: &[Seg], sp: &SPath, kw: &str, msg: String) -> bool {
        if self.err.is_none() {
            let mut p = sp.base.clone();
            for s in &sp.segs {
                p.push('/');
                p.push_str(s);
            }
            p.push('/');
            p.push_str(kw);
            self.err = Some(ValidationError {
                instance_path: ptr_of(ip),
                schema_path: format!("{}#{}", self.set.docs[sp.doc].id, p),
                message: msg,
            });
        }
        false
    }

    /// Evaluate a subschema speculatively (errors suppressed); returns validity and annotations.
    fn try_eval<'i>(&mut self, d: usize, s: &'s Value, i: &'i Value, ip: &mut Vec<Seg<'i>>, sp: &mut SPath<'s>) -> (bool, Ann<'i>) {
        let saved = self.err.take();
        let mut a = Ann::default();
        let ok = self.eval(d, s, i, ip, sp, &mut a);
        self.err = saved;
        (ok, a)
    }

    /// Evaluate `s` (in document `d`) against `i`, merging annotations into `ann` on success.
    fn eval<'i>(&mut self, d: usize, s: &'s Value, i: &'i Value, ip: &mut Vec<Seg<'i>>, sp: &mut SPath<'s>, ann: &mut Ann<'i>) -> bool {
        let m: &'s Map = match s {
            Value::Bool(true) => return true,
            Value::Bool(false) => return self.fail(ip, sp, "false", "false schema".into()),
            Value::Object(m) => m,
            _ => return true,
        };
        let mut local = Ann::default();

        // $ref (in-place)
        if let Some(r) = m.get("$ref").and_then(Value::as_str) {
            let loc = self.set.refs.get(&(d, r.to_string())).expect("refs resolved at load").clone();
            let target: &'s Value = self.set.node(&loc);
            let mut sub_sp = SPath { doc: loc.doc, base: loc.pointer.clone(), segs: Vec::new() };
            let mut sub = Ann::default();
            if !self.eval(loc.doc, target, i, ip, &mut sub_sp, &mut sub) {
                return false;
            }
            if self.trace {
                let file = self.set.docs[loc.doc].path.rsplit('/').next().unwrap_or("").to_string();
                let def_name = loc.pointer.strip_prefix("/$defs/").filter(|n| !n.contains('/')).map(String::from);
                local.refs.push(RefMatch { instance_path: ptr_of(ip), target: self.set.uri_of(&loc), file, def_name });
            }
            local.merge(sub);
        }

        // type
        if let Some(t) = m.get("type") {
            let ok = match t {
                Value::String(t) => type_matches(t, i),
                Value::Array(ts) => ts.iter().any(|t| t.as_str().is_some_and(|t| type_matches(t, i))),
                _ => true,
            };
            if !ok {
                return self.fail(ip, sp, "type", format!("expected type {t}, got {}", i.type_name()));
            }
        }
        if let Some(c) = m.get("const") {
            if !json_eq(c, i) {
                return self.fail(ip, sp, "const", format!("expected const {c}"));
            }
        }
        if let Some(e) = m.get("enum").and_then(Value::as_array) {
            if !e.iter().any(|x| json_eq(x, i)) {
                return self.fail(ip, sp, "enum", "value not in enum".into());
            }
        }

        // strings
        if let Value::String(st) = i {
            if let Some(n) = m.get("minLength").and_then(Value::as_u64) {
                if (st.chars().count() as u64) < n {
                    return self.fail(ip, sp, "minLength", format!("shorter than {n}"));
                }
            }
            if let Some(n) = m.get("maxLength").and_then(Value::as_u64) {
                if (st.chars().count() as u64) > n {
                    return self.fail(ip, sp, "maxLength", format!("longer than {n}"));
                }
            }
            if let Some(p) = m.get("pattern").and_then(Value::as_str) {
                let re = self.set.regexes.get(p).expect("patterns compiled at load");
                if !re.is_match(st) {
                    return self.fail(ip, sp, "pattern", format!("does not match {p:?}"));
                }
            }
        }

        // numbers
        if let Value::Number(n) = i {
            let cmp = |k: &str| m.get(k).and_then(Value::as_number).and_then(|b| n.cmp_value(b));
            use std::cmp::Ordering::*;
            if let Some(o) = cmp("minimum") {
                if o == Less {
                    return self.fail(ip, sp, "minimum", format!("below minimum {}", m.get("minimum").unwrap()));
                }
            }
            if let Some(o) = cmp("maximum") {
                if o == Greater {
                    return self.fail(ip, sp, "maximum", format!("above maximum {}", m.get("maximum").unwrap()));
                }
            }
            if let Some(o) = cmp("exclusiveMinimum") {
                if o != Greater {
                    return self.fail(ip, sp, "exclusiveMinimum", "not above exclusiveMinimum".into());
                }
            }
            if let Some(o) = cmp("exclusiveMaximum") {
                if o != Less {
                    return self.fail(ip, sp, "exclusiveMaximum", "not below exclusiveMaximum".into());
                }
            }
        }

        // arrays
        if let Value::Array(a) = i {
            if let Some(n) = m.get("minItems").and_then(Value::as_u64) {
                if (a.len() as u64) < n {
                    return self.fail(ip, sp, "minItems", format!("fewer than {n} items"));
                }
            }
            if let Some(n) = m.get("maxItems").and_then(Value::as_u64) {
                if (a.len() as u64) > n {
                    return self.fail(ip, sp, "maxItems", format!("more than {n} items"));
                }
            }
            if m.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                for x in 0..a.len() {
                    for y in x + 1..a.len() {
                        if json_eq(&a[x], &a[y]) {
                            return self.fail(ip, sp, "uniqueItems", format!("items {x} and {y} are equal"));
                        }
                    }
                }
            }
            if let Some(it) = m.get("items") {
                sp.segs.push(Cow::Borrowed("items"));
                for (k, e) in a.iter().enumerate() {
                    ip.push(Seg::Idx(k));
                    let mut sub = Ann::default();
                    let ok = self.eval(d, it, e, ip, sp, &mut sub);
                    ip.pop();
                    if !ok {
                        sp.segs.pop();
                        return false;
                    }
                    local.refs.extend(sub.refs);
                }
                sp.segs.pop();
            }
            if let Some(c) = m.get("contains") {
                sp.segs.push(Cow::Borrowed("contains"));
                let mut found = 0;
                for (k, e) in a.iter().enumerate() {
                    ip.push(Seg::Idx(k));
                    let (ok, sub) = self.try_eval(d, c, e, ip, sp);
                    ip.pop();
                    if ok {
                        found += 1;
                        local.refs.extend(sub.refs);
                    }
                }
                sp.segs.pop();
                if found == 0 {
                    return self.fail(ip, sp, "contains", "no item matches contains".into());
                }
            }
        }

        // objects
        if let Value::Object(o) = i {
            if let Some(req) = m.get("required").and_then(Value::as_array) {
                for r in req {
                    if let Some(r) = r.as_str() {
                        if !o.contains_key(r) {
                            return self.fail(ip, sp, "required", format!("missing required member {r:?}"));
                        }
                    }
                }
            }
            if let Some(n) = m.get("minProperties").and_then(Value::as_u64) {
                if (o.len() as u64) < n {
                    return self.fail(ip, sp, "minProperties", format!("fewer than {n} members"));
                }
            }
            if let Some(n) = m.get("maxProperties").and_then(Value::as_u64) {
                if (o.len() as u64) > n {
                    return self.fail(ip, sp, "maxProperties", format!("more than {n} members"));
                }
            }
            if let Some(dr) = m.get("dependentRequired").and_then(Value::as_object) {
                for (k, deps) in dr.iter() {
                    if o.contains_key(k) {
                        for dep in deps.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
                            if let Some(dep) = dep.as_str() {
                                if !o.contains_key(dep) {
                                    return self.fail(ip, sp, "dependentRequired", format!("{k:?} requires {dep:?}"));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(pn) = m.get("propertyNames") {
                sp.segs.push(Cow::Borrowed("propertyNames"));
                for k in o.keys() {
                    let kv = Value::String(k.clone());
                    let saved = self.err.take();
                    let mut sub = Ann::default();
                    // propertyNames produces no annotations for the parent.
                    let mut ip2: Vec<Seg> = Vec::new();
                    let ok = self.eval(d, pn, &kv, &mut ip2, sp, &mut sub);
                    let inner = self.err.take();
                    self.err = saved;
                    if !ok {
                        sp.segs.pop();
                        let detail = inner.map(|e| e.message).unwrap_or_default();
                        return self.fail(ip, sp, "propertyNames", format!("member name {k:?} invalid: {detail}"));
                    }
                }
                sp.segs.pop();
            }
            let props = m.get("properties").and_then(Value::as_object);
            let pprops = m.get("patternProperties").and_then(Value::as_object);
            if let Some(props) = props {
                for (k, ps) in props.iter() {
                    if let Some((ik, val)) = o.get_entry(k) {
                        let ikey: &'i str = ik.as_str();
                        sp.segs.push(Cow::Borrowed("properties"));
                        sp.segs.push(Cow::Borrowed(k.as_str()));
                        ip.push(Seg::Key(ikey));
                        let mut sub = Ann::default();
                        let ok = self.eval(d, ps, val, ip, sp, &mut sub);
                        ip.pop();
                        sp.segs.pop();
                        sp.segs.pop();
                        if !ok {
                            return false;
                        }
                        local.refs.extend(sub.refs);
                        local.props.push(ikey);
                    }
                }
            }
            let mut pattern_hits: Vec<&'i str> = Vec::new();
            if let Some(pp) = pprops {
                for (pat, ps) in pp.iter() {
                    let re = self.set.regexes.get(pat).expect("patterns compiled at load");
                    for (ik, val) in o.iter() {
                        if re.is_match(ik) {
                            sp.segs.push(Cow::Borrowed("patternProperties"));
                            sp.segs.push(Cow::Borrowed(pat.as_str()));
                            ip.push(Seg::Key(ik.as_str()));
                            let mut sub = Ann::default();
                            let ok = self.eval(d, ps, val, ip, sp, &mut sub);
                            ip.pop();
                            sp.segs.pop();
                            sp.segs.pop();
                            if !ok {
                                return false;
                            }
                            local.refs.extend(sub.refs);
                            local.props.push(ik.as_str());
                            pattern_hits.push(ik.as_str());
                        }
                    }
                }
            }
            if let Some(ap) = m.get("additionalProperties") {
                for (ik, val) in o.iter() {
                    let in_props = props.is_some_and(|p| p.contains_key(ik));
                    if in_props || pattern_hits.contains(&ik.as_str()) {
                        continue;
                    }
                    if ap == &Value::Bool(false) {
                        return self.fail(ip, sp, "additionalProperties", format!("unknown member {ik:?}"));
                    }
                    sp.segs.push(Cow::Borrowed("additionalProperties"));
                    ip.push(Seg::Key(ik.as_str()));
                    let mut sub = Ann::default();
                    let ok = self.eval(d, ap, val, ip, sp, &mut sub);
                    ip.pop();
                    sp.segs.pop();
                    if !ok {
                        return false;
                    }
                    local.refs.extend(sub.refs);
                    local.props.push(ik.as_str());
                }
            }
        }

        // in-place applicators
        if let Some(all) = m.get("allOf").and_then(Value::as_array) {
            for (k, sub_s) in all.iter().enumerate() {
                sp.segs.push(Cow::Borrowed("allOf"));
                sp.segs.push(Cow::Owned(k.to_string()));
                let mut sub = Ann::default();
                let ok = self.eval(d, sub_s, i, ip, sp, &mut sub);
                sp.segs.pop();
                sp.segs.pop();
                if !ok {
                    return false;
                }
                local.merge(sub);
            }
        }
        if let Some(any) = m.get("anyOf").and_then(Value::as_array) {
            let mut n_ok = 0;
            sp.segs.push(Cow::Borrowed("anyOf"));
            for sub_s in any {
                let (ok, sub) = self.try_eval(d, sub_s, i, ip, sp);
                if ok {
                    n_ok += 1;
                    local.merge(sub);
                }
            }
            sp.segs.pop();
            if n_ok == 0 {
                return self.fail(ip, sp, "anyOf", "no anyOf branch matches".into());
            }
        }
        if let Some(one) = m.get("oneOf").and_then(Value::as_array) {
            let mut hits: Vec<usize> = Vec::new();
            let mut keep: Option<Ann> = None;
            let mut branch_errs: Vec<String> = Vec::new();
            sp.segs.push(Cow::Borrowed("oneOf"));
            for (k, sub_s) in one.iter().enumerate() {
                let saved = self.err.take();
                let mut sub = Ann::default();
                let ok = self.eval(d, sub_s, i, ip, sp, &mut sub);
                let e = self.err.take();
                self.err = saved;
                if ok {
                    hits.push(k);
                    keep = Some(sub);
                } else if let Some(e) = e {
                    branch_errs.push(format!("[{k}] {}: {}", e.instance_path, e.message));
                }
            }
            sp.segs.pop();
            if hits.len() != 1 {
                let msg = if hits.is_empty() {
                    format!("no oneOf branch matches ({})", branch_errs.join("; "))
                } else {
                    format!("oneOf branches {hits:?} all match")
                };
                return self.fail(ip, sp, "oneOf", msg);
            }
            local.merge(keep.unwrap());
        }
        if let Some(n) = m.get("not") {
            sp.segs.push(Cow::Borrowed("not"));
            let (ok, _) = self.try_eval(d, n, i, ip, sp);
            sp.segs.pop();
            if ok {
                return self.fail(ip, sp, "not", "matches a 'not' schema".into());
            }
        }
        if let Some(cond) = m.get("if") {
            sp.segs.push(Cow::Borrowed("if"));
            let (ok, sub) = self.try_eval(d, cond, i, ip, sp);
            sp.segs.pop();
            let branch = if ok {
                local.merge(sub);
                m.get("then").map(|t| ("then", t))
            } else {
                m.get("else").map(|e| ("else", e))
            };
            if let Some((kw, bs)) = branch {
                sp.segs.push(Cow::Borrowed(kw));
                let mut sub = Ann::default();
                let ok2 = self.eval(d, bs, i, ip, sp, &mut sub);
                sp.segs.pop();
                if !ok2 {
                    return false;
                }
                local.merge(sub);
            }
        }

        // unevaluatedProperties (after every other applicator)
        if let (Some(up), Value::Object(o)) = (m.get("unevaluatedProperties"), i) {
            for (ik, val) in o.iter() {
                if local.props.contains(&ik.as_str()) {
                    continue;
                }
                if up == &Value::Bool(false) {
                    return self.fail(ip, sp, "unevaluatedProperties", format!("unevaluated member {ik:?}"));
                }
                sp.segs.push(Cow::Borrowed("unevaluatedProperties"));
                ip.push(Seg::Key(ik.as_str()));
                let mut sub = Ann::default();
                let ok = self.eval(d, up, val, ip, sp, &mut sub);
                ip.pop();
                sp.segs.pop();
                if !ok {
                    return false;
                }
                local.refs.extend(sub.refs);
                local.props.push(ik.as_str());
            }
        }

        ann.merge(local);
        true
    }
}

/// Process-wide schema set loaded from [`repo_root`]; panics if loading fails.
pub fn schemas() -> &'static SchemaSet {
    static S: OnceLock<SchemaSet> = OnceLock::new();
    S.get_or_init(|| SchemaSet::load(repo_root()).unwrap_or_else(|e| panic!("sl-core schemas: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_resolution() {
        let b = "https://seallink.org/releases/v1.0.0-draft.16/schemas/grant.schema.json";
        assert_eq!(resolve_uri(b, "common.schema.json"), "https://seallink.org/releases/v1.0.0-draft.16/schemas/common.schema.json");
        assert_eq!(resolve_uri(b, "../conformance/x.json"), "https://seallink.org/releases/v1.0.0-draft.16/conformance/x.json");
        assert_eq!(resolve_uri(b, "https://e.org/a.json"), "https://e.org/a.json");
    }
}
