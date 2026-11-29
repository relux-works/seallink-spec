//! Minimal closed JSON Schema Draft 2020-12 validator covering exactly the keyword set used by
//! `schemas/*.schema.json` and `conformance/schemas/chainview.schema.json`.
//!
//! Besides the boolean verdict (SPEC-01 §7 Step 8 maps ANY failure to `WIRE_MEMBER`), a
//! successful validation yields *type tags*: for every instance location that was successfully
//! validated through a `$ref` to a named `$defs` entry, the pair `(instance path, def name)`.
//! The Step 9a/9b semantic passes are driven by these tags ("schema-path-driven").

use crate::json::{parse_file, Value};
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Seg {
    Key(String),
    Idx(usize),
}

pub type IPath = Vec<Seg>;

#[derive(Clone, Debug)]
pub struct Tag {
    pub path: IPath,
    /// `<file-basename>#<json-pointer>`, e.g. `common.schema.json#/$defs/XOnlyPubkey64`.
    pub def: String,
}

pub fn at_path<'a>(root: &'a Value, path: &[Seg]) -> Option<&'a Value> {
    let mut cur = root;
    for s in path {
        cur = match s {
            Seg::Key(k) => cur.get(k)?,
            Seg::Idx(i) => cur.as_arr()?.get(*i)?,
        };
    }
    Some(cur)
}

pub fn path_string(path: &[Seg]) -> String {
    let mut s = String::new();
    for seg in path {
        match seg {
            Seg::Key(k) => {
                s.push('/');
                s.push_str(k);
            }
            Seg::Idx(i) => {
                s.push('/');
                s.push_str(&i.to_string());
            }
        }
    }
    s
}

pub struct SchemaSet {
    docs: HashMap<String, Value>,      // basename -> document
    ids: HashMap<String, String>,      // $id -> basename
    regex: Mutex<HashMap<String, Regex>>,
}

const KNOWN_KEYWORDS: &[&str] = &[
    "$schema", "$id", "$ref", "$defs", "$comment", "title", "description", "type", "properties",
    "required", "additionalProperties", "const", "enum", "pattern", "not", "if", "then", "else",
    "maxLength", "minLength", "items", "maxItems", "minItems", "minimum", "maximum", "allOf",
    "oneOf", "anyOf", "uniqueItems", "dependentRequired", "maxProperties", "minProperties",
    "unevaluatedProperties", "propertyNames", "contains", "x-seallink-allow-lf", "examples",
    "default",
];

fn scan_keywords(v: &Value, in_name_map: bool, unknown: &mut BTreeSet<String>) {
    match v {
        Value::Obj(o) => {
            for (k, x) in o {
                if !in_name_map {
                    if !KNOWN_KEYWORDS.contains(&k.as_str()) && !k.starts_with("x-") {
                        unknown.insert(k.clone());
                    }
                    match k.as_str() {
                        "properties" | "$defs" => scan_keywords(x, true, unknown),
                        "dependentRequired" | "const" | "enum" | "required" | "examples"
                        | "default" => {}
                        _ => scan_keywords(x, false, unknown),
                    }
                } else {
                    scan_keywords(x, false, unknown);
                }
            }
        }
        Value::Arr(a) => {
            for x in a {
                scan_keywords(x, false, unknown);
            }
        }
        _ => {}
    }
}

struct Ctx<'a> {
    set: &'a SchemaSet,
    tags: Vec<Tag>,
    path: IPath,
    collect: bool,
}

type Props = BTreeSet<String>;

impl SchemaSet {
    /// Load every `*.schema.json` under `<repo>/schemas` and `<repo>/conformance/schemas`.
    pub fn load(repo_root: &Path) -> Result<SchemaSet, String> {
        let mut docs = HashMap::new();
        let mut ids = HashMap::new();
        for dir in ["schemas", "conformance/schemas"] {
            let d = repo_root.join(dir);
            let rd = std::fs::read_dir(&d).map_err(|e| format!("{}: {}", d.display(), e))?;
            for ent in rd {
                let ent = ent.map_err(|e| e.to_string())?;
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.ends_with(".schema.json") {
                    continue;
                }
                let doc = parse_file(&ent.path())?;
                let mut unknown = BTreeSet::new();
                scan_keywords(&doc, false, &mut unknown);
                if !unknown.is_empty() {
                    return Err(format!("{}: unsupported schema keywords {:?}", name, unknown));
                }
                if let Some(id) = doc.str_at("$id") {
                    ids.insert(id.to_string(), name.clone());
                }
                docs.insert(name, doc);
            }
        }
        Ok(SchemaSet {
            docs,
            ids,
            regex: Mutex::new(HashMap::new()),
        })
    }

    pub fn doc(&self, basename: &str) -> Option<&Value> {
        self.docs.get(basename)
    }

    fn split_ref(r: &str) -> (&str, &str) {
        match r.find('#') {
            Some(i) => (&r[..i], &r[i + 1..]),
            None => (r, ""),
        }
    }

    fn pointer<'a>(doc: &'a Value, ptr: &str) -> Option<&'a Value> {
        let mut cur = doc;
        if ptr.is_empty() {
            return Some(cur);
        }
        for raw in ptr.trim_start_matches('/').split('/') {
            let seg = raw.replace("~1", "/").replace("~0", "~");
            cur = match cur {
                Value::Obj(o) => o.get(&seg)?,
                Value::Arr(a) => a.get(seg.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    /// Resolve `$ref` relative to the document `base` (basename). Returns (basename, schema).
    fn resolve<'a>(&'a self, base: &str, r: &str) -> Option<(String, &'a Value, String)> {
        let (doc_part, frag) = Self::split_ref(r);
        let target = if doc_part.is_empty() {
            base.to_string()
        } else if let Some(b) = self.ids.get(doc_part) {
            b.clone()
        } else {
            // relative reference: only the final path segment identifies the document
            doc_part.rsplit('/').next().unwrap_or(doc_part).to_string()
        };
        let doc = self.docs.get(&target)?;
        let sch = Self::pointer(doc, frag)?;
        let def = format!("{}#{}", target, frag);
        Some((target, sch, def))
    }

    /// Validate against a registry-style reference such as
    /// `schemas/manifest.schema.json#/$defs/Statement` or `schemas/origin.schema.json`.
    /// `Ok(tags)` on success.
    pub fn validate(&self, schema_ref: &str, inst: &Value) -> Result<Vec<Tag>, ()> {
        let (doc_part, frag) = Self::split_ref(schema_ref);
        let base = doc_part.rsplit('/').next().unwrap_or(doc_part).to_string();
        let doc = self.docs.get(&base).ok_or(())?;
        let sch = Self::pointer(doc, frag).ok_or(())?;
        let mut ctx = Ctx {
            set: self,
            tags: Vec::new(),
            path: Vec::new(),
            collect: true,
        };
        if !frag.is_empty() {
            ctx.tags.push(Tag {
                path: vec![],
                def: format!("{}#{}", base, frag),
            });
        }
        match ctx.eval(&base, sch, inst) {
            Some(_) => Ok(ctx.tags),
            None => Err(()),
        }
    }

    pub fn is_valid(&self, schema_ref: &str, inst: &Value) -> bool {
        self.validate(schema_ref, inst).is_ok()
    }

    fn regex_match(&self, pat: &str, s: &str) -> bool {
        let mut cache = self.regex.lock().unwrap();
        if !cache.contains_key(pat) {
            let re = Regex::new(pat).unwrap_or_else(|e| panic!("schema regex {:?}: {}", pat, e));
            cache.insert(pat.to_string(), re);
        }
        cache[pat].is_match(s)
    }
}

fn type_ok(t: &str, inst: &Value) -> bool {
    match t {
        "object" => matches!(inst, Value::Obj(_)),
        "array" => matches!(inst, Value::Arr(_)),
        "string" => matches!(inst, Value::Str(_)),
        "boolean" => matches!(inst, Value::Bool(_)),
        "integer" => matches!(inst, Value::Int(_)),
        "number" => matches!(inst, Value::Int(_) | Value::Num(_)),
        "null" => matches!(inst, Value::Null),
        _ => false,
    }
}

impl<'a> Ctx<'a> {
    /// Returns `Some(evaluated property names)` iff `inst` is valid against `schema`.
    fn eval(&mut self, base: &str, schema: &Value, inst: &Value) -> Option<Props> {
        let mark = self.tags.len();
        let r = self.eval_inner(base, schema, inst);
        if r.is_none() {
            self.tags.truncate(mark);
        }
        r
    }

    fn eval_inner(&mut self, base: &str, schema: &Value, inst: &Value) -> Option<Props> {
        let so = match schema {
            Value::Bool(true) => return Some(Props::new()),
            Value::Bool(false) => return None,
            Value::Obj(o) => o,
            _ => return None,
        };
        let mut evaluated = Props::new();

        if let Some(Value::Str(r)) = so.get("$ref") {
            let (nb, target, def) = self.set.resolve(base, r)?;
            let p = self.eval(&nb, target, inst)?;
            evaluated.extend(p);
            if self.collect && def.contains("/$defs/") {
                self.tags.push(Tag {
                    path: self.path.clone(),
                    def,
                });
            }
        }

        if let Some(t) = so.get("type") {
            let ok = match t {
                Value::Str(s) => type_ok(s, inst),
                Value::Arr(a) => a.iter().any(|x| x.as_str().map(|s| type_ok(s, inst)).unwrap_or(false)),
                _ => false,
            };
            if !ok {
                return None;
            }
        }
        if let Some(c) = so.get("const") {
            if c != inst {
                return None;
            }
        }
        if let Some(Value::Arr(e)) = so.get("enum") {
            if !e.iter().any(|x| x == inst) {
                return None;
            }
        }

        match inst {
            Value::Str(s) => {
                if let Some(Value::Str(p)) = so.get("pattern") {
                    if !self.set.regex_match(p, s) {
                        return None;
                    }
                }
                if so.contains_key("minLength") || so.contains_key("maxLength") {
                    let n = s.chars().count() as u64;
                    if let Some(Value::Int(m)) = so.get("minLength") {
                        if n < *m {
                            return None;
                        }
                    }
                    if let Some(Value::Int(m)) = so.get("maxLength") {
                        if n > *m {
                            return None;
                        }
                    }
                }
            }
            Value::Int(i) => {
                if let Some(Value::Int(m)) = so.get("minimum") {
                    if i < m {
                        return None;
                    }
                }
                if let Some(Value::Int(m)) = so.get("maximum") {
                    if i > m {
                        return None;
                    }
                }
            }
            Value::Num(_) => {
                // Non-uint53 numbers never reach Step 8 on the wire path; fail closed on bounds.
                if so.contains_key("minimum") || so.contains_key("maximum") {
                    return None;
                }
            }
            Value::Arr(a) => {
                if let Some(Value::Int(m)) = so.get("minItems") {
                    if (a.len() as u64) < *m {
                        return None;
                    }
                }
                if let Some(Value::Int(m)) = so.get("maxItems") {
                    if (a.len() as u64) > *m {
                        return None;
                    }
                }
                if let Some(Value::Bool(true)) = so.get("uniqueItems") {
                    for i in 0..a.len() {
                        for j in 0..i {
                            if a[i] == a[j] {
                                return None;
                            }
                        }
                    }
                }
                if let Some(items) = so.get("items") {
                    for (i, e) in a.iter().enumerate() {
                        self.path.push(Seg::Idx(i));
                        let r = self.eval(base, items, e);
                        self.path.pop();
                        r?;
                    }
                }
                if let Some(c) = so.get("contains") {
                    let mut any = false;
                    for (i, e) in a.iter().enumerate() {
                        self.path.push(Seg::Idx(i));
                        let r = self.eval(base, c, e);
                        self.path.pop();
                        if r.is_some() {
                            any = true;
                        }
                    }
                    if !any {
                        return None;
                    }
                }
            }
            Value::Obj(o) => {
                if let Some(Value::Int(m)) = so.get("minProperties") {
                    if (o.len() as u64) < *m {
                        return None;
                    }
                }
                if let Some(Value::Int(m)) = so.get("maxProperties") {
                    if (o.len() as u64) > *m {
                        return None;
                    }
                }
                if let Some(Value::Arr(req)) = so.get("required") {
                    for r in req {
                        if let Value::Str(k) = r {
                            if !o.contains_key(k) {
                                return None;
                            }
                        }
                    }
                }
                if let Some(Value::Obj(dr)) = so.get("dependentRequired") {
                    for (k, deps) in dr {
                        if o.contains_key(k) {
                            if let Value::Arr(deps) = deps {
                                for d in deps {
                                    if let Value::Str(dk) = d {
                                        if !o.contains_key(dk) {
                                            return None;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(pn) = so.get("propertyNames") {
                    for k in o.keys() {
                        let kv = Value::Str(k.clone());
                        let saved = self.collect;
                        self.collect = false;
                        let r = self.eval(base, pn, &kv);
                        self.collect = saved;
                        r?;
                    }
                }
                let props = so.get("properties").and_then(|p| p.as_obj());
                if let Some(props) = props {
                    for (k, sub) in props {
                        if let Some(child) = o.get(k) {
                            self.path.push(Seg::Key(k.clone()));
                            let r = self.eval(base, sub, child);
                            self.path.pop();
                            r?;
                            evaluated.insert(k.clone());
                        }
                    }
                }
                if let Some(ap) = so.get("additionalProperties") {
                    for (k, child) in o {
                        if props.map(|p| p.contains_key(k)).unwrap_or(false) {
                            continue;
                        }
                        self.path.push(Seg::Key(k.clone()));
                        let r = self.eval(base, ap, child);
                        self.path.pop();
                        r?;
                        evaluated.insert(k.clone());
                    }
                }
            }
            _ => {}
        }

        if let Some(Value::Arr(all)) = so.get("allOf") {
            for sub in all {
                let p = self.eval(base, sub, inst)?;
                evaluated.extend(p);
            }
        }
        if let Some(Value::Arr(any)) = so.get("anyOf") {
            let mut ok = false;
            for sub in any {
                if let Some(p) = self.eval(base, sub, inst) {
                    ok = true;
                    evaluated.extend(p);
                }
            }
            if !ok {
                return None;
            }
        }
        if let Some(Value::Arr(one)) = so.get("oneOf") {
            let mut hits = 0usize;
            let mut keep: Option<(Props, Vec<Tag>)> = None;
            for sub in one {
                let mark = self.tags.len();
                if let Some(p) = self.eval(base, sub, inst) {
                    hits += 1;
                    let t = self.tags.split_off(mark);
                    if hits == 1 {
                        keep = Some((p, t));
                    }
                }
            }
            if hits != 1 {
                return None;
            }
            let (p, t) = keep.unwrap();
            evaluated.extend(p);
            self.tags.extend(t);
        }
        if let Some(n) = so.get("not") {
            let mark = self.tags.len();
            let saved = self.collect;
            self.collect = false;
            let r = self.eval(base, n, inst);
            self.collect = saved;
            self.tags.truncate(mark);
            if r.is_some() {
                return None;
            }
        }
        if let Some(cond) = so.get("if") {
            match self.eval(base, cond, inst) {
                Some(p) => {
                    evaluated.extend(p);
                    if let Some(t) = so.get("then") {
                        let p = self.eval(base, t, inst)?;
                        evaluated.extend(p);
                    }
                }
                None => {
                    if let Some(e) = so.get("else") {
                        let p = self.eval(base, e, inst)?;
                        evaluated.extend(p);
                    }
                }
            }
        }
        if let Some(up) = so.get("unevaluatedProperties") {
            if let Value::Obj(o) = inst {
                for (k, child) in o {
                    if evaluated.contains(k) {
                        continue;
                    }
                    self.path.push(Seg::Key(k.clone()));
                    let r = self.eval(base, up, child);
                    self.path.pop();
                    r?;
                    evaluated.insert(k.clone());
                }
            }
        }
        Some(evaluated)
    }
}
