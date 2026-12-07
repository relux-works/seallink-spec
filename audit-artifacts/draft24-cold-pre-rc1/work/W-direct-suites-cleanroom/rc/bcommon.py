"""Shared helpers for slice B (runner input contract), clean-room.

Reads ONLY the normative corpus (vectors/RUNNERS.md, schemas/*.schema.json,
conformance/schemas/*.schema.json) and vectors/*.json. Never reads tools/.
All paths are relative to the repo root (run scripts from the repo root).
"""
import glob
import json
import re

RUNNERS = "vectors/RUNNERS.md"
RC_SCHEMA = "schemas/runner-contract.schema.json"
CV_SCHEMA = "conformance/schemas/chainview.schema.json"
SEC = "vectors/security-conformance.json"
MAT = "vectors/refusal-coverage-matrix.json"
TRACES = [
    "vectors/trace-01-mail-offline-revoke.json",
    "vectors/trace-02-guardian-succession-assent.json",
    "vectors/trace-03-delegation-pool-single-use.json",
    "vectors/trace-04-agent-guardian-intake.json",
]


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def runners_lines():
    with open(RUNNERS, encoding="utf-8") as f:
        return f.read().splitlines()


def find_line(pattern, lines=None, start=0):
    """1-based line number of first line containing `pattern` (plain substring)."""
    lines = lines or runners_lines()
    for i, ln in enumerate(lines[start:], start + 1):
        if pattern in ln:
            return i
    return None


def _ticks(s):
    return re.findall(r"`([^`]+)`", s)


def parse_s4():
    """Parse RUNNERS.md §4 tables.

    Returns {runner: {"line": n, "section": "4.x", "suites": {"matrix","security"},
                       "req": {"matrix": set, "security": set}, "opt": set, "pipeline": str}}
    Annotation grammar handled (all forms present in draft.22):
      `a`, `b` *(+ `c`, `d` in Matrix)*         -> both: a,b ; matrix also c,d
      `x` *(Matrix)* or `y` *(Security)*         -> matrix: x ; security: y
      `chain`, `notary` *(Security)* or `notary_act`, `log_ctx` *(Matrix)*
                                                -> security: chain,notary ; matrix: chain,notary_act,log_ctx
                                                   (`chain` treated as common; reported separately as ambiguous)
    """
    lines = runners_lines()
    out = {}
    sec = None
    in4 = False
    for i, ln in enumerate(lines, 1):
        if ln.startswith("## 4."):
            in4 = True
            continue
        if in4 and ln.startswith("## 5."):
            break
        if not in4:
            continue
        m = re.match(r"^### (4\.\d)", ln)
        if m:
            sec = m.group(1)
            continue
        if not ln.startswith("| `"):
            continue
        cols = [c.strip() for c in ln.strip().strip("|").split(" | ")]
        name = _ticks(cols[0])[0]
        suites_col = cols[1]
        suites = set()
        if "Both" in suites_col:
            suites = {"matrix", "security"}
        else:
            if "Matrix" in suites_col:
                suites.add("matrix")
            if "Security" in suites_col:
                suites.add("security")
        reqc, optc = cols[2], cols[3]
        req = {"matrix": set(), "security": set()}
        ambiguous = None
        if reqc.strip() == "—":
            pass
        elif "*(+" in reqc:
            base, extra = reqc.split("*(+", 1)
            b = set(_ticks(base))
            req["matrix"] |= b | set(_ticks(extra.split(" in ")[0]))
            req["security"] |= b
            if " in Matrix" not in extra:
                raise SystemExit("unexpected annotation " + reqc)
        elif "*(Matrix)*" in reqc or "*(Security)*" in reqc:
            parts = re.split(r"\s+or\s+", reqc)
            parsed = []
            for p in parts:
                which = "matrix" if "*(Matrix)*" in p else "security"
                parsed.append((which, set(_ticks(p))))
            common = set()
            # `chain` listed only before the first annotation: treat as common
            if len(parsed) == 2 and "chain" in parsed[0][1] and "chain" not in parsed[1][1]:
                common = {"chain"}
                ambiguous = "`chain` appears only in the first alternative; treated as common"
            for which, ks in parsed:
                req[which] |= ks | common
        else:
            ks = set(_ticks(reqc))
            req["matrix"] |= ks
            req["security"] |= ks
        opt = set() if optc.strip() == "—" else set(_ticks(optc))
        for s in ("matrix", "security"):
            if s not in suites:
                req[s] = set()
        out[name] = {"line": i, "section": sec, "suites": suites, "req": req, "opt": opt,
                     "pipeline": cols[4] if len(cols) > 4 else "", "req_raw": reqc,
                     "ambiguous": ambiguous}
    return out


def s4_header_claims():
    lines = runners_lines()
    claims = {}
    for i, ln in enumerate(lines, 1):
        m = re.match(r"^## 4\. .*\(`(\d+)` Security / `(\d+)` Matrix Runners\)", ln)
        if m:
            claims["total"] = {"security": int(m.group(1)), "matrix": int(m.group(2)), "line": i}
        m = re.match(r"^### (4\.\d) .*\(`(\d+)` runners\)", ln)
        if m:
            claims[m.group(1)] = {"count": int(m.group(2)), "line": i}
    return claims


def schema_runner_branches(rc, case_def):
    out = {}
    for br in rc["$defs"][case_def]["allOf"]:
        r = br["if"]["properties"]["runner"]["const"]
        out[r] = br["then"]["properties"]["inputs"]
    return out


def all_schemas():
    paths = sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json"))
    return {p: load(p) for p in paths}


def registry():
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    reg = Registry()
    for p, s in all_schemas().items():
        reg = reg.with_resource(s["$id"], Resource.from_contents(s, default_specification=DRAFT202012))
    return reg


def validator(defpath, reg=None, rc=None):
    """Validator for `schemas/runner-contract.schema.json#/$defs/<defpath>` (or any $id#pointer)."""
    import jsonschema
    reg = reg or registry()
    rc = rc or load(RC_SCHEMA)
    if defpath.startswith("http"):
        ref = defpath
    else:
        ref = rc["$id"] + "#/$defs/" + defpath
    return jsonschema.Draft202012Validator({"$ref": ref}, registry=reg)


def resolve_ref(ref, base_id, schemas_by_id):
    """Resolve a $ref (relative or absolute, with JSON pointer fragment) -> (schema_obj, new_base_id)."""
    from urllib.parse import urljoin
    full = urljoin(base_id, ref)
    doc, _, frag = full.partition("#")
    s = schemas_by_id[doc]
    node = s
    if frag:
        for part in frag.lstrip("/").split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            node = node[part]
    return node, doc


def schemas_by_id():
    return {s["$id"]: s for s in all_schemas().values()}


def deref(node, base, sbi, depth=0):
    """Follow a chain of pure $ref nodes. Returns (node, base)."""
    while isinstance(node, dict) and "$ref" in node and depth < 50:
        node, base = resolve_ref(node["$ref"], base, sbi)
        depth += 1
    return node, base


def result(confirmed, reason):
    print(("RESULT: CONFIRMED " if confirmed else "RESULT: NOT-CONFIRMED ") + reason)
    raise SystemExit(0 if confirmed else 1)


# ---------------------------------------------------------------------------
# Minimal Restricted RFC 8785 JCS (integers only; SealLink forbids floats on wire) + the
# SPEC-01 SL-WIRE-011 hashes (object_id = SHA256(JCS(payload)), H_tag BIP-340 tagged hash).
def _jcs_str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(o, "\\u%04x" % o))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(o):
    if o is None:
        return "null"
    if o is True:
        return "true"
    if o is False:
        return "false"
    if isinstance(o, int):
        return str(o)
    if isinstance(o, float):
        raise ValueError("float not allowed in Restricted JCS")
    if isinstance(o, str):
        return _jcs_str(o)
    if isinstance(o, list):
        return "[" + ",".join(jcs(x) for x in o) + "]"
    if isinstance(o, dict):
        ks = sorted(o, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_str(k) + ":" + jcs(o[k]) for k in ks) + "}"
    raise TypeError(type(o))


def jcs_bytes(o):
    return jcs(o).encode("utf-8")


def sha256_hex(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def object_id(payload):
    return sha256_hex(jcs_bytes(payload))


def h_tag(tag, msg):
    import hashlib
    t = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(t + t + msg).digest()


# ---------------------------------------------------------------------------
# Schema-guided instance walker: yields (def_key, json_path, instance) for every `$ref` to a `$defs/<X>`
# entry that an instance location is validated against (def_key = "<schema-file-basename>#<X>").
# Handles $ref, properties, additionalProperties, patternProperties, items, prefixItems, allOf,
# if/then/else, oneOf/anyOf (alternative chosen by cheap type test, else by full validation).
class Walker:
    def __init__(self):
        import jsonschema  # noqa: F401
        self.sbi = schemas_by_id()
        self.reg = registry()
        self._vcache = {}

    @staticmethod
    def _tname(x):
        if x is None:
            return "null"
        if isinstance(x, bool):
            return "boolean"
        if isinstance(x, int):
            return "integer"
        if isinstance(x, float):
            return "number"
        if isinstance(x, str):
            return "string"
        if isinstance(x, list):
            return "array"
        return "object"

    def _abs(self, node, base):
        from urllib.parse import urljoin
        if isinstance(node, dict):
            return {k: (urljoin(base, v) if k == "$ref" else self._abs(v, base)) for k, v in node.items()}
        if isinstance(node, list):
            return [self._abs(v, base) for v in node]
        return node

    def valid(self, node, base, inst):
        import jsonschema
        key = (id(node), base)
        v = self._vcache.get(key)
        if v is None:
            v = jsonschema.Draft202012Validator(self._abs(node, base), registry=self.reg)
            self._vcache[key] = v
        return v.is_valid(inst)

    def _type_ok(self, node, base, inst, depth=0):
        node, base = deref(node, base, self.sbi)
        if not isinstance(node, dict):
            return node is not False
        t = node.get("type")
        tn = self._tname(inst)
        if t is not None:
            ts = t if isinstance(t, list) else [t]
            if tn not in ts and not (tn == "integer" and "number" in ts):
                return False
        if "const" in node and node["const"] != inst:
            return False
        if "enum" in node and inst not in node["enum"]:
            return False
        return True

    def walk(self, node, base, inst, path, out, depth=0):
        if depth > 200 or not isinstance(node, dict):
            return
        if "$ref" in node:
            tgt, nbase = resolve_ref(node["$ref"], base, self.sbi)
            frag = node["$ref"].split("#", 1)[1] if "#" in node["$ref"] else ""
            if frag.startswith("/$defs/"):
                out.append((nbase.rsplit("/", 1)[-1] + "#" + frag[len("/$defs/"):], tuple(path), inst))
            self.walk(tgt, nbase, inst, path, out, depth + 1)
        for kw in ("allOf",):
            for sub in node.get(kw, []):
                self.walk(sub, base, inst, path, out, depth + 1)
        if "if" in node:
            if self.valid(node["if"], base, inst):
                if "then" in node:
                    self.walk(node["then"], base, inst, path, out, depth + 1)
            elif "else" in node:
                self.walk(node["else"], base, inst, path, out, depth + 1)
        for kw in ("oneOf", "anyOf"):
            if kw in node:
                alts = [a for a in node[kw] if self._type_ok(a, base, inst)]
                if len(alts) > 1:
                    alts = [a for a in alts if self.valid(a, base, inst)]
                for a in alts[:1] if kw == "oneOf" else alts:
                    self.walk(a, base, inst, path, out, depth + 1)
        if isinstance(inst, dict):
            props = node.get("properties", {})
            pats = node.get("patternProperties", {})
            ap = node.get("additionalProperties")
            import re as _re
            for k, v in inst.items():
                if k in props:
                    self.walk(props[k], base, v, path + [k], out, depth + 1)
                    continue
                hit = False
                for pat, sub in pats.items():
                    if _re.search(pat, k):
                        hit = True
                        self.walk(sub, base, v, path + [k], out, depth + 1)
                if not hit and isinstance(ap, dict):
                    self.walk(ap, base, v, path + ["*"], out, depth + 1)
        if isinstance(inst, list):
            pre = node.get("prefixItems", [])
            for i, v in enumerate(inst):
                if i < len(pre):
                    self.walk(pre[i], base, v, path + [i], out, depth + 1)
                elif isinstance(node.get("items"), dict):
                    self.walk(node["items"], base, v, path + ["[]"], out, depth + 1)


def case_def_walk(walker, rc, case, suite):
    """Walk one vector case: picks the per-runner branch directly (the if/then runner switch)."""
    base = rc["$id"]
    cdef = "MatrixCase" if suite == "matrix" else "SecurityCase"
    out = []
    br = None
    for b in rc["$defs"][cdef]["allOf"]:
        if b["if"]["properties"]["runner"]["const"] == case["runner"]:
            br = b["then"]["properties"]["inputs"]
            break
    walker.walk(br, base, case["inputs"], ["inputs"], out)
    return out
