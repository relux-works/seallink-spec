"""Clean-room SealLink wire layer (slice A, draft.23): Restricted RFC 8785 JCS strict parser/serializer following
SPEC-01 §7 Steps 1-5 exactly as written, the three hashes (SL-WIRE-011), and a Draft 2020-12 schema registry over the
17 normative schemas.  Written from SPEC-01 text only; no implementation code was read.
"""
import glob
import hashlib
import json
import os
import re


class Refuse(Exception):
    def __init__(self, code, why=""):
        super().__init__(code, why)
        self.code = code
        self.why = why


def sha256(b):
    return hashlib.sha256(b).digest()


def htag(tag, msg):
    t = sha256(tag.encode() if isinstance(tag, str) else tag)
    return sha256(t + t + msg)


# ------------------------------------------------------------------------------------------------
# Serializer (SL-WIRE-006): keys sorted by UTF-16 code units, literal UTF-8, only \" \\ and \n escaped.
# ------------------------------------------------------------------------------------------------
def _ser_str(s, allow_lf=False):
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(v):
    """RFC 8785 serialization for SealLink values (integers, strings, booleans, arrays, objects; no null/floats)."""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        raise TypeError("null not serializable in SealLink JCS")
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        raise TypeError("float")
    if isinstance(v, str):
        return _ser_str(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_ser_str(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise TypeError(type(v))


def jcs_bytes(v):
    return jcs(v).encode("utf-8")


# ------------------------------------------------------------------------------------------------
# Strict parser, SPEC-01 §7 Steps 1-5.
# ------------------------------------------------------------------------------------------------
NUM_TOKEN = re.compile(r"[0-9+\-.eE]+")
RFC8259_NUMBER = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?\Z")
WS = " \t\n\r"


class _Num:
    __slots__ = ("tok", "malformed")

    def __init__(self, tok, malformed):
        self.tok = tok
        self.malformed = malformed


class _Str:
    """Decoded JSON string keeping lone surrogates (escaped) so Step 4d can see them."""
    __slots__ = ("units",)

    def __init__(self, units):
        self.units = units  # list of code units/code points as ints (surrogate pairs combined)


def _lex_numbers(text):
    """Step 2c: find maximal [0-9+\\-.eE]+ tokens in value position (outside strings); classify."""
    toks = []
    i, n = 0, len(text)
    in_str = False
    prev_sig = None  # last significant char outside strings
    while i < n:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
                prev_sig = '"'
            i += 1
            continue
        if c == '"':
            in_str = True
            i += 1
            continue
        if c in WS:
            i += 1
            continue
        m = NUM_TOKEN.match(text, i)
        if m:
            j = m.end()
            tok = m.group(0)
            pre_ok = prev_sig in (":", ",", "[", "{")
            post = text[j] if j < n else None
            post_ok = post is None or post in ",}]" or post in WS
            toks.append((i, j, tok, pre_ok and post_ok))
            prev_sig = tok[-1]
            i = j
            continue
        prev_sig = c
        i += 1
    return toks


class _P:
    def __init__(self, s):
        self.s = s
        self.i = 0

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in WS:
            self.i += 1

    def err(self, why):
        raise Refuse("WIRE_JSON", why)

    def value(self, depth):
        self.ws()
        if self.i >= len(self.s):
            self.err("eof")
        c = self.s[self.i]
        if c == "{":
            return self.obj(depth + 1)
        if c == "[":
            return self.arr(depth + 1)
        if c == '"':
            return self.string()
        if self.s.startswith("true", self.i):
            self.i += 4
            return True
        if self.s.startswith("false", self.i):
            self.i += 5
            return False
        if self.s.startswith("null", self.i):
            self.i += 4
            return None
        m = NUM_TOKEN.match(self.s, self.i)
        if m:
            tok = m.group(0)
            self.i = m.end()
            if RFC8259_NUMBER.match(tok):
                return _Num(tok, False)
            if any(ch.isdigit() for ch in tok):
                return _Num(tok, True)   # lexical malformed numeric token -> replaced by 0 (Step 2c)
            self.err("non-numeric token %r" % tok)
        self.err("unexpected %r" % c)

    def obj(self, depth):
        self.i += 1
        pairs = []
        self.ws()
        if self.i < len(self.s) and self.s[self.i] == "}":
            self.i += 1
            return ("obj", pairs, depth)
        while True:
            self.ws()
            if self.i >= len(self.s) or self.s[self.i] != '"':
                self.err("expected key")
            k = self.string()
            self.ws()
            if self.i >= len(self.s) or self.s[self.i] != ":":
                self.err("expected colon")
            self.i += 1
            v = self.value(depth)
            pairs.append((k, v))
            self.ws()
            if self.i < len(self.s) and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < len(self.s) and self.s[self.i] == "}":
                self.i += 1
                return ("obj", pairs, depth)
            self.err("expected , or }")

    def arr(self, depth):
        self.i += 1
        items = []
        self.ws()
        if self.i < len(self.s) and self.s[self.i] == "]":
            self.i += 1
            return ("arr", items, depth)
        while True:
            items.append(self.value(depth))
            self.ws()
            if self.i < len(self.s) and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < len(self.s) and self.s[self.i] == "]":
                self.i += 1
                return ("arr", items, depth)
            self.err("expected , or ]")

    def string(self):
        self.i += 1
        units = []
        s = self.s
        while True:
            if self.i >= len(s):
                self.err("unterminated string")
            c = s[self.i]
            if c == '"':
                self.i += 1
                break
            if ord(c) < 0x20:
                self.err("unescaped control char")
            if c == "\\":
                if self.i + 1 >= len(s):
                    self.err("bad escape")
                e = s[self.i + 1]
                if e in '"\\/':
                    units.append(ord(e))
                    self.i += 2
                elif e in "bfnrt":
                    units.append({"b": 8, "f": 12, "n": 10, "r": 13, "t": 9}[e])
                    self.i += 2
                elif e == "u":
                    h = s[self.i + 2:self.i + 6]
                    if len(h) != 4 or not all(x in "0123456789abcdefABCDEF" for x in h):
                        self.err("bad \\u escape")
                    units.append(int(h, 16))
                    self.i += 6
                else:
                    self.err("bad escape")
            else:
                units.append(ord(c))
                self.i += 1
        # combine surrogate pairs (from \u escapes); keep lone surrogates as-is
        out = []
        j = 0
        while j < len(units):
            u = units[j]
            if 0xD800 <= u <= 0xDBFF and j + 1 < len(units) and 0xDC00 <= units[j + 1] <= 0xDFFF:
                out.append(0x10000 + ((u - 0xD800) << 10) + (units[j + 1] - 0xDC00))
                j += 2
            else:
                out.append(u)
                j += 1
        return _Str(out)


def _str_ok(cps, allow_lf):
    for cp in cps:
        if cp == 0x0A and allow_lf:
            continue
        if cp < 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF:
            return False
        if 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
            return False
    return True


LF_PATHS = {("seallink-grant/1", ("payload", "terms_text")), ("seallink-grant/1", ("terms_text",)),
            ("seallink-termination/1", ("payload", "reason")), ("seallink-termination/1", ("reason",)),
            ("seallink-card/1", ("role",))}


def _to_py(node):
    if isinstance(node, _Str):
        return "".join(chr(c) for c in node.units)
    if isinstance(node, _Num):
        return int(node.tok) if not node.malformed and re.fullmatch(r"0|[1-9][0-9]*", node.tok) else node
    if isinstance(node, tuple):
        kind, body, _ = node
        if kind == "obj":
            return {_to_py(k): _to_py(v) for k, v in body}
        return [_to_py(x) for x in body]
    return node


def parse_strict(raw, max_bytes=1048576, clause_object=False):
    """Return the parsed Python value, or raise Refuse(code) per SPEC-01 §7 Steps 1-5."""
    if len(raw) > max_bytes:                                       # Step 1
        raise Refuse("WIRE_SIZE", "pre-parse size")
    if raw.startswith(b"\xef\xbb\xbf"):                             # Step 2a
        raise Refuse("WIRE_JSON", "BOM")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refuse("WIRE_JSON", "invalid UTF-8")
    if not text or text[0] != "{" or text[-1] != "}":
        raise Refuse("WIRE_JSON", "empty / leading / trailing bytes / non-object root")
    depth = 0                                                      # Step 2b: iterative delimiter scan
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > 16:
                raise Refuse("WIRE_SIZE", "depth > 16 (lexical)")
        elif ch in "}]":
            depth -= 1
    p = _P(text)                                                   # Step 2c (syntax with malformed-number tokens)
    root = p.value(0)
    p.ws()
    if p.i != len(text):
        raise Refuse("WIRE_JSON", "trailing garbage")
    if not (isinstance(root, tuple) and root[0] == "obj"):
        raise Refuse("WIRE_JSON", "non-object root")
    # whole-tree precedence: Step 3 -> 4a -> 4b -> 4c -> 4d
    nodes = []

    def collect(n, path):
        nodes.append((n, path))
        if isinstance(n, tuple):
            kind, body, _ = n
            if kind == "obj":
                for k, v in body:
                    nodes.append((k, path + ("<key>",)))
                    collect(v, path + ("".join(chr(c) for c in k.units),))
            else:
                for x in body:
                    collect(x, path + ("[]",))
    collect(root, ())
    for n, _ in nodes:                                             # Step 3
        if isinstance(n, tuple) and n[0] == "obj":
            ks = ["".join(chr(c) for c in k.units) for k, _ in n[1]]
            if len(ks) != len(set(ks)):
                raise Refuse("WIRE_DUPLICATE")
    for n, _ in nodes:                                             # Step 4a
        if isinstance(n, tuple) and n[2] > 16:
            raise Refuse("WIRE_SIZE", "depth > 16")
    for n, _ in nodes:                                             # Step 4b
        if n is None:
            raise Refuse("WIRE_VALUE")
    for n, _ in nodes:                                             # Step 4c
        if isinstance(n, _Num):
            t = n.tok
            if n.malformed or not re.fullmatch(r"0|[1-9][0-9]*", t) or len(t) > 16 or int(t) > 9007199254740991:
                raise Refuse("WIRE_NUMBER", t[:20])
    py = _to_py(root)                                              # Step 4d (LF allowlist keyed by root/payload type)
    if "payload" in py and isinstance(py.get("payload"), dict):
        rtype = py["payload"].get("type")
    else:
        rtype = py.get("type")
    for n, path in nodes:
        if isinstance(n, _Str):
            allow = (path and path[-1] != "<key>" and ((rtype, path) in LF_PATHS or (clause_object and path == ("text",))))
            if not _str_ok(n.units, allow):
                raise Refuse("WIRE_STRING")
    if jcs(py).encode("utf-8") != raw:                             # Step 5
        raise Refuse("WIRE_NOT_CANONICAL")
    return py


# ------------------------------------------------------------------------------------------------
# Three hashes (SL-WIRE-011)
# ------------------------------------------------------------------------------------------------
def is_signed(obj):
    return isinstance(obj, dict) and "payload" in obj and ("signatures" in obj or "guardian_approvals" in obj)


def three_hashes(obj):
    payload = obj["payload"] if is_signed(obj) else obj
    pb = jcs_bytes(payload)
    oid = sha256(pb).hex()
    ca = sha256(jcs_bytes(obj)).hex()
    dig = htag(payload["type"], pb).hex() if isinstance(payload, dict) and isinstance(payload.get("type"), str) else None
    return oid, dig, ca


# ------------------------------------------------------------------------------------------------
# Schema registry (17 normative schemas) + validator
# ------------------------------------------------------------------------------------------------
_REG = None


def schema_registry():
    global _REG
    if _REG is None:
        from referencing import Registry, Resource
        res = []
        for p in sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json")):
            s = json.load(open(p, encoding="utf-8"))
            res.append((s["$id"], Resource.from_contents(s)))
        _REG = Registry().with_resources(res)
    return _REG


def schema_id_for_path(path):
    s = json.load(open(path, encoding="utf-8"))
    return s["$id"]


def validator_for(pointer):
    """pointer like 'schemas/grant.schema.json' or 'schemas/log.schema.json#/$defs/X' or conformance/schemas/..."""
    from jsonschema import Draft202012Validator
    if "#" in pointer:
        path, frag = pointer.split("#", 1)
    else:
        path, frag = pointer, ""
    sid = schema_id_for_path(path)
    ref = sid + ("#" + frag if frag else "")
    return Draft202012Validator({"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": ref},
                                registry=schema_registry())


def object_type_schema(obj_type):
    reg = json.load(open("registry/object-types.json", encoding="utf-8"))
    for t in reg.get("types", reg.get("object_types", [])):
        if t.get("type") == obj_type or t.get("name") == obj_type:
            return t
    return None
