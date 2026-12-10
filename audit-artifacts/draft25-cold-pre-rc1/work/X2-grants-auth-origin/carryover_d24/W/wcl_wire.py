"""Clean-room SealLink wire layer for draft.24 (slice W).

Written from spec/SPEC-01-wire-and-crypto.md (draft.24) §1-§3 and §7 Steps 1-5 ONLY; no implementation code was read.
Structure follows the draft.23 slice-A audit library cl23_wire.py, but Steps 2a/2b and the LF allowlist were rewritten
for the draft.24 text:
  * Step 2a (SPEC-01:203) rejects only invalid UTF-8, BOM, empty input, first byte != '{', and trailing ASCII
    whitespace (0x20 0x09 0x0D 0x0A).  Other trailing bytes are left to Step 2c.
  * Step 2b (SPEC-01:204) is a lexical delimiter scan that starts at depth 0, refuses WIRE_SIZE as soon as depth > 16
    BEFORE closer underflow, and halts on underflow (so 2c refuses WIRE_JSON).
  * Step 2c (SPEC-01:205) parses with lexical malformed numeric tokens replaced by 0 and keeps lone surrogates.
  * Whole-tree precedence 3 -> 4a -> 4b -> 4c -> 4d, then Step 5 RFC 8785 round trip.
  * LF allowlist partitioned by envelope vs bare shape (SPEC-01:21).
Every function cites the SPEC line it implements.
"""
import glob
import hashlib
import json
import re

SPEC01 = "spec/SPEC-01-wire-and-crypto.md"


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


# ---------------------------------------------------------------------------------------------------------------
# Serializer (SL-WIRE-006, SPEC-01:22): keys sorted by UTF-16 code units, literal UTF-8, only \" \\ and \n escaped,
# canonical decimal integers.
# ---------------------------------------------------------------------------------------------------------------
def _ser_str(s):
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
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        raise TypeError("null")
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _ser_str(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_ser_str(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise TypeError(type(v))


def jcs_bytes(v):
    return jcs(v).encode("utf-8")


# ---------------------------------------------------------------------------------------------------------------
# Parser nodes
# ---------------------------------------------------------------------------------------------------------------
NUMCHARS = set("0123456789+-.eE")
RFC8259_NUMBER = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?\Z")
WS = " \t\n\r"


class Num:
    __slots__ = ("tok", "malformed")

    def __init__(self, tok, malformed):
        self.tok, self.malformed = tok, malformed


class Str:
    """Decoded string as a list of code points; lone surrogates are preserved as distinct units (SPEC-01:205)."""
    __slots__ = ("cps",)

    def __init__(self, cps):
        self.cps = tuple(cps)

    def text(self):
        return "".join(chr(c) for c in self.cps)


class Obj:
    __slots__ = ("pairs", "depth")

    def __init__(self, pairs, depth):
        self.pairs, self.depth = pairs, depth


class Arr:
    __slots__ = ("items", "depth")

    def __init__(self, items, depth):
        self.items, self.depth = items, depth


NULL = object()


class _Parser:
    def __init__(self, s):
        self.s, self.i, self.n = s, 0, len(s)

    def err(self, why):
        raise Refuse("WIRE_JSON", why)

    def ws(self):
        while self.i < self.n and self.s[self.i] in WS:
            self.i += 1

    def value(self, depth):
        self.ws()
        if self.i >= self.n:
            self.err("eof")
        c = self.s[self.i]
        if c == "{":
            return self.obj(depth + 1)
        if c == "[":
            return self.arr(depth + 1)
        if c == '"':
            return self.string()
        for lit, val in (("true", True), ("false", False), ("null", NULL)):
            if self.s.startswith(lit, self.i):
                self.i += len(lit)
                return val
        if c in NUMCHARS:
            j = self.i
            while j < self.n and self.s[j] in NUMCHARS:
                j += 1
            tok = self.s[self.i:j]
            prev = self.s[self.i - 1] if self.i > 0 else ""
            nxt = self.s[j] if j < self.n else None
            self.i = j
            if RFC8259_NUMBER.match(tok):
                return Num(tok, False)
            # SPEC-01:205 lexical malformed ASCII numeric VALUE token: value position, >= 1 ASCII digit
            in_value_pos = prev in (":", ",", "[", "{") or prev in WS
            followed_ok = nxt is None or nxt in ",}]" or nxt in WS
            if any(ch.isdigit() for ch in tok) and in_value_pos and followed_ok:
                return Num(tok, True)
            self.err("non-numeric token %r" % tok)
        self.err("unexpected %r" % c)

    def obj(self, depth):
        self.i += 1
        pairs = []
        self.ws()
        if self.i < self.n and self.s[self.i] == "}":
            self.i += 1
            return Obj(pairs, depth)
        while True:
            self.ws()
            if self.i >= self.n or self.s[self.i] != '"':
                self.err("expected key")
            k = self.string()
            self.ws()
            if self.i >= self.n or self.s[self.i] != ":":
                self.err("expected colon")
            self.i += 1
            v = self.value(depth)
            pairs.append((k, v))
            self.ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.s[self.i] == "}":
                self.i += 1
                return Obj(pairs, depth)
            self.err("expected , or }")

    def arr(self, depth):
        self.i += 1
        items = []
        self.ws()
        if self.i < self.n and self.s[self.i] == "]":
            self.i += 1
            return Arr(items, depth)
        while True:
            items.append(self.value(depth))
            self.ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.s[self.i] == "]":
                self.i += 1
                return Arr(items, depth)
            self.err("expected , or ]")

    def string(self):
        self.i += 1
        units = []
        s = self.s
        while True:
            if self.i >= self.n:
                self.err("unterminated string")
            c = s[self.i]
            if c == '"':
                self.i += 1
                break
            if ord(c) < 0x20:
                self.err("unescaped control char < 0x20")
            if c == "\\":
                e = s[self.i + 1] if self.i + 1 < self.n else ""
                if e in ('"', "\\", "/"):
                    units.append(ord(e))
                    self.i += 2
                elif e in ("b", "f", "n", "r", "t"):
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
        cps = []
        j = 0
        while j < len(units):
            u = units[j]
            if 0xD800 <= u <= 0xDBFF and j + 1 < len(units) and 0xDC00 <= units[j + 1] <= 0xDFFF:
                cps.append(0x10000 + ((u - 0xD800) << 10) + (units[j + 1] - 0xDC00))
                j += 2
            else:
                cps.append(u)
                j += 1
        return Str(cps)


def forbidden_cp(cp):
    """SL-WIRE-005 (SPEC-01:21) / Step 4d (SPEC-01:211) code point ban (LF handled by caller)."""
    if cp < 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF:
        return True
    if 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
        return True
    return False


def lf_allowed_paths(root_py):
    """SPEC-01:21 draft.24 partition: if root contains "payload" ONLY envelope paths apply (no fallback to root type)."""
    if isinstance(root_py, dict) and "payload" in root_py:
        p = root_py["payload"]
        t = p.get("type") if isinstance(p, dict) else None
        return {("payload", "terms_text")} if t == "seallink-grant/1" else (
            {("payload", "reason")} if t == "seallink-termination/1" else set())
    if not isinstance(root_py, dict):
        return set()
    t = root_py.get("type")
    if t == "seallink-grant/1":
        return {("terms_text",)}
    if t == "seallink-termination/1":
        return {("reason",)}
    if t == "seallink-card/1":
        return {("role",)}
    if "type" not in root_py and set(root_py) <= {"text", "title", "machine_terms"}:
        return {("text",)}
    return set()


def to_py(node):
    if isinstance(node, Str):
        return node.text()
    if isinstance(node, Num):
        return int(node.tok) if (not node.malformed and re.fullmatch(r"0|[1-9][0-9]*", node.tok)) else node
    if isinstance(node, Obj):
        return {to_py(k): to_py(v) for k, v in node.pairs}
    if isinstance(node, Arr):
        return [to_py(x) for x in node.items]
    if node is NULL:
        return None
    return node


def parse_strict(raw, max_bytes=1048576, trace=None):
    """Return the parsed value or raise Refuse(code) following SPEC-01 §7 Steps 1-5 (draft.24)."""
    t = trace if trace is not None else []
    if len(raw) > max_bytes:                                                    # Step 1 (SPEC-01:201)
        raise Refuse("WIRE_SIZE", "step1 pre-parse size")
    # Step 2a (SPEC-01:203): byte-level pre-scan
    if raw.startswith(b"\xef\xbb\xbf"):
        raise Refuse("WIRE_JSON", "step2a BOM")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refuse("WIRE_JSON", "step2a invalid UTF-8")
    if not raw:
        raise Refuse("WIRE_JSON", "step2a empty")
    if raw[0:1] != b"{":
        raise Refuse("WIRE_JSON", "step2a first byte != '{'")
    if raw[-1:] in (b" ", b"\t", b"\r", b"\n"):
        raise Refuse("WIRE_JSON", "step2a trailing ASCII whitespace")
    t.append("2a ok")
    # Step 2b (SPEC-01:204): iterative lexical container depth scan, before syntax parsing
    depth = 0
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
                raise Refuse("WIRE_SIZE", "step2b lexical depth > 16")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                break                                                           # halt; 2c refuses WIRE_JSON
    t.append("2b ok")
    # Step 2c (SPEC-01:205)
    p = _Parser(text)
    root = p.value(0)
    p.ws()
    if p.i != len(text):
        raise Refuse("WIRE_JSON", "step2c trailing garbage after root")
    if not isinstance(root, Obj):
        raise Refuse("WIRE_JSON", "step2c non-object root")
    t.append("2c ok")
    nodes = []

    def walk(n, path):
        nodes.append((n, path, False))
        if isinstance(n, Obj):
            for k, v in n.pairs:
                nodes.append((k, path, True))
                walk(v, path + (k.text(),))
        elif isinstance(n, Arr):
            for x in n.items:
                walk(x, path + ("[]",))
    walk(root, ())
    for n, _, _ in nodes:                                                      # Step 3 (SPEC-01:206)
        if isinstance(n, Obj):
            ks = [k.cps for k, _ in n.pairs]
            if len(ks) != len(set(ks)):
                raise Refuse("WIRE_DUPLICATE", "step3")
    for n, _, _ in nodes:                                                      # Step 4a (SPEC-01:208)
        if isinstance(n, (Obj, Arr)) and n.depth > 16:
            raise Refuse("WIRE_SIZE", "step4a")
    for n, _, _ in nodes:                                                      # Step 4b (SPEC-01:209)
        if n is NULL:
            raise Refuse("WIRE_VALUE", "step4b null")
    for n, _, _ in nodes:                                                      # Step 4c (SPEC-01:210)
        if isinstance(n, Num):
            tok = n.tok
            if n.malformed:
                raise Refuse("WIRE_NUMBER", "step4c malformed token %r" % tok[:24])
            if not re.fullmatch(r"0|[1-9][0-9]*", tok):
                raise Refuse("WIRE_NUMBER", "step4c non-uint53 form %r" % tok[:24])
            if len(tok) > 16 or int(tok) > 9007199254740991:
                raise Refuse("WIRE_NUMBER", "step4c > 2^53-1")
    py = to_py(root)
    allow = lf_allowed_paths(py)
    for n, path, is_key in nodes:                                              # Step 4d (SPEC-01:211)
        if isinstance(n, Str):
            lf_ok = (not is_key) and path in allow
            for cp in n.cps:
                if cp == 0x0A and lf_ok:
                    continue
                if forbidden_cp(cp):
                    raise Refuse("WIRE_STRING", "step4d U+%04X at %r" % (cp, path))
    t.append("4 ok")
    if jcs(py).encode("utf-8", "surrogatepass") != raw:                       # Step 5 (SPEC-01:212)
        raise Refuse("WIRE_NOT_CANONICAL", "step5")
    return py


# ---------------------------------------------------------------------------------------------------------------
# Three hashes (SL-WIRE-011, SPEC-01:47)
# ---------------------------------------------------------------------------------------------------------------
def signing_digest(env):
    pb = jcs_bytes(env["payload"])
    return htag(env["payload"]["type"], pb)


# ---------------------------------------------------------------------------------------------------------------
# Draft 2020-12 schema registry over the 17 normative schemas (third-party jsonschema 4.23.0 + referencing)
# ---------------------------------------------------------------------------------------------------------------
_REG = None
_IDS = {}


def schema_registry():
    global _REG
    if _REG is None:
        from referencing import Registry, Resource
        res = []
        for p in sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json")):
            s = json.load(open(p, encoding="utf-8"))
            _IDS[p] = s["$id"]
            res.append((s["$id"], Resource.from_contents(s)))
        _REG = Registry().with_resources(res)
    return _REG


def validator_for(pointer):
    """pointer: 'schemas/x.schema.json' or 'schemas/x.schema.json#/$defs/Y'."""
    from jsonschema import Draft202012Validator
    schema_registry()
    path, _, frag = pointer.partition("#")
    ref = _IDS[path] + ("#" + frag if frag else "")
    return Draft202012Validator({"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": ref},
                                registry=schema_registry())


def schema_errors(pointer, obj, limit=5):
    v = validator_for(pointer)
    out = []
    for e in v.iter_errors(obj):
        out.append("%s: %s" % ("/".join(str(x) for x in e.absolute_path), e.message[:160]))
        if len(out) >= limit:
            break
    return out


def object_types():
    reg = json.load(open("registry/object-types.json", encoding="utf-8"))
    return {t["type"]: t for t in reg["types"]}


def spec_line(path, needle):
    """Return 1-based line number of the first line containing needle (for live anchors)."""
    for i, l in enumerate(open(path, encoding="utf-8"), 1):
        if needle in l:
            return i
    return None
