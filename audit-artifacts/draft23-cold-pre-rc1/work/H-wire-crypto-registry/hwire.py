"""Slice H clean-room implementation of the SPEC-01 §7 wire pipeline (Steps 1-10, scoped).

Written ONLY from spec/SPEC-01-wire-and-crypto.md (+ the registries/schemas it references).  Used to derive the
expected refusal of every wire vector from the text and compare with vectors/*.json.  Scope notes:
  * Steps 1-8, 9a, 9b.1 (rules listed in SPEC-01), 9b.3, 9b.4, 9b.5, 9b.6 and Step 10 are implemented generically;
  * Step 9b.2 implements forbidden/unknown-scheme checks only (no vector in scope carries locators);
  * FIDO2 (SPEC-01 §4.1 rules 2-4) is implemented in full for wire self-consistency (no expected_rp_id binding,
    which SPEC-01 §4.1 rule 1 assigns to domain verifiers).
"""
import base64
import hashlib
import json
import math
import re
import unicodedata

import hcrypto as C
from hlib import OBJECT_TYPES, schema_docs, validator, load_json, jcs as jcs_str, h_tag

REFUSAL = {c["code"] for c in load_json("registry/refusal-codes.json")["codes"]}


class Refuse(Exception):
    def __init__(self, code, why=""):
        super().__init__(code + (": " + why if why else ""))
        self.code = code
        self.why = why


# =========================================================================== Steps 1-5 (strict JCS reader)
class Num:
    __slots__ = ("tok", "bad")

    def __init__(self, tok, bad):
        self.tok, self.bad = tok, bad


class Obj:
    __slots__ = ("pairs",)

    def __init__(self, pairs):
        self.pairs = pairs


NUM_RE = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?\Z")
NUMCH = set("0123456789+-.eE")
WS = " \t\n\r"


class _P:
    def __init__(self, s):
        self.s, self.i = s, 0

    def err(self, why):
        raise Refuse("WIRE_JSON", why + f" at {self.i}")

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in WS:
            self.i += 1

    def value(self):
        self.ws()
        if self.i >= len(self.s):
            self.err("eof")
        c = self.s[self.i]
        if c == "{":
            return self.obj()
        if c == "[":
            return self.arr()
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
        if c in NUMCH:
            j = self.i
            while j < len(self.s) and self.s[j] in NUMCH:
                j += 1
            tok = self.s[self.i:j]
            follow_ok = j == len(self.s) or self.s[j] in ",}]" + WS
            if not any(ch.isdigit() and ch.isascii() for ch in tok):
                self.err("numeric token without digit")
            if NUM_RE.match(tok):
                self.i = j
                return Num(tok, False)
            if not follow_ok:
                self.err("malformed token followed by non-delimiter")
            self.i = j
            return Num(tok, True)  # lexical malformed numeric value token (replaced by 0 for syntax)
        self.err("unexpected char %r" % c)

    def obj(self):
        self.i += 1
        pairs = []
        self.ws()
        if self.i < len(self.s) and self.s[self.i] == "}":
            self.i += 1
            return Obj(pairs)
        while True:
            self.ws()
            if self.i >= len(self.s) or self.s[self.i] != '"':
                self.err("expected key")
            k = self.string()
            self.ws()
            if self.i >= len(self.s) or self.s[self.i] != ":":
                self.err("expected colon")
            self.i += 1
            v = self.value()
            pairs.append((k, v))
            self.ws()
            if self.i < len(self.s) and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < len(self.s) and self.s[self.i] == "}":
                self.i += 1
                return Obj(pairs)
            self.err("expected , or }")

    def arr(self):
        self.i += 1
        out = []
        self.ws()
        if self.i < len(self.s) and self.s[self.i] == "]":
            self.i += 1
            return out
        while True:
            out.append(self.value())
            self.ws()
            if self.i < len(self.s) and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < len(self.s) and self.s[self.i] == "]":
                self.i += 1
                return out
            self.err("expected , or ]")

    def string(self):
        self.i += 1
        out = []
        s = self.s
        while True:
            if self.i >= len(s):
                self.err("unterminated string")
            c = s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if ord(c) < 0x20:
                self.err("unescaped control char")
            if c == "\\":
                self.i += 1
                if self.i >= len(s):
                    self.err("bad escape")
                e = s[self.i]
                if e in '"\\/':
                    out.append(e)
                elif e == "b":
                    out.append("\b")
                elif e == "f":
                    out.append("\f")
                elif e == "n":
                    out.append("\n")
                elif e == "r":
                    out.append("\r")
                elif e == "t":
                    out.append("\t")
                elif e == "u":
                    h = s[self.i + 1:self.i + 5]
                    if not re.fullmatch(r"[0-9a-fA-F]{4}", h):
                        self.err("bad \\u")
                    cp = int(h, 16)
                    self.i += 4
                    if 0xD800 <= cp <= 0xDBFF and s[self.i + 1:self.i + 3] == "\\u":
                        h2 = s[self.i + 3:self.i + 7]
                        if re.fullmatch(r"[0-9a-fA-F]{4}", h2) and 0xDC00 <= int(h2, 16) <= 0xDFFF:
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (int(h2, 16) - 0xDC00)
                            self.i += 6
                    out.append(chr(cp))
                else:
                    self.err("bad escape")
                self.i += 1
            else:
                out.append(c)
                self.i += 1


LF_ALLOW = {("seallink-grant/1", ("payload", "terms_text")), ("seallink-grant/1", ("terms_text",)),
            ("seallink-termination/1", ("payload", "reason")), ("seallink-termination/1", ("reason",)),
            ("seallink-card/1", ("role",))}


def bad_cp(cp):
    return (cp < 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF or 0xFDD0 <= cp <= 0xFDEF
            or (cp & 0xFFFE) == 0xFFFE)


def _to_py(v):
    if isinstance(v, Obj):
        return {k: _to_py(x) for k, x in v.pairs}
    if isinstance(v, list):
        return [_to_py(x) for x in v]
    if isinstance(v, Num):
        return int(v.tok)
    return v


def read_wire(raw, expect_tier2=False, clause_object=False):
    """SPEC-01 §7 Steps 1-5. Returns the parsed Python value or raises Refuse."""
    if len(raw) > (4194304 if expect_tier2 else 1048576):
        raise Refuse("WIRE_SIZE", "step 1")
    if not raw:
        raise Refuse("WIRE_JSON", "empty")
    if raw[:3] == b"\xef\xbb\xbf":
        raise Refuse("WIRE_JSON", "BOM")
    try:
        s = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refuse("WIRE_JSON", "invalid UTF-8")
    if s[0] != "{":
        raise Refuse("WIRE_JSON", "first byte")
    if s[-1] != "}":
        raise Refuse("WIRE_JSON", "trailing bytes")
    # 2b iterative delimiter depth scan outside strings
    d, ins, esc = 0, False, False
    for ch in s:
        if ins:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                ins = False
        elif ch == '"':
            ins = True
        elif ch in "{[":
            d += 1
            if d > 16:
                raise Refuse("WIRE_SIZE", "step 2b depth")
        elif ch in "}]":
            d -= 1
    p = _P(s)
    root = p.value()
    p.ws()
    if p.i != len(s):
        raise Refuse("WIRE_JSON", "trailing garbage")
    if not isinstance(root, Obj):
        raise Refuse("WIRE_JSON", "non-object root")
    # whole-tree scans with precedence 3 -> 4a -> 4b -> 4c -> 4d
    flags = {"dup": False, "depth": False, "null": False, "num": False, "str": False}
    rt = None
    for k, v in root.pairs:
        if k == "type" and isinstance(v, str):
            rt = v
    if rt is None:
        for k, v in root.pairs:
            if k == "payload" and isinstance(v, Obj):
                for k2, v2 in v.pairs:
                    if k2 == "type" and isinstance(v2, str):
                        rt = v2

    def chk_str(x, path, is_key):
        for ch in x:
            cp = ord(ch)
            if cp == 0x0A and not is_key and ((rt, tuple(path)) in LF_ALLOW or (clause_object and tuple(path) == ("text",))):
                continue
            if bad_cp(cp):
                flags["str"] = True
                return

    def walk(v, depth, path):
        if depth > 16:
            flags["depth"] = True
        if isinstance(v, Obj):
            seen = set()
            for k, x in v.pairs:
                if k in seen:
                    flags["dup"] = True
                seen.add(k)
                chk_str(k, path + [k], True)
                walk(x, depth + 1 if isinstance(x, (Obj, list)) else depth, path + [k])
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, depth + 1 if isinstance(x, (Obj, list)) else depth, path + [i])
        elif v is None:
            flags["null"] = True
        elif isinstance(v, Num):
            if v.bad or not re.fullmatch(r"0|[1-9][0-9]*", v.tok) or len(v.tok) > 16 or int(v.tok) > 9007199254740991:
                flags["num"] = True
        elif isinstance(v, str):
            chk_str(v, path, False)

    walk(root, 1, [])
    for f, code in (("dup", "WIRE_DUPLICATE"), ("depth", "WIRE_SIZE"), ("null", "WIRE_VALUE"),
                    ("num", "WIRE_NUMBER"), ("str", "WIRE_STRING")):
        if flags[f]:
            raise Refuse(code, "step 3/4")
    val = _to_py(root)
    if jcs_str(val).encode("utf-8") != raw:
        raise Refuse("WIRE_NOT_CANONICAL", "step 5")
    return val


# =========================================================================== schema-driven walkers
DOCS = schema_docs()
BY_ID = {d["$id"]: rel for rel, d in DOCS.items()}
KEYDEFS = {"XOnlyPubkey64": C.k1_xonly_ok, "CompressedPubkey66": C.k1_compressed_ok,
           "P256Pubkey66": C.p256_compressed_ok, "Ed25519Pubkey64": C.ed25519_pubkey_ok,
           "X25519Pubkey64": C.x25519_key_ok}
POLDEFS = {"ThresholdPolicy", "DeviceThresholdPolicy"}
SPDEFS = {"ScriptPolicy", "OwnerScriptPolicy", "BranchKeySpec", "ContractSealScriptPolicy", "SingleUseScriptPolicy",
          "P2wpkhScriptPolicy"}
URIDEFS = {"LocatorUri", "HttpsUri", "RelayUri"}  # draft.23: Step 9b.2 targets
TYPE_SIG_ENTRY_PK = False  # reading switch, see verify_object 9b.3
LOC_SKIP = frozenset()  # mutation hook for Step 9b.2 sub-rules
SKIP_MAPS = set()  # opaque maps carry no typed-key refs in the schemas, so no explicit skip is needed
_vcache = {}


def _node(rel, ptr):
    n = DOCS[rel]
    for t in [x for x in ptr.split("/") if x]:
        n = n[int(t)] if isinstance(n, list) else n[t.replace("~1", "/").replace("~0", "~")]
    return n


def _valid(rel, ptr, inst):
    key = (rel, ptr)
    if key not in _vcache:
        _vcache[key] = validator(rel + "#" + ptr)
    return _vcache[key].is_valid(inst)


def _deref(rel, ref):
    from urllib.parse import urljoin, urldefrag
    u, frag = urldefrag(urljoin(DOCS[rel]["$id"], ref))
    return BY_ID[u], frag


def collect(inst, rel, ptr, path, out):
    """Walk instance + schema; record (defname, path, value) for refs to KEYDEFS/POLDEFS/SPDEFS/SignatureSet
    along successful evaluation paths only."""
    node = _node(rel, ptr)
    if not isinstance(node, dict):
        return
    if "$ref" in node:
        r2, p2 = _deref(rel, node["$ref"])
        name = p2.rsplit("/", 1)[-1]
        if name in KEYDEFS or name in POLDEFS or name in SPDEFS or name in ("SignatureSet", "DeviceSignatureSet") \
                or name in URIDEFS:
            out.append((name, tuple(path), inst))
        collect(inst, r2, p2, path, out)
    for comb in ("allOf",):
        for i, _ in enumerate(node.get(comb, [])):
            collect(inst, rel, f"{ptr}/{comb}/{i}", path, out)
    for comb in ("oneOf", "anyOf"):
        for i, _ in enumerate(node.get(comb, [])):
            if _valid(rel, f"{ptr}/{comb}/{i}", inst):
                collect(inst, rel, f"{ptr}/{comb}/{i}", path, out)
    if "if" in node:
        if _valid(rel, f"{ptr}/if", inst):
            if "then" in node:
                collect(inst, rel, f"{ptr}/then", path, out)
        elif "else" in node:
            collect(inst, rel, f"{ptr}/else", path, out)
    if isinstance(inst, dict):
        props = node.get("properties", {})
        for k, v in inst.items():
            if k in props:
                collect(v, rel, f"{ptr}/properties/{k.replace('~', '~0').replace('/', '~1')}", path + [k], out)
            elif isinstance(node.get("additionalProperties"), dict):
                collect(v, rel, f"{ptr}/additionalProperties", path + [k], out)
    if isinstance(inst, list):
        pre = node.get("prefixItems", [])
        for i, v in enumerate(inst):
            if i < len(pre):
                collect(v, rel, f"{ptr}/prefixItems/{i}", path + [i], out)
            elif isinstance(node.get("items"), dict):
                collect(v, rel, f"{ptr}/items", path + [i], out)


def collect_for(obj, target):
    rel, _, frag = target.partition("#")
    out = []
    collect(obj, rel, frag, [], out)
    # dedupe identical (name, path)
    seen, res = set(), []
    for n, p, v in out:
        if (n, p) not in seen:
            seen.add((n, p))
            res.append((n, p, v))
    return res


# =========================================================================== FIDO2 (SPEC-01 §4.1 rules 2-4)
RPID_RE = re.compile(DOCS["schemas/common.schema.json"]["$defs"]["RpIdStr"]["pattern"])


def is_valid_rp_id(r):
    return isinstance(r, str) and 3 <= len(r) <= 253 and "\n" not in r and bool(RPID_RE.match(r))


class CborErr(Exception):
    pass


def cbor_check(b, bignum=True):
    """Exactly one deterministic RFC 8949 §4.2.1 map consuming all bytes; depth<=16 counting maps, arrays, tags."""
    def arg(i, ai):
        if ai < 24:
            return ai, i
        if ai == 24:
            if i + 1 > len(b):
                raise CborErr("trunc")
            v = b[i]
            if v < 24:
                raise CborErr("non-shortest")
            return v, i + 1
        if ai in (25, 26, 27):
            n = {25: 2, 26: 4, 27: 8}[ai]
            if i + n > len(b):
                raise CborErr("trunc")
            v = int.from_bytes(b[i:i + n], "big")
            lim = {25: 0xFF, 26: 0xFFFF, 27: 0xFFFFFFFF}[ai]
            if v <= lim:
                raise CborErr("non-shortest")
            return v, i + n
        raise CborErr("indefinite/reserved")

    def item(i, depth):
        if i >= len(b):
            raise CborErr("trunc")
        ib = b[i]
        mt, ai = ib >> 5, ib & 31
        i += 1
        if mt == 7:
            if ai < 24:
                return i, ("simple", ai)
            if ai == 24:
                if i >= len(b):
                    raise CborErr("trunc")
                if b[i] < 32:
                    raise CborErr("bad simple")
                return i + 1, ("simple", b[i])
            if ai in (25, 26, 27):
                n = {25: 2, 26: 4, 27: 8}[ai]
                if i + n > len(b):
                    raise CborErr("trunc")
                raw = b[i:i + n]
                import struct
                if ai == 25:
                    v = _half(raw)
                elif ai == 26:
                    v = struct.unpack(">f", raw)[0]
                else:
                    v = struct.unpack(">d", raw)[0]
                # preferred (shortest) float serialization
                if ai >= 26 and _fits_shorter(v, ai):
                    raise CborErr("non-canonical float")
                return i + n, ("float", v)
            raise CborErr("break/reserved")
        if ai == 31:
            raise CborErr("indefinite")
        v, i = arg(i, ai)
        if mt in (0, 1):
            return i, ("int", v if mt == 0 else -1 - v)
        if mt in (2, 3):
            if i + v > len(b):
                raise CborErr("trunc")
            data = b[i:i + v]
            if mt == 3:
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError:
                    raise CborErr("bad utf8")
            return i + v, ("bytes" if mt == 2 else "text", data)
        if mt == 4:
            if depth + 1 > 16:
                raise CborErr("depth")
            out = []
            for _ in range(v):
                i, x = item(i, depth + 1)
                out.append(x)
            return i, ("array", tuple(out))
        if mt == 5:
            if depth + 1 > 16:
                raise CborErr("depth")
            keys = []
            for _ in range(v):
                k0 = i
                i, k = item(i, depth + 1)
                kenc = b[k0:i]
                i, _x = item(i, depth + 1)
                keys.append((kenc, k))
            encs = [k for k, _ in keys]
            if encs != sorted(encs):
                raise CborErr("unsorted keys")
            vals = [_norm_key(k) for _, k in keys]
            if len(set(vals)) != len(vals):
                raise CborErr("duplicate key")
            return i, ("map", None)
        if mt == 6:
            if depth + 1 > 16:
                raise CborErr("depth")
            i, x = item(i, depth + 1)
            if bignum and v in (2, 3) and x[0] == "bytes":
                # RFC 8949 §3.4.3 preferred serialization (required by §4.2.1): no leading zero bytes, and values
                # representable in major type 0/1 (< 2^64) MUST NOT be encoded as bignums.
                if (x[1] and x[1][0] == 0) or len(x[1]) <= 8:
                    raise CborErr("non-preferred bignum")
            return i, ("tag", v)
        raise CborErr("bad major type")

    if not b or (b[0] >> 5) != 5:
        raise CborErr("root not a map")
    i, _ = item(0, 0)
    if i != len(b):
        raise CborErr("trailing bytes")
    return True


def _half(raw):
    h = int.from_bytes(raw, "big")
    s, e, f = h >> 15, (h >> 10) & 0x1F, h & 0x3FF
    if e == 0:
        v = f * 2 ** -24
    elif e == 31:
        v = math.inf if f == 0 else math.nan
    else:
        v = (1 + f / 1024) * 2 ** (e - 15)
    return -v if s else v


def _fits_shorter(v, ai):
    import struct
    if math.isnan(v):
        return True  # canonical NaN is f97e00
    try:
        if _half(_to_half_bytes(v)) == v:
            return True
    except (OverflowError, ValueError):
        pass
    if ai == 27:
        try:
            if struct.unpack(">f", struct.pack(">f", v))[0] == v:
                return True
        except OverflowError:
            pass
    return False


def _to_half_bytes(v):
    import struct
    return struct.pack(">e", v)


def _norm_key(k):
    kind, val = k
    if kind in ("int", "float"):
        try:
            if kind == "float" and float(val).is_integer():
                return ("num", int(val))
        except (OverflowError, ValueError):
            pass
        return ("num", val)
    return k


class IJsonErr(Exception):
    pass


def ijson_check(b, skip=frozenset()):
    """Strict RFC 8259 / I-JSON clientDataJSON parse (SPEC-01 §4.1 rule 3); returns dict."""
    if "ij-bom" not in skip and b[:3] == b"\xef\xbb\xbf":
        raise IJsonErr("BOM")
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        raise IJsonErr("utf8")
    if s.startswith("\ufeff"):
        s = s[1:]

    class P2(_P):
        def err(self, why):
            raise IJsonErr(why)

        def value2(self, depth):
            self.ws()
            if self.i >= len(self.s):
                self.err("eof")
            c = self.s[self.i]
            if c in "{[":
                if "ij-depth" not in skip and depth + 1 > 16:
                    self.err("depth")
                if c == "{":
                    self.i += 1
                    d = {}
                    self.ws()
                    if self.s[self.i:self.i + 1] == "}":
                        self.i += 1
                        return d
                    while True:
                        self.ws()
                        if self.s[self.i:self.i + 1] != '"':
                            self.err("key")
                        k = self.string()
                        if "ij-dup" not in skip and k in d:
                            self.err("duplicate key")
                        self.ws()
                        if self.s[self.i:self.i + 1] != ":":
                            self.err("colon")
                        self.i += 1
                        d[k] = self.value2(depth + 1)
                        self.ws()
                        c2 = self.s[self.i:self.i + 1]
                        self.i += 1
                        if c2 == ",":
                            continue
                        if c2 == "}":
                            return d
                        self.err("obj")
                else:
                    self.i += 1
                    out = []
                    self.ws()
                    if self.s[self.i:self.i + 1] == "]":
                        self.i += 1
                        return out
                    while True:
                        out.append(self.value2(depth + 1))
                        self.ws()
                        c2 = self.s[self.i:self.i + 1]
                        self.i += 1
                        if c2 == ",":
                            continue
                        if c2 == "]":
                            return out
                        self.err("arr")
            if c == '"':
                return self.string()
            for lit, val in (("true", True), ("false", False), ("null", None)):
                if self.s.startswith(lit, self.i):
                    self.i += len(lit)
                    return val
            m = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?").match(self.s, self.i)
            if not m or m.end() == self.i:
                self.err("bad token")
            tok = m.group(0)
            self.i = m.end()
            if m.group(2) is None and m.group(3) is None:
                v = int(tok)
                if "ij-unsafe-int" not in skip and abs(v) > 9007199254740991:
                    self.err("unsafe integer")
                return v
            f = float(tok)
            if "ij-nonfinite" not in skip and (math.isinf(f) or math.isnan(f)):
                self.err("non-finite")
            return f

    p = P2(s)
    v = p.value2(0)
    p.ws()
    if p.i != len(s):
        raise IJsonErr("trailing")
    if "ij-root" not in skip and not isinstance(v, dict):
        raise IJsonErr("non-object root")
    if not isinstance(v, dict):
        v = {}

    def strs(x):
        if isinstance(x, str):
            yield x
        elif isinstance(x, dict):
            for k, y in x.items():
                yield k
                yield from strs(y)
        elif isinstance(x, list):
            for y in x:
                yield from strs(y)
    for t in strs(v):
        for ch in t:
            cp = ord(ch)
            if "ij-surrogate" not in skip and 0xD800 <= cp <= 0xDFFF:
                raise IJsonErr("unpaired surrogate")
            if "ij-nonchar" not in skip and (0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE):
                raise IJsonErr("noncharacter")
    return v


ORIGIN_RE = re.compile(r"^https://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$")


def origin_ok(origin, rp_id, allowed_origins=(), expected_hosts=None, local_dev=False):
    if not isinstance(origin, str) or not origin:
        return False
    if origin in allowed_origins:
        return True
    m = ORIGIN_RE.match(origin)
    if not m:
        if local_dev and rp_id == "localhost":
            m2 = re.match(r"^http://localhost(?::([1-9][0-9]{0,4}))?$", origin)
            if m2 and (m2.group(1) is None or int(m2.group(1)) <= 65535):
                return True
        return False
    host, port = m.group(1), m.group(2)
    if port is not None and int(port) > 65535:
        return False
    if re.fullmatch(r"[0-9.]+", host):
        return False
    if rp_id == "localhost":
        ok = host == "localhost"
    else:
        ok = host == rp_id or host.endswith("." + rp_id)
    if ok and expected_hosts is not None:
        ok = host in expected_hosts
    return ok


def fido2_verify(alg, pk, rp_id, ad, cdj, digest, sig, presence=None, skip=frozenset(), math=True, **kw):
    """Returns (ok, reason).  `skip` disables named checks (mutation analysis only)."""
    if "rp_id" not in skip and not is_valid_rp_id(rp_id):
        return False, "rp_id"
    if len(ad) < 37:
        return False, "len"
    if "rpIdHash" not in skip and ad[:32] != hashlib.sha256(rp_id.encode()).digest():
        return False, "rpIdHash"
    fl = ad[32]
    if "UP" not in skip and not fl & 0x01:
        return False, "UP"
    if "UV" not in skip and presence == "uv" and not fl & 0x04:
        return False, "UV"
    if "AT" not in skip and fl & 0x40:
        return False, "AT"
    if not fl & 0x80:
        if "ED0-trailing" not in skip and len(ad) != 37:
            return False, "ED0-trailing"
    elif "CBOR" not in skip:
        try:
            cbor_check(ad[37:], bignum="CBOR-bignum" not in skip)
        except CborErr as e:
            return False, ("CBOR-bignum" if "bignum" in str(e) else "CBOR " + str(e))
    try:
        cd = ijson_check(cdj, skip=skip)
    except IJsonErr as e:
        return False, "clientDataJSON " + str(e)
    if "type" not in skip and cd.get("type") != "webauthn.get":
        return False, "type"
    if "challenge" not in skip and cd.get("challenge") != base64.urlsafe_b64encode(digest).decode().rstrip("="):
        return False, "challenge"
    if "crossOrigin" not in skip and "crossOrigin" in cd and cd["crossOrigin"] is not False:
        return False, "crossOrigin"
    if "topOrigin" not in skip and "topOrigin" in cd:
        return False, "topOrigin"
    if "origin" not in skip and not origin_ok(cd.get("origin"), rp_id, **kw):
        return False, "origin"
    msg = ad + hashlib.sha256(cdj).digest()
    if alg == "fido2-es256":
        return C.p256_verify_prehashed(pk, hashlib.sha256(msg).digest(), sig, math=math), "sig"
    if alg == "fido2-eddsa":
        return C.ed25519_verify_strict(pk, msg, sig, math=math), "sig"
    return False, "alg"


FIDO_SKIP = frozenset()  # mutation analysis hook (empty = full SPEC-01 §4.1 checks)
MATH_SKIP = frozenset()  # mutation analysis hook (empty = verify every signature equation)
FIDO_CTX = {}  # optional per-call FIDO2 context (allowed_origins, expected_hosts, presence, local_dev)
import sigcheck as SC


def verify_sig(alg, pk_hex, sig_hex, digest, entry=None, rp_id=None):
    """draft.23: delegates to sigcheck.classify (single code path for the whole slice)."""
    skip = set(FIDO_SKIP)
    if alg in MATH_SKIP:
        skip.add("math")
    st, _ = SC.classify(alg, pk_hex, sig_hex, digest, entry, rp_id, skip=frozenset(skip), **FIDO_CTX)
    return st == "valid"


# =========================================================================== Steps 6-10
MODULE_OF = {"seallink-session-open/1": "bearer-sessions", "seallink-migration/1": "service-migration",
             "seallink-ticket/1": "artifact-notarization", "seallink-tier2-name-history/1": "artifact-notarization"}
FIDO_ALGS = {"fido2-es256", "fido2-eddsa"}


def _payload(obj):
    return obj["payload"] if "payload" in obj else obj


def _fido_scan(x):
    if isinstance(x, dict):
        for k, v in x.items():
            if k in ("claims", "claim_commitments", "identity_commitments", "params", "arguments", "where", "avatars") \
                    and isinstance(v, dict):
                continue
            if k in ("alg", "auth_alg") and v in FIDO_ALGS:
                return True
            if k in ("presence", "min_presence") and v in ("up", "uv"):
                return True
            if k in ("authenticator_data_hex", "client_data_hex"):
                return True
            if _fido_scan(v):
                return True
    elif isinstance(x, list):
        return any(_fido_scan(v) for v in x)
    return False


def _required(q, n):
    return max(q["min"], -(-q["num"] * n // q["den"]))


def quorum_checks(gp):
    """SPEC-01 9b.1 origin guardian_policy / roster rules; raise WIRE_INTEGER."""
    n = gp["revision_size"]
    if not 1 <= n <= 8:
        raise Refuse("WIRE_INTEGER", "revision_size")
    for cls, q in gp["quorums"].items():
        if not (1 <= q["num"] <= q["den"] <= 8 and 1 <= q["min"] <= n):
            raise Refuse("WIRE_INTEGER", f"quorum {cls}")
    order = ["routine_read", "effect_grant", "contract_assent", "custody_change"]
    req = [_required(gp["quorums"][c], n) for c in order]
    if req != sorted(req):
        raise Refuse("WIRE_INTEGER", "non-monotonic")
    slots = [s["slot"] for s in gp["slots"]]
    if len(slots) != n or sorted(slots) != list(range(1, n + 1)):
        raise Refuse("WIRE_INTEGER", "slots")


def _xs(spec):
    """x-coordinates of a BranchKeySpec (str or {m,pks})."""
    if isinstance(spec, str):
        return {spec[2:]}
    return {p[2:] for p in spec["pks"]}


def _bks_canon(spec):
    return spec if isinstance(spec, str) else json.dumps(spec, sort_keys=True)


def both_of_2(a, b):
    return {"kind": "branch", "template": "both_of_2", "keys": {"a": a, "b": b}}


def script_policy_checks(sp):
    """9b.6 CHAIN_SCRIPT_UNSUPPORTED."""
    def bks_ok(k):
        if isinstance(k, str):
            return [k[2:]]
        if not (1 <= k["m"] <= len(k["pks"])) or k["pks"] != sorted(set(k["pks"])) or len(k["pks"]) != len(set(k["pks"])):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "bks")
        return [p[2:] for p in k["pks"]]
    if sp.get("kind") == "multisig":
        if not (1 <= sp["m"] <= len(sp["pks"])) or sp["pks"] != sorted(sp["pks"]) or len(set(sp["pks"])) != len(sp["pks"]):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "multisig")
        xs = [p[2:] for p in sp["pks"]]
    elif sp.get("kind") == "branch":
        ks = sp["keys"]
        xs = []
        for name in sorted(ks):
            xs += bks_ok(ks[name])
        if sp["template"] in ("either_of_2", "both_of_2"):
            if not _bks_canon(ks["a"]) < _bks_canon(ks["b"]):
                raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "pair ordering a<b")
        if sp["template"] == "either_of_2" and isinstance(ks["a"], dict) and ks["a"]["m"] == 2 and len(ks["a"]["pks"]) == 2:
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "either_of_2(2-of-2)")
    else:
        xs = [sp["pk"][2:]] if "pk" in sp else []
    if len(xs) != len(set(xs)):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "duplicate x-coordinate")


def guardian_step10(gp, prev=None, origin_seals=()):
    """Step 10 + SL-ORIG-016(3) cross-revision rule."""
    if _xs(gp["disposer_pk"]) & _xs(gp["arbiter_pk"]) or _xs(gp["disposer_pk"]) & _xs(gp["challenger_pk"]):
        raise Refuse("ORIGIN_UNVERIFIED", "key overlap")
    want = both_of_2(gp["disposer_pk"], gp["arbiter_pk"])
    for k in ("roster_seal",):
        if k in gp and gp[k]["script_policy"] != want:
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "roster_seal policy")
    if "next_roster_policy" in gp and gp["next_roster_policy"] != want:
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "next_roster_policy")
    for s in gp["slots"]:
        if "new_vacant_policy" in s and s["new_vacant_policy"] != want:
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "new_vacant_policy")
    outs = [json.dumps(o, sort_keys=True) for o in origin_seals]
    if "roster_seal" in gp:
        outs.append(json.dumps({"txid": gp["roster_seal"]["txid"], "vout": gp["roster_seal"]["vout"]}, sort_keys=True))
    outs += [json.dumps(s["vacant_utxo"], sort_keys=True) for s in gp["slots"] if "vacant_utxo" in s]
    if len(outs) != len(set(outs)):
        raise Refuse("ORIGIN_UNVERIFIED", "duplicate outpoints")
    vouts = ([gp["next_roster_vout"]] if "next_roster_vout" in gp else []) + \
            [s["new_vacant_vout"] for s in gp["slots"] if "new_vacant_vout" in s]
    if len(vouts) != len(set(vouts)):
        raise Refuse("ORIGIN_UNVERIFIED", "duplicate vouts")
    if prev is not None and (prev["disposer_pk"] != gp["disposer_pk"] or prev["arbiter_pk"] != gp["arbiter_pk"]):
        if any(s.get("action") in ("retain_active", "retain_vacant") for s in gp["slots"]):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "retain_* after disposer/arbiter rotation")


def verify_object(obj, raw_len, enabled_modules=("core",), expect_type=None):
    """SPEC-01 §7 Steps 6-10 over an already Steps-1..5-clean parsed object."""
    # Step 6
    if "payload" in obj:
        if not isinstance(obj["payload"], dict):
            raise Refuse("WIRE_MEMBER", "payload non-object")
        t = obj["payload"].get("type")
    else:
        t = obj.get("type")
    if not isinstance(t, str) or t not in OBJECT_TYPES or (expect_type and t != expect_type):
        raise Refuse("WIRE_TYPE", repr(t))
    reg = OBJECT_TYPES[t]
    # Step 7
    if raw_len > reg["max_bytes"]:
        raise Refuse("WIRE_SIZE", "step 7")
    pl = _payload(obj)
    # Step 7b
    mod = MODULE_OF.get(t)
    if t == "seallink-statement/1" and pl.get("statement_kind") in ("migration-accept", "migration-fence"):
        mod = "service-migration"
    if t == "seallink-assent/1" and pl.get("target_type") == "seallink-migration/1":
        mod = "service-migration"
    if t == "seallink-owner-command/1" and pl.get("command") == "approve-pii-disclosure":
        mod = "federated-screening"
    if mod and mod not in enabled_modules:
        raise Refuse("ACTION_UNSUPPORTED", "step 7b " + mod)
    # Step 8
    if not validator(reg["schema"]).is_valid(obj):
        raise Refuse("WIRE_MEMBER", "step 8 schema")
    if t == "seallink-receipt/1" and "refusal_code" in pl and pl["refusal_code"] not in REFUSAL:
        raise Refuse("WIRE_MEMBER", "receipt refusal_code")
    if t == "seallink-contract/1":
        ids = [p["party_id"] for p in pl.get("parties", [])]
        if len(ids) != len(set(ids)):
            raise Refuse("WIRE_MEMBER", "party_id")
    if t == "seallink-notary/1" and pl.get("act_kind") == "contract-ruling" and pl.get("target_sha256") != pl.get("details", {}).get("contract_id"):
        raise Refuse("WIRE_MEMBER", "contract-ruling target")
    if t == "seallink-manifest/1":
        prs = [(p.get("service_type"), p.get("label")) for p in pl.get("providers", [])]
        if len(prs) != len(set(prs)):
            raise Refuse("WIRE_MEMBER", "providers")
    # Step 9a
    if "webauthn-fido2" not in enabled_modules and _fido_scan(obj):
        raise Refuse("ACTION_UNSUPPORTED", "step 9a")
    # 9b.1 WIRE_INTEGER
    if t == "seallink-receipt/1":
        for s in pl.get("settlements", []):
            if int(s["reserved"]) != int(s["settled"]) + int(s["released"]):
                raise Refuse("WIRE_INTEGER", "settlement")
    if t == "seallink-contract/1":
        w = pl.get("window")
        if w and "not_after_height" in w and "not_before_height" in w and not w["not_after_height"] > w["not_before_height"]:
            raise Refuse("WIRE_INTEGER", "contract window")
        idx = pl.get("machine_clause_indices", [])
        if any(idx[i] >= idx[i + 1] for i in range(len(idx) - 1)) or any(i >= len(pl.get("clause_commitments", [])) for i in idx):
            raise Refuse("WIRE_INTEGER", "machine_clause_indices")
    if t == "seallink-notary/1" and pl.get("act_kind") == "contract-ruling":
        idx = pl.get("details", {}).get("disclosed_clause_indices", [])
        if any(idx[i] >= idx[i + 1] for i in range(len(idx) - 1)):
            raise Refuse("WIRE_INTEGER", "disclosed_clause_indices")
    if t == "seallink-grant/1":
        if not pl["not_after_height"] > pl["not_before_height"]:
            raise Refuse("WIRE_INTEGER", "grant window")
        if pl.get("revocation", {}).get("mode") == "window_only" and pl["not_after_height"] - pl["not_before_height"] > 12:
            raise Refuse("WIRE_INTEGER", "window_only > 12")
    if t == "seallink-credential/1" and "not_after_height" in pl and "not_before_height" in pl and not pl["not_after_height"] > pl["not_before_height"]:
        raise Refuse("WIRE_INTEGER", "credential window")
    if t == "seallink-origin/1" and "guardian_policy" in pl:
        quorum_checks(pl["guardian_policy"])
    if t == "seallink-guardian-roster/1":
        quorum_checks(pl)
    # 9b.2 WIRE_STRING: full LocatorUri / HttpsUri / RelayUri policy (locator.py, SPEC-01 Step 9b.2 + registry)
    hits = collect_for(obj, reg["schema"])
    import locator as LOC
    for name, path, val in hits:
        if name in URIDEFS:
            why = LOC.check(val, name, LOC_SKIP)
            if why:
                raise Refuse("WIRE_STRING", f"{name} {why} at {list(path)}")
    # 9b.3 WIRE_KEY
    for name, path, val in hits:
        if name in KEYDEFS and not KEYDEFS[name](bytes.fromhex(val)):
            raise Refuse("WIRE_KEY", f"{name} at {list(path)}")
    if TYPE_SIG_ENTRY_PK:  # reading R2: DeviceSignatureEntry.pk typed by policy.alg (not expressed in the schema)
        ALGKEY = {"bip340": C.k1_xonly_ok, "p256": C.p256_compressed_ok, "fido2-es256": C.p256_compressed_ok,
                  "ed25519": C.ed25519_pubkey_ok, "ssh-ed25519": C.ed25519_pubkey_ok, "fido2-eddsa": C.ed25519_pubkey_ok}
        for name, path, val in hits:
            if name == "DeviceSignatureSet" and isinstance(val, dict):
                alg = val.get("policy", {}).get("alg", "bip340")
                for e in val.get("sigs", []):
                    try:
                        okk = ALGKEY[alg](bytes.fromhex(e["pk"]))
                    except (KeyError, ValueError):
                        okk = False
                    if not okk:
                        raise Refuse("WIRE_KEY", f"DeviceSignatureEntry.pk (alg {alg}) at {list(path)}")
    # 9b.4 WIRE_SIGNATURE
    for name, path, val in hits:
        if name in POLDEFS:
            if not (1 <= val["m"] <= len(val["pks"]) <= 32) or any(val["pks"][i] >= val["pks"][i + 1] for i in range(len(val["pks"]) - 1)):
                raise Refuse("WIRE_SIGNATURE", f"policy bounds/order at {list(path)}")
    digest = h_tag(t, jcs_str(pl).encode("utf-8"))
    envs = []
    if "signatures" in obj:
        envs.append((obj["signatures"], digest))
    if "guardian_approvals" in obj:
        sl = [g["slot"] for g in obj["guardian_approvals"]]
        if any(sl[i] >= sl[i + 1] for i in range(len(sl) - 1)):
            raise Refuse("WIRE_SIGNATURE", "approval slot order")
        for g in obj["guardian_approvals"]:
            ad = h_tag("seallink-guardian-approval/1", digest + g["slot"].to_bytes(4, "big") + g["guardian_name"].encode())
            envs.append((g["signatures"], ad))
    for ss, dg in envs:
        pol = ss["policy"]
        alg = pol.get("alg", "bip340")
        pks = [s["pk"] for s in ss["sigs"]]
        if any(pks[i] >= pks[i + 1] for i in range(len(pks) - 1)):
            raise Refuse("WIRE_SIGNATURE", "sigs order/dup")
        if t in ("seallink-auth-challenge/1", "seallink-auth-upgrade/1") and alg in FIDO_ALGS and pl.get("rp_id") != pol.get("rp_id"):
            raise Refuse("WIRE_SIGNATURE", "rp_id binding")
        good = 0
        for s in ss["sigs"]:
            if s["pk"] not in pol["pks"]:
                raise Refuse("WIRE_SIGNATURE", "pk not in policy")
            if not verify_sig(alg, s["pk"], s["sig"], dg, s, pol.get("rp_id")):
                raise Refuse("WIRE_SIGNATURE", "bad signature")
            good += 1
        if good < pol["m"]:
            raise Refuse("WIRE_SIGNATURE", "threshold")
    # 9b.5 WIRE_CONSTRAINT
    actions = {a["action"]: a for a in load_json("registry/actions.json")["actions"]}

    def caps_of(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k == "capabilities" and isinstance(v, list):
                    for c in v:
                        if isinstance(c, dict) and "action" in c and "target" in c:
                            yield c
                else:
                    yield from caps_of(v)
        elif isinstance(x, list):
            for v in x:
                yield from caps_of(v)

    def u16(s):
        return s.encode("utf-16-be")

    for c in caps_of(pl):
        for arg, pred in c.get("where", {}).items():
            op, operand = next(iter(pred.items()))
            if op in ("in", "not_in") and any(u16(operand[i]) >= u16(operand[i + 1]) for i in range(len(operand) - 1)):
                raise Refuse("WIRE_CONSTRAINT", "unsorted in/not_in")
            if op == "range" and int(operand[0]) > int(operand[1]):
                raise Refuse("WIRE_CONSTRAINT", "range")
            a = actions.get(c["action"])
            if a and op not in a["allowed_where_predicates"].get(arg, []):
                raise Refuse("WIRE_CONSTRAINT", f"op {op} not allowed for {c['action']}.{arg}")
        qs = [(q["kind"], q["resource"], q["unit"], q["window"]) for q in c.get("quotas", [])]
        if len(qs) != len(set(qs)):
            raise Refuse("WIRE_CONSTRAINT", "duplicate quota tuple")
    for pools_key in ("pools",):
        d = pl.get("delegate", {}) if isinstance(pl.get("delegate"), dict) else {}
        qs = [(q["kind"], q["resource"], q["unit"], q["window"]) for q in d.get(pools_key, [])]
        if len(qs) != len(set(qs)):
            raise Refuse("WIRE_CONSTRAINT", "duplicate pool tuple")
    if t == "seallink-session-open/1":
        qs = [(q["kind"], q["resource"], q["unit"], q["window"]) for q in pl.get("quotas", [])]
        if len(qs) != len(set(qs)):
            raise Refuse("WIRE_CONSTRAINT", "duplicate session quota tuple")
    # 9b.6 CHAIN_SCRIPT_UNSUPPORTED
    for name, path, val in hits:
        if name in ("ScriptPolicy", "OwnerScriptPolicy", "ContractSealScriptPolicy", "SingleUseScriptPolicy") and isinstance(val, dict):
            script_policy_checks(val)
    if t == "seallink-tier2-name-history/1":  # SPEC-01 9b.6 second bullet
        pols = [pl.get("cursor_owner_policy"), (pl.get("next_cursor") or {}).get("owner_policy"), pl.get("final_owner_policy")]
        if any(isinstance(p_, dict) and p_.get("kind") not in ("key", "multisig") for p_ in pols):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "tier2 owner policy kind")
    # Step 10 (SPEC-01 §7 Step 10, bullets in text order)
    if t == "seallink-origin/1":
        nr = pl.get("name_recovery") or {}
        gp = pl.get("guardian_policy") or {}
        outs = [pl[k] for k in ("status_seal", "binding_seal") if isinstance(pl.get(k), dict)]
        if isinstance(nr.get("recovery_seal"), dict):
            outs.append(nr["recovery_seal"])
        if isinstance(gp.get("roster_seal"), dict):
            outs.append(gp["roster_seal"])
        outs += [s_["vacant_utxo"] for s_ in gp.get("slots", []) if isinstance(s_.get("vacant_utxo"), dict)]
        keys = [(o["txid"], o["vout"]) for o in outs]
        if len(keys) != len(set(keys)):
            raise Refuse("ORIGIN_UNVERIFIED", "named seal outpoints not pairwise distinct")
        if nr.get("mode") == "dual_party_delayed":
            if _xs(nr["disposer_pk"]) & _xs(nr["arbiter_pk"]):
                raise Refuse("ORIGIN_UNVERIFIED", "name_recovery disposer/arbiter overlap")
            if nr["recovery_seal"]["script_policy"] != both_of_2(nr["disposer_pk"], nr["arbiter_pk"]):
                raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "recovery_seal policy != both_of_2(disposer, arbiter)")
        if gp:
            guardian_step10(gp)
    if t == "seallink-guardian-roster/1":
        guardian_step10(pl)
    return t


def run_wire(raw, enabled_modules=("core",), expect_type=None):
    """Full pipeline over raw bytes; returns ('PASS', type) or ('REFUSE', code, why)."""
    try:
        obj = read_wire(raw)
        t = verify_object(obj, len(raw), enabled_modules, expect_type)
        return ("PASS", t, "")
    except Refuse as e:
        return ("REFUSE", e.code, e.why)
