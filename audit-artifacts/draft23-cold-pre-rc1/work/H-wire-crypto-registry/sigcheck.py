"""Slice H (draft.23) clean-room signature classifier, written from SPEC-01 §4.1/§4.2 only.

classify(...) returns (status, reason):
  status 'valid'    -- every encoding/WebAuthn check and the signature equation pass;
  status 'key'      -- the public key is not a valid key for the algorithm (Step 9b.3 WIRE_KEY territory);
  status 'encoding' -- a signature-encoding/range rule fails (length, r/s range, low-S, R decode/small order, S >= L);
  status 'fido'     -- a SPEC-01 §4.1 webauthn-fido2 rule fails (reason = rule name);
  status 'math'     -- everything above passes and ONLY the final signature equation fails.
`skip` disables named rules (single-rule-removal mutants for coverage analysis); 'math' in skip skips the equation.

Rule names (webauthn-fido2): rp_id, ad-len, rpIdHash, UP, UV, AT, ED0-len, cbor-root-map, cbor-trailing, cbor-depth,
cbor-indef, cbor-shortest, cbor-float, cbor-dupkey, cbor-sort, cbor-bignum, cbor-wellformed, ij-utf8, ij-bom, ij-depth,
ij-dup, ij-nonfinite, ij-unsafe-int, ij-surrogate, ij-nonchar, ij-root, ij-syntax, type, challenge, crossOrigin,
topOrigin, origin-syntax, origin-rp, origin-native, expected-hosts-host, expected-hosts-port, expected-hosts-scheme.
"""
import base64
import hashlib
import json
import math
import re
import struct

import hcrypto as C

FIDO_ALGS = ("fido2-es256", "fido2-eddsa")
RPID_RE = re.compile(r"^(localhost|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?)$")
HOST_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")


def is_valid_rp_id(r):
    # SPEC-01 §4.1 rule 1 / common.schema.json RpIdStr (max 253 chars; "localhost" or >= 2 labels, alpha-leading TLD)
    return isinstance(r, str) and len(r) <= 253 and "\n" not in r and bool(RPID_RE.match(r))


# ----------------------------------------------------------------------------------------------- CBOR (RFC 8949 §4.2.1)
class CborErr(Exception):
    def __init__(self, rule, why=""):
        super().__init__(rule + (": " + why if why else ""))
        self.rule = rule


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


def _float_shorter(v, ai):
    if math.isnan(v):
        return True
    try:
        if _half(struct.pack(">e", v)) == v:
            return True
    except (OverflowError, ValueError, struct.error):
        pass
    if ai == 27:
        try:
            if struct.unpack(">f", struct.pack(">f", v))[0] == v:
                return True
        except (OverflowError, struct.error):
            pass
    return False


def cbor_check(b, skip=frozenset()):
    """Exactly one deterministic RFC 8949 §4.2.1 map consuming all bytes; depth <= 16 counting arrays, maps AND tags."""
    def arg(i, ai):
        if ai < 24:
            return ai, i
        if ai in (24, 25, 26, 27):
            n = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
            if i + n > len(b):
                raise CborErr("cbor-wellformed", "truncated argument")
            v = int.from_bytes(b[i:i + n], "big")
            lim = {24: 23, 25: 0xFF, 26: 0xFFFF, 27: 0xFFFFFFFF}[ai]
            if v <= lim and "cbor-shortest" not in skip:
                raise CborErr("cbor-shortest")
            return v, i + n
        if ai == 31:
            raise CborErr("cbor-indef")
        raise CborErr("cbor-wellformed", "reserved additional info")

    def item(i, depth):
        if i >= len(b):
            raise CborErr("cbor-wellformed", "truncated")
        ib = b[i]
        mt, ai = ib >> 5, ib & 31
        i += 1
        if mt == 7:
            if ai < 24:
                return i, ("simple", ai)
            if ai == 24:
                if i >= len(b):
                    raise CborErr("cbor-wellformed", "truncated")
                if b[i] < 32:
                    raise CborErr("cbor-wellformed", "bad simple")
                return i + 1, ("simple", b[i])
            if ai in (25, 26, 27):
                n = {25: 2, 26: 4, 27: 8}[ai]
                if i + n > len(b):
                    raise CborErr("cbor-wellformed", "truncated float")
                raw = b[i:i + n]
                v = _half(raw) if ai == 25 else struct.unpack(">f" if ai == 26 else ">d", raw)[0]
                if ai >= 26 and _float_shorter(v, ai) and "cbor-float" not in skip:
                    raise CborErr("cbor-float")
                return i + n, ("float", v)
            if ai == 31:
                raise CborErr("cbor-indef", "break")
            raise CborErr("cbor-wellformed", "reserved simple")
        if ai == 31:
            if "cbor-indef" not in skip:
                raise CborErr("cbor-indef")
            # mutant: accept RFC 8949 §3.2 indefinite-length items (chunks / items until the 0xff break)
            if mt in (4, 5, 6) or mt in (2, 3):
                if mt in (4, 5) and depth + 1 > 16 and "cbor-depth" not in skip:
                    raise CborErr("cbor-depth")
            if mt in (2, 3):
                while True:
                    if i >= len(b):
                        raise CborErr("cbor-wellformed", "truncated indefinite string")
                    if b[i] == 0xFF:
                        return i + 1, ("bytes" if mt == 2 else "text", b"")
                    if (b[i] >> 5) != mt or (b[i] & 31) == 31:
                        raise CborErr("cbor-wellformed", "bad chunk")
                    i, _c = item(i, depth)
            if mt in (4, 5):
                n = 0
                while True:
                    if i >= len(b):
                        raise CborErr("cbor-wellformed", "truncated indefinite container")
                    if b[i] == 0xFF:
                        return i + 1, (("array", ()) if mt == 4 else ("map", None))
                    i, _x = item(i, depth + 1)
                    if mt == 5:
                        i, _y = item(i, depth + 1)
            raise CborErr("cbor-wellformed", "indefinite on non-container")
        v, i = arg(i, ai)
        if mt in (0, 1):
            return i, ("int", v if mt == 0 else -1 - v)
        if mt in (2, 3):
            if i + v > len(b):
                raise CborErr("cbor-wellformed", "truncated string")
            data = b[i:i + v]
            if mt == 3:
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError:
                    raise CborErr("cbor-wellformed", "bad utf8")
            return i + v, ("bytes" if mt == 2 else "text", bytes(data))
        if mt in (4, 5, 6) and depth + 1 > 16 and "cbor-depth" not in skip:
            raise CborErr("cbor-depth")
        if mt == 4:
            out = []
            for _ in range(v):
                i, x = item(i, depth + 1)
                out.append(x)
            return i, ("array", tuple(out))
        if mt == 5:
            keys = []
            for _ in range(v):
                k0 = i
                i, k = item(i, depth + 1)
                kenc = bytes(b[k0:i])
                i, _x = item(i, depth + 1)
                keys.append((kenc, k))
            encs = [k for k, _ in keys]
            norm = [_norm_key(k) for _, k in keys]
            if len(set(norm)) != len(norm) and "cbor-dupkey" not in skip:
                raise CborErr("cbor-dupkey")
            if encs != sorted(encs) and "cbor-sort" not in skip:
                raise CborErr("cbor-sort")
            return i, ("map", None)
        if mt == 6:
            i, x = item(i, depth + 1)
            if v in (2, 3) and x[0] == "bytes" and "cbor-bignum" not in skip:
                if (x[1] and x[1][0] == 0) or len(x[1]) <= 8:
                    raise CborErr("cbor-bignum")
            return i, ("tag", v)
        raise CborErr("cbor-wellformed", "bad major type")

    if not b or (b[0] >> 5) != 5:
        if "cbor-root-map" not in skip:
            raise CborErr("cbor-root-map")
    i, _ = item(0, 0)
    if i != len(b) and "cbor-trailing" not in skip:
        raise CborErr("cbor-trailing")
    return True


def _norm_key(k):
    kind, val = k
    if kind in ("int", "float"):
        if kind == "float" and not math.isnan(val) and not math.isinf(val) and float(val).is_integer():
            return ("num", int(val))
        return ("num", val)
    return k


# ----------------------------------------------------------------------------------------------- I-JSON clientDataJSON
class IJErr(Exception):
    def __init__(self, rule, why=""):
        super().__init__(rule + (": " + why if why else ""))
        self.rule = rule


_NUM = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")


def ijson_parse(b, skip=frozenset()):
    if b[:3] == b"\xef\xbb\xbf" and "ij-bom" not in skip:
        raise IJErr("ij-bom")
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        raise IJErr("ij-utf8")
    if s.startswith("﻿"):
        s = s[1:]
    pos = [0]
    WS = " \t\n\r"

    def ws():
        while pos[0] < len(s) and s[pos[0]] in WS:
            pos[0] += 1

    def string():
        pos[0] += 1
        out = []
        while True:
            if pos[0] >= len(s):
                raise IJErr("ij-syntax", "unterminated")
            c = s[pos[0]]
            if c == '"':
                pos[0] += 1
                return "".join(out)
            if ord(c) < 0x20:
                raise IJErr("ij-syntax", "control")
            if c == "\\":
                pos[0] += 1
                e = s[pos[0]:pos[0] + 1]
                m = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
                if e in m:
                    out.append(m[e])
                    pos[0] += 1
                elif e == "u":
                    h = s[pos[0] + 1:pos[0] + 5]
                    if not re.fullmatch(r"[0-9a-fA-F]{4}", h):
                        raise IJErr("ij-syntax", "bad \\u")
                    cp = int(h, 16)
                    pos[0] += 5
                    if 0xD800 <= cp <= 0xDBFF and s[pos[0]:pos[0] + 2] == "\\u":
                        h2 = s[pos[0] + 2:pos[0] + 6]
                        if re.fullmatch(r"[0-9a-fA-F]{4}", h2) and 0xDC00 <= int(h2, 16) <= 0xDFFF:
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (int(h2, 16) - 0xDC00)
                            pos[0] += 6
                    out.append(chr(cp))
                else:
                    raise IJErr("ij-syntax", "bad escape")
            else:
                out.append(c)
                pos[0] += 1

    def value(depth):
        ws()
        if pos[0] >= len(s):
            raise IJErr("ij-syntax", "eof")
        c = s[pos[0]]
        if c in "{[":
            if depth + 1 > 16 and "ij-depth" not in skip:
                raise IJErr("ij-depth")
            pos[0] += 1
            if c == "{":
                d = {}
                ws()
                if s[pos[0]:pos[0] + 1] == "}":
                    pos[0] += 1
                    return d
                while True:
                    ws()
                    if s[pos[0]:pos[0] + 1] != '"':
                        raise IJErr("ij-syntax", "key")
                    k = string()
                    if k in d and "ij-dup" not in skip:
                        raise IJErr("ij-dup")
                    ws()
                    if s[pos[0]:pos[0] + 1] != ":":
                        raise IJErr("ij-syntax", "colon")
                    pos[0] += 1
                    d[k] = value(depth + 1)
                    ws()
                    c2 = s[pos[0]:pos[0] + 1]
                    pos[0] += 1
                    if c2 == ",":
                        continue
                    if c2 == "}":
                        return d
                    raise IJErr("ij-syntax", "object")
            out = []
            ws()
            if s[pos[0]:pos[0] + 1] == "]":
                pos[0] += 1
                return out
            while True:
                out.append(value(depth + 1))
                ws()
                c2 = s[pos[0]:pos[0] + 1]
                pos[0] += 1
                if c2 == ",":
                    continue
                if c2 == "]":
                    return out
                raise IJErr("ij-syntax", "array")
        if c == '"':
            return string()
        for lit, val in (("true", True), ("false", False), ("null", None)):
            if s.startswith(lit, pos[0]):
                pos[0] += len(lit)
                return val
        for lit in ("NaN", "Infinity", "-Infinity"):
            if s.startswith(lit, pos[0]):
                if "ij-nonfinite" not in skip:
                    raise IJErr("ij-nonfinite", lit)
                pos[0] += len(lit)
                return 0.0
        m = _NUM.match(s, pos[0])
        if not m or m.end() == pos[0]:
            raise IJErr("ij-syntax", "token")
        tok = m.group(0)
        pos[0] = m.end()
        if m.group(2) is None and m.group(3) is None:
            v = int(tok)
            if abs(v) > 9007199254740991 and "ij-unsafe-int" not in skip:
                raise IJErr("ij-unsafe-int")
            return v
        f = float(tok)
        if (math.isinf(f) or math.isnan(f)) and "ij-nonfinite" not in skip:
            raise IJErr("ij-nonfinite")
        return f

    v = value(0)
    ws()
    if pos[0] != len(s):
        raise IJErr("ij-syntax", "trailing")
    if not isinstance(v, dict):
        if "ij-root" not in skip:
            raise IJErr("ij-root")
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
            if 0xD800 <= cp <= 0xDFFF and "ij-surrogate" not in skip:
                raise IJErr("ij-surrogate")
            if (0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE) and "ij-nonchar" not in skip:
                raise IJErr("ij-nonchar")
    return v


# ----------------------------------------------------------------------------------------------- origin (rule 3)
NATIVE_FORBIDDEN = ("http:", "https:", "ws:", "wss:", "file:", "javascript:", "data:", "blob:", "about:", "vbscript:",
                    "ftp:")
ORIGIN_RE = re.compile(r"^(https)://([^:/?#\\@\s]+)(?::([0-9]+))?$")
LOCAL_RE = re.compile(r"^(http)://(localhost)(?::([0-9]+))?$")


def _native_ok(o):
    return (isinstance(o, str) and o and not o.lower().startswith(NATIVE_FORBIDDEN)
            and not any(ch.isspace() or ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in o))


def parse_expected_host(e, origin_scheme):
    """expected_hosts entry grammar: scheme://host[:port] | host:port | host; omitted port -> 443 (https) / 80 (http)."""
    m = re.fullmatch(r"(?:(https?)://)?([^:/?#\\@\s]+)(?::([1-9][0-9]{0,4}))?", e)
    if not m:
        return None
    sch, host, port = m.group(1), m.group(2), m.group(3)
    eff_scheme = sch or origin_scheme
    eff = int(port) if port else (443 if eff_scheme == "https" else 80)
    return sch, host, eff


def origin_check(origin, rp_id, allowed_origins=(), expected_hosts=None, local_dev=False, skip=frozenset()):
    """Returns None if OK else the failing rule name (SPEC-01 §4.1 rule 3 'Strict origin validation').
    Granular rule names so single-rule-removal mutants can be built:
      origin-native-filter (web/dangerous schemes inside allowed_origins are rejected), origin-native (allowlist honoured),
      origin-scheme, origin-backslash, origin-path, origin-query, origin-fragment, origin-userinfo, origin-port,
      origin-case, origin-iphost, origin-hostsyntax, origin-rp, origin-localhost-exact,
      expected-hosts-host, expected-hosts-port, expected-hosts-scheme, eh-default-port (mutant: literal port compare)."""
    if not isinstance(origin, str) or not origin:
        return "origin-syntax"
    allowed_origins = tuple(allowed_origins or ())
    natives = [o for o in allowed_origins if _native_ok(o) or "origin-native-filter" in skip]
    if origin in natives and "origin-native" not in skip:
        return None
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", origin)
    if not m:
        return "origin-scheme"
    scheme = m.group(1)
    if "origin-case" in skip:  # mutant: case-insensitive scheme (URL-parser behaviour)
        scheme = scheme.lower()
    if scheme != "https" and not (scheme == "http" and local_dev and rp_id == "localhost"):
        if "origin-scheme" not in skip:
            return "origin-scheme"
    rest = origin[len(scheme) + 1:]
    if not rest.startswith("//"):
        return "origin-scheme"
    rest = rest[2:]
    if "\\" in rest:
        if "origin-backslash" not in skip:
            return "origin-backslash"
        rest = rest.replace("\\", "/")
    am = re.match(r"^([^/?#]*)(.*)$", rest, re.S)
    auth, tail = am.group(1), am.group(2)
    if tail:
        k = {"/": "origin-path", "?": "origin-query", "#": "origin-fragment"}[tail[0]]
        if k not in skip:
            return k
    if "@" in auth:
        if "origin-userinfo" not in skip:
            return "origin-userinfo"
        auth = auth.rsplit("@", 1)[1]
    hm = re.match(r"^([^:]*)(?::(.*))?$", auth, re.S)
    host, port = hm.group(1), hm.group(2)
    if port is not None and not (re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535):
        if "origin-port" not in skip:
            return "origin-port"
        port = None
    if any(ch.isspace() or ord(ch) < 0x21 for ch in host):
        return "origin-hostsyntax"
    if host != host.lower():
        if "origin-case" not in skip:
            return "origin-case"
        host = host.lower()
    if re.fullmatch(r"[0-9.]+", host) or host.startswith("["):
        if "origin-iphost" not in skip:
            return "origin-iphost"
    elif host != "localhost" and not HOST_RE.match(host):
        if "origin-hostsyntax" not in skip:
            return "origin-hostsyntax"
    eff = int(port) if port is not None else (443 if scheme == "https" else 80)
    if "origin-rp" not in skip:
        if rp_id == "localhost":
            if host != "localhost" and "origin-localhost-exact" not in skip:
                return "origin-localhost-exact"
            if host != "localhost" and not host.endswith(".localhost"):
                return "origin-rp"
        elif not (host == rp_id or host.endswith("." + rp_id)):
            return "origin-rp"
    if expected_hosts is not None:
        reasons = set()
        for e in expected_hosts:
            p = parse_expected_host(e, scheme)
            if p is None:
                continue
            sch, h, ep = p
            if "eh-default-port" in skip:      # mutant: literal (non-effective) port comparison
                lit_e = re.fullmatch(r"(?:(https?)://)?([^:/?#\\@\s]+)(?::([0-9]+))?", e).group(3)
                if (lit_e is None) != (port is None) or (lit_e is not None and int(lit_e) != int(port)):
                    reasons.add("expected-hosts-port")
                    continue
            if h != host and "expected-hosts-host" not in skip:
                reasons.add("expected-hosts-host")
                continue
            if ep != eff and "expected-hosts-port" not in skip and "eh-default-port" not in skip:
                reasons.add("expected-hosts-port")
                continue
            if sch is not None and sch != scheme and "expected-hosts-scheme" not in skip:
                reasons.add("expected-hosts-scheme")
                continue
            return None
        return sorted(reasons)[0] if reasons else "expected-hosts-host"
    return None


# ----------------------------------------------------------------------------------------------- per-algorithm
def _b64u(d):
    return base64.urlsafe_b64encode(d).decode().rstrip("=")


def _ed(pk, msg, sig, skip):
    if len(sig) != 64:
        return "encoding", "sig length"
    A = C.ed_decode(pk) if len(pk) == 32 else None
    if A is None or C.ed_small_order(A):
        return "key", "ed25519 pk invalid/small-order"
    R = C.ed_decode(sig[:32])
    if R is None:
        return "encoding", "R not canonical/decodable"
    if C.ed_small_order(R):
        return "encoding", "R small-order"
    if int.from_bytes(sig[32:], "little") >= C.LE:
        return "encoding", "S >= L"
    if "math" in skip:
        return "valid", "math skipped"
    return ("valid", "") if C.ed25519_verify_strict(pk, msg, sig) else ("math", "[S]B != R + [k]A")


def _p256(pk, e, sig, skip):
    if len(sig) != 64:
        return "encoding", "sig length"
    if C.p256_decompress(pk) is None:
        return "key", "p256 pk invalid"
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (1 <= r < C.N2 and 1 <= s < C.N2):
        return "encoding", "r/s out of [1, n-1]"
    if s > C.N2 // 2 and "low-s" not in skip:
        return "encoding", "high-S"
    if "math" in skip:
        return "valid", "math skipped"
    return ("valid", "") if C.p256_verify_prehashed(pk, e, sig, low_s=False) else ("math", "R.x != r")


def _bip340(pk, msg, sig, skip):
    if len(sig) != 64:
        return "encoding", "sig length"
    if len(pk) != 32 or C.k1_lift_x(int.from_bytes(pk, "big")) is None:
        return "key", "x-only pk invalid"
    if int.from_bytes(sig[:32], "big") >= C.P1:
        return "encoding", "r >= p"
    if int.from_bytes(sig[32:], "big") >= C.N1:
        return "encoding", "s >= n"
    if "math" in skip:
        return "valid", "math skipped"
    return ("valid", "") if C.bip340_verify(pk, msg, sig) else ("math", "BIP-340 equation")


def fido2_classify(alg, pk, rp_id, ad, cdj, digest, sig, presence=None, allowed_origins=(), expected_hosts=None,
                   local_dev=False, skip=frozenset()):
    if not is_valid_rp_id(rp_id) and "rp_id" not in skip:
        if not ("rp_id-trailing-dot-ipv4" in skip and isinstance(rp_id, str)
                and (is_valid_rp_id(rp_id.rstrip(".")) or all(x.isalnum() for x in rp_id.split(".")))):
            return "fido", "rp_id"
    if len(ad) < 37:
        return "fido", "ad-len"
    if ad[:32] != hashlib.sha256((rp_id or "").encode()).digest() and "rpIdHash" not in skip:
        return "fido", "rpIdHash"
    fl = ad[32]
    if not fl & 0x01 and "UP" not in skip:
        return "fido", "UP"
    if presence == "uv" and not fl & 0x04 and "UV" not in skip:
        return "fido", "UV"
    if fl & 0x40 and "AT" not in skip:
        return "fido", "AT"
    if not fl & 0x80:
        if len(ad) != 37 and "ED0-len" not in skip:
            return "fido", "ED0-len"
    else:
        try:
            cbor_check(ad[37:], skip=skip)
        except CborErr as e:
            return "fido", e.rule
    try:
        cd = ijson_parse(cdj, skip=skip)
    except IJErr as e:
        return "fido", e.rule
    if cd.get("type") != "webauthn.get" and "type" not in skip:
        return "fido", "type"
    if cd.get("challenge") != _b64u(digest) and "challenge" not in skip:
        ok_lenient = False
        if "challenge-exact-encoding" in skip and isinstance(cd.get("challenge"), str):
            try:  # mutant: decode leniently (padding / standard alphabet) and compare bytes
                c = cd["challenge"].replace("+", "-").replace("/", "_")
                ok_lenient = base64.urlsafe_b64decode(c + "=" * (-len(c) % 4)) == digest
            except Exception:
                ok_lenient = False
        if not ok_lenient:
            return "fido", "challenge"
    if "crossOrigin" in cd and cd["crossOrigin"] is not False and "crossOrigin" not in skip:
        return "fido", "crossOrigin"
    if "topOrigin" in cd and "topOrigin" not in skip:
        return "fido", "topOrigin"
    o = origin_check(cd.get("origin"), rp_id, allowed_origins, expected_hosts, local_dev, skip)
    if o is not None:
        return "fido", o
    msg = ad + hashlib.sha256(cdj).digest()
    if alg == "fido2-es256":
        return _p256(pk, hashlib.sha256(msg).digest(), sig, skip)
    return _ed(pk, msg, sig, skip)


def classify(alg, pk_hex, sig_hex, digest, entry=None, rp_id=None, presence=None, allowed_origins=(),
             expected_hosts=None, local_dev=False, skip=frozenset()):
    try:
        pk, sig = bytes.fromhex(pk_hex), bytes.fromhex(sig_hex)
    except (ValueError, TypeError):
        return "encoding", "hex"
    if alg == "bip340":
        return _bip340(pk, digest, sig, skip)
    if alg == "p256":
        return _p256(pk, digest, sig, skip)
    if alg == "ed25519":
        return _ed(pk, digest, sig, skip)
    if alg == "ssh-ed25519":
        return _ed(pk, C.sshsig_preimage(digest), sig, skip)
    if alg in FIDO_ALGS:
        try:
            ad = bytes.fromhex(entry["authenticator_data_hex"])
            cdj = bytes.fromhex(entry["client_data_hex"])
        except (KeyError, ValueError, TypeError):
            return "fido", "missing/invalid authenticator_data_hex/client_data_hex"
        return fido2_classify(alg, pk, rp_id, ad, cdj, digest, sig, presence, allowed_origins, expected_hosts,
                              local_dev, skip)
    return "encoding", "unknown alg " + repr(alg)


def b64u(d):
    return _b64u(d)
