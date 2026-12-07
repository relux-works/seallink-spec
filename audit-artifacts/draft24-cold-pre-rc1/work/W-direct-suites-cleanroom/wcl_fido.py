"""Clean-room webauthn-fido2 verification for draft.24 (slice W).

Sources (only): spec/SPEC-01-wire-and-crypto.md §4.1 "Optional Module webauthn-fido2 Normative Verification Rules"
(lines 72-94), RFC 8949 §4.2.1, RFC 7493, WebAuthn L2 (assertion signature over authData || SHA256(clientDataJSON)).
Adapted from the draft.23 slice-A clean-room audit artifact cl23_fido.py with the draft.24 rule changes:
  * allowed_origins entries are validated at "verifier initialization" (SPEC-01:92) -> ConfigError;
  * I-JSON: underflow of non-zero float tokens to 0.0, integral floats outside +-(2^53-1), C1 controls (SPEC-01:87);
  * origin (b): lowercase https, no path/query/fragment/backslash/userinfo, port 1..65535 without leading zero,
    non-IP DNS host == rp_id or ends with "." + rp_id, localhost exact (SPEC-01:93);
  * expected_hosts grammar scheme://host[:port] | host:port | host with exact scheme when present (SPEC-01:93).
verify() returns (ok, reason).  `skip` names one rule to drop (used only to show a vector discriminates its rule).
"""
import base64
import hashlib
import re
import struct

import wcl_ec as EC

RPID_RE = re.compile(r"^(localhost|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?)$")


class ConfigError(Exception):
    pass


def is_valid_rp_id(rp):
    return isinstance(rp, str) and 3 <= len(rp) <= 253 and bool(RPID_RE.match(rp))


def _bad_cp(cp):
    return (cp <= 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF or 0xFDD0 <= cp <= 0xFDEF
            or (cp & 0xFFFE) == 0xFFFE)


def validate_allowed_origins(entries):
    """SPEC-01:92: only android:apk-key-hash:<non-empty> / ios:bundle-id:<non-empty>; no whitespace, C0/C1
    (U+0000..U+0020 / U+007F..U+009F), surrogate or noncharacter; init MUST fail closed otherwise."""
    for e in entries:
        if not isinstance(e, str):
            raise ConfigError("non-string allowed_origins entry")
        m = re.fullmatch(r"(android:apk-key-hash:|ios:bundle-id:)(.+)", e, re.S)
        if not m:
            raise ConfigError("allowed_origins entry %r is not an allowlisted native prefix" % e)
        if any(_bad_cp(ord(ch)) for ch in e):
            raise ConfigError("allowed_origins entry %r contains control/whitespace/surrogate/noncharacter" % e)


# ------------------------------------------------------------------------- deterministic CBOR (RFC 8949 §4.2.1)
class CborErr(Exception):
    pass


def _cbor_item(b, i, depth):
    if i >= len(b):
        raise CborErr("truncated")
    ib = b[i]
    mt, ai = ib >> 5, ib & 0x1F
    i += 1
    if ai == 31:
        raise CborErr("indefinite length")
    if ai >= 28:
        raise CborErr("reserved additional info")
    if mt == 7:
        if ai < 24:
            return ("simple", ai), i
        if ai == 24:
            v = b[i]
            if v < 32:
                raise CborErr("non-shortest simple")
            return ("simple", v), i + 1
        width = {25: 2, 26: 4, 27: 8}[ai]
        raw = b[i:i + width]
        if len(raw) != width:
            raise CborErr("truncated float")
        i += width
        val = struct.unpack({2: ">e", 4: ">f", 8: ">d"}[width], raw)[0]
        if val != val:
            if raw != b"\x7e\x00" or width != 2:
                raise CborErr("non-canonical NaN")
        for w2, fmt in ((2, ">e"), (4, ">f")):
            if w2 >= width:
                break
            try:
                if struct.unpack(fmt, struct.pack(fmt, val))[0] == val:
                    raise CborErr("non-shortest float")
            except (OverflowError, struct.error):
                pass
        return ("float", val), i
    if ai < 24:
        arg = ai
    else:
        width = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
        if i + width > len(b):
            raise CborErr("truncated argument")
        arg = int.from_bytes(b[i:i + width], "big")
        i += width
        if arg < {1: 24, 2: 256, 4: 65536, 8: 2 ** 32}[width]:
            raise CborErr("non-shortest argument")
    if mt == 0:
        return ("int", arg), i
    if mt == 1:
        return ("int", -1 - arg), i
    if mt in (2, 3):
        if i + arg > len(b):
            raise CborErr("truncated string")
        s = b[i:i + arg]
        if mt == 3:
            try:
                s = s.decode("utf-8")
            except UnicodeDecodeError:
                raise CborErr("bad utf-8")
        return (("bytes" if mt == 2 else "text"), s), i + arg
    if mt in (4, 5, 6) and depth + 1 > 16:
        raise CborErr("depth > 16")
    if mt == 4:
        items = []
        for _ in range(arg):
            it, i = _cbor_item(b, i, depth + 1)
            items.append(it)
        return ("array", items), i
    if mt == 5:
        pairs, prev, seen = [], None, set()
        for _ in range(arg):
            k0 = i
            k, i = _cbor_item(b, i, depth + 1)
            kenc = b[k0:i]
            if prev is not None and not prev < kenc:
                raise CborErr("map keys not strictly bytewise ascending")
            prev = kenc
            nk = _numkey(k)
            if nk in seen:
                raise CborErr("numeric duplicate key")
            seen.add(nk)
            v, i = _cbor_item(b, i, depth + 1)
            pairs.append((k, v))
        return ("map", pairs), i
    if mt == 6:
        content, i = _cbor_item(b, i, depth + 1)
        if arg in (2, 3):
            if content[0] != "bytes" or len(content[1]) < 9 or content[1][0] == 0:
                raise CborErr("non-preferred bignum")
        return ("tag", arg, content), i
    raise CborErr("major type")


def _numkey(k):
    if k[0] == "int":
        return ("num", k[1])
    if k[0] == "float":
        v = k[1]
        if v != v:
            return ("nan",)
        if v in (float("inf"), float("-inf")):
            return ("num", v)
        return ("num", int(v)) if v == int(v) else ("num", v)
    if k[0] == "tag" and k[1] in (2, 3) and k[2][0] == "bytes":
        n = int.from_bytes(k[2][1], "big")
        return ("num", n if k[1] == 2 else -1 - n)
    return (k[0], repr(k[1:]))


def parse_det_cbor_map(b):
    item, i = _cbor_item(b, 0, 0)
    if item[0] != "map":
        raise CborErr("root not a map")
    if i != len(b):
        raise CborErr("trailing bytes")
    return item


# ------------------------------------------------------------------------- strict I-JSON clientDataJSON
class JErr(Exception):
    pass


NUMRE = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
SAFE = 2 ** 53 - 1


def _num_value(tok):
    """Exact decimal analysis of an RFC 8259 number token (no float round trip for the checks)."""
    m = NUMRE.fullmatch(tok)
    neg = tok.startswith("-")
    ip, fp, ex = m.group(1), (m.group(2) or "")[1:], m.group(3)
    e = int(ex[1:]) if ex else 0
    digits = (ip + fp).lstrip("0")
    exp10 = e - len(fp)
    if not digits:
        return ("zero", 0)
    if exp10 > 400 or len(digits) + exp10 > 400:
        return ("overflow", None)
    if len(digits) + exp10 < -400:
        return ("underflow", None)
    from fractions import Fraction
    v = Fraction(int(digits)) * (Fraction(10) ** exp10)
    if neg:
        v = -v
    return ("value", v)


def _iparse(s, skip):
    i, n = 0, len(s)

    def ws():
        nonlocal i
        while i < n and s[i] in " \t\n\r":
            i += 1

    def value(depth):
        nonlocal i
        ws()
        if i >= n:
            raise JErr("eof")
        c = s[i]
        if c in "{[" and depth + 1 > 16:
            raise JErr("depth > 16")
        if c == "{":
            i += 1
            obj = {}
            ws()
            if i < n and s[i] == "}":
                i += 1
                return obj
            while True:
                ws()
                if i >= n or s[i] != '"':
                    raise JErr("key")
                k = string()
                if k in obj:
                    raise JErr("duplicate member")
                ws()
                if i >= n or s[i] != ":":
                    raise JErr("colon")
                i += 1
                obj[k] = value(depth + 1)
                ws()
                if i < n and s[i] == ",":
                    i += 1
                    continue
                if i < n and s[i] == "}":
                    i += 1
                    return obj
                raise JErr("object")
        if c == "[":
            i += 1
            arr = []
            ws()
            if i < n and s[i] == "]":
                i += 1
                return arr
            while True:
                arr.append(value(depth + 1))
                ws()
                if i < n and s[i] == ",":
                    i += 1
                    continue
                if i < n and s[i] == "]":
                    i += 1
                    return arr
                raise JErr("array")
        if c == '"':
            return string()
        for lit, val in (("true", True), ("false", False), ("null", None)):
            if s.startswith(lit, i):
                i += len(lit)
                return val
        m = NUMRE.match(s, i)
        if not m or m.end() == i:
            raise JErr("bad token (NaN/Infinity/...)")
        tok = m.group(0)
        i = m.end()
        kind, v = _num_value(tok)
        if kind == "overflow":
            raise JErr("non-finite / overflowed exponent")
        if kind == "underflow" and "underflow" not in skip:
            raise JErr("non-zero float underflows to 0.0")
        if kind == "value":
            if v.denominator == 1 and abs(v) > SAFE and "safe-range" not in skip:
                raise JErr("integral value outside I-JSON safe range")
            f = float(v)
            if f in (float("inf"), float("-inf")):
                raise JErr("non-finite")
            if f == 0.0 and v != 0 and "underflow" not in skip:
                raise JErr("non-zero float underflows to 0.0")
            if f.is_integer() and abs(f) > SAFE and "safe-range" not in skip:
                raise JErr("integral float outside I-JSON safe range")
            return f
        return 0

    def string():
        nonlocal i
        i += 1
        units = []
        while True:
            if i >= n:
                raise JErr("unterminated")
            c = s[i]
            if c == '"':
                i += 1
                break
            if ord(c) < 0x20:
                raise JErr("unescaped control")
            if c == "\\":
                e = s[i + 1] if i + 1 < n else ""
                if e in '"\\/':
                    units.append(ord(e))
                    i += 2
                elif e in "bfnrt":
                    units.append({"b": 8, "f": 12, "n": 10, "r": 13, "t": 9}[e])
                    i += 2
                elif e == "u":
                    h = s[i + 2:i + 6]
                    if not re.fullmatch(r"[0-9a-fA-F]{4}", h):
                        raise JErr("bad escape")
                    units.append(int(h, 16))
                    i += 6
                else:
                    raise JErr("bad escape")
            else:
                units.append(ord(c))
                i += 1
        out, j = [], 0
        while j < len(units):
            u = units[j]
            if 0xD800 <= u <= 0xDBFF and j + 1 < len(units) and 0xDC00 <= units[j + 1] <= 0xDFFF:
                cp = 0x10000 + ((u - 0xD800) << 10) + (units[j + 1] - 0xDC00)
                j += 2
            else:
                cp = u
                j += 1
            if 0xD800 <= cp <= 0xDFFF:
                raise JErr("unpaired surrogate")
            if 0x80 <= cp <= 0x9F and "c1" not in skip:
                raise JErr("C1 control character")
            if 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
                raise JErr("noncharacter")
            out.append(chr(cp))
        return "".join(out)

    v = value(0)
    ws()
    if i != n:
        raise JErr("trailing")
    return v


def parse_client_data(raw, skip=frozenset()):
    if raw.startswith(b"\xef\xbb\xbf"):
        raise JErr("BOM")
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise JErr("invalid utf-8")
    v = _iparse(s, skip)
    if not isinstance(v, dict):
        raise JErr("non-object root")
    return v


# ------------------------------------------------------------------------- origin + expected_hosts
WEB_ORIGIN = re.compile(r"^(https|http)://([a-z0-9.-]+)(?::([0-9]+))?$")


def parse_expected_host(e):
    """SPEC-01:93: scheme://host[:port], host:port, or bare host; omitted port -> 443 https / 80 http."""
    m = re.fullmatch(r"(?:([a-z][a-z0-9+.-]*)://)?([^:/]+)(?::([1-9][0-9]{0,4}))?", e)
    if not m:
        return None
    scheme, host, port = m.group(1), m.group(2), m.group(3)
    return scheme, host, (int(port) if port else None)


def check_origin(origin, rp_id, allowed_origins=(), expected_hosts=None, local_dev=False, skip=frozenset()):
    if not isinstance(origin, str) or not origin:
        return False, "origin missing/empty"
    if origin in allowed_origins:  # (a) native allowlist (entries already validated at init)
        return True, "native allowlist"
    if "origin-fragment" in skip:   # mutant: tolerate a '#fragment'
        origin = origin.split("#", 1)[0]
    if "origin-case" in skip:       # mutant: case-insensitive scheme/host
        origin = origin.lower()
    m = WEB_ORIGIN.match(origin)
    if not m:
        return False, "origin not strict lowercase https://host[:port] (path/query/fragment/userinfo/case)"
    scheme, host, port_s = m.group(1), m.group(2), m.group(3)
    if port_s is not None and "port-syntax" not in skip:
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port_s) or not 1 <= int(port_s) <= 65535:
            return False, "origin port syntax (leading zero / range)"
    port = int(port_s) if port_s else (443 if scheme == "https" else 80)
    if scheme == "http" and not (rp_id == "localhost" and host == "localhost" and local_dev):
        return False, "http origin"
    if re.fullmatch(r"[0-9.]+", host):
        return False, "IP-literal host"
    if "rp-binding" not in skip:
        if rp_id == "localhost":
            if host != "localhost":
                return False, "localhost subdomain"
        elif not (host == rp_id or host.endswith("." + rp_id)):
            return False, "host not equal to / under rp_id"
    if expected_hosts and "expected-hosts" not in skip:
        ok = False
        for e in expected_hosts:
            ph = parse_expected_host(e)
            if ph is None:
                continue
            es, eh, ep = ph
            eff = ep if ep is not None else (80 if (es or scheme) == "http" else 443)
            if "eh-default-port" in skip:  # mutant: compare literal ports, no default-port equivalence
                eff, port_cmp = ep, (int(port_s) if port_s else None)
            else:
                port_cmp = port
            if eh == host and eff == port_cmp and (es is None or es == scheme or "eh-scheme" in skip):
                ok = True
        if not ok:
            return False, "expected_hosts mismatch"
    return True, "web origin"


def b64url_nopad(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def verify(alg, pk_hex, rp_id, digest32, auth_hex, cdj_hex, sig_hex, presence="up", expected_hosts=None,
           allowed_origins=(), skip=frozenset()):
    """Full rule 1-4 check of one FIDO2 assertion.  Raises ConfigError on an invalid allowed_origins configuration."""
    if "native-filter" not in skip:
        validate_allowed_origins(allowed_origins)                   # SPEC-01:92 verifier initialization
    if not is_valid_rp_id(rp_id):
        return False, "rule1 rp_id syntax"
    ad, cdj = bytes.fromhex(auth_hex), bytes.fromhex(cdj_hex)
    if len(ad) < 37:
        return False, "rule2 authData < 37"
    if ad[:32] != hashlib.sha256(rp_id.encode()).digest():
        return False, "rule2 rpIdHash"
    flags = ad[32]
    if not flags & 0x01:
        return False, "rule2 UP"
    if presence == "uv" and not flags & 0x04:
        return False, "rule2 UV"
    if flags & 0x40:
        return False, "rule2 AT"
    if not flags & 0x80:
        if len(ad) != 37:
            return False, "rule2 ED=0 but trailing bytes"
    else:
        try:
            parse_det_cbor_map(ad[37:])
        except CborErr as e:
            return False, "rule2 CBOR: %s" % e
    try:
        cd = parse_client_data(cdj, skip)
    except JErr as e:
        return False, "rule3 clientDataJSON: %s" % e
    if cd.get("type") != "webauthn.get":
        return False, "rule3 type"
    if "challenge-exact" in skip:
        if str(cd.get("challenge", "")).rstrip("=") != b64url_nopad(digest32):
            return False, "rule3 challenge"
    elif cd.get("challenge") != b64url_nopad(digest32):
        return False, "rule3 challenge (exact 43-char unpadded base64url)"
    if "crossOrigin" in cd and cd["crossOrigin"] is not False:
        return False, "rule3 crossOrigin"
    if "topOrigin" in cd:
        return False, "rule3 topOrigin"
    ok, why = check_origin(cd.get("origin"), rp_id, allowed_origins, expected_hosts, skip=skip)
    if not ok:
        return False, "rule3 origin: " + why
    cdh = hashlib.sha256(cdj).digest()
    if alg == "fido2-es256":
        good = EC.p256_verify(pk_hex, hashlib.sha256(ad + cdh).digest(), sig_hex, low_s=True)
    elif alg == "fido2-eddsa":
        good = EC.ed25519_verify(pk_hex, ad + cdh, sig_hex)
    else:
        return False, "alg"
    return (True, "ok") if good else (False, "signature equation")


def sig_valid_ignoring_rules(alg, pk_hex, auth_hex, cdj_hex, sig_hex):
    """Is the raw signature over authData || SHA256(cdj) valid (to show a negative fails only its named rule)?"""
    ad, cdj = bytes.fromhex(auth_hex), bytes.fromhex(cdj_hex)
    cdh = hashlib.sha256(cdj).digest()
    if alg == "fido2-es256":
        return EC.p256_verify(pk_hex, hashlib.sha256(ad + cdh).digest(), sig_hex, low_s=True)
    return EC.ed25519_verify(pk_hex, ad + cdh, sig_hex)
