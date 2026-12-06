"""Clean-room webauthn-fido2 verification (slice A, draft.23) written from SPEC-01 §4.1 rules 1-4 + RFC 8949 §4.2.1 +
RFC 7493 + WebAuthn L2 (assertion signature over authenticatorData || SHA256(clientDataJSON)).
Returns (ok, reason).  No implementation code was read.
"""
import base64
import hashlib
import re
import struct

import cl23_ec as EC

RPID_RE = re.compile(r"^(localhost|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?)$")


def is_valid_rp_id(rp):
    return isinstance(rp, str) and len(rp) <= 253 and bool(RPID_RE.match(rp))


# ------------------------------------------------------------------ deterministic CBOR (RFC 8949 §4.2.1)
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
            if i >= len(b):
                raise CborErr("truncated")
            v = b[i]
            if v < 32:
                raise CborErr("non-shortest simple")
            return ("simple", v), i + 1
        width = {25: 2, 26: 4, 27: 8}[ai]
        if i + width > len(b):
            raise CborErr("truncated float")
        raw = b[i:i + width]
        i += width
        val = {2: lambda r: struct.unpack(">e", r)[0], 4: lambda r: struct.unpack(">f", r)[0],
               8: lambda r: struct.unpack(">d", r)[0]}[width](raw)
        # shortest form that preserves the value
        for w2, fmt in ((2, ">e"), (4, ">f")):
            if w2 >= width:
                break
            try:
                if struct.unpack(fmt, struct.pack(fmt, val))[0] == val or (val != val):
                    raise CborErr("non-canonical float (shorter form exists)")
            except (OverflowError, struct.error):
                pass
        return ("float", val), i
    # argument
    if ai < 24:
        arg = ai
    else:
        width = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
        if i + width > len(b):
            raise CborErr("truncated argument")
        arg = int.from_bytes(b[i:i + width], "big")
        i += width
        minimum = {1: 24, 2: 256, 4: 65536, 8: 2 ** 32}[width]
        if arg < minimum:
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
                raise CborErr("invalid utf-8 text")
        return (("bytes" if mt == 2 else "text"), s), i + arg
    if mt == 4:
        if depth + 1 > 16:
            raise CborErr("depth > 16")
        items = []
        for _ in range(arg):
            it, i = _cbor_item(b, i, depth + 1)
            items.append(it)
        return ("array", items), i
    if mt == 5:
        if depth + 1 > 16:
            raise CborErr("depth > 16")
        pairs = []
        prev_key_enc = None
        seen = set()
        for _ in range(arg):
            k0 = i
            k, i = _cbor_item(b, i, depth + 1)
            kenc = b[k0:i]
            if prev_key_enc is not None and not (prev_key_enc < kenc):
                raise CborErr("map keys not in bytewise lexicographic order / duplicate")
            prev_key_enc = kenc
            nk = _numeric_key(k)
            if nk in seen:
                raise CborErr("duplicate map key")
            seen.add(nk)
            v, i = _cbor_item(b, i, depth + 1)
            pairs.append((k, v))
        return ("map", pairs), i
    if mt == 6:
        if depth + 1 > 16:
            raise CborErr("depth > 16 (tag)")
        content, i = _cbor_item(b, i, depth + 1)
        if arg in (2, 3):
            if content[0] != "bytes":
                raise CborErr("bignum tag content not a byte string")
            bs = content[1]
            if len(bs) == 0 or bs[0] == 0:
                raise CborErr("bignum with leading zero / empty (non-preferred)")
            if int.from_bytes(bs, "big") <= 0xFFFFFFFFFFFFFFFF:
                raise CborErr("bignum fits major type 0/1 (non-preferred)")
        return ("tag", arg, content), i
    raise CborErr("unknown major type")


def _numeric_key(k):
    """Duplicate detection across integer/float encodings of the same numeric value."""
    if k[0] in ("int", "float"):
        v = k[1]
        if isinstance(v, float) and v == v and v not in (float("inf"), float("-inf")) and v == int(v):
            return ("num", int(v))
        return ("num", v)
    return (k[0], repr(k[1:]))


def parse_det_cbor_map(b):
    item, i = _cbor_item(b, 0, 0)
    if item[0] != "map":
        raise CborErr("root not a map")
    if i != len(b):
        raise CborErr("trailing bytes")
    return item


# ------------------------------------------------------------------ strict I-JSON clientDataJSON (SPEC-01 §4.1 rule 3)
class JErr(Exception):
    pass


def _iparse(s):
    i = 0
    n = len(s)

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
        if c in "{[":
            if depth + 1 > 16:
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
        m = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?").match(s, i)
        if not m or m.end() == i:
            raise JErr("bad token (NaN/Infinity/...)")
        tok = m.group(0)
        i = m.end()
        if m.group(2) is None and m.group(3) is None:
            v = int(tok)
            if abs(v) > 2 ** 53 - 1:
                raise JErr("integer outside I-JSON safe range")
            return v
        try:
            f = float(tok)
        except OverflowError:
            raise JErr("overflow")
        if f in (float("inf"), float("-inf")) or f != f:
            raise JErr("non-finite number")
        if f == int(f) and abs(f) > 2 ** 53 - 1:
            raise JErr("integer value outside I-JSON safe range")
        return f

    def string():
        nonlocal i
        i += 1
        out = []
        units = []
        while True:
            if i >= n:
                raise JErr("unterminated")
            c = s[i]
            if c == '"':
                i += 1
                break
            if ord(c) < 0x20:
                raise JErr("control char")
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
        j = 0
        while j < len(units):
            u = units[j]
            if 0xD800 <= u <= 0xDBFF:
                if j + 1 < len(units) and 0xDC00 <= units[j + 1] <= 0xDFFF:
                    cp = 0x10000 + ((u - 0xD800) << 10) + (units[j + 1] - 0xDC00)
                    j += 2
                else:
                    raise JErr("unpaired surrogate")
            elif 0xDC00 <= u <= 0xDFFF:
                raise JErr("unpaired surrogate")
            else:
                cp = u
                j += 1
            if 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE:
                raise JErr("noncharacter")
            out.append(chr(cp))
        return "".join(out)

    v = value(0)
    ws()
    if i != n:
        raise JErr("trailing")
    return v


def parse_client_data(raw):
    if raw.startswith(b"\xef\xbb\xbf"):
        raise JErr("BOM")
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise JErr("invalid utf-8")
    v = _iparse(s)
    if not isinstance(v, dict):
        raise JErr("non-object root")
    return v


ORIGIN_RE = re.compile(r"^https://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$")


def _host_port_entry(e):
    m = re.match(r"^(?:(https?)://)?([^:/]+)(?::([1-9][0-9]{0,4}))?$", e)
    if not m:
        return None
    scheme, host, port = m.group(1), m.group(2), m.group(3)
    if port is None:
        port = 80 if scheme == "http" else 443
    return scheme, host, int(port)


def check_origin(origin, rp_id, allowed_origins=(), expected_hosts=None):
    if not isinstance(origin, str) or not origin:
        return False, "origin missing"
    if origin in allowed_origins:
        return True, "native allowlist"
    m = ORIGIN_RE.match(origin)
    if not m:
        return False, "origin not canonical https"
    host, port = m.group(1), int(m.group(2) or 443)
    if m.group(2) and not (1 <= port <= 65535):
        return False, "port range"
    if re.fullmatch(r"[0-9.]+", host):
        return False, "IP literal"
    if rp_id == "localhost":
        if host != "localhost":
            return False, "localhost subdomain"
    elif not (host == rp_id or host.endswith("." + rp_id)):
        return False, "host not within rp_id"
    if expected_hosts:
        ok = False
        for e in expected_hosts:
            hp = _host_port_entry(e)
            if hp and hp[1] == host and hp[2] == port and (hp[0] in (None, "https")):
                ok = True
        if not ok:
            return False, "expected_hosts mismatch"
    return True, "web origin"


def b64url_nopad(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def fido2_verify(alg, pk_hex, rp_id, digest32, auth_hex, cdj_hex, sig_hex, presence="up", expected_hosts=None,
                 allowed_origins=()):
    if not is_valid_rp_id(rp_id):
        return False, "rule1 rp_id syntax"
    ad = bytes.fromhex(auth_hex)
    cdj = bytes.fromhex(cdj_hex)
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
            return False, "rule2 trailing bytes without ED"
    else:
        try:
            parse_det_cbor_map(ad[37:])
        except CborErr as e:
            return False, "rule2 CBOR: %s" % e
    try:
        cd = parse_client_data(cdj)
    except JErr as e:
        return False, "rule3 clientDataJSON: %s" % e
    if cd.get("type") != "webauthn.get":
        return False, "rule3 type"
    if cd.get("challenge") != b64url_nopad(digest32):
        return False, "rule3 challenge"
    if "crossOrigin" in cd and cd["crossOrigin"] is not False:
        return False, "rule3 crossOrigin"
    if "topOrigin" in cd:
        return False, "rule3 topOrigin"
    ok, why = check_origin(cd.get("origin"), rp_id, allowed_origins, expected_hosts)
    if not ok:
        return False, "rule3 origin: " + why
    cdh = hashlib.sha256(cdj).digest()
    if alg == "fido2-es256":
        ok = EC.p256_verify(pk_hex, hashlib.sha256(ad + cdh).digest(), sig_hex, low_s=True)
    elif alg == "fido2-eddsa":
        ok = EC.ed25519_verify(pk_hex, ad + cdh, sig_hex)
    else:
        return False, "alg"
    return (True, "ok") if ok else (False, "signature")
