"""Slice H (draft.23) clean-room SPEC-01 §7 Step 9b.2 (WIRE_STRING) locator / HttpsUri / RelayUri policy, written from
SPEC-01 Step 9b.2 and registry/locator-schemes.json only.  check(uri, kind) -> None (ok) or a reason string.
kind in {'LocatorUri', 'HttpsUri', 'RelayUri'}.  `skip` names sub-rules to drop (coverage mutants)."""
import ipaddress
import re

from hlib import load_json

REG = load_json("registry/locator-schemes.json")
SSRF = REG["ssrf_protection_rules"]
FORBIDDEN = set(REG["forbidden_schemes"])
NETS = [ipaddress.ip_network(c) for k, v in SSRF.items() if k.startswith("block_") and isinstance(v, list)
        for c in v if "/" in c]
NAMES = set(SSRF["block_nonpublic_dns_names"])
SUFFIXES = tuple(SSRF["block_nonpublic_dns_suffixes"])
DNS = re.compile(SSRF["public_dns_hostname_pattern"])
IPV4 = re.compile(r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}")
NAMESTR = re.compile(r"^[a-z0-9][a-z0-9./_-]{0,254}$")


def public_host(auth, skip=frozenset()):
    """authority = <public-host>[:<port>]; returns None or reason."""
    if "@" in auth:
        return "userinfo"
    m = re.fullmatch(r"(\[[^\]]*\]|[^:\[\]]*)(?::(.*))?", auth)
    if not m:
        return "authority-syntax"
    host, port = m.group(1), m.group(2)
    if port is not None and not (re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535):
        return "port"
    if not host:
        return "empty-host"
    if host.startswith("["):
        h = host[1:-1]
        if "%" in h:
            return "ipv6-zone"
        try:
            ip = ipaddress.IPv6Address(h)
        except ValueError:
            return "bad-ipv6"
        if ip.ipv4_mapped and "unwrap" not in skip:
            ip4 = ip.ipv4_mapped
            if any(ip4 in n for n in NETS if n.version == 4):
                return "blocked-cidr(v4-mapped)"
        return "blocked-cidr" if any(ip in n for n in NETS if n.version == 6) else None
    if IPV4.fullmatch(host):
        ip = ipaddress.IPv4Address(host)
        return "blocked-cidr" if any(ip in n for n in NETS if n.version == 4) else None
    if "dns-pattern" not in skip:
        if len(host) > 253 and "dns-253" not in skip:
            return "dns>253"
        if not DNS.match(host):
            return "dns-pattern"
    if (host in NAMES or host.endswith(SUFFIXES)) and "nonpublic-dns" not in skip:
        return "nonpublic-dns"
    return None


# ----------------------------------------------------------------------------------------------- bech32 / NIP-19
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def bech32_decode(s):
    if s.lower() != s:
        return None
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        return None
    hrp, data = s[:pos], s[pos + 1:]
    if any(c not in CHARSET for c in data):
        return None
    d = [CHARSET.find(c) for c in data]
    if _polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + d) != 1:
        return None
    # 5 -> 8 bits, no padding beyond 4 zero bits
    acc, bits, out = 0, 0, []
    for v in d[:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc & ((1 << bits) - 1)):
        return None
    return hrp, bytes(out)


def nostr_check(rest, skip):
    m = re.fullmatch(r"(nevent|naddr|note|npub|nprofile)1[a-z0-9]+", rest)
    if not m:
        return "nostr-prefix"
    dec = bech32_decode(rest)
    if dec is None:
        return "nostr-bech32"
    hrp, data = dec
    if hrp in ("note", "npub"):
        return None if len(data) == 32 else "nostr-len"
    tlv, i = {}, 0
    while i < len(data):
        if i + 2 > len(data):
            return "nostr-tlv"
        t, ln = data[i], data[i + 1]
        v = data[i + 2:i + 2 + ln]
        if len(v) != ln:
            return "nostr-tlv"
        tlv.setdefault(t, []).append(v)
        i += 2 + ln
    for r in tlv.get(1, []):
        try:
            rs = r.decode("utf-8")
        except UnicodeDecodeError:
            return "nostr-relay-utf8"
        why = check(rs, "RelayUri", skip)
        if why and "nostr-relay" not in skip:
            return "nostr-relay:" + why
    if hrp == "nprofile":
        return None if tlv.get(0) and all(len(x) == 32 for x in tlv[0]) else "nostr-nprofile"
    if hrp == "nevent":
        if not (tlv.get(0) and all(len(x) == 32 for x in tlv[0])):
            return "nostr-nevent"
        if any(len(x) != 32 for x in tlv.get(2, [])) or any(len(x) != 4 for x in tlv.get(3, [])):
            return "nostr-nevent"
        return None
    if hrp == "naddr":
        try:
            [x.decode("utf-8") for x in tlv.get(0, [b""])]
        except UnicodeDecodeError:
            return "nostr-naddr"
        if not (tlv.get(2) and all(len(x) == 32 for x in tlv[2]) and tlv.get(3) and all(len(x) == 4 for x in tlv[3])):
            return "nostr-naddr"
        return None
    return "nostr-hrp"


# ----------------------------------------------------------------------------------------------- CIDv1
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _varint(b, i):
    v, s = 0, 0
    while True:
        if i >= len(b) or s > 63:
            return None, i
        x = b[i]
        v |= (x & 0x7F) << s
        i += 1
        if not x & 0x80:
            return v, i
        s += 7


def cidv1_ok(c):
    if c.startswith("b") and re.fullmatch(r"b[a-z2-7]+", c):
        bits, acc, out = 0, 0, []
        for ch in c[1:]:
            acc = (acc << 5) | "abcdefghijklmnopqrstuvwxyz234567".index(ch)
            bits += 5
            if bits >= 8:
                bits -= 8
                out.append((acc >> bits) & 0xFF)
        raw = bytes(out)
    elif c.startswith("z") and all(ch in B58 for ch in c[1:]) and len(c) > 1:
        n = 0
        for ch in c[1:]:
            n = n * 58 + B58.index(ch)
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        raw = b"\x00" * (len(c[1:]) - len(c[1:].lstrip("1"))) + raw
    else:
        return False
    ver, i = _varint(raw, 0)
    if ver != 1:
        return False
    codec, i = _varint(raw, i)
    mh, i = _varint(raw, i) if codec is not None else (None, i)
    ln, i = _varint(raw, i) if mh is not None else (None, i)
    return ln is not None and len(raw) - i == ln


def check(uri, kind="LocatorUri", skip=frozenset()):
    if not isinstance(uri, str):
        return "type"
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in uri):
        return "non-printable"
    m = re.match(r"^([a-z][a-z0-9+.-]{1,15}):", uri)
    if not m:
        return "scheme-syntax"
    scheme = m.group(1)
    rest = uri[len(scheme) + 1:]
    if scheme in FORBIDDEN and "forbidden-scheme" not in skip:
        return "forbidden-scheme"
    if kind == "HttpsUri" and scheme != "https":
        return "https-only"
    if kind == "RelayUri" and scheme != "wss":
        return "wss-only"
    if "\\" in uri:
        return "backslash"
    if scheme in ("https", "wss", "blossom", "sftp"):
        if not rest.startswith("//"):
            return "authority-missing"
        am = re.match(r"^//([^/?#]*)(.*)$", rest)
        auth, tail = am.group(1), am.group(2)
        why = public_host(auth, skip)
        if why:
            return why
        if "#" in tail:
            return "fragment"
        if scheme in ("https", "wss"):
            return None if tail == "" or tail.startswith("/") else "query-without-path"
        if scheme == "blossom":
            return None if re.fullmatch(r"/[0-9a-f]{64}", tail) else "blossom-path"
        if scheme == "sftp":
            return None if re.fullmatch(r"/[^?#]+", tail) else "sftp-path"
    if scheme == "ipfs":
        if not rest.startswith("//"):
            return "authority-missing"
        if any(ch in rest for ch in "@?#\\"):
            return "ipfs-forbidden-char"
        parts = rest[2:].split("/")
        if not cidv1_ok(parts[0]):
            return "ipfs-cid"
        for seg in parts[1:]:
            if seg in ("", ".", "..") or re.search(r"%2e|%2f|%5c", seg, re.I) or not re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:-]+", seg):
                return "ipfs-path"
        return None
    if scheme == "magnet":
        if not rest.startswith("?") or "#" in rest or ";" in rest:
            return "magnet-syntax"
        xts = 0
        for p in rest[1:].split("&"):
            if "=" not in p:
                return "magnet-param"
            k, v = p.split("=", 1)
            if "%" in k or not k:
                return "magnet-key"
            base = k.split(".")[0]
            if base in ("tr", "ws", "xs", "as", "mt") or k.startswith("x.pe"):
                return "magnet-ssrf-param"
            if base == "xt":
                if not re.fullmatch(r"urn:(btmh:1220[0-9a-f]{64}|btih:([0-9a-fA-F]{40}|[A-Za-z2-7]{32}))", v):
                    return "magnet-xt"
                xts += 1
        return None if xts else "magnet-no-xt"
    if scheme == "nostr":
        return nostr_check(rest, skip)
    if scheme == "seallink":
        if not rest.startswith("//"):
            return "authority-missing"
        p = rest[2:]
        if any(ch in p for ch in "@\\?#:%"):
            return "seallink-char"
        segs = p.split("/")
        if len(segs) < 2 or any(s in ("", ".", "..") for s in segs) or not NAMESTR.match(segs[0] + "/" + segs[1]):
            return "seallink-segments"
        return None
    return None  # unrecognized non-forbidden future scheme (scheme grammar already checked): never auto-fetched
