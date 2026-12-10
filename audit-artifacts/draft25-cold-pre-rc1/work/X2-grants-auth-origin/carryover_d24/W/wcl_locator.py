"""Clean-room SPEC-01 §7 Step 9b.2 (WIRE_STRING) validator for draft.24 (slice W).

Sources (only): spec/SPEC-01-wire-and-crypto.md lines 234-241 (Step 9b.2) and registry/locator-schemes.json.
Structure loosely follows the draft.23 slice-H clean-room audit artifact locator.py; differences for draft.24:
  * the registry `require_ipv6_global_unicast_cidr` (2000::/3) restriction is enforced (SPEC-01:236 "strictly restrict
    IPv6 literals to Global Unicast 2000::/3 minus all blocked IPv6 CIDRs");
  * max_host_length is read from the registry (new in draft.24);
  * sftp:// forbids '?', '#', '%', empty segments and '.'/'..' segments (SPEC-01:236);
  * ssh:// is forbidden in LocatorUri and allowed only for transport == "ssh" endpoints with a public host (SPEC-01:235);
  * transport endpoint/address rules per transport kind (SPEC-01:235).
check_*() return None when the value passes, else a short reason string.
"""
import ipaddress
import json
import re

REG = json.load(open("registry/locator-schemes.json", encoding="utf-8"))
SSRF = REG["ssrf_protection_rules"]
FORBIDDEN = set(REG["forbidden_schemes"])
ALLOWED = {e["scheme"] for e in REG["allowed_schemes"]}
BLOCKED = [ipaddress.ip_network(c) for k, v in SSRF.items() if k.startswith("block_") and isinstance(v, list)
           for c in v if "/" in c]
GLOBAL6 = ipaddress.ip_network(SSRF["require_ipv6_global_unicast_cidr"])
NAMES = set(SSRF["block_nonpublic_dns_names"])
SUFFIXES = tuple(SSRF["block_nonpublic_dns_suffixes"])
DNS = re.compile(SSRF["public_dns_hostname_pattern"])
MAXHOST = SSRF["max_host_length"]
OCTET = r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])"
IPV4 = re.compile(r"%s(\.%s){3}" % (OCTET, OCTET))
FUTURE_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]{1,15}$")
NAMESTR = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9._-]{0,254}$")


def public_host(auth):
    """<public-host>[:<1..65535>] per SPEC-01:236 canonical <public-host> syntax."""
    if "@" in auth:
        return "userinfo"
    m = re.fullmatch(r"(\[[^\]]*\]|[^:\[\]]*)(?::([^:]*))?", auth)
    if not m:
        return "authority-syntax"
    host, port = m.group(1), m.group(2)
    if port is not None and not (re.fullmatch(r"[1-9][0-9]{0,4}", port) and 1 <= int(port) <= 65535):
        return "port"
    if not host:
        return "empty-host"
    if host.startswith("["):
        h = host[1:-1]
        if "%" in h:
            return "ipv6-zone-id"
        try:
            ip = ipaddress.IPv6Address(h)
        except ValueError:
            return "bad-ipv6"
        if ip.ipv4_mapped is not None:
            v4 = ip.ipv4_mapped
            if any(v4 in n for n in BLOCKED if n.version == 4):
                return "blocked-cidr(v4-mapped)"
        if ip not in GLOBAL6:
            return "ipv6-outside-2000::/3"
        if any(ip in n for n in BLOCKED if n.version == 6):
            return "blocked-cidr(v6)"
        return None
    if IPV4.fullmatch(host):
        ip = ipaddress.IPv4Address(host)
        return "blocked-cidr(v4)" if any(ip in n for n in BLOCKED if n.version == 4) else None
    if len(host) > MAXHOST:
        return "dns>%d" % MAXHOST
    if not DNS.fullmatch(host):
        return "dns-pattern(uppercase/trailing-dot/noncanonical-ipv4/...)"
    if host in NAMES or host.endswith(SUFFIXES):
        return "nonpublic-dns"
    return None


# ------------------------------------------------------------------------------------------- bech32 / NIP-19
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def bech32_decode(s):
    """BIP-173 Bech32 (constant 1), lowercase only; returns (hrp, bytes) or None."""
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


def nip19_tlv(data):
    tlv, i = {}, 0
    while i < len(data):
        if i + 2 > len(data):
            return None
        t, ln = data[i], data[i + 1]
        v = data[i + 2:i + 2 + ln]
        if len(v) != ln:
            return None
        tlv.setdefault(t, []).append(v)
        i += 2 + ln
    return tlv


def check_nostr(rest, info=None):
    """SPEC-01:238 nostr:<nip19>."""
    m = re.fullmatch(r"(nevent|naddr|note|npub|nprofile)1[a-z0-9]+", rest)
    if not m:
        return "nostr-prefix"
    dec = bech32_decode(rest)
    if dec is None:
        return "nostr-bech32-checksum"
    hrp, data = dec
    if info is not None:
        info["hrp"] = hrp
    if hrp in ("note", "npub"):
        return None if len(data) == 32 else "nostr-len"
    tlv = nip19_tlv(data)
    if tlv is None:
        return "nostr-tlv"
    if info is not None:
        info["tlv"] = {k: [x.hex() for x in v] for k, v in tlv.items()}
    for r in tlv.get(1, []):
        try:
            rs = r.decode("utf-8")
        except UnicodeDecodeError:
            return "nostr-relay-utf8"
        if info is not None:
            info.setdefault("relays", []).append(rs)
        why = check_relay(rs)
        if why:
            return "nostr-relay-hint:" + why
    if hrp == "nprofile":
        return None if tlv.get(0) and all(len(x) == 32 for x in tlv[0]) else "nostr-nprofile-type0"
    if hrp == "nevent":
        ok = tlv.get(0) and all(len(x) == 32 for x in tlv[0]) and all(len(x) == 32 for x in tlv.get(2, [])) \
            and all(len(x) == 4 for x in tlv.get(3, []))
        return None if ok else "nostr-nevent-tlv"
    if hrp == "naddr":
        try:
            [x.decode("utf-8") for x in tlv.get(0, [])]
        except UnicodeDecodeError:
            return "nostr-naddr-utf8"
        ok = tlv.get(0) is not None and tlv.get(2) and all(len(x) == 32 for x in tlv[2]) and tlv.get(3) \
            and all(len(x) == 4 for x in tlv[3])
        return None if ok else "nostr-naddr-tlv"
    return "nostr-hrp"


# ------------------------------------------------------------------------------------------- per-scheme ABNF
def _authority_split(rest):
    if not rest.startswith("//"):
        return None, None
    m = re.match(r"^//([^/?#]*)(.*)$", rest, re.S)
    return m.group(1), m.group(2)


def _https_like(rest, open_locator):
    auth, tail = _authority_split(rest)
    if auth is None:
        return "authority-missing"
    why = public_host(auth)
    if why:
        return why
    if "#" in tail:
        return "fragment" + ("(9b.2 LocatorUri)" if open_locator else "")
    if tail and not tail.startswith("/"):
        return "query-without-path"
    return None


def _printable(uri):
    return all(0x21 <= ord(ch) <= 0x7E for ch in uri) and "\\" not in uri


def check_scheme_value(uri, open_locator=True, allow_ssh=False):
    if not isinstance(uri, str):
        return "type"
    if not _printable(uri):
        return "non-printable/whitespace/backslash"
    m = re.match(r"^([a-z][a-z0-9+.-]{1,15}):", uri)
    if not m:
        return "scheme-syntax"
    scheme, rest = m.group(1), uri[len(m.group(1)) + 1:]
    if scheme == "ssh" and allow_ssh:
        auth, tail = _authority_split(rest)
        if auth is None:
            return "authority-missing"
        return public_host(auth) or ("fragment" if "#" in tail else None)
    if scheme in FORBIDDEN:
        return "forbidden-scheme:" + scheme
    if scheme in ("https", "wss"):
        return _https_like(rest, open_locator)
    if scheme == "blossom":
        auth, tail = _authority_split(rest)
        if auth is None:
            return "authority-missing"
        return public_host(auth) or (None if re.fullmatch(r"/[0-9a-f]{64}", tail) else "blossom-path")
    if scheme == "sftp":
        auth, tail = _authority_split(rest)
        if auth is None:
            return "authority-missing"
        why = public_host(auth)
        if why:
            return why
        if not tail.startswith("/") or len(tail) < 2:
            return "sftp-empty-path"
        if any(c in tail for c in "?#%"):
            return "sftp-forbidden-char"
        if any(seg in ("", ".", "..") for seg in tail[1:].split("/")):
            return "sftp-dot-or-empty-segment"
        return None
    if scheme == "ipfs":
        if not rest.startswith("//") or any(c in rest for c in "@?#"):
            return "ipfs-syntax"
        parts = rest[2:].split("/")
        if parts[0].startswith("Qm") or not parts[0]:
            return "ipfs-cidv0-or-empty"
        for seg in parts[1:]:
            if seg in ("", ".", "..") or re.search(r"%2e|%2f|%5c", seg, re.I):
                return "ipfs-path"
        return None
    if scheme == "magnet":
        if not rest.startswith("?") or "#" in rest or ";" in rest:
            return "magnet-syntax"
        xts = 0
        for p in rest[1:].split("&"):
            k, _, v = p.partition("=")
            if not k or "%" in k:
                return "magnet-key"
            kl = k.lower()
            if kl.split(".")[0] in ("tr", "ws", "xs", "as", "mt") or kl.startswith("x.pe"):
                return "magnet-ssrf-param"
            if kl.split(".")[0] == "xt":
                if not re.fullmatch(r"urn:(btmh:1220[0-9a-f]{64}|btih:([0-9a-fA-F]{40}|[A-Za-z2-7]{32}))", v):
                    return "magnet-xt"
                xts += 1
        return None if xts else "magnet-no-xt"
    if scheme == "nostr":
        return check_nostr(rest)
    if scheme == "seallink":
        if not rest.startswith("//"):
            return "authority-missing"
        p = rest[2:]
        if any(c in p for c in "@\\?#:%"):
            return "seallink-char"
        segs = p.split("/")
        if len(segs) < 2 or any(s in ("", ".", "..") for s in segs):
            return "seallink-segments"
        return None
    return None if FUTURE_SCHEME.match(scheme) else "future-scheme-syntax"


def check_locator(uri):
    """LocatorUri field (card avatar/avatars/links, profile-section locators): SPEC-01:235-241."""
    return check_scheme_value(uri, open_locator=True, allow_ssh=False)


def check_https(uri):
    if not isinstance(uri, str) or not uri.startswith("https://"):
        return "https-only"
    return check_scheme_value(uri, open_locator=False)


def check_relay(uri):
    if not isinstance(uri, str) or not uri.startswith("wss://"):
        return "wss-only"
    return check_scheme_value(uri, open_locator=False)


def check_transport(transport, address):
    """SPEC-01:235 card transports[].address and transport-binding subject.endpoint."""
    if transport in ("https", "https-tls-spki"):
        return check_https(address)
    if transport == "nostr":
        if isinstance(address, str) and address.startswith("nostr:"):
            return check_nostr(address[6:])
        return check_relay(address)
    if isinstance(address, str) and re.match(r"^[a-z][a-z0-9+.-]{1,15}://", address):
        return check_scheme_value(address, open_locator=False, allow_ssh=(transport == "ssh"))
    return None
