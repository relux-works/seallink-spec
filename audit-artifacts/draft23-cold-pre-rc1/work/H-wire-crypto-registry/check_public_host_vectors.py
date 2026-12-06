#!/usr/bin/env python3
"""D23-FIX-07e regression: apply the draft.23 canonical <public-host> rule (SPEC-01 §7 Step 9b.2 +
registry/locator-schemes.json public_dns_hostname_pattern / CIDR tables) to EVERY https:// wss:// blossom:// sftp://
URI string found in the 9 vector suites, and report
  (a) URIs violating the rule inside cases/rows that expect a non-REFUSE outcome (would contradict the new text);
  (b) the negative vectors that exercise each new sub-rule (trailing dot, octal/hex/shorthand/integer IPv4, uppercase,
      > 253-char hostname) -- i.e. which D23-FIX-07e sub-rules are vectored.
Also probes the registry pattern against SPEC-01's '<= 253 chars' bound.  security-conformance.json parsed once."""
import collections
import ipaddress
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, LOGDIR, write_json, VECTOR_FILES, load_json, read_text

REG = load_json("registry/locator-schemes.json")["ssrf_protection_rules"]
PAT = re.compile(REG["public_dns_hostname_pattern"])
NETS = [ipaddress.ip_network(c) for k, v in REG.items() if k.startswith("block_") and isinstance(v, list)
        for c in v if "/" in c]
NAMES = set(REG["block_nonpublic_dns_names"])
SUFFIXES = tuple(REG["block_nonpublic_dns_suffixes"])
URI = re.compile(r"^(https|wss|blossom|sftp)://([^/?#]*)")


def host_verdict(auth):
    """None if the authority's host is a canonical public host per SPEC-01 Step 9b.2 (draft.23), else the reason."""
    if "@" in auth:
        return "userinfo"
    m = re.fullmatch(r"(\[[^\]]*\]|[^:]*)(?::(.*))?", auth)
    host, port = m.group(1), m.group(2)
    if port is not None and not (re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535):
        return "port"
    if host.startswith("["):
        try:
            ip = ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return "bad-ipv6"
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return "blocked-cidr" if any(ip in n for n in NETS if n.version == ip.version) else None
    if re.fullmatch(r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}", host):
        ip = ipaddress.IPv4Address(host)
        return "blocked-cidr" if any(ip in n for n in NETS if n.version == 4) else None
    if len(host) > 253:
        return "dns>253"
    if not PAT.match(host):
        if host.endswith("."):
            return "trailing-dot"
        if re.fullmatch(r"[0-9a-fA-Fx.]+", host):
            return "noncanonical-ipv4"
        if host != host.lower():
            return "uppercase"
        return "dns-pattern"
    if host in NAMES or host.endswith(SUFFIXES):
        return "nonpublic-dns"
    return None


found = []  # (suite, case, expect, expected_refusal, uri, verdict)


def walk(n, ctx):
    if isinstance(n, dict):
        for v in n.values():
            walk(v, ctx)
    elif isinstance(n, list):
        for v in n:
            walk(v, ctx)
    elif isinstance(n, str):
        m = URI.match(n)
        if m and len(n) <= 512:
            found.append(ctx + (n, host_verdict(m.group(2))))


for vf in VECTOR_FILES:
    with open(rp(vf), encoding="utf-8") as f:
        d = json.load(f)
    base = os.path.basename(vf)
    if "cases" in d:
        for c in d["cases"]:
            exp = c.get("expected_verdict", "REFUSE")
            walk(c.get("inputs"), (base, c.get("id", c.get("code")), exp, c.get("expected_refusal")))
        del d
    else:
        walk(d, (base, "-", "?", None))

bad_pos = [f for f in found if f[5] and f[2] in ("ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "PASS", "?")]
neg = [f for f in found if f[5] and f[2] == "REFUSE"]
by_reason = collections.Counter(f[5] for f in found if f[5])
print(f"URIs scanned: {len(found)} ({len(set(f[4] for f in found))} distinct); non-canonical/SSRF hosts by reason: {dict(by_reason)}")
print(f"(a) non-canonical hosts inside non-REFUSE cases/rows: {len(bad_pos)}")
for f in sorted(set((f[0], f[1], f[2], f[4], f[5]) for f in bad_pos))[:60]:
    print("     ", f)
print("(b) REFUSE vectors whose URI violates each Step 9b.2 public-host sub-rule (case, expected code, uri):")
for r in ("trailing-dot", "noncanonical-ipv4", "uppercase", "dns>253", "dns-pattern", "nonpublic-dns", "blocked-cidr",
          "bad-ipv6", "port", "userinfo"):
    cs = sorted(set((f[1], f[3], f[4]) for f in neg if f[5] == r))
    print(f"   {r:18s} {len(cs)} case(s): {cs[:8]}")
# registry pattern vs SPEC-01 '<= 253 chars'
long_host = ".".join(["a" * 63] * 4) + ".org"   # 4 labels of 63 + 'org' = 259 chars
print(f"registry public_dns_hostname_pattern accepts a {len(long_host)}-char host: {bool(PAT.match(long_host))}; "
      f"SPEC-01 Step 9b.2 says '<= 253 chars': {'<= 253' in read_text('spec/SPEC-01-wire-and-crypto.md')}")
write_json(os.path.join(LOGDIR, "check_public_host_vectors.json"),
           {"found": found, "bad_pos": bad_pos, "by_reason": by_reason})
