#!/usr/bin/env python3
"""
Port of draft.19 identity/poc_locator_host_classification_not_registry_ssot.py (M-31, identity part) to draft.20.
The draft.19 PoC crashes on draft.20 because the registry now also lists DNS names (`localhost`) next to CIDRs.
Independent integer-arithmetic evaluation of the registry's block_* CIDR tables (+ DNS name/suffix lists) is compared
with the reference `seallink_ref.is_public_locator_host` on boundary +/-1 addresses of every CIDR and 45k random
IPv4/IPv6 addresses. CONFIRMED = the reference still decides some host differently from the registry (SSOT).
"""
import argparse
import ipaddress
import json
import os
import random
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402

reg = json.load(open(os.path.join(REPO, "registry/locator-schemes.json")))["ssrf_protection_rules"]
v4, v6 = [], []
for k, vals in reg.items():
    if not k.startswith("block_") or k in ("block_nonpublic_dns_names", "block_nonpublic_dns_suffixes"):
        continue
    for cidr in vals:
        a, p = cidr.split("/")
        p = int(p)
        if ":" in a:
            v6.append((int(ipaddress.IPv6Address(a)) >> (128 - p) if p else 0, p))
        else:
            v4.append((int(ipaddress.IPv4Address(a)) >> (32 - p) if p else 0, p))
blocked4 = lambda n: any((n >> (32 - p) if p else 0) == pre for pre, p in v4)  # noqa: E731
blocked6 = lambda n: any((n >> (128 - p) if p else 0) == pre for pre, p in v6)  # noqa: E731
random.seed(31)
c4, c6 = set(), set()
for pre, p in v4:
    lo = pre << (32 - p)
    hi = lo + (1 << (32 - p)) - 1
    c4.update(x for x in (lo - 1, lo, lo + 1, hi - 1, hi, hi + 1) if 0 <= x < 2 ** 32)
for pre, p in v6:
    lo = pre << (128 - p)
    hi = lo + (1 << (128 - p)) - 1
    c6.update(x for x in (lo - 1, lo, lo + 1, hi - 1, hi, hi + 1) if 0 <= x < 2 ** 128)
c4.update(random.getrandbits(32) for _ in range(20000))
c6.update(random.getrandbits(128) for _ in range(20000))
c6.update((0x2001 << 112) | random.getrandbits(112) for _ in range(5000))
diff = []
for x in c4:
    h = str(ipaddress.IPv4Address(x))
    if sl.is_public_locator_host(h) != (not blocked4(x)):
        diff.append(h)
for x in c6:
    h = "[" + str(ipaddress.IPv6Address(x)) + "]"
    if sl.is_public_locator_host(h) != (not blocked6(x)):
        diff.append(h)
names = reg["block_nonpublic_dns_names"] + ["x" + s for s in reg["block_nonpublic_dns_suffixes"]]
dn = [n for n in names if sl.is_public_locator_host(n)]
rt = sum(1 for x in list(c4)[:20000] if ipaddress.IPv4Address(x).is_global != (not blocked4(x)))
print(f"  registry CIDRs: {len(v4)} IPv4 + {len(v6)} IPv6; addresses tested {len(c4) + len(c6)}; reference != registry: {len(diff)} {diff[:5]}")
print(f"  registry DNS names/suffixes accepted as public by the reference: {dn}")
print(f"  (control) IPv4 addresses where Python ipaddress.is_global disagrees with the registry: {rt} -> the reference follows the registry")
if diff or dn:
    print("CONFIRMED: the reference classifies locator hosts differently from the registry SSOT")
    sys.exit(0)
print("NOT REPRODUCED: the reference's locator host classification equals the registry CIDR + DNS tables on every tested address")
sys.exit(1)
