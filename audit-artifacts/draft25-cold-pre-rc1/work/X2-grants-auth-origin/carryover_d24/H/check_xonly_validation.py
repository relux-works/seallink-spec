#!/usr/bin/env python3
"""Verified-clean: reference BIP-340 x-only key validation vs an independent on-curve test (x >= p, x = 0, non-residue x, case, length)."""
import sys
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/tools")
import seallink_ref as sl
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
def on_curve(x):
    if not (0 <= x < P):
        return False
    y2 = (pow(x, 3, P) + 7) % P
    return y2 == 0 or pow(y2, (P - 1) // 2, P) == 1
cands = {"x=0": 0, "x=1": 1, "x=2": 2, "x=3": 3, "x=p-1": P - 1, "x=p": P, "x=2^256-1": 2**256 - 1,
         "G.x": 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798}
bad = 0
for k, x in cands.items():
    want, got = on_curve(x), sl.is_valid_xonly_pubkey(format(x, "064x"))
    bad += got != want
    print(f"{k:10s} independent_on_curve={want} reference={got}")
G = "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
extra = (sl.is_valid_xonly_pubkey(G) is False) and (sl.is_valid_xonly_pubkey(G.lower()[:63]) is False)
print("uppercase / 63-hex rejected:", extra)
print("CLEAN" if bad == 0 and extra else "DIFF")
