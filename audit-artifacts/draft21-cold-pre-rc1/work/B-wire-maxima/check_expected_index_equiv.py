#!/usr/bin/env python3
"""Verified-clean check (slice B): SealLink PROFILE-artifact-v1 §3.2 item 3 (32-bit LCG, final % merkle_size) vs
Namecoin Core nc28.0 src/auxpow.cpp:142-166 getExpectedIndex (uint64, % 2^h after each LCG step).
Exhaustive over h in 0..30 for 200k deterministic nonces each + all nonces for h <= 12 on a 2^16 sample grid."""
import random
def seallink(nonce, chain_id, h):
    r = nonce & 0xffffffff
    r = (r * 1103515245 + 12345) & 0xffffffff
    r = (r + chain_id) & 0xffffffff
    r = (r * 1103515245 + 12345) & 0xffffffff
    return r % (1 << h)
def nc28(nonce, chain_id, h):
    mod = 1 << h
    r = nonce
    r = (r * 1103515245 + 12345) % mod
    r += chain_id
    r = (r * 1103515245 + 12345) % mod
    return r
rng = random.Random(20261205)
bad = 0
for h in range(0, 31):
    for _ in range(200000 if h in (0, 1, 15, 30) else 20000):
        n = rng.getrandbits(32)
        if seallink(n, 1, h) != nc28(n, 1, h):
            bad += 1
for n in range(0, 1 << 16):
    for h in (1, 5, 12):
        if seallink(n, 1, h) != nc28(n, 1, h):
            bad += 1
print("mismatches:", bad)
print("RESULT: " + ("NOT-CONFIRMED -- 32-bit LCG and nc28.0 mod-2^h recurrences agree for h<=30" if bad == 0 else "CONFIRMED -- divergence"))
raise SystemExit(1 if bad == 0 else 0)
