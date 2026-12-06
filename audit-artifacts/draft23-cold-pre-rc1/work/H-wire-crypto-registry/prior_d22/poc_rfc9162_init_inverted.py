#!/usr/bin/env python3
"""PoC (slice H): SPEC-05 §6 (v) paraphrase of RFC 9162 §2.1.4.2 inverts the power-of-two initialisation.

spec/SPEC-05-contracts-and-credentials.md:195 (D22-FIX-08, "Verbatim RFC 9162 §2.1.4.2 consistency-proof edge
semantics"): "(v) `0 < m < n` executes exact RFC 9162 §2.1.4.2 decomposition (`fn = m - 1`, `sn = n - 1`, shifting
right while `fn & 1`, initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`, folding remaining
`proof[i]` with `M(L, R) = H_tag("seallink-log-ckpt-node/1", L || R)`, requiring `sn == 0`, `fr == first_root`, and
`sr == second_root`)."
RFC 9162 §2.1.4.2 step 2/5: "If first is an exact power of 2, then prepend first_hash to the consistency_path array
... Set both fr and sr to the first value in the consistency_path array" -- i.e. fr = sr = first_root when m IS a
power of two, and fr = sr = proof[0] otherwise: the exact opposite of the SPEC-05 sentence.

The PoC implements both readings (the SPEC-05 rules (i)-(iv) are shared) and runs the 15
vectors/wire-jcs-and-hashes.json rfc9162_consistency_proofs[] cases.
RESULT: CONFIRMED iff the literal SPEC-05 reading disagrees with >= 1 vector while the RFC 9162 reading matches all.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import load_json, h_tag, read_text, result


def node(l, r):
    return h_tag("seallink-log-ckpt-node/1", l + r)


def verify(m, n, proof, r1, r2, literal_spec05):
    if m == 0 or m > n:                       # (i), (ii)
        return False
    if m == n:                                # (iii)
        return proof == [] and r1 == r2
    if len(proof) > 64 or not proof:          # (iv) / RFC step 1
        return False
    pow2 = (m & (m - 1)) == 0
    if literal_spec05:   # "fr = sr = proof[0] if m is a power of two else first_root", fold the remaining proof[i]
        path = list(proof) if pow2 else [r1] + list(proof)
    else:                # RFC 9162: prepend first_hash iff m is a power of two; fr = sr = path[0]
        path = [r1] + list(proof) if pow2 else list(proof)
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node(c, fr), node(c, sr)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == r1 and sr == r2   # trailing hashes make sn hit 0 early -> refused above


text = read_text("spec/SPEC-05-contracts-and-credentials.md")
quote = "initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`"
assert quote in text, "quoted SPEC-05 sentence not found"
line = text[:text.index(quote)].count("\n") + 1
vecs = load_json("vectors/wire-jcs-and-hashes.json")["rfc9162_consistency_proofs"]
bad_lit, bad_rfc = [], []
for x in vecs:
    args = (x["first"], x["second"], [bytes.fromhex(h) for h in x["hashes"]], bytes.fromhex(x["first_root"]),
            bytes.fromhex(x["second_root"]))
    lit, rfc = verify(*args, literal_spec05=True), verify(*args, literal_spec05=False)
    print(f"{x['id']:40s} expected_valid={x['expected_valid']!s:5s} SPEC-05-literal={lit!s:5s} RFC-9162={rfc!s:5s}")
    if lit != x["expected_valid"]:
        bad_lit.append(x["id"])
    if rfc != x["expected_valid"]:
        bad_rfc.append(x["id"])
print(f"spec/SPEC-05-contracts-and-credentials.md:{line} quote: {quote!r}")
result(bool(bad_lit) and not bad_rfc,
       f"SPEC-05 literal reading refuses {len(bad_lit)} positive vector(s) {bad_lit}; RFC 9162 reading matches 15/15")
