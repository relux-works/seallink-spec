#!/usr/bin/env python3
"""
[draft.23 lead re-implementation: the literal branch now implements the draft.23 SPEC-05:195 (v) wording; RESULT NOT-CONFIRMED = text matches RFC 9162 and all vectors]
Lead PoC (corroborates audit/draft22-cleanroom-go REPORT §2 and audit/draft22-cleanroom-rust REPORT §1):
spec/SPEC-05-contracts-and-credentials.md:195 clause (v) says "initializing `fr = sr = proof[0]` if `m` is a power of two
else `first_root`". RFC 9162 §2.1.4.2 (which the same clause claims to reproduce "exactly") does the opposite: if `first`
is an exact power of 2, PREPEND first_hash to the path (so fr = sr = first_root); otherwise fr = sr = path[0].
This PoC implements both readings with the SPEC-05 edge rules (i)-(iv) and H_tag = BIP-340 tagged SHA-256
(SPEC-01:47) and runs all 15 `rfc9162_consistency_proofs[]` vectors from vectors/wire-jcs-and-hashes.json.
RESULT CONFIRMED = the literal SPEC-05 text disagrees with >= 1 published vector while RFC 9162 matches all.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
TAG = b"seallink-log-ckpt-node/1"
TH = hashlib.sha256(TAG).digest()


def node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(TH + TH + left + right).digest()


def verify(m: int, n: int, first_root: bytes, second_root: bytes, proof: list, literal_spec05: bool) -> bool:
    if m == 0:                      # (i)
        return False
    if m > n:                       # (ii)
        return False
    if m == n:                      # (iii)
        return proof == [] and first_root == second_root
    if len(proof) > 64 or not proof:  # (iv) + RFC step 1
        return False
    pow2 = (m & (m - 1)) == 0
    path = list(proof)
    if literal_spec05:
        # draft.23 SPEC-05:195 (v) verbatim: "initialize fr = sr = first_root and fold proof[0..] when m is a power of two,
        # else require len(proof) >= 1, initialize fr = sr = proof[0], and fold proof[1..]"
        if pow2:
            fr = sr = first_root
            rest = path
        else:
            if len(path) < 1:
                return False
            fr = sr = path[0]
            rest = path[1:]
    else:
        # RFC 9162 §2.1.4.2: if first is a power of 2, prepend first_hash; fr = sr = path[0]
        if pow2:
            path = [first_root] + path
        fr = sr = path[0]
        rest = path[1:]
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    for c in rest:
        if sn == 0:
            return False            # trailing unconsumed hash (iv)
        if (fn & 1) or fn == sn:
            fr = node(c, fr)
            sr = node(c, sr)
            if not (fn & 1):
                while True:
                    fn >>= 1
                    sn >>= 1
                    if (fn & 1) or fn == 0:
                        break
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


vec = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text(encoding="utf-8"))["rfc9162_consistency_proofs"]
mism = {"rfc9162": [], "spec05_literal": []}
for v in vec:
    fr_b = bytes.fromhex(v["first_root"]) if v.get("first_root") else b""
    sr_b = bytes.fromhex(v["second_root"]) if v.get("second_root") else b""
    proof = [bytes.fromhex(h) for h in v["hashes"]]
    for name, lit in (("rfc9162", False), ("spec05_literal", True)):
        got = verify(v["first"], v["second"], fr_b, sr_b, proof, lit)
        if got != v["expected_valid"]:
            mism[name].append((v["id"], v["expected_valid"], got))
    print(f"{v['id']:40s} m={v['first']} n={v['second']} pow2(m)={v['first'] > 0 and (v['first'] & (v['first'] - 1)) == 0} expected={v['expected_valid']}")
print(f"RFC 9162 reading: {len(vec) - len(mism['rfc9162'])}/{len(vec)} match; mismatches={mism['rfc9162']}")
print(f"SPEC-05:195 literal reading: {len(vec) - len(mism['spec05_literal'])}/{len(vec)} match; mismatches={mism['spec05_literal']}")
conf = not mism["rfc9162"] and bool(mism["spec05_literal"])
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} draft.23 SPEC-05:195 (v) initializer disagrees with the published vectors "
      f"({len(mism['spec05_literal'])} vector(s) flip under the literal text)")
sys.exit(0 if conf else 1)
