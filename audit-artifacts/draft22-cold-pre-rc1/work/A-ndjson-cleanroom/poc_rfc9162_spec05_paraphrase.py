#!/usr/bin/env python3
"""PoC A-01: SPEC-05 §6 'Verbatim RFC 9162 §2.1.4.2 consistency-proof edge semantics' (new in draft.22, D22-FIX-08)
inverts the RFC 9162 initialisation of (fr, sr).  Read literally it rejects every honest non-trivial proof in the corpus.

SPEC-05:195 '(v) 0 < m < n executes exact RFC 9162 §2.1.4.2 decomposition (fn = m - 1, sn = n - 1, shifting right
while fn & 1, initializing fr = sr = proof[0] if m is a power of two else first_root, folding remaining proof[i] ...'
RFC 9162 §2.1.4.2 step 2/5: 'If first is an exact power of 2, then prepend first_hash to the consistency_path array'
... 'Set both fr and sr to the first value in the consistency_path array'  => pow2: fr=sr=first_root (then fold ALL
proof[i]); non-pow2: fr=sr=proof[0] (fold proof[1:]).  SPEC-05 swaps the two cases.

Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import hashlib
import json
import sys

ANCHOR_FILE = "spec/SPEC-05-contracts-and-credentials.md"
NEEDLE = "initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`, folding remaining `proof[i]`"


def htag(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def node(left, right):  # SPEC-05:195 M(L, R) = H_tag("seallink-log-ckpt-node/1", L || R)
    return htag("seallink-log-ckpt-node/1", left + right)


def verify(m, n, first_root, second_root, proof, mode):
    # SPEC-05:195 edge rules (i)-(iv), identical in every mode
    if m == 0 or m > n or len(proof) > 64:
        return False
    if m == n:
        return proof == [] and first_root == second_root
    if not proof:
        return False
    pow2 = (m & (m - 1)) == 0
    if mode == "rfc9162":
        path = ([first_root] if pow2 else []) + list(proof)
        fr = sr = path[0]
        rest = path[1:]
    elif mode == "spec05_literal_A":          # 'remaining' = proof[1:] in both branches
        fr = sr = proof[0] if pow2 else first_root
        rest = list(proof[1:])
    elif mode == "spec05_literal_B":          # 'remaining' = whatever was not consumed by the initialiser
        if pow2:
            fr = sr = proof[0]
            rest = list(proof[1:])
        else:
            fr = sr = first_root
            rest = list(proof)
    elif mode == "spec05_charitable_C":       # most charitable: pow2 'proof' = RFC path with first_root prepended
        if pow2:
            fr = sr = first_root
            rest = list(proof)
        else:
            fr = sr = first_root
            rest = list(proof)
    else:
        raise ValueError(mode)
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    for c in rest:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = node(c, fr)
            sr = node(c, sr)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


def main():
    lines = open(ANCHOR_FILE, encoding="utf-8").read().splitlines()
    hit = [i + 1 for i, l in enumerate(lines) if NEEDLE in l]
    if not hit:
        print("RESULT: NOT-CONFIRMED paraphrase text not found in %s" % ANCHOR_FILE)
        return 1
    print("anchor: %s:%d contains %r" % (ANCHOR_FILE, hit[0], NEEDLE))
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    vecs = [(it["id"], it["first"], it["second"], it["first_root"], it["second_root"], it["hashes"], it["expected_valid"])
            for it in w["rfc9162_consistency_proofs"]]
    t = w["artifact_and_log_primitives"]["rfc9162_checkpoints_tree"]
    c = t["consistency_3_in_5"]
    vecs.append(("artifact_and_log_primitives.rfc9162_checkpoints_tree.consistency_3_in_5", c["first"], c["second"],
                 t["mth_3"], t["mth_5"], c["hashes"], True))
    summary = {}
    for mode in ("rfc9162", "spec05_literal_A", "spec05_literal_B", "spec05_charitable_C"):
        mism = []
        for vid, m, n, fr, sr, hs, exp in vecs:
            got = verify(m, n, bytes.fromhex(fr), bytes.fromhex(sr), [bytes.fromhex(h) for h in hs], mode)
            if got != exp:
                mism.append("%s(m=%d,n=%d) expected %s got %s" % (vid, m, n, exp, got))
        summary[mode] = mism
        print("%-17s %2d/%d vectors reproduced; mismatches: %s" % (mode, len(vecs) - len(mism), len(vecs), mism or "none"))
    print("NDJSON impact: rows 'rfc9162_consistency_proofs#<positive id>' are PASS in the canonical file; an implementation "
          "following SPEC-05:%d literally rejects them (ok=false), and the same verifier also guards head/reorg consistency "
          "proofs in 18 security cases (7 ADMIT)." % hit[0])
    if not summary["rfc9162"] and summary["spec05_literal_A"] and summary["spec05_literal_B"] and summary["spec05_charitable_C"]:
        print("RESULT: CONFIRMED SPEC-05:%d RFC 9162 paraphrase inverts fr/sr initialisation: RFC 9162 reproduces %d/%d "
              "vectors, the SPEC text fails %d/%d (literal A), %d/%d (literal B), %d/%d (charitable C) honest proofs" % (
                  hit[0], len(vecs), len(vecs), len(summary["spec05_literal_A"]), len(vecs), len(summary["spec05_literal_B"]), len(vecs),
                  len(summary["spec05_charitable_C"]), len(vecs)))
        return 0
    print("RESULT: NOT-CONFIRMED literal SPEC text reproduces the vectors")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
