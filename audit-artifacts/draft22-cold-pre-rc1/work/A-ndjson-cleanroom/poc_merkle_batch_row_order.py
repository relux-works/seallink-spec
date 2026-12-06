#!/usr/bin/env python3
"""PoC A-05: RUNNERS §7.2 orders rows inside a direct-suite prefix by 'fixture array order (or sorted member key order
for dict sections like device_signature_algorithms and log_entry_digests)'.  merkle_batch_0x02 is a dict section whose
three row kinds come from members merkle_root (#root), proofs[] (#proof-<i>) and negative_tampered_proof; sorted member
key order gives root, negative_tampered_proof, proof-0..4, whereas the canonical file uses the §5.2 bullet order
root, proof-0..4, negative_tampered_proof.  The within-prefix order of this composite section is not pinned normatively.

Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import gzip
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    L = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    l390 = next(i + 1 for i, l in enumerate(L) if "sorted member key order for dict sections like" in l)
    l299 = next(i + 1 for i, l in enumerate(L) if l.startswith("- `merkle_batch_0x02`"))
    mb = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))["merkle_batch_0x02"]
    member_of = {"root": "merkle_root", "negative_tampered_proof": "negative_tampered_proof"}
    raw = gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read()
    lines = raw.decode().splitlines(keepends=True)
    idx = [i for i, l in enumerate(lines) if json.loads(l)["id"].startswith("merkle_batch_0x02#")]
    block = [lines[i] for i in idx]
    ids = [json.loads(l)["id"].split("#", 1)[1] for l in block]

    def member(rid):
        return "proofs" if rid.startswith("proof-") else member_of[rid]
    # sorted member key order (stable inside proofs[] = array order)
    alt = sorted(block, key=lambda l: member(json.loads(l)["id"].split("#", 1)[1]))
    alt_lines = list(lines)
    for i, l in zip(idx, alt):
        alt_lines[i] = l
    alt_raw = "".join(alt_lines).encode()
    print("RUNNERS.md:%d %s" % (l390, L[l390 - 1].strip()[:260]))
    print("RUNNERS.md:%d %s" % (l299, L[l299 - 1].strip()))
    print("vector merkle_batch_0x02 is a %s with members %s" % (type(mb).__name__, list(mb)))
    print("canonical within-prefix order : %s" % ids)
    print("sorted-member-key order       : %s" % [json.loads(l)["id"].split("#", 1)[1] for l in alt])
    print("sha256 canonical=%s alt=%s" % (hashlib.sha256(raw).hexdigest(), hashlib.sha256(alt_raw).hexdigest()))
    if alt_raw != raw and isinstance(mb, dict):
        print("RESULT: CONFIRMED applying RUNNERS.md:%d 'sorted member key order for dict sections' to dict section merkle_batch_0x02 "
              "reorders 6 rows and changes the NDJSON sha256; only the §5.2 bullet order (RUNNERS.md:%d) matches" % (l390, l299))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
