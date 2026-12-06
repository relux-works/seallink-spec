#!/usr/bin/env python3
"""PoC A-04: RUNNERS §5.1 still documents an `artifact_and_log_primitives.rfc9162_consistency_proofs[]` row pattern
(draft.22 dropped the draft.21 'when present' qualifier and changed its code) although the vector has no such member;
the 15 RFC 9162 vectors live at top level (documented separately at RUNNERS §5.1 with a different id prefix).
Two id patterns are therefore documented for one data set; the canonical file uses only the top-level one.
(Also reported: the vector member artifact_and_log_primitives.rules has no bullet and no explicit skip rule.)

Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import gzip
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    L = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    top = [(i + 1, l.strip()) for i, l in enumerate(L) if l.startswith("- `rfc9162_consistency_proofs[]`")]
    nested = [(i + 1, l.strip()) for i, l in enumerate(L) if l.startswith("  - `rfc9162_consistency_proofs[]`")]
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    alp = w["artifact_and_log_primitives"]
    rows = [json.loads(l) for l in gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read().decode().splitlines()]
    n_top = sum(1 for r in rows if r["id"].startswith("rfc9162_consistency_proofs#"))
    n_alp = sum(1 for r in rows if r["id"].startswith("artifact_and_log_primitives.rfc9162_consistency_proofs#"))
    d21 = subprocess.run(["git", "show", "v1.0.0-draft.21:vectors/RUNNERS.md"], capture_output=True, text=True).stdout
    d21_nested = [l.strip() for l in d21.splitlines() if l.startswith("  - `rfc9162_consistency_proofs[]`")]
    print("RUNNERS.md:%d %s" % top[0] if top else "no top-level bullet")
    print("RUNNERS.md:%d %s" % nested[0] if nested else "no nested bullet")
    print("draft.21 nested bullet: %s" % (d21_nested or "none"))
    print("vector: top-level rfc9162_consistency_proofs items=%d; artifact_and_log_primitives has rfc9162_consistency_proofs: %s" % (
        len(w.get("rfc9162_consistency_proofs", [])), "rfc9162_consistency_proofs" in alp))
    print("canonical rows: rfc9162_consistency_proofs#*=%d, artifact_and_log_primitives.rfc9162_consistency_proofs#*=%d" % (n_top, n_alp))
    rules_bullet = any(l.startswith("  - `rules") for l in L)
    print("artifact_and_log_primitives members without a §5.1 bullet: %s (bullet for 'rules': %s; explicit skip rule: %s)" % (
        sorted(k for k in alp if not any(l.startswith("  - `%s" % k) for l in L)), rules_bullet,
        any("`rules`" in l and "skip" in l for l in L)))
    if nested and top and "rfc9162_consistency_proofs" not in alp and n_alp == 0 and n_top > 0 and "when present" not in nested[0][1]:
        print("RESULT: CONFIRMED RUNNERS.md:%d documents a row pattern for a member absent from the vector (no 'when present'), "
              "duplicating the top-level pattern at RUNNERS.md:%d under a different id prefix" % (nested[0][0], top[0][0]))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
