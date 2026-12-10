#!/usr/bin/env python3
"""D-09: RUNNERS.md:134 reserves allow_malformed_chain 'strictly for explicit negative defense-in-depth fixtures whose tested
defect intentionally violates one of these ChainView invariants'. Run the independent checker (stated invariants I1-I15 +
supplementary S1-S10) on every exempt fixture and list those whose ChainView violates none of the listed invariants."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa
import d_load as L
import check_chainview_physics as C

def main():
    snaps, meta = L.load_all(os.getcwd(), set(L.SHARDS) | {"refusal-coverage-matrix.json"})  # draft.25 shards
    ex = [s for s in snaps if s.exempt]
    listed = {"I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9"}
    none_listed = []
    for s in ex:
        c = C.check_snapshot(s)
        st = sorted(set(i for i, k, d in c.v)); sp = sorted(set("%s:%s" % (i, k) for i, k, d in c.sv))
        if not (set(st) & listed):
            none_listed.append((s.case_id, s.refusal, st, sp))
    print("exempt snapshots: %d (all REFUSE: %s)" % (len(ex), all(s.verdict == "REFUSE" for s in ex)))
    for x in none_listed: print("   no RUNNERS:134-listed invariant violated:", x)
    finish(any(x[0] == "d23-fix07f-f08-missing-anchor-blocktime-zero-authority-refuse" and not x[2] and not x[3] for x in none_listed),
           "%d of %d exempt fixtures violate none of the 9 listed invariants; d23-fix07f-f08 (missing optional block_time, defined by "
           "SPEC-04 §3.4) violates no invariant at all yet carries allow_malformed_chain" % (len(none_listed), len(ex)))

guard(main)
