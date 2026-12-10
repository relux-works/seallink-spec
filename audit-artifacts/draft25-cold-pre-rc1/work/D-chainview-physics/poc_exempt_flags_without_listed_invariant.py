#!/usr/bin/env python3
"""D-04: allow_malformed_chain is set on fixtures whose defect violates none of the RUNNERS.md:138 ChainView invariants.
RUNNERS.md:138: "allow_malformed_chain: true is reserved strictly for explicit negative defense-in-depth fixtures whose
tested defect intentionally violates one of these ChainView invariants" (zero competing confirmed spends, valid
spent_by_txid, zero vout name+OP_RETURN collisions, parent confirmed_height <= spender, NAME_NEW==FIRSTUPDATE trailing SPK,
zero bare opreturn_hex on positives, seal MTP <= assent issued_at, active blocks/mapping/parity, tip-matched bracket; plus
the ascending-lineage-order carve-out). Clean-room checker (check_chainview_physics.py, invariants I1..I9 = that list,
I10..I15 other stated MUSTs, S* = unlisted realism checks). An exempt fixture also drops out of every lint check
(tools/speclint.py skips all physical-coherence checks when the flag is set), so each unnecessary flag removes coverage.
Usage: <py> -P -s <this> [CHECKOUT]"""
import os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
import d_load as L
import check_chainview_physics as K
root = C.root_from_argv()
snaps, meta = L.load_all(root, set(L.SHARDS) | {"refusal-coverage-matrix.json"})
ex = [s for s in snaps if s.exempt]
listed = {"I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9"}
by_case = collections.OrderedDict()
for s in ex:
    c = K.check_snapshot(s)
    e = by_case.setdefault((s.file, s.case_id), {"line": s.line, "verdicts": set(), "stated": set(), "supp": set()})
    e["verdicts"].add(s.verdict)
    e["stated"].update(i for i, k, d in c.v)
    e["supp"].update("%s:%s" % (i, k) for i, k, d in c.sv)
none, nothing = [], []
for (fn, cid), e in by_case.items():
    if not (e["stated"] & listed):
        none.append((fn, cid, e))
        if not e["stated"] and not e["supp"]:
            nothing.append(cid)
print("exempt fixtures: %d (verdicts %s); positive/UNCERTAIN exempt: %d" % (
    len(by_case), sorted(set().union(*[e["verdicts"] for e in by_case.values()])),
    sum(1 for e in by_case.values() if e["verdicts"] - {"REFUSE"})))
for fn, cid, e in none:
    print("  %s:%s %-62s stated=%s unlisted=%s" % (C.SHORT.get(fn, fn[:8]), e["line"], cid, sorted(e["stated"]) or "-", sorted(e["supp"]) or "NONE"))
new = [x for x in none if x[1].startswith("d25")]
print("violating none of the 9 listed invariants: %d (draft.25-new: %d); violating no check at all: %d %s" % (len(none), len(new), len(nothing), nothing))
C.result(len(none) > 0, "%d of %d exempt fixtures violate none of the RUNNERS.md:138 invariants (%d new in draft.25; %d violate no checked property at all)" % (len(none), len(by_case), len(new), len(nothing)))
