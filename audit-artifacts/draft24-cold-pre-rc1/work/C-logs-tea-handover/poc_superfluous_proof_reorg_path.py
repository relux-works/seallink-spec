#!/usr/bin/env python3
"""C-09 PoC: SPEC-05:195 superfluous-proof rule ("Whenever head_consistency_proof (or reorg_prev_consistency_proof) is
supplied on ANY checkpoint advance ... verifiers MUST validate it against the exact bound sizes ... and refuse
CHAIN_FRAME_INVALID on any mismatch or invalid proof, rather than silently ignoring it!") is not applied on the
reorg path: in `d24-fix11-m13-reorg-prev-checkpoint-admit` (orphaned prev_head, reorg_prev_* supplied) the reference
never looks at the ALSO-supplied head_consistency_proof / head_inclusion_proof, so corrupting either still ADMITs.
Run from repo root: venv python -P -s <this file>"""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

base = L.load_case("d24-fix11-m13-reorg-prev-checkpoint-admit")
out = {"tagged": L.run(base)}
c1 = copy.deepcopy(base)
c1["inputs"]["head_consistency_proof"]["hashes"][0] = L.flip64(c1["inputs"]["head_consistency_proof"]["hashes"][0])
out["corrupt head_consistency_proof hash"] = L.run(c1)
c2 = copy.deepcopy(base)
c2["inputs"]["head_consistency_proof"]["first"] = 2
out["head_consistency_proof wrong first size"] = L.run(c2)
c3 = copy.deepcopy(base)
c3["inputs"]["head_inclusion_proof"]["hashes"][0] = L.flip64(c3["inputs"]["head_inclusion_proof"]["hashes"][0])
out["corrupt head_inclusion_proof hash"] = L.run(c3)
c4 = copy.deepcopy(base)
c4["inputs"]["reorg_prev_consistency_proof"]["hashes"][0] = L.flip64(c4["inputs"]["reorg_prev_consistency_proof"]["hashes"][0])
out["control: corrupt reorg_prev_consistency_proof"] = L.run(c4)
for k, v in out.items():
    print(f"{k:48s} -> {v[0]} {v[1]}")
ok = (out["tagged"] == ("ADMIT", None) and out["corrupt head_consistency_proof hash"] == ("ADMIT", None)
      and out["head_consistency_proof wrong first size"] == ("ADMIT", None)
      and out["control: corrupt reorg_prev_consistency_proof"] == ("REFUSE", "CHAIN_FRAME_INVALID"))
print("RESULT: CONFIRMED  supplied-but-invalid head_consistency_proof is silently ignored on the reorg path (text: refuse CHAIN_FRAME_INVALID)" if ok
      else "RESULT: NOT-CONFIRMED  outcomes differ from the hypothesis")
sys.exit(0 if ok else 1)
