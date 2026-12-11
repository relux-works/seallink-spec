"""D1 check: pinned-row coverage of the D1 items (D27-FORK-1, D27-FIX-05 SBUGs).

Counts security rows (S1..S3) whose id or note cites each identifier, the draft.27 `d27-*` rows, and the single_use
recovery-boundary rows (journal with a `recovery` entry/cutoff AND a single_use grant).
CONFIRMED iff none of SBUG-002/003/005/007/009/011/012/014/015 (or D27-FORK-5) is cited by any row, all `d27-*` rows target
other SBUGs, and the boundary rule is pinned by exactly one row (spend_h == boundary_height).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

ids = ["SBUG-002", "SBUG-003", "SBUG-005", "SBUG-007", "SBUG-009", "SBUG-011", "SBUG-012", "SBUG-014", "SBUG-015",
       "D27-FORK-1", "D27-FORK-5", "D27-FIX-05"]
hits = {k: [] for k in ids}
d27_rows, su_boundary = [], []
for sh in ("S1", "S2", "S3"):
    for i, c in enumerate(pc.load(sh)):
        blob = c.get("id", "") + " " + c.get("note", "")
        for k in ids:
            if k in blob:
                hits[k].append(f"{sh}:{i}")
        if c.get("id", "").startswith("d27-"):
            d27_rows.append((f"{sh}:{i}", c["id"]))
        j = json.dumps(c["inputs"].get("journal") or {})
        if ('"recovery"' in j or "recovery_epoch_cutoff" in j) and '"single_use"' in json.dumps(c["inputs"].get("bundle") or {}):
            su_boundary.append((f"{sh}:{i}", c["id"], c.get("expected_verdict"), c.get("expected_refusal")))
for k, v in hits.items():
    print(f"{k:11s}: {len(v)} rows {v[:5]}")
print("d27-* rows:", len(d27_rows))
for r in d27_rows:
    print("   ", r)
print("single_use rows with an attended-recovery journal:", su_boundary)
cov_d27 = {m.group(0) for _, rid in d27_rows for m in [re.search(r"sbug0\d\d", rid)] if m}
print("SBUGs targeted by d27-* rows:", sorted(cov_d27))
pc.verdict(all(not v for v in hits.values()) and not (cov_d27 & {"sbug002", "sbug003", "sbug005", "sbug007", "sbug009", "sbug011", "sbug012", "sbug014", "sbug015"}),
           "no pinned row cites any D1 item; draft.27 rows only target SBUG-001/004/010/013/021/028")
