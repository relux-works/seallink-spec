#!/usr/bin/env python3
"""PoC (slice A): multi-step rows that reuse one block hash at different heights in different step snapshots
(physically impossible; RUNNERS §2.3 invariants are "within each snapshot" so nothing checks it).

For every such row reported by check_coherence_d27.py (XSNAP), rename the re-used hash inside each later step
chain to a fresh hash (sha256("xsnap:"+hash+":"+height)) -- i.e. model the later snapshot as a different block --
and re-run the row.  RESULT: CONFIRMED if any row's outcome changes (its pinned verdict depends on a block hash
moving height), REFUTED otherwise.  Set SEALLINK_VECTORS to a pristine vectors/ copy when the worktree is in use.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _poc_common as pc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAT = re.compile(r"^cases\[(\d+)\]\.inputs\.(steps|pre_restart_steps|post_restart_steps)\[(\d+)\]\.chain\.blocks\.([0-9a-f]{64})$")


def main() -> int:
    data = json.load(open(os.path.join(HERE, "out", "coherence_d27.json")))
    todo: dict[tuple, list] = {}
    for v in data["violations"]:
        if v["inv"] != "XSNAP":
            continue
        m = PAT.match(v["path"])
        if m:
            todo.setdefault((v["suite"], int(m.group(1)) + 7), []).append((m.group(2), int(m.group(3)), m.group(4)))
    changed = []
    for (short, line), edits in sorted(todo.items()):
        case = pc.case_at(short, line)
        base = pc.run(case)
        var = copy.deepcopy(case)
        for sk, si, bh in edits:
            st = var["inputs"][sk][si]
            h = st["chain"]["blocks"][bh]
            new = hashlib.sha256(f"xsnap:{bh}:{h}".encode()).hexdigest()
            st["chain"] = json.loads(json.dumps(st["chain"]).replace(bh, new))
        alt = pc.run(var)
        flag = "CHANGED" if alt != base else "same"
        print(f"{short}:{line:<5d} {case['id'][:64]:64s} pinned={pc.expected(case)} base={base} renamed={alt} [{flag}] ({len(edits)} step-hash renames)")
        if alt != base:
            changed.append((short, line, case["id"], alt))
    print(f"\nrows with cross-snapshot hash->height shifts: {len(todo)}; outcome changes after renaming: {len(changed)}")
    for c in changed:
        print("   ", c)
    print("RESULT: CONFIRMED" if changed else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
