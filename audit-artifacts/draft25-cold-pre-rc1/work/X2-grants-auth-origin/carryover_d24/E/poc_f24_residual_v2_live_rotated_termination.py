"""X2 carry-over residual of draft.24 E-09 (F-24): after draft.25, V1 (verdict moderator disjointness) and V3/V3T (ward-guardian
arbiter exclusion) are pinned by d25 vectors, but V2 (SPEC-05 NEW-S4-03: a named party terminating under its LIVE rotated
`link.grant`) is still not pinned: neutralizing it leaves all published verdict/termination cases passing while the R23-3
red-team probe flips ADMIT -> REFUSE. Reuses poc_f24_contract_hardening_unpinned.py --child.
usage: python -P -s -B <this> [REPO]   (cwd = REPO)
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
F24 = os.path.join(HERE, "poc_f24_contract_hardening_unpinned.py")
try:
    res = {}
    for v in ("NONE", "V2"):
        p = subprocess.run([sys.executable, "-P", "-s", "-B", F24, "--child", v], capture_output=True, text=True, timeout=3600)
        line = [ln for ln in p.stdout.splitlines() if ln.startswith("{")]
        if not line:
            print(p.stdout[-2000:], p.stderr[-2000:])
            print("RESULT: NOT-CONFIRMED child failed")
            sys.exit(2)
        res[v] = json.loads(line[-1])
        print(f"{v}: {res[v]['cases']} verdict/termination cases, mismatches={res[v]['mismatches']}, probe={res[v]['probe']}")
    k = "NEW-S4-03 verify_termination after rotation (LIVE K_new)"
    ok = (not res["NONE"]["mismatches"] and not res["V2"]["mismatches"] and "ADMIT" in res["NONE"]["probe"].get(k, "")
          and "REFUSE" in res["V2"]["probe"].get(k, ""))
    print("RESULT: " + ("CONFIRMED V2 live-rotated link.grant termination (NEW-S4-03) neutralized -> 0/%d verdict/termination cases change, "
                        "red-team probe flips ADMIT->REFUSE: still unpinned (liveness rule)" % res["V2"]["cases"] if ok else "NOT-CONFIRMED V2 now pinned"))
    sys.exit(0 if ok else 1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print(f"RESULT: NOT-CONFIRMED error {e!r}")
    sys.exit(2)
