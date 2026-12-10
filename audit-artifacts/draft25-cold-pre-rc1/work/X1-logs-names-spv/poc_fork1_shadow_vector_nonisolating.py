#!/usr/bin/env python3
"""X1 PoC: the FORK #1 shadow-forgery vector S2:1001 (d25-fix04-fork1-pre-tea-shadow-0x14-forgery-refuse, note: "MUST fail
recomputed log_id -> CHAIN_FRAME_INVALID") is non-isolating: with D25-FIX-04's log_id recomputation neutralized
(x1mut f04_no_log_id_recompute_pre_tea) it still refuses CHAIN_FRAME_INVALID, from an earlier/other check.  The only
portable row that kills the neutralization is the D25-FIX-16 mutation-pack row S2:1067 (wrong pred_dr).
Prints the verifier source line of the refusal under both the tagged reference and the mutant.
Usage: python -P -s poc_fork1_shadow_vector_nonisolating.py [checkout] [--mutant]
"""
from __future__ import annotations

import os
import subprocess
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
args = [a for a in sys.argv[1:] if not a.startswith("--")]
REPO = args[0] if args else "/home/agent/seallink-spec-d25-cold-1fd89b-x1"
MUT = "--mutant" in sys.argv
import x1lib as X  # noqa: E402
import x1mut  # noqa: E402

X.init(REPO, x1mut.MUTANTS["f04_no_log_id_recompute_pre_tea"]["patches"] if MUT else None)
CIDS = ["d25-fix04-fork1-pre-tea-shadow-0x14-forgery-refuse", "d25m-f-pretea-wrong-pred-dr-refuse"]


def first_refuse_site(case):
    sites = []
    orig = X.sv.VerifierResult.__init__

    def rec(self, verdict, refusal_code=None, *a, **kw):  # noqa: ANN001
        if verdict == "REFUSE":
            fr = [f for f in traceback.extract_stack()[:-1] if f.filename.endswith("seallink_verifier.py")]
            if fr:
                sites.append((refusal_code, fr[-1].lineno, fr[-1].name, fr[-1].line))
        orig(self, verdict, refusal_code, *a, **kw)

    X.sv.VerifierResult.__init__ = rec
    try:
        res = X.run(case)
    finally:
        X.sv.VerifierResult.__init__ = orig
    return res, sites[:3]


def main() -> int:
    out = {}
    for cid in CIDS:
        c = X.get(cid)
        res, sites = first_refuse_site(c)
        out[cid] = res
        print(f"[{'MUTANT' if MUT else 'tagged'}] {X.anchor(c)} {cid} -> {res}; innermost REFUSE sites: {[(s[0], s[1], s[2]) for s in sites]}")
    if MUT:
        return 0
    sub = subprocess.run([sys.executable, "-P", "-s", os.path.abspath(__file__), REPO, "--mutant"], capture_output=True, text=True, timeout=600)
    print(sub.stdout.strip())
    shadow_still_refuses = "d25-fix04-fork1-pre-tea-shadow-0x14-forgery-refuse -> ('REFUSE', 'CHAIN_FRAME_INVALID')" in sub.stdout
    wrong_dr_flips = "d25m-f-pretea-wrong-pred-dr-refuse -> ('ADMIT', None)" in sub.stdout
    if shadow_still_refuses and wrong_dr_flips:
        print("RESULT: CONFIRMED S2:1001 refuses even with log_id recomputation removed (non-isolating); only S2:1067 pins the FORK #1 fix")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
