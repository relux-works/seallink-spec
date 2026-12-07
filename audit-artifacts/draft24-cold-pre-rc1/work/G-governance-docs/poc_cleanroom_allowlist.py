#!/usr/bin/env python3
"""G-0x PoC: the clean-room reader allowlist is enumerated in 4 normative places; draft.24 (D24-FIX-19) added
`conformance/floor.json` to CONFORMANCE.md:78 only, so the enumerations diverge again (draft.23 L-9 had been FIXED).
Extracts the set of non-41-file extras named at each place. Exit 0 CONFIRMED / 1 / 2."""
import re, sys, subprocess
def L(p): return open(p, encoding="utf-8").read().split("\n")
def extras(text):
    ex = set()
    if re.search(r"`vectors/\*\.json`|all 9 `vectors/\*\.json` files", text): ex.add("vectors/*.json")
    if "conformance/traces-regtest/SHA256SUMS" in text: ex.add("conformance/traces-regtest/SHA256SUMS")
    if "conformance/floor.json" in text: ex.add("conformance/floor.json")
    return ex
try:
    C, O, R = L("CONFORMANCE.md"), L("OPEN-QUESTIONS.md"), L("vectors/RUNNERS.md")
    sites = {"CONFORMANCE.md:64 (dual-impl gate)": C[63], "CONFORMANCE.md:78 (§4.1 reader allowlist)": C[77],
             "OPEN-QUESTIONS.md:21 (rc1 gate)": O[20], "vectors/RUNNERS.md:8 (runner contract)": R[7]}
    res = {k: sorted(extras(v)) for k, v in sites.items()}
    for k, v in res.items(): print(f"{k}: {v}")
    old78 = subprocess.run(["git", "show", "945e99c:CONFORMANCE.md"], capture_output=True, text=True).stdout.split("\n")[77]
    print(f"draft.23 CONFORMANCE.md:78 extras: {sorted(extras(old78))}")
    for k in sites:
        if "the 41-file" not in sites[k] and "41-file" not in sites[k] and "all 41 files" not in sites[k]:
            print(f"   note: {k} does not say '41-file'")
    distinct = {tuple(v) for v in res.values()}
    if len(distinct) > 1:
        only = [k for k, v in res.items() if "conformance/floor.json" in v]
        print(f"RESULT: CONFIRMED {len(distinct)} different clean-room allowlist enumerations; `conformance/floor.json` appears only at {only}")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED all enumerations agree"); sys.exit(1)
except Exception as e:
    print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
