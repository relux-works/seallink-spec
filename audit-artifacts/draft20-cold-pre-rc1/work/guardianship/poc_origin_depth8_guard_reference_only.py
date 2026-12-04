#!/usr/bin/env python3
"""GUARD-04 PoC: the recursion bound for nested origin-certified actors (D20-FIX-07) is normatively stated only as
"cycle/depth guard `<= 8` via `_visited_oids`" (a Python identifier of the reference) inside the incoming-guardian
assent bullet of SPEC-04 §3.4; prose never says which edges count (issuer / authority / guardian / guardian's
issuer ...), whether the root origin counts, nor which refusal code applies.  Two published vectors pin it:
`d20-a-fix07-depth8-origin-admit` (ADMIT_AUTONOMOUS) and `d20-a-fix07-depth9-origin-refuse` (ORIGIN_UNVERIFIED).

The PoC (1) greps the corpus for every statement of the bound, (2) runs both vectors on the reference, and
(3) runs them on an in-memory variant that reads "depth <= 8" as "at most 8 nested hops below the root"
(`len(_visited_oids) > 8`) - a reading the prose permits - and shows the depth-9 vector flips to ADMIT.
Offline, read-only (variant is compiled in memory from the repo source; nothing is written).
"""
import argparse
import glob
import json
import os
import re
import sys
import types

sys.dont_write_bytecode = True


def find_repo(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("NOT REPRODUCED: could not locate repo root")
        d = nd


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
REPO = os.path.abspath(ap.parse_args().repo or find_repo(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

# (1) every normative statement of the bound
hits = []
for f in sorted(glob.glob(os.path.join(REPO, "spec", "*.md")) + glob.glob(os.path.join(REPO, "profiles", "*.md"))
                + [os.path.join(REPO, "CONFORMANCE.md"), os.path.join(REPO, "vectors", "RUNNERS.md")]):
    for i, line in enumerate(open(f, encoding="utf-8"), 1):
        for m in re.finditer(r".{0,80}(_visited_oids|depth guard|depth-8|depth 8).{0,60}", line):
            hits.append(f"{os.path.relpath(f, REPO)}:{i}: ...{m.group(0)}")
print("normative statements of the nested-origin recursion bound:")
for h in hits:
    print("  " + h)

cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]
         if c["id"] in ("d20-a-fix07-depth8-origin-admit", "d20-a-fix07-depth9-origin-refuse")}
src_path = os.path.join(REPO, "tools", "seallink_verifier.py")
src = open(src_path, encoding="utf-8").read()
GUARD = "if origin_id in _visited_oids or len(_visited_oids) >= 8:"
assert src.count(GUARD) == 1, "guard line moved"
line_no = src[: src.index(GUARD)].count("\n") + 1
print(f"reference guard: tools/seallink_verifier.py:{line_no}: {GUARD}")


def run_all(module):
    old = bss.sv
    bss.sv = module
    try:
        return {cid: bss.execute_security_case(c) for cid, c in cases.items()}
    finally:
        bss.sv = old


ref = run_all(sv)
variant = types.ModuleType("seallink_verifier_hops_reading")
variant.__file__ = src_path
sys.modules[variant.__name__] = variant
exec(compile(src.replace(GUARD, "if origin_id in _visited_oids or len(_visited_oids) > 8:"), src_path, "exec"), variant.__dict__)
var = run_all(variant)
for cid, c in cases.items():
    print(f"  {cid:<36} expected=({c['expected_verdict']}, {c['expected_refusal']})  reference={ref[cid]}  'hops<=8' reading={var[cid]}")

only_ident = hits and all("_visited_oids" in h for h in hits if "spec/" in h)
ok_ref = all(ref[cid] == (c["expected_verdict"], c["expected_refusal"]) for cid, c in cases.items())
flips = var["d20-a-fix07-depth9-origin-refuse"][0].startswith("ADMIT")
if only_ident and ok_ref and flips:
    print("CONFIRMED: the nested-origin depth bound is defined only by the reference identifier `_visited_oids` "
          "(no edge set, counting rule or refusal code in prose); an equally valid 'depth <= 8 hops' reading flips the "
          "published depth-9 vector from REFUSE ORIGIN_UNVERIFIED to ADMIT.")
    sys.exit(0)
print(f"NOT REPRODUCED: only_ident={only_ident} ref_ok={ok_ref} flips={flips}")
sys.exit(1)
