#!/usr/bin/env python3
"""PoC (consistency, proposed MEDIUM): hidden runner default `is_head = true` decides log_checkpoint verdicts.

Claim under test
  vectors/RUNNERS.md:28 "## 2. Explicit Verifier Defaults (Zero Hidden Implicit Behavior)" lists every
  default a clean-room runner must apply. `is_head` is NOT in that table. RUNNERS.md:186 lists `is_head`
  only as an optional input of `log_checkpoint` (no default). schemas/runner-contract.schema.json:4028
  types it as a bare boolean (no default). SPEC-05 §6 (spec/SPEC-05-contracts-and-credentials.md:159)
  makes the head-freshness / stale-head refusal conditional on `is_head = true`.
  The reference harness silently defaults it to True:
    tools/build_security_suite.py:581   is_head=inp.get("is_head", True)
    tools/seallink_verifier.py:7936     is_head: bool = True   (matrix executor relies on this)

What this PoC does (read-only)
  1. Asserts `is_head` has no documented default (RUNNERS.md §2 table, runner-contract schema).
  2. Counts log_checkpoint cases that omit `is_head` (all of them).
  3. Executes every such case through the repo's own executor twice: as published (harness default True)
     and with `is_head: false` (the natural default for an absent boolean in a clean-room runner),
     and lists the cases whose verdict flips.

Fix: add `| Log head-freshness mode | is_head | true |` to RUNNERS.md §2 (and `"default": true` in the
runner-contract property), or set `is_head` explicitly in every log_checkpoint case.
"""
import copy
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))


def main() -> int:
    runners = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    # (1a) RUNNERS.md §2 defaults table: rows between the "## 2." header and "### 2.1"
    start = next(i for i, ln in enumerate(runners) if ln.startswith("## 2. Explicit Verifier Defaults"))
    end = next(i for i, ln in enumerate(runners) if ln.startswith("### 2.1"))
    table_keys = set()
    for ln in runners[start:end]:
        m = re.match(r"^\| [^|]+ \| `([a-z0-9_]+)`", ln)
        if m:
            table_keys.add(m.group(1))
    print(f"RUNNERS.md:{start + 1} '{runners[start]}' -> {len(table_keys)} documented input-key defaults")
    print(f"  is_head documented in §2 defaults table: {'is_head' in table_keys}")
    lc_row = next((i, ln) for i, ln in enumerate(runners) if ln.startswith("| `log_checkpoint` |"))
    print(f"RUNNERS.md:{lc_row[0] + 1} log_checkpoint row mentions `is_head`: {'`is_head`' in lc_row[1]} "
          f"(default stated in row: {'is_head = true' in lc_row[1] or 'is_head` (default' in lc_row[1]})")
    # (1b) schema
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]
    br = next(b for b in rc["SecurityCase"]["allOf"] if b["if"]["properties"]["runner"]["const"] == "log_checkpoint")
    prop = br["then"]["properties"]["inputs"]["properties"]["is_head"]
    print(f"runner-contract SecurityCase/log_checkpoint/inputs/is_head = {prop}")
    # (1c) executor + verifier defaults (evidence)
    for path, pat in (("tools/build_security_suite.py", 'is_head=inp.get("is_head", True)'),
                      ("tools/seallink_verifier.py", "is_head: bool = True")):
        for i, ln in enumerate(open(path, encoding="utf-8"), 1):
            if pat in ln:
                print(f"{path}:{i}: {ln.strip()}")
                break

    # (2)+(3) execute
    import build_security_suite as bss  # noqa: E402  (repo tool, read-only use)
    cases = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    lc = [c for c in cases if c["runner"] == "log_checkpoint"]
    omit = [c for c in lc if "is_head" not in c["inputs"]]
    print(f"log_checkpoint cases: {len(lc)}; omitting is_head: {len(omit)}")
    flips, base_mismatch = [], []
    for c in omit:
        exp = (c["expected_verdict"], c["expected_refusal"])
        base = bss.execute_security_case(copy.deepcopy(c))
        if base != exp:
            base_mismatch.append(c["id"])
        alt_case = copy.deepcopy(c)
        alt_case["inputs"]["is_head"] = False
        alt = bss.execute_security_case(alt_case)
        if alt != exp:
            flips.append((c["id"], exp, alt))
    print(f"published expectations reproduced with harness default True: {len(omit) - len(base_mismatch)}/{len(omit)}")
    print(f"verdicts that change if a runner defaults is_head=false: {len(flips)}")
    false_admits = sum(1 for _, e, a in flips if e[0] == "REFUSE" and a[0] == "ADMIT")
    for cid, e, a in flips:
        print(f"  {cid}: expected {e} -> with is_head=false {a}")
    ok = ("is_head" not in table_keys and "default" not in prop and len(omit) == len(lc)
          and not base_mismatch and len(flips) > 0)
    if ok:
        print(f"CONFIRMED: is_head has no documented default, all {len(lc)} log_checkpoint cases omit it, and "
              f"{len(flips)} expected verdicts ({false_admits} REFUSE->ADMIT) depend on the harness-only default True")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
