#!/usr/bin/env python3
"""PoC A-01: pinned row S3:329 `d12-h5-bearer-session-recent-block-reorg-refuse` is underivable from the 41-file
normative corpus -- its step-1 expectation REFUSE/SESSION_INVALID is produced only by the code-only
`root_recent_height` consistency guard (tools/seallink_verifier.py:22345-22347, D27-FIX-01(3)).

Checks:
 1. pinned row passes with the reference verifier (all steps match);
 2. with ONLY that guard removed (exact source patch), step 1 returns ADMIT -> the row fails;
 3. the normative corpus (spec/SPEC-00..07, profiles/PROFILE-*.md, CONFORMANCE.md, OPEN-QUESTIONS.md,
    registry/*.json, schemas/*.schema.json, conformance/schemas/*.schema.json, vectors/RUNNERS.md = 41 files)
    contains no rule comparing a persisted root_recent_height with blocks[recent_block] (every mention printed);
 4. the fixture moves the SAME block hash 543a756c... from height 749990 (step 0) to 749989 (step 1) -- a
    cross-snapshot state no real chain can produce -- and no per-snapshot invariant catches it;
 5. fix validation: a physically real reorg (recent block removed from step-1 blocks) refuses SESSION_INVALID
    with AND without the guard, i.e. becomes derivable from SPEC-06:159/189 (active-chain recent_block, collapse
    to SESSION_INVALID).

RESULT: CONFIRMED iff 1 passes, 2 flips, 3 finds no rule, and 4 holds.
"""
from __future__ import annotations

import copy
import glob
import importlib.util
import json
import os
import re
import subprocess
import sys

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-a")
HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = "        if root_recent_height is not None and root_recent_h != int(root_recent_height):\n            return fail\n"


def run_case(case: dict, ablate: bool) -> tuple:
    """Run in a fresh subprocess so the (optionally patched) verifier is imported cleanly."""
    code = r'''
import sys, os, json, copy, importlib.util
WT, ablate = sys.argv[1], sys.argv[2] == "1"
sys.path.insert(0, os.path.join(WT, "tools")); os.chdir(WT)
src = open(os.path.join(WT, "tools", "seallink_verifier.py"), encoding="utf-8").read()
if ablate:
    g = %r
    assert src.count(g) == 1
    src = src.replace(g, "        pass  # ABLATED\n")
spec = importlib.util.spec_from_loader("seallink_verifier", loader=None)
m = importlib.util.module_from_spec(spec); m.__file__ = os.path.join(WT, "tools", "seallink_verifier.py")
sys.modules["seallink_verifier"] = m; exec(compile(src, m.__file__, "exec"), m.__dict__)
import build_security_suite as bss
case = json.load(sys.stdin)
print(json.dumps(list(bss.execute_security_case(case))))
''' % GUARD
    out = subprocess.run([sys.executable, "-I", "-c", code, WT, "1" if ablate else "0"], input=json.dumps(case),
                         capture_output=True, text=True, env={**os.environ, "PYTHONHASHSEED": "1"})
    if out.returncode != 0:
        return ("EXCEPTION", out.stderr.strip().splitlines()[-1][:200])
    return tuple(json.loads(out.stdout.strip().splitlines()[-1]))


def normative_files() -> list[str]:
    pats = ["spec/SPEC-0*.md", "profiles/PROFILE-*.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md", "registry/*.json",
            "schemas/*.schema.json", "conformance/schemas/*.schema.json", "vectors/RUNNERS.md"]
    fs = []
    for p in pats:
        fs += sorted(glob.glob(os.path.join(WT, p)))
    return fs


def main() -> int:
    doc = json.load(open(os.path.join(WT, "vectors", "security-conformance-03-grants-sessions-modules.json")))
    case = copy.deepcopy(doc["cases"][329 - 7])
    assert case["id"] == "d12-h5-bearer-session-recent-block-reorg-refuse"
    st = case["inputs"]["steps"]
    grant_payload = st[1]["grant_env"]["payload"]
    rb = grant_payload["recent_block"]
    h0, h1 = st[0]["chain"]["blocks"].get(rb), st[1]["chain"]["blocks"].get(rb)
    print(f"row S3:329 {case['id']}  case-verdict={case['expected_verdict']}  allow_malformed_chain={case.get('allow_malformed_chain')}")
    print(f"  step0 {st[0]['label']}: want={st[0]['want_verdict']}  blocks[{rb[:12]}]={h0}")
    print(f"  step1 {st[1]['label']}: want={st[1]['want_verdict']}/{st[1].get('want_refusal')}  blocks[{rb[:12]}]={h1}")
    cross_snapshot_impossible = (h0 is not None and h1 is not None and h0 != h1)
    print(f"  [4] same block hash at two heights across snapshots of one case: {cross_snapshot_impossible}")

    on = run_case(case, ablate=False)
    off = run_case(case, ablate=True)
    print(f"  [1] reference verifier (guard ON):  {on}")
    print(f"  [2] guard removed (verifier.py:22346-22347 patched out): {off}")

    nf = normative_files()
    print(f"  [3] normative files scanned: {len(nf)}")
    rule_hits = []
    for f in nf:
        for ln, line in enumerate(open(f, encoding="utf-8"), 1):
            if "root_recent_height" in line:
                i = line.index("root_recent_height")
                ctx = line[max(0, i - 160): i + 200].strip()
                print(f"      {os.path.relpath(f, WT)}:{ln}: ...{ctx}...")
                if re.search(r"root_recent_height[^.;]{0,120}(SESSION_INVALID|mismatch|!=|equal|shift|consisten)", line) or \
                   re.search(r"(SESSION_INVALID|mismatch|shift|consisten)[^.;]{0,120}root_recent_height", line):
                    rule_hits.append(f"{os.path.relpath(f, WT)}:{ln}")
    print(f"      consistency/mismatch rule mentions: {rule_hits or 'NONE'}")

    # [5] fix validation: real reorg -> recent block absent from the step-1 active chain
    fixed = copy.deepcopy(case)
    fixed["inputs"]["steps"][1]["chain"]["blocks"].pop(rb)
    fon, foff = run_case(fixed, ablate=False), run_case(fixed, ablate=True)
    print(f"  [5] fix (recent block removed from step-1 blocks): guard ON {fon} / guard OFF {foff}")

    ok = (on == ("ADMIT", None) and off[0] == "REFUSE" and "reorged-recent-block-refuse" in str(off[1])
          and not rule_hits and cross_snapshot_impossible)
    print("RESULT: CONFIRMED" if ok else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
