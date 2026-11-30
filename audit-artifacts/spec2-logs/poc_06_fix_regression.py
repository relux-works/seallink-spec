#!/usr/bin/env python3
"""Regression evidence for the fixes committed on this branch (F-01..F-08).

Claim proven: replaying vectors/security-conformance.json through the repository's own runner
(`build_security_suite.execute_security_case`) in four (implementation x corpus) combinations shows:
  A  base  tools x base  corpus (1399): every case matches its expected value (sanity);
  B  fixed tools x base  corpus (1399): identical outcomes to A, except the single vector whose expected value the
     fix deliberately changes (F-08 `d16-h13-contract-ruling-clause-index-oob-refuse`);
  C  fixed tools x fixed corpus (1416 = 1399 + 17 `a16s2-*` audit vectors): every case matches;
  D  base  tools x fixed corpus: every `a16s2-*` REGRESSION vector (and F-08) FAILS on the audited base while the
     `a16s2-*` positive/negative CONTROLS pass on both -- i.e. the new vectors are real witnesses, not tautologies.
Each combination runs in its own subprocess so the two `seallink_verifier` versions never share a process.
Limitation: covers the security-conformance corpus only (refusal matrix and regtest traces: see run_all.sh / CI).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _trees  # noqa: E402

CONTROL_IDS = {  # positive/negative controls that MUST hold on base and fixed alike
    "a16s2-f01-mode4-attacker-owned-genesis-seal-refuse",
    "a16s2-f01-mode2-predecessor-cp-foreign-issuer-refuse",
    "a16s2-f02-absent-slot-adjacent-illegal-initial-state-seq-admit",
    "a16s2-f05-cumulative-walk-budget-3-admit",
    "a16s2-f06-reorg-reanchor-dropping-revocation-log-compromised",
    "a16s2-f07-expected-log-id-outside-authenticated-lineage-refuse",
}
F08_ID = "d16-h13-contract-ruling-clause-index-oob-refuse"


def child(tools_tree: str, corpus: str, out: str) -> None:
    sys.path.insert(0, os.path.join(tools_tree, "tools"))
    os.chdir(tools_tree)
    import build_security_suite as bss

    res = {}
    for c in json.load(open(corpus))["cases"]:
        try:
            res[c["id"]] = list(bss.execute_security_case(c))
        except Exception as exc:  # noqa: BLE001 - record crashes as a distinct outcome
            res[c["id"]] = ["CRASH", f"{type(exc).__name__}: {exc}"]
    json.dump(res, open(out, "w"))


if len(sys.argv) == 5 and sys.argv[1] == "--child":
    child(sys.argv[2], sys.argv[3], sys.argv[4])
    sys.exit(0)

base, fixed = _trees.base_tree(), _trees.REPO
corp = {t: os.path.join(t, "vectors", "security-conformance.json") for t in (base, fixed)}
exp = {t: {c["id"]: [c["expected_verdict"], c.get("expected_refusal")] for c in json.load(open(corp[t]))["cases"]} for t in (base, fixed)}
outdir = os.path.join(base, ".s2l-regression")
os.makedirs(outdir, exist_ok=True)
combos = {"A": (base, base), "B": (fixed, base), "C": (fixed, fixed), "D": (base, fixed)}
procs = {}
for k, (tools_t, corpus_t) in combos.items():
    procs[k] = subprocess.Popen([sys.executable, "-B", os.path.abspath(__file__), "--child", tools_t, corp[corpus_t], os.path.join(outdir, f"{k}.json")],
                                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
for k, pr in procs.items():
    if pr.wait() != 0:
        sys.exit(f"combination {k} crashed")
R = {k: json.load(open(os.path.join(outdir, f"{k}.json"))) for k in combos}

fails: list[str] = []


def report(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'OK ' if ok else 'BAD'}] {label}{(': ' + detail) if detail else ''}")
    if not ok:
        fails.append(label)


print(f"corpora: base={len(exp[base])} cases, fixed={len(exp[fixed])} cases")
a_bad = [i for i in exp[base] if R["A"][i] != exp[base][i]]
report("A base tools x base corpus: all match", not a_bad, f"{len(exp[base]) - len(a_bad)}/{len(exp[base])}")
b_diff = sorted(i for i in exp[base] if R["B"][i] != R["A"][i])
report("B fixed tools x base corpus: outcome changes only on the F-08 vector", b_diff == [F08_ID], f"changed={b_diff}")
c_bad = [i for i in exp[fixed] if R["C"][i] != exp[fixed][i]]
report("C fixed tools x fixed corpus: all match", not c_bad, f"{len(exp[fixed]) - len(c_bad)}/{len(exp[fixed])} {c_bad[:5]}")
audit_ids = sorted(i for i in exp[fixed] if i.startswith("a16s2-"))
regress = [i for i in audit_ids if i not in CONTROL_IDS] + [F08_ID]
d_pass_regress = [i for i in regress if R["D"][i] == exp[fixed][i]]
d_fail_ctrl = [i for i in sorted(CONTROL_IDS) if R["D"][i] != exp[fixed][i]]
report(f"D base tools x fixed corpus: all {len(regress)} regression vectors FAIL on the audited base", not d_pass_regress, f"unexpectedly passing={d_pass_regress}")
report(f"D base tools x fixed corpus: all {len(CONTROL_IDS)} controls pass on the audited base", not d_fail_ctrl, f"failing={d_fail_ctrl}")
print("  per-vector (base -> fixed):")
for i in regress + sorted(CONTROL_IDS):
    print(f"    {'control ' if i in CONTROL_IDS else 'regress '} {i}: base={tuple(R['D'][i])} fixed={tuple(R['C'][i])}")
print("-" * 100)
if fails:
    print(f"RESULT: {len(fails)} check(s) failed: {fails}")
    sys.exit(1)
print(f"RESULT: base corpus unchanged except F-08; {len(exp[fixed])}/{len(exp[fixed])} pass on the fixed branch; "
      f"{len(regress)} regression vectors fail on the audited base; {len(CONTROL_IDS)} controls hold on both")
