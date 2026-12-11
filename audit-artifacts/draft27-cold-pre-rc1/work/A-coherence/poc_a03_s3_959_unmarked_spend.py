#!/usr/bin/env python3
"""PoC A-03: pinned row S3:959 `d26m-s7-mig-hint-bad-wit-refuse` refuses only because its ChainView reports the
predecessor seal output dcb40c4a…:0 as UNSPENT (no spent_by_txid, no absent_from_utxo) although the confirmed
spender 7744ae28… that spends it is materialized in the same snapshot -- a state no SPEC-02 §2.2 Tier-1 adapter can
emit (a spent output is always reported as spent_by_txid or absent_from_utxo, or the adapter fails closed).

Runs (reference verifier, build_security_suite.execute_security_case):
  pinned                         -> REFUSE/SERVICE_MIGRATION_INVALID (hint path applies Witness W to the spender)
  + outputs.0.spent_by_txid      -> node-reported back-link: reference takes the spent_by_txid path, which does NOT
                                    apply Witness W to the spender (seallink_verifier.py:23444-23463)
  + outputs.0.absent_from_utxo   -> coherent alternative keeping the hint path
  literal SPEC-07:40 (no Witness W on the hinted *spend*; W only on p_cre) -> exact source patch removing
                                    verifier.py:23461 `or not self._tx_satisfies_witness_w(p_sp_tx, chain)`
RESULT: CONFIRMED iff the back-link repair changes the outcome (the pinned meaning rests on the incoherent spend
graph, which release invariant (5) -- forward direction only -- does not police); the literal-SPEC-07 run shows
whether the pinned REFUSE is derivable at all.
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _poc_common as pc  # noqa: E402

SEAL_TX = "dcb40c4a5196b892663432b21e5f98c28ad4f6743f591e4d3112ba5e5153c1ba"
SPENDER = "7744ae28323bce319e81a795bf29c85b7e1a6854b79c755d8e92aac31f4a8710"


HINT_W = "                            or not self._tx_satisfies_witness_w(p_sp_tx, chain)\n"
CODE = r'''
import sys, os, json, importlib.util
WT, PATCH = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(WT, "tools")); os.chdir(WT)
src = open(os.path.join(WT, "tools", "seallink_verifier.py"), encoding="utf-8").read()
assert src.count(PATCH) == 1
src = src.replace(PATCH, "")
spec = importlib.util.spec_from_loader("seallink_verifier", loader=None)
m = importlib.util.module_from_spec(spec); m.__file__ = os.path.join(WT, "tools", "seallink_verifier.py")
sys.modules["seallink_verifier"] = m; exec(compile(src, m.__file__, "exec"), m.__dict__)
import build_security_suite as bss
case = json.load(sys.stdin)
print(json.dumps(list(bss.execute_security_case(case))))
'''


def run_literal_spec07(case: dict) -> tuple:
    p = subprocess.run([sys.executable, "-I", "-c", CODE, pc.WT, HINT_W], input=json.dumps(case), capture_output=True,
                       text=True, env={**os.environ, "PYTHONHASHSEED": "1"})
    if p.returncode:
        return ("EXCEPTION", p.stderr.strip().splitlines()[-1][:200])
    return tuple(json.loads(p.stdout.strip().splitlines()[-1]))


def main() -> int:
    line, case = pc.case_by_id("S3", "d26m-s7-mig-hint-bad-wit-refuse")
    ch = case["inputs"]["chain"]
    out0 = ch["txs"][SEAL_TX]["outputs"]["0"]
    sp = ch["txs"][SPENDER]
    spends = [(i["prev_txid"][:8], i["prev_vout"], len(i.get("witness") or [])) for i in sp["inputs"]]
    print(f"S3:{line} {case['id']} pinned={pc.expected(case)} allow_malformed_chain={case.get('allow_malformed_chain')}")
    print(f"  note: {case['note']}")
    print(f"  seal output {SEAL_TX[:8]}:0 -> spent_by_txid={out0.get('spent_by_txid')} absent_from_utxo={out0.get('absent_from_utxo')}")
    print(f"  materialized spender {SPENDER[:8]} confirmed_height={sp.get('confirmed_height')} inputs(prev,vout,#witness)={spends}")
    print(f"  hint: {case['inputs']['predecessor_seal_spend_hints']}")
    base = pc.run(case)
    v1 = copy.deepcopy(case)
    v1["inputs"]["chain"]["txs"][SEAL_TX]["outputs"]["0"]["spent_by_txid"] = SPENDER
    r1 = pc.run(v1)
    v2 = copy.deepcopy(case)
    v2["inputs"]["chain"]["txs"][SEAL_TX]["outputs"]["0"]["absent_from_utxo"] = True
    r2 = pc.run(v2)
    print(f"  pinned run:                         {base}")
    print(f"  + spent_by_txid={SPENDER[:8]} (back-link): {r1}")
    print(f"  + absent_from_utxo=true:            {r2}")
    r3 = run_literal_spec07(case)
    print(f"  literal SPEC-07:40 (no W on hinted spend), pinned fixture: {r3}")
    print("RESULT: CONFIRMED" if (base == pc.expected(case) and r1 != base) else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
