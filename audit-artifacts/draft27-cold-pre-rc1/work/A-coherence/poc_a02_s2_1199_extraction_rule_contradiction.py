#!/usr/bin/env python3
"""PoC A-02: pinned row S2:1199 `d26-fix11-hs210-conflicting-outputs-and-opreturn-hex-refuse` has two different
expected refusal codes depending on which normative OP_RETURN-extraction rule a blind implementer follows:

  * SPEC-02-ledger-and-names.md:68  "OP_RETURN extraction merges ALL materialized sources (opreturns[], outputs{},
    opreturn_hex, AND chain.txs[txid].outputs{} with exact (vout, script_pubkey_hex, value_sat) deduplication"
    -> two distinct SLNK frames -> <=1-SLNK rule fails -> pinned REFUSE/CRED_ANCHOR_MISSING (reference behaviour);
  * vectors/RUNNERS.md:133 "Following SPEC-02 §2.2, OP_RETURN extraction precedence on ChainViewTx is strictly
    opreturns[] > 6a outputs{} > deprecated opreturn_hex" and conformance/schemas/chainview.schema.json:225,238
    ("Extraction precedence for OP_RETURN frames is strictly ...") -> outputs{} frame wins, opreturn_hex ignored
    -> REFUSE/NAME_VALUE_INVALID.

The PoC runs the row through build_security_suite.execute_security_case twice in fresh subprocesses: once with the
unmodified reference, once with Tier1Verifier._collect_rec_opreturns replaced by the RUNNERS precedence rule (exact
source patch; the cross-record name-update/tx merge and the D27 outputs=={} guard are left untouched).

RESULT: CONFIRMED iff the two runs return different verdict tuples.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-a")
OLD = "    def _collect_rec_opreturns(rec: dict[str, Any]) -> list[dict[str, Any]]:\n"
NEW = (OLD
       + "        _m = Tier1Verifier._collect_rec_opreturns_merge\n"
       + "        if isinstance(rec.get('opreturns'), list) and rec['opreturns']:\n"
       + "            _r = _m({'opreturns': rec['opreturns']})\n"
       + "            if _r:\n"
       + "                return _r\n"
       + "        if isinstance(rec.get('outputs'), dict):\n"
       + "            _r = _m({'outputs': rec['outputs']})\n"
       + "            if _r:\n"
       + "                return _r\n"
       + "        return _m({k: rec[k] for k in ('opreturn_hex', 'opreturn_value_sat', 'outputs') if k in rec})\n\n"
       + "    @staticmethod\n"
       + "    def _collect_rec_opreturns_merge(rec: dict[str, Any]) -> list[dict[str, Any]]:\n")

CODE = r'''
import sys, os, json, importlib.util
WT, mode, OLD, NEW = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, os.path.join(WT, "tools")); os.chdir(WT)
src = open(os.path.join(WT, "tools", "seallink_verifier.py"), encoding="utf-8").read()
if mode == "precedence":
    assert src.count(OLD) == 1
    src = src.replace(OLD, NEW)
spec = importlib.util.spec_from_loader("seallink_verifier", loader=None)
m = importlib.util.module_from_spec(spec); m.__file__ = os.path.join(WT, "tools", "seallink_verifier.py")
sys.modules["seallink_verifier"] = m; exec(compile(src, m.__file__, "exec"), m.__dict__)
import build_security_suite as bss
case = json.load(sys.stdin)
if case.get("module") == "core" and "enabled_modules" not in case["inputs"]:
    case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
print(json.dumps(list(bss.execute_security_case(case))))
'''


def run(case: dict, mode: str) -> tuple:
    p = subprocess.run([sys.executable, "-I", "-c", CODE, WT, mode, OLD, NEW], input=json.dumps(case),
                       capture_output=True, text=True, env={**os.environ, "PYTHONHASHSEED": "1"})
    if p.returncode:
        return ("EXCEPTION", p.stderr.strip().splitlines()[-1][:200])
    return tuple(json.loads(p.stdout.strip().splitlines()[-1]))


def cite(path: str, needle: str) -> str:
    for ln, line in enumerate(open(os.path.join(WT, path), encoding="utf-8"), 1):
        if needle in line:
            i = line.index(needle)
            return f"{path}:{ln}: ...{line[i:i + 170].strip()}..."
    return f"{path}: NOT FOUND ({needle})"


def main() -> int:
    doc = json.load(open(os.path.join(WT, "vectors", "security-conformance-02-logs-contracts-spv.json")))
    case = doc["cases"][1199 - 7]
    assert case["id"] == "d26-fix11-hs210-conflicting-outputs-and-opreturn-hex-refuse"
    tx = case["inputs"]["chain"]["txs"][case["inputs"]["anchor_txid"]]
    print(f"S2:1199 {case['id']} runner={case['runner']} pinned={case['expected_verdict']}/{case['expected_refusal']} allow_malformed_chain={case.get('allow_malformed_chain')}")
    print(f"  note: {case['note']}")
    print(f"  anchor tx outputs['0'].spk = {tx['outputs']['0']['script_pubkey_hex'][:40]}... (value_sat={tx['outputs']['0']['value_sat']})")
    print(f"  anchor tx opreturn_hex     = {tx['opreturn_hex'][:40]}...")
    print("  normative statements:")
    print("   ", cite("spec/SPEC-02-ledger-and-names.md", "`OP_RETURN` extraction merges ALL materialized sources"))
    print("   ", cite("vectors/RUNNERS.md", "`OP_RETURN` extraction precedence on `ChainViewTx` is strictly"))
    print("   ", cite("conformance/schemas/chainview.schema.json", "Extraction precedence for OP_RETURN frames is strictly"))
    print("   ", cite("conformance/schemas/chainview.schema.json", "Explicit OP_RETURN output list (highest extraction precedence"))
    merge = run(case, "merge")
    prec = run(case, "precedence")
    print(f"  SPEC-02 merge rule (reference):        {merge}")
    print(f"  RUNNERS/chainview precedence rule:     {prec}")
    print("RESULT: CONFIRMED" if merge != prec else "RESULT: REFUTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
