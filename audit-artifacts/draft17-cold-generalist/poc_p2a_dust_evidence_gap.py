#!/usr/bin/env python3
"""PoC: the normative 240-base-unit P2A dust floor (SPEC-02 §3.4 table, §6.3; RUNNERS.md §5.2) is
claimed to be live-verified on nc28.0 regtest ("covering ... 240-sat P2A dust floor",
OPEN-QUESTIONS.md OQ-006), but BOTH cited regtest artifacts build the P2A output with 100,000 sat.
Disposable fast-revocation seals (sets.auth/devices/members) pre-sign tx_revoke to this floor and
then DESTROY the seal key (SPEC-02 §6.3, SPEC-03 §2 item 5), so a wrong floor is unfixable per seal.
This script decodes the committed raw transactions and checks the evidence.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_p2a_dust_evidence_gap.py
"""
import json, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
P2A = "51024e73"

def outputs(raw_hex):
    b = bytes.fromhex(raw_hex); i = 4
    seg = b[i] == 0 and b[i + 1] == 1
    i += 2 if seg else 0
    def vi():
        nonlocal i
        n = b[i]; i += 1
        if n < 0xfd: return n
        k = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]; v = int.from_bytes(b[i:i + k], "little"); i += k; return v
    for _ in range(vi()):
        i += 36; l = vi(); i += l + 4
    outs = []
    for _ in range(vi()):
        val = int.from_bytes(b[i:i + 8], "little"); i += 8; l = vi(); outs.append((val, b[i:i + l].hex())); i += l
    return outs

claim = [l for l in (ROOT / "OPEN-QUESTIONS.md").read_text().splitlines() if "OQ-006" in l][0]
print("claim (OPEN-QUESTIONS.md OQ-006):", re.search(r"covering[^)]*\)", claim).group(0))
p2a_ctrl = json.loads((ROOT / "conformance/p2a-regtest/observed-result.json").read_text())
print("conformance/p2a-regtest/observed-result.json p2a_value_sat =", p2a_ctrl["p2a_value_sat"])
obs = json.loads((ROOT / "conformance/traces-regtest/observed-traces.json").read_text())
t3 = obs["trace_03_delegation_depth2_restart_single_use_p2a"]
vals = [v for v, spk in outputs(t3["truc_v3_p2a_parent_raw_hex"]) if spk == P2A]
print("traces-regtest trace-03 TRUC parent P2A output value(s) =", vals)
runner = (ROOT / "conformance/traces-regtest/run_traces_regtest.py").read_text()
print("run_traces_regtest.py builds P2A with:", re.findall(r"\((\d[\d_]*), sl\.P2A_SCRIPTPUBKEY\)", runner))
if p2a_ctrl["p2a_value_sat"] != 240 and vals and all(v != 240 for v in vals):
    print("\nCONFIRMED: no committed live evidence exercises the normative 240-unit P2A dust floor.")
    sys.exit(1)
print("not reproduced")
