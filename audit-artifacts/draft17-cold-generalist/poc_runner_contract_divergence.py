#!/usr/bin/env python3
"""PoC: the "clean-room" runner contract (vectors/RUNNERS.md + schemas/runner-contract.schema.json)
does not describe the inputs the vectors actually need.
 (1) runner-contract.schema.json: every per-runner input property schema is `{}` and the typed
     JournalSeed/Bundle/ExecutorCfg/LogCtx definitions are never $ref'd -> validates nothing.
 (2) Key-name divergences: RUNNERS.md:75 documents executor_cfg.executor_pin/service_type, but the
     vectors (and seallink_verifier.py:10247/:10295/:10436) use pin/name/key; RUNNERS.md:73
     documents bundle assents[]/member_proof/notary_acts[]/runtime_config_sha256, but the vectors use
     contract_assents/member_proofs/notary_act(+notary_anchor_txid)/contract_anchor_txid and put
     runtime_config_sha256 in executor_cfg (seallink_verifier.py:10979/:11004/:11112).
 (3) journal_cas_fence (RUNNERS.md:190: one scenario, required input journal_id) actually dispatches
     19 Python-only scenarios on an undocumented `mode` (tools/build_security_suite.py:1272).
 (4) Concrete outcome flips when executed per the documented contract (incl. a false ADMIT).
Aggregate (172/1836 flips) is reproducible with runner_contract_tools/bulk.py (see REPORT H-4).
Run: python3 audit-artifacts/draft17-cold-generalist/poc_runner_contract_divergence.py
"""
import collections, copy, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

sch = json.loads((ROOT / "schemas/runner-contract.schema.json").read_text())
txt = json.dumps(sch)
tot = emp = 0
def walk(o, path=""):
    global tot, emp
    if isinstance(o, dict):
        if isinstance(o.get("properties"), dict) and path.endswith("/inputs"):
            for v in o["properties"].values():
                tot += 1; emp += v in ({}, True)
        for k, v in o.items(): walk(v, path + "/" + k)
    elif isinstance(o, list):
        for v in o: walk(v, path)
walk(sch)
unref = [d for d in ("JournalSeed", "Bundle", "ExecutorCfg", "LogCtx") if d in sch["$defs"] and f'"#/$defs/{d}"' not in txt]
print(f"(1) runner-contract input property schemas: {emp}/{tot} are empty {{}}; typed defs never referenced: {unref}")

sec = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
mat = json.loads((ROOT / "vectors/refusal-coverage-matrix.json").read_text())["cases"]
ck, bk = collections.Counter(), collections.Counter()
for c in sec + mat:
    i = c.get("inputs", {})
    if isinstance(i.get("executor_cfg"), dict): ck.update(list(i["executor_cfg"]))
    if isinstance(i.get("bundle"), dict): bk.update(list(i["bundle"]))
print("(2) executor_cfg keys used:", {k: ck[k] for k in ("executor_pin", "service_type", "pin", "name", "key", "runtime_config_sha256")})
print("    bundle keys used:", {k: bk[k] for k in ("assents", "member_proof", "notary_acts", "contract_assents", "member_proofs", "notary_act", "contract_anchor_txid", "runtime_config_sha256")})
modes = sorted({c["inputs"].get("mode", "<none>") for c in sec if c["runner"] == "journal_cas_fence"})
print(f"(3) journal_cas_fence undocumented modes: {len(modes)} -> {modes[:6]} ...")

by = {c["id"]: c for c in sec}
def run(c):
    c = copy.deepcopy(c)
    c["inputs"].setdefault("enabled_modules", ["core"] if c.get("module") == "core" else ["core", c["module"]])
    return bss.execute_security_case(c, require_jsonschema=True)
flips = []
c = by["d7-contract-bad-0x07-anchor-refuse"]; d = copy.deepcopy(c); d["inputs"]["bundle"].pop("contract_anchor_txid")
flips.append(("bundle w/o undocumented contract_anchor_txid", run(c), run(d)))
c = by["bnd-inv-now-eq-iat-and-settle-eq-0-admit"]; d = copy.deepcopy(c); d["inputs"]["executor_cfg"]["executor_pin"] = d["inputs"]["executor_cfg"].pop("pin")
flips.append(("executor_cfg.pin -> documented executor_pin", run(c), run(d)))
c = by["d17-mut-journal-cont_recovery_gt_admit"]; d = copy.deepcopy(c); d["inputs"] = {k: v for k, v in c["inputs"].items() if k != "mode"}
flips.append(("journal_cas_fence w/o undocumented mode", run(c), run(d)))
print("(4) outcome flips (as shipped -> documented contract):")
for name, a, b in flips: print(f"    {name:46s} {a} -> {b}")
if emp == tot and unref and ck["executor_pin"] == 0 and bk["assents"] == 0 and len(modes) > 1 and all(a != b for _, a, b in flips):
    print("\nCONFIRMED: vectors cannot be executed from the documented clean-room contract.")
    sys.exit(1)
print("not reproduced")
