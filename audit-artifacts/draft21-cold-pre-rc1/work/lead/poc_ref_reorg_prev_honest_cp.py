#!/usr/bin/env python3
"""Lead PoC for E1-F1: run the third-party `reorg_prev_*` injection through the REFERENCE verifier.

SPEC-05:196/:197 make "any operator-signed checkpoint_state_id mismatch on reorg_prev_checkpoint" a durable
LOG_COMPROMISED, but nothing binds the reorg_prev's seq/log_id/tree position. Slice E1 showed the literal
text closes an honest log. This PoC asks what the *reference* verifier does on the same input.

Variants are derived from the ADMIT vector `d21-fix02-log-jump-with-consistency-proof-admit`
(persisted head max_seq=2, presented cp4):
  V0  unmodified (control)                                                     -> expect ADMIT
  V1  + reorg_prev_checkpoint = honest cp1 of the SAME log (seq 1), its real anchoring txid, and the TRUE
        RFC 9162 inclusion proof of C(cp1) in cp4.checkpoints_root (leaf 0, size 3); head_inclusion_proof kept
  V2  as V1 but head_inclusion_proof removed (the "OR reorg_prev_*" branch carries the catch-up alone)
For each variant it reports the (verdict, refusal_code), plus the journal closures/entries the run persisted.

Usage (repo root): poc_ref_reorg_prev_honest_cp.py
RESULT: CONFIRMED     = the reference persists a durable LOG_COMPROMISED closure for an honest log (exploitable)
RESULT: NOT-CONFIRMED = the reference does NOT close the honest log (E1-F1 stays a spec-text/clean-room defect)
"""
import copy
import json
import os
import sys
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "audit-artifacts/draft21-cold-pre-rc1/work/E1-logs-rfc9162"))
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402
from cleanroom_logs import ckpt_leaf, checkpoint_state_id, content_addr, verify_inclusion  # noqa: E402  (E1 clean-room helpers)


def B(h):
    return bytes.fromhex(h)


def frame_commit(tx):
    o = (tx.get("outputs") or {}).get("0", {}).get("script_pubkey_hex", "")
    return o[18:82] if o.startswith("6a05534c4e4b14") else None


d = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
cases = {c["id"]: c for c in d["cases"]}
base = cases["d21-fix02-log-jump-with-consistency-proof-admit"]
inp = base["inputs"]
chain = inp["chain"]
cp = inp["checkpoint"]["payload"]
ph = list(inp["journal"]["log_heads"].values())[0]
cp1 = None
for c in d["cases"]:
    for k in ("checkpoint", "cp_prev", "cp_a", "prev_checkpoint", "reorg_prev_checkpoint"):
        e = c["inputs"].get(k)
        if isinstance(e, dict) and e.get("payload", {}).get("log_id") == cp["log_id"] and e["payload"].get("seq") == 1:
            cp1 = e
            break
    if cp1:
        break
assert cp1 is not None
cp1_txid = next(t for t, tx in chain["txs"].items() if frame_commit(tx) == content_addr(cp1).hex())
C1 = ckpt_leaf(1, B(ph["checkpoint_state_id"]))
C2 = B(inp["head_inclusion_proof"]["hashes"][1])
proof = {"leaf_index": 0, "tree_size": 3, "hashes": [C1.hex(), C2.hex()]}
leaf0 = ckpt_leaf(0, checkpoint_state_id(cp1["payload"]))
print("honest-log precheck: C(cp1) included in cp4.checkpoints_root at leaf 0:",
      verify_inclusion(0, 3, leaf0, [C1, C2], B(cp["checkpoints_root"])))
print("persisted head:", {k: ph[k] for k in ("max_seq",)}, "| cp1.seq =", cp1["payload"]["seq"],
      "| csid(cp1) != prev_head.csid:", checkpoint_state_id(cp1["payload"]).hex() != ph["checkpoint_state_id"])


def run(label, case):
    c = copy.deepcopy(case)
    if c.get("module") == "core" and "enabled_modules" not in c["inputs"]:
        c["inputs"]["enabled_modules"] = ["core"]
    # Execute and capture the journal state the harness built (seed -> mutated) by re-running the runner body:
    v, code = bss.execute_security_case(c, require_jsonschema=True)
    print(f"  {label:78s} -> verdict={v} refusal={code}")
    return v, code


print("\nReference verifier outcomes (tools/build_security_suite.execute_security_case, enabled_modules=['core']):")
v0 = run("V0 control: unmodified ADMIT vector", base)
c1 = copy.deepcopy(base)
c1["inputs"].update({"reorg_prev_checkpoint": cp1, "reorg_prev_checkpoint_txid": cp1_txid, "reorg_prev_checkpoints_proof": proof})
v1 = run("V1 + reorg_prev=honest cp1 (same log, seq1) + true inclusion proof", c1)
c2 = copy.deepcopy(c1)
c2["inputs"].pop("head_inclusion_proof", None)
v2 = run("V2 as V1, head_inclusion_proof removed (reorg_prev branch only)", c2)

# Direct verifier call with an explicit journal to observe closures (mirrors RUNNERS §4.5 log_checkpoint)
print("\nDirect verify_log_checkpoint with an explicit FencedJournal (closure observation):")
for label, cc in (("V1", c1), ("V2", c2)):
    ci = copy.deepcopy(cc["inputs"])
    j = sv.FencedJournal.from_dict(ci["journal"])
    before = (len(j.closures), len(j.entries))
    t1 = sv.Tier1Verifier(enabled_modules=["core"])
    kw = {k: ci[k] for k in ("head_inclusion_proof", "head_consistency_proof", "reorg_prev_checkpoint",
                             "reorg_prev_checkpoint_txid", "reorg_prev_checkpoints_proof") if k in ci}
    try:
        res = t1.verify_log_checkpoint(ci["checkpoint"], ci["checkpoint_txid"], sv.ChainView(ci["chain"]), journal=j, **kw)
        verdict = (res.verdict, res.refusal_code)
    except TypeError as e:
        verdict = ("SIGNATURE-MISMATCH", str(e)[:120])
    closed = [(k, getattr(v, "reason", None) if not isinstance(v, dict) else v.get("reason")) for k, v in list(j.closures.items())[before[0]:]] if hasattr(j, "closures") else []
    print(f"  {label}: result={verdict} closures_before={before[0]} closures_after={len(j.closures)} new_closures={closed[:3]}")

closed_honest = any(v == ("REFUSE", "LOG_COMPROMISED") for v in (v1, v2))
print(f"\nRESULT: {'CONFIRMED' if closed_honest else 'NOT-CONFIRMED'} "
      f"(V1={v1}, V2={v2}; control={v0}) -- reference {'CLOSES' if closed_honest else 'does not close'} the honest log")
sys.exit(0 if closed_honest else 1)
