#!/usr/bin/env python3
"""Inventory: which security-conformance cases exercise the D24-FIX-02 pre-TEA ancestor path
(verify_log_checkpoint(..., _allow_pre_tea_ancestor=True)) and the same-epoch historical path
(_allow_historical_below_head=True with a TEA). Also re-checks that every TEA/log case reproduces its
expected outcome. Run from repo root with the venv python -P -s."""
import json, sys, collections
sys.path.insert(0, "tools")
import build_security_suite as bss  # noqa: E402
import build_refusal_matrix  # noqa: F401,E402
import speclint  # noqa: F401,E402
import seallink_verifier as sv  # noqa: E402

cases = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "/tmp/claude-1001/s/511564478008/scratchpad/c-slice/log_cases.json"))
orig = sv.Tier1Verifier.verify_log_checkpoint
hits = collections.defaultdict(lambda: collections.Counter())
cur = {"id": None}

def wrapped(self, cp_env, cp_txid, chain, **kw):
    if kw.get("_allow_pre_tea_ancestor"):
        p = cp_env.get("payload", {}) if isinstance(cp_env, dict) else {}
        hits[cur["id"]]["pre_tea seq=%s pred=%s" % (p.get("seq"), "y" if p.get("predecessor_log_id") else "n")] += 1
    elif kw.get("_allow_historical_below_head") and kw.get("trusted_epoch_anchor") is not None:
        p = cp_env.get("payload", {}) if isinstance(cp_env, dict) else {}
        hits[cur["id"]]["same_epoch_hist seq=%s" % p.get("seq")] += 1
    return orig(self, cp_env, cp_txid, chain, **kw)

sv.Tier1Verifier.verify_log_checkpoint = wrapped
mism = 0
for c in cases:
    if "trusted_epoch_anchor" not in json.dumps(c["inputs"]):
        continue
    cur["id"] = c["id"]
    got = bss.execute_security_case(c)
    exp = (c["expected_verdict"], c["expected_refusal"])
    if got != exp:
        mism += 1
        print("MISMATCH", c["id"], got, exp)
print("TEA cases re-executed; mismatches:", mism)
for k, v in hits.items():
    print(k, dict(v))
print("cases hitting pre-TEA path:", sum(1 for v in hits.values() if any(x.startswith("pre_tea") for x in v)))
print("cases hitting same-epoch historical path:", sum(1 for v in hits.values() if any(x.startswith("same_epoch") for x in v)))
