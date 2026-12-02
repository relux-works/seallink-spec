#!/usr/bin/env python3
"""PoC: a declared slot `vacant_utxo` that is unconfirmed / script-mismatched is an origin-level failure in prose, a slot-level burn in the reference.

SPEC-04 §2.1(4) (SL-ORIG-002): "All seals declared in origin/1 (binding_seal, status_seal, optional roster_seal, optional recovery_seal,
and every guardian_policy.slots[i].vacant_utxo) MUST have pairwise-distinct outpoints, MUST be confirmed on the active chain, and MUST match
their compiled ScriptPolicy (ORIGIN_UNVERIFIED / CHAIN_SCRIPT_UNSUPPORTED / ORIGIN_STATUS_INCOMPLETE otherwise)."
Reference: recovery_seal / status_seal / roster_seal / binding_seal defects refuse the whole origin, but a bad vacant_utxo only turns that
slot into `contested_burned` (trace_slot, seallink_verifier.py:6221-6229) and the ward keeps being admitted through the other slots.
No vector exercises a bad declared vacant_utxo, so a prose-literal implementation (refuse the origin) and the reference (admit) diverge on
every ward action whose quorum the remaining slots can meet.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_vacant_utxo_origin_level.py
"""
from __future__ import annotations

import copy
import glob
import json
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
q = ("and every `guardian_policy.slots[i].vacant_utxo`) MUST have pairwise-distinct outpoints, MUST be confirmed on the active chain, "
     "and MUST match their compiled `ScriptPolicy` (`ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED` / `ORIGIN_STATUS_INCOMPLETE` otherwise)")
assert q in spec04
print("[text] SPEC-04 §2.1(4):", q[:150], "...")


def evaluate(inputs: dict) -> tuple:
    inp = copy.deepcopy(inputs)
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=1,
                         trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    return err, (st or {}).get("capacity"), {k: s.get("state") for k, s in (st or {}).get("slots", {}).items()}


of = rm._base_origin_fixture()
base = {"chain": of["chain"], "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}
junk = rm._spk_hex({"kind": "key", "pk": bss._kp("poc-vacant-junk")["comp"]})
res = {"baseline": evaluate(base)}
b = copy.deepcopy(base)
b["chain"]["txs"][H("os2-vac")]["outputs"]["0"]["script_pubkey_hex"] = junk
res["slot-2 vacant_utxo script != both_of_2(disposer, arbiter)"] = evaluate(b)
b = copy.deepcopy(base)
del b["chain"]["txs"][H("os2-vac")]
res["slot-2 vacant_utxo creation tx not on chain"] = evaluate(b)
b = copy.deepcopy(base)
b["chain"]["txs"][H("orecov-tx")]["outputs"]["0"]["script_pubkey_hex"] = junk
res["(contrast) recovery_seal script mismatch"] = evaluate(b)
b = copy.deepcopy(base)
b["chain"]["txs"][H("ostat-tx")]["outputs"]["0"]["script_pubkey_hex"] = junk
res["(contrast) status_seal script mismatch"] = evaluate(b)
for k, v in res.items():
    print(f"[ref] {k}: err={v[0]} capacity={v[1]} slots={v[2]}")

# routine_read quorum of the fixture is satisfiable by slot 1 alone -> such ward grants are still admitted by the reference
gp = of["origin_bundle"]["origin"]["payload"]["guardian_policy"]
req = {c: sl.required_guardian_slots(gp["quorums"][c], gp["revision_size"]) for c in gp["quorums"]}
print("[ref] required slots per class with revision_size=2:", req)

cov = 0
for f in glob.glob("vectors/*.json"):
    d = json.loads(Path(f).read_text())
    for c in (d.get("cases") if isinstance(d, dict) and isinstance(d.get("cases"), list) else []):
        if not isinstance(c, dict) or c.get("runner") != "origin_status":
            continue
        inp = c.get("inputs") or {}
        gpv = (((inp.get("origin_bundle") or {}).get("origin") or {}).get("payload") or {}).get("guardian_policy") or {}
        for s in gpv.get("slots", []):
            tx = ((inp.get("chain") or {}).get("txs") or {}).get(s.get("vacant_utxo", {}).get("txid"))
            if tx is None or tx.get("confirmed_height") is None:
                cov += 1
print("[vectors] origin_status cases with an unconfirmed/missing declared vacant_utxo:", cov)

ok = (res["baseline"][0] is None
      and res["slot-2 vacant_utxo script != both_of_2(disposer, arbiter)"][:2] == (None, "ward")
      and res["slot-2 vacant_utxo script != both_of_2(disposer, arbiter)"][2].get(2) == "contested_burned"
      and res["slot-2 vacant_utxo creation tx not on chain"][:2] == (None, "ward")
      and res["(contrast) recovery_seal script mismatch"][0] == "ORIGIN_STATUS_INCOMPLETE"
      and req["routine_read"] == 1 and cov == 0)
if ok:
    print("CONFIRMED: an unconfirmed or script-mismatched declared vacant_utxo leaves the origin admitted as a ward (slot burned only), "
          "while SPEC-04 §2.1(4) makes it an origin-level refusal like every other declared seal")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
