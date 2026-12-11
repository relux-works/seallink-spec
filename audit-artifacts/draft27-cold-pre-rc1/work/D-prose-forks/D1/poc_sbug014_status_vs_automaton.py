"""D1 PoC (SBUG-014): fresh-journal SUBJECT_ENDED vs in-flight 0x0c RECOVERY_FORBIDDEN ordering.

Start: S1 `d7-bnd-status-spend-depth-eq-2-subject-ended` (SUBJECT_ENDED, status_seal spent by seallink-end/1 @750099,
tip 750100). Add, from S1 `branch-recovery-delay-not-elapsed` (same origin_id 7e0e5c71..., RECOVERY_FORBIDDEN), the
confirmed dual_party_delayed 0x0c recovery opened @750000 with delay 144 (still in flight at tip 750100).
Both refusal conditions now hold at once.

Text:
  * SPEC-04:196 / SPEC-06:154 (draft.27, SBUG-014): status_seal walk (SUBJECT_ENDED) runs strictly BEFORE the
    0x0c/0x13 automaton (RECOVERY_FORBIDDEN)  -> SUBJECT_ENDED.
  * vectors/RUNNERS.md:184 "Fixed Normative Validation Order" for verify_origin_and_status (unchanged since draft.26):
    "... 78-byte 0x0c initial/recovery binding walk ... + 82-byte 0x13 voluntary-rebind automaton ... -> 0x09 capacity/end"
    -> automaton BEFORE capacity/end -> RECOVERY_FORBIDDEN.
CONFIRMED iff the code returns SUBJECT_ENDED (matching SPEC-04:196) while RUNNERS.md:183 still prescribes the
automaton first, i.e. the two normative files prescribe different first refusals for the same input.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

_, ended = pc.case("S1", "d7-bnd-status-spend-depth-eq-2-subject-ended")
_, inflight = pc.case("S1", "branch-recovery-delay-not-elapsed")
assert ended["inputs"]["origin_bundle"]["origin"] == inflight["inputs"]["origin_bundle"]["origin"]

print("baseline ended   :", pc.run(ended), "(pinned", ended["expected_refusal"], ")")
print("baseline inflight:", pc.run(inflight), "(pinned", inflight["expected_refusal"], ")")

m = copy.deepcopy(ended)
ch_m, ch_r = m["inputs"]["chain"], inflight["inputs"]["chain"]
for txid, tx in ch_r["txs"].items():
    if txid not in ch_m["txs"]:
        ch_m["txs"][txid] = copy.deepcopy(tx)
    else:  # merge spend pointers (recovery_seal spent by the 0x0c tx)
        for vout, o in tx.get("outputs", {}).items():
            mo = ch_m["txs"][txid].setdefault("outputs", {}).setdefault(vout, copy.deepcopy(o))
            for k in ("spent_by_txid",):
                if k in o and k not in mo:
                    mo[k] = o[k]
for nm, rec in ch_r["names"].items():
    ch_m["names"].setdefault(nm, copy.deepcopy(rec))
for bh, h in ch_r["blocks"].items():
    ch_m["blocks"].setdefault(bh, h)
for k, v in (ch_r.get("block_times") or {}).items():
    ch_m.setdefault("block_times", {}).setdefault(k, v)
m["inputs"]["origin_bundle"]["recovery_bindings"] = copy.deepcopy(inflight["inputs"]["origin_bundle"]["recovery_bindings"])

# Control: the merged fixture WITHOUT the end record / status spend must refuse RECOVERY_FORBIDDEN (0x0c genuinely in flight at 750100)
ctrl = copy.deepcopy(m)
del ctrl["inputs"]["origin_bundle"]["end_record"]
_ss = ctrl["inputs"]["origin_bundle"]["origin"]["payload"]["status_seal"]
_so = ctrl["inputs"]["chain"]["txs"][_ss["txid"]]["outputs"][str(_ss["vout"])]
_end_tx = _so.pop("spent_by_txid")  # status_seal unspent again
ctrl["inputs"]["chain"]["txs"].pop(_end_tx)
r_ctrl = pc.run(ctrl)
r_both = pc.run(m)
print("control (no end_record)        :", r_ctrl)
print("both conditions (end + 0x0c)   :", r_both)

spec04 = pc.text_has("spec/SPEC-04-origin-and-guardianship.md",
                     "strictly before the `0x0c`/`0x13` automaton (`RECOVERY_FORBIDDEN`)", 196)
runners_ln = pc.line_of("vectors/RUNNERS.md", "| **`verify_origin_and_status` (`SPEC-04 §6`)** |")
with open(pc.WT + "/vectors/RUNNERS.md", encoding="utf-8") as fh:
    rl = fh.read().split("\n")[runners_ln - 1]
i_auto = rl.find("82-byte `0x13` voluntary-rebind automaton")
i_end = rl.find("**`0x09` capacity/end**")
print(f"SPEC-04:196 says status walk before automaton: {spec04}")
print(f"RUNNERS.md:{runners_ln} automaton@{i_auto} precedes capacity/end@{i_end}: {0 <= i_auto < i_end}")
# durable-effect difference: with a live-tip journal the code (SUBJECT_ENDED first) writes the origin closure,
# whereas the RUNNERS.md order (RECOVERY_FORBIDDEN first, non-closing) writes none.
_inp = m["inputs"]
_v = pc.sv.Tier1Verifier(pinned_network="main", pinned_genesis=_inp["chain"]["genesis"],
                         operator_min_depth=_inp.get("operator_min_depth", 1),
                         trusted_origin_issuer_pins=_inp.get("trusted_origin_issuer_pins"), enforce_schemas=True)
_j = pc.sv.FencedJournal("cd" * 32, chain_scope=("main", _inp["chain"]["genesis"]))
_, _err = _v.verify_origin_and_status(copy.deepcopy(_inp["origin_bundle"]), pc.sv.ChainView(copy.deepcopy(_inp["chain"])), journal=_j)
print(f"with a live-tip FencedJournal: refusal={_err}, durable closures written={len(_j.closures)} (RUNNERS.md order: 0)")
confirmed = (
    r_ctrl == ("REFUSE", "RECOVERY_FORBIDDEN")
    and r_both == ("REFUSE", "SUBJECT_ENDED")
    and spec04
    and 0 <= i_auto < i_end
)
pc.verdict(
    confirmed,
    "code + SPEC-04:196 give SUBJECT_ENDED; RUNNERS.md:184 fixed order (0x0c/0x13 automaton -> 0x09 capacity/end) gives RECOVERY_FORBIDDEN",
)
