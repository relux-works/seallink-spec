"""D1 PoC (SBUG-009): Phase 3 same-height 0x0c intercept vs 0x10 tie rule, and Phase-4b eligibility of the
intercept-opened pending_rec.

Start: S1 `d11-0x13-0x0c-intercept-phase3-wins-no-burn` (0x13 on id/alice-v1 @749600, 0x0c intercept @749620,
B_rec id/alice-rec promoted; pinned ADMIT_AUTONOMOUS, expect_active_name=id/alice-rec, last rebind=intercepted_by_0x0c).
We add ONE owner-authored SIGHASH_ALL NAME_UPDATE on B_1 at the same height 749620 carrying an 0x10 frame:
  V1: 0x10(cand_13)   -> SPEC-04:262 tie rule: 0x0c intercept first, 0x10 on the intercepted pending_reb is moot
                          => identical outcome to the base row (ADMIT, alice-rec, intercepted_by_0x0c, zero extra events)
  V3: control - V1 without the 0x0c spend  -> the same 0x10 must cancel the 0x13 (proves the crafted 0x10 is valid)
  V4: V1 with a BURNING 0x0c (no continuation output) -> pending_reb stays open and the 0x10 still cancels it
  V2: 0x10(cand_0c)   -> SBUG-009 clause: new pending_rec "eligible for Phase-4b same-block 0x10" (code cancels it,
                          B_1 stays); SPEC-04:264 Phase 4b bullet scopes 4b to "transitions opened in Phase 4" (the
                          intercept-opened pending_rec is opened in Phase 3) => text admits two answers.
RESULT: CONFIRMED iff V1 == base (tie rule implemented as written), V3 cancels, and V2 shows the code cancelling the
Phase-3-opened pending_rec (i.e. the Phase-4b bullet wording is the divergent passage).
"""
import copy
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

idx, base = pc.case("S1", "d11-0x13-0x0c-intercept-phase3-wins-no-burn")
ch0 = base["inputs"]["chain"]
B1 = "id/alice-v1"
u13 = ch0["names"][B1]["updates"][-1]
assert u13["confirmed_height"] == 749600 and u13["opreturn_hex"].startswith("6a05534c4e4b134a01")
cand_13 = u13["opreturn_hex"][18:18 + 64]
tx0c_id = next(t for t in ch0["txs"] if t.startswith("b34e7a22"))
tx0c = ch0["txs"][tx0c_id]
op0c = next(o["script_pubkey_hex"] for o in tx0c["outputs"].values() if o["script_pubkey_hex"].startswith("6a05534c4e4b0c4601"))
cand_0c = op0c[18:18 + 64]
H, BH, BT = tx0c["confirmed_height"], tx0c["block_hash"], tx0c["block_time"]


def add_0x10(case, cand, label):
    c = copy.deepcopy(case)
    ch = c["inputs"]["chain"]
    txid = hashlib.sha256(label.encode()).hexdigest()
    frame = "6a05534c4e4b1022" + "01" + cand + "00"
    name_spk = ch["txs"][u13["txid"]]["outputs"][str(u13["vout"])]["script_pubkey_hex"]
    ch["txs"][u13["txid"]]["outputs"][str(u13["vout"])]["spent_by_txid"] = txid
    ch["txs"][txid] = {
        "block_hash": BH, "block_time": BT, "confirmed_height": H, "version": 28928,
        "inputs": [{"prev_txid": u13["txid"], "prev_vout": u13["vout"], "prevout_script_pubkey_hex": name_spk,
                    "script_sig_hex": "", "witness": ["30440220" + "11" * 32 + "0220" + "22" * 32 + "01",
                                                      u13["owner_policy"]["pk"]]}],
        "outputs": {"0": {"script_pubkey_hex": name_spk, "value_sat": 1000000},
                    "1": {"script_pubkey_hex": frame, "value_sat": 0}},
    }
    ch["names"][B1]["updates"].append({
        "block_hash": BH, "block_time": BT, "confirmed_height": H, "op": "NAME_UPDATE", "opreturn_hex": frame,
        "output_script_hex": u13["output_script_hex"], "owner_policy": copy.deepcopy(u13["owner_policy"]),
        "prev_input": {"sighash_bytes": [1], "txid": u13["txid"], "vout": u13["vout"],
                       "witness_policy": copy.deepcopy(u13["owner_policy"])},
        "txid": txid, "vout": 0,
    })
    return c


r0 = pc.run(base)
v1 = add_0x10(base, cand_13, "d1-sbug009-0x10-on-pending-reb")
r1 = pc.run(v1)
v3 = copy.deepcopy(v1)  # control: drop the 0x0c spend of the recovery seal
rs = base["inputs"]["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
v3["inputs"]["chain"]["txs"][rs["txid"]]["outputs"][str(rs["vout"])].pop("spent_by_txid", None)
v3["inputs"]["chain"]["txs"].pop(tx0c_id)
v3["inputs"]["expect_active_name"] = B1
v3["inputs"]["expect_rebind_outcome"] = "cancelled_restored"
r3 = pc.run(v3)
v4 = copy.deepcopy(v1)  # burn branch: 0x0c spend without its single continuation output -> recovery_burned
v4_tx = v4["inputs"]["chain"]["txs"][tx0c_id]
for k in [k for k, o in v4_tx["outputs"].items() if not o["script_pubkey_hex"].startswith("6a")]:
    v4_tx["outputs"].pop(k)
v4["inputs"]["expect_active_name"] = B1
v4["inputs"]["expect_rebind_outcome"] = "cancelled_restored"
v4["inputs"]["expect_recovery_burned"] = True
r4 = pc.run(v4)
v2 = add_0x10(base, cand_0c, "d1-sbug009-0x10-on-new-pending-rec")
v2_b1 = copy.deepcopy(v2)
v2_b1["inputs"]["expect_active_name"] = B1
v2_b1["inputs"]["expect_recovery_outcome"] = "cancelled_restored"
r2, r2_b1 = pc.run(v2), pc.run(v2_b1)
print(f"S1:{idx} base                                         : {r0}")
print(f"V1 +0x10(cand_13)@{H} (tie rule: moot)               : {r1}")
print(f"V3 control: V1 without 0x0c (0x10 must cancel 0x13)   : {r3}")
print(f"V4 burn branch: V1 with burning 0x0c (0x10 executes): {r4}")
print(f"V2 +0x10(cand_0c)@{H}, pinned expectations (alice-rec): {r2}")
print(f"V2 checked against B_1-kept / cancelled_restored      : {r2_b1}")
ok_tie = r1 == r0 == ("ADMIT_AUTONOMOUS", None) and r3 == ("ADMIT_AUTONOMOUS", None) and r4 == ("ADMIT_AUTONOMOUS", None)
p4b = pc.text_has("spec/SPEC-04-origin-and-guardianship.md", "against transitions opened in Phase 4 (enforcing", 264)
clause = pc.text_has("spec/SPEC-04-origin-and-guardianship.md", "(eligible for Phase-4b same-block `0x10` on the new `pending_rec`)", 262)
print(f"tie rule implemented as written: {ok_tie}; Phase-4b bullet scope 'opened in Phase 4': {p4b}; SBUG-009 eligibility clause: {clause}")
pc.verdict(ok_tie and r2_b1 == ("ADMIT_AUTONOMOUS", None) and r2 != r0 and p4b and clause,
           "tie rule OK; but the code cancels a Phase-3 (intercept) pending_rec in Phase 4b, which the SPEC-04 Phase 4b "
           "bullet (scoped to Phase-4-opened transitions) does not allow")
