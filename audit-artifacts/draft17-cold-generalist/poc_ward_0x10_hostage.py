#!/usr/bin/env python3
"""PoC: for a WARD origin in State 1/2, the SL-ORIG-014 0x10 "live-owner" veto over governed
0x0c recovery is held by whoever controls the ward's NAME keys, independent of guardian-slot
authority.  The only lockout is State 3 (capacity/1 confirmed or calendar majority reached):
  spec/SPEC-04-origin-and-guardianship.md:202  ("PROVIDED the origin was NOT in State 3 ...")
  tools/seallink_verifier.py:5182-5246  (_check_0x10_at_h has no slot/roster/halt condition)

Construction: start from trace-02 branch A (vectors/trace-02-guardian-succession-assent.json),
a `person` ward with one active guardian slot after the 0x0f roster (retain_active slot 1).
We add a disposer HALT of that active slot at h=750300 (active either_of_2 -> vacant both_of_2,
SPEC-04 §3.4 item 4) BEFORE the institution's 0x0c at h=750400, so that at the time of the 0x10
(h=750500) NO party holds any guardian authority.  The 2-of-3 name-key holders of id/child-leo
still cancel the disposer+arbiter recovery and B1 is restored; the recovery seal continues, so
the identical veto can be repeated against every later 0x0c.  For an AGENT ward (no calendar
majority) this never ends: the institution's only exits are capacity/1 (emancipation) or
end/1 (termination).
Run: python3 audit-artifacts/draft17-cold-generalist/poc_ward_0x10_hostage.py
"""
import copy, hashlib, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl          # noqa: E402
import seallink_verifier as sv     # noqa: E402

t2 = json.loads((ROOT / "vectors/trace-02-guardian-succession-assent.json").read_text())
nr = t2["name_recovery_positive_traces"]
ba = nr["branch_a_timely_0x10_cancel_restores_b1"]
ob = {  # identical to tools/speclint.py:353-370 + recovery candidate, as executed by CI
    "origin": t2["origin"]["object"], "origin_anchor_txid": t2["origin_anchor_txid"],
    "name_binding": t2["name_binding"]["object"], "name_binding_txid": t2["name_binding_txid"],
    "guardian_records": [t2["stage_0_initial_activation"]["guardian_record"]["object"],
                         t2["stage_1_appointment"]["guardian_record"]["object"]],
    "guardian_assents": [t2["stage_0_initial_activation"]["guardian_assent"]["object"],
                         t2["stage_1_appointment"]["guardian_assent"]["object"]],
    "roster_records": [t2["roster_transition"]["roster_record"]["object"]],
    "initial_guardian_disclosures": {"1": t2["initial_guardian_1_disclosure"]},
    "opened_majority_unix": t2["majority_disclosure"]["majority_obj"]["majority_unix"],
    "majority_salt_hex": t2["majority_disclosure"]["salt_hex"],
    "recovery_bindings": [nr["candidate_b2"]["object"]],
}
v = sv.Tier1Verifier(trusted_origin_issuer_pins=t2.get("trusted_origin_issuer_pins"), require_jsonschema=True)
b1_id = sl.object_id(t2["name_binding"]["object"])
b2_id = sl.object_id(nr["candidate_b2"]["object"])

def run(cs):
    st, err = v.verify_origin_and_status(ob, sv.ChainView(cs))
    _, err_b2 = v.verify_origin_and_status(ob, sv.ChainView(cs), assert_binding_id=b2_id)
    return st, err, err_b2

base_st, base_err, base_b2 = run(ba["chain_state"])
print("baseline branch A (1 active guardian):", "B1 restored" if base_err is None and sl.object_id(base_st["binding"]) == b1_id else (base_err,), "| B2:", base_b2)

# Add disposer halt of the only active slot (53ec90f5..:0) at h=750300 -> fresh vacant both_of_2 at vout 0.
cs = copy.deepcopy(ba["chain_state"])
active_txid = t2["stage_2_activation"]["activation_txid"]
vacant_spk = cs["txs"][t2["stage_0_initial_activation"]["halt_txid"]]["outputs"]["0"]["script_pubkey_hex"]
halt_txid = hashlib.sha256(b"poc-disposer-halt-active-slot").hexdigest()
halt_blk = hashlib.sha256(b"poc-block-750300").hexdigest()
cs["txs"][active_txid]["outputs"]["0"]["spent_by_txid"] = halt_txid
cs["txs"][halt_txid] = {"block_hash": halt_blk, "block_time": 1795400000, "confirmed_height": 750300,
                        "outputs": {"0": {"script_pubkey_hex": vacant_spk}}}
cs["blocks"][halt_blk] = 750300
st, err, err_b2 = run(cs)
slot_states = {k: s["state"] for k, s in (st or {}).get("slots", {}).items()}
print("guardian slot states at tip after halt:", slot_states)
restored = err is None and st is not None and sl.object_id(st["binding"]) == b1_id
print("after disposer halt (0 active guardians):", "B1 restored" if restored else (st, err), "| institutional B2:", err_b2)
if restored:
    print("continued recovery seal:", st["active_recovery_seal"], "(live -> veto repeatable)")
cancel = [u for u in cs["names"]["id/child-leo"]["updates"] if (u.get("opreturn_hex") or "").startswith("6a05534c4e4b10")][0]
print(f"0x10 signer: id/child-leo name owner_policy {cancel['owner_policy']['m']}-of-{len(cancel['owner_policy']['pks'])} multisig, h={cancel['confirmed_height']}")
if restored and err_b2 == "RECOVERY_FORBIDDEN" and slot_states and all(x != "active" for x in slot_states.values()):
    print("\nCONFIRMED: with zero active guardians, name-key holders still veto governed 0x0c recovery of a ward.")
    sys.exit(1)
print("not reproduced")
