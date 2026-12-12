#!/usr/bin/env python3
"""S3-H01: custodians copy the adult's Path-2 target script onto the binding they still hold and
turn a court-ordered emancipation into GUARDIAN_TRANSFER_PENDING.

Class: I (spec + reference: rule (1) of SPEC-04:195 is applied to a script the guardians merely
          *received*, which proves nothing about who knows the key)
Severity: LOW (bounded griefing: one owner-authored transfer inside [h_rec, h_promo) defeats ONE
          Path-2 recovery; the custodians give up B_1 in the process, a second governed recovery
          to a fresh key emancipates, and the trick cannot be repeated because only the binding
          superseded at a promotion is recorded.  The Phase-1 claim "permanently in State 3" is
          refuted.)

Claim
-----
SPEC-04:195 makes the emancipated owner_policy disjoint from "every guardian-controlled policy on
every binding through handover, including rotations after the trigger" and rule (1) refuses
GUARDIAN_TRANSFER_PENDING whenever HASH160(02|03|04 || x) equals a P2WPKH/P2PKH h20 seen on such a
binding.  The reference records every update of the binding superseded at h_promo
(_record_guardian_history(prev, h_promo)) without `before_trigger`, so a transfer of B_1 TO the
subject's fresh target script R = P2WPKH(HASH160(K)) at h in [h_rec, h_promo) makes K "guardian
controlled".
PoC (base: pinned vector d10-h5-post-majority-0x0c-handover-admits-autonomous; B_1 = id/child-leo
held by a 2-of-3 custodian multisig; post-majority recovery T_rec at 749600 onto id/child-leo-rec
(owner K); h_promo = 749744; self-update at 749602):
  [defect ] custodians transfer B_1 -> 0014||HASH160(K) at 749650   -> GUARDIAN_TRANSFER_PENDING
  [control] custodians transfer B_1 -> P2WPKH of an unrelated key   -> ADMIT_AUTONOMOUS
  [control] same copy but confirmed after h_promo (749800)          -> ADMIT_AUTONOMOUS
  [bounded] defect chain + second governed recovery 749900 -> fresh K2 (id/child-leo-rec2) with a
            self-update -> ADMIT_AUTONOMOUS (custodians no longer hold any binding of the origin)

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:195 (disjointness rule (1), "Exclude ... fresh
  subject-controlled recovery target"), :39 and :195 (stated goal: refusal at majority can never
  permanently lock a ward's identity)
Code anchors
  tools/seallink_verifier.py:8697-8702  (_promote_pending_rec records the superseded binding through h_promo)
  tools/seallink_verifier.py:8003-8027  (unknown P2WPKH -> pre_trigger_pkh20s)
  tools/seallink_verifier.py:7017-7034  (_pks_disjoint_from_h20s) and :7120-7129 (Case 1 refuses on match)

Proposed minimal fix
  Apply rule (1) only to h20 values on outputs created while the binding's *own* owner policy was
  guardian-controlled and that were later SPENT by that holder (proving key knowledge), or exclude
  post-h_rec transfers whose script equals the Path-2 target's script; otherwise document the
  one-shot griefing and that a second recovery to a never-exposed key resolves it.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S3-H01"
CASE_ID = "d10-h5-post-majority-0x0c-handover-admits-autonomous"
B1 = "id/child-leo"
DUMMY_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def h32(label: str) -> str:
    return sl.sha256(("audit-s3-h01:" + label).encode()).hex()


def jcs_bytes(obj) -> bytes:
    b = sl.jcs_encode(obj)
    return b if isinstance(b, bytes) else b.encode()


def add_block(ch: dict, h: int, label: str) -> str:
    bh = h32("blk:" + label)
    ch["blocks"][bh] = h
    return bh


def append_update(ch: dict, name: str, *, new_policy: dict, value_obj: dict, height: int, label: str, block_time: int) -> None:
    """Owner-authored SIGHASH_ALL update (transfer when new_policy differs from the previous policy)."""
    rec = ch["names"][name]
    prev = rec["updates"][-1]
    prev_pol = prev["owner_policy"]
    m = prev_pol.get("m", 1) if prev_pol.get("kind") == "multisig" else 1
    trailing = bytes.fromhex(new_policy["spk_hex"]) if new_policy.get("kind") == "unknown_unspent_spk" \
        else sl.compile_script_policy(new_policy)[0]
    txid, bh = h32("tx:" + label), add_block(ch, height, label)
    script = sl.encode_name_output("NAME_UPDATE", trailing, name=name.encode(), value=jcs_bytes(value_obj)).hex()
    prev_out = ch["txs"][prev["txid"]]["outputs"][str(prev["vout"])]
    prev_out["spent_by_txid"] = txid
    wit = ([""] + [DUMMY_SIG] * m + ["00"]) if prev_pol.get("kind") == "multisig" else [DUMMY_SIG, prev_pol["pk"]]
    ch["txs"][txid] = {"block_hash": bh, "block_time": block_time, "confirmed_height": height, "version": 0x7100,
                       "inputs": [{"prev_txid": prev["txid"], "prev_vout": prev["vout"], "script_sig_hex": "",
                                   "prevout_script_pubkey_hex": prev_out["script_pubkey_hex"], "witness": wit}],
                       "outputs": {"0": {"script_pubkey_hex": script, "value_sat": 1000000}}}
    rec["updates"].append({"block_hash": bh, "block_time": block_time, "confirmed_height": height, "op": "NAME_UPDATE",
                           "output_script_hex": script, "owner_policy": new_policy, "txid": txid, "version": 0x7100, "vout": 0,
                           "prev_input": {"sighash_bytes": [1] * m, "txid": prev["txid"], "vout": prev["vout"],
                                          "witness_policy": prev_pol}})


def p2wpkh_unknown(pk: str) -> dict:
    return {"kind": "unknown_unspent_spk", "spk_hex": "0014" + sl.hash160(bytes.fromhex(pk)).hex()}


def add_second_recovery(inp: dict, name2: str = "id/child-leo-rec2", h_fu: int = 749890, h_rec2: int = 749900) -> None:
    """disposer+arbiter spend the recovery continuation again, onto a fresh self-funded registration (owner K2)."""
    ch, ob = inp["chain"], inp["origin_bundle"]
    op = ob["origin"]["payload"]
    oid = sl.object_id(op)
    b2json = ob["recovery_bindings"][0]
    k2 = sl.compressed_pubkey(sl.deterministic_privkey("audit-s3-h01:k2-adult"))
    pol2 = {"kind": "key", "pk": k2}
    spk2 = sl.compile_script_policy(pol2)[0]
    nn_txid, reg_txid = h32("r2-nn"), h32("r2-fu")
    nn_script = sl.encode_name_output("NAME_NEW", spk2, hash20=bytes(20)).hex()
    fu_script = sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=name2.encode(), rand=bytes(20),
                                      value=jcs_bytes({"link": {"origin": oid}})).hex()
    ch["txs"][nn_txid] = {"block_hash": add_block(ch, h_fu - 12, "r2-nn"), "confirmed_height": h_fu - 12,
                          "block_time": 2000000300, "version": 0x7100,
                          "inputs": [{"prev_txid": h32("r2-fund"), "prev_vout": 0, "prevout_script_pubkey_hex": spk2.hex(),
                                      "script_sig_hex": "", "witness": [DUMMY_SIG, k2]}],
                          "outputs": {"0": {"script_pubkey_hex": nn_script, "spent_by_txid": reg_txid, "value_sat": 1000000}}}
    bh_fu = add_block(ch, h_fu, "r2-fu")
    ch["txs"][reg_txid] = {"block_hash": bh_fu, "confirmed_height": h_fu, "block_time": 2000000400, "version": 0x7100,
                           "inputs": [{"prev_txid": nn_txid, "prev_vout": 0, "prevout_script_pubkey_hex": nn_script,
                                       "script_sig_hex": "", "witness": [DUMMY_SIG, k2]}],
                           "outputs": {"0": {"script_pubkey_hex": fu_script, "value_sat": 1000000}}}
    ch["names"][name2] = {"registration": {"txid": reg_txid, "vout": 0}, "updates": [{
        "block_hash": bh_fu, "block_time": 2000000400, "confirmed_height": h_fu, "firstupdate_self_funded": True,
        "op": "NAME_FIRSTUPDATE", "output_script_hex": fu_script, "owner_policy": pol2, "txid": reg_txid, "vout": 0}]}
    b3 = {"binding_mode": "recovery", "genesis": op["genesis"], "name": name2, "network": op["network"],
          "next_recovery_policy": b2json["next_recovery_policy"], "next_recovery_vout": 0, "origin_id": oid,
          "owner_policy": pol2, "registration": {"txid": reg_txid, "vout": 0}, "seq": 3,
          "supersedes_binding_id": sl.object_id(b2json), "type": "seallink-name-binding/1"}
    ob["recovery_bindings"].append(b3)
    rs = op["name_recovery"]["recovery_seal"]
    trec1 = ch["txs"][rs["txid"]]["outputs"][str(rs["vout"])]["spent_by_txid"]
    cont = ch["txs"][trec1]["outputs"]["0"]
    trec2 = h32("trec2")
    cont["spent_by_txid"] = trec2
    ch["txs"][trec2] = {"block_hash": add_block(ch, h_rec2, "trec2"), "confirmed_height": h_rec2, "block_time": 2000000500,
                        "inputs": [{"prev_txid": trec1, "prev_vout": 0, "prevout_script_pubkey_hex": cont["script_pubkey_hex"],
                                    "script_sig_hex": "", "witness": list(ch["txs"][trec1]["inputs"][0]["witness"])}],
                        "outputs": {"0": {"script_pubkey_hex": cont["script_pubkey_hex"]},
                                    "1": {"script_pubkey_hex": sl.encode_opreturn(0x0C, sl.object_id(b3), reg_txid_hex=reg_txid,
                                                                                  reg_vout=0).hex(), "value_sat": 0}}}
    ch["block_times"][str(h_rec2)] = 2000000500
    ch["block_times"][str(h_rec2 + 144)] = 2000000590
    append_update(ch, name2, new_policy=pol2, value_obj={"link": {"origin": oid}}, height=h_rec2 + 5,
                  label="r2-self", block_time=2000000505)
    inp["expect_active_name"] = name2


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    rec_binding = base["inputs"]["origin_bundle"]["recovery_bindings"][0]
    K = rec_binding["owner_policy"]["pk"]
    unrelated = sl.compressed_pubkey(sl.deterministic_privkey("audit-s3-h01:unrelated"))

    def copy_script(pk: str, h: int, bt: int) -> dict:
        c = copy.deepcopy(base)
        append_update(c["inputs"]["chain"], B1, new_policy=p2wpkh_unknown(pk), value_obj={}, height=h,
                      label=f"xfer{h}{pk[:6]}", block_time=bt)
        return c

    ok = True
    r = bss.execute_security_case(copy.deepcopy(base))
    print(f"[base   ] pinned vector: {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)
    blocked = copy_script(K, 749650, 2000000060)
    r = bss.execute_security_case(copy.deepcopy(blocked))
    print(f"[defect ] custodians transfer B_1 -> P2WPKH(HASH160(K)) at 749650 (inside [h_rec, h_promo)): {r}")
    ok &= r == ("REFUSE", "GUARDIAN_TRANSFER_PENDING")
    r = bss.execute_security_case(copy_script(unrelated, 749650, 2000000060))
    print(f"[control] same transfer to an unrelated key: {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)
    r = bss.execute_security_case(copy_script(K, 749800, 2000000100))
    print(f"[control] same copy confirmed after h_promo (749800): {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)
    add_second_recovery(blocked["inputs"])
    r = bss.execute_security_case(blocked)
    print(f"[bounded] blocked chain + second governed recovery to a fresh key K2: {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    if ok:
        print("One custodian transfer defeats one Path-2 emancipation; a second recovery to a never-exposed key succeeds.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
