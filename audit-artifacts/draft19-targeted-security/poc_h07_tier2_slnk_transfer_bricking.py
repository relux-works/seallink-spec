#!/usr/bin/env python3
"""PoC H-07 (HIGH): Tier-1 vs Tier-2 `SLNK` Parity Break & Permanent Tier-2 Name-Bricking
on Ownership Transfer (D19-DEC-9A, D19-DEC-3A).

SPEC-02 §3.3 mandates ONE unified authorship rule across Tier-1 and Tier-2: values and SLNK frames
(including malformed SLNK and 0x0b) on ownership transfers (owner_rotated=True, owner_authored=False)
are strictly inert and MUST NEVER brick the name.
Yet Tier-2 (`seallink_verifier.py:11105`) sets `slnk_authorized = prev_owner_sighash_all` on
NAME_UPDATE even when `owner_rotated == True`:
  - Tier-1 (`resolve_name`) ignores malformed SLNK on A -> B transfer -> ADMIT (Negative control);
  - Tier-2 (`verify_tier2_name_history_page`) rejects the exact same history -> TICKET_PROOF_INVALID
    permanently for Buyer B (Positive control 1);
  - Even on a valid 0x0b attached to A -> B transfer, Tier-1 records 0 breaks while Tier-2 emits
    `slnk_frame = 0x0b` (Positive control 2).

Refs:
  - tools/seallink_verifier.py:11104-11127 vs 2852-2858, 3065-3095
  - profiles/PROFILE-artifact-v1.md:71 vs spec/SPEC-02-ledger-and-names.md:139, 144-145, 250

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    v_t1 = sv.Tier1Verifier(require_jsonschema=True)
    k_seller = rm._kp("poc-h07-seller")
    k_buyer = rm._kp("poc-h07-buyer")
    p_seller = {"kind": "key", "pk": k_seller["comp"]}
    p_buyer = {"kind": "key", "pk": k_buyer["comp"]}

    # Malformed SLNK frame: reserved action 0x06 (OP_RETURN PUSH5 "SLNK\x06" PUSH2 0x01 0x00)
    bad_slnk = bytes.fromhex("6a05534c4e4b060100")

    # Build 3-tx regtest SPV history:
    #   Block 10: Seller A registers id/bought (NAME_FIRSTUPDATE)
    #   Block 11: Seller A transfers id/bought -> Buyer B (SIGHASH_ALL, owner_rotated=True) WITH bad_slnk!
    #   Block 12: Buyer B performs a clean owner-authored self-update (NAME_UPDATE)
    t0 = 1795220000
    pr1, hdr1 = bd11._build_synthetic_spv_proof(
        "h07-u1", p_seller, [k_seller["sk"]], "id/bought", "{}",
        op_kind="NAME_FIRSTUPDATE", block_height=10, block_time=t0,
    )
    pr2, hdr2 = bd11._build_synthetic_spv_proof(
        "h07-u2", p_seller, [k_seller["sk"]], "id/bought", "{}",
        op_kind="NAME_UPDATE", block_height=11, block_time=t0 + 60,
        prev_raw_override=bytes.fromhex(pr1["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr1),
        new_owner_pol=p_buyer, opreturns=[bad_slnk],
    )
    pr3, hdr3 = bd11._build_synthetic_spv_proof(
        "h07-u3", p_buyer, [k_buyer["sk"]], "id/bought", "{}",
        op_kind="NAME_UPDATE", block_height=12, block_time=t0 + 120,
        prev_raw_override=bytes.fromhex(pr2["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr2),
    )

    tx1_id = sl.parse_raw_tx(bytes.fromhex(pr1["tx_hex"]))["txid"]
    tx2_id = sl.parse_raw_tx(bytes.fromhex(pr2["tx_hex"]))["txid"]
    tx3_id = sl.parse_raw_tx(bytes.fromhex(pr3["tx_hex"]))["txid"]

    # Negative control (Tier-1): Exact same transfer with malformed SLNK is INERT on Tier-1 -> resolve_name ADMITS!
    spk_s = sl.compile_script_policy(p_seller)[0]
    spk_b = sl.compile_script_policy(p_buyer)[0]
    ch_t1_d = {
        "network": "main", "genesis": rm.GENESIS_MAIN, "tip_height": 100, "now": t0 + 300,
        "tip_header_time": t0 + 300, "tip_median_time_past": t0 + 200,
        "names": {
            "id/bought": {
                "registration": {"txid": tx1_id, "vout": 0},
                "updates": [
                    {"confirmed_height": 10, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_s, name=b"id/bought", rand=b"\x01" * 20, value=b"{}").hex(), "owner_policy": p_seller, "txid": tx1_id, "vout": 0},
                    {"confirmed_height": 11, "op": "NAME_UPDATE", "opreturn_hex": bad_slnk.hex(), "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_b, name=b"id/bought", value=b"{}").hex(), "owner_policy": p_buyer, "prev_input": {"sighash_bytes": [0x01], "txid": tx1_id, "vout": 0, "witness_policy": p_seller}, "txid": tx2_id, "vout": 0},
                    {"confirmed_height": 12, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_b, name=b"id/bought", value=b"{}").hex(), "owner_policy": p_buyer, "prev_input": {"sighash_bytes": [0x01], "txid": tx2_id, "vout": 0, "witness_policy": p_buyer}, "txid": tx3_id, "vout": 0},
                ],
            }
        },
        "txs": {tx2_id: {"confirmed_height": 11, "opreturn_hex": bad_slnk.hex(), "outputs": {}}},
    }
    nrec_t1, err_t1 = v_t1.resolve_name("id/bought", sv.ChainView(rm.normalize_chain_fixture(ch_t1_d)), expected_owner_policy=p_buyer)
    assert err_t1 is None and nrec_t1 is not None, (nrec_t1, err_t1)
    print("[NEG] Tier-1 resolve_name ignores malformed SLNK on A->B ownership transfer: ADMIT")

    # Positive control 1 (Tier-2): Exact same history is PERMANENTLY BRICKED on Tier-2!
    pg_bad = bd13._mk_t2_page(
        "id/bought", [pr1, pr2, pr3],
        registration={"txid": tx1_id, "vout": 0},
        headers=[{"header_hex": hdr1.hex(), "height": 10}, {"header_hex": hdr2.hex(), "height": 11}, {"header_hex": hdr3.hex(), "height": 12}],
        has_more=False,
    )
    v_t2 = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=pg_bad["genesis"],
        enabled_modules={"core", "artifact-notarization"},
        require_jsonschema=True,
    )
    res_t2 = v_t2.verify_tier2_name_history_page(pg_bad, expected_owner_policy=p_buyer, current_time=t0 + 200)
    assert res_t2.verdict == "REFUSE" and res_t2.refusal_code == "TICKET_PROOF_INVALID", res_t2
    print(f"[POS-1] Tier-2 verify_tier2_name_history_page PERMANENTLY BRICKED id/bought: {res_t2.verdict} {res_t2.refusal_code}")

    # Positive control 2 (Tier-2 vs Tier-1 0x0b parity divergence on ownership transfer):
    op0b_valid = sl.encode_opreturn(0x0B, rm._h32("h07-0b-comm"), h_c=10)
    pr2_0b, hdr2_0b = bd11._build_synthetic_spv_proof(
        "h07-u2-0b", p_seller, [k_seller["sk"]], "id/bought", "{}",
        op_kind="NAME_UPDATE", block_height=11, block_time=t0 + 60,
        prev_raw_override=bytes.fromhex(pr1["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr1),
        new_owner_pol=p_buyer, opreturns=[op0b_valid],
    )
    pr3_0b, hdr3_0b = bd11._build_synthetic_spv_proof(
        "h07-u3-0b", p_buyer, [k_buyer["sk"]], "id/bought", "{}",
        op_kind="NAME_UPDATE", block_height=12, block_time=t0 + 120,
        prev_raw_override=bytes.fromhex(pr2_0b["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr2_0b),
    )
    pg_0b = bd13._mk_t2_page(
        "id/bought", [pr1, pr2_0b, pr3_0b],
        registration={"txid": tx1_id, "vout": 0},
        headers=[{"header_hex": hdr1.hex(), "height": 10}, {"header_hex": hdr2_0b.hex(), "height": 11}, {"header_hex": hdr3_0b.hex(), "height": 12}],
        has_more=False,
    )
    res_t2_0b = v_t2.verify_tier2_name_history_page(pg_0b, expected_owner_policy=p_buyer, current_time=t0 + 200)
    assert res_t2_0b.verdict == "ADMIT", res_t2_0b
    u2_t2 = res_t2_0b.details["verified_updates"][1]
    assert u2_t2["owner_authored"] is False and u2_t2.get("slnk_frame", {}).get("action") == "0x0b", u2_t2
    # On Tier-1 with identical 0x0b on transfer, _compromised_breaks is empty (ignored!):
    ch_t1_0b = ch_t1_d.copy()
    ch_t1_0b["names"]["id/bought"]["updates"][1]["opreturn_hex"] = op0b_valid.hex()
    ch_t1_0b["txs"][tx2_id]["opreturn_hex"] = op0b_valid.hex()
    nrec_t1_0b, _ = v_t1.resolve_name("id/bought", sv.ChainView(rm.normalize_chain_fixture(ch_t1_0b)), expected_owner_policy=p_buyer)
    assert len(nrec_t1_0b.get("_compromised_breaks", [])) == 0
    print(f"[POS-2] 0x0b on A->B transfer: Tier-1 breaks=0 (inert) vs Tier-2 emitted slnk_frame={u2_t2['slnk_frame']['action']} (owner_authored={u2_t2['owner_authored']})")

    print("PASS: H-07 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
