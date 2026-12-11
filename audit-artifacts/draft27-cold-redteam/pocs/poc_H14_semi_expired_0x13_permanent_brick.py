#!/usr/bin/env python3
"""PoC H-14 [Class I — HIGH]: Semi-expired Namecoin window (H == h_offer + D - 1) permanently bricks 0x13 VOLUNTARY_REBIND.

Citations:
  - Spec: spec/SPEC-02-ledger-and-names.md §2.1 (L51);
          spec/SPEC-04-origin-and-guardianship.md §6.1(2) (L248, L250, L257)
  - Impl: tools/seallink_verifier.py:7006 (_check_b2_onchain_invariant checks check_until_h >= last_h + D),
          tools/seallink_verifier.py:9211-9275 (unconditionally promotes B_2 and permanently kills B_1),
          tools/seallink_verifier.py:4319 (resolve_name live at H == h + D - 1)

Demonstrates:
  - Positive (Class I live exploit): On Namecoin mainnet (D=36000), B_2 executes T_offer at h=100
    (semi-expired at H=36099 where expires_in==1 and Namecoin Core nc28.0 consensus rejects any
    OP_NAME_UPDATE in block 36100 because isExpired(36100)==True). B_1 emits 0x13 at h_13=35955
    with delay_blocks=144 maturing at H=36099. Because 36099 < 36100, verify_origin_and_status
    unconditionally promotes B_2 (awaiting_activation=True) and permanently kills B_1
    (assert_binding_id=B_1 -> ORIGIN_BINDING_INVALID), while B_2 is consensus-impossible to
    activate in block 36100 -> permanent irreversible origin bricking under name_recovery.mode='none'.
  - Negative control: When maturity is H=36100 (h_13=35956, H == h_offer + D), _check_b2_onchain_invariant
    cleanly aborts pending_reb (outcome='aborted_b2_invalid') and B_1 survives!
"""
from __future__ import annotations

import copy
import sys

import seallink_ref as sl
import seallink_verifier as sv

MAIN_GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _mk_main_chain(tip_h: int, now: int = 1770000000) -> dict:
    tip_hash = sl.sha256(f"mblk-{tip_h}".encode()).hex()
    hs = sorted({100, 101, 102, 103, 104, 105, 35955, 35956, 36099, 36100, tip_h})
    blocks = {sl.sha256(f"mblk-{h}".encode()).hex(): h for h in hs if h <= tip_h}
    btimes = {str(h): now - 120 - max(0, tip_h - h) * 600 for h in blocks.values()}
    return {
        "network": "main",
        "genesis": MAIN_GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_memory",
        "tip_header_time": now - 60,
        "tip_first_sight": now - 50,
        "tip_median_time_past": now - 120,
        "credible_utc_interval": [now - 60, now + 60],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash, "now": now},
            "end": {"height": tip_h, "hash": tip_hash, "now": now},
        },
        "rebracket_tip": {
            "height": tip_h,
            "hash": tip_hash,
            "now": now,
            "header_time": now - 60,
            "first_sight": now - 50,
        },
        "blocks": blocks,
        "block_times": btimes,
        "names": {},
        "name_registrations": {},
        "txs": {},
        "manifests": {},
    }


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    sk_reg = sl.deterministic_privkey("h14-reg")
    pol_reg = {"kind": "key", "pk": sl.compressed_pubkey(sk_reg)}
    spk_reg, _ = sl.compile_script_policy(pol_reg)
    sk_rc = sl.deterministic_privkey("h14-rc")
    pk_rc = sl.xonly_pubkey(sk_rc)
    sk_subj = sl.deterministic_privkey("h14-subj")
    pol_subj = {"kind": "key", "pk": sl.compressed_pubkey(sk_subj)}
    spk_subj, _ = sl.compile_script_policy(pol_subj)
    pk_subj_init = sl.xonly_pubkey(sl.deterministic_privkey("h14-subj-init"))
    sk_b2 = sl.deterministic_privkey("h14-b2")
    pol_b2 = {"kind": "key", "pk": sl.compressed_pubkey(sk_b2)}
    spk_b2, _ = sl.compile_script_policy(pol_b2)
    sk_bs = sl.deterministic_privkey("h14-bs")
    pol_bs = {"kind": "key", "pk": sl.compressed_pubkey(sk_bs)}
    spk_bs, _ = sl.compile_script_policy(pol_bs)
    sk_ss = sl.deterministic_privkey("h14-ss")
    pol_ss = {"kind": "key", "pk": sl.compressed_pubkey(sk_ss)}
    spk_ss, _ = sl.compile_script_policy(pol_ss)

    ch = _mk_main_chain(tip_h=36100)
    reg_r = {"txid": "c0" * 32, "vout": 0}
    u_r0 = {
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"mblk-100").hex(),
        "op": "NAME_FIRSTUPDATE",
        "txid": "c0" * 32,
        "vout": 0,
        "owner_policy": pol_reg,
        "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output(
            "NAME_FIRSTUPDATE", spk_reg, name=b"id/reg14", rand=b"\x01" * 8, value=sl.jcs_encode({"link": {"cred": pk_rc}})
        ).hex(),
    }
    ch["names"]["id/reg14"] = {"registration": reg_r, "updates": [u_r0]}
    ch["name_registrations"]["id/reg14"] = [ch["names"]["id/reg14"]]

    f14, bs14, ss14, o14, bd14, b1_14, b2_14, reb14 = [
        sl.sha256(f"h14-{x}".encode()).hex() for x in ("f", "bs", "ss", "o", "bd", "b1", "b2", "reb")
    ]
    ch["txs"][f14] = {
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"mblk-100").hex(),
        "outputs": {"0": {"script_pubkey_hex": spk_bs.hex(), "value_sat": 10000}, "1": {"script_pubkey_hex": spk_b2.hex(), "value_sat": 10000}},
    }
    ch["txs"][bs14] = {
        "confirmed_height": 101,
        "block_hash": sl.sha256(b"mblk-101").hex(),
        "inputs": [sv.make_segwit_input(f14, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": spk_bs.hex(), "value_sat": 546, "spent_by_txid": bd14}},
    }
    ch["txs"][ss14] = {
        "confirmed_height": 101,
        "block_hash": sl.sha256(b"mblk-101").hex(),
        "inputs": [sv.make_segwit_input(f14, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": spk_ss.hex(), "value_sat": 546}},
    }
    op14 = {
        "binding_seal": {"script_policy": pol_bs, "txid": bs14, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": pol_subj},
        "genesis": MAIN_GENESIS,
        "issuer": {"name": "id/reg14", "owner_policy": pol_reg, "registration": reg_r, "role_policy": {"m": 1, "pks": [pk_rc]}},
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": "66" * 32,
        "status_seal": {"script_policy": pol_ss, "txid": ss14, "vout": 0},
        "subject_initial_key": pk_subj_init,
        "type": "seallink-origin/1",
    }
    oenv14 = sl.sign_envelope(op14, [sk_rc])
    oid14 = sl.object_id(op14)
    ch["txs"][o14] = {
        "confirmed_height": 102,
        "block_hash": sl.sha256(b"mblk-102").hex(),
        "inputs": [sv.make_segwit_input(f14, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(oenv14)).hex(), "value_sat": 0}},
    }
    b1_reg = {"txid": b1_14, "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": MAIN_GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": oid14,
        "owner_policy": pol_subj,
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    ch["txs"][bd14] = {
        "confirmed_height": 104,
        "block_hash": sl.sha256(b"mblk-104").hex(),
        "inputs": [sv.make_segwit_input(bs14, 0, witness_extra=[pol_bs["pk"]], prevout_script_pubkey_hex=spk_bs.hex())],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_14, reg_vout=0).hex(), "value_sat": 0}},
    }

    # B_2 T_offer at h_offer=100 (semi-expired at H=36099, consensus-expired in block 36100!)
    b2_reg = {"txid": b2_14, "vout": 0}
    b2_name_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk_b2, name=b"id/b2", rand=b"\x09" * 8, value=b"{}").hex()
    ch["txs"][b2_14] = {
        "version": 0x7100,
        "confirmed_height": 100,
        "block_hash": sl.sha256(b"mblk-100").hex(),
        "inputs": [sv.make_segwit_input(f14, 1, witness_extra=[pol_b2["pk"]], prevout_script_pubkey_hex=spk_b2.hex())],
        "outputs": {"0": {"script_pubkey_hex": b2_name_spk, "value_sat": 546}, "1": {"script_pubkey_hex": spk_b2.hex(), "value_sat": 546, "spent_by_txid": reb14}},
    }
    ch["names"]["id/b2"] = {
        "registration": b2_reg,
        "updates": [
            {
                "confirmed_height": 100,
                "block_hash": sl.sha256(b"mblk-100").hex(),
                "op": "NAME_FIRSTUPDATE",
                "txid": b2_14,
                "vout": 0,
                "owner_policy": pol_b2,
                "firstupdate_self_funded": True,
                "output_script_hex": b2_name_spk,
            }
        ],
    }
    ch["name_registrations"]["id/b2"] = [ch["names"]["id/b2"]]

    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": b2_14, "vout": 1},
        "delay_blocks": 144,
        "genesis": MAIN_GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid14,
        "owner_policy": pol_b2,
        "prev_binding_id": b1_id,
        "registration": b2_reg,
        "seq": 2,
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    opret_13 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_14, b2_reg_vout=0, delay_blocks=144).hex()
    b1_u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk_subj, name=b"id/b1", rand=b"\x03" * 8, value=sl.jcs_encode({"link": {"origin": oid14}})).hex()
    b1_u1_spk = sl.encode_name_output("NAME_UPDATE", spk_subj, name=b"id/b1", value=b"{}").hex()
    ch["txs"][b1_14] = {
        "version": 0x7100,
        "confirmed_height": 103,
        "block_hash": sl.sha256(b"mblk-103").hex(),
        "outputs": {"0": {"script_pubkey_hex": b1_u0_spk, "value_sat": 546}},
    }
    ch["txs"][reb14] = {
        "version": 0x7100,
        "confirmed_height": 35955,
        "block_hash": sl.sha256(b"mblk-35955").hex(),
        "inputs": [
            sv.make_segwit_input(b1_14, 0, witness_extra=[pol_subj["pk"]], prevout_script_pubkey_hex=b1_u0_spk),
            sv.make_segwit_input(b2_14, 1, witness_extra=[pol_b2["pk"]], prevout_script_pubkey_hex=spk_b2.hex()),
        ],
        "outputs": {"0": {"script_pubkey_hex": b1_u1_spk, "value_sat": 546}, "1": {"script_pubkey_hex": opret_13, "value_sat": 0}},
    }
    ch["names"]["id/b1"] = {
        "registration": b1_reg,
        "updates": [
            {
                "confirmed_height": 103,
                "block_hash": sl.sha256(b"mblk-103").hex(),
                "op": "NAME_FIRSTUPDATE",
                "txid": b1_14,
                "vout": 0,
                "owner_policy": pol_subj,
                "firstupdate_self_funded": True,
                "output_script_hex": b1_u0_spk,
            },
            {
                "confirmed_height": 35955,
                "block_hash": sl.sha256(b"mblk-35955").hex(),
                "op": "NAME_UPDATE",
                "txid": reb14,
                "vout": 0,
                "owner_policy": pol_subj,
                "prev_input": {"txid": b1_14, "vout": 0, "witness_policy": pol_subj, "sighash_bytes": [0x01]},
                "output_script_hex": b1_u1_spk,
                "opreturns": [{"vout": 1, "script_pubkey_hex": opret_13, "value_sat": 0}],
            },
        ],
    }
    ch["name_registrations"]["id/b1"] = [ch["names"]["id/b1"]]

    v = sv.Tier1Verifier("main", MAIN_GENESIS, trusted_origin_issuer_pins=[{"name": "id/reg14", "registration": reg_r}])
    ob = {"origin": oenv14, "origin_anchor_txid": o14, "name_binding": b1_obj, "name_binding_txid": bd14, "voluntary_rebind_bindings": [b2_obj]}

    # Positive exploit (Class I): Maturity H = 36099 = h_offer + 36000 - 1 (semi-expired, expires_in == 1)
    # promotes B_2 and permanently kills B_1 while B_2 is consensus-impossible to update in block 36100!
    st_b1, err_b1 = v.verify_origin_and_status(ob, sv.ChainView(ch), assert_binding_id=b1_id)
    assert st_b1 is None and err_b1 == "ORIGIN_BINDING_INVALID", f"expected B_1 permanently killed, got {(st_b1, err_b1)}"
    st_any, err_any = v.verify_origin_and_status(ob, sv.ChainView(ch))
    assert st_any is None and err_any == "ORIGIN_STATUS_INCOMPLETE", f"expected bricked awaiting_activation, got {(st_any, err_any)}"
    print("PASS [positive/Class I]: semi-expired 0x13 maturity H=36099 (h_offer+D-1) permanently kills B_1 (ORIGIN_BINDING_INVALID) and bricks origin in unactivatable awaiting_activation (ORIGIN_STATUS_INCOMPLETE)")

    # Negative control: Maturity H = 36100 = h_offer + 36000 (h_13 = 35956) cleanly aborts pending_reb
    # as aborted_b2_invalid and B_1 survives!
    ch_ctrl = copy.deepcopy(ch)
    ch_ctrl["txs"][reb14]["confirmed_height"] = 35956
    ch_ctrl["txs"][reb14]["block_hash"] = sl.sha256(b"mblk-35956").hex()
    ch_ctrl["names"]["id/b1"]["updates"][1]["confirmed_height"] = 35956
    ch_ctrl["names"]["id/b1"]["updates"][1]["block_hash"] = sl.sha256(b"mblk-35956").hex()
    st_c, err_c = v.verify_origin_and_status(ob, sv.ChainView(ch_ctrl), assert_binding_id=b1_id)
    assert err_c is None and st_c is not None
    assert st_c["voluntary_rebind_events"] == [{"candidate_id": b2_id, "outcome": "aborted_b2_invalid"}]
    print("PASS [negative control]: maturity H=36100 (h_offer+D) aborts as aborted_b2_invalid and B_1 survives")
    return 0


if __name__ == "__main__":
    sys.exit(main())
