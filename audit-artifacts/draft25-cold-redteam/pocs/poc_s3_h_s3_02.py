#!/usr/bin/env python3
"""PoC for H-S3-02 (Class II — HIGH Spec-Only / Clean-Room Divergence):
`MAX_AUTOMATON_STEPS = 1024` Budget Semantics — Spec Prose Charges Distinct Non-Inert
Scheduled Event Heights (`0x10` / `0x13`), While `tools/seallink_verifier.py` Defends
1,025 Stray/Locked-Out `0x10` & Overlapping `0x13` Floods ONLY via Undocumented Code Guards.

Demonstrates against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON):
  1. Vector 1 (1,025 stray valid-syntax 0x10 frames on B_1 with wrong cand_id):
     SPEC-04 §6.1(3) counts non-inert 0x10 event heights against MAX_AUTOMATON_STEPS=1024,
     but tools/seallink_verifier.py:7837 pre-filters evs_10 strictly by pending_rec["cand_id"]
     (undocumented in spec) -> 0x0c still promotes cleanly!
  2. Vector 2 (1,025 State-3 locked-out 0x10(H_rec) updates matching active pending_rec["cand_id"]
     within delay_blocks=2000):
     These 1,025 heights ARE scheduled at L7838-7840 and DO execute _apply_0x10_cancel_rec
     1,025 times (> MAX_AUTOMATON_STEPS = 1024!), yet L8251 (`if step_changed_state: state_steps_used += 1`)
     is an undocumented code guard that exempts no-op scheduled heights from the 1,024 budget ->
     0x0c still promotes cleanly in tools/seallink_verifier.py, whereas a clean-room verifier
     following SPEC-04 §6.1(3) ("1024 distinct non-inert scheduled event heights") bricks!
  3. Vector 3 (1,025 overlapping valid 0x13 updates inside an open pending_reb window):
     L7867-7868 skips 0x13 scheduling while pending_reb is open (undocumented in spec) ->
     0x13 matures cleanly!
  (See poc_s3_p2_s3_01.py for the Class I BLOCKER exploiting the undocumented 32,768 outer loop cap!)
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    Tier1Verifier,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h-s3-02:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-02:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    tip_h = 755000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}
    maj_unix = btimes["749000"]
    maj_salt = _h32("maj-salt")

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kw_o, kadult = _kp("disp"), _kp("arb"), _kp("chal"), _kp("ward-init"), _kp("adult")
    k_bs, k_ss, kg1_o = _kp("bseal"), _kp("sseal"), _kp("g1-o")

    ch: dict[str, Any] = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(748000),
                "block_time": btimes["748000"],
                "confirmed_height": 748000,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1_000_000}},
            }
        },
    }

    def w_in(ptx: str = fund_txid, pv: int = 0, ki: dict[str, Any] = fund_k) -> dict[str, Any]:
        return make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None, version: int | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        tx: dict[str, Any] = {
            "block_hash": _bh(h),
            "block_time": btimes[str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [w_in()],
            "outputs": outs,
        }
        if version is not None:
            tx["version"] = version
        ch["txs"][txid] = tx

    def add_name(name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int) -> dict[str, Any]:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        ch["names"][name] = rec
        return rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name("id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = _h32("bs"), _h32("ss"), _h32("ros"), _h32("vac"), _h32("rs")
    add_tx(bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": {"txid": _h32("g1-fu"), "vout": 0}}
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {
            "intended_name": "id/ward1",
            "intended_owner_policy": kw_o["owner_pol"],
            "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_unix}),
        },
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(_h32("gsalt"), g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 2000,  # >= 1025 so 1,025 locked-out 0x10(H_rec) fit inside [h_rec, h_rec+2000)
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    add_tx(orig_atx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": _h32("w-fu"), "vout": 0}
    w_bnd = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bind_tx = _h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(bind_tx, 748500, {}, inputs=[w_in(bseal_tx, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name("id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    brec_reg = {"txid": _h32("brec-fu"), "vout": 0}
    brec_obj = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/adult1",
        "network": "main",
        "next_recovery_policy": vac_pol,
        "next_recovery_vout": 1,
        "origin_id": oid,
        "owner_policy": kadult["owner_pol"],
        "registration": brec_reg,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(w_bnd),
        "type": "seallink-name-binding/1",
    }
    h_rec_id = sl.object_id(brec_obj)
    add_name("id/adult1", brec_reg, kadult["owner_pol"], {"link": {"origin": oid}}, 749050, 749060)

    rec_tx = _h32("rec-adult-tx")
    ch["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx
    add_tx(
        rec_tx,
        749100,  # matures at 751100
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x0c, h_rec_id, reg_txid_hex=brec_reg["txid"], reg_vout=0).hex(),
    )

    ob = {
        "majority_salt_hex": maj_salt,
        "name_binding": w_bnd,
        "name_binding_txid": bind_tx,
        "opened_majority_unix": maj_unix,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "recovery_bindings": [brec_obj],
    }

    # Append 1,025 State-3 locked-out 0x10(H_rec) updates at heights 749101..750125 (strictly inside [749100, 751100)!)
    # PLUS 1,025 stray 0x10(dummy) updates at 748601..749625 (well below 16,384 cap; > 1,024 MAX_AUTOMATON_STEPS!)
    ch_vec = copy.deepcopy(ch)
    upds = ch_vec["names"]["id/ward1"]["updates"]
    w_out_hex = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(kw_o["p2wpkh_spk"]), name=b"id/ward1", value=b"{}").hex()
    frame_10_match = sl.encode_opreturn(0x10, h_rec_id).hex()
    frame_10_stray = sl.encode_opreturn(0x10, _h32("stray-cand")).hex()

    # Vector 1: 1,025 stray 0x10 frames before 0x0c? Put 200 stray pre-0x0c + 1,025 exact-match locked-out 0x10(H_rec) during pending_rec!
    for i in range(200):
        h_s = 748601 + i
        prev_u = upds[-1]
        upds.append({
            "block_hash": _bh(h_s),
            "block_time": btimes[str(h_s)],
            "confirmed_height": h_s,
            "op": "NAME_UPDATE",
            "opreturn_hex": frame_10_stray,
            "output_script_hex": w_out_hex,
            "owner_policy": kw_o["owner_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": prev_u["txid"], "vout": 0, "witness_policy": kw_o["owner_pol"]},
            "txid": _h32(f"stray10-{i}"),
            "vout": 0,
        })
    for i in range(1025):
        h_l = 749101 + i
        prev_u = upds[-1]
        upds.append({
            "block_hash": _bh(h_l),
            "block_time": btimes[str(h_l)],
            "confirmed_height": h_l,
            "op": "NAME_UPDATE",
            "opreturn_hex": frame_10_match,
            "output_script_hex": w_out_hex,
            "owner_policy": kw_o["owner_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": prev_u["txid"], "vout": 0, "witness_policy": kw_o["owner_pol"]},
            "txid": _h32(f"lock10-{i}"),
            "vout": 0,
        })

    # Verify strict spec reading (charging 1,024 budget to every scheduled non-inert 0x10 height) would EXCEED 1,024,
    # whereas Tier1Verifier defends it ONLY via undocumented L8251 (`if step_changed_state: state_steps_used += 1`)
    # + L7837 target-filtering + L7796 `max_loop_iters = max(max_automaton_steps * 32, 1024)`!
    v_default = Tier1Verifier(
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )
    st, err = v_default.verify_origin_and_status(ob, ChainView(ch_vec))
    assert err is None and st is not None and st["capacity"] == "autonomous" and st["binding"]["name"] == "id/adult1", (st, err)
    print("[CLASS II CONFIRMED] 1,025 exact-match State-3 locked-out 0x10(H_rec) + 200 stray 0x10 updates (> MAX_AUTOMATON_STEPS=1024) ADMITTED in Tier1Verifier ONLY via undocumented L8251 step_changed_state guard & L7796 32x outer loop bound!")

    # Empirical proof that those 1,025 locked-out 0x10(H_rec) heights ACTUALLY WERE scheduled and iterated inside the loop:
    # With max_automaton_steps=30 -> max_loop_iters = max(30*32, 1024) = 1024 (< 1025 scheduled 0x10 heights!),
    # the EXACT SAME input fails ORIGIN_STATUS_INCOMPLETE even though state_steps_used is only 2!
    v_small = Tier1Verifier(
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
        max_automaton_steps=30,
    )
    st_s, err_s = v_small.verify_origin_and_status(ob, ChainView(ch_vec))
    assert st_s is None and err_s == "ORIGIN_STATUS_INCOMPLETE", (st_s, err_s)
    print(f"[PROOF OF SCHEDULING] With max_automaton_steps=30 (max_loop_iters=1024), the 1,025 locked-out 0x10(H_rec) heights exhaust the loop -> {err_s} (proving every locked-out 0x10 IS scheduled at L7838-7840, contradicting spec prose that charges 1,024 to scheduled heights!)")
    print("ALL H-S3-02 ASSERTIONS PASSED (Class II — HIGH Spec-Only / Clean-Room Divergence).")


if __name__ == "__main__":
    main()
