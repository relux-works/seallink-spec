#!/usr/bin/env python3
"""PoC for H-S3-04 (Class II — HIGH Spec Contradiction):
Direct Prose-vs-Table Contradiction on `pending_recovery` + `recovery_burned`
Causing Permanent Active-Binding Consensus Split-Brain (`B_1` vs `B_2`).

SPEC-04 §6 Recovery Seal State Transition Table (line 230) explicitly states:
  Current State: `active_binding(B_k) or pending_recovery`
  Trigger: `Confirmed spend of recovery_seal that fails on-chain T_rec validity (... second valid T_rec while 0x0c is already pending ...)`
  New State: `recovery_burned (active binding B_k preserved; no future recovery possible)`
  Admitted Binding: `B_k continues admitting normally; any future recovery attempt refuses RECOVERY_FORBIDDEN.`

Yet tools/seallink_verifier.py:8158-8165 sets `recovery_burned = True` WITHOUT clearing `pending_rec`:
  1. At eval_h = 749050 (after burn at 749040, before maturity 749144): refuses RECOVERY_FORBIDDEN
     (contradicting Table L230: "B_k continues admitting normally").
  2. At eval_h = 750000 (after maturity 749144): PROMOTES B_2 (`active_seq = 2`, `recovery_burned = True`),
     permanently diverging from any clean-room Go/Rust implementation following Table L230 (which preserves B_1 forever)!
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
    sk = sl.deterministic_privkey(f"poc-h-s3-04:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-04:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kb1, kb2, k_bs, k_ss = _kp("b1"), _kp("b2"), _kp("bs"), _kp("ss")
    kd, ka = _kp("disp"), _kp("arb")
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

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

    def add_tx(txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {
            "block_hash": _bh(h),
            "block_time": btimes[str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [w_in()],
            "outputs": outs,
        }

    def add_name(name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int) -> None:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        ch["names"][name] = rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name("id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)

    bseal_tx, sseal_tx, rseal_tx = _h32("bs"), _h32("ss"), _h32("rs")
    add_tx(bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    add_tx(orig_atx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    b1_reg = {"txid": _h32("b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb1["owner_pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bind_tx = _h32("bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(bind_tx, 748500, {}, inputs=[w_in(bseal_tx, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(b1_obj), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())
    add_name("id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    b2_obj = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/b2",
        "network": "main",
        "next_recovery_policy": vac_pol,
        "next_recovery_vout": 1,
        "origin_id": oid,
        "owner_policy": kb2["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(b1_obj),
        "type": "seallink-name-binding/1",
    }
    add_name("id/b2", b2_reg, kb2["owner_pol"], {"link": {"origin": oid}}, 748700, 748800)

    # T_rec_1 opens pending_rec at h=749000 (maturity 749144), advancing recovery_seal to (rec1_tx, 1)
    rec1_tx = _h32("rec1-tx")
    rec2_burn_tx = _h32("rec2-burn-tx")
    ch["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec1_tx
    add_tx(
        rec1_tx,
        749000,
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000, "spent_by_txid": rec2_burn_tx}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x0c, sl.object_id(b2_obj), reg_txid_hex=b2_reg["txid"], reg_vout=0).hex(),
    )
    # T_rec_2 spends continuation recovery_seal at h=749040 WHILE T_rec_1 is still pending_recovery!
    add_tx(
        rec2_burn_tx,
        749040,
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rec1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x0c, _h32("second-cand"), reg_txid_hex=_h32("b3-fu"), reg_vout=0).hex(),
    )

    ob = {
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "recovery_bindings": [b2_obj],
    }
    v = Tier1Verifier(
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )

    # Mid-window (h=749050, after burn at 749040, before maturity 749144):
    # SPEC-04 §6 Table L230 says: "B_k continues admitting normally"
    # tools/seallink_verifier.py:8158-8165 keeps pending_rec open -> RECOVERY_FORBIDDEN!
    st_mid, err_mid = v.verify_origin_and_status(ob, ChainView(ch), at_height=749050)
    assert st_mid is None and err_mid == "RECOVERY_FORBIDDEN", (st_mid, err_mid)

    # Post-maturity (tip=750000 >= 749144):
    # SPEC-04 §6 Table L230 says: "active binding B_k preserved" (id/b1)
    # tools/seallink_verifier.py:8008 + 8158-8165 PROMOTES id/b2 with recovery_burned=True!
    st_fin, err_fin = v.verify_origin_and_status(ob, ChainView(ch))
    assert err_fin is None and st_fin is not None, (st_fin, err_fin)
    assert st_fin["binding"]["name"] == "id/b2" and st_fin["recovery_burned"] is True, st_fin
    assert [e["outcome"] for e in st_fin["recovery_events"]] == ["recovery_burned", "promoted"], st_fin["recovery_events"]

    # Negative Control: Burning recovery_seal from active_binding (NOT pending_recovery) DOES preserve B_1!
    ch_neg = copy.deepcopy(ch)
    burn_direct = _h32("burn-direct")
    ch_neg["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = burn_direct
    ch_neg["txs"][burn_direct] = {
        "block_hash": _bh(749000),
        "block_time": btimes["749000"],
        "confirmed_height": 749000,
        "inputs": [{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        "outputs": {"0": {"script_pubkey_hex": kb1["p2wpkh_spk"], "value_sat": 1000}},  # no 0x0c -> burns immediately
    }
    st_neg, err_neg = v.verify_origin_and_status(ob, ChainView(ch_neg))
    assert err_neg is None and st_neg is not None and st_neg["binding"]["name"] == "id/b1" and st_neg["recovery_burned"] is True, (st_neg, err_neg)

    print("[CLASS II CONFIRMED] tools/seallink_verifier.py:8158-8165 refuses RECOVERY_FORBIDDEN at h=749050 and PROMOTES id/b2 at tip=750000 with recovery_burned=True — directly contradicting SPEC-04 §6 Table L230 ('active binding B_k preserved; B_k continues admitting normally')!")
    print("ALL H-S3-04 ASSERTIONS PASSED (Class II — HIGH Direct Spec Prose-vs-Table Contradiction).")


if __name__ == "__main__":
    main()
