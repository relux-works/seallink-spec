#!/usr/bin/env python3
"""PoC for H-S3-06 (Class II — HIGH Spec-Only / Clean-Room Divergence):
Open-Gap `(h_13 + D, h_act)` Alien `link.origin` Automaton Semantics.

SPEC-04 §6.1(2) states only the final refusal (`ORIGIN_BINDING_INVALID`) for an alien
`link.origin != origin_id` written in the open gap `(h_13 + D, h_act)`, without specifying
whether Phase 1 keeps `awaiting_activation = true` vs clears it vs aborts the automaton.

Empirically proves against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON)
that `_check_b2_step3_activated_onchain` (L6082-6093) implements the exact undocumented
automaton defense:
  1. When B_2 writes alien `link.origin = O_evil` at h=749150 (in open gap) and then writes
     `link.origin = O_1` at h=749160:
     - Without 0x0c: final live evaluation refuses ORIGIN_BINDING_INVALID (L8355-8359).
     - Chained 0x13 (B_2 -> B_3 at h=749170) is REJECTED (taint laundering prevented because
       Phase 1 L7984 keeps awaiting_activation = True!).
     - Emergency 0x0c rescue onto clean B_3 (opened at h=749170) SUCCEEDS even if B_2 tries
       to issue 0x10(H_rec) at h=749175 (0x10 veto trap prevented AND 0x0c not bricked!).
  2. Negative Control: Without the open-gap alien link.origin, B_2 activates at h=749160
     and chained 0x13 (B_2 -> B_3) succeeds cleanly!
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
    sk = sl.deterministic_privkey(f"poc-h-s3-06:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-06:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _append_u(
    upds: list[dict[str, Any]],
    name: str,
    pol: dict[str, Any],
    spk_hex: str,
    h: int,
    btimes: dict[str, int],
    txid: str,
    *,
    val: dict[str, Any] | None = None,
    opreturn_hex: str | None = None,
) -> dict[str, Any]:
    val_b = b"{}" if not val else sl.jcs_encode(val)
    prev = upds[-1]
    u: dict[str, Any] = {
        "block_hash": _bh(h),
        "block_time": btimes[str(h)],
        "confirmed_height": h,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk_hex), name=name.encode(), value=val_b).hex(),
        "owner_policy": pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": pol},
        "txid": txid,
        "vout": 0,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    upds.append(u)
    return u


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kb1, kb2, kb3, kb4, k_bs, k_ss = _kp("b1"), _kp("b2"), _kp("b3"), _kp("b4"), _kp("bs"), _kp("ss")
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
    b1_rec = add_name("id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    offer2_tx = _h32("b2-off")
    b2_rec = add_name("id/b2", b2_reg, kb2["owner_pol"], {}, 748700, 748800)
    _append_u(b2_rec["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 748900, btimes, offer2_tx)
    add_tx(offer2_tx, 748900, {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(b2_rec["updates"][1]["txid"], 0, kb2)], version=0x7100)
    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer2_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb2["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(b1_obj),
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    tx13_1 = _h32("tx13-1")
    f13_1 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    prev_b1_tx = b1_rec["updates"][-1]["txid"]
    _append_u(b1_rec["updates"], "id/b1", kb1["owner_pol"], kb1["p2wpkh_spk"], 749000, btimes, tx13_1, opreturn_hex=f13_1)
    add_tx(tx13_1, 749000, {}, inputs=[w_in(prev_b1_tx, 0, kb1), w_in(offer2_tx, 1, kb2)], opret=f13_1, version=0x7100)

    # Prepare clean B_3 for chained 0x13 (B_2 -> B_3)
    b3_reg = {"txid": _h32("b3-fu"), "vout": 0}
    offer3_tx = _h32("b3-off")
    b3_rec = add_name("id/b3", b3_reg, kb3["owner_pol"], {}, 749100, 749110)
    _append_u(b3_rec["updates"], "id/b3", kb3["owner_pol"], kb3["p2wpkh_spk"], 749120, btimes, offer3_tx)
    add_tx(offer3_tx, 749120, {"1": {"script_pubkey_hex": kb3["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(b3_rec["updates"][1]["txid"], 0, kb3)], version=0x7100)
    b3_vol_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer3_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": GENESIS,
        "name": "id/b3",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb3["owner_pol"],
        "registration": b3_reg,
        "seq": 3,
        "supersedes_binding_id": b2_id,
        "type": "seallink-name-binding/1",
    }
    b3_vol_id = sl.object_id(b3_vol_obj)
    f13_2 = sl.encode_opreturn(0x13, b3_vol_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    _append_u(b3_rec["updates"], "id/b3", kb3["owner_pol"], kb3["p2wpkh_spk"], 749314, btimes, _h32("b3-s3"), val={"link": {"origin": oid}})

    ob_base = {
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "voluntary_rebind_bindings": [b2_obj, b3_vol_obj],
    }
    v = Tier1Verifier(
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )

    # 1. Negative Control: Clean Step-3 activation at h=749160 (NO alien link.origin in open gap) -> chained 0x13 B_2 -> B_3 ADMITS!
    ch_clean = copy.deepcopy(ch)
    _append_u(ch_clean["names"]["id/b2"]["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749160, btimes, _h32("b2-s3-ok"), val={"link": {"origin": oid}})
    tx13_2 = _h32("tx13-2-ok")
    prev_b2_ok = ch_clean["names"]["id/b2"]["updates"][-1]["txid"]
    _append_u(ch_clean["names"]["id/b2"]["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749170, btimes, tx13_2, opreturn_hex=f13_2)
    ch_clean["txs"][tx13_2] = {
        "block_hash": _bh(749170),
        "block_time": btimes["749170"],
        "confirmed_height": 749170,
        "inputs": [w_in(prev_b2_ok, 0, kb2), w_in(offer3_tx, 1, kb3)],
        "outputs": {"0": {"script_pubkey_hex": f13_2, "value_sat": 0}},
        "version": 0x7100,
    }
    st_ok, err_ok = v.verify_origin_and_status(ob_base, ChainView(ch_clean))
    assert err_ok is None and st_ok is not None and st_ok["binding"]["name"] == "id/b3", (st_ok, err_ok)
    print("[PASS] Negative control: clean B_2 Step-3 -> chained 0x13 B_2->B_3 succeeds on id/b3")

    # 2. Open-gap alien link.origin at h=749150 (in (749144, 749160)), then origin_id at h=749160, then chained 0x13 at h=749170:
    # Undocumented guard in _check_b2_step3_activated_onchain (L6082-6093) keeps awaiting_activation=True ->
    # chained 0x13 is REJECTED (no taint laundering) and final check refuses ORIGIN_BINDING_INVALID!
    ch_taint = copy.deepcopy(ch)
    _append_u(ch_taint["names"]["id/b2"]["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749150, btimes, _h32("b2-alien"), val={"link": {"origin": _h32("alien-oid")}})
    _append_u(ch_taint["names"]["id/b2"]["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749160, btimes, _h32("b2-s3-after-alien"), val={"link": {"origin": oid}})
    tx13_2t = _h32("tx13-2-taint")
    prev_b2_t = ch_taint["names"]["id/b2"]["updates"][-1]["txid"]
    _append_u(ch_taint["names"]["id/b2"]["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749170, btimes, tx13_2t, opreturn_hex=f13_2)
    ch_taint["txs"][tx13_2t] = {
        "block_hash": _bh(749170),
        "block_time": btimes["749170"],
        "confirmed_height": 749170,
        "inputs": [w_in(prev_b2_t, 0, kb2), w_in(offer3_tx, 1, kb3)],
        "outputs": {"0": {"script_pubkey_hex": f13_2, "value_sat": 0}},
        "version": 0x7100,
    }
    st_t, err_t = v.verify_origin_and_status(ob_base, ChainView(ch_taint))
    assert st_t is None and err_t == "ORIGIN_BINDING_INVALID", (st_t, err_t)

    # 3. Emergency 0x0c rescue onto clean B_4 (at h=749170) with B_2 attempting 0x10 cancel at h=749175:
    # Because L6082-6093 keeps awaiting_activation=True WITHOUT aborting the automaton,
    # B_2's 0x10 is denied AND emergency 0x0c cleanly rescues onto id/b4!
    ch_rec = copy.deepcopy(ch_taint)
    b4_reg = {"txid": _h32("b4-fu"), "vout": 0}
    b4_obj = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/b4",
        "network": "main",
        "next_recovery_policy": vac_pol,
        "next_recovery_vout": 1,
        "origin_id": oid,
        "owner_policy": kb4["owner_pol"],
        "registration": b4_reg,
        "seq": 3,
        "supersedes_binding_id": b2_id,
        "type": "seallink-name-binding/1",
    }
    b4_id = sl.object_id(b4_obj)
    b4_rec = make_name_history("id/b4", b4_reg, kb4["owner_pol"], {"link": {"origin": oid}}, first_height=749165, update_height=749166, firstupdate_self_funded=True)
    for u in b4_rec["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = btimes[str(u["confirmed_height"])]
    ch_rec["names"]["id/b4"] = b4_rec
    rec_tx4 = _h32("rec-b4")
    ch_rec["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx4
    ch_rec["txs"][rec_tx4] = {
        "block_hash": _bh(749170),
        "block_time": btimes["749170"],
        "confirmed_height": 749170,
        "inputs": [{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x0c, b4_id, reg_txid_hex=b4_reg["txid"], reg_vout=0).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": vac_spk, "value_sat": 1000},
        },
    }
    # B_2 tries to veto emergency 0x0c via 0x10 at h=749175
    _append_u(ch_rec["names"]["id/b2"]["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749175, btimes, _h32("b2-10-veto"), opreturn_hex=sl.encode_opreturn(0x10, b4_id).hex())
    ob_rec = {**ob_base, "recovery_bindings": [b4_obj]}
    st_r, err_r = v.verify_origin_and_status(ob_rec, ChainView(ch_rec))
    assert err_r is None and st_r is not None and st_r["binding"]["name"] == "id/b4", (st_r, err_r)
    print("[CLASS II CONFIRMED] tools/seallink_verifier.py:6082-6093 keeps awaiting_activation=True on open-gap alien link.origin without aborting automaton (blocking chained 0x13 laundering -> ORIGIN_BINDING_INVALID, blocking 0x10 veto, and allowing 0x0c rescue -> id/b4) — automaton transition semantics undocumented in SPEC-04 §6.1(2)!")
    print("ALL H-S3-06 ASSERTIONS PASSED (Class II — HIGH Spec-Only / Clean-Room Divergence).")


if __name__ == "__main__":
    main()
