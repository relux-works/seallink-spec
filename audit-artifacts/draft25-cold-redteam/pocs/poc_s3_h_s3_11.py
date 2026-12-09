#!/usr/bin/env python3
"""PoC for H-S3-11 (Class II — HIGH Spec-Only / Clean-Room Gap):
`0x13` Check `(iii)` Omits `B_2` Owner-Script Invariance Over `[h_offer, h_13]`
in `SPEC-04 §6.1(2)(1)(iii)`, While `tools/seallink_verifier.py` Defends It via
Undocumented Guards at L7686-7701.

Empirically proves against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON):
  1. B_2 creates consent output U_old at h_offer=748800 under P_old (unbroken custody through 748800),
     then rotates P_old -> P_new at h=748900 (< h_13=749000), retiring P_old.
  2. Attacker holding B_1 + retired P_old broadcasts T_rebind (0x13, delay_blocks=35000) at
     h_13=749000 spending B_1 + stale U_old.
  3. Under literal SPEC-04 §6.1(2)(1)(iii) (which checks custody only "through h_offer" and defers
     script invariance to maturity), T_rebind enters pending_reb and freezes B_1 in RECOVERY_FORBIDDEN
     for 35,000 blocks (~8 months)!
  4. tools/seallink_verifier.py:7686-7694 (`pre_inv_ok` over `b2_upds[offer_idx:]`) + L7701
     (`_check_b2_onchain_invariant(..., h_13, ...)`) reject T_rebind as strictly INERT at h_13 ->
     ADMIT B_1 immediately!
  5. Negative Control: Without the h=748900 rotation (P_old still current at h_13=749000), the
     EXACT same T_rebind enters pending_reb and refuses RECOVERY_FORBIDDEN at eval_h=749050!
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


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h-s3-11:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-11:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _append_u(upds: list[dict[str, Any]], name: str, prev_pol: dict[str, Any], new_pol: dict[str, Any], new_spk: str, h: int, btimes: dict[str, int], txid: str, *, opreturn_hex: str | None = None) -> None:
    prev = upds[-1]
    u: dict[str, Any] = {
        "block_hash": _bh(h),
        "block_time": btimes[str(h)],
        "confirmed_height": h,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(new_spk), name=name.encode(), value=b"{}").hex(),
        "owner_policy": new_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev_pol},
        "txid": txid,
        "vout": 0,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    upds.append(u)


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kb1, kb2_old, kb2_new, k_bs, k_ss = _kp("b1"), _kp("b2-old"), _kp("b2-new"), _kp("bs"), _kp("ss")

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

    bseal_tx, sseal_tx = _h32("bs"), _h32("ss")
    add_tx(bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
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
    offer_tx = _h32("b2-offer-old")
    b2_rec = add_name("id/b2", b2_reg, kb2_old["owner_pol"], {}, 748700, 748750)
    _append_u(b2_rec["updates"], "id/b2", kb2_old["owner_pol"], kb2_old["owner_pol"], kb2_old["p2wpkh_spk"], 748800, btimes, offer_tx)
    add_tx(offer_tx, 748800, {"1": {"script_pubkey_hex": kb2_old["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(b2_rec["updates"][1]["txid"], 0, kb2_old)], version=0x7100)

    # T_rebind with delay_blocks = 35000 (~8 months!) spending B_1 + U_old at h_13 = 749000
    tx13 = _h32("tx13-stale")
    f13 = sl.encode_opreturn(0x13, _h32("cand-stale"), b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=35000).hex()
    prev_b1 = b1_rec["updates"][-1]["txid"]
    _append_u(b1_rec["updates"], "id/b1", kb1["owner_pol"], kb1["owner_pol"], kb1["p2wpkh_spk"], 749000, btimes, tx13, opreturn_hex=f13)
    add_tx(tx13, 749000, {}, inputs=[w_in(prev_b1, 0, kb1), w_in(offer_tx, 1, kb2_old)], opret=f13, version=0x7100)

    ob = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx}
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # 1. Negative Control: Without rotation at h=748900, T_rebind enters pending_reb -> RECOVERY_FORBIDDEN!
    st_neg, err_neg = v.verify_origin_and_status(ob, ChainView(copy.deepcopy(ch)), at_height=749050)
    assert st_neg is None and err_neg == "RECOVERY_FORBIDDEN", (st_neg, err_neg)
    print("[PASS] Negative control: non-rotated T_offer enters pending_reb -> RECOVERY_FORBIDDEN")

    # 2. Stale pre-rotation T_offer: B_2 rotates P_old -> P_new at h=748900 (< h_13=749000)!
    # Literal SPEC-04 §6.1(2)(1)(iii) omits [h_offer, h_13] invariance (would freeze B_1 for 35,000 blocks!).
    # tools/seallink_verifier.py:7686-7701 rejects as strictly INERT -> ADMIT id/b1 immediately!
    ch_rot = copy.deepcopy(ch)
    _append_u(ch_rot["names"]["id/b2"]["updates"], "id/b2", kb2_old["owner_pol"], kb2_new["owner_pol"], kb2_new["p2wpkh_spk"], 748900, btimes, _h32("b2-rot"))
    st_rot, err_rot = v.verify_origin_and_status(ob, ChainView(ch_rot), at_height=749050)
    assert err_rot is None and st_rot is not None and st_rot["binding"]["name"] == "id/b1", (st_rot, err_rot)
    assert st_rot["voluntary_rebind_events"][0]["outcome"] == "rejected", st_rot["voluntary_rebind_events"]
    print("[CLASS II CONFIRMED] Stale pre-rotation T_offer (rotated at 748900 < h_13=749000) is defended ONLY by undocumented L7686-7701 pre_inv_ok -> rejected/inert, ADMIT id/b1 (SPEC-04 §6.1(2)(1)(iii) omits [h_offer, h_13] invariance)!")
    print("ALL H-S3-11 ASSERTIONS PASSED (Class II — HIGH Spec-Only / Clean-Room Gap).")


if __name__ == "__main__":
    main()
