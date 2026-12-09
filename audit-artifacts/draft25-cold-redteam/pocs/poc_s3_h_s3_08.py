#!/usr/bin/env python3
"""PoC for H-S3-08 (Class II — HIGH Spec Contradiction & Clean-Room Gap):
Direct Normative Contradiction on Superseded `B_1` `first_error_height >= cutoff`
(`SPEC-04 §6.1(4)` vs `SPEC-04 §6(2)`) & Unspecified `0x15..0x1f` Handling on `b2_reg`.

Empirically proves against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON):
  1. Part A: Compromised B_1 confirms a reserved critical forward-only `0x15` frame at
     h_err=749050 < cutoff=749144 with `history_truncated = False, first_error_height = 749050`:
     - Literal reading of SPEC-04 §6.1(4) ("requiring superseded B_1 to satisfy
       first_error_height >= cutoff") would fail closed ORIGIN_STATUS_INCOMPLETE (bricking 0x0c).
     - tools/seallink_verifier.py:5969 (`not nrec.get("history_truncated", False)`) waives
       non-truncated first_error_height on B_1 per SPEC-04 §6(2) -> 0x0c PROMOTES B_2 cleanly!
     - Negative Control: Setting `history_truncated = True, first_error_height = 749050 < 749144`
       fails closed ORIGIN_STATUS_INCOMPLETE, while `first_error_height = 749144 == cutoff` succeeds!
  2. Part B: `b2_reg` confirms an owner-authored critical `0x15` frame at h=749050 inside
     `[h_offer, h_13 + D]` (`history_truncated = False`):
     - SPEC-04 §6.1(2) leaves 0x15..0x1f on b2_reg unspecified (aborted_b2_invalid vs promote
       vs ORIGIN_STATUS_INCOMPLETE).
     - tools/seallink_verifier.py:8037 fails closed ORIGIN_STATUS_INCOMPLETE at maturity!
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
    sk = sl.deterministic_privkey(f"poc-h-s3-08:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-08:{label}".encode()).hex()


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


def _encode_0x15_frame() -> str:
    # SPEC-02 §5.2: 6a 05 SLNK <action=0x15> <minimal push of non-empty payload>
    payload = b"\x01" + (b"\x42" * 33)
    return (b"\x6a\x05SLNK\x15" + bytes([len(payload)]) + payload).hex()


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
    add_name("id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    v = Tier1Verifier(
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )
    frame_15 = _encode_0x15_frame()

    # --- Part A: 0x0c recovery with B_1 having non-truncated first_error_height=749050 < cutoff=749144 ---
    ch_a = copy.deepcopy(ch)
    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    b2_rec_obj = {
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
    b2_rec = make_name_history("id/b2", b2_reg, kb2["owner_pol"], {"link": {"origin": oid}}, first_height=748700, update_height=748800, firstupdate_self_funded=True)
    for u in b2_rec["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = btimes[str(u["confirmed_height"])]
    ch_a["names"]["id/b2"] = b2_rec
    rec_tx = _h32("rec-a")
    ch_a["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx
    ch_a["txs"][rec_tx] = {
        "block_hash": _bh(749000),
        "block_time": btimes["749000"],
        "confirmed_height": 749000,
        "inputs": [{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x0c, sl.object_id(b2_rec_obj), reg_txid_hex=b2_reg["txid"], reg_vout=0).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": vac_spk, "value_sat": 1000},
        },
    }
    _append_u(ch_a["names"]["id/b1"]["updates"], "id/b1", kb1["owner_pol"], kb1["p2wpkh_spk"], 749050, btimes, _h32("b1-0x15"), opreturn_hex=frame_15)
    ch_a["names"]["id/b1"]["history_truncated"] = False
    ch_a["names"]["id/b1"]["first_error_height"] = 749050  # < cutoff 749144!
    ob_a = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx, "recovery_bindings": [b2_rec_obj]}

    # Tier1Verifier L5969 ignores first_error_height when history_truncated==False -> promotes id/b2 (contradicting SPEC-04 §6.1(4) unqualified text!)
    st_a, err_a = v.verify_origin_and_status(ob_a, ChainView(ch_a))
    assert err_a is None and st_a is not None and st_a["binding"]["name"] == "id/b2", (st_a, err_a)
    # Negative controls on genuine truncation: first_error_height=749050 < 749144 -> INCOMPLETE; 749144 == cutoff -> PROMOTES!
    ch_a_t1 = copy.deepcopy(ch_a)
    ch_a_t1["names"]["id/b1"]["history_truncated"] = True
    assert v.verify_origin_and_status(ob_a, ChainView(ch_a_t1)) == (None, "ORIGIN_STATUS_INCOMPLETE")
    ch_a_t2 = copy.deepcopy(ch_a)
    ch_a_t2["names"]["id/b1"]["history_truncated"] = True
    ch_a_t2["names"]["id/b1"]["first_error_height"] = 749144
    st_t2, err_t2 = v.verify_origin_and_status(ob_a, ChainView(ch_a_t2))
    assert err_t2 is None and st_t2 is not None and st_t2["binding"]["name"] == "id/b2", (st_t2, err_t2)
    print("[CLASS II — Part A] Non-truncated B_1 with 0x15 + first_error_height=749050 < 749144 PROMOTES id/b2 via L5969 (honoring §6(2) over contradictory unqualified §6.1(4) text)!")

    # --- Part B: b2_reg with 0x15 critical forward_only frame inside [h_offer, h_13+D] ---
    ch_b = copy.deepcopy(ch)
    b2_reg_b = {"txid": _h32("b2b-fu"), "vout": 0}
    offer_tx = _h32("b2b-off")
    b2_b_rec = make_name_history("id/b2", b2_reg_b, kb2["owner_pol"], {}, first_height=748700, update_height=748800, firstupdate_self_funded=True)
    for u in b2_b_rec["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = btimes[str(u["confirmed_height"])]
    ch_b["names"]["id/b2"] = b2_b_rec
    _append_u(b2_b_rec["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 748900, btimes, offer_tx)
    ch_b["txs"][offer_tx] = {
        "block_hash": _bh(748900),
        "block_time": btimes["748900"],
        "confirmed_height": 748900,
        "inputs": [w_in(b2_b_rec["updates"][1]["txid"], 0, kb2)],
        "outputs": {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}},
        "version": 0x7100,
    }
    # Add 0x15 forward-only frame on b2_reg at h=749050 inside [749000, 749144) (history_truncated=False!)
    _append_u(b2_b_rec["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749050, btimes, _h32("b2-0x15"), opreturn_hex=frame_15)
    b2_vol = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb2["owner_pol"],
        "registration": b2_reg_b,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(b1_obj),
        "type": "seallink-name-binding/1",
    }
    tx13 = _h32("b-tx13")
    f13 = sl.encode_opreturn(0x13, sl.object_id(b2_vol), b2_reg_txid_hex=b2_reg_b["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    prev_b1 = ch_b["names"]["id/b1"]["updates"][-1]["txid"]
    _append_u(ch_b["names"]["id/b1"]["updates"], "id/b1", kb1["owner_pol"], kb1["p2wpkh_spk"], 749000, btimes, tx13, opreturn_hex=f13)
    ch_b["txs"][tx13] = {
        "block_hash": _bh(749000),
        "block_time": btimes["749000"],
        "confirmed_height": 749000,
        "inputs": [w_in(prev_b1, 0, kb1), w_in(offer_tx, 1, kb2)],
        "outputs": {"0": {"script_pubkey_hex": f13, "value_sat": 0}},
        "version": 0x7100,
    }
    ob_b = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx, "voluntary_rebind_bindings": [b2_vol]}
    st_b, err_b = v.verify_origin_and_status(ob_b, ChainView(ch_b))
    assert st_b is None and err_b == "ORIGIN_STATUS_INCOMPLETE", (st_b, err_b)
    print(f"[CLASS II — Part B] b2_reg with 0x15 forward-only frame during [h_13, h_13+D) fails closed -> {err_b} via L8037 (unspecified in SPEC-04 §6.1(2))!")
    print("ALL H-S3-08 ASSERTIONS PASSED (Class II — HIGH Spec Contradiction & Clean-Room Gap).")


if __name__ == "__main__":
    main()
