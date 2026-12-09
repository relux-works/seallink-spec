#!/usr/bin/env python3
"""PoC for H-S3-13 (Class II — MEDIUM Spec Prose-vs-Table Contradiction):
`0x0c` `binding_id` / `0x13` `cand_id` Replay After `0x10` Cancellation.

SPEC-04 §6 Recovery Seal State Transition Table (line 227) explicitly states:
  `B_k restored immediately; H permanently aborted (RECOVERY_FORBIDDEN).`
Yet `NameBinding(recovery)` lacks any `prev_recovery_outpoint` or `nonce`, and
tools/seallink_verifier.py:7838/7857 scopes `0x10(H)` strictly to `[h_start, h_start + D)`
without blacklisting `H`:
  1. T_rec_1 commits `0x0c(H, B_2)` at h=749000; B_1 cancels via `0x10(H)` at h=749010.
  2. T_rec_2 replays the EXACT SAME `0x0c(H, B_2)` (identical `NameBinding` JSON -> identical `H`!)
     at h=749020 -> Tier1Verifier PROMOTES `B_2` at h=749164 (`[cancelled_restored, promoted]`)!
  3. Identical replay on `0x13`: T_rebind_1 commits `cand_id = H` (of `B_2_json(consent=U_2)`)
     spending `U_1` at h=749000, cancelled via `0x10(H)` at h=749010, then T_rebind_2 spends `U_2`
     with the EXACT SAME `cand_id = H` at h=749020 -> Tier1Verifier PROMOTES `B_2`!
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
    sk = sl.deterministic_privkey(f"poc-h-s3-13:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-13:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _append_u(upds: list[dict[str, Any]], name: str, pol: dict[str, Any], spk: str, h: int, btimes: dict[str, int], txid: str, *, val: dict[str, Any] | None = None, opreturn_hex: str | None = None) -> None:
    val_b = b"{}" if not val else sl.jcs_encode(val)
    prev = upds[-1]
    u: dict[str, Any] = {
        "block_hash": _bh(h),
        "block_time": btimes[str(h)],
        "confirmed_height": h,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk), name=name.encode(), value=val_b).hex(),
        "owner_policy": pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": pol},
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

    def add_tx(c: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None, version: int | None = None) -> None:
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
        c["txs"][txid] = tx

    def add_name(c: dict[str, Any], name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int) -> dict[str, Any]:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        c["names"][name] = rec
        return rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)

    bseal_tx, sseal_tx, rseal_tx = _h32("bs"), _h32("ss"), _h32("rs")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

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
    add_tx(ch, orig_atx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    b1_reg = {"txid": _h32("b1-fu"), "vout": 0}
    b1_obj = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/b1", "network": "main", "origin_id": oid, "owner_policy": kb1["owner_pol"], "registration": b1_reg, "seq": 1, "type": "seallink-name-binding/1"}
    bind_tx = _h32("bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_in(bseal_tx, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(b1_obj), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # --- Test 1: 0x0c replay of EXACT SAME binding_id = H after 0x10(H) cancel ---
    ch_0c = copy.deepcopy(ch)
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
    H_0c = sl.object_id(b2_rec_obj)
    add_name(ch_0c, "id/b2", b2_reg, kb2["owner_pol"], {"link": {"origin": oid}}, 748700, 748800)
    rec1_tx, rec2_tx = _h32("rec1"), _h32("rec2")
    ch_0c["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec1_tx
    add_tx(
        ch_0c, rec1_tx, 749000,
        {"1": {"script_pubkey_hex": vac_spk, "spent_by_txid": rec2_tx, "value_sat": 1000}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x0c, H_0c, reg_txid_hex=b2_reg["txid"], reg_vout=0).hex(),
    )
    _append_u(ch_0c["names"]["id/b1"]["updates"], "id/b1", kb1["owner_pol"], kb1["p2wpkh_spk"], 749010, btimes, _h32("cancel-0c"), opreturn_hex=sl.encode_opreturn(0x10, H_0c).hex())
    # Replay EXACT SAME H_0c at h=749020!
    add_tx(
        ch_0c, rec2_tx, 749020,
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rec1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x0c, H_0c, reg_txid_hex=b2_reg["txid"], reg_vout=0).hex(),
    )
    ob_0c = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx, "recovery_bindings": [b2_rec_obj]}
    # At h=749015 (before replay): assert_binding_id=H_0c returns RECOVERY_FORBIDDEN (cancelled)!
    assert v.verify_origin_and_status(ob_0c, ChainView(ch_0c), at_height=749015, assert_binding_id=H_0c) == (None, "RECOVERY_FORBIDDEN")
    # At tip=750000 (after replay of identical H_0c at 749020): Tier1Verifier PROMOTES id/b2 (contradicting Table L227 "H permanently aborted")!
    st_0c, err_0c = v.verify_origin_and_status(ob_0c, ChainView(ch_0c))
    assert err_0c is None and st_0c is not None and st_0c["binding"]["name"] == "id/b2", (st_0c, err_0c)
    assert [e["outcome"] for e in st_0c["recovery_events"]] == ["cancelled_restored", "promoted"], st_0c["recovery_events"]
    print("[CLASS II — 0x0c Replay] Replaying IDENTICAL 0x0c binding_id H after 0x10(H) cancel PROMOTES id/b2 in Tier1Verifier (contradicting SPEC-04 §6 Table L227 'H permanently aborted')!")

    # --- Test 2: 0x13 replay of EXACT SAME cand_id = H after 0x10(H) cancel ---
    ch_13 = copy.deepcopy(ch)
    b2_reg13 = {"txid": _h32("b2-13-fu"), "vout": 0}
    off1_tx, off2_tx = _h32("off1"), _h32("off2")
    b2_r13 = add_name(ch_13, "id/b2", b2_reg13, kb2["owner_pol"], {}, 748700, 748750)
    _append_u(b2_r13["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 748800, btimes, off1_tx)
    add_tx(ch_13, off1_tx, 748800, {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(b2_r13["updates"][1]["txid"], 0, kb2)], version=0x7100)
    _append_u(b2_r13["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 748850, btimes, off2_tx)
    add_tx(ch_13, off2_tx, 748850, {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(off1_tx, 0, kb2)], version=0x7100)
    b2_vol = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": off2_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb2["owner_pol"],
        "registration": b2_reg13,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(b1_obj),
        "type": "seallink-name-binding/1",
    }
    H_13 = sl.object_id(b2_vol)
    f13 = sl.encode_opreturn(0x13, H_13, b2_reg_txid_hex=b2_reg13["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    tx13_1, tx13_2 = _h32("tx13-1"), _h32("tx13-2")
    p1 = ch_13["names"]["id/b1"]["updates"][-1]["txid"]
    _append_u(ch_13["names"]["id/b1"]["updates"], "id/b1", kb1["owner_pol"], kb1["p2wpkh_spk"], 749000, btimes, tx13_1, opreturn_hex=f13)
    add_tx(ch_13, tx13_1, 749000, {}, inputs=[w_in(p1, 0, kb1), w_in(off1_tx, 1, kb2)], opret=f13, version=0x7100)
    _append_u(ch_13["names"]["id/b1"]["updates"], "id/b1", kb1["owner_pol"], kb1["p2wpkh_spk"], 749010, btimes, _h32("cancel-13"), opreturn_hex=sl.encode_opreturn(0x10, H_13).hex())
    p2 = ch_13["names"]["id/b1"]["updates"][-1]["txid"]
    _append_u(ch_13["names"]["id/b1"]["updates"], "id/b1", kb1["owner_pol"], kb1["p2wpkh_spk"], 749020, btimes, tx13_2, opreturn_hex=f13)
    add_tx(ch_13, tx13_2, 749020, {}, inputs=[w_in(p2, 0, kb1), w_in(off2_tx, 1, kb2)], opret=f13, version=0x7100)
    _append_u(b2_r13["updates"], "id/b2", kb2["owner_pol"], kb2["p2wpkh_spk"], 749164, btimes, _h32("b2-s3"), val={"link": {"origin": oid}})
    ob_13 = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx, "voluntary_rebind_bindings": [b2_vol]}
    st_13, err_13 = v.verify_origin_and_status(ob_13, ChainView(ch_13))
    assert err_13 is None and st_13 is not None and st_13["binding"]["name"] == "id/b2", (st_13, err_13)
    assert [e["outcome"] for e in st_13["voluntary_rebind_events"]] == ["cancelled_restored", "promoted"], st_13["voluntary_rebind_events"]
    print("[CLASS II — 0x13 Replay] Replaying IDENTICAL 0x13 cand_id H after 0x10(H) cancel PROMOTES id/b2 in Tier1Verifier!")
    print("ALL H-S3-13 ASSERTIONS PASSED (Class II — MEDIUM Spec Prose-vs-Table Contradiction).")


if __name__ == "__main__":
    main()
