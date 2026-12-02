#!/usr/bin/env python3
"""PoC 03 (BLOCKER): Cold-observer 0x13 silent drop (max_hint_names) & unknown_unspent_spk split-brain.

Target:
  - tools/nc_rpc_adapter.py:1895-1903 + tools/seallink_verifier.py:5519-5521
  - tools/seallink_verifier.py:5532-5535
Ref: SPEC-04 §6.1 / D18-DEC-2

Demonstrates TWO ways a confirmed, consented, matured 80B 0x13 VOLUNTARY_REBIND is
silently discarded as `rejected`, resurrecting superseded B_1 as ACTIVE (split-brain!):
  1. Untrusted wire_objects hint-padding (ColdNamecoinObserver Step 4b):
     Attacker includes 63 unrelated/dummy names in `wire_objects` alongside a real origin
     whose id/b1 has a confirmed, consented, matured 0x13 to id/b2.
     Step 4b hits `len(name_regs_view) >= max_hint_names: break` (nc_rpc_adapter.py:1896),
     omits id/b2 while setting `node_reachable=True`, and Tier1Verifier._validate_0x13_onchain
     (L5520) returns `(None, False)` -> ADMITS superseded id/b1!
  2. unknown_unspent_spk on B_2 tip (when B_2 rotated owner key & B_2 JSON is withheld):
     ColdNamecoinObserver legitimately emits `{"kind": "unknown_unspent_spk", "spk_hex": ...}`
     when an unspent P2WPKH/P2WSH script is not in policies_by_spk.
     Tier1Verifier._validate_0x13_onchain (L5532) calls `sl.compile_script_policy(...)`
     which raises ValueError -> caught at L5534 -> returns `(None, False)` -> ADMITS
     superseded id/b1! Meanwhile a verifier WITH B_2 JSON has the concrete owner_policy
     and transitions to id/b2 -> direct split-brain on identical chain state!

Exit code 0 iff BOTH exploits AND negative controls reproduce cleanly.
"""

from __future__ import annotations

import copy
import sys
from typing import Any

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, sv, w_input

import nc_rpc_adapter as nca  # type: ignore[import-not-found]


def _build_mock_rpc_for_0x13_pad_test() -> tuple[Any, dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Build an in-memory Namecoin RPC mock with a real confirmed matured 0x13 (id/b1 -> id/b2) + 63 dummy names."""
    tip_h = 750500
    now = 1770000000
    ki_o, ki_cred = kp("c03-iss-o"), kp("c03-iss-cred")
    kb1_o, kb2_o = kp("c03-b1-o"), kp("c03-b2-o")
    k_bs, k_ss, k_f = kp("c03-bseal"), kp("c03-sseal"), kp("c03-fund")

    def bh_s(h: int) -> str:
        return h32(f"c03-blk-{h}")

    def mk_tx(txid: str, height: int, vin: list[dict[str, Any]], vout: list[dict[str, Any]], version: int = 2) -> dict[str, Any]:
        return {
            "txid": txid,
            "version": version,
            "blockhash": bh_s(height),
            "confirmations": tip_h - height + 1,
            "vin": vin,
            "vout": vout,
        }

    def p2wpkh_vin(prev_txid: str, prev_vout: int, key_info: dict[str, Any]) -> dict[str, Any]:
        sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
        return {
            "txid": prev_txid,
            "vout": prev_vout,
            "scriptSig": {"hex": ""},
            "txinwitness": [sig_hex, key_info["pk33"]],
            "sequence": 0xFFFFFFFF,
        }

    txs: dict[str, dict[str, Any]] = {}
    utxos: dict[tuple[str, int], dict[str, Any]] = {}
    name_hist: dict[str, list[dict[str, Any]]] = {}

    def put_tx(txd: dict[str, Any]) -> None:
        txs[txd["txid"]] = txd
        for o in txd["vout"]:
            spk = o["scriptPubKey"]["hex"]
            if not spk.startswith("6a"):
                utxos[(txd["txid"], o["n"])] = {
                    "value": o["value"],
                    "confirmations": txd["confirmations"],
                    "scriptPubKey": o["scriptPubKey"],
                }
        for inp in txd["vin"]:
            utxos.pop((inp["txid"], inp["vout"]), None)

    fund_tx = h32("c03-fund-tx")
    put_tx(mk_tx(fund_tx, 747000, [], [
        {"n": i, "value": 0.01, "scriptPubKey": {"hex": k_f["p2wpkh_spk"]}} for i in range(10)
    ]))

    def register_name(name: str, key_info: dict[str, Any], val_obj: dict[str, Any], h_fu: int, h_upd: int, extra: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        new_tx = h32(f"new-{name}")
        fu_tx = h32(f"fu-{name}")
        upd_tx = h32(f"upd-{name}")
        spk = bytes.fromhex(key_info["p2wpkh_spk"])
        val_b = sl.jcs_encode(val_obj)
        rand_b = sl.sha256(f"rand-{name}".encode())[:20]
        s_new = sl.encode_name_output("NAME_NEW", spk, hash20=sl.hash160(rand_b + name.encode())).hex()
        s_fu = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode(), rand=rand_b, value=val_b).hex()
        s_upd = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=val_b).hex()
        put_tx(mk_tx(new_tx, h_fu - 20, [p2wpkh_vin(fund_tx, 0, k_f)], [{"n": 0, "value": 0.001, "scriptPubKey": {"hex": s_new}}], version=0x7100))
        put_tx(mk_tx(fu_tx, h_fu, [p2wpkh_vin(new_tx, 0, key_info)], [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": s_fu}}], version=0x7100))
        put_tx(mk_tx(upd_tx, h_upd, [p2wpkh_vin(fu_tx, 0, key_info)], [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": s_upd}}], version=0x7100))
        hist = [
            {"name": name, "txid": fu_tx, "vout": 0, "height": h_fu, "value": val_b.decode()},
            {"name": name, "txid": upd_tx, "vout": 0, "height": h_upd, "value": val_b.decode()},
        ]
        prev_tid = upd_tx
        for ex in (extra or []):
            ex_val_b = sl.jcs_encode(ex["value"])
            s_ex = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=ex_val_b).hex()
            vouts = [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": s_ex}}]
            for idx_e, eo in enumerate(ex.get("extra_vouts", []), start=1):
                vouts.append({"n": idx_e, **eo})
            vins = [p2wpkh_vin(prev_tid, 0, key_info)] + list(ex.get("extra_vins", []))
            put_tx(mk_tx(ex["txid"], ex["height"], vins, vouts, version=0x7100))
            hist.append({"name": name, "txid": ex["txid"], "vout": 0, "height": ex["height"], "value": ex_val_b.decode()})
            prev_tid = ex["txid"]
        name_hist[name] = hist
        return {"txid": fu_tx, "vout": 0}

    iss_reg = register_name("id/reg", ki_o, {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}

    bseal_tx, sseal_tx = h32("c03-bseal-tx"), h32("c03-sseal-tx")
    put_tx(mk_tx(bseal_tx, 748200, [p2wpkh_vin(fund_tx, 1, k_f)], [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": k_bs["p2wpkh_spk"]}}]))
    put_tx(mk_tx(sseal_tx, 748200, [p2wpkh_vin(fund_tx, 2, k_f)], [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": k_ss["p2wpkh_spk"]}}]))

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1_o["owner_pol"]},
        "genesis": MAIN_GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("c03-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("c03-orig-atx")
    put_tx(mk_tx(orig_atx, 748300, [p2wpkh_vin(fund_tx, 3, k_f)], [
        {"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex()}},
    ]))

    b1_fu_tx = h32("fu-id/b1")
    b1_reg = {"txid": b1_fu_tx, "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": MAIN_GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb1_o["owner_pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32("c03-bind-tx")
    put_tx(mk_tx(bind_tx, 748500, [p2wpkh_vin(bseal_tx, 0, k_bs)], [
        {"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0C, b1_id).hex()}},
    ]))

    # Register id/b2 with offer tx at 748900
    offer_tx = h32("c03-offer-tx")
    b2_reg = register_name(
        "id/b2",
        kb2_o,
        {},
        748700,
        748800,
        extra=[{
            "txid": offer_tx,
            "height": 748900,
            "value": {},
            "extra_vouts": [{"value": 0.0001, "scriptPubKey": {"hex": kb2_o["p2wpkh_spk"]}}],
        }],
    )
    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": MAIN_GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb2_o["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    tx13_id = h32("c03-tx13")
    frame_13 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=b2_reg["vout"], delay_blocks=144).hex()

    # Register id/b1 with confirmed consented 0x13 at 749000 (matures at 749144 << tip 750500),
    # followed by old id/b1 keyholder attempting to resurrect superseded id/b1 at 749200!
    register_name(
        "id/b1",
        kb1_o,
        {"link": {"origin": oid}},
        748400,
        748600,
        extra=[
            {
                "txid": tx13_id,
                "height": 749000,
                "value": {},
                "extra_vins": [p2wpkh_vin(offer_tx, 1, kb2_o)],
                "extra_vouts": [{"value": 0.0, "scriptPubKey": {"hex": frame_13}}],
            },
            {
                "txid": h32("c03-b1-resurrect"),
                "height": 749200,
                "value": {"link": {"origin": oid}},
            },
        ],
    )

    # Register 62 dummy names so id/reg + id/b1 + 62 dummy names == 64 == max_hint_names!
    dummy_names: list[dict[str, Any]] = []
    kd = kp("c03-dummy")
    for idx_d in range(62):
        nm_d = f"id/pad-{idx_d:02d}"
        reg_d = register_name(nm_d, kd, {}, 748000, 748050)
        dummy_names.append({"name": nm_d, "registration": reg_d})

    blocks_by_hash = {bh_s(h): h for h in range(746900, tip_h + 1)}

    def rpc(method: str, *params: Any) -> Any:
        if method == "getblockchaininfo":
            return {
                "chain": "main",
                "blocks": tip_h,
                "headers": tip_h,
                "bestblockhash": bh_s(tip_h),
                "initialblockdownload": False,
                "mediantime": now - 300,
            }
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": tip_h}}
        if method == "getblockhash":
            h_req = int(params[0])
            if h_req == 0:
                return MAIN_GENESIS
            return bh_s(h_req)
        if method == "getblockheader":
            bh_req = params[0]
            h_req = blocks_by_hash.get(bh_req)
            if h_req is None:
                raise RuntimeError("Block not found (-5)")
            t_req = now - (tip_h - h_req) * 600
            return {
                "hash": bh_req,
                "height": h_req,
                "confirmations": tip_h - h_req + 1,
                "time": t_req,
                "mediantime": t_req - 60,
            }
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            tid = params[0]
            if tid not in txs:
                raise RuntimeError(f"No such mempool or blockchain transaction (-5): {tid}")
            return copy.deepcopy(txs[tid])
        if method == "gettxout":
            tid, vout = params[0], int(params[1])
            return copy.deepcopy(utxos.get((tid, vout)))
        if method == "name_history":
            nm = params[0]
            if nm not in name_hist:
                raise RuntimeError(f"name not found (-4): {nm}")
            return copy.deepcopy(name_hist[nm])
        if method == "gettxspendingprevout":
            return []
        if method == "getblock":
            bh_req = params[0]
            h_req = blocks_by_hash[bh_req]
            blk_txs = [copy.deepcopy(t) for t in txs.values() if t["blockhash"] == bh_req]
            return {"hash": bh_req, "height": h_req, "tx": blk_txs}
        raise RuntimeError(f"Unhandled RPC method {method}")

    ob = {
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
    }
    return rpc, ob, iss_pin, b2_obj, {"dummy_objects": dummy_names, "tip_h": tip_h, "now": now}


def test_part_a_max_hint_names_silent_drop() -> None:
    rpc, ob, iss_pin, _b2_obj, meta = _build_mock_rpc_for_0x13_pad_test()
    now = meta["now"]
    obs = nca.ColdNamecoinObserver(
        rpc,
        [("p1", rpc), ("p2", rpc)],
        network="main",
        clock_now_fn=lambda: now,
    )
    v = make_verifier(trusted_origin_issuer_pins=[iss_pin])

    # POSITIVE CONTROL A: Attacker pads wire_objects with 62 dummy names -> len(name_regs_view) hits 64 -> Step 4b silently skips id/b2!
    cv_padded = obs.build_chain_view(
        wire_objects=[ob] + meta["dummy_objects"],
        credible_utc_interval=(now - 10, now + 10),
    )
    st_pad, err_pad = v.verify_origin_and_status(ob, sv.ChainView(cv_padded))
    print(f"[POS-A] Padded wire_objects (62 dummy names): id/b2_in_view={'id/b2' in cv_padded['names']}, node_reachable={cv_padded['node_reachable']}, err={err_pad!r}, active_name={st_pad['binding']['name'] if st_pad else None}")
    assert "id/b2" not in cv_padded["names"], "Expected Step 4b to drop id/b2 at max_hint_names=64!"
    assert cv_padded["node_reachable"] is True
    assert err_pad is None and st_pad is not None and st_pad["binding"]["name"] == "id/b1", (st_pad, err_pad)

    # NEGATIVE CONTROL A: Without dummy padding, Step 4b discovers id/b2 and refuses ORIGIN_STATUS_INCOMPLETE (NEVER resurrects id/b1!)
    cv_clean = obs.build_chain_view(
        wire_objects=[ob],
        credible_utc_interval=(now - 10, now + 10),
    )
    st_cln, err_cln = v.verify_origin_and_status(ob, sv.ChainView(cv_clean))
    print(f"[NEG-A] Clean wire_objects (no dummy padding): id/b2_in_view={'id/b2' in cv_clean['names']}, err={err_cln!r}, active_name={st_cln['binding']['name'] if st_cln else None}")
    assert "id/b2" in cv_clean["names"]
    assert st_cln is None and err_cln == "ORIGIN_STATUS_INCOMPLETE", (st_cln, err_cln)


def test_part_b_unknown_unspent_spk_split_brain() -> None:
    """B_2 tip has unknown_unspent_spk (from ColdNamecoinObserver when B_2 JSON withheld & B_2 key rotated)."""
    ch = make_chain(tip_h=750500)
    ki_o, ki_cred = kp("u03-iss-o"), kp("u03-iss-cred")
    kb1_o, kb2_o = kp("u03-b1-o"), kp("u03-b2-o")
    k_bs, k_ss = kp("u03-bseal"), kp("u03-sseal")

    iss_reg = {"txid": h32("u03-iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    bseal_tx, sseal_tx = h32("u03-bseal-tx"), h32("u03-sseal-tx")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1_o["owner_pol"]},
        "genesis": MAIN_GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("u03-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("u03-orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    b1_reg = {"txid": h32("u03-b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": MAIN_GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb1_o["owner_pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32("u03-bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_input(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0C, b1_id).hex())

    b2_reg = {"txid": h32("u03-b2-fu"), "vout": 0}
    offer_tx = h32("u03-offer-tx")
    add_tx(ch, offer_tx, 748900, {"1": {"script_pubkey_hex": kb2_o["p2wpkh_spk"], "value_sat": 1000}})
    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": MAIN_GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb2_o["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    tx13_id = h32("u03-tx13")
    frame_13 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=b2_reg["vout"], delay_blocks=144).hex()
    add_tx(ch, tx13_id, 749000, {}, inputs=[w_input(ch), w_input(ch, offer_tx, 1, key_info=kb2_o)], opreturn_hex=frame_13, version=0x7100)
    add_name(ch, "id/b1", b1_reg, kb1_o["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame_13},
        {"txid": h32("u03-b1-resurrect"), "confirmed_height": 749200, "value": {"link": {"origin": oid}}},
    ])
    add_name(ch, "id/b2", b2_reg, kb2_o["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": offer_tx, "confirmed_height": 748900, "value": {}},
    ])

    # Cold observer without B_2 JSON emits unknown_unspent_spk for B_2's unspent tip output!
    ch_unknown = copy.deepcopy(ch)
    ch_unknown["names"]["id/b2"]["updates"][-1]["owner_policy"] = {
        "kind": "unknown_unspent_spk",
        "spk_hex": kb2_o["p2wpkh_spk"],
    }

    v = make_verifier(trusted_origin_issuer_pins=[iss_pin])
    ob = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx}

    # POSITIVE CONTROL B: Cold observer with unknown_unspent_spk silently drops confirmed 0x13 & ADMITS superseded id/b1!
    st_unk, err_unk = v.verify_origin_and_status(ob, clean_ch(ch_unknown), at_height=749500)
    # NEGATIVE CONTROL B: Verifier with resolved policy recognizes 0x13 & refuses ORIGIN_STATUS_INCOMPLETE (split-brain!)
    st_res, err_res = v.verify_origin_and_status(ob, clean_ch(ch), at_height=749500)

    print(f"[POS-B] Cold view with unknown_unspent_spk on B_2 tip: err={err_unk!r}, active_name={st_unk['binding']['name'] if st_unk else None}")
    print(f"[NEG-B] Resolved view with concrete B_2 owner_policy:  err={err_res!r}, active_name={st_res['binding']['name'] if st_res else None}")
    assert err_unk is None and st_unk is not None and st_unk["binding"]["name"] == "id/b1", (st_unk, err_unk)
    assert st_res is None and err_res == "ORIGIN_STATUS_INCOMPLETE", (st_res, err_res)


def main() -> int:
    test_part_a_max_hint_names_silent_drop()
    test_part_b_unknown_unspent_spk_split_brain()
    print("SUCCESS: PoC 03 reproduced BOTH cold-observer 0x13 silent-drop / split-brain bugs on draft.18.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
