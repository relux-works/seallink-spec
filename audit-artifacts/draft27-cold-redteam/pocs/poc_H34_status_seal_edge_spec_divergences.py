#!/usr/bin/env python3
"""PoC for H-34 [MEDIUM — Class II Spec-Only / Clean-Room Divergence]:
Empirically tests all 4 status_seal edge gaps on unmodified tools/seallink_verifier.py:
  1. Mempool & shallow (< operator_min_depth) seallink-end/1 with matching end_record:
     SPEC-04 §2.1(6) table leaves this cell undefined; tools/ L7467/L7483 fails closed
     (mempool -> ORIGIN_STATUS_INCOMPLETE; shallow -> CHAIN_DEPTH_INSUFFICIENT; never admits dead subject).
  2. Cold owner_policy rotation of end_authority / capacity_authority:
     SPEC-04 §2.1(6) L43-46 matches by (name, registration) whereas L52-53 & §3.4(2) L121
     demand "exact authority NamePin match" (contradiction!). tools/ L7491/L7530 matches
     strictly by (name, registration) (_same_actor_reg) and SURVIVES cold authority rotation!
  3. Guardian-less person origin + capacity/1 spend:
     tools/ L7524 checks `"guardian_policy" in op` -> refuses ORIGIN_STATUS_INCOMPLETE (Class III).
  4. Historical at_height with future confirmed (h_spend > eval_h) or mempool end/1:
     SPEC-04 §2.1(6) omits this rule; tools/ L7468-7473 ignores future/mempool spends -> ADMIT!

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §2.1(6) (L43-55), §3.4(2) (L121), §4 (L170)
Impl citations:
  - tools/seallink_verifier.py L7465-7562
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h34:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h34:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = kp("funder")
    ftx = h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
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
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": ftx,
        "_fund_k": fk,
    }


def w_in(ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [w_in(ch)],
        "outputs": outs,
    }


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int, extra_updates: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra_updates)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema must be enabled"
    ch = make_chain(tip_h=750000)
    ki_o1, ki_o2, ki_cred1, ki_cred2 = kp("iss-o1"), kp("iss-o2"), kp("iss-c1"), kp("iss-c2")
    kb1, k_bs, k_ss, k_ss2, k_adult = kp("b1"), kp("bseal"), kp("sseal"), kp("sseal2"), kp("adult")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin1 = {"name": "id/reg", "owner_policy": ki_o1["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred1["xonly"]]}}
    iss_role_pin2 = {"name": "id/reg", "owner_policy": ki_o2["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred2["xonly"]]}}

    # Civil registry cleanly cold-rotates owner_policy (ki_o1 -> ki_o2) + link.cred (ki_cred1 -> ki_cred2) at h=749000!
    add_name(ch, "id/reg", iss_reg, ki_o1["owner_pol"], {"link": {"cred": ki_cred1["xonly"]}}, first_h=748000, upd_h=748100, extra_updates=[
        {"txid": h32("reg-rot-xfer"), "confirmed_height": 749000, "owner_policy": ki_o2["owner_pol"], "value": {}},
        {"txid": h32("reg-rot-self"), "confirmed_height": 749010, "owner_policy": ki_o2["owner_pol"], "value": {"link": {"cred": ki_cred2["xonly"]}}},
    ])

    bseal_tx, sseal_tx = h32("bseal"), h32("sseal")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/alice", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin1,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": h32("req-1"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred1["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    b1_reg = {"txid": h32("b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial", "genesis": GENESIS, "name": "id/alice", "network": "main",
        "origin_id": oid, "owner_policy": kb1["owner_pol"], "registration": b1_reg, "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bind_tx = h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_obj), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/alice", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)

    # Signed seallink-end/1 issued AFTER authority's cold owner_policy rotation (uses iss_role_pin2!)
    end_p = {
        "basis_sha256": h32("end-basis"),
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["749500"],
        "issuer": iss_role_pin2,
        "network": "main",
        "origin_id": oid,
        "reason": "death",
        "status_prev_outpoint": {"txid": sseal_tx, "vout": 0},
        "type": "seallink-end/1",
    }
    end_env = sl.sign_envelope(end_p, [ki_cred2["sk"]])
    end_frame = sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex()

    v6 = sv.Tier1Verifier(operator_min_depth=6, trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)
    base_ob = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx}

    # 1. Authority cold rotation (Class II contradiction between §2.1(6) L43-46 vs L52-53 "exact NamePin"):
    # Confirmed deep end/1 signed under rotated owner_policy ki_o2 -> tools/ L7491 matches (name, reg) -> SUBJECT_ENDED!
    ch_deep_end = copy.deepcopy(ch)
    end_tx = h32("end-tx-deep")
    ch_deep_end["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = end_tx
    add_tx(ch_deep_end, end_tx, 749500, {}, inputs=[w_in(ch_deep_end, sseal_tx, 0, key_info=k_ss)], opreturn_hex=end_frame)
    _, err_rot = v6.verify_origin_and_status({**base_ob, "end_record": end_env}, clean_ch(ch_deep_end))
    assert err_rot == "SUBJECT_ENDED", err_rot
    print(f"PASS [Class-II sub-part-2]: Cold-rotated end_authority (ki_o1->ki_o2) accepted by tools/ L7491 -> {err_rot} (contradicts §2.1(6) L52-53 'exact NamePin')")

    # 2. Mempool & shallow (depth=1 < operator_min_depth=6) matching end/1 (Class II undefined table cell):
    ch_mem = copy.deepcopy(ch)
    end_tx_m = h32("end-tx-mem")
    ch_mem["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = end_tx_m
    ch_mem["txs"][end_tx_m] = {
        "in_mempool": True,
        "inputs": [w_in(ch_mem, sseal_tx, 0, key_info=k_ss)],
        "outputs": {"0": {"script_pubkey_hex": end_frame, "value_sat": 0}},
    }
    _, err_mem = v6.verify_origin_and_status({**base_ob, "end_record": end_env}, clean_ch(ch_mem))
    assert err_mem == "ORIGIN_STATUS_INCOMPLETE", err_mem

    ch_sh = copy.deepcopy(ch)
    end_tx_s = h32("end-tx-shallow")
    ch_sh["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = end_tx_s
    add_tx(ch_sh, end_tx_s, 750000, {}, inputs=[w_in(ch_sh, sseal_tx, 0, key_info=k_ss)], opreturn_hex=end_frame)
    _, err_sh = v6.verify_origin_and_status({**base_ob, "end_record": end_env}, clean_ch(ch_sh))
    assert err_sh == "CHAIN_DEPTH_INSUFFICIENT", err_sh
    print(f"PASS [Class-II sub-part-1]: Matching mempool end/1 -> {err_mem}, shallow depth=1 end/1 -> {err_sh} (cell undefined in SPEC-04 §2.1(6) table)")

    # 3. Historical at_height=749200 ignores BOTH future confirmed end/1 (h=749500) AND mempool end/1 (Class II spec omission):
    st_h_conf, err_h_conf = v6.verify_origin_and_status({**base_ob, "end_record": end_env}, clean_ch(ch_deep_end), at_height=749200)
    assert err_h_conf is None and st_h_conf is not None and st_h_conf["capacity"] == "autonomous", (st_h_conf, err_h_conf)
    st_h_mem, err_h_mem = v6.verify_origin_and_status({**base_ob, "end_record": end_env}, clean_ch(ch_mem), at_height=749200)
    assert err_h_mem is None and st_h_mem is not None and st_h_mem["capacity"] == "autonomous", (st_h_mem, err_h_mem)
    print("PASS [Class-II sub-part-4]: Historical at_height=749200 ignores future confirmed (h=749500) & mempool end/1 -> ADMIT (omitted from SPEC-04 §2.1(6))")

    # 4. Negative control / sub-part 3: Guardian-less person origin + capacity/1 spend fails ORIGIN_STATUS_INCOMPLETE (L7524)
    ch_cap = copy.deepcopy(ch)
    cap_p = {
        "basis_sha256": h32("cap-basis"), "genesis": GENESIS, "issued_at": ch["block_times"]["749500"],
        "issuer": iss_role_pin2, "network": "main", "next_status_policy": k_ss2["owner_pol"],
        "next_status_vout": 1, "origin_id": oid, "status_prev_outpoint": {"txid": sseal_tx, "vout": 0},
        "subject_new_owner_policy": k_adult["owner_pol"], "type": "seallink-capacity/1",
    }
    cap_env = sl.sign_envelope(cap_p, [ki_cred2["sk"]])
    cap_tx = h32("cap-tx")
    ch_cap["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = cap_tx
    add_tx(ch_cap, cap_tx, 749500, {"1": {"script_pubkey_hex": k_ss2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(ch_cap, sseal_tx, 0, key_info=k_ss)], opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex())
    _, err_cap = v6.verify_origin_and_status({**base_ob, "capacity_record": cap_env}, clean_ch(ch_cap))
    assert err_cap == "ORIGIN_STATUS_INCOMPLETE", err_cap
    # Live clean origin without end_tx -> ADMIT
    st_clean, err_clean = v6.verify_origin_and_status(base_ob, clean_ch(ch))
    assert err_clean is None and st_clean is not None and st_clean["capacity"] == "autonomous", (st_clean, err_clean)
    print(f"PASS [negative-control & sub-part-3]: Guardian-less person capacity/1 -> {err_cap}; live unspent status_seal -> ADMIT")


if __name__ == "__main__":
    main()
