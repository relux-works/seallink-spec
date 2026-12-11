#!/usr/bin/env python3
"""PoC for H-24 [HIGH — Class II Spec-Only / Clean-Room Divergence]:
SPEC-04 §5.1 (D26-FORK-1 Rules (1) & (3), L193) covers ONLY P2WPKH/P2PKH in Rule (1)
and exempts Path-2 0x0c emancipation ONLY from "unspent pre-trigger P2WSH
unknown_unspent_spk on superseded B_1" in Rule (3) — omitting non-P2PKH
unsupported_script (P2SH a914..87, P2TR 5120.., OP_TRUE 51, spent P2WSH(OP_TRUE) 0020..).

A conforming clean-room Go/Rust implementation following SPEC-04 §5.1 L193 fails closed
ORIGIN_STATUS_INCOMPLETE on Path-2, letting a hostile guardian permanently brick
court-ordered / majority Path-2 0x0c emancipation.

In contrast, unmodified tools/seallink_verifier.py L7658-L7673 explicitly maps
non-P2PKH unsupported_script to unknown_pre_trigger_p2wsh=True (blocking Path-1 while
keeping Path-2 exempt!). This PoC proves that exact spec-vs-impl divergence:
  - Positive divergence proof: Path-2 0x0c emancipation SUCCEEDS on tools/ even when
    superseded B_1 holds pre-trigger P2SH (a914..87) or spent P2WSH(OP_TRUE) (0020..).
  - Negative control: Path-1 capacity/1 emancipation FAILS CLOSED ORIGIN_STATUS_INCOMPLETE
    under the exact same non-P2PKH unsupported_script on B_1.

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §5.1 (D26-FORK-1 Rules (1) & (3), L193)
  - spec/SPEC-02-ledger-and-names.md §2.2 (L69)
Impl citations:
  - tools/seallink_verifier.py L7658-L7673, L8410, L9573-L9578
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "300602010102010101"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h24:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h24:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 750500, now: int = 1770000000) -> dict[str, Any]:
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


def append_unsupported_update(ch: dict[str, Any], name: str, txid: str, h: int, raw_spk: bytes) -> None:
    rec = ch["names"][name]
    prev = rec["updates"][-1]
    out_script = sl.encode_name_output("NAME_UPDATE", raw_spk, name=name.encode("utf-8"), value=b"{}")
    rec["updates"].append({
        "op": "NAME_UPDATE",
        "txid": txid,
        "vout": 0,
        "confirmed_height": h,
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "owner_policy": {"kind": "unsupported_script", "spk_hex": raw_spk.hex()},
        "output_script_hex": out_script.hex(),
        "prev_input": {
            "txid": prev["txid"],
            "vout": prev["vout"],
            "witness_policy": copy.deepcopy(prev["owner_policy"]),
            "sighash_bytes": [0x01],
        },
    })


def main() -> None:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema must be enabled"
    ch = make_chain(tip_h=750500)
    ki_o, ki_cred = kp("iss-o"), kp("iss-cred")
    kw_g, k_adult = kp("ward-guard"), kp("adult")
    kd, ka, kc, kg1_o, kg1_gr, k_bs, k_ss, k_ss2 = (
        kp("disp"), kp("arb"), kp("chal"), kp("g1-o"), kp("g1-gr"), kp("bseal"), kp("sseal"), kp("sseal2")
    )

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = h32("bseal"), h32("sseal"), h32("ros"), h32("vac"), h32("rseal")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    maj_t = ch["block_times"]["749000"]
    maj_salt = h32("maj-salt")
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {
            "intended_name": "id/ward",
            "intended_owner_policy": kw_g["owner_pol"],
            "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_t}),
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
            "slots": [{"initial_guardian_commitment": sl.clause_commit(h32("g1-salt"), g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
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
        "request_sha256": h32("req-w"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_g["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": h32("w-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw_g["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32("w-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(ch, bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/ward", w_reg, kw_g["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)

    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)

    # Test BOTH non-P2PKH unsupported_script vectors on pre-trigger B_1:
    # (1) Legacy P2SH: a9 14 <20B> 87
    # (2) Spent P2WSH(OP_TRUE): 00 20 <sha256(0x51)> (classified unsupported_script when spent!)
    p2sh_spk = bytes.fromhex("a914" + "11" * 20 + "87")
    p2wsh_optrue_spk = b"\x00\x20" + sl.sha256(b"\x51")

    for label, raw_spk in (("P2SH(a914..87)", p2sh_spk), ("spent-P2WSH(OP_TRUE)", p2wsh_optrue_spk)):
        ch_p2 = copy.deepcopy(ch)
        append_unsupported_update(ch_p2, "id/ward", h32(f"b1-unsup-{label}"), 748800, raw_spk)
        if label.startswith("spent-"):
            # Spend P2WSH(OP_TRUE) back to kw_g so it is genuinely SPENT -> unsupported_script (never unknown_unspent_spk)
            prev_u = ch_p2["names"]["id/ward"]["updates"][-1]
            out_s2 = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(kw_g["p2wpkh_spk"]), name=b"id/ward", value=b"{}")
            ch_p2["names"]["id/ward"]["updates"].append({
                "op": "NAME_UPDATE",
                "txid": h32(f"b1-spend-{label}"),
                "vout": 0,
                "confirmed_height": 748810,
                "block_hash": bh(748810),
                "block_time": ch_p2["block_times"]["748810"],
                "owner_policy": kw_g["owner_pol"],
                "output_script_hex": out_s2.hex(),
                "prev_input": {
                    "txid": prev_u["txid"],
                    "vout": 0,
                    "witness_policy": {"kind": "unsupported_script", "spk_hex": raw_spk.hex()},
                    "sighash_bytes": [0x01],
                },
            })

        # Path-2 0x0c emancipation onto clean B_rec at h_rec=749050 -> h_promo=749194 (bt >= maj_t)
        rec_reg = {"txid": h32(f"brec-{label}"), "vout": 0}
        add_name(ch_p2, "id/adult-rec", rec_reg, k_adult["owner_pol"], {"link": {"origin": oid}}, first_h=749020, upd_h=749060)
        b_rec = {
            "binding_mode": "recovery",
            "genesis": GENESIS,
            "name": "id/adult-rec",
            "network": "main",
            "next_recovery_policy": vac_pol,
            "next_recovery_vout": 1,
            "origin_id": oid,
            "owner_policy": k_adult["owner_pol"],
            "registration": rec_reg,
            "seq": 2,
            "supersedes_binding_id": b1_id,
            "type": "seallink-name-binding/1",
        }
        rec_tx = h32(f"rectx-{label}")
        ch_p2["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx
        add_tx(
            ch_p2, rec_tx, 749050,
            {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
            inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
            opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b_rec), reg_txid_hex=rec_reg["txid"], reg_vout=0).hex(),
        )
        ob_p2 = {
            "majority_salt_hex": maj_salt,
            "name_binding": b1_obj,
            "name_binding_txid": bind_tx,
            "opened_majority_unix": maj_t,
            "origin": orig_env,
            "origin_anchor_txid": orig_atx,
            "recovery_bindings": [b_rec],
        }
        # Positive Class-II proof: tools/ L7658-7673 exempts Path-2 -> ADMIT, whereas SPEC-04 §5.1 Rule (3) omits non-P2PKH unsupported_script!
        st_p2, err_p2 = v.verify_origin_and_status(ob_p2, clean_ch(ch_p2))
        assert err_p2 is None and st_p2 is not None and st_p2["capacity"] == "autonomous", (label, st_p2, err_p2)
        print(f"PASS [Class-II divergence {label}]: tools/ exempts Path-2 0x0c -> ADMIT (capacity={st_p2['capacity']}), diverging from SPEC-04 §5.1 Rule (3) which exempts only unspent P2WSH!")

    # Negative control: Path-1 capacity/1 handover on B_1 with the SAME pre-trigger P2SH fails closed ORIGIN_STATUS_INCOMPLETE!
    ch_p1 = copy.deepcopy(ch)
    append_unsupported_update(ch_p1, "id/ward", h32("b1-p2sh-p1"), 748800, p2sh_spk)
    cap_p = {
        "basis_sha256": h32("cap-basis"),
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["749010"],
        "issuer": iss_role_pin,
        "network": "main",
        "next_status_policy": k_ss2["owner_pol"],
        "next_status_vout": 1,
        "origin_id": oid,
        "status_prev_outpoint": {"txid": sseal_tx, "vout": 0},
        "subject_new_owner_policy": k_adult["owner_pol"],
        "type": "seallink-capacity/1",
    }
    cap_env = sl.sign_envelope(cap_p, [ki_cred["sk"]])
    assert v._verify_object_wire(cap_env, expected_type="seallink-capacity/1")[0], "cap_env must be schema-valid"
    cap_tx = h32("cap-tx")
    ch_p1["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = cap_tx
    add_tx(
        ch_p1, cap_tx, 749010,
        {"1": {"script_pubkey_hex": k_ss2["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_in(ch_p1, sseal_tx, 0, key_info=k_ss)],
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
    )
    ob_p1 = {
        "capacity_record": cap_env,
        "majority_salt_hex": maj_salt,
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "opened_majority_unix": maj_t,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
    }
    st_p1, err_p1 = v.verify_origin_and_status(ob_p1, clean_ch(ch_p1))
    assert st_p1 is None and err_p1 == "ORIGIN_STATUS_INCOMPLETE", (st_p1, err_p1)
    print(f"PASS [negative-control]: Same pre-trigger P2SH on Path-1 fails closed -> {err_p1}")


if __name__ == "__main__":
    main()
