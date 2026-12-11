#!/usr/bin/env python3
"""PoC for H-28 [HIGH — Class II Direct Normative Self-Contradiction]:
SPEC-04 §3.5(4) (L161) simultaneously requires BOTH:
  (A) `eff_h(R + 1) = max(eff_h(R), h_roster(R + 1) + effective_delay_blocks(R + 1))`
      ("still allowing corrective 0x0f transitions during a pending delay window"), AND
  (B) `every confirmed 0x0f spend MUST satisfy h_roster >= eff_h(R)`
      (which mathematically renders `max(...)` dead code and permanently bricks
      any overlapping corrective 0x0f confirmed at h_roster(R+1) < eff_h(R)!).

Empirical verification on unmodified tools/seallink_verifier.py (L10251, L10299-10305):
  - Positive divergence proof: tools/ enforces ONLY `h_rtx_ro >= h_origin` (L10251) and
    `roster_eff_h = max(prev_roster_eff_h, h_rtx_ro + effective_delay_blocks)` (L10299),
    so corrective Rev 3 confirmed at h_roster(3) = 748850 << eff_h(2) = 749808 ADMITS
    with revision=3 at tip=749900 (eff_h(3) = max(749808, 748850+10) = 749808), directly
    diverging from any clean-room Go/Rust verifier enforcing `h_roster >= eff_h(R)`!
  - Negative controls:
    (1) Evaluating before eff_h(2) (at_height=749500 < 749808) keeps Rev 1 active.
    (2) Confirming Rev 2 at h_roster < h_origin fails ORIGIN_STATUS_INCOMPLETE (L10251).

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §3.5(4) (L161)
Impl citations:
  - tools/seallink_verifier.py L10248-10305
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "300602010102010101"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h28:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h28:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 749900, now: int = 1770000000) -> dict[str, Any]:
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


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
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
    ch = make_chain(tip_h=749900)
    ki_o, ki_cred = kp("iss-o"), kp("iss-cred")
    kw_o, kg1_o, kg1_gr = kp("ward-o"), kp("g1-o"), kp("g1-gr")
    kd, ka, kc, k_bs, k_ss = kp("disp"), kp("arb"), kp("chal"), kp("bseal"), kp("sseal")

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

    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 10,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(h32("g1-disc"), g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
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
        "origin_class": "agent",
        "request_sha256": h32("req-w"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": h32("w-fu"), "vout": 0}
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
    w_bind_tx = h32("w-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    add_tx(ch, w_bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)

    # Rev 2 (0x0f) confirms at h_roster(2) = 748800 with effective_delay_blocks = 1008 -> eff_h(2) = 749808
    rev2_p = {
        "arbiter_pk": ka["pk33"],
        "challenger_pk": kc["pk33"],
        "disposer_pk": kd["pk33"],
        "effective_delay_blocks": 1008,
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "network": "main",
        "next_roster_policy": vac_pol,
        "next_roster_vout": 1,
        "origin_id": oid,
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": ros_tx, "vout": 0},
        "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
        "revision": 2,
        "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": vac_pol, "new_vacant_vout": 2, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    rev2_env = sl.sign_envelope(rev2_p, [ki_cred["sk"]])
    rev2_tx = h32("ros-rev2")
    ch["txs"][ros_tx]["outputs"]["0"]["spent_by_txid"] = rev2_tx
    add_tx(
        ch, rev2_tx, 748800,
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}, "2": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": ros_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0f, sl.content_addr(rev2_env)).hex(),
    )

    # Overlapping corrective Rev 3 (0x0f) confirms at h_roster(3) = 748850 << eff_h(2) = 749808!
    # Violates SPEC-04 §3.5(4) L161's clause `h_roster >= eff_h(R)` (748850 < 749808),
    # while matching L161's contradictory `max(eff_h(R), h_roster(R+1) + delay)` clause!
    rev3_p = {
        "arbiter_pk": ka["pk33"],
        "challenger_pk": kc["pk33"],
        "disposer_pk": kd["pk33"],
        "effective_delay_blocks": 10,
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "network": "main",
        "next_roster_policy": vac_pol,
        "next_roster_vout": 1,
        "origin_id": oid,
        "prev_revision": 2,
        "prev_roster_outpoint": {"txid": rev2_tx, "vout": 1},
        "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
        "revision": 3,
        "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": vac_pol, "new_vacant_vout": 2, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    rev3_env = sl.sign_envelope(rev3_p, [ki_cred["sk"]])
    rev3_tx = h32("ros-rev3")
    ch["txs"][rev2_tx]["outputs"]["1"]["spent_by_txid"] = rev3_tx
    add_tx(
        ch, rev3_tx, 748850,
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}, "2": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rev2_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0f, sl.content_addr(rev3_env)).hex(),
    )

    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ob = {
        "name_binding": w_bnd,
        "name_binding_txid": w_bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "roster_records": [rev2_env, rev3_env],
    }

    # Positive Class-II divergence proof: at tip=749900 >= eff_h(3)=749808, tools/ ADMITS Rev 3
    # despite h_roster(3)=748850 < eff_h(2)=749808 (clean-room obeying `h_roster >= eff_h(R)` returns ORIGIN_STATUS_INCOMPLETE!)
    st_ov, err_ov = v.verify_origin_and_status(ob, clean_ch(ch))
    assert err_ov is None and st_ov is not None and st_ov["roster"]["revision"] == 3, (st_ov, err_ov)
    print(f"PASS [Class-II divergence]: tools/ ADMITS overlapping corrective Rev 3 (h_roster=748850 < eff_h(2)=749808) -> active revision={st_ov['roster']['revision']}, contradicting SPEC-04 §3.5(4) L161 `h_roster >= eff_h(R)`!")

    # Negative control 1: Before eff_h(2) (at_height=749500 < 749808), Rev 1 stays active
    st_pre, err_pre = v.verify_origin_and_status(ob, clean_ch(ch), at_height=749500)
    assert err_pre is None and st_pre is not None and st_pre["roster"]["revision"] == 1, (st_pre, err_pre)
    print(f"PASS [negative-control-1]: Prior to eff_h(2)=749808 (at_height=749500), Rev 1 stays active -> revision={st_pre['roster']['revision']}")

    # Negative control 2: 0x0f confirmed strictly BEFORE h_origin (748250 < 748300) IS rejected by tools/ L10251
    ch_bad = copy.deepcopy(ch)
    ch_bad["txs"][rev2_tx]["confirmed_height"] = 748250
    ch_bad["txs"][rev2_tx]["block_hash"] = bh(748250)
    ch_bad["txs"][rev2_tx]["block_time"] = ch_bad["block_times"]["748250"]
    st_bad, err_bad = v.verify_origin_and_status(ob, clean_ch(ch_bad))
    assert st_bad is None and err_bad == "ORIGIN_STATUS_INCOMPLETE", (st_bad, err_bad)
    print(f"PASS [negative-control-2]: 0x0f confirmed < h_origin fails closed -> {err_bad}")


if __name__ == "__main__":
    main()
