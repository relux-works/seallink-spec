#!/usr/bin/env python3
"""PoC for H-S3-12 (Class I — HIGH Schema/Journal Defects + Class II Guard Checks):
`guardian_slot` Durable Closure Defects:
  1. Defect 1 (Class I — LIVE SCHEMA + COMMITMENT DIVERGENCE):
     `schemas/invocation.schema.json#/$defs/ClosureSubject` L499 STILL permits mutable
     `"slot": 1..8` on `subject_kind = "guardian_slot"`, contradicting SPEC-04 §3.4(4)
     & SPEC-06 §6(1) ("omitting mutable slot"). Unmodified `FencedJournal.append("closure", ...,
     validate_entry=True)` ACCEPTS a `"slot"`-bearing guardian_slot closure under strict
     Draft 2020-12 validation and computes a DIVERGENT `journal_commitment`!
  2. Defect 2 (Class I — LIVE SCHEMA + RETAIN_ACTIVE BURN):
     `schemas/invocation.schema.json#/$defs/JournalEntry` L578 omits `observed_height` from
     `required`. A schema-valid `guardian_slot` SEAL_SPENT closure omitting `observed_height`
     is accepted by `FencedJournal.append(..., validate_entry=True)`, and then inside
     `tools/seallink_verifier.py:8933-8939` (`trace_slot` at `max_h = roster_eff_h`) causes
     `0x0f retain_active` to BURN Slot 1 to `contested_burned` (even though the spend was
     observed AFTER `eff_h(2)`), whereas setting `observed_height > eff_h(2)` keeps Slot 1
     non-burned (`halted`)!
  3. Defects 3 & 4 (Class II Code Guards):
     - Defect 3 (F-37 RBF `T_halt_1 -> T_halt_2` confirming at `h > eff_h(2)`): `trace_slot`
       L8848/L8865 uses spend-first evaluation, advancing Slot 1 cleanly to `vacant`!
     - Defect 4 (Historical `at_height` closure scoping): L8930 (`not is_hist_cutoff`) and
       L6287 (`at_height is None`) isolate historical queries from live closures!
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
    FencedJournal,
    Tier1Verifier,
    make_name_history,
    make_segwit_input,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h-s3-12:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-12:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    jid = _h32("jid-12")
    oid_dummy = _h32("oid-dummy")
    op_dummy = {"txid": _h32("act-dummy"), "vout": 1}

    # --- Defect 1 (Class I): invocation.schema.json L499 permits mutable "slot" -> journal_commitment divergence! ---
    j_canon = FencedJournal(jid, chain_scope=("main", GENESIS))
    j_slot = FencedJournal(jid, chain_scope=("main", GENESIS))
    body_canon = {
        "cause": "SEAL_SPENT",
        "observed_at": 1770000000,
        "observed_height": 750000,
        "spend_txid": _h32("sp1"),
        "subject": {"origin_id": oid_dummy, "outpoint": op_dummy, "subject_kind": "guardian_slot"},
    }
    body_with_slot = {
        "cause": "SEAL_SPENT",
        "observed_at": 1770000000,
        "observed_height": 750000,
        "spend_txid": _h32("sp1"),
        "subject": {"origin_id": oid_dummy, "outpoint": op_dummy, "slot": 1, "subject_kind": "guardian_slot"},
    }
    # Both PASS strict Draft 2020-12 schema validation!
    assert validate_against_schema("schemas/invocation.schema.json#/$defs/ClosureSubject", body_with_slot["subject"], require_jsonschema=True) is None
    j_canon.append("closure", body_canon, validate_entry=True)
    j_slot.append("closure", body_with_slot, validate_entry=True)
    assert j_canon.commitment != j_slot.commitment
    print(f"[EXPLOIT CONFIRMED — Defect 1] invocation.schema.json L499 permits mutable 'slot' on guardian_slot closure -> strict Draft 2020-12 ACCEPTS it and produces DIVERGENT journal_commitment ({j_slot.commitment[:12]} != {j_canon.commitment[:12]})!")

    # --- Build ward with Rev 1 -> 0x0f Rev 2 (retain_active Slot 1, eff_h(2) = 749044) ---
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kg1_o, kg1_gr, kg1_s, kw_o = _kp("disp"), _kp("arb"), _kp("chal"), _kp("g1-o"), _kp("g1-gr"), _kp("g1-s"), _kp("ward")
    k_bs, k_ss = _kp("bs"), _kp("ss")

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

    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name("id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, 748000, 748100)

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

    ds1 = _h32("ds1")
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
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
            "slots": [{"initial_guardian_commitment": sl.clause_commit(ds1, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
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
    w_bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/ward1", "network": "main", "origin_id": oid, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    bind_tx = _h32("bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(bind_tx, 748500, {}, inputs=[w_in(bseal_tx, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name("id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk_b, act_ws = sl.compile_script_policy(act_pol)
    assert act_ws is not None
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    gid1 = sl.object_id(g1_rec_p)
    g1_assent_p = {
        "expires_at": btimes["748700"] + 3600,
        "genesis": GENESIS,
        "issued_at": btimes["748700"] - 60,
        "network": "main",
        "nonce": _h32("ga1"),
        "party_id": "g1",
        "party_name": "id/g1",
        "party_role": "guardian",
        "target_id": gid1,
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }
    g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
    act_tx = _h32("act1")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(
        act_tx,
        748700,
        {"1": {"script_pubkey_hex": act_spk_b.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )

    # 0x0f Rev 2 at h=748900 -> eff_h(2) = 749044, retain_active Slot 1
    ros2_p = {
        "arbiter_pk": ka["pk33"],
        "challenger_pk": kc["pk33"],
        "disposer_pk": kd["pk33"],
        "effective_delay_blocks": 144,
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "network": "main",
        "next_roster_policy": vac_pol,
        "next_roster_vout": 1,
        "origin_id": oid,
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": ros_tx, "vout": 0},
        "quorums": orig_p["guardian_policy"]["quorums"],
        "revision": 2,
        "revision_size": 1,
        "slots": [{"action": "retain_active", "active_outpoint": {"txid": act_tx, "vout": 1}, "guardian_id": gid1, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    ros2_env = sl.sign_envelope(ros2_p, [ki_cred["sk"]])
    ros2_tx = _h32("ros2")
    ch["txs"][ros_tx]["outputs"]["0"]["spent_by_txid"] = ros2_tx
    add_tx(
        ros2_tx,
        748900,
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": ros_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x0f, sl.content_addr(ros2_env)).hex(),
    )
    ob = {
        "guardian_assents": [g1_assent_env],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": ds1}},
        "name_binding": w_bnd,
        "name_binding_txid": bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "roster_records": [ros2_env],
    }
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # --- Defect 2 (Class I): Schema-valid closure omitting optional observed_height BURNS retain_active to contested_burned! ---
    subj_slot = {"origin_id": oid, "outpoint": {"txid": act_tx, "vout": 1}, "subject_kind": "guardian_slot"}
    j_no_oh = FencedJournal(_h32("j-no-oh"), chain_scope=("main", GENESIS))
    j_no_oh.append("closure", {"cause": "SEAL_SPENT", "observed_at": now, "spend_txid": _h32("evicted-halt"), "subject": subj_slot}, validate_entry=True)
    st_no_oh, err_no_oh = v.verify_origin_and_status(ob, ChainView(ch), journal=j_no_oh)
    assert err_no_oh is None and st_no_oh is not None and st_no_oh["slots"][1]["state"] == "contested_burned", st_no_oh

    # Negative Control Defect 2: With observed_height = 749500 > eff_h(2) = 749044, Slot 1 stays "halted" (NOT burned!)
    j_with_oh = FencedJournal(_h32("j-with-oh"), chain_scope=("main", GENESIS))
    j_with_oh.append("closure", {"cause": "SEAL_SPENT", "observed_at": now, "observed_height": 749500, "spend_txid": _h32("evicted-halt"), "subject": subj_slot}, validate_entry=True)
    st_with_oh, err_with_oh = v.verify_origin_and_status(ob, ChainView(ch), journal=j_with_oh)
    assert err_with_oh is None and st_with_oh is not None and st_with_oh["slots"][1]["state"] == "halted", st_with_oh
    print("[EXPLOIT CONFIRMED — Defect 2] Schema-valid guardian_slot SEAL_SPENT omitting optional observed_height (invocation.schema.json L578) BURNS 0x0f retain_active to contested_burned at L8934 (vs 'halted' when observed_height=749500 > eff_h(2))!")

    # --- Defect 3 (Class II code guard): RBF T_halt_2 != T_halt_1 confirmed at 749100 > eff_h(2)=749044 ---
    j_rbf = FencedJournal(_h32("j-rbf"), chain_scope=("main", GENESIS))
    j_rbf.append("closure", {"cause": "SEAL_SPENT", "observed_at": now, "observed_height": 749000, "spend_txid": _h32("t-halt-1"), "subject": subj_slot}, validate_entry=True)
    ch_rbf = copy.deepcopy(ch)
    t_halt_2 = _h32("t-halt-2-rbf")
    ch_rbf["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = t_halt_2
    ch_rbf["txs"][t_halt_2] = {
        "block_hash": _bh(749100),
        "block_time": btimes["749100"],
        "confirmed_height": 749100,
        "inputs": [{"prev_txid": act_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, act_ws.hex()]}],
        "outputs": {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
    }
    st_rbf, err_rbf = v.verify_origin_and_status(ob, ChainView(ch_rbf), journal=j_rbf)
    assert err_rbf is None and st_rbf is not None and st_rbf["slots"][1]["state"] == "vacant", st_rbf

    # --- Defect 4 (Class II code guard): Historical at_height=748800 ignores live guardian_slot closure! ---
    st_hist, err_hist = v.verify_origin_and_status(ob, ChainView(ch), journal=j_with_oh, at_height=748800)
    assert err_hist is None and st_hist is not None and st_hist["slots"][1]["state"] == "active", st_hist
    print("[CLASS II SUB-CHECKS] Spend-first L8865 handles RBF T_halt_2 cleanly (-> vacant) and L8930 isolates at_height=748800 from live closures (-> active)!")
    print("ALL H-S3-12 ASSERTIONS PASSED (Class I — HIGH).")


if __name__ == "__main__":
    main()
