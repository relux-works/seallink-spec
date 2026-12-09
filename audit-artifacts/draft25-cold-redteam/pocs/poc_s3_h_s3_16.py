#!/usr/bin/env python3
"""PoC for H-S3-16 (Class II — MEDIUM Spec Gaps & Refusal-Code Divergence):
Guardian Slot & Roster Carry-Over Gaps:
  1. Gap A (`0x0f retain_vacant` pre-`eff_h` spend): Slot 1's retained vacant UTXO is spent
     inside `[h_roster, eff_h)` while Slot 2 (`retain_active`) is healthy. SPEC-04 §3.5(4)
     defines single-slot `contested_burned` fallback ONLY for `retain_active`;
     tools/seallink_verifier.py:9109 extends it to `retain_vacant` -> Slot 1 = contested_burned,
     Slot 2 stays active!
  2. Gap B (Withheld `guardian_records` / tampered `initial_guardian_disclosures` on uncited Slot 3):
     On a 2-of-3 ward where all 3 slots activated via `0x12`, omitting Slot 3's `seallink-guardian/1`
     OR tampering `initial_guardian_disclosures["3"]` causes tools/seallink_verifier.py:8595/8654
     to mark Slot 3 `contested_burned` and ADMIT a 2-of-3 statement signed by Slots 1 & 2 —
     contradicting SPEC-04 §2.1(5) (`initial_guardian_commitment` mismatch -> `ORIGIN_UNVERIFIED`)!
  3. Gap C (Incoming guardian assent evaluation height): Guardian G1 activates at h_init=748700
     with link.grant=K1, later rotates link.grant=K2 at h=748800. tools/seallink_verifier.py:8638
     evaluates incoming assent strictly at h_init=748700 -> Slot 1 remains active (undocumented in
     SPEC-04 §3.4(4))!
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
    sk = sl.deterministic_privkey(f"poc-h-s3-16:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-16:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}

    fk = _kp("funder")
    ftx = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kw_o, k_bs, k_ss = _kp("disp"), _kp("arb"), _kp("chal"), _kp("ward"), _kp("bs"), _kp("ss")
    kg1_o, kg1_gr1, kg1_gr2, kg1_s = _kp("g1-o"), _kp("g1-gr1"), _kp("g1-gr2"), _kp("g1-s")
    kg2_o, kg2_gr, kg2_s = _kp("g2-o"), _kp("g2-gr"), _kp("g2-s")
    kg3_o, kg3_gr, kg3_s = _kp("g3-o"), _kp("g3-gr"), _kp("g3-s")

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
            ftx: {
                "block_hash": _bh(748000),
                "block_time": btimes["748000"],
                "confirmed_height": 748000,
                "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1_000_000}},
            }
        },
    }

    def w_in(ptx: str = ftx, pv: int = 0, ki: dict[str, Any] = fk) -> dict[str, Any]:
        return make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(c: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        c["txs"][txid] = {"block_hash": _bh(h), "block_time": btimes[str(h)], "confirmed_height": h, "inputs": inputs if inputs is not None else [w_in()], "outputs": outs}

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

    g1_reg, g2_reg, g3_reg = {"txid": _h32("g1-fu"), "vout": 0}, {"txid": _h32("g2-fu"), "vout": 0}, {"txid": _h32("g3-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    g2_pin = {"name": "id/g2", "owner_policy": kg2_o["owner_pol"], "registration": g2_reg}
    g3_pin = {"name": "id/g3", "owner_policy": kg3_o["owner_pol"], "registration": g3_reg}
    g1_nrec = add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr1["xonly"]}}, 748000, 748100)
    # Gap C: G1 later rotates link.grant K1 -> K2 at h=748800 (AFTER h_init=748700!)
    g1_nrec["updates"].append({
        "block_hash": _bh(748800), "block_time": btimes["748800"], "confirmed_height": 748800,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(kg1_o["p2wpkh_spk"]), name=b"id/g1", value=sl.jcs_encode({"link": {"grant": kg1_gr2["xonly"]}})).hex(),
        "owner_policy": kg1_o["owner_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": g1_nrec["updates"][-1]["txid"], "vout": 0, "witness_policy": kg1_o["owner_pol"]},
        "txid": _h32("g1-rot-k2"), "vout": 0,
    })
    add_name(ch, "id/g2", g2_reg, kg2_o["owner_pol"], {"link": {"grant": kg2_gr["xonly"]}}, 748000, 748100)
    add_name(ch, "id/g3", g3_reg, kg3_o["owner_pol"], {"link": {"grant": kg3_gr["xonly"]}}, 748000, 748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bs, ss, ros, v1, v2, v3, rs = _h32("bs"), _h32("ss"), _h32("ros"), _h32("v1"), _h32("v2"), _h32("v3"), _h32("rs")
    add_tx(ch, bs, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ss, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    for t in (ros, v1, v2, v3, rs):
        add_tx(ch, t, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    ds1, ds2, ds3 = _h32("ds1"), _h32("ds2"), _h32("ds3")
    q_maj = {"den": 3, "min": 2, "num": 2}  # 2-of-3 quorum
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_maj, "custody_change": q_maj, "effect_grant": q_maj, "routine_read": q_maj},
            "revision": 1, "revision_size": 3,
            "roster_seal": {"script_policy": vac_pol, "txid": ros, "vout": 0},
            "slots": [
                {"initial_guardian_commitment": sl.clause_commit(ds1, g1_pin), "slot": 1, "vacant_utxo": {"txid": v1, "vout": 0}},
                {"initial_guardian_commitment": sl.clause_commit(ds2, g2_pin), "slot": 2, "vacant_utxo": {"txid": v2, "vout": 0}},
                {"initial_guardian_commitment": sl.clause_commit(ds3, g3_pin), "slot": 3, "vacant_utxo": {"txid": v3, "vout": 0}},
            ],
        },
        "issuer": iss_role_pin,
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rs, "vout": 0}},
        "network": "main",
        "origin_class": "agent",
        "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    oatx = _h32("oatx")
    add_tx(ch, oatx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())
    w_reg = {"txid": _h32("w-fu"), "vout": 0}
    w_bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/ward1", "network": "main", "origin_id": oid, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    btx = _h32("btx")
    ch["txs"][bs]["outputs"]["0"]["spent_by_txid"] = btx
    add_tx(ch, btx, 748500, {}, inputs=[w_in(bs, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    grecs, gassents, act_txs, gids = {}, {}, {}, {}
    for sn, gpin, gsk, gsk_s, vtx in [
        (1, g1_pin, kg1_gr1["sk"], kg1_s, v1),
        (2, g2_pin, kg2_gr["sk"], kg2_s, v2),
        (3, g3_pin, kg3_gr["sk"], kg3_s, v3),
    ]:
        apol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], gsk_s["pk33"])}
        grec_p = {
            "activation_mode": "initial", "active_policy": apol, "active_vout": 1, "genesis": GENESIS,
            "guardian": gpin, "issuer": iss_role_pin, "network": "main", "origin_id": oid,
            "prev_outpoint": {"txid": vtx, "vout": 0}, "revision": 1, "slot": sn, "term": {"mode": "indefinite"},
            "type": "seallink-guardian/1",
        }
        grec_e = sl.sign_envelope(grec_p, [ki_cred["sk"]])
        gid = sl.object_id(grec_p)
        ga_e = sl.sign_envelope({
            "expires_at": btimes["748700"] + 3600, "genesis": GENESIS, "issued_at": btimes["748700"] - 60,
            "network": "main", "nonce": _h32(f"ga-{sn}"), "party_id": f"g{sn}", "party_name": gpin["name"],
            "party_role": "guardian", "target_id": gid, "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
        }, [gsk])
        atx = _h32(f"act-{sn}")
        ch["txs"][vtx]["outputs"]["0"]["spent_by_txid"] = atx
        add_tx(ch, atx, 748700, {"1": {"script_pubkey_hex": sl.compile_script_policy(apol)[0].hex(), "value_sat": 1000}}, inputs=[{"prev_txid": vtx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opret=sl.encode_opreturn(0x12, sl.content_addr(grec_e)).hex())
        grecs[sn], gassents[sn], act_txs[sn], gids[sn] = grec_e, ga_e, atx, gid

    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    peer_pin = {"name": "id/peer", "owner_policy": fk["owner_pol"], "registration": {"txid": _h32("pfu"), "vout": 0}}
    stmt_p = {
        "genesis": GENESIS,
        "guardian_context": {"event_class": "contract_assent", "origin_id": oid, "revision": 1, "ward_name": "id/ward1"},
        "issuer": {"name": "id/ward1", "owner_policy": kw_o["owner_pol"], "registration": w_reg},
        "network": "main", "not_after": now + 3600, "not_before": now - 60, "seq": 1,
        "statement_kind": "identity-link", "subject": {"peer": peer_pin, "relation": "contact"}, "type": "seallink-statement/1",
    }
    # Slot 1 signs with rotated live key kg1_gr2; Slot 2 signs with kg2_gr!
    stmt_env = {
        "guardian_approvals": [
            {"guardian_name": "id/g1", "revision": 1, "signatures": {"policy": {"m": 1, "pks": [kg1_gr2["xonly"]]}, "sigs": [{"pk": kg1_gr2["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(stmt_p, 1, "id/g1"), kg1_gr2["sk"])}]}, "slot": 1},
            {"guardian_name": "id/g2", "revision": 1, "signatures": {"policy": {"m": 1, "pks": [kg2_gr["xonly"]]}, "sigs": [{"pk": kg2_gr["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(stmt_p, 2, "id/g2"), kg2_gr["sk"])}]}, "slot": 2},
        ],
        "payload": stmt_p,
    }

    # Gap C + Negative Control: Full bundle ADMITS (proving G1 incoming assent at h_init=748700 survived h=748800 link.grant rotation!)
    ob_full = {
        "guardian_assents": list(gassents.values()), "guardian_records": list(grecs.values()),
        "initial_guardian_disclosures": {"1": {"salt_hex": ds1}, "2": {"salt_hex": ds2}, "3": {"salt_hex": ds3}},
        "name_binding": w_bnd, "name_binding_txid": btx, "origin": orig_env, "origin_anchor_txid": oatx,
    }
    res_full = v.verify_statement(stmt_env, ChainView(ch), origin_bundle=ob_full)
    assert res_full.verdict == "ADMIT", res_full
    print("[CLASS II — Gap C] Incoming guardian assent evaluated strictly at h_init=748700 (L8638) -> survives later link.grant K1->K2 rotation!")

    # Gap B: Omit Slot 3's guardian_record OR tamper Slot 3's initial_guardian_disclosures ->
    # Tier1Verifier L8595/L8654 marks Slot 3 contested_burned and ADMITS 2-of-3 statement (contradicting SPEC-04 §2.1(5) ORIGIN_UNVERIFIED)!
    ob_omit_g3 = {**ob_full, "guardian_records": [grecs[1], grecs[2]]}
    res_omit = v.verify_statement(stmt_env, ChainView(ch), origin_bundle=ob_omit_g3)
    assert res_omit.verdict == "ADMIT", res_omit
    ob_bad_disc3 = {**ob_full, "initial_guardian_disclosures": {"1": {"salt_hex": ds1}, "2": {"salt_hex": ds2}, "3": {"salt_hex": _h32("wrong-salt")}}}
    res_badd = v.verify_statement(stmt_env, ChainView(ch), origin_bundle=ob_bad_disc3)
    assert res_badd.verdict == "ADMIT", res_badd
    print("[CLASS II — Gap B] Withheld Slot 3 guardian_record OR tampered initial_guardian_disclosures['3'] silently marks Slot 3 contested_burned (L8595/L8654) and ADMITS 2-of-3 statement (contradicting SPEC-04 §2.1(5) ORIGIN_UNVERIFIED)!")

    # Gap A: 0x0f Rev 2 declares retain_vacant(v3) for Slot 3 (keep v3 unspent initially, then spend v3 at 748950 < eff_h=749044!)
    ch_a = copy.deepcopy(ch)
    del ch_a["txs"][v3]["outputs"]["0"]["spent_by_txid"]  # v3 starts unspent at Rev 1
    # Spend v3 at h=748950 (< eff_h(2)=749044!) via 0x12 -> no longer vacant at eff_h(2)!
    ch_a["txs"][v3]["outputs"]["0"]["spent_by_txid"] = act_txs[3]
    ch_a["txs"][act_txs[3]]["confirmed_height"] = 748950
    ch_a["txs"][act_txs[3]]["block_hash"] = _bh(748950)
    ch_a["txs"][act_txs[3]]["block_time"] = btimes["748950"]
    ros2_p = {
        "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"],
        "effective_delay_blocks": 144, "genesis": GENESIS, "issuer": iss_role_pin, "network": "main",
        "next_roster_policy": vac_pol, "next_roster_vout": 1, "origin_id": oid,
        "prev_revision": 1, "prev_roster_outpoint": {"txid": ros, "vout": 0},
        "quorums": orig_p["guardian_policy"]["quorums"], "revision": 2, "revision_size": 3,
        "slots": [
            {"action": "retain_active", "active_outpoint": {"txid": act_txs[1], "vout": 1}, "guardian_id": gids[1], "slot": 1},
            {"action": "retain_active", "active_outpoint": {"txid": act_txs[2], "vout": 1}, "guardian_id": gids[2], "slot": 2},
            {"action": "retain_vacant", "slot": 3, "vacant_outpoint": {"txid": v3, "vout": 0}},
        ],
        "type": "seallink-guardian-roster/1",
    }
    ros2_e = sl.sign_envelope(ros2_p, [ki_cred["sk"]])
    ros2_tx = _h32("ros2-ga")
    ch_a["txs"][ros]["outputs"]["0"]["spent_by_txid"] = ros2_tx
    add_tx(ch_a, ros2_tx, 748900, {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}}, inputs=[{"prev_txid": ros, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opret=sl.encode_opreturn(0x0f, sl.content_addr(ros2_e)).hex())
    st_ga, err_ga = v.verify_origin_and_status({**ob_full, "roster_records": [ros2_e]}, ChainView(ch_a))
    assert err_ga is None and st_ga is not None and st_ga["roster"]["revision"] == 2, (st_ga, err_ga)
    assert st_ga["slots"][1]["state"] == "active" and st_ga["slots"][2]["state"] == "active" and st_ga["slots"][3]["state"] == "contested_burned", st_ga["slots"]
    print("[CLASS II — Gap A] 0x0f retain_vacant spent pre-eff_h marks ONLY Slot 3 contested_burned (L9109) while Slots 1 & 2 stay active (unspecified in SPEC-04 §3.5(4))!")
    print("ALL H-S3-16 ASSERTIONS PASSED (Class II — MEDIUM).")


if __name__ == "__main__":
    main()
