"""Empirical Phase-2 public-API verification for H-S3-06 through H-S3-10.

Strict Draft 2020-12 jsonschema active on all objects & ChainViews.
ZERO private _helper() calls, ZERO monkey-patching.
Every test verifies BOTH a positive exploit/defect AND a paired honest/negative control.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib_s3_common as c
import poc_s3_origin_rebind_and_emancipation as t1
import seallink_ref as sl
import seallink_verifier as sv


def make_ward_identity_link_stmt(fx: dict, *, tag: str, slot_signers: list[tuple[int, str, bytes]], revision: int = 1, h_issued: int | None = None) -> dict:
    ch = fx["ch"]
    oid = fx["oid"]
    now_t = ch["now"] if h_issued is None else ch["block_times"][str(h_issued)]
    peer_k = c.kp(f"{tag}-peer")
    sp = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "statement_kind": "identity-link",
        "issuer": {
            "name": fx["b1_name"],
            "registration": fx["b1_reg"],
            "owner_policy": fx["keys"]["ward_o"]["owner_pol"],
        },
        "seq": 1,
        "not_before": now_t - 600,
        "not_after": now_t + 360000,
        "subject": {
            "relation": "contact",
            "peer": {
                "name": f"id/{tag}-peer",
                "owner_policy": peer_k["owner_pol"],
                "registration": {"txid": c.h32(f"{tag}-peer-fu"), "vout": 0},
            },
        },
        "guardian_context": {
            "origin_id": oid,
            "ward_name": fx["b1_name"],
            "revision": revision,
            "event_class": "contract_assent",
        },
    }
    approvals = [
        {"slot": sn, "revision": revision, "guardian_name": gname, "signers": [gsk]}
        for sn, gname, gsk in slot_signers
    ]
    return sl.sign_guardian_envelope(sp, approvals)


def _make_ward_contract_and_assent(fx: dict, *, tag: str, h_anchor: int) -> tuple[dict, dict, str]:
    ch = fx["ch"]
    oid = fx["oid"]
    _, anc_bt = c.ensure_block(ch, h_anchor)
    k_bob_o = c.kp(f"{tag}-bob-o")
    k_bob_gr = c.kp(f"{tag}-bob-gr")
    bob_reg, _ = c.add_name_lineage(
        ch, f"id/{tag}-bob", c.h32(f"{tag}-bob-fu"), k_bob_o["owner_pol"], {"link": {"grant": k_bob_gr["xonly"]}}, fu_height=748000
    )
    co = {
        "type": "seallink-contract/1",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "profile": "seallink/agreement-v1",
        "contract_salt": c.h32(f"{tag}-csalt"),
        "clause_commitments": [c.h32(f"{tag}-clause0")],
        "parties": [
            {
                "party_id": "ward",
                "role": "client",
                "ward_origin_id": oid,
                "name_pin": {
                    "name": fx["b1_name"],
                    "registration": fx["b1_reg"],
                    "owner_policy": fx["keys"]["ward_o"]["owner_pol"],
                },
            },
            {
                "party_id": "bob",
                "role": "provider",
                "name_pin": {"name": f"id/{tag}-bob", "registration": bob_reg, "owner_policy": k_bob_o["owner_pol"]},
                "signing_policy": k_bob_gr["role_pol"],
            },
        ],
        "window": {"not_before_height": h_anchor - 50},
    }
    cid = sl.object_id(co)
    ap = {
        "type": "seallink-assent/1",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "target_type": "seallink-contract/1",
        "target_id": cid,
        "party_id": "ward",
        "party_role": "client",
        "party_name": fx["b1_name"],
        "issued_at": anc_bt - 600,
        "expires_at": anc_bt + 100000,
        "nonce": c.h32(f"{tag}-assent-nonce"),
        "guardian_context": {
            "origin_id": oid,
            "ward_name": fx["b1_name"],
            "revision": 1,
            "event_class": "contract_assent",
        },
    }
    a_env = sl.sign_guardian_envelope(
        ap, [{"slot": 1, "revision": 1, "guardian_name": fx["g_pins"][1]["name"], "signers": [fx["keys"]["g"][1]["gr"]["sk"]]}]
    )
    a_anc_tx = c.h32(f"{tag}-ward-assent-0x01")
    c.add_tx(ch, a_anc_tx, height=h_anchor - 1, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(a_env)).hex())
    return co, a_env, a_anc_tx


# ==============================================================================
# H-S3-06: Mempool observed_height = tip + 1 guardian_slot Closure
# ==============================================================================
def test_h_s3_06():
    print("\n=== H-S3-06: Mempool observed_height = tip + 1 guardian_slot Closure ===")
    # --- Exploit 1: Permanent successor burn across 0x0f (tip == eff_h - 1) ---
    fx = c.build_ward_origin_fixture(
        "hs306a", tip_h=749443, majority_unix=c.BASE_T + 9000000, app_delay=144, slot_count=1, operator_min_depth=1
    )
    ch = fx["ch"]
    oid = fx["oid"]
    both_da = fx["seals"]["both_da"]
    ro_seal = fx["seals"]["ro_seal"]
    g1_act_txid = fx["seals"]["active_slot_txids"][1]
    g1_act_pol = fx["g_recs"][0]["payload"]["active_policy"]
    g1_id = sl.object_id(fx["g_recs"][0]["payload"])

    # Rev 2 0x0f confirms at h = 749300 with effective_delay_blocks = 144 -> eff_h(2) = 749444!
    # Retains active Slot 1 (g1_act_txid:0, g1_id).
    r2_p = {
        "type": "seallink-guardian-roster/1",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "origin_id": oid,
        "issuer": fx["reg_pin"],
        "prev_revision": 1,
        "revision": 2,
        "revision_size": 1,
        "disposer_pk": fx["keys"]["disp"]["comp"],
        "arbiter_pk": fx["keys"]["arb"]["comp"],
        "challenger_pk": fx["keys"]["chal"]["comp"],
        "prev_roster_outpoint": {"txid": ro_seal["txid"], "vout": ro_seal["vout"]},
        "next_roster_vout": 0,
        "next_roster_policy": both_da,
        "effective_delay_blocks": 144,
        "quorums": fx["bundle"]["origin"]["payload"]["guardian_policy"]["quorums"],
        "slots": [{"slot": 1, "action": "retain_active", "active_outpoint": {"txid": g1_act_txid, "vout": 0}, "guardian_id": g1_id}],
    }
    r2_env = sl.sign_envelope(r2_p, [fx["keys"]["reg_c"]["sk"]])
    r2_txid = c.h32("hs306a-0x0f-rev2")
    c.add_tx(
        ch,
        r2_txid,
        height=749300,
        inputs=[c.policy_input(ro_seal["txid"], ro_seal["vout"], both_da)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(both_da), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0f, sl.content_addr(r2_env)).hex(),
    )
    ch["txs"][ro_seal["txid"]]["outputs"][str(ro_seal["vout"])]["spent_by_txid"] = r2_txid
    fx["bundle"]["roster_records"] = [r2_env]

    # At tip = 749443 (== eff_h(2) - 1), low-fee clean halt T_halt enters mempool!
    t_halt = c.h32("hs306a-t-halt")
    ch_mem = copy.deepcopy(ch)
    c.add_tx(
        ch_mem,
        t_halt,
        in_mempool=True,
        inputs=[c.policy_input(g1_act_txid, 0, g1_act_pol)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(both_da), "value_sat": 1000}},
    )
    ch_mem["txs"][g1_act_txid]["outputs"]["0"]["spent_by_txid"] = t_halt
    c.validate_chain(ch_mem)

    # Verifier V1 observes mempool T_halt at tip = 749443 -> journals SEAL_SPENT with observed_height = 749443 + 1 = 749444!
    j_v1 = sv.FencedJournal(c.h32("hs306a-j-v1"), chain_scope=("main", c.GENESIS_MAIN))
    st_mem, err_mem = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(ch_mem), journal=j_v1)
    assert err_mem is None and st_mem["slots"][1]["state"] == "halted"
    print(f"  [Exploit 1 Step 1 - V1 sees mempool halt at tip=749443]: slot1={st_mem['slots'][1]['state']}, closures={list(j_v1.closures.values())}")

    # Now chain advances to tip = 749700: T_halt actually confirms at 749445 (> eff_h(2)=749444!),
    # followed by 0x0d (749446) -> 0x0e (749590) activating legitimate successor G2 in Rev 2 Slot 1!
    ch_fin = copy.deepcopy(ch)
    th_fin = c.bhash(749700)
    now_fin = c.BASE_T + (749700 - 749000) * 600
    ch_fin["tip_height"] = 749700
    ch_fin["best_header_height"] = 749700
    ch_fin["tip_hash"] = th_fin
    ch_fin["tip_header_time"] = now_fin - 30
    ch_fin["tip_first_sight"] = now_fin - 20
    ch_fin["tip_median_time_past"] = now_fin - 60
    ch_fin["now"] = now_fin
    ch_fin["clock_watermark"] = now_fin - 10
    ch_fin["credible_utc_interval"] = [now_fin - 30, now_fin + 30]
    ch_fin["observation_bracket"]["start"] = {"hash": th_fin, "height": 749700, "now": now_fin - 5}
    ch_fin["observation_bracket"]["end"] = {"hash": th_fin, "height": 749700, "now": now_fin}
    ch_fin["comparison_peers"] = [
        {"id": "peer-1", "healthy": True, "height": 749700, "hash_at_tip": th_fin},
        {"id": "peer-2", "healthy": True, "height": 749700, "hash_at_tip": th_fin},
    ]
    c.ensure_block(ch_fin, 749700, now_fin - 60)

    c.add_tx(
        ch_fin,
        t_halt,
        height=749445,
        inputs=[c.policy_input(g1_act_txid, 0, g1_act_pol)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(both_da), "value_sat": 1000}},
    )
    ch_fin["txs"][g1_act_txid]["outputs"]["0"]["spent_by_txid"] = t_halt

    # Successor G2 appointed via 0x0d at 749446, activated via 0x0e at 749590 (delay 144)
    k_g2_o, k_g2_gr, k_g2_s = c.kp("hs306a-g2-o"), c.kp("hs306a-g2-gr"), c.kp("hs306a-g2-seal")
    g2_reg, _ = c.add_name_lineage(
        ch_fin, "id/hs306a-g2", c.h32("hs306a-g2-fu"), k_g2_o["owner_pol"], {"link": {"grant": k_g2_gr["xonly"]}}, fu_height=748000
    )
    g2_pin = {"name": "id/hs306a-g2", "registration": g2_reg, "owner_policy": k_g2_o["owner_pol"]}
    g2_pend_pol = {
        "kind": "branch",
        "template": "guardian_slot_pending",
        "delay_blocks": 144,
        "keys": {"disposer": fx["keys"]["disp"]["comp"], "challenger": fx["keys"]["chal"]["comp"], "guardian": k_g2_s["comp"]},
    }
    g2_act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k_g2_s["comp"], fx["keys"]["disp"]["comp"])}
    _, app_bt = c.ensure_block(ch_fin, 749446)
    g2_p = {
        "type": "seallink-guardian/1",
        "activation_mode": "appointed",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "origin_id": oid,
        "revision": 2,
        "slot": 1,
        "issuer": fx["reg_pin"],
        "guardian": g2_pin,
        "term": {"mode": "calendar", "not_after_unix": c.BASE_T + 9000000, "ceiling_height": 900000},
        "prev_outpoint": {"txid": t_halt, "vout": 0},
        "pending_vout": 0,
        "pending_policy": g2_pend_pol,
        "active_policy": g2_act_pol,
        "effective_delay_blocks": 144,
    }
    g2_rec = sl.sign_envelope(g2_p, [fx["keys"]["reg_c"]["sk"]])
    g2_id = sl.object_id(g2_p)
    g2_assent = sl.sign_envelope(
        {
            "type": "seallink-assent/1",
            "network": "main",
            "genesis": c.GENESIS_MAIN,
            "target_type": "seallink-guardian/1",
            "target_id": g2_id,
            "party_id": "slot-1",
            "party_role": "guardian",
            "party_name": "id/hs306a-g2",
            "issued_at": app_bt - 5000,
            "expires_at": app_bt + 100000,
            "nonce": c.h32("hs306a-g2-assent-nonce"),
        },
        [k_g2_gr["sk"]],
    )
    g2_anc_tx = c.h32("hs306a-g2-assent-0x01")
    c.add_tx(ch_fin, g2_anc_tx, height=749444, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(g2_assent)).hex())
    tx_0d = c.h32("hs306a-0x0d")
    c.add_tx(
        ch_fin,
        tx_0d,
        height=749446,
        bt=app_bt,
        inputs=[c.policy_input(t_halt, 0, both_da)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(g2_pend_pol), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0d, sl.content_addr(g2_rec)).hex(),
    )
    ch_fin["txs"][t_halt]["outputs"]["0"]["spent_by_txid"] = tx_0d
    tx_0e = c.h32("hs306a-0x0e")
    c.add_tx(
        ch_fin,
        tx_0e,
        height=749590,
        inputs=[sv.make_guardian_csv_input(tx_0d, 0, g2_pend_pol, sequence=144)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(g2_act_pol), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0e, g2_id).hex(),
    )
    ch_fin["txs"][tx_0d]["outputs"]["0"]["spent_by_txid"] = tx_0e
    c.validate_chain(ch_fin)

    ob_fin = copy.deepcopy(fx["bundle"])
    ob_fin["guardian_records"].append(g2_rec)
    ob_fin["guardian_assents"].append(g2_assent)
    ob_fin["guardian_assent_anchors"][g2_id] = g2_anc_tx

    # HONEST CONTROL: Fresh Verifier V2 admits successor G2 in Rev 2 Slot 1!
    j_v2 = sv.FencedJournal(c.h32("hs306a-j-v2"), chain_scope=("main", c.GENESIS_MAIN))
    st_v2, err_v2 = fx["verifier"].verify_origin_and_status(ob_fin, sv.ChainView(ch_fin), journal=j_v2)
    print(f"  [Exploit 1 HONEST CONTROL - Fresh V2]: err={err_v2}, rev={st_v2['roster']['revision']}, slot1={st_v2['slots'][1]['state']}, g={st_v2['slots'][1].get('guardian_name')}")
    assert err_v2 is None and st_v2["roster"]["revision"] == 2 and st_v2["slots"][1]["state"] == "active" and st_v2["slots"][1]["guardian_name"] == "id/hs306a-g2"

    # EXPLOIT: V1 (which saw mempool T_halt at tip=749443 -> observed_height=749444 <= eff_h(2)=749444!)
    # PERMANENTLY BURNS Slot 1 to contested_burned, rejecting honest G2 FOREVER!
    st_v1, err_v1 = fx["verifier"].verify_origin_and_status(ob_fin, sv.ChainView(ch_fin), journal=j_v1)
    print(f"  [Exploit 1 DEFECT - V1 with mempool closure]: err={err_v1}, rev={st_v1['roster']['revision']}, slot1={st_v1['slots'][1]['state']}")
    assert err_v1 is None and st_v1["roster"]["revision"] == 2 and st_v1["slots"][1]["state"] == "contested_burned"

    # --- Exploit 2: Historical valid ward contract at h_anchor = 749501 split-brained by mempool halt at tip = 749500 ---
    fx2 = c.build_ward_origin_fixture("hs306b", tip_h=749500, majority_unix=c.BASE_T + 9000000, slot_count=1, operator_min_depth=1)
    ch2 = fx2["ch"]
    g1_tx2 = fx2["seals"]["active_slot_txids"][1]
    g1_pol2 = fx2["g_recs"][0]["payload"]["active_policy"]
    t_halt2 = c.h32("hs306b-t-halt")

    ch2_mem = copy.deepcopy(ch2)
    c.add_tx(
        ch2_mem,
        t_halt2,
        in_mempool=True,
        inputs=[c.policy_input(g1_tx2, 0, g1_pol2)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(fx2["seals"]["both_da"]), "value_sat": 1000}},
    )
    ch2_mem["txs"][g1_tx2]["outputs"]["0"]["spent_by_txid"] = t_halt2
    c.validate_chain(ch2_mem)

    # V1 sees mempool halt at tip=749500 -> records observed_height = 749501!
    j2_v1 = sv.FencedJournal(c.h32("hs306b-j-v1"), chain_scope=("main", c.GENESIS_MAIN))
    st2_mem, _ = fx2["verifier"].verify_origin_and_status(fx2["bundle"], sv.ChainView(ch2_mem), journal=j2_v1)
    assert st2_mem["slots"][1]["state"] == "halted"

    # Chain advances to tip=749520: valid ward contract anchored at h_anchor=749501, T_halt confirms later at 749505!
    ch2_fin = copy.deepcopy(ch2)
    th2 = c.bhash(749520)
    now2 = c.BASE_T + (749520 - 749000) * 600
    ch2_fin.update(
        tip_height=749520, best_header_height=749520, tip_hash=th2, tip_header_time=now2 - 30,
        tip_first_sight=now2 - 20, tip_median_time_past=now2 - 60, now=now2, clock_watermark=now2 - 10,
        credible_utc_interval=[now2 - 30, now2 + 30],
        comparison_peers=[
            {"id": "peer-1", "healthy": True, "height": 749520, "hash_at_tip": th2},
            {"id": "peer-2", "healthy": True, "height": 749520, "hash_at_tip": th2},
        ],
    )
    ch2_fin["observation_bracket"]["start"] = {"hash": th2, "height": 749520, "now": now2 - 5}
    ch2_fin["observation_bracket"]["end"] = {"hash": th2, "height": 749520, "now": now2}
    c.ensure_block(ch2_fin, 749520, now2 - 60)
    fx2["ch"] = ch2_fin
    co2, a_env2, a_anc2 = _make_ward_contract_and_assent(fx2, tag="hs306b", h_anchor=749501)
    _, anc_bt2 = c.ensure_block(ch2_fin, 749501)
    c.add_tx(
        ch2_fin,
        t_halt2,
        height=749505,
        inputs=[c.policy_input(g1_tx2, 0, g1_pol2)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(fx2["seals"]["both_da"]), "value_sat": 1000}},
    )
    ch2_fin["txs"][g1_tx2]["outputs"]["0"]["spent_by_txid"] = t_halt2
    c.validate_chain(ch2_fin)

    # Fresh V2 vs V1 at historical at_height=749501:
    j2_v2 = sv.FencedJournal(c.h32("hs306b-j-v2"), chain_scope=("main", c.GENESIS_MAIN))
    st2_v2, err2_v2 = fx2["verifier"].verify_origin_and_status(fx2["bundle"], sv.ChainView(ch2_fin), at_height=749501, journal=j2_v2)
    st2_v1, err2_v1 = fx2["verifier"].verify_origin_and_status(fx2["bundle"], sv.ChainView(ch2_fin), at_height=749501, journal=j2_v1)
    # Also test verify_assent directly!
    res_a_v2 = fx2["verifier"].verify_assent(
        a_env2, co2, fx2["bundle"], sv.ChainView(ch2_fin), anchor_height=749501, anchor_time=anc_bt2, assent_anchor_txid=a_anc2, journal=j2_v2
    )
    res_a_v1 = fx2["verifier"].verify_assent(
        a_env2, co2, fx2["bundle"], sv.ChainView(ch2_fin), anchor_height=749501, anchor_time=anc_bt2, assent_anchor_txid=a_anc2, journal=j2_v1
    )
    print(f"  [Exploit 2 HONEST CONTROL - Fresh V2 at h_anchor=749501]: slot1={st2_v2['slots'][1]['state']}, verify_assent={res_a_v2.verdict}/{res_a_v2.refusal_code}")
    print(f"  [Exploit 2 DEFECT - V1 at h_anchor=749501]: slot1={st2_v1['slots'][1]['state']}, verify_assent={res_a_v1.verdict}/{res_a_v1.refusal_code}")
    assert st2_v2["slots"][1]["state"] == "active" and res_a_v2.verdict == "ADMIT"
    assert st2_v1["slots"][1]["state"] == "halted" and res_a_v1.verdict == "REFUSE" and res_a_v1.refusal_code == "GUARDIAN_INACTIVE"
    print("  => CONFIRMED CLASS I (BLOCKER): Mempool observed_height=tip+1 permanently burns Rev-2 successor G2 AND breaks historical contracts at h_anchor=tip+1!")


# ==============================================================================
# H-S3-07: Confirmed depth=1 active->vacant Spend Pre-Advance Persistence vs Two-Pass Auth
# ==============================================================================
def test_h_s3_07():
    print("\n=== H-S3-07: Confirmed depth=1 active->vacant Spend Reorg Resurrection Across Domain Entrypoints ===")
    fx = c.build_ward_origin_fixture("hs307", tip_h=749500, majority_unix=c.BASE_T + 9000000, slot_count=1, operator_min_depth=1)
    ch_reorged = copy.deepcopy(fx["ch"])  # Before/after 1-block reorg: G1's slot seal is unspent!
    c.validate_chain(ch_reorged)

    # Confirm clean active -> vacant halt T_halt at tip = 749500 (depth = 1)!
    ch_halted = copy.deepcopy(fx["ch"])
    g1_tx = fx["seals"]["active_slot_txids"][1]
    g1_pol = fx["g_recs"][0]["payload"]["active_policy"]
    t_halt = c.h32("hs307-halt-depth1")
    c.add_tx(
        ch_halted,
        t_halt,
        height=749500,
        inputs=[c.policy_input(g1_tx, 0, g1_pol)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(fx["seals"]["both_da"]), "value_sat": 1000}},
    )
    ch_halted["txs"][g1_tx]["outputs"]["0"]["spent_by_txid"] = t_halt
    c.validate_chain(ch_halted)

    # Authentic ward identity-link statement signed by G1 (Slot 1)
    stmt_auth = make_ward_identity_link_stmt(
        fx, tag="hs307-auth", slot_signers=[(1, fx["g_pins"][1]["name"], fx["keys"]["g"][1]["gr"]["sk"])]
    )
    # Forged ward identity-link statement (signed by attacker key, NOT G1's link.grant!)
    k_evil = c.kp("hs307-evil")
    stmt_forged = make_ward_identity_link_stmt(
        fx, tag="hs307-forged", slot_signers=[(1, fx["g_pins"][1]["name"], k_evil["sk"])]
    )

    # HONEST CONTROL (operator_min_depth = 2 -> halt at tip=749500 has depth 1 < 2 -> state=="halted" WITH _pending_slot_closure):
    v_d2 = sv.Tier1Verifier(
        pinned_network="main", pinned_genesis=c.GENESIS_MAIN, operator_min_depth=2,
        trusted_origin_issuer_pins=fx["trusted"], enforce_schemas=True, require_jsonschema=True,
    )
    j_d2_forged = sv.FencedJournal(c.h32("hs307-jd2-forged"), chain_scope=("main", c.GENESIS_MAIN))
    r_d2_f = v_d2.verify_statement(stmt_forged, sv.ChainView(ch_halted), journal=j_d2_forged, origin_bundle=fx["bundle"])
    assert r_d2_f.verdict == "REFUSE" and r_d2_f.refusal_code == "GUARDIAN_INACTIVE" and len(j_d2_forged.closures) == 0

    j_d2_auth = sv.FencedJournal(c.h32("hs307-jd2-auth"), chain_scope=("main", c.GENESIS_MAIN))
    r_d2_a1 = v_d2.verify_statement(stmt_auth, sv.ChainView(ch_halted), journal=j_d2_auth, origin_bundle=fx["bundle"])
    assert r_d2_a1.verdict == "REFUSE" and r_d2_a1.refusal_code == "GUARDIAN_INACTIVE" and len(j_d2_auth.closures) == 1
    # After 1-block reorg dropping T_halt: d2 verifier STILL refuses GUARDIAN_INACTIVE!
    r_d2_a2 = v_d2.verify_statement(stmt_auth, sv.ChainView(ch_reorged), journal=j_d2_auth, origin_bundle=fx["bundle"])
    print(f"  [HONEST CONTROL - depth=1 < min_depth=2]: closures_persisted={len(j_d2_auth.closures)}, post-reorg={r_d2_a2.verdict}/{r_d2_a2.refusal_code}")
    assert r_d2_a2.verdict == "REFUSE" and r_d2_a2.refusal_code == "GUARDIAN_INACTIVE"

    # EXPLOIT (operator_min_depth = 1 -> halt at tip=749500 has depth 1 >= 1 -> Pass 1 advances active->vacant WITHOUT _pending_slot_closure!):
    v_d1 = fx["verifier"]  # operator_min_depth = 1
    j_d1_auth = sv.FencedJournal(c.h32("hs307-jd1-auth"), chain_scope=("main", c.GENESIS_MAIN))
    r_d1_a1 = v_d1.verify_statement(stmt_auth, sv.ChainView(ch_halted), journal=j_d1_auth, origin_bundle=fx["bundle"])
    print(f"  [EXPLOIT Step 1 - depth=1 >= min_depth=1, authentic G1]: {r_d1_a1.verdict}/{r_d1_a1.refusal_code}, closures_persisted={len(j_d1_auth.closures)}")
    assert r_d1_a1.verdict == "REFUSE" and r_d1_a1.refusal_code == "GUARDIAN_INACTIVE"
    assert len(j_d1_auth.closures) == 0, "Expected 0 closures due to Pass-1 active->vacant advance dropping _pending_slot_closure!"

    # After 1-block reorg dropping block 749500 (T_halt vanished): REVOKED GUARDIAN G1 IS COMPLETELY RESURRECTED -> ADMIT!!
    r_d1_a2 = v_d1.verify_statement(stmt_auth, sv.ChainView(ch_reorged), journal=j_d1_auth, origin_bundle=fx["bundle"])
    print(f"  [EXPLOIT Step 2 - post 1-block reorg]: {r_d1_a2.verdict}/{r_d1_a2.refusal_code}")
    assert r_d1_a2.verdict == "ADMIT"
    print("  => CONFIRMED CLASS I (BLOCKER): At operator_min_depth=1, Pass-1 active->vacant skips _pending_slot_closure; 1-block reorg resurrects revoked guardian G1 to ADMIT!")


# ==============================================================================
# H-S3-08: Burn P2WSH (Rule 3), P2SH-P2WPKH/P2PK/P2TR D26-FORK-1 Bypass, & Path-2 Rotation
# ==============================================================================
def test_h_s3_08():
    print("\n=== H-S3-08: D26-FORK-1 Key-Reuse Bypass (P2SH-P2WPKH / P2PK / P2TR) & Burn P2WSH ===")
    k_g2 = c.kp("hs308-g2")  # Guardian key hidden in B_1's i=1 rotation, then reused as "adult" key!
    g2_comp_bytes = bytes.fromhex(k_g2["comp"])
    g2_h20 = sl.hash160(g2_comp_bytes)
    p2pkh_spk = (b"\x76\xa9\x14" + g2_h20 + b"\x88\xac").hex()
    p2sh_p2wpkh_spk = (b"\xa9\x14" + sl.hash160(b"\x00\x14" + g2_h20) + b"\x87").hex()
    p2pk_spk = (b"\x21" + g2_comp_bytes + b"\xac").hex()
    p2tr_spk = (b"\x51\x20" + bytes.fromhex(k_g2["xonly"])).hex()

    def _run_script_reuse(label: str, trailing_spk: str):
        fx = c.build_ward_origin_fixture(f"hs308-{label}", tip_h=750500, majority_unix=c.BASE_T + 9000000, rec_delay=144)
        ch = fx["ch"]
        # Step 1: On B_1, guardian rotates at i=1 (h=749150) to unsupported_script locking G_2!
        c.append_name_update(
            ch,
            fx["b1_lin"],
            fx["b1_name"],
            c.h32(f"hs308-{label}-rot"),
            None,
            {},
            height=749150,
            trailing_spk_hex_override=trailing_spk,
            owner_policy_override={"kind": "unsupported_script"},
        )
        # Step 2: Childhood 0x0c (B_1 -> B_2) at h_rec=749160, matures 749304, B_2 owned by honest guardian key G_hon
        k_ghon = c.kp(f"hs308-{label}-ghon")
        b2_rec, b2_lin, _, _ = t1.add_0x0c_recovery(
            fx,
            tag=f"hs308-{label}-rec",
            prev_id=fx["b1_id"],
            seq=2,
            target_name=f"id/hs308-{label}-b2",
            target_pol=k_ghon["owner_pol"],
            rec_seal=fx["seals"]["rseal"],
            h_fu=749155,
            h_rec=749160,
            h_self=None,
        )
        # Step 3: At h_cap=749400, capacity/1 names G_2 (REUSED GUARDIAN KEY!) as subject_new_owner_policy!
        t1.add_capacity(fx, tag=f"hs308-{label}-cap", h_cap=749400, subject_new_owner_pol=k_g2["owner_pol"])
        # Step 4: Cooperative Path-1 handover B_2 -> G_2 (749410) + u_self under G_2 (749420)!
        c.append_name_update(ch, b2_lin, f"id/hs308-{label}-b2", c.h32(f"hs308-{label}-xfer"), k_g2["owner_pol"], {}, height=749410)
        c.append_name_update(ch, b2_lin, f"id/hs308-{label}-b2", c.h32(f"hs308-{label}-self"), k_g2["owner_pol"], {}, height=749420)
        c.validate_chain(ch)
        ob = copy.deepcopy(fx["bundle"])
        ob["recovery_bindings"] = [b2_rec]
        return fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch))

    # HONEST CONTROL: Legacy P2PKH(G_2) is caught by D26-FORK-1(1) -> GUARDIAN_TRANSFER_PENDING!
    res_p2pkh, err_p2pkh = _run_script_reuse("p2pkh", p2pkh_spk)
    print(f"  [HONEST CONTROL - P2PKH(G_2)]: err={err_p2pkh}, res={res_p2pkh}")
    assert err_p2pkh == "GUARDIAN_TRANSFER_PENDING" and res_p2pkh is None

    # EXPLOIT: P2SH-P2WPKH(G_2), raw P2PK(G_2), and P2TR(x_G2) ALL BYPASS D26-FORK-1 and ADMIT G_2 as State-4 Autonomous!
    for lbl, spk in (("p2sh", p2sh_p2wpkh_spk), ("p2pk", p2pk_spk), ("p2tr", p2tr_spk)):
        res_x, err_x = _run_script_reuse(lbl, spk)
        print(f"  [EXPLOIT - {lbl.upper()}(G_2)]: err={err_x}, cap={res_x['capacity'] if res_x else None}, eff_owner_is_G2={(res_x['effective_binding']['owner_policy'] == k_g2['owner_pol']) if res_x else None}")
        assert err_x is None and res_x["capacity"] == "autonomous" and res_x["effective_binding"]["owner_policy"] == k_g2["owner_pol"]

    # Sub-part 3 (Path-2 pre-maturity rotation smuggling to guardian key G_1 -> DEFENDED!)
    fx3 = c.build_ward_origin_fixture("hs308-p2rot", tip_h=750500, majority_unix=c.BASE_T + 9000000, rec_delay=144)
    ch3 = fx3["ch"]
    k_fresh = c.kp("hs308-p2-fresh")
    t1.add_capacity(fx3, tag="hs308-p2-cap", h_cap=749200, subject_new_owner_pol=k_fresh["owner_pol"])
    b2_p2, b2_p2_lin, _, _ = t1.add_0x0c_recovery(
        fx3,
        tag="hs308-p2-rec",
        prev_id=fx3["b1_id"],
        seq=2,
        target_name="id/hs308-p2-b2",
        target_pol=k_fresh["owner_pol"],
        rec_seal=fx3["seals"]["rseal"],
        h_fu=749205,
        h_rec=749210,
        h_self=None,
    )
    # Rotate B_2 from K_fresh -> guardian key G_1 (ward_o) before h_promo=749354, then self-update under G_1!
    g1_pol = fx3["keys"]["ward_o"]["owner_pol"]
    c.append_name_update(ch3, b2_p2_lin, "id/hs308-p2-b2", c.h32("hs308-p2-rot1"), g1_pol, {}, height=749220)
    c.append_name_update(ch3, b2_p2_lin, "id/hs308-p2-b2", c.h32("hs308-p2-rot2"), g1_pol, {}, height=749230)
    c.validate_chain(ch3)
    ob3 = copy.deepcopy(fx3["bundle"])
    ob3["recovery_bindings"] = [b2_p2]
    res3, err3 = fx3["verifier"].verify_origin_and_status(ob3, sv.ChainView(ch3))
    print(f"  [Sub-part 3 DEFENDED - Path-2 pre-maturity rotation to G_1]: err={err3}, res={res3}")
    assert err3 == "GUARDIAN_TRANSFER_PENDING" and res3 is None
    print("  => CONFIRMED CLASS I (HIGH): P2SH-P2WPKH, P2PK, and P2TR on superseded B_1 bypass D26-FORK-1 key-reuse prohibition (Sub-part 3 defended; Sub-part 1 burn P2WSH per Rule 3)!")


# ==============================================================================
# H-S3-09: block_times[h_rec] >= T vs credible_utc_interval (t_high < T) & Missing block_times[h_rec]
# ==============================================================================
def test_h_s3_09():
    print("\n=== H-S3-09: Pre-Majority Emancipation (t_high < T) & Missing block_times[h_rec] ===")
    # Majority T = BASE_T + 600000.
    # Real UTC credible_utc_interval = [T - 3000, T - 2000] (t_high < T: definitively STILL A MINOR!).
    # Block MTP drifted +35 min ahead of UTC: block_times[h_rec] = tip_median_time_past = T!
    t_maj = c.BASE_T + 600000
    fx = c.build_ward_origin_fixture("hs309", tip_h=749600, majority_unix=t_maj, rec_delay=144)
    ch = fx["ch"]
    ch["tip_median_time_past"] = t_maj
    ch["credible_utc_interval"] = [t_maj - 400, t_maj - 100]  # t_high < T (definitively still a minor!)
    ch["now"] = t_maj - 250
    ch["clock_watermark"] = t_maj - 260
    ch["tip_header_time"] = t_maj + 100  # valid: >= tip_median_time_past AND <= now + future_bound_s (600s)!
    ch["tip_first_sight"] = t_maj - 270
    ch["observation_bracket"]["start"]["now"] = t_maj - 255
    ch["observation_bracket"]["end"]["now"] = t_maj - 250
    ch["block_times"][str(749600)] = t_maj

    # Sub-part (a) HONEST CONTROL: Without 0x0c, returns GUARDIAN_TIME_BOUNDARY (t_low < T and mtp >= T)!
    ch_a = copy.deepcopy(ch)
    c.validate_chain(ch_a)
    res_a, err_a = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(ch_a))
    print(f"  [Sub-part (a) CONTROL - no 0x0c, t_high < T, mtp == T]: err={err_a}, res={res_a}")
    assert err_a == "GUARDIAN_TIME_BOUNDARY" and res_a is None

    # Sub-part (b) EXPLOIT: Path-2 0x0c at h_rec=749400 with block_times[749400] = T, matures 749544, u_self at 749500,
    # WHILE credible_utc_interval = [T - 3000, T - 2000] (t_high < T)!
    # Verifier ignores majority_boundary_err == GUARDIAN_TIME_BOUNDARY and ADMITS sticky State-4 autonomy!
    k_new = c.kp("hs309-new")
    c.ensure_block(ch, 749500, t_maj)
    b2_rec, _, tx_rec, _ = t1.add_0x0c_recovery(
        fx,
        tag="hs309-rec",
        prev_id=fx["b1_id"],
        seq=2,
        target_name="id/hs309-adult",
        target_pol=k_new["owner_pol"],
        rec_seal=fx["seals"]["rseal"],
        h_fu=749390,
        h_rec=749400,
        h_self=749500,
        fu_bt=t_maj - 100,
        rec_bt=t_maj,
    )
    c.validate_chain(ch)
    ob_b = copy.deepcopy(fx["bundle"])
    ob_b["recovery_bindings"] = [b2_rec]
    res_b, err_b = fx["verifier"].verify_origin_and_status(ob_b, sv.ChainView(ch))
    print(f"  [Sub-part (b) EXPLOIT - Path-2 0x0c with t_high=T-100 < T, mtp=T]: err={err_b}, cap={res_b['capacity'] if res_b else None}, emanc_by_maj={res_b.get('emancipated_by_majority') if res_b else None}")
    assert err_b is None and res_b["capacity"] == "autonomous" and res_b["emancipated_by_majority"] is True

    # Sub-part (c) DEFECT: Real post-majority (t_low > T), block_times[749399] = T (monotonic MTP already >= T!),
    # but block_times[749400] & tx_rec.block_time omitted!
    # Instead of monotonic ADMIT_AUTONOMOUS or fail-closed ORIGIN_STATUS_INCOMPLETE, returns GUARDIAN_TRANSFER_PENDING!
    ch_c = copy.deepcopy(ch)
    ch_c["now"] = t_maj + 50000
    ch_c["clock_watermark"] = t_maj + 49990
    ch_c["tip_header_time"] = t_maj + 49970
    ch_c["tip_first_sight"] = t_maj + 49980
    ch_c["tip_median_time_past"] = t_maj + 49940
    ch_c["credible_utc_interval"] = [t_maj + 49970, t_maj + 50030]
    ch_c["observation_bracket"]["start"]["now"] = t_maj + 49995
    ch_c["observation_bracket"]["end"]["now"] = t_maj + 50000
    ch_c["block_times"][str(749600)] = t_maj + 49940
    ch_c["block_times"][str(749399)] = t_maj  # h_rec - 1 already reached T!
    # Control: WITH block_times[749400] = T -> ADMIT_AUTONOMOUS
    c.validate_chain(ch_c)
    res_c_ok, err_c_ok = fx["verifier"].verify_origin_and_status(ob_b, sv.ChainView(ch_c))
    assert err_c_ok is None and res_c_ok["capacity"] == "autonomous"
    # Defect: REMOVE block_times[749400] and tx_rec.block_time (keep block_times[749399] = T!)
    ch_c["block_times"].pop("749400", None)
    ch_c["txs"][tx_rec].pop("block_time", None)
    c.validate_chain(ch_c)
    res_c_bad, err_c_bad = fx["verifier"].verify_origin_and_status(ob_b, sv.ChainView(ch_c))
    print(f"  [Sub-part (c) CONTROL - block_times[h_rec]=T]: err={err_c_ok}, cap={res_c_ok['capacity']}")
    print(f"  [Sub-part (c) DEFECT - block_times[h_rec] omitted, block_times[h_rec-1]=T]: err={err_c_bad}, res={res_c_bad}")
    assert err_c_bad == "GUARDIAN_TRANSFER_PENDING" and res_c_bad is None
    print("  => CONFIRMED CLASS I (HIGH): (b) Path-2 admits State-4 when t_high < T (ignoring GUARDIAN_TIME_BOUNDARY); (c) missing block_times[h_rec] returns GUARDIAN_TRANSFER_PENDING despite block_times[h_rec-1]>=T!")


# ==============================================================================
# H-S3-10: status_seal Profile-W Contradiction & Late Duplicate 0x09 Ward Closure Suppression
# ==============================================================================
def test_h_s3_10():
    print("\n=== H-S3-10: status_seal Profile-W Contradiction & Late Duplicate 0x09 Ward Closure Suppression ===")
    fx = c.build_ward_origin_fixture("hs310", tip_h=749500, majority_unix=c.BASE_T + 9000000, slot_count=1, operator_min_depth=1)
    ch = fx["ch"]
    oid = fx["oid"]
    sseal = fx["seals"]["sseal"]
    _, end_bt = c.ensure_block(ch, 749300)
    end_p = {
        "type": "seallink-end/1",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "origin_id": oid,
        "issuer": fx["reg_pin"],
        "status_prev_outpoint": {"txid": sseal["txid"], "vout": sseal["vout"]},
        "basis_sha256": c.h32("hs310-end-basis"),
        "reason": "death",
        "issued_at": end_bt - 10,
    }
    end_env = sl.sign_envelope(end_p, [fx["keys"]["reg_c"]["sk"]])
    end_txid = c.h32("hs310-end-0x09")
    c.add_tx(
        ch,
        end_txid,
        height=749300,
        bt=end_bt,
        inputs=[c.policy_input(sseal["txid"], sseal["vout"], sseal["script_policy"], sighash=1)],
        outputs={},
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(),
    )
    ch["txs"][sseal["txid"]]["outputs"][str(sseal["vout"])]["spent_by_txid"] = end_txid
    fx["bundle"]["end_record"] = end_env

    # --- Part 1: Non-Profile-W status_seal spend -> CHAIN_TX_CONSTRUCTION (SPEC-04:49) vs ORIGIN_STATUS_INCOMPLETE (SPEC-04:96) ---
    ch_nonw_spend = copy.deepcopy(ch)
    ch_nonw_spend["txs"][end_txid]["inputs"][0]["witness"][0] = "300602010102010181"  # SIGHASH_ANYONECANPAY
    c.validate_chain(ch_nonw_spend)
    _, err_sp = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(ch_nonw_spend))
    ch_nonw_fund = copy.deepcopy(ch)
    ch_nonw_fund["txs"][sseal["txid"]]["inputs"][0]["witness"][0] = "300602010102010181"
    c.validate_chain(ch_nonw_fund)
    _, err_fn = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(ch_nonw_fund))
    print(f"  [Part 1 - non-Profile-W status_seal spend vs funding]: spend={err_sp} (SPEC-04:49 vs :96), funding={err_fn}")
    assert err_sp == "CHAIN_TX_CONSTRUCTION" and err_fn == "ORIGIN_STATUS_INCOMPLETE"

    # --- Part 2: Late duplicate 0x09 on ENDED WARD origin suppresses durable SUBJECT_ENDED closure! ---
    # Add valid duplicate 0x09 anchor for exact same origin_env at h_dup = 749200 (h_init=749130 < h_dup=749200 < h_end=749300)
    dup_txid = c.h32("hs310-dup-0x09")
    c.add_tx(ch, dup_txid, height=749200, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(fx["bundle"]["origin"])).hex())
    c.ensure_block(ch, 749250)
    c.ensure_block(ch, 749299)
    c.validate_chain(ch)
    stmt_auth = make_ward_identity_link_stmt(
        fx, tag="hs310-stmt", slot_signers=[(1, fx["g_pins"][1]["name"], fx["keys"]["g"][1]["gr"]["sk"])], h_issued=749250
    )

    # HONEST CONTROL: Original origin_anchor_txid (h_origin = 749100 < h_fu = 749110):
    # verify_statement authenticates pre-end guardian quorum at 749299 and PERSISTS SUBJECT_ENDED closure!
    j_ctrl = sv.FencedJournal(c.h32("hs310-j-ctrl"), chain_scope=("main", c.GENESIS_MAIN))
    r_ctrl = fx["verifier"].verify_statement(stmt_auth, sv.ChainView(ch), journal=j_ctrl, origin_bundle=fx["bundle"])
    print(f"  [Part 2 HONEST CONTROL - original 0x09 at 749100]: {r_ctrl.verdict}/{r_ctrl.refusal_code}, closures={len(j_ctrl.closures)}")
    assert r_ctrl.verdict == "REFUSE" and r_ctrl.refusal_code == "SUBJECT_ENDED" and len(j_ctrl.closures) == 1

    # EXPLOIT: Presenter supplies late duplicate 0x09 anchor (h_dup = 749200):
    # _ward_origin_precheck returns SUBJECT_ENDED but FAILS to authenticate prior at h_end-1=749299
    # (because h_fu=749110 <= h_origin=749200 -> ORIGIN_BINDING_INVALID), suppressing SUBJECT_ENDED closure (0 closures)!
    ob_dup = copy.deepcopy(fx["bundle"])
    ob_dup["origin_anchor_txid"] = dup_txid
    j_dup = sv.FencedJournal(c.h32("hs310-j-dup"), chain_scope=("main", c.GENESIS_MAIN))
    r_dup = fx["verifier"].verify_statement(stmt_auth, sv.ChainView(ch), journal=j_dup, origin_bundle=ob_dup)
    print(f"  [Part 2 DEFECT - late duplicate 0x09 at 749200]: {r_dup.verdict}/{r_dup.refusal_code}, closures={len(j_dup.closures)}")
    assert r_dup.verdict == "REFUSE" and r_dup.refusal_code == "SUBJECT_ENDED" and len(j_dup.closures) == 0
    print("  => CONFIRMED CLASS I/II (MEDIUM/HIGH): Part 1 confirms SPEC-04:49 vs :96 contradiction; Part 2 confirms late duplicate 0x09 suppresses ward SUBJECT_ENDED closure persistence!")


if __name__ == "__main__":
    test_h_s3_06()
    test_h_s3_07()
    test_h_s3_08()
    test_h_s3_09()
    test_h_s3_10()
    print("\nALL s3_test_06_to_10 CHECKS COMPLETED SUCCESSFULLY!")
