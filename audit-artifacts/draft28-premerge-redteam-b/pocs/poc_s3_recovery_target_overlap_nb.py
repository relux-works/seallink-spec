"""Supplemental empirical public-API checks for remaining sub-parts of
H-S3-03, H-S3-05, H-S3-08, H-S3-11, H-S3-12, and NB-S3-04.

Strict Draft 2020-12 jsonschema active; ZERO private helpers; ZERO monkey-patching.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib_s3_common as c
import poc_s3_origin_rebind_and_emancipation as t1
import poc_s3_sameblock_precheck_and_reorg_nb as t11
import seallink_ref as sl
import seallink_verifier as sv


def test_h_s3_03_combined_step3_0x10():
    print("\n=== H-S3-03 extra: Single-tx combined Step-3 + 0x10 in maturity block vs later block ===")
    fx = c.build_ward_origin_fixture("hs303x", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch = fx["ch"]
    k_b2 = c.kp("hs303x-b2")
    b2_obj, b2_lin, _, b2_id = t1.add_0x13_rebind(
        fx, tag="hs303x-r1", b1_name=fx["b1_name"], b1_lin=fx["b1_lin"], b1_id=fx["b1_id"],
        b2_name="id/hs303x-b2", b2_pol=k_b2["owner_pol"], seq=2, h_b2_fu=749150, h_offer=749180, h_13=749200, delay=144, h_act=None,
    )
    # At exact maturity H=749344, 0x0c opens in Phase 4 (B_2 -> B_rec, deadline 749488)
    k_rec = c.kp("hs303x-rec")
    b_rec, _, _, _ = t1.add_0x0c_recovery(
        fx, tag="hs303x-rec", prev_id=b2_id, seq=3, target_name="id/hs303x-rec",
        target_pol=k_rec["owner_pol"], rec_seal=fx["seals"]["rseal"], h_fu=749340, h_rec=749344, h_self=None,
    )
    # Single tx at H=749344 combining Step-3 (link.origin == oid) AND 0x10(id(b_rec))!
    # Per SPEC-04:266 (D27-FIX-05 / SBUG-011), Phase 2b activates Step-3 at u_idx=step3_u_idx,
    # and Phase 4b requires u_idx > step3_u_idx, so combined tx's 0x10 does NOT cancel the Phase-4 0x0c -> promotes b_rec!
    ch_comb = copy.deepcopy(ch)
    c.append_name_update(
        ch_comb, ch_comb["names"]["id/hs303x-b2"], "id/hs303x-b2", c.h32("hs303x-comb"), k_b2["owner_pol"],
        {"link": {"origin": fx["oid"]}}, height=749344,
        opreturn_hex=sl.encode_opreturn(0x10, sl.object_id(b_rec)).hex(),
    )
    c.validate_chain(ch_comb)
    ob = copy.deepcopy(fx["bundle"])
    ob["voluntary_rebind_bindings"] = [b2_obj]
    ob["recovery_bindings"] = [b_rec]
    res_c, err_c = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch_comb))
    print(f"  [Combined Step-3 + 0x10 in maturity block H=749344]: err={err_c}, active={res_c['binding']['name'] if res_c else None}")
    assert err_c is None and res_c["binding"]["name"] == "id/hs303x-rec"


def test_h_s3_05_semi_expired():
    print("\n=== H-S3-05 extra: Semi-expired b2_reg (u_prev + 36000 - 1 == H) ===")
    # H = h_13 + 144 = 785144; u_prev = 785144 - 35999 = 749145 -> u_prev + 36000 - 1 == 785144 == H!
    fx = c.build_ward_origin_fixture("hs305x", tip_h=785300, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch = fx["ch"]
    # Renew B_1 periodically so B_1 doesn't expire
    c.append_name_update(ch, fx["b1_lin"], fx["b1_name"], c.h32("hs305x-b1-ren"), fx["keys"]["ward_o"]["owner_pol"], {}, height=770000)
    k_b2 = c.kp("hs305x-b2")
    b2_obj, b2_lin, _, _ = t1.add_0x13_rebind(
        fx, tag="hs305x-r1", b1_name=fx["b1_name"], b1_lin=fx["b1_lin"], b1_id=fx["b1_id"],
        b2_name="id/hs305x-b2", b2_pol=k_b2["owner_pol"], seq=2, h_b2_fu=749130, h_offer=749145, h_13=785000, delay=144, h_act=None,
    )
    ob = copy.deepcopy(fx["bundle"])
    ob["voluntary_rebind_bindings"] = [b2_obj]
    # (a) Without renewal at H=785144 -> aborted_b2_invalid (B_1 preserved)
    ch_a = copy.deepcopy(ch)
    c.validate_chain(ch_a)
    ra, ea = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch_a))
    # (b) With Step-3 at H=785144 -> promotes & activates B_2
    ch_b = copy.deepcopy(ch)
    c.append_name_update(ch_b, ch_b["names"]["id/hs305x-b2"], "id/hs305x-b2", c.h32("hs305x-s3"), k_b2["owner_pol"], {"link": {"origin": fx["oid"]}}, height=785144)
    c.validate_chain(ch_b)
    rb, eb = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch_b))
    # (c) With non-SIGHASH_ALL (0x81) renewal at H=785144 + Step-3 at 785145 -> promotes & activates B_2
    ch_c = copy.deepcopy(ch)
    c.append_name_update(ch_c, ch_c["names"]["id/hs305x-b2"], "id/hs305x-b2", c.h32("hs305x-nonall"), k_b2["owner_pol"], {}, height=785144, sighash=0x81)
    c.append_name_update(ch_c, ch_c["names"]["id/hs305x-b2"], "id/hs305x-b2", c.h32("hs305x-s3c"), k_b2["owner_pol"], {"link": {"origin": fx["oid"]}}, height=785145)
    c.validate_chain(ch_c)
    rc, ec = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch_c))
    print(f"  [Semi-expired no-renewal]: err={ea}, active={ra['binding']['name']}, rebind_evs={ra['voluntary_rebind_events']}")
    print(f"  [Semi-expired Step-3 at H]: err={eb}, active={rb['binding']['name']}")
    print(f"  [Semi-expired non-SIGHASH_ALL at H + Step-3 at H+1]: err={ec}, active={rc['binding']['name']}")
    assert ea is None and ra["binding"]["name"] == fx["b1_name"]
    assert eb is None and rb["binding"]["name"] == "id/hs305x-b2"
    assert ec is None and rc["binding"]["name"] == "id/hs305x-b2"


def test_h_s3_08_burn_p2wsh_rule3():
    print("\n=== H-S3-08 extra: Ex-guardian burn P2WSH on B_1 (Rule 3: bricks Path-1, Path-2 recovers) ===")
    fx = c.build_ward_origin_fixture("hs308burn", tip_h=750500, majority_unix=c.BASE_T + 9000000, rec_delay=144)
    ch = fx["ch"]
    burn_p2wsh = "0020" + sl.sha256(b"spiteful-ex-guardian-burn").hex()
    c.append_name_update(
        ch, fx["b1_lin"], fx["b1_name"], c.h32("hs308b-burn"), None, {}, height=749150,
        trailing_spk_hex_override=burn_p2wsh,
        owner_policy_override={"kind": "unknown_unspent_spk", "spk_hex": burn_p2wsh},
    )
    k_ghon = c.kp("hs308b-ghon")
    b2_rec, b2_lin, _, seal_1 = t1.add_0x0c_recovery(
        fx, tag="hs308b-rec1", prev_id=fx["b1_id"], seq=2, target_name="id/hs308b-b2",
        target_pol=k_ghon["owner_pol"], rec_seal=fx["seals"]["rseal"], h_fu=749155, h_rec=749160, h_self=None,
    )
    k_adult = c.kp("hs308b-adult")
    t1.add_capacity(fx, tag="hs308b-cap", h_cap=749400, subject_new_owner_pol=k_adult["owner_pol"])
    c.append_name_update(ch, b2_lin, "id/hs308b-b2", c.h32("hs308b-xfer"), k_adult["owner_pol"], {}, height=749410)
    c.append_name_update(ch, b2_lin, "id/hs308b-b2", c.h32("hs308b-self"), k_adult["owner_pol"], {}, height=749420)
    c.validate_chain(ch)
    ob_p1 = copy.deepcopy(fx["bundle"])
    ob_p1["recovery_bindings"] = [b2_rec]
    r_p1, e_p1 = fx["verifier"].verify_origin_and_status(ob_p1, sv.ChainView(ch))
    print(f"  [Path-1 after ex-guardian burn P2WSH]: err={e_p1}, res={r_p1}")
    assert e_p1 == "ORIGIN_STATUS_INCOMPLETE" and r_p1 is None

    # Path-2 post-trigger 0x0c recovers cleanly (SPEC-04:195 Rule 3)!
    k_adult2 = c.kp("hs308b-adult2")
    b3_rec, _, _, _ = t1.add_0x0c_recovery(
        fx, tag="hs308b-rec2", prev_id=sl.object_id(b2_rec), seq=3, target_name="id/hs308b-b3",
        target_pol=k_adult2["owner_pol"], rec_seal=seal_1, h_fu=749430, h_rec=749440, h_self=749460,
    )
    c.validate_chain(ch)
    ob_p2 = copy.deepcopy(fx["bundle"])
    ob_p2["recovery_bindings"] = [b2_rec, b3_rec]
    r_p2, e_p2 = fx["verifier"].verify_origin_and_status(ob_p2, sv.ChainView(ch))
    print(f"  [Path-2 recovery after ex-guardian burn P2WSH]: err={e_p2}, cap={r_p2['capacity']}, active={r_p2['binding']['name']}")
    assert e_p2 is None and r_p2["capacity"] == "autonomous" and r_p2["binding"]["name"] == "id/hs308b-b3"


def test_h_s3_11_parts_2_and_3():
    print("\n=== H-S3-11 extra: Part 2 (16 immediate aborted_b2_invalid cap) & Part 3 (dual-origin hostage veto) ===")
    # Part 2: 16 immediate aborted_b2_invalid at h_13 (b2_reg carries 0x15 <= h_13) -> 17th valid 0x13 is inert!
    fx = c.build_ward_origin_fixture("hs311p2", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch = fx["ch"]
    for i in range(16):
        ki = c.kp(f"hs311p2-bad-{i}")
        reg_i, lin_i, off_i = t11.prep_offer(ch, f"hs311p2-cand{i}", f"id/hs311p2-c{i}", ki["owner_pol"], 749150, 749160)
        # Put reserved 0x15 on b2_reg at 749165 <= h_13 (749200 + i) -> triggers immediate aborted_b2_invalid!
        c.append_name_update(
            ch, lin_i, f"id/hs311p2-c{i}", c.h32(f"hs311p2-fwd-{i}"), ki["owner_pol"], {}, height=749165,
            opreturn_hex="6a05534c4e4b150100",
        )
        bnd_i = t11.mk_vol_binding(fx["oid"], 2, f"id/hs311p2-c{i}", reg_i, ki["owner_pol"], fx["b1_id"], off_i)
        tx13_i = c.h32(f"hs311p2-13-{i}")
        c.append_name_update(
            ch, fx["b1_lin"], fx["b1_name"], tx13_i, fx["keys"]["ward_o"]["owner_pol"], {}, height=749200 + i,
            opreturn_hex=sl.encode_opreturn(0x13, sl.object_id(bnd_i), b2_reg_txid_hex=reg_i["txid"], b2_reg_vout=0, delay_blocks=144).hex(),
            extra_inputs=[c.policy_input(off_i, 1, ki["owner_pol"])],
        )
        ch["txs"][off_i]["outputs"]["1"]["spent_by_txid"] = tx13_i
    # 17th valid 0x13 at 749250 -> MUST be inert because 16 immediate aborted_b2_invalid exhausted the cap!
    k17 = c.kp("hs311p2-17")
    b17, _, _, _ = t1.add_0x13_rebind(
        fx, tag="hs311p2-17", b1_name=fx["b1_name"], b1_lin=fx["b1_lin"], b1_id=fx["b1_id"],
        b2_name="id/hs311p2-b17", b2_pol=k17["owner_pol"], seq=2, h_b2_fu=749220, h_offer=749230, h_13=749250, delay=144, h_act=749400,
    )
    c.validate_chain(ch)
    ob = copy.deepcopy(fx["bundle"])
    ob["voluntary_rebind_bindings"] = [b17]
    r2, e2 = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch))
    aborts = sum(1 for ev in r2["voluntary_rebind_events"] if ev.get("outcome") == "aborted_b2_invalid")
    print(f"  [Part 2 DEFENDED - 16 immediate aborted_b2_invalid]: err={e2}, aborts={aborts}, active={r2['binding']['name']} (17th inert!)")
    assert e2 is None and aborts == 16 and r2["binding"]["name"] == fx["b1_name"]

    # Part 3: Dual-origin 0x13 targeting same b2_reg: b2_reg activates O_1 (link.origin=O_1), leaving O_2 in awaiting_activation;
    # b2_reg's 0x10 still vetoes O_2's emergency 0x0c rescue (as explicitly specified by SPEC-04:259)!
    fx_o2 = c.build_ward_origin_fixture("hs311p3", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch3 = fx_o2["ch"]
    k_sh = c.kp("hs311p3-shared")
    b2_o2, lin_sh, _, b2_o2_id = t1.add_0x13_rebind(
        fx_o2, tag="hs311p3-o2", b1_name=fx_o2["b1_name"], b1_lin=fx_o2["b1_lin"], b1_id=fx_o2["b1_id"],
        b2_name="id/hs311p3-shared", b2_pol=k_sh["owner_pol"], seq=2, h_b2_fu=749150, h_offer=749180, h_13=749200, delay=144, h_act=None,
    )
    # At 749345 (post-maturity), b2_reg activates DIFFERENT origin O_1!
    c.append_name_update(ch3, lin_sh, "id/hs311p3-shared", c.h32("hs311p3-act-o1"), k_sh["owner_pol"], {"link": {"origin": c.h32("other-origin-o1")}}, height=749345)
    # O_2 tries emergency 0x0c rescue at 749350 (deadline 749494)
    k_resc = c.kp("hs311p3-resc")
    b_resc, _, _, _ = t1.add_0x0c_recovery(
        fx_o2, tag="hs311p3-resc", prev_id=b2_o2_id, seq=3, target_name="id/hs311p3-resc",
        target_pol=k_resc["owner_pol"], rec_seal=fx_o2["seals"]["rseal"], h_fu=749346, h_rec=749350, h_self=None,
    )
    # Shared b2_reg (already bound to O_1!) broadcasts 0x10 cancelling O_2's rescue at 749360!
    c.append_name_update(
        ch3, lin_sh, "id/hs311p3-shared", c.h32("hs311p3-hostage-0x10"), k_sh["owner_pol"], {}, height=749360,
        opreturn_hex=sl.encode_opreturn(0x10, sl.object_id(b_resc)).hex(),
    )
    c.validate_chain(ch3)
    ob3 = copy.deepcopy(fx_o2["bundle"])
    ob3["voluntary_rebind_bindings"] = [b2_o2]
    ob3["recovery_bindings"] = [b_resc]
    r3, e3 = fx_o2["verifier"].verify_origin_and_status(ob3, sv.ChainView(ch3))
    print(f"  [Part 3 - dual-origin hostage veto (SPEC-04:259)]: err={e3}, res={r3}")
    assert e3 == "ORIGIN_BINDING_INVALID" and r3 is None


def test_h_s3_12_parts_3b_3c():
    print("\n=== H-S3-12 extra: Rev 2 updated appointment_delay_blocks & retain_vacant(initial_vacant) rejecting 0x12 ===")
    fx = c.build_ward_origin_fixture("hs312x", tip_h=750500, majority_unix=c.BASE_T + 9000000, app_delay=144, slot_count=1, activate_initial_slots=False)
    ch = fx["ch"]
    oid = fx["oid"]
    both_da = fx["seals"]["both_da"]
    ro_seal = fx["seals"]["ro_seal"]
    vac_tx = fx["seals"]["vac_txids"][1]
    # Rev 2 0x0f confirms at 749200 with effective_delay_blocks = 200 (raises appointment_delay_blocks from 144 -> 200!),
    # using retain_vacant on initial_vacant! eff_h(2) = 749400!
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
        "effective_delay_blocks": 200,
        "quorums": fx["bundle"]["origin"]["payload"]["guardian_policy"]["quorums"],
        "slots": [{"slot": 1, "action": "retain_vacant", "vacant_outpoint": {"txid": vac_tx, "vout": 0}}],
    }
    r2_env = sl.sign_envelope(r2_p, [fx["keys"]["reg_c"]["sk"]])
    r2_tx = c.h32("hs312x-0x0f")
    c.add_tx(
        ch, r2_tx, height=749200, inputs=[c.policy_input(ro_seal["txid"], ro_seal["vout"], both_da)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(both_da), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0f, sl.content_addr(r2_env)).hex(),
    )
    ch["txs"][ro_seal["txid"]]["outputs"][str(ro_seal["vout"])]["spent_by_txid"] = r2_tx
    fx["bundle"]["roster_records"] = [r2_env]

    # Test 3b: Rev 2 0x0d with old delay 144 (< new 200!) at h=749450 -> contested_burned!
    ch_3b = copy.deepcopy(ch)
    g1_pin = fx["g_pins"][1]
    k_g1_s = fx["keys"]["g"][1]["seal"]
    pend_144 = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 144,
                "keys": {"disposer": fx["keys"]["disp"]["comp"], "challenger": fx["keys"]["chal"]["comp"], "guardian": k_g1_s["comp"]}}
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k_g1_s["comp"], fx["keys"]["disp"]["comp"])}
    g0d_p = {
        "type": "seallink-guardian/1", "activation_mode": "appointed", "network": "main", "genesis": c.GENESIS_MAIN,
        "origin_id": oid, "revision": 2, "slot": 1, "issuer": fx["reg_pin"], "guardian": g1_pin,
        "term": {"mode": "calendar", "not_after_unix": c.BASE_T + 9000000, "ceiling_height": 900000},
        "prev_outpoint": {"txid": vac_tx, "vout": 0}, "pending_vout": 0, "pending_policy": pend_144,
        "active_policy": act_pol, "effective_delay_blocks": 144,
    }
    g0d_rec = sl.sign_envelope(g0d_p, [fx["keys"]["reg_c"]["sk"]])
    tx_0d = c.h32("hs312x-0x0d-144")
    c.add_tx(
        ch_3b, tx_0d, height=749450, inputs=[c.policy_input(vac_tx, 0, both_da)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(pend_144), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0d, sl.content_addr(g0d_rec)).hex(),
    )
    ch_3b["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = tx_0d
    c.validate_chain(ch_3b)
    ob_3b = copy.deepcopy(fx["bundle"])
    ob_3b["guardian_records"] = [g0d_rec]
    st_3b, err_3b = fx["verifier"].verify_origin_and_status(ob_3b, sv.ChainView(ch_3b))
    print(f"  [Part 3b DEFENDED - Rev 2 0x0d with old delay 144 < 200]: err={err_3b}, slot1={st_3b['slots'][1]['state']}")
    assert err_3b is None and st_3b["slots"][1]["state"] == "contested_burned"

    # Test 3c: Rev 2 0x12 on retain_vacant(initial_vacant) at h=749450 -> contested_burned!
    ch_3c = copy.deepcopy(ch)
    g12_p = {
        "type": "seallink-guardian/1", "activation_mode": "initial", "network": "main", "genesis": c.GENESIS_MAIN,
        "origin_id": oid, "revision": 1, "slot": 1, "issuer": fx["reg_pin"], "guardian": g1_pin,
        "term": {"mode": "calendar", "not_after_unix": c.BASE_T + 9000000, "ceiling_height": 900000},
        "prev_outpoint": {"txid": vac_tx, "vout": 0}, "active_vout": 0, "active_policy": act_pol,
    }
    g12_rec = sl.sign_envelope(g12_p, [fx["keys"]["reg_c"]["sk"]])
    tx_12 = c.h32("hs312x-0x12-rev2")
    c.add_tx(
        ch_3c, tx_12, height=749450, inputs=[c.policy_input(vac_tx, 0, both_da)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(act_pol), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g12_rec)).hex(),
    )
    ch_3c["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = tx_12
    c.validate_chain(ch_3c)
    ob_3c = copy.deepcopy(fx["bundle"])
    ob_3c["guardian_records"] = [g12_rec]
    st_3c, err_3c = fx["verifier"].verify_origin_and_status(ob_3c, sv.ChainView(ch_3c))
    print(f"  [Part 3c DEFENDED - Rev 2 0x12 on retain_vacant(initial_vacant)]: err={err_3c}, slot1={st_3c['slots'][1]['state']}")
    assert err_3c is None and st_3c["slots"][1]["state"] == "contested_burned"


def test_nb_s3_04_recovery_target_update_overlap():
    print("\n=== NB-S3-04 (BRAND-NEW): _promote_pending_rec skips _parse_update_value on updates[1..n] -> bricks B_1 instead of aborted_rec_invalid ===")
    fx = c.build_ward_origin_fixture("nbs304", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch = fx["ch"]
    k_t = c.kp("nbs304-target")
    # Control: role overlap (link.grant == owner_pk xonly!) on updates[0] alone at h_promo -> aborted_rec_invalid (B_1 preserved!)
    ch_ctrl = copy.deepcopy(ch)
    fx_ctrl = copy.deepcopy(fx)
    fx_ctrl["ch"] = ch_ctrl
    reg_c, _ = c.add_name_lineage(
        ch_ctrl, "id/nbs304-t0", c.h32("nbs304-t0-fu"), k_t["owner_pol"],
        {"link": {"origin": fx["oid"], "grant": k_t["xonly"]}},  # SL-IDEN-003 overlap!
        fu_height=749190,
    )
    bnd_c = {
        "type": "seallink-name-binding/1", "binding_mode": "recovery", "network": "main", "genesis": c.GENESIS_MAIN,
        "origin_id": fx["oid"], "seq": 2, "name": "id/nbs304-t0", "registration": reg_c, "owner_policy": k_t["owner_pol"],
        "supersedes_binding_id": fx["b1_id"], "next_recovery_vout": 0, "next_recovery_policy": fx["seals"]["both_da"],
    }
    tx_rc = c.h32("nbs304-0x0c-ctrl")
    c.add_tx(
        ch_ctrl, tx_rc, height=749200,
        inputs=[c.policy_input(fx["seals"]["rseal"]["txid"], 0, fx["seals"]["both_da"])],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(fx["seals"]["both_da"]), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(bnd_c), reg_txid_hex=reg_c["txid"], reg_vout=0).hex(),
    )
    ch_ctrl["txs"][fx["seals"]["rseal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = tx_rc
    c.validate_chain(ch_ctrl)
    ob_c = copy.deepcopy(fx["bundle"])
    ob_c["recovery_bindings"] = [bnd_c]
    res_c, err_c = fx["verifier"].verify_origin_and_status(ob_c, sv.ChainView(ch_ctrl))
    print(f"  [NB-S3-04 HONEST CONTROL - SL-IDEN-003 overlap on target updates[0] at maturity]: err={err_c}, active={res_c['binding']['name']}, rec_evs={res_c['recovery_events']}")
    assert err_c is None and res_c["binding"]["name"] == fx["b1_name"] and res_c["recovery_events"][0]["outcome"] == "aborted_rec_invalid"

    # DEFECT: Exact same SL-IDEN-003 role overlap (or schema-invalid name-value!) on target updates[1] BEFORE maturity (h=749250 < 749344):
    # _promote_pending_rec L8746 calls _parse_update_value_jcs_only (skipping schema & SL-IDEN-003!),
    # PROMOTING the invalid target (superseding honest B_1!) and permanently bricking the origin with ORIGIN_BINDING_INVALID!
    b_t, lin_t, _, _ = t1.add_0x0c_recovery(
        fx, tag="nbs304-t1", prev_id=fx["b1_id"], seq=2, target_name="id/nbs304-t1",
        target_pol=k_t["owner_pol"], rec_seal=fx["seals"]["rseal"], h_fu=749190, h_rec=749200, h_self=None,
    )
    c.append_name_update(
        ch, lin_t, "id/nbs304-t1", c.h32("nbs304-t1-bad-upd"), k_t["owner_pol"],
        {"link": {"origin": fx["oid"], "grant": k_t["xonly"]}},  # SL-IDEN-003 overlap BEFORE maturity 749344!
        height=749250,
    )
    c.validate_chain(ch)
    ob_d = copy.deepcopy(fx["bundle"])
    ob_d["recovery_bindings"] = [b_t]
    res_d, err_d = fx["verifier"].verify_origin_and_status(ob_d, sv.ChainView(ch))
    print(f"  [NB-S3-04 DEFECT - SL-IDEN-003 overlap on target updates[1] at 749250 < h_promo=749344]: err={err_d}, res={res_d}")
    assert err_d == "ORIGIN_BINDING_INVALID" and res_d is None
    print("  => CONFIRMED CLASS I (MEDIUM): _promote_pending_rec L8746 uses jcs_only on updates[1..n], promoting invalid target (bricking B_1) instead of aborted_rec_invalid!")


if __name__ == "__main__":
    test_h_s3_03_combined_step3_0x10()
    test_h_s3_05_semi_expired()
    test_h_s3_08_burn_p2wsh_rule3()
    test_h_s3_11_parts_2_and_3()
    test_h_s3_12_parts_3b_3c()
    test_nb_s3_04_recovery_target_update_overlap()
    print("\nALL s3_test_extra CHECKS COMPLETED SUCCESSFULLY!")
