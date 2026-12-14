"""Empirical Phase-2 public-API verification for H-S3-01 through H-S3-05.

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
import seallink_ref as sl
import seallink_verifier as sv


def add_0x0c_recovery(
    fx: dict,
    *,
    tag: str,
    prev_id: str,
    seq: int,
    target_name: str,
    target_pol: dict,
    rec_seal: dict,
    h_fu: int,
    h_rec: int,
    h_self: int | None,
    fu_bt: int | None = None,
    rec_bt: int | None = None,
) -> tuple[dict, dict, str, dict]:
    ch = fx["ch"]
    oid = fx["oid"]
    both_da = fx["seals"]["both_da"]
    reg, lin = c.add_name_lineage(
        ch, target_name, c.h32(f"{tag}-fu"), target_pol, {"link": {"origin": oid}}, fu_height=h_fu, fu_bt=fu_bt
    )
    if h_self is not None:
        c.append_name_update(ch, lin, target_name, c.h32(f"{tag}-self"), target_pol, {}, height=h_self)
    bnd = {
        "type": "seallink-name-binding/1",
        "binding_mode": "recovery",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "origin_id": oid,
        "seq": seq,
        "name": target_name,
        "registration": reg,
        "owner_policy": target_pol,
        "supersedes_binding_id": prev_id,
        "next_recovery_vout": 0,
        "next_recovery_policy": both_da,
    }
    bid = sl.object_id(bnd)
    tx_rec = c.h32(f"{tag}-0x0c")
    c.add_tx(
        ch,
        tx_rec,
        height=h_rec,
        bt=rec_bt,
        inputs=[c.policy_input(rec_seal["txid"], rec_seal["vout"], both_da)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(both_da), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0c, bid, reg_txid_hex=reg["txid"], reg_vout=reg["vout"]).hex(),
    )
    ch["txs"][rec_seal["txid"]]["outputs"][str(rec_seal["vout"])]["spent_by_txid"] = tx_rec
    next_seal = {"txid": tx_rec, "vout": 0, "script_policy": both_da}
    return bnd, lin, tx_rec, next_seal


def add_capacity(fx: dict, *, tag: str, h_cap: int, subject_new_owner_pol: dict) -> tuple[dict, str, dict]:
    ch = fx["ch"]
    oid = fx["oid"]
    sseal = fx["seals"]["sseal"]
    k_next_s = c.kp(f"{tag}-next-stat")
    _, cap_bt = c.ensure_block(ch, h_cap)
    cap_p = {
        "type": "seallink-capacity/1",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "origin_id": oid,
        "issuer": fx["reg_pin"],
        "status_prev_outpoint": {"txid": sseal["txid"], "vout": sseal["vout"]},
        "next_status_vout": 0,
        "next_status_policy": k_next_s["owner_pol"],
        "subject_new_owner_policy": subject_new_owner_pol,
        "basis_sha256": c.h32(f"{tag}-cap-basis"),
        "issued_at": cap_bt - 10,
    }
    cap_env = sl.sign_envelope(cap_p, [fx["keys"]["reg_c"]["sk"]])
    cap_tx = c.h32(f"{tag}-cap-0x09")
    c.add_tx(
        ch,
        cap_tx,
        height=h_cap,
        bt=cap_bt,
        inputs=[c.policy_input(sseal["txid"], sseal["vout"], sseal["script_policy"])],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(k_next_s["owner_pol"]), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
    )
    ch["txs"][sseal["txid"]]["outputs"][str(sseal["vout"])]["spent_by_txid"] = cap_tx
    fx["bundle"]["capacity_record"] = cap_env
    return cap_env, cap_tx, {"txid": cap_tx, "vout": 0, "script_policy": k_next_s["owner_pol"]}


def add_0x13_rebind(
    fx: dict,
    *,
    tag: str,
    b1_name: str,
    b1_lin: dict,
    b1_id: str,
    b2_name: str,
    b2_pol: dict,
    seq: int,
    h_b2_fu: int,
    h_offer: int,
    h_13: int,
    delay: int = 144,
    h_act: int | None = None,
    act_val_extra: dict | None = None,
) -> tuple[dict, dict, str, str]:
    ch = fx["ch"]
    oid = fx["oid"]
    b2_reg, b2_lin = c.add_name_lineage(
        ch, b2_name, c.h32(f"{tag}-b2-fu"), b2_pol, {}, fu_height=h_b2_fu
    )
    offer_txid = c.h32(f"{tag}-offer")
    c.append_name_update(
        ch,
        b2_lin,
        b2_name,
        offer_txid,
        b2_pol,
        {},
        height=h_offer,
        extra_outputs={"1": {"script_pubkey_hex": c.spk_hex(b2_pol), "value_sat": 1000}},
    )
    consent_op = {"txid": offer_txid, "vout": 1}
    b2_obj = {
        "type": "seallink-name-binding/1",
        "binding_mode": "voluntary",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "origin_id": oid,
        "seq": seq,
        "name": b2_name,
        "registration": b2_reg,
        "owner_policy": b2_pol,
        "supersedes_binding_id": b1_id,
        "consent_outpoint": consent_op,
        "delay_blocks": delay,
    }
    b2_id = sl.object_id(b2_obj)
    b1_cur_pol = b1_lin["updates"][-1]["owner_policy"]
    tx13_id = c.h32(f"{tag}-0x13")
    c.append_name_update(
        ch,
        b1_lin,
        b1_name,
        tx13_id,
        b1_cur_pol,
        {},
        height=h_13,
        opreturn_hex=sl.encode_opreturn(
            0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=b2_reg["vout"], delay_blocks=delay
        ).hex(),
        extra_inputs=[c.policy_input(offer_txid, 1, b2_pol)],
    )
    ch["txs"][offer_txid]["outputs"]["1"]["spent_by_txid"] = tx13_id
    if h_act is not None:
        val_act = {"link": {"origin": oid}}
        if act_val_extra:
            val_act.update(act_val_extra)
        c.append_name_update(ch, b2_lin, b2_name, c.h32(f"{tag}-step3"), b2_pol, val_act, height=h_act)
    return b2_obj, b2_lin, tx13_id, b2_id


# ==============================================================================
# H-S3-01: State-4 Adult Identity Hijack via Withheld opened_majority_unix
# ==============================================================================
def test_h_s3_01():
    print("\n=== H-S3-01: Withheld opened_majority_unix State-4 Adult Identity Hijack ===")
    # Majority T is reached at height 749200
    t_maj = c.BASE_T + (749200 - 749000) * 600
    fx = c.build_ward_origin_fixture("hs301", tip_h=751000, majority_unix=t_maj, rec_delay=144)
    ch = fx["ch"]
    # Ensure tip_time & credible_utc_interval are well past T
    # Step 2: Honest post-majority Path-2 0x0c (B_1 -> B_rec0) at h_rec0 = 749250 (bt >= T), matures at 749394, u_self at 749300
    k_adult = c.kp("hs301-adult")
    b_rec0, lin_rec0, _, seal_1 = add_0x0c_recovery(
        fx,
        tag="hs301-rec0",
        prev_id=fx["b1_id"],
        seq=2,
        target_name="id/hs301-adult",
        target_pol=k_adult["owner_pol"],
        rec_seal=fx["seals"]["rseal"],
        h_fu=749240,
        h_rec=749250,
        h_self=749300,
    )
    # Step 3: At 750000, capacity_authority anchors seallink-capacity/1 (redundant/rogue post-majority capacity/1)
    k_cap_target = c.kp("hs301-cap-tgt")
    add_capacity(fx, tag="hs301-cap", h_cap=750000, subject_new_owner_pol=k_cap_target["owner_pol"])
    # Step 4: At 750010, rogue disposer+arbiter open 0x0c (B_rec0 -> B_hijack), matures at 750154
    k_hijack = c.kp("hs301-hijack")
    b_hijack, _, _, _ = add_0x0c_recovery(
        fx,
        tag="hs301-hijack",
        prev_id=sl.object_id(b_rec0),
        seq=3,
        target_name="id/hs301-hijack",
        target_pol=k_hijack["owner_pol"],
        rec_seal=seal_1,
        h_fu=750005,
        h_rec=750010,
        h_self=750050,
    )
    # Step 5: At 750020, legitimate State-4 adult on B_rec0 broadcasts 0x10(id(B_hijack))!
    c.append_name_update(
        ch,
        lin_rec0,
        "id/hs301-adult",
        c.h32("hs301-veto-0x10"),
        k_adult["owner_pol"],
        {},
        height=750020,
        opreturn_hex=sl.encode_opreturn(0x10, sl.object_id(b_hijack)).hex(),
    )
    c.validate_chain(ch)

    # HONEST CONTROL: With opened_majority_unix supplied -> adult's 0x10 cancels B_hijack, ADMITS B_rec0!
    ob_honest = copy.deepcopy(fx["bundle"])
    ob_honest["recovery_bindings"] = [b_rec0, b_hijack]
    res_h, err_h = fx["verifier"].verify_origin_and_status(ob_honest, sv.ChainView(ch))
    print(f"  [HONEST CONTROL - with opened_majority_unix]: err={err_h}, cap={res_h['capacity'] if res_h else None}, active={res_h['binding']['name'] if res_h else None}")
    assert err_h is None and res_h["capacity"] == "autonomous" and res_h["binding"]["name"] == "id/hs301-adult"

    # EXPLOIT: Attacker simply STRIPS opened_majority_unix & majority_salt_hex from origin_bundle!
    # SPEC-04:179 requires ORIGIN_STATUS_INCOMPLETE; actual code locks out adult's 0x10 and ADMITS B_hijack as State-4 autonomous!
    ob_exploit = copy.deepcopy(ob_honest)
    ob_exploit.pop("opened_majority_unix")
    ob_exploit.pop("majority_salt_hex")
    res_e, err_e = fx["verifier"].verify_origin_and_status(ob_exploit, sv.ChainView(ch))
    print(f"  [EXPLOIT - omitted opened_majority_unix]: err={err_e}, cap={res_e['capacity'] if res_e else None}, active={res_e['binding']['name'] if res_e else None}")
    assert err_e is None and res_e["capacity"] == "autonomous" and res_e["binding"]["name"] == "id/hs301-hijack", (
        f"Expected hijack to id/hs301-hijack, got err={err_e}, res={res_e}"
    )
    print("  => CONFIRMED CLASS I (BLOCKER): Stripping optional opened_majority_unix hijacks State-4 adult from id/hs301-adult -> id/hs301-hijack!")


# ==============================================================================
# H-S3-02: Childhood 0x0c Time-Bomb Maturing Post-Path-1 Handover
# ==============================================================================
def test_h_s3_02():
    print("\n=== H-S3-02: Childhood 0x0c Maturing Post-Path-1 Handover ===")
    fx = c.build_ward_origin_fixture("hs302", tip_h=750500, majority_unix=c.BASE_T + 9000000, rec_delay=144)
    ch = fx["ch"]
    # Childhood 0x0c (B_1 -> B_2) opened at h_rec = 749200 (matures at h_promo = 749344),
    # with B_2 owned by the EXACT SAME CHILDHOOD GUARDIAN KEY (intended_owner_policy!) and NO u_self!
    g_pol = fx["keys"]["ward_o"]["owner_pol"]
    b2_child, _, _, _ = add_0x0c_recovery(
        fx,
        tag="hs302-child0c",
        prev_id=fx["b1_id"],
        seq=2,
        target_name="id/hs302-child-b2",
        target_pol=g_pol,
        rec_seal=fx["seals"]["rseal"],
        h_fu=749190,
        h_rec=749200,
        h_self=None,  # NO self-update at all!
    )
    # At h_cap = 749340, capacity/1 confirms naming fresh K_adult
    k_adult = c.kp("hs302-adult")
    add_capacity(fx, tag="hs302-cap", h_cap=749340, subject_new_owner_pol=k_adult["owner_pol"])

    # HONEST CONTROL: Without Path-1 handover (only childhood 0x0c maturing at 749344 >= h_cap=749340):
    # D28-FORK-4 MUST keep origin in State 3 (GUARDIAN_TRANSFER_PENDING), NOT autonomous!
    ch_ctrl = copy.deepcopy(ch)
    c.validate_chain(ch_ctrl)
    ob_ctrl = copy.deepcopy(fx["bundle"])
    ob_ctrl["recovery_bindings"] = [b2_child]
    res_c, err_c = fx["verifier"].verify_origin_and_status(ob_ctrl, sv.ChainView(ch_ctrl))
    print(f"  [HONEST CONTROL - childhood 0x0c without Path-1]: err={err_c}, res={res_c}")
    assert err_c == "GUARDIAN_TRANSFER_PENDING" and res_c is None

    # EXPLOIT: Cooperative Path-1 handover at 749342 (B_1 -> K_adult) + adult u_self at 749343 (h_emancipated = 749343)!
    # Even if adult tries 0x10(B_2) at 749343, State-3 lockout at h_q <= h_emancipated locks it out; earliest legal 0x10 is 749344 == deadline!
    c.append_name_update(ch, fx["b1_lin"], fx["b1_name"], c.h32("hs302-xfer"), k_adult["owner_pol"], {}, height=749342)
    c.append_name_update(ch, fx["b1_lin"], fx["b1_name"], c.h32("hs302-self"), k_adult["owner_pol"], {}, height=749343)
    # Adult even attempts same-block 0x10(id(b2_child)) at 749343!
    c.append_name_update(
        ch,
        fx["b1_lin"],
        fx["b1_name"],
        c.h32("hs302-adult-veto-blocked"),
        k_adult["owner_pol"],
        {},
        height=749343,
        opreturn_hex=sl.encode_opreturn(0x10, sl.object_id(b2_child)).hex(),
    )
    c.validate_chain(ch)
    ob_exp = copy.deepcopy(fx["bundle"])
    ob_exp["recovery_bindings"] = [b2_child]
    res_e, err_e = fx["verifier"].verify_origin_and_status(ob_exp, sv.ChainView(ch))
    print(
        f"  [EXPLOIT - Path-1 at 749343 + childhood 0x0c maturing at 749344]: err={err_e}, "
        f"cap={res_e['capacity'] if res_e else None}, active={res_e['binding']['name'] if res_e else None}, "
        f"eff_owner_is_guardian_key={(res_e['effective_binding']['owner_policy'] == g_pol) if res_e else None}"
    )
    assert err_e is None
    assert res_e["capacity"] == "autonomous"
    assert res_e["binding"]["name"] == "id/hs302-child-b2"
    assert res_e["effective_binding"]["owner_policy"] == g_pol
    print("  => CONFIRMED CLASS I (BLOCKER): Childhood 0x0c with guardian's intended_owner_policy & zero u_self wipes K_adult and crowns guardian key State-4 Autonomous!")


# ==============================================================================
# H-S3-03: Missing Post-Phase-3 Step-3 Re-Check Traps B_2 in awaiting_activation
# ==============================================================================
def test_h_s3_03():
    print("\n=== H-S3-03: Missing Post-Phase-3 Step-3 Re-Check Traps B_2 in awaiting_activation ===")
    fx = c.build_ward_origin_fixture("hs303", tip_h=751000, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch = fx["ch"]
    # 0x13 (B_1 -> B_2) at 749200, delay 144 -> matures at 749344 (awaiting_activation = True)
    k_b2 = c.kp("hs303-b2")
    b2_obj, b2_lin, _, b2_id = add_0x13_rebind(
        fx,
        tag="hs303-r1",
        b1_name=fx["b1_name"],
        b1_lin=fx["b1_lin"],
        b1_id=fx["b1_id"],
        b2_name="id/hs303-b2",
        b2_pol=k_b2["owner_pol"],
        seq=2,
        h_b2_fu=749150,
        h_offer=749180,
        h_13=749200,
        delay=144,
        h_act=None,
    )
    # At 749345, 0x0c (B_2 -> B_rec) opens while awaiting_activation == True (deadline 749489)
    k_rec = c.kp("hs303-rec")
    b_rec, _, _, seal_1 = add_0x0c_recovery(
        fx,
        tag="hs303-rec",
        prev_id=b2_id,
        seq=3,
        target_name="id/hs303-rec",
        target_pol=k_rec["owner_pol"],
        rec_seal=fx["seals"]["rseal"],
        h_fu=749340,
        h_rec=749345,
        h_self=None,
    )
    # At 749350, B_2 confirms Step-3 activation (link.origin == oid) while pending_rec != None!
    c.append_name_update(ch, b2_lin, "id/hs303-b2", c.h32("hs303-b2-step3"), k_b2["owner_pol"], {"link": {"origin": fx["oid"]}}, height=749350)
    # At 749355, B_2 cancels 0x0c via 0x10(id(b_rec))!
    c.append_name_update(
        ch,
        b2_lin,
        "id/hs303-b2",
        c.h32("hs303-b2-0x10"),
        k_b2["owner_pol"],
        {},
        height=749355,
        opreturn_hex=sl.encode_opreturn(0x10, sl.object_id(b_rec)).hex(),
    )
    # First check: at at_height=749360, B_2 IS admitted active (because post-loop re-checks Step-3!)
    ob_base = copy.deepcopy(fx["bundle"])
    ob_base["voluntary_rebind_bindings"] = [b2_obj]
    c.validate_chain(ch)
    res_mid, err_mid = fx["verifier"].verify_origin_and_status(ob_base, sv.ChainView(ch), at_height=749360)
    print(f"  [MID-CHECK at 749360]: err={err_mid}, active={res_mid['binding']['name'] if res_mid else None}")
    assert err_mid is None and res_mid["binding"]["name"] == "id/hs303-b2"

    # Now at 749400, validly active B_2 executes a 100% legal 0x13 rebind (B_2 -> B_3, matures 749544, Step-3 at 749550)!
    k_b3 = c.kp("hs303-b3")
    b3_obj, _, _, _ = add_0x13_rebind(
        fx,
        tag="hs303-r2",
        b1_name="id/hs303-b2",
        b1_lin=b2_lin,
        b1_id=b2_id,
        b2_name="id/hs303-b3",
        b2_pol=k_b3["owner_pol"],
        seq=3,
        h_b2_fu=749370,
        h_offer=749390,
        h_13=749400,
        delay=144,
        h_act=749550,
    )
    c.validate_chain(ch)
    ob_b3 = copy.deepcopy(fx["bundle"])
    ob_b3["voluntary_rebind_bindings"] = [b2_obj, b3_obj]

    # DEFECT: Because awaiting_activation was NEVER cleared after Phase-3 0x10 at 749355,
    # the valid 0x13 (B_2 -> B_3) at 749400 is COMPLETELY IGNORED, trapping origin on B_2!
    res_trapped, err_trapped = fx["verifier"].verify_origin_and_status(ob_b3, sv.ChainView(ch))
    print(f"  [DEFECT - without dummy wake-up event]: err={err_trapped}, active={res_trapped['binding']['name'] if res_trapped else None}")
    assert err_trapped is None and res_trapped["binding"]["name"] == "id/hs303-b2"

    # NON-MONOTONIC RETROACTIVE FLIP CONTROL: Add an UNRELATED burned recovery_seal spend at 749380!
    # Merely scheduling 749380 wakes up Phase 1, clears awaiting_activation=False, and SUDDENLY promotes B_3!!
    ch_wake = copy.deepcopy(ch)
    burn_tx = c.h32("hs303-unrelated-burn")
    k_burn = c.kp("hs303-burn")
    c.add_tx(
        ch_wake,
        burn_tx,
        height=749380,
        inputs=[c.policy_input(seal_1["txid"], seal_1["vout"], fx["seals"]["both_da"])],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(k_burn["owner_pol"]), "value_sat": 1000}},
    )
    ch_wake["txs"][seal_1["txid"]]["outputs"][str(seal_1["vout"])]["spent_by_txid"] = burn_tx
    c.validate_chain(ch_wake)
    res_wake, err_wake = fx["verifier"].verify_origin_and_status(ob_b3, sv.ChainView(ch_wake))
    print(f"  [CONTROL / NON-MONOTONIC FLIP - unrelated recovery_seal burn at 749380]: err={err_wake}, active={res_wake['binding']['name'] if res_wake else None}")
    assert err_wake is None and res_wake["binding"]["name"] == "id/hs303-b3"
    print("  => CONFIRMED CLASS I (HIGH/BLOCKER): Missing post-Phase-3 Step-3 re-check traps B_2 in awaiting_activation (ignoring valid B_2->B_3 0x13) and flips non-monotonically on unrelated burn!")


# ==============================================================================
# H-S3-04: Proposer B_1 History Check "through H" (<= H) Contradicts cutoff (< H)
# ==============================================================================
def test_h_s3_04():
    print("\n=== H-S3-04: Proposer B_1 <= H Late Veto & Truncation Split-Brain ===")
    fx = c.build_ward_origin_fixture("hs304", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch = fx["ch"]
    k_b2 = c.kp("hs304-b2")
    # 0x13 at 749200, delay 144 -> exact maturity H = 749344, Step-3 on B_2 at 749345
    b2_obj, _, _, _ = add_0x13_rebind(
        fx,
        tag="hs304-r1",
        b1_name=fx["b1_name"],
        b1_lin=fx["b1_lin"],
        b1_id=fx["b1_id"],
        b2_name="id/hs304-b2",
        b2_pol=k_b2["owner_pol"],
        seq=2,
        h_b2_fu=749150,
        h_offer=749180,
        h_13=749200,
        delay=144,
        h_act=749345,
    )
    ob = copy.deepcopy(fx["bundle"])
    ob["voluntary_rebind_bindings"] = [b2_obj]

    # HONEST CONTROL: Hostile B_1 confirms malformed SLNK at H + 1 = 749345 -> B_2 ADMITS cleanly!
    ch_hplus1 = copy.deepcopy(ch)
    c.append_name_update(
        ch_hplus1,
        ch_hplus1["names"][fx["b1_name"]],
        fx["b1_name"],
        c.h32("hs304-bad-hplus1"),
        fx["keys"]["ward_o"]["owner_pol"],
        {},
        height=749345,
        opreturn_hex="6a05534c4e4b100100",  # malformed SLNK 0x10
    )
    c.validate_chain(ch_hplus1)
    res_ok, err_ok = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch_hplus1))
    print(f"  [HONEST CONTROL - hostile B_1 bad SLNK at H+1=749345]: err={err_ok}, active={res_ok['binding']['name'] if res_ok else None}")
    assert err_ok is None and res_ok["binding"]["name"] == "id/hs304-b2"

    # EXPLOIT A: Hostile B_1 confirms malformed SLNK / 0x15 / alien link.origin at EXACT maturity H = 749344!
    # Even though [h_13, H) veto window closed at 749343, B_1 PERMANENTLY BRICKS origin_id & B_2!
    for kind, val, opr, exp_err in (
        ("malformed-SLNK", {}, "6a05534c4e4b100100", "CHAIN_FRAME_INVALID"),
        ("reserved-0x15", {}, "6a05534c4e4b150100", "ORIGIN_STATUS_INCOMPLETE"),
        ("alien-origin", {"link": {"origin": c.h32("alien-oid")}}, None, "ORIGIN_BINDING_INVALID"),
    ):
        ch_at_h = copy.deepcopy(ch)
        c.append_name_update(
            ch_at_h,
            ch_at_h["names"][fx["b1_name"]],
            fx["b1_name"],
            c.h32(f"hs304-bad-at-h-{kind}"),
            fx["keys"]["ward_o"]["owner_pol"],
            val,
            height=749344,
            opreturn_hex=opr,
        )
        c.validate_chain(ch_at_h)
        res_a, err_a = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch_at_h))
        print(f"  [EXPLOIT A - Node A untruncated, B_1 {kind} at exact H=749344]: err={err_a}, res={res_a}")
        assert err_a == exp_err and res_a is None

        # EXPLOIT B: Node B with B_1.history_truncated=True, first_error_height=749344 (== cutoff, allowed by SPEC-04:267!)
        # on the EXACT SAME BLOCKCHAIN ADMITS B_2 -> LIVE CONSENSUS SPLIT-BRAIN!!
        ch_node_b = copy.deepcopy(ch_at_h)
        ch_node_b["names"][fx["b1_name"]]["history_truncated"] = True
        ch_node_b["names"][fx["b1_name"]]["first_error_height"] = 749344
        c.validate_chain(ch_node_b)
        res_b, err_b = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch_node_b))
        print(f"  [EXPLOIT B - Node B truncated at feh=749344==cutoff]: err={err_b}, active={res_b['binding']['name'] if res_b else None}")
        assert err_b is None and res_b["binding"]["name"] == "id/hs304-b2"
    print("  => CONFIRMED CLASS I (BLOCKER): B_1 <= H check grants 1-block post-window permanent bricking AND live Node-A vs Node-B split-brain at feh == cutoff!")


# ==============================================================================
# H-S3-05: b2_reg Truncation Scoping & Same-Height H Boundaries
# ==============================================================================
def test_h_s3_05():
    print("\n=== H-S3-05: b2_reg Truncation Scoping & Same-Height H Boundaries ===")
    fx = c.build_ward_origin_fixture("hs305", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch = fx["ch"]
    k_b2 = c.kp("hs305-b2")
    b2_obj, b2_lin, _, b2_id = add_0x13_rebind(
        fx,
        tag="hs305-r1",
        b1_name=fx["b1_name"],
        b1_lin=fx["b1_lin"],
        b1_id=fx["b1_id"],
        b2_name="id/hs305-b2",
        b2_pol=k_b2["owner_pol"],
        seq=2,
        h_b2_fu=749150,
        h_offer=749180,
        h_13=749200,
        delay=144,
        h_act=None,
    )
    ob = copy.deepcopy(fx["bundle"])
    ob["voluntary_rebind_bindings"] = [b2_obj]

    # Sub-part 1: 0x13 cancelled at 749210, b2_reg truncated later at feh=749500 -> B_1 ADMITS cleanly (DEFENDED!)
    ch1 = copy.deepcopy(ch)
    c.append_name_update(
        ch1,
        ch1["names"][fx["b1_name"]],
        fx["b1_name"],
        c.h32("hs305-cancel"),
        fx["keys"]["ward_o"]["owner_pol"],
        {},
        height=749210,
        opreturn_hex=sl.encode_opreturn(0x10, b2_id).hex(),
    )
    ch1["names"]["id/hs305-b2"]["history_truncated"] = True
    ch1["names"]["id/hs305-b2"]["first_error_height"] = 749500
    c.validate_chain(ch1)
    res1, err1 = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch1))
    print(f"  [Sub-part 1 - post-cancel b2_reg trunc at 749500]: err={err1}, active={res1['binding']['name'] if res1 else None}")
    assert err1 is None and res1["binding"]["name"] == fx["b1_name"]

    # Sub-part 2: b2_reg truncated at exact feh == deadline (749344) -> code defends via _check_b2_onchain_invariant (ORIGIN_STATUS_INCOMPLETE)!
    ch2 = copy.deepcopy(ch)
    ch2["names"]["id/hs305-b2"]["history_truncated"] = True
    ch2["names"]["id/hs305-b2"]["first_error_height"] = 749344
    c.validate_chain(ch2)
    res2, err2 = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch2))
    print(f"  [Sub-part 2 - b2_reg trunc at exact feh=deadline=749344]: err={err2}, res={res2}")
    assert err2 == "ORIGIN_STATUS_INCOMPLETE" and res2 is None

    # Sub-part 3a: max_history_steps=3: b2_reg has 2 updates < H (<= 2 = cap-1) + same-height Step-3 (#3) at H vs Step-3 (#3) at H+1!
    v_cap3 = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=c.GENESIS_MAIN,
        operator_min_depth=1,
        trusted_origin_issuer_pins=fx["trusted"],
        enforce_schemas=True,
        require_jsonschema=True,
        max_history_steps=3,
    )
    ch3_at_h = copy.deepcopy(ch)
    c.append_name_update(
        ch3_at_h, ch3_at_h["names"]["id/hs305-b2"], "id/hs305-b2", c.h32("hs305-s3-at-h"),
        k_b2["owner_pol"], {"link": {"origin": fx["oid"]}}, height=749344,
    )
    c.validate_chain(ch3_at_h)
    res3a, err3a = v_cap3.verify_origin_and_status(ob, sv.ChainView(ch3_at_h))

    ch3_at_h1 = copy.deepcopy(ch)
    c.append_name_update(
        ch3_at_h1, ch3_at_h1["names"]["id/hs305-b2"], "id/hs305-b2", c.h32("hs305-s3-at-h1"),
        k_b2["owner_pol"], {"link": {"origin": fx["oid"]}}, height=749345,
    )
    c.validate_chain(ch3_at_h1)
    res3b, err3b = v_cap3.verify_origin_and_status(ob, sv.ChainView(ch3_at_h1))
    print(
        f"  [Sub-part 3a - cap=3, Step-3 #3 at exact H=749344]: err={err3a}, active={res3a['binding']['name'] if res3a else None}, "
        f"rebind_evs={res3a['voluntary_rebind_events'] if res3a else None}"
    )
    print(
        f"  [Sub-part 3a CONTROL - cap=3, Step-3 #3 at H+1=749345]: err={err3b}, active={res3b['binding']['name'] if res3b else None}"
    )
    assert err3a is None and res3a["binding"]["name"] == fx["b1_name"]  # aborted_b2_invalid!
    assert err3b is None and res3b["binding"]["name"] == "id/hs305-b2"  # promoted & activated!
    print("  => H-S3-05 verified: Sub-parts 1 & 2 DEFENDED by code (note SPEC-04:250 min(H, deadline-1) wording gap vs code L7385); Sub-part 3a confirms same-height Step-3 #cap aborts while H+1 #cap admits!")


if __name__ == "__main__":
    test_h_s3_01()
    test_h_s3_02()
    test_h_s3_03()
    test_h_s3_04()
    test_h_s3_05()
    print("\nALL s3_test_01_to_05 CHECKS COMPLETED SUCCESSFULLY!")
