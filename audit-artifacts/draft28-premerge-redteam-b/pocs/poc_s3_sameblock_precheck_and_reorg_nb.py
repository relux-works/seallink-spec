"""Empirical Phase-2 public-API verification for H-S3-11, H-S3-12, C-S3-04,
and brand-new white-box findings NB-S3-01, NB-S3-02, NB-S3-03.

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
import poc_s3_guardians_d26_and_time_boundary as t6
import seallink_ref as sl
import seallink_verifier as sv


def prep_offer(ch: dict, tag: str, b2_name: str, b2_pol: dict, h_fu: int, h_offer: int) -> tuple[dict, dict, str]:
    b2_reg, b2_lin = c.add_name_lineage(ch, b2_name, c.h32(f"{tag}-fu"), b2_pol, {}, fu_height=h_fu)
    offer_tx = c.h32(f"{tag}-offer")
    c.append_name_update(
        ch,
        b2_lin,
        b2_name,
        offer_tx,
        b2_pol,
        {},
        height=h_offer,
        extra_outputs={"1": {"script_pubkey_hex": c.spk_hex(b2_pol), "value_sat": 1000}},
    )
    return b2_reg, b2_lin, offer_tx


def mk_vol_binding(oid: str, seq: int, b2_name: str, b2_reg: dict, b2_pol: dict, prev_id: str, offer_tx: str, delay: int = 144) -> dict:
    return {
        "type": "seallink-name-binding/1",
        "binding_mode": "voluntary",
        "network": "main",
        "genesis": c.GENESIS_MAIN,
        "origin_id": oid,
        "seq": seq,
        "name": b2_name,
        "registration": b2_reg,
        "owner_policy": b2_pol,
        "supersedes_binding_id": prev_id,
        "consent_outpoint": {"txid": offer_tx, "vout": 1},
        "delay_blocks": delay,
    }


# ==============================================================================
# H-S3-11 + NB-S3-01: Same-Block Competing 0x13 + B_2a 0x10 & B_1 Time-Travel 0x10
# ==============================================================================
def test_h_s3_11_and_nb_s3_01():
    print("\n=== H-S3-11 & NB-S3-01: Same-Block Competing 0x13 + Time-Travel 0x10 ===")

    # --- Part 1a (H-S3-11): B_1 confirms cand_1 (u_idx=1) and cand_2 (u_idx=2) at H=749200; B_2a confirms 0x10(cand_1) at H=749200 ---
    fx1 = c.build_ward_origin_fixture("hs311a", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch1 = fx1["ch"]
    ka, kb = c.kp("hs311a-b2a"), c.kp("hs311a-b2b")
    reg_a, lin_a, off_a = prep_offer(ch1, "hs311a-a", "id/hs311a-b2a", ka["owner_pol"], 749150, 749180)
    reg_b, lin_b, off_b = prep_offer(ch1, "hs311a-b", "id/hs311a-b2b", kb["owner_pol"], 749150, 749180)
    bnd_a = mk_vol_binding(fx1["oid"], 2, "id/hs311a-b2a", reg_a, ka["owner_pol"], fx1["b1_id"], off_a)
    bnd_b = mk_vol_binding(fx1["oid"], 2, "id/hs311a-b2b", reg_b, kb["owner_pol"], fx1["b1_id"], off_b)
    id_a, id_b = sl.object_id(bnd_a), sl.object_id(bnd_b)

    # B_1 u_idx=1: 0x13(cand_1 -> B_2a) at H=749200
    tx13_a = c.h32("hs311a-13a")
    c.append_name_update(
        ch1, fx1["b1_lin"], fx1["b1_name"], tx13_a, fx1["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x13, id_a, b2_reg_txid_hex=reg_a["txid"], b2_reg_vout=0, delay_blocks=144).hex(),
        extra_inputs=[c.policy_input(off_a, 1, ka["owner_pol"])],
    )
    ch1["txs"][off_a]["outputs"]["1"]["spent_by_txid"] = tx13_a
    # B_1 u_idx=2: 0x13(cand_2 -> B_2b) at SAME H=749200
    tx13_b = c.h32("hs311a-13b")
    c.append_name_update(
        ch1, fx1["b1_lin"], fx1["b1_name"], tx13_b, fx1["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x13, id_b, b2_reg_txid_hex=reg_b["txid"], b2_reg_vout=0, delay_blocks=144).hex(),
        extra_inputs=[c.policy_input(off_b, 1, kb["owner_pol"])],
    )
    ch1["txs"][off_b]["outputs"]["1"]["spent_by_txid"] = tx13_b
    # B_2a cancels cand_1 at SAME H=749200 (separate registration, NO ordering relative to B_1's u_idx=1 vs u_idx=2!)
    c.append_name_update(
        ch1, lin_a, "id/hs311a-b2a", c.h32("hs311a-b2a-0x10"), ka["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x10, id_a).hex(),
    )
    # Step-3 on B_2b at 749350
    c.append_name_update(ch1, lin_b, "id/hs311a-b2b", c.h32("hs311a-b2b-s3"), kb["owner_pol"], {"link": {"origin": fx1["oid"]}}, height=749350)
    c.validate_chain(ch1)
    ob1 = copy.deepcopy(fx1["bundle"])
    ob1["voluntary_rebind_bindings"] = [bnd_a, bnd_b]
    res1, err1 = fx1["verifier"].verify_origin_and_status(ob1, sv.ChainView(ch1))
    print(f"  [H-S3-11 Part 1a - B_2a 0x10 at same block H]: err={err1}, active={res1['binding']['name'] if res1 else None}, evs={res1['voluntary_rebind_events'] if res1 else None}")
    assert err1 is None and res1["binding"]["name"] == "id/hs311a-b2b"

    # --- NB-S3-01 (BRAND-NEW BUG): STRICTLY ON B_1 ALONE: u_idx=1: cand_1, u_idx=2: cand_2, u_idx=3: 0x10(cand_1)! ---
    # Chronologically on B_1's own UTXO chain, u_idx=2 (cand_2) occurred BEFORE u_idx=3 (0x10(cand_1))!
    # Under SPEC-04:266, cand_2 MUST be rejected (overlapping open cand_1), and u_idx=3 cancels cand_1 -> B_1 stays active!
    # ACTUAL BUG: seallink_verifier.py:9271,9870 scans range(idx13+1, hi_idx) WITHOUT bounding at next proposal,
    # time-traveling u_idx=3 BEFORE u_idx=2 and promoting B_2b!!
    fx2 = c.build_ward_origin_fixture("nbs301", tip_h=750500, origin_class="organization", with_guardian_policy=False, rec_delay=144)
    ch2 = fx2["ch"]
    ka2, kb2 = c.kp("nbs301-b2a"), c.kp("nbs301-b2b")
    reg_a2, lin_a2, off_a2 = prep_offer(ch2, "nbs301-a", "id/nbs301-b2a", ka2["owner_pol"], 749150, 749180)
    reg_b2, lin_b2, off_b2 = prep_offer(ch2, "nbs301-b", "id/nbs301-b2b", kb2["owner_pol"], 749150, 749180)
    bnd_a2 = mk_vol_binding(fx2["oid"], 2, "id/nbs301-b2a", reg_a2, ka2["owner_pol"], fx2["b1_id"], off_a2)
    bnd_b2 = mk_vol_binding(fx2["oid"], 2, "id/nbs301-b2b", reg_b2, kb2["owner_pol"], fx2["b1_id"], off_b2)
    id_a2, id_b2 = sl.object_id(bnd_a2), sl.object_id(bnd_b2)
    c.append_name_update(ch2, lin_b2, "id/nbs301-b2b", c.h32("nbs301-b2b-s3"), kb2["owner_pol"], {"link": {"origin": fx2["oid"]}}, height=749350)
    ob2 = copy.deepcopy(fx2["bundle"])
    ob2["voluntary_rebind_bindings"] = [bnd_a2, bnd_b2]

    # HONEST CONTROL: True order u_idx=1: cand_1 -> u_idx=2: 0x10(cand_1) -> u_idx=3: cand_2 (veto genuinely BETWEEN proposals!)
    ch2_ctrl = copy.deepcopy(ch2)
    t1_c = c.h32("nbs301-ctrl-13a")
    c.append_name_update(
        ch2_ctrl, ch2_ctrl["names"][fx2["b1_name"]], fx2["b1_name"], t1_c, fx2["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x13, id_a2, b2_reg_txid_hex=reg_a2["txid"], b2_reg_vout=0, delay_blocks=144).hex(),
        extra_inputs=[c.policy_input(off_a2, 1, ka2["owner_pol"])],
    )
    ch2_ctrl["txs"][off_a2]["outputs"]["1"]["spent_by_txid"] = t1_c
    c.append_name_update(
        ch2_ctrl, ch2_ctrl["names"][fx2["b1_name"]], fx2["b1_name"], c.h32("nbs301-ctrl-10a"), fx2["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x10, id_a2).hex(),
    )
    t2_c = c.h32("nbs301-ctrl-13b")
    c.append_name_update(
        ch2_ctrl, ch2_ctrl["names"][fx2["b1_name"]], fx2["b1_name"], t2_c, fx2["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x13, id_b2, b2_reg_txid_hex=reg_b2["txid"], b2_reg_vout=0, delay_blocks=144).hex(),
        extra_inputs=[c.policy_input(off_b2, 1, kb2["owner_pol"])],
    )
    ch2_ctrl["txs"][off_b2]["outputs"]["1"]["spent_by_txid"] = t2_c
    c.validate_chain(ch2_ctrl)
    res_ctrl, err_ctrl = fx2["verifier"].verify_origin_and_status(ob2, sv.ChainView(ch2_ctrl))
    print(f"  [NB-S3-01 HONEST CONTROL - order 13a -> 10a -> 13b]: err={err_ctrl}, active={res_ctrl['binding']['name'] if res_ctrl else None}")
    assert err_ctrl is None and res_ctrl["binding"]["name"] == "id/nbs301-b2b"

    # EXPLOIT: Order u_idx=1: 13a -> u_idx=2: 13b -> u_idx=3: 10a (10a occurs AFTER 13b, NOT between!)
    ch2_exp = copy.deepcopy(ch2)
    t1_e = c.h32("nbs301-exp-13a")
    c.append_name_update(
        ch2_exp, ch2_exp["names"][fx2["b1_name"]], fx2["b1_name"], t1_e, fx2["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x13, id_a2, b2_reg_txid_hex=reg_a2["txid"], b2_reg_vout=0, delay_blocks=144).hex(),
        extra_inputs=[c.policy_input(off_a2, 1, ka2["owner_pol"])],
    )
    ch2_exp["txs"][off_a2]["outputs"]["1"]["spent_by_txid"] = t1_e
    t2_e = c.h32("nbs301-exp-13b")
    c.append_name_update(
        ch2_exp, ch2_exp["names"][fx2["b1_name"]], fx2["b1_name"], t2_e, fx2["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x13, id_b2, b2_reg_txid_hex=reg_b2["txid"], b2_reg_vout=0, delay_blocks=144).hex(),
        extra_inputs=[c.policy_input(off_b2, 1, kb2["owner_pol"])],
    )
    ch2_exp["txs"][off_b2]["outputs"]["1"]["spent_by_txid"] = t2_e
    c.append_name_update(
        ch2_exp, ch2_exp["names"][fx2["b1_name"]], fx2["b1_name"], c.h32("nbs301-exp-10a"), fx2["keys"]["ward_o"]["owner_pol"], {}, height=749200,
        opreturn_hex=sl.encode_opreturn(0x10, id_a2).hex(),
    )
    c.validate_chain(ch2_exp)
    res_exp, err_exp = fx2["verifier"].verify_origin_and_status(ob2, sv.ChainView(ch2_exp))
    print(f"  [NB-S3-01 EXPLOIT - order 13a -> 13b -> 10a (10a AFTER 13b!)]: err={err_exp}, active={res_exp['binding']['name'] if res_exp else None}")
    assert err_exp is None and res_exp["binding"]["name"] == "id/nbs301-b2b"
    print("  => CONFIRMED CLASS I (HIGH): NB-S3-01 time-travels B_1 u_idx=3 0x10(cand_1) BEFORE u_idx=2 0x13(cand_2), promoting unauthorized B_2b (and H-S3-11 Part 1a promotes B_2b via unordered B_2a 0x10)!")


# ==============================================================================
# H-S3-12: BranchKeySpec 2-of-2 disposer_pk, Retroactive 0x0b on Incoming Guardian, & 0x0f Edges
# ==============================================================================
def test_h_s3_12():
    print("\n=== H-S3-12: 2-of-2 disposer_pk, Incoming Guardian Retroactive 0x0b, & 0x0f Edges ===")
    # --- Part 1: 2-of-2 BranchKeySpec disposer_pk activates cleanly (NO deadlock, NO arbiter_or_both collision!) ---
    kd1, kd2 = c.kp("hs312-d1"), c.kp("hs312-d2")
    disp_2of2 = {"m": 2, "pks": sorted([kd1["comp"], kd2["comp"]])}
    fx = c.build_ward_origin_fixture(
        "hs312-2of2", tip_h=750500, majority_unix=c.BASE_T + 9000000, disposer_spec=disp_2of2, slot_count=1
    )
    st, err = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(fx["ch"]))
    act_pol = fx["g_recs"][0]["payload"]["active_policy"]
    _, act_ws = sl.compile_script_policy(act_pol)
    parsed_tpl = sl.parse_p2wsh_supported_template(act_ws)
    print(f"  [Part 1 VERIFIED SECURE - 2-of-2 disposer_pk]: err={err}, cap={st['capacity']}, slot1={st['slots'][1]['state']}, active_policy.a_type={type(act_pol['keys']['a']).__name__}, b_type={type(act_pol['keys']['b']).__name__}, parsed_tpl={parsed_tpl['template']}")
    assert err is None and st["capacity"] == "ward" and st["slots"][1]["state"] == "active"
    assert isinstance(act_pol["keys"]["a"], str) and isinstance(act_pol["keys"]["b"], dict)
    assert parsed_tpl["template"] == "either_of_2"

    # --- Part 2: Retroactive 0x0b published at h_break > eval_h_g with h_c <= eval_h_g marks incoming guardian zero_authority ---
    ch2 = copy.deepcopy(fx["ch"])
    g1_lin = ch2["names"][fx["g_pins"][1]["name"]]
    g1_gr_pol = fx["keys"]["g"][1]["gr"]["role_pol"]
    prev_u = g1_lin["updates"][-1]
    brk_obj = {
        "compromised_policy": g1_gr_pol,
        "genesis": c.GENESIS_MAIN,
        "h_c": 749130,  # == eval_h_g (h_init = 749130)
        "issuer": {"name": fx["g_pins"][1]["name"], "registration": fx["g_pins"][1]["registration"]},
        "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]},
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    brk_commit = sl.signing_digest(brk_obj).hex()
    c.append_name_update(
        ch2, g1_lin, fx["g_pins"][1]["name"], c.h32("hs312-g1-0x0b"), fx["keys"]["g"][1]["o"]["owner_pol"], {},
        height=749500,  # h_break = 749500 > eval_h_g = 749130!
        opreturn_hex=sl.encode_opreturn(0x0b, brk_commit, h_c=749130).hex(),
    )
    c.validate_chain(ch2)
    st2, err2 = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(ch2))
    print(f"  [Part 2 VERIFIED SECURE - retroactive 0x0b at h_break=749500 > h_init=749130 with h_c=749130]: err={err2}, slot1={st2['slots'][1]['state']}")
    assert err2 is None and st2["slots"][1]["state"] == "zero_authority"

    # --- Part 3: Unconfirmed mempool 0x0f without JSON keeps Rev 1 active ---
    ch3 = copy.deepcopy(fx["ch"])
    ro_s = fx["seals"]["ro_seal"]
    mem_0f = c.h32("hs312-mempool-0x0f")
    c.add_tx(
        ch3, mem_0f, in_mempool=True,
        inputs=[c.policy_input(ro_s["txid"], ro_s["vout"], fx["seals"]["both_da"])],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(fx["seals"]["both_da"]), "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x0f, c.h32("unpresented-roster")).hex(),
    )
    ch3["txs"][ro_s["txid"]]["outputs"][str(ro_s["vout"])]["spent_by_txid"] = mem_0f
    c.validate_chain(ch3)
    st3, err3 = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(ch3))
    print(f"  [Part 3 VERIFIED SECURE - unconfirmed mempool 0x0f without JSON]: err={err3}, rev={st3['roster']['revision']}, slot1={st3['slots'][1]['state']}")
    assert err3 is None and st3["roster"]["revision"] == 1 and st3["slots"][1]["state"] == "active"
    print("  => H-S3-12: CLASS III (Verified Secure) across all 3 parts!")


# ==============================================================================
# C-S3-04: Cold-Rotation-Invariant Authority Matching vs SPEC-04:54-55, 123 "exact authority NamePin"
# ==============================================================================
def test_c_s3_04():
    print("\n=== C-S3-04: Cold-Rotated Authority owner_policy on seallink-capacity/1 ===")
    fx = c.build_ward_origin_fixture("cs304", tip_h=750500, majority_unix=c.BASE_T + 9000000, slot_count=1)
    ch = fx["ch"]
    # Authority rotates its cold owner_policy (K_reg_o -> K_reg_o2) at h=749200, keeping link.cred!
    k_reg_o2 = c.kp("cs304-reg-o2")
    reg_name = fx["reg_pin"]["name"]
    c.append_name_update(ch, ch["names"][reg_name], reg_name, c.h32("cs304-reg-rot1"), k_reg_o2["owner_pol"], {}, height=749200)
    c.append_name_update(
        ch, ch["names"][reg_name], reg_name, c.h32("cs304-reg-rot2"), k_reg_o2["owner_pol"],
        {"link": {"cred": fx["keys"]["reg_c"]["xonly"]}}, height=749210,
    )
    # Authority signs seallink-capacity/1 at h=749300 carrying its NEW owner_policy K_reg_o2 (differs from origin.issuer.owner_policy)!
    k_adult = c.kp("cs304-adult")
    fx["reg_pin"] = {**fx["reg_pin"], "owner_policy": k_reg_o2["owner_pol"]}
    t1.add_capacity(fx, tag="cs304-cap", h_cap=749300, subject_new_owner_pol=k_adult["owner_pol"])
    c.append_name_update(ch, fx["b1_lin"], fx["b1_name"], c.h32("cs304-xfer"), k_adult["owner_pol"], {}, height=749310)
    c.append_name_update(ch, fx["b1_lin"], fx["b1_name"], c.h32("cs304-self"), k_adult["owner_pol"], {}, height=749320)
    c.validate_chain(ch)
    res, err = fx["verifier"].verify_origin_and_status(fx["bundle"], sv.ChainView(ch))
    print(f"  [C-S3-04 - cold-rotated authority issuer.owner_policy != origin.issuer.owner_policy]: err={err}, cap={res['capacity'] if res else None}")
    assert err is None and res["capacity"] == "autonomous"
    # Negative control: different registration outpoint MUST fail ORIGIN_STATUS_INCOMPLETE
    ob_bad = copy.deepcopy(fx["bundle"])
    bad_cap_p = copy.deepcopy(ob_bad["capacity_record"]["payload"])
    bad_cap_p["issuer"]["registration"] = {"txid": c.h32("wrong-reg"), "vout": 0}
    ob_bad["capacity_record"] = sl.sign_envelope(bad_cap_p, [fx["keys"]["reg_c"]["sk"]])
    cap_txid = ch["txs"][fx["seals"]["sseal"]["txid"]]["outputs"]["0"]["spent_by_txid"]
    ch_bad = copy.deepcopy(ch)
    for ov in ch_bad["txs"][cap_txid]["outputs"].values():
        if ov["script_pubkey_hex"].startswith("6a"):
            ov["script_pubkey_hex"] = sl.encode_opreturn(0x09, sl.content_addr(ob_bad["capacity_record"])).hex()
    res_b, err_b = fx["verifier"].verify_origin_and_status(ob_bad, sv.ChainView(ch_bad))
    print(f"  [C-S3-04 CONTROL - mismatched authority registration]: err={err_b}, res={res_b}")
    assert err_b == "ORIGIN_STATUS_INCOMPLETE" and res_b is None
    print("  => CONFIRMED CLASS II (MEDIUM): Verifier follows SPEC-04:45-48 (name, registration) matching, directly contradicting SPEC-04:54-55, 123 ('exact authority NamePin')!")


# ==============================================================================
# NB-S3-02: Pre-Closed Journal Closures (SUBJECT_ENDED & guardian_slot) Ignored in _ward_origin_precheck
# ==============================================================================
def test_nb_s3_02():
    print("\n=== NB-S3-02 (BRAND-NEW): _ward_origin_precheck(journal=None) Ignores Pre-Closed Journal Closures ===")
    # --- Defect 2A: Pre-closed SUBJECT_ENDED bypassed by in-flight 0x0c (RECOVERY_FORBIDDEN)! ---
    fx = c.build_ward_origin_fixture("nbs302a", tip_h=749500, majority_unix=c.BASE_T + 9000000, slot_count=1, rec_delay=144)
    ch = fx["ch"]
    # Open an in-flight 0x0c at h=749450 (deadline 749594 > tip=749500 -> RECOVERY_FORBIDDEN on fresh journal!)
    k_rec = c.kp("nbs302a-rec")
    b_rec, _, _, _ = t1.add_0x0c_recovery(
        fx, tag="nbs302a-rec", prev_id=fx["b1_id"], seq=2, target_name="id/nbs302a-rec",
        target_pol=k_rec["owner_pol"], rec_seal=fx["seals"]["rseal"], h_fu=749440, h_rec=749450, h_self=None,
    )
    c.validate_chain(ch)
    ob = copy.deepcopy(fx["bundle"])
    ob["recovery_bindings"] = [b_rec]
    stmt = t6.make_ward_identity_link_stmt(
        fx, tag="nbs302a-stmt", slot_signers=[(1, fx["g_pins"][1]["name"], fx["keys"]["g"][1]["gr"]["sk"])]
    )

    # Pre-seed journal with durable origin SUBJECT_ENDED closure (e.g., observed prior to 1-block reorg)!
    j = sv.FencedJournal(c.h32("nbs302a-j"), chain_scope=("main", c.GENESIS_MAIN))
    j.record_closure(
        {"subject_id": fx["oid"], "subject_kind": "origin"},
        "SUBJECT_ENDED",
        observed_at=ch["now"],
        observed_height=749500,
        spend_txid=c.h32("prior-end-tx"),
    )

    # HONEST CONTROL: Direct verify_origin_and_status(..., journal=j) short-circuits to SUBJECT_ENDED (SPEC-04:198)!
    _, err_ctrl = fx["verifier"].verify_origin_and_status(ob, sv.ChainView(ch), journal=j)
    print(f"  [Defect 2A HONEST CONTROL - verify_origin_and_status]: err={err_ctrl}")
    assert err_ctrl == "SUBJECT_ENDED"

    # DEFECT: verify_statement(..., journal=j) calls _ward_origin_precheck -> verify_origin_and_status(..., journal=None),
    # IGNORING the pre-closed SUBJECT_ENDED closure and returning RECOVERY_FORBIDDEN!
    res_def = fx["verifier"].verify_statement(stmt, sv.ChainView(ch), journal=j, origin_bundle=ob)
    print(f"  [Defect 2A DEFECT - verify_statement with pre-closed SUBJECT_ENDED]: {res_def.verdict}/{res_def.refusal_code}")
    assert res_def.verdict == "REFUSE" and res_def.refusal_code == "RECOVERY_FORBIDDEN"

    # --- Defect 2B: Pre-closed guardian_slot SEAL_SPENT ignored in Pass 1 -> returns Pass-2 CRED_ISSUER_CLOSED instead of Pass-1 GUARDIAN_INACTIVE! ---
    fx2 = c.build_ward_origin_fixture("nbs302b", tip_h=749500, majority_unix=c.BASE_T + 9000000, slot_count=1)
    ch2 = fx2["ch"]
    g1_lin = ch2["names"][fx2["g_pins"][1]["name"]]
    g1_gr_pol = fx2["keys"]["g"][1]["gr"]["role_pol"]
    prev_u = g1_lin["updates"][-1]
    brk_obj = {
        "compromised_policy": g1_gr_pol,
        "genesis": c.GENESIS_MAIN,
        "h_c": 749400,  # > h_init=749130 (so incoming assent stays valid), <= tip=749500 (compromised at tip!)
        "issuer": {"name": fx2["g_pins"][1]["name"], "registration": fx2["g_pins"][1]["registration"]},
        "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]},
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    c.append_name_update(
        ch2, g1_lin, fx2["g_pins"][1]["name"], c.h32("nbs302b-g1-0x0b"), fx2["keys"]["g"][1]["o"]["owner_pol"],
        {"link": {"grant": fx2["keys"]["g"][1]["gr"]["xonly"]}},
        height=749450, opreturn_hex=sl.encode_opreturn(0x0b, sl.signing_digest(brk_obj).hex(), h_c=749400).hex(),
    )
    c.validate_chain(ch2)
    stmt2 = t6.make_ward_identity_link_stmt(
        fx2, tag="nbs302b-stmt", slot_signers=[(1, fx2["g_pins"][1]["name"], fx2["keys"]["g"][1]["gr"]["sk"])]
    )
    j2 = sv.FencedJournal(c.h32("nbs302b-j"), chain_scope=("main", c.GENESIS_MAIN))
    # Pre-seed durable guardian_slot SEAL_SPENT closure (e.g., from evicted mempool halt on G1's slot seal)!
    j2.record_closure(
        {"origin_id": fx2["oid"], "outpoint": {"txid": fx2["seals"]["active_slot_txids"][1], "vout": 0}, "subject_kind": "guardian_slot"},
        "SEAL_SPENT",
        observed_at=ch2["now"],
        observed_height=749500,
        spend_txid=c.h32("evicted-halt"),
    )

    # HONEST CONTROL: Direct verify_origin_and_status(..., journal=j2) + verify_ward_approvals returns GUARDIAN_INACTIVE!
    st2_c, err2_c = fx2["verifier"].verify_origin_and_status(fx2["bundle"], sv.ChainView(ch2), journal=j2)
    ok_c, werr_c, _ = fx2["verifier"].verify_ward_approvals(stmt2, st2_c, sv.ChainView(ch2), journal=j2)
    print(f"  [Defect 2B HONEST CONTROL - direct verify_origin+ward_approvals]: ok={ok_c}, err={werr_c}")
    assert err2_c is None and not ok_c and werr_c == "GUARDIAN_INACTIVE"

    # DEFECT: verify_statement(..., journal=j2) ignores durable guardian_slot closure in Pass 1 -> returns Pass-2 CRED_ISSUER_CLOSED!
    res2_def = fx2["verifier"].verify_statement(stmt2, sv.ChainView(ch2), journal=j2, origin_bundle=fx2["bundle"])
    print(f"  [Defect 2B DEFECT - verify_statement with pre-closed guardian_slot + 0x0b]: {res2_def.verdict}/{res2_def.refusal_code}")
    assert res2_def.verdict == "REFUSE" and res2_def.refusal_code == "CRED_ISSUER_CLOSED"
    print("  => CONFIRMED CLASS I (HIGH): NB-S3-02 _ward_origin_precheck(journal=None) bypasses durable SUBJECT_ENDED (SPEC-04:198) AND Pass-1 guardian_slot SEAL_SPENT precedence (SPEC-04:106-107)!")


# ==============================================================================
# NB-S3-03: Confirmed Burn Spend (contested_burned) Resurrects Revoked Guardian on Reorg EVEN AT operator_min_depth = 6!
# ==============================================================================
def test_nb_s3_03():
    print("\n=== NB-S3-03 (BRAND-NEW): Confirmed Burn Spend (contested_burned) Reorg Resurrection EVEN AT min_depth=6 ===")
    # Even at mainnet operator_min_depth = 6!
    fx = c.build_ward_origin_fixture("nbs303", tip_h=749500, majority_unix=c.BASE_T + 9000000, slot_count=1, operator_min_depth=6)
    ch_reorged = copy.deepcopy(fx["ch"])
    c.validate_chain(ch_reorged)

    # Confirm a 1-block BURN spend (non-vacant output script!) of G1's active slot seal at tip = 749500 (depth = 1 < 6)!
    ch_burned = copy.deepcopy(fx["ch"])
    g1_tx = fx["seals"]["active_slot_txids"][1]
    g1_pol = fx["g_recs"][0]["payload"]["active_policy"]
    k_burn = c.kp("nbs303-burn-dest")
    t_burn = c.h32("nbs303-burn-tx")
    c.add_tx(
        ch_burned,
        t_burn,
        height=749500,
        inputs=[c.policy_input(g1_tx, 0, g1_pol)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(k_burn["owner_pol"]), "value_sat": 1000}},
    )
    ch_burned["txs"][g1_tx]["outputs"]["0"]["spent_by_txid"] = t_burn
    c.validate_chain(ch_burned)

    stmt_auth = t6.make_ward_identity_link_stmt(
        fx, tag="nbs303-auth", slot_signers=[(1, fx["g_pins"][1]["name"], fx["keys"]["g"][1]["gr"]["sk"])]
    )

    # HONEST CONTROL: Mempool burn spend -> state=="halted" WITH _pending_slot_closure -> persists SEAL_SPENT -> survives eviction!
    ch_mem_burn = copy.deepcopy(fx["ch"])
    c.add_tx(
        ch_mem_burn, t_burn, in_mempool=True,
        inputs=[c.policy_input(g1_tx, 0, g1_pol)],
        outputs={"0": {"script_pubkey_hex": c.spk_hex(k_burn["owner_pol"]), "value_sat": 1000}},
    )
    ch_mem_burn["txs"][g1_tx]["outputs"]["0"]["spent_by_txid"] = t_burn
    c.validate_chain(ch_mem_burn)
    j_ctrl = sv.FencedJournal(c.h32("nbs303-j-ctrl"), chain_scope=("main", c.GENESIS_MAIN))
    r_c1 = fx["verifier"].verify_statement(stmt_auth, sv.ChainView(ch_mem_burn), journal=j_ctrl, origin_bundle=fx["bundle"])
    r_c2 = fx["verifier"].verify_statement(stmt_auth, sv.ChainView(ch_reorged), journal=j_ctrl, origin_bundle=fx["bundle"])
    print(f"  [HONEST CONTROL - mempool burn at min_depth=6]: step1={r_c1.refusal_code}, closures={len(j_ctrl.closures)}, post-eviction={r_c2.verdict}/{r_c2.refusal_code}")
    assert r_c1.refusal_code == "GUARDIAN_INACTIVE" and len(j_ctrl.closures) == 1 and r_c2.verdict == "REFUSE" and r_c2.refusal_code == "GUARDIAN_INACTIVE"

    # EXPLOIT: Confirmed 1-block burn spend at tip=749500 (EVEN AT operator_min_depth=6!):
    # trace_slot sets state="contested_burned" WITHOUT _pending_slot_closure -> 0 closures written -> 1-block reorg RESURRECTS G1 to ADMIT!!
    j_exp = sv.FencedJournal(c.h32("nbs303-j-exp"), chain_scope=("main", c.GENESIS_MAIN))
    r_e1 = fx["verifier"].verify_statement(stmt_auth, sv.ChainView(ch_burned), journal=j_exp, origin_bundle=fx["bundle"])
    print(f"  [EXPLOIT Step 1 - confirmed 1-block burn at min_depth=6]: {r_e1.verdict}/{r_e1.refusal_code}, closures={len(j_exp.closures)}")
    assert r_e1.verdict == "REFUSE" and r_e1.refusal_code == "GUARDIAN_INACTIVE" and len(j_exp.closures) == 0
    r_e2 = fx["verifier"].verify_statement(stmt_auth, sv.ChainView(ch_reorged), journal=j_exp, origin_bundle=fx["bundle"])
    print(f"  [EXPLOIT Step 2 - post 1-block reorg at min_depth=6]: {r_e2.verdict}/{r_e2.refusal_code}")
    assert r_e2.verdict == "ADMIT"
    print("  => CONFIRMED CLASS I (BLOCKER): NB-S3-03 confirmed burn spend drops _pending_slot_closure EVEN AT operator_min_depth=6; 1-block reorg resurrects revoked guardian to ADMIT!")


if __name__ == "__main__":
    test_h_s3_11_and_nb_s3_01()
    test_h_s3_12()
    test_c_s3_04()
    test_nb_s3_02()
    test_nb_s3_03()
    print("\nALL s3_test_11_12_nb CHECKS COMPLETED SUCCESSFULLY!")
