#!/usr/bin/env python3
"""
PoC 05 (HIGH H-01, H-02, H-03):
  - H-01 (D18-B07): Guardian `halt_pending` writes zero FencedJournal closure -> mempool
    eviction / shallow reorg resurrects revoked guardian to `active` (+ `absent_from_utxo`
    & non-Profile-W gaps).
  - H-02 (Residual H-02/H-03/H-18): Historical `at_height` missing `rtx` & missing
    `blocks[bh]` ignoring `SUBJECT_ENDED`; `seen_binding_regs` fail-open cap; origin-
    certified organization authority failure; `0x15` on self-funded `updates[0]` &
    `unknown_unspent_spk` dropping `0x15` / failing open on `0x13`.
  - H-03 (D18-DEC-2): `_validate_0x13_onchain` `T_offer` spend gap permanently bricks
    autonomous origin on same-block `h_offer == h_13` under `name_recovery.mode = "none"`.

Target: SealLink v1.0.0-draft.18 @ 4522c4baa63ca309034258e32f49db1fb4e2ef15
Exit 0 iff all exploits + negative controls reproduce cleanly.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, object]:
    sk_b = sl.sha256(seed.encode("utf-8"))
    sk = int.from_bytes(sk_b, "big") % (sl._N - 1) + 1
    pt = sl._point_mul(sl._G, sk)
    pub_c = bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")
    return {"sk": sk_b, "comp": pub_c.hex(), "xonly": pub_c[1:].hex()}


def attack_h01_guardian_halt_pending_resurrection() -> None:
    """
    seallink_verifier.py:6456-6503:
    At depth 0 (mempool) or 1..operator_min_depth-1, lawful active->vacant spend enters
    `halt_pending` with ZERO journal closure written! After mempool eviction / shallow reorg,
    the revoked guardian reverts to `active`, violating SPEC-04 §3.4 & SPEC-02 §6.1.
    Also: non-Profile-W spend to `exp_vac_spk` at depth < operator_min_depth enters `halt_pending`
    (0 closures) instead of `contested_burned`.
    """
    fx = rm._build_base_origin_fixture()
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"], operator_min_depth=6)
    j = sv.FencedJournal(journal_id=_h32("h01-j"), chain_scope=("main", GENESIS_MAIN))

    # Baseline control: slot 1 is active before halt
    ch_base = copy.deepcopy(fx["chain"])
    rm.normalize_chain_fixture(ch_base)
    st_base, err_base = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_base), journal=j)
    assert err_base is None and st_base["slots"][1]["state"] == "active"

    # Find slot 1's active outpoint and expected vacant scriptPubKey
    op_act = st_base["slots"][1]["active_outpoint"]
    gp = fx["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gp["disposer_pk"], gp["arbiter_pk"])}
    vac_spk = rm._spk_hex(vac_pol)

    # Step 1: Disposer broadcasts lawful mempool halt tx (depth 0)
    t_halt = _h32("h01-mempool-halt")
    ch_mp = copy.deepcopy(ch_base)
    ch_mp["txs"][op_act["txid"]]["outputs"][str(op_act["vout"])]["spent_by_txid"] = t_halt
    ch_mp["txs"][t_halt] = {
        "confirmed_height": None,
        "inputs": [rm.make_policy_input(op_act["txid"], op_act["vout"], vac_pol)],
        "outputs": {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
    }
    st_mp, err_mp = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_mp), journal=j)
    assert err_mp is None and st_mp["slots"][1]["state"] == "halt_pending"
    closures_after_mp = len(j.closures)

    # Step 2: Mempool eviction (or shallow reorg) clears spent_by_txid -> SAME journal j resurrects slot 1 to `active`!
    st_evict, err_evict = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_base), journal=j)

    # Step 3: Non-Profile-W spend (non-empty script_sig_hex) to vac_spk at depth 0 enters halt_pending instead of contested_burned!
    ch_badw = copy.deepcopy(ch_mp)
    ch_badw["txs"][t_halt]["inputs"][0]["script_sig_hex"] = "deadbeef"
    j_bw = sv.FencedJournal(journal_id=_h32("h01-jbw"), chain_scope=("main", GENESIS_MAIN))
    st_bw, err_bw = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_badw), journal=j_bw)

    print("[H-01 - D18-B07 Guardian halt_pending Zero-Closure Resurrection & Non-Profile-W Gap]")
    print(f"  Step 1 (mempool halt observed):       slot1={st_mp['slots'][1]['state']}, journal_closures={closures_after_mp}")
    print(f"  Step 2 EXPLOIT (after eviction):      slot1={st_evict['slots'][1]['state']} (RESURRECTED!)")
    print(f"  Step 3 EXPLOIT (non-Profile-W halt):  slot1={st_bw['slots'][1]['state']} (expected contested_burned), closures={len(j_bw.closures)}")

    assert closures_after_mp == 0
    assert err_evict is None and st_evict["slots"][1]["state"] == "active"
    assert err_bw is None and st_bw["slots"][1]["state"] == "halt_pending" and len(j_bw.closures) == 0


def attack_h02_hist_failopen_cap_org_and_0x15_unknown_spk() -> None:
    """
    Reproduces all 4 sub-vectors of H-02:
      2A: Historical `at_height` missing `rtx` (`5161`) AND missing `blocks[bh]` ignoring `SUBJECT_ENDED` (`4914`).
      2B: `seen_binding_regs` fail-open cap (`5516`) admits superseded B_2 instead of ORIGIN_STATUS_INCOMPLETE.
      2C: Origin-certified organization authority (`link.origin`) permanently fails ORIGIN_UNVERIFIED (`3065/4730`).
      2D: Critical forward-only `0x15` on self-funded `updates[0]` (`5459`) AND `unknown_unspent_spk` dropping `0x15` (`5480`) / failing open on `0x13` (`5532`).
    """
    fx = rm._build_base_origin_fixture()
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"])

    # --- 2A-1: Historical at_height missing rtx ---
    ch_3a = copy.deepcopy(fx["chain"])
    rec_seal_txid = fx["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]["txid"]
    ch_3a["txs"][rec_seal_txid]["outputs"]["0"]["spent_by_txid"] = _h32("h02-missing-rtx")
    rm.normalize_chain_fixture(ch_3a)
    st_live, err_live = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_3a))
    st_hist, err_hist = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_3a), at_height=750050)
    assert st_live is None and err_live == "ORIGIN_STATUS_INCOMPLETE"
    assert err_hist is None and st_hist["effective_binding"]["name"] == "id/child-leo"

    # --- 2A-2: Historical at_height missing blocks[bh] on status_seal end spend ignores SUBJECT_ENDED ---
    ch_end = copy.deepcopy(fx["chain"])
    status_seal = fx["origin_bundle"]["origin"]["payload"]["status_seal"]
    end_tx = _h32("h02-end-tx")
    end_bh = _h32("h02-unlisted-block-hash")
    ch_end["txs"][status_seal["txid"]]["outputs"][str(status_seal["vout"])]["spent_by_txid"] = end_tx
    ch_end["txs"][end_tx] = {
        "confirmed_height": 749050,
        "block_hash": end_bh,
        "inputs": [rm.make_policy_input(status_seal["txid"], status_seal["vout"], status_seal["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x0A, _h32("end-dummy")).hex(),
        "outputs": {},
    }
    rm.normalize_chain_fixture(ch_end, preserve_orphan_txids={end_tx})
    ch_end["blocks"].pop(end_bh, None)
    # Control: live fails closed (ORIGIN_STATUS_INCOMPLETE or SUBJECT_ENDED), historical ignores it!
    st_end_hist, err_end_hist = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_end), at_height=749100)
    assert err_end_hist is None and st_end_hist["capacity"] == "ward"

    # --- 2B: seen_binding_regs cap fails open (admits superseded B_2) ---
    fx_cap = bd11._build_autonomous_origin_rebind_fixture("h02-cap", recovery_mode="none", h_act=749744, tip_h=750200)
    ch_cap = copy.deepcopy(fx_cap["chain"])
    b2 = fx_cap["_b2"]
    b3_kp = _kp("h02-cap-b3")
    b3_pol = {"kind": "key", "pk": b3_kp["comp"]}
    b3_spk = bytes.fromhex(rm._spk_hex(b3_pol))
    b3_reg = {"txid": _h32("h02-cap-b3-reg"), "vout": 0}
    t_off3, t_reb2, t_act3 = _h32("h02-off3"), _h32("h02-reb2"), _h32("h02-act3")
    ch_cap["names"]["id/alice-v3"] = {
        "registration": b3_reg,
        "updates": [
            {"confirmed_height": 749750, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
             "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", b3_spk, name=b"id/alice-v3", rand=b"\x44" * 20, value=b"{}").hex(),
             "owner_policy": b3_pol, "txid": b3_reg["txid"], "vout": 0},
            {"confirmed_height": 749760, "op": "NAME_UPDATE",
             "output_script_hex": sl.encode_name_output("NAME_UPDATE", b3_spk, name=b"id/alice-v3", value=b"{}").hex(),
             "owner_policy": b3_pol, "prev_input": {"sighash_bytes": [1], "txid": b3_reg["txid"], "vout": 0, "witness_policy": b3_pol},
             "txid": t_off3, "vout": 0},
            {"confirmed_height": 749950, "op": "NAME_UPDATE",
             "output_script_hex": sl.encode_name_output("NAME_UPDATE", b3_spk, name=b"id/alice-v3", value=sl.jcs_encode({"link": {"origin": fx_cap["_oid"]}})).hex(),
             "owner_policy": b3_pol, "prev_input": {"sighash_bytes": [1], "txid": t_off3, "vout": 0, "witness_policy": b3_pol},
             "txid": t_act3, "vout": 0},
        ],
    }
    ch_cap["txs"][t_off3] = {"confirmed_height": 749760, "outputs": {"1": {"script_pubkey_hex": b3_spk.hex(), "value_sat": 1000}}}
    b3 = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": t_off3, "vout": 1}, "delay_blocks": 144,
        "genesis": GENESIS_MAIN, "name": "id/alice-v3", "network": "main", "origin_id": fx_cap["_oid"],
        "owner_policy": b3_pol, "registration": b3_reg, "seq": 3, "supersedes_binding_id": sl.object_id(b2),
        "type": "seallink-name-binding/1",
    }
    f13_2 = sl.encode_opreturn(0x13, sl.object_id(b3), b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    b2_prev = ch_cap["names"]["id/alice-v2"]["updates"][-1]
    b2_pol = b2["owner_policy"]
    b2_spk = bytes.fromhex(rm._spk_hex(b2_pol))
    ch_cap["names"]["id/alice-v2"]["updates"].append({
        "confirmed_height": 749800, "op": "NAME_UPDATE", "version": 0x7100, "opreturn_hex": f13_2,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", b2_spk, name=b"id/alice-v2", value=b"{}").hex(),
        "owner_policy": b2_pol, "prev_input": {"sighash_bytes": [1], "txid": b2_prev["txid"], "vout": b2_prev["vout"], "witness_policy": b2_pol},
        "txid": t_reb2, "vout": 0,
    })
    ch_cap["txs"][t_reb2] = {
        "confirmed_height": 749800, "version": 0x7100, "opreturn_hex": f13_2,
        "inputs": [rm.make_policy_input(b2_prev["txid"], 0, b2_pol), rm.make_policy_input(t_off3, 1, b3_pol)], "outputs": {},
    }
    rm.normalize_chain_fixture(ch_cap)
    ob_cap = copy.deepcopy(fx_cap["origin_bundle"])
    ob_cap["recovery_bindings"] = [b2, b3]
    st_c64, err_c64 = sv.Tier1Verifier(trusted_origin_issuer_pins=fx_cap["trusted_origin_issuer_pins"], max_automaton_steps=64).verify_origin_and_status(ob_cap, sv.ChainView(ch_cap))
    st_c2, err_c2 = sv.Tier1Verifier(trusted_origin_issuer_pins=fx_cap["trusted_origin_issuer_pins"], max_automaton_steps=2).verify_origin_and_status(ob_cap, sv.ChainView(ch_cap))
    assert err_c64 is None and st_c64["effective_binding"]["name"] == "id/alice-v3"
    assert err_c2 is None and st_c2["effective_binding"]["name"] == "id/alice-v2"

    # --- 2C: Origin-certified organization authority fails ORIGIN_UNVERIFIED ---
    ch_org = copy.deepcopy(fx_cap["chain"])
    reg_u = ch_org["names"]["id/reg-d11"]["updates"][-1]
    org_oid = _h32("h02-org-oid")
    reg_pol = fx_cap["trusted_origin_issuer_pins"][0]["owner_policy"]
    reg_cred = fx_cap["origin_bundle"]["origin"]["payload"]["issuer"]["role_policy"]["pks"][0]
    reg_u["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(rm._spk_hex(reg_pol)), name=b"id/reg-d11",
        value=sl.jcs_encode({"link": {"cred": reg_cred, "origin": org_oid}}),
    ).hex()
    rm.normalize_chain_fixture(ch_org)
    st_org, err_org = sv.Tier1Verifier(trusted_origin_issuer_pins=fx_cap["trusted_origin_issuer_pins"]).verify_origin_and_status(
        fx_cap["origin_bundle"], sv.ChainView(ch_org), origin_bundles_by_oid={org_oid: fx_cap["origin_bundle"]}
    )
    assert st_org is None and err_org == "ORIGIN_UNVERIFIED"

    # --- 2D-1: Critical forward-only 0x15 on self-funded updates[0] (idx==0) skipped ---
    fx_15 = bd11._build_autonomous_origin_rebind_fixture("h02-0x15", recovery_mode="none", h_act=749744, tip_h=749800)
    ch_15 = copy.deepcopy(fx_15["chain"])
    # Remove the 0x13 update so B_1 stays active; put 0x15 on B_1 updates[0] (firstupdate_self_funded=True)
    ch_15["names"]["id/alice-v1"]["updates"] = ch_15["names"]["id/alice-v1"]["updates"][:-1]
    f15 = (bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x15, 34, 0x01]) + bytes.fromhex(_h32("future-crit-frame")) + b"\x00").hex()
    u0 = ch_15["names"]["id/alice-v1"]["updates"][0]
    u0["firstupdate_self_funded"] = True
    u0["opreturn_hex"] = f15
    rm.normalize_chain_fixture(ch_15)
    v_15 = sv.Tier1Verifier(trusted_origin_issuer_pins=fx_15["trusted_origin_issuer_pins"])
    # Negative control: 0x15 on updates[1] IS caught as ORIGIN_STATUS_INCOMPLETE!
    ch_15_ctrl = copy.deepcopy(ch_15)
    ch_15_ctrl["names"]["id/alice-v1"]["updates"][0].pop("opreturn_hex", None)
    ch_15_ctrl["names"]["id/alice-v1"]["updates"][1]["opreturn_hex"] = f15
    st_15_ctrl, err_15_ctrl = v_15.verify_origin_and_status(fx_15["origin_bundle"], sv.ChainView(ch_15_ctrl))
    st_15_u0, err_15_u0 = v_15.verify_origin_and_status(fx_15["origin_bundle"], sv.ChainView(ch_15))
    assert st_15_ctrl is None and err_15_ctrl == "ORIGIN_STATUS_INCOMPLETE"
    assert err_15_u0 is None and st_15_u0["effective_binding"]["name"] == "id/alice-v1"

    # --- 2D-2: unknown_unspent_spk on unspent tip drops 0x15 ---
    ch_unk = copy.deepcopy(ch_15_ctrl)
    prev_u1 = ch_unk["names"]["id/alice-v1"]["updates"][-1]
    prev_u1.pop("opreturn_hex", None)
    unk_spk_hex = rm._spk_hex(prev_u1["owner_policy"])
    unk_pol = {"kind": "unknown_unspent_spk", "script_pubkey_hex": unk_spk_hex}
    u_tip_unk = {
        "confirmed_height": 749700,
        "op": "NAME_UPDATE",
        "opreturn_hex": f15,
        "output_script_hex": prev_u1["output_script_hex"],
        "owner_policy": unk_pol,
        "prev_input": {"sighash_bytes": [1], "txid": prev_u1["txid"], "vout": 0, "witness_policy": prev_u1["owner_policy"]},
        "txid": _h32("h02-unk-0x15-tip"),
        "vout": 0,
    }
    ch_unk["names"]["id/alice-v1"]["updates"].append(u_tip_unk)
    rm.normalize_chain_fixture(ch_unk)
    st_unk, err_unk = v_15.verify_origin_and_status(fx_15["origin_bundle"], sv.ChainView(ch_unk))
    assert err_unk is None and st_unk["effective_binding"]["name"] == "id/alice-v1"

    print("[H-02 - Historical Fail-Open, 257 Cap, Org Authority, & 0x15/unknown_unspent_spk Bypasses]")
    print(f"  2A-1 Missing rtx:           live={err_live}, at_height=750050 -> active={st_hist['effective_binding']['name']} (err={err_hist})")
    print(f"  2A-2 Missing blocks[end]:   at_height=749100 -> capacity={st_end_hist['capacity']} (err={err_end_hist})")
    print(f"  2B   seen_binding_regs cap: steps=64 -> {st_c64['effective_binding']['name']}, steps=2 -> {st_c2['effective_binding']['name']} (superseded!)")
    print(f"  2C   Org authority pin:     st={st_org}, err={err_org}")
    print(f"  2D-1 0x15 on updates[0]:    ctrl(updates[1])={err_15_ctrl}, updates[0] -> active={st_15_u0['effective_binding']['name']} (err={err_15_u0})")
    print(f"  2D-2 0x15 w/ unknown_spk:   active={st_unk['effective_binding']['name']} (err={err_unk}, 0x15 DROPPED!)")


def attack_h03_t_offer_same_block_permanent_brick() -> None:
    """
    seallink_verifier.py:5526-5579 vs 4444-4471:
    `_validate_0x13_onchain` checks ONLY that some input of tx13 has `pspk == b2_spk`,
    without checking `h_offer < h_13` or that the spent UTXO came from a `T_offer` `NAME_UPDATE`.
    When `T_offer` and `tx13` confirm in the SAME block (`h_offer == h_13`), `_validate_0x13_onchain`
    accepts `tx13`, Phase 2 unconditionally kills B_1 at maturity, and `_validate_b2_invariant`
    rejects `h_offer == h_13` -> setting `active_binding_invalid = True` and PERMANENTLY BRICKING
    the autonomous origin under `name_recovery.mode = "none"`!
    """
    fx = bd11._build_autonomous_origin_rebind_fixture("h03-brick", recovery_mode="none", h_act=749744, tip_h=749800)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"])

    # Negative control: h_offer < h_13 succeeds cleanly (id/alice-v2)
    ch_ctrl = copy.deepcopy(fx["chain"])
    rm.normalize_chain_fixture(ch_ctrl)
    st_ctrl, err_ctrl = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_ctrl))
    assert err_ctrl is None and st_ctrl["effective_binding"]["name"] == "id/alice-v2"

    # EXPLOIT / REGRESSION: Move T_offer onto the EXACT same block height as tx13 (`h_offer == h_13`)!
    ch_sb = copy.deepcopy(fx["chain"])
    u13 = ch_sb["names"]["id/alice-v1"]["updates"][-1]
    h_13 = u13["confirmed_height"]
    offer_txid = fx["_b2"]["consent_outpoint"]["txid"]
    for u_b2 in ch_sb["names"]["id/alice-v2"]["updates"]:
        if u_b2["txid"] == offer_txid:
            u_b2["confirmed_height"] = h_13
    ch_sb["txs"][offer_txid]["confirmed_height"] = h_13
    rm.normalize_chain_fixture(ch_sb)

    st_sb, err_sb = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch_sb))
    print("[H-03 - D18-DEC-2 T_offer Same-Block Gap Permanently Bricks Autonomous Origin]")
    print(f"  Control (h_offer < h_13):          active={st_ctrl['effective_binding']['name']}, err={err_ctrl}")
    print(f"  REGRESSION (h_offer == h_13={h_13}): st={st_sb}, err={err_sb} (B_1 KILLED, PERMANENTLY BRICKED!)")

    assert st_sb is None and err_sb == "ORIGIN_BINDING_INVALID"


if __name__ == "__main__":
    attack_h01_guardian_halt_pending_resurrection()
    attack_h02_hist_failopen_cap_org_and_0x15_unknown_spk()
    attack_h03_t_offer_same_block_permanent_brick()
    print("POC_05_REPRODUCED_OK")
