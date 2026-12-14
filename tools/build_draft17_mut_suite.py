"""Draft.17 exhaustive verifier mutation-kill conformance sections (Clusters D, E, F).

Modular companion to tools/build_draft17_suite.py keeping every section concise,
self-contained, and deterministic. Covers:
  - Section 10 (Cluster D): 0x0e CSV / guardian incoming assent, B2 & voluntary rebind
    automaton boundaries, trace_slot operator_min_depth, contract assents/verdicts/
    termination/statement/attestation anchors.
  - Section 11 (Cluster E): 0x14 RBF/reorg vout1 liveness, predecessor handover auth,
    Mode-3 state-seq & genesis-height checks, artifact ticket _pick_ob_for_actor,
    and Tier-2 SPV NameHistoryPage checks.
  - Section 12 (Cluster F): Target authority, FIDO2 named/key recipient rp_id,
    _match_capability_where, _evaluate_contract_seal, _verify_contract_and_framework,
    _verify_issuance_anchor_live, sessions, migration, and federation disclosure.
"""
from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft10_suite as bd10
import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft14_suite as bd14
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = sv.NAMECOIN_MAINNET_GENESIS if hasattr(sv, "NAMECOIN_MAINNET_GENESIS") else "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
GENESIS_REG = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def _h32(label: str) -> str:
    return sl.sha256(f"d17m:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d17m:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _issuance_digest(grant_env: dict[str, Any], *, genesis: str = GENESIS_MAIN) -> str:
    return sl.signing_digest({
        "genesis": genesis,
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": sl.object_id(grant_env["payload"]),
        "type": "seallink-issuance/1",
    }).hex()


def _add_section10_cluster_d(add: Callable[..., None]) -> None:
    """Section 10 (Cluster D): Guardianship/0x0e/B2/automaton/contracts/verdicts/termination/statement/anchors."""
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # 10.1 _is_0x0e_guardian_csv_branch + _is_der_sighash_all + _verify_guardian_incoming_assent + trace_slot min_depth
    def _mk_0x0e_fx(tag: str, *, act_confirm_delta: int = 0) -> dict[str, Any]:
        of = rm._base_origin_fixture()
        gp = of["origin_bundle"]["origin"]["payload"]["guardian_policy"]
        dly = gp["appointment_delay_blocks"]
        vac = gp["roster_seal"]["script_policy"]
        gk = _kp(f"0e-g-{tag}")
        pend = {"delay_blocks": dly, "keys": {"challenger": gp["challenger_pk"], "disposer": gp["disposer_pk"], "guardian": gk["comp"]}, "kind": "branch", "template": "guardian_slot_pending"}
        act = {"keys": sl.canonical_branch_pair(gp["disposer_pk"], gk["comp"]), "kind": "branch", "template": "either_of_2"}
        rost_p = {
            "arbiter_pk": gp["arbiter_pk"], "challenger_pk": gp["challenger_pk"], "disposer_pk": gp["disposer_pk"],
            "effective_delay_blocks": dly, "genesis": GENESIS_MAIN, "issuer": of["origin_bundle"]["origin"]["payload"]["issuer"],
            "network": "main", "next_roster_policy": vac, "next_roster_vout": 0, "origin_id": of["_origin_id"],
            "prev_revision": 1, "prev_roster_outpoint": {"txid": gp["roster_seal"]["txid"], "vout": 0},
            "quorums": {k: {"den": 1, "min": 1, "num": 1} for k in gp["quorums"]}, "revision": 2, "revision_size": 1,
            "slots": [{"action": "new_vacant", "new_vacant_policy": vac, "new_vacant_vout": 1, "slot": 1}], "type": "seallink-guardian-roster/1",
        }
        rost = sl.sign_envelope(rost_p, [of["_keys"]["reg_cred"]["sk"]])
        rtx, dtx, etx = _h32(f"0e-r-{tag}"), _h32(f"0e-d-{tag}"), _h32(f"0e-e-{tag}")
        g2_p = {
            "activation_mode": "appointed", "active_policy": act, "effective_delay_blocks": dly,
            "genesis": GENESIS_MAIN, "guardian": of["origin_bundle"]["guardian_records"][0]["payload"]["guardian"],
            "issuer": of["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main", "origin_id": of["_origin_id"],
            "pending_policy": pend, "pending_vout": 0, "prev_outpoint": {"txid": rtx, "vout": 1}, "revision": 2, "slot": 1,
            "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
        }
        g2 = sl.sign_envelope(g2_p, [of["_keys"]["reg_cred"]["sk"]])
        g2_ass_p = {
            "expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main",
            "nonce": _h32(f"0e-ga-{tag}"), "party_id": f"g-{tag}", "party_name": "id/parent-a",
            "party_role": "guardian", "target_id": sl.object_id(g2_p), "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        }
        g2_ass = sl.sign_envelope(g2_ass_p, [of["_keys"]["g1_gr"]["sk"]])
        tip = of["chain"]["tip_height"]
        dtx_bt = 1795219995 - dly - act_confirm_delta
        etx_bt = 1795219995 - act_confirm_delta
        of["chain"]["txs"][gp["roster_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx
        of["chain"]["txs"][rtx] = {"confirmed_height": tip - 2 * dly - 20, "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rost)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac)}, "1": {"script_pubkey_hex": _spk_hex(vac), "spent_by_txid": dtx}}}
        of["chain"]["txs"][dtx] = {"block_time": dtx_bt, "confirmed_height": tip - dly - act_confirm_delta, "opreturn_hex": sl.encode_opreturn(0x0D, sl.content_addr(g2)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(pend), "spent_by_txid": etx}}}
        good_inp = sv.make_guardian_csv_input(dtx, 0, pend, sequence=dly)
        of["chain"]["txs"][etx] = {"block_time": etx_bt, "confirmed_height": tip - act_confirm_delta, "inputs": [good_inp], "opreturn_hex": sl.encode_opreturn(0x0E, sl.object_id(g2_p)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(act)}}}
        of["origin_bundle"]["roster_records"] = [rost]
        of["origin_bundle"]["guardian_records"].append(g2)
        of["origin_bundle"]["guardian_assents"].append(g2_ass)
        wa = sl.sign_guardian_envelope(
            {"expires_at": 1795400000, "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of["_origin_id"], "revision": 2, "ward_name": "id/child-leo"},
             "issued_at": 1795220000, "network": "main", "nonce": _h32(f"0e-wa-{tag}"), "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
             "target_id": sl.object_id(of["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
            [{"guardian_name": "id/parent-a", "revision": 2, "signers": [of["_keys"]["g1_gr"]["sk"]], "slot": 1}],
        )
        return {"of": of, "dtx": dtx, "etx": etx, "pend": pend, "act": act, "vac": vac, "dly": dly, "g2_p": g2_p, "g2_ass_p": g2_ass_p, "wa": wa}

    # 10.1a _is_0x0e_guardian_csv_branch + _is_der_sighash_all (schema-valid witness/input failures -> GUARDIAN_INACTIVE)
    # (Malformed nonlist-inputs/bad-sequence-str/odd-der/nonhex ABI negatives moved to negative_chainview_schema_fixtures per D20-FIX-19)
    for lbl_0e, mut_0e in [
        ("nonempty-scriptsig", lambda f: f["of"]["chain"]["txs"][f["etx"]]["inputs"][0].__setitem__("script_sig_hex", "51")),
        ("missing-sequence", lambda f: f["of"]["chain"]["txs"][f["etx"]]["inputs"][0].pop("sequence")),
        ("short-wit-len3", lambda f: f["of"]["chain"]["txs"][f["etx"]]["inputs"][0]["witness"].pop(1)),
        ("wrong-prevout", lambda f: (f["of"]["chain"]["txs"][f["etx"]]["inputs"][0].__setitem__("prev_txid", _h32("wrong-0e-prev")), f["of"]["chain"]["txs"][f["dtx"]]["outputs"]["0"].pop("spent_by_txid", None))),
    ]:
        f0e = _mk_0x0e_fx(lbl_0e)
        mut_0e(f0e)
        add(
            f"d17-mut-0x0e-csv-{lbl_0e}-refuse",
            ["SL-ORIG-007", "SL-LDGR-004"],
            "assent",
            {"_preserve_bad_witness_txids": [f0e["etx"]], "assent": f0e["wa"], "chain": f0e["of"]["chain"], "contract": f0e["of"]["contract"], "origin_bundle": f0e["of"]["origin_bundle"], "trusted_origin_issuer_pins": f0e["of"]["trusted_origin_issuer_pins"]},
            "REFUSE",
            "GUARDIAN_INACTIVE",
            f"draft.17 (_is_0x0e_guardian_csv_branch/_is_der_sighash_all): {lbl_0e} MUST refuse GUARDIAN_INACTIVE.",
        )

    # 10.1b _verify_guardian_incoming_assent (all 10 refusal/boundary paths!)
    # Missing assent
    f_ga = _mk_0x0e_fx("ga-miss")
    f_ga["of"]["origin_bundle"]["guardian_assents"].pop()
    add("d17-mut-ga-missing-refuse", ["SL-ORIG-007"], "assent", {"assent": f_ga["wa"], "chain": f_ga["of"]["chain"], "contract": f_ga["of"]["contract"], "origin_bundle": f_ga["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (_verify_guardian_incoming_assent): Missing incoming guardian assent refuses GUARDIAN_INACTIVE.")
    # Bad wire object (not signed envelope)
    f_ga = _mk_0x0e_fx("ga-badwire")
    f_ga["of"]["origin_bundle"]["guardian_assents"][-1] = {"payload": {"target_id": sl.object_id(f_ga["g2_p"])}}
    add("d17-mut-ga-bad-wire-refuse", ["SL-ORIG-007"], "assent", {"assent": f_ga["wa"], "chain": f_ga["of"]["chain"], "contract": f_ga["of"]["contract"], "origin_bundle": f_ga["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (_verify_guardian_incoming_assent): Malformed incoming guardian assent refuses GUARDIAN_INACTIVE.")
    # Wrong party_name
    f_ga = _mk_0x0e_fx("ga-badrole")
    f_ga["of"]["origin_bundle"]["guardian_assents"][-1] = sl.sign_envelope({**f_ga["g2_ass_p"], "party_name": "id/wrong-guardian"}, [f_ga["of"]["_keys"]["g1_gr"]["sk"]])
    add("d17-mut-ga-wrong-party-role-refuse", ["SL-ORIG-007"], "assent", {"assent": f_ga["wa"], "chain": f_ga["of"]["chain"], "contract": f_ga["of"]["contract"], "origin_bundle": f_ga["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (_verify_guardian_incoming_assent): Wrong party_name refuses GUARDIAN_INACTIVE.")
    # Expired at 0x0d/0x0e block_time (ref_time == expires_at)
    f_ga = _mk_0x0e_fx("ga-exp")
    f_ga["of"]["origin_bundle"]["guardian_assents"][-1] = sl.sign_envelope({**f_ga["g2_ass_p"], "expires_at": f_ga["of"]["chain"]["txs"][f_ga["dtx"]]["block_time"]}, [f_ga["of"]["_keys"]["g1_gr"]["sk"]])
    add("d17-mut-ga-expired-at-act-refuse", ["SL-ORIG-007"], "assent", {"assent": f_ga["wa"], "chain": f_ga["of"]["chain"], "contract": f_ga["of"]["contract"], "origin_bundle": f_ga["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (_verify_guardian_incoming_assent): Assent expired at appointment/activation block_time refuses GUARDIAN_INACTIVE.")
    # Boundary L4081: expires_at == issued_at with ref_time=None (missing block_time on dtx & etx) -> refuses GUARDIAN_INACTIVE (kills <= vs <!)
    f_ga_eq = _mk_0x0e_fx("ga-eq-iat")
    f_ga_eq["of"]["chain"]["txs"][f_ga_eq["dtx"]].pop("block_time", None)
    f_ga_eq["of"]["chain"]["txs"][f_ga_eq["etx"]].pop("block_time", None)
    f_ga_eq["of"]["origin_bundle"]["guardian_assents"][-1] = sl.sign_envelope({**f_ga_eq["g2_ass_p"], "expires_at": f_ga_eq["g2_ass_p"]["issued_at"]}, [f_ga_eq["of"]["_keys"]["g1_gr"]["sk"]])
    add("d17-mut-ga-expires-eq-issued-refuse", ["SL-ORIG-007"], "assent", {"_preserve_missing_block_time_txids": [f_ga_eq["dtx"], f_ga_eq["etx"]], "assent": f_ga_eq["wa"], "chain": f_ga_eq["of"]["chain"], "contract": f_ga_eq["of"]["contract"], "origin_bundle": f_ga_eq["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga_eq["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (_verify_guardian_incoming_assent L4081): Incoming guardian assent with expires_at == issued_at refuses GUARDIAN_INACTIVE.")
    # Boundary L4082: (expires_at - issued_at) == 259200 (ADMIT) vs 259201 (REFUSE GUARDIAN_INACTIVE) -> kills > vs >=!
    for lbl_span, span_s, ev_sp, ec_sp in [("259200-admit", 259200, "ADMIT", None), ("259201-refuse", 259201, "REFUSE", "GUARDIAN_INACTIVE")]:
        f_ga_sp = _mk_0x0e_fx(f"ga-span-{lbl_span}")
        f_ga_sp["of"]["origin_bundle"]["guardian_assents"][-1] = sl.sign_envelope({**f_ga_sp["g2_ass_p"], "expires_at": f_ga_sp["g2_ass_p"]["issued_at"] + span_s}, [f_ga_sp["of"]["_keys"]["g1_gr"]["sk"]])
        add(f"d17-mut-ga-ttl-{lbl_span}", ["SL-ORIG-007"], "assent", {"assent": f_ga_sp["wa"], "chain": f_ga_sp["of"]["chain"], "contract": f_ga_sp["of"]["contract"], "origin_bundle": f_ga_sp["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga_sp["of"]["trusted_origin_issuer_pins"]}, ev_sp, ec_sp, f"draft.17 (_verify_guardian_incoming_assent L4082): Incoming guardian assent TTL={span_s}s yields {ev_sp}/{ec_sp}.")
    # Direct origin_status expect_slot_states isolation for _verify_guardian_incoming_assent L4096 (noname), L4110 (rberr), L4113 (norole):
    # Unmutated: incoming guardian fails check -> slot 1 becomes contested_burned -> expect_slot_states={"1": "contested_burned"} ADMITS!
    # Mutated (L4096/L4110/L4113 skipped): crashes AttributeError OR activates slot 1 (state="active" != "contested_burned") -> KILLED!
    pa_reg = f_ga["of"]["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]["registration"]
    pa_pol = f_ga["of"]["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]["owner_policy"]
    f_ga = _mk_0x0e_fx("ga-noname")
    del f_ga["of"]["chain"]["names"]["id/parent-a"]
    add("d17-mut-ga-guardian-name-missing-refuse", ["SL-ORIG-007"], "origin_status", {"chain": f_ga["of"]["chain"], "expect_slot_states": {"1": "zero_authority"}, "origin_bundle": f_ga["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga["of"]["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, "D20-FIX-04 (_verify_guardian_incoming_assent): Unresolvable incoming guardian name fails 0x0d so slot 1 enters zero_authority (without permanently burning the slot).")
    f_ga = _mk_0x0e_fx("ga-rberr")
    f_ga["of"]["chain"]["names"]["id/parent-a"] = sv.make_name_history("id/parent-a", pa_reg, pa_pol, {"link": {"grant": f_ga["of"]["_keys"]["g1_gr"]["xonly"], "origin": _h32("unprov-g-orig")}}, first_height=748000, update_height=749000)
    add("d17-mut-ga-guardian-rebound-unverified-refuse", ["SL-ORIG-007"], "origin_status", {"chain": f_ga["of"]["chain"], "expect_slot_states": {"1": "zero_authority"}, "origin_bundle": f_ga["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga["of"]["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, "D20-FIX-04 (_verify_guardian_incoming_assent): Incoming guardian with unverified origin fails 0x0d so slot 1 enters zero_authority.")
    f_ga = _mk_0x0e_fx("ga-norole")
    f_ga["of"]["chain"]["names"]["id/parent-a"] = sv.make_name_history("id/parent-a", pa_reg, pa_pol, {"link": {"notary": _kp("g-not")["xonly"]}}, first_height=748000, update_height=749000)
    add("d17-mut-ga-guardian-no-grant-role-refuse", ["SL-ORIG-007"], "origin_status", {"chain": f_ga["of"]["chain"], "expect_slot_states": {"1": "zero_authority"}, "origin_bundle": f_ga["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga["of"]["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, "D20-FIX-04 (_verify_guardian_incoming_assent): Incoming guardian missing link.grant fails 0x0d so slot 1 enters zero_authority.")
    # Journal role closure on guardian grant at exact h_c == eval_h_g (refuses) vs h_c == eval_h_g + 1 (admits -> kills >= vs >!)
    f_ga_cl = _mk_0x0e_fx("ga-jcl")
    pa_gpol = {"m": 1, "pks": [f_ga_cl["of"]["_keys"]["g1_gr"]["xonly"]]}
    pa_rhash = sl.sha256(sl.jcs_encode(pa_gpol)).hex()
    pa_dtx_h = int(f_ga_cl["of"]["chain"]["txs"][f_ga_cl["dtx"]]["confirmed_height"])
    pa_tip_h = int(f_ga_cl["of"]["chain"]["tip_height"])
    pa_cl_subj = {"name": "id/parent-a", "policy_sha256": pa_rhash, "registration": pa_reg, "role": "grant", "subject_kind": "role"}
    pa_cl_key = "role-pa-1"
    j_ga_eq = {"closures": {pa_cl_key: {"cause": "CRED_ISSUER_CLOSED", "observed_at": now0, "observed_height": pa_tip_h, "subject": {**pa_cl_subj, "cutoff_height": pa_dtx_h}}}, "journal_id": _h32("j-ga-eq")}
    j_ga_gt = {"closures": {pa_cl_key: {"cause": "CRED_ISSUER_CLOSED", "observed_at": now0, "observed_height": pa_tip_h, "subject": {**pa_cl_subj, "cutoff_height": pa_tip_h + 1}}}, "journal_id": _h32("j-ga-gt")}
    add("d17-mut-ga-journal-closure-eq-hc-refuse", ["SL-ORIG-007"], "assent", {"assent": f_ga_cl["wa"], "chain": f_ga_cl["of"]["chain"], "contract": f_ga_cl["of"]["contract"], "journal": j_ga_eq, "origin_bundle": f_ga_cl["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga_cl["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (_verify_guardian_incoming_assent L4154): Journal closure at exact compromise_height == eval_h_g refuses GUARDIAN_INACTIVE.")
    add("d17-mut-ga-journal-closure-gt-hc-admit", ["SL-ORIG-007"], "assent", {"assent": f_ga_cl["wa"], "chain": f_ga_cl["of"]["chain"], "contract": f_ga_cl["of"]["contract"], "journal": j_ga_gt, "origin_bundle": f_ga_cl["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga_cl["of"]["trusted_origin_issuer_pins"]}, "ADMIT", None, "draft.17 (_verify_guardian_incoming_assent L4154): Journal closure with compromise_height == eval_h_g + 1 admits cleanly.")
    # On-chain 0x0b break on incoming guardian's grant role
    f_ga_0b = _mk_0x0e_fx("ga-0b")
    u_pa_prev = f_ga_0b["of"]["chain"]["names"]["id/parent-a"]["updates"][-1]
    brk_pa = {"compromised_policy": pa_gpol, "genesis": GENESIS_MAIN, "h_c": 749000, "issuer": {"name": "id/parent-a", "registration": pa_reg}, "name_input": {"txid": u_pa_prev["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    tx_pa_0b = _h32("pa-0b-tx")
    op_pa_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_pa).hex(), h_c=749000).hex()
    f_ga_0b["of"]["chain"]["names"]["id/parent-a"]["updates"].append({"confirmed_height": 749100, "op": "NAME_UPDATE", "opreturn_hex": op_pa_0b, "output_script_hex": u_pa_prev["output_script_hex"], "owner_policy": pa_pol, "prev_input": {"sighash_bytes": [0x01], "txid": u_pa_prev["txid"], "vout": 0, "witness_policy": pa_pol}, "txid": tx_pa_0b, "vout": 0})
    f_ga_0b["of"]["chain"]["txs"][tx_pa_0b] = {
        "confirmed_height": 749100,
        "inputs": [rm.make_policy_input(u_pa_prev["txid"], 0, pa_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": u_pa_prev["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": op_pa_0b, "value_sat": 0},
        },
        "version": 0x7100,
    }
    add("d17-mut-ga-0x0b-compromised-refuse", ["SL-ORIG-007"], "assent", {"assent": f_ga_0b["wa"], "chain": f_ga_0b["of"]["chain"], "contract": f_ga_0b["of"]["contract"], "origin_bundle": f_ga_0b["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_ga_0b["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (_verify_guardian_incoming_assent L4157): Incoming guardian grant role broken via 0x0b refuses GUARDIAN_INACTIVE.")

    # 10.1c trace_slot operator_min_depth exact boundaries (pending->active 0x0e AND active->vacant!)
    f_md_p5 = _mk_0x0e_fx("md-p5", act_confirm_delta=4)  # depth = 4+1 = 5 < 6 -> stays pending -> GUARDIAN_INACTIVE!
    f_md_p6 = _mk_0x0e_fx("md-p6", act_confirm_delta=5)  # depth = 5+1 = 6 == 6 -> active -> ADMIT!
    add("d17-mut-trace-slot-0x0e-depth-5-of-6-refuse", ["SL-ORIG-007"], "assent", {"assent": f_md_p5["wa"], "chain": f_md_p5["of"]["chain"], "contract": f_md_p5["of"]["contract"], "operator_min_depth": 6, "origin_bundle": f_md_p5["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_md_p5["of"]["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", "draft.17 (trace_slot L6336): 0x0e activation at depth 5 < operator_min_depth=6 stays pending.")
    add("d17-mut-trace-slot-0x0e-depth-6-of-6-admit", ["SL-ORIG-007"], "assent", {"assent": f_md_p6["wa"], "chain": f_md_p6["of"]["chain"], "contract": f_md_p6["of"]["contract"], "operator_min_depth": 6, "origin_bundle": f_md_p6["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_md_p6["of"]["trusted_origin_issuer_pins"]}, "ADMIT", None, "draft.17 (trace_slot L6336): 0x0e activation at exact depth 6 == operator_min_depth=6 activates cleanly.")
    # Active -> vacant spend at depth 5 < 6 (D18-B07: immediately non-signing halt_pending with 0 closures -> GUARDIAN_INACTIVE) vs depth 6 == 6 (vacant -> GUARDIAN_INACTIVE)
    for lbl_av, d_av, ev_av, ec_av, want_sl_st in [("depth-5-stays-active", 4, "REFUSE", "GUARDIAN_INACTIVE", "halt_pending"), ("depth-6-vacated", 5, "REFUSE", "GUARDIAN_INACTIVE", "vacant")]:
        f_av = _mk_0x0e_fx(f"av-{lbl_av}", act_confirm_delta=10)
        vac_tx = _h32(f"av-vtx-{lbl_av}")
        tip_av = int(f_av["of"]["chain"]["tip_height"])
        f_av["of"]["chain"]["txs"][f_av["etx"]]["outputs"]["0"]["spent_by_txid"] = vac_tx
        f_av["of"]["chain"]["txs"][vac_tx] = {"confirmed_height": tip_av - d_av, "outputs": {"0": {"script_pubkey_hex": _spk_hex(f_av["vac"])}}}
        add(f"d17-mut-trace-slot-active-to-vacant-{lbl_av}", ["SL-ORIG-007"], "assent", {"assent": f_av["wa"], "chain": f_av["of"]["chain"], "contract": f_av["of"]["contract"], "operator_min_depth": 6, "origin_bundle": f_av["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_av["of"]["trusted_origin_issuer_pins"]}, ev_av, ec_av, f"draft.18 (D18-B07 trace_slot): Active->vacant spend {lbl_av} under operator_min_depth=6 enters {want_sl_st} and refuses GUARDIAN_INACTIVE.")
    # Pending_delay -> vacant cancel spend at depth 5 < 6 (stays pending_delay) vs depth 6 == 6 (returns to vacant) -> kills L6283 < vs <=!
    for lbl_pv, d_pv, want_st_pv in [("depth-5-stays-pending", 4, "pending_delay"), ("depth-6-returns-vacant", 5, "vacant")]:
        f_pv = _mk_0x0e_fx(f"pv-{lbl_pv}", act_confirm_delta=10)
        pcan_tx = _h32(f"pv-ctx-{lbl_pv}")
        tip_pv = int(f_pv["of"]["chain"]["tip_height"])
        f_pv["of"]["chain"]["txs"].pop(f_pv["etx"], None)
        f_pv["of"]["chain"]["txs"][f_pv["dtx"]]["outputs"]["0"]["spent_by_txid"] = pcan_tx
        pend_pol_pv = f_pv["of"]["origin_bundle"]["guardian_records"][-1]["payload"]["pending_policy"]
        f_pv["of"]["chain"]["txs"][pcan_tx] = {"confirmed_height": tip_pv - d_pv, "inputs": [rm.make_policy_input(f_pv["dtx"], 0, pend_pol_pv)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(f_pv["vac"])}}}
        add(f"d17-mut-trace-slot-pending-to-vacant-{lbl_pv}", ["SL-ORIG-007"], "origin_status", {"chain": f_pv["of"]["chain"], "expect_slot_states": {"1": want_st_pv}, "operator_min_depth": 6, "origin_bundle": f_pv["of"]["origin_bundle"], "trusted_origin_issuer_pins": f_pv["of"]["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, f"draft.17 (trace_slot L6259): Pending->vacant cancel {lbl_pv} under operator_min_depth=6 yields state={want_st_pv}.")

    # 10.2 Voluntary Rebind & Recovery Automaton Boundaries (_check_b2_onchain_invariant, _validate_b2_invariant, _validate_0x13_onchain, _check_0x10_at_h, _apply_0x10_cancel_reb, _add_cand)
    # _validate_0x13_onchain exact delay_blocks == 144 (min) and 35000 (max) admit; 143 inert -> stays on B_1!
    for lbl_d13, d13_val, want_name_d13 in [("min-144-promotes", 144, "id/alice-v2"), ("max-35000-promotes", 35000, "id/alice-v2")]:
        rb_d = bd11._build_autonomous_origin_rebind_fixture(f"d13-{lbl_d13}")
        rb_d["origin_bundle"]["voluntary_rebind_bindings"][0]["delay_blocks"] = d13_val
        b2_n = rb_d["origin_bundle"]["voluntary_rebind_bindings"][0]
        b2_id_n = sl.object_id(b2_n)
        t_reb_h = int(rb_d["chain"]["txs"][rb_d["_t_rebind_txid"]]["confirmed_height"])
        rb_d["chain"]["txs"][rb_d["_t_rebind_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x13, b2_id_n, b2_reg_txid_hex=b2_n["registration"]["txid"], b2_reg_vout=b2_n["registration"]["vout"], delay_blocks=d13_val).hex()
        rb_d["chain"]["names"]["id/alice-v1"]["updates"][-1]["opreturn_hex"] = rb_d["chain"]["txs"][rb_d["_t_rebind_txid"]]["opreturn_hex"]
        # Advance tip past t_reb_h + d13_val and renew B2 before expiry (Namecoin 36,000 blocks)
        new_tip = t_reb_h + d13_val + 10
        rb_d["chain"]["tip_height"] = new_tip
        rb_d["chain"]["tip_hash"] = _h32(f"tip-{lbl_d13}")
        rb_d["chain"]["best_header_height"] = new_tip
        for _cp_d in rb_d["chain"].get("comparison_peers", []):
            _cp_d["height"] = new_tip
            _cp_d["hash_at_tip"] = rb_d["chain"]["tip_hash"]
        if d13_val >= 30000:
            # Keep updates[0]=FU(749400), updates[1]=T_offer(749500), insert renewal at t_reb_h+15000, move updates[2](link.origin) to exact promo height!
            u_b2_offer = rb_d["chain"]["names"]["id/alice-v2"]["updates"][1]
            u_b2_promo = rb_d["chain"]["names"]["id/alice-v2"]["updates"][2]
            u_b2_ren = copy.deepcopy(u_b2_offer)
            u_b2_ren["txid"] = _h32(f"b2-ren-{lbl_d13}")
            u_b2_ren["confirmed_height"] = t_reb_h + 15000
            u_b2_ren["prev_input"] = {"sighash_bytes": [0x01], "txid": u_b2_offer["txid"], "vout": 0, "witness_policy": rb_d["_b2_pol"]}
            u_b2_promo["confirmed_height"] = t_reb_h + d13_val
            u_b2_promo["prev_input"] = {"sighash_bytes": [0x01], "txid": u_b2_ren["txid"], "vout": 0, "witness_policy": rb_d["_b2_pol"]}
            rb_d["chain"]["names"]["id/alice-v2"]["updates"] = [rb_d["chain"]["names"]["id/alice-v2"]["updates"][0], u_b2_offer, u_b2_ren, u_b2_promo]
            u_b1_l = rb_d["chain"]["names"]["id/alice-v1"]["updates"][-1]
            u_b1_ren = copy.deepcopy(u_b1_l)
            u_b1_ren["txid"] = _h32(f"b1-ren-{lbl_d13}")
            u_b1_ren["confirmed_height"] = t_reb_h + 15000
            u_b1_ren.pop("opreturn_hex", None)
            u_b1_ren["prev_input"] = {"sighash_bytes": [0x01], "txid": u_b1_l["txid"], "vout": u_b1_l["vout"], "witness_policy": rb_d["_b1_pol"]}
            rb_d["chain"]["names"]["id/alice-v1"]["updates"].append(u_b1_ren)
        add(f"d17-mut-0x13-delay-{lbl_d13}", ["SL-ORIG-017"], "origin_status", {"chain": rb_d["chain"], "expect_active_name": want_name_d13, "origin_bundle": rb_d["origin_bundle"], "trusted_origin_issuer_pins": rb_d["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, f"draft.17 (_validate_0x13_onchain L5458): Voluntary rebind delay_blocks={d13_val} exact boundary promotes cleanly.")

    # D19-DEC-2C: Unified on-chain T_offer check: h_offer == h_13 makes 0x13 inert on chain -> B_1 survives!
    rb_eq_off = bd11._build_autonomous_origin_rebind_fixture("b2-eq-offer")
    h13_eq = int(rb_eq_off["chain"]["txs"][rb_eq_off["_t_rebind_txid"]]["confirmed_height"])
    rb_eq_off["chain"]["names"]["id/alice-v2"]["updates"][1]["confirmed_height"] = h13_eq
    rb_eq_off["chain"]["txs"][rb_eq_off["_t_offer_txid"]]["confirmed_height"] = h13_eq
    add("d17-mut-b2-offer-at-exact-h13-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_eq_off["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_eq_off["origin_bundle"], "trusted_origin_issuer_pins": rb_eq_off["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D19-DEC-2C: T_offer at exact h_offer == h_13 is inert on chain (rejected), preserving B_1.")

    # _check_b2_onchain_invariant exact boundary (L4373 uh >= h_13 vs >): TWO updates at exact uh == h_13 (rotate away to alt_pol_b2 then back to b2_pol)
    # Unmutated (uh >= h_13): detects alt_pol_b2 at uh == h_13 -> 0x13 rejected on-chain -> stays on B1 (ADMIT_AUTONOMOUS)!
    # Mutated (uh > h_13): skips uh == h_13 -> 0x13 promotes on-chain -> fails off-chain B2 invariant -> REFUSE ORIGIN_BINDING_INVALID!
    rb_b2_rot = bd11._build_autonomous_origin_rebind_fixture("b2-rot-h13")
    h13_rot = int(rb_b2_rot["chain"]["txs"][rb_b2_rot["_t_rebind_txid"]]["confirmed_height"])
    alt_pol_b2 = {"kind": "key", "pk": _kp("b2-rot-alt")["comp"]}
    u_b2_offer_r = rb_b2_rot["chain"]["names"]["id/alice-v2"]["updates"][1]
    u_b2_act_r = rb_b2_rot["chain"]["names"]["id/alice-v2"]["updates"][2]
    u_b2_rot_tx = _h32("b2-rot-tx")
    u_b2_back_tx = _h32("b2-back-tx")
    u_b2_rot = {
        "confirmed_height": h13_rot, "op": "NAME_UPDATE",
        "output_script_hex": sv.make_name_history("id/alice-v2", rb_b2_rot["_b2"]["registration"], alt_pol_b2, {}, first_height=748000, update_height=h13_rot)["updates"][-1]["output_script_hex"],
        "owner_policy": alt_pol_b2,
        "prev_input": {"sighash_bytes": [0x01], "txid": u_b2_offer_r["txid"], "vout": 0, "witness_policy": rb_b2_rot["_b2_pol"]},
        "txid": u_b2_rot_tx, "vout": 0,
    }
    u_b2_back = {
        "confirmed_height": h13_rot, "op": "NAME_UPDATE",
        "output_script_hex": sv.make_name_history("id/alice-v2", rb_b2_rot["_b2"]["registration"], rb_b2_rot["_b2_pol"], {}, first_height=748000, update_height=h13_rot)["updates"][-1]["output_script_hex"],
        "owner_policy": rb_b2_rot["_b2_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_b2_rot_tx, "vout": 0, "witness_policy": alt_pol_b2},
        "txid": u_b2_back_tx, "vout": 0,
    }
    u_b2_act_r["prev_input"]["txid"] = u_b2_back_tx
    rb_b2_rot["chain"]["names"]["id/alice-v2"]["updates"] = [rb_b2_rot["chain"]["names"]["id/alice-v2"]["updates"][0], u_b2_offer_r, u_b2_rot, u_b2_back, u_b2_act_r]
    add("d17-mut-b2-owner-rotated-at-exact-h13-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_b2_rot["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_b2_rot["origin_bundle"], "trusted_origin_issuer_pins": rb_b2_rot["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.17 (_check_b2_onchain_invariant L4373): B2 owner_policy rotated away and back at exact uh == h_13 rejects 0x13 on-chain.")

    # _validate_b2_invariant: B2 history with unknown_unspent_spk -> b2_full_st == "incomplete" -> ORIGIN_STATUS_INCOMPLETE (L5779)!
    rb_b2_inc = bd11._build_autonomous_origin_rebind_fixture("b2-unk-inc")
    rb_b2_inc["chain"]["names"]["id/alice-v2"]["updates"][1]["prev_input"]["witness_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(rb_b2_inc["_b2_pol"])}
    add("d17-mut-b2-unknown-spk-incomplete-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_b2_inc["chain"], "origin_bundle": rb_b2_inc["origin_bundle"], "trusted_origin_issuer_pins": rb_b2_inc["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "draft.17 (_add_cand L5779): B2 with unknown_unspent_spk returns ORIGIN_STATUS_INCOMPLETE.")

    # _validate_b2_invariant exact expiry boundaries (physically mineable — zero post-expiry update!):
    # (1) B2 expires at exact h_13 == h_offer + 36000 -> rejected before delay;
    # (2) B2 expires at exact promo height h_promo == h_offer + 36000 -> aborted_b2_invalid!
    rb_b2_exp1 = bd11._build_autonomous_origin_rebind_fixture("b2-exp-gap", h_offer=749500, h_13=749500 + 36000, h_act=None, tip_h=749500 + 36000 + 300)
    add("d17-mut-b2-exact-expiry-gap-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_b2_exp1["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_b2_exp1["origin_bundle"], "trusted_origin_issuer_pins": rb_b2_exp1["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.17 (_validate_b2_invariant): B2 expiring at exact h_13 == h_offer + 36000 rejects rebind and preserves B1.")

    rb_b2_exp2 = bd11._build_autonomous_origin_rebind_fixture("b2-exp-tail")
    # Drop updates[2] so last update on B2 is T_offer (749500); put T_rebind at 749500 + 36000 - 144 so promo height == 749500 + 36000!
    rb_b2_exp2["chain"]["names"]["id/alice-v2"]["updates"] = rb_b2_exp2["chain"]["names"]["id/alice-v2"]["updates"][:2]
    h_b2_last = int(rb_b2_exp2["chain"]["names"]["id/alice-v2"]["updates"][-1]["confirmed_height"])
    h13_tail = h_b2_last + 36000 - 144
    rb_b2_exp2["chain"]["names"]["id/alice-v1"]["updates"][-1]["confirmed_height"] = h13_tail
    rb_b2_exp2["chain"]["txs"][rb_b2_exp2["_t_rebind_txid"]]["confirmed_height"] = h13_tail
    u_b1_fu = rb_b2_exp2["chain"]["names"]["id/alice-v1"]["updates"][0]
    u_b1_mid = copy.deepcopy(rb_b2_exp2["chain"]["names"]["id/alice-v1"]["updates"][1])
    u_b1_mid["txid"] = _h32("b1-mid-tail")
    u_b1_mid["confirmed_height"] = int(u_b1_fu["confirmed_height"]) + 20000
    u_b1_mid.pop("opreturn_hex", None)
    u_b1_mid.pop("block_time", None)
    u_b1_mid.pop("block_hash", None)
    u_b1_mid["prev_input"] = {"sighash_bytes": [0x01], "txid": rb_b2_exp2["chain"]["names"]["id/alice-v1"]["updates"][1]["txid"], "vout": 0, "witness_policy": rb_b2_exp2["_b1_pol"]}
    rb_b2_exp2["chain"]["names"]["id/alice-v1"]["updates"].insert(2, u_b1_mid)
    rb_b2_exp2["chain"]["names"]["id/alice-v1"]["updates"][3]["prev_input"]["txid"] = u_b1_mid["txid"]
    rb_b2_exp2["chain"].pop("block_times", None)
    rm.sync_chain_tip(rb_b2_exp2["chain"], h13_tail + 200, _h32("tip-b2-exp2"))
    add("d17-mut-b2-exact-tail-expiry-at-promo-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_b2_exp2["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "aborted_b2_invalid", "origin_bundle": rb_b2_exp2["origin_bundle"], "trusted_origin_issuer_pins": rb_b2_exp2["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.17 (_validate_b2_invariant L4471): B2 expiring at exact promotion height aborts rebind cleanly.")

    # _validate_b2_invariant exact check_until_h update inclusion (L4414: u["confirmed_height"] <= check_until_h vs <):
    rb_b2_uh = bd11._build_autonomous_origin_rebind_fixture("b2-exact-promo-u")
    h13_uh = int(rb_b2_uh["chain"]["txs"][rb_b2_uh["_t_rebind_txid"]]["confirmed_height"])
    h_promo_uh = h13_uh + 144
    rb_b2_uh["chain"]["names"]["id/alice-v2"]["updates"][2]["output_script_hex"] = sv.make_name_history("id/alice-v2", rb_b2_uh["_b2"]["registration"], rb_b2_uh["_b2_pol"], {"link": {"origin": _h32("foreign-oid")}}, first_height=748000, update_height=h_promo_uh)["updates"][-1]["output_script_hex"]
    add("d17-mut-b2-bad-origin-at-exact-promo-height-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_b2_uh["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "aborted_b2_invalid", "origin_bundle": rb_b2_uh["origin_bundle"], "trusted_origin_issuer_pins": rb_b2_uh["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.17 (_validate_b2_invariant L4414): Foreign link.origin on B2 at exact promo height aborts rebind.")

    # _check_b2_onchain_invariant exact offer_idx owner mismatch (idx >= min_spk_idx vs >):
    # u_offer (idx=1) rotates name output to alt_oi_pol while vout 1 consent_utxo stays _b2_pol; updates[2] at < h_13 rotates back to _b2_pol!
    # On-chain 0x13 & promotion PASS; off-chain _validate_b2_invariant checks idx >= 1 -> REFUSE ORIGIN_BINDING_INVALID (mutant idx > 1 -> ADMIT_AUTONOMOUS)!
    rb_b2_oi = bd11._build_autonomous_origin_rebind_fixture("b2-offer-idx-pol")
    alt_oi_pol = {"kind": "key", "pk": _kp("b2-oi-alt")["comp"]}
    u_oi_offer = rb_b2_oi["chain"]["names"]["id/alice-v2"]["updates"][1]
    u_oi_act = rb_b2_oi["chain"]["names"]["id/alice-v2"]["updates"][2]
    h_oi_off = int(u_oi_offer["confirmed_height"])
    u_oi_offer["owner_policy"] = alt_oi_pol
    u_oi_offer["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(alt_oi_pol)), name=b"id/alice-v2", value=b"{}").hex()
    u_oi_back_tx = _h32("b2-oi-back-tx")
    u_oi_back = {
        "confirmed_height": h_oi_off + 5, "op": "NAME_UPDATE",
        "output_script_hex": sv.make_name_history("id/alice-v2", rb_b2_oi["_b2"]["registration"], rb_b2_oi["_b2_pol"], {}, first_height=748000, update_height=h_oi_off + 5)["updates"][-1]["output_script_hex"],
        "owner_policy": rb_b2_oi["_b2_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_oi_offer["txid"], "vout": 0, "witness_policy": alt_oi_pol},
        "txid": u_oi_back_tx, "vout": 0,
    }
    u_oi_act["prev_input"] = {"sighash_bytes": [0x01], "txid": u_oi_back_tx, "vout": 0, "witness_policy": rb_b2_oi["_b2_pol"]}
    rb_b2_oi["chain"]["names"]["id/alice-v2"]["updates"] = [rb_b2_oi["chain"]["names"]["id/alice-v2"]["updates"][0], u_oi_offer, u_oi_back, u_oi_act]
    add("d17-mut-b2-offer-idx-owner-mismatch-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_b2_oi["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_b2_oi["origin_bundle"], "trusted_origin_issuer_pins": rb_b2_oi["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D19-DEC-2C: T_offer output rotating away from b2_spk and back before h_13 is rejected on-chain, preserving B_1.")

    # _validate_0x13_onchain max bindings cap (L5405: len(seen_binding_regs) >= min(257, max(2, self.max_automaton_steps)) vs >):
    # Rebind #1 (B1 -> B2) succeeds in 2 steps (len == 2); valid on-chain 0x13 #2 (B2 -> B3) with max_automaton_steps=2 is rejected at cap -> ADMIT_AUTONOMOUS (mutant opens -> step 3 > 2 -> ORIGIN_STATUS_INCOMPLETE!)
    rb_cap = bd11._build_autonomous_origin_rebind_fixture("max-bnd-cap", h_offer=749450, h_13=749500, h_act=749644, tip_h=749900)
    b3_k_cap = _kp("b3-cap-own")
    b3_pol_cap = {"kind": "key", "pk": b3_k_cap["comp"]}
    b3_reg_cap = {"txid": _h32("b3-cap-reg"), "vout": 0}
    rb_cap["chain"]["names"]["id/alice-v3"] = sv.make_name_history("id/alice-v3", b3_reg_cap, b3_pol_cap, {}, first_height=749400, update_height=749650)
    t_reb2_tx = _h32("t-reb2-cap-tx")
    op_13_b3 = sl.encode_opreturn(0x13, _h32("b3-cap-cand"), b2_reg_txid_hex=b3_reg_cap["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    u_b2_prev_c = rb_cap["chain"]["names"]["id/alice-v2"]["updates"][-1]
    u_b2_empty_s = sv.make_name_history("id/alice-v2", rb_cap["_b2"]["registration"], rb_cap["_b2_pol"], {}, first_height=748000, update_height=749660)["updates"][-1]["output_script_hex"]
    rb_cap["chain"]["names"]["id/alice-v2"]["updates"].append({"confirmed_height": 749660, "op": "NAME_UPDATE", "opreturn_hex": op_13_b3, "output_script_hex": u_b2_empty_s, "owner_policy": rb_cap["_b2_pol"], "prev_input": {"sighash_bytes": [0x01], "txid": u_b2_prev_c["txid"], "vout": 0, "witness_policy": rb_cap["_b2_pol"]}, "txid": t_reb2_tx, "vout": 0})
    rb_cap["chain"]["txs"][t_reb2_tx] = {"confirmed_height": 749660, "inputs": [rm.make_policy_input(u_b2_prev_c["txid"], 0, rb_cap["_b2_pol"])], "opreturn_hex": op_13_b3, "outputs": {"0": {"script_pubkey_hex": u_b2_empty_s}}}
    rb_cap["chain"]["txs"][u_b2_prev_c["txid"]] = {"confirmed_height": int(u_b2_prev_c["confirmed_height"]), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rb_cap["_b2_pol"])}}}
    add("d17-mut-0x13-max-bindings-cap-admit", ["SL-ORIG-017"], "origin_status", {"chain": rb_cap["chain"], "expect_active_name": "id/alice-v2", "max_automaton_steps": 2, "origin_bundle": rb_cap["origin_bundle"], "trusted_origin_issuer_pins": rb_cap["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.17 (_validate_0x13_onchain L5405): Reaching seen_binding_regs cap rejects subsequent 0x13 without opening (kills >= vs >).")

    # _add_cand max_automaton_steps exhausted -> ORIGIN_STATUS_INCOMPLETE (L5874)
    rb_auto = bd11._build_autonomous_origin_rebind_fixture("auto-max")
    add("d17-mut-automaton-steps-exhausted-refuse", ["SL-ORIG-017"], "origin_status", {"chain": rb_auto["chain"], "max_automaton_steps": 1, "origin_bundle": rb_auto["origin_bundle"], "trusted_origin_issuer_pins": rb_auto["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "draft.17 (_add_cand L5874): Exhausting max_automaton_steps MUST refuse ORIGIN_STATUS_INCOMPLETE.")

    # _add_cand max_total_iters exhausted with 0 state-changing steps -> hits L5888 `if not automaton_completed:` (kills rr & wc!)
    rb_iters = bd11._build_autonomous_origin_rebind_fixture("max-iters")
    rb_iters["chain"]["names"]["id/alice-v1"]["updates"].pop()
    prev_u_it = rb_iters["chain"]["names"]["id/alice-v1"]["updates"][-1]
    inert_op13 = sl.encode_opreturn(0x13, _h32("inert-cand"), b2_reg_txid_hex=_h32("inert-reg"), b2_reg_vout=0, delay_blocks=1).hex()
    for i_it in range(9):
        h_it = 749410 + i_it
        tx_it = _h32(f"inert-13-tx-{i_it}")
        u_it = {"confirmed_height": h_it, "op": "NAME_UPDATE", "opreturn_hex": inert_op13, "output_script_hex": prev_u_it["output_script_hex"], "owner_policy": rb_iters["_b1_pol"], "prev_input": {"sighash_bytes": [0x01], "txid": prev_u_it["txid"], "vout": 0, "witness_policy": rb_iters["_b1_pol"]}, "txid": tx_it, "vout": 0}
        rb_iters["chain"]["names"]["id/alice-v1"]["updates"].append(u_it)
        rb_iters["chain"]["txs"][tx_it] = {"confirmed_height": h_it, "opreturn_hex": inert_op13, "outputs": {}}
        prev_u_it = u_it
    add("d17-mut-automaton-inert-0x13-immune-admit", ["SL-ORIG-017"], "origin_status", {"chain": rb_iters["chain"], "max_automaton_steps": 1, "origin_bundle": rb_iters["origin_bundle"], "trusted_origin_issuer_pins": rb_iters["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D20-FIX-03: Inert 0x13 frames (delay_blocks=1) do NOT exhaust automaton step budget or outer safety cap, preserving B_1 active.")

    # Main loop rec_spend_h < cur_h -> ORIGIN_STATUS_INCOMPLETE (L5511/L5512) vs rec_spend_h == cur_h (NOT < cur_h!)
    for lbl_c10, spend_delta, ev_c10, ec_c10 in [("rec-spent-before-b1", -1, "REFUSE", "ORIGIN_STATUS_INCOMPLETE"), ("rec-spent-at-exact-b1", 0, "ADMIT_AUTONOMOUS", None)]:
        rb_c10 = bd11._build_autonomous_origin_rebind_fixture(f"c10-{lbl_c10}")
        h_b1_c = int(rb_c10["chain"]["txs"][rb_c10["origin_bundle"]["name_binding_txid"]]["confirmed_height"])
        # Remove 0x13 so we cleanly test B1 + recovery_seal spend at h_b1_c + spend_delta!
        rb_c10["chain"]["names"]["id/alice-v1"]["updates"].pop()
        tx_rsp = _h32(f"tx-rsp-{lbl_c10}")
        rb_c10["chain"]["txs"][rb_c10["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = tx_rsp
        rb_c10["chain"]["txs"][tx_rsp] = {"confirmed_height": h_b1_c + spend_delta, "outputs": {"0": {"script_pubkey_hex": _spk_hex(rb_c10["_rec_pol"])}}}
        add(f"d17-mut-0x10-cancel-rebind-{lbl_c10}", ["SL-ORIG-017"], "origin_status", {"chain": rb_c10["chain"], "origin_bundle": rb_c10["origin_bundle"], "trusted_origin_issuer_pins": rb_c10["trusted_origin_issuer_pins"]}, ev_c10, ec_c10, f"draft.17 (automaton L5511): {lbl_c10} -> {ev_c10}/{ec_c10}.")

    # 10.3 verify_contract_assents, verify_verdict, verify_termination, verify_statement, verify_credential, verify_notary_act, verify_release
    cfx = rm._contract_fx()
    c_obj = copy.deepcopy(cfx["bundle"]["contract"])
    c_net_bad = {**copy.deepcopy(c_obj), "network": "regtest"}
    add("d17-mut-contract-assents-foreign-network-refuse", ["SL-CONT-001"], "contract_assents", {"assents": [], "chain": cfx["chain"], "contract": c_net_bad}, "REFUSE", "CHAIN_MISMATCH", "draft.17 (verify_contract_assents L6860): Contract with foreign network refuses CHAIN_MISMATCH even with empty assents.")
    c_dupid = copy.deepcopy(c_obj)
    al_spol = {"m": 1, "pks": [cfx["_keys"]["alice_gr"]["xonly"]]}
    c_dupid["parties"] = [
        {"party_id": "p1", "role": "client", "signing_policy": al_spol},
        {"party_id": "p2", "role": "service", "signing_policy": al_spol},
    ]
    c_dupid_id = sl.object_id(c_dupid)
    a_dup1 = sl.sign_envelope({"expires_at": now0 + 3600, "genesis": GENESIS_MAIN, "issued_at": now0 - 60, "network": "main", "nonce": _h32("dup-a1"), "party_id": "p1", "party_role": "client", "target_id": c_dupid_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [cfx["_keys"]["alice_gr"]["sk"]])
    a_dup2 = sl.sign_envelope({"expires_at": now0 + 3600, "genesis": GENESIS_MAIN, "issued_at": now0 - 60, "network": "main", "nonce": _h32("dup-a2"), "party_id": "p2", "party_role": "service", "target_id": c_dupid_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [cfx["_keys"]["alice_gr"]["sk"]])
    add("d17-mut-contract-assents-dup-party-identity-refuse", ["SL-CONT-002"], "contract_assents", {"assents": [a_dup1, a_dup2], "chain": cfx["chain"], "contract": c_dupid}, "REFUSE", "CONTRACT_TERMS_MISMATCH", "draft.17 (verify_contract_assents L6867): Two parties sharing identical signing_policy refuse CONTRACT_TERMS_MISMATCH.")
    add("d17-mut-contract-assents-bad-assent-wire-refuse", ["SL-CONT-002"], "contract_assents", {"assents": [{"bad": "assent"}], "chain": cfx["chain"], "contract": c_obj}, "REFUSE", "CONTRACT_ASSENT_INVALID", "draft.17 (verify_contract_assents L6873): Malformed assent in contract_assents refuses CONTRACT_ASSENT_INVALID.")

    # verify_verdict: ordinal==2 with missing prev_verdict -> CONTRACT_TERMS_MISMATCH; prev_verdict foreign network -> CHAIN_MISMATCH
    mod_k = _kp("v-mod")
    c_mod = copy.deepcopy(c_obj)
    c_mod["moderation"] = {"moderator_key": mod_k["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("v-rules")}
    v1_p = {"contract_id": sl.object_id(c_mod), "genesis": GENESIS_MAIN, "grant_id": _h32("v-gid"), "network": "main", "ordinal": 1, "request_salted_sha256": _h32("v-req1"), "response_salted_sha256": _h32("v-rsp1"), "rules_sha256": _h32("v-rules"), "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1"}
    v2_p = {"contract_id": sl.object_id(c_mod), "genesis": GENESIS_MAIN, "grant_id": _h32("v-gid"), "network": "main", "ordinal": 2, "prev_verdict_id": sl.object_id(v1_p), "request_salted_sha256": _h32("v-req2"), "response_salted_sha256": _h32("v-rsp2"), "rules_sha256": _h32("v-rules"), "tip_height": 750001, "type": "seallink-verdict/1", "violated_rule": "rule-2"}
    v2_env = sl.sign_envelope(v2_p, [mod_k["sk"]])
    v1_badnet = sl.sign_envelope({**v1_p, "network": "regtest"}, [mod_k["sk"]])
    add("d17-mut-verdict-ord2-missing-prev-refuse", ["SL-CONT-006"], "verdict", {"chain": cfx["chain"], "contract": c_mod, "verdict": v2_env}, "REFUSE", "CONTRACT_TERMS_MISMATCH", "draft.17 (verify_verdict L9670): Ordinal 2 verdict without prev_verdict refuses CONTRACT_TERMS_MISMATCH.")
    add("d17-mut-verdict-ord2-prev-foreign-net-refuse", ["SL-CONT-006"], "verdict", {"chain": cfx["chain"], "contract": c_mod, "prev_verdict": v1_badnet, "verdict": v2_env}, "REFUSE", "CHAIN_MISMATCH", "draft.17 (verify_verdict L9676): Ordinal 2 verdict with foreign-network prev_verdict refuses CHAIN_MISMATCH.")

    # verify_termination: seal-less contract + spend_txid -> CHAIN_FRAME_INVALID; bad 0x08 opreturn -> CHAIN_FRAME_INVALID;
    # arbiter_or_both + either_party -> CONTRACT_TERMS_MISMATCH; ward name_pin mismatch -> ORIGIN_BINDING_INVALID; party 0x0b compromised -> CRED_ISSUER_CLOSED
    c_noseal = copy.deepcopy(c_obj)
    c_noseal.pop("seal", None)
    t_noseal_p = {"contract_id": sl.object_id(c_noseal), "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}
    t_noseal = sl.sign_envelope(t_noseal_p, [cfx["_keys"]["alice_gr"]["sk"]])
    add("d17-mut-term-noseal-with-spend-txid-refuse", ["SL-CONT-005"], "termination", {"chain": cfx["chain"], "contract": c_noseal, "spend_txid": _h32("t-sp-ns"), "termination": t_noseal}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (verify_termination L9766): spend_txid supplied for contract without seal refuses CHAIN_FRAME_INVALID.")

    arb_k1, arb_k2, arb_k3 = _kp("ta-1"), _kp("ta-2"), _kp("ta-3")
    c_aob = copy.deepcopy(c_obj)
    pair_aob = sl.canonical_branch_pair(arb_k2["comp"], arb_k3["comp"])
    c_aob["seal"]["script_policy"] = {"keys": {"a": pair_aob["a"], "arbiter": arb_k1["comp"], "b": pair_aob["b"]}, "kind": "branch", "template": "arbiter_or_both"}
    t_aob = sl.sign_envelope({**t_noseal_p, "contract_id": sl.object_id(c_aob), "termination_branch": "either_party"}, [cfx["_keys"]["alice_gr"]["sk"]])
    add("d17-mut-term-arbiter-or-both-bad-branch-refuse", ["SL-CONT-005"], "termination", {"chain": cfx["chain"], "contract": c_aob, "termination": t_aob}, "REFUSE", "CONTRACT_TERMS_MISMATCH", "draft.17 (_seal_allows_termination_branch): arbiter_or_both seal forbids either_party branch.")

    t_good_p = {"contract_id": sl.object_id(c_obj), "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}
    t_good = sl.sign_envelope(t_good_p, [cfx["_keys"]["alice_gr"]["sk"]])
    ch_t_bad08 = copy.deepcopy(cfx["chain"])
    sp_bad08 = _h32("t-bad-08")
    ch_t_bad08["txs"][sp_bad08] = {"confirmed_height": 750005, "inputs": [rm.make_policy_input(c_obj["seal"]["txid"], c_obj["seal"]["vout"], c_obj["seal"]["script_policy"])], "opreturn_hex": sl.encode_opreturn(0x08, _h32("wrong-08-dig")).hex(), "outputs": {}}
    add("d17-mut-term-bad-0x08-opreturn-refuse", ["SL-CONT-005"], "termination", {"chain": ch_t_bad08, "contract": c_obj, "spend_txid": sp_bad08, "termination": t_good}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_verify_0x08_spend L9775): 0x08 spend tx with wrong commitment refuses CHAIN_FRAME_INVALID.")

    ch_t_0b = copy.deepcopy(cfx["chain"])
    c_0b = copy.deepcopy(c_obj)
    c_0b["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": cfx["_alice_owner_pol"], "registration": cfx["_alice_reg"]}
    t_0b = sl.sign_envelope({**t_good_p, "contract_id": sl.object_id(c_0b)}, [cfx["_keys"]["alice_gr"]["sk"]])
    u_al_p = ch_t_0b["names"]["id/alice"]["updates"][-1]
    brk_t_al = {"compromised_policy": {"m": 1, "pks": [cfx["_keys"]["alice_gr"]["xonly"]]}, "genesis": GENESIS_MAIN, "h_c": 749000, "issuer": {"name": "id/alice", "registration": cfx["_alice_reg"]}, "name_input": {"txid": u_al_p["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    tx_t_0b = _h32("term-al-0b")
    op_t_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_t_al).hex(), h_c=749000).hex()
    ch_t_0b["names"]["id/alice"]["updates"].append({"confirmed_height": 749500, "op": "NAME_UPDATE", "opreturn_hex": op_t_0b, "output_script_hex": u_al_p["output_script_hex"], "owner_policy": cfx["_alice_owner_pol"], "prev_input": {"sighash_bytes": [0x01], "txid": u_al_p["txid"], "vout": 0, "witness_policy": cfx["_alice_owner_pol"]}, "txid": tx_t_0b, "vout": 0})
    ch_t_0b["txs"][tx_t_0b] = {
        "confirmed_height": 749500,
        "inputs": [rm.make_policy_input(u_al_p["txid"], 0, cfx["_alice_owner_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": u_al_p["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": op_t_0b, "value_sat": 0},
        },
        "version": 0x7100,
    }
    add("d17-mut-term-party-0x0b-compromised-refuse", ["SL-CONT-005", "SL-CONT-009"], "termination", {"chain": ch_t_0b, "contract": c_0b, "termination": t_0b}, "REFUSE", "CRED_ISSUER_CLOSED", "draft.17 (verify_termination L9869): Party termination under 0x0b-compromised grant role refuses CRED_ISSUER_CLOSED.")

    of_wt = rm._base_origin_fixture()
    c_wt = copy.deepcopy(of_wt["contract"])
    c_wt["parties"][0]["name_pin"]["registration"] = {"txid": _h32("wrong-wt-reg"), "vout": 0}
    # D22-FIX-17: Retain valid either_of_2 contract seal so verify_termination reaches ward NamePin check (ORIGIN_BINDING_INVALID)!
    wt_p = {"contract_id": sl.object_id(c_wt), "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of_wt["_origin_id"], "revision": 1, "ward_name": "id/child-leo"}, "issued_at": now0, "network": "main", "reason": "mutual", "termination_branch": "either_party", "type": "seallink-termination/1"}
    wt_env = sl.sign_guardian_envelope(wt_p, [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_wt["_keys"]["g1_gr"]["sk"]], "slot": 1}])
    add("d17-mut-term-ward-namepin-mismatch-refuse", ["SL-CONT-005", "SL-ORIG-005"], "termination", {"chain": of_wt["chain"], "contract": c_wt, "origin_bundle": of_wt["origin_bundle"], "termination": wt_env, "trusted_origin_issuer_pins": of_wt["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_BINDING_INVALID", "draft.17 (verify_termination L9800): Ward termination with mismatched ward party name_pin refuses ORIGIN_BINDING_INVALID.")

    # verify_statement (all 7 remaining sites!)
    al_np = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    st_cfg_p = {"body_sha256": _h32("st-cfg"), "genesis": GENESIS_MAIN, "issuer": al_np, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 60, "seq": 1, "statement_kind": "config-section", "subject": {"host_id": "h1", "section": "s1"}, "type": "seallink-statement/1"}
    st_cfg = sl.sign_envelope(st_cfg_p, [fx0["_keys"]["alice_gr"]["sk"]])
    add("d17-mut-stmt-foreign-own-host-kind-refuse", ["SL-IDEN-011"], "statement", {"chain": fx0["chain"], "is_foreign_service": True, "statement": st_cfg}, "REFUSE", "DEVICE_UNAUTHORIZED", "draft.17 (verify_statement L10023): Own-host-only statement kind on foreign service refuses DEVICE_UNAUTHORIZED.")
    of_st = rm._base_origin_fixture()
    leo_np_s = {"name": "id/child-leo", "owner_policy": of_st["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_st["origin_bundle"]["name_binding"]["registration"]}
    wst_p = {"genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of_st["_origin_id"], "revision": 1, "ward_name": "id/child-leo"}, "issuer": leo_np_s, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 60, "seq": 1, "statement_kind": "identity-link", "subject": {"peer": al_np, "relation": "contact"}, "type": "seallink-statement/1"}
    wst_env = sl.sign_guardian_envelope(wst_p, [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_st["_keys"]["g1_gr"]["sk"]], "slot": 1}])
    add("d17-mut-stmt-ward-with-expected-policy-refuse", ["SL-ORIG-010"], "statement", {"chain": of_st["chain"], "expected_policy": {"m": 1, "pks": [fx0["_keys"]["alice_gr"]["xonly"]]}, "origin_bundle": of_st["origin_bundle"], "statement": wst_env, "trusted_origin_issuer_pins": of_st["trusted_origin_issuer_pins"]}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (verify_statement L10055): Ward guardian_approvals statement with explicit expected_policy refuses WIRE_SIGNATURE.")
    # D22-FIX-17: verify_statement L10029: gc.ward_name == iss.name ("id/child-leo"), while origin_bundle has promoted 0x0c recovery to B_2 ("id/child-leo-rec"), so _name_pin_equal(wb, iss) is unambiguously False across all implementations!
    of_st_pin = rm._base_origin_fixture()
    _rec_b2_st = {
        "binding_mode": "recovery",
        "genesis": GENESIS_MAIN,
        "name": "id/child-leo-rec",
        "network": "main",
        "next_recovery_policy": of_st_pin["_rec_pol"],
        "next_recovery_vout": 0,
        "origin_id": of_st_pin["_origin_id"],
        "owner_policy": of_st_pin["origin_bundle"]["name_binding"]["owner_policy"],
        "registration": {"txid": _h32("st-leo-rec-reg"), "vout": 0},
        "seq": 2,
        "supersedes_binding_id": sl.object_id(of_st_pin["origin_bundle"]["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    _rec_b2_st_id = sl.object_id(_rec_b2_st)
    _rec_0c_st_tx = _h32("st-leo-rec-0x0c")
    of_st_pin["chain"]["names"]["id/child-leo-rec"] = sv.make_name_history(
        "id/child-leo-rec", _rec_b2_st["registration"], _rec_b2_st["owner_policy"],
        {"link": {"origin": of_st_pin["_origin_id"]}}, first_height=749050, update_height=749060, firstupdate_self_funded=True,
    )
    _rseal_st = of_st_pin["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    of_st_pin["chain"]["txs"][_rseal_st["txid"]]["outputs"]["0"]["spent_by_txid"] = _rec_0c_st_tx
    of_st_pin["chain"]["txs"][_rec_0c_st_tx] = {
        "confirmed_height": 749100,
        "inputs": [rm.make_policy_input(_rseal_st["txid"], 0, _rseal_st["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x0C, _rec_b2_st_id, reg_txid_hex=_rec_b2_st["registration"]["txid"], reg_vout=0).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(of_st_pin["_rec_pol"])}},
    }
    of_st_pin["origin_bundle"]["recovery_bindings"] = [_rec_b2_st]
    wst_badpin_p = {**wst_p, "issuer": leo_np_s}
    wst_badpin = sl.sign_guardian_envelope(wst_badpin_p, [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_st_pin["_keys"]["g1_gr"]["sk"]], "slot": 1}])
    add("d17-mut-stmt-ward-name-mismatch-refuse", ["SL-ORIG-010"], "statement", {"chain": of_st_pin["chain"], "origin_bundle": of_st_pin["origin_bundle"], "statement": wst_badpin, "trusted_origin_issuer_pins": of_st_pin["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_UNVERIFIED", "draft.17 (verify_statement L10029): Ward statement with superseded B_1 issuer NamePin mismatching active recovered B_2 binding refuses ORIGIN_UNVERIFIED.")
    p256_sk_s = sl.deterministic_p256_privkey("d17m-stmt-f2")
    p256_pk_s = sl.p256_compressed_pubkey(p256_sk_s)
    st_f2 = sl.sign_envelope(st_cfg_p, [p256_sk_s], alg="fido2-es256", rp_id="station.example.org", origin="https://station.example.org", fido2_flags=0x05)
    add("d17-mut-stmt-fido2-exppol-no-rp-refuse", ["SL-WIRE-012"], "statement", {"chain": fx0["chain"], "expected_policy": {"alg": "fido2-es256", "m": 1, "pks": [p256_pk_s], "rp_id": "station.example.org"}, "local_host_id": "h1", "statement": st_f2}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (verify_statement L10057): FIDO2 expected_policy statement without expected_rp_id refuses WIRE_SIGNATURE.", module="webauthn-fido2")
    ch_st_dev = copy.deepcopy(fx0["chain"])
    st_seal_tx = _h32("d17m-st-dseal")
    st_seal_pol = {"kind": "key", "pk": _kp("st-dseal-k")["comp"]}
    ch_st_dev["txs"][st_seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(st_seal_pol)}}}
    dh_st, dps_st = rm.make_salted_device_set("id/alice", [{"alg": "fido2-es256", "ceiling": 2, "key": p256_pk_s, "label": "st-yk", "presence": "uv", "rp_id": "station.example.org", "seal": {"script_policy": st_seal_pol, "txid": st_seal_tx, "vout": 0}}], salt_prefix="d17m-stdf")
    man_st_dev = rm.bind_sets_manifest(ch_st_dev, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"], device_head=dh_st, extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]})
    add("d17-mut-stmt-fido2-dev-no-rp-refuse", ["SL-WIRE-012"], "statement", {"chain": ch_st_dev, "device_proof": dps_st[0], "local_host_id": "h1", "manifests": {sl.content_addr(man_st_dev): man_st_dev}, "statement": st_f2, "trust_root_pin": al_np}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (verify_statement L10147): FIDO2 device_proof statement without expected_rp_id refuses WIRE_SIGNATURE.", module="webauthn-fido2")
    st_tb_p256 = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": al_np, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 60, "seq": 1, "statement_kind": "transport-binding", "subject": {"endpoint": "https://a.example.org", "key_alg": "sha256-spki", "key_hex": _h32("spki-tb"), "transport": "https-tls-spki"}, "type": "seallink-statement/1"}, [p256_sk_s], alg="p256")
    add("d17-mut-stmt-default-non-bip340-no-devproof-refuse", ["SL-IDEN-011"], "statement", {"chain": fx0["chain"], "statement": st_tb_p256}, "REFUSE", "DEVICE_UNAUTHORIZED", "draft.17 (verify_statement L10155): Non-bip340 statement without device_proof refuses DEVICE_UNAUTHORIZED.")
    st_mig_p = {"genesis": GENESIS_MAIN, "issuer": al_np, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 60, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": _h32("fid-s"), "holder": al_np, "inventory_sha256": _h32("inv-s"), "migration_id": _h32("mid-s"), "source_executor": al_np}, "type": "seallink-statement/1"}
    st_mig_bip = sl.sign_envelope(st_mig_p, [fx0["_keys"]["alice_gr"]["sk"]])
    man_no_rk = {"network": "main", "owner": "id/alice", "seq": 1, "type": "seallink-manifest/1"}
    ch_no_rk = copy.deepcopy(fx0["chain"])
    ch_no_rk["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"link": {"grant": fx0["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_no_rk), "s": 1}}, first_height=748000, update_height=749000)
    add("d17-mut-stmt-mig-accept-no-receipt-key-refuse", ["SL-SERV-003"], "statement", {"chain": ch_no_rk, "manifests": {sl.content_addr(man_no_rk): man_no_rk}, "statement": st_mig_bip}, "REFUSE", "SERVICE_MIGRATION_INVALID", "D19-FIX-21 #2: migration-accept statement whose manifest lacks service.receipt_key refuses SERVICE_MIGRATION_INVALID.", module="service-migration")

    # verify_credential, verify_notary_act, verify_release bad anchor / foreign network
    of_anc = rm._base_origin_fixture()
    cr_anc = sl.sign_envelope({"claims": {"k": "v"}, "credential_kind": "education/degree-v1", "genesis": GENESIS_MAIN, "issued_at": now0 - 60, "issuer": of_anc["origin_bundle"]["origin"]["payload"]["issuer"], "lifecycle": "eternal", "network": "main", "not_before_height": 749000, "subject": {"key": fx0["_keys"]["agent_req"]["xonly"], "mode": "key"}, "type": "seallink-credential/1"}, [of_anc["_keys"]["reg_cred"]["sk"]])
    bad_cr_tx = _h32("bad-cr-09")
    of_anc["chain"]["txs"][bad_cr_tx] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x09, _h32("wrong-cr-dig")).hex(), "outputs": {}}
    add("d17-mut-cred-wrong-0x09-commit-refuse", ["SL-CONT-008"], "credential", {"anchor_txid": bad_cr_tx, "chain": of_anc["chain"], "credential": cr_anc}, "REFUSE", "CRED_ANCHOR_MISSING", "draft.17 (verify_credential L7035): 0x09 anchor tx with mismatched commitment refuses CRED_ANCHOR_MISSING.")

    not_k = _kp("not-anc")
    not_reg = {"txid": _h32("not-reg"), "vout": 0}
    not_pol = {"kind": "key", "pk": _kp("not-own")["comp"]}
    ch_not = copy.deepcopy(fx0["chain"])
    ch_not["names"]["id/notary-m"] = sv.make_name_history("id/notary-m", not_reg, not_pol, {"link": {"notary": not_k["xonly"]}}, first_height=748000, update_height=749000)
    na_p = {"act_kind": "fact-attestation", "attested_at": now0 - 60, "details": {"fact_schema": "seallink/example", "fact_sha256": _h32("nf"), "kind": "fact-attestation"}, "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main", "notary": {"name": "id/notary-m", "owner_policy": not_pol, "registration": not_reg, "role_policy": {"m": 1, "pks": [not_k["xonly"]]}}, "target_sha256": _h32("nf"), "tip_hash": ch_not["tip_hash"], "tip_height": 749500, "type": "seallink-notary/1"}
    na_env = sl.sign_envelope(na_p, [not_k["sk"]])
    bad_na_tx = _h32("bad-na-04")
    ch_not["txs"][bad_na_tx] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x04, _h32("wrong-na-dig")).hex(), "outputs": {}}
    add("d17-mut-notary-wrong-0x04-commit-refuse", ["SL-CONT-008"], "notary_act", {"anchor_txid": bad_na_tx, "chain": ch_not, "notary": na_env}, "REFUSE", "CRED_ANCHOR_MISSING", "draft.17 (verify_notary_act L7236): 0x04 anchor tx with mismatched commitment refuses CRED_ANCHOR_MISSING.")
    na_ruling_p = {**na_p, "act_kind": "contract-ruling", "details": {"contract_id": sl.object_id(c_net_bad), "kind": "contract-ruling", "outcome": "upheld", "ruling_sha256": _h32("r-sha")}, "target_sha256": sl.object_id(c_net_bad)}
    add("d17-mut-notary-ruling-foreign-contract-refuse", ["SL-CONT-006"], "notary_act", {"anchor_txid": bad_na_tx, "chain": ch_not, "contract_obj": c_net_bad, "notary": sl.sign_envelope(na_ruling_p, [not_k["sk"]])}, "REFUSE", "CHAIN_MISMATCH", "draft.17 (verify_notary_act L7190): contract-ruling with foreign-network contract refuses CHAIN_MISMATCH.")

    rel_k = _kp("rel-anc")
    ch_not["names"]["id/rel-m"] = sv.make_name_history("id/rel-m", {"txid": _h32("rel-reg"), "vout": 0}, not_pol, {"link": {"release": rel_k["xonly"]}}, first_height=748000, update_height=749000)
    rel_art_id = {"digest": _h32("rel-art"), "scheme": "sha256"}
    rel_p = {"artifact_identity": rel_art_id, "genesis": GENESIS_MAIN, "issuer": {"name": "id/rel-m", "owner_policy": not_pol, "registration": {"txid": _h32("rel-reg"), "vout": 0}, "role_policy": {"m": 1, "pks": [rel_k["xonly"]]}}, "lifecycle": "eternal", "network": "main", "product_id": "pkg/demo", "release_seq": 1, "released_at": now0 - 60, "target_sha256": sl.artifact_target_id(rel_art_id), "type": "seallink-release/1", "version_str": "1.0.0"}
    rel_env = sl.sign_envelope(rel_p, [rel_k["sk"]])
    bad_rel_tx = _h32("bad-rel-09")
    ch_not["txs"][bad_rel_tx] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x09, _h32("wrong-rel-dig")).hex(), "outputs": {}}
    add("d17-mut-release-wrong-0x09-commit-refuse", ["SL-ARTF-001"], "release", {"anchor_txid": bad_rel_tx, "chain": ch_not, "release": rel_env}, "REFUSE", "CRED_ANCHOR_MISSING", "draft.17 (verify_release L8904): 0x09 anchor tx with mismatched commitment refuses CRED_ANCHOR_MISSING.", module="artifact-notarization")

    # 10.4 Remaining Cluster D stragglers (verify_origin_and_status end/cap foreign network, verify_ward_approvals rb_err_g & non-sig rerr, _try_open_0x0c 2 cont outputs, _check_0x10_at_h State-3 cap lockout & anchor_idx_c)
    for lbl_stf, is_end_f in [("end-foreign-net", True), ("cap-foreign-net", False)]:
        of_sf = rm._base_origin_fixture()
        stat_pol_sf = of_sf["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"]
        sf_tx = _h32(f"sf-{lbl_stf}-tx")
        if is_end_f:
            rec_sf = sl.sign_envelope({"basis_sha256": _h32("sf-eb"), "genesis": GENESIS_REG, "issued_at": 1795220000, "issuer": of_sf["origin_bundle"]["origin"]["payload"]["issuer"], "network": "regtest", "origin_id": of_sf["_origin_id"], "reason": "dematerialization", "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0}, "type": "seallink-end/1"}, [of_sf["_keys"]["reg_cred"]["sk"]])
            of_sf["origin_bundle"]["end_record"] = rec_sf
        else:
            rec_sf = sl.sign_envelope({"basis_sha256": _h32("sf-cb"), "genesis": GENESIS_REG, "issued_at": 1795220000, "issuer": of_sf["origin_bundle"]["origin"]["payload"]["issuer"], "network": "regtest", "next_status_policy": stat_pol_sf, "next_status_vout": 0, "origin_id": of_sf["_origin_id"], "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0}, "subject_new_owner_policy": {"kind": "key", "pk": _kp("sf-new-own")["comp"]}, "type": "seallink-capacity/1"}, [of_sf["_keys"]["reg_cred"]["sk"]])
            of_sf["origin_bundle"]["capacity_record"] = rec_sf
        of_sf["chain"]["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = sf_tx
        of_sf["chain"]["txs"][sf_tx] = {"confirmed_height": 750050, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(rec_sf)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(stat_pol_sf)}}}
        add(f"d17-mut-origin-status-{lbl_stf}-refuse", ["SL-ORIG-002"], "origin_status", {"chain": of_sf["chain"], "origin_bundle": of_sf["origin_bundle"], "trusted_origin_issuer_pins": of_sf["trusted_origin_issuer_pins"]}, "REFUSE", "CHAIN_MISMATCH", f"draft.17 (verify_origin_and_status): {lbl_stf} status record refuses CHAIN_MISMATCH.")

    # verify_ward_approvals: guardian with unverified origin (rb_err_g) & guardian missing link.grant (rerr != WIRE_SIGNATURE) -> GUARDIAN_INACTIVE
    for lbl_wa, kind_wa in [("guardian-rebound-unverified", "orig"), ("guardian-no-grant-role", "norole")]:
        of_wa = rm._base_origin_fixture()
        g1_pin_wa = of_wa["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]
        if kind_wa == "orig":
            of_wa["chain"]["names"]["id/parent-a"] = sv.make_name_history("id/parent-a", g1_pin_wa["registration"], g1_pin_wa["owner_policy"], {"link": {"grant": of_wa["_keys"]["g1_gr"]["xonly"], "origin": _h32("wa-unprov-orig")}}, first_height=748000, update_height=749000)
        else:
            of_wa["chain"]["names"]["id/parent-a"] = sv.make_name_history("id/parent-a", g1_pin_wa["registration"], g1_pin_wa["owner_policy"], {"link": {"notary": _kp("wa-not")["xonly"]}}, first_height=748000, update_height=749000)
        wa_s1 = sl.sign_guardian_envelope(
            {"expires_at": 1795400000, "genesis": GENESIS_MAIN, "guardian_context": {"event_class": "contract_assent", "origin_id": of_wa["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
             "issued_at": 1795220000, "network": "main", "nonce": _h32(f"wa-s1-{lbl_wa}"), "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
             "target_id": sl.object_id(of_wa["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
            [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_wa["_keys"]["g1_gr"]["sk"]], "slot": 1}],
        )
        add(f"d17-mut-ward-approvals-{lbl_wa}-refuse", ["SL-ORIG-006"], "assent", {"assent": wa_s1, "chain": of_wa["chain"], "contract": of_wa["contract"], "origin_bundle": of_wa["origin_bundle"], "trusted_origin_issuer_pins": of_wa["trusted_origin_issuer_pins"]}, "REFUSE", "GUARDIAN_INACTIVE", f"draft.17 (verify_ward_approvals): {lbl_wa} refuses GUARDIAN_INACTIVE.")

    # _try_open_0x0c: unknown 0x0c preimage with 2 matching recovery continuation outputs + 0x10 cancel before deadline -> ORIGIN_STATUS_INCOMPLETE (mutant cancels -> ADMIT_AUTONOMOUS!)
    rb_2c = bd11._build_autonomous_origin_rebind_fixture("unk-0c-2cont")
    rb_2c["chain"]["names"]["id/alice-v1"]["updates"].pop()
    unk_cid_2c = _h32("unk-preimage-0c")
    rec_sp_2c = _h32("unk-0c-2cont-tx")
    rb_2c["chain"]["txs"][rb_2c["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = rec_sp_2c
    rb_2c["chain"]["txs"][rec_sp_2c] = {
        "confirmed_height": 749650,
        "inputs": [rm.make_policy_input(rb_2c["_rec_seal_tx"], 0, rb_2c["_rec_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x0C, unk_cid_2c, reg_txid_hex=_h32("d17-mut-unk-2c-reg"), reg_vout=0).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rb_2c["_rec_pol"])}, "1": {"script_pubkey_hex": _spk_hex(rb_2c["_rec_pol"])}},
    }
    u_2c_prev = rb_2c["chain"]["names"]["id/alice-v1"]["updates"][-1]
    tx_2c_10 = _h32("unk-0c-2cont-10")
    op_2c_10 = sl.encode_opreturn(0x10, unk_cid_2c).hex()
    rb_2c["chain"]["names"]["id/alice-v1"]["updates"].append({"confirmed_height": 749660, "op": "NAME_UPDATE", "opreturn_hex": op_2c_10, "output_script_hex": u_2c_prev["output_script_hex"], "owner_policy": rb_2c["_b1_pol"], "prev_input": {"sighash_bytes": [0x01], "txid": u_2c_prev["txid"], "vout": 0, "witness_policy": rb_2c["_b1_pol"]}, "txid": tx_2c_10, "vout": 0})
    rb_2c["chain"]["txs"][tx_2c_10] = {"confirmed_height": 749660, "opreturn_hex": op_2c_10, "outputs": {}}
    add("d17-mut-0x0c-unknown-two-cont-outputs-refuse", ["SL-ORIG-015"], "origin_status", {"chain": rb_2c["chain"], "expect_recovery_burned": True, "origin_bundle": rb_2c["origin_bundle"], "trusted_origin_issuer_pins": rb_2c["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "D19-DEC-2B: Confirmed 0x0c spend with 2 continuation outputs (!= 1) burns recovery deterministically on chain (preserving B_1) even when 0x10 follows.")

    # _check_0x10_at_h: State-3 capacity lockout boundary (0x10 cancel at h_q == cap_confirmed_height ignored -> recovery promotes, vs h_q == cap_confirmed_height - 1 cancels!)
    for lbl_s3, cap_h_s3, want_out_s3 in [("cancel-at-exact-cap-h-locked-out", 749950, "promoted"), ("cancel-before-cap-h-cancels", 749951, "cancelled_restored")]:
        of_s3 = rm._base_origin_fixture()
        stat_pol_s3 = of_s3["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"]
        rec_seal_s3 = of_s3["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
        rec_pol_s3 = rec_seal_s3["script_policy"]
        # Create recovery binding B_rec and open 0x0c at h=749900 (deadline=750044), 0x10 cancel at h=749950, capacity at cap_h_s3!
        b_rec_pol = {"kind": "key", "pk": _kp(f"s3-rec-{lbl_s3}")["comp"]}
        b_rec_reg = {"txid": _h32(f"s3-rec-reg-{lbl_s3}"), "vout": 0}
        of_s3["chain"]["names"]["id/child-leo-rec"] = sv.make_name_history("id/child-leo-rec", b_rec_reg, b_rec_pol, {"link": {"origin": of_s3["_origin_id"]}}, first_height=749850, update_height=749860)
        b_rec_obj = {
            "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/child-leo-rec",
            "network": "main", "next_recovery_policy": rec_pol_s3, "next_recovery_vout": 0, "origin_id": of_s3["_origin_id"],
            "owner_policy": b_rec_pol, "registration": b_rec_reg, "seq": 2,
            "supersedes_binding_id": sl.object_id(of_s3["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
        }
        b_rec_id = sl.object_id(b_rec_obj)
        of_s3["origin_bundle"]["recovery_bindings"] = [b_rec_obj]
        sp_0c_s3 = _h32(f"s3-0c-{lbl_s3}")
        of_s3["chain"]["txs"][rec_seal_s3["txid"]]["outputs"][str(rec_seal_s3["vout"])]["spent_by_txid"] = sp_0c_s3
        of_s3["chain"]["txs"][sp_0c_s3] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(rec_seal_s3["txid"], rec_seal_s3["vout"], rec_pol_s3)], "opreturn_hex": rm.encode_0c(b_rec_obj).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol_s3)}}}
        # Add 0x10 cancel on id/child-leo at h=749950
        u_leo_p = of_s3["chain"]["names"]["id/child-leo"]["updates"][-1]
        tx_10_s3 = _h32(f"s3-10-{lbl_s3}")
        op_10_s3 = sl.encode_opreturn(0x10, b_rec_id).hex()
        of_s3["chain"]["names"]["id/child-leo"]["updates"].append({"block_time": 1795220000, "confirmed_height": 749950, "op": "NAME_UPDATE", "opreturn_hex": op_10_s3, "output_script_hex": u_leo_p["output_script_hex"], "owner_policy": u_leo_p["owner_policy"], "prev_input": {"sighash_bytes": [0x01], "txid": u_leo_p["txid"], "vout": 0, "witness_policy": u_leo_p["owner_policy"]}, "txid": tx_10_s3, "vout": 0})
        of_s3["chain"]["txs"][tx_10_s3] = {"confirmed_height": 749950, "opreturn_hex": op_10_s3, "outputs": {}}
        # Add capacity_record at cap_h_s3 + handover transfer at h=750060 (after 0x0c deadline 750044) so State-3 unlocks into ADMIT_AUTONOMOUS!
        adult_pol_s3 = {"kind": "key", "pk": _kp(f"s3-adult-{lbl_s3}")["comp"]}
        cap_s3 = sl.sign_envelope({"basis_sha256": _h32(f"s3-cb-{lbl_s3}"), "genesis": GENESIS_MAIN, "issued_at": 1795220000, "issuer": of_s3["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main", "next_status_policy": stat_pol_s3, "next_status_vout": 0, "origin_id": of_s3["_origin_id"], "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0}, "subject_new_owner_policy": adult_pol_s3, "type": "seallink-capacity/1"}, [of_s3["_keys"]["reg_cred"]["sk"]])
        cap_tx_s3 = _h32(f"s3-cap-tx-{lbl_s3}")
        of_s3["chain"]["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_tx_s3
        of_s3["chain"]["txs"][cap_tx_s3] = {"confirmed_height": cap_h_s3, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_s3)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(stat_pol_s3)}}}
        of_s3["origin_bundle"]["capacity_record"] = cap_s3
        for nm_ho_s3 in ("id/child-leo", "id/child-leo-rec"):
            u_ho_prev = of_s3["chain"]["names"][nm_ho_s3]["updates"][-1]
            xfer_s3 = _h32(f"s3-ho-xf-{lbl_s3}-{nm_ho_s3}")
            ack_s3 = _h32(f"s3-ho-ak-{lbl_s3}-{nm_ho_s3}")
            out_ad_s3 = sv.make_name_history(nm_ho_s3, {"txid": _h32("d"), "vout": 0}, adult_pol_s3, {"link": {"origin": of_s3["_origin_id"]}}, first_height=748000, update_height=750060)["updates"][-1]["output_script_hex"]
            of_s3["chain"]["names"][nm_ho_s3]["updates"].append({"block_time": 1795220200, "confirmed_height": 750060, "op": "NAME_UPDATE", "output_script_hex": out_ad_s3, "owner_policy": adult_pol_s3, "prev_input": {"sighash_bytes": [0x01], "txid": u_ho_prev["txid"], "vout": 0, "witness_policy": u_ho_prev["owner_policy"]}, "txid": xfer_s3, "vout": 0})
            of_s3["chain"]["names"][nm_ho_s3]["updates"].append({"block_time": 1795220300, "confirmed_height": 750070, "op": "NAME_UPDATE", "output_script_hex": out_ad_s3, "owner_policy": adult_pol_s3, "prev_input": {"sighash_bytes": [0x01], "txid": xfer_s3, "vout": 0, "witness_policy": adult_pol_s3}, "txid": ack_s3, "vout": 0})
        add(f"d17-mut-0x10-state3-{lbl_s3}", ["SL-ORIG-015"], "origin_status", {"chain": of_s3["chain"], "expect_recovery_outcome": want_out_s3, "origin_bundle": of_s3["origin_bundle"], "trusted_origin_issuer_pins": of_s3["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, f"draft.17 (_check_0x10_at_h L5242): State-3 capacity lockout boundary {lbl_s3} yields {want_out_s3}.")

    # _check_0x10_at_h L5241 (h_q <= h_emancipated vs <): Same-block emancipation handover AND 0x10 cancel at exact h_q == h_emancipated == 750000 -> locked out -> recovery promotes!
    # D28P2-FORK-5 (H-S3-02): emancipation voids a recovery opened before it, so this recovery opens in the emancipation block itself.
    of_s3e = rm._base_origin_fixture()
    stat_pol_s3e = of_s3e["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"]
    rec_seal_s3e = of_s3e["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    rec_pol_s3e = rec_seal_s3e["script_policy"]
    b_rec_pol_e = {"kind": "key", "pk": _kp("s3e-rec")["comp"]}
    b_rec_reg_e = {"txid": _h32("s3e-rec-reg"), "vout": 0}
    of_s3e["chain"]["names"]["id/child-leo-rec"] = sv.make_name_history("id/child-leo-rec", b_rec_reg_e, b_rec_pol_e, {"link": {"origin": of_s3e["_origin_id"]}}, first_height=749850, update_height=749860)
    b_rec_obj_e = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/child-leo-rec",
        "network": "main", "next_recovery_policy": rec_pol_s3e, "next_recovery_vout": 0, "origin_id": of_s3e["_origin_id"],
        "owner_policy": b_rec_pol_e, "registration": b_rec_reg_e, "seq": 2,
        "supersedes_binding_id": sl.object_id(of_s3e["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
    }
    b_rec_id_e = sl.object_id(b_rec_obj_e)
    of_s3e["origin_bundle"]["recovery_bindings"] = [b_rec_obj_e]
    sp_0c_e = _h32("s3e-0c")
    of_s3e["chain"]["txs"][rec_seal_s3e["txid"]]["outputs"][str(rec_seal_s3e["vout"])]["spent_by_txid"] = sp_0c_e
    of_s3e["chain"]["txs"][sp_0c_e] = {"confirmed_height": 750000, "inputs": [rm.make_policy_input(rec_seal_s3e["txid"], rec_seal_s3e["vout"], rec_pol_s3e)], "opreturn_hex": rm.encode_0c(b_rec_obj_e).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol_s3e)}}}
    adult_pol_e = {"kind": "key", "pk": _kp("s3e-adult")["comp"]}
    cap_e = sl.sign_envelope({"basis_sha256": _h32("s3e-cb"), "genesis": GENESIS_MAIN, "issued_at": 1795220000, "issuer": of_s3e["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main", "next_status_policy": stat_pol_s3e, "next_status_vout": 0, "origin_id": of_s3e["_origin_id"], "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0}, "subject_new_owner_policy": adult_pol_e, "type": "seallink-capacity/1"}, [of_s3e["_keys"]["reg_cred"]["sk"]])
    cap_tx_e = _h32("s3e-cap-tx")
    of_s3e["chain"]["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_tx_e
    of_s3e["chain"]["txs"][cap_tx_e] = {"confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_e)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(stat_pol_s3e)}}}
    of_s3e["origin_bundle"]["capacity_record"] = cap_e
    # On id/child-leo: xfer at 749980, ack at 750000 (h_emancipated == 750000), AND 0x10 cancel in exact same block 750000!
    u_leo_e0 = of_s3e["chain"]["names"]["id/child-leo"]["updates"][-1]
    out_ad_e = sv.make_name_history("id/child-leo", {"txid": _h32("d"), "vout": 0}, adult_pol_e, {"link": {"origin": of_s3e["_origin_id"]}}, first_height=748000, update_height=750000)["updates"][-1]["output_script_hex"]
    xf_e, ak_e, c10_e = _h32("s3e-xf"), _h32("s3e-ak"), _h32("s3e-10")
    op_10_e = sl.encode_opreturn(0x10, b_rec_id_e).hex()
    of_s3e["chain"]["names"]["id/child-leo"]["updates"].extend([
        {"block_time": 1795220100, "confirmed_height": 749980, "op": "NAME_UPDATE", "output_script_hex": out_ad_e, "owner_policy": adult_pol_e, "prev_input": {"sighash_bytes": [0x01], "txid": u_leo_e0["txid"], "vout": 0, "witness_policy": u_leo_e0["owner_policy"]}, "txid": xf_e, "vout": 0},
        {"block_time": 1795220200, "confirmed_height": 750000, "op": "NAME_UPDATE", "output_script_hex": out_ad_e, "owner_policy": adult_pol_e, "prev_input": {"sighash_bytes": [0x01], "txid": xf_e, "vout": 0, "witness_policy": adult_pol_e}, "txid": ak_e, "vout": 0},
        {"block_time": 1795220200, "confirmed_height": 750000, "op": "NAME_UPDATE", "opreturn_hex": op_10_e, "output_script_hex": out_ad_e, "owner_policy": adult_pol_e, "prev_input": {"sighash_bytes": [0x01], "txid": ak_e, "vout": 0, "witness_policy": adult_pol_e}, "txid": c10_e, "vout": 0},
    ])
    of_s3e["chain"]["txs"][c10_e] = {"confirmed_height": 750000, "opreturn_hex": op_10_e, "outputs": {}}
    of_s3e["chain"]["tip_height"] = 750200
    of_s3e["chain"]["tip_hash"] = _h32("s3e-tip")
    of_s3e["chain"]["best_header_height"] = 750200
    for _cp_e in of_s3e["chain"].get("comparison_peers", []):
        _cp_e["height"] = 750200
        _cp_e["hash_at_tip"] = of_s3e["chain"]["tip_hash"]
    add("d17-mut-0x10-same-block-as-emancipation-locked-out", ["SL-ORIG-015"], "origin_status", {"chain": of_s3e["chain"], "expect_recovery_outcome": "promoted", "origin_bundle": of_s3e["origin_bundle"], "trusted_origin_issuer_pins": of_s3e["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.17 (_check_0x10_at_h L5241): 0x10 cancel in exact same block as emancipation handover (h_q == h_emancipated) stays locked out so recovery promotes.")

    # _add_cand L5560 (cap_confirmed_height <= eff_start_lock) & L5562 (bt_lock >= opened_majority):
    # Truncated history on id/child-leo with first_error_height == eff_start_lock == 749950 during pending 0x0c recovery!
    # Unmutated (<= / >=): State-3 locked tail -> does NOT brick recovery -> promotes to id/child-leo-rec -> ADMIT_AUTONOMOUS!
    # Mutated (< / >): refuses ORIGIN_STATUS_INCOMPLETE!
    for lbl_tl, use_maj_tl in [("cap-eq-eff-start-lock", False), ("maj-eq-bt-lock", True)]:
        of_tl = rm._base_origin_fixture()
        stat_pol_tl = of_tl["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"]
        rec_seal_tl = of_tl["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
        rec_pol_tl = rec_seal_tl["script_policy"]
        b_rec_pol_tl = {"kind": "key", "pk": _kp(f"tl-rec-{lbl_tl}")["comp"]}
        b_rec_reg_tl = {"txid": _h32(f"tl-rec-reg-{lbl_tl}"), "vout": 0}
        adult_pol_tl = {"kind": "key", "pk": _kp(f"tl-adult-{lbl_tl}")["comp"]}
        of_tl["chain"]["names"]["id/child-leo-rec"] = sv.make_name_history("id/child-leo-rec", b_rec_reg_tl, b_rec_pol_tl, {"link": {"origin": of_tl["_origin_id"]}}, first_height=749850, update_height=749860)
        b_rec_obj_tl = {
            "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/child-leo-rec",
            "network": "main", "next_recovery_policy": rec_pol_tl, "next_recovery_vout": 0, "origin_id": of_tl["_origin_id"],
            "owner_policy": b_rec_pol_tl, "registration": b_rec_reg_tl, "seq": 2,
            "supersedes_binding_id": sl.object_id(of_tl["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
        }
        b_rec_id_tl = sl.object_id(b_rec_obj_tl)
        of_tl["origin_bundle"]["recovery_bindings"] = [b_rec_obj_tl]
        sp_0c_tl = _h32(f"tl-0c-{lbl_tl}")
        of_tl["chain"]["txs"][rec_seal_tl["txid"]]["outputs"][str(rec_seal_tl["vout"])]["spent_by_txid"] = sp_0c_tl
        of_tl["chain"]["txs"][sp_0c_tl] = {"block_time": 1795220000, "confirmed_height": 749900, "inputs": [rm.make_policy_input(rec_seal_tl["txid"], rec_seal_tl["vout"], rec_pol_tl)], "opreturn_hex": rm.encode_0c(b_rec_obj_tl).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol_tl)}}}
        # Truncate id/child-leo at exact first_error_height == 749950 (eff_start_lock = max(749950, 749900) = 749950)!
        of_tl["chain"]["names"]["id/child-leo"]["history_truncated"] = True
        of_tl["chain"]["names"]["id/child-leo"]["first_error_height"] = 749950
        # Put a dummy confirmed tx at height 749950 with exact block_time == 1795220050 so _block_time_at(749950) == 1795220050!
        of_tl["chain"]["txs"][_h32(f"tl-bt-{lbl_tl}")] = {"block_time": 1795220050, "confirmed_height": 749950, "outputs": {}}
        if not use_maj_tl:
            cap_tl = sl.sign_envelope({"basis_sha256": _h32("tl-cb"), "genesis": GENESIS_MAIN, "issued_at": 1795220000, "issuer": of_tl["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main", "next_status_policy": stat_pol_tl, "next_status_vout": 0, "origin_id": of_tl["_origin_id"], "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0}, "subject_new_owner_policy": adult_pol_tl, "type": "seallink-capacity/1"}, [of_tl["_keys"]["reg_cred"]["sk"]])
            cap_tx_tl = _h32("tl-cap-tx")
            of_tl["chain"]["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_tx_tl
            of_tl["chain"]["txs"][cap_tx_tl] = {"block_time": 1795220050, "confirmed_height": 749950, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_tl)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(stat_pol_tl)}}}
            of_tl["origin_bundle"]["capacity_record"] = cap_tl
            ho_pol_tl = adult_pol_tl
        else:
            # Reuse built-in opened_majority_unix & intended_owner_policy from _base_origin_fixture()!
            maj_u_tl = int(of_tl["origin_bundle"]["opened_majority_unix"])
            of_tl["chain"].setdefault("block_times", {})["749950"] = maj_u_tl
            of_tl["chain"]["txs"][_h32(f"tl-bt-{lbl_tl}")]["block_time"] = maj_u_tl
            of_tl["chain"]["tip_median_time_past"] = maj_u_tl + 100
            of_tl["chain"]["tip_header_time"] = maj_u_tl + 200
            of_tl["chain"]["tip_first_sight"] = maj_u_tl + 200
            of_tl["chain"]["now"] = maj_u_tl + 200
            of_tl["chain"]["credible_utc_interval"] = [maj_u_tl + 170, maj_u_tl + 230]
            ho_pol_tl = copy.deepcopy(of_tl["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"])
        u_ho_tl = of_tl["chain"]["names"]["id/child-leo-rec"]["updates"][-1]
        cur_oid_tl = sl.object_id(of_tl["origin_bundle"]["origin"]["payload"])
        out_ho_tl = sv.make_name_history("id/child-leo-rec", b_rec_reg_tl, ho_pol_tl, {"link": {"origin": cur_oid_tl}}, first_height=748000, update_height=750060)["updates"][-1]["output_script_hex"]
        xf_tl, ak_tl = _h32(f"tl-xf-{lbl_tl}"), _h32(f"tl-ak-{lbl_tl}")
        ho_bt_base = int(of_tl["chain"]["tip_median_time_past"]) - 50
        of_tl["chain"]["names"]["id/child-leo-rec"]["updates"].extend([
            {"block_time": ho_bt_base, "confirmed_height": 750060, "op": "NAME_UPDATE", "output_script_hex": out_ho_tl, "owner_policy": ho_pol_tl, "prev_input": {"sighash_bytes": [0x01], "txid": u_ho_tl["txid"], "vout": 0, "witness_policy": u_ho_tl["owner_policy"]}, "txid": xf_tl, "vout": 0},
            {"block_time": ho_bt_base + 10, "confirmed_height": 750070, "op": "NAME_UPDATE", "output_script_hex": out_ho_tl, "owner_policy": ho_pol_tl, "prev_input": {"sighash_bytes": [0x01], "txid": xf_tl, "vout": 0, "witness_policy": ho_pol_tl}, "txid": ak_tl, "vout": 0},
        ])
        rm.sync_chain_tip(of_tl["chain"], height=750100, tip_hash=_h32(f"tl-tip-{lbl_tl}"))
        # D19-DEC-3B: state3_locked_tail truncation waiver REMOVED -> truncated history inside pending_rec window ALWAYS refuses ORIGIN_STATUS_INCOMPLETE!
        inp_tl: dict[str, Any] = {"chain": of_tl["chain"], "origin_bundle": of_tl["origin_bundle"], "trusted_origin_issuer_pins": of_tl["trusted_origin_issuer_pins"]}
        add(f"d17-mut-state3-truncated-tail-{lbl_tl}-refuse", ["SL-ORIG-015"], "origin_status", inp_tl, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", f"D19-DEC-3B: Truncated ward history inside pending_rec window ({lbl_tl}) MUST ALWAYS fail closed ORIGIN_STATUS_INCOMPLETE (zero State-3 truncation waivers).")


def _add_section11_cluster_e(add: Callable[..., None]) -> None:
    """Section 11 (Cluster E): 0x14 reorg-skip & vout1 liveness, handover _auth_cp, Mode-3 _target_sid, artifact ticket, Tier-2 SPV."""
    # 11.1 verify_log_checkpoint: expected_log_id mismatch + reorg-skip (missing/bad-wire/wrong-lid/unconfirmed/bad-proof/equivocation) + vout1 spent
    eco_e = bd11._build_log_ecosystem("e11-cp", with_4_checkpoints=True)
    add(
        "d17-mut-log-cp-expected-log-id-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": eco_e["chain_at_cp1"], "checkpoint": eco_e["cp1_env"], "checkpoint_txid": eco_e["cp1_tx"], "expected_log_id": _h32("wrong-expected-lid")},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.17 (verify_log_checkpoint L7772): Mismatched expected_log_id refuses CHAIN_FRAME_INVALID.",
    )
    # vout1 spent by confirmed non-maturing tx on head checkpoint -> CHAIN_FRAME_INVALID
    ch_v1s = copy.deepcopy(eco_e["chain_at_cp1"])
    v1_spend_tx = _h32("e11-v1-spent")
    ch_v1s["txs"][eco_e["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = v1_spend_tx
    ch_v1s["txs"][v1_spend_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(eco_e["cp1_tx"], 1, eco_e["seal_pol"])], "outputs": {}}
    add(
        "d17-mut-log-cp-head-vout1-spent-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_v1s, "checkpoint": eco_e["cp1_env"], "checkpoint_txid": eco_e["cp1_tx"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.17 (_check_vout1_liveness L7873): Head checkpoint with confirmed non-maturing vout1 spend refuses CHAIN_FRAME_INVALID.",
    )
    # Reorg-skip on orphaned journal head: jump seq 1 (orphaned) -> seq 2 with 6 failure variants + equivocation LOG_COMPROMISED!
    orph_bh = _h32("e11-orphaned-blk")
    def _mk_reorg_journal(cp1_sid_override: str | None = None) -> dict[str, Any]:
        return {
            "journal_id": _h32("e11-reorg-j"),
            "log_heads": {
                eco_e["log_id"]: {
                    "block_hash": orph_bh,
                    "checkpoint_object_id": eco_e["cp1_oid"],
                    "checkpoint_state_id": cp1_sid_override or eco_e["cp1_sid"],
                    "checkpoint_txid": _h32("e11-orph-cp1-tx"),
                    "checkpoints_peaks": [],
                    "checkpoints_root": eco_e["cp1_env"]["payload"]["checkpoints_root"],
                    "confirmed_height": 749990,
                    "cumulative_entries_count": eco_e["cp1_env"]["payload"]["cumulative_entries_count"],
                    "denials_root": eco_e["cp1_env"]["payload"]["denials_root"],
                    "issuer_name": eco_e["iss_name"],
                    "issuer_registration": eco_e["iss_reg"],
                    "log_root_height": 749200,
                    "max_seq": 1,
                    "role": "notary",
                    "terminal": False,
                }
            },
        }
    good_rpr = {"hashes": [], "leaf_index": 0, "tree_size": 1}
    # verify_log_checkpoint L7739: Existing journal log_head with mismatched role ("release" vs "notary") refuses CHAIN_FRAME_INVALID (mutant ADMITS!)
    j_bad_role_lh = {
        "journal_id": _h32("e11-bad-role-j"),
        "log_heads": {
            eco_e["log_id"]: {
                "block_hash": eco_e["chain_at_cp2"]["txs"][eco_e["cp1_tx"]]["block_hash"],
                "checkpoint_object_id": eco_e["cp1_oid"],
                "checkpoint_state_id": eco_e["cp1_sid"],
                "checkpoint_txid": eco_e["cp1_tx"],
                "checkpoints_peaks": [],
                "checkpoints_root": eco_e["cp1_env"]["payload"]["checkpoints_root"],
                "confirmed_height": eco_e["chain_at_cp2"]["txs"][eco_e["cp1_tx"]]["confirmed_height"],
                "cumulative_entries_count": eco_e["cp1_env"]["payload"]["cumulative_entries_count"],
                "denials_root": eco_e["cp1_env"]["payload"]["denials_root"],
                "issuer_name": eco_e["iss_name"],
                "issuer_registration": eco_e["iss_reg"],
                "log_root_height": 749200,
                "max_seq": 1,
                "role": "release",
                "terminal": False,
            }
        },
    }
    add("d17-mut-log-cp-journal-head-role-mismatch-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp2"], "checkpoint": eco_e["cp2_env"], "checkpoint_txid": eco_e["cp2_tx"], "journal": j_bad_role_lh}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (verify_log_checkpoint L7739): Journal log_head with mismatched role refuses CHAIN_FRAME_INVALID.")
    # (a) Missing reorg_prev_checkpoint -> CHAIN_FRAME_INVALID
    add("d17-mut-log-reorg-missing-prev-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp2"], "checkpoint": eco_e["cp2_env"], "checkpoint_txid": eco_e["cp2_tx"], "journal": _mk_reorg_journal()}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (verify_log_checkpoint L7922): Orphaned head seq jump omitting reorg_prev_checkpoint refuses CHAIN_FRAME_INVALID.")
    # (b) Unparseable reorg_prev_checkpoint -> CHAIN_FRAME_INVALID
    add("d17-mut-log-reorg-bad-wire-prev-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp2"], "checkpoint": eco_e["cp2_env"], "checkpoint_txid": eco_e["cp2_tx"], "journal": _mk_reorg_journal(), "reorg_prev_checkpoint": {"bad": 1}, "reorg_prev_checkpoint_txid": eco_e["cp1_tx"], "reorg_prev_checkpoints_proof": good_rpr}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (verify_log_checkpoint L7925): Malformed reorg_prev_checkpoint refuses CHAIN_FRAME_INVALID.")
    # (c) Wrong seq on reorg_prev_checkpoint (cp3 seq=3, orphaned head max_seq=1 with cp2_sid, valid cp2-in-cp3 RFC9162 proof!) -> CHAIN_FRAME_INVALID (mutant ADMITS!)
    cp2_in_cp3_rpr = {"hashes": [sl.ckpt_leaf(1, eco_e["cp1_sid"]).hex()], "leaf_index": 1, "tree_size": 2}
    add("d17-mut-log-reorg-wrong-seq-prev-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp3"], "checkpoint": eco_e["cp3_env"], "checkpoint_txid": eco_e["cp3_tx"], "journal": _mk_reorg_journal(cp1_sid_override=eco_e["cp2_sid"]), "reorg_prev_checkpoint": eco_e["cp2_env"], "reorg_prev_checkpoint_txid": eco_e["cp2_tx"], "reorg_prev_checkpoints_proof": cp2_in_cp3_rpr}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (verify_log_checkpoint L7928): reorg_prev_checkpoint with seq=2 != ex_head.max_seq=1 refuses CHAIN_FRAME_INVALID even with valid cp2-in-cp3 proof.")
    # (d) reorg_prev_checkpoint fails verification (wrong txid) -> CHAIN_FRAME_INVALID
    add("d17-mut-log-reorg-unverified-prev-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp2"], "checkpoint": eco_e["cp2_env"], "checkpoint_txid": eco_e["cp2_tx"], "journal": _mk_reorg_journal(), "reorg_prev_checkpoint": eco_e["cp1_env"], "reorg_prev_checkpoint_txid": _h32("missing-tx"), "reorg_prev_checkpoints_proof": good_rpr}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (verify_log_checkpoint L7943): Unverified reorg_prev_checkpoint tx refuses CHAIN_FRAME_INVALID.")
    # (e) Bad RFC 9162 proof (wrong tree_size) -> CHAIN_FRAME_INVALID
    add("d17-mut-log-reorg-bad-proof-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp2"], "checkpoint": eco_e["cp2_env"], "checkpoint_txid": eco_e["cp2_tx"], "journal": _mk_reorg_journal(), "reorg_prev_checkpoint": eco_e["cp1_env"], "reorg_prev_checkpoint_txid": eco_e["cp1_tx"], "reorg_prev_checkpoints_proof": {"hashes": [], "leaf_index": 0, "tree_size": 2}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (verify_log_checkpoint L7956): Invalid reorg_prev_checkpoints_proof refuses CHAIN_FRAME_INVALID.")
    # (f) Valid proof, differing checkpoint_state_id from orphaned head -> LOG_COMPROMISED + closure written!
    add("d17-mut-log-reorg-equivocation-log-compromised-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp2"], "checkpoint": eco_e["cp2_env"], "checkpoint_txid": eco_e["cp2_tx"], "expect_closure_written": True, "journal": _mk_reorg_journal(cp1_sid_override=_h32("forged-orph-sid")), "reorg_prev_checkpoint": eco_e["cp1_env"], "reorg_prev_checkpoint_txid": eco_e["cp1_tx"], "reorg_prev_checkpoints_proof": good_rpr}, "REFUSE", "LOG_COMPROMISED", "draft.17 (verify_log_checkpoint L7968): Orphaned head checkpoint_state_id mismatch on winning fork closes log LOG_COMPROMISED.")
    # (g) Valid proof, identical checkpoint_state_id -> ADMIT!
    add("d17-mut-log-reorg-same-state-id-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": eco_e["chain_at_cp2"], "checkpoint": eco_e["cp2_env"], "checkpoint_txid": eco_e["cp2_tx"], "journal": _mk_reorg_journal(), "reorg_prev_checkpoint": eco_e["cp1_env"], "reorg_prev_checkpoint_txid": eco_e["cp1_tx"], "reorg_prev_checkpoints_proof": good_rpr}, "ADMIT", None, "draft.17 (verify_log_checkpoint L7968): Orphaned head matching winning-fork checkpoint_state_id admits cleanly.")

    # 11.2 _auth_cp (all handover predecessor & seq checks in verify_log_fraud) + _target_sid (state_seq <=, h_0_g > h_b, Mode-3 prev_log_outpoint)
    ho_m = bd14._mk_handover_log_chain("e11-ho")
    eco_ho = ho_m["eco0"]
    # Build valid Mode-2 illegal_reversion fraud base across L0 -> L2 so we can mutate cp_a / cp_b / cp_prev cleanly!
    def _mk_ho_fraud_base(tag: str) -> dict[str, Any]:
        h_f = bd14._mk_handover_log_chain(f"e11-f-{tag}")
        e_f = h_f["eco0"]
        ch_f = copy.deepcopy(h_f["chain"])
        # Re-emit cp2 on L2 with forged SMT leaf that reverts rev1 (state_seq 1 -> state_seq 1 distinct record -> hits rbp["state_seq"] <= rp["state_seq"]!)
        bad_rev_same_seq_p = {**e_f["rev1_env"]["payload"], "issued_at": int(e_f["rev1_env"]["payload"]["issued_at"]) + 1, "state_seq": 1}
        bad_rev_same_seq = sl.sign_envelope(bad_rev_same_seq_p, [e_f["iss_role"]["sk"]])
        kv_bad_s = {e_f["denial_key"]: sl.content_addr(bad_rev_same_seq)}
        l2_cp2_p_f = {**h_f["l2_cp2_env"]["payload"], "denials_root": sl.smt_root(kv_bad_s)}
        l2_cp2_env_f = sl.sign_envelope(l2_cp2_p_f, [e_f["iss_role"]["sk"]])
        ch_f["txs"][h_f["l2_cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l2_cp2_env_f)).hex()
        return {
            "ho": h_f, "eco": e_f, "chain": ch_f, "l2_cp2_env": l2_cp2_env_f, "bad_rec": bad_rev_same_seq, "kv_bad": kv_bad_s,
            "fraud": {
                "cp_a": h_f["l0_term_env"], "cp_a_txid": h_f["l0_term_tx"],
                "cp_b": l2_cp2_env_f, "cp_b_txid": h_f["l2_cp2_tx"],
                "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": h_f["l2_gen_op"], "log_id": h_f["l2_lid"],
                "network": "main", "predecessor_chain": h_f["pred_chain_for_l2"],
                "predecessor_log_id": h_f["l1_lid"], "rec_a": e_f["rev1_env"],
                "rec_b": bad_rev_same_seq, "role": "notary",
                "smt_proof_a": sl.smt_prove(e_f["kv3"], e_f["denial_key"]),
                "smt_proof_b": sl.smt_prove(kv_bad_s, e_f["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        }
    # (a) _target_sid L8279 (revocation_omission): distinct validly-signed rec_b with state_seq == rev.state_seq (1 <= 1) proves Mode-2a fraud -> ADMIT (mutant < -> REFUSE CHAIN_FRAME_INVALID!)
    eco_ro = bd11._build_log_ecosystem("e11-ro-sameseq", with_4_checkpoints=True)
    ch_ro = copy.deepcopy(eco_ro["chain"])
    alt_rev_same_seq = sl.sign_envelope({**eco_ro["rev1_env"]["payload"], "issued_at": int(eco_ro["rev1_env"]["payload"]["issued_at"]) + 1, "state_seq": 1}, [eco_ro["iss_role"]["sk"]])
    kv_ro_bad = {eco_ro["denial_key"]: sl.content_addr(alt_rev_same_seq)}
    cp4_ro_p = {**eco_ro["cp4_env"]["payload"], "denials_root": sl.smt_root(kv_ro_bad)}
    cp4_ro = sl.sign_envelope(cp4_ro_p, [eco_ro["iss_role"]["sk"]])
    ch_ro["txs"][eco_ro["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_ro)).hex()
    cp3_in_cp4_pf = sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, eco_ro["cp1_sid"]), sl.ckpt_leaf(2, eco_ro["cp2_sid"]), sl.ckpt_leaf(3, eco_ro["cp3_sid"])], 2)
    add(
        "d17-mut-fraud-rec-b-same-state-seq-admit",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": ch_ro,
            "fraud": {
                "batch_proof": eco_ro["b3_proof"],
                "checkpoints_proof": cp3_in_cp4_pf,
                "cp_a": eco_ro["cp3_env"], "cp_a_txid": eco_ro["cp3_tx"],
                "cp_b": cp4_ro, "cp_b_txid": eco_ro["cp4_tx"],
                "fraud_mode": "revocation_omission", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_ro["gen_op"], "log_id": eco_ro["log_id"],
                "network": "main", "rec_b": alt_rev_same_seq, "revocation": eco_ro["rev1_env"],
                "role": "notary", "smt_proof": sl.smt_prove(kv_ro_bad, eco_ro["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("e11-f-seq-j")},
        },
        "ADMIT",
        None,
        "draft.17 (_target_sid L8279): Mode-2a revocation_omission with distinct validly-signed rec_b sharing exact state_seq == rev.state_seq proves fraud (kills <= vs <).",
    )

    # (b) _auth_cp: cp_a wrong network/role -> CHAIN_FRAME_INVALID
    fb_net = _mk_ho_fraud_base("bad-net")
    fb_net["fraud"]["cp_a"] = sl.sign_envelope({**fb_net["ho"]["l0_term_env"]["payload"], "genesis": GENESIS_REG, "network": "regtest"}, [fb_net["eco"]["iss_role"]["sk"]])
    add("d17-mut-auth-cp-foreign-net-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_net["chain"], "expect_zero_closures": True, "fraud": fb_net["fraud"], "journal": {"journal_id": _h32("e11-f-net-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8096): cp_a on foreign network refuses CHAIN_FRAME_INVALID.")

    # (c) _auth_cp: cp_b with mismatched genesis_seal_outpoint -> CHAIN_FRAME_INVALID
    fb_gen = _mk_ho_fraud_base("bad-gen")
    fb_gen["fraud"]["cp_b"] = sl.sign_envelope({**fb_gen["l2_cp2_env"]["payload"], "genesis_seal_outpoint": {"txid": _h32("wrong-gen-op"), "vout": 0}}, [fb_gen["eco"]["iss_role"]["sk"]])
    add("d17-mut-auth-cp-wrong-gen-op-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_gen["chain"], "expect_zero_closures": True, "fraud": fb_gen["fraud"], "journal": {"journal_id": _h32("e11-f-gen-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8114): cp_b with mismatched genesis_seal_outpoint refuses CHAIN_FRAME_INVALID.")

    # (d) _auth_cp (allow_predecessor): cp_a with different actor registration -> CHAIN_FRAME_INVALID
    fb_act = _mk_ho_fraud_base("bad-act")
    bad_iss_p = {**fb_act["ho"]["l0_term_env"]["payload"]["issuer"], "registration": {"txid": _h32("other-iss-reg"), "vout": 0}}
    fb_act["fraud"]["cp_a"] = sl.sign_envelope({**fb_act["ho"]["l0_term_env"]["payload"], "issuer": bad_iss_p}, [fb_act["eco"]["iss_role"]["sk"]])
    add("d17-mut-auth-cp-pred-diff-actor-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_act["chain"], "expect_zero_closures": True, "fraud": fb_act["fraud"], "journal": {"journal_id": _h32("e11-f-act-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8118): Predecessor cp_a with different actor registration refuses CHAIN_FRAME_INVALID.")

    # (e) _auth_cp (allow_predecessor): cp_a with wrong genesis_seal_outpoint vs pred_cps_by_lid -> CHAIN_FRAME_INVALID
    fb_pgen = _mk_ho_fraud_base("bad-pgen")
    fb_pgen["fraud"]["cp_a"] = sl.sign_envelope({**fb_pgen["ho"]["l0_term_env"]["payload"], "genesis_seal_outpoint": {"txid": _h32("wrong-pred-gen"), "vout": 0}}, [fb_pgen["eco"]["iss_role"]["sk"]])
    add("d17-mut-auth-cp-pred-wrong-gen-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_pgen["chain"], "expect_zero_closures": True, "fraud": fb_pgen["fraud"], "journal": {"journal_id": _h32("e11-f-pgen-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8122): Predecessor cp_a with wrong genesis_seal_outpoint refuses CHAIN_FRAME_INVALID.")

    # (f) _auth_cp (allow_predecessor): cp_a on L0 with forged predecessor_log_id -> CHAIN_FRAME_INVALID
    fb_plid = _mk_ho_fraud_base("bad-plid")
    fb_plid["fraud"]["cp_a"] = sl.sign_envelope({**fb_plid["ho"]["l0_term_env"]["payload"], "predecessor_log_id": _h32("fake-plid")}, [fb_plid["eco"]["iss_role"]["sk"]])
    add("d17-mut-auth-cp-pred-wrong-plid-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_plid["chain"], "expect_zero_closures": True, "fraud": fb_plid["fraud"], "journal": {"journal_id": _h32("e11-f-plid-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8125): Predecessor cp_a with mismatched predecessor_log_id refuses CHAIN_FRAME_INVALID.")

    # (g) _auth_cp: cp_a unknown log_id (neither log_id nor pred) -> CHAIN_FRAME_INVALID
    fb_unk = _mk_ho_fraud_base("unk-lid")
    fb_unk["fraud"]["cp_a"] = sl.sign_envelope({**fb_unk["ho"]["l0_term_env"]["payload"], "log_id": _h32("unrelated-lid")}, [fb_unk["eco"]["iss_role"]["sk"]])
    add("d17-mut-auth-cp-unknown-lid-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_unk["chain"], "expect_zero_closures": True, "fraud": fb_unk["fraud"], "journal": {"journal_id": _h32("e11-f-unk-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8145): cp_a with unknown log_id refuses CHAIN_FRAME_INVALID.")

    # (h) _auth_cp: cp_a seq==1 with wrong prev_log_outpoint != cp_gen_op -> CHAIN_FRAME_INVALID
    fb_s1 = _mk_ho_fraud_base("seq1-prev")
    bad_s1_env = sl.sign_envelope({**fb_s1["ho"]["l1_cp1_env"]["payload"], "prev_log_outpoint": {"txid": _h32("not-l1-gen"), "vout": 0}}, [fb_s1["eco"]["iss_role"]["sk"]])
    bad_s1_tx = _h32("e11-bad-s1-tx")
    fb_s1["chain"]["txs"][bad_s1_tx] = {"confirmed_height": 750000, "inputs": [rm.make_policy_input(_h32("not-l1-gen"), 0, fb_s1["eco"]["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(bad_s1_env)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(fb_s1["eco"]["seal_pol"])}}}
    fb_s1["chain"]["txs"][_h32("not-l1-gen")] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(fb_s1["eco"]["seal_pol"])}}}
    fb_s1["fraud"]["cp_a"] = bad_s1_env
    fb_s1["fraud"]["cp_a_txid"] = bad_s1_tx
    add("d17-mut-auth-cp-seq1-wrong-prev-op-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_s1["chain"], "expect_zero_closures": True, "fraud": fb_s1["fraud"], "journal": {"journal_id": _h32("e11-f-s1-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8155): seq==1 checkpoint with prev_log_outpoint != genesis_seal_outpoint refuses CHAIN_FRAME_INVALID.")

    # (i) _auth_cp: cp_b seq==2 broken UTXO chain -> CHAIN_FRAME_INVALID
    fb_uc = _mk_ho_fraud_base("broken-utxo")
    fb_uc["chain"]["txs"][fb_uc["ho"]["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x09, _h32("not-0x14")).hex()
    add("d17-mut-auth-cp-broken-utxo-chain-refuse", ["SL-CONT-013"], "log_fraud", {"chain": fb_uc["chain"], "expect_zero_closures": True, "fraud": fb_uc["fraud"], "journal": {"journal_id": _h32("e11-f-uc-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_auth_cp L8161): Checkpoint with broken 0x14 UTXO chain back to genesis refuses CHAIN_FRAME_INVALID.")

    # (j) _target_sid Mode-3d (invalid_checkpoint_chain): cp_next.prev_log_outpoint != (cp_prev_txid, 1) -> CHAIN_FRAME_INVALID
    eco_m3 = bd11._build_log_ecosystem("e11-m3d", with_4_checkpoints=True)
    add(
        "d17-mut-fraud-mode3d-wrong-prev-outpoint-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": eco_m3["chain"], "expect_zero_closures": True,
            "fraud": {
                "cp_next": eco_m3["cp3_env"], "cp_next_txid": eco_m3["cp3_tx"],
                "cp_prev": eco_m3["cp1_env"], "cp_prev_txid": eco_m3["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_m3["gen_op"], "log_id": eco_m3["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("e11-m3d-j")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.17 (_target_sid L8561): Mode-3d invalid_checkpoint_chain with cp_next.prev_log_outpoint != (cp_prev_txid, 1) refuses CHAIN_FRAME_INVALID.",
    )
    # (k) _target_sid Mode-2 genesis-forged rec_b at exact h_0_g == h_b -> ADMIT
    eco_hg = bd11._build_log_ecosystem("e11-hg-eq")
    ch_hg = copy.deepcopy(eco_hg["chain_at_cp1"])
    stranger_hg = _kp("e11-hg-str-eq")
    forged_rec_hg = sl.sign_envelope({**eco_hg["rev1_env"]["payload"], "state_seq": 1}, [stranger_hg["sk"]])
    kv_hg = {eco_hg["denial_key"]: sl.content_addr(forged_rec_hg)}
    cp1_hg_p = {**eco_hg["cp1_env"]["payload"], "denials_root": sl.smt_root(kv_hg)}
    cp1_hg = sl.sign_envelope(cp1_hg_p, [eco_hg["iss_role"]["sk"]])
    ch_hg["txs"][eco_hg["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp1_hg)).hex()
    ch_hg["txs"][eco_hg["cp1_tx"]]["confirmed_height"] = 749990
    ch_hg["names"][eco_hg["iss_name"]]["updates"][0]["confirmed_height"] = 749990
    ch_hg["names"][eco_hg["iss_name"]]["updates"][1]["confirmed_height"] = 749990
    add(
        "d17-mut-fraud-genesis-rec-b-h0g-eq-hb-admit",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": ch_hg,
            "fraud": {
                "cp_b": cp1_hg, "cp_b_txid": eco_hg["cp1_tx"], "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_hg["gen_op"], "log_id": eco_hg["log_id"],
                "network": "main", "rec_b": forged_rec_hg, "role": "notary",
                "smt_proof_b": sl.smt_prove(kv_hg, eco_hg["denial_key"]), "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("e11-hg-j-eq")},
        },
        "ADMIT",
        None,
        "draft.17 (_target_sid L8393): Genesis forged rec_b at exact h_0_g == h_b proves Mode-2 fraud.",
    )

    # 11.3 verify_artifact_ticket (duplicate absent_by_actor -> TICKET_PROOF_INVALID)
    eco_tk1 = bd11._build_log_ecosystem("e11-tk1")
    eco_tk2 = bd11._build_log_ecosystem("e11-tk2")
    ch_tk_comb = copy.deepcopy(eco_tk1["chain_at_cp1"])
    ch_tk_comb["names"].update(copy.deepcopy(eco_tk2["chain_at_cp1"]["names"]))
    ch_tk_comb["txs"].update(copy.deepcopy(eco_tk2["chain_at_cp1"]["txs"]))
    gen2_op_tk = {"txid": _h32("e11-tk-gen2"), "vout": 0}
    lid2_tk = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco_tk1["iss_name"], eco_tk1["iss_reg"], gen2_op_tk)
    cp1_tk2_p = {**eco_tk1["cp1_env"]["payload"], "genesis_seal_outpoint": gen2_op_tk, "log_id": lid2_tk, "prev_log_outpoint": gen2_op_tk}
    cp1_tk2 = sl.sign_envelope(cp1_tk2_p, [eco_tk1["iss_role"]["sk"]])
    art_tk = eco_tk2["art"]
    tid_tk = eco_tk2["tid"]
    tkt_dup_abs = {
        "absent_notary_proofs": [
            {"head_checkpoint": eco_tk1["cp1_env"], "head_checkpoint_txid": eco_tk1["cp1_tx"], "log_id": eco_tk1["log_id"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")},
            {"head_checkpoint": cp1_tk2, "head_checkpoint_txid": _h32("e11-tk-cp2"), "log_id": lid2_tk, "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")},
        ],
        "artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{eco_tk2['item_id']}|*"),
            "batch_proof": eco_tk2["b1_proof"],
            "checkpoint": eco_tk2["cp1_env"],
            "checkpoint_txid": eco_tk2["cp1_tx"],
            "head_checkpoint": eco_tk2["cp1_env"],
            "head_checkpoint_txid": eco_tk2["cp1_tx"],
            "notary_act": eco_tk2["item_env"],
            "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*"),
        }],
        "target_sha256": tid_tk, "type": "seallink-ticket/1",
    }
    pol_tk = {
        "allow_reinstatement": True, "mode": "hardened", "quorum_m": 1, "required_claims": ["build/reproducible"],
        "trusted_notaries": [
            {"log_id": eco_tk2["log_id"], "notary_pin": eco_tk2["iss_pin"]},
            {"log_id": eco_tk1["log_id"], "notary_pin": eco_tk1["iss_pin"]},
        ],
    }
    add(
        "d17-mut-ticket-dup-absent-actor-refuse",
        ["SL-ARTF-003"],
        "artifact_ticket",
        {"chain": ch_tk_comb, "policy": pol_tk, "ticket": tkt_dup_abs},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.17 (verify_artifact_ticket L9183): Two absent_notary_proofs from the same notary actor refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # verify_artifact_ticket L9201: absent_notary_proof presenting a valid role="release" log checkpoint matching tn.log_id refuses TICKET_PROOF_INVALID (mutant ADMITS!)
    eco_rel_abs = bd11._build_log_ecosystem("e11-tk-rel-abs", role="release")
    ch_tk_rel = copy.deepcopy(eco_tk2["chain_at_cp1"])
    ch_tk_rel["names"].update(copy.deepcopy(eco_rel_abs["chain_at_cp1"]["names"]))
    ch_tk_rel["txs"].update(copy.deepcopy(eco_rel_abs["chain_at_cp1"]["txs"]))
    tkt_rel_abs = {
        "absent_notary_proofs": [
            {"head_checkpoint": eco_rel_abs["cp1_env"], "head_checkpoint_txid": eco_rel_abs["cp1_tx"], "log_id": eco_rel_abs["log_id"], "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*")},
        ],
        "artifact_identity": art_tk, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": tkt_dup_abs["notarizations"], "target_sha256": tid_tk, "type": "seallink-ticket/1",
    }
    pol_tk_rel = {
        "allow_reinstatement": True, "mode": "hardened", "quorum_m": 1, "required_claims": ["build/reproducible"],
        "trusted_notaries": [
            {"log_id": eco_tk2["log_id"], "notary_pin": eco_tk2["iss_pin"]},
            {"log_id": eco_rel_abs["log_id"], "notary_pin": eco_rel_abs["iss_pin"]},
        ],
    }
    add(
        "d17-mut-ticket-absent-proof-release-role-refuse",
        ["SL-ARTF-003"],
        "artifact_ticket",
        {"chain": ch_tk_rel, "policy": pol_tk_rel, "ticket": tkt_rel_abs},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.17 (verify_artifact_ticket L9201): absent_notary_proofs carrying a valid role='release' checkpoint refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 11.4 verify_tier2_name_history_page (all remaining sites!)
    def _mine_spv(pr: dict[str, Any], hdr: bytes) -> tuple[dict[str, Any], bytes]:
        mined = bd13._mine_regtest_hdr(65540, hdr[4:36], hdr[36:68], int.from_bytes(hdr[68:72], "little"))
        pr2 = {**pr, "block_hash": sl.dsha256(mined)[::-1].hex(), "block_header_hex": mined.hex()}
        return pr2, mined

    t2_k = _kp("e11-t2-own")
    t2_pol = {"kind": "key", "pk": t2_k["comp"]}
    t2_k2 = _kp("e11-t2-own2")
    t2_pol2 = {"kind": "key", "pk": t2_k2["comp"]}
    pr_fu, hdr_fu = _mine_spv(*bd11._build_synthetic_spv_proof("e11-t2-fu", t2_pol, [t2_k["sk"]], "id/e11-t2", "{}", block_height=100, op_kind="NAME_FIRSTUPDATE", header_version=65540, block_time=1795220100))
    fu_txid = sl.parse_raw_tx(bytes.fromhex(pr_fu["tx_hex"]))["txid"]
    fu_bhash_le = sl.dsha256(hdr_fu)
    pr_u2, hdr_u2 = _mine_spv(*bd11._build_synthetic_spv_proof("e11-t2-u2", t2_pol, [t2_k["sk"]], "id/e11-t2", "{}", block_height=101, op_kind="NAME_UPDATE", prev_raw_override=bytes.fromhex(pr_fu["tx_hex"]), header_version=65540, prev_block_hash_le=fu_bhash_le, block_time=1795220200))
    t2_reg = {"txid": fu_txid, "vout": 0}
    t2_hdrs = [{"header_hex": hdr_fu.hex(), "height": 100}, {"header_hex": hdr_u2.hex(), "height": 101}]
    t2_page_ok = bd13._mk_t2_page("id/e11-t2", [pr_fu, pr_u2], registration=t2_reg, headers=t2_hdrs)
    cw_2 = sum((1 << 256) // (sl.bits_to_target(int.from_bytes(bytes.fromhex(h["header_hex"])[72:76], "little")) + 1) for h in t2_hdrs[1:])
    # (a) minimum_chainwork exact == cw_2 (ADMIT) vs cw_2 + 1 (REFUSE) -> kills < vs <=!
    add("d17-mut-t2-min-chainwork-exact-admit", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "minimum_chainwork": cw_2, "page": t2_page_ok, "pinned_network": "regtest"}, "ADMIT", None, "draft.17 (verify_tier2_name_history_page L9371): Exact total_chainwork == minimum_chainwork admits cleanly.", module="artifact-notarization")
    add("d17-mut-t2-min-chainwork-plus1-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "minimum_chainwork": cw_2 + 1, "page": t2_page_ok, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9371): total_chainwork < minimum_chainwork refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (b) Non-dict trusted_checkpoint -> TICKET_PROOF_INVALID
    add("d17-mut-t2-nondict-checkpoint-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": t2_page_ok, "pinned_network": "regtest", "trusted_checkpoint": "not-a-dict"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9302): Non-dict trusted_checkpoint refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (c) Bad non-AuxPoW header PoW (corrupt nbits to impossible difficulty; align pr_bad_pow hash/header so ONLY PoW fails!) -> TICKET_PROOF_INVALID
    bad_pow_hdr = bytearray(hdr_fu)
    bad_pow_hdr[72:76] = (0x1D00FFFF).to_bytes(4, "little")
    pr_bad_pow = {**pr_fu, "block_hash": sl.dsha256(bytes(bad_pow_hdr))[::-1].hex(), "block_header_hex": bytes(bad_pow_hdr).hex()}
    p_bad_pow = bd13._mk_t2_page("id/e11-t2", [pr_bad_pow], registration=t2_reg, headers=[{"header_hex": bytes(bad_pow_hdr).hex(), "height": 100}])
    add("d17-mut-t2-bad-pow-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_bad_pow, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9339): Non-AuxPoW header failing PoW refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (d) Broken header prev_hash link (height gap 100 -> 102) -> TICKET_PROOF_INVALID
    p_gap_h = bd13._mk_t2_page("id/e11-t2", [pr_fu], registration=t2_reg, headers=[{"header_hex": hdr_fu.hex(), "height": 100}, {"header_hex": hdr_u2.hex(), "height": 102}])
    add("d17-mut-t2-header-height-gap-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_gap_h, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9351): Non-contiguous header height gap refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (e) expected_owner_policy kind=="branch" on Page 1 AND expected_cursor.owner_policy kind=="branch" on Page 2 -> CHAIN_SCRIPT_UNSUPPORTED
    br_pol_t2 = {"keys": sl.canonical_branch_pair(t2_k["comp"], t2_k2["comp"]), "kind": "branch", "template": "either_of_2"}
    add("d17-mut-t2-page1-branch-policy-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": br_pol_t2, "page": t2_page_ok, "pinned_network": "regtest"}, "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED", "draft.17 (verify_tier2_name_history_page L9280): Page 1 expected_owner_policy kind=='branch' refuses CHAIN_SCRIPT_UNSUPPORTED.", module="artifact-notarization")
    p_cont_ok = bd13._mk_t2_page("id/e11-t2", [pr_u2], registration=t2_reg, headers=[{"header_hex": hdr_fu.hex(), "height": 100}, {"header_hex": hdr_u2.hex(), "height": 101}], cursor_height=100, cursor_txid=fu_txid, cursor_vout=0, cursor_owner_policy=t2_pol)
    add("d17-mut-t2-page2-branch-cursor-policy-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_cursor": {"custody_broken": False, "entries_seen": 1, "height": 100, "last_block_hash": pr_fu["block_hash"], "name": "id/e11-t2", "owner_policy": br_pol_t2, "registration": t2_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": fu_txid, "vout": 0, "writer_verified": True}, "expected_owner_policy": t2_pol, "page": p_cont_ok, "pinned_network": "regtest"}, "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED", "draft.17 (verify_tier2_name_history_page L9427): Continuation expected_cursor.owner_policy kind=='branch' refuses CHAIN_SCRIPT_UNSUPPORTED.", module="artifact-notarization")
    # (f) Continuation page with valid expected_cursor matching pr_u2, but mismatched pp.cursor_height=99 -> TICKET_PROOF_INVALID (mutant ADMITS!)
    p_cont_badh = bd13._mk_t2_page("id/e11-t2", [pr_u2], registration=t2_reg, headers=[{"header_hex": hdr_u2.hex(), "height": 101}], cursor_height=99, cursor_txid=fu_txid, cursor_vout=0, cursor_owner_policy=t2_pol)
    add("d17-mut-t2-page2-cursor-txid-mismatch-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_cursor": {"custody_broken": False, "entries_seen": 1, "height": 100, "last_block_hash": pr_fu["block_hash"], "name": "id/e11-t2", "owner_policy": t2_pol, "registration": t2_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": fu_txid, "vout": 0, "writer_verified": True}, "expected_owner_policy": t2_pol, "page": p_cont_badh, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9423): Continuation cursor_height != expected_cursor.height refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (g) Continuation page with mismatched cursor_owner_policy -> TICKET_PROOF_INVALID
    p_cont_badcp = bd13._mk_t2_page("id/e11-t2", [pr_u2], registration=t2_reg, headers=[{"header_hex": hdr_u2.hex(), "height": 101}], cursor_height=100, cursor_txid=fu_txid, cursor_vout=0, cursor_owner_policy=t2_pol2)
    add("d17-mut-t2-page2-cursor-owner-pol-mismatch-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_cursor": {"custody_broken": False, "entries_seen": 1, "height": 100, "last_block_hash": pr_fu["block_hash"], "name": "id/e11-t2", "owner_policy": t2_pol, "registration": t2_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": fu_txid, "vout": 0, "writer_verified": True}, "expected_owner_policy": t2_pol, "page": p_cont_badcp, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9434): Continuation cursor_owner_policy != expected_cursor.owner_policy refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (h) Page 1 empty updates with has_more=False -> TICKET_PROOF_INVALID (D18-DEC-5)
    p_p1_empty = bd13._mk_t2_page("id/e11-t2", [], registration=t2_reg, headers=[{"header_hex": hdr_fu.hex(), "height": 100}], has_more=False)
    add("d17-mut-t2-page1-empty-no-more-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_p1_empty, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.18 (D18-DEC-5): Page 1 with empty updates and has_more=False MUST refuse TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (i) Update value violates name-value schema (bad link type) -> TICKET_PROOF_INVALID
    pr_badv, hdr_badv = _mine_spv(*bd11._build_synthetic_spv_proof("e11-t2-badv", t2_pol, [t2_k["sk"]], "id/e11-t2", '{"link":"bad"}', block_height=100, op_kind="NAME_FIRSTUPDATE", header_version=65540, block_time=1795220100))
    badv_txid = sl.parse_raw_tx(bytes.fromhex(pr_badv["tx_hex"]))["txid"]
    p_badv = bd13._mk_t2_page("id/e11-t2", [pr_badv], registration={"txid": badv_txid, "vout": 0}, headers=[{"header_hex": hdr_badv.hex(), "height": 100}])
    add("d17-mut-t2-bad-name-value-schema-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_badv, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9476): Owner-authored name value failing name-value schema refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (j) Update value violates SL-IDEN-003 owner/role key disjointness (link.grant == owner xonly) -> TICKET_PROOF_INVALID
    disj_val = sl.jcs_encode({"link": {"grant": t2_k["xonly"]}}).decode("utf-8")
    pr_disj, hdr_disj = _mine_spv(*bd11._build_synthetic_spv_proof("e11-t2-disj", t2_pol, [t2_k["sk"]], "id/e11-t2", disj_val, block_height=100, op_kind="NAME_FIRSTUPDATE", header_version=65540, block_time=1795220100))
    disj_txid = sl.parse_raw_tx(bytes.fromhex(pr_disj["tx_hex"]))["txid"]
    p_disj = bd13._mk_t2_page("id/e11-t2", [pr_disj], registration={"txid": disj_txid, "vout": 0}, headers=[{"header_hex": hdr_disj.hex(), "height": 100}])
    add("d17-mut-t2-disjointness-violation-refuse", ["SL-ARTF-005", "SL-IDEN-003"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_disj, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9478): Owner-authored name value reusing owner key in link.grant refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (k) Malformed SLNK OP_RETURN on authorized Tier-2 update -> TICKET_PROOF_INVALID
    bad_slnk_spk = b"\x6a\x05SLNK\x0b\x01\x00"
    pr_bslnk, hdr_bslnk = _mine_spv(*bd11._build_synthetic_spv_proof("e11-t2-bslnk", t2_pol, [t2_k["sk"]], "id/e11-t2", "{}", block_height=100, op_kind="NAME_FIRSTUPDATE", header_version=65540, block_time=1795220100, opreturns=[bad_slnk_spk]))
    bslnk_txid = sl.parse_raw_tx(bytes.fromhex(pr_bslnk["tx_hex"]))["txid"]
    p_bslnk = bd13._mk_t2_page("id/e11-t2", [pr_bslnk], registration={"txid": bslnk_txid, "vout": 0}, headers=[{"header_hex": hdr_bslnk.hex(), "height": 100}])
    add("d17-mut-t2-malformed-slnk-opreturn-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_bslnk, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9488): Malformed SLNK OP_RETURN on authorized Tier-2 update refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (l) Continuation page where last header height < expected_cursor.height (prev_h < prev_h_u) -> TICKET_PROOF_INVALID
    p_back_h = bd13._mk_t2_page("id/e11-t2", [], registration=t2_reg, headers=[{"header_hex": hdr_fu.hex(), "height": 99}], cursor_height=100, cursor_txid=fu_txid, cursor_vout=0, cursor_owner_policy=t2_pol)
    add("d17-mut-t2-tip-below-cursor-height-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_cursor": {"custody_broken": False, "entries_seen": 1, "height": 100, "last_block_hash": pr_fu["block_hash"], "name": "id/e11-t2", "owner_policy": t2_pol, "registration": t2_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": fu_txid, "vout": 0, "writer_verified": True}, "expected_owner_policy": t2_pol, "page": p_back_h, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9544): Continuation page whose tip height < cursor height refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (m) has_more=True without next_cursor when updates non-empty -> schema rejects WIRE_MEMBER
    p_no_nc = bd13._mk_t2_page("id/e11-t2", [pr_fu], registration=t2_reg, headers=[{"header_hex": hdr_fu.hex(), "height": 100}], has_more=True)
    add("d17-mut-t2-has-more-missing-next-cursor-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_no_nc, "pinned_network": "regtest"}, "REFUSE", "WIRE_MEMBER", "draft.17 (Tier2NameHistoryPage schema): has_more=True with updates but missing next_cursor refuses WIRE_MEMBER.", module="artifact-notarization")
    # (n) next_cursor.owner_policy spk mismatch vs verified_updates[-1] -> TICKET_PROOF_INVALID
    p_bad_nc_pol = bd13._mk_t2_page("id/e11-t2", [pr_fu], registration=t2_reg, headers=[{"header_hex": hdr_fu.hex(), "height": 100}], has_more=True, next_cursor={"custody_broken": False, "entries_seen": 1, "height": 100, "last_block_hash": pr_fu["block_hash"], "name": "id/e11-t2", "owner_policy": t2_pol2, "registration": t2_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": fu_txid, "vout": 0, "writer_verified": False})
    add("d17-mut-t2-next-cursor-pol-mismatch-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_owner_policy": t2_pol, "page": p_bad_nc_pol, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9559): next_cursor.owner_policy mismatch refuses TICKET_PROOF_INVALID.", module="artifact-notarization")
    # (o) Empty continuation page with mismatched next_cursor.txid -> TICKET_PROOF_INVALID
    p_emp_bad_nc = bd13._mk_t2_page("id/e11-t2", [], registration=t2_reg, headers=[{"header_hex": hdr_u2.hex(), "height": 101}], cursor_height=100, cursor_txid=fu_txid, cursor_vout=0, cursor_owner_policy=t2_pol, has_more=True, next_cursor={"custody_broken": False, "entries_seen": 1, "height": 100, "last_block_hash": pr_fu["block_hash"], "name": "id/e11-t2", "owner_policy": t2_pol, "registration": t2_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": _h32("wrong-nc-empty"), "vout": 0, "writer_verified": True})
    add("d17-mut-t2-empty-cont-next-cursor-mismatch-refuse", ["SL-ARTF-005"], "tier2_name_history", {"expected_cursor": {"custody_broken": False, "entries_seen": 1, "height": 100, "last_block_hash": pr_fu["block_hash"], "name": "id/e11-t2", "owner_policy": t2_pol, "registration": t2_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": fu_txid, "vout": 0, "writer_verified": True}, "expected_owner_policy": t2_pol, "page": p_emp_bad_nc, "pinned_network": "regtest"}, "REFUSE", "TICKET_PROOF_INVALID", "draft.17 (verify_tier2_name_history_page L9567): Empty continuation page with mismatched next_cursor refuses TICKET_PROOF_INVALID.", module="artifact-notarization")


def _add_section12_cluster_f(add: Callable[..., None]) -> None:
    """Section 12 (Cluster F): Target authority, FIDO2 recipient, _match_capability_where, contract seals, issuance anchor, sessions, migration, federation."""
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # 12.1 _check_target_authority (executor_ref.label != m_label, missing mailbox_bindings, origin_id mismatch!)
    # (a) executor_ref.label == "work", target == "mailbox:id/alice:personal" -> GRANT_TARGET_UNAUTHORIZED
    fx_lbl = rm._base_invocation_fixture()
    inv_lbl = copy.deepcopy(fx_lbl["invocation"]["payload"])
    inv_lbl["target"] = "mailbox:id/alice:personal"
    g_lbl_p = copy.deepcopy(fx_lbl["bundle"]["grants"][0]["payload"])
    g_lbl_p["capabilities"][0]["target"] = "mailbox:id/alice:personal"
    # Convert concrete executor to executor_ref with label="work" + holder manifest pointing to provider!
    g_lbl_p.pop("executor", None)
    g_lbl_p["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
    g_lbl = sl.sign_envelope(g_lbl_p, [fx_lbl["_keys"]["alice_gr"]["sk"]])
    gid_lbl = sl.object_id(g_lbl_p)
    prov_k_lbl = _kp("f12-prov-own")
    prov_pol_lbl = {"kind": "key", "pk": prov_k_lbl["comp"]}
    prov_reg_lbl = {"txid": _h32("f12-prov-reg"), "vout": 0}
    prov_pin_lbl = {"name": fx_lbl["executor_cfg"]["name"], "owner_policy": prov_pol_lbl, "registration": prov_reg_lbl}
    prov_man_lbl = {"network": "main", "owner": fx_lbl["executor_cfg"]["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://mail.example.org", "receipt_key": fx_lbl["executor_cfg"]["key"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    al_man_lbl = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": prov_pin_lbl, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    ch_lbl = copy.deepcopy(fx_lbl["chain"])
    ch_lbl["names"][fx_lbl["executor_cfg"]["name"]] = sv.make_name_history(fx_lbl["executor_cfg"]["name"], prov_reg_lbl, prov_pol_lbl, {"m": {"h": sl.content_addr(prov_man_lbl), "s": 1}}, first_height=748000, update_height=749000)
    ch_lbl["names"]["id/alice"] = sv.make_name_history("id/alice", fx_lbl["_alice_reg"], fx_lbl["_alice_owner_pol"], {"link": {"grant": fx_lbl["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man_lbl), "s": 1}}, first_height=748000, update_height=749000)
    itx_lbl = fx_lbl["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ch_lbl["txs"][itx_lbl]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_lbl)).hex()
    inv_lbl["proof_path"] = [{"grant_id": gid_lbl, "issuance_txid": itx_lbl}]
    inv_lbl_env = sl.sign_envelope(inv_lbl, [fx_lbl["_keys"]["agent_req"]["sk"]])
    ecfg_lbl = {**fx_lbl["executor_cfg"], "mailbox_bindings": {"mailbox:id/alice:personal": {"name": "id/alice", "registration": fx_lbl["_alice_reg"]}}}
    add(
        "d17-mut-target-auth-exec-ref-label-mismatch-refuse",
        ["SL-GRNT-003"],
        "invocation",
        {"bundle": {"grants": [g_lbl], "manifests": {sl.content_addr(al_man_lbl): al_man_lbl, sl.content_addr(prov_man_lbl): prov_man_lbl}}, "chain": ch_lbl, "executor_cfg": ecfg_lbl, "invocation": inv_lbl_env, "journal": {"journal_id": _h32("f12-lbl-j")}},
        "REFUSE",
        "GRANT_TARGET_UNAUTHORIZED",
        "draft.17 (_check_target_authority L10275): executor_ref.label != target mailbox label refuses GRANT_TARGET_UNAUTHORIZED.",
    )
    # (b) Hosted provider missing mailbox_bindings (not self-hosted) -> GRANT_TARGET_UNAUTHORIZED
    fx_nomb = rm._base_invocation_fixture()
    ecfg_nomb = {k: v for k, v in fx_nomb["executor_cfg"].items() if k != "mailbox_bindings"}
    ecfg_nomb["self_hosted"] = False
    add(
        "d17-mut-target-auth-missing-mailbox-bindings-refuse",
        ["SL-GRNT-003"],
        "invocation",
        {"bundle": fx_nomb["bundle"], "chain": fx_nomb["chain"], "executor_cfg": ecfg_nomb, "invocation": fx_nomb["invocation"], "journal": {"journal_id": _h32("f12-nomb-j")}},
        "REFUSE",
        "GRANT_TARGET_UNAUTHORIZED",
        "draft.17 (_check_target_authority L10291): Hosted mailbox executor without mailbox_bindings refuses GRANT_TARGET_UNAUTHORIZED.",
    )
    # (c) mailbox_bindings pinned to origin_id that does not match (wstate is None or mismatched origin_id) -> GRANT_TARGET_UNAUTHORIZED
    fx_mboid = rm._base_invocation_fixture()
    ecfg_mboid = {**fx_mboid["executor_cfg"], "mailbox_bindings": {"mailbox:id/alice:work": {"origin_id": _h32("other-origin-id")}}}
    add(
        "d17-mut-target-auth-mailbox-origin-mismatch-refuse",
        ["SL-GRNT-003"],
        "invocation",
        {"bundle": fx_mboid["bundle"], "chain": fx_mboid["chain"], "executor_cfg": ecfg_mboid, "invocation": fx_mboid["invocation"], "journal": {"journal_id": _h32("f12-mboid-j")}},
        "REFUSE",
        "GRANT_TARGET_UNAUTHORIZED",
        "draft.17 (_check_target_authority L10280): mailbox_bindings origin_id mismatch refuses GRANT_TARGET_UNAUTHORIZED.",
    )
    # (d) mailbox_bindings dict omits target mailbox (mb_bind is None -> hits L10276!) -> GRANT_TARGET_UNAUTHORIZED
    fx_mbmiss = rm._base_invocation_fixture()
    ecfg_mbmiss = {**fx_mbmiss["executor_cfg"], "mailbox_bindings": {"mailbox:id/other:work": {"name": "id/other", "registration": fx_mbmiss["_alice_reg"]}}}
    add(
        "d17-mut-target-auth-mailbox-entry-missing-refuse",
        ["SL-GRNT-003"],
        "invocation",
        {"bundle": fx_mbmiss["bundle"], "chain": fx_mbmiss["chain"], "executor_cfg": ecfg_mbmiss, "invocation": fx_mbmiss["invocation"], "journal": {"journal_id": _h32("f12-mbmiss-j")}},
        "REFUSE",
        "GRANT_TARGET_UNAUTHORIZED",
        "draft.17 (_check_target_authority L10276): mailbox_bindings omitting target mailbox refuses GRANT_TARGET_UNAUTHORIZED.",
    )

    # 12.2 admit_and_reserve + _verify_named_recipient_auth + _verify_backing_grant_chain
    # (a) bundle["manifests"] = "bad" -> WIRE_MEMBER
    fx_bm = rm._base_invocation_fixture()
    fx_bm["bundle"]["manifests"] = "not-a-dict"
    add("d17-mut-admit-bundle-manifests-nondict-refuse", ["SL-WIRE-017"], "invocation", {"bundle": fx_bm["bundle"], "chain": fx_bm["chain"], "executor_cfg": fx_bm["executor_cfg"], "invocation": fx_bm["invocation"], "journal": {"journal_id": _h32("f12-bm-j")}}, "REFUSE", "WIRE_MEMBER", "draft.17 (admit_and_reserve L10496): Non-dict bundle.manifests refuses WIRE_MEMBER.")

    # (b) FIDO2 recipient.mode == "key" without expected_rp_id (with allowed_fido2_origins + meta so mutant ADMITS!) -> WIRE_SIGNATURE
    fx_f2k = rm._base_invocation_fixture()
    f2_sk_r = sl.deterministic_p256_privkey("f12-rcpt-f2")
    f2_pk_r = sl.p256_compressed_pubkey(f2_sk_r)
    g_f2k_p = copy.deepcopy(fx_f2k["bundle"]["grants"][0]["payload"])
    g_f2k_p["recipient"] = {"alg": "fido2-es256", "key": f2_pk_r, "mode": "key", "presence": "uv", "rp_id": "mail.example.org"}
    g_f2k = sl.sign_envelope(g_f2k_p, [fx_f2k["_keys"]["alice_gr"]["sk"]])
    gid_f2k = sl.object_id(g_f2k_p)
    itx_f2k = fx_f2k["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_f2k["chain"]["txs"][itx_f2k]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_f2k)).hex()
    inv_f2k_p = {**fx_f2k["invocation"]["payload"], "proof_path": [{"grant_id": gid_f2k, "issuance_txid": itx_f2k}]}
    inv_f2k = sl.sign_envelope(inv_f2k_p, [f2_sk_r], alg="fido2-es256", rp_id="mail.example.org", origin="https://mail.example.org", fido2_flags=0x05)
    add("d17-mut-admit-fido2-key-recipient-no-rp-refuse", ["SL-WIRE-012"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": {"grants": [g_f2k]}, "chain": fx_f2k["chain"], "executor_cfg": fx_f2k["executor_cfg"], "invocation": inv_f2k, "journal": {"journal_id": _h32("f12-f2k-j")}}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (admit_and_reserve L10537): FIDO2 key recipient without expected_rp_id refuses WIRE_SIGNATURE.", module="webauthn-fido2")

    # (c) FIDO2 recipient.mode == "name" without expected_rp_id (with allowed_fido2_origins + meta so mutant ADMITS!) -> WIRE_SIGNATURE
    fx_f2n = rm._base_invocation_fixture()
    rcpt_own_f2n = _kp("f12-rn-own")
    rcpt_pol_f2n = {"kind": "key", "pk": rcpt_own_f2n["comp"]}
    rcpt_reg_f2n = {"txid": _h32("f12-rn-reg"), "vout": 0}
    rcpt_seal_tx = _h32("f12-rn-seal")
    rcpt_seal_pol = {"kind": "key", "pk": _kp("f12-rn-sk")["comp"]}
    fx_f2n["chain"]["txs"][rcpt_seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(rcpt_seal_pol)}}}
    ah_f2n, aps_f2n = rm.make_salted_auth_set("id/bob-f2", [{"alg": "fido2-es256", "key": f2_pk_r, "label": "bob-yk", "presence": "uv", "rp_id": "mail.example.org", "seal": {"script_policy": rcpt_seal_pol, "txid": rcpt_seal_tx, "vout": 0}}], salt_prefix="f12-rnf2")
    bob_man_f2n = rm.bind_sets_manifest(fx_f2n["chain"], "id/bob-f2", rcpt_pol_f2n, rcpt_reg_f2n, auth_head=ah_f2n)
    g_f2n_p = copy.deepcopy(fx_f2n["bundle"]["grants"][0]["payload"])
    g_f2n_p["recipient"] = {"mode": "name", "name": "id/bob-f2", "owner_policy": rcpt_pol_f2n, "registration": rcpt_reg_f2n}
    g_f2n = sl.sign_envelope(g_f2n_p, [fx_f2n["_keys"]["alice_gr"]["sk"]])
    gid_f2n = sl.object_id(g_f2n_p)
    itx_f2n = fx_f2n["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_f2n["chain"]["txs"][itx_f2n]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_f2n)).hex()
    inv_f2n_p = {**fx_f2n["invocation"]["payload"], "proof_path": [{"grant_id": gid_f2n, "issuance_txid": itx_f2n}]}
    inv_f2n = sl.sign_envelope(inv_f2n_p, [f2_sk_r], alg="fido2-es256", rp_id="mail.example.org", origin="https://mail.example.org", fido2_flags=0x05)
    add("d17-mut-admit-fido2-name-recipient-no-rp-refuse", ["SL-WIRE-012"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": {"grants": [g_f2n], "manifests": {sl.content_addr(bob_man_f2n): bob_man_f2n}, "recipient_auth_proof": aps_f2n[0], "recipient_manifest": bob_man_f2n}, "chain": fx_f2n["chain"], "executor_cfg": fx_f2n["executor_cfg"], "invocation": inv_f2n, "journal": {"journal_id": _h32("f12-f2n-j")}}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (_verify_named_recipient_auth L10404): FIDO2 name recipient without expected_rp_id refuses WIRE_SIGNATURE.", module="webauthn-fido2")

    # (d) grant.not_after_unix exact boundary: decision_now == not_after_unix (REFUSE GRANT_WINDOW_CLOSED) vs -1 (ADMIT)
    for lbl_nau, nau_delta, ev_nau, ec_nau in [("exact-eq-refuse", 0, "REFUSE", "GRANT_WINDOW_CLOSED"), ("minus1-admit", 1, "ADMIT", None)]:
        fx_nau = rm._base_invocation_fixture()
        dec_now_nau = max(int(fx_nau["chain"]["now"]), int(fx_nau["chain"]["tip_median_time_past"]))
        g_nau_p = copy.deepcopy(fx_nau["bundle"]["grants"][0]["payload"])
        g_nau_p["not_after_unix"] = dec_now_nau + nau_delta
        g_nau = sl.sign_envelope(g_nau_p, [fx_nau["_keys"]["alice_gr"]["sk"]])
        gid_nau = sl.object_id(g_nau_p)
        itx_nau = fx_nau["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_nau["chain"]["txs"][itx_nau]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_nau)).hex()
        inv_nau = sl.sign_envelope({**fx_nau["invocation"]["payload"], "proof_path": [{"grant_id": gid_nau, "issuance_txid": itx_nau}]}, [fx_nau["_keys"]["agent_req"]["sk"]])
        add(f"d17-mut-admit-not-after-unix-{lbl_nau}", ["SL-GRNT-004"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": {"grants": [g_nau]}, "chain": fx_nau["chain"], "executor_cfg": fx_nau["executor_cfg"], "invocation": inv_nau, "journal": {"journal_id": _h32(f"f12-nau-j-{lbl_nau}")}}, ev_nau, ec_nau, f"draft.17 (admit_and_reserve L10687): Grant not_after_unix exact boundary {lbl_nau}.")

    # 12.3 _match_capability_where (ALL 7 sites!)
    def _mk_where_case(tag: str, where_obj: dict[str, Any], args_obj: dict[str, Any], meta_obj: dict[str, Any] | None, *, action_name: str = "mail/read") -> dict[str, Any]:
        fx_w = rm._base_invocation_fixture()
        g_wp = copy.deepcopy(fx_w["bundle"]["grants"][0]["payload"])
        g_wp["capabilities"][0]["action"] = action_name
        g_wp["capabilities"][0]["where"] = where_obj
        g_w = sl.sign_envelope(g_wp, [fx_w["_keys"]["alice_gr"]["sk"]])
        gid_w = sl.object_id(g_wp)
        itx_w = fx_w["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_w["chain"]["txs"][itx_w]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_w)).hex()
        inv_w = sl.sign_envelope({**fx_w["invocation"]["payload"], "action": action_name, "arguments": args_obj, "proof_path": [{"grant_id": gid_w, "issuance_txid": itx_w}]}, [fx_w["_keys"]["agent_req"]["sk"]])
        inp_w: dict[str, Any] = {"bundle": {"grants": [g_w]}, "chain": fx_w["chain"], "executor_cfg": fx_w["executor_cfg"], "invocation": inv_w, "journal": {"journal_id": _h32(f"f12-wh-j-{tag}")}}
        if meta_obj is not None:
            inp_w["actual_message_meta"] = meta_obj
        return inp_w

    for lbl_wh, wh_d, arg_d, meta_d, ev_wh, ec_wh, act_wh in [
        ("maxbytes-arg-fails-pred", {"max_bytes": {"range": ["0", "1000"]}}, {"folder": "Invoices", "max_bytes": "2000", "message_id": "m1"}, {"size_bytes": 500}, "REFUSE", "INVOKE_CONSTRAINT_FAILED", "mail/read"),
        ("maxbytes-arg-lt-actual-refuse", {"max_bytes": {"range": ["0", "1000"]}}, {"folder": "Invoices", "max_bytes": "499", "message_id": "m1"}, {"size_bytes": 500}, "REFUSE", "INVOKE_CONSTRAINT_FAILED", "mail/read"),
        ("maxbytes-arg-eq-actual-admit", {"max_bytes": {"range": ["0", "1000"]}}, {"folder": "Invoices", "max_bytes": "500", "message_id": "m1"}, {"folder": "Invoices", "size_bytes": 500}, "ADMIT", None, "mail/read"),
        ("sender-domain-meta-fail", {"sender_domain": {"eq": "good.org"}}, {"folder": "Invoices", "message_id": "m1"}, {"sender_domain": "evil.org"}, "REFUSE", "INVOKE_CONSTRAINT_FAILED", "mail/read"),
        ("nonmeta-arg-missing", {"sender_domain": {"eq": "good.org"}}, {"folder": "Invoices", "page": 0}, None, "REFUSE", "INVOKE_CONSTRAINT_FAILED", "mail/list"),
        ("nonmeta-arg-pred-fail", {"message_id": {"eq": "m1"}}, {"folder": "Invoices", "message_id": "m2"}, {"folder": "Invoices"}, "REFUSE", "INVOKE_CONSTRAINT_FAILED", "mail/read"),
        ("nonmailread-actual-meta-fail", {"message_id": {"eq": "m1"}}, {"folder": "Invoices", "message_id": "m1"}, {"folder": "Invoices", "message_id": "m2"}, "REFUSE", "INVOKE_CONSTRAINT_FAILED", "mail/read"),
    ]:
        add(f"d17-mut-where-{lbl_wh}", ["SL-GRNT-012"], "invocation", _mk_where_case(lbl_wh, wh_d, arg_d, meta_d, action_name=act_wh), ev_wh, ec_wh, f"draft.17 (_match_capability_where): {lbl_wh} yields {ev_wh}/{ec_wh}.")

    # 12.3b admit_and_reserve L10722 (depth-2 parent template missing required quota -> QUOTA_EXCEEDED), L10730 (depth-1 root delegate.pools > root cap -> GRANT_CHILD_WIDER), & _verify_backing_grant_chain L11588 (not_before_height < r_height -> GRANT_WINDOW_CLOSED)!
    # L11588: invocation not_before_height < r_height (REFUSE GRANT_WINDOW_CLOSED) vs == r_height (ADMIT)!
    for lbl_nbh_i, nbh_delta_i, ev_nbh_i, ec_nbh_i in [("lt-recent-refuse", -1, "REFUSE", "GRANT_WINDOW_CLOSED"), ("eq-recent-admit", 0, "ADMIT", None)]:
        fx_ni = rm._base_invocation_fixture()
        rh_ni = int(fx_ni["chain"]["blocks"][fx_ni["bundle"]["grants"][0]["payload"]["recent_block"]])
        g_ni_p = copy.deepcopy(fx_ni["bundle"]["grants"][0]["payload"])
        g_ni_p["not_before_height"] = rh_ni + nbh_delta_i
        g_ni = sl.sign_envelope(g_ni_p, [fx_ni["_keys"]["alice_gr"]["sk"]])
        gid_ni = sl.object_id(g_ni_p)
        itx_ni = fx_ni["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_ni["chain"]["txs"][itx_ni]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_ni)).hex()
        inv_ni = sl.sign_envelope({**fx_ni["invocation"]["payload"], "proof_path": [{"grant_id": gid_ni, "issuance_txid": itx_ni}]}, [fx_ni["_keys"]["agent_req"]["sk"]])
        add(f"d17-mut-admit-nbh-{lbl_nbh_i}", ["SL-GRNT-004"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": {"grants": [g_ni]}, "chain": fx_ni["chain"], "executor_cfg": fx_ni["executor_cfg"], "invocation": inv_ni, "journal": {"journal_id": _h32(f"f12-ni-j-{lbl_nbh_i}")}}, ev_nbh_i, ec_nbh_i, f"draft.17 (_verify_backing_grant_chain L11588): Invocation grant not_before_height vs r_height ({lbl_nbh_i}).")

    # L10730: Depth-1 direct invocation of a delegating root whose delegate.pools[0].max > root capability quota max -> GRANT_CHILD_WIDER (mutant hits QUOTA_EXCEEDED!)
    dfx_r85 = rm._delegation_fx()
    rg_r85_p = copy.deepcopy(dfx_r85["bundle"]["grants"][0]["payload"])
    rg_r85_p["capabilities"][0]["quotas"] = [{**rg_r85_p["capabilities"][0]["quotas"][0], "max": "5"}]
    rg_r85_p["delegate"]["pools"] = [{**rg_r85_p["delegate"]["pools"][0], "max": "10"}]
    rg_r85_p["recipient"] = {"key": dfx_r85["_keys"]["agent_req"]["xonly"], "mode": "key"}
    rg_r85 = sl.sign_envelope(rg_r85_p, [dfx_r85["_keys"]["alice_gr"]["sk"]])
    rgid_r85 = sl.object_id(rg_r85_p)
    itx_r85 = dfx_r85["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    dfx_r85["chain"]["txs"][itx_r85]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(rg_r85)).hex()
    inv_r85 = sl.sign_envelope({**dfx_r85["invocation"]["payload"], "proof_path": [{"grant_id": rgid_r85, "issuance_txid": itx_r85}]}, [dfx_r85["_keys"]["agent_req"]["sk"]])
    add("d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse", ["SL-GRNT-010"], "invocation", {"bundle": {"grants": [rg_r85]}, "chain": dfx_r85["chain"], "executed_resource_path": dfx_r85["executed_resource_path"], "executor_cfg": dfx_r85["executor_cfg"], "invocation": inv_r85, "journal": {"journal_id": _h32("f12-r85-j")}, "raw_input_hex": dfx_r85["raw_input_hex"]}, "REFUSE", "GRANT_CHILD_WIDER", "draft.17 (admit_and_reserve L10730): Direct depth-1 invocation of delegating root with pool.max > root_cap.max refuses GRANT_CHILD_WIDER.")

    # L10722 (+ L12852 in bearer_session below!): Depth-2 delegated agent/tool grant whose parent template capability omits required calls quota -> QUOTA_EXCEEDED (mutant ADMITS!)
    def _mk_depth2_missing_parent_req_quota_fx(tag: str) -> dict[str, Any]:
        dfx_q = rm._delegation_fx()
        rg_qp = copy.deepcopy(dfx_q["bundle"]["grants"][0]["payload"])
        tool_tgt = rg_qp["capabilities"][0]["target"]
        req_q = copy.deepcopy(dfx_q["bundle"]["grants"][1]["payload"]["capabilities"][0]["quotas"][0])
        rg_qp["capabilities"][0].pop("quotas", None)
        rg_qp["delegate"]["groups"][0]["template"]["capabilities"][0].pop("quotas", None)
        rg_qp["delegate"]["pools"] = []
        rg_q = sl.sign_envelope(rg_qp, [dfx_q["_keys"]["alice_gr"]["sk"]])
        rgid_q = sl.object_id(rg_qp)
        cg_qp = copy.deepcopy(dfx_q["bundle"]["grants"][1]["payload"])
        cg_qp["parent"]["grant_id"] = rgid_q
        cg_q = sl.sign_envelope(cg_qp, [rm._kp("del-key")["sk"]])
        cgid_q = sl.object_id(cg_qp)
        itx_r_q = dfx_q["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        itx_c_q = dfx_q["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
        dfx_q["chain"]["txs"][itx_r_q]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(rg_q)).hex()
        dfx_q["chain"]["txs"][itx_c_q]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(cg_q)).hex()
        inv_q = sl.sign_envelope({
            **dfx_q["invocation"]["payload"],
            "nonce": _h32(f"tool-n-{tag}"),
            "proof_path": [{"grant_id": rgid_q, "issuance_txid": itx_r_q}, {"grant_id": cgid_q, "issuance_txid": itx_c_q}],
        }, [dfx_q["_keys"]["agent_req"]["sk"]])
        return {"args": copy.deepcopy(dfx_q["invocation"]["payload"]["arguments"]), "chain": dfx_q["chain"], "cg": cg_q, "cgid": cgid_q, "ecfg": dfx_q["executor_cfg"], "executed_resource_path": dfx_q["executed_resource_path"], "inv": inv_q, "itx_c": itx_c_q, "itx_r": itx_r_q, "raw_input_hex": dfx_q["raw_input_hex"], "req_q": req_q, "rg": rg_q, "rgid": rgid_q, "tgt": tool_tgt}

    fx_pq_inv = _mk_depth2_missing_parent_req_quota_fx("inv")
    add("d17-mut-admit-depth2-parent-template-missing-req-quota-refuse", ["SL-GRNT-010", "SL-GRNT-007"], "invocation", {"bundle": {"grants": [fx_pq_inv["rg"], fx_pq_inv["cg"]]}, "chain": fx_pq_inv["chain"], "executed_resource_path": fx_pq_inv["executed_resource_path"], "executor_cfg": fx_pq_inv["ecfg"], "invocation": fx_pq_inv["inv"], "journal": {"journal_id": _h32("f12-pq-inv-j")}, "raw_input_hex": fx_pq_inv["raw_input_hex"]}, "REFUSE", "QUOTA_EXCEEDED", "draft.17 (admit_and_reserve L10722): Depth-2 agent/tool invocation whose parent template omits required calls quota refuses QUOTA_EXCEEDED.")

    # 12.4 _evaluate_contract_seal + _verify_contract_and_framework (shallow seal depth < operator_min_depth -> SEAL_UNAVAILABLE; missing tx -> CONTRACT_SEAL_MISSING; foreign-network contract -> CHAIN_MISMATCH; missing block_time on confirmed 0x01 anchor -> CHAIN_FRAME_INVALID)
    cfx_s1 = rm._contract_fx()
    c_seal_tx1 = cfx_s1["bundle"]["contract"]["seal"]["txid"]
    itx_s1 = cfx_s1["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    # D22-FIX-17: Keep itx & assent anchors at h=750005 (depth 6 >= 6, MTP=1795219990), assents issued_at=1795219990,
    # and shallow contract seal at h=750006 (depth 5 < 6, BIP-113 realizable equal MTP=1795219990 -> SEAL_UNAVAILABLE)!
    cfx_s1["chain"]["txs"][itx_s1]["confirmed_height"] = 750005
    cfx_s1["chain"]["txs"][itx_s1]["block_time"] = 1795219990
    cfx_s1["chain"]["txs"][itx_s1].pop("block_hash", None)
    cfx_s1["chain"]["txs"][c_seal_tx1]["confirmed_height"] = 750006
    cfx_s1["chain"]["txs"][c_seal_tx1]["block_time"] = 1795219990
    cfx_s1["chain"]["txs"][c_seal_tx1].pop("block_hash", None)
    cfx_s1["bundle"]["contract_assents"] = [
        sl.sign_envelope({**a["payload"], "issued_at": 1795219990}, [cfx_s1["_keys"]["alice_gr"]["sk"] if i == 0 else cfx_s1["_keys"]["agent_req"]["sk"]])
        for i, a in enumerate(cfx_s1["bundle"]["contract_assents"])
    ]
    rm.attach_assent_anchors(cfx_s1["chain"], cfx_s1["bundle"], cfx_s1["bundle"]["contract_assents"], anchor_height=750005, tag="f12-cs-abs-aa")
    for _aa_o in cfx_s1["bundle"]["assent_anchors"].values():
        cfx_s1["chain"]["txs"][_aa_o["txid"]]["block_time"] = 1795219990
    add("d17-mut-contract-seal-depth-insufficient-unavailable-refuse", ["SL-CONT-004"], "invocation", {"bundle": cfx_s1["bundle"], "chain": cfx_s1["chain"], "executor_cfg": cfx_s1["executor_cfg"], "invocation": cfx_s1["invocation"], "journal": {"journal_id": _h32("f12-cs-abs-j")}, "operator_min_depth": 6}, "REFUSE", "SEAL_UNAVAILABLE", "draft.17 (_evaluate_contract_seal L10912): Confirmed contract seal below operator_min_depth maps to SEAL_UNAVAILABLE.")

    cfx_s2 = rm._contract_fx()
    del cfx_s2["chain"]["txs"][cfx_s2["bundle"]["contract"]["seal"]["txid"]]
    add("d17-mut-contract-seal-missing-tx-refuse", ["SL-CONT-004"], "invocation", {"bundle": cfx_s2["bundle"], "chain": cfx_s2["chain"], "executor_cfg": cfx_s2["executor_cfg"], "invocation": cfx_s2["invocation"], "journal": {"journal_id": _h32("f12-cs-miss-j")}}, "REFUSE", "CONTRACT_SEAL_MISSING", "draft.17 (_evaluate_contract_seal L10911): Missing contract seal tx maps to CONTRACT_SEAL_MISSING.")

    cfx_fn = rm._contract_fx()
    cfx_fn["bundle"]["contract"]["network"] = "regtest"
    cfx_fn["bundle"]["contract"]["genesis"] = GENESIS_REG
    add("d17-mut-contract-foreign-net-in-bundle-refuse", ["SL-CONT-001"], "invocation", {"bundle": cfx_fn["bundle"], "chain": cfx_fn["chain"], "executor_cfg": cfx_fn["executor_cfg"], "invocation": cfx_fn["invocation"], "journal": {"journal_id": _h32("f12-cs-fn-j")}}, "REFUSE", "CHAIN_MISMATCH", "draft.17 (_verify_contract_and_framework L10952): Foreign-network contract in bundle refuses CHAIN_MISMATCH.")

    cfx_nobt = rm._contract_fx()
    itx_nobt = cfx_nobt["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    cfx_nobt["chain"]["txs"][itx_nobt].pop("block_time", None)
    add("d17-mut-contract-anchor-missing-block-time-refuse", ["SL-CONT-004"], "invocation", {"_preserve_missing_block_time_txids": [itx_nobt], "bundle": cfx_nobt["bundle"], "chain": cfx_nobt["chain"], "executor_cfg": cfx_nobt["executor_cfg"], "invocation": cfx_nobt["invocation"], "journal": {"journal_id": _h32("f12-cs-nobt-j")}}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.17 (_verify_contract_and_framework L11014): Confirmed 0x01 issuance anchor omitting block_time under contract window refuses CHAIN_FRAME_INVALID.")

    # 12.5 _verify_issuance_anchor_live (non-linkage input ph_i == a_h -> CHAIN_TX_CONSTRUCTION; 0x02 batch sibling linkage ph_i == a_h -> ADMIT; not_after_height > name_expiry -> GRANT_WINDOW_CLOSED; a_h == r_h -> CHAIN_RECENCY_INVALID; not_before_height < r_h -> GRANT_WINDOW_CLOSED)
    # (a) Non-linkage fee input confirmed at exact ph_i == a_h -> CHAIN_TX_CONSTRUCTION
    fx_fee = rm._base_invocation_fixture()
    fee_tx_f = _h32("f12-fee-same-h")
    fee_pol_f = {"kind": "key", "pk": _kp("f12-fee-k")["comp"]}
    itx_fee = fx_fee["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    a_h_fee = int(fx_fee["chain"]["txs"][itx_fee]["confirmed_height"])
    fx_fee["chain"]["txs"][fee_tx_f] = {"confirmed_height": a_h_fee, "outputs": {"0": {"script_pubkey_hex": _spk_hex(fee_pol_f)}}}
    fx_fee["chain"]["txs"][itx_fee]["inputs"].append(rm.make_policy_input(fee_tx_f, 0, fee_pol_f))
    add("d17-mut-iss-anchor-fee-input-same-height-refuse", ["SL-LDGR-005"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_fee["bundle"], "chain": fx_fee["chain"], "executor_cfg": fx_fee["executor_cfg"], "invocation": fx_fee["invocation"], "journal": {"journal_id": _h32("f12-fee-j")}}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "draft.17 (_verify_issuance_anchor_live L12354): Non-linkage fee input confirmed at exact ph_i == a_h refuses CHAIN_TX_CONSTRUCTION.")

    # (b) 0x02 batch sibling linkage (pv_i == 1, vout 0 exists on ptx_i, ph_i == a_h) -> ADMIT!
    fx_bsib = rm._base_invocation_fixture()
    g_bs = fx_bsib["bundle"]["grants"][0]
    sib_dig = _h32("f12-batch-sib-dig")
    b_root, b_pfs = sl.build_merkle_tree([_issuance_digest(g_bs), sib_dig])
    itx_bs = fx_bsib["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    a_h_bs = int(fx_bsib["chain"]["txs"][itx_bs]["confirmed_height"])
    sib_tx = _h32("f12-sib-seal-tx")
    sib_pol = {"kind": "key", "pk": _kp("f12-sib-k")["comp"]}
    sib_fund_tx = _h32("f12-sib-fund-tx")
    fx_bsib["chain"]["txs"][sib_fund_tx] = {"confirmed_height": a_h_bs - 10, "outputs": {"0": {"script_pubkey_hex": _spk_hex(sib_pol)}}}
    fx_bsib["chain"]["txs"][sib_tx] = {"confirmed_height": a_h_bs, "inputs": [rm.make_policy_input(sib_fund_tx, 0, sib_pol)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(sib_pol)}, "1": {"script_pubkey_hex": _spk_hex(sib_pol)}}}
    fx_bsib["chain"]["txs"][itx_bs]["opreturn_hex"] = sl.encode_opreturn(0x02, b_root).hex()
    fx_bsib["chain"]["txs"][itx_bs]["inputs"].append(rm.make_policy_input(sib_tx, 1, sib_pol))
    inv_bs_p = copy.deepcopy(fx_bsib["invocation"]["payload"])
    inv_bs_p["proof_path"][0]["batch_proof"] = b_pfs[_issuance_digest(g_bs)]
    inv_bs = sl.sign_envelope(inv_bs_p, [fx_bsib["_keys"]["agent_req"]["sk"]])
    add("d17-mut-iss-anchor-0x02-sibling-linkage-same-h-refuse", ["SL-LDGR-005"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_bsib["bundle"], "chain": fx_bsib["chain"], "executor_cfg": fx_bsib["executor_cfg"], "invocation": inv_bs, "journal": {"journal_id": _h32("f12-bsib-j")}}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "D19-DEC-5: 0x02 batch sibling linkage input confirmed at ph_i == a_h MUST refuse CHAIN_TX_CONSTRUCTION (only the presented grant's own linkage may confirm at a_h).")

    # (c) Delegation child wider than parent (_verify_backing_grant_chain)
    dfx_w = rm._delegation_fx()
    cg_wp = copy.deepcopy(dfx_w["bundle"]["grants"][1]["payload"])
    cg_wp["not_after_height"] = dfx_w["bundle"]["grants"][0]["payload"]["not_after_height"] + 1
    cg_w = sl.sign_envelope(cg_wp, [rm._kp("del-key")["sk"]])
    cid_w = sl.object_id(cg_wp)
    itx_cw = dfx_w["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_w["chain"]["txs"][itx_cw]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(cg_w)).hex()
    inv_dw_p = copy.deepcopy(dfx_w["invocation"]["payload"])
    inv_dw_p["proof_path"][1]["grant_id"] = cid_w
    inv_dw = sl.sign_envelope(inv_dw_p, [dfx_w["_keys"]["agent_req"]["sk"]])
    add("d17-mut-delegation-child-wider-not-after-refuse", ["SL-GRNT-010"], "invocation", {"bundle": {"grants": [dfx_w["bundle"]["grants"][0], cg_w]}, "chain": dfx_w["chain"], "executor_cfg": dfx_w["executor_cfg"], "invocation": inv_dw, "journal": {"journal_id": _h32("f12-dw-j")}}, "REFUSE", "GRANT_CHILD_WIDER", "draft.17 (_verify_backing_grant_chain L11600): Child grant not_after_height > parent.not_after_height refuses GRANT_CHILD_WIDER.")

    # 12.6 Sessions (verify_session_open extend exact exp boundary; _validate_session_contract_env not_after_unix exact boundary; verify_bearer_session executor_cfg=None!)
    def _mk_sess_fx(tag: str) -> dict[str, Any]:
        fx_s = rm._base_invocation_fixture()
        g_s = fx_s["bundle"]["grants"][0]
        gid_s = sl.object_id(g_s["payload"])
        itx_s = fx_s["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        so_p = {
            "exp": now0 + 300, "executor": {"key": fx_s["executor_cfg"]["key"], "name": fx_s["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN, "iat": now0 - 10, "network": "main", "nonce": _h32(f"f12-so-{tag}"),
            "op": "open", "proof_path": [{"grant_id": gid_s, "issuance_txid": itx_s}],
            "quotas": [], "slot_binding": f"slot:{tag}", "type": "seallink-session-open/1",
        }
        so_env = sl.sign_envelope(so_p, [fx_s["_keys"]["agent_req"]["sk"]])
        return {"fx": fx_s, "g": g_s, "gid": gid_s, "itx": itx_s, "so_p": so_p, "so_env": so_env}

    # (a) verify_session_open op="extend" at exact now == existing.exp - 1 (ADMIT) vs now == existing.exp (REFUSE SESSION_INVALID)!
    for lbl_ext, t_ext, ev_ext, ec_ext in [("exp-minus1-admit", now0 + 299, "ADMIT", None), ("exp-exact-refuse", now0 + 300, "REFUSE", "SESSION_INVALID")]:
        sf_e = _mk_sess_fx(f"ext-{lbl_ext}")
        ch_e2 = copy.deepcopy(sf_e["fx"]["chain"])
        ch_e2["now"] = t_ext
        ch_e2["tip_header_time"] = t_ext
        ch_e2["tip_median_time_past"] = t_ext - 120
        ch_e2["credible_utc_interval"] = [t_ext - 30, t_ext + 30]
        ext_p = {**sf_e["so_p"], "exp": t_ext + 300, "iat": t_ext - 5, "nonce": _h32(f"f12-ext-{lbl_ext}"), "op": "extend", "session_id": sl.object_id(sf_e["so_p"])}
        ext_env = sl.sign_envelope(ext_p, [sf_e["fx"]["_keys"]["agent_req"]["sk"]])
        add(
            f"d17-mut-session-extend-{lbl_ext}",
            ["SL-GRNT-013"],
            "session_lifecycle",
            {
                "executor_cfg": sf_e["fx"]["executor_cfg"],
                "journal": {"journal_id": _h32(f"f12-sext-j-{lbl_ext}")},
                "steps": [
                    {"bundle": sf_e["fx"]["bundle"], "chain": sf_e["fx"]["chain"], "expect_bearer_token": True, "kind": "session_open", "label": "open", "session_open": sf_e["so_env"], "want_verdict": "ADMIT"},
                    {"bearer_token": "__FROM_OPEN__", "bundle": sf_e["fx"]["bundle"], "chain": ch_e2, "kind": "session_open", "label": "extend", "session_open": ext_env, "want_refusal": ec_ext, "want_verdict": ev_ext},
                ],
            },
            "ADMIT",
            None,
            f"draft.17 (verify_session_open L12214): Session extend at exact {lbl_ext} yields {ev_ext}/{ec_ext}.",
            module="bearer-sessions",
        )

    # (b) verify_bearer_session: executor_cfg=None -> GRANT_EXECUTOR_MISMATCH + non-uint64 max_bytes on mail/read -> INVOKE_CONSTRAINT_FAILED
    sf_nc = _mk_sess_fx("no-ecfg")
    g_mb_bs_p = copy.deepcopy(sf_nc["g"]["payload"])
    g_mb_bs_p["capabilities"][0]["where"] = {"max_bytes": {"range": ["0", "1000"]}}
    g_mb_bs = sl.sign_envelope(g_mb_bs_p, [sf_nc["fx"]["_keys"]["alice_gr"]["sk"]])
    gid_mb_bs = sl.object_id(g_mb_bs_p)
    sf_nc["fx"]["chain"]["txs"][sf_nc["itx"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_mb_bs)).hex()
    so_mb_bs = sl.sign_envelope({**sf_nc["so_p"], "proof_path": [{"grant_id": gid_mb_bs, "issuance_txid": sf_nc["itx"]}]}, [sf_nc["fx"]["_keys"]["agent_req"]["sk"]])
    add(
        "d17-mut-bearer-session-missing-executor-cfg-refuse",
        ["SL-GRNT-013", "SL-GRNT-012"],
        "session_lifecycle",
        {
            "executor_cfg": sf_nc["fx"]["executor_cfg"],
            "journal": {"journal_id": _h32("f12-bs-nc-j")},
            "steps": [
                {"bundle": {"grants": [g_mb_bs]}, "chain": sf_nc["fx"]["chain"], "expect_bearer_token": True, "kind": "session_open", "label": "open", "session_open": so_mb_bs, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"size_bytes": 500}, "arguments": {"folder": "Invoices", "max_bytes": "500", "message_id": "m1"}, "chain": sf_nc["fx"]["chain"], "executor_cfg": None, "grant_env": g_mb_bs, "kind": "bearer_session", "label": "use-no-ecfg", "slot_binding": "slot:no-ecfg", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
                {"action": "mail/read", "actual_message_meta": {"size_bytes": True}, "arguments": {"folder": "Invoices", "max_bytes": "500", "message_id": "m1"}, "chain": sf_nc["fx"]["chain"], "grant_env": g_mb_bs, "kind": "bearer_session", "label": "use-bool-sizebytes", "slot_binding": "slot:no-ecfg", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "INVOKE_CONSTRAINT_FAILED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.17 (verify_bearer_session L12741 / _match_capability_where L10877): Omitting executor_cfg refuses GRANT_EXECUTOR_MISMATCH and bool size_bytes refuses INVOKE_CONSTRAINT_FAILED.",
        module="bearer-sessions",
    )

    # (c) verify_bearer_session: contract-backed session with missing contract_env -> SESSION_INVALID & exact not_after_unix boundary!
    cfx_bs = rm._contract_fx()
    c_bs = copy.deepcopy(cfx_bs["bundle"]["contract"])
    dec_now_bs = max(int(cfx_bs["chain"]["now"]), int(cfx_bs["chain"]["tip_median_time_past"]))
    c_bs["window"]["not_after_unix"] = dec_now_bs + 600
    cid_bs = sl.object_id(c_bs)
    assents_bs = [
        sl.sign_envelope({**a["payload"], "target_id": cid_bs}, [cfx_bs["_keys"]["alice_gr"]["sk"] if i == 0 else cfx_bs["_keys"]["agent_req"]["sk"]])
        for i, a in enumerate(cfx_bs["bundle"]["contract_assents"])
    ]
    rm.attach_assent_anchors(cfx_bs["chain"], cfx_bs["bundle"], assents_bs, anchor_height=749500, tag="d17m-cbs-aa")
    g_cbs_p = copy.deepcopy(cfx_bs["bundle"]["grants"][0]["payload"])
    g_cbs_p["contract_id"] = cid_bs
    q_cbs = g_cbs_p["capabilities"][0]["quotas"]
    g_cbs = sl.sign_envelope(g_cbs_p, [cfx_bs["_keys"]["alice_gr"]["sk"]])
    gid_cbs = sl.object_id(g_cbs_p)
    itx_cbs = cfx_bs["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    iss_prep_cbs = {"contract_id": cid_bs, "genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g_cbs), "grant_id": gid_cbs, "type": "seallink-issuance/1"}
    cfx_bs["chain"]["txs"][itx_cbs]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep_cbs).hex()).hex()
    cfx_bs["chain"]["txs"][itx_cbs]["block_time"] = dec_now_bs - 10
    so_cbs = sl.sign_envelope({
        "exp": dec_now_bs + 600, "executor": {"key": cfx_bs["executor_cfg"]["key"], "name": cfx_bs["executor_cfg"]["name"]},
        "genesis": GENESIS_MAIN, "iat": dec_now_bs - 5, "network": "main", "nonce": _h32("f12-so-cbs"),
        "op": "open", "proof_path": [{"grant_id": gid_cbs, "issuance_txid": itx_cbs}], "quotas": q_cbs, "slot_binding": "slot:cbs", "type": "seallink-session-open/1",
    }, [cfx_bs["_keys"]["agent_req"]["sk"]])
    ch_cbs_exp = copy.deepcopy(cfx_bs["chain"])
    ch_cbs_exp["now"] = dec_now_bs + 600
    ch_cbs_exp["tip_header_time"] = dec_now_bs + 600
    ch_cbs_exp["tip_median_time_past"] = dec_now_bs + 480
    ch_cbs_exp["credible_utc_interval"] = [dec_now_bs + 590, dec_now_bs + 600]
    ch_cbs_m1 = copy.deepcopy(cfx_bs["chain"])
    ch_cbs_m1["now"] = dec_now_bs + 599
    ch_cbs_m1["tip_header_time"] = dec_now_bs + 599
    ch_cbs_m1["tip_median_time_past"] = dec_now_bs + 479
    ch_cbs_m1["credible_utc_interval"] = [dec_now_bs + 589, dec_now_bs + 599]
    cbs_act = cfx_bs["invocation"]["payload"]["action"]
    cbs_tgt = cfx_bs["invocation"]["payload"]["target"]
    cbs_args = cfx_bs["invocation"]["payload"]["arguments"]
    cbs_dc = cfx_bs["bundle"]["disclosed_clauses"]
    add(
        "d17-mut-bearer-session-contract-env-boundaries",
        ["SL-GRNT-013", "SL-CONT-004"],
        "session_lifecycle",
        {
            "executor_cfg": cfx_bs["executor_cfg"],
            "journal": {"journal_id": _h32("f12-cbs-j")},
            "steps": [
                {"bundle": {**cfx_bs["bundle"], "contract": c_bs, "contract_assents": assents_bs, "grants": [g_cbs]}, "chain": cfx_bs["chain"], "expect_bearer_token": True, "kind": "session_open", "label": "open-cbs", "session_open": so_cbs, "want_verdict": "ADMIT"},
                {"action": cbs_act, "arguments": cbs_args, "chain": cfx_bs["chain"], "contract_env": None, "disclosed_clauses": cbs_dc, "grant_env": g_cbs, "kind": "bearer_session", "label": "missing-contract", "slot_binding": "slot:cbs", "target": cbs_tgt, "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
                {"action": cbs_act, "arguments": cbs_args, "chain": ch_cbs_m1, "contract_env": c_bs, "disclosed_clauses": cbs_dc, "grant_env": g_cbs, "kind": "bearer_session", "label": "contract-nau-minus1-admit", "slot_binding": "slot:cbs", "target": cbs_tgt, "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT",
        None,
        "draft.17 (_validate_session_contract_env L12280): Contract-backed bearer session enforces mandatory contract_env and exact not_after_unix - 1 admit.",
        module="bearer-sessions",
    )
    # Direct bearer_session with session.exp = dec_now_bs + 900 > contract.not_after_unix = dec_now_bs + 600 -> isolates _validate_session_contract_env >= vs >!
    tok_cbs_dir = _h32("f12-cbs-dir-tok")
    j_cbs_dir = {
        "journal_id": _h32("f12-cbs-dir-j"),
        "sessions": {
            sl.sha256(tok_cbs_dir.encode("utf-8")).hex(): {
                "closed": False, "exp": dec_now_bs + 900, "grant_id": gid_cbs,
                "proof_path": [{"grant_id": gid_cbs, "issuance_txid": itx_cbs}],
                "quotas": q_cbs, "recorded_at": dec_now_bs - 5, "root_recent_height": int(cfx_bs["chain"]["blocks"][g_cbs_p["recent_block"]]),
                "session_id": _h32("f12-cbs-dir-sid"), "slot_binding": "slot:cbs",
            }
        },
    }
    add(
        "d17-mut-bearer-session-contract-nau-exact-refuse",
        ["SL-GRNT-013", "SL-CONT-004"],
        "bearer_session",
        {"action": cbs_act, "arguments": cbs_args, "chain": ch_cbs_exp, "contract_env": c_bs, "disclosed_clauses": cbs_dc, "executor_cfg": cfx_bs["executor_cfg"], "grant_env": g_cbs, "journal": j_cbs_dir, "slot_binding": "slot:cbs", "target": cbs_tgt, "token": tok_cbs_dir},
        "REFUSE",
        "SESSION_INVALID",
        "draft.17 (_validate_session_contract_env L12272): Contract not_after_unix exact equality refuses SESSION_INVALID even while session.exp is still future.",
        module="bearer-sessions",
    )
    # (d) Direct bearer_session exact boundary _validate_session_backing_grant L12507 (root_gp.not_before_height == root_recent_h -> ADMIT; kills < vs <=!)
    fx_bs_eq = rm._base_invocation_fixture()
    rh_bs_eq = int(fx_bs_eq["chain"]["blocks"][fx_bs_eq["bundle"]["grants"][0]["payload"]["recent_block"]])
    g_bs_eq_p = copy.deepcopy(fx_bs_eq["bundle"]["grants"][0]["payload"])
    g_bs_eq_p["not_before_height"] = rh_bs_eq
    g_bs_eq = sl.sign_envelope(g_bs_eq_p, [fx_bs_eq["_keys"]["alice_gr"]["sk"]])
    gid_bs_eq = sl.object_id(g_bs_eq_p)
    itx_bs_eq = fx_bs_eq["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_bs_eq["chain"]["txs"][itx_bs_eq]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_bs_eq)).hex()
    tok_bs_eq = _h32("f12-bs-nbh-eq-tok")
    j_bs_eq = {
        "journal_id": _h32("f12-bs-nbh-eq-j"),
        "sessions": {
            sl.sha256(tok_bs_eq.encode("utf-8")).hex(): {
                "closed": False, "exp": now0 + 600, "grant_id": gid_bs_eq,
                "proof_path": [{"grant_id": gid_bs_eq, "issuance_txid": itx_bs_eq}],
                "quotas": [], "recorded_at": now0 - 5, "root_recent_height": rh_bs_eq,
                "session_id": _h32("f12-bs-nbh-eq-sid"), "slot_binding": "slot:bs-eq",
            }
        },
    }
    add("d17-mut-bearer-session-nbh-eq-recent-admit", ["SL-GRNT-013"], "bearer_session", {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": fx_bs_eq["chain"], "executor_cfg": fx_bs_eq["executor_cfg"], "grant_env": g_bs_eq, "journal": j_bs_eq, "slot_binding": "slot:bs-eq", "target": "mailbox:id/alice:work", "token": tok_bs_eq}, "ADMIT", None, "draft.17 (_validate_session_backing_grant L12507): Direct bearer session with not_before_height == root_recent_h admits cleanly (kills < vs <=).", module="bearer-sessions")
    # (e) Direct bearer_session verify_bearer_session L12736: mechanical grant carrying terms_text refuses GRANT_TEXT_FORBIDDEN (mutant ADMITS!)
    fx_bs_tt = rm._base_invocation_fixture()
    g_bs_tt_p = copy.deepcopy(fx_bs_tt["bundle"]["grants"][0]["payload"])
    g_bs_tt_p["terms_text"] = "forbidden mechanical prose"
    g_bs_tt = sl.sign_envelope(g_bs_tt_p, [fx_bs_tt["_keys"]["alice_gr"]["sk"]])
    gid_bs_tt = sl.object_id(g_bs_tt_p)
    itx_bs_tt = fx_bs_tt["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_bs_tt["chain"]["txs"][itx_bs_tt]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_bs_tt)).hex()
    tok_bs_tt = _h32("f12-bs-tt-tok")
    j_bs_tt = {
        "journal_id": _h32("f12-bs-tt-j"),
        "sessions": {
            sl.sha256(tok_bs_tt.encode("utf-8")).hex(): {
                "closed": False, "exp": now0 + 600, "grant_id": gid_bs_tt,
                "proof_path": [{"grant_id": gid_bs_tt, "issuance_txid": itx_bs_tt}],
                "quotas": [], "recorded_at": now0 - 5, "root_recent_height": int(fx_bs_tt["chain"]["blocks"][g_bs_tt_p["recent_block"]]),
                "session_id": _h32("f12-bs-tt-sid"), "slot_binding": "slot:bs-tt",
            }
        },
    }
    add("d17-mut-bearer-session-mechanical-terms-text-refuse", ["SL-GRNT-013", "SL-GRNT-005"], "bearer_session", {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": fx_bs_tt["chain"], "executor_cfg": fx_bs_tt["executor_cfg"], "grant_env": g_bs_tt, "journal": j_bs_tt, "slot_binding": "slot:bs-tt", "target": "mailbox:id/alice:work", "token": tok_bs_tt}, "REFUSE", "GRANT_TEXT_FORBIDDEN", "draft.17 (verify_bearer_session L12736): Direct bearer session on mechanical grant carrying terms_text refuses GRANT_TEXT_FORBIDDEN.", module="bearer-sessions")
    # (f) Direct bearer_session verify_bearer_session L12852: depth-2 agent/tool grant whose parent template omits required calls quota refuses QUOTA_EXCEEDED (mutant ADMITS!)
    fx_pq_bs = _mk_depth2_missing_parent_req_quota_fx("bs")
    tok_pq_bs = _h32("f12-pq-bs-tok")
    j_pq_bs = {
        "journal_id": _h32("f12-pq-bs-j"),
        "sessions": {
            sl.sha256(tok_pq_bs.encode("utf-8")).hex(): {
                "closed": False, "exp": now0 + 600, "grant_id": fx_pq_bs["cgid"],
                "proof_path": [{"grant_id": fx_pq_bs["rgid"], "issuance_txid": fx_pq_bs["itx_r"]}, {"grant_id": fx_pq_bs["cgid"], "issuance_txid": fx_pq_bs["itx_c"]}],
                "quotas": [fx_pq_bs["req_q"]], "recorded_at": now0 - 5, "root_recent_height": int(fx_pq_bs["chain"]["blocks"][fx_pq_bs["rg"]["payload"]["recent_block"]]),
                "session_id": _h32("f12-pq-bs-sid"), "slot_binding": "slot:pq-bs",
            }
        },
    }
    add("d17-mut-bearer-session-depth2-parent-missing-req-quota-refuse", ["SL-GRNT-013", "SL-GRNT-007"], "bearer_session", {"action": "agent/tool", "arguments": fx_pq_bs["args"], "chain": fx_pq_bs["chain"], "executed_resource_path": fx_pq_bs["executed_resource_path"], "executor_cfg": fx_pq_bs["ecfg"], "grant_env": fx_pq_bs["cg"], "journal": j_pq_bs, "parent_grant_env": fx_pq_bs["rg"], "raw_input_hex": fx_pq_bs["raw_input_hex"], "slot_binding": "slot:pq-bs", "target": fx_pq_bs["tgt"], "token": tok_pq_bs}, "REFUSE", "QUOTA_EXCEEDED", "draft.17 (verify_bearer_session L12852): Depth-2 agent/tool bearer session whose parent template omits required calls quota refuses QUOTA_EXCEEDED.", module="bearer-sessions")

    # 12.7 verify_migration (5 remaining dest sites!)
    def _mk_mig_f12(tag: str) -> dict[str, Any]:
        fx_m = rm._base_invocation_fixture()
        src_own, dst_own = _kp(f"f12m-so-{tag}"), _kp(f"f12m-do-{tag}")
        src_pol, dst_pol = {"kind": "key", "pk": src_own["comp"]}, {"kind": "key", "pk": dst_own["comp"]}
        src_reg, dst_reg = {"txid": _h32(f"f12m-sr-{tag}"), "vout": 0}, {"txid": _h32(f"f12m-dr-{tag}"), "vout": 0}
        src_rk, dst_rk = _kp(f"f12m-srk-{tag}"), _kp(f"f12m-drk-{tag}")
        src_pin = {"name": f"id/msrc-{tag}", "owner_policy": src_pol, "registration": src_reg}
        dst_pin = {"name": f"id/mdst-{tag}", "owner_policy": dst_pol, "registration": dst_reg}
        h_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": fx_m["_alice_reg"]}
        src_man = {"network": "main", "owner": src_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org", "receipt_key": src_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        dst_man = {"network": "main", "owner": dst_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org", "receipt_key": dst_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        al_man = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": dst_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
        ch_m = copy.deepcopy(fx_m["chain"])
        ch_m["names"][src_pin["name"]] = sv.make_name_history(src_pin["name"], src_reg, src_pol, {"m": {"h": sl.content_addr(src_man), "s": 1}}, first_height=748000, update_height=749000)
        ch_m["names"][dst_pin["name"]] = sv.make_name_history(dst_pin["name"], dst_reg, dst_pol, {"m": {"h": sl.content_addr(dst_man), "s": 1}}, first_height=748000, update_height=749000)
        ch_m["names"]["id/alice"] = sv.make_name_history("id/alice", fx_m["_alice_reg"], fx_m["_alice_owner_pol"], {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man), "s": 1}}, first_height=748000, update_height=749000)
        mid = _h32(f"f12m-id-{tag}")
        inv_obj = {"holder_name": "id/alice", "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32("f12m-i1"), "size_bytes": "12"}], "label": "work", "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
        jc_m = _h32(f"f12m-jc-{tag}")
        mp = {"dest_executor": dst_pin, "genesis": GENESIS_MAIN, "holder": h_pin, "inventory_sha256": inv_sha, "issued_at": now0 - 10, "journal_commitment": jc_m, "journal_pos": 10, "label": "work", "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1"}
        menv = sl.sign_envelope(mp, [src_rk["sk"]])
        f_stmt = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": src_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [], "source_journal_commitment": jc_m, "source_journal_pos": 10}, "type": "seallink-statement/1"}, [src_rk["sk"]])
        h_assent = sl.sign_envelope({"expires_at": now0 + 600, "genesis": GENESIS_MAIN, "issued_at": now0 - 10, "network": "main", "nonce": _h32(f"f12m-ha-{tag}"), "party_id": "holder-1", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(mp), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [fx_m["_keys"]["alice_gr"]["sk"]])
        acc_stmt = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": dst_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": sl.object_id(f_stmt["payload"]), "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin}, "type": "seallink-statement/1"}, [dst_rk["sk"]])
        return {
            "chain": ch_m, "dest_accept_stmt": acc_stmt, "_dst_man_ca": sl.content_addr(dst_man), "_dst_name": dst_pin["name"], "_dst_pol": dst_pol, "_dst_reg": dst_reg,
            "export_bundle": {"fencing_statement": f_stmt, "inventory": inv_obj, "source_journal_commitment": jc_m, "source_journal_pos": 10},
            "holder_assent": h_assent, "journal": {"journal_id": _h32(f"f12m-j-{tag}")}, "local_executor_pin": dst_pin,
            "manifests": {sl.content_addr(src_man): src_man, sl.content_addr(dst_man): dst_man, sl.content_addr(al_man): al_man}, "migration": menv, "mode": "activate",
        }
    # (a) Missing dest_accept_stmt -> SERVICE_MIGRATION_INVALID
    m_nod = _mk_mig_f12("no-dstmt")
    m_nod["dest_accept_stmt"] = None
    add("d17-mut-mig-missing-dest-accept-refuse", ["SL-SERV-003"], "migration", m_nod, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.17 (verify_migration L13244): Missing dest_accept_stmt refuses SERVICE_MIGRATION_INVALID.", module="service-migration")
    # (b) Unknown dest name -> NAME_NOT_FOUND
    m_unkd = _mk_mig_f12("unk-dest")
    del m_unkd["chain"]["names"][m_unkd["_dst_name"]]
    add("d17-mut-mig-unknown-dest-name-refuse", ["SL-SERV-003"], "migration", m_unkd, "REFUSE", "NAME_NOT_FOUND", "draft.17 (verify_migration L13253): Unregistered dest_executor name refuses NAME_NOT_FOUND.", module="service-migration")
    # (c) Missing dest manifest -> SERVICE_MIGRATION_INVALID
    m_nodm = _mk_mig_f12("no-dman")
    del m_nodm["manifests"][m_nodm["_dst_man_ca"]]
    add("d17-mut-mig-missing-dest-manifest-refuse", ["SL-SERV-003"], "migration", m_nodm, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.17 (verify_migration L13268): Unavailable dest_executor manifest refuses SERVICE_MIGRATION_INVALID.", module="service-migration")
    # (d) Dest manifest missing service.receipt_key -> SERVICE_MIGRATION_INVALID
    m_nork = _mk_mig_f12("no-drk")
    dst_man_nork = {"network": "main", "owner": m_nork["_dst_name"], "seq": 1, "type": "seallink-manifest/1"}
    m_nork["chain"]["names"][m_nork["_dst_name"]] = sv.make_name_history(m_nork["_dst_name"], m_nork["_dst_reg"], m_nork["_dst_pol"], {"m": {"h": sl.content_addr(dst_man_nork), "s": 1}}, first_height=748000, update_height=749000)
    m_nork["manifests"][sl.content_addr(dst_man_nork)] = dst_man_nork
    add("d17-mut-mig-dest-manifest-no-receipt-key-refuse", ["SL-SERV-003"], "migration", m_nork, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.17 (verify_migration L13271): dest_executor manifest omitting service.receipt_key refuses SERVICE_MIGRATION_INVALID.", module="service-migration")
    # (e) Malformed dest_accept_stmt wire -> SERVICE_MIGRATION_INVALID
    m_badw = _mk_mig_f12("bad-dwire")
    m_badw["dest_accept_stmt"] = {"bad": 1}
    add("d17-mut-mig-bad-dest-accept-wire-refuse", ["SL-SERV-003"], "migration", m_badw, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.17 (verify_migration L13274): Malformed dest_accept_stmt wire refuses SERVICE_MIGRATION_INVALID.", module="service-migration")

    # 12.8 verify_federation_disclosure (all 6 remaining sites!)
    def _mk_fed_f12(tag: str, *, nbh_override: int | None = None) -> dict[str, Any]:
        fx_f = rm._base_invocation_fixture()
        pb_own = _kp(f"f12f-pb-own-{tag}")
        pb_pol = {"kind": "key", "pk": pb_own["comp"]}
        pb_reg = {"txid": _h32(f"f12f-pb-reg-{tag}"), "vout": 0}
        fx_f["chain"]["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_reg, pb_pol, {"link": {"grant": _kp(f"f12f-pb-gr-{tag}")["xonly"]}}, first_height=748000, update_height=749000)
        gp_f = copy.deepcopy(fx_f["bundle"]["grants"][0]["payload"])
        gp_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
        gp_f["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_pol, "registration": pb_reg}
        if nbh_override is not None:
            gp_f["not_before_height"] = nbh_override
        g_f = sl.sign_envelope(gp_f, [fx_f["_keys"]["alice_gr"]["sk"]])
        itx_f = fx_f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_f["chain"]["txs"][itx_f]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_f)).hex()
        return {
            "chain": fx_f["chain"], "grant": g_f, "journal": {"journal_id": _h32(f"f12f-j-{tag}")},
            "peer_ctx": {"issuance_txid": itx_f, "peer_id": "id/peer-b", "phase": "screening"},
            "policy": {"local_executor_key": gp_f["executor"]["key"], "local_executor_name": gp_f["executor"]["name"], "trust_root_pin": {"name": "id/alice", "owner_policy": fx_f["_alice_owner_pol"], "registration": fx_f["_alice_reg"]}, "trusted_peers": ["id/peer-b"]},
        }
    # (a) Non-dict policy -> FEDERATION_POLICY_DENIED
    ff_np = _mk_fed_f12("non-dict-pol")
    ff_np["policy"] = "bad"
    add("d17-mut-fed-nondict-policy-refuse", ["SL-SERV-004"], "federation", ff_np, "REFUSE", "FEDERATION_POLICY_DENIED", "draft.17 (verify_federation_disclosure L13337): Non-dict policy refuses FEDERATION_POLICY_DENIED.", module="federated-screening")
    # (b) policy.local_executor_name != gp.executor.name -> GRANT_EXECUTOR_MISMATCH
    ff_le = _mk_fed_f12("wrong-len")
    ff_le["policy"]["local_executor_name"] = "id/other-exec"
    add("d17-mut-fed-wrong-local-exec-name-refuse", ["SL-SERV-004"], "federation", ff_le, "REFUSE", "GRANT_EXECUTOR_MISMATCH", "draft.17 (verify_federation_disclosure L13382): local_executor_name != grant.executor.name refuses GRANT_EXECUTOR_MISMATCH.", module="federated-screening")
    # (c) not_before_height < f_recent_h (REFUSE GRANT_WINDOW_CLOSED) vs == f_recent_h (ADMIT -> kills < vs <=!)
    recent_h_f = int(fx0["chain"]["blocks"][fx0["bundle"]["grants"][0]["payload"]["recent_block"]])
    add("d17-mut-fed-nbh-lt-recent-refuse", ["SL-SERV-004"], "federation", _mk_fed_f12("nbh-lt", nbh_override=recent_h_f - 1), "REFUSE", "GRANT_WINDOW_CLOSED", "draft.17 (verify_federation_disclosure L13430): not_before_height < f_recent_h refuses GRANT_WINDOW_CLOSED.", module="federated-screening")
    add("d17-mut-fed-nbh-eq-recent-admit", ["SL-SERV-004"], "federation", _mk_fed_f12("nbh-eq", nbh_override=recent_h_f), "ADMIT", None, "draft.17 (verify_federation_disclosure L13430): not_before_height == f_recent_h admits cleanly.", module="federated-screening")
    # (d) Untrusted peer_id (keep peer_id == recipient.name == "id/peer-b", clear policy["trusted_peers"] so mutant ADMITS!) -> FEDERATION_POLICY_DENIED
    ff_up = _mk_fed_f12("untrusted-peer")
    ff_up["policy"]["trusted_peers"] = []
    add("d17-mut-fed-untrusted-peer-refuse", ["SL-SERV-004"], "federation", ff_up, "REFUSE", "FEDERATION_POLICY_DENIED", "draft.17 (verify_federation_disclosure L13520): Peer absent from policy.trusted_peers refuses FEDERATION_POLICY_DENIED.", module="federated-screening")
    # (e) phase="pii_disclosure" with non-dict manifests -> FEDERATION_POLICY_DENIED (M-5 / B-05 isolated: valid disclosure_fields & peer_id!)
    ff_bm = _mk_fed_f12("bad-mans")
    ff_bm["policy"]["disclosure_fields"] = {"email": _h32("f12f-email")}
    ff_bm["peer_ctx"] = {"approval_command": {"dummy": 1}, "fields_sha256": _h32("f12f-fld"), "issuance_txid": ff_bm["peer_ctx"]["issuance_txid"], "manifests": "not-a-dict", "peer_id": "id/peer-b", "phase": "pii_disclosure", "route_hops": [{"actor": "id/peer-b", "role": "recipient"}]}
    add("d17-mut-fed-pii-nondict-manifests-refuse", ["SL-SERV-004"], "federation", ff_bm, "REFUSE", "FEDERATION_POLICY_DENIED", "draft.17 (verify_federation_disclosure L13568): pii_disclosure with non-dict manifests refuses FEDERATION_POLICY_DENIED.", module="federated-screening")


def _add_section13_logic_killers(add: Callable[..., None]) -> None:
    """Section 13 (Wave 5.3 logic audit): Targeted security-critical protocol logic killers (ZERO weakening of defence-in-depth)."""
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # 13.1 Witness Profile W (_tx_satisfies_witness_w L2280/L2283) & 0x02 batch sibling linkage (_verify_issuance_anchor_live L12308-12310)
    for lbl_w, bad_spk_hex in [("p2wpkh-bad-prefix", "0114" + ("11" * 20)), ("p2wsh-bad-prefix", "0120" + ("22" * 32))]:
        fx_w = rm._base_invocation_fixture()
        itx_w = fx_w["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        stx_w = fx_w["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
        fx_w["chain"]["txs"][stx_w]["outputs"]["1"]["script_pubkey_hex"] = bad_spk_hex
        add(
            f"d17-logic-witness-w-{lbl_w}-refuse",
            ["SL-LDGR-005"],
            "invocation",
            {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_w["bundle"], "chain": fx_w["chain"], "executor_cfg": fx_w["executor_cfg"], "invocation": fx_w["invocation"], "journal": {"journal_id": _h32(f"s13-ww-{lbl_w}")}},
            "REFUSE",
            "CHAIN_TX_CONSTRUCTION",
            f"draft.17 (_tx_satisfies_witness_w L2280/L2283): 22B/34B non-SegWit-v0 prevout ({lbl_w}) refuses CHAIN_TX_CONSTRUCTION.",
        )

    def _mk_batch_sib_fx(tag: str, *, sib_vout: int = 1, include_vout0: bool = True, parent_bad_sig: bool = False) -> dict[str, Any]:
        fx_bs = rm._base_invocation_fixture()
        g_bs = fx_bs["bundle"]["grants"][0]
        itx_bs = fx_bs["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        a_h_bs = int(fx_bs["chain"]["txs"][itx_bs]["confirmed_height"])
        b_root, b_pfs = sl.build_merkle_tree([_issuance_digest(g_bs), _h32(f"s13-bsib-other-{tag}")])
        sib_pol = {"kind": "key", "pk": _kp(f"s13-bsib-k-{tag}")["comp"]}
        sib_fund_tx = _h32(f"s13-bsib-fund-{tag}")
        sib_tx = _h32(f"s13-bsib-tx-{tag}")
        fx_bs["chain"]["txs"][sib_fund_tx] = {"confirmed_height": a_h_bs - 1, "outputs": {"0": {"script_pubkey_hex": _spk_hex(sib_pol)}}}
        sib_in = rm.make_policy_input(sib_fund_tx, 0, sib_pol)
        if parent_bad_sig:
            sib_in["script_sig_hex"] = "0101"
        sib_outs: dict[str, Any] = {str(sib_vout): {"script_pubkey_hex": _spk_hex(sib_pol)}}
        if include_vout0 and sib_vout >= 1:
            sib_outs[str(sib_vout - 1)] = {"script_pubkey_hex": _spk_hex(sib_pol)}
        fx_bs["chain"]["txs"][sib_tx] = {"confirmed_height": a_h_bs, "inputs": [sib_in], "outputs": sib_outs}
        fx_bs["chain"]["txs"][itx_bs]["opreturn_hex"] = sl.encode_opreturn(0x02, b_root).hex()
        fx_bs["chain"]["txs"][itx_bs]["inputs"].append(rm.make_policy_input(sib_tx, sib_vout, sib_pol))
        inv_p = copy.deepcopy(fx_bs["invocation"]["payload"])
        inv_p["proof_path"][0]["batch_proof"] = b_pfs[_issuance_digest(g_bs)]
        inv_e = sl.sign_envelope(inv_p, [fx_bs["_keys"]["agent_req"]["sk"]])
        return {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_bs["bundle"], "chain": fx_bs["chain"], "executor_cfg": fx_bs["executor_cfg"], "invocation": inv_e, "journal": {"journal_id": _h32(f"s13-bsib-j-{tag}")}}

    add("d17-logic-0x02-sib-vout0-same-h-refuse", ["SL-LDGR-005"], "invocation", _mk_batch_sib_fx("v0", sib_vout=0, include_vout0=False), "REFUSE", "CHAIN_TX_CONSTRUCTION", "draft.17 (_verify_issuance_anchor_live L12308): 0x02 sibling input at vout=0 confirmed at ph_i == a_h refuses CHAIN_TX_CONSTRUCTION.")
    add("d17-logic-0x02-sib-missing-seal-same-h-refuse", ["SL-LDGR-005"], "invocation", _mk_batch_sib_fx("nos", sib_vout=2, include_vout0=False), "REFUSE", "CHAIN_TX_CONSTRUCTION", "draft.17 (_verify_issuance_anchor_live L12309): 0x02 sibling input missing vout-1 seal at ph_i == a_h refuses CHAIN_TX_CONSTRUCTION.")
    add("d17-logic-0x02-sib-bad-witw-same-h-refuse", ["SL-LDGR-005"], "invocation", _mk_batch_sib_fx("badw", sib_vout=1, include_vout0=True, parent_bad_sig=True), "REFUSE", "CHAIN_TX_CONSTRUCTION", "draft.17 (_verify_issuance_anchor_live L12310): 0x02 sibling parent tx failing Witness Profile W at ph_i == a_h refuses CHAIN_TX_CONSTRUCTION.")

    # 13.2 Target authority (_check_target_authority L10273/L10275): provider label mismatch & provider pin mismatch!
    for lbl_ta, bad_lbl, bad_pin in [("wrong-label", "personal", False), ("wrong-provider-pin", "work", True)]:
        fx_ta = rm._base_invocation_fixture()
        h_man_ta = copy.deepcopy(next(m for m in fx_ta["bundle"]["manifests"].values() if m.get("owner") == "id/alice"))
        h_man_ta["providers"][0]["label"] = bad_lbl
        if bad_pin:
            h_man_ta["providers"][0]["provider"] = {"name": "id/other-mail", "owner_policy": {"kind": "key", "pk": _kp("s13-other-prov")["comp"]}, "registration": {"txid": _h32("s13-other-prov-reg"), "vout": 0}}
        h_ca_ta = sl.content_addr(h_man_ta)
        fx_ta["bundle"]["manifests"][h_ca_ta] = h_man_ta
        fx_ta["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", fx_ta["_alice_reg"], fx_ta["_alice_owner_pol"], {"link": {"grant": fx_ta["_keys"]["alice_gr"]["xonly"]}, "m": {"h": h_ca_ta, "s": 1}}, first_height=748000, update_height=749000)
        add(f"d17-logic-target-auth-{lbl_ta}-refuse", ["SL-GRNT-004"], "invocation", {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_ta["bundle"], "chain": fx_ta["chain"], "executor_cfg": fx_ta["executor_cfg"], "invocation": fx_ta["invocation"], "journal": {"journal_id": _h32(f"s13-ta-{lbl_ta}")}}, "REFUSE", "SERVICE_PROVIDER_UNBOUND", f"draft.17 (_check_target_authority L10273/L10275): Holder manifest {lbl_ta} refuses SERVICE_PROVIDER_UNBOUND.")

    # 13.3 Delegation _capability_narrows (L10174) & member_class min_presence / mode narrowing (_verify_backing_grant_chain L11482-11483)
    dfx_nq = rm._delegation_fx()
    cg_nqp = copy.deepcopy(dfx_nq["bundle"]["grants"][1]["payload"])
    cg_nqp["capabilities"][0].pop("quotas", None)
    cg_nq = sl.sign_envelope(cg_nqp, [rm._kp("del-key")["sk"]])
    cid_nq = sl.object_id(cg_nqp)
    itx_nq = dfx_nq["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_nq["chain"]["txs"][itx_nq]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(cg_nq)).hex()
    inv_nq_p = copy.deepcopy(dfx_nq["invocation"]["payload"])
    inv_nq_p["proof_path"][1]["grant_id"] = cid_nq
    inv_nq = sl.sign_envelope(inv_nq_p, [dfx_nq["_keys"]["agent_req"]["sk"]])
    add("d17-logic-delegation-child-drops-quota-refuse", ["SL-GRNT-010"], "invocation", {"bundle": {"grants": [dfx_nq["bundle"]["grants"][0], cg_nq]}, "chain": dfx_nq["chain"], "executor_cfg": dfx_nq["executor_cfg"], "invocation": inv_nq, "journal": {"journal_id": _h32("s13-dnq-j")}}, "REFUSE", "GRANT_CHILD_WIDER", "draft.17 (_capability_narrows L10174): Delegated child grant dropping a parent quota refuses GRANT_CHILD_WIDER.")

    for lbl_mp, child_rcpt_kind in [("mode-key", "key"), ("weak-presence", "name-up")]:
        dfx_mp = rm._delegation_fx()
        op_own, bob_own = _kp(f"s13-mp-op-{lbl_mp}"), _kp(f"s13-mp-bob-{lbl_mp}")
        op_pol, bob_pol = {"kind": "key", "pk": op_own["comp"]}, {"kind": "key", "pk": bob_own["comp"]}
        op_reg, bob_reg = {"txid": _h32(f"s13-mp-opr-{lbl_mp}"), "vout": 0}, {"txid": _h32(f"s13-mp-br-{lbl_mp}"), "vout": 0}
        op_pin = {"name": "id/op-mp", "owner_policy": op_pol, "registration": op_reg}
        m_seal_k, a_seal_k = _kp(f"s13-mp-ms-{lbl_mp}"), _kp(f"s13-mp-as-{lbl_mp}")
        m_seal_pol, a_seal_pol = {"kind": "key", "pk": m_seal_k["comp"]}, {"kind": "key", "pk": a_seal_k["comp"]}
        m_seal_tx, a_seal_tx = _h32(f"s13-mp-mstx-{lbl_mp}"), _h32(f"s13-mp-astx-{lbl_mp}")
        dfx_mp["chain"]["txs"][m_seal_tx] = {"confirmed_height": 749100, "outputs": {"0": {"script_pubkey_hex": _spk_hex(m_seal_pol)}}}
        dfx_mp["chain"]["txs"][a_seal_tx] = {"confirmed_height": 749100, "outputs": {"0": {"script_pubkey_hex": _spk_hex(a_seal_pol)}}}
        m_ent = {"name": "id/bob-mp", "network": "main", "owner": "id/op-mp", "owner_policy": bob_pol, "registration": bob_reg, "roles": ["staff"], "salt": _h32(f"s13-mp-msalt-{lbl_mp}"), "seal": {"script_policy": m_seal_pol, "txid": m_seal_tx, "vout": 0}, "type": "seallink-member-entry/1"}
        m_rt, m_pfs = sl.build_salted_set_merkle([m_ent], depth=34, mask_seed=sl.sha256(f"s13-mp-mseed-{lbl_mp}".encode()))
        m_hd = {"merkle_root": m_rt, "network": "main", "owner": "id/op-mp", "seq": 1, "set_kind": "members", "type": "seallink-set-head/1"}
        m_pf = {"entry": m_ent, "head": m_hd, "proof": m_pfs[sl.signing_digest(m_ent).hex()]}
        op_man = {"network": "main", "owner": "id/op-mp", "seq": 1, "sets": {"members": {"seq": 1, "sha256": sl.content_addr(m_hd)}}, "type": "seallink-manifest/1"}
        f2_sk_mp = sl.sha256(f"s13-mp-f2-{lbl_mp}".encode())
        f2_pk_mp = sl.ed25519_pubkey(f2_sk_mp)
        a_ent = {"alg": "fido2-eddsa", "key": f2_pk_mp, "label": "bob-k", "network": "main", "owner": "id/bob-mp", "presence": "up", "rp_id": "mail.example.org", "salt": _h32(f"s13-mp-asalt-{lbl_mp}"), "seal": {"script_policy": a_seal_pol, "txid": a_seal_tx, "vout": 0}, "type": "seallink-auth-entry/1"}
        a_rt, a_pfs = sl.build_salted_set_merkle([a_ent], depth=16, mask_seed=sl.sha256(f"s13-mp-aseed-{lbl_mp}".encode()))
        a_hd = {"merkle_root": a_rt, "network": "main", "owner": "id/bob-mp", "seq": 1, "set_kind": "auth", "type": "seallink-set-head/1"}
        a_pf = {"entry": a_ent, "head": a_hd, "proof": a_pfs[sl.signing_digest(a_ent).hex()]}
        bob_man = {"network": "main", "owner": "id/bob-mp", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(a_hd)}}, "type": "seallink-manifest/1"}
        dfx_mp["chain"]["names"]["id/op-mp"] = sv.make_name_history("id/op-mp", op_reg, op_pol, {"link": {"grant": _kp(f"s13-mp-og-{lbl_mp}")["xonly"]}, "m": {"h": sl.content_addr(op_man), "s": 1}}, first_height=748000, update_height=749000)
        dfx_mp["chain"]["names"]["id/bob-mp"] = sv.make_name_history("id/bob-mp", bob_reg, bob_pol, {"link": {"grant": _kp(f"s13-mp-bg-{lbl_mp}")["xonly"]}, "m": {"h": sl.content_addr(bob_man), "s": 1}}, first_height=748000, update_height=749000)
        rg_mp_p = copy.deepcopy(dfx_mp["bundle"]["grants"][0]["payload"])
        rg_mp_p["delegate"]["groups"][0]["template"]["recipient_rule"] = {"min_presence": "uv", "mode": "member_class", "operators": [op_pin]}
        rg_mp = sl.sign_envelope(rg_mp_p, [dfx_mp["_keys"]["alice_gr"]["sk"]])
        rg_mp_id = sl.object_id(rg_mp_p)
        itx_r_mp = dfx_mp["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        dfx_mp["chain"]["txs"][itx_r_mp]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(rg_mp)).hex()
        cg_mp_p = copy.deepcopy(dfx_mp["bundle"]["grants"][1]["payload"])
        cg_mp_p["parent"]["grant_id"] = rg_mp_id
        if child_rcpt_kind == "key":
            cg_mp_p["recipient"] = {"key": dfx_mp["_keys"]["agent_req"]["xonly"], "mode": "key"}
        else:
            cg_mp_p["recipient"] = {"min_presence": "up", "mode": "name", "name": "id/bob-mp", "owner_policy": bob_pol, "registration": bob_reg}
        cg_mp = sl.sign_envelope(cg_mp_p, [rm._kp("del-key")["sk"]])
        cg_mp_id = sl.object_id(cg_mp_p)
        itx_c_mp = dfx_mp["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
        dfx_mp["chain"]["txs"][itx_c_mp]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(cg_mp)).hex()
        inv_mp_p = copy.deepcopy(dfx_mp["invocation"]["payload"])
        inv_mp_p["proof_path"] = [{"grant_id": rg_mp_id, "issuance_txid": itx_r_mp}, {"grant_id": cg_mp_id, "issuance_txid": itx_c_mp}]
        if child_rcpt_kind == "key":
            inv_mp = sl.sign_envelope(inv_mp_p, [dfx_mp["_keys"]["agent_req"]["sk"]])
            ecfg_mp = dfx_mp["executor_cfg"]
        else:
            inv_mp = sl.sign_envelope(inv_mp_p, [f2_sk_mp], alg="fido2-eddsa", rp_id="mail.example.org", origin="https://mail.example.org", fido2_flags=0x01)
            ecfg_mp = {**dfx_mp["executor_cfg"], "expected_rp_id": "mail.example.org"}
        mp_bundle = {"grants": [rg_mp, cg_mp], "manifests": {sl.content_addr(op_man): op_man, sl.content_addr(bob_man): bob_man}, "member_proofs": {"id/op-mp": m_pf}, "recipient_auth_proof": a_pf, "recipient_manifest": bob_man}
        add(f"d17-logic-delegation-member-class-{lbl_mp}-refuse", ["SL-GRNT-010"], "invocation", {"bundle": mp_bundle, "chain": dfx_mp["chain"], "executor_cfg": ecfg_mp, "invocation": inv_mp, "journal": {"journal_id": _h32(f"s13-mp-j-{lbl_mp}")}}, "REFUSE", "GRANT_CHILD_WIDER", f"draft.17 (_verify_backing_grant_chain L11482-11483): Child grant under member_class rule with {lbl_mp} refuses GRANT_CHILD_WIDER.", module="webauthn-fido2")

    # 13.4 verify_session_open (L12131): issuer signing op="open" MUST refuse WIRE_SIGNATURE; issuer signing op="close" ADMITS!
    fx_so = rm._base_invocation_fixture()
    g_so = fx_so["bundle"]["grants"][0]
    gid_so = sl.object_id(g_so["payload"])
    itx_so = fx_so["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    so_open_iss = sl.sign_envelope({
        "exp": now0 + 300, "executor": {"key": fx_so["executor_cfg"]["key"], "name": fx_so["executor_cfg"]["name"]},
        "genesis": GENESIS_MAIN, "iat": now0 - 10, "network": "main", "nonce": _h32("s13-so-iss-open"),
        "op": "open", "proof_path": [{"grant_id": gid_so, "issuance_txid": itx_so}],
        "quotas": [], "slot_binding": "slot:iss-open", "type": "seallink-session-open/1",
    }, [fx_so["_keys"]["alice_gr"]["sk"]])
    add("d17-logic-session-open-by-issuer-refuse", ["SL-GRNT-013"], "session_lifecycle", {"executor_cfg": fx_so["executor_cfg"], "journal": {"journal_id": _h32("s13-so-io-j")}, "steps": [{"bundle": fx_so["bundle"], "chain": fx_so["chain"], "kind": "session_open", "label": "issuer-open", "session_open": so_open_iss, "want_refusal": "WIRE_SIGNATURE", "want_verdict": "REFUSE"}]}, "ADMIT", None, "draft.17 (verify_session_open L12131): Grant issuer signing op='open' (not op='close') refuses WIRE_SIGNATURE.", module="bearer-sessions")

    # 13.5 verify_migration (L13108, L13109, L13138, L13141, L13142, L13143, L13275)
    def _mk_mig_s13(tag: str) -> dict[str, Any]:
        fx_m = rm._base_invocation_fixture()
        src_own, dst_own = _kp(f"s13m-so-{tag}"), _kp(f"s13m-do-{tag}")
        src_pol, dst_pol = {"kind": "key", "pk": src_own["comp"]}, {"kind": "key", "pk": dst_own["comp"]}
        src_reg, dst_reg = {"txid": _h32(f"s13m-sr-{tag}"), "vout": 0}, {"txid": _h32(f"s13m-dr-{tag}"), "vout": 0}
        src_rk, dst_rk = _kp(f"s13m-srk-{tag}"), _kp(f"s13m-drk-{tag}")
        src_pin = {"name": f"id/s13-msrc-{tag}", "owner_policy": src_pol, "registration": src_reg}
        dst_pin = {"name": f"id/s13-mdst-{tag}", "owner_policy": dst_pol, "registration": dst_reg}
        h_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": fx_m["_alice_reg"]}
        src_man = {"network": "main", "owner": src_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org", "receipt_key": src_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        dst_man = {"network": "main", "owner": dst_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org", "receipt_key": dst_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        al_man = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": dst_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
        ch_m = copy.deepcopy(fx_m["chain"])
        ch_m["names"][src_pin["name"]] = sv.make_name_history(src_pin["name"], src_reg, src_pol, {"m": {"h": sl.content_addr(src_man), "s": 1}}, first_height=748000, update_height=749000)
        ch_m["names"][dst_pin["name"]] = sv.make_name_history(dst_pin["name"], dst_reg, dst_pol, {"m": {"h": sl.content_addr(dst_man), "s": 1}}, first_height=748000, update_height=749000)
        ch_m["names"]["id/alice"] = sv.make_name_history("id/alice", fx_m["_alice_reg"], fx_m["_alice_owner_pol"], {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man), "s": 1}}, first_height=748000, update_height=749000)
        mid = _h32(f"s13m-id-{tag}")
        inv_obj = {"holder_name": "id/alice", "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32("s13m-i1"), "size_bytes": "12"}], "label": "work", "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
        jc_m = _h32(f"s13m-jc-{tag}")
        mp = {"dest_executor": dst_pin, "genesis": GENESIS_MAIN, "holder": h_pin, "inventory_sha256": inv_sha, "issued_at": now0 - 10, "journal_commitment": jc_m, "journal_pos": 10, "label": "work", "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1"}
        menv = sl.sign_envelope(mp, [src_rk["sk"]])
        f_sub = {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [], "source_journal_commitment": jc_m, "source_journal_pos": 10}
        f_stmt = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": src_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-fence", "subject": f_sub, "type": "seallink-statement/1"}, [src_rk["sk"]])
        ha_p = {"expires_at": now0 + 600, "genesis": GENESIS_MAIN, "issued_at": now0 - 10, "network": "main", "nonce": _h32(f"s13m-ha-{tag}"), "party_id": "holder-1", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(mp), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}
        h_assent = sl.sign_envelope(ha_p, [fx_m["_keys"]["alice_gr"]["sk"]])
        acc_p = {"genesis": GENESIS_MAIN, "issuer": dst_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": sl.object_id(f_stmt["payload"]), "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin}, "type": "seallink-statement/1"}
        acc_stmt = sl.sign_envelope(acc_p, [dst_rk["sk"]])
        return {
            "chain": ch_m, "dest_accept_stmt": acc_stmt, "_src_rk": src_rk, "_dst_rk": dst_rk, "_alice_sk": fx_m["_keys"]["alice_gr"]["sk"],
            "_f_sub": f_sub, "_ha_p": ha_p, "_acc_p": acc_p, "_src_pin": src_pin, "_dst_pin": dst_pin,
            "export_bundle": {"fencing_statement": f_stmt, "inventory": inv_obj, "source_journal_commitment": jc_m, "source_journal_pos": 10},
            "holder_assent": h_assent, "journal": {"journal_id": _h32(f"s13m-j-{tag}")}, "local_executor_pin": dst_pin,
            "manifests": {sl.content_addr(src_man): src_man, sl.content_addr(dst_man): dst_man, sl.content_addr(al_man): al_man}, "migration": menv, "mode": "activate",
        }

    m_fjc = _mk_mig_s13("bad-fjc")
    m_fjc["export_bundle"]["fencing_statement"] = sl.sign_envelope({**m_fjc["export_bundle"]["fencing_statement"]["payload"], "subject": {**m_fjc["_f_sub"], "source_journal_commitment": _h32("wrong-jc")}}, [m_fjc["_src_rk"]["sk"]])
    add("d17-logic-mig-fence-jc-mismatch-refuse", ["SL-SERV-003"], "migration", m_fjc, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.17 (verify_migration L13108): Fencing statement mismatched source_journal_commitment refuses SERVICE_MIGRATION_INVALID.", module="service-migration")
    m_finv = _mk_mig_s13("bad-finv")
    m_finv["export_bundle"]["fencing_statement"] = sl.sign_envelope({**m_finv["export_bundle"]["fencing_statement"]["payload"], "subject": {**m_finv["_f_sub"], "inventory_sha256": _h32("wrong-inv")}}, [m_finv["_src_rk"]["sk"]])
    add("d17-logic-mig-fence-inv-mismatch-refuse", ["SL-SERV-003"], "migration", m_finv, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.17 (verify_migration L13109): Fencing statement mismatched inventory_sha256 refuses SERVICE_MIGRATION_INVALID.", module="service-migration")
    for lbl_ha, ha_patch, want_ha_rc in [
        ("bad-target-type", {"target_type": "seallink-contract/1"}, "SERVICE_MIGRATION_INVALID"),
        ("bad-network", {"network": "regtest"}, "CHAIN_MISMATCH"),
        ("bad-genesis", {"genesis": _h32("wrong-gen")}, "CHAIN_MISMATCH"),
        ("future-issued-at", {"issued_at": now0 + 50}, "SERVICE_MIGRATION_INVALID"),
    ]:
        m_ha = _mk_mig_s13(f"ha-{lbl_ha}")
        m_ha["holder_assent"] = sl.sign_envelope({**m_ha["_ha_p"], **ha_patch}, [m_ha["_alice_sk"]])
        add(f"d17-logic-mig-holder-assent-{lbl_ha}-refuse", ["SL-SERV-003"], "migration", m_ha, "REFUSE", want_ha_rc, f"draft.17 / D20-FIX-16 (verify_migration): Holder assent {lbl_ha} refuses {want_ha_rc}.", module="service-migration")
    m_dsrc = _mk_mig_s13("bad-dsrc")
    m_dsrc["dest_accept_stmt"] = sl.sign_envelope({**m_dsrc["_acc_p"], "subject": {**m_dsrc["_acc_p"]["subject"], "source_executor": m_dsrc["_dst_pin"]}}, [m_dsrc["_dst_rk"]["sk"]])
    add("d17-logic-mig-dest-accept-wrong-src-refuse", ["SL-SERV-003"], "migration", m_dsrc, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.17 (verify_migration L13275): dest_accept_stmt wrong source_executor refuses SERVICE_MIGRATION_INVALID.", module="service-migration")

    # 13.6 verify_federation_disclosure (L13509, L13515, L13516, L13518, L13529, L13532)
    def _mk_fed_key_s13(tag: str, *, match_key: bool = True, with_quota: bool = True, ext_mut: bool = False) -> dict[str, Any]:
        fx_f = rm._base_invocation_fixture()
        peer_k = _kp(f"s13f-pk-{tag}")
        other_k = _kp(f"s13f-ok-{tag}")
        gp_f = copy.deepcopy(fx_f["bundle"]["grants"][0]["payload"])
        gp_f["recipient"] = {"key": peer_k["xonly"], "mode": "key"}
        if ext_mut:
            gp_f["capabilities"][0]["action"] = "mail/send"
            gp_f["capabilities"][0]["where"] = {}
            gp_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term"}]
        elif with_quota:
            gp_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
        else:
            gp_f["capabilities"][0].pop("quotas", None)
        g_f = sl.sign_envelope(gp_f, [fx_f["_keys"]["alice_gr"]["sk"]])
        itx_f = fx_f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_f["chain"]["txs"][itx_f]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_f)).hex()
        tp_pk = peer_k["xonly"] if match_key else other_k["xonly"]
        return {
            "chain": fx_f["chain"], "grant": g_f, "journal": {"journal_id": _h32(f"s13f-j-{tag}")},
            "peer_ctx": {"issuance_txid": itx_f, "peer_id": "peer-key-1", "phase": "screening"},
            "policy": {"local_executor_name": gp_f["executor"]["name"], "trusted_peer_keys": {"peer-key-1": {"m": 1, "pks": [tp_pk]}}, "trusted_peers": ["peer-key-1"]},
        }

    add("d17-logic-fed-screen-key-no-quotas-refuse", ["SL-SERV-004"], "federation", _mk_fed_key_s13("noq", match_key=True, with_quota=False), "REFUSE", "FEDERATION_POLICY_DENIED", "draft.17 (verify_federation_disclosure L13515/L13518): Screening grant with matching trusted_peer_key but missing quotas refuses FEDERATION_POLICY_DENIED.", module="federated-screening")
    add("d17-logic-fed-screen-key-ext-mut-refuse", ["SL-SERV-004"], "federation", _mk_fed_key_s13("extm", match_key=True, ext_mut=True), "REFUSE", "FEDERATION_POLICY_DENIED", "draft.17 (verify_federation_disclosure L13516/L13518): Screening grant with matching trusted_peer_key but external_mutation action refuses FEDERATION_POLICY_DENIED.", module="federated-screening")
    add("d17-logic-fed-screen-wrong-peer-key-refuse", ["SL-SERV-004"], "federation", _mk_fed_key_s13("badpk", match_key=False, with_quota=True), "REFUSE", "FEDERATION_POLICY_DENIED", "draft.17 (verify_federation_disclosure L13509/L13518): Screening grant with valid caps but mismatched trusted_peer_key refuses FEDERATION_POLICY_DENIED.", module="federated-screening")
    # pii_disclosure: 2 hops (L13529) & forbidden role 'relay' (L13532)
    for lbl_ph, hops_v in [("two-hops", [{"actor": "id/peer-b", "role": "recipient"}, {"actor": "id/peer-b", "role": "recipient"}]), ("forbidden-role-relay", [{"actor": "id/peer-b", "role": "relay"}])]:
        fx_ph = rm._base_invocation_fixture()
        pb_o = _kp(f"s13ph-o-{lbl_ph}")
        pb_p = {"kind": "key", "pk": pb_o["comp"]}
        pb_r = {"txid": _h32(f"s13ph-r-{lbl_ph}"), "vout": 0}
        fx_ph["chain"]["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_r, pb_p, {"link": {"grant": _kp(f"s13ph-g-{lbl_ph}")["xonly"]}}, first_height=748000, update_height=749000)
        gp_ph = copy.deepcopy(fx_ph["bundle"]["grants"][0]["payload"])
        gp_ph["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_p, "registration": pb_r}
        g_ph = sl.sign_envelope(gp_ph, [fx_ph["_keys"]["alice_gr"]["sk"]])
        itx_ph = fx_ph["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_ph["chain"]["txs"][itx_ph]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_ph)).hex()
        add(
            f"d17-logic-fed-pii-{lbl_ph}-refuse",
            ["SL-SERV-004"],
            "federation",
            {"chain": fx_ph["chain"], "grant": g_ph, "journal": {"journal_id": _h32(f"s13ph-j-{lbl_ph}")}, "peer_ctx": {"approval_command": {"dummy": 1}, "fields_sha256": _h32("s13ph-f"), "issuance_txid": itx_ph, "manifests": fx_ph["bundle"]["manifests"], "phase": "pii_disclosure", "route_hops": hops_v}, "policy": {"local_executor_name": gp_ph["executor"]["name"], "trusted_peers": ["id/peer-b"]}},
            "REFUSE",
            "FEDERATION_POLICY_DENIED",
            f"draft.17 (verify_federation_disclosure L13529/L13532): pii_disclosure with {lbl_ph} refuses FEDERATION_POLICY_DENIED.",
            module="federated-screening",
        )

    # 13.7 verify_log_checkpoint (L7795, L7802, L7803) & verify_log_fraud (L8409, L8411, L8460, L8464)
    l_own, l_role, l_seal = _kp("s13-log-o"), _kp("s13-log-r"), _kp("s13-log-s")
    l_pol, l_spol = {"kind": "key", "pk": l_own["comp"]}, {"kind": "key", "pk": l_seal["comp"]}
    l_reg = {"txid": _h32("s13-log-reg"), "vout": 0}
    l_gen_tx = _h32("s13-log-gen")
    l_gen_op = {"txid": l_gen_tx, "vout": 0}
    l_iss = {"name": "id/s13-notary", "owner_policy": l_pol, "registration": l_reg, "role_policy": {"m": 1, "pks": [l_role["xonly"]]}}
    l_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", "id/s13-notary", l_reg, l_gen_op)
    l_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l_gen_op, "issuer": l_iss, "log_id": l_lid, "network": "main",
        "next_log_policy": l_spol, "next_log_vout": 1, "prev_log_outpoint": l_gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l_cp1 = sl.sign_envelope(l_cp1_p, [l_role["sk"]])
    l_cp1_sid = sl.checkpoint_state_id(l_cp1_p)
    l_cp1_tx = _h32("s13-log-cp1")
    for lbl_lc, cp2_patch, bad_prev_opret in [
        ("bad-prev-cp-id", {"prev_checkpoint_id": _h32("wrong-prev-sid")}, False),
        ("bad-cum-count", {"cumulative_entries_count": 5}, False),
        ("bad-prev-tx-0x14", {}, True),
    ]:
        l_cp2_p = {
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, l_cp1_sid)]).hex(),
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": l_gen_op, "issuer": l_iss, "log_id": l_lid, "network": "main",
            "next_log_policy": l_spol, "next_log_vout": 1, "prev_checkpoint_id": l_cp1_sid,
            "prev_log_outpoint": {"txid": l_cp1_tx, "vout": 1}, "role": "notary", "seq": 2, "terminal": False,
            "type": "seallink-log-checkpoint/1", **cp2_patch,
        }
        l_cp2 = sl.sign_envelope(l_cp2_p, [l_role["sk"]])
        l_cp2_tx = _h32(f"s13-log-cp2-{lbl_lc}")
        ch_lc = copy.deepcopy(fx0["chain"])
        ch_lc["names"]["id/s13-notary"] = sv.make_name_history("id/s13-notary", l_reg, l_pol, {"link": {"notary": l_role["xonly"]}}, first_height=748000, update_height=749000)
        op1_h = sl.encode_opreturn(0x14, _h32("wrong-ca") if bad_prev_opret else sl.content_addr(l_cp1)).hex()
        op2_h = sl.encode_opreturn(0x14, sl.content_addr(l_cp2)).hex()
        ch_lc["txs"][l_gen_tx] = {"confirmed_height": 749100, "inputs": [], "outputs": {"0": {"script_pubkey_hex": _spk_hex(l_spol), "spent_by_txid": l_cp1_tx}}}
        ch_lc["txs"][l_cp1_tx] = {"confirmed_height": 749110, "inputs": [rm.make_policy_input(l_gen_tx, 0, l_spol)], "opreturn_hex": op1_h, "outputs": {"0": {"script_pubkey_hex": op1_h, "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(l_spol), "spent_by_txid": l_cp2_tx}}}
        ch_lc["txs"][l_cp2_tx] = {"confirmed_height": 749120, "inputs": [rm.make_policy_input(l_cp1_tx, 1, l_spol)], "opreturn_hex": op2_h, "outputs": {"0": {"script_pubkey_hex": op2_h, "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(l_spol)}}}
        add(f"d17-logic-log-cp-{lbl_lc}-refuse", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_lc, "checkpoint": l_cp2, "checkpoint_txid": l_cp2_tx, "prev_checkpoint": l_cp1, "prev_checkpoint_txid": l_cp1_tx}, "REFUSE", "CHAIN_FRAME_INVALID", f"draft.17 (verify_log_checkpoint L7795/L7802/L7803): Chained checkpoint with {lbl_lc} refuses CHAIN_FRAME_INVALID.")


def add_draft17_mutation_kill_cases(add: Callable[..., None]) -> None:
    _add_section10_cluster_d(add)
    _add_section11_cluster_e(add)
    _add_section12_cluster_f(add)
    _add_section13_logic_killers(add)
