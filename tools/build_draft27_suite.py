#!/usr/bin/env python3
"""Build minimal targeted v1.0.0-draft.27 Unit-1 closure regression vectors (D27-FIX-09).

Adds strictly 10 portable regression vectors (plus 2 predicate_narrowing rows in
constraints-and-schemas.json -> +12 total rows, well within the <= +15 budget)
covering all 6 Lean 4 Wave 1 behavioral fixes without any mega-mutation pack:
  1. SBUG-004 (D27-FIX-03): role-then-device equal (seq, statement_id) persists
     device statement-head + idempotent same-class skip control, and device
     superseded by role updates device head cleanly (2 rows).
  2. SBUG-010 (D27-FIX-04.3): 17th 0x13 proposal referencing truncated/missing
     b2_reg is strictly inert past cap=16 (ADMIT_AUTONOMOUS on B_1) (1 row).
  3. SBUG-021 (D27-FIX-04.4): honest same-state re-anchor of root L_0 seq==1
     updates confirmed_height, block_hash, AND log_root_height (exercising
     D27-FIX-08 expect_root_log_id) (1 row).
  4. SBUG-013 (D27-FIX-04.5): paired historical ward assent with durable
     guardian_slot closure at observed_height <= h_anchor (GUARDIAN_INACTIVE)
     vs observed_height > h_anchor (ADMIT) (2 rows).
  5. SBUG-001 (D27-FIX-04.1 / D27-FORK-2): paired depth-2 invocation with
     action_profiles.arg_types refusing uint53 eq <= prefix (GRANT_CHILD_WIDER)
     and admitting string eq <= prefix (ADMIT) (2 rows).
  6. SBUG-028 (D27-FIX-04.2 / D27-FORK-4): bearer_session on seal-mode backing
     grant with omitted or empty proof_path refuses SESSION_INVALID (2 rows).
"""
from __future__ import annotations

import copy
import json
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft22_suite as bd22
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex


def _name_upd(
    name: str,
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    txid: str,
    height: int,
    prev_txid: str,
    prev_pol: dict[str, Any],
    prev_vout: int = 0,
    vout: int = 0,
    opreturn_hex: str | None = None,
) -> dict[str, Any]:
    spk_b = sl.compile_script_policy(owner_pol)[0]
    u: dict[str, Any] = {
        "confirmed_height": height,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output(
            "NAME_UPDATE", spk_b, name=name.encode("utf-8"), value=sl.jcs_encode(val_obj)
        ).hex(),
        "owner_policy": owner_pol,
        "prev_input": {
            "sighash_bytes": [0x01],
            "txid": prev_txid,
            "vout": prev_vout,
            "witness_policy": prev_pol,
        },
        "txid": txid,
        "vout": vout,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    return u


def _iss_digest(grant_env: dict[str, Any]) -> str:
    gp = grant_env["payload"]
    return sl.signing_digest(
        {
            "genesis": gp["genesis"],
            "grant_content_addr": sl.content_addr(grant_env),
            "grant_id": sl.object_id(gp),
            "type": "seallink-issuance/1",
        }
    ).hex()


def add_draft27_conformance_cases(add: Callable[..., None]) -> None:
    """Append the 10 minimal targeted v1.0.0-draft.27 Unit-1 regression vectors (D27-FIX-09)."""
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # =========================================================================
    # 1. SBUG-004 (D27-FIX-03): Per-class statement-head write-skip gating (2 rows)
    # =========================================================================
    fx_st = rm._base_invocation_fixture()
    ch_st = copy.deepcopy(fx_st["chain"])
    al_rec = ch_st["names"]["id/alice"]
    al_reg = copy.deepcopy(al_rec["registration"])
    al_opol = copy.deepcopy(al_rec["updates"][0]["owner_policy"])
    al_pin = {"name": "id/alice", "owner_policy": al_opol, "registration": al_reg}
    k_dev = _kp("d27-sbug004-dev")
    dev_seal_tx = _h32("d27-sbug004-dev-seal")
    ref_itx = fx_st["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ref_h = int(ch_st["txs"][ref_itx]["confirmed_height"])
    ref_bh = ch_st["txs"][ref_itx]["block_hash"]
    ch_st["txs"][dev_seal_tx] = {
        "block_hash": ref_bh,
        "confirmed_height": ref_h,
        "inputs": [sv.make_segwit_input(_h32("d27-sbug004-dsf"), 0)],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(al_opol), "value_sat": 10000}},
    }
    dev_ent = {
        "ceiling": 2,
        "key": k_dev["xonly"],
        "label": "d27-dev",
        "network": "main",
        "owner": "id/alice",
        "presence": "declared",
        "salt": _h32("d27-sbug004-dsalt"),
        "seal": {"script_policy": al_opol, "txid": dev_seal_tx, "vout": 0},
        "type": "seallink-device-entry/1",
    }
    dev_root, dev_pfs = sl.build_salted_set_merkle([dev_ent], depth=16, mask_seed=b"\x27" * 32)
    dev_head = {
        "merkle_root": dev_root,
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "set_kind": "devices",
        "type": "seallink-set-head/1",
    }
    dev_hca = sl.content_addr(dev_head)
    dev_proof = {"entry": dev_ent, "head": dev_head, "proof": dev_pfs[sl.signing_digest(dev_ent).hex()]}
    man_d27 = {
        "network": "main",
        "owner": "id/alice",
        "seq": 2,
        "sets": {"devices": {"seq": 1, "sha256": dev_hca}},
        "type": "seallink-manifest/1",
    }
    man_d27_h = sl.content_addr(man_d27)
    al_lu = al_rec["updates"][-1]
    al_np = sl.parse_name_output_raw(bytes.fromhex(al_lu["output_script_hex"]))
    al_nv = json.loads(al_np["value_bytes"].decode("utf-8"))
    al_nv["m"] = {"h": man_d27_h, "s": 2}
    al_lu["output_script_hex"] = sl.encode_name_output(
        al_np["op"], bytes.fromhex(al_np["trailing_script_pubkey"]), name=b"id/alice", value=sl.jcs_encode(al_nv)
    ).hex()
    st_b_p = {
        "body_sha256": _h32("d27-sbug004-body-b"),
        "genesis": GENESIS_MAIN,
        "issuer": al_pin,
        "network": "main",
        "not_after": now0 + 600,
        "not_before": now0 - 60,
        "seq": 5,
        "statement_kind": "profile-section",
        "subject": {"section_kind": "org.example/bio", "visibility": "public"},
        "type": "seallink-statement/1",
    }
    st_a_p = {**st_b_p, "body_sha256": _h32("d27-sbug004-body-a")}
    st_role_b = sl.sign_envelope(st_b_p, [fx_st["_keys"]["alice_gr"]["sk"]])
    st_dev_b = sl.sign_envelope(st_b_p, [k_dev["sk"]])
    st_dev_a = sl.sign_envelope(st_a_p, [k_dev["sk"]])

    add(
        "d27-sbug004-role-then-device-same-seq-persists-device-head",
        ["SL-IDEN-005"],
        "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d27-sbug004-j1")},
            "steps": [
                {
                    "chain": copy.deepcopy(ch_st),
                    "expect_entries_delta": 1,
                    "kind": "statement",
                    "label": "role-seq5-sb",
                    "statement": st_role_b,
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "device_proof": dev_proof,
                    "expect_entries_delta": 2,
                    "kind": "statement",
                    "label": "device-seq5-sb-must-write",
                    "owner_manifest": man_d27,
                    "statement": st_dev_b,
                    "trust_root_pin": al_pin,
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "device_proof": dev_proof,
                    "expect_entries_delta": 0,
                    "kind": "statement",
                    "label": "device-seq5-sb-idempotent-skip",
                    "owner_manifest": man_d27,
                    "statement": st_dev_b,
                    "trust_root_pin": al_pin,
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "expect_entries_delta": 0,
                    "kind": "statement",
                    "label": "role-seq5-sb-idempotent-skip",
                    "statement": st_role_b,
                    "want_verdict": "ADMIT",
                },
            ],
        },
        "ADMIT",
        None,
        "D27-FIX-03 (SBUG-004): Role (seq=5, S_b) followed by Device (seq=5, S_b) MUST persist device statement-head (not skip via role floor), while same-class repeats skip idempotently.",
    )
    add(
        "d27-sbug004-dev-superseded-by-role-updates-device-head",
        ["SL-IDEN-005"],
        "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d27-sbug004-j2")},
            "steps": [
                {
                    "chain": copy.deepcopy(ch_st),
                    "device_proof": dev_proof,
                    "expect_entries_delta": 2,
                    "kind": "statement",
                    "label": "device-seq5-sa",
                    "owner_manifest": man_d27,
                    "statement": st_dev_a,
                    "trust_root_pin": al_pin,
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "expect_entries_delta": 1,
                    "kind": "statement",
                    "label": "role-supersedes-seq5-sb",
                    "statement": st_role_b,
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "device_proof": dev_proof,
                    "expect_entries_delta": 0,
                    "kind": "statement",
                    "label": "device-seq5-sb-equal-rank-refuses",
                    "owner_manifest": man_d27,
                    "statement": st_dev_b,
                    "trust_root_pin": al_pin,
                    "want_refusal": "MANIFEST_ROLLBACK",
                    "want_verdict": "REFUSE",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "device_proof": dev_proof,
                    "expect_entries_delta": 0,
                    "kind": "statement",
                    "label": "device-seq5-sb-repeat-refuses",
                    "owner_manifest": man_d27,
                    "statement": st_dev_b,
                    "trust_root_pin": al_pin,
                    "want_refusal": "MANIFEST_ROLLBACK",
                    "want_verdict": "REFUSE",
                },
                # D28P2-FORK-1 (H-S1-01/02/03): replay reaches the same heads, and the device
                # moves on only by a strictly higher sequence.
                {"kind": "replay_restart", "label": "restart"},
                {
                    "chain": copy.deepcopy(ch_st),
                    "device_proof": dev_proof,
                    "expect_entries_delta": 1,
                    "kind": "statement",
                    "label": "device-seq6-advances",
                    "owner_manifest": man_d27,
                    "statement": sl.sign_envelope({**st_b_p, "body_sha256": _h32("d27-sbug004-body-c"), "seq": 6}, [k_dev["sk"]]),
                    "trust_root_pin": al_pin,
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "expect_entries_delta": 0,
                    "kind": "statement",
                    "label": "superseded-role-seq5-refuses",
                    "statement": st_role_b,
                    "want_refusal": "MANIFEST_ROLLBACK",
                    "want_verdict": "REFUSE",
                },
                {
                    "chain": copy.deepcopy(ch_st),
                    "expect_entries_delta": 0,
                    "kind": "statement",
                    "label": "role-seq7-earlier-issuance-refuses",
                    "statement": sl.sign_envelope(
                        {**st_b_p, "body_sha256": _h32("d27-sbug004-body-d"), "not_before": now0 - 120, "seq": 7},
                        [fx_st["_keys"]["alice_gr"]["sk"]],
                    ),
                    "want_refusal": "MANIFEST_ROLLBACK",
                    "want_verdict": "REFUSE",
                },
            ],
        },
        "ADMIT",
        None,
        "D27-FIX-03 (SBUG-004) / D28P2-FORK-1 (H-S1-01): After Device writes (seq=5, S_a) and Role supersedes with (seq=5, S_b), Device signing (seq=5, S_b) MUST refuse MANIFEST_ROLLBACK: equality never replaces a head. The device advances only to seq=6, and a later role statement may not predate it.",
    )

    # =========================================================================
    # 2. SBUG-010 (D27-FIX-04.3): 17th 0x13 with truncated/missing b2_reg is inert (1 row)
    # =========================================================================
    rb_10 = bd11._build_autonomous_origin_rebind_fixture("d27-sbug010-cap16", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    ch_10 = rb_10["chain"]
    b1_u10 = ch_10["names"]["id/alice-v1"]["updates"]
    b1_u10.pop()
    ch_10["txs"].pop(rb_10["_t_rebind_txid"], None)
    ch_10["txs"].pop(rb_10["_t_offer_txid"], None)
    b2_u10 = ch_10["names"]["id/alice-v2"]["updates"]
    b2_u10.pop()
    ch_10["txs"][rb_10["_b2"]["registration"]["txid"]]["outputs"]["0"].pop("spent_by_txid", None)
    b2_pol10, b1_pol10 = rb_10["_b2_pol"], rb_10["_b1_pol"]
    b2_reg10 = rb_10["_b2"]["registration"]
    prev_b1_10, prev_b2_10 = b1_u10[-1], b2_u10[-1]
    for cyc in range(17):
        h_off_c = 749410 + cyc * 10
        h_13_c, h_10_c = h_off_c + 2, h_off_c + 4
        toff_tx, t13_tx, t10_tx = _h32(f"d27-s10-off-{cyc}"), _h32(f"d27-s10-13-{cyc}"), _h32(f"d27-s10-10-{cyc}")
        b2_c_id = _h32(f"d27-s10-b2id-{cyc}")
        u_off_c = _name_upd("id/alice-v2", b2_pol10, {}, txid=toff_tx, height=h_off_c, prev_txid=prev_b2_10["txid"], prev_pol=b2_pol10)
        b2_u10.append(u_off_c)
        ch_10["txs"][toff_tx] = {
            "confirmed_height": h_off_c,
            "version": 0x7100,
            "inputs": [{**rm.make_policy_input(prev_b2_10["txid"], 0, b2_pol10), "prevout_script_pubkey_hex": prev_b2_10["output_script_hex"]}],
            "outputs": {
                "0": {"script_pubkey_hex": u_off_c["output_script_hex"], "value_sat": 1000000},
                "1": {"script_pubkey_hex": _spk_hex(b2_pol10), "spent_by_txid": t13_tx, "value_sat": 10000},
            },
        }
        prev_b2_10 = u_off_c
        if cyc < 16:
            op13_c = sl.encode_opreturn(0x13, b2_c_id, b2_reg_txid_hex=b2_reg10["txid"], b2_reg_vout=0, delay_blocks=144).hex()
            u_13_c = _name_upd("id/alice-v1", b1_pol10, {}, txid=t13_tx, height=h_13_c, prev_txid=prev_b1_10["txid"], prev_pol=b1_pol10, prev_vout=prev_b1_10["vout"], vout=1, opreturn_hex=op13_c)
            b1_u10.append(u_13_c)
            ch_10["txs"][t13_tx] = {
                "confirmed_height": h_13_c,
                "version": 0x7100,
                "inputs": [
                    {**rm.make_policy_input(prev_b1_10["txid"], prev_b1_10["vout"], b1_pol10), "prevout_script_pubkey_hex": prev_b1_10["output_script_hex"]},
                    rm.make_policy_input(toff_tx, 1, b2_pol10),
                ],
                "outputs": {"0": {"script_pubkey_hex": op13_c, "value_sat": 0}, "1": {"script_pubkey_hex": u_13_c["output_script_hex"], "value_sat": 1000000}},
            }
            op10_c = sl.encode_opreturn(0x10, b2_c_id).hex()
            u_10_c = _name_upd("id/alice-v1", b1_pol10, {}, txid=t10_tx, height=h_10_c, prev_txid=t13_tx, prev_pol=b1_pol10, prev_vout=1, opreturn_hex=op10_c)
            b1_u10.append(u_10_c)
            prev_b1_10 = u_10_c
        else:
            # 17th 0x13 proposal references a truncated/missing b2_reg (absent from chain.names & chain.txs):
            # cap >= 16 MUST fire strictly BEFORE b2_reg lookup -> ADMIT_AUTONOMOUS on B_1 (NOT ORIGIN_STATUS_INCOMPLETE)!
            missing_b2_reg_txid = _h32("d27-sbug010-missing-b2-reg")
            op13_17 = sl.encode_opreturn(0x13, b2_c_id, b2_reg_txid_hex=missing_b2_reg_txid, b2_reg_vout=0, delay_blocks=144).hex()
            u_13_17 = _name_upd("id/alice-v1", b1_pol10, {}, txid=t13_tx, height=h_13_c, prev_txid=prev_b1_10["txid"], prev_pol=b1_pol10, prev_vout=prev_b1_10["vout"], vout=1, opreturn_hex=op13_17)
            b1_u10.append(u_13_17)
            ch_10["txs"][t13_tx] = {
                "confirmed_height": h_13_c,
                "version": 0x7100,
                "inputs": [
                    {**rm.make_policy_input(prev_b1_10["txid"], prev_b1_10["vout"], b1_pol10), "prevout_script_pubkey_hex": prev_b1_10["output_script_hex"]},
                    rm.make_policy_input(toff_tx, 1, b2_pol10),
                ],
                "outputs": {"0": {"script_pubkey_hex": op13_17, "value_sat": 0}, "1": {"script_pubkey_hex": u_13_17["output_script_hex"], "value_sat": 1000000}},
            }
            prev_b1_10 = u_13_17
    rb_10["origin_bundle"]["voluntary_rebind_bindings"] = []
    add(
        "d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {
            "chain": ch_10,
            "expect_active_name": "id/alice-v1",
            "expect_rebind_outcome": "cancelled_restored",
            "origin_bundle": rb_10["origin_bundle"],
            "trusted_origin_issuer_pins": rb_10["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "D27-FIX-04.3 (SBUG-010): After 16 cancelled 0x13+0x10 cycles on B_1, a 17th 0x13 referencing a missing/truncated b2_reg MUST be ignored past cap=16 (ADMIT_AUTONOMOUS on B_1, not ORIGIN_STATUS_INCOMPLETE).",
    )

    # =========================================================================
    # 3. SBUG-021 (D27-FIX-04.4): Honest same-state re-anchor of root L_0 seq==1 (1 row)
    # =========================================================================
    log_r1 = bd22._mk_4cp_log("d27-sbug021-r1", "notary", None)
    ch_r1_init = copy.deepcopy(log_r1["chain"])
    tx0_r1 = log_r1["cp_txs"][0]
    cp0_r1 = log_r1["cps"][0]
    lid_r1 = log_r1["log_id"]
    for _drop_tx in log_r1["cp_txs"][1:]:
        ch_r1_init["txs"].pop(_drop_tx, None)
    ch_r1_init["txs"][tx0_r1]["outputs"]["1"].pop("spent_by_txid", None)
    ch_r1_init["txs"][tx0_r1].pop("opreturn_hex", None)
    rm.normalize_chain_fixture(ch_r1_init)
    h0_r1 = int(ch_r1_init["txs"][tx0_r1]["confirmed_height"])
    bh0_r1 = ch_r1_init["txs"][tx0_r1]["block_hash"]
    ch_r1_reorg = copy.deepcopy(ch_r1_init)
    h_new_r1 = h0_r1 + 2
    bh_new_r1 = _h32("d27-sbug021-reorg-bh")
    ch_r1_reorg["blocks"] = {bk: hv for bk, hv in ch_r1_reorg["blocks"].items() if bk != bh0_r1 and hv != h_new_r1}
    ch_r1_reorg["blocks"][bh_new_r1] = h_new_r1
    bt0_r1 = int(ch_r1_reorg.setdefault("block_times", {}).get(str(h0_r1), now0 - 600))
    ch_r1_reorg["block_times"][str(h_new_r1)] = bt0_r1 + 20
    ch_r1_reorg["txs"][tx0_r1]["block_hash"] = bh_new_r1
    ch_r1_reorg["txs"][tx0_r1]["confirmed_height"] = h_new_r1
    ch_r1_reorg["txs"][tx0_r1]["block_time"] = bt0_r1 + 20

    add(
        "d27-sbug021-root-seq1-honest-reanchor-updates-lrh",
        ["SL-CONT-012"],
        "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d27-sbug021-j")},
            "steps": [
                {
                    "chain": copy.deepcopy(ch_r1_init),
                    "checkpoint": cp0_r1,
                    "checkpoint_txid": tx0_r1,
                    "expect_cumulative_entries_count": 0,
                    "expect_entries_delta": 1,
                    "expect_peaks_len": 0,
                    "expect_root_log_id": lid_r1,
                    "kind": "log_checkpoint",
                    "label": "seq1-initial",
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_r1_init),
                    "checkpoint": cp0_r1,
                    "checkpoint_txid": tx0_r1,
                    "expect_entries_delta": 0,
                    "expect_root_log_id": lid_r1,
                    "kind": "log_checkpoint",
                    "label": "seq1-idempotent",
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_r1_reorg),
                    "checkpoint": cp0_r1,
                    "checkpoint_txid": tx0_r1,
                    "expect_cumulative_entries_count": 0,
                    "expect_entries_delta": 1,
                    "expect_peaks_len": 0,
                    "expect_root_log_id": lid_r1,
                    "kind": "log_checkpoint",
                    "label": "seq1-honest-reanchor-updates-lrh",
                    "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_r1_reorg),
                    "checkpoint": cp0_r1,
                    "checkpoint_txid": tx0_r1,
                    "expect_entries_delta": 0,
                    "expect_root_log_id": lid_r1,
                    "kind": "log_checkpoint",
                    "label": "seq1-reanchor-idempotent",
                    "want_verdict": "ADMIT",
                },
            ],
        },
        "ADMIT",
        None,
        "D27-FIX-04.4 (SBUG-021) + D27-FIX-08: Honest same-state re-anchor of root L_0 seq==1 persists updated confirmed_height, block_hash, and log_root_height=h_cp (verified via subsequent idempotent step & expect_root_log_id).",
    )

    # =========================================================================
    # 4. SBUG-013 (D27-FIX-04.5): Historical guardian_slot closure horizon (2 rows)
    # =========================================================================
    of_13 = rm._base_origin_fixture()
    ch_13 = of_13["chain"]
    gp_13 = of_13["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol_13 = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gp_13["disposer_pk"], gp_13["arbiter_pk"])}
    g2_own_13 = _kp("o-g2-own")
    g2_gr_13 = of_13["_keys"]["g2_gr"]
    g2_seal_13 = _kp("d27-sbug013-g2-seal")
    g2_pin_13 = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_own_13["comp"]}, "registration": {"txid": _h32("g2-reg"), "vout": 0}}
    act_pol_2 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(gp_13["disposer_pk"], g2_seal_13["comp"])}
    g2_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol_2,
        "active_vout": 0,
        "genesis": GENESIS_MAIN,
        "guardian": g2_pin_13,
        "issuer": of_13["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main",
        "origin_id": of_13["_origin_id"],
        "prev_outpoint": {"txid": _h32("os2-vac"), "vout": 0},
        "revision": 1,
        "slot": 2,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": of_13["_maj_unix"]},
        "type": "seallink-guardian/1",
    }
    g2_rec = sl.sign_envelope(g2_rec_p, [of_13["_keys"]["reg_cred"]["sk"]])
    g2_assent = sl.sign_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "network": "main",
            "nonce": _h32("d27-s13-g2-an"),
            "party_id": "slot-2",
            "party_name": "id/parent-b",
            "party_role": "guardian",
            "target_id": sl.object_id(g2_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [g2_gr_13["sk"]],
    )
    g2_init_tx = _h32("d27-s13-g2-0x12")
    ch_13["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", g2_pin_13["registration"], g2_pin_13["owner_policy"], {"link": {"grant": g2_gr_13["xonly"]}}, first_height=748000, update_height=748600
    )
    ch_13["txs"][_h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = g2_init_tx
    g2_init_opr = sl.encode_opreturn(0x12, sl.content_addr(g2_rec)).hex()
    ch_13["txs"][g2_init_tx] = {
        "confirmed_height": 749020,
        "inputs": [rm.make_policy_input(_h32("os2-vac"), 0, vac_pol_13)],
        "outputs": {
            "0": {"script_pubkey_hex": _spk_hex(act_pol_2), "value_sat": 10000},
            "1": {"script_pubkey_hex": g2_init_opr, "value_sat": 0},
        },
    }
    of_13["origin_bundle"]["guardian_records"].append(g2_rec)
    of_13["origin_bundle"]["guardian_assents"].append(g2_assent)
    of_13["origin_bundle"]["initial_guardian_disclosures"]["2"] = {"salt_hex": _h32("salt-g2"), "name_pin": g2_pin_13}
    h_anc_13 = 750050
    t_anc_13 = 1795219500
    wa_13_p = {
        "expires_at": t_anc_13 + 3600,
        "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "contract_assent", "origin_id": of_13["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
        "issued_at": t_anc_13 - 60,
        "network": "main",
        "nonce": _h32("d27-s13-wa-n"),
        "party_id": "student-1",
        "party_name": "id/child-leo",
        "party_role": "student_ward",
        "target_id": sl.object_id(of_13["contract"]),
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    wa_13_env = {
        "guardian_approvals": [
            {
                "guardian_name": "id/parent-a",
                "revision": 1,
                "signatures": {
                    "policy": {"m": 1, "pks": [of_13["_keys"]["g1_gr"]["xonly"]]},
                    "sigs": [{"pk": of_13["_keys"]["g1_gr"]["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(wa_13_p, 1, "id/parent-a"), of_13["_keys"]["g1_gr"]["sk"])}],
                },
                "slot": 1,
            },
            {
                "guardian_name": "id/parent-b",
                "revision": 1,
                "signatures": {
                    "policy": {"m": 1, "pks": [g2_gr_13["xonly"]]},
                    "sigs": [{"pk": g2_gr_13["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(wa_13_p, 2, "id/parent-b"), g2_gr_13["sk"])}],
                },
                "slot": 2,
            },
        ],
        "payload": wa_13_p,
    }
    wa_13_atx = _h32("d27-s13-wa-0x01")
    wa_13_opr = sl.encode_opreturn(0x01, sl.content_addr(wa_13_env)).hex()
    ch_13["txs"][wa_13_atx] = {
        "confirmed_height": h_anc_13,
        "inputs": [sv.make_segwit_input(_h32("d27-s13-wa-f"), 0)],
        "outputs": {"0": {"script_pubkey_hex": wa_13_opr, "value_sat": 0}},
    }
    g1_aop_13 = {"txid": _h32("og1-init-0x12"), "vout": 0}
    j_13_le = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [
            {
                "kind": "closure",
                "body": {
                    "cause": "SEAL_SPENT",
                    "observed_at": t_anc_13,
                    "observed_height": h_anc_13,
                    "spend_txid": "0" * 64,
                    "subject": {"origin_id": of_13["_origin_id"], "outpoint": g1_aop_13, "subject_kind": "guardian_slot"},
                },
            }
        ],
        "journal_id": _h32("d27-s13-j-le"),
    }
    j_13_gt = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [
            {
                "kind": "closure",
                "body": {
                    "cause": "SEAL_SPENT",
                    "observed_at": t_anc_13 + 600,
                    "observed_height": h_anc_13 + 1,
                    "spend_txid": "0" * 64,
                    "subject": {"origin_id": of_13["_origin_id"], "outpoint": g1_aop_13, "subject_kind": "guardian_slot"},
                },
            }
        ],
        "journal_id": _h32("d27-s13-j-gt"),
    }
    add(
        "d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse",
        ["SL-ORIG-006", "SL-CONT-004"],
        "assent",
        {
            "anchor_height": h_anc_13,
            "anchor_time": t_anc_13,
            "assent": wa_13_env,
            "assent_anchor_txid": wa_13_atx,
            "chain": copy.deepcopy(ch_13),
            "contract": of_13["contract"],
            "journal": j_13_le,
            "origin_bundle": copy.deepcopy(of_13["origin_bundle"]),
            "trusted_origin_issuer_pins": of_13["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "GUARDIAN_INACTIVE",
        "D27-FIX-04.5 (SBUG-013): Historical anchored ward assent with durable guardian_slot closure at observed_height == h_anchor (<= h_anchor) halts slot 1 -> GUARDIAN_INACTIVE.",
    )
    add(
        "d27-sbug013-hist-guardian-slot-closure-gt-hanchor-admit",
        ["SL-ORIG-006", "SL-CONT-004"],
        "assent",
        {
            "anchor_height": h_anc_13,
            "anchor_time": t_anc_13,
            "assent": wa_13_env,
            "assent_anchor_txid": wa_13_atx,
            "chain": copy.deepcopy(ch_13),
            "contract": of_13["contract"],
            "journal": j_13_gt,
            "origin_bundle": copy.deepcopy(of_13["origin_bundle"]),
            "trusted_origin_issuer_pins": of_13["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "D27-FIX-04.5 (SBUG-013): Historical anchored ward assent with durable guardian_slot closure at observed_height == h_anchor + 1 (> h_anchor) ignores post-anchor halt -> ADMIT.",
    )

    # =========================================================================
    # 5. SBUG-001 (D27-FIX-04.1 / D27-FORK-2): Schema-type-aware eq <= prefix narrowing (2 rows)
    # =========================================================================
    def _mk_sbug001_inv(tag: str, parent_where: dict[str, Any], child_where: dict[str, Any]) -> dict[str, Any]:
        dfx = rm._delegation_fx()
        act_name = "org.example/paged-read"
        tgt_s = dfx["invocation"]["payload"]["target"]
        q_cnt = {"kind": "seallink/count", "max": "5", "resource": tgt_s, "unit": "calls", "window": "term"}
        ap_override = {
            "allowed_where_predicates": {"folder": ["eq", "prefix"], "page": ["eq", "in", "prefix", "range"]},
            "allows_bearer_session": False,
            "allows_executor_ref": False,
            "arg_types": {"folder": "string", "page": "uint53"},
            "args_schema": {
                "additionalProperties": False,
                "properties": {
                    "folder": {"type": "string"},
                    "page": {"maximum": 9007199254740991, "minimum": 0, "type": "integer"},
                },
                "type": "object",
            },
            "discloses_data": False,
            "external_mutation": False,
            "guardian_event_class": "routine_read",
            "mechanical": True,
            "quota_consuming": False,
            "require_seal": True,
            "required_quotas": [],
            "risk_class": 2,
            "target_authority": "station_host",
            "target_pattern": "^station:([a-z0-9][a-z0-9./_-]{0,254}):([a-z0-9][a-z0-9._-]{0,63})$",
        }
        dfx["executor_cfg"] = {
            **dfx["executor_cfg"],
            "action_profiles": {act_name: ap_override},
            "actions": [act_name],
        }
        rg_p = copy.deepcopy(dfx["bundle"]["grants"][0]["payload"])
        rg_p["capabilities"] = [{"action": act_name, "quotas": [{**q_cnt, "max": "10"}], "target": tgt_s, "where": copy.deepcopy(parent_where)}]
        rg_p["delegate"]["pools"] = [{**q_cnt, "max": "10"}]
        rg_p["delegate"]["groups"][0]["template"]["capabilities"] = [
            {"action": act_name, "quotas": [copy.deepcopy(q_cnt)], "target": tgt_s, "where": copy.deepcopy(parent_where)}
        ]
        rg_env = sl.sign_envelope(rg_p, [dfx["_keys"]["alice_gr"]["sk"]])
        rg_id = sl.object_id(rg_p)
        cg_p = copy.deepcopy(dfx["bundle"]["grants"][1]["payload"])
        cg_p["parent"]["grant_id"] = rg_id
        cg_p["capabilities"] = [{"action": act_name, "quotas": [copy.deepcopy(q_cnt)], "target": tgt_s, "where": copy.deepcopy(child_where)}]
        cg_env = sl.sign_envelope(cg_p, [rm._kp("del-key")["sk"]])
        cg_id = sl.object_id(cg_p)
        itx_r = dfx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        itx_c = dfx["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
        opr_r = sl.encode_opreturn(0x01, _iss_digest(rg_env)).hex()
        opr_c = sl.encode_opreturn(0x01, _iss_digest(cg_env)).hex()
        dfx["chain"]["txs"][itx_r].pop("opreturn_hex", None)
        dfx["chain"]["txs"][itx_r]["outputs"]["0"] = {"script_pubkey_hex": opr_r, "value_sat": 0}
        dfx["chain"]["txs"][itx_c].pop("opreturn_hex", None)
        dfx["chain"]["txs"][itx_c]["outputs"]["0"] = {"script_pubkey_hex": opr_c, "value_sat": 0}
        inv_p = copy.deepcopy(dfx["invocation"]["payload"])
        inv_p["action"] = act_name
        inv_p["arguments"] = {"folder": "Invoices", "page": 10}
        inv_p["nonce"] = _h32(f"d27-sbug001-n-{tag}")
        inv_p["proof_path"] = [{"grant_id": rg_id, "issuance_txid": itx_r}, {"grant_id": cg_id, "issuance_txid": itx_c}]
        inv_env = sl.sign_envelope(inv_p, [dfx["_keys"]["agent_req"]["sk"]])
        dfx["bundle"]["grants"] = [rg_env, cg_env]
        return {
            "bundle": dfx["bundle"],
            "chain": dfx["chain"],
            "executor_cfg": dfx["executor_cfg"],
            "invocation": inv_env,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32(f"d27-sbug001-j-{tag}")},
        }

    add(
        "d27-sbug001-uint53-eq-prefix-narrowing-refuse",
        ["SL-WIRE-017", "SL-GRNT-010"],
        "invocation",
        _mk_sbug001_inv("uint53-refuse", {"page": {"prefix": "1"}}, {"page": {"eq": "10"}}),
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "D27-FIX-04.1 (SBUG-001 / D27-FORK-2): Depth-2 child narrowing uint53-typed argument via eq('10') <= prefix('1') MUST fail closed GRANT_CHILD_WIDER.",
    )
    add(
        "d27-sbug001-string-eq-prefix-narrowing-admit",
        ["SL-WIRE-017", "SL-GRNT-010"],
        "invocation",
        _mk_sbug001_inv("str-admit", {"folder": {"prefix": "Inv"}}, {"folder": {"eq": "Invoices"}}),
        "ADMIT",
        None,
        "D27-FIX-04.1 (SBUG-001 / D27-FORK-2): Paired control — depth-2 child narrowing string-typed argument via eq('Invoices') <= prefix('Inv') ADMITS cleanly.",
    )

    # =========================================================================
    # 6. SBUG-028 (D27-FIX-04.2 / D27-FORK-4): Mandatory proof_path on bearer_session (2 rows)
    # =========================================================================
    for _pp_tag, _pp_val, _pp_desc in (
        ("missing", None, "omitting proof_path"),
        ("empty", [], "carrying empty proof_path=[]"),
    ):
        fx_pp = rm._base_invocation_fixture()
        g_pp = fx_pp["bundle"]["grants"][0]
        gid_pp = sl.object_id(g_pp["payload"])
        tok_pp = _h32(f"d27-sbug028-tok-{_pp_tag}")
        sess_obj: dict[str, Any] = {
            "closed": False,
            "exp": now0 + 600,
            "grant_id": gid_pp,
            "quotas": [],
            "recorded_at": now0 - 5,
            "root_recent_height": int(fx_pp["chain"]["blocks"][g_pp["payload"]["recent_block"]]),
            "session_id": _h32(f"d27-sbug028-sid-{_pp_tag}"),
            "slot_binding": f"slot:d27-pp-{_pp_tag}",
        }
        if _pp_val is not None:
            sess_obj["proof_path"] = _pp_val
        add(
            f"d27-sbug028-bearer-session-{_pp_tag}-proof-path-refuse",
            ["SL-GRNT-013"],
            "bearer_session",
            {
                "action": "mail/read",
                "actual_message_meta": {"folder": "Invoices"},
                "arguments": {"folder": "Invoices", "message_id": "m1"},
                "chain": fx_pp["chain"],
                "executor_cfg": fx_pp["executor_cfg"],
                "grant_env": g_pp,
                "journal": {
                    "chain_scope": ["main", GENESIS_MAIN],
                    "journal_id": _h32(f"d27-sbug028-j-{_pp_tag}"),
                    "sessions": {sl.sha256(tok_pp.encode("utf-8")).hex(): sess_obj},
                },
                "manifests": fx_pp["bundle"]["manifests"],
                "slot_binding": f"slot:d27-pp-{_pp_tag}",
                "target": "mailbox:id/alice:work",
                "token": tok_pp,
            },
            "REFUSE",
            "SESSION_INVALID",
            f"D27-FIX-04.2 (SBUG-028 / D27-FORK-4): verify_bearer_session on seal-mode backing grant {_pp_desc} MUST refuse SESSION_INVALID.",
            module="bearer-sessions",
        )
