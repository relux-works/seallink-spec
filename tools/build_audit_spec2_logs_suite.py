#!/usr/bin/env python3
"""Regression vectors for the draft.16 `0x14` logs / fraud-proof / Gatekeeper audit (audit-artifacts/spec2-logs/REPORT.md).

Every finding gets a negative vector that FAILS on the audited base and a nearby positive control:

  F-01  fraud proofs citing checkpoints anchored OFF the log's single-use-seal chain (hot-key-only kill switch)
  F-02  Mode 3 absent-slot initial-entry invariants only bind the ADJACENT successor checkpoint
  F-03  Mode 4 proves a forged prev_checkpoint_id (cp_prev bound by the seal, not by cp_next's claim)
  F-04  hardened Gatekeeper: an eternal act never discharges a log-pinned notary's target: veto
  F-05  max_total_0x14_steps is ONE cumulative budget per verification call (incl. predecessor hops)
  F-06  reorg re-anchor after RBF of T_{seq-2}: same denial state over an orphaned head is not equivocation
  F-07  expected_log_id may name an authenticated predecessor log
(F-08 is the updated `d16-h13-contract-ruling-clause-index-oob-refuse` vector in build_draft16_suite.py.)
"""
from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft14_suite as bd14
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-a16s2-hex:{label}".encode("utf-8")).hex()


def _spk_hex(policy: dict[str, Any]) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def _fraud_base(eco: dict[str, Any], mode: str, role: str) -> dict[str, Any]:
    return {
        "fraud_mode": mode, "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco["gen_op"], "log_id": eco["log_id"],
        "network": "main", "role": role, "type": "seallink-log-fraud/1",
    }


def _offchain_anchor(chain: dict[str, Any], txid: str, height: int, cp_env: dict[str, Any], label: str) -> None:
    """Self-funded 0x14 anchor that spends an unrelated UTXO (NOT the log seal)."""
    chain["txs"][txid] = {
        "block_hash": _h32(f"blk-{label}"), "confirmed_height": height,
        "inputs": [sv.make_segwit_input(_h32(f"fund-{label}"), 0)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex(), "outputs": {},
    }


def add_audit_spec2_logs_cases(add: Callable[..., None]) -> None:
    # =========================================================================================
    # F-01: off-seal-chain checkpoints signed by a leaked hot link.cred key never prove fraud
    # =========================================================================================
    e1 = bd11._build_log_ecosystem("a16s2-f01", role="cred", with_4_checkpoints=False)
    hot = e1["iss_role"]["sk"]
    dk1 = e1["denial_key"]

    fa_p = copy.deepcopy(e1["cp1_env"]["payload"])
    fa_p["checkpoints_root"] = _h32("f01-junk-root")
    fa_env = sl.sign_envelope(fa_p, [hot])
    ch_a = copy.deepcopy(e1["chain"])
    _offchain_anchor(ch_a, _h32("f01-a-tx"), 749996, fa_env, "f01-a")
    add(
        "a16s2-f01-mode4-offchain-anchored-seq1-hotkey-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_a, "expect_zero_closures": True, "journal": {"journal_id": _h32("f01-j-a")},
            "fraud": {**_fraud_base(e1, "invalid_checkpoint_chain", "cred"), "cp_next": fa_env, "cp_next_txid": _h32("f01-a-tx")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "audit spec2-logs F-01: a Mode 4 proof citing a seq=1 checkpoint signed by the hot link.cred key but anchored in a self-funded 0x14 tx that does NOT spend genesis_seal_outpoint MUST refuse CHAIN_FRAME_INVALID with zero closures (a hot key alone can never close a log).",
    )

    rev_p = copy.deepcopy(e1["rev1_env"]["payload"])
    rev_p["reason_code"] = "attacker-forged"
    rev_env = sl.sign_envelope(rev_p, [hot])
    e_rev = sl.log_entry_digest(0x02, sl.content_addr(rev_env))
    b_root, b_proofs = sl.build_log_batch_root([e_rev])
    fb_p = copy.deepcopy(e1["cp2_env"]["payload"])
    fb_p.update({
        "batch_count": 1, "batch_root": b_root, "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT,
        "prev_checkpoint_id": _h32("f01-fake-prev"), "prev_log_outpoint": {"txid": _h32("f01-nowhere"), "vout": 1}, "seq": 7,
    })
    fb_env = sl.sign_envelope(fb_p, [hot])
    ch_b = copy.deepcopy(e1["chain"])
    _offchain_anchor(ch_b, _h32("f01-b-tx"), 749996, fb_env, "f01-b")
    add(
        "a16s2-f01-mode2-offchain-self-referential-hotkey-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_b, "expect_zero_closures": True, "journal": {"journal_id": _h32("f01-j-b")},
            "fraud": {
                **_fraud_base(e1, "revocation_omission", "cred"), "batch_proof": b_proofs[e_rev],
                "cp_a": fb_env, "cp_a_txid": _h32("f01-b-tx"), "cp_b": fb_env, "cp_b_txid": _h32("f01-b-tx"),
                "revocation": rev_env, "smt_proof": sl.smt_prove({}, dk1),
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "audit spec2-logs F-01: a Mode 2 proof whose cp_a == cp_b is an off-seal-chain checkpoint (prev_log_outpoint unknown) signed by the hot key MUST refuse CHAIN_FRAME_INVALID with zero closures.",
    )

    rec_p = copy.deepcopy(e1["reinst2_env"]["payload"])
    rec_p["prev_record_id"] = _h32("f01-fake-prev-rec")
    rec_env = sl.sign_envelope(rec_p, [hot])
    fc_p = copy.deepcopy(e1["cp1_env"]["payload"])
    fc_p["denials_root"] = sl.smt_root({dk1: sl.content_addr(rec_env)})
    fc_env = sl.sign_envelope(fc_p, [hot])
    ch_c = copy.deepcopy(e1["chain"])
    _offchain_anchor(ch_c, _h32("f01-c-tx"), 749996, fc_env, "f01-c")
    add(
        "a16s2-f01-mode3-genesis-offchain-hotkey-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_c, "expect_zero_closures": True, "journal": {"journal_id": _h32("f01-j-c")},
            "fraud": {
                **_fraud_base(e1, "illegal_reversion", "cred"), "cp_b": fc_env, "cp_b_txid": _h32("f01-c-tx"),
                "rec_b": rec_env, "smt_proof_b": sl.smt_prove({dk1: sl.content_addr(rec_env)}, dk1),
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "audit spec2-logs F-01: a Mode 3 genesis proof citing an off-seal-chain seq=1 checkpoint signed by the hot key MUST refuse CHAIN_FRAME_INVALID with zero closures.",
    )

    # F-01 bypass attempt: the hot-key attacker roots a fake "seal chain" at a UTXO it owns. The checkpoint really
    # spends its own claimed genesis_seal_outpoint, so ONLY the genesis_seal_outpoint == fraud genesis / log_id
    # recomputation in _auth_cp stops it (pins the attacker to the victim log's real genesis seal).
    g_att_tx = _h32("f01-own-genesis-utxo")
    g_att = {"txid": g_att_tx, "vout": 0}
    fo_p = copy.deepcopy(e1["cp1_env"]["payload"])
    fo_p.update({"checkpoints_root": _h32("f01-own-junk"), "genesis_seal_outpoint": g_att, "prev_log_outpoint": g_att})
    fo_env = sl.sign_envelope(fo_p, [hot])
    fo_tx = _h32("f01-own-tx")
    ch_o = copy.deepcopy(e1["chain"])
    ch_o["txs"][g_att_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(e1["seal_pol"]), "spent_by_txid": fo_tx}}}
    ch_o["txs"][fo_tx] = {
        "block_hash": _h32("blk-f01-own"), "confirmed_height": 749996, "inputs": [sv.make_segwit_input(g_att_tx, 0)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(fo_env)).hex(), "outputs": {},
    }
    add(
        "a16s2-f01-mode4-attacker-owned-genesis-seal-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_o, "expect_zero_closures": True, "journal": {"journal_id": _h32("f01-j-own")},
            "fraud": {**_fraud_base(e1, "invalid_checkpoint_chain", "cred"), "cp_next": fo_env, "cp_next_txid": fo_tx},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "audit spec2-logs F-01 (bypass control): a hot-key checkpoint that genuinely spends an attacker-owned UTXO it names as genesis_seal_outpoint MUST refuse CHAIN_FRAME_INVALID (its genesis_seal_outpoint != the victim log's), zero closures.",
    )

    # Predecessor-log checkpoint with a FOREIGN issuer pin that is otherwise a genuine member of its own seal chain:
    # only the predecessor issuer-equality check in _auth_cp refuses it (otherwise issuer resolution fails differently).
    ho1 = bd14._mk_handover_log_chain("a16s2-f01p")
    e10 = ho1["eco0"]
    ghost_sk = sl.deterministic_privkey("a16s2:f01p-ghost-role")
    gp_tx = _h32("f01p-ghost-genesis")
    gp_op = {"txid": gp_tx, "vout": 0}
    fp_p = copy.deepcopy(e10["cp1_env"]["payload"])
    fp_p.update({
        "genesis_seal_outpoint": gp_op, "prev_log_outpoint": gp_op,
        "issuer": {"name": "id/a16s2-ghost-notary", "owner_policy": e10["iss_pol"], "registration": {"txid": _h32("f01p-ghost-reg"), "vout": 0},
                   "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(ghost_sk)]}},
    })
    fp_env = sl.sign_envelope(fp_p, [ghost_sk])
    fp_tx = _h32("f01p-ghost-cp")
    ch_p = copy.deepcopy(ho1["chain"])
    ch_p["txs"][gp_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(e10["seal_pol"]), "spent_by_txid": fp_tx}}}
    ch_p["txs"][fp_tx] = {
        "block_hash": _h32("blk-f01p"), "confirmed_height": 749996, "inputs": [sv.make_segwit_input(gp_tx, 0)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(fp_env)).hex(), "outputs": {},
    }
    add(
        "a16s2-f01-mode2-predecessor-cp-foreign-issuer-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_p, "expect_zero_closures": True, "journal": {"journal_id": _h32("f01p-j")},
            "fraud": {
                "batch_proof": e10["b3_proof"], "cp_a": fp_env, "cp_a_txid": fp_tx, "cp_b": ho1["l2_cp2_env"], "cp_b_txid": ho1["l2_cp2_tx"],
                "fraud_mode": "revocation_omission", "genesis": GENESIS_MAIN, "genesis_seal_outpoint": ho1["l2_gen_op"],
                "log_id": ho1["l2_lid"], "network": "main", "predecessor_chain": ho1["pred_chain_for_l2"],
                "predecessor_log_id": ho1["l1_lid"], "revocation": e10["rev1_env"], "role": "notary",
                "smt_proof": sl.smt_prove({}, e10["denial_key"]), "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "audit spec2-logs F-01 (predecessor control): a cp_a claiming an authenticated predecessor log_id but carrying a foreign issuer pin MUST refuse CHAIN_FRAME_INVALID before anchor/issuer resolution, zero closures.",
    )

    # =========================================================================================
    # F-02: absent-slot invariants bind only the adjacent successor checkpoint
    # =========================================================================================
    e2 = bd11._build_log_ecosystem("a16s2-f02", role="cred", with_4_checkpoints=True)
    dk2 = e2["denial_key"]
    add(
        "a16s2-f02-absent-slot-nonadjacent-honest-reinstatement-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": e2["chain"], "expect_zero_closures": True, "journal": {"journal_id": _h32("f02-j-honest")},
            "fraud": {
                **_fraud_base(e2, "illegal_reversion", "cred"),
                "checkpoints_proof": sl.rfc9162_inclusion_proof(e2["leaves_3"], 1),
                "cp_a": e2["cp2_env"], "cp_a_txid": e2["cp2_tx"], "cp_b": e2["cp4_env"], "cp_b_txid": e2["cp4_tx"],
                "rec_b": e2["reinst2_env"], "smt_proof_a": sl.smt_prove({}, dk2), "smt_proof_b": sl.smt_prove(e2["kv4"], dk2),
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "audit spec2-logs F-02: honest absent(cp2) -> revoke ss=1 (cp3) -> reinstate ss=2 (cp4); pairing NON-adjacent cp2 with cp4 MUST NOT prove illegal_reversion (refuse CHAIN_FRAME_INVALID, zero closures).",
    )
    ch_d = copy.deepcopy(e2["chain_at_cp2"])
    cp3d_p = copy.deepcopy(e2["cp3_env"]["payload"])
    kv_d = {dk2: e2["reinst2_ca"]}
    bd_root, _ = sl.build_log_batch_root([sl.log_entry_digest(0x03, e2["reinst2_ca"])])
    cp3d_p.update({"batch_root": bd_root, "denials_root": sl.smt_root(kv_d)})
    cp3d_env = sl.sign_envelope(cp3d_p, [e2["iss_role"]["sk"]])
    cp3d_tx = _h32("f02-cp3d")
    ch_d["txs"][e2["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp3d_tx
    ch_d["txs"][cp3d_tx] = {
        "block_hash": _h32("f02-blk3d"), "confirmed_height": 749994, "inputs": [sv.make_segwit_input(e2["cp2_tx"], 1)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3d_env)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(e2["seal_pol"])}},
    }
    add(
        "a16s2-f02-absent-slot-adjacent-illegal-initial-state-seq-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_d, "journal": {"journal_id": _h32("f02-j-dishonest")},
            "fraud": {
                **_fraud_base(e2, "illegal_reversion", "cred"),
                "checkpoints_proof": sl.rfc9162_inclusion_proof(e2["leaves_2"], 1),
                "cp_a": e2["cp2_env"], "cp_a_txid": e2["cp2_tx"], "cp_b": cp3d_env, "cp_b_txid": cp3d_tx,
                "rec_b": e2["reinst2_env"], "smt_proof_a": sl.smt_prove({}, dk2), "smt_proof_b": sl.smt_prove(kv_d, dk2),
            },
        },
        "ADMIT",
        None,
        "audit spec2-logs F-02 (positive control): the ADJACENT successor of an absent slot holding a state_seq=2 reinstatement is proven illegal_reversion and closes the log.",
    )

    # =========================================================================================
    # F-03: Mode 4 proves a forged prev_checkpoint_id + rewritten checkpoints_root
    # =========================================================================================
    e3 = bd11._build_log_ecosystem("a16s2-f03", role="cred", with_4_checkpoints=True)
    cp3_p = e3["cp3_env"]["payload"]
    fake3 = copy.deepcopy(cp3_p)
    fake3.update({"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT})
    fake_leaves = [sl.ckpt_leaf(1, e3["cp1_oid"]), sl.ckpt_leaf(2, e3["cp2_oid"]), sl.ckpt_leaf(3, sl.object_id(fake3))]
    cp4x_p = copy.deepcopy(cp3_p)
    cp4x_p.update({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(fake_leaves).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT, "prev_checkpoint_id": sl.object_id(fake3),
        "prev_log_outpoint": {"txid": e3["cp3_tx"], "vout": 1}, "seq": 4,
    })
    cp4x_env = sl.sign_envelope(cp4x_p, [e3["iss_role"]["sk"]])
    cp4x_tx = _h32("f03-cp4x")
    ch3 = copy.deepcopy(e3["chain_at_cp3"])
    ch3["txs"][e3["cp3_tx"]]["outputs"]["1"]["spent_by_txid"] = cp4x_tx
    ch3["txs"][cp4x_tx] = {
        "block_hash": _h32("f03-blk4x"), "confirmed_height": 749998, "inputs": [sv.make_segwit_input(e3["cp3_tx"], 1)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4x_env)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(e3["seal_pol"])}},
    }
    add(
        "a16s2-f03-mode4-forged-prev-checkpoint-id-hides-revocation-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch3, "journal": {"journal_id": _h32("f03-j")},
            "fraud": {
                **_fraud_base(e3, "invalid_checkpoint_chain", "cred"), "cp_next": cp4x_env, "cp_next_txid": cp4x_tx,
                "cp_prev": e3["cp3_env"], "cp_prev_txid": e3["cp3_tx"], "peaks": sl.rfc9162_peaks(e3["leaves_2"]),
            },
        },
        "ADMIT",
        None,
        "audit spec2-logs F-03: cp4' spends (cp3_tx, 1) but claims prev_checkpoint_id = object_id(fake cp3') and rewrites checkpoints_root to drop the revocation in cp3; Mode 4 with cp_prev bound by the seal MUST prove fraud.",
    )

    # =========================================================================================
    # F-04: hardened Gatekeeper, eternal act of a log-pinned notary + its target: veto
    # =========================================================================================
    e4 = bd11._build_log_ecosystem("a16s2-f04", role="notary", with_4_checkpoints=False)
    n_sk = e4["iss_role"]["sk"]
    tid = e4["tid"]
    tgt_key = f"target:{tid}|*"
    et_p = copy.deepcopy(e4["item_env"]["payload"])
    et_p.pop("log_id")
    et_p.update({"attested_at": 1795210000, "lifecycle": "eternal"})
    et_env = sl.sign_envelope(et_p, [n_sk])
    et_tx = _h32("f04-eternal")
    trev_env = sl.sign_envelope({
        "denial_key": tgt_key, "genesis": GENESIS_MAIN, "issued_at": 1795219500, "issuer": e4["iss_role_pin"],
        "log_id": e4["log_id"], "network": "main", "reason_code": "malware-found", "role": "notary", "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }, [n_sk])
    kv_v = {tgt_key: sl.content_addr(trev_env)}
    b_v_root, _ = sl.build_log_batch_root([sl.log_entry_digest(0x02, sl.content_addr(trev_env))])
    cp3v_p = copy.deepcopy(e4["cp2_env"]["payload"])
    cp3v_p.update({
        "batch_count": 1, "batch_root": b_v_root,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, e4["cp1_oid"]), sl.ckpt_leaf(2, e4["cp2_oid"])]).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv_v), "prev_checkpoint_id": e4["cp2_oid"],
        "prev_log_outpoint": {"txid": e4["cp2_tx"], "vout": 1}, "seq": 3,
    })
    cp3v_env = sl.sign_envelope(cp3v_p, [n_sk])
    cp3v_tx = _h32("f04-cp3v")
    ch4_clean = copy.deepcopy(e4["chain"])
    ch4_clean["txs"][et_tx] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(et_env)).hex(), "outputs": {}}
    ch4_veto = copy.deepcopy(ch4_clean)
    ch4_veto["txs"][e4["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp3v_tx
    ch4_veto["txs"][cp3v_tx] = {
        "block_hash": _h32("f04-blk3v"), "confirmed_height": 750002, "inputs": [sv.make_segwit_input(e4["cp2_tx"], 1)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3v_env)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(e4["seal_pol"])}},
    }
    pol4 = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": e4["log_id"], "notary_pin": e4["iss_pin"]}],
    }

    def _tkt(absent: list[dict[str, Any]] | None) -> dict[str, Any]:
        t: dict[str, Any] = {
            "artifact_identity": e4["art"], "genesis": GENESIS_MAIN, "network": "main",
            "notarizations": [{"anchor_txid": et_tx, "notary_act": et_env}], "target_sha256": tid, "type": "seallink-ticket/1",
        }
        if absent is not None:
            t["absent_notary_proofs"] = absent
        return t

    add(
        "a16s2-f04-hardened-eternal-act-of-log-pinned-notary-needs-absent-proof-refuse",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {"chain": ch4_veto, "policy": pol4, "ticket": _tkt(None)},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "audit spec2-logs F-04: in hardened mode an eternal 'pass' act of a trusted notary with a pinned log_id does NOT discharge that log's target: veto; omitting the absent_notary_proof MUST refuse TICKET_PROOF_INVALID (the log here vetoes the target).",
        module="artifact-notarization",
    )
    add(
        "a16s2-f04-eternal-act-plus-absent-proof-target-veto-refuse",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": ch4_veto, "policy": pol4,
            "ticket": _tkt([{"head_checkpoint": cp3v_env, "head_checkpoint_txid": cp3v_tx, "log_id": e4["log_id"],
                             "target_smt_proof": sl.smt_prove(kv_v, tgt_key), "target_state_record": trev_env}]),
        },
        "REFUSE",
        "ARTIFACT_POLICY_DENIED",
        "audit spec2-logs F-04: an eternal act accompanied by the notary's absent_notary_proof showing target:<target_id>|* revoked MUST refuse ARTIFACT_POLICY_DENIED (deny-wins).",
        module="artifact-notarization",
    )
    add(
        "a16s2-f04-eternal-act-plus-clean-absent-proof-admit",
        ["SL-ARTF-004"],
        "artifact_ticket",
        {
            "chain": ch4_clean, "policy": pol4,
            "ticket": _tkt([{"head_checkpoint": e4["cp2_env"], "head_checkpoint_txid": e4["cp2_tx"], "log_id": e4["log_id"],
                             "target_smt_proof": sl.smt_prove({}, tgt_key)}]),
        },
        "ADMIT",
        None,
        "audit spec2-logs F-04 (positive control): an eternal 'pass' act plus a clean absent_notary_proof for the notary's pinned log admits in hardened mode.",
        module="artifact-notarization",
    )

    # =========================================================================================
    # F-05: cumulative cold-walk budget across predecessor hops (L2 head: 1 + 2 = 3 steps)
    # =========================================================================================
    ho = bd14._mk_handover_log_chain("a16s2-f05")
    for budget, verdict, code, what in (
        (2, "REFUSE", "CHAIN_FRAME_INVALID", "exceeds"),
        (3, "ADMIT", None, "exactly meets"),
    ):
        add(
            f"a16s2-f05-cumulative-walk-budget-{budget}-{'refuse' if code else 'admit'}",
            ["SL-CONT-012"],
            "log_checkpoint",
            {
                "chain": ho["chain"], "checkpoint": ho["l2_cp2_env"], "checkpoint_txid": ho["l2_cp2_tx"],
                "max_total_0x14_steps": budget, "predecessor_chain": ho["pred_chain_for_l2"],
            },
            verdict,
            code,
            f"audit spec2-logs F-05: verifying L2 head through a 2-hop predecessor_chain needs 3 cold-walk steps in total; a cumulative max_total_0x14_steps={budget} {what} that budget (per-walk budgets of 2 would wrongly admit).",
        )

    # =========================================================================================
    # F-06: reorg re-anchor after RBF of T_{seq-2}
    # =========================================================================================
    e6 = bd11._build_log_ecosystem("a16s2-f06", role="cred", with_4_checkpoints=True)
    j6 = sv.FencedJournal(_h32("f06-j"))
    v6 = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    r6 = v6.verify_log_checkpoint(e6["cp3_env"], e6["cp3_tx"], sv.ChainView(copy.deepcopy(e6["chain_at_cp3"])), journal=j6)
    assert r6.verdict == "ADMIT", r6
    lh6 = [{"body": copy.deepcopy(e["body"]), "kind": e["kind"]} for e in j6.entries if e["kind"] == "log-head"]
    assert len(lh6) == 1
    seal_spk6 = _spk_hex(e6["seal_pol"])

    def _reanchored(drop_revocation: bool) -> tuple[dict[str, Any], dict[str, Any], str]:
        ch = copy.deepcopy(e6["chain_at_cp3"])
        for t in (e6["cp1_tx"], e6["cp2_tx"], e6["cp3_tx"]):
            ch["txs"].pop(t)
        tag = "drop" if drop_revocation else "same"
        t1, t2, t3 = _h32(f"f06-T1-{tag}"), _h32(f"f06-T2-{tag}"), _h32(f"f06-T3-{tag}")
        ch["txs"][e6["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = t1
        ch["txs"][t1] = {
            "block_hash": _h32(f"f06-blk1-{tag}"), "confirmed_height": 749200, "inputs": [sv.make_segwit_input(e6["gen_op"]["txid"], 0)],
            "opreturn_hex": sl.encode_opreturn(0x14, e6["cp1_ca"]).hex(), "outputs": {"1": {"script_pubkey_hex": seal_spk6, "spent_by_txid": t2}},
        }
        c2p = copy.deepcopy(e6["cp2_env"]["payload"])
        c2p["prev_log_outpoint"] = {"txid": t1, "vout": 1}
        c2e = sl.sign_envelope(c2p, [e6["iss_role"]["sk"]])
        c3p = copy.deepcopy(e6["cp3_env"]["payload"])
        c3p.update({
            "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, e6["cp1_oid"]), sl.ckpt_leaf(2, sl.object_id(c2p))]).hex(),
            "prev_checkpoint_id": sl.object_id(c2p), "prev_log_outpoint": {"txid": t2, "vout": 1},
        })
        if drop_revocation:
            c3p["denials_root"] = sl.SMT_EMPTY_ROOT
        c3e = sl.sign_envelope(c3p, [e6["iss_role"]["sk"]])
        ch["txs"][t2] = {
            "block_hash": _h32(f"f06-blk2-{tag}"), "confirmed_height": 749990, "inputs": [sv.make_segwit_input(t1, 1)],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(c2e)).hex(), "outputs": {"1": {"script_pubkey_hex": seal_spk6, "spent_by_txid": t3}},
        }
        ch["txs"][t3] = {
            "block_hash": _h32(f"f06-blk3-{tag}"), "confirmed_height": 749994, "inputs": [sv.make_segwit_input(t2, 1)],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(c3e)).hex(), "outputs": {"1": {"script_pubkey_hex": seal_spk6}},
        }
        return ch, c3e, t3

    ch6s, c3s, t3s = _reanchored(False)
    add(
        "a16s2-f06-reorg-rbf-cascade-same-denial-state-reanchor-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch6s, "checkpoint": c3s, "checkpoint_txid": t3s, "expect_log_head_txid": t3s,
            "journal": {"initial_entries": lh6, "journal_id": _h32("f06-j-same")},
        },
        "ADMIT",
        None,
        "audit spec2-logs F-06: journaled head cp3 is orphaned; the winning fork carries an RBF variant of T1, so the honest operator re-signs cp2'/cp3' (new prev_checkpoint_id and checkpoints_root, identical denials_root/terminal). The re-anchor MUST update log-head without LOG_COMPROMISED.",
    )
    ch6d, c3d, t3d = _reanchored(True)
    add(
        "a16s2-f06-reorg-reanchor-dropping-revocation-log-compromised",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch6d, "checkpoint": c3d, "checkpoint_txid": t3d, "expect_closure_written": True,
            "journal": {"initial_entries": lh6, "journal_id": _h32("f06-j-drop")},
        },
        "REFUSE",
        "LOG_COMPROMISED",
        "audit spec2-logs F-06 (negative control): a same-seq re-anchor over an orphaned head that CHANGES denials_root (drops the revocation) MUST still persist and refuse LOG_COMPROMISED.",
    )

    # =========================================================================================
    # F-07: expected_log_id may pin an authenticated predecessor log
    # =========================================================================================
    ho7 = bd14._mk_handover_log_chain("a16s2-f07")
    e70 = ho7["eco0"]
    ctx7 = {
        "batch_proof": e70["b1_proof"], "checkpoint": e70["cp1_env"], "checkpoint_txid": e70["cp1_tx"],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(e70["leaves_2"], 0),
        "head_checkpoint": ho7["l2_cp2_env"], "head_checkpoint_txid": ho7["l2_cp2_tx"], "predecessor_chain": ho7["pred_chain_for_l2"],
        "smt_proof": sl.smt_prove(e70["kv3"], e70["denial_key"]), "state_record": e70["rev1_env"],
    }
    add(
        "a16s2-f07-expected-log-id-authenticated-predecessor-accepted",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {"chain": ho7["chain"], "expected_log_id": e70["log_id"], "log_ctx": ctx7, "notary": e70["item_env"]},
        "REFUSE",
        "LOG_ENTRY_REVOKED",
        "audit spec2-logs F-07: expected_log_id pinned to L0 (an authenticated predecessor of head L2 and the act's own log) passes the pin and evaluation reaches the SMT (the fixture's act is revoked in L0 -> LOG_ENTRY_REVOKED, not CHAIN_FRAME_INVALID).",
    )
    add(
        "a16s2-f07-expected-log-id-outside-authenticated-lineage-refuse",
        ["SL-CONT-011", "SL-CONT-012"],
        "notary_act",
        {"chain": ho7["chain"], "expected_log_id": _h32("f07-shadow-log"), "log_ctx": ctx7, "notary": e70["item_env"]},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "audit spec2-logs F-07 (negative control): expected_log_id outside the head's authenticated handover lineage MUST refuse CHAIN_FRAME_INVALID.",
    )
