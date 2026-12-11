#!/usr/bin/env python3
"""
v1.0.0-draft.25 Zero-Blocker Core Hardening & Coverage-Closure Suite (D25-FIX-01..D25-FIX-18).

Discriminating portable vectors closing 100% of all 6 independent draft.24 audit tracks
(R24-1..R24-6), all 8 unanimously ratified Governance Forks (#1-#8), and all previously
unpinned draft.24 fixes (D-02..D-05, F-06, W-05, G-03, A-06, H-09, H18).
"""

from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft15_suite as bd15
import build_draft22_suite as bd22
import build_draft24_suite as bd24
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex
_flip_hex64 = bd24._flip_hex64
_issuance_digest = bd24._issuance_digest
_name_upd = bd24._name_upd
P2A_SPK_HEX = "51024e73"


def _build_3epoch_pre_tea_fixture(
    label: str,
    *,
    with_custody_break_at: int | None = None,
    h_c_0b: int | None = None,
) -> dict[str, Any]:
    """Build 3-epoch log L0(seq1 term) -> L1(seq1, seq2 term, carrying cred entry at seq2) -> L2(seq1 non-term = TEA)."""
    fx = rm._base_invocation_fixture()
    ch = copy.deepcopy(fx["chain"])
    now0 = ch["now"]
    k_own1, k_own2 = _kp(f"{label}-own1"), _kp(f"{label}-own2")
    k_role, k_seal = _kp(f"{label}-role"), _kp(f"{label}-seal")
    pol1, pol2 = {"kind": "key", "pk": k_own1["comp"]}, {"kind": "key", "pk": k_own2["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    seal_spk = _spk_hex(seal_pol)
    iss_name = f"id/{label}-iss"
    iss_reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
    nval = {"link": {"cred": k_role["xonly"]}}

    gen0_tx = _h32(f"{label}-gen0")
    gen0_op = {"txid": gen0_tx, "vout": 0}
    l0_id = sl.compute_log_id("main", GENESIS_MAIN, "cred", iss_name, iss_reg, gen0_op)

    def _rpin(h_at: int) -> dict[str, Any]:
        p = pol1 if (with_custody_break_at is None or h_at < with_custody_break_at) else pol2
        return {"name": iss_name, "owner_policy": p, "registration": iss_reg, "role_policy": {"m": 1, "pks": [k_role["xonly"]]}}

    # L0: seq=1 terminal at h=749000
    l0_cp1_tx = _h32(f"{label}-l0-cp1")
    l0_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen0_op, "handover_next_policy": seal_pol, "handover_next_vout": 1,
        "issuer": _rpin(749000), "log_id": l0_id, "network": "main", "prev_log_outpoint": gen0_op,
        "role": "cred", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    l0_cp1 = sl.sign_envelope(l0_cp1_p, [k_role["sk"]])

    # L1: genesis = (l0_cp1_tx, 1), seq=1 at h=749210, seq=2 terminal at h=749260 carrying cred_env
    l1_gen = {"txid": l0_cp1_tx, "vout": 1}
    l1_id = sl.compute_log_id(
        "main", GENESIS_MAIN, "cred", iss_name, iss_reg, l1_gen,
        predecessor_log_id=l0_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    cred_p = {
        "claims": {"level": "v1"}, "credential_kind": "membership", "genesis": GENESIS_MAIN,
        "issued_at": now0 - 100, "issuer": _rpin(749260), "lifecycle": "log_tracked",
        "log_id": l1_id, "network": "main", "not_before_height": 749000,
        "subject": {"key": _kp(f"{label}-subj")["xonly"], "mode": "key"}, "type": "seallink-credential/1",
    }
    cred_env = sl.sign_envelope(cred_p, [k_role["sk"]])
    cred_id = sl.object_id(cred_p)
    edig = sl.log_entry_digest(0x01, sl.content_addr(cred_env))
    broot, bproofs = sl.build_merkle_tree([edig])

    l1_cp1_tx = _h32(f"{label}-l1-cp1")
    l1_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l1_gen, "issuer": _rpin(749210), "log_id": l1_id, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "predecessor_log_id": l0_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l1_gen,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l1_cp1 = sl.sign_envelope(l1_cp1_p, [k_role["sk"]])
    l1_cp1_sid = sl.checkpoint_state_id(l1_cp1_p)

    l1_cp2_tx = _h32(f"{label}-l1-cp2")
    l1_cp2_p = {
        "batch_count": 1, "batch_root": broot,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, l1_cp1_sid)]).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l1_gen, "handover_next_policy": seal_pol, "handover_next_vout": 1,
        "issuer": _rpin(749260), "log_id": l1_id, "network": "main",
        "predecessor_log_id": l0_id, "prev_checkpoint_id": l1_cp1_sid,
        "prev_log_outpoint": {"txid": l1_cp1_tx, "vout": 1}, "role": "cred", "seq": 2,
        "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    l1_cp2 = sl.sign_envelope(l1_cp2_p, [k_role["sk"]])

    # L2: genesis = (l1_cp2_tx, 1), seq=1 non-terminal at h=749300 (TEA anchor)
    l2_gen = {"txid": l1_cp2_tx, "vout": 1}
    l2_id = sl.compute_log_id(
        "main", GENESIS_MAIN, "cred", iss_name, iss_reg, l2_gen,
        predecessor_log_id=l1_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l2_cp1_tx = _h32(f"{label}-l2-cp1")
    l2_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l2_gen, "issuer": _rpin(749300), "log_id": l2_id, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "predecessor_log_id": l1_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": l2_gen,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l2_cp1 = sl.sign_envelope(l2_cp1_p, [k_role["sk"]])
    l2_cp1_sid = sl.checkpoint_state_id(l2_cp1_p)

    # Name history (optional custody break at with_custody_break_at + post-break 0x0b(log_seal))
    if with_custody_break_at is None:
        ch["names"][iss_name] = sv.make_name_history(iss_name, iss_reg, pol1, nval, first_height=748000, update_height=748500, firstupdate_self_funded=True)
    else:
        u0_tx = iss_reg["txid"]
        u1_tx, ubrk_tx, uself_tx, u0b_tx = _h32(f"{label}-u1"), _h32(f"{label}-ubrk"), _h32(f"{label}-uself"), _h32(f"{label}-u0b")
        fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(pol1)), name=iss_name.encode(), rand=b"\x09" * 20, value=sl.jcs_encode(nval)).hex()
        upds = [
            {"confirmed_height": 748000, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": fu_spk, "owner_policy": pol1, "txid": u0_tx, "vout": 0},
            _name_upd(iss_name, pol1, nval, txid=u1_tx, height=748200, prev_txid=u0_tx, prev_pol=pol1),
            _name_upd(iss_name, pol2, nval, txid=ubrk_tx, height=with_custody_break_at, prev_txid=u1_tx, prev_pol=pol1, sighash=[0x02]),
            _name_upd(iss_name, pol2, nval, txid=uself_tx, height=with_custody_break_at + 2, prev_txid=ubrk_tx, prev_pol=pol2),
        ]
        if h_c_0b is not None:
            brk_doc = {
                "genesis": GENESIS_MAIN, "h_c": h_c_0b,
                "issuer": {"name": iss_name, "registration": iss_reg},
                "log_id": l1_id, "name_input": {"txid": uself_tx, "vout": 0},
                "role": "log_seal", "type": "seallink-credential-break/1",
            }
            op0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_doc).hex(), h_c=h_c_0b).hex()
            upds.append(_name_upd(iss_name, pol2, nval, txid=u0b_tx, height=max(h_c_0b, with_custody_break_at) + 5, prev_txid=uself_tx, prev_pol=pol2, opreturn_hex=op0b))
        ch["names"][iss_name] = {"registration": iss_reg, "updates": upds}

    ch["txs"][gen0_tx] = {"confirmed_height": 748990, "outputs": {"0": {"script_pubkey_hex": seal_spk, "spent_by_txid": l0_cp1_tx, "value_sat": 10000}}}
    ch["txs"][l0_cp1_tx] = {
        "confirmed_height": 749000, "inputs": [rm.make_policy_input(gen0_tx, 0, seal_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l0_cp1)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": seal_spk, "spent_by_txid": l1_cp1_tx, "value_sat": 10000},
        },
    }
    ch["txs"][l1_cp1_tx] = {
        "confirmed_height": 749210, "inputs": [rm.make_policy_input(l0_cp1_tx, 1, seal_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp1)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": seal_spk, "spent_by_txid": l1_cp2_tx, "value_sat": 10000},
        },
    }
    ch["txs"][l1_cp2_tx] = {
        "confirmed_height": 749260, "inputs": [rm.make_policy_input(l1_cp1_tx, 1, seal_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l1_cp2)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": seal_spk, "spent_by_txid": l2_cp1_tx, "value_sat": 10000},
        },
    }
    ch["txs"][l2_cp1_tx] = {
        "confirmed_height": 749300, "inputs": [rm.make_policy_input(l1_cp2_tx, 1, seal_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": seal_spk, "value_sat": 10000},
        },
    }
    bd22._populate_blocks(ch)

    tea_l2 = {
        "ancestor_log_ids": [l0_id, l1_id],
        "checkpoint_state_id": l2_cp1_sid, "checkpoint_txid": l2_cp1_tx,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": l2_gen, "issuer_name": iss_name, "issuer_registration": iss_reg,
        "log_id": l2_id, "log_root_height": 749000, "next_log_policy": seal_pol, "next_log_vout": 1,
        "predecessor_log_id": l1_id, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": l0_id, "seq": 1, "terminal": False,
    }
    log_ctx = {
        "batch_proof": bproofs[edig], "checkpoint": l1_cp2, "checkpoint_txid": l1_cp2_tx,
        "head_checkpoint": l2_cp1, "head_checkpoint_txid": l2_cp1_tx,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "smt_proof": sl.smt_prove({}, f"cred:{cred_id}|*"),
    }
    return {
        "chain": ch, "cred": cred_env, "cred_id": cred_id, "edig": edig, "bproof": bproofs[edig],
        "iss_name": iss_name, "iss_reg": iss_reg, "k_role": k_role, "seal_pol": seal_pol, "seal_spk": seal_spk,
        "l0_id": l0_id, "l0_cp1": l0_cp1, "l0_cp1_tx": l0_cp1_tx,
        "l1_id": l1_id, "l1_gen": l1_gen, "l1_cp1": l1_cp1, "l1_cp1_tx": l1_cp1_tx, "l1_cp2": l1_cp2, "l1_cp2_tx": l1_cp2_tx,
        "l2_id": l2_id, "l2_cp1": l2_cp1, "l2_cp1_tx": l2_cp1_tx,
        "tea_l2": tea_l2, "log_ctx": log_ctx,
    }


def _add_section1_logs_and_fork1(add: Callable[..., None]) -> None:
    # =========================================================================
    # SECTION 1: Wave 2 — FORK #1 Pre-TEA Shadow 0x14 Defense, Logs, Handover & Fraud
    # (D25-FIX-04, D25-FIX-05, D25-FIX-06, D-03, D-04, W-05c)
    # =========================================================================
    pt1 = _build_3epoch_pre_tea_fixture("d25-pt1")
    add(
        "d25-fix04-fork1-pre-tea-nonroot-seq2-valid-with-pred-dr-admit",
        ["SL-CONT-011", "SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(pt1["chain"]), "credential": pt1["cred"], "log_ctx": copy.deepcopy(pt1["log_ctx"]), "trusted_epoch_anchor": copy.deepcopy(pt1["tea_l2"])},
        "ADMIT", None,
        "D25-FIX-04 (FORK #1): Pre-TEA non-root ancestor epoch L1 at seq=2 carrying predecessor_terminal_denials_root recomputes log_id, walks 0x14 spine, and admits.",
    )

    # Omit predecessor_terminal_denials_root on pre-TEA non-root seq>=2 -> REFUSE CHAIN_FRAME_INVALID!
    ctx_no_pdr = copy.deepcopy(pt1["log_ctx"])
    ctx_no_pdr.pop("predecessor_terminal_denials_root", None)
    add(
        "d25-fix04-fork1-pre-tea-nonroot-seq2-omit-pred-dr-refuse",
        ["SL-CONT-011", "SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(pt1["chain"]), "credential": pt1["cred"], "log_ctx": ctx_no_pdr, "trusted_epoch_anchor": copy.deepcopy(pt1["tea_l2"])},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-04 (FORK #1): Pre-TEA non-root epoch at seq>=2 omitting predecessor_terminal_denials_root MUST fail closed CHAIN_FRAME_INVALID.",
    )

    # Pre-TEA shadow 0x14 epoch forgery: attacker creates bogus genesis outpoint with forged cp claiming l1_id!
    ch_sh = copy.deepcopy(pt1["chain"])
    sh_gen_tx = _h32("d25-pt1-shadow-gen")
    sh_cp_tx = _h32("d25-pt1-shadow-cp2")
    sh_cp_p = copy.deepcopy(pt1["l1_cp2"]["payload"])
    sh_cp_p["genesis_seal_outpoint"] = {"txid": sh_gen_tx, "vout": 0}
    sh_cp_p["prev_log_outpoint"] = {"txid": sh_gen_tx, "vout": 0}
    sh_cp_p["seq"] = 1
    sh_cp_p.pop("prev_checkpoint_id", None)
    sh_cp_p["checkpoints_root"] = sl.EMPTY_CHECKPOINTS_ROOT
    sh_cp_p["predecessor_terminal_denials_root"] = sl.SMT_EMPTY_ROOT
    sh_cp_env = sl.sign_envelope(sh_cp_p, [pt1["k_role"]["sk"]])
    ch_sh["txs"][sh_gen_tx] = {"confirmed_height": 749240, "outputs": {"0": {"script_pubkey_hex": pt1["seal_spk"], "spent_by_txid": sh_cp_tx, "value_sat": 10000}}}
    ch_sh["txs"][sh_cp_tx] = {
        "confirmed_height": 749250, "inputs": [rm.make_policy_input(sh_gen_tx, 0, pt1["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(sh_cp_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": pt1["seal_spk"], "value_sat": 10000},
        },
    }
    bd22._populate_blocks(ch_sh)
    ctx_sh = {
        "batch_proof": pt1["bproof"], "checkpoint": sh_cp_env, "checkpoint_txid": sh_cp_tx,
        "head_checkpoint": pt1["l2_cp1"], "head_checkpoint_txid": pt1["l2_cp1_tx"],
        "smt_proof": sl.smt_prove({}, f"cred:{pt1['cred_id']}|*"),
    }
    add(
        "d25-fix04-fork1-pre-tea-shadow-0x14-forgery-refuse",
        ["SL-CONT-011", "SL-CONT-012"], "credential",
        {"chain": ch_sh, "credential": pt1["cred"], "log_ctx": ctx_sh, "trusted_epoch_anchor": copy.deepcopy(pt1["tea_l2"])},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-04 (B01 / FORK #1): Pre-TEA shadow 0x14 epoch forgery with fabricated genesis_seal_outpoint claiming ancestor log_id MUST fail recomputed log_id -> CHAIN_FRAME_INVALID.",
    )

    # Same-epoch historical checkpoint (cp.log_id == TEA.log_id) trying to bypass branch (i) by omitting checkpoints_proof -> CHAIN_FRAME_INVALID!
    _se_tmp = bd22._mk_4cp_log("d25-f1-sameep", "cred", None)
    cred_se_env = sl.sign_envelope(
        {
            "claims": {"tier": "gold"}, "credential_kind": "membership", "genesis": GENESIS_MAIN,
            "issued_at": 1795219400, "issuer": _se_tmp["iss_role_pin"], "lifecycle": "log_tracked",
            "log_id": _se_tmp["log_id"], "network": "main", "not_before_height": 749000,
            "subject": {"key": _kp("d25-f1-se-sub")["xonly"], "mode": "key"}, "type": "seallink-credential/1",
        },
        [_se_tmp["iss_role"]["sk"]],
    )
    log4_se = bd22._mk_4cp_log("d25-f1-sameep", "cred", cred_se_env)
    cred_se_id = sl.object_id(cred_se_env["payload"])
    tea_se = bd24._mk_tea_from_log4(log4_se, 1)
    add(
        "d25-fix04-fork1-pre-tea-same-epoch-must-use-branch-i-refuse",
        ["SL-CONT-011", "SL-CONT-012"], "credential",
        {
            "chain": copy.deepcopy(log4_se["chain"]), "credential": cred_se_env,
            "log_ctx": {
                "batch_proof": log4_se["batch_proof"], "checkpoint": log4_se["cps"][0], "checkpoint_txid": log4_se["cp_txs"][0],
                "head_checkpoint": log4_se["cps"][3], "head_checkpoint_txid": log4_se["cp_txs"][3],
                "head_consistency_proof": log4_se["cons_2_to_4"], "head_inclusion_proof": log4_se["inc_2_in_4"],
                "smt_proof": sl.smt_prove({}, f"cred:{cred_se_id}|*"),
            },
            "trusted_epoch_anchor": tea_se,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-04 (FORK #1): Same-epoch historical checkpoint (cp.log_id == TEA.log_id) omitting checkpoints_proof MUST NOT fall into pre-TEA ancestor branch -> CHAIN_FRAME_INVALID.",
    )

    # Pre-TEA 0x0b evaluated strictly against TEA.log_root_height (L0 = 749000 < h_seg = 749200), NOT L1's local height (749210 >= 749200)!
    pt_brk = _build_3epoch_pre_tea_fixture("d25-pt-brk", with_custody_break_at=749200, h_c_0b=749250)
    add(
        "d25-fix04-fork1-pre-tea-0x0b-uses-tea-root-height-admit",
        ["SL-CONT-011", "SL-CONT-012"], "credential",
        {"chain": copy.deepcopy(pt_brk["chain"]), "credential": pt_brk["cred"], "log_ctx": copy.deepcopy(pt_brk["log_ctx"]), "trusted_epoch_anchor": copy.deepcopy(pt_brk["tea_l2"])},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Post-custody-break checkpoint/credential on pre-h_seg TEA lineage (TEA.log_root_height=749000 < h_seg=749200 <= h_cp) MUST unconditionally refuse NAME_WRITER_UNVERIFIED.",
    )

    # D25-FIX-05 (C-02): TEA with mismatched log_root_height vs persisted log-head / L0 -> CHAIN_FRAME_INVALID!
    tea_bad_lrh = copy.deepcopy(pt1["tea_l2"])
    tea_bad_lrh["log_root_height"] = 749001
    j_c02_seed = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "kind": "log-head",
            "body": {
                "block_hash": pt1["chain"]["txs"][pt1["l2_cp1_tx"]]["block_hash"],
                "checkpoint_id": sl.content_addr(pt1["l2_cp1"]),
                "checkpoint_object_id": sl.object_id(pt1["l2_cp1"]["payload"]),
                "checkpoint_state_id": sl.checkpoint_state_id(pt1["l2_cp1"]["payload"]),
                "checkpoint_txid": pt1["l2_cp1_tx"],
                "checkpoints_peaks": [],
                "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
                "confirmed_height": 749300,
                "cumulative_entries_count": 0,
                "denials_root": sl.SMT_EMPTY_ROOT,
                "issuer_name": pt1["iss_name"],
                "issuer_registration": pt1["iss_reg"],
                "log_id": pt1["l2_id"],
                "log_root_height": 749000,
                "max_seq": 1,
                "next_log_outpoint": {"txid": pt1["l2_cp1_tx"], "vout": 1},
                "next_log_policy": pt1["seal_pol"],
                "predecessor_log_id": pt1["l1_id"],
                "role": "cred",
                "root_log_id": pt1["l0_id"],
                "terminal": False,
            },
        }],
        "journal_id": _h32("d25-c02-j"),
    }
    add(
        "d25-fix05-c02-tea-log-root-height-mismatch-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(pt1["chain"]), "checkpoint": pt1["l2_cp1"], "checkpoint_txid": pt1["l2_cp1_tx"], "journal": j_c02_seed, "trusted_epoch_anchor": tea_bad_lrh},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-05 (C-02): TEA log_root_height contradicting persisted log-head log_root_height MUST refuse CHAIN_FRAME_INVALID.",
    )

    # D25-FIX-05 (C-03): SPEC-05:189 same-seq equivocation (different checkpoint at same seq == ex_head.max_seq on active chain -> LOG_COMPROMISED!)
    log4_eq = bd22._mk_4cp_log("d25-c03-eq", "notary", None)
    cp2_alt_p = copy.deepcopy(log4_eq["cps"][1]["payload"])
    cp2_alt_p["denials_root"] = _flip_hex64(cp2_alt_p["denials_root"])
    cp2_alt_env = sl.sign_envelope(cp2_alt_p, [log4_eq["iss_role"]["sk"]])
    cp2_alt_tx = _h32("d25-c03-cp2-alt")
    ch_eq = copy.deepcopy(log4_eq["chain"])
    ch_eq["txs"][log4_eq["cp_txs"][0]]["outputs"]["1"]["spent_by_txid"] = cp2_alt_tx
    ch_eq["txs"][cp2_alt_tx] = {
        "confirmed_height": log4_eq["cp_hs"][1],
        "inputs": [rm.make_policy_input(log4_eq["cp_txs"][0], 1, log4_eq["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_alt_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk_hex(log4_eq["seal_pol"]), "value_sat": 10000},
        },
    }
    ch_eq["txs"].pop(log4_eq["cp_txs"][1], None)
    ch_eq["txs"].pop(log4_eq["cp_txs"][2], None)
    ch_eq["txs"].pop(log4_eq["cp_txs"][3], None)
    bd22._populate_blocks(ch_eq)
    j_eq = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": copy.deepcopy(log4_eq["lh_cp2"])}], "journal_id": _h32("d25-c03-j")}
    add(
        "d25-fix05-c03-same-seq-equivocation-log-compromised-refuse",
        ["SL-CONT-011", "SL-CONT-013"], "log_checkpoint",
        {"chain": ch_eq, "checkpoint": cp2_alt_env, "checkpoint_txid": cp2_alt_tx, "journal": j_eq},
        "REFUSE", "LOG_COMPROMISED",
        "D25-FIX-05 (C-03 / SPEC-05:189): Different checkpoint_state_id at same seq == ex_head.max_seq on active chain MUST refuse LOG_COMPROMISED.",
    )

    # D25-FIX-05 (C-07): Non-terminal TEA (seq=2) + warm ex_head (seq=2) advancing to seq=4 -> ADMIT!
    log4_c07 = bd22._mk_4cp_log("d25-c07-warm", "notary", None)
    tea_c07 = bd24._mk_tea_from_log4(log4_c07, 1)
    j_c07 = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": copy.deepcopy(log4_c07["lh_cp2"])}], "journal_id": _h32("d25-c07-j")}
    add(
        "d25-fix05-c07-non-terminal-tea-warm-ex-head-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(log4_c07["chain"]), "checkpoint": log4_c07["cps"][3], "checkpoint_txid": log4_c07["cp_txs"][3],
            "head_consistency_proof": log4_c07["cons_2_to_4"], "head_inclusion_proof": log4_c07["inc_2_in_4"],
            "journal": j_c07, "trusted_epoch_anchor": tea_c07,
        },
        "ADMIT", None,
        "D25-FIX-05 (C-07): Non-terminal TEA at seq=2 paired with warm persisted ex_head at seq=2 advancing to seq=4 MUST admit cleanly.",
    )

    # D25-FIX-05 (C-08): Cold log_checkpoint with superfluous bogus head_consistency_proof -> CHAIN_FRAME_INVALID!
    add(
        "d25-fix05-c08-superfluous-bogus-consistency-proof-cold-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(log4_c07["chain"]), "checkpoint": log4_c07["cps"][3], "checkpoint_txid": log4_c07["cp_txs"][3],
            "head_consistency_proof": log4_c07["cons_2_to_4_bad"],
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-05 (C-08): Superfluous tampered head_consistency_proof supplied on cold verify_log_checkpoint MUST fail closed CHAIN_FRAME_INVALID.",
    )

    # D25-FIX-06 (F-14): Multi-epoch verify_log_fraud propagating L0 root height keeps L1 unfrozen by post-break 0x0b so fraud ADMITS!
    ch_f14 = copy.deepcopy(pt_brk["chain"])
    # Create Mode-4 illegal vout=1 spend on L1_cp2_tx's successor (L2_cp1_tx) with wrong vout=1 SPK so Mode-4 convicts L2!
    ch_f14["txs"][pt_brk["l2_cp1_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex({"kind": "key", "pk": _kp("d25-f14-wrong-v1")["comp"]})
    add(
        "d25-fix06-f14-fraud-handover-root-height-propagation-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_f14,
            "fraud": {
                "cp_next": pt_brk["l2_cp1"], "cp_next_txid": pt_brk["l2_cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": pt_brk["l2_cp1"]["payload"]["genesis_seal_outpoint"],
                "log_id": pt_brk["l2_id"], "network": "main",
                "predecessor_chain": [
                    {"checkpoint": pt_brk["l1_cp2"], "checkpoint_txid": pt_brk["l1_cp2_tx"]},
                    {"checkpoint": pt_brk["l0_cp1"], "checkpoint_txid": pt_brk["l0_cp1_tx"]},
                ],
                "predecessor_log_id": pt_brk["l1_id"], "role": "cred", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d25-f14-j")},
        },
        "ADMIT", None,
        "D25-FIX-06 (F-14): Multi-epoch verify_log_fraud propagates root L0 log_root_height (749000 < h_seg=749200) across L1/L2 so post-break 0x0b does not falsely freeze L1 and fraud proof ADMITS.",
    )

    # D25-FIX-06 (C-04): Mode 4 permanent-EOL cp_prev + non-Witness-W cp_next returns CHAIN_FRAME_INVALID (NOT CHAIN_TX_CONSTRUCTION)!
    eco_c04 = bd11._build_log_ecosystem("d25-c04-eol", role="notary", with_4_checkpoints=False)
    ch_c04 = copy.deepcopy(eco_c04["chain_at_cp1"])
    cp1_c04_p = copy.deepcopy(eco_c04["cp1_env"]["payload"])
    cp1_c04_p["terminal"] = True
    cp1_c04_p.pop("next_log_policy", None)
    cp1_c04_p.pop("next_log_vout", None)
    cp1_c04_env = sl.sign_envelope(cp1_c04_p, [eco_c04["iss_role"]["sk"]])
    cp1_c04_op = sl.encode_opreturn(0x14, sl.content_addr(cp1_c04_env)).hex()
    zomb_c04_tx = _h32("d25-c04-zomb")
    zomb_c04_raw = b'{"bad":"c04-non-w"}'
    zomb_c04_op = sl.encode_opreturn(0x14, sl.sha256(zomb_c04_raw).hex()).hex()
    ch_c04["txs"][eco_c04["cp1_tx"]].pop("opreturn_hex", None)
    ch_c04["txs"][eco_c04["cp1_tx"]]["outputs"] = {
        "0": {"script_pubkey_hex": cp1_c04_op, "value_sat": 0},
        "1": {"script_pubkey_hex": P2A_SPK_HEX, "spent_by_txid": zomb_c04_tx, "value_sat": 240},
    }
    ch_c04["txs"][zomb_c04_tx] = {
        "confirmed_height": 749920,
        "inputs": [{"prev_txid": eco_c04["cp1_tx"], "prev_vout": 1, "prevout_script_pubkey_hex": P2A_SPK_HEX, "script_sig_hex": "00", "witness": []}],
        "outputs": {"0": {"script_pubkey_hex": zomb_c04_op, "value_sat": 0}},
    }
    bd22._populate_blocks(ch_c04)
    add(
        "d25-fix06-c04-mode4-eol-handover-before-witness-w-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "_preserve_bad_witness_txids": (zomb_c04_tx,),
            "chain": ch_c04, "expect_zero_closures": True,
            "fraud": {
                "cp_next_raw_hex": zomb_c04_raw.hex(), "cp_next_txid": zomb_c04_tx,
                "cp_prev": cp1_c04_env, "cp_prev_txid": eco_c04["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_c04["gen_op"], "log_id": eco_c04["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d25-c04-j")},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-06 (C-04): Mode 4 permanent-EOL cp_prev checks missing handover_next_* BEFORE Witness Profile W on cp_next_tx -> CHAIN_FRAME_INVALID.",
    )

    # D25-FIX-06 (H12): Mode 4 cp_prev omitted with cp_next.payload.seq == 2 -> WIRE_MEMBER!
    add(
        "d25-fix06-h12-mode4-omit-cp-prev-seq2-wire-member-refuse",
        ["SL-CONT-013", "SL-WIRE-005"], "log_fraud",
        {
            "chain": copy.deepcopy(log4_c07["chain"]), "expect_zero_closures": True,
            "fraud": {
                "cp_next": log4_c07["cps"][1], "cp_next_txid": log4_c07["cp_txs"][1],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": log4_c07["gen_op"], "log_id": log4_c07["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d25-h12-j")},
        },
        "REFUSE", "WIRE_MEMBER",
        "D25-FIX-06 (H12 / log.schema.json): Mode 4 omitting cp_prev with cp_next.payload.seq == 2 (!= 1) MUST refuse WIRE_MEMBER at Step 8.",
    )

    # D-03: Same-block 0x0b(role) at h_intro MUST NOT convict (REFUSE CHAIN_FRAME_INVALID, 0 closures), while h_intro - 1 DOES convict (ADMIT)!
    eco_d03 = bd11._build_log_ecosystem("d25-d03-sb", role="notary", with_4_checkpoints=True)
    # Build Mode 3 forged reinstatement (rec_b) signed by retired/broken key introduced at cp4 (h_intro = eco_d03['cp4_h'])!
    ch_d03_base = copy.deepcopy(eco_d03["chain"])
    h_intro_d03 = int(ch_d03_base["txs"][eco_d03["cp4_tx"]]["confirmed_height"])
    legal_rev2 = sl.sign_envelope(
        {
            **eco_d03["rev1_env"]["payload"],
            "prev_record_id": sl.content_addr(eco_d03["rev1_env"]),
            "reason_code": "superseded", "state_seq": 2,
        },
        [eco_d03["iss_role"]["sk"]],
    )
    e_leg_d03 = sl.log_entry_digest(0x02, sl.content_addr(legal_rev2))
    b4_lr_root, b4_lr_pfs = sl.build_merkle_tree([e_leg_d03])
    kv4_lr = {**eco_d03["kv3"], eco_d03["denial_key"]: sl.content_addr(legal_rev2)}
    cp4_lr_p = copy.deepcopy(eco_d03["cp4_env"]["payload"])
    cp4_lr_p["batch_count"] = 1
    cp4_lr_p["batch_root"] = b4_lr_root
    cp4_lr_p["cumulative_entries_count"] = eco_d03["cp3_env"]["payload"]["cumulative_entries_count"] + 1
    cp4_lr_p["denials_root"] = sl.smt_root(kv4_lr)
    cp4_lr_p["terminal"] = False
    cp4_lr_p["next_log_policy"] = eco_d03["seal_pol"]
    cp4_lr_p["next_log_vout"] = 1
    cp4_lr_env = sl.sign_envelope(cp4_lr_p, [eco_d03["iss_role"]["sk"]])
    cp4_lr_sid = sl.checkpoint_state_id(cp4_lr_p)
    cp4_lr_op = sl.encode_opreturn(0x14, sl.content_addr(cp4_lr_env)).hex()
    leaves_lr = [
        sl.ckpt_leaf(1, sl.checkpoint_state_id(eco_d03["cp1_env"]["payload"])),
        sl.ckpt_leaf(2, sl.checkpoint_state_id(eco_d03["cp2_env"]["payload"])),
        sl.ckpt_leaf(3, sl.checkpoint_state_id(eco_d03["cp3_env"]["payload"])),
        sl.ckpt_leaf(4, cp4_lr_sid),
    ]
    cp5_d03_tx = _h32("d25-d03-cp5")
    cp5_lr_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves_lr).hex(),
        "cumulative_entries_count": cp4_lr_p["cumulative_entries_count"],
        "denials_root": cp4_lr_p["denials_root"], "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco_d03["gen_op"], "issuer": eco_d03["iss_role_pin"],
        "log_id": eco_d03["log_id"], "network": "main", "next_log_policy": eco_d03["seal_pol"],
        "next_log_vout": 1, "prev_checkpoint_id": cp4_lr_sid,
        "prev_log_outpoint": {"txid": eco_d03["cp4_tx"], "vout": 1},
        "role": "notary", "seq": 5, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp5_lr_env = sl.sign_envelope(cp5_lr_p, [eco_d03["iss_role"]["sk"]])
    ch_d03_lr = copy.deepcopy(ch_d03_base)
    ch_d03_lr["txs"][eco_d03["cp4_tx"]].pop("opreturn_hex", None)
    ch_d03_lr["txs"][eco_d03["cp4_tx"]]["outputs"] = {
        "0": {"script_pubkey_hex": cp4_lr_op, "value_sat": 0},
        "1": {"script_pubkey_hex": _spk_hex(eco_d03["seal_pol"]), "spent_by_txid": cp5_d03_tx, "value_sat": 10000},
    }
    ch_d03_lr["txs"][cp5_d03_tx] = {
        "confirmed_height": h_intro_d03 + 1,
        "inputs": [rm.make_policy_input(eco_d03["cp4_tx"], 1, eco_d03["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp5_lr_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk_hex(eco_d03["seal_pol"]), "value_sat": 10000},
        },
    }
    fp_d03 = {
        "cp_a": eco_d03["cp3_env"], "cp_a_txid": eco_d03["cp3_tx"],
        "cp_b": cp5_lr_env, "cp_b_txid": cp5_d03_tx,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco_d03["gen_op"],
        "log_id": eco_d03["log_id"], "network": "main",
        "rec_a": eco_d03["rev1_env"], "rec_b": legal_rev2,
        "rec_b_inclusion": {
            "batch_proof": b4_lr_pfs[e_leg_d03], "checkpoint": cp4_lr_env,
            "checkpoint_txid": eco_d03["cp4_tx"], "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves_lr, 3),
        },
        "role": "notary", "smt_proof_a": sl.smt_prove(eco_d03["kv3"], eco_d03["denial_key"]),
        "smt_proof_b": sl.smt_prove(kv4_lr, eco_d03["denial_key"]), "type": "seallink-log-fraud/1",
    }
    iss_n_d03 = eco_d03["iss_role_pin"]["name"]
    iss_reg_d03 = eco_d03["iss_role_pin"]["registration"]
    iss_pol_d03 = eco_d03["iss_role_pin"]["owner_policy"]
    for lbl_d03, h_0b_conf, want_v_d03, want_c_d03 in [
        ("same-block-at-h-intro-refuse", h_intro_d03, "REFUSE", "CHAIN_FRAME_INVALID"),
        ("prior-block-at-h-intro-minus1-admit", h_intro_d03 - 1, "ADMIT", None),
    ]:
        ch_x = copy.deepcopy(ch_d03_lr)
        u_prev_d03 = ch_x["names"][iss_n_d03]["updates"][-1]
        op0b_d03 = bd13._mk_0b_opret(iss_n_d03, iss_reg_d03, "notary", {"m": 1, "pks": [eco_d03["iss_role"]["xonly"]]}, u_prev_d03["txid"], h_intro_d03 - 5)
        ch_x["names"][iss_n_d03]["updates"].append(
            _name_upd(iss_n_d03, iss_pol_d03, {"link": {"notary": eco_d03["iss_role"]["xonly"]}}, txid=_h32(f"d25-d03-0b-{lbl_d03}"), height=h_0b_conf, prev_txid=u_prev_d03["txid"], prev_pol=iss_pol_d03, opreturn_hex=op0b_d03)
        )
        bd22._populate_blocks(ch_x)
        inp_d03: dict[str, Any] = {"chain": ch_x, "fraud": fp_d03, "journal": {"journal_id": _h32(f"d25-d03-j-{lbl_d03}")}}
        if want_v_d03 == "REFUSE":
            inp_d03["expect_zero_closures"] = True
        add(
            f"d25-d03-0x0b-{lbl_d03}",
            ["SL-CONT-013"], "log_fraud", inp_d03, want_v_d03, want_c_d03,
            f"D25-FIX-16 (D-03 / SPEC-05:218): 0x0b(notary) at exact {lbl_d03} boundary (strict inclusion_height < h_intro).",
        )

    # D-04 + W-05c: Non-vacuous pre-theft 0x0b(log_seal) with h_cp2 >= h_c on cold, TEA, warm, [h_seg1, h_seg2), AND TEA-path post-break freeze!
    def _add_cp2_to_pre_theft(fx_pt: dict[str, Any], tag: str, h_cp2: int) -> dict[str, Any]:
        ch_p = copy.deepcopy(fx_pt["chain"])
        cp1_env = fx_pt["checkpoint"]
        cp1_p = cp1_env["payload"]
        cp1_tx = fx_pt["checkpoint_txid"]
        cp1_sid = sl.checkpoint_state_id(cp1_p)
        cp2_tx = _h32(f"{tag}-cp2")
        cp2_owner = fx_pt["pol1"] if h_cp2 < 749200 else fx_pt["pol2"]
        cp2_iss = {**cp1_p["issuer"], "owner_policy": cp2_owner}
        cp2_p = {
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_sid)]).hex(),
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": cp1_p["genesis_seal_outpoint"], "issuer": cp2_iss,
            "log_id": fx_pt["log_id"], "network": "main", "next_log_policy": fx_pt["seal_pol"],
            "next_log_vout": 1, "prev_checkpoint_id": cp1_sid, "prev_log_outpoint": {"txid": cp1_tx, "vout": 1},
            "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
        }
        cp2_env = sl.sign_envelope(cp2_p, [fx_pt["k_role"]["sk"]])
        ch_p["txs"][cp1_tx]["outputs"]["1"]["spent_by_txid"] = cp2_tx
        ch_p["txs"][cp2_tx] = {
            "confirmed_height": h_cp2,
            "inputs": [rm.make_policy_input(cp1_tx, 1, fx_pt["seal_pol"])],
            "outputs": {
                "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(), "value_sat": 0},
                "1": {"script_pubkey_hex": _spk_hex(fx_pt["seal_pol"]), "value_sat": 10000},
            },
        }
        bd22._populate_blocks(ch_p)
        lh_cp1 = {
            "block_hash": ch_p["txs"][cp1_tx]["block_hash"],
            "checkpoint_id": sl.content_addr(cp1_env),
            "checkpoint_object_id": sl.object_id(cp1_p), "checkpoint_state_id": cp1_sid,
            "checkpoint_txid": cp1_tx, "checkpoints_peaks": [],
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": ch_p["txs"][cp1_tx]["confirmed_height"],
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
            "issuer_name": fx_pt["iss_name"], "issuer_registration": fx_pt["iss_reg"],
            "log_id": fx_pt["log_id"], "log_root_height": int(fx_pt["tea"]["log_root_height"]),
            "max_seq": 1, "next_log_outpoint": {"txid": cp1_tx, "vout": 1},
            "next_log_policy": fx_pt["seal_pol"], "role": "notary", "root_log_id": fx_pt["log_id"], "terminal": False,
        }
        return {"chain": ch_p, "cp2": cp2_env, "cp2_tx": cp2_tx, "lh_cp1": lh_cp1, "tea": copy.deepcopy(fx_pt["tea"]), "genesis_seal": fx_pt["genesis_seal"]}

    d04_pre = _add_cp2_to_pre_theft(bd24._mk_pre_theft_log_fixture("d25-d04-pre", log_root_height=749000, h_seg=749200, h_c=749250, h_cp=749000), "d25-d04-pre", h_cp2=749260)
    add(
        "d25-d04-pre-theft-hcp-ge-hc-cold-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(d04_pre["chain"]), "checkpoint": d04_pre["cp2"], "checkpoint_txid": d04_pre["cp2_tx"], "genesis_seal": d04_pre["genesis_seal"]},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Post-custody-break checkpoint hijacking pre-h_seg log (log_root_height=749000 < h_seg=749200 <= h_cp2=749260) on cold walk MUST unconditionally refuse NAME_WRITER_UNVERIFIED.",
    )
    add(
        "d25-d04-pre-theft-hcp-ge-hc-tea-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(d04_pre["chain"]), "checkpoint": d04_pre["cp2"], "checkpoint_txid": d04_pre["cp2_tx"], "trusted_epoch_anchor": d04_pre["tea"]},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Post-custody-break checkpoint hijacking pre-h_seg log via TEA MUST unconditionally refuse NAME_WRITER_UNVERIFIED.",
    )
    add(
        "d25-d04-pre-theft-hcp-ge-hc-warm-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(d04_pre["chain"]), "checkpoint": d04_pre["cp2"], "checkpoint_txid": d04_pre["cp2_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": d04_pre["lh_cp1"]}], "journal_id": _h32("d25-d04-warm-j")},
        },
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Post-custody-break checkpoint hijacking pre-h_seg log via warm journal MUST unconditionally refuse NAME_WRITER_UNVERIFIED.",
    )
    # Divergent window [h_seg1=749200, h_seg2=749220): log rooted at 749210 with h_cp2=749260 >= h_c=749250 on segment 3 -> ADMIT (per-segment latest h_seg=749220)!
    d04_mid_base = bd24._mk_pre_theft_log_fixture("d25-d04-mid", log_root_height=749210, h_seg=749200, h_c=749250, h_cp=749210)
    k_mid3 = _kp("d25-d04-mid-own3")
    pol_mid3 = {"kind": "key", "pk": k_mid3["comp"]}
    u_mid = d04_mid_base["chain"]["names"][d04_mid_base["iss_name"]]["updates"]
    ub2, us2, u0b2 = _h32("d25-mid-ub2"), _h32("d25-mid-us2"), _h32("d25-mid-u0b")
    nval_mid = {"link": {"notary": d04_mid_base["k_role"]["xonly"]}}
    brk_mid = {"genesis": GENESIS_MAIN, "h_c": 749250, "issuer": {"name": d04_mid_base["iss_name"], "registration": d04_mid_base["iss_reg"]}, "log_id": d04_mid_base["log_id"], "name_input": {"txid": us2, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1"}
    op0b_mid = sl.encode_opreturn(0x0B, sl.signing_digest(brk_mid).hex(), h_c=749250).hex()
    u_mid[-1] = _name_upd(d04_mid_base["iss_name"], pol_mid3, nval_mid, txid=ub2, height=749220, prev_txid=u_mid[-2]["txid"], prev_pol=d04_mid_base["pol2"], sighash=[0x02])
    u_mid.append(_name_upd(d04_mid_base["iss_name"], pol_mid3, nval_mid, txid=us2, height=749222, prev_txid=ub2, prev_pol=pol_mid3))
    u_mid.append(_name_upd(d04_mid_base["iss_name"], pol_mid3, nval_mid, txid=u0b2, height=749255, prev_txid=us2, prev_pol=pol_mid3, opreturn_hex=op0b_mid))
    d04_mid_base["pol2"] = pol_mid3
    d04_mid = _add_cp2_to_pre_theft(d04_mid_base, "d25-d04-mid", h_cp2=749260)
    add(
        "d25-d04-between-hseg1-hseg2-per-segment-latest-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": d04_mid["chain"], "checkpoint": d04_mid["cp2"], "checkpoint_txid": d04_mid["cp2_tx"], "genesis_seal": d04_mid["genesis_seal"]},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D26-FIX-05 (D26-FORK-8(2) / H-XM-06): Log rooted at 749210 < h_seg2=749220 <= h_cp2=749260 MUST unconditionally refuse NAME_WRITER_UNVERIFIED.",
    )
    # W-05c: Opt-in require_custody_chain=false post-break log on TEA path (TEA.log_root_height=749210 >= h_seg=749200) freezes -> CRED_ISSUER_CLOSED!
    w05c_post = bd24._mk_pre_theft_log_fixture("d25-w05c-post", log_root_height=749210, h_seg=749200, h_c=749210, h_cp=749210)
    add(
        "d25-w05c-tea-post-break-log-0x0b-freezes-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": w05c_post["chain"], "checkpoint": w05c_post["checkpoint"], "checkpoint_txid": w05c_post["checkpoint_txid"], "require_custody_chain": False, "trusted_epoch_anchor": w05c_post["tea"]},
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D25-FIX-16 / D26-FIX-05 (W-05c / D26-FORK-8(2)): Opt-in require_custody_chain=false post-custody-break log (TEA.log_root_height=749210 >= h_seg=749200) MUST freeze with CRED_ISSUER_CLOSED on the TEA path.",
    )


def _add_section2_grants_quotas_contracts_and_modules(add: Callable[..., None]) -> None:
    # =========================================================================
    # SECTION 2: Wave 3 — Pre-Auth Zero-Write, R8.5, FORK #4, F-31(b), mail/read,
    # Export, Migration 6-Tuple, Neutral Disjointness, D-05, G-03, A-06
    # =========================================================================
    # D25-FIX-07 (B02): Depth-2 bad delegate sig + spent contract seal -> WIRE_SIGNATURE with 0 writes, 0 closures!
    fx_b02 = rm._delegation_fx()
    cfx_b02 = rm._contract_fx()
    c_b02 = copy.deepcopy(cfx_b02["bundle"]["contract"])
    c_b02.pop("config_sha256", None)
    c_b02_sp = _h32("d25-b02-csp")
    fx_b02["chain"]["txs"][c_b02["seal"]["txid"]] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(c_b02["seal"]["script_policy"]), "spent_by_txid": c_b02_sp, "value_sat": 10000}}}
    fx_b02["chain"]["txs"][c_b02_sp] = {"confirmed_height": 749950, "inputs": [rm.make_policy_input(c_b02["seal"]["txid"], 0, c_b02["seal"]["script_policy"])], "outputs": {}}
    c_b02_id = sl.object_id(c_b02)
    fx_b02["bundle"]["contract"] = c_b02
    p_b02_p = copy.deepcopy(fx_b02["bundle"]["grants"][0]["payload"])
    p_b02_p["contract_id"] = c_b02_id
    p_b02_env = sl.sign_envelope(p_b02_p, [fx_b02["_keys"]["alice_gr"]["sk"]])
    p_b02_id = sl.object_id(p_b02_p)
    c_b02_p = copy.deepcopy(fx_b02["bundle"]["grants"][1]["payload"])
    c_b02_p["parent"]["grant_id"] = p_b02_id
    c_b02_p["contract_id"] = c_b02_id
    # Sign child with WRONG key (stranger, NOT _del_k)!
    c_b02_env = sl.sign_envelope(c_b02_p, [_kp("d25-b02-wrong-del")["sk"]])
    c_b02_gid = sl.object_id(c_b02_p)
    p_b02_itx = fx_b02["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    c_b02_itx = fx_b02["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_b02["chain"]["txs"][p_b02_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(p_b02_env)).hex()
    fx_b02["chain"]["txs"][c_b02_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(c_b02_env)).hex()
    fx_b02["bundle"]["grants"] = [p_b02_env, c_b02_env]
    inv_b02_p = copy.deepcopy(fx_b02["invocation"]["payload"])
    inv_b02_p["proof_path"] = [{"grant_id": p_b02_id, "issuance_txid": p_b02_itx}, {"grant_id": c_b02_gid, "issuance_txid": c_b02_itx}]
    add(
        "d25-fix07-b02-depth2-bad-delegate-sig-spent-contract-zero-write-refuse",
        ["SL-GRNT-008", "SL-GRNT-003"], "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"}, "bundle": fx_b02["bundle"], "chain": fx_b02["chain"],
            "executor_cfg": fx_b02["executor_cfg"], "expect_zero_closures": True, "expect_zero_writes": True,
            "invocation": sl.sign_envelope(inv_b02_p, [fx_b02["_keys"]["agent_req"]["sk"]]),
            "journal": {"journal_id": _h32("d25-b02-j")},
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-07 (B02): Depth-2 child grant with bad delegate signature + spent contract seal MUST refuse WIRE_SIGNATURE with 0 journal writes and 0 closures.",
    )

    # D25-FIX-07 (M04a): FencedJournal.check_continuity with witness_pos > pos -> JOURNAL_FENCED (NOT JOURNAL_LOST)!
    jid_m04a = _h32("d25-m04a-j")
    add(
        "d25-fix07-m04a-continuity-witness-ahead-journal-fenced-refuse",
        ["SL-GRNT-009"], "continuity",
        {
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "journal_id": jid_m04a,
                "pos": 0,
                "witness_commitment": _h32("d25-m04a-wcom"),
                "witness_journal_id": jid_m04a,
                "witness_pos": 2,
            }
        },
        "REFUSE", "JOURNAL_FENCED",
        "D25-FIX-07 (M04a / SPEC-06:215): External witness ahead of local journal (witness_pos > pos) MUST refuse JOURNAL_FENCED.",
    )

    # D25-FIX-08 (H01 / R8.5): Per-parent-capability narrowing — parent Cap A (mail/read, max 1000) + Cap B (mail/send, max 1); child asks mail/send max 500 -> GRANT_CHILD_WIDER!
    fx_r85 = rm._delegation_fx()
    gp_r85_p = copy.deepcopy(fx_r85["bundle"]["grants"][0]["payload"])
    gp_r85_p["capabilities"] = [
        {"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "1000", "resource": "mailbox:id/alice:work", "unit": "count", "window": "term"}], "target": "mailbox:id/alice:work"},
        {"action": "mail/send", "quotas": [{"kind": "seallink/count", "max": "1", "resource": "mailbox:id/alice:work", "unit": "count", "window": "term"}], "target": "mailbox:id/alice:work"},
    ]
    gp_r85_p["delegate"]["groups"][0]["template"]["capabilities"] = [
        {"action": "mail/send", "quotas": [{"kind": "seallink/count", "max": "500", "resource": "mailbox:id/alice:work", "unit": "count", "window": "term"}], "target": "mailbox:id/alice:work"},
    ]
    gp_r85_p["delegate"]["pools"] = []
    p_r85_env = sl.sign_envelope(gp_r85_p, [fx_r85["_keys"]["alice_gr"]["sk"]])
    p_r85_id = sl.object_id(gp_r85_p)
    gp_r85_c = copy.deepcopy(fx_r85["bundle"]["grants"][1]["payload"])
    gp_r85_c["parent"]["grant_id"] = p_r85_id
    gp_r85_c["capabilities"] = [{"action": "mail/send", "quotas": [{"kind": "seallink/count", "max": "500", "resource": "mailbox:id/alice:work", "unit": "count", "window": "term"}], "target": "mailbox:id/alice:work"}]
    c_r85_env = sl.sign_envelope(gp_r85_c, [fx_r85["_del_k"]["sk"]])
    c_r85_id = sl.object_id(gp_r85_c)
    p_r85_itx = fx_r85["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    c_r85_itx = fx_r85["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_r85["chain"]["txs"][p_r85_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(p_r85_env)).hex()
    fx_r85["chain"]["txs"][c_r85_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(c_r85_env)).hex()
    fx_r85["bundle"]["grants"] = [p_r85_env, c_r85_env]
    raw_body_r85 = b"hello world"
    inv_r85_p = copy.deepcopy(fx_r85["invocation"]["payload"])
    inv_r85_p["action"] = "mail/send"
    inv_r85_p["arguments"] = {"body_sha256": sl.sha256(raw_body_r85).hex(), "size_bytes": str(len(raw_body_r85)), "subject": "Hi", "to": "bob@example.org"}
    inv_r85_p["proof_path"] = [{"grant_id": p_r85_id, "issuance_txid": p_r85_itx}, {"grant_id": c_r85_id, "issuance_txid": c_r85_itx}]
    add(
        "d25-fix08-h01-r85-per-parent-cap-budget-widening-refuse",
        ["SL-GRNT-003"], "invocation",
        {
            "bundle": fx_r85["bundle"], "chain": fx_r85["chain"], "executor_cfg": fx_r85["executor_cfg"],
            "invocation": sl.sign_envelope(inv_r85_p, [fx_r85["_keys"]["agent_req"]["sk"]]),
            "journal": {"journal_id": _h32("d25-r85-j")}, "raw_body_hex": raw_body_r85.hex(),
        },
        "REFUSE", "GRANT_CHILD_WIDER",
        "D25-FIX-08 (H01 / R8.5): Child mail/send budget (500) MUST narrow matching parent mail/send cap (max=1) rather than unrelated mail/read cap (max=1000) -> GRANT_CHILD_WIDER.",
    )

    # D25-FIX-08 (FORK #4 & H14 & A-06b): agent/session checkpoint starts metering, halt when max=0, anti-flood (starts ceiling & duration-only cap=1), config_sha256 on halt!
    def _mk_session_op_fx(tag: str, quotas: list[dict[str, Any]]) -> dict[str, Any]:
        fx_s = rm._contract_fx()
        cfg_h = fx_s["bundle"]["contract"]["config_sha256"]
        fx_s["executor_cfg"]["runtime_config_sha256"] = cfg_h
        cap = {"action": "agent/session", "quotas": quotas, "target": "station:id/station-a:slot1"}
        cl_obj = {"machine_terms": {"capabilities": [cap]}, "text": f"Session terms {tag}"}
        cl_salt = _h32(f"{tag}-salt")
        c_obj = copy.deepcopy(fx_s["bundle"]["contract"])
        c_obj["config_sha256"] = cfg_h
        c_obj["clause_commitments"] = [sl.clause_commit(cl_salt, cl_obj)]
        c_obj["machine_clause_indices"] = [0]
        c_id = sl.object_id(c_obj)
        a1 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][0]["payload"], "nonce": _h32(f"{tag}-a1"), "target_id": c_id}, [fx_s["_keys"]["alice_gr"]["sk"]])
        a2 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][1]["payload"], "nonce": _h32(f"{tag}-a2"), "target_id": c_id}, [fx_s["_keys"]["agent_req"]["sk"]])
        fx_s["bundle"]["contract"] = c_obj
        fx_s["bundle"]["contract_assents"] = [a1, a2]
        fx_s["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_obj, "salt_hex": cl_salt}}
        rm.attach_assent_anchors(fx_s["chain"], fx_s["bundle"], [a1, a2], anchor_height=749500, tag=tag)
        gp = copy.deepcopy(fx_s["bundle"]["grants"][0]["payload"])
        gp["capabilities"] = [cap]
        gp["contract_id"] = c_id
        rm._reanchor_grant(fx_s, gp)
        fx_s["_cfg_h"] = cfg_h
        return fx_s

    def _sign_sess_inv(fx_s: dict[str, Any], op: str, nonce_lbl: str, *, wall: str | None = None, cfg_ov: str | None = None) -> dict[str, Any]:
        args: dict[str, Any] = {"config_sha256": cfg_ov or fx_s["_cfg_h"], "op": op, "session_slot": "slot1"}
        if wall is not None:
            args["max_wall_sec"] = wall
        return sl.sign_envelope(
            {**fx_s["invocation"]["payload"], "action": "agent/session", "arguments": args, "nonce": _h32(nonce_lbl), "target": "station:id/station-a:slot1"},
            [fx_s["_keys"]["agent_req"]["sk"]],
        )

    # (a) Checkpoint starts metering isolated (starts max=1, duration max=500 -> start(10s) ADMIT, checkpoint(10s) REFUSE QUOTA_EXCEEDED purely on starts!)
    fx_f4_ck = _mk_session_op_fx("d25-f4-ck", [
        {"kind": "seallink/duration", "max": "500", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
        {"kind": "seallink/count", "max": "1", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
    ])
    add(
        "d25-fix08-fork4-checkpoint-metered-starts-exceeded-refuse",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25-f4-ck-j")},
            "steps": [
                {"bundle": fx_f4_ck["bundle"], "chain": copy.deepcopy(fx_f4_ck["chain"]), "executor_cfg": fx_f4_ck["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_ck, "start", "f4-ck-1", wall="10"), "kind": "invocation", "label": "start-1-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_f4_ck["bundle"], "chain": copy.deepcopy(fx_f4_ck["chain"]), "executor_cfg": fx_f4_ck["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_ck, "checkpoint", "f4-ck-2", wall="10"), "kind": "invocation", "label": "ckpt-starts-exceeded", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-08 (FORK #4 / A-06b): agent/session checkpoint reserves 1 start (with ample 490s duration remaining) -> refuses QUOTA_EXCEEDED when starts max=1 is exhausted.",
    )
    # (b) Zero-debit halt permitted even when max == "0"!
    fx_f4_z = _mk_session_op_fx("d25-f4-zero", [
        {"kind": "seallink/duration", "max": "0", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
        {"kind": "seallink/count", "max": "0", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
    ])
    add(
        "d25-fix08-fork4-halt-zero-debit-when-max-zero-admit",
        ["SL-GRNT-006"], "invocation",
        {"bundle": fx_f4_z["bundle"], "chain": fx_f4_z["chain"], "executor_cfg": fx_f4_z["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_z, "halt", "f4-z-1"), "journal": {"journal_id": _h32("d25-f4-z-j")}},
        "ADMIT", None,
        "D25-FIX-08 (FORK #4 / M-9): Emergency agent/session halt (reserve == 0) MUST admit even when starts/duration ceiling max == '0'.",
    )
    # (c) Zero-debit halt anti-flood capped at max(1, starts_ceiling) = 2!
    fx_f4_af = _mk_session_op_fx("d25-f4-af", [
        {"kind": "seallink/count", "max": "2", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
        {"kind": "seallink/duration", "max": "86400", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
    ])
    add(
        "d25-fix08-fork4-halt-antiflood-starts-ceiling-refuse",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25-f4-af-j")},
            "steps": [
                {"bundle": fx_f4_af["bundle"], "chain": copy.deepcopy(fx_f4_af["chain"]), "executor_cfg": fx_f4_af["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_af, "halt", "f4-af-1"), "kind": "invocation", "label": "halt-1-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_f4_af["bundle"], "chain": copy.deepcopy(fx_f4_af["chain"]), "executor_cfg": fx_f4_af["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_af, "halt", "f4-af-2"), "kind": "invocation", "label": "halt-2-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_f4_af["bundle"], "chain": copy.deepcopy(fx_f4_af["chain"]), "executor_cfg": fx_f4_af["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_af, "halt", "f4-af-3"), "kind": "invocation", "label": "halt-3-antiflood-refuse", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-08 (FORK #4): Zero-debit agent/session halt anti-flood allows max(1, starts_ceiling=2) halts and refuses the 3rd with QUOTA_EXCEEDED.",
    )
    # (d) Zero-starts + large duration (starts max=0, duration max=86400s) -> anti-flood cap is strictly max(1, 0) = 1 (2nd halt -> QUOTA_EXCEEDED despite 86400s duration)!
    fx_f4_do = _mk_session_op_fx("d25-f4-do", [
        {"kind": "seallink/count", "max": "0", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
        {"kind": "seallink/duration", "max": "86400", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
    ])
    add(
        "d25-fix08-fork4-halt-antiflood-zero-starts-large-duration-cap1-refuse",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25-f4-do-j")},
            "steps": [
                {"bundle": fx_f4_do["bundle"], "chain": copy.deepcopy(fx_f4_do["chain"]), "executor_cfg": fx_f4_do["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_do, "halt", "f4-do-1"), "kind": "invocation", "label": "halt-1-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_f4_do["bundle"], "chain": copy.deepcopy(fx_f4_do["chain"]), "executor_cfg": fx_f4_do["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_do, "halt", "f4-do-2"), "kind": "invocation", "label": "halt-2-cap1-refuse", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-08 (FORK #4): Zero-starts + 86400s-duration agent/session capability caps zero-debit halts at max(1, 0)=1 (never 86400) -> 2nd halt refuses QUOTA_EXCEEDED.",
    )
    # (e) H14: agent/session halt with mismatched arguments.config_sha256 != contract.config_sha256 -> CONTRACT_CONFIG_MISMATCH!
    add(
        "d25-fix08-h14-agent-session-halt-config-sha256-mismatch-refuse",
        ["SL-CONT-005"], "invocation",
        {"bundle": fx_f4_do["bundle"], "chain": fx_f4_do["chain"], "executor_cfg": fx_f4_do["executor_cfg"], "invocation": _sign_sess_inv(fx_f4_do, "halt", "f4-h14", cfg_ov=_flip_hex64(fx_f4_do["_cfg_h"])), "journal": {"journal_id": _h32("d25-h14-j")}},
        "REFUSE", "CONTRACT_CONFIG_MISMATCH",
        "D25-FIX-08 (H14): agent/session op='halt' MUST still enforce arguments.config_sha256 == contract.config_sha256 -> CONTRACT_CONFIG_MISMATCH.",
    )

    # D25-FIX-08 (H17 / F-31(b)): Bearer session with two mail/read capabilities (cap[0] Work with quota max=5; cap[1] Inbox QUOTA-FREE) + session.quotas max=1 debits session quota on Inbox!
    fx_f31b = rm._base_invocation_fixture()
    now31b = fx_f31b["chain"]["now"]
    gp31b = copy.deepcopy(fx_f31b["bundle"]["grants"][0]["payload"])
    gp31b["capabilities"] = [
        {"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "count", "window": "term"}], "target": "mailbox:id/alice:work", "where": {"folder": {"eq": "Work"}}},
        {"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"folder": {"eq": "Inbox"}}},  # ZERO capability quotas on Inbox!
    ]
    rm._reanchor_grant(fx_f31b, gp31b)
    g31b_env = fx_f31b["bundle"]["grants"][0]
    g31b_id = sl.object_id(gp31b)
    g31b_itx = fx_f31b["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    so_31b = sl.sign_envelope(
        {
            "executor": fx_f31b["invocation"]["payload"]["executor"], "exp": now31b + 1200, "genesis": GENESIS_MAIN,
            "iat": now31b, "network": "main", "nonce": _h32("d25-f31b-o"), "op": "open",
            "proof_path": [{"grant_id": g31b_id, "issuance_txid": g31b_itx}],
            "quotas": [{"kind": "seallink/count", "max": "1", "resource": "mailbox:id/alice:work", "unit": "count", "window": "term"}],
            "slot_binding": "slot-f31b", "type": "seallink-session-open/1",
        },
        [fx_f31b["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d25-fix08-h17-f31b-quotafree-cap-debits-session-quota-refuse",
        ["SL-GRNT-012", "SL-GRNT-013"], "session_lifecycle",
        {
            "executor_cfg": fx_f31b["executor_cfg"], "journal": {"journal_id": _h32("d25-f31b-j")},
            "steps": [
                {"bundle": fx_f31b["bundle"], "chain": copy.deepcopy(fx_f31b["chain"]), "expect_bearer_token": True, "kind": "session_open", "label": "open-qfree", "session_open": so_31b, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Inbox"}, "arguments": {"folder": "Inbox", "message_id": "m1"}, "chain": copy.deepcopy(fx_f31b["chain"]), "grant_env": g31b_env, "kind": "bearer_session", "label": "use-1-admit", "slot_binding": "slot-f31b", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Inbox"}, "arguments": {"folder": "Inbox", "message_id": "m2"}, "chain": copy.deepcopy(fx_f31b["chain"]), "grant_env": g31b_env, "kind": "bearer_session", "label": "use-2-quota-exceeded", "slot_binding": "slot-f31b", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-08 (H17 / F-31(b)): Quota-free mail/read capability MUST still debit applicable session.quotas entry (max=1) -> 2nd use refuses QUOTA_EXCEEDED.",
        module="bearer-sessions",
    )

    # D25-FIX-08 (M02 & A-06a): mail/read unconditional actual_message_meta checks (where={}) for folder, max_bytes, sender_domain!
    fx_m02 = rm._base_invocation_fixture()
    gp_m02 = copy.deepcopy(fx_m02["bundle"]["grants"][0]["payload"])
    gp_m02["capabilities"] = [{"action": "mail/read", "target": "mailbox:id/alice:work"}]  # where={} — isolates unconditional check!
    rm._reanchor_grant(fx_m02, gp_m02)
    inv_m02_base = fx_m02["invocation"]["payload"]
    add(
        "d25-fix08-a06a-mail-read-where-empty-folder-mismatch-refuse",
        ["SL-GRNT-006"], "invocation",
        {
            "actual_message_meta": {"folder": "Private"}, "bundle": fx_m02["bundle"], "chain": copy.deepcopy(fx_m02["chain"]),
            "executor_cfg": fx_m02["executor_cfg"],
            "invocation": sl.sign_envelope({**inv_m02_base, "arguments": {"folder": "Invoices", "message_id": "m1"}, "nonce": _h32("d25-m02-f")}, [fx_m02["_keys"]["agent_req"]["sk"]]),
            "journal": {"journal_id": _h32("d25-m02-jf")},
        },
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D25-FIX-08 (A-06a): Even with where={}, mail/read arguments.folder != actual_message_meta.folder MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )
    add(
        "d25-fix08-m02-mail-read-unconditional-max-bytes-refuse",
        ["SL-GRNT-006"], "invocation",
        {
            "actual_message_meta": {"folder": "Invoices", "size_bytes": "4096"}, "bundle": fx_m02["bundle"], "chain": copy.deepcopy(fx_m02["chain"]),
            "executor_cfg": fx_m02["executor_cfg"],
            "invocation": sl.sign_envelope({**inv_m02_base, "arguments": {"folder": "Invoices", "max_bytes": "1024", "message_id": "m1"}, "nonce": _h32("d25-m02-mb")}, [fx_m02["_keys"]["agent_req"]["sk"]]),
            "journal": {"journal_id": _h32("d25-m02-jmb")},
        },
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D25-FIX-08 (M02 / H15): Even with where={}, mail/read actual_message_meta.size_bytes (4096) > arguments.max_bytes (1024) MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )
    add(
        "d25-fix08-m02-mail-read-unconditional-sender-domain-refuse",
        ["SL-GRNT-006"], "invocation",
        {
            "actual_message_meta": {"folder": "Invoices", "sender_domain": "evil.example"}, "bundle": fx_m02["bundle"], "chain": copy.deepcopy(fx_m02["chain"]),
            "executor_cfg": fx_m02["executor_cfg"],
            "invocation": sl.sign_envelope({**inv_m02_base, "arguments": {"folder": "Invoices", "message_id": "m1", "sender_domain": "trusted.example"}, "nonce": _h32("d25-m02-sd")}, [fx_m02["_keys"]["agent_req"]["sk"]]),
            "journal": {"journal_id": _h32("d25-m02-jsd")},
        },
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D25-FIX-08 (M02 / H15): Even with where={}, mail/read actual_message_meta.sender_domain != arguments.sender_domain MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )

    # D25-FIX-08 (M13 & H-07 & E-05/G-03b & B02 Vector B): Export denylist (.ssh, .gnupg, inner spaces, ASCII-only U+212A), migration 6-tuple re-registration, & pre-auth zero-write!
    def _mk_mig25(tag: str, *, items: list[dict[str, Any]] | None = None, src_pos: int = 10, mode: str = "activate", bad_assent: bool = False, holder_reg_override: dict[str, Any] | None = None) -> dict[str, Any]:
        fx_m = rm._base_invocation_fixture()
        now_m = fx_m["chain"]["now"]
        src_o, dst_o = _kp(f"d25m-so-{tag}"), _kp(f"d25m-do-{tag}")
        src_p, dst_p = {"kind": "key", "pk": src_o["comp"]}, {"kind": "key", "pk": dst_o["comp"]}
        src_r, dst_r = {"txid": _h32(f"d25m-sr-{tag}"), "vout": 0}, {"txid": _h32(f"d25m-dr-{tag}"), "vout": 0}
        src_rk, dst_rk = _kp(f"d25m-srk-{tag}"), _kp(f"d25m-drk-{tag}")
        h_reg = holder_reg_override or fx_m["_alice_reg"]
        h_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": h_reg}
        s_pin = {"name": f"id/d25ms-{tag}", "owner_policy": src_p, "registration": src_r}
        d_pin = {"name": f"id/d25md-{tag}", "owner_policy": dst_p, "registration": dst_r}
        d_man = {"network": "main", "owner": d_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dest.example.org", "receipt_key": dst_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        s_man = {"network": "main", "owner": s_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org", "receipt_key": src_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        a_man = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": d_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
        fx_m["chain"]["names"][s_pin["name"]] = sv.make_name_history(s_pin["name"], src_r, src_p, {"m": {"h": sl.content_addr(s_man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        fx_m["chain"]["names"][d_pin["name"]] = sv.make_name_history(d_pin["name"], dst_r, dst_p, {"m": {"h": sl.content_addr(d_man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        fx_m["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", h_reg, fx_m["_alice_owner_pol"], {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(a_man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        mid = _h32(f"d25m-id-{tag}")
        inv_obj = {"holder_name": "id/alice", "items": items if items is not None else [{"media_type": "text/plain", "path": "mail/msg1.txt", "sha256": _h32(f"d25m-it-{tag}"), "size_bytes": "12"}], "label": "work", "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
        jc = _h32(f"d25m-jc-{tag}")
        m_p = {"dest_executor": d_pin, "genesis": GENESIS_MAIN, "holder": h_pin, "inventory_sha256": inv_sha, "issued_at": now_m - 10, "journal_commitment": jc, "journal_pos": src_pos, "label": "work", "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": s_pin, "type": "seallink-migration/1"}
        m_env = sl.sign_envelope(m_p, [src_rk["sk"]])
        p_seal = fx_m["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
        sp_tx = _h32(f"d25m-sp-{tag}")
        fx_m["chain"]["txs"][p_seal["txid"]]["outputs"]["0"]["spent_by_txid"] = sp_tx
        fx_m["chain"]["txs"][sp_tx] = {"confirmed_height": 749995, "inputs": [rm.make_policy_input(p_seal["txid"], 0, p_seal["script_policy"])], "outputs": {}}
        f_env = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": s_pin, "network": "main", "not_after": now_m + 3600, "not_before": now_m - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": d_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [p_seal], "source_journal_commitment": jc, "source_journal_pos": src_pos}, "type": "seallink-statement/1"}, [src_rk["sk"]])
        acc_env = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": d_pin, "network": "main", "not_after": now_m + 3600, "not_before": now_m - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": sl.object_id(f_env["payload"]), "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": s_pin}, "type": "seallink-statement/1"}, [dst_rk["sk"]])
        ha_sk = _kp(f"d25m-badha-{tag}")["sk"] if bad_assent else fx_m["_keys"]["alice_gr"]["sk"]
        ha_env = sl.sign_envelope({"expires_at": now_m + 3600, "genesis": GENESIS_MAIN, "issued_at": now_m - 10, "network": "main", "nonce": _h32(f"d25m-ha-{tag}"), "party_id": "h", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(m_p), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [ha_sk])
        mans = {sl.content_addr(d_man): d_man, sl.content_addr(s_man): s_man, sl.content_addr(a_man): a_man}
        eb: dict[str, Any] = {"inventory": inv_obj, "source_journal_commitment": jc, "source_journal_pos": src_pos}
        if mode == "activate":
            eb["fencing_statement"] = f_env
        return {"chain": fx_m["chain"], "dest_accept_stmt": acc_env, "export_bundle": eb, "holder_assent": ha_env, "journal": {"journal_id": _h32(f"d25m-j-{tag}")}, "local_executor_pin": d_pin, "manifests": mans, "migration": m_env, "mode": mode, "_s_pin": s_pin, "_h_pin": h_pin, "_mid": mid}

    # B02 Vector B: migration(activate) bad holder_assent + spent predecessor seal -> WIRE_SIGNATURE with 0 writes/closures!
    m_b02 = _mk_mig25("b02-badha", bad_assent=True)
    add(
        "d25-fix07-b02-migration-activate-bad-assent-zero-write-refuse",
        ["SL-GRNT-008", "SL-SERV-003"], "migration",
        {**{k: v for k, v in m_b02.items() if not k.startswith("_")}, "expect_zero_closures": True, "expect_zero_writes": True},
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D25-FIX-07 (B02): migration(activate) with unauthorized holder_assent MUST fail SERVICE_MIGRATION_INVALID with 0 journal writes and 0 closures.",
        module="service-migration",
    )
    for lbl_exp, path_exp, want_v_exp, want_c_exp in [
        ("dotssh-segment-refuse", ".ssh/id_ed25519", "REFUSE", "SERVICE_MIGRATION_INVALID"),
        ("dotgnupg-segment-refuse", "backup/.gnupg/secring.gpg", "REFUSE", "SERVICE_MIGRATION_INVALID"),
        ("innerspace-segment-refuse", "mail/ keys /dump.bin", "REFUSE", "SERVICE_MIGRATION_INVALID"),
        ("kelvin-ascii-lowercase-admit", "\u212aeys/wallet.bin", "ADMIT", None),
    ]:
        mx = _mk_mig25(f"exp-{lbl_exp}", items=[{"media_type": "application/octet-stream", "path": path_exp, "sha256": _h32(f"d25m-{lbl_exp}"), "size_bytes": "16"}], mode="stage")
        add(
            f"d25-fix08-m13-export-{lbl_exp}",
            ["SL-SERV-003"], "migration",
            {k: v for k, v in mx.items() if k in ("chain", "export_bundle", "journal", "local_executor_pin", "manifests", "migration", "mode")},
            want_v_exp, want_c_exp,
            f"D25-FIX-08 (M13 / H-07 / SPEC-07 §2.1): Export item path {path_exp!r} obeys strict ASCII-only lowercase segment denylist.",
            module="service-migration",
        )
    # E-05 / G-03b: 6-tuple watermark lets re-registered holder (reg2 != reg1) activate with lower source_journal_pos!
    m_6t = _mk_mig25("6tuple-rereg", src_pos=3, holder_reg_override={"txid": _h32("d25m-holder-reg2"), "vout": 0})
    m_6t["journal"] = {
        "chain_scope": ["main", GENESIS_MAIN],
        "journal_id": _h32("d25m-6t-j"),
        "migrations_applied": [{
            "holder_name": "id/alice", "holder_registration": {"txid": _h32("d25m-holder-reg1"), "vout": 0},
            "label": "work", "migration_id": _h32("d25m-prior-mid"), "service_type": "mail",
            "source_journal_pos": 100, "source_name": m_6t["_s_pin"]["name"], "source_registration": m_6t["_s_pin"]["registration"],
        }],
    }
    add(
        "d25-fix08-e05-migration-6tuple-reregistration-watermark-admit",
        ["SL-SERV-003"], "migration",
        {k: v for k, v in m_6t.items() if not k.startswith("_")},
        "ADMIT", None,
        "D25-FIX-08 (E-05 / G-03b): Re-registered holder (reg2 != reg1) gets fresh 6-tuple watermark and admits source_journal_pos=3 despite prior reg1 pos=100.",
        module="service-migration",
    )

    # D25-FIX-09 (H08 & M04b): Ward guardian key as moderator_key, dormant {"p": H} arbiter overlap, & unconfirmed 0x03 verdict anchor!
    of_h08 = rm._base_origin_fixture()
    ch_h08 = copy.deepcopy(of_h08["chain"])
    c_h08 = copy.deepcopy(of_h08["contract"])
    _sch_p_h08 = c_h08["parties"][1]
    ch_h08["names"]["id/school"] = sv.make_name_history(
        "id/school", _sch_p_h08["name_pin"]["registration"], _sch_p_h08["name_pin"]["owner_policy"],
        {"link": {"grant": _sch_p_h08["signing_policy"]["pks"][0]}}, first_height=748000, update_height=748500,
    )
    g1_gr_k = of_h08["_keys"]["g1_gr"]
    c_h08["moderation"] = {"moderator_key": g1_gr_k["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d25-h08-r")}
    v_h08 = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_h08), "genesis": GENESIS_MAIN, "grant_id": _h32("d25-h08-g"), "network": "main",
            "ordinal": 1, "request_salted_sha256": _h32("d25-h08-rq"), "response_salted_sha256": _h32("d25-h08-rs"),
            "rules_sha256": _h32("d25-h08-r"), "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1",
        },
        [g1_gr_k["sk"]],
    )
    add(
        "d25-fix09-h08-verdict-ward-guardian-moderator-overlap-refuse",
        ["SL-CONT-006"], "verdict",
        {"chain": ch_h08, "contract": c_h08, "origin_bundle": of_h08["origin_bundle"], "trusted_origin_issuer_pins": of_h08["trusted_origin_issuer_pins"], "verdict": v_h08},
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-09 (H08): Contract moderator_key overlapping active ward guardian's link.grant key MUST refuse WIRE_SIGNATURE.",
    )
    # H08 dormant {"p": H} arbiter overlap in verify_termination(arbiter)!
    fx_h08t = rm._contract_fx()
    arb_k = _kp("d25-h08t-arb")
    arb_pol_h08 = {"m": 1, "pks": [arb_k["xonly"]]}
    c_h08t = copy.deepcopy(fx_h08t["bundle"]["contract"])
    c_h08t["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx_h08t["_alice_owner_pol"], "registration": fx_h08t["_alice_reg"]}
    old_k_h08 = c_h08t["seal"]["script_policy"]["keys"]
    c_h08t["seal"]["script_policy"] = {
        "kind": "branch",
        "template": "arbiter_or_both",
        "keys": {"a": old_k_h08["a"], "arbiter": arb_k["comp"], "b": old_k_h08["b"]},
    }
    c_h08t["arbiter_signing_policy"] = arb_pol_h08
    # Party A (id/alice) publishes dormant {"p": H(arb_pol)} in link.grant!
    ch_h08t = copy.deepcopy(fx_h08t["chain"])
    ch_h08t["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_h08t["_alice_reg"], fx_h08t["_alice_owner_pol"],
        {"link": {"grant": {"p": sl.sha256(sl.jcs_encode(arb_pol_h08)).hex()}}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    term_h08 = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_h08t), "genesis": GENESIS_MAIN, "issued_at": ch_h08t["now"] - 10,
            "network": "main", "reason": "dispute", "termination_branch": "arbiter", "type": "seallink-termination/1",
        },
        [arb_k["sk"]],
    )
    add(
        "d25-fix09-h08-termination-dormant-hash-arbiter-overlap-refuse",
        ["SL-CONT-005"], "termination",
        {"chain": ch_h08t, "contract": c_h08t, "termination": term_h08},
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-09 (H08): Party publishing dormant link.grant={'p': H(arbiter_signing_policy)} MUST fail arbiter disjointness -> WIRE_SIGNATURE.",
    )
    # M04b: verify_verdict with unconfirmed 0x03 anchor_txid -> CHAIN_FRAME_INVALID!
    fx_m04b = rm._contract_fx()
    k_mod_m04b = _kp("d25-m04b-mod")
    c_m04b = copy.deepcopy(fx_m04b["bundle"]["contract"])
    c_m04b["moderation"] = {"moderator_key": k_mod_m04b["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d25-m04b-r")}
    v_m04b = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_m04b), "genesis": GENESIS_MAIN, "grant_id": _h32("d25-m04b-g"), "network": "main",
            "ordinal": 1, "request_salted_sha256": _h32("d25-m04b-rq"), "response_salted_sha256": _h32("d25-m04b-rs"),
            "rules_sha256": _h32("d25-m04b-r"), "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1",
        },
        [k_mod_m04b["sk"]],
    )
    ch_m04b = copy.deepcopy(fx_m04b["chain"])
    v_atx = _h32("d25-m04b-unconf-0x03")
    ch_m04b["txs"][v_atx] = {"in_mempool": True, "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x03, sl.content_addr(v_m04b)).hex(), "value_sat": 0}}}
    add(
        "d25-fix09-m04b-verdict-unconfirmed-0x03-anchor-refuse",
        ["SL-CONT-006"], "verdict",
        {"anchor_txid": v_atx, "chain": ch_m04b, "contract": c_m04b, "verdict": v_m04b},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D25-FIX-09 (M04b): verify_verdict with unconfirmed (in_mempool) 0x03 anchor_txid MUST refuse CHAIN_FRAME_INVALID.",
    )

    # D-05: absent_from_utxo=True on simple revocable grant seal -> SEAL_SPENT, AND on active guardian slot -> halted!
    fx_d05g = rm._base_invocation_fixture()
    g_seal_d05 = fx_d05g["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    fx_d05g["chain"]["txs"][g_seal_d05["txid"]]["outputs"][str(g_seal_d05["vout"])]["absent_from_utxo"] = True
    add(
        "d25-d05-absent-from-utxo-simple-grant-seal-refuse",
        ["SL-LDGR-015", "SL-GRNT-004"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_d05g["bundle"], "chain": fx_d05g["chain"], "executor_cfg": fx_d05g["executor_cfg"], "invocation": fx_d05g["invocation"], "journal": {"journal_id": _h32("d25-d05-jg")}},
        "REFUSE", "SEAL_SPENT",
        "D25-FIX-16 (D-05 / SPEC-02:297): Simple revocable grant seal with absent_from_utxo=true (without spent_by_txid) MUST treat seal as revoked and refuse SEAL_SPENT.",
    )
    of_d05 = rm._base_origin_fixture()
    of_d05["chain"]["txs"][_h32("og1-init-0x12")]["outputs"]["0"]["absent_from_utxo"] = True
    add(
        "d25-d05-absent-from-utxo-active-guardian-slot-halted-admit",
        ["SL-ORIG-005", "SL-LDGR-015"], "origin_status",
        {"chain": of_d05["chain"], "expect_slot_states": {"1": "halted"}, "origin_bundle": of_d05["origin_bundle"], "trusted_origin_issuer_pins": of_d05["trusted_origin_issuer_pins"]},
        "ADMIT_WARD", None,
        "D25-FIX-16 (D-05 / SPEC-04:128): Active guardian slot seal with absent_from_utxo=true transitions slot 1 to halted.",
    )

    # G-03a: Cross-class statement-head anti-rollback (role seq=10 -> device seq=5 -> MANIFEST_ROLLBACK; role 5 -> device 7 -> role 5 -> MANIFEST_ROLLBACK)!
    fx_g03 = rm._base_invocation_fixture()
    now_g03 = fx_g03["chain"]["now"]
    k_g03_d, k_g03_s = _kp("d25-g03-d"), _kp("d25-g03-s")
    g03_stx = _h32("d25-g03-stx")
    fx_g03["chain"]["txs"][g03_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_g03_s["comp"]}), "value_sat": 10000}}}
    g03_dh, g03_dp = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": k_g03_d["xonly"], "label": "devg03", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": {"kind": "key", "pk": k_g03_s["comp"]}, "txid": g03_stx, "vout": 0}}])
    g03_man = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(g03_dh)}}, "type": "seallink-manifest/1"}
    fx_g03["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", fx_g03["_alice_reg"], fx_g03["_alice_owner_pol"], {"link": {"grant": fx_g03["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(g03_man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    al_pin_g03 = {"name": "id/alice", "owner_policy": fx_g03["_alice_owner_pol"], "registration": fx_g03["_alice_reg"]}

    def _mk_cfg_stmt(seq_n: int, sk_use: bytes, body_lbl: str) -> dict[str, Any]:
        return sl.sign_envelope(
            {
                "body_sha256": _h32(body_lbl), "genesis": GENESIS_MAIN, "issuer": al_pin_g03, "network": "main",
                "not_after": now_g03 + 3600, "not_before": now_g03 - 10, "seq": seq_n,
                "statement_kind": "config-section", "subject": {"host_id": "id/host-a", "section": "policy"},
                "type": "seallink-statement/1",
            },
            [sk_use],
        )

    st_r10 = _mk_cfg_stmt(10, fx_g03["_keys"]["alice_gr"]["sk"], "g03-r10")
    st_d5 = _mk_cfg_stmt(5, k_g03_d["sk"], "g03-d5")
    st_r5 = _mk_cfg_stmt(5, fx_g03["_keys"]["alice_gr"]["sk"], "g03-r5")
    st_d7 = _mk_cfg_stmt(7, k_g03_d["sk"], "g03-d7")
    g03_mans = {sl.content_addr(g03_man): g03_man}
    add(
        "d25-g03a-statement-head-device-below-role-rollback-refuse",
        ["SL-IDEN-005"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25-g03-j1")},
            "steps": [
                {"chain": copy.deepcopy(fx_g03["chain"]), "kind": "statement", "label": "role-seq10-admit", "local_host_id": "id/host-a", "manifests": g03_mans, "statement": st_r10, "want_verdict": "ADMIT"},
                {"chain": copy.deepcopy(fx_g03["chain"]), "device_proof": g03_dp[0], "kind": "statement", "label": "device-seq5-rollback", "local_host_id": "id/host-a", "manifests": g03_mans, "statement": st_d5, "trust_root_pin": al_pin_g03, "want_refusal": "MANIFEST_ROLLBACK", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-16 (G-03a / SPEC-03:102): Cross-class statement-head MUST refuse device seq=5 below committed role seq=10 with MANIFEST_ROLLBACK.",
    )
    add(
        "d25-g03a-statement-head-role-equal-seq-after-device-rollback-refuse",
        ["SL-IDEN-005"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25-g03-j2")},
            "steps": [
                {"chain": copy.deepcopy(fx_g03["chain"]), "kind": "statement", "label": "role-seq5-admit", "local_host_id": "id/host-a", "manifests": g03_mans, "statement": st_r5, "want_verdict": "ADMIT"},
                {"chain": copy.deepcopy(fx_g03["chain"]), "device_proof": g03_dp[0], "kind": "statement", "label": "device-seq7-admit", "local_host_id": "id/host-a", "manifests": g03_mans, "statement": st_d7, "trust_root_pin": al_pin_g03, "want_verdict": "ADMIT"},
                {"chain": copy.deepcopy(fx_g03["chain"]), "kind": "statement", "label": "role-seq5-replayed-after-device7", "local_host_id": "id/host-a", "manifests": g03_mans, "statement": st_r5, "want_refusal": "MANIFEST_ROLLBACK", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-16 (G-03a / SPEC-03:102): Role statement at equal seq=5 re-presented after device seq=7 is not latest cross-class head -> MANIFEST_ROLLBACK.",
    )

    # A-06d: Non-aligned blocks:10 rollover (not_before_height=750013 -> bucket 0 is [750013..750022], so h=750020 STILL refuses QUOTA_EXCEEDED, h=750023 admits!)
    fx_a06d = rm._base_invocation_fixture()
    gp_a06d = copy.deepcopy(fx_a06d["bundle"]["grants"][0]["payload"])
    gp_a06d["not_before_height"] = 750013
    gp_a06d["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "1", "resource": "mail/read", "unit": "count", "window": "blocks:10"}]
    rm._reanchor_grant(fx_a06d, gp_a06d)
    inv_a06d_b = fx_a06d["invocation"]["payload"]
    ch_13 = copy.deepcopy(fx_a06d["chain"])
    rm.sync_chain_tip(ch_13, height=750013)
    ch_20 = copy.deepcopy(fx_a06d["chain"])
    rm.sync_chain_tip(ch_20, height=750020)
    ch_23 = copy.deepcopy(fx_a06d["chain"])
    rm.sync_chain_tip(ch_23, height=750023)
    add(
        "d25-a06d-blocks10-nonaligned-anchor-750013-admit",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d25-a06d-j")},
            "steps": [
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_a06d["bundle"], "chain": ch_13, "executor_cfg": fx_a06d["executor_cfg"], "invocation": sl.sign_envelope({**inv_a06d_b, "nonce": _h32("a06d-1")}, [fx_a06d["_keys"]["agent_req"]["sk"]]), "kind": "invocation", "label": "h750013-admit", "want_verdict": "ADMIT"},
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_a06d["bundle"], "chain": ch_20, "executor_cfg": fx_a06d["executor_cfg"], "invocation": sl.sign_envelope({**inv_a06d_b, "nonce": _h32("a06d-2")}, [fx_a06d["_keys"]["agent_req"]["sk"]]), "kind": "invocation", "label": "h750020-same-grant-anchored-bucket-refuse", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_a06d["bundle"], "chain": ch_23, "executor_cfg": fx_a06d["executor_cfg"], "invocation": sl.sign_envelope({**inv_a06d_b, "nonce": _h32("a06d-3")}, [fx_a06d["_keys"]["agent_req"]["sk"]]), "kind": "invocation", "label": "h750023-next-bucket-admit", "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None,
        "D25-FIX-16 (A-06d): Grant-anchored blocks:10 bucket starting at 750013 keeps h=750020 in bucket 0 (QUOTA_EXCEEDED) and rolls over strictly at h=750023.",
    )


def _add_section3_origin_names_and_tier2(add: Callable[..., None]) -> None:
    # =========================================================================
    # SECTION 3: Wave 4 — Origin, FORK #2, FORK #3, B04, B08, B10, H06, M03, M15,
    # F-06, Tier-2 B03 at_height, W-05a/b, D-02 Legacy twin
    # =========================================================================
    # B04: awaiting_activation==True truncated B_2 (first_error_height <= eval_h) -> ORIGIN_STATUS_INCOMPLETE!
    rb_b04 = bd11._build_autonomous_origin_rebind_fixture("d25-b04-aw", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    rb_b04["chain"]["names"]["id/alice-v2"]["history_truncated"] = True
    rb_b04["chain"]["names"]["id/alice-v2"]["first_error_height"] = 749660
    add(
        "d25-fix10-b04-awaiting-activation-truncated-b2-incomplete-refuse",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_b04["chain"], "origin_bundle": rb_b04["origin_bundle"], "trusted_origin_issuer_pins": rb_b04["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D25-FIX-10 (B04): Matured 0x13 candidate in awaiting_activation with truncated B_2 history (first_error_height <= tip) MUST fail closed ORIGIN_STATUS_INCOMPLETE.",
    )

    # FORK #2 (B06): Superseded B_1 first_error_height == cutoff (h_13+D = 749644) -> ADMIT vs cutoff - 1 (749643) -> ORIGIN_STATUS_INCOMPLETE!
    for lbl_f2, feh_val, want_v_f2, want_c_f2 in [
        ("exact-cutoff-admit", 749644, "ADMIT_AUTONOMOUS", None),
        ("cutoff-minus1-refuse", 749643, "REFUSE", "ORIGIN_STATUS_INCOMPLETE"),
    ]:
        rb_f2 = bd11._build_autonomous_origin_rebind_fixture(f"d25-f2-{lbl_f2}", h_offer=749450, h_13=749500, h_act=749650, tip_h=749700)
        rb_f2["chain"]["names"]["id/alice-v1"]["history_truncated"] = True
        rb_f2["chain"]["names"]["id/alice-v1"]["first_error_height"] = feh_val
        add(
            f"d25-fix10-fork2-superseded-b1-feh-{lbl_f2}",
            ["SL-ORIG-017"], "origin_status",
            {"chain": rb_f2["chain"], "origin_bundle": rb_f2["origin_bundle"], "trusted_origin_issuer_pins": rb_f2["trusted_origin_issuer_pins"]},
            want_v_f2, want_c_f2,
            f"D25-FIX-10 (FORK #2 / B06 / SPEC-04:265): Superseded B_1 with first_error_height={feh_val} vs cutoff=749644 ({lbl_f2}).",
        )

    # FORK #3 (B09): (i) over-cap b2_reg renders 0x13 inert so 0x0c promotes; (ii) over-cap B_1 during pending 0x0c forfeits 0x10 veto so 0x0c promotes!
    rb_f3a = bd11._build_autonomous_origin_rebind_fixture("d25-f3-b2cap", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    b2_u_f3a = rb_f3a["chain"]["names"]["id/alice-v2"]["updates"]
    for i_u in range(3):
        b2_u_f3a.append(_name_upd("id/alice-v2", rb_f3a["_b2_pol"], {}, txid=_h32(f"d25-f3a-ex-{i_u}"), height=749460 + i_u, prev_txid=b2_u_f3a[-1]["txid"], prev_pol=rb_f3a["_b2_pol"]))
    # Attach mature 0x0c recovery at h_r=749520 (matures at 749664 <= 749900)
    k_rec_f3a = _kp("d25-f3a-rec")
    rec_pol_f3a = {"kind": "key", "pk": k_rec_f3a["comp"]}
    rec_reg_f3a = {"txid": _h32("d25-f3a-recreg"), "vout": 0}
    oid_f3a = sl.object_id(rb_f3a["origin_bundle"]["origin"]["payload"])
    rs_f3a = rb_f3a["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    rec_nb_f3a = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/alice-rec-f3a", "network": "main",
        "next_recovery_policy": rs_f3a["script_policy"], "next_recovery_vout": 1,
        "origin_id": oid_f3a, "owner_policy": rec_pol_f3a, "registration": rec_reg_f3a,
        "seq": 2, "supersedes_binding_id": sl.object_id(rb_f3a["origin_bundle"]["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    rec_tx_f3a = _h32("d25-f3a-0x0c")
    rb_f3a["chain"]["txs"][rs_f3a["txid"]]["outputs"]["0"]["spent_by_txid"] = rec_tx_f3a
    rb_f3a["chain"]["txs"][rec_tx_f3a] = {
        "confirmed_height": 749520, "inputs": [rm.make_policy_input(rs_f3a["txid"], 0, rs_f3a["script_policy"])],
        "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_nb_f3a).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rs_f3a["script_policy"]), "value_sat": 10000}},
    }
    rb_f3a["chain"]["names"]["id/alice-rec-f3a"] = sv.make_name_history("id/alice-rec-f3a", rec_reg_f3a, rec_pol_f3a, {"link": {"origin": oid_f3a}}, first_height=749510, update_height=749515, firstupdate_self_funded=True)
    rb_f3a["origin_bundle"]["recovery_bindings"] = [rec_nb_f3a]
    add(
        "d25-fix10-fork3-overcap-b2-renders-0x13-inert-0x0c-promotes-admit",
        ["SL-ORIG-017", "SL-ORIG-014"], "origin_status",
        {"chain": rb_f3a["chain"], "expect_active_name": "id/alice-rec-f3a", "max_history_steps": 4, "origin_bundle": rb_f3a["origin_bundle"], "trusted_origin_issuer_pins": rb_f3a["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D25-FIX-10 (FORK #3(i) / B09): Over-cap b2_reg (> max_name_history_entries) renders 0x13 inert instead of bricking 0x0c recovery -> id/alice-rec-f3a promotes.",
    )
    # FORK #3(ii): Over-cap B_1 during pending 0x0c forfeits B_1's 0x10 veto so 0x0c promotes!
    rb_f3b = bd11._build_autonomous_origin_rebind_fixture("d25-f3-b1cap", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    # Remove 0x13 update from B_1 so only 0x0c is pending, and bloat B_1 updates past cap=4!
    rb_f3b["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_f3b["chain"]["txs"].pop(rb_f3b["_t_rebind_txid"], None)
    b1_u_f3b = rb_f3b["chain"]["names"]["id/alice-v1"]["updates"]
    for i_u in range(4):
        b1_u_f3b.append(_name_upd("id/alice-v1", rb_f3b["_b1_pol"], {"link": {"origin": sl.object_id(rb_f3b["origin_bundle"]["origin"]["payload"])}}, txid=_h32(f"d25-f3b-ex-{i_u}"), height=749410 + i_u, prev_txid=b1_u_f3b[-1]["txid"], prev_pol=rb_f3b["_b1_pol"]))
    k_rec_f3b = _kp("d25-f3b-rec")
    rec_pol_f3b = {"kind": "key", "pk": k_rec_f3b["comp"]}
    rec_reg_f3b = {"txid": _h32("d25-f3b-recreg"), "vout": 0}
    oid_f3b = sl.object_id(rb_f3b["origin_bundle"]["origin"]["payload"])
    rs_f3b = rb_f3b["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    rec_nb_f3b = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/alice-rec-f3b", "network": "main",
        "next_recovery_policy": rs_f3b["script_policy"], "next_recovery_vout": 1,
        "origin_id": oid_f3b, "owner_policy": rec_pol_f3b, "registration": rec_reg_f3b,
        "seq": 2, "supersedes_binding_id": sl.object_id(rb_f3b["origin_bundle"]["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    rec_tx_f3b = _h32("d25-f3b-0x0c")
    rb_f3b["chain"]["txs"][rs_f3b["txid"]]["outputs"]["0"]["spent_by_txid"] = rec_tx_f3b
    rb_f3b["chain"]["txs"][rec_tx_f3b] = {
        "confirmed_height": 749520, "inputs": [rm.make_policy_input(rs_f3b["txid"], 0, rs_f3b["script_policy"])],
        "outputs": {"0": {"script_pubkey_hex": rm.encode_0c(rec_nb_f3b).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": _spk_hex(rs_f3b["script_policy"]), "value_sat": 10000}},
    }
    rb_f3b["chain"]["names"]["id/alice-rec-f3b"] = sv.make_name_history("id/alice-rec-f3b", rec_reg_f3b, rec_pol_f3b, {"link": {"origin": oid_f3b}}, first_height=749510, update_height=749515, firstupdate_self_funded=True)
    rb_f3b["origin_bundle"]["recovery_bindings"] = [rec_nb_f3b]
    add(
        "d25-fix10-fork3-overcap-b1-forfeits-0x10-veto-0x0c-promotes-admit",
        ["SL-ORIG-014"], "origin_status",
        {"chain": rb_f3b["chain"], "expect_active_name": "id/alice-rec-f3b", "max_history_steps": 4, "origin_bundle": rb_f3b["origin_bundle"], "trusted_origin_issuer_pins": rb_f3b["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D25-FIX-10 (FORK #3(ii) / B09): Over-cap B_1 during pending 0x0c forfeits B_1's 0x10 cancellation veto rather than blocking 0x0c maturity -> id/alice-rec-f3b promotes.",
    )

    # B10 / F-16: unknown_unspent_spk pre-trigger guardian policy fails closed ORIGIN_STATUS_INCOMPLETE!
    of_f16 = rm._base_origin_fixture()
    rm.sync_chain_tip(of_f16["chain"], height=750100)
    of_f16["chain"]["tip_median_time_past"] = of_f16["_maj_unix"] + 1000
    of_f16["chain"]["tip_header_time"] = of_f16["_maj_unix"] + 1200
    of_f16["chain"]["now"] = of_f16["_maj_unix"] + 1250
    of_f16["chain"]["clock_watermark"] = of_f16["chain"]["now"] - 1000
    of_f16["chain"]["tip_first_sight"] = of_f16["chain"]["now"] - 10
    of_f16["chain"]["credible_utc_interval"] = [of_f16["chain"]["now"] - 50, of_f16["chain"]["now"] + 50]
    k_ad_f16 = _kp("d25-f16-adult")
    pol_ad_f16 = {"kind": "key", "pk": k_ad_f16["comp"]}
    leo_u16 = of_f16["chain"]["names"]["id/child-leo"]["updates"]
    init_p16 = of_f16["origin_bundle"]["origin"]["payload"]["claims"]["intended_owner_policy"]
    u_unk16_tx = _h32("d25-f16-pre-unk")
    u_ad16_tx = _h32("d25-f16-adult-upd")
    leo_u16.append({
        "block_time": of_f16["_maj_unix"] - 500, "confirmed_height": 749100, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex("0020" + ("aa" * 32)), name=b"id/child-leo", value=sl.jcs_encode({"link": {"origin": of_f16["_origin_id"]}})).hex(),
        "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": "0020" + ("aa" * 32)},
        "prev_input": {"sighash_bytes": [1], "txid": leo_u16[-1]["txid"], "vout": 0, "witness_policy": init_p16},
        "txid": u_unk16_tx, "vout": 0,
    })
    leo_u16.append({
        "block_time": of_f16["_maj_unix"] + 100, "confirmed_height": 750050, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(pol_ad_f16)), name=b"id/child-leo", value=sl.jcs_encode({"link": {"origin": of_f16["_origin_id"]}})).hex(),
        "owner_policy": pol_ad_f16,
        "prev_input": {"sighash_bytes": [1], "txid": u_unk16_tx, "vout": 0, "witness_policy": init_p16},
        "txid": u_ad16_tx, "vout": 0,
    })
    of_f16["origin_bundle"]["opened_majority_unix"] = of_f16["_maj_unix"]
    of_f16["origin_bundle"]["majority_salt_hex"] = _h32("salt-maj")
    add(
        "d25-fix10-b10-f16-unknown-pretrigger-spk-incomplete-refuse",
        ["SL-ORIG-014"], "origin_status",
        {"chain": of_f16["chain"], "origin_bundle": of_f16["origin_bundle"], "trusted_origin_issuer_pins": of_f16["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "D25-FIX-10 (B10 / F-16 / SPEC-04 §5.1): Pre-trigger guardian update with unknown_unspent_spk MUST fail closed ORIGIN_STATUS_INCOMPLETE until revealed.",
    )

    # M15 / F-05: Two guardian slots whose link.grant policies share a key (distinct signers!) -> GUARDIAN_INACTIVE!
    of_m15 = rm._base_origin_fixture()
    g1_k = of_m15["_keys"]["g1_gr"]
    g2_o, g2_k = _kp("d25-m15-g2o"), _kp("d25-m15-g2k")
    g2_pol = {"kind": "key", "pk": g2_o["comp"]}
    g2_reg = {"txid": _h32("d25-m15-g2reg"), "vout": 0}
    g2_pin = {"name": "id/parent-b-m15", "owner_policy": g2_pol, "registration": g2_reg}
    # Guardian 2's link.grant is 1-of-2 {g1_k, g2_k} pinned via {"p": H} (overlaps g1_k!)
    g2_grant_pol = {"m": 1, "pks": sorted([g1_k["xonly"], g2_k["xonly"]])}
    of_m15["chain"]["names"]["id/parent-b-m15"] = sv.make_name_history("id/parent-b-m15", g2_reg, g2_pol, {"link": {"grant": {"p": sl.sha256(sl.jcs_encode(g2_grant_pol)).hex()}}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    # Add slot 2 to origin guardian_policy & activate slot 2!
    op_m15 = copy.deepcopy(of_m15["origin_bundle"]["origin"]["payload"])
    vac_p15 = op_m15["guardian_policy"]["roster_seal"]["script_policy"]
    v2_tx = _h32("d25-m15-vac2")
    s2_12_tx = _h32("d25-m15-g2-0x12")
    salt_g2 = _h32("d25-m15-salt-g2")
    op_m15["guardian_policy"]["revision_size"] = 2
    op_m15["guardian_policy"]["quorums"]["contract_assent"] = {"den": 1, "min": 2, "num": 1}
    op_m15["guardian_policy"]["quorums"]["custody_change"] = {"den": 1, "min": 2, "num": 1}
    op_m15["guardian_policy"]["slots"][1] = {"initial_guardian_commitment": sl.clause_commit(salt_g2, g2_pin), "slot": 2, "vacant_utxo": {"txid": v2_tx, "vout": 0}}
    o_m15 = sl.sign_envelope(op_m15, [of_m15["_keys"]["reg_cred"]["sk"]])
    oid_m15 = sl.object_id(op_m15)
    of_m15["origin_bundle"]["origin"] = o_m15
    of_m15["origin_bundle"]["name_binding"]["origin_id"] = oid_m15
    of_m15["contract"]["parties"][0]["ward_origin_id"] = oid_m15
    of_m15["origin_bundle"]["initial_guardian_disclosures"]["2"] = {"name_pin": g2_pin, "salt_hex": salt_g2}
    g1_15_p = {**of_m15["origin_bundle"]["guardian_records"][0]["payload"], "origin_id": oid_m15}
    g1_15 = sl.sign_envelope(g1_15_p, [of_m15["_keys"]["reg_cred"]["sk"]])
    g2_act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(op_m15["guardian_policy"]["disposer_pk"], _kp("d25-m15-g2seal")["comp"])}
    g2_15_p = {**g1_15_p, "active_policy": g2_act_pol, "guardian": g2_pin, "prev_outpoint": {"txid": v2_tx, "vout": 0}, "slot": 2}
    g2_15 = sl.sign_envelope(g2_15_p, [of_m15["_keys"]["reg_cred"]["sk"]])
    a_g1_15 = sl.sign_envelope({**of_m15["origin_bundle"]["guardian_assents"][0]["payload"], "target_id": sl.object_id(g1_15_p)}, [g1_k["sk"]])
    a_g2_15 = sl.sign_envelope({**of_m15["origin_bundle"]["guardian_assents"][0]["payload"], "nonce": _h32("d25-m15-ga2"), "party_id": "guardian-2", "party_name": "id/parent-b-m15", "target_id": sl.object_id(g2_15_p)}, [g2_k["sk"]], policy_pks=g2_grant_pol["pks"], m=1)
    of_m15["origin_bundle"]["guardian_records"] = [g1_15, g2_15]
    of_m15["origin_bundle"]["guardian_assents"] = [a_g1_15, a_g2_15]
    of_m15["chain"]["txs"][of_m15["origin_bundle"]["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(o_m15)).hex()
    rm.sync_ward_origin_link(of_m15, oid_m15)
    of_m15["chain"]["txs"][of_m15["origin_bundle"]["name_binding_txid"]]["opreturn_hex"] = rm.encode_0c(of_m15["origin_bundle"]["name_binding"]).hex()
    of_m15["chain"]["txs"][_h32("og1-init-0x12")]["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(g1_15)).hex()
    of_m15["chain"]["txs"][v2_tx] = {"confirmed_height": 748900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_p15), "spent_by_txid": s2_12_tx, "value_sat": 10000}}}
    of_m15["chain"]["txs"][s2_12_tx] = {
        "confirmed_height": 749050, "inputs": [rm.make_policy_input(v2_tx, 0, vac_p15)],
        "outputs": {
            "0": {"script_pubkey_hex": _spk_hex(g2_act_pol), "value_sat": 10000},
            "1": {"script_pubkey_hex": sl.encode_opreturn(0x12, sl.content_addr(g2_15)).hex(), "value_sat": 0},
        },
    }
    wa_m15 = sl.sign_guardian_envelope(
        {
            "expires_at": of_m15["chain"]["now"] + 3600, "genesis": GENESIS_MAIN,
            "guardian_context": {"event_class": "contract_assent", "origin_id": oid_m15, "revision": 1, "ward_name": "id/child-leo"},
            "issued_at": of_m15["chain"]["now"] - 10, "network": "main", "nonce": _h32("d25-m15-wa"),
            "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
            "target_id": sl.object_id(of_m15["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [
            {"guardian_name": "id/parent-a", "revision": 1, "signers": [g1_k["sk"]], "slot": 1},
            {"guardian_name": "id/parent-b-m15", "m": 1, "policy_pks": g2_grant_pol["pks"], "revision": 1, "signers": [g2_k["sk"]], "slot": 2},
        ],
    )
    add(
        "d25-fix10-m15-f05-guardian-policy-key-overlap-inactive-refuse",
        ["SL-ORIG-005"], "assent",
        {"assent": wa_m15, "chain": of_m15["chain"], "contract": of_m15["contract"], "origin_bundle": of_m15["origin_bundle"], "trusted_origin_issuer_pins": of_m15["trusted_origin_issuer_pins"]},
        "REFUSE", "GUARDIAN_INACTIVE",
        "D25-FIX-10 (M15 / F-05 / SPEC-04:86): Guardian slots whose link.grant policies share a key (even with distinct signers) MUST refuse GUARDIAN_INACTIVE.",
    )

    # M03a: Step-3 activating update with SSRF relay even when later update follows (idx != last_idx) rejects activation -> B_1 stays active!
    rb_m03a = bd11._build_autonomous_origin_rebind_fixture("d25-m03a-ssrf", h_offer=749450, h_13=749500, h_act=749650, tip_h=749700)
    oid_m03a = sl.object_id(rb_m03a["origin_bundle"]["origin"]["payload"])
    b2_u_m03a = rb_m03a["chain"]["names"]["id/alice-v2"]["updates"]
    # Replace activating update (at 749650) with SSRF nostr relay, AND append a clean update at 749660 so activating idx != last_idx!
    u_act_old = b2_u_m03a[-1]
    u_act_bad = _name_upd("id/alice-v2", rb_m03a["_b2_pol"], {"link": {"origin": oid_m03a}, "nostr": {"names": {"_": _kp("d25-m03a-n")["xonly"]}, "relays": {"_": ["wss://127.0.0.1/relay"]}}}, txid=u_act_old["txid"], height=749650, prev_txid=u_act_old["prev_input"]["txid"], prev_pol=rb_m03a["_b2_pol"])
    b2_u_m03a[-1] = u_act_bad
    b2_u_m03a.append(_name_upd("id/alice-v2", rb_m03a["_b2_pol"], {}, txid=_h32("d25-m03a-clean-later"), height=749660, prev_txid=u_act_bad["txid"], prev_pol=rb_m03a["_b2_pol"]))
    add(
        "d25-fix10-m03a-b2-step3-activating-update-ssrf-relay-rejected",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_m03a["chain"], "origin_bundle": rb_m03a["origin_bundle"], "trusted_origin_issuer_pins": rb_m03a["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_BINDING_INVALID",
        "D25-FIX-10 (M03a): Step-3 activating update with SSRF relay (even followed by a clean later update so idx != last_idx) MUST NOT activate B_2 -> awaiting_activation refuses ORIGIN_BINDING_INVALID.",
    )

    # M03b: Historical verify_origin_and_status(at_height=749200, at_time=None) derives at_time from block_times["749200"] (< majority) -> ADMIT_WARD!
    of_m03b = rm._base_origin_fixture()
    rm.sync_chain_tip(of_m03b["chain"], height=750100)
    of_m03b["chain"]["tip_median_time_past"] = of_m03b["_maj_unix"] + 1000
    of_m03b["chain"]["tip_header_time"] = of_m03b["_maj_unix"] + 1200
    of_m03b["chain"]["now"] = of_m03b["_maj_unix"] + 1250
    of_m03b["chain"]["clock_watermark"] = of_m03b["chain"]["now"] - 1000
    of_m03b["chain"]["tip_first_sight"] = of_m03b["chain"]["now"] - 10
    of_m03b["chain"]["credible_utc_interval"] = [of_m03b["chain"]["now"] - 50, of_m03b["chain"]["now"] + 50]
    of_m03b["chain"]["block_times"] = {"749200": of_m03b["_maj_unix"] - 5000}
    of_m03b["origin_bundle"]["opened_majority_unix"] = of_m03b["_maj_unix"]
    of_m03b["origin_bundle"]["majority_salt_hex"] = _h32("salt-maj")
    add(
        "d25-fix10-m03b-historical-at-height-derives-at-time-admit-ward",
        ["SL-ORIG-014"], "origin_status",
        {"at_height": 749200, "chain": of_m03b["chain"], "origin_bundle": of_m03b["origin_bundle"], "trusted_origin_issuer_pins": of_m03b["trusted_origin_issuer_pins"]},
        "ADMIT_WARD", None,
        "D25-FIX-10 (M03b): Historical origin_status with at_height=749200 and at_time=None derives at_time from block_times['749200'] (< majority) -> ADMIT_WARD.",
    )

    # B08: NAME_UPDATE omitting prev_input fails closed NAME_HISTORY_UNAVAILABLE before custody classification!
    fx_b08 = rm._base_invocation_fixture()
    fx_b08["chain"]["names"]["id/alice"]["updates"][-1].pop("prev_input", None)
    add(
        "d25-fix11-b08-missing-prev-input-history-unavailable-refuse",
        ["SL-LDGR-007"], "name_resolve",
        {"chain": fx_b08["chain"], "name": "id/alice"},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D25-FIX-11 (B08 / SPEC-02 §3.3): NAME_UPDATE omitting prev_input MUST fail closed NAME_HISTORY_UNAVAILABLE before custody classification.",
    )

    # H05 (F-09C + F-09A): Historical at_height counts strictly confirmed_height <= at_height (ignoring later updates past cap!) & P2PKH theft stops h_seg!
    fx_h05 = rm._base_invocation_fixture()
    al_u_h05 = fx_h05["chain"]["names"]["id/alice"]["updates"]
    h_q_h05 = int(al_u_h05[-1]["confirmed_height"])
    for i_u in range(4):
        al_u_h05.append(_name_upd("id/alice", fx_h05["_alice_owner_pol"], {"link": {"grant": fx_h05["_keys"]["alice_gr"]["xonly"]}}, txid=_h32(f"d25-h05-post-{i_u}"), height=h_q_h05 + 10 + i_u, prev_txid=al_u_h05[-1]["txid"], prev_pol=fx_h05["_alice_owner_pol"]))
    add(
        "d25-fix11-h05-historical-at-height-counts-only-le-at-height-admit",
        ["SL-LDGR-005"], "name_resolve",
        {"at_height": h_q_h05, "chain": fx_h05["chain"], "max_history_steps": 3, "name": "id/alice"},
        "ADMIT", None,
        "D25-FIX-11 (H05 / F-09C): Historical at_height name_resolve counts strictly updates with confirmed_height <= at_height (2 <= 3) -> ADMIT despite 4 post-at_height updates.",
    )

    # H06: resolve_role_policy refuses no-baseline <= recent_block_height AND detects intermediate K1 -> K2 -> K1 rotation!
    fx_h06 = rm._base_invocation_fixture()
    k_g1 = fx_h06["_keys"]["alice_gr"]["xonly"]
    k_g2 = _kp("d25-h06-g2")["xonly"]
    ch_h06_nb = copy.deepcopy(fx_h06["chain"])
    add(
        "d25-fix11-h06-resolve-role-no-baseline-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_h06_nb, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_g1]}, "recent_block_height": 747999},
        "REFUSE", "NAME_OWNER_MISMATCH",
        "D25-FIX-11 (H06): resolve_role_policy with no confirmed update <= recent_block_height (no baseline) MUST fail closed NAME_OWNER_MISMATCH.",
    )
    ch_h06_post = copy.deepcopy(fx_h06["chain"])
    ch_h06_post["names"]["id/alice"] = sv.make_name_history("id/alice", fx_h06["_alice_reg"], fx_h06["_alice_owner_pol"], {}, first_height=748000, update_height=748500, firstupdate_self_funded=True)
    u_hp = ch_h06_post["names"]["id/alice"]["updates"]
    u_hp.append(_name_upd("id/alice", fx_h06["_alice_owner_pol"], {"link": {"grant": k_g1}}, txid=_h32("d25-h06-late-g1"), height=749500, prev_txid=u_hp[-1]["txid"], prev_pol=fx_h06["_alice_owner_pol"]))
    add(
        "d25-fix11-h06-resolve-role-none-to-g1-post-recent-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_h06_post, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_g1]}, "recent_block_height": 749000},
        "REFUSE", "NAME_ROLE_CHANGED",
        "D25-FIX-11 (H06): resolve_role_policy with confirmed empty baseline <= recent_block_height and link.grant added afterward MUST refuse NAME_ROLE_CHANGED.",
    )
    ch_h06_ab = copy.deepcopy(fx_h06["chain"])
    u_ab = ch_h06_ab["names"]["id/alice"]["updates"]
    u_ab.append(_name_upd("id/alice", fx_h06["_alice_owner_pol"], {"link": {"grant": k_g2}}, txid=_h32("d25-h06-k2"), height=749500, prev_txid=u_ab[-1]["txid"], prev_pol=fx_h06["_alice_owner_pol"]))
    u_ab.append(_name_upd("id/alice", fx_h06["_alice_owner_pol"], {"link": {"grant": k_g1}}, txid=_h32("d25-h06-k1back"), height=749600, prev_txid=u_ab[-1]["txid"], prev_pol=fx_h06["_alice_owner_pol"]))
    add(
        "d25-fix11-h06-resolve-role-k1-k2-k1-intermediate-rotation-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_h06_ab, "check_role": "grant", "name": "id/alice", "presented_role_policy": {"m": 1, "pks": [k_g1]}, "recent_block_height": 749100},
        "REFUSE", "NAME_ROLE_CHANGED",
        "D25-FIX-11 (H06): resolve_role_policy MUST detect intermediate K1 -> K2 -> K1 rotation after recent_block_height and refuse NAME_ROLE_CHANGED.",
    )

    # F-06 (F-02 persisted guardian-slot closure blocks ward invocation & F-17 ward binding alien link.origin)!
    of_f06 = rm._base_origin_fixture()
    inv_f06_fx = rm._base_invocation_fixture()
    # Build ward grant signed by guardian 1 (active in of_f06) for mail/read!
    leo_pin = {"name": "id/child-leo", "owner_policy": of_f06["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_f06["origin_bundle"]["name_binding"]["registration"]}
    wg_seal_tx = _h32("d25-f06-wg-seal")
    wg_seal_pol = {
        "kind": "branch",
        "template": "either_of_2",
        "keys": sl.canonical_branch_pair(of_f06["origin_bundle"]["origin"]["payload"]["guardian_policy"]["disposer_pk"], of_f06["_keys"]["g1_gr"]["comp"]),
    }
    wg_p = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/child-leo:work"}],
        "executor": inv_f06_fx["invocation"]["payload"]["executor"], "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "routine_read", "origin_id": of_f06["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
        "issuer": leo_pin, "network": "main", "not_after_height": 750500, "not_before_height": 749900,
        "recent_block": of_f06["chain"]["tip_hash"], "recipient": {"key": inv_f06_fx["_keys"]["agent_req"]["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": wg_seal_pol, "txid": wg_seal_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    wg_env = sl.sign_guardian_envelope(wg_p, [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_f06["_keys"]["g1_gr"]["sk"]], "slot": 1}])
    wg_id = sl.object_id(wg_p)
    wg_itx = _h32("d25-f06-wg-itx")
    ch_f06 = copy.deepcopy(of_f06["chain"])
    ch_f06["txs"].update(copy.deepcopy(inv_f06_fx["chain"]["txs"]))
    ch_f06["txs"][wg_seal_tx] = {"confirmed_height": 749940, "outputs": {"0": {"script_pubkey_hex": _spk_hex(wg_seal_pol), "value_sat": 10000}}}
    ch_f06["txs"][wg_itx] = {"confirmed_height": 749950, "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, _issuance_digest(wg_env)).hex(), "value_sat": 0}}}
    exec_f06 = copy.deepcopy(inv_f06_fx["executor_cfg"])
    exec_f06["mailbox_bindings"] = {"mailbox:id/child-leo:work": {"origin_id": of_f06["_origin_id"]}}
    inv_f06 = sl.sign_envelope(
        {**inv_f06_fx["invocation"]["payload"], "arguments": {"folder": "Inbox", "message_id": "m1"}, "nonce": _h32("d25-f06-inv"), "proof_path": [{"grant_id": wg_id, "issuance_txid": wg_itx}], "target": "mailbox:id/child-leo:work"},
        [inv_f06_fx["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d25-f06-f02-persisted-guardian-slot-closure-blocks-invocation-refuse",
        ["SL-ORIG-005", "SL-GRNT-004"], "invocation",
        {
            "actual_message_meta": {"folder": "Inbox"},
            "bundle": {"grants": [wg_env], "origin_bundle": of_f06["origin_bundle"]},
            "chain": copy.deepcopy(ch_f06), "executor_cfg": exec_f06, "invocation": inv_f06,
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "closures": {
                    f"guardian_slot:{of_f06['_origin_id']}:{_h32('og1-init-0x12')}:0": {
                        "cause": "SEAL_SPENT", "observed_at": ch_f06["now"] - 10, "observed_height": 749990,
                        "subject": {"origin_id": of_f06["_origin_id"], "outpoint": {"txid": _h32("og1-init-0x12"), "vout": 0}, "subject_kind": "guardian_slot"},
                    }
                },
                "journal_id": _h32("d25-f06-f02-j"),
            },
            "trusted_origin_issuer_pins": of_f06["trusted_origin_issuer_pins"],
        },
        "REFUSE", "GUARDIAN_INACTIVE",
        "D25-FIX-16 (F-06 / F-02): Persisted durable guardian_slot SEAL_SPENT closure in journal MUST block ward invocation with GUARDIAN_INACTIVE.",
    )
    # F-17: Ward binding publishing alien link.origin in name history -> ORIGIN_BINDING_INVALID!
    ch_f17 = copy.deepcopy(ch_f06)
    leo_u17 = ch_f17["names"]["id/child-leo"]["updates"]
    leo_u17.append(_name_upd("id/child-leo", leo_pin["owner_policy"], {"link": {"origin": _flip_hex64(of_f06["_origin_id"])}}, txid=_h32("d25-f17-alien"), height=749960, prev_txid=leo_u17[-1]["txid"], prev_pol=leo_pin["owner_policy"]))
    add(
        "d25-f06-f17-ward-binding-alien-origin-refuse",
        ["SL-ORIG-005"], "origin_status",
        {
            "chain": ch_f17, "origin_bundle": of_f06["origin_bundle"],
            "trusted_origin_issuer_pins": of_f06["trusted_origin_issuer_pins"],
        },
        "REFUSE", "ORIGIN_BINDING_INVALID",
        "D25-FIX-16 (F-06 / F-17): Ward binding publishing an alien link.origin MUST fail origin_status with ORIGIN_BINDING_INVALID.",
    )

    # D25-FIX-12 (B03 Tier-2 at_height 4-vector overhaul, last_block_hash, W-05a last_tx_index, W-05b release_floor dot-segment, D-02 Legacy twin!)
    k_t1, k_t2 = _kp("d25-t2-k1"), _kp("d25-t2-k2")
    pol_t1, pol_t2 = {"kind": "key", "pk": k_t1["comp"]}, {"kind": "key", "pk": k_t2["comp"]}
    t2_r11 = [1795219800 + 10 * i for i in range(11)]
    hdr_t0 = bd13._mine_regtest_hdr(0x10004, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], t2_r11[-1])
    t2_cp0 = {"block_hash": sl.sha256(sl.sha256(hdr_t0))[::-1].hex(), "epoch_start_time": 1795219800, "height": 100, "nbits_hex": "207fffff", "recent_11_times": t2_r11}
    pr_t_fu, hdr_t1 = bd11._build_synthetic_spv_proof("d25-t2-fu", pol_t1, [k_t1["sk"]], "id/d25-t2", "{}", block_height=101, op_kind="NAME_FIRSTUPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t0)), block_time=1795220000)
    t2_reg = {"txid": sl.parse_raw_tx(bytes.fromhex(pr_t_fu["tx_hex"]))["txid"], "vout": 0}
    # (1) Bad name value at at_height=102 (invalid link.grant), repaired at tip h=103 -> REFUSE TICKET_PROOF_INVALID!
    pr_t_bad2, hdr_t2b = bd11._build_synthetic_spv_proof("d25-t2-bad2", pol_t1, [k_t1["sk"]], "id/d25-t2", '{"link":{"grant":"bad"}}', block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t1)), prev_raw_override=bytes.fromhex(pr_t_fu["tx_hex"]), prev_vout=0, block_time=1795220010)
    pr_t_fix3, hdr_t3b = bd11._build_synthetic_spv_proof("d25-t2-fix3", pol_t1, [k_t1["sk"]], "id/d25-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t2b)), prev_raw_override=bytes.fromhex(pr_t_bad2["tx_hex"]), prev_vout=0, block_time=1795220020)
    pg_b03_1 = {**bd13._mk_t2_page("id/d25-t2", [pr_t_fu, pr_t_bad2, pr_t_fix3], registration=t2_reg, headers=[{"header_hex": hdr_t0.hex(), "height": 100}, {"header_hex": hdr_t1.hex(), "height": 101}, {"header_hex": hdr_t2b.hex(), "height": 102}, {"header_hex": hdr_t3b.hex(), "height": 103}], has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25-fix12-b03-t2-at-height-bad-value-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol_t1, "page": pg_b03_1, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": t2_cp0},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D25-FIX-12 (B03): Tier-2 historical query at at_height=102 MUST validate the target update active at at_height=102 (invalid name value, even though repaired at tip h=103) -> TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # (2) Future rotation K1 -> K2 at h=103 strictly AFTER at_height=102 -> ADMIT with expected_owner_policy == K1!
    pr_t_ok2, hdr_t2k = bd11._build_synthetic_spv_proof("d25-t2-ok2", pol_t1, [k_t1["sk"]], "id/d25-t2", "{}", block_height=102, op_kind="NAME_UPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t1)), prev_raw_override=bytes.fromhex(pr_t_fu["tx_hex"]), prev_vout=0, block_time=1795220010)
    pr_t_rot3, hdr_t3k = bd11._build_synthetic_spv_proof("d25-t2-rot3", pol_t1, [k_t1["sk"]], "id/d25-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t2k)), prev_raw_override=bytes.fromhex(pr_t_ok2["tx_hex"]), prev_vout=0, new_owner_pol=pol_t2, block_time=1795220020)
    pg_b03_2 = {**bd13._mk_t2_page("id/d25-t2", [pr_t_fu, pr_t_ok2, pr_t_rot3], registration=t2_reg, headers=[{"header_hex": hdr_t0.hex(), "height": 100}, {"header_hex": hdr_t1.hex(), "height": 101}, {"header_hex": hdr_t2k.hex(), "height": 102}, {"header_hex": hdr_t3k.hex(), "height": 103}], has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25-fix12-b03-t2-at-height-ignores-future-rotation-k2-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol_t1, "page": pg_b03_2, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": t2_cp0},
        "ADMIT", None,
        "D25-FIX-12 (B03): Tier-2 historical query at at_height=102 evaluates expected_owner_policy against at_height snapshot (K1), ignoring future K1->K2 rotation at h=103 -> ADMIT.",
        module="artifact-notarization",
    )
    # (3) Post-at_height 0x15 forward-only frame at h=103 strictly AFTER at_height=102 -> ignored -> ADMIT!
    op15_t2 = b"\x6a\x07SLNK\x15\x00\x00"
    pr_t_15, hdr_t3f = bd11._build_synthetic_spv_proof("d25-t2-f15", pol_t1, [k_t1["sk"]], "id/d25-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t2k)), prev_raw_override=bytes.fromhex(pr_t_ok2["tx_hex"]), prev_vout=0, opreturns=[op15_t2], block_time=1795220020)
    pg_b03_3 = {**bd13._mk_t2_page("id/d25-t2", [pr_t_fu, pr_t_ok2, pr_t_15], registration=t2_reg, headers=[{"header_hex": hdr_t0.hex(), "height": 100}, {"header_hex": hdr_t1.hex(), "height": 101}, {"header_hex": hdr_t2k.hex(), "height": 102}, {"header_hex": hdr_t3f.hex(), "height": 103}], has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25-fix12-b03-t2-at-height-ignores-post-at-height-0x15-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 102, "current_time": 1795220120, "expected_owner_policy": pol_t1, "page": pg_b03_3, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": t2_cp0},
        "ADMIT", None,
        "D25-FIX-12 (B03): Tier-2 historical query at at_height=102 ignores unknown critical-forward-only 0x15 frame at h=103 > at_height -> ADMIT.",
        module="artifact-notarization",
    )
    # (4) Post-at_height custody break (non-SIGHASH_ALL sighash=0x02 at h=103) triggers stopped_at_h_seg=True on at_height=102!
    pr_t_brk3, hdr_t3s = bd11._build_synthetic_spv_proof("d25-t2-brk3", pol_t1, [k_t1["sk"]], "id/d25-t2", "{}", block_height=103, op_kind="NAME_UPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t2k)), prev_raw_override=bytes.fromhex(pr_t_ok2["tx_hex"]), prev_vout=0, new_owner_pol=pol_t2, sighash_byte=0x02, block_time=1795220020)
    pg_b03_4 = {**bd13._mk_t2_page("id/d25-t2", [pr_t_fu, pr_t_ok2, pr_t_brk3], registration=t2_reg, headers=[{"header_hex": hdr_t0.hex(), "height": 100}, {"header_hex": hdr_t1.hex(), "height": 101}, {"header_hex": hdr_t2k.hex(), "height": 102}, {"header_hex": hdr_t3s.hex(), "height": 103}], has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25-fix12-b03-t2-at-height-stop-at-hseg-admit",
        ["SL-ARTF-005"], "tier2_name_history",
        {"at_height": 102, "current_time": 1795220120, "expect_stopped_at_h_seg": 103, "expected_owner_policy": pol_t1, "page": pg_b03_4, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": t2_cp0},
        "ADMIT", None,
        "D25-FIX-12 (B03 / F-07): Tier-2 historical query at at_height=102 stops cleanly at post-at_height custody break h_seg=103 (expect_stopped_at_h_seg=True) -> ADMIT.",
        module="artifact-notarization",
    )
    # (5) B03 same-height continuation page with mismatched last_block_hash -> TICKET_PROOF_INVALID!
    # (6) W-05a same-height continuation page with tx_index == last_tx_index -> TICKET_PROOF_INVALID!
    cur_t2_sameh = {
        "custody_broken": False, "entries_seen": 1, "h_seg": 101, "height": 101,
        "last_block_hash": pr_t_fu["block_hash"], "last_tx_index": 1, "name": "id/d25-t2",
        "owner_policy": pol_t1, "registration": t2_reg, "registration_height": 101,
        "tip_value_validated": True, "txid": t2_reg["txid"], "vout": 0, "writer_verified": True,
    }
    pr_t_sh2, hdr_t1_alt = bd11._build_synthetic_spv_proof("d25-t2-sh2", pol_t1, [k_t1["sk"]], "id/d25-t2", "{}", block_height=101, op_kind="NAME_UPDATE", prev_block_hash_le=sl.sha256(sl.sha256(hdr_t0)), prev_raw_override=bytes.fromhex(pr_t_fu["tx_hex"]), prev_vout=0, block_time=1795220005)
    pg_sh_badbh = {**bd13._mk_t2_page("id/d25-t2", [pr_t_sh2], registration=t2_reg, headers=[{"header_hex": hdr_t0.hex(), "height": 100}, {"header_hex": hdr_t1_alt.hex(), "height": 101}], cursor_height=101, cursor_txid=t2_reg["txid"], cursor_vout=0, cursor_owner_policy=pol_t1, has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25-fix12-b03-t2-same-height-last-block-hash-mismatch-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"current_time": 1795220120, "expected_cursor": copy.deepcopy(cur_t2_sameh), "expected_owner_policy": pol_t1, "page": pg_sh_badbh, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": t2_cp0},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D25-FIX-12 (B03 / F-10): Same-height continuation page whose block_hash != expected_cursor.last_block_hash MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # W-05a: Same block_hash AND tx_index == last_tx_index (1 <= 1) -> TICKET_PROOF_INVALID!
    cur_t2_txi = {**copy.deepcopy(cur_t2_sameh), "last_block_hash": pr_t_sh2["block_hash"], "last_tx_index": int(pr_t_sh2["tx_index"])}
    add(
        "d25-w05a-t2-same-height-tx-index-not-ascending-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"current_time": 1795220120, "expected_cursor": cur_t2_txi, "expected_owner_policy": pol_t1, "page": copy.deepcopy(pg_sh_badbh), "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": t2_cp0},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D25-FIX-16 (W-05a): Same-height continuation page with tx_index == expected_cursor.last_tx_index MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # D-02 Legacy twin: LegacyFirstUpdateProof with forged block_header_hex carrying IDENTICAL Merkle root -> TICKET_PROOF_INVALID!
    rand_leg = b"\x33" * 20
    name_leg = b"id/d25-leg"
    p2pkh_leg = b"\x76\xa9\x14" + (b"\x44" * 20) + b"\x88\xac"
    nn_spk_leg = sl.encode_name_output("NAME_NEW", p2pkh_leg, hash20=sl.hash160(rand_leg + name_leg))
    nn_tx_leg = bd11._encode_raw_tx(0x7100, [{"prev_txid": _h32("d25-leg-fund"), "prev_vout": 0, "script_sig": b"\x01\x01"}], [(100000, nn_spk_leg)])
    nn_txid_le = sl.sha256(sl.sha256(nn_tx_leg))
    fu_spk_leg = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(pol_t1)), name=name_leg, rand=rand_leg, value=b"{}")
    fu_tx_leg = bd11._encode_raw_tx(0x7100, [{"prev_txid": nn_txid_le[::-1].hex(), "prev_vout": 0, "script_sig": b"\x01\x02"}], [(10000, fu_spk_leg)])
    fu_txid_le = sl.sha256(sl.sha256(fu_tx_leg))
    cb_tx_leg = bd11._encode_raw_tx(1, [{"prev_txid": "00" * 32, "prev_vout": 0xFFFFFFFF, "script_sig": b"\x01\x65\x00\x00"}], [(5000000000, bytes.fromhex(_spk_hex(pol_t1)))])
    cb_txid_le = sl.sha256(sl.sha256(cb_tx_leg))
    mr_leg = sl.sha256(sl.sha256(cb_txid_le + fu_txid_le))
    hdr_leg_ok = bd13._mine_regtest_hdr(1, sl.sha256(sl.sha256(hdr_t0)), mr_leg, 1795220000)
    hdr_leg_forged = bd13._mine_regtest_hdr(1, sl.sha256(sl.sha256(hdr_t0)), mr_leg, 1795220002)
    pr_leg_bad = {
        "block_hash": sl.sha256(sl.sha256(hdr_leg_ok))[::-1].hex(),
        "block_header_hex": hdr_leg_forged.hex(),
        "block_height": 101,
        "coinbase_merkle_branch": [fu_txid_le[::-1].hex()],
        "coinbase_tx_hex": cb_tx_leg.hex(),
        "prevout_tx_hex": nn_tx_leg.hex(),
        "proof_kind": "legacy_firstupdate",
        "tx_hex": fu_tx_leg.hex(),
        "tx_index": 1,
        "txid_branch": [cb_txid_le[::-1].hex()],
    }
    pg_leg_d02 = {**bd13._mk_t2_page("id/d25-leg", [pr_leg_bad], registration={"txid": fu_txid_le[::-1].hex(), "vout": 0}, headers=[{"header_hex": hdr_t0.hex(), "height": 100}, {"header_hex": hdr_leg_ok.hex(), "height": 101}], has_more=False), "genesis": GENESIS_REGTEST}
    add(
        "d25-d02-t2-legacy-forged-block-header-same-merkle-root-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"current_time": 1795220120, "expected_owner_policy": pol_t1, "page": pg_leg_d02, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": t2_cp0},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D25-FIX-16 (D-02): LegacyFirstUpdateProof with forged block_header_hex committing to identical Merkle root MUST fail header binding -> TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # W-05b: Gatekeeper release_floor key containing '..' -> ARTIFACT_POLICY_DENIED!
    art_w5b = {"digest": _h32("d25-w5b-art"), "scheme": "sha256"}
    tid_w5b = sl.artifact_target_id(art_w5b)
    _w5b_r_tmp = bd22._mk_4cp_log("d25-w5b-rel", "release", None)
    rel_w5b = sl.sign_envelope(
        {
            "artifact_identity": art_w5b, "genesis": GENESIS_MAIN, "issuer": _w5b_r_tmp["iss_role_pin"],
            "lifecycle": "log_tracked", "log_id": _w5b_r_tmp["log_id"], "network": "main",
            "product_id": "org.example/app", "release_seq": 1, "released_at": 1795219400,
            "target_sha256": tid_w5b, "type": "seallink-release/1", "version_str": "1.0.0",
        },
        [_w5b_r_tmp["iss_role"]["sk"]],
    )
    log_w5b_r = bd22._mk_4cp_log("d25-w5b-rel", "release", rel_w5b)
    rel_w5b_id = sl.object_id(rel_w5b["payload"])
    _w5b_n_tmp = bd22._mk_4cp_log("d25-w5b-not", "notary", None)
    na_w5b = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization", "attested_at": 1795219400,
            "details": {"artifact_identity": art_w5b, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": _w5b_n_tmp["log_id"], "network": "main",
            "notary": _w5b_n_tmp["iss_role_pin"], "target_sha256": tid_w5b, "tip_hash": _h32("d25-w5b-tip"),
            "tip_height": 749900, "type": "seallink-notary/1",
        },
        [_w5b_n_tmp["iss_role"]["sk"]],
    )
    log_w5b_n = bd22._mk_4cp_log("d25-w5b-not", "notary", na_w5b, base_chain=log_w5b_r["chain"])
    na_w5b_id = sl.object_id(na_w5b["payload"])
    gk_pol_w5b = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
        "release_floor": {"org.example/../evil": 1}, "require_release": True,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": log_w5b_n["log_id"], "notary_pin": {"name": log_w5b_n["iss_name"], "registration": log_w5b_n["iss_reg"]}}],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["org.example/"], "issuer_pin": {"name": log_w5b_r["iss_name"], "registration": log_w5b_r["iss_reg"]}, "log_id": log_w5b_r["log_id"]}],
    }
    gk_tkt_w5b = {
        "absent_notary_proofs": [], "artifact_identity": art_w5b, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{na_w5b_id}|*"),
            "batch_proof": log_w5b_n["batch_proof"], "checkpoint": log_w5b_n["cps"][0], "checkpoint_txid": log_w5b_n["cp_txs"][0],
            "checkpoints_proof": log_w5b_n["inc_1_in_4"], "head_checkpoint": log_w5b_n["cps"][3], "head_checkpoint_txid": log_w5b_n["cp_txs"][3],
            "notary_act": na_w5b, "target_smt_proof": sl.smt_prove({}, f"target:{tid_w5b}|*"),
        }],
        "release": rel_w5b, "release_batch_proof": log_w5b_r["batch_proof"],
        "release_checkpoint": log_w5b_r["cps"][0], "release_checkpoint_txid": log_w5b_r["cp_txs"][0],
        "release_checkpoints_proof": log_w5b_r["inc_1_in_4"], "release_head_checkpoint": log_w5b_r["cps"][3],
        "release_head_checkpoint_txid": log_w5b_r["cp_txs"][3], "release_smt_proof": sl.smt_prove({}, f"rel:{rel_w5b_id}|*"),
        "target_sha256": tid_w5b, "type": "seallink-ticket/1",
    }
    add(
        "d25-w05b-gatekeeper-dot-segment-release-floor-key-refuse",
        ["SL-ARTF-004"], "artifact_ticket",
        {"chain": copy.deepcopy(log_w5b_n["chain"]), "policy": gk_pol_w5b, "ticket": gk_tkt_w5b},
        "REFUSE", "WIRE_MEMBER",
        "D25-FIX-16 (W-05b) & D26-FIX-16 (H-XM-15): Gatekeeper policy release_floor key containing '..' path segment is rejected at schema validation -> WIRE_MEMBER.",
        module="artifact-notarization",
    )


def _add_section4_wire_fido2_and_h18_precedence(add: Callable[..., None]) -> None:
    # =========================================================================
    # SECTION 4: Wave 5 — FIDO2 {expected_rp_id} Default (B05), Namespace-Only
    # service_id (H04), Localhost (L12/H-09), ssh:// (H03), ClauseObject (M04c),
    # Dormant H_policy (M04d/M08), & Unified SPEC-03 Precedence (H18 P1-P7)
    # =========================================================================
    fx_f2 = rm._base_invocation_fixture()
    now_f2 = fx_f2["chain"]["now"]
    f2_seed = sl.sha256(b"d25-fido2-eddsa-seed")
    f2_pk = sl.ed25519_pubkey(f2_seed)
    f2_stx = _h32("d25-f2-stx")
    f2_spol = {"kind": "key", "pk": _kp("d25-f2-seal")["comp"]}
    fx_f2["chain"]["txs"][f2_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(f2_spol), "value_sat": 10000}}}

    def _f2_setup(tag: str, rp_id: str, origin: str, *, uv: bool = True) -> dict[str, Any]:
        ch = copy.deepcopy(fx_f2["chain"])
        dh, dp = rm.make_salted_device_set("id/alice", [{"alg": "fido2-eddsa", "ceiling": 2, "key": f2_pk, "label": f"dev-{tag}", "owner": "id/alice", "presence": "uv" if uv else "up", "rp_id": rp_id, "seal": {"script_policy": f2_spol, "txid": f2_stx, "vout": 0}}])
        ah, ap = rm.make_salted_auth_set("id/alice", [{"alg": "fido2-eddsa", "key": f2_pk, "label": f"auth-{tag}", "owner": "id/alice", "presence": "uv" if uv else "up", "rp_id": rp_id, "seal": {"script_policy": f2_spol, "txid": f2_stx, "vout": 0}}])
        man = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ah)}, "devices": {"seq": 1, "sha256": sl.content_addr(dh)}}, "type": "seallink-manifest/1"}
        ch["names"]["id/alice"] = sv.make_name_history("id/alice", fx_f2["_alice_reg"], fx_f2["_alice_owner_pol"], {"link": {"grant": fx_f2["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man), "s": 1}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
        return {"chain": ch, "dp": dp[0], "ap": ap[0], "man": man, "mans": {sl.content_addr(man): man}, "pin": {"name": "id/alice", "owner_policy": fx_f2["_alice_owner_pol"], "registration": fx_f2["_alice_reg"]}, "origin": origin, "rp_id": rp_id}

    def _sign_f2(payload: dict[str, Any], rp_id: str, origin: str, *, uv: bool = True) -> dict[str, Any]:
        return sl.sign_envelope(payload, [f2_seed], alg="fido2-eddsa", rp_id=rp_id, origin=origin, fido2_flags=0x05 if uv else 0x01)

    # B05: Non-auth FIDO2 sibling-subdomain on owner_command & cross-port on statement refused via mandatory default expected_hosts = {expected_rp_id}!
    s_b05_oc = _f2_setup("b05-oc", "seallink.example", "https://evil.seallink.example")
    oc_b05 = _sign_f2({"arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now_f2 + 300, "genesis": GENESIS_MAIN, "iat": now_f2 - 10, "level": 2, "network": "main", "nonce": _h32("d25-b05-oc-n"), "owner": "id/alice", "target_executor": "id/host-a", "type": "seallink-owner-command/1"}, "seallink.example", "https://evil.seallink.example")
    add(
        "d25-fix13-b05-owner-cmd-fido2-sibling-subdomain-refuse",
        ["SL-WIRE-012", "SL-IDEN-005"], "owner_command",
        {
            "chain": s_b05_oc["chain"], "command": oc_b05, "device_proof": s_b05_oc["dp"],
            "expected_rp_id": "seallink.example", "expected_target_executor": "id/host-a",
            "is_foreign_service": False, "journal": {"journal_id": _h32("d25-b05-oc-j")},
            "manifests": s_b05_oc["mans"], "owner_manifest": s_b05_oc["man"], "trust_root_pin": s_b05_oc["pin"],
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-13 (B05 / SPEC-01:93): owner_command FIDO2 assertion from sibling subdomain https://evil.seallink.example MUST refuse WIRE_SIGNATURE under default expected_hosts={expected_rp_id}.",
        module="webauthn-fido2",
    )
    st_b05 = _sign_f2({"body_sha256": _h32("d25-b05-st-b"), "genesis": GENESIS_MAIN, "issuer": s_b05_oc["pin"], "network": "main", "not_after": now_f2 + 3600, "not_before": now_f2 - 10, "seq": 1, "statement_kind": "config-section", "subject": {"host_id": "id/host-a", "section": "policy"}, "type": "seallink-statement/1"}, "seallink.example", "https://seallink.example:8443")
    add(
        "d25-fix13-b05-statement-fido2-cross-port-refuse",
        ["SL-WIRE-012", "SL-IDEN-005"], "statement",
        {
            "chain": copy.deepcopy(s_b05_oc["chain"]), "device_proof": s_b05_oc["dp"],
            "expected_rp_id": "seallink.example", "journal": {"journal_id": _h32("d25-b05-st-j")},
            "local_host_id": "id/host-a",
            "manifests": s_b05_oc["mans"], "statement": st_b05, "trust_root_pin": s_b05_oc["pin"],
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-13 (B05 / SPEC-01:93): statement FIDO2 assertion from non-default port https://seallink.example:8443 MUST refuse WIRE_SIGNATURE under default expected_hosts={expected_rp_id}.",
        module="webauthn-fido2",
    )

    # H04: Bare-host service_id="login.example.com" & non-namespace "app.example.com/login" refuse AUTH_CHALLENGE_INVALID!
    def _mk_f2_ac(tag: str, svc_id: str, rp_id: str, origin: str, *, allow_lo: bool | None = None, exp_rp: str | None = None) -> dict[str, Any]:
        st = _f2_setup(tag, rp_id, origin, uv=False)
        n_hex = _h32(f"d25-ac-n-{tag}")
        ac_p = {
            "auth_alg": "fido2-eddsa", "auth_pubkey": f2_pk, "expires_at": now_f2 + 60, "genesis": GENESIS_MAIN,
            "issued_at": now_f2 - 5, "name": "id/alice", "network": "main", "nonce": n_hex,
            "rp_id": rp_id, "service_id": svc_id, "type": "seallink-auth-challenge/1",
        }
        ac_env = _sign_f2(ac_p, rp_id, origin, uv=False)
        inp: dict[str, Any] = {
            "auth_proof": st["ap"], "chain": st["chain"], "challenge": ac_env,
            "journal": {
                "auth_nonces": {n_hex: {"expires_at": now_f2 + 60, "issued_at": now_f2 - 5, "purpose": "auth-challenge", "service_id": svc_id, "used": False}},
                "journal_id": _h32(f"d25-ac-j-{tag}"),
            },
            "manifests": st["mans"], "service_id": svc_id,
        }
        if exp_rp is not None:
            inp["expected_rp_id"] = exp_rp
        if allow_lo is not None:
            inp["allow_localhost_fido2"] = allow_lo
        return inp

    add(
        "d25-fix13-h04-auth-challenge-bare-host-service-id-refuse",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_challenge",
        _mk_f2_ac("h04-bare", "login.example.com", "example.org", "https://example.org", exp_rp="example.org"),
        "REFUSE", "AUTH_CHALLENGE_INVALID",
        "D25-FIX-13 (H04 / SPEC-03:178): Bare-host service_id='login.example.com' (not a Namecoin namespace id/|d/|p/) MUST NOT fall back to expected_rp_id -> AUTH_CHALLENGE_INVALID.",
        module="webauthn-fido2",
    )
    add(
        "d25-fix13-h04-auth-challenge-non-namespace-slash-refuse",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_challenge",
        _mk_f2_ac("h04-slash", "app.example.com/login", "example.org", "https://example.org", exp_rp="example.org"),
        "REFUSE", "AUTH_CHALLENGE_INVALID",
        "D25-FIX-13 (H04 / SPEC-03:178): Non-namespace service_id='app.example.com/login' MUST refuse AUTH_CHALLENGE_INVALID.",
        module="webauthn-fido2",
    )
    # L12 / H-09: Positive rp_id="localhost" (https://localhost & http://localhost:8080 with allow_localhost_fido2=True vs False)!
    add(
        "d25-fix13-l12-auth-challenge-localhost-https-admit",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_challenge",
        _mk_f2_ac("l12-https", "https://localhost", "localhost", "https://localhost", allow_lo=True, exp_rp="localhost"),
        "ADMIT", None,
        "D25-FIX-13 (L12 / H-09): FIDO2 auth_challenge on https://localhost with rp_id='localhost' and the development flag admits cleanly.",
        module="webauthn-fido2",
    )
    add(
        "d25-fix13-l12-auth-challenge-localhost-http-dev-flag-admit",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_challenge",
        _mk_f2_ac("l12-http-on", "http://localhost:8080", "localhost", "http://localhost:8080", allow_lo=True, exp_rp="localhost"),
        "ADMIT", None,
        "D25-FIX-13 (L12 / H-09): FIDO2 auth_challenge on http://localhost:8080 with allow_localhost_fido2=True admits cleanly.",
        module="webauthn-fido2",
    )
    add(
        "d25-fix13-l12-auth-challenge-localhost-http-dev-flag-off-wire-refuse",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_challenge",
        _mk_f2_ac("l12-http-off", "http://localhost:8080", "localhost", "http://localhost:8080", allow_lo=False, exp_rp="localhost"),
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-13 (L12 / H-09): FIDO2 auth_challenge signed with http://localhost:8080 origin when allow_localhost_fido2=False refuses WIRE_SIGNATURE at Step 9b.",
        module="webauthn-fido2",
    )
    add(
        "d25-fix13-l12-auth-challenge-localhost-http-svc-dev-flag-off-refuse",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_challenge",
        _mk_f2_ac("l12-http-svcoff", "http://localhost:8080", "localhost", "https://localhost", allow_lo=False, exp_rp="localhost"),
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-13 (L12 / H-09): FIDO2 auth_challenge with service_id='http://localhost:8080' (and https://localhost signature origin) when allow_localhost_fido2=False refuses WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )

    # H03: Valid public ssh:// transport-binding statement admits cleanly at raw_wire!
    ed_tb_seed = sl.sha256(b"d25-h03-ssh-tb")
    tb_ok = sl.sign_envelope(
        {
            "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/alice", "owner_policy": fx_f2["_alice_owner_pol"], "registration": fx_f2["_alice_reg"]},
            "network": "main", "not_after": now_f2 + 3600, "not_before": now_f2 - 10, "seq": 1,
            "statement_kind": "transport-binding",
            "subject": {"endpoint": "ssh://git.example.org/repo", "key_alg": "ed25519", "key_hex": sl.ed25519_pubkey(ed_tb_seed), "transport": "ssh"},
            "type": "seallink-statement/1",
        },
        [fx_f2["_keys"]["alice_gr"]["sk"]],
    )
    add(
        "d25-fix13-h03-transport-binding-ssh-public-admit",
        ["SL-WIRE-018"], "raw_wire",
        {"object": tb_ok},
        "ADMIT", None,
        "D25-FIX-13 (H03 / H-08): Valid ssh://git.example.org/repo transport-binding statement without userinfo passes Step 9b.2 -> ADMIT.",
    )

    # M04c: Unsorted ClauseObject carrying LF in text refuses WIRE_NOT_CANONICAL strictly BEFORE WIRE_STRING!
    add(
        "d25-fix13-m04c-clause-unsorted-with-lf-wire-not-canonical-refuse",
        ["SL-WIRE-006", "SL-WIRE-009"], "raw_wire",
        {"allow_untyped": True, "raw_bytes_utf8": '{"text":"line1\\nline2","machine_terms":{}}'},
        "REFUSE", "WIRE_NOT_CANONICAL",
        "D25-FIX-13 (M04c): Unsorted ClauseObject carrying LF in text MUST fail Step 5 canonical key order (WIRE_NOT_CANONICAL) before bare LF check (WIRE_STRING).",
    )

    # M04d / M08: 2-of-2 owner keys colliding with dormant {"p": H(m'=1)} sub-threshold hash AND compressed-vs-xonly sort inversion!
    # Find two keys whose compressed pubkey sort order differs from x-only pubkey sort order (02/03 prefix inversion)!
    inv_k1 = inv_k2 = None
    for i_k in range(1, 50):
        ka = _kp(f"d25-m08-a-{i_k}")
        kb = _kp(f"d25-m08-b-{i_k}")
        if (ka["comp"] < kb["comp"]) != (ka["xonly"] < kb["xonly"]):
            inv_k1, inv_k2 = ka, kb
            break
    assert inv_k1 is not None and inv_k2 is not None
    pol_m08 = {"kind": "multisig", "m": 2, "pks": sorted([inv_k1["comp"], inv_k2["comp"]])}
    reg_m08 = {"txid": _h32("d25-m08-reg"), "vout": 0}
    h_sub1 = sl.sha256(sl.jcs_encode({"m": 1, "pks": sorted([inv_k1["xonly"], inv_k2["xonly"]])})).hex()
    ch_m08 = copy.deepcopy(fx_f2["chain"])
    ch_m08["names"]["id/d25-m08"] = sv.make_name_history("id/d25-m08", reg_m08, pol_m08, {"link": {"grant": {"p": h_sub1}}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    add(
        "d25-fix13-m04d-m08-dormant-hash-subthreshold-xonly-sort-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_m08, "expected_owner_policy": pol_m08, "expected_registration": reg_m08, "name": "id/d25-m08"},
        "REFUSE", "NAME_VALUE_INVALID",
        "D25-FIX-13 (M04d / M08): Dormant link.grant={'p': H(m'=1, sorted x-only owner keys)} with compressed-vs-xonly sort inversion MUST refuse NAME_VALUE_INVALID.",
    )

    # D25-FIX-14 (H18): Paired two-fault SPEC-03 precedence vectors (P1, P2, P3, P4, P5, P7)!
    of_h18 = rm._base_origin_fixture()
    now_h18 = of_h18["chain"]["now"]
    leo_k_auth = _kp("d25-h18-leo-auth")
    leo_k_dev = _kp("d25-h18-leo-dev")
    leo_seal_k = _kp("d25-h18-leo-seal")
    leo_stx = _h32("d25-h18-leo-stx")
    leo_spol = {"kind": "key", "pk": leo_seal_k["comp"]}
    leo_sp_tx = _h32("d25-h18-leo-sp")
    leo_ah, leo_ap = rm.make_salted_auth_set("id/child-leo", [{"alg": "bip340", "key": leo_k_auth["xonly"], "label": "a1", "owner": "id/child-leo", "seal": {"script_policy": leo_spol, "txid": leo_stx, "vout": 0}}])
    leo_dh, leo_dp = rm.make_salted_device_set("id/child-leo", [{"alg": "bip340", "ceiling": 1, "key": leo_k_dev["xonly"], "label": "d1", "owner": "id/child-leo", "presence": "declared", "seal": {"script_policy": leo_spol, "txid": leo_stx, "vout": 0}}])
    leo_man = {"network": "main", "owner": "id/child-leo", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(leo_ah)}, "devices": {"seq": 1, "sha256": sl.content_addr(leo_dh)}}, "type": "seallink-manifest/1"}
    ch_h18 = copy.deepcopy(of_h18["chain"])
    ch_h18["txs"][leo_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(leo_spol), "value_sat": 10000}}}
    leo_u18 = ch_h18["names"]["id/child-leo"]["updates"]
    leo_u18.append(_name_upd("id/child-leo", of_h18["origin_bundle"]["name_binding"]["owner_policy"], {"link": {"origin": of_h18["_origin_id"]}, "m": {"h": sl.content_addr(leo_man), "s": 1}}, txid=_h32("d25-h18-leoman"), height=749500, prev_txid=leo_u18[-1]["txid"], prev_pol=of_h18["origin_bundle"]["name_binding"]["owner_policy"]))
    leo_mans = {sl.content_addr(leo_man): leo_man}

    # P1: auth_challenge ward + omitted auth_proof -> AUTH_KEY_UNPINNED (Step 9 before Step 10 ward gate!)
    n_p1 = _h32("d25-h18-p1-n")
    ac_p1 = sl.sign_envelope({"auth_alg": "bip340", "auth_pubkey": leo_k_auth["xonly"], "expires_at": now_h18 + 60, "genesis": GENESIS_MAIN, "issued_at": now_h18 - 5, "name": "id/child-leo", "network": "main", "nonce": n_p1, "service_id": "https://app.example.org", "type": "seallink-auth-challenge/1"}, [leo_k_auth["sk"]])
    add(
        "d25-fix14-h18-p1-ac-ward-no-auth-proof-refuse",
        ["SL-IDEN-005", "SL-ORIG-005"], "auth_challenge",
        {
            "chain": copy.deepcopy(ch_h18), "challenge": ac_p1,
            "journal": {"auth_nonces": {n_p1: {"expires_at": now_h18 + 60, "issued_at": now_h18 - 5, "purpose": "auth-challenge", "service_id": "https://app.example.org", "used": False}}, "journal_id": _h32("d25-h18-p1-j")},
            "manifests": leo_mans, "origin_bundle": of_h18["origin_bundle"], "service_id": "https://app.example.org",
            "trusted_origin_issuer_pins": of_h18["trusted_origin_issuer_pins"],
        },
        "REFUSE", "AUTH_KEY_UNPINNED",
        "D25-FIX-14 (H18 P1 / SPEC-03 §5): Ward auth_challenge with omitted auth_proof evaluates Step 9 (AUTH_KEY_UNPINNED) strictly before Step 10 (WARD_AUTONOMOUS_FORBIDDEN).",
    )
    # P2: auth_upgrade ward + mismatched auth_proof key -> AUTH_KEY_UNPINNED (unified with P1!)
    n_p2 = _h32("d25-h18-p2-n")
    k_p2_prov = _kp("d25-h18-p2-prov")
    au_p2 = sl.sign_envelope({"account_id": "acct-p2", "auth_alg": "bip340", "auth_pubkey": k_p2_prov["xonly"], "expires_at": now_h18 + 60, "firstupdate_txid": of_h18["origin_bundle"]["name_binding"]["registration"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now_h18 - 5, "name": "id/child-leo", "network": "main", "nonce": n_p2, "service_id": "https://app.example.org", "type": "seallink-auth-upgrade/1"}, [k_p2_prov["sk"]])
    add(
        "d25-fix14-h18-p2-au-ward-unpinned-key-refuse",
        ["SL-IDEN-005", "SL-ORIG-005"], "auth_upgrade",
        {
            "auth_proof": leo_ap[0], "chain": copy.deepcopy(ch_h18), "expected_account_id": "acct-p2",
            "expected_provisional_auth_pubkey": k_p2_prov["xonly"], "expected_service_id": "https://app.example.org",
            "journal": {"auth_nonces": {n_p2: {"expires_at": now_h18 + 60, "issued_at": now_h18 - 5, "purpose": "auth-upgrade", "service_id": "https://app.example.org", "used": False}}, "journal_id": _h32("d25-h18-p2-j")},
            "manifests": leo_mans, "origin_bundle": of_h18["origin_bundle"], "trusted_origin_issuer_pins": of_h18["trusted_origin_issuer_pins"], "upgrade": au_p2,
        },
        "REFUSE", "AUTH_KEY_UNPINNED",
        "D25-FIX-14 (H18 P2 / SPEC-03 §5): Ward auth_upgrade with unpinned auth_proof key evaluates Step 9 (AUTH_KEY_UNPINNED) strictly before Step 10 (WARD_AUTONOMOUS_FORBIDDEN).",
    )
    # P4: owner_command level > ceiling + spent device seal -> DEVICE_UNAUTHORIZED (Step 11 strictly before Step 13 seal!)
    ch_p4 = copy.deepcopy(ch_h18)
    ch_p4["txs"][leo_stx]["outputs"]["0"]["spent_by_txid"] = leo_sp_tx
    ch_p4["txs"][leo_sp_tx] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(leo_stx, 0, leo_spol)], "outputs": {}}
    oc_p4 = sl.sign_envelope({"arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now_h18 + 300, "genesis": GENESIS_MAIN, "iat": now_h18 - 10, "level": 2, "network": "main", "nonce": _h32("d25-h18-p4-n"), "owner": "id/child-leo", "target_executor": "id/host-a", "type": "seallink-owner-command/1"}, [leo_k_dev["sk"]])
    add(
        "d25-fix14-h18-p4-oc-ceiling-exceeded-spent-seal-refuse",
        ["SL-IDEN-005"], "owner_command",
        {
            "chain": ch_p4, "command": oc_p4, "device_proof": leo_dp[0], "expected_target_executor": "id/host-a",
            "is_foreign_service": False, "journal": {"journal_id": _h32("d25-h18-p4-j")},
            "manifests": leo_mans, "owner_manifest": leo_man,
            "trust_root_pin": {"name": "id/child-leo", "owner_policy": of_h18["origin_bundle"]["name_binding"]["owner_policy"], "registration": of_h18["origin_bundle"]["name_binding"]["registration"]},
        },
        "REFUSE", "DEVICE_UNAUTHORIZED",
        "D25-FIX-14 (H18 P4 / SPEC-03 §6): owner_command level=2 > device ceiling=1 with spent device seal MUST evaluate Step 11 (DEVICE_UNAUTHORIZED) strictly before Step 13 (SEAL_SPENT).",
    )
    # P5: auth_upgrade UV unmet + spent auth seal -> WIRE_SIGNATURE (Step 9 presence strictly before Step 11 seal!)
    st_p5 = _f2_setup("h18-p5", "app.example.org", "https://app.example.org", uv=True)
    p5_sp = _h32("d25-h18-p5-sp")
    st_p5["chain"]["txs"][f2_stx]["outputs"]["0"]["spent_by_txid"] = p5_sp
    st_p5["chain"]["txs"][p5_sp] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(f2_stx, 0, f2_spol)], "outputs": {}}
    n_p5 = _h32("d25-h18-p5-n")
    au_p5 = _sign_f2({"account_id": "acct-p5", "auth_alg": "fido2-eddsa", "auth_pubkey": f2_pk, "expires_at": now_f2 + 60, "firstupdate_txid": fx_f2["_alice_reg"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now_f2 - 5, "name": "id/alice", "network": "main", "nonce": n_p5, "rp_id": "app.example.org", "service_id": "https://app.example.org", "type": "seallink-auth-upgrade/1"}, "app.example.org", "https://app.example.org", uv=False)
    add(
        "d25-fix14-h18-p5-au-uv-unmet-spent-seal-refuse",
        ["SL-IDEN-005", "SL-WIRE-012"], "auth_upgrade",
        {
            "auth_proof": st_p5["ap"], "chain": st_p5["chain"], "expected_account_id": "acct-p5",
            "expected_provisional_auth_alg": "fido2-eddsa", "expected_provisional_auth_pubkey": f2_pk,
            "expected_provisional_rp_id": "app.example.org", "expected_rp_id": "app.example.org",
            "expected_service_id": "https://app.example.org",
            "journal": {"auth_nonces": {n_p5: {"expires_at": now_f2 + 60, "issued_at": now_f2 - 5, "purpose": "auth-upgrade", "service_id": "https://app.example.org", "used": False}}, "journal_id": _h32("d25-h18-p5-j")},
            "manifests": st_p5["mans"], "upgrade": au_p5,
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D25-FIX-14 (H18 P5 / SPEC-03 §5): auth_upgrade UV unmet with spent auth seal MUST evaluate Step 9 presence (WIRE_SIGNATURE) strictly before Step 11 (SEAL_SPENT).",
        module="webauthn-fido2",
    )
    # P7: auth_upgrade provisional key mismatch + expired -> AUTH_KEY_UNPINNED (Step 6 strictly before Step 7 expiry!)
    n_p7 = _h32("d25-h18-p7-n")
    au_p7 = sl.sign_envelope({"account_id": "acct-p7", "auth_alg": "bip340", "auth_pubkey": leo_k_auth["xonly"], "expires_at": now_h18 - 1, "firstupdate_txid": of_h18["origin_bundle"]["name_binding"]["registration"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now_h18 - 60, "name": "id/child-leo", "network": "main", "nonce": n_p7, "service_id": "https://app.example.org", "type": "seallink-auth-upgrade/1"}, [leo_k_auth["sk"]])
    add(
        "d25-fix14-h18-p7-au-provisional-mismatch-expired-refuse",
        ["SL-IDEN-005"], "auth_upgrade",
        {
            "auth_proof": leo_ap[0], "chain": copy.deepcopy(ch_h18), "expected_account_id": "acct-p7",
            "expected_provisional_auth_pubkey": _kp("d25-h18-p7-other")["xonly"], "expected_service_id": "https://app.example.org",
            "journal": {"auth_nonces": {n_p7: {"expires_at": now_h18 - 1, "issued_at": now_h18 - 60, "purpose": "auth-upgrade", "service_id": "https://app.example.org", "used": False}}, "journal_id": _h32("d25-h18-p7-j")},
            "manifests": leo_mans, "upgrade": au_p7,
        },
        "REFUSE", "AUTH_KEY_UNPINNED",
        "D25-FIX-14 (H18 P7 / SPEC-03 §5): Expired auth_upgrade with mismatched provisional pubkey MUST evaluate Step 6 (AUTH_KEY_UNPINNED) strictly before Step 7 (AUTH_CHALLENGE_EXPIRED).",
    )


def add_draft25_conformance_cases(add: Callable[..., None]) -> None:
    _add_section1_logs_and_fork1(add)
    _add_section2_grants_quotas_contracts_and_modules(add)
    _add_section3_origin_names_and_tier2(add)
    _add_section4_wire_fido2_and_h18_precedence(add)
