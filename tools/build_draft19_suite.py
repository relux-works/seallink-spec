#!/usr/bin/env python3
"""SealLink v1.0.0-draft.19 conformance vectors: D19-DEC-1..10, D19-FIX-01..21, & D19-DEC-10B boundaries."""
from __future__ import annotations

import copy
import json
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft18_suite as bd18
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = bd18.GENESIS_REGTEST


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d19-{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d19:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _iss_digest(g_env: dict[str, Any]) -> str:
    gp = g_env["payload"]
    obj: dict[str, Any] = {
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(g_env),
        "grant_id": sl.object_id(gp),
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        obj["contract_id"] = gp["contract_id"]
    return sl.signing_digest(obj).hex()


def add_draft19_conformance_cases(add: Callable[..., None]) -> None:
    """Append all v1.0.0-draft.19 architectural, bugfix, and D19-DEC-10B boundary vectors."""
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # =========================================================================
    # SECTION 1: D19-DEC-1 & D19-FIX-01/02/03 (0x14 Logs, 4096 Cap, TrustedEpochAnchor, Mode 3/4, 0x0b log_seal)
    # =========================================================================
    eco1 = bd11._build_log_ecosystem("d19-s1", role="notary", with_4_checkpoints=True)
    # 1.1 Hard seq <= 4096 cap (4096 ADMIT via stateful journal vs 4097 REFUSE CHAIN_FRAME_INVALID!)
    cp4095_tx = _h32("d19-cp4095-tx")
    cp4096_tx = _h32("d19-cp4096-tx")
    cp4097_tx = _h32("d19-cp4097-tx")
    cp4095_sid = _h32("d19-cp4095-sid")
    cp4095_cr_peaks = [_h32(f"d19-pk-{i}") for i in range(11)]  # 4094 = sum_{i=1..11} 2^i => popcount(4094) = 11!
    cp4095_cr = sl.rfc9162_root_from_peaks(cp4095_cr_peaks, 4094)
    cp4096_cr = sl.rfc9162_append_leaf_to_peaks(cp4095_cr_peaks, 4094, sl.ckpt_leaf(4095, cp4095_sid))
    cp4096_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": cp4096_cr,
        "cumulative_entries_count": 100,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": eco1["gen_op"],
        "handover_next_policy": eco1["seal_pol"],
        "handover_next_vout": 1,
        "issuer": eco1["iss_role_pin"],
        "log_id": eco1["log_id"],
        "network": "main",
        "prev_checkpoint_id": cp4095_sid,
        "prev_log_outpoint": {"txid": cp4095_tx, "vout": 1},
        "role": "notary",
        "seq": 4096,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp4096_env = sl.sign_envelope(cp4096_p, [eco1["iss_role"]["sk"]])
    cp4096_ca = sl.content_addr(cp4096_env)
    cp4096_sid = sl.checkpoint_state_id(cp4096_p)
    ch_4096 = copy.deepcopy(eco1["chain_at_cp1"])
    ch_4096["txs"][cp4095_tx] = {
        "block_hash": _h32("d19-blk-4095"),
        "confirmed_height": 749994,
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, _h32("d19-cp4095-ca")).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": _spk_hex(eco1["seal_pol"]), "spent_by_txid": cp4096_tx},
        },
    }
    ch_4096["txs"][cp4096_tx] = {
        "block_hash": _h32("d19-blk-4096"),
        "confirmed_height": 749998,
        "inputs": [rm.make_policy_input(cp4095_tx, 1, eco1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, cp4096_ca).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco1["seal_pol"])}},
    }
    lh_4095 = {
        "kind": "log-head",
        "body": {
            "block_hash": _h32("d19-blk-4095"),
            "checkpoint_id": _h32("d19-cp4095-ca"),
            "checkpoint_object_id": _h32("d19-cp4095-oid"),
            "checkpoint_state_id": cp4095_sid,
            "checkpoint_txid": cp4095_tx,
            "checkpoints_peaks": cp4095_cr_peaks,
            "checkpoints_root": cp4095_cr,
            "confirmed_height": 749994,
            "cumulative_entries_count": 100,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "issuer_name": eco1["iss_name"],
            "issuer_registration": eco1["iss_reg"],
            "log_id": eco1["log_id"],
            "log_root_height": 749985,
            "max_seq": 4095,
            "next_log_outpoint": {"txid": cp4095_tx, "vout": 1},
            "next_log_policy": eco1["seal_pol"],
            "role": "notary",
            "terminal": False,
        },
    }
    add(
        "d19-dec1a-log-seq-4096-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_4096,
            "checkpoint": cp4096_env,
            "checkpoint_txid": cp4096_tx,
            "expect_cumulative_entries_count": 100,
            "expect_peaks_len": 12,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_4095], "journal_id": _h32("d19-j-4096")},
        },
        "ADMIT",
        None,
        "D19-DEC-1A: Exact maximum checkpoint seq == 4096 admits cleanly and preserves checkpoints_peaks[] & cumulative_entries_count.",
    )
    cp4096_peaks_after = list(cp4095_cr_peaks) + [sl.ckpt_leaf(4095, cp4095_sid).hex()]
    cp4097_cr = sl.rfc9162_append_leaf_to_peaks(cp4096_peaks_after, 4095, sl.ckpt_leaf(4096, cp4096_sid))
    cp4097_p = {
        **cp4096_p,
        "checkpoints_root": cp4097_cr,
        "prev_checkpoint_id": cp4096_sid,
        "prev_log_outpoint": {"txid": cp4096_tx, "vout": 1},
        "seq": 4097,
        "terminal": True,
    }
    cp4097_p.pop("next_log_policy", None)
    cp4097_p.pop("next_log_vout", None)
    cp4097_p.pop("handover_next_policy", None)
    cp4097_p.pop("handover_next_vout", None)
    cp4097_env = sl.sign_envelope(cp4097_p, [eco1["iss_role"]["sk"]])
    ch_4097 = copy.deepcopy(ch_4096)
    ch_4097["txs"][cp4096_tx]["outputs"]["1"]["spent_by_txid"] = cp4097_tx
    ch_4097["txs"][cp4097_tx] = {
        "block_hash": _h32("d19-blk-4097"),
        "confirmed_height": 749999,
        "inputs": [rm.make_policy_input(cp4096_tx, 1, eco1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4097_env)).hex(),
        "outputs": {},
    }
    add(
        "d19-dec1a-log-seq-4097-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_4097,
            "checkpoint": cp4097_env,
            "checkpoint_txid": cp4097_tx,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_4095], "journal_id": _h32("d19-j-4097")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D19-DEC-1A: Checkpoint seq == 4097 (> 4096 hard cap) MUST refuse CHAIN_FRAME_INVALID on both cold and stateful paths.",
    )

    # 1.2 TrustedEpochAnchor positive & mismatch negative (cold walk stops at pinned epoch!)
    tea_ok = {
        "checkpoint_state_id": eco1["cp2_sid"],
        "checkpoint_txid": eco1["cp2_tx"],
        "checkpoints_root": eco1["cp2_env"]["payload"]["checkpoints_root"],
        "denials_root": eco1["cp2_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": eco1["gen_op"],
        "issuer_name": eco1["iss_name"],
        "issuer_registration": eco1["iss_reg"],
        "log_id": eco1["log_id"],
        "log_root_height": 749985,
        "next_log_policy": eco1["seal_pol"],
        "next_log_vout": 1,
        "root_log_id": eco1["log_id"],
        "seq": 2,
        "terminal": False,
    }
    # Drop cp1_tx & genesis seal from ch_tea so walk MUST stop at TrustedEpochAnchor (cp2)!
    ch_tea = copy.deepcopy(eco1["chain_at_cp3"])
    ch_tea["txs"].pop(eco1["cp1_tx"], None)
    ch_tea["txs"].pop(eco1["gen_op"]["txid"], None)
    add(
        "d19-dec1a-trusted-epoch-anchor-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_tea,
            "checkpoint": eco1["cp3_env"],
            "checkpoint_txid": eco1["cp3_tx"],
            "trusted_epoch_anchor": tea_ok,
        },
        "ADMIT",
        None,
        "D19-DEC-1A: Cold 0x14 walk stops cleanly at pinned TrustedEpochAnchor (cp2) without requiring older pruned ancestry (cp1/genesis).",
    )
    add(
        "d19-dec1a-trusted-epoch-anchor-mismatch-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_tea,
            "checkpoint": eco1["cp3_env"],
            "checkpoint_txid": eco1["cp3_tx"],
            "trusted_epoch_anchor": {**tea_ok, "log_id": _h32("wrong-tea-lid")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D19-DEC-1A: Mismatched TrustedEpochAnchor.log_id cannot anchor cp3 and MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 1.3 Stateful jump seq > max_seq + 1 (missing proof -> CHAIN_FRAME_INVALID, valid proof -> ADMIT, conflicting state_id -> LOG_COMPROMISED!)
    lh_cp1 = {
        "kind": "log-head",
        "body": {
            "block_hash": eco1["chain_at_cp1"]["txs"][eco1["cp1_tx"]]["block_hash"],
            "checkpoint_id": eco1["cp1_ca"],
            "checkpoint_object_id": eco1["cp1_oid"],
            "checkpoint_state_id": eco1["cp1_sid"],
            "checkpoint_txid": eco1["cp1_tx"],
            "checkpoints_peaks": [],
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "confirmed_height": eco1["chain_at_cp1"]["txs"][eco1["cp1_tx"]]["confirmed_height"],
            "cumulative_entries_count": 1,
            "denials_root": eco1["cp1_env"]["payload"]["denials_root"],
            "issuer_name": eco1["iss_name"],
            "issuer_registration": eco1["iss_reg"],
            "log_id": eco1["log_id"],
            "log_root_height": eco1["chain_at_cp1"]["txs"][eco1["cp1_tx"]]["confirmed_height"],
            "max_seq": 1,
            "next_log_outpoint": {"txid": eco1["cp1_tx"], "vout": 1},
            "next_log_policy": eco1["seal_pol"],
            "role": "notary",
            "terminal": False,
        },
    }
    add(
        "d19-dec1b-stateful-jump-missing-proof-refuse",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco1["chain_at_cp3"],
            "checkpoint": eco1["cp3_env"],
            "checkpoint_txid": eco1["cp3_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_cp1], "journal_id": _h32("d19-j-jump1")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D19-DEC-1B: Stateful jump seq=3 > max_seq+1 (2) omitting reorg_prev_checkpoints_proof MUST refuse CHAIN_FRAME_INVALID (closes 2-hop withheld rewrite).",
    )
    add(
        "d19-dec1b-stateful-jump-with-proof-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": eco1["chain_at_cp3"],
            "checkpoint": eco1["cp3_env"],
            "checkpoint_txid": eco1["cp3_tx"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_cp1], "journal_id": _h32("d19-j-jump2")},
            "reorg_prev_checkpoint": eco1["cp1_env"],
            "reorg_prev_checkpoint_txid": eco1["cp1_tx"],
            "reorg_prev_checkpoints_proof": sl.rfc9162_inclusion_proof(eco1["leaves_2"], 0),
        },
        "ADMIT",
        None,
        "D19-DEC-1B: Stateful jump seq=3 > max_seq+1 (2) WITH valid RFC 9162 inclusion proof of ex_head (cp1) in cp3.checkpoints_root admits cleanly.",
    )
    lh_cp1_alt = copy.deepcopy(lh_cp1)
    lh_cp1_alt["body"]["checkpoint_state_id"] = _h32("d19-conflicting-cp1-sid")
    add(
        "d19-dec1b-stateful-jump-equivocation-compromised",
        ["SL-CONT-012", "SL-CONT-013"],
        "log_checkpoint",
        {
            "chain": eco1["chain_at_cp3"],
            "checkpoint": eco1["cp3_env"],
            "checkpoint_txid": eco1["cp3_tx"],
            "expect_closure_written": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_cp1_alt], "journal_id": _h32("d19-j-jump3")},
            "reorg_prev_checkpoint": eco1["cp1_env"],
            "reorg_prev_checkpoint_txid": eco1["cp1_tx"],
            "reorg_prev_checkpoints_proof": sl.rfc9162_inclusion_proof(eco1["leaves_2"], 0),
        },
        "REFUSE",
        "LOG_COMPROMISED",
        "D19-DEC-1B: Stateful jump where proven cp1 checkpoint_state_id conflicts with persisted ex_head MUST refuse LOG_COMPROMISED and persist closure.",
    )

    # 1.4 Mode 3 non-adjacent seal-chain ancestry (WITHOUT checkpoints_proof!) & exact state_seq <= state_seq_a + delta arithmetic
    kv4_del = {}
    cp4_del_p = dict(eco1["cp4_env"]["payload"], denials_root=sl.smt_root(kv4_del))
    cp4_del_env = sl.sign_envelope(cp4_del_p, [eco1["iss_role"]["sk"]])
    ch_m3_na = copy.deepcopy(eco1["chain"])
    ch_m3_na["txs"][eco1["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_del_env)).hex()
    # Non-adjacent cp2 (seq=2) -> cp4 (seq=4), NO checkpoints_proof: seal-chain descent proves ancestry!
    # Put rev1 in cp2_na so cp2 has rev1 and cp4 illegally deletes it to empty!
    kv2_na = {eco1["denial_key"]: eco1["rev1_ca"]}
    cp2_na_p = dict(eco1["cp2_env"]["payload"], denials_root=sl.smt_root(kv2_na))
    cp2_na_env = sl.sign_envelope(cp2_na_p, [eco1["iss_role"]["sk"]])
    ch_m3_na["txs"][eco1["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_na_env)).hex()
    add(
        "d19-dec1b-mode3-non-adjacent-seal-chain-deletion-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m3_na,
            "fraud": {
                "cp_a": cp2_na_env,
                "cp_a_txid": eco1["cp2_tx"],
                "cp_b": cp4_del_env,
                "cp_b_txid": eco1["cp4_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco1["gen_op"],
                "log_id": eco1["log_id"],
                "network": "main",
                "rec_a": eco1["rev1_env"],
                "role": "notary",
                "smt_proof_a": sl.smt_prove(kv2_na, eco1["denial_key"]),
                "smt_proof_b": sl.smt_prove(kv4_del, eco1["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "D19-DEC-1B: Non-adjacent Mode 3 (seq 2 -> seq 4) proves illegal deletion to absent via on-chain seal-chain descent WITHOUT checkpoints_proof.",
    )
    # Mode 3 exact state_seq arithmetic: delta=1 (cp3 -> cp4) jumping state_seq 1 -> 3 (> 1 + 1) IS proven fraud under D19-DEC-1D!
    kv4_j3 = {eco1["denial_key"]: eco1["rev3_ca"]}
    cp4_j3_env = sl.sign_envelope(dict(eco1["cp4_env"]["payload"], denials_root=sl.smt_root(kv4_j3)), [eco1["iss_role"]["sk"]])
    ch_m3_j3 = copy.deepcopy(eco1["chain"])
    ch_m3_j3["txs"][eco1["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_j3_env)).hex()
    add(
        "d19-dec1d-mode3-adjacent-state-seq-jump-gt-1-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m3_j3,
            "fraud": {
                "cp_a": eco1["cp3_env"],
                "cp_a_txid": eco1["cp3_tx"],
                "cp_b": cp4_j3_env,
                "cp_b_txid": eco1["cp4_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco1["gen_op"],
                "log_id": eco1["log_id"],
                "network": "main",
                "rec_a": eco1["rev1_env"],
                "rec_b": eco1["rev3_env"],
                "role": "notary",
                "smt_proof_a": sl.smt_prove(eco1["kv3"], eco1["denial_key"]),
                "smt_proof_b": sl.smt_prove(kv4_j3, eco1["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "D19-DEC-1D: Adjacent checkpoint (delta=1) jumping state_seq 1 -> 3 (> 1 + 1) violates <= 1 transition/key/checkpoint and proves LOG_COMPROMISED fraud.",
    )

    # 1.5 Mode 4 cp_next_raw_hex (WIRE_DUPLICATE -> LOG_COMPROMISED) & post-terminal L1_zombie
    raw_dup_cp = b'{"seq":2,"seq":2,"type":"seallink-log-checkpoint/1"}'
    ch_m4_raw = copy.deepcopy(eco1["chain_at_cp2"])
    ch_m4_raw["txs"][eco1["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.sha256(raw_dup_cp).hex()).hex()
    add(
        "d19-dec1b-mode4-cp-next-raw-hex-wire-dup-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m4_raw,
            "fraud": {
                "cp_next_raw_hex": raw_dup_cp.hex(),
                "cp_next_txid": eco1["cp2_tx"],
                "cp_prev": eco1["cp1_env"],
                "cp_prev_txid": eco1["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco1["gen_op"],
                "log_id": eco1["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "D19-DEC-1B: Mode 4 cp_next_raw_hex committing duplicate-key JSON (WIRE_DUPLICATE) on-chain proves LOG_COMPROMISED (eliminates wire-error fraud immunity).",
    )
    # Mode 4 post-terminal zombie: cp4 is handover-terminal (terminal=True with handover_next_policy/vout=1), yet operator appends cp5_zombie claiming same log_id -> ADMIT!
    ch_m4_z = copy.deepcopy(eco1["chain"])
    z_tx = _h32("d19-l1-zombie-tx")
    cp4_ho_p = {
        **eco1["cp4_env"]["payload"],
        "handover_next_policy": eco1["seal_pol"],
        "handover_next_vout": 1,
    }
    cp4_ho_env = sl.sign_envelope(cp4_ho_p, [eco1["iss_role"]["sk"]])
    cp4_ho_sid = sl.checkpoint_state_id(cp4_ho_p)
    ch_m4_z["txs"][eco1["cp4_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp4_ho_env)).hex()
    ch_m4_z["txs"][eco1["cp4_tx"]]["outputs"]["1"] = {"script_pubkey_hex": _spk_hex(eco1["seal_pol"]), "spent_by_txid": z_tx}
    cp5_z_p = dict(eco1["cp4_env"]["payload"], prev_checkpoint_id=cp4_ho_sid, prev_log_outpoint={"txid": eco1["cp4_tx"], "vout": 1}, seq=5)
    cp5_z_env = sl.sign_envelope(cp5_z_p, [eco1["iss_role"]["sk"]])
    ch_m4_z["txs"][z_tx] = {
        "block_hash": _h32("d19-blk-z"),
        "confirmed_height": 749999,
        "inputs": [rm.make_policy_input(eco1["cp4_tx"], 1, eco1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp5_z_env)).hex(),
        "outputs": {},
    }
    add(
        "d19-dec1b-mode4-post-terminal-zombie-admit",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m4_z,
            "fraud": {
                "cp_next": cp5_z_env,
                "cp_next_txid": z_tx,
                "cp_prev": cp4_ho_env,
                "cp_prev_txid": eco1["cp4_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco1["gen_op"],
                "log_id": eco1["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        },
        "ADMIT",
        None,
        "D19-DEC-1B: Mode 4 (4a) post-terminal zombie checkpoint appended after cp_prev.terminal=True proves LOG_COMPROMISED.",
    )

    # 1.6 D19-DEC-1C (0x0b notary NEVER kills 0x14 spine) & D19-DEC-1D (0x0b log_seal freezes head < h_c & refuses >= h_c!)
    ch_1c = copy.deepcopy(eco1["chain_at_cp2"])
    u_1c_prev = ch_1c["names"][eco1["iss_name"]]["updates"][-1]
    brk_1c = {
        "compromised_policy": eco1["iss_role_pin"]["role_policy"],
        "genesis": GENESIS_MAIN,
        "h_c": 749980,
        "issuer": {"name": eco1["iss_name"], "registration": eco1["iss_reg"]},
        "name_input": {"txid": u_1c_prev["txid"], "vout": 0},
        "role": "notary",
        "type": "seallink-credential-break/1",
    }
    tx_1c_0b = _h32("d19-1c-0b-notary")
    op_1c_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_1c).hex(), h_c=749980).hex()
    ch_1c["names"][eco1["iss_name"]]["updates"].append({
        "block_hash": _h32("d19-blk-1c"), "confirmed_height": 749995, "op": "NAME_UPDATE", "opreturn_hex": op_1c_0b,
        "output_script_hex": u_1c_prev["output_script_hex"], "owner_policy": eco1["iss_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_1c_prev["txid"], "vout": 0, "witness_policy": eco1["iss_pol"]},
        "txid": tx_1c_0b, "vout": 0,
    })
    ch_1c["txs"][tx_1c_0b] = {
        "block_hash": _h32("d19-blk-1c"),
        "confirmed_height": 749995,
        "inputs": [rm.make_policy_input(u_1c_prev["txid"], 0, eco1["iss_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": u_1c_prev["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": op_1c_0b, "value_sat": 0},
        },
        "version": 0x7100,
    }
    add(
        "d19-dec1c-0x0b-notary-does-not-kill-0x14-spine-admit",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_1c, "checkpoint": eco1["cp2_env"], "checkpoint_txid": eco1["cp2_tx"]},
        "ADMIT",
        None,
        "D19-DEC-1C: 0x0b(role='notary', h_c=749980) applies strictly to notary acts/SMT records and NEVER retroactively kills the 0x14 checkpoint spine.",
    )
    # 0x0b(role="log_seal", log_id=eco1["log_id"], h_c=749990): cp2 at 749990 refuses CRED_ISSUER_CLOSED; cp1 at 749985 (< 749990) is frozen EOL head (ADMITs even though cp1:1 is spent at 749990 >= h_c!)
    ch_1d = copy.deepcopy(eco1["chain_at_cp2"])
    u_1d_prev = ch_1d["names"][eco1["iss_name"]]["updates"][-1]
    brk_1d = {
        "genesis": GENESIS_MAIN,
        "h_c": 749990,
        "issuer": {"name": eco1["iss_name"], "registration": eco1["iss_reg"]},
        "log_id": eco1["log_id"],
        "name_input": {"txid": u_1d_prev["txid"], "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    tx_1d_0b = _h32("d19-1d-0b-logseal")
    op_1d_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_1d).hex(), h_c=749990).hex()
    ch_1d["names"][eco1["iss_name"]]["updates"].append({
        "block_hash": _h32("d19-blk-1d"), "confirmed_height": 749996, "op": "NAME_UPDATE", "opreturn_hex": op_1d_0b,
        "output_script_hex": u_1d_prev["output_script_hex"], "owner_policy": eco1["iss_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_1d_prev["txid"], "vout": 0, "witness_policy": eco1["iss_pol"]},
        "txid": tx_1d_0b, "vout": 0,
    })
    ch_1d["txs"][tx_1d_0b] = {
        "block_hash": _h32("d19-blk-1d"),
        "confirmed_height": 749996,
        "inputs": [rm.make_policy_input(u_1d_prev["txid"], 0, eco1["iss_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": u_1d_prev["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": op_1d_0b, "value_sat": 0},
        },
        "version": 0x7100,
    }
    add(
        "d19-dec1d-0x0b-log-seal-post-hc-refuse-closed",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_1d, "checkpoint": eco1["cp2_env"], "checkpoint_txid": eco1["cp2_tx"]},
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "D19-DEC-1D: Owner-authored 0x0b(role='log_seal', h_c=749990) MUST refuse any checkpoint confirmed at h_cp >= h_c with CRED_ISSUER_CLOSED.",
    )
    add(
        "d19-dec1d-0x0b-log-seal-pre-hc-frozen-eol-admit",
        ["SL-CONT-009", "SL-CONT-012"],
        "log_checkpoint",
        {"chain": ch_1d, "checkpoint": eco1["cp1_env"], "checkpoint_txid": eco1["cp1_tx"], "is_head": True},
        "ADMIT",
        None,
        "D19-DEC-1D: Last checkpoint strictly at h_cp < h_c (749985 < 749990) acts as an EOL-equivalent frozen head, ignoring spends of vout 1 at >= h_c.",
    )

    # 1.7 D19-FIX-02: Honest same-seq RBF at non-(2^k+1) seq=3 preserves authenticated peaks[] & cumulative_entries_count
    ch_rbf3 = copy.deepcopy(eco1["chain_at_cp3"])
    cp3_rbf_tx = _h32("d19-cp3-rbf-tx")
    ch_rbf3["txs"][eco1["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp3_rbf_tx
    ch_rbf3["txs"][cp3_rbf_tx] = {
        "block_hash": _h32("d19-blk-cp3-rbf"),
        "confirmed_height": 749995,
        "inputs": [rm.make_policy_input(eco1["cp2_tx"], 1, eco1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, eco1["cp3_ca"]).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco1["seal_pol"])}},
    }
    ch_rbf3["txs"].pop(eco1["cp3_tx"], None)
    lh_cp3_orig = {
        "kind": "log-head",
        "body": {
            "block_hash": eco1["chain_at_cp3"]["txs"][eco1["cp3_tx"]]["block_hash"],
            "checkpoint_id": eco1["cp3_ca"],
            "checkpoint_object_id": eco1["cp3_oid"],
            "checkpoint_state_id": eco1["cp3_sid"],
            "checkpoint_txid": eco1["cp3_tx"],
            "checkpoints_peaks": sl.rfc9162_peaks(eco1["leaves_2"]),
            "checkpoints_root": eco1["cp3_env"]["payload"]["checkpoints_root"],
            "confirmed_height": 749994,
            "cumulative_entries_count": eco1["cp3_env"]["payload"]["cumulative_entries_count"],
            "denials_root": eco1["cp3_env"]["payload"]["denials_root"],
            "issuer_name": eco1["iss_name"],
            "issuer_registration": eco1["iss_reg"],
            "log_id": eco1["log_id"],
            "log_root_height": 749985,
            "max_seq": 3,
            "next_log_outpoint": {"txid": eco1["cp3_tx"], "vout": 1},
            "next_log_policy": eco1["seal_pol"],
            "role": "notary",
            "terminal": False,
        },
    }
    add(
        "d19-fix02-honest-same-seq-rbf-preserves-peaks-admit",
        ["SL-CONT-012"],
        "log_checkpoint",
        {
            "chain": ch_rbf3,
            "checkpoint": eco1["cp3_env"],
            "checkpoint_txid": cp3_rbf_tx,
            "expect_cumulative_entries_count": eco1["cp3_env"]["payload"]["cumulative_entries_count"],
            "expect_log_head_txid": cp3_rbf_tx,
            "expect_peaks_len": len(sl.rfc9162_peaks(eco1["leaves_2"])),
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_cp3_orig], "journal_id": _h32("d19-j-rbf3")},
        },
        "ADMIT",
        None,
        "D19-FIX-02: Honest same-seq RBF (identical checkpoint_state_id) at seq=3 preserves authenticated checkpoints_peaks[] and cumulative_entries_count while updating physical anchor txid.",
    )

    # 1.8 D19-DEC-10B: smt_proof.key_str mismatch & predecessor role/issuer mismatch
    bad_smt_ks = copy.deepcopy(sl.smt_prove(eco1["kv3"], eco1["denial_key"]))
    bad_smt_ks["key_str"] = f"act:{_h32('wrong-denial-key-str')}|*"
    add(
        "d19-dec10b-smt-proof-key-str-mismatch-refuse",
        ["SL-CONT-012"],
        "log_fraud",
        {
            "chain": ch_m3_j3,
            "fraud": {
                "cp_a": eco1["cp3_env"],
                "cp_a_txid": eco1["cp3_tx"],
                "cp_b": cp4_j3_env,
                "cp_b_txid": eco1["cp4_tx"],
                "fraud_mode": "illegal_reversion",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco1["gen_op"],
                "log_id": eco1["log_id"],
                "network": "main",
                "rec_a": eco1["rev1_env"],
                "rec_b": eco1["rev3_env"],
                "role": "notary",
                "smt_proof_a": bad_smt_ks,
                "smt_proof_b": sl.smt_prove(kv4_j3, eco1["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "D19-DEC-10B: Mismatched smt_proof.key_str against denial_key MUST refuse CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # SECTION 2: D19-DEC-2 & D19-DEC-3 (82B 0x13, Self-Sufficient B_3, Post-Maturity Rotation, Unified Authorship, valid_from_height, Sticky Adult)
    # =========================================================================
    # 2.1 82B 0x13 with b2_reg_vout = 70000 (> 65535) & legacy 80B rejected
    spk_82_ok = sl.encode_opreturn(0x13, _h32("d19-13-c"), b2_reg_txid_hex=_h32("d19-13-b2"), b2_reg_vout=70000, delay_blocks=1008)
    assert len(spk_82_ok) == 82
    pl_80_old = bytes([0x01]) + bytes.fromhex(_h32("d19-13-c")) + bytes.fromhex(_h32("d19-13-b2")) + struct.pack("<HI", 2, 144) + bytes([0x00])
    spk_80_old = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x13, len(pl_80_old)]) + pl_80_old
    assert len(spk_80_old) == 80
    add("d19-dec2a-0x13-82b-vout-70000-admit", ["SL-LDGR-010", "SL-ORIG-017"], "opreturn_decode", {"script_pubkey_hex": spk_82_ok.hex()}, "ADMIT", None, "D19-DEC-2A: 82-byte 0x13 frame with uint32 b2_reg_vout=70000 (> 65535) decodes cleanly.")
    add("d19-dec2a-0x13-legacy-80b-refuse", ["SL-LDGR-010", "SL-ORIG-017"], "opreturn_decode", {"script_pubkey_hex": spk_80_old.hex()}, "REFUSE", "CHAIN_FRAME_INVALID", "D19-DEC-2A: Legacy 80-byte uint16 0x13 frame MUST refuse CHAIN_FRAME_INVALID.")

    # 2.2 D19-DEC-2B: Self-sufficient active B_3 (B_1 -> B_2 -> B_3) admitting WITHOUT B_2 JSON in origin_bundle!
    rb_b3 = bd11._build_autonomous_origin_rebind_fixture("d19-self-b3", h_offer=749450, h_13=749500, h_act=749644, tip_h=749950)
    b3_own = _kp("d19-self-b3-own")
    b3_pol = {"kind": "key", "pk": b3_own["comp"]}
    b3_reg = {"txid": _h32("d19-self-b3-reg"), "vout": 0}
    b3_offer_tx = _h32("d19-self-b3-offer")
    b3_act_tx = _h32("d19-self-b3-act")
    b3_spk = _spk_hex(b3_pol)
    b3_fu_out = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(b3_spk), name=b"id/alice-v3", rand=b"\x01" * 20, value=b"{}").hex()
    b3_empty_out = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(b3_spk), name=b"id/alice-v3", value=b"{}").hex()
    b3_act_out = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(b3_spk), name=b"id/alice-v3", value=sl.jcs_encode({"link": {"origin": rb_b3["_oid"]}})).hex()
    rb_b3["chain"]["names"]["id/alice-v3"] = {
        "registration": b3_reg,
        "updates": [
            {"confirmed_height": 749650, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": b3_fu_out, "owner_policy": b3_pol, "txid": b3_reg["txid"], "vout": 0},
            {"confirmed_height": 749660, "op": "NAME_UPDATE", "output_script_hex": b3_empty_out, "owner_policy": b3_pol, "prev_input": {"sighash_bytes": [0x01], "txid": b3_reg["txid"], "vout": 0, "witness_policy": b3_pol}, "txid": b3_offer_tx, "vout": 0, "version": 0x7100},
            {"confirmed_height": 749850, "op": "NAME_UPDATE", "output_script_hex": b3_act_out, "owner_policy": b3_pol, "prev_input": {"sighash_bytes": [0x01], "txid": b3_offer_tx, "vout": 0, "witness_policy": b3_pol}, "txid": b3_act_tx, "vout": 0},
        ],
    }
    b3_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": b3_offer_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": GENESIS_MAIN,
        "name": "id/alice-v3",
        "network": "main",
        "origin_id": rb_b3["_oid"],
        "owner_policy": b3_pol,
        "registration": b3_reg,
        "seq": 3,
        "supersedes_binding_id": rb_b3["_b2_id"],
        "type": "seallink-name-binding/1",
    }
    b3_id = sl.object_id(b3_obj)
    t_reb2 = _h32("d19-self-b3-0x13")
    op13_b3 = sl.encode_opreturn(0x13, b3_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    u_b2_last = rb_b3["chain"]["names"]["id/alice-v2"]["updates"][-1]
    b2_empty_out = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(rb_b3["_b2_pol"])), name=b"id/alice-v2", value=b"{}").hex()
    rb_b3["chain"]["names"]["id/alice-v2"]["updates"].append({
        "confirmed_height": 749700, "op": "NAME_UPDATE", "opreturn_hex": op13_b3,
        "output_script_hex": b2_empty_out, "owner_policy": rb_b3["_b2_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_b2_last["txid"], "vout": 0, "witness_policy": rb_b3["_b2_pol"]},
        "txid": t_reb2, "vout": 0, "version": 0x7100,
    })
    rb_b3["chain"]["txs"][b3_offer_tx] = {
        "confirmed_height": 749660, "version": 0x7100,
        "outputs": {"0": {"script_pubkey_hex": b3_empty_out}, "1": {"script_pubkey_hex": b3_spk, "spent_by_txid": t_reb2}},
    }
    rb_b3["chain"]["txs"][u_b2_last["txid"]] = {"confirmed_height": int(u_b2_last["confirmed_height"]), "outputs": {"0": {"script_pubkey_hex": u_b2_last["output_script_hex"], "spent_by_txid": t_reb2}}}
    rb_b3["chain"]["txs"][t_reb2] = {
        "confirmed_height": 749700, "version": 0x7100,
        "inputs": [rm.make_policy_input(u_b2_last["txid"], 0, rb_b3["_b2_pol"]), rm.make_policy_input(b3_offer_tx, 1, b3_pol)],
        "opreturn_hex": op13_b3, "outputs": {"0": {"script_pubkey_hex": b2_empty_out}},
    }
    # ONLY present B_3 (omit superseded intermediate B_2 completely!)
    rb_b3["origin_bundle"]["voluntary_rebind_bindings"] = [b3_obj]
    add(
        "d19-dec2b-self-sufficient-b3-omitting-b2-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {
            "chain": rb_b3["chain"],
            "expect_active_name": "id/alice-v3",
            "origin_bundle": rb_b3["origin_bundle"],
            "trusted_origin_issuer_pins": rb_b3["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "D19-DEC-2B: Self-sufficient active B_3 after B_1 -> B_2 -> B_3 admits cleanly with superseded intermediate B_2 JSON omitted.",
    )

    # 2.3 D19-DEC-2C: Post-maturity B_2 cold key rotation (P_2 -> P_3 at h > h_13 + D) + Step-3 activation under P_3!
    rb_pm = bd11._build_autonomous_origin_rebind_fixture("d19-postmat-rot", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    b2_p3 = {"kind": "key", "pk": _kp("d19-postmat-p3")["comp"]}
    b2_p3_spk = _spk_hex(b2_p3)
    u_pm_off = rb_pm["chain"]["names"]["id/alice-v2"]["updates"][-1]
    tx_pm_rot = _h32("d19-pm-rot-tx")
    tx_pm_act = _h32("d19-pm-act-tx")
    rb_pm["chain"]["names"]["id/alice-v2"]["updates"].extend([
        {
            "confirmed_height": 749660, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(b2_p3_spk), name=b"id/alice-v2", value=b"{}").hex(),
            "owner_policy": b2_p3,
            "prev_input": {"sighash_bytes": [0x01], "txid": u_pm_off["txid"], "vout": 0, "witness_policy": rb_pm["_b2_pol"]},
            "txid": tx_pm_rot, "vout": 0,
        },
        {
            "confirmed_height": 749670, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(b2_p3_spk), name=b"id/alice-v2", value=sl.jcs_encode({"link": {"origin": rb_pm["_oid"]}})).hex(),
            "owner_policy": b2_p3,
            "prev_input": {"sighash_bytes": [0x01], "txid": tx_pm_rot, "vout": 0, "witness_policy": b2_p3},
            "txid": tx_pm_act, "vout": 0,
        },
    ])
    add(
        "d19-dec2c-post-maturity-b2-key-rotation-admit",
        ["SL-ORIG-017"],
        "origin_status",
        {
            "chain": rb_pm["chain"],
            "expect_active_name": "id/alice-v2",
            "origin_bundle": rb_pm["origin_bundle"],
            "trusted_origin_issuer_pins": rb_pm["trusted_origin_issuer_pins"],
        },
        "ADMIT_AUTONOMOUS",
        None,
        "D19-DEC-2C: Post-maturity B_2 cold key rotation (P_2 -> P_3 at h > h_13 + D) followed by P_3 Step-3 link.origin activation admits cleanly.",
    )

    # 2.4 D19-DEC-2C + D22-FIX-17: Missing b2_reg WITHOUT absent_txids positive evidence (with valid consent ancestry on T_offer!) -> ORIGIN_STATUS_INCOMPLETE!
    rb_miss_b2 = bd11._build_autonomous_origin_rebind_fixture("d19-miss-b2", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    # Keep genuine b2_reg (so T_offer descends cleanly from b2_reg:0 and passes D21-FIX-12 consent-first check!),
    # while omitting id/alice-v2 from chain.names (and omitting b2_reg from absent_txids)!
    rb_miss_b2["chain"]["names"].pop("id/alice-v2", None)
    rb_miss_b2["origin_bundle"].pop("voluntary_rebind_bindings", None)
    add(
        "d19-dec2c-missing-b2-reg-no-absent-evidence-incomplete",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_miss_b2["chain"], "origin_bundle": rb_miss_b2["origin_bundle"], "trusted_origin_issuer_pins": rb_miss_b2["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "D19-DEC-2C: 0x13 referencing an omitted b2_reg without positive absent_txids evidence MUST fail closed ORIGIN_STATUS_INCOMPLETE.",
    )

    # 2.5 D19-DEC-3A: Same-policy non-SIGHASH_ALL update recovers cleanly on next SIGHASH_ALL self-update!
    ch_3a = copy.deepcopy(fx0["chain"])
    u_3a_0 = ch_3a["names"]["id/alice"]["updates"][-1]
    u_3a_bad = {
        "confirmed_height": 749200, "op": "NAME_UPDATE",
        "output_script_hex": u_3a_0["output_script_hex"], "owner_policy": fx0["_alice_owner_pol"],
        "prev_input": {"sighash_bytes": [0x81], "txid": u_3a_0["txid"], "vout": 0, "witness_policy": fx0["_alice_owner_pol"]},
        "txid": _h32("d19-3a-bad"), "vout": 0,
    }
    u_3a_rec = {
        "confirmed_height": 749300, "op": "NAME_UPDATE",
        "output_script_hex": u_3a_0["output_script_hex"], "owner_policy": fx0["_alice_owner_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_3a_bad["txid"], "vout": 0, "witness_policy": fx0["_alice_owner_pol"]},
        "txid": _h32("d19-3a-rec"), "vout": 0,
    }
    ch_3a["names"]["id/alice"]["updates"].extend([u_3a_bad, u_3a_rec])
    add(
        "d19-dec3a-same-policy-non-sighash-all-recovers-admit",
        ["SL-LDGR-007"],
        "name_resolve",
        {"chain": ch_3a, "name": "id/alice"},
        "ADMIT",
        None,
        "D19-DEC-3A: Same-policy non-SIGHASH_ALL update suspends writer_verified only until the next clean SIGHASH_ALL self-update (never permanently bricking the name).",
    )

    # 2.6 D19-DEC-3B: Hostile 0x15 on complete B_1 MUST NOT block valid 0x0c recovery onto clean B_2!
    rb_3b = bd11._build_autonomous_origin_rebind_fixture("d19-3b-hostile", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_3b["chain"]["names"]["id/alice-v1"]["updates"].pop()  # remove 0x13
    u_3b_p = rb_3b["chain"]["names"]["id/alice-v1"]["updates"][-1]
    tx_3b_15 = _h32("d19-3b-0x15")
    op_3b_15 = (bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x15, 0x22, 0x01]) + bytes.fromhex(_h32("d19-3b-15c")) + bytes([0x00])).hex()
    rb_3b["chain"]["names"]["id/alice-v1"]["updates"].append({
        "confirmed_height": 749550, "op": "NAME_UPDATE", "opreturn_hex": op_3b_15,
        "output_script_hex": u_3b_p["output_script_hex"], "owner_policy": rb_3b["_b1_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_3b_p["txid"], "vout": 0, "witness_policy": rb_3b["_b1_pol"]},
        "txid": tx_3b_15, "vout": 0,
    })
    rb_3b["chain"]["txs"][tx_3b_15] = {"confirmed_height": 749550, "opreturn_hex": op_3b_15, "outputs": {}}
    b_rec_3b_pol = {"kind": "key", "pk": _kp("d19-3b-rec")["comp"]}
    b_rec_3b_reg = {"txid": _h32("d19-3b-rec-reg"), "vout": 0}
    rb_3b["chain"]["names"]["id/alice-3b-rec"] = sv.make_name_history("id/alice-3b-rec", b_rec_3b_reg, b_rec_3b_pol, {"link": {"origin": rb_3b["_oid"]}}, first_height=749580, update_height=749590)
    b_rec_3b = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/alice-3b-rec", "network": "main",
        "next_recovery_policy": rb_3b["_rec_pol"], "next_recovery_vout": 0, "origin_id": rb_3b["_oid"],
        "owner_policy": b_rec_3b_pol, "registration": b_rec_3b_reg, "seq": 2,
        "supersedes_binding_id": sl.object_id(rb_3b["_b1"]), "type": "seallink-name-binding/1",
    }
    tx_3b_0c = _h32("d19-3b-0x0c")
    rb_3b["chain"]["txs"][rb_3b["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = tx_3b_0c
    rb_3b["chain"]["txs"][tx_3b_0c] = {
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(rb_3b["_rec_seal_tx"], 0, rb_3b["_rec_pol"])],
        "opreturn_hex": rm.encode_0c(b_rec_3b).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rb_3b["_rec_pol"])}},
    }
    rb_3b["origin_bundle"]["recovery_bindings"] = [b_rec_3b]
    rb_3b["origin_bundle"].pop("voluntary_rebind_bindings", None)
    add(
        "d19-dec3b-hostile-b1-0x15-does-not-brick-0x0c-recovery-admit",
        ["SL-ORIG-014", "SL-LDGR-010"],
        "origin_status",
        {"chain": rb_3b["chain"], "expect_active_name": "id/alice-3b-rec", "origin_bundle": rb_3b["origin_bundle"], "trusted_origin_issuer_pins": rb_3b["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D19-DEC-3B: Hostile future-critical 0x15 frame on complete B_1 history MUST NOT block maturation of a valid 0x0c recovery onto clean successor B_2.",
    )

    # 2.7 D19-DEC-3C: valid_from_height on trusted_origin_issuer_pins (exact ADMIT vs h_origin < valid_from_height REFUSE!) & Sticky Adult State 4 without majority_unix / UTC!
    of_3c = rm._base_origin_fixture()
    h_orig_3c = int(of_3c["chain"]["txs"][of_3c["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"])
    pin_3c_base = copy.deepcopy(of_3c["trusted_origin_issuer_pins"][0])
    add(
        "d19-dec3c-trusted-origin-pin-valid-from-height-exact-admit",
        ["SL-ORIG-001"],
        "origin_status",
        {"chain": of_3c["chain"], "origin_bundle": of_3c["origin_bundle"], "trusted_origin_issuer_pins": [{**pin_3c_base, "valid_from_height": h_orig_3c}]},
        "ADMIT_WARD",
        None,
        "D19-DEC-3C: trusted_origin_issuer_pins with valid_from_height == h_origin admits cleanly.",
    )
    add(
        "d19-dec3c-trusted-origin-pin-valid-from-height-below-refuse",
        ["SL-ORIG-001"],
        "origin_status",
        {"chain": of_3c["chain"], "origin_bundle": of_3c["origin_bundle"], "trusted_origin_issuer_pins": [{**pin_3c_base, "valid_from_height": h_orig_3c + 1}]},
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "D19-DEC-3C: Origin anchored strictly below trusted_origin_issuer_pins.valid_from_height MUST refuse ORIGIN_UNVERIFIED (blocks pre-acquisition seller forgery).",
    )
    # Sticky adult State 4 (via capacity/1 + handover + subsequent rotation) without opened_majority_unix and without credible_utc_interval!
    of_st4 = rm._base_origin_fixture()
    subj_p1 = {"kind": "key", "pk": _kp("d19-st4-p1")["comp"]}
    subj_p2 = {"kind": "key", "pk": _kp("d19-st4-p2")["comp"]}
    cap_st4 = sl.sign_envelope({
        "basis_sha256": _h32("d19-st4-cb"), "genesis": GENESIS_MAIN, "issued_at": 1795220000,
        "issuer": of_st4["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
        "next_status_policy": of_st4["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"],
        "next_status_vout": 0, "origin_id": of_st4["_origin_id"],
        "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0},
        "subject_new_owner_policy": subj_p1, "type": "seallink-capacity/1",
    }, [of_st4["_keys"]["reg_cred"]["sk"]])
    cap_st4_tx = _h32("d19-st4-cap-tx")
    st_pol_4 = of_st4["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"]
    of_st4["chain"]["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_st4_tx
    of_st4["chain"]["txs"][cap_st4_tx] = {"confirmed_height": 750002, "inputs": [rm.make_policy_input(rm._h32("ostat-tx"), 0, st_pol_4)], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_st4)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(st_pol_4)}}}
    of_st4["origin_bundle"]["capacity_record"] = cap_st4
    of_st4["origin_bundle"].pop("opened_majority_unix", None)
    of_st4["origin_bundle"].pop("majority_salt_hex", None)
    of_st4["chain"].pop("credible_utc_interval", None)
    leo_u = of_st4["chain"]["names"]["id/child-leo"]["updates"]
    prev_lu = leo_u[-1]
    val_leo = sl.jcs_encode({"link": {"origin": of_st4["_origin_id"]}})
    sp1_b, sp2_b = sl.compile_script_policy(subj_p1)[0], sl.compile_script_policy(subj_p2)[0]
    tx_ho1, tx_ho2, tx_ho3, tx_ho4 = _h32("d19-st4-ho1"), _h32("d19-st4-ho2"), _h32("d19-st4-ho3"), _h32("d19-st4-ho4")
    leo_u.extend([
        {"confirmed_height": 750004, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", sp1_b, name=b"id/child-leo", value=val_leo).hex(), "owner_policy": subj_p1, "prev_input": {"sighash_bytes": [0x01], "txid": prev_lu["txid"], "vout": 0, "witness_policy": prev_lu["owner_policy"]}, "txid": tx_ho1, "vout": 0},
        {"confirmed_height": 750005, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", sp1_b, name=b"id/child-leo", value=val_leo).hex(), "owner_policy": subj_p1, "prev_input": {"sighash_bytes": [0x01], "txid": tx_ho1, "vout": 0, "witness_policy": subj_p1}, "txid": tx_ho2, "vout": 0},
        {"confirmed_height": 750006, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", sp2_b, name=b"id/child-leo", value=val_leo).hex(), "owner_policy": subj_p2, "prev_input": {"sighash_bytes": [0x01], "txid": tx_ho2, "vout": 0, "witness_policy": subj_p1}, "txid": tx_ho3, "vout": 0},
        {"confirmed_height": 750007, "op": "NAME_UPDATE", "output_script_hex": sl.encode_name_output("NAME_UPDATE", sp2_b, name=b"id/child-leo", value=val_leo).hex(), "owner_policy": subj_p2, "prev_input": {"sighash_bytes": [0x01], "txid": tx_ho3, "vout": 0, "witness_policy": subj_p2}, "txid": tx_ho4, "vout": 0},
    ])
    add(
        "d19-dec3c-sticky-adult-state4-no-majority-no-utc-admit",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": of_st4["chain"], "origin_bundle": of_st4["origin_bundle"], "trusted_origin_issuer_pins": of_st4["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "D19-DEC-3C: State 4 (Autonomous) via capacity/1 + handover is sticky across subsequent key rotation and admits WITHOUT opening majority_unix or credible_utc_interval.",
    )

    # =========================================================================
    # SECTION 3: D19-DEC-4, D19-DEC-5, D19-DEC-6, D19-DEC-7
    # =========================================================================
    # 3.1 D19-DEC-4: Durable halted guardian slot survives eviction AND cleanly advances to vacant -> active on confirmed re-appointment!
    of_h4 = rm._base_origin_fixture()
    gp_h4 = of_h4["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    s1_vac_4 = gp_h4["slots"][0]["vacant_utxo"]
    vac_pol_4 = {"keys": sl.canonical_branch_pair(gp_h4["disposer_pk"], gp_h4["arbiter_pk"]), "kind": "branch", "template": "both_of_2"}
    g1_tx_4 = of_h4["chain"]["txs"][s1_vac_4["txid"]]["outputs"][str(s1_vac_4["vout"])]["spent_by_txid"]
    g1_act_pol_4 = of_h4["origin_bundle"]["guardian_records"][0]["payload"]["active_policy"]
    halt_vtx_4 = _h32("d19-halt-vtx")
    tip_h4 = int(of_h4["chain"]["tip_height"])
    ch_h4_shallow = copy.deepcopy(of_h4["chain"])
    ch_h4_shallow["txs"][g1_tx_4]["outputs"]["0"]["spent_by_txid"] = halt_vtx_4
    ch_h4_shallow["txs"][halt_vtx_4] = {"confirmed_height": tip_h4 - 2, "inputs": [rm.make_policy_input(g1_tx_4, 0, g1_act_pol_4)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_4)}}}
    ch_h4_evicted = copy.deepcopy(of_h4["chain"])  # spend evicted/reorged!
    ch_h4_deep = copy.deepcopy(ch_h4_shallow)
    rm.sync_chain_tip(ch_h4_deep, height=tip_h4 + 10)  # depth == 13 >= 6 -> advances cleanly to vacant!
    add(
        "d19-dec4-guardian-durable-halted-eviction-and-confirmed-vacant",
        ["SL-ORIG-007"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d19-dec4-j")},
            "operator_min_depth": 6,
            "trusted_origin_issuer_pins": of_h4["trusted_origin_issuer_pins"],
            "steps": [
                {"chain": ch_h4_shallow, "expect_closures_delta": 1, "expect_slot_states": {"1": "halted"}, "kind": "origin_status", "label": "shallow-halt-writes-closure", "origin_bundle": of_h4["origin_bundle"], "want_refusal": None, "want_verdict": "ADMIT_WARD"},
                {"chain": ch_h4_evicted, "expect_closures_delta": 0, "expect_slot_states": {"1": "halted"}, "kind": "origin_status", "label": "evicted-spend-stays-halted", "origin_bundle": of_h4["origin_bundle"], "want_refusal": None, "want_verdict": "ADMIT_WARD"},
                {"chain": ch_h4_deep, "expect_closures_delta": 0, "expect_slot_states": {"1": "vacant"}, "kind": "origin_status", "label": "confirmed-depth-advances-vacant", "origin_bundle": of_h4["origin_bundle"], "want_refusal": None, "want_verdict": "ADMIT_WARD"},
            ],
        },
        "ADMIT",
        None,
        "D19-DEC-4: Shallow active->vacant spend persists durable SEAL_SPENT (halted); evicted spend stays halted; once confirmed at depth >= min_depth, spend-first walk advances cleanly to vacant.",
    )

    # 3.2 D19-DEC-5: Positive control — 0x02 batch sibling linkage confirmed at a_h - 1 (< a_h) admits cleanly!
    fx_02ok = rm._base_invocation_fixture()
    g_02ok = fx_02ok["bundle"]["grants"][0]
    sib_dig_ok = _h32("d19-02-sib-dig")
    b_root_ok, b_pfs_ok = sl.build_merkle_tree([_iss_digest(g_02ok), sib_dig_ok])
    itx_02ok = fx_02ok["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    a_h_02ok = int(fx_02ok["chain"]["txs"][itx_02ok]["confirmed_height"])
    sib_pol_ok = {"kind": "key", "pk": _kp("d19-02-sib-k")["comp"]}
    sib_tx_ok = _h32("d19-02-sib-tx")
    fx_02ok["chain"]["txs"][sib_tx_ok] = {"confirmed_height": a_h_02ok - 1, "outputs": {"0": {"script_pubkey_hex": _spk_hex(sib_pol_ok)}, "1": {"script_pubkey_hex": _spk_hex(sib_pol_ok), "spent_by_txid": itx_02ok}}}
    fx_02ok["chain"]["txs"][itx_02ok]["opreturn_hex"] = sl.encode_opreturn(0x02, b_root_ok).hex()
    fx_02ok["chain"]["txs"][itx_02ok]["inputs"].append(rm.make_policy_input(sib_tx_ok, 1, sib_pol_ok))
    inv_02ok_p = copy.deepcopy(fx_02ok["invocation"]["payload"])
    inv_02ok_p["proof_path"][0]["batch_proof"] = b_pfs_ok[_iss_digest(g_02ok)]
    inv_02ok = sl.sign_envelope(inv_02ok_p, [fx_02ok["_keys"]["agent_req"]["sk"]])
    add(
        "d19-dec5-0x02-sibling-linkage-prev-height-admit",
        ["SL-LDGR-005", "SL-LDGR-014"],
        "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_02ok["bundle"], "chain": fx_02ok["chain"], "executor_cfg": fx_02ok["executor_cfg"], "invocation": inv_02ok, "journal": {"journal_id": _h32("d19-02-j")}},
        "ADMIT",
        None,
        "D19-DEC-5: 0x02 batch sibling linkage input confirmed strictly at ph_i == a_h - 1 (< a_h) admits cleanly.",
    )

    # 3.3 D19-DEC-6: Foreign self-issued grant refused + canonical disclosure_fields fields_sha256 match/mismatch!
    fx_f6 = rm._base_invocation_fixture()
    p256_f6_sk = sl.deterministic_p256_privkey("d19-fed6-p256")
    p256_f6_pk = sl.p256_compressed_pubkey(p256_f6_sk)
    ds_f6_pol = {"kind": "key", "pk": _kp("d19-fed6-ds")["comp"]}
    ds_f6_tx = _h32("d19-fed6-ds-tx")
    fx_f6["chain"]["txs"][ds_f6_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ds_f6_pol)}}}
    dh_f6, dp_f6 = rm.make_salted_device_set("id/alice", [{"alg": "p256", "ceiling": 2, "key": p256_f6_pk, "label": "l2-f6", "presence": True, "seal": {"script_policy": ds_f6_pol, "txid": ds_f6_tx, "vout": 0}}])
    am_f6 = {**copy.deepcopy(fx_f6["_alice_man"]), "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dh_f6)}}}
    am_f6_h = sl.content_addr(am_f6)
    fx_f6["chain"]["names"]["id/alice"] = sv.make_name_history("id/alice", fx_f6["_alice_reg"], fx_f6["_alice_owner_pol"], {"link": {"grant": fx_f6["_keys"]["alice_gr"]["xonly"]}, "m": {"h": am_f6_h, "s": 1}}, first_height=748000, update_height=749000)
    pb6_pol = {"kind": "key", "pk": _kp("d19-fed6-pb")["comp"]}
    pb6_reg = {"txid": _h32("d19-fed6-pbr"), "vout": 0}
    fx_f6["chain"]["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb6_reg, pb6_pol, {"link": {"grant": _kp("d19-fed6-pbg")["xonly"]}}, first_height=748000, update_height=749000)
    gf6_p = copy.deepcopy(fx_f6["bundle"]["grants"][0]["payload"])
    gf6_p["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb6_pol, "registration": pb6_reg}
    gf6_env = sl.sign_envelope(gf6_p, [fx_f6["_keys"]["alice_gr"]["sk"]])
    gf6_itx = fx_f6["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_f6["chain"]["txs"][gf6_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(gf6_env)).hex()
    f6_fields = {"dob": _h32("d19-f6-dob"), "full_name": _h32("d19-f6-name")}
    f6_digest = sl.pii_disclosure_digest("id/alice", "id/peer-b", gf6_p["executor"]["name"], f6_fields)
    cmd_f6 = sl.sign_envelope({
        "arguments": {"fields_sha256": f6_digest, "grant_id": sl.object_id(gf6_p), "recipient_name": "id/peer-b", "route_mode": "direct"},
        "command": "approve-pii-disclosure", "exp": now0 + 600, "genesis": GENESIS_MAIN, "iat": now0 - 10,
        "level": 2, "network": "main", "nonce": _h32("d19-f6-n"), "owner": "id/alice",
        "target_executor": gf6_p["executor"]["name"], "type": "seallink-owner-command/1",
    }, [p256_f6_sk], alg="p256")
    f6_trp = {"name": "id/alice", "owner_policy": fx_f6["_alice_owner_pol"], "registration": fx_f6["_alice_reg"]}
    f6_pol = {"disclosure_fields": f6_fields, "local_executor_key": gf6_p["executor"]["key"], "local_executor_name": gf6_p["executor"]["name"], "trust_root_pin": f6_trp, "trusted_peers": ["id/peer-b"]}
    f6_ctx = {"approval_command": cmd_f6, "device_proof": dp_f6[0], "disclosure_fields": f6_fields, "fields_sha256": f6_digest, "issuance_txid": gf6_itx, "manifests": {am_f6_h: am_f6}, "peer_id": "id/peer-b", "phase": "pii_disclosure", "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}]}
    add("d19-dec6-federation-disclosure-fields-match-admit", ["SL-SERV-004"], "federation", {"chain": fx_f6["chain"], "grant": gf6_env, "journal": {"journal_id": _h32("d19-f6-j1")}, "peer_ctx": f6_ctx, "policy": f6_pol}, "ADMIT", None, "D19-DEC-6: Phase-2 PII disclosure with matching canonical seallink-pii-disclosure/1 disclosure_fields admits cleanly.", module="federated-screening")
    add("d19-dec6-federation-disclosure-fields-mismatch-refuse", ["SL-SERV-004"], "federation", {"chain": fx_f6["chain"], "grant": gf6_env, "journal": {"journal_id": _h32("d19-f6-j2")}, "peer_ctx": {**f6_ctx, "disclosure_fields": {**f6_fields, "dob": _h32("d19-f6-tampered-dob")}}, "policy": f6_pol}, "REFUSE", "FEDERATION_POLICY_DENIED", "D19-DEC-6: Tampered disclosure_fields mismatching canonical seallink-pii-disclosure/1 fields_sha256 MUST refuse FEDERATION_POLICY_DENIED.", module="federated-screening")
    add("d19-dec6-federation-foreign-self-issued-grant-refuse", ["SL-SERV-004"], "federation", {"chain": fx_f6["chain"], "grant": gf6_env, "journal": {"journal_id": _h32("d19-f6-j3")}, "peer_ctx": f6_ctx, "policy": {**f6_pol, "trust_root_pin": {"name": "id/victim", "owner_policy": pb6_pol, "registration": pb6_reg}}}, "REFUSE", "FEDERATION_POLICY_DENIED", "D19-DEC-6: Grant whose issuer != local policy.trust_root_pin MUST refuse FEDERATION_POLICY_DENIED (blocks foreign self-issued vault bypass).", module="federated-screening")

    # 3.4 D19-DEC-7A (max_slots=8 vs 9; 131072 B wire boundary on grant/assent/statement/termination) + D19-DEC-7C (CBOR tag+container depth 16 vs 17) + D19-DEC-7E (construction="L")
    of_s8 = rm._base_origin_fixture()
    o_p8 = copy.deepcopy(of_s8["origin_bundle"]["origin"]["payload"])
    gp8 = o_p8["guardian_policy"]
    gp8["revision_size"] = 8
    for sl_i in range(3, 9):
        gp8["slots"].append({"initial_guardian_commitment": _h32(f"d19-s8-ig-{sl_i}"), "slot": sl_i, "vacant_utxo": {"txid": _h32(f"d19-s8-vac-{sl_i}"), "vout": 0}})
    add("d19-dec7a-ward-max-slots-8-raw-wire-admit", ["SL-ORIG-016"], "raw_wire", {"object": sl.sign_envelope(o_p8, [of_s8["_keys"]["reg_cred"]["sk"]])}, "ADMIT", None, "D19-DEC-7A: Origin with exact revision_size/slots == 8 passes wire & structural validation.")
    o_p9 = copy.deepcopy(o_p8)
    o_p9["guardian_policy"]["revision_size"] = 9
    o_p9["guardian_policy"]["slots"].append({"initial_guardian_commitment": _h32("d19-s9-ig"), "slot": 9, "vacant_utxo": {"txid": _h32("d19-s9-vac"), "vout": 0}})
    add("d19-dec7a-ward-slots-9-wire-member", ["SL-ORIG-016"], "raw_wire", {"object": sl.sign_envelope(o_p9, [of_s8["_keys"]["reg_cred"]["sk"]])}, "REFUSE", "WIRE_MEMBER", "D19-DEC-7A: Origin with 9 guardian slots (> max_slots=8) MUST refuse WIRE_MEMBER.")

    # Exact 131072 vs 131073 byte wire size ceiling on ward-signable seallink-grant/1 (padding via valid capabilities[].where.folder.in + terms_text)!
    g_big_p = copy.deepcopy(fx0["bundle"]["grants"][0]["payload"])
    g_big_caps: list[dict[str, Any]] = []
    for ci_128 in range(16):
        g_big_caps.append({
            "action": "mail/read",
            "target": f"mailbox:id/alice:work-{ci_128:02d}",
            "where": {"folder": {"in": [f"f-{ci_128:02d}-{j:02d}-" + ("x" * 240) for j in range(30)]}},
        })
    g_big_p["capabilities"] = g_big_caps
    g_big_env0 = sl.sign_envelope(g_big_p, [fx0["_keys"]["alice_gr"]["sk"]])
    g_base_len = len(sl.jcs_encode(g_big_env0))
    pad_len_ok = 131072 - g_base_len - len(',"terms_text":""')
    assert 1 <= pad_len_ok <= 8190, f"unexpected pad_len_ok={pad_len_ok} (base={g_base_len})"
    g_128k_p = {**g_big_p, "terms_text": "a" * pad_len_ok}
    g_128k_env = sl.sign_envelope(g_128k_p, [fx0["_keys"]["alice_gr"]["sk"]])
    assert len(sl.jcs_encode(g_128k_env)) == 131072
    g_128k_over_env = sl.sign_envelope({**g_big_p, "terms_text": "a" * (pad_len_ok + 1)}, [fx0["_keys"]["alice_gr"]["sk"]])
    assert len(sl.jcs_encode(g_128k_over_env)) == 131073
    add("d19-dec7a-grant-exact-131072b-admit", ["SL-WIRE-001", "SL-ORIG-016"], "raw_wire", {"object": g_128k_env}, "ADMIT", None, "D19-DEC-7A: Ward-signable seallink-grant/1 at exact 131072-byte ceiling passes wire validation.")
    add("d19-dec7a-grant-131073b-wire-size", ["SL-WIRE-001", "SL-ORIG-016"], "raw_wire", {"object": g_128k_over_env}, "REFUSE", "WIRE_SIZE", "D19-DEC-7A: seallink-grant/1 at 131073 bytes (> 131072 ceiling) MUST refuse WIRE_SIZE.")

    # D19-DEC-7E: revocation.construction == "L" removed -> WIRE_MEMBER
    g_cL_p = copy.deepcopy(fx0["bundle"]["grants"][0]["payload"])
    g_cL_p["revocation"]["construction"] = "L"
    add("d19-dec7e-revocation-construction-L-wire-member", ["SL-LDGR-005"], "raw_wire", {"object": sl.sign_envelope(g_cL_p, [fx0["_keys"]["alice_gr"]["sk"]])}, "REFUSE", "WIRE_MEMBER", "D19-DEC-7E: Removed revocation.construction='L' MUST refuse WIRE_MEMBER.")

    # =========================================================================
    # SECTION 4: D19-DEC-8, D19-DEC-9, D19-FIX-05..19, & D19-DEC-10B Boundaries
    # =========================================================================
    # 4.1 D19-DEC-8A: Attended recovery cutoff (iat < boundary_header_time -> INVOKE_REPLAY, iat == boundary_header_time -> ADMIT) + unsettled reservation burned on recovery!
    fx_8a = rm._base_invocation_fixture()
    inv_8a_low = sl.sign_envelope({**fx_8a["invocation"]["payload"], "iat": now0 - 1, "nonce": _h32("d19-8a-low")}, [fx_8a["_keys"]["agent_req"]["sk"]])
    inv_8a_eq = sl.sign_envelope({**fx_8a["invocation"]["payload"], "iat": now0, "nonce": _h32("d19-8a-eq")}, [fx_8a["_keys"]["agent_req"]["sk"]])
    rec_entry_8a = {
        "kind": "recovery",
        "body": {
            "boundary_header_time": now0,
            "boundary_height": 750005,
            "fenced_at": now0 - 7201,
            "new_write_token": 2,
            "prev_write_token": 1,
        },
    }
    add(
        "d19-dec8a-recovery-cutoff-iat-below-refuse",
        ["SL-GRNT-014"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_8a["bundle"],
            "chain": fx_8a["chain"],
            "executor_cfg": fx_8a["executor_cfg"],
            "invocation": inv_8a_low,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [rec_entry_8a], "journal_id": _h32("d19-8a-j1")},
        },
        "REFUSE",
        "INVOKE_REPLAY",
        "D19-DEC-8A: Post-recovery invocation with iat == boundary_header_time - 1 (< boundary_header_time) MUST refuse INVOKE_REPLAY.",
    )
    add(
        "d19-dec8a-recovery-cutoff-iat-exact-admit",
        ["SL-GRNT-014"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_8a["bundle"],
            "chain": fx_8a["chain"],
            "executor_cfg": fx_8a["executor_cfg"],
            "invocation": inv_8a_eq,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [rec_entry_8a], "journal_id": _h32("d19-8a-j2")},
        },
        "ADMIT",
        None,
        "D19-DEC-8A: Post-recovery invocation at exact iat == boundary_header_time admits cleanly.",
    )

    # 4.2 D19-DEC-8C: Bearer session opener_auth_seal fast-to-halt!
    fx_8c = rm._base_invocation_fixture()
    ag_own_8c = _kp("d19-8c-ag-own")
    ag_pol_8c = {"kind": "key", "pk": ag_own_8c["comp"]}
    ag_reg_8c = {"txid": _h32("d19-8c-ag-reg"), "vout": 0}
    auth_s_pol_8c = {"kind": "key", "pk": _kp("d19-8c-auth-seal")["comp"]}
    auth_s_tx_8c = _h32("d19-8c-auth-seal-tx")
    fx_8c["chain"]["txs"][auth_s_tx_8c] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(auth_s_pol_8c)}}}
    auth_h_8c, auth_pfs_8c = rm.make_salted_auth_set(
        "id/agent-8c",
        [{"alg": "bip340", "key": fx_8c["_keys"]["agent_req"]["xonly"], "label": "k1", "seal": {"script_policy": auth_s_pol_8c, "txid": auth_s_tx_8c, "vout": 0}}],
    )
    ag_man_8c = {"network": "main", "owner": "id/agent-8c", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(auth_h_8c)}}, "type": "seallink-manifest/1"}
    ag_man_8c_h = sl.content_addr(ag_man_8c)
    fx_8c["chain"]["names"]["id/agent-8c"] = sv.make_name_history("id/agent-8c", ag_reg_8c, ag_pol_8c, {"m": {"h": ag_man_8c_h, "s": 1}}, first_height=748000, update_height=749000)
    gp_8c = copy.deepcopy(fx_8c["bundle"]["grants"][0]["payload"])
    gp_8c["recipient"] = {"mode": "name", "name": "id/agent-8c", "owner_policy": ag_pol_8c, "registration": ag_reg_8c}
    g_8c = sl.sign_envelope(gp_8c, [fx_8c["_keys"]["alice_gr"]["sk"]])
    gid_8c = sl.object_id(gp_8c)
    itx_8c = fx_8c["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_8c["chain"]["txs"][itx_8c]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_8c)).hex()
    so_8c = sl.sign_envelope({
        "executor": {"key": fx_8c["executor_cfg"]["key"], "name": fx_8c["executor_cfg"]["name"]},
        "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0 - 10, "network": "main",
        "nonce": _h32("d19-8c-so-n"), "op": "open", "proof_path": [{"grant_id": gid_8c, "issuance_txid": itx_8c}],
        "quotas": [], "slot_binding": "slot:d19-8c", "type": "seallink-session-open/1",
    }, [fx_8c["_keys"]["agent_req"]["sk"]])
    ch_8c_spent = copy.deepcopy(fx_8c["chain"])
    sp_8c_tx = _h32("d19-8c-auth-spent")
    ch_8c_spent["txs"][auth_s_tx_8c]["outputs"]["0"]["spent_by_txid"] = sp_8c_tx
    ch_8c_spent["txs"][sp_8c_tx] = {"in_mempool": True, "inputs": [rm.make_policy_input(auth_s_tx_8c, 0, auth_s_pol_8c)], "outputs": {}}
    add(
        "d19-dec8c-bearer-session-opener-auth-seal-spent-refuse",
        ["SL-GRNT-013"],
        "session_lifecycle",
        {
            "executor_cfg": fx_8c["executor_cfg"],
            "journal": {"journal_id": _h32("d19-8c-j")},
            "manifests": {**fx_8c["bundle"]["manifests"], ag_man_8c_h: ag_man_8c},
            "steps": [
                {"bundle": {"grants": [g_8c], "manifests": {**fx_8c["bundle"]["manifests"], ag_man_8c_h: ag_man_8c}, "recipient_auth_proof": auth_pfs_8c[0]}, "chain": fx_8c["chain"], "expect_bearer_token": True, "kind": "session_open", "label": "open-name-auth", "session_open": so_8c, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": fx_8c["chain"], "grant_env": g_8c, "kind": "bearer_session", "label": "use-before-revoke", "slot_binding": "slot:d19-8c", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m2"}, "chain": ch_8c_spent, "grant_env": g_8c, "kind": "bearer_session", "label": "use-after-opener-auth-seal-spent", "slot_binding": "slot:d19-8c", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "D19-DEC-8C: Spending opener sets.auth seal in mempool immediately fast-halts active bearer session with SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 4.3 D19-DEC-9A/9B: Tier-2 SPV Page-1 cold rotation + tip-age freshness boundary (5400 ADMIT vs 5401 CHAIN_TIP_STALE) + expected_registration mismatch!
    t2_k1, t2_k2 = _kp("d19-t2-k1"), _kp("d19-t2-k2")
    t2_p1, t2_p2 = {"kind": "key", "pk": t2_k1["comp"]}, {"kind": "key", "pk": t2_k2["comp"]}
    pr_c1, hdr_c1 = bd11._build_synthetic_spv_proof("d19-t2-c1", t2_p1, [t2_k1["sk"]], "id/d19-t2-cold", "{}", op_kind="NAME_FIRSTUPDATE", block_height=750010, block_time=1795220000)
    pr_c2, hdr_c2 = bd11._build_synthetic_spv_proof("d19-t2-c2", t2_p1, [t2_k1["sk"]], "id/d19-t2-cold", "{}", op_kind="NAME_UPDATE", block_height=750011, prev_raw_override=bytes.fromhex(pr_c1["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr_c1), block_time=1795220060, new_owner_pol=t2_p2)
    pr_c3, hdr_c3 = bd11._build_synthetic_spv_proof("d19-t2-c3", t2_p2, [t2_k2["sk"]], "id/d19-t2-cold", "{}", op_kind="NAME_UPDATE", block_height=750012, prev_raw_override=bytes.fromhex(pr_c2["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr_c2), block_time=1795220120)
    c1_txid = sl.parse_raw_tx(bytes.fromhex(pr_c1["tx_hex"]))["txid"]
    pg_cold = bd13._mk_t2_page(
        "id/d19-t2-cold", [pr_c1, pr_c2, pr_c3],
        registration={"txid": c1_txid, "vout": 0},
        headers=[{"header_hex": hdr_c1.hex(), "height": 750010}, {"header_hex": hdr_c2.hex(), "height": 750011}, {"header_hex": hdr_c3.hex(), "height": 750012}],
        has_more=False,
    )
    add(
        "d19-dec9a-tier2-page1-cold-rotation-admit",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"current_time": 1795220120 + 5400, "expect_final_owner_policy": t2_p2, "expect_owner_authored": [True, False, True], "expected_owner_policy": t2_p2, "expected_registration": {"txid": c1_txid, "vout": 0}, "page": pg_cold, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "D19-DEC-9A/9B: Page-1 Tier-2 SPV cold rotation (FIRSTUPDATE P1 -> transfer P2 -> self-update P2) derives P1 from witness, verifies final_owner_policy == P2, and admits at exact tip age == 5400s.",
        module="artifact-notarization",
    )
    add(
        "d19-dec9b-tier2-tip-age-stale-5401-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {"current_time": 1795220120 + 5401, "expected_owner_policy": t2_p2, "page": pg_cold, "pinned_network": "regtest"},
        "REFUSE",
        "CHAIN_TIP_STALE",
        "D19-DEC-9B: Terminal Tier-2 page with current_time - tip_header_time == 5401 (> default 5400s) MUST refuse CHAIN_TIP_STALE.",
        module="artifact-notarization",
    )
    add(
        "d19-dec9b-tier2-expected-registration-mismatch-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {"expected_owner_policy": t2_p2, "expected_registration": {"txid": _h32("wrong-t2-reg"), "vout": 0}, "page": pg_cold, "pinned_network": "regtest"},
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "D19-DEC-9B: Tier-2 page whose registration disagrees with caller expected_registration MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # 4.4 D19-FIX-05: Dead OP_IF P2WSH template bypass & extraneous unused DER signature refused!
    _der_sig_all = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    fx_dead = rm._base_invocation_fixture()
    k_dead = _kp("d19-dead-p2wsh")
    dead_ws = bytes([0x00, 0x63, 0x21]) + bytes.fromhex(k_dead["comp"]) + bytes([0xAC, 0x68, 0x75, 0x51])  # OP_0 OP_IF <pk> OP_CHECKSIG OP_ENDIF OP_DROP OP_1
    dead_spk = (b"\x00\x20" + sl.sha256(dead_ws)).hex()
    dead_fund_tx = _h32("d19-dead-fund")
    itx_dead = fx_dead["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_dead["chain"]["txs"][dead_fund_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": dead_spk, "spent_by_txid": itx_dead}}}
    fx_dead["chain"]["txs"][itx_dead]["inputs"].append({"prev_txid": dead_fund_tx, "prev_vout": 0, "prevout_script_pubkey_hex": dead_spk, "script_sig_hex": "", "witness": [_der_sig_all, dead_ws.hex()]})
    add(
        "d19-fix05-p2wsh-dead-op-if-bypass-refuse",
        ["SL-LDGR-005"],
        "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_dead["bundle"], "chain": fx_dead["chain"], "executor_cfg": fx_dead["executor_cfg"], "invocation": fx_dead["invocation"], "journal": {"journal_id": _h32("d19-dead-j")}},
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "D19-FIX-05: Arbitrary P2WSH dead-branch witnessScript (OP_0 OP_IF <pk> OP_CHECKSIG OP_ENDIF OP_DROP OP_1) MUST fail canonical template parser -> CHAIN_TX_CONSTRUCTION.",
    )
    fx_xsig = rm._base_invocation_fixture()
    k_xs = _kp("d19-xsig")
    xs_pol = {"kind": "multisig", "m": 1, "pks": sorted([k_xs["comp"], _kp("d19-xsig-2")["comp"]])}
    xs_spk, xs_ws = sl.compile_script_policy(xs_pol)
    assert xs_ws is not None
    xs_fund_tx = _h32("d19-xsig-fund")
    itx_xs = fx_xsig["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_xsig["chain"]["txs"][xs_fund_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": xs_spk.hex(), "spent_by_txid": itx_xs}}}
    # 1-of-2 multisig with TWO signatures (len(sigs)=2 != m=1) -> MUST refuse CHAIN_TX_CONSTRUCTION!
    fx_xsig["chain"]["txs"][itx_xs]["inputs"].append({"prev_txid": xs_fund_tx, "prev_vout": 0, "prevout_script_pubkey_hex": xs_spk.hex(), "script_sig_hex": "", "witness": ["", _der_sig_all, _der_sig_all, xs_ws.hex()]})
    add(
        "d19-fix05-p2wsh-extra-unused-sig-refuse",
        ["SL-LDGR-005"],
        "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_xsig["bundle"], "chain": fx_xsig["chain"], "executor_cfg": fx_xsig["executor_cfg"], "invocation": fx_xsig["invocation"], "journal": {"journal_id": _h32("d19-xsig-j")}},
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "D19-FIX-05: 1-of-2 P2WSH witness supplying 2 DER blobs (len(sigs) != m) MUST fail exact stack shape check -> CHAIN_TX_CONSTRUCTION.",
    )

    # 4.5 D19-FIX-15: Export path segment normalization ('mail/tls.pem .' & 'secrets ./wallet.dat')
    fx_exp = rm._base_invocation_fixture()
    dst_pol_e = {"kind": "key", "pk": _kp("d19-exp-dst-o")["comp"]}
    dst_reg_e = {"txid": _h32("d19-exp-dst-r"), "vout": 0}
    dst_pin_e = {"name": "id/mail-host-d19", "owner_policy": dst_pol_e, "registration": dst_reg_e}
    dst_rcpt_e = _kp("d19-exp-dst-rcpt")
    dst_man_e = {"network": "main", "owner": "id/mail-host-d19", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://mail-d19.example.org/seallink", "receipt_key": dst_rcpt_e["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    dst_man_e_h = sl.content_addr(dst_man_e)
    fx_exp["chain"]["names"]["id/mail-host-d19"] = sv.make_name_history("id/mail-host-d19", dst_reg_e, dst_pol_e, {"m": {"h": dst_man_e_h, "s": 1}}, first_height=748000, update_height=749000)
    for lbl_ep, bad_path in [("trailing-dot-space", "mail/tls.pem ."), ("segment-trailing-dot", "secrets ./wallet.dat")]:
        mid_e = _h32(f"d19-exp-mid-{lbl_ep}")
        inv_e = {"holder_name": "id/alice", "items": [{"media_type": "application/octet-stream", "path": bad_path, "sha256": _h32(f"d19-eb-{lbl_ep}"), "size_bytes": "128"}], "label": "work", "migration_id": mid_e, "service_type": "mail"}
        mig_e = sl.sign_envelope({
            "dest_executor": dst_pin_e, "genesis": GENESIS_MAIN,
            "holder": {"name": "id/alice", "owner_policy": fx_exp["_alice_owner_pol"], "registration": fx_exp["_alice_reg"]},
            "inventory_sha256": sl.sha256(sl.jcs_encode(inv_e)).hex(), "issued_at": now0,
            "journal_commitment": _h32(f"d19-ejc-{lbl_ep}"), "journal_pos": 5, "label": "work",
            "migration_id": mid_e, "network": "main", "outstanding_exposure": [], "service_type": "mail",
            "source_executor": {"name": "id/mail-host-a", "owner_policy": fx_exp["_host_owner_pol"], "registration": fx_exp["_host_reg"]},
            "type": "seallink-migration/1",
        }, [fx_exp["_keys"]["host_rcpt"]["sk"]])
        add(
            f"d19-fix15-export-forbidden-{lbl_ep}-refuse",
            ["SL-SERV-002"],
            "migration",
            {"chain": fx_exp["chain"], "export_bundle": {"inventory": inv_e, "source_journal_commitment": _h32(f"d19-ejc-{lbl_ep}"), "source_journal_pos": 5}, "journal": {"journal_id": _h32(f"d19-ej-{lbl_ep}")}, "local_executor_pin": dst_pin_e, "manifests": {**fx_exp["bundle"]["manifests"], dst_man_e_h: dst_man_e}, "migration": mig_e, "mode": "stage"},
            "REFUSE",
            "SERVICE_MIGRATION_INVALID",
            f"D19-FIX-15: Migration export path '{bad_path}' bypassing raw suffix/dir check via trailing dot/space MUST refuse SERVICE_MIGRATION_INVALID.",
            module="service-migration",
        )

    # 4.6 D19-FIX-16: Statement-head anti-rollback cache (seq 2 -> seq 1 refuses MANIFEST_ROLLBACK!)
    al_pin_16 = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    st_s2 = sl.sign_envelope({"body_sha256": _h32("d19-st-b2"), "genesis": GENESIS_MAIN, "issuer": al_pin_16, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 60, "seq": 2, "statement_kind": "config-section", "subject": {"host_id": "h1", "section": "s1"}, "type": "seallink-statement/1"}, [fx0["_keys"]["alice_gr"]["sk"]])
    st_s1 = sl.sign_envelope({"body_sha256": _h32("d19-st-b1"), "genesis": GENESIS_MAIN, "issuer": al_pin_16, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 60, "seq": 1, "statement_kind": "config-section", "subject": {"host_id": "h1", "section": "s1"}, "type": "seallink-statement/1"}, [fx0["_keys"]["alice_gr"]["sk"]])
    add(
        "d19-fix16-statement-head-rollback-refuse",
        ["SL-ARCH-006", "SL-IDEN-008"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d19-st-rb-j")},
            "steps": [
                {"chain": fx0["chain"], "kind": "statement", "label": "admit-seq2", "local_host_id": "h1", "statement": st_s2, "want_refusal": None, "want_verdict": "ADMIT"},
                {"kind": "replay_restart", "label": "restart"},
                {"chain": fx0["chain"], "kind": "statement", "label": "rollback-seq1-refuse", "local_host_id": "h1", "statement": st_s1, "want_refusal": "MANIFEST_ROLLBACK", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "D19-FIX-16: Persisted statement-head at seq=2 survives restart and refuses regressed seq=1 with MANIFEST_ROLLBACK.",
    )

    # 4.7 D19-DEC-10B: Declarative journal_cas_fence consuming all 8 declarative inputs (admit vs replica_b_advance fenced!)
    jid_cas = _h32("d19-cas-j")
    c0_cas = sl.journal_commit_init(jid_cas, "main", GENESIS_MAIN)
    ew_cas = {"active_write_token": 1, "commitment": c0_cas, "genesis": GENESIS_MAIN, "journal_id": jid_cas, "network": "main", "pos": 0}
    add(
        "d19-dec10b-journal-cas-fence-declarative-admit",
        ["SL-GRNT-014"],
        "journal_cas_fence",
        {
            "append_body": {"expires_at": now0 + 3600, "invocation_id": _h32("d19-cas-inv1"), "nonce": _h32("d19-cas-n1"), "scope": "auth"},
            "append_kind": "nonce",
            "chain_scope": ["main", GENESIS_MAIN],
            "external_witness": ew_cas,
            "initial_entries": [],
            "journal_id": jid_cas,
            "use_closure_helper": False,
            "write_token": 1,
        },
        "ADMIT",
        None,
        "D19-DEC-10B: Declarative journal_cas_fence with matching active_write_token admits cleanly.",
    )
    add(
        "d19-dec10b-journal-cas-fence-replica-b-fenced-refuse",
        ["SL-GRNT-014"],
        "journal_cas_fence",
        {
            "append_body": {"expires_at": now0 + 3600, "invocation_id": _h32("d19-cas-inv2"), "nonce": _h32("d19-cas-n2"), "scope": "auth"},
            "append_kind": "nonce",
            "chain_scope": ["main", GENESIS_MAIN],
            "external_witness": copy.deepcopy(ew_cas),
            "initial_entries": [],
            "journal_id": jid_cas,
            "replica_b_advance": {
                "append_body": {"expires_at": now0 + 3600, "invocation_id": _h32("d19-cas-invb"), "nonce": _h32("d19-cas-nb"), "scope": "auth"},
                "append_kind": "nonce",
                "new_write_token": 2,
            },
            "use_closure_helper": False,
            "write_token": 1,
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "D19-DEC-10B: Declarative journal_cas_fence where Replica B advances the shared witness with write_token=2 MUST fence stale Replica A (write_token=1) -> JOURNAL_FENCED.",
    )

    # 4.8 Both-sides decided numeric boundaries (LAG=1 vs 2, S=600 vs 601, 3600 vs 3601, 5400 vs 5401, K=432 vs 433!)
    for lbl_obs, rc_obs, patch_fn, ev_obs, ec_obs in [
        ("lag-1-admit", 1, lambda c: c.update({"best_header_height": c["tip_height"] + 1}), "ADMIT", None),
        ("lag-2-refuse", 1, lambda c: c.update({"best_header_height": c["tip_height"] + 2}), "REFUSE", "CHAIN_UNHEALTHY"),
        ("future-s-600-admit", 1, lambda c: c.update({"tip_header_time": c["now"] + 600}), "ADMIT", None),
        ("future-s-601-refuse", 1, lambda c: c.update({"tip_header_time": c["now"] + 601}), "REFUSE", "CHAIN_CLOCK_ERROR"),
        ("class1-3600-admit", 1, lambda c: c.update({"tip_first_sight": c["now"] - 3600, "tip_header_time": c["now"] - 3600}), "ADMIT", None),
        ("class1-3601-refuse", 1, lambda c: c.update({"tip_first_sight": c["now"] - 3601, "tip_header_time": c["now"] - 3601}), "REFUSE", "CHAIN_TIP_STALE"),
        ("class2-5400-admit", 2, lambda c: c.update({"tip_first_sight": c["now"] - 5400, "tip_header_time": c["now"] - 5400}), "ADMIT", None),
        ("class2-5401-refuse", 2, lambda c: c.update({"tip_first_sight": c["now"] - 5401, "tip_header_time": c["now"] - 5401}), "REFUSE", "CHAIN_TIP_STALE"),
    ]:
        ch_ob = copy.deepcopy(fx0["chain"])
        patch_fn(ch_ob)
        add(
            f"d19-dec10b-boundary-{lbl_obs}",
            ["SL-LDGR-001", "SL-LDGR-015"],
            "chain_obs",
            {"chain": ch_ob, "risk_class": rc_obs},
            ev_obs,
            ec_obs,
            f"D19-DEC-10B: Decided numeric boundary {lbl_obs} yields {ev_obs}/{ec_obs}.",
        )
    # K = 432 vs 433 exact recency window boundary
    for lbl_k, k_diff, ev_k, ec_k in [("k-432-admit", 432, "ADMIT", None), ("k-433-refuse", 433, "REFUSE", "CHAIN_RECENCY_INVALID")]:
        fx_k = rm._base_invocation_fixture()
        itx_k = fx_k["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        a_h_k = int(fx_k["chain"]["txs"][itx_k]["confirmed_height"])
        rb_k_h = a_h_k - k_diff
        rb_k_hash = _h32(f"d19-rb-{lbl_k}")
        fx_k["chain"]["blocks"][rb_k_hash] = rb_k_h
        gp_k = {**fx_k["bundle"]["grants"][0]["payload"], "not_before_height": rb_k_h, "recent_block": rb_k_hash}
        g_k = sl.sign_envelope(gp_k, [fx_k["_keys"]["alice_gr"]["sk"]])
        gid_k = sl.object_id(gp_k)
        fx_k["bundle"]["grants"] = [g_k]
        fx_k["chain"]["txs"][itx_k]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_k)).hex()
        fx_k["invocation"] = sl.sign_envelope({**fx_k["invocation"]["payload"], "proof_path": [{"grant_id": gid_k, "issuance_txid": itx_k}]}, [fx_k["_keys"]["agent_req"]["sk"]])
        add(
            f"d19-dec10b-boundary-recency-{lbl_k}",
            ["SL-GRNT-004", "SL-LDGR-013"],
            "invocation",
            {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_k["bundle"], "chain": fx_k["chain"], "executor_cfg": fx_k["executor_cfg"], "invocation": fx_k["invocation"], "journal": {"journal_id": _h32(f"d19-kj-{lbl_k}")}},
            ev_k,
            ec_k,
            f"D19-DEC-10B: Grant recency window exact boundary a_h - r_h == {k_diff} (K=432) yields {ev_k}/{ec_k}.",
        )
