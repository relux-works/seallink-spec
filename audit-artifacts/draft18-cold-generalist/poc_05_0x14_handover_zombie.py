#!/usr/bin/env python3
"""
PoC 05: 0x14 Handover Post-Terminal Zombie Checkpoint Admission, Total Fraud-Proof
Immunity (Modes 2/3/4), and Cross-Handover StateRecordInclusion Ancestry Bypass.

Targets:
  - tools/seallink_verifier.py:7810-7921 (`_verify_0x14_utxo_chain`: walks any 0x14
    tx along vout=1 without checking log_id/handover boundaries)
  - tools/seallink_verifier.py:7689-7703 (`_verify_state_record_inclusion_height`:
    skips RFC 9162 `checkpoints_proof` against `pred_term.checkpoints_root` whenever
    `icp["log_id"] != tcp["log_id"]`, setting `anc_ok = icp["log_id"] in valid_lids`)
  - tools/seallink_verifier.py:8866-8893 (`verify_log_fraud` Mode 4: requires `cp_prev`
    to share `log_id` AND be directly spent by `cp_next.prev_log_outpoint`)
  - spec/SPEC-05-contracts-and-credentials.md §6 (lines 160, 185, 194)

Demonstrates under strict enforce_schemas=True, require_jsonschema=True:
  Part A:
    1. Notary log L1 revokes artifact X at L1#1, then terminates with handover at
       L1#2 (terminal=True, handover_next_policy=P2, preserving X's revocation).
    2. Successor log L2 starts at L2#1 spending L1#2:vout=1.
    3. Rogue operator appends `L1_zombie` (log_id=L1, seq=4, terminal=False,
       prev_log_outpoint=tx_L2_1:1, denials_root=SMT_EMPTY_ROOT, checkpoints_root=00*32)
       directly onto L2's UTXO chain!
    4. Cold verifier AND stateful verifier (which already verified L2#1 with
       predecessor_chain=[L1#2], because `_authenticate_predecessor_chain` uses
       is_head=False and never persists L1#2!) BOTH return `ADMIT` on `L1_zombie`!
    5. Gatekeeper pinned to `expected_log_id=L1` returns `ADMIT` on the REVOKED
       artifact X via `L1_zombie`!
    6. ALL THREE fraud proof modes in `verify_log_fraud` (Mode 2 `revocation_omission`,
       Mode 3 `illegal_reversion`, Mode 4 `invalid_checkpoint_chain`) REFUSE
       (`CHAIN_FRAME_INVALID`) — making `L1_zombie` 100% immune to watchtower fraud!

  Part B:
    7. L2 continues with `L2#3` (seq=3, spending `tx_L1_zombie:1`!) carrying a
       reinstatement R whose `state_record_inclusion` points to `L1_zombie` (a
       post-terminal zombie L1 checkpoint NEVER in `L1#2.checkpoints_root` and with
       NO `checkpoints_proof`!).
    8. `verify_release` returns `ADMIT` because `_verify_state_record_inclusion_height`
       sets `anc_ok = icp["log_id"] in valid_lids` without verifying inclusion in
       `L1#2.checkpoints_root`!
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl
from seallink_verifier import ALL_OPTIONAL_MODULES, ChainView, FencedJournal, Tier1Verifier, make_segwit_input

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc05:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    p2wpkh_spk = sl.compile_script_policy(owner_pol)[0].hex()
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": xonly,
        "owner_pol": owner_pol,
        "p2wpkh_spk": p2wpkh_spk,
    }


def make_chain(tip_h: int = 750000, now: int = 1750000000) -> dict[str, Any]:
    tip_hash = bh(tip_h)
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_median_time_past": now - 120,
        "tip_first_sight": now - 30,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 100,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}
        ],
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
    }


def add_name(
    ch: dict[str, Any],
    name: str,
    reg: dict[str, Any],
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    first_h: int,
    upd_h: int,
) -> None:
    spk = sl.compile_script_policy(owner_pol)[0]
    val_b = sl.jcs_encode(val_obj)
    fu_script = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode("utf-8"), rand=b"\x11" * 20, value=val_b).hex()
    u_script = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode("utf-8"), value=val_b).hex()
    u_txid = h32(f"{name}-upd-{upd_h}")
    rec = {
        "registration": reg,
        "history_truncated": False,
        "updates": [
            {
                "txid": reg["txid"],
                "vout": reg["vout"],
                "op": "NAME_FIRSTUPDATE",
                "confirmed_height": first_h,
                "block_hash": bh(first_h),
                "block_time": ch["block_times"][str(first_h)],
                "output_script_hex": fu_script,
                "owner_policy": owner_pol,
                "firstupdate_self_funded": True,
            },
            {
                "txid": u_txid,
                "vout": 0,
                "op": "NAME_UPDATE",
                "confirmed_height": upd_h,
                "block_hash": bh(upd_h),
                "block_time": ch["block_times"][str(upd_h)],
                "output_script_hex": u_script,
                "owner_policy": owner_pol,
                "prev_input": {
                    "txid": reg["txid"],
                    "vout": reg["vout"],
                    "witness_policy": owner_pol,
                    "sighash_bytes": [0x01],
                },
            },
        ],
    }
    ch["names"][name] = rec
    ch["name_registrations"][name] = [rec]


def w_input(prev_txid: str, prev_vout: int, key_info: dict[str, Any]) -> dict[str, Any]:
    return make_segwit_input(prev_txid, prev_vout, witness_extra=[key_info["pk33"]], prevout_script_pubkey_hex=key_info["p2wpkh_spk"])


def add_tx(
    ch: dict[str, Any],
    txid: str,
    height: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "txid": txid,
        "version": 2,
        "confirmed_height": height,
        "block_hash": bh(height),
        "block_time": ch["block_times"][str(height)],
        "in_mempool": False,
        "inputs": inputs or [],
        "outputs": outs,
    }


def smt_single(key_str: str, val_hex: str) -> tuple[str, dict[str, Any]]:
    kv = {key_str: val_hex}
    return sl.smt_root(kv), sl.smt_prove(kv, key_str)


def smt_empty_proof(key_str: str) -> dict[str, Any]:
    return sl.smt_prove({}, key_str)


def main() -> None:
    ch = make_chain(tip_h=750000)
    k_owner = kp("notary-owner")
    k_notary = kp("notary-role")
    k_rel_role = kp("release-role")
    k_seal = kp("log-seal")

    n_reg = {"txid": h32("notary-fu"), "vout": 0}
    n_name_pin = {"name": "id/notary1", "owner_policy": k_owner["owner_pol"], "registration": n_reg}
    n_pin = {**n_name_pin, "role_policy": {"m": 1, "pks": [k_notary["xonly"]]}}
    r_pin = {**n_name_pin, "role_policy": {"m": 1, "pks": [k_rel_role["xonly"]]}}
    add_name(
        ch,
        "id/notary1",
        n_reg,
        k_owner["owner_pol"],
        {"link": {"notary": k_notary["xonly"], "release": k_rel_role["xonly"]}},
        first_h=748000,
        upd_h=748100,
    )

    # Artifact X
    art_id = {"scheme": "sha256", "digest": h32("malicious-binary-X")}
    target_id = sl.artifact_target_id(art_id)
    target_key = f"target:{target_id}|*"

    # ------------------------------------------------------------------
    # PART A: Notary log L1 revokes artifact X -> terminates & hands over to L2
    #         -> rogue operator appends L1_zombie on L2's UTXO chain!
    # ------------------------------------------------------------------
    gen_tx = h32("l1-genesis-tx")
    gen_op = {"txid": gen_tx, "vout": 0}
    l1_id = sl.compute_log_id("main", GENESIS, "notary", "id/notary1", n_reg, gen_op)

    # 1. Notary originally issued a passing act in L1#1 AND later revoked target X in L1#1
    act_p = {
        "act_kind": "artifact-notarization",
        "attested_at": ch["now"] - 100000,
        "details": {
            "artifact_identity": art_id,
            "claims": [{"claim_id": "reproducible-build/v1", "verdict": "pass"}],
            "kind": "artifact-notarization",
        },
        "genesis": GENESIS,
        "lifecycle": "log_tracked",
        "log_id": l1_id,
        "network": "main",
        "notary": n_pin,
        "target_sha256": target_id,
        "tip_hash": bh(749050),
        "tip_height": 749050,
        "type": "seallink-notary/1",
    }
    act_env = sl.sign_envelope(act_p, [k_notary["sk"]])
    act_id = sl.object_id(act_p)
    act_key = f"act:{act_id}|*"

    rev_p = {
        "denial_key": target_key,
        "genesis": GENESIS,
        "issued_at": ch["now"] - 90000,
        "issuer": n_pin,
        "log_id": l1_id,
        "network": "main",
        "reason_code": "compromised",
        "role": "notary",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    rev_env = sl.sign_envelope(rev_p, [k_notary["sk"]])
    rev_ca = sl.content_addr(rev_env)

    # L1#1: batch contains [act_env (0x01), rev_env (0x02)], denials_root revokes target_key!
    d_act = sl.log_entry_digest(0x01, sl.content_addr(act_env))
    d_rev = sl.log_entry_digest(0x02, rev_ca)
    b1_root, b1_proofs = sl.build_merkle_tree([d_act, d_rev])
    denials_l1, smt_rev_l1 = smt_single(target_key, rev_ca)

    l1_cp1_p = {
        "batch_count": 2,
        "batch_root": b1_root,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 2,
        "denials_root": denials_l1,
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "issuer": n_pin,
        "log_id": l1_id,
        "network": "main",
        "next_log_policy": k_seal["owner_pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": gen_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    l1_cp1_env = sl.sign_envelope(l1_cp1_p, [k_notary["sk"]])
    l1_cp1_sid = sl.checkpoint_state_id(l1_cp1_p)
    tx_l1_1 = h32("tx-l1-1")

    # L1#2: terminal=True WITH handover_next_policy (carrying denials_l1!)
    l1_cp2_leaves = [sl.ckpt_leaf(1, l1_cp1_sid)]
    l1_cp2_croot = sl.rfc9162_mth(l1_cp2_leaves).hex()
    l1_cp2_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": l1_cp2_croot,
        "cumulative_entries_count": 2,
        "denials_root": denials_l1,
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "handover_next_policy": k_seal["owner_pol"],
        "handover_next_vout": 1,
        "issuer": n_pin,
        "log_id": l1_id,
        "network": "main",
        "prev_checkpoint_id": l1_cp1_sid,
        "prev_log_outpoint": {"txid": tx_l1_1, "vout": 1},
        "role": "notary",
        "seq": 2,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    l1_cp2_env = sl.sign_envelope(l1_cp2_p, [k_notary["sk"]])
    tx_l1_2 = h32("tx-l1-2")

    # L2#1: legitimate handover successor spending tx_l1_2:1
    l2_gen_op = {"txid": tx_l1_2, "vout": 1}
    l2_id = sl.compute_log_id(
        "main",
        GENESIS,
        "notary",
        "id/notary1",
        n_reg,
        l2_gen_op,
        predecessor_log_id=l1_id,
        predecessor_terminal_denials_root=denials_l1,
    )
    l2_cp1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": denials_l1,
        "genesis": GENESIS,
        "genesis_seal_outpoint": l2_gen_op,
        "issuer": n_pin,
        "log_id": l2_id,
        "network": "main",
        "next_log_policy": k_seal["owner_pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l1_id,
        "predecessor_terminal_denials_root": denials_l1,
        "prev_log_outpoint": l2_gen_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    l2_cp1_env = sl.sign_envelope(l2_cp1_p, [k_notary["sk"]])
    tx_l2_1 = h32("tx-l2-1")

    # L1_zombie: post-terminal zombie L1 checkpoint spending tx_l2_1:1!
    # Wipes denials_root -> SMT_EMPTY_ROOT AND includes L1#1 in checkpoints_root=00*32 (garbage)!
    # Wait: for ticket admission of act_env (in L1#1), make L1_zombie commit BOTH act_env in its own
    # batch_root OR keep checkpoints_root = 00*32 so L1#1 is NOT provably an ancestor for Mode 2/3!
    # Even simpler: include act_env in L1_zombie's batch_root directly, while wiping target X's revocation!
    z_broot, z_bproofs = sl.build_merkle_tree([d_act])
    l1_zombie_p = {
        "batch_count": 1,
        "batch_root": z_broot,
        "checkpoints_root": "00" * 32,  # breaks Mode 2 & Mode 3 ancestry proofs for L1#1!
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,  # WIPED revocation of artifact X!
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "issuer": n_pin,
        "log_id": l1_id,
        "network": "main",
        "next_log_policy": k_seal["owner_pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": "ff" * 32,  # bogus prev_checkpoint_id!
        "prev_log_outpoint": {"txid": tx_l2_1, "vout": 1},
        "role": "notary",
        "seq": 4,  # 4 hops back: tx_l2_1(3) -> tx_l1_2(2) -> tx_l1_1(1) -> gen_op!
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    l1_zombie_env = sl.sign_envelope(l1_zombie_p, [k_notary["sk"]])
    tx_l1_zombie = h32("tx-l1-zombie")

    # Build chain with tx_l1_1 -> tx_l1_2 -> tx_l2_1 -> tx_l1_zombie
    fund_tx = h32("fund-tx-a")
    add_tx(ch, fund_tx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 2000, "spent_by_txid": gen_tx}})
    add_tx(ch, gen_tx, 749000, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l1_1}}, inputs=[w_input(fund_tx, 0, k_seal)])
    add_tx(
        ch, tx_l1_1, 749100,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l1_2}},
        inputs=[w_input(gen_tx, 0, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l1_cp1_env)).hex(),
    )
    add_tx(
        ch, tx_l1_2, 749200,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l2_1}},
        inputs=[w_input(tx_l1_1, 1, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l1_cp2_env)).hex(),
    )
    add_tx(
        ch, tx_l2_1, 749300,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l1_zombie}},
        inputs=[w_input(tx_l1_2, 1, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l2_cp1_env)).hex(),
    )
    add_tx(
        ch, tx_l1_zombie, 749400,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(tx_l2_1, 1, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l1_zombie_env)).hex(),
    )

    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    cv = ChainView(ch)

    print("=== PART A: Post-Terminal Zombie L1 Checkpoint on L2's UTXO Chain ===")

    # A1. Cold verifier ADMITS L1_zombie!
    j_cold = FencedJournal(h32("j-cold"), chain_scope=("main", GENESIS))
    res_cold = v.verify_log_checkpoint(l1_zombie_env, tx_l1_zombie, cv, journal=j_cold)
    print(f"A1. Cold verify_log_checkpoint(L1_zombie): verdict={res_cold.verdict} refusal={res_cold.refusal_code} details.seq={res_cold.details.get('seq')} terminal={res_cold.details.get('terminal')}")
    assert res_cold.verdict == "ADMIT", res_cold
    assert j_cold.log_heads[l1_id]["max_seq"] == 4 and j_cold.log_heads[l1_id]["terminal"] is False

    # A2. Stateful verifier that ALREADY verified L2#1 with predecessor_chain=[L1#2] STILL ADMITS L1_zombie!
    # (Because _authenticate_predecessor_chain calls verify_log_checkpoint(L1#2, is_head=False), never persisting L1#2!)
    ch_before_z = copy.deepcopy(ch)
    del ch_before_z["txs"][tx_l1_zombie]
    ch_before_z["txs"][tx_l2_1]["outputs"]["1"].pop("spent_by_txid", None)
    j_stateful = FencedJournal(h32("j-stateful"), chain_scope=("main", GENESIS))
    res_l2 = v.verify_log_checkpoint(
        l2_cp1_env, tx_l2_1, ChainView(ch_before_z),
        predecessor_chain=[{"checkpoint": l1_cp2_env, "checkpoint_txid": tx_l1_2}],
        journal=j_stateful,
    )
    assert res_l2.verdict == "ADMIT", res_l2
    print(f"A2a. Stateful verifier authenticated L2#1 via predecessor_chain=[L1#2]: verdict={res_l2.verdict}, L1 in journal.log_heads={l1_id in j_stateful.log_heads}")
    res_stateful_z = v.verify_log_checkpoint(l1_zombie_env, tx_l1_zombie, cv, journal=j_stateful)
    print(f"A2b. Same stateful verifier then sees L1_zombie: verdict={res_stateful_z.verdict} refusal={res_stateful_z.refusal_code}")
    assert res_stateful_z.verdict == "ADMIT", res_stateful_z

    # A3. Gatekeeper pinned to expected_log_id=L1 ADMITS the REVOKED artifact X!
    gk_policy = {
        "allow_reinstatement": False,
        "mode": "hardened",
        "quorum_m": 1,
        "require_release": False,
        "required_claims": ["reproducible-build/v1"],
        "trusted_notaries": [{"log_id": l1_id, "notary_pin": n_name_pin}],
    }
    ticket = {
        "artifact_identity": art_id,
        "genesis": GENESIS,
        "network": "main",
        "notarizations": [
            {
                "act_smt_proof": smt_empty_proof(act_key),
                "batch_proof": z_bproofs[d_act],
                "checkpoint": l1_zombie_env,
                "checkpoint_txid": tx_l1_zombie,
                "notary_act": act_env,
                "target_smt_proof": smt_empty_proof(target_key),
            }
        ],
        "target_sha256": target_id,
        "type": "seallink-ticket/1",
    }
    res_gk = v.verify_artifact_ticket(ticket, gk_policy, cv, journal=FencedJournal(h32("j-gk"), chain_scope=("main", GENESIS)))
    print(f"A3. Hardened Gatekeeper pinned to L1 on REVOKED artifact X via L1_zombie: verdict={res_gk.verdict} refusal={res_gk.refusal_code}")
    assert res_gk.verdict == "ADMIT", res_gk

    # A4. ALL THREE fraud proof modes REFUSE against L1_zombie!
    # Mode 2 (revocation_omission): L1#1 -> L1_zombie fails because L1#1 is NOT in L1_zombie.checkpoints_root (00*32)
    f_mode2 = {
        "batch_proof": b1_proofs[d_rev],
        "checkpoints_proof": {"hashes": [h32("dummy")], "leaf_index": 0, "tree_size": 3},
        "cp_a": l1_cp1_env,
        "cp_a_txid": tx_l1_1,
        "cp_b": l1_zombie_env,
        "cp_b_txid": tx_l1_zombie,
        "fraud_mode": "revocation_omission",
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "log_id": l1_id,
        "network": "main",
        "revocation": rev_env,
        "role": "notary",
        "smt_proof": smt_empty_proof(target_key),
        "type": "seallink-log-fraud/1",
    }
    r_m2 = v.verify_log_fraud(f_mode2, cv)
    print(f"A4a. Fraud Mode 2 (revocation_omission L1#1 -> L1_zombie): verdict={r_m2.verdict} refusal={r_m2.refusal_code}")
    assert (r_m2.verdict, r_m2.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_m2

    # Mode 3 (illegal_reversion): L1#1 -> L1_zombie also fails because L1#1 is NOT in L1_zombie.checkpoints_root
    f_mode3 = {
        "checkpoints_proof": {"hashes": [h32("dummy")], "leaf_index": 0, "tree_size": 3},
        "cp_a": l1_cp1_env,
        "cp_a_txid": tx_l1_1,
        "cp_b": l1_zombie_env,
        "cp_b_txid": tx_l1_zombie,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "log_id": l1_id,
        "network": "main",
        "rec_a": rev_env,
        "role": "notary",
        "smt_proof_a": smt_rev_l1,
        "smt_proof_b": smt_empty_proof(target_key),
        "type": "seallink-log-fraud/1",
    }
    r_m3 = v.verify_log_fraud(f_mode3, cv)
    print(f"A4b. Fraud Mode 3 (illegal_reversion L1#1 -> L1_zombie): verdict={r_m3.verdict} refusal={r_m3.refusal_code}")
    assert (r_m3.verdict, r_m3.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_m3

    # Mode 4 (invalid_checkpoint_chain):
    #   Attempt 1: cp_prev = L1#2 (terminal=True) -> fails prev_log_outpoint != {tx_l1_2, 1}!
    #   Attempt 2: cp_prev = L2#1 (actual UTXO parent tx_l2_1) -> fails _auth_cp because L2 != L1!
    f_mode4_a = {
        "cp_next": l1_zombie_env,
        "cp_next_txid": tx_l1_zombie,
        "cp_prev": l1_cp2_env,
        "cp_prev_txid": tx_l1_2,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "log_id": l1_id,
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    r_m4a = v.verify_log_fraud(f_mode4_a, cv)
    print(f"A4c. Fraud Mode 4 (cp_prev=L1#2 terminal -> L1_zombie): verdict={r_m4a.verdict} refusal={r_m4a.refusal_code}")
    assert (r_m4a.verdict, r_m4a.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_m4a

    f_mode4_b = {
        "cp_next": l1_zombie_env,
        "cp_next_txid": tx_l1_zombie,
        "cp_prev": l2_cp1_env,
        "cp_prev_txid": tx_l2_1,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "log_id": l1_id,
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    r_m4b = v.verify_log_fraud(f_mode4_b, cv)
    print(f"A4d. Fraud Mode 4 (cp_prev=L2#1 actual parent -> L1_zombie): verdict={r_m4b.verdict} refusal={r_m4b.refusal_code}")
    assert (r_m4b.verdict, r_m4b.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_m4b

    # ------------------------------------------------------------------
    # PART B: _verify_state_record_inclusion_height omits checkpoints_proof
    #         against pred_term.checkpoints_root when icp.log_id != tcp.log_id!
    # ------------------------------------------------------------------
    print("\n=== PART B: Cross-Handover StateRecordInclusion Ancestry Bypass ===")
    ch_b = copy.deepcopy(ch)
    # Build a release log R1 -> R2 with R1_zombie injected ON R2's chain AFTER R1#2 (terminal=True)!
    r_gen_tx = h32("r1-genesis-tx")
    r_gen_op = {"txid": r_gen_tx, "vout": 0}
    r1_id = sl.compute_log_id("main", GENESIS, "release", "id/notary1", n_reg, r_gen_op)

    rel_p = {
        "artifact_identity": art_id,
        "genesis": GENESIS,
        "issuer": r_pin,
        "lifecycle": "log_tracked",
        "log_id": r1_id,
        "network": "main",
        "product_id": "acme/widget",
        "release_seq": 1,
        "released_at": ch_b["now"] - 100000,
        "target_sha256": target_id,
        "type": "seallink-release/1",
        "version_str": "1.0.0",
    }
    rel_env = sl.sign_envelope(rel_p, [k_rel_role["sk"]])
    rel_id = sl.object_id(rel_p)
    rel_key = f"rel:{rel_id}|*"

    rel_rev_p = {
        "denial_key": rel_key,
        "genesis": GENESIS,
        "issued_at": ch_b["now"] - 95000,
        "issuer": r_pin,
        "log_id": r1_id,
        "network": "main",
        "reason_code": "compromised",
        "role": "release",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    rel_rev_env = sl.sign_envelope(rel_rev_p, [k_rel_role["sk"]])
    rel_rev_ca = sl.content_addr(rel_rev_env)

    # Reinstatement placed ONLY inside post-terminal R1_zombie (NEVER in R1#1 or R1#2!)
    rel_rein_p = {
        "denial_key": rel_key,
        "genesis": GENESIS,
        "issued_at": ch_b["now"] - 50000,
        "issuer": r_pin,
        "log_id": r1_id,
        "network": "main",
        "prev_record_id": rel_rev_ca,
        "reason_code": "false_positive",
        "role": "release",
        "state_seq": 2,
        "type": "seallink-log-reinstatement/1",
    }
    rel_rein_env = sl.sign_envelope(rel_rein_p, [k_rel_role["sk"]])
    rel_rein_ca = sl.content_addr(rel_rein_env)

    d_rel = sl.log_entry_digest(0x01, sl.content_addr(rel_env))
    d_rrev = sl.log_entry_digest(0x02, rel_rev_ca)
    d_rrein = sl.log_entry_digest(0x03, rel_rein_ca)
    rb1_root, rb1_proofs = sl.build_merkle_tree([d_rel, d_rrev])
    r_denials_rev, _ = smt_single(rel_key, rel_rev_ca)
    r_denials_rein, smt_rein = smt_single(rel_key, rel_rein_ca)

    r1_cp1_p = {
        "batch_count": 2, "batch_root": rb1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 2, "denials_root": r_denials_rev,
        "genesis": GENESIS, "genesis_seal_outpoint": r_gen_op, "issuer": r_pin,
        "log_id": r1_id, "network": "main", "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1,
        "prev_log_outpoint": r_gen_op, "role": "release", "seq": 1, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    r1_cp1_env = sl.sign_envelope(r1_cp1_p, [k_rel_role["sk"]])
    r1_cp1_sid = sl.checkpoint_state_id(r1_cp1_p)
    tx_r1_1 = h32("tx-r1-1")

    r1_cp2_leaves = [sl.ckpt_leaf(1, r1_cp1_sid)]
    r1_cp2_croot = sl.rfc9162_mth(r1_cp2_leaves).hex()
    r1_cp2_cproof = sl.rfc9162_inclusion_proof(r1_cp2_leaves, 0)
    r1_cp2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": r1_cp2_croot,
        "cumulative_entries_count": 2, "denials_root": r_denials_rev,
        "genesis": GENESIS, "genesis_seal_outpoint": r_gen_op,
        "handover_next_policy": k_seal["owner_pol"], "handover_next_vout": 1,
        "issuer": r_pin, "log_id": r1_id, "network": "main",
        "prev_checkpoint_id": r1_cp1_sid, "prev_log_outpoint": {"txid": tx_r1_1, "vout": 1},
        "role": "release", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    r1_cp2_env = sl.sign_envelope(r1_cp2_p, [k_rel_role["sk"]])
    tx_r1_2 = h32("tx-r1-2")

    r2_gen_op = {"txid": tx_r1_2, "vout": 1}
    r2_id = sl.compute_log_id(
        "main", GENESIS, "release", "id/notary1", n_reg, r2_gen_op,
        predecessor_log_id=r1_id, predecessor_terminal_denials_root=r_denials_rev,
    )
    r2_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": r_denials_rev,
        "genesis": GENESIS, "genesis_seal_outpoint": r2_gen_op, "issuer": r_pin,
        "log_id": r2_id, "network": "main", "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1,
        "predecessor_log_id": r1_id, "predecessor_terminal_denials_root": r_denials_rev,
        "prev_log_outpoint": r2_gen_op, "role": "release", "seq": 1, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    r2_cp1_env = sl.sign_envelope(r2_cp1_p, [k_rel_role["sk"]])
    tx_r2_1 = h32("tx-r2-1")

    # R1_zombie (seq=4, log_id=R1, post-terminal, NOT in R1#2.checkpoints_root!) holds rel_rein_env in batch_root
    rz_root, rz_proofs = sl.build_merkle_tree([d_rrein])
    r1_zombie_p = {
        "batch_count": 1, "batch_root": rz_root, "checkpoints_root": "00" * 32,
        "cumulative_entries_count": 3, "denials_root": r_denials_rein,
        "genesis": GENESIS, "genesis_seal_outpoint": r_gen_op, "issuer": r_pin,
        "log_id": r1_id, "network": "main", "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1,
        "prev_checkpoint_id": "ee" * 32, "prev_log_outpoint": {"txid": tx_r2_1, "vout": 1},
        "role": "release", "seq": 4, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    r1_zombie_env = sl.sign_envelope(r1_zombie_p, [k_rel_role["sk"]])
    tx_r1_zombie = h32("tx-r1-zombie")

    # R2#3 (seq=3) spends tx_r1_zombie:1 directly (UTXO walk: tx_r1_zombie -> tx_r2_1 -> tx_r1_2:1 = r2_gen_op!)
    r2_cp3_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": h32("r2-cp3-croot"),
        "cumulative_entries_count": 0, "denials_root": r_denials_rein,
        "genesis": GENESIS, "genesis_seal_outpoint": r2_gen_op, "issuer": r_pin,
        "log_id": r2_id, "network": "main", "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1,
        "predecessor_log_id": r1_id,
        "prev_checkpoint_id": h32("r2-cp2-sid"), "prev_log_outpoint": {"txid": tx_r1_zombie, "vout": 1},
        "role": "release", "seq": 3, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    r2_cp3_env = sl.sign_envelope(r2_cp3_p, [k_rel_role["sk"]])
    tx_r2_3 = h32("tx-r2-3")

    r_fund_tx = h32("fund-tx-b")
    add_tx(ch_b, r_fund_tx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 2000, "spent_by_txid": r_gen_tx}})
    add_tx(ch_b, r_gen_tx, 749000, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_r1_1}}, inputs=[w_input(r_fund_tx, 0, k_seal)])
    add_tx(
        ch_b, tx_r1_1, 749100,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_r1_2}},
        inputs=[w_input(r_gen_tx, 0, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(r1_cp1_env)).hex(),
    )
    add_tx(
        ch_b, tx_r1_2, 749200,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_r2_1}},
        inputs=[w_input(tx_r1_1, 1, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(r1_cp2_env)).hex(),
    )
    add_tx(
        ch_b, tx_r2_1, 749300,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_r1_zombie}},
        inputs=[w_input(tx_r1_2, 1, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(r2_cp1_env)).hex(),
    )
    add_tx(
        ch_b, tx_r1_zombie, 749400,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_r2_3}},
        inputs=[w_input(tx_r2_1, 1, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(r1_zombie_env)).hex(),
    )
    add_tx(
        ch_b, tx_r2_3, 749500,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(tx_r1_zombie, 1, k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(r2_cp3_env)).hex(),
    )

    # Supply state_record_inclusion pointing to R1_zombie with NO checkpoints_proof at all!
    log_ctx = {
        "batch_proof": rb1_proofs[d_rel],
        "checkpoint": r1_cp1_env,
        "checkpoint_txid": tx_r1_1,
        "checkpoints_proof": r1_cp2_cproof,
        "head_checkpoint": r2_cp3_env,
        "head_checkpoint_txid": tx_r2_3,
        "predecessor_chain": [{"checkpoint": r1_cp2_env, "checkpoint_txid": tx_r1_2}],
        "smt_proof": smt_rein,
        "state_record": rel_rein_env,
        "state_record_inclusion": {
            "batch_proof": rz_proofs[d_rrein],
            "checkpoint": r1_zombie_env,
            "checkpoint_txid": tx_r1_zombie,
            # Notice: checkpoints_proof OMITTED, and R1_zombie (seq=4) > R1#2 (terminal seq=2)!
        },
    }
    r_b = v.verify_release(
        rel_env, ChainView(ch_b), log_ctx=log_ctx,
        journal=FencedJournal(h32("j-b"), chain_scope=("main", GENESIS)),
        allow_reinstatement=True, expected_log_id=r1_id,
    )
    print(f"B1. verify_release with R1_zombie (seq=4 > R1#2 terminal seq=2, NO checkpoints_proof) as state_record_inclusion: verdict={r_b.verdict} refusal={r_b.refusal_code}")
    assert r_b.verdict == "ADMIT", r_b

    print("\nPOC 05 CONFIRMED: 0x14 handover zombie admission, total fraud immunity (Modes 2/3/4), & StateRecordInclusion ancestry bypass reproduced!")


if __name__ == "__main__":
    main()
