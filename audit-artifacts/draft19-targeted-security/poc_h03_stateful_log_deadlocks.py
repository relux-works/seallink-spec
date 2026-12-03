#!/usr/bin/env python3
"""PoC H-03 (HIGH): Three Irrecoverable Stateful 0x14 Verifier Deadlocks + Ticket Schema Gap:
  (a) Missed >= 2 checkpoints of L1 before L1 -> L2 handover bricks stateful verifier permanently;
  (b) Warm journal handover after cold-starting from a non-genesis TrustedEpochAnchor fails CHAIN_FRAME_INVALID;
  (c) Honest RBF / re-mine of terminal handover checkpoint leaves stale handover_next_outpoint in journal.log_heads;
  (d) schemas/profile-artifact.schema.json Ticket omits reorg_prev_* fields.

Refs:
  - tools/seallink_verifier.py:8282-8346, 8359-8376, 9095-9106, 9211-9212, 9283-9301
  - schemas/profile-artifact.schema.json

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def _make_next_epoch_cp1(eco: dict, pred_lid: str, pred_cp_env: dict, pred_tx: str, tag: str, h_cp: int, *, terminal: bool = False):
    pp = pred_cp_env["payload"]
    gen_op = {"txid": pred_tx, "vout": 1}
    lid = sl.compute_log_id(
        "main", rm.GENESIS_MAIN, "notary", eco["iss_name"], eco["iss_reg"], gen_op,
        predecessor_log_id=pred_lid, predecessor_terminal_denials_root=pp["denials_root"],
    )
    cp_p: dict = {
        "type": "seallink-log-checkpoint/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "role": "notary",
        "issuer": eco["iss_role_pin"],
        "log_id": lid,
        "genesis_seal_outpoint": gen_op,
        "predecessor_log_id": pred_lid,
        "predecessor_terminal_denials_root": pp["denials_root"],
        "seq": 1,
        "prev_log_outpoint": gen_op,
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "cumulative_entries_count": 0,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": pp["denials_root"],
        "terminal": terminal,
    }
    if terminal:
        cp_p["handover_next_vout"] = 1
        cp_p["handover_next_policy"] = eco["seal_pol"]
    else:
        cp_p["next_log_vout"] = 1
        cp_p["next_log_policy"] = eco["seal_pol"]
    env = sl.sign_envelope(cp_p, [eco["iss_role"]["sk"]])
    tx = rm._h32(f"{tag}-tx")
    return lid, env, tx, h_cp


def main() -> int:
    v = sv.Tier1Verifier(require_jsonschema=True)

    # ------------------------------------------------------------------
    # (a) Missed >= 2 checkpoints of L1 (persisted seq=1, offline through seq=2,3_term -> L2_seq1)
    # ------------------------------------------------------------------
    eco_a = bd11._build_log_ecosystem("poc-h03-a", role="notary", with_4_checkpoints=True)
    # Convert cp3 to terminal handover
    cp3_term_p = copy.deepcopy(eco_a["cp3_env"]["payload"])
    cp3_term_p["terminal"] = True
    cp3_term_p.pop("next_log_policy", None)
    cp3_term_p.pop("next_log_vout", None)
    cp3_term_p["handover_next_policy"] = eco_a["seal_pol"]
    cp3_term_p["handover_next_vout"] = 1
    cp3_term_env = sl.sign_envelope(cp3_term_p, [eco_a["iss_role"]["sk"]])
    cp3_tx = eco_a["cp3_tx"]
    l2_id, l2_cp1_env, l2_cp1_tx, _ = _make_next_epoch_cp1(eco_a, eco_a["log_id"], cp3_term_env, cp3_tx, "h03a-l2", 749992)

    ch_a = copy.deepcopy(eco_a["chain_at_cp3"])
    ch_a["txs"][cp3_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_term_env)).hex()
    ch_a["txs"][cp3_tx]["outputs"]["1"]["spent_by_txid"] = l2_cp1_tx
    ch_a["txs"][l2_cp1_tx] = {
        "confirmed_height": 749992,
        "inputs": [rm.make_policy_input(cp3_tx, 1, eco_a["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": sl.compile_script_policy(eco_a["seal_pol"])[0].hex()}},
    }
    ch_a_v = sv.ChainView(rm.normalize_chain_fixture(ch_a))

    # Negative control A: Cold verifier admits L2_cp1 cleanly!
    neg_a = v.verify_log_checkpoint(l2_cp1_env, l2_cp1_tx, ch_a_v, predecessor_chain=[{"checkpoint": cp3_term_env, "checkpoint_txid": cp3_tx}])
    assert neg_a.verdict == "ADMIT", neg_a
    print(f"[NEG-A] Cold verifier admits honest L1(seq=3 term) -> L2(seq=1): {neg_a.verdict}")

    # Positive control A: Stateful verifier persisted L1 at seq=1, missed seq=2 & seq=3_term -> ALL 3 API paths fail to advance!
    j_a = sv.FencedJournal(rm._h32("poc-h03-ja"), chain_scope=("main", rm.GENESIS_MAIN))
    assert v.verify_log_checkpoint(eco_a["cp1_env"], eco_a["cp1_tx"], sv.ChainView(rm.normalize_chain_fixture(copy.deepcopy(eco_a["chain_at_cp1"]))), journal=j_a).verdict == "ADMIT"
    # Path 1: verify L2 directly with predecessor_chain=[cp3_term] -> fails line 9106 (no reorg_prev_*)!
    r_a1 = v.verify_log_checkpoint(l2_cp1_env, l2_cp1_tx, ch_a_v, journal=j_a, predecessor_chain=[{"checkpoint": cp3_term_env, "checkpoint_txid": cp3_tx}])
    # Path 2: advance L1 with is_head=True + reorg_prev_* -> fails line 9212 (vout 1 already spent by L2)!
    prf_cp1 = sl.rfc9162_inclusion_proof(eco_a["leaves_2"], 0)
    r_a2 = v.verify_log_checkpoint(cp3_term_env, cp3_tx, ch_a_v, journal=j_a, is_head=True, reorg_prev_checkpoint=eco_a["cp1_env"], reorg_prev_checkpoint_txid=eco_a["cp1_tx"], reorg_prev_checkpoints_proof=prf_cp1)
    # Path 3: verify L1 with is_head=False + reorg_prev_* -> ADMITs but does NOT persist log-head (line 9283)!
    r_a3 = v.verify_log_checkpoint(cp3_term_env, cp3_tx, ch_a_v, journal=j_a, is_head=False, reorg_prev_checkpoint=eco_a["cp1_env"], reorg_prev_checkpoint_txid=eco_a["cp1_tx"], reorg_prev_checkpoints_proof=prf_cp1)
    assert r_a1.verdict == "REFUSE" and r_a1.refusal_code == "CHAIN_FRAME_INVALID", r_a1
    assert r_a2.verdict == "REFUSE" and r_a2.refusal_code == "CHAIN_FRAME_INVALID", r_a2
    assert r_a3.verdict == "ADMIT" and j_a.log_heads[eco_a["log_id"]]["max_seq"] == 1
    print(f"[POS-A] Missed >=2 checkpoints before handover DEADLOCKED stateful verifier: path1={r_a1.refusal_code}, path2={r_a2.refusal_code}, path3_persisted_max_seq={j_a.log_heads[eco_a['log_id']]['max_seq']}")

    # ------------------------------------------------------------------
    # (b) Warm journal handover after cold-starting from non-genesis TrustedEpochAnchor (L2 -> L3 -> L4)
    # ------------------------------------------------------------------
    eco_b = bd11._build_log_ecosystem("poc-h03-b", role="notary", with_4_checkpoints=False)
    l1_p = copy.deepcopy(eco_b["cp1_env"]["payload"])
    l1_p["terminal"] = True
    l1_p.pop("next_log_policy", None); l1_p.pop("next_log_vout", None)
    l1_p["handover_next_policy"] = eco_b["seal_pol"]; l1_p["handover_next_vout"] = 1
    l1_env = sl.sign_envelope(l1_p, [eco_b["iss_role"]["sk"]])
    l1_tx = eco_b["cp1_tx"]

    l2_id, l2_env, l2_tx, _ = _make_next_epoch_cp1(eco_b, eco_b["log_id"], l1_env, l1_tx, "h03b-l2", 749988, terminal=True)
    l3_id, l3_env, l3_tx, _ = _make_next_epoch_cp1(eco_b, l2_id, l2_env, l2_tx, "h03b-l3", 749990, terminal=True)
    l4_id, l4_env, l4_tx, _ = _make_next_epoch_cp1(eco_b, l3_id, l3_env, l3_tx, "h03b-l4", 749992, terminal=False)

    spk_s = sl.compile_script_policy(eco_b["seal_pol"])[0].hex()
    ch_b = copy.deepcopy(eco_b["chain_at_cp1"])
    ch_b["txs"][l1_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l1_env)).hex()
    ch_b["txs"][l1_tx]["outputs"]["1"]["spent_by_txid"] = l2_tx
    ch_b["txs"][l2_tx] = {"confirmed_height": 749988, "inputs": [rm.make_policy_input(l1_tx, 1, eco_b["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_s, "spent_by_txid": l3_tx}}}
    ch_b["txs"][l3_tx] = {"confirmed_height": 749990, "inputs": [rm.make_policy_input(l2_tx, 1, eco_b["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l3_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_s}}}
    ch_b_at_l3 = sv.ChainView(rm.normalize_chain_fixture(copy.deepcopy(ch_b)))

    # Policy pins non-genesis TrustedEpochAnchor at L2 (predecessor_log_id = L1)
    tea_l2 = {
        "log_id": l2_id, "issuer_name": eco_b["iss_name"], "issuer_registration": eco_b["iss_reg"],
        "genesis_seal_outpoint": {"txid": l1_tx, "vout": 1}, "predecessor_log_id": eco_b["log_id"],
        "predecessor_terminal_denials_root": l1_p["denials_root"],
        "checkpoint_txid": l2_tx, "checkpoint_state_id": sl.checkpoint_state_id(l2_env["payload"]),
        "denials_root": l2_env["payload"]["denials_root"],
    }
    j_b = sv.FencedJournal(rm._h32("poc-h03-jb"), chain_scope=("main", rm.GENESIS_MAIN))
    # Verify L3 cleanly using TrustedEpochAnchor(L2) -> persisted in j_b.log_heads[L3]!
    r_l3 = v.verify_log_checkpoint(l3_env, l3_tx, ch_b_at_l3, journal=j_b, trusted_epoch_anchor=tea_l2)
    assert r_l3.verdict == "ADMIT", r_l3

    # Now L3 hands over to L4; warm verification of L4 (relying on persisted j_b.log_heads[L3] + tea_l2) FAILS!
    ch_b["txs"][l3_tx]["outputs"]["1"]["spent_by_txid"] = l4_tx
    ch_b["txs"][l4_tx] = {"confirmed_height": 749992, "inputs": [rm.make_policy_input(l3_tx, 1, eco_b["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l4_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_s}}}
    ch_b_at_l4 = sv.ChainView(rm.normalize_chain_fixture(ch_b))
    r_l4_warm = v.verify_log_checkpoint(l4_env, l4_tx, ch_b_at_l4, journal=j_b, trusted_epoch_anchor=tea_l2)
    assert r_l4_warm.verdict == "REFUSE" and r_l4_warm.refusal_code == "CHAIN_FRAME_INVALID", r_l4_warm
    print(f"[POS-B] Warm handover L3->L4 after TrustedEpochAnchor(L2) FAILED: {r_l4_warm.verdict} {r_l4_warm.refusal_code}")

    # ------------------------------------------------------------------
    # (c) Honest RBF / re-mine of terminal handover leaves stale handover_next_outpoint in journal.log_heads
    # ------------------------------------------------------------------
    eco_c = bd11._build_log_ecosystem("poc-h03-c", role="notary", with_4_checkpoints=False)
    c1_p = copy.deepcopy(eco_c["cp1_env"]["payload"])
    c1_p["terminal"] = True
    c1_p.pop("next_log_policy", None); c1_p.pop("next_log_vout", None)
    c1_p["handover_next_policy"] = eco_c["seal_pol"]; c1_p["handover_next_vout"] = 1
    c1_env = sl.sign_envelope(c1_p, [eco_c["iss_role"]["sk"]])
    tx_old = eco_c["cp1_tx"]
    ch_c_old = copy.deepcopy(eco_c["chain_at_cp1"])
    ch_c_old["txs"][tx_old]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(c1_env)).hex()
    j_c = sv.FencedJournal(rm._h32("poc-h03-jc"), chain_scope=("main", rm.GENESIS_MAIN))
    assert v.verify_log_checkpoint(c1_env, tx_old, sv.ChainView(rm.normalize_chain_fixture(ch_c_old)), journal=j_c).verdict == "ADMIT"

    # Reorg + honest RBF re-mine of identical c1_env as tx_new, followed by L2(seq=1) -> L2(seq=2)
    tx_new = rm._h32("poc-h03-c-tx-new")
    l2c_id, l2c_1_env, l2c_1_tx, _ = _make_next_epoch_cp1(eco_c, eco_c["log_id"], c1_env, tx_new, "h03c-l2-1", 749990)
    l2c_1_sid = sl.checkpoint_state_id(l2c_1_env["payload"])
    l2c_2_p = {
        **copy.deepcopy(l2c_1_env["payload"]),
        "seq": 2,
        "prev_checkpoint_id": l2c_1_sid,
        "prev_log_outpoint": {"txid": l2c_1_tx, "vout": 1},
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, l2c_1_sid)]).hex(),
    }
    l2c_2_p.pop("predecessor_terminal_denials_root", None)
    l2c_2_env = sl.sign_envelope(l2c_2_p, [eco_c["iss_role"]["sk"]])
    l2c_2_tx = rm._h32("poc-h03-c-l2-2")

    spk_c = sl.compile_script_policy(eco_c["seal_pol"])[0].hex()
    ch_c_new = copy.deepcopy(eco_c["chain_at_cp1"])
    ch_c_new["txs"].pop(tx_old, None)
    ch_c_new["txs"][eco_c["gen_op"]["txid"]]["outputs"][str(eco_c["gen_op"]["vout"])]["spent_by_txid"] = tx_new
    ch_c_new["txs"][tx_new] = {"confirmed_height": 749986, "inputs": [rm.make_policy_input(eco_c["gen_op"]["txid"], eco_c["gen_op"]["vout"], eco_c["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(c1_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_c, "spent_by_txid": l2c_1_tx}}}
    ch_c_new["txs"][l2c_1_tx] = {"confirmed_height": 749990, "inputs": [rm.make_policy_input(tx_new, 1, eco_c["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2c_1_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_c}}}
    # Step 1: Verify L2(seq=1) WITH predecessor_chain=[(c1_env, tx_new)] -> ADMITs, but fails to update j_c.log_heads[L1].handover_next_outpoint!
    r_c1 = v.verify_log_checkpoint(l2c_1_env, l2c_1_tx, sv.ChainView(rm.normalize_chain_fixture(copy.deepcopy(ch_c_new))), journal=j_c, predecessor_chain=[{"checkpoint": c1_env, "checkpoint_txid": tx_new}])
    assert r_c1.verdict == "ADMIT", r_c1
    assert j_c.log_heads[eco_c["log_id"]]["handover_next_outpoint"]["txid"] == tx_old  # STALE!
    # Step 2: Now warm verification of L2(seq=2) (without predecessor_chain) FAILS CHAIN_FRAME_INVALID!
    ch_c_new["txs"][l2c_1_tx]["outputs"]["1"]["spent_by_txid"] = l2c_2_tx
    ch_c_new["txs"][l2c_2_tx] = {"confirmed_height": 749992, "inputs": [rm.make_policy_input(l2c_1_tx, 1, eco_c["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(l2c_2_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_c}}}
    r_c2 = v.verify_log_checkpoint(l2c_2_env, l2c_2_tx, sv.ChainView(rm.normalize_chain_fixture(ch_c_new)), journal=j_c)
    assert r_c2.verdict == "REFUSE" and r_c2.refusal_code == "CHAIN_FRAME_INVALID", r_c2
    print(f"[POS-C] Honest terminal RBF left stale handover_next_outpoint ({tx_old[:12]}...) -> warm L2(seq=2) FAILED: {r_c2.refusal_code}")

    # ------------------------------------------------------------------
    # (d) Confirm seallink-ticket/1 schema omits reorg_prev_* fields
    # ------------------------------------------------------------------
    art_sch = json.loads((REPO_ROOT / "schemas/profile-artifact.schema.json").read_text(encoding="utf-8"))
    assert "reorg_prev_checkpoint" not in json.dumps(art_sch)
    print("[POS-D] schemas/profile-artifact.schema.json omits reorg_prev_checkpoint/reorg_prev_checkpoints_proof")

    print("PASS: H-03 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
