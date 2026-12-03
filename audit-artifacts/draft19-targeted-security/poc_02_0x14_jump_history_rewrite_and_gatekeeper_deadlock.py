#!/usr/bin/env python3
"""
PoC 02 (BLOCKER B-03 & B-04):
  - B-03: Stateful 0x14 Reorg Jump-By-1 (`ex_head_orphaned and seq == max_seq + 1`) AND
          Normal Multi-Step Jump (`seq >= max_seq + 2`) History Rewrite, Forged/Non-Monotonic
          `cumulative_entries_count`, & `checkpoints_peaks[]` Forgery/Wipe
          (`seallink_verifier.py:9066-9153, 9238-9254`).
  - B-04: Stateful Gatekeeper (`verify_artifact_ticket`) & `predecessor_chain` Permanent
          Liveness Deadlock on ANY 2-Checkpoint Skip (`seq = 1 -> 3`) or Reorg
          (`seallink_verifier.py:9095-9106, 8359-8376, 10510-10522`; closed schemas lack `reorg_prev_*`).

Exit 0 iff ALL exploits AND controls reproduce against unmodified draft.19 (fe8cc226).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def attack_b03_reorg_jump_by_1_and_multistep_jump_history_rewrite() -> None:
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    eco = bd11._build_log_ecosystem("b03-jump", role="notary", with_4_checkpoints=True)
    lid = eco["log_id"]
    iss_sk = eco["iss_role"]["sk"]
    seal_pol = eco["seal_pol"]
    seal_spk = rm._spk_hex(seal_pol)

    # --- Control: normal non-orphaned consecutive cp_2 -> cp_3 with forged cum=999999 refuses LOG_COMPROMISED ---
    ch2 = copy.deepcopy(eco["chain_at_cp2"])
    rm.normalize_chain_fixture(ch2)
    j_ctrl = sv.FencedJournal(_h32("b03-jctrl"), chain_scope=("main", GENESIS_MAIN))
    assert v.verify_log_checkpoint(eco["cp1_env"], eco["cp1_tx"], sv.ChainView(ch2), journal=j_ctrl, is_head=False).verdict == "ADMIT"
    assert v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], sv.ChainView(ch2), journal=j_ctrl).verdict == "ADMIT"

    fake_c0 = bytes.fromhex(_h32("b03-ERASED-CP1-LEAF"))
    real_c1 = sl.ckpt_leaf(2, eco["cp2_sid"])
    forged_croot3 = sl.rfc9162_mth([fake_c0, real_c1]).hex()
    proof_c1_in_forged3 = sl.rfc9162_inclusion_proof([fake_c0, real_c1], 1)

    cp3_bad_p = copy.deepcopy(eco["cp3_env"]["payload"])
    cp3_bad_p["prev_checkpoint_id"] = _h32("b03-FORGED-PREV-ID")
    cp3_bad_p["checkpoints_root"] = forged_croot3
    cp3_bad_p["cumulative_entries_count"] = 999999
    cp3_bad_env = sl.sign_envelope(cp3_bad_p, [iss_sk])
    cp3_bad_tx = _h32("b03-cp3-bad-tx")
    f3 = sl.encode_opreturn(0x14, sl.content_addr(cp3_bad_env)).hex()

    ch3_no_reorg = copy.deepcopy(eco["chain_at_cp2"])
    ch3_no_reorg["txs"][eco["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp3_bad_tx
    ch3_no_reorg["txs"][cp3_bad_tx] = {
        "confirmed_height": ch3_no_reorg["tip_height"] + 1,
        "inputs": [rm.make_policy_input(eco["cp2_tx"], 1, seal_pol)],
        "opreturn_hex": f3,
        "outputs": {"0": {"script_pubkey_hex": f3, "value_sat": 0}, "1": {"script_pubkey_hex": seal_spk, "value_sat": 1000}},
    }
    rm.sync_chain_tip(ch3_no_reorg, ch3_no_reorg["tip_height"] + 10)
    rm.normalize_chain_fixture(ch3_no_reorg)
    r_ctrl = v.verify_log_checkpoint(cp3_bad_env, cp3_bad_tx, sv.ChainView(ch3_no_reorg), journal=j_ctrl)
    assert r_ctrl.verdict == "REFUSE" and r_ctrl.refusal_code == "LOG_COMPROMISED"

    # --- EXPLOIT 3A: 1-block reorg on cp_2 (new block_hash) -> jump-by-1 to cp3_bad_env! ---
    j_3a = sv.FencedJournal(_h32("b03-j3a"), chain_scope=("main", GENESIS_MAIN))
    assert v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], sv.ChainView(ch2), journal=j_3a).verdict == "ADMIT"
    old_bh2 = j_3a.log_heads[lid]["block_hash"]

    ch3_reorg = copy.deepcopy(ch3_no_reorg)
    # Re-mine cp_2 in a new block_hash so ex_head_orphaned == True!
    new_bh2 = _h32("b03-remined-cp2-block")
    h2 = ch3_reorg["txs"][eco["cp2_tx"]]["confirmed_height"]
    ch3_reorg["txs"][eco["cp2_tx"]]["block_hash"] = new_bh2
    ch3_reorg["blocks"].pop(old_bh2, None)
    ch3_reorg["blocks"][new_bh2] = h2
    r_3a = v.verify_log_checkpoint(
        cp3_bad_env, cp3_bad_tx, sv.ChainView(ch3_reorg), journal=j_3a,
        reorg_prev_checkpoint=eco["cp2_env"],
        reorg_prev_checkpoint_txid=eco["cp2_tx"],
        reorg_prev_checkpoints_proof=proof_c1_in_forged3,
    )
    lh_3a = j_3a.log_heads[lid]

    # --- EXPLOIT 3B: Normal NON-reorg multi-step jump (seq=2 -> seq=4) erases cp_1, rolls cum 2 -> 0, wipes peaks -> []! ---
    j_3b = sv.FencedJournal(_h32("b03-j3b"), chain_scope=("main", GENESIS_MAIN))
    assert v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], sv.ChainView(ch2), journal=j_3b).verdict == "ADMIT"
    old_cum_3b = j_3b.log_heads[lid]["cumulative_entries_count"]

    real_c2 = sl.ckpt_leaf(3, eco["cp3_sid"])
    forged_leaves_3 = [fake_c0, real_c1, real_c2]  # cp_1 ERASED!
    forged_croot4 = sl.rfc9162_mth(forged_leaves_3).hex()
    proof_c1_in_forged4 = sl.rfc9162_inclusion_proof(forged_leaves_3, 1)

    cp4_bad_p = copy.deepcopy(eco["cp4_env"]["payload"])
    cp4_bad_p["terminal"] = False
    cp4_bad_p["next_log_vout"] = 1
    cp4_bad_p["next_log_policy"] = seal_pol
    cp4_bad_p["checkpoints_root"] = forged_croot4
    cp4_bad_p["cumulative_entries_count"] = 0  # Rolled backwards below old_cum_3b!
    cp4_bad_p["batch_count"] = 0
    cp4_bad_p["batch_root"] = sl.EMPTY_BATCH_ROOT
    cp4_bad_env = sl.sign_envelope(cp4_bad_p, [iss_sk])
    cp4_bad_tx = _h32("b03-cp4-bad-tx")
    f4 = sl.encode_opreturn(0x14, sl.content_addr(cp4_bad_env)).hex()

    ch4_jump = copy.deepcopy(eco["chain_at_cp3"])
    # Preserve cp_2's original block_hash so ex_head_orphaned == False (normal non-reorg jump!)
    ch4_jump["txs"][eco["cp2_tx"]]["block_hash"] = old_bh2
    ch4_jump["blocks"] = {k: val for k, val in ch4_jump.get("blocks", {}).items() if val != h2}
    ch4_jump["blocks"][old_bh2] = h2
    ch4_jump["txs"][eco["cp3_tx"]]["outputs"]["1"]["spent_by_txid"] = cp4_bad_tx
    ch4_jump["txs"][cp4_bad_tx] = {
        "confirmed_height": ch4_jump["tip_height"] + 1,
        "inputs": [rm.make_policy_input(eco["cp3_tx"], 1, seal_pol)],
        "opreturn_hex": f4,
        "outputs": {"0": {"script_pubkey_hex": f4, "value_sat": 0}, "1": {"script_pubkey_hex": seal_spk, "value_sat": 1000}},
    }
    rm.sync_chain_tip(ch4_jump, ch4_jump["tip_height"] + 10)
    rm.normalize_chain_fixture(ch4_jump)
    # Restore old_bh2 after normalize_chain_fixture
    cur_bh2 = ch4_jump["txs"][eco["cp2_tx"]]["block_hash"]
    ch4_jump["txs"][eco["cp2_tx"]]["block_hash"] = old_bh2
    ch4_jump["blocks"].pop(cur_bh2, None)
    ch4_jump["blocks"][old_bh2] = h2

    r_3b = v.verify_log_checkpoint(
        cp4_bad_env, cp4_bad_tx, sv.ChainView(ch4_jump), journal=j_3b,
        reorg_prev_checkpoint=eco["cp2_env"],
        reorg_prev_checkpoint_txid=eco["cp2_tx"],
        reorg_prev_checkpoints_proof=proof_c1_in_forged4,
    )
    lh_3b = j_3b.log_heads[lid]

    print("[B-03 - Stateful 0x14 Reorg Jump-By-1 & Multi-Step Jump History Rewrite]")
    print(f"  Control (no reorg, forged cp_3):                   {r_ctrl.verdict}/{r_ctrl.refusal_code}")
    print(f"  EXPLOIT 3A (reorg jump-by-1 cp_2->cp_3_forged):    {r_3a.verdict}, cum={lh_3a['cumulative_entries_count']}, peaks={lh_3a['checkpoints_peaks'] == [forged_croot3]}")
    print(f"  EXPLOIT 3B (non-reorg jump cp_2->cp_4_forged):     {r_3b.verdict}, cum {old_cum_3b}->{lh_3b['cumulative_entries_count']}, peaks={lh_3b['checkpoints_peaks']}")

    assert r_3a.verdict == "ADMIT" and lh_3a["cumulative_entries_count"] == 999999 and lh_3a["checkpoints_peaks"] == [forged_croot3]
    assert r_3b.verdict == "ADMIT" and lh_3b["cumulative_entries_count"] == 0 and lh_3b["checkpoints_peaks"] == []


def attack_b04_stateful_gatekeeper_2_checkpoint_skip_deadlock() -> None:
    """
    Any stateful Gatekeeper (`verify_artifact_ticket(..., journal=j)`) that observes seq=1 on
    Ticket #1 and later receives an HONEST Ticket #2 at seq=3 (2-checkpoint skip) permanently
    deadlocks with REFUSE/TICKET_PROOF_INVALID because closed ArtifactTicket schema forbids
    reorg_prev_* fields, while a cold verifier ADMITS the exact same Ticket #2!
    """
    v = sv.Tier1Verifier(enabled_modules=sv.Tier1Verifier._VALID_MODULES, enforce_schemas=True, require_jsonschema=True)
    eco = bd11._build_log_ecosystem("b04-gk", role="notary", with_4_checkpoints=True)

    # Build a minimal 1-of-1 standard Gatekeeper policy trusting eco's notary
    art = eco["art"]
    tid = eco["tid"]
    pol = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 1,
        "require_release": False,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": eco["log_id"], "notary_pin": eco["iss_pin"]}],
        "trusted_release_issuers": [],
    }

    # Ticket 1 at head=cp_1 (seq=1)
    ch1 = copy.deepcopy(eco["chain_at_cp1"])
    rm.normalize_chain_fixture(ch1)
    tkt1 = {
        "artifact_identity": art,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, eco["denial_key"]),
            "batch_proof": eco["b1_proof"],
            "checkpoint": eco["cp1_env"],
            "checkpoint_txid": eco["cp1_tx"],
            "notary_act": eco["item_env"],
            "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
        }],
        "target_sha256": tid,
        "type": "seallink-ticket/1",
    }

    # Build clean unrevoked honest cp_2 and cp_3 on top of cp_1 (seq=1 -> seq=2 -> seq=3)
    iss_sk = eco["iss_role"]["sk"]
    seal_pol = eco["seal_pol"]
    seal_spk = rm._spk_hex(seal_pol)
    ch3 = copy.deepcopy(eco["chain_at_cp1"])
    h1 = ch3["txs"][eco["cp1_tx"]]["confirmed_height"]
    cp2_clean_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.ckpt_leaf(1, eco["cp1_sid"]).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco["gen_op"],
        "issuer": eco["iss_role_pin"], "log_id": eco["log_id"], "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1,
        "prev_checkpoint_id": eco["cp1_sid"],
        "prev_log_outpoint": {"txid": eco["cp1_tx"], "vout": 1},
        "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp2_clean_env = sl.sign_envelope(cp2_clean_p, [iss_sk])
    cp2_clean_sid = sl.checkpoint_state_id(cp2_clean_p)
    cp2_clean_tx = _h32("b04-clean-cp2")
    f2c = sl.encode_opreturn(0x14, sl.content_addr(cp2_clean_env)).hex()

    leaves_clean_2 = [sl.ckpt_leaf(1, eco["cp1_sid"]), sl.ckpt_leaf(2, cp2_clean_sid)]
    cp3_clean_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves_clean_2).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": eco["gen_op"],
        "issuer": eco["iss_role_pin"], "log_id": eco["log_id"], "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1,
        "prev_checkpoint_id": cp2_clean_sid,
        "prev_log_outpoint": {"txid": cp2_clean_tx, "vout": 1},
        "role": "notary", "seq": 3, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp3_clean_env = sl.sign_envelope(cp3_clean_p, [iss_sk])
    cp3_clean_tx = _h32("b04-clean-cp3")
    f3c = sl.encode_opreturn(0x14, sl.content_addr(cp3_clean_env)).hex()

    ch3["txs"][eco["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = cp2_clean_tx
    ch3["txs"][cp2_clean_tx] = {
        "confirmed_height": h1 + 2,
        "inputs": [rm.make_policy_input(eco["cp1_tx"], 1, seal_pol)],
        "opreturn_hex": f2c,
        "outputs": {"0": {"script_pubkey_hex": f2c, "value_sat": 0}, "1": {"script_pubkey_hex": seal_spk, "spent_by_txid": cp3_clean_tx, "value_sat": 1000}},
    }
    ch3["txs"][cp3_clean_tx] = {
        "confirmed_height": h1 + 4,
        "inputs": [rm.make_policy_input(cp2_clean_tx, 1, seal_pol)],
        "opreturn_hex": f3c,
        "outputs": {"0": {"script_pubkey_hex": f3c, "value_sat": 0}, "1": {"script_pubkey_hex": seal_spk, "value_sat": 1000}},
    }
    rm.sync_chain_tip(ch3, h1 + 20)
    rm.normalize_chain_fixture(ch3)
    cp1_in_cp3 = sl.rfc9162_inclusion_proof(leaves_clean_2, 0)
    tkt2 = {
        "artifact_identity": art,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, eco["denial_key"]),
            "batch_proof": eco["b1_proof"],
            "checkpoint": eco["cp1_env"],
            "checkpoint_txid": eco["cp1_tx"],
            "checkpoints_proof": cp1_in_cp3,
            "head_checkpoint": cp3_clean_env,
            "head_checkpoint_txid": cp3_clean_tx,
            "notary_act": eco["item_env"],
            "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
        }],
        "target_sha256": tid,
        "type": "seallink-ticket/1",
    }

    j_gk = sv.FencedJournal(_h32("b04-jgk"), chain_scope=("main", GENESIS_MAIN))
    r_tkt1 = v.verify_artifact_ticket(tkt1, pol, sv.ChainView(ch1), journal=j_gk)
    r_tkt2_cold = v.verify_artifact_ticket(tkt2, pol, sv.ChainView(ch3), journal=None)
    r_tkt2_stateful = v.verify_artifact_ticket(tkt2, pol, sv.ChainView(ch3), journal=j_gk)

    # Confirm schema explicitly forbids passing reorg_prev_checkpoint in ArtifactTicket!
    tkt2_with_reorg = copy.deepcopy(tkt2)
    tkt2_with_reorg["notarizations"][0]["reorg_prev_checkpoint"] = eco["cp1_env"]
    r_tkt2_schema = v.verify_artifact_ticket(tkt2_with_reorg, pol, sv.ChainView(ch3), journal=j_gk)

    print("[B-04 - Stateful Gatekeeper Permanent Liveness Deadlock on 2-Checkpoint Skip]")
    print(f"  Control Ticket #1 (seq=1, stateful):         {r_tkt1.verdict}")
    print(f"  Control Ticket #2 (seq=3, cold verifier):    {r_tkt2_cold.verdict}")
    print(f"  DEADLOCK Ticket #2 (seq=3, stateful GK):     {r_tkt2_stateful.verdict}/{r_tkt2_stateful.refusal_code}")
    print(f"  Adding reorg_prev_checkpoint to schema:      {r_tkt2_schema.verdict}/{r_tkt2_schema.refusal_code}")

    assert r_tkt1.verdict == "ADMIT"
    assert r_tkt2_cold.verdict == "ADMIT"
    assert r_tkt2_stateful.verdict == "REFUSE" and r_tkt2_stateful.refusal_code == "TICKET_PROOF_INVALID"
    assert r_tkt2_schema.verdict == "REFUSE" and r_tkt2_schema.refusal_code == "WIRE_MEMBER"


if __name__ == "__main__":
    attack_b03_reorg_jump_by_1_and_multistep_jump_history_rewrite()
    attack_b04_stateful_gatekeeper_2_checkpoint_skip_deadlock()
    print("POC_02_REPRODUCED_OK")
