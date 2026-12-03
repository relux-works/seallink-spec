#!/usr/bin/env python3
"""PoC B-02 (BLOCKER): TrustedEpochAnchor Failures:
  (a) Untrusted presenter log_ctx["trusted_epoch_anchor"] accepted when verifier policy omits anchor
      -> bypasses log_seal, expected_log_id, LOG_COMPROMISED, and crashes on malformed anchor;
  (b) Policy-pinned TrustedEpochAnchor lacks `seq` and `terminal` -> _verify_0x14_utxo_chain
      admits post-terminal L1_zombie checkpoints and arbitrary forged seq values!

Refs:
  - tools/seallink_verifier.py:10072, 8041-8063, 8697-8703, 8765-8768, 8901-9047
  - schemas/log.schema.json:343-363

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    v = sv.Tier1Verifier(require_jsonschema=True)
    eco = bd11._build_log_ecosystem("poc-b02", role="release", with_4_checkpoints=True)
    l0 = eco["log_id"]

    # Build a valid signed release object anchored inside a rogue checkpoint `cp_evil`
    # signed ONLY with compromised link.release (no log_seal custody, fake genesis_seal_outpoint,
    # predecessor_log_id = l0, empty denials_root wiping all revocations in L0!).
    fake_gen_op = {"txid": rm._h32("poc-b02-nonexistent-gen"), "vout": 99}
    l_evil = sl.compute_log_id(
        "main", rm.GENESIS_MAIN, "release", eco["iss_name"], eco["iss_reg"], fake_gen_op,
        predecessor_log_id=l0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    art_dig = rm._h32("poc-b02-art")
    art_id = {"scheme": "sha256", "digest": art_dig}
    art_tid = sl.tagged_hash("seallink-artifact-id/1", sl.jcs_encode({"digest": art_dig, "scheme": "sha256"})).hex()
    rel_p2 = {
        "type": "seallink-release/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "issuer": eco["iss_role_pin"],
        "product_id": "acme/widget",
        "version_str": "1.0.0",
        "release_seq": 1,
        "artifact_identity": art_id,
        "target_sha256": art_tid,
        "lifecycle": "log_tracked",
        "log_id": l_evil,
        "released_at": int(eco["chain"]["now"]) - 60,
    }
    rel_env2 = sl.sign_envelope(rel_p2, [eco["iss_role"]["sk"]])
    rel_leaf2 = sl.log_entry_digest(0x01, sl.content_addr(rel_env2))
    batch_root2, batch_pfs2 = sl.build_merkle_tree([rel_leaf2])

    att_k = rm._kp("poc-b02-att-utxo")
    att_pol = {"kind": "key", "pk": att_k["comp"]}
    att_spk = sl.compile_script_policy(att_pol)[0].hex()
    att_fund_tx = rm._h32("poc-b02-att-fund")
    evil_cp_tx = rm._h32("poc-b02-evil-cp-tx")

    cp_evil_p = {
        "type": "seallink-log-checkpoint/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "role": "release",
        "issuer": eco["iss_role_pin"],
        "log_id": l_evil,
        "genesis_seal_outpoint": fake_gen_op,
        "predecessor_log_id": l0,
        "seq": 2,
        "prev_checkpoint_id": rm._h32("poc-b02-fake-prev-cp"),
        "prev_log_outpoint": {"txid": att_fund_tx, "vout": 0},  # not even vout=1 or 0x14!
        "batch_count": 1,
        "batch_root": batch_root2,
        "cumulative_entries_count": 1,
        "checkpoints_root": rm._h32("poc-b02-fake-cproot"),
        "denials_root": sl.SMT_EMPTY_ROOT,
        "terminal": False,
        "next_log_vout": 1,
        "next_log_policy": att_pol,
    }
    cp_evil_env = sl.sign_envelope(cp_evil_p, [eco["iss_role"]["sk"]])
    cp_evil_ca = sl.content_addr(cp_evil_env)
    cp_evil_sid = sl.checkpoint_state_id(cp_evil_p)

    ch_dict = copy.deepcopy(eco["chain_at_cp1"])
    ch_dict["txs"][att_fund_tx] = {
        "confirmed_height": 749980,
        "outputs": {"0": {"script_pubkey_hex": att_spk, "spent_by_txid": evil_cp_tx}},
    }
    ch_dict["txs"][evil_cp_tx] = {
        "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(att_fund_tx, 0, att_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, cp_evil_ca).hex(),
        "outputs": {"1": {"script_pubkey_hex": att_spk}},
    }
    ch = sv.ChainView(rm.normalize_chain_fixture(ch_dict))

    # Journal ALREADY has L0 permanently closed as LOG_COMPROMISED!
    j = sv.FencedJournal(rm._h32("poc-b02-j"), chain_scope=("main", rm.GENESIS_MAIN))
    j.record_closure({"log_id": l0, "role": "release", "subject_kind": "log"}, "LOG_COMPROMISED", observed_at=int(ch.now))

    # Negative control: WITHOUT forged log_ctx["trusted_epoch_anchor"], presenting cp_evil refuses!
    base_log_ctx = {
        "checkpoint": cp_evil_env,
        "checkpoint_txid": evil_cp_tx,
        "batch_proof": batch_pfs2[rel_leaf2],
        "head_checkpoint": cp_evil_env,
        "head_checkpoint_txid": evil_cp_tx,
        "smt_proof": sl.smt_prove({}, f"rel:{sl.object_id(rel_p2)}|*"),
    }
    neg_res = v.verify_release(rel_env2, ch, log_ctx=base_log_ctx, journal=j, expected_log_id=l0)
    assert neg_res.verdict == "REFUSE", f"[NEG-1] Expected REFUSE without untrusted anchor, got {neg_res}"
    print(f"[NEG-1] Without presenter anchor, rogue checkpoint refused: {neg_res.verdict} {neg_res.refusal_code}")

    # Positive control 1: Presenter injects forged log_ctx["trusted_epoch_anchor"]!
    # Verifier policy has trusted_epoch_anchor=None (default), pins expected_log_id=l0, AND L0 is LOG_COMPROMISED!
    forged_anchor = {
        "log_id": l_evil,
        "issuer_name": eco["iss_name"],
        "issuer_registration": eco["iss_reg"],
        "genesis_seal_outpoint": fake_gen_op,
        "predecessor_log_id": l0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "checkpoint_txid": evil_cp_tx,
        "checkpoint_state_id": cp_evil_sid,
        "denials_root": sl.SMT_EMPTY_ROOT,
    }
    evil_log_ctx = {**base_log_ctx, "trusted_epoch_anchor": forged_anchor}
    pos1_res = v.verify_release(rel_env2, ch, log_ctx=evil_log_ctx, journal=j, expected_log_id=l0)
    assert pos1_res.verdict == "ADMIT", f"[POS-1] Expected ADMIT bypass via log_ctx anchor, got {pos1_res}"
    print(f"[POS-1] Presenter-supplied log_ctx['trusted_epoch_anchor'] BYPASSED log_seal, expected_log_id=L0, & LOG_COMPROMISED: {pos1_res.verdict}")

    # Positive control 2: Unhandled remote crash on malformed log_ctx["trusted_epoch_anchor"]
    crashed_exc: Exception | None = None
    try:
        v.verify_release(rel_env2, ch, log_ctx={**base_log_ctx, "trusted_epoch_anchor": "not-a-dict"}, journal=j)
    except AttributeError as exc:
        crashed_exc = exc
    assert crashed_exc is not None, "[POS-2] Expected AttributeError on malformed log_ctx['trusted_epoch_anchor']"
    print(f"[POS-2] Untrusted malformed log_ctx['trusted_epoch_anchor'] crashed verifier: {type(crashed_exc).__name__}: {crashed_exc}")

    # Positive control 3: Even with a LEGITIMATE policy-pinned TrustedEpochAnchor for a terminal handover
    # checkpoint (seq=1, terminal=True), _verify_0x14_utxo_chain admits an L1_zombie checkpoint at forged seq=500!
    eco_z = bd11._build_log_ecosystem("poc-b02-zombie", role="notary", with_4_checkpoints=False)
    cp1_term_p = copy.deepcopy(eco_z["cp1_env"]["payload"])
    cp1_term_p["terminal"] = True
    cp1_term_p.pop("next_log_policy", None)
    cp1_term_p.pop("next_log_vout", None)
    cp1_term_p["handover_next_policy"] = eco_z["seal_pol"]
    cp1_term_p["handover_next_vout"] = 1
    cp1_term_env = sl.sign_envelope(cp1_term_p, [eco_z["iss_role"]["sk"]])
    cp1_term_ca = sl.content_addr(cp1_term_env)
    cp1_term_sid = sl.checkpoint_state_id(cp1_term_p)

    # Legitimate policy-pinned TrustedEpochAnchor pointing to terminal cp1_term
    legit_anchor = {
        "log_id": eco_z["log_id"],
        "issuer_name": eco_z["iss_name"],
        "issuer_registration": eco_z["iss_reg"],
        "genesis_seal_outpoint": eco_z["gen_op"],
        "checkpoint_txid": eco_z["cp1_tx"],
        "checkpoint_state_id": cp1_term_sid,
        "denials_root": cp1_term_p["denials_root"],
    }
    # Attacker appends an illegal L1_zombie checkpoint with forged seq=500 directly spending (cp1_tx, 1)!
    zombie_tx = rm._h32("poc-b02-zombie-tx")
    cp_zombie_p = {
        "type": "seallink-log-checkpoint/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "role": "notary",
        "issuer": eco_z["iss_role_pin"],
        "log_id": eco_z["log_id"],
        "genesis_seal_outpoint": eco_z["gen_op"],
        "seq": 500,  # forged seq! (actual chain length from genesis is 2!)
        "prev_checkpoint_id": cp1_term_sid,
        "prev_log_outpoint": {"txid": eco_z["cp1_tx"], "vout": 1},
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "cumulative_entries_count": 1,
        "checkpoints_root": rm._h32("poc-b02-zombie-cpr"),
        "denials_root": sl.SMT_EMPTY_ROOT,
        "terminal": False,
        "next_log_vout": 1,
        "next_log_policy": eco_z["seal_pol"],
    }
    cp_zombie_env = sl.sign_envelope(cp_zombie_p, [eco_z["iss_role"]["sk"]])
    ch_z = copy.deepcopy(eco_z["chain_at_cp1"])
    ch_z["txs"][eco_z["cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, cp1_term_ca).hex()
    ch_z["txs"][eco_z["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = zombie_tx
    ch_z["txs"][zombie_tx] = {
        "confirmed_height": 749992,
        "inputs": [rm.make_policy_input(eco_z["cp1_tx"], 1, eco_z["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_zombie_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": sl.compile_script_policy(eco_z["seal_pol"])[0].hex()}},
    }
    ch_z_view = sv.ChainView(rm.normalize_chain_fixture(ch_z))

    # Negative control 2: Cold walk WITHOUT anchor rejects forged seq=500!
    neg2 = v.verify_log_checkpoint(cp_zombie_env, zombie_tx, ch_z_view)
    assert neg2.verdict == "REFUSE" and neg2.refusal_code == "CHAIN_FRAME_INVALID", neg2
    print(f"[NEG-2] Cold walk without anchor rejects forged seq=500 L1_zombie: {neg2.verdict} {neg2.refusal_code}")

    # Positive control 3: Policy-pinned TrustedEpochAnchor ADMITS post-terminal L1_zombie with forged seq=500!
    pos3 = v.verify_log_checkpoint(cp_zombie_env, zombie_tx, ch_z_view, trusted_epoch_anchor=legit_anchor)
    assert pos3.verdict == "ADMIT", f"[POS-3] Expected ADMIT of L1_zombie seq=500 under TrustedEpochAnchor, got {pos3}"
    print(f"[POS-3] Policy-pinned TrustedEpochAnchor ADMITTED post-terminal L1_zombie with forged seq=500: {pos3.verdict}")

    print("PASS: B-02 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
