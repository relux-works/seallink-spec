"""PoC-03 (BLOCKER): _auth_cp in verify_log_fraud never verifies prev_log_outpoint spend or 0x14 UTXO chain — hot-key-only attacker permanently kills honest log (defeating HSM log_seal separation & Mode 1 retirement)."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    chain_d = H.make_chain()
    notary = H.register_actor(chain_d, "id/hsm-notary", "hsm-owner", {"notary": H.kp("hsm-hot-notary")})
    log = H.LogBuilder(chain_d, notary, "notary", label="hsm-log")

    # 1. Honest operator issues act_early at height 749200 using cold HSM log_seal
    act_early = H.make_notary_act(
        notary, artifact_digest=H.h32("early-good-artifact"),
        claims=[{"claim_id": "audit/safe", "verdict": "pass"}],
        lifecycle="log_tracked", log_id=log.log_id,
    )
    cp1, tx1, bp1 = log.append_checkpoint(height=749200, batch_entries=[(0x01, act_early)])
    cp2, tx2, _ = log.append_checkpoint(height=749210)

    # 2. At height 749300, attacker steals ONLY the hot link.notary BIP-340 key.
    #    Attacker has ZERO access to the cold HSM log_seal UTXO (tx2, 1) or genesis_seal_outpoint!
    #    Attacker spends their OWN unrelated UTXO to anchor a malformed seq=1 cp_fake claiming log.log_id.
    attacker_coin_tx = H.h32("attacker-own-coin")
    attacker_pol = {"kind": "key", "pk": H.kp("attacker-coin-key")["comp"]}
    chain_d["txs"][attacker_coin_tx] = {
        "block_hash": H.add_block(chain_d, 749290),
        "confirmed_height": 749290,
        "inputs": [],
        "outputs": {"0": {"script_pubkey_hex": H.spk_hex(attacker_pol)}},
    }
    cp_fake_payload = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": "00" * 32,  # Deliberately invalid for seq==1!
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": H.GENESIS_MAIN,
        "genesis_seal_outpoint": copy.deepcopy(log.gen_op),
        "issuer": copy.deepcopy(notary["role_pins"]["notary"]),
        "log_id": log.log_id,
        "network": "main",
        "next_log_policy": attacker_pol,
        "next_log_vout": 1,
        "prev_log_outpoint": copy.deepcopy(log.gen_op),  # NEVER spent by decoy_tx!
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_fake = sl.sign_envelope(cp_fake_payload, [notary["role_keys"]["notary"]["sk"]])
    decoy_txid = H.h32("attacker-unchained-0x14-decoy")
    decoy_opret = sl.encode_opreturn(0x14, sl.content_addr(cp_fake)).hex()
    chain_d["txs"][decoy_txid] = {
        "block_hash": H.add_block(chain_d, 749300),
        "confirmed_height": 749300,
        "inputs": [{"prev_txid": attacker_coin_tx, "prev_vout": 0}],  # Spends attacker's coin, NOT log_seal!
        "opreturns": [{"script_pubkey_hex": decoy_opret, "value_sat": 0, "vout": 0}],
        "outputs": {
            "0": {"script_pubkey_hex": decoy_opret, "value_sat": 0},
            "1": {"script_pubkey_hex": H.spk_hex(attacker_pol)},
        },
    }
    chain_d["txs"][attacker_coin_tx]["outputs"]["0"]["spent_by_txid"] = decoy_txid

    chain = sv.ChainView(chain_d)
    verifier = H.make_verifier()
    journal = H.make_journal("poc03")

    # Sanity check: verify_log_checkpoint properly REJECTS cp_fake (did not spend prev_log_outpoint)!
    r_cp_fake = verifier.verify_log_checkpoint(cp_fake, decoy_txid, chain, journal=journal)
    print("verify_log_checkpoint on unchained decoy:", r_cp_fake)
    assert r_cp_fake.verdict == "REFUSE" and r_cp_fake.refusal_code == "CHAIN_FRAME_INVALID"

    # ATTACK: Submit cp_fake in Mode 4 invalid_checkpoint_chain fraud proof!
    fraud_unchained = {
        "cp_next": cp_fake,
        "cp_next_txid": decoy_txid,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": H.GENESIS_MAIN,
        "genesis_seal_outpoint": log.gen_op,
        "log_id": log.log_id,
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    res_fraud = verifier.verify_log_fraud(fraud_unchained, chain, journal=journal)
    print("verify_log_fraud on unchained hot-key-only decoy:", res_fraud)
    assert res_fraud.verdict == "ADMIT" and res_fraud.details.get("closure_cause") == "LOG_COMPROMISED"

    # Historical act_early from height 749200 (BEFORE key theft at 749300) is permanently destroyed!
    res_early = verifier.verify_notary_act(
        act_early, None, chain, journal=journal,
        log_ctx={
            "checkpoint": cp1, "checkpoint_txid": tx1,
            "batch_proof": bp1[sl.log_entry_digest(0x01, sl.content_addr(act_early))],
            "head_checkpoint": cp2, "head_checkpoint_txid": tx2,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(log.ckpt_leaves[:1], 0),
            "smt_proof": sl.smt_prove({}, f"act:{sl.object_id(act_early['payload'])}|*"),
        },
    )
    print("Pre-theft historical act after unchained decoy fraud:", res_early)
    assert res_early.verdict == "REFUSE" and res_early.refusal_code == "LOG_COMPROMISED"
    print("POC-03 CONFIRMED: Hot-key-only attacker with ZERO log_seal access permanently killed honest log via unchained 0x14 decoy tx!")


if __name__ == "__main__":
    main()
