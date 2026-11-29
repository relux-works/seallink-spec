"""PoC-05 (BLOCKER): Mode 2 `revocation_omission` uses `<` instead of `<=` on state_seq — dishonest operator commits LogRevocation(state_seq=2) in batch_root and LogReinstatement(state_seq=2) in denials_root, keeping revoked item ADMITTED while evading ALL 3 fraud modes."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    chain_d = H.make_chain()
    issuer = H.register_actor(chain_d, "id/equiv-issuer", "eq-owner", {"cred": H.kp("eq-cred")})
    subj_key = H.kp("eq-subj")["xonly"]
    log = H.LogBuilder(chain_d, issuer, "cred", label="eq-log")

    cred = H.make_credential(issuer, {"key": subj_key, "mode": "key"}, lifecycle="log_tracked", log_id=log.log_id)
    cred_id = sl.object_id(cred["payload"])
    dk = f"cred:{cred_id}|*"

    # 1. cp_1 issues cred and revokes it at state_seq = 1
    rev1 = log.make_revocation(dk, state_seq=1)
    log.denials_kv[dk] = sl.content_addr(rev1)
    cp1, tx1, bp1 = log.append_checkpoint(height=749200, batch_entries=[(0x01, cred), (0x02, rev1)])
    kv1 = dict(log.denials_kv)

    # 2. cp_2 commits a SECOND revocation rev2 (state_seq = 2) in batch_root (0x02),
    #    while putting a validly-signed REINSTATEMENT reinst2 at the EXACT SAME state_seq = 2 in denials_root!
    rev2 = log.make_revocation(dk, state_seq=2, prev_record_id=sl.content_addr(rev1), reason_code="fraud.confirmed")
    reinst2 = log.make_reinstatement(dk, state_seq=2, prev_record_id=sl.content_addr(rev1), reason_code="secret.unrevoke")
    assert sl.content_addr(rev2) != sl.content_addr(reinst2)
    log.denials_kv[dk] = sl.content_addr(reinst2)
    cp2, tx2, bp2 = log.append_checkpoint(height=749210, batch_entries=[(0x02, rev2)])
    kv2 = dict(log.denials_kv)

    chain = sv.ChainView(chain_d)
    verifier = H.make_verifier()

    # 3. Verifier ADMITS cred against cp_2 (reinstated despite rev2 at state_seq=2 in cp_2.batch_root!)
    cpr_1_in_2 = sl.rfc9162_inclusion_proof(log.ckpt_leaves[:1], 0)
    res_cred = verifier.verify_credential(
        cred, None, chain, journal=H.make_journal("poc05-cred"),
        log_ctx={
            "checkpoint": cp1, "checkpoint_txid": tx1,
            "batch_proof": bp1[sl.log_entry_digest(0x01, sl.content_addr(cred))],
            "head_checkpoint": cp2, "head_checkpoint_txid": tx2,
            "checkpoints_proof": cpr_1_in_2,
            "smt_proof": sl.smt_prove(kv2, dk),
            "state_record": reinst2,
        },
    )
    print("Credential verdict against cp_2 (rev2 in batch_root, reinst2 at SAME state_seq=2 in denials_root):", res_cred)
    assert res_cred.verdict == "ADMIT"

    # 4. ALL 3 FRAUD MODES FAIL TO CLOSE THE DISHONEST LOG!
    j_aud = H.make_journal("poc05-aud")
    # Mode 2 (revocation_omission): rev2 (state_seq=2) vs rec_b=reinst2 (state_seq=2) -> 2 < 2 is False!
    m2 = {
        "batch_proof": bp2[sl.log_entry_digest(0x02, sl.content_addr(rev2))],
        "cp_a": cp2, "cp_a_txid": tx2,
        "cp_b": cp2, "cp_b_txid": tx2,
        "fraud_mode": "revocation_omission",
        "genesis": H.GENESIS_MAIN, "genesis_seal_outpoint": log.gen_op,
        "log_id": log.log_id, "network": "main",
        "rec_b": reinst2,
        "revocation": rev2,
        "role": "cred",
        "smt_proof": sl.smt_prove(kv2, dk),
        "type": "seallink-log-fraud/1",
    }
    r_m2 = verifier.verify_log_fraud(m2, chain, journal=j_aud)
    print("Mode 2 (revocation_omission same state_seq=2):", r_m2)
    assert r_m2.verdict == "REFUSE" and r_m2.refusal_code == "CHAIN_FRAME_INVALID"

    # Mode 3 (illegal_reversion): rev1 (state_seq=1) -> reinst2 (state_seq=2, prev_record_id=content_addr(rev1)) -> valid transition!
    m3 = {
        "checkpoints_proof": cpr_1_in_2,
        "cp_a": cp1, "cp_a_txid": tx1,
        "cp_b": cp2, "cp_b_txid": tx2,
        "fraud_mode": "illegal_reversion",
        "genesis": H.GENESIS_MAIN, "genesis_seal_outpoint": log.gen_op,
        "log_id": log.log_id, "network": "main",
        "rec_a": rev1, "rec_b": reinst2,
        "role": "cred",
        "smt_proof_a": sl.smt_prove(kv1, dk),
        "smt_proof_b": sl.smt_prove(kv2, dk),
        "type": "seallink-log-fraud/1",
    }
    r_m3 = verifier.verify_log_fraud(m3, chain, journal=j_aud)
    print("Mode 3 (illegal_reversion cp_1->cp_2):", r_m3)
    assert r_m3.verdict == "REFUSE" and r_m3.refusal_code == "CHAIN_FRAME_INVALID"

    # Mode 4 (invalid_checkpoint_chain): checkpoint chain is valid!
    m4 = {
        "cp_next": cp2, "cp_next_txid": tx2,
        "cp_prev": cp1, "cp_prev_txid": tx1,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": H.GENESIS_MAIN, "genesis_seal_outpoint": log.gen_op,
        "log_id": log.log_id, "network": "main", "peaks": [], "role": "cred",
        "type": "seallink-log-fraud/1",
    }
    r_m4 = verifier.verify_log_fraud(m4, chain, journal=j_aud)
    print("Mode 4 (invalid_checkpoint_chain cp_1->cp_2):", r_m4)
    assert r_m4.verdict == "REFUSE" and r_m4.refusal_code == "CHAIN_FRAME_INVALID"
    assert not j_aud.closures
    print("POC-05 CONFIRMED: Same-state_seq revocation/reinstatement equivocation kept item ADMITTED and evaded ALL 3 fraud modes!")


if __name__ == "__main__":
    main()
