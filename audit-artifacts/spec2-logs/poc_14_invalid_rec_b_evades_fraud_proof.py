"""PoC-14 (MEDIUM): Dishonest log operator evades Mode 2 & Mode 3 fraud closure (LOG_COMPROMISED) by committing a malformed / invalid-curve-key rec_b in denials_root — wire validation rejects the fraud proof with WIRE_KEY / WIRE_SIGNATURE / WIRE_MEMBER before fraud checking runs."""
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
    notary = H.register_actor(chain_d, "id/mal-recb-notary", "mr-own", {"notary": H.kp("mr-notary")})
    log = H.LogBuilder(chain_d, notary, "notary", label="mr-log")

    act = H.make_notary_act(
        notary, artifact_digest=H.h32("pkg14"), claims=[{"claim_id": "audit/safe", "verdict": "pass"}],
        lifecycle="log_tracked", log_id=log.log_id,
    )
    dk = f"act:{sl.object_id(act['payload'])}|*"
    rev1 = log.make_revocation(dk, state_seq=1)

    # Dishonest operator puts legitimate rev1 in cp_1.batch_root (0x02),
    # BUT instead of putting rev1 in cp_1.denials_root[dk], commits a forged rec_b whose
    # signature policy contains an invalid x-only pubkey (or m > len(pks), or schema-invalid state_seq=0)!
    bad_rec_b = copy.deepcopy(rev1)
    bad_rec_b["payload"]["state_seq"] = 2
    bad_rec_b["payload"]["prev_record_id"] = sl.content_addr(rev1)
    # Invalid BIP-340 x-only key (x = p + 1, not on secp256k1 curve, passes Hex64 regex!)
    bad_pk = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    assert not sl.is_valid_xonly_pubkey(bad_pk)
    bad_rec_b["signatures"] = {
        "policy": {"m": 1, "pks": [bad_pk]},
        "sigs": [{"pk": bad_pk, "sig": "00" * 64}],
    }
    log.denials_kv[dk] = sl.content_addr(bad_rec_b)
    cp1, tx1, bp1 = log.append_checkpoint(height=749200, batch_entries=[(0x01, act), (0x02, rev1)])

    chain = sv.ChainView(chain_d)
    verifier = H.make_verifier()
    j_aud = H.make_journal("poc14")

    # Mode 2 (revocation_omission) containing bad_rec_b -> rejected at Step 9b with WIRE_KEY before fraud evaluation!
    m2 = {
        "batch_proof": bp1[sl.log_entry_digest(0x02, sl.content_addr(rev1))],
        "cp_a": cp1, "cp_a_txid": tx1,
        "cp_b": cp1, "cp_b_txid": tx1,
        "fraud_mode": "revocation_omission",
        "genesis": H.GENESIS_MAIN, "genesis_seal_outpoint": log.gen_op,
        "log_id": log.log_id, "network": "main",
        "rec_b": bad_rec_b,
        "revocation": rev1,
        "role": "notary",
        "smt_proof": sl.smt_prove(log.denials_kv, dk),
        "type": "seallink-log-fraud/1",
    }
    r_m2 = verifier.verify_log_fraud(m2, chain, journal=j_aud)
    print("Mode 2 with invalid-key rec_b committed in denials_root:", r_m2)
    assert r_m2.verdict == "REFUSE" and r_m2.refusal_code == "WIRE_KEY"

    # Mode 3 (illegal_reversion genesis seq==1) containing bad_rec_b -> also rejected with WIRE_KEY!
    m3 = {
        "cp_b": cp1, "cp_b_txid": tx1,
        "fraud_mode": "illegal_reversion",
        "genesis": H.GENESIS_MAIN, "genesis_seal_outpoint": log.gen_op,
        "log_id": log.log_id, "network": "main",
        "rec_b": bad_rec_b,
        "role": "notary",
        "smt_proof_b": sl.smt_prove(log.denials_kv, dk),
        "type": "seallink-log-fraud/1",
    }
    r_m3 = verifier.verify_log_fraud(m3, chain, journal=j_aud)
    print("Mode 3 genesis with invalid-key rec_b committed in denials_root:", r_m3)
    assert r_m3.verdict == "REFUSE" and r_m3.refusal_code == "WIRE_KEY"
    assert not j_aud.closures

    # Variant 2: rec_b has valid curve key but invalid ThresholdPolicy (m=2, len(pks)=1) -> WIRE_SIGNATURE!
    bad_rec_b2 = copy.deepcopy(bad_rec_b)
    valid_pk = H.kp("valid-k")["xonly"]
    bad_rec_b2["signatures"] = {"policy": {"m": 2, "pks": [valid_pk]}, "sigs": [{"pk": valid_pk, "sig": "00" * 64}]}
    m3_v2 = copy.deepcopy(m3)
    m3_v2["rec_b"] = bad_rec_b2
    r_m3_v2 = verifier.verify_log_fraud(m3_v2, chain, journal=j_aud)
    print("Mode 3 with m>len(pks) rec_b:", r_m3_v2)
    assert r_m3_v2.verdict == "REFUSE" and r_m3_v2.refusal_code == "WIRE_SIGNATURE"

    print("POC-14 CONFIRMED: Malformed / invalid-key rec_b in denials_root causes Step 8/9b to reject Mode 2 & Mode 3 fraud proofs before closing the dishonest log!")


if __name__ == "__main__":
    main()
