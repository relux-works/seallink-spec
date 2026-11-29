"""PoC-16 (LOW / Spec<->Code Mismatch): verify_notary_act contract-ruling with disclosed_clause_indices >= len(contract.clause_commitments) returns WIRE_INTEGER instead of SPEC-05 §5 mandated CONTRACT_TERMS_MISMATCH."""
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
    notary = H.register_actor(chain_d, "id/arb-notary", "an-own", {"notary": H.kp("an-notary")})
    p1_kp = H.kp("cr-p1")
    p2_kp = H.kp("cr-p2")

    # Contract with exactly 1 clause (valid index = 0 only)
    contract_obj = {
        "clause_commitments": [sl.clause_commit(H.h32("cr-salt0"), {"text": "Clause 0"})],
        "contract_salt": H.h32("cr-csalt"),
        "genesis": H.GENESIS_MAIN,
        "network": "main",
        "parties": [
            {"party_id": "p1", "role": "seller", "signing_policy": {"m": 1, "pks": [p1_kp["xonly"]]}},
            {"party_id": "p2", "role": "buyer", "signing_policy": {"m": 1, "pks": [p2_kp["xonly"]]}},
        ],
        "profile": "trade/v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    cid = sl.object_id(contract_obj)

    # contract-ruling referencing out-of-bounds clause index 5 (>= len(clause_commitments)==1)
    ruling_payload = {
        "act_kind": "contract-ruling",
        "attested_at": H.BASE_NOW - 500,
        "details": {
            "contract_id": cid,
            "disclosed_clause_indices": [0, 5],
            "kind": "contract-ruling",
            "outcome": "terminated",
            "ruling_sha256": H.h32("ruling-doc"),
        },
        "genesis": H.GENESIS_MAIN,
        "lifecycle": "eternal",
        "network": "main",
        "notary": copy.deepcopy(notary["role_pins"]["notary"]),
        "target_sha256": cid,
        "tip_hash": chain_d["tip_hash"],
        "tip_height": chain_d["tip_height"],
        "type": "seallink-notary/1",
    }
    ruling = sl.sign_envelope(ruling_payload, [notary["role_keys"]["notary"]["sk"]])
    tx04 = H.h32("ruling-0x04")
    op04 = sl.encode_opreturn(0x04, sl.content_addr(ruling)).hex()
    chain_d["txs"][tx04] = {
        "block_hash": H.add_block(chain_d, 749200),
        "confirmed_height": 749200,
        "inputs": [],
        "opreturns": [{"script_pubkey_hex": op04, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op04, "value_sat": 0}},
    }

    verifier = H.make_verifier()
    res = verifier.verify_notary_act(ruling, tx04, sv.ChainView(chain_d), contract_obj=contract_obj)
    print("SPEC-05 §5 mandates CONTRACT_TERMS_MISMATCH; seallink_verifier.py:6104 returned:", res)
    assert res.verdict == "REFUSE" and res.refusal_code == "WIRE_INTEGER"
    print("POC-16 CONFIRMED: Spec<->code refusal-code mismatch (WIRE_INTEGER vs SPEC-05 §5 CONTRACT_TERMS_MISMATCH)!")


if __name__ == "__main__":
    main()
