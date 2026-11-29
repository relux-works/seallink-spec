"""PoC-15 (MEDIUM): verify_verdict skips wire/signature/ordinal/contract/grant validation of prev_verdict_env, skips check_chain_observation even when anchor_txid is verified, and skips contract_obj network/genesis pinning."""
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
    mod_kp = H.kp("moderator-k")
    p1_kp = H.kp("party1-k")
    p2_kp = H.kp("party2-k")
    rules_h = H.h32("rules-v1")
    clause_h = sl.clause_commit(H.h32("salt-0"), {"text": "No spam."})

    # Notice: contract_obj deliberately declares network="regtest" & wrong genesis, yet verify_verdict ignores it!
    contract_wrong_chain = {
        "clause_commitments": [clause_h],
        "contract_salt": H.h32("c-salt"),
        "genesis": H.h32("wrong-regtest-genesis"),
        "moderation": {
            "moderator_key": mod_kp["xonly"],
            "moderator_kind": "organization",
            "rules_sha256": rules_h,
        },
        "network": "regtest",
        "parties": [
            {"party_id": "p1", "role": "provider", "signing_policy": {"m": 1, "pks": [p1_kp["xonly"]]}},
            {"party_id": "p2", "role": "consumer", "signing_policy": {"m": 1, "pks": [p2_kp["xonly"]]}},
        ],
        "profile": "hosting/v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    cid = sl.object_id(contract_wrong_chain)

    # Completely unsigned, non-verdict arbitrary garbage dict used as prev_verdict_env!
    bogus_prev_verdict = {"payload": {"totally_bogus": "not-a-verdict", "ordinal": 999}}
    bogus_prev_id = sl.object_id(bogus_prev_verdict["payload"])

    verdict2_payload = {
        "contract_id": cid,
        "genesis": H.GENESIS_MAIN,
        "grant_id": H.h32("grant-1"),
        "network": "main",
        "ordinal": 2,
        "prev_verdict_id": bogus_prev_id,
        "request_salted_sha256": H.h32("req"),
        "response_salted_sha256": H.h32("resp"),
        "rules_sha256": rules_h,
        "tip_height": 750000,
        "type": "seallink-verdict/1",
        "violated_rule": "rule-1",
    }
    verdict2 = sl.sign_envelope(verdict2_payload, [mod_kp["sk"]])

    # Anchor 0x03 on an UNHEALTHY, VOID-BRACKET, IBD, UNREACHABLE chain!
    bad_chain_d = copy.deepcopy(chain_d)
    bad_chain_d["node_reachable"] = False
    bad_chain_d["in_ibd"] = True
    bad_chain_d["observation_bracket"]["consistent"] = False
    bad_chain_d["comparison_peers"] = []
    tx03 = H.h32("verdict2-0x03")
    op03 = sl.encode_opreturn(0x03, sl.signing_digest(verdict2_payload).hex()).hex()
    bad_chain_d["txs"][tx03] = {
        "confirmed_height": None,
        "in_mempool": True,
        "inputs": [],
        "opreturns": [{"script_pubkey_hex": op03, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op03, "value_sat": 0}},
    }

    verifier = H.make_verifier()
    res = verifier.verify_verdict(
        verdict2, contract_wrong_chain, sv.ChainView(bad_chain_d),
        prev_verdict_env=bogus_prev_verdict,
        anchor_txid=tx03,
    )
    print("verify_verdict with bogus unsigned prev_verdict_env + regtest contract + unhealthy/void chain:", res)
    assert res.verdict == "ADMIT", f"Expected ADMIT demonstrating bypasses, got {res}"

    # Bonus: malformed prev_verdict_env missing 'payload' crashes with KeyError!
    crashed = False
    try:
        verifier.verify_verdict(verdict2, contract_wrong_chain, sv.ChainView(bad_chain_d), prev_verdict_env={})
    except KeyError as exc:
        crashed = True
        print(f"verify_verdict with prev_verdict_env={{}} raised unhandled {type(exc).__name__}: {exc}")
    assert crashed
    print("POC-15 CONFIRMED: verify_verdict accepted bogus prev_verdict_env, wrong-chain contract_obj, and unhealthy/void ChainView!")


if __name__ == "__main__":
    main()
