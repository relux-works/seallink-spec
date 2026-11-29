#!/usr/bin/env python3
"""
PoC STMT-03 (MEDIUM) — "Distinct party identities" is only enforced between the ONE grant issuer and
the ONE grant recipient. A contract in which several `party_id`s are the same actor is concluded
(`verify_contract_assents` ADMIT) and drives a full contract-bound admission (`verify_invocation`
ADMIT) instead of refusing `CONTRACT_TERMS_MISMATCH`.

Normative text
  * SPEC-05 §2.1 (spec/SPEC-05-contracts-and-credentials.md:28): "Distinct party identities: All
    entries in `contract.parties[]` MUST represent pairwise-distinct party identities (comparing
    `(name, registration, canonical owner_policy)` when `name_pin` is present, or `ward_origin_id`,
    or canonical `signing_policy` for key-only parties; duplicate party identities refuse
    `CONTRACT_TERMS_MISMATCH`)."
  * SPEC-06 §4 Step 8 (spec/SPEC-06-grants-and-delegation.md:149): "... distinct party identities &
    grant-participant binding ... (`CONTRACT_TERMS_MISMATCH` ...)".
  * SPEC-05 §2.2: "A contract is concluded when EVERY distinct `party_id` in `parties[]` is covered
    1-to-1 by a valid `seallink-assent/1`" — 1-to-1 coverage is meaningless if one key may stand
    behind several `party_id`s.

Verifier (tools/seallink_verifier.py):
  * `_party_identity_key` (l.8715) is called exactly once, at l.9580-9585, and only compares the
    party matched by the grant issuer with the party matched by the grant recipient.
  * `verify_contract_assents` (l.5855-5909) and `verify_assent` never compare party identities;
    `_check_wire_semantics_step8_member` (l.1493-1498) only de-duplicates `party_id` strings.

Attack: an actor pads `parties[]` with extra `party_id`s that all resolve to its own signing policy
(co-tenant / co-signer / "independent witness" Sybils) and signs every one of the assents itself.

Controls
  * POSITIVE: the unmodified 2-party contract fixture admits.
  * NEGATIVE: the one case the verifier does catch — issuer and recipient are the same identity
    under two `party_id`s — refuses `CONTRACT_TERMS_MISMATCH`.

Exit status: 0 iff a contract with duplicate party identities is admitted by both
`verify_contract_assents` and the full invocation pipeline while both controls hold.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def _verifier() -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)


def _rebuild(parties: list[dict[str, Any]], signer_sks: list[bytes], *, recipient_key: str | None = None, inv_sk: bytes | None = None) -> dict[str, Any]:
    """Contract fixture with replaced parties[]: re-derive contract_id, re-sign every assent, re-anchor the grant, re-sign the invocation."""
    f = rm._contract_fx()
    keys = f["_keys"]
    contract = copy.deepcopy(f["bundle"]["contract"])
    contract["parties"] = parties
    cid = sl.object_id(contract)
    assents = [
        sl.sign_envelope({
            "expires_at": 1795400000, "genesis": GEN, "issued_at": 1795220000, "network": "main",
            "nonce": rm._h32("stmt03:" + p["party_id"]), "party_id": p["party_id"], "party_role": p["role"],
            "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        }, [sk])
        for p, sk in zip(parties, signer_sks)
    ]
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["contract_id"] = cid
    if recipient_key is not None:
        gp["recipient"] = {"key": recipient_key, "mode": "key"}
    rm._reanchor_grant(f, gp)
    inv_p = copy.deepcopy(f["invocation"]["payload"])
    inv_p["proof_path"] = [{"grant_id": sl.object_id(gp), "issuance_txid": inv_p["proof_path"][0]["issuance_txid"]}]
    f["invocation"] = sl.sign_envelope(inv_p, [inv_sk or keys["agent_req"]["sk"]])
    f["bundle"]["contract"] = contract
    f["bundle"]["contract_assents"] = assents
    return f


def _invoke(f: dict[str, Any]) -> str:
    res = _verifier().verify_invocation(
        f["invocation"], f["bundle"], sv.ChainView(copy.deepcopy(f["chain"])),
        sv.FencedJournal.from_dict(copy.deepcopy(f["journal"])), f["executor_cfg"],
    )
    return res.refusal_code or res.verdict


def _assents(f: dict[str, Any]) -> str:
    res = _verifier().verify_contract_assents(f["bundle"]["contract"], f["bundle"]["contract_assents"], None, sv.ChainView(copy.deepcopy(f["chain"])))
    return res.refusal_code or res.verdict


def main() -> int:
    keys = rm._contract_fx()["_keys"]
    alice_sk, agent_sk = keys["alice_gr"]["sk"], keys["agent_req"]["sk"]
    pol_alice = {"m": 1, "pks": [keys["alice_gr"]["xonly"]]}
    pol_agent = {"m": 1, "pks": [keys["agent_req"]["xonly"]]}
    client = {"party_id": "client-1", "role": "client", "signing_policy": pol_alice}
    worker = {"party_id": "worker-1", "role": "worker", "signing_policy": pol_agent}

    # POSITIVE control: 2 genuinely distinct parties
    pos = _invoke(_rebuild([client, worker], [alice_sk, agent_sk]))

    # NEGATIVE control: issuer and recipient are one identity behind two party_ids (the only case caught)
    neg = _invoke(_rebuild(
        [client, {"party_id": "worker-1", "role": "worker", "signing_policy": pol_alice}], [alice_sk, alice_sk],
        recipient_key=keys["alice_gr"]["xonly"], inv_sk=alice_sk,
    ))

    # ATTACK A: the worker adds itself a second time as "worker-2" (same canonical signing_policy)
    fa = _rebuild([client, worker, {"party_id": "worker-2", "role": "worker", "signing_policy": pol_agent}], [alice_sk, agent_sk, agent_sk])
    atk_a_assents, atk_a_inv = _assents(fa), _invoke(fa)

    # ATTACK B: the client pads the contract with two "independent witnesses" that are itself
    fb = _rebuild(
        [client, worker,
         {"party_id": "witness-1", "role": "witness", "signing_policy": pol_alice},
         {"party_id": "witness-2", "role": "witness", "signing_policy": pol_alice}],
        [alice_sk, agent_sk, alice_sk, alice_sk],
    )
    atk_b_assents, atk_b_inv = _assents(fb), _invoke(fb)

    ids_a = sorted({sv.Tier1Verifier._party_identity_key(p) for p in fa["bundle"]["contract"]["parties"]})
    ids_b = sorted({sv.Tier1Verifier._party_identity_key(p) for p in fb["bundle"]["contract"]["parties"]})
    print(f"POSITIVE 2 distinct parties                         : {pos:<24} (spec: ADMIT)")
    print(f"NEGATIVE issuer == recipient identity (2 party_ids) : {neg:<24} (spec: CONTRACT_TERMS_MISMATCH)")
    print(f"ATTACK A 3 party_ids / {len(ids_a)} identities  verify_contract_assents : {atk_a_assents:<8} verify_invocation : {atk_a_inv:<8} (spec: CONTRACT_TERMS_MISMATCH)")
    print(f"ATTACK B 4 party_ids / {len(ids_b)} identities  verify_contract_assents : {atk_b_assents:<8} verify_invocation : {atk_b_inv:<8} (spec: CONTRACT_TERMS_MISMATCH)")

    ok = pos == "ADMIT" and neg == "CONTRACT_TERMS_MISMATCH" and atk_a_assents == atk_a_inv == atk_b_assents == atk_b_inv == "ADMIT"
    print("RESULT:", "VULNERABLE — contracts with duplicate party identities are concluded and admitted" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
