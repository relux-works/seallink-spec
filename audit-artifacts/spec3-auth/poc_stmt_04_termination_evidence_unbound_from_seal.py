#!/usr/bin/env python3
"""
PoC STMT-04 (MEDIUM) — `verify_termination` never ties `seallink-termination/1` to the contract
SEAL: the `0x08` frame is accepted on any (even unconfirmed) transaction that does not spend
`contract.seal`, `termination_branch` is never compared with the script-derived termination type,
and "arbiter" separation collapses when the arbiter policy equals a party policy.

Normative text
  * SPEC-05 §2.3 item 3 (spec/SPEC-05-contracts-and-credentials.md:63): "Spending a contract or
    framework seal ... terminates every grant ... The spending transaction SHOULD carry `OP_RETURN`
    action `0x08` committing `typed_digest(seallink-termination/1)` (`SIGHASH_ALL`), whose allowed
    signing policy is strictly segregated by `termination_branch` (`WIRE_SIGNATURE` on mismatch)".
    :64 "Ordinary contract parties (`parties[].signing_policy`) ... are STRICTLY FORBIDDEN on
    `termination_branch == "arbiter"`."
  * SPEC-05 §2.3 item 2 (:57-62): "Every reader, renderer, and UI MUST derive the contract's
    termination type strictly from `seal.script_policy` ... `both_of_2` -> `both_together` ...
    A prose clause ... NEVER ... overrides the script-derived type."
  * registry/opreturn-actions.json `0x08`: "Optional signed termination statement inside a
    contract-seal spend."; registry/object-types.json `seallink-termination/1`: "Signed termination
    evidence committed inside a contract-seal spend (action 0x08)".

Verifier (tools/seallink_verifier.py `verify_termination`, l.8293-8374):
    stx = chain.get_tx(spend_txid)
    if self._decode_opreturn_tx(stx, require_confirmed=False, expected_action="0x08",
                                expected_commitment=signing_digest(tp).hex()) is None: CHAIN_FRAME_INVALID
  -> `contract.seal` is never read: not that `spend_txid` spends it, not its `script_policy`,
     not even that the contract has a seal. `termination_branch` only selects WHICH key class may
     sign (l.8349-8360); nothing binds it to the seal template.
  (the shipped vector `d7-obj-termination-party-signed-0x08-admit` "spends" via a tx with no inputs.)

Attacks (all ADMIT / outcome "executed" while the contract seal is provably unspent)
  A. Any single party publishes a `0x08` frame in an unrelated, UNCONFIRMED tx of its own and
     presents it as the termination spend.
  B. `both_of_2` seal (script-derived type `both_together`): ONE party signs a termination that
     declares `termination_branch = "either_party"`.
  C. Self-dealing arbiter: `arbiter_signing_policy` (or `moderation.moderator_key`) equal to a
     party's `signing_policy` lets that ordinary party sign the `arbiter` branch.

Controls
  * POSITIVE: a termination whose `0x08` frame sits in the tx that really spends the seal admits.
  * NEGATIVE 1: wrong `0x08` commitment -> `CHAIN_FRAME_INVALID`.
  * NEGATIVE 2: ordinary party on the `arbiter` branch without a matching arbiter policy ->
    `WIRE_SIGNATURE`; stranger key -> `WIRE_SIGNATURE`.

Exit status: 0 iff attack A reproduces with both controls holding (B and C are reported too).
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


def _h(label: str) -> str:
    return rm._h32("stmt04:" + label)


def _verifier() -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)


def _term(contract: dict[str, Any], branch: str, sks: list[bytes]) -> dict[str, Any]:
    return sl.sign_envelope({
        "contract_id": sl.object_id(contract), "genesis": GEN, "issued_at": 1795220000, "network": "main",
        "reason": "Terminated for cause.", "termination_branch": branch, "type": "seallink-termination/1",
    }, sks)


def _verify(term: dict[str, Any], contract: dict[str, Any], chain: dict[str, Any], spend_txid: str | None = None) -> str:
    res = _verifier().verify_termination(term, contract, sv.ChainView(copy.deepcopy(chain)), spend_txid=spend_txid)
    return res.refusal_code or res.verdict


def _seal_state(contract: dict[str, Any], chain: dict[str, Any]) -> str:
    return _verifier().evaluate_seal(contract["seal"], sv.ChainView(copy.deepcopy(chain)))[0]


def _frame(term: dict[str, Any]) -> str:
    return sl.encode_opreturn(0x08, sl.signing_digest(term["payload"]).hex()).hex()


def main() -> int:
    f = rm._contract_fx()
    keys = f["_keys"]
    contract = copy.deepcopy(f["bundle"]["contract"])          # seal: branch / either_of_2
    chain = copy.deepcopy(f["chain"])
    seal = contract["seal"]
    worker_sk = keys["agent_req"]["sk"]

    # ---------------- POSITIVE: 0x08 inside the tx that really spends the contract seal
    t_pos = _term(contract, "either_party", [worker_sk])
    spend_tx = _h("real-seal-spend")
    chain_spent = copy.deepcopy(chain)
    chain_spent["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = spend_tx
    chain_spent["txs"][spend_tx] = {"confirmed_height": 750008, "inputs": [sv.make_segwit_input(seal["txid"], seal["vout"])], "opreturn_hex": _frame(t_pos), "outputs": {}}
    pos = _verify(t_pos, contract, chain_spent, spend_tx)
    pos_seal = _seal_state(contract, chain_spent)

    # ---------------- ATTACK A: 0x08 in an unrelated, unconfirmed tx; seal untouched
    t_a = _term(contract, "either_party", [worker_sk])
    bogus_tx = _h("unrelated-mempool-tx")
    chain_a = copy.deepcopy(chain)
    chain_a["txs"][bogus_tx] = {"confirmed_height": None, "inputs": [sv.make_segwit_input(_h("attacker-own-utxo"), 0)], "opreturn_hex": _frame(t_a), "outputs": {}}
    atk_a = _verify(t_a, contract, chain_a, bogus_tx)
    atk_a_seal = _seal_state(contract, chain_a)

    # ---------------- NEGATIVE 1: frame committing another digest
    chain_n1 = copy.deepcopy(chain)
    chain_n1["txs"][bogus_tx] = {"confirmed_height": 750008, "opreturn_hex": sl.encode_opreturn(0x08, _h("other-digest")).hex(), "outputs": {}}
    neg1 = _verify(t_a, contract, chain_n1, bogus_tx)

    # ---------------- ATTACK B: both_of_2 seal, ONE party, declared branch "either_party"
    contract_b = copy.deepcopy(contract)
    contract_b["seal"]["script_policy"]["template"] = "both_of_2"   # script-derived type: both_together
    atk_b = _verify(_term(contract_b, "either_party", [worker_sk]), contract_b, chain)

    # ---------------- ATTACK C: arbiter policy == ordinary party policy (self-dealing)
    contract_c = copy.deepcopy(contract)
    contract_c["arbiter_signing_policy"] = {"m": 1, "pks": [keys["agent_req"]["xonly"]]}
    atk_c = _verify(_term(contract_c, "arbiter", [worker_sk]), contract_c, chain)
    c_wire_ok, _ = _verifier()._verify_object_wire(contract_c, expected_type="seallink-contract/1")

    # ---------------- NEGATIVE 2: ordinary party on arbiter branch (independent arbiter) / stranger key
    arb = rm._kp("stmt04:independent-arbiter")
    contract_n = copy.deepcopy(contract)
    contract_n["arbiter_signing_policy"] = {"m": 1, "pks": [arb["xonly"]]}
    neg2_party = _verify(_term(contract_n, "arbiter", [worker_sk]), contract_n, chain)
    neg2_stranger = _verify(_term(contract, "either_party", [rm._kp("stmt04:stranger")["sk"]]), contract, chain)

    print(f"POSITIVE  0x08 in the real seal-spend tx            : {pos:<20} seal={pos_seal:<9} (spec: ADMIT, seal revoked)")
    print(f"NEGATIVE1 0x08 commits a different digest           : {neg1:<20} (spec: CHAIN_FRAME_INVALID)")
    print(f"NEGATIVE2 party on arbiter branch / stranger signer : {neg2_party} / {neg2_stranger} (spec: WIRE_SIGNATURE)")
    print(f"ATTACK A  0x08 in unrelated UNCONFIRMED tx          : {atk_a:<20} seal={atk_a_seal:<9} (spec: frame must be in the seal-spending tx)")
    print(f"ATTACK B  both_of_2 seal, 1 party, 'either_party'   : {atk_b:<20} (script-derived type is both_together)")
    print(f"ATTACK C  arbiter policy == party policy, 'arbiter' : {atk_c:<20} contract wire-valid={c_wire_ok} (spec: ordinary parties STRICTLY FORBIDDEN on arbiter branch)")

    ok = (
        pos == "ADMIT" and pos_seal == "revoked" and neg1 == "CHAIN_FRAME_INVALID"
        and neg2_party == "WIRE_SIGNATURE" and neg2_stranger == "WIRE_SIGNATURE"
        and atk_a == "ADMIT" and atk_a_seal == "unspent"
    )
    extra = atk_b == "ADMIT" and atk_c == "ADMIT"
    print("RESULT:", ("VULNERABLE — termination evidence admitted without any seal spend" + (" (+ branch/arbiter sub-cases)" if extra else "")) if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
