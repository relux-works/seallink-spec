#!/usr/bin/env python3
"""PoC (consistency, proposed MEDIUM): prose and vector prescribe different refusal codes for a 0x14
checkpoint transaction that lacks `block_hash`.

Prose  spec/SPEC-05-contracts-and-credentials.md:172 (§6, stateful log-head persistence):
         "... strictly after reaching `required_depth` and confirming `cp_tx.block_hash`
          (missing `block_hash` refuses `CHAIN_UNHEALTHY`)."
Vector vectors/security-conformance.json case `d12-mut-cp-missing-block-hash-chain-unhealthy`
         (runner log_checkpoint, journal present, checkpoint tx carries confirmed_height but no block_hash)
         expects REFUSE / CRED_ANCHOR_MISSING (the case id itself still says "chain-unhealthy").
Code   tools/seallink_verifier.py:7432 `_verify_0x14_tx_layout_and_spend` -> "CRED_ANCHOR_MISSING"
         (registry/refusal-codes.json:66 scopes CRED_ANCHOR_MISSING to "0x09 / 0x04" anchors).
A clean-room verifier implementing SPEC-05 §6 returns CHAIN_UNHEALTHY and fails the vector; one tuned to
the vector contradicts the prose. Both codes are retryable, so the divergence is in the refusal code only.

Fix: pick one. Either change SPEC-05:172 to "(an unconfirmed/missing `block_hash` 0x14 tx refuses
`CRED_ANCHOR_MISSING`)" and extend the registry description to 0x14, or change the vector (and executor) to
CHAIN_UNHEALTHY. Rename the case id to match.
"""
import copy
import json
import os
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
CASE = "d12-mut-cp-missing-block-hash-chain-unhealthy"
PHRASE = "(missing `block_hash` refuses `CHAIN_UNHEALTHY`)"


def main() -> int:
    prose_line = None
    for i, ln in enumerate(open("spec/SPEC-05-contracts-and-credentials.md", encoding="utf-8"), 1):
        if PHRASE in ln:
            prose_line = i
            k = ln.index(PHRASE)
            print(f"spec/SPEC-05-contracts-and-credentials.md:{i}: ...{ln[k - 140:k + len(PHRASE)].strip()}")
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    c = next(x for x in sec if x["id"] == CASE)
    inp = c["inputs"]
    tx = inp["chain"]["txs"][inp["checkpoint_txid"]]
    print(f"vector {CASE}: runner={c['runner']} expected=({c['expected_verdict']}, {c['expected_refusal']}) "
          f"journal_present={'journal' in inp}")
    print(f"  checkpoint tx fields: {sorted(tx)} (confirmed_height={tx.get('confirmed_height')}, "
          f"block_hash present={'block_hash' in tx})")
    print(f"  note: {c['note']}")
    import build_security_suite as bss
    got = bss.execute_security_case(copy.deepcopy(c))
    print(f"  reference harness result: {got}")
    reg = {r["code"]: r for r in json.load(open("registry/refusal-codes.json", encoding="utf-8"))["codes"]}
    print(f"  registry CRED_ANCHOR_MISSING: {reg['CRED_ANCHOR_MISSING']['description']}")
    ok = (prose_line is not None and "block_hash" not in tx and "confirmed_height" in tx
          and c["expected_refusal"] == "CRED_ANCHOR_MISSING" and got == ("REFUSE", "CRED_ANCHOR_MISSING"))
    if ok:
        print(f"CONFIRMED: SPEC-05:{prose_line} mandates CHAIN_UNHEALTHY for a 0x14 tx missing block_hash, "
              f"but vector {CASE} (and the reference) require CRED_ANCHOR_MISSING")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
